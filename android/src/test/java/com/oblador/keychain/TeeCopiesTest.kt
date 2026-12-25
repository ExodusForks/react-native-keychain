package com.oblador.keychain

import android.content.pm.PackageManager
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.JavaOnlyMap
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReadableMap
import com.facebook.react.bridge.WritableMap
import com.facebook.react.bridge.WritableNativeArray
import com.facebook.react.bridge.WritableNativeMap
import com.oblador.keychain.FakeAndroidKeyStore.SOFTWARE
import com.oblador.keychain.FakeAndroidKeyStore.STRONGBOX
import com.oblador.keychain.FakeAndroidKeyStore.TEE
import com.oblador.keychain.FakeAndroidKeyStore.keys
import com.oblador.keychain.FakeAndroidKeyStore.keystoreError
import com.oblador.keychain.cipherStorage.CipherStorage.DecryptionResult
import com.oblador.keychain.cipherStorage.CipherStorage.EncryptionResult
import com.oblador.keychain.cipherStorage.CipherStorage.KeyDescription
import com.oblador.keychain.exceptions.KeyStoreAccessException
import java.io.IOException
import java.lang.reflect.Proxy
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.util.ReflectionHelpers

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], manifest = Config.NONE, shadows = [TeeCopiesTest.ShadowArguments::class])
class TeeCopiesTest {
  private lateinit var module: KeychainModule
  private lateinit var prefs: CountingDataStore

  private val storage: PrefsStorageBase
    get() = ReflectionHelpers.getField(module, "prefsStorage")

  private val teeCopies: TeeCopies
    get() = ReflectionHelpers.getField(module, "teeCopies")

  /** Everything the module remembers about copies between reads. */
  private val attempts: MutableMap<String, Any>
    get() = ReflectionHelpers.getField(teeCopies, "attempts")

  private val statuses: MutableMap<String, Any>
    get() = ReflectionHelpers.getField(teeCopies, "statuses")

  @Before
  fun setUp() {
    FakeAndroidKeyStore.install()
    val application = RuntimeEnvironment.getApplication()
    shadowOf(application.packageManager)
      .setSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE, true)
    module = KeychainModule(ReactApplicationContext(application), useStrongBox = false)
    prefs = CountingDataStore(ReflectionHelpers.getField(storage, "prefs"))
    ReflectionHelpers.setField(storage, "prefs", prefs)
  }

  @After
  fun tearDown() {
    module.invalidate()
  }

  // region Create

  @Test
  fun `makes a verified TEE copy when the key is in StrongBox`() {
    saveWithKeyIn(STRONGBOX)

    assertRead(read(), used = false, state = "pending", level = "STRONGBOX")
    assertRead(settledRead(), used = false, state = "created", level = "STRONGBOX")
    val copyKey = copyKeys().single()
    assertEquals(TEE, copyKey.level)

    newProcess()
    assertRead(read(), used = false, state = "pending", level = "STRONGBOX")
    assertRead(settledRead(), used = false, state = "valid", level = "STRONGBOX")
    assertSame(copyKey, copyKeys().single())
  }

  @Test
  fun `makes no copy when the key is outside StrongBox`() {
    for ((level, name) in listOf(TEE to "TRUSTED_ENVIRONMENT", SOFTWARE to "SOFTWARE")) {
      saveWithKeyIn(level)

      assertRead(read(), used = false, state = "none", level = name)
      assertNoCopy()
    }
  }

  @Test
  @Config(sdk = [30])
  fun `before API 31 copies any hardware key on a phone with StrongBox`() {
    saveWithKeyIn(TEE)
    assertRead(settledRead(), used = false, state = "created", level = "SECURE_HARDWARE")
    reset()

    saveWithKeyIn(SOFTWARE)
    assertRead(read(), used = false, state = "none", level = "SOFTWARE")
    reset()

    shadowOf(RuntimeEnvironment.getApplication().packageManager)
      .setSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE, false)
    saveWithKeyIn(TEE)
    assertRead(read(), used = false, state = "none", level = "SECURE_HARDWARE")
    assertNoCopy()
  }

  @Test
  fun `makes no copy when the key needs user authentication`() {
    saveWithKeyIn(STRONGBOX)
    keys.getValue(SERVICE).userAuthenticationRequired = true

    assertRead(read(), used = false, state = "none", level = "STRONGBOX")
    assertNoCopy()
  }

  @Test
  fun `makes no copy when the new key is not in the TEE`() {
    saveWithKeyIn(STRONGBOX)
    for (level in listOf(SOFTWARE, STRONGBOX)) {
      newProcess()
      FakeAndroidKeyStore.regularLevel = level

      assertRead(settledRead(), used = false, state = "failed", level = "STRONGBOX")
      assertNoCopy()
    }
  }

  @Test
  fun `a failed copy leaves the read alone and only the next process tries again`() {
    saveWithKeyIn(STRONGBOX)
    var attempts = 0
    FakeAndroidKeyStore.failOnGenerate = { attempts++; ProviderException("no key") }
    assertRead(settledRead(), used = false, state = "failed", level = "STRONGBOX")
    assertRead(read(), used = false, state = "failed", level = "STRONGBOX")
    assertEquals(1, attempts)
    assertNoCopy()

    FakeAndroidKeyStore.failOnGenerate = null
    newProcess()
    prefs.failWrites = true
    assertRead(settledRead(), used = false, state = "failed", level = "STRONGBOX")
    assertNoCopy()

    prefs.failWrites = false
    newProcess()
    assertRead(settledRead(), used = false, state = "created", level = "STRONGBOX")
  }

  @Test
  fun `a Keystore that hangs on the copy holds up nothing else`() {
    saveWithKeyIn(STRONGBOX)
    val hanging = CountDownLatch(1)
    val release = CountDownLatch(1)
    FakeAndroidKeyStore.failOnGenerate = {
      hanging.countDown()
      release.await()
      ProviderException("no key")
    }

    assertRead(read(), used = false, state = "pending", level = "STRONGBOX")
    assertTrue(hanging.await(10, TimeUnit.SECONDS))

    assertRead(read(), used = false, state = "pending", level = "STRONGBOX")
    assertEquals("pending", status()?.get("teeCopyState"))
    FakeAndroidKeyStore.generate("other", TEE)
    save("other", service = "other")
    assertRead(read(teeCopy = null, service = "other"), password = "other", service = "other")
    assertEquals(true, reset())
    release.countDown()
  }

  @Test
  fun `a copy being made while the entry is reset or saved is dropped with its key`() {
    for (change in listOf<() -> Any?>({ reset() }, { save("newer") })) {
      for (changeAt in listOf("generate", "store")) {
        saveWithKeyIn(STRONGBOX)
        val reached = CountDownLatch(1)
        val release = CountDownLatch(1)
        val pause = { reached.countDown(); release.await() }
        if (changeAt == "generate") {
          FakeAndroidKeyStore.onGenerated = { if (it.level == TEE) pause() }
        } else {
          FakeAndroidKeyStore.onGenerated = { key ->
            if (key.level == TEE) key.afterUses(4) { pause() }
          }
        }
        read()
        assertTrue(reached.await(10, TimeUnit.SECONDS))

        change()
        release.countDown()

        awaitKeeping()
        assertNoCopy()
        FakeAndroidKeyStore.onGenerated = {}
        reset()
      }
    }
  }

  @Test
  fun `stores nothing before the copy has decrypted to the original`() {
    saveWithKeyIn(STRONGBOX)
    val entry = storage.getEncryptedEntry(SERVICE)!!
    val writes = prefs.writes
    val cipher = object : TeeCopyCipher {
      override fun getAllKeys() = emptySet<String>()

      override fun describeKey(alias: String) = KeyDescription(
        exists = true,
        securityLevel = if (alias == SERVICE) "STRONGBOX" else "TRUSTED_ENVIRONMENT",
        userAuthenticationRequired = false
      )

      override fun removeKey(alias: String) = Unit

      override fun generateTeeKey(alias: String) = Unit

      override fun encryptCopy(alias: String, username: String, password: String) =
        EncryptionResult(username.toByteArray(), password.toByteArray(), "fake")

      override fun decryptCopy(alias: String, username: ByteArray, password: ByteArray) =
        DecryptionResult(USERNAME, "other")
    }
    val report = TeeCopyReport()

    val again = TeeCopyReport()
    runBlocking {
      val copies = TeeCopies(storage, cipher, cipher, this, Mutex()) { true }
      val original: suspend () -> DecryptionResult = { DecryptionResult(USERNAME, PASSWORD) }
      assertEquals(PASSWORD, copies.read(SERVICE, entry, true, report, original).password)
      report.startKeeping()
      coroutineContext.job.children.forEach { it.join() }
      copies.read(SERVICE, entry, true, again, original)
    }

    assertEquals("pending", report.state)
    assertEquals("failed", again.state)
    assertEquals(writes, prefs.writes)
    assertFalse(storage.hasTeeCopy(SERVICE))
  }

  // endregion

  // region Keep in step

  @Test
  fun `a copy of an older entry is ignored and removed after a successful read`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    overwriteEntryBehindTheCopy("newer")
    FakeAndroidKeyStore.failOnGenerate = { ProviderException("no key") }

    assertRead(settledRead(), used = false, state = "failed", level = "STRONGBOX", password = "newer")
    assertNoCopy()

    FakeAndroidKeyStore.failOnGenerate = null
    newProcess()
    assertRead(settledRead(), used = false, state = "created", level = "STRONGBOX", password = "newer")
    refuse(keys.getValue(SERVICE))
    assertRead(read(), used = true, state = "valid", level = "STRONGBOX", password = "newer")
  }

  @Test
  fun `a copy of an older entry is neither used nor removed by a failed read`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    overwriteEntryBehindTheCopy("newer")
    refuse(keys.getValue(SERVICE))

    assertEquals("stale", rejection(read()).diagnostics["teeCopyState"])
    assertTrue(storage.hasTeeCopy(SERVICE))
  }

  @Test
  fun `the copy is neither stored nor removed when the entry changed in the meantime`() {
    saveWithKeyIn(STRONGBOX)
    val before = TeeCopy.hashOf(storage.getEncryptedEntry(SERVICE)!!)
    save("newer")

    assertFalse(storage.storeTeeCopy(SERVICE, TeeCopy(byteArrayOf(1), byteArrayOf(2), before, "alias")))
    assertFalse(storage.hasTeeCopy(SERVICE))

    settledRead()
    assertFalse(storage.removeTeeCopy(SERVICE, before))
    assertTrue(storage.hasTeeCopy(SERVICE))
  }

  @Test
  fun `saving the same secret again changes the hash`() {
    saveWithKeyIn(STRONGBOX)
    val before = TeeCopy.hashOf(storage.getEncryptedEntry(SERVICE)!!)
    save(PASSWORD)

    assertNotEquals(before, TeeCopy.hashOf(storage.getEncryptedEntry(SERVICE)!!))
  }

  @Test
  fun `a save replaces the entry and removes the copy in one transaction`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    val before = prefs.snapshot()
    val writes = prefs.writes

    prefs.failWrites = true
    rejection(save("newer"))
    assertEquals(before, prefs.snapshot())
    assertEquals(1, copyKeys().size)

    prefs.failWrites = false
    save("newer")
    assertEquals(writes + 1, prefs.writes)
    assertNoCopy()
    assertRead(read(teeCopy = null), password = "newer")
  }

  @Test
  fun `a save that fails to encrypt keeps the entry and the copy`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    val before = prefs.snapshot()
    val originalKey = refuse(keys.getValue(SERVICE))

    rejection(save("newer"))

    assertEquals(before, prefs.snapshot())
    assertSame(originalKey, keys.getValue(SERVICE))
    assertRead(read(), used = true, state = "valid", level = "STRONGBOX")
  }

  @Test
  fun `a save that would not read back keeps the entry, the copy and the keys`() {
    val failures = mapOf<String, (FakeAndroidKeyStore.FakeKey) -> String>(
      "decryption refused" to { key -> key.afterUses(2) { refuse(key) }; "newer" },
      "value changes" to { "newer\u0001" },
    )
    for ((name, fail) in failures) {
      saveWithKeyIn(STRONGBOX)
      settledRead()
      val before = prefs.snapshot()
      val keysBefore = keys.toMap()

      rejection(save(fail(keys.getValue(SERVICE))))

      assertEquals(name, before, prefs.snapshot())
      assertEquals(name, keysBefore, keys.toMap())
      assertEquals(name, PASSWORD, (read() as ReadableMap).getString("password"))
      reset()
    }

    saveWithKeyIn(STRONGBOX)
    val withoutCopy = keys.getValue(SERVICE)
    withoutCopy.afterUses(2) { refuse(withoutCopy) }
    assertEquals(SERVICE, (save("newer") as ReadableMap).getString("service"))
  }

  @Test
  fun `a reset removes the entry and the copy in one transaction before either key`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    val writes = prefs.writes
    val allKeys = keys.keys.toSet()
    assertEquals(2, allKeys.size)
    val deleted = mutableListOf<String>()
    FakeAndroidKeyStore.onDelete = {
      assertTrue(prefs.snapshot().isEmpty())
      deleted += it
    }

    assertEquals(true, reset())

    assertEquals(writes + 1, prefs.writes)
    assertEquals(allKeys, deleted.toSet())
    assertTrue(keys.isEmpty())
  }

  @Test
  fun `a reset that cannot write keeps the entry, the copy and both keys`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    val before = prefs.snapshot()
    val keysBefore = keys.toMap()
    prefs.failWrites = true

    rejection(reset())

    assertEquals(before, prefs.snapshot())
    assertEquals(keysBefore, keys.toMap())
  }

  @Test
  fun `a reset that dies between the entries and the keys leaves nothing to read`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()

    storage.removeEntry(SERVICE)

    assertEquals(1, copyKeys().size)
    assertEquals(false, read())
    save("newer")
    refuse(keys.getValue(SERVICE))
    assertEquals("none", rejection(read()).diagnostics["teeCopyState"])
  }

  @Test
  fun `a copy key left behind before its copy was stored is removed`() {
    saveWithKeyIn(STRONGBOX)
    val leftover = FakeAndroidKeyStore.generate(TeeCopy.newKeyAlias(SERVICE), TEE)
    val other = FakeAndroidKeyStore.generate(TeeCopy.newKeyAlias("other:$SERVICE"), TEE)

    assertRead(settledRead(), used = false, state = "created", level = "STRONGBOX")

    assertFalse(leftover.alias in keys)
    assertTrue(other.alias in keys)
    refuse(keys.getValue(SERVICE))
    assertRead(read(), used = true, state = "valid", level = "STRONGBOX")

    FakeAndroidKeyStore.generate(leftover.alias, TEE)
    reset()
    assertEquals(setOf(other.alias), keys.keys)
  }

  @Test
  fun `a save makes room for a copy of the new entry in the same process`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    save("newer")

    assertRead(settledRead(), used = false, state = "created", level = "STRONGBOX", password = "newer")
  }

  @Test
  fun `a copy whose key is gone is made again under a new key`() {
    val failures = mapOf<String, (FakeAndroidKeyStore.FakeKey) -> Unit>(
      "missing" to { key -> keys.remove(key.alias) },
      "invalidated" to { key -> key.failOnUse = { KeyPermanentlyInvalidatedException() } },
    )
    for ((name, fail) in failures) {
      saveWithKeyIn(STRONGBOX)
      settledRead()
      val copyKey = copyKeys().single()
      fail(copyKey)
      newProcess()

      val result = settledRead() as ReadableMap

      assertEquals(name, "created", result.getString("teeCopyState"))
      assertNotEquals(name, copyKey.alias, copyKeys().single().alias)
      refuse(keys.getValue(SERVICE))
      assertRead(read(), used = true, state = "valid", level = "STRONGBOX")
      reset()
    }
  }

  @Test
  @Config(sdk = [30])
  fun `before API 31 an invalidated copy key counts as gone only once the Keystore no longer lists it`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    val before = prefs.snapshot()
    val keysBefore = keys.toMap()
    val copyKey = copyKeys().single()
    copyKey.failOnUse = { KeyPermanentlyInvalidatedException() }
    newProcess()

    assertRead(settledRead(), used = false, state = "failed", level = "SECURE_HARDWARE")
    assertEquals(before, prefs.snapshot())
    assertEquals(keysBefore, keys.toMap())

    copyKey.listed = false
    newProcess()

    assertRead(settledRead(), used = false, state = "created", level = "SECURE_HARDWARE")
    assertNotEquals(copyKey.alias, storage.getTeeCopy(SERVICE)!!.keyAlias)
    refuse(keys.getValue(SERVICE))
    assertRead(read(), used = true, state = "valid", level = "SECURE_HARDWARE")
  }

  @Test
  fun `a copy that does not decrypt while its key is there is kept and checked again by the next process`() {
    val failures = mapOf<String, (FakeAndroidKeyStore.FakeKey) -> Unit>(
      "does not load" to { key -> key.failOnLoad = { UnrecoverableKeyException() } },
      "refused" to { key -> refuse(key) },
      "always transient" to { key ->
        key.failOnUse = { ProviderException(keystoreError(SECURE_HW_COMMUNICATION_FAILED, "busy")) }
      },
    )
    for ((name, fail) in failures) {
      saveWithKeyIn(STRONGBOX)
      settledRead()
      val copyKey = copyKeys().single()
      fail(copyKey)
      val before = prefs.snapshot()
      val keysBefore = keys.toMap()

      repeat(2) {
        newProcess()
        assertRead(read(), used = false, state = "pending", level = "STRONGBOX")
        awaitKeeping()
        assertRead(read(), used = false, state = "failed", level = "STRONGBOX")

        assertEquals(name, before, prefs.snapshot())
        assertEquals(name, keysBefore, keys.toMap())
      }
      copyKey.failOnLoad = null
      copyKey.failOnUse = null
      newProcess()
      assertRead(settledRead(), used = false, state = "valid", level = "STRONGBOX")
      reset()
    }
  }

  @Test
  fun `a copy is kept while the Keystore misreports its key as missing`() {
    for ((name, unreachable) in mapOf("unreachable" to true, "one lookup misses the key" to false)) {
      saveWithKeyIn(STRONGBOX)
      settledRead()
      val before = prefs.snapshot()
      val keysBefore = keys.toMap()
      val missing = if (unreachable) keysBefore.keys else setOf(copyKeys().single().alias)
      val keeping = ReflectionHelpers.getField<TeeCopyCipher>(teeCopies, "keepingCipher")
      ReflectionHelpers.setField(teeCopies, "keepingCipher", object : TeeCopyCipher by keeping {
        override fun getAllKeys() = if (unreachable) emptySet() else keeping.getAllKeys()

        override fun describeKey(alias: String) =
          if (alias in missing) KeyDescription(exists = false) else keeping.describeKey(alias)

        override fun decryptCopy(alias: String, username: ByteArray, password: ByteArray) =
          if (alias in missing) throw KeyStoreAccessException("No key found for alias: $alias")
          else keeping.decryptCopy(alias, username, password)
      })
      newProcess()

      assertRead(settledRead(), used = false, state = "failed", level = "STRONGBOX")

      assertEquals(name, before, prefs.snapshot())
      assertEquals(name, keysBefore, keys.toMap())
      ReflectionHelpers.setField(teeCopies, "keepingCipher", keeping)
      reset()
    }
  }

  @Test
  fun `a copy whose key is gone stays until a new one is stored`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    val before = prefs.snapshot()
    val copyKey = copyKeys().single()
    copyKey.failOnUse = { KeyPermanentlyInvalidatedException() }
    FakeAndroidKeyStore.failOnGenerate = { ProviderException("no key") }
    newProcess()

    assertRead(settledRead(), used = false, state = "failed", level = "STRONGBOX")

    assertEquals(before, prefs.snapshot())
    assertSame(copyKey, copyKeys().single())
    copyKey.failOnUse = null
    refuse(keys.getValue(SERVICE))
    assertRead(read(), used = true, state = "valid", level = "STRONGBOX")
  }

  @Test
  fun `a copy that decrypts to something else is kept`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    val copy = storage.getTeeCopy(SERVICE)!!
    val cipher = ReflectionHelpers.getField<TeeCopyCipher>(teeCopies, "cipher")
    val other = cipher.encryptCopy(copy.keyAlias, USERNAME, "other")
    storage.storeTeeCopy(SERVICE, TeeCopy(other.username, other.password, copy.originalHash, copy.keyAlias))
    val before = prefs.snapshot()
    newProcess()

    assertRead(settledRead(), used = false, state = "failed", level = "STRONGBOX")

    assertEquals(before, prefs.snapshot())
    assertEquals(copy.keyAlias, copyKeys().single().alias)
  }


  // endregion

  // region Fall back

  @Test
  fun `reads the copy whenever the entry cannot be decrypted`() {
    val failures = mapOf<String, (FakeAndroidKeyStore.FakeKey) -> Unit>(
      "refused" to { key -> refuse(key) },
      "always transient" to { key ->
        key.failOnUse = { ProviderException(keystoreError(SECURE_HW_COMMUNICATION_FAILED, "busy")) }
      },
      "invalidated" to { key -> key.failOnUse = { KeyPermanentlyInvalidatedException() } },
      "unrecoverable" to { key -> key.failOnLoad = { UnrecoverableKeyException() } },
      "missing" to { key -> keys.remove(key.alias) },
      "replaced" to { key -> FakeAndroidKeyStore.generate(key.alias, STRONGBOX) },
    )
    for ((name, fail) in failures) {
      saveWithKeyIn(STRONGBOX)
      settledRead()
      val before = prefs.snapshot()
      fail(keys.getValue(SERVICE))
      val keysBefore = keys.toMap()

      val result = read() as ReadableMap

      assertEquals(name, PASSWORD, result.getString("password"))
      assertEquals(name, USERNAME, result.getString("username"))
      assertTrue(name, result.getBoolean("usedTeeCopy"))
      assertEquals(name, "valid", result.getString("teeCopyState"))
      assertEquals(name, before, prefs.snapshot())
      assertEquals(name, keysBefore, keys.toMap())
      reset()
    }
  }

  @Test
  fun `reads the copy when only its key's info cannot be read`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    refuse(keys.getValue(SERVICE))
    copyKeys().single().failOnInfo = { ProviderException("no info") }

    assertRead(read(), used = true, state = "valid", level = "STRONGBOX")
  }

  @Test
  @Config(sdk = [30])
  fun `reads the copy before API 33 too`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    refuse(keys.getValue(SERVICE))

    assertRead(read(), used = true, state = "valid", level = "SECURE_HARDWARE")
  }

  @Test
  @Config(sdk = [30, 34])
  fun `never reads the copy when the user has to authenticate or the read was cancelled`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    val failures = listOf<() -> Throwable>(
      { UserNotAuthenticatedException() },
      { ProviderException(keystoreError(KEY_USER_NOT_AUTHENTICATED, "Key user not authenticated")) },
      { ProviderException(keystoreError(LOCKED, "User authentication required")) },
      { CancellationException() },
      { InterruptedException() },
    )
    for (failure in failures) {
      keys.getValue(SERVICE).failOnUse = failure

      val diagnostics = rejection(read()).diagnostics
      assertEquals("read", diagnostics["operation"])
      assertFalse("teeCopyState" in diagnostics)
    }
  }

  @Test
  fun `never reads the copy when there is no entry`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    runBlocking {
      prefs.edit { data -> listOf("u", "p", "c").forEach { data.remove(stringPreferencesKey("$SERVICE:$it")) } }
    }
    assertTrue(storage.hasTeeCopy(SERVICE))

    assertEquals(false, read())
  }

  @Test
  fun `rejects with the original error when the copy fails too`() {
    saveWithKeyIn(STRONGBOX)
    val originalKey = refuse(keys.getValue(SERVICE))
    val expected = rejection(read(teeCopy = null))
    originalKey.failOnUse = null
    settledRead()
    val before = prefs.snapshot()
    refuse(originalKey)
    copyKeys().single().failOnUse = { IllegalStateException("copy") }

    val actual = rejection(read())

    assertEquals(expected.code, actual.code)
    assertEquals(expected.error.message, actual.error.message)
    assertEquals(causes(expected.error), causes(actual.error))
    assertEquals(0, actual.error.suppressed.size)
    assertEquals(expected.diagnostics + ("teeCopyState" to "failed"), actual.diagnostics)
    assertEquals(before, prefs.snapshot())
    assertEquals(1, copyKeys().size)
  }

  // endregion

  // region Option

  @Test
  fun `without the option a read uses a stored copy but neither makes nor removes one`() {
    saveWithKeyIn(STRONGBOX)
    val before = prefs.snapshot()
    val result = read(teeCopy = null) as ReadableMap
    assertEquals(
      mapOf("service" to SERVICE, "username" to USERNAME, "password" to PASSWORD, "storage" to "KeystoreAESCBC"),
      result.toHashMap()
    )
    val originalKey = refuse(keys.getValue(SERVICE))
    assertFalse("teeCopyState" in rejection(read(teeCopy = null)).diagnostics)
    awaitKeeping()
    assertEquals(before, prefs.snapshot())
    assertEquals(setOf(SERVICE), keys.keys)

    originalKey.failOnUse = null
    settledRead()
    val withCopy = prefs.snapshot()
    val keysWithCopy = keys.toMap()
    newProcess()
    assertEquals(result.toHashMap(), (read(teeCopy = null) as ReadableMap).toHashMap())
    awaitKeeping()
    assertEquals(withCopy, prefs.snapshot())
    refuse(originalKey)
    assertRead(read(teeCopy = null), used = true, state = "valid", level = "STRONGBOX")
    awaitKeeping()
    assertEquals(withCopy, prefs.snapshot())
    assertEquals(keysWithCopy, keys.toMap())
  }

  @Test
  fun `switched off, a read of the entry removes the copy and its keys and makes none`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    FakeAndroidKeyStore.generate(TeeCopy.newKeyAlias(SERVICE), TEE)
    newProcess()

    assertRead(read(teeCopy = false), used = false, state = "pending", level = "STRONGBOX")
    awaitKeeping()
    assertNoCopy()

    newProcess()
    assertRead(read(teeCopy = false), used = false, state = "none", level = "STRONGBOX")
    awaitKeeping()
    assertNoCopy()
  }

  @Test
  fun `switched off, a read that falls back to the copy keeps it`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    val before = prefs.snapshot()
    val keysBefore = keys.toMap()
    refuse(keys.getValue(SERVICE))

    assertRead(read(teeCopy = false), used = true, state = "valid", level = "STRONGBOX")
    awaitKeeping()

    assertEquals(before, prefs.snapshot())
    assertEquals(keysBefore, keys.toMap())
  }

  @Test
  fun `switched off, a read of the entry keeps a copy this process has read`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    val before = prefs.snapshot()
    val keysBefore = keys.toMap()
    newProcess()
    val originalKey = refuse(keys.getValue(SERVICE))
    assertRead(read(teeCopy = false), used = true, state = "valid", level = "STRONGBOX")
    originalKey.failOnUse = null

    assertRead(read(teeCopy = false), used = false, state = "pending", level = "STRONGBOX")
    awaitKeeping()

    assertEquals(before, prefs.snapshot())
    assertEquals(keysBefore, keys.toMap())
    assertEquals(expectedStatus("valid", used = true), status())
  }

  @Test
  fun `switched off, a copy read while its removal waits is kept`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    val before = prefs.snapshot()
    val keysBefore = keys.toMap()
    newProcess()
    val keeping = ReflectionHelpers.getField<Mutex>(teeCopies, "keeping")
    runBlocking { keeping.lock() }

    assertRead(read(teeCopy = false), used = false, state = "pending", level = "STRONGBOX")
    val originalKey = refuse(keys.getValue(SERVICE))
    assertRead(read(teeCopy = false), used = true, state = "valid", level = "STRONGBOX")
    originalKey.failOnUse = null
    keeping.unlock()
    awaitKeeping()

    assertEquals(before, prefs.snapshot())
    assertEquals(keysBefore, keys.toMap())
    assertRead(read(teeCopy = false), used = false, state = "valid", level = "STRONGBOX")
  }

  @Test
  fun `switched off, a copy is kept when the entry stops decrypting before the copy is removed`() {
    val failures = mapOf<String, (FakeAndroidKeyStore.FakeKey) -> Unit>(
      "refused" to { key -> refuse(key) },
      "needs authentication" to { key -> key.failOnUse = { UserNotAuthenticatedException() } },
    )
    for ((name, fail) in failures) {
      saveWithKeyIn(STRONGBOX)
      settledRead()
      val before = prefs.snapshot()
      val keysBefore = keys.toMap()
      val originalKey = keys.getValue(SERVICE)
      val keeping = ReflectionHelpers.getField<TeeCopyCipher>(teeCopies, "keepingCipher")
      ReflectionHelpers.setField(teeCopies, "keepingCipher", object : TeeCopyCipher by keeping {
        override fun decryptCopy(alias: String, username: ByteArray, password: ByteArray) =
          keeping.decryptCopy(alias, username, password).also { fail(originalKey) }
      })
      newProcess()

      assertRead(read(teeCopy = false), used = false, state = "pending", level = "STRONGBOX")
      awaitKeeping()

      assertEquals(name, before, prefs.snapshot())
      assertEquals(name, keysBefore, keys.toMap())
      assertEquals(name, expectedStatus("valid", used = false), status())
      refuse(originalKey)
      assertRead(read(teeCopy = false), used = true, state = "valid", level = "STRONGBOX")
      ReflectionHelpers.setField(teeCopies, "keepingCipher", keeping)
      reset()
    }
  }

  @Test
  fun `switched off, a copy that does not decrypt to the entry is kept and checked again by the next process`() {
    val failures = mapOf<String, (TeeCopy) -> Unit>(
      "decrypts to something else" to { copy ->
        val cipher = ReflectionHelpers.getField<TeeCopyCipher>(teeCopies, "cipher")
        val other = cipher.encryptCopy(copy.keyAlias, USERNAME, "other")
        storage.storeTeeCopy(SERVICE, TeeCopy(other.username, other.password, copy.originalHash, copy.keyAlias))
      },
      "does not decrypt" to { copy -> refuse(keys.getValue(copy.keyAlias)) },
    )
    for ((name, fail) in failures) {
      saveWithKeyIn(STRONGBOX)
      settledRead()
      fail(storage.getTeeCopy(SERVICE)!!)
      val before = prefs.snapshot()
      val keysBefore = keys.toMap()

      repeat(2) {
        newProcess()
        assertRead(read(teeCopy = false), used = false, state = "pending", level = "STRONGBOX")
        awaitKeeping()
        assertRead(read(teeCopy = false), used = false, state = "failed", level = "STRONGBOX")

        assertEquals(name, before, prefs.snapshot())
        assertEquals(name, keysBefore, keys.toMap())
      }
      reset()
    }
  }

  @Test
  fun `switched off, a copy of an older entry is removed, and switched back on a new one is made`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()
    overwriteEntryBehindTheCopy("newer")
    newProcess()

    assertRead(read(teeCopy = false), used = false, state = "pending", level = "STRONGBOX", password = "newer")
    awaitKeeping()

    assertNoCopy()
    assertRead(settledRead(), used = false, state = "created", level = "STRONGBOX", password = "newer")
  }

  @Test
  fun `a value that is not a boolean counts as no option`() {
    saveWithKeyIn(STRONGBOX)
    for (value in listOf(null, "true")) {
      val result = call { module.getGenericPasswordForOptions(options(SERVICE, "teeCopy" to value), it) }

      assertFalse((result as ReadableMap).hasKey("teeCopyState"))
    }
  }

  @Test
  fun `the copy's key is not listed as a service`() {
    saveWithKeyIn(STRONGBOX)
    settledRead()

    call { module.getAllGenericPasswordServices(it) }

    assertEquals(listOf(SERVICE), ShadowArguments.nativeArray)
  }

  // endregion

  // region Status

  @Test
  fun `the status tells what this process's reads found, even while the Keystore hangs`() {
    saveWithKeyIn(STRONGBOX)
    assertEquals(null, status())

    val reached = CountDownLatch(1)
    val release = CountDownLatch(1)
    FakeAndroidKeyStore.onGenerated = { if (it.level == TEE) { reached.countDown(); release.await() } }
    read()
    assertTrue(reached.await(10, TimeUnit.SECONDS))
    assertEquals(expectedStatus("pending", used = false), status())
    release.countDown()
    awaitKeeping()
    assertEquals(expectedStatus("created", used = false), status())

    newProcess()
    settledRead()
    assertEquals(expectedStatus("valid", used = false), status())

    val originalKey = refuse(keys.getValue(SERVICE))
    read()
    assertEquals(expectedStatus("valid", used = true), status())

    originalKey.failOnUse = null
    read()
    assertEquals(expectedStatus("valid", used = true), status())

    refuse(originalKey)
    copyKeys().single().failOnUse = { IllegalStateException("copy") }
    rejection(read())
    assertEquals(expectedStatus("failed", used = true), status())
    assertEquals(null, status("other"))
  }

  // endregion

  private fun saveWithKeyIn(level: Int) {
    FakeAndroidKeyStore.generate(SERVICE, level)
    save(PASSWORD)
  }

  private fun save(password: String, service: String = SERVICE): Any? =
    call { module.setGenericPasswordForOptions(options(service), USERNAME, password, it) }

  private fun read(teeCopy: Boolean? = true, service: String = SERVICE): Any? {
    val options = if (teeCopy != null) options(service, "teeCopy" to teeCopy) else options(service)
    return call { module.getGenericPasswordForOptions(options, it) }
  }

  private fun reset(): Any? = call { module.resetGenericPasswordForOptions(options(SERVICE), it) }

  private fun status(service: String = SERVICE): Map<String, Any?>? =
    (call { module.getTeeCopyStatus(service, it) } as ReadableMap?)?.toHashMap()

  private fun expectedStatus(state: String, used: Boolean): Map<String, Any?> =
    mapOf("teeCopyState" to state, "usedTeeCopy" to used, "keySecurityLevel" to "STRONGBOX")

  private fun options(service: String, vararg extra: Pair<String, Any?>): ReadableMap =
    toJavaOnlyMap(
      mapOf(
        "service" to service,
        "authenticationPrompt" to JavaOnlyMap.of("title", "title", "cancel", "cancel"),
        *extra
      )
    )

  private fun refuse(key: FakeAndroidKeyStore.FakeKey): FakeAndroidKeyStore.FakeKey {
    key.failOnUse = { ProviderException(keystoreError(UNIMPLEMENTED, "refused")) }
    return key
  }

  /** What a version that knows nothing about copies would leave behind. */
  private fun overwriteEntryBehindTheCopy(password: String) {
    val copy = storage.getTeeCopy(SERVICE)!!
    save(password)
    FakeAndroidKeyStore.generate(copy.keyAlias, TEE)
    runBlocking {
      prefs.edit {
        it[stringPreferencesKey(PrefsStorageBase.getKeyForTeeCopyUsername(SERVICE))] = "AA=="
        it[stringPreferencesKey(PrefsStorageBase.getKeyForTeeCopyPassword(SERVICE))] = "AA=="
        it[stringPreferencesKey(PrefsStorageBase.getKeyForTeeCopyHash(SERVICE))] = copy.originalHash
        it[stringPreferencesKey(PrefsStorageBase.getKeyForTeeCopyKeyAlias(SERVICE))] = copy.keyAlias
      }
    }
  }

  private fun assertRead(
    result: Any?,
    used: Boolean? = null,
    state: String? = null,
    level: String? = null,
    password: String = PASSWORD,
    service: String = SERVICE
  ) {
    val credentials = result as? ReadableMap ?: throw AssertionError("The read failed: $result")
    assertEquals(service, credentials.getString("service"))
    assertEquals(USERNAME, credentials.getString("username"))
    assertEquals(password, credentials.getString("password"))
    val values = credentials.toHashMap()
    assertArrayEquals(
      arrayOf(used, state, level),
      arrayOf(values["usedTeeCopy"], values["teeCopyState"], values["keySecurityLevel"])
    )
  }

  private fun assertNoCopy() {
    assertFalse(storage.hasTeeCopy(SERVICE))
    assertEquals(emptyList<Any>(), copyKeys())
  }

  private fun copyKeys(): List<FakeAndroidKeyStore.FakeKey> =
    keys.values.filter { TeeCopy.isKeyAliasOf(SERVICE, it.alias) }

  /** Read once the background work of an earlier read, or of this one, is done. */
  private fun settledRead(): Any? {
    val first = read()
    if ((first as? ReadableMap)?.getString("teeCopyState") != "pending") return first
    awaitKeeping()
    return read()
  }

  private fun awaitKeeping() {
    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
    val work = { attempts.values + statuses.values.mapNotNull { ReflectionHelpers.getField<Any?>(it, "attempt") } }
    while (work().any { ReflectionHelpers.getField<String>(it, "state") == "pending" }) {
      assertTrue("The copy is still pending", System.nanoTime() < deadline)
      Thread.sleep(5)
    }
  }

  private fun newProcess() {
    attempts.clear()
    statuses.clear()
  }

  private fun rejection(result: Any?): Rejection =
    result as? Rejection ?: throw AssertionError("The call was not rejected")

  private fun causes(error: Throwable): List<Any?> =
    generateSequence(error) { it.cause }.map { it.javaClass to it.message }.toList()

  private class Rejection(val code: String, val error: Throwable, userInfo: Map<String, Any?>?) {
    @Suppress("UNCHECKED_CAST")
    val diagnostics = userInfo?.get("keychainDiagnostics") as? Map<String, Any?> ?: emptyMap()
  }

  /** Resolved value, or a [Rejection]. */
  private fun call(block: (Promise) -> Unit): Any? {
    val outcome = CompletableFuture<Any?>()
    ShadowArguments.nativeMap = null
    val promise = Proxy.newProxyInstance(javaClass.classLoader, arrayOf(Promise::class.java)) { _, method, args ->
      when (method.name) {
        "resolve" -> outcome.complete(args[0])
        "reject" -> outcome.complete(
          Rejection(
            args[0] as String,
            args.filterIsInstance<Throwable>().first(),
            ShadowArguments.nativeMap
          )
        )
      }
      null
    } as Promise
    block(promise)
    return outcome.get(30, TimeUnit.SECONDS)
  }

  /** Counts transactions and can fail them before anything is written. */
  private class CountingDataStore(private val store: DataStore<Preferences>) : DataStore<Preferences> {
    @Volatile var writes = 0
    @Volatile var failWrites = false

    override val data = store.data

    override suspend fun updateData(transform: suspend (Preferences) -> Preferences): Preferences {
      return store.updateData {
        val updated = transform(it)
        if (failWrites) throw IOException("disk full")
        writes++
        updated
      }
    }

    fun snapshot(): Map<Preferences.Key<*>, Any> = runBlocking { data.first().asMap() }
  }

  /** The native maps and arrays need JNI, so this keeps what they were made from. */
  @Implements(Arguments::class)
  object ShadowArguments {
    @Volatile var nativeMap: Map<String, Any?>? = null
    @Volatile var nativeArray: List<Any?>? = null

    @JvmStatic
    @Implementation
    fun createMap(): WritableMap = JavaOnlyMap()

    @JvmStatic
    @Implementation
    fun makeNativeMap(map: Map<String, Any?>): WritableNativeMap? {
      nativeMap = map
      return null
    }

    @JvmStatic
    @Implementation
    fun makeNativeArray(objects: Any): WritableNativeArray? {
      nativeArray = (objects as Array<*>).toList()
      return null
    }
  }

  private companion object {
    fun toJavaOnlyMap(map: Map<String, Any?>): JavaOnlyMap =
      JavaOnlyMap.of(*map.flatMap { listOf(it.key, it.value) }.toTypedArray())

    const val SERVICE = "service"
    const val USERNAME = "username"
    const val PASSWORD = "password"

    const val KEY_USER_NOT_AUTHENTICATED = -26
    const val SECURE_HW_COMMUNICATION_FAILED = -49
    const val UNIMPLEMENTED = -100
    const val LOCKED = 2
  }
}
