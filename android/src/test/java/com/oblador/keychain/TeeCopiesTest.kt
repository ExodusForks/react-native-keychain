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
import java.io.IOException
import java.lang.reflect.Proxy
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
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

    assertRead(read(), used = false, state = "created", level = "STRONGBOX")
    assertEquals(TEE, keys.getValue(COPY_ALIAS).level)

    val copyKey = keys.getValue(COPY_ALIAS)
    assertRead(read(), used = false, state = "valid", level = "STRONGBOX")
    assertSame(copyKey, keys.getValue(COPY_ALIAS))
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
    assertRead(read(), used = false, state = "created", level = "SECURE_HARDWARE")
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
      FakeAndroidKeyStore.regularLevel = level

      assertRead(read(), used = false, state = "failed", level = "STRONGBOX")
      assertNoCopy()
    }
  }

  @Test
  fun `a failed copy leaves the read alone and the next read tries again`() {
    saveWithKeyIn(STRONGBOX)
    FakeAndroidKeyStore.failOnGenerate = { ProviderException("no key") }
    assertRead(read(), used = false, state = "failed", level = "STRONGBOX")
    assertNoCopy()

    FakeAndroidKeyStore.failOnGenerate = null
    prefs.failWrites = true
    assertRead(read(), used = false, state = "failed", level = "STRONGBOX")
    assertFalse(storage.hasTeeCopy(SERVICE))

    prefs.failWrites = false
    assertRead(read(), used = false, state = "created", level = "STRONGBOX")
  }

  @Test
  fun `stores nothing before the copy has decrypted to the original`() {
    saveWithKeyIn(STRONGBOX)
    val entry = storage.getEncryptedEntry(SERVICE)!!
    val writes = prefs.writes
    val cipher = object : TeeCopyCipher {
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

    val result = runBlocking {
      TeeCopies(storage, cipher) { true }.read(SERVICE, entry, report) {
        DecryptionResult(USERNAME, PASSWORD)
      }
    }

    assertEquals(PASSWORD, result.password)
    assertEquals("failed", report.state)
    assertEquals(writes, prefs.writes)
    assertFalse(storage.hasTeeCopy(SERVICE))
  }

  // endregion

  // region Keep in step

  @Test
  fun `a copy of an older entry is ignored and removed by a successful read`() {
    saveWithKeyIn(STRONGBOX)
    read()
    overwriteEntryBehindTheCopy("newer")
    FakeAndroidKeyStore.failOnGenerate = { ProviderException("no key") }

    assertRead(read(), used = false, state = "failed", level = "STRONGBOX", password = "newer")
    assertNoCopy()

    FakeAndroidKeyStore.failOnGenerate = null
    assertRead(read(), used = false, state = "created", level = "STRONGBOX", password = "newer")
    refuse(keys.getValue(SERVICE))
    assertRead(read(), used = true, state = "valid", level = "STRONGBOX", password = "newer")
  }

  @Test
  fun `a copy of an older entry is neither used nor removed by a failed read`() {
    saveWithKeyIn(STRONGBOX)
    read()
    overwriteEntryBehindTheCopy("newer")
    refuse(keys.getValue(SERVICE))

    assertEquals("stale", rejection(read()).diagnostics["teeCopyState"])
    assertTrue(storage.hasTeeCopy(SERVICE))
  }

  @Test
  fun `the copy is not stored when the entry changed in the meantime`() {
    saveWithKeyIn(STRONGBOX)
    val before = TeeCopy.hashOf(storage.getEncryptedEntry(SERVICE)!!)
    save("newer")

    assertFalse(storage.storeTeeCopy(SERVICE, TeeCopy(byteArrayOf(1), byteArrayOf(2), before)))
    assertFalse(storage.hasTeeCopy(SERVICE))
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
    read()
    val before = prefs.snapshot()
    val writes = prefs.writes

    prefs.failWrites = true
    rejection(save("newer"))
    assertEquals(before, prefs.snapshot())
    assertTrue(COPY_ALIAS in keys)

    prefs.failWrites = false
    save("newer")
    assertEquals(writes + 1, prefs.writes)
    assertNoCopy()
    assertRead(read(teeCopy = false), password = "newer")
  }

  @Test
  fun `a save that fails to encrypt keeps the entry and the copy`() {
    saveWithKeyIn(STRONGBOX)
    read()
    val before = prefs.snapshot()
    val originalKey = refuse(keys.getValue(SERVICE))

    rejection(save("newer"))

    assertEquals(before, prefs.snapshot())
    assertSame(originalKey, keys.getValue(SERVICE))
    assertRead(read(), used = true, state = "valid", level = "STRONGBOX")
  }

  @Test
  fun `a reset removes the entry and the copy in one transaction before either key`() {
    saveWithKeyIn(STRONGBOX)
    read()
    val writes = prefs.writes
    val deleted = mutableListOf<String>()
    FakeAndroidKeyStore.onDelete = {
      assertTrue(prefs.snapshot().isEmpty())
      deleted += it
    }

    assertEquals(true, reset())

    assertEquals(writes + 1, prefs.writes)
    assertEquals(setOf(SERVICE, COPY_ALIAS), deleted.toSet())
    assertTrue(keys.isEmpty())
  }

  @Test
  fun `a reset that cannot write keeps the entry, the copy and both keys`() {
    saveWithKeyIn(STRONGBOX)
    read()
    val before = prefs.snapshot()
    prefs.failWrites = true

    rejection(reset())

    assertEquals(before, prefs.snapshot())
    assertEquals(setOf(SERVICE, COPY_ALIAS), keys.keys)
  }

  @Test
  fun `a reset that dies between the entries and the keys leaves nothing to read`() {
    saveWithKeyIn(STRONGBOX)
    read()

    storage.removeEntry(SERVICE)

    assertEquals(setOf(SERVICE, COPY_ALIAS), keys.keys)
    assertEquals(false, read())
    save("newer")
    refuse(keys.getValue(SERVICE))
    assertEquals("none", rejection(read()).diagnostics["teeCopyState"])
  }

  @Test
  fun `a copy key left behind before its copy was stored is replaced`() {
    saveWithKeyIn(STRONGBOX)
    val leftover = FakeAndroidKeyStore.generate(COPY_ALIAS, TEE)

    assertRead(read(), used = false, state = "created", level = "STRONGBOX")

    assertNotEquals(leftover, keys.getValue(COPY_ALIAS))
    refuse(keys.getValue(SERVICE))
    assertRead(read(), used = true, state = "valid", level = "STRONGBOX")
  }

  @Test
  fun `a copy whose key is gone is made again`() {
    saveWithKeyIn(STRONGBOX)
    read()
    keys.remove(COPY_ALIAS)

    assertRead(read(), used = false, state = "created", level = "STRONGBOX")
  }

  @Test
  fun `an ordinary entry under the copy's alias keeps its key`() {
    save("ordinary", service = COPY_ALIAS)
    saveWithKeyIn(STRONGBOX)

    assertRead(read(), used = false, state = "none", level = "STRONGBOX")
    reset()

    assertRead(read(teeCopy = false, service = COPY_ALIAS), password = "ordinary", service = COPY_ALIAS)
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
      read()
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
    read()
    refuse(keys.getValue(SERVICE))
    keys.getValue(COPY_ALIAS).failOnInfo = { ProviderException("no info") }

    assertRead(read(), used = true, state = "valid", level = "STRONGBOX")
  }

  @Test
  @Config(sdk = [30])
  fun `reads the copy before API 33 too`() {
    saveWithKeyIn(STRONGBOX)
    read()
    refuse(keys.getValue(SERVICE))

    assertRead(read(), used = true, state = "valid", level = "SECURE_HARDWARE")
  }

  @Test
  @Config(sdk = [30, 34])
  fun `never reads the copy when the user has to authenticate or the read was cancelled`() {
    saveWithKeyIn(STRONGBOX)
    read()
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
    read()
    runBlocking {
      prefs.edit { data -> listOf("u", "p", "c").forEach { data.remove(stringPreferencesKey("$SERVICE:$it")) } }
    }
    assertTrue(storage.hasTeeCopy(SERVICE))

    assertEquals(false, read())
  }

  @Test
  fun `rejects with the original error when the copy fails too`() {
    saveWithKeyIn(STRONGBOX)
    read()
    val before = prefs.snapshot()
    refuse(keys.getValue(SERVICE))
    val expected = rejection(read(teeCopy = false))
    keys.getValue(COPY_ALIAS).failOnUse = { IllegalStateException("copy") }

    val actual = rejection(read())

    assertEquals(expected.code, actual.code)
    assertEquals(expected.error.message, actual.error.message)
    assertEquals(causes(expected.error), causes(actual.error))
    assertEquals(0, actual.error.suppressed.size)
    assertEquals(expected.diagnostics + ("teeCopyState" to "failed"), actual.diagnostics)
    assertEquals(before, prefs.snapshot())
    assertEquals(setOf(SERVICE, COPY_ALIAS), keys.keys)
  }

  // endregion

  // region Option off

  @Test
  fun `without the option a read neither makes, uses nor removes a copy`() {
    saveWithKeyIn(STRONGBOX)
    val before = prefs.snapshot()
    val result = read(teeCopy = false) as ReadableMap
    assertEquals(
      mapOf("service" to SERVICE, "username" to USERNAME, "password" to PASSWORD, "storage" to "KeystoreAESCBC"),
      result.toHashMap()
    )
    assertEquals(before, prefs.snapshot())
    assertEquals(setOf(SERVICE), keys.keys)

    read()
    val withCopy = prefs.snapshot()
    refuse(keys.getValue(SERVICE))
    assertFalse("teeCopyState" in rejection(read(teeCopy = false)).diagnostics)
    assertEquals(withCopy, prefs.snapshot())
  }

  @Test
  fun `a value that is not a boolean leaves the option off`() {
    saveWithKeyIn(STRONGBOX)
    for (value in listOf(null, "true")) {
      val result = call { module.getGenericPasswordForOptions(options(SERVICE, "teeCopy" to value), it) }

      assertFalse((result as ReadableMap).hasKey("teeCopyState"))
    }
  }

  @Test
  fun `the copy's key is not listed as a service`() {
    saveWithKeyIn(STRONGBOX)
    read()

    call { module.getAllGenericPasswordServices(it) }

    assertEquals(listOf(SERVICE), ShadowArguments.nativeArray)
  }

  // endregion

  private fun saveWithKeyIn(level: Int) {
    FakeAndroidKeyStore.generate(SERVICE, level)
    save(PASSWORD)
  }

  private fun save(password: String, service: String = SERVICE): Any? =
    call { module.setGenericPasswordForOptions(options(service), USERNAME, password, it) }

  private fun read(teeCopy: Boolean = true, service: String = SERVICE): Any? {
    val options = if (teeCopy) options(service, "teeCopy" to true) else options(service)
    return call { module.getGenericPasswordForOptions(options, it) }
  }

  private fun reset(): Any? = call { module.resetGenericPasswordForOptions(options(SERVICE), it) }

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
    FakeAndroidKeyStore.generate(COPY_ALIAS, TEE)
    runBlocking {
      prefs.edit {
        it[stringPreferencesKey(PrefsStorageBase.getKeyForTeeCopyUsername(SERVICE))] = "AA=="
        it[stringPreferencesKey(PrefsStorageBase.getKeyForTeeCopyPassword(SERVICE))] = "AA=="
        it[stringPreferencesKey(PrefsStorageBase.getKeyForTeeCopyHash(SERVICE))] = copy.originalHash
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
    assertFalse(COPY_ALIAS in keys)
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
    const val COPY_ALIAS = "RN_KEYCHAIN_TEE_COPY:service"
    const val USERNAME = "username"
    const val PASSWORD = "password"

    const val KEY_USER_NOT_AUTHENTICATED = -26
    const val SECURE_HW_COMMUNICATION_FAILED = -49
    const val UNIMPLEMENTED = -100
    const val LOCKED = 2
  }
}
