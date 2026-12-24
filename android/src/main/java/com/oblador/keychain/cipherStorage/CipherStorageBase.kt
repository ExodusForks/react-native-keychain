package com.oblador.keychain.cipherStorage

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Log
import androidx.annotation.RequiresApi
import androidx.annotation.VisibleForTesting
import com.oblador.keychain.SecurityLevel
import com.oblador.keychain.cipherStorage.CipherStorageBase.DecryptBytesHandler
import com.oblador.keychain.cipherStorage.CipherStorageBase.EncryptStringHandler
import com.oblador.keychain.exceptions.CryptoFailedException
import com.oblador.keychain.exceptions.KeyStoreAccessException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.Charset
import java.security.GeneralSecurityException
import java.security.Key
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.NoSuchAlgorithmException
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.CipherInputStream
import javax.crypto.CipherOutputStream
import javax.crypto.NoSuchPaddingException


@Suppress("unused", "MemberVisibilityCanBePrivate", "UnusedReturnValue")
abstract class CipherStorageBase(
  protected val applicationContext: Context,
  private val useStrongBox: Boolean = true
) : CipherStorage {
  // region Constants
  /** Logging tag. */
  protected val LOG_TAG = CipherStorageBase::class.java.simpleName

  /** Default key storage type/name. */
  companion object {
    const val KEYSTORE_TYPE = "AndroidKeyStore"

    /** Key used for testing storage capabilities. */
    const val TEST_KEY_ALIAS = "$KEYSTORE_TYPE#supportsSecureHardware"

    /** Size of hash calculation buffer. Default: 4Kb. */
    private const val BUFFER_SIZE = 4 * 1024

    /** Default size of read/write operation buffer. Default: 16Kb. */
    private const val BUFFER_READ_WRITE_SIZE = 4 * BUFFER_SIZE

    /** Default charset encoding. */
    val UTF8: Charset = Charset.forName("UTF-8")

    /** [CipherStorage.KeyDescription.securityLevel] of a key that exists but can't be loaded. */
    const val KEY_UNREADABLE = "UNREADABLE"

    /** Retries of a Keystore operation that failed with a transient or system error. */
    private const val MAX_KEYSTORE_RETRIES = 2

    /** Wait before each retry, multiplied by the attempt number. */
    private const val KEYSTORE_RETRY_DELAY_MS = 100L

    /** Enough to reach the Keystore's error under the library's own wrappers. */
    private const val MAX_RETRIABLE_CAUSE_DEPTH = 8

    /** Convert provided service name to safe not-null/not-empty value. */
    fun getDefaultAliasIfEmpty(service: String?, fallback: String): String {
      return if (service.isNullOrEmpty()) fallback else service
    }

    /**
     * Copy input stream to output.
     *
     * @param input instance of input stream.
     * @param output instance of output stream.
     * @throws IOException read/write operation failure.
     */
    @Throws(IOException::class)
    fun copy(input: InputStream, output: OutputStream) {
      val buf = ByteArray(BUFFER_READ_WRITE_SIZE)
      var len: Int
      while (input.read(buf).also { len = it } > 0) {
        output.write(buf, 0, len)
      }
    }
  }

  // endregion

  // region Members
  /** Guard object for [isSupportsSecureHardware] field. */
  protected val _sync = Any()

  /** Whether new keys may go to the StrongBox chip: the app allows it and the phone has one. */
  protected val isStrongboxAvailable: Boolean by lazy {
    if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      applicationContext.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
    } else {
      false
    }
  }

  /** Try to resolve it only once and cache result for all future calls. */
  @Transient
  protected var isSupportsSecureHardware: AtomicBoolean? = null

  /** Get cached instance of cipher. Get instance operation is slow. */
  @Transient
  protected var cachedCipher: Cipher? = null

  /** Cached instance of the Keystore. */
  @Transient
  protected var cachedKeyStore: KeyStore? = null

  // region Overrides

  /** Hardware supports keystore operations. */
  override fun securityLevel(): SecurityLevel {
    return SecurityLevel.SECURE_HARDWARE
  }

  /**
   * The higher value means better capabilities. Range: [19..1129]. Formula: `1000 *
   * isBiometrySupported() + 100 * isSecureHardware() + minSupportedApiLevel()`
   */
  override fun getCapabilityLevel(): Int {
    // max: 1000 + 100 + 29 == 1129
    // min: 0000 + 000 + 19 == 0019

    return (1000 * if (isBiometrySupported()) 1 else 0) + (getMinSupportedApiLevel())
  }

  /** Try device capabilities by creating temporary key in keystore. */
  override fun supportsSecureHardware(): Boolean {
    if (isSupportsSecureHardware != null) return isSupportsSecureHardware!!.get()

    synchronized(_sync) {
      // double check pattern in use
      if (isSupportsSecureHardware != null) return isSupportsSecureHardware!!.get()

      isSupportsSecureHardware = AtomicBoolean(false)

      var sdk: SelfDestroyKey? = null

      try {
        sdk = SelfDestroyKey(TEST_KEY_ALIAS)
        val newValue = validateKeySecurityLevel(SecurityLevel.SECURE_HARDWARE, sdk.key)
        isSupportsSecureHardware!!.set(newValue)
      } catch (ignored: Throwable) {
      } finally {
        sdk?.close()
      }
    }

    return isSupportsSecureHardware!!.get()
  }

  /** {@inheritDoc} */
  override fun getDefaultAliasServiceName(): String {
    return getCipherStorageName()
  }

  /** Remove key with provided name from security storage. */
  override fun removeKey(alias: String) {
    val safeAlias = getDefaultAliasIfEmpty(alias, getDefaultAliasServiceName())
    val ks = getKeyStoreAndLoad()

    try {
      ks.deleteEntry(safeAlias)
    } catch (ignored: GeneralSecurityException) {
      /* only one exception can be raised by code: 'KeyStore is not loaded' */
    }
  }

  override fun getAllKeys(): Set<String> {
    val ks = getKeyStoreAndLoad()
    try {
      val aliases = ks.aliases()
      return HashSet(Collections.list(aliases))
    } catch (e: KeyStoreException) {
      throw KeyStoreAccessException("Error accessing aliases in keystore $ks", e)
    }
  }

  override fun describeKey(alias: String): CipherStorage.KeyDescription {
    val safeAlias = getDefaultAliasIfEmpty(alias, getDefaultAliasServiceName())

    return try {
      val keyStore = getKeyStoreAndLoad()
      val key = try {
        keyStore.getKey(safeAlias, null) ?: return CipherStorage.KeyDescription(exists = false)
      } catch (ignored: Throwable) {
        // A key that exists but won't load points at a corrupted key rather than a missing one
        return CipherStorage.KeyDescription(
          exists = true,
          securityLevel = KEY_UNREADABLE,
          createdAt = keyCreationTime(keyStore, safeAlias)
        )
      }

      val keyInfo = try {
        getKeyInfo(key)
      } catch (ignored: Throwable) {
        null
      }
      CipherStorage.KeyDescription(
        exists = true,
        securityLevel = keyInfo?.let { describeSecurityLevel(it) } ?: KEY_UNREADABLE,
        createdAt = keyCreationTime(keyStore, safeAlias),
        userAuthenticationRequired = keyInfo?.isUserAuthenticationRequired
      )
    } catch (ignored: Throwable) {
      CipherStorage.KeyDescription(exists = null)
    }
  }

  private fun keyCreationTime(keyStore: KeyStore, alias: String): Long? {
    return try {
      keyStore.getCreationDate(alias)?.time
    } catch (ignored: Throwable) {
      null
    }
  }

  // endregion

  // region Abstract methods

  /** Get encryption algorithm specification builder instance. */
  @Throws(GeneralSecurityException::class)
  protected abstract fun getKeyGenSpecBuilder(alias: String): KeyGenParameterSpec.Builder

  @Throws(GeneralSecurityException::class)
  protected abstract fun getKeyGenSpecBuilder(
    alias: String,
    isForTesting: Boolean
  ): KeyGenParameterSpec.Builder

  /** Get information about provided key. */
  @Throws(GeneralSecurityException::class)
  protected abstract fun getKeyInfo(key: Key): KeyInfo

  /** Try to generate key from provided specification. */
  @Throws(GeneralSecurityException::class)
  protected abstract fun generateKey(spec: KeyGenParameterSpec): Key

  /** Get name of the required encryption algorithm. */
  protected abstract fun getEncryptionAlgorithm(): String

  /** Get transformation algorithm for encrypt/decrypt operations. */
  protected abstract fun getEncryptionTransformation(): String

  // endregion

  // region Implementation

  /** Get cipher instance and cache it for any next call. */
  @Throws(NoSuchAlgorithmException::class, NoSuchPaddingException::class)
  fun getCachedInstance(): Cipher {
    if (cachedCipher == null) {
      synchronized(this) {
        if (cachedCipher == null) {
          cachedCipher = Cipher.getInstance(getEncryptionTransformation())
        }
      }
    }
    return cachedCipher!!
  }

  /** Check requirements to the security level. */
  @Throws(CryptoFailedException::class)
  protected fun throwIfInsufficientLevel(level: SecurityLevel) {
    if (!securityLevel().satisfiesSafetyThreshold(level)) {
      throw CryptoFailedException(
        "Insufficient security level (wants $level; got ${securityLevel()})"
      )
    }
  }

  /** Extract existing key or generate a new one. In case of problems raise exception. */
  @Throws(GeneralSecurityException::class)
  protected fun extractGeneratedKey(
    safeAlias: String,
    level: SecurityLevel,
    retries: AtomicInteger,
    mayReplaceKey: Boolean = true
  ): Key {
    val keyStore = getKeyStoreAndLoad()
    val existing = keyStore.getKey(safeAlias, null)
    if (existing == null) {
      generateKeyAndStoreUnderAlias(safeAlias, level)
    } else if (!isKeyAlgorithmSupported(existing, getEncryptionAlgorithm())) {
      if (!mayReplaceKey) {
        throw CryptoFailedException(
          "Key for alias $safeAlias does not fit ${getEncryptionTransformation()} and a stored entry still depends on it"
        )
      }
      Log.w(
        LOG_TAG,
        "Incompatible key found for alias: $safeAlias. Expected cipher: ${getEncryptionTransformation()}. " +
          "This can happen if you try to overwrite credentials that were previously saved with a different encryption algorithm."
      )
      keyStore.deleteEntry(safeAlias)
      generateKeyAndStoreUnderAlias(safeAlias, level)
    }

    // Attempt to retrieve the key. A one-off read error must not delete it: the key may still be
    // the only one that decrypts the entry already stored under this alias
    return extractExistingKey(safeAlias, retries)
  }

  /**
   * Encrypt with the key for a write. When no stored entry depends on that key and the Keystore
   * refuses it, replace it once with a key outside StrongBox and encrypt again.
   */
  protected fun encryptWithWriteKey(
    safeAlias: String,
    level: SecurityLevel,
    retries: AtomicInteger,
    mayReplaceKey: Boolean,
    encrypt: (Key) -> CipherStorage.EncryptionResult
  ): CipherStorage.EncryptionResult {
    try {
      return withKeystoreRetries { encrypt(extractGeneratedKey(safeAlias, level, retries, mayReplaceKey)) }
    } catch (fail: Throwable) {
      if (!mayReplaceKey || !isKeystoreRefusal(fail)) throw fail
      Log.w(LOG_TAG, "Keystore refused the unused key for alias: $safeAlias, replacing it outside StrongBox", fail)
      try {
        replaceKeyOutsideStrongBox(safeAlias, level)
        return withKeystoreRetries { encrypt(extractExistingKey(safeAlias, AtomicInteger(1))) }
      } catch (again: Throwable) {
        again.addSuppressed(fail)
        throw again
      }
    }
  }

  private fun isKeystoreRefusal(fail: Throwable): Boolean {
    var current: Throwable? = fail
    var depth = 0
    while (current != null && depth < MAX_RETRIABLE_CAUSE_DEPTH) {
      if (current is GeneralSecurityException || current is ProviderException) return true
      current = current.cause
      depth++
    }
    return false
  }

  private fun replaceKeyOutsideStrongBox(safeAlias: String, level: SecurityLevel) {
    val keyStore = getKeyStoreAndLoad()
    try {
      if (keyStore.containsAlias(safeAlias)) keyStore.deleteEntry(safeAlias)
    } catch (fail: KeyStoreException) {
      Log.w(LOG_TAG, "Could not delete the refused key for alias: $safeAlias, generating over it", fail)
    }
    generateKeyAndStoreUnderAlias(safeAlias, level, allowStrongBox = false)
  }

  /**
   * Run a Keystore operation again when the system reports its failure as transient or as a
   * system error (API 33 and later). Any other failure propagates unchanged.
   */
  protected fun <T> withKeystoreRetries(block: () -> T): T {
    var attempt = 0
    while (true) {
      try {
        return block()
      } catch (fail: Throwable) {
        if (attempt >= MAX_KEYSTORE_RETRIES || !isRetriableKeystoreFailure(fail)) throw fail
        attempt++
        Log.w(LOG_TAG, "Retriable Keystore failure, retrying ($attempt/$MAX_KEYSTORE_RETRIES)", fail)
        Thread.sleep(KEYSTORE_RETRY_DELAY_MS * attempt)
      }
    }
  }

  private fun isRetriableKeystoreFailure(error: Throwable): Boolean {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
    return hasRetriableKeystoreCause(error)
  }

  @RequiresApi(Build.VERSION_CODES.TIRAMISU)
  private fun hasRetriableKeystoreCause(error: Throwable): Boolean {
    var current: Throwable? = error
    var depth = 0
    while (current != null && depth < MAX_RETRIABLE_CAUSE_DEPTH) {
      if (current is android.security.KeyStoreException &&
        (current.isTransientFailure || current.isSystemError)
      ) {
        return true
      }
      current = current.cause
      depth++
    }
    return false
  }

  /**
   * Get the existing key for decryption. Unlike [extractGeneratedKey] it never generates or
   * deletes a key: stored data decrypts only with the key that wrote it, so replacing that key
   * on a failed read would make the stored secret permanently unreadable.
   */
  @Throws(GeneralSecurityException::class)
  protected fun extractExistingKey(safeAlias: String, retries: AtomicInteger): Key {
    while (true) {
      val keyStore = getKeyStoreAndLoad()
      try {
        return keyStore.getKey(safeAlias, null)
          ?: throw KeyStoreAccessException("No key found for alias: $safeAlias")
      } catch (ex: UnrecoverableKeyException) {
        if (retries.getAndDecrement() <= 0) throw ex
        Log.w(LOG_TAG, "Unrecoverable key for alias: $safeAlias, retrying without deleting it", ex)
      }
    }
  }

  /** Verify that provided key satisfy minimal needed level. */
  @Throws(GeneralSecurityException::class)
  protected fun validateKeySecurityLevel(level: SecurityLevel, key: Key): Boolean {
    return getSecurityLevel(key).satisfiesSafetyThreshold(level)
  }

  /** Get the supported level of security for provided Key instance. */
  @Throws(GeneralSecurityException::class)
  protected fun getSecurityLevel(key: Key): SecurityLevel {
    val keyInfo = getKeyInfo(key)

    // lower API23 we don't have any hardware support
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
      val insideSecureHardware = keyInfo.isInsideSecureHardware

      if (insideSecureHardware) {
        return SecurityLevel.SECURE_HARDWARE
      }
    }

    return SecurityLevel.SECURE_SOFTWARE
  }

  /** Load key store. */
  @Throws(KeyStoreAccessException::class)
  fun getKeyStoreAndLoad(): KeyStore {
    if (cachedKeyStore == null) {
      synchronized(this) {
        if (cachedKeyStore == null) {
          // initialize instance
          try {
            val keyStore = KeyStore.getInstance(KEYSTORE_TYPE)
            keyStore.load(null)
            cachedKeyStore = keyStore
          } catch (fail: Throwable) {
            throw KeyStoreAccessException("Could not access Keystore", fail)
          }
        }
      }
    }
    return cachedKeyStore!!
  }

  /** Default encryption with cipher without initialization vector. */
  @Throws(IOException::class, GeneralSecurityException::class)
  open fun encryptString(key: Key, value: String): ByteArray {
    return encryptString(key, value, Defaults.encrypt)
  }

  /** Default decryption with cipher without initialization vector. */
  @Throws(IOException::class, GeneralSecurityException::class)
  open fun decryptBytes(key: Key, bytes: ByteArray): String {
    return decryptBytes(key, bytes, Defaults.decrypt)
  }

  /** Encrypt provided string value. */
  @Throws(IOException::class, GeneralSecurityException::class)
  protected fun encryptString(key: Key, value: String, handler: EncryptStringHandler?): ByteArray {
    val cipher = getCachedInstance()
    try {
      ByteArrayOutputStream().use { output ->
        if (handler != null) {
          handler.initialize(cipher, key, output)
          output.flush()
        }

        CipherOutputStream(output, cipher).use { encrypt -> encrypt.write(value.toByteArray(UTF8)) }

        return output.toByteArray()
      }
    } catch (fail: Throwable) {
      Log.e(LOG_TAG, fail.message, fail)
      throw fail
    }
  }

  /** Decrypt provided bytes to a string. */
  @SuppressLint("NewApi")
  @Throws(GeneralSecurityException::class, IOException::class)
  protected open fun decryptBytes(
    key: Key,
    bytes: ByteArray,
    handler: DecryptBytesHandler?
  ): String {
    val cipher = getCachedInstance()
    try {
      ByteArrayInputStream(bytes).use { input ->
        ByteArrayOutputStream().use { output ->
          handler?.initialize(cipher, key, input)

          try {
            val decrypted = cipher.doFinal(input.readBytes())
            output.write(decrypted)
          } catch (e: Exception) {
            when {
              e is UserNotAuthenticatedException -> throw e
              e.cause is android.security.KeyStoreException &&
                e.cause?.message?.contains("Key user not authenticated") == true -> {
                throw UserNotAuthenticatedException()
              }
              else -> throw e
            }
          }

          return String(output.toByteArray(), UTF8)
        }
      }
    } catch (fail: Throwable) {
      Log.w(LOG_TAG, fail.message, fail)
      throw fail
    }
  }

  /** Get the most secured keystore */
  @Throws(GeneralSecurityException::class)
  fun generateKeyAndStoreUnderAlias(alias: String, requiredLevel: SecurityLevel, allowStrongBox: Boolean = true) {
    // Firstly, try to generate the key as safe as possible (strongbox).
    // see https://developer.android.com/training/articles/keystore#HardwareSecurityModule

    var secretKey: Key? = null

    if (allowStrongBox && isStrongboxAvailable) {
      try {
        secretKey = tryGenerateStrongBoxSecurityKey(alias)
      } catch (ex: GeneralSecurityException) {
        Log.w(LOG_TAG, "StrongBox security storage is not available.", ex)
      } catch (ex: ProviderException) {
        Log.w(LOG_TAG, "StrongBox security storage is not available.", ex)
      }
    }

    // If that is not possible, we generate the key in a regular way
    // (it still might be generated in hardware, but not in StrongBox)
    if (secretKey == null || !isStrongboxAvailable) {
      try {
        secretKey = tryGenerateRegularSecurityKey(alias)
      } catch (fail: GeneralSecurityException) {
        Log.e(LOG_TAG, "Regular security storage is not available.", fail)
        throw fail
      }
    }

    if (!validateKeySecurityLevel(requiredLevel, secretKey!!)) {
      throw CryptoFailedException("Cannot generate keys with required security guarantees")
    }
  }

  @Throws(GeneralSecurityException::class)
  protected fun isKeyAlgorithmSupported(
    key: Key,
    expectedAlgorithm: String
  ): Boolean {
    if (!key.algorithm.equals(expectedAlgorithm, ignoreCase = true)) {
      return false
    }

    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
      return false
    }

    // A failure to read the key's info propagates instead of returning false: false makes the
    // caller delete the key, and a one-off Keystore error says nothing about the key itself
    val keyInfo = getKeyInfo(key)
    val blockModes = keyInfo.blockModes
    if(keyInfo.isUserAuthenticationRequired != isBiometrySupported()){
      return false
    }
    val expectedBlockMode = getEncryptionTransformation()
      .split("/")[1] // Split "AES/GCM/NoPadding" and get "GCM"
    return blockModes.any { mode ->
      mode.equals(expectedBlockMode, ignoreCase = true)
    }
  }

  /** Name where the key lives, so error reports can tell StrongBox keys from TEE ones. */
  @Suppress("DEPRECATION") // isInsideSecureHardware is the only signal before API 31
  private fun describeSecurityLevel(keyInfo: KeyInfo): String {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
      return if (keyInfo.isInsideSecureHardware) "SECURE_HARDWARE" else "SOFTWARE"
    }

    return when (keyInfo.securityLevel) {
      KeyProperties.SECURITY_LEVEL_STRONGBOX -> "STRONGBOX"
      KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TRUSTED_ENVIRONMENT"
      KeyProperties.SECURITY_LEVEL_SOFTWARE -> "SOFTWARE"
      KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "UNKNOWN_SECURE"
      else -> "UNKNOWN"
    }
  }

  /** Try to get secured keystore instance. */
  @Throws(GeneralSecurityException::class)
  protected fun tryGenerateRegularSecurityKey(alias: String): Key {
    return tryGenerateRegularSecurityKey(alias, false)
  }

  @Throws(GeneralSecurityException::class)
  protected fun tryGenerateRegularSecurityKey(alias: String, isForTesting: Boolean): Key {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
      throw KeyStoreAccessException(
        "Regular security keystore is not supported for old API${Build.VERSION.SDK_INT}."
      )
    }

    val specification = getKeyGenSpecBuilder(alias, isForTesting).build()
    return generateKey(specification)
  }

  /** Try to get strong secured keystore instance. (StrongBox security chip) */
  @Throws(GeneralSecurityException::class)
  protected fun tryGenerateStrongBoxSecurityKey(alias: String): Key {
    return tryGenerateStrongBoxSecurityKey(alias, false)
  }

  @Throws(GeneralSecurityException::class)
  protected fun tryGenerateStrongBoxSecurityKey(alias: String, isForTesting: Boolean): Key {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
      throw KeyStoreAccessException(
        "Strong box security keystore is not supported for old API${Build.VERSION.SDK_INT}."
      )
    }

    val specification = getKeyGenSpecBuilder(alias, isForTesting).setIsStrongBoxBacked(true).build()
    return generateKey(specification)
  }

  // endregion

  // region Testing

  /** Override internal cipher instance cache. */
  @VisibleForTesting
  fun setCipher(cipher: Cipher): CipherStorageBase {
    cachedCipher = cipher
    return this
  }

  /** Override the keystore instance cache. */
  @VisibleForTesting
  fun setKeyStore(keystore: KeyStore): CipherStorageBase {
    cachedKeyStore = keystore
    return this
  }

  // endregion

  // region Nested declarations

  /** Generic cipher initialization. */
  object Defaults {
    val encrypt = EncryptStringHandler { cipher, key, output ->
      cipher.init(Cipher.ENCRYPT_MODE, key)
    }
    val decrypt = DecryptBytesHandler { cipher, key, input ->
      cipher.init(Cipher.DECRYPT_MODE, key)
    }
  }

  /** Handler for storing cipher configuration in output stream. */
  fun interface EncryptStringHandler {
    @Throws(GeneralSecurityException::class, IOException::class)
    fun initialize(cipher: Cipher, key: Key, output: OutputStream)
  }

  /** Handler for configuring cipher by initialization data from input stream. */
  fun interface DecryptBytesHandler {
    @Throws(GeneralSecurityException::class, IOException::class)
    fun initialize(cipher: Cipher, key: Key, input: InputStream)
  }

  /** Auto remove keystore key. */
  inner class SelfDestroyKey(val name: String, val key: Key) : Closeable {

    @Throws(GeneralSecurityException::class)
    constructor(name: String) : this(name, tryGenerateRegularSecurityKey(name, true))

    override fun close() {
      try {
        removeKey(name)
      } catch (ex: KeyStoreAccessException) {
        Log.w(LOG_TAG, "AutoClose remove key failed. Error: ${ex.message}", ex)
      }
    }
  }
  // endregion
}
