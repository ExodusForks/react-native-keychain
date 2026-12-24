package com.oblador.keychain

import android.os.Build
import android.security.KeyStoreException
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.io.InputStream
import java.io.OutputStream
import java.security.Key
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.SecureRandom
import java.security.Security
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.KeySpec
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.KeyGeneratorSpi
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactorySpi
import org.robolectric.shadow.api.Shadow
import org.robolectric.util.ReflectionHelpers
import org.robolectric.util.ReflectionHelpers.ClassParameter

/** In-memory `AndroidKeyStore` provider whose keys can be made to fail. */
object FakeAndroidKeyStore {
  class FakeKey(val alias: String, val level: Int, private val bytes: ByteArray) : SecretKey {
    var userAuthenticationRequired = false
    var listed = true
    var failOnLoad: (() -> Throwable)? = null
    var failOnUse: (() -> Throwable)? = null
    var failOnInfo: (() -> Throwable)? = null

    private var uses = 0
    private var onUse: (Int) -> Unit = {}

    fun afterUses(count: Int, block: () -> Unit) {
      val start = uses
      onUse = { if (it == start + count) block() }
    }

    override fun getAlgorithm() = "AES"

    override fun getFormat() = "RAW"

    override fun getEncoded(): ByteArray {
      failOnUse?.let { throw it() }
      onUse(++uses)
      return bytes.clone()
    }
  }

  const val STRONGBOX = KeyProperties.SECURITY_LEVEL_STRONGBOX
  const val TEE = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
  const val SOFTWARE = KeyProperties.SECURITY_LEVEL_SOFTWARE

  val keys: MutableMap<String, FakeKey> = ConcurrentHashMap()

  /** Level of keys generated without asking for StrongBox. */
  var regularLevel = TEE
  var failOnGenerate: (() -> Throwable)? = null
  var onGenerated: (FakeKey) -> Unit = {}
  var onDelete: (String) -> Unit = {}

  fun install() {
    keys.clear()
    regularLevel = TEE
    failOnGenerate = null
    onGenerated = {}
    onDelete = {}
    Security.removeProvider("AndroidKeyStore")
    Security.addProvider(FakeProvider())
  }

  fun generate(alias: String, level: Int): FakeKey {
    val key = FakeKey(alias, level, ByteArray(32).also { SecureRandom().nextBytes(it) })
    keys[alias] = key
    return key
  }

  fun keystoreError(code: Int, message: String): KeyStoreException =
    ReflectionHelpers.callConstructor(
      KeyStoreException::class.java,
      ClassParameter.from(Int::class.javaPrimitiveType, code),
      ClassParameter.from(String::class.java, message)
    )

  class FakeProvider : Provider("AndroidKeyStore", 1.0, "") {
    init {
      put("KeyStore.AndroidKeyStore", FakeKeyStoreSpi::class.java.name)
      put("KeyGenerator.AES", FakeKeyGeneratorSpi::class.java.name)
      put("SecretKeyFactory.AES", FakeSecretKeyFactorySpi::class.java.name)
    }
  }

  class FakeKeyGeneratorSpi : KeyGeneratorSpi() {
    private lateinit var spec: KeyGenParameterSpec

    override fun engineInit(params: AlgorithmParameterSpec, random: SecureRandom?) {
      spec = params as KeyGenParameterSpec
    }

    override fun engineInit(random: SecureRandom?) = throw UnsupportedOperationException()

    override fun engineInit(keysize: Int, random: SecureRandom?) = throw UnsupportedOperationException()

    override fun engineGenerateKey(): SecretKey {
      failOnGenerate?.let { throw it() }
      return generate(spec.keystoreAlias, if (spec.isStrongBoxBacked) STRONGBOX else regularLevel)
        .also { onGenerated(it) }
    }
  }

  class FakeSecretKeyFactorySpi : SecretKeyFactorySpi() {
    override fun engineGetKeySpec(key: SecretKey, keySpec: Class<*>): KeySpec {
      key as FakeKey
      key.failOnInfo?.let { throw it() }
      val info = Shadow.newInstanceOf(KeyInfo::class.java)
      ReflectionHelpers.setField(info, "mInsideSecureHardware", key.level != SOFTWARE)
      ReflectionHelpers.setField(info, "mUserAuthenticationRequired", key.userAuthenticationRequired)
      ReflectionHelpers.setField(info, "mBlockModes", arrayOf(KeyProperties.BLOCK_MODE_CBC))
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        ReflectionHelpers.setField(info, "mSecurityLevel", key.level)
      }
      return info
    }

    override fun engineGenerateSecret(keySpec: KeySpec) = throw UnsupportedOperationException()

    override fun engineTranslateKey(key: SecretKey) = throw UnsupportedOperationException()
  }

  class FakeKeyStoreSpi : KeyStoreSpi() {
    override fun engineGetKey(alias: String, password: CharArray?): Key? {
      val key = keys[alias]
      key?.failOnLoad?.let { throw it() }
      return key
    }

    override fun engineDeleteEntry(alias: String) {
      onDelete(alias)
      keys.remove(alias)
    }

    override fun engineAliases(): Enumeration<String> =
      Collections.enumeration(keys.values.filter { it.listed }.map { it.alias })

    override fun engineContainsAlias(alias: String) = keys.containsKey(alias)

    override fun engineGetCreationDate(alias: String) = Date(0)

    override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit

    override fun engineSize() = keys.size

    override fun engineIsKeyEntry(alias: String) = keys.containsKey(alias)

    override fun engineIsCertificateEntry(alias: String) = false

    override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null

    override fun engineGetCertificate(alias: String): Certificate? = null

    override fun engineGetCertificateAlias(cert: Certificate): String? = null

    override fun engineSetKeyEntry(
      alias: String, key: Key, password: CharArray?, chain: Array<Certificate>?
    ) = throw UnsupportedOperationException()

    override fun engineSetKeyEntry(alias: String, key: ByteArray, chain: Array<Certificate>?) =
      throw UnsupportedOperationException()

    override fun engineSetCertificateEntry(alias: String, cert: Certificate) =
      throw UnsupportedOperationException()

    override fun engineStore(stream: OutputStream?, password: CharArray?) = Unit
  }
}
