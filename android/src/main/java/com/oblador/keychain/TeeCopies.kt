package com.oblador.keychain

import android.annotation.SuppressLint
import android.os.Build
import android.security.KeyStoreException
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import android.util.Log
import com.oblador.keychain.KeychainModule.KnownCiphers
import com.oblador.keychain.PrefsStorageBase.ResultSet
import com.oblador.keychain.cipherStorage.CipherStorage
import com.oblador.keychain.cipherStorage.CipherStorage.CipherResult
import com.oblador.keychain.cipherStorage.CipherStorage.DecryptionResult
import com.oblador.keychain.cipherStorage.CipherStorage.EncryptionResult
import com.oblador.keychain.exceptions.CryptoFailedException
import java.nio.ByteBuffer
import java.security.MessageDigest
import kotlinx.coroutines.CancellationException

/** Second encryption of an entry, under a TEE key of its own. */
class TeeCopy(
  username: ByteArray,
  password: ByteArray,
  /** [hashOf] the entry this copy was made from. The copy is only good for that exact entry. */
  val originalHash: String
) : CipherResult<ByteArray>(username, password) {
  companion object {
    private const val KEY_ALIAS_PREFIX = "RN_KEYCHAIN_TEE_COPY:"

    fun keyAliasFor(service: String): String = KEY_ALIAS_PREFIX + service

    fun isKeyAlias(alias: String): Boolean = alias.startsWith(KEY_ALIAS_PREFIX)

    /** SHA-256 over the cipher name and both ciphertexts, each prefixed with its length. */
    fun hashOf(entry: ResultSet): String {
      val digest = MessageDigest.getInstance("SHA-256")
      for (part in listOf(entry.cipherStorageName.toByteArray(), entry.username!!, entry.password!!)) {
        digest.update(ByteBuffer.allocate(Int.SIZE_BYTES).putInt(part.size).array())
        digest.update(part)
      }
      return Base64.encodeToString(digest.digest(), Base64.NO_WRAP)
    }
  }
}

/** Keystore operations on the key of a [TeeCopy]. */
interface TeeCopyCipher {
  fun describeKey(alias: String): CipherStorage.KeyDescription

  fun removeKey(alias: String)

  /** Generate a hardware-backed key outside StrongBox, or throw. */
  fun generateTeeKey(alias: String)

  fun encryptCopy(alias: String, username: String, password: String): EncryptionResult

  fun decryptCopy(alias: String, username: ByteArray, password: ByteArray): DecryptionResult
}

/** What happened to the copy during one read. Holds fixed words only. */
class TeeCopyReport {
  var used = false
  var state: String? = null

  companion object {
    /** No copy, and the entry's key does not call for one. */
    const val NONE = "none"

    /** This read made the copy. */
    const val CREATED = "created"

    /** A copy of the current entry exists. */
    const val VALID = "valid"

    /** The copy belongs to an older entry and was not used. */
    const val STALE = "stale"

    /** Making or decrypting the copy failed. */
    const val FAILED = "failed"
  }
}

/**
 * Keeps a second, TEE-encrypted copy of entries whose key is in StrongBox and reads it when the
 * entry itself can't be decrypted. The entry and its key are never changed here.
 *
 * Callers hold the module's lock.
 */
class TeeCopies(
  private val prefsStorage: PrefsStorageBase,
  private val cipher: TeeCopyCipher,
  private val hasStrongBox: () -> Boolean
) {
  /** Read with [readOriginal], falling back to the copy. Rethrows the original's error as is. */
  suspend fun read(
    service: String,
    entry: ResultSet,
    report: TeeCopyReport,
    readOriginal: suspend () -> DecryptionResult
  ): DecryptionResult {
    val original = try {
      readOriginal()
    } catch (fail: Throwable) {
      if (isUserAuthenticationOrCancel(fail)) throw fail
      val copy = readCopy(service, entry, report) ?: throw fail
      Log.w(LOG_TAG, "Read the TEE copy because the entry could not be decrypted", fail)
      return copy
    }
    keepCopy(service, entry, original, report)
    return original
  }

  /** Remove the copy's key. Call only once the copy itself is gone from the storage. */
  fun removeKey(service: String) {
    try {
      val alias = TeeCopy.keyAliasFor(service)
      if (!prefsStorage.hasEntry(alias)) cipher.removeKey(alias)
    } catch (fail: Throwable) {
      Log.w(LOG_TAG, "Could not remove the key of a TEE copy", fail)
    }
  }

  private fun readCopy(service: String, entry: ResultSet, report: TeeCopyReport): DecryptionResult? {
    return try {
      if (!prefsStorage.hasTeeCopy(service)) {
        report.state = TeeCopyReport.NONE
        return null
      }
      val copy = prefsStorage.getTeeCopy(service)
      if (copy == null || copy.originalHash != TeeCopy.hashOf(entry)) {
        report.state = TeeCopyReport.STALE
        return null
      }
      val result = cipher.decryptCopy(TeeCopy.keyAliasFor(service), copy.username, copy.password)
      report.state = TeeCopyReport.VALID
      report.used = true
      result
    } catch (fail: Throwable) {
      Log.w(LOG_TAG, "Could not read the TEE copy", fail)
      report.state = TeeCopyReport.FAILED
      null
    }
  }

  private fun keepCopy(
    service: String,
    entry: ResultSet,
    original: DecryptionResult,
    report: TeeCopyReport
  ) {
    try {
      report.state = TeeCopyReport.NONE
      val alias = TeeCopy.keyAliasFor(service)
      val hash = TeeCopy.hashOf(entry)
      if (prefsStorage.hasTeeCopy(service)) {
        val matches = prefsStorage.getTeeCopy(service)?.originalHash == hash
        if (matches && cipher.describeKey(alias).exists != false) {
          report.state = TeeCopyReport.VALID
          return
        }
        report.state = TeeCopyReport.STALE
        prefsStorage.removeTeeCopy(service)
        removeKey(service)
      }
      if (!needsCopy(service, entry) || prefsStorage.hasEntry(alias)) return
      report.state = TeeCopyReport.FAILED
      if (createCopy(service, alias, hash, original)) report.state = TeeCopyReport.CREATED
    } catch (fail: Throwable) {
      Log.w(LOG_TAG, "Could not keep a TEE copy, the next read tries again", fail)
      report.state = TeeCopyReport.FAILED
    }
  }

  private fun needsCopy(service: String, entry: ResultSet): Boolean {
    if (entry.cipherStorageName != KnownCiphers.AES_CBC) return false
    val key = cipher.describeKey(service)
    if (key.userAuthenticationRequired != false) return false
    return when (key.securityLevel) {
      "STRONGBOX" -> true
      // Before API 31 the Keystore does not tell StrongBox from the TEE
      "SECURE_HARDWARE" -> hasStrongBox()
      else -> false
    }
  }

  private fun createCopy(
    service: String,
    alias: String,
    hash: String,
    original: DecryptionResult
  ): Boolean {
    val copy = try {
      cipher.removeKey(alias)
      encryptAndVerify(alias, hash, original)
    } catch (fail: Throwable) {
      removeKey(service)
      throw fail
    }
    // A write that throws may still have been committed, so the key stays in that case
    val stored = prefsStorage.storeTeeCopy(service, copy)
    if (!stored) removeKey(service)
    return stored
  }

  private fun encryptAndVerify(alias: String, hash: String, original: DecryptionResult): TeeCopy {
    cipher.generateTeeKey(alias)
    val level = cipher.describeKey(alias).securityLevel
    if (level != "TRUSTED_ENVIRONMENT" && level != "SECURE_HARDWARE") {
      throw CryptoFailedException("The key of the TEE copy is not in the TEE: $level")
    }
    val encrypted = cipher.encryptCopy(alias, original.username, original.password)
    val decrypted = cipher.decryptCopy(alias, encrypted.username, encrypted.password)
    if (decrypted.username != original.username || decrypted.password != original.password) {
      throw CryptoFailedException("The TEE copy does not decrypt to the original")
    }
    return TeeCopy(encrypted.username, encrypted.password, hash)
  }

  companion object {
    private val LOG_TAG = TeeCopies::class.java.simpleName

    /** Enough to reach the Keystore's error under the library's own wrappers. */
    private const val MAX_CAUSES = 8

    /** Keystore's own texts, the only signal before API 33. */
    private val AUTHENTICATION_PHRASES =
      listOf("Key user not authenticated", "User authentication required")

    @SuppressLint("NewApi")
    private fun isUserAuthenticationOrCancel(error: Throwable): Boolean =
      generateSequence(error) { it.cause }.take(MAX_CAUSES).any {
        it is UserNotAuthenticatedException ||
          it is CancellationException ||
          it is InterruptedException ||
          (it is KeyStoreException && requiresUserAuthentication(it))
      }

    @SuppressLint("NewApi")
    private fun requiresUserAuthentication(error: KeyStoreException): Boolean {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && error.requiresUserAuthentication()) {
        return true
      }
      return AUTHENTICATION_PHRASES.any { error.message?.contains(it) == true }
    }
  }
}
