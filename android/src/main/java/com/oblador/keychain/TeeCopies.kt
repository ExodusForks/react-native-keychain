package com.oblador.keychain

import android.annotation.SuppressLint
import android.os.Build
import android.security.KeyStoreException
import android.security.keystore.KeyPermanentlyInvalidatedException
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
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Second encryption of an entry, under a TEE key of its own. */
class TeeCopy(
  username: ByteArray,
  password: ByteArray,
  /** [hashOf] the entry this copy was made from. The copy is only good for that exact entry. */
  val originalHash: String,
  /** The key's alias, from [newKeyAlias]. */
  val keyAlias: String
) : CipherResult<ByteArray>(username, password) {
  companion object {
    private const val KEY_ALIAS_PREFIX = "RN_KEYCHAIN_TEE_COPY:"
    private const val UUID_LENGTH = 36

    /** Every copy gets a new alias, so making one never touches the key of another. */
    fun newKeyAlias(service: String): String = "$KEY_ALIAS_PREFIX${UUID.randomUUID()}:$service"

    fun isKeyAlias(alias: String): Boolean = alias.startsWith(KEY_ALIAS_PREFIX)

    fun isKeyAliasOf(service: String, alias: String): Boolean =
      isKeyAlias(alias) && alias.drop(KEY_ALIAS_PREFIX.length + UUID_LENGTH) == ":$service"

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

  fun getAllKeys(): Set<String>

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
  var keySecurityLevel: String? = null

  /** The background work the read left, whose state replaces [state] once it is done. */
  internal var attempt: TeeCopies.Attempt? = null

  /** Starts the work a successful read left for the background, if any. */
  var startKeeping: () -> Unit = {}

  companion object {
    /** No copy, and on a successful read no need for one. */
    const val NONE = "none"

    /** The copy is being made, checked or removed in the background. */
    const val PENDING = "pending"

    /** This process made the copy and decrypted it to the original. */
    const val CREATED = "created"

    /** This process decrypted the copy, and compared it with the original if that could be read. */
    const val VALID = "valid"

    /** The entry could not be read, and the copy belongs to an older entry, so it was not used. */
    const val STALE = "stale"

    /** Making, checking, reading or removing the copy failed. */
    const val FAILED = "failed"
  }
}

/** What this process's reads found about the copy of one service. Holds fixed words only. */
class TeeCopyStatus(val state: String?, val usedTeeCopy: Boolean, val keySecurityLevel: String?)

/**
 * Keeps a second, TEE-encrypted copy of entries whose key is in StrongBox and reads it when the
 * entry itself can't be decrypted. The entry and its key are never changed here.
 *
 * Callers hold [lock]. Keystore work on a copy after a successful read runs outside it, with
 * [keepingCipher], so a Keystore that hangs on the copy holds up no other call.
 */
class TeeCopies(
  private val prefsStorage: PrefsStorageBase,
  private val cipher: TeeCopyCipher,
  private val keepingCipher: TeeCopyCipher,
  private val scope: CoroutineScope,
  private val lock: Mutex,
  private val hasStrongBox: () -> Boolean
) {
  internal class Attempt(val hash: String, val keep: Boolean) {
    @Volatile var state = TeeCopyReport.PENDING
  }

  private class Status(
    val attempt: Attempt?,
    val state: String?,
    val usedTeeCopy: Boolean,
    val keySecurityLevel: String?
  )

  /** The one attempt this process makes to keep or remove a copy of each service's current entry. */
  private val attempts = ConcurrentHashMap<String, Attempt>()

  /** What the last read of each service in this process found. */
  private val statuses = ConcurrentHashMap<String, Status>()

  /** Lets one copy be made, checked or removed at a time. */
  private val keeping = Mutex()

  /**
   * Read with [readOriginal], falling back to the copy. Rethrows the original's error as is. After a
   * successful read, [keep] true keeps a copy, false removes it unless it is a copy of this entry
   * that does not decrypt to the same value, this process has read it, or the entry no longer
   * decrypts just before the removal, and null leaves it as it is.
   */
  suspend fun read(
    service: String,
    entry: ResultSet,
    keep: Boolean?,
    report: TeeCopyReport,
    readOriginal: suspend () -> DecryptionResult
  ): DecryptionResult {
    val original = try {
      readOriginal()
    } catch (fail: Throwable) {
      if (isUserAuthenticationOrCancel(fail)) throw fail
      val copy = readCopy(service, entry, keep, report) ?: throw fail
      Log.w(LOG_TAG, "Read the TEE copy because the entry could not be decrypted", fail)
      return copy
    }
    when (keep) {
      true -> planKeeping(service, entry, original, report)
      false -> planRemoval(service, entry, original, report, readOriginal)
      null -> Unit
    }
    return original
  }

  /** Remember what a read of the service found, for [status]. */
  fun record(service: String, report: TeeCopyReport) {
    val usedBefore = statuses[service]?.usedTeeCopy == true
    statuses[service] = Status(report.attempt, report.state, report.used || usedBefore, report.keySecurityLevel)
  }

  /** What this process's reads of the service found, or null before the first one. */
  fun status(service: String): TeeCopyStatus? {
    val status = statuses[service] ?: return null
    return TeeCopyStatus(status.attempt?.state ?: status.state, status.usedTeeCopy, status.keySecurityLevel)
  }

  /** Remove the keys of the service's copies, except the one of the copy that is stored. */
  fun removeUnusedKeys(service: String) = removeUnusedKeys(service, cipher)

  private fun removeUnusedKeys(service: String, cipher: TeeCopyCipher) {
    try {
      val used = prefsStorage.getTeeCopy(service)?.keyAlias
      cipher.getAllKeys()
        .filter { TeeCopy.isKeyAliasOf(service, it) && it != used }
        .forEach { cipher.removeKey(it) }
    } catch (fail: Throwable) {
      Log.w(LOG_TAG, "Could not remove the unused keys of TEE copies", fail)
    }
  }

  private fun readCopy(
    service: String,
    entry: ResultSet,
    keep: Boolean?,
    report: TeeCopyReport
  ): DecryptionResult? {
    return try {
      if (!prefsStorage.hasTeeCopy(service)) {
        if (keep != null) report.state = TeeCopyReport.NONE
        return null
      }
      val copy = prefsStorage.getTeeCopy(service)
      if (copy == null || copy.originalHash != TeeCopy.hashOf(entry)) {
        report.state = TeeCopyReport.STALE
        return null
      }
      val result = cipher.decryptCopy(copy.keyAlias, copy.username, copy.password)
      report.state = TeeCopyReport.VALID
      report.used = true
      result
    } catch (fail: Throwable) {
      Log.w(LOG_TAG, "Could not read the TEE copy", fail)
      report.state = TeeCopyReport.FAILED
      null
    }
  }

  private fun planKeeping(
    service: String,
    entry: ResultSet,
    original: DecryptionResult,
    report: TeeCopyReport
  ) {
    try {
      val hash = TeeCopy.hashOf(entry)
      val previous = attempts[service]
      if (previous?.hash == hash && previous.keep) {
        report.attempt = previous
        report.state = previous.state
        return
      }
      val needed = needsCopy(service, entry)
      if (!needed && !prefsStorage.hasTeeCopy(service)) {
        report.state = TeeCopyReport.NONE
        return
      }
      val attempt = Attempt(hash, keep = true)
      attempts[service] = attempt
      report.attempt = attempt
      report.state = attempt.state
      report.startKeeping = {
        scope.launch(Dispatchers.IO) {
          keeping.withLock {
            val state = keep(service, hash, original, needed)
            removeUnusedKeys(service, keepingCipher)
            attempt.state = state
          }
        }
      }
    } catch (fail: Throwable) {
      Log.w(LOG_TAG, "Could not look for a TEE copy", fail)
      report.state = TeeCopyReport.FAILED
    }
  }

  private fun planRemoval(
    service: String,
    entry: ResultSet,
    original: DecryptionResult,
    report: TeeCopyReport,
    readOriginal: suspend () -> DecryptionResult
  ) {
    try {
      val hash = TeeCopy.hashOf(entry)
      val previous = attempts[service]
      if (previous?.hash == hash && !previous.keep) {
        report.attempt = previous
        report.state = previous.state
        return
      }
      attempts.remove(service)
      if (!prefsStorage.hasTeeCopy(service)) {
        report.state = TeeCopyReport.NONE
        return
      }
      val attempt = Attempt(hash, keep = false)
      attempts[service] = attempt
      report.attempt = attempt
      report.state = attempt.state
      report.startKeeping = {
        scope.launch(Dispatchers.IO) {
          keeping.withLock { attempt.state = remove(service, hash, original, readOriginal) }
        }
      }
    } catch (fail: Throwable) {
      Log.w(LOG_TAG, "Could not look for a TEE copy", fail)
      report.state = TeeCopyReport.FAILED
    }
  }

  private suspend fun remove(
    service: String,
    hash: String,
    original: DecryptionResult,
    readOriginal: suspend () -> DecryptionResult
  ): String {
    try {
      val copy = prefsStorage.getTeeCopy(service)?.takeIf { it.originalHash == hash }
      if (copy != null) {
        val decrypted = decryptOrNull(copy)
        if (decrypted == null || !isSame(decrypted, original)) return TeeCopyReport.FAILED
      }
      val removed = lock.withLock {
        if (statuses[service]?.usedTeeCopy == true) return TeeCopyReport.VALID
        if (copy != null) {
          val again = readOrNull(readOriginal)
          if (again == null || !isSame(again, original)) return TeeCopyReport.VALID
        }
        prefsStorage.removeTeeCopy(service, hash)
      }
      removeUnusedKeys(service, keepingCipher)
      return if (removed) TeeCopyReport.NONE else TeeCopyReport.FAILED
    } catch (fail: Throwable) {
      Log.w(LOG_TAG, "Could not remove the TEE copy, the next process tries again", fail)
      return TeeCopyReport.FAILED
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

  private suspend fun keep(
    service: String,
    hash: String,
    original: DecryptionResult,
    needed: Boolean
  ): String {
    try {
      val copy = prefsStorage.getTeeCopy(service)?.takeIf { it.originalHash == hash }
      if (copy == null) {
        lock.withLock { if (prefsStorage.hasTeeCopy(service)) prefsStorage.removeTeeCopy(service, hash) }
        if (!needed) return TeeCopyReport.NONE
      } else {
        val decrypted = try {
          keepingCipher.decryptCopy(copy.keyAlias, copy.username, copy.password)
        } catch (fail: Throwable) {
          if (!isKeyGone(copy, fail)) throw fail
          Log.w(LOG_TAG, "The key of the TEE copy is gone", fail)
          null
        }
        // A copy that decrypts to something else is kept: it was compared with the entry when it
        // was made, so the entry's key may be the wrong one now
        if (decrypted != null) {
          return if (isSame(decrypted, original)) TeeCopyReport.VALID else TeeCopyReport.FAILED
        }
        if (!needed) return TeeCopyReport.FAILED
      }
      val newCopy = encryptAndVerify(service, hash, original)
      val stored = lock.withLock { prefsStorage.storeTeeCopy(service, newCopy) }
      return if (stored) TeeCopyReport.CREATED else TeeCopyReport.FAILED
    } catch (fail: Throwable) {
      Log.w(LOG_TAG, "Could not keep a TEE copy, the next process tries again", fail)
      return TeeCopyReport.FAILED
    }
  }

  private fun decryptOrNull(copy: TeeCopy): DecryptionResult? {
    return try {
      keepingCipher.decryptCopy(copy.keyAlias, copy.username, copy.password)
    } catch (fail: Throwable) {
      Log.w(LOG_TAG, "The TEE copy no longer decrypts", fail)
      null
    }
  }

  private suspend fun readOrNull(readOriginal: suspend () -> DecryptionResult): DecryptionResult? {
    return try {
      readOriginal()
    } catch (fail: Throwable) {
      Log.w(LOG_TAG, "The entry no longer decrypts, so its TEE copy is kept", fail)
      null
    }
  }

  private fun isKeyGone(copy: TeeCopy, fail: Throwable): Boolean {
    val invalidated =
      generateSequence(fail) { it.cause }.take(MAX_CAUSES).any { it is KeyPermanentlyInvalidatedException }
    // Before API 31 the Keystore also reports other errors as an invalidated key
    if (invalidated && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) return true
    if (!invalidated && keepingCipher.describeKey(copy.keyAlias).exists != false) return false
    // Before API 31 a Keystore that can't be reached reports every key as missing and lists none
    val keys = keepingCipher.getAllKeys()
    return keys.isNotEmpty() && copy.keyAlias !in keys
  }

  private fun encryptAndVerify(service: String, hash: String, original: DecryptionResult): TeeCopy {
    val alias = TeeCopy.newKeyAlias(service)
    keepingCipher.generateTeeKey(alias)
    val level = keepingCipher.describeKey(alias).securityLevel
    if (level != "TRUSTED_ENVIRONMENT" && level != "SECURE_HARDWARE") {
      throw CryptoFailedException("The key of the TEE copy is not in the TEE: $level")
    }
    val encrypted = keepingCipher.encryptCopy(alias, original.username, original.password)
    val decrypted = keepingCipher.decryptCopy(alias, encrypted.username, encrypted.password)
    if (!isSame(decrypted, original)) {
      throw CryptoFailedException("The TEE copy does not decrypt to the original")
    }
    return TeeCopy(encrypted.username, encrypted.password, hash, alias)
  }

  private fun isSame(one: DecryptionResult, other: DecryptionResult): Boolean =
    one.username == other.username && one.password == other.password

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
