package com.oblador.keychain

import com.oblador.keychain.KeychainModule.KnownCiphers
import com.oblador.keychain.cipherStorage.CipherStorage.CipherResult
import com.oblador.keychain.cipherStorage.CipherStorage.EncryptionResult

interface PrefsStorageBase {
  class ResultSet(
    @JvmField @field:KnownCiphers @param:KnownCiphers val cipherStorageName: String,
    usernameBytes: ByteArray?,
    passwordBytes: ByteArray?,
  ) : CipherResult<ByteArray?>(usernameBytes, passwordBytes)

  fun getEncryptedEntry(service: String): ResultSet?

  fun hasEntry(service: String): Boolean

  fun getCipherStorageName(service: String): String?

  /** Remove the entry and its TEE copy in one transaction. */
  fun removeEntry(service: String)

  /** Store the entry and remove the TEE copy of the previous one in one transaction. */
  fun storeEncryptedEntry(service: String, encryptionResult: EncryptionResult)

  /** Whether any part of a TEE copy is stored. */
  fun hasTeeCopy(service: String): Boolean

  /** Get the TEE copy, or null when it is missing, incomplete or malformed. */
  fun getTeeCopy(service: String): TeeCopy?

  /** Store the copy if the current entry still has its hash, checked in the same transaction. */
  fun storeTeeCopy(service: String, copy: TeeCopy): Boolean

  /**
   * Remove the TEE copy if the current entry still has this hash, checked in the same transaction.
   * Returns whether no copy is left.
   */
  fun removeTeeCopy(service: String, originalHash: String): Boolean

  /**
   * List all types of cipher which are involved in en/decryption of the data stored herein.
   *
   * A cipher type is stored together with the datum upon encryption so the datum can later be
   * decrypted using correct cipher. This way, a [PrefsStorageBase] can involve different ciphers
   * for different data. This method returns all ciphers involved with this storage.
   *
   * @return set of cipher names
   */
  val usedCipherNames: Set<String?>

  companion object {
    const val KEYCHAIN_DATA = "RN_KEYCHAIN"

    fun getKeyForUsername(service: String): String {
      return "$service:u"
    }

    fun getKeyForPassword(service: String): String {
      return "$service:p"
    }

    fun getKeyForCipherStorage(service: String): String {
      return "$service:c"
    }

    fun getKeyForTeeCopyUsername(service: String): String {
      return "$service:tee-copy-username"
    }

    fun getKeyForTeeCopyPassword(service: String): String {
      return "$service:tee-copy-password"
    }

    fun getKeyForTeeCopyHash(service: String): String {
      return "$service:tee-copy-hash"
    }

    fun getKeyForTeeCopyKeyAlias(service: String): String {
      return "$service:tee-copy-key-alias"
    }

    fun isKeyForCipherStorage(key: String): Boolean {
      return key.endsWith(":c")
    }
  }
}
