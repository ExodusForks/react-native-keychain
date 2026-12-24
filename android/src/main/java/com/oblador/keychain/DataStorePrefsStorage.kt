package com.oblador.keychain

import android.content.Context
import android.util.Base64
import androidx.datastore.core.DataMigration
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.SharedPreferencesMigration
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.facebook.react.bridge.ReactApplicationContext
import com.oblador.keychain.KeychainModule.KnownCiphers
import com.oblador.keychain.PrefsStorageBase.Companion.KEYCHAIN_DATA
import com.oblador.keychain.PrefsStorageBase.Companion.getKeyForCipherStorage
import com.oblador.keychain.PrefsStorageBase.Companion.getKeyForPassword
import com.oblador.keychain.PrefsStorageBase.Companion.getKeyForTeeCopyHash
import com.oblador.keychain.PrefsStorageBase.Companion.getKeyForTeeCopyKeyAlias
import com.oblador.keychain.PrefsStorageBase.Companion.getKeyForTeeCopyPassword
import com.oblador.keychain.PrefsStorageBase.Companion.getKeyForTeeCopyUsername
import com.oblador.keychain.PrefsStorageBase.Companion.getKeyForUsername
import com.oblador.keychain.PrefsStorageBase.Companion.isKeyForCipherStorage
import com.oblador.keychain.PrefsStorageBase.ResultSet
import com.oblador.keychain.cipherStorage.CipherStorage
import com.oblador.keychain.exceptions.KeyStoreAccessException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking

class DataStorePrefsStorage(
  reactContext: ReactApplicationContext,
  private val coroutineScope: CoroutineScope,
) : PrefsStorageBase {

  private val Context.prefs: DataStore<Preferences> by preferencesDataStore(
    name = KEYCHAIN_DATA,
    produceMigrations = ::sharedPreferencesMigration,
    scope = coroutineScope,
  )
  private val prefs: DataStore<Preferences> = reactContext.prefs
  private val prefsData: Preferences get() = callSuspendable { prefs.data.first() }

  private fun sharedPreferencesMigration(context: Context): List<DataMigration<Preferences>> {
    return listOf(SharedPreferencesMigration(context, KEYCHAIN_DATA))
  }

  override fun getEncryptedEntry(service: String): ResultSet? {
    val bytesForUsername = getBytesForUsername(service)
    val bytesForPassword = getBytesForPassword(service)
    var cipherStorageName = getCipherStorageName(service)

    // in case of wrong password or username
    if (bytesForUsername == null || bytesForPassword == null || cipherStorageName == null) return null
    return ResultSet(cipherStorageName, bytesForUsername, bytesForPassword)
  }

  override fun removeEntry(service: String) {
    val keyForUsername = stringPreferencesKey(getKeyForUsername(service))
    val keyForPassword = stringPreferencesKey(getKeyForPassword(service))
    val keyForCipherStorage = stringPreferencesKey(getKeyForCipherStorage(service))
    callSuspendable {
      prefs.edit {
        it.remove(keyForUsername)
        it.remove(keyForPassword)
        it.remove(keyForCipherStorage)
        it.removeTeeCopyKeys(service)
      }
    }
  }

  override fun storeEncryptedEntry(
    service: String,
    encryptionResult: CipherStorage.EncryptionResult,
  ) {
    val keyForUsername = stringPreferencesKey(getKeyForUsername(service))
    val keyForPassword = stringPreferencesKey(getKeyForPassword(service))
    val keyForCipherStorage = stringPreferencesKey(getKeyForCipherStorage(service))
    callSuspendable {
      prefs.edit {
        it[keyForUsername] = Base64.encodeToString(encryptionResult.username, Base64.DEFAULT)
        it[keyForPassword] = Base64.encodeToString(encryptionResult.password, Base64.DEFAULT)
        it[keyForCipherStorage] = encryptionResult.cipherName
        it.removeTeeCopyKeys(service)
      }
    }
  }

  override fun hasTeeCopy(service: String): Boolean {
    val data = prefsData
    return teeCopyKeys(service).any { it in data }
  }

  override fun getTeeCopy(service: String): TeeCopy? {
    val data = prefsData
    val username = decodeOrNull(data[stringPreferencesKey(getKeyForTeeCopyUsername(service))])
    val password = decodeOrNull(data[stringPreferencesKey(getKeyForTeeCopyPassword(service))])
    val hash = data[stringPreferencesKey(getKeyForTeeCopyHash(service))]
    val keyAlias = data[stringPreferencesKey(getKeyForTeeCopyKeyAlias(service))]
    if (username == null || password == null || hash == null || keyAlias == null) return null
    return TeeCopy(username, password, hash, keyAlias)
  }

  override fun storeTeeCopy(service: String, copy: TeeCopy): Boolean {
    var stored = false
    callSuspendable {
      prefs.edit {
        stored = currentHash(it, service) == copy.originalHash
        if (stored) {
          it[stringPreferencesKey(getKeyForTeeCopyUsername(service))] =
            Base64.encodeToString(copy.username, Base64.DEFAULT)
          it[stringPreferencesKey(getKeyForTeeCopyPassword(service))] =
            Base64.encodeToString(copy.password, Base64.DEFAULT)
          it[stringPreferencesKey(getKeyForTeeCopyHash(service))] = copy.originalHash
          it[stringPreferencesKey(getKeyForTeeCopyKeyAlias(service))] = copy.keyAlias
        }
      }
    }
    return stored
  }

  override fun removeTeeCopy(service: String, originalHash: String): Boolean {
    var removed = false
    callSuspendable {
      prefs.edit {
        if (currentHash(it, service) == originalHash) it.removeTeeCopyKeys(service)
        removed = teeCopyKeys(service).none { key -> key in it }
      }
    }
    return removed
  }

  private fun teeCopyKeys(service: String): List<Preferences.Key<String>> {
    return listOf(
      stringPreferencesKey(getKeyForTeeCopyUsername(service)),
      stringPreferencesKey(getKeyForTeeCopyPassword(service)),
      stringPreferencesKey(getKeyForTeeCopyHash(service)),
      stringPreferencesKey(getKeyForTeeCopyKeyAlias(service)),
    )
  }

  private fun MutablePreferences.removeTeeCopyKeys(service: String) {
    teeCopyKeys(service).forEach { remove(it) }
  }

  private fun currentHash(data: Preferences, service: String): String? {
    val username = decodeOrNull(data[stringPreferencesKey(getKeyForUsername(service))])
    val password = decodeOrNull(data[stringPreferencesKey(getKeyForPassword(service))])
    val cipherStorageName = data[stringPreferencesKey(getKeyForCipherStorage(service))]
    if (username == null || password == null || cipherStorageName == null) return null
    return TeeCopy.hashOf(ResultSet(cipherStorageName, username, password))
  }

  private fun decodeOrNull(encoded: String?): ByteArray? {
    return try {
      encoded?.let { Base64.decode(it, Base64.DEFAULT) }
    } catch (e: IllegalArgumentException) {
      null
    }
  }

  override val usedCipherNames: Set<String?>
    get() {
      val result: MutableSet<String?> = HashSet()
      val keys = prefsData.asMap().keys.map { it.name }
      for (key in keys) {
        if (isKeyForCipherStorage(key)) {
          val cipher = prefsData[stringPreferencesKey(key)]
          result.add(cipher)
        }
      }
      return result
    }

  private fun <T> callSuspendable(block: suspend () -> T): T {
    return runBlocking(coroutineScope.coroutineContext) {
      block()
    }
  }

  private fun getBytesForUsername(service: String): ByteArray? {
    val key = stringPreferencesKey(getKeyForUsername(service))
    return getBytes(key)
  }

  private fun getBytesForPassword(service: String): ByteArray? {
    val key = stringPreferencesKey(getKeyForPassword(service))
    return getBytes(key)
  }

  override fun getCipherStorageName(service: String): String? {
    val key = stringPreferencesKey(getKeyForCipherStorage(service))
    return prefsData[key]
  }

  override fun hasEntry(service: String): Boolean {
    val data = prefsData
    return data[stringPreferencesKey(getKeyForCipherStorage(service))] != null &&
      data[stringPreferencesKey(getKeyForUsername(service))] != null &&
      data[stringPreferencesKey(getKeyForPassword(service))] != null
  }

  private fun getBytes(prefKey: Preferences.Key<String>): ByteArray? {
    val encoded = prefsData[prefKey] ?: return null
    return try {
      Base64.decode(encoded, Base64.DEFAULT)
    } catch (e: IllegalArgumentException) {
      throw KeyStoreAccessException("Malformed Base64 in stored record for ${prefKey.name}", e)
    }
  }
}
