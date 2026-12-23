import type {
  ACCESS_CONTROL,
  ACCESSIBLE,
  AUTHENTICATION_TYPE,
  SECURITY_LEVEL,
  SECURITY_RULES,
  STORAGE_TYPE,
} from './enums';

/**
 * Options for authentication prompt displayed to the user.
 */
export type AuthenticationPrompt = {
  /** The title for the authentication prompt. */
  title?: string;
  /** The subtitle for the authentication prompt.
   * @platform Android
   */
  subtitle?: string;
  /** The description for the authentication prompt.
   * @platform Android
   */
  description?: string;
  /** The cancel button text for the authentication prompt.
   * @platform Android
   */
  cancel?: string;
};

export type BaseOptions = {
  /** The service name to associate with the keychain item.
   * @default 'App bundle ID'
   */
  service?: string;
  /** The server name to associate with the keychain item. */
  server?: string;
  /** Whether to synchronize the keychain item to iCloud.
   * @platform iOS
   */
  cloudSync?: boolean;
};

/** Base options for keychain functions. */
export type SetOptions = {
  /** The access group to share keychain items between apps.
   * @platform iOS, visionOS
   */
  accessGroup?: string;
  /** Specifies when a keychain item is accessible.
   * @platform iOS, visionOS
   * @default ACCESSIBLE.AFTER_FIRST_UNLOCK
   */
  accessible?: ACCESSIBLE;
  /** The desired security level of the keychain item.
   * @platform Android
   */
  securityLevel?: SECURITY_LEVEL;
  /** The storage type.
   * @platform Android
   * @default 'Best available storage'
   */
  storage?: STORAGE_TYPE;
  /** Authentication prompt details or a title string.
   * @default
   * ```json
   * {
   *   "title": "Authenticate to retrieve secret",
   *   "cancel": "Cancel"
   * }
   * ```
   *
   */
  authenticationPrompt?: string | AuthenticationPrompt;
} & BaseOptions &
  AccessControlOption;

/** Base options for keychain functions. */
export type GetOptions = {
  /** The access control policy to use for the keychain item. */
  accessControl?: ACCESS_CONTROL;
  /** The security rules to apply when storing the keychain item.
   * @platform Android
   * @default SECURITY_RULES.AUTOMATIC_UPGRADE
   */
  rules?: SECURITY_RULES;
  /** Keep a second copy of the item under a key in the TEE when the item's own key is in StrongBox,
   * and read the copy when the item can't be decrypted. The copy is made in the background after a
   * successful read, with one attempt per app process.
   * Only for `STORAGE_TYPE.AES_CBC`. Saving or resetting the item removes the copy with or without
   * this option.
   * @platform Android
   * @default false
   */
  teeCopy?: boolean;
  /** Authentication prompt details or a title string.
   * @default
   * ```json
   * {
   *   "title": "Authenticate to retrieve secret",
   *   "cancel": "Cancel"
   * }
   * ```
   *
   */
  authenticationPrompt?: string | AuthenticationPrompt;
} & BaseOptions &
  AccessControlOption;

export type AccessControlOption = {
  /** The access control policy to use for the keychain item. */
  accessControl?: ACCESS_CONTROL;
};

export type AuthenticationTypeOption = {
  /** Authentication type for retrieving keychain item.
   * @platform iOS, visionOS
   * @default AUTHENTICATION_TYPE.DEVICE_PASSCODE_OR_BIOMETRICS
   */
  authenticationType?: AUTHENTICATION_TYPE;
};

/**
 * Result returned by keychain functions.
 */
export type Result = {
  /** The service name associated with the keychain item. */
  service: string;
  /** The storage type used for the keychain item. */
  storage: STORAGE_TYPE;
};

/**
 * State of an item's TEE copy after a read:
 * - `none`: there is no copy, and a successful read found no need for one
 * - `pending`: the copy is being made or checked in the background; a later read reports the outcome
 * - `created`: this app process made the copy and decrypted it to the item's value
 * - `valid`: this app process decrypted the copy, and compared it with the item if that was readable
 * - `stale`: the item could not be read, and the copy belongs to an older item, so it was not used
 * - `failed`: making, checking or reading the copy failed; the next app process tries again
 * @platform Android
 */
export type TeeCopyState =
  | 'none'
  | 'pending'
  | 'created'
  | 'valid'
  | 'stale'
  | 'failed';

/**
 * User credentials returned by keychain functions.
 */
export type UserCredentials = {
  /** The username associated with the keychain item. */
  username: string;
  /** The password associated with the keychain item. */
  password: string;
  /** Whether the credentials came from the TEE copy, only with the `teeCopy` option.
   * @platform Android
   */
  usedTeeCopy?: boolean;
  /** State of the TEE copy, only with the `teeCopy` option.
   * @platform Android
   */
  teeCopyState?: TeeCopyState;
  /** Where the item's own key lives, such as `STRONGBOX` or `TRUSTED_ENVIRONMENT`, only with the `teeCopy` option.
   * @platform Android
   */
  keySecurityLevel?: string | null;
} & Result;

/**
 * Shared web credentials returned by keychain functions.
 * @platform iOS
 */
export type SharedWebCredentials = {
  /** The server associated with the keychain item. */
  server: string;
} & UserCredentials;

/**
 * Details of a failed save or read, found on the rejected error as `userInfo.keychainDiagnostics`.
 * Holds exception types, the Keystore's own error and the key's state, never exception messages,
 * aliases or stored values.
 * @platform Android
 */
export type KeychainDiagnostics = {
  /** The operation that failed. */
  operation: 'read' | 'save';
  /** Exception class names along the cause chain, outermost first. */
  causes: string[];
  /** Cipher storage of the entry, such as `KeystoreAESCBC`. */
  storage?: string;
  /** Whether the Keystore still holds the entry's key, or null when the Keystore can't be read. */
  keyExists?: boolean | null;
  /** Where the key lives, such as `STRONGBOX` or `TRUSTED_ENVIRONMENT`, or `UNREADABLE` when it won't load. */
  keySecurityLevel?: string | null;
  /** When the key was created, in epoch milliseconds, or null when the Keystore does not say. */
  keyCreatedAt?: number | null;
  /** The Keystore's numeric error code, Android 13 and later. */
  errorCode?: number;
  /** The Keystore error's name, such as `KEY_DOES_NOT_EXIST`, Android 13 and later. */
  errorName?: string;
  /** Whether the Keystore reports the error as temporary, Android 13 and later. */
  isTransient?: boolean;
  /** Whether the Keystore reports a failure of the system or the chip itself, Android 13 and later. */
  isSystemError?: boolean;
  /** Android's advice on retrying, such as `NEVER` or `WITH_EXPONENTIAL_BACKOFF`, Android 13 and later. */
  retryPolicy?:
    | 'NEVER'
    | 'WITH_EXPONENTIAL_BACKOFF'
    | 'WHEN_CONNECTIVITY_AVAILABLE'
    | 'AFTER_NEXT_REBOOT'
    | 'UNKNOWN';
  /** The KeyMint (negative) or Keystore (positive) code behind `errorCode`, Android 13 and later. */
  internalErrorCode?: number | null;
  /** The Keystore step that failed; `upgrade` means an existing key blob could not be migrated after a system update. */
  stage?: 'begin' | 'update' | 'finish' | 'upgrade' | null;
  /** Whether the Keystore needs the user to authenticate first, Android 13 and later. */
  requiresUserAuthentication?: boolean;
  /** State of the TEE copy, only for reads with the `teeCopy` option that looked for one. */
  teeCopyState?: TeeCopyState;
};
