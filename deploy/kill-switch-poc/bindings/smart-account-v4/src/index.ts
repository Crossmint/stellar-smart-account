import { Buffer } from "buffer";
import { Address } from "@stellar/stellar-sdk";
import {
  AssembledTransaction,
  Client as ContractClient,
  ClientOptions as ContractClientOptions,
  MethodOptions,
  Result,
  Spec as ContractSpec,
} from "@stellar/stellar-sdk/contract";
import type {
  u32,
  i32,
  u64,
  i64,
  u128,
  i128,
  u256,
  i256,
  Option,
  Timepoint,
  Duration,
} from "@stellar/stellar-sdk/contract";
export * from "@stellar/stellar-sdk";
export * as contract from "@stellar/stellar-sdk/contract";
export * as rpc from "@stellar/stellar-sdk/rpc";

if (typeof window !== "undefined") {
  //@ts-ignore Buffer exists
  window.Buffer = window.Buffer || Buffer;
}














/**
 * Versioned migration data enum.
 * 
 * Each variant carries the data needed for a specific version upgrade.
 * The `migrate` entry point accepts this enum and uses the stored
 * `CONTRACT_VERSION` to determine which upgrade path to execute.
 */
export type MigrationData = {tag: "V1ToV2", values: readonly [V1ToV2MigrationData]} | {tag: "V2ToV3", values: void} | {tag: "V2ToV4", values: readonly [PauseConfig]} | {tag: "V3ToV4", values: readonly [PauseConfig]} | {tag: "None", values: void};

export type SignerProof = {tag: "Ed25519", values: readonly [Buffer]} | {tag: "Secp256r1", values: readonly [Buffer]} | {tag: "Webauthn", values: readonly [WebauthnSignature]} | {tag: "Multisig", values: readonly [Map<SignerKey, SignerProof>]} | {tag: "MlDsa65", values: readonly [Buffer]} | {tag: "MlDsa87", values: readonly [Buffer]};

export type SignatureProofs = readonly [Map<SignerKey, SignerProof>];


export interface WebauthnSignature {
  authenticator_data: Buffer;
  client_data_json: Buffer;
  signature: Buffer;
}


/**
 * Data required by the migration function.
 * 
 * The caller must provide:
 * - `signers_to_migrate`: the list of v1 signer keys that need migration
 * - `expected_signer_count`: must equal `signers_to_migrate.len()`; catches drift
 * between the declared intent and the actual batch
 * - `expected_admin_count`: must equal the stored `ADMIN_COUNT_KEY` AND the number
 * of admins inside `signers_to_migrate`; enforces that every admin is migrated
 * in the same call
 */
export interface V1ToV2MigrationData {
  expected_admin_count: u32;
  expected_signer_count: u32;
  signers_to_migrate: Array<V1SignerKey>;
}

export type V1SignerKey = {tag: "Ed25519", values: readonly [Buffer]} | {tag: "Secp256r1", values: readonly [Buffer]};


export const InitializableError = {
  0: {message:"AlreadyInitialized"},
  1: {message:"NotInitialized"}
}


/**
 * The registry a version 4 wallet asks on every operation, and the wallet's
 * project key there (keccak256 of the project id).
 */
export interface PauseConfig {
  project_key: Buffer;
  registry: string;
}

export const SmartAccountError = {
  0: {message:"AlreadyInitialized"},
  1: {message:"NotInitialized"},
  2: {message:"AccountInitializationFailed"},
  10: {message:"StorageEntryNotFound"},
  11: {message:"StorageEntryAlreadyExists"},
  20: {message:"NoSigners"},
  21: {message:"SignerAlreadyExists"},
  22: {message:"SignerNotFound"},
  23: {message:"SignerExpired"},
  24: {message:"CannotRevokeAdminSigner"},
  25: {message:"CannotDowngradeLastAdmin"},
  26: {message:"MaxSignersReached"},
  40: {message:"MatchingSignatureNotFound"},
  41: {message:"SignatureVerificationFailed"},
  42: {message:"InvalidProofType"},
  43: {message:"NoProofsInAuthEntry"},
  44: {message:"ClientDataJsonIncorrectChallenge"},
  45: {message:"InvalidWebauthnClientDataJson"},
  50: {message:"InvalidWebauthnFlags"},
  46: {message:"MultisigThresholdNotMet"},
  47: {message:"MultisigInvalidThreshold"},
  48: {message:"MultisigMemberNotFound"},
  49: {message:"MultisigDuplicatedMember"},
  60: {message:"InsufficientPermissions"},
  61: {message:"InsufficientPermissionsOnCreation"},
  80: {message:"InvalidPolicy"},
  81: {message:"InvalidTimeRange"},
  82: {message:"InvalidNotAfterTime"},
  83: {message:"PolicyClientInitializationError"},
  100: {message:"PluginNotFound"},
  101: {message:"PluginAlreadyInstalled"},
  102: {message:"PluginInitializationFailed"},
  103: {message:"PluginOnAuthFailed"},
  104: {message:"MaxPluginsReached"},
  120: {message:"WalletPaused"},
  121: {message:"PauseRegistryUnreachable"},
  1101: {message:"MigrationVersionMismatch"},
  1102: {message:"MigrationSignerNotFound"},
  1103: {message:"MigrationSignerTypeMismatch"},
  1104: {message:"MigrationCountMismatch"},
  1105: {message:"MigrationAdminCountMismatch"},
  1000: {message:"NotFound"}
}

export type Signer = {tag: "Ed25519", values: readonly [Ed25519Signer, SignerRole]} | {tag: "Secp256r1", values: readonly [Secp256r1Signer, SignerRole]} | {tag: "Webauthn", values: readonly [WebauthnSigner, SignerRole]} | {tag: "Multisig", values: readonly [MultisigSigner, SignerRole]} | {tag: "MlDsa65", values: readonly [MlDsa65Signer, SignerRole]} | {tag: "MlDsa87", values: readonly [MlDsa87Signer, SignerRole]};

export type SignerKey = {tag: "Ed25519", values: readonly [Buffer]} | {tag: "Secp256r1", values: readonly [Buffer]} | {tag: "Webauthn", values: readonly [Buffer]} | {tag: "Multisig", values: readonly [Buffer]} | {tag: "MlDsa65", values: readonly [Buffer]} | {tag: "MlDsa87", values: readonly [Buffer]};

export type SignerRole = {tag: "Admin", values: void} | {tag: "Standard", values: readonly [Option<Array<SignerPolicy>>, u64]};

export type SignerPolicy = {tag: "TokenTransferPolicy", values: readonly [TokenTransferPolicy]} | {tag: "ExternalPolicy", values: readonly [ExternalPolicy]};


export interface Ed25519Signer {
  public_key: Buffer;
}


export interface MlDsa65Signer {
  public_key: Buffer;
}


export interface MlDsa87Signer {
  public_key: Buffer;
}


/**
 * External delegation that forwards the evaluating `SignerKey` and uses a
 * `Result`-returning trait, letting the external contract differentiate
 * between signers and signal intentional rejection vs. technical failure.
 */
export interface ExternalPolicy {
  policy_address: string;
}

export type MultisigMember = {tag: "Ed25519", values: readonly [Ed25519Signer]} | {tag: "Secp256r1", values: readonly [Secp256r1Signer]} | {tag: "Webauthn", values: readonly [WebauthnSigner]} | {tag: "MlDsa65", values: readonly [MlDsa65Signer]} | {tag: "MlDsa87", values: readonly [MlDsa87Signer]};


export interface MultisigSigner {
  id: Buffer;
  members: Array<MultisigMember>;
  threshold: u32;
}


export interface WebauthnSigner {
  key_id: Buffer;
  public_key: Buffer;
}


export interface Secp256r1Signer {
  public_key: Buffer;
}


/**
 * A built-in policy that restricts a Standard signer to only transferring
 * a specific SAC token, with cumulative spending limits and optional features.
 */
export interface TokenTransferPolicy {
  /**
 * Allowed recipient addresses. None = any recipient is allowed; Some([]) = no recipient allowed (deny all).
 */
allowed_recipients: Option<Array<string>>;
  /**
 * Unix timestamp after which this policy expires. 0 = no expiration.
 */
expiration: u64;
  /**
 * Maximum cumulative amount (in token's smallest unit) allowed per window.
 * None = no amount restriction; other checks (expiration, token, recipients) still apply.
 */
limit: Option<i128>;
  /**
 * Unique identifier for this policy instance, used to scope the spending tracker.
 */
policy_id: Buffer;
  /**
 * Number of seconds after which the spent amount resets. 0 = no reset (lifetime limit).
 * If the tracker's storage TTL lapses, the archived entry is auto-restored with its
 * prior value on next access (protocol >= 23), so the total survives archival.
 */
reset_window_secs: u64;
  /**
 * The SAC token contract address this signer is allowed to call `transfer` on.
 */
token: string;
}

/**
 * Contract executable used for creating a new contract and used in
 * `CreateContractHostFnContext`.
 */
export type ContractExecutable = {tag: "Wasm", values: readonly [Buffer]} | {tag: "ExternalRef", values: readonly [ContractExecutableRef]};


/**
 * Executable referenced via a persistent storage entry owned by a contract,
 * either this contract or another contract.
 * 
 * The persistent storage entry owned by the `owner` has the `tag` as its key.
 */
export interface ContractExecutableRef {
  owner: string;
  tag: string;
}

/**
 * Context of a single authorized call performed by an address.
 * 
 * Custom account contracts that implement `__check_auth` special function
 * receive a list of `Context` values corresponding to all the calls that
 * need to be authorized.
 */
export type Context = {tag: "Contract", values: readonly [ContractContext]} | {tag: "CreateContractHostFn", values: readonly [CreateContractHostFnContext]} | {tag: "CreateContractWithCtorHostFn", values: readonly [CreateContractWithConstructorHostFnContext]};


/**
 * Authorization context of a single contract call.
 * 
 * This struct corresponds to a `require_auth_for_args` call for an address
 * from `contract` function with `fn_name` name and `args` arguments.
 */
export interface ContractContext {
  args: Array<any>;
  contract: string;
  fn_name: string;
}


/**
 * Authorization context for `create_contract` host function that creates a
 * new contract on behalf of authorizer address.
 */
export interface CreateContractHostFnContext {
  executable: ContractExecutable;
  salt: Buffer;
}


/**
 * Authorization context for `create_contract` host function that creates a
 * new contract on behalf of authorizer address.
 * This is the same as `CreateContractHostFnContext`, but also has
 * contract constructor arguments.
 */
export interface CreateContractWithConstructorHostFnContext {
  constructor_args: Array<any>;
  executable: ContractExecutable;
  salt: Buffer;
}

export type StorageType = {tag: "Persistent", values: void} | {tag: "Instance", values: void};

export type StorageOperation = {tag: "Store", values: void} | {tag: "Update", values: void} | {tag: "Delete", values: void};




export const UpgradeableError = {
  1100: {message:"MigrationNotAllowed"},
  1110: {message:"MigrationAlreadyPending"}
}

export interface Client {
  /**
   * Construct and simulate a migrate transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  migrate: ({migration_data}: {migration_data: MigrationData}, options?: MethodOptions) => Promise<AssembledTransaction<null>>

  /**
   * Construct and simulate a upgrade transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  upgrade: ({new_wasm_hash}: {new_wasm_hash: Buffer}, options?: MethodOptions) => Promise<AssembledTransaction<null>>

  /**
   * Construct and simulate a add_signer transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  add_signer: ({signer}: {signer: Signer}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a get_signer transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  get_signer: ({signer_key}: {signer_key: SignerKey}, options?: MethodOptions) => Promise<AssembledTransaction<Result<Signer>>>

  /**
   * Construct and simulate a has_signer transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  has_signer: ({signer_key}: {signer_key: SignerKey}, options?: MethodOptions) => Promise<AssembledTransaction<Result<boolean>>>

  /**
   * Construct and simulate a is_deployed transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  is_deployed: (options?: MethodOptions) => Promise<AssembledTransaction<boolean>>

  /**
   * Construct and simulate a revoke_signer transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  revoke_signer: ({signer_key}: {signer_key: SignerKey}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a update_signer transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  update_signer: ({signer}: {signer: Signer}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a install_plugin transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  install_plugin: ({plugin}: {plugin: string}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a get_pause_config transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  get_pause_config: (options?: MethodOptions) => Promise<AssembledTransaction<Option<PauseConfig>>>

  /**
   * Construct and simulate a uninstall_plugin transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  uninstall_plugin: ({plugin}: {plugin: string}, options?: MethodOptions) => Promise<AssembledTransaction<Result<void>>>

  /**
   * Construct and simulate a is_plugin_installed transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  is_plugin_installed: ({plugin}: {plugin: string}, options?: MethodOptions) => Promise<AssembledTransaction<boolean>>

}
export class Client extends ContractClient {
  static async deploy<T = Client>(
        /** Constructor/Initialization Args for the contract's `__constructor` method */
        {signers, plugins, pause_config}: {signers: Array<Signer>, plugins: Array<string>, pause_config: Option<PauseConfig>},
    /** Options for initializing a Client as well as for calling a method, with extras specific to deploying. */
    options: MethodOptions &
      Omit<ContractClientOptions, "contractId"> & {
        /** The hash of the Wasm blob, which must already be installed on-chain. */
        wasmHash: Buffer | string;
        /** Salt used to generate the contract's ID. Passed through to {@link Operation.createCustomContract}. Default: random. */
        salt?: Buffer | Uint8Array;
        /** The format used to decode `wasmHash`, if it's provided as a string. */
        format?: "hex" | "base64";
      }
  ): Promise<AssembledTransaction<T>> {
    return ContractClient.deploy({signers, plugins, pause_config}, options)
  }
  constructor(public readonly options: ContractClientOptions) {
    super(
      new ContractSpec([ "AAAABQAAAAAAAAAAAAAAEFNpZ25lckFkZGVkRXZlbnQAAAACAAAABnNpZ25lcgAAAAAABWFkZGVkAAAAAAAAAgAAAAAAAAAKc2lnbmVyX2tleQAAAAAH0AAAAAlTaWduZXJLZXkAAAAAAAAAAAAAAAAAAAZzaWduZXIAAAAAB9AAAAAGU2lnbmVyAAAAAAAAAAAAAg==",
        "AAAABQAAAAAAAAAAAAAAElNpZ25lclJldm9rZWRFdmVudAAAAAAAAgAAAAZzaWduZXIAAAAAAAdyZXZva2VkAAAAAAIAAAAAAAAACnNpZ25lcl9rZXkAAAAAB9AAAAAJU2lnbmVyS2V5AAAAAAAAAAAAAAAAAAAOcmV2b2tlZF9zaWduZXIAAAAAB9AAAAAGU2lnbmVyAAAAAAAAAAAAAg==",
        "AAAABQAAAAAAAAAAAAAAElNpZ25lclVwZGF0ZWRFdmVudAAAAAAAAgAAAAZzaWduZXIAAAAAAAd1cGRhdGVkAAAAAAIAAAAAAAAACnNpZ25lcl9rZXkAAAAAB9AAAAAJU2lnbmVyS2V5AAAAAAAAAAAAAAAAAAAKbmV3X3NpZ25lcgAAAAAH0AAAAAZTaWduZXIAAAAAAAAAAAAC",
        "AAAABQAAAExFbWl0dGVkIHdoZW4gYSB0d28tcGhhc2UgdXBncmFkZSBiZWdpbnM7IGRhdGEgaXMgdGhlIGNvbnRyYWN0J3Mgb3duIGFkZHJlc3MuAAAAAAAAABNVcGdyYWRlU3RhcnRlZEV2ZW50AAAAAAEAAAAPVVBHUkFERV9TVEFSVEVEAAAAAAEAAAAAAAAACGNvbnRyYWN0AAAAEwAAAAAAAAAA",
        "AAAABQAAAAAAAAAAAAAAFFBsdWdpbkluc3RhbGxlZEV2ZW50AAAAAgAAAAZwbHVnaW4AAAAAAAlpbnN0YWxsZWQAAAAAAAABAAAAAAAAAAZwbHVnaW4AAAAAABMAAAAAAAAAAg==",
        "AAAABQAAAAAAAAAAAAAAFVBsdWdpbkF1dGhGYWlsZWRFdmVudAAAAAAAAAIAAAAGcGx1Z2luAAAAAAAHYXV0aGVycgAAAAACAAAAAAAAAAZwbHVnaW4AAAAAABMAAAABAAAAAAAAAAVlcnJvcgAAAAAAABAAAAAAAAAAAg==",
        "AAAABQAAAE9FbWl0dGVkIHdoZW4gYSB0d28tcGhhc2UgdXBncmFkZSBjb21wbGV0ZXM7IGRhdGEgaXMgdGhlIGNvbnRyYWN0J3Mgb3duIGFkZHJlc3MuAAAAAAAAAAAVVXBncmFkZUNvbXBsZXRlZEV2ZW50AAAAAAAAAQAAABFVUEdSQURFX0NPTVBMRVRFRAAAAAAAAAEAAAAAAAAACGNvbnRyYWN0AAAAEwAAAAAAAAAA",
        "AAAABQAAAAAAAAAAAAAAFlBsdWdpblVuaW5zdGFsbGVkRXZlbnQAAAAAAAIAAAAGcGx1Z2luAAAAAAAGdW5pbnN0AAAAAAABAAAAAAAAAAZwbHVnaW4AAAAAABMAAAAAAAAAAg==",
        "AAAABQAAAAAAAAAAAAAAGVBvbGljeUNhbGxiYWNrRmFpbGVkRXZlbnQAAAAAAAACAAAABnBvbGljeQAAAAAACGNiZmFpbGVkAAAAAQAAAAAAAAAOcG9saWN5X2FkZHJlc3MAAAAAABMAAAAAAAAAAg==",
        "AAAABQAAAAAAAAAAAAAAGlBsdWdpblVuaW5zdGFsbEZhaWxlZEV2ZW50AAAAAAACAAAABnBsdWdpbgAAAAAACXVuaW5zdGVycgAAAAAAAAEAAAAAAAAABnBsdWdpbgAAAAAAEwAAAAAAAAAC",
        "AAAAAgAAAONWZXJzaW9uZWQgbWlncmF0aW9uIGRhdGEgZW51bS4KCkVhY2ggdmFyaWFudCBjYXJyaWVzIHRoZSBkYXRhIG5lZWRlZCBmb3IgYSBzcGVjaWZpYyB2ZXJzaW9uIHVwZ3JhZGUuClRoZSBgbWlncmF0ZWAgZW50cnkgcG9pbnQgYWNjZXB0cyB0aGlzIGVudW0gYW5kIHVzZXMgdGhlIHN0b3JlZApgQ09OVFJBQ1RfVkVSU0lPTmAgdG8gZGV0ZXJtaW5lIHdoaWNoIHVwZ3JhZGUgcGF0aCB0byBleGVjdXRlLgAAAAAAAAAADU1pZ3JhdGlvbkRhdGEAAAAAAAAFAAAAAQAAAAAAAAAGVjFUb1YyAAAAAAABAAAH0AAAABNWMVRvVjJNaWdyYXRpb25EYXRhAAAAAAAAAAAAAAAABlYyVG9WMwAAAAAAAQAAAAAAAAAGVjJUb1Y0AAAAAAABAAAH0AAAAAtQYXVzZUNvbmZpZwAAAAABAAAAAAAAAAZWM1RvVjQAAAAAAAEAAAfQAAAAC1BhdXNlQ29uZmlnAAAAAAAAAABEQ29tcGxldGVzIGFuIHVwZ3JhZGUgdGhhdCBrZWVwcyB0aGUgc3RvcmVkIHZlcnNpb24uIENoYW5nZXMgbm8gZGF0YS4AAAAETm9uZQ==",
        "AAAAAgAAAAAAAAAAAAAAC1NpZ25lclByb29mAAAAAAYAAAABAAAAAAAAAAdFZDI1NTE5AAAAAAEAAAPuAAAAQAAAAAEAAAAAAAAACVNlY3AyNTZyMQAAAAAAAAEAAAPuAAAAQAAAAAEAAAAAAAAACFdlYmF1dGhuAAAAAQAAB9AAAAARV2ViYXV0aG5TaWduYXR1cmUAAAAAAAABAAAAAAAAAAhNdWx0aXNpZwAAAAEAAAPsAAAH0AAAAAlTaWduZXJLZXkAAAAAAAfQAAAAC1NpZ25lclByb29mAAAAAAEAAAAAAAAAB01sRHNhNjUAAAAAAQAAA+4AAAztAAAAAQAAAAAAAAAHTWxEc2E4NwAAAAABAAAD7gAAEhM=",
        "AAAAAQAAAAAAAAAAAAAAD1NpZ25hdHVyZVByb29mcwAAAAABAAAAAAAAAAEwAAAAAAAD7AAAB9AAAAAJU2lnbmVyS2V5AAAAAAAH0AAAAAtTaWduZXJQcm9vZgA=",
        "AAAAAQAAAAAAAAAAAAAAEVdlYmF1dGhuU2lnbmF0dXJlAAAAAAAAAwAAAAAAAAASYXV0aGVudGljYXRvcl9kYXRhAAAAAAAOAAAAAAAAABBjbGllbnRfZGF0YV9qc29uAAAADgAAAAAAAAAJc2lnbmF0dXJlAAAAAAAD7gAAAEA=",
        "AAAAAAAAAAAAAAAHbWlncmF0ZQAAAAABAAAAAAAAAA5taWdyYXRpb25fZGF0YQAAAAAH0AAAAA1NaWdyYXRpb25EYXRhAAAAAAAAAA==",
        "AAAAAAAAAAAAAAAHdXBncmFkZQAAAAABAAAAAAAAAA1uZXdfd2FzbV9oYXNoAAAAAAAD7gAAACAAAAAA",
        "AAAAAAAAAAAAAAAKYWRkX3NpZ25lcgAAAAAAAQAAAAAAAAAGc2lnbmVyAAAAAAfQAAAABlNpZ25lcgAAAAAAAQAAA+kAAAACAAAH0AAAABFTbWFydEFjY291bnRFcnJvcgAAAA==",
        "AAAAAAAAAAAAAAAKZ2V0X3NpZ25lcgAAAAAAAQAAAAAAAAAKc2lnbmVyX2tleQAAAAAH0AAAAAlTaWduZXJLZXkAAAAAAAABAAAD6QAAB9AAAAAGU2lnbmVyAAAAAAfQAAAAEVNtYXJ0QWNjb3VudEVycm9yAAAA",
        "AAAAAAAAAAAAAAAKaGFzX3NpZ25lcgAAAAAAAQAAAAAAAAAKc2lnbmVyX2tleQAAAAAH0AAAAAlTaWduZXJLZXkAAAAAAAABAAAD6QAAAAEAAAfQAAAAEVNtYXJ0QWNjb3VudEVycm9yAAAA",
        "AAAAAAAAAAAAAAALaXNfZGVwbG95ZWQAAAAAAAAAAAEAAAAB",
        "AAAAAAAAAsRDdXN0b20gYXV0aG9yaXphdGlvbiBmdW5jdGlvbiBpbnZva2VkIGJ5IHRoZSBTb3JvYmFuIHJ1bnRpbWUuCgpUaGlzIGZ1bmN0aW9uIGltcGxlbWVudHMgdGhlIGFjY291bnQncyBhdXRob3JpemF0aW9uIGxvZ2ljIHdpdGggb3B0aW1pemF0aW9ucyBmb3IgU3RlbGxhciBjb3N0czoKMS4gVmVyaWZpZXMgdGhhdCBhbGwgcHJvdmlkZWQgc2lnbmF0dXJlcyBhcmUgY3J5cHRvZ3JhcGhpY2FsbHkgdmFsaWQKMi4gQ2hlY2tzIHRoYXQgYXQgbGVhc3Qgb25lIGF1dGhvcml6ZWQgc2lnbmVyIGhhcyBhcHByb3ZlZCBlYWNoIG9wZXJhdGlvbgozLiBFbnN1cmVzIHNpZ25lcnMgaGF2ZSB0aGUgcmVxdWlyZWQgcGVybWlzc2lvbnMgZm9yIHRoZSByZXF1ZXN0ZWQgb3BlcmF0aW9ucwoKCiMgQXJndW1lbnRzCiogYGVudmAgLSBUaGUgY29udHJhY3QgZW52aXJvbm1lbnQKKiBgc2lnbmF0dXJlX3BheWxvYWRgIC0gSGFzaCBvZiB0aGUgZGF0YSB0aGF0IHdhcyBzaWduZWQKKiBgYXV0aF9wYXlsb2Fkc2AgLSBNYXAgb2Ygc2lnbmVyIGtleXMgdG8gdGhlaXIgc2lnbmF0dXJlIHByb29mcwoqIGBhdXRoX2NvbnRleHRzYCAtIExpc3Qgb2Ygb3BlcmF0aW9ucyBiZWluZyBhdXRob3JpemVkCgojIFJldHVybnMKKiBgT2soKCkpYCBpZiBhdXRob3JpemF0aW9uIHN1Y2NlZWRzCiogYEVycihFcnJvcilgIGlmIGF1dGhvcml6YXRpb24gZmFpbHMgZm9yIGFueSByZWFzb24AAAAMX19jaGVja19hdXRoAAAAAwAAAAAAAAARc2lnbmF0dXJlX3BheWxvYWQAAAAAAAPuAAAAIAAAAAAAAAANYXV0aF9wYXlsb2FkcwAAAAAAB9AAAAAPU2lnbmF0dXJlUHJvb2ZzAAAAAAAAAAANYXV0aF9jb250ZXh0cwAAAAAAA+oAAAfQAAAAB0NvbnRleHQAAAAAAQAAA+kAAAACAAAH0AAAABFTbWFydEFjY291bnRFcnJvcgAAAA==",
        "AAAAAAAAAAAAAAANX19jb25zdHJ1Y3RvcgAAAAAAAAMAAAAAAAAAB3NpZ25lcnMAAAAD6gAAB9AAAAAGU2lnbmVyAAAAAAAAAAAAB3BsdWdpbnMAAAAD6gAAABMAAAAAAAAADHBhdXNlX2NvbmZpZwAAA+gAAAfQAAAAC1BhdXNlQ29uZmlnAAAAAAA=",
        "AAAAAAAAAAAAAAANcmV2b2tlX3NpZ25lcgAAAAAAAAEAAAAAAAAACnNpZ25lcl9rZXkAAAAAB9AAAAAJU2lnbmVyS2V5AAAAAAAAAQAAA+kAAAACAAAH0AAAABFTbWFydEFjY291bnRFcnJvcgAAAA==",
        "AAAAAAAAAAAAAAANdXBkYXRlX3NpZ25lcgAAAAAAAAEAAAAAAAAABnNpZ25lcgAAAAAH0AAAAAZTaWduZXIAAAAAAAEAAAPpAAAAAgAAB9AAAAARU21hcnRBY2NvdW50RXJyb3IAAAA=",
        "AAAAAAAAAAAAAAAOaW5zdGFsbF9wbHVnaW4AAAAAAAEAAAAAAAAABnBsdWdpbgAAAAAAEwAAAAEAAAPpAAAAAgAAB9AAAAARU21hcnRBY2NvdW50RXJyb3IAAAA=",
        "AAAAAAAAAAAAAAAQZ2V0X3BhdXNlX2NvbmZpZwAAAAAAAAABAAAD6AAAB9AAAAALUGF1c2VDb25maWcA",
        "AAAAAAAAAAAAAAAQdW5pbnN0YWxsX3BsdWdpbgAAAAEAAAAAAAAABnBsdWdpbgAAAAAAEwAAAAEAAAPpAAAAAgAAB9AAAAARU21hcnRBY2NvdW50RXJyb3IAAAA=",
        "AAAAAAAAAAAAAAATaXNfcGx1Z2luX2luc3RhbGxlZAAAAAABAAAAAAAAAAZwbHVnaW4AAAAAABMAAAABAAAAAQ==",
        "AAAAAQAAAblEYXRhIHJlcXVpcmVkIGJ5IHRoZSBtaWdyYXRpb24gZnVuY3Rpb24uCgpUaGUgY2FsbGVyIG11c3QgcHJvdmlkZToKLSBgc2lnbmVyc190b19taWdyYXRlYDogdGhlIGxpc3Qgb2YgdjEgc2lnbmVyIGtleXMgdGhhdCBuZWVkIG1pZ3JhdGlvbgotIGBleHBlY3RlZF9zaWduZXJfY291bnRgOiBtdXN0IGVxdWFsIGBzaWduZXJzX3RvX21pZ3JhdGUubGVuKClgOyBjYXRjaGVzIGRyaWZ0CmJldHdlZW4gdGhlIGRlY2xhcmVkIGludGVudCBhbmQgdGhlIGFjdHVhbCBiYXRjaAotIGBleHBlY3RlZF9hZG1pbl9jb3VudGA6IG11c3QgZXF1YWwgdGhlIHN0b3JlZCBgQURNSU5fQ09VTlRfS0VZYCBBTkQgdGhlIG51bWJlcgpvZiBhZG1pbnMgaW5zaWRlIGBzaWduZXJzX3RvX21pZ3JhdGVgOyBlbmZvcmNlcyB0aGF0IGV2ZXJ5IGFkbWluIGlzIG1pZ3JhdGVkCmluIHRoZSBzYW1lIGNhbGwAAAAAAAAAAAAAE1YxVG9WMk1pZ3JhdGlvbkRhdGEAAAAAAwAAAAAAAAAUZXhwZWN0ZWRfYWRtaW5fY291bnQAAAAEAAAAAAAAABVleHBlY3RlZF9zaWduZXJfY291bnQAAAAAAAAEAAAAAAAAABJzaWduZXJzX3RvX21pZ3JhdGUAAAAAA+oAAAfQAAAAC1YxU2lnbmVyS2V5AA==",
        "AAAAAgAAAAAAAAAAAAAAC1YxU2lnbmVyS2V5AAAAAAIAAAABAAAAAAAAAAdFZDI1NTE5AAAAAAEAAAPuAAAAIAAAAAEAAAAAAAAACVNlY3AyNTZyMQAAAAAAAAEAAAAO",
        "AAAABQAAAGBFbWl0dGVkIG9uY2Ugd2hlbiBhIGNvbnRyYWN0IGlzIGluaXRpYWxpemVkLiBUaGUgZGF0YSBpcyB0aGUgaW5pdGlhbGl6ZWQKY29udHJhY3QncyBvd24gYWRkcmVzcy4AAAAAAAAAEEluaXRpYWxpemVkRXZlbnQAAAABAAAAC0lOSVRJQUxJWkVEAAAAAAEAAAAAAAAACGNvbnRyYWN0AAAAEwAAAAAAAAAA",
        "AAAABAAAAAAAAAAAAAAAEkluaXRpYWxpemFibGVFcnJvcgAAAAAAAgAAAAAAAAASQWxyZWFkeUluaXRpYWxpemVkAAAAAAAAAAAAAAAAAA5Ob3RJbml0aWFsaXplZAAAAAAAAQ==",
        "AAAAAQAAAHpUaGUgcmVnaXN0cnkgYSB2ZXJzaW9uIDQgd2FsbGV0IGFza3Mgb24gZXZlcnkgb3BlcmF0aW9uLCBhbmQgdGhlIHdhbGxldCdzCnByb2plY3Qga2V5IHRoZXJlIChrZWNjYWsyNTYgb2YgdGhlIHByb2plY3QgaWQpLgAAAAAAAAAAAAtQYXVzZUNvbmZpZwAAAAACAAAAAAAAAAtwcm9qZWN0X2tleQAAAAPuAAAAIAAAAAAAAAAIcmVnaXN0cnkAAAAT",
        "AAAABAAAAAAAAAAAAAAAEVNtYXJ0QWNjb3VudEVycm9yAAAAAAAAKgAAAAAAAAASQWxyZWFkeUluaXRpYWxpemVkAAAAAAAAAAAAAAAAAA5Ob3RJbml0aWFsaXplZAAAAAAAAQAAAAAAAAAbQWNjb3VudEluaXRpYWxpemF0aW9uRmFpbGVkAAAAAAIAAAAAAAAAFFN0b3JhZ2VFbnRyeU5vdEZvdW5kAAAACgAAAAAAAAAZU3RvcmFnZUVudHJ5QWxyZWFkeUV4aXN0cwAAAAAAAAsAAAAAAAAACU5vU2lnbmVycwAAAAAAABQAAAAAAAAAE1NpZ25lckFscmVhZHlFeGlzdHMAAAAAFQAAAAAAAAAOU2lnbmVyTm90Rm91bmQAAAAAABYAAAAAAAAADVNpZ25lckV4cGlyZWQAAAAAAAAXAAAAAAAAABdDYW5ub3RSZXZva2VBZG1pblNpZ25lcgAAAAAYAAAAAAAAABhDYW5ub3REb3duZ3JhZGVMYXN0QWRtaW4AAAAZAAAAAAAAABFNYXhTaWduZXJzUmVhY2hlZAAAAAAAABoAAAAAAAAAGU1hdGNoaW5nU2lnbmF0dXJlTm90Rm91bmQAAAAAAAAoAAAAAAAAABtTaWduYXR1cmVWZXJpZmljYXRpb25GYWlsZWQAAAAAKQAAAAAAAAAQSW52YWxpZFByb29mVHlwZQAAACoAAAAAAAAAE05vUHJvb2ZzSW5BdXRoRW50cnkAAAAAKwAAAAAAAAAgQ2xpZW50RGF0YUpzb25JbmNvcnJlY3RDaGFsbGVuZ2UAAAAsAAAAAAAAAB1JbnZhbGlkV2ViYXV0aG5DbGllbnREYXRhSnNvbgAAAAAAAC0AAAAAAAAAFEludmFsaWRXZWJhdXRobkZsYWdzAAAAMgAAAAAAAAAXTXVsdGlzaWdUaHJlc2hvbGROb3RNZXQAAAAALgAAAAAAAAAYTXVsdGlzaWdJbnZhbGlkVGhyZXNob2xkAAAALwAAAAAAAAAWTXVsdGlzaWdNZW1iZXJOb3RGb3VuZAAAAAAAMAAAAAAAAAAYTXVsdGlzaWdEdXBsaWNhdGVkTWVtYmVyAAAAMQAAAAAAAAAXSW5zdWZmaWNpZW50UGVybWlzc2lvbnMAAAAAPAAAAAAAAAAhSW5zdWZmaWNpZW50UGVybWlzc2lvbnNPbkNyZWF0aW9uAAAAAAAAPQAAAAAAAAANSW52YWxpZFBvbGljeQAAAAAAAFAAAAAAAAAAEEludmFsaWRUaW1lUmFuZ2UAAABRAAAAAAAAABNJbnZhbGlkTm90QWZ0ZXJUaW1lAAAAAFIAAAAAAAAAH1BvbGljeUNsaWVudEluaXRpYWxpemF0aW9uRXJyb3IAAAAAUwAAAAAAAAAOUGx1Z2luTm90Rm91bmQAAAAAAGQAAAAAAAAAFlBsdWdpbkFscmVhZHlJbnN0YWxsZWQAAAAAAGUAAAAAAAAAGlBsdWdpbkluaXRpYWxpemF0aW9uRmFpbGVkAAAAAABmAAAAAAAAABJQbHVnaW5PbkF1dGhGYWlsZWQAAAAAAGcAAAAAAAAAEU1heFBsdWdpbnNSZWFjaGVkAAAAAAAAaAAAAAAAAAAMV2FsbGV0UGF1c2VkAAAAeAAAAAAAAAAYUGF1c2VSZWdpc3RyeVVucmVhY2hhYmxlAAAAeQAAAAAAAAAYTWlncmF0aW9uVmVyc2lvbk1pc21hdGNoAAAETQAAAAAAAAAXTWlncmF0aW9uU2lnbmVyTm90Rm91bmQAAAAETgAAAAAAAAAbTWlncmF0aW9uU2lnbmVyVHlwZU1pc21hdGNoAAAABE8AAAAAAAAAFk1pZ3JhdGlvbkNvdW50TWlzbWF0Y2gAAAAABFAAAAAAAAAAG01pZ3JhdGlvbkFkbWluQ291bnRNaXNtYXRjaAAAAARRAAAAAAAAAAhOb3RGb3VuZAAAA+g=",
        "AAAAAgAAAAAAAAAAAAAABlNpZ25lcgAAAAAABgAAAAEAAAAAAAAAB0VkMjU1MTkAAAAAAgAAB9AAAAANRWQyNTUxOVNpZ25lcgAAAAAAB9AAAAAKU2lnbmVyUm9sZQAAAAAAAQAAAAAAAAAJU2VjcDI1NnIxAAAAAAAAAgAAB9AAAAAPU2VjcDI1NnIxU2lnbmVyAAAAB9AAAAAKU2lnbmVyUm9sZQAAAAAAAQAAAAAAAAAIV2ViYXV0aG4AAAACAAAH0AAAAA5XZWJhdXRoblNpZ25lcgAAAAAH0AAAAApTaWduZXJSb2xlAAAAAAABAAAAAAAAAAhNdWx0aXNpZwAAAAIAAAfQAAAADk11bHRpc2lnU2lnbmVyAAAAAAfQAAAAClNpZ25lclJvbGUAAAAAAAEAAAAAAAAAB01sRHNhNjUAAAAAAgAAB9AAAAANTWxEc2E2NVNpZ25lcgAAAAAAB9AAAAAKU2lnbmVyUm9sZQAAAAAAAQAAAAAAAAAHTWxEc2E4NwAAAAACAAAH0AAAAA1NbERzYTg3U2lnbmVyAAAAAAAH0AAAAApTaWduZXJSb2xlAAA=",
        "AAAAAgAAAAAAAAAAAAAACVNpZ25lcktleQAAAAAAAAYAAAABAAAAAAAAAAdFZDI1NTE5AAAAAAEAAAPuAAAAIAAAAAEAAAAAAAAACVNlY3AyNTZyMQAAAAAAAAEAAAPuAAAAQQAAAAEAAAAAAAAACFdlYmF1dGhuAAAAAQAAAA4AAAABAAAAAAAAAAhNdWx0aXNpZwAAAAEAAAPuAAAAIAAAAAEAAAAAAAAAB01sRHNhNjUAAAAAAQAAA+4AAAAgAAAAAQAAAAAAAAAHTWxEc2E4NwAAAAABAAAD7gAAACA=",
        "AAAAAgAAAAAAAAAAAAAAClNpZ25lclJvbGUAAAAAAAIAAAAAAAAAAAAAAAVBZG1pbgAAAAAAAAEAAACdU3RhbmRhcmQgc2lnbmVyIHdpdGggb3B0aW9uYWwgcG9saWNpZXMgYW5kIGFuIG9wdGlvbmFsIGV4cGlyYXRpb24gdGltZXN0YW1wLgpUaGUgYHU2NGAgaXMgYSBVbml4IHRpbWVzdGFtcCBhZnRlciB3aGljaCB0aGUgc2lnbmVyIGV4cGlyZXMuIDAgPSBubyBleHBpcmF0aW9uLgAAAAAAAAhTdGFuZGFyZAAAAAIAAAPoAAAD6gAAB9AAAAAMU2lnbmVyUG9saWN5AAAABg==",
        "AAAAAgAAAAAAAAAAAAAADFNpZ25lclBvbGljeQAAAAIAAAABAAAAAAAAABNUb2tlblRyYW5zZmVyUG9saWN5AAAAAAEAAAfQAAAAE1Rva2VuVHJhbnNmZXJQb2xpY3kAAAAAAQAAAAAAAAAORXh0ZXJuYWxQb2xpY3kAAAAAAAEAAAfQAAAADkV4dGVybmFsUG9saWN5AAA=",
        "AAAAAQAAAAAAAAAAAAAADUVkMjU1MTlTaWduZXIAAAAAAAABAAAAAAAAAApwdWJsaWNfa2V5AAAAAAPuAAAAIA==",
        "AAAAAQAAAAAAAAAAAAAADU1sRHNhNjVTaWduZXIAAAAAAAABAAAAAAAAAApwdWJsaWNfa2V5AAAAAAPuAAAHoA==",
        "AAAAAQAAAAAAAAAAAAAADU1sRHNhODdTaWduZXIAAAAAAAABAAAAAAAAAApwdWJsaWNfa2V5AAAAAAPuAAAKIA==",
        "AAAAAQAAANVFeHRlcm5hbCBkZWxlZ2F0aW9uIHRoYXQgZm9yd2FyZHMgdGhlIGV2YWx1YXRpbmcgYFNpZ25lcktleWAgYW5kIHVzZXMgYQpgUmVzdWx0YC1yZXR1cm5pbmcgdHJhaXQsIGxldHRpbmcgdGhlIGV4dGVybmFsIGNvbnRyYWN0IGRpZmZlcmVudGlhdGUKYmV0d2VlbiBzaWduZXJzIGFuZCBzaWduYWwgaW50ZW50aW9uYWwgcmVqZWN0aW9uIHZzLiB0ZWNobmljYWwgZmFpbHVyZS4AAAAAAAAAAAAADkV4dGVybmFsUG9saWN5AAAAAAABAAAAAAAAAA5wb2xpY3lfYWRkcmVzcwAAAAAAEw==",
        "AAAAAgAAAAAAAAAAAAAADk11bHRpc2lnTWVtYmVyAAAAAAAFAAAAAQAAAAAAAAAHRWQyNTUxOQAAAAABAAAH0AAAAA1FZDI1NTE5U2lnbmVyAAAAAAAAAQAAAAAAAAAJU2VjcDI1NnIxAAAAAAAAAQAAB9AAAAAPU2VjcDI1NnIxU2lnbmVyAAAAAAEAAAAAAAAACFdlYmF1dGhuAAAAAQAAB9AAAAAOV2ViYXV0aG5TaWduZXIAAAAAAAEAAAAAAAAAB01sRHNhNjUAAAAAAQAAB9AAAAANTWxEc2E2NVNpZ25lcgAAAAAAAAEAAAAAAAAAB01sRHNhODcAAAAAAQAAB9AAAAANTWxEc2E4N1NpZ25lcgAAAA==",
        "AAAAAQAAAAAAAAAAAAAADk11bHRpc2lnU2lnbmVyAAAAAAADAAAAAAAAAAJpZAAAAAAD7gAAACAAAAAAAAAAB21lbWJlcnMAAAAD6gAAB9AAAAAOTXVsdGlzaWdNZW1iZXIAAAAAAAAAAAAJdGhyZXNob2xkAAAAAAAABA==",
        "AAAAAQAAAAAAAAAAAAAADldlYmF1dGhuU2lnbmVyAAAAAAACAAAAAAAAAAZrZXlfaWQAAAAAAA4AAAAAAAAACnB1YmxpY19rZXkAAAAAA+4AAABB",
        "AAAAAQAAAAAAAAAAAAAAD1NlY3AyNTZyMVNpZ25lcgAAAAABAAAAAAAAAApwdWJsaWNfa2V5AAAAAAPuAAAAQQ==",
        "AAAAAQAAAJRBIGJ1aWx0LWluIHBvbGljeSB0aGF0IHJlc3RyaWN0cyBhIFN0YW5kYXJkIHNpZ25lciB0byBvbmx5IHRyYW5zZmVycmluZwphIHNwZWNpZmljIFNBQyB0b2tlbiwgd2l0aCBjdW11bGF0aXZlIHNwZW5kaW5nIGxpbWl0cyBhbmQgb3B0aW9uYWwgZmVhdHVyZXMuAAAAAAAAABNUb2tlblRyYW5zZmVyUG9saWN5AAAAAAYAAABpQWxsb3dlZCByZWNpcGllbnQgYWRkcmVzc2VzLiBOb25lID0gYW55IHJlY2lwaWVudCBpcyBhbGxvd2VkOyBTb21lKFtdKSA9IG5vIHJlY2lwaWVudCBhbGxvd2VkIChkZW55IGFsbCkuAAAAAAAAEmFsbG93ZWRfcmVjaXBpZW50cwAAAAAD6AAAA+oAAAATAAAAQlVuaXggdGltZXN0YW1wIGFmdGVyIHdoaWNoIHRoaXMgcG9saWN5IGV4cGlyZXMuIDAgPSBubyBleHBpcmF0aW9uLgAAAAAACmV4cGlyYXRpb24AAAAAAAYAAACgTWF4aW11bSBjdW11bGF0aXZlIGFtb3VudCAoaW4gdG9rZW4ncyBzbWFsbGVzdCB1bml0KSBhbGxvd2VkIHBlciB3aW5kb3cuCk5vbmUgPSBubyBhbW91bnQgcmVzdHJpY3Rpb247IG90aGVyIGNoZWNrcyAoZXhwaXJhdGlvbiwgdG9rZW4sIHJlY2lwaWVudHMpIHN0aWxsIGFwcGx5LgAAAAVsaW1pdAAAAAAAA+gAAAALAAAAT1VuaXF1ZSBpZGVudGlmaWVyIGZvciB0aGlzIHBvbGljeSBpbnN0YW5jZSwgdXNlZCB0byBzY29wZSB0aGUgc3BlbmRpbmcgdHJhY2tlci4AAAAACXBvbGljeV9pZAAAAAAAA+4AAAAgAAAA9E51bWJlciBvZiBzZWNvbmRzIGFmdGVyIHdoaWNoIHRoZSBzcGVudCBhbW91bnQgcmVzZXRzLiAwID0gbm8gcmVzZXQgKGxpZmV0aW1lIGxpbWl0KS4KSWYgdGhlIHRyYWNrZXIncyBzdG9yYWdlIFRUTCBsYXBzZXMsIHRoZSBhcmNoaXZlZCBlbnRyeSBpcyBhdXRvLXJlc3RvcmVkIHdpdGggaXRzCnByaW9yIHZhbHVlIG9uIG5leHQgYWNjZXNzIChwcm90b2NvbCA+PSAyMyksIHNvIHRoZSB0b3RhbCBzdXJ2aXZlcyBhcmNoaXZhbC4AAAARcmVzZXRfd2luZG93X3NlY3MAAAAAAAAGAAAATFRoZSBTQUMgdG9rZW4gY29udHJhY3QgYWRkcmVzcyB0aGlzIHNpZ25lciBpcyBhbGxvd2VkIHRvIGNhbGwgYHRyYW5zZmVyYCBvbi4AAAAFdG9rZW4AAAAAAAAT",
        "AAAAAgAAAF9Db250cmFjdCBleGVjdXRhYmxlIHVzZWQgZm9yIGNyZWF0aW5nIGEgbmV3IGNvbnRyYWN0IGFuZCB1c2VkIGluCmBDcmVhdGVDb250cmFjdEhvc3RGbkNvbnRleHRgLgAAAAAAAAAAEkNvbnRyYWN0RXhlY3V0YWJsZQAAAAAAAgAAAAEAAAB4RXhlY3V0YWJsZSBzcGVjaWZpZWQgYnkgdGhlIGNvbnRyYWN0IGluc3RhbmNlIGFzIGEgc3BlY2lmaWMgV2FzbSBjb250cmFjdCBjb2RlIGVudHJ5IGlkZW50aWZpZWQgYnkgaXRzIFdhc20gc2hhMjU2IGhhc2guAAAABFdhc20AAAABAAAD7gAAACAAAAABAAAAX0V4ZWN1dGFibGUgcmVmZXJlbmNlIHZpYSBhIHBlcnNpc3RlbnQgc3RvcmFnZSBlbnRyeSBvd25lZCBieSB0aGlzIGNvbnRyYWN0IG9yIGFub3RoZXIgY29udHJhY3QuAAAAAAtFeHRlcm5hbFJlZgAAAAABAAAH0AAAABVDb250cmFjdEV4ZWN1dGFibGVSZWYAAAA=",
        "AAAAAQAAAMBFeGVjdXRhYmxlIHJlZmVyZW5jZWQgdmlhIGEgcGVyc2lzdGVudCBzdG9yYWdlIGVudHJ5IG93bmVkIGJ5IGEgY29udHJhY3QsCmVpdGhlciB0aGlzIGNvbnRyYWN0IG9yIGFub3RoZXIgY29udHJhY3QuCgpUaGUgcGVyc2lzdGVudCBzdG9yYWdlIGVudHJ5IG93bmVkIGJ5IHRoZSBgb3duZXJgIGhhcyB0aGUgYHRhZ2AgYXMgaXRzIGtleS4AAAAAAAAAFUNvbnRyYWN0RXhlY3V0YWJsZVJlZgAAAAAAAAIAAAAAAAAABW93bmVyAAAAAAAAEwAAAAAAAAADdGFnAAAAABA=",
        "AAAAAgAAAONDb250ZXh0IG9mIGEgc2luZ2xlIGF1dGhvcml6ZWQgY2FsbCBwZXJmb3JtZWQgYnkgYW4gYWRkcmVzcy4KCkN1c3RvbSBhY2NvdW50IGNvbnRyYWN0cyB0aGF0IGltcGxlbWVudCBgX19jaGVja19hdXRoYCBzcGVjaWFsIGZ1bmN0aW9uCnJlY2VpdmUgYSBsaXN0IG9mIGBDb250ZXh0YCB2YWx1ZXMgY29ycmVzcG9uZGluZyB0byBhbGwgdGhlIGNhbGxzIHRoYXQKbmVlZCB0byBiZSBhdXRob3JpemVkLgAAAAAAAAAAB0NvbnRleHQAAAAAAwAAAAEAAAAUQ29udHJhY3QgaW52b2NhdGlvbi4AAAAIQ29udHJhY3QAAAABAAAH0AAAAA9Db250cmFjdENvbnRleHQAAAAAAQAAAD1Db250cmFjdCB0aGF0IGhhcyBhIGNvbnN0cnVjdG9yIHdpdGggbm8gYXJndW1lbnRzIGlzIGNyZWF0ZWQuAAAAAAAAFENyZWF0ZUNvbnRyYWN0SG9zdEZuAAAAAQAAB9AAAAAbQ3JlYXRlQ29udHJhY3RIb3N0Rm5Db250ZXh0AAAAAAEAAABEQ29udHJhY3QgdGhhdCBoYXMgYSBjb25zdHJ1Y3RvciB3aXRoIDEgb3IgbW9yZSBhcmd1bWVudHMgaXMgY3JlYXRlZC4AAAAcQ3JlYXRlQ29udHJhY3RXaXRoQ3Rvckhvc3RGbgAAAAEAAAfQAAAAKkNyZWF0ZUNvbnRyYWN0V2l0aENvbnN0cnVjdG9ySG9zdEZuQ29udGV4dAAA",
        "AAAAAQAAAL1BdXRob3JpemF0aW9uIGNvbnRleHQgb2YgYSBzaW5nbGUgY29udHJhY3QgY2FsbC4KClRoaXMgc3RydWN0IGNvcnJlc3BvbmRzIHRvIGEgYHJlcXVpcmVfYXV0aF9mb3JfYXJnc2AgY2FsbCBmb3IgYW4gYWRkcmVzcwpmcm9tIGBjb250cmFjdGAgZnVuY3Rpb24gd2l0aCBgZm5fbmFtZWAgbmFtZSBhbmQgYGFyZ3NgIGFyZ3VtZW50cy4AAAAAAAAAAAAAD0NvbnRyYWN0Q29udGV4dAAAAAADAAAAAAAAAARhcmdzAAAD6gAAAAAAAAAAAAAACGNvbnRyYWN0AAAAEwAAAAAAAAAHZm5fbmFtZQAAAAAR",
        "AAAAAQAAAHZBdXRob3JpemF0aW9uIGNvbnRleHQgZm9yIGBjcmVhdGVfY29udHJhY3RgIGhvc3QgZnVuY3Rpb24gdGhhdCBjcmVhdGVzIGEKbmV3IGNvbnRyYWN0IG9uIGJlaGFsZiBvZiBhdXRob3JpemVyIGFkZHJlc3MuAAAAAAAAAAAAG0NyZWF0ZUNvbnRyYWN0SG9zdEZuQ29udGV4dAAAAAACAAAAAAAAAApleGVjdXRhYmxlAAAAAAfQAAAAEkNvbnRyYWN0RXhlY3V0YWJsZQAAAAAAAAAAAARzYWx0AAAD7gAAACA=",
        "AAAAAQAAANZBdXRob3JpemF0aW9uIGNvbnRleHQgZm9yIGBjcmVhdGVfY29udHJhY3RgIGhvc3QgZnVuY3Rpb24gdGhhdCBjcmVhdGVzIGEKbmV3IGNvbnRyYWN0IG9uIGJlaGFsZiBvZiBhdXRob3JpemVyIGFkZHJlc3MuClRoaXMgaXMgdGhlIHNhbWUgYXMgYENyZWF0ZUNvbnRyYWN0SG9zdEZuQ29udGV4dGAsIGJ1dCBhbHNvIGhhcwpjb250cmFjdCBjb25zdHJ1Y3RvciBhcmd1bWVudHMuAAAAAAAAAAAAKkNyZWF0ZUNvbnRyYWN0V2l0aENvbnN0cnVjdG9ySG9zdEZuQ29udGV4dAAAAAAAAwAAAAAAAAAQY29uc3RydWN0b3JfYXJncwAAA+oAAAAAAAAAAAAAAApleGVjdXRhYmxlAAAAAAfQAAAAEkNvbnRyYWN0RXhlY3V0YWJsZQAAAAAAAAAAAARzYWx0AAAD7gAAACA=",
        "AAAAAgAAAAAAAAAAAAAAC1N0b3JhZ2VUeXBlAAAAAAIAAAAAAAAAAAAAAApQZXJzaXN0ZW50AAAAAAAAAAAAAAAAAAhJbnN0YW5jZQ==",
        "AAAAAgAAAAAAAAAAAAAAEFN0b3JhZ2VPcGVyYXRpb24AAAADAAAAAAAAAAAAAAAFU3RvcmUAAAAAAAAAAAAAAAAAAAZVcGRhdGUAAAAAAAAAAAAAAAAABkRlbGV0ZQAA",
        "AAAABQAAAQBFbWl0dGVkIHdoZW4gYSB2YWx1ZSBpcyBmaXJzdCBzdG9yZWQgdW5kZXIgYSBrZXkuCgpDYXJyaWVzIHRoZSBzYW1lIGB7c3RvcmFnZV90eXBlLCBvcGVyYXRpb259YCBkYXRhIGJvZHkgYXMgdGhlIHVwZGF0ZSBhbmQKZGVsZXRlIGV2ZW50cyBzbyB0aGUgb24tY2hhaW4gcGF5bG9hZCBpcyB1bmlmb3JtIGFjcm9zcyBzdG9yYWdlIG11dGF0aW9uczsKdGhlIG9wZXJhdGlvbiBpcyBhbHdheXMgW2BTdG9yYWdlT3BlcmF0aW9uOjpTdG9yZWBdIGhlcmUuAAAAAAAAABJTdG9yYWdlU3RvcmVkRXZlbnQAAAAAAAIAAAAHc3RvcmFnZQAAAAAFc3RvcmUAAAAAAAACAAAAAAAAAAxzdG9yYWdlX3R5cGUAAAfQAAAAC1N0b3JhZ2VUeXBlAAAAAAAAAAAAAAAACW9wZXJhdGlvbgAAAAAAB9AAAAAQU3RvcmFnZU9wZXJhdGlvbgAAAAAAAAAC",
        "AAAABQAAAFZFbWl0dGVkIHdoZW4gYSB2YWx1ZSBpcyBkZWxldGVkLiBUaGUgb3BlcmF0aW9uIGlzIGFsd2F5cwpbYFN0b3JhZ2VPcGVyYXRpb246OkRlbGV0ZWBdLgAAAAAAAAAAABNTdG9yYWdlRGVsZXRlZEV2ZW50AAAAAAIAAAAHc3RvcmFnZQAAAAAGZGVsZXRlAAAAAAACAAAAAAAAAAxzdG9yYWdlX3R5cGUAAAfQAAAAC1N0b3JhZ2VUeXBlAAAAAAAAAAAAAAAACW9wZXJhdGlvbgAAAAAAB9AAAAAQU3RvcmFnZU9wZXJhdGlvbgAAAAAAAAAC",
        "AAAABQAAAGBFbWl0dGVkIHdoZW4gYW4gZXhpc3RpbmcgdmFsdWUgaXMgdXBkYXRlZC4gVGhlIG9wZXJhdGlvbiBpcyBhbHdheXMKW2BTdG9yYWdlT3BlcmF0aW9uOjpVcGRhdGVgXS4AAAAAAAAAE1N0b3JhZ2VVcGRhdGVkRXZlbnQAAAAAAgAAAAdzdG9yYWdlAAAAAAZ1cGRhdGUAAAAAAAIAAAAAAAAADHN0b3JhZ2VfdHlwZQAAB9AAAAALU3RvcmFnZVR5cGUAAAAAAAAAAAAAAAAJb3BlcmF0aW9uAAAAAAAH0AAAABBTdG9yYWdlT3BlcmF0aW9uAAAAAAAAAAI=",
        "AAAABAAAAAAAAAAAAAAAEFVwZ3JhZGVhYmxlRXJyb3IAAAACAAAAAAAAABNNaWdyYXRpb25Ob3RBbGxvd2VkAAAABEwAAAAAAAAAF01pZ3JhdGlvbkFscmVhZHlQZW5kaW5nAAAABFY=" ]),
      options
    )
  }
  public readonly fromJSON = {
    migrate: this.txFromJSON<null>,
        upgrade: this.txFromJSON<null>,
        add_signer: this.txFromJSON<Result<void>>,
        get_signer: this.txFromJSON<Result<Signer>>,
        has_signer: this.txFromJSON<Result<boolean>>,
        is_deployed: this.txFromJSON<boolean>,
        revoke_signer: this.txFromJSON<Result<void>>,
        update_signer: this.txFromJSON<Result<void>>,
        install_plugin: this.txFromJSON<Result<void>>,
        get_pause_config: this.txFromJSON<Option<PauseConfig>>,
        uninstall_plugin: this.txFromJSON<Result<void>>,
        is_plugin_installed: this.txFromJSON<boolean>
  }
}