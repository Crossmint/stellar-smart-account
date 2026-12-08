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








export interface Client {
  /**
   * Construct and simulate a owner transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  owner: (options?: MethodOptions) => Promise<AssembledTransaction<string>>

  /**
   * Construct and simulate a set_global_pause transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  set_global_pause: ({paused}: {paused: boolean}, options?: MethodOptions) => Promise<AssembledTransaction<null>>

  /**
   * Construct and simulate a set_wallet_pause transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  set_wallet_pause: ({wallet, paused}: {wallet: string, paused: boolean}, options?: MethodOptions) => Promise<AssembledTransaction<null>>

  /**
   * Construct and simulate a required_cosigner transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  required_cosigner: ({wallet, project_key}: {wallet: string, project_key: Buffer}, options?: MethodOptions) => Promise<AssembledTransaction<Option<string>>>

  /**
   * Construct and simulate a set_project_pause transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  set_project_pause: ({project_key, paused}: {project_key: Buffer, paused: boolean}, options?: MethodOptions) => Promise<AssembledTransaction<null>>

  /**
   * Construct and simulate a set_wallet_release transaction. Returns an `AssembledTransaction` object which will have a `result` field containing the result of the simulation. If this transaction changes contract state, you will need to call `signAndSend()` on the returned object.
   */
  set_wallet_release: ({wallet, released}: {wallet: string, released: boolean}, options?: MethodOptions) => Promise<AssembledTransaction<null>>

}
export class Client extends ContractClient {
  static async deploy<T = Client>(
        /** Constructor/Initialization Args for the contract's `__constructor` method */
        {owner}: {owner: string},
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
    return ContractClient.deploy({owner}, options)
  }
  constructor(public readonly options: ContractClientOptions) {
    super(
      new ContractSpec([ "AAAABQAAAAAAAAAAAAAAE0dsb2JhbFBhdXNlU2V0RXZlbnQAAAAAAgAAAAVwYXVzZQAAAAAAAAZnbG9iYWwAAAAAAAEAAAAAAAAABnBhdXNlZAAAAAAAAQAAAAAAAAAC",
        "AAAABQAAAAAAAAAAAAAAE1dhbGxldFBhdXNlU2V0RXZlbnQAAAAAAgAAAAVwYXVzZQAAAAAAAAZ3YWxsZXQAAAAAAAIAAAAAAAAABndhbGxldAAAAAAAEwAAAAAAAAAAAAAABnBhdXNlZAAAAAAAAQAAAAAAAAAC",
        "AAAABQAAAAAAAAAAAAAAFFByb2plY3RQYXVzZVNldEV2ZW50AAAAAgAAAAVwYXVzZQAAAAAAAAdwcm9qZWN0AAAAAAIAAAAAAAAAC3Byb2plY3Rfa2V5AAAAA+4AAAAgAAAAAAAAAAAAAAAGcGF1c2VkAAAAAAABAAAAAAAAAAI=",
        "AAAABQAAAAAAAAAAAAAAFVdhbGxldFJlbGVhc2VTZXRFdmVudAAAAAAAAAIAAAAFcGF1c2UAAAAAAAAHcmVsZWFzZQAAAAACAAAAAAAAAAZ3YWxsZXQAAAAAABMAAAAAAAAAAAAAAAhyZWxlYXNlZAAAAAEAAAAAAAAAAg==",
        "AAAAAAAAAAAAAAAFb3duZXIAAAAAAAAAAAAAAQAAABM=",
        "AAAAAAAAAAAAAAANX19jb25zdHJ1Y3RvcgAAAAAAAAEAAAAAAAAABW93bmVyAAAAAAAAEwAAAAA=",
        "AAAAAAAAAAAAAAAQc2V0X2dsb2JhbF9wYXVzZQAAAAEAAAAAAAAABnBhdXNlZAAAAAAAAQAAAAA=",
        "AAAAAAAAAAAAAAAQc2V0X3dhbGxldF9wYXVzZQAAAAIAAAAAAAAABndhbGxldAAAAAAAEwAAAAAAAAAGcGF1c2VkAAAAAAABAAAAAA==",
        "AAAAAAAAAAAAAAARcmVxdWlyZWRfY29zaWduZXIAAAAAAAACAAAAAAAAAAZ3YWxsZXQAAAAAABMAAAAAAAAAC3Byb2plY3Rfa2V5AAAAA+4AAAAgAAAAAQAAA+gAAAAT",
        "AAAAAAAAAAAAAAARc2V0X3Byb2plY3RfcGF1c2UAAAAAAAACAAAAAAAAAAtwcm9qZWN0X2tleQAAAAPuAAAAIAAAAAAAAAAGcGF1c2VkAAAAAAABAAAAAA==",
        "AAAAAAAAAAAAAAASc2V0X3dhbGxldF9yZWxlYXNlAAAAAAACAAAAAAAAAAZ3YWxsZXQAAAAAABMAAAAAAAAACHJlbGVhc2VkAAAAAQAAAAA=" ]),
      options
    )
  }
  public readonly fromJSON = {
    owner: this.txFromJSON<string>,
        set_global_pause: this.txFromJSON<null>,
        set_wallet_pause: this.txFromJSON<null>,
        required_cosigner: this.txFromJSON<Option<string>>,
        set_project_pause: this.txFromJSON<null>,
        set_wallet_release: this.txFromJSON<null>
  }
}