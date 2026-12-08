# Kill switch interface (PoC, testnet only)

Status: approved by the lead on 2026-12-07. The Wasm files and bindings are in "Artifacts", the scenario 10 numbers in "Costs".

## How a paused operation is authorized

1. A version 4 wallet checks its own signers, as version 3 does.
2. It calls `required_cosigner(wallet, project_key)` on the registry.
3. `None`: the operation is authorized. `Some(pauser)`: the auth entry must carry the pauser account as a delegate. The wallet calls `env.custom_account().delegate_auth(&pauser)` (CAP-71), and the host runs the pauser account's `__check_auth` with the same payload and contexts.

Proof on the test host: `contracts/smart-account/src/tests/delegated_cosign_test.rs`. The pauser account there is `contracts/smart-account/testdata/smart_account_v3.wasm` with one ML-DSA-65 admin.

Testnet reported protocol version 30 on 2026-12-07 (ledger 6133540). Delegation needs protocol 27 or later.

## PausableRegistry

New crate `contracts/pausable-registry`. The trait `PausableRegistryInterface` and its client `PausableRegistryClient` live in `contracts/smart-account-interfaces`.

| Function | Arguments | Returns | Approval |
| --- | --- | --- | --- |
| `__constructor` | `owner: Address` | | none |
| `set_global_pause` | `paused: bool` | | owner |
| `set_project_pause` | `project_key: BytesN<32>, paused: bool` | | owner |
| `set_wallet_pause` | `wallet: Address, paused: bool` | | owner |
| `set_wallet_release` | `wallet: Address, released: bool` | | owner |
| `required_cosigner` | `wallet: Address, project_key: BytesN<32>` | `Option<Address>` | none |
| `owner` | | `Address` | none |

Rules:

- A wallet is paused when its wallet flag is set, or its project flag is set, or the global flag is set and the wallet is not released.
- `required_cosigner` returns `Some(owner)` when the wallet is paused and `None` otherwise.
- The owner is the pauser account. It approves the registry writes and co-signs paused operations.
- Writes can be repeated with the same value. Setting `false` deletes the entry.
- The registry has no error codes. A write without the owner's approval fails with the host error `Error(Auth, InvalidAction)`.
- `project_key` is keccak256 of the UTF-8 bytes of the project id. The contracts never hash it. The API passes the same 32 bytes to the wallet and to the registry.

Storage, keys of the `contracttype` enum `RegistryKey`:

| Key | Storage | Value |
| --- | --- | --- |
| `Owner` | instance | `Address` |
| `GlobalPause` | instance | `bool`, absent means `false` |
| `ProjectPause(BytesN<32>)` | persistent | `true`, absent when not set |
| `WalletPause(Address)` | persistent | `true`, absent when not set |
| `WalletRelease(Address)` | persistent | `true`, absent when not set |

A key encodes as an `ScVal::Vec`, for example `[Symbol("WalletPause"), Address(<wallet>)]`. Writes and reads extend the instance and every present flag to 30 days when it has less than 7 days left, as the wallet does (`contracts/smart-account/src/config.rs:9-12`).

`required_cosigner` reads all three persistent keys every time, set or not. So the footprint of a wallet operation does not change with the pause state.

Events:

| Topics | Data |
| --- | --- |
| `["pause", "global"]` | `{ paused: bool }` |
| `["pause", "project"]` | `{ project_key: BytesN<32>, paused: bool }` |
| `["pause", "wallet"]` | `{ wallet: Address, paused: bool }` |
| `["pause", "release"]` | `{ wallet: Address, released: bool }` |

## Wallet version 4

Changes against version 3:

| What | Value |
| --- | --- |
| `CURRENT_CONTRACT_VERSION` | `4` |
| New instance key | `symbol_short!("pause_cfg")` holding `PauseConfig` |
| New errors | `WalletPaused = 120`, `PauseRegistryUnreachable = 121` |
| New view | `get_pause_config() -> Option<PauseConfig>` |
| Constructor | third argument `pause_config: Option<PauseConfig>` |
| Migration data | new variants `V2ToV4(PauseConfig)` and `V3ToV4(PauseConfig)` |

`PauseConfig` lives in `contracts/smart-account-interfaces`:

```rust
#[contracttype]
pub struct PauseConfig {
    pub registry: Address,
    pub project_key: BytesN<32>,
}
```

It encodes as `ScVal::Map { "project_key": Bytes(32), "registry": Address }`, with the keys sorted.

The check in `__check_auth` (`contracts/smart-account/src/account.rs:582`) runs after the signer check:

```rust
Authorizer::check(&env, signature_payload, &auth_payloads, &auth_contexts)?;
Self::require_pause_cosigner(&env)?; // new
Authorizer::call_plugins_on_auth(&env, &auth_contexts)?;
```

| State | Result |
| --- | --- |
| No `pause_cfg` stored | no registry call, same as version 3 |
| Registry returns `None` | same as version 3 |
| Registry returns `Some(cosigner)`, no delegate with that address | `Err(WalletPaused)`, `#120` |
| Registry returns `Some(cosigner)`, delegate present | host runs the pauser account's `__check_auth`; a bad co-signature fails with the host's crypto error |
| Registry call fails | auth fails; the wallet does not use a `try_` call |

A wallet has no `pause_cfg` when it was created with `None`, or between its `upgrade` and `migrate` calls.

`pause_cfg` is written once, by the constructor or by `migrate`. There is no setter. A second write fails with `StorageEntryAlreadyExists` (`#11`).

Before it writes `pause_cfg`, the wallet calls `required_cosigner(wallet, project_key)` once through the `try_` client. If the registry does not answer, creation or `migrate` fails with `PauseRegistryUnreachable` (`#121`) and nothing is written. A registry that answers "paused" is accepted. Without this check, a wrong registry address would block every later operation, `upgrade` included.

A refused paused operation fails as a transaction with `Error(Auth, InvalidAction)`. The diagnostic events of a simulation in enforcing mode show the wallet's `Error(Contract, #120)`.

### New wallet on version 4

```rust
fn __constructor(
    env: Env,
    signers: Vec<Signer>,
    plugins: Vec<Address>,
    pause_config: Option<PauseConfig>,
);
```

The factory call does not change: `ContractDeploymentArgs { wasm_hash: <v4 hash>, salt, constructor_args: [signers, plugins, pause_config] }`. `None` encodes as `ScVal::Void`.

The factory hashes every constructor argument into the salt (`contracts/contract-factory/src/lib.rs:44-60`). So the wallet address depends on the registry address and the project key. Address precomputation must pass the same three arguments.

### Upgrade from 2.0.0 or 3

Two calls, as today. Both need the wallet's signers.

1. `upgrade(new_wasm_hash: BytesN<32>)` with the version 4 hash.
2. `migrate(migration_data: MigrationData)`:

| Stored version | Wallet | `migration_data` |
| --- | --- | --- |
| 2 | 2.0.0 | `V2ToV4(PauseConfig)` |
| 3 | version 3 | `V3ToV4(PauseConfig)` |

`V3ToV4` encodes as `ScVal::Vec [Symbol("V3ToV4"), Map { "project_key": ..., "registry": ... }]`. Any other pair of stored version and variant fails with `MigrationVersionMismatch` (`#1101`).

Between the two calls the wallet runs version 4 code with no `pause_cfg`. So `migrate` needs no co-signature. A `migrate` refused with `#121` changes nothing, and a second `migrate` with a working registry succeeds.

The existing variants `V1ToV2`, `V2ToV3` and `None` stay. On version 4 code, `V1ToV2` and `V2ToV3` land on version 4 with no `pause_cfg`, and that wallet can never get one. The API must not send them to version 4.

## Auth entries the API builds

Not paused: no change. Both credential types work:

| Credentials | Payload preimage |
| --- | --- |
| `SOROBAN_CREDENTIALS_ADDRESS` | `ENVELOPE_TYPE_SOROBAN_AUTHORIZATION` |
| `SOROBAN_CREDENTIALS_ADDRESS_V2` (what crossbit-main sends today) | `ENVELOPE_TYPE_SOROBAN_AUTHORIZATION_WITH_ADDRESS` |

With `SOROBAN_CREDENTIALS_ADDRESS_V2` the paused payload is built the same way. Only the credentials arm changes, and the delegate is added.

Paused:

```text
SorobanAuthorizationEntry {
  credentials: SOROBAN_CREDENTIALS_ADDRESS_WITH_DELEGATES {
    addressCredentials: {
      address: <wallet>, nonce, signatureExpirationLedger,
      signature: SignatureProofs { <wallet signer key>: <proof> }
    },
    delegates: [{
      address: <pauser account>,
      signature: SignatureProofs { MlDsa65(sha256(pauser public key)): MlDsa65(<3309 bytes>) },
      nestedDelegates: []
    }]
  },
  rootInvocation: <same as today>
}
```

The wallet's signers and the pauser key sign the same 32 bytes:

```text
sha256(XDR(HashIdPreimage ENVELOPE_TYPE_SOROBAN_AUTHORIZATION_WITH_ADDRESS {
  networkID, nonce, signatureExpirationLedger, address: <wallet>, invocation
}))
```

The field order is the XDR order: `nonce` and `signatureExpirationLedger` come before `address`.

Facts the proof test shows:

- The host gives the delegate the wallet's payload and contexts. A co-signature is bound to one wallet, one nonce and one invocation.
- A delegate that the wallet never calls is ignored. If a pause is lifted between build and submit, the paused-style entry still passes.
- Without the delegate, the host fails with `delegated signer has not provided a signature`. Version 4 returns `#120` before it gets there.

Signing and encoding:

- ML-DSA-65 is pure ML-DSA (FIPS 204) with an empty context string. The message is the 32-byte payload itself (`contracts/smart-account/src/auth/signers/ml_dsa65.rs:11-16`).
- The host requires delegates sorted by address, with no duplicates. One delegate meets that.
- The JS SDK must know the protocol 27 XDR arms `SOROBAN_CREDENTIALS_ADDRESS_WITH_DELEGATES` and `ENVELOPE_TYPE_SOROBAN_AUTHORIZATION_WITH_ADDRESS`.

Simulation: recording mode does not run a contract account's `__check_auth` (soroban-env-host 30.0.1, `src/auth.rs:2835`) and does not support delegation (`src/auth.rs:502`). So the read footprint must come from a simulation in enforcing mode with the signed entry, or be added by hand:

| When | Extra read entries |
| --- | --- |
| Every operation of a version 4 wallet with `pause_cfg`, and creation or `migrate` with a pause config | registry instance, registry code, `WalletPause(wallet)`, `ProjectPause(project_key)`, `WalletRelease(wallet)` |
| Paused | pauser account instance, pauser account code, its signer entry `SignerKey::MlDsa65(sha256(public key))`, its `admin_cnt` |

## Pauser account

- Version 3 Wasm, `contracts/smart-account/testdata/smart_account_v3.wasm`, sha256 `c2f8b7db8b19a37c182bd026a8ca947ddfc0f485f66f749e9f864f8c91b9fbbb`.
- Constructor arguments: `signers: [Signer::MlDsa65(MlDsa65Signer { public_key: BytesN<1952> }, SignerRole::Admin)]`, `plugins: []`.
- It owns the registry. Registry writes are normal calls that the pauser account authorizes with a `SOROBAN_CREDENTIALS_ADDRESS` entry.
- Its admin signer approves any context (`contracts/smart-account/src/auth/permissions.rs:84-85`). The API's approver decides which paused operations get a co-signature.

## Known limits

- A wallet that is not paused can upgrade to a Wasm without the check, with its own signers only. The kill switch binds only while the wallet is paused.
- `migrate` takes the registry address and the project key from the caller. The wallet does not check them.
- Wallets that have not upgraded to version 4 are not affected (scenario 5).

## Decisions (lead, 2026-12-07)

1. The constructor takes the third argument `pause_config: Option<PauseConfig>`. The 95 calls that register the wallet in `contracts/smart-account/src/tests/` pass `None`.
2. The co-signer is the registry owner, one address.
3. The registry has no upgrade function in the PoC.
4. `V1ToV2` and `V2ToV3` stay as they are. `test_v2_to_v3_data_lands_on_v4_without_pause_config` in `contracts/smart-account/src/tests/pause_test.rs` records that such a wallet has no pause config.
5. Flags are persistent entries.

## Artifacts

Version 4 is built from commit `b675abd`, the registry from `a7fcd67` (its Wasm did not change), with `stellar contract build --package <name>` (Stellar CLI 30.0.1, rustc 1.100.1, soroban-sdk 30.0.0). `--optimize` gives the same bytes.

| File | sha256 | Bytes |
| --- | --- | --- |
| `deploy/kill-switch-poc/wasm/smart_account_v4.wasm` | `0c71792a7989ba0a8a20404cb0fbf1bb2cf0ed6ae2c2664d03bc3fd0f2ed39d3` | 56,615 |
| `deploy/kill-switch-poc/wasm/pausable_registry.wasm` | `6cee0f02ccfaab9fd02440bef2bb151d73714497b269c5f63e44cfdf342bbe2e` | 3,435 |
| `contracts/smart-account/testdata/smart_account_v3.wasm` (pauser account, built by the lead) | `c2f8b7db8b19a37c182bd026a8ca947ddfc0f485f66f749e9f864f8c91b9fbbb` | 55,427 |

TypeScript bindings, generated with `stellar contract bindings typescript` and the `tsconfig.json` that `.github/workflows/release.yml` writes. They depend on `@stellar/stellar-sdk` `^16.0.1`.

- `deploy/kill-switch-poc/bindings/smart-account-v4/src/index.ts`
- `deploy/kill-switch-poc/bindings/pausable-registry/src/index.ts`

Both Wasm files pass the tests in `contracts/smart-account/src/tests/pause_test.rs` when loaded in place of the native code: 2.0.0 and version 3 Wasm wallets upgrade to `smart_account_v4.wasm`, migrate, and need the co-signature when paused.

Version 3 was built with rustc 1.94.0. Rebuilt here with rustc 1.100.1, the same source gives `ffa5ce59417b9fb6884b3438b5c8d1e184c0979761dcf611488449f60b8a2e20`. To reproduce the version 4 hash, build with rustc 1.100.1.

## Scenario tests

Scenarios 1 to 9 of the plan are one test each in `contracts/smart-account/src/tests/kill_switch_scenarios_test.rs`, with real Ed25519 and ML-DSA signatures. The pauser account signs the registry writes with its ML-DSA key.

## Costs (scenario 10)

Measured on the test host with the Wasm files above: `cargo test -p smart-account scenario_10 -- --ignored --nocapture`. Fees use the mainnet fee snapshot built into soroban-sdk 30 (2026-07-10), which overestimates rent on purpose. Testnet numbers will differ.

| Operation | CPU instructions | Read entries | Write entries | Fee (stroops) | Of which rent | Testnet fee (stroops) |
| --- | --- | --- | --- | --- | --- | --- |
| Transfer, version 3 wallet | 1,770,039 | 8 | 3 | 1,141,750 | 1,122,542 | not run |
| Transfer, version 4 not paused | 2,217,558 | 13 | 3 | 1,142,063 | 1,122,542 | 11,973 |
| Transfer, version 4 paused, co-signed | 5,695,917 | 17 | 3 | 1,144,498 | 1,122,542 | 21,619 |
| Pause one wallet | 3,886,654 | 8 | 2 | 697,004 | 682,542 | 144,461 |
| Unpause one wallet | 3,858,678 | 8 | 2 | 14,327 | 0 | 16,289 |
| Pause all wallets | 3,864,095 | 7 | 2 | 216,783 | 202,542 | 53,123 |
| Upgrade version 3 to 4: `upgrade` | 2,231,831 | 6 | 2 | 156,689 | 142,542 | not run |
| Upgrade version 3 to 4: `migrate` | 2,730,123 | 10 | 2 | 757,047 | 742,542 | not run |

- The testnet column comes from the demo run below. Its transfers pay the fee payer's existing account, so they create no balance entry and pay no rent for one.
- The transfer rent is for the recipient's new balance entry. It is the same in the three transfer rows.
- Without rent, the registry check adds 313 stroops and 0.45M instructions to a transfer. A paused, co-signed transfer adds 2,748 stroops and 3.9M instructions.
- Inputs are random per run, so CPU numbers move by a few thousand instructions between runs.
- The read entries grow by 5 for every version 4 operation and by 4 more when paused, as listed under "Simulation".

## Testnet run (2026-12-07)

`kill-switch-poc demo` on testnet with the throwaway fee payer `kill-switch-agent-test` (`GAZIV46JR72ZNEFHBBEVGXWR57QEEMBAHBJH6Q5CG6UFKIYY7F4IUQRK`), against REGISTRY `CAIABBLJRCSY7A4RMFZ4QTZRYKN3ACJSRVG7C2Y26LMTYUEX6ZBWA2AV` and PAUSER_ACCOUNT `CAMVRERAXNGQGX4FSOFJMEOIQINSBPNT7JNN4Z6FELWGONX6ES2HNDTN`. Wallet `CB642K3FP2J3DCYD6JUXAFZAEI5KL6CPPJ2IKWFELXXB5LGPYVMHRCXO`, project key `6538b724b9a5532dd2f79936b65845012902a89c7512e03d4ee302e7cfb033ee`. Every step behaved as expected.

| Step | Result | Transaction | Fee charged (stroops) |
| --- | --- | --- | --- |
| 1. Create a version 4 wallet | passed | `83d4872b1e85175234c9df685ac7a28dc575c7d1ec475dd89133231e246b7e2c` | 635,932 |
| 1. Fund it with 10 XLM | passed | `67d0ea1d014995ca5dbeb4237b4270f6bf170885defcc5146eb7b0811c9637be` | 216,478 |
| 2. Transfer 0.1 XLM, wallet signer only | passed | `c11a75fb77c4a86c99e0083ed61168eeae2ff0a5bda3872b5032c163ee852b4f` | 11,973 |
| 3. Pause the wallet | passed | `e10bdee2d877df6b746ae100378d1f642ded6d51cc0c2aeea06bc809db9864cf` | 144,461 |
| 3. Transfer, wallet signer only | refused (#120) | `0fde289fcb060708428403e2d23addd2077c3ee7d93702e9df9560e63b42cf8f` | 12,238 |
| 4. Transfer with the pauser's co-signature | passed | `1a4a9f2cccb71d5a98d4a3501531878f0a2d856620d99e55a1a160ac514fa1c7` | 21,619 |
| 5. Unpause the wallet | passed | `395cef60d11fac2b71a7cf2520006926661fef3ed30c0fd36a3f3b32f9c10777` | 16,289 |
| 5. Transfer, wallet signer only | passed | `eda7357abffad273fc7625ae0bdb0bac0c9abcf3d143dc8b6540656ef27cd1ec` | 11,973 |
| 6. Pause the project | passed | `52b150ff81dd3cea23b08863f8e439037a97fb47618b551325b0f99b5a7bc6f2` | 144,491 |
| 6. Transfer, wallet signer only | refused (#120) | `d5e372ae738ba70b21081f433bb26862e931f237654d9accdbaf256e92fe735d` | 12,238 |
| 6. Unpause the project | passed | `42e75a3a48cfa4da2848810b3461b1108995b2c77c42b6339f516c2d026f8977` | 16,319 |
| 7. Pause all wallets | passed | `8437fac42b554f4d4e2d541fdad39865feded02292a7086707edbb2953e1f23f` | 53,123 |
| 7. Transfer, wallet signer only | refused (#120) | `a8180477727d34e051cd28f06e936523a1ec82a30bbf5126f1d40ca69784d708` | 12,235 |
| 7. Release the wallet | passed | `8d7722c027d2a0f49fb255bdbdcc552c9440a41e595d8087bd07510d49cbd249` | 148,221 |
| 7. Transfer, wallet signer only | passed | `c77f8792879699f6eb98a9cdfd72e3fd48bcebcb2befc707359197c2a3e816c4` | 11,982 |
| 7. Remove the release | passed | `0a35b1810e97b956039d00c134442372d68fa1920913ccd35cc591e37ca2da7c` | 16,318 |
| 7. Lift the global pause | passed | `bb434b2321635cf8483efa1455e092e96d8e5ab2cf7dcafeb9ce323dc6f87e2f` | 15,808 |

- Each refused transfer was refused in simulation with `Error(Contract, #120)` and then failed on-chain. For `0fde289f…` the result is `invoke_host_function: trapped`, and its diagnostic events carry contract error 120.
- A paused, co-signed transfer costs 9,646 stroops more than a plain one (21,619 against 11,973).
- Pausing a wallet or a project costs about 144,000 stroops, mostly rent for the new 30-day flag entry. Clearing one costs about 16,000.
- An earlier run passed the same way, but its wallet creation cost 289,792,524 stroops (`8c234c81bc5d384c59080540c46e2f97739f66ccf6c048988854aeebf448eb4a`), of which 289,779,587 was rent. The constructor extends the contract instance, which also extends the 56 KB version 4 code entry. Testnet gave it about 7 days of TTL at upload; 120,931 ledgers were left, just under the 120,960-ledger threshold, so the first wallet extended it to 30 days. Version 3 has the same constructor. Later wallets pay nothing for the code entry until it falls below 7 days again.
- After both runs, `required_cosigner` returns `null` for both demo wallets: no wallet, project or global pause and no release is set.

## Deploy on testnet

Run from the repository root, with Rust and Stellar CLI 30.0.1. Step 1 asks the testnet friendbot for funds; step 3 sends the deploy transactions.

1. Create and fund a testnet identity that pays the fees:

   ```bash
   stellar keys generate kill-switch-deployer --network testnet --fund
   ```

2. Generate the pauser's ML-DSA-65 test key:

   ```bash
   cargo run -p smart-account --example gen_pauser_key
   ```

   It writes `PAUSER_SEED` and `PAUSER_PUBLIC_KEY` as hex to `deploy/kill-switch-poc/pauser-key.env` (mode 600, git-ignored) and prints only the public key. It refuses to overwrite an existing file. The 32-byte seed gives the same key pair with `ml_dsa65.keygen(seed)` in `@noble/post-quantum`; the API signs as the pauser with it.

3. Deploy:

   ```bash
   SOURCE=kill-switch-deployer deploy/kill-switch-poc/deploy-testnet.sh
   ```

   The script reads the public key from `pauser-key.env`, uploads three Wasm files, deploys the pauser account and the registry, and writes the result to `deploy/kill-switch-poc/testnet.env` (git-ignored).

| Output | Meaning |
| --- | --- |
| `V3_WASM_HASH` | version 3 Wasm, the pauser account's code; expected `c2f8b7db…` |
| `V4_WASM_HASH` | version 4 Wasm for new wallets and upgrades; expected `0c71792a…` |
| `REGISTRY_WASM_HASH` | registry Wasm; expected `6cee0f02…` |
| `PAUSER_ACCOUNT` | the pauser account's contract id: the registry owner, the delegate in paused auth entries, and what `required_cosigner` returns |
| `REGISTRY` | the registry's contract id: `PauseConfig.registry` for new wallets and for `V2ToV4` / `V3ToV4` |

## Run the demo on testnet

After the deploy, from the repository root:

```bash
FEE_PAYER_SECRET=$(stellar keys secret kill-switch-deployer) cargo run -p kill-switch-poc -- demo
```

The tool (`scripts/kill-switch-poc`) reads `testnet.env` and `pauser-key.env`, creates a new version 4 wallet with an Ed25519 admin made in memory, funds it with 10 XLM from the fee payer, and runs scenario steps 2 to 9 with 0.1 XLM transfers. For each step it prints the result, the transaction hash and the fee charged, and it stops at the first unexpected result. It never prints the seed or the secret.

A refused transfer is still sent to the network, with the footprint of the co-signed simulation, so the refusal happens on-chain: the transaction fails and its fee is charged. The output also says when simulation refused it first with `#120`.

Single registry writes, signed by the pauser's ML-DSA key:

```bash
FEE_PAYER_SECRET=$(stellar keys secret kill-switch-deployer) cargo run -p kill-switch-poc -- pause --scope wallet --wallet <C...>
```

`--scope` takes `global`, `project` (with `--project-key <64 hex>`) or `wallet` (with `--wallet <C...>`). `unpause` takes the same options. `release --wallet <C...>` and `unrelease --wallet <C...>` set and remove the release from the global pause.

`cargo test -p kill-switch-poc` passes the tool's auth entries and argument encodings through the Wasm files on the test host. The RPC calls, the transaction envelope, the fees and the footprint were checked on testnet; see "Testnet run".

## Not checked

`contracts/smart-account/testdata/smart_account_v2.wasm` (sha256 `ceab56d1d6ff71fa089e05c8c1882b88c099aa5962b049344e032f77506fa0fc`) is built from the same contract source as tag `v2.0.0`: no contract changes between `37de033` and `v2.0.0`. Whether its hash equals the 2.0.0 release Wasm is not checked; that needs the release tarball.
