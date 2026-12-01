# Smart Account Properties

This list states what the smart account must do. Each property has a check: a model test or a unit test on the real Soroban host. The scope is `contracts/smart-account` and the crates that it links: `smart-account-interfaces`, `storage`, `upgradeable` and `initializable`.

"Status" is the result on `main` at `de19a45` (2026-12-01). A property that fails today has an ignored test or a fix task, and the model test generators skip the inputs that trigger it. When the fix merges, remove the `#[ignore]` and the generator filter that names the issue, and change the status.

Terms:

- **Self-call context**: an authorization context whose contract is the account itself. Each admin entry point (`add_signer`, `update_signer`, `revoke_signer`, `install_plugin`, `uninstall_plugin`, `upgrade`, `migrate`) calls `require_auth` on the account, so the host gives `__check_auth` a self-call context.
- **Signing set**: the keys in the proof map of one `__check_auth` call.
- **Model tests**: the `tests::model` module. They generate random inputs and call sequences with `proptest`, sign with real keys, and compare the account with a model of this list. `cargo test -p smart-account tests::model` runs them. Set `PROPTEST_CASES` to run more cases than the default. Add `-- --ignored` to run the tests of the known defects; each fails until its fix merges.

## 1. Initialization

| ID | Property | Checked by | Status |
|---|---|---|---|
| INIT-1 | The constructor fails when no signer has the Admin role. | `auth_test::test_deploy_without_sufficient_permissions` | Holds |
| INIT-2 | The constructor fails when two signers have the same key. | `auth_test::test_constructor_duplicate_signers` | Holds |
| INIT-3 | After the constructor, `admin_cnt` equals the number of Admin signers. | `model::signer_set` | Holds |
| INIT-4 | After the constructor, the contract version is 2 and no migration is pending. | `model::signer_set` | Holds |

## 2. Authentication

| ID | Property | Checked by | Status |
|---|---|---|---|
| AUTHN-1 | `__check_auth` fails when the proof map is empty. | `model::check_auth` | Holds |
| AUTHN-2 | `__check_auth` fails when one proof key is not a stored signer, also when the other proofs are valid. | `model::check_auth` | Holds |
| AUTHN-3 | `__check_auth` fails when one proof does not verify over the signature payload. | `model::check_auth` | Holds |
| AUTHN-4 | `__check_auth` fails when a proof type does not match the type of its signer. | `model::check_auth` | Holds |
| AUTHN-5 | A Standard signer with expiration `E > 0` passes while the ledger time is `E` or less, and fails after. One expired signer in the signing set makes the check fail. | `model::check_auth`, `expiring_signer_test` | Holds |
| AUTHN-6 | A multisig proof passes only when each key in it is a member, each member proof verifies, and the number of member proofs is at least the threshold. | `model::check_auth`, `multisig_test` | Holds |
| AUTHN-7 | A WebAuthn proof passes only when the authenticator data has 37 bytes or more and the UP and UV flags, the client data has 1024 bytes or less, its challenge is the base64url form of the payload, and the P-256 signature covers the authenticator data followed by SHA-256 of the client data. | `model::check_auth` (flags and challenge), `webauthn_signer_test` | Holds |

## 3. Authorization

| ID | Property | Checked by | Status |
|---|---|---|---|
| AUTHZ-1 | A self-call context is authorized only when the signing set has an Admin signer. | `model::check_auth`, `model::signer_set` | Holds |
| AUTHZ-2 | The admin entry points change state only after the account authorizes the call. | `model::signer_set` (signer and plugin entry points), `upgrade_test` (upgrade and migrate) | Holds |
| AUTHZ-3 | An Admin signer authorizes any context list. | `model::check_auth` | Holds |
| AUTHZ-4 | A Standard signer without policies authorizes each context list that has no self-call context, contract creation included. | `model::check_auth` | Holds |
| AUTHZ-5 | A Standard signer with policies authorizes a context list only when one of its policies authorizes the full list. The doc comment in `auth/mod.rs` says that all policies must pass; the code and the README require one. | `model::check_auth` | Holds |
| AUTHZ-6 | One signer must authorize the full context list. The permissions of two signers do not combine. | `model::check_auth`, `auth_test::test_auth_multiple_contexts_partial_authorization` | Holds |
| AUTHZ-7 | A plugin cannot authorize. `__check_auth` calls plugins only after the signer checks pass, and a plugin can only reject. | `model::check_auth` | Holds |
| AUTHZ-8 | `get_signer`, `has_signer`, `is_plugin_installed` and `is_deployed` need no authorization and change no state. | `model::signer_set` | Holds |

## 4. Signer Set

| ID | Property | Checked by | Status |
|---|---|---|---|
| SIG-1 | After each call, `admin_cnt` equals the number of stored Admin signers. | `model::signer_set` | Holds |
| SIG-2 | The account always has at least one Admin signer. | `model::signer_set`, `admin_downgrade_test` | Holds |
| SIG-3 | `revoke_signer` fails for an Admin signer. | `model::signer_set` | Holds |
| SIG-4 | `update_signer` from Admin to Standard fails when the account has one Admin. | `model::signer_set` | Holds |
| SIG-5 | `add_signer` fails when the key exists. `update_signer` and `revoke_signer` fail when the key does not exist. | `model::signer_set` | Holds |
| SIG-6 | A call that fails changes no state. | `model::signer_set` | Holds |
| SIG-7 | Each stored signer is stored under the key that its value gives. | `model::signer_set` | Holds |
| SIG-8 | `add_signer` and `update_signer` reject a Standard expiration that is now or in the past, a `Some` policy list that is empty, and a multisig with threshold 0, a threshold above the member count, no members or duplicate members. | `model::signer_set` (expiration, empty list), `multisig_test` (multisig) | Holds |

## 5. Spending Policy

| ID | Property | Checked by | Status |
|---|---|---|---|
| POL-1 | For each signer and policy, the amounts that the policy authorizes in one window sum to `limit` or less. A window starts when the policy is added. A new window starts at the first spend that the policy authorizes `reset_window_secs` or more after the current window started. With `reset_window_secs = 0`, one window covers the life of the policy. A total above `i128::MAX` counts as `i128::MAX`, so a limit of `i128::MAX` does not restrict. | `model::spending` | Holds with one policy ID per signer. Fails with a shared ID: WAL-14162 |
| POL-2 | A `TokenTransferPolicy` authorizes only `transfer` calls on its token with three arguments, an `i128` amount of 0 or more, and a recipient in `allowed_recipients` when the list is set. | `model::check_auth` | Holds |
| POL-3 | A policy after its expiration authorizes nothing. | `model::check_auth` | Holds |
| POL-4 | A check that fails, or that an Admin signer authorizes, does not change the spending total. | `model::spending` | Holds |
| POL-5 | Each stored spending tracker belongs to a stored Standard signer that has a `TokenTransferPolicy` with the tracker's policy ID. | `model::signer_set` | Holds |
| POL-6 | An update that keeps a policy ID keeps its spending total. | `token_transfer_policy_test::test_updating_allowed_recipients_preserves_spending_tracker` | Holds |
| POL-7 | `add_signer` and `update_signer` reject a limit of 0 or less and a policy expiration that is now or in the past. | `model::signer_set` | Holds |
| POL-8 | One signer cannot have two policies with the same identity. | `model::spending::wal_14162_rejects_two_policies_with_one_id` (ignored) | Fails: WAL-14162 |
| POL-9 | An `ExternalPolicy` authorizes only when the external contract returns `Ok`. An error, a trap or a wrong return type authorizes nothing. | `model::check_auth`, `external_policy_test` | Holds |
| POL-10 | A failed `on_add` of an `ExternalPolicy` blocks the call that adds it. A failed `on_revoke` never blocks `revoke_signer` or `update_signer`. | `model::signer_set` | Holds |

## 6. Plugins

| ID | Property | Checked by | Status |
|---|---|---|---|
| PLUG-1 | The account has 10 installed plugins or fewer. | `model::signer_set`, `plugin_test::test_max_plugins_limit` | Holds |
| PLUG-2 | `install_plugin` fails when the plugin is installed or when its `on_install` fails. A failed install installs nothing. | `model::signer_set` | Holds |
| PLUG-3 | `uninstall_plugin` removes the plugin also when its `on_uninstall` fails. | `plugin_test::test_uninstall_plugin_persists_removal` | Holds |
| PLUG-4 | `__check_auth` fails when an installed plugin rejects with a contract error. It continues when a plugin traps. | `model::check_auth` (rejection), `model::check_auth::wal_14167_trapping_plugin_does_not_block` (ignored, trap) | Holds for rejections. Fails for traps: WAL-14167. Each failure of `on_auth` blocks, so the skip branch in `call_plugins_on_auth` cannot run. |
| PLUG-5 | An Admin can always uninstall a plugin. | None | Accepted risk: WAL-12922. A plugin can reject the uninstall call. |

## 7. Upgrade and Migration

| ID | Property | Checked by | Status |
|---|---|---|---|
| UPG-1 | `upgrade` and `migrate` need an Admin signer. | `upgrade_test::test_auth_standard_cannot_authorize_upgrade_after_migration`, `upgrade_test::test_auth_standard_cannot_authorize_migrate_after_migration` | Holds |
| UPG-2 | `upgrade` fails while a migration is pending. | `upgrade_test::test_second_upgrade_rejected_while_migration_pending` | Holds |
| UPG-3 | `migrate` fails when no migration is pending. A successful `migrate` clears the pending flag and sets the version to 2. | `upgrade_test::test_migrate_without_upgrade_fails`, `upgrade_test::test_migrate_cannot_run_twice` | Holds |
| UPG-4 | After each successful `upgrade`, a `migrate` call exists that succeeds. | Comes with the fix | Fails for accounts at version 2: WAL-14160 |
| UPG-5 | A successful v1 to v2 migration leaves each v1 Admin readable by v2 code with the same role and public key, and `admin_cnt` equals the number of these Admins. | `model::migration`, `model::migration::wal_14161_duplicate_key_cannot_hide_an_admin` (ignored) | Holds for lists without duplicates. Fails with a duplicated key: WAL-14161 |
| UPG-6 | A successful migration converts each listed signer. An Ed25519 signer keeps its key. A v1 Secp256r1 signer becomes a WebAuthn signer with the same key ID and public key. An `ExternalValidatorPolicy` becomes an `ExternalPolicy` with the same address. A Standard signer gets expiration 0. | `model::migration` | Holds |
| UPG-7 | A migration keeps the restrictions of each v1 signer. | None | Accepted risk: WAL-12924. The migration drops `TimeWindowPolicy`. |
| UPG-8 | A v1 account whose Admins are all passkeys can complete the upgrade. | None | Accepted risk: WAL-13265 |
| UPG-9 | `migrate` fails when the list does not have each v1 Admin, has a key that does not exist, or when a declared count is wrong. | `model::migration` | Holds |

## 8. Deployment and Multicall

| ID | Property | Checked by | Status |
|---|---|---|---|
| DEP-1 | The factory deploys an account at the address that `get_deployed_address` returns for the same salt, WASM hash and constructor arguments. | `contract-factory` tests (`test_address_prediction_before_and_after_deployment`) | Holds |
| DEP-2 | The derived salt includes the WASM hash and the constructor arguments. A caller cannot deploy an account with other signers at an address that another party predicted. | `contract-factory` tests (`test_constructor_args_handling`) | Holds |
| DEP-3 | `Multicall::exec` needs the caller's authorization. A failed call with `allow_failure = false` reverts the full batch. | `multicall` tests (`requires_caller_authorization`, `strict_failure_reverts_the_whole_batch`) | Holds |

## 9. Robustness

| ID | Property | Checked by | Status |
|---|---|---|---|
| ROB-1 | No entry point traps on any input. Each failure is a contract error, an authorization rejection or a failed signature verification. | `model::signer_set`, `model::check_auth`, `model::spending::wal_14163_large_reset_window_does_not_trap` (ignored) | Fails for a reset window of about 680 years or more: WAL-14163 |
| ROB-2 | No arithmetic overflows in the admin count, the spending totals or the TTL values. | `model::check_auth` and `model::spending` (amounts up to `i128::MAX`), `model::signer_set` (windows up to `u64::MAX`), `model::spending::wal_14163_large_reset_window_does_not_trap` (ignored) | Fails: WAL-14163 |
| ROB-3 | After each successful call, each signer entry, `admin_cnt` and each spending tracker has a TTL of `PERSISTENT_TTL_THRESHOLD` (7 days) or more. | `model::signer_set` | Holds |
| ROB-4 | The WASM build has a contract spec without duplicate entries. | Build warning | Fails: WAL-14164 |

## Assumptions

The checks above do not cover these. A property can fail when an assumption is false.

| ID | Assumption |
|---|---|
| A-1 | The Soroban host binds the signature payload to the network ID, the nonce, the expiration ledger and the invocation tree, and it accepts each nonce one time. This gives replay protection. |
| A-2 | The host functions `ed25519_verify`, `secp256r1_verify` and `sha256` are correct. `secp256r1_verify` rejects high-S signatures. |
| A-3 | When a call fails, the host rolls back each state write of the call, including the writes in `__check_auth`. |
| A-4 | Plugins and external policy contracts are not trusted. The properties hold for each behavior of these contracts, except PLUG-5. |
| A-5 | The compiler and `#[contractimpl]` export each function correctly. CVE-2026-26267 shows that an SDK version can break this. |
| A-6 | An archived persistent entry comes back with its last value (protocol 23). A TTL lapse does not reset state. |
| A-7 | Off-chain code (the API, the SDKs and `scripts/upgrade-wallet`) builds correct signer sets and migration lists. |

## Limits of the Checks

The model tests sample inputs; they do not prove a property for all inputs. They use boundary values (0, 1, the limit, `i128::MAX`, `u64::MAX`, expiration now and one second later) so that rare edges come up in each run. A property that holds in the tests can still fail for an input that the generators never make.
