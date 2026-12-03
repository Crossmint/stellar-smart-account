# Smart Account Invariants

Property list for the formal verification of `contracts/smart-account`.
Baseline: commit `de19a45`, contract version 2, soroban-sdk 27.0.0.

A statement is in sections 2 to 8 only if a correct contract must satisfy it. A statement that only describes the code of the baseline is in the [appendix](#appendix-facts-about-the-baseline). Where the baseline does not keep an invariant, the status is `open`, and [section 9](#9-open-items) gives the difference and the evidence.

The scope is the smart account and the crates that it links: `smart-account-interfaces`, `storage`, `upgradeable` and `initializable`. Section 2 also uses `contract-factory`, and section 8 is about `multicall`. This document states no invariant about plugins (E-11).

## Conventions

Each section starts with a theorem, which is the general property. `Needs` gives the invariants, assumptions and theorems from which it follows. A theorem holds when each of them holds. At the baseline, Theorems 1, 5 and 9 hold, and the other six are open in one or more invariants.

A check on paper on 2026-12-03 gave the `Needs` lists. `security/lean` has a machine-checked proof of each theorem, from a formal reading of the items of its list, and `lake build` in that directory checks the proofs. The third sentence of Theorem 1 is ID-4, and ID-4 has no derivation there. No invariant has a machine-checked proof from the code.

Sections 2 to 6 are about an account while it runs one revision. Section 7 and E-13 carry each theorem across an upgrade.

| Term | Meaning |
|---|---|
| `A` | An account: one deployed instance of the contract |
| signer | One entry of `A`: a key, a role, and for a Standard role its policies and its expiration. For a multisig, the key is its members and its threshold |
| signer key | The name under which `A` stores a signer |
| configuration | The signers of `A` with their keys, roles, policies and expirations |
| unrestricted signer | An Admin, or a Standard signer with no policies |
| limited signer | A Standard signer with one or more policies |
| token policy | A policy on one token: an optional limit, a window, optional recipients and an optional expiration |
| external policy | A policy that asks a different contract for the decision |
| expired | A signer or a policy is expired when the ledger time is after its expiration time. With no expiration time, it never expires |
| live policy | A policy that is not expired |
| spend record | For one signer and one token policy: the amount charged in the current window, and the start of that window |
| payload | The 32-byte hash that the host gives to `__check_auth` for one authorization (E-1) |
| approval | The proof that one signer gives for one payload. The account counts an approval when it accepts that proof |
| signing set | The signers whose approvals the account counts in one `__check_auth` call |
| permits | A signer permits a context list when its role allows each context of the list at that time: AU-7, and section 5 for a limited signer |
| context list | The calls that one authorization covers (E-2) |
| self-call | A context whose contract is `A` itself |
| quorum | A set of `threshold` members of one multisig |

No invariant depends on the value of a constant.

Kind:

- `state`: a predicate on the storage of an account. Prove it by induction over all calls.
- `step`: a relation between the state before and after one call, or one upgrade.
- `auth`: who can cause a step.
- `crypto`: holds under E-3.
- `live`: an action stays possible.

Status:

- `holds`: the baseline keeps the statement. The basis is source reading and the unit tests of the repository. Model tests on the real Soroban host also ran against the baseline on 2026-12-01, with 12,000 random cases. They checked the authorization rules, the signer set, the spending limits and the migration. The model tests are not in the repository.
- `open`: the baseline does not keep it.

## 1. Assumptions

| ID | Assumption |
|---|---|
| E-1 | Payload. The host computes the payload from the network ID, a nonce, an expiration ledger and the complete invocation tree. With `AddressV2` credentials, the payload also has the address of the account. With `Address` credentials, it does not. The host accepts one nonce of one address at most one time, and it rejects an authorization after its expiration ledger. |
| E-2 | Contexts. The context list that the host gives to `__check_auth` has each call that the authorization covers, and no other call. |
| E-3 | Cryptography. SHA-256 is collision resistant and second-preimage resistant. Ed25519 and ECDSA on P-256 are unforgeable. The host functions `ed25519_verify`, `secp256r1_verify` and `sha256` are correct, and `secp256r1_verify` rejects a high-S signature. |
| E-4 | Atomicity. A failed call changes no state. This includes each write that `__check_auth` made for that call. |
| E-5 | Isolation of contracts. Only the code of `A` writes the storage of `A`. A contract that `A` calls cannot write that storage, cannot enter `A` again, and cannot use the authority of `A` in a call to a third contract. |
| E-6 | Clock. The ledger timestamp does not decrease. |
| E-7 | Archival. An archived persistent or instance entry comes back with its last value (protocol 23), so no such entry changes with time alone. The host deletes a temporary entry at the end of its lifetime. |
| E-8 | Tokens. The token of a token policy obeys SEP-41. `transfer(from, to, amount)` moves exactly `amount` from `from` to `to`, and it needs the authorization of `from`. The token debits `A` only with an authorization of `A`. |
| E-9 | WebAuthn. An authenticator uses a credential only for the relying party of that credential, and the client data comes from a client that obeys the WebAuthn specification. The contract does not check the relying party, the origin or the ceremony type. |
| E-10 | External policies. For a signer with an external policy, the external contract decides which context lists with no self-call the signer permits. The Admin that adds the policy trusts that contract for that signer. |
| E-11 | Plugins. This document states no invariant about plugins. Each `live` invariant assumes that each installed plugin accepts each authorization. |
| E-12 | Toolchain. The compiler and `#[contractimpl]` export each function correctly. CVE-2026-26267 shows that an SDK version can break this. |
| E-13 | Upgrade target. An Admin upgrades an account only to code that keeps this document: sections 2 to 6 as the new revision, and section 7 for the upgrade. The contract accepts each WASM hash that an Admin authorizes. |
| E-14 | Deployment. The host derives the address of a contract from the address of its deployer and a salt, and only that deployer can deploy at that address. The host runs a constructor one time, at deployment. |
| E-15 | No authority in helpers. The factory and `Multicall` hold no asset and no authority. Any party can make them call any contract as the direct caller. |
| E-16 | Signing clients. Each signer signs only a payload that has the address of the account (`AddressV2` credentials). The contract gets only the hash, so it cannot check this. One exception is `scripts/upgrade-wallet`, which signs `Address` credentials for `upgrade` and `migrate` only. These calls are self-calls, so their invocation tree has the address of the account. |
| E-17 | Registered signers. An Admin registers only a signer that can sign. Each key is a valid public key whose private key the signer holds. The signer is small enough that each call can load it and check it in the resource limits of the network. The contract checks no key, and it has no bound on the size of a signer. |
| E-18 | Reserved functions. The host rejects a direct call to a function whose name starts with `__`. Thus only the host calls `__check_auth`, and only to check an authorization of `A`. |
| E-19 | Submission. For each authorization, a party sends the transaction to the network and pays its fees. The fees include the restoration of archived entries. An account cannot send a transaction or pay a fee itself. |

## 2. Identity

> **Theorem 1 (Identity).** The address of an account that the factory deployed commits to its first code and its first configuration. No party can deploy a different code or a different first configuration at that address, also before the account exists. An approval for one account gives no authority on a different account.
>
> Needs: ID-1 to ID-4, ID-6, ID-7.

An account that a different deployer made is outside the first two sentences. By E-14, that deployer selects the code and the configuration for its address.

**ID-1** `crypto` `holds` **Genesis commitment.** The factory deploys an account at the address that `get_deployed_address` gives for the same salt, WASM hash and constructor arguments. The address commits to all three. Needs: E-3, E-14.

**ID-2** `step` `holds` **One genesis.** The constructor of an account runs one time. No call deletes an account or sets it back to its first configuration. Needs: E-14.

**ID-3** `step` `holds` **Create is inert.** A deployment to the address of an account that exists changes no part of that account.

**ID-4** `crypto` `holds` **Isolation.** An approval that a signer gives for one account counts for that account only, also when the key of the signer is registered in a different account. Needs: AU-1, E-1, E-3, E-16.

**ID-5** `state` `open` **True interface.** The contract spec in the WASM has exactly one entry for each exported function, type and error. ID-5 is not a part of Theorem 1.

**ID-6** `step` `holds` **One deployment path.** Each deployment that the factory makes is at the address that ID-1 gives. The factory has no other way to deploy, and its code cannot change.

**ID-7** `step` `holds` **Genesis is the arguments.** The first configuration of an account is exactly the signer list in its constructor arguments. No other input changes it.

## 3. Authorization

> **Theorem 2 (Authorization).** Each successful `__check_auth` of `A` has a signing set in which each signer is registered in `A` at that time, is not expired, and gave an approval of exactly this payload. One signer of the set has a role that permits the complete context list. One approval permits at most one execution.
>
> Needs: AU-1 to AU-11, ID-4, E-1, E-2, E-3, E-9, E-17.

**AU-1** `auth` `holds` **Sound authentication.** The account counts an approval of a signer only in these cases.

- Ed25519: the key signed the payload.
- Secp256r1: the key signed the payload.
- WebAuthn: the key signed the assertion. The assertion has user presence and user verification, and its challenge is exactly the payload. Needs: E-9.
- Multisig: AU-4.

With E-3 and E-17, a counted approval shows that the signer gave it.

**AU-2** `auth` `holds` **No approval, no authority.** An empty signing set authorizes nothing. The account counts no approval of a key that is not registered.

**AU-3** `state` `open` **One key, one member.** No public key is two times in one multisig. A P-256 key is one key whether it signs raw or through WebAuthn. The same key can be in two different signers of one account.

**AU-4** `auth` `holds` **Sound quorum.** A multisig approves a payload only if `threshold` or more different members approve that payload, each under the case of AU-1 for its key type. Each approving key is a member, and `threshold` is 1 or more. With AU-3, different members have different keys, so a quorum cannot count one key two times.

**AU-5** `crypto` `holds` **Proof types do not mix.** A proof of one type never satisfies a signer of a different type. A raw P-256 proof never satisfies a WebAuthn signer, and a WebAuthn proof never satisfies a Secp256r1 signer.

**AU-6** `auth` `holds` **Expiration.** A Standard signer with an expiration time approves nothing after that time.

**AU-7** `auth` `holds` **Sufficient role.**

| Call | Who |
|---|---|
| `add_signer`, `update_signer`, `revoke_signer`, `install_plugin`, `uninstall_plugin`, `upgrade`, `migrate` | An Admin. Each of these calls makes a self-call context, and only an Admin permits a context list with a self-call |
| A context that is not a self-call: a call on a different contract, or the creation of a contract | An unrestricted signer. A limited signer under section 5 |
| `get_signer`, `has_signer`, `is_plugin_installed`, `is_deployed` | Any party. These calls change no state |

**AU-8** `auth` `holds` **One signer permits all.** One signer of the signing set must permit the complete context list. The permissions of two signers do not add.

**AU-9** `crypto` `holds` **At most one time.** One approval permits at most one execution. Needs: E-1.

**AU-10** `auth` `holds` **Revocation.** While a key is not registered, none of its approvals counts.

**AU-11** `auth` `holds` **External policies fail closed.** An external policy permits a context list only when its contract returns success. An error, a trap or a wrong return type permits nothing. An external policy never permits a self-call.

**AU-12** `auth` `holds` **Closed interface.** The account has no entry point other than the calls of AU-7, the constructor and `__check_auth`. Only the host runs the constructor and `__check_auth`. Needs: E-12, E-14, E-18.

## 4. Configuration

> **Theorem 3 (Continuity).** At each time, the configuration of an account is its first configuration, changed by the calls that its Admins authorized, in their order, and by nothing else. Its spend records are the ones that its authorized spends made, and that its Admins made when they added or removed a policy. No other party changes them, and time alone does not change them.
>
> Needs: Theorem 2, CF-1 to CF-3, CF-5, AU-7, AU-12, SL-7, SL-8, E-4, E-5, E-7, E-18.

**CF-1** `auth` `holds` **Only an Admin changes the configuration.** Each part of the configuration changes only in the constructor or through a call that an Admin authorized. A Standard signer changes only its own spend records.

**CF-2** `step` `holds` **Frame.** A successful `__check_auth` changes at most one spend record: the record of the policy that permitted it. A call that fails changes nothing.

**CF-3** `state` `holds` **True storage.** Each stored signer is under the signer key that its value gives. `add_signer` adds exactly the signer that it names, and it never replaces a signer. `update_signer` and `revoke_signer` change only the signer that they name. `install_plugin`, `uninstall_plugin` and `upgrade` change no signer.

**CF-4** `state` `open` **Valid on each path.** Each stored signer satisfies each rule that this document puts on a configuration (AU-3, AU-4, SL-3, SL-4, LV-2), on each path by which it entered: the constructor, `add_signer`, `update_signer` and `migrate`. CF-4 is in no `Needs` list. It is the way to prove the `state` invariants that it names: by induction over these paths.

**CF-5** `state` `holds` **Durable state.** The account keeps each part of its state in persistent or instance storage, and no part in temporary storage. Thus E-7 covers each part.

## 5. Spending limits

For a context list `c` and a token `x`, `out_x(c)` is the sum of the amounts of the `transfer` calls on `x` in `c`. For a policy `ℓ` and a time `now`, `spent(ℓ, now)` is the amount that was charged to `ℓ` in the window that contains `now`. An authorization moves an amount of `x` out of the account when a call that it covers debits the balance of `A` on `x`. For each successful authorization, the account selects the signer of AU-8: one signer of the signing set that permits the complete context list.

> **Theorem 4 (Spending limit).** For a limited signer `i` whose policies are all token policies, and for each token `x`: each authorization for which the account selects `i`, and that moves `x` out of the account, leaves the total of `x` that such authorizations moved in the current window of the live policy of `i` on `x` at or below the limit of that policy at that time. Thus, in a window in which no Admin changes the policy, they move `limit` of `x` or less. A policy with no limit gives no bound. With no live policy on `x`, they move nothing of `x`.
>
> Needs: Theorem 3, SL-1 to SL-11, AU-8, CF-2, E-2, E-6, E-8.

> **Theorem 5 (Recipients).** Under a token policy that names recipients, each transfer that the policy permits goes to a named recipient.
>
> Needs: SL-12, SL-2, SL-10, E-2, E-8.

A signer that has an external policy is outside Theorems 4 and 5, because the external contract decides (E-10).

**SL-1** `step` `holds` **Bound.** For the policy `ℓ` that permits a context list `c` on its token `x`: `spent(ℓ, now) + out_x(c) ≤ limit`. After the authorization, the amount charged in that window is `spent(ℓ, now) + out_x(c)`. A policy with no limit puts no bound on the amount.

**SL-2** `step` `holds` **Deny by default.** A limited signer permits a context list only if one of its live policies permits each context of the list. A token policy permits only a `transfer` call on its token. Thus, with no live policy on `x`, the signer moves nothing of `x`, and it makes no call that is not a transfer.

**SL-3** `state` `open` **One live policy for each token.** At each time, a signer has at most one live token policy on a token. Two policies of one signer on one token can exist only if one of them is expired.

**SL-4** `state` `open` **One record for each policy.** Each token policy of a signer has its own spend record. No two policies of one signer use one record.

**SL-5** `step` `holds` **Nothing is hidden.** The charge is the sum of the amounts of each context in the list, and a policy permits no amount below 0. The order of the contexts does not change it, and a context that is in the list two times counts two times. A context that the policy does not permit makes the policy reject the complete list. Needs: E-2.

**SL-6** `step` `holds` **Windows.** A policy with a window of `w` seconds has a first window that starts when the policy enters or later, and at or before its first charge. A new window starts at the first charge that comes `w` seconds or more after the start of the current window, and at no other time. It starts with nothing charged. A policy with `w = 0` has one window that never ends. Needs: E-6, SL-7.

**SL-7** `state` `holds` **The account owns the records.** The amount charged to a policy starts at zero when the policy enters. Until the policy or its signer leaves, it changes only through SL-1 and the start of a new window. No caller gives a record value.

**SL-8** `step` `holds` **Stricter is never looser.** An Admin update that keeps a policy keeps its spend record. Thus an update that makes a limit smaller or a window longer gives the signer no new allowance in the current window.

**SL-9** `step` `open` **Exact arithmetic.** No overflow, wrap or saturation changes a result of the limit, window or entry-lifetime calculation.

**SL-10** `step` `holds` **Never skipped.** No authorization for which the account selects a limited signer succeeds without each check of this section. An authorization that fails, or for which the account selects an unrestricted signer, charges nothing.

**SL-11** `auth` `holds` **Expired policy.** A policy with an expiration time permits nothing after that time.

**SL-12** `step` `holds` **Named recipients only.** If a token policy names recipients, it permits a `transfer` only when the `to` argument is a named recipient. An empty list of recipients permits no transfer.

From SL-6, in each interval of length `Δ` the signer moves `(⌈Δ / w⌉ + 1) · limit` or less. So a limit for each window is not a limit for each interval of length `w`: two times the limit can go out in a short interval across the start of a new window.

## 6. Liveness

> **Theorem 6 (No lockout).** While an account has no pending migration, its Admins can manage it and can authorize each call, and each registered signer that is not expired can use the authority of its role. An Admin can complete each pending migration. No party other than an Admin can end this. For a signer with an external policy, the external contract decides what that authority is (E-10).
>
> Needs: Theorem 3, LV-1 to LV-8, SL-9, UP-1, UP-9, E-10, E-11, E-17, E-19.

While a migration is pending, UP-10 gives what the account permits.

**LV-1** `state` `holds` **An Admin exists.** One or more signers have the Admin role. No call removes the last Admin or takes its role away.

**LV-2** `live` `holds` **Each quorum can approve.** For each multisig, `threshold` is not more than the number of members, and each set of `threshold` members can give approvals that the account accepts together.

**LV-3** `live` `holds` **No interference.** A signer cannot stop a valid action of a different signer. Needs: CF-1, E-1.

**LV-4** `live` `holds` **Removal cannot be stopped.** No external policy contract can stop an Admin that revokes the signer of that policy or changes its policies.

**LV-5** `live` `holds` **Precision.** A limited signer permits each context list that SL-2 allows and that keeps SL-1, SL-11 and SL-12.

**LV-6** `live` `holds` **Complete authentication.** The account counts each approval of a registered signer that is not expired, when its proof is valid under AU-1 and is in the limits that the appendix gives. It accepts the authorization when it counts each approval of the signing set and one signer of the set permits the context list. Needs: E-11, E-17.

**LV-7** `live` `holds` **Complete roles.** An Admin permits each context list. An unrestricted Standard signer permits each context list with no self-call.

**LV-8** `live` `holds` **Management works.** A call of `add_signer`, `update_signer` or `revoke_signer` that an Admin authorizes fails only for a reason that this document gives: a configuration rule of the appendix, CF-3, LV-1, SL-9, or an external policy contract that does not accept its addition (E-10).

## 7. Upgrades

A revision is one build of the account code. An upgrade replaces the revision `r` of one account with a revision `r′`. It is the `upgrade` call and the `migrate` call that completes it. The version of an account is the version number in its storage, and an account with no stored number has version 1. A migration is pending from the `upgrade` call until its `migrate` call.

The account state has five parts:

| Part | Content |
|---|---|
| Address and assets | The address of `A` and each asset that `A` holds |
| Configuration | The signers with their keys, roles, policies and expirations |
| Spend records | For each token policy, the amount charged and the start of the window |
| Replay state | The nonces that the host keeps for `A` (E-1) |
| Control state | The Admin count and the initialized flag |

The version and the pending flag are the record of the upgrade itself (UP-8, UP-11). The installed plugins are outside this document (E-11).

Each statement in this section is about two revisions, so the proof of one revision does not give it. Each release proves it again. The statuses are for one upgrade, from revision 1 (`v1.0.0`) to the baseline.

> **Theorem 7 (Preservation).** The `upgrade` call and the `migrate` call change no part of the account state, other than the nonces that the two calls use. After the migration, `r′` reads each signer, policy and spend record that `r` wrote, with the same value. No signer, limit or spend record is added, removed or reset.
>
> Needs: UP-1 to UP-4, UP-12, E-1.

**UP-1** `step` `open` **Signers kept.** `r′` reads each signer that `r` wrote, with the same key and the same role. An upgrade adds no signer and removes none.

**UP-2** `step` `open` **Limits kept.** Each signer has under `r′` the policies and the expiration that it had under `r`, with the same parameters, and no other policy. Thus a limited signer stays limited, and an unrestricted signer stays unrestricted.

**UP-3** `step` `holds` **Allowance kept.** Each spend record keeps its amount and the start of its window. An upgrade starts no new window, so Theorem 4 holds for a window that contains an upgrade.

**UP-4** `step` `holds` **Address and assets kept.** The account keeps its address, and each asset stays under its control.

**UP-5** `step` `holds` **New parts give nothing.** If `r′` adds a part to the account state, that part starts at the value that gives no party an authority that it did not have under `r`.

**UP-6** `crypto` `holds` **Approvals keep their meaning.** An approval that a signer gave under `r` permits under `r′` the call that the signer approved, or nothing. Needs: E-1.

> **Theorem 8 (Still usable).** An upgrade does not take an account from its signers, and it gives no party a new authority. Only an Admin can start or complete it. After each `upgrade`, an Admin of the account can complete the migration, and then each signer has the authority that it had before. While a migration is pending, the upgrade makes nothing permitted that `r` did not permit.
>
> Needs: Theorem 7, Theorems 2 to 6 for `r` and for `r′` (E-13), UP-5 to UP-7, UP-9, UP-10, E-11, E-17.

UP-8 and UP-11 are in no `Needs` list. A proof of UP-9 uses them.

**UP-7** `auth` `holds` **Only an Admin upgrades.** `upgrade` and `migrate` need an Admin of the account.

**UP-8** `step` `holds` **One migration for each upgrade.** While a migration is pending, no second `upgrade` succeeds. `migrate` succeeds only while a migration is pending, and one time for each upgrade.

**UP-9** `live` `open` **Migration is always possible.** After each successful `upgrade`, an Admin of the account can make a `migrate` call that succeeds.

**UP-10** `step` `holds` **Nothing wider while pending.** While a migration is pending, a signer permits a context list only if it permitted that list under `r`, or an Admin changed that signer after the `upgrade` call.

**UP-11** `state` `holds` **Honest version.** While no migration is pending, the version of an account is the version of its code. The version never decreases.

**UP-12** `step` `open` **Control state kept.** An upgrade keeps the account initialized. After the migration, the Admin count is the number of Admins that `r′` reads.

UP-3 has no case for this upgrade, because revision 1 has no spend records. It binds the first release that has the case.

A test on 2026-12-02 is the basis of UP-10. It ran each signer kind of revision 1 through `__check_auth` before the upgrade and while the migration was pending. An Ed25519 Admin had the same result in the two states. Each other signer permitted nothing while pending.

## 8. Batches

> **Theorem 9 (Batch).** `Multicall::exec` runs exactly its calls, in their order, with the authority that its caller gave. `Multicall` adds no authority of its own. All the strict calls succeed, or the batch changes nothing.
>
> Needs: MC-1 to MC-3, E-1, E-2, E-15.

**MC-1** `auth` `holds` **The caller authorizes.** `exec` needs the authorization of its caller.

**MC-2** `step` `holds` **Strict calls are atomic.** A failed call with `allow_failure = false` reverts the complete batch. A failed call with `allow_failure = true` changes nothing, and the batch continues.

**MC-3** `step` `holds` **Exact dispatch.** `exec` makes one call for each entry of its list, in the order of the list, with the contract, the function and the arguments of that entry. It makes no other call.

## 9. Open items

"Tested" is a test on the real Soroban host against the baseline, on 2026-12-01 or 2026-12-02. "Source" is source reading with no test.

| Invariant | What the baseline does | Evidence | Issue |
|---|---|---|---|
| ID-5 | The build gives a contract spec with duplicate entries. | Build warning | WAL-14164 |
| AU-3 | `add_signer` rejects two members with one signer key, but it does not compare public keys. The signer key of a WebAuthn member is its credential ID. One P-256 key with two credential IDs was two members of a 2-of-2 Admin multisig, and that one key met the threshold. By source, one P-256 key can also be a Secp256r1 member and a WebAuthn member. | Tested; Source | WAL-14185 |
| CF-4 | AU-3, SL-3 and SL-4 are open on each path. `migrate` runs no check on the signers that it writes. | Source | |
| Theorem 4, SL-3 | `add_signer` accepted two live policies on one token. The account charges the first policy that permits. With a limit of 100 on each policy, the signer moved 100 two times in one window. | Tested | WAL-14184 |
| Theorem 4, SL-4 | `add_signer` accepts two policies with one policy ID. The two policies use one spend record. | Tested | WAL-14162 |
| SL-9 | A reset window near `u32::MAX × 5` seconds makes `add_signer` trap, and a longer window gets a wrong entry lifetime. A total above `i128::MAX` counts as `i128::MAX`, so a limit of `i128::MAX` does not restrict. | Tested; Source | WAL-14163 |
| UP-1 | A migration list with one Ed25519 Admin key two times passed the Admin count check and left out a passkey Admin. That Admin stayed in the layout of revision 1, and the baseline could not find it. A Standard signer that the list leaves out also stays in that layout, and `migrate` does not require it in the list. | Tested; Source | WAL-14161 |
| UP-2 | The migration drops each `TimeWindowPolicy`. A signer that had only that policy becomes unrestricted. Accepted risk. | Source | WAL-12924 |
| UP-12 | `migrate` reads the Admin count and does not write it. After the UP-1 case, the count is 2 and the baseline reads one Admin. Then the last-Admin check lets that Admin leave the Admin role, and the account has no Admin that the baseline reads. | Source | WAL-14161 |
| UP-9 | `migrate` has a path for version 1 only. On an account at version 2, each `migrate` call fails after an `upgrade`, and then each later `upgrade` fails too. An account of revision 1 whose Admins are all passkeys cannot authorize `migrate`, which is an accepted risk. | Tested | WAL-14160, WAL-13265 |

## Appendix: facts about the baseline

A proof can use these facts. They are not goals, and they can change when the code changes.

- The signer key is the public key for Ed25519 and Secp256r1, the credential ID for WebAuthn, and the multisig ID for a multisig.
- One key can be a signer and also a member of a multisig, or a member of two multisigs. The payload names no signer, so the party that sends the transaction selects which signer the approval counts for.
- `admin_cnt` counts the stored Admin signers. `add_signer` and `update_signer` keep it exact. LV-1 and the count check of `migrate` depend on it. `migrate` reads it and does not write it (UP-12).
- `add_signer`, `update_signer`, `revoke_signer`, `install_plugin` and `uninstall_plugin` need the authorization of the account only while the initialized flag is set. The constructor sets the flag as its last step, and no code clears it. Revision 1 and the baseline keep it under the same key.
- The account calls only its installed plugins and its external policy contracts. It authorizes no call as itself.
- The account checks no key. `add_signer` accepts an Admin whose P-256 key is not a point on the curve, and `admin_cnt` counts that Admin. Such a signer can approve nothing (E-17).
- The account has no bound on the members of a multisig, the policies of a signer, the recipients of a policy or the signing set. No measurement gives the largest signer that fits in the resource limits (E-17).
- `update_signer` and `revoke_signer` fail for a signer key that is not registered. `revoke_signer` fails for an Admin. An Admin leaves only through `update_signer` to the Standard role, and only when a different Admin exists.
- `__check_auth` fails when one key of the signing set is not registered, when one signer is expired, or when one proof does not verify, also when the other approvals are sufficient.
- The account keeps no link between an approval and the time of registration. An approval from before a revocation counts again if an Admin registers the key again, while its nonce is not used and its expiration ledger is not past.
- `__check_auth` asks the Admins of the signing set first. It charges a spend only when no Admin of the set permits. Then it asks the Standard signers in the order of their signer keys, and it selects the first that permits. So it can charge a limited signer also when an unrestricted Standard signer is in the signing set.
- A limited signer is charged on the first policy of its list that permits.
- `__check_auth` calls the installed plugins only after the signer checks pass. A plugin can stop an authorization, and it cannot make one pass. Each failure of `on_auth` stops the authorization, also a trap (WAL-14167).
- A WebAuthn proof needs authenticator data of 37 bytes or more and client data of 1,024 bytes or less. The contract reads only the `challenge` field of the client data.
- `add_signer` and `update_signer` reject a Standard expiration or a policy expiration that is now or in the past, a policy list that is present and empty, a limit of 0 or less, and a multisig with no members, with a threshold of 0, with a threshold above the number of members, or with two members that have one signer key. `update_signer` also rejects an update that keeps an expired policy.
- A token policy keeps its identity while its policy ID is the same, and an external policy while its contract address is the same. An update that changes the identity is a removal and an addition, and the new policy starts with nothing charged.
- A token policy permits a context only if it is a call of `transfer` on its token with three arguments, and the third is an `i128` of 0 or more.
- The spend record is two stored fields, `spent` and `window_start`. The account makes it when a policy with a limit enters, and deletes it when the policy or its signer leaves.
- `migrate` from revision 1 keeps an Ed25519 signer under its key and makes a WebAuthn signer from a Secp256r1 signer of revision 1, with the same credential ID and public key. It makes an `ExternalPolicy` from an `ExternalValidatorPolicy` with the same address, and it gives each Standard signer no expiration. It fails when the list does not have each Admin, has a key that does not exist, or has a wrong count.
- After each successful call, each signer, `admin_cnt` and each spend record has a lifetime of `PERSISTENT_TTL_THRESHOLD` or more.
- While a migration from revision 1 is pending, only an Ed25519 Admin can approve. Each Standard signer and each passkey of revision 1 fails, because the baseline cannot read its entry.
- The release profile has `overflow-checks = true`, so an arithmetic overflow traps. An `as` cast does not trap.
- The values of the constants are: `CURRENT_CONTRACT_VERSION` 2, `MAX_PLUGINS` 10, `PERSISTENT_TTL_THRESHOLD` 7 days, `PERSISTENT_EXTEND_TO` 30 days.

The documentation and the contract are different in three places:

- The module comment in `auth/mod.rs` says that all policies of a signer must pass. The contract needs one policy that permits the complete context list. SL-2 is the correct statement.
- The comment in `auth/core/authorizer.rs` says that the account skips a plugin that traps in `on_auth`. Each failure stops the authorization (WAL-14167).
- The comment on `SmartAccount` in `account.rs` names a `Restricted` role. The contract has the Admin and Standard roles only.
