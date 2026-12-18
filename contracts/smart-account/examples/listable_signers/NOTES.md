# V4 signer storage prototype

Can the wallet enumerate every registered signer for the next migration while
keeping one direct signer lookup per proof? Yes. I would use a separate
persistent vector of keys for wallets that fit the limits below.

## Try it locally

From the repository root, run `make -C contracts/smart-account prototype`
with Stellar CLI 30.0.1. If you have multiple versions installed, set
`STELLAR` to the path of the CLI you want to use.

The demo loads the V3 Wasm fixture, upgrades it to the local V4 build and
starts before migration. It mocks authorization for management calls. Each
transfer check runs the account's `__check_auth` with a signed Ed25519 proof
in the Soroban test host. It sends no transactions.

- Enter `m B` to omit the admin. The import fails and you can retry.
- Enter `m AB` to omit standard signer C. Its V3 bytes remain, but the
  contract rejects C's proof. Enter `+ C` to register a fresh configuration
  under that key.
- Enter `r`, then `m ABC` to migrate everyone. Try `u B` to promote B and
  `- B` to attempt revocation. Demote B with `u B` before revoking it.

## Why the index is separate

V3 stores each record under its own `SignerKey`. Its admin count cannot
prove that a caller supplied every standard signer. The SDK's
`persistent().all()` is a test utility. A contract cannot use it to discover
arbitrary keys.

V4 keeps the same storage keys and writes a `V4` tag on each imported or new
record. The tag lets authorization, `has_signer` and `get_signer` ignore
omitted V3 records without loading the vector. A full map of signers would
also load unrelated policies, multisig members and large public keys.
Putting the index in [instance storage](https://developers.stellar.org/docs/build/guides/storage/choosing-the-right-storage)
would load it on every invocation.

`list_signer_keys()` returns keys in import or insertion order, including
expired signers. Consumers can fetch details with `get_signer(key)`. Future
migrations can iterate the same index inside the contract. Adds and revokes
rewrite the vector in the same transaction as the record. A role or policy
update keeps the key and leaves the vector alone.

## The one-time import

`MigrationData::V3ToV4(keys)` reads each existing record, including older
untagged data. It rejects duplicate or unknown keys, key/value mismatches
and an incomplete admin set. It preserves policy spending state by avoiding
registration callbacks. V1 and V2 migration paths still land on version 3.

Reconcile the list before upgrading. An omitted standard signer loses access
when the import completes. The contract cannot delete unknown entries or
run their policy cleanup callbacks. Their bytes can remain archived. A
future release must keep rejecting those records. Reverting to old V3 code
could expose them again and prevent V4 admins from authorizing.

## Local measurements

Soroban SDK 30.0.0, V3 fixture and V4 Wasm, one Ed25519 admin, remaining
signers Ed25519 standard, no policies or plugins. Each row starts with the
given number of signers. Write bytes include all ledger entries the test host
charged for adding one standard signer. These are local estimates.

| Signers | Index XDR bytes | V3 add bytes | V4 add bytes | V4 import writes |
| ---: | ---: | ---: | ---: | ---: |
| 3 | 216 | 364 | 720 | 6 |
| 10 | 692 | 364 | 1,196 | 13 |
| 50 | 3,412 | 364 | 3,916 | 53 |
| 100 | 6,812 | 364 | 7,316 | 103 |
| 196 | 13,340 | 364 | 13,844 | 199 |

One admin transfer proof read four entries and wrote zero in both builds
at every size above. At ten signers, the host estimated 1,608,346 CPU
instructions for V3 and 1,651,859 for V4. The V4 list call read three entries.

Two limits apply independently.

- **Listing.** The prototype caps the encoded vector at 16 KiB so a standalone
  read fits Stellar's [events and return value budget](https://developers.stellar.org/docs/networks/resource-limits-fees).
  An Ed25519 vector uses 12 bytes plus 68 per key. A local test added 240
  and rejected the 241st. Other key types change the capacity.
- **Migration.** The test host accepted a single import of 196 signers.
  At 197 it reported 402 footprint entries against a limit of 400. Real
  authorization, policies, plugins, archived data and large records can
  change the result. Simulate the full upgrade and import before switching
  Wasm. A pending migration blocks another upgrade. For larger wallets,
  split the index into pages and migrate in batches before using this design.
