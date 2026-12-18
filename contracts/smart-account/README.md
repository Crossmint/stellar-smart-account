## Storage Strategy

To minimize per-call fees while keeping important state durable:
- Plugins registry (PLUGINS_KEY): Instance storage. It is read on every call inside __check_auth, so bundling it with the contract entry avoids extra reads.
- Signers (SignerKey -> StoredSigner): Persistent storage. Signers are long-lived and can be numerous; keeping them persistent avoids bloating the contract entry. A signer without an ML-DSA key is stored with the `V3` tag, in the v3.0.0 layout, so v3.0.0 can still read it after a rollback. A signer with an ML-DSA key, top-level or multisig member, is stored with the `V4` tag, which holds the SHA-256 of each ML-DSA key. A `V3` entry that v3.0.0 wrote holds the full ML-DSA public key. An entry without a tag was written by an older version. Each read decodes the entry with its layout and converts it to the current `Signer`: an ML-DSA key becomes its SHA-256. A read does not write: the entry gets its new tag on its next write (`update_signer`). Tools that read signer ledger entries directly must unwrap the tag and must accept all three layouts.
- Admin count (ADMIN_COUNT_KEY): Persistent storage.
- Migration flag (MIGRATING): Instance storage.

Rationale:
- Instance storage is automatically loaded with the contract entry and is ideal for small, frequently accessed values (subject to the ledger entry size limit).
- Persistent storage is rented per byte over time and is suitable for larger or arbitrarily growing datasets.

Potential future optimizations:
- Early-exit plugin checks when no relevant auth contexts are present
- Maintain a lightweight “has_plugins” indicator for fast skip
- Track a dedicated set of “auth-hook” plugins if only some plugins need __check_auth callbacks

# Smart Account Contract Architecture

The Smart Account is a multi-signature account contract built on Soroban that provides enhanced security through role-based access control, policy-based authorization, and an extensible plugin system. It supports multiple cryptographic signature schemes, external policy delegation, and allows for fine-grained permission management suitable for both human users and AI agents.

## Overview

The Smart Account contract implements a flexible authentication system that combines:
- **Multiple signature schemes** (Ed25519, Secp256r1, WebAuthn/passkeys, ML-DSA-65 and ML-DSA-87 post-quantum, and Multisig M-of-N threshold)
- **Role-based access control** (Admin, Standard with optional policies)
- **Policy-based restrictions** (external delegation, token spending limits with reset windows)
- **Signer expiration** (time-limited signers with configurable expiration timestamps)
- **Plugin architecture** with lifecycle hooks and authorization callbacks
- **Multi-signature support** with customizable authorization logic

This architecture enables sophisticated permission systems for enterprise blockchain applications, supporting use cases from simple multi-sig accounts to complex automated systems with AI agent integration, extensible plugins, and external policy delegation.

## Core Architecture

### Contract Structure

```
SmartAccount
├── SmartAccountInterface    # Administrative operations
│   ├── __constructor()      # Initialize with signers and plugins
│   ├── add_signer()        # Add new signer
│   ├── update_signer()     # Modify existing signer
│   ├── revoke_signer()     # Remove signer
│   ├── install_plugin()    # Install new plugin
│   └── uninstall_plugin()  # Remove plugin
└── CustomAccountInterface   # Soroban authentication
    └── __check_auth()      # Validate authorization and notify plugins
```

### Authentication System Architecture

```mermaid
graph TB
    subgraph "Smart Account Contract"
        SW[SmartAccount]
        SWI[SmartAccountInterface]
        CAI[CustomAccountInterface]
        
        SW --> SWI
        SW --> CAI
    end
    
    subgraph "Authentication Layer"
        CA[__check_auth]
        AP[SignatureProofs]
        
        CAI --> CA
        CA --> AP
    end
    
    subgraph "Signer System"
        S[Signer]
        SK[SignerKey]
        SR[SignerRole]
        
        AP --> S
        S --> SK
        S --> SR
    end
    
    subgraph "Verification Layer"
        SV[SignatureVerifier]
        SP[SignerProof]
        E25[Ed25519Signer]
        S256[Secp256r1Signer]
        WA[WebauthnSigner]
        MS[MultisigSigner]

        S --> SV
        SV --> SP
        SV --> E25
        SV --> S256
        SV --> WA
        SV --> MS
    end

    subgraph "Permission System"
        PC[AuthorizationCheck]
        SPol[SignerPolicy]
        EP[ExternalPolicy]
        TTP[TokenTransferPolicy]

        SR --> PC
        PC --> SPol
        SPol --> EP
        SPol --> TTP
    end
```

## Plugin System

The Smart Account supports an extensible plugin architecture that allows external contracts to hook into the account's lifecycle and authorization flow.

### Plugin Interface

Plugins must implement the `SmartAccountPlugin` trait:

```rust
pub trait SmartAccountPlugin {
    fn on_install(env: &Env, source: Address);
    fn on_uninstall(env: &Env, source: Address);
    fn on_auth(env: &Env, source: Address, contexts: Vec<Context>);
}
```

### Plugin Lifecycle

1. **Installation**: Plugins are installed via `install_plugin()` or during contract initialization
2. **Authorization Hooks**: The `on_auth()` callback is invoked during every `__check_auth()` call
3. **Uninstallation**: Plugins can be removed via `uninstall_plugin()`

The returned error code reports a failed policy registration (`PolicyClientInitializationError`) and a plugin rejection (`PluginOnAuthFailed`). The failure events (`PolicyCallbackFailedEvent`, `PluginAuthFailedEvent`) reach the contract events only when the outer call succeeds.

### Plugin Management
Note: If a plugin's on_uninstall hook fails during uninstallation, the account emits a PluginUninstallFailedEvent and proceeds with uninstall to avoid lock-in scenarios.

```rust
// Install a plugin (requires admin authorization)
SmartAccount::install_plugin(&env, plugin_address)?;

// Uninstall a plugin (requires admin authorization)
SmartAccount::uninstall_plugin(&env, plugin_address)?;

// Initialize account with plugins
SmartAccount::__constructor(
    env,
    vec![admin_signer],
    vec![analytics_plugin, logging_plugin]
);
```
- On uninstall, if a plugin's on_uninstall hook fails, the smart account emits a PluginUninstallFailedEvent and proceeds with uninstallation.

### Plugin Use Cases

- **Analytics and Monitoring**: Track account usage patterns
- **Compliance**: Implement regulatory requirements
- **Notifications**: Send alerts on specific operations
- **Rate Limiting**: Implement custom spending or operation limits
- **Audit Logging**: Maintain detailed operation logs

## External Policy Delegation

The Smart Account supports delegating authorization decisions to external policy contracts through the `ExternalPolicy` type.

### External Policy Interface

External policy contracts must implement the `SmartAccountPolicy` trait:

```rust
pub trait SmartAccountPolicy {
    fn on_add(env: &Env, source: Address, signer_key: SignerKey) -> Result<(), PolicyError>;
    fn on_revoke(env: &Env, source: Address, signer_key: SignerKey) -> Result<(), PolicyError>;
    fn is_authorized(
        env: &Env,
        source: Address,
        signer_key: SignerKey,
        contexts: Vec<Context>,
    ) -> Result<(), PolicyError>;
}
```

`source` is the smart account address. `signer_key` is the signer that the account evaluates. `PolicyError` has one variant, `Unknown = 99`.

### External Policy Usage

```rust
// Create an external policy that delegates to a deny-list contract
let external_policy = ExternalPolicy {
    policy_address: deny_list_contract_address,
};

let restricted_signer = Signer::Ed25519(
    Ed25519Signer::new(signer_pubkey),
    SignerRole::Standard(
        Some(vec![SignerPolicy::ExternalPolicy(external_policy)]),
        0, // 0 = no expiration
    )
);
```

`revoke_signer` fails if the external policy exhausts the budget or accesses storage outside the transaction footprint in `on_revoke`. To disable that signer, call `update_signer` with the same policy list and a near expiration: no external policy callback runs. If the list has a `TokenTransferPolicy` with a past expiration, set a valid expiration on it in the same call, or the call fails with `InvalidNotAfterTime`. The signer expiration must be greater than the ledger time when the transaction is applied, so use a margin larger than the inclusion delay; if the call fails with `SignerExpired`, send it again with a later expiration. The signer can authorize until the first ledger with a close time greater than the expiration, and `update_signer` with expiration `0` enables it again. The external policy cannot be removed from the signer, because each update that drops it, and a promotion to Admin, runs its `on_revoke`. A replacement signer needs a new key.

### Benefits of External Delegation

- **Reusability**: Share policy logic across multiple smart accounts
- **Upgradability**: Update policy logic without upgrading the smart account
- **Modularity**: Separate complex authorization logic into dedicated contracts
- **Composability**: A signer can hold several external policies. Each added policy widens what the signer can do, because any one policy that authorizes is enough

### Example: Custom External Policy Contract

The repository includes example policy contracts in `contracts/examples/` that demonstrate external delegation. A custom external policy contract must implement the `SmartAccountPolicy` trait:

```rust
#[contract]
pub struct MyCustomPolicy;

#[contractimpl]
impl SmartAccountPolicy for MyCustomPolicy {
    fn on_add(_env: &Env, source: Address, _signer_key: SignerKey) -> Result<(), PolicyError> {
        source.require_auth();
        // Initialization logic when policy is added to a signer
        Ok(())
    }

    fn on_revoke(_env: &Env, source: Address, _signer_key: SignerKey) -> Result<(), PolicyError> {
        source.require_auth();
        // Cleanup logic when policy is removed from a signer
        Ok(())
    }

    fn is_authorized(
        _env: &Env,
        source: Address,
        _signer_key: SignerKey,
        _contexts: Vec<Context>,
    ) -> Result<(), PolicyError> {
        source.require_auth();
        // Return Ok(()) to authorize, Err(PolicyError::Unknown) to deny
        Ok(())
    }
}
```

## Signer Types and Extensibility

### Current Signer Implementation

The system supports five signature schemes with a design that allows easy extension:

```rust
pub enum SignerKey {
    Ed25519(BytesN<32>),
    Secp256r1(BytesN<65>),
    Webauthn(Bytes),
    Multisig(BytesN<32>),
    MlDsa65(BytesN<32>), // SHA-256 of the public key
    MlDsa87(BytesN<32>), // SHA-256 of the public key
}

pub enum Signer {
    Ed25519(Ed25519Signer, SignerRole),
    Secp256r1(Secp256r1Signer, SignerRole),
    Webauthn(WebauthnSigner, SignerRole),
    Multisig(MultisigSigner, SignerRole),
    MlDsa65(MlDsa65Signer, SignerRole),
    MlDsa87(MlDsa87Signer, SignerRole),
}

pub struct Secp256r1Signer { pub public_key: BytesN<65> }
pub struct WebauthnSigner  { pub key_id: Bytes, pub public_key: BytesN<65> }
pub struct MlDsa65Signer   { pub public_key_hash: BytesN<32> } // SHA-256 of the 1952-byte public key
pub struct MlDsa87Signer   { pub public_key_hash: BytesN<32> } // SHA-256 of the 2592-byte public key
pub struct MultisigSigner  { pub id: BytesN<32>, pub members: Vec<MultisigMember>, pub threshold: u32 }

pub enum MultisigMember {
    Ed25519(Ed25519Signer),
    Secp256r1(Secp256r1Signer),
    Webauthn(WebauthnSigner),
    MlDsa65(MlDsa65Signer),
    MlDsa87(MlDsa87Signer),
}

pub enum SignerProof {
    Ed25519(BytesN<64>),
    Secp256r1(BytesN<64>),
    Webauthn(WebauthnSignature),
    Multisig(Map<SignerKey, SignerProof>),
    MlDsa65(MlDsa65Proof),
    MlDsa87(MlDsa87Proof),
}

pub struct MlDsa65Proof { pub public_key: BytesN<1952>, pub signature: BytesN<3309> }
pub struct MlDsa87Proof { pub public_key: BytesN<2592>, pub signature: BytesN<4627> }

pub enum NewSigner {
    Ed25519(Ed25519Signer, SignerRole),
    Secp256r1(Secp256r1Signer, SignerRole),
    Webauthn(WebauthnSigner, SignerRole),
    Multisig(NewMultisigSigner, SignerRole),
    MlDsa65(MlDsa65PublicKey, SignerRole),
    MlDsa87(MlDsa87PublicKey, SignerRole),
}

pub struct MlDsa65PublicKey { pub public_key: BytesN<1952> }
pub struct MlDsa87PublicKey { pub public_key: BytesN<2592> }
```

The constructor, `add_signer` and `update_signer` take `NewSigner`. It carries the full ML-DSA public key, and `NewMultisigSigner` and `NewMultisigMember` do the same for multisig members. `NewSigner` has the same XDR encoding as the v3.0.0 `Signer`. `get_signer` and the signer events return `Signer`, which holds the hash.

A multisig has at most 20 members and at most 10,368 bytes of member public keys and WebAuthn `key_id` values. An ML-DSA member counts as its full public key (1952 or 2592 bytes), although the account stores only the hash, because each proof carries the key. This allows at most 5 ML-DSA-65 members or 4 ML-DSA-87 members. The largest ML-DSA proof within these limits, from 3 ML-DSA-87, 1 ML-DSA-65 and 16 Ed25519 members that all sign, makes a 30,552-byte authorization entry. That is 23% of the 132,096-byte transaction limit. With a WebAuthn `key_id` at the bound, the `signer added` event fits 2 policies with 50 recipients (15,788 of 16,384 bytes) and does not fit 3.
`update_signer` checks the whole new signer. A stored signer that is above a limit can be updated only to a value within the limits. The limits do not apply to `revoke_signer`.
A multisig cannot use one P-256 public key for two members, across `Secp256r1` and `Webauthn` members.

### ML-DSA Signers

ML-DSA (FIPS 204) is a post-quantum signature scheme. The contract supports two parameter sets, each with its own signer type:

| Parameter set | Security category | Public key | Signature |
|---|---|---|---|
| ML-DSA-65 | 3 | 1952 bytes | 3309 bytes |
| ML-DSA-87 | 5 | 2592 bytes | 4627 bytes |

ML-DSA-65 costs less to verify and adds less to each transaction. ML-DSA-87 gives a larger security margin. The `verify_sig_ml_dsa_65` and `verify_sig_ml_dsa_87` host functions verify them, so the contract needs protocol 30 or later. A proof for one parameter set does not verify for a signer of the other.

- **Signer key:** SHA-256 of the public key, as `SignerKey::MlDsa65` or `SignerKey::MlDsa87`. The account stores only this hash, so signer events and `get_signer` do not return the public key. Clients compute the hash to build proofs and to revoke the signer.
- **Registration:** `NewSigner::MlDsa65` or `NewSigner::MlDsa87` carries the full public key. The account checks the key and stores only its SHA-256.
- **Proof:** `MlDsa65Proof` or `MlDsa87Proof` carries the public key and the signature. Verification rejects the proof with `InvalidPublicKey` when the SHA-256 of its public key is not the signer key. The key makes an ML-DSA-65 authorization entry about 5.6 KB and an ML-DSA-87 entry about 7.6 KB.
- **Signed message:** the 32-byte authorization payload, signed with pure ML-DSA and an empty context.
- **Key generation:** generate keys with the FIPS 204 key generation algorithm. Registration and verification reject a public key with `InvalidPublicKey` when more than one eighth of its `t1` coefficients are within 16 of 0, 511.5 or 1023. Keys from FIPS 204 key generation pass this check.
- **Hybrid accounts:** top-level signers are alternatives. To require a classic signature and an ML-DSA signature together, put both keys in a multisig with a threshold of 2.
- **Accounts from v3.0.0:** v3.0.0 stored the full public key. After the upgrade, such a signer reads as the hash of that key and keeps working with the new proof. Until `update_signer` rewrites the entry, it keeps its v3.0.0 size, and each authorization uses about 0.48M (ML-DSA-65) or 0.62M (ML-DSA-87) more instructions than under v3.0.0. After the rewrite, the increase is 0.37M or 0.48M.
- **External policies:** an external policy receives the `SignerKey`. A policy contract built against interfaces from before v3 cannot decode `SignerKey::MlDsa65` or `SignerKey::MlDsa87`. Rebuild the policy against the v3 interfaces before you attach it to an ML-DSA signer.

### Adding New Signer Types

The system supports Ed25519, Secp256r1, WebAuthn, ML-DSA-65, ML-DSA-87, and Multisig signer types. To add an additional type, follow this pattern:

1. **Define the signer struct** in `src/auth/signers/`:
```rust
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct NewSigner {
    pub public_key: BytesN<32>, // or appropriate key format
}
```

2. **Implement SignatureVerifier trait**:
```rust
impl SignatureVerifier for NewSigner {
    fn verify(&self, env: &Env, payload: &BytesN<32>, proof: &SignerProof) -> Result<(), Error> {
        // Implement signature verification logic
    }
}
```

3. **Add to the enums**:
```rust
// In SignerKey enum
NewSignerType(BytesN<32>),

// In Signer enum  
NewSignerType(NewSigner, SignerRole),

// In SignerProof enum
NewSignerType(BytesN<64>), // or appropriate proof format
```

4. **Update match statements** in the implementation files to handle the new variant.

### Signer Roles

```mermaid
graph TD
    SR[SignerRole] --> Admin[Admin]
    SR --> Standard[Standard with Policies]

    Admin --> |"Can authorize any operation"| AnyOp[Any Operation]
    Standard --> |"Cannot modify signers or upgrade"| LimitedOp[Limited Operations]
    Standard --> |"Optional expiration timestamp"| Expiration[Signer Expiration]
    Standard --> |"Subject to policies (if any)"| PolicyCheck[Policy Validation]

    PolicyCheck --> EP[ExternalPolicy]
    PolicyCheck --> TTP[TokenTransferPolicy]
```

## Policy System and Extensibility

### Current Policy Types

1. **ExternalPolicy**: Delegates authorization decisions to an external policy contract. The contract receives the wallet `source`, the evaluating `SignerKey`, and the auth `contexts`, and returns `Result<(), PolicyError>` so it can distinguish intentional rejection from technical failure. The wallet calls it via `try_*` so panics and ABI mismatches are contained.
2. **TokenTransferPolicy**: Restricts a signer to `transfer` calls on a specific SAC token, with cumulative spending limits, configurable reset windows, optional recipient allowlists, and per-policy expiration
   - `token` must be a Stellar Asset Contract.
   - `reset_window_secs` is at most 157,680,000 (5 years).
   - `limit` is `SpendingLimit::Unlimited` or `SpendingLimit::UpTo(amount)`. `allowed_recipients` is `AllowedRecipients::Any` or `AllowedRecipients::Only(addresses)`, and an empty list denies all recipients. A policy without one of these keys is rejected.
   - `allowed_recipients` has at most 50 entries and no duplicate entries.
   - The policies of one signer have different `policy_id` values (and different `policy_address` values for `ExternalPolicy`).

**Note:** Signer time restrictions are handled via the expiration field on `SignerRole::Standard(policies, expiration)` rather than a separate policy. A value of `0` means no expiration.

### Policy Architecture

```mermaid
classDiagram
    class AuthorizationCheck {
        <<trait>>
        +is_authorized(env, signer_key, contexts) bool
    }

    class PolicyCallback {
        <<trait>>
        +on_add(env, signer_key) Result~(), SmartAccountError~
        +on_revoke(env, signer_key) Result~(), SmartAccountError~
    }

    class SignerPolicy {
        <<enum>>
        TokenTransferPolicy(TokenTransferPolicy)
        ExternalPolicy(ExternalPolicy)
    }

    class ExternalPolicy {
        +policy_address: Address
    }

    class TokenTransferPolicy {
        +policy_id: BytesN~32~
        +token: Address
        +limit: SpendingLimit
        +reset_window_secs: u64
        +allowed_recipients: AllowedRecipients
        +expiration: u64
    }

    AuthorizationCheck <|.. SignerPolicy
    PolicyCallback <|.. SignerPolicy
    AuthorizationCheck <|.. ExternalPolicy
    AuthorizationCheck <|.. TokenTransferPolicy
    PolicyCallback <|.. ExternalPolicy
    PolicyCallback <|.. TokenTransferPolicy

    SignerPolicy --> ExternalPolicy
    SignerPolicy --> TokenTransferPolicy
```

### Adding New Policy Types

To add a new policy type (e.g., rate limiting, geofencing):

1. **Create the policy struct** in `contracts/smart-account-interfaces/src/auth/types.rs`:
```rust
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct NewPolicy {
    // Policy-specific fields
}
```

2. **Implement required traits** in `contracts/smart-account/src/auth/policy/`:
```rust
impl AuthorizationCheck for NewPolicy {
    fn is_authorized(&self, env: &Env, signer_key: &SignerKey, contexts: &Vec<Context>) -> bool {
        // Authorization logic
    }
}

impl PolicyCallback for NewPolicy {
    fn on_add(&self, env: &Env, signer_key: &SignerKey) -> Result<(), SmartAccountError> {
        // Initialization logic (e.g., set up storage for this policy+signer)
    }

    fn on_revoke(&self, env: &Env, signer_key: &SignerKey) -> Result<(), SmartAccountError> {
        // Cleanup logic (e.g., remove storage entries for this policy+signer)
    }
}
```

3. **Add to SignerPolicy enum** in the interfaces crate:
```rust
pub enum SignerPolicy {
    // ... existing variants
    TokenTransferPolicy(TokenTransferPolicy),
    ExternalPolicy(ExternalPolicy),
    NewPolicyType(NewPolicy),
}
```

4. **Update match statements** in `contracts/smart-account/src/auth/permissions.rs`.

## Authentication Flow and Sequence

### Smart Account Validation Sequence

```mermaid
sequenceDiagram
    participant Client
    participant SorobanRuntime as Soroban Runtime
    participant SmartAccount as Smart Account
    participant Storage
    participant Signer
    participant Policy
    participant Plugin
    
    Client->>SorobanRuntime: Submit transaction with authorization
    SorobanRuntime->>SmartAccount: __check_auth(signature_payload, signature_proofs, auth_contexts)
    
    Note over SmartAccount: Step 1: Validate signature proofs
    SmartAccount->>SmartAccount: Check signature_proofs not empty
    
    Note over SmartAccount: Step 2: Load signers and verify signatures
    loop For each (signer_key, proof) in signature_proofs
        SmartAccount->>Storage: get(signer_key)
        Storage-->>SmartAccount: Signer or none
        alt Signer not found
            SmartAccount-->>SorobanRuntime: Error: SignerNotFound
            SorobanRuntime-->>Client: Transaction failure
        else Signer expired
            SmartAccount-->>SorobanRuntime: Error: SignerExpired
            SorobanRuntime-->>Client: Transaction failure
        end
        SmartAccount->>Signer: verify(signature_payload, proof)
        Signer-->>SmartAccount: Signature valid/invalid
        SmartAccount->>SmartAccount: Keep signer in the admin or standard list
    end

    Note over SmartAccount: Step 3: Check permissions with early exit
    loop For each verified signer, admins first
        SmartAccount->>Signer: is_authorized(env, signer_key, auth_contexts)

        alt Signer role is Admin
            Signer-->>SmartAccount: Authorized
            SmartAccount->>SmartAccount: Stop (early exit)
        else Signer role is Standard
            Signer->>Signer: Check signer expiration
            Signer->>Signer: Check if any context is admin-only
            Signer-->>SmartAccount: Authorized/Denied
            alt Authorized
                SmartAccount->>SmartAccount: Stop (early exit)
            end
        else Signer role is Standard with policies
            Signer->>Signer: Check signer expiration
            Signer->>Signer: Check if any context is admin-only
            alt Admin operation
                Signer-->>SmartAccount: Not authorized
            else No admin operation
                loop For each policy (short-circuit on first match)
                    Signer->>Policy: policy.is_authorized(env, signer_key, contexts)
                    Policy-->>Signer: Policy result
                end
                Signer-->>SmartAccount: Any policy authorizes (OR logic) / None authorize
                alt Any policy authorizes
                    SmartAccount->>SmartAccount: Stop (early exit)
                end
            end
        end
    end
    alt No signer authorized
        SmartAccount-->>SorobanRuntime: Error: InsufficientPermissions
        SorobanRuntime-->>Client: Transaction failure
    end

    Note over SmartAccount: Step 4: Notify plugins
    loop For each installed plugin
        SmartAccount->>Plugin: on_auth(source, contexts)
        Plugin-->>SmartAccount: Plugin callback completed
    end
    
    SmartAccount-->>SorobanRuntime: Authorization successful
    SorobanRuntime-->>Client: Transaction success
```

## Gas Cost Analysis for `__check_auth`

### Gas Cost Formula

```
Total_Gas = Storage_Lookups(n) + Signature_Verification + Role_Checks + Policy_Enforcement

Where:
- n = Number of signers
- m = Number of authorization contexts
- p = Number of policies per signer
```

### Cost Factors

| Component | Complexity | Notes |
|-----------|------------|-------|
| **Storage Operations** | O(n) | Signer existence checks and retrieval |
| **Ed25519 Signatures** | O(1) | Baseline cost (1x) |
| **Secp256r1 Signatures** | O(1) | ~3x cost vs Ed25519 (includes SHA256 operations) |
| **ML-DSA-65 Signatures** | O(1) | ~2.4x CPU cost vs Ed25519; each proof carries the 1952-byte key and the 3309-byte signature |
| **ML-DSA-87 Signatures** | O(1) | ~3.4x CPU cost vs Ed25519; each proof carries the 2592-byte key and the 4627-byte signature |
| **Admin Role** | O(1) | Constant time authorization |
| **Standard Role** | O(m) | Address comparison per context |
| **Standard Role with Policies** | O(p × m) | Policy evaluation per context |
| **TokenTransferPolicy** | O(m) | Per-context validation, spending tracker lookup and update |
| **Signer Expiration Check** | O(1) | Timestamp comparison (done before policy evaluation) |

### Optimization Recommendations

- Use Ed25519 over Secp256r1 or WebAuthn for lower signature verification cost
- Minimize signer count and policy complexity
- Use signer expiration for time-limited access instead of policies where possible
- Set appropriate reset windows on TokenTransferPolicy to avoid unbounded spending tracker growth
- Prefer Admin role for high-frequency operations

### Sequence Numbers and Nonce Handling

The Smart Account relies on Soroban's built-in sequence number mechanism for replay protection:

1. **Soroban Account Sequence**: Each account has an incrementing sequence number
2. **Transaction Ordering**: Transactions must be submitted with correct sequence numbers
3. **Replay Protection**: Used sequence numbers cannot be reused
4. **Multi-sig Coordination**: All signers must agree on the same sequence number

The account does not implement custom nonce handling, instead leveraging Soroban's native account sequence system for transaction ordering and replay protection.

## Contract Upgradeability

The Smart Account supports contract upgrades through Soroban's built-in upgradeability mechanism, which allows updating the contract's WebAssembly bytecode without changing the contract address or requiring proxy patterns.

### Upgrade Mechanism

Unlike Ethereum's proxy pattern approach, Soroban contracts can be upgraded directly:

```rust
// Standard Soroban upgrade function (called by authorized admin)
env.deployer().update_current_contract(ContractExecutable::Wasm(new_wasm_hash))
```

Key characteristics of Soroban contract upgrades:
- **Contract address remains unchanged** - No proxy contracts needed
- **State preservation** - Contract storage persists across upgrades
- **Atomic operation** - Upgrade succeeds or fails completely
- **Migration** - After `upgrade`, call `migrate` with the step for the stored version: `MigrationData::V2ToV3` on a version 2 account, `MigrationData::V3ToV4` on a version 3 account. Each sets the version to 4 and changes no signer data, and `migrate` rejects any other step with `MigrationVersionMismatch`. Signers that v2 stored are converted on each read: a `TokenTransferPolicy` without a limit becomes `SpendingLimit::Unlimited`, one without an allowlist becomes `AllowedRecipients::Any`, and spent amounts are kept. A v2.0.0 `ExternalValidatorPolicy` is read as `SignerPolicy::ExternalPolicy` with the same address. Such a signer can be revoked and updated. Authorization through a policy contract that has the pre-v3 interface fails closed, until `update_signer` replaces the policy
- **Event emission** - System events track old and new WASM references

### Permission Requirements

Contract upgrades are controlled by the Smart Account's role-based permission system:

| Signer Role | Upgrade Permission | Description |
|-------------|-------------------|-------------|
| **Admin** | ✅ **Authorized** | Can authorize any operation including contract upgrades |
| **Standard** | ❌ **Denied** | Cannot modify signers or upgrade contracts |
| **Standard with Policies** | ❌ **Denied** | Policies cannot grant upgrade permission |

The upgrade authorization follows the same `__check_auth` flow as other operations:

```rust
// Admin signer can authorize upgrade operations
if signer.role() == SignerRole::Admin {
    // Authorized for any operation including upgrades
    return Ok(());
}
```

### Upgrade Process Flow

```mermaid
sequenceDiagram
    participant Admin as Admin Signer
    participant SW as Smart Account
    participant Soroban as Soroban Runtime
    participant Storage as Contract Storage
    
    Admin->>SW: upgrade(new_wasm_hash)
    SW->>SW: __check_auth(upgrade_operation)

    Note over SW: Verify admin authorization
    SW->>SW: Check signer role == Admin

    SW->>Storage: Read MIGRATING flag
    alt Migration pending
        SW-->>Admin: Error: MigrationAlreadyPending
    end
    SW->>Storage: Set MIGRATING = true

    SW->>Soroban: update_current_contract(Wasm(new_wasm_hash))
    Soroban->>Storage: Preserve existing contract state
    Soroban->>Soroban: Replace WASM bytecode
    Soroban->>Soroban: Emit SYSTEM upgrade event
    Soroban-->>SW: WASM replaced

    Admin->>SW: migrate(migration_data)
    SW->>SW: __check_auth(migrate_operation)
    SW->>Storage: Run data migration
    SW->>Storage: Set MIGRATING = false
    SW-->>Admin: Upgrade completed

    Note over SW: Contract address unchanged, state preserved
```

### Security Considerations

1. **Admin-Only Access**: Only Admin signers can perform upgrades, preventing unauthorized modifications
2. **Multi-Signature Support**: Multiple admin signatures can be required for upgrade authorization
3. **State Preservation**: Contract storage remains intact across upgrades
4. **Audit Trail**: Soroban system events provide upgrade history
5. **Rollback Capability**: An Admin can call `upgrade()` with a previous WASM hash, with these limits:
   - `upgrade()` fails with `MigrationAlreadyPending` while a migration is pending. Complete the pending migration with `migrate()` first.
   - ML-DSA signers cannot authenticate under a WASM that predates them. A multisig with an ML-DSA member can authenticate there only with members stored before its first ML-DSA member.
   - v3.0.0 cannot read a `V4` entry: a signer with an ML-DSA key that was added or updated after the upgrade. Such a signer cannot authorize under v3.0.0. Signers without ML-DSA keys are stored in the v3.0.0 layout and keep working.
   - Under a WASM that knows only `ExternalValidatorPolicy` (v2.0.0), Standard signers with an `ExternalPolicy` entry cannot be revoked or updated. They fail authorization whenever that entry is evaluated.
   - A rollback to a WASM that has the pending-migration guard but does not accept the stored version in `migrate()` is permanent. This includes every rollback from version 4 to v3.0.0: v3.0.0 completes a migration only at stored version 3, so each later `upgrade()` fails with `MigrationAlreadyPending`.
   - A rollback to a WASM without that guard (such as v2.0.0) is recoverable only while the account keeps at least one Admin that can still authenticate under that WASM.

### Integration with Factory Contract

The `ContractFactory` handles initial deployment but does not manage upgrades:
- **Initial Deployment**: Factory provides permissionless deployment of smart account contracts
- **Upgrade Management**: Individual Smart Account contracts handle their own upgrades
- **Self-Governance**: Each deployed smart account enforces its own security through its signers

This separation ensures that each Smart Account maintains autonomous control over its upgrade process while benefiting from the factory's standardized deployment patterns.

## Error Handling

The contract defines comprehensive error types organized by category:

- **Initialization Errors (0-9)**: Contract setup issues
- **Storage Errors (10-19)**: Data persistence problems  
- **Signer Management Errors (20-39)**: Signer lifecycle issues
- **Authentication & Signature Errors (40-59)**: Verification failures
- **Permission Errors (60-79)**: Authorization failures
- **Policy Errors (80-99)**: Policy validation issues
- **Generic Errors (100+)**: General purpose errors

## Usage Examples

### Basic Multi-Signature Setup

```rust
// Initialize account with admin and standard signers
let admin_signer = Signer::Ed25519(
    Ed25519Signer::new(admin_pubkey),
    SignerRole::Admin
);

let user_signer = Signer::Ed25519(
    Ed25519Signer::new(user_pubkey),
    SignerRole::Standard(None, 0) // no policies, no expiration
);

SmartAccount::__constructor(env, vec![admin_signer, user_signer], vec![]);
```

### Expiring Signer

```rust
// Create a signer that expires after a specific timestamp
let expiring_signer = Signer::Ed25519(
    Ed25519Signer::new(temp_pubkey),
    SignerRole::Standard(None, business_end_timestamp) // expires at business_end_timestamp, 0 = no expiration
);

SmartAccount::add_signer(&env, expiring_signer)?;
```

### Token Spending Limits

```rust
// Signer restricted to transferring a specific token with spending limits
let spend_policy = TokenTransferPolicy {
    policy_id: unique_policy_id,
    token: usdc_token_address,
    limit: SpendingLimit::UpTo(1000_0000000), // 1000 tokens (7-decimal)
    reset_window_secs: 86400,       // resets daily
    allowed_recipients: AllowedRecipients::Only(vec![&env, treasury_address]),
    expiration: 0,                  // no policy-level expiration
};

let spending_signer = Signer::Ed25519(
    Ed25519Signer::new(agent_pubkey),
    SignerRole::Standard(
        Some(vec![SignerPolicy::TokenTransferPolicy(spend_policy)]),
        0, // no signer expiration
    )
);
```

## AI Agent Integration

The Smart Account architecture is designed to support AI agent integration through:

- **Programmatic Signer Management**: Agents can be granted specific roles and policies
- **Signer Expiration**: Temporary access grants with configurable expiration timestamps
- **Token Spending Limits**: Restrict agents to specific token transfers with cumulative limits and reset windows
- **Recipient Allowlists**: Restrict agents to sending tokens only to approved addresses
- **Policy Composition**: A signer can hold several policies. Each added policy widens what the signer can do, so a spending limit does not bind a signer that holds another policy that authorizes

This enables secure automation while maintaining fine-grained control over agent capabilities, making it suitable for both human users and AI-driven applications in the Crossmint ecosystem.

## Security Considerations

1. **Admin Signer Requirement**: At least one admin signer must exist to prevent lockout
2. **Policy Validation**: All policies are validated during signer creation
3. **Signature Verification**: Cryptographic proofs are verified before authorization
4. **Permission Layering**: Multiple authorization checks ensure proper access control
5. **Replay Protection**: Soroban's sequence number system prevents transaction replay

## Future Extensions

The modular architecture supports future enhancements:

- **Additional Signature Schemes**: New cryptographic algorithms via the `SignatureVerifier` trait
- **Advanced Policies**: Rate limiting, multi-party approval, geofencing, and other custom authorization logic
- **Integration Patterns**: Cross-contract authorization, delegation mechanisms
- **Monitoring**: Event emission for audit trails and analytics
