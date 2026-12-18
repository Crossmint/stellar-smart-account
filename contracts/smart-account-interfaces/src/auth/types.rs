use soroban_sdk::{contracttype, Address, Bytes, BytesN, Env, Vec};

// ============================================================================
// Token Transfer Policy types
// ============================================================================

/// A built-in policy that restricts a Standard signer to only transferring
/// a specific SAC token, with cumulative spending limits and optional features.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct TokenTransferPolicy {
    /// Unique identifier for this policy instance, used to scope the spending tracker.
    pub policy_id: BytesN<32>,
    /// The SAC token contract address this signer is allowed to call `transfer` on.
    pub token: Address,
    /// Maximum cumulative amount (in token's smallest unit) allowed per window.
    /// Unlimited = no amount restriction; other checks (expiration, token, recipients) still apply.
    pub limit: SpendingLimit,
    /// Number of seconds after which the spent amount resets. 0 = no reset (lifetime limit).
    /// If the tracker's storage TTL lapses, the archived entry is auto-restored with its
    /// prior value on next access (protocol >= 23), so the total survives archival.
    pub reset_window_secs: u64,
    /// Allowed recipient addresses. Any = any recipient is allowed; Only([]) = no recipient allowed (deny all).
    pub allowed_recipients: AllowedRecipients,
    /// Unix timestamp after which this policy expires. 0 = no expiration.
    pub expiration: u64,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum SpendingLimit {
    Unlimited,
    UpTo(i128),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum AllowedRecipients {
    Any,
    Only(Vec<Address>),
}

/// Tracks cumulative spending for a TokenTransferPolicy instance.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct SpendingTracker {
    /// Total amount spent in the current window.
    pub spent: i128,
    /// Timestamp of the start of the current spending window.
    pub window_start: u64,
}

/// Storage key for spending tracker entries.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum SpendTrackerKey {
    /// Keyed by (policy_id, signer_key) for unique per-signer-policy scoping.
    TokenSpend(BytesN<32>, SignerKey),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum SignerRole {
    Admin,
    /// Standard signer with optional policies and an optional expiration timestamp.
    /// The `u64` is a Unix timestamp after which the signer expires. 0 = no expiration.
    Standard(Option<Vec<SignerPolicy>>, u64),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
// soroban `#[contracttype]` enums map to `ScVal` and cannot box their fields.
#[allow(clippy::large_enum_variant)]
pub enum SignerPolicy {
    TokenTransferPolicy(TokenTransferPolicy),
    ExternalPolicy(ExternalPolicy),
}

/// External delegation that forwards the evaluating `SignerKey` and uses a
/// `Result`-returning trait, letting the external contract differentiate
/// between signers and signal intentional rejection vs. technical failure.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct ExternalPolicy {
    pub policy_address: Address,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum SignerKey {
    Ed25519(BytesN<32>),
    Secp256r1(BytesN<65>),
    Webauthn(Bytes),
    Multisig(BytesN<32>),
    MlDsa65(BytesN<32>),
    MlDsa87(BytesN<32>),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct Ed25519Signer {
    pub public_key: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct Secp256r1Signer {
    pub public_key: BytesN<65>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct WebauthnSigner {
    pub key_id: Bytes,
    pub public_key: BytesN<65>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct MlDsa65Signer {
    pub public_key_hash: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct MlDsa87Signer {
    pub public_key_hash: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum MultisigMember {
    Ed25519(Ed25519Signer),
    Secp256r1(Secp256r1Signer),
    Webauthn(WebauthnSigner),
    MlDsa65(MlDsa65Signer),
    MlDsa87(MlDsa87Signer),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct MultisigSigner {
    pub id: BytesN<32>,
    pub members: Vec<MultisigMember>,
    pub threshold: u32,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum Signer {
    Ed25519(Ed25519Signer, SignerRole),
    Secp256r1(Secp256r1Signer, SignerRole),
    Webauthn(WebauthnSigner, SignerRole),
    Multisig(MultisigSigner, SignerRole),
    MlDsa65(MlDsa65Signer, SignerRole),
    MlDsa87(MlDsa87Signer, SignerRole),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct MlDsa65PublicKey {
    pub public_key: BytesN<1952>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct MlDsa87PublicKey {
    pub public_key: BytesN<2592>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum NewMultisigMember {
    Ed25519(Ed25519Signer),
    Secp256r1(Secp256r1Signer),
    Webauthn(WebauthnSigner),
    MlDsa65(MlDsa65PublicKey),
    MlDsa87(MlDsa87PublicKey),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct NewMultisigSigner {
    pub id: BytesN<32>,
    pub members: Vec<NewMultisigMember>,
    pub threshold: u32,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum NewSigner {
    Ed25519(Ed25519Signer, SignerRole),
    Secp256r1(Secp256r1Signer, SignerRole),
    Webauthn(WebauthnSigner, SignerRole),
    Multisig(NewMultisigSigner, SignerRole),
    MlDsa65(MlDsa65PublicKey, SignerRole),
    MlDsa87(MlDsa87PublicKey, SignerRole),
}

impl Ed25519Signer {
    pub fn new(public_key: BytesN<32>) -> Self {
        Self { public_key }
    }
}

impl Secp256r1Signer {
    pub fn new(public_key: BytesN<65>) -> Self {
        Self { public_key }
    }
}

impl WebauthnSigner {
    pub fn new(key_id: Bytes, public_key: BytesN<65>) -> Self {
        Self { key_id, public_key }
    }
}

impl MlDsa65Signer {
    pub fn new(public_key_hash: BytesN<32>) -> Self {
        Self { public_key_hash }
    }
}

impl MlDsa87Signer {
    pub fn new(public_key_hash: BytesN<32>) -> Self {
        Self { public_key_hash }
    }
}

impl MultisigSigner {
    pub fn new(id: BytesN<32>, members: Vec<MultisigMember>, threshold: u32) -> Self {
        Self {
            id,
            members,
            threshold,
        }
    }
}

impl Signer {
    pub fn role(&self) -> SignerRole {
        match self {
            Signer::Ed25519(_, role) => role.clone(),
            Signer::Secp256r1(_, role) => role.clone(),
            Signer::Webauthn(_, role) => role.clone(),
            Signer::Multisig(_, role) => role.clone(),
            Signer::MlDsa65(_, role) => role.clone(),
            Signer::MlDsa87(_, role) => role.clone(),
        }
    }

    /// Returns the expiration timestamp (0 = no expiration).
    /// Admin signers always return 0.
    pub fn expiration(&self) -> u64 {
        match self.role() {
            SignerRole::Standard(_, expiration) => expiration,
            SignerRole::Admin => 0,
        }
    }

    /// Checks whether this signer has expired based on the current ledger timestamp.
    pub fn is_expired(&self, env: &Env) -> bool {
        let exp = self.expiration();
        exp > 0 && env.ledger().timestamp() > exp
    }
}

impl MlDsa65PublicKey {
    pub fn new(public_key: BytesN<1952>) -> Self {
        Self { public_key }
    }

    pub fn to_signer(&self, env: &Env) -> MlDsa65Signer {
        MlDsa65Signer::new(
            env.crypto()
                .sha256(&self.public_key.clone().into())
                .to_bytes(),
        )
    }
}

impl MlDsa87PublicKey {
    pub fn new(public_key: BytesN<2592>) -> Self {
        Self { public_key }
    }

    pub fn to_signer(&self, env: &Env) -> MlDsa87Signer {
        MlDsa87Signer::new(
            env.crypto()
                .sha256(&self.public_key.clone().into())
                .to_bytes(),
        )
    }
}

impl NewMultisigMember {
    pub fn to_member(&self, env: &Env) -> MultisigMember {
        match self {
            NewMultisigMember::Ed25519(signer) => MultisigMember::Ed25519(signer.clone()),
            NewMultisigMember::Secp256r1(signer) => MultisigMember::Secp256r1(signer.clone()),
            NewMultisigMember::Webauthn(signer) => MultisigMember::Webauthn(signer.clone()),
            NewMultisigMember::MlDsa65(key) => MultisigMember::MlDsa65(key.to_signer(env)),
            NewMultisigMember::MlDsa87(key) => MultisigMember::MlDsa87(key.to_signer(env)),
        }
    }
}

impl NewMultisigSigner {
    pub fn new(id: BytesN<32>, members: Vec<NewMultisigMember>, threshold: u32) -> Self {
        Self {
            id,
            members,
            threshold,
        }
    }

    pub fn to_multisig(&self, env: &Env) -> MultisigSigner {
        let mut members = Vec::new(env);
        for member in self.members.iter() {
            members.push_back(member.to_member(env));
        }
        MultisigSigner::new(self.id.clone(), members, self.threshold)
    }
}

impl NewSigner {
    pub fn role(&self) -> SignerRole {
        match self {
            NewSigner::Ed25519(_, role) => role.clone(),
            NewSigner::Secp256r1(_, role) => role.clone(),
            NewSigner::Webauthn(_, role) => role.clone(),
            NewSigner::Multisig(_, role) => role.clone(),
            NewSigner::MlDsa65(_, role) => role.clone(),
            NewSigner::MlDsa87(_, role) => role.clone(),
        }
    }

    pub fn to_signer(&self, env: &Env) -> Signer {
        match self {
            NewSigner::Ed25519(signer, role) => Signer::Ed25519(signer.clone(), role.clone()),
            NewSigner::Secp256r1(signer, role) => Signer::Secp256r1(signer.clone(), role.clone()),
            NewSigner::Webauthn(signer, role) => Signer::Webauthn(signer.clone(), role.clone()),
            NewSigner::Multisig(signer, role) => {
                Signer::Multisig(signer.to_multisig(env), role.clone())
            }
            NewSigner::MlDsa65(key, role) => Signer::MlDsa65(key.to_signer(env), role.clone()),
            NewSigner::MlDsa87(key, role) => Signer::MlDsa87(key.to_signer(env), role.clone()),
        }
    }
}

impl From<Ed25519Signer> for SignerKey {
    fn from(signer: Ed25519Signer) -> Self {
        SignerKey::Ed25519(signer.public_key.clone())
    }
}

impl From<Secp256r1Signer> for SignerKey {
    fn from(signer: Secp256r1Signer) -> Self {
        SignerKey::Secp256r1(signer.public_key.clone())
    }
}

impl From<WebauthnSigner> for SignerKey {
    fn from(signer: WebauthnSigner) -> Self {
        SignerKey::Webauthn(signer.key_id.clone())
    }
}

impl From<MlDsa65Signer> for SignerKey {
    fn from(signer: MlDsa65Signer) -> Self {
        SignerKey::MlDsa65(signer.public_key_hash)
    }
}

impl From<MlDsa87Signer> for SignerKey {
    fn from(signer: MlDsa87Signer) -> Self {
        SignerKey::MlDsa87(signer.public_key_hash)
    }
}

impl From<MultisigMember> for SignerKey {
    fn from(member: MultisigMember) -> Self {
        match member {
            MultisigMember::Ed25519(signer) => signer.into(),
            MultisigMember::Secp256r1(signer) => signer.into(),
            MultisigMember::Webauthn(signer) => signer.into(),
            MultisigMember::MlDsa65(signer) => signer.into(),
            MultisigMember::MlDsa87(signer) => signer.into(),
        }
    }
}

impl From<MultisigSigner> for SignerKey {
    fn from(signer: MultisigSigner) -> Self {
        SignerKey::Multisig(signer.id.clone())
    }
}

impl From<Signer> for SignerKey {
    fn from(signer: Signer) -> Self {
        match signer {
            Signer::Ed25519(signer, _) => signer.into(),
            Signer::Secp256r1(signer, _) => signer.into(),
            Signer::Webauthn(signer, _) => signer.into(),
            Signer::Multisig(signer, _) => signer.into(),
            Signer::MlDsa65(signer, _) => signer.into(),
            Signer::MlDsa87(signer, _) => signer.into(),
        }
    }
}
