use smart_account_interfaces::{Ed25519Signer, MultisigSigner, Secp256r1Signer, WebauthnSigner};
use soroban_sdk::{contracttype, Address, BytesN, Vec};

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct V2TokenTransferPolicy {
    pub policy_id: BytesN<32>,
    pub token: Address,
    pub limit: Option<i128>,
    pub reset_window_secs: u64,
    pub allowed_recipients: Option<Vec<Address>>,
    pub expiration: u64,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum V2SignerPolicy {
    TokenTransferPolicy(V2TokenTransferPolicy),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum V2SignerRole {
    Admin,
    Standard(Option<Vec<V2SignerPolicy>>, u64),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum V2Signer {
    Ed25519(Ed25519Signer, V2SignerRole),
    Secp256r1(Secp256r1Signer, V2SignerRole),
    Webauthn(WebauthnSigner, V2SignerRole),
    Multisig(MultisigSigner, V2SignerRole),
}
