use soroban_sdk::{contracttype, Bytes, BytesN, Map};

use smart_account_interfaces::SignerKey;

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct WebauthnSignature {
    pub authenticator_data: Bytes,
    pub client_data_json: Bytes,
    pub signature: BytesN<64>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct MlDsa65Proof {
    pub public_key: BytesN<1952>,
    pub signature: BytesN<3309>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct MlDsa87Proof {
    pub public_key: BytesN<2592>,
    pub signature: BytesN<4627>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum SignerProof {
    Ed25519(BytesN<64>),
    Secp256r1(BytesN<64>),
    Webauthn(WebauthnSignature),
    Multisig(Map<SignerKey, SignerProof>),
    MlDsa65(MlDsa65Proof),
    MlDsa87(MlDsa87Proof),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct SignatureProofs(pub Map<SignerKey, SignerProof>);
