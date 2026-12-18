#![allow(clippy::enum_variant_names)]

use smart_account_interfaces::{
    AllowedRecipients, Ed25519Signer, ExternalPolicy, MlDsa65Signer, MlDsa87Signer, MultisigMember,
    MultisigSigner, Secp256r1Signer, Signer, SignerKey, SignerPolicy, SignerRole,
    SmartAccountError, SpendingLimit, TokenTransferPolicy, WebauthnSigner,
};
use soroban_sdk::{
    contracttype, symbol_short, Address, BytesN, Env, FromVal, IntoVal, Symbol, TryFromVal, Val,
    Vec,
};

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum StoredSigner {
    V3(V3Signer),
    V4(Signer),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct FullKeyMlDsa65Signer {
    pub public_key: BytesN<1952>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct FullKeyMlDsa87Signer {
    pub public_key: BytesN<2592>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum FullKeyMultisigMember {
    Ed25519(Ed25519Signer),
    Secp256r1(Secp256r1Signer),
    Webauthn(WebauthnSigner),
    MlDsa65(FullKeyMlDsa65Signer),
    MlDsa87(FullKeyMlDsa87Signer),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct FullKeyMultisigSigner {
    pub id: BytesN<32>,
    pub members: Vec<FullKeyMultisigMember>,
    pub threshold: u32,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum V3Signer {
    Ed25519(Ed25519Signer, SignerRole),
    Secp256r1(Secp256r1Signer, SignerRole),
    Webauthn(WebauthnSigner, SignerRole),
    Multisig(FullKeyMultisigSigner, SignerRole),
    MlDsa65(FullKeyMlDsa65Signer, SignerRole),
    MlDsa87(FullKeyMlDsa87Signer, SignerRole),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct UntaggedTokenTransferPolicy {
    pub policy_id: BytesN<32>,
    pub token: Address,
    pub limit: Option<i128>,
    pub reset_window_secs: u64,
    pub allowed_recipients: Option<Vec<Address>>,
    pub expiration: u64,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum UntaggedSignerPolicy {
    ExternalValidatorPolicy(ExternalPolicy),
    ExternalPolicy(ExternalPolicy),
    TokenTransferPolicy(UntaggedTokenTransferPolicy),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum UntaggedSignerRole {
    Admin,
    Standard(Option<Vec<UntaggedSignerPolicy>>, u64),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum UntaggedSigner {
    Ed25519(Ed25519Signer, UntaggedSignerRole),
    Secp256r1(Secp256r1Signer, UntaggedSignerRole),
    Webauthn(WebauthnSigner, UntaggedSignerRole),
    Multisig(FullKeyMultisigSigner, UntaggedSignerRole),
    MlDsa65(FullKeyMlDsa65Signer, UntaggedSignerRole),
    MlDsa87(FullKeyMlDsa87Signer, UntaggedSignerRole),
}

pub fn has_version_tag(env: &Env, stored: &Val) -> bool {
    Vec::<Val>::try_from_val(env, stored)
        .ok()
        .and_then(|parts| parts.first())
        .and_then(|tag| Symbol::try_from_val(env, &tag).ok())
        .is_some_and(|tag| tag == symbol_short!("V3") || tag == symbol_short!("V4"))
}

pub fn load_signer(env: &Env, key: &SignerKey) -> Result<Option<Signer>, SmartAccountError> {
    let Some(stored) = env.storage().persistent().get::<_, Val>(key) else {
        return Ok(None);
    };
    if has_version_tag(env, &stored) {
        return match StoredSigner::from_val(env, &stored) {
            StoredSigner::V3(signer) => convert_v3_signer(env, signer).map(Some),
            StoredSigner::V4(signer) => Ok(Some(signer)),
        };
    }
    let untagged = UntaggedSigner::try_from_val(env, &stored)
        .map_err(|_| SmartAccountError::MigrationSignerTypeMismatch)?;
    convert_signer(env, untagged).map(Some)
}

pub fn signer_to_stored_val(env: &Env, signer: &Signer) -> Val {
    StoredSigner::V4(signer.clone()).into_val(env)
}

fn convert_v3_signer(env: &Env, signer: V3Signer) -> Result<Signer, SmartAccountError> {
    Ok(match signer {
        V3Signer::Ed25519(signer, role) => Signer::Ed25519(signer, role),
        V3Signer::Secp256r1(signer, role) => Signer::Secp256r1(signer, role),
        V3Signer::Webauthn(signer, role) => Signer::Webauthn(signer, role),
        V3Signer::Multisig(signer, role) => Signer::Multisig(convert_multisig(env, signer)?, role),
        V3Signer::MlDsa65(signer, role) => Signer::MlDsa65(convert_ml_dsa65(env, signer), role),
        V3Signer::MlDsa87(signer, role) => Signer::MlDsa87(convert_ml_dsa87(env, signer), role),
    })
}

fn convert_signer(env: &Env, signer: UntaggedSigner) -> Result<Signer, SmartAccountError> {
    Ok(match signer {
        UntaggedSigner::Ed25519(signer, role) => Signer::Ed25519(signer, convert_role(env, role)?),
        UntaggedSigner::Secp256r1(signer, role) => {
            Signer::Secp256r1(signer, convert_role(env, role)?)
        }
        UntaggedSigner::Webauthn(signer, role) => {
            Signer::Webauthn(signer, convert_role(env, role)?)
        }
        UntaggedSigner::Multisig(signer, role) => {
            Signer::Multisig(convert_multisig(env, signer)?, convert_role(env, role)?)
        }
        UntaggedSigner::MlDsa65(signer, role) => {
            Signer::MlDsa65(convert_ml_dsa65(env, signer), convert_role(env, role)?)
        }
        UntaggedSigner::MlDsa87(signer, role) => {
            Signer::MlDsa87(convert_ml_dsa87(env, signer), convert_role(env, role)?)
        }
    })
}

fn convert_ml_dsa65(env: &Env, signer: FullKeyMlDsa65Signer) -> MlDsa65Signer {
    MlDsa65Signer::new(env.crypto().sha256(&signer.public_key.into()).to_bytes())
}

fn convert_ml_dsa87(env: &Env, signer: FullKeyMlDsa87Signer) -> MlDsa87Signer {
    MlDsa87Signer::new(env.crypto().sha256(&signer.public_key.into()).to_bytes())
}

fn convert_multisig(
    env: &Env,
    signer: FullKeyMultisigSigner,
) -> Result<MultisigSigner, SmartAccountError> {
    let mut members = Vec::new(env);
    for member in signer.members.try_iter() {
        members.push_back(
            match member.map_err(|_| SmartAccountError::MigrationSignerTypeMismatch)? {
                FullKeyMultisigMember::Ed25519(member) => MultisigMember::Ed25519(member),
                FullKeyMultisigMember::Secp256r1(member) => MultisigMember::Secp256r1(member),
                FullKeyMultisigMember::Webauthn(member) => MultisigMember::Webauthn(member),
                FullKeyMultisigMember::MlDsa65(member) => {
                    MultisigMember::MlDsa65(convert_ml_dsa65(env, member))
                }
                FullKeyMultisigMember::MlDsa87(member) => {
                    MultisigMember::MlDsa87(convert_ml_dsa87(env, member))
                }
            },
        );
    }
    Ok(MultisigSigner::new(signer.id, members, signer.threshold))
}

fn convert_role(env: &Env, role: UntaggedSignerRole) -> Result<SignerRole, SmartAccountError> {
    let UntaggedSignerRole::Standard(policies, expiration) = role else {
        return Ok(SignerRole::Admin);
    };
    let Some(policies) = policies else {
        return Ok(SignerRole::Standard(None, expiration));
    };
    let mut converted = Vec::new(env);
    for policy in policies.try_iter() {
        converted.push_back(
            match policy.map_err(|_| SmartAccountError::MigrationSignerTypeMismatch)? {
                UntaggedSignerPolicy::ExternalValidatorPolicy(policy)
                | UntaggedSignerPolicy::ExternalPolicy(policy) => {
                    SignerPolicy::ExternalPolicy(policy)
                }
                UntaggedSignerPolicy::TokenTransferPolicy(policy) => {
                    SignerPolicy::TokenTransferPolicy(convert_policy(policy))
                }
            },
        );
    }
    Ok(SignerRole::Standard(Some(converted), expiration))
}

fn convert_policy(policy: UntaggedTokenTransferPolicy) -> TokenTransferPolicy {
    TokenTransferPolicy {
        policy_id: policy.policy_id,
        token: policy.token,
        limit: policy
            .limit
            .map_or(SpendingLimit::Unlimited, SpendingLimit::UpTo),
        reset_window_secs: policy.reset_window_secs,
        allowed_recipients: policy
            .allowed_recipients
            .map_or(AllowedRecipients::Any, AllowedRecipients::Only),
        expiration: policy.expiration,
    }
}
