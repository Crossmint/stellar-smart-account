#![allow(clippy::enum_variant_names)]

use smart_account_interfaces::{
    AllowedRecipients, Ed25519Signer, ExternalPolicy, MlDsa65PublicKey, MlDsa87PublicKey,
    MultisigMember, NewMultisigMember, NewMultisigSigner, NewSigner, Secp256r1Signer, Signer,
    SignerKey, SignerPolicy, SignerRole, SmartAccountError, SpendingLimit, TokenTransferPolicy,
    WebauthnSigner,
};
use soroban_sdk::{
    contracttype, symbol_short, Address, BytesN, Env, FromVal, IntoVal, Symbol, TryFromVal, Val,
    Vec,
};

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum StoredSigner {
    V3(NewSigner),
    V4(Signer),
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
    Multisig(NewMultisigSigner, UntaggedSignerRole),
    MlDsa65(MlDsa65PublicKey, UntaggedSignerRole),
    MlDsa87(MlDsa87PublicKey, UntaggedSignerRole),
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
        return Ok(Some(match StoredSigner::from_val(env, &stored) {
            StoredSigner::V3(signer) => signer.to_signer(env),
            StoredSigner::V4(signer) => signer,
        }));
    }
    let untagged = UntaggedSigner::try_from_val(env, &stored)
        .map_err(|_| SmartAccountError::MigrationSignerTypeMismatch)?;
    convert_signer(env, untagged).map(Some)
}

pub fn signer_to_stored_val(env: &Env, signer: &Signer) -> Val {
    match without_ml_dsa(env, signer) {
        Some(signer) => StoredSigner::V3(signer),
        None => StoredSigner::V4(signer.clone()),
    }
    .into_val(env)
}

fn without_ml_dsa(env: &Env, signer: &Signer) -> Option<NewSigner> {
    Some(match signer.clone() {
        Signer::Ed25519(signer, role) => NewSigner::Ed25519(signer, role),
        Signer::Secp256r1(signer, role) => NewSigner::Secp256r1(signer, role),
        Signer::Webauthn(signer, role) => NewSigner::Webauthn(signer, role),
        Signer::Multisig(signer, role) => {
            let mut members = Vec::new(env);
            for member in signer.members.iter() {
                members.push_back(match member {
                    MultisigMember::Ed25519(member) => NewMultisigMember::Ed25519(member),
                    MultisigMember::Secp256r1(member) => NewMultisigMember::Secp256r1(member),
                    MultisigMember::Webauthn(member) => NewMultisigMember::Webauthn(member),
                    MultisigMember::MlDsa65(_) | MultisigMember::MlDsa87(_) => return None,
                });
            }
            NewSigner::Multisig(
                NewMultisigSigner::new(signer.id, members, signer.threshold),
                role,
            )
        }
        Signer::MlDsa65(..) | Signer::MlDsa87(..) => return None,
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
            Signer::Multisig(signer.to_multisig(env), convert_role(env, role)?)
        }
        UntaggedSigner::MlDsa65(key, role) => {
            Signer::MlDsa65(key.to_signer(env), convert_role(env, role)?)
        }
        UntaggedSigner::MlDsa87(key, role) => {
            Signer::MlDsa87(key.to_signer(env), convert_role(env, role)?)
        }
    })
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
