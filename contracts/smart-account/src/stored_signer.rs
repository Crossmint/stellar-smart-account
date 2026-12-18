#![allow(clippy::enum_variant_names)]

use crate::signer_index;
use smart_account_interfaces::{
    AllowedRecipients, Ed25519Signer, ExternalPolicy, MlDsa65Signer, MlDsa87Signer, MultisigSigner,
    Secp256r1Signer, Signer, SignerKey, SignerPolicy, SignerRole, SmartAccountError, SpendingLimit,
    TokenTransferPolicy, WebauthnSigner,
};
use soroban_sdk::{
    contracttype, symbol_short, Address, BytesN, Env, IntoVal, Symbol, TryFromVal, Val, Vec,
};

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum StoredSigner {
    V3(Signer),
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
    Multisig(MultisigSigner, UntaggedSignerRole),
    MlDsa65(MlDsa65Signer, UntaggedSignerRole),
    MlDsa87(MlDsa87Signer, UntaggedSignerRole),
}

fn version_tag(env: &Env, stored: &Val) -> Option<Symbol> {
    Vec::<Val>::try_from_val(env, stored)
        .ok()
        .and_then(|parts| parts.first())
        .and_then(|tag| Symbol::try_from_val(env, &tag).ok())
}

pub fn has_version_tag(env: &Env, stored: &Val) -> bool {
    matches!(version_tag(env, stored), Some(tag) if tag == symbol_short!("V3") || tag == symbol_short!("V4"))
}

// A V3 standard signer omitted from the import can still exist in persistent
// storage. Only an explicit import or a fresh add grants it V4 membership.
pub fn active_record(env: &Env, key: &SignerKey) -> Option<Val> {
    let stored = env.storage().persistent().get::<_, Val>(key)?;
    let indexed = version_tag(env, &stored) == Some(symbol_short!("V4"));
    (indexed == signer_index::enabled(env)).then_some(stored)
}

pub fn load_signer(env: &Env, key: &SignerKey) -> Result<Option<Signer>, SmartAccountError> {
    let Some(stored) = active_record(env, key) else {
        return Ok(None);
    };
    // The host traps on an unknown enum symbol, even with try_from_val.
    if has_version_tag(env, &stored) {
        let (StoredSigner::V3(signer) | StoredSigner::V4(signer)) =
            StoredSigner::try_from_val(env, &stored)
                .map_err(|_| SmartAccountError::MigrationSignerTypeMismatch)?;
        return Ok(Some(signer));
    }
    let untagged = UntaggedSigner::try_from_val(env, &stored)
        .map_err(|_| SmartAccountError::MigrationSignerTypeMismatch)?;
    convert_signer(env, untagged).map(Some)
}

pub fn signer_to_stored_val(env: &Env, signer: &Signer) -> Val {
    if signer_index::enabled(env) {
        StoredSigner::V4(signer.clone()).into_val(env)
    } else {
        StoredSigner::V3(signer.clone()).into_val(env)
    }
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
            Signer::Multisig(signer, convert_role(env, role)?)
        }
        UntaggedSigner::MlDsa65(signer, role) => Signer::MlDsa65(signer, convert_role(env, role)?),
        UntaggedSigner::MlDsa87(signer, role) => Signer::MlDsa87(signer, convert_role(env, role)?),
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
