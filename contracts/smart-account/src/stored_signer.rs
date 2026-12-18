#![allow(clippy::enum_variant_names)]

use crate::config::SIGNER_GENERATION_KEY;
use smart_account_interfaces::{
    AllowedRecipients, Ed25519Signer, ExternalPolicy, MlDsa65Signer, MlDsa87Signer, MultisigSigner,
    Secp256r1Signer, Signer, SignerKey, SignerPolicy, SignerRole, SmartAccountError, SpendingLimit,
    TokenTransferPolicy, WebauthnSigner,
};
use soroban_sdk::{
    contracttype, symbol_short, Address, BytesN, Env, FromVal, IntoVal, Symbol, TryFromVal, Val,
    Vec,
};

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum StoredSigner {
    V3(Signer),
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

pub fn has_version_tag(env: &Env, stored: &Val) -> bool {
    Vec::<Val>::try_from_val(env, stored)
        .ok()
        .and_then(|parts| parts.first())
        .and_then(|tag| Symbol::try_from_val(env, &tag).ok())
        == Some(symbol_short!("V3"))
}

/// The storage key of a signer that was added under a signer generation above 0.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum GenerationKey {
    Signer(u32, SignerKey),
}

/// The wallet finds only the signers that were added under this number. A signer
/// rotation raises it, which blocks every earlier signer without listing them.
pub fn signer_generation(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&SIGNER_GENERATION_KEY)
        .unwrap_or(0)
}

/// Generation 0 keeps the key layout of the wallets that exist, so they need no
/// data migration.
pub fn signer_storage_key(env: &Env, key: &SignerKey) -> Val {
    match signer_generation(env) {
        0 => key.into_val(env),
        generation => GenerationKey::Signer(generation, key.clone()).into_val(env),
    }
}

pub fn load_signer(env: &Env, key: &SignerKey) -> Result<Option<Signer>, SmartAccountError> {
    let storage_key = signer_storage_key(env, key);
    let Some(stored) = env.storage().persistent().get::<_, Val>(&storage_key) else {
        return Ok(None);
    };
    if has_version_tag(env, &stored) {
        let StoredSigner::V3(signer) = StoredSigner::from_val(env, &stored);
        return Ok(Some(signer));
    }
    let untagged = UntaggedSigner::try_from_val(env, &stored)
        .map_err(|_| SmartAccountError::MigrationSignerTypeMismatch)?;
    convert_signer(env, untagged).map(Some)
}

pub fn signer_to_stored_val(env: &Env, signer: &Signer) -> Val {
    StoredSigner::V3(signer.clone()).into_val(env)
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
