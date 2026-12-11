use smart_account_interfaces::{
    AllowedRecipients, Signer, SignerKey, SignerPolicy, SignerRole, SmartAccountError,
    SpendingLimit, TokenTransferPolicy,
};
use soroban_sdk::{Env, TryFromVal, Val, Vec};

use super::v2_types::{V2Signer, V2SignerPolicy, V2SignerRole, V2TokenTransferPolicy};
use crate::config::{PERSISTENT_EXTEND_TO, PERSISTENT_TTL_THRESHOLD};
use crate::stored_signer::{has_version_tag, signer_to_stored_val};

pub fn migrate_v2_to_v3(
    env: &Env,
    signers_to_migrate: &Vec<SignerKey>,
) -> Result<(), SmartAccountError> {
    for key in signers_to_migrate.iter() {
        let stored: Val = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(SmartAccountError::MigrationSignerNotFound)?;
        if has_version_tag(env, &stored) {
            return Err(SmartAccountError::MigrationSignerTypeMismatch);
        }
        let signer = V2Signer::try_from_val(env, &stored)
            .map_err(|_| SmartAccountError::MigrationSignerTypeMismatch)?;

        env.storage().persistent().set(
            &key,
            &signer_to_stored_val(env, &convert_signer(env, signer)?),
        );
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_EXTEND_TO);
    }

    Ok(())
}

fn convert_signer(env: &Env, signer: V2Signer) -> Result<Signer, SmartAccountError> {
    Ok(match signer {
        V2Signer::Ed25519(signer, role) => Signer::Ed25519(signer, convert_role(env, role)?),
        V2Signer::Secp256r1(signer, role) => Signer::Secp256r1(signer, convert_role(env, role)?),
        V2Signer::Webauthn(signer, role) => Signer::Webauthn(signer, convert_role(env, role)?),
        V2Signer::Multisig(signer, role) => Signer::Multisig(signer, convert_role(env, role)?),
    })
}

fn convert_role(env: &Env, role: V2SignerRole) -> Result<SignerRole, SmartAccountError> {
    let V2SignerRole::Standard(policies, expiration) = role else {
        return Ok(SignerRole::Admin);
    };
    let Some(policies) = policies else {
        return Ok(SignerRole::Standard(None, expiration));
    };
    let mut converted = Vec::new(env);
    for policy in policies.try_iter() {
        let V2SignerPolicy::TokenTransferPolicy(policy) =
            policy.map_err(|_| SmartAccountError::MigrationSignerTypeMismatch)?;
        converted.push_back(SignerPolicy::TokenTransferPolicy(convert_policy(policy)));
    }
    Ok(SignerRole::Standard(Some(converted), expiration))
}

fn convert_policy(policy: V2TokenTransferPolicy) -> TokenTransferPolicy {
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
