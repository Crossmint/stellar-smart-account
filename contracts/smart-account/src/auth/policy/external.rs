use soroban_sdk::{auth::Context, Env, Vec};

use crate::{
    auth::permissions::{AuthorizationCheck, PolicyCallback},
    events::PolicyCallbackFailedEvent,
};
use smart_account_interfaces::{
    ExternalPolicy, SignerKey, SmartAccountError, SmartAccountPolicyClient,
};

/// Authorization check for `ExternalPolicy`. The wallet forwards the
/// evaluating `signer_key` so the external contract can differentiate
/// between signers sharing the same permission contract, and uses
/// `try_is_authorized` to contain panics and ABI mismatches. Resource-limit errors such as budget
/// exhaustion and out-of-footprint storage access are not contained and abort `__check_auth`.
///
/// `try_*` returns `Result<Result<(), ConversionError>, Result<PolicyError, InvokeError>>`:
///   - `Ok(Ok(()))`         contract returned `Ok(())`         → authorized
///   - `Err(Ok(_))`         contract failed with `PolicyError::Unknown` (99) → rejected
///   - `Ok(Err(_))`         ABI conversion error                → fault, log
///   - `Err(Err(_))`        any other contract error, panic, or host error → fault, log
impl AuthorizationCheck for ExternalPolicy {
    fn is_authorized(&self, env: &Env, signer_key: &SignerKey, contexts: &Vec<Context>) -> bool {
        let wallet = env.current_contract_address();
        let client = SmartAccountPolicyClient::new(env, &self.policy_address);
        match client.try_is_authorized(&wallet, signer_key, contexts) {
            Ok(Ok(())) => true,
            Err(Ok(_)) => false,
            Ok(Err(_)) | Err(Err(_)) => {
                PolicyCallbackFailedEvent {
                    policy_address: self.policy_address.clone(),
                }
                .publish(env);
                false
            }
        }
    }
}

impl PolicyCallback for ExternalPolicy {
    fn on_add(&self, env: &Env, signer_key: &SignerKey) -> Result<(), SmartAccountError> {
        let wallet = env.current_contract_address();
        let client = SmartAccountPolicyClient::new(env, &self.policy_address);
        match client.try_on_add(&wallet, signer_key) {
            Ok(Ok(())) => Ok(()),
            _ => {
                PolicyCallbackFailedEvent {
                    policy_address: self.policy_address.clone(),
                }
                .publish(env);
                Err(SmartAccountError::PolicyClientInitializationError)
            }
        }
    }

    fn on_update(&self, _env: &Env) -> Result<(), SmartAccountError> {
        Ok(())
    }

    fn on_revoke(&self, env: &Env, signer_key: &SignerKey) -> Result<(), SmartAccountError> {
        let wallet = env.current_contract_address();
        let client = SmartAccountPolicyClient::new(env, &self.policy_address);
        match client.try_on_revoke(&wallet, signer_key) {
            Ok(Ok(())) => {}
            // Non-blocking: an admin must always be able to revoke a misbehaving
            // permission contract, even if the external rejects the callback.
            _ => {
                PolicyCallbackFailedEvent {
                    policy_address: self.policy_address.clone(),
                }
                .publish(env);
            }
        }
        Ok(())
    }
}
