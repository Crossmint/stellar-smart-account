/// Authorization service that verifies proofs and enforces role/policy checks.
use crate::auth::permissions::AuthorizationCheck;
use crate::auth::proof::SignatureProofs;
use crate::auth::signers::SignatureVerifier as _;
use crate::config::{ADMIN_COUNT_KEY, PERSISTENT_EXTEND_TO, PERSISTENT_TTL_THRESHOLD, PLUGINS_KEY};
use crate::error::Error;
use crate::events::PluginAuthFailedEvent;
use crate::pause::{is_recover_call, load_pause_config};
use crate::stored_signer::{load_signer, signer_storage_key};
use smart_account_interfaces::{PausableRegistryClient, SmartAccountPluginClient};
use smart_account_interfaces::{SignerKey, SignerRole};
use soroban_sdk::{auth::Context, crypto::Hash, Env, Vec};
use soroban_sdk::{Address, Map, String, Symbol};
use storage::Storage;

pub struct Authorizer;

impl Authorizer {
    pub fn check(
        env: &Env,
        signature_payload: Hash<32>,
        auth_payloads: &SignatureProofs,
        auth_contexts: &Vec<Context>,
    ) -> Result<(), Error> {
        let SignatureProofs(proof_map) = auth_payloads;

        if proof_map.is_empty() {
            return Err(Error::NoProofsInAuthEntry);
        }

        let mut admin_signers = Vec::new(env);
        let mut standard_signers = Vec::new(env);

        for (signer_key, proof) in proof_map.iter() {
            let signer = load_signer(env, &signer_key)?.ok_or(Error::SignerNotFound)?;

            // Reject expired signers early, before expensive signature verification
            if signer.is_expired(env) {
                return Err(Error::SignerExpired);
            }

            env.storage().persistent().extend_ttl(
                &signer_storage_key(env, &signer_key),
                PERSISTENT_TTL_THRESHOLD,
                PERSISTENT_EXTEND_TO,
            );
            signer.verify(env, &signature_payload, &proof)?;

            match signer.role() {
                SignerRole::Admin => admin_signers.push_back(signer),
                SignerRole::Standard(_, _) => standard_signers.push_back(signer),
            }
        }

        // Keep the admin count alive alongside signer entries
        if env.storage().persistent().has(&ADMIN_COUNT_KEY) {
            env.storage().persistent().extend_ttl(
                &ADMIN_COUNT_KEY,
                PERSISTENT_TTL_THRESHOLD,
                PERSISTENT_EXTEND_TO,
            );
        }

        for signer in admin_signers.iter() {
            let key: SignerKey = signer.clone().into();
            if signer.is_authorized(env, &key, auth_contexts) {
                return Ok(());
            }
        }

        for signer in standard_signers.iter() {
            let key: SignerKey = signer.clone().into();
            if signer.is_authorized(env, &key, auth_contexts) {
                return Ok(());
            }
        }

        Err(Error::InsufficientPermissions)
    }

    /// While the registry reports the wallet paused, the wallet authorizes only
    /// its own `recover`, and the pauser account must approve the same payload as
    /// a delegate of this auth entry.
    pub fn require_recovery_if_paused(
        env: &Env,
        auth_contexts: &Vec<Context>,
    ) -> Result<(), Error> {
        let Some(config) = load_pause_config(env) else {
            return Ok(());
        };
        let registry = PausableRegistryClient::new(env, &config.registry);
        let wallet = env.current_contract_address();
        if !registry.is_paused(&wallet, &config.project_key_hash) {
            return Ok(());
        }
        if !is_recover_call(env, auth_contexts) {
            return Err(Error::WalletPaused);
        }
        // Read on every paused check, so a transfer of the registry to a new
        // pauser account reaches every wallet at once.
        let pauser_account = registry.pauser_account();
        let custom_account = env.custom_account();
        if !custom_account
            .get_delegated_signers()
            .contains(&pauser_account)
        {
            return Err(Error::WalletPaused);
        }
        custom_account.delegate_auth(&pauser_account);
        Ok(())
    }

    pub fn call_plugins_on_auth(env: &Env, auth_contexts: &Vec<Context>) -> Result<(), Error> {
        let storage = Storage::instance();
        for (plugin, _) in storage
            .get::<Symbol, Map<Address, ()>>(env, &PLUGINS_KEY)
            .unwrap()
            .iter()
        {
            let res = SmartAccountPluginClient::new(env, &plugin)
                .try_on_auth(&env.current_contract_address(), auth_contexts);
            match res {
                // Plugin executed successfully
                Ok(Ok(_)) => {}
                // Plugin return value conversion failure (ABI mismatch)
                // Treat as technical failure: log and continue
                Ok(Err(_)) => {
                    PluginAuthFailedEvent {
                        plugin: plugin.clone(),
                        error: String::from_str(env, "Plugin return type mismatch (skipped)"),
                    }
                    .publish(env);
                }
                // Plugin intentionally rejected (contracterror / panic_with_error!)
                Err(Ok(_)) => return Err(Error::PluginOnAuthFailed),
                // Plugin had a technical failure (panic!, host trap, TTL expiry)
                // Non-blocking: log and continue to next plugin
                Err(Err(_)) => {
                    PluginAuthFailedEvent {
                        plugin: plugin.clone(),
                        error: String::from_str(env, "Plugin technical failure (skipped)"),
                    }
                    .publish(env);
                }
            }
        }
        Ok(())
    }
}
