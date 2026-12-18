use smart_account_interfaces::{PausableRegistryClient, PauseConfig};
use soroban_sdk::{auth::Context, symbol_short, Env, Vec};
use storage::Storage;

use crate::config::PAUSE_CONFIG_KEY;
use crate::error::Error;

/// Writes the pause config once, after the registry answers the same call the
/// auth check makes; a registry that cannot answer would block every operation.
pub fn store_pause_config(env: &Env, config: &PauseConfig) -> Result<(), Error> {
    let registry = PausableRegistryClient::new(env, &config.registry);
    let wallet = env.current_contract_address();
    let answer = registry.try_is_paused(&wallet, &config.project_key_hash);
    if !matches!(answer, Ok(Ok(_))) {
        return Err(Error::PauseRegistryUnreachable);
    }
    Storage::instance().store(env, &PAUSE_CONFIG_KEY, config)?;
    Ok(())
}

pub fn load_pause_config(env: &Env) -> Option<PauseConfig> {
    Storage::instance().get(env, &PAUSE_CONFIG_KEY)
}

/// True when the auth contexts are one call to the wallet's own `recover`.
pub fn is_recover_call(env: &Env, contexts: &Vec<Context>) -> bool {
    let Some(Context::Contract(call)) = contexts.first() else {
        return false;
    };
    contexts.len() == 1
        && call.contract == env.current_contract_address()
        && call.fn_name == symbol_short!("recover")
}

/// Asks the registry to end every pause that covers the wallet now. The pause
/// state and its rules are the registry's. The registry accepts the call because
/// the wallet itself is the caller.
pub fn unpause(env: &Env) -> Result<(), Error> {
    let config = load_pause_config(env).ok_or(Error::PauseConfigMissing)?;
    let wallet = env.current_contract_address();
    PausableRegistryClient::new(env, &config.registry)
        .unpause_self(&wallet, &config.project_key_hash);
    Ok(())
}
