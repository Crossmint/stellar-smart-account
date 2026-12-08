use smart_account_interfaces::{PausableRegistryClient, PauseConfig};
use soroban_sdk::Env;
use storage::Storage;

use crate::config::PAUSE_CONFIG_KEY;
use crate::error::Error;

/// Writes the pause config once, after the registry answers the same call the
/// auth check makes; a registry that cannot answer would block every operation.
pub fn store_pause_config(env: &Env, config: &PauseConfig) -> Result<(), Error> {
    let registry = PausableRegistryClient::new(env, &config.registry);
    let wallet = env.current_contract_address();
    let answer = registry.try_required_cosigner(&wallet, &config.project_key);
    if !matches!(answer, Ok(Ok(_))) {
        return Err(Error::PauseRegistryUnreachable);
    }
    Storage::instance()
        .store(env, &PAUSE_CONFIG_KEY, config)
        .map_err(Error::from)
}

pub fn load_pause_config(env: &Env) -> Option<PauseConfig> {
    Storage::instance().get(env, &PAUSE_CONFIG_KEY)
}
