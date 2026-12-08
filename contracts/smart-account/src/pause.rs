use smart_account_interfaces::PauseConfig;
use soroban_sdk::Env;
use storage::Storage;

use crate::config::PAUSE_CONFIG_KEY;
use crate::error::Error;

/// Writes the pause config once; a second write fails with `StorageEntryAlreadyExists`.
pub fn store_pause_config(env: &Env, config: &PauseConfig) -> Result<(), Error> {
    Storage::instance()
        .store(env, &PAUSE_CONFIG_KEY, config)
        .map_err(Error::from)
}

pub fn load_pause_config(env: &Env) -> Option<PauseConfig> {
    Storage::instance().get(env, &PAUSE_CONFIG_KEY)
}
