use smart_account_interfaces::{PausableRegistryClient, PauseConfig};
use soroban_sdk::Env;
use storage::Storage;

use crate::config::{PAUSE_CONFIG_KEY, UNPAUSE_NONCE_KEY};
use crate::error::Error;
use crate::events::WalletUnpausedEvent;

/// A new or migrated wallet is covered by every pause, also by one that started
/// before the wallet stored its pause config.
const INITIAL_UNPAUSE_NONCE: u64 = 0;

/// Writes the pause config once, after the registry answers the same call the
/// auth check makes; a registry that cannot answer would block every operation.
pub fn store_pause_config(env: &Env, config: &PauseConfig) -> Result<(), Error> {
    let registry = PausableRegistryClient::new(env, &config.registry);
    let wallet = env.current_contract_address();
    let answer = registry.try_is_paused(&wallet, &config.project_key_hash, &INITIAL_UNPAUSE_NONCE);
    if !matches!(answer, Ok(Ok(_))) {
        return Err(Error::PauseRegistryUnreachable);
    }
    let storage = Storage::instance();
    storage.store(env, &PAUSE_CONFIG_KEY, config)?;
    storage.store(env, &UNPAUSE_NONCE_KEY, &INITIAL_UNPAUSE_NONCE)?;
    Ok(())
}

pub fn load_pause_config(env: &Env) -> Option<PauseConfig> {
    Storage::instance().get(env, &PAUSE_CONFIG_KEY)
}

/// The pause nonce up to which pauses no longer cover this wallet.
pub fn load_unpause_nonce(env: &Env) -> u64 {
    Storage::instance()
        .get(env, &UNPAUSE_NONCE_KEY)
        .unwrap_or(INITIAL_UNPAUSE_NONCE)
}

/// Ends every pause that covers the wallet now, by storing the registry's pause
/// nonce as the wallet's `unpause_nonce`. A later pause takes a higher nonce and
/// covers the wallet again.
///
/// The caller states the pause nonce it expects, so a pause that came after the
/// co-signature was given makes that co-signature useless. The stored value is
/// the registry's own number, never the caller's.
pub fn unpause(env: &Env, expected_pause_nonce: u64) -> Result<(), Error> {
    let config = load_pause_config(env).ok_or(Error::PauseConfigMissing)?;
    let registry = PausableRegistryClient::new(env, &config.registry);
    let wallet = env.current_contract_address();
    if !registry.is_paused(&wallet, &config.project_key_hash, &load_unpause_nonce(env)) {
        return Err(Error::WalletNotPaused);
    }
    let pause_nonce = registry.pause_nonce();
    if pause_nonce != expected_pause_nonce {
        return Err(Error::PauseNonceChanged);
    }
    Storage::instance().update(env, &UNPAUSE_NONCE_KEY, &pause_nonce)?;
    WalletUnpausedEvent {
        unpause_nonce: pause_nonce,
    }
    .publish(env);
    Ok(())
}
