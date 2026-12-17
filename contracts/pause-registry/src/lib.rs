#![no_std]

use smart_account_interfaces::{PauseRegistryError, PauseRegistryInterface, PauseScope};
use soroban_sdk::{
    contract, contractevent, contractimpl, contracttype, panic_with_error, Address, BytesN, Env,
    Executable,
};
use stellar_access::ownable::{self, OwnableError};
use stellar_macros::only_owner;

const DAY_IN_LEDGERS: u32 = 17_280;
const TTL_THRESHOLD: u32 = 7 * DAY_IN_LEDGERS;
const TTL_EXTEND_TO: u32 = 30 * DAY_IN_LEDGERS;

#[contracttype]
#[derive(Clone)]
enum StorageKey {
    PauseNonce,
    Pause(PauseScope),
}

#[contractevent(topics = ["paused"])]
#[derive(Clone)]
pub struct PausedEvent {
    pub scope: PauseScope,
    pub nonce: u64,
}

#[contractevent(topics = ["unpaused"], data_format = "single-value")]
#[derive(Clone)]
pub struct UnpausedEvent {
    pub scope: PauseScope,
}

#[contract]
pub struct PauseRegistry;

impl PauseRegistry {
    fn pause_on(env: &Env, scope: PauseScope) -> Option<u64> {
        let key = StorageKey::Pause(scope);
        let pauses = env.storage().persistent();
        let nonce = pauses.get(&key);
        if nonce.is_some() {
            pauses.extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
        }
        nonce
    }
}

#[contractimpl]
impl PauseRegistryInterface for PauseRegistry {
    fn __constructor(env: Env, pauser: Address) {
        ownable::set_owner(&env, &pauser);
    }

    #[only_owner]
    fn pause(env: &Env, scope: PauseScope) {
        let nonce = Self::pause_nonce(env) + 1;
        env.storage()
            .instance()
            .set(&StorageKey::PauseNonce, &nonce);
        env.storage()
            .persistent()
            .set(&StorageKey::Pause(scope.clone()), &nonce);
        PausedEvent { scope, nonce }.publish(env);
    }

    #[only_owner]
    fn unpause(env: &Env, scope: PauseScope) -> Result<(), PauseRegistryError> {
        let key = StorageKey::Pause(scope.clone());
        if !env.storage().persistent().has(&key) {
            return Err(PauseRegistryError::NotPaused);
        }
        env.storage().persistent().remove(&key);
        UnpausedEvent { scope }.publish(env);
        Ok(())
    }

    fn transfer_ownership(env: &Env, new_pauser: Address, live_until_ledger: u32) {
        ownable::transfer_ownership(env, &new_pauser, live_until_ledger);
    }

    fn accept_ownership(env: &Env) {
        ownable::accept_ownership(env);
    }

    fn pauser(env: &Env) -> Address {
        ownable::get_owner(env).unwrap_or_else(|| panic_with_error!(env, OwnableError::OwnerNotSet))
    }

    fn pause_nonce(env: &Env) -> u64 {
        env.storage()
            .instance()
            .get(&StorageKey::PauseNonce)
            .unwrap_or(0)
    }

    fn is_paused(
        env: &Env,
        wallet: Address,
        project_key_hash: BytesN<32>,
        recovered_nonce: u64,
    ) -> bool {
        env.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        let version_paused = match wallet.executable() {
            Some(Executable::Wasm(wasm_hash)) => {
                Self::pause_on(env, PauseScope::Version(wasm_hash)).is_some()
            }
            _ => false,
        };
        let latest_pause = [
            PauseScope::Global,
            PauseScope::Project(project_key_hash),
            PauseScope::Wallet(wallet),
        ]
        .into_iter()
        .filter_map(|scope| Self::pause_on(env, scope))
        .max();

        version_paused || latest_pause.is_some_and(|nonce| nonce > recovered_nonce)
    }
}

#[cfg(test)]
mod test;
