#![no_std]

use smart_account_interfaces::{PausableRegistryError, PausableRegistryInterface, PauseScope};
use soroban_sdk::{
    contract, contractevent, contractimpl, contracttype, panic_with_error, Address, BytesN, Env,
    Executable,
};
use stellar_access::ownable::{self, OwnableError};
use stellar_macros::only_owner;

pub const DAY_IN_LEDGERS: u32 = 17_280;
pub const INSTANCE_TTL_THRESHOLD: u32 = 7 * DAY_IN_LEDGERS;
pub const INSTANCE_EXTEND_TO: u32 = 30 * DAY_IN_LEDGERS;
pub const PERSISTENT_TTL_THRESHOLD: u32 = 7 * DAY_IN_LEDGERS;
pub const PERSISTENT_EXTEND_TO: u32 = 30 * DAY_IN_LEDGERS;

/// A pause entry holds the nonce of its pause. A scope that is not paused has
/// no entry.
#[contracttype]
#[derive(Clone)]
pub enum PauseKey {
    PauseNonce,
    Pause(PauseScope),
    /// The pause nonce up to which pauses no longer cover this wallet.
    UnpauseNonce(Address),
}

#[contractevent(topics = ["paused"])]
#[derive(Clone)]
pub struct PausedEvent {
    pub scope: PauseScope,
    pub pause_nonce: u64,
}

#[contractevent(topics = ["unpaused"])]
#[derive(Clone)]
pub struct UnpausedEvent {
    pub scope: PauseScope,
}

#[contractevent(topics = ["unpause", "self"])]
#[derive(Clone)]
pub struct WalletUnpausedSelfEvent {
    pub wallet: Address,
    pub unpause_nonce: u64,
}

#[contract]
pub struct PausableRegistry;

impl PausableRegistry {
    fn extend_instance_ttl(env: &Env) {
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_EXTEND_TO);
    }

    fn read(env: &Env, key: &PauseKey) -> Option<u64> {
        let storage = env.storage().persistent();
        let value = storage.get(key);
        if value.is_some() {
            storage.extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        value
    }

    fn write(env: &Env, key: &PauseKey, value: u64) {
        let storage = env.storage().persistent();
        storage.set(key, &value);
        storage.extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_EXTEND_TO);
    }

    /// The nonce stored under `key`, 0 when there is none.
    fn nonce(env: &Env, key: &PauseKey) -> u64 {
        Self::read(env, key).unwrap_or(0)
    }

    /// The nonce of the pause of `scope`, 0 when it is not paused.
    fn nonce_of_pause(env: &Env, scope: PauseScope) -> u64 {
        Self::nonce(env, &PauseKey::Pause(scope))
    }
}

#[contractimpl]
impl PausableRegistryInterface for PausableRegistry {
    fn __constructor(env: &Env, pauser_account: Address) {
        ownable::set_owner(env, &pauser_account);
    }

    /// A pause takes the next pause nonce, so it covers the wallets that
    /// recovered before it.
    #[only_owner]
    fn pause(env: &Env, scope: PauseScope) {
        Self::extend_instance_ttl(env);
        let pause_nonce = Self::nonce(env, &PauseKey::PauseNonce) + 1;
        Self::write(env, &PauseKey::PauseNonce, pause_nonce);
        Self::write(env, &PauseKey::Pause(scope.clone()), pause_nonce);
        PausedEvent { scope, pause_nonce }.publish(env);
    }

    #[only_owner]
    fn unpause(env: &Env, scope: PauseScope) -> Result<(), PausableRegistryError> {
        Self::extend_instance_ttl(env);
        let key = PauseKey::Pause(scope.clone());
        let storage = env.storage().persistent();
        if !storage.has(&key) {
            return Err(PausableRegistryError::NotPaused);
        }
        storage.remove(&key);
        UnpausedEvent { scope }.publish(env);
        Ok(())
    }

    fn transfer_ownership(env: &Env, new_pauser_account: Address, live_until_ledger: u32) {
        ownable::transfer_ownership(env, &new_pauser_account, live_until_ledger);
    }

    fn accept_ownership(env: &Env) {
        ownable::accept_ownership(env);
    }

    fn pauser_account(env: &Env) -> Address {
        ownable::get_owner(env).unwrap_or_else(|| panic_with_error!(env, OwnableError::OwnerNotSet))
    }

    fn pause_nonce(env: &Env) -> u64 {
        Self::nonce(env, &PauseKey::PauseNonce)
    }

    fn unpause_nonce(env: &Env, wallet: Address) -> u64 {
        Self::nonce(env, &PauseKey::UnpauseNonce(wallet))
    }

    fn is_paused(env: &Env, wallet: Address, project_key_hash: BytesN<32>) -> bool {
        Self::extend_instance_ttl(env);
        // Every entry is read on each call, so the footprint of a wallet operation
        // does not depend on the pause state.
        let global = Self::nonce_of_pause(env, PauseScope::Global);
        let project = Self::nonce_of_pause(env, PauseScope::Project(project_key_hash));
        // The unpause nonce does not end a version pause: the wallet must move to
        // another Wasm hash.
        let version_paused = match wallet.executable() {
            Some(Executable::Wasm(wasm_hash)) => {
                Self::nonce_of_pause(env, PauseScope::Version(wasm_hash)) > 0
            }
            _ => false,
        };
        let wallet_pause = Self::nonce_of_pause(env, PauseScope::Wallet(wallet.clone()));
        let unpause_nonce = Self::nonce(env, &PauseKey::UnpauseNonce(wallet));

        version_paused || global.max(project).max(wallet_pause) > unpause_nonce
    }

    fn unpause_self(
        env: &Env,
        wallet: Address,
        project_key_hash: BytesN<32>,
    ) -> Result<(), PausableRegistryError> {
        wallet.require_auth();
        if !Self::is_paused(env, wallet.clone(), project_key_hash) {
            return Err(PausableRegistryError::WalletNotPaused);
        }
        let pause_nonce = Self::nonce(env, &PauseKey::PauseNonce);
        Self::write(env, &PauseKey::UnpauseNonce(wallet.clone()), pause_nonce);
        WalletUnpausedSelfEvent {
            wallet,
            unpause_nonce: pause_nonce,
        }
        .publish(env);
        Ok(())
    }
}

mod test;
