#![no_std]

use smart_account_interfaces::{PausableRegistryError, PausableRegistryInterface};
use soroban_sdk::{
    contract, contractevent, contractimpl, contracttype, panic_with_error, Address, BytesN, Env,
    Executable, IntoVal, TryFromVal, Val,
};
use stellar_access::ownable::{self, OwnableError};
use stellar_macros::only_owner;

pub const DAY_IN_LEDGERS: u32 = 17_280;
pub const INSTANCE_TTL_THRESHOLD: u32 = 7 * DAY_IN_LEDGERS;
pub const INSTANCE_EXTEND_TO: u32 = 30 * DAY_IN_LEDGERS;
pub const PERSISTENT_TTL_THRESHOLD: u32 = 7 * DAY_IN_LEDGERS;
pub const PERSISTENT_EXTEND_TO: u32 = 30 * DAY_IN_LEDGERS;

/// A global, project or wallet entry holds the nonce of its pause, a version
/// entry holds `true`. A dimension that is not paused has no entry.
#[contracttype]
#[derive(Clone)]
pub enum PauseKey {
    PauseNonce,
    Global,
    Project(BytesN<32>),
    Wallet(Address),
    Version(BytesN<32>),
    /// The pause nonce up to which pauses no longer cover this wallet.
    UnpauseNonce(Address),
}

#[contractevent(topics = ["pause", "global"])]
#[derive(Clone)]
pub struct GlobalPauseSetEvent {
    pub paused: bool,
}

#[contractevent(topics = ["pause", "project"])]
#[derive(Clone)]
pub struct ProjectPauseSetEvent {
    pub project_key_hash: BytesN<32>,
    pub paused: bool,
}

#[contractevent(topics = ["pause", "wallet"])]
#[derive(Clone)]
pub struct WalletPauseSetEvent {
    pub wallet: Address,
    pub paused: bool,
}

#[contractevent(topics = ["pause", "version"])]
#[derive(Clone)]
pub struct VersionPauseSetEvent {
    pub wasm_hash: BytesN<32>,
    pub paused: bool,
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

    fn read<V: TryFromVal<Env, Val>>(env: &Env, key: &PauseKey) -> Option<V> {
        let storage = env.storage().persistent();
        let value = storage.get(key);
        if value.is_some() {
            storage.extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        value
    }

    fn write<V: IntoVal<Env, Val>>(env: &Env, key: &PauseKey, value: &V) {
        let storage = env.storage().persistent();
        storage.set(key, value);
        storage.extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_EXTEND_TO);
    }

    /// The nonce of the pause stored under `key`, 0 when there is none.
    fn nonce_of_pause(env: &Env, key: &PauseKey) -> u64 {
        Self::read(env, key).unwrap_or(0)
    }

    /// A pause takes the next pause nonce, so it covers the wallets that were
    /// unpaused before it.
    fn pause_with_next_nonce(env: &Env, key: &PauseKey) {
        let nonce = Self::nonce_of_pause(env, &PauseKey::PauseNonce) + 1;
        Self::write(env, &PauseKey::PauseNonce, &nonce);
        Self::write(env, key, &nonce);
    }

    /// Removes the pause stored under `key`. Fails when there is none.
    fn remove(env: &Env, key: &PauseKey) -> Result<(), PausableRegistryError> {
        let storage = env.storage().persistent();
        if !storage.has(key) {
            return Err(PausableRegistryError::NotPaused);
        }
        storage.remove(key);
        Ok(())
    }
}

#[contractimpl]
impl PausableRegistryInterface for PausableRegistry {
    fn __constructor(env: &Env, pauser_account: Address) {
        ownable::set_owner(env, &pauser_account);
    }

    #[only_owner]
    fn pause_global(env: &Env) {
        Self::extend_instance_ttl(env);
        Self::pause_with_next_nonce(env, &PauseKey::Global);
        GlobalPauseSetEvent { paused: true }.publish(env);
    }

    #[only_owner]
    fn unpause_global(env: &Env) -> Result<(), PausableRegistryError> {
        Self::extend_instance_ttl(env);
        Self::remove(env, &PauseKey::Global)?;
        GlobalPauseSetEvent { paused: false }.publish(env);
        Ok(())
    }

    #[only_owner]
    fn pause_project(env: &Env, project_key_hash: BytesN<32>) {
        Self::extend_instance_ttl(env);
        Self::pause_with_next_nonce(env, &PauseKey::Project(project_key_hash.clone()));
        ProjectPauseSetEvent {
            project_key_hash,
            paused: true,
        }
        .publish(env);
    }

    #[only_owner]
    fn unpause_project(
        env: &Env,
        project_key_hash: BytesN<32>,
    ) -> Result<(), PausableRegistryError> {
        Self::extend_instance_ttl(env);
        Self::remove(env, &PauseKey::Project(project_key_hash.clone()))?;
        ProjectPauseSetEvent {
            project_key_hash,
            paused: false,
        }
        .publish(env);
        Ok(())
    }

    #[only_owner]
    fn pause_version(env: &Env, wasm_hash: BytesN<32>) {
        Self::extend_instance_ttl(env);
        Self::write(env, &PauseKey::Version(wasm_hash.clone()), &true);
        VersionPauseSetEvent {
            wasm_hash,
            paused: true,
        }
        .publish(env);
    }

    #[only_owner]
    fn unpause_version(env: &Env, wasm_hash: BytesN<32>) -> Result<(), PausableRegistryError> {
        Self::extend_instance_ttl(env);
        Self::remove(env, &PauseKey::Version(wasm_hash.clone()))?;
        VersionPauseSetEvent {
            wasm_hash,
            paused: false,
        }
        .publish(env);
        Ok(())
    }

    #[only_owner]
    fn pause_wallet(env: &Env, wallet: Address) {
        Self::extend_instance_ttl(env);
        Self::pause_with_next_nonce(env, &PauseKey::Wallet(wallet.clone()));
        WalletPauseSetEvent {
            wallet,
            paused: true,
        }
        .publish(env);
    }

    #[only_owner]
    fn unpause_wallet(env: &Env, wallet: Address) -> Result<(), PausableRegistryError> {
        Self::extend_instance_ttl(env);
        Self::remove(env, &PauseKey::Wallet(wallet.clone()))?;
        WalletPauseSetEvent {
            wallet,
            paused: false,
        }
        .publish(env);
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
        Self::nonce_of_pause(env, &PauseKey::PauseNonce)
    }

    fn unpause_nonce(env: &Env, wallet: Address) -> u64 {
        Self::nonce_of_pause(env, &PauseKey::UnpauseNonce(wallet))
    }

    fn is_paused(env: &Env, wallet: Address, project_key_hash: BytesN<32>) -> bool {
        Self::extend_instance_ttl(env);
        // Every entry is read on each call, so the footprint of a wallet operation
        // does not depend on the pause state.
        let global = Self::nonce_of_pause(env, &PauseKey::Global);
        let project = Self::nonce_of_pause(env, &PauseKey::Project(project_key_hash));
        let version_paused = match wallet.executable() {
            Some(Executable::Wasm(wasm_hash)) => {
                Self::read::<bool>(env, &PauseKey::Version(wasm_hash)).is_some()
            }
            _ => false,
        };
        let wallet_pause = Self::nonce_of_pause(env, &PauseKey::Wallet(wallet.clone()));
        let unpause_nonce = Self::nonce_of_pause(env, &PauseKey::UnpauseNonce(wallet));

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
        let pause_nonce = Self::nonce_of_pause(env, &PauseKey::PauseNonce);
        Self::write(env, &PauseKey::UnpauseNonce(wallet.clone()), &pause_nonce);
        WalletUnpausedSelfEvent {
            wallet,
            unpause_nonce: pause_nonce,
        }
        .publish(env);
        Ok(())
    }
}
