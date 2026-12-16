#![no_std]

use smart_account_interfaces::PausableRegistryInterface;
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
    /// unpaused before it. An unpause removes the entry.
    fn set_pause_with_nonce(env: &Env, key: &PauseKey, paused: bool) {
        if paused {
            let nonce = Self::nonce_of_pause(env, &PauseKey::PauseNonce) + 1;
            Self::write(env, &PauseKey::PauseNonce, &nonce);
            Self::write(env, key, &nonce);
        } else {
            env.storage().persistent().remove(key);
        }
    }
}

#[contractimpl]
impl PausableRegistryInterface for PausableRegistry {
    fn __constructor(env: Env, pauser_account: Address) {
        ownable::set_owner(&env, &pauser_account);
    }

    #[only_owner]
    fn set_global_pause(env: &Env, paused: bool) {
        Self::extend_instance_ttl(env);
        Self::set_pause_with_nonce(env, &PauseKey::Global, paused);
        GlobalPauseSetEvent { paused }.publish(env);
    }

    #[only_owner]
    fn set_project_pause(env: &Env, project_key_hash: BytesN<32>, paused: bool) {
        Self::extend_instance_ttl(env);
        let key = PauseKey::Project(project_key_hash.clone());
        Self::set_pause_with_nonce(env, &key, paused);
        ProjectPauseSetEvent {
            project_key_hash,
            paused,
        }
        .publish(env);
    }

    #[only_owner]
    fn set_version_pause(env: &Env, wasm_hash: BytesN<32>, paused: bool) {
        Self::extend_instance_ttl(env);
        let key = PauseKey::Version(wasm_hash.clone());
        if paused {
            Self::write(env, &key, &true);
        } else {
            env.storage().persistent().remove(&key);
        }
        VersionPauseSetEvent { wasm_hash, paused }.publish(env);
    }

    #[only_owner]
    fn set_wallet_pause(env: &Env, wallet: Address, paused: bool) {
        Self::extend_instance_ttl(env);
        let key = PauseKey::Wallet(wallet.clone());
        Self::set_pause_with_nonce(env, &key, paused);
        WalletPauseSetEvent { wallet, paused }.publish(env);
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

    fn is_paused(
        env: &Env,
        wallet: Address,
        project_key_hash: BytesN<32>,
        unpause_nonce: u64,
    ) -> bool {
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
        let wallet = Self::nonce_of_pause(env, &PauseKey::Wallet(wallet));

        version_paused || global.max(project).max(wallet) > unpause_nonce
    }
}
