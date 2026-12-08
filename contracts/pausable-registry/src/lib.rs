#![no_std]

use smart_account_interfaces::PausableRegistryInterface;
use soroban_sdk::{contract, contractevent, contractimpl, contracttype, Address, BytesN, Env};

pub const DAY_IN_LEDGERS: u32 = 17_280;
pub const TTL_THRESHOLD: u32 = 7 * DAY_IN_LEDGERS;
pub const EXTEND_TO: u32 = 30 * DAY_IN_LEDGERS;

#[contracttype]
#[derive(Clone)]
pub enum RegistryKey {
    Owner,
    GlobalPause,
    ProjectPause(BytesN<32>),
    WalletPause(Address),
    WalletRelease(Address),
}

#[contractevent(topics = ["pause", "global"])]
#[derive(Clone)]
pub struct GlobalPauseSetEvent {
    pub paused: bool,
}

#[contractevent(topics = ["pause", "project"])]
#[derive(Clone)]
pub struct ProjectPauseSetEvent {
    pub project_key: BytesN<32>,
    pub paused: bool,
}

#[contractevent(topics = ["pause", "wallet"])]
#[derive(Clone)]
pub struct WalletPauseSetEvent {
    pub wallet: Address,
    pub paused: bool,
}

#[contractevent(topics = ["pause", "release"])]
#[derive(Clone)]
pub struct WalletReleaseSetEvent {
    pub wallet: Address,
    pub released: bool,
}

#[contract]
pub struct PausableRegistry;

impl PausableRegistry {
    fn extend_instance_ttl(env: &Env) {
        env.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, EXTEND_TO);
    }

    fn require_owner(env: &Env) {
        Self::extend_instance_ttl(env);
        Self::owner(env.clone()).require_auth();
    }

    fn write_flag(env: &Env, key: &RegistryKey, set: bool) {
        let storage = env.storage().persistent();
        if set {
            storage.set(key, &true);
            storage.extend_ttl(key, TTL_THRESHOLD, EXTEND_TO);
        } else {
            storage.remove(key);
        }
    }

    fn read_flag(env: &Env, key: &RegistryKey) -> bool {
        let storage = env.storage().persistent();
        let set = storage.has(key);
        if set {
            storage.extend_ttl(key, TTL_THRESHOLD, EXTEND_TO);
        }
        set
    }
}

#[contractimpl]
impl PausableRegistryInterface for PausableRegistry {
    fn __constructor(env: Env, owner: Address) {
        env.storage().instance().set(&RegistryKey::Owner, &owner);
        Self::extend_instance_ttl(&env);
    }

    fn set_global_pause(env: Env, paused: bool) {
        Self::require_owner(&env);
        let storage = env.storage().instance();
        if paused {
            storage.set(&RegistryKey::GlobalPause, &true);
        } else {
            storage.remove(&RegistryKey::GlobalPause);
        }
        GlobalPauseSetEvent { paused }.publish(&env);
    }

    fn set_project_pause(env: Env, project_key: BytesN<32>, paused: bool) {
        Self::require_owner(&env);
        Self::write_flag(
            &env,
            &RegistryKey::ProjectPause(project_key.clone()),
            paused,
        );
        ProjectPauseSetEvent {
            project_key,
            paused,
        }
        .publish(&env);
    }

    fn set_wallet_pause(env: Env, wallet: Address, paused: bool) {
        Self::require_owner(&env);
        Self::write_flag(&env, &RegistryKey::WalletPause(wallet.clone()), paused);
        WalletPauseSetEvent { wallet, paused }.publish(&env);
    }

    fn set_wallet_release(env: Env, wallet: Address, released: bool) {
        Self::require_owner(&env);
        Self::write_flag(&env, &RegistryKey::WalletRelease(wallet.clone()), released);
        WalletReleaseSetEvent { wallet, released }.publish(&env);
    }

    fn required_cosigner(env: Env, wallet: Address, project_key: BytesN<32>) -> Option<Address> {
        Self::extend_instance_ttl(&env);
        // Read every flag on each call so the footprint does not depend on the pause state.
        let wallet_paused = Self::read_flag(&env, &RegistryKey::WalletPause(wallet.clone()));
        let project_paused = Self::read_flag(&env, &RegistryKey::ProjectPause(project_key));
        let released = Self::read_flag(&env, &RegistryKey::WalletRelease(wallet));
        let global_paused = env.storage().instance().has(&RegistryKey::GlobalPause);

        let paused = wallet_paused || project_paused || (global_paused && !released);
        paused.then(|| Self::owner(env))
    }

    fn owner(env: Env) -> Address {
        env.storage().instance().get(&RegistryKey::Owner).unwrap()
    }
}

mod test;
