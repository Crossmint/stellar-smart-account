use soroban_sdk::{contractclient, contracterror, contracttype, Address, BytesN, Env, Vec};

use crate::auth::types::Signer;

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct PauseConfig {
    pub registry: Address,
    pub project_key_hash: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum PauseScope {
    Global,
    Project(BytesN<32>),
    Version(BytesN<32>),
    Wallet(Address),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum PermissionedOp {
    UpgradeTo(BytesN<32>),
    ChangeSigners(Vec<Signer>),
}

#[contracterror]
#[derive(Copy, Clone, Debug, PartialEq)]
#[repr(u32)]
pub enum PauseRegistryError {
    NotPaused = 1,
}

#[contractclient(name = "PauseRegistryClient")]
pub trait PauseRegistryInterface {
    fn __constructor(env: Env, pauser: Address);
    fn pause(env: &Env, scope: PauseScope);
    fn unpause(env: &Env, scope: PauseScope) -> Result<(), PauseRegistryError>;
    fn transfer_ownership(env: &Env, new_pauser: Address, live_until_ledger: u32);
    fn accept_ownership(env: &Env);
    fn pauser(env: &Env) -> Address;
    fn pause_nonce(env: &Env) -> u64;
    fn is_paused(
        env: &Env,
        wallet: Address,
        project_key_hash: BytesN<32>,
        recovered_nonce: u64,
    ) -> bool;
}
