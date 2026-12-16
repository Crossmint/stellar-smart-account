use soroban_sdk::{contractclient, contracttype, Address, BytesN, Env};

/// The registry a version 4 wallet asks on every operation, and the hash of the
/// wallet's project key there. The wallet never stores the project id.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PauseConfig {
    pub registry: Address,
    pub project_key_hash: BytesN<32>,
}

/// Pause state that version 4 wallets read on every operation. The pauser account
/// approves every write and gives the co-signature that a paused wallet needs.
///
/// Every global, project and wallet pause takes the next pause nonce. A wallet is
/// paused when the Wasm hash it runs is paused, or when a pause that covers it has
/// a nonce above the wallet's `unpause_nonce`.
#[contractclient(name = "PausableRegistryClient")]
pub trait PausableRegistryInterface {
    fn __constructor(env: Env, pauser_account: Address);

    fn set_global_pause(env: &Env, paused: bool);
    /// `project_key_hash` is the value the project's wallets store; the registry
    /// never sees the project id.
    fn set_project_pause(env: &Env, project_key_hash: BytesN<32>, paused: bool);
    /// Covers every wallet that runs `wasm_hash`, whatever its `unpause_nonce`.
    fn set_version_pause(env: &Env, wasm_hash: BytesN<32>, paused: bool);
    fn set_wallet_pause(env: &Env, wallet: Address, paused: bool);

    /// The pauser account changes only when `new_pauser_account` accepts, which it
    /// can do until `live_until_ledger`.
    fn transfer_ownership(env: &Env, new_pauser_account: Address, live_until_ledger: u32);
    fn accept_ownership(env: &Env);

    fn pauser_account(env: &Env) -> Address;
    /// The nonce of the latest global, project or wallet pause; 0 before the first.
    fn pause_nonce(env: &Env) -> u64;
    fn is_paused(
        env: &Env,
        wallet: Address,
        project_key_hash: BytesN<32>,
        unpause_nonce: u64,
    ) -> bool;
}
