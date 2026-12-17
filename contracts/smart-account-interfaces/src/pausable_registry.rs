use soroban_sdk::{contractclient, contracterror, contracttype, Address, BytesN, Env};

/// The registry a version 4 wallet asks on every operation, and the hash of the
/// wallet's project key there. The wallet never stores the project id.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PauseConfig {
    pub registry: Address,
    pub project_key_hash: BytesN<32>,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum PausableRegistryError {
    WalletNotPaused = 123,
    PauseNonceChanged = 124,
}

/// Pause state that version 4 wallets read on every operation. The pauser account
/// approves every write and gives the co-signature that a paused wallet needs.
///
/// Every global, project and wallet pause takes the next pause nonce. A wallet is
/// paused when the Wasm hash it runs is paused, or when a pause that covers it has
/// a nonce above the wallet's `unpause_nonce`, which the registry stores too.
#[contractclient(name = "PausableRegistryClient")]
pub trait PausableRegistryInterface {
    fn __constructor(env: Env, pauser_account: Address);

    fn pause_global(env: &Env);
    fn unpause_global(env: &Env);
    /// `project_key_hash` is the value the project's wallets store; the registry
    /// never sees the project id.
    fn pause_project(env: &Env, project_key_hash: BytesN<32>);
    fn unpause_project(env: &Env, project_key_hash: BytesN<32>);
    /// Covers every wallet that runs `wasm_hash`, whatever its `unpause_nonce`.
    fn pause_version(env: &Env, wasm_hash: BytesN<32>);
    fn unpause_version(env: &Env, wasm_hash: BytesN<32>);
    fn pause_wallet(env: &Env, wallet: Address);
    fn unpause_wallet(env: &Env, wallet: Address);

    /// The pauser account changes only when `new_pauser_account` accepts, which it
    /// can do until `live_until_ledger`.
    fn transfer_ownership(env: &Env, new_pauser_account: Address, live_until_ledger: u32);
    fn accept_ownership(env: &Env);

    fn pauser_account(env: &Env) -> Address;
    /// The nonce of the latest global, project or wallet pause; 0 before the first.
    fn pause_nonce(env: &Env) -> u64;
    /// The pause nonce up to which pauses no longer cover `wallet`; 0 at first.
    fn unpause_nonce(env: &Env, wallet: Address) -> u64;
    fn is_paused(env: &Env, wallet: Address, project_key_hash: BytesN<32>) -> bool;

    /// Ends every pause that covers `wallet` now: its `unpause_nonce` becomes the
    /// pause nonce. Needs the wallet's authorization, which a paused version 4
    /// wallet gives only with the pauser account's co-signature. Fails when the
    /// wallet is not paused, or when the pause nonce is not `expected_pause_nonce`.
    ///
    /// The wallet's `__check_auth` reads this registry, and Soroban forbids
    /// re-entry. So the call comes from the wallet itself (its `unpause`), or from
    /// a call tree that the wallet authorized at its root, such as a multicall.
    fn unpause_self(
        env: &Env,
        wallet: Address,
        project_key_hash: BytesN<32>,
        expected_pause_nonce: u64,
    ) -> Result<(), PausableRegistryError>;
}
