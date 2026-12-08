use soroban_sdk::{contractclient, Address, BytesN, Env};

/// Pause flags that version 4 wallets read on every operation. The owner approves
/// every write and is the co-signer that a paused wallet needs.
#[contractclient(name = "PausableRegistryClient")]
pub trait PausableRegistryInterface {
    fn __constructor(env: Env, owner: Address);
    fn set_global_pause(env: Env, paused: bool);
    fn set_project_pause(env: Env, project_key: BytesN<32>, paused: bool);
    fn set_wallet_pause(env: Env, wallet: Address, paused: bool);
    fn set_wallet_release(env: Env, wallet: Address, released: bool);
    /// Returns the co-signer when the wallet is paused, `None` otherwise.
    fn required_cosigner(env: Env, wallet: Address, project_key: BytesN<32>) -> Option<Address>;
    fn owner(env: Env) -> Address;
}
