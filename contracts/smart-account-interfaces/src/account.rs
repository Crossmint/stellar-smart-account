use soroban_sdk::{contractclient, contracttype};
use soroban_sdk::{Address, BytesN, Env, Vec};

use crate::auth::types::{Signer, SignerKey};
use crate::error::SmartAccountError;
use crate::pausable_registry::{PauseConfig, PauseSetup};

/// What a paused wallet may do, with the pauser account's co-signature.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum RecoveryOp {
    /// Blocks every signer the wallet has and stores the given signers under a
    /// new signer generation. Needs at least one admin among them.
    RotateSigners(Vec<Signer>),
    /// Starts an upgrade to the given Wasm hash. `migrate` completes it.
    Upgrade(BytesN<32>),
    RotateSignersAndUpgrade(Vec<Signer>, BytesN<32>),
}

/// Public API of the Smart Account contract.
///
/// Provides initialization, signer management, and plugin lifecycle operations.
#[contractclient(name = "SmartAccountClient")]
pub trait SmartAccountInterface {
    /// Initializes the contract with the given signers and plugins, and the pause
    /// registry the wallet asks on every operation (`NotPausable` skips the check).
    fn __constructor(
        env: Env,
        signers: Vec<Signer>,
        plugins: Vec<Address>,
        pause_setup: PauseSetup,
    );
    /// Adds a new signer to the account.
    fn add_signer(env: &Env, signer: Signer) -> Result<(), SmartAccountError>;
    /// Updates an existing signer configuration.
    fn update_signer(env: &Env, signer: Signer) -> Result<(), SmartAccountError>;
    /// Revokes a signer by key.
    fn revoke_signer(env: &Env, signer: SignerKey) -> Result<(), SmartAccountError>;
    /// Gets a signer by key.
    fn get_signer(env: &Env, signer_key: SignerKey) -> Result<Signer, SmartAccountError>;
    /// Checks if a signer exists.
    fn has_signer(env: &Env, signer_key: SignerKey) -> Result<bool, SmartAccountError>;
    /// Installs a plugin and invokes its initialization hook.
    fn install_plugin(env: &Env, plugin: Address) -> Result<(), SmartAccountError>;
    /// Uninstalls a plugin and invokes its uninstall hook. Emits uninstall_failed on hook error.
    fn uninstall_plugin(env: &Env, plugin: Address) -> Result<(), SmartAccountError>;
    /// Checks if a plugin is installed.
    fn is_plugin_installed(env: &Env, plugin: Address) -> bool;
    /// Gets the pause registry and project key, written once at creation or migration.
    fn get_pause_config(env: &Env) -> Option<PauseConfig>;

    /// Runs `op` and ends every pause that covers the wallet now, by calling
    /// `unpause_self` on its registry. Fails when the wallet is not paused. While
    /// the wallet is paused, this is the only call it authorizes.
    fn recover(env: &Env, op: RecoveryOp) -> Result<(), SmartAccountError>;

    /// The number of signer rotations the wallet has had.
    fn get_signer_generation(env: &Env) -> u32;
}
