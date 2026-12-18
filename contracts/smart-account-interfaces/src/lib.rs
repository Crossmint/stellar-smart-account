#![no_std]

pub mod account;
pub mod auth;
pub mod error;
pub mod pause;
pub mod plugin;

pub use account::{SmartAccountClient, SmartAccountInterface};
pub use auth::policy::interface::{PolicyError, SmartAccountPolicy, SmartAccountPolicyClient};
pub use auth::types::{
    AllowedRecipients, Ed25519Signer, ExternalPolicy, MlDsa65Signer, MlDsa87Signer, MultisigMember,
    MultisigSigner, Secp256r1Signer, Signer, SignerKey, SignerPolicy, SignerRole, SpendTrackerKey,
    SpendingLimit, SpendingTracker, TokenTransferPolicy, WebauthnSigner,
};
pub use error::SmartAccountError;
pub use pause::{
    PauseConfig, PauseRegistryClient, PauseRegistryError, PauseRegistryInterface, PauseScope,
    PermissionedOp,
};
pub use plugin::{SmartAccountPlugin, SmartAccountPluginClient};
