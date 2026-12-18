#![no_std]

pub mod account;
pub mod auth;
pub mod error;
pub mod plugin;

pub use account::{SmartAccountClient, SmartAccountInterface};
pub use auth::policy::interface::{PolicyError, SmartAccountPolicy, SmartAccountPolicyClient};
pub use auth::types::{
    AllowedRecipients, Ed25519Signer, ExternalPolicy, MlDsa65PublicKey, MlDsa65Signer,
    MlDsa87PublicKey, MlDsa87Signer, MultisigMember, MultisigSigner, NewMultisigMember,
    NewMultisigSigner, NewSigner, Secp256r1Signer, Signer, SignerKey, SignerPolicy, SignerRole,
    SpendTrackerKey, SpendingLimit, SpendingTracker, TokenTransferPolicy, WebauthnSigner,
};
pub use error::SmartAccountError;
pub use plugin::{SmartAccountPlugin, SmartAccountPluginClient};
