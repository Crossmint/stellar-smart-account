/// This module exports the basic functionality for the Smart Account auth system
///
/// ## Core Objects and Classes
///
/// ### SignerPolicy
/// An enum that wraps individual policy implementations for Standard signers, including external delegation.
///
/// ### SignerRole
/// Defines the authorization level and restrictions for a signer:
/// - `Admin` - Can authorize any operation, including changing signers and upgrading contracts
/// - `Standard(Option<Vec<SignerPolicy>>, u64)` - Can authorize any operation except changing signers and upgrading contracts; if policies are provided, any one policy that authorizes is enough, so a spending limit does not bind a signer that holds another policy which authorizes
///
/// ### SignatureProofs
/// A wrapper struct containing a Map<SignerKey, SignerProof> that pairs signer keys with their
/// cryptographic proofs. Used to bundle authorization data for multi-signature operations.
///
/// ### SignerProof
/// An enum representing cryptographic proofs (e.g. signatures) for signature verification
///
/// ### SignerKey
/// An enum representing an identifier for different signature schemes:
///
/// ### Signer
/// The main signer enum that combines a cryptographic signer with a role:
///
/// ## Core Traits
///
/// ### AuthorizationCheck
/// Core trait for authorization checking. Implementations must provide:
/// - `is_authorized(&self, env: &Env, signer_key: &SignerKey, context: &Vec<Context>) -> bool` -
///   Determines if the signer authorizes the full set of execution contexts.
///
/// ### SignatureVerifier
/// Trait for cryptographic signature verification. Implementations must provide:
/// - `verify(&self, env: &Env, payload: &Hash<32>, proof: &SignerProof) -> Result<(), Error>`
///   Verifies a signature proof against a payload hash. Used by Signer and specific signer types.
/// - `validate_public_key(&self) -> Result<(), Error>` - Rejects a public key that the signer
///   type does not accept.
///
/// ### PolicyCallback
/// Trait for policy lifecycle callbacks. Implementations must provide:
/// - `on_add`, `on_update` and `on_revoke` - Run when a policy is added to, updated on, or
///   revoked from a signer. Used by SignerPolicy and policy implementations.
///
/// ## Architecture
///
/// The auth system is designed with a layered approach:
/// 1. **Signers** combine cryptographic verification with role-based permissions
/// 2. **Roles** define what operations a signer can perform
/// 3. **Policies** add additional restrictions for Standard role signers when specified
/// 4. **Proofs** provide cryptographic evidence for authorization
///
/// This allows for flexible authorization schemes from simple admin access to complex
/// multi-signature accounts with token-transfer and external-policy restrictions.
pub mod core;
pub mod permissions;
pub mod policy;
pub mod proof;
pub mod signer;
pub mod signers;
pub mod providers {
    pub use super::signers::*;
}
