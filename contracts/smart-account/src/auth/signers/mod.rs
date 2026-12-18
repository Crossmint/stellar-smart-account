mod ed25519;
pub mod ml_dsa;
mod ml_dsa65;
mod ml_dsa87;
mod multisig;
pub mod secp256r1;
pub mod webauthn;

use crate::auth::proof::SignerProof;
use crate::error::Error;
use soroban_sdk::{crypto::Hash, Env};

pub trait SignatureVerifier {
    /// Verify a signature against a payload hash
    fn verify(&self, env: &Env, payload: &Hash<32>, proof: &SignerProof) -> Result<(), Error>;

    fn validate_public_key(&self) -> Result<(), Error>;
}
