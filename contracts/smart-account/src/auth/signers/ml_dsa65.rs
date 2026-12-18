use crate::auth::proof::SignerProof;
use crate::auth::signers::{ml_dsa, SignatureVerifier};
use crate::error::Error;
use smart_account_interfaces::MlDsa65Signer;
use soroban_sdk::{crypto::Hash, Bytes, Env};

impl SignatureVerifier for MlDsa65Signer {
    fn verify(&self, env: &Env, payload: &Hash<32>, proof: &SignerProof) -> Result<(), Error> {
        match proof {
            SignerProof::MlDsa65(proof) => {
                ml_dsa::check_public_key(env, &proof.public_key, &self.public_key_hash)?;
                env.crypto().ml_dsa_65_verify(
                    &proof.public_key,
                    &Bytes::from(payload.to_bytes()),
                    &proof.signature,
                    &Bytes::new(env),
                );
                Ok(())
            }
            _ => Err(Error::InvalidProofType),
        }
    }

    fn validate_public_key(&self) -> Result<(), Error> {
        Ok(())
    }
}
