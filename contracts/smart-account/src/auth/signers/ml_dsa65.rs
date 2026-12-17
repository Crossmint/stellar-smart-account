use crate::auth::proof::SignerProof;
use crate::auth::signers::{ml_dsa, SignatureVerifier};
use crate::error::Error;
use smart_account_interfaces::MlDsa65Signer;
use soroban_sdk::{crypto::Hash, Bytes, Env};

impl SignatureVerifier for MlDsa65Signer {
    fn verify(&self, env: &Env, payload: &Hash<32>, proof: &SignerProof) -> Result<(), Error> {
        match proof {
            SignerProof::MlDsa65(proof) => {
                if env
                    .crypto()
                    .sha256(&proof.public_key.clone().into())
                    .to_bytes()
                    != self.public_key_hash
                {
                    return Err(Error::InvalidPublicKey);
                }
                ml_dsa::validate_public_key(&proof.public_key.to_array())?;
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
