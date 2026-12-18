use crate::error::Error;
use smart_account_interfaces::{NewMultisigMember, NewSigner};
use soroban_sdk::{BytesN, Env};

const SEED_BYTES: usize = 32;
const T1_MAX: u16 = 1023;
const T1_MIDDLE: u16 = T1_MAX / 2;
const T1_BAND: u16 = 16;
const DEGENERATE_LIMIT_DIVISOR: usize = 8;

pub fn validate_public_key(public_key: &[u8]) -> Result<(), Error> {
    let (groups, _) = public_key[SEED_BYTES..].as_chunks::<5>();
    let degenerate = groups
        .iter()
        .flat_map(|group| {
            let packed =
                u64::from_le_bytes([group[0], group[1], group[2], group[3], group[4], 0, 0, 0]);
            (0..4).map(move |i| ((packed >> (10 * i)) & 0x3FF) as u16)
        })
        .filter(|&coefficient| {
            let distance_to_edge = coefficient.min(T1_MAX - coefficient);
            distance_to_edge < T1_BAND || T1_MIDDLE - distance_to_edge < T1_BAND
        })
        .count();
    let coefficients = groups.len() * 4;
    if DEGENERATE_LIMIT_DIVISOR * degenerate > coefficients {
        return Err(Error::InvalidPublicKey);
    }
    Ok(())
}

pub fn check_public_key<const N: usize>(
    env: &Env,
    public_key: &BytesN<N>,
    public_key_hash: &BytesN<32>,
) -> Result<(), Error> {
    if env.crypto().sha256(&public_key.clone().into()).to_bytes() != *public_key_hash {
        return Err(Error::InvalidPublicKey);
    }
    validate_public_key(&public_key.to_array())
}

pub fn validate_new_signer(signer: &NewSigner) -> Result<(), Error> {
    match signer {
        NewSigner::MlDsa65(key, _) => validate_public_key(&key.public_key.to_array()),
        NewSigner::MlDsa87(key, _) => validate_public_key(&key.public_key.to_array()),
        NewSigner::Multisig(multisig, _) => {
            for member in multisig.members.iter() {
                match member {
                    NewMultisigMember::MlDsa65(key) => {
                        validate_public_key(&key.public_key.to_array())?
                    }
                    NewMultisigMember::MlDsa87(key) => {
                        validate_public_key(&key.public_key.to_array())?
                    }
                    _ => {}
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
