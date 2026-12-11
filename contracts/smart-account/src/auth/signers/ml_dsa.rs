use crate::error::Error;

const SEED_BYTES: usize = 32;
const T1_MAX: u16 = 1023;
const T1_EDGE_BAND: u16 = 16;
const NEAR_EDGE_LIMIT_DIVISOR: usize = 8;

pub fn validate_public_key(public_key: &[u8]) -> Result<(), Error> {
    let (groups, _) = public_key[SEED_BYTES..].as_chunks::<5>();
    let near_edge = groups
        .iter()
        .flat_map(|group| {
            let packed =
                u64::from_le_bytes([group[0], group[1], group[2], group[3], group[4], 0, 0, 0]);
            (0..4).map(move |i| ((packed >> (10 * i)) & 0x3FF) as u16)
        })
        .filter(|&coefficient| coefficient.min(T1_MAX - coefficient) < T1_EDGE_BAND)
        .count();
    let coefficients = groups.len() * 4;
    if NEAR_EDGE_LIMIT_DIVISOR * near_edge > coefficients {
        return Err(Error::InvalidPublicKey);
    }
    Ok(())
}
