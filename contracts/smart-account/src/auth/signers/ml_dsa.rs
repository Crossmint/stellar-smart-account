use crate::error::Error;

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
