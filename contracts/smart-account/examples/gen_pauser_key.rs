//! Generates the pauser account's ML-DSA-65 test key for the kill switch PoC.
//!
//! Run: `cargo run -p smart-account --example gen_pauser_key [-- <output file>]`.
//! Default output: `deploy/kill-switch-poc/pauser-key.env` (git-ignored).

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use ml_dsa::{MlDsa65, Seed, SigningKey};

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../deploy/kill-switch-poc/pauser-key.env")
        });

    let mut seed = [0u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut seed))
        .expect("read 32 random bytes from the operating system");
    // FIPS 204 key generation from the seed, the same as `ml_dsa65.keygen(seed)` in noble.
    let signing_key = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed));
    let public_key = to_hex(signing_key.as_ref().encode().as_slice());

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap_or_else(|error| panic!("refusing to write {}: {error}", path.display()));
    writeln!(file, "PAUSER_SEED={}", to_hex(&seed)).expect("write the seed");
    writeln!(file, "PAUSER_PUBLIC_KEY={public_key}").expect("write the public key");

    println!("Wrote the seed and the public key to {}", path.display());
    println!("PAUSER_PUBLIC_KEY={public_key}");
}
