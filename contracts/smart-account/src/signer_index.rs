//! V4 prototype. Keep the key list off the authorization path.
use crate::config::{ADMIN_COUNT_KEY, PERSISTENT_EXTEND_TO, PERSISTENT_TTL_THRESHOLD, SIGNER_KEYS};
use crate::migration::get_contract_version;
use crate::stored_signer::{load_signer, StoredSigner};
use crate::{Error, SignerKey, SignerRole};
use soroban_sdk::{xdr::ToXdr, Env, Map, Vec};

// The standalone list call emits no events and must fit the 16 KiB return budget.
const MAX_LIST_BYTES: u32 = 16 * 1024;

pub fn enabled(env: &Env) -> bool {
    get_contract_version(env) >= 4
}

pub fn list(env: &Env) -> Result<Vec<SignerKey>, Error> {
    if !enabled(env) {
        return Err(Error::MigrationVersionMismatch);
    }
    env.storage()
        .persistent()
        .get(&SIGNER_KEYS)
        .ok_or(Error::StorageEntryNotFound)
}

pub fn save(env: &Env, keys: &Vec<SignerKey>) -> Result<(), Error> {
    if keys.to_xdr(env).len() > MAX_LIST_BYTES {
        return Err(Error::MaxSignersReached);
    }
    let storage = env.storage().persistent();
    storage.set(&SIGNER_KEYS, keys);
    storage.extend_ttl(&SIGNER_KEYS, PERSISTENT_TTL_THRESHOLD, PERSISTENT_EXTEND_TO);
    Ok(())
}

pub fn import_v3(env: &Env, keys: &Vec<SignerKey>) -> Result<(), Error> {
    let storage = env.storage().persistent();
    let expected = storage
        .get::<_, u32>(&ADMIN_COUNT_KEY)
        .ok_or(Error::MigrationAdminCountMismatch)?;
    let mut admins = 0;
    let mut seen = Map::new(env);
    for key in keys.iter() {
        if seen.contains_key(key.clone()) {
            return Err(Error::SignerAlreadyExists);
        }
        seen.set(key.clone(), ());
        let signer = load_signer(env, &key)?.ok_or(Error::MigrationSignerNotFound)?;
        if SignerKey::from(signer.clone()) != key {
            return Err(Error::MigrationSignerTypeMismatch);
        }
        if signer.role() == SignerRole::Admin {
            admins += 1;
        }
        // Re-running add_signer would reset existing policy spending trackers.
        storage.set(&key, &StoredSigner::V4(signer));
        storage.extend_ttl(&key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_EXTEND_TO);
    }
    if admins == 0 || admins != expected {
        return Err(Error::MigrationAdminCountMismatch);
    }
    save(env, keys)
}
