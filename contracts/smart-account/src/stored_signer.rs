use smart_account_interfaces::{Signer, SignerKey};
use soroban_sdk::{
    contracttype, symbol_short, Env, FromVal, IntoVal, Symbol, TryFromVal, Val, Vec,
};

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum StoredSigner {
    V3(Signer),
}

pub fn has_version_tag(env: &Env, stored: &Val) -> bool {
    Vec::<Val>::try_from_val(env, stored)
        .ok()
        .and_then(|parts| parts.first())
        .and_then(|tag| Symbol::try_from_val(env, &tag).ok())
        == Some(symbol_short!("V3"))
}

pub fn load_signer(env: &Env, key: &SignerKey) -> Option<Signer> {
    let stored: Val = env.storage().persistent().get(key)?;
    Some(if has_version_tag(env, &stored) {
        let StoredSigner::V3(signer) = StoredSigner::from_val(env, &stored);
        signer
    } else {
        Signer::from_val(env, &stored)
    })
}

pub fn signer_to_stored_val(env: &Env, signer: &Signer) -> Val {
    StoredSigner::V3(signer.clone()).into_val(env)
}
