extern crate std;

use soroban_sdk::auth::{Context, ContractContext};
use soroban_sdk::testutils::{storage::Persistent as _, Address as _, BytesN as _};
use soroban_sdk::{map, vec, Address, Bytes, BytesN, Env, IntoVal, Vec};

use crate::account::{SmartAccount, SmartAccountClient};
use crate::auth::proof::SignatureProofs;
use crate::config::{
    MAX_ALLOWED_RECIPIENTS, MAX_MULTISIG_KEY_BYTES, MAX_MULTISIG_MEMBERS, MAX_RESET_WINDOW_SECS,
};
use crate::error::Error;
use crate::tests::test_utils::{
    register_stellar_asset, setup, Ed25519TestSigner, MlDsa65TestSigner, MlDsa87TestSigner,
    Secp256r1TestSigner, TestSignerTrait as _,
};
use smart_account_interfaces::{
    Ed25519Signer, ExternalPolicy, MlDsa65Signer, MlDsa87Signer, MultisigMember, MultisigSigner,
    Secp256r1Signer, Signer, SignerKey, SignerPolicy, SignerRole, SpendTrackerKey, SpendingTracker,
    TokenTransferPolicy, WebauthnSigner,
};

fn register_account(env: &Env) -> Address {
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    env.register(
        SmartAccount,
        (vec![env, admin.into_signer(env)], Vec::<Address>::new(env)),
    )
}

fn add_and_update(
    env: &Env,
    valid: &Signer,
    candidate: &Signer,
) -> (Result<(), Error>, Result<(), Error>) {
    let client = SmartAccountClient::new(env, &register_account(env));
    env.mock_all_auths();
    let flatten = |result| match result {
        Ok(Ok(())) => Ok(()),
        Err(Ok(error)) => Err(error),
        other => panic!("{other:?}"),
    };
    let added = flatten(client.try_add_signer(candidate));
    if added.is_err() {
        client.add_signer(valid);
    }
    let updated = flatten(client.try_update_signer(candidate));
    (added, updated)
}

fn policy(env: &Env, policy_id: &BytesN<32>) -> TokenTransferPolicy {
    TokenTransferPolicy {
        policy_id: policy_id.clone(),
        token: register_stellar_asset(env),
        limit: Some(1000),
        reset_window_secs: 0,
        allowed_recipients: None,
        expiration: 0,
    }
}

fn standard_signer(env: &Env, public_key: &BytesN<32>, policies: &[TokenTransferPolicy]) -> Signer {
    let mut signer_policies = Vec::new(env);
    for policy in policies {
        signer_policies.push_back(SignerPolicy::TokenTransferPolicy(policy.clone()));
    }
    Signer::Ed25519(
        Ed25519Signer::new(public_key.clone()),
        SignerRole::Standard(Some(signer_policies), 0),
    )
}

fn add_and_update_policies(
    env: &Env,
    policy_id: &BytesN<32>,
    candidate: &[TokenTransferPolicy],
) -> (Result<(), Error>, Result<(), Error>) {
    let public_key = Ed25519TestSigner::generate(SignerRole::Admin).public_key(env);
    add_and_update(
        env,
        &standard_signer(env, &public_key, &[policy(env, policy_id)]),
        &standard_signer(env, &public_key, candidate),
    )
}

fn addresses(env: &Env, count: u32) -> Vec<Address> {
    let mut addresses = Vec::new(env);
    for _ in 0..count {
        addresses.push_back(Address::generate(env));
    }
    addresses
}

#[test]
fn test_policies_with_the_same_identity_rejected() {
    let env = setup();
    let policy_id = BytesN::random(&env);
    let cases = [
        ("distinct ids", BytesN::random(&env), Ok(())),
        ("same id", policy_id.clone(), Err(Error::InvalidPolicy)),
    ];
    for (name, second_id, expected) in cases {
        let candidate = [policy(&env, &policy_id), policy(&env, &second_id)];
        assert_eq!(
            add_and_update_policies(&env, &policy_id, &candidate),
            (expected, expected),
            "{name}"
        );
    }

    let public_key = Ed25519TestSigner::generate(SignerRole::Admin).public_key(&env);
    let external = SignerPolicy::ExternalPolicy(ExternalPolicy {
        policy_address: Address::generate(&env),
    });
    let signer = |policies| {
        Signer::Ed25519(
            Ed25519Signer::new(public_key.clone()),
            SignerRole::Standard(policies, 0),
        )
    };
    assert_eq!(
        add_and_update(
            &env,
            &signer(None),
            &signer(Some(vec![&env, external.clone(), external]))
        ),
        (Err(Error::InvalidPolicy), Err(Error::InvalidPolicy)),
        "same external policy address"
    );
}

#[test]
fn test_reset_window_above_bound_rejected() {
    let env = setup();
    let cases = [
        ("at bound", MAX_RESET_WINDOW_SECS, Ok(())),
        (
            "above bound",
            MAX_RESET_WINDOW_SECS + 1,
            Err(Error::InvalidPolicy),
        ),
        (
            "ledger count overflows u32",
            21_474_836_475,
            Err(Error::InvalidPolicy),
        ),
    ];
    for (name, reset_window_secs, expected) in cases {
        let policy_id = BytesN::random(&env);
        let candidate = TokenTransferPolicy {
            reset_window_secs,
            ..policy(&env, &policy_id)
        };
        assert_eq!(
            add_and_update_policies(&env, &policy_id, &[candidate]),
            (expected, expected),
            "{name}"
        );
    }
}

#[test]
fn test_stored_reset_window_above_bound_still_authorizes() {
    for reset_window_secs in [21_474_836_475, 5 * (1 << 32)] {
        let env = setup();
        let standard = Ed25519TestSigner::generate(SignerRole::Admin);
        let public_key = standard.public_key(&env);
        let signer_key = SignerKey::Ed25519(public_key.clone());
        let policy_id = BytesN::random(&env);
        let stored = TokenTransferPolicy {
            reset_window_secs,
            ..policy(&env, &policy_id)
        };
        let contract_id = register_account(&env);
        let tracker_key = SpendTrackerKey::TokenSpend(policy_id.clone(), signer_key.clone());
        env.as_contract(&contract_id, || {
            env.storage().persistent().set(
                &signer_key,
                &standard_signer(&env, &public_key, core::slice::from_ref(&stored)),
            );
        });

        for spent in [400, 800] {
            let payload = BytesN::random(&env);
            let (key, proof) = standard.sign(&env, &payload);
            let transfer = Context::Contract(ContractContext {
                contract: stored.token.clone(),
                fn_name: "transfer".into_val(&env),
                args: (Address::generate(&env), Address::generate(&env), 400i128).into_val(&env),
            });
            env.try_invoke_contract_check_auth::<Error>(
                &contract_id,
                &payload,
                SignatureProofs(map![&env, (key, proof)]).into_val(&env),
                &vec![&env, transfer],
            )
            .unwrap();

            env.as_contract(&contract_id, || {
                let tracker: SpendingTracker =
                    env.storage().persistent().get(&tracker_key).unwrap();
                assert_eq!(tracker.spent, spent);
                assert_eq!(
                    env.storage().persistent().get_ttl(&tracker_key),
                    env.storage().max_ttl()
                );
            });
        }
    }
}

#[test]
fn test_token_that_is_not_a_stellar_asset_contract_rejected() {
    let env = setup();
    let cases = [
        (
            "stellar asset contract",
            register_stellar_asset(&env),
            Ok(()),
        ),
        (
            "missing contract",
            Address::generate(&env),
            Err(Error::InvalidPolicy),
        ),
        (
            "wasm contract",
            register_account(&env),
            Err(Error::InvalidPolicy),
        ),
    ];
    for (name, token, expected) in cases {
        let policy_id = BytesN::random(&env);
        let candidate = TokenTransferPolicy {
            token,
            ..policy(&env, &policy_id)
        };
        assert_eq!(
            add_and_update_policies(&env, &policy_id, &[candidate]),
            (expected, expected),
            "{name}"
        );
    }
}

#[test]
fn test_allowed_recipients_above_bound_or_duplicated_rejected() {
    let env = setup();
    let repeated = Address::generate(&env);
    let cases = [
        ("at bound", addresses(&env, MAX_ALLOWED_RECIPIENTS), Ok(())),
        (
            "above bound",
            addresses(&env, MAX_ALLOWED_RECIPIENTS + 1),
            Err(Error::InvalidPolicy),
        ),
        (
            "duplicate entry",
            vec![&env, repeated.clone(), Address::generate(&env), repeated],
            Err(Error::InvalidPolicy),
        ),
    ];
    for (name, recipients, expected) in cases {
        let policy_id = BytesN::random(&env);
        let candidate = TokenTransferPolicy {
            allowed_recipients: Some(recipients),
            ..policy(&env, &policy_id)
        };
        assert_eq!(
            add_and_update_policies(&env, &policy_id, &[candidate]),
            (expected, expected),
            "{name}"
        );
    }
}

fn add_and_update_members(
    env: &Env,
    members: Vec<MultisigMember>,
) -> (Result<(), Error>, Result<(), Error>) {
    let id = BytesN::random(env);
    let valid = vec![
        env,
        MultisigMember::Ed25519(Ed25519Signer::new(
            Ed25519TestSigner::generate(SignerRole::Admin).public_key(env),
        )),
    ];
    add_and_update(
        env,
        &Signer::Multisig(MultisigSigner::new(id.clone(), valid, 1), SignerRole::Admin),
        &Signer::Multisig(MultisigSigner::new(id, members, 1), SignerRole::Admin),
    )
}

fn p256_public_key(env: &Env) -> BytesN<65> {
    Secp256r1TestSigner::generate(SignerRole::Admin).public_key(env)
}

fn webauthn_member(env: &Env, key_id: &[u8], public_key: &BytesN<65>) -> MultisigMember {
    MultisigMember::Webauthn(WebauthnSigner::new(
        Bytes::from_slice(env, key_id),
        public_key.clone(),
    ))
}

fn secp256r1_member(public_key: &BytesN<65>) -> MultisigMember {
    MultisigMember::Secp256r1(Secp256r1Signer::new(public_key.clone()))
}

#[test]
fn test_multisig_members_with_the_same_p256_public_key_rejected() {
    let env = setup();
    let shared = p256_public_key(&env);
    let cases = [
        (
            "secp256r1 and webauthn with distinct keys",
            vec![
                &env,
                secp256r1_member(&shared),
                webauthn_member(&env, b"a", &p256_public_key(&env)),
            ],
            Ok(()),
        ),
        (
            "secp256r1 and webauthn with one key",
            vec![
                &env,
                secp256r1_member(&shared),
                webauthn_member(&env, b"a", &shared),
            ],
            Err(Error::MultisigDuplicatedMember),
        ),
        (
            "two webauthn key ids with one key",
            vec![
                &env,
                webauthn_member(&env, b"a", &shared),
                webauthn_member(&env, b"b", &shared),
            ],
            Err(Error::MultisigDuplicatedMember),
        ),
    ];
    for (name, members, expected) in cases {
        assert_eq!(
            add_and_update_members(&env, members),
            (expected, expected),
            "{name}"
        );
    }
}

#[test]
fn test_multisig_above_member_or_public_key_size_bound_rejected() {
    let env = setup();
    let ed25519 = |env: &Env| {
        MultisigMember::Ed25519(Ed25519Signer::new(
            Ed25519TestSigner::generate(SignerRole::Admin).public_key(env),
        ))
    };
    let secp256r1 = |env: &Env| secp256r1_member(&p256_public_key(env));
    let webauthn = |env: &Env| {
        webauthn_member(
            env,
            &BytesN::<18>::random(env).to_array(),
            &p256_public_key(env),
        )
    };
    let ml_dsa65 = |env: &Env| {
        MultisigMember::MlDsa65(MlDsa65Signer::new(
            MlDsa65TestSigner::generate(SignerRole::Admin).public_key(env),
        ))
    };
    let ml_dsa87 = |env: &Env| {
        MultisigMember::MlDsa87(MlDsa87Signer::new(
            MlDsa87TestSigner::generate(SignerRole::Admin).public_key(env),
        ))
    };
    type Member = fn(&Env) -> MultisigMember;
    let cases: [(&str, Member, u32); 5] = [
        ("ed25519", ed25519, MAX_MULTISIG_MEMBERS),
        ("secp256r1", secp256r1, MAX_MULTISIG_MEMBERS),
        ("webauthn", webauthn, MAX_MULTISIG_MEMBERS),
        ("ml-dsa-65", ml_dsa65, MAX_MULTISIG_KEY_BYTES / 1952),
        ("ml-dsa-87", ml_dsa87, MAX_MULTISIG_KEY_BYTES / 2592),
    ];
    for (name, member, bound) in cases {
        for (count, expected) in [(bound, Ok(())), (bound + 1, Err(Error::MultisigTooLarge))] {
            let mut members = Vec::new(&env);
            for _ in 0..count {
                members.push_back(member(&env));
            }
            assert_eq!(
                add_and_update_members(&env, members),
                (expected, expected),
                "{name}, {count} members"
            );
        }
    }
}

#[test]
fn test_multisig_key_bytes_above_bound_rejected() {
    let env = setup();
    let mut ml_dsa87_at_bound = Vec::new(&env);
    for _ in 0..MAX_MULTISIG_KEY_BYTES / 2592 {
        ml_dsa87_at_bound.push_back(MultisigMember::MlDsa87(MlDsa87Signer::new(
            MlDsa87TestSigner::generate(SignerRole::Admin).public_key(&env),
        )));
    }
    let with = |member: MultisigMember| {
        let mut members = ml_dsa87_at_bound.clone();
        members.push_back(member);
        members
    };
    let webauthn_with_key_id_len = |len: u32| {
        let key_id = std::vec![7u8; len as usize];
        vec![&env, webauthn_member(&env, &key_id, &p256_public_key(&env))]
    };
    let cases = [
        (
            "ml-dsa-87 at bound and ed25519",
            with(MultisigMember::Ed25519(Ed25519Signer::new(
                Ed25519TestSigner::generate(SignerRole::Admin).public_key(&env),
            ))),
            Err(Error::MultisigTooLarge),
        ),
        (
            "ml-dsa-87 at bound and secp256r1",
            with(secp256r1_member(&p256_public_key(&env))),
            Err(Error::MultisigTooLarge),
        ),
        (
            "webauthn key id at bound",
            webauthn_with_key_id_len(MAX_MULTISIG_KEY_BYTES - 65),
            Ok(()),
        ),
        (
            "webauthn key id above bound",
            webauthn_with_key_id_len(MAX_MULTISIG_KEY_BYTES - 64),
            Err(Error::MultisigTooLarge),
        ),
    ];
    for (name, members, expected) in cases {
        assert_eq!(
            add_and_update_members(&env, members),
            (expected, expected),
            "{name}"
        );
    }
}
