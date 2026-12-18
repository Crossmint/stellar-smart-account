use soroban_sdk::auth::{Context, ContractContext};
use soroban_sdk::testutils::{Address as _, BytesN as _};
use soroban_sdk::{map, vec, Address, BytesN, Env, FromVal, IntoVal, Val, Vec};

use crate::account::{SmartAccount, SmartAccountClient};
use crate::auth::proof::SignatureProofs;
use crate::error::Error;
use crate::stored_signer::{
    StoredSigner, UntaggedSigner, UntaggedSignerPolicy, UntaggedSignerRole,
    UntaggedTokenTransferPolicy,
};
use crate::tests::test_utils::{
    register_stellar_asset, setup, Ed25519TestSigner, MlDsa65TestSigner, MlDsa87TestSigner,
    TestSignerTrait as _,
};
use smart_account_interfaces::{
    AllowedRecipients, Ed25519Signer, MlDsa65PublicKey, MlDsa65Signer, MultisigMember,
    MultisigSigner, NewMultisigMember, NewMultisigSigner, NewSigner, Signer, SignerKey,
    SignerPolicy, SignerRole, SpendingLimit, TokenTransferPolicy,
};

fn register_account(env: &Env) -> Address {
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    env.register(
        SmartAccount,
        (vec![env, admin.into_signer(env)], Vec::<Address>::new(env)),
    )
}

fn stored_entry(env: &Env, contract_id: &Address, key: &SignerKey) -> StoredSigner {
    let stored: Val = env.as_contract(contract_id, || env.storage().persistent().get(key).unwrap());
    StoredSigner::from_val(env, &stored)
}

#[test]
fn test_signer_is_stored_as_v4_only_when_it_holds_an_ml_dsa_key() {
    let env = setup();
    env.mock_all_auths();
    let client = SmartAccountClient::new(&env, &register_account(&env));
    let role = || SignerRole::Standard(None, 0);
    let ed25519 = Ed25519TestSigner::generate(role());
    let ml_dsa65 = MlDsa65TestSigner::generate(role());
    let ml_dsa87 = MlDsa87TestSigner::generate(role());
    let member = Ed25519Signer::new(Ed25519TestSigner::generate(role()).public_key(&env));
    let member65 = MlDsa65TestSigner::generate(role());
    let (without_id, with_id) = (BytesN::random(&env), BytesN::random(&env));
    let without_ml_dsa = NewSigner::Multisig(
        NewMultisigSigner::new(
            without_id.clone(),
            vec![&env, NewMultisigMember::Ed25519(member.clone())],
            1,
        ),
        role(),
    );
    let cases = [
        (
            "ed25519",
            ed25519.new_signer(&env),
            SignerKey::Ed25519(ed25519.public_key(&env)),
            StoredSigner::V3(ed25519.new_signer(&env)),
        ),
        (
            "multisig without ml-dsa",
            without_ml_dsa.clone(),
            SignerKey::Multisig(without_id),
            StoredSigner::V3(without_ml_dsa),
        ),
        (
            "ml-dsa-65",
            ml_dsa65.new_signer(&env),
            SignerKey::MlDsa65(ml_dsa65.public_key_hash(&env)),
            StoredSigner::V4(ml_dsa65.into_signer(&env)),
        ),
        (
            "ml-dsa-87",
            ml_dsa87.new_signer(&env),
            SignerKey::MlDsa87(ml_dsa87.public_key_hash(&env)),
            StoredSigner::V4(ml_dsa87.into_signer(&env)),
        ),
        (
            "multisig with ml-dsa",
            NewSigner::Multisig(
                NewMultisigSigner::new(
                    with_id.clone(),
                    vec![
                        &env,
                        NewMultisigMember::Ed25519(member.clone()),
                        NewMultisigMember::MlDsa65(MlDsa65PublicKey::new(
                            member65.public_key(&env),
                        )),
                    ],
                    1,
                ),
                role(),
            ),
            SignerKey::Multisig(with_id.clone()),
            StoredSigner::V4(Signer::Multisig(
                MultisigSigner::new(
                    with_id.clone(),
                    vec![
                        &env,
                        MultisigMember::Ed25519(member),
                        MultisigMember::MlDsa65(MlDsa65Signer::new(member65.public_key_hash(&env))),
                    ],
                    1,
                ),
                role(),
            )),
        ),
    ];

    for (name, new_signer, key, expected) in cases {
        client.add_signer(&new_signer);
        assert_eq!(
            stored_entry(&env, &client.address, &key),
            expected,
            "{name}"
        );

        client.update_signer(&new_signer);
        assert_eq!(
            stored_entry(&env, &client.address, &key),
            expected,
            "{name}"
        );
    }
}

#[test]
fn test_untagged_entry_authorizes_and_gets_tag_on_update() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy_id = BytesN::random(&env);
    let untagged_policy = UntaggedSignerPolicy::TokenTransferPolicy(UntaggedTokenTransferPolicy {
        policy_id: policy_id.clone(),
        token: token.clone(),
        limit: Some(1000),
        reset_window_secs: 0,
        allowed_recipients: None,
        expiration: 0,
    });
    let policy = SignerPolicy::TokenTransferPolicy(TokenTransferPolicy {
        policy_id,
        token: token.clone(),
        limit: SpendingLimit::UpTo(1000),
        reset_window_secs: 0,
        allowed_recipients: AllowedRecipients::Any,
        expiration: 0,
    });
    let cases = [
        ("admin", UntaggedSignerRole::Admin, SignerRole::Admin),
        (
            "standard with policy",
            UntaggedSignerRole::Standard(Some(vec![&env, untagged_policy]), 0),
            SignerRole::Standard(Some(vec![&env, policy]), 0),
        ),
    ];
    for (name, untagged_role, role) in cases {
        let test_signer = Ed25519TestSigner::generate(role);
        let signer = test_signer.into_signer(&env);
        let client = SmartAccountClient::new(&env, &register_account(&env));
        let payload = BytesN::random(&env);
        let (key, proof) = test_signer.sign(&env, &payload);
        env.as_contract(&client.address, || {
            env.storage().persistent().set(
                &key,
                &UntaggedSigner::Ed25519(
                    Ed25519Signer::new(test_signer.public_key(&env)),
                    untagged_role,
                ),
            );
        });
        let transfer = Context::Contract(ContractContext {
            contract: token.clone(),
            fn_name: "transfer".into_val(&env),
            args: (Address::generate(&env), Address::generate(&env), 1000i128).into_val(&env),
        });

        assert_eq!(
            env.try_invoke_contract_check_auth::<Error>(
                &client.address,
                &payload,
                SignatureProofs(map![&env, (key.clone(), proof)]).into_val(&env),
                &vec![&env, transfer],
            ),
            Ok(()),
            "{name}"
        );
        assert_eq!(client.get_signer(&key), signer, "{name}");

        env.mock_all_auths();
        client.update_signer(&test_signer.new_signer(&env));
        assert_eq!(
            stored_entry(&env, &client.address, &key),
            StoredSigner::V3(test_signer.new_signer(&env)),
            "{name}"
        );
    }
}
