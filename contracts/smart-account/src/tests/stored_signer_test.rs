use smart_account_interfaces::PauseSetup;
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
    register_stellar_asset, setup, Ed25519TestSigner, TestSignerTrait as _,
};
use smart_account_interfaces::{
    AllowedRecipients, Ed25519Signer, Signer, SignerKey, SignerPolicy, SignerRole, SpendingLimit,
    TokenTransferPolicy,
};

fn register_account(env: &Env) -> Address {
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    env.register(
        SmartAccount,
        (
            vec![env, admin.into_signer(env)],
            Vec::<Address>::new(env),
            PauseSetup::NotPausable,
        ),
    )
}

fn stored_entry(env: &Env, contract_id: &Address, key: &SignerKey) -> StoredSigner {
    let stored: Val = env.as_contract(contract_id, || env.storage().persistent().get(key).unwrap());
    StoredSigner::from_val(env, &stored)
}

#[test]
fn test_add_signer_and_update_signer_store_tagged_entry() {
    let env = setup();
    env.mock_all_auths();
    let client = SmartAccountClient::new(&env, &register_account(&env));
    let key = SignerKey::Ed25519(Ed25519TestSigner::generate(SignerRole::Admin).public_key(&env));
    let with_role = |role| {
        let SignerKey::Ed25519(public_key) = key.clone() else {
            unreachable!()
        };
        Signer::Ed25519(Ed25519Signer::new(public_key), role)
    };
    let added = with_role(SignerRole::Standard(None, 0));
    let updated = with_role(SignerRole::Admin);

    client.add_signer(&added);
    assert_eq!(
        stored_entry(&env, &client.address, &key),
        StoredSigner::V3(added)
    );

    client.update_signer(&updated);
    assert_eq!(
        stored_entry(&env, &client.address, &key),
        StoredSigner::V3(updated)
    );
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
        client.update_signer(&signer);
        assert_eq!(
            stored_entry(&env, &client.address, &key),
            StoredSigner::V3(signer),
            "{name}"
        );
    }
}
