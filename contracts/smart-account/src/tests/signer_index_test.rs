use crate::account::{SmartAccount, SmartAccountClient};
use crate::migration::{set_contract_version, MigrationData};
use crate::stored_signer::{StoredSigner, UntaggedSigner, UntaggedSignerRole};
use crate::tests::test_utils::{
    get_token_auth_context, register_stellar_asset, Ed25519TestSigner, TestSignerTrait as _,
};
use crate::{Error, SignatureProofs, Signer, SignerKey, SignerRole};
use smart_account_interfaces::{
    AllowedRecipients, Ed25519Signer, SignerPolicy, SpendingLimit, TokenTransferPolicy,
};
use soroban_sdk::{
    auth::{Context, ContractContext},
    map,
    testutils::{Address as _, BytesN as _, Ledger as _},
    vec, Address, BytesN, Env, IntoVal, Vec,
};

#[test]
fn list_tracks_membership_across_role_changes_and_revocation() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Ed25519TestSigner::generate(SignerRole::Admin).into_signer(&env);
    let other = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    let id = env.register(
        SmartAccount,
        (vec![&env, admin.clone()], Vec::<Address>::new(&env)),
    );
    let client = SmartAccountClient::new(&env, &id);
    let initial = vec![&env, SignerKey::from(admin)];
    assert_eq!(client.list_signer_keys(), initial);

    let signer = other.into_signer(&env);
    let key = SignerKey::from(signer.clone());
    client.add_signer(&signer);
    let mut both = initial.clone();
    both.push_back(key.clone());
    assert_eq!(
        client.try_add_signer(&signer),
        Err(Ok(Error::StorageEntryAlreadyExists))
    );
    client.update_signer(&Signer::Ed25519(
        Ed25519Signer::new(other.public_key(&env)),
        SignerRole::Admin,
    ));
    assert_eq!(
        client.try_revoke_signer(&key),
        Err(Ok(Error::CannotRevokeAdminSigner))
    );
    assert_eq!(client.list_signer_keys(), both);
    client.update_signer(&signer);
    client.revoke_signer(&key);
    assert_eq!(client.list_signer_keys(), initial);
    assert!(!client.has_signer(&key));
    client.add_signer(&signer);
    assert_eq!(client.list_signer_keys(), both);
}

#[test]
fn migration_retries_and_only_imported_keys_can_authorize() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let old = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    let omitted = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    let a = SignerKey::Ed25519(admin.public_key(&env));
    let b = SignerKey::Ed25519(old.public_key(&env));
    let c = SignerKey::Ed25519(omitted.public_key(&env));
    let id = env.register(
        SmartAccount,
        (
            vec![&env, admin.into_signer(&env)],
            Vec::<Address>::new(&env),
        ),
    );
    let client = SmartAccountClient::new(&env, &id);
    env.as_contract(&id, || {
        set_contract_version(&env, 3);
        upgradeable::enable_migration(&env);
        let storage = env.storage().persistent();
        storage.remove(&crate::config::SIGNER_KEYS);
        storage.set(&a, &StoredSigner::V3(admin.into_signer(&env)));
        storage.set(
            &b,
            &UntaggedSigner::Ed25519(
                Ed25519Signer::new(old.public_key(&env)),
                UntaggedSignerRole::Standard(None, 0),
            ),
        );
        storage.set(&c, &StoredSigner::V3(omitted.into_signer(&env)));
    });
    let authorize = |who: &Ed25519TestSigner| {
        let payload = BytesN::random(&env);
        let (key, proof) = who.sign(&env, &payload);
        env.try_invoke_contract_check_auth::<Error>(
            &id,
            &payload,
            SignatureProofs(map![&env, (key, proof)]).into_val(&env),
            &vec![&env, get_token_auth_context(&env)],
        )
    };
    assert_eq!(authorize(&omitted), Ok(()));
    assert_eq!(
        client.try_migrate(&MigrationData::None),
        Err(Ok(Error::MigrationVersionMismatch.into()))
    );
    assert_eq!(
        client.try_list_signer_keys(),
        Err(Ok(Error::MigrationVersionMismatch))
    );
    let unknown = SignerKey::Ed25519(BytesN::random(&env));
    for (keys, error) in [
        (vec![&env, b.clone()], Error::MigrationAdminCountMismatch),
        (vec![&env, a.clone(), a.clone()], Error::SignerAlreadyExists),
        (
            vec![&env, a.clone(), unknown],
            Error::MigrationSignerNotFound,
        ),
    ] {
        assert_eq!(
            client.try_migrate(&MigrationData::V3ToV4(keys)),
            Err(Ok(error.into()))
        );
        assert_eq!(authorize(&admin), Ok(()));
        assert_eq!(client.get_signer(&b), old.into_signer(&env));
    }

    let keys = vec![&env, a, b];
    client.migrate(&MigrationData::V3ToV4(keys.clone()));
    assert_eq!(client.list_signer_keys(), keys);
    assert_eq!(authorize(&admin), Ok(()));
    assert_eq!(authorize(&old), Ok(()));
    assert_eq!(authorize(&omitted), Err(Ok(Error::SignerNotFound)));
    assert!(!client.has_signer(&c));
    assert_eq!(client.try_get_signer(&c), Err(Ok(Error::SignerNotFound)));
    assert_eq!(
        client.try_update_signer(&omitted.into_signer(&env)),
        Err(Ok(Error::SignerNotFound))
    );
    client.add_signer(&omitted.into_signer(&env));
    assert_eq!(client.list_signer_keys().len(), 3);
    assert_eq!(authorize(&omitted), Ok(()));
}

#[test]
fn import_preserves_partial_spend_and_lists_expired_signers() {
    let env = Env::default();
    env.mock_all_auths();
    let token = register_stellar_asset(&env);
    let policy = SignerPolicy::TokenTransferPolicy(TokenTransferPolicy {
        policy_id: BytesN::random(&env),
        token: token.clone(),
        limit: SpendingLimit::UpTo(100),
        reset_window_secs: 0,
        allowed_recipients: AllowedRecipients::Any,
        expiration: 0,
    });
    let admin = Ed25519TestSigner::generate(SignerRole::Admin).into_signer(&env);
    let limited = Ed25519TestSigner::generate(SignerRole::Standard(Some(vec![&env, policy]), 0));
    let expiring = Ed25519TestSigner::generate(SignerRole::Standard(None, 100)).into_signer(&env);
    let signers = vec![
        &env,
        admin.clone(),
        limited.into_signer(&env),
        expiring.clone(),
    ];
    let id = env.register(SmartAccount, (signers.clone(), Vec::<Address>::new(&env)));
    let client = SmartAccountClient::new(&env, &id);
    let keys = client.list_signer_keys();
    env.as_contract(&id, || {
        set_contract_version(&env, 3);
        let storage = env.storage().persistent();
        storage.remove(&crate::config::SIGNER_KEYS);
        for signer in signers.iter() {
            storage.set(&SignerKey::from(signer.clone()), &StoredSigner::V3(signer));
        }
    });
    let transfer = |amount: i128| {
        let payload = BytesN::random(&env);
        let (key, proof) = limited.sign(&env, &payload);
        let context = Context::Contract(ContractContext {
            contract: token.clone(),
            fn_name: "transfer".into_val(&env),
            args: (&id, Address::generate(&env), amount).into_val(&env),
        });
        env.try_invoke_contract_check_auth::<Error>(
            &id,
            &payload,
            SignatureProofs(map![&env, (key, proof)]).into_val(&env),
            &vec![&env, context],
        )
    };
    assert_eq!(transfer(80), Ok(()));
    env.ledger().with_mut(|l| l.timestamp = 101);
    env.as_contract(&id, || upgradeable::enable_migration(&env));
    client.migrate(&MigrationData::V3ToV4(keys.clone()));
    assert_eq!(client.list_signer_keys(), keys);
    assert!(client.get_signer(&expiring.into()).is_expired(&env));
    assert_eq!(transfer(21), Err(Ok(Error::InsufficientPermissions)));
    assert_eq!(transfer(20), Ok(()));
}

#[test]
fn overflowing_the_list_budget_leaves_the_last_valid_list_readable() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Ed25519TestSigner::generate(SignerRole::Admin).into_signer(&env);
    let id = env.register(SmartAccount, (vec![&env, admin], Vec::<Address>::new(&env)));
    let client = SmartAccountClient::new(&env, &id);
    // An Ed25519 key takes 68 XDR bytes. With the 12-byte vector header, 240 fit.
    let standard = || Ed25519TestSigner::generate(SignerRole::Standard(None, 0)).into_signer(&env);
    for _ in 1..240 {
        client.add_signer(&standard());
    }
    let extra = standard();
    assert_eq!(
        client.try_add_signer(&extra),
        Err(Ok(Error::MaxSignersReached))
    );
    assert!(!client.has_signer(&extra.clone().into()));
    let keys = client.list_signer_keys();
    assert_eq!(keys.len(), 240);
    client.revoke_signer(&keys.last().unwrap());
    client.add_signer(&extra);
    assert_eq!(client.list_signer_keys().last(), Some(extra.into()));
}
