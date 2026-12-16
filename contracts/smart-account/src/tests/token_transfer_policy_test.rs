use smart_account_interfaces::PauseSetup;
use soroban_sdk::auth::{Context, ContractContext};
use soroban_sdk::testutils::{Address as _, BytesN as _, Ledger as _};
use soroban_sdk::{map, vec, Address, BytesN, Env, IntoVal, Vec};

use crate::account::SmartAccount;
use crate::auth::permissions::AuthorizationCheck;
use crate::auth::proof::SignatureProofs;
use crate::error::Error;
use crate::tests::test_utils::{
    register_stellar_asset, setup, Ed25519TestSigner, TestSignerTrait as _,
};
use smart_account_interfaces::{
    AllowedRecipients, SignerKey, SignerPolicy, SignerRole, SmartAccountInterface as _,
    SpendTrackerKey, SpendingLimit, SpendingTracker, TokenTransferPolicy,
};

// ============================================================================
// Helpers
// ============================================================================

fn make_policy(env: &Env, token: &Address, limit: SpendingLimit) -> TokenTransferPolicy {
    TokenTransferPolicy {
        policy_id: BytesN::random(env),
        token: token.clone(),
        limit,
        reset_window_secs: 0,
        allowed_recipients: AllowedRecipients::Any,
        expiration: 0,
    }
}

fn make_transfer_context(env: &Env, token: &Address, to: &Address, amount: i128) -> Context {
    Context::Contract(ContractContext {
        contract: token.clone(),
        fn_name: "transfer".into_val(env),
        args: (Address::generate(env), to, amount).into_val(env),
    })
}

fn setup_account_with_policy(
    env: &Env,
    policy: &TokenTransferPolicy,
) -> (Address, Ed25519TestSigner) {
    let admin_signer = Ed25519TestSigner::generate(SignerRole::Admin).into_signer(env);
    let signer_policy = SignerPolicy::TokenTransferPolicy(policy.clone());
    let standard_signer =
        Ed25519TestSigner::generate(SignerRole::Standard(Some(vec![env, signer_policy]), 0));
    let contract_id = env.register(
        SmartAccount,
        (
            vec![env, admin_signer, standard_signer.into_signer(env)],
            Vec::<Address>::new(env),
            PauseSetup::NotPausable,
        ),
    );
    (contract_id, standard_signer)
}

fn check_auth(
    env: &Env,
    contract_id: &Address,
    signer: &Ed25519TestSigner,
    contexts: &Vec<Context>,
) -> Result<(), Error> {
    let payload = BytesN::random(env);
    let (signer_key, proof) = signer.sign(env, &payload);
    let auth_payloads = SignatureProofs(map![env, (signer_key, proof)]);
    env.try_invoke_contract_check_auth::<Error>(
        contract_id,
        &payload,
        auth_payloads.into_val(env),
        contexts,
    )
    .map_err(|e| match e {
        Ok(err) => err,
        Err(e) => panic!("Unexpected invoke error: {:?}", e),
    })
}

// ============================================================================
// Basic authorization tests
// ============================================================================

#[test]
fn test_transfer_within_limit() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 500)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
}

#[test]
fn test_transfer_exceeds_limit() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 1001)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

#[test]
fn test_transfer_at_exact_limit() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 1000)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
}

#[test]
fn test_zero_amount_transfer() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 0)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
}

// ============================================================================
// Cumulative spending tests
// ============================================================================

#[test]
fn test_cumulative_spending_second_transfer_exceeds() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);

    // First transfer: 600 (within limit)
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 600)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    // Second transfer: 500 (cumulative 1100 > 1000)
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 500)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

#[test]
fn test_cumulative_spending_multiple_within_limit() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);

    // Three transfers: 300 + 300 + 400 = 1000 (at the limit)
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 300)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 300)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 400)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    // Next transfer should fail
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 1)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

#[test]
fn test_batch_transfer_cumulative_in_single_auth() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);

    // Two transfers in one auth batch: 600 + 500 = 1100 > 1000
    let contexts = vec![
        &env,
        make_transfer_context(&env, &token, &to, 600),
        make_transfer_context(&env, &token, &to, 500),
    ];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

// ============================================================================
// Reset window tests
// ============================================================================

#[test]
fn test_reset_window_resets_spending() {
    let env = setup();
    env.ledger().set_timestamp(1000);

    let token = register_stellar_asset(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::UpTo(500));
    policy.reset_window_secs = 60; // 60 second window
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);

    // Spend 400 (within 500 limit)
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 400)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    // Spend 200 more (cumulative 600 > 500, should fail)
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 200)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);

    // Advance time past the reset window
    env.ledger().set_timestamp(1061); // 61 seconds later

    // Now spending should have reset, 200 should work
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 200)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
}

#[test]
fn test_reset_window_does_not_reset_before_elapsed() {
    let env = setup();
    env.ledger().set_timestamp(1000);

    let token = register_stellar_asset(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::UpTo(500));
    policy.reset_window_secs = 60;
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);

    // Spend 400
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 400)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    // Advance time but NOT past window (59 seconds)
    env.ledger().set_timestamp(1059);

    // Spend 200 more (cumulative 600 > 500, should still fail)
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 200)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

// ============================================================================
// Expiration tests
// ============================================================================

#[test]
fn test_expired_policy_denied() {
    let env = setup();
    env.ledger().set_timestamp(1000);

    let token = register_stellar_asset(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    policy.expiration = 2000; // expires at timestamp 2000
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);

    // Before expiration: should work
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 100)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    // After expiration: should fail
    env.ledger().set_timestamp(2001);
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 100)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

#[test]
fn test_no_expiration_always_valid() {
    let env = setup();
    env.ledger().set_timestamp(1_000_000_000);

    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000)); // expiration = 0
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 100)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
}

// ============================================================================
// Token-exclusive enforcement tests
// ============================================================================

#[test]
fn test_wrong_token_denied() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let wrong_token = Address::generate(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &wrong_token, &to, 100)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

#[test]
fn test_wrong_function_denied() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    // Call "approve" on the correct token
    let contexts = vec![
        &env,
        Context::Contract(ContractContext {
            contract: token.clone(),
            fn_name: "approve".into_val(&env),
            args: (Address::generate(&env), Address::generate(&env), 100i128).into_val(&env),
        }),
    ];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

#[test]
fn test_mixed_contexts_denied() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let other_contract = Address::generate(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);
    // One valid transfer + one call to another contract
    let contexts = vec![
        &env,
        make_transfer_context(&env, &token, &to, 100),
        Context::Contract(ContractContext {
            contract: other_contract,
            fn_name: "do_something".into_val(&env),
            args: ().into_val(&env),
        }),
    ];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

// ============================================================================
// Recipient allowlist tests
// ============================================================================

#[test]
fn test_allowlist_allowed_recipient() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let allowed = Address::generate(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    policy.allowed_recipients = AllowedRecipients::Only(vec![&env, allowed.clone()]);
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let contexts = vec![&env, make_transfer_context(&env, &token, &allowed, 100)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
}

#[test]
fn test_allowlist_disallowed_recipient() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let allowed = Address::generate(&env);
    let disallowed = Address::generate(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    policy.allowed_recipients = AllowedRecipients::Only(vec![&env, allowed]);
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let contexts = vec![&env, make_transfer_context(&env, &token, &disallowed, 100)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

#[test]
fn test_no_allowlist_allows_any_recipient() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000)); // Any = no restriction on recipients
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let random_recipient = Address::generate(&env);
    let contexts = vec![
        &env,
        make_transfer_context(&env, &token, &random_recipient, 100),
    ];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
}

#[test]
fn test_empty_allowlist_denies_all_recipients() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    policy.allowed_recipients = AllowedRecipients::Only(Vec::new(&env)); // Only([]) = deny all transfers
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let any_recipient = Address::generate(&env);
    let contexts = vec![
        &env,
        make_transfer_context(&env, &token, &any_recipient, 100),
    ];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

#[test]
fn test_allowlist_multiple_recipients() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let allowed_1 = Address::generate(&env);
    let allowed_2 = Address::generate(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    policy.allowed_recipients =
        AllowedRecipients::Only(vec![&env, allowed_1.clone(), allowed_2.clone()]);
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    // Transfer to first allowed
    let contexts = vec![&env, make_transfer_context(&env, &token, &allowed_1, 100)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    // Transfer to second allowed
    let contexts = vec![&env, make_transfer_context(&env, &token, &allowed_2, 100)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
}

// ============================================================================
// Policy lifecycle (on_add / on_revoke) tests
// ============================================================================

#[test]
fn test_on_add_initializes_tracker() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));

    // Register account with the policy (triggers on_add)
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);
    let signer_key = SignerKey::Ed25519(signer.public_key(&env));
    let tracker_key = SpendTrackerKey::TokenSpend(policy.policy_id.clone(), signer_key);

    // Verify tracker was created in persistent storage
    env.as_contract(&contract_id, || {
        assert!(env.storage().persistent().has(&tracker_key));
    });
}

#[test]
fn test_on_revoke_cleans_up_tracker() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));

    let signer_policy = SignerPolicy::TokenTransferPolicy(policy.clone());
    let admin_signer = Ed25519TestSigner::generate(SignerRole::Admin).into_signer(&env);
    let standard_signer =
        Ed25519TestSigner::generate(SignerRole::Standard(Some(vec![&env, signer_policy]), 0));
    let standard_signer_val = standard_signer.into_signer(&env);
    let signer_key = SignerKey::from(standard_signer_val.clone());
    let tracker_key = SpendTrackerKey::TokenSpend(policy.policy_id.clone(), signer_key);

    let contract_id = env.register(
        SmartAccount,
        (
            vec![&env, admin_signer, standard_signer_val.clone()],
            Vec::<Address>::new(&env),
            PauseSetup::NotPausable,
        ),
    );

    // Verify tracker exists
    env.as_contract(&contract_id, || {
        assert!(env.storage().persistent().has(&tracker_key));
    });

    // Revoke the signer (triggers on_revoke which cleans up tracker)
    env.mock_all_auths();
    env.as_contract(&contract_id, || {
        let signer_key = smart_account_interfaces::SignerKey::from(standard_signer_val.clone());
        SmartAccount::revoke_signer(&env, signer_key)
    })
    .unwrap();

    // Verify tracker is removed
    env.as_contract(&contract_id, || {
        assert!(!env.storage().persistent().has(&tracker_key));
    });
}

// ============================================================================
// on_add validation tests
// ============================================================================

#[test]
#[should_panic(expected = "#80")]
fn test_on_add_rejects_zero_limit() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    policy.limit = SpendingLimit::UpTo(0); // Invalid

    // This should panic during on_add (called from add_signer in __constructor)
    let _ = setup_account_with_policy(&env, &policy);
}

#[test]
#[should_panic(expected = "#80")]
fn test_on_add_rejects_negative_limit() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    policy.limit = SpendingLimit::UpTo(-1); // Invalid

    let _ = setup_account_with_policy(&env, &policy);
}

#[test]
#[should_panic(expected = "#82")]
fn test_on_add_rejects_past_expiration() {
    let env = setup();
    env.ledger().set_timestamp(1000);
    let token = register_stellar_asset(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    policy.expiration = 999; // In the past

    let _ = setup_account_with_policy(&env, &policy);
}

// ============================================================================
// Integration: full __check_auth flow
// ============================================================================

#[test]
fn test_integration_full_check_auth_flow() {
    let env = setup();
    env.ledger().set_timestamp(1000);

    let token = register_stellar_asset(&env);
    let allowed = Address::generate(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::UpTo(500));
    policy.reset_window_secs = 120;
    policy.allowed_recipients = AllowedRecipients::Only(vec![&env, allowed.clone()]);
    policy.expiration = 5000;

    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    // Transfer 200 to allowed recipient -- should work
    let contexts = vec![&env, make_transfer_context(&env, &token, &allowed, 200)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    // Transfer 200 more -- cumulative 400, within limit
    let contexts = vec![&env, make_transfer_context(&env, &token, &allowed, 200)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    // Transfer 200 more -- cumulative 600 > 500, should fail
    let contexts = vec![&env, make_transfer_context(&env, &token, &allowed, 200)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);

    // Advance past reset window
    env.ledger().set_timestamp(1121); // 121 seconds later

    // Now should work again (limit reset)
    let contexts = vec![&env, make_transfer_context(&env, &token, &allowed, 200)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    // Advance past expiration
    env.ledger().set_timestamp(5001);

    // Should fail due to expiration
    let contexts = vec![&env, make_transfer_context(&env, &token, &allowed, 100)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

// ============================================================================
// Multi-policy tests (.any() semantics)
// ============================================================================

fn setup_account_with_policies(
    env: &Env,
    policies: Vec<SignerPolicy>,
) -> (Address, Ed25519TestSigner) {
    let admin_signer = Ed25519TestSigner::generate(SignerRole::Admin).into_signer(env);
    let standard_signer = Ed25519TestSigner::generate(SignerRole::Standard(Some(policies), 0));
    let contract_id = env.register(
        SmartAccount,
        (
            vec![env, admin_signer, standard_signer.into_signer(env)],
            Vec::<Address>::new(env),
            PauseSetup::NotPausable,
        ),
    );
    (contract_id, standard_signer)
}

#[test]
fn test_multi_policy_usdc_transfer_passes() {
    let env = setup();
    let usdc = register_stellar_asset(&env);
    let eur = register_stellar_asset(&env);

    let usdc_policy =
        SignerPolicy::TokenTransferPolicy(make_policy(&env, &usdc, SpendingLimit::UpTo(1000)));
    let eur_policy =
        SignerPolicy::TokenTransferPolicy(make_policy(&env, &eur, SpendingLimit::UpTo(500)));

    let policies = vec![&env, usdc_policy, eur_policy];
    let (contract_id, signer) = setup_account_with_policies(&env, policies);

    // USDC transfer within limit — should pass via USDC policy
    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &usdc, &to, 800)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
}

#[test]
fn test_multi_policy_eur_transfer_passes() {
    let env = setup();
    let usdc = register_stellar_asset(&env);
    let eur = register_stellar_asset(&env);

    let usdc_policy =
        SignerPolicy::TokenTransferPolicy(make_policy(&env, &usdc, SpendingLimit::UpTo(1000)));
    let eur_policy =
        SignerPolicy::TokenTransferPolicy(make_policy(&env, &eur, SpendingLimit::UpTo(500)));

    let policies = vec![&env, usdc_policy, eur_policy];
    let (contract_id, signer) = setup_account_with_policies(&env, policies);

    // EUR transfer within limit — should pass via EUR policy
    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &eur, &to, 300)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
}

#[test]
fn test_multi_policy_exceeds_one_limit_other_passes() {
    let env = setup();
    let usdc = register_stellar_asset(&env);
    let eur = register_stellar_asset(&env);

    let usdc_policy =
        SignerPolicy::TokenTransferPolicy(make_policy(&env, &usdc, SpendingLimit::UpTo(1000)));
    let eur_policy =
        SignerPolicy::TokenTransferPolicy(make_policy(&env, &eur, SpendingLimit::UpTo(500)));

    let policies = vec![&env, usdc_policy, eur_policy];
    let (contract_id, signer) = setup_account_with_policies(&env, policies);

    // EUR transfer exceeding EUR limit — but USDC policy is irrelevant.
    // Neither policy authorizes 600 EUR (EUR limit is 500).
    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &eur, &to, 600)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

#[test]
fn test_multi_policy_uncovered_token_denied() {
    let env = setup();
    let usdc = register_stellar_asset(&env);
    let eur = register_stellar_asset(&env);
    let gbp = Address::generate(&env); // Not covered by any policy

    let usdc_policy =
        SignerPolicy::TokenTransferPolicy(make_policy(&env, &usdc, SpendingLimit::UpTo(1000)));
    let eur_policy =
        SignerPolicy::TokenTransferPolicy(make_policy(&env, &eur, SpendingLimit::UpTo(500)));

    let policies = vec![&env, usdc_policy, eur_policy];
    let (contract_id, signer) = setup_account_with_policies(&env, policies);

    // GBP transfer — no policy covers GBP, so neither authorizes
    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &gbp, &to, 100)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

#[test]
fn test_standard_none_signer_can_do_non_admin_operations() {
    let env = setup();
    let admin_signer = Ed25519TestSigner::generate(SignerRole::Admin).into_signer(&env);
    let standard_signer = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    let contract_id = env.register(
        SmartAccount,
        (
            vec![&env, admin_signer, standard_signer.into_signer(&env)],
            Vec::<Address>::new(&env),
            PauseSetup::NotPausable,
        ),
    );

    // Standard(None) signer should be able to authorize token transfers
    let token = register_stellar_asset(&env);
    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 100)];
    check_auth(&env, &contract_id, &standard_signer, &contexts).unwrap();
}

// ============================================================================
// Unlimited amount (limit: Unlimited) tests
// ============================================================================

#[test]
fn test_no_limit_allows_any_amount() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::Unlimited);
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);

    // Very large transfer — no limit configured, should pass
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, i128::MAX)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
}

#[test]
fn test_no_limit_multiple_transfers_always_pass() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::Unlimited);
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);

    // Multiple large transfers — no cumulative tracking when limit is Unlimited
    for _ in 0..5 {
        let contexts = vec![&env, make_transfer_context(&env, &token, &to, 1_000_000)];
        check_auth(&env, &contract_id, &signer, &contexts).unwrap();
    }
}

#[test]
fn test_no_limit_still_enforces_recipient_allowlist() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let allowed = Address::generate(&env);
    let disallowed = Address::generate(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::Unlimited);
    policy.allowed_recipients = AllowedRecipients::Only(vec![&env, allowed.clone()]);
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    // Allowed recipient: passes even with no amount limit
    let contexts = vec![&env, make_transfer_context(&env, &token, &allowed, 999_999)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    // Disallowed recipient: rejected even though there is no amount limit
    let contexts = vec![&env, make_transfer_context(&env, &token, &disallowed, 1)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

#[test]
fn test_no_limit_still_enforces_expiration() {
    let env = setup();
    env.ledger().set_timestamp(1000);

    let token = register_stellar_asset(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::Unlimited);
    policy.expiration = 2000;
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);

    // Before expiration: passes
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 999_999)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    // After expiration: denied even though there is no amount limit
    env.ledger().set_timestamp(2001);
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 1)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

#[test]
fn test_no_limit_still_enforces_token() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let wrong_token = Address::generate(&env);
    let policy = make_policy(&env, &token, SpendingLimit::Unlimited);
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &wrong_token, &to, 100)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);
}

#[test]
fn test_no_limit_on_add_does_not_initialize_tracker() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::Unlimited);

    let (contract_id, signer) = setup_account_with_policy(&env, &policy);
    let signer_key = SignerKey::Ed25519(signer.public_key(&env));
    let tracker_key = SpendTrackerKey::TokenSpend(policy.policy_id.clone(), signer_key);

    // No tracker should be created when limit is Unlimited
    env.as_contract(&contract_id, || {
        assert!(!env.storage().persistent().has(&tracker_key));
    });
}

#[test]
#[should_panic(expected = "#80")]
fn test_standard_some_empty_vec_rejected() {
    let env = setup();
    let admin_signer = Ed25519TestSigner::generate(SignerRole::Admin).into_signer(&env);
    // Some(empty_vec) should be rejected during add_signer
    let standard_signer = Ed25519TestSigner::generate(SignerRole::Standard(Some(vec![&env]), 0));
    env.register(
        SmartAccount,
        (
            vec![&env, admin_signer, standard_signer.into_signer(&env)],
            Vec::<Address>::new(&env),
            PauseSetup::NotPausable,
        ),
    );
}

// ============================================================================
// Read-only predicate tests (is_authorized must not write)
// ============================================================================

#[test]
fn test_is_authorized_does_not_write_tracker() {
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);

    // 1. Execute a full check_auth for 500 (calls both is_authorized and on_authorized).
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 500)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    let signer_key = SignerKey::Ed25519(signer.public_key(&env));
    let tracker_key = SpendTrackerKey::TokenSpend(policy.policy_id.clone(), signer_key.clone());

    // 2. Verify the tracker now shows spent = 500.
    env.as_contract(&contract_id, || {
        let tracker: SpendingTracker = env.storage().persistent().get(&tracker_key).unwrap();
        assert_eq!(tracker.spent, 500);
    });

    // 3. Call ONLY is_authorized (the read-only predicate) for an additional 200.
    //    700 < 1000, so it should return true, but must NOT update the tracker.
    let contexts_200 = vec![&env, make_transfer_context(&env, &token, &to, 200)];
    env.as_contract(&contract_id, || {
        let result = policy.is_authorized(&env, &signer_key, &contexts_200);
        assert!(result);

        // 4. Verify the tracker was NOT modified -- still 500, not 700.
        let tracker: SpendingTracker = env.storage().persistent().get(&tracker_key).unwrap();
        assert_eq!(tracker.spent, 500);
    });
}

// ============================================================================
// Policy update preserves tracker tests
// ============================================================================

#[test]
fn test_updating_allowed_recipients_preserves_spending_tracker() {
    let env = setup();
    env.mock_all_auths();

    let token = register_stellar_asset(&env);
    let allowed_1 = Address::generate(&env);

    let mut policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    policy.allowed_recipients = AllowedRecipients::Only(vec![&env, allowed_1.clone()]);
    let policy_id = policy.policy_id.clone();

    let (contract_id, signer) = setup_account_with_policy(&env, &policy);
    let signer_key = SignerKey::Ed25519(signer.public_key(&env));

    // Spend 600 of 1000 limit
    let contexts = vec![&env, make_transfer_context(&env, &token, &allowed_1, 600)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    // Verify tracker shows 600 spent
    let tracker_key = SpendTrackerKey::TokenSpend(policy_id.clone(), signer_key.clone());
    env.as_contract(&contract_id, || {
        let tracker: SpendingTracker = env.storage().persistent().get(&tracker_key).unwrap();
        assert_eq!(tracker.spent, 600);
    });

    // Update the policy: add a second allowed recipient (same policy_id)
    let allowed_2 = Address::generate(&env);
    let mut updated_policy = policy.clone();
    updated_policy.allowed_recipients =
        AllowedRecipients::Only(vec![&env, allowed_1.clone(), allowed_2.clone()]);

    let updated_signer_policy = SignerPolicy::TokenTransferPolicy(updated_policy);
    let updated_role = SignerRole::Standard(Some(vec![&env, updated_signer_policy]), 0);
    let base_signer = signer.into_signer(&env);
    let new_signer = match base_signer {
        smart_account_interfaces::Signer::Ed25519(ed, _) => {
            smart_account_interfaces::Signer::Ed25519(ed, updated_role)
        }
        _ => panic!("unexpected signer type"),
    };

    env.as_contract(&contract_id, || {
        SmartAccount::update_signer(&env, new_signer).unwrap();
    });

    // Verify tracker is PRESERVED (still 600, not reset to 0)
    env.as_contract(&contract_id, || {
        let tracker: SpendingTracker = env.storage().persistent().get(&tracker_key).unwrap();
        assert_eq!(tracker.spent, 600);
    });

    // Verify the new recipient works and cumulative limit is enforced
    // 600 + 500 = 1100 > 1000 → should fail
    let contexts = vec![&env, make_transfer_context(&env, &token, &allowed_2, 500)];
    let err = check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();
    assert_eq!(err, Error::InsufficientPermissions);

    // 600 + 300 = 900 ≤ 1000 → should succeed
    let contexts = vec![&env, make_transfer_context(&env, &token, &allowed_2, 300)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
}

// ============================================================================
// Tracker TTL refresh tests
// ============================================================================

#[test]
fn test_tracker_ttl_refreshed_on_denied_check() {
    use crate::config::PERSISTENT_EXTEND_TO;
    use soroban_sdk::testutils::storage::Persistent as _;

    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000)); // reset_window_secs = 0 (lifetime)
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);
    let signer_key = SignerKey::Ed25519(signer.public_key(&env));
    let tracker_key = SpendTrackerKey::TokenSpend(policy.policy_id.clone(), signer_key.clone());

    // on_add extends the tracker TTL to PERSISTENT_EXTEND_TO
    env.as_contract(&contract_id, || {
        assert_eq!(
            env.storage().persistent().get_ttl(&tracker_key),
            PERSISTENT_EXTEND_TO
        );
    });

    // Let most of the TTL elapse (below PERSISTENT_TTL_THRESHOLD, entry still live)
    env.ledger().with_mut(|li| li.sequence_number += 450_000);
    env.as_contract(&contract_id, || {
        assert_eq!(
            env.storage().persistent().get_ttl(&tracker_key),
            PERSISTENT_EXTEND_TO - 450_000
        );
    });

    // A denied over-limit check records no spend but must still refresh the TTL
    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 1001)];
    env.as_contract(&contract_id, || {
        assert!(!policy.is_authorized(&env, &signer_key, &contexts));
    });

    env.as_contract(&contract_id, || {
        assert_eq!(
            env.storage().persistent().get_ttl(&tracker_key),
            PERSISTENT_EXTEND_TO
        );
    });
}

#[test]
fn test_tracker_ttl_refreshed_on_recorded_spend() {
    use crate::config::PERSISTENT_EXTEND_TO;
    use soroban_sdk::testutils::storage::Persistent as _;

    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);
    let signer_key = SignerKey::Ed25519(signer.public_key(&env));
    let tracker_key = SpendTrackerKey::TokenSpend(policy.policy_id.clone(), signer_key);

    // Let most of the TTL elapse, then perform an authorized transfer
    env.ledger().with_mut(|li| li.sequence_number += 450_000);
    let to = Address::generate(&env);
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 100)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    env.as_contract(&contract_id, || {
        assert_eq!(
            env.storage().persistent().get_ttl(&tracker_key),
            PERSISTENT_EXTEND_TO
        );
    });
}

#[test]
fn test_windowed_tracker_ttl_covers_full_window() {
    use crate::config::{DAY_IN_LEDGERS, PERSISTENT_EXTEND_TO};
    use soroban_sdk::testutils::storage::Persistent as _;

    let env = setup();
    let token = register_stellar_asset(&env);
    let mut policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    policy.reset_window_secs = 45 * 86_400; // 45-day window, longer than PERSISTENT_EXTEND_TO
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);
    let signer_key = SignerKey::Ed25519(signer.public_key(&env));
    let tracker_key = SpendTrackerKey::TokenSpend(policy.policy_id.clone(), signer_key);

    // tracker_extend_to = window in ledgers + one day of margin
    let expected = 45 * DAY_IN_LEDGERS + DAY_IN_LEDGERS;
    assert!(expected > PERSISTENT_EXTEND_TO);
    env.as_contract(&contract_id, || {
        assert_eq!(env.storage().persistent().get_ttl(&tracker_key), expected);
    });
}

#[test]
fn test_missing_tracker_starts_spending_from_zero() {
    // Only an explicit removal makes the tracker absent; spending then starts from zero
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000));
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);
    let signer_key = SignerKey::Ed25519(signer.public_key(&env));
    let tracker_key = SpendTrackerKey::TokenSpend(policy.policy_id.clone(), signer_key);

    let to = Address::generate(&env);

    // Exhaust the lifetime limit
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 1000)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 1)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap_err();

    env.as_contract(&contract_id, || {
        env.storage().persistent().remove(&tracker_key);
    });

    // The limit is forgotten: the full amount can be spent again
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 1000)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();
}

#[test]
fn test_expired_tracker_never_reads_as_reset() {
    // An expired entry never reads as absent: the live network auto-restores it
    // with its prior value (protocol >= 23); the SDK test host aborts the access.
    let env = setup();
    let token = register_stellar_asset(&env);
    let policy = make_policy(&env, &token, SpendingLimit::UpTo(1000)); // lifetime limit
    let (contract_id, signer) = setup_account_with_policy(&env, &policy);

    let to = Address::generate(&env);

    // Exhaust the lifetime limit
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 1000)];
    check_auth(&env, &contract_id, &signer, &contexts).unwrap();

    // Let the tracker's TTL (PERSISTENT_EXTEND_TO = 518,400 ledgers) lapse
    env.ledger().with_mut(|li| li.sequence_number += 600_000);

    // Attempt to spend the full limit again: must not be authorized
    let payload = BytesN::random(&env);
    let (signer_key, proof) = signer.sign(&env, &payload);
    let auth_payloads = SignatureProofs(map![&env, (signer_key, proof)]);
    let contexts = vec![&env, make_transfer_context(&env, &token, &to, 1000)];
    let res = env.try_invoke_contract_check_auth::<Error>(
        &contract_id,
        &payload,
        auth_payloads.into_val(&env),
        &contexts,
    );
    assert!(
        res.is_err(),
        "spend after tracker archival must not be authorized, got {:?}",
        res
    );
}
