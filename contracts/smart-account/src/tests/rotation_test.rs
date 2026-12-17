//! `rotate_signers` and `unpause`: each one alone, and combined by one
//! `multicall.exec` that the wallet authorizes with a single auth entry.

extern crate std;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::string::{String, ToString};

use multicall::{Call, Multicall, MulticallClient};
use smart_account_interfaces::{
    PausableRegistryClient, PauseConfig, Signer, SignerKey, SignerRole, SmartAccountClient,
};
use soroban_sdk::{
    testutils::Address as _, token::TokenClient, vec, xdr::SorobanAuthorizedInvocation, Address,
    BytesN, Env, IntoVal, Symbol, Val, Vec,
};

use crate::{
    account::SmartAccount,
    config::ADMIN_COUNT_KEY,
    migration::MigrationData,
    tests::pause_test::{
        assert_outcome, migrated, register_wallet, LegacyWasm, MigrationPath, PauseScope, Setup,
        WALLET_PAUSED,
    },
    tests::pause_test::{migrate, register_registry, upgrade_to_v4},
    tests::test_utils::{
        contract_invocation, delegate, protected_invocation, register_stellar_asset,
        signature_proofs, to_sc_val, AuthRequest, Credentials, Ed25519TestSigner,
        MlDsa65TestSigner, ProtectedClient, TestSignerTrait,
    },
    tests::upgrade_test::v3,
};

const SIGNER_NOT_FOUND: &str = "Error(Contract, #22)";
const NO_ADMIN_IN_NEW_SIGNERS: &str = "Error(Contract, #61)";
const WALLET_NOT_PAUSED: &str = "Error(Contract, #123)";
const PAUSE_NONCE_CHANGED: &str = "Error(Contract, #124)";

const ALLOWANCE: i128 = 100;

#[derive(Clone, Copy, Debug)]
enum Cosignature {
    Attached,
    Missing,
}

/// Runs `call` with one auth entry of `wallet` over `invocation`: `signer`'s
/// signature and, when attached, the pauser account's co-signature.
fn authorized_as(
    setup: &Setup,
    wallet: &Address,
    signer: &impl TestSignerTrait,
    cosignature: Cosignature,
    invocation: SorobanAuthorizedInvocation,
    call: impl FnOnce(),
) -> Result<(), String> {
    let env = &setup.env;
    let request = AuthRequest::new(env, wallet, invocation);
    let credentials = match cosignature {
        Cosignature::Attached => Credentials::WithDelegates,
        Cosignature::Missing => Credentials::AddressV2,
    };
    let payload = request.payload(env, credentials);
    let delegates = match cosignature {
        Cosignature::Attached => {
            let signature = signature_proofs(env, [setup.pauser_key.sign(env, &payload)]);
            std::vec![delegate(&setup.pauser, signature)]
        }
        Cosignature::Missing => std::vec![],
    };
    let signature = signature_proofs(env, [signer.sign(env, &payload)]);
    env.set_auths(&[request.entry(credentials, signature, delegates)]);
    catch_unwind(AssertUnwindSafe(call)).map_err(|panic| {
        let message = panic.downcast_ref::<String>().cloned();
        message.unwrap_or_else(|| "non-string panic".to_string())
    })
}

fn authorized(
    setup: &Setup,
    signer: &impl TestSignerTrait,
    cosignature: Cosignature,
    invocation: SorobanAuthorizedInvocation,
    call: impl FnOnce(),
) -> Result<(), String> {
    authorized_as(setup, &setup.wallet, signer, cosignature, invocation, call)
}

/// Calls `Protected::protected(wallet)`: passes only when `wallet` accepts the auth entry.
fn use_wallet_at(
    setup: &Setup,
    wallet: &Address,
    signer: &impl TestSignerTrait,
    cosignature: Cosignature,
) -> Result<(), String> {
    let invocation = protected_invocation(&setup.protected, wallet);
    authorized_as(setup, wallet, signer, cosignature, invocation, || {
        ProtectedClient::new(&setup.env, &setup.protected).protected(wallet)
    })
}

fn use_wallet(
    setup: &Setup,
    signer: &impl TestSignerTrait,
    cosignature: Cosignature,
) -> Result<(), String> {
    use_wallet_at(setup, &setup.wallet, signer, cosignature)
}

fn rotate_signers(
    setup: &Setup,
    signer: &impl TestSignerTrait,
    cosignature: Cosignature,
    new_signers: &Vec<Signer>,
) -> Result<(), String> {
    let args = std::vec![to_sc_val(&setup.env, new_signers.clone())];
    let invocation = contract_invocation(&setup.wallet, "rotate_signers", args);
    authorized(setup, signer, cosignature, invocation, || {
        SmartAccountClient::new(&setup.env, &setup.wallet).rotate_signers(new_signers)
    })
}

fn unpause(
    setup: &Setup,
    signer: &impl TestSignerTrait,
    cosignature: Cosignature,
    expected_pause_nonce: u64,
) -> Result<(), String> {
    let args = std::vec![to_sc_val(&setup.env, expected_pause_nonce)];
    let invocation = contract_invocation(&setup.wallet, "unpause", args);
    authorized(setup, signer, cosignature, invocation, || {
        SmartAccountClient::new(&setup.env, &setup.wallet).unpause(&expected_pause_nonce)
    })
}

fn pause_nonce(setup: &Setup) -> u64 {
    PausableRegistryClient::new(&setup.env, &setup.registry).pause_nonce()
}

fn signer_key(env: &Env, signer: &impl TestSignerTrait) -> SignerKey {
    signer.into_signer(env).into()
}

/// What a refused call must leave as it was.
#[derive(Debug, PartialEq)]
struct WalletState {
    signer_generation: u32,
    admin_count: u32,
    unpause_nonce: u64,
    owner_is_stored: bool,
    wasm_hash: BytesN<32>,
    pause_config: Option<PauseConfig>,
}

fn wallet_state(setup: &Setup) -> WalletState {
    let env = &setup.env;
    let wallet = SmartAccountClient::new(env, &setup.wallet);
    let admin_count = env.as_contract(&setup.wallet, || {
        env.storage().persistent().get(&ADMIN_COUNT_KEY).unwrap()
    });
    let unpause_nonce =
        PausableRegistryClient::new(env, &setup.registry).unpause_nonce(&setup.wallet);
    WalletState {
        signer_generation: wallet.get_signer_generation(),
        admin_count,
        unpause_nonce,
        owner_is_stored: wallet.has_signer(&signer_key(env, &setup.owner)),
        wasm_hash: setup.wasm_hash(),
        pause_config: wallet.get_pause_config(),
    }
}

// ============================================================================
// rotate_signers
// ============================================================================

#[test]
fn test_rotate_signers_blocks_every_earlier_signer_and_stores_the_new_ones() {
    let setup = Setup::new();
    let env = &setup.env;
    let earlier_standard = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    let add_args = std::vec![to_sc_val(env, earlier_standard.into_signer(env))];
    let add_signer = contract_invocation(&setup.wallet, "add_signer", add_args);
    let wallet = SmartAccountClient::new(env, &setup.wallet);
    authorized(
        &setup,
        &setup.owner,
        Cosignature::Missing,
        add_signer,
        || wallet.add_signer(&earlier_standard.into_signer(env)),
    )
    .unwrap();
    let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let second_admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let new_standard = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    let new_signers = vec![
        env,
        new_admin.into_signer(env),
        second_admin.into_signer(env),
        new_standard.into_signer(env),
    ];

    rotate_signers(&setup, &setup.owner, Cosignature::Missing, &new_signers).unwrap();

    let state = wallet_state(&setup);
    assert_eq!(
        (state.signer_generation, state.admin_count),
        (1, 2),
        "generation and admin count"
    );
    let stored = |key: SignerKey| wallet.has_signer(&key);
    assert!(!stored(signer_key(env, &setup.owner)), "earlier admin");
    assert!(
        !stored(signer_key(env, &earlier_standard)),
        "earlier standard"
    );
    assert!(stored(signer_key(env, &new_admin)), "new admin");
    assert!(stored(signer_key(env, &new_standard)), "new standard");
    let by_owner = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(by_owner, Some(SIGNER_NOT_FOUND), "earlier admin");
    let by_earlier_standard = use_wallet(&setup, &earlier_standard, Cosignature::Missing);
    assert_outcome(
        by_earlier_standard,
        Some(SIGNER_NOT_FOUND),
        "earlier standard",
    );
    let by_new_admin = use_wallet(&setup, &new_admin, Cosignature::Missing);
    assert_outcome(by_new_admin, None, "new admin");
    let by_new_standard = use_wallet(&setup, &new_standard, Cosignature::Missing);
    assert_outcome(by_new_standard, None, "new standard");
}

#[test]
fn test_rotate_signers_without_an_admin_changes_nothing() {
    let setup = Setup::new();
    let standard = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    let new_signers = vec![&setup.env, standard.into_signer(&setup.env)];
    let before = wallet_state(&setup);

    let result = rotate_signers(&setup, &setup.owner, Cosignature::Missing, &new_signers);

    assert_outcome(result, Some(NO_ADMIN_IN_NEW_SIGNERS), "no admin");
    assert_eq!(wallet_state(&setup), before);
    let by_owner = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(by_owner, None, "owner after the refused rotation");
}

#[test]
fn test_second_rotation_blocks_the_signers_of_the_first() {
    let setup = Setup::new();
    let env = &setup.env;
    let first_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let second_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let first = vec![env, first_admin.into_signer(env)];
    let second = vec![env, second_admin.into_signer(env)];
    rotate_signers(&setup, &setup.owner, Cosignature::Missing, &first).unwrap();

    rotate_signers(&setup, &first_admin, Cosignature::Missing, &second).unwrap();

    assert_eq!(wallet_state(&setup).signer_generation, 2);
    let by_first_admin = use_wallet(&setup, &first_admin, Cosignature::Missing);
    assert_outcome(by_first_admin, Some(SIGNER_NOT_FOUND), "first admin");
    let by_second_admin = use_wallet(&setup, &second_admin, Cosignature::Missing);
    assert_outcome(by_second_admin, None, "second admin");
}

#[test]
fn test_earlier_signer_key_works_again_when_new_signers_lists_it() {
    let setup = Setup::new();
    let env = &setup.env;
    let other_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let without_owner = vec![env, other_admin.into_signer(env)];
    let with_owner = vec![env, setup.owner.into_signer(env)];
    rotate_signers(&setup, &setup.owner, Cosignature::Missing, &without_owner).unwrap();

    rotate_signers(&setup, &other_admin, Cosignature::Missing, &with_owner).unwrap();

    let by_owner = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(by_owner, None, "owner listed in the second rotation");
}

#[test]
fn test_rotate_signers_needs_the_cosignature_only_on_a_paused_wallet() {
    let cases = [
        (None, Cosignature::Missing, None),
        (
            Some(PauseScope::Wallet),
            Cosignature::Missing,
            Some(WALLET_PAUSED),
        ),
        (Some(PauseScope::Wallet), Cosignature::Attached, None),
    ];
    for case in cases {
        let setup = Setup::new();
        let (pause_scope, cosignature, expected_error) = case;
        if let Some(scope) = pause_scope {
            setup.pause(scope);
        }
        let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
        let new_signers = vec![&setup.env, new_admin.into_signer(&setup.env)];
        let before = wallet_state(&setup);

        let result = rotate_signers(&setup, &setup.owner, cosignature, &new_signers);

        let refused = expected_error.is_some();
        assert_outcome(result, expected_error, case);
        assert_eq!(wallet_state(&setup) == before, refused, "{case:?}");
        if pause_scope.is_some() && !refused {
            // The rotation does not unpause: only `unpause` does.
            let alone = use_wallet(&setup, &new_admin, Cosignature::Missing);
            assert_outcome(alone, Some(WALLET_PAUSED), case);
        }
    }
}

#[test]
fn test_migrated_wallet_keeps_its_signers_at_generation_0_until_the_first_rotation() {
    let cases: [MigrationPath; 2] = [
        (LegacyWasm::V2, MigrationData::V2ToV4),
        (LegacyWasm::V3, MigrationData::V3ToV4),
    ];
    for (legacy, data) in cases {
        let setup = migrated(legacy, data);
        let wallet = SmartAccountClient::new(&setup.env, &setup.wallet);
        assert_eq!(wallet.get_signer_generation(), 0, "{legacy:?}");
        let before_rotation = use_wallet(&setup, &setup.owner, Cosignature::Missing);
        assert_outcome(before_rotation, None, legacy);
        let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
        let new_signers = vec![&setup.env, new_admin.into_signer(&setup.env)];

        rotate_signers(&setup, &setup.owner, Cosignature::Missing, &new_signers).unwrap();

        assert_eq!(wallet.get_signer_generation(), 1, "{legacy:?}");
        let after_rotation = use_wallet(&setup, &setup.owner, Cosignature::Missing);
        assert_outcome(after_rotation, Some(SIGNER_NOT_FOUND), legacy);
        let by_new_admin = use_wallet(&setup, &new_admin, Cosignature::Missing);
        assert_outcome(by_new_admin, None, legacy);
    }
}

// ============================================================================
// unpause
// ============================================================================

#[test]
fn test_unpause_fails_on_a_wallet_that_is_not_paused() {
    let setup = Setup::new();
    let before = wallet_state(&setup);

    let result = unpause(
        &setup,
        &setup.owner,
        Cosignature::Missing,
        pause_nonce(&setup),
    );

    assert_outcome(result, Some(WALLET_NOT_PAUSED), "not paused");
    assert_eq!(wallet_state(&setup), before);
}

#[test]
fn test_unpause_fails_on_a_stale_pause_nonce() {
    let setup = Setup::new();
    setup.pause(PauseScope::Wallet);
    let nonce_at_cosignature = pause_nonce(&setup);
    setup.pause(PauseScope::Global);
    let before = wallet_state(&setup);

    let result = unpause(
        &setup,
        &setup.owner,
        Cosignature::Attached,
        nonce_at_cosignature,
    );

    assert_outcome(result, Some(PAUSE_NONCE_CHANGED), "paused again");
    assert_eq!(wallet_state(&setup), before);
}

#[test]
fn test_unpause_ends_the_pause_and_a_later_pause_covers_the_wallet_again() {
    let scopes = [PauseScope::Global, PauseScope::Project, PauseScope::Wallet];
    for scope in scopes {
        let setup = Setup::new();
        setup.pause(scope);
        let expected_pause_nonce = pause_nonce(&setup);

        unpause(
            &setup,
            &setup.owner,
            Cosignature::Attached,
            expected_pause_nonce,
        )
        .unwrap();

        // The registry stores its pause nonce for the wallet.
        assert_eq!(wallet_state(&setup).unpause_nonce, expected_pause_nonce);
        let alone = use_wallet(&setup, &setup.owner, Cosignature::Missing);
        assert_outcome(alone, None, scope);
        setup.pause(scope);
        let after_later_pause = use_wallet(&setup, &setup.owner, Cosignature::Missing);
        assert_outcome(after_later_pause, Some(WALLET_PAUSED), scope);
    }
}

#[test]
fn test_unpause_of_one_wallet_leaves_the_project_paused_for_the_others() {
    let setup = Setup::new();
    let other_owner = Ed25519TestSigner::generate(SignerRole::Admin);
    let other_wallet = register_wallet(&setup.env, &other_owner, Some(setup.config.clone()));
    setup.pause(PauseScope::Project);

    unpause(
        &setup,
        &setup.owner,
        Cosignature::Attached,
        pause_nonce(&setup),
    )
    .unwrap();

    let unpaused_wallet = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(unpaused_wallet, None, "wallet that unpaused");
    let other = use_wallet_at(&setup, &other_wallet, &other_owner, Cosignature::Missing);
    assert_outcome(other, Some(WALLET_PAUSED), "other wallet of the project");
}

/// A version pause is a flag on the code, so no `unpause_nonce` ends it.
#[test]
fn test_unpause_under_a_version_pause_passes_and_the_wallet_stays_paused() {
    let setup = Setup::new();
    setup.pause(PauseScope::Version);

    unpause(
        &setup,
        &setup.owner,
        Cosignature::Attached,
        pause_nonce(&setup),
    )
    .unwrap();

    let alone = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(alone, Some(WALLET_PAUSED), "version pause");
}

#[test]
fn test_unpause_needs_the_cosignature() {
    let setup = Setup::new();
    setup.pause(PauseScope::Wallet);
    let before = wallet_state(&setup);

    let result = unpause(
        &setup,
        &setup.owner,
        Cosignature::Missing,
        pause_nonce(&setup),
    );

    assert_outcome(result, Some(WALLET_PAUSED), "no co-signature");
    assert_eq!(wallet_state(&setup), before);
}

/// Without an auth entry of the wallet, nobody can call the two functions.
#[test]
fn test_rotate_signers_and_unpause_need_the_wallet_authorization() {
    let setup = Setup::new();
    let env = &setup.env;
    setup.pause(PauseScope::Wallet);
    let stranger = MlDsa65TestSigner::generate(SignerRole::Admin);
    let new_signers = vec![env, stranger.into_signer(env)];
    let expected_pause_nonce = pause_nonce(&setup);
    let wallet = SmartAccountClient::new(env, &setup.wallet);
    let before = wallet_state(&setup);
    env.set_auths(&[]);

    let rotation = wallet.try_rotate_signers(&new_signers);
    let unpaused = wallet.try_unpause(&expected_pause_nonce);

    assert!(rotation.is_err(), "rotate_signers: {rotation:?}");
    assert!(unpaused.is_err(), "unpause: {unpaused:?}");
    assert_eq!(wallet_state(&setup), before);
}

// ============================================================================
// Multicall: the wallet is the caller, and one auth entry covers the call tree
// ============================================================================

/// One call of a multicall. Each of them asks for the wallet's authorization.
struct Step {
    contract: Address,
    function: &'static str,
    args: Vec<Val>,
    allow_failure: bool,
}

impl Step {
    fn new(contract: &Address, function: &'static str, args: Vec<Val>) -> Self {
        Self {
            contract: contract.clone(),
            function,
            args,
            allow_failure: false,
        }
    }

    fn allowed_to_fail(self) -> Self {
        Self {
            allow_failure: true,
            ..self
        }
    }
}

fn rotate_signers_step(setup: &Setup, new_signers: &Vec<Signer>) -> Step {
    let args = (new_signers.clone(),).into_val(&setup.env);
    Step::new(&setup.wallet, "rotate_signers", args)
}

fn unpause_step(setup: &Setup, expected_pause_nonce: u64) -> Step {
    let args = (expected_pause_nonce,).into_val(&setup.env);
    Step::new(&setup.wallet, "unpause", args)
}

fn upgrade_step(setup: &Setup, wasm_hash: &BytesN<32>) -> Step {
    let args = (wasm_hash.clone(),).into_val(&setup.env);
    Step::new(&setup.wallet, "upgrade", args)
}

fn migrate_step(setup: &Setup) -> Step {
    let args = (MigrationData::None,).into_val(&setup.env);
    Step::new(&setup.wallet, "migrate", args)
}

/// Runs `multicall.exec(wallet, steps)` with one auth entry of the wallet: the
/// root is `exec`, and each step is a sub-invocation of it.
fn run_multicall(
    setup: &Setup,
    signer: &impl TestSignerTrait,
    cosignature: Cosignature,
    steps: &[Step],
) -> Result<(), String> {
    let env = &setup.env;
    let multicall = env.register(Multicall, ());
    let mut calls = Vec::new(env);
    let mut sub_invocations = std::vec![];
    for step in steps {
        calls.push_back(Call {
            contract: step.contract.clone(),
            function: Symbol::new(env, step.function),
            args: step.args.clone(),
            allow_failure: step.allow_failure,
        });
        let args = step.args.iter().map(|arg| to_sc_val(env, arg)).collect();
        sub_invocations.push(contract_invocation(&step.contract, step.function, args));
    }
    let exec_args = std::vec![
        to_sc_val(env, setup.wallet.clone()),
        to_sc_val(env, calls.clone())
    ];
    let mut invocation = contract_invocation(&multicall, "exec", exec_args);
    invocation.sub_invocations = sub_invocations.try_into().unwrap();
    authorized(setup, signer, cosignature, invocation, || {
        MulticallClient::new(env, &multicall).exec(&setup.wallet, &calls);
    })
}

/// A token allowance that the wallet gave while it was not paused.
struct OpenAllowance {
    token: Address,
    spender: Address,
}

impl OpenAllowance {
    fn give(setup: &Setup) -> Self {
        let env = &setup.env;
        let allowance = Self {
            token: register_stellar_asset(env),
            spender: Address::generate(env),
        };
        let live_until = env.ledger().sequence() + 100;
        let step = allowance.approve_step(setup, ALLOWANCE, live_until);
        let args = step.args.iter().map(|arg| to_sc_val(env, arg)).collect();
        let invocation = contract_invocation(&allowance.token, "approve", args);
        authorized(
            setup,
            &setup.owner,
            Cosignature::Missing,
            invocation,
            || {
                TokenClient::new(env, &allowance.token).approve(
                    &setup.wallet,
                    &allowance.spender,
                    &ALLOWANCE,
                    &live_until,
                )
            },
        )
        .unwrap();
        assert_eq!(allowance.amount(setup), ALLOWANCE);
        allowance
    }

    fn approve_step(&self, setup: &Setup, amount: i128, live_until: u32) -> Step {
        let args = (&setup.wallet, &self.spender, amount, live_until).into_val(&setup.env);
        Step::new(&self.token, "approve", args)
    }

    fn revoke_step(&self, setup: &Setup) -> Step {
        self.approve_step(setup, 0, setup.env.ledger().sequence())
    }

    fn amount(&self, setup: &Setup) -> i128 {
        TokenClient::new(&setup.env, &self.token).allowance(&setup.wallet, &self.spender)
    }
}

#[test]
fn test_full_migration_in_one_multicall() {
    let setup = Setup::new();
    let allowance = OpenAllowance::give(&setup);
    setup.pause(PauseScope::Project);
    let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let new_signers = vec![&setup.env, new_admin.into_signer(&setup.env)];
    let steps = [
        allowance.revoke_step(&setup),
        rotate_signers_step(&setup, &new_signers),
        unpause_step(&setup, pause_nonce(&setup)),
    ];

    run_multicall(&setup, &setup.owner, Cosignature::Attached, &steps).unwrap();

    assert_eq!(allowance.amount(&setup), 0);
    assert_eq!(wallet_state(&setup).signer_generation, 1);
    let by_owner = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(by_owner, Some(SIGNER_NOT_FOUND), "earlier admin");
    let by_new_admin = use_wallet(&setup, &new_admin, Cosignature::Missing);
    assert_outcome(by_new_admin, None, "new admin, with no co-signature");
}

#[test]
fn test_signer_added_after_the_rotation_in_the_same_multicall_works() {
    let setup = Setup::new();
    let env = &setup.env;
    setup.pause(PauseScope::Wallet);
    let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let device_key = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    let new_signers = vec![env, new_admin.into_signer(env)];
    let add_signer_args = (device_key.into_signer(env),).into_val(env);
    let steps = [
        rotate_signers_step(&setup, &new_signers),
        Step::new(&setup.wallet, "add_signer", add_signer_args),
        unpause_step(&setup, pause_nonce(&setup)),
    ];

    run_multicall(&setup, &setup.owner, Cosignature::Attached, &steps).unwrap();

    let by_device_key = use_wallet(&setup, &device_key, Cosignature::Missing);
    assert_outcome(by_device_key, None, "signer added after the rotation");
}

#[test]
fn test_code_update_in_one_multicall_keeps_the_signers_and_the_pause_data() {
    let setup = Setup::new();
    let env = &setup.env;
    setup.pause(PauseScope::Wallet);
    setup.pause(PauseScope::Version);
    let next_wasm_hash = env.upload_at(BytesN::from_array(env, &[5; 32]), SmartAccount);
    let expected_pause_nonce = pause_nonce(&setup);
    let before = wallet_state(&setup);
    let steps = [
        unpause_step(&setup, expected_pause_nonce),
        upgrade_step(&setup, &next_wasm_hash),
        migrate_step(&setup),
    ];

    run_multicall(&setup, &setup.owner, Cosignature::Attached, &steps).unwrap();

    let expected = WalletState {
        unpause_nonce: expected_pause_nonce,
        wasm_hash: next_wasm_hash,
        ..before
    };
    assert_eq!(wallet_state(&setup), expected);
    // The version pause on the earlier hash no longer covers the wallet.
    let alone = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(alone, None, "owner on the next code");
}

/// Pins the order: under a version pause alone, the upgrade already ends the
/// pause, so an `unpause` after it fails.
#[test]
fn test_upgrade_before_unpause_reverts_the_multicall() {
    let setup = Setup::new();
    let env = &setup.env;
    setup.pause(PauseScope::Version);
    let next_wasm_hash = env.upload_at(BytesN::from_array(env, &[5; 32]), SmartAccount);
    let before = wallet_state(&setup);
    let steps = [
        upgrade_step(&setup, &next_wasm_hash),
        migrate_step(&setup),
        unpause_step(&setup, pause_nonce(&setup)),
    ];

    let result = run_multicall(&setup, &setup.owner, Cosignature::Attached, &steps);

    assert_outcome(result, Some(WALLET_NOT_PAUSED), "unpause after upgrade");
    assert_eq!(wallet_state(&setup), before);
}

#[test]
fn test_revokes_only_multicall_leaves_the_wallet_paused() {
    let setup = Setup::new();
    let allowance = OpenAllowance::give(&setup);
    setup.pause(PauseScope::Wallet);
    let steps = [allowance.revoke_step(&setup)];

    run_multicall(&setup, &setup.owner, Cosignature::Attached, &steps).unwrap();

    assert_eq!(allowance.amount(&setup), 0);
    let alone = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(alone, Some(WALLET_PAUSED), "after the revokes");
}

#[test]
fn test_failing_call_reverts_the_rotation_and_the_unpause() {
    let setup = Setup::new();
    setup.pause(PauseScope::Wallet);
    let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let new_signers = vec![&setup.env, new_admin.into_signer(&setup.env)];
    let expected_pause_nonce = pause_nonce(&setup);
    let before = wallet_state(&setup);
    let steps = [
        rotate_signers_step(&setup, &new_signers),
        unpause_step(&setup, expected_pause_nonce),
        // Fails: the call before it already unpaused the wallet.
        unpause_step(&setup, expected_pause_nonce),
    ];

    let result = run_multicall(&setup, &setup.owner, Cosignature::Attached, &steps);

    assert_outcome(result, Some(WALLET_NOT_PAUSED), "second unpause");
    assert_eq!(wallet_state(&setup), before);
    let alone = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(alone, Some(WALLET_PAUSED), "after the reverted multicall");
}

#[test]
fn test_multicall_without_the_cosignature_fails_at_the_root() {
    let setup = Setup::new();
    let allowance = OpenAllowance::give(&setup);
    setup.pause(PauseScope::Wallet);
    let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let new_signers = vec![&setup.env, new_admin.into_signer(&setup.env)];
    let before = wallet_state(&setup);
    let steps = [
        allowance.revoke_step(&setup),
        rotate_signers_step(&setup, &new_signers),
        unpause_step(&setup, pause_nonce(&setup)),
    ];

    let result = run_multicall(&setup, &setup.owner, Cosignature::Missing, &steps);

    assert_outcome(result, Some(WALLET_PAUSED), "no co-signature");
    assert_eq!(wallet_state(&setup), before);
    assert_eq!(allowance.amount(&setup), ALLOWANCE);
}

// ============================================================================
// Pinned risks: expected behavior that the signing service must account for
// ============================================================================

/// Why the signing service refuses `allow_failure: true`: the rotation fails,
/// and the wallet is unpaused with its earlier signers.
#[test]
fn test_allow_failure_on_a_failing_rotation_still_runs_the_unpause() {
    let setup = Setup::new();
    setup.pause(PauseScope::Wallet);
    let standard = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    let no_admin = vec![&setup.env, standard.into_signer(&setup.env)];
    let steps = [
        rotate_signers_step(&setup, &no_admin).allowed_to_fail(),
        unpause_step(&setup, pause_nonce(&setup)),
    ];

    run_multicall(&setup, &setup.owner, Cosignature::Attached, &steps).unwrap();

    assert_eq!(wallet_state(&setup).signer_generation, 0);
    let by_owner = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(by_owner, None, "earlier admin, unpaused and not rotated");
}

/// Why every later version keeps `signer_storage_key`, and why the signing
/// service co-signs only listed Wasm hashes: version 3 code reads the plain
/// `SignerKey`, so a blocked generation 0 signer is valid again on it.
#[test]
fn test_upgrade_to_v3_code_makes_a_blocked_signer_valid_again() {
    let setup = Setup::new();
    let env = &setup.env;
    let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let new_signers = vec![env, new_admin.into_signer(env)];
    rotate_signers(&setup, &setup.owner, Cosignature::Missing, &new_signers).unwrap();
    let blocked = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(blocked, Some(SIGNER_NOT_FOUND), "owner on version 4 code");
    let v3_wasm_hash = env.deployer().upload_contract_wasm(v3::WASM);
    let upgrade_args = std::vec![to_sc_val(env, v3_wasm_hash.clone())];
    let upgrade = contract_invocation(&setup.wallet, "upgrade", upgrade_args);

    authorized(&setup, &new_admin, Cosignature::Missing, upgrade, || {
        env.invoke_contract::<()>(
            &setup.wallet,
            &Symbol::new(env, "upgrade"),
            (v3_wasm_hash.clone(),).into_val(env),
        )
    })
    .unwrap();

    let by_owner = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(by_owner, None, "owner on version 3 code");
}

/// `unpause_self` asks for the wallet's authorization only. Version 3 code has no
/// pause check, so its wallet ends a pause for itself with no co-signature, and
/// the migration to version 4 does not bring the pause back.
#[test]
fn test_v3_wallet_that_called_unpause_self_is_not_paused_after_it_migrates() {
    let setup = Setup::build(register_registry, |env, owner, _| {
        LegacyWasm::V3.deploy(env, owner)
    });
    let env = &setup.env;
    setup.pause(PauseScope::Global);
    let registry = PausableRegistryClient::new(env, &setup.registry);
    let project_key_hash = setup.config.project_key_hash.clone();
    let expected_pause_nonce = pause_nonce(&setup);
    let args = std::vec![
        to_sc_val(env, setup.wallet.clone()),
        to_sc_val(env, project_key_hash.clone()),
        to_sc_val(env, expected_pause_nonce),
    ];
    let invocation = contract_invocation(&setup.registry, "unpause_self", args);

    authorized(
        &setup,
        &setup.owner,
        Cosignature::Missing,
        invocation,
        || registry.unpause_self(&setup.wallet, &project_key_hash, &expected_pause_nonce),
    )
    .unwrap();
    upgrade_to_v4(env, &setup.wallet);
    migrate(
        env,
        &setup.wallet,
        MigrationData::V3ToV4(setup.config.clone()),
    )
    .unwrap();

    let alone = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(alone, None, "version 4 wallet under the global pause");
    setup.pause(PauseScope::Global);
    let after_later_pause = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(after_later_pause, Some(WALLET_PAUSED), "later pause");
}

/// The wallet's auth check reads the registry, so the registry cannot be the
/// contract that asks a version 4 wallet for its authorization at the root.
#[test]
fn test_unpause_self_called_directly_for_a_v4_wallet_is_refused_as_reentry() {
    let setup = Setup::new();
    let env = &setup.env;
    setup.pause(PauseScope::Global);
    let registry = PausableRegistryClient::new(env, &setup.registry);
    let project_key_hash = setup.config.project_key_hash.clone();
    let expected_pause_nonce = pause_nonce(&setup);
    let args = std::vec![
        to_sc_val(env, setup.wallet.clone()),
        to_sc_val(env, project_key_hash.clone()),
        to_sc_val(env, expected_pause_nonce),
    ];
    let invocation = contract_invocation(&setup.registry, "unpause_self", args);
    let before = wallet_state(&setup);

    let result = authorized(
        &setup,
        &setup.owner,
        Cosignature::Attached,
        invocation,
        || registry.unpause_self(&setup.wallet, &project_key_hash, &expected_pause_nonce),
    );

    assert_outcome(
        result,
        Some("Contract re-entry is not allowed"),
        "direct call",
    );
    assert_eq!(wallet_state(&setup), before);
}
