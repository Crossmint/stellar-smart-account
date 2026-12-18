//! `recover`: the one call a paused wallet authorizes. It rotates the signers,
//! starts an upgrade, or both, and ends the pause in the same call.

extern crate std;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::string::{String, ToString};

use multicall::{Call, Multicall, MulticallClient};
use smart_account_interfaces::{
    PausableRegistryClient, PauseConfig, RecoveryOp, Signer, SignerKey, SignerRole,
    SmartAccountClient,
};
use soroban_sdk::{
    testutils::Address as _, vec, xdr::SorobanAuthorizedInvocation, Address, BytesN, Env, IntoVal,
    Symbol, Val, Vec,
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
        contract_invocation, delegate, protected_invocation, signature_proofs, to_sc_val,
        AuthRequest, Credentials, Ed25519TestSigner, MlDsa65TestSigner, ProtectedClient,
        TestSignerTrait,
    },
    tests::upgrade_test::v3,
};

const SIGNER_NOT_FOUND: &str = "Error(Contract, #22)";
const NO_ADMIN_IN_NEW_SIGNERS: &str = "Error(Contract, #61)";
const INSUFFICIENT_PERMISSIONS: &str = "Error(Contract, #60)";
const WALLET_NOT_PAUSED: &str = "Error(Contract, #123)";
const REENTRY: &str = "Contract re-entry is not allowed";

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

fn recover(
    setup: &Setup,
    signer: &impl TestSignerTrait,
    cosignature: Cosignature,
    op: &RecoveryOp,
) -> Result<(), String> {
    let args = std::vec![to_sc_val(&setup.env, op.clone())];
    let invocation = contract_invocation(&setup.wallet, "recover", args);
    authorized(setup, signer, cosignature, invocation, || {
        SmartAccountClient::new(&setup.env, &setup.wallet).recover(op)
    })
}

/// A paused wallet rotates to `new_signers` with the co-signature.
fn pause_and_rotate(setup: &Setup, signer: &impl TestSignerTrait, new_signers: &Vec<Signer>) {
    setup.pause(PauseScope::Wallet);
    let op = RecoveryOp::RotateSigners(new_signers.clone());
    recover(setup, signer, Cosignature::Attached, &op).unwrap();
}

/// A Wasm hash that runs the version 4 code and is not the wallet's own.
fn next_wasm_hash(env: &Env) -> BytesN<32> {
    env.upload_at(BytesN::from_array(env, &[5; 32]), SmartAccount)
}

fn add_signer(setup: &Setup, signer: &impl TestSignerTrait) {
    let env = &setup.env;
    let args = std::vec![to_sc_val(env, signer.into_signer(env))];
    let invocation = contract_invocation(&setup.wallet, "add_signer", args);
    authorized(
        setup,
        &setup.owner,
        Cosignature::Missing,
        invocation,
        || SmartAccountClient::new(env, &setup.wallet).add_signer(&signer.into_signer(env)),
    )
    .unwrap();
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
// RotateSigners
// ============================================================================

#[test]
fn test_rotation_blocks_every_earlier_signer_stores_the_new_ones_and_ends_the_pause() {
    let setup = Setup::new();
    let env = &setup.env;
    let earlier_standard = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    add_signer(&setup, &earlier_standard);
    let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let second_admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let new_standard = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    let new_signers = vec![
        env,
        new_admin.into_signer(env),
        second_admin.into_signer(env),
        new_standard.into_signer(env),
    ];

    pause_and_rotate(&setup, &setup.owner, &new_signers);

    let state = wallet_state(&setup);
    assert_eq!(
        (state.signer_generation, state.admin_count),
        (1, 2),
        "generation and admin count"
    );
    let wallet = SmartAccountClient::new(env, &setup.wallet);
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
    assert_outcome(by_new_admin, None, "new admin, with no co-signature");
    let by_new_standard = use_wallet(&setup, &new_standard, Cosignature::Missing);
    assert_outcome(by_new_standard, None, "new standard, with no co-signature");
}

#[test]
fn test_rotation_without_an_admin_changes_nothing_and_the_wallet_stays_paused() {
    let setup = Setup::new();
    let env = &setup.env;
    setup.pause(PauseScope::Wallet);
    let standard = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    let no_admin = vec![env, standard.into_signer(env)];
    let ops = [
        RecoveryOp::RotateSigners(no_admin.clone()),
        RecoveryOp::RotateSignersAndUpgrade(no_admin, next_wasm_hash(env)),
    ];
    let before = wallet_state(&setup);

    for op in ops {
        let result = recover(&setup, &setup.owner, Cosignature::Attached, &op);

        assert_outcome(result, Some(NO_ADMIN_IN_NEW_SIGNERS), &op);
        assert_eq!(wallet_state(&setup), before, "{op:?}");
        let alone = use_wallet(&setup, &setup.owner, Cosignature::Missing);
        assert_outcome(alone, Some(WALLET_PAUSED), &op);
    }
}

#[test]
fn test_second_rotation_blocks_the_signers_of_the_first() {
    let setup = Setup::new();
    let env = &setup.env;
    let first_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let second_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    pause_and_rotate(
        &setup,
        &setup.owner,
        &vec![env, first_admin.into_signer(env)],
    );

    pause_and_rotate(
        &setup,
        &first_admin,
        &vec![env, second_admin.into_signer(env)],
    );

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
    pause_and_rotate(
        &setup,
        &setup.owner,
        &vec![env, other_admin.into_signer(env)],
    );

    pause_and_rotate(
        &setup,
        &other_admin,
        &vec![env, setup.owner.into_signer(env)],
    );

    let by_owner = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(by_owner, None, "owner listed in the second rotation");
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

        pause_and_rotate(&setup, &setup.owner, &new_signers);

        assert_eq!(wallet.get_signer_generation(), 1, "{legacy:?}");
        let after_rotation = use_wallet(&setup, &setup.owner, Cosignature::Missing);
        assert_outcome(after_rotation, Some(SIGNER_NOT_FOUND), legacy);
        let by_new_admin = use_wallet(&setup, &new_admin, Cosignature::Missing);
        assert_outcome(by_new_admin, None, legacy);
    }
}

// ============================================================================
// The three shapes
// ============================================================================

/// Each row: the shape, then whether it rotates the signers and whether it
/// changes the Wasm hash.
#[test]
fn test_each_shape_does_its_part_and_ends_the_pause() {
    let scopes = [PauseScope::Global, PauseScope::Project, PauseScope::Wallet];
    type Shape = fn(Vec<Signer>, BytesN<32>) -> RecoveryOp;
    let shapes: [(Shape, bool, bool); 3] = [
        (|signers, _| RecoveryOp::RotateSigners(signers), true, false),
        (|_, wasm_hash| RecoveryOp::Upgrade(wasm_hash), false, true),
        (RecoveryOp::RotateSignersAndUpgrade, true, true),
    ];
    for scope in scopes {
        for (shape, rotates, upgrades) in shapes {
            let setup = Setup::new();
            let env = &setup.env;
            setup.pause(scope);
            let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
            let wasm_hash = next_wasm_hash(env);
            let op = shape(vec![env, new_admin.into_signer(env)], wasm_hash.clone());
            let case = std::format!("{op:?} under {scope:?}");
            let before = wallet_state(&setup);

            recover(&setup, &setup.owner, Cosignature::Attached, &op).unwrap();

            let expected = WalletState {
                signer_generation: u32::from(rotates),
                owner_is_stored: !rotates,
                wasm_hash: if upgrades {
                    wasm_hash
                } else {
                    before.wasm_hash.clone()
                },
                unpause_nonce: pause_nonce(&setup),
                ..before
            };
            assert_eq!(wallet_state(&setup), expected, "{case}");
            let by_new_admin = use_wallet(&setup, &new_admin, Cosignature::Missing);
            let by_owner = use_wallet(&setup, &setup.owner, Cosignature::Missing);
            if rotates {
                assert_outcome(by_new_admin, None, &case);
                assert_outcome(by_owner, Some(SIGNER_NOT_FOUND), &case);
            } else {
                assert_outcome(by_new_admin, Some(SIGNER_NOT_FOUND), &case);
                assert_outcome(by_owner, None, &case);
            }
        }
    }
}

/// `recover` starts the upgrade, and `migrate` completes it as a normal call:
/// the pause has ended, so it needs no co-signature.
#[test]
fn test_migrate_completes_the_upgrade_of_a_recovery_with_no_cosignature() {
    let setup = Setup::new();
    let env = &setup.env;
    setup.pause(PauseScope::Wallet);
    let op = RecoveryOp::Upgrade(next_wasm_hash(env));
    recover(&setup, &setup.owner, Cosignature::Attached, &op).unwrap();
    let args = std::vec![to_sc_val(env, MigrationData::None)];
    let invocation = contract_invocation(&setup.wallet, "migrate", args);

    let result = authorized(
        &setup,
        &setup.owner,
        Cosignature::Missing,
        invocation,
        || {
            env.invoke_contract::<()>(
                &setup.wallet,
                &Symbol::new(env, "migrate"),
                (MigrationData::None,).into_val(env),
            )
        },
    );

    assert_outcome(result, None, "migrate after recover");
}

#[test]
fn test_later_pause_covers_a_recovered_wallet_again() {
    let scopes = [PauseScope::Global, PauseScope::Project, PauseScope::Wallet];
    for scope in scopes {
        let setup = Setup::new();
        let env = &setup.env;
        setup.pause(scope);
        let op = RecoveryOp::RotateSigners(vec![env, setup.owner.into_signer(env)]);
        recover(&setup, &setup.owner, Cosignature::Attached, &op).unwrap();
        let alone = use_wallet(&setup, &setup.owner, Cosignature::Missing);
        assert_outcome(alone, None, scope);

        setup.pause(scope);

        let after_later_pause = use_wallet(&setup, &setup.owner, Cosignature::Missing);
        assert_outcome(after_later_pause, Some(WALLET_PAUSED), scope);
    }
}

#[test]
fn test_recovery_of_one_wallet_leaves_the_project_paused_for_the_others() {
    let setup = Setup::new();
    let env = &setup.env;
    let other_owner = Ed25519TestSigner::generate(SignerRole::Admin);
    let other_wallet = register_wallet(env, &other_owner, Some(setup.config.clone()));
    setup.pause(PauseScope::Project);
    let op = RecoveryOp::RotateSigners(vec![env, setup.owner.into_signer(env)]);

    recover(&setup, &setup.owner, Cosignature::Attached, &op).unwrap();

    let recovered_wallet = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(recovered_wallet, None, "wallet that recovered");
    let other = use_wallet_at(&setup, &other_wallet, &other_owner, Cosignature::Missing);
    assert_outcome(other, Some(WALLET_PAUSED), "other wallet of the project");
}

/// The signatures cover no pause nonce. A pause of another wallet does not fail
/// the recovery, and a pause of this wallet that lands before it is ended too.
#[test]
fn test_recovery_ends_every_pause_that_covers_the_wallet_when_it_lands() {
    let setup = Setup::new();
    let env = &setup.env;
    setup.pause(PauseScope::Wallet);
    let other_wallet = Address::generate(env);
    env.mock_all_auths();
    PausableRegistryClient::new(env, &setup.registry)
        .pause(&smart_account_interfaces::PauseScope::Wallet(other_wallet));
    setup.pause(PauseScope::Global);
    let op = RecoveryOp::RotateSigners(vec![env, setup.owner.into_signer(env)]);

    recover(&setup, &setup.owner, Cosignature::Attached, &op).unwrap();

    assert_eq!(wallet_state(&setup).unpause_nonce, 3);
    let alone = use_wallet(&setup, &setup.owner, Cosignature::Missing);
    assert_outcome(alone, None, "after three pauses");
}

// ============================================================================
// Version pause: a flag on the code, which no unpause nonce ends
// ============================================================================

/// Each row: the pauses, the shape, and whether the wallet is still paused after.
#[test]
fn test_version_pause_ends_only_when_the_recovery_changes_the_code() {
    type Shape = fn(Vec<Signer>, BytesN<32>) -> RecoveryOp;
    let rotate: Shape = |signers, _| RecoveryOp::RotateSigners(signers);
    let upgrade: Shape = |_, wasm_hash| RecoveryOp::Upgrade(wasm_hash);
    let both: Shape = RecoveryOp::RotateSignersAndUpgrade;
    let cases: [(&[PauseScope], Shape, bool); 5] = [
        (&[PauseScope::Version], rotate, true),
        (&[PauseScope::Version], upgrade, false),
        (&[PauseScope::Version], both, false),
        (&[PauseScope::Wallet, PauseScope::Version], rotate, true),
        (&[PauseScope::Wallet, PauseScope::Version], both, false),
    ];
    for (scopes, shape, paused_after) in cases {
        let setup = Setup::new();
        let env = &setup.env;
        for scope in scopes {
            setup.pause(*scope);
        }
        let op = shape(vec![env, setup.owner.into_signer(env)], next_wasm_hash(env));
        let case = std::format!("{op:?} under {scopes:?}");

        recover(&setup, &setup.owner, Cosignature::Attached, &op).unwrap();

        let alone = use_wallet(&setup, &setup.owner, Cosignature::Missing);
        assert_outcome(alone, paused_after.then_some(WALLET_PAUSED), &case);
    }
}

// ============================================================================
// Who can call recover, and when
// ============================================================================

#[test]
fn test_recover_needs_a_paused_wallet_and_the_cosignature() {
    let cases = [
        (None, Cosignature::Missing, Some(WALLET_NOT_PAUSED)),
        (None, Cosignature::Attached, Some(WALLET_NOT_PAUSED)),
        (
            Some(PauseScope::Wallet),
            Cosignature::Missing,
            Some(WALLET_PAUSED),
        ),
        (Some(PauseScope::Wallet), Cosignature::Attached, None),
    ];
    for case in cases {
        let setup = Setup::new();
        let env = &setup.env;
        let (pause_scope, cosignature, expected_error) = case;
        if let Some(scope) = pause_scope {
            setup.pause(scope);
        }
        let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
        let op = RecoveryOp::RotateSigners(vec![env, new_admin.into_signer(env)]);
        let before = wallet_state(&setup);

        let result = recover(&setup, &setup.owner, cosignature, &op);

        let refused = expected_error.is_some();
        assert_outcome(result, expected_error, case);
        assert_eq!(wallet_state(&setup) == before, refused, "{case:?}");
    }
}

/// `recover` is a call on the wallet itself, so a Standard signer cannot
/// authorize it, with or without the co-signature.
#[test]
fn test_standard_signer_cannot_recover() {
    for cosignature in [Cosignature::Missing, Cosignature::Attached] {
        let setup = Setup::new();
        let env = &setup.env;
        let standard = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
        add_signer(&setup, &standard);
        setup.pause(PauseScope::Wallet);
        let taker = MlDsa65TestSigner::generate(SignerRole::Admin);
        let op = RecoveryOp::RotateSigners(vec![env, taker.into_signer(env)]);
        let before = wallet_state(&setup);

        let result = recover(&setup, &standard, cosignature, &op);

        assert_outcome(result, Some(INSUFFICIENT_PERMISSIONS), cosignature);
        assert_eq!(wallet_state(&setup), before, "{cosignature:?}");
    }
}

/// Without an auth entry of the wallet, nobody can call `recover`.
#[test]
fn test_recover_needs_the_wallet_authorization() {
    let setup = Setup::new();
    let env = &setup.env;
    setup.pause(PauseScope::Wallet);
    let stranger = MlDsa65TestSigner::generate(SignerRole::Admin);
    let op = RecoveryOp::RotateSigners(vec![env, stranger.into_signer(env)]);
    let before = wallet_state(&setup);
    env.set_auths(&[]);

    let result = SmartAccountClient::new(env, &setup.wallet).try_recover(&op);

    assert!(result.is_err(), "recover: {result:?}");
    assert_eq!(wallet_state(&setup), before);
}

// ============================================================================
// A paused wallet authorizes nothing but recover
// ============================================================================

/// One call that asks for the wallet's authorization.
struct Step {
    contract: Address,
    function: &'static str,
    args: Vec<Val>,
}

impl Step {
    fn invocation(&self, env: &Env) -> SorobanAuthorizedInvocation {
        let args = self.args.iter().map(|arg| to_sc_val(env, arg)).collect();
        contract_invocation(&self.contract, self.function, args)
    }
}

/// Calls `step` directly, with one auth entry of the wallet over it.
fn run_directly(
    setup: &Setup,
    signer: &impl TestSignerTrait,
    cosignature: Cosignature,
    step: &Step,
) -> Result<(), String> {
    let env = &setup.env;
    let invocation = step.invocation(env);
    authorized(setup, signer, cosignature, invocation, || {
        let function = Symbol::new(env, step.function);
        env.invoke_contract::<Val>(&step.contract, &function, step.args.clone());
    })
}

/// Runs `multicall.exec(wallet, [step])` with one auth entry of the wallet: the
/// root is `exec`, and the step is a sub-invocation of it.
fn run_in_multicall(
    setup: &Setup,
    signer: &impl TestSignerTrait,
    cosignature: Cosignature,
    step: &Step,
) -> Result<(), String> {
    let env = &setup.env;
    let multicall = env.register(Multicall, ());
    let calls = vec![
        env,
        Call {
            contract: step.contract.clone(),
            function: Symbol::new(env, step.function),
            args: step.args.clone(),
            allow_failure: false,
        },
    ];
    let exec_args = std::vec![
        to_sc_val(env, setup.wallet.clone()),
        to_sc_val(env, calls.clone())
    ];
    let mut invocation = contract_invocation(&multicall, "exec", exec_args);
    invocation.sub_invocations = std::vec![step.invocation(env)].try_into().unwrap();
    authorized(setup, signer, cosignature, invocation, || {
        MulticallClient::new(env, &multicall).exec(&setup.wallet, &calls);
    })
}

fn other_calls(setup: &Setup) -> [(&'static str, Step); 5] {
    let env = &setup.env;
    let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let step = |contract: &Address, function, args| Step {
        contract: contract.clone(),
        function,
        args,
    };
    [
        (
            "another contract",
            step(
                &setup.protected,
                "protected",
                (setup.wallet.clone(),).into_val(env),
            ),
        ),
        (
            "add_signer",
            step(
                &setup.wallet,
                "add_signer",
                (new_admin.into_signer(env),).into_val(env),
            ),
        ),
        (
            "upgrade",
            step(
                &setup.wallet,
                "upgrade",
                (next_wasm_hash(env),).into_val(env),
            ),
        ),
        (
            "migrate",
            step(
                &setup.wallet,
                "migrate",
                (MigrationData::None,).into_val(env),
            ),
        ),
        (
            "revoke_signer",
            step(
                &setup.wallet,
                "revoke_signer",
                (signer_key(env, &setup.owner),).into_val(env),
            ),
        ),
    ]
}

#[test]
fn test_paused_wallet_refuses_every_other_call_with_the_cosignature() {
    let setup = Setup::new();
    setup.pause(PauseScope::Wallet);
    let before = wallet_state(&setup);

    for (case, step) in other_calls(&setup) {
        let directly = run_directly(&setup, &setup.owner, Cosignature::Attached, &step);
        let in_multicall = run_in_multicall(&setup, &setup.owner, Cosignature::Attached, &step);

        assert_outcome(directly, Some(WALLET_PAUSED), case);
        assert_outcome(in_multicall, Some(WALLET_PAUSED), case);
        assert_eq!(wallet_state(&setup), before, "{case}");
    }
}

/// The auth entry of a multicall has two contexts, `exec` and `recover`, and a
/// paused wallet authorizes `recover` alone.
#[test]
fn test_recover_wrapped_in_a_multicall_is_refused() {
    let setup = Setup::new();
    let env = &setup.env;
    setup.pause(PauseScope::Wallet);
    let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let op = RecoveryOp::RotateSigners(vec![env, new_admin.into_signer(env)]);
    let step = Step {
        contract: setup.wallet.clone(),
        function: "recover",
        args: (op,).into_val(env),
    };
    let before = wallet_state(&setup);

    let result = run_in_multicall(&setup, &setup.owner, Cosignature::Attached, &step);

    assert_outcome(result, Some(WALLET_PAUSED), "recover in a multicall");
    assert_eq!(wallet_state(&setup), before);
}

/// `unpause_self` asks for the wallet's authorization. A paused version 4 wallet
/// gives it to no call tree, whoever signs: a direct call re-enters the registry
/// from the wallet's auth check, and a multicall is not `recover`.
#[test]
fn test_unpause_self_from_outside_the_wallet_is_refused() {
    for is_admin in [true, false] {
        let setup = Setup::new();
        let env = &setup.env;
        let standard = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
        add_signer(&setup, &standard);
        setup.pause(PauseScope::Global);
        let step = Step {
            contract: setup.registry.clone(),
            function: "unpause_self",
            args: (setup.wallet.clone(), setup.config.project_key_hash.clone()).into_val(env),
        };
        let before = wallet_state(&setup);
        let run = |in_multicall: bool| match (is_admin, in_multicall) {
            (true, false) => run_directly(&setup, &setup.owner, Cosignature::Attached, &step),
            (true, true) => run_in_multicall(&setup, &setup.owner, Cosignature::Attached, &step),
            (false, false) => run_directly(&setup, &standard, Cosignature::Attached, &step),
            (false, true) => run_in_multicall(&setup, &standard, Cosignature::Attached, &step),
        };

        let directly = run(false);
        let in_multicall = run(true);

        let case = if is_admin { "admin" } else { "standard signer" };
        assert_outcome(directly, Some(REENTRY), case);
        assert_outcome(in_multicall, Some(WALLET_PAUSED), case);
        assert_eq!(wallet_state(&setup), before, "{case}");
    }
}

// ============================================================================
// Pinned risks: expected behavior that the signing service must account for
// ============================================================================

/// Why every later version keeps `signer_storage_key`, and why the signing
/// service co-signs only listed Wasm hashes: version 3 code reads the plain
/// `SignerKey`, so a blocked generation 0 signer is valid again on it.
#[test]
fn test_upgrade_to_v3_code_makes_a_blocked_signer_valid_again() {
    let setup = Setup::new();
    let env = &setup.env;
    let new_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    pause_and_rotate(&setup, &setup.owner, &vec![env, new_admin.into_signer(env)]);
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
    let args = std::vec![
        to_sc_val(env, setup.wallet.clone()),
        to_sc_val(env, project_key_hash.clone()),
    ];
    let invocation = contract_invocation(&setup.registry, "unpause_self", args);

    authorized(
        &setup,
        &setup.owner,
        Cosignature::Missing,
        invocation,
        || registry.unpause_self(&setup.wallet, &project_key_hash),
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
