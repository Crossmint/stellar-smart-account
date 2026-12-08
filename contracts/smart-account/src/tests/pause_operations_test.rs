//! A paused version 4 wallet needs the pauser's co-signature for every kind of
//! operation, a wallet with no pause config never does, and every row of the
//! state table in `docs/kill-switch-interface.md` holds.

extern crate std;

use std::boxed::Box;
use std::string::String;

use smart_account_interfaces::{Ed25519Signer, PauseConfig, Signer, SignerRole};
use soroban_sdk::{
    testutils::{Address as _, BytesN as _, MockAuth, MockAuthInvoke},
    token::TokenClient,
    vec, Address, BytesN, IntoVal, Map, Val, Vec,
};

use crate::{
    auth::proof::SignatureProofs,
    migration::MigrationData,
    tests::{
        pause_harness::{
            assert_passes, assert_refused, native_and_wasm_tests, signer_key, Call, Code, Fixture,
            Scope, BAD_ML_DSA_SIGNATURE, WALLET_PAUSED,
        },
        pause_test::{BreakableRegistry, BreakableRegistryClient, LegacyWasm},
        plugin_test::DummyPlugin,
        test_utils::{
            delegate, register_pauser_account, signature_proofs, to_sc_val, Ed25519TestSigner,
            MlDsa65TestSigner, TestSignerTrait,
        },
    },
};
use smart_account_interfaces::PausableRegistryClient;

native_and_wasm_tests!(
    paused_wallet_needs_the_cosignature_for_every_operation,
    unpaused_wallet_needs_no_cosignature_for_any_operation,
    wallet_without_pause_config_is_never_affected,
    state_no_pause_config_passes_without_asking_the_registry,
    pause_config_adds_the_registry_reads_and_a_pause_adds_the_pauser_reads,
    state_registry_answers_none_passes_without_cosignature,
    state_paused_without_the_pauser_delegate_is_refused,
    state_paused_with_the_pauser_delegate_runs_the_pauser_check,
    state_failing_registry_call_fails_the_operation,
    known_limit_allowance_given_before_the_pause_still_spends,
);

#[derive(Clone, Copy, Debug)]
enum Operation {
    Transfer,
    AddSigner,
    UpdateSigner,
    RevokeSigner,
    InstallPlugin,
    UninstallPlugin,
    Upgrade,
    Migrate,
}

const OPERATIONS: [Operation; 8] = [
    Operation::Transfer,
    Operation::AddSigner,
    Operation::UpdateSigner,
    Operation::RevokeSigner,
    Operation::InstallPlugin,
    Operation::UninstallPlugin,
    Operation::Upgrade,
    Operation::Migrate,
];

/// Tells whether an operation changed the ledger.
type Effect = Box<dyn Fn(&Fixture) -> bool>;

/// A wallet that is ready for one operation.
struct Prepared {
    fixture: Fixture,
    wallet: Address,
    admin: Ed25519TestSigner,
    call: Call,
    took_effect: Effect,
}

/// The wallet has an admin, a standard signer and one installed plugin. With
/// `Operation::Migrate` it has already run `upgrade`.
fn prepare(code: Code, operation: Operation, with_pause_config: bool) -> Prepared {
    let fixture = Fixture::new(code);
    let env = fixture.env.clone();
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let standard = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    let standard_key = signer_key(&env, &standard);
    let installed_plugin = env.register(DummyPlugin, ());
    let wallet = fixture.create_wallet(
        vec![&env, admin.into_signer(&env), standard.into_signer(&env)],
        vec![&env, installed_plugin.clone()],
        with_pause_config.then(|| fixture.config()),
    );
    let on_wallet = |function: &'static str, args: Vec<Val>| Call {
        contract: wallet.clone(),
        function,
        args,
    };
    let account = wallet.clone();
    let (call, took_effect): (Call, Effect) = match operation {
        Operation::Transfer => {
            let recipient = Address::generate(&env);
            let call = fixture.transfer(&wallet, &recipient, 10);
            (call, Box::new(move |f| f.balance(&recipient) == 10))
        }
        Operation::AddSigner => {
            let added = Ed25519TestSigner::generate(SignerRole::Admin);
            let key = signer_key(&env, &added);
            let call = on_wallet("add_signer", (added.into_signer(&env),).into_val(&env));
            (call, Box::new(move |f| f.client(&account).has_signer(&key)))
        }
        Operation::UpdateSigner => {
            let updated = Signer::Ed25519(
                Ed25519Signer::new(standard.public_key(&env)),
                SignerRole::Standard(None, u64::MAX),
            );
            let call = on_wallet("update_signer", (updated.clone(),).into_val(&env));
            let stored = move |f: &Fixture| f.client(&account).get_signer(&standard_key);
            (call, Box::new(move |f| stored(f) == updated))
        }
        Operation::RevokeSigner => {
            let call = on_wallet("revoke_signer", (standard_key.clone(),).into_val(&env));
            let has_signer = move |f: &Fixture| f.client(&account).has_signer(&standard_key);
            (call, Box::new(move |f| !has_signer(f)))
        }
        Operation::InstallPlugin => {
            let plugin = env.register(DummyPlugin, ());
            let call = on_wallet("install_plugin", (plugin.clone(),).into_val(&env));
            let installed = move |f: &Fixture| f.client(&account).is_plugin_installed(&plugin);
            (call, Box::new(installed))
        }
        Operation::UninstallPlugin => {
            let call = on_wallet(
                "uninstall_plugin",
                (installed_plugin.clone(),).into_val(&env),
            );
            let installed =
                move |f: &Fixture| f.client(&account).is_plugin_installed(&installed_plugin);
            (call, Box::new(move |f| !installed(f)))
        }
        Operation::Upgrade => {
            let call = on_wallet("upgrade", (fixture.v4_hash.clone(),).into_val(&env));
            (call, Box::new(move |f| f.migration_pending(&account)))
        }
        Operation::Migrate => {
            fixture.upgrade(&wallet);
            let call = on_wallet("migrate", (MigrationData::None,).into_val(&env));
            (call, Box::new(move |f| !f.migration_pending(&account)))
        }
    };
    Prepared {
        fixture,
        wallet,
        admin,
        call,
        took_effect,
    }
}

fn paused_wallet_needs_the_cosignature_for_every_operation(code: Code) {
    for operation in OPERATIONS {
        let prepared = prepare(code, operation, true);
        let Prepared {
            fixture, wallet, ..
        } = &prepared;
        fixture.set_flag(Scope::Wallet, wallet, true);

        let alone = fixture.call(wallet, &prepared.admin, &prepared.call, false);

        assert_refused(alone, WALLET_PAUSED, operation);
        assert!(!(prepared.took_effect)(fixture), "{operation:?} refused");

        let cosigned = fixture.call(wallet, &prepared.admin, &prepared.call, true);

        assert_passes(cosigned, operation);
        assert!((prepared.took_effect)(fixture), "{operation:?} co-signed");
    }
}

fn unpaused_wallet_needs_no_cosignature_for_any_operation(code: Code) {
    for operation in OPERATIONS {
        let prepared = prepare(code, operation, true);
        let Prepared {
            fixture, wallet, ..
        } = &prepared;

        let alone = fixture.call(wallet, &prepared.admin, &prepared.call, false);

        assert_passes(alone, operation);
        assert!((prepared.took_effect)(fixture), "{operation:?}");
    }
}

fn wallet_without_pause_config_is_never_affected(code: Code) {
    for operation in OPERATIONS {
        let prepared = prepare(code, operation, false);
        let Prepared {
            fixture, wallet, ..
        } = &prepared;
        for scope in [Scope::Global, Scope::Project, Scope::Wallet] {
            fixture.set_flag(scope, wallet, true);
        }

        let alone = fixture.call(wallet, &prepared.admin, &prepared.call, false);

        assert_passes(alone, operation);
        assert!((prepared.took_effect)(fixture), "{operation:?}");
        assert_eq!(fixture.client(wallet).get_pause_config(), None);
    }
}

// ============================================================================
// The state table of the interface note, one test for each row
// ============================================================================

#[derive(Clone, Copy, Debug)]
enum NoConfig {
    CreatedWithNone,
    BetweenUpgradeAndMigrate(LegacyWasm),
}

fn state_no_pause_config_passes_without_asking_the_registry(code: Code) {
    let cases = [
        NoConfig::CreatedWithNone,
        NoConfig::BetweenUpgradeAndMigrate(LegacyWasm::V2),
        NoConfig::BetweenUpgradeAndMigrate(LegacyWasm::V3),
    ];
    for case in cases {
        let fixture = Fixture::new(code);
        let env = &fixture.env;
        let admin = Ed25519TestSigner::generate(SignerRole::Admin);
        let wallet = match case {
            NoConfig::CreatedWithNone => {
                fixture.create_wallet(vec![env, admin.into_signer(env)], Vec::new(env), None)
            }
            NoConfig::BetweenUpgradeAndMigrate(legacy) => {
                let wallet = legacy.deploy(env, &admin);
                fixture.fund(&wallet);
                fixture.upgrade(&wallet);
                wallet
            }
        };
        for scope in [Scope::Global, Scope::Project, Scope::Wallet] {
            fixture.set_flag(scope, &wallet, true);
        }
        let recipient = Address::generate(env);
        let transfer = fixture.transfer(&wallet, &recipient, 10);

        let alone = fixture.call(&wallet, &admin, &transfer, false);

        assert_passes(alone, case);
        assert_eq!(fixture.balance(&recipient), 10, "{case:?}");
        assert_eq!(fixture.client(&wallet).get_pause_config(), None, "{case:?}");
    }
}

/// The "Simulation" table of the interface note: a pause config adds five read
/// entries to a transfer (the registry instance, its code and the three flags),
/// and a pause adds four more (the pauser account's instance, code, signer and
/// admin count). A wallet with no pause config reads none of them.
fn pause_config_adds_the_registry_reads_and_a_pause_adds_the_pauser_reads(code: Code) {
    let fixture = Fixture::new(code);
    let env = &fixture.env;
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let without_config =
        fixture.create_wallet(vec![env, admin.into_signer(env)], Vec::new(env), None);
    let with_config = fixture.wallet(&admin);
    let read_entries = |wallet: &Address, cosigned: bool| {
        let transfer = fixture.transfer(wallet, &Address::generate(env), 10);
        fixture.call(wallet, &admin, &transfer, cosigned).unwrap();
        env.cost_estimate().resources().memory_read_entries
    };

    let plain = read_entries(&without_config, false);
    let checked = read_entries(&with_config, false);
    fixture.set_flag(Scope::Wallet, &with_config, true);
    let cosigned = read_entries(&with_config, true);

    assert_eq!((checked - plain, cosigned - checked), (5, 4));
}

#[derive(Clone, Copy, Debug)]
enum NotApplicable {
    NoFlag,
    OtherWalletPaused,
    OtherProjectPaused,
    GlobalPauseAndReleased,
}

fn state_registry_answers_none_passes_without_cosignature(code: Code) {
    let cases = [
        NotApplicable::NoFlag,
        NotApplicable::OtherWalletPaused,
        NotApplicable::OtherProjectPaused,
        NotApplicable::GlobalPauseAndReleased,
    ];
    for case in cases {
        let fixture = Fixture::new(code);
        let env = &fixture.env;
        let admin = Ed25519TestSigner::generate(SignerRole::Admin);
        let wallet = fixture.wallet(&admin);
        match case {
            NotApplicable::NoFlag => {}
            NotApplicable::OtherWalletPaused => {
                fixture.set_flag(Scope::Wallet, &Address::generate(env), true)
            }
            NotApplicable::OtherProjectPaused => {
                env.mock_all_auths();
                PausableRegistryClient::new(env, &fixture.registry)
                    .set_project_pause(&BytesN::random(env), &true);
            }
            NotApplicable::GlobalPauseAndReleased => {
                fixture.set_flag(Scope::Global, &wallet, true);
                fixture.set_flag(Scope::Release, &wallet, true);
            }
        }
        let recipient = Address::generate(env);
        let transfer = fixture.transfer(&wallet, &recipient, 10);

        let alone = fixture.call(&wallet, &admin, &transfer, false);

        assert_passes(alone, case);
        assert_eq!(fixture.balance(&recipient), 10, "{case:?}");
    }
}

#[derive(Clone, Copy, Debug)]
enum Attached {
    NoDelegates,
    EmptyDelegateList,
    AnotherAccount,
    Pauser,
    PauserSignedByAnotherKey,
    PauserWithoutProofs,
    PauserOverAnotherPayload,
}

/// Transfers 10 tokens from a wallet paused by `scope`, signed by its admin,
/// with `attached` as the delegates of the auth entry.
fn paused_transfer(code: Code, scope: Scope, attached: Attached) -> (Result<(), String>, i128) {
    let fixture = Fixture::new(code);
    let env = &fixture.env;
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let wallet = fixture.wallet(&admin);
    fixture.set_flag(scope, &wallet, true);
    let recipient = Address::generate(env);
    let transfer = fixture.transfer(&wallet, &recipient, 10);
    let other_key = MlDsa65TestSigner::generate(SignerRole::Admin);
    let ml_dsa_proofs = |key: &MlDsa65TestSigner, payload: &BytesN<32>| {
        signature_proofs(env, [key.sign(env, payload)])
    };

    let result = match attached {
        Attached::NoDelegates => fixture.call(&wallet, &admin, &transfer, false),
        _ => fixture.call_with_delegates(&wallet, &admin, &transfer, |_, payload| match attached {
            Attached::NoDelegates | Attached::EmptyDelegateList => std::vec![],
            Attached::AnotherAccount => {
                let other_account = register_pauser_account(env, &other_key);
                std::vec![delegate(&other_account, ml_dsa_proofs(&other_key, payload))]
            }
            Attached::Pauser => std::vec![fixture.cosignature(payload)],
            Attached::PauserSignedByAnotherKey => {
                std::vec![delegate(
                    &fixture.pauser,
                    ml_dsa_proofs(&other_key, payload)
                )]
            }
            Attached::PauserWithoutProofs => {
                let no_proofs = to_sc_val(env, SignatureProofs(Map::new(env)));
                std::vec![delegate(&fixture.pauser, no_proofs)]
            }
            Attached::PauserOverAnotherPayload => {
                std::vec![fixture.cosignature(&BytesN::random(env))]
            }
        }),
    };
    (result, fixture.balance(&recipient))
}

fn state_paused_without_the_pauser_delegate_is_refused(code: Code) {
    let delegates = [
        Attached::NoDelegates,
        Attached::EmptyDelegateList,
        Attached::AnotherAccount,
    ];
    for scope in [Scope::Global, Scope::Project, Scope::Wallet] {
        for attached in delegates {
            let (result, received) = paused_transfer(code, scope, attached);

            assert_refused(result, WALLET_PAUSED, (scope, attached));
            assert_eq!(received, 0, "{scope:?} {attached:?}");
        }
    }
}

fn state_paused_with_the_pauser_delegate_runs_the_pauser_check(code: Code) {
    // The pauser account is a version 3 wallet: #22 is its `SignerNotFound`
    // and #43 its `NoProofsInAuthEntry`.
    let cases = [
        (Attached::Pauser, None),
        (
            Attached::PauserSignedByAnotherKey,
            Some("Error(Contract, #22)"),
        ),
        (Attached::PauserWithoutProofs, Some("Error(Contract, #43)")),
        (
            Attached::PauserOverAnotherPayload,
            Some(BAD_ML_DSA_SIGNATURE),
        ),
    ];
    for scope in [Scope::Global, Scope::Project, Scope::Wallet] {
        for (attached, error) in cases {
            let (result, received) = paused_transfer(code, scope, attached);

            match error {
                None => {
                    assert_passes(result, (scope, attached));
                    assert_eq!(received, 10, "{scope:?} {attached:?}");
                }
                Some(fragment) => {
                    assert_refused(result, fragment, (scope, attached));
                    assert_eq!(received, 0, "{scope:?} {attached:?}");
                }
            }
        }
    }
}

fn state_failing_registry_call_fails_the_operation(code: Code) {
    for cosigned in [false, true] {
        let fixture = Fixture::new(code);
        let env = &fixture.env;
        let admin = Ed25519TestSigner::generate(SignerRole::Admin);
        let registry = env.register(BreakableRegistry, ());
        let config = PauseConfig {
            registry: registry.clone(),
            project_key: fixture.project_key.clone(),
        };
        let wallet = fixture.create_wallet(
            vec![env, admin.into_signer(env)],
            Vec::new(env),
            Some(config),
        );
        BreakableRegistryClient::new(env, &registry).break_registry();
        let recipient = Address::generate(env);
        let transfer = fixture.transfer(&wallet, &recipient, 10);

        let result = fixture.call(&wallet, &admin, &transfer, cosigned);

        // The host's message names the call that failed inside `__check_auth`.
        assert_refused(result, "required_cosigner", cosigned);
        assert_eq!(fixture.balance(&recipient), 0, "cosigned: {cosigned}");
    }
}

// ============================================================================
// Known limit
// ============================================================================

/// Known limit: the kill switch stops calls that need the wallet's approval.
/// `transfer_from` needs only the spender's approval, so an allowance that the
/// wallet gave before the pause can still be spent while the wallet is paused.
fn known_limit_allowance_given_before_the_pause_still_spends(code: Code) {
    let fixture = Fixture::new(code);
    let env = &fixture.env;
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let wallet = fixture.wallet(&admin);
    let (spender, recipient) = (Address::generate(env), Address::generate(env));
    let live_until = env.ledger().sequence() + 100;
    let approve = Call {
        contract: fixture.token.clone(),
        function: "approve",
        args: (wallet.clone(), spender.clone(), 100_i128, live_until).into_val(env),
    };
    fixture
        .call(&wallet, &admin, &approve, false)
        .expect("approve before the pause");
    fixture.set_flag(Scope::Wallet, &wallet, true);
    let direct = fixture.transfer(&wallet, &recipient, 10);
    assert_refused(
        fixture.call(&wallet, &admin, &direct, false),
        WALLET_PAUSED,
        "direct transfer",
    );

    let args: Vec<Val> =
        (spender.clone(), wallet.clone(), recipient.clone(), 100_i128).into_val(env);
    env.mock_auths(&[MockAuth {
        address: &spender,
        invoke: &MockAuthInvoke {
            contract: &fixture.token,
            fn_name: "transfer_from",
            args: args.clone(),
            sub_invokes: &[],
        },
    }]);
    TokenClient::new(env, &fixture.token).transfer_from(&spender, &wallet, &recipient, &100);

    assert_eq!(fixture.balance(&recipient), 100);
    assert_eq!(fixture.balance(&wallet), 900);
}
