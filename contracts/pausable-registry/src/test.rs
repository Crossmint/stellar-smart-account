#![cfg(test)]

extern crate std;

use smart_account_interfaces::PausableRegistryClient;
use soroban_sdk::{
    map, symbol_short,
    testutils::{
        storage::{Instance as _, Persistent as _},
        Address as _, AuthorizedFunction, AuthorizedInvocation, BytesN as _, Events as _,
        Ledger as _, MockAuth, MockAuthInvoke,
    },
    vec,
    xdr::{ContractEvent, ScErrorCode, ScErrorType, ScVal},
    Address, BytesN, Env, Error, Event as _, IntoVal, Symbol, TryFromVal, Val, Vec,
};

use crate::{
    GlobalPauseSetEvent, PausableRegistry, ProjectPauseSetEvent, RegistryKey, WalletPauseSetEvent,
    WalletReleaseSetEvent, EXTEND_TO, TTL_THRESHOLD,
};

struct Setup {
    env: Env,
    owner: Address,
    registry: Address,
    wallet: Address,
    project_key: BytesN<32>,
}

impl Setup {
    fn new() -> Self {
        let env = Env::default();
        let owner = Address::generate(&env);
        let registry = env.register(PausableRegistry, (owner.clone(),));
        let wallet = Address::generate(&env);
        let project_key = BytesN::random(&env);
        Self {
            env,
            owner,
            registry,
            wallet,
            project_key,
        }
    }

    fn client(&self) -> PausableRegistryClient<'_> {
        PausableRegistryClient::new(&self.env, &self.registry)
    }

    fn set(&self, scope: Scope, value: bool) {
        self.env.mock_all_auths();
        let client = self.client();
        match scope {
            Scope::Global => client.set_global_pause(&value),
            Scope::Project => client.set_project_pause(&self.project_key, &value),
            Scope::Wallet => client.set_wallet_pause(&self.wallet, &value),
            Scope::Release => client.set_wallet_release(&self.wallet, &value),
        }
    }

    fn cosigner(&self) -> Option<Address> {
        self.client()
            .required_cosigner(&self.wallet, &self.project_key)
    }

    /// One write as (function name, arguments, event it emits).
    fn write(&self, scope: Scope, value: bool) -> (&'static str, Vec<Val>, ContractEvent) {
        let env = &self.env;
        let (wallet, project_key) = (self.wallet.clone(), self.project_key.clone());
        match scope {
            Scope::Global => (
                "set_global_pause",
                (value,).into_val(env),
                GlobalPauseSetEvent { paused: value }.to_xdr(env, &self.registry),
            ),
            Scope::Project => (
                "set_project_pause",
                (project_key.clone(), value).into_val(env),
                ProjectPauseSetEvent {
                    project_key,
                    paused: value,
                }
                .to_xdr(env, &self.registry),
            ),
            Scope::Wallet => (
                "set_wallet_pause",
                (wallet.clone(), value).into_val(env),
                WalletPauseSetEvent {
                    wallet,
                    paused: value,
                }
                .to_xdr(env, &self.registry),
            ),
            Scope::Release => (
                "set_wallet_release",
                (wallet.clone(), value).into_val(env),
                WalletReleaseSetEvent {
                    wallet,
                    released: value,
                }
                .to_xdr(env, &self.registry),
            ),
        }
    }

    /// Each write with `true` as (function name, arguments, event it emits).
    fn writes(&self) -> [(&'static str, Vec<Val>, ContractEvent); 4] {
        SCOPES.map(|scope| self.write(scope, true))
    }

    /// The flags as stored, in the order of `SCOPES`.
    fn stored_flags(&self) -> [bool; 4] {
        let env = &self.env;
        env.as_contract(&self.registry, || {
            let persistent = env.storage().persistent();
            [
                env.storage().instance().has(&RegistryKey::GlobalPause),
                persistent.has(&RegistryKey::ProjectPause(self.project_key.clone())),
                persistent.has(&RegistryKey::WalletPause(self.wallet.clone())),
                persistent.has(&RegistryKey::WalletRelease(self.wallet.clone())),
            ]
        })
    }
}

#[derive(Clone, Copy, Debug)]
enum Scope {
    Global,
    Project,
    Wallet,
    Release,
}

const SCOPES: [Scope; 4] = [Scope::Global, Scope::Project, Scope::Wallet, Scope::Release];

#[test]
fn test_required_cosigner_follows_flags() {
    // (global, project, wallet, released) -> paused
    let cases = [
        ((false, false, false, false), false),
        ((false, false, false, true), false),
        ((false, false, true, false), true),
        ((false, false, true, true), true),
        ((false, true, false, false), true),
        ((false, true, false, true), true),
        ((false, true, true, false), true),
        ((false, true, true, true), true),
        ((true, false, false, false), true),
        ((true, false, false, true), false),
        ((true, false, true, false), true),
        ((true, false, true, true), true),
        ((true, true, false, false), true),
        ((true, true, false, true), true),
        ((true, true, true, false), true),
        ((true, true, true, true), true),
    ];
    for ((global, project, wallet, released), paused) in cases {
        let setup = Setup::new();
        setup.set(Scope::Global, global);
        setup.set(Scope::Project, project);
        setup.set(Scope::Wallet, wallet);
        setup.set(Scope::Release, released);

        let expected = paused.then(|| setup.owner.clone());
        let flags = (global, project, wallet, released);
        assert_eq!(setup.cosigner(), expected, "{flags:?}");
    }
}

#[test]
fn test_flags_apply_only_to_their_wallet_and_project() {
    let setup = Setup::new();
    let client = setup.client();
    let other_wallet = Address::generate(&setup.env);
    let other_project = BytesN::random(&setup.env);

    setup.set(Scope::Wallet, true);
    assert_eq!(
        client.required_cosigner(&other_wallet, &setup.project_key),
        None
    );

    setup.set(Scope::Wallet, false);
    setup.set(Scope::Project, true);
    assert_eq!(
        client.required_cosigner(&setup.wallet, &other_project),
        None
    );

    setup.set(Scope::Project, false);
    setup.set(Scope::Global, true);
    setup.set(Scope::Release, true);
    assert_eq!(
        client.required_cosigner(&other_wallet, &setup.project_key),
        Some(setup.owner.clone())
    );
    assert_eq!(setup.cosigner(), None);
}

#[test]
fn test_clearing_a_flag_unpauses_and_writes_repeat() {
    for scope in [Scope::Global, Scope::Project, Scope::Wallet] {
        let setup = Setup::new();
        setup.set(scope, true);
        setup.set(scope, true);
        assert_eq!(setup.cosigner(), Some(setup.owner.clone()), "{scope:?}");

        setup.set(scope, false);
        setup.set(scope, false);
        assert_eq!(setup.cosigner(), None, "{scope:?}");
    }

    let setup = Setup::new();
    setup.set(Scope::Global, true);
    setup.set(Scope::Release, true);
    setup.set(Scope::Release, false);
    assert_eq!(setup.cosigner(), Some(setup.owner.clone()));
}

#[test]
fn test_writes_need_owner_approval() {
    let setup = Setup::new();
    let env = &setup.env;
    for (fn_name, args, _) in setup.writes() {
        let function = Symbol::new(env, fn_name);
        env.mock_all_auths();
        env.invoke_contract::<()>(&setup.registry, &function, args.clone());

        let invocation = AuthorizedInvocation {
            function: AuthorizedFunction::Contract((setup.registry.clone(), function, args)),
            sub_invocations: std::vec![],
        };
        assert_eq!(env.auths(), std::vec![(setup.owner.clone(), invocation)]);
    }
}

#[test]
fn test_writes_approved_by_another_address_fail() {
    let setup = Setup::new();
    let env = &setup.env;
    let stranger = Address::generate(env);
    for (fn_name, args, _) in setup.writes() {
        let function = Symbol::new(env, fn_name);
        env.mock_auths(&[MockAuth {
            address: &stranger,
            invoke: &MockAuthInvoke {
                contract: &setup.registry,
                fn_name,
                args: args.clone(),
                sub_invokes: &[],
            },
        }]);

        let result = env.try_invoke_contract::<(), Error>(&setup.registry, &function, args);

        // A `try_` call reports the host's "Unauthorized function call" as a context error.
        let refused = Error::from_type_and_code(ScErrorType::Context, ScErrorCode::InvalidAction);
        assert_eq!(result, Err(Ok(refused)), "{fn_name}");
    }
}

#[test]
fn test_writes_emit_events() {
    let setup = Setup::new();
    let env = &setup.env;
    for (fn_name, args, event) in setup.writes() {
        env.mock_all_auths();
        env.invoke_contract::<()>(&setup.registry, &Symbol::new(env, fn_name), args);

        assert_eq!(env.events().all(), std::vec![event], "{fn_name}");
    }
}

#[test]
fn test_writes_and_reads_extend_ttl() {
    let setup = Setup::new();
    let env = &setup.env;
    let flags = [
        RegistryKey::ProjectPause(setup.project_key.clone()),
        RegistryKey::WalletPause(setup.wallet.clone()),
        RegistryKey::WalletRelease(setup.wallet.clone()),
    ];
    let assert_ttl = |expected: u32| {
        env.as_contract(&setup.registry, || {
            assert_eq!(env.storage().instance().get_ttl(), expected);
            for flag in flags.iter() {
                assert_eq!(env.storage().persistent().get_ttl(flag), expected);
            }
        });
    };
    setup.set(Scope::Project, true);
    setup.set(Scope::Wallet, true);
    setup.set(Scope::Release, true);
    assert_ttl(EXTEND_TO);

    let elapsed = EXTEND_TO - TTL_THRESHOLD + 1;
    env.ledger()
        .with_mut(|ledger| ledger.sequence_number += elapsed);
    assert_ttl(EXTEND_TO - elapsed);

    setup.cosigner();
    assert_ttl(EXTEND_TO);
}

#[test]
fn test_required_cosigner_reads_same_entries_paused_or_not() {
    let read_entries = |scope: Option<Scope>| {
        let setup = Setup::new();
        if let Some(scope) = scope {
            setup.set(scope, true);
        }
        setup.cosigner();
        setup.env.cost_estimate().resources().memory_read_entries
    };

    let unpaused = read_entries(None);
    for scope in [Scope::Global, Scope::Project, Scope::Wallet, Scope::Release] {
        assert_eq!(read_entries(Some(scope)), unpaused, "{scope:?}");
    }
}

// ============================================================================
// Hardening: approval of every write, repeated writes, storage, events, TTL
// ============================================================================

#[derive(Clone, Copy, Debug)]
enum Caller {
    Nobody,
    Stranger,
    /// The wallet that the write is about.
    Wallet,
    /// The owner, who approved the same write with the opposite value.
    OwnerForOppositeValue,
}

#[test]
fn test_writes_without_owner_approval_fail_and_change_nothing() {
    let callers = [
        Caller::Nobody,
        Caller::Stranger,
        Caller::Wallet,
        Caller::OwnerForOppositeValue,
    ];
    for scope in SCOPES {
        for value in [true, false] {
            for caller in callers {
                let case = (scope, value, caller);
                let setup = Setup::new();
                let env = &setup.env;
                // A refused write must leave the opposite value in place.
                setup.set(scope, !value);
                let before = setup.stored_flags();
                let (fn_name, args, _) = setup.write(scope, value);
                let (_, opposite_args, _) = setup.write(scope, !value);
                let stranger = Address::generate(env);
                let approval = match caller {
                    Caller::Nobody => None,
                    Caller::Stranger => Some((&stranger, args.clone())),
                    Caller::Wallet => Some((&setup.wallet, args.clone())),
                    Caller::OwnerForOppositeValue => Some((&setup.owner, opposite_args)),
                };
                match approval {
                    None => env.mock_auths(&[]),
                    Some((address, approved_args)) => env.mock_auths(&[MockAuth {
                        address,
                        invoke: &MockAuthInvoke {
                            contract: &setup.registry,
                            fn_name,
                            args: approved_args,
                            sub_invokes: &[],
                        },
                    }]),
                }

                let function = Symbol::new(env, fn_name);
                let result = env.try_invoke_contract::<(), Error>(&setup.registry, &function, args);

                let refused =
                    Error::from_type_and_code(ScErrorType::Context, ScErrorCode::InvalidAction);
                assert_eq!(result, Err(Ok(refused)), "{case:?}");
                // `events().all()` holds the events of the last call only, so read it first.
                assert_eq!(env.events().all(), std::vec![], "{case:?}");
                assert_eq!(setup.stored_flags(), before, "{case:?}");
            }
        }
    }
}

#[test]
fn test_repeated_writes_keep_the_value_and_emit_an_event_each_time() {
    for (index, scope) in SCOPES.into_iter().enumerate() {
        let setup = Setup::new();
        // The first write clears a flag that was never set.
        for value in [false, true, true, false, false, true] {
            setup.set(scope, value);

            // `events().all()` holds the events of the last call only, so read it first.
            let emitted = setup.env.events().all();
            let (_, _, event) = setup.write(scope, value);
            assert_eq!(emitted, std::vec![event], "{scope:?} {value}");
            let mut expected = [false; 4];
            expected[index] = value;
            assert_eq!(setup.stored_flags(), expected, "{scope:?} {value}");
        }
    }
}

#[test]
fn test_flags_are_stored_as_the_interface_note_says() {
    let setup = Setup::new();
    let env = &setup.env;
    let persistent_keys = [
        RegistryKey::ProjectPause(setup.project_key.clone()),
        RegistryKey::WalletPause(setup.wallet.clone()),
        RegistryKey::WalletRelease(setup.wallet.clone()),
    ];
    for scope in SCOPES {
        setup.set(scope, true);
    }

    env.as_contract(&setup.registry, || {
        let instance = env.storage().instance();
        let owner: Option<Address> = instance.get(&RegistryKey::Owner);
        let global: Option<bool> = instance.get(&RegistryKey::GlobalPause);
        assert_eq!(owner, Some(setup.owner.clone()));
        assert_eq!(global, Some(true));
        for key in persistent_keys.iter() {
            let flag: Option<bool> = env.storage().persistent().get(key);
            assert_eq!(flag, Some(true));
        }
    });
    assert_eq!(setup.client().owner(), setup.owner);

    for scope in SCOPES {
        setup.set(scope, false);
    }

    env.as_contract(&setup.registry, || {
        assert!(!env.storage().instance().has(&RegistryKey::GlobalPause));
        for key in persistent_keys.iter() {
            assert!(!env.storage().persistent().has(key));
        }
    });
}

#[test]
fn test_keys_encode_as_a_vec_of_name_and_argument() {
    let setup = Setup::new();
    let env = &setup.env;
    let sc_val = |value: Val| ScVal::try_from_val(env, &value).unwrap();
    let symbol = |name: &str| sc_val(Symbol::new(env, name).to_val());
    let wallet = sc_val(setup.wallet.to_val());
    let project_key = sc_val(setup.project_key.to_val());
    let cases = [
        (RegistryKey::Owner, std::vec![symbol("Owner")]),
        (RegistryKey::GlobalPause, std::vec![symbol("GlobalPause")]),
        (
            RegistryKey::ProjectPause(setup.project_key.clone()),
            std::vec![symbol("ProjectPause"), project_key],
        ),
        (
            RegistryKey::WalletPause(setup.wallet.clone()),
            std::vec![symbol("WalletPause"), wallet.clone()],
        ),
        (
            RegistryKey::WalletRelease(setup.wallet.clone()),
            std::vec![symbol("WalletRelease"), wallet],
        ),
    ];
    for (key, expected) in cases {
        let encoded = sc_val(key.into_val(env));

        assert_eq!(encoded, ScVal::Vec(Some(expected.try_into().unwrap())));
    }
}

#[test]
fn test_events_carry_the_topics_and_data_of_the_interface_note() {
    for value in [true, false] {
        let setup = Setup::new();
        let env = &setup.env;
        let registry = setup.registry.clone();
        let (wallet, project_key) = (setup.wallet.clone(), setup.project_key.clone());
        let topics = |name: &str| (symbol_short!("pause"), Symbol::new(env, name)).into_val(env);
        let field = |name: &str| Symbol::new(env, name);
        let cases: [(Scope, Vec<Val>, Val); 4] = [
            (
                Scope::Global,
                topics("global"),
                map![env, (field("paused"), value)].into_val(env),
            ),
            (
                Scope::Project,
                topics("project"),
                map![
                    env,
                    (field("paused"), value.into_val(env)),
                    (field("project_key"), project_key.to_val())
                ]
                .into_val(env),
            ),
            (
                Scope::Wallet,
                topics("wallet"),
                map![
                    env,
                    (field("paused"), value.into_val(env)),
                    (field("wallet"), wallet.to_val())
                ]
                .into_val(env),
            ),
            (
                Scope::Release,
                topics("release"),
                map![
                    env,
                    (field("released"), value.into_val(env)),
                    (field("wallet"), wallet.to_val())
                ]
                .into_val(env),
            ),
        ];
        for (scope, topics, data) in cases {
            setup.set(scope, value);

            let expected = vec![env, (registry.clone(), topics, data)];
            assert_eq!(env.events().all(), expected, "{scope:?} {value}");
        }
    }
}

#[test]
fn test_release_lifts_only_the_global_pause() {
    let setup = Setup::new();
    let paused = Some(setup.owner.clone());
    let other_wallet = Address::generate(&setup.env);
    // A release written before the global pause already applies.
    setup.set(Scope::Release, true);
    setup.set(Scope::Global, true);
    assert_eq!(setup.cosigner(), None);
    let other = setup
        .client()
        .required_cosigner(&other_wallet, &setup.project_key);
    assert_eq!(other, paused);

    for scope in [Scope::Wallet, Scope::Project] {
        setup.set(scope, true);
        assert_eq!(setup.cosigner(), paused, "{scope:?} set");

        setup.set(scope, false);
        assert_eq!(setup.cosigner(), None, "{scope:?} cleared");
    }

    setup.set(Scope::Release, false);
    assert_eq!(setup.cosigner(), paused);
}

/// Lifting the global pause does not clear a release. The wallet is still
/// released when the next global pause starts.
#[test]
fn test_release_stays_when_the_global_pause_is_lifted() {
    let setup = Setup::new();
    setup.set(Scope::Global, true);
    setup.set(Scope::Release, true);

    setup.set(Scope::Global, false);
    setup.set(Scope::Global, true);

    assert_eq!(setup.stored_flags(), [true, false, false, true]);
    assert_eq!(setup.cosigner(), None);
}

/// A flag past its TTL is not deleted. The test host restores an expired
/// persistent entry on access; the network refuses the transaction until the
/// entry is restored. Either way an expired pause flag does not unpause.
#[test]
fn test_flags_outlive_their_ttl() {
    let cases = [
        (std::vec![Scope::Wallet], true),
        (std::vec![Scope::Project], true),
        (std::vec![Scope::Global], true),
        (std::vec![Scope::Global, Scope::Release], false),
    ];
    for (scopes, paused) in cases {
        let setup = Setup::new();
        for scope in scopes.iter() {
            setup.set(*scope, true);
        }

        setup
            .env
            .ledger()
            .with_mut(|ledger| ledger.sequence_number += EXTEND_TO + 1);

        let expected = paused.then(|| setup.owner.clone());
        assert_eq!(setup.cosigner(), expected, "{scopes:?}");
    }
}

#[test]
fn test_reads_extend_ttl_only_at_or_below_the_threshold() {
    let setup = Setup::new();
    let env = &setup.env;
    let flag = RegistryKey::WalletPause(setup.wallet.clone());
    let ttls = || {
        env.as_contract(&setup.registry, || {
            (
                env.storage().instance().get_ttl(),
                env.storage().persistent().get_ttl(&flag),
            )
        })
    };
    setup.set(Scope::Wallet, true);
    let above_threshold = TTL_THRESHOLD + 1;
    env.ledger()
        .with_mut(|ledger| ledger.sequence_number += EXTEND_TO - above_threshold);

    setup.cosigner();
    assert_eq!(ttls(), (above_threshold, above_threshold));

    env.ledger().with_mut(|ledger| ledger.sequence_number += 1);
    setup.cosigner();
    assert_eq!(ttls(), (EXTEND_TO, EXTEND_TO));
}
