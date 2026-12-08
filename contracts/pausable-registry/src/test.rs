#![cfg(test)]

extern crate std;

use smart_account_interfaces::PausableRegistryClient;
use soroban_sdk::{
    testutils::{
        storage::{Instance as _, Persistent as _},
        Address as _, AuthorizedFunction, AuthorizedInvocation, BytesN as _, Events as _,
        Ledger as _, MockAuth, MockAuthInvoke,
    },
    xdr::{ContractEvent, ScErrorCode, ScErrorType},
    Address, BytesN, Env, Error, Event as _, IntoVal, Symbol, Val, Vec,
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

    /// Each write as (function name, arguments, event it emits).
    fn writes(&self) -> [(&'static str, Vec<Val>, ContractEvent); 4] {
        let env = &self.env;
        let (wallet, project_key) = (self.wallet.clone(), self.project_key.clone());
        [
            (
                "set_global_pause",
                (true,).into_val(env),
                GlobalPauseSetEvent { paused: true }.to_xdr(env, &self.registry),
            ),
            (
                "set_project_pause",
                (project_key.clone(), true).into_val(env),
                ProjectPauseSetEvent {
                    project_key,
                    paused: true,
                }
                .to_xdr(env, &self.registry),
            ),
            (
                "set_wallet_pause",
                (wallet.clone(), true).into_val(env),
                WalletPauseSetEvent {
                    wallet: wallet.clone(),
                    paused: true,
                }
                .to_xdr(env, &self.registry),
            ),
            (
                "set_wallet_release",
                (wallet.clone(), true).into_val(env),
                WalletReleaseSetEvent {
                    wallet,
                    released: true,
                }
                .to_xdr(env, &self.registry),
            ),
        ]
    }
}

#[derive(Clone, Copy, Debug)]
enum Scope {
    Global,
    Project,
    Wallet,
    Release,
}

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
