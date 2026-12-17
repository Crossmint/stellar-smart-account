#![cfg(test)]

extern crate std;

use smart_account_interfaces::{PauseRegistryClient, PauseRegistryError, PauseScope};
use soroban_sdk::{
    testutils::{Address as _, BytesN as _},
    Address, BytesN, Env, Executable,
};

use crate::PauseRegistry;

type ScopeOf = fn(&Setup) -> PauseScope;

struct Setup {
    env: Env,
    registry: PauseRegistryClient<'static>,
    pauser: Address,
    wallet: Address,
    project_key_hash: BytesN<32>,
}

impl Setup {
    fn new() -> Self {
        let env = Env::default();
        let pauser = Address::generate(&env);
        let registry = env.register(PauseRegistry, (pauser.clone(),));
        let wallet = env.register(PauseRegistry, (pauser.clone(),));
        Self {
            registry: PauseRegistryClient::new(&env, &registry),
            project_key_hash: BytesN::random(&env),
            env,
            pauser,
            wallet,
        }
    }

    fn with_pauser_auth() -> Self {
        let setup = Self::new();
        setup.env.mock_all_auths();
        setup
    }

    fn wasm_hash(&self) -> BytesN<32> {
        match self.wallet.executable() {
            Some(Executable::Wasm(wasm_hash)) => wasm_hash,
            other => panic!("the wallet runs no Wasm: {other:?}"),
        }
    }

    fn paused(&self, recovered_nonce: u64) -> bool {
        self.registry
            .is_paused(&self.wallet, &self.project_key_hash, &recovered_nonce)
    }
}

#[test]
fn test_pause_covers_the_wallet_only_when_its_scope_matches() {
    let cases: [(ScopeOf, bool); 7] = [
        (|_| PauseScope::Global, true),
        (|s| PauseScope::Project(s.project_key_hash.clone()), true),
        (|s| PauseScope::Wallet(s.wallet.clone()), true),
        (|s| PauseScope::Version(s.wasm_hash()), true),
        (|s| PauseScope::Project(BytesN::random(&s.env)), false),
        (|s| PauseScope::Wallet(Address::generate(&s.env)), false),
        (|s| PauseScope::Version(BytesN::random(&s.env)), false),
    ];
    for (scope, covered) in cases {
        let setup = Setup::with_pauser_auth();
        let scope = scope(&setup);
        assert!(!setup.paused(0), "{scope:?}");

        setup.registry.pause(&scope);
        assert_eq!(setup.paused(0), covered, "{scope:?}");

        setup.registry.unpause(&scope);
        assert!(!setup.paused(0), "{scope:?}");
    }
}

#[test]
fn test_recovered_nonce_ends_the_pauses_up_to_it() {
    let setup = Setup::with_pauser_auth();
    setup.registry.pause(&PauseScope::Global);
    setup
        .registry
        .pause(&PauseScope::Wallet(setup.wallet.clone()));
    assert_eq!(setup.registry.pause_nonce(), 2);

    for (recovered_nonce, paused) in [(0, true), (1, true), (2, false)] {
        assert_eq!(setup.paused(recovered_nonce), paused, "{recovered_nonce}");
    }
}

#[test]
fn test_recovered_nonce_does_not_end_a_version_pause() {
    let setup = Setup::with_pauser_auth();
    setup
        .registry
        .pause(&PauseScope::Version(setup.wasm_hash()));

    assert!(setup.paused(u64::MAX));
}

#[test]
fn test_unpause_of_a_scope_that_is_not_paused_is_refused() {
    let setup = Setup::with_pauser_auth();

    let result = setup.registry.try_unpause(&PauseScope::Global);

    assert_eq!(result, Err(Ok(PauseRegistryError::NotPaused)));
}

#[test]
fn test_pause_and_unpause_need_the_pauser() {
    let setup = Setup::new();
    assert!(setup.registry.try_pause(&PauseScope::Global).is_err());
    assert!(setup.registry.try_unpause(&PauseScope::Global).is_err());

    setup.env.mock_all_auths();
    setup.registry.pause(&PauseScope::Global);
    assert_eq!(setup.env.auths()[0].0, setup.pauser);
    setup.registry.unpause(&PauseScope::Global);
    assert_eq!(setup.env.auths()[0].0, setup.pauser);
}

#[test]
fn test_accepted_transfer_moves_the_pauser_role() {
    let setup = Setup::with_pauser_auth();
    let successor = Address::generate(&setup.env);
    let live_until_ledger = setup.env.ledger().sequence() + 100;

    setup
        .registry
        .transfer_ownership(&successor, &live_until_ledger);
    assert_eq!(setup.registry.pauser(), setup.pauser);

    setup.registry.accept_ownership();
    assert_eq!(setup.registry.pauser(), successor);
}
