extern crate std;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::string::{String, ToString};

use multicall::{Call, Multicall, MulticallClient};
use pause_registry::PauseRegistry;
use smart_account_interfaces::{
    PauseConfig, PauseRegistryClient, PauseScope, PermissionedOp, Signer, SignerRole,
    SmartAccountClient,
};
use soroban_sdk::{
    contract, contractimpl, symbol_short,
    testutils::{Address as _, BytesN as _},
    vec,
    xdr::{SorobanAuthorizationEntry, SorobanAuthorizedInvocation},
    Address, Bytes, BytesN, Env, Executable, IntoVal, Symbol, Vec,
};

use crate::{
    account::SmartAccount,
    error::Error,
    pause::ActivePause,
    tests::test_utils::{
        contract_invocation, delegate, protected_invocation, register_pauser_account,
        signature_proofs, to_sc_val, AuthRequest, Credentials, Ed25519TestSigner,
        MlDsa65TestSigner, Protected, ProtectedClient, TestSignerTrait,
    },
    tests::upgrade_test::v3,
};

const SIGNER_NOT_FOUND: &str = "Error(Contract, #22)";
const INSUFFICIENT_PERMISSIONS: &str = "Error(Contract, #60)";
const NO_ADMIN_IN_SIGNER_SET: &str = "Error(Contract, #61)";
const WALLET_PAUSED: &str = "Error(Contract, #120)";
const WALLET_NOT_PAUSED: &str = "Error(Contract, #121)";
const PAUSE_REGISTRY_UNREACHABLE: &str = "Error(Contract, #122)";

#[derive(Clone, Copy, Debug)]
enum Signatory {
    Owner,
    Operator,
    Stranger,
}

#[derive(Clone, Copy, Debug)]
enum Cosigner {
    Nobody,
    Pauser,
    Stranger,
}

#[contract]
pub struct BreakableRegistry;

#[contractimpl]
impl BreakableRegistry {
    pub fn is_paused(env: Env, _wallet: Address, _project: BytesN<32>, _nonce: u64) -> bool {
        assert!(!env.storage().instance().has(&symbol_short!("broken")));
        false
    }

    pub fn break_registry(env: Env) {
        env.storage()
            .instance()
            .set(&symbol_short!("broken"), &true);
    }
}

fn register_wallet(env: &Env, signers: Vec<Signer>, config: Option<PauseConfig>) -> Address {
    env.register(SmartAccount, (signers, Vec::<Address>::new(env), config))
}

fn assert_outcome(
    result: Result<(), String>,
    expected_error: Option<&str>,
    case: impl core::fmt::Debug,
) {
    match (result, expected_error) {
        (Ok(()), None) => {}
        (Err(message), Some(fragment)) => {
            assert!(
                message.contains(fragment),
                "{case:?}: expected {fragment}, got {message}"
            )
        }
        (result, expected) => panic!("{case:?}: expected {expected:?}, got {result:?}"),
    }
}

struct Setup {
    env: Env,
    registry: Address,
    pauser: Address,
    pauser_key: MlDsa65TestSigner,
    wallet: Address,
    owner: Ed25519TestSigner,
    operator: Ed25519TestSigner,
    stranger: Ed25519TestSigner,
    config: PauseConfig,
    protected: Address,
}

impl Setup {
    fn new() -> Self {
        Self::with_registry(|env, pauser| env.register(PauseRegistry, (pauser.clone(),)))
    }

    fn with_registry(register: impl FnOnce(&Env, &Address) -> Address) -> Self {
        let env = Env::default();
        let pauser_key = MlDsa65TestSigner::generate(SignerRole::Admin);
        let pauser = register_pauser_account(&env, &pauser_key);
        let registry = register(&env, &pauser);
        let config = PauseConfig {
            registry: registry.clone(),
            project_key_hash: BytesN::random(&env),
        };
        let owner = Ed25519TestSigner::generate(SignerRole::Admin);
        let operator = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
        let signers = vec![&env, owner.into_signer(&env), operator.into_signer(&env)];
        Self {
            wallet: register_wallet(&env, signers, Some(config.clone())),
            protected: env.register(Protected, ()),
            stranger: Ed25519TestSigner::generate(SignerRole::Admin),
            env,
            registry,
            pauser,
            pauser_key,
            owner,
            operator,
            config,
        }
    }

    fn client(&self) -> SmartAccountClient<'_> {
        SmartAccountClient::new(&self.env, &self.wallet)
    }

    fn key(&self, signatory: Signatory) -> &Ed25519TestSigner {
        match signatory {
            Signatory::Owner => &self.owner,
            Signatory::Operator => &self.operator,
            Signatory::Stranger => &self.stranger,
        }
    }

    fn wasm_hash(&self) -> BytesN<32> {
        match self.wallet.executable() {
            Some(Executable::Wasm(wasm_hash)) => wasm_hash,
            other => panic!("the wallet runs no Wasm: {other:?}"),
        }
    }

    fn pause(&self, scope: &PauseScope) {
        self.env.mock_all_auths();
        PauseRegistryClient::new(&self.env, &self.registry).pause(scope);
    }

    fn sign(
        &self,
        signer: &Ed25519TestSigner,
        cosigner: Cosigner,
        invocation: SorobanAuthorizedInvocation,
    ) -> SorobanAuthorizationEntry {
        self.sign_as(Credentials::WithDelegates, signer, cosigner, invocation)
    }

    fn sign_as(
        &self,
        credentials: Credentials,
        signer: &Ed25519TestSigner,
        cosigner: Cosigner,
        invocation: SorobanAuthorizedInvocation,
    ) -> SorobanAuthorizationEntry {
        let request = AuthRequest::new(&self.env, &self.wallet, invocation);
        let payload = request.payload(&self.env, credentials);
        let cosign = |account: &Address, key: &MlDsa65TestSigner| {
            let signature = signature_proofs(&self.env, [key.sign(&self.env, &payload)]);
            std::vec![delegate(account, signature)]
        };
        let delegates = match cosigner {
            Cosigner::Nobody => std::vec![],
            Cosigner::Pauser => cosign(&self.pauser, &self.pauser_key),
            Cosigner::Stranger => {
                let key = MlDsa65TestSigner::generate(SignerRole::Admin);
                cosign(&register_pauser_account(&self.env, &key), &key)
            }
        };
        request.entry(
            credentials,
            signature_proofs(&self.env, [signer.sign(&self.env, &payload)]),
            delegates,
        )
    }

    fn sign_recovery(
        &self,
        signer: &Ed25519TestSigner,
        cosigner: Cosigner,
        op: &PermissionedOp,
    ) -> SorobanAuthorizationEntry {
        let args = std::vec![to_sc_val(&self.env, op.clone())];
        let invocation = contract_invocation(&self.wallet, "execute_permissioned", args);
        self.sign(signer, cosigner, invocation)
    }

    fn submit(&self, entry: SorobanAuthorizationEntry, call: impl FnOnce()) -> Result<(), String> {
        self.env.set_auths(&[entry]);
        catch_unwind(AssertUnwindSafe(call)).map_err(|panic| {
            let message = panic.downcast_ref::<String>().cloned();
            message.unwrap_or_else(|| "non-string panic".to_string())
        })
    }

    fn transact(&self, signer: &Ed25519TestSigner, cosigner: Cosigner) -> Result<(), String> {
        let invocation = protected_invocation(&self.protected, &self.wallet);
        self.submit(self.sign(signer, cosigner, invocation), || {
            ProtectedClient::new(&self.env, &self.protected).protected(&self.wallet)
        })
    }

    fn recover(
        &self,
        signer: &Ed25519TestSigner,
        cosigner: Cosigner,
        op: PermissionedOp,
    ) -> Result<(), String> {
        self.submit(self.sign_recovery(signer, cosigner, &op), || {
            self.client().execute_permissioned(&op)
        })
    }

    fn change_signers_to(&self, successor: &Ed25519TestSigner) -> PermissionedOp {
        PermissionedOp::ChangeSigners(vec![&self.env, successor.into_signer(&self.env)])
    }
}

#[test]
fn test_paused_wallet_refuses_every_call_that_is_not_the_recovery() {
    let scopes: [fn(&Setup) -> PauseScope; 4] = [
        |_| PauseScope::Global,
        |setup| PauseScope::Project(setup.config.project_key_hash.clone()),
        |setup| PauseScope::Wallet(setup.wallet.clone()),
        |setup| PauseScope::Version(setup.wasm_hash()),
    ];
    for scope in scopes {
        for cosigner in [Cosigner::Nobody, Cosigner::Pauser] {
            let setup = Setup::new();
            let scope = scope(&setup);
            setup.pause(&scope);

            let result = setup.transact(&setup.owner, cosigner);

            assert_outcome(result, Some(WALLET_PAUSED), (scope, cosigner));
        }
    }
}

#[test]
fn test_pause_of_another_scope_leaves_the_wallet_active() {
    let scopes: [fn(&Env) -> PauseScope; 3] = [
        |env| PauseScope::Project(BytesN::random(env)),
        |env| PauseScope::Wallet(Address::generate(env)),
        |env| PauseScope::Version(BytesN::random(env)),
    ];
    for scope in scopes {
        let setup = Setup::new();
        let scope = scope(&setup.env);
        setup.pause(&scope);

        let result = setup.transact(&setup.owner, Cosigner::Nobody);

        assert_outcome(result, None, scope);
    }
}

#[test]
fn test_recovery_needs_an_admin_signature_and_the_pauser_cosignature() {
    let cases = [
        (Signatory::Owner, Cosigner::Pauser, None),
        (Signatory::Owner, Cosigner::Nobody, Some(WALLET_PAUSED)),
        (Signatory::Owner, Cosigner::Stranger, Some(WALLET_PAUSED)),
        (
            Signatory::Operator,
            Cosigner::Pauser,
            Some(INSUFFICIENT_PERMISSIONS),
        ),
        (
            Signatory::Stranger,
            Cosigner::Pauser,
            Some(SIGNER_NOT_FOUND),
        ),
    ];
    for (signatory, cosigner, expected_error) in cases {
        let setup = Setup::new();
        setup.pause(&PauseScope::Global);
        let op = setup.change_signers_to(&setup.stranger);

        let result = setup.recover(setup.key(signatory), cosigner, op);

        assert_outcome(result, expected_error, (signatory, cosigner));
        assert_eq!(setup.client().is_paused(), expected_error.is_some());
    }
}

#[test]
fn test_credentials_without_delegates_serve_an_active_wallet_and_no_recovery() {
    for credentials in [Credentials::Address, Credentials::AddressV2] {
        let setup = Setup::new();
        let sign =
            |invocation| setup.sign_as(credentials, &setup.owner, Cosigner::Nobody, invocation);
        let call = protected_invocation(&setup.protected, &setup.wallet);
        let active = setup.submit(sign(call), || {
            ProtectedClient::new(&setup.env, &setup.protected).protected(&setup.wallet)
        });
        assert_outcome(active, None, credentials);

        setup.pause(&PauseScope::Global);
        let op = setup.change_signers_to(&setup.stranger);
        let args = std::vec![to_sc_val(&setup.env, op.clone())];
        let recovery = contract_invocation(&setup.wallet, "execute_permissioned", args);
        let paused = setup.submit(sign(recovery), || setup.client().execute_permissioned(&op));
        assert_outcome(paused, Some(WALLET_PAUSED), credentials);
    }
}

#[test]
fn test_recovery_is_refused_while_the_wallet_is_active() {
    let setup = Setup::new();
    let op = setup.change_signers_to(&setup.stranger);

    let result = setup.recover(&setup.owner, Cosigner::Pauser, op);

    assert_outcome(result, Some(WALLET_NOT_PAUSED), "active wallet");
}

#[test]
fn test_recovery_inside_a_multicall_is_refused() {
    let setup = Setup::new();
    setup.pause(&PauseScope::Global);
    let env = &setup.env;
    let op = setup.change_signers_to(&setup.stranger);
    let multicall = env.register(Multicall, ());
    let calls = vec![
        env,
        Call {
            contract: setup.wallet.clone(),
            function: Symbol::new(env, "execute_permissioned"),
            args: vec![env, op.clone().into_val(env)],
            allow_failure: false,
        },
    ];
    let exec_args = std::vec![
        to_sc_val(env, setup.wallet.clone()),
        to_sc_val(env, calls.clone())
    ];
    let mut invocation = contract_invocation(&multicall, "exec", exec_args);
    let recovery_args = std::vec![to_sc_val(env, op)];
    invocation.sub_invocations = std::vec![contract_invocation(
        &setup.wallet,
        "execute_permissioned",
        recovery_args
    )]
    .try_into()
    .unwrap();

    let entry = setup.sign(&setup.owner, Cosigner::Pauser, invocation);
    let result = setup.submit(entry, || {
        MulticallClient::new(env, &multicall).exec(&setup.wallet, &calls);
    });

    assert_outcome(result, Some(WALLET_PAUSED), "multicall");
}

#[test]
fn test_change_signers_retires_every_signer_and_ends_the_pause() {
    let setup = Setup::new();
    setup.pause(&PauseScope::Global);
    let successor = Ed25519TestSigner::generate(SignerRole::Admin);

    let result = setup.recover(
        &setup.owner,
        Cosigner::Pauser,
        setup.change_signers_to(&successor),
    );

    assert_outcome(result, None, "recovery");
    let cases = [
        (&successor, None),
        (&setup.owner, Some(SIGNER_NOT_FOUND)),
        (&setup.operator, Some(SIGNER_NOT_FOUND)),
    ];
    for (case, (signer, expected_error)) in cases.into_iter().enumerate() {
        let result = setup.transact(signer, Cosigner::Nobody);

        assert_outcome(result, expected_error, case);
    }
}

#[test]
fn test_change_signers_accepts_a_signer_of_the_retired_set() {
    let setup = Setup::new();
    setup.pause(&PauseScope::Global);

    let result = setup.recover(
        &setup.owner,
        Cosigner::Pauser,
        setup.change_signers_to(&setup.owner),
    );

    assert_outcome(result, None, "recovery");
    assert_outcome(
        setup.transact(&setup.owner, Cosigner::Nobody),
        None,
        "owner",
    );
}

#[test]
fn test_change_signers_without_an_admin_changes_nothing() {
    let setup = Setup::new();
    setup.pause(&PauseScope::Global);

    let result = setup.recover(
        &setup.owner,
        Cosigner::Pauser,
        setup.change_signers_to(&setup.operator),
    );

    assert_outcome(result, Some(NO_ADMIN_IN_SIGNER_SET), "recovery");
    assert!(setup.client().is_paused());
    let retry = setup.recover(
        &setup.owner,
        Cosigner::Pauser,
        setup.change_signers_to(&setup.owner),
    );
    assert_outcome(retry, None, "retry");
}

#[test]
fn test_upgrade_to_swaps_the_wasm_and_ends_the_pause() {
    let scopes: [fn(&Setup) -> PauseScope; 2] = [
        |setup| PauseScope::Wallet(setup.wallet.clone()),
        |setup| PauseScope::Version(setup.wasm_hash()),
    ];
    for scope in scopes {
        let setup = Setup::new();
        let env = &setup.env;
        let scope = scope(&setup);
        setup.pause(&scope);
        let wasm_hash = env
            .deployer()
            .upload_contract_wasm(Bytes::from_slice(env, v3::WASM));

        let result = setup.recover(
            &setup.owner,
            Cosigner::Pauser,
            PermissionedOp::UpgradeTo(wasm_hash.clone()),
        );

        assert_outcome(result, None, &scope);
        assert_eq!(setup.wasm_hash(), wasm_hash, "{scope:?}");
        let pause = env.as_contract(&setup.wallet, || ActivePause::find(env));
        assert!(matches!(pause, Ok(None)), "{scope:?}");
    }
}

#[test]
fn test_later_pause_covers_a_recovered_wallet() {
    let setup = Setup::new();
    setup.pause(&PauseScope::Global);
    let op = setup.change_signers_to(&setup.owner);
    setup.recover(&setup.owner, Cosigner::Pauser, op).unwrap();
    assert!(!setup.client().is_paused());

    setup.pause(&PauseScope::Project(setup.config.project_key_hash.clone()));

    assert!(setup.client().is_paused());
}

#[test]
fn test_pause_of_another_wallet_does_not_break_a_signed_recovery() {
    let setup = Setup::new();
    setup.pause(&PauseScope::Wallet(setup.wallet.clone()));
    let op = setup.change_signers_to(&setup.owner);
    let entry = setup.sign_recovery(&setup.owner, Cosigner::Pauser, &op);

    setup.pause(&PauseScope::Wallet(Address::generate(&setup.env)));
    let result = setup.submit(entry, || setup.client().execute_permissioned(&op));

    assert_outcome(result, None, "recovery");
    assert!(!setup.client().is_paused());
}

#[test]
fn test_wallet_created_during_a_pause_is_paused() {
    let setup = Setup::new();
    setup.pause(&PauseScope::Global);
    let signers = vec![&setup.env, setup.owner.into_signer(&setup.env)];

    let wallet = register_wallet(&setup.env, signers, Some(setup.config.clone()));

    assert!(SmartAccountClient::new(&setup.env, &wallet).is_paused());
}

#[test]
fn test_set_pause_config_links_a_wallet_once() {
    let setup = Setup::new();
    let env = &setup.env;
    let wallet = register_wallet(env, vec![env, setup.owner.into_signer(env)], None);
    let client = SmartAccountClient::new(env, &wallet);
    env.mock_all_auths();
    assert_eq!(client.get_pause_config(), None);

    client.set_pause_config(&setup.config);

    assert_eq!(client.get_pause_config(), Some(setup.config.clone()));
    assert_eq!(
        client.try_set_pause_config(&setup.config),
        Err(Ok(Error::StorageEntryAlreadyExists))
    );
    setup.pause(&PauseScope::Wallet(wallet));
    assert!(client.is_paused());
}

#[test]
fn test_pause_config_with_a_registry_that_cannot_answer_is_refused() {
    let setup = Setup::new();
    let env = &setup.env;
    let config = PauseConfig {
        registry: setup.protected.clone(),
        project_key_hash: BytesN::random(env),
    };
    let signers = vec![env, setup.owner.into_signer(env)];

    let created = catch_unwind(AssertUnwindSafe(|| {
        register_wallet(env, signers.clone(), Some(config.clone()));
    }));
    let message = created.unwrap_err().downcast_ref::<String>().cloned();
    assert!(message.unwrap().contains(PAUSE_REGISTRY_UNREACHABLE));

    let wallet = register_wallet(env, signers, None);
    env.mock_all_auths();
    assert_eq!(
        SmartAccountClient::new(env, &wallet).try_set_pause_config(&config),
        Err(Ok(Error::PauseRegistryUnreachable))
    );
}

#[test]
fn test_wallet_refuses_every_call_when_its_registry_stops_answering() {
    let setup = Setup::with_registry(|env, _| env.register(BreakableRegistry, ()));
    assert_outcome(
        setup.transact(&setup.owner, Cosigner::Nobody),
        None,
        "before",
    );
    BreakableRegistryClient::new(&setup.env, &setup.registry).break_registry();

    let result = setup.transact(&setup.owner, Cosigner::Nobody);

    assert_outcome(result, Some(PAUSE_REGISTRY_UNREACHABLE), "after");
}
