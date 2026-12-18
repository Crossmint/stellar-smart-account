//! Version 4 wallet: `__check_auth` asks the pause registry after the signer
//! check. A paused wallet authorizes only its own `recover`, and needs the
//! pauser account as a delegate.

extern crate std;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::string::{String, ToString};

use pausable_registry::PausableRegistry;
use smart_account_interfaces::{
    PausableRegistryClient, PauseConfig, PauseScope as Scope, PauseSetup, RecoveryOp, SignerRole,
    SmartAccountClient,
};
use soroban_sdk::{
    contract, contractimpl, symbol_short,
    testutils::{Address as _, BytesN as _},
    vec,
    xdr::{ScVal, SorobanAuthorizedInvocation, SorobanDelegateSignature},
    Address, BytesN, Env, Executable, IntoVal, Map, Symbol, Vec,
};

use crate::{
    account::SmartAccount,
    auth::proof::SignatureProofs,
    error::Error,
    migration::{get_contract_version, MigrationData},
    tests::test_utils::{
        contract_invocation, delegate, protected_invocation, register_pauser_account,
        signature_proofs, to_sc_val, AuthRequest, Credentials, Ed25519TestSigner,
        MlDsa65TestSigner, Protected, ProtectedClient, TestSignerTrait,
    },
    tests::upgrade_test::{v2, v3},
};

/// Which scope of the setup's own wallet a test pauses.
#[derive(Clone, Copy, Debug)]
pub(super) enum PauseScope {
    Global,
    Project,
    Wallet,
    Version,
}

#[derive(Clone, Copy, Debug)]
enum WalletProofs {
    Owner,
    Empty,
    UnknownSigner,
}

#[derive(Clone, Copy, Debug)]
enum Delegate {
    Nothing,
    Pauser,
    PauserOverOtherPayload,
    OtherAccount,
}

/// Answers "not paused" until `break_registry`, then fails every call.
#[contract]
pub struct BreakableRegistry;

#[contractimpl]
impl BreakableRegistry {
    pub fn is_paused(env: Env, _wallet: Address, _hash: BytesN<32>) -> bool {
        let broken = env.storage().instance().has(&symbol_short!("broken"));
        assert!(!broken, "registry broken");
        false
    }

    pub fn break_registry(env: Env) {
        env.storage()
            .instance()
            .set(&symbol_short!("broken"), &true);
    }
}

pub(super) fn register_registry(env: &Env, pauser: &Address) -> Address {
    env.register(PausableRegistry, (pauser.clone(),))
}

pub(super) fn register_wallet(
    env: &Env,
    owner: &Ed25519TestSigner,
    config: Option<PauseConfig>,
) -> Address {
    env.register(
        SmartAccount,
        (
            vec![env, owner.into_signer(env)],
            Vec::<Address>::new(env),
            config.map_or(PauseSetup::NotPausable, PauseSetup::Pausable),
        ),
    )
}

pub(super) struct Setup {
    pub(super) env: Env,
    pub(super) wallet: Address,
    pub(super) registry: Address,
    pub(super) pauser: Address,
    pub(super) protected: Address,
    pub(super) config: PauseConfig,
    pub(super) owner: Ed25519TestSigner,
    pub(super) pauser_key: MlDsa65TestSigner,
}

impl Setup {
    pub(super) fn new() -> Self {
        Self::build(register_registry, |env, owner, config| {
            register_wallet(env, owner, Some(config.clone()))
        })
    }

    /// `register` deploys what the wallet stores as its registry, and
    /// `create_wallet` deploys the wallet with its owner and that config.
    pub(super) fn build(
        register: impl FnOnce(&Env, &Address) -> Address,
        create_wallet: impl FnOnce(&Env, &Ed25519TestSigner, &PauseConfig) -> Address,
    ) -> Self {
        let env = Env::default();
        let pauser_key = MlDsa65TestSigner::generate(SignerRole::Admin);
        let pauser = register_pauser_account(&env, &pauser_key);
        Self::build_in(env, pauser_key, pauser, register, create_wallet)
    }

    fn build_in(
        env: Env,
        pauser_key: MlDsa65TestSigner,
        pauser: Address,
        register: impl FnOnce(&Env, &Address) -> Address,
        create_wallet: impl FnOnce(&Env, &Ed25519TestSigner, &PauseConfig) -> Address,
    ) -> Self {
        let registry = register(&env, &pauser);
        let config = PauseConfig {
            registry: registry.clone(),
            project_key_hash: BytesN::random(&env),
        };
        let owner = Ed25519TestSigner::generate(SignerRole::Admin);
        let wallet = create_wallet(&env, &owner, &config);
        let protected = env.register(Protected, ());
        Self {
            env,
            wallet,
            registry,
            pauser,
            protected,
            config,
            owner,
            pauser_key,
        }
    }

    pub(super) fn pause(&self, scope: PauseScope) {
        self.env.mock_all_auths();
        let registry = PausableRegistryClient::new(&self.env, &self.registry);
        registry.pause(&match scope {
            PauseScope::Global => Scope::Global,
            PauseScope::Project => Scope::Project(self.config.project_key_hash.clone()),
            PauseScope::Wallet => Scope::Wallet(self.wallet.clone()),
            PauseScope::Version => Scope::Version(self.wasm_hash()),
        });
    }

    /// The hash of the code the wallet runs, as the registry reads it.
    pub(super) fn wasm_hash(&self) -> BytesN<32> {
        match self.wallet.executable() {
            Some(Executable::Wasm(wasm_hash)) => wasm_hash,
            other => panic!("the wallet runs no Wasm: {other:?}"),
        }
    }

    fn wallet_proofs(&self, proofs: WalletProofs, payload: &BytesN<32>) -> ScVal {
        match proofs {
            WalletProofs::Owner => {
                signature_proofs(&self.env, [self.owner.sign(&self.env, payload)])
            }
            WalletProofs::Empty => to_sc_val(&self.env, SignatureProofs(Map::new(&self.env))),
            WalletProofs::UnknownSigner => {
                let stranger = Ed25519TestSigner::generate(SignerRole::Admin);
                signature_proofs(&self.env, [stranger.sign(&self.env, payload)])
            }
        }
    }

    fn delegates(
        &self,
        attached: Delegate,
        payload: &BytesN<32>,
    ) -> std::vec::Vec<SorobanDelegateSignature> {
        let pauser_signature = |key: &MlDsa65TestSigner, payload: &BytesN<32>| {
            signature_proofs(&self.env, [key.sign(&self.env, payload)])
        };
        match attached {
            Delegate::Nothing => std::vec![],
            Delegate::Pauser => {
                std::vec![delegate(
                    &self.pauser,
                    pauser_signature(&self.pauser_key, payload)
                )]
            }
            Delegate::PauserOverOtherPayload => {
                let other_payload = BytesN::random(&self.env);
                let signature = pauser_signature(&self.pauser_key, &other_payload);
                std::vec![delegate(&self.pauser, signature)]
            }
            Delegate::OtherAccount => {
                let other_key = MlDsa65TestSigner::generate(SignerRole::Admin);
                let other_account = register_pauser_account(&self.env, &other_key);
                std::vec![delegate(
                    &other_account,
                    pauser_signature(&other_key, payload)
                )]
            }
        }
    }

    /// Calls `Protected::protected(wallet)` with one signed auth entry.
    fn call(
        &self,
        credentials: Credentials,
        proofs: WalletProofs,
        attached: Delegate,
    ) -> Result<(), String> {
        self.call_with(credentials, proofs, |payload| {
            self.delegates(attached, payload)
        })
    }

    fn call_with(
        &self,
        credentials: Credentials,
        proofs: WalletProofs,
        delegates: impl FnOnce(&BytesN<32>) -> std::vec::Vec<SorobanDelegateSignature>,
    ) -> Result<(), String> {
        let invocation = protected_invocation(&self.protected, &self.wallet);
        self.run_with(invocation, credentials, proofs, delegates, || {
            ProtectedClient::new(&self.env, &self.protected).protected(&self.wallet)
        })
    }

    /// Calls the wallet's `recover` with one signed auth entry. The new signers
    /// are the owner alone, so the owner signs before and after.
    fn recover(
        &self,
        credentials: Credentials,
        proofs: WalletProofs,
        attached: Delegate,
    ) -> Result<(), String> {
        self.recover_with(credentials, proofs, |payload| {
            self.delegates(attached, payload)
        })
    }

    fn recover_with(
        &self,
        credentials: Credentials,
        proofs: WalletProofs,
        delegates: impl FnOnce(&BytesN<32>) -> std::vec::Vec<SorobanDelegateSignature>,
    ) -> Result<(), String> {
        let env = &self.env;
        let op = RecoveryOp::RotateSigners(vec![env, self.owner.into_signer(env)]);
        let args = std::vec![to_sc_val(env, op.clone())];
        let invocation = contract_invocation(&self.wallet, "recover", args);
        self.run_with(invocation, credentials, proofs, delegates, || {
            SmartAccountClient::new(env, &self.wallet).recover(&op)
        })
    }

    /// Runs `run` with one auth entry of the wallet over `invocation`.
    fn run_with(
        &self,
        invocation: SorobanAuthorizedInvocation,
        credentials: Credentials,
        proofs: WalletProofs,
        delegates: impl FnOnce(&BytesN<32>) -> std::vec::Vec<SorobanDelegateSignature>,
        run: impl FnOnce(),
    ) -> Result<(), String> {
        let request = AuthRequest::new(&self.env, &self.wallet, invocation);
        let payload = request.payload(&self.env, credentials);
        let entry = request.entry(
            credentials,
            self.wallet_proofs(proofs, &payload),
            delegates(&payload),
        );
        self.env.set_auths(&[entry]);
        catch_unwind(AssertUnwindSafe(run)).map_err(|panic| {
            let message = panic.downcast_ref::<String>().cloned();
            message.unwrap_or_else(|| "non-string panic".to_string())
        })
    }
}

pub(super) fn assert_outcome(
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

pub(super) const WALLET_PAUSED: &str = "Error(Contract, #120)";

#[test]
fn test_unpaused_wallet_needs_only_its_signers() {
    let cases = [
        (Credentials::Address, Delegate::Nothing),
        (Credentials::AddressV2, Delegate::Nothing),
        (Credentials::WithDelegates, Delegate::Nothing),
        (Credentials::WithDelegates, Delegate::Pauser),
    ];
    for case in cases {
        let setup = Setup::new();
        let (credentials, attached) = case;

        let result = setup.call(credentials, WalletProofs::Owner, attached);

        assert_outcome(result, None, case);
    }
}

/// The call is `recover`, the one call a paused wallet authorizes.
#[test]
fn test_paused_wallet_needs_the_pauser_cosignature() {
    let cases = [
        (Credentials::Address, Delegate::Nothing, Some(WALLET_PAUSED)),
        (
            Credentials::AddressV2,
            Delegate::Nothing,
            Some(WALLET_PAUSED),
        ),
        (
            Credentials::WithDelegates,
            Delegate::Nothing,
            Some(WALLET_PAUSED),
        ),
        (
            Credentials::WithDelegates,
            Delegate::OtherAccount,
            Some(WALLET_PAUSED),
        ),
        (
            Credentials::WithDelegates,
            Delegate::PauserOverOtherPayload,
            Some("failed verification\", ML_DSA_65"),
        ),
        (Credentials::WithDelegates, Delegate::Pauser, None),
    ];
    for case in cases {
        let setup = Setup::new();
        setup.pause(PauseScope::Wallet);
        let (credentials, attached, expected) = case;

        let result = setup.recover(credentials, WalletProofs::Owner, attached);

        assert_outcome(result, expected, case);
    }
}

/// A call that is not `recover` is refused whatever is attached.
#[test]
fn test_paused_wallet_refuses_a_call_that_is_not_recover() {
    let cases = [
        (Credentials::AddressV2, Delegate::Nothing),
        (Credentials::WithDelegates, Delegate::OtherAccount),
        (Credentials::WithDelegates, Delegate::PauserOverOtherPayload),
        (Credentials::WithDelegates, Delegate::Pauser),
    ];
    for case in cases {
        let setup = Setup::new();
        setup.pause(PauseScope::Wallet);
        let (credentials, attached) = case;

        let result = setup.call(credentials, WalletProofs::Owner, attached);

        assert_outcome(result, Some(WALLET_PAUSED), case);
    }
}

#[test]
fn test_pauser_cosignature_does_not_replace_wallet_signers() {
    let cases = [
        (WalletProofs::Empty, "Error(Contract, #43)"),
        (WalletProofs::UnknownSigner, "Error(Contract, #22)"),
    ];
    for case in cases {
        let setup = Setup::new();
        setup.pause(PauseScope::Wallet);
        let (proofs, expected) = case;

        let result = setup.recover(Credentials::WithDelegates, proofs, Delegate::Pauser);

        assert_outcome(result, Some(expected), case);
    }
}

#[test]
fn test_wallet_asks_with_its_address_project_key_hash_and_code() {
    let scopes = [
        PauseScope::Global,
        PauseScope::Project,
        PauseScope::Wallet,
        PauseScope::Version,
    ];
    for scope in scopes {
        let setup = Setup::new();
        setup.pause(scope);

        let result = setup.call(
            Credentials::AddressV2,
            WalletProofs::Owner,
            Delegate::Nothing,
        );

        assert_outcome(result, Some(WALLET_PAUSED), scope);
    }
}

/// A version pause covers the code, so it ends for a wallet that moves to other code.
#[test]
fn test_wallet_on_other_code_is_not_covered_by_the_version_pause() {
    let setup = Setup::new();
    let other_wasm_hash = BytesN::random(&setup.env);
    setup.env.mock_all_auths();
    PausableRegistryClient::new(&setup.env, &setup.registry)
        .pause(&Scope::Version(other_wasm_hash));

    let result = setup.call(
        Credentials::AddressV2,
        WalletProofs::Owner,
        Delegate::Nothing,
    );

    assert_outcome(result, None, "other Wasm hash paused");
}

/// The wallet reads the pauser account from the registry on each paused check,
/// so the co-signer changes with the registry's pauser account.
#[test]
fn test_cosigner_follows_a_transfer_of_the_registry() {
    let setup = Setup::new();
    let new_key = MlDsa65TestSigner::generate(SignerRole::Admin);
    let new_pauser = register_pauser_account(&setup.env, &new_key);
    setup.pause(PauseScope::Wallet);
    let registry = PausableRegistryClient::new(&setup.env, &setup.registry);
    setup.env.mock_all_auths();
    registry.transfer_ownership(&new_pauser, &(setup.env.ledger().sequence() + 100));
    registry.accept_ownership();

    let old_one = setup.recover(
        Credentials::WithDelegates,
        WalletProofs::Owner,
        Delegate::Pauser,
    );
    let new_one = setup.recover_with(Credentials::WithDelegates, WalletProofs::Owner, |payload| {
        let signature = signature_proofs(&setup.env, [new_key.sign(&setup.env, payload)]);
        std::vec![delegate(&new_pauser, signature)]
    });

    assert_outcome(old_one, Some(WALLET_PAUSED), "old pauser account");
    assert_outcome(new_one, None, "new pauser account");
}

#[test]
fn test_new_wallet_has_unpause_nonce_0_and_is_covered_by_an_earlier_pause() {
    let env = Env::default();
    let pauser_key = MlDsa65TestSigner::generate(SignerRole::Admin);
    let pauser = register_pauser_account(&env, &pauser_key);
    let registry = register_registry(&env, &pauser);
    env.mock_all_auths();
    PausableRegistryClient::new(&env, &registry).pause(&Scope::Global);

    let setup = Setup::build_in(
        env,
        pauser_key,
        pauser,
        |_, _| registry.clone(),
        |env, owner, config| register_wallet(env, owner, Some(config.clone())),
    );

    let unpause_nonce =
        PausableRegistryClient::new(&setup.env, &setup.registry).unpause_nonce(&setup.wallet);
    assert_eq!(unpause_nonce, 0);
    let result = setup.call(
        Credentials::AddressV2,
        WalletProofs::Owner,
        Delegate::Nothing,
    );
    assert_outcome(result, Some(WALLET_PAUSED), "created during a global pause");
}

#[test]
fn test_wallet_without_pause_config_skips_the_registry() {
    let setup = Setup::build(register_registry, |env, owner, _| {
        register_wallet(env, owner, None)
    });
    setup.pause(PauseScope::Global);

    let result = setup.call(
        Credentials::AddressV2,
        WalletProofs::Owner,
        Delegate::Nothing,
    );

    assert_outcome(result, None, "no pause config");
    let stored = SmartAccountClient::new(&setup.env, &setup.wallet).get_pause_config();
    assert_eq!(stored, None);
}

#[test]
fn test_wallet_fails_closed_when_the_registry_call_fails() {
    let setup = Setup::build(
        |env, _| env.register(BreakableRegistry, ()),
        |env, owner, config| register_wallet(env, owner, Some(config.clone())),
    );
    BreakableRegistryClient::new(&setup.env, &setup.registry).break_registry();

    let result = setup.call(
        Credentials::AddressV2,
        WalletProofs::Owner,
        Delegate::Nothing,
    );

    assert_outcome(result, Some("is_paused"), "registry is not a registry");
}

#[test]
fn test_constructor_stores_pause_config() {
    let setup = Setup::new();

    let stored = SmartAccountClient::new(&setup.env, &setup.wallet).get_pause_config();

    assert_eq!(stored, Some(setup.config.clone()));
}

// ============================================================================
// Migration from 2.0.0 and 3
// ============================================================================

/// A legacy Wasm and the migration data variant that moves it to version 4.
pub(super) type MigrationPath = (LegacyWasm, fn(PauseConfig) -> MigrationData);

#[derive(Clone, Copy, Debug)]
pub(super) enum LegacyWasm {
    V2,
    V3,
}

impl LegacyWasm {
    pub(super) fn deploy(self, env: &Env, owner: &Ed25519TestSigner) -> Address {
        match self {
            LegacyWasm::V2 => {
                let ed25519 = v2::Ed25519Signer {
                    public_key: owner.public_key(env),
                };
                let admin = v2::Signer::Ed25519(ed25519, v2::SignerRole::Admin);
                env.register(v2::WASM, (vec![env, admin], Vec::<Address>::new(env)))
            }
            LegacyWasm::V3 => env.register(
                v3::WASM,
                (vec![env, owner.into_signer(env)], Vec::<Address>::new(env)),
            ),
        }
    }
}

/// Runs the legacy wallet's own `upgrade` to native version 4 code.
pub(super) fn upgrade_to_v4(env: &Env, wallet: &Address) {
    let v4_hash = env.upload_at(BytesN::from_array(env, &[4; 32]), SmartAccount);
    env.mock_all_auths();
    env.invoke_contract::<()>(
        wallet,
        &Symbol::new(env, "upgrade"),
        (v4_hash,).into_val(env),
    );
}

pub(super) fn migrate(env: &Env, wallet: &Address, data: MigrationData) -> Result<(), Error> {
    env.mock_all_auths();
    let function = Symbol::new(env, "migrate");
    match env.try_invoke_contract::<(), Error>(wallet, &function, (data,).into_val(env)) {
        Ok(returned) => returned.map_err(|_| panic!("migrate returns nothing")),
        Err(error) => Err(error.expect("a contract error")),
    }
}

pub(super) fn migrated(legacy: LegacyWasm, data: fn(PauseConfig) -> MigrationData) -> Setup {
    Setup::build(register_registry, |env, owner, config| {
        let wallet = legacy.deploy(env, owner);
        upgrade_to_v4(env, &wallet);
        migrate(env, &wallet, data(config.clone())).unwrap();
        wallet
    })
}

impl Setup {
    fn version(&self) -> u32 {
        self.env
            .as_contract(&self.wallet, || get_contract_version(&self.env))
    }
}

#[test]
fn test_legacy_wallet_migrates_to_v4_with_pause_config() {
    let cases: [MigrationPath; 2] = [
        (LegacyWasm::V2, MigrationData::V2ToV4),
        (LegacyWasm::V3, MigrationData::V3ToV4),
    ];
    for (legacy, data) in cases {
        let setup = migrated(legacy, data);
        let stored = SmartAccountClient::new(&setup.env, &setup.wallet).get_pause_config();
        assert_eq!(
            (setup.version(), stored),
            (4, Some(setup.config.clone())),
            "{legacy:?}"
        );

        setup.pause(PauseScope::Wallet);

        let alone = setup.call(
            Credentials::AddressV2,
            WalletProofs::Owner,
            Delegate::Nothing,
        );
        assert_outcome(alone, Some(WALLET_PAUSED), legacy);
        let cosigned = setup.recover(
            Credentials::WithDelegates,
            WalletProofs::Owner,
            Delegate::Pauser,
        );
        assert_outcome(cosigned, None, legacy);
    }
}

#[test]
fn test_migration_data_must_match_the_stored_version() {
    let cases: [MigrationPath; 2] = [
        (LegacyWasm::V2, MigrationData::V3ToV4),
        (LegacyWasm::V3, MigrationData::V2ToV4),
    ];
    for (legacy, data) in cases {
        let env = Env::default();
        let owner = Ed25519TestSigner::generate(SignerRole::Admin);
        let wallet = legacy.deploy(&env, &owner);
        upgrade_to_v4(&env, &wallet);
        let config = PauseConfig {
            registry: Address::generate(&env),
            project_key_hash: BytesN::random(&env),
        };

        let result = migrate(&env, &wallet, data(config));

        assert_eq!(result, Err(Error::MigrationVersionMismatch), "{legacy:?}");
    }
}

/// A version 4 wallet with no pause config, by each way to get one: created
/// without it, or migrated with data that carries none.
fn wallet_without_pause_config(
    env: &Env,
    owner: &Ed25519TestSigner,
    by_migration: bool,
) -> Address {
    if !by_migration {
        return register_wallet(env, owner, None);
    }
    let wallet = LegacyWasm::V2.deploy(env, owner);
    upgrade_to_v4(env, &wallet);
    migrate(env, &wallet, MigrationData::V2ToV3).unwrap();
    wallet
}

#[test]
fn test_v2_to_v3_data_lands_on_v4_without_pause_config() {
    let setup = Setup::build(register_registry, |env, owner, _| {
        wallet_without_pause_config(env, owner, true)
    });
    let stored = SmartAccountClient::new(&setup.env, &setup.wallet).get_pause_config();
    assert_eq!((setup.version(), stored), (4, None));

    setup.pause(PauseScope::Global);

    let result = setup.call(
        Credentials::AddressV2,
        WalletProofs::Owner,
        Delegate::Nothing,
    );
    assert_outcome(result, None, "V2ToV3 on version 4");
}

#[test]
fn test_add_pause_config_gives_one_to_a_v4_wallet_that_has_none() {
    for by_migration in [false, true] {
        let setup = Setup::build(register_registry, |env, owner, _| {
            wallet_without_pause_config(env, owner, by_migration)
        });
        setup.pause(PauseScope::Global);
        upgrade_to_v4(&setup.env, &setup.wallet);

        let result = migrate(
            &setup.env,
            &setup.wallet,
            MigrationData::AddPauseConfig(setup.config.clone()),
        );

        assert_eq!(result, Ok(()), "by migration: {by_migration}");
        let stored = SmartAccountClient::new(&setup.env, &setup.wallet).get_pause_config();
        assert_eq!((setup.version(), stored), (4, Some(setup.config.clone())));
        let alone = setup.call(
            Credentials::AddressV2,
            WalletProofs::Owner,
            Delegate::Nothing,
        );
        assert_outcome(alone, Some(WALLET_PAUSED), "covered by the earlier pause");
    }
}

/// The pause config is written once: a wallet cannot move to another registry.
#[test]
fn test_add_pause_config_is_refused_when_the_wallet_has_one() {
    let setup = Setup::new();
    let other_config = PauseConfig {
        registry: register_registry(&setup.env, &Address::generate(&setup.env)),
        project_key_hash: BytesN::random(&setup.env),
    };
    upgrade_to_v4(&setup.env, &setup.wallet);

    let result = migrate(
        &setup.env,
        &setup.wallet,
        MigrationData::AddPauseConfig(other_config),
    );

    assert_eq!(result, Err(Error::StorageEntryAlreadyExists));
    let stored = SmartAccountClient::new(&setup.env, &setup.wallet).get_pause_config();
    assert_eq!(stored, Some(setup.config.clone()));
}

#[test]
fn test_add_pause_config_is_refused_before_version_4() {
    for legacy in [LegacyWasm::V2, LegacyWasm::V3] {
        let env = Env::default();
        let owner = Ed25519TestSigner::generate(SignerRole::Admin);
        let wallet = legacy.deploy(&env, &owner);
        upgrade_to_v4(&env, &wallet);

        let result = migrate(
            &env,
            &wallet,
            MigrationData::AddPauseConfig(unreachable_config(&env)),
        );

        assert_eq!(result, Err(Error::MigrationVersionMismatch), "{legacy:?}");
    }
}

#[test]
fn test_v4_wallet_keeps_pause_config_across_upgrade() {
    let setup = Setup::new();

    upgrade_to_v4(&setup.env, &setup.wallet);
    migrate(&setup.env, &setup.wallet, MigrationData::None).unwrap();

    let stored = SmartAccountClient::new(&setup.env, &setup.wallet).get_pause_config();
    assert_eq!((setup.version(), stored), (4, Some(setup.config.clone())));
}

// ============================================================================
// A registry address that does not answer is refused when the config is written
// ============================================================================

fn unreachable_config(env: &Env) -> PauseConfig {
    PauseConfig {
        registry: Address::generate(env),
        project_key_hash: BytesN::random(env),
    }
}

#[test]
#[should_panic(expected = "Error(Contract, #121)")]
fn test_creation_with_unreachable_registry_is_refused() {
    let env = Env::default();
    let owner = Ed25519TestSigner::generate(SignerRole::Admin);

    register_wallet(&env, &owner, Some(unreachable_config(&env)));
}

#[test]
fn test_migrate_with_unreachable_registry_is_refused_and_can_be_retried() {
    let cases: [MigrationPath; 2] = [
        (LegacyWasm::V2, MigrationData::V2ToV4),
        (LegacyWasm::V3, MigrationData::V3ToV4),
    ];
    for (legacy, data) in cases {
        let env = Env::default();
        let owner = Ed25519TestSigner::generate(SignerRole::Admin);
        let wallet = legacy.deploy(&env, &owner);
        upgrade_to_v4(&env, &wallet);

        let refused = migrate(&env, &wallet, data(unreachable_config(&env)));
        assert_eq!(refused, Err(Error::PauseRegistryUnreachable), "{legacy:?}");

        let config = PauseConfig {
            registry: register_registry(&env, &Address::generate(&env)),
            project_key_hash: BytesN::random(&env),
        };
        assert_eq!(
            migrate(&env, &wallet, data(config.clone())),
            Ok(()),
            "{legacy:?}"
        );
        let stored = SmartAccountClient::new(&env, &wallet).get_pause_config();
        assert_eq!(stored, Some(config), "{legacy:?}");
    }
}
