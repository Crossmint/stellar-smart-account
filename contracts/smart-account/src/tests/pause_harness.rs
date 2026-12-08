//! Shared setup of the kill switch hardening tests: a registry owned by the
//! pauser account, version 4 wallets, and calls authorized with real signatures.
//! `native_and_wasm_tests!` runs a test on the native contracts and on the Wasm
//! files in `deploy/kill-switch-poc/wasm/`.

extern crate std;

use std::any::Any;
use std::boxed::Box;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::string::{String, ToString};

use pausable_registry::PausableRegistry;
use smart_account_interfaces::{
    PausableRegistryClient, PauseConfig, Signer, SignerKey, SmartAccountClient,
};
use soroban_sdk::{
    testutils::{Address as _, BytesN as _},
    token::{StellarAssetClient, TokenClient},
    vec,
    xdr::{ScVal, SorobanAuthorizationEntry, SorobanDelegateSignature},
    Address, Bytes, BytesN, Env, Error as HostError, IntoVal, Symbol, TryFromVal, Val, Vec,
};

use crate::{
    account::SmartAccount,
    migration::{get_contract_version, MigrationData},
    tests::test_utils::{
        contract_invocation, delegate, register_pauser_account, signature_proofs, AuthRequest,
        Credentials, Ed25519TestSigner, MlDsa65TestSigner, TestSignerTrait,
    },
};
use smart_account_interfaces::SignerRole;

const V4_WASM: &[u8] =
    include_bytes!("../../../../deploy/kill-switch-poc/wasm/smart_account_v4.wasm");
const REGISTRY_WASM: &[u8] =
    include_bytes!("../../../../deploy/kill-switch-poc/wasm/pausable_registry.wasm");

pub(super) const WALLET_PAUSED: &str = "Error(Contract, #120)";
/// What the host reports when a signature does not match the payload.
pub(super) const BAD_ML_DSA_SIGNATURE: &str = "failed verification\", ML_DSA_65";

/// Declares each listed `fn(Code)` as two tests: `native::<name>` and `wasm::<name>`.
macro_rules! native_and_wasm_tests {
    ($($name:ident),+ $(,)?) => {
        mod native {
            $(
                #[test]
                fn $name() {
                    super::$name(crate::tests::pause_harness::Code::Native);
                }
            )+
        }

        mod wasm {
            $(
                #[test]
                fn $name() {
                    super::$name(crate::tests::pause_harness::Code::Wasm);
                }
            )+
        }
    };
}
pub(super) use native_and_wasm_tests;

/// The code that runs as the version 4 wallet and as the registry.
#[derive(Clone, Copy, Debug)]
pub(super) enum Code {
    Native,
    Wasm,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Scope {
    Global,
    Project,
    Wallet,
    Release,
}

/// One contract call that an account authorizes.
pub(super) struct Call {
    pub contract: Address,
    pub function: &'static str,
    pub args: Vec<Val>,
}

pub(super) struct Fixture {
    pub env: Env,
    pub code: Code,
    pub pauser: Address,
    pub pauser_key: MlDsa65TestSigner,
    pub registry: Address,
    pub project_key: BytesN<32>,
    pub token: Address,
    /// The hash a wallet passes to `upgrade` to run version 4.
    pub v4_hash: BytesN<32>,
}

impl Fixture {
    pub fn new(code: Code) -> Self {
        let env = Env::default();
        let pauser_key = MlDsa65TestSigner::generate(SignerRole::Admin);
        let pauser = register_pauser_account(&env, &pauser_key);
        let v4_hash = match code {
            Code::Native => env.upload_at(BytesN::from_array(&env, &[4; 32]), SmartAccount),
            Code::Wasm => env
                .deployer()
                .upload_contract_wasm(Bytes::from_slice(&env, V4_WASM)),
        };
        let token_admin = Address::generate(&env);
        let token = env
            .register_stellar_asset_contract_v2(token_admin)
            .address();
        let mut fixture = Self {
            project_key: BytesN::random(&env),
            registry: pauser.clone(),
            env,
            code,
            pauser,
            pauser_key,
            token,
            v4_hash,
        };
        fixture.registry = fixture.new_registry(&fixture.pauser);
        fixture
    }

    pub fn new_registry(&self, owner: &Address) -> Address {
        match self.code {
            Code::Native => self.env.register(PausableRegistry, (owner.clone(),)),
            Code::Wasm => self.env.register(REGISTRY_WASM, (owner.clone(),)),
        }
    }

    /// The registry of this fixture with the fixture's project key.
    pub fn config(&self) -> PauseConfig {
        PauseConfig {
            registry: self.registry.clone(),
            project_key: self.project_key.clone(),
        }
    }

    /// A second registry that answers, with another project key.
    pub fn other_config(&self) -> PauseConfig {
        PauseConfig {
            registry: self.new_registry(&self.pauser),
            project_key: BytesN::random(&self.env),
        }
    }

    /// Deploys a version 4 wallet and gives it 1,000 tokens.
    pub fn create_wallet(
        &self,
        signers: Vec<Signer>,
        plugins: Vec<Address>,
        config: Option<PauseConfig>,
    ) -> Address {
        let args = (signers, plugins, config);
        let wallet = match self.code {
            Code::Native => self.env.register(SmartAccount, args),
            Code::Wasm => self.env.register(V4_WASM, args),
        };
        self.fund(&wallet);
        wallet
    }

    /// `create_wallet`, with the host's message when the constructor fails.
    pub fn try_create_wallet(
        &self,
        signers: Vec<Signer>,
        plugins: Vec<Address>,
        config: Option<PauseConfig>,
    ) -> Result<Address, String> {
        catch_unwind(AssertUnwindSafe(|| {
            self.create_wallet(signers, plugins, config)
        }))
        .map_err(panic_message)
    }

    /// A version 4 wallet with one admin and this fixture's pause config.
    pub fn wallet(&self, admin: &Ed25519TestSigner) -> Address {
        let env = &self.env;
        self.create_wallet(
            vec![env, admin.into_signer(env)],
            Vec::new(env),
            Some(self.config()),
        )
    }

    pub fn fund(&self, account: &Address) {
        self.env.mock_all_auths();
        StellarAssetClient::new(&self.env, &self.token).mint(account, &1_000);
    }

    pub fn balance(&self, account: &Address) -> i128 {
        TokenClient::new(&self.env, &self.token).balance(account)
    }

    pub fn client(&self, wallet: &Address) -> SmartAccountClient<'_> {
        SmartAccountClient::new(&self.env, wallet)
    }

    /// Writes one registry flag for `wallet`. Approvals are mocked.
    pub fn set_flag(&self, scope: Scope, wallet: &Address, value: bool) {
        self.env.mock_all_auths();
        let registry = PausableRegistryClient::new(&self.env, &self.registry);
        match scope {
            Scope::Global => registry.set_global_pause(&value),
            Scope::Project => registry.set_project_pause(&self.project_key, &value),
            Scope::Wallet => registry.set_wallet_pause(wallet, &value),
            Scope::Release => registry.set_wallet_release(wallet, &value),
        }
    }

    pub fn transfer(&self, from: &Address, to: &Address, amount: i128) -> Call {
        Call {
            contract: self.token.clone(),
            function: "transfer",
            args: (from.clone(), to.clone(), amount).into_val(&self.env),
        }
    }

    /// One authorization of `call` by `account`, with a fresh nonce.
    pub fn request(&self, account: &Address, call: &Call) -> AuthRequest {
        let env = &self.env;
        let args = call
            .args
            .iter()
            .map(|arg| ScVal::try_from_val(env, &arg).unwrap());
        let invocation = contract_invocation(&call.contract, call.function, args.collect());
        AuthRequest::new(env, account, invocation)
    }

    /// The pauser account as a delegate that signs `payload`.
    pub fn cosignature(&self, payload: &BytesN<32>) -> SorobanDelegateSignature {
        let proofs = signature_proofs(&self.env, [self.pauser_key.sign(&self.env, payload)]);
        delegate(&self.pauser, proofs)
    }

    /// Runs `call` with `entries` as the only authorization. An error is the
    /// host's message, which names the contract error of a failed `__check_auth`.
    pub fn run(&self, call: &Call, entries: &[SorobanAuthorizationEntry]) -> Result<(), String> {
        let env = &self.env;
        env.set_auths(entries);
        let function = Symbol::new(env, call.function);
        catch_unwind(AssertUnwindSafe(|| {
            env.invoke_contract::<Val>(&call.contract, &function, call.args.clone());
        }))
        .map_err(panic_message)
    }

    /// Runs `call` with one entry for `wallet` signed by `signer`. The entry
    /// carries the delegates that `delegates` builds from the signed payload.
    pub fn call_with_delegates(
        &self,
        wallet: &Address,
        signer: &impl TestSignerTrait,
        call: &Call,
        delegates: impl FnOnce(&AuthRequest, &BytesN<32>) -> std::vec::Vec<SorobanDelegateSignature>,
    ) -> Result<(), String> {
        let env = &self.env;
        let request = self.request(wallet, call);
        let payload = request.payload(env, Credentials::WithDelegates);
        let proofs = signature_proofs(env, [signer.sign(env, &payload)]);
        let delegates = delegates(&request, &payload);
        let entry = request.entry(Credentials::WithDelegates, proofs, delegates);
        self.run(call, &[entry])
    }

    /// Runs `call` signed by `signer` for `wallet`, with the pauser's
    /// co-signature when `cosigned`.
    pub fn call(
        &self,
        wallet: &Address,
        signer: &impl TestSignerTrait,
        call: &Call,
        cosigned: bool,
    ) -> Result<(), String> {
        if cosigned {
            return self.call_with_delegates(wallet, signer, call, |_, payload| {
                std::vec![self.cosignature(payload)]
            });
        }
        let env = &self.env;
        let request = self.request(wallet, call);
        let payload = request.payload(env, Credentials::AddressV2);
        let proofs = signature_proofs(env, [signer.sign(env, &payload)]);
        let entry = request.entry(Credentials::AddressV2, proofs, std::vec![]);
        self.run(call, &[entry])
    }

    /// Runs the wallet's `upgrade` to version 4. Approvals are mocked.
    pub fn upgrade(&self, wallet: &Address) {
        let env = &self.env;
        env.mock_all_auths();
        let args = (self.v4_hash.clone(),).into_val(env);
        env.invoke_contract::<()>(wallet, &Symbol::new(env, "upgrade"), args);
    }

    /// Runs the wallet's `migrate` and returns the error of a refusal.
    /// Approvals are mocked.
    pub fn migrate(&self, wallet: &Address, data: MigrationData) -> Result<(), HostError> {
        let env = &self.env;
        env.mock_all_auths();
        let function = Symbol::new(env, "migrate");
        let args = (data,).into_val(env);
        match env.try_invoke_contract::<(), HostError>(wallet, &function, args) {
            Ok(_) => Ok(()),
            Err(Ok(error)) => Err(error),
            Err(Err(error)) => panic!("migrate failed without an error value: {error:?}"),
        }
    }

    pub fn version(&self, wallet: &Address) -> u32 {
        self.env
            .as_contract(wallet, || get_contract_version(&self.env))
    }

    /// True between a wallet's `upgrade` and its `migrate`.
    pub fn migration_pending(&self, wallet: &Address) -> bool {
        self.env
            .as_contract(wallet, || upgradeable::can_complete_migration(&self.env))
    }
}

fn panic_message(panic: Box<dyn Any + Send>) -> String {
    let message = panic.downcast_ref::<String>().cloned();
    message.unwrap_or_else(|| "non-string panic".to_string())
}

pub(super) fn signer_key(env: &Env, signer: &Ed25519TestSigner) -> SignerKey {
    SignerKey::Ed25519(signer.public_key(env))
}

pub(super) fn assert_passes(result: Result<(), String>, case: impl core::fmt::Debug) {
    assert!(result.is_ok(), "{case:?}: {result:?}");
}

/// Asserts that the call failed and that the host's message holds `fragment`.
pub(super) fn assert_refused(
    result: Result<(), String>,
    fragment: &str,
    case: impl core::fmt::Debug,
) {
    match result {
        Ok(()) => panic!("{case:?}: expected {fragment}, but the call passed"),
        Err(message) => assert!(
            message.contains(fragment),
            "{case:?}: expected {fragment}, got {message}"
        ),
    }
}
