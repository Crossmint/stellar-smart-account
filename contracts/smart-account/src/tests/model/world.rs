//! Keys that sign for real, calls that pass through the account's own
//! `__check_auth`, and contracts with a fixed behavior for plugins and
//! external policies.

extern crate std;

use std::sync::atomic::{AtomicI64, Ordering};
use std::vec::Vec as StdVec;

use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestCaseResult, TestRunner};
use sha2::{Digest, Sha256};
use soroban_sdk::auth::{Context, ContractContext};
use soroban_sdk::testutils::{BytesN as _, EnvTestConfig, Ledger as _};
use soroban_sdk::xdr::{
    Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs, Limits,
    ScAddress, ScErrorCode, ScErrorType, ScSymbol, ScVal, SorobanAddressCredentials,
    SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    SorobanCredentials, VecM, WriteXdr,
};
use soroban_sdk::{
    Address, Bytes, BytesN, Env, IntoVal, InvokeError, Map, Symbol, TryFromVal, Val, Vec,
};

use crate::auth::proof::{SignatureProofs, SignerProof};
use crate::tests::external_policy_test::{MockPolicy, MockPolicyClient};
use crate::tests::test_utils::{
    Ed25519TestSigner, Secp256r1TestSigner, TestSignerTrait as _, WebauthnTestSigner,
    WEBAUTHN_FLAG_UP,
};
use smart_account_interfaces::{
    Ed25519Signer, MultisigMember, MultisigSigner, Secp256r1Signer, Signer, SignerKey, SignerRole,
};

/// Ledger time when each test case starts. Far from 0, so a time in the past
/// is still a valid expiration.
pub const START_TIME: u64 = 1_000_000;

pub fn new_env() -> Env {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.ledger().set_timestamp(START_TIME);
    env
}

/// Runs `test` on `default_cases` generated inputs. `PROPTEST_CASES` overrides
/// the count.
pub fn check<S: Strategy>(
    default_cases: u32,
    strategy: S,
    test: impl Fn(S::Value) -> TestCaseResult,
) {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default_cases);
    let mut runner = TestRunner::new(Config {
        cases,
        failure_persistence: None,
        max_shrink_iters: 2048,
        ..Config::default()
    });
    if let Err(error) = runner.run(&strategy, test) {
        panic!("{}", error);
    }
}

// ============================================================================
// Keys
// ============================================================================

pub enum Key {
    Ed25519(Ed25519TestSigner),
    Secp256r1(Secp256r1TestSigner),
    Webauthn(WebauthnTestSigner),
    Multisig {
        id: [u8; 32],
        members: StdVec<Ed25519TestSigner>,
        threshold: u32,
    },
}

pub const RING_SIZE: usize = 6;

/// Three Ed25519 keys, one secp256r1 key, one WebAuthn key and one 2-of-3
/// multisig, in this order.
pub fn key_ring() -> StdVec<Key> {
    let mut webauthn = WebauthnTestSigner::generate(SignerRole::Admin);
    webauthn.key_id = *b"model-credential-0";
    std::vec![
        Key::Ed25519(Ed25519TestSigner::generate(SignerRole::Admin)),
        Key::Ed25519(Ed25519TestSigner::generate(SignerRole::Admin)),
        Key::Ed25519(Ed25519TestSigner::generate(SignerRole::Admin)),
        Key::Secp256r1(Secp256r1TestSigner::generate(SignerRole::Admin)),
        Key::Webauthn(webauthn),
        Key::Multisig {
            id: [0xAB; 32],
            members: (0..3)
                .map(|_| Ed25519TestSigner::generate(SignerRole::Admin))
                .collect(),
            threshold: 2,
        },
    ]
}

/// How a key signs. Each value except `Valid` must make `__check_auth` fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    Valid,
    /// A real signature over another payload.
    OtherPayload,
    /// A proof variant that does not match the key type.
    WrongType,
    /// Multisig: one member proof less than the threshold. WebAuthn: no UV
    /// flag. Ed25519 and secp256r1: the same as `OtherPayload`.
    Partial,
}

pub fn proof() -> impl Strategy<Value = Proof> {
    prop_oneof![
        8 => Just(Proof::Valid),
        1 => Just(Proof::OtherPayload),
        1 => Just(Proof::WrongType),
        1 => Just(Proof::Partial),
    ]
}

impl Key {
    pub fn signer_key(&self, env: &Env) -> SignerKey {
        match self {
            Key::Ed25519(key) => SignerKey::Ed25519(key.public_key(env)),
            Key::Secp256r1(key) => SignerKey::Secp256r1(key.public_key(env)),
            Key::Webauthn(key) => SignerKey::Webauthn(Bytes::from_array(env, &key.key_id)),
            Key::Multisig { id, .. } => SignerKey::Multisig(BytesN::from_array(env, id)),
        }
    }

    pub fn signer(&self, env: &Env, role: SignerRole) -> Signer {
        match self {
            Key::Ed25519(key) => Signer::Ed25519(Ed25519Signer::new(key.public_key(env)), role),
            Key::Secp256r1(key) => {
                Signer::Secp256r1(Secp256r1Signer::new(key.public_key(env)), role)
            }
            Key::Webauthn(key) => match key.into_signer(env) {
                Signer::Webauthn(webauthn, _) => Signer::Webauthn(webauthn, role),
                other => panic!("WebauthnTestSigner gave {:?}", other),
            },
            Key::Multisig {
                id,
                members,
                threshold,
            } => {
                let mut list = Vec::new(env);
                for member in members {
                    list.push_back(MultisigMember::Ed25519(Ed25519Signer::new(
                        member.public_key(env),
                    )));
                }
                Signer::Multisig(
                    MultisigSigner::new(BytesN::from_array(env, id), list, *threshold),
                    role,
                )
            }
        }
    }

    pub fn prove(&self, env: &Env, payload: &BytesN<32>, proof: Proof) -> SignerProof {
        if proof == Proof::WrongType {
            let zeros = BytesN::from_array(env, &[0u8; 64]);
            return match self {
                Key::Ed25519(_) => SignerProof::Secp256r1(zeros),
                _ => SignerProof::Ed25519(zeros),
            };
        }
        let signs_other_payload = proof == Proof::OtherPayload
            || (proof == Proof::Partial && matches!(self, Key::Ed25519(_) | Key::Secp256r1(_)));
        let signed = if signs_other_payload {
            let digest: [u8; 32] = Sha256::digest(payload.to_array()).into();
            BytesN::from_array(env, &digest)
        } else {
            payload.clone()
        };
        match self {
            Key::Ed25519(key) => key.sign(env, &signed).1,
            Key::Secp256r1(key) => key.sign(env, &signed).1,
            Key::Webauthn(key) if proof == Proof::Partial => {
                WebauthnTestSigner {
                    signing_key: key.signing_key.clone(),
                    key_id: key.key_id,
                    role: SignerRole::Admin,
                    flags: WEBAUTHN_FLAG_UP,
                }
                .sign(env, &signed)
                .1
            }
            Key::Webauthn(key) => key.sign(env, &signed).1,
            Key::Multisig {
                members, threshold, ..
            } => {
                let count = if proof == Proof::Partial {
                    threshold - 1
                } else {
                    *threshold
                };
                let mut member_proofs = Map::new(env);
                for member in members.iter().take(count as usize) {
                    let (member_key, member_proof) = member.sign(env, &signed);
                    member_proofs.set(member_key, member_proof);
                }
                SignerProof::Multisig(member_proofs)
            }
        }
    }
}

fn signature_proofs(env: &Env, payload: &BytesN<32>, signers: &[(&Key, Proof)]) -> SignatureProofs {
    let mut proofs = Map::new(env);
    for (key, proof) in signers {
        proofs.set(key.signer_key(env), key.prove(env, payload, *proof));
    }
    SignatureProofs(proofs)
}

// ============================================================================
// Calls
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    /// The call returned this smart account error code.
    Failed(u32),
    /// `__check_auth` rejected the signing set: it returned a contract error
    /// or a signature did not verify.
    Unauthorized,
    /// The host stopped the call with an error that is none of the above.
    Trap(soroban_sdk::Error),
}

impl Outcome {
    /// ROB-1: the host never stops a call with an unexpected error.
    pub fn no_trap(self) -> TestCaseResult {
        if let Outcome::Trap(error) = self {
            return Err(TestCaseError::fail(std::format!(
                "the host trapped with {:?}",
                error
            )));
        }
        Ok(())
    }
}

fn abort() -> soroban_sdk::Error {
    soroban_sdk::Error::from_type_and_code(ScErrorType::Context, ScErrorCode::InternalError)
}

static NONCE: AtomicI64 = AtomicI64::new(1);

/// Calls `function` on the account with one authorization entry for the
/// account, signed by `signers` over the payload that the host computes.
pub fn call_as_account(
    env: &Env,
    account: &Address,
    function: &str,
    args: Vec<Val>,
    signers: &[(&Key, Proof)],
) -> Outcome {
    let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
    let signature_expiration_ledger = env.ledger().sequence() + 100;
    let xdr_args: StdVec<ScVal> = args
        .iter()
        .map(|arg| ScVal::try_from_val(env, &arg).unwrap())
        .collect();
    let invocation = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::from(account),
            function_name: ScSymbol(function.try_into().unwrap()),
            args: xdr_args.try_into().unwrap(),
        }),
        sub_invocations: VecM::default(),
    };
    let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: Hash(env.ledger().network_id().to_array()),
        nonce,
        signature_expiration_ledger,
        invocation: invocation.clone(),
    });
    let digest: [u8; 32] = Sha256::digest(preimage.to_xdr(Limits::none()).unwrap()).into();
    let payload = BytesN::from_array(env, &digest);
    let proofs: Val = signature_proofs(env, &payload, signers).into_val(env);
    // `try_call` gives the same error for a rejected authorization and for a
    // trap, so `__check_auth` first decides the authorization on its own.
    let context = Vec::from_array(
        env,
        [Context::Contract(ContractContext {
            contract: account.clone(),
            fn_name: Symbol::new(env, function),
            args: args.clone(),
        })],
    );
    let authorization =
        authorization(env.try_invoke_contract_check_auth::<soroban_sdk::Error>(
            account, &payload, proofs, &context,
        ));
    if let Outcome::Trap(_) = authorization {
        return authorization;
    }
    env.set_auths(&[SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: ScAddress::from(account),
            nonce,
            signature_expiration_ledger,
            signature: ScVal::try_from_val(env, &proofs).unwrap(),
        }),
        root_invocation: invocation,
    }]);
    let call = match env.try_invoke_contract::<Val, soroban_sdk::Error>(
        account,
        &Symbol::new(env, function),
        args,
    ) {
        Ok(_) => Outcome::Success,
        Err(Ok(error)) if error.is_type(ScErrorType::Contract) => Outcome::Failed(error.get_code()),
        Err(Ok(error)) => Outcome::Trap(error),
        Err(Err(InvokeError::Contract(code))) => Outcome::Failed(code),
        Err(Err(InvokeError::Abort)) => Outcome::Trap(abort()),
    };
    match (authorization, call) {
        (Outcome::Unauthorized, Outcome::Trap(_)) => Outcome::Unauthorized,
        (_, call) => call,
    }
}

/// A contract error or a failed signature verification from `__check_auth`
/// is a rejection. Any other error is a trap.
fn authorization(result: Result<(), Result<soroban_sdk::Error, InvokeError>>) -> Outcome {
    match result {
        Ok(()) => Outcome::Success,
        Err(Ok(error))
            if error.is_type(ScErrorType::Contract) || error.is_type(ScErrorType::Crypto) =>
        {
            Outcome::Unauthorized
        }
        Err(Ok(error)) => Outcome::Trap(error),
        Err(Err(_)) => Outcome::Trap(abort()),
    }
}

/// Calls `__check_auth` on the account with a random payload.
pub fn check_auth(
    env: &Env,
    account: &Address,
    signers: &[(&Key, Proof)],
    contexts: &Vec<Context>,
) -> Outcome {
    let payload = BytesN::<32>::random(env);
    let proofs: Val = signature_proofs(env, &payload, signers).into_val(env);
    authorization(
        env.try_invoke_contract_check_auth::<soroban_sdk::Error>(
            account, &payload, proofs, contexts,
        ),
    )
}

// ============================================================================
// Plugins and external policies
// ============================================================================

/// Registers a `MockPolicy` that answers each callback with the given mode
/// (`MODE_ALLOW`, `MODE_REJECT` or `MODE_PANIC` from `external_policy_test`).
pub fn external_policy(env: &Env, is_authorized: u32, on_add: u32, on_revoke: u32) -> Address {
    let address = env.register(MockPolicy, ());
    MockPolicyClient::new(env, &address).configure(&is_authorized, &on_add, &on_revoke);
    address
}

pub mod plugin {
    use soroban_sdk::{
        auth::Context, contract, contractimpl, panic_with_error, symbol_short, Address, Env,
        Symbol, Vec,
    };

    use crate::error::Error;

    pub const ACCEPT: u32 = 0;
    pub const REJECT: u32 = 1;
    pub const TRAP: u32 = 2;

    const ON_AUTH: Symbol = symbol_short!("on_auth");
    const INSTALL_FAILS: Symbol = symbol_short!("inst_fail");

    #[contract]
    pub struct ModelPlugin;

    #[contractimpl]
    impl ModelPlugin {
        pub fn __constructor(env: Env, on_auth: u32, install_fails: bool) {
            env.storage().instance().set(&ON_AUTH, &on_auth);
            env.storage().instance().set(&INSTALL_FAILS, &install_fails);
        }

        pub fn set_on_auth(env: Env, on_auth: u32) {
            env.storage().instance().set(&ON_AUTH, &on_auth);
        }

        pub fn on_install(env: Env, _source: Address) {
            if env
                .storage()
                .instance()
                .get::<Symbol, bool>(&INSTALL_FAILS)
                .unwrap_or(false)
            {
                panic_with_error!(&env, Error::PluginInitializationFailed);
            }
        }

        pub fn on_uninstall(_env: Env, _source: Address) {}

        pub fn on_auth(env: Env, _source: Address, _contexts: Vec<Context>) {
            match env
                .storage()
                .instance()
                .get::<Symbol, u32>(&ON_AUTH)
                .unwrap_or(ACCEPT)
            {
                REJECT => panic_with_error!(&env, Error::PluginOnAuthFailed),
                TRAP => panic!("model plugin trap"),
                _ => {}
            }
        }
    }
}

/// Keeps the first entry for each index, so a proof map or a signer list never
/// has the same key two times.
pub fn first_per_index<T: Clone>(entries: &[(usize, T)]) -> StdVec<(usize, T)> {
    let mut kept: StdVec<(usize, T)> = StdVec::new();
    for (index, value) in entries {
        if !kept.iter().any(|(seen, _)| seen == index) {
            kept.push((*index, value.clone()));
        }
    }
    kept
}
