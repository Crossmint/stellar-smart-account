//! The pauser's co-signature approves one call of one wallet, once. It does not
//! replace the wallet's own signers, plugins or policies.

extern crate std;

use smart_account_interfaces::{
    ExternalPolicy, PolicyError, SignerKey, SignerPolicy, SignerRole, SmartAccountPolicy,
    TokenTransferPolicy,
};
use soroban_sdk::{
    auth::Context,
    contract, contractimpl, panic_with_error, symbol_short,
    testutils::{Address as _, BytesN as _, Ledger as _},
    vec, Address, BytesN, Env, IntoVal, Symbol, Vec,
};

use crate::{
    auth::proof::SignerProof,
    error::Error,
    tests::{
        delegated_cosign_test::CoSignedWallet,
        pause_harness::{
            assert_passes, assert_refused, native_and_wasm_tests, Call, Code, Fixture, Scope,
            BAD_ML_DSA_SIGNATURE, WALLET_PAUSED,
        },
        plugin_test::{DummyPlugin, DummyPluginClient},
        test_utils::{
            delegate, signature_proofs, to_sc_val, AuthRequest, Credentials, Ed25519TestSigner,
            Protected, TestSignerTrait,
        },
    },
};

native_and_wasm_tests!(
    cosignature_made_for_another_request_is_refused,
    cosigned_entry_cannot_be_used_twice,
    paused_wallet_as_a_delegate_needs_the_cosignature_too,
    plugin_runs_on_a_paused_cosigned_operation,
    rejecting_plugin_blocks_a_paused_cosigned_operation,
    external_policy_decides_on_a_paused_cosigned_operation,
    spending_limit_holds_on_paused_cosigned_operations,
    cosignature_does_not_widen_what_a_signer_may_do,
);

// ============================================================================
// One wallet, one nonce, one call
// ============================================================================

/// What the pauser signed, compared with the entry that carries its signature.
#[derive(Clone, Copy, Debug)]
enum SignedFor {
    SameRequest,
    AnotherWallet,
    AnotherNonce,
    AnotherExpiration,
    AnotherAmount,
    AnotherRecipient,
    AnotherFunction,
}

fn cosignature_made_for_another_request_is_refused(code: Code) {
    let cases = [
        (SignedFor::SameRequest, None),
        (SignedFor::AnotherWallet, Some(BAD_ML_DSA_SIGNATURE)),
        (SignedFor::AnotherNonce, Some(BAD_ML_DSA_SIGNATURE)),
        (SignedFor::AnotherExpiration, Some(BAD_ML_DSA_SIGNATURE)),
        (SignedFor::AnotherAmount, Some(BAD_ML_DSA_SIGNATURE)),
        (SignedFor::AnotherRecipient, Some(BAD_ML_DSA_SIGNATURE)),
        (SignedFor::AnotherFunction, Some(BAD_ML_DSA_SIGNATURE)),
    ];
    for (signed_for, error) in cases {
        let fixture = Fixture::new(code);
        let env = &fixture.env;
        let admin = Ed25519TestSigner::generate(SignerRole::Admin);
        let wallet = fixture.wallet(&admin);
        let other_wallet = fixture.wallet(&Ed25519TestSigner::generate(SignerRole::Admin));
        fixture.set_flag(Scope::Global, &wallet, true);
        let recipient = Address::generate(env);
        let transfer = fixture.transfer(&wallet, &recipient, 10);
        let invocation_of = |call: &Call| fixture.request(&wallet, call).invocation;

        let result = fixture.call_with_delegates(&wallet, &admin, &transfer, |request, _| {
            let mut signed = AuthRequest {
                account: request.account.clone(),
                nonce: request.nonce,
                expiration: request.expiration,
                invocation: request.invocation.clone(),
            };
            match signed_for {
                SignedFor::SameRequest => {}
                SignedFor::AnotherWallet => signed.account = other_wallet.clone(),
                SignedFor::AnotherNonce => signed.nonce += 1,
                SignedFor::AnotherExpiration => signed.expiration += 1,
                SignedFor::AnotherAmount => {
                    signed.invocation = invocation_of(&fixture.transfer(&wallet, &recipient, 9))
                }
                SignedFor::AnotherRecipient => {
                    let other_recipient = Address::generate(env);
                    let other_transfer = fixture.transfer(&wallet, &other_recipient, 10);
                    signed.invocation = invocation_of(&other_transfer)
                }
                SignedFor::AnotherFunction => {
                    let live_until = env.ledger().sequence() + 100;
                    let approve = Call {
                        contract: fixture.token.clone(),
                        function: "approve",
                        args: (wallet.clone(), recipient.clone(), 10_i128, live_until)
                            .into_val(env),
                    };
                    signed.invocation = invocation_of(&approve)
                }
            }
            let signed_payload = signed.payload(env, Credentials::WithDelegates);
            std::vec![fixture.cosignature(&signed_payload)]
        });

        match error {
            None => {
                assert_passes(result, signed_for);
                assert_eq!(fixture.balance(&recipient), 10, "{signed_for:?}");
            }
            Some(fragment) => {
                assert_refused(result, fragment, signed_for);
                assert_eq!(fixture.balance(&recipient), 0, "{signed_for:?}");
            }
        }
    }
}

fn cosigned_entry_cannot_be_used_twice(code: Code) {
    let fixture = Fixture::new(code);
    let env = &fixture.env;
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let wallet = fixture.wallet(&admin);
    fixture.set_flag(Scope::Wallet, &wallet, true);
    let recipient = Address::generate(env);
    let transfer = fixture.transfer(&wallet, &recipient, 10);
    let request = fixture.request(&wallet, &transfer);
    let payload = request.payload(env, Credentials::WithDelegates);
    let entries = [request.entry(
        Credentials::WithDelegates,
        signature_proofs(env, [admin.sign(env, &payload)]),
        std::vec![fixture.cosignature(&payload)],
    )];

    let first = fixture.run(&transfer, &entries);
    let second = fixture.run(&transfer, &entries);

    assert_passes(first, "first use");
    // The host has stored the nonce of the first use.
    assert_refused(second, "Error(Auth, ExistingValue)", "second use");
    assert_eq!(fixture.balance(&recipient), 10);
}

/// `CoSignedWallet` passes its check to a version 4 wallet, as that wallet
/// passes its own check to the pauser. The paused wallet's approval then needs
/// the pauser as its own delegate, one level down.
fn paused_wallet_as_a_delegate_needs_the_cosignature_too(code: Code) {
    for cosigned in [false, true] {
        let fixture = Fixture::new(code);
        let env = &fixture.env;
        let admin = Ed25519TestSigner::generate(SignerRole::Admin);
        let wallet = fixture.wallet(&admin);
        fixture.set_flag(Scope::Wallet, &wallet, true);
        let outer_owner = Ed25519TestSigner::generate(SignerRole::Admin);
        let outer_args = (outer_owner.public_key(env), wallet.clone());
        let outer = env.register(CoSignedWallet, outer_args);
        let protected = Call {
            contract: env.register(Protected, ()),
            function: "protected",
            args: (outer.clone(),).into_val(env),
        };
        let request = fixture.request(&outer, &protected);
        let payload = request.payload(env, Credentials::WithDelegates);
        let (_, SignerProof::Ed25519(outer_signature)) = outer_owner.sign(env, &payload) else {
            unreachable!()
        };
        let mut wallet_approval =
            delegate(&wallet, signature_proofs(env, [admin.sign(env, &payload)]));
        if cosigned {
            let nested = std::vec![fixture.cosignature(&payload)];
            wallet_approval.nested_delegates = nested.try_into().unwrap();
        }
        let entry = request.entry(
            Credentials::WithDelegates,
            to_sc_val(env, outer_signature),
            std::vec![wallet_approval],
        );

        let result = fixture.run(&protected, &[entry]);

        match cosigned {
            false => assert_refused(result, WALLET_PAUSED, "no nested co-signature"),
            true => assert_passes(result, "nested co-signature"),
        }
    }
}

// ============================================================================
// Plugins and policies still run when the wallet is paused and co-signed
// ============================================================================

/// A plugin whose `on_auth` refuses every authorization.
#[contract]
pub struct RefusingPlugin;

#[contractimpl]
impl RefusingPlugin {
    pub fn on_install(_env: &Env, _source: Address) {}

    pub fn on_uninstall(_env: &Env, _source: Address) {}

    pub fn on_auth(env: &Env, _source: Address, _contexts: Vec<Context>) {
        panic_with_error!(env, Error::PluginOnAuthFailed);
    }
}

const ALLOW: Symbol = symbol_short!("allow");
const CHECKS: Symbol = symbol_short!("checks");

/// A policy that allows or denies by a stored switch and counts the checks it allowed.
#[contract]
pub struct SwitchPolicy;

#[contractimpl]
impl SwitchPolicy {
    pub fn __constructor(env: &Env, allow: bool) {
        env.storage().instance().set(&ALLOW, &allow);
    }

    pub fn allowed_checks(env: &Env) -> u32 {
        env.storage().instance().get(&CHECKS).unwrap_or(0)
    }
}

#[contractimpl]
impl SmartAccountPolicy for SwitchPolicy {
    fn on_add(_env: &Env, _source: Address, _signer_key: SignerKey) -> Result<(), PolicyError> {
        Ok(())
    }

    fn on_revoke(_env: &Env, _source: Address, _signer_key: SignerKey) -> Result<(), PolicyError> {
        Ok(())
    }

    fn is_authorized(
        env: &Env,
        _source: Address,
        _signer_key: SignerKey,
        _contexts: Vec<Context>,
    ) -> Result<(), PolicyError> {
        let storage = env.storage().instance();
        if !storage.get(&ALLOW).unwrap_or(false) {
            return Err(PolicyError::Unknown);
        }
        storage.set(&CHECKS, &(Self::allowed_checks(env) + 1));
        Ok(())
    }
}

/// A paused wallet with an admin and one more signer, and a transfer of 10 tokens from it.
struct PausedWallet {
    fixture: Fixture,
    wallet: Address,
    admin: Ed25519TestSigner,
    signer: Ed25519TestSigner,
    recipient: Address,
    transfer: Call,
}

impl PausedWallet {
    fn new(
        code: Code,
        role: impl FnOnce(&Fixture) -> SignerRole,
        plugins: impl FnOnce(&Env) -> Vec<Address>,
    ) -> Self {
        let fixture = Fixture::new(code);
        let env = fixture.env.clone();
        let admin = Ed25519TestSigner::generate(SignerRole::Admin);
        let signer = Ed25519TestSigner::generate(role(&fixture));
        let wallet = fixture.create_wallet(
            vec![&env, admin.into_signer(&env), signer.into_signer(&env)],
            plugins(&env),
            Some(fixture.config()),
        );
        fixture.set_flag(Scope::Wallet, &wallet, true);
        let recipient = Address::generate(&env);
        let transfer = fixture.transfer(&wallet, &recipient, 10);
        Self {
            fixture,
            wallet,
            admin,
            signer,
            recipient,
            transfer,
        }
    }

    fn received(&self) -> i128 {
        self.fixture.balance(&self.recipient)
    }
}

fn no_plugins(env: &Env) -> Vec<Address> {
    Vec::new(env)
}

fn plugin_runs_on_a_paused_cosigned_operation(code: Code) {
    let mut plugin = None;
    let paused = PausedWallet::new(
        code,
        |_| SignerRole::Standard(None, 0),
        |env| vec![env, plugin.insert(env.register(DummyPlugin, ())).clone()],
    );
    let PausedWallet {
        fixture,
        wallet,
        admin,
        transfer,
        ..
    } = &paused;
    let auth_count = || DummyPluginClient::new(&fixture.env, plugin.as_ref().unwrap()).get_count();

    let alone = fixture.call(wallet, admin, transfer, false);

    assert_refused(alone, WALLET_PAUSED, "no co-signature");
    assert_eq!(auth_count(), 0);

    let cosigned = fixture.call(wallet, admin, transfer, true);

    assert_passes(cosigned, "co-signed");
    assert_eq!(auth_count(), 1);
}

fn rejecting_plugin_blocks_a_paused_cosigned_operation(code: Code) {
    let paused = PausedWallet::new(
        code,
        |_| SignerRole::Standard(None, 0),
        |env| vec![env, env.register(RefusingPlugin, ())],
    );

    let cosigned = paused
        .fixture
        .call(&paused.wallet, &paused.admin, &paused.transfer, true);

    assert_refused(cosigned, "Error(Contract, #103)", "plugin refuses");
    assert_eq!(paused.received(), 0);
}

fn external_policy_decides_on_a_paused_cosigned_operation(code: Code) {
    for allow in [true, false] {
        let mut policy = None;
        let paused = PausedWallet::new(
            code,
            |fixture| {
                let policy_address = fixture.env.register(SwitchPolicy, (allow,));
                let external = ExternalPolicy {
                    policy_address: policy.insert(policy_address).clone(),
                };
                let policies = vec![&fixture.env, SignerPolicy::ExternalPolicy(external)];
                SignerRole::Standard(Some(policies), 0)
            },
            no_plugins,
        );
        let fixture = &paused.fixture;

        let cosigned = fixture.call(&paused.wallet, &paused.signer, &paused.transfer, true);

        let allowed_checks =
            SwitchPolicyClient::new(&fixture.env, policy.as_ref().unwrap()).allowed_checks();
        match allow {
            true => {
                assert_passes(cosigned, "policy allows");
                assert_eq!((paused.received(), allowed_checks), (10, 1));
            }
            false => {
                assert_refused(cosigned, "Error(Contract, #60)", "policy denies");
                assert_eq!((paused.received(), allowed_checks), (0, 0));
            }
        }
    }
}

fn spending_limit_holds_on_paused_cosigned_operations(code: Code) {
    let paused = PausedWallet::new(
        code,
        |fixture| {
            let limit = TokenTransferPolicy {
                policy_id: BytesN::random(&fixture.env),
                token: fixture.token.clone(),
                limit: Some(10),
                reset_window_secs: 0,
                allowed_recipients: None,
                expiration: 0,
            };
            let policies = vec![&fixture.env, SignerPolicy::TokenTransferPolicy(limit)];
            SignerRole::Standard(Some(policies), 0)
        },
        no_plugins,
    );
    let fixture = &paused.fixture;

    let within_limit = fixture.call(&paused.wallet, &paused.signer, &paused.transfer, true);
    let over_limit = fixture.call(&paused.wallet, &paused.signer, &paused.transfer, true);

    assert_passes(within_limit, "within the limit");
    assert_refused(over_limit, "Error(Contract, #60)", "over the limit");
    assert_eq!(paused.received(), 10);
}

#[derive(Clone, Copy, Debug)]
enum Overreach {
    StandardSignerAddsSigner,
    ExpiredSignerTransfers,
}

fn cosignature_does_not_widen_what_a_signer_may_do(code: Code) {
    let cases = [
        (Overreach::StandardSignerAddsSigner, "Error(Contract, #60)"),
        (Overreach::ExpiredSignerTransfers, "Error(Contract, #23)"),
    ];
    for (overreach, error) in cases {
        let expires_at = |fixture: &Fixture| fixture.env.ledger().timestamp() + 100;
        let paused = PausedWallet::new(
            code,
            |fixture| match overreach {
                Overreach::StandardSignerAddsSigner => SignerRole::Standard(None, 0),
                Overreach::ExpiredSignerTransfers => {
                    SignerRole::Standard(None, expires_at(fixture))
                }
            },
            no_plugins,
        );
        let fixture = &paused.fixture;
        let env = &fixture.env;
        let added = Ed25519TestSigner::generate(SignerRole::Admin);
        let add_signer = Call {
            contract: paused.wallet.clone(),
            function: "add_signer",
            args: (added.into_signer(env),).into_val(env),
        };
        let call = match overreach {
            Overreach::StandardSignerAddsSigner => &add_signer,
            Overreach::ExpiredSignerTransfers => {
                env.ledger().with_mut(|ledger| ledger.timestamp += 101);
                &paused.transfer
            }
        };

        let cosigned = fixture.call(&paused.wallet, &paused.signer, call, true);

        assert_refused(cosigned, error, overreach);
        let added_key = SignerKey::Ed25519(added.public_key(env));
        assert!(!fixture.client(&paused.wallet).has_signer(&added_key));
        assert_eq!(paused.received(), 0, "{overreach:?}");
    }
}
