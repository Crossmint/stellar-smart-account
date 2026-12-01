//! `__check_auth` decisions for random signer sets, proofs, contexts, plugins
//! and ledger times.
//!
//! Properties: AUTHN-1 to AUTHN-7, AUTHZ-1, AUTHZ-3 to AUTHZ-7, POL-2, POL-3,
//! POL-9, PLUG-4, ROB-1.

extern crate alloc;
extern crate std;

use std::vec::Vec as StdVec;

use proptest::prelude::*;
use soroban_sdk::auth::{
    Context, ContractContext, ContractExecutable, CreateContractHostFnContext,
};
use soroban_sdk::testutils::{Address as _, BytesN as _, Ledger as _};
use soroban_sdk::{Address, BytesN, Env, IntoVal, Symbol, Val, Vec};

use super::world::{
    check, check_auth, external_policy, first_per_index, key_ring, new_env, plugin, proof, Key,
    Outcome, Proof, RING_SIZE, START_TIME,
};
use crate::account::SmartAccount;
use crate::tests::external_policy_test::{MODE_ALLOW, MODE_PANIC, MODE_REJECT};
use smart_account_interfaces::{ExternalPolicy, SignerPolicy, SignerRole, TokenTransferPolicy};

/// A Standard signer that expires does so at this time.
const SIGNER_EXPIRES_AT: u64 = START_TIME + 1000;
/// A policy that expires does so at this time.
const POLICY_EXPIRES_AT: u64 = START_TIME + 500;
const LIMITS: [i128; 4] = [1, 100, 1000, i128::MAX];
/// Tokens 0 and 1 can have policies. Token 2 never has one.
const TOKENS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum External {
    Allow,
    Reject,
    Trap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Recipients {
    Any,
    Allowed,
    Nobody,
}

#[derive(Clone, Copy, Debug)]
enum PolicySpec {
    Token {
        token: usize,
        limit: Option<i128>,
        recipients: Recipients,
        expires: bool,
    },
    External(External),
}

#[derive(Clone, Debug)]
enum RoleSpec {
    Admin,
    Standard {
        expires: bool,
        policies: Option<StdVec<PolicySpec>>,
    },
}

#[derive(Clone, Copy, Debug)]
enum Amount {
    Zero,
    One,
    Small(u16),
    Max,
    Negative,
}

impl Amount {
    fn value(self) -> i128 {
        match self {
            Amount::Zero => 0,
            Amount::One => 1,
            Amount::Small(value) => value as i128,
            Amount::Max => i128::MAX,
            Amount::Negative => -1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Recipient {
    Allowed,
    Other,
    NotAnAddress,
}

#[derive(Clone, Copy, Debug)]
enum Ctx {
    SelfCall,
    Transfer {
        token: usize,
        to: Recipient,
        amount: Amount,
    },
    TransferWithTwoArgs {
        token: usize,
    },
    TransferWithU32Amount {
        token: usize,
    },
    Approve {
        token: usize,
    },
    CreateContract,
}

#[derive(Clone, Debug)]
struct Case {
    signers: StdVec<(usize, RoleSpec)>,
    plugins: StdVec<u32>,
    by: StdVec<(usize, Proof)>,
    contexts: StdVec<Ctx>,
    time: u64,
}

fn policy() -> impl Strategy<Value = PolicySpec> {
    let token = (
        0usize..2,
        prop_oneof![
            1 => Just(None),
            3 => prop::sample::select(LIMITS.to_vec()).prop_map(Some),
        ],
        prop_oneof![
            Just(Recipients::Any),
            Just(Recipients::Allowed),
            Just(Recipients::Nobody)
        ],
        any::<bool>(),
    )
        .prop_map(|(token, limit, recipients, expires)| PolicySpec::Token {
            token,
            limit,
            recipients,
            expires,
        });
    let external = prop_oneof![
        Just(External::Allow),
        Just(External::Reject),
        Just(External::Trap)
    ]
    .prop_map(PolicySpec::External);
    prop_oneof![3 => token, 1 => external]
}

fn role() -> impl Strategy<Value = RoleSpec> {
    let policies = prop_oneof![
        1 => Just(None),
        2 => prop::collection::vec(policy(), 1..=2).prop_map(Some),
    ];
    prop_oneof![
        1 => Just(RoleSpec::Admin),
        3 => (any::<bool>(), policies)
            .prop_map(|(expires, policies)| RoleSpec::Standard { expires, policies }),
    ]
}

fn amount() -> impl Strategy<Value = Amount> {
    prop_oneof![
        Just(Amount::Zero),
        Just(Amount::One),
        any::<u16>().prop_map(Amount::Small),
        Just(Amount::Max),
        Just(Amount::Negative),
    ]
}

fn context() -> impl Strategy<Value = Ctx> {
    let recipient = prop_oneof![
        3 => Just(Recipient::Allowed),
        1 => Just(Recipient::Other),
        1 => Just(Recipient::NotAnAddress),
    ];
    prop_oneof![
        1 => Just(Ctx::SelfCall),
        6 => (0..TOKENS, recipient, amount())
            .prop_map(|(token, to, amount)| Ctx::Transfer { token, to, amount }),
        1 => (0..TOKENS).prop_map(|token| Ctx::TransferWithTwoArgs { token }),
        1 => (0..TOKENS).prop_map(|token| Ctx::TransferWithU32Amount { token }),
        1 => (0..TOKENS).prop_map(|token| Ctx::Approve { token }),
        1 => Just(Ctx::CreateContract),
    ]
}

fn case() -> impl Strategy<Value = Case> {
    let signers = prop::collection::vec((1..RING_SIZE, role()), 0..=4).prop_map(|mut rest| {
        rest.insert(0, (0, RoleSpec::Admin));
        rest
    });
    // WAL-14167: a plugin that traps blocks the check. Add `plugin::TRAP`
    // when the fix merges.
    let plugins = prop::collection::vec(
        prop_oneof![3 => Just(plugin::ACCEPT), 1 => Just(plugin::REJECT)],
        0..=2,
    );
    (
        signers,
        plugins,
        prop::collection::vec((0..RING_SIZE, proof()), 0..=3),
        prop::collection::vec(context(), 1..=3),
        prop::sample::select(std::vec![0u64, 500, 501, 1000, 1001]),
    )
        .prop_map(|(signers, plugins, by, contexts, time)| Case {
            signers,
            plugins,
            by,
            contexts,
            time: START_TIME + time,
        })
}

// ============================================================================
// Rules
// ============================================================================

/// POL-2 and POL-3 for one `TokenTransferPolicy` with an empty spending
/// tracker. Totals above `i128::MAX` count as `i128::MAX`.
fn token_policy_authorizes(
    token: usize,
    limit: Option<i128>,
    recipients: Recipients,
    expires: bool,
    contexts: &[Ctx],
    now: u64,
) -> bool {
    if expires && now > POLICY_EXPIRES_AT {
        return false;
    }
    let mut total: i128 = 0;
    for context in contexts {
        let Ctx::Transfer {
            token: called,
            to,
            amount,
        } = *context
        else {
            return false;
        };
        let recipient_allowed = match recipients {
            Recipients::Any => true,
            Recipients::Allowed => to == Recipient::Allowed,
            Recipients::Nobody => false,
        };
        if called != token || !recipient_allowed || amount.value() < 0 {
            return false;
        }
        total = total.saturating_add(amount.value());
    }
    limit.is_none_or(|limit| total <= limit)
}

fn policy_authorizes(policy: &PolicySpec, contexts: &[Ctx], now: u64) -> bool {
    match *policy {
        PolicySpec::Token {
            token,
            limit,
            recipients,
            expires,
        } => token_policy_authorizes(token, limit, recipients, expires, contexts, now),
        PolicySpec::External(behavior) => behavior == External::Allow,
    }
}

/// AUTHZ-1 and AUTHZ-3 to AUTHZ-5.
fn role_authorizes(role: &RoleSpec, contexts: &[Ctx], now: u64) -> bool {
    match role {
        RoleSpec::Admin => true,
        RoleSpec::Standard { policies, .. } => {
            if contexts
                .iter()
                .any(|context| matches!(context, Ctx::SelfCall))
            {
                return false;
            }
            match policies {
                None => true,
                Some(list) => list
                    .iter()
                    .any(|policy| policy_authorizes(policy, contexts, now)),
            }
        }
    }
}

/// The decision that `security/properties.md` requires for this case.
fn expected_success(case: &Case, signers: &[(usize, RoleSpec)], by: &[(usize, Proof)]) -> bool {
    let role_of = |key: usize| {
        signers
            .iter()
            .find(|(index, _)| *index == key)
            .map(|(_, role)| role)
    };
    let authenticated = !by.is_empty()
        && by.iter().all(|(key, proof)| {
            *proof == Proof::Valid
                && match role_of(*key) {
                    None => false,
                    Some(RoleSpec::Standard { expires, .. }) => {
                        !(*expires && case.time > SIGNER_EXPIRES_AT)
                    }
                    Some(RoleSpec::Admin) => true,
                }
        });
    let authorized = by.iter().any(|(key, _)| {
        role_of(*key).is_some_and(|role| role_authorizes(role, &case.contexts, case.time))
    });
    let vetoed = case.plugins.contains(&plugin::REJECT);
    authenticated && authorized && !vetoed
}

// ============================================================================
// Fixture
// ============================================================================

struct Fixture {
    env: Env,
    account: Address,
    tokens: StdVec<Address>,
    allowed: Address,
    other: Address,
    externals: [Address; 3],
}

impl Fixture {
    fn new(case: &Case, keys: &[Key], signers: &[(usize, RoleSpec)]) -> Self {
        let env = new_env();
        let tokens = (0..TOKENS).map(|_| Address::generate(&env)).collect();
        let allowed = Address::generate(&env);
        let other = Address::generate(&env);
        let externals = [
            external_policy(&env, MODE_ALLOW, MODE_ALLOW, MODE_ALLOW),
            external_policy(&env, MODE_REJECT, MODE_ALLOW, MODE_ALLOW),
            external_policy(&env, MODE_PANIC, MODE_ALLOW, MODE_ALLOW),
        ];
        let plugins: Vec<Address> = Vec::from_iter(
            &env,
            case.plugins
                .iter()
                .map(|on_auth| env.register(plugin::ModelPlugin, (*on_auth, false))),
        );
        let mut fixture = Fixture {
            account: allowed.clone(),
            env,
            tokens,
            allowed,
            other,
            externals,
        };
        let mut list = Vec::new(&fixture.env);
        for (key, spec) in signers {
            list.push_back(keys[*key].signer(&fixture.env, fixture.role(*key, spec)));
        }
        fixture.account = fixture.env.register(SmartAccount, (list, plugins));
        fixture.env.ledger().set_timestamp(case.time);
        fixture
    }

    fn role(&self, key: usize, spec: &RoleSpec) -> SignerRole {
        let env = &self.env;
        match spec {
            RoleSpec::Admin => SignerRole::Admin,
            RoleSpec::Standard { expires, policies } => {
                let policies = policies.as_ref().map(|list| {
                    let mut policies = Vec::new(env);
                    for (position, spec) in list.iter().enumerate() {
                        policies.push_back(self.policy(key * 4 + position, spec));
                    }
                    policies
                });
                SignerRole::Standard(policies, if *expires { SIGNER_EXPIRES_AT } else { 0 })
            }
        }
    }

    fn policy(&self, id: usize, spec: &PolicySpec) -> SignerPolicy {
        let env = &self.env;
        match *spec {
            PolicySpec::Token {
                token,
                limit,
                recipients,
                expires,
            } => SignerPolicy::TokenTransferPolicy(TokenTransferPolicy {
                policy_id: BytesN::from_array(env, &[id as u8 + 1; 32]),
                token: self.tokens[token].clone(),
                limit,
                reset_window_secs: 0,
                allowed_recipients: match recipients {
                    Recipients::Any => None,
                    Recipients::Allowed => Some(Vec::from_array(env, [self.allowed.clone()])),
                    Recipients::Nobody => Some(Vec::new(env)),
                },
                expiration: if expires { POLICY_EXPIRES_AT } else { 0 },
            }),
            PolicySpec::External(behavior) => SignerPolicy::ExternalPolicy(ExternalPolicy {
                policy_address: self.externals[behavior as usize].clone(),
            }),
        }
    }

    fn context(&self, context: &Ctx) -> Context {
        let env = &self.env;
        let call = |contract: &Address, function: &str, args: Vec<Val>| {
            Context::Contract(ContractContext {
                contract: contract.clone(),
                fn_name: Symbol::new(env, function),
                args,
            })
        };
        let from = Address::generate(env);
        match *context {
            Ctx::SelfCall => call(&self.account, "add_signer", Vec::new(env)),
            Ctx::Transfer { token, to, amount } => {
                let to: Val = match to {
                    Recipient::Allowed => self.allowed.into_val(env),
                    Recipient::Other => self.other.into_val(env),
                    Recipient::NotAnAddress => Symbol::new(env, "nobody").into_val(env),
                };
                call(
                    &self.tokens[token],
                    "transfer",
                    (from, to, amount.value()).into_val(env),
                )
            }
            Ctx::TransferWithTwoArgs { token } => call(
                &self.tokens[token],
                "transfer",
                (from, self.allowed.clone()).into_val(env),
            ),
            Ctx::TransferWithU32Amount { token } => call(
                &self.tokens[token],
                "transfer",
                (from, self.allowed.clone(), 1u32).into_val(env),
            ),
            Ctx::Approve { token } => call(
                &self.tokens[token],
                "approve",
                (from, self.allowed.clone(), 1i128, 100u32).into_val(env),
            ),
            Ctx::CreateContract => Context::CreateContractHostFn(CreateContractHostFnContext {
                executable: ContractExecutable::Wasm(BytesN::random(env)),
                salt: BytesN::random(env),
            }),
        }
    }
}

#[test]
fn check_auth_decision_follows_the_rules() {
    check(256, case(), |case| {
        let keys = key_ring();
        let signers = first_per_index(&case.signers);
        let by = first_per_index(&case.by);
        let fixture = Fixture::new(&case, &keys, &signers);
        let contexts = Vec::from_iter(
            &fixture.env,
            case.contexts.iter().map(|context| fixture.context(context)),
        );
        let proofs: StdVec<(&Key, Proof)> = by
            .iter()
            .map(|(key, proof)| (&keys[*key], *proof))
            .collect();

        let outcome = check_auth(&fixture.env, &fixture.account, &proofs, &contexts);

        outcome.no_trap()?;
        prop_assert_eq!(
            outcome == Outcome::Success,
            expected_success(&case, &signers, &by),
            "got {:?}",
            outcome
        );
        Ok(())
    });
}

/// PLUG-4.
#[test]
#[ignore = "WAL-14167: a plugin that traps in on_auth blocks every authorization"]
fn wal_14167_trapping_plugin_does_not_block() {
    let keys = key_ring();
    let case = Case {
        signers: std::vec![(0, RoleSpec::Admin)],
        plugins: std::vec![plugin::TRAP],
        by: std::vec![(0, Proof::Valid)],
        contexts: std::vec![Ctx::SelfCall],
        time: START_TIME,
    };
    let fixture = Fixture::new(&case, &keys, &case.signers);
    let contexts = Vec::from_array(&fixture.env, [fixture.context(&Ctx::SelfCall)]);

    let outcome = check_auth(
        &fixture.env,
        &fixture.account,
        &[(&keys[0], Proof::Valid)],
        &contexts,
    );

    assert_eq!(outcome, Outcome::Success);
}
