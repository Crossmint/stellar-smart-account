//! Spending sequences for one Standard signer with token policies: random
//! transfer batches, Admin co-signatures, plugin rejections and time steps.
//!
//! Properties: POL-1, POL-4, ROB-1. Regression tests: WAL-14162, WAL-14163.

extern crate alloc;
extern crate std;

use std::vec::Vec as StdVec;

use proptest::prelude::*;
use soroban_sdk::auth::{Context, ContractContext};
use soroban_sdk::testutils::{Address as _, Ledger as _};
use soroban_sdk::{Address, BytesN, Env, IntoVal, Symbol, Vec};

use super::world::{
    call_as_account, check, check_auth, key_ring, new_env, plugin, Key, Outcome, Proof, START_TIME,
};
use crate::account::SmartAccount;
use crate::error::Error;
use smart_account_interfaces::{
    SignerPolicy, SignerRole, SpendTrackerKey, SpendingTracker, TokenTransferPolicy,
};

const LIMITS: [i128; 4] = [1, 100, 1000, i128::MAX];
const WINDOWS: [u64; 4] = [0, 1, 60, 86_400];
const ADMIN: usize = 0;
const AGENT: usize = 1;

#[derive(Clone, Copy, Debug)]
struct PolicySpec {
    limit: i128,
    window: u64,
}

/// A transfer amount relative to the limit of the policy on the token.
#[derive(Clone, Copy, Debug)]
enum Amount {
    Zero,
    One,
    Half,
    Full,
    OverByOne,
    Max,
    Small(u16),
}

impl Amount {
    fn value(self, limit: i128) -> i128 {
        match self {
            Amount::Zero => 0,
            Amount::One => 1,
            Amount::Half => limit / 2,
            Amount::Full => limit,
            Amount::OverByOne => limit.saturating_add(1),
            Amount::Max => i128::MAX,
            Amount::Small(value) => value as i128,
        }
    }
}

#[derive(Clone, Debug)]
enum Op {
    /// The agent signs a batch of transfers on one token.
    Spend {
        token: usize,
        amounts: StdVec<Amount>,
        admin_cosigns: bool,
        plugin_rejects: bool,
    },
    Advance {
        secs: u64,
    },
}

#[derive(Clone, Debug)]
struct Case {
    /// Policy `i` restricts the agent to token `i`. With one policy, token 1
    /// has no policy.
    policies: StdVec<PolicySpec>,
    ops: StdVec<Op>,
}

fn case() -> impl Strategy<Value = Case> {
    let policy = (
        prop::sample::select(LIMITS.to_vec()),
        prop::sample::select(WINDOWS.to_vec()),
    )
        .prop_map(|(limit, window)| PolicySpec { limit, window });
    let amount = prop_oneof![
        Just(Amount::Zero),
        Just(Amount::One),
        Just(Amount::Half),
        Just(Amount::Full),
        Just(Amount::OverByOne),
        Just(Amount::Max),
        any::<u16>().prop_map(Amount::Small),
    ];
    let spend = (
        0usize..2,
        prop::collection::vec(amount, 1..=3),
        prop::bool::weighted(0.2),
        prop::bool::weighted(0.15),
    )
        .prop_map(
            |(token, amounts, admin_cosigns, plugin_rejects)| Op::Spend {
                token,
                amounts,
                admin_cosigns,
                plugin_rejects,
            },
        );
    let advance = prop::sample::select(std::vec![1u64, 30, 59, 60, 61, 3600, 86_400])
        .prop_map(|secs| Op::Advance { secs });
    (
        prop::collection::vec(policy, 1..=2),
        prop::collection::vec(prop_oneof![4 => spend, 1 => advance], 1..=30),
    )
        .prop_map(|(policies, ops)| Case { policies, ops })
}

/// The spending state that POL-1 defines for one policy.
#[derive(Clone, Copy, Debug)]
struct Window {
    start: u64,
    spent: i128,
    /// Sum of each amount that the policy authorized, over all windows.
    lifetime: i128,
}

fn policy_id(env: &Env, index: usize) -> BytesN<32> {
    BytesN::from_array(env, &[index as u8 + 1; 32])
}

fn token_policy(id: BytesN<32>, token: &Address, limit: i128, window: u64) -> SignerPolicy {
    SignerPolicy::TokenTransferPolicy(TokenTransferPolicy {
        policy_id: id,
        token: token.clone(),
        limit: Some(limit),
        reset_window_secs: window,
        allowed_recipients: None,
        expiration: 0,
    })
}

fn transfers(env: &Env, token: &Address, amounts: &[i128]) -> Vec<Context> {
    Vec::from_iter(
        env,
        amounts.iter().map(|amount| {
            Context::Contract(ContractContext {
                contract: token.clone(),
                fn_name: Symbol::new(env, "transfer"),
                args: (Address::generate(env), Address::generate(env), *amount).into_val(env),
            })
        }),
    )
}

#[test]
fn spending_stays_within_the_window_limit() {
    check(64, case(), |case| {
        let env = new_env();
        let keys = key_ring();
        let tokens = [Address::generate(&env), Address::generate(&env)];
        let plugin_address = env.register(plugin::ModelPlugin, (plugin::ACCEPT, false));
        let mut policies = Vec::new(&env);
        for (index, spec) in case.policies.iter().enumerate() {
            policies.push_back(token_policy(
                policy_id(&env, index),
                &tokens[index],
                spec.limit,
                spec.window,
            ));
        }
        let signers = Vec::from_array(
            &env,
            [
                keys[ADMIN].signer(&env, SignerRole::Admin),
                keys[AGENT].signer(&env, SignerRole::Standard(Some(policies), 0)),
            ],
        );
        let account = env.register(
            SmartAccount,
            (signers, Vec::from_array(&env, [plugin_address.clone()])),
        );
        let agent_key = keys[AGENT].signer_key(&env);

        let mut now = START_TIME;
        let mut windows: StdVec<Window> = case
            .policies
            .iter()
            .map(|_| Window {
                start: START_TIME,
                spent: 0,
                lifetime: 0,
            })
            .collect();

        for op in &case.ops {
            match op {
                Op::Advance { secs } => {
                    now += secs;
                    env.ledger().set_timestamp(now);
                }
                Op::Spend {
                    token,
                    amounts,
                    admin_cosigns,
                    plugin_rejects,
                } => {
                    let policy = case.policies.get(*token);
                    let reference = policy.map_or(100, |policy| policy.limit);
                    let amounts: StdVec<i128> = amounts
                        .iter()
                        .map(|amount| amount.value(reference))
                        .collect();
                    let total = amounts
                        .iter()
                        .fold(0i128, |sum, amount| sum.saturating_add(*amount));

                    // POL-1 and POL-4: the agent's policy decides and records
                    // the spend only when no Admin signs and no plugin rejects.
                    let mut next = None;
                    let expected_success = if *plugin_rejects {
                        false
                    } else if *admin_cosigns {
                        true
                    } else if let Some(policy) = policy {
                        let window = windows[*token];
                        let reset = policy.window > 0 && now - window.start >= policy.window;
                        let base = if reset { 0 } else { window.spent };
                        let spent = base.saturating_add(total);
                        if spent <= policy.limit {
                            next = Some(Window {
                                start: if reset { now } else { window.start },
                                spent,
                                lifetime: window.lifetime.saturating_add(total),
                            });
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    plugin::ModelPluginClient::new(&env, &plugin_address).set_on_auth(
                        &if *plugin_rejects {
                            plugin::REJECT
                        } else {
                            plugin::ACCEPT
                        },
                    );
                    let mut by: StdVec<(&Key, Proof)> = std::vec![(&keys[AGENT], Proof::Valid)];
                    if *admin_cosigns {
                        by.push((&keys[ADMIN], Proof::Valid));
                    }
                    let outcome = check_auth(
                        &env,
                        &account,
                        &by,
                        &transfers(&env, &tokens[*token], &amounts),
                    );

                    outcome.no_trap()?;
                    prop_assert_eq!(
                        outcome == Outcome::Success,
                        expected_success,
                        "{:?} at {} with {:?}",
                        op,
                        now,
                        windows
                    );
                    if let Some(window) = next {
                        windows[*token] = window;
                    }
                }
            }

            for (index, spec) in case.policies.iter().enumerate() {
                let stored = env.as_contract(&account, || {
                    env.storage()
                        .persistent()
                        .get::<SpendTrackerKey, SpendingTracker>(&SpendTrackerKey::TokenSpend(
                            policy_id(&env, index),
                            agent_key.clone(),
                        ))
                });
                let window = windows[index];
                prop_assert_eq!(
                    stored,
                    Some(SpendingTracker {
                        spent: window.spent,
                        window_start: window.start,
                    }),
                    "policy {}",
                    index
                );
                if spec.window == 0 {
                    prop_assert!(window.lifetime <= spec.limit);
                }
            }
        }
        Ok(())
    });
}

// ============================================================================
// Known defects
// ============================================================================

fn account_with_admin(env: &Env, keys: &[Key]) -> Address {
    env.register(
        SmartAccount,
        (
            Vec::from_array(env, [keys[ADMIN].signer(env, SignerRole::Admin)]),
            Vec::<Address>::new(env),
        ),
    )
}

fn add_agent(env: &Env, keys: &[Key], account: &Address, policies: Vec<SignerPolicy>) -> Outcome {
    let agent = keys[AGENT].signer(env, SignerRole::Standard(Some(policies), 0));
    call_as_account(
        env,
        account,
        "add_signer",
        Vec::from_array(env, [agent.into_val(env)]),
        &[(&keys[ADMIN], Proof::Valid)],
    )
}

/// POL-8.
#[test]
#[ignore = "WAL-14162: add_signer accepts two policies with one policy_id"]
fn wal_14162_rejects_two_policies_with_one_id() {
    let env = new_env();
    let keys = key_ring();
    let account = account_with_admin(&env, &keys);
    let shared = policy_id(&env, 0);
    let policies = Vec::from_array(
        &env,
        [
            token_policy(shared.clone(), &Address::generate(&env), 100, 0),
            token_policy(shared, &Address::generate(&env), 100, 86_400),
        ],
    );

    let outcome = add_agent(&env, &keys, &account, policies);

    assert_eq!(outcome, Outcome::Failed(Error::InvalidPolicy as u32));
}

/// ROB-1 and ROB-2.
#[test]
#[ignore = "WAL-14163: tracker_extend_to overflows for windows near u32::MAX * 5 seconds"]
fn wal_14163_large_reset_window_does_not_trap() {
    let env = new_env();
    let keys = key_ring();
    let account = account_with_admin(&env, &keys);
    let window = u32::MAX as u64 * 5;
    let policies = Vec::from_array(
        &env,
        [token_policy(
            policy_id(&env, 0),
            &Address::generate(&env),
            100,
            window,
        )],
    );

    let outcome = add_agent(&env, &keys, &account, policies);

    assert!(!matches!(outcome, Outcome::Trap(_)), "{:?}", outcome);
}
