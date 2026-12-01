//! Signer and plugin entry points, called in random sequences. Each call is
//! signed with real keys and passes through the account's own `__check_auth`.
//!
//! Properties: INIT-3, INIT-4, AUTHZ-1, AUTHZ-2, SIG-1 to SIG-8, POL-5, POL-7,
//! POL-10, PLUG-1, PLUG-2, ROB-1, ROB-3.

extern crate alloc;
extern crate std;

use std::vec::Vec as StdVec;

use proptest::prelude::*;
use proptest::test_runner::TestCaseResult;
use soroban_sdk::testutils::storage::Persistent as _;
use soroban_sdk::testutils::{Address as _, Ledger as _};
use soroban_sdk::{Address, BytesN, Env, IntoVal, Map, Symbol, TryFromVal, Val, Vec};

use super::world::{
    call_as_account, check, external_policy, first_per_index, key_ring, new_env, plugin, proof,
    Key, Outcome, Proof, RING_SIZE, START_TIME,
};
use crate::account::SmartAccount;
use crate::config::{
    ADMIN_COUNT_KEY, CONTRACT_VERSION_KEY, CURRENT_CONTRACT_VERSION, MAX_PLUGINS,
    PERSISTENT_TTL_THRESHOLD, PLUGINS_KEY,
};
use crate::error::Error;
use crate::tests::external_policy_test::{MODE_ALLOW, MODE_PANIC, MODE_REJECT};
use smart_account_interfaces::{
    ExternalPolicy, Signer, SignerKey, SignerPolicy, SignerRole, SpendTrackerKey,
    TokenTransferPolicy,
};

/// External policies by index: 0 accepts each callback, 1 rejects `on_add`,
/// 2 traps in `on_revoke`.
const EXTERNAL_POLICIES: usize = 3;
const ON_ADD_REJECTS: usize = 1;

/// Plugins by index: 0 fails `on_install`, the others accept. There are more
/// plugins than the account can install. WAL-14167: a plugin that traps in
/// `on_auth` blocks each later call; add one when the fix merges.
const PLUGINS: usize = MAX_PLUGINS as usize + 2;
const INSTALL_FAILS: usize = 0;

const POLICY_IDS: u8 = 3;

/// WAL-14163: a window near `u32::MAX * 5` seconds makes `tracker_extend_to`
/// overflow. Add such a value when the fix merges.
const WINDOWS: [u64; 5] = [0, 1, 86_400, 31_536_000, u64::MAX];

// ============================================================================
// Inputs
// ============================================================================

/// An expiration relative to the ledger time of the call.
#[derive(Clone, Copy, Debug)]
enum Expiry {
    Never,
    Past,
    Now,
    Later(u64),
}

impl Expiry {
    fn at(self, now: u64) -> u64 {
        match self {
            Expiry::Never => 0,
            Expiry::Past => now - 100,
            Expiry::Now => now,
            Expiry::Later(delay) => now + delay,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Limit {
    Unlimited,
    Zero,
    Negative,
    Positive(i128),
}

#[derive(Clone, Copy, Debug)]
enum Recipients {
    Any,
    One,
    Nobody,
}

#[derive(Clone, Copy, Debug)]
enum PolicySpec {
    Token {
        id: u8,
        token: usize,
        limit: Limit,
        window: u64,
        recipients: Recipients,
        expiry: Expiry,
    },
    External {
        policy: usize,
    },
}

#[derive(Clone, Debug)]
enum RoleSpec {
    Admin,
    Standard {
        expiry: Expiry,
        policies: Option<StdVec<PolicySpec>>,
    },
}

type SigningSet = StdVec<(usize, Proof)>;

#[derive(Clone, Debug)]
enum Op {
    Add {
        key: usize,
        role: RoleSpec,
        by: SigningSet,
    },
    Update {
        key: usize,
        role: RoleSpec,
        by: SigningSet,
    },
    Revoke {
        key: usize,
        by: SigningSet,
    },
    Install {
        plugin: usize,
        by: SigningSet,
    },
    Uninstall {
        plugin: usize,
        by: SigningSet,
    },
    Advance {
        secs: u64,
    },
    /// Calls each read-only entry point without any authorization entry.
    Read {
        key: usize,
        plugin: usize,
    },
}

#[derive(Clone, Debug)]
struct Case {
    initial: StdVec<(usize, RoleSpec)>,
    ops: StdVec<Op>,
}

fn expiry(valid: bool) -> BoxedStrategy<Expiry> {
    let later = prop::sample::select(std::vec![1u64, 100, 86_400]).prop_map(Expiry::Later);
    if valid {
        prop_oneof![Just(Expiry::Never), later].boxed()
    } else {
        prop_oneof![
            3 => Just(Expiry::Never),
            1 => Just(Expiry::Past),
            1 => Just(Expiry::Now),
            2 => later,
        ]
        .boxed()
    }
}

fn limit(valid: bool) -> BoxedStrategy<Limit> {
    let positive =
        prop::sample::select(std::vec![1i128, 1000, i128::MAX]).prop_map(Limit::Positive);
    if valid {
        prop_oneof![Just(Limit::Unlimited), positive].boxed()
    } else {
        prop_oneof![
            Just(Limit::Unlimited),
            Just(Limit::Zero),
            Just(Limit::Negative),
            positive,
        ]
        .boxed()
    }
}

fn policy(valid: bool) -> BoxedStrategy<PolicySpec> {
    let token = (
        0..POLICY_IDS,
        0usize..2,
        limit(valid),
        prop::sample::select(WINDOWS.to_vec()),
        prop_oneof![
            Just(Recipients::Any),
            Just(Recipients::One),
            Just(Recipients::Nobody)
        ],
        expiry(valid),
    )
        .prop_map(
            |(id, token, limit, window, recipients, expiry)| PolicySpec::Token {
                id,
                token,
                limit,
                window,
                recipients,
                expiry,
            },
        );
    let external_indexes = if valid {
        std::vec![0usize, 2]
    } else {
        (0..EXTERNAL_POLICIES).collect()
    };
    let external =
        prop::sample::select(external_indexes).prop_map(|policy| PolicySpec::External { policy });
    prop_oneof![3 => token, 1 => external].boxed()
}

fn role(valid: bool) -> BoxedStrategy<RoleSpec> {
    let fewest_policies = if valid { 1 } else { 0 };
    let policies = prop_oneof![
        2 => Just(None),
        3 => prop::collection::vec(policy(valid), fewest_policies..=3).prop_map(Some),
    ];
    prop_oneof![
        1 => Just(RoleSpec::Admin),
        2 => (expiry(valid), policies)
            .prop_map(|(expiry, policies)| RoleSpec::Standard { expiry, policies }),
    ]
    .boxed()
}

fn any_role() -> impl Strategy<Value = RoleSpec> {
    prop_oneof![3 => role(true), 1 => role(false)]
}

/// Two in three signing sets start with key 0, the Admin of the constructor.
fn signing_set() -> impl Strategy<Value = SigningSet> {
    prop_oneof![
        2 => prop::collection::vec((0..RING_SIZE, proof()), 0..=1).prop_map(|mut rest| {
            rest.insert(0, (0, Proof::Valid));
            rest
        }),
        1 => prop::collection::vec((0..RING_SIZE, proof()), 1..=2),
    ]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0..RING_SIZE, any_role(), signing_set())
            .prop_map(|(key, role, by)| Op::Add { key, role, by }),
        3 => (0..RING_SIZE, any_role(), signing_set())
            .prop_map(|(key, role, by)| Op::Update { key, role, by }),
        2 => (0..RING_SIZE, signing_set()).prop_map(|(key, by)| Op::Revoke { key, by }),
        2 => (0..PLUGINS, signing_set()).prop_map(|(plugin, by)| Op::Install { plugin, by }),
        1 => (0..PLUGINS, signing_set()).prop_map(|(plugin, by)| Op::Uninstall { plugin, by }),
        1 => prop::sample::select(std::vec![1u64, 60, 86_400, 10_000_000])
            .prop_map(|secs| Op::Advance { secs }),
        1 => (0..RING_SIZE, 0..PLUGINS).prop_map(|(key, plugin)| Op::Read { key, plugin }),
    ]
}

fn case() -> impl Strategy<Value = Case> {
    let initial = prop::collection::vec((1..RING_SIZE, role(true)), 0..=3).prop_map(|mut rest| {
        rest.insert(0, (0, RoleSpec::Admin));
        rest
    });
    (initial, prop::collection::vec(op(), 1..=24)).prop_map(|(initial, ops)| Case { initial, ops })
}

// ============================================================================
// Model
// ============================================================================

#[derive(Debug)]
struct Model {
    now: u64,
    signers: StdVec<Option<Signer>>,
    plugins: StdVec<bool>,
}

impl Model {
    fn role(&self, key: usize) -> Option<SignerRole> {
        self.signers[key].as_ref().map(Signer::role)
    }

    fn admins(&self) -> usize {
        (0..RING_SIZE)
            .filter(|key| self.role(*key) == Some(SignerRole::Admin))
            .count()
    }

    /// AUTHN-2 to AUTHN-6 and AUTHZ-1 for a self-call context. No plugin in
    /// this test rejects.
    fn authorizes_self_call(&self, by: &[(usize, Proof)]) -> bool {
        let authenticated = by.iter().all(|(key, proof)| {
            *proof == Proof::Valid
                && match self.role(*key) {
                    None => false,
                    Some(SignerRole::Standard(_, expiration)) => {
                        expiration == 0 || self.now <= expiration
                    }
                    Some(SignerRole::Admin) => true,
                }
        });
        authenticated
            && by
                .iter()
                .any(|(key, _)| self.role(*key) == Some(SignerRole::Admin))
    }
}

#[derive(Debug)]
enum Expected {
    Success,
    Unauthorized,
    Failed(StdVec<u32>),
}

fn code(error: Error) -> u32 {
    error as u32
}

/// SIG-8: the checks that come before any storage read.
fn shape_errors(role: &SignerRole, now: u64) -> StdVec<u32> {
    let mut errors = StdVec::new();
    if let SignerRole::Standard(policies, expiration) = role {
        if *expiration > 0 && *expiration <= now {
            errors.push(code(Error::SignerExpired));
        }
        if policies.as_ref().is_some_and(|list| list.is_empty()) {
            errors.push(code(Error::InvalidPolicy));
        }
    }
    errors
}

fn same_identity(left: &SignerPolicy, right: &SignerPolicy) -> bool {
    match (left, right) {
        (SignerPolicy::TokenTransferPolicy(left), SignerPolicy::TokenTransferPolicy(right)) => {
            left.policy_id == right.policy_id
        }
        (SignerPolicy::ExternalPolicy(left), SignerPolicy::ExternalPolicy(right)) => {
            left.policy_address == right.policy_address
        }
        _ => false,
    }
}

fn holds(role: &SignerRole, policy: &SignerPolicy) -> bool {
    matches!(role, SignerRole::Standard(Some(list), _)
        if list.iter().any(|held| same_identity(&held, policy)))
}

/// The variant name of a `#[contracttype]` enum value. `try_from_val` on the
/// wrong enum type panics in the host, so the storage scan reads the name first.
fn enum_variant(env: &Env, value: &Val) -> Option<Symbol> {
    let parts = Vec::<Val>::try_from_val(env, value).ok()?;
    Symbol::try_from_val(env, &parts.get(0)?).ok()
}

fn policy_id(env: &Env, id: u8) -> BytesN<32> {
    BytesN::from_array(env, &[id + 1; 32])
}

// ============================================================================
// Fixture
// ============================================================================

struct Fixture {
    env: Env,
    account: Address,
    keys: StdVec<Key>,
    tokens: [Address; 2],
    recipient: Address,
    externals: StdVec<Address>,
    plugins: StdVec<Address>,
}

impl Fixture {
    fn new(initial: &[(usize, RoleSpec)]) -> (Self, Model) {
        let env = new_env();
        let placeholder = Address::generate(&env);
        let tokens = [Address::generate(&env), Address::generate(&env)];
        let recipient = Address::generate(&env);
        let externals = std::vec![
            external_policy(&env, MODE_ALLOW, MODE_ALLOW, MODE_ALLOW),
            external_policy(&env, MODE_ALLOW, MODE_REJECT, MODE_ALLOW),
            external_policy(&env, MODE_ALLOW, MODE_ALLOW, MODE_PANIC),
        ];
        let plugins = (0..PLUGINS)
            .map(|index| {
                env.register(
                    plugin::ModelPlugin,
                    (plugin::ACCEPT, index == INSTALL_FAILS),
                )
            })
            .collect();
        let mut fixture = Fixture {
            env,
            account: placeholder,
            keys: key_ring(),
            tokens,
            recipient,
            externals,
            plugins,
        };
        let mut model = Model {
            now: START_TIME,
            signers: std::vec![None; RING_SIZE],
            plugins: std::vec![false; PLUGINS],
        };
        let mut signers = Vec::new(&fixture.env);
        for (key, spec) in first_per_index(initial) {
            let signer = fixture.keys[key].signer(&fixture.env, fixture.role(&spec, START_TIME));
            signers.push_back(signer.clone());
            model.signers[key] = Some(signer);
        }
        fixture.account = fixture
            .env
            .register(SmartAccount, (signers, Vec::<Address>::new(&fixture.env)));
        (fixture, model)
    }

    fn role(&self, spec: &RoleSpec, now: u64) -> SignerRole {
        match spec {
            RoleSpec::Admin => SignerRole::Admin,
            RoleSpec::Standard { expiry, policies } => SignerRole::Standard(
                policies.as_ref().map(|list| self.policies(list, now)),
                expiry.at(now),
            ),
        }
    }

    fn policies(&self, specs: &[PolicySpec], now: u64) -> Vec<SignerPolicy> {
        let mut list: Vec<SignerPolicy> = Vec::new(&self.env);
        for spec in specs {
            let policy = self.policy(spec, now);
            // WAL-14162: two policies with one identity share a spending
            // tracker. Remove this filter when the fix merges.
            if !list.iter().any(|held| same_identity(&held, &policy)) {
                list.push_back(policy);
            }
        }
        list
    }

    fn policy(&self, spec: &PolicySpec, now: u64) -> SignerPolicy {
        let env = &self.env;
        match *spec {
            PolicySpec::Token {
                id,
                token,
                limit,
                window,
                recipients,
                expiry,
            } => SignerPolicy::TokenTransferPolicy(TokenTransferPolicy {
                policy_id: policy_id(env, id),
                token: self.tokens[token].clone(),
                limit: match limit {
                    Limit::Unlimited => None,
                    Limit::Zero => Some(0),
                    Limit::Negative => Some(-1),
                    Limit::Positive(value) => Some(value),
                },
                reset_window_secs: window,
                allowed_recipients: match recipients {
                    Recipients::Any => None,
                    Recipients::One => Some(Vec::from_array(env, [self.recipient.clone()])),
                    Recipients::Nobody => Some(Vec::new(env)),
                },
                expiration: expiry.at(now),
            }),
            PolicySpec::External { policy } => SignerPolicy::ExternalPolicy(ExternalPolicy {
                policy_address: self.externals[policy].clone(),
            }),
        }
    }

    /// POL-7 and POL-10 for the policies of `role`. `is_new` tells which
    /// policies the call adds; the others it keeps.
    fn policy_errors(
        &self,
        role: &SignerRole,
        now: u64,
        is_new: impl Fn(&SignerPolicy) -> bool,
    ) -> StdVec<u32> {
        let mut errors = StdVec::new();
        if let SignerRole::Standard(Some(policies), _) = role {
            for policy in policies.iter() {
                match &policy {
                    SignerPolicy::TokenTransferPolicy(token) => {
                        if token.limit.is_some_and(|limit| limit <= 0) {
                            errors.push(code(Error::InvalidPolicy));
                        }
                        if token.expiration > 0 && token.expiration <= now {
                            errors.push(code(Error::InvalidNotAfterTime));
                        }
                    }
                    SignerPolicy::ExternalPolicy(external) => {
                        if is_new(&policy)
                            && external.policy_address == self.externals[ON_ADD_REJECTS]
                        {
                            errors.push(code(Error::PolicyClientInitializationError));
                        }
                    }
                }
            }
        }
        errors
    }

    /// AUTHZ-8. With an empty list of authorization entries, any
    /// `require_auth` in these calls fails. `check_state` then confirms that
    /// the calls changed nothing.
    fn read(&self, model: &Model, key: usize, plugin: usize) -> TestCaseResult {
        let env = &self.env;
        env.set_auths(&[]);
        let signer_key: Val = self.keys[key].signer_key(env).into_val(env);
        let invoke = |function: &str, args: Vec<Val>| {
            env.try_invoke_contract::<Val, soroban_sdk::Error>(
                &self.account,
                &Symbol::new(env, function),
                args,
            )
        };

        let signer = match invoke("get_signer", Vec::from_array(env, [signer_key])) {
            Ok(Ok(value)) => Some(Signer::try_from_val(env, &value).unwrap()),
            Err(Ok(error))
                if error
                    == soroban_sdk::Error::from_contract_error(code(Error::SignerNotFound)) =>
            {
                None
            }
            other => {
                prop_assert!(false, "get_signer: {:?}", other);
                None
            }
        };
        prop_assert_eq!(&signer, &model.signers[key]);

        let has_signer = invoke("has_signer", Vec::from_array(env, [signer_key]));
        prop_assert!(
            matches!(has_signer, Ok(Ok(value))
                if bool::try_from_val(env, &value).ok() == Some(model.signers[key].is_some())),
            "has_signer: {:?}",
            has_signer
        );

        let plugin_arg: Val = self.plugins[plugin].into_val(env);
        let installed = invoke("is_plugin_installed", Vec::from_array(env, [plugin_arg]));
        prop_assert!(
            matches!(installed, Ok(Ok(value))
                if bool::try_from_val(env, &value).ok() == Some(model.plugins[plugin])),
            "is_plugin_installed: {:?}",
            installed
        );

        let deployed = invoke("is_deployed", Vec::new(env));
        prop_assert!(
            matches!(deployed, Ok(Ok(value)) if bool::try_from_val(env, &value).ok() == Some(true)),
            "is_deployed: {:?}",
            deployed
        );
        Ok(())
    }

    fn run(&self, model: &mut Model, op: &Op) -> TestCaseResult {
        let env = &self.env;
        let now = model.now;
        match op {
            Op::Advance { secs } => {
                model.now += secs;
                env.ledger().set_timestamp(model.now);
                Ok(())
            }
            Op::Read { key, plugin } => self.read(model, *key, *plugin),
            Op::Add { key, role, by } => {
                let index = *key;
                let signer = self.keys[index].signer(env, self.role(role, now));
                let role = signer.role();
                let mut errors = shape_errors(&role, now);
                if model.signers[index].is_some() {
                    errors.push(code(Error::StorageEntryAlreadyExists));
                } else {
                    errors.extend(self.policy_errors(&role, now, |_| true));
                }
                let arg = signer.into_val(env);
                self.apply(model, op, "add_signer", arg, by, errors, move |model| {
                    model.signers[index] = Some(signer)
                })
            }
            Op::Update { key, role, by } => {
                let index = *key;
                let signer = self.keys[index].signer(env, self.role(role, now));
                let role = signer.role();
                let mut errors = shape_errors(&role, now);
                match model.role(index) {
                    None => errors.push(code(Error::SignerNotFound)),
                    Some(old) => {
                        if old == SignerRole::Admin
                            && role != SignerRole::Admin
                            && model.admins() <= 1
                        {
                            errors.push(code(Error::CannotDowngradeLastAdmin));
                        }
                        errors
                            .extend(self.policy_errors(&role, now, |policy| !holds(&old, policy)));
                    }
                }
                let arg = signer.into_val(env);
                self.apply(model, op, "update_signer", arg, by, errors, move |model| {
                    model.signers[index] = Some(signer)
                })
            }
            Op::Revoke { key, by } => {
                let index = *key;
                let errors = match model.role(index) {
                    None => std::vec![code(Error::SignerNotFound)],
                    Some(SignerRole::Admin) => std::vec![code(Error::CannotRevokeAdminSigner)],
                    Some(_) => StdVec::new(),
                };
                let arg = self.keys[index].signer_key(env).into_val(env);
                self.apply(model, op, "revoke_signer", arg, by, errors, move |model| {
                    model.signers[index] = None
                })
            }
            Op::Install { plugin, by } => {
                let index = *plugin;
                let mut errors = StdVec::new();
                if model.plugins[index] {
                    errors.push(code(Error::PluginAlreadyInstalled));
                }
                if model.plugins.iter().filter(|installed| **installed).count()
                    >= MAX_PLUGINS as usize
                {
                    errors.push(code(Error::MaxPluginsReached));
                }
                if index == INSTALL_FAILS {
                    errors.push(code(Error::PluginInitializationFailed));
                }
                let arg = self.plugins[index].into_val(env);
                self.apply(model, op, "install_plugin", arg, by, errors, move |model| {
                    model.plugins[index] = true
                })
            }
            Op::Uninstall { plugin, by } => {
                let index = *plugin;
                let errors = if model.plugins[index] {
                    StdVec::new()
                } else {
                    std::vec![code(Error::PluginNotFound)]
                };
                let arg = self.plugins[index].into_val(env);
                self.apply(
                    model,
                    op,
                    "uninstall_plugin",
                    arg,
                    by,
                    errors,
                    move |model| model.plugins[index] = false,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply(
        &self,
        model: &mut Model,
        op: &Op,
        function: &str,
        arg: Val,
        by: &[(usize, Proof)],
        errors: StdVec<u32>,
        effect: impl FnOnce(&mut Model),
    ) -> TestCaseResult {
        let by = first_per_index(by);
        let expected = if !model.authorizes_self_call(&by) {
            Expected::Unauthorized
        } else if errors.is_empty() {
            Expected::Success
        } else {
            Expected::Failed(errors)
        };
        let signers: StdVec<(&Key, Proof)> = by
            .iter()
            .map(|(key, proof)| (&self.keys[*key], *proof))
            .collect();
        let outcome = call_as_account(
            &self.env,
            &self.account,
            function,
            Vec::from_array(&self.env, [arg]),
            &signers,
        );
        let as_expected = match (&expected, outcome) {
            (Expected::Success, Outcome::Success)
            | (Expected::Unauthorized, Outcome::Unauthorized) => true,
            (Expected::Failed(codes), Outcome::Failed(code)) => codes.contains(&code),
            _ => false,
        };
        prop_assert!(
            as_expected,
            "{:?}\nexpected {:?}, got {:?}",
            op,
            expected,
            outcome
        );
        if outcome == Outcome::Success {
            effect(model);
        }
        Ok(())
    }

    /// INIT-4.
    fn check_initial_state(&self) -> TestCaseResult {
        let env = &self.env;
        let (version, migrating) = env.as_contract(&self.account, || {
            (
                env.storage()
                    .instance()
                    .get::<Symbol, u32>(&CONTRACT_VERSION_KEY),
                env.storage()
                    .instance()
                    .get::<Symbol, bool>(&upgradeable::MIGRATING),
            )
        });
        prop_assert_eq!(version, Some(CURRENT_CONTRACT_VERSION));
        prop_assert_ne!(migrating, Some(true));
        Ok(())
    }

    /// INIT-3, SIG-1, SIG-2, SIG-6, SIG-7, POL-5, PLUG-1, PLUG-2 and ROB-3.
    fn check_state(&self, model: &Model) -> TestCaseResult {
        let env = &self.env;
        let ttl =
            |key: &Val| env.as_contract(&self.account, || env.storage().persistent().get_ttl(key));
        let (entries, admin_count, plugins) = env.as_contract(&self.account, || {
            (
                env.storage().persistent().all(),
                env.storage()
                    .persistent()
                    .get::<Symbol, u32>(&ADMIN_COUNT_KEY),
                env.storage()
                    .instance()
                    .get::<Symbol, Map<Address, ()>>(&PLUGINS_KEY)
                    .unwrap(),
            )
        });

        for (index, key) in self.keys.iter().enumerate() {
            let stored = env.as_contract(&self.account, || {
                env.storage()
                    .persistent()
                    .get::<SignerKey, Signer>(&key.signer_key(env))
            });
            prop_assert_eq!(&stored, &model.signers[index], "signer {}", index);
        }

        let mut signers = 0;
        let mut admins = 0;
        for (key, value) in entries.iter() {
            prop_assert!(ttl(&key) >= PERSISTENT_TTL_THRESHOLD, "TTL of {:?}", key);
            match enum_variant(env, &key) {
                None => prop_assert_eq!(
                    Symbol::try_from_val(env, &key).ok(),
                    Some(ADMIN_COUNT_KEY),
                    "unexpected persistent entry {:?}",
                    key
                ),
                Some(variant) if variant == Symbol::new(env, "TokenSpend") => {
                    let SpendTrackerKey::TokenSpend(id, signer_key) =
                        SpendTrackerKey::try_from_val(env, &key).unwrap();
                    let holder = (0..RING_SIZE)
                        .find(|index| self.keys[*index].signer_key(env) == signer_key)
                        .and_then(|index| model.role(index));
                    let has_policy = matches!(&holder, Some(SignerRole::Standard(Some(list), _))
                        if list.iter().any(|policy| matches!(policy,
                            SignerPolicy::TokenTransferPolicy(token) if token.policy_id == id)));
                    prop_assert!(
                        has_policy,
                        "tracker {:?} for {:?} without a policy",
                        id,
                        signer_key
                    );
                }
                Some(_) => {
                    let signer_key = SignerKey::try_from_val(env, &key).unwrap();
                    let signer = Signer::try_from_val(env, &value).unwrap();
                    prop_assert_eq!(SignerKey::from(signer.clone()), signer_key);
                    signers += 1;
                    if signer.role() == SignerRole::Admin {
                        admins += 1;
                    }
                }
            }
        }
        prop_assert_eq!(
            signers,
            model
                .signers
                .iter()
                .filter(|signer| signer.is_some())
                .count()
        );
        prop_assert_eq!(admin_count, Some(admins));
        prop_assert!(admins >= 1);

        for (index, plugin) in self.plugins.iter().enumerate() {
            prop_assert_eq!(
                plugins.contains_key(plugin.clone()),
                model.plugins[index],
                "plugin {}",
                index
            );
        }
        prop_assert!(plugins.len() <= MAX_PLUGINS);
        Ok(())
    }
}

#[test]
fn signer_set_follows_the_model() {
    check(32, case(), |case| {
        let (fixture, mut model) = Fixture::new(&case.initial);
        fixture.check_initial_state()?;
        fixture.check_state(&model)?;
        for op in &case.ops {
            fixture.run(&mut model, op)?;
            fixture.check_state(&model)?;
        }
        Ok(())
    });
}
