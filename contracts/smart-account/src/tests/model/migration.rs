//! v1 to v2 migration of random v1 signer sets with random migration lists.
//! Each case deploys the v1.0.0 WASM and runs the current `migrate_v1_to_v2` on
//! its storage.
//!
//! Properties: UPG-5, UPG-6, UPG-9. Regression test: WAL-14161.

extern crate alloc;
extern crate std;

use std::vec::Vec as StdVec;

use proptest::prelude::*;
use soroban_sdk::{Address, Bytes, Env, Symbol, Vec};

use super::world::{check, first_per_index, new_env};
use crate::config::ADMIN_COUNT_KEY;
use crate::error::Error;
use crate::migration::v1_to_v2::{migrate_v1_to_v2, V1ToV2MigrationData};
use crate::migration::v1_types::{
    V1Ed25519Signer, V1ExternalPolicy, V1Secp256r1Signer, V1Signer, V1SignerKey, V1SignerPolicy,
    V1SignerRole, V1TimeBasedPolicy,
};
use crate::tests::test_utils::{Ed25519TestSigner, Secp256r1TestSigner, TestSignerTrait as _};
use crate::tests::upgrade_test::DummyExternalPolicy;
use smart_account_interfaces::{
    Ed25519Signer, ExternalPolicy, Signer, SignerKey, SignerPolicy, SignerRole, WebauthnSigner,
};

const V1_WASM: &[u8] = include_bytes!("../../../testdata/smart_account_v1.wasm");

/// A v1 key: an Ed25519 key, or a passkey that v1 stored as a `Secp256r1`
/// signer with a credential ID.
enum V1Key {
    Ed25519(Ed25519TestSigner),
    Passkey {
        key_id: [u8; 18],
        key: Secp256r1TestSigner,
    },
}

/// Four Ed25519 keys, then two passkeys.
const V1_RING: usize = 6;

fn v1_ring() -> StdVec<V1Key> {
    let mut ring: StdVec<V1Key> = (0..4)
        .map(|_| V1Key::Ed25519(Ed25519TestSigner::generate(SignerRole::Admin)))
        .collect();
    for index in 0..2u8 {
        let mut key_id = *b"v1-passkey-cred-00";
        key_id[17] = b'0' + index;
        ring.push(V1Key::Passkey {
            key_id,
            key: Secp256r1TestSigner::generate(SignerRole::Admin),
        });
    }
    ring
}

impl V1Key {
    fn v1_key(&self, env: &Env) -> V1SignerKey {
        match self {
            V1Key::Ed25519(key) => V1SignerKey::Ed25519(key.public_key(env)),
            V1Key::Passkey { key_id, .. } => V1SignerKey::Secp256r1(Bytes::from_array(env, key_id)),
        }
    }

    fn v1_signer(&self, env: &Env, role: V1SignerRole) -> V1Signer {
        match self {
            V1Key::Ed25519(key) => V1Signer::Ed25519(
                V1Ed25519Signer {
                    public_key: key.public_key(env),
                },
                role,
            ),
            V1Key::Passkey { key_id, key } => V1Signer::Secp256r1(
                V1Secp256r1Signer {
                    key_id: Bytes::from_array(env, key_id),
                    public_key: key.public_key(env),
                },
                role,
            ),
        }
    }

    fn v2_key(&self, env: &Env) -> SignerKey {
        match self {
            V1Key::Ed25519(key) => SignerKey::Ed25519(key.public_key(env)),
            V1Key::Passkey { key_id, .. } => SignerKey::Webauthn(Bytes::from_array(env, key_id)),
        }
    }

    fn v2_signer(&self, env: &Env, role: SignerRole) -> Signer {
        match self {
            V1Key::Ed25519(key) => Signer::Ed25519(Ed25519Signer::new(key.public_key(env)), role),
            V1Key::Passkey { key_id, key } => Signer::Webauthn(
                WebauthnSigner::new(Bytes::from_array(env, key_id), key.public_key(env)),
                role,
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum V1Policy {
    TimeWindow,
    External,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RoleSpec {
    Admin,
    Standard(StdVec<V1Policy>),
}

#[derive(Clone, Debug)]
struct Case {
    signers: StdVec<(usize, RoleSpec)>,
    list: StdVec<usize>,
    signer_count_error: i64,
    admin_count_error: i64,
}

fn case() -> impl Strategy<Value = Case> {
    let role = prop_oneof![
        1 => Just(RoleSpec::Admin),
        2 => prop::collection::vec(
            prop_oneof![Just(V1Policy::TimeWindow), Just(V1Policy::External)],
            0..=2,
        )
        .prop_map(RoleSpec::Standard),
    ];
    let count_error = || prop_oneof![6 => Just(0i64), 1 => Just(-1i64), 1 => Just(1i64)];
    (
        prop::collection::vec((0..V1_RING, role), 1..=5),
        prop::collection::vec(0..V1_RING, 0..=6),
        count_error(),
        count_error(),
    )
        .prop_map(
            |(signers, list, signer_count_error, admin_count_error)| Case {
                signers,
                list,
                signer_count_error,
                admin_count_error,
            },
        )
}

fn v1_role(env: &Env, spec: &RoleSpec, external: &Address) -> V1SignerRole {
    match spec {
        RoleSpec::Admin => V1SignerRole::Admin,
        RoleSpec::Standard(policies) => V1SignerRole::Standard(Vec::from_iter(
            env,
            policies.iter().map(|policy| match policy {
                V1Policy::TimeWindow => V1SignerPolicy::TimeWindowPolicy(V1TimeBasedPolicy {
                    not_before: 0,
                    not_after: u64::MAX,
                }),
                V1Policy::External => V1SignerPolicy::ExternalValidatorPolicy(V1ExternalPolicy {
                    policy_address: external.clone(),
                }),
            }),
        )),
    }
}

/// UPG-6: the v2 role of a migrated v1 signer.
fn v2_role(env: &Env, spec: &RoleSpec, external: &Address) -> SignerRole {
    match spec {
        RoleSpec::Admin => SignerRole::Admin,
        RoleSpec::Standard(policies) => {
            let kept = Vec::from_iter(
                env,
                policies
                    .iter()
                    .filter(|policy| **policy == V1Policy::External)
                    .map(|_| {
                        SignerPolicy::ExternalPolicy(ExternalPolicy {
                            policy_address: external.clone(),
                        })
                    }),
            );
            SignerRole::Standard(if kept.is_empty() { None } else { Some(kept) }, 0)
        }
    }
}

struct Deployment {
    env: Env,
    keys: StdVec<V1Key>,
    external: Address,
    account: Address,
}

impl Deployment {
    fn new(signers: &[(usize, RoleSpec)]) -> Self {
        let env = new_env();
        env.mock_all_auths();
        let keys = v1_ring();
        let external = env.register(DummyExternalPolicy, ());
        let list = Vec::from_iter(
            &env,
            signers
                .iter()
                .map(|(key, spec)| keys[*key].v1_signer(&env, v1_role(&env, spec, &external))),
        );
        let account = env.register(V1_WASM, (list, Vec::<Address>::new(&env)));
        Deployment {
            env,
            keys,
            external,
            account,
        }
    }

    fn admin_count(&self) -> Option<u32> {
        self.env.as_contract(&self.account, || {
            self.env
                .storage()
                .persistent()
                .get::<Symbol, u32>(&ADMIN_COUNT_KEY)
        })
    }

    fn migrate(&self, listed: &[usize], signer_count: u32, admin_count: u32) -> Result<(), Error> {
        let env = &self.env;
        let data = V1ToV2MigrationData {
            signers_to_migrate: Vec::from_iter(
                env,
                listed.iter().map(|key| self.keys[*key].v1_key(env)),
            ),
            expected_signer_count: signer_count,
            expected_admin_count: admin_count,
        };
        env.as_contract(&self.account, || migrate_v1_to_v2(env, &data))
    }

    fn v2_signer(&self, key: usize) -> Option<Signer> {
        let env = &self.env;
        env.as_contract(&self.account, || {
            env.storage()
                .persistent()
                .get::<SignerKey, Signer>(&self.keys[key].v2_key(env))
        })
    }

    fn has_v1_entry(&self, key: usize) -> bool {
        let env = &self.env;
        env.as_contract(&self.account, || {
            env.storage().persistent().has(&self.keys[key].v1_key(env))
        })
    }
}

fn adjusted(count: usize, error: i64) -> u32 {
    (count as i64 + error).max(0) as u32
}

#[test]
fn migration_keeps_every_admin_readable() {
    check(64, case(), |case| {
        let mut signers = first_per_index(&case.signers);
        if !signers.iter().any(|(_, role)| *role == RoleSpec::Admin) {
            signers[0].1 = RoleSpec::Admin;
        }
        // WAL-14161: a duplicated key passes the admin count check. Remove
        // this filter when the fix merges.
        let mut listed: StdVec<usize> = StdVec::new();
        for key in &case.list {
            if !listed.contains(key) {
                listed.push(*key);
            }
        }
        let deployment = Deployment::new(&signers);
        let env = &deployment.env;
        let role_of = |key: usize| {
            signers
                .iter()
                .find(|(index, _)| *index == key)
                .map(|(_, role)| role)
        };
        let admins = signers
            .iter()
            .filter(|(_, role)| *role == RoleSpec::Admin)
            .count();
        prop_assert_eq!(deployment.admin_count(), Some(admins as u32));

        let signer_count = adjusted(listed.len(), case.signer_count_error);
        let admin_count = adjusted(admins, case.admin_count_error);
        let result = deployment.migrate(&listed, signer_count, admin_count);

        // UPG-9.
        let listed_admins = listed
            .iter()
            .filter(|key| role_of(**key) == Some(&RoleSpec::Admin))
            .count();
        let mut errors = StdVec::new();
        if signer_count as usize != listed.len() {
            errors.push(Error::MigrationCountMismatch);
        }
        if admin_count as usize != admins || listed_admins != admins {
            errors.push(Error::MigrationAdminCountMismatch);
        }
        if listed.iter().any(|key| role_of(*key).is_none()) {
            errors.push(Error::MigrationSignerNotFound);
        }
        match result {
            Ok(()) => prop_assert!(errors.is_empty(), "expected one of {:?}", errors),
            Err(error) => prop_assert!(
                errors.contains(&error),
                "got {:?}, expected one of {:?}",
                error,
                errors
            ),
        }
        if result.is_err() {
            return Ok(());
        }

        // UPG-6.
        for (key, spec) in &signers {
            if listed.contains(key) {
                prop_assert_eq!(
                    deployment.v2_signer(*key),
                    Some(
                        deployment.keys[*key]
                            .v2_signer(env, v2_role(env, spec, &deployment.external))
                    ),
                    "signer {}",
                    key
                );
                if matches!(deployment.keys[*key], V1Key::Passkey { .. }) {
                    prop_assert!(
                        !deployment.has_v1_entry(*key),
                        "v1 entry of {} remains",
                        key
                    );
                }
            } else {
                prop_assert!(deployment.has_v1_entry(*key), "v1 entry of {} is gone", key);
            }
        }

        // UPG-5.
        let readable_admins = signers
            .iter()
            .filter(|(key, spec)| {
                *spec == RoleSpec::Admin
                    && deployment.v2_signer(*key).map(|signer| signer.role())
                        == Some(SignerRole::Admin)
            })
            .count();
        prop_assert_eq!(readable_admins, admins);
        prop_assert_eq!(deployment.admin_count(), Some(readable_admins as u32));
        Ok(())
    });
}

/// UPG-5.
#[test]
#[ignore = "WAL-14161: a duplicated admin key passes the admin count check"]
fn wal_14161_duplicate_key_cannot_hide_an_admin() {
    let ed25519_admin = 0;
    let passkey_admin = 4;
    let deployment = Deployment::new(&[
        (ed25519_admin, RoleSpec::Admin),
        (passkey_admin, RoleSpec::Admin),
    ]);

    let result = deployment.migrate(&[ed25519_admin, ed25519_admin], 2, 2);

    assert_eq!(result, Err(Error::MigrationAdminCountMismatch));
}
