//! Tests for contract upgrades and migrations of on-chain state.
//!
//! These tests use pre-built WASM binaries:
//! - v1: from the v1.0.0 GitHub release (optimized)
//! - v2: built from the source at #123
//! - v3: built from the source with the ML-DSA-65 and ML-DSA-87 signers

extern crate alloc;
extern crate std;

use soroban_sdk::auth::Context;
use soroban_sdk::{
    auth::ContractContext,
    contract, contractimpl, map, symbol_short,
    testutils::{Address as _, BytesN as _},
    vec, Address, Bytes, BytesN, Env, FromVal, IntoVal, InvokeError, Symbol, Val, Vec,
};

use crate::account::{SmartAccount, SmartAccountClient};
use crate::auth::proof::{SignatureProofs, SignerProof};
use crate::config::MAX_RESET_WINDOW_SECS;
use crate::error::Error;
use crate::migration::v1_to_v2::V1ToV2MigrationData;
use crate::migration::v1_types::V1SignerKey;
use crate::migration::{get_contract_version, set_contract_version, MigrationData};
use crate::stored_signer::{
    has_version_tag, StoredSigner, UntaggedSigner, UntaggedSignerPolicy, UntaggedSignerRole,
    UntaggedTokenTransferPolicy,
};
use crate::tests::test_utils::{
    as_new_signer, get_token_auth_context, register_stellar_asset, Ed25519TestSigner,
    MlDsa65TestSigner, MlDsa87TestSigner, Secp256r1TestSigner, TestSignerTrait as _,
    WebauthnTestSigner,
};
use smart_account_interfaces::{
    AllowedRecipients, Ed25519Signer, ExternalPolicy, MlDsa65PublicKey, MlDsa65Signer,
    MlDsa87PublicKey, MlDsa87Signer, MultisigMember, MultisigSigner, NewMultisigMember,
    NewMultisigSigner, NewSigner, PolicyError, Secp256r1Signer, Signer, SignerKey, SignerPolicy,
    SignerRole, SmartAccountInterface as _, SpendTrackerKey, SpendingLimit, SpendingTracker,
    TokenTransferPolicy, WebauthnSigner,
};
use upgradeable::SmartAccountUpgradeableMigratable;

// A minimal external-policy contract so the v1 constructor's `on_add` call succeeds.
#[contract]
pub struct DummyExternalPolicy;

#[contractimpl]
impl DummyExternalPolicy {
    pub fn on_add(_env: &Env, source: Address) {
        source.require_auth();
    }

    pub fn on_revoke(_env: &Env, source: Address) {
        source.require_auth();
    }

    pub fn is_authorized(_env: &Env, source: Address, _contexts: Vec<Context>) -> bool {
        source.require_auth();
        true
    }
}

// Import v1 WASM — generates v1::WASM, v1::Client, and v1-era types from the contract spec
mod v1 {
    #![allow(unused)]
    use soroban_sdk::auth::Context;
    soroban_sdk::contractimport!(file = "testdata/smart_account_v1.wasm");
}

// Import v2 WASM — generates v2::WASM, v2::Client, and v2-era types (including MigrationData)
mod v2 {
    #![allow(unused)]
    use soroban_sdk::auth::Context;
    soroban_sdk::contractimport!(file = "testdata/smart_account_v2.wasm");
}

// Import v3 WASM — generates v3::WASM, v3::Client, and v3-era types
mod v3 {
    #![allow(unused)]
    soroban_sdk::contractimport!(file = "testdata/smart_account_v3.wasm");
}

// ============================================================================
// Helper functions
// ============================================================================

/// Generate a deterministic Ed25519 signing key for test use (no `rand`).
fn generate_ed25519_keypair() -> ed25519_dalek::SigningKey {
    crate::tests::test_utils::generate_ed25519_signing_key()
}

/// Deploy a v1 contract with a single Ed25519 admin signer.
/// Returns (contract_address, keypair).
fn deploy_v1_with_ed25519_admin(env: &Env) -> (Address, ed25519_dalek::SigningKey) {
    let keypair = generate_ed25519_keypair();
    let pk = BytesN::from_array(env, &keypair.verifying_key().to_bytes());

    let signer = v1::Signer::Ed25519(v1::Ed25519Signer { public_key: pk }, v1::SignerRole::Admin);

    let contract_id = env.register(v1::WASM, (vec![env, signer], Vec::<Address>::new(env)));

    (contract_id, keypair)
}

/// Deploy a v1 contract with an Ed25519 admin and a Secp256r1 (WebAuthn) signer.
/// Returns (contract_address, admin_keypair, secp_key_id, secp_public_key_bytes).
fn deploy_v1_with_secp256r1_signer(
    env: &Env,
) -> (Address, ed25519_dalek::SigningKey, [u8; 18], [u8; 65]) {
    let admin_keypair = generate_ed25519_keypair();
    let admin_pk = BytesN::from_array(env, &admin_keypair.verifying_key().to_bytes());

    let admin_signer = v1::Signer::Ed25519(
        v1::Ed25519Signer {
            public_key: admin_pk,
        },
        v1::SignerRole::Admin,
    );

    // Generate a P-256 keypair for WebAuthn signer
    use p256::ecdsa::SigningKey;
    let sk_bytes = {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x42;
        bytes[31] = 1;
        bytes
    };
    let signing_key = SigningKey::from_bytes(&sk_bytes.into()).expect("valid signing key");
    let verifying_key = p256::ecdsa::VerifyingKey::from(&signing_key);
    let encoded = verifying_key.to_encoded_point(false);
    let mut pk_bytes = [0u8; 65];
    pk_bytes.copy_from_slice(encoded.as_bytes());

    let key_id: [u8; 18] = *b"test_credential_id";

    let secp_signer = v1::Signer::Secp256r1(
        v1::Secp256r1Signer {
            key_id: Bytes::from_array(env, &key_id),
            public_key: BytesN::from_array(env, &pk_bytes),
        },
        v1::SignerRole::Admin,
    );

    let contract_id = env.register(
        v1::WASM,
        (
            vec![env, admin_signer, secp_signer],
            Vec::<Address>::new(env),
        ),
    );

    (contract_id, admin_keypair, key_id, pk_bytes)
}

/// Upload v2 WASM and return its hash.
fn upload_v2_wasm(env: &Env) -> BytesN<32> {
    env.deployer()
        .upload_contract_wasm(Bytes::from_slice(env, v2::WASM))
}

/// Upload v3 WASM and return its hash.
fn upload_v3_wasm(env: &Env) -> BytesN<32> {
    env.deployer()
        .upload_contract_wasm(Bytes::from_slice(env, v3::WASM))
}

/// Creates a Context::Contract representing a call to `upgrade(new_wasm_hash)` on the
/// smart account itself. Because this is a self-call, the permission logic in
/// `permissions.rs` treats it as requiring admin approval.
fn get_upgrade_auth_context(e: &Env, contract_id: &Address, new_wasm_hash: BytesN<32>) -> Context {
    Context::Contract(ContractContext {
        contract: contract_id.clone(),
        fn_name: "upgrade".into_val(e),
        args: (new_wasm_hash,).into_val(e),
    })
}

/// Creates a Context::Contract representing a call to `migrate(migration_data)` on the
/// smart account itself.
fn get_migrate_auth_context(
    e: &Env,
    contract_id: &Address,
    migration_data: v2::MigrationData,
) -> Context {
    Context::Contract(ContractContext {
        contract: contract_id.clone(),
        fn_name: "migrate".into_val(e),
        args: (migration_data,).into_val(e),
    })
}

// ============================================================================
// Test: Ed25519 admin signer preserved after upgrade
// ============================================================================

#[test]
fn test_upgrade_ed25519_admin_preserved() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, keypair) = deploy_v1_with_ed25519_admin(&env);
    let pk = BytesN::from_array(&env, &keypair.verifying_key().to_bytes());

    // Verify signer exists on v1
    let v1_client = v1::Client::new(&env, &contract_id);
    let v1_signer = v1_client.get_signer(&v1::SignerKey::Ed25519(pk.clone()));
    assert!(matches!(
        v1_signer,
        v1::Signer::Ed25519(_, v1::SignerRole::Admin)
    ));

    // Upgrade to v2
    let v2_hash = upload_v2_wasm(&env);
    v1_client.upgrade(&v2_hash);

    // Migrate the admin: v2 requires every admin to appear in the batch
    let v2_client = v2::Client::new(&env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![&env, v2::V1SignerKey::Ed25519(pk.clone())],
        expected_signer_count: 1,
        expected_admin_count: 1,
    }));

    // Verify signer still accessible after upgrade
    let v2_signer = v2_client.get_signer(&v2::SignerKey::Ed25519(pk));
    assert!(matches!(
        v2_signer,
        v2::Signer::Ed25519(_, v2::SignerRole::Admin)
    ));
}

// ============================================================================
// Test: Secp256r1 signer migrated to Webauthn
// ============================================================================

#[test]
fn test_migrate_secp256r1_to_webauthn() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, admin_keypair, key_id, pk_bytes) = deploy_v1_with_secp256r1_signer(&env);
    let admin_pk = BytesN::from_array(&env, &admin_keypair.verifying_key().to_bytes());

    // Verify secp256r1 signer exists on v1
    let v1_client = v1::Client::new(&env, &contract_id);
    let v1_signer =
        v1_client.get_signer(&v1::SignerKey::Secp256r1(Bytes::from_array(&env, &key_id)));
    assert!(matches!(
        v1_signer,
        v1::Signer::Secp256r1(_, v1::SignerRole::Admin)
    ));

    // Upgrade to v2
    let v2_hash = upload_v2_wasm(&env);
    v1_client.upgrade(&v2_hash);

    // Migrate both admins: the Ed25519 admin and the Secp256r1 admin.
    // The Ed25519 entry is XDR-compatible but must still be declared so the
    // admin-count invariant holds.
    let v2_client = v2::Client::new(&env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![
            &env,
            v2::V1SignerKey::Ed25519(admin_pk),
            v2::V1SignerKey::Secp256r1(Bytes::from_array(&env, &key_id)),
        ],
        expected_signer_count: 2,
        expected_admin_count: 2,
    }));

    // Verify: old Secp256r1 key should NOT exist anymore
    let has_old = v2_client.has_signer(&v2::SignerKey::Secp256r1(BytesN::from_array(
        &env, &pk_bytes,
    )));
    assert!(!has_old);

    // Verify: new Webauthn key SHOULD exist
    let new_signer =
        v2_client.get_signer(&v2::SignerKey::Webauthn(Bytes::from_array(&env, &key_id)));
    match new_signer {
        v2::Signer::Webauthn(webauthn_signer, v2::SignerRole::Admin) => {
            assert_eq!(webauthn_signer.key_id, Bytes::from_array(&env, &key_id));
            assert_eq!(
                webauthn_signer.public_key,
                BytesN::from_array(&env, &pk_bytes)
            );
        }
        other => panic!("Expected Webauthn signer, got {:?}", other),
    }
}

// ============================================================================
// Test: Migration of an Ed25519-only account
// ============================================================================

#[test]
fn test_upgrade_ed25519_only_account() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, keypair) = deploy_v1_with_ed25519_admin(&env);
    let pk = BytesN::from_array(&env, &keypair.verifying_key().to_bytes());

    // Upgrade
    let v1_client = v1::Client::new(&env, &contract_id);
    let v2_hash = upload_v2_wasm(&env);
    v1_client.upgrade(&v2_hash);

    // Migrate the admin; v2 rejects the call otherwise
    let v2_client = v2::Client::new(&env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![&env, v2::V1SignerKey::Ed25519(pk)],
        expected_signer_count: 1,
        expected_admin_count: 1,
    }));

    assert!(v2_client.is_deployed());
}

// ============================================================================
// Test: Migrate cannot be called without prior upgrade
// ============================================================================

#[test]
#[should_panic(expected = "Error(Contract, #1100)")]
fn test_migrate_without_upgrade_fails() {
    let env = Env::default();
    env.mock_all_auths();

    // Deploy v2 directly (no upgrade path)
    let keypair = generate_ed25519_keypair();
    let pk = BytesN::from_array(&env, &keypair.verifying_key().to_bytes());

    let signer = v2::Signer::Ed25519(v2::Ed25519Signer { public_key: pk }, v2::SignerRole::Admin);

    let contract_id = env.register(v2::WASM, (vec![&env, signer], Vec::<Address>::new(&env)));

    // Try to call migrate without upgrade — should fail with MigrationNotAllowed (1100).
    // The count fields are placeholders; the MIGRATING gate panics before our checks run.
    let v2_client = v2::Client::new(&env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![&env],
        expected_signer_count: 0,
        expected_admin_count: 0,
    }));
}

// ============================================================================
// Test: Migrate cannot be called twice
// ============================================================================

#[test]
#[should_panic(expected = "Error(Contract, #1100)")]
fn test_migrate_cannot_run_twice() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, keypair) = deploy_v1_with_ed25519_admin(&env);
    let pk = BytesN::from_array(&env, &keypair.verifying_key().to_bytes());

    // Upgrade
    let v1_client = v1::Client::new(&env, &contract_id);
    let v2_hash = upload_v2_wasm(&env);
    v1_client.upgrade(&v2_hash);

    // First migrate — should succeed
    let v2_client = v2::Client::new(&env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![&env, v2::V1SignerKey::Ed25519(pk)],
        expected_signer_count: 1,
        expected_admin_count: 1,
    }));

    // Second migrate — should fail with MigrationNotAllowed (1100)
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![&env],
        expected_signer_count: 0,
        expected_admin_count: 0,
    }));
}

// ============================================================================
// Test: Upgrade cannot be called again while a migration is pending
// ============================================================================

#[test]
#[should_panic(expected = "Error(Contract, #1110)")]
fn test_second_upgrade_rejected_while_migration_pending() {
    let env = Env::default();
    env.mock_all_auths();

    // Register the contract natively so both upgrade calls execute the current
    // source, not the pre-built v2 WASM snapshot in testdata.
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let contract_id = env.register(
        SmartAccount,
        (
            vec![&env, admin.into_signer(&env)],
            Vec::<Address>::new(&env),
        ),
    );

    let v2_hash = upload_v2_wasm(&env);

    // First upgrade succeeds and leaves MIGRATING = true
    env.as_contract(&contract_id, || {
        <SmartAccount as SmartAccountUpgradeableMigratable>::upgrade(&env, v2_hash.clone());
    });

    // Second upgrade before migrate() — must fail with MigrationAlreadyPending (1110)
    env.as_contract(&contract_id, || {
        <SmartAccount as SmartAccountUpgradeableMigratable>::upgrade(&env, v2_hash.clone());
    });
}

#[test]
fn test_upgrade_allowed_again_after_migration_completes() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let contract_id = env.register(
        SmartAccount,
        (
            vec![&env, admin.into_signer(&env)],
            Vec::<Address>::new(&env),
        ),
    );

    let v2_hash = upload_v2_wasm(&env);

    env.as_contract(&contract_id, || {
        <SmartAccount as SmartAccountUpgradeableMigratable>::upgrade(&env, v2_hash.clone());
        <SmartAccount as SmartAccountUpgradeableMigratable>::migrate(&env, MigrationData::None);
    });

    // With no migration pending, a follow-up upgrade must be accepted
    env.as_contract(&contract_id, || {
        <SmartAccount as SmartAccountUpgradeableMigratable>::upgrade(&env, v2_hash.clone());
    });
}

// ============================================================================
// Test: Upgrade, migrate, and upgrade again with real WASM
// ============================================================================

#[test]
fn test_v2_account_can_upgrade_to_v3_and_upgrade_again() {
    let env = Env::default();
    env.mock_all_auths();

    let pk = BytesN::from_array(&env, &generate_ed25519_keypair().verifying_key().to_bytes());
    let admin = v2::Signer::Ed25519(v2::Ed25519Signer { public_key: pk }, v2::SignerRole::Admin);
    let contract_id = env.register(v2::WASM, (vec![&env, admin], Vec::<Address>::new(&env)));
    let v3_hash = upload_v3_wasm(&env);

    // The v2.0.0 code runs this call and sets MIGRATING
    v2::Client::new(&env, &contract_id).upgrade(&v3_hash);

    let v3_client = v3::Client::new(&env, &contract_id);
    assert_eq!(
        v3_client.try_migrate(&v3::MigrationData::V2ToV3),
        Ok(Ok(()))
    );
    assert_eq!(v3_client.try_upgrade(&v3_hash), Ok(Ok(())));
}

#[test]
fn test_v3_account_can_migrate_and_upgrade_again_after_upgrade() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let contract_id = env.register(
        v3::WASM,
        (
            vec![&env, admin.into_signer(&env)],
            Vec::<Address>::new(&env),
        ),
    );
    let v3_hash = upload_v3_wasm(&env);

    let v3_client = v3::Client::new(&env, &contract_id);
    v3_client.upgrade(&v3_hash);
    assert_eq!(v3_client.try_migrate(&v3::MigrationData::None), Ok(Ok(())));
    assert_eq!(v3_client.try_upgrade(&v3_hash), Ok(Ok(())));
}

#[test]
fn test_v1_account_cannot_skip_data_migration_with_none() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, _) = deploy_v1_with_ed25519_admin(&env);
    v1::Client::new(&env, &contract_id).upgrade(&upload_v3_wasm(&env));

    let v3_client = v3::Client::new(&env, &contract_id);
    assert_eq!(
        v3_client.try_migrate(&v3::MigrationData::None),
        Err(Ok(Error::MigrationVersionMismatch.into()))
    );
}

// ============================================================================
// Test: New signer types work after upgrade
// ============================================================================

#[test]
fn test_new_signer_types_after_upgrade() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, keypair) = deploy_v1_with_ed25519_admin(&env);
    let pk = BytesN::from_array(&env, &keypair.verifying_key().to_bytes());

    // Upgrade and migrate
    let v1_client = v1::Client::new(&env, &contract_id);
    let v2_hash = upload_v2_wasm(&env);
    v1_client.upgrade(&v2_hash);

    let v2_client = v2::Client::new(&env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![&env, v2::V1SignerKey::Ed25519(pk)],
        expected_signer_count: 1,
        expected_admin_count: 1,
    }));

    // Add a new Webauthn signer (not possible on v1)
    let webauthn_key_id = Bytes::from_slice(&env, b"new_webauthn_key");
    let pk_bytes: [u8; 65] = {
        let mut bytes = [0u8; 65];
        bytes[0] = 0x04; // uncompressed point marker
        bytes[1] = 0xAA;
        bytes[64] = 0xBB;
        bytes
    };
    let webauthn_signer = v2::Signer::Webauthn(
        v2::WebauthnSigner {
            key_id: webauthn_key_id.clone(),
            public_key: BytesN::from_array(&env, &pk_bytes),
        },
        v2::SignerRole::Admin,
    );
    v2_client.add_signer(&webauthn_signer);

    // Verify it was added
    let retrieved = v2_client.get_signer(&v2::SignerKey::Webauthn(webauthn_key_id));
    assert!(matches!(
        retrieved,
        v2::Signer::Webauthn(_, v2::SignerRole::Admin)
    ));
}

// ============================================================================
// Test: v1 admin count preserved after migration
// ============================================================================

#[test]
fn test_upgrade_preserves_admin_count() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, admin_keypair, _key_id, _pk_bytes) = deploy_v1_with_secp256r1_signer(&env);

    let admin_pk = BytesN::from_array(&env, &admin_keypair.verifying_key().to_bytes());

    // v1: two admin signers (Ed25519 + Secp256r1)
    // Upgrade to v2
    let v1_client = v1::Client::new(&env, &contract_id);
    let v2_hash = upload_v2_wasm(&env);
    v1_client.upgrade(&v2_hash);

    // Migrate both admins
    let v2_client = v2::Client::new(&env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![
            &env,
            v2::V1SignerKey::Ed25519(admin_pk.clone()),
            v2::V1SignerKey::Secp256r1(Bytes::from_array(&env, &_key_id)),
        ],
        expected_signer_count: 2,
        expected_admin_count: 2,
    }));

    // Both signers should still exist (Ed25519 as Ed25519, old Secp256r1 as Webauthn)
    let ed25519_signer = v2_client.get_signer(&v2::SignerKey::Ed25519(admin_pk));
    assert!(matches!(
        ed25519_signer,
        v2::Signer::Ed25519(_, v2::SignerRole::Admin)
    ));

    let webauthn_signer =
        v2_client.get_signer(&v2::SignerKey::Webauthn(Bytes::from_array(&env, &_key_id)));
    assert!(matches!(
        webauthn_signer,
        v2::Signer::Webauthn(_, v2::SignerRole::Admin)
    ));
}

// ============================================================================
// Test: Ed25519 standard signer with external policy migrated
// ============================================================================

#[test]
fn test_migrate_ed25519_with_external_policy() {
    let env = Env::default();
    env.mock_all_auths();

    let admin_keypair = generate_ed25519_keypair();
    let admin_pk = BytesN::from_array(&env, &admin_keypair.verifying_key().to_bytes());

    let standard_keypair = generate_ed25519_keypair();
    let standard_pk = BytesN::from_array(&env, &standard_keypair.verifying_key().to_bytes());

    // Deploy a mock policy contract so v1 constructor's `on_add` succeeds
    let policy_address = env.register(DummyExternalPolicy, ());

    let admin_signer = v1::Signer::Ed25519(
        v1::Ed25519Signer {
            public_key: admin_pk,
        },
        v1::SignerRole::Admin,
    );

    let standard_signer = v1::Signer::Ed25519(
        v1::Ed25519Signer {
            public_key: standard_pk.clone(),
        },
        v1::SignerRole::Standard(vec![
            &env,
            v1::SignerPolicy::ExternalValidatorPolicy(v1::ExternalPolicy {
                policy_address: policy_address.clone(),
            }),
        ]),
    );

    let contract_id = env.register(
        v1::WASM,
        (
            vec![&env, admin_signer, standard_signer],
            Vec::<Address>::new(&env),
        ),
    );

    // Upgrade to v2
    let v1_client = v1::Client::new(&env, &contract_id);
    let v2_hash = upload_v2_wasm(&env);
    v1_client.upgrade(&v2_hash);

    // Migrate — ALL Standard signers need migration due to XDR layout change
    // (v1 Standard(Vec<...>) vs v2 Standard(Option<Vec<...>>, u64)). The admin is
    // also included to satisfy the admin-count invariant.
    let admin_pk_bytes = BytesN::from_array(&env, &admin_keypair.verifying_key().to_bytes());
    let v2_client = v2::Client::new(&env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![
            &env,
            v2::V1SignerKey::Ed25519(admin_pk_bytes),
            v2::V1SignerKey::Ed25519(standard_pk.clone()),
        ],
        expected_signer_count: 2,
        expected_admin_count: 1,
    }));

    // Verify the standard signer and its policy are preserved
    let signer = v2_client.get_signer(&v2::SignerKey::Ed25519(standard_pk));
    match signer {
        v2::Signer::Ed25519(_, v2::SignerRole::Standard(Some(policies), expiration)) => {
            assert_eq!(policies.len(), 1);
            assert_eq!(expiration, 0);
        }
        other => panic!("Expected Ed25519 Standard signer, got {:?}", other),
    }
}

// ============================================================================
// Test: Ed25519 with TimeWindowPolicy needs migration
// ============================================================================

#[test]
fn test_migrate_ed25519_with_time_window_policy() {
    let env = Env::default();
    env.mock_all_auths();

    let admin_keypair = generate_ed25519_keypair();
    let admin_pk = BytesN::from_array(&env, &admin_keypair.verifying_key().to_bytes());

    let standard_keypair = generate_ed25519_keypair();
    let standard_pk = BytesN::from_array(&env, &standard_keypair.verifying_key().to_bytes());

    let admin_signer = v1::Signer::Ed25519(
        v1::Ed25519Signer {
            public_key: admin_pk,
        },
        v1::SignerRole::Admin,
    );

    // Create standard signer with TimeWindowPolicy (variant removed in v2)
    let standard_signer = v1::Signer::Ed25519(
        v1::Ed25519Signer {
            public_key: standard_pk.clone(),
        },
        v1::SignerRole::Standard(vec![
            &env,
            v1::SignerPolicy::TimeWindowPolicy(v1::TimeBasedPolicy {
                not_before: 0,
                not_after: u64::MAX,
            }),
        ]),
    );

    let contract_id = env.register(
        v1::WASM,
        (
            vec![&env, admin_signer, standard_signer],
            Vec::<Address>::new(&env),
        ),
    );

    // Upgrade to v2
    let v1_client = v1::Client::new(&env, &contract_id);
    let v2_hash = upload_v2_wasm(&env);
    v1_client.upgrade(&v2_hash);

    // Migrate — the Ed25519 standard signer with TimeWindowPolicy needs migration
    // because the TimeWindowPolicy variant no longer exists in v2. The admin is
    // included to satisfy the admin-count invariant.
    let admin_pk_bytes = BytesN::from_array(&env, &admin_keypair.verifying_key().to_bytes());
    let v2_client = v2::Client::new(&env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![
            &env,
            v2::V1SignerKey::Ed25519(admin_pk_bytes),
            v2::V1SignerKey::Ed25519(standard_pk.clone()),
        ],
        expected_signer_count: 2,
        expected_admin_count: 1,
    }));

    // Verify signer exists and TimeWindowPolicy was dropped
    let signer = v2_client.get_signer(&v2::SignerKey::Ed25519(standard_pk));
    match signer {
        v2::Signer::Ed25519(_, v2::SignerRole::Standard(None, expiration)) => {
            // TimeWindowPolicy should have been dropped during migration, resulting in None
            assert_eq!(expiration, 0);
        }
        other => panic!(
            "Expected Ed25519 Standard signer with no policies, got {:?}",
            other
        ),
    }
}

// ############################################################################
// Post-migration functional tests
// ############################################################################
//
// These tests verify that the full contract functionality works correctly
// after a v1→v2 upgrade+migrate, not just that signers are preserved.

// A minimal plugin contract for post-migration plugin tests.
const PLUGIN_COUNT: Symbol = symbol_short!("plg_cnt");

#[contract]
pub struct DummyPlugin;

#[contractimpl]
impl DummyPlugin {
    pub fn on_install(_env: &Env, _source: Address) {}
    pub fn on_uninstall(_env: &Env, _source: Address) {}
    pub fn on_auth(env: &Env, _source: Address, _contexts: Vec<Context>) {
        let count: u32 = env.storage().instance().get(&PLUGIN_COUNT).unwrap_or(0);
        env.storage().instance().set(&PLUGIN_COUNT, &(count + 1));
    }
    pub fn get_count(env: &Env) -> u32 {
        env.storage().instance().get(&PLUGIN_COUNT).unwrap_or(0)
    }
}

/// Helper: deploy v1, upgrade to v2, and migrate.
/// Returns (contract_id, admin_keypair, v2_client).
fn upgrade_and_migrate(env: &Env) -> (Address, ed25519_dalek::SigningKey, v2::Client<'_>) {
    let (contract_id, keypair) = deploy_v1_with_ed25519_admin(env);
    let pk = BytesN::from_array(env, &keypair.verifying_key().to_bytes());
    let v1_client = v1::Client::new(env, &contract_id);
    let v2_hash = upload_v2_wasm(env);
    v1_client.upgrade(&v2_hash);
    let v2_client = v2::Client::new(env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![env, v2::V1SignerKey::Ed25519(pk)],
        expected_signer_count: 1,
        expected_admin_count: 1,
    }));
    (contract_id, keypair, v2_client)
}

// ============================================================================
// Test: Real Ed25519 signature verification works after migration
// ============================================================================

#[test]
fn test_auth_ed25519_works_after_migration() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, admin_keypair, _v2_client) = upgrade_and_migrate(&env);

    // Build a real Ed25519 signature (no mock_all_auths for __check_auth)
    let payload = BytesN::random(&env);
    let signature_bytes = {
        use ed25519_dalek::Signer as _;
        admin_keypair.sign(payload.to_array().as_slice()).to_bytes()
    };

    let signer_key = smart_account_interfaces::SignerKey::Ed25519(BytesN::from_array(
        &env,
        &admin_keypair.verifying_key().to_bytes(),
    ));
    let proof = SignerProof::Ed25519(BytesN::from_array(&env, &signature_bytes));
    let auth_payloads = SignatureProofs(map![&env, (signer_key, proof)]);

    // Invoke __check_auth with a real signature against the migrated contract
    env.try_invoke_contract_check_auth::<Error>(
        &contract_id,
        &payload,
        auth_payloads.into_val(&env),
        &vec![&env, get_token_auth_context(&env)],
    )
    .unwrap();
}

// ============================================================================
// Test: Add and revoke signers after migration
// ============================================================================

#[test]
fn test_add_and_revoke_signer_after_migration() {
    let env = Env::default();
    env.mock_all_auths();

    let (_contract_id, _admin_keypair, v2_client) = upgrade_and_migrate(&env);

    // Add a new standard signer
    let new_keypair = generate_ed25519_keypair();
    let new_pk = BytesN::from_array(&env, &new_keypair.verifying_key().to_bytes());
    let new_signer = v2::Signer::Ed25519(
        v2::Ed25519Signer {
            public_key: new_pk.clone(),
        },
        v2::SignerRole::Standard(None, 0),
    );
    v2_client.add_signer(&new_signer);

    // Verify the new signer exists
    assert!(v2_client.has_signer(&v2::SignerKey::Ed25519(new_pk.clone())));

    // Revoke the standard signer
    v2_client.revoke_signer(&v2::SignerKey::Ed25519(new_pk.clone()));

    // Verify it's gone
    assert!(!v2_client.has_signer(&v2::SignerKey::Ed25519(new_pk)));
}

// ============================================================================
// Test: Update signer role after migration
// ============================================================================

#[test]
fn test_update_signer_role_after_migration() {
    let env = Env::default();
    env.mock_all_auths();

    let (_contract_id, admin_keypair, v2_client) = upgrade_and_migrate(&env);
    let admin_pk = BytesN::from_array(&env, &admin_keypair.verifying_key().to_bytes());

    // Add a second admin so we can downgrade the first one
    let admin2_keypair = generate_ed25519_keypair();
    let admin2_pk = BytesN::from_array(&env, &admin2_keypair.verifying_key().to_bytes());
    v2_client.add_signer(&v2::Signer::Ed25519(
        v2::Ed25519Signer {
            public_key: admin2_pk,
        },
        v2::SignerRole::Admin,
    ));

    // Downgrade first admin to standard
    v2_client.update_signer(&v2::Signer::Ed25519(
        v2::Ed25519Signer {
            public_key: admin_pk.clone(),
        },
        v2::SignerRole::Standard(None, 0),
    ));

    // Verify the role changed
    let signer = v2_client.get_signer(&v2::SignerKey::Ed25519(admin_pk));
    assert!(matches!(
        signer,
        v2::Signer::Ed25519(_, v2::SignerRole::Standard(_, _))
    ));
}

// ============================================================================
// Test: Install and use plugin after migration
// ============================================================================

#[test]
fn test_install_plugin_after_migration() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, admin_keypair, v2_client) = upgrade_and_migrate(&env);

    // Deploy and install a plugin
    let plugin_id = env.register(DummyPlugin, ());
    v2_client.install_plugin(&plugin_id);

    // Verify plugin is installed
    assert!(v2_client.is_plugin_installed(&plugin_id));

    // Trigger real __check_auth to verify the plugin's on_auth is called
    let payload = BytesN::random(&env);
    let signature_bytes = {
        use ed25519_dalek::Signer as _;
        admin_keypair.sign(payload.to_array().as_slice()).to_bytes()
    };
    let signer_key = smart_account_interfaces::SignerKey::Ed25519(BytesN::from_array(
        &env,
        &admin_keypair.verifying_key().to_bytes(),
    ));
    let proof = SignerProof::Ed25519(BytesN::from_array(&env, &signature_bytes));
    let auth_payloads = SignatureProofs(map![&env, (signer_key, proof)]);

    env.try_invoke_contract_check_auth::<Error>(
        &contract_id,
        &payload,
        auth_payloads.into_val(&env),
        &vec![&env, get_token_auth_context(&env)],
    )
    .unwrap();

    // Verify the plugin received the on_auth callback
    let count = env.as_contract(&plugin_id, || DummyPlugin::get_count(&env));
    assert_eq!(
        count, 1,
        "Plugin should have received on_auth after migration"
    );

    // Uninstall the plugin
    v2_client.uninstall_plugin(&plugin_id);
    assert!(!v2_client.is_plugin_installed(&plugin_id));
}

// ============================================================================
// Test: Cannot revoke last admin after migration
// ============================================================================

#[test]
fn test_admin_protection_after_migration() {
    let env = Env::default();
    env.mock_all_auths();

    let (_contract_id, admin_keypair, v2_client) = upgrade_and_migrate(&env);
    let admin_pk = BytesN::from_array(&env, &admin_keypair.verifying_key().to_bytes());

    // Try to revoke the only admin — contract should reject this
    // revoke_signer returns a Result; on the v2::Client it panics on error
    let result = v2_client.try_revoke_signer(&v2::SignerKey::Ed25519(admin_pk));
    assert!(
        result.is_err(),
        "Should not be able to revoke the last admin"
    );
}

// ============================================================================
// Test: Revoke migrated Webauthn signer (was standard on v1)
// ============================================================================

#[test]
fn test_revoke_migrated_webauthn_standard_signer() {
    let env = Env::default();
    env.mock_all_auths();

    let admin_keypair = generate_ed25519_keypair();
    let admin_pk = BytesN::from_array(&env, &admin_keypair.verifying_key().to_bytes());

    let admin_signer = v1::Signer::Ed25519(
        v1::Ed25519Signer {
            public_key: admin_pk.clone(),
        },
        v1::SignerRole::Admin,
    );

    // Create a secp256r1 signer as Standard role
    use p256::ecdsa::SigningKey;
    let sk_bytes = {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x99;
        bytes[31] = 1;
        bytes
    };
    let signing_key = SigningKey::from_bytes(&sk_bytes.into()).expect("valid signing key");
    let verifying_key = p256::ecdsa::VerifyingKey::from(&signing_key);
    let encoded = verifying_key.to_encoded_point(false);
    let mut pk_bytes = [0u8; 65];
    pk_bytes.copy_from_slice(encoded.as_bytes());
    let key_id: [u8; 18] = *b"standard_cred_abcd";

    let secp_signer = v1::Signer::Secp256r1(
        v1::Secp256r1Signer {
            key_id: Bytes::from_array(&env, &key_id),
            public_key: BytesN::from_array(&env, &pk_bytes),
        },
        v1::SignerRole::Standard(vec![&env]),
    );

    let contract_id = env.register(
        v1::WASM,
        (
            vec![&env, admin_signer, secp_signer],
            Vec::<Address>::new(&env),
        ),
    );

    // Upgrade and migrate
    let v1_client = v1::Client::new(&env, &contract_id);
    let v2_hash = upload_v2_wasm(&env);
    v1_client.upgrade(&v2_hash);

    let v2_client = v2::Client::new(&env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![
            &env,
            v2::V1SignerKey::Ed25519(admin_pk),
            v2::V1SignerKey::Secp256r1(Bytes::from_array(&env, &key_id)),
        ],
        expected_signer_count: 2,
        expected_admin_count: 1,
    }));

    // Verify the migrated Webauthn signer exists and is Standard
    let webauthn_key = v2::SignerKey::Webauthn(Bytes::from_array(&env, &key_id));
    let signer = v2_client.get_signer(&webauthn_key);
    assert!(matches!(
        signer,
        v2::Signer::Webauthn(_, v2::SignerRole::Standard(_, _))
    ));

    // Revoke the migrated standard Webauthn signer
    v2_client.revoke_signer(&webauthn_key);

    // Verify it's gone
    assert!(!v2_client.has_signer(&webauthn_key));
}

// ############################################################################
// Post-migration auth enforcement tests
// ############################################################################
//
// These tests verify that __check_auth properly enforces admin-only access
// for upgrade and migrate contexts after a v1→v2 migration, using real
// Ed25519 signatures (not mock_all_auths).

// ============================================================================
// Test: Admin can authorize upgrade context after migration
// ============================================================================

#[test]
fn test_auth_admin_can_authorize_upgrade_after_migration() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, admin_keypair, _v2_client) = upgrade_and_migrate(&env);

    // Build a real Ed25519 signature
    let payload = BytesN::random(&env);
    let signature_bytes = {
        use ed25519_dalek::Signer as _;
        admin_keypair.sign(payload.to_array().as_slice()).to_bytes()
    };

    let signer_key = smart_account_interfaces::SignerKey::Ed25519(BytesN::from_array(
        &env,
        &admin_keypair.verifying_key().to_bytes(),
    ));
    let proof = SignerProof::Ed25519(BytesN::from_array(&env, &signature_bytes));
    let auth_payloads = SignatureProofs(map![&env, (signer_key, proof)]);

    let dummy_wasm_hash = BytesN::random(&env);

    env.try_invoke_contract_check_auth::<Error>(
        &contract_id,
        &payload,
        auth_payloads.into_val(&env),
        &vec![
            &env,
            get_upgrade_auth_context(&env, &contract_id, dummy_wasm_hash),
        ],
    )
    .unwrap();
}

// ============================================================================
// Test: Standard signer cannot authorize upgrade context after migration
// ============================================================================

#[test]
fn test_auth_standard_cannot_authorize_upgrade_after_migration() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, _admin_keypair, v2_client) = upgrade_and_migrate(&env);

    // Add a standard signer
    let standard_keypair = generate_ed25519_keypair();
    let standard_pk = BytesN::from_array(&env, &standard_keypair.verifying_key().to_bytes());
    let standard_signer = v2::Signer::Ed25519(
        v2::Ed25519Signer {
            public_key: standard_pk.clone(),
        },
        v2::SignerRole::Standard(None, 0),
    );
    v2_client.add_signer(&standard_signer);

    // Build a real Ed25519 signature from the standard signer
    let payload = BytesN::random(&env);
    let signature_bytes = {
        use ed25519_dalek::Signer as _;
        standard_keypair
            .sign(payload.to_array().as_slice())
            .to_bytes()
    };

    let signer_key = smart_account_interfaces::SignerKey::Ed25519(standard_pk);
    let proof = SignerProof::Ed25519(BytesN::from_array(&env, &signature_bytes));
    let auth_payloads = SignatureProofs(map![&env, (signer_key, proof)]);

    let dummy_wasm_hash = BytesN::random(&env);

    match env
        .try_invoke_contract_check_auth::<Error>(
            &contract_id,
            &payload,
            auth_payloads.into_val(&env),
            &vec![
                &env,
                get_upgrade_auth_context(&env, &contract_id, dummy_wasm_hash),
            ],
        )
        .unwrap_err()
    {
        Err(err) => panic!("{:?}", err),
        Ok(err) => assert_eq!(err, Error::InsufficientPermissions),
    }
}

// ============================================================================
// Test: Admin can authorize migrate context after migration
// ============================================================================

#[test]
fn test_auth_admin_can_authorize_migrate_after_migration() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, admin_keypair, _v2_client) = upgrade_and_migrate(&env);

    // Build a real Ed25519 signature
    let payload = BytesN::random(&env);
    let signature_bytes = {
        use ed25519_dalek::Signer as _;
        admin_keypair.sign(payload.to_array().as_slice()).to_bytes()
    };

    let signer_key = smart_account_interfaces::SignerKey::Ed25519(BytesN::from_array(
        &env,
        &admin_keypair.verifying_key().to_bytes(),
    ));
    let proof = SignerProof::Ed25519(BytesN::from_array(&env, &signature_bytes));
    let auth_payloads = SignatureProofs(map![&env, (signer_key, proof)]);

    let migration_data = v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![&env],
        expected_signer_count: 0,
        expected_admin_count: 0,
    });

    env.try_invoke_contract_check_auth::<Error>(
        &contract_id,
        &payload,
        auth_payloads.into_val(&env),
        &vec![
            &env,
            get_migrate_auth_context(&env, &contract_id, migration_data),
        ],
    )
    .unwrap();
}

// ============================================================================
// Test: Standard signer cannot authorize migrate context after migration
// ============================================================================

#[test]
fn test_auth_standard_cannot_authorize_migrate_after_migration() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, _admin_keypair, v2_client) = upgrade_and_migrate(&env);

    // Add a standard signer
    let standard_keypair = generate_ed25519_keypair();
    let standard_pk = BytesN::from_array(&env, &standard_keypair.verifying_key().to_bytes());
    let standard_signer = v2::Signer::Ed25519(
        v2::Ed25519Signer {
            public_key: standard_pk.clone(),
        },
        v2::SignerRole::Standard(None, 0),
    );
    v2_client.add_signer(&standard_signer);

    // Build a real Ed25519 signature from the standard signer
    let payload = BytesN::random(&env);
    let signature_bytes = {
        use ed25519_dalek::Signer as _;
        standard_keypair
            .sign(payload.to_array().as_slice())
            .to_bytes()
    };

    let signer_key = smart_account_interfaces::SignerKey::Ed25519(standard_pk);
    let proof = SignerProof::Ed25519(BytesN::from_array(&env, &signature_bytes));
    let auth_payloads = SignatureProofs(map![&env, (signer_key, proof)]);

    let migration_data = v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![&env],
        expected_signer_count: 0,
        expected_admin_count: 0,
    });

    match env
        .try_invoke_contract_check_auth::<Error>(
            &contract_id,
            &payload,
            auth_payloads.into_val(&env),
            &vec![
                &env,
                get_migrate_auth_context(&env, &contract_id, migration_data),
            ],
        )
        .unwrap_err()
    {
        Err(err) => panic!("{:?}", err),
        Ok(err) => assert_eq!(err, Error::InsufficientPermissions),
    }
}

// ############################################################################
// Expected-count enforcement
// ############################################################################

// ============================================================================
// Test: expected_signer_count must match the batch length
// ============================================================================

#[test]
#[should_panic(expected = "Error(Contract, #1104)")]
fn test_migrate_rejects_wrong_expected_signer_count() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, keypair) = deploy_v1_with_ed25519_admin(&env);
    let pk = BytesN::from_array(&env, &keypair.verifying_key().to_bytes());

    let v1_client = v1::Client::new(&env, &contract_id);
    let v2_hash = upload_v2_wasm(&env);
    v1_client.upgrade(&v2_hash);

    // List has 1 entry but we claim 2
    let v2_client = v2::Client::new(&env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![&env, v2::V1SignerKey::Ed25519(pk)],
        expected_signer_count: 2,
        expected_admin_count: 1,
    }));
}

// ============================================================================
// Test: expected_admin_count must match the stored admin counter
// ============================================================================

#[test]
#[should_panic(expected = "Error(Contract, #1105)")]
fn test_migrate_rejects_wrong_expected_admin_count_vs_stored() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, keypair) = deploy_v1_with_ed25519_admin(&env);
    let pk = BytesN::from_array(&env, &keypair.verifying_key().to_bytes());

    let v1_client = v1::Client::new(&env, &contract_id);
    let v2_hash = upload_v2_wasm(&env);
    v1_client.upgrade(&v2_hash);

    // Stored admin_cnt is 1, but we claim 2
    let v2_client = v2::Client::new(&env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![&env, v2::V1SignerKey::Ed25519(pk)],
        expected_signer_count: 1,
        expected_admin_count: 2,
    }));
}

// ============================================================================
// Test: migrating fewer admins than stored is rejected
// ============================================================================

#[test]
#[should_panic(expected = "Error(Contract, #1105)")]
fn test_migrate_rejects_partial_admin_migration() {
    let env = Env::default();
    env.mock_all_auths();

    let (contract_id, _admin_keypair, key_id, _pk_bytes) = deploy_v1_with_secp256r1_signer(&env);

    let v1_client = v1::Client::new(&env, &contract_id);
    let v2_hash = upload_v2_wasm(&env);
    v1_client.upgrade(&v2_hash);

    // Account has 2 admins but we only migrate the Secp256r1 one.
    // expected_admin_count == stored (2), but migrated_admin_count will be 1.
    let v2_client = v2::Client::new(&env, &contract_id);
    v2_client.migrate(&v2::MigrationData::V1ToV2(v2::V1ToV2MigrationData {
        signers_to_migrate: vec![
            &env,
            v2::V1SignerKey::Secp256r1(Bytes::from_array(&env, &key_id)),
        ],
        expected_signer_count: 1,
        expected_admin_count: 2,
    }));
}

fn register_account_at_version(env: &Env, version: u32) -> Address {
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let contract_id = env.register(
        SmartAccount,
        (vec![env, admin.into_signer(env)], Vec::<Address>::new(env)),
    );
    env.as_contract(&contract_id, || set_contract_version(env, version));
    contract_id
}

fn upgrade_and_migrate_natively(env: &Env, contract_id: &Address, data: MigrationData) {
    let wasm_hash = upload_v2_wasm(env);
    env.as_contract(contract_id, || {
        <SmartAccount as SmartAccountUpgradeableMigratable>::upgrade(env, wasm_hash);
    });
    env.as_contract(contract_id, || {
        <SmartAccount as SmartAccountUpgradeableMigratable>::migrate(env, data);
    });
}

#[test]
fn test_new_account_starts_at_version_4() {
    let env = Env::default();
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let contract_id = env.register(
        SmartAccount,
        (
            vec![&env, admin.into_signer(&env)],
            Vec::<Address>::new(&env),
        ),
    );

    let version = env.as_contract(&contract_id, || get_contract_version(&env));

    assert_eq!(version, 4);
}

#[test]
fn test_migrate_v2_to_v3_completes_and_allows_next_upgrade() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = register_account_at_version(&env, 2);

    upgrade_and_migrate_natively(&env, &contract_id, MigrationData::V2ToV3);

    let version = env.as_contract(&contract_id, || get_contract_version(&env));
    assert_eq!(version, 4);
    let wasm_hash = upload_v2_wasm(&env);
    env.as_contract(&contract_id, || {
        <SmartAccount as SmartAccountUpgradeableMigratable>::upgrade(&env, wasm_hash);
    });
}

#[test]
fn test_migrate_accepts_only_the_step_for_the_stored_version() {
    let accepted = || Ok(Ok(()));
    let mismatch = || Err(Ok(Error::MigrationVersionMismatch.into()));
    let cases = [
        ("version 2, V2ToV3", 2, MigrationData::V2ToV3, accepted()),
        ("version 3, V3ToV4", 3, MigrationData::V3ToV4, accepted()),
        ("version 4, None", 4, MigrationData::None, accepted()),
        ("version 3, None", 3, MigrationData::None, mismatch()),
        ("version 3, V2ToV3", 3, MigrationData::V2ToV3, mismatch()),
        ("version 2, V3ToV4", 2, MigrationData::V3ToV4, mismatch()),
        ("version 4, V3ToV4", 4, MigrationData::V3ToV4, mismatch()),
    ];
    for (name, version, data, expected) in cases {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = register_account_at_version(&env, version);
        env.as_contract(&contract_id, || upgradeable::enable_migration(&env));
        let stored_after = if expected.is_ok() { 4 } else { version };

        assert_eq!(
            SmartAccountClient::new(&env, &contract_id).try_migrate(&data),
            expected,
            "{name}"
        );
        assert_eq!(
            env.as_contract(&contract_id, || get_contract_version(&env)),
            stored_after,
            "{name}"
        );
    }
}

#[test]
#[should_panic(expected = "Error(Contract, #1101)")]
fn test_migrate_v2_to_v3_on_v1_account_rejected() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = register_account_at_version(&env, 1);

    upgrade_and_migrate_natively(&env, &contract_id, MigrationData::V2ToV3);
}

#[test]
#[should_panic(expected = "Error(Contract, #1101)")]
fn test_migrate_v1_to_v2_on_v2_account_rejected() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = register_account_at_version(&env, 2);

    upgrade_and_migrate_natively(
        &env,
        &contract_id,
        MigrationData::V1ToV2(V1ToV2MigrationData {
            signers_to_migrate: vec![&env],
            expected_signer_count: 0,
            expected_admin_count: 1,
        }),
    );
}

#[test]
fn test_migrate_v1_account_lands_on_version_4() {
    let env = Env::default();
    env.mock_all_auths();
    let (contract_id, keypair) = deploy_v1_with_ed25519_admin(&env);
    let pk = BytesN::from_array(&env, &keypair.verifying_key().to_bytes());
    v1::Client::new(&env, &contract_id).upgrade(&upload_v2_wasm(&env));

    env.as_contract(&contract_id, || {
        <SmartAccount as SmartAccountUpgradeableMigratable>::migrate(
            &env,
            MigrationData::V1ToV2(V1ToV2MigrationData {
                signers_to_migrate: vec![&env, V1SignerKey::Ed25519(pk.clone())],
                expected_signer_count: 1,
                expected_admin_count: 1,
            }),
        );
    });

    let stored: Val = env.as_contract(&contract_id, || {
        env.storage()
            .persistent()
            .get(&SignerKey::Ed25519(pk.clone()))
            .unwrap()
    });
    assert!(has_version_tag(&env, &stored));
    let (version, signer) = env.as_contract(&contract_id, || {
        (
            get_contract_version(&env),
            SmartAccount::get_signer(&env, SignerKey::Ed25519(pk)),
        )
    });
    assert_eq!(version, 4);
    assert!(matches!(signer, Ok(Signer::Ed25519(_, SignerRole::Admin))));
}

struct V2PolicySigner {
    signer: Ed25519TestSigner,
    policy: v2::TokenTransferPolicy,
}

impl V2PolicySigner {
    fn generate(env: &Env, limit: Option<i128>, allowed_recipients: Option<Vec<Address>>) -> Self {
        Self {
            signer: Ed25519TestSigner::generate(SignerRole::Admin),
            policy: v2::TokenTransferPolicy {
                policy_id: BytesN::random(env),
                token: register_stellar_asset(env),
                limit,
                reset_window_secs: 0,
                allowed_recipients,
                expiration: 0,
            },
        }
    }

    fn key(&self, env: &Env) -> SignerKey {
        SignerKey::Ed25519(self.signer.public_key(env))
    }

    fn authorize_transfer(
        &self,
        env: &Env,
        contract_id: &Address,
        to: &Address,
        amount: i128,
    ) -> Result<(), Result<Error, InvokeError>> {
        let payload = BytesN::random(env);
        let (key, proof) = self.signer.sign(env, &payload);
        let transfer = Context::Contract(ContractContext {
            contract: self.policy.token.clone(),
            fn_name: "transfer".into_val(env),
            args: (Address::generate(env), to, amount).into_val(env),
        });
        env.try_invoke_contract_check_auth::<Error>(
            contract_id,
            &payload,
            SignatureProofs(map![env, (key, proof)]).into_val(env),
            &vec![env, transfer],
        )
    }
}

fn deploy_v2_with_policy_signers(
    env: &Env,
    signers: &[&V2PolicySigner],
) -> (Address, Ed25519TestSigner) {
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let mut v2_signers = vec![
        env,
        v2::Signer::Ed25519(
            v2::Ed25519Signer {
                public_key: admin.public_key(env),
            },
            v2::SignerRole::Admin,
        ),
    ];
    for V2PolicySigner { signer, policy } in signers {
        v2_signers.push_back(v2::Signer::Ed25519(
            v2::Ed25519Signer {
                public_key: signer.public_key(env),
            },
            v2::SignerRole::Standard(
                Some(vec![
                    env,
                    v2::SignerPolicy::TokenTransferPolicy(policy.clone()),
                ]),
                0,
            ),
        ));
    }
    let contract_id = env.register(v2::WASM, (v2_signers, Vec::<Address>::new(env)));
    (contract_id, admin)
}

#[contract]
pub struct RejectingV3Policy;

#[contractimpl]
impl RejectingV3Policy {
    pub fn on_add(_env: &Env, _source: Address, _signer_key: SignerKey) -> Result<(), PolicyError> {
        Ok(())
    }

    pub fn on_revoke(
        _env: &Env,
        _source: Address,
        _signer_key: SignerKey,
    ) -> Result<(), PolicyError> {
        Ok(())
    }

    pub fn is_authorized(
        _env: &Env,
        _source: Address,
        _signer_key: SignerKey,
        _contexts: Vec<Context>,
    ) -> Result<(), PolicyError> {
        Err(PolicyError::Unknown)
    }
}

fn v2_standard_signer(
    env: &Env,
    signer: &Ed25519TestSigner,
    policies: Vec<v2::SignerPolicy>,
) -> v2::Signer {
    v2::Signer::Ed25519(
        v2::Ed25519Signer {
            public_key: signer.public_key(env),
        },
        v2::SignerRole::Standard(Some(policies), 0),
    )
}

fn v2_external_validator_policy(policy_address: &Address) -> v2::SignerPolicy {
    v2::SignerPolicy::ExternalValidatorPolicy(v2::ExternalPolicy {
        policy_address: policy_address.clone(),
    })
}

fn external_policy(policy_address: &Address) -> SignerPolicy {
    SignerPolicy::ExternalPolicy(ExternalPolicy {
        policy_address: policy_address.clone(),
    })
}

fn stored_with_tag(env: &Env, contract_id: &Address, key: &SignerKey) -> bool {
    let stored: Val = env.as_contract(contract_id, || env.storage().persistent().get(key).unwrap());
    has_version_tag(env, &stored)
}

#[test]
fn test_v2_policy_signers_keep_policy_and_spent_amount_after_upgrade() {
    let env = Env::default();
    env.mock_all_auths();
    let listed = Address::generate(&env);
    let other = Address::generate(&env);
    let allowlist = vec![&env, listed.clone()];
    let denied = Err(Ok(Error::InsufficientPermissions));
    type Transfer<'a> = (&'a Address, i128, Result<(), Result<Error, InvokeError>>);
    type Case<'a> = (
        &'a str,
        Option<i128>,
        Option<Vec<Address>>,
        &'a [Transfer<'a>],
    );
    let cases: [Case; 5] = [
        (
            "limit, any recipient",
            Some(1000),
            None,
            &[(&other, 601, denied), (&other, 600, Ok(()))],
        ),
        (
            "no limit, allowlist",
            None,
            Some(allowlist.clone()),
            &[(&other, 1, denied), (&listed, i128::MAX, Ok(()))],
        ),
        (
            "limit and allowlist",
            Some(1000),
            Some(allowlist),
            &[
                (&other, 1, denied),
                (&listed, 601, denied),
                (&listed, 600, Ok(())),
            ],
        ),
        (
            "no limit, any recipient",
            None,
            None,
            &[(&other, i128::MAX, Ok(()))],
        ),
        (
            "no limit, empty allowlist",
            None,
            Some(Vec::new(&env)),
            &[(&listed, 1, denied)],
        ),
    ];
    let signers = cases.clone().map(|(_, limit, allowed_recipients, _)| {
        V2PolicySigner::generate(&env, limit, allowed_recipients)
    });
    let (contract_id, admin) =
        deploy_v2_with_policy_signers(&env, &signers.each_ref().map(|signer| signer));
    let admin_key = SignerKey::Ed25519(admin.public_key(&env));
    let tracker = |signer: &V2PolicySigner| -> Option<SpendingTracker> {
        let key = SpendTrackerKey::TokenSpend(signer.policy.policy_id.clone(), signer.key(&env));
        env.as_contract(&contract_id, || env.storage().persistent().get(&key))
    };
    for signer in &signers {
        if signer.policy.limit.is_some() {
            signer
                .authorize_transfer(&env, &contract_id, &listed, 400)
                .unwrap();
        }
    }
    let trackers_before = signers.each_ref().map(tracker);

    v2::Client::new(&env, &contract_id).upgrade(&upload_v3_wasm(&env));
    let client = SmartAccountClient::new(&env, &contract_id);
    let payload = BytesN::random(&env);
    let (key, proof) = admin.sign(&env, &payload);
    let migrate = Context::Contract(ContractContext {
        contract: contract_id.clone(),
        fn_name: "migrate".into_val(&env),
        args: (MigrationData::V2ToV3,).into_val(&env),
    });
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &contract_id,
            &payload,
            SignatureProofs(map![&env, (key, proof)]).into_val(&env),
            &vec![&env, migrate],
        ),
        Ok(())
    );
    client.migrate(&MigrationData::V2ToV3);

    assert_eq!(signers.each_ref().map(tracker), trackers_before);
    assert_eq!(
        trackers_before.map(|tracker| tracker.map(|tracker| tracker.spent)),
        cases.clone().map(|(_, limit, _, _)| limit.map(|_| 400))
    );
    assert!(matches!(
        client.get_signer(&admin_key),
        Signer::Ed25519(_, SignerRole::Admin)
    ));
    assert!(!stored_with_tag(&env, &contract_id, &admin_key));
    for ((name, limit, allowed_recipients, transfers), signer) in cases.iter().zip(&signers) {
        let key = signer.key(&env);
        let policy = TokenTransferPolicy {
            policy_id: signer.policy.policy_id.clone(),
            token: signer.policy.token.clone(),
            limit: limit.map_or(SpendingLimit::Unlimited, SpendingLimit::UpTo),
            reset_window_secs: 0,
            allowed_recipients: allowed_recipients
                .clone()
                .map_or(AllowedRecipients::Any, AllowedRecipients::Only),
            expiration: 0,
        };
        let converted = Signer::Ed25519(
            Ed25519Signer::new(signer.signer.public_key(&env)),
            SignerRole::Standard(
                Some(vec![&env, SignerPolicy::TokenTransferPolicy(policy)]),
                0,
            ),
        );
        assert_eq!(client.get_signer(&key), converted, "{name}");
        for (to, amount, expected) in transfers.iter() {
            assert_eq!(
                &signer.authorize_transfer(&env, &contract_id, to, *amount),
                expected,
                "{name}: {amount}"
            );
        }
        assert!(!stored_with_tag(&env, &contract_id, &key), "{name}");

        client.update_signer(&as_new_signer(&env, &converted));
        assert!(stored_with_tag(&env, &contract_id, &key), "{name}");
        assert_eq!(client.get_signer(&key), converted, "{name}");

        assert_eq!(client.try_revoke_signer(&key), Ok(Ok(())), "{name}");
        assert!(!client.has_signer(&key), "{name}");
    }

    let added = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    client.add_signer(&added.new_signer(&env));
    assert!(stored_with_tag(
        &env,
        &contract_id,
        &SignerKey::Ed25519(added.public_key(&env))
    ));
}

#[test]
fn test_v2_revoke_of_untagged_policy_signer_removes_tracker() {
    let env = Env::default();
    env.mock_all_auths();
    let signer = V2PolicySigner::generate(&env, Some(1000), None);
    let (contract_id, _) = deploy_v2_with_policy_signers(&env, &[&signer]);
    let tracker_key =
        SpendTrackerKey::TokenSpend(signer.policy.policy_id.clone(), signer.key(&env));
    v2::Client::new(&env, &contract_id).upgrade(&upload_v3_wasm(&env));
    let client = SmartAccountClient::new(&env, &contract_id);
    client.migrate(&MigrationData::V2ToV3);

    assert_eq!(client.try_revoke_signer(&signer.key(&env)), Ok(Ok(())));

    assert!(!client.has_signer(&signer.key(&env)));
    assert!(!env.as_contract(&contract_id, || env
        .storage()
        .persistent()
        .has(&tracker_key)));
}

#[test]
fn test_v2_multisig_signer_authorizes_after_upgrade() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let members = [
        Ed25519TestSigner::generate(SignerRole::Admin),
        Ed25519TestSigner::generate(SignerRole::Admin),
    ];
    let id = BytesN::random(&env);
    let mut v2_members = Vec::new(&env);
    let mut converted_members = Vec::new(&env);
    for member in &members {
        v2_members.push_back(v2::MultisigMember::Ed25519(v2::Ed25519Signer {
            public_key: member.public_key(&env),
        }));
        converted_members.push_back(MultisigMember::Ed25519(Ed25519Signer::new(
            member.public_key(&env),
        )));
    }
    let signers = vec![
        &env,
        v2::Signer::Ed25519(
            v2::Ed25519Signer {
                public_key: admin.public_key(&env),
            },
            v2::SignerRole::Admin,
        ),
        v2::Signer::Multisig(
            v2::MultisigSigner {
                id: id.clone(),
                members: v2_members,
                threshold: 2,
            },
            v2::SignerRole::Standard(None, 0),
        ),
    ];
    let contract_id = env.register(v2::WASM, (signers, Vec::<Address>::new(&env)));
    v2::Client::new(&env, &contract_id).upgrade(&upload_v3_wasm(&env));
    let client = SmartAccountClient::new(&env, &contract_id);
    client.migrate(&MigrationData::V2ToV3);
    let key = SignerKey::Multisig(id.clone());

    assert_eq!(
        client.get_signer(&key),
        Signer::Multisig(
            MultisigSigner::new(id, converted_members, 2),
            SignerRole::Standard(None, 0)
        )
    );
    let payload = BytesN::random(&env);
    let mut member_proofs = soroban_sdk::Map::new(&env);
    for member in &members {
        let (member_key, proof) = member.sign(&env, &payload);
        member_proofs.set(member_key, proof);
    }
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &contract_id,
            &payload,
            SignatureProofs(map![
                &env,
                (key.clone(), SignerProof::Multisig(member_proofs))
            ])
            .into_val(&env),
            &vec![&env, get_token_auth_context(&env)],
        ),
        Ok(())
    );
    assert!(!stored_with_tag(&env, &contract_id, &key));
}

#[test]
fn test_v2_external_validator_policy_signers_are_mapped_after_upgrade() {
    let env = Env::default();
    env.mock_all_auths();
    let v2_policy = env.register(DummyExternalPolicy, ());
    let other_v2_policy = env.register(DummyExternalPolicy, ());
    let v3_policy = env.register(RejectingV3Policy, ());
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let external_only = Ed25519TestSigner::generate(SignerRole::Admin);
    let with_token_policy = V2PolicySigner::generate(&env, Some(1000), None);
    let signers = vec![
        &env,
        v2::Signer::Ed25519(
            v2::Ed25519Signer {
                public_key: admin.public_key(&env),
            },
            v2::SignerRole::Admin,
        ),
        v2_standard_signer(
            &env,
            &external_only,
            vec![&env, v2_external_validator_policy(&v2_policy)],
        ),
        v2_standard_signer(
            &env,
            &with_token_policy.signer,
            vec![
                &env,
                v2_external_validator_policy(&other_v2_policy),
                v2::SignerPolicy::TokenTransferPolicy(with_token_policy.policy.clone()),
            ],
        ),
    ];
    let contract_id = env.register(v2::WASM, (signers, Vec::<Address>::new(&env)));
    let external_only_key = SignerKey::Ed25519(external_only.public_key(&env));
    let token_policy_key = with_token_policy.key(&env);
    let to = Address::generate(&env);
    let spent = || {
        let key = SpendTrackerKey::TokenSpend(
            with_token_policy.policy.policy_id.clone(),
            token_policy_key.clone(),
        );
        env.as_contract(&contract_id, || {
            env.storage()
                .persistent()
                .get::<_, SpendingTracker>(&key)
                .map(|tracker| tracker.spent)
        })
    };
    v2::Client::new(&env, &contract_id).upgrade(&upload_v3_wasm(&env));
    let client = SmartAccountClient::new(&env, &contract_id);

    client.migrate(&MigrationData::V2ToV3);

    let token_policy = SignerPolicy::TokenTransferPolicy(TokenTransferPolicy {
        policy_id: with_token_policy.policy.policy_id.clone(),
        token: with_token_policy.policy.token.clone(),
        limit: SpendingLimit::UpTo(1000),
        reset_window_secs: 0,
        allowed_recipients: AllowedRecipients::Any,
        expiration: 0,
    });
    assert_eq!(
        client.get_signer(&external_only_key).role(),
        SignerRole::Standard(Some(vec![&env, external_policy(&v2_policy)]), 0)
    );
    assert_eq!(
        client.get_signer(&token_policy_key).role(),
        SignerRole::Standard(
            Some(vec![
                &env,
                external_policy(&other_v2_policy),
                token_policy.clone()
            ]),
            0
        )
    );
    assert!(!stored_with_tag(&env, &contract_id, &external_only_key));
    assert!(!stored_with_tag(&env, &contract_id, &token_policy_key));
    let payload = BytesN::random(&env);
    let (key, proof) = external_only.sign(&env, &payload);
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &contract_id,
            &payload,
            SignatureProofs(map![&env, (key, proof)]).into_val(&env),
            &vec![&env, get_token_auth_context(&env)],
        ),
        Err(Ok(Error::InsufficientPermissions))
    );

    assert_eq!(
        with_token_policy.authorize_transfer(&env, &contract_id, &to, 400),
        Ok(())
    );
    assert_eq!(spent(), Some(400));
    let replaced = Signer::Ed25519(
        Ed25519Signer::new(with_token_policy.signer.public_key(&env)),
        SignerRole::Standard(
            Some(vec![&env, external_policy(&v3_policy), token_policy]),
            0,
        ),
    );
    assert_eq!(
        client.try_update_signer(&as_new_signer(&env, &replaced)),
        Ok(Ok(()))
    );
    assert_eq!(client.get_signer(&token_policy_key), replaced);
    assert!(stored_with_tag(&env, &contract_id, &token_policy_key));
    assert_eq!(spent(), Some(400));
    assert_eq!(
        with_token_policy.authorize_transfer(&env, &contract_id, &to, 601),
        Err(Ok(Error::InsufficientPermissions))
    );
    assert_eq!(
        with_token_policy.authorize_transfer(&env, &contract_id, &to, 600),
        Ok(())
    );

    assert_eq!(client.try_revoke_signer(&external_only_key), Ok(Ok(())));
    assert!(!client.has_signer(&external_only_key));
}

#[test]
fn test_untagged_entry_of_each_deployed_layout_is_converted_on_read() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = register_account_at_version(&env, 3);
    let recipients = vec![&env, Address::generate(&env)];
    let policies = |untagged_limit: Option<i128>,
                    limit: SpendingLimit,
                    untagged_recipients: Option<Vec<Address>>,
                    allowed_recipients: AllowedRecipients| {
        let policy_id = BytesN::random(&env);
        let token = Address::generate(&env);
        (
            UntaggedSignerPolicy::TokenTransferPolicy(UntaggedTokenTransferPolicy {
                policy_id: policy_id.clone(),
                token: token.clone(),
                limit: untagged_limit,
                reset_window_secs: MAX_RESET_WINDOW_SECS + 1,
                allowed_recipients: untagged_recipients,
                expiration: 7,
            }),
            SignerPolicy::TokenTransferPolicy(TokenTransferPolicy {
                policy_id,
                token,
                limit,
                reset_window_secs: MAX_RESET_WINDOW_SECS + 1,
                allowed_recipients,
                expiration: 7,
            }),
        )
    };
    let roles = |untagged: UntaggedSignerPolicy, policy: SignerPolicy| {
        (
            UntaggedSignerRole::Standard(Some(vec![&env, untagged]), 9),
            SignerRole::Standard(Some(vec![&env, policy]), 9),
        )
    };
    let ed25519 = || Ed25519Signer::new(BytesN::random(&env));
    let secp256r1 = Secp256r1Signer::new(BytesN::random(&env));
    let webauthn = WebauthnSigner::new(Bytes::from_array(&env, &[1; 8]), BytesN::random(&env));
    let multisig_member = ed25519();
    let multisig_id = BytesN::random(&env);
    let untagged_multisig = NewMultisigSigner::new(
        multisig_id.clone(),
        vec![&env, NewMultisigMember::Ed25519(multisig_member.clone())],
        1,
    );
    let multisig = MultisigSigner::new(
        multisig_id,
        vec![&env, MultisigMember::Ed25519(multisig_member)],
        1,
    );
    let ml_dsa65 = MlDsa65TestSigner::generate(SignerRole::Admin);
    let ml_dsa87 = MlDsa87TestSigner::generate(SignerRole::Admin);
    let (limited, external, without_policies, admin) = (ed25519(), ed25519(), ed25519(), ed25519());
    let (untagged_limited, v3_limited) = policies(
        Some(1000),
        SpendingLimit::UpTo(1000),
        None,
        AllowedRecipients::Any,
    );
    let (untagged_listed, v3_listed) = policies(
        None,
        SpendingLimit::Unlimited,
        Some(recipients.clone()),
        AllowedRecipients::Only(recipients.clone()),
    );
    let (untagged_deny_all, v3_deny_all) = policies(
        None,
        SpendingLimit::Unlimited,
        Some(Vec::new(&env)),
        AllowedRecipients::Only(Vec::new(&env)),
    );
    let (untagged_both, v3_both) = policies(
        Some(1),
        SpendingLimit::UpTo(1),
        Some(recipients.clone()),
        AllowedRecipients::Only(recipients),
    );
    let (untagged_ml_dsa, v3_ml_dsa) = policies(
        Some(5),
        SpendingLimit::UpTo(5),
        None,
        AllowedRecipients::Any,
    );
    let v2_external = ExternalPolicy {
        policy_address: Address::generate(&env),
    };
    let v3_external = ExternalPolicy {
        policy_address: Address::generate(&env),
    };
    let (role_limited, v3_role_limited) = roles(untagged_limited, v3_limited);
    let (role_listed, v3_role_listed) = roles(untagged_listed, v3_listed);
    let (role_deny_all, v3_role_deny_all) = roles(untagged_deny_all, v3_deny_all);
    let (role_both, v3_role_both) = roles(untagged_both, v3_both);
    let (role_ml_dsa, v3_role_ml_dsa) = roles(untagged_ml_dsa.clone(), v3_ml_dsa.clone());
    let cases = [
        (
            UntaggedSigner::Ed25519(limited.clone(), role_limited),
            Signer::Ed25519(limited, v3_role_limited),
        ),
        (
            UntaggedSigner::Secp256r1(secp256r1.clone(), role_listed),
            Signer::Secp256r1(secp256r1, v3_role_listed),
        ),
        (
            UntaggedSigner::Webauthn(webauthn.clone(), role_deny_all),
            Signer::Webauthn(webauthn, v3_role_deny_all),
        ),
        (
            UntaggedSigner::Multisig(untagged_multisig, role_both),
            Signer::Multisig(multisig, v3_role_both),
        ),
        (
            UntaggedSigner::MlDsa65(
                MlDsa65PublicKey::new(ml_dsa65.public_key(&env)),
                role_ml_dsa,
            ),
            Signer::MlDsa65(
                MlDsa65Signer::new(ml_dsa65.public_key_hash(&env)),
                v3_role_ml_dsa,
            ),
        ),
        (
            UntaggedSigner::MlDsa87(
                MlDsa87PublicKey::new(ml_dsa87.public_key(&env)),
                UntaggedSignerRole::Admin,
            ),
            ml_dsa87.into_signer(&env),
        ),
        (
            UntaggedSigner::Ed25519(
                external.clone(),
                UntaggedSignerRole::Standard(
                    Some(vec![
                        &env,
                        UntaggedSignerPolicy::ExternalValidatorPolicy(v2_external.clone()),
                        untagged_ml_dsa,
                        UntaggedSignerPolicy::ExternalPolicy(v3_external.clone()),
                    ]),
                    9,
                ),
            ),
            Signer::Ed25519(
                external,
                SignerRole::Standard(
                    Some(vec![
                        &env,
                        SignerPolicy::ExternalPolicy(v2_external),
                        v3_ml_dsa,
                        SignerPolicy::ExternalPolicy(v3_external),
                    ]),
                    9,
                ),
            ),
        ),
        (
            UntaggedSigner::Ed25519(
                without_policies.clone(),
                UntaggedSignerRole::Standard(None, 9),
            ),
            Signer::Ed25519(without_policies, SignerRole::Standard(None, 9)),
        ),
        (
            UntaggedSigner::Ed25519(admin.clone(), UntaggedSignerRole::Admin),
            Signer::Ed25519(admin, SignerRole::Admin),
        ),
    ];
    let client = SmartAccountClient::new(&env, &contract_id);

    for (stored, expected) in cases {
        let key = SignerKey::from(expected.clone());
        env.as_contract(&contract_id, || {
            env.storage().persistent().set(&key, &stored);
        });

        assert_eq!(client.get_signer(&key), expected);
        assert!(!stored_with_tag(&env, &contract_id, &key));
    }
}

#[test]
fn test_untagged_entry_with_undecodable_policy_fails_closed() {
    let env = Env::default();
    let contract_id = register_account_at_version(&env, 3);
    let test_signer = Ed25519TestSigner::generate(SignerRole::Standard(
        Some(vec![
            &env,
            SignerPolicy::TokenTransferPolicy(TokenTransferPolicy {
                policy_id: BytesN::random(&env),
                token: register_stellar_asset(&env),
                limit: SpendingLimit::Unlimited,
                reset_window_secs: 0,
                allowed_recipients: AllowedRecipients::Any,
                expiration: 0,
            }),
        ]),
        0,
    ));
    let payload = BytesN::random(&env);
    let (key, proof) = test_signer.sign(&env, &payload);
    env.as_contract(&contract_id, || {
        env.storage()
            .persistent()
            .set(&key, &test_signer.into_signer(&env));
    });

    assert_eq!(
        SmartAccountClient::new(&env, &contract_id).try_get_signer(&key),
        Err(Ok(Error::MigrationSignerTypeMismatch))
    );
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &contract_id,
            &payload,
            SignatureProofs(map![&env, (key, proof)]).into_val(&env),
            &vec![&env, get_token_auth_context(&env)],
        ),
        Err(Ok(Error::MigrationSignerTypeMismatch))
    );
}

#[test]
#[should_panic(expected = "Error(Contract, #1101)")]
fn test_migrate_v2_to_v3_on_v3_account_rejected() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = register_account_at_version(&env, 3);

    upgrade_and_migrate_natively(&env, &contract_id, MigrationData::V2ToV3);
}

#[test]
fn test_v3_ml_dsa_entries_authorize_update_and_revoke_after_upgrade() {
    let env = Env::default();
    env.mock_all_auths();
    let role = || SignerRole::Standard(None, 0);
    let ml_dsa65 = MlDsa65TestSigner::generate(role());
    let ml_dsa87 = MlDsa87TestSigner::generate(role());
    let member65 = MlDsa65TestSigner::generate(role());
    let member87 = MlDsa87TestSigner::generate(role());
    let multisig_id = BytesN::random(&env);
    let v3_id = env.register(
        v3::WASM,
        (
            vec![
                &env,
                Ed25519TestSigner::generate(SignerRole::Admin).into_signer(&env),
            ],
            Vec::<Address>::new(&env),
        ),
    );
    let v3_client = v3::Client::new(&env, &v3_id);
    let v3_role = || v3::SignerRole::Standard(None, 0);
    v3_client.add_signer(&v3::Signer::MlDsa65(
        v3::MlDsa65Signer {
            public_key: ml_dsa65.public_key(&env),
        },
        v3_role(),
    ));
    v3_client.add_signer(&v3::Signer::MlDsa87(
        v3::MlDsa87Signer {
            public_key: ml_dsa87.public_key(&env),
        },
        v3_role(),
    ));
    v3_client.add_signer(&v3::Signer::Multisig(
        v3::MultisigSigner {
            id: multisig_id.clone(),
            members: vec![
                &env,
                v3::MultisigMember::MlDsa65(v3::MlDsa65Signer {
                    public_key: member65.public_key(&env),
                }),
                v3::MultisigMember::MlDsa87(v3::MlDsa87Signer {
                    public_key: member87.public_key(&env),
                }),
            ],
            threshold: 2,
        },
        v3_role(),
    ));
    let client = SmartAccountClient::new(&env, &register_account_at_version(&env, 3));
    let payload = BytesN::random(&env);
    let (member65_key, member65_proof) = member65.sign(&env, &payload);
    let (member87_key, member87_proof) = member87.sign(&env, &payload);
    let cases = [
        (
            ml_dsa65.new_signer(&env),
            ml_dsa65.into_signer(&env),
            ml_dsa65.sign(&env, &payload).1,
        ),
        (
            ml_dsa87.new_signer(&env),
            ml_dsa87.into_signer(&env),
            ml_dsa87.sign(&env, &payload).1,
        ),
        (
            NewSigner::Multisig(
                NewMultisigSigner::new(
                    multisig_id.clone(),
                    vec![
                        &env,
                        NewMultisigMember::MlDsa65(MlDsa65PublicKey::new(
                            member65.public_key(&env),
                        )),
                        NewMultisigMember::MlDsa87(MlDsa87PublicKey::new(
                            member87.public_key(&env),
                        )),
                    ],
                    2,
                ),
                role(),
            ),
            Signer::Multisig(
                MultisigSigner::new(
                    multisig_id,
                    vec![
                        &env,
                        MultisigMember::MlDsa65(MlDsa65Signer::new(member65.public_key_hash(&env))),
                        MultisigMember::MlDsa87(MlDsa87Signer::new(member87.public_key_hash(&env))),
                    ],
                    2,
                ),
                role(),
            ),
            SignerProof::Multisig(map![
                &env,
                (member65_key, member65_proof),
                (member87_key, member87_proof)
            ]),
        ),
    ];

    for (new_signer, signer, proof) in cases {
        let key = SignerKey::from(signer.clone());
        let stored: Val = env.as_contract(&v3_id, || env.storage().persistent().get(&key).unwrap());
        assert!(has_version_tag(&env, &stored));
        env.as_contract(&client.address, || {
            env.storage().persistent().set(&key, &stored);
        });

        assert_eq!(client.get_signer(&key), signer);
        assert_eq!(
            env.try_invoke_contract_check_auth::<Error>(
                &client.address,
                &payload,
                SignatureProofs(map![&env, (key.clone(), proof)]).into_val(&env),
                &vec![&env, get_token_auth_context(&env)],
            ),
            Ok(())
        );
        client.update_signer(&new_signer);
        let updated: Val = env.as_contract(&client.address, || {
            env.storage().persistent().get(&key).unwrap()
        });
        assert_eq!(
            StoredSigner::from_val(&env, &updated),
            StoredSigner::V4(signer)
        );
        assert_eq!(client.try_revoke_signer(&key), Ok(Ok(())));
        assert!(!client.has_signer(&key));
    }
}

#[test]
fn test_v3_reads_signers_without_ml_dsa_that_this_version_stored() {
    let env = Env::default();
    env.mock_all_auths();
    let role = || SignerRole::Standard(None, 0);
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let secp256r1 = Secp256r1TestSigner::generate(role());
    let webauthn = WebauthnTestSigner::generate(role());
    let member = Ed25519TestSigner::generate(role());
    let multisig = NewSigner::Multisig(
        NewMultisigSigner::new(
            BytesN::random(&env),
            vec![
                &env,
                NewMultisigMember::Ed25519(Ed25519Signer::new(member.public_key(&env))),
                NewMultisigMember::Secp256r1(Secp256r1Signer::new(secp256r1.public_key(&env))),
            ],
            2,
        ),
        role(),
    );
    let client = SmartAccountClient::new(
        &env,
        &env.register(
            SmartAccount,
            (
                vec![&env, admin.new_signer(&env)],
                Vec::<Address>::new(&env),
            ),
        ),
    );
    let v3_id = env.register(
        v3::WASM,
        (
            vec![
                &env,
                Ed25519TestSigner::generate(SignerRole::Admin).into_signer(&env),
            ],
            Vec::<Address>::new(&env),
        ),
    );
    client.update_signer(&admin.new_signer(&env));
    let cases = [
        admin.new_signer(&env),
        secp256r1.new_signer(&env),
        webauthn.new_signer(&env),
        multisig,
    ];

    for new_signer in cases {
        if new_signer != admin.new_signer(&env) {
            client.add_signer(&new_signer);
        }
        let key = SignerKey::from(client.get_signer(&SignerKey::from(new_signer.to_signer(&env))));
        let stored: Val = env.as_contract(&client.address, || {
            env.storage().persistent().get(&key).unwrap()
        });
        env.as_contract(&v3_id, || {
            env.storage().persistent().set(&key, &stored);
        });

        let read: NewSigner = env.invoke_contract(
            &v3_id,
            &Symbol::new(&env, "get_signer"),
            vec![&env, key.into_val(&env)],
        );
        assert_eq!(read, new_signer);
    }
    let payload = BytesN::random(&env);
    let (key, proof) = admin.sign(&env, &payload);
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(
            &v3_id,
            &payload,
            SignatureProofs(map![&env, (key, proof)]).into_val(&env),
            &vec![&env, get_token_auth_context(&env)],
        ),
        Ok(())
    );
}
