//! `migrate` on version 4 code: the pairs of stored version and migration data
//! it accepts, and a pause config that is written once and never changes.

extern crate std;

use smart_account_interfaces::{PauseConfig, SignerRole};
use soroban_sdk::{
    contract, contractimpl,
    testutils::{Address as _, BytesN as _},
    vec,
    xdr::{ScErrorCode, ScErrorType},
    Address, BytesN, Env, Error as HostError, IntoVal, Vec,
};

use crate::{
    error::Error,
    migration::{v1_to_v2::V1ToV2MigrationData, v1_types::V1SignerKey, MigrationData},
    pause::store_pause_config,
    tests::{
        pause_harness::{
            assert_passes, assert_refused, native_and_wasm_tests, Call, Code, Fixture, Scope,
            WALLET_PAUSED,
        },
        pause_test::{BreakableRegistry, BreakableRegistryClient, LegacyWasm},
        test_utils::{Ed25519TestSigner, Protected, TestSignerTrait},
        upgrade_test::deploy_v1_with_ed25519_admin,
    },
};

native_and_wasm_tests!(
    migrate_accepts_only_the_data_of_the_stored_version,
    second_migrate_cannot_overwrite_the_pause_config,
    wallet_without_pause_config_cannot_get_one_later,
    registry_that_answers_paused_is_accepted_at_creation,
    registry_that_answers_paused_is_accepted_at_migration,
    registry_that_does_not_answer_is_refused_at_creation,
    registry_that_does_not_answer_is_refused_at_migration,
);

const MIGRATION_NOT_ALLOWED: HostError = HostError::from_contract_error(1100);
const VERSION_MISMATCH: HostError =
    HostError::from_contract_error(Error::MigrationVersionMismatch as u32);
const REGISTRY_UNREACHABLE: HostError =
    HostError::from_contract_error(Error::PauseRegistryUnreachable as u32);
/// What a caller sees when the wallet's call ends in a host error.
const HOST_FAILURE: HostError =
    HostError::from_type_and_code(ScErrorType::Context, ScErrorCode::InvalidAction);

/// Where a wallet stands before its `upgrade` to version 4.
#[derive(Clone, Copy, Debug)]
enum Start {
    /// Stored version 1: the 1.0.0 Wasm, which stores no version.
    V1,
    /// Stored version 2: the 2.0.0 Wasm.
    V2,
    /// Stored version 3: the version 3 Wasm.
    V3,
    /// Stored version 4, created with a pause config.
    V4WithConfig,
    /// Stored version 4, created with `None`.
    V4WithoutConfig,
}

const STARTS: [Start; 5] = [
    Start::V1,
    Start::V2,
    Start::V3,
    Start::V4WithConfig,
    Start::V4WithoutConfig,
];

/// The variants of `MigrationData`.
#[derive(Clone, Copy, Debug)]
enum Data {
    V1ToV2,
    V2ToV3,
    V2ToV4,
    V3ToV4,
    None,
}

const DATA: [Data; 5] = [
    Data::V1ToV2,
    Data::V2ToV3,
    Data::V2ToV4,
    Data::V3ToV4,
    Data::None,
];

/// The pause config that `migrate` leaves when it accepts the pair.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Leaves {
    NoConfig,
    OfferedConfig,
    ConfigAsBefore,
}

fn accepted(start: Start, data: Data) -> Option<Leaves> {
    match (start, data) {
        (Start::V1, Data::V1ToV2) | (Start::V2, Data::V2ToV3) => Some(Leaves::NoConfig),
        (Start::V2, Data::V2ToV4) | (Start::V3, Data::V3ToV4) => Some(Leaves::OfferedConfig),
        (Start::V4WithConfig | Start::V4WithoutConfig, Data::None) => Some(Leaves::ConfigAsBefore),
        _ => None,
    }
}

/// A wallet that ran `upgrade` to version 4 and has not run `migrate`.
struct Pending {
    fixture: Fixture,
    wallet: Address,
    /// The admin key of a 1.0.0 wallet, which `V1ToV2` must list.
    v1_admin: Option<BytesN<32>>,
}

impl Pending {
    fn new(code: Code, start: Start) -> Self {
        let fixture = Fixture::new(code);
        let env = fixture.env.clone();
        let admin = Ed25519TestSigner::generate(SignerRole::Admin);
        let mut v1_admin = None;
        let wallet = match start {
            Start::V1 => {
                let (wallet, key) = deploy_v1_with_ed25519_admin(&env);
                let public_key = key.verifying_key().to_bytes();
                v1_admin = Some(BytesN::from_array(&env, &public_key));
                wallet
            }
            Start::V2 => LegacyWasm::V2.deploy(&env, &admin),
            Start::V3 => LegacyWasm::V3.deploy(&env, &admin),
            Start::V4WithConfig => fixture.wallet(&admin),
            Start::V4WithoutConfig => {
                fixture.create_wallet(vec![&env, admin.into_signer(&env)], Vec::new(&env), None)
            }
        };
        fixture.upgrade(&wallet);
        Self {
            fixture,
            wallet,
            v1_admin,
        }
    }

    fn data(&self, data: Data, offered: &PauseConfig) -> MigrationData {
        let env = &self.fixture.env;
        match data {
            Data::V1ToV2 => {
                let signers = self.v1_admin.iter().cloned().map(V1SignerKey::Ed25519);
                let signers_to_migrate = Vec::from_iter(env, signers);
                MigrationData::V1ToV2(V1ToV2MigrationData {
                    expected_signer_count: signers_to_migrate.len(),
                    signers_to_migrate,
                    expected_admin_count: 1,
                })
            }
            Data::V2ToV3 => MigrationData::V2ToV3,
            Data::V2ToV4 => MigrationData::V2ToV4(offered.clone()),
            Data::V3ToV4 => MigrationData::V3ToV4(offered.clone()),
            Data::None => MigrationData::None,
        }
    }

    fn migrate(&self, data: Data, offered: &PauseConfig) -> Result<(), HostError> {
        self.fixture.migrate(&self.wallet, self.data(data, offered))
    }

    /// What a refused `migrate` must leave as it was.
    fn state(&self) -> (u32, Option<PauseConfig>, bool) {
        let fixture = &self.fixture;
        (
            fixture.version(&self.wallet),
            fixture.client(&self.wallet).get_pause_config(),
            fixture.migration_pending(&self.wallet),
        )
    }
}

fn migrate_accepts_only_the_data_of_the_stored_version(code: Code) {
    for start in STARTS {
        for data in DATA {
            let case = (start, data);
            let pending = Pending::new(code, start);
            let offered = pending.fixture.other_config();
            let (version_before, config_before, _) = pending.state();

            let result = pending.migrate(data, &offered);

            match accepted(start, data) {
                Some(leaves) => {
                    let config = match leaves {
                        Leaves::NoConfig => None,
                        Leaves::OfferedConfig => Some(offered),
                        Leaves::ConfigAsBefore => config_before,
                    };
                    assert_eq!(result, Ok(()), "{case:?}");
                    assert_eq!(pending.state(), (4, config, false), "{case:?}");
                }
                None => {
                    assert_eq!(result, Err(VERSION_MISMATCH), "{case:?}");
                    let unchanged = (version_before, config_before, true);
                    assert_eq!(pending.state(), unchanged, "{case:?}");
                }
            }
        }
    }
}

fn second_migrate_cannot_overwrite_the_pause_config(code: Code) {
    let cases = [
        (Start::V2, Data::V2ToV4),
        (Start::V3, Data::V3ToV4),
        (Start::V4WithConfig, Data::None),
    ];
    for (start, first) in cases {
        let pending = Pending::new(code, start);
        let config = pending.fixture.config();
        let other = pending.fixture.other_config();
        pending.migrate(first, &config).unwrap();
        let migrated = (4, Some(config), false);

        // No migration is pending, so every variant is refused.
        for data in DATA {
            let again = pending.migrate(data, &other);

            assert_eq!(again, Err(MIGRATION_NOT_ALLOWED), "{start:?} {data:?}");
            assert_eq!(pending.state(), migrated, "{start:?} {data:?}");
        }

        // After another `upgrade` only `None` is accepted, and it keeps the config.
        pending.fixture.upgrade(&pending.wallet);
        for data in [Data::V1ToV2, Data::V2ToV3, Data::V2ToV4, Data::V3ToV4] {
            let again = pending.migrate(data, &other);

            assert_eq!(again, Err(VERSION_MISMATCH), "{start:?} {data:?}");
        }
        assert_eq!(pending.migrate(Data::None, &other), Ok(()), "{start:?}");
        assert_eq!(pending.state(), migrated, "{start:?}");
    }
}

/// `migrate` cannot reach this write on a wallet that has a config, so the
/// test calls `store_pause_config` itself, which is the native code.
#[test]
fn second_write_of_the_pause_config_fails() {
    let fixture = Fixture::new(Code::Native);
    let env = &fixture.env;
    let wallet = fixture.wallet(&Ed25519TestSigner::generate(SignerRole::Admin));
    let other = fixture.other_config();

    let second = env.as_contract(&wallet, || store_pause_config(env, &other));

    assert_eq!(second, Err(Error::StorageEntryAlreadyExists));
    let stored = fixture.client(&wallet).get_pause_config();
    assert_eq!(stored, Some(fixture.config()));
}

fn wallet_without_pause_config_cannot_get_one_later(code: Code) {
    let cases = [
        (Start::V1, Data::V1ToV2),
        (Start::V2, Data::V2ToV3),
        (Start::V4WithoutConfig, Data::None),
    ];
    for (start, first) in cases {
        let pending = Pending::new(code, start);
        let offered = pending.fixture.config();
        pending.migrate(first, &offered).unwrap();
        assert_eq!(pending.state(), (4, None, false), "{start:?}");

        pending.fixture.upgrade(&pending.wallet);
        for data in [Data::V2ToV4, Data::V3ToV4] {
            let later = pending.migrate(data, &offered);

            assert_eq!(later, Err(VERSION_MISMATCH), "{start:?} {data:?}");
            assert_eq!(pending.state(), (4, None, true), "{start:?} {data:?}");
        }
    }
}

// ============================================================================
// The registry is asked once before the config is written
// ============================================================================

fn registry_that_answers_paused_is_accepted_at_creation(code: Code) {
    let fixture = Fixture::new(code);
    let env = &fixture.env;
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    fixture.set_flag(Scope::Global, &Address::generate(env), true);

    let wallet = fixture.wallet(&admin);

    let stored = fixture.client(&wallet).get_pause_config();
    assert_eq!(stored, Some(fixture.config()));
    let transfer = fixture.transfer(&wallet, &Address::generate(env), 10);
    let alone = fixture.call(&wallet, &admin, &transfer, false);
    assert_refused(alone, WALLET_PAUSED, "first transfer");
}

fn registry_that_answers_paused_is_accepted_at_migration(code: Code) {
    let cases = [
        (
            LegacyWasm::V2,
            MigrationData::V2ToV4 as fn(PauseConfig) -> MigrationData,
        ),
        (LegacyWasm::V3, MigrationData::V3ToV4),
    ];
    for (legacy, data) in cases {
        let fixture = Fixture::new(code);
        let env = &fixture.env;
        let admin = Ed25519TestSigner::generate(SignerRole::Admin);
        let wallet = legacy.deploy(env, &admin);
        fixture.fund(&wallet);
        fixture.set_flag(Scope::Global, &wallet, true);
        let on_wallet = |function: &'static str, args| Call {
            contract: wallet.clone(),
            function,
            args,
        };
        let upgrade = on_wallet("upgrade", (fixture.v4_hash.clone(),).into_val(env));
        let migrate = on_wallet("migrate", (data(fixture.config()),).into_val(env));

        // The wallet has no pause config until `migrate` ends, so its own
        // signer is enough for both calls.
        let upgraded = fixture.call(&wallet, &admin, &upgrade, false);
        let migrated = fixture.call(&wallet, &admin, &migrate, false);

        assert_passes(upgraded, legacy);
        assert_passes(migrated, legacy);
        let stored = fixture.client(&wallet).get_pause_config();
        assert_eq!(stored, Some(fixture.config()), "{legacy:?}");
        let transfer = fixture.transfer(&wallet, &Address::generate(env), 10);
        let alone = fixture.call(&wallet, &admin, &transfer, false);
        assert_refused(alone, WALLET_PAUSED, legacy);
    }
}

/// A contract whose `required_cosigner` returns a number.
#[contract]
pub struct NumberRegistry;

#[contractimpl]
impl NumberRegistry {
    pub fn required_cosigner(_env: Env, _wallet: Address, _project_key: BytesN<32>) -> u32 {
        7
    }
}

/// An address that cannot answer `required_cosigner(wallet, project_key)`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Unreachable {
    NoContract,
    ClassicAccount,
    ContractWithoutTheFunction,
    AnswerOfAnotherType,
    FailingCall,
}

impl Unreachable {
    /// The host does not let a contract call a classic account, not even
    /// through `try_call`. So this one case ends in a host error, not in
    /// `PauseRegistryUnreachable`. The wallet is refused all the same.
    fn fails_in_the_host(self) -> bool {
        self == Unreachable::ClassicAccount
    }
}

const UNREACHABLE: [Unreachable; 5] = [
    Unreachable::NoContract,
    Unreachable::ClassicAccount,
    Unreachable::ContractWithoutTheFunction,
    Unreachable::AnswerOfAnotherType,
    Unreachable::FailingCall,
];

fn unreachable_config(env: &Env, kind: Unreachable) -> PauseConfig {
    let registry = match kind {
        Unreachable::NoContract => Address::generate(env),
        Unreachable::ClassicAccount => {
            let account = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
            Address::from_str(env, &account)
        }
        Unreachable::ContractWithoutTheFunction => env.register(Protected, ()),
        Unreachable::AnswerOfAnotherType => env.register(NumberRegistry, ()),
        Unreachable::FailingCall => {
            let registry = env.register(BreakableRegistry, ());
            BreakableRegistryClient::new(env, &registry).break_registry();
            registry
        }
    };
    PauseConfig {
        registry,
        project_key: BytesN::random(env),
    }
}

fn registry_that_does_not_answer_is_refused_at_creation(code: Code) {
    for kind in UNREACHABLE {
        let fixture = Fixture::new(code);
        let env = &fixture.env;
        let admin = Ed25519TestSigner::generate(SignerRole::Admin);
        let config = unreachable_config(env, kind);

        let created = fixture.try_create_wallet(
            vec![env, admin.into_signer(env)],
            Vec::new(env),
            Some(config),
        );

        let refusal = if kind.fails_in_the_host() {
            "not a contract address"
        } else {
            "Error(Contract, #121)"
        };
        assert_refused(created.map(|_| ()), refusal, kind);
    }
}

fn registry_that_does_not_answer_is_refused_at_migration(code: Code) {
    let cases = [(Start::V2, Data::V2ToV4), (Start::V3, Data::V3ToV4)];
    for (start, data) in cases {
        for kind in UNREACHABLE {
            let case = (start, kind);
            let pending = Pending::new(code, start);
            let config = unreachable_config(&pending.fixture.env, kind);
            let before = pending.state();

            let refused = pending.migrate(data, &config);

            let refusal = if kind.fails_in_the_host() {
                HOST_FAILURE
            } else {
                REGISTRY_UNREACHABLE
            };
            assert_eq!(refused, Err(refusal), "{case:?}");
            assert_eq!(pending.state(), before, "{case:?}");
            // The migration stays open for a registry that answers.
            let working = pending.fixture.config();
            assert_eq!(pending.migrate(data, &working), Ok(()), "{case:?}");
            assert_eq!(pending.state(), (4, Some(working), false), "{case:?}");
        }
    }
}
