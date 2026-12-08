//! Scenarios 1 to 10 of the kill switch PoC plan, with real Ed25519 and ML-DSA
//! signatures. Registry writes are signed by the pauser account's ML-DSA key.

extern crate std;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::println;
use std::string::{String, ToString};

use pausable_registry::PausableRegistry;
use smart_account_interfaces::{
    Ed25519Signer, PauseConfig, Signer, SignerKey, SignerRole, SmartAccountClient,
};
use soroban_sdk::{
    testutils::{Address as _, BytesN as _},
    token::StellarAssetClient,
    vec,
    xdr::ScVal,
    Address, Bytes, BytesN, Env, IntoVal, Symbol, TryFromVal, Val, Vec,
};

use crate::{
    account::SmartAccount,
    migration::{get_contract_version, MigrationData},
    tests::{
        pause_test::LegacyWasm,
        test_utils::{
            contract_invocation, delegate, register_pauser_account, signature_proofs, AuthRequest,
            Credentials, Ed25519TestSigner, MlDsa65TestSigner, TestSignerTrait,
        },
    },
};

const V4_WASM: &[u8] =
    include_bytes!("../../../../deploy/kill-switch-poc/wasm/smart_account_v4.wasm");
const REGISTRY_WASM: &[u8] =
    include_bytes!("../../../../deploy/kill-switch-poc/wasm/pausable_registry.wasm");
const WALLET_PAUSED: &str = "Error(Contract, #120)";

#[derive(Clone, Copy, PartialEq)]
enum Code {
    Native,
    Wasm,
}

struct Wallet {
    address: Address,
    admin: Ed25519TestSigner,
    project_key: BytesN<32>,
}

struct World {
    env: Env,
    code: Code,
    v4_hash: BytesN<32>,
    pauser: Address,
    pauser_key: MlDsa65TestSigner,
    registry: Address,
    token: Address,
}

impl World {
    fn new(code: Code) -> Self {
        let env = Env::default();
        let pauser_key = MlDsa65TestSigner::generate(SignerRole::Admin);
        let pauser = register_pauser_account(&env, &pauser_key);
        let (registry, v4_hash) = match code {
            Code::Native => (
                env.register(PausableRegistry, (pauser.clone(),)),
                env.upload_at(BytesN::from_array(&env, &[4; 32]), SmartAccount),
            ),
            Code::Wasm => (
                env.register(REGISTRY_WASM, (pauser.clone(),)),
                env.deployer()
                    .upload_contract_wasm(Bytes::from_slice(&env, V4_WASM)),
            ),
        };
        let token_admin = Address::generate(&env);
        let token = env
            .register_stellar_asset_contract_v2(token_admin)
            .address();
        Self {
            env,
            code,
            v4_hash,
            pauser,
            pauser_key,
            registry,
            token,
        }
    }

    fn project(&self) -> BytesN<32> {
        BytesN::random(&self.env)
    }

    fn funded(
        &self,
        address: Address,
        admin: Ed25519TestSigner,
        project_key: &BytesN<32>,
    ) -> Wallet {
        self.env.mock_all_auths();
        StellarAssetClient::new(&self.env, &self.token).mint(&address, &1_000_000);
        Wallet {
            address,
            admin,
            project_key: project_key.clone(),
        }
    }

    /// A wallet created directly on version 4.
    fn new_wallet(&self, project_key: &BytesN<32>) -> Wallet {
        let admin = Ed25519TestSigner::generate(SignerRole::Admin);
        let config = PauseConfig {
            registry: self.registry.clone(),
            project_key: project_key.clone(),
        };
        let args = (
            vec![&self.env, admin.into_signer(&self.env)],
            Vec::<Address>::new(&self.env),
            Some(config),
        );
        let address = match self.code {
            Code::Native => self.env.register(SmartAccount, args),
            Code::Wasm => self.env.register(V4_WASM, args),
        };
        self.funded(address, admin, project_key)
    }

    /// A 2.0.0 or version 3 wallet that has not upgraded.
    fn legacy_wallet(&self, legacy: LegacyWasm) -> Wallet {
        let admin = Ed25519TestSigner::generate(SignerRole::Admin);
        let address = legacy.deploy(&self.env, &admin);
        self.funded(address, admin, &self.project())
    }

    /// A 2.0.0 or version 3 wallet upgraded to version 4 with its own signed calls.
    fn migrated_wallet(&self, legacy: LegacyWasm, project_key: &BytesN<32>) -> Wallet {
        let mut wallet = self.legacy_wallet(legacy);
        wallet.project_key = project_key.clone();
        self.upgrade(&wallet, legacy).unwrap();
        wallet
    }

    fn upgrade(&self, wallet: &Wallet, legacy: LegacyWasm) -> Result<(), String> {
        let config = PauseConfig {
            registry: self.registry.clone(),
            project_key: wallet.project_key.clone(),
        };
        let data = match legacy {
            LegacyWasm::V2 => MigrationData::V2ToV4(config),
            LegacyWasm::V3 => MigrationData::V3ToV4(config),
        };
        let upgrade_args = (self.v4_hash.clone(),).into_val(&self.env);
        self.call(
            &wallet.address,
            &wallet.admin,
            &wallet.address,
            "upgrade",
            upgrade_args,
            false,
        )?;
        let migrate_args = (data,).into_val(&self.env);
        self.call(
            &wallet.address,
            &wallet.admin,
            &wallet.address,
            "migrate",
            migrate_args,
            false,
        )
    }

    /// Calls `contract.function(args)` with one auth entry for `account`, signed
    /// by `signer`, plus the pauser's co-signature when `cosigned`.
    fn call<S: TestSignerTrait>(
        &self,
        account: &Address,
        signer: &S,
        contract: &Address,
        function: &str,
        args: Vec<Val>,
        cosigned: bool,
    ) -> Result<(), String> {
        let env = &self.env;
        let sc_args = args
            .iter()
            .map(|arg| ScVal::try_from_val(env, &arg).unwrap());
        let invocation = contract_invocation(contract, function, sc_args.collect());
        let request = AuthRequest::new(env, account, invocation);
        let credentials = match cosigned {
            true => Credentials::WithDelegates,
            false => Credentials::AddressV2,
        };
        let payload = request.payload(env, credentials);
        let proofs = signature_proofs(env, [signer.sign(env, &payload)]);
        let delegates = match cosigned {
            true => {
                let pauser_proofs = signature_proofs(env, [self.pauser_key.sign(env, &payload)]);
                std::vec![delegate(&self.pauser, pauser_proofs)]
            }
            false => std::vec![],
        };
        env.set_auths(&[request.entry(credentials, proofs, delegates)]);
        catch_unwind(AssertUnwindSafe(|| {
            env.invoke_contract::<Val>(contract, &Symbol::new(env, function), args);
        }))
        .map_err(|panic| {
            let message = panic.downcast_ref::<String>().cloned();
            message.unwrap_or_else(|| "non-string panic".to_string())
        })
    }

    fn transfer(&self, wallet: &Wallet, cosigned: bool) -> Result<(), String> {
        let to = Address::generate(&self.env);
        let args = (wallet.address.clone(), to, 10_i128).into_val(&self.env);
        self.call(
            &wallet.address,
            &wallet.admin,
            &self.token,
            "transfer",
            args,
            cosigned,
        )
    }

    fn registry_write(&self, function: &str, args: Vec<Val>) -> Result<(), String> {
        self.call(
            &self.pauser,
            &self.pauser_key,
            &self.registry,
            function,
            args,
            false,
        )
    }

    fn set_pause(&self, scope: Scope, wallet: &Wallet, paused: bool) {
        let env = &self.env;
        let (function, args) = match scope {
            Scope::Global => ("set_global_pause", (paused,).into_val(env)),
            Scope::Project => (
                "set_project_pause",
                (wallet.project_key.clone(), paused).into_val(env),
            ),
            Scope::Wallet => (
                "set_wallet_pause",
                (wallet.address.clone(), paused).into_val(env),
            ),
            Scope::Release => (
                "set_wallet_release",
                (wallet.address.clone(), paused).into_val(env),
            ),
        };
        self.registry_write(function, args).unwrap();
    }

    fn version(&self, wallet: &Wallet) -> u32 {
        self.env
            .as_contract(&wallet.address, || get_contract_version(&self.env))
    }
}

#[derive(Clone, Copy, Debug)]
enum Scope {
    Global,
    Project,
    Wallet,
    Release,
}

fn assert_passes(result: Result<(), String>, case: &str) {
    assert!(result.is_ok(), "{case}: {result:?}");
}

fn assert_wallet_paused(result: Result<(), String>, case: &str) {
    let message = result.expect_err(case);
    assert!(message.contains(WALLET_PAUSED), "{case}: {message}");
}

#[test]
fn scenario_1_upgrade_2_0_0_and_3_and_create_on_4() {
    let world = World::new(Code::Native);
    let project = world.project();
    let wallets = [
        world.migrated_wallet(LegacyWasm::V2, &project),
        world.migrated_wallet(LegacyWasm::V3, &project),
        world.new_wallet(&project),
    ];

    for wallet in &wallets {
        let stored = SmartAccountClient::new(&world.env, &wallet.address).get_pause_config();
        let expected = PauseConfig {
            registry: world.registry.clone(),
            project_key: project.clone(),
        };
        assert_eq!((world.version(wallet), stored), (4, Some(expected)));
    }
}

#[test]
fn scenario_2_not_paused_transfer_needs_no_cosignature() {
    let world = World::new(Code::Native);
    let project = world.project();
    let wallets = [
        world.migrated_wallet(LegacyWasm::V2, &project),
        world.migrated_wallet(LegacyWasm::V3, &project),
        world.new_wallet(&project),
    ];

    for wallet in &wallets {
        assert_passes(world.transfer(wallet, false), "not paused");
    }
}

#[test]
fn scenario_3_pause_one_wallet() {
    let world = World::new(Code::Native);
    let project = world.project();
    let paused = world.new_wallet(&project);
    let other = world.new_wallet(&project);

    world.set_pause(Scope::Wallet, &paused, true);

    assert_wallet_paused(world.transfer(&paused, false), "paused wallet");
    assert_passes(world.transfer(&other, false), "other wallet");
}

#[test]
fn scenario_4_pause_one_project() {
    let world = World::new(Code::Native);
    let (project, other_project) = (world.project(), world.project());
    let in_project = [
        world.new_wallet(&project),
        world.migrated_wallet(LegacyWasm::V3, &project),
    ];
    let in_other = world.new_wallet(&other_project);

    world.set_pause(Scope::Project, &in_project[0], true);

    for wallet in &in_project {
        assert_wallet_paused(world.transfer(wallet, false), "paused project");
    }
    assert_passes(world.transfer(&in_other, false), "other project");
}

#[test]
fn scenario_5_global_pause_stops_only_upgraded_wallets() {
    let world = World::new(Code::Native);
    let project = world.project();
    let upgraded = [
        world.new_wallet(&project),
        world.migrated_wallet(LegacyWasm::V2, &project),
        world.migrated_wallet(LegacyWasm::V3, &project),
    ];
    let not_upgraded = [
        world.legacy_wallet(LegacyWasm::V2),
        world.legacy_wallet(LegacyWasm::V3),
    ];

    world.set_pause(Scope::Global, &upgraded[0], true);

    for wallet in &upgraded {
        assert_wallet_paused(world.transfer(wallet, false), "upgraded wallet");
    }
    for wallet in &not_upgraded {
        assert_passes(world.transfer(wallet, false), "wallet not upgraded");
    }
}

#[test]
fn scenario_6_rotation_to_ml_dsa_while_paused() {
    let world = World::new(Code::Native);
    let env = &world.env;
    let wallet = world.new_wallet(&world.project());
    let address = &wallet.address;
    let legacy_delegated = Ed25519TestSigner::generate(SignerRole::Standard(None, 0));
    let add_legacy = (legacy_delegated.into_signer(env),).into_val(env);
    world
        .call(
            address,
            &wallet.admin,
            address,
            "add_signer",
            add_legacy,
            false,
        )
        .unwrap();
    world.set_pause(Scope::Wallet, &wallet, true);

    let ml_dsa_admin = MlDsa65TestSigner::generate(SignerRole::Admin);
    let ml_dsa_delegated = MlDsa65TestSigner::generate(SignerRole::Standard(None, 0));
    let legacy_admin_key = SignerKey::Ed25519(wallet.admin.public_key(env));
    let legacy_admin_as_standard = Signer::Ed25519(
        Ed25519Signer::new(wallet.admin.public_key(env)),
        SignerRole::Standard(None, 0),
    );
    let legacy_delegated_key = SignerKey::Ed25519(legacy_delegated.public_key(env));

    let add_admin = (ml_dsa_admin.into_signer(env),).into_val(env);
    world
        .call(
            address,
            &wallet.admin,
            address,
            "add_signer",
            add_admin,
            true,
        )
        .unwrap();
    let downgrade = (legacy_admin_as_standard,).into_val(env);
    world
        .call(
            address,
            &ml_dsa_admin,
            address,
            "update_signer",
            downgrade,
            true,
        )
        .unwrap();
    let revoke_admin = (legacy_admin_key.clone(),).into_val(env);
    world
        .call(
            address,
            &ml_dsa_admin,
            address,
            "revoke_signer",
            revoke_admin,
            true,
        )
        .unwrap();
    let add_delegated = (ml_dsa_delegated.into_signer(env),).into_val(env);
    world
        .call(
            address,
            &ml_dsa_admin,
            address,
            "add_signer",
            add_delegated,
            true,
        )
        .unwrap();
    let revoke_delegated = (legacy_delegated_key.clone(),).into_val(env);
    world
        .call(
            address,
            &ml_dsa_admin,
            address,
            "revoke_signer",
            revoke_delegated,
            true,
        )
        .unwrap();

    let client = SmartAccountClient::new(env, address);
    assert!(!client.has_signer(&legacy_admin_key));
    assert!(!client.has_signer(&legacy_delegated_key));
    let (ml_dsa_admin_key, _) = ml_dsa_admin.sign(env, &BytesN::random(env));
    let (ml_dsa_delegated_key, _) = ml_dsa_delegated.sign(env, &BytesN::random(env));
    assert!(client.has_signer(&ml_dsa_admin_key));
    assert!(client.has_signer(&ml_dsa_delegated_key));
}

#[test]
fn scenario_7_paused_wallet_without_the_approver() {
    let world = World::new(Code::Native);
    let env = &world.env;
    let wallet = world.new_wallet(&world.project());
    world.set_pause(Scope::Wallet, &wallet, true);
    let ed25519 = Ed25519TestSigner::generate(SignerRole::Admin);
    let add_ed25519 = (ed25519.into_signer(env),).into_val(env);

    let added = world.call(
        &wallet.address,
        &wallet.admin,
        &wallet.address,
        "add_signer",
        add_ed25519,
        false,
    );

    assert_wallet_paused(added, "add Ed25519 signer");
    assert_wallet_paused(world.transfer(&wallet, false), "transfer");
}

#[test]
fn scenario_8_released_wallet_skips_the_global_pause() {
    let world = World::new(Code::Native);
    let project = world.project();
    let released = world.migrated_wallet(LegacyWasm::V2, &project);
    let others = [
        world.migrated_wallet(LegacyWasm::V3, &project),
        world.new_wallet(&project),
    ];

    world.set_pause(Scope::Global, &released, true);
    world.set_pause(Scope::Release, &released, true);

    assert_passes(world.transfer(&released, false), "released wallet");
    for wallet in &others {
        assert_wallet_paused(world.transfer(wallet, false), "other wallet");
    }
}

#[test]
fn scenario_9_unpause_returns_wallets_to_normal() {
    for scope in [Scope::Global, Scope::Project, Scope::Wallet] {
        let world = World::new(Code::Native);
        let wallet = world.migrated_wallet(LegacyWasm::V3, &world.project());
        world.set_pause(scope, &wallet, true);
        assert_wallet_paused(world.transfer(&wallet, false), "paused");

        world.set_pause(scope, &wallet, false);

        assert_passes(world.transfer(&wallet, false), "unpaused");
    }
}

/// Prints CPU instructions and fee estimates on the built Wasm files. Run with
/// `cargo test -p smart-account scenario_10 -- --ignored --nocapture`.
#[test]
#[ignore = "measurement, prints numbers"]
fn scenario_10_costs() {
    let world = World::new(Code::Wasm);
    let project = world.project();
    let wallet = world.new_wallet(&project);
    let legacy = world.legacy_wallet(LegacyWasm::V3);
    let to_upgrade = world.legacy_wallet(LegacyWasm::V3);
    let report = |label: &str, result: Result<(), String>| {
        result.unwrap();
        let resources = world.env.cost_estimate().resources();
        let fee = world.env.cost_estimate().fee();
        println!(
            "| {label} | {} | {} | {} | {} | {} |",
            resources.instructions,
            resources.memory_read_entries,
            resources.write_entries,
            fee.total,
            fee.persistent_entry_rent
        );
    };
    println!("| Operation | CPU instructions | Read entries | Write entries | Fee | Rent part |");

    report("Transfer, version 3 wallet", world.transfer(&legacy, false));
    report(
        "Transfer, version 4 not paused",
        world.transfer(&wallet, false),
    );
    world.set_pause(Scope::Wallet, &wallet, true);
    report(
        "Transfer, version 4 paused, co-signed",
        world.transfer(&wallet, true),
    );
    let unpause = (wallet.address.clone(), false).into_val(&world.env);
    report(
        "Unpause one wallet",
        world.registry_write("set_wallet_pause", unpause),
    );
    let pause = (wallet.address.clone(), true).into_val(&world.env);
    report(
        "Pause one wallet",
        world.registry_write("set_wallet_pause", pause),
    );
    report(
        "Pause all wallets",
        world.registry_write("set_global_pause", (true,).into_val(&world.env)),
    );

    let upgrade_args = (world.v4_hash.clone(),).into_val(&world.env);
    let upgraded = world.call(
        &to_upgrade.address,
        &to_upgrade.admin,
        &to_upgrade.address,
        "upgrade",
        upgrade_args,
        false,
    );
    report("Upgrade version 3 to 4: upgrade", upgraded);
    let config = PauseConfig {
        registry: world.registry.clone(),
        project_key: project,
    };
    let migrate_args = (MigrationData::V3ToV4(config),).into_val(&world.env);
    let migrated = world.call(
        &to_upgrade.address,
        &to_upgrade.admin,
        &to_upgrade.address,
        "migrate",
        migrate_args,
        false,
    );
    report("Upgrade version 3 to 4: migrate", migrated);
}
