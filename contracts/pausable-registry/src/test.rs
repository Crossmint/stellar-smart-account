#![cfg(test)]

extern crate std;

use smart_account_interfaces::{Ed25519Signer, Signer, SignerRole};
use soroban_sdk::{
    testutils::{
        storage::{Instance as _, Persistent as _},
        Address as _, BytesN as _, Events as _, Ledger as _, MockAuth, MockAuthInvoke,
    },
    vec,
    xdr::ContractEvent,
    Address, BytesN, Env, Event as _, IntoVal, Symbol, Val, Vec,
};

use crate::{
    GlobalPauseSetEvent, PausableRegistry, PausableRegistryClient, PauseKey, ProjectPauseSetEvent,
    VersionPauseSetEvent, WalletPauseSetEvent, PERSISTENT_EXTEND_TO as EXTEND_TO,
    PERSISTENT_TTL_THRESHOLD as TTL_THRESHOLD,
};

const WALLET_WASM: &[u8] = include_bytes!("../../smart-account/testdata/smart_account_v3.wasm");
const OTHER_WALLET_WASM: &[u8] =
    include_bytes!("../../smart-account/testdata/smart_account_v2.wasm");

/// One call of a setter. The `Other*` variants target a project, wallet or Wasm
/// hash that the fixture's wallet does not have.
#[derive(Clone, Copy, Debug)]
enum Write {
    Global(bool),
    Project(bool),
    OtherProject(bool),
    Wallet(bool),
    OtherWallet(bool),
    Version(bool),
    OtherVersion(bool),
}

use Write::*;

struct Fixture {
    env: Env,
    pauser_account: Address,
    registry: Address,
    wallet: Address,
    wasm_hash: BytesN<32>,
    project_key_hash: BytesN<32>,
    other_wallet: Address,
    other_wasm_hash: BytesN<32>,
    other_project_key_hash: BytesN<32>,
}

impl Fixture {
    fn new() -> Self {
        let env = Env::default();
        let pauser_account = Address::generate(&env);
        let registry = env.register(PausableRegistry, (pauser_account.clone(),));
        let admin = Signer::Ed25519(Ed25519Signer::new(BytesN::random(&env)), SignerRole::Admin);
        let wallet = env.register(WALLET_WASM, (vec![&env, admin], Vec::<Address>::new(&env)));
        Self {
            pauser_account,
            registry,
            wallet,
            wasm_hash: env.deployer().upload_contract_wasm(WALLET_WASM),
            project_key_hash: BytesN::random(&env),
            other_wallet: Address::generate(&env),
            other_wasm_hash: env.deployer().upload_contract_wasm(OTHER_WALLET_WASM),
            other_project_key_hash: BytesN::random(&env),
            env,
        }
    }

    fn client(&self) -> PausableRegistryClient<'_> {
        PausableRegistryClient::new(&self.env, &self.registry)
    }

    /// The next call carries the approval of `approver` alone, for exactly this
    /// function and these arguments.
    fn approve_next_call(&self, approver: &Address, function: &str, args: Vec<Val>) {
        self.env.mock_auths(&[MockAuth {
            address: approver,
            invoke: &MockAuthInvoke {
                contract: &self.registry,
                fn_name: function,
                args,
                sub_invokes: &[],
            },
        }]);
    }

    /// The function, the arguments and the event of one setter call.
    fn call_of(&self, write: Write) -> (&'static str, Vec<Val>, ContractEvent) {
        let env = &self.env;
        let project = |project_key_hash: &BytesN<32>, paused: bool| {
            let event = ProjectPauseSetEvent {
                project_key_hash: project_key_hash.clone(),
                paused,
            };
            (
                if paused {
                    "pause_project"
                } else {
                    "unpause_project"
                },
                (project_key_hash.clone(),).into_val(env),
                event.to_xdr(env, &self.registry),
            )
        };
        let wallet = |wallet: &Address, paused: bool| {
            let event = WalletPauseSetEvent {
                wallet: wallet.clone(),
                paused,
            };
            (
                if paused {
                    "pause_wallet"
                } else {
                    "unpause_wallet"
                },
                (wallet.clone(),).into_val(env),
                event.to_xdr(env, &self.registry),
            )
        };
        let version = |wasm_hash: &BytesN<32>, paused: bool| {
            let event = VersionPauseSetEvent {
                wasm_hash: wasm_hash.clone(),
                paused,
            };
            (
                if paused {
                    "pause_version"
                } else {
                    "unpause_version"
                },
                (wasm_hash.clone(),).into_val(env),
                event.to_xdr(env, &self.registry),
            )
        };
        match write {
            Global(paused) => (
                if paused {
                    "pause_global"
                } else {
                    "unpause_global"
                },
                Vec::new(env),
                GlobalPauseSetEvent { paused }.to_xdr(env, &self.registry),
            ),
            Project(paused) => project(&self.project_key_hash, paused),
            OtherProject(paused) => project(&self.other_project_key_hash, paused),
            Wallet(paused) => wallet(&self.wallet, paused),
            OtherWallet(paused) => wallet(&self.other_wallet, paused),
            Version(paused) => version(&self.wasm_hash, paused),
            OtherVersion(paused) => version(&self.other_wasm_hash, paused),
        }
    }

    /// Sends one setter call with the approval of `approver`, or of nobody.
    fn try_write(&self, write: Write, approver: Option<&Address>) -> Result<(), ()> {
        let (function, args, _) = self.call_of(write);
        match approver {
            Some(approver) => self.approve_next_call(approver, function, args.clone()),
            None => {
                self.env.set_auths(&[]);
            }
        }
        let function = Symbol::new(&self.env, function);
        self.env
            .try_invoke_contract::<(), soroban_sdk::Error>(&self.registry, &function, args)
            .map(|_| ())
            .map_err(|_| ())
    }

    /// Sends the setter calls in order, each approved by the pauser account.
    fn write(&self, writes: &[Write]) {
        for write in writes {
            self.try_write(*write, Some(&self.pauser_account))
                .unwrap_or_else(|_| panic!("{write:?} failed"));
        }
    }

    fn paused(&self, unpause_nonce: u64) -> bool {
        self.client()
            .is_paused(&self.wallet, &self.project_key_hash, &unpause_nonce)
    }

    fn live_until_ledger(&self) -> u32 {
        self.env.ledger().sequence() + 100
    }

    fn transfer_args(&self, new_pauser_account: &Address) -> Vec<Val> {
        (new_pauser_account.clone(), self.live_until_ledger()).into_val(&self.env)
    }

    /// Starts a transfer that the current pauser account approved.
    fn start_transfer(&self, new_pauser_account: &Address) {
        self.approve_next_call(
            &self.pauser_account,
            "transfer_ownership",
            self.transfer_args(new_pauser_account),
        );
        self.client()
            .transfer_ownership(new_pauser_account, &self.live_until_ledger());
    }
}

const SETTERS: [fn(bool) -> Write; 4] = [Global, Project, Wallet, Version];

// ---------------------------------------------------------------------------
// is_paused
// ---------------------------------------------------------------------------

/// Each row: the setter calls in order, the wallet's `unpause_nonce`, the answer.
/// The n-th global, project or wallet pause of a row takes pause nonce n.
#[test]
fn test_is_paused_follows_the_pauses_that_cover_the_wallet() {
    let cases: &[(&str, &[Write], u64, bool)] = &[
        ("nothing paused", &[], 0, false),
        ("global", &[Global(true)], 0, true),
        ("project", &[Project(true)], 0, true),
        ("wallet", &[Wallet(true)], 0, true),
        ("version", &[Version(true)], 0, true),
        ("other project", &[OtherProject(true)], 0, false),
        ("other wallet", &[OtherWallet(true)], 0, false),
        ("other version", &[OtherVersion(true)], 0, false),
        ("global unpaused", &[Global(true), Global(false)], 0, false),
        (
            "project unpaused",
            &[Project(true), Project(false)],
            0,
            false,
        ),
        ("wallet unpaused", &[Wallet(true), Wallet(false)], 0, false),
        (
            "version unpaused",
            &[Version(true), Version(false)],
            0,
            false,
        ),
        ("global pause 1, wallet at 1", &[Global(true)], 1, false),
        ("project pause 1, wallet at 1", &[Project(true)], 1, false),
        ("wallet pause 1, wallet at 1", &[Wallet(true)], 1, false),
        (
            "pause 2 after wallet at 1",
            &[Global(true), Wallet(true)],
            1,
            true,
        ),
        (
            "pause 2 of the same project",
            &[Project(true), Project(true)],
            1,
            true,
        ),
        (
            "pause 2 elsewhere",
            &[Global(true), OtherWallet(true)],
            1,
            false,
        ),
        ("version has no nonce", &[Version(true)], u64::MAX, true),
        (
            "overlap, project unpaused",
            &[Wallet(true), Project(true), Project(false)],
            0,
            true,
        ),
        (
            "overlap, wallet unpaused",
            &[Wallet(true), Project(true), Wallet(false)],
            0,
            true,
        ),
        (
            "overlap, both unpaused",
            &[Wallet(true), Project(true), Wallet(false), Project(false)],
            0,
            false,
        ),
        (
            "version stays when the rest is unpaused",
            &[Version(true), Global(true), Global(false)],
            0,
            true,
        ),
    ];

    for (case, writes, unpause_nonce, expected) in cases {
        let fixture = Fixture::new();
        fixture.write(writes);

        assert_eq!(fixture.paused(*unpause_nonce), *expected, "{case}");
    }
}

#[test]
fn test_address_that_runs_no_wasm_is_covered_by_the_other_dimensions() {
    let cases: &[(&[Write], bool)] = &[
        (&[], false),
        (&[Version(true)], false),
        (&[Global(true)], true),
    ];

    for (writes, expected) in cases {
        let fixture = Fixture::new();
        let address = Address::generate(&fixture.env);
        fixture.write(writes);

        let paused = fixture
            .client()
            .is_paused(&address, &fixture.project_key_hash, &0);

        assert_eq!(paused, *expected, "{writes:?}");
    }
}

/// A wallet operation declares its ledger entries before it runs, so the entries
/// that `is_paused` reads must not depend on the answer.
#[test]
fn test_is_paused_reads_the_same_entries_paused_or_not() {
    let fixture = Fixture::new();
    let read_entries = || {
        fixture.paused(0);
        let resources = fixture.env.cost_estimate().resources();
        (resources.memory_read_entries, resources.disk_read_entries)
    };

    let not_paused = read_entries();
    let one_pause = SETTERS.map(|setter| {
        fixture.write(&[setter(true)]);
        let read = read_entries();
        fixture.write(&[setter(false)]);
        read
    });
    fixture.write(&SETTERS.map(|setter| setter(true)));
    let all_paused = read_entries();

    assert_eq!(one_pause, [not_paused; 4]);
    assert_eq!(all_paused, not_paused);
}

// ---------------------------------------------------------------------------
// Pause nonce
// ---------------------------------------------------------------------------

#[test]
fn test_pause_nonce_goes_up_by_one_on_each_global_project_or_wallet_pause() {
    let cases: &[(&[Write], u64)] = &[
        (&[], 0),
        (&[Global(true)], 1),
        (&[Project(true)], 1),
        (&[Wallet(true)], 1),
        (&[Wallet(true), Project(true), Global(true)], 3),
        (&[Project(true), Project(true)], 2),
        (&[Global(true), Global(false)], 1),
        (&[Global(false)], 0),
        (&[Version(true)], 0),
        (&[Global(true), Version(true), OtherWallet(true)], 2),
    ];

    for (writes, expected) in cases {
        let fixture = Fixture::new();
        fixture.write(writes);

        assert_eq!(fixture.client().pause_nonce(), *expected, "{writes:?}");
    }
}

// ---------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------

#[test]
fn test_write_not_approved_by_the_pauser_account_is_refused_and_changes_nothing() {
    for setter in SETTERS {
        for paused_before in [false, true] {
            let fixture = Fixture::new();
            fixture.write(&[setter(paused_before)]);
            let nonce_before = fixture.client().pause_nonce();
            let approvers = [
                ("another address", Some(Address::generate(&fixture.env))),
                ("nobody", None),
            ];

            for (approver_case, approver) in approvers {
                let write = setter(!paused_before);
                let case = std::format!("{write:?} approved by {approver_case}");

                let result = fixture.try_write(write, approver.as_ref());

                assert_eq!(result, Err(()), "{case}");
                // `events().all()` holds the events of the last call only, so read it first.
                assert_eq!(fixture.env.events().all(), std::vec![], "{case}");
                assert_eq!(fixture.paused(0), paused_before, "{case}");
                assert_eq!(fixture.client().pause_nonce(), nonce_before, "{case}");
            }
        }
    }
}

#[test]
fn test_each_write_emits_its_event() {
    for setter in SETTERS {
        for paused in [true, false] {
            let fixture = Fixture::new();
            let write = setter(paused);
            let (_, _, event) = fixture.call_of(write);

            fixture.write(&[write]);

            assert_eq!(fixture.env.events().all(), std::vec![event], "{write:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// Storage lifetime
// ---------------------------------------------------------------------------

impl Fixture {
    /// Ledgers left for the registry instance and for each pause entry.
    fn ttls(&self) -> (u32, [u32; 4]) {
        let keys = [
            PauseKey::Global,
            PauseKey::Project(self.project_key_hash.clone()),
            PauseKey::Wallet(self.wallet.clone()),
            PauseKey::Version(self.wasm_hash.clone()),
        ];
        self.env.as_contract(&self.registry, || {
            let persistent = self.env.storage().persistent();
            (
                self.env.storage().instance().get_ttl(),
                keys.map(|key| persistent.get_ttl(&key)),
            )
        })
    }

    fn pass_ledgers(&self, ledgers: u32) {
        self.env
            .ledger()
            .with_mut(|ledger| ledger.sequence_number += ledgers);
    }
}

#[test]
fn test_is_paused_extends_ttl_only_at_or_below_the_threshold() {
    let cases = [
        (EXTEND_TO - TTL_THRESHOLD - 1, TTL_THRESHOLD + 1),
        (EXTEND_TO - TTL_THRESHOLD, EXTEND_TO),
        (EXTEND_TO - 1, EXTEND_TO),
    ];

    for (ledgers_passed, expected) in cases {
        let fixture = Fixture::new();
        fixture.write(&SETTERS.map(|setter| setter(true)));
        assert_eq!(fixture.ttls(), (EXTEND_TO, [EXTEND_TO; 4]));
        fixture.pass_ledgers(ledgers_passed);

        fixture.paused(0);

        assert_eq!(
            fixture.ttls(),
            (expected, [expected; 4]),
            "{ledgers_passed}"
        );
    }
}

/// A pause entry whose TTL ran out is archived, not deleted: the wallet stays paused.
#[test]
fn test_pause_outlives_its_ttl() {
    for setter in SETTERS {
        let fixture = Fixture::new();
        fixture.write(&[setter(true)]);

        fixture.pass_ledgers(EXTEND_TO + 1);

        assert!(fixture.paused(0), "{:?}", setter(true));
    }
}

// ---------------------------------------------------------------------------
// Pauser account
// ---------------------------------------------------------------------------

#[test]
fn test_constructor_stores_the_pauser_account() {
    let fixture = Fixture::new();

    assert_eq!(fixture.client().pauser_account(), fixture.pauser_account);
}

#[test]
fn test_transfer_changes_the_pauser_account_only_after_the_new_one_accepts() {
    let fixture = Fixture::new();
    let new_pauser_account = Address::generate(&fixture.env);

    fixture.start_transfer(&new_pauser_account);
    assert_eq!(fixture.client().pauser_account(), fixture.pauser_account);

    fixture.approve_next_call(
        &new_pauser_account,
        "accept_ownership",
        Vec::new(&fixture.env),
    );
    fixture.client().accept_ownership();
    assert_eq!(fixture.client().pauser_account(), new_pauser_account);
}

#[test]
fn test_only_the_new_pauser_account_writes_after_a_transfer() {
    let fixture = Fixture::new();
    let new_pauser_account = Address::generate(&fixture.env);
    fixture.start_transfer(&new_pauser_account);
    fixture.approve_next_call(
        &new_pauser_account,
        "accept_ownership",
        Vec::new(&fixture.env),
    );
    fixture.client().accept_ownership();

    let by_the_old_one = fixture.try_write(Global(true), Some(&fixture.pauser_account));
    let by_the_new_one = fixture.try_write(Global(true), Some(&new_pauser_account));

    assert_eq!((by_the_old_one, by_the_new_one), (Err(()), Ok(())));
}

#[test]
fn test_transfer_not_approved_by_the_pauser_account_is_refused() {
    let fixture = Fixture::new();
    let new_pauser_account = Address::generate(&fixture.env);
    let approvers = [
        ("another address", Address::generate(&fixture.env)),
        ("the new pauser account", new_pauser_account.clone()),
    ];

    for (case, approver) in approvers {
        fixture.approve_next_call(
            &approver,
            "transfer_ownership",
            fixture.transfer_args(&new_pauser_account),
        );
        let result = fixture
            .client()
            .try_transfer_ownership(&new_pauser_account, &fixture.live_until_ledger());

        assert!(result.is_err(), "{case}");
    }
    fixture.env.set_auths(&[]);
    let result = fixture
        .client()
        .try_transfer_ownership(&new_pauser_account, &fixture.live_until_ledger());
    assert!(result.is_err(), "no approval");
}

#[test]
fn test_accept_not_approved_by_the_new_pauser_account_is_refused() {
    let fixture = Fixture::new();
    let new_pauser_account = Address::generate(&fixture.env);
    fixture.start_transfer(&new_pauser_account);
    let approvers = [
        ("another address", Address::generate(&fixture.env)),
        ("the current pauser account", fixture.pauser_account.clone()),
    ];

    for (case, approver) in approvers {
        fixture.approve_next_call(&approver, "accept_ownership", Vec::new(&fixture.env));
        let result = fixture.client().try_accept_ownership();

        assert!(result.is_err(), "{case}");
    }
    assert_eq!(fixture.client().pauser_account(), fixture.pauser_account);
}

#[test]
fn test_accept_without_a_started_transfer_is_refused() {
    let fixture = Fixture::new();
    let approver = Address::generate(&fixture.env);

    fixture.approve_next_call(&approver, "accept_ownership", Vec::new(&fixture.env));
    let result = fixture.client().try_accept_ownership();

    assert!(result.is_err());
}

/// Without a pauser account nobody could pause, unpause or co-sign, so the
/// registry gives no way to remove it.
#[test]
fn test_pauser_account_cannot_be_removed() {
    let fixture = Fixture::new();
    fixture.env.mock_all_auths();

    let result = fixture.env.try_invoke_contract::<Val, soroban_sdk::Error>(
        &fixture.registry,
        &Symbol::new(&fixture.env, "renounce_ownership"),
        Vec::new(&fixture.env),
    );

    assert!(result.is_err());
    assert_eq!(fixture.client().pauser_account(), fixture.pauser_account);
}
