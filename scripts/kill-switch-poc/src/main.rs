//! Proves the kill switch PoC on testnet without the API: creates a version 4 wallet,
//! pauses and unpauses it through the registry, and co-signs as the pauser account.
//!
//! Run from the repository root after `deploy/kill-switch-poc/deploy-testnet.sh`:
//! `FEE_PAYER_SECRET=$(stellar keys secret kill-switch-deployer) cargo run -p kill-switch-poc -- demo`

mod auth;

use std::collections::HashMap;
use std::time::Duration;

use auth::{bytes, ed25519_admin, i128_val, invoke_args, list, pause_config, sha256, KeySigner};
use clap::{Parser, Subcommand, ValueEnum};
use ed25519_dalek::Signer as _;
use jsonrpsee_core::{client::ClientT, params::ObjectParams};
use jsonrpsee_http_client::{HttpClient, HttpClientBuilder};
use serde_json::Value;
use stellar_xdr::{
    AccountId, Asset, ContractEventBody, ContractExecutable, ContractId, ContractIdPreimage,
    ContractIdPreimageFromAddress, CreateContractArgsV2, DecoratedSignature, DiagnosticEvent, Hash,
    HashIdPreimage, HashIdPreimageContractId, HostFunction, InvokeHostFunctionOp, LedgerEntryData,
    LedgerKey, LedgerKeyAccount, Limits, Memo, MuxedAccount, Operation, OperationBody,
    Preconditions, PublicKey, ReadXdr, ScAddress, ScError, ScVal, SequenceNumber, Signature,
    SignatureHint, SorobanAuthorizationEntry, SorobanTransactionData, Transaction,
    TransactionEnvelope, TransactionExt, TransactionResult, TransactionSignaturePayload,
    TransactionSignaturePayloadTaggedTransaction, TransactionV1Envelope, Uint256, VecM, WriteXdr,
};

const STROOPS_PER_XLM: i128 = 10_000_000;

#[derive(Parser)]
#[command(
    name = "kill-switch-poc",
    about = "Kill switch PoC on testnet, without the API"
)]
struct Cli {
    #[arg(
        long,
        env = "STELLAR_RPC_URL",
        default_value = "https://soroban-testnet.stellar.org"
    )]
    rpc_url: String,
    #[arg(
        long,
        env = "STELLAR_NETWORK_PASSPHRASE",
        default_value = "Test SDF Network ; September 2015"
    )]
    network_passphrase: String,
    /// Output of deploy-testnet.sh.
    #[arg(long, default_value = "deploy/kill-switch-poc/testnet.env")]
    deploy_env: String,
    /// Output of gen_pauser_key; the seed is read from it and never printed.
    #[arg(long, default_value = "deploy/kill-switch-poc/pauser-key.env")]
    pauser_key: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Runs the whole kill switch scenario with a new wallet.
    Demo,
    /// Pauses all wallets, one project or one wallet.
    Pause(ScopeArgs),
    /// Lifts a pause set by `pause`.
    Unpause(ScopeArgs),
    /// Releases one wallet from the global pause.
    Release(WalletArgs),
    /// Removes a release.
    Unrelease(WalletArgs),
}

#[derive(clap::Args)]
struct ScopeArgs {
    #[arg(long, value_enum)]
    scope: Scope,
    /// Wallet contract id (C...), for `--scope wallet`.
    #[arg(long)]
    wallet: Option<String>,
    /// Project key as 64 hex characters (keccak256 of the project id), for `--scope project`.
    #[arg(long)]
    project_key: Option<String>,
}

#[derive(clap::Args)]
struct WalletArgs {
    /// Wallet contract id (C...).
    #[arg(long)]
    wallet: String,
}

#[derive(Clone, Copy, ValueEnum)]
enum Scope {
    Global,
    Project,
    Wallet,
}

#[derive(Clone, Copy, PartialEq)]
enum Expect {
    Pass,
    Refused,
}

struct Outcome {
    hash: String,
    success: bool,
    fee_charged: i64,
    refused_in_simulation: Option<String>,
}

type Authorize<'a> =
    &'a dyn Fn(&[SorobanAuthorizationEntry], u32) -> Vec<SorobanAuthorizationEntry>;

struct Network {
    rpc: HttpClient,
    network_id: Hash,
    payer: ed25519_dalek::SigningKey,
}

impl Network {
    fn payer_public(&self) -> [u8; 32] {
        self.payer.verifying_key().to_bytes()
    }

    fn payer_address(&self) -> ScAddress {
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            self.payer_public(),
        ))))
    }

    async fn request(&self, method: &str, params: Vec<(&str, Value)>) -> Result<Value, String> {
        let mut object = ObjectParams::new();
        for (name, value) in params {
            object
                .insert(name, value)
                .map_err(|error| error.to_string())?;
        }
        self.rpc
            .request(method, object)
            .await
            .map_err(|error| format!("{method}: {error}"))
    }

    async fn latest_ledger(&self) -> Result<u32, String> {
        let response = self.request("getLatestLedger", vec![]).await?;
        Ok(response["sequence"].as_u64().ok_or("no ledger sequence")? as u32)
    }

    async fn sequence(&self) -> Result<i64, String> {
        let key = LedgerKey::Account(LedgerKeyAccount {
            account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                self.payer_public(),
            ))),
        });
        let key = key
            .to_xdr_base64(Limits::none())
            .map_err(|e| e.to_string())?;
        let response = self
            .request("getLedgerEntries", vec![("keys", Value::from(vec![key]))])
            .await?;
        let entry = response["entries"][0]["xdr"]
            .as_str()
            .ok_or("fee-paying account not found; fund it first")?;
        match LedgerEntryData::from_xdr_base64(entry, Limits::none()).map_err(|e| e.to_string())? {
            LedgerEntryData::Account(account) => Ok(account.seq_num.0),
            _ => Err("unexpected ledger entry for the fee-paying account".into()),
        }
    }

    fn transaction(
        &self,
        sequence: i64,
        function: &HostFunction,
        auth: Vec<SorobanAuthorizationEntry>,
    ) -> Transaction {
        let operation = Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: function.clone(),
                auth: auth.try_into().expect("auth entries"),
            }),
        };
        Transaction {
            source_account: MuxedAccount::Ed25519(Uint256(self.payer_public())),
            fee: 100,
            seq_num: SequenceNumber(sequence + 1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![operation].try_into().expect("one operation"),
            ext: TransactionExt::V0,
        }
    }

    /// Returns the auth entries to sign and the resources, or the simulation error.
    async fn simulate(
        &self,
        transaction: &Transaction,
        enforce: bool,
    ) -> Result<(Vec<SorobanAuthorizationEntry>, SorobanTransactionData), String> {
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: transaction.clone(),
            signatures: VecM::default(),
        });
        let envelope = envelope
            .to_xdr_base64(Limits::none())
            .map_err(|e| e.to_string())?;
        let mut params = vec![("transaction", Value::from(envelope))];
        if enforce {
            params.push(("authMode", Value::from("enforce")));
        }
        let response = self.request("simulateTransaction", params).await?;
        if let Some(error) = response["error"].as_str() {
            let codes = contract_errors(&response["events"]);
            return Err(format!("contract errors {codes:?}; {error}"));
        }
        let mut auth = Vec::new();
        for result in response["results"].as_array().into_iter().flatten() {
            for entry in result["auth"].as_array().into_iter().flatten() {
                let entry = entry.as_str().ok_or("auth entry is not a string")?;
                auth.push(
                    SorobanAuthorizationEntry::from_xdr_base64(entry, Limits::none())
                        .map_err(|e| e.to_string())?,
                );
            }
        }
        let data = response["transactionData"]
            .as_str()
            .ok_or("no transaction data")?;
        let mut data = SorobanTransactionData::from_xdr_base64(data, Limits::none())
            .map_err(|e| e.to_string())?;
        // Simulation estimates can be tight; add headroom as scripts/upgrade-wallet does.
        let resources = &mut data.resources;
        resources.instructions = resources
            .instructions
            .saturating_add(resources.instructions / 4);
        resources.disk_read_bytes = resources
            .disk_read_bytes
            .saturating_add(resources.disk_read_bytes / 5);
        resources.write_bytes = resources
            .write_bytes
            .saturating_add(resources.write_bytes / 5);
        data.resource_fee = data.resource_fee.saturating_add(data.resource_fee / 4);
        Ok((auth, data))
    }

    async fn submit(
        &self,
        mut transaction: Transaction,
        data: SorobanTransactionData,
    ) -> Result<Outcome, String> {
        transaction.fee = 100u32.saturating_add(data.resource_fee as u32);
        transaction.ext = TransactionExt::V1(data);
        let payload = TransactionSignaturePayload {
            network_id: self.network_id.clone(),
            tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(
                transaction.clone(),
            ),
        };
        let hash = sha256(&payload.to_xdr(Limits::none()).map_err(|e| e.to_string())?);
        let signature = self.payer.sign(&hash).to_bytes().to_vec();
        let hint: [u8; 4] = self.payer_public()[28..].try_into().expect("hint");
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: transaction,
            signatures: vec![DecoratedSignature {
                hint: SignatureHint(hint),
                signature: Signature(signature.try_into().expect("signature")),
            }]
            .try_into()
            .expect("one signature"),
        });
        let envelope = envelope
            .to_xdr_base64(Limits::none())
            .map_err(|e| e.to_string())?;
        let sent = self
            .request(
                "sendTransaction",
                vec![("transaction", Value::from(envelope))],
            )
            .await?;
        let hash = hex::encode(hash);
        if sent["status"] != "PENDING" && sent["status"] != "DUPLICATE" {
            return Err(format!("sendTransaction {hash}: {sent}"));
        }
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let result = self
                .request("getTransaction", vec![("hash", Value::from(hash.clone()))])
                .await?;
            let status = result["status"].as_str().unwrap_or("");
            if status == "NOT_FOUND" {
                continue;
            }
            let result_xdr = result["resultXdr"].as_str().ok_or("no resultXdr")?;
            let fee_charged = TransactionResult::from_xdr_base64(result_xdr, Limits::none())
                .map_err(|e| e.to_string())?
                .fee_charged;
            return Ok(Outcome {
                hash,
                success: status == "SUCCESS",
                fee_charged,
                refused_in_simulation: None,
            });
        }
        Err(format!("transaction {hash} not found after 60 seconds"))
    }

    /// Simulates, signs with `authorize`, simulates again in enforcing mode, and submits.
    /// When the signed call is refused in simulation, the footprint comes from `fallback`.
    async fn run(
        &self,
        function: HostFunction,
        authorize: Authorize<'_>,
        fallback: Option<Authorize<'_>>,
    ) -> Result<Outcome, String> {
        let sequence = self.sequence().await?;
        let expiration = self.latest_ledger().await? + 100;
        let unsigned = self.transaction(sequence, &function, vec![]);
        let (entries, _) = self.simulate(&unsigned, false).await?;
        let signed = self.transaction(sequence, &function, authorize(&entries, expiration));
        let (data, refused) = match self.simulate(&signed, true).await {
            Ok((_, data)) => (data, None),
            Err(error) => {
                let fallback = fallback.ok_or_else(|| error.clone())?;
                let footprint_source =
                    self.transaction(sequence, &function, fallback(&entries, expiration));
                let (_, data) = self.simulate(&footprint_source, true).await?;
                (data, Some(error))
            }
        };
        let mut outcome = self.submit(signed, data).await?;
        outcome.refused_in_simulation = refused;
        Ok(outcome)
    }
}

struct Deployment {
    registry: ScAddress,
    pauser: ScAddress,
    v4_wasm_hash: [u8; 32],
    pauser_key: KeySigner,
}

fn read_env_file(path: &str) -> Result<HashMap<String, String>, String> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?;
    Ok(text
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .collect())
}

fn value<'a>(
    values: &'a HashMap<String, String>,
    name: &str,
    path: &str,
) -> Result<&'a str, String> {
    values
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("{name} is missing in {path}"))
}

fn contract_address(strkey: &str) -> Result<ScAddress, String> {
    let contract = stellar_strkey::Contract::from_string(strkey)
        .map_err(|error| format!("{strkey}: {error}"))?;
    Ok(ScAddress::Contract(ContractId(Hash(contract.0))))
}

fn hex32(text: &str, name: &str) -> Result<[u8; 32], String> {
    let decoded = hex::decode(text).map_err(|error| format!("{name}: {error}"))?;
    decoded
        .try_into()
        .map_err(|_| format!("{name} must be 32 bytes"))
}

fn strkey(address: &ScAddress) -> String {
    match address {
        ScAddress::Contract(ContractId(Hash(id))) => stellar_strkey::Contract(*id).to_string(),
        other => format!("{other:?}"),
    }
}

fn random_32() -> [u8; 32] {
    use std::io::Read;
    let mut random = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .expect("read random bytes from the operating system");
    random
}

fn contract_id(network_id: &Hash, preimage: ContractIdPreimage) -> ScAddress {
    let preimage = HashIdPreimage::ContractId(HashIdPreimageContractId {
        network_id: network_id.clone(),
        contract_id_preimage: preimage,
    });
    let id = sha256(
        &preimage
            .to_xdr(Limits::none())
            .expect("contract id preimage"),
    );
    ScAddress::Contract(ContractId(Hash(id)))
}

fn report(step: &str, expect: Expect, result: Result<Outcome, String>) -> Result<(), String> {
    let outcome = result.map_err(|error| format!("{step}: {error}"))?;
    let passed = outcome.success;
    let verdict = match (expect, passed) {
        (Expect::Pass, true) => "passed, as expected",
        (Expect::Refused, false) => "refused, as expected",
        (Expect::Pass, false) => "REFUSED, expected to pass",
        (Expect::Refused, true) => "PASSED, expected to be refused",
    };
    println!("{step}");
    println!(
        "  {verdict}; tx {}; fee charged {} stroops",
        outcome.hash, outcome.fee_charged
    );
    if let Some(error) = outcome.refused_in_simulation {
        let reason = error.split(';').next().unwrap_or_default();
        println!("  simulation refused it first with {reason} (120 is WalletPaused)");
    }
    if (expect == Expect::Pass) != passed {
        return Err(format!("{step}: unexpected result"));
    }
    Ok(())
}

/// Contract error codes in the simulation's diagnostic events, such as 120 (WalletPaused).
fn contract_errors(events: &Value) -> Vec<u32> {
    let mut codes = Vec::new();
    for event in events.as_array().into_iter().flatten() {
        let Some(event) = event.as_str() else {
            continue;
        };
        let Ok(event) = DiagnosticEvent::from_xdr_base64(event, Limits::none()) else {
            continue;
        };
        let ContractEventBody::V0(body) = event.event.body;
        let nested = match &body.data {
            ScVal::Vec(Some(items)) => items.to_vec(),
            other => vec![other.clone()],
        };
        for value in body.topics.iter().chain(nested.iter()) {
            if let ScVal::Error(ScError::Contract(code)) = value {
                if !codes.contains(code) {
                    codes.push(*code);
                }
            }
        }
    }
    codes
}

fn registry_call(deployment: &Deployment, function: &str, args: Vec<ScVal>) -> HostFunction {
    HostFunction::InvokeContract(invoke_args(&deployment.registry, function, args))
}

impl Network {
    async fn registry_write(
        &self,
        deployment: &Deployment,
        function: &str,
        args: Vec<ScVal>,
    ) -> Result<Outcome, String> {
        let authorize = |entries: &[SorobanAuthorizationEntry], expiration: u32| {
            auth::sign_entries(
                &self.network_id,
                entries,
                &deployment.pauser,
                &deployment.pauser_key,
                expiration,
                None,
            )
        };
        self.run(registry_call(deployment, function, args), &authorize, None)
            .await
    }
}

fn scope_call(args: &ScopeArgs, paused: bool) -> Result<(&'static str, Vec<ScVal>), String> {
    let flag = ScVal::Bool(paused);
    match args.scope {
        Scope::Global => Ok(("set_global_pause", vec![flag])),
        Scope::Project => {
            let key = args
                .project_key
                .as_deref()
                .ok_or("--project-key is required")?;
            Ok((
                "set_project_pause",
                vec![bytes(&hex32(key, "--project-key")?), flag],
            ))
        }
        Scope::Wallet => {
            let wallet = args.wallet.as_deref().ok_or("--wallet is required")?;
            Ok((
                "set_wallet_pause",
                vec![ScVal::Address(contract_address(wallet)?), flag],
            ))
        }
    }
}

async fn demo(network: &Network, deployment: &Deployment) -> Result<(), String> {
    let wallet_key = KeySigner::Ed25519(Box::new(ed25519_dalek::SigningKey::from_bytes(
        &random_32(),
    )));
    let wallet_public: [u8; 32] = wallet_key.public_key().try_into().expect("32 bytes");
    let project_key = random_32();
    let salt = random_32();
    let preimage = ContractIdPreimage::Address(ContractIdPreimageFromAddress {
        address: network.payer_address(),
        salt: Uint256(salt),
    });
    let wallet = contract_id(&network.network_id, preimage.clone());
    let native = contract_id(
        &network.network_id,
        ContractIdPreimage::Asset(Asset::Native),
    );
    let keep: &dyn Fn(&[SorobanAuthorizationEntry], u32) -> Vec<SorobanAuthorizationEntry> =
        &|entries, _| entries.to_vec();

    println!(
        "Wallet {} in project {}",
        strkey(&wallet),
        hex::encode(project_key)
    );
    let create = HostFunction::CreateContractV2(CreateContractArgsV2 {
        contract_id_preimage: preimage,
        executable: ContractExecutable::Wasm(Hash(deployment.v4_wasm_hash)),
        constructor_args: vec![
            list(vec![ed25519_admin(&wallet_public)]),
            list(vec![]),
            pause_config(&deployment.registry, &project_key),
        ]
        .try_into()
        .expect("constructor args"),
    });
    report(
        "1. Create a version 4 wallet",
        Expect::Pass,
        network.run(create, keep, None).await,
    )?;
    let fund = HostFunction::InvokeContract(invoke_args(
        &native,
        "transfer",
        vec![
            ScVal::Address(network.payer_address()),
            ScVal::Address(wallet.clone()),
            i128_val(10 * STROOPS_PER_XLM),
        ],
    ));
    report(
        "1. Fund it with 10 XLM",
        Expect::Pass,
        network.run(fund, keep, None).await,
    )?;

    let transfer = || {
        HostFunction::InvokeContract(invoke_args(
            &native,
            "transfer",
            vec![
                ScVal::Address(wallet.clone()),
                ScVal::Address(network.payer_address()),
                i128_val(STROOPS_PER_XLM / 10),
            ],
        ))
    };
    let plain = |entries: &[SorobanAuthorizationEntry], expiration: u32| {
        auth::sign_entries(
            &network.network_id,
            entries,
            &wallet,
            &wallet_key,
            expiration,
            None,
        )
    };
    let cosigned = |entries: &[SorobanAuthorizationEntry], expiration: u32| {
        let cosigner = Some((&deployment.pauser, &deployment.pauser_key));
        auth::sign_entries(
            &network.network_id,
            entries,
            &wallet,
            &wallet_key,
            expiration,
            cosigner,
        )
    };
    let wallet_arg = || ScVal::Address(wallet.clone());
    let pause_wallet = |paused: bool| vec![wallet_arg(), ScVal::Bool(paused)];
    let pause_project = |paused: bool| vec![bytes(&project_key), ScVal::Bool(paused)];

    report(
        "2. Transfer 0.1 XLM, wallet signer only",
        Expect::Pass,
        network.run(transfer(), &plain, None).await,
    )?;

    report(
        "3. Pause the wallet",
        Expect::Pass,
        network
            .registry_write(deployment, "set_wallet_pause", pause_wallet(true))
            .await,
    )?;
    report(
        "3. Transfer, wallet signer only",
        Expect::Refused,
        network.run(transfer(), &plain, Some(&cosigned)).await,
    )?;

    report(
        "4. Transfer with the pauser's co-signature",
        Expect::Pass,
        network.run(transfer(), &cosigned, None).await,
    )?;

    report(
        "5. Unpause the wallet",
        Expect::Pass,
        network
            .registry_write(deployment, "set_wallet_pause", pause_wallet(false))
            .await,
    )?;
    report(
        "5. Transfer, wallet signer only",
        Expect::Pass,
        network.run(transfer(), &plain, None).await,
    )?;

    report(
        "6. Pause the project",
        Expect::Pass,
        network
            .registry_write(deployment, "set_project_pause", pause_project(true))
            .await,
    )?;
    report(
        "6. Transfer, wallet signer only",
        Expect::Refused,
        network.run(transfer(), &plain, Some(&cosigned)).await,
    )?;
    report(
        "6. Unpause the project",
        Expect::Pass,
        network
            .registry_write(deployment, "set_project_pause", pause_project(false))
            .await,
    )?;

    report(
        "7. Pause all wallets",
        Expect::Pass,
        network
            .registry_write(deployment, "set_global_pause", vec![ScVal::Bool(true)])
            .await,
    )?;
    report(
        "7. Transfer, wallet signer only",
        Expect::Refused,
        network.run(transfer(), &plain, Some(&cosigned)).await,
    )?;
    report(
        "7. Release the wallet",
        Expect::Pass,
        network
            .registry_write(deployment, "set_wallet_release", pause_wallet(true))
            .await,
    )?;
    report(
        "7. Transfer, wallet signer only",
        Expect::Pass,
        network.run(transfer(), &plain, None).await,
    )?;
    report(
        "7. Remove the release",
        Expect::Pass,
        network
            .registry_write(deployment, "set_wallet_release", pause_wallet(false))
            .await,
    )?;
    report(
        "7. Lift the global pause",
        Expect::Pass,
        network
            .registry_write(deployment, "set_global_pause", vec![ScVal::Bool(false)])
            .await,
    )?;
    println!("Demo finished: every step behaved as expected.");
    Ok(())
}

async fn run_cli(cli: Cli) -> Result<(), String> {
    let deploy_values = read_env_file(&cli.deploy_env)?;
    let key_values = read_env_file(&cli.pauser_key)?;
    let deployment = Deployment {
        registry: contract_address(value(&deploy_values, "REGISTRY", &cli.deploy_env)?)?,
        pauser: contract_address(value(&deploy_values, "PAUSER_ACCOUNT", &cli.deploy_env)?)?,
        v4_wasm_hash: hex32(
            value(&deploy_values, "V4_WASM_HASH", &cli.deploy_env)?,
            "V4_WASM_HASH",
        )?,
        pauser_key: KeySigner::ml_dsa65_from_seed(hex32(
            value(&key_values, "PAUSER_SEED", &cli.pauser_key)?,
            "PAUSER_SEED",
        )?),
    };
    let secret = std::env::var("FEE_PAYER_SECRET")
        .map_err(|_| "set FEE_PAYER_SECRET to the fee-paying account's secret (S...)")?;
    let secret = stellar_strkey::ed25519::PrivateKey::from_string(&secret)
        .map_err(|_| "FEE_PAYER_SECRET is not a valid secret key")?;
    let network = Network {
        rpc: HttpClientBuilder::default()
            .build(&cli.rpc_url)
            .map_err(|error| error.to_string())?,
        network_id: Hash(sha256(cli.network_passphrase.as_bytes())),
        payer: ed25519_dalek::SigningKey::from_bytes(&secret.0),
    };

    let (step, function, args) = match &cli.command {
        Command::Demo => return demo(&network, &deployment).await,
        Command::Pause(args) => (
            "Pause",
            scope_call(args, true)?.0,
            scope_call(args, true)?.1,
        ),
        Command::Unpause(args) => (
            "Unpause",
            scope_call(args, false)?.0,
            scope_call(args, false)?.1,
        ),
        Command::Release(args) => (
            "Release",
            "set_wallet_release",
            vec![
                ScVal::Address(contract_address(&args.wallet)?),
                ScVal::Bool(true),
            ],
        ),
        Command::Unrelease(args) => (
            "Unrelease",
            "set_wallet_release",
            vec![
                ScVal::Address(contract_address(&args.wallet)?),
                ScVal::Bool(false),
            ],
        ),
    };
    report(
        step,
        Expect::Pass,
        network.registry_write(&deployment, function, args).await,
    )
}

#[tokio::main]
async fn main() {
    if let Err(error) = run_cli(Cli::parse()).await {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
