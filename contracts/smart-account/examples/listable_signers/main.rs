//! Throwaway UI for the V3 to V4 signer storage experiment. See NOTES.md.
use ed25519_dalek::{Signer as _, SigningKey};
use smart_account::{
    account::SmartAccountClient, migration::MigrationData, stored_signer::StoredSigner, Error,
    SignatureProofs, Signer, SignerKey, SignerProof, SignerRole,
};
use smart_account_interfaces::Ed25519Signer;
use soroban_sdk::{
    auth::{Context, ContractContext},
    map,
    testutils::{Address as _, EnvTestConfig},
    vec,
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, IntoVal, Vec,
};
use std::io::{self, IsTerminal, Write};

const V3: &[u8] = include_bytes!("../../testdata/smart_account_v3.wasm");
const NAMES: &str = "ABCD";

fn signer(env: &Env, name: char, role: SignerRole) -> Signer {
    let key = SigningKey::from_bytes(&[name as u8; 32]);
    let public = BytesN::from_array(env, &key.verifying_key().to_bytes());
    Signer::Ed25519(Ed25519Signer::new(public), role)
}

fn key(env: &Env, name: char) -> SignerKey {
    signer(env, name, SignerRole::Admin).into()
}

fn can_transfer(env: &Env, account: &Address, name: char) -> bool {
    let payload = [42; 32];
    let signature = SigningKey::from_bytes(&[name as u8; 32]).sign(&payload);
    let proof = SignerProof::Ed25519(BytesN::from_array(env, &signature.to_bytes()));
    let context = Context::Contract(ContractContext {
        contract: Address::generate(env),
        fn_name: "transfer".into_val(env),
        args: (account, Address::generate(env), 1_i128).into_val(env),
    });
    env.try_invoke_contract_check_auth::<Error>(
        account,
        &BytesN::from_array(env, &payload),
        SignatureProofs(map![env, (key(env, name), proof)]).into_val(env),
        &vec![env, context],
    )
    .is_ok()
}

fn main() {
    let wasm = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target/wasm32v1-none/release/smart_account.wasm"
    ))
    .expect("Build the prototype with make prototype");
    let stdin = io::stdin();
    'reset: loop {
        let env = Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        });
        env.mock_all_auths();
        let standard = |name| signer(&env, name, SignerRole::Standard(None, 0));
        let initial = vec![
            &env,
            signer(&env, 'A', SignerRole::Admin),
            standard('B'),
            standard('C'),
        ];
        let address = env.register(V3, (initial, Vec::<Address>::new(&env)));
        let client = SmartAccountClient::new(&env, &address);
        client.upgrade(
            &env.deployer()
                .upload_contract_wasm(Bytes::from_slice(&env, &wasm)),
        );
        let mut status = String::from("V3 wallet upgraded. Supply the keys to migrate.");
        loop {
            if stdin.is_terminal() {
                print!("\x1b[2J\x1b[H\x1b[1mSigner storage prototype\x1b[0m\n\x1b[2mLocal Wasm • mocked management auth • real Ed25519 proofs\x1b[0m\n");
            }
            let pending = env.as_contract(&address, || upgradeable::can_complete_migration(&env));
            if pending {
                println!("V3 records  |  no index");
            } else {
                let keys = client.list_signer_keys();
                let names: String = keys
                    .iter()
                    .map(|k| NAMES.chars().find(|&n| key(&env, n) == k).unwrap())
                    .collect();
                println!(
                    "V4 keys  {names}  |  {} bytes of XDR",
                    keys.to_xdr(&env).len()
                );
            }
            println!("\nKey   Record   Wallet role   Transfer proof");
            for name in NAMES.chars() {
                let k = key(&env, name);
                let raw = env.as_contract(&address, || {
                    env.storage().persistent().get::<_, StoredSigner>(&k)
                });
                let tag = match raw {
                    Some(StoredSigner::V3(_)) => "V3",
                    Some(StoredSigner::V4(_)) => "V4",
                    None => "-",
                };
                let role = if !client.has_signer(&k) {
                    "-"
                } else if client.get_signer(&k).role() == SignerRole::Admin {
                    "admin"
                } else {
                    "standard"
                };
                let result = if can_transfer(&env, &address, name) {
                    "allowed"
                } else {
                    "denied"
                };
                println!(" {name}    {tag:<9}{role:<14}{result}");
            }
            println!("\n{status}");
            if pending {
                println!(
                    "[m ABC] import all   [m AB] omit C   [m B] miss admin   [m AA] duplicate"
                );
            } else {
                println!("[+ D] add   [- B] revoke   [u B] switch role   (choose A to D)");
            }
            print!("[r] reset   [q] quit\n> ");
            io::stdout().flush().unwrap();
            let mut line = String::new();
            if stdin.read_line(&mut line).unwrap() == 0 {
                return;
            }
            let line = line.trim().to_ascii_uppercase();
            let (action, names) = line.split_once(' ').unwrap_or((&line, ""));
            if !names.chars().all(|n| NAMES.contains(n)) {
                status = "Use keys A to D".into();
                continue;
            }
            let name = names.chars().next().unwrap_or(' ');
            let result = match action {
                "Q" => return,
                "R" => continue 'reset,
                "M" if pending => {
                    let mut keys = Vec::new(&env);
                    for n in names.chars() {
                        keys.push_back(key(&env, n));
                    }
                    client
                        .try_migrate(&MigrationData::V3ToV4(keys))
                        .map_err(|e| e.and_then(|err| Error::try_from(err).map_err(Into::into)))
                }
                "+" if !pending && names.len() == 1 => client.try_add_signer(&standard(name)),
                "-" if !pending && names.len() == 1 => client.try_revoke_signer(&key(&env, name)),
                "U" if !pending && names.len() == 1 => {
                    let updated = match client.try_get_signer(&key(&env, name)) {
                        Ok(Ok(s)) if s.role() == SignerRole::Admin => standard(name),
                        _ => signer(&env, name, SignerRole::Admin),
                    };
                    client.try_update_signer(&updated)
                }
                _ => {
                    status = "Choose one of the commands below".into();
                    continue;
                }
            };
            status = match result {
                Ok(Ok(())) => {
                    let cost = env.cost_estimate().resources();
                    format!(
                        "{line} wrote {} entries ({} bytes)",
                        cost.write_entries, cost.write_bytes
                    )
                }
                Err(Ok(error)) => format!("{line} failed with {error:?}"),
                error => format!("{line} failed  {error:?}"),
            };
        }
    }
}
