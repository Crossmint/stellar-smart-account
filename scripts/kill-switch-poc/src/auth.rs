//! Argument encodings and auth entries for the kill switch contracts, built with
//! `stellar-xdr` 30, which has the credentials with delegates (CAP-71).

use ed25519_dalek::Signer as _;
use ml_dsa::{signature::Signer as _, MlDsa65, Seed};
use sha2::{Digest, Sha256};
use stellar_xdr::{
    Hash, HashIdPreimage, HashIdPreimageSorobanAuthorizationWithAddress, Int128Parts,
    InvokeContractArgs, Limits, ScAddress, ScBytes, ScMap, ScMapEntry, ScSymbol, ScVal, ScVec,
    SorobanAddressCredentials, SorobanAddressCredentialsWithDelegates, SorobanAuthorizationEntry,
    SorobanAuthorizedInvocation, SorobanCredentials, SorobanDelegateSignature, VecM, WriteXdr,
};

pub fn symbol(name: &str) -> ScVal {
    ScVal::Symbol(ScSymbol(name.try_into().expect("symbol")))
}

pub fn bytes(value: &[u8]) -> ScVal {
    ScVal::Bytes(ScBytes(value.to_vec().try_into().expect("bytes")))
}

pub fn list(items: Vec<ScVal>) -> ScVal {
    ScVal::Vec(Some(ScVec(items.try_into().expect("vec"))))
}

/// A `contracttype` struct: a map whose entries are sorted by field name.
fn record(fields: Vec<(&str, ScVal)>) -> ScVal {
    let entries: Vec<ScMapEntry> = fields
        .into_iter()
        .map(|(name, val)| ScMapEntry {
            key: symbol(name),
            val,
        })
        .collect();
    ScVal::Map(Some(ScMap(entries.try_into().expect("map"))))
}

pub fn i128_val(amount: i128) -> ScVal {
    ScVal::I128(Int128Parts {
        hi: (amount >> 64) as i64,
        lo: amount as u64,
    })
}

pub fn invoke_args(contract: &ScAddress, function: &str, args: Vec<ScVal>) -> InvokeContractArgs {
    InvokeContractArgs {
        contract_address: contract.clone(),
        function_name: ScSymbol(function.try_into().expect("function name")),
        args: args.try_into().expect("args"),
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// `Signer::Ed25519(Ed25519Signer { public_key }, SignerRole::Admin)`.
pub fn ed25519_admin(public_key: &[u8; 32]) -> ScVal {
    let ed25519 = record(vec![("public_key", bytes(public_key))]);
    list(vec![
        symbol("Ed25519"),
        ed25519,
        list(vec![symbol("Admin")]),
    ])
}

/// `PauseConfig { project_key, registry }`.
pub fn pause_config(registry: &ScAddress, project_key: &[u8; 32]) -> ScVal {
    record(vec![
        ("project_key", bytes(project_key)),
        ("registry", ScVal::Address(registry.clone())),
    ])
}

pub enum KeySigner {
    Ed25519(Box<ed25519_dalek::SigningKey>),
    MlDsa65(Box<ml_dsa::SigningKey<MlDsa65>>),
}

impl KeySigner {
    /// FIPS 204 key generation from the 32-byte seed in `pauser-key.env`.
    pub fn ml_dsa65_from_seed(seed: [u8; 32]) -> Self {
        Self::MlDsa65(Box::new(ml_dsa::SigningKey::from_seed(&Seed::from(seed))))
    }

    pub fn public_key(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => key.verifying_key().to_bytes().to_vec(),
            Self::MlDsa65(key) => (**key).as_ref().encode().as_slice().to_vec(),
        }
    }

    /// `SignatureProofs` with this signer's proof over `payload`.
    pub fn signature_proofs(&self, payload: &[u8; 32]) -> ScVal {
        let (kind, key_id, signature) = match self {
            Self::Ed25519(key) => (
                "Ed25519",
                self.public_key(),
                key.sign(payload).to_bytes().to_vec(),
            ),
            Self::MlDsa65(key) => (
                "MlDsa65",
                sha256(&self.public_key()).to_vec(),
                key.sign(payload).encode().as_slice().to_vec(),
            ),
        };
        let signer_key = list(vec![symbol(kind), bytes(&key_id)]);
        let proof = list(vec![symbol(kind), bytes(&signature)]);
        let proofs = ScVal::Map(Some(ScMap(
            vec![ScMapEntry {
                key: signer_key,
                val: proof,
            }]
            .try_into()
            .expect("map"),
        )));
        list(vec![proofs])
    }
}

/// The 32 bytes that an account's signers and its delegates sign.
fn payload_with_address(
    network_id: &Hash,
    credentials: &SorobanAddressCredentials,
    invocation: &SorobanAuthorizedInvocation,
) -> [u8; 32] {
    let preimage = HashIdPreimage::SorobanAuthorizationWithAddress(
        HashIdPreimageSorobanAuthorizationWithAddress {
            network_id: network_id.clone(),
            nonce: credentials.nonce,
            signature_expiration_ledger: credentials.signature_expiration_ledger,
            address: credentials.address.clone(),
            invocation: invocation.clone(),
        },
    );
    sha256(&preimage.to_xdr(Limits::none()).expect("preimage"))
}

/// Signs `account`'s entries from a recording simulation with address-bound
/// credentials. With a co-signer, the entry carries it as a delegate.
pub fn sign_entries(
    network_id: &Hash,
    entries: &[SorobanAuthorizationEntry],
    account: &ScAddress,
    signer: &KeySigner,
    expiration: u32,
    cosigner: Option<(&ScAddress, &KeySigner)>,
) -> Vec<SorobanAuthorizationEntry> {
    entries
        .iter()
        .map(|entry| {
            let mut credentials = match &entry.credentials {
                SorobanCredentials::Address(credentials)
                | SorobanCredentials::AddressV2(credentials)
                    if &credentials.address == account =>
                {
                    credentials.clone()
                }
                _ => return entry.clone(),
            };
            credentials.signature_expiration_ledger = expiration;
            let payload = payload_with_address(network_id, &credentials, &entry.root_invocation);
            credentials.signature = signer.signature_proofs(&payload);
            let credentials = match cosigner {
                None => SorobanCredentials::AddressV2(credentials),
                Some((cosigner_address, cosigner_signer)) => {
                    let delegate = SorobanDelegateSignature {
                        address: cosigner_address.clone(),
                        signature: cosigner_signer.signature_proofs(&payload),
                        nested_delegates: VecM::default(),
                    };
                    SorobanCredentials::AddressWithDelegates(
                        SorobanAddressCredentialsWithDelegates {
                            address_credentials: credentials,
                            delegates: vec![delegate].try_into().expect("delegates"),
                        },
                    )
                }
            };
            SorobanAuthorizationEntry {
                credentials,
                root_invocation: entry.root_invocation.clone(),
            }
        })
        .collect()
}

#[cfg(test)]
mod test {
    //! Feeds the tool's own encodings and auth entries to the built Wasm files on
    //! the test host: everything except the RPC and the transaction envelope.

    use super::*;
    use soroban_sdk::{
        testutils::Address as _, token::StellarAssetClient, Address, Env, Symbol, TryFromVal, Val,
        Vec as SorobanVec,
    };
    use stellar_xdr::{SorobanAuthorizedFunction, SorobanCredentials};

    const V3_WASM: &[u8] =
        include_bytes!("../../../contracts/smart-account/testdata/smart_account_v3.wasm");
    const V4_WASM: &[u8] =
        include_bytes!("../../../deploy/kill-switch-poc/wasm/smart_account_v4.wasm");
    const REGISTRY_WASM: &[u8] =
        include_bytes!("../../../deploy/kill-switch-poc/wasm/pausable_registry.wasm");

    fn vals(env: &Env, items: Vec<ScVal>) -> SorobanVec<Val> {
        let mut out = SorobanVec::new(env);
        for item in items {
            out.push_back(Val::try_from_val(env, &item).unwrap());
        }
        out
    }

    fn ml_dsa65_admin(public_key: &[u8]) -> ScVal {
        let ml_dsa = record(vec![("public_key", bytes(public_key))]);
        list(vec![symbol("MlDsa65"), ml_dsa, list(vec![symbol("Admin")])])
    }

    struct Host {
        env: Env,
        network_id: Hash,
        nonce: std::cell::Cell<i64>,
    }

    impl Host {
        /// Signs like the tool, then invokes `contract.function(args)` as the root call.
        fn call(
            &self,
            account: &Address,
            signer: &KeySigner,
            cosigner: Option<(&ScAddress, &KeySigner)>,
            contract: &Address,
            function: &str,
            args: Vec<ScVal>,
        ) -> bool {
            self.nonce.set(self.nonce.get() + 1);
            let account = ScAddress::from(account);
            let unsigned = SorobanAuthorizationEntry {
                credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                    address: account.clone(),
                    nonce: self.nonce.get(),
                    signature_expiration_ledger: 0,
                    signature: ScVal::Void,
                }),
                root_invocation: SorobanAuthorizedInvocation {
                    function: SorobanAuthorizedFunction::ContractFn(invoke_args(
                        &ScAddress::from(contract),
                        function,
                        args.clone(),
                    )),
                    sub_invocations: VecM::default(),
                },
            };
            let expiration = self.env.ledger().sequence() + 100;
            let signed = sign_entries(
                &self.network_id,
                &[unsigned],
                &account,
                signer,
                expiration,
                cosigner,
            );
            self.env.set_auths(&signed);
            let function = Symbol::new(&self.env, function);
            let args = vals(&self.env, args);
            let result = self
                .env
                .try_invoke_contract::<Val, soroban_sdk::Error>(contract, &function, args);
            result.is_ok()
        }
    }

    #[test]
    fn test_tool_auth_entries_pass_the_kill_switch_contracts() {
        let env = Env::default();
        let host = Host {
            network_id: Hash(env.ledger().network_id().to_array()),
            env,
            nonce: std::cell::Cell::new(0),
        };
        let env = &host.env;
        let pauser_key = KeySigner::ml_dsa65_from_seed([7; 32]);
        let pauser_signers = list(vec![ml_dsa65_admin(&pauser_key.public_key())]);
        let pauser = env.register(V3_WASM, vals(env, vec![pauser_signers, list(vec![])]));
        let registry = env.register(REGISTRY_WASM, (pauser.clone(),));
        let wallet_key =
            KeySigner::Ed25519(Box::new(ed25519_dalek::SigningKey::from_bytes(&[9; 32])));
        let wallet_public: [u8; 32] = wallet_key.public_key().try_into().unwrap();
        let constructor = vec![
            list(vec![ed25519_admin(&wallet_public)]),
            list(vec![]),
            pause_config(&ScAddress::from(&registry), &[5; 32]),
        ];
        let wallet = env.register(V4_WASM, vals(env, constructor));
        let token = env
            .register_stellar_asset_contract_v2(Address::generate(env))
            .address();
        env.mock_all_auths();
        StellarAssetClient::new(env, &token).mint(&wallet, &1_000);
        let to = Address::generate(env);
        let transfer = vec![
            ScVal::Address(ScAddress::from(&wallet)),
            ScVal::Address(ScAddress::from(&to)),
            i128_val(10),
        ];
        let pause = vec![ScVal::Address(ScAddress::from(&wallet)), ScVal::Bool(true)];
        let pauser_address = ScAddress::from(&pauser);
        let cosigner = Some((&pauser_address, &pauser_key));

        assert!(host.call(
            &wallet,
            &wallet_key,
            None,
            &token,
            "transfer",
            transfer.clone()
        ));
        assert!(host.call(
            &pauser,
            &pauser_key,
            None,
            &registry,
            "set_wallet_pause",
            pause
        ));
        assert!(!host.call(
            &wallet,
            &wallet_key,
            None,
            &token,
            "transfer",
            transfer.clone()
        ));
        assert!(host.call(&wallet, &wallet_key, cosigner, &token, "transfer", transfer));
    }
}
