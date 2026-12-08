//! Proves that a wallet's `__check_auth` can require a co-signature from a
//! version 3 wallet with an ML-DSA-65 signer through `delegate_auth` (CAP-71).

extern crate std;

use sha2::{Digest, Sha256};
use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractimpl, contracttype,
    crypto::Hash,
    map,
    xdr::{
        self, HashIdPreimage, HashIdPreimageSorobanAuthorizationWithAddress, InvokeContractArgs,
        Limits, ScAddress, ScVal, SorobanAddressCredentials,
        SorobanAddressCredentialsWithDelegates, SorobanAuthorizationEntry,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials,
        SorobanDelegateSignature, StringM, VecM, WriteXdr,
    },
    Address, Bytes, BytesN, Env, IntoVal, TryFromVal, Val, Vec,
};

use crate::{
    auth::proof::{SignatureProofs, SignerProof},
    error::Error,
    tests::{
        test_utils::{Ed25519TestSigner, MlDsa65TestSigner, TestSignerTrait},
        upgrade_test::v3,
    },
};
use smart_account_interfaces::SignerRole;

#[contracttype]
enum CoSignedWalletKey {
    Owner,
    CoSigner,
}

/// Test-only wallet: one Ed25519 owner, plus the co-signer's approval of the
/// same payload through the host's delegation call.
#[contract]
pub struct CoSignedWallet;

#[contractimpl]
impl CoSignedWallet {
    pub fn __constructor(env: Env, owner: BytesN<32>, cosigner: Address) {
        let storage = env.storage().instance();
        storage.set(&CoSignedWalletKey::Owner, &owner);
        storage.set(&CoSignedWalletKey::CoSigner, &cosigner);
    }
}

#[contractimpl]
impl CustomAccountInterface for CoSignedWallet {
    type Signature = BytesN<64>;
    type Error = Error;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: BytesN<64>,
        _auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        let storage = env.storage().instance();
        let owner: BytesN<32> = storage.get(&CoSignedWalletKey::Owner).unwrap();
        env.crypto().ed25519_verify(
            &owner,
            &Bytes::from(signature_payload.to_bytes()),
            &signature,
        );
        let cosigner: Address = storage.get(&CoSignedWalletKey::CoSigner).unwrap();
        env.custom_account().delegate_auth(&cosigner);
        Ok(())
    }
}

#[contract]
pub struct Protected;

#[contractimpl]
impl Protected {
    pub fn protected(account: Address) {
        account.require_auth();
    }
}

struct Setup {
    env: Env,
    wallet: Address,
    pauser: Address,
    protected: Address,
    owner: Ed25519TestSigner,
    pauser_key: MlDsa65TestSigner,
}

fn setup() -> Setup {
    let env = Env::default();
    let owner = Ed25519TestSigner::generate(SignerRole::Admin);
    let pauser_key = MlDsa65TestSigner::generate(SignerRole::Admin);
    let pauser = env.register(
        v3::WASM,
        (
            soroban_sdk::vec![&env, pauser_key.into_signer(&env)],
            Vec::<Address>::new(&env),
        ),
    );
    let wallet = env.register(CoSignedWallet, (owner.public_key(&env), pauser.clone()));
    let protected = env.register(Protected, ());
    Setup {
        env,
        wallet,
        pauser,
        protected,
        owner,
        pauser_key,
    }
}

fn to_sc_val<T: IntoVal<Env, Val>>(env: &Env, value: T) -> ScVal {
    ScVal::try_from_val(env, &value.into_val(env)).unwrap()
}

fn protected_invocation(setup: &Setup) -> SorobanAuthorizedInvocation {
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::from(&setup.protected),
            function_name: StringM::try_from("protected").unwrap().into(),
            args: std::vec![ScVal::Address(ScAddress::from(&setup.wallet))]
                .try_into()
                .unwrap(),
        }),
        sub_invocations: VecM::default(),
    }
}

/// The payload both the wallet and its delegate sign when delegates are attached.
fn payload_with_address(
    setup: &Setup,
    nonce: i64,
    expiration: u32,
    invocation: &SorobanAuthorizedInvocation,
) -> BytesN<32> {
    let preimage = HashIdPreimage::SorobanAuthorizationWithAddress(
        HashIdPreimageSorobanAuthorizationWithAddress {
            network_id: xdr::Hash(setup.env.ledger().network_id().to_array()),
            nonce,
            signature_expiration_ledger: expiration,
            address: ScAddress::from(&setup.wallet),
            invocation: invocation.clone(),
        },
    );
    let digest: [u8; 32] = Sha256::digest(preimage.to_xdr(Limits::none()).unwrap()).into();
    BytesN::from_array(&setup.env, &digest)
}

fn pauser_signature(setup: &Setup, payload: &BytesN<32>) -> ScVal {
    let (key, proof) = setup.pauser_key.sign(&setup.env, payload);
    to_sc_val(&setup.env, SignatureProofs(map![&setup.env, (key, proof)]))
}

fn owner_signature(setup: &Setup, payload: &BytesN<32>) -> ScVal {
    let (_, proof) = setup.owner.sign(&setup.env, payload);
    let SignerProof::Ed25519(signature) = proof else {
        unreachable!()
    };
    to_sc_val(&setup.env, signature)
}

fn auth_entry(
    setup: &Setup,
    owner_signature: ScVal,
    delegates: std::vec::Vec<SorobanDelegateSignature>,
    nonce: i64,
    expiration: u32,
    invocation: SorobanAuthorizedInvocation,
) -> SorobanAuthorizationEntry {
    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::AddressWithDelegates(
            SorobanAddressCredentialsWithDelegates {
                address_credentials: SorobanAddressCredentials {
                    address: ScAddress::from(&setup.wallet),
                    nonce,
                    signature_expiration_ledger: expiration,
                    signature: owner_signature,
                },
                delegates: delegates.try_into().unwrap(),
            },
        ),
        root_invocation: invocation,
    }
}

fn pauser_delegate(setup: &Setup, signature: ScVal) -> SorobanDelegateSignature {
    SorobanDelegateSignature {
        address: ScAddress::from(&setup.pauser),
        signature,
        nested_delegates: VecM::default(),
    }
}

const NONCE: i64 = 7;

fn expiration(setup: &Setup) -> u32 {
    setup.env.ledger().sequence() + 100
}

#[test]
fn test_wallet_authorizes_with_owner_and_pauser_signatures() {
    let setup = setup();
    let invocation = protected_invocation(&setup);
    let payload = payload_with_address(&setup, NONCE, expiration(&setup), &invocation);
    let delegate = pauser_delegate(&setup, pauser_signature(&setup, &payload));
    setup.env.set_auths(&[auth_entry(
        &setup,
        owner_signature(&setup, &payload),
        std::vec![delegate],
        NONCE,
        expiration(&setup),
        invocation,
    )]);

    ProtectedClient::new(&setup.env, &setup.protected).protected(&setup.wallet);
}

#[test]
#[should_panic(expected = "delegated signer has not provided a signature")]
fn test_wallet_rejects_without_pauser_signature() {
    let setup = setup();
    let invocation = protected_invocation(&setup);
    let payload = payload_with_address(&setup, NONCE, expiration(&setup), &invocation);
    setup.env.set_auths(&[auth_entry(
        &setup,
        owner_signature(&setup, &payload),
        std::vec![],
        NONCE,
        expiration(&setup),
        invocation,
    )]);

    ProtectedClient::new(&setup.env, &setup.protected).protected(&setup.wallet);
}

#[test]
#[should_panic(expected = "failed verification\", ML_DSA_65")]
fn test_wallet_rejects_pauser_signature_of_other_payload() {
    let setup = setup();
    let invocation = protected_invocation(&setup);
    let payload = payload_with_address(&setup, NONCE, expiration(&setup), &invocation);
    let other_payload = payload_with_address(&setup, NONCE + 1, expiration(&setup), &invocation);
    let delegate = pauser_delegate(&setup, pauser_signature(&setup, &other_payload));
    setup.env.set_auths(&[auth_entry(
        &setup,
        owner_signature(&setup, &payload),
        std::vec![delegate],
        NONCE,
        expiration(&setup),
        invocation,
    )]);

    ProtectedClient::new(&setup.env, &setup.protected).protected(&setup.wallet);
}
