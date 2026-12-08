//! Proves that a wallet's `__check_auth` can require a co-signature from a
//! version 3 wallet with an ML-DSA-65 signer through `delegate_auth` (CAP-71).

extern crate std;

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractimpl, contracttype,
    crypto::Hash,
    xdr::ScVal,
    Address, Bytes, BytesN, Env, Vec,
};

use crate::{
    auth::proof::SignerProof,
    error::Error,
    tests::test_utils::{
        delegate, protected_invocation, register_pauser_account, signature_proofs, to_sc_val,
        AuthRequest, Credentials, Ed25519TestSigner, MlDsa65TestSigner, Protected, ProtectedClient,
        TestSignerTrait,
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

struct Setup {
    env: Env,
    wallet: Address,
    pauser: Address,
    protected: Address,
    owner: Ed25519TestSigner,
    pauser_key: MlDsa65TestSigner,
}

impl Setup {
    fn new() -> Self {
        let env = Env::default();
        let owner = Ed25519TestSigner::generate(SignerRole::Admin);
        let pauser_key = MlDsa65TestSigner::generate(SignerRole::Admin);
        let pauser = register_pauser_account(&env, &pauser_key);
        let wallet = env.register(CoSignedWallet, (owner.public_key(&env), pauser.clone()));
        let protected = env.register(Protected, ());
        Self {
            env,
            wallet,
            pauser,
            protected,
            owner,
            pauser_key,
        }
    }

    fn request(&self) -> AuthRequest {
        let invocation = protected_invocation(&self.protected, &self.wallet);
        AuthRequest::new(&self.env, &self.wallet, invocation)
    }

    fn owner_signature(&self, payload: &BytesN<32>) -> ScVal {
        let (_, proof) = self.owner.sign(&self.env, payload);
        let SignerProof::Ed25519(signature) = proof else {
            unreachable!()
        };
        to_sc_val(&self.env, signature)
    }

    fn pauser_signature(&self, payload: &BytesN<32>) -> ScVal {
        signature_proofs(&self.env, [self.pauser_key.sign(&self.env, payload)])
    }

    fn call_protected(&self) {
        ProtectedClient::new(&self.env, &self.protected).protected(&self.wallet);
    }
}

#[test]
fn test_wallet_authorizes_with_owner_and_pauser_signatures() {
    let setup = Setup::new();
    let request = setup.request();
    let payload = request.payload(&setup.env, Credentials::WithDelegates);
    let pauser = delegate(&setup.pauser, setup.pauser_signature(&payload));
    setup.env.set_auths(&[request.entry(
        Credentials::WithDelegates,
        setup.owner_signature(&payload),
        std::vec![pauser],
    )]);

    setup.call_protected();
}

#[test]
#[should_panic(expected = "delegated signer has not provided a signature")]
fn test_wallet_rejects_without_pauser_signature() {
    let setup = Setup::new();
    let request = setup.request();
    let payload = request.payload(&setup.env, Credentials::WithDelegates);
    setup.env.set_auths(&[request.entry(
        Credentials::WithDelegates,
        setup.owner_signature(&payload),
        std::vec![],
    )]);

    setup.call_protected();
}

#[test]
#[should_panic(expected = "failed verification\", ML_DSA_65")]
fn test_wallet_rejects_pauser_signature_of_other_payload() {
    let setup = Setup::new();
    let request = setup.request();
    let payload = request.payload(&setup.env, Credentials::WithDelegates);
    let other_payload = setup
        .request()
        .payload(&setup.env, Credentials::WithDelegates);
    let pauser = delegate(&setup.pauser, setup.pauser_signature(&other_payload));
    setup.env.set_auths(&[request.entry(
        Credentials::WithDelegates,
        setup.owner_signature(&payload),
        std::vec![pauser],
    )]);

    setup.call_protected();
}
