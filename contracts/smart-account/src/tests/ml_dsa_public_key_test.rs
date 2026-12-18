extern crate std;

use sha2::{Digest as _, Sha256};
use soroban_sdk::{map, testutils::BytesN as _, vec, Address, BytesN, Env, IntoVal, Vec};

use crate::{
    account::{SmartAccount, SmartAccountClient},
    auth::proof::{MlDsa65Proof, MlDsa87Proof, SignatureProofs, SignerProof},
    stored_signer::signer_to_stored_val,
    tests::test_utils::{get_token_auth_context, setup, Ed25519TestSigner, TestSignerTrait as _},
};
use smart_account_interfaces::{
    Ed25519Signer, MlDsa65PublicKey, MlDsa65Signer, MlDsa87PublicKey, MlDsa87Signer,
    MultisigMember, MultisigSigner, NewMultisigMember, NewMultisigSigner, NewSigner, Signer,
    SignerKey, SignerRole, SmartAccountError,
};

#[derive(Clone, Copy, Debug)]
enum ParameterSet {
    MlDsa65,
    MlDsa87,
}

impl ParameterSet {
    fn coefficients(self) -> usize {
        match self {
            Self::MlDsa65 => 6 * 256,
            Self::MlDsa87 => 8 * 256,
        }
    }

    fn new_signer(self, env: &Env, public_key: &[u8]) -> NewSigner {
        match self {
            Self::MlDsa65 => NewSigner::MlDsa65(
                MlDsa65PublicKey::new(BytesN::from_array(env, &public_key.try_into().unwrap())),
                SignerRole::Admin,
            ),
            Self::MlDsa87 => NewSigner::MlDsa87(
                MlDsa87PublicKey::new(BytesN::from_array(env, &public_key.try_into().unwrap())),
                SignerRole::Admin,
            ),
        }
    }

    fn new_member(self, env: &Env, public_key: &[u8]) -> NewMultisigMember {
        match self {
            Self::MlDsa65 => NewMultisigMember::MlDsa65(MlDsa65PublicKey::new(BytesN::from_array(
                env,
                &public_key.try_into().unwrap(),
            ))),
            Self::MlDsa87 => NewMultisigMember::MlDsa87(MlDsa87PublicKey::new(BytesN::from_array(
                env,
                &public_key.try_into().unwrap(),
            ))),
        }
    }

    fn signer(self, public_key_hash: BytesN<32>) -> Signer {
        match self {
            Self::MlDsa65 => {
                Signer::MlDsa65(MlDsa65Signer::new(public_key_hash), SignerRole::Admin)
            }
            Self::MlDsa87 => {
                Signer::MlDsa87(MlDsa87Signer::new(public_key_hash), SignerRole::Admin)
            }
        }
    }

    fn member(self, public_key_hash: BytesN<32>) -> MultisigMember {
        match self {
            Self::MlDsa65 => MultisigMember::MlDsa65(MlDsa65Signer::new(public_key_hash)),
            Self::MlDsa87 => MultisigMember::MlDsa87(MlDsa87Signer::new(public_key_hash)),
        }
    }

    fn key(self, public_key_hash: BytesN<32>) -> SignerKey {
        match self {
            Self::MlDsa65 => SignerKey::MlDsa65(public_key_hash),
            Self::MlDsa87 => SignerKey::MlDsa87(public_key_hash),
        }
    }

    fn proof(self, env: &Env, public_key: &[u8]) -> SignerProof {
        match self {
            Self::MlDsa65 => SignerProof::MlDsa65(MlDsa65Proof {
                public_key: BytesN::from_array(env, &public_key.try_into().unwrap()),
                signature: BytesN::random(env),
            }),
            Self::MlDsa87 => SignerProof::MlDsa87(MlDsa87Proof {
                public_key: BytesN::from_array(env, &public_key.try_into().unwrap()),
                signature: BytesN::random(env),
            }),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Registration {
    TopLevel,
    NewMultisigMember,
    UpdatedMultisigMember,
}

#[derive(Clone, Copy, Debug)]
enum Authentication {
    TopLevel,
    MultisigMember,
}

fn public_key(t1: &[u16]) -> std::vec::Vec<u8> {
    let mut bytes = std::vec![0x5A; 32];
    for group in t1.as_chunks::<4>().0 {
        let packed = group
            .iter()
            .enumerate()
            .fold(0u64, |acc, (i, c)| acc | (u64::from(*c) << (10 * i)));
        bytes.extend_from_slice(&packed.to_le_bytes()[..5]);
    }
    bytes
}

fn cases(n: usize) -> std::vec::Vec<(&'static str, std::vec::Vec<u16>, bool)> {
    let fill = |value: u16| std::vec![value; n];
    let alternating = |even: u16, odd: u16| {
        (0..n)
            .map(|i| if i % 2 == 0 { even } else { odd })
            .collect()
    };
    let flagged_then_ordinary = |value: u16, flagged: usize| {
        (0..n)
            .map(|i| if i < flagged { value } else { 300 })
            .collect()
    };
    std::vec![
        ("all 0", fill(0), false),
        ("all 1023", fill(1023), false),
        ("alternating 0 and 1023", alternating(0, 1023), false),
        ("all 15", fill(15), false),
        ("all 16", fill(16), true),
        ("all 1007", fill(1007), true),
        ("all 1008", fill(1008), false),
        ("all 511", fill(511), false),
        ("all 512", fill(512), false),
        ("alternating 511 and 512", alternating(511, 512), false),
        ("all 495", fill(495), true),
        ("all 496", fill(496), false),
        ("all 527", fill(527), false),
        ("all 528", fill(528), true),
        ("an eighth at 0", flagged_then_ordinary(0, n / 8), true),
        (
            "one more than an eighth at 0",
            flagged_then_ordinary(0, n / 8 + 1),
            false,
        ),
        ("an eighth at 512", flagged_then_ordinary(512, n / 8), true),
        (
            "one more than an eighth at 512",
            flagged_then_ordinary(512, n / 8 + 1),
            false,
        ),
    ]
}

fn register(
    env: &Env,
    registration: Registration,
    set: ParameterSet,
    public_key: &[u8],
) -> Result<(), SmartAccountError> {
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let classic = NewMultisigMember::Ed25519(Ed25519Signer::new(
        Ed25519TestSigner::generate(SignerRole::Admin).public_key(env),
    ));
    let existing_id = BytesN::random(env);
    let existing = NewSigner::Multisig(
        NewMultisigSigner::new(existing_id.clone(), vec![env, classic.clone()], 1),
        SignerRole::Admin,
    );
    let contract_id = env.register(
        SmartAccount,
        (
            vec![env, admin.new_signer(env), existing],
            Vec::<Address>::new(env),
        ),
    );
    let client = SmartAccountClient::new(env, &contract_id);
    let member = set.new_member(env, public_key);
    env.mock_all_auths();

    let result = match registration {
        Registration::TopLevel => client.try_add_signer(&set.new_signer(env, public_key)),
        Registration::NewMultisigMember => client.try_add_signer(&NewSigner::Multisig(
            NewMultisigSigner::new(BytesN::random(env), vec![env, member, classic], 2),
            SignerRole::Admin,
        )),
        Registration::UpdatedMultisigMember => client.try_update_signer(&NewSigner::Multisig(
            NewMultisigSigner::new(existing_id, vec![env, classic, member], 2),
            SignerRole::Admin,
        )),
    };
    match result {
        Ok(Ok(())) => Ok(()),
        Err(Ok(error)) => Err(error),
        other => panic!("{other:?}"),
    }
}

fn authenticate_stored(
    env: &Env,
    authentication: Authentication,
    set: ParameterSet,
    public_key: &[u8],
) -> Result<(), SmartAccountError> {
    let public_key_hash = BytesN::from_array(env, &Sha256::digest(public_key).into());
    let multisig_id = BytesN::random(env);
    let (signer, key, proof) = match authentication {
        Authentication::TopLevel => (
            set.signer(public_key_hash.clone()),
            set.key(public_key_hash),
            set.proof(env, public_key),
        ),
        Authentication::MultisigMember => (
            Signer::Multisig(
                MultisigSigner::new(
                    multisig_id.clone(),
                    vec![env, set.member(public_key_hash.clone())],
                    1,
                ),
                SignerRole::Admin,
            ),
            SignerKey::Multisig(multisig_id),
            SignerProof::Multisig(map![
                env,
                (set.key(public_key_hash), set.proof(env, public_key))
            ]),
        ),
    };
    let admin = Ed25519TestSigner::generate(SignerRole::Admin);
    let contract_id = env.register(
        SmartAccount,
        (vec![env, admin.new_signer(env)], Vec::<Address>::new(env)),
    );
    env.as_contract(&contract_id, || {
        env.storage()
            .persistent()
            .set(&key, &signer_to_stored_val(env, &signer));
    });
    match env.try_invoke_contract_check_auth::<SmartAccountError>(
        &contract_id,
        &BytesN::random(env),
        SignatureProofs(map![env, (key, proof)]).into_val(env),
        &vec![env, get_token_auth_context(env)],
    ) {
        Ok(()) => Ok(()),
        Err(Ok(error)) => Err(error),
        other => panic!("{other:?}"),
    }
}

#[test]
fn test_ml_dsa_public_key_rejected_when_over_an_eighth_of_t1_coefficients_are_near_0_511_512_or_1023(
) {
    for set in [ParameterSet::MlDsa65, ParameterSet::MlDsa87] {
        for (name, t1, accepted) in cases(set.coefficients()) {
            let public_key = public_key(&t1);
            let expected = if accepted {
                Ok(())
            } else {
                Err(SmartAccountError::InvalidPublicKey)
            };
            for registration in [
                Registration::TopLevel,
                Registration::NewMultisigMember,
                Registration::UpdatedMultisigMember,
            ] {
                let env = setup();
                assert_eq!(
                    register(&env, registration, set, &public_key),
                    expected,
                    "{set:?}, {name}, {registration:?}"
                );
            }
        }
    }
}

#[test]
fn test_ml_dsa_stored_without_key_check_rejected_at_authentication() {
    for set in [ParameterSet::MlDsa65, ParameterSet::MlDsa87] {
        let public_key = public_key(&std::vec![0; set.coefficients()]);
        for authentication in [Authentication::TopLevel, Authentication::MultisigMember] {
            let env = setup();
            assert_eq!(
                authenticate_stored(&env, authentication, set, &public_key),
                Err(SmartAccountError::InvalidPublicKey),
                "{set:?}, {authentication:?}"
            );
        }
    }
}
