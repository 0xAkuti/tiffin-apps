//! The ML-DSA-44 here against NIST's vectors (as OpenSSH 10.6 tests libcrux with them:
//! regress/unittests/crypto/testdata/nistkats-44.json) and byte for byte against fips204.

mod common;

use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer};
use sha3::{Digest, Sha3_256};
use tiffin_ssh_pq::mldsa::{self, Cpu, Permute, PK_LEN, SIG_LEN, SK_LEN};

fn h(b: &[u8]) -> String {
    hex::encode(Sha3_256::digest(b))
}

fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    b.try_into().unwrap()
}

#[test]
fn nist_vectors() {
    let kats: serde_json::Value = serde_json::from_str(include_str!("data/nistkats-44.json")).unwrap();
    let kats = kats.as_array().unwrap();
    assert_eq!(kats.len(), 100);
    for (i, k) in kats.iter().enumerate() {
        let x = |n: &str| hex::decode(k[n].as_str().unwrap()).unwrap();
        let (mut pk, mut sk) = ([0u8; PK_LEN], [0u8; SK_LEN]);
        mldsa::keygen(&arr(&x("key_generation_seed")), &mut Cpu, &mut pk, &mut sk);
        assert_eq!(h(&pk), k["sha3_256_hash_of_verification_key"], "pk {i}");
        assert_eq!(h(&sk), k["sha3_256_hash_of_signing_key"], "sk {i}");
        let mut sig = [0u8; SIG_LEN];
        mldsa::sign(&sk, &x("message"), &[], &arr(&x("signing_randomness")), &mut Cpu, &mut sig);
        assert_eq!(h(&sig), k["sha3_256_hash_of_signature"], "signature {i}");
    }
}

/// Counts the states it is given at once, to see the batches.
struct Counting(Vec<usize>);

impl Permute for Counting {
    fn permute(&mut self, states: &mut [[u64; 25]]) {
        self.0.push(states.len());
        Cpu.permute(states)
    }
}

#[test]
fn same_bytes_as_fips204() {
    for i in 0..60 {
        let xi: [u8; 32] = arr(&common::bytes("xi", i, 32));
        let (fpk, fsk) = ml_dsa_44::KG::keygen_from_seed(&xi);
        let (mut pk, mut sk) = ([0u8; PK_LEN], [0u8; SK_LEN]);
        mldsa::keygen(&xi, &mut Cpu, &mut pk, &mut sk);
        assert_eq!(pk, fpk.into_bytes(), "pk {i}");
        assert_eq!(sk, fsk.clone().into_bytes(), "sk {i}");
        let msg = common::bytes("msg", i, (i * 37 % 300) as usize);
        let ctx = common::bytes("ctx", i, (i * 13 % 40) as usize);
        let rnd: [u8; 32] = if i % 5 == 0 { [0; 32] } else { arr(&common::bytes("rnd", i, 32)) };
        let mut sig = [0u8; SIG_LEN];
        let mut p = Counting(vec![]);
        mldsa::sign(&sk, &msg, &ctx, &rnd, &mut p, &mut sig);
        assert_eq!(sig, fsk.try_sign_with_seed(&rnd, &msg, &ctx).unwrap(), "signature {i}");
        // ExpandA's 16 streams go together (5 blocks or so), then ExpandMask's 4 (5 blocks a try)
        let a = p.0.iter().take_while(|&&n| n == 16).count();
        assert!((5..=7).contains(&a), "{:?}", p.0);
        assert!(p.0[a..].iter().all(|&n| n == 4) && (p.0.len() - a) % 5 == 0, "{:?}", p.0);
    }
}
