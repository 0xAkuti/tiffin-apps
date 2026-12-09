//! Checked against the COMPSIG-MLDSA44-Ed25519-SHA512 vector that OpenSSH 10.6 tests itself with
//! (regress/unittests/crypto/testdata/draft-ietf-lamps-pq-composite-sigs.json): the same
//! public key from the same seeds, its signatures verify, ours verify, changed ones don't.

mod common;

use base64::Engine;
use common::{verify, verify_with_context};
use tiffin_ssh_pq::mldsa::Cpu;
use tiffin_ssh_pq::{Key, PK_LEN, SIG_LEN};

struct Vector {
    m: Vec<u8>,
    ctx: Vec<u8>,
    pk: Vec<u8>,
    sk: Vec<u8>,
    s: Vec<u8>,
    s_ctx: Vec<u8>,
}

fn vector() -> Vector {
    let j: serde_json::Value = serde_json::from_str(include_str!("data/draft-ietf-lamps-pq-composite-sigs.json")).unwrap();
    let b = |k: &str| base64::engine::general_purpose::STANDARD.decode(j[k].as_str().unwrap()).unwrap();
    Vector { m: b("m"), ctx: b("ctx"), pk: b("pk"), sk: b("sk"), s: b("s"), s_ctx: b("sWithContext") }
}

fn key(v: &Vector) -> Key {
    Key::from_seeds(v.sk[..32].try_into().unwrap(), v.sk[32..].try_into().unwrap(), &mut Cpu)
}

#[test]
fn public_key_from_the_seeds() {
    let v = vector();
    assert_eq!(v.pk.len(), PK_LEN);
    assert_eq!(&key(&v).public()[..], &v.pk[..]);
}

#[test]
fn their_signatures_verify() {
    let v = vector();
    assert!(verify(&v.pk, &v.m, &v.s));
    assert!(verify_with_context(&v.pk, &v.m, &v.ctx, &v.s_ctx));
    assert!(!verify(&v.pk, &v.m, &v.s_ctx));
    assert!(!verify(&v.pk, b"another message", &v.s));
}

#[test]
fn our_signatures_verify() {
    let v = vector();
    let k = key(&v);
    let mut sig = [0u8; SIG_LEN];
    let _ = k.sign(&v.m, &[7; 32], &mut Cpu, &mut sig);
    assert!(verify(&v.pk, &v.m, &sig));
    let mut other = [0u8; SIG_LEN];
    k.sign(&v.m, &[8; 32], &mut Cpu, &mut other);
    assert_ne!(sig[..100], other[..100], "hedged: other randomness, another ML-DSA signature");
    assert_eq!(sig[SIG_LEN - 64..], other[SIG_LEN - 64..], "Ed25519 is deterministic");
    k.sign_with_context(&v.m, &v.ctx, &[0; 32], &mut Cpu, &mut sig);
    assert!(verify_with_context(&v.pk, &v.m, &v.ctx, &sig));
}

#[test]
fn changed_signatures_fail() {
    let v = vector();
    for at in [0, 100, 2419, 2420, 2483] {
        let mut s = v.s.clone();
        s[at] ^= 1;
        assert!(!verify(&v.pk, &v.m, &s), "byte {at} flipped");
    }
    let mut pk = v.pk.clone();
    pk[PK_LEN - 1] ^= 1;
    assert!(!verify(&pk, &v.m, &v.s));
}
