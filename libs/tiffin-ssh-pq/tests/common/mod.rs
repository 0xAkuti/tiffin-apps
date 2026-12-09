//! A composite verifier for the tests, with fips204's ML-DSA-44.

#![allow(dead_code)]

use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Verifier};
use tiffin_ssh_pq::{m_prime, LABEL, MLDSA_PK_LEN, MLDSA_SIG_LEN, M_PRIME_MAX, PK_LEN, SIG_LEN};

pub fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    verify_with_context(public, msg, &[], sig)
}

pub fn verify_with_context(public: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if public.len() != PK_LEN || sig.len() != SIG_LEN {
        return false;
    }
    let mut buf = [0u8; M_PRIME_MAX];
    let n = m_prime(msg, ctx, &mut buf);
    let mp = &buf[..n];
    let Ok(vk) = ml_dsa_44::PublicKey::try_from_bytes(public[..MLDSA_PK_LEN].try_into().unwrap()) else { return false };
    if !vk.verify(mp, sig[..MLDSA_SIG_LEN].try_into().unwrap(), LABEL) {
        return false;
    }
    let Ok(ek) = ed25519_dalek::VerifyingKey::from_bytes(public[MLDSA_PK_LEN..].try_into().unwrap()) else { return false };
    ek.verify_strict(mp, &ed25519_dalek::Signature::from_bytes(sig[MLDSA_SIG_LEN..].try_into().unwrap())).is_ok()
}

/// Bytes from a counter, for test inputs.
pub fn bytes(tag: &str, i: u32, n: usize) -> Vec<u8> {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    let mut h = sha3::Shake256::default();
    h.update(tag.as_bytes());
    h.update(&i.to_le_bytes());
    let mut out = vec![0; n];
    h.finalize_xof().read(&mut out);
    out
}
