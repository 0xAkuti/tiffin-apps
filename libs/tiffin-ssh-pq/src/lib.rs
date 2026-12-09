//! SSH's post-quantum key type `ssh-mldsa44-ed25519` (draft-ietf-sshm-composite-sigs; on by
//! default in OpenSSH 10.6) for the Tiffin SSH app (Tiffin `docs/ssh.md`): the signer's side.
//!
//! The scheme is COMPSIG-MLDSA44-Ed25519-SHA512 (draft-ietf-lamps-pq-composite-sigs): an ML-DSA-44
//! key and an Ed25519 key, each from its own 32-byte seed. Both sign the same message
//! M' = "CompositeAlgorithmSignatures2025" || label || len(ctx) || ctx || SHA-512(M), where the
//! label is "COMPSIG-MLDSA44-Ed25519-SHA512" and SSH's ctx is empty, so M' is 127 bytes.
//! ML-DSA-44 signs M' with the label as its own context; Ed25519 signs M' as it is. A signature
//! is valid only if both halves are.
//!
//! - Public key: ML-DSA-44 public key (1312) || Ed25519 public key (32), 1344 bytes.
//! - Signature: ML-DSA-44 signature (2420) || Ed25519 signature (64), 2484 bytes.
//!
//! In SSH the key blob is string "ssh-mldsa44-ed25519", string public key, and the signature
//! blob is string "ssh-mldsa44-ed25519", string signature.
//!
//! ML-DSA-44 is this crate's own, made for little memory ([`mldsa`]). There is no verifier
//! here: the tests check signatures with fips204 and OpenSSH.

#![no_std]

pub mod mldsa;

use ed25519_dalek::Signer as _;
use mldsa::Permute;
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

/// SSH's name for the key and signature type.
pub const SSH_NAME: &str = "ssh-mldsa44-ed25519";
/// ML-DSA-44 public key length.
pub const MLDSA_PK_LEN: usize = mldsa::PK_LEN;
/// ML-DSA-44 signature length.
pub const MLDSA_SIG_LEN: usize = mldsa::SIG_LEN;
/// Composite public key length.
pub const PK_LEN: usize = MLDSA_PK_LEN + 32;
/// Composite signature length.
pub const SIG_LEN: usize = MLDSA_SIG_LEN + 64;

const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// The composite label, also ML-DSA's context.
pub const LABEL: &[u8; 30] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
/// Longest M' (a ctx of 255 bytes).
pub const M_PRIME_MAX: usize = 32 + 30 + 1 + 255 + 64;

/// M' for message `msg` and composite context `ctx` (at most 255 bytes; SSH's is empty): its
/// length in `out`.
pub fn m_prime(msg: &[u8], ctx: &[u8], out: &mut [u8; M_PRIME_MAX]) -> usize {
    assert!(ctx.len() <= 255, "ctx too long");
    let n = 32 + 30 + 1 + ctx.len() + 64;
    out[..32].copy_from_slice(PREFIX);
    out[32..62].copy_from_slice(LABEL);
    out[62] = ctx.len() as u8;
    out[63..63 + ctx.len()].copy_from_slice(ctx);
    out[63 + ctx.len()..n].copy_from_slice(&Sha512::digest(msg));
    n
}

/// An `ssh-mldsa44-ed25519` signing key: about 4 KB.
pub struct Key {
    mldsa: [u8; mldsa::SK_LEN],
    ed25519: ed25519_dalek::SigningKey,
    public: [u8; PK_LEN],
}

impl Key {
    /// The key for an ML-DSA-44 seed (FIPS 204 KeyGen_internal) and an Ed25519 seed (RFC 8032).
    /// About 56 KiB of stack.
    pub fn from_seeds(mldsa_seed: &[u8; 32], ed25519_seed: &[u8; 32], p: &mut dyn Permute) -> Self {
        let mut key = Key {
            mldsa: [0; mldsa::SK_LEN],
            ed25519: ed25519_dalek::SigningKey::from_bytes(ed25519_seed),
            public: [0; PK_LEN],
        };
        let (pk, ed) = key.public.split_at_mut(MLDSA_PK_LEN);
        mldsa::keygen(mldsa_seed, p, pk.try_into().unwrap(), &mut key.mldsa);
        ed.copy_from_slice(key.ed25519.verifying_key().as_bytes());
        key
    }

    /// The composite public key (1344 bytes).
    pub fn public(&self) -> &[u8; PK_LEN] {
        &self.public
    }

    /// Signs `msg` for SSH (empty ctx). `rnd` is ML-DSA's per-signature randomness (FIPS 204's
    /// hedged signing; all zero gives the deterministic variant). About 56 KiB of stack. Returns
    /// how many attempts ML-DSA took (4.25 on average).
    pub fn sign(&self, msg: &[u8], rnd: &[u8; 32], p: &mut dyn Permute, sig: &mut [u8; SIG_LEN]) -> u16 {
        self.sign_with_context(msg, &[], rnd, p, sig)
    }

    /// Signs `msg` with composite context `ctx` (at most 255 bytes).
    pub fn sign_with_context(&self, msg: &[u8], ctx: &[u8], rnd: &[u8; 32], p: &mut dyn Permute, sig: &mut [u8; SIG_LEN]) -> u16 {
        let mut buf = [0u8; M_PRIME_MAX];
        let n = m_prime(msg, ctx, &mut buf);
        let mp = &buf[..n];
        let (ml, ed) = sig.split_at_mut(MLDSA_SIG_LEN);
        // ML-DSA.Sign(sk, M', ctx = label)
        let attempts = mldsa::sign(&self.mldsa, mp, LABEL, rnd, p, ml.try_into().unwrap());
        ed.copy_from_slice(&self.ed25519.sign(mp).to_bytes());
        attempts
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.mldsa.zeroize();
    }
}
