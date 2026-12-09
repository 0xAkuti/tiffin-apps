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

#![no_std]

use ed25519_dalek::Signer;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, Signature, VerifyingKey};
use sha2::{Digest, Sha512};

/// SSH's name for the key and signature type.
pub const SSH_NAME: &str = "ssh-mldsa44-ed25519";
/// ML-DSA-44 public key length.
pub const MLDSA_PK_LEN: usize = 1312;
/// ML-DSA-44 signature length.
pub const MLDSA_SIG_LEN: usize = 2420;
/// Composite public key length.
pub const PK_LEN: usize = MLDSA_PK_LEN + 32;
/// Composite signature length.
pub const SIG_LEN: usize = MLDSA_SIG_LEN + 64;

const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8; 30] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
/// Length of M' with an empty ctx: prefix, label, len(ctx), SHA-512(M).
pub const M_PRIME_LEN: usize = 32 + 30 + 1 + 64;

/// M' for message `msg` and composite context `ctx` (at most 255 bytes; SSH's is empty).
fn m_prime_into(msg: &[u8], ctx: &[u8], out: &mut [u8]) -> usize {
    let n = 32 + 30 + 1 + ctx.len() + 64;
    out[..32].copy_from_slice(PREFIX);
    out[32..62].copy_from_slice(LABEL);
    out[62] = ctx.len() as u8;
    out[63..63 + ctx.len()].copy_from_slice(ctx);
    out[63 + ctx.len()..n].copy_from_slice(&Sha512::digest(msg));
    n
}

/// An `ssh-mldsa44-ed25519` signing key.
pub struct Key {
    mldsa: ExpandedSigningKey<MlDsa44>,
    ed25519: ed25519_dalek::SigningKey,
    public: [u8; PK_LEN],
}

impl Key {
    /// The key for an ML-DSA-44 seed (FIPS 204 KeyGen_internal) and an Ed25519 seed (RFC 8032).
    pub fn from_seeds(mldsa_seed: &[u8; 32], ed25519_seed: &[u8; 32]) -> Self {
        let mldsa = ExpandedSigningKey::<MlDsa44>::from_seed(&(*mldsa_seed).into());
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(ed25519_seed);
        let mut public = [0u8; PK_LEN];
        public[..MLDSA_PK_LEN].copy_from_slice(&mldsa.verifying_key().encode());
        public[MLDSA_PK_LEN..].copy_from_slice(ed25519.verifying_key().as_bytes());
        Key { mldsa, ed25519, public }
    }

    /// The composite public key (1344 bytes).
    pub fn public(&self) -> &[u8; PK_LEN] {
        &self.public
    }

    /// Signs `msg` for SSH (empty ctx). `rnd` is ML-DSA's per-signature randomness (FIPS 204's
    /// hedged signing; all zero gives the deterministic variant).
    pub fn sign(&self, msg: &[u8], rnd: &[u8; 32], sig: &mut [u8; SIG_LEN]) {
        self.sign_with_context(msg, &[], rnd, sig)
    }

    /// Signs `msg` with composite context `ctx` (at most 255 bytes).
    pub fn sign_with_context(&self, msg: &[u8], ctx: &[u8], rnd: &[u8; 32], sig: &mut [u8; SIG_LEN]) {
        assert!(ctx.len() <= 255, "ctx too long");
        let mut buf = [0u8; 32 + 30 + 1 + 255 + 64];
        let n = m_prime_into(msg, ctx, &mut buf);
        let mp = &buf[..n];
        // ML-DSA.Sign(sk, M', ctx = label): Sign_internal over 0 || len(label) || label || M'
        let s = self.mldsa.sign_internal(&[&[0, LABEL.len() as u8], LABEL, mp], &(*rnd).into());
        sig[..MLDSA_SIG_LEN].copy_from_slice(&s.encode());
        sig[MLDSA_SIG_LEN..].copy_from_slice(&self.ed25519.sign(mp).to_bytes());
    }
}

/// Whether `sig` is a valid SSH (empty ctx) signature of `msg` by `public`.
pub fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    verify_with_context(public, msg, &[], sig)
}

/// Whether `sig` is a valid signature of `msg` with composite context `ctx` by `public`.
pub fn verify_with_context(public: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if public.len() != PK_LEN || sig.len() != SIG_LEN || ctx.len() > 255 {
        return false;
    }
    let mut buf = [0u8; 32 + 30 + 1 + 255 + 64];
    let n = m_prime_into(msg, ctx, &mut buf);
    let mp = &buf[..n];
    let Ok(vk) = EncodedVerifyingKey::<MlDsa44>::try_from(&public[..MLDSA_PK_LEN]) else { return false };
    let vk = VerifyingKey::<MlDsa44>::decode(&vk);
    let Ok(es) = EncodedSignature::<MlDsa44>::try_from(&sig[..MLDSA_SIG_LEN]) else { return false };
    let Some(s) = Signature::<MlDsa44>::decode(&es) else { return false };
    if !vk.verify_with_context(mp, LABEL, &s) {
        return false;
    }
    let Ok(ek) = ed25519_dalek::VerifyingKey::from_bytes(public[MLDSA_PK_LEN..].try_into().unwrap()) else {
        return false;
    };
    let es = ed25519_dalek::Signature::from_bytes(sig[MLDSA_SIG_LEN..].try_into().unwrap());
    ek.verify_strict(mp, &es).is_ok()
}
