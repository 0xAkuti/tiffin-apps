//! age's post-quantum hybrid recipient type, `mlkem768x25519` (C2SP age spec; age v1.3), for
//! the Tiffin age app (Tiffin `docs/age.md`): the identity side only. Senders use plain age.
//!
//! An identity is a 32-byte seed. SHAKE256(seed) gives the ML-KEM-768 seed (d || z, 64 bytes)
//! and then the X25519 private key (32 bytes). The recipient is the ML-KEM-768 encapsulation
//! key followed by the X25519 public key (1216 bytes). A stanza is `-> mlkem768x25519 <enc>`
//! with enc = ML-KEM ciphertext || X25519 ephemeral key (1120 bytes) and a 32-byte body: the
//! file key sealed with HPKE base mode (RFC 9180), KEM MLKEM768-X25519 (0x647a,
//! draft-ietf-hpke-pq, filippo.io/hpke: the X-Wing combiner), HKDF-SHA256, ChaCha20Poly1305,
//! info `age-encryption.org/mlkem768x25519`, empty aad.

#![no_std]

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, DecapsulationKey};
use ml_kem::{B32, Ciphertext, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use sha2::Sha256;
use sha3::digest::{Digest, ExtendableOutput, Update, XofReader};
use sha3::{Sha3_256, Shake256};
use zeroize::{Zeroize, Zeroizing};

/// Recipient (public key) length: ML-KEM-768 encapsulation key, X25519 public key.
pub const PK_LEN: usize = 1184 + 32;
/// Encapsulated key length: ML-KEM-768 ciphertext, X25519 ephemeral public key.
pub const ENC_LEN: usize = 1088 + 32;
/// Stanza type, the first argument.
pub const STANZA_TYPE: &str = "mlkem768x25519";

const MLKEM_CT: usize = 1088;
/// The X-Wing combiner's label.
const LABEL: &[u8] = b"\\.//^\\";
const INFO: &[u8] = b"age-encryption.org/mlkem768x25519";
/// "HPKE" || KEM 0x647a || KDF 0x0001 (HKDF-SHA256) || AEAD 0x0003 (ChaCha20Poly1305).
const SUITE: &[u8] = b"HPKE\x64\x7a\x00\x01\x00\x03";
const HPKE_V1: &[u8] = b"HPKE-v1";

/// An age `mlkem768x25519` identity.
pub struct Identity {
    dk: DecapsulationKey<MlKem768Params>,
    x: x25519_dalek::StaticSecret,
    pk: [u8; PK_LEN],
}

impl Identity {
    /// The identity for a 32-byte seed (age's `AGE-SECRET-KEY-PQ-1…` encodes the seed).
    pub fn from_seed(seed: &[u8; 32]) -> Identity {
        let mut xof = Shake256::default();
        xof.update(seed);
        let mut r = xof.finalize_xof();
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        let mut xs = Zeroizing::new([0u8; 32]);
        r.read(&mut d[..]);
        r.read(&mut z[..]);
        r.read(&mut xs[..]);
        let (dk, ek) = MlKem768::generate_deterministic(&B32::from(*d), &B32::from(*z));
        let x = x25519_dalek::StaticSecret::from(*xs);
        let mut pk = [0u8; PK_LEN];
        pk[..1184].copy_from_slice(ek.as_bytes().as_slice());
        pk[1184..].copy_from_slice(x25519_dalek::PublicKey::from(&x).as_bytes());
        Identity { dk, x, pk }
    }

    /// The recipient: what `age1pq1…` encodes.
    pub fn public_key(&self) -> &[u8; PK_LEN] { &self.pk }

    /// The file key from a stanza's encapsulated key and body, or `None` if the stanza is not
    /// for this identity (or malformed).
    pub fn unwrap(&self, enc: &[u8; ENC_LEN], body: &[u8; 32]) -> Option<[u8; 16]> {
        let ct = Ciphertext::<MlKem768>::try_from(&enc[..MLKEM_CT]).ok()?;
        // ML-KEM decapsulation never fails: a wrong ciphertext gives a random-looking secret
        let mut ss_m = Zeroizing::new([0u8; 32]);
        ss_m.copy_from_slice(self.dk.decapsulate(&ct).ok()?.as_slice());
        let ct_x: [u8; 32] = enc[MLKEM_CT..].try_into().unwrap();
        let ss_x = self.x.diffie_hellman(&x25519_dalek::PublicKey::from(ct_x));
        if !ss_x.was_contributory() {
            return None;
        }
        let mut shared: [u8; 32] = Sha3_256::new()
            .chain_update(&ss_m[..])
            .chain_update(ss_x.as_bytes())
            .chain_update(ct_x)
            .chain_update(&self.pk[1184..])
            .chain_update(LABEL)
            .finalize()
            .into();
        drop(ss_x);

        // RFC 9180 key schedule, base mode (no PSK)
        let psk_id_hash = labeled_extract(b"", b"psk_id_hash", b"");
        let info_hash = labeled_extract(b"", b"info_hash", INFO);
        let mut context = [0u8; 65];
        context[1..33].copy_from_slice(&psk_id_hash);
        context[33..].copy_from_slice(&info_hash);
        let mut secret = labeled_extract(&shared, b"secret", b"");
        shared.zeroize();
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        labeled_expand(&secret, b"key", &context, &mut key);
        labeled_expand(&secret, b"base_nonce", &context, &mut nonce);
        secret.zeroize();

        // the first message's nonce is the base nonce
        let mut file_key: [u8; 16] = body[..16].try_into().unwrap();
        let opened = ChaCha20Poly1305::new(Key::from_slice(&key)).decrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            &[],
            &mut file_key,
            Tag::from_slice(&body[16..]),
        );
        key.zeroize();
        match opened {
            Ok(()) => Some(file_key),
            Err(_) => {
                file_key.zeroize();
                None
            }
        }
    }
}

/// HPKE `LabeledExtract(salt, label, ikm)` with HKDF-SHA256.
fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut h = hmac_extract(salt);
    for part in [HPKE_V1, SUITE, label, ikm] {
        h.update(part);
    }
    h.finish()
}

/// HPKE `LabeledExpand(prk, label, info, len)` with HKDF-SHA256.
fn labeled_expand(prk: &[u8; 32], label: &[u8], info: &[u8], out: &mut [u8]) {
    let len = (out.len() as u16).to_be_bytes();
    Hkdf::<Sha256>::from_prk(prk)
        .expect("a 32-byte PRK")
        .expand_multi_info(&[&len, HPKE_V1, SUITE, label, info], out)
        .expect("short outputs");
}

/// HKDF-Extract over several parts of input keying material, without a buffer.
fn hmac_extract(salt: &[u8]) -> hkdf::HkdfExtract<Sha256> { hkdf::HkdfExtract::<Sha256>::new(Some(salt)) }

trait Finish {
    fn update(&mut self, part: &[u8]);
    fn finish(self) -> [u8; 32];
}

impl Finish for hkdf::HkdfExtract<Sha256> {
    fn update(&mut self, part: &[u8]) { self.input_ikm(part) }

    fn finish(self) -> [u8; 32] { self.finalize().0.into() }
}
