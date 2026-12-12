//! Nostr on the Dabao (Tiffin `docs/nostr.md`): the key of the recovery phrase (NIP-06), event
//! signatures (BIP340 Schnorr over the event id, NIP-01) and NIP-44 v2 encryption, plus the
//! requests the Tiffin nostr app answers ([`handle`]).
//!
//! The key: `m/44'/1237'/0'/0/0` of the device's BIP39 seed ([`PATH`]), as NIP-06 says, so any
//! Nostr app that takes a recovery phrase makes the same key. The app's manifest names the branch
//! `m/44'/1237'` (`wallets`); the key service keeps the key and signs ([`Device`]). The functions
//! on a [`SigningKey`] do the same in software, for tests and host tools.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
pub use k256::schnorr::SigningKey;
use k256::{PublicKey, SecretKey};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const HARDENED: u32 = 0x8000_0000;
/// BIP44 coin type of Nostr (NIP-06): the branch `m/44'/1237'`.
pub const COIN: u32 = 1237;
/// The Nostr key's path: account 0, then `0/0` (NIP-06).
pub const PATH: [u32; 5] = [44 | HARDENED, COIN | HARDENED, HARDENED, 0, 0];

/// A secret key as a BIP340 key (its x-only public key is the Nostr public key).
pub fn signing_key(k: &SecretKey) -> Option<SigningKey> {
    let bytes = Zeroizing::new(k.to_bytes());
    SigningKey::from_bytes(&bytes[..]).ok()
}

/// The x-only public key: what Nostr calls the public key (hex in events, `npub` in NIP-19).
pub fn public(k: &SigningKey) -> [u8; 32] { k.verifying_key().to_bytes().into() }

/// The BIP340 signature of an event id (`aux`: 32 fresh random bytes).
pub fn sign(k: &SigningKey, id: &[u8; 32], aux: &[u8; 32]) -> Option<[u8; 64]> {
    k.sign_raw(id, aux).ok().map(|s| s.to_bytes())
}

// ---- NIP-44 v2 ----

pub const NIP44_VERSION: u8 = 2;
/// The longest plaintext NIP-44 allows.
pub const NIP44_MAX_PLAINTEXT: usize = 65535;

/// The x coordinate of the point `k` shares with `peer` (an x-only public key).
pub fn shared_x(k: &SigningKey, peer: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    let mut sec1 = [2u8; 33];
    sec1[1..].copy_from_slice(peer);
    let peer = PublicKey::from_sec1_bytes(&sec1).ok()?;
    let secret = SecretKey::from_bytes(&k.to_bytes()).ok()?;
    let shared = k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    Some(Zeroizing::new((*shared.raw_secret_bytes()).into()))
}

/// NIP-44's conversation key from the shared point's x: HKDF-extract (salt `nip44-v2`). The
/// same in both directions.
pub fn conversation_key_of(shared_x: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(b"nip44-v2"), shared_x);
    Zeroizing::new(prk.into())
}

/// NIP-44's conversation key of `k` with `peer` (an x-only public key).
pub fn conversation_key(k: &SigningKey, peer: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    shared_x(k, peer).map(|x| conversation_key_of(&x))
}

/// (ChaCha20 key, ChaCha20 nonce, HMAC key) for one message: HKDF-expand of the conversation
/// key with the message's nonce.
pub fn message_keys(conversation: &[u8; 32], nonce: &[u8; 32]) -> Zeroizing<[u8; 76]> {
    let hk = Hkdf::<Sha256>::from_prk(conversation).expect("32-byte prk");
    let mut out = Zeroizing::new([0u8; 76]);
    hk.expand(nonce, &mut out[..]).expect("76 bytes");
    out
}

/// The padded length of a plaintext of `n` bytes (1..=65535).
pub fn padded_len(n: usize) -> usize {
    if n <= 32 {
        return 32;
    }
    let next_power = 1usize << (usize::BITS - (n - 1).leading_zeros());
    let chunk = if next_power <= 256 { 32 } else { next_power / 8 };
    chunk * ((n - 1) / chunk + 1)
}

fn mac(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    m.update(nonce);
    m.update(ciphertext);
    m.finalize().into_bytes().into()
}

fn chacha(keys: &[u8; 76], data: &mut [u8]) {
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    let mut c = chacha20::ChaCha20::new(keys[..32].into(), keys[32..44].into());
    c.apply_keystream(data);
}

/// The NIP-44 v2 payload, in bytes (version, nonce, ciphertext, MAC: base64 of it is what goes
/// in an event). None for an empty or too long plaintext.
pub fn encrypt(conversation: &[u8; 32], nonce: &[u8; 32], plaintext: &[u8]) -> Option<Vec<u8>> {
    if plaintext.is_empty() || plaintext.len() > NIP44_MAX_PLAINTEXT {
        return None;
    }
    let keys = message_keys(conversation, nonce);
    let mut padded = Zeroizing::new(vec![0u8; 2 + padded_len(plaintext.len())]);
    padded[..2].copy_from_slice(&(plaintext.len() as u16).to_be_bytes());
    padded[2..2 + plaintext.len()].copy_from_slice(plaintext);
    let mut ct = padded.to_vec();
    chacha(&keys, &mut ct);
    let tag = mac(&keys[44..], nonce, &ct);
    Some([&[NIP44_VERSION][..], nonce, &ct, &tag].concat())
}

/// Why a payload doesn't decrypt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nip44Error {
    /// Not version 2 (NIP-44's only version).
    Version,
    /// Too short or too long to be a payload.
    Length,
    /// The MAC doesn't match: not for this conversation, or changed.
    Mac,
    /// The padding is wrong.
    Padding,
}

/// The plaintext of a NIP-44 v2 payload (bytes, not base64).
pub fn decrypt(conversation: &[u8; 32], payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, Nip44Error> {
    match payload.first() {
        Some(&NIP44_VERSION) => {}
        _ => return Err(Nip44Error::Version),
    }
    // version, nonce, at least 2 + 32 padded bytes, MAC
    if payload.len() < 1 + 32 + 34 + 32 || payload.len() > 1 + 32 + 2 + 65536 + 32 {
        return Err(Nip44Error::Length);
    }
    let nonce: [u8; 32] = payload[1..33].try_into().unwrap();
    let (ct, tag) = payload[33..].split_at(payload.len() - 33 - 32);
    let keys = message_keys(conversation, &nonce);
    if !bool::from(mac(&keys[44..], &nonce, ct).ct_eq(tag)) {
        return Err(Nip44Error::Mac);
    }
    let mut padded = Zeroizing::new(ct.to_vec());
    chacha(&keys, &mut padded);
    let n = u16::from_be_bytes([padded[0], padded[1]]) as usize;
    if n == 0 || padded.len() != 2 + padded_len(n) {
        return Err(Nip44Error::Padding);
    }
    Ok(Zeroizing::new(padded[2..2 + n].to_vec()))
}

// ---- the app's requests ----

pub const OK: u8 = 0;
pub const BAD_REQUEST: u8 = 1;
pub const NO_TOUCH: u8 = 2;
pub const NO_KEY: u8 = 3;
pub const BUSY: u8 = 4;
pub const REFUSED: u8 = 5;
pub const UNDECRYPTABLE: u8 = 6;

pub const OP_KEY: u8 = 1;
pub const OP_SIGN: u8 = 2;
pub const OP_ENCRYPT: u8 = 3;
pub const OP_DECRYPT: u8 = 4;

/// The longest plaintext the app encrypts or gives back: its NIP-44 payload and the reply
/// header fit a router frame (2048 bytes).
pub const MAX_PLAINTEXT: usize = 1792;
/// The longest payload it decrypts (bytes): a request frame less the op and the peer key.
pub const MAX_PAYLOAD: usize = 2048 - 1 - 32;

/// How a touch wait ended, as the reply says it (the SSH and age apps say the same).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approved {
    /// A tap: this request only.
    Tap,
    /// A hold: this request, and the app is unlocked for `secs` more.
    Opened { secs: u16 },
    /// The app was unlocked: no touch; `secs` remain.
    Window { secs: u16 },
}

/// Why nobody approved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotApproved {
    NoTouch,
    Busy,
    Refused,
}

/// What the app needs from the device. The Nostr key ([`PATH`]) stays in the key service.
pub trait Device {
    /// The Nostr public key, x-only (None: no seed yet, or the key service refused).
    fn public(&mut self) -> Option<[u8; 32]>;
    /// The BIP340 signature of `id` with the Nostr key (`aux`: 32 fresh random bytes).
    fn sign(&mut self, id: &[u8; 32], aux: &[u8; 32]) -> Option<[u8; 64]>;
    /// The x coordinate of the point the Nostr key shares with `peer` (x-only); None for a
    /// peer key that isn't a point.
    fn shared_x(&mut self, peer: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>>;
    /// Waits for the owner's touch, or the app's open window.
    fn approve(&mut self, what: Op) -> Result<Approved, NotApproved>;
    /// 32 fresh random bytes.
    fn random(&mut self) -> Option<[u8; 32]>;
}

/// What a touch approves, for the device's log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Sign,
    Encrypt,
    Decrypt,
}

fn approved_header(a: Approved) -> [u8; 4] {
    let (how, secs) = match a {
        Approved::Tap => (0u8, 0u16),
        Approved::Opened { secs } => (1, secs),
        Approved::Window { secs } => (2, secs),
    };
    let s = secs.to_le_bytes();
    [OK, how, s[0], s[1]]
}

fn refusal(e: NotApproved) -> Vec<u8> {
    vec![match e {
        NotApproved::NoTouch => NO_TOUCH,
        NotApproved::Busy => BUSY,
        NotApproved::Refused => REFUSED,
    }]
}

/// Answers one request (op u8, then its data) with a status byte and data:
///
/// | Op | Request | Reply on ok |
/// | --- | --- | --- |
/// | 1 key | - | public key (32, x-only) |
/// | 2 sign | event id (32) | how u8, seconds u16le, BIP340 signature (64) |
/// | 3 encrypt | peer public key (32), plaintext (1-1792) | how, seconds, NIP-44 v2 payload (bytes) |
/// | 4 decrypt | peer public key (32), NIP-44 v2 payload (bytes, up to 2015) | how, seconds, plaintext |
///
/// `how`: 0 a tap, 1 a hold that unlocked the app, 2 the app was unlocked; `seconds`: left
/// unlocked. Every op but `key` waits for a touch (or the open window).
pub fn handle<D: Device>(request: &[u8], dev: &mut D) -> Vec<u8> {
    let Some((&op, data)) = request.split_first() else { return vec![BAD_REQUEST] };
    // check the request before asking for a touch: a touch is never spent on a bad request
    let ok = match op {
        OP_KEY => data.is_empty(),
        OP_SIGN => data.len() == 32,
        OP_ENCRYPT => data.len() > 32 && data.len() - 32 <= MAX_PLAINTEXT,
        OP_DECRYPT => data.len() > 32 && data.len() - 32 <= MAX_PAYLOAD,
        _ => false,
    };
    if !ok {
        return vec![BAD_REQUEST];
    }
    let Some(me) = dev.public() else { return vec![NO_KEY] };
    let peer = || -> [u8; 32] { data[..32].try_into().unwrap() };
    let conversation = |dev: &mut D| dev.shared_x(&peer()).map(|x| conversation_key_of(&x));
    match op {
        OP_KEY => [&[OK][..], &me].concat(),
        OP_SIGN => {
            let id: [u8; 32] = data.try_into().unwrap();
            let a = match dev.approve(Op::Sign) {
                Ok(a) => a,
                Err(e) => return refusal(e),
            };
            let Some(aux) = dev.random() else { return vec![NO_KEY] };
            match dev.sign(&id, &aux) {
                Some(sig) => [&approved_header(a)[..], &sig].concat(),
                None => vec![NO_KEY],
            }
        }
        OP_ENCRYPT => {
            let Some(conv) = conversation(dev) else { return vec![BAD_REQUEST] };
            let a = match dev.approve(Op::Encrypt) {
                Ok(a) => a,
                Err(e) => return refusal(e),
            };
            let Some(nonce) = dev.random() else { return vec![NO_KEY] };
            match encrypt(&conv, &nonce, &data[32..]) {
                Some(p) => [&approved_header(a)[..], &p].concat(),
                None => vec![BAD_REQUEST],
            }
        }
        OP_DECRYPT => {
            let Some(conv) = conversation(dev) else { return vec![BAD_REQUEST] };
            // a payload that isn't this conversation's is refused before a touch; the plaintext
            // leaves only after one
            let p = match decrypt(&conv, &data[32..]) {
                Ok(p) if p.len() <= MAX_PLAINTEXT => p,
                Ok(_) => return vec![BAD_REQUEST],
                Err(_) => return vec![UNDECRYPTABLE],
            };
            match dev.approve(Op::Decrypt) {
                Ok(a) => [&approved_header(a)[..], &p[..]].concat(),
                Err(e) => refusal(e),
            }
        }
        _ => vec![BAD_REQUEST],
    }
}
