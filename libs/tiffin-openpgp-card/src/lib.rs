//! The OpenPGP card application, version 3.4 (OpenPGP Smart Card Application 3.4.1), as a
//! Tiffin app runs it behind the Dabao's smart card reader.
//!
//! It has three keys: signature (Ed25519), decryption (Curve25519 ECDH) and authentication
//! (Ed25519). The card makes them (GENERATE ASYMMETRIC KEY PAIR) from seeds the platform
//! derives: each generation takes the next number, so a new key never repeats an old one, and
//! the device's recovery words bring them all back. Keys can't be imported.
//!
//! Every use of a private key needs a touch of the device ([`Platform::touch`]), besides the
//! user PIN (PW1). The User Interaction Flags say so (permanently on).
//!
//! Short APDUs only (the reader's limit): longer commands come by command chaining, longer
//! responses by GET RESPONSE (`61xx`). State lives in a few records ([`Platform::read`]).
//!
//! Not supported: RSA, NIST curves, key import, secure messaging, KDF, PIN block format 2,
//! private use DOs, MANAGE SECURITY ENVIRONMENT, AES.

use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The AID the app declares: RID and application, enough for `SELECT` by partial name.
pub const AID_PREFIX: [u8; 6] = [0xD2, 0x76, 0x00, 0x01, 0x24, 0x01];
/// Version 3.4, BCD.
const VERSION: [u8; 2] = [0x03, 0x04];
/// The manufacturer code the specification reserves for tests.
const MANUFACTURER: [u8; 2] = [0xFF, 0xFF];

/// Algorithm attributes: EdDSA with Ed25519 (OID 1.3.6.1.4.1.11591.15.1).
const ATTR_EDDSA: [u8; 10] = [0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
/// ECDH with Curve25519 (OID 1.3.6.1.4.1.3029.1.5.1).
const ATTR_CV25519: [u8; 11] = [0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01];

/// Historical bytes: category 00; card service data: selection by full and partial DF name,
/// no MF; card capabilities: command chaining; life cycle: operational (TERMINATE DF and
/// ACTIVATE FILE work); 9000.
const HISTORICAL: [u8; 10] = [0x00, 0x31, 0xC1, 0x73, 0xC0, 0x01, 0x80, 0x05, 0x90, 0x00];

/// PIN lengths. PW1 at least 6, PW3 and the resetting code at least 8.
const PIN_MAX: usize = 64;
const PW1_MIN: usize = 6;
const PW3_MIN: usize = 8;
const RC_MIN: usize = 8;
const TRIES: u8 = 3;

/// Longest login data and URL.
const SPECIAL_MAX: usize = 127;
const NAME_MAX: usize = 39;
/// Records are at most this long ([`Platform::write`]).
pub const RECORD_MAX: usize = 432;
/// A certificate takes two records: its length (2 bytes) and its bytes.
const CERT_MAX: usize = 2 * RECORD_MAX - 2;
/// Longest command, chained.
const CHAIN_MAX: usize = CERT_MAX + 16;

/// Extended capabilities: GET CHALLENGE and a changeable PW1 status byte; challenges up to
/// 255 bytes; certificates up to `CERT_MAX`; special DOs up to `SPECIAL_MAX`.
const EXT_CAPS: [u8; 10] = [
    0x50,
    0x00,
    0x00,
    0xFF,
    (CERT_MAX >> 8) as u8,
    CERT_MAX as u8,
    0x00,
    SPECIAL_MAX as u8,
    0x00,
    0x00,
];

/// Record ids.
const REC_PINS: u16 = 1;
const REC_KEYS: u16 = 2;
const REC_HOLDER: u16 = 3;
/// Certificates: `REC_CERT + 2 * occurrence + part` (occurrence 0 AUT, 1 DEC, 2 SIG).
const REC_CERT: u16 = 0x10;

pub const SW_OK: u16 = 0x9000;
const SW_TERMINATED: u16 = 0x6285;
const SW_MEMORY: u16 = 0x6581;
const SW_NO_TOUCH: u16 = 0x6600;
const SW_WRONG_LENGTH: u16 = 0x6700;
const SW_LAST_IN_CHAIN: u16 = 0x6883;
const SW_SECURITY: u16 = 0x6982;
const SW_BLOCKED: u16 = 0x6983;
const SW_CONDITIONS: u16 = 0x6985;
const SW_BAD_DATA: u16 = 0x6A80;
const SW_NOT_FOUND: u16 = 0x6A88;
const SW_WRONG_P1P2: u16 = 0x6B00;
const SW_INS: u16 = 0x6D00;
const SW_CLA: u16 = 0x6E00;
const SW_UNKNOWN: u16 = 0x6F00;

/// What the card needs from the device.
pub trait Platform {
    /// The 32-byte secret behind `label`, always the same for the same label (on this device,
    /// for this app). `None` if the key service can't answer.
    fn seed(&mut self, label: &str) -> Option<Zeroizing<[u8; 32]>>;
    /// 32 fresh random bytes.
    fn random(&mut self) -> Option<[u8; 32]>;
    /// Record `id`, or `None`.
    fn read(&mut self, id: u16) -> Option<Vec<u8>>;
    /// Writes record `id` (at most [`RECORD_MAX`] bytes): whole or not at all.
    fn write(&mut self, id: u16, data: &[u8]) -> bool;
    /// Deletes record `id` (no error if there is none).
    fn delete(&mut self, id: u16);
    /// Waits for the owner to touch the device to allow `what`; `false` if they didn't or
    /// refused.
    fn touch(&mut self, what: Use) -> bool;
}

/// A use of a private key, for [`Platform::touch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    Sign,
    Decrypt,
    Authenticate,
}

/// The three keys, in their key reference order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    Sig = 0,
    Dec = 1,
    Aut = 2,
}

impl Slot {
    fn label(self) -> &'static str {
        match self {
            Slot::Sig => "sig",
            Slot::Dec => "dec",
            Slot::Aut => "aut",
        }
    }

    /// From a control reference template tag (B6, B8, A4).
    fn from_crt(tag: u8) -> Option<Slot> {
        match tag {
            0xB6 => Some(Slot::Sig),
            0xB8 => Some(Slot::Dec),
            0xA4 => Some(Slot::Aut),
            _ => None,
        }
    }
}

/// Which PIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pin {
    Pw1,
    Rc,
    Pw3,
}

impl Pin {
    fn min(self) -> usize {
        match self {
            Pin::Pw1 => PW1_MIN,
            Pin::Rc => RC_MIN,
            Pin::Pw3 => PW3_MIN,
        }
    }
}

/// The PINs and the card's life cycle (record `REC_PINS`).
#[derive(Clone)]
struct Pins {
    salt: [u8; 16],
    /// Length and salted hash of PW1, the resetting code (length 0: none) and PW3.
    len: [u8; 3],
    hash: [[u8; 32]; 3],
    /// Tries left for PW1, the resetting code and PW3.
    tries: [u8; 3],
    /// PW status byte 1: 01 if PW1 (81) stays valid for several signatures.
    pw1_multi: u8,
    terminated: bool,
}

impl Pins {
    const LEN: usize = 1 + 16 + 3 + 96 + 3 + 2;

    fn fresh(salt: [u8; 16]) -> Pins {
        let mut p = Pins { salt, len: [0; 3], hash: [[0; 32]; 3], tries: [TRIES, 0, TRIES], pw1_multi: 0, terminated: false };
        p.set(Pin::Pw1, b"123456");
        p.set(Pin::Pw3, b"12345678");
        p
    }

    fn hash_of(&self, which: Pin, pin: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"tiffin.openpgp.pin.v1");
        h.update(self.salt);
        h.update([which as u8]);
        h.update(pin);
        h.finalize().into()
    }

    fn set(&mut self, which: Pin, pin: &[u8]) {
        let i = which as usize;
        self.len[i] = pin.len() as u8;
        self.hash[i] = self.hash_of(which, pin);
        self.tries[i] = if pin.is_empty() { 0 } else { TRIES };
    }

    fn matches(&self, which: Pin, pin: &[u8]) -> bool {
        let i = which as usize;
        let h = self.hash_of(which, pin);
        let diff = h.iter().zip(self.hash[i].iter()).fold(0u8, |d, (a, b)| d | (a ^ b));
        pin.len() == self.len[i] as usize && self.len[i] != 0 && diff == 0
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(Self::LEN);
        b.push(1);
        b.extend_from_slice(&self.salt);
        b.extend_from_slice(&self.len);
        for h in &self.hash {
            b.extend_from_slice(h);
        }
        b.extend_from_slice(&self.tries);
        b.push(self.pw1_multi);
        b.push(self.terminated as u8);
        b
    }

    fn from_bytes(b: &[u8]) -> Option<Pins> {
        if b.len() != Self::LEN || b[0] != 1 {
            return None;
        }
        let mut hash = [[0; 32]; 3];
        for (i, h) in hash.iter_mut().enumerate() {
            h.copy_from_slice(&b[20 + 32 * i..52 + 32 * i]);
        }
        Some(Pins {
            salt: b[1..17].try_into().unwrap(),
            len: b[17..20].try_into().unwrap(),
            hash,
            tries: b[116..119].try_into().unwrap(),
            pw1_multi: b[119],
            terminated: b[120] != 0,
        })
    }
}

/// One key slot.
#[derive(Clone, Copy, Default)]
struct KeySlot {
    /// Which generation the key is (0: none).
    generation: u32,
    fingerprint: [u8; 20],
    ca_fingerprint: [u8; 20],
    date: [u8; 4],
}

/// The keys (record `REC_KEYS`).
#[derive(Clone, Default)]
struct Keys {
    /// The last generation number used, by any slot. Never goes back, not even with a reset,
    /// so a reset card's new keys are new.
    counter: u32,
    /// Signatures made with this signature key.
    signatures: u32,
    slots: [KeySlot; 3],
}

impl Keys {
    const LEN: usize = 1 + 4 + 4 + 3 * 48;

    fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(Self::LEN);
        b.push(1);
        b.extend_from_slice(&self.counter.to_le_bytes());
        b.extend_from_slice(&self.signatures.to_le_bytes());
        for s in &self.slots {
            b.extend_from_slice(&s.generation.to_le_bytes());
            b.extend_from_slice(&s.fingerprint);
            b.extend_from_slice(&s.ca_fingerprint);
            b.extend_from_slice(&s.date);
        }
        b
    }

    fn from_bytes(b: &[u8]) -> Option<Keys> {
        if b.len() != Self::LEN || b[0] != 1 {
            return None;
        }
        let mut k = Keys {
            counter: u32::from_le_bytes(b[1..5].try_into().unwrap()),
            signatures: u32::from_le_bytes(b[5..9].try_into().unwrap()),
            ..Default::default()
        };
        for (i, s) in k.slots.iter_mut().enumerate() {
            let o = 9 + 48 * i;
            s.generation = u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
            s.fingerprint.copy_from_slice(&b[o + 4..o + 24]);
            s.ca_fingerprint.copy_from_slice(&b[o + 24..o + 44]);
            s.date.copy_from_slice(&b[o + 44..o + 48]);
        }
        Some(k)
    }
}

/// Cardholder data (record `REC_HOLDER`).
#[derive(Clone, Default)]
struct Holder {
    name: Vec<u8>,
    lang: Vec<u8>,
    sex: Option<u8>,
    url: Vec<u8>,
    login: Vec<u8>,
}

impl Holder {
    fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![1];
        for f in [&self.name, &self.lang, &self.url, &self.login] {
            b.push(f.len() as u8);
            b.extend_from_slice(f);
        }
        b.push(self.sex.unwrap_or(0));
        b
    }

    fn from_bytes(b: &[u8]) -> Option<Holder> {
        if b.first() != Some(&1) {
            return None;
        }
        let mut at = 1;
        let mut take = || -> Option<Vec<u8>> {
            let n = *b.get(at)? as usize;
            let v = b.get(at + 1..at + 1 + n)?.to_vec();
            at += 1 + n;
            Some(v)
        };
        let (name, lang, url, login) = (take()?, take()?, take()?, take()?);
        let sex = *b.get(at)?;
        Some(Holder { name, lang, url, login, sex: (sex != 0).then_some(sex) })
    }
}

/// What a session (since the last SELECT) has verified.
#[derive(Default)]
struct Session {
    /// PW1 for signatures (81).
    pw1_sign: bool,
    /// PW1 for the other uses (82).
    pw1_other: bool,
    pw3: bool,
    /// The certificate occurrence GET DATA and PUT DATA of 7F21 refer to (0 AUT, 1 DEC, 2 SIG).
    cert: u8,
}

/// The OpenPGP card.
pub struct Card<P: Platform> {
    pub platform: P,
    session: Session,
    /// Command data so far of a chain (its INS, P1, P2).
    chain: Option<(u8, u8, u8, Vec<u8>)>,
    /// What GET RESPONSE has left to give.
    pending: Vec<u8>,
    /// The card's serial number (from the platform's seed, so the same on every start).
    serial: Option<[u8; 4]>,
}

/// A parsed command APDU.
struct Command<'a> {
    cla: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    data: &'a [u8],
    /// Expected response length (absent Le counts as 256: the card says how long it is).
    le: usize,
}

fn parse(apdu: &[u8]) -> Result<Command<'_>, u16> {
    if apdu.len() < 4 {
        return Err(SW_WRONG_LENGTH);
    }
    let (cla, ins, p1, p2) = (apdu[0], apdu[1], apdu[2], apdu[3]);
    let le_of = |b: u8| if b == 0 { 256 } else { b as usize };
    let (data, le) = match apdu.len() {
        4 => (&apdu[4..4], 256),
        5 => (&apdu[5..5], le_of(apdu[4])),
        n => {
            let lc = apdu[4] as usize;
            // extended lengths: the reader passes short APDUs only, and the card doesn't announce them
            if lc == 0 {
                return Err(SW_WRONG_LENGTH);
            }
            if n == 5 + lc {
                (&apdu[5..5 + lc], 256)
            } else if n == 6 + lc {
                (&apdu[5..5 + lc], le_of(apdu[5 + lc]))
            } else {
                return Err(SW_WRONG_LENGTH);
            }
        }
    };
    Ok(Command { cla, ins, p1, p2, data, le })
}

/// BER-TLV length.
fn put_len(out: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
}

/// A TLV with a one- or two-byte tag.
fn tlv(tag: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 5);
    if tag > 0xFF {
        out.extend_from_slice(&tag.to_be_bytes());
    } else {
        out.push(tag as u8);
    }
    put_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

/// Reads one BER-TLV at the start of `b`: tag, value and the rest.
fn read_tlv(b: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let (tag, at) = if *b.first()? & 0x1F == 0x1F { (u16::from_be_bytes([b[0], *b.get(1)?]), 2) } else { (b[0] as u16, 1) };
    let first = *b.get(at)? as usize;
    let (len, at) = match first {
        n if n < 0x80 => (n, at + 1),
        0x81 => (*b.get(at + 1)? as usize, at + 2),
        0x82 => (u16::from_be_bytes([*b.get(at + 1)?, *b.get(at + 2)?]) as usize, at + 3),
        _ => return None,
    };
    let value = b.get(at..at + len)?;
    Some((tag, value, &b[at + len..]))
}

/// The value of `tag` among the TLVs of `b`.
fn find(b: &[u8], tag: u16) -> Option<&[u8]> {
    let mut rest = b;
    while !rest.is_empty() {
        let (t, v, r) = read_tlv(rest)?;
        if t == tag {
            return Some(v);
        }
        rest = r;
    }
    None
}

fn sw(code: u16) -> Vec<u8> { code.to_be_bytes().to_vec() }

impl<P: Platform> Card<P> {
    pub fn new(platform: P) -> Self { Card { platform, session: Session::default(), chain: None, pending: Vec::new(), serial: None } }

    /// The response APDU (data, then the status word) to one command APDU.
    pub fn apdu(&mut self, apdu: &[u8]) -> Vec<u8> {
        let c = match parse(apdu) {
            Ok(c) => c,
            Err(e) => {
                self.chain = None;
                return sw(e);
            }
        };
        if c.cla & 0x80 != 0 {
            return sw(SW_CLA);
        }
        // GET RESPONSE: the rest of the last answer
        if c.ins == 0xC0 {
            if self.pending.is_empty() {
                return sw(SW_CONDITIONS);
            }
            let rest = core::mem::take(&mut self.pending);
            return self.answer(rest, c.le);
        }
        self.pending.clear();
        // command chaining: collect the data of all parts
        let chained;
        let data = if c.cla & 0x10 != 0 {
            let (ins, p1, p2, mut buf) = self.chain.take().unwrap_or((c.ins, c.p1, c.p2, Vec::new()));
            if (ins, p1, p2) != (c.ins, c.p1, c.p2) || buf.len() + c.data.len() > CHAIN_MAX {
                return sw(SW_LAST_IN_CHAIN);
            }
            buf.extend_from_slice(c.data);
            self.chain = Some((ins, p1, p2, buf));
            return sw(SW_OK);
        } else if let Some((ins, p1, p2, mut buf)) = self.chain.take() {
            if (ins, p1, p2) != (c.ins, c.p1, c.p2) || buf.len() + c.data.len() > CHAIN_MAX {
                return sw(SW_LAST_IN_CHAIN);
            }
            buf.extend_from_slice(c.data);
            chained = buf;
            &chained[..]
        } else {
            c.data
        };
        let c = Command { data, ..c };
        match self.dispatch(&c) {
            Ok(out) => self.answer(out, c.le),
            Err(e) => sw(e),
        }
    }

    /// `out` and 9000, or its first `le` bytes and 61xx.
    fn answer(&mut self, mut out: Vec<u8>, le: usize) -> Vec<u8> {
        let n = le.min(256);
        if out.len() <= n {
            out.extend_from_slice(&SW_OK.to_be_bytes());
            return out;
        }
        self.pending = out.split_off(n);
        let left = self.pending.len().min(256) as u8;
        out.extend_from_slice(&[0x61, left]);
        out
    }

    fn dispatch(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        let pins = self.pins()?;
        if pins.terminated && !matches!(c.ins, 0xA4 | 0x44) {
            return Err(SW_TERMINATED);
        }
        match c.ins {
            0xA4 => self.select(c, &pins),
            0xCA => self.get_data(c.p1, c.p2),
            0xCC => self.get_next_data(c.p1, c.p2),
            0xA5 => self.select_data(c),
            0x20 => self.verify(c),
            0x24 => self.change_pin(c),
            0x2C => self.reset_retry(c),
            0xDA => self.put_data(c),
            0x47 => self.generate(c),
            0x2A => match (c.p1, c.p2) {
                (0x9E, 0x9A) => self.sign(c.data),
                (0x80, 0x86) => self.decipher(c.data),
                _ => Err(SW_WRONG_P1P2),
            },
            0x88 => self.authenticate(c),
            0x84 => self.challenge(c),
            0xE6 => self.terminate(c),
            0x44 => self.activate(c),
            _ => Err(SW_INS),
        }
    }

    // --- state

    fn pins(&mut self) -> Result<Pins, u16> {
        if let Some(p) = self.platform.read(REC_PINS).and_then(|b| Pins::from_bytes(&b)) {
            return Ok(p);
        }
        let r = self.platform.random().ok_or(SW_UNKNOWN)?;
        let p = Pins::fresh(r[..16].try_into().unwrap());
        self.save_pins(&p)?;
        Ok(p)
    }

    fn save_pins(&mut self, p: &Pins) -> Result<(), u16> {
        if self.platform.write(REC_PINS, &p.to_bytes()) { Ok(()) } else { Err(SW_MEMORY) }
    }

    fn keys(&mut self) -> Keys { self.platform.read(REC_KEYS).and_then(|b| Keys::from_bytes(&b)).unwrap_or_default() }

    fn save_keys(&mut self, k: &Keys) -> Result<(), u16> {
        if self.platform.write(REC_KEYS, &k.to_bytes()) { Ok(()) } else { Err(SW_MEMORY) }
    }

    fn holder(&mut self) -> Holder { self.platform.read(REC_HOLDER).and_then(|b| Holder::from_bytes(&b)).unwrap_or_default() }

    fn save_holder(&mut self, h: &Holder) -> Result<(), u16> {
        if self.platform.write(REC_HOLDER, &h.to_bytes()) { Ok(()) } else { Err(SW_MEMORY) }
    }

    fn cert(&mut self, occurrence: u8) -> Vec<u8> {
        let id = REC_CERT + 2 * occurrence as u16;
        let Some(first) = self.platform.read(id) else { return Vec::new() };
        if first.len() < 2 {
            return Vec::new();
        }
        let len = u16::from_be_bytes([first[0], first[1]]) as usize;
        let mut c = first[2..].to_vec();
        if c.len() < len {
            c.extend_from_slice(&self.platform.read(id + 1).unwrap_or_default());
        }
        c.truncate(len);
        c
    }

    fn save_cert(&mut self, occurrence: u8, cert: &[u8]) -> Result<(), u16> {
        let id = REC_CERT + 2 * occurrence as u16;
        if cert.is_empty() {
            self.platform.delete(id);
            self.platform.delete(id + 1);
            return Ok(());
        }
        let split = cert.len().min(RECORD_MAX - 2);
        let mut first = (cert.len() as u16).to_be_bytes().to_vec();
        first.extend_from_slice(&cert[..split]);
        let ok = if split < cert.len() {
            self.platform.write(id + 1, &cert[split..]) && self.platform.write(id, &first)
        } else {
            let ok = self.platform.write(id, &first);
            self.platform.delete(id + 1);
            ok
        };
        if ok { Ok(()) } else { Err(SW_MEMORY) }
    }

    fn serial(&mut self) -> Result<[u8; 4], u16> {
        if let Some(s) = self.serial {
            return Ok(s);
        }
        let seed = self.platform.seed("serial").ok_or(SW_UNKNOWN)?;
        let s = seed[..4].try_into().unwrap();
        self.serial = Some(s);
        Ok(s)
    }

    fn aid(&mut self) -> Result<[u8; 16], u16> {
        let mut aid = [0u8; 16];
        aid[..6].copy_from_slice(&AID_PREFIX);
        aid[6..8].copy_from_slice(&VERSION);
        aid[8..10].copy_from_slice(&MANUFACTURER);
        aid[10..14].copy_from_slice(&self.serial()?);
        Ok(aid)
    }

    // --- keys

    fn seed_of(&mut self, slot: Slot, generation: u32) -> Result<Zeroizing<[u8; 32]>, u16> {
        let label = format!("{}.{}", slot.label(), generation);
        self.platform.seed(&label).ok_or(SW_UNKNOWN)
    }

    /// The public key of `slot` at `generation`: Ed25519, or X25519 for the decryption key.
    fn public(&mut self, slot: Slot, generation: u32) -> Result<[u8; 32], u16> {
        let seed = self.seed_of(slot, generation)?;
        Ok(match slot {
            Slot::Dec => MontgomeryPoint::mul_base_clamped(*seed).to_bytes(),
            _ => SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
        })
    }

    fn signing_key(&mut self, slot: Slot) -> Result<SigningKey, u16> {
        let g = self.keys().slots[slot as usize].generation;
        if g == 0 {
            return Err(SW_NOT_FOUND);
        }
        let seed = self.seed_of(slot, g)?;
        Ok(SigningKey::from_bytes(&seed))
    }

    // --- application related data

    fn pw_status(&mut self) -> Result<[u8; 7], u16> {
        let p = self.pins()?;
        Ok([p.pw1_multi, PIN_MAX as u8, PIN_MAX as u8, PIN_MAX as u8, p.tries[0], p.tries[1], p.tries[2]])
    }

    fn key_info(&mut self) -> [u8; 6] {
        let k = self.keys();
        let st = |s: &KeySlot| if s.generation != 0 { 1 } else { 0 };
        [1, st(&k.slots[0]), 2, st(&k.slots[1]), 3, st(&k.slots[2])]
    }

    fn concat(&mut self, f: impl Fn(&KeySlot) -> Vec<u8>) -> Vec<u8> { self.keys().slots.iter().flat_map(f).collect() }

    fn discretionary(&mut self) -> Result<Vec<u8>, u16> {
        let mut d = Vec::new();
        d.extend(tlv(0xC0, &EXT_CAPS));
        d.extend(tlv(0xC1, &ATTR_EDDSA));
        d.extend(tlv(0xC2, &ATTR_CV25519));
        d.extend(tlv(0xC3, &ATTR_EDDSA));
        d.extend(tlv(0xC4, &self.pw_status()?));
        d.extend(tlv(0xC5, &self.concat(|s| s.fingerprint.to_vec())));
        d.extend(tlv(0xC6, &self.concat(|s| s.ca_fingerprint.to_vec())));
        d.extend(tlv(0xCD, &self.concat(|s| s.date.to_vec())));
        d.extend(tlv(0xDE, &self.key_info()));
        for t in [0xD6, 0xD7, 0xD8] {
            d.extend(tlv(t, &UIF));
        }
        Ok(d)
    }

    fn application_data(&mut self) -> Result<Vec<u8>, u16> {
        let mut a = tlv(0x4F, &self.aid()?);
        a.extend(tlv(0x5F52, &HISTORICAL));
        a.extend(tlv(0x7F74, &FEATURES));
        a.extend(tlv(0x73, &self.discretionary()?));
        Ok(tlv(0x6E, &a))
    }

    fn algorithm_info() -> Vec<u8> {
        let mut a = tlv(0xC1, &ATTR_EDDSA);
        a.extend(tlv(0xC2, &ATTR_CV25519));
        a.extend(tlv(0xC3, &ATTR_EDDSA));
        tlv(0xFA, &a)
    }

    // --- commands

    fn select(&mut self, c: &Command, pins: &Pins) -> Result<Vec<u8>, u16> {
        if c.p1 != 0x04 {
            return Err(SW_WRONG_P1P2);
        }
        self.session = Session::default();
        self.chain = None;
        if pins.terminated {
            return Err(SW_TERMINATED);
        }
        Ok(Vec::new())
    }

    fn get_data(&mut self, p1: u8, p2: u8) -> Result<Vec<u8>, u16> {
        let tag = u16::from_be_bytes([p1, p2]);
        Ok(match tag {
            0x004F => self.aid()?.to_vec(),
            0x005E => self.holder().login,
            0x5F50 => self.holder().url,
            0x5F52 => HISTORICAL.to_vec(),
            0x0065 => {
                let h = self.holder();
                let mut v = tlv(0x5B, &h.name);
                v.extend(tlv(0x5F2D, &h.lang));
                v.extend(tlv(0x5F35, &[h.sex.unwrap_or(0x30)]));
                tlv(0x65, &v)
            }
            0x006E => self.application_data()?,
            0x007A => {
                let n = self.keys().signatures;
                tlv(0x7A, &tlv(0x93, &n.to_be_bytes()[1..]))
            }
            0x7F21 => {
                let occurrence = self.session.cert;
                self.cert(occurrence)
            }
            0x7F74 => tlv(0x7F74, &FEATURES),
            0x00C0 => EXT_CAPS.to_vec(),
            0x00C1 | 0x00C3 => ATTR_EDDSA.to_vec(),
            0x00C2 => ATTR_CV25519.to_vec(),
            0x00C4 => self.pw_status()?.to_vec(),
            0x00C5 => self.concat(|s| s.fingerprint.to_vec()),
            0x00C6 => self.concat(|s| s.ca_fingerprint.to_vec()),
            0x00CD => self.concat(|s| s.date.to_vec()),
            0x00D6..=0x00D8 => UIF.to_vec(),
            0x00DE => self.key_info().to_vec(),
            0x00FA => Self::algorithm_info(),
            0x005B => self.holder().name,
            0x5F2D => self.holder().lang,
            0x5F35 => vec![self.holder().sex.unwrap_or(0x30)],
            _ => return Err(SW_NOT_FOUND),
        })
    }

    fn get_next_data(&mut self, p1: u8, p2: u8) -> Result<Vec<u8>, u16> {
        if u16::from_be_bytes([p1, p2]) != 0x7F21 || self.session.cert >= 2 {
            return Err(SW_NOT_FOUND);
        }
        self.session.cert += 1;
        let occurrence = self.session.cert;
        Ok(self.cert(occurrence))
    }

    fn select_data(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        // 60 xx 5C xx tag; P1 the occurrences to skip, P2 04
        let tags = read_tlv(c.data).filter(|(t, _, _)| *t == 0x60).and_then(|(_, v, _)| find(v, 0x5C)).ok_or(SW_BAD_DATA)?;
        // some versions of GnuPG send the tag with a wrong leading length byte
        let tag = match tags {
            [a, b] => u16::from_be_bytes([*a, *b]),
            [_, a, b] => u16::from_be_bytes([*a, *b]),
            _ => return Err(SW_BAD_DATA),
        };
        if tag != 0x7F21 || c.p1 > 2 || c.p2 != 0x04 {
            return Err(SW_NOT_FOUND);
        }
        self.session.cert = c.p1;
        Ok(Vec::new())
    }

    /// Checks `pin` against `which`, counting a wrong one (written before the answer).
    fn check_pin(&mut self, pins: &mut Pins, which: Pin, pin: &[u8]) -> Result<(), u16> {
        let i = which as usize;
        if pins.tries[i] == 0 {
            return Err(SW_BLOCKED);
        }
        if !pins.matches(which, pin) {
            pins.tries[i] -= 1;
            self.save_pins(pins)?;
            return Err(SW_SECURITY);
        }
        if pins.tries[i] != TRIES {
            pins.tries[i] = TRIES;
            self.save_pins(pins)?;
        }
        Ok(())
    }

    fn verify(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        let which = match c.p2 {
            0x81 | 0x82 => Pin::Pw1,
            0x83 => Pin::Pw3,
            _ => return Err(SW_WRONG_P1P2),
        };
        fn flag(s: &mut Session, p2: u8) -> &mut bool {
            match p2 {
                0x81 => &mut s.pw1_sign,
                0x82 => &mut s.pw1_other,
                _ => &mut s.pw3,
            }
        }
        match c.p1 {
            0xFF if c.data.is_empty() => {
                *flag(&mut self.session, c.p2) = false;
                Ok(Vec::new())
            }
            0x00 if c.data.is_empty() => {
                if *flag(&mut self.session, c.p2) {
                    Ok(Vec::new())
                } else {
                    Err(0x63C0 | self.pins()?.tries[which as usize] as u16)
                }
            }
            0x00 => {
                let mut pins = self.pins()?;
                *flag(&mut self.session, c.p2) = false;
                self.check_pin(&mut pins, which, c.data)?;
                *flag(&mut self.session, c.p2) = true;
                Ok(Vec::new())
            }
            _ => Err(SW_WRONG_P1P2),
        }
    }

    fn change_pin(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        let which = match (c.p1, c.p2) {
            (0x00, 0x81) => Pin::Pw1,
            (0x00, 0x83) => Pin::Pw3,
            _ => return Err(SW_WRONG_P1P2),
        };
        let mut pins = self.pins()?;
        let old = pins.len[which as usize] as usize;
        if c.data.len() < old {
            return Err(SW_SECURITY);
        }
        let (current, new) = c.data.split_at(old);
        self.check_pin(&mut pins, which, current)?;
        if new.len() < which.min() || new.len() > PIN_MAX {
            return Err(SW_BAD_DATA);
        }
        pins.set(which, new);
        self.save_pins(&pins)?;
        match which {
            Pin::Pw1 => (self.session.pw1_sign, self.session.pw1_other) = (false, false),
            _ => self.session.pw3 = false,
        }
        Ok(Vec::new())
    }

    fn reset_retry(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        if c.p2 != 0x81 {
            return Err(SW_WRONG_P1P2);
        }
        let mut pins = self.pins()?;
        let new = match c.p1 {
            // the resetting code, then the new PW1
            0x00 => {
                let rc = pins.len[Pin::Rc as usize] as usize;
                if rc == 0 {
                    return Err(SW_BLOCKED);
                }
                if c.data.len() < rc {
                    return Err(SW_SECURITY);
                }
                let (code, new) = c.data.split_at(rc);
                self.check_pin(&mut pins, Pin::Rc, code)?;
                new
            }
            0x02 if self.session.pw3 => c.data,
            0x02 => return Err(SW_SECURITY),
            _ => return Err(SW_WRONG_P1P2),
        };
        if new.len() < PW1_MIN || new.len() > PIN_MAX {
            return Err(SW_BAD_DATA);
        }
        pins.set(Pin::Pw1, new);
        self.save_pins(&pins)?;
        Ok(Vec::new())
    }

    fn put_data(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        if !self.session.pw3 {
            return Err(SW_SECURITY);
        }
        let tag = u16::from_be_bytes([c.p1, c.p2]);
        let d = c.data;
        match tag {
            0x005B | 0x5F2D | 0x5F35 | 0x5F50 | 0x005E => {
                let max = match tag {
                    0x005B => NAME_MAX,
                    0x5F2D => 8,
                    0x5F35 => 1,
                    _ => SPECIAL_MAX,
                };
                if d.len() > max {
                    return Err(SW_WRONG_LENGTH);
                }
                let mut h = self.holder();
                match tag {
                    0x005B => h.name = d.to_vec(),
                    0x5F2D => h.lang = d.to_vec(),
                    0x5F35 => h.sex = d.first().copied(),
                    0x5F50 => h.url = d.to_vec(),
                    _ => h.login = d.to_vec(),
                }
                self.save_holder(&h)?;
            }
            0x7F21 if d.len() <= CERT_MAX => {
                let occurrence = self.session.cert;
                self.save_cert(occurrence, d)?;
            }
            // the only attributes there are
            0x00C1 | 0x00C3 if d == ATTR_EDDSA => {}
            0x00C2 if d == ATTR_CV25519 => {}
            0x00C4 if (d.len() == 1 || d.len() == 4) && d[0] <= 1 => {
                let mut p = self.pins()?;
                p.pw1_multi = d[0];
                self.save_pins(&p)?;
            }
            0x00C7..=0x00C9 | 0x00CA..=0x00CC | 0x00CE..=0x00D0 => {
                let (i, want) = match tag {
                    0x00C7..=0x00C9 => ((tag - 0xC7) as usize, 20),
                    0x00CA..=0x00CC => ((tag - 0xCA) as usize, 20),
                    _ => ((tag - 0xCE) as usize, 4),
                };
                if d.len() != want {
                    return Err(SW_WRONG_LENGTH);
                }
                let mut k = self.keys();
                let s = &mut k.slots[i];
                match tag {
                    0x00C7..=0x00C9 => s.fingerprint.copy_from_slice(d),
                    0x00CA..=0x00CC => s.ca_fingerprint.copy_from_slice(d),
                    _ => s.date.copy_from_slice(d),
                }
                self.save_keys(&k)?;
            }
            0x00D3 if d.is_empty() || (RC_MIN..=PIN_MAX).contains(&d.len()) => {
                let mut p = self.pins()?;
                p.set(Pin::Rc, d);
                self.save_pins(&p)?;
            }
            // touch is always on
            0x00D6..=0x00D8 => return Err(SW_CONDITIONS),
            0x7F21 | 0x00C4 | 0x00D3 => return Err(SW_WRONG_LENGTH),
            0x00C1..=0x00C3 => return Err(SW_BAD_DATA),
            _ => return Err(SW_NOT_FOUND),
        }
        Ok(Vec::new())
    }

    fn generate(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        // B6 00, or B6 03 84 01 01 (and B8, A4)
        let (tag, value, _) = read_tlv(c.data).ok_or(SW_BAD_DATA)?;
        let slot = if tag > 0xFF { None } else { Slot::from_crt(tag as u8) }.ok_or(SW_BAD_DATA)?;
        if let Some(r) = find(value, 0x84) {
            if r != [slot as u8 + 1] {
                return Err(SW_BAD_DATA);
            }
        }
        let mut k = self.keys();
        let generation = match c.p1 {
            0x80 => {
                if !self.session.pw3 {
                    return Err(SW_SECURITY);
                }
                k.counter += 1;
                let s = &mut k.slots[slot as usize];
                *s = KeySlot { generation: k.counter, ca_fingerprint: s.ca_fingerprint, ..KeySlot::default() };
                if slot == Slot::Sig {
                    k.signatures = 0;
                }
                self.save_keys(&k)?;
                k.counter
            }
            0x81 => match k.slots[slot as usize].generation {
                0 => return Err(SW_NOT_FOUND),
                g => g,
            },
            _ => return Err(SW_WRONG_P1P2),
        };
        let public = self.public(slot, generation)?;
        Ok(tlv(0x7F49, &tlv(0x86, &public)))
    }

    fn sign(&mut self, data: &[u8]) -> Result<Vec<u8>, u16> {
        if !self.session.pw1_sign {
            return Err(SW_SECURITY);
        }
        if data.is_empty() {
            return Err(SW_WRONG_LENGTH);
        }
        let key = self.signing_key(Slot::Sig)?;
        if self.pins()?.pw1_multi == 0 {
            self.session.pw1_sign = false;
        }
        if !self.platform.touch(Use::Sign) {
            return Err(SW_NO_TOUCH);
        }
        let mut k = self.keys();
        k.signatures = k.signatures.saturating_add(1).min(0xFF_FFFF);
        self.save_keys(&k)?;
        Ok(key.sign(data).to_bytes().to_vec())
    }

    fn decipher(&mut self, data: &[u8]) -> Result<Vec<u8>, u16> {
        if !self.session.pw1_other {
            return Err(SW_SECURITY);
        }
        // A6 { 7F49 { 86 point } }
        let point = read_tlv(data)
            .filter(|(t, _, _)| *t == 0xA6)
            .and_then(|(_, v, _)| find(v, 0x7F49))
            .and_then(|v| find(v, 0x86))
            .ok_or(SW_BAD_DATA)?;
        // GnuPG writes Curve25519 points with a 40 prefix in places
        let point: [u8; 32] = match point.len() {
            32 => point.try_into().unwrap(),
            33 if point[0] == 0x40 => point[1..].try_into().unwrap(),
            _ => return Err(SW_BAD_DATA),
        };
        let g = self.keys().slots[Slot::Dec as usize].generation;
        if g == 0 {
            return Err(SW_NOT_FOUND);
        }
        let seed = self.seed_of(Slot::Dec, g)?;
        let shared = Zeroizing::new(MontgomeryPoint(point).mul_clamped(*seed).to_bytes());
        // an all-zero secret: a point of small order
        if shared.iter().all(|&b| b == 0) {
            return Err(SW_BAD_DATA);
        }
        if !self.platform.touch(Use::Decrypt) {
            return Err(SW_NO_TOUCH);
        }
        Ok(shared.to_vec())
    }

    fn authenticate(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        if (c.p1, c.p2) != (0, 0) {
            return Err(SW_WRONG_P1P2);
        }
        if !self.session.pw1_other {
            return Err(SW_SECURITY);
        }
        if c.data.is_empty() {
            return Err(SW_WRONG_LENGTH);
        }
        let key = self.signing_key(Slot::Aut)?;
        if !self.platform.touch(Use::Authenticate) {
            return Err(SW_NO_TOUCH);
        }
        Ok(key.sign(c.data).to_bytes().to_vec())
    }

    fn challenge(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        let mut out = Vec::with_capacity(c.le);
        while out.len() < c.le.min(255) {
            out.extend_from_slice(&self.platform.random().ok_or(SW_UNKNOWN)?);
        }
        out.truncate(c.le.min(255));
        Ok(out)
    }

    fn terminate(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        if (c.p1, c.p2) != (0, 0) {
            return Err(SW_WRONG_P1P2);
        }
        let mut p = self.pins()?;
        // with PW3, or once PW3 is blocked (a factory reset by a forgotten PIN)
        if !self.session.pw3 && p.tries[Pin::Pw3 as usize] != 0 {
            return Err(SW_SECURITY);
        }
        p.terminated = true;
        self.save_pins(&p)?;
        self.session = Session::default();
        Ok(Vec::new())
    }

    fn activate(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        if (c.p1, c.p2) != (0, 0) {
            return Err(SW_WRONG_P1P2);
        }
        let p = self.pins()?;
        if !p.terminated {
            return Ok(Vec::new());
        }
        // back to the defaults; the generation counter goes on, so the keys don't come back
        let k = Keys { counter: self.keys().counter, ..Keys::default() };
        self.save_keys(&k)?;
        self.platform.delete(REC_HOLDER);
        for occurrence in 0..3 {
            self.save_cert(occurrence, &[])?;
        }
        let r = self.platform.random().ok_or(SW_UNKNOWN)?;
        self.save_pins(&Pins::fresh(r[..16].try_into().unwrap()))?;
        self.session = Session::default();
        Ok(Vec::new())
    }
}

/// User Interaction Flag: permanently on, with a button.
const UIF: [u8; 2] = [0x02, 0x20];
/// General feature management: a button.
const FEATURES: [u8; 3] = [0x81, 0x01, 0x20];

#[cfg(test)]
mod tests;
