//! A PIV card application (NIST SP 800-73-4) as a Tiffin app runs it behind the Dabao's smart
//! card reader, for OpenSC (PKCS#11: ssh, browsers) and the PIV support built into macOS and
//! Windows.
//!
//! Three P-256 keys, each with a certificate the card makes itself the first time it is asked,
//! so they work with no setup tool:
//!
//! | Slot | Use | Key | PIN | Certificate |
//! | --- | --- | --- | --- | --- |
//! | 9A | PIV authentication (ssh, logins) | [`Platform::p256_sign`] | once a session | self-signed, digitalSignature |
//! | 9C | digital signature | [`Platform::p256_sign`] | before each signature | self-signed, digitalSignature and nonRepudiation |
//! | 9D | key management (ECDH) | from [`Platform::seed`], here | once a session | self-signed, keyAgreement |
//!
//! Every use of a private key also needs a touch of the device ([`Platform::touch`]).
//!
//! There is no management key, so GENERATE ASYMMETRIC KEY PAIR and PUT DATA are refused: the
//! keys and certificates are the card's own. New ones come with a reset (YubiKey's `FB`, once
//! PIN and PUK are both blocked), which takes the next generation of keys.
//!
//! Short APDUs, command chaining and GET RESPONSE ([`tiffin_iso7816::Exchange`]).

use p256::elliptic_curve::sec1::ToEncodedPoint;
use sha2::{Digest, Sha256};
use tiffin_iso7816::{find, read_tlv, tlv, Command, Exchange};
pub use tiffin_iso7816::SW_OK;
use zeroize::Zeroizing;

/// The PIV application's AID (NIST RID, PIX 00 00 10 00 01 00).
pub const AID: [u8; 11] = [0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00];
/// ECC P-256, the only algorithm.
const ALG_P256: u8 = 0x11;

/// A FASC-N for cards outside the US federal system (the one YubiKeys use).
const FASCN: [u8; 25] = [
    0xD4, 0xE7, 0x39, 0xDA, 0x73, 0x9C, 0xED, 0x39, 0xCE, 0x73, 0x9D, 0x83, 0x68, 0x58, 0x21, 0x08, 0x42, 0x10, 0x84, 0x21,
    0xC8, 0x42, 0x10, 0xC3, 0xEB,
];

const TRIES: u8 = 3;
/// Records are at most this long ([`Platform::write`]).
pub const RECORD_MAX: usize = 432;
const CHAIN_MAX: usize = 1024;

const REC_PINS: u16 = 1;
const REC_KEYS: u16 = 2;
/// A slot's certificate: `REC_CERT + slot index`.
const REC_CERT: u16 = 0x10;

const SW_MEMORY: u16 = 0x6581;
const SW_NO_TOUCH: u16 = 0x6600;
const SW_SECURITY: u16 = 0x6982;
const SW_BLOCKED: u16 = 0x6983;
const SW_CONDITIONS: u16 = 0x6985;
const SW_BAD_DATA: u16 = 0x6A80;
const SW_NOT_FOUND: u16 = 0x6A82;
const SW_WRONG_P1P2: u16 = 0x6A86;
const SW_INS: u16 = 0x6D00;
const SW_UNKNOWN: u16 = 0x6F00;

/// What the card needs from the device.
pub trait Platform {
    /// The P-256 public key (x || y) behind `label`, always the same for the same label.
    fn p256_public(&mut self, label: &str) -> Option<[u8; 64]>;
    /// ECDSA (r || s) of a 32-byte `digest` with that key.
    fn p256_sign(&mut self, label: &str, digest: &[u8; 32]) -> Option<[u8; 64]>;
    /// A 32-byte secret behind `label`, always the same for the same label.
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
    Authenticate,
    Sign,
    Decrypt,
}

/// The card's key slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Auth = 0,
    Sign = 1,
    KeyMgmt = 2,
}

const SLOTS: [Slot; 3] = [Slot::Auth, Slot::Sign, Slot::KeyMgmt];

impl Slot {
    fn from_key_ref(r: u8) -> Option<Slot> {
        match r {
            0x9A => Some(Slot::Auth),
            0x9C => Some(Slot::Sign),
            0x9D => Some(Slot::KeyMgmt),
            _ => None,
        }
    }

    /// The certificate's data object.
    fn object(self) -> u32 {
        match self {
            Slot::Auth => 0x5FC105,
            Slot::Sign => 0x5FC10A,
            Slot::KeyMgmt => 0x5FC10B,
        }
    }

    fn from_object(tag: u32) -> Option<Slot> { SLOTS.into_iter().find(|s| s.object() == tag) }

    fn name(self) -> &'static str {
        match self {
            Slot::Auth => "PIV Authentication",
            Slot::Sign => "Digital Signature",
            Slot::KeyMgmt => "Key Management",
        }
    }

    fn label(self, generation: u32) -> String {
        let s = match self {
            Slot::Auth => "9a",
            Slot::Sign => "9c",
            Slot::KeyMgmt => "9d",
        };
        format!("{}.{}", s, generation)
    }
}

/// PIN and PUK (record `REC_PINS`).
struct Pins {
    salt: [u8; 16],
    len: [u8; 2],
    hash: [[u8; 32]; 2],
    tries: [u8; 2],
}

const PIN: usize = 0;
const PUK: usize = 1;

impl Pins {
    const LEN: usize = 1 + 16 + 2 + 64 + 2;

    fn fresh(salt: [u8; 16]) -> Pins {
        let mut p = Pins { salt, len: [0; 2], hash: [[0; 32]; 2], tries: [TRIES; 2] };
        p.set(PIN, b"123456");
        p.set(PUK, b"12345678");
        p
    }

    fn hash_of(&self, which: usize, pin: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"tiffin.piv.pin.v1");
        h.update(self.salt);
        h.update([which as u8]);
        h.update(pin);
        h.finalize().into()
    }

    fn set(&mut self, which: usize, pin: &[u8]) {
        self.len[which] = pin.len() as u8;
        self.hash[which] = self.hash_of(which, pin);
        self.tries[which] = TRIES;
    }

    fn matches(&self, which: usize, pin: &[u8]) -> bool {
        let h = self.hash_of(which, pin);
        let diff = h.iter().zip(self.hash[which].iter()).fold(0u8, |d, (a, b)| d | (a ^ b));
        pin.len() == self.len[which] as usize && diff == 0
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![1];
        b.extend_from_slice(&self.salt);
        b.extend_from_slice(&self.len);
        b.extend_from_slice(&self.hash[0]);
        b.extend_from_slice(&self.hash[1]);
        b.extend_from_slice(&self.tries);
        b
    }

    fn from_bytes(b: &[u8]) -> Option<Pins> {
        if b.len() != Self::LEN || b[0] != 1 {
            return None;
        }
        Some(Pins {
            salt: b[1..17].try_into().unwrap(),
            len: b[17..19].try_into().unwrap(),
            hash: [b[19..51].try_into().unwrap(), b[51..83].try_into().unwrap()],
            tries: b[83..85].try_into().unwrap(),
        })
    }
}

/// A PIN or PUK as PIV sends it: 8 bytes, padded with FF.
fn unpad(b: &[u8]) -> Result<&[u8], u16> {
    if b.len() != 8 {
        return Err(SW_BAD_DATA);
    }
    let n = b.iter().position(|&c| c == 0xFF).unwrap_or(8);
    if n < 6 || b[n..].iter().any(|&c| c != 0xFF) {
        return Err(SW_BAD_DATA);
    }
    Ok(&b[..n])
}

#[derive(Default)]
struct Session {
    pin: bool,
    /// The PIN was verified right before: one 9C signature may follow.
    pin_for_sign: bool,
}

/// Where a command comes from. Each has its own session (PINs verified, chained commands), so
/// a PIN given in one place unlocks nothing in the other.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Channel {
    /// The Dabao's smart card reader: GnuPG, OpenSC, the operating system.
    Reader,
    /// Tiffin's own channel to the app (`usb-frames`): the app's page in the web app.
    Frames,
}

/// The PIV card.
pub struct Card<P: Platform> {
    pub platform: P,
    session: Session,
    x: Exchange,
    /// The channel `session` and `x` belong to; the other one's are parked.
    on: Channel,
    parked: (Session, Exchange),
    /// The generation of the keys, once known.
    generation: Option<u32>,
}

/// DER: one element.
fn der(tag: u8, content: &[u8]) -> Vec<u8> { tlv(tag as u32, content) }

/// DER INTEGER of a big-endian unsigned number.
fn der_uint(n: &[u8]) -> Vec<u8> {
    let n = &n[n.iter().position(|&b| b != 0).unwrap_or(n.len() - 1)..];
    let mut v = Vec::with_capacity(n.len() + 1);
    if n[0] & 0x80 != 0 {
        v.push(0);
    }
    v.extend_from_slice(n);
    der(0x02, &v)
}

/// ECDSA r || s as DER (the X9.62 Ecdsa-Sig-Value).
fn ecdsa_der(sig: &[u8; 64]) -> Vec<u8> { der(0x30, &[der_uint(&sig[..32]), der_uint(&sig[32..])].concat()) }

/// ecdsa-with-SHA256.
const ALG_ECDSA_SHA256: [u8; 12] = [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
/// AlgorithmIdentifier: id-ecPublicKey, prime256v1.
const ALG_P256_KEY: [u8; 21] =
    [0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

fn name(cn: &str) -> Vec<u8> {
    let atv = der(0x30, &[der(0x06, &[0x55, 0x04, 0x03]), der(0x0C, cn.as_bytes())].concat());
    der(0x30, &der(0x31, &atv))
}

impl<P: Platform> Card<P> {
    pub fn new(platform: P) -> Self {
        Card { platform, session: Session::default(), x: Exchange::default(), on: Channel::Reader, parked: Default::default(), generation: None }
    }

    /// The response APDU (data, then the status word) to one command APDU from the reader.
    pub fn apdu(&mut self, apdu: &[u8]) -> Vec<u8> { self.apdu_on(Channel::Reader, apdu) }

    /// The response APDU to one command APDU on `channel`, in that channel's own session: a PIN
    /// verified on one doesn't count on the other.
    pub fn apdu_on(&mut self, channel: Channel, apdu: &[u8]) -> Vec<u8> {
        if channel != self.on {
            core::mem::swap(&mut self.session, &mut self.parked.0);
            core::mem::swap(&mut self.x, &mut self.parked.1);
            self.on = channel;
        }
        let mut x = core::mem::take(&mut self.x);
        let r = x.run(apdu, CHAIN_MAX, |c| self.dispatch(c));
        self.x = x;
        r
    }

    fn dispatch(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        match c.ins {
            0xA4 => self.select(c),
            0xCB => self.get_data(c),
            0x20 => self.verify(c),
            0x24 => self.change(c),
            0x2C => self.unblock(c),
            0x87 => self.general_authenticate(c),
            // these need the management key, which this card doesn't have
            0x47 | 0xDB => Err(SW_SECURITY),
            0xFB => self.reset(c),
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

    fn generation(&mut self) -> Result<u32, u16> {
        if let Some(g) = self.generation {
            return Ok(g);
        }
        let g = match self.platform.read(REC_KEYS) {
            Some(b) if b.len() == 5 && b[0] == 1 => u32::from_le_bytes(b[1..5].try_into().unwrap()),
            _ => {
                if !self.platform.write(REC_KEYS, &[1, 1, 0, 0, 0]) {
                    return Err(SW_MEMORY);
                }
                1
            }
        };
        self.generation = Some(g);
        Ok(g)
    }

    /// The card's serial (4 bytes) and GUID (16), from its seed.
    fn ids(&mut self) -> Result<Zeroizing<[u8; 32]>, u16> { self.platform.seed("guid").ok_or(SW_UNKNOWN) }

    // --- keys

    /// The key management key's scalar (never zero, below the group order).
    fn key_mgmt_secret(&mut self, generation: u32) -> Result<p256::SecretKey, u16> {
        let base = Slot::KeyMgmt.label(generation);
        for i in 0..16 {
            let seed = self.platform.seed(&format!("{}.{}", base, i)).ok_or(SW_UNKNOWN)?;
            if let Ok(k) = p256::SecretKey::from_slice(&seed[..]) {
                return Ok(k);
            }
        }
        Err(SW_UNKNOWN)
    }

    /// `slot`'s public key, uncompressed (04 || x || y).
    fn public(&mut self, slot: Slot, generation: u32) -> Result<[u8; 65], u16> {
        let mut out = [4u8; 65];
        match slot {
            Slot::KeyMgmt => out.copy_from_slice(self.key_mgmt_secret(generation)?.public_key().to_encoded_point(false).as_bytes()),
            _ => out[1..].copy_from_slice(&self.platform.p256_public(&slot.label(generation)).ok_or(SW_UNKNOWN)?),
        }
        Ok(out)
    }

    fn subject(&mut self, slot: Slot) -> Result<String, u16> {
        let ids = self.ids()?;
        Ok(format!("Tiffin {:02X}{:02X}{:02X}{:02X} {}", ids[0], ids[1], ids[2], ids[3], slot.name()))
    }

    /// The certificate of `slot`, self-signed.
    fn make_certificate(&mut self, slot: Slot, generation: u32) -> Result<Vec<u8>, u16> {
        let public = self.public(slot, generation)?;
        let serial = self.platform.seed(&format!("certserial.{}", slot.label(generation))).ok_or(SW_UNKNOWN)?;
        let mut serial: [u8; 8] = serial[..8].try_into().unwrap();
        serial[0] = (serial[0] & 0x7F) | 0x40;
        // key usage: digitalSignature; and nonRepudiation; keyAgreement
        let usage: &[u8] = match slot {
            Slot::Auth => &[0x07, 0x80],
            Slot::Sign => &[0x06, 0xC0],
            Slot::KeyMgmt => &[0x03, 0x08],
        };
        let key_usage = der(0x30, &[der(0x06, &[0x55, 0x1D, 0x0F]), der(0x01, &[0xFF]), der(0x04, &der(0x03, usage))].concat());
        let spki = der(0x30, &[ALG_P256_KEY.to_vec(), der(0x03, &[&[0u8][..], &public].concat())].concat());
        let validity = der(0x30, &[der(0x17, b"261201000000Z"), der(0x18, b"99991231235959Z")].concat());
        let tbs = der(
            0x30,
            &[
                der(0xA0, &der(0x02, &[2])),
                der_uint(&serial),
                ALG_ECDSA_SHA256.to_vec(),
                name(&self.subject(slot)?),
                validity,
                name(&self.subject(slot)?),
                spki,
                der(0xA3, &der(0x30, &key_usage)),
            ]
            .concat(),
        );
        let digest: [u8; 32] = Sha256::digest(&tbs).into();
        let sig = match slot {
            // 9D's key is here: it signs its certificate itself
            Slot::KeyMgmt => {
                use p256::ecdsa::signature::hazmat::PrehashSigner;
                let key = p256::ecdsa::SigningKey::from(self.key_mgmt_secret(generation)?);
                let s: p256::ecdsa::Signature = key.sign_prehash(&digest).map_err(|_| SW_UNKNOWN)?;
                s.to_bytes().into()
            }
            _ => self.platform.p256_sign(&slot.label(generation), &digest).ok_or(SW_UNKNOWN)?,
        };
        let cert = der(0x30, &[tbs, ALG_ECDSA_SHA256.to_vec(), der(0x03, &[&[0u8][..], &ecdsa_der(&sig)].concat())].concat());
        Ok(cert)
    }

    /// `slot`'s certificate, made and kept the first time.
    fn certificate(&mut self, slot: Slot) -> Result<Vec<u8>, u16> {
        let id = REC_CERT + slot as u16;
        if let Some(c) = self.platform.read(id) {
            return Ok(c);
        }
        let g = self.generation()?;
        let c = self.make_certificate(slot, g)?;
        if c.len() > RECORD_MAX || !self.platform.write(id, &c) {
            return Err(SW_MEMORY);
        }
        Ok(c)
    }

    // --- commands

    fn select(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        if c.p1 != 0x04 {
            return Err(SW_WRONG_P1P2);
        }
        self.session = Session::default();
        // the application property template
        let mut apt = tlv(0x4F, &AID[5..]);
        apt.extend(tlv(0x79, &tlv(0x4F, &AID[..5])));
        apt.extend(tlv(0x50, b"Tiffin PIV"));
        apt.extend(tlv(0xAC, &[tlv(0x80, &[ALG_P256]), tlv(0x06, &[0])].concat()));
        Ok(tlv(0x61, &apt))
    }

    fn get_data(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        if (c.p1, c.p2) != (0x3F, 0xFF) {
            return Err(SW_WRONG_P1P2);
        }
        let tag = read_tlv(c.data).filter(|(t, _, _)| *t == 0x5C).map(|(_, v, _)| v).ok_or(SW_BAD_DATA)?;
        let tag = match tag.len() {
            1..=3 => tag.iter().fold(0u32, |t, &b| (t << 8) | b as u32),
            _ => return Err(SW_BAD_DATA),
        };
        match tag {
            // discovery: the AID, and the PIV PIN is the one PIN
            0x7E => Ok(tlv(0x7E, &[tlv(0x4F, &AID), tlv(0x5F2F, &[0x40, 0x00])].concat())),
            // card holder unique identifier
            0x5FC102 => {
                let ids = self.ids()?;
                let chuid = [tlv(0x30, &FASCN), tlv(0x34, &ids[..16]), tlv(0x35, b"20991231"), tlv(0x3E, &[]), tlv(0xFE, &[])].concat();
                Ok(tlv(0x53, &chuid))
            }
            t => {
                let slot = Slot::from_object(t).ok_or(SW_NOT_FOUND)?;
                let cert = self.certificate(slot)?;
                Ok(tlv(0x53, &[tlv(0x70, &cert), tlv(0x71, &[0]), tlv(0xFE, &[])].concat()))
            }
        }
    }

    /// Checks `pin` against `which`; a wrong one costs a try (63Cx: the tries left).
    fn check(&mut self, pins: &mut Pins, which: usize, pin: &[u8]) -> Result<(), u16> {
        if pins.tries[which] == 0 {
            return Err(SW_BLOCKED);
        }
        if !pins.matches(which, pin) {
            pins.tries[which] -= 1;
            self.save_pins(pins)?;
            return Err(0x63C0 | pins.tries[which] as u16);
        }
        if pins.tries[which] != TRIES {
            pins.tries[which] = TRIES;
            self.save_pins(pins)?;
        }
        Ok(())
    }

    fn verify(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        if c.p2 != 0x80 {
            return Err(SW_WRONG_P1P2);
        }
        match c.p1 {
            0xFF if c.data.is_empty() => {
                self.session = Session::default();
                Ok(Vec::new())
            }
            0x00 if c.data.is_empty() => {
                if self.session.pin {
                    Ok(Vec::new())
                } else {
                    Err(0x63C0 | self.pins()?.tries[PIN] as u16)
                }
            }
            0x00 => {
                let pin = unpad(c.data)?;
                let mut pins = self.pins()?;
                self.session = Session::default();
                self.check(&mut pins, PIN, pin)?;
                self.session = Session { pin: true, pin_for_sign: true };
                Ok(Vec::new())
            }
            _ => Err(SW_WRONG_P1P2),
        }
    }

    fn change(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        let which = match (c.p1, c.p2) {
            (0x00, 0x80) => PIN,
            (0x00, 0x81) => PUK,
            _ => return Err(SW_WRONG_P1P2),
        };
        if c.data.len() != 16 {
            return Err(SW_BAD_DATA);
        }
        let (old, new) = (unpad(&c.data[..8])?, unpad(&c.data[8..])?);
        let mut pins = self.pins()?;
        self.check(&mut pins, which, old)?;
        pins.set(which, new);
        self.save_pins(&pins)?;
        Ok(Vec::new())
    }

    fn unblock(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        if (c.p1, c.p2) != (0x00, 0x80) {
            return Err(SW_WRONG_P1P2);
        }
        if c.data.len() != 16 {
            return Err(SW_BAD_DATA);
        }
        let (puk, new) = (unpad(&c.data[..8])?, unpad(&c.data[8..])?);
        let mut pins = self.pins()?;
        self.check(&mut pins, PUK, puk)?;
        pins.set(PIN, new);
        self.save_pins(&pins)?;
        Ok(Vec::new())
    }

    fn general_authenticate(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        let slot = Slot::from_key_ref(c.p2).ok_or(if c.p2 == 0x9B { SW_SECURITY } else { SW_WRONG_P1P2 })?;
        if c.p1 != ALG_P256 {
            return Err(SW_WRONG_P1P2);
        }
        let template = read_tlv(c.data).filter(|(t, _, _)| *t == 0x7C).map(|(_, v, _)| v).ok_or(SW_BAD_DATA)?;
        if find(template, 0x82).is_none_or(|r| !r.is_empty()) {
            return Err(SW_BAD_DATA);
        }
        let allowed = match slot {
            Slot::Sign => self.session.pin_for_sign,
            _ => self.session.pin,
        };
        if !allowed {
            return Err(SW_SECURITY);
        }
        let g = self.generation()?;
        let response = match (slot, find(template, 0x81), find(template, 0x85)) {
            (Slot::Auth | Slot::Sign, Some(data), None) => {
                // the hash, as an integer: its leftmost 32 bytes, or zeros in front
                let mut digest = [0u8; 32];
                let n = data.len().min(32);
                digest[32 - n..].copy_from_slice(&data[..n]);
                if slot == Slot::Sign {
                    self.session.pin_for_sign = false;
                }
                let what = if slot == Slot::Sign { Use::Sign } else { Use::Authenticate };
                if !self.platform.touch(what) {
                    return Err(SW_NO_TOUCH);
                }
                let sig = self.platform.p256_sign(&slot.label(g), &digest).ok_or(SW_UNKNOWN)?;
                ecdsa_der(&sig)
            }
            (Slot::KeyMgmt, None, Some(point)) => {
                let peer = p256::PublicKey::from_sec1_bytes(point).map_err(|_| SW_BAD_DATA)?;
                let secret = self.key_mgmt_secret(g)?;
                if !self.platform.touch(Use::Decrypt) {
                    return Err(SW_NO_TOUCH);
                }
                let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
                shared.raw_secret_bytes().to_vec()
            }
            _ => return Err(SW_BAD_DATA),
        };
        Ok(tlv(0x7C, &tlv(0x82, &response)))
    }

    /// YubiKey's reset: only once PIN and PUK are both blocked. The next generation of keys,
    /// new certificates, and the default PIN and PUK.
    fn reset(&mut self, c: &Command) -> Result<Vec<u8>, u16> {
        if (c.p1, c.p2) != (0, 0) {
            return Err(SW_WRONG_P1P2);
        }
        if self.pins()?.tries != [0, 0] {
            return Err(SW_CONDITIONS);
        }
        let g = self.generation()? + 1;
        let mut rec = vec![1];
        rec.extend_from_slice(&g.to_le_bytes());
        if !self.platform.write(REC_KEYS, &rec) {
            return Err(SW_MEMORY);
        }
        self.generation = Some(g);
        for s in SLOTS {
            self.platform.delete(REC_CERT + s as u16);
        }
        let r = self.platform.random().ok_or(SW_UNKNOWN)?;
        self.save_pins(&Pins::fresh(r[..16].try_into().unwrap()))?;
        self.session = Session::default();
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests;
