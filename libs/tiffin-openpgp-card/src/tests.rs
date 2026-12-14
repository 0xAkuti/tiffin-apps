use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use super::*;
use tiffin_iso7816::{sw, SW_CLA, SW_LAST_IN_CHAIN};

/// Records in memory, seeds from a fixed secret, a touch that comes (or not).
#[derive(Default)]
pub struct Mem {
    records: BTreeMap<u16, Vec<u8>>,
    pub touches: Vec<Use>,
    pub refuse: bool,
    counter: u8,
}

impl Platform for Mem {
    fn seed(&mut self, label: &str) -> Option<Zeroizing<[u8; 32]>> {
        let mut out = Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<Sha256>::new(None, b"test").expand(label.as_bytes(), &mut out[..]).unwrap();
        Some(out)
    }
    fn random(&mut self) -> Option<[u8; 32]> {
        self.counter += 1;
        Some([self.counter; 32])
    }
    fn read(&mut self, id: u16) -> Option<Vec<u8>> { self.records.get(&id).cloned() }
    fn write(&mut self, id: u16, data: &[u8]) -> bool {
        assert!(data.len() <= RECORD_MAX, "record {} is {} bytes", id, data.len());
        self.records.insert(id, data.to_vec());
        true
    }
    fn delete(&mut self, id: u16) { self.records.remove(&id); }
    fn touch(&mut self, what: Use) -> bool {
        self.touches.push(what);
        !self.refuse
    }
}

fn card() -> Card<Mem> {
    let mut c = Card::new(Mem::default());
    assert_eq!(c.apdu(&hex("00A4040006D2760001240100")), sw(SW_OK));
    c
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// A command APDU with data and Le 00.
fn cmd(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    let mut a = vec![cla, ins, p1, p2];
    if !data.is_empty() {
        a.push(data.len() as u8);
        a.extend_from_slice(data);
    }
    a.push(0);
    a
}

/// Data and status word.
fn split(r: Vec<u8>) -> (Vec<u8>, u16) {
    let n = r.len() - 2;
    (r[..n].to_vec(), u16::from_be_bytes([r[n], r[n + 1]]))
}

/// Sends `apdu` and follows GET RESPONSE to the end.
fn full(c: &mut Card<Mem>, apdu: &[u8]) -> (Vec<u8>, u16) {
    let (mut data, mut status) = split(c.apdu(apdu));
    while status >> 8 == 0x61 {
        let (more, s) = split(c.apdu(&[0x00, 0xC0, 0x00, 0x00, status as u8]));
        data.extend(more);
        status = s;
    }
    (data, status)
}

fn ok(c: &mut Card<Mem>, apdu: &[u8]) -> Vec<u8> {
    let (d, s) = full(c, apdu);
    assert_eq!(s, SW_OK, "status of {:02X?}", apdu);
    d
}

fn admin(c: &mut Card<Mem>) { ok(c, &cmd(0, 0x20, 0, 0x83, b"12345678")); }

fn generate(c: &mut Card<Mem>, crt: u8) -> [u8; 32] {
    let r = ok(c, &cmd(0, 0x47, 0x80, 0, &[crt, 0]));
    assert_eq!(&r[..5], &[0x7F, 0x49, 0x22, 0x86, 0x20]);
    r[5..].try_into().unwrap()
}

#[test]
fn application_related_data() {
    let mut c = card();
    let d = ok(&mut c, &cmd(0, 0xCA, 0, 0x6E, &[]));
    // longer than one short response: came by GET RESPONSE
    assert!(d.len() > 256, "{} bytes", d.len());
    let (tag, v, rest) = read_tlv(&d).unwrap();
    assert_eq!((tag, rest.len()), (0x6E, 0));
    let aid = find(v, 0x4F).unwrap();
    assert_eq!(&aid[..10], &hex("D2760001240103 04 FFFF")[..]);
    assert_eq!(find(v, 0x5F52).unwrap(), &HISTORICAL);
    let disc = find(v, 0x73).unwrap();
    assert_eq!(find(disc, 0xC1).unwrap(), &ATTR_EDDSA);
    assert_eq!(find(disc, 0xC2).unwrap(), &ATTR_CV25519);
    assert_eq!(find(disc, 0xC4).unwrap(), &[0, 64, 64, 64, 3, 0, 3]);
    assert_eq!(find(disc, 0xDE).unwrap(), &[1, 0, 2, 0, 3, 0]);
    assert_eq!(find(disc, 0xC5).unwrap(), &[0; 60][..]);
    // the same serial on every start
    let mut again = Card::new(Mem::default());
    assert_eq!(ok(&mut again, &cmd(0, 0xCA, 0, 0x4F, &[])), aid);
}

#[test]
fn pins() {
    let mut c = card();
    // nothing verified: 63C3
    assert_eq!(split(c.apdu(&[0, 0x20, 0, 0x81])).1, 0x63C3);
    // a wrong PIN costs a try
    assert_eq!(split(c.apdu(&cmd(0, 0x20, 0, 0x81, b"000000"))).1, SW_SECURITY);
    assert_eq!(&ok(&mut c, &cmd(0, 0xCA, 0, 0xC4, &[]))[4..], &[2, 0, 3]);
    // the right one gives them back
    ok(&mut c, &cmd(0, 0x20, 0, 0x81, b"123456"));
    assert_eq!(&ok(&mut c, &cmd(0, 0xCA, 0, 0xC4, &[]))[4..], &[3, 0, 3]);
    assert_eq!(split(c.apdu(&[0, 0x20, 0, 0x81])).1, SW_OK);
    // three wrong: blocked, even for the right one
    for _ in 0..3 {
        c.apdu(&cmd(0, 0x20, 0, 0x82, b"000000"));
    }
    assert_eq!(split(c.apdu(&cmd(0, 0x20, 0, 0x82, b"123456"))).1, SW_BLOCKED);
    // PW3 unblocks it with a new PIN
    admin(&mut c);
    ok(&mut c, &cmd(0, 0x2C, 2, 0x81, b"654321"));
    ok(&mut c, &cmd(0, 0x20, 0, 0x82, b"654321"));
    // change: old and new together
    ok(&mut c, &cmd(0, 0x24, 0, 0x81, b"654321999999"));
    assert_eq!(split(c.apdu(&cmd(0, 0x20, 0, 0x82, b"654321"))).1, SW_SECURITY);
    ok(&mut c, &cmd(0, 0x20, 0, 0x82, b"999999"));
    // too short a new PIN
    assert_eq!(split(c.apdu(&cmd(0, 0x24, 0, 0x81, b"99999912345"))).1, SW_BAD_DATA);
    // the resetting code
    assert_eq!(split(c.apdu(&cmd(0, 0x2C, 0, 0x81, b"87654321111111"))).1, SW_BLOCKED);
    ok(&mut c, &cmd(0, 0xDA, 0, 0xD3, b"87654321"));
    ok(&mut c, &cmd(0, 0x2C, 0, 0x81, b"87654321111111"));
    ok(&mut c, &cmd(0, 0x20, 0, 0x82, b"111111"));
    // a new session forgets what was verified
    assert_eq!(c.apdu(&hex("00A4040006D2760001240100")), sw(SW_OK));
    assert_eq!(split(c.apdu(&[0, 0x20, 0, 0x82])).1, 0x63C3);
}

#[test]
fn sign_decrypt_authenticate() {
    let mut c = card();
    // keys need PW3
    assert_eq!(split(c.apdu(&cmd(0, 0x47, 0x80, 0, &[0xB6, 0]))).1, SW_SECURITY);
    admin(&mut c);
    let sig = generate(&mut c, 0xB6);
    let dec = generate(&mut c, 0xB8);
    let aut = generate(&mut c, 0xA4);
    // reading a public key again gives the same; the long CRT form too
    assert_eq!(&ok(&mut c, &cmd(0, 0x47, 0x81, 0, &[0xB6, 3, 0x84, 1, 1]))[5..], &sig);
    assert_eq!(&ok(&mut c, &cmd(0, 0xCA, 0, 0xDE, &[])), &[1, 1, 2, 1, 3, 1]);

    // a signature needs PW1 (81), once per signature
    let digest = [7u8; 32];
    assert_eq!(split(c.apdu(&cmd(0, 0x2A, 0x9E, 0x9A, &digest))).1, SW_SECURITY);
    ok(&mut c, &cmd(0, 0x20, 0, 0x81, b"123456"));
    let s = ok(&mut c, &cmd(0, 0x2A, 0x9E, 0x9A, &digest));
    VerifyingKey::from_bytes(&sig).unwrap().verify(&digest, &Signature::from_slice(&s).unwrap()).unwrap();
    assert_eq!(split(c.apdu(&cmd(0, 0x2A, 0x9E, 0x9A, &digest))).1, SW_SECURITY);
    assert_eq!(ok(&mut c, &cmd(0, 0xCA, 0, 0x7A, &[])), hex("7A05 9303 000001"));
    // PW1 valid for several signatures once the status byte says so
    ok(&mut c, &cmd(0, 0xDA, 0, 0xC4, &[1]));
    ok(&mut c, &cmd(0, 0x20, 0, 0x81, b"123456"));
    ok(&mut c, &cmd(0, 0x2A, 0x9E, 0x9A, &digest));
    ok(&mut c, &cmd(0, 0x2A, 0x9E, 0x9A, &digest));

    // ECDH: the card's half of the shared secret
    let eph = [9u8; 32];
    let eph_pub = MontgomeryPoint::mul_base_clamped(eph).to_bytes();
    let want = MontgomeryPoint(dec).mul_clamped(eph).to_bytes();
    let input = tlv(0xA6, &tlv(0x7F49, &tlv(0x86, &eph_pub)));
    assert_eq!(split(c.apdu(&cmd(0, 0x2A, 0x80, 0x86, &input))).1, SW_SECURITY);
    ok(&mut c, &cmd(0, 0x20, 0, 0x82, b"123456"));
    assert_eq!(ok(&mut c, &cmd(0, 0x2A, 0x80, 0x86, &input)), want);
    // with GnuPG's 40 prefix
    let input = tlv(0xA6, &tlv(0x7F49, &tlv(0x86, &[&[0x40][..], &eph_pub].concat())));
    assert_eq!(ok(&mut c, &cmd(0, 0x2A, 0x80, 0x86, &input)), want);
    // a point of small order
    let input = tlv(0xA6, &tlv(0x7F49, &tlv(0x86, &[0; 32])));
    assert_eq!(split(c.apdu(&cmd(0, 0x2A, 0x80, 0x86, &input))).1, SW_BAD_DATA);

    // internal authenticate signs the data itself (ssh)
    let blob = [3u8; 200];
    let s = ok(&mut c, &cmd(0, 0x88, 0, 0, &blob));
    VerifyingKey::from_bytes(&aut).unwrap().verify(&blob, &Signature::from_slice(&s).unwrap()).unwrap();

    // every use was touched
    assert_eq!(c.platform.touches, [Use::Sign, Use::Sign, Use::Sign, Use::Decrypt, Use::Decrypt, Use::Authenticate]);
    // no touch: 6600
    c.platform.refuse = true;
    assert_eq!(split(c.apdu(&cmd(0, 0x88, 0, 0, &blob))).1, SW_NO_TOUCH);
}

#[test]
fn new_keys_are_new() {
    let mut c = card();
    admin(&mut c);
    let first = generate(&mut c, 0xB6);
    let second = generate(&mut c, 0xB6);
    assert_ne!(first, second);
    // a factory reset (PW3 blocked, TERMINATE, ACTIVATE) doesn't bring old keys back
    for _ in 0..3 {
        c.apdu(&cmd(0, 0x20, 0, 0x83, b"00000000"));
    }
    ok(&mut c, &[0, 0xE6, 0, 0]);
    assert_eq!(split(c.apdu(&cmd(0, 0xCA, 0, 0x6E, &[]))).1, SW_TERMINATED);
    assert_eq!(c.apdu(&hex("00A4040006D2760001240100")), sw(SW_TERMINATED));
    ok(&mut c, &[0, 0x44, 0, 0]);
    assert_eq!(c.apdu(&hex("00A4040006D2760001240100")), sw(SW_OK));
    assert_eq!(&ok(&mut c, &cmd(0, 0xCA, 0, 0xDE, &[])), &[1, 0, 2, 0, 3, 0]);
    assert_eq!(split(c.apdu(&cmd(0, 0x47, 0x81, 0, &[0xB6, 0]))).1, SW_NOT_FOUND);
    admin(&mut c);
    let third = generate(&mut c, 0xB6);
    assert!(third != first && third != second);
}

#[test]
fn data_objects() {
    let mut c = card();
    assert_eq!(split(c.apdu(&cmd(0, 0xDA, 0x00, 0x5B, b"Doe<<Jo"))).1, SW_SECURITY);
    admin(&mut c);
    ok(&mut c, &cmd(0, 0xDA, 0x00, 0x5B, b"Doe<<Jo"));
    ok(&mut c, &cmd(0, 0xDA, 0x5F, 0x2D, b"en"));
    ok(&mut c, &cmd(0, 0xDA, 0x5F, 0x35, b"9"));
    ok(&mut c, &cmd(0, 0xDA, 0x5F, 0x50, b"https://example.org/key.asc"));
    ok(&mut c, &cmd(0, 0xDA, 0x00, 0x5E, b"jo"));
    assert_eq!(ok(&mut c, &cmd(0, 0xCA, 0, 0x65, &[])), hex("6512 5B07 446F653C3C4A6F 5F2D02 656E 5F3501 39"));
    assert_eq!(ok(&mut c, &cmd(0, 0xCA, 0x5F, 0x50, &[])), b"https://example.org/key.asc");
    assert_eq!(ok(&mut c, &cmd(0, 0xCA, 0, 0x5E, &[])), b"jo");
    // fingerprints and dates as GnuPG writes them after a generation
    ok(&mut c, &cmd(0, 0xDA, 0, 0xC8, &[0xAB; 20]));
    ok(&mut c, &cmd(0, 0xDA, 0, 0xCF, &[1, 2, 3, 4]));
    let fps = ok(&mut c, &cmd(0, 0xCA, 0, 0xC5, &[]));
    assert_eq!((&fps[..20], &fps[20..40]), (&[0; 20][..], &[0xAB; 20][..]));
    assert_eq!(ok(&mut c, &cmd(0, 0xCA, 0, 0xCD, &[])), hex("00000000 01020304 00000000"));
    assert_eq!(split(c.apdu(&cmd(0, 0xDA, 0, 0xC8, &[0xAB; 19]))).1, SW_WRONG_LENGTH);
    // attributes: only the ones there are
    ok(&mut c, &cmd(0, 0xDA, 0, 0xC2, &ATTR_CV25519));
    assert_eq!(split(c.apdu(&cmd(0, 0xDA, 0, 0xC1, &hex("010800002001")))).1, SW_BAD_DATA);
    // touch can't be turned off
    assert_eq!(split(c.apdu(&cmd(0, 0xDA, 0, 0xD6, &[0, 0x20]))).1, SW_CONDITIONS);
    assert_eq!(ok(&mut c, &cmd(0, 0xCA, 0, 0xD6, &[])), UIF);
    assert_eq!(split(c.apdu(&cmd(0, 0xCA, 0x01, 0x01, &[]))).1, SW_NOT_FOUND);
}

#[test]
fn certificates_by_chaining() {
    let mut c = card();
    admin(&mut c);
    let cert: Vec<u8> = (0..700u32).map(|i| i as u8).collect();
    // SELECT DATA: the 3rd occurrence (SIG)
    ok(&mut c, &cmd(0, 0xA5, 2, 4, &hex("60045C027F21")));
    // in three chained parts
    assert_eq!(c.apdu(&cmd(0x10, 0xDA, 0x7F, 0x21, &cert[..250])), sw(SW_OK));
    assert_eq!(c.apdu(&cmd(0x10, 0xDA, 0x7F, 0x21, &cert[250..500])), sw(SW_OK));
    ok(&mut c, &cmd(0, 0xDA, 0x7F, 0x21, &cert[500..]));
    assert_eq!(ok(&mut c, &cmd(0, 0xCA, 0x7F, 0x21, &[])), cert);
    // the first occurrence is still empty
    ok(&mut c, &cmd(0, 0xA5, 0, 4, &hex("60045C027F21")));
    assert_eq!(ok(&mut c, &cmd(0, 0xCA, 0x7F, 0x21, &[])), b"");
    // GET NEXT DATA walks on
    ok(&mut c, &cmd(0, 0xCC, 0x7F, 0x21, &[]));
    assert_eq!(ok(&mut c, &cmd(0, 0xCC, 0x7F, 0x21, &[])), cert);
    // a chain broken by another command
    assert_eq!(c.apdu(&cmd(0x10, 0xDA, 0x7F, 0x21, &cert[..10])), sw(SW_OK));
    assert_eq!(c.apdu(&cmd(0, 0xCA, 0x00, 0x6E, &[])), sw(SW_LAST_IN_CHAIN));
}

#[test]
fn challenge_and_errors() {
    let mut c = card();
    assert_eq!(ok(&mut c, &[0, 0x84, 0, 0, 40]).len(), 40);
    assert_eq!(c.apdu(&[0, 0x12, 0, 0]), sw(SW_INS));
    assert_eq!(c.apdu(&[0x80, 0xCA, 0, 0x6E, 0]), sw(SW_CLA));
    assert_eq!(c.apdu(&[0, 0xCA, 0]), sw(SW_WRONG_LENGTH));
    // extended length is not announced
    assert_eq!(c.apdu(&[0, 0xCA, 0, 0x6E, 0, 0, 0]), sw(SW_WRONG_LENGTH));
    assert_eq!(c.apdu(&[0, 0xC0, 0, 0, 0]), sw(SW_CONDITIONS));
}

#[test]
fn channels_have_their_own_sessions() {
    let mut c = card();
    // the page selects and verifies on its channel
    assert_eq!(c.apdu_on(Channel::Frames, &hex("00A4040006D2760001240100")), sw(SW_OK));
    assert_eq!(c.apdu_on(Channel::Frames, &cmd(0, 0x20, 0, 0x83, b"12345678")), sw(SW_OK));
    assert_eq!(c.apdu_on(Channel::Frames, &cmd(0, 0x20, 0, 0x83, &[])), sw(SW_OK));
    // which unlocks nothing for the reader, and the reader's VERIFY nothing for the page
    assert_eq!(split(c.apdu(&cmd(0, 0x20, 0, 0x83, &[]))).1 >> 4, 0x63C);
    assert_eq!(split(c.apdu(&cmd(0, 0x47, 0x80, 0, &[0xB6, 0]))).1, SW_SECURITY);
    ok(&mut c, &cmd(0, 0x20, 0, 0x82, b"123456"));
    assert_eq!(split(c.apdu_on(Channel::Frames, &cmd(0, 0x20, 0, 0x82, &[]))).1 >> 4, 0x63C);
    // both stay as they were
    assert_eq!(c.apdu_on(Channel::Frames, &cmd(0, 0x20, 0, 0x83, &[])), sw(SW_OK));
    assert_eq!(c.apdu(&cmd(0, 0x20, 0, 0x82, &[])), sw(SW_OK));
    // the card's data is one: what the page generates, the reader reads
    let page_key = {
        let r = c.apdu_on(Channel::Frames, &cmd(0, 0x47, 0x80, 0, &[0xB6, 0]));
        let (d, s) = split(r);
        assert_eq!(s, SW_OK);
        d
    };
    assert_eq!(ok(&mut c, &cmd(0, 0x47, 0x81, 0, &[0xB6, 0])), page_key);
}
