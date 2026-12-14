use std::collections::BTreeMap;

use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use tiffin_iso7816::sw;

use super::*;

#[derive(Default)]
struct Mem {
    records: BTreeMap<u16, Vec<u8>>,
    touches: Vec<Use>,
    refuse: bool,
    counter: u8,
}

impl Mem {
    fn key(&mut self, label: &str) -> SigningKey { SigningKey::from_slice(&self.seed(&format!("p256.{}", label)).unwrap()[..]).unwrap() }
}

impl Platform for Mem {
    fn p256_public(&mut self, label: &str) -> Option<[u8; 64]> {
        Some(self.key(label).verifying_key().to_encoded_point(false).as_bytes()[1..].try_into().unwrap())
    }
    fn p256_sign(&mut self, label: &str, digest: &[u8; 32]) -> Option<[u8; 64]> {
        let s: Signature = self.key(label).sign_prehash(digest).ok()?;
        Some(s.to_bytes().into())
    }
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
    let (apt, status) = split(c.apdu(&[0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00]));
    assert_eq!(status, SW_OK);
    assert_eq!(find(find(&apt, 0x61).unwrap(), 0x4F).unwrap(), &AID[5..]);
    c
}

fn cmd(ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    let mut a = vec![0, ins, p1, p2];
    if !data.is_empty() {
        a.push(data.len() as u8);
        a.extend_from_slice(data);
    }
    a.push(0);
    a
}

fn split(r: Vec<u8>) -> (Vec<u8>, u16) {
    let n = r.len() - 2;
    (r[..n].to_vec(), u16::from_be_bytes([r[n], r[n + 1]]))
}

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

fn pin(p: &[u8]) -> [u8; 8] {
    let mut b = [0xFF; 8];
    b[..p.len()].copy_from_slice(p);
    b
}

fn get(c: &mut Card<Mem>, tag: &[u8]) -> (Vec<u8>, u16) { full(c, &cmd(0xCB, 0x3F, 0xFF, &tlv(0x5C, tag))) }

/// The certificate of a slot: its DER, and the parts of it the tests look at.
fn certificate(c: &mut Card<Mem>, object: &[u8]) -> Vec<u8> {
    let (d, s) = get(c, object);
    assert_eq!(s, SW_OK);
    let inner = find(&d, 0x53).unwrap();
    assert_eq!(find(inner, 0x71), Some(&[0u8][..]));
    find(inner, 0x70).unwrap().to_vec()
}

/// Checks a self-signed certificate and gives its public key.
fn check_certificate(cert: &[u8]) -> VerifyingKey {
    let (t, body, rest) = read_tlv(cert).unwrap();
    assert_eq!((t, rest.len()), (0x30, 0));
    let (t, tbs, rest) = read_tlv(body).unwrap();
    assert_eq!(t, 0x30);
    let tbs_der = &body[..body.len() - rest.len()];
    let (_, alg, rest) = read_tlv(rest).unwrap();
    assert_eq!(&der(0x30, alg), &ALG_ECDSA_SHA256);
    let (t, sig, _) = read_tlv(rest).unwrap();
    assert_eq!((t, sig[0]), (0x03, 0));
    let sig = Signature::from_der(&sig[1..]).unwrap();
    let digest: [u8; 32] = Sha256::digest(tbs_der).into();
    // version, serial, algorithm, issuer, validity, subject, key
    let mut rest = tbs;
    let mut parts = Vec::new();
    while !rest.is_empty() {
        let (t, v, r) = read_tlv(rest).unwrap();
        parts.push((t, v));
        rest = r;
    }
    assert_eq!(parts[0], (0xA0, &[2, 1, 2][..]));
    let spki = parts[6].1;
    let (_, _, bits) = read_tlv(spki).unwrap();
    let (_, key, _) = read_tlv(bits).unwrap();
    let key = VerifyingKey::from_sec1_bytes(&key[1..]).unwrap();
    // issuer and subject are the same name
    assert_eq!(parts[3], parts[5]);
    key.verify_prehash(&digest, &sig).unwrap();
    key
}

#[test]
fn objects_and_certificates() {
    let mut c = card();
    let (d, s) = get(&mut c, &[0x7E]);
    assert_eq!(s, SW_OK);
    assert_eq!(find(find(&d, 0x7E).unwrap(), 0x4F).unwrap(), &AID);
    let (d, s) = get(&mut c, &[0x5F, 0xC1, 0x02]);
    assert_eq!(s, SW_OK);
    let chuid = find(&d, 0x53).unwrap();
    assert_eq!(find(chuid, 0x30).unwrap(), &FASCN);
    assert_eq!(find(chuid, 0x34).unwrap().len(), 16);

    // each slot signs its own certificate
    let auth_cert = certificate(&mut c, &[0x5F, 0xC1, 0x05]);
    assert!(auth_cert.len() > 256, "came by GET RESPONSE");
    let auth_key = c.platform.key("9a.1");
    assert_eq!(&check_certificate(&auth_cert), auth_key.verifying_key());
    let sign_key = c.platform.key("9c.1");
    assert_eq!(&check_certificate(&certificate(&mut c, &[0x5F, 0xC1, 0x0A])), sign_key.verifying_key());
    check_certificate(&certificate(&mut c, &[0x5F, 0xC1, 0x0B]));
    // kept: the same bytes again
    assert_eq!(certificate(&mut c, &[0x5F, 0xC1, 0x05]), auth_cert);
    // the subject names the card
    assert!(auth_cert.windows(18).any(|w| w == b"PIV Authentication"));
    // no card authentication key, no printed information
    assert_eq!(get(&mut c, &[0x5F, 0xC1, 0x01]).1, SW_NOT_FOUND);
    assert_eq!(get(&mut c, &[0x5F, 0xC1, 0x09]).1, SW_NOT_FOUND);
}

#[test]
fn pin_puk() {
    let mut c = card();
    assert_eq!(split(c.apdu(&[0, 0x20, 0, 0x80])).1, 0x63C3);
    assert_eq!(split(c.apdu(&cmd(0x20, 0, 0x80, &pin(b"000000")))).1, 0x63C2);
    ok(&mut c, &cmd(0x20, 0, 0x80, &pin(b"123456")));
    assert_eq!(split(c.apdu(&[0, 0x20, 0, 0x80])).1, SW_OK);
    // too short, or not padded with FF
    assert_eq!(split(c.apdu(&cmd(0x20, 0, 0x80, &pin(b"12345")))).1, SW_BAD_DATA);
    assert_eq!(split(c.apdu(&cmd(0x20, 0, 0x80, b"123456\xFF1"))).1, SW_BAD_DATA);
    // change
    ok(&mut c, &cmd(0x24, 0, 0x80, &[pin(b"123456"), pin(b"24681357")].concat()));
    assert_eq!(split(c.apdu(&cmd(0x20, 0, 0x80, &pin(b"123456")))).1, 0x63C2);
    ok(&mut c, &cmd(0x20, 0, 0x80, &pin(b"24681357")));
    // blocked, then unblocked with the PUK
    for _ in 0..3 {
        c.apdu(&cmd(0x20, 0, 0x80, &pin(b"000000")));
    }
    assert_eq!(split(c.apdu(&cmd(0x20, 0, 0x80, &pin(b"24681357")))).1, SW_BLOCKED);
    ok(&mut c, &cmd(0x2C, 0, 0x80, &[pin(b"12345678"), pin(b"111111")].concat()));
    ok(&mut c, &cmd(0x20, 0, 0x80, &pin(b"111111")));
    // VERIFY with P1 FF forgets it
    ok(&mut c, &[0, 0x20, 0xFF, 0x80]);
    assert_eq!(split(c.apdu(&[0, 0x20, 0, 0x80])).1, 0x63C3);
}

fn sign_apdu(key: u8, digest: &[u8]) -> Vec<u8> { cmd(0x87, 0x11, key, &tlv(0x7C, &[tlv(0x82, &[]), tlv(0x81, digest)].concat())) }

#[test]
fn sign_and_agree() {
    let mut c = card();
    let digest = [5u8; 32];
    assert_eq!(split(c.apdu(&sign_apdu(0x9A, &digest))).1, SW_SECURITY);
    ok(&mut c, &cmd(0x20, 0, 0x80, &pin(b"123456")));
    let auth = c.platform.key("9a.1");
    for _ in 0..2 {
        let r = ok(&mut c, &sign_apdu(0x9A, &digest));
        let sig = find(find(&r, 0x7C).unwrap(), 0x82).unwrap();
        auth.verifying_key().verify_prehash(&digest, &Signature::from_der(sig).unwrap()).unwrap();
    }
    // 9C: the PIN right before each signature
    let sign = c.platform.key("9c.1");
    let r = ok(&mut c, &sign_apdu(0x9C, &digest));
    sign.verifying_key().verify_prehash(&digest, &Signature::from_der(find(find(&r, 0x7C).unwrap(), 0x82).unwrap()).unwrap()).unwrap();
    assert_eq!(split(c.apdu(&sign_apdu(0x9C, &digest))).1, SW_SECURITY);
    // a longer hash: its leftmost 32 bytes
    ok(&mut c, &cmd(0x20, 0, 0x80, &pin(b"123456")));
    let long = [6u8; 48];
    let r = ok(&mut c, &sign_apdu(0x9C, &long));
    sign.verifying_key().verify_prehash(&long[..32], &Signature::from_der(find(find(&r, 0x7C).unwrap(), 0x82).unwrap()).unwrap()).unwrap();

    // ECDH with 9D
    let peer = p256::SecretKey::from_slice(&[3u8; 32]).unwrap();
    let km_cert = certificate(&mut c, &[0x5F, 0xC1, 0x0B]);
    let km = check_certificate(&km_cert);
    let want = p256::ecdh::diffie_hellman(peer.to_nonzero_scalar(), p256::PublicKey::from(km).as_affine());
    let apdu = cmd(0x87, 0x11, 0x9D, &tlv(0x7C, &[tlv(0x82, &[]), tlv(0x85, peer.public_key().to_encoded_point(false).as_bytes())].concat()));
    let r = ok(&mut c, &apdu);
    assert_eq!(find(find(&r, 0x7C).unwrap(), 0x82).unwrap(), &want.raw_secret_bytes()[..]);
    // not a point on the curve
    let mut bad = peer.public_key().to_encoded_point(false).as_bytes().to_vec();
    bad[64] ^= 1;
    let apdu = cmd(0x87, 0x11, 0x9D, &tlv(0x7C, &[tlv(0x82, &[]), tlv(0x85, &bad)].concat()));
    assert_eq!(split(c.apdu(&apdu)).1, SW_BAD_DATA);

    assert_eq!(c.platform.touches, [Use::Authenticate, Use::Authenticate, Use::Sign, Use::Sign, Use::Decrypt]);
    c.platform.refuse = true;
    assert_eq!(split(c.apdu(&sign_apdu(0x9A, &digest))).1, SW_NO_TOUCH);
    // other algorithms and keys
    assert_eq!(split(c.apdu(&cmd(0x87, 0x07, 0x9A, &tlv(0x7C, &[tlv(0x82, &[]), tlv(0x81, &[0; 32])].concat())))).1, SW_WRONG_P1P2);
    assert_eq!(split(c.apdu(&cmd(0x87, 0x0A, 0x9B, &tlv(0x7C, &tlv(0x80, &[]))))).1, SW_SECURITY);
}

#[test]
fn reset_makes_new_keys() {
    let mut c = card();
    let first = certificate(&mut c, &[0x5F, 0xC1, 0x05]);
    assert_eq!(split(c.apdu(&[0, 0xFB, 0, 0])).1, SW_CONDITIONS);
    for _ in 0..3 {
        c.apdu(&cmd(0x20, 0, 0x80, &pin(b"000000")));
        c.apdu(&cmd(0x2C, 0, 0x80, &[pin(b"00000000"), pin(b"000000")].concat()));
    }
    ok(&mut c, &[0, 0xFB, 0, 0]);
    let second = certificate(&mut c, &[0x5F, 0xC1, 0x05]);
    assert_ne!(first, second);
    let auth = c.platform.key("9a.2");
    assert_eq!(&check_certificate(&second), auth.verifying_key());
    ok(&mut c, &cmd(0x20, 0, 0x80, &pin(b"123456")));
    // no management key: no key generation, no PUT DATA
    assert_eq!(split(c.apdu(&cmd(0x47, 0, 0x9A, &[0xAC, 3, 0x80, 1, 0x11]))).1, SW_SECURITY);
    assert_eq!(split(c.apdu(&cmd(0xDB, 0x3F, 0xFF, &[0x5C, 1, 0x7E, 0x53, 0]))).1, SW_SECURITY);
    assert_eq!(c.apdu(&[0, 0xFD, 0, 0]), sw(SW_INS));
}

#[test]
fn channels_have_their_own_sessions() {
    let mut c = card();
    let select = [0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00];
    assert_eq!(split(c.apdu_on(Channel::Frames, &select)).1, SW_OK);
    assert_eq!(split(c.apdu_on(Channel::Frames, &cmd(0x20, 0, 0x80, &pin(b"123456")))).1, SW_OK);
    assert_eq!(split(c.apdu_on(Channel::Frames, &cmd(0x20, 0, 0x80, &[]))).1, SW_OK);
    // the reader hasn't verified, and its VERIFY doesn't count for the page
    assert_eq!(split(c.apdu(&cmd(0x20, 0, 0x80, &[]))).1 >> 4, 0x63C);
    assert_eq!(split(c.apdu_on(Channel::Frames, &cmd(0x20, 0xFF, 0x80, &[]))).1, SW_OK);
    ok(&mut c, &cmd(0x20, 0, 0x80, &pin(b"123456")));
    assert_eq!(split(c.apdu_on(Channel::Frames, &cmd(0x20, 0, 0x80, &[]))).1 >> 4, 0x63C);
    assert_eq!(split(c.apdu(&cmd(0x20, 0, 0x80, &[]))).1, SW_OK);
}
