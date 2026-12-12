//! Published test vectors: BIP340 (bitcoin/bips bip-0340/test-vectors.csv), NIP-06 (its two
//! examples) and NIP-44 v2 (paulmillr/nip44 `nip44.vectors.json`, SHA-256
//! 269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040, as NIP-44 gives it); then the
//! app's requests against a fake device.

use base64::Engine;
use k256::schnorr::SigningKey;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tiffin_nostr_core::*;

fn hex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
fn h32(s: &str) -> [u8; 32] { hex(s).try_into().unwrap() }
fn to_hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
fn b64(s: &str) -> Vec<u8> { base64::engine::general_purpose::STANDARD.decode(s).unwrap() }
fn key(s: &str) -> SigningKey { SigningKey::from_bytes(&hex(s)).unwrap() }

#[test]
fn bip340_signatures() {
    // vectors 0 and 1
    for (sk, pk, aux, msg, sig) in [
        (
            "0000000000000000000000000000000000000000000000000000000000000003",
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
        ),
        (
            "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef",
            "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
            "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a",
        ),
    ] {
        let k = key(sk);
        assert_eq!(to_hex(&public(&k)), pk);
        assert_eq!(to_hex(&sign(&k, &h32(msg), &h32(aux)).unwrap()), sig);
    }
}

#[test]
fn nip06_keys() {
    for (words, sk, pk) in [
        (
            "leader monkey parrot ring guide accident before fence cannon height naive bean",
            "7f7ff03d123792d6ac594bfa67bf6d0c0ab55b6b1fdb6249303fe861f1ccba9a",
            "17162c921dc4d2518f9a101db33695df1afb56ab82f5ff3e5da6eec3ca5cd917",
        ),
        (
            "what bleak badge arrange retreat wolf trade produce cricket blur garlic valid proud rude strong choose busy staff weather area salt hollow arm fade",
            "c15d739894c81a2fcfd3a2df85a0d2c0dbc47a280d092799f144d73d7ae78add",
            "d41b22899549e1f3d335a31002cfd382174006e166d3e658e3a5eecdb6463573",
        ),
    ] {
        let mut seed = [0u8; 64];
        pbkdf2::pbkdf2_hmac::<sha2::Sha512>(words.as_bytes(), b"mnemonic", 2048, &mut seed);
        // what the key service derives (its own BIP32, the same as tiffin_ledger_eth's)
        assert_eq!(PATH, [44 | 0x8000_0000, COIN | 0x8000_0000, 0x8000_0000, 0, 0]);
        let bip32_key = tiffin_ledger_eth::bip32::derive(&seed, &PATH).unwrap();
        // NIP-06's private key is the BIP32 one; the BIP340 key may hold its negation (even y)
        assert_eq!(to_hex(&bip32_key.to_bytes()), sk);
        assert_eq!(to_hex(&public(&signing_key(&bip32_key).unwrap())), pk);
    }
}

fn vectors() -> Value {
    let text = include_str!("nip44.vectors.json");
    assert_eq!(to_hex(&Sha256::digest(text.as_bytes())), "269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040");
    serde_json::from_str::<Value>(text).unwrap()["v2"].clone()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str { v[k].as_str().unwrap() }

#[test]
fn nip44_conversation_keys() {
    let v = vectors();
    for t in v["valid"]["get_conversation_key"].as_array().unwrap() {
        let c = conversation_key(&key(s(t, "sec1")), &h32(s(t, "pub2"))).unwrap();
        assert_eq!(to_hex(&c[..]), s(t, "conversation_key"));
    }
    for t in v["invalid"]["get_conversation_key"].as_array().unwrap() {
        let k = SigningKey::from_bytes(&hex(s(t, "sec1")));
        let c = k.ok().and_then(|k| conversation_key(&k, &h32(s(t, "pub2"))));
        assert!(c.is_none(), "{}", s(t, "note"));
    }
}

#[test]
fn nip44_message_keys_and_padding() {
    let v = vectors();
    let mk = &v["valid"]["get_message_keys"];
    let conv = h32(s(mk, "conversation_key"));
    for t in mk["keys"].as_array().unwrap() {
        let k = message_keys(&conv, &h32(s(t, "nonce")));
        assert_eq!(to_hex(&k[..32]), s(t, "chacha_key"));
        assert_eq!(to_hex(&k[32..44]), s(t, "chacha_nonce"));
        assert_eq!(to_hex(&k[44..]), s(t, "hmac_key"));
    }
    for t in v["valid"]["calc_padded_len"].as_array().unwrap() {
        assert_eq!(padded_len(t[0].as_u64().unwrap() as usize), t[1].as_u64().unwrap() as usize);
    }
}

#[test]
fn nip44_encrypt_decrypt() {
    let v = vectors();
    for t in v["valid"]["encrypt_decrypt"].as_array().unwrap() {
        let (k1, k2) = (key(s(t, "sec1")), key(s(t, "sec2")));
        let conv = conversation_key(&k1, &public(&k2)).unwrap();
        assert_eq!(to_hex(&conv[..]), s(t, "conversation_key"));
        assert_eq!(conv, conversation_key(&k2, &public(&k1)).unwrap());
        let payload = encrypt(&conv, &h32(s(t, "nonce")), s(t, "plaintext").as_bytes()).unwrap();
        assert_eq!(payload, b64(s(t, "payload")));
        assert_eq!(&decrypt(&conv, &payload).unwrap()[..], s(t, "plaintext").as_bytes());
    }
    for t in v["valid"]["encrypt_decrypt_long_msg"].as_array().unwrap() {
        let plain = s(t, "pattern").repeat(t["repeat"].as_u64().unwrap() as usize);
        assert_eq!(to_hex(&Sha256::digest(plain.as_bytes())), s(t, "plaintext_sha256"));
        let conv = h32(s(t, "conversation_key"));
        let payload = encrypt(&conv, &h32(s(t, "nonce")), plain.as_bytes()).unwrap();
        let text = base64::engine::general_purpose::STANDARD.encode(&payload);
        assert_eq!(to_hex(&Sha256::digest(text.as_bytes())), s(t, "payload_sha256"));
        assert_eq!(&decrypt(&conv, &payload).unwrap()[..], plain.as_bytes());
    }
    for n in v["invalid"]["encrypt_msg_lengths"].as_array().unwrap() {
        let n = n.as_u64().unwrap() as usize;
        assert!(encrypt(&[1; 32], &[2; 32], &vec![b'a'; n]).is_none(), "{}", n);
    }
    for t in v["invalid"]["decrypt"].as_array().unwrap() {
        // payloads that aren't base64 are the computer's to refuse; the rest, the app's
        let Ok(payload) = base64::engine::general_purpose::STANDARD.decode(s(t, "payload")) else { continue };
        assert!(decrypt(&h32(s(t, "conversation_key")), &payload).is_err(), "{}", s(t, "note"));
    }
}

// ---- the app's requests ----

struct Fake {
    key: Option<SigningKey>,
    answer: Result<Approved, NotApproved>,
    asked: Vec<Op>,
}

impl Device for Fake {
    fn public(&mut self) -> Option<[u8; 32]> { self.key.as_ref().map(public) }
    fn sign(&mut self, id: &[u8; 32], aux: &[u8; 32]) -> Option<[u8; 64]> { sign(self.key.as_ref()?, id, aux) }
    fn shared_x(&mut self, peer: &[u8; 32]) -> Option<zeroize::Zeroizing<[u8; 32]>> { shared_x(self.key.as_ref()?, peer) }
    fn approve(&mut self, what: Op) -> Result<Approved, NotApproved> {
        self.asked.push(what);
        self.answer
    }
    fn random(&mut self) -> Option<[u8; 32]> { Some([7; 32]) }
}

fn fake(answer: Result<Approved, NotApproved>) -> Fake {
    Fake { key: Some(key("b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef")), answer, asked: vec![] }
}

#[test]
fn key_needs_no_touch() {
    let mut d = fake(Err(NotApproved::NoTouch));
    let r = handle(&[OP_KEY], &mut d);
    assert_eq!(r[0], OK);
    assert_eq!(to_hex(&r[1..]), "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659");
    assert!(d.asked.is_empty());
    assert_eq!(handle(&[OP_KEY, 0], &mut d), vec![BAD_REQUEST]);
    assert_eq!(handle(&[OP_KEY], &mut Fake { key: None, ..fake(Ok(Approved::Tap)) }), vec![NO_KEY]);
}

#[test]
fn sign_after_a_touch() {
    let mut d = fake(Ok(Approved::Opened { secs: 300 }));
    let id = [9u8; 32];
    let r = handle(&[&[OP_SIGN][..], &id].concat(), &mut d);
    assert_eq!(&r[..4], &[OK, 1, 0x2c, 0x01]);
    let sig = k256::schnorr::Signature::try_from(&r[4..]).unwrap();
    use k256::schnorr::signature::hazmat::PrehashVerifier;
    d.key.as_ref().unwrap().verifying_key().verify_prehash(&id, &sig).unwrap();
    assert_eq!(d.asked, vec![Op::Sign]);
    // not 32 bytes: refused before any touch
    let mut d = fake(Ok(Approved::Tap));
    assert_eq!(handle(&[OP_SIGN, 1, 2], &mut d), vec![BAD_REQUEST]);
    assert!(d.asked.is_empty());
    for (e, code) in [(NotApproved::NoTouch, NO_TOUCH), (NotApproved::Busy, BUSY), (NotApproved::Refused, REFUSED)] {
        assert_eq!(handle(&[&[OP_SIGN][..], &id].concat(), &mut fake(Err(e))), vec![code]);
    }
}

#[test]
fn encrypt_and_decrypt_with_a_peer() {
    let peer = key("0000000000000000000000000000000000000000000000000000000000000003");
    let mut d = fake(Ok(Approved::Window { secs: 12 }));
    let me = public(d.key.as_ref().unwrap());
    let r = handle(&[&[OP_ENCRYPT][..], &public(&peer), b"hello"].concat(), &mut d);
    assert_eq!(&r[..4], &[OK, 2, 12, 0]);
    // the peer reads it
    let conv = conversation_key(&peer, &me).unwrap();
    assert_eq!(&decrypt(&conv, &r[4..]).unwrap()[..], b"hello");
    // and the app reads the peer's
    let payload = encrypt(&conv, &[5; 32], b"hi back").unwrap();
    let r = handle(&[&[OP_DECRYPT][..], &public(&peer), &payload].concat(), &mut d);
    assert_eq!(&r[4..], b"hi back");
    assert_eq!(d.asked, vec![Op::Encrypt, Op::Decrypt]);
    // a payload for another conversation: refused, no touch asked
    let mut d = fake(Ok(Approved::Tap));
    let other = encrypt(&[1; 32], &[5; 32], b"x").unwrap();
    assert_eq!(handle(&[&[OP_DECRYPT][..], &public(&peer), &other].concat(), &mut d), vec![UNDECRYPTABLE]);
    assert!(d.asked.is_empty());
    // longest plaintext: the reply fits a frame
    let r = handle(&[&[OP_ENCRYPT][..], &public(&peer), &[b'a'; MAX_PLAINTEXT]].concat(), &mut d);
    assert_eq!(r[0], OK);
    assert!(r.len() <= 2048, "{}", r.len());
    assert_eq!(handle(&[&[OP_ENCRYPT][..], &public(&peer), &[b'a'; MAX_PLAINTEXT + 1]].concat(), &mut d), vec![BAD_REQUEST]);
    // a peer key that isn't on the curve
    assert_eq!(handle(&[&[OP_ENCRYPT][..], &[0xff; 32], b"x"].concat(), &mut d), vec![BAD_REQUEST]);
}
