//! Against age v1.3.2 itself: a key pair and a file it made (`age-1.3.2.txt`).

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tiffin_age_pq::{ENC_LEN, Identity, PK_LEN};

fn vectors() -> std::collections::HashMap<String, Vec<u8>> {
    include_str!("age-1.3.2.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once(' '))
        .map(|(k, v)| (k.to_string(), (0..v.len()).step_by(2).map(|i| u8::from_str_radix(&v[i..i + 2], 16).unwrap()).collect()))
        .collect()
}

#[test]
fn recipient_matches_age_keygen() {
    let v = vectors();
    let id = Identity::from_seed(v["seed"][..].try_into().unwrap());
    assert_eq!(&id.public_key()[..], &v["recipient"][..PK_LEN]);
}

#[test]
fn opens_a_file_age_encrypted() {
    let v = vectors();
    let id = Identity::from_seed(v["seed"][..].try_into().unwrap());
    let enc: [u8; ENC_LEN] = v["enc"][..].try_into().unwrap();
    let body: [u8; 32] = v["body"][..].try_into().unwrap();
    let file_key = id.unwrap(&enc, &body).expect("the stanza opens");
    // the file key is right if it authenticates the header as age does (age spec, header MAC)
    let mut mac_key = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(Some(b""), &file_key).expand(b"header", &mut mac_key).unwrap();
    let mut mac = <Hmac<Sha256>>::new_from_slice(&mac_key).unwrap();
    mac.update(&v["header"]);
    mac.verify_slice(&v["mac"]).expect("header MAC");

    // another identity, a changed body or encapsulated key: not ours
    assert!(Identity::from_seed(&[7; 32]).unwrap(&enc, &body).is_none());
    let mut b = body;
    b[0] ^= 1;
    assert!(id.unwrap(&enc, &b).is_none());
    let mut e = enc;
    e[100] ^= 1;
    assert!(id.unwrap(&e, &body).is_none());
    // a low-order X25519 share is refused
    let mut e = enc;
    e[1088..].fill(0);
    assert!(id.unwrap(&e, &body).is_none());
}
