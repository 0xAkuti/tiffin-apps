//! EthLib's own test vectors at f0e41b61 (tests/vectors, CC0-1.0, from ethereum/EthLib
//! tests/cryptography/sphincs). Cases with inputs of the wrong length don't apply: the types
//! here refuse them.

use std::path::Path;

use tiffin_leansphincs::{SIG_LEN, SecretKey, Soft, verify};

fn field(text: &str, name: &str) -> String {
    let line = text.lines().find(|l| l.trim_start().starts_with(&format!("{name}:"))).unwrap();
    line.split_once(": ").unwrap().1.trim_matches('\'').to_string()
}

fn hex(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// (name, text) of every case of `op` whose inputs have the right length.
fn cases(op: &str) -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors").join(op);
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if let Ok(text) = std::fs::read_to_string(p.join("data.yaml")) {
            if field(&text, "output") != "null" {
                out.push((p.file_name().unwrap().to_string_lossy().into_owned(), text));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn key_gen() {
    let all = cases("key_gen");
    assert_eq!(all.len(), 2);
    for (name, t) in all {
        let seed = hex(&field(&t, "seed")).try_into().unwrap();
        let key = SecretKey::generate(&seed, &mut Soft::new(), &mut |_| true).unwrap();
        assert_eq!(key.public()[..], hex(&field(&t, "output")), "{name}");
        assert_eq!(SecretKey::from_cache(&seed, &key.top_cache()).public(), key.public(), "{name}");
    }
}

#[test]
fn sign() {
    let all = cases("sign");
    assert_eq!(all.len(), 3);
    for (name, t) in all {
        let seed = hex(&field(&t, "seed")).try_into().unwrap();
        let msg = hex(&field(&t, "message")).try_into().unwrap();
        let key = SecretKey::generate(&seed, &mut Soft::new(), &mut |_| true).unwrap();
        let key = SecretKey::from_cache(&seed, &key.top_cache());
        let mut sig = [0u8; SIG_LEN];
        key.sign(&msg, &mut sig, &mut Soft::new(), &mut |_| true).unwrap();
        assert!(sig[..] == hex(&field(&t, "output")), "{name}");
        assert!(verify(&key.public(), &msg, &sig), "{name}");
    }
}

#[test]
fn verify_cases() {
    let mut seen = [0; 2];
    for (name, t) in cases("verify") {
        let want = field(&t, "output") == "true";
        let (Ok(pk), Ok(msg), Ok(sig)) = (
            hex(&field(&t, "public_key")).try_into(),
            hex(&field(&t, "message")).try_into(),
            <[u8; SIG_LEN]>::try_from(hex(&field(&t, "signature"))),
        ) else {
            assert!(!want, "{name}");
            continue;
        };
        assert_eq!(verify(&pk, &msg, &sig), want, "{name}");
        seen[want as usize] += 1;
    }
    assert!(seen[0] > 15 && seen[1] == 3, "{seen:?}");
}

#[test]
fn stops_and_refuses_a_wrong_cache() {
    let seed = [7u8; 32];
    let mut calls = 0;
    assert!(SecretKey::generate(&seed, &mut Soft::new(), &mut |_| { calls += 1; calls < 5 }).is_none());
    let key = SecretKey::from_cache(&seed, &[1; tiffin_leansphincs::TOP_CACHE_LEN]);
    assert!(key.sign(&[0; 32], &mut [0; SIG_LEN], &mut Soft::new(), &mut |_| true).is_none());
}
