//! The fast key: every verifier takes its signatures, and it stays the key it is.

use tiffin_leansphincs::{FAST_CACHE_LEN, FastKey, SIG_LEN, SecretKey, Soft, verify};

fn make(seed: &[u8; 32]) -> Box<FastKey> { FastKey::generate(seed, &mut Soft::new(), &mut |_| true).unwrap() }

fn sign(key: &FastKey, msg: &[u8; 32]) -> Option<[u8; SIG_LEN]> {
    let mut sig = [0; SIG_LEN];
    key.sign(msg, &mut sig, &mut Soft::new(), &mut |_| true).map(|()| sig)
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

#[test]
fn signs_and_stays_the_same() {
    let seed = [7; 32];
    let key = make(&seed);
    let again = FastKey::from_cache(&seed, &key.cache());
    assert_eq!(key.public(), again.public());
    for m in 0..8 {
        let msg = [m; 32];
        let sig = sign(&key, &msg).unwrap();
        assert!(verify(&key.public(), &msg, &sig), "{m}");
        assert!(!verify(&key.public(), &[m ^ 1; 32], &sig), "{m}");
        assert!(sign(&again, &msg).unwrap() == sig, "{m}");
    }
    // a key people have accounts with: it may not change
    assert_eq!(hex(&key.public()), PUBLIC);
    let reference = SecretKey::generate(&seed, &mut Soft::new(), &mut |_| true).unwrap();
    assert!(reference.public()[..16] != key.public()[..16] && reference.public()[16..] != key.public()[16..]);
}

/// Any node of the cache that isn't the key's is noticed before a signature is handed out, or its
/// signatures (with the true public key) are unaffected.
#[test]
fn a_wrong_cache_signs_nothing() {
    let seed = [7; 32];
    let key = make(&seed);
    let mut refused = 0;
    for at in (0..FAST_CACHE_LEN).step_by(163) {
        let mut cache = key.cache();
        cache[at] ^= 1;
        let wrong = FastKey::from_cache(&seed, &cache);
        match sign(&wrong, &[3; 32]) {
            None => refused += 1,
            Some(sig) => assert!(wrong.public() == key.public() && verify(&key.public(), &[3; 32], &sig), "{at}"),
        }
    }
    assert!(refused >= 3, "{refused}");
    assert!(sign(&FastKey::from_cache(&[8; 32], &key.cache()), &[3; 32]).is_none());
}

const PUBLIC: &str = "a8f146b703b02a36169e971c65a13e84bb22feff55726008667104048bcba65b";
