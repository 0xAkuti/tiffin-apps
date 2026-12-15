//! ethereum/lean-sphincs' own vectors (b8baf1b, evm/test/LeanSphincs.t.sol): its keys and signatures, byte
//! for byte, and what its verifier accepts.

use tiffin_leanpq_core::{CACHE_LEN, MESSAGE_LEN, PUBLIC_LEN, SIG_LEN, Scratch, SecretKey, Soft, verify};

struct Vector {
    label: String,
    public: [u8; PUBLIC_LEN],
    msg: [u8; MESSAGE_LEN],
    sig: Box<[u8; SIG_LEN]>,
}

fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }

fn vectors() -> Vec<Vector> {
    include_str!("vectors.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            Vector {
                label: f[0].into(),
                public: unhex(f[1]).try_into().unwrap(),
                msg: unhex(f[2]).try_into().unwrap(),
                sig: unhex(f[3]).into_boxed_slice().try_into().unwrap(),
            }
        })
        .collect()
}

#[test]
fn verifies_theirs_and_refuses_changed_ones() {
    let v = vectors();
    assert_eq!(v.len(), 10);
    for x in &v {
        assert!(verify(&x.public, &x.msg, &x.sig), "{}", x.label);
        for at in [0, 20, 3759, 3760, 3764, 6771] {
            let mut sig = x.sig.clone();
            sig[at] ^= 1;
            assert!(!verify(&x.public, &x.msg, &sig), "{} {at}", x.label);
        }
        let mut msg = x.msg;
        msg[39] ^= 0x80;
        assert!(!verify(&x.public, &msg, &x.sig), "{}", x.label);
    }
}

#[test]
fn keys_and_signatures_as_the_reference() {
    let v = vectors();
    let mut work = 0u32;
    for (seed, labels, chains) in [
        ([9u8; 32], ["python_key0_0", "python_key0_1"], false),
        ([7u8; 32], ["python_key1_2", "python_key1_3"], true),
    ] {
        // odd batches, to cross their edges; the second key with chains of hashes
        let mut k = if chains { Soft::chained(97) } else { Soft::new(97) };
        let mut scratch = Scratch::new();
        let key = SecretKey::generate(&seed, &mut k, &mut scratch, &mut |n| {
            work += n;
            true
        })
        .unwrap();
        let mine: Vec<&Vector> = v.iter().filter(|x| labels.contains(&x.label.as_str())).collect();
        assert_eq!(key.public(), mine[0].public);
        // from its kept leaves, at once
        let cache: Box<[u8; CACHE_LEN]> = key.cache();
        let key = SecretKey::from_cache(&seed, &cache, &mut Soft::new(128));
        assert_eq!(key.public(), mine[0].public);
        for x in mine {
            let mut sig = Box::new([0u8; SIG_LEN]);
            let mut signing = 0u32;
            key.sign(&x.msg, &mut sig, &mut k, &mut scratch, &mut |n| {
                signing += n;
                true
            })
            .unwrap();
            assert!(sig[..] == x.sig[..], "{}", x.label);
            println!("{}: {signing} permutations counted", x.label);
        }
    }
    println!("key generation: {} permutations counted", work / 2);
}

#[test]
fn changed_nodes_change_the_public_key() {
    let mut k = Soft::new(128);
    let key = SecretKey::generate(&[9; 32], &mut k, &mut Scratch::new(), &mut |_| true).unwrap();
    let mut cache = key.cache();
    cache[100] ^= 1;
    assert_ne!(SecretKey::from_cache(&[9; 32], &cache, &mut k).public(), key.public());
}
