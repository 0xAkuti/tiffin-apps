//! BIP 32 private key derivation on secp256k1 (hardened and normal steps), from a seed: what the
//! Dabao's key service does, for host tests and the simulator. On the device the keys stay in the
//! key service ([`crate::app::Device`]).

use hmac::{Hmac, Mac};
use k256::elliptic_curve::PrimeField;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{FieldBytes, NonZeroScalar, Scalar, SecretKey};
use sha2::Sha512;
use zeroize::Zeroizing;

pub const HARDENED: u32 = 0x8000_0000;
/// Ledger takes at most 10 steps.
pub const MAX_DEPTH: usize = 10;

fn hmac512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut m = <Hmac<Sha512> as Mac>::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p);
    }
    Zeroizing::new(m.finalize().into_bytes().into())
}

/// The key and chain code at `path` below the master key of `seed`, or None in the (2^-127)
/// case of an invalid step.
pub fn node(seed: &[u8], path: &[u32]) -> Option<(SecretKey, Zeroizing<[u8; 32]>)> {
    let i = hmac512(b"Bitcoin seed", &[seed]);
    below(&i[..32], &i[32..], path)
}

/// The key and chain code at `path` below the node (`key`, `chain`).
pub fn below(key: &[u8], chain: &[u8], path: &[u32]) -> Option<(SecretKey, Zeroizing<[u8; 32]>)> {
    if key.len() != 32 || chain.len() != 32 {
        return None;
    }
    let mut k: NonZeroScalar = Option::from(NonZeroScalar::from_repr(FieldBytes::clone_from_slice(key)))?;
    let mut c = Zeroizing::new(<[u8; 32]>::try_from(chain).unwrap());
    for &step in path {
        let i = if step & HARDENED != 0 {
            let kb = Zeroizing::new(k.to_bytes());
            hmac512(&c[..], &[&[0u8], &kb[..], &step.to_be_bytes()])
        } else {
            let public = SecretKey::from(k).public_key().to_encoded_point(true);
            hmac512(&c[..], &[public.as_bytes(), &step.to_be_bytes()])
        };
        let il: Scalar = Option::from(Scalar::from_repr(FieldBytes::clone_from_slice(&i[..32])))?;
        k = Option::from(NonZeroScalar::new(il + *k))?;
        c.copy_from_slice(&i[32..]);
    }
    Some((SecretKey::from(k), c))
}

/// The key at `path`.
pub fn derive(seed: &[u8], path: &[u32]) -> Option<SecretKey> { node(seed, path).map(|(k, _)| k) }

/// The key service's public key answer: the key at `path` (SEC1 uncompressed) and its chain code.
pub fn public(seed: &[u8], path: &[u32]) -> Option<([u8; 65], [u8; 32])> {
    let (k, c) = node(seed, path)?;
    Some((k.public_key().to_encoded_point(false).as_bytes().try_into().ok()?, *c))
}

/// The key service's ECDSA answer: r || s (low s, RFC 6979) and the recovery id.
pub fn sign(seed: &[u8], path: &[u32], hash: &[u8; 32]) -> Option<([u8; 64], u8)> {
    let key = k256::ecdsa::SigningKey::from(derive(seed, path)?);
    let (sig, rec) = key.sign_prehash_recoverable(hash).ok()?;
    Some((sig.to_bytes().into(), rec.to_byte()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }

    #[test]
    fn bip32_test_vector_1() {
        // BIP 32 test vector 1: seed 000102...0f, chain m/0H/1/2H/2/1000000000
        let seed = hex("000102030405060708090a0b0c0d0e0f");
        let h = HARDENED;
        let cases: &[(&[u32], &str, &str)] = &[
            (&[], "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35", "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"),
            (&[h], "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea", "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141"),
            (&[h, 1], "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368", "2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19"),
            (&[h, 1, h | 2], "cbce0d719ecf7431d88e6a89fa1483e02e35092af60c042b1df2ff59fa424dca", "04466b9cc8e161e966409ca52986c584f07e9dc81f735db683c3ff6ec7b1503f"),
            (&[h, 1, h | 2, 2, 1_000_000_000], "471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8", "c783e67b921d2beb8f6b389cc646d7263b4145701dadd2161548a8b078e65e9e"),
        ];
        for (path, key, chain) in cases {
            assert_eq!(derive(&seed, path).unwrap().to_bytes()[..], hex(key)[..], "{:?}", path);
            assert_eq!(node(&seed, path).unwrap().1[..], hex(chain)[..]);
        }
    }
}
