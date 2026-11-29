//! CTAP 2.1 PIN/UV auth protocols 1 and 2 (section 6.5.6 and 6.5.7): the key agreement with
//! the platform, and the encryption and MACs the PIN commands and pinUvAuthParam use.
//! Security-critical.
//!
//! The key-agreement key lives in the app's memory and is replaced on every start and after
//! each wrong PIN (as CTAP asks); it protects the PIN on its way from the browser only.

use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cbor::{Value, bytes, int};

type HmacSha256 = Hmac<Sha256>;
type Enc = cbc::Encryptor<aes::Aes256>;
type Dec = cbc::Decryptor<aes::Aes256>;

/// COSE algorithm of the key-agreement key: ECDH-ES + HKDF-256.
const ECDH_ES_HKDF_256: i128 = -25;

pub struct KeyAgreement {
    sk: SecretKey,
}

impl KeyAgreement {
    /// From 32 random bytes; `None` if they aren't a valid scalar (try again).
    pub fn new(seed: &[u8; 32]) -> Option<Self> { SecretKey::from_slice(seed).ok().map(|sk| KeyAgreement { sk }) }

    pub fn public(&self) -> [u8; 64] {
        let p = self.sk.public_key().to_encoded_point(false);
        p.as_bytes()[1..65].try_into().unwrap()
    }

    /// The public key as `getKeyAgreement` answers it.
    pub fn cose(&self) -> Value {
        let p = self.public();
        cose_ecdh(&p)
    }

    /// The shared secret Z (the x coordinate) with the platform's COSE key.
    fn ecdh(&self, peer: &Value) -> Result<Zeroizing<[u8; 32]>, u8> {
        let get = |k: i128| peer.get_int(k);
        if get(1).and_then(Value::as_int) != Some(2) || get(-1).and_then(Value::as_int) != Some(1) {
            return Err(crate::ctap2::ERR_INVALID_PARAMETER);
        }
        let x = get(-2).and_then(Value::as_bytes).ok_or(crate::ctap2::ERR_MISSING_PARAMETER)?;
        let y = get(-3).and_then(Value::as_bytes).ok_or(crate::ctap2::ERR_MISSING_PARAMETER)?;
        if x.len() != 32 || y.len() != 32 {
            return Err(crate::ctap2::ERR_INVALID_PARAMETER);
        }
        let point = EncodedPoint::from_affine_coordinates(x.into(), y.into(), false);
        let peer: Option<PublicKey> = PublicKey::from_encoded_point(&point).into();
        let peer = peer.ok_or(crate::ctap2::ERR_INVALID_PARAMETER)?;
        let shared = p256::ecdh::diffie_hellman(self.sk.to_nonzero_scalar(), peer.as_affine());
        let mut z = Zeroizing::new([0u8; 32]);
        z.copy_from_slice(shared.raw_secret_bytes());
        Ok(z)
    }
}

/// A COSE ECDH public key (getKeyAgreement's and the platform's form).
pub fn cose_ecdh(public: &[u8; 64]) -> Value {
    Value::Map(vec![
        (int(1), int(2)),
        (int(3), int(ECDH_ES_HKDF_256)),
        (int(-1), int(1)),
        (int(-2), bytes(&public[..32])),
        (int(-3), bytes(&public[32..])),
    ])
}

/// The keys a protocol derives from Z.
pub struct Shared {
    hmac: Zeroizing<[u8; 32]>,
    aes: Zeroizing<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    One,
    Two,
}

impl Protocol {
    pub fn from_value(v: Option<&Value>) -> Result<Self, u8> {
        match v.ok_or(crate::ctap2::ERR_MISSING_PARAMETER)?.as_int() {
            Some(1) => Ok(Protocol::One),
            Some(2) => Ok(Protocol::Two),
            Some(_) => Err(crate::ctap2::ERR_INVALID_PARAMETER),
            None => Err(crate::ctap2::ERR_INVALID_CBOR),
        }
    }

    /// decapsulate(): the shared keys with the platform's key-agreement key.
    pub fn shared(&self, ka: &KeyAgreement, peer: &Value) -> Result<Shared, u8> {
        let z = ka.ecdh(peer)?;
        Ok(self.kdf(&z))
    }

    fn kdf(&self, z: &[u8; 32]) -> Shared {
        match self {
            Protocol::One => {
                let k: [u8; 32] = Sha256::digest(z).into();
                Shared { hmac: Zeroizing::new(k), aes: Zeroizing::new(k) }
            }
            Protocol::Two => {
                let hk = hkdf::Hkdf::<Sha256>::new(Some(&[0u8; 32]), z);
                let (mut h, mut a) = (Zeroizing::new([0u8; 32]), Zeroizing::new([0u8; 32]));
                hk.expand(b"CTAP2 HMAC key", &mut h[..]).unwrap();
                hk.expand(b"CTAP2 AES key", &mut a[..]).unwrap();
                Shared { hmac: h, aes: a }
            }
        }
    }

    /// encrypt(): `iv` is random (protocol 2 sends it in front; protocol 1 uses zeros).
    pub fn encrypt(&self, s: &Shared, pt: &[u8], iv: &[u8; 16]) -> Vec<u8> {
        let iv = if *self == Protocol::One { [0u8; 16] } else { *iv };
        let mut buf = pt.to_vec();
        let n = buf.len();
        Enc::new((&*s.aes).into(), (&iv).into()).encrypt_padded_mut::<NoPadding>(&mut buf, n).unwrap();
        if *self == Protocol::Two { [&iv[..], &buf].concat() } else { buf }
    }

    pub fn decrypt(&self, s: &Shared, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, u8> {
        let (iv, body) = match self {
            Protocol::One => ([0u8; 16], ct),
            Protocol::Two if ct.len() >= 16 => (ct[..16].try_into().unwrap(), &ct[16..]),
            Protocol::Two => return Err(crate::ctap2::ERR_INVALID_PARAMETER),
        };
        if body.is_empty() || body.len() % 16 != 0 {
            return Err(crate::ctap2::ERR_INVALID_PARAMETER);
        }
        let mut buf = Zeroizing::new(body.to_vec());
        Dec::new((&*s.aes).into(), (&iv).into())
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .map_err(|_| crate::ctap2::ERR_INVALID_PARAMETER)?;
        Ok(buf)
    }

    /// authenticate() with a 32-byte key (the shared HMAC key or a pinUvAuthToken).
    pub fn authenticate(&self, key: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut m = <HmacSha256 as Mac>::new_from_slice(key).unwrap();
        m.update(msg);
        let tag = m.finalize().into_bytes();
        match self {
            Protocol::One => tag[..16].to_vec(),
            Protocol::Two => tag.to_vec(),
        }
    }

    /// verify(): constant time.
    pub fn verify(&self, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let want = match self {
            Protocol::One => 16,
            Protocol::Two => 32,
        };
        if sig.len() != want {
            return false;
        }
        let mut m = <HmacSha256 as Mac>::new_from_slice(key).unwrap();
        m.update(msg);
        m.verify_truncated_left(sig).is_ok()
    }

    /// verify() with the shared secret (setPIN, changePIN).
    pub fn verify_shared(&self, s: &Shared, msg: &[u8], sig: &[u8]) -> bool { self.verify(&s.hmac[..], msg, sig) }
}

/// The platform's side, for tests and the simulator's client: encapsulate() with the
/// authenticator's COSE key.
pub fn encapsulate(p: Protocol, platform: &KeyAgreement, authenticator: &Value) -> Result<(Value, Shared), u8> {
    Ok((platform.cose(), p.shared(platform, authenticator)?))
}

impl Shared {
    pub fn hmac_key(&self) -> &[u8] { &self.hmac[..] }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (KeyAgreement, KeyAgreement) {
        (KeyAgreement::new(&[1; 32]).unwrap(), KeyAgreement::new(&[2; 32]).unwrap())
    }

    #[test]
    fn both_sides_agree() {
        let (a, b) = pair();
        for p in [Protocol::One, Protocol::Two] {
            let sa = p.shared(&a, &b.cose()).unwrap();
            let (_, sb) = encapsulate(p, &b, &a.cose()).unwrap();
            assert_eq!(sa.hmac_key(), sb.hmac_key());
            let ct = p.encrypt(&sa, &[7u8; 64], &[9; 16]);
            assert_eq!(ct.len(), if p == Protocol::Two { 80 } else { 64 });
            assert_eq!(&p.decrypt(&sb, &ct).unwrap()[..], &[7u8; 64]);
            let mac = p.authenticate(sa.hmac_key(), b"msg");
            assert!(p.verify_shared(&sb, b"msg", &mac));
            assert!(!p.verify_shared(&sb, b"msh", &mac));
            assert!(!p.verify_shared(&sb, b"msg", &mac[..mac.len() - 1]));
        }
    }

    #[test]
    fn protocol_one_is_sha256_of_z() {
        // CTAP 2.1: protocol 1's shared secret is SHA-256(Z), the AES and HMAC key alike
        let (a, b) = pair();
        let z = a.ecdh(&b.cose()).unwrap();
        let s = Protocol::One.shared(&a, &b.cose()).unwrap();
        assert_eq!(s.hmac_key(), &Sha256::digest(&z[..])[..]);
        assert_eq!(&s.aes[..], s.hmac_key());
        let s2 = Protocol::Two.shared(&a, &b.cose()).unwrap();
        assert_ne!(&s2.aes[..], s2.hmac_key());
    }

    #[test]
    fn rejects_bad_peers() {
        let (a, _) = pair();
        let mut bad = a.cose();
        if let Value::Map(ref mut m) = bad {
            m[3].1 = bytes(&[0; 32]); // x = 0: not on the curve with that y
        }
        assert!(a.ecdh(&bad).is_err());
        assert!(a.ecdh(&Value::Map(vec![])).is_err());
        assert!(Protocol::Two.decrypt(&Protocol::Two.shared(&a, &a.cose()).unwrap(), &[0; 20]).is_err());
    }
}
