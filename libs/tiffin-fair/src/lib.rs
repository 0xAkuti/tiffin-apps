//! Games the Dabao can't cheat at (Tiffin `docs/games.md`).
//!
//! - [`dice`]: rolls from the true random number generator, each signed with the app's P-256
//!   key together with a number the computer chose, so a roll can't be made up by the computer
//!   or replayed from an earlier one.
//! - [`blackjack`]: the device shuffles, signs a commitment to the whole deck before the first
//!   card and reveals the deck after the hand, so the player can check that no card was changed
//!   while they played. The chips live in the app's storage, sealed to it.
//!
//! The computer checks signatures with the app's public key (op 1 of both apps).

#![no_std]
extern crate alloc;

pub mod blackjack;
pub mod dice;

use sha2::{Digest, Sha256};

/// What the games need from the device.
pub trait Device {
    /// 32 bytes from the true random number generator, or the status to answer.
    fn random(&mut self) -> Result<[u8; 32], u8>;
    /// The app's P-256 public key (x || y).
    fn public(&mut self) -> Result<[u8; 64], u8>;
    /// ECDSA P-256 signature (r || s) of a SHA-256 digest with that key.
    fn sign(&mut self, digest: &[u8; 32]) -> Result<[u8; 64], u8>;
    /// The app's saved state (blackjack's chips), if any.
    fn load(&mut self) -> Result<Option<alloc::vec::Vec<u8>>, u8>;
    fn save(&mut self, data: &[u8]) -> Result<(), u8>;
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Uniform random numbers below `n` (1-256), drawn from the device 32 bytes at a time.
pub struct Draw<'a, D: Device> {
    dev: &'a mut D,
    pool: [u8; 32],
    used: usize,
}

impl<'a, D: Device> Draw<'a, D> {
    pub fn new(dev: &'a mut D) -> Self { Draw { dev, pool: [0; 32], used: 32 } }

    pub fn below(&mut self, n: usize) -> Result<u8, u8> {
        // rejection sampling: only bytes under the largest multiple of n, so no value is likelier
        let limit = 256 - 256 % n;
        loop {
            if self.used == 32 {
                self.pool = self.dev.random()?;
                self.used = 0;
            }
            let b = self.pool[self.used] as usize;
            self.used += 1;
            if b < limit {
                return Ok((b % n) as u8);
            }
        }
    }

    pub fn device(&mut self) -> &mut D { self.dev }
}

#[cfg(test)]
pub(crate) mod fake {
    use alloc::vec::Vec;

    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::ecdsa::{Signature, SigningKey};

    pub struct Fake {
        pub seed: u64,
        pub key: SigningKey,
        pub saved: Option<Vec<u8>>,
        pub saves: usize,
        pub fail_save: bool,
    }

    impl Fake {
        pub fn new(seed: u64) -> Fake {
            Fake { seed, key: SigningKey::from_slice(&[7; 32]).unwrap(), saved: None, saves: 0, fail_save: false }
        }
    }

    impl super::Device for Fake {
        fn random(&mut self) -> Result<[u8; 32], u8> {
            let mut out = [0; 32];
            for b in out.iter_mut() {
                self.seed ^= self.seed << 13;
                self.seed ^= self.seed >> 7;
                self.seed ^= self.seed << 17;
                *b = (self.seed >> 24) as u8;
            }
            Ok(out)
        }
        fn public(&mut self) -> Result<[u8; 64], u8> {
            let p = self.key.verifying_key().to_encoded_point(false);
            Ok(p.as_bytes()[1..].try_into().unwrap())
        }
        fn sign(&mut self, digest: &[u8; 32]) -> Result<[u8; 64], u8> {
            let s: Signature = self.key.sign_prehash(digest).unwrap();
            Ok(s.to_bytes().into())
        }
        fn load(&mut self) -> Result<Option<Vec<u8>>, u8> { Ok(self.saved.clone()) }
        fn save(&mut self, data: &[u8]) -> Result<(), u8> {
            if self.fail_save {
                return Err(99);
            }
            self.saves += 1;
            self.saved = Some(data.to_vec());
            Ok(())
        }
    }

    /// Checks a signature as the computer does: the public key from op 1, SHA-256 of `msg`.
    pub fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        use p256::ecdsa::signature::Verifier;
        use p256::ecdsa::VerifyingKey;
        let key = VerifyingKey::from_sec1_bytes(&[&[4u8][..], public].concat()).unwrap();
        let sig = Signature::from_slice(sig).unwrap();
        key.verify(msg, &sig).is_ok()
    }
}
