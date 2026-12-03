//! Dice rolls the computer can check.
//!
//! | Op | Request | Reply on Ok |
//! | --- | --- | --- |
//! | 1 key | — | the app's P-256 public key (x ‖ y, 64 bytes) |
//! | 2 roll | count u8 (1-10), sides u8 (2-100), nonce (0-32 bytes, the rest) | session (8), roll u32le, sides u8, count u8, the dice (count bytes, 1-sides), signature (64) |
//! | 3 quick roll | count u8, sides u8 | the dice as text, `3 + 5 = 8` |
//!
//! The signature is ECDSA P-256 over SHA-256 of
//! `"tiffin.dice.v1\0" ‖ session ‖ roll u32le ‖ sides ‖ count ‖ dice ‖ nonce length u8 ‖ nonce`.
//! The session is drawn when the app starts its first roll and roll numbers count up from 1 in
//! it, so a skipped (hidden) roll shows as a gap. The nonce is the computer's: a fresh one
//! proves the roll is new, not an old signed roll played back.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::{sha256, Device, Draw};

pub const OP_KEY: u8 = 1;
pub const OP_ROLL: u8 = 2;
pub const OP_QUICK: u8 = 3;

pub const ST_OK: u8 = 0;
pub const ST_BAD_INPUT: u8 = 1;
/// The key service didn't answer (is the device set up?).
pub const ST_KEYS: u8 = 2;

pub const MAX_DICE: u8 = 10;
pub const MAX_SIDES: u8 = 100;
pub const MAX_NONCE: usize = 32;
pub const DOMAIN: &[u8] = b"tiffin.dice.v1\0";

#[derive(Default)]
pub struct Dice {
    session: Option<[u8; 8]>,
    rolls: u32,
}

/// The signed message of a roll.
pub fn message(session: &[u8; 8], roll: u32, sides: u8, dice: &[u8], nonce: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 15 + dice.len() + nonce.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(session);
    m.extend_from_slice(&roll.to_le_bytes());
    m.extend_from_slice(&[sides, dice.len() as u8]);
    m.extend_from_slice(dice);
    m.push(nonce.len() as u8);
    m.extend_from_slice(nonce);
    m
}

impl Dice {
    pub fn new() -> Dice { Dice::default() }

    pub fn handle(&mut self, p: &[u8], dev: &mut impl Device) -> Vec<u8> {
        let r = match p {
            [OP_KEY] => dev.public().map(|k| [&[ST_OK][..], &k].concat()),
            [OP_ROLL, count, sides, nonce @ ..] if valid(*count, *sides) && nonce.len() <= MAX_NONCE => {
                self.roll(*count, *sides, nonce, dev)
            }
            [OP_QUICK, count, sides] if valid(*count, *sides) => quick(*count, *sides, dev),
            _ => Err(ST_BAD_INPUT),
        };
        r.unwrap_or_else(|st| alloc::vec![st])
    }

    fn roll(&mut self, count: u8, sides: u8, nonce: &[u8], dev: &mut impl Device) -> Result<Vec<u8>, u8> {
        let session = match self.session {
            Some(s) => s,
            None => *self.session.insert(dev.random()?[..8].try_into().unwrap()),
        };
        let dice = throw(count, sides, dev)?;
        let roll = self.rolls + 1;
        let sig = dev.sign(&sha256(&[&message(&session, roll, sides, &dice, nonce)]))?;
        self.rolls = roll;
        let mut out = alloc::vec![ST_OK];
        out.extend_from_slice(&session);
        out.extend_from_slice(&roll.to_le_bytes());
        out.extend_from_slice(&[sides, count]);
        out.extend_from_slice(&dice);
        out.extend_from_slice(&sig);
        Ok(out)
    }
}

fn valid(count: u8, sides: u8) -> bool { (1..=MAX_DICE).contains(&count) && (2..=MAX_SIDES).contains(&sides) }

fn throw(count: u8, sides: u8, dev: &mut impl Device) -> Result<Vec<u8>, u8> {
    let mut draw = Draw::new(dev);
    (0..count).map(|_| draw.below(sides as usize).map(|v| v + 1)).collect()
}

fn quick(count: u8, sides: u8, dev: &mut impl Device) -> Result<Vec<u8>, u8> {
    let dice = throw(count, sides, dev)?;
    let mut s = String::new();
    for (i, d) in dice.iter().enumerate() {
        let _ = write!(s, "{}{d}", if i > 0 { " + " } else { "" });
    }
    if dice.len() > 1 {
        let _ = write!(s, " = {}", dice.iter().map(|&d| d as u32).sum::<u32>());
    }
    Ok([&[ST_OK][..], s.as_bytes()].concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{verify, Fake};

    #[test]
    fn a_roll_is_signed_and_numbered() {
        let mut d = Fake::new(1);
        let mut dice = Dice::new();
        let key = dice.handle(&[OP_KEY], &mut d);
        assert_eq!((key[0], key.len()), (ST_OK, 65));

        let mut session = None;
        for n in 1..=3u32 {
            let nonce = [n as u8; 16];
            let r = dice.handle(&[&[OP_ROLL, 3, 6][..], &nonce].concat(), &mut d);
            assert_eq!((r[0], r.len()), (ST_OK, 1 + 8 + 4 + 2 + 3 + 64));
            let s: [u8; 8] = r[1..9].try_into().unwrap();
            assert_eq!(*session.get_or_insert(s), s, "one session while the app runs");
            assert_eq!(u32::from_le_bytes(r[9..13].try_into().unwrap()), n);
            assert_eq!((r[13], r[14]), (6, 3));
            let faces = &r[15..18];
            assert!(faces.iter().all(|f| (1..=6).contains(f)));
            let sig = &r[18..];
            assert!(verify(&key[1..], &message(&s, n, 6, faces, &nonce), sig));
            assert!(!verify(&key[1..], &message(&s, n, 6, faces, &[0; 16]), sig), "bound to the nonce");
            assert!(!verify(&key[1..], &message(&s, n + 1, 6, faces, &nonce), sig), "bound to its number");
        }
    }

    #[test]
    fn every_face_comes_up_evenly() {
        let mut d = Fake::new(2);
        let mut counts = [0u32; 21];
        for _ in 0..6000 {
            let r = Dice::new().handle(&[OP_QUICK, 1, 20], &mut d);
            let n: usize = core::str::from_utf8(&r[1..]).unwrap().parse().unwrap();
            counts[n] += 1;
        }
        assert_eq!(counts[0], 0);
        assert!(counts[1..].iter().all(|&n| n.abs_diff(300) < 75), "{counts:?}");
    }

    #[test]
    fn quick_rolls_read_as_a_sum() {
        let mut d = Fake::new(3);
        let r = Dice::new().handle(&[OP_QUICK, 3, 6], &mut d);
        let s = core::str::from_utf8(&r[1..]).unwrap();
        let (dice, total) = s.split_once(" = ").unwrap();
        let sum: u32 = dice.split(" + ").map(|x| x.parse::<u32>().unwrap()).sum();
        assert_eq!(sum, total.parse().unwrap());
    }

    #[test]
    fn bad_requests() {
        let mut d = Fake::new(4);
        let mut dice = Dice::new();
        for req in [
            &[][..],
            &[OP_KEY, 0],
            &[OP_ROLL, 0, 6],
            &[OP_ROLL, 11, 6],
            &[OP_ROLL, 1, 1],
            &[OP_ROLL, 1, 101],
            &[OP_ROLL, 1],
            &[OP_QUICK, 1, 6, 0],
            &[9],
        ] {
            assert_eq!(dice.handle(req, &mut d), [ST_BAD_INPUT], "{req:?}");
        }
        assert_eq!(dice.handle(&[&[OP_ROLL, 1, 6][..], &[0; 33]].concat(), &mut d), [ST_BAD_INPUT]);
        assert_eq!(dice.rolls, 0);
    }
}
