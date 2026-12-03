//! The Tiffin passwords app (Tiffin `docs/passwords.md`): logins kept in the app's own storage
//! on the device, a password shown only after a touch, and passwords made from the device's
//! true random number generator.
//!
//! Requests are `op` + data, replies `status` + data. Text is a length byte and UTF-8.
//!
//! | Op | Request | Reply on Ok |
//! | --- | --- | --- |
//! | 1 list | — | per login: name, user |
//! | 2 add | name, user, length u8, classes u8, password (the rest) | the password |
//! | 3 show | name (touch, or an unlocked window) | user, password |
//! | 4 remove | name (touch) | — |
//! | 5 generate | length u8, classes u8 | a password, not kept |
//!
//! `add` keeps the password it is given when `length` is 0; otherwise the device makes one of
//! `length` characters (8-64) from `classes` (bits: 1 lower case, 2 upper case, 4 digits,
//! 8 symbols), with at least one of each, and the password field is empty.

#![no_std]
extern crate alloc;

use alloc::vec::Vec;

use zeroize::Zeroizing;

pub const OP_LIST: u8 = 1;
pub const OP_ADD: u8 = 2;
pub const OP_SHOW: u8 = 3;
pub const OP_REMOVE: u8 = 4;
pub const OP_GENERATE: u8 = 5;

pub const ST_OK: u8 = 0;
pub const ST_BAD_INPUT: u8 = 1;
pub const ST_EXISTS: u8 = 2;
pub const ST_NOT_FOUND: u8 = 3;
pub const ST_FULL: u8 = 4;
/// Nobody touched the device in time.
pub const ST_NO_TOUCH: u8 = 5;
/// The device's storage failed (or the device has no keys yet).
pub const ST_STORAGE: u8 = 6;
/// The owner refused on the device (a touch of PC1).
pub const ST_REFUSED: u8 = 7;
/// Another request already waits for a touch.
pub const ST_BUSY: u8 = 8;

pub const MAX_NAME: usize = 24;
pub const MAX_USER: usize = 40;
pub const MAX_PASSWORD: usize = 64;
pub const MIN_GENERATED: usize = 8;
/// Logins per device: a list stays under the router's 2048-byte replies, and other apps keep
/// room in the device's 128 records.
pub const MAX_LOGINS: usize = 30;

pub const LOWER: u8 = 1;
pub const UPPER: u8 = 2;
pub const DIGITS: u8 = 4;
pub const SYMBOLS: u8 = 8;
const SETS: [(u8, &[u8]); 4] = [
    (LOWER, b"abcdefghijklmnopqrstuvwxyz"),
    (UPPER, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    (DIGITS, b"0123456789"),
    (SYMBOLS, b"!#$%&*+-=?@^_"),
];

const RECORD_VERSION: u8 = 1;

pub enum StoreError {
    Full,
    Failed,
}

/// What the logins need from the device.
pub trait Device {
    fn read(&mut self, id: u16) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError>;
    fn write(&mut self, id: u16, data: &[u8]) -> Result<(), StoreError>;
    fn delete(&mut self, id: u16) -> Result<(), StoreError>;
    /// Record ids, ascending.
    fn list(&mut self) -> Result<Vec<u16>, StoreError>;
    /// Waits for a touch (`window`: an unlocked window answers at once, a hold opens one):
    /// `Ok` after one, else the status to answer (`ST_NO_TOUCH`, `ST_REFUSED`, `ST_BUSY`).
    fn approve(&mut self, window: bool) -> Result<(), u8>;
    /// 32 bytes from the true random number generator.
    fn random(&mut self) -> Result<[u8; 32], u8>;
}

/// One stored login: version, name, user, password, each text a length byte and UTF-8.
struct Login {
    id: u16,
    name: Vec<u8>,
    user: Vec<u8>,
    password: Zeroizing<Vec<u8>>,
}

/// A length-prefixed text of at most `max` bytes (at least `min`) and what follows it.
fn split_text(p: &[u8], min: usize, max: usize) -> Option<(&[u8], &[u8])> {
    let n = *p.first()? as usize;
    let t = p.get(1..1 + n)?;
    ((min..=max).contains(&n) && core::str::from_utf8(t).is_ok()).then(|| (t, &p[1 + n..]))
}

fn put_text(out: &mut Vec<u8>, t: &[u8]) {
    out.push(t.len() as u8);
    out.extend_from_slice(t);
}

fn parse_login(id: u16, r: &[u8]) -> Option<Login> {
    if *r.first()? != RECORD_VERSION {
        return None;
    }
    let (name, rest) = split_text(&r[1..], 1, MAX_NAME)?;
    let (user, rest) = split_text(rest, 0, MAX_USER)?;
    let (password, rest) = split_text(rest, 1, MAX_PASSWORD)?;
    rest.is_empty().then(|| Login { id, name: name.to_vec(), user: user.to_vec(), password: Zeroizing::new(password.to_vec()) })
}

fn record(name: &[u8], user: &[u8], password: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut r = Zeroizing::new(Vec::with_capacity(4 + name.len() + user.len() + password.len()));
    r.push(RECORD_VERSION);
    put_text(&mut r, name);
    put_text(&mut r, user);
    put_text(&mut r, password);
    r
}

fn store_status(e: StoreError) -> u8 {
    match e {
        StoreError::Full => ST_FULL,
        StoreError::Failed => ST_STORAGE,
    }
}

fn logins(dev: &mut impl Device) -> Result<Vec<Login>, u8> {
    let mut out = Vec::new();
    for id in dev.list().map_err(store_status)? {
        // a record this version can't read is skipped, not fatal
        if let Some(r) = dev.read(id).map_err(store_status)? {
            out.extend(parse_login(id, &r));
        }
    }
    Ok(out)
}

/// Uniform random bytes below `n` (1-256), drawn from the device 32 at a time.
struct Draw<'a, D: Device> {
    dev: &'a mut D,
    pool: Zeroizing<[u8; 32]>,
    used: usize,
}

impl<'a, D: Device> Draw<'a, D> {
    fn new(dev: &'a mut D) -> Self { Draw { dev, pool: Zeroizing::new([0; 32]), used: 32 } }

    fn below(&mut self, n: usize) -> Result<usize, u8> {
        // rejection sampling: only bytes under the largest multiple of n, so no value is likelier
        let limit = 256 - 256 % n;
        loop {
            if self.used == 32 {
                *self.pool = self.dev.random()?;
                self.used = 0;
            }
            let b = self.pool[self.used] as usize;
            self.used += 1;
            if b < limit {
                return Ok(b % n);
            }
        }
    }
}

/// A password of `len` characters from `classes`, with at least one of each class.
pub fn generate(len: usize, classes: u8, dev: &mut impl Device) -> Result<Zeroizing<Vec<u8>>, u8> {
    let picked: Vec<&[u8]> = SETS.iter().filter(|(bit, _)| classes & bit != 0).map(|(_, s)| *s).collect();
    if picked.is_empty() || classes & !0x0f != 0 || !(MIN_GENERATED..=MAX_PASSWORD).contains(&len) {
        return Err(ST_BAD_INPUT);
    }
    let alphabet: Vec<u8> = picked.concat();
    let mut draw = Draw::new(dev);
    loop {
        let mut pw = Zeroizing::new(Vec::with_capacity(len));
        for _ in 0..len {
            pw.push(alphabet[draw.below(alphabet.len())?]);
        }
        // drawn again whole when a class is missing, so every password is equally likely
        if picked.iter().all(|set| pw.iter().any(|c| set.contains(c))) {
            return Ok(pw);
        }
    }
}

/// Answers one request.
pub fn handle(p: &[u8], dev: &mut impl Device) -> Vec<u8> {
    let Some((&op, data)) = p.split_first() else { return alloc::vec![ST_BAD_INPUT] };
    let r = match op {
        OP_LIST if data.is_empty() => list(dev),
        OP_ADD => add(data, dev),
        OP_SHOW => show(data, dev),
        OP_REMOVE => remove(data, dev),
        OP_GENERATE if data.len() == 2 => generate(data[0] as usize, data[1], dev).map(|pw| reply_text(&pw)),
        _ => Err(ST_BAD_INPUT),
    };
    r.unwrap_or_else(|st| alloc::vec![st])
}

fn reply_text(t: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![ST_OK];
    put_text(&mut out, t);
    out
}

fn list(dev: &mut impl Device) -> Result<Vec<u8>, u8> {
    let mut out = alloc::vec![ST_OK];
    for l in logins(dev)? {
        put_text(&mut out, &l.name);
        put_text(&mut out, &l.user);
    }
    Ok(out)
}

fn add(data: &[u8], dev: &mut impl Device) -> Result<Vec<u8>, u8> {
    let (name, rest) = split_text(data, 1, MAX_NAME).ok_or(ST_BAD_INPUT)?;
    let (user, rest) = split_text(rest, 0, MAX_USER).ok_or(ST_BAD_INPUT)?;
    let [len, classes, given @ ..] = rest else { return Err(ST_BAD_INPUT) };
    let given_ok = (1..=MAX_PASSWORD).contains(&given.len()) && core::str::from_utf8(given).is_ok();
    if (*len == 0 && !given_ok) || (*len != 0 && !given.is_empty()) {
        return Err(ST_BAD_INPUT);
    }
    let ids = dev.list().map_err(store_status)?;
    if logins(dev)?.iter().any(|l| l.name == name) {
        return Err(ST_EXISTS);
    }
    if ids.len() >= MAX_LOGINS {
        return Err(ST_FULL);
    }
    let password = if *len == 0 { Zeroizing::new(given.to_vec()) } else { generate(*len as usize, *classes, dev)? };
    let id = (1..=u16::MAX).find(|i| !ids.contains(i)).ok_or(ST_FULL)?;
    dev.write(id, &record(name, user, &password)).map_err(store_status)?;
    Ok(reply_text(&password))
}

fn find(data: &[u8], dev: &mut impl Device) -> Result<Login, u8> {
    let (name, rest) = split_text(data, 1, MAX_NAME).ok_or(ST_BAD_INPUT)?;
    if !rest.is_empty() {
        return Err(ST_BAD_INPUT);
    }
    logins(dev)?.into_iter().find(|l| l.name == name).ok_or(ST_NOT_FOUND)
}

fn show(data: &[u8], dev: &mut impl Device) -> Result<Vec<u8>, u8> {
    let login = find(data, dev)?;
    dev.approve(true)?;
    let mut out = alloc::vec![ST_OK];
    put_text(&mut out, &login.user);
    put_text(&mut out, &login.password);
    Ok(out)
}

fn remove(data: &[u8], dev: &mut impl Device) -> Result<Vec<u8>, u8> {
    let login = find(data, dev)?;
    dev.approve(false)?;
    dev.delete(login.id).map_err(store_status)?;
    Ok(alloc::vec![ST_OK])
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    use super::*;

    #[derive(Default)]
    struct Fake {
        recs: BTreeMap<u16, Vec<u8>>,
        refuse: Option<u8>,
        touches: Vec<bool>,
        seed: u64,
    }

    impl Device for Fake {
        fn read(&mut self, id: u16) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
            Ok(self.recs.get(&id).cloned().map(Zeroizing::new))
        }
        fn write(&mut self, id: u16, data: &[u8]) -> Result<(), StoreError> {
            self.recs.insert(id, data.to_vec());
            Ok(())
        }
        fn delete(&mut self, id: u16) -> Result<(), StoreError> {
            self.recs.remove(&id);
            Ok(())
        }
        fn list(&mut self) -> Result<Vec<u16>, StoreError> { Ok(self.recs.keys().copied().collect()) }
        fn approve(&mut self, window: bool) -> Result<(), u8> {
            self.touches.push(window);
            self.refuse.map_or(Ok(()), Err)
        }
        fn random(&mut self) -> Result<[u8; 32], u8> {
            // xorshift: varied bytes, the same in every run
            let mut out = [0; 32];
            for b in out.iter_mut() {
                self.seed ^= self.seed << 13;
                self.seed ^= self.seed >> 7;
                self.seed ^= self.seed << 17;
                *b = self.seed as u8;
            }
            Ok(out)
        }
    }

    fn fake() -> Fake { Fake { seed: 0x9e37_79b9_7f4a_7c15, ..Fake::default() } }

    fn text(t: &str) -> Vec<u8> {
        let mut v = alloc::vec![t.len() as u8];
        v.extend_from_slice(t.as_bytes());
        v
    }

    fn add_req(name: &str, user: &str, len: u8, classes: u8, pw: &str) -> Vec<u8> {
        [&[OP_ADD][..], &text(name), &text(user), &[len, classes], pw.as_bytes()].concat()
    }

    #[test]
    fn add_list_show_remove() {
        let mut d = fake();
        assert_eq!(handle(&add_req("GitHub", "akuti", 0, 0, "hunter2"), &mut d), [&[ST_OK][..], &text("hunter2")].concat());
        assert_eq!(handle(&[OP_LIST], &mut d), [&[ST_OK][..], &text("GitHub"), &text("akuti")].concat());
        assert!(d.touches.is_empty(), "adding and listing need no touch");

        let show = [&[OP_SHOW][..], &text("GitHub")].concat();
        assert_eq!(handle(&show, &mut d), [&[ST_OK][..], &text("akuti"), &text("hunter2")].concat());
        assert_eq!(d.touches, [true], "showing may use an unlocked window");

        let remove = [&[OP_REMOVE][..], &text("GitHub")].concat();
        assert_eq!(handle(&remove, &mut d), [ST_OK]);
        assert_eq!(d.touches, [true, false], "removing needs a touch of its own");
        assert_eq!(handle(&[OP_LIST], &mut d), [ST_OK]);
        assert_eq!(handle(&show, &mut d), [ST_NOT_FOUND]);
    }

    #[test]
    fn a_refused_or_missed_touch_shows_nothing() {
        let mut d = fake();
        handle(&add_req("mail", "", 0, 0, "secret"), &mut d);
        let show = [&[OP_SHOW][..], &text("mail")].concat();
        for st in [ST_REFUSED, ST_NO_TOUCH, ST_BUSY] {
            d.refuse = Some(st);
            assert_eq!(handle(&show, &mut d), [st]);
        }
        let remove = [&[OP_REMOVE][..], &text("mail")].concat();
        assert_eq!(handle(&remove, &mut d), [ST_BUSY]);
        assert_eq!(d.recs.len(), 1, "kept when the removal isn't approved");
    }

    #[test]
    fn names_are_unique_and_logins_limited() {
        let mut d = fake();
        assert_eq!(handle(&add_req("a", "", 0, 0, "x"), &mut d)[0], ST_OK);
        assert_eq!(handle(&add_req("a", "other", 0, 0, "y"), &mut d), [ST_EXISTS]);
        for i in 1..MAX_LOGINS {
            let name = alloc::format!("site{i}");
            assert_eq!(handle(&add_req(&name, "", 0, 0, "x"), &mut d)[0], ST_OK);
        }
        assert_eq!(handle(&add_req("one more", "", 0, 0, "x"), &mut d), [ST_FULL]);
    }

    #[test]
    fn the_longest_list_fits_one_reply() {
        let mut d = fake();
        let user: alloc::string::String = core::iter::repeat('u').take(MAX_USER).collect();
        for i in 0..MAX_LOGINS {
            let name = alloc::format!("{i:0>width$}", width = MAX_NAME);
            assert_eq!(handle(&add_req(&name, &user, 20, LOWER, ""), &mut d)[0], ST_OK);
        }
        assert!(handle(&[OP_LIST], &mut d).len() < 2048);
    }

    #[test]
    fn bad_requests() {
        let mut d = fake();
        let long_name: alloc::string::String = core::iter::repeat('n').take(MAX_NAME + 1).collect();
        let long_pw: alloc::string::String = core::iter::repeat('p').take(MAX_PASSWORD + 1).collect();
        for req in [
            add_req("", "", 0, 0, "x"),
            add_req(&long_name, "", 0, 0, "x"),
            add_req("a", "", 0, 0, ""),
            add_req("a", "", 0, 0, &long_pw),
            add_req("a", "", 16, LOWER, "given too"),
            add_req("a", "", 7, LOWER, ""),
            add_req("a", "", 65, LOWER, ""),
            add_req("a", "", 16, 0, ""),
            add_req("a", "", 16, 0x10, ""),
            [&[OP_ADD][..], &text("a"), &text("")].concat(),
            alloc::vec![OP_LIST, 0],
            alloc::vec![OP_GENERATE, 16],
            alloc::vec![9],
            alloc::vec![],
        ] {
            assert_eq!(handle(&req, &mut d), [ST_BAD_INPUT], "{req:?}");
        }
        let mut bad_utf8 = add_req("a", "", 0, 0, "");
        bad_utf8.extend_from_slice(&[0xff, 0xfe]);
        assert_eq!(handle(&bad_utf8, &mut d), [ST_BAD_INPUT]);
        assert!(d.recs.is_empty());
    }

    #[test]
    fn generated_passwords_have_every_class_asked_for() {
        let mut d = fake();
        for (classes, len) in [(LOWER, 8), (LOWER | DIGITS, 12), (0x0f, 8), (0x0f, 64), (SYMBOLS, 20), (UPPER | SYMBOLS, 9)] {
            for _ in 0..50 {
                let pw = generate(len, classes, &mut d).ok().unwrap();
                assert_eq!(pw.len(), len);
                for (bit, set) in SETS {
                    let has = pw.iter().any(|c| set.contains(c));
                    assert_eq!(has, classes & bit != 0, "{:?} for classes {classes:#x}", core::str::from_utf8(&pw));
                }
            }
        }
    }

    #[test]
    fn generated_characters_are_even() {
        // every digit about equally often: no modulo bias toward the first ones
        let mut d = fake();
        let mut counts = [0u32; 10];
        for _ in 0..2000 {
            for c in generate(32, DIGITS, &mut d).ok().unwrap().iter() {
                counts[(c - b'0') as usize] += 1;
            }
        }
        let mean = 64_000 / 10;
        assert!(counts.iter().all(|&n| n.abs_diff(mean) < mean / 20), "{counts:?}");
    }

    #[test]
    fn generate_and_add_a_generated_one() {
        let mut d = fake();
        let r = handle(&[OP_GENERATE, 16, LOWER | UPPER | DIGITS], &mut d);
        assert_eq!((r[0], r[1], r.len()), (ST_OK, 16, 18));
        assert!(d.recs.is_empty(), "generate alone keeps nothing");

        let r = handle(&add_req("bank", "me@example.com", 24, 0x0f, ""), &mut d);
        assert_eq!((r[0], r[1]), (ST_OK, 24));
        let show = handle(&[&[OP_SHOW][..], &text("bank")].concat(), &mut d);
        assert_eq!(&show[1..], [&text("me@example.com")[..], &r[1..]].concat(), "the kept password is the one replied");
    }

    #[test]
    fn unreadable_records_are_skipped() {
        let mut d = fake();
        d.recs.insert(1, alloc::vec![9, 1, b'x']);
        d.recs.insert(2, alloc::vec![RECORD_VERSION, 1, b'y', 0]);
        handle(&add_req("ok", "", 0, 0, "pw"), &mut d);
        assert_eq!(handle(&[OP_LIST], &mut d), [&[ST_OK][..], &text("ok"), &text("")].concat());
        assert!(d.recs.contains_key(&3), "a new login takes a free id");
    }
}
