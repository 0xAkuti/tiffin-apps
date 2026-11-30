//! The TOTP app's accounts on the device (Tiffin `docs/totp.md`): records in the app's own
//! storage, codes only after a touch, and a clock check against the time first given since the
//! app started.
//!
//! Requests are `op` + data, replies `status` + data:
//!
//! | Op | Request | Reply on Ok |
//! | --- | --- | --- |
//! | 1 info | — | app identity (32) |
//! | 4 add | name, account (algo u8, digits u8, period u16le, secret 1-64) | — |
//! | 5 import | name, sealed blob (from the 1.0 app) | — |
//! | 6 list | — | entries: name, algo u8, digits u8, period u16le |
//! | 7 remove | name (touch) | — |
//! | 8 codes | unix time u64le (touch) | entries: name, code u32le, digits u8, seconds left u16le |
//!
//! A name is a length byte and 1-32 bytes of UTF-8. Ops 2 (enroll) and 3 (code from a blob)
//! of the 1.0 app are gone: a blob gave a code without a touch.

use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::Account;

pub const OP_INFO: u8 = 1;
pub const OP_ADD: u8 = 4;
pub const OP_IMPORT: u8 = 5;
pub const OP_LIST: u8 = 6;
pub const OP_REMOVE: u8 = 7;
pub const OP_CODES: u8 = 8;

pub const ST_OK: u8 = 0;
/// The key service refused (no identity or key).
pub const ST_NO_KEY: u8 = 3;
pub const ST_BAD_INPUT: u8 = 4;
/// The blob isn't this app's on this device, or was changed.
pub const ST_BAD_BLOB: u8 = 5;
pub const ST_EXISTS: u8 = 6;
pub const ST_NOT_FOUND: u8 = 7;
pub const ST_FULL: u8 = 8;
/// Nobody touched the device in time.
pub const ST_NO_TOUCH: u8 = 9;
/// The time is too far from the device's count; the reply carries the difference (i64le, s).
pub const ST_TIME: u8 = 10;
/// The device's storage failed.
pub const ST_STORAGE: u8 = 11;

pub const MAX_NAME: usize = 32;
/// Accounts per device: replies stay under the router's 2048 bytes, and passkeys keep room.
pub const MAX_ACCOUNTS: usize = 40;
/// How far a request's time may be from the time first given plus the device's uptime since.
pub const TOLERANCE_S: i64 = 60;
const RECORD_VERSION: u8 = 1;

pub enum StoreError {
    Full,
    Failed,
}

pub enum UnsealError {
    BadBlob,
    NoKey,
}

/// What the vault needs from the device.
pub trait Device {
    fn identity(&mut self) -> Option<[u8; 32]>;
    fn read(&mut self, id: u16) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError>;
    fn write(&mut self, id: u16, data: &[u8]) -> Result<(), StoreError>;
    fn delete(&mut self, id: u16) -> Result<(), StoreError>;
    /// Record ids, ascending.
    fn list(&mut self) -> Result<Vec<u16>, StoreError>;
    /// A 1.0 blob's account record.
    fn unseal(&mut self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, UnsealError>;
    /// Waits for a touch; true if there was one.
    fn presence(&mut self) -> bool;
    /// Milliseconds since some fixed point (the app's start).
    fn now_ms(&self) -> u64;
}

/// One stored account: version, name, account record.
struct Entry {
    id: u16,
    name: Vec<u8>,
    account: Account,
}

fn record(name: &[u8], account: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut r = Zeroizing::new(Vec::with_capacity(2 + name.len() + account.len()));
    r.push(RECORD_VERSION);
    r.push(name.len() as u8);
    r.extend_from_slice(name);
    r.extend_from_slice(account);
    r
}

fn parse_record(id: u16, r: &[u8]) -> Option<Entry> {
    if *r.first()? != RECORD_VERSION {
        return None;
    }
    let (name, rest) = split_name(r.get(1..)?)?;
    Some(Entry { id, name: name.to_vec(), account: Account::parse(rest)? })
}

/// A length-prefixed name and what follows it.
fn split_name(p: &[u8]) -> Option<(&[u8], &[u8])> {
    let n = *p.first()? as usize;
    let name = p.get(1..1 + n)?;
    let ok = (1..=MAX_NAME).contains(&n) && core::str::from_utf8(name).is_ok();
    ok.then(|| (name, &p[1 + n..]))
}

fn put_name(out: &mut Vec<u8>, name: &[u8]) {
    out.push(name.len() as u8);
    out.extend_from_slice(name);
}

#[derive(Default)]
pub struct Vault {
    /// The first time a touch-approved code request gave (unix s), and `now_ms` then.
    anchor: Option<(u64, u64)>,
}

impl Vault {
    pub fn new() -> Vault { Vault::default() }

    pub fn handle(&mut self, p: &[u8], dev: &mut impl Device) -> Vec<u8> {
        let Some((&op, data)) = p.split_first() else { return alloc::vec![ST_BAD_INPUT] };
        let r = match op {
            OP_INFO if data.is_empty() => match dev.identity() {
                Some(id) => Ok([&[ST_OK][..], &id].concat()),
                None => Err(ST_NO_KEY),
            },
            OP_ADD => self.add(data, dev, false),
            OP_IMPORT => self.add(data, dev, true),
            OP_LIST if data.is_empty() => self.list(dev),
            OP_REMOVE => self.remove(data, dev),
            OP_CODES if data.len() == 8 => self.codes(u64::from_le_bytes(data.try_into().unwrap()), dev),
            _ => Err(ST_BAD_INPUT),
        };
        r.unwrap_or_else(|st| alloc::vec![st])
    }

    fn entries(dev: &mut impl Device) -> Result<Vec<Entry>, u8> {
        let mut out = Vec::new();
        for id in dev.list().map_err(store_status)? {
            // a record this version can't read is skipped, not fatal
            if let Some(r) = dev.read(id).map_err(store_status)? {
                if let Some(e) = parse_record(id, &r) {
                    out.push(e);
                }
            }
        }
        Ok(out)
    }

    fn add(&mut self, data: &[u8], dev: &mut impl Device, sealed: bool) -> Result<Vec<u8>, u8> {
        let (name, rest) = split_name(data).ok_or(ST_BAD_INPUT)?;
        let account: Zeroizing<Vec<u8>> = if sealed {
            dev.unseal(rest).map_err(|e| match e {
                UnsealError::BadBlob => ST_BAD_BLOB,
                UnsealError::NoKey => ST_NO_KEY,
            })?
        } else {
            Zeroizing::new(rest.to_vec())
        };
        if Account::parse(&account).is_none() {
            return Err(if sealed { ST_BAD_BLOB } else { ST_BAD_INPUT });
        }
        let ids = dev.list().map_err(store_status)?;
        let entries = Self::entries(dev)?;
        if entries.iter().any(|e| e.name == name) {
            return Err(ST_EXISTS);
        }
        if ids.len() >= MAX_ACCOUNTS {
            return Err(ST_FULL);
        }
        let id = (1..=u16::MAX).find(|i| !ids.contains(i)).ok_or(ST_FULL)?;
        dev.write(id, &record(name, &account)).map_err(store_status)?;
        Ok(alloc::vec![ST_OK])
    }

    fn list(&mut self, dev: &mut impl Device) -> Result<Vec<u8>, u8> {
        let mut out = alloc::vec![ST_OK];
        for e in Self::entries(dev)? {
            put_name(&mut out, &e.name);
            out.extend_from_slice(&[e.account.algo, e.account.digits]);
            out.extend_from_slice(&e.account.period.to_le_bytes());
        }
        Ok(out)
    }

    fn remove(&mut self, data: &[u8], dev: &mut impl Device) -> Result<Vec<u8>, u8> {
        let (name, rest) = split_name(data).ok_or(ST_BAD_INPUT)?;
        if !rest.is_empty() {
            return Err(ST_BAD_INPUT);
        }
        let entry = Self::entries(dev)?.into_iter().find(|e| e.name == name).ok_or(ST_NOT_FOUND)?;
        if !dev.presence() {
            return Err(ST_NO_TOUCH);
        }
        dev.delete(entry.id).map_err(store_status)?;
        Ok(alloc::vec![ST_OK])
    }

    fn codes(&mut self, t: u64, dev: &mut impl Device) -> Result<Vec<u8>, u8> {
        // checked before the touch, so a wrong clock doesn't use one up
        if let Some(diff) = self.off_by(t, dev.now_ms()) {
            let mut out = alloc::vec![ST_TIME];
            out.extend_from_slice(&diff.to_le_bytes());
            return Ok(out);
        }
        let entries = Self::entries(dev)?;
        if entries.is_empty() {
            return Ok(alloc::vec![ST_OK]);
        }
        if !dev.presence() {
            return Err(ST_NO_TOUCH);
        }
        if self.anchor.is_none() {
            self.anchor = Some((t, dev.now_ms()));
        }
        let mut out = alloc::vec![ST_OK];
        for e in entries {
            let (code, left) = e.account.code(t);
            put_name(&mut out, &e.name);
            out.extend_from_slice(&code.to_le_bytes());
            out.push(e.account.digits);
            out.extend_from_slice(&left.to_le_bytes());
        }
        Ok(out)
    }

    /// How far `t` is from the anchored clock, if more than the tolerance.
    fn off_by(&self, t: u64, now_ms: u64) -> Option<i64> {
        let (t0, ms0) = self.anchor?;
        let expected = t0 as i64 + (now_ms.saturating_sub(ms0) / 1000) as i64;
        let diff = (t as i64).wrapping_sub(expected);
        (diff.abs() > TOLERANCE_S).then_some(diff)
    }
}

fn store_status(e: StoreError) -> u8 {
    match e {
        StoreError::Full => ST_FULL,
        StoreError::Failed => ST_STORAGE,
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    use super::*;

    #[derive(Default)]
    struct Fake {
        recs: BTreeMap<u16, Vec<u8>>,
        touch: bool,
        touches: usize,
        ms: u64,
    }

    impl Device for Fake {
        fn identity(&mut self) -> Option<[u8; 32]> { Some([7; 32]) }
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
        fn unseal(&mut self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, UnsealError> {
            // the fake's "sealing": 0x5e then the record
            match blob.split_first() {
                Some((0x5e, r)) => Ok(Zeroizing::new(r.to_vec())),
                _ => Err(UnsealError::BadBlob),
            }
        }
        fn presence(&mut self) -> bool {
            self.touches += 1;
            self.touch
        }
        fn now_ms(&self) -> u64 { self.ms }
    }

    const SECRET: &[u8] = b"12345678901234567890";

    fn named(op: u8, name: &str, rest: &[u8]) -> Vec<u8> {
        let mut p = alloc::vec![op, name.len() as u8];
        p.extend_from_slice(name.as_bytes());
        p.extend_from_slice(rest);
        p
    }

    fn acct(digits: u8) -> Vec<u8> { [&[1u8, digits, 30, 0][..], SECRET].concat() }

    fn codes(v: &mut Vault, d: &mut Fake, t: u64) -> Vec<u8> {
        v.handle(&[&[OP_CODES][..], &t.to_le_bytes()].concat(), d)
    }

    #[test]
    fn add_list_codes_remove() {
        let (mut v, mut d) = (Vault::new(), Fake { touch: true, ..Fake::default() });
        assert_eq!(v.handle(&named(OP_ADD, "github", &acct(8)), &mut d), [ST_OK]);
        assert_eq!(v.handle(&named(OP_ADD, "github", &acct(6)), &mut d), [ST_EXISTS]);
        assert_eq!(v.handle(&named(OP_IMPORT, "work", &[&[0x5e][..], &acct(6)].concat()), &mut d), [ST_OK]);
        assert_eq!(d.touches, 0, "adding needs no touch");
        let l = v.handle(&[OP_LIST], &mut d);
        assert_eq!(l, [&[ST_OK, 6][..], b"github", &[1, 8, 30, 0, 4], b"work", &[1, 6, 30, 0]].concat());
        // RFC 6238: SHA-1 at t=59 is 94287082 (8 digits), 287082 (6)
        let c = codes(&mut v, &mut d, 59);
        let want = [
            &[ST_OK, 6][..],
            b"github",
            &94287082u32.to_le_bytes(),
            &[8, 1, 0],
            &[4],
            b"work",
            &287082u32.to_le_bytes(),
            &[6, 1, 0],
        ]
        .concat();
        assert_eq!(c, want);
        assert_eq!(d.touches, 1);
        assert_eq!(v.handle(&named(OP_REMOVE, "nope", &[]), &mut d), [ST_NOT_FOUND]);
        assert_eq!(d.touches, 1, "an unknown name doesn't ask for a touch");
        assert_eq!(v.handle(&named(OP_REMOVE, "github", &[]), &mut d), [ST_OK]);
        assert_eq!(d.touches, 2);
        assert_eq!(v.handle(&[OP_LIST], &mut d), [&[ST_OK, 4][..], b"work", &[1, 6, 30, 0]].concat());
        // the freed id is used again
        assert_eq!(v.handle(&named(OP_ADD, "new", &acct(6)), &mut d), [ST_OK]);
        assert_eq!(d.recs.keys().copied().collect::<Vec<_>>(), [1, 2]);
    }

    #[test]
    fn no_touch_no_code_or_removal() {
        let (mut v, mut d) = (Vault::new(), Fake::default());
        v.handle(&named(OP_ADD, "a", &acct(6)), &mut d);
        assert_eq!(codes(&mut v, &mut d, 1000), [ST_NO_TOUCH]);
        assert_eq!(v.handle(&named(OP_REMOVE, "a", &[]), &mut d), [ST_NO_TOUCH]);
        assert_eq!(d.recs.len(), 1);
        // no anchor from a refused request: the next time is free to differ
        d.touch = true;
        assert_eq!(codes(&mut v, &mut d, 5000)[0], ST_OK);
    }

    #[test]
    fn clock_is_anchored_after_the_first_code() {
        let (mut v, mut d) = (Vault::new(), Fake { touch: true, ms: 10_000, ..Fake::default() });
        v.handle(&named(OP_ADD, "a", &acct(6)), &mut d);
        assert_eq!(codes(&mut v, &mut d, 1_000_000)[0], ST_OK);
        d.ms += 3_600_000; // an hour later
        assert_eq!(codes(&mut v, &mut d, 1_003_600 + 59)[0], ST_OK);
        assert_eq!(codes(&mut v, &mut d, 1_003_600 - 60)[0], ST_OK);
        let touches = d.touches;
        assert_eq!(codes(&mut v, &mut d, 1_003_600 + 86_400), [&[ST_TIME][..], &86_400i64.to_le_bytes()].concat());
        assert_eq!(codes(&mut v, &mut d, 1_003_600 - 61), [&[ST_TIME][..], &(-61i64).to_le_bytes()].concat());
        assert_eq!(d.touches, touches, "a refused time doesn't ask for a touch");
    }

    #[test]
    fn rejects_bad_input() {
        let (mut v, mut d) = (Vault::new(), Fake { touch: true, ..Fake::default() });
        assert_eq!(v.handle(&named(OP_ADD, "", &acct(6)), &mut d), [ST_BAD_INPUT]);
        assert_eq!(v.handle(&named(OP_ADD, &"x".repeat(33), &acct(6)), &mut d), [ST_BAD_INPUT]);
        assert_eq!(v.handle(&[OP_ADD, 2, 0xff, 0xfe, 1, 6, 30, 0, 1], &mut d), [ST_BAD_INPUT], "not UTF-8");
        assert_eq!(v.handle(&named(OP_ADD, "a", &[1, 9, 30, 0, 1]), &mut d), [ST_BAD_INPUT]);
        assert_eq!(v.handle(&named(OP_IMPORT, "a", &[0x11, 1, 6, 30, 0, 1]), &mut d), [ST_BAD_BLOB]);
        assert_eq!(v.handle(&named(OP_IMPORT, "a", &[0x5e, 1, 9, 30, 0, 1]), &mut d), [ST_BAD_BLOB]);
        assert_eq!(v.handle(&[2, 1, 6, 30, 0, 1], &mut d), [ST_BAD_INPUT], "1.0 enroll is gone");
        assert_eq!(v.handle(&[3, 0, 0, 0, 0, 0, 0, 0, 0, 1], &mut d), [ST_BAD_INPUT], "1.0 code is gone");
        assert_eq!(codes(&mut v, &mut d, 0), [ST_OK], "no accounts: nothing to touch for");
        assert_eq!(d.touches, 0);
        assert!(d.recs.is_empty());
    }

    #[test]
    fn full_at_max_accounts() {
        let (mut v, mut d) = (Vault::new(), Fake::default());
        for i in 0..MAX_ACCOUNTS {
            assert_eq!(v.handle(&named(OP_ADD, &alloc::format!("a{i}"), &acct(6)), &mut d), [ST_OK]);
        }
        assert_eq!(v.handle(&named(OP_ADD, "one more", &acct(6)), &mut d), [ST_FULL]);
        // the largest replies fit a frame
        let names: Vec<_> = (0..MAX_ACCOUNTS).map(|i| alloc::format!("{i:0>32}")).collect();
        let mut d = Fake { touch: true, ..Fake::default() };
        for n in &names {
            v.handle(&named(OP_ADD, n, &[&[3u8, 8, 30, 0][..], &[1; 64]].concat()), &mut d);
        }
        assert!(v.handle(&[OP_LIST], &mut d).len() <= 2048);
        assert!(codes(&mut v, &mut d, 0).len() <= 2048);
    }
}
