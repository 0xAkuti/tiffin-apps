//! ISO 7816-4 for the Tiffin smart card applets: command APDUs (short lengths only, the Dabao
//! reader's limit), BER-TLV, and an [`Exchange`] that joins chained commands and hands out long
//! responses by GET RESPONSE (`61xx`).

pub const SW_OK: u16 = 0x9000;
pub const SW_WRONG_LENGTH: u16 = 0x6700;
pub const SW_LAST_IN_CHAIN: u16 = 0x6883;
pub const SW_CONDITIONS: u16 = 0x6985;
pub const SW_CLA: u16 = 0x6E00;

/// A command APDU.
pub struct Command<'a> {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: &'a [u8],
    /// Expected response length; an absent Le counts as 256 (the card says how long it is).
    pub le: usize,
}

/// Parses a short command APDU; extended lengths are `6700`.
pub fn parse(apdu: &[u8]) -> Result<Command<'_>, u16> {
    if apdu.len() < 4 {
        return Err(SW_WRONG_LENGTH);
    }
    let (cla, ins, p1, p2) = (apdu[0], apdu[1], apdu[2], apdu[3]);
    let le_of = |b: u8| if b == 0 { 256 } else { b as usize };
    let (data, le) = match apdu.len() {
        4 => (&apdu[4..4], 256),
        5 => (&apdu[5..5], le_of(apdu[4])),
        n => {
            let lc = apdu[4] as usize;
            if lc == 0 {
                return Err(SW_WRONG_LENGTH);
            }
            if n == 5 + lc {
                (&apdu[5..5 + lc], 256)
            } else if n == 6 + lc {
                (&apdu[5..5 + lc], le_of(apdu[5 + lc]))
            } else {
                return Err(SW_WRONG_LENGTH);
            }
        }
    };
    Ok(Command { cla, ins, p1, p2, data, le })
}

/// A status word alone.
pub fn sw(code: u16) -> Vec<u8> { code.to_be_bytes().to_vec() }

/// Appends a BER-TLV length.
pub fn put_len(out: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
}

/// A TLV with a tag of one, two or three bytes (written big-endian, leading zero bytes left out).
pub fn tlv(tag: u32, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    let t = tag.to_be_bytes();
    let skip = t.iter().take(3).take_while(|&&b| b == 0).count();
    out.extend_from_slice(&t[skip..]);
    put_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

/// Reads one BER-TLV at the start of `b`: tag, value and the rest.
pub fn read_tlv(b: &[u8]) -> Option<(u32, &[u8], &[u8])> {
    let mut tag = *b.first()? as u32;
    let mut at = 1;
    if tag & 0x1F == 0x1F {
        // more tag bytes while bit 8 is set
        loop {
            let t = *b.get(at)?;
            tag = (tag << 8) | t as u32;
            at += 1;
            if t & 0x80 == 0 || at > 3 {
                break;
            }
        }
    }
    let first = *b.get(at)? as usize;
    let (len, at) = match first {
        n if n < 0x80 => (n, at + 1),
        0x81 => (*b.get(at + 1)? as usize, at + 2),
        0x82 => (u16::from_be_bytes([*b.get(at + 1)?, *b.get(at + 2)?]) as usize, at + 3),
        _ => return None,
    };
    let value = b.get(at..at + len)?;
    Some((tag, value, &b[at + len..]))
}

/// The value of `tag` among the TLVs of `b`.
pub fn find(b: &[u8], tag: u32) -> Option<&[u8]> {
    let mut rest = b;
    while !rest.is_empty() {
        let (t, v, r) = read_tlv(rest)?;
        if t == tag {
            return Some(v);
        }
        rest = r;
    }
    None
}

/// Joins chained commands (CLA bit 5) and keeps what a long response has left for GET RESPONSE.
#[derive(Default)]
pub struct Exchange {
    chain: Option<(u8, u8, u8, Vec<u8>)>,
    pending: Vec<u8>,
}

impl Exchange {
    /// Forgets a chain and a pending response (a new selection).
    pub fn reset(&mut self) { *self = Exchange::default(); }

    /// The response to `apdu`: `f` answers each whole command (its data joined over a chain)
    /// with response data or a status word. Commands of a chain are at most `max` bytes in all.
    pub fn run(&mut self, apdu: &[u8], max: usize, f: impl FnOnce(&Command) -> Result<Vec<u8>, u16>) -> Vec<u8> {
        let c = match parse(apdu) {
            Ok(c) => c,
            Err(e) => {
                self.chain = None;
                return sw(e);
            }
        };
        if c.cla & 0x80 != 0 {
            return sw(SW_CLA);
        }
        if c.ins == 0xC0 {
            if self.pending.is_empty() {
                return sw(SW_CONDITIONS);
            }
            let rest = core::mem::take(&mut self.pending);
            return self.answer(rest, c.le);
        }
        self.pending.clear();
        let joined;
        let data = match self.chain.take() {
            Some((ins, p1, p2, mut buf)) => {
                if (ins, p1, p2) != (c.ins, c.p1, c.p2) || buf.len() + c.data.len() > max {
                    return sw(SW_LAST_IN_CHAIN);
                }
                buf.extend_from_slice(c.data);
                if c.cla & 0x10 != 0 {
                    self.chain = Some((ins, p1, p2, buf));
                    return sw(SW_OK);
                }
                joined = buf;
                &joined[..]
            }
            None if c.cla & 0x10 != 0 => {
                if c.data.len() > max {
                    return sw(SW_LAST_IN_CHAIN);
                }
                self.chain = Some((c.ins, c.p1, c.p2, c.data.to_vec()));
                return sw(SW_OK);
            }
            None => c.data,
        };
        let c = Command { data, ..c };
        match f(&c) {
            Ok(out) => self.answer(out, c.le),
            Err(e) => sw(e),
        }
    }

    /// `out` and 9000, or its first `le` bytes and 61xx.
    fn answer(&mut self, mut out: Vec<u8>, le: usize) -> Vec<u8> {
        let n = le.min(256);
        if out.len() <= n {
            out.extend_from_slice(&SW_OK.to_be_bytes());
            return out;
        }
        self.pending = out.split_off(n);
        let left = self.pending.len().min(256) as u8;
        out.extend_from_slice(&[0x61, left]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths() {
        assert_eq!(parse(&[0, 1, 2, 3]).map(|c| (c.data.len(), c.le)).ok(), Some((0, 256)));
        assert_eq!(parse(&[0, 1, 2, 3, 0x10]).map(|c| (c.data.len(), c.le)).ok(), Some((0, 16)));
        assert_eq!(parse(&[0, 1, 2, 3, 2, 9, 9]).map(|c| (c.data.len(), c.le)).ok(), Some((2, 256)));
        assert_eq!(parse(&[0, 1, 2, 3, 2, 9, 9, 0]).map(|c| (c.data.len(), c.le)).ok(), Some((2, 256)));
        assert_eq!(parse(&[0, 1, 2, 3, 2, 9]).err(), Some(SW_WRONG_LENGTH));
        assert_eq!(parse(&[0, 1, 2, 3, 0, 0, 1]).err(), Some(SW_WRONG_LENGTH));
    }

    #[test]
    fn tlvs() {
        assert_eq!(tlv(0x53, &[1]), [0x53, 1, 1]);
        assert_eq!(tlv(0x7F49, &[1]), [0x7F, 0x49, 1, 1]);
        assert_eq!(tlv(0x5FC105, &[1]), [0x5F, 0xC1, 0x05, 1, 1]);
        assert_eq!(&tlv(0x70, &[0; 300])[..4], &[0x70, 0x82, 0x01, 0x2C]);
        let b = [tlv(0x5FC105, &[7]), tlv(0x7F49, &[8, 9]), tlv(0x86, &[0; 200])].concat();
        assert_eq!(find(&b, 0x5FC105), Some(&[7][..]));
        assert_eq!(find(&b, 0x7F49), Some(&[8, 9][..]));
        assert_eq!(find(&b, 0x86).map(|v| v.len()), Some(200));
        assert_eq!(find(&b, 0x87), None);
    }

    #[test]
    fn chaining_and_get_response() {
        let mut x = Exchange::default();
        let echo = |c: &Command| Ok(c.data.to_vec());
        assert_eq!(x.run(&[0x10, 1, 0, 0, 2, 1, 2], 16, echo), sw(SW_OK));
        assert_eq!(x.run(&[0x00, 1, 0, 0, 1, 3], 16, echo), [1, 2, 3, 0x90, 0]);
        // another INS breaks the chain
        assert_eq!(x.run(&[0x10, 1, 0, 0, 1, 1], 16, echo), sw(SW_OK));
        assert_eq!(x.run(&[0x00, 2, 0, 0, 1, 1], 16, echo), sw(SW_LAST_IN_CHAIN));
        // too long a chain
        assert_eq!(x.run(&[0x10, 1, 0, 0, 1, 1], 1, echo), sw(SW_OK));
        assert_eq!(x.run(&[0x10, 1, 0, 0, 1, 1], 1, echo), sw(SW_LAST_IN_CHAIN));
        // 300 bytes: 256 and 61 2C, then the rest
        let long = |_: &Command| Ok((0..300u32).map(|i| i as u8).collect());
        let r = x.run(&[0, 1, 0, 0, 0], 16, long);
        assert_eq!((r.len(), &r[256..]), (258, &[0x61, 0x2C][..]));
        let r = x.run(&[0, 0xC0, 0, 0, 0x2C], 16, echo);
        assert_eq!((r.len(), r[0], &r[44..]), (46, 0, &[0x90, 0][..]));
        assert_eq!(x.run(&[0, 0xC0, 0, 0, 0], 16, echo), sw(SW_CONDITIONS));
        assert_eq!(x.run(&[0x80, 1, 0, 0], 16, echo), sw(SW_CLA));
    }
}
