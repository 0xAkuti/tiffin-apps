//! Just enough RLP for signing: where a transaction ends, and its chain id.

/// (header length, payload length, is a list) of the item at the start of `b`, if its header is
/// complete.
pub fn header(b: &[u8]) -> Option<(usize, usize, bool)> {
    let first = *b.first()?;
    let long = |base: u8, list: bool| -> Option<(usize, usize, bool)> {
        let n = (first - base) as usize;
        if n == 0 || n > 4 || b.len() < 1 + n {
            return None;
        }
        let len = b[1..1 + n].iter().fold(0usize, |a, &x| (a << 8) | x as usize);
        Some((1 + n, len, list))
    };
    match first {
        0x00..=0x7f => Some((0, 1, false)),
        0x80..=0xb7 => Some((1, (first - 0x80) as usize, false)),
        0xb8..=0xbf => long(0xb7, false),
        0xc0..=0xf7 => Some((1, (first - 0xc0) as usize, true)),
        0xf8..=0xff => long(0xf7, true),
    }
}

/// Longest transaction taken: far above what nodes relay (128 KiB), and it keeps the
/// lengths well inside `usize` on the device.
pub const MAX_TX: usize = 1 << 20;

/// What signing needs from a complete transaction.
#[derive(Debug, PartialEq, Eq)]
pub struct TxInfo {
    /// The EIP-2718 type (0x01-0x7f), `None` for a legacy transaction.
    pub ty: Option<u8>,
    /// A legacy transaction's EIP-155 chain id (the 7th of 9 items, if not empty), its first
    /// (at most) 4 bytes, as a Ledger reads it.
    pub chain_id: Option<u64>,
}

/// Reads a transaction as it arrives in chunks, without keeping it: legacy (an RLP list) or
/// typed (a type byte, then a list). Checks the list's top-level items fill it exactly and keeps
/// only a legacy transaction's chain id, so a transaction of any size (contract creation code)
/// takes no memory.
#[derive(Default)]
pub struct TxReader {
    ty: Option<u8>,
    /// Bytes read so far.
    got: usize,
    /// The whole transaction's length, once the list's header is read.
    total: Option<usize>,
    /// The header being read (the list's, then each item's).
    head: Vec<u8>,
    /// Payload bytes of the current item still to come.
    left: usize,
    /// Top-level items whose header has been read.
    items: usize,
    /// The 7th item's length and first (at most) 4 bytes.
    item6_len: usize,
    item6: Vec<u8>,
}

impl TxReader {
    /// The next chunk: `Ok(Some(..))` when the transaction is complete, `Ok(None)` when more is to
    /// come, `Err` when it isn't a transaction (or goes on past its end).
    pub fn push(&mut self, mut b: &[u8]) -> Result<Option<TxInfo>, ()> {
        while let Some((&x, rest)) = b.split_first() {
            let Some(total) = self.total else {
                // a type byte, then the list's header
                b = rest;
                self.got += 1;
                if self.got == 1 && (0x01..=0x7f).contains(&x) {
                    self.ty = Some(x);
                    continue;
                }
                self.head.push(x);
                match header(&self.head) {
                    Some((h, n, true)) if self.head.len() == h => {
                        self.total = Some(self.got.checked_add(n).filter(|&t| t <= MAX_TX).ok_or(())?);
                        self.head.clear();
                    }
                    Some((_, _, false)) => return Err(()),
                    None if self.head.len() >= 5 => return Err(()),
                    _ => {}
                }
                continue;
            };
            if self.got == total {
                return Err(());
            }
            if self.left > 0 {
                let k = self.left.min(b.len()).min(total - self.got);
                if self.items == 7 {
                    let want = 4usize.saturating_sub(self.item6.len()).min(k);
                    self.item6.extend_from_slice(&b[..want]);
                }
                self.left -= k;
                self.got += k;
                b = &b[k..];
                continue;
            }
            // an item's header
            b = rest;
            self.got += 1;
            self.head.push(x);
            match header(&self.head) {
                // a single byte below 0x80 is its own payload
                Some((0, _, _)) => {
                    self.items += 1;
                    if self.items == 7 {
                        (self.item6_len, self.item6) = (1, vec![x]);
                    }
                    self.head.clear();
                }
                Some((h, n, _)) if self.head.len() == h => {
                    if n > total - self.got {
                        return Err(());
                    }
                    self.items += 1;
                    if self.items == 7 {
                        self.item6_len = n;
                    }
                    self.left = n;
                    self.head.clear();
                }
                None if self.head.len() >= 5 => return Err(()),
                _ => {}
            }
            if self.got == total && !self.head.is_empty() {
                return Err(());
            }
        }
        if self.total != Some(self.got) || self.left > 0 {
            return Ok(None);
        }
        let chain_id = (self.ty.is_none() && self.items == 9 && self.item6_len > 0)
            .then(|| self.item6.iter().fold(0u64, |a, &b| (a << 8) | b as u64));
        Ok(Some(TxInfo { ty: self.ty, chain_id }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reader's answer for `tx` fed in chunks of `n` bytes.
    fn read(tx: &[u8], n: usize) -> Result<Option<TxInfo>, ()> {
        let mut r = TxReader::default();
        let mut last = Ok(None);
        for c in tx.chunks(n) {
            last = r.push(c);
            if last != Ok(None) {
                break;
            }
        }
        last
    }

    #[test]
    fn legacy_and_typed() {
        // legacy, EIP-155 chain 1: [nonce 9, gasPrice 20 gwei, 21000, to, 1 ether, "", 1, 0, 0]
        let legacy = hexb("ec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080");
        for n in [1, 2, 7, legacy.len()] {
            assert_eq!(read(&legacy, n), Ok(Some(TxInfo { ty: None, chain_id: Some(1) })), "chunks of {n}");
        }
        assert_eq!(read(&legacy[..legacy.len() - 1], 5), Ok(None));
        // without a chain id: six items
        let mut six = hexb("e9098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080");
        six[0] = 0xc0 + (six.len() - 1) as u8;
        assert_eq!(read(&six, 3), Ok(Some(TxInfo { ty: None, chain_id: None })));
        // typed: 0x02 || long list of 0x80 single-byte items
        let mut typed = vec![0x02, 0xf8, 0x80];
        typed.extend(vec![0x80; 0x80]);
        for n in [1, 2, 3, 100] {
            assert_eq!(read(&typed, n), Ok(Some(TxInfo { ty: Some(2), chain_id: None })), "chunks of {n}");
        }
    }

    #[test]
    fn large_legacy_keeps_the_chain_id_after_the_data() {
        // 40 KiB of creation code, then chain id 11155111 (only the first 4 bytes count), 0, 0
        let mut items = hexb("098504a817c80083989680");
        items.push(0x80); // no `to`
        items.push(0x80); // no value
        items.extend([0xb9, 0xa0, 0x00]);
        items.extend((0..0xa000).map(|i| i as u8));
        items.extend(hexb("83aa36a78080"));
        let mut tx = vec![0xf9];
        tx.extend((items.len() as u16).to_be_bytes());
        tx.extend(&items);
        assert_eq!(read(&tx, 255), Ok(Some(TxInfo { ty: None, chain_id: Some(11155111) })));
        assert_eq!(read(&tx, 1), Ok(Some(TxInfo { ty: None, chain_id: Some(11155111) })));
    }

    #[test]
    fn not_transactions() {
        let legacy = hexb("ec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080");
        // not a list; a typed one whose body isn't a list
        assert_eq!(read(&[0x80], 1), Err(()));
        assert_eq!(read(&[0x00], 1), Err(()));
        assert_eq!(read(&[0x02, 0x85], 1), Err(()));
        // more than the list holds, in the chunk that completes it
        let mut long = legacy.clone();
        long.push(0);
        assert_eq!(read(&long, 64), Err(()));
        // an item running past the list's end; an item header cut by it
        assert_eq!(read(&[0xc3, 0x01, 0x82, 0x01, 0x02], 1), Err(()));
        assert_eq!(read(&[0xc2, 0x01, 0xb9], 1), Err(()));
        // longer than MAX_TX
        assert_eq!(read(&[0xfa, 0x10, 0x00, 0x00, 0x00], 5), Err(()));
        assert_eq!(read(&[0xff, 0, 0, 0, 0, 0, 0, 0, 1], 9), Err(()));
    }

    fn hexb(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
}
