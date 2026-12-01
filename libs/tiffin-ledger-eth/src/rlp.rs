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

/// A transaction's kind and total length, once the start of it is known: legacy (an RLP list)
/// or typed (a type byte 0x01-0x7f, then a list). `None`: not enough bytes yet; `Err`: not a
/// transaction.
pub fn tx_length(b: &[u8]) -> Result<Option<(Option<u8>, usize)>, ()> {
    let Some(&first) = b.first() else { return Ok(None) };
    let (ty, rest) = match first {
        0x01..=0x7f => (Some(first), &b[1..]),
        0xc0..=0xff => (None, b),
        _ => return Err(()),
    };
    match header(rest) {
        Some((h, n, true)) => Ok(Some((ty, ty.map_or(0, |_| 1) + h + n))),
        Some((_, _, false)) => Err(()),
        None if rest.len() >= 5 => Err(()),
        None => Ok(None),
    }
}

/// The items of the list at the start of `b` (each as its payload bytes), if well formed.
pub fn list_items(b: &[u8]) -> Option<Vec<&[u8]>> {
    let (h, n, list) = header(b)?;
    if !list || b.len() < h + n {
        return None;
    }
    let mut body = &b[h..h + n];
    let mut out = Vec::new();
    while !body.is_empty() {
        let (ih, il, _) = header(body)?;
        if body.len() < ih + il {
            return None;
        }
        // a single byte below 0x80 is its own payload
        out.push(if ih == 0 { &body[..1] } else { &body[ih..ih + il] });
        body = &body[ih + il..];
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths() {
        // legacy, EIP-155 chain 1: [nonce 9, gasPrice 20 gwei, 21000, to, 1 ether, "", 1, 0, 0]
        let legacy = hexb("ec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080");
        assert_eq!(tx_length(&legacy[..3]), Ok(Some((None, legacy.len()))));
        assert_eq!(tx_length(&legacy[..1]), Ok(Some((None, legacy.len()))));
        let items = list_items(&legacy).unwrap();
        assert_eq!(items.len(), 9);
        assert_eq!(items[6], &[1]);
        assert_eq!(items[7], &[] as &[u8]);
        // typed: 0x02 || long list
        let mut typed = vec![0x02, 0xf8, 0x80];
        typed.extend(vec![0x80; 0x80]);
        assert_eq!(tx_length(&typed[..1]), Ok(None));
        assert_eq!(tx_length(&typed[..2]), Ok(None));
        assert_eq!(tx_length(&typed[..3]), Ok(Some((Some(2), 3 + 0x80))));
        assert_eq!(tx_length(&[0x80]), Err(()));
        assert_eq!(tx_length(&[0x02, 0x85]), Err(()));
        assert_eq!(list_items(&[0xc3, 0x01, 0x82]), None);
    }

    fn hexb(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
}
