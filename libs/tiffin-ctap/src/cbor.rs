//! The CBOR CTAP2 needs (RFC 8949): definite lengths only, depth and size limits, and
//! encoding in CTAP's canonical form (callers write map keys in canonical order).

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// Major types 0 and 1: an integer in -2^64..2^64 (as i128).
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

/// Nesting allowed when decoding (CTAP requests use 4 at most).
const MAX_DEPTH: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error;

impl Value {
    pub fn as_int(&self) -> Option<i128> {
        if let Value::Int(i) = self { Some(*i) } else { None }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        if let Value::Bytes(b) = self { Some(b) } else { None }
    }
    pub fn as_text(&self) -> Option<&str> {
        if let Value::Text(t) = self { Some(t) } else { None }
    }
    pub fn as_array(&self) -> Option<&[Value]> {
        if let Value::Array(a) = self { Some(a) } else { None }
    }
    pub fn as_map(&self) -> Option<&[(Value, Value)]> {
        if let Value::Map(m) = self { Some(m) } else { None }
    }
    pub fn as_bool(&self) -> Option<bool> {
        if let Value::Bool(b) = self { Some(*b) } else { None }
    }

    /// The value of a map entry with integer key `k`.
    pub fn get_int(&self, k: i128) -> Option<&Value> {
        self.as_map()?.iter().find(|(key, _)| *key == Value::Int(k)).map(|(_, v)| v)
    }
    /// The value of a map entry with text key `k`.
    pub fn get_text(&self, k: &str) -> Option<&Value> {
        self.as_map()?.iter().find(|(key, _)| key.as_text() == Some(k)).map(|(_, v)| v)
    }
}

pub fn decode(b: &[u8]) -> Result<Value, Error> {
    let mut pos = 0;
    let v = item(b, &mut pos, 0)?;
    if pos != b.len() {
        return Err(Error);
    }
    Ok(v)
}

fn take<'a>(b: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], Error> {
    let end = pos.checked_add(n).ok_or(Error)?;
    let s = b.get(*pos..end).ok_or(Error)?;
    *pos = end;
    Ok(s)
}

fn arg(b: &[u8], pos: &mut usize, info: u8) -> Result<u64, Error> {
    Ok(match info {
        0..=23 => info as u64,
        24 => take(b, pos, 1)?[0] as u64,
        25 => u16::from_be_bytes(take(b, pos, 2)?.try_into().unwrap()) as u64,
        26 => u32::from_be_bytes(take(b, pos, 4)?.try_into().unwrap()) as u64,
        27 => u64::from_be_bytes(take(b, pos, 8)?.try_into().unwrap()),
        _ => return Err(Error), // indefinite lengths and reserved values
    })
}

fn item(b: &[u8], pos: &mut usize, depth: usize) -> Result<Value, Error> {
    if depth > MAX_DEPTH {
        return Err(Error);
    }
    let first = take(b, pos, 1)?[0];
    let (major, info) = (first >> 5, first & 0x1f);
    let n = arg(b, pos, info)?;
    // every array or map entry takes at least one byte: no huge allocations from a short input
    let room = (b.len() - *pos) as u64;
    Ok(match major {
        0 => Value::Int(n as i128),
        1 => Value::Int(-1 - n as i128),
        2 => Value::Bytes(take(b, pos, usize::try_from(n).map_err(|_| Error)?)?.to_vec()),
        3 => {
            let s = take(b, pos, usize::try_from(n).map_err(|_| Error)?)?;
            Value::Text(String::from_utf8(s.to_vec()).map_err(|_| Error)?)
        }
        4 => {
            if n > room {
                return Err(Error);
            }
            let mut a = Vec::with_capacity(n as usize);
            for _ in 0..n {
                a.push(item(b, pos, depth + 1)?);
            }
            Value::Array(a)
        }
        5 => {
            if n.saturating_mul(2) > room {
                return Err(Error);
            }
            let mut m = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let k = item(b, pos, depth + 1)?;
                let v = item(b, pos, depth + 1)?;
                m.push((k, v));
            }
            Value::Map(m)
        }
        7 => match info {
            20 => Value::Bool(false),
            21 => Value::Bool(true),
            22 => Value::Null,
            _ => return Err(Error), // floats, undefined, simple values
        },
        _ => return Err(Error), // tags
    })
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.extend([m | 24, n as u8]);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend((n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend((n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend(n.to_be_bytes());
    }
}

pub fn encode(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Int(i) if *i >= 0 => head(out, 0, *i as u64),
        Value::Int(i) => head(out, 1, (-1 - *i) as u64),
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(t) => {
            head(out, 3, t.len() as u64);
            out.extend_from_slice(t.as_bytes());
        }
        Value::Array(a) => {
            head(out, 4, a.len() as u64);
            a.iter().for_each(|x| encode(x, out));
        }
        Value::Map(m) => {
            head(out, 5, m.len() as u64);
            for (k, x) in m {
                encode(k, out);
                encode(x, out);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
}

pub fn to_vec(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode(v, &mut out);
    out
}

pub fn int(i: i128) -> Value { Value::Int(i) }
pub fn text(s: &str) -> Value { Value::Text(s.into()) }
pub fn bytes(b: &[u8]) -> Value { Value::Bytes(b.to_vec()) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_rfc_examples() {
        // RFC 8949 appendix A
        for (v, hex) in [
            (int(0), "00"),
            (int(23), "17"),
            (int(24), "1818"),
            (int(1000), "1903e8"),
            (int(1_000_000_000_000), "1b000000e8d4a51000"),
            (int(-1), "20"),
            (int(-1000), "3903e7"),
            (text("IETF"), "6449455446"),
            (bytes(&[1, 2, 3, 4]), "4401020304"),
            (Value::Bool(true), "f5"),
            (Value::Array(vec![int(1), Value::Array(vec![int(2), int(3)])]), "8201820203"),
            (Value::Map(vec![(text("a"), int(1)), (text("b"), Value::Array(vec![int(2), int(3)]))]), "a26161016162820203"),
        ] {
            let b: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
            assert_eq!(to_vec(&v), b, "{:?}", v);
            assert_eq!(decode(&b), Ok(v));
        }
    }

    #[test]
    fn rejects_bad_input() {
        for b in [
            &[0x5f, 0x41, 0x00, 0xff][..], // indefinite bytes
            &[0x9a, 0xff, 0xff, 0xff, 0xff], // huge array, no items
            &[0xa1, 0x01],                 // map missing a value
            &[0x63, 0xff, 0xfe, 0xfd],     // bad UTF-8
            &[0xc1, 0x00],                 // tag
            &[0xf9, 0x3c, 0x00],           // float
            &[0x01, 0x02],                 // trailing bytes
            &[0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x00], // too deep
            &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // length overflow
        ] {
            assert_eq!(decode(b), Err(Error), "{:02x?}", b);
        }
    }
}
