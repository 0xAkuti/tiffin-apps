//! Reports for the preset HID interfaces (`hid = "keyboard"`, `"mouse"`, `"media-keys"` in an
//! app's USB declarations): text to keyboard reports on a US layout, random passwords to type,
//! mouse paths to draw, and media key usages.
#![no_std]

extern crate alloc;

use alloc::vec::Vec;

pub mod keyboard {
    use super::*;

    /// One report of the preset keyboard: modifiers, a reserved byte, six key codes.
    pub type Report = [u8; 8];
    /// Everything released.
    pub const RELEASE: Report = [0; 8];

    const SHIFT: u8 = 0x02;

    /// The modifiers and key code that type `c` on a US layout, if a key types it.
    pub fn key(c: char) -> Option<(u8, u8)> {
        Some(match c {
            'a'..='z' => (0, 0x04 + (c as u8 - b'a')),
            'A'..='Z' => (SHIFT, 0x04 + (c as u8 - b'A')),
            '1'..='9' => (0, 0x1E + (c as u8 - b'1')),
            '0' => (0, 0x27),
            '\n' => (0, 0x28),
            '\t' => (0, 0x2B),
            ' ' => (0, 0x2C),
            _ => {
                const PLAIN: &str = "-=[]\\;'`,./";
                const SHIFTED: &str = "_+{}|:\"~<>?";
                const CODES: [u8; 11] = [0x2D, 0x2E, 0x2F, 0x30, 0x31, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38];
                const SHIFTED_DIGITS: &str = "!@#$%^&*()";
                if let Some(i) = PLAIN.chars().position(|p| p == c) {
                    (0, CODES[i])
                } else if let Some(i) = SHIFTED.chars().position(|p| p == c) {
                    (SHIFT, CODES[i])
                } else if let Some(i) = SHIFTED_DIGITS.chars().position(|p| p == c) {
                    (SHIFT, 0x1E + i as u8)
                } else {
                    return None;
                }
            }
        })
    }

    /// Right Alt: AltGr on most layouts other than US.
    const ALTGR: u8 = 0x40;
    /// Modifiers a key of `keys` may have: none, Shift, AltGr, or both. No Ctrl, Alt or GUI, so
    /// keys type characters and can't be shortcuts.
    const TYPING_MODIFIERS: [u8; 4] = [0, SHIFT, ALTGR, SHIFT | ALTGR];

    /// Whether `code` is a key that types: letters, digits, Enter, Tab, Space, the punctuation
    /// keys (the ISO key by the left Shift too). No Escape, Backspace or Delete.
    fn typing_key(code: u8) -> bool { matches!(code, 0x04..=0x27 | 0x28 | 0x2B | 0x2C | 0x2D..=0x38 | 0x64) }

    /// The reports that press `keys`, pairs of modifiers and key code (a layout's own, worked
    /// out on the computer), each pressed, then released. `None` if a pair isn't a typing key
    /// with typing modifiers.
    pub fn keys(keys: &[u8]) -> Option<Vec<Report>> {
        if keys.is_empty() || keys.len() % 2 != 0 {
            return None;
        }
        let mut out = Vec::with_capacity(keys.len());
        for k in keys.chunks(2) {
            if !TYPING_MODIFIERS.contains(&k[0]) || !typing_key(k[1]) {
                return None;
            }
            out.push([k[0], 0, k[1], 0, 0, 0, 0, 0]);
            out.push(RELEASE);
        }
        Some(out)
    }

    /// The reports that type `text`: each character pressed, then released. `Err` with the
    /// first character no key types.
    pub fn reports(text: &str) -> Result<Vec<Report>, char> {
        let mut out = Vec::with_capacity(text.len() * 2);
        for c in text.chars() {
            let (m, k) = key(c).ok_or(c)?;
            out.push([m, 0, k, 0, 0, 0, 0, 0]);
            out.push(RELEASE);
        }
        Ok(out)
    }
}

pub mod password {
    /// What passwords are made of: letters and digits, which type the same on most layouts
    /// (but `y` and `z` swap on some; the field gets what was typed either way).
    pub const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    pub const MIN: usize = 8;
    pub const MAX: usize = 64;

    /// A password of `len` characters, each uniform over [`ALPHABET`], from the random bytes
    /// `random` hands out (it is called again when bytes run out). Bytes past the largest
    /// multiple of the alphabet are skipped, so no character is likelier.
    pub fn make(len: usize, mut random: impl FnMut() -> [u8; 32], out: &mut [u8]) -> usize {
        let len = len.clamp(MIN, MAX).min(out.len());
        let n = ALPHABET.len();
        let limit = 256 - 256 % n;
        let mut made = 0;
        while made < len {
            for b in random() {
                if (b as usize) < limit && made < len {
                    out[made] = ALPHABET[b as usize % n];
                    made += 1;
                }
            }
        }
        made
    }
}

pub mod mouse {
    use super::*;

    /// One report of the preset mouse: buttons, X, Y, wheel.
    pub type Report = [u8; 4];
    pub const RELEASE: Report = [0; 4];
    pub const LEFT: u8 = 1;

    /// A shape to draw.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Shape {
        Circle,
        Square,
        Star,
    }

    impl Shape {
        pub fn from_u8(b: u8) -> Option<Shape> {
            [Shape::Circle, Shape::Square, Shape::Star].into_iter().find(|s| *s as u8 + 1 == b)
        }
    }

    /// Corners of a five-pointed star on a unit circle, in drawing order, as thousandths.
    const STAR: [(i32, i32); 6] = [(0, -1000), (588, 809), (-951, -309), (951, -309), (-588, 809), (0, -1000)];

    /// A circle's points as thousandths: cos and sin of every 10 degrees, from 0 to 360.
    const CIRCLE: [(i32, i32); 37] = [
        (1000, 0), (985, 174), (940, 342), (866, 500), (766, 643), (643, 766), (500, 866), (342, 940),
        (174, 985), (0, 1000), (-174, 985), (-342, 940), (-500, 866), (-643, 766), (-766, 643),
        (-866, 500), (-940, 342), (-985, 174), (-1000, 0), (-985, -174), (-940, -342), (-866, -500),
        (-766, -643), (-643, -766), (-500, -866), (-342, -940), (-174, -985), (0, -1000), (174, -985),
        (342, -940), (500, -866), (643, -766), (766, -643), (866, -500), (940, -342), (985, -174), (1000, 0),
    ];

    /// The points of `shape` of size `size` (pixels from its centre), starting where it starts.
    fn points(shape: Shape, size: i32) -> Vec<(i32, i32)> {
        let scale = |&(x, y): &(i32, i32)| (x * size / 1000, y * size / 1000);
        match shape {
            Shape::Circle => CIRCLE.iter().map(scale).collect(),
            Shape::Square => [(-1, -1), (1, -1), (1, 1), (-1, 1), (-1, -1)].iter().map(|&(x, y)| (x * size, y * size)).collect(),
            Shape::Star => STAR.iter().map(scale).collect(),
        }
    }

    /// Steps of at most `max` pixels each way between consecutive points (and none from the
    /// first point's place: the pointer starts there).
    fn steps(points: &[(i32, i32)], max: i32) -> Vec<(i8, i8)> {
        let mut out = Vec::new();
        for w in points.windows(2) {
            let (dx, dy) = (w[1].0 - w[0].0, w[1].1 - w[0].1);
            let n = ((dx.abs().max(dy.abs()) + max - 1) / max).max(1);
            let mut done = (0, 0);
            for i in 1..=n {
                let at = (dx * i / n, dy * i / n);
                out.push(((at.0 - done.0) as i8, (at.1 - done.1) as i8));
                done = at;
            }
        }
        out
    }

    /// The reports that draw `shape` of size `size` (10 to 400 pixels) with the left button
    /// held, from where the pointer is, ending with the button released at the start.
    pub fn draw(shape: Shape, size: u16) -> Vec<Report> {
        let size = (size as i32).clamp(10, 400);
        let mut out: Vec<Report> = steps(&points(shape, size), 8)
            .into_iter()
            .map(|(x, y)| [LEFT, x as u8, y as u8, 0])
            .collect();
        out.insert(0, [LEFT, 0, 0, 0]);
        out.push(RELEASE);
        out
    }

    /// A move of `dx` pixels to the right.
    pub fn nudge(dx: i8) -> Report { [0, dx as u8, 0, 0] }
}

pub mod media {
    /// The keys the media app presses, by request byte: Consumer Control usages.
    pub const KEYS: [(u8, u16); 7] = [
        (1, 0x00CD), // Play/Pause
        (2, 0x00B5), // Scan Next Track
        (3, 0x00B6), // Scan Previous Track
        (4, 0x00E9), // Volume Increment
        (5, 0x00EA), // Volume Decrement
        (6, 0x00E2), // Mute
        (7, 0x00B7), // Stop
    ];

    /// The usage of request byte `b`.
    pub fn usage(b: u8) -> Option<u16> { KEYS.iter().find(|(k, _)| *k == b).map(|(_, u)| *u) }

    /// The report that presses `usage`, and the one that releases it.
    pub fn press(usage: u16) -> [u8; 2] { usage.to_le_bytes() }
    pub const RELEASE: [u8; 2] = [0; 2];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typing() {
        let r = keyboard::reports("aZ1!\n").unwrap();
        assert_eq!(r.len(), 10);
        assert_eq!(r[0], [0, 0, 0x04, 0, 0, 0, 0, 0]);
        assert_eq!(r[2], [2, 0, 0x1D, 0, 0, 0, 0, 0]);
        assert_eq!(r[4], [0, 0, 0x1E, 0, 0, 0, 0, 0]);
        assert_eq!(r[6], [2, 0, 0x1E, 0, 0, 0, 0, 0]);
        assert_eq!(r[8], [0, 0, 0x28, 0, 0, 0, 0, 0]);
        assert!(r.iter().skip(1).step_by(2).all(|x| *x == keyboard::RELEASE));
        assert_eq!(keyboard::key('?'), Some((2, 0x38)));
        assert_eq!(keyboard::key('0'), Some((0, 0x27)));
        assert_eq!(keyboard::reports("ok é"), Err('é'));
        // every printable ASCII character types
        assert!((0x20u8..0x7F).all(|c| keyboard::key(c as char).is_some()));
    }

    #[test]
    fn layout_keys() {
        // "z@" on a German keyboard: the Y key, then AltGr with Q
        let r = keyboard::keys(&[0, 0x1C, 0x40, 0x14]).unwrap();
        assert_eq!(&r[..], &[[0, 0, 0x1C, 0, 0, 0, 0, 0], keyboard::RELEASE, [0x40, 0, 0x14, 0, 0, 0, 0, 0], keyboard::RELEASE][..]);
        assert!(keyboard::keys(&[0x02, 0x64, 0x42, 0x2D]).is_some());
        // no shortcuts, no keys that don't type, whole pairs
        for bad in [&[0x01, 0x06][..], &[0x08, 0x15], &[0x04, 0x06], &[0, 0x29], &[0, 0x2A], &[0, 0x4C], &[0, 0x04, 0], &[]] {
            assert!(keyboard::keys(bad).is_none(), "{:02X?}", bad);
        }
    }

    #[test]
    fn passwords() {
        let mut n = 0u8;
        let mut out = [0u8; 64];
        let len = password::make(20, || {
            n = n.wrapping_add(1);
            [n.wrapping_mul(97); 32].map(|b| b ^ 0x5A)
        }, &mut out);
        assert_eq!(len, 20);
        assert!(out[..20].iter().all(|c| password::ALPHABET.contains(c)));
        // bytes past the last whole alphabet are skipped
        let mut calls = 0;
        let len = password::make(8, || {
            calls += 1;
            if calls == 1 { [255; 32] } else { [0; 32] }
        }, &mut out);
        assert_eq!((len, calls), (8, 2));
        assert_eq!(&out[..8], b"AAAAAAAA");
        assert_eq!(password::make(3, || [1; 32], &mut out), password::MIN);
    }

    #[test]
    fn drawing() {
        for shape in [mouse::Shape::Circle, mouse::Shape::Square, mouse::Shape::Star] {
            let r = mouse::draw(shape, 100);
            assert_eq!(r[0], [mouse::LEFT, 0, 0, 0]);
            assert_eq!(*r.last().unwrap(), mouse::RELEASE);
            // it ends where it started, the button held all the way
            let moves = &r[1..r.len() - 1];
            assert!(moves.iter().all(|m| m[0] == mouse::LEFT && (m[1] as i8).abs() <= 8 && (m[2] as i8).abs() <= 8));
            let sum = moves.iter().fold((0i32, 0i32), |s, m| (s.0 + m[1] as i8 as i32, s.1 + m[2] as i8 as i32));
            assert_eq!(sum, (0, 0), "{:?}", shape);
        }
        assert_eq!(mouse::Shape::from_u8(1), Some(mouse::Shape::Circle));
        assert_eq!(mouse::Shape::from_u8(4), None);
    }

    #[test]
    fn media_keys() {
        assert_eq!(media::press(media::usage(1).unwrap()), [0xCD, 0x00]);
        assert_eq!(media::usage(9), None);
    }
}
