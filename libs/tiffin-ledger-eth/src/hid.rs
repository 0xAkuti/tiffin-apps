//! Ledger's HID framing (as `@ledgerhq/hw-transport-webhid` `hid-framing.js` and the device):
//! each 64-byte report is channel (2, big-endian), tag 0x05, sequence (2), then data; the first
//! report's data starts with the APDU's length (2). Replies go back on the request's channel.

pub const REPORT: usize = 64;
const TAG: u8 = 0x05;
/// Longest APDU taken (5 + 255 bytes, short APDUs only).
pub const MAX_APDU: usize = 260;

/// Reassembles APDUs from reports.
#[derive(Default)]
pub struct Reassembler {
    channel: u16,
    want: usize,
    seq: u16,
    data: Vec<u8>,
    busy: bool,
}

impl Reassembler {
    pub fn new() -> Self { Self::default() }

    /// One report from the host; `Some((channel, apdu))` when an APDU is complete. A report
    /// that doesn't fit (wrong tag, out of order) drops what was being assembled; a report with
    /// sequence 0 starts a new APDU.
    pub fn push(&mut self, r: &[u8; REPORT]) -> Option<(u16, Vec<u8>)> {
        let channel = u16::from_be_bytes([r[0], r[1]]);
        let seq = u16::from_be_bytes([r[3], r[4]]);
        if r[2] != TAG {
            self.busy = false;
            return None;
        }
        if seq == 0 {
            let n = u16::from_be_bytes([r[5], r[6]]) as usize;
            if n == 0 || n > MAX_APDU {
                self.busy = false;
                return None;
            }
            *self = Reassembler { channel, want: n, seq: 1, data: Vec::with_capacity(n), busy: true };
            self.data.extend_from_slice(&r[7..7 + n.min(REPORT - 7)]);
        } else {
            if !self.busy || channel != self.channel || seq != self.seq {
                self.busy = false;
                return None;
            }
            self.seq += 1;
            let take = (self.want - self.data.len()).min(REPORT - 5);
            self.data.extend_from_slice(&r[5..5 + take]);
        }
        if self.data.len() == self.want {
            self.busy = false;
            return Some((self.channel, core::mem::take(&mut self.data)));
        }
        None
    }
}

/// The reports of one reply (data and status word) on `channel`.
pub fn reports(channel: u16, reply: &[u8]) -> Vec<[u8; REPORT]> {
    let mut body = Vec::with_capacity(2 + reply.len());
    body.extend_from_slice(&(reply.len() as u16).to_be_bytes());
    body.extend_from_slice(reply);
    body.chunks(REPORT - 5)
        .enumerate()
        .map(|(i, c)| {
            let mut r = [0u8; REPORT];
            r[0..2].copy_from_slice(&channel.to_be_bytes());
            r[2] = TAG;
            r[3..5].copy_from_slice(&(i as u16).to_be_bytes());
            r[5..5 + c.len()].copy_from_slice(c);
            r
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requests(channel: u16, apdu: &[u8]) -> Vec<[u8; REPORT]> { reports(channel, apdu) }

    #[test]
    fn round_trip_sizes() {
        for n in [1usize, 5, 57, 58, 59, 116, 117, 200, 260] {
            let apdu: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let mut r = Reassembler::new();
            let rs = requests(0xBEEF, &apdu);
            let (last, rest) = rs.split_last().unwrap();
            for x in rest {
                assert_eq!(r.push(x), None);
            }
            assert_eq!(r.push(last), Some((0xBEEF, apdu)));
        }
    }

    #[test]
    fn bad_reports_are_dropped() {
        let apdu = vec![7u8; 100];
        let rs = requests(0x0101, &apdu);
        let mut r = Reassembler::new();
        // out of order
        assert_eq!(r.push(&rs[1]), None);
        r.push(&rs[0]);
        let mut wrong = rs[1];
        wrong[4] = 5;
        assert_eq!(r.push(&wrong), None);
        assert_eq!(r.push(&rs[1]), None, "dropped after a wrong report");
        // another channel mid-APDU
        r.push(&rs[0]);
        let mut other = rs[1];
        other[0] = 9;
        assert_eq!(r.push(&other), None);
        // a new APDU restarts
        r.push(&rs[0]);
        assert_eq!(r.push(&rs[1]), Some((0x0101, apdu)));
        // too long, empty, wrong tag
        let mut big = rs[0];
        big[5..7].copy_from_slice(&1000u16.to_be_bytes());
        assert_eq!(r.push(&big), None);
        let mut tag = rs[0];
        tag[2] = 1;
        assert_eq!(r.push(&tag), None);
    }
}
