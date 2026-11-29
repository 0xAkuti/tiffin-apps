//! CTAPHID (CTAP 2.1 section 11.2): 64-byte reports carry messages on channels.
//!
//! One transaction at a time. The app answers INIT, PING, WINK, CANCEL and errors here; CBOR
//! messages go to `ctap2`. U2F (`MSG`) is not supported: INIT says so (`NMSG`).

pub const REPORT: usize = 64;
pub type Report = [u8; REPORT];

pub const BROADCAST: u32 = 0xffff_ffff;

pub const CMD_PING: u8 = 0x81;
pub const CMD_MSG: u8 = 0x83;
pub const CMD_INIT: u8 = 0x86;
pub const CMD_WINK: u8 = 0x88;
pub const CMD_CBOR: u8 = 0x90;
pub const CMD_CANCEL: u8 = 0x91;
pub const CMD_KEEPALIVE: u8 = 0xbb;
pub const CMD_ERROR: u8 = 0xbf;

pub const ERR_INVALID_CMD: u8 = 0x01;
pub const ERR_INVALID_LEN: u8 = 0x03;
pub const ERR_INVALID_SEQ: u8 = 0x04;
pub const ERR_MSG_TIMEOUT: u8 = 0x05;
pub const ERR_CHANNEL_BUSY: u8 = 0x06;
pub const ERR_INVALID_CHANNEL: u8 = 0x0b;

/// KEEPALIVE status: still working / waiting for the user.
pub const STATUS_PROCESSING: u8 = 1;
pub const STATUS_UPNEEDED: u8 = 2;

/// INIT capabilities: WINK, CBOR, no U2F MSG.
const CAPS: u8 = 0x01 | 0x04 | 0x08;
/// Longest message accepted (also getInfo's maxMsgSize).
pub const MAX_MSG: usize = 1024;
const INIT_DATA: usize = REPORT - 7;
const CONT_DATA: usize = REPORT - 5;

fn cid_of(r: &Report) -> u32 { u32::from_be_bytes(r[0..4].try_into().unwrap()) }

/// The reports of one message from the device.
pub fn packets(cid: u32, cmd: u8, data: &[u8]) -> Vec<Report> {
    let mut out = Vec::new();
    let mut r = [0u8; REPORT];
    r[0..4].copy_from_slice(&cid.to_be_bytes());
    r[4] = cmd;
    r[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
    let n = data.len().min(INIT_DATA);
    r[7..7 + n].copy_from_slice(&data[..n]);
    out.push(r);
    for (seq, chunk) in data[n..].chunks(CONT_DATA).enumerate() {
        let mut r = [0u8; REPORT];
        r[0..4].copy_from_slice(&cid.to_be_bytes());
        r[4] = seq as u8;
        r[5..5 + chunk.len()].copy_from_slice(chunk);
        out.push(r);
    }
    out
}

pub fn error(cid: u32, code: u8) -> Vec<Report> { packets(cid, CMD_ERROR, &[code]) }

pub fn keepalive(cid: u32, status: u8) -> Report { packets(cid, CMD_KEEPALIVE, &[status])[0] }

/// What a report led to.
#[derive(Debug, PartialEq)]
pub enum Event {
    /// Nothing to do yet (part of a message, or ignored).
    None,
    /// Reports to send now (INIT, PING, WINK, errors).
    Reply(Vec<Report>),
    /// A complete CBOR request for `ctap2::handle`; answer with `packets(cid, CMD_CBOR, ..)`.
    Cbor { cid: u32, data: Vec<u8> },
}

struct Rx {
    cid: u32,
    cmd: u8,
    len: usize,
    data: Vec<u8>,
    seq: u8,
}

pub struct Hid {
    rx: Option<Rx>,
    next_cid: u32,
}

impl Hid {
    pub fn new() -> Self { Hid { rx: None, next_cid: 1 } }

    /// A message is half received (the caller times it out with `timeout`).
    pub fn receiving(&self) -> bool { self.rx.is_some() }

    /// The host stopped sending in the middle of a message.
    pub fn timeout(&mut self) -> Vec<Report> {
        match self.rx.take() {
            Some(rx) => error(rx.cid, ERR_MSG_TIMEOUT),
            None => Vec::new(),
        }
    }

    /// Forgets a message in progress (for example after USB went away).
    pub fn reset(&mut self) { self.rx = None; }

    /// A report from the host. `nonce` is the INIT reply's channel id source if a new
    /// channel is needed (the caller passes a counter; ids only need to be unique).
    pub fn push(&mut self, r: &Report) -> Event {
        let cid = cid_of(r);
        if r[4] & 0x80 == 0 {
            return self.continuation(cid, r);
        }
        let cmd = r[4];
        let len = u16::from_be_bytes([r[5], r[6]]) as usize;
        if cid == 0 || (cid == BROADCAST && cmd != CMD_INIT) {
            return Event::Reply(error(cid, ERR_INVALID_CHANNEL));
        }
        if cmd == CMD_INIT {
            return self.init(cid, len, r);
        }
        if let Some(rx) = &self.rx {
            if rx.cid != cid {
                return Event::Reply(error(cid, ERR_CHANNEL_BUSY));
            }
            // a new message on the same channel abandons the old one
        }
        if cmd == CMD_CANCEL {
            // nothing is waiting here (`ctap2` checks for cancels while it waits)
            self.rx = None;
            return Event::None;
        }
        if len > MAX_MSG {
            self.rx = None;
            return Event::Reply(error(cid, ERR_INVALID_LEN));
        }
        let n = len.min(INIT_DATA);
        let rx = Rx { cid, cmd, len, data: r[7..7 + n].to_vec(), seq: 0 };
        self.finish_or_keep(rx)
    }

    fn continuation(&mut self, cid: u32, r: &Report) -> Event {
        let Some(mut rx) = self.rx.take() else { return Event::None };
        if rx.cid != cid {
            self.rx = Some(rx);
            return Event::Reply(error(cid, ERR_CHANNEL_BUSY));
        }
        if r[4] != rx.seq {
            return Event::Reply(error(cid, ERR_INVALID_SEQ));
        }
        rx.seq += 1;
        let n = (rx.len - rx.data.len()).min(CONT_DATA);
        rx.data.extend_from_slice(&r[5..5 + n]);
        self.finish_or_keep(rx)
    }

    fn finish_or_keep(&mut self, rx: Rx) -> Event {
        if rx.data.len() < rx.len {
            if rx.seq > 0x7f {
                return Event::Reply(error(rx.cid, ERR_INVALID_SEQ));
            }
            self.rx = Some(rx);
            return Event::None;
        }
        match rx.cmd {
            CMD_PING => Event::Reply(packets(rx.cid, CMD_PING, &rx.data)),
            CMD_WINK => Event::Reply(packets(rx.cid, CMD_WINK, &[])),
            CMD_CBOR if !rx.data.is_empty() => Event::Cbor { cid: rx.cid, data: rx.data },
            CMD_CBOR => Event::Reply(error(rx.cid, ERR_INVALID_LEN)),
            _ => Event::Reply(error(rx.cid, ERR_INVALID_CMD)), // MSG (U2F), LOCK, vendor
        }
    }

    fn init(&mut self, cid: u32, len: usize, r: &Report) -> Event {
        if len != 8 {
            return Event::Reply(error(cid, ERR_INVALID_LEN));
        }
        if self.rx.as_ref().map_or(false, |rx| rx.cid == cid) {
            self.rx = None; // resynchronise
        }
        let new_cid = if cid == BROADCAST {
            let c = self.next_cid;
            self.next_cid = if c >= BROADCAST - 1 { 1 } else { c + 1 };
            c
        } else {
            cid
        };
        let mut d = Vec::with_capacity(17);
        d.extend_from_slice(&r[7..15]); // nonce
        d.extend_from_slice(&new_cid.to_be_bytes());
        // protocol 2, device version 1.0.0, capabilities
        d.extend_from_slice(&[2, 1, 0, 0, CAPS]);
        Event::Reply(packets(cid, CMD_INIT, &d))
    }
}

/// Whether `r` cancels the transaction on `cid`.
pub fn is_cancel(r: &Report, cid: u32) -> bool { cid_of(r) == cid && r[4] == CMD_CANCEL }

/// Answer for a report that arrives on another channel while the device is busy: an error if
/// it starts a message (so that host doesn't wait), else nothing.
pub fn busy_reply(r: &Report, busy_cid: u32) -> Vec<Report> {
    let cid = cid_of(r);
    if cid == busy_cid || r[4] & 0x80 == 0 {
        return Vec::new();
    }
    error(cid, ERR_CHANNEL_BUSY)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_report(cid: u32, nonce: [u8; 8]) -> Report {
        let mut r = packets(cid, CMD_INIT, &nonce)[0];
        r[5..7].copy_from_slice(&8u16.to_be_bytes());
        r
    }

    #[test]
    fn init_allocates_channels() {
        let mut h = Hid::new();
        let Event::Reply(rep) = h.push(&init_report(BROADCAST, [9; 8])) else { panic!() };
        assert_eq!(rep.len(), 1);
        assert_eq!(&rep[0][0..7], &[0xff, 0xff, 0xff, 0xff, CMD_INIT, 0, 17]);
        assert_eq!(&rep[0][7..15], &[9; 8]);
        assert_eq!(&rep[0][15..19], &1u32.to_be_bytes());
        assert_eq!(rep[0][19], 2);
        let Event::Reply(rep) = h.push(&init_report(BROADCAST, [8; 8])) else { panic!() };
        assert_eq!(&rep[0][15..19], &2u32.to_be_bytes());
    }

    #[test]
    fn long_cbor_message_and_ping() {
        let mut h = Hid::new();
        let data: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        let reps = packets(5, CMD_CBOR, &data);
        assert_eq!(reps.len(), 1 + (300 - 57 + 58) / 59);
        for r in &reps[..reps.len() - 1] {
            assert_eq!(h.push(r), Event::None);
            assert!(h.receiving());
        }
        assert_eq!(h.push(reps.last().unwrap()), Event::Cbor { cid: 5, data: data.clone() });
        let ping = packets(5, CMD_PING, &data);
        let mut last = Event::None;
        for r in &ping {
            last = h.push(r);
        }
        assert_eq!(last, Event::Reply(ping));
    }

    #[test]
    fn errors() {
        let mut h = Hid::new();
        assert_eq!(h.push(&packets(0, CMD_PING, &[1])[0]), Event::Reply(error(0, ERR_INVALID_CHANNEL)));
        assert_eq!(h.push(&packets(BROADCAST, CMD_CBOR, &[4])[0]), Event::Reply(error(BROADCAST, ERR_INVALID_CHANNEL)));
        assert_eq!(h.push(&packets(3, CMD_MSG, &[0; 10])[0]), Event::Reply(error(3, ERR_INVALID_CMD)));
        let big = packets(3, CMD_CBOR, &vec![0; MAX_MSG + 1]);
        assert_eq!(h.push(&big[0]), Event::Reply(error(3, ERR_INVALID_LEN)));
        // busy with channel 3, channel 4 is told so
        let two = packets(3, CMD_CBOR, &[0; 100]);
        assert_eq!(h.push(&two[0]), Event::None);
        assert_eq!(h.push(&packets(4, CMD_PING, &[1])[0]), Event::Reply(error(4, ERR_CHANNEL_BUSY)));
        // out of order
        let mut bad = two[1];
        bad[4] = 5;
        assert_eq!(h.push(&bad), Event::Reply(error(3, ERR_INVALID_SEQ)));
        assert!(!h.receiving());
        assert_eq!(h.push(&two[0]), Event::None);
        assert_eq!(h.timeout(), error(3, ERR_MSG_TIMEOUT));
    }

    #[test]
    fn cancel_and_busy_helpers() {
        let c = packets(7, CMD_CANCEL, &[])[0];
        assert!(is_cancel(&c, 7));
        assert!(!is_cancel(&c, 8));
        assert!(busy_reply(&c, 7).is_empty());
        assert_eq!(busy_reply(&packets(9, CMD_CBOR, &[4])[0], 7), error(9, ERR_CHANNEL_BUSY));
        assert_eq!(keepalive(7, STATUS_UPNEEDED)[..8], [0, 0, 0, 7, CMD_KEEPALIVE, 0, 1, 2]);
    }
}
