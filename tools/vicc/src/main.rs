//! tiffin-vicc: a virtual smart card for vsmartcard's vpcd (the pcscd driver of a virtual
//! reader), running the Tiffin smart card applets (OpenPGP card and PIV) on the computer. Real
//! GnuPG and OpenSC talk to
//! the very code the apps run on the Dabao, with no device: `tools/cardtest` uses it.
//!
//! Like the Dabao's reader it routes each `SELECT` by AID to the applet whose AID starts with
//! the name, and later APDUs to the selected one (6A82 for an unknown AID, 6985 with none
//! selected). Records live in memory, seeds come from a fixed test secret, and every touch is
//! given at once (counted on stderr). Never use its keys for anything.
//!
//! vpcd protocol: each message is a 2-byte big-endian length and its bytes. One byte from vpcd
//! is a control (0 power off, 1 on, 2 reset, 4 send the ATR); anything else is a command APDU.
//! The card answers the ATR request and every APDU.
//!
//! `tiffin-vicc [HOST:PORT]` (default 127.0.0.1:35963).
//!
//! `tiffin-vicc --stdio`: the same messages on stdin and stdout, as an app's page sends them
//! through Tiffin's own channel (the cards' frames sessions), for tests of the pages.
//!
//! `TIFFIN_VICC_RECORDS=FILE` keeps the records in FILE.openpgp and FILE.piv between runs, so a
//! card set up through `--stdio` is the one GnuPG sees next.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use p256::ecdsa::signature::hazmat::PrehashSigner;
use tiffin_openpgp_card::{Card, Channel, Platform, Use};
use zeroize::Zeroizing;

/// The Dabao reader's ATR.
const ATR: [u8; 11] = [0x3B, 0x86, 0x80, 0x01, b'T', b'i', b'f', b'f', b'i', b'n', 0x3D];

#[derive(Default)]
struct Mem {
    records: BTreeMap<u16, Vec<u8>>,
    counter: u64,
    /// where the records are kept between runs
    file: Option<String>,
}

impl Mem {
    fn kept(name: &str) -> Mem {
        let file = std::env::var("TIFFIN_VICC_RECORDS").ok().map(|f| format!("{}.{}", f, name));
        let mut records = BTreeMap::new();
        for line in file.as_deref().and_then(|f| std::fs::read_to_string(f).ok()).unwrap_or_default().lines() {
            if let Some((id, data)) = line.split_once(' ') {
                let bytes = (0..data.len() / 2).filter_map(|i| u8::from_str_radix(&data[2 * i..2 * i + 2], 16).ok()).collect();
                records.insert(id.parse().unwrap_or(0), bytes);
            }
        }
        Mem { records, counter: 0, file }
    }

    fn keep(&self) {
        if let Some(f) = &self.file {
            let text: String = self.records.iter().map(|(id, d)| format!("{} {}\n", id, d.iter().map(|b| format!("{:02x}", b)).collect::<String>())).collect();
            std::fs::write(f, text).ok();
        }
    }
}

impl Platform for Mem {
    fn seed(&mut self, label: &str) -> Option<Zeroizing<[u8; 32]>> {
        let mut out = Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<sha2::Sha256>::new(None, b"tiffin-vicc test seed").expand(label.as_bytes(), &mut out[..]).ok()?;
        Some(out)
    }
    fn random(&mut self) -> Option<[u8; 32]> {
        self.counter += 1;
        let mut out = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(None, &self.counter.to_le_bytes()).expand(b"random", &mut out).ok()?;
        Some(out)
    }
    fn read(&mut self, id: u16) -> Option<Vec<u8>> { self.records.get(&id).cloned() }
    fn write(&mut self, id: u16, data: &[u8]) -> bool {
        if data.len() > tiffin_openpgp_card::RECORD_MAX {
            eprintln!("vicc: record {} too long ({} bytes)", id, data.len());
            return false;
        }
        self.records.insert(id, data.to_vec());
        self.keep();
        true
    }
    fn delete(&mut self, id: u16) {
        self.records.remove(&id);
        self.keep();
    }
    fn touch(&mut self, what: Use) -> bool {
        eprintln!("vicc: touch for {:?}", what);
        true
    }
}

/// The PIV card's platform: the OpenPGP one's records and seeds, and P-256 keys made from seeds
/// as the key service would.
#[derive(Default)]
struct PivMem(Mem);

impl PivMem {
    fn key(&mut self, label: &str) -> Option<p256::ecdsa::SigningKey> {
        p256::ecdsa::SigningKey::from_slice(&self.0.seed(&format!("p256.{}", label))?[..]).ok()
    }
}

impl tiffin_piv_card::Platform for PivMem {
    fn p256_public(&mut self, label: &str) -> Option<[u8; 64]> {
        self.key(label)?.verifying_key().to_encoded_point(false).as_bytes()[1..].try_into().ok()
    }
    fn p256_sign(&mut self, label: &str, digest: &[u8; 32]) -> Option<[u8; 64]> {
        let s: p256::ecdsa::Signature = self.key(label)?.sign_prehash(digest).ok()?;
        Some(s.to_bytes().into())
    }
    fn seed(&mut self, label: &str) -> Option<Zeroizing<[u8; 32]>> { self.0.seed(label) }
    fn random(&mut self) -> Option<[u8; 32]> { self.0.random() }
    fn read(&mut self, id: u16) -> Option<Vec<u8>> { self.0.read(id) }
    fn write(&mut self, id: u16, data: &[u8]) -> bool { self.0.write(id, data) }
    fn delete(&mut self, id: u16) { self.0.delete(id) }
    fn touch(&mut self, what: tiffin_piv_card::Use) -> bool {
        eprintln!("vicc: touch for {:?} (PIV)", what);
        true
    }
}

trait Applet {
    fn aid(&self) -> &[u8];
    fn apdu(&mut self, apdu: &[u8]) -> Vec<u8>;
    /// The same through the app's own channel (its page).
    fn frame(&mut self, apdu: &[u8]) -> Vec<u8>;
}

struct OpenPgp(Card<Mem>);

impl Applet for OpenPgp {
    fn aid(&self) -> &[u8] { &tiffin_openpgp_card::AID_PREFIX }
    fn apdu(&mut self, apdu: &[u8]) -> Vec<u8> { self.0.apdu(apdu) }
    fn frame(&mut self, apdu: &[u8]) -> Vec<u8> { self.0.apdu_on(Channel::Frames, apdu) }
}

struct Piv(tiffin_piv_card::Card<PivMem>);

impl Applet for Piv {
    fn aid(&self) -> &[u8] { &tiffin_piv_card::AID }
    fn apdu(&mut self, apdu: &[u8]) -> Vec<u8> { self.0.apdu(apdu) }
    fn frame(&mut self, apdu: &[u8]) -> Vec<u8> { self.0.apdu_on(tiffin_piv_card::Channel::Frames, apdu) }
}

struct Reader {
    applets: Vec<Box<dyn Applet>>,
    selected: Option<usize>,
    /// commands come from an app's page (`--stdio`), not the reader
    frames: bool,
}

impl Reader {
    fn apdu(&mut self, apdu: &[u8]) -> Vec<u8> {
        if apdu.len() < 4 {
            return vec![0x67, 0x00];
        }
        if apdu[0] & 0x80 == 0 && apdu[1] == 0xA4 && apdu[2] == 0x04 {
            let name = match apdu.get(4) {
                Some(&lc) if lc > 0 && apdu.len() >= 5 + lc as usize => &apdu[5..5 + lc as usize],
                _ => return vec![0x67, 0x00],
            };
            match self.applets.iter().position(|a| a.aid().starts_with(name)) {
                Some(i) => self.selected = Some(i),
                None => return vec![0x6A, 0x82],
            }
        }
        match self.selected {
            Some(i) if self.frames => self.applets[i].frame(apdu),
            Some(i) => self.applets[i].apdu(apdu),
            None => vec![0x69, 0x85],
        }
    }
}

fn read_msg(s: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    s.read_exact(&mut len)?;
    let mut m = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut m)?;
    Ok(m)
}

fn send(s: &mut TcpStream, m: &[u8]) -> std::io::Result<()> {
    s.write_all(&(m.len() as u16).to_be_bytes())?;
    s.write_all(m)
}

fn serve(s: &mut TcpStream, reader: &mut Reader) -> std::io::Result<()> {
    loop {
        let m = read_msg(s)?;
        match m[..] {
            [0] | [1] | [2] => reader.selected = None,
            [4] => send(s, &ATR)?,
            _ => {
                let r = reader.apdu(&m);
                let n = r.len();
                eprintln!("vicc: {:02X} {:02X} {:02X} {:02X} ({} bytes) -> {:02X}{:02X} ({} bytes)", m[0], m[1], m[2], m[3], m.len(), r[n - 2], r[n - 1], n - 2);
                send(s, &r)?;
            }
        }
    }
}

fn main() {
    let arg = std::env::args().nth(1);
    let applets: Vec<Box<dyn Applet>> =
        vec![Box::new(OpenPgp(Card::new(Mem::kept("openpgp")))), Box::new(Piv(tiffin_piv_card::Card::new(PivMem(Mem::kept("piv")))))];
    if arg.as_deref() == Some("--stdio") {
        let mut reader = Reader { applets, selected: None, frames: true };
        let (mut input, mut output) = (std::io::stdin().lock(), std::io::stdout().lock());
        loop {
            let mut len = [0u8; 2];
            if input.read_exact(&mut len).is_err() {
                return;
            }
            let mut m = vec![0u8; u16::from_be_bytes(len) as usize];
            input.read_exact(&mut m).expect("a whole message");
            let r = reader.apdu(&m);
            output.write_all(&(r.len() as u16).to_be_bytes()).and_then(|()| output.write_all(&r)).and_then(|()| output.flush()).expect("stdout");
        }
    }
    let addr = arg.unwrap_or_else(|| "127.0.0.1:35963".into());
    let mut reader = Reader { applets, selected: None, frames: false };
    loop {
        match TcpStream::connect(&addr) {
            Ok(mut s) => {
                eprintln!("vicc: connected to {}", addr);
                if let Err(e) = serve(&mut s, &mut reader) {
                    eprintln!("vicc: {}", e);
                }
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}
