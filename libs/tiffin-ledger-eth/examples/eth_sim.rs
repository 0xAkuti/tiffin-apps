//! The eth app's protocol on a computer, for tests with Ledger's own client code (Tiffin
//! `tests/eth`): 64-byte reports in Ledger's HID framing, one hex line each, on stdin; the
//! reply's reports, one hex line each, on stdout.
//!
//!     eth_sim [SEED_HEX] [PRESENCE_FILE]
//!
//! SEED_HEX: the 64-byte BIP 39 seed (default: "abandon ... about"), of which the simulated key
//! service gives the app `m/44'/60'`, as the device's does. PRESENCE_FILE says
//! how the owner answers a touch request: `yes` (default) or `no`.

use std::io::{BufRead, Write};
use std::path::PathBuf;

use tiffin_ledger_eth::app::{Ask, Device, EthApp, BRANCH};
use tiffin_ledger_eth::bip32;
use tiffin_ledger_eth::hid;
use zeroize::Zeroizing;

const ABANDON: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }

struct Sim {
    seed: [u8; 64],
    presence: Option<PathBuf>,
}

impl Device for Sim {
    fn branch(&mut self) -> Option<Zeroizing<[u8; 64]>> {
        let (k, c) = bip32::node(&self.seed, &BRANCH)?;
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&k.to_bytes());
        out[32..].copy_from_slice(&c[..]);
        Some(out)
    }
    fn approve(&mut self, ask: Ask) -> bool {
        let say = self.presence.as_ref().and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default();
        eprintln!("sim: touch asked for {:?}: {}", ask, if say.trim() == "no" { "refused" } else { "approved" });
        say.trim() != "no"
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let seed = unhex(args.get(1).map_or(ABANDON, |s| s.as_str())).try_into().expect("a 64-byte seed");
    let mut dev = Sim { seed, presence: args.get(2).map(PathBuf::from) };
    let (mut app, mut frames) = (EthApp::new(), hid::Reassembler::new());
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let bytes = unhex(line.trim());
        let Ok(report) = <[u8; 64]>::try_from(bytes.as_slice()) else { continue };
        if let Some((channel, apdu)) = frames.push(&report) {
            for r in hid::reports(channel, &app.handle(&apdu, &mut dev)) {
                writeln!(out, "{}", r.iter().map(|b| format!("{:02x}", b)).collect::<String>()).unwrap();
            }
            out.flush().unwrap();
        }
    }
}
