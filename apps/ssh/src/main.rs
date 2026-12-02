//! tiffin-ssh: an Ed25519 SSH key held on the device (Tiffin `docs/ssh.md`).
//!
//! The key's 32-byte seed is derived from the key service's X25519 key for purpose `ssh` (an
//! agreement with a fixed point, then HKDF): it is this app's on this device only, the same at
//! every start, and the device's recovery words bring it back. The seed stays in this process.
//! Every signature waits for a touch of the Dabao, so a program on the computer can't sign
//! behind the owner's back. The computer side is `tiffin ssh-agent`, an ssh-agent that asks
//! this app.
//!
//! Frames (through the USB router, app id `io.github.0xakuti.tiffin.ssh`): request op u8 and data,
//! reply status u8 and data.
//!
//! | Op | Request | Reply on ok |
//! | --- | --- | --- |
//! | 1 key | - | Ed25519 public key (32), this app's identity (32) |
//! | 2 sign | data (1-1900 bytes) | Ed25519 signature (64), after a touch; then how it was approved u8 (0 a tap, 1 a hold that opened a touch window, 2 the open window) and the seconds left in the window u16le (1.2 and later) |
//!
//! Status: 0 ok, 1 bad request, 2 no touch (timed out), 3 key service refused, 4 busy (another
//! app is waiting for a touch), 5 refused on the device (a touch of PC1).
//!
//! A hold of the touch pad instead of a tap opens a 5-minute window in which signatures need
//! no touch (a rebase that signs 30 commits); `tiffin lock` or a touch of PC1 while nothing waits
//! ends it.

use std::sync::OnceLock;

use ed25519_dalek::{Signer, SigningKey};
use tiffin_app::{App, Approval, HidError};
use zeroize::Zeroize;

const OK: u8 = 0;
const BAD_REQUEST: u8 = 1;
const NO_TOUCH: u8 = 2;
const NO_KEY: u8 = 3;
const BUSY: u8 = 4;
const REFUSED: u8 = 5;
/// Longest data to sign (an SSH login signs ~150 bytes, an SSHSIG ~100).
const MAX_DATA: usize = 1900;
/// How long a signature waits for a touch.
const TOUCH_MS: u32 = 30_000;
const PURPOSE: &str = "ssh";
/// SHA-256 of "tiffin.ssh.seed-point.v1", top bit cleared: only the holder of the key service's
/// `ssh` key can compute the agreement with it.
const SEED_POINT: [u8; 32] = [0xbd, 0x51, 0xda, 0x20, 0x96, 0xe5, 0x18, 0xaf, 0x72, 0xb3, 0x9d, 0x06, 0x95, 0x67, 0x53, 0x65, 0x93, 0xec, 0x83, 0x42, 0x81, 0x3c, 0x01, 0xb0, 0x2f, 0x7d, 0x6c, 0xb5, 0x83, 0x5e, 0x11, 0x00];
const SEED_INFO: &[u8] = b"tiffin.ssh.ed25519.v1";

fn key(app: &App) -> Option<&'static SigningKey> {
    static KEY: OnceLock<SigningKey> = OnceLock::new();
    if let Some(k) = KEY.get() {
        return Some(k);
    }
    let shared = app.x25519_agree(PURPOSE, &SEED_POINT).map_err(|e| log::warn!("no key from the key service: {:?}", e)).ok()?;
    let mut seed = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, &shared[..]).expand(SEED_INFO, &mut seed).expect("32 bytes");
    drop(shared);
    let k = SigningKey::from_bytes(&seed);
    seed.zeroize();
    Some(KEY.get_or_init(|| k))
}

fn handle(app: &App, request: &[u8]) -> Vec<u8> {
    let Some((&op, data)) = request.split_first() else { return vec![BAD_REQUEST] };
    let Some(k) = key(app) else { return vec![NO_KEY] };
    match op {
        1 if data.is_empty() => match app.identity() {
            Ok(id) if id.verified() => [&[OK][..], k.verifying_key().as_bytes(), &id.identity].concat(),
            _ => vec![NO_KEY],
        },
        2 if !data.is_empty() && data.len() <= MAX_DATA => match app.wait_for_touch_or_window(TOUCH_MS) {
            Ok(a) => {
                let (how, ms) = match a {
                    Approval::Touch => (0u8, 0),
                    Approval::Opened { ms_left } => (1, ms_left),
                    Approval::Window { ms_left } => (2, ms_left),
                };
                let secs = (ms / 1000).min(u16::MAX as u32) as u16;
                [&[OK][..], &k.sign(data).to_bytes()[..], &[how], &secs.to_le_bytes()].concat()
            }
            Err(HidError::Busy) => vec![BUSY],
            Err(HidError::Refused) => vec![REFUSED],
            Err(e) => {
                log::info!("no touch for a signature: {:?}", e);
                vec![NO_TOUCH]
            }
        },
        _ => vec![BAD_REQUEST],
    }
}

fn main() -> ! {
    let app = tiffin_app::init();
    app.serve(handle)
}
