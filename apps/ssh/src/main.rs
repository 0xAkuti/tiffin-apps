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
//! | 3 PQ key (1.3) | - | `ssh-mldsa44-ed25519` public key (1344), this app's identity (32) |
//! | 4 PQ sign (1.3) | data (1-1900 bytes) | after a touch: how it was approved u8, seconds left u16le, the first 1242 bytes of the 2484-byte signature |
//! | 5 PQ rest (1.3) | the first 32 bytes of that signature | the other 1242 bytes (once) |
//!
//! Status: 0 ok, 1 bad request, 2 no touch (timed out), 3 key service refused, 4 busy (another
//! app is waiting for a touch), 5 refused on the device (a touch of PC1).
//!
//! The post-quantum key (`ssh-mldsa44-ed25519`, ML-DSA-44 + Ed25519, libs/tiffin-ssh-pq) has two
//! seeds of its own from the same agreement, so it is a key apart from the Ed25519 one. Its
//! signature doesn't fit in one frame (2048 bytes), so it comes in two parts. ML-DSA signs with
//! randomness from the key service (hedged). The key (about 4 KB) is made from its seeds the first
//! time it is needed and kept; making it and signing run in a thread with a stack of their own.
//!
//! A hold of the touch pad instead of a tap opens a 5-minute window in which signatures need
//! no touch (a rebase that signs 30 commits); `tiffin lock` or a touch of PC1 while nothing waits
//! ends it.

use std::sync::OnceLock;

use ed25519_dalek::{Signer, SigningKey};
use tiffin_app::{App, Approval, HidError};
use tiffin_ssh_pq::mldsa::Cpu;
use tiffin_ssh_pq::SIG_LEN;
use zeroize::Zeroizing;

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
const PQ_MLDSA_INFO: &[u8] = b"tiffin.ssh.mldsa44-ed25519.mldsa.v1";
const PQ_ED25519_INFO: &[u8] = b"tiffin.ssh.mldsa44-ed25519.ed25519.v1";
/// A post-quantum signature in two replies.
const PART: usize = SIG_LEN / 2;

/// A 32-byte seed: HKDF-SHA256 of the key service's agreement for purpose `ssh`, with `info`.
fn seed(app: &App, info: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let shared = app.x25519_agree(PURPOSE, &SEED_POINT).map_err(|e| log::warn!("no key from the key service: {:?}", e)).ok()?;
    let mut seed = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, &shared[..]).expand(info, &mut seed[..]).expect("32 bytes");
    Some(seed)
}

fn key(app: &App) -> Option<&'static SigningKey> {
    static KEY: OnceLock<SigningKey> = OnceLock::new();
    if let Some(k) = KEY.get() {
        return Some(k);
    }
    let k = SigningKey::from_bytes(&*seed(app, SEED_INFO)?);
    Some(KEY.get_or_init(|| k))
}

/// The post-quantum key's seeds.
fn pq_seeds(app: &App) -> Option<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)> {
    Some((seed(app, PQ_MLDSA_INFO)?, seed(app, PQ_ED25519_INFO)?))
}

/// Stack for the post-quantum work: making the key and signing take about 56 KiB of stack on
/// x86-64, more than the main thread may have left. Only the pages used count against the app's
/// RAM, and the thread ends after each use. An overflow isn't caught cleanly (it crashes the app
/// without a message), so keep room.
const PQ_STACK: usize = 128 * 1024;

/// Runs `f` in a thread of its own, with [`PQ_STACK`].
fn on_pq_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    match std::thread::Builder::new().stack_size(PQ_STACK).spawn(f).map(|w| w.join()) {
        Ok(Ok(t)) => Some(t),
        Ok(Err(_)) => {
            log::error!("the post-quantum thread failed");
            None
        }
        Err(e) => {
            log::error!("no thread for the post-quantum key: {:?}", e);
            None
        }
    }
}

/// The post-quantum key (about 4 KB), made from its seeds the first time it is needed.
fn pq_key(app: &App) -> Option<&'static tiffin_ssh_pq::Key> {
    static KEY: OnceLock<Box<tiffin_ssh_pq::Key>> = OnceLock::new();
    if let Some(k) = KEY.get() {
        return Some(k);
    }
    let seeds = pq_seeds(app)?;
    let t = std::time::Instant::now();
    let k = on_pq_thread(move || Box::new(tiffin_ssh_pq::Key::from_seeds(&seeds.0, &seeds.1, &mut Cpu)))?;
    log::info!("post-quantum key made in {} ms", t.elapsed().as_millis());
    Some(KEY.get_or_init(|| k))
}

/// Waits for a touch (or the open window): how it was approved and the seconds left, or the
/// status to answer.
fn approve(app: &App) -> Result<(u8, u16), u8> {
    match app.wait_for_touch_or_window(TOUCH_MS) {
        Ok(a) => {
            let (how, ms) = match a {
                Approval::Touch => (0u8, 0),
                Approval::Opened { ms_left } => (1, ms_left),
                Approval::Window { ms_left } => (2, ms_left),
            };
            Ok((how, (ms / 1000).min(u16::MAX as u32) as u16))
        }
        Err(HidError::Busy) => Err(BUSY),
        Err(HidError::Refused) => Err(REFUSED),
        Err(e) => {
            log::info!("no touch for a signature: {:?}", e);
            Err(NO_TOUCH)
        }
    }
}

/// The app's state between requests: the second half of the last post-quantum signature.
#[derive(Default)]
struct Ssh {
    pq_sig: Option<Box<[u8; SIG_LEN]>>,
}

impl Ssh {
    fn handle(&mut self, app: &App, request: &[u8]) -> Vec<u8> {
        let Some((&op, data)) = request.split_first() else { return vec![BAD_REQUEST] };
        match op {
            1 | 3 if data.is_empty() => {
                let id = match app.identity() {
                    Ok(id) if id.verified() => id.identity,
                    _ => return vec![NO_KEY],
                };
                let public = if op == 1 {
                    key(app).map(|k| k.verifying_key().as_bytes().to_vec())
                } else {
                    pq_key(app).map(|k| k.public().to_vec())
                };
                match public {
                    Some(p) => [&[OK][..], &p, &id].concat(),
                    None => vec![NO_KEY],
                }
            }
            2 if !data.is_empty() && data.len() <= MAX_DATA => {
                let Some(k) = key(app) else { return vec![NO_KEY] };
                match approve(app) {
                    Ok((how, secs)) => [&[OK][..], &k.sign(data).to_bytes()[..], &[how], &secs.to_le_bytes()].concat(),
                    Err(status) => vec![status],
                }
            }
            4 if !data.is_empty() && data.len() <= MAX_DATA => {
                self.pq_sig = None;
                let Some(k) = pq_key(app) else { return vec![NO_KEY] };
                let (how, secs) = match approve(app) {
                    Ok(a) => a,
                    Err(status) => return vec![status],
                };
                let rnd = app.random().unwrap_or_else(|e| {
                    log::warn!("no randomness ({:?}): a deterministic ML-DSA signature", e);
                    [0; 32]
                });
                let data = data.to_vec();
                let t = std::time::Instant::now();
                let Some((sig, attempts)) = on_pq_thread(move || {
                    let mut sig = Box::new([0u8; SIG_LEN]);
                    let attempts = k.sign(&data, &rnd, &mut Cpu, &mut sig);
                    (sig, attempts)
                }) else {
                    return vec![NO_KEY];
                };
                log::info!("post-quantum signature in {} ms ({} attempts)", t.elapsed().as_millis(), attempts);

                let reply = [&[OK, how][..], &secs.to_le_bytes(), &sig[..PART]].concat();
                self.pq_sig = Some(sig);
                reply
            }
            5 if data.len() == 32 => match self.pq_sig.take() {
                Some(sig) if sig[..32] == *data => [&[OK][..], &sig[PART..]].concat(),
                other => {
                    self.pq_sig = other;
                    vec![BAD_REQUEST]
                }
            },
            _ => vec![BAD_REQUEST],
        }
    }
}

fn main() -> ! {
    let app = tiffin_app::init();
    std::panic::set_hook(Box::new(|info| log::error!("panic: {}", info)));
    let mut ssh = Ssh::default();
    app.serve(|app, request| ssh.handle(app, request))
}
