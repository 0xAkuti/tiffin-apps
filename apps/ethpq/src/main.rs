//! tiffin-ethpq: a post-quantum key for an Ethereum smart account (Tiffin `docs/ethpq.md`).
//!
//! The key is a leanSPHINCS one (`tiffin-leansphincs`), the hash-based scheme EIP-8141 names, for
//! accounts such as ethlabs-org/PQAI-Accounts' `SimpleSphincsAccount`. Its seed is derived from
//! the key service's X25519 key for purpose `ethpq` (an agreement with a fixed point, then
//! Keccak-256), so it is this app's on this device only and the recovery words bring it back.
//! That X25519 public key is never asked for, so there is no elliptic-curve public key to break.
//!
//! A signature is about 250,000 Keccak permutations: seconds of work. A worker thread does it,
//! starting when the request comes, while the owner is asked for a touch; the computer polls and
//! reads the signature in parts. Without a touch the work is dropped and nothing is handed out.
//! The hashing is done a batch at a time by the device's Keccak service, where the firmware has one.
//! Making the key takes as long, once: the worker does it when the app first starts and keeps the
//! (public) top of the key's tree in the app's data.
//!
//! Frames (USB router, app id `io.github.0xakuti.tiffin.ethpq`): op u8 and data in, status u8 and data out.
//!
//! | Op | Data | Answer |
//! | --- | --- | --- |
//! | 1 status | | stage u8, work done and in all u32le, ms the last job took u32le, public key (32; zeros until made) |
//! | 2 sign | message hash (32) | nothing: approved with a touch; poll 1, then read it with 3 |
//! | 3 read | message hash (32), part u8 (0-3) | 1935 bytes of the signature |

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use tiffin_app::{App, HidError};
use tiffin_leansphincs::{KEYGEN_WORK, PUBLIC_LEN, SEED_LEN, SIG_LEN, SIGN_WORK, SecretKey, TOP_CACHE_LEN, keccak, verify};
use zeroize::Zeroizing;

const OP_STATUS: u8 = 1;
const OP_SIGN: u8 = 2;
const OP_READ: u8 = 3;

const OK: u8 = 0;
const BAD_INPUT: u8 = 1;
const NO_TOUCH: u8 = 2;
const NO_KEY: u8 = 3;
const BUSY: u8 = 4;
const REFUSED: u8 = 5;
const WORKING: u8 = 6;
const NOTHING: u8 = 7;

// stages
const NO_SEED: u8 = 0;
const MAKING_KEY: u8 = 1;
const READY: u8 = 2;
const SIGNING: u8 = 3;
const SIGNED: u8 = 4;

/// How long a signature waits for a touch.
const TOUCH_MS: u32 = 30_000;
const WORKER_STACK: usize = 32 * 1024;
/// The signature is read in four parts.
const PART: usize = SIG_LEN / 4;
/// The key's cached tree nodes in app data: records from this id on.
const CACHE_RECORD: u16 = 1;
const RECORD_LEN: usize = 432;

const PURPOSE: &str = "ethpq";
/// The point the seed's agreement is made with: SHA-256 of "tiffin.ethpq.seed-point.v1", top bit
/// cleared. Only the holder of the key service's `ethpq` key can compute that agreement.
const SEED_POINT: [u8; 32] = [
    0x96, 0x27, 0x8e, 0x3a, 0xaf, 0x26, 0x66, 0x2d, 0xd1, 0x26, 0x3c, 0xab, 0xe5, 0xbc, 0xf6, 0x74, 0xbb, 0xcf,
    0xee, 0x55, 0x5a, 0x1e, 0xc9, 0x80, 0xa4, 0x3a, 0x19, 0x9a, 0xdf, 0x08, 0x2f, 0x42,
];

struct Job {
    msg: [u8; 32],
    approved: bool,
    sig: Option<Box<[u8; SIG_LEN]>>,
}

struct State {
    stage: u8,
    public: [u8; PUBLIC_LEN],
    ms: u32,
    job: Option<Job>,
}

static STATE: Mutex<State> = Mutex::new(State { stage: NO_SEED, public: [0; PUBLIC_LEN], ms: 0, job: None });
/// Keccak permutations done on the job at hand.
static DONE: AtomicU32 = AtomicU32::new(0);
/// The current job; the worker drops one that isn't it any more.
static JOB: AtomicU32 = AtomicU32::new(0);

fn state() -> MutexGuard<'static, State> { STATE.lock().unwrap_or_else(|e| e.into_inner()) }

/// The device's Keccak service; without it, this app's share of the CPU.
struct Chip(tiffin_app::Keccak);

impl keccak::Keccak for Chip {
    fn states(&mut self) -> &mut [keccak::State] { self.0.states() }

    fn permute(&mut self, n: usize) {
        // a few aren't worth the call
        if n < 8 || !self.0.permute(n, 2) {
            keccak::permute(&mut self.0.states()[..n]);
        }
    }
}

fn seed(app: &App) -> Option<Zeroizing<[u8; SEED_LEN]>> {
    let shared = app
        .x25519_agree(PURPOSE, &SEED_POINT)
        .map_err(|e| log::warn!("no seed from the key service: {:?}", e))
        .ok()?;
    Some(Zeroizing::new(keccak::keccak256(&[b"tiffin.ethpq.seed.v1", &shared[..]])))
}

fn cached(app: &App, seed: &[u8; SEED_LEN]) -> Option<SecretKey> {
    let mut cache = [0u8; TOP_CACHE_LEN];
    for (i, part) in cache.chunks_mut(RECORD_LEN).enumerate() {
        let r = app.data_read(CACHE_RECORD + i as u16).ok()??;
        if r.len() != part.len() {
            return None;
        }
        part.copy_from_slice(&r);
    }
    Some(SecretKey::from_cache(seed, &cache))
}

fn make_key(app: &App, seed: &[u8; SEED_LEN], chip: &mut Chip) -> Option<SecretKey> {
    DONE.store(0, Ordering::Relaxed);
    state().stage = MAKING_KEY;
    let start = Instant::now();
    let key = SecretKey::generate(seed, chip, &mut |n| {
        DONE.fetch_add(n, Ordering::Relaxed);
        true
    })?;
    let ms = start.elapsed().as_millis() as u32;
    log::info!("key made in {} ms", ms);
    state().ms = ms;
    for (i, part) in key.top_cache().chunks(RECORD_LEN).enumerate() {
        if let Err(e) = app.data_write(CACHE_RECORD + i as u16, part) {
            log::warn!("the key's tree isn't kept, it is made again at the next start: {:?}", e);
        }
    }
    Some(key)
}

fn worker(app: &'static App, jobs: Receiver<(u32, [u8; 32])>) {
    let Some(seed) = seed(app) else { return };
    let Ok(chip) = tiffin_app::Keccak::new(keccak::BATCH) else { return log::error!("not enough RAM") };
    let mut chip = Chip(chip);
    let Some(mut key) = cached(app, &seed).or_else(|| make_key(app, &seed, &mut chip)) else { return };
    {
        let mut s = state();
        s.public = key.public();
        s.stage = READY;
    }
    while let Ok((id, msg)) = jobs.recv() {
        let start = Instant::now();
        let mut sig = Box::new([0u8; SIG_LEN]);
        let wanted = || JOB.load(Ordering::Relaxed) == id;
        let done = key.sign(&msg, &mut sig, &mut chip, &mut |n| {
            DONE.fetch_add(n, Ordering::Relaxed);
            wanted()
        });
        if !wanted() {
            continue;
        }
        let good = done.is_some() && verify(&key.public(), &msg, &sig);
        if !good {
            // the cached tree isn't this key's: make it again
            log::error!("the signature doesn't check out, making the key again");
            if let Some(k) = make_key(app, &seed, &mut chip) {
                key = k;
            }
        }
        let mut s = state();
        s.public = key.public();
        s.ms = start.elapsed().as_millis() as u32;
        if good {
            log::info!("signed in {} ms", s.ms);
            s.stage = SIGNED;
            if let Some(j) = &mut s.job {
                j.sig = Some(sig);
            }
        } else {
            s.stage = READY;
            s.job = None;
        }
    }
}

/// Drops the job at hand.
fn drop_job() {
    let mut s = state();
    JOB.fetch_add(1, Ordering::Relaxed);
    s.job = None;
    s.stage = READY;
}

fn sign(app: &App, jobs: &Sender<(u32, [u8; 32])>, msg: [u8; 32]) -> u8 {
    {
        let mut s = state();
        match s.stage {
            NO_SEED => return NO_KEY,
            MAKING_KEY => return WORKING,
            _ => {}
        }
        // a new request replaces the last one
        let id = JOB.fetch_add(1, Ordering::Relaxed) + 1;
        DONE.store(0, Ordering::Relaxed);
        s.job = Some(Job { msg, approved: false, sig: None });
        s.stage = SIGNING;
        if jobs.send((id, msg)).is_err() {
            s.job = None;
            s.stage = NO_SEED;
            return NO_KEY;
        }
    }
    log::info!("touch the Dabao to sign (touch PC1 to refuse)");
    let status = match app.wait_for_press(TOUCH_MS) {
        Ok(()) => OK,
        Err(HidError::Refused) => REFUSED,
        Err(HidError::Busy) => BUSY,
        Err(e) => {
            log::info!("no touch: {:?}", e);
            NO_TOUCH
        }
    };
    if status != OK {
        drop_job();
        return status;
    }
    match &mut state().job {
        Some(j) => {
            j.approved = true;
            OK
        }
        None => NOTHING,
    }
}

fn read(msg: &[u8], part: u8) -> Vec<u8> {
    let s = state();
    match &s.job {
        Some(j) if j.approved && j.msg == msg => match &j.sig {
            Some(sig) if part < 4 => [&[OK][..], &sig[part as usize * PART..][..PART]].concat(),
            Some(_) => vec![BAD_INPUT],
            None => vec![WORKING],
        },
        _ => vec![NOTHING],
    }
}

fn handle(app: &App, jobs: &Sender<(u32, [u8; 32])>, req: &[u8]) -> Vec<u8> {
    match req {
        [OP_STATUS] => {
            let s = state();
            let total = if s.stage == MAKING_KEY { KEYGEN_WORK } else { SIGN_WORK };
            let done = if s.stage == SIGNED { total } else { DONE.load(Ordering::Relaxed).min(total) };
            [&[OK, s.stage][..], &done.to_le_bytes(), &total.to_le_bytes(), &s.ms.to_le_bytes(), &s.public].concat()
        }
        [OP_SIGN, msg @ ..] if msg.len() == 32 => vec![sign(app, jobs, msg.try_into().unwrap())],
        [OP_READ, rest @ ..] if rest.len() == 33 => read(&rest[..32], rest[32]),
        _ => vec![BAD_INPUT],
    }
}

fn main() -> ! {
    let app: &'static App = Box::leak(Box::new(tiffin_app::init()));
    let (jobs, queue) = channel();
    std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(move || worker(app, queue))
        .map_err(|e| log::error!("no worker thread: {:?}", e))
        .ok();
    app.serve(move |app, req| handle(app, &jobs, req))
}
