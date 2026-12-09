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
//! The hashing is done hundreds at a time by the device's Keccak service, where the firmware has one.
//! Making the key takes as long, once: the worker does it when the app first starts and keeps the
//! (public) top of the key's tree in the app's data.
//!
//! The worker uses its spare time to prepare signatures (`tiffin_leansphincs::Ahead`), half of it: the
//! CPU is also the other apps'. With none prepared it signs as EthLib does, byte for byte.
//!
//! Frames (USB router, app id `io.github.0xakuti.tiffin.ethpq`): op u8 and data in, status u8 and data out.
//!
//! | Op | Data | Answer |
//! | --- | --- | --- |
//! | 1 status | | stage u8, work done and in all u32le, ms the last job took u32le, public key (32; zeros until made) |
//! | 2 sign | message hash (32) | nothing: approved with a touch; poll 1, then read it with 3 |
//! | 3 read | message hash (32), part u8 (0-3) | 1935 bytes of the signature |

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tiffin_app::{App, HidError};
use tiffin_leansphincs::{
    Ahead, KEYGEN_WORK, PUBLIC_LEN, SEED_LEN, SIG_LEN, SIGN_WORK, SecretKey, TOP_CACHE_LEN, keccak, verify,
};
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
/// The longest pause while preparing signatures.
const PAUSE: Duration = Duration::from_millis(50);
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
    /// Zeros until made.
    public: [u8; PUBLIC_LEN],
    ms: u32,
    job: Option<Job>,
}

static STATE: Mutex<State> = Mutex::new(State { stage: NO_SEED, public: [0; PUBLIC_LEN], ms: 0, job: None });

/// A signature for the worker to make.
struct Work {
    id: u32,
    msg: [u8; 32],
}

/// Keccak permutations done on the job at hand.
static DONE: AtomicU32 = AtomicU32::new(0);
/// The current job; the worker drops one that isn't it any more. Changes only with `STATE` locked.
static JOB: AtomicU32 = AtomicU32::new(0);

fn state() -> MutexGuard<'static, State> { STATE.lock().unwrap_or_else(|e| e.into_inner()) }

/// The device's Keccak service; without it, this app's share of the CPU.
struct Chip(tiffin_app::Keccak);

impl keccak::Keccak for Chip {
    fn states(&mut self) -> &mut [keccak::State] { self.0.states() }

    fn permute(&mut self, n: usize, lanes: usize) {
        // a few aren't worth the call
        if n < 4 || !self.0.permute(n, lanes) {
            keccak::permute(&mut self.0.states()[..n], lanes);
        }
    }

    fn chains(&mut self) -> (&mut keccak::Head, &mut [keccak::Job]) { self.0.chains() }

    fn run(&mut self, n: usize, steps: usize) {
        if !self.0.run(n, steps) {
            let (head, jobs) = self.0.chains();
            keccak::run(head, &mut jobs[..n], steps);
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

#[inline(never)]
fn read_cache<const N: usize>(app: &App, first: u16) -> Option<Box<[u8; N]>> {
    let mut cache = Box::new([0u8; N]);
    for (i, part) in cache.chunks_mut(RECORD_LEN).enumerate() {
        let r = app.data_read(first + i as u16).ok()??;
        if r.len() != part.len() {
            return None;
        }
        part.copy_from_slice(&r);
    }
    Some(cache)
}

fn write_cache(app: &App, first: u16, cache: &[u8]) {
    for (i, part) in cache.chunks(RECORD_LEN).enumerate() {
        if let Err(e) = app.data_write(first + i as u16, part) {
            log::warn!("the key's trees aren't kept, they are made again at the next start: {:?}", e);
        }
    }
}

/// Runs `make` as the work at hand and says how long it took.
fn making<T>(make: impl FnOnce(&mut dyn FnMut(u32) -> bool) -> Option<T>) -> Option<T> {
    DONE.store(0, Ordering::Relaxed);
    state().stage = MAKING_KEY;
    let start = Instant::now();
    let key = make(&mut |n| {
        DONE.fetch_add(n, Ordering::Relaxed);
        true
    })?;
    let ms = start.elapsed().as_millis() as u32;
    log::info!("key made in {} ms", ms);
    state().ms = ms;
    Some(key)
}

#[inline(never)]
fn make_key(app: &App, seed: &[u8; SEED_LEN], chip: &mut Chip) -> Option<SecretKey> {
    let key = making(|p| SecretKey::generate(seed, chip, p))?;
    write_cache(app, CACHE_RECORD, &key.top_cache());
    Some(key)
}

/// Prepares a bit of a signature, unless there is a new job after `id`. `false` if it can't.
#[inline(never)]
fn prepare(app: &App, ahead: &mut Ahead, key: &SecretKey, chip: &mut Chip, id: u32) -> bool {
    let mut random = true;
    let mut last = Instant::now();
    let done = ahead.prepare(
        key,
        || {
            let r = app.random().ok();
            random = r.is_some();
            r
        },
        chip,
        &mut |_| {
            std::thread::sleep(last.elapsed().min(PAUSE));
            last = Instant::now();
            JOB.load(Ordering::Relaxed) == id
        },
    );
    if done.is_some() && ahead.is_full() {
        log::info!("{} signatures prepared", ahead.len());
    }
    random
}

fn worker(app: &'static App, jobs: Receiver<Work>) {
    let Some(seed) = seed(app) else { return };
    let Ok(chip) = tiffin_app::Keccak::new(keccak::BATCH) else { return log::error!("not enough RAM") };
    let mut chip = Chip(chip);
    let mut key = match read_cache::<TOP_CACHE_LEN>(app, CACHE_RECORD) {
        Some(c) => SecretKey::from_cache(&seed, &c),
        None => match make_key(app, &seed, &mut chip) {
            Some(k) => k,
            None => return,
        },
    };
    let show = |key: &SecretKey| {
        let mut s = state();
        s.public = key.public();
        s
    };
    show(&key).stage = READY;
    let mut ahead = Ahead::new();
    let mut preparing = true;
    loop {
        let work = if preparing && !ahead.is_full() {
            let (id, work) = {
                let _no_new_job = state();
                (JOB.load(Ordering::Relaxed), jobs.try_recv())
            };
            if let Err(TryRecvError::Empty) = work {
                preparing = prepare(app, &mut ahead, &key, &mut chip, id);
                continue;
            }
            work.ok()
        } else {
            jobs.recv().ok()
        };
        let Some(Work { id, msg }) = work else { return };
        let start = Instant::now();
        let mut sig = Box::new([0u8; SIG_LEN]);
        let wanted = || JOB.load(Ordering::Relaxed) == id;
        let mut progress = |n| {
            DONE.fetch_add(n, Ordering::Relaxed);
            wanted()
        };
        let done = match app.random() {
            Ok(r) => ahead.sign(&key, &msg, &r, &mut sig, &mut chip, &mut progress),
            Err(_) => key.sign(&msg, &mut sig, &mut chip, &mut progress),
        };
        if !wanted() {
            continue;
        }
        let good = done.is_some() && verify(&key.public(), &msg, &sig);
        if !good {
            // the cached trees aren't this key's: make it again
            log::error!("the signature doesn't check out, making the key again");
            ahead.clear();
            if let Some(k) = make_key(app, &seed, &mut chip) {
                key = k;
            }
        }
        let mut s = show(&key);
        // asked again now that no new request can come: this signature is for its own request only
        if !wanted() {
            if s.stage == MAKING_KEY {
                idle(&mut s);
            }
            continue;
        }
        s.ms = start.elapsed().as_millis() as u32;
        if good {
            log::info!("signed in {} ms, {} more prepared", s.ms, ahead.len());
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

/// The worker is done with a key: the stage the job at hand is at, if there is one.
fn idle(s: &mut State) {
    s.stage = match &s.job {
        Some(Job { sig: Some(_), .. }) => SIGNED,
        Some(_) => SIGNING,
        None => READY,
    };
}

/// Drops the job at hand.
fn drop_job() {
    let mut s = state();
    JOB.fetch_add(1, Ordering::Relaxed);
    s.job = None;
    s.stage = READY;
}

fn sign(app: &App, jobs: &Sender<Work>, msg: [u8; 32]) -> u8 {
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
        if jobs.send(Work { id, msg }).is_err() {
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

fn status() -> Vec<u8> {
    let s = state();
    let total = if s.stage == MAKING_KEY { KEYGEN_WORK } else { SIGN_WORK };
    let done = if s.stage == SIGNED { total } else { DONE.load(Ordering::Relaxed).min(total) };
    [&[OK, s.stage][..], &done.to_le_bytes(), &total.to_le_bytes(), &s.ms.to_le_bytes(), &s.public].concat()
}

fn handle(app: &App, jobs: &Sender<Work>, req: &[u8]) -> Vec<u8> {
    let Some((&op, data)) = req.split_first() else { return vec![BAD_INPUT] };
    match op {
        OP_STATUS if data.is_empty() => status(),
        OP_SIGN if data.len() == 32 => vec![sign(app, jobs, data.try_into().unwrap())],
        OP_READ if data.len() == 33 => read(&data[..32], data[32]),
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
