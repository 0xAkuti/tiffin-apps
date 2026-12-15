//! tiffin-leanpq: a post-quantum key for an Ethereum smart account (Tiffin docs, apps/pq-account).
//!
//! The key is a leanSPHINCS one as ethereum/lean-sphincs specifies it (`tiffin-leanpq-core`), for an account
//! that checks it with that repository's EVM verifier. Its seed is derived from the key service's X25519
//! key for purpose `leanpq` (an agreement with a fixed point, then Keccak-256), so it is this app's on this
//! device only and the recovery words bring it back. That X25519 public key is never asked for.
//!
//! A signature is about 95,000 Keccak permutations. A worker thread does it, starting when the request
//! comes, while the owner is asked for a touch; the computer polls and reads the signature in parts.
//! Without a touch the work is dropped and nothing is handed out. The hashing is done hundreds at a time
//! by the device's Keccak service, where the firmware has one. Making the key takes about seven times as
//! long, once: the worker does it when the app first starts and keeps the (public) top of the key's tree
//! in the app's data.
//!
//! A key may sign at most 130,687 times (`LIMIT`, every request counted). The count is kept in app data,
//! written before each request goes on.
//!
//! Frames (USB router, app id `io.github.0xakuti.tiffin.leanpq`): op u8 and data in, status u8 and data out.
//!
//! | Op | Data | Answer |
//! | --- | --- | --- |
//! | 1 status | | stage u8, work done and in all u32le, ms the last job took u32le, public key (40; zeros until made), signatures used and allowed u32le |
//! | 2 sign | message (40) | nothing: approved with a touch; poll 1, then read it with 3 |
//! | 3 read | message (40), part u8 (0-3) | 1693 bytes of the signature |

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use tiffin_app::{App, HidError};
use tiffin_leanpq_core::{
    CACHE_LEN, KEYGEN_WORK, Keccak, LIMIT, MESSAGE_LEN, PUBLIC_LEN, SEED_LEN, SIG_LEN, SIGN_WORK, Scratch, SecretKey, State,
    f1600, keccak256, verify,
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
/// The key has made all the signatures it may, or the count can't be kept.
const USED_UP: u8 = 8;

// stages
const NO_SEED: u8 = 0;
const MAKING_KEY: u8 = 1;
const READY: u8 = 2;
const SIGNING: u8 = 3;
const SIGNED: u8 = 4;

/// How long a signature waits for a touch.
const TOUCH_MS: u32 = 30_000;
const WORKER_STACK: usize = 32 * 1024;
/// States of a batch.
const BATCH: usize = 128;
/// The signature is read in four parts.
const PART: usize = SIG_LEN / 4;
const _: () = assert!(PART * 4 == SIG_LEN);
/// The key's kept tree nodes in app data: records from this id on (1 to 7 held fewer before).
const CACHE_RECORD: u16 = 16;
const RECORD_LEN: usize = 432;
const CACHE_RECORDS: u16 = CACHE_LEN.div_ceil(RECORD_LEN) as u16;
/// The public key the kept nodes give.
const PUBLIC_RECORD: u16 = 8;
/// Signatures asked for, u32le.
const COUNT_RECORD: u16 = 9;

const PURPOSE: &str = "leanpq";
/// The point the seed's agreement is made with: SHA-256 of "tiffin.leanpq.seed-point.v1", top bit
/// cleared. Only the holder of the key service's `leanpq` key can compute that agreement.
const SEED_POINT: [u8; 32] = [
    0x7c, 0x2f, 0x24, 0x5f, 0x97, 0x2b, 0x6c, 0xcb, 0xe3, 0x8c, 0xc3, 0x9c, 0x16, 0x9d, 0xdf, 0xdc, 0x86, 0xd0,
    0xe6, 0x5c, 0xf0, 0x34, 0x0f, 0x06, 0xa2, 0x74, 0x3a, 0x26, 0x2e, 0xe1, 0xb4, 0x3b,
];

type Msg = [u8; MESSAGE_LEN];

struct Job {
    msg: Msg,
    approved: bool,
    sig: Option<Box<[u8; SIG_LEN]>>,
}

struct Shared {
    stage: u8,
    /// Zeros until made.
    public: [u8; PUBLIC_LEN],
    ms: u32,
    job: Option<Job>,
    /// Signatures asked for, as kept in app data.
    used: u32,
}

static STATE: Mutex<Shared> =
    Mutex::new(Shared { stage: NO_SEED, public: [0; PUBLIC_LEN], ms: 0, job: None, used: 0 });

/// A signature for the worker to make.
struct Work {
    id: u32,
    msg: Msg,
}

/// Keccak permutations done on the job at hand.
static DONE: AtomicU32 = AtomicU32::new(0);
/// The current job; the worker drops one that isn't it any more. Changes only with `STATE` locked.
static JOB: AtomicU32 = AtomicU32::new(0);

fn state() -> MutexGuard<'static, Shared> { STATE.lock().unwrap_or_else(|e| e.into_inner()) }

/// The device's Keccak service; without it, this app's share of the CPU.
struct Chip(tiffin_app::Keccak);

impl Keccak for Chip {
    fn states(&mut self) -> &mut [State] { self.0.states() }

    fn permute(&mut self, n: usize, lanes: usize) {
        // a few aren't worth the call
        if n < 4 || !self.0.permute(n, lanes) {
            for s in &mut self.0.states()[..n] {
                f1600(s);
            }
        }
    }

    fn chains(&self) -> bool { true }

    fn run20(&mut self, n: usize, steps: usize) {
        // firmware before 2026.12.15.1 hasn't these
        if !self.0.run20(n, steps) {
            tiffin_leanpq_core::run20(self.0.states().as_flattened_mut(), n, steps);
        }
    }
}

fn seed(app: &App) -> Option<Zeroizing<[u8; SEED_LEN]>> {
    let shared = app
        .x25519_agree(PURPOSE, &SEED_POINT)
        .map_err(|e| log::warn!("no seed from the key service: {:?}", e))
        .ok()?;
    Some(Zeroizing::new(keccak256(&[b"tiffin.leanpq.seed.v1", &shared[..]])))
}

fn read_cache(app: &App) -> Option<Box<[u8; CACHE_LEN]>> {
    let mut cache = Box::new([0u8; CACHE_LEN]);
    for (i, part) in cache.chunks_mut(RECORD_LEN).enumerate() {
        let r = app.data_read(CACHE_RECORD + i as u16).ok()??;
        if r.len() != part.len() {
            return None;
        }
        part.copy_from_slice(&r);
    }
    Some(cache)
}

fn write_cache(app: &App, key: &SecretKey) {
    let written = key
        .cache()
        .chunks(RECORD_LEN)
        .enumerate()
        .try_for_each(|(i, part)| app.data_write(CACHE_RECORD + i as u16, part))
        .and_then(|_| app.data_write(PUBLIC_RECORD, &key.public()));
    if let Err(e) = written {
        log::warn!("the key's tree isn't kept, it is made again at the next start: {:?}", e);
    }
    // records an older version kept
    let ours = |id| id == PUBLIC_RECORD || id == COUNT_RECORD || (CACHE_RECORD..CACHE_RECORD + CACHE_RECORDS).contains(&id);
    for id in app.data_list().unwrap_or_default().into_iter().filter(|&id| !ours(id)) {
        app.data_delete(id).ok();
    }
}

/// The key from its kept nodes, if they give the public key kept with them.
fn kept_key(app: &App, seed: &[u8; SEED_LEN], chip: &mut Chip) -> Option<SecretKey> {
    let cache = read_cache(app)?;
    let public = app.data_read(PUBLIC_RECORD).ok()??;
    let key = SecretKey::from_cache(seed, &cache, chip);
    if key.public()[..] != public[..] {
        log::error!("the kept tree isn't this key's");
        return None;
    }
    Some(key)
}

#[inline(never)]
fn make_key(app: &App, seed: &[u8; SEED_LEN], chip: &mut Chip, scratch: &mut Scratch) -> Option<SecretKey> {
    DONE.store(0, Ordering::Relaxed);
    state().stage = MAKING_KEY;
    let start = Instant::now();
    let key = SecretKey::generate(seed, chip, scratch, &mut |n| {
        DONE.fetch_add(n, Ordering::Relaxed);
        true
    })?;
    let ms = start.elapsed().as_millis() as u32;
    log::info!("key made in {} ms", ms);
    state().ms = ms;
    write_cache(app, &key);
    Some(key)
}

/// The count of signatures, as kept.
fn read_count(app: &App) -> u32 {
    match app.data_read(COUNT_RECORD) {
        Ok(Some(r)) if r.len() == 4 => u32::from_le_bytes(r[..4].try_into().unwrap()),
        _ => 0,
    }
}

fn worker(app: &'static App, jobs: Receiver<Work>) {
    let Some(seed) = seed(app) else { return };
    let Ok(chip) = tiffin_app::Keccak::new(BATCH) else { return log::error!("not enough RAM") };
    let mut chip = Chip(chip);
    // all the work's memory at once, so the heap doesn't grow while it works
    let mut scratch = Scratch::new();
    let mut key = match kept_key(app, &seed, &mut chip) {
        Some(k) => k,
        None => match make_key(app, &seed, &mut chip, &mut scratch) {
            Some(k) => k,
            None => return,
        },
    };
    let used = read_count(app);
    let show = |key: &SecretKey| {
        let mut s = state();
        s.public = key.public();
        s
    };
    {
        let mut s = show(&key);
        s.used = used;
        s.stage = READY;
    }
    while let Ok(Work { id, msg }) = jobs.recv() {
        let start = Instant::now();
        let mut sig = Box::new([0u8; SIG_LEN]);
        let wanted = || JOB.load(Ordering::Relaxed) == id;
        let mut progress = |n| {
            DONE.fetch_add(n, Ordering::Relaxed);
            wanted()
        };
        let done = key.sign(&msg, &mut sig, &mut chip, &mut scratch, &mut progress);
        if !wanted() {
            continue;
        }
        let good = done.is_some() && verify(&key.public(), &msg, &sig);
        if !good {
            // the kept nodes aren't this key's, or a fault: make it again
            log::error!("the signature doesn't check out, making the key again");
            if let Some(k) = make_key(app, &seed, &mut chip, &mut scratch) {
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

/// The worker is done with a key: the stage the job at hand is at, if there is one.
fn idle(s: &mut Shared) {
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

/// Counts a signature in app data, before anything is signed. `false`: the key may sign no more, or the
/// count couldn't be kept.
fn count(app: &App, s: &mut Shared) -> bool {
    if s.used >= LIMIT {
        return false;
    }
    let used = s.used + 1;
    if let Err(e) = app.data_write(COUNT_RECORD, &used.to_le_bytes()) {
        log::error!("the count of signatures can't be kept: {:?}", e);
        return false;
    }
    s.used = used;
    true
}

fn sign(app: &App, jobs: &Sender<Work>, msg: Msg) -> u8 {
    {
        let mut s = state();
        match s.stage {
            NO_SEED => return NO_KEY,
            MAKING_KEY => return WORKING,
            _ => {}
        }
        if !count(app, &mut s) {
            return USED_UP;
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
    [
        &[OK, s.stage][..],
        &done.to_le_bytes(),
        &total.to_le_bytes(),
        &s.ms.to_le_bytes(),
        &s.public,
        &s.used.to_le_bytes(),
        &LIMIT.to_le_bytes(),
    ]
    .concat()
}

fn handle(app: &App, jobs: &Sender<Work>, req: &[u8]) -> Vec<u8> {
    let Some((&op, data)) = req.split_first() else { return vec![BAD_INPUT] };
    match op {
        OP_STATUS if data.is_empty() => status(),
        OP_SIGN if data.len() == MESSAGE_LEN => vec![sign(app, jobs, data.try_into().unwrap())],
        OP_READ if data.len() == MESSAGE_LEN + 1 => read(&data[..MESSAGE_LEN], data[MESSAGE_LEN]),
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
