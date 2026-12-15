//! tiffin-leanpq-bench: where the PQ Account's signing time goes, on the device. Development only: it signs
//! with a fixed test key (seed 09 * 32), without a touch, and is never in an index.
//!
//! Frames (app id `io.github.0xakuti.tiffin.leanpq.bench`): op u8 and data in, status u8 and data out.
//!
//! | Op | Data | Answer |
//! | --- | --- | --- |
//! | 1 start | kind u8, count u16le, batch u16le | nothing: started (4: busy) |
//! | 2 result | | done u8, then u32le values (see `micro` and `profile`) |
//!
//! Kinds: 0, the Keccak service and the CPU by batch size; 1, `count` signatures timed phase by phase, in
//! batches of `batch` states (128 in the app; plus 1000: without chains of hashes). The kept height is the
//! build's (`LEANPQ_KEPT_HEIGHT`).

use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use tiffin_leanpq_core::bench::{self, PHASES};
use tiffin_leanpq_core::{Keccak, MESSAGE_LEN, SIG_LEN, Scratch, SecretKey, State, f1600, keccak256, verify};

const OP_START: u8 = 1;
const OP_RESULT: u8 = 2;
const OK: u8 = 0;
const BAD_INPUT: u8 = 1;
const BUSY: u8 = 4;
const STATES: usize = 512;
const STACK: usize = 128 * 1024;

static BASE: OnceLock<Instant> = OnceLock::new();
fn now_us() -> u32 { BASE.get_or_init(Instant::now).elapsed().as_micros() as u32 }

static PHASE: AtomicU8 = AtomicU8::new(bench::END);
static SINCE: AtomicU32 = AtomicU32::new(0);
static TIME: [AtomicU32; PHASES] = [const { AtomicU32::new(0) }; PHASES];
static PERMS: [AtomicU32; PHASES] = [const { AtomicU32::new(0) }; PHASES];
static CALLS: [AtomicU32; PHASES] = [const { AtomicU32::new(0) }; PHASES];
static CPU: [AtomicU32; PHASES] = [const { AtomicU32::new(0) }; PHASES];

fn mark(phase: u8) {
    let now = now_us();
    let was = PHASE.swap(phase, Ordering::Relaxed) as usize;
    TIME[was].fetch_add(now.wrapping_sub(SINCE.swap(now, Ordering::Relaxed)), Ordering::Relaxed);
}

fn reset() {
    for a in TIME.iter().chain(&PERMS).chain(&CALLS).chain(&CPU) {
        a.store(0, Ordering::Relaxed);
    }
}

/// The Keccak service as the app uses it, counting what each phase hands it.
struct Chip {
    k: tiffin_app::Keccak,
    batch: usize,
    /// Chains of 20-byte nodes on the service.
    chains: bool,
}

impl Keccak for Chip {
    fn states(&mut self) -> &mut [State] {
        let b = self.batch;
        &mut self.k.states()[..b]
    }

    fn permute(&mut self, n: usize, lanes: usize) {
        let p = PHASE.load(Ordering::Relaxed) as usize;
        PERMS[p].fetch_add(n as u32, Ordering::Relaxed);
        CALLS[p].fetch_add(1, Ordering::Relaxed);
        if n < 4 || !self.k.permute(n, lanes) {
            CPU[p].fetch_add(n as u32, Ordering::Relaxed);
            for s in &mut self.k.states()[..n] {
                f1600(s);
            }
        }
    }

    fn chains(&self) -> bool { self.chains }

    fn run20(&mut self, n: usize, steps: usize) {
        let p = PHASE.load(Ordering::Relaxed) as usize;
        PERMS[p].fetch_add((n * steps) as u32, Ordering::Relaxed);
        CALLS[p].fetch_add(1, Ordering::Relaxed);
        if !self.k.run20(n, steps) {
            CPU[p].fetch_add((n * steps) as u32, Ordering::Relaxed);
            tiffin_leanpq_core::run20(self.k.states().as_flattened_mut(), n, steps);
        }
    }
}

/// CPU ns a permutation; then per batch size and output lanes: n, lanes, ns a call; then per chain job size
/// and steps: n, steps, ns a call (0: no chains in this firmware).
fn micro(k: &mut tiffin_app::Keccak) -> Vec<u32> {
    let mut out = Vec::new();
    let mut s = [0u64; 25];
    let t = Instant::now();
    for _ in 0..1000 {
        f1600(&mut s);
    }
    out.push((t.elapsed().as_nanos() / 1000) as u32);
    k.permute(128, 25); // the first call checks the hardware
    for n in [4, 8, 16, 17, 32, 40, 64, 80, 128, 256, 512] {
        for lanes in [3, 25] {
            let reps = (16384 / n).max(8);
            let t = Instant::now();
            for _ in 0..reps {
                k.permute(n, lanes);
            }
            out.extend([n as u32, lanes as u32, (t.elapsed().as_nanos() / reps as u128) as u32]);
        }
    }
    for n in [128, 256, 512, 1024] {
        for steps in [1, 4] {
            let reps = (16384 / (n * steps)).max(4);
            let t = Instant::now();
            let mut ok = true;
            for _ in 0..reps {
                ok &= k.run(n, steps);
            }
            let ns = if ok { (t.elapsed().as_nanos() / reps as u128) as u32 } else { 0 };
            out.extend([n as u32, steps as u32, ns]);
        }
    }
    out.push(u32::MAX);
    for n in [128, 256, 512] {
        for steps in [1, 4] {
            let reps = (16384 / (n * steps)).max(4);
            let t = Instant::now();
            let mut ok = true;
            for _ in 0..reps {
                ok &= k.run20(n, steps);
            }
            let ns = if ok { (t.elapsed().as_nanos() / reps as u128) as u32 } else { 0 };
            out.extend([n as u32, steps as u32, ns]);
        }
    }
    // FORS secrets, at best: 17 sponges squeezed 151 times side by side on the service, and on the CPU
    out.push(u32::MAX);
    let t = Instant::now();
    for _ in 0..151 {
        k.permute(17, 25);
    }
    out.push(t.elapsed().as_micros() as u32);
    let mut s = [[0u64; 25]; 17];
    let t = Instant::now();
    for _ in 0..151 {
        for x in &mut s {
            f1600(x);
        }
    }
    out.push(t.elapsed().as_micros() as u32);
    k.states().as_flattened_mut().fill(0);
    out
}

/// Key ms, kept height, batch, signatures, then each one's ms, then per phase: us, permutations handed to the
/// service, calls, permutations done on the CPU instead. Failed signatures: ms 0.
fn profile(chip: &mut Chip, key: &mut Option<SecretKey>, scratch: &mut Scratch, count: usize) -> Vec<u32> {
    bench::set_mark(mark);
    let mut key_ms = 0;
    if key.is_none() {
        let t = Instant::now();
        *key = SecretKey::generate(&[9; 32], chip, scratch, &mut |_| true);
        key_ms = t.elapsed().as_millis() as u32;
    }
    let Some(key) = key else { return vec![0] };
    reset();
    let mut out = vec![key_ms, tiffin_leanpq_core::bench::KEPT_HEIGHT as u32, chip.batch as u32, count as u32];
    let mut sig = Box::new([0u8; SIG_LEN]);
    for i in 0..count {
        let mut msg = [0u8; MESSAGE_LEN];
        msg[..32].copy_from_slice(&keccak256(&[b"bench", &(i as u32).to_le_bytes()]));
        let t = Instant::now();
        let done = key.sign(&msg, &mut sig, chip, scratch, &mut |_| true);
        let ms = t.elapsed().as_millis() as u32;
        mark(bench::END);
        out.push(if done.is_some() && verify(&key.public(), &msg, &sig) { ms } else { 0 });
    }
    for p in 0..PHASES {
        for a in [&TIME[p], &PERMS[p], &CALLS[p], &CPU[p]] {
            out.push(a.load(Ordering::Relaxed));
        }
    }
    out
}

struct Job {
    kind: u8,
    count: usize,
    batch: usize,
}

static RESULT: Mutex<Option<Vec<u32>>> = Mutex::new(None);
static RUNNING: AtomicU8 = AtomicU8::new(0);

fn worker(jobs: Receiver<Job>) {
    let Ok(k) = tiffin_app::Keccak::new(STATES) else { return log::error!("not enough RAM") };
    let mut chip = Chip { k, batch: 128, chains: true };
    let mut scratch = Scratch::new();
    let mut key = None;
    while let Ok(job) = jobs.recv() {
        let out = match job.kind {
            0 => micro(&mut chip.k),
            _ => {
                // a batch of 1000 on: without chains
                chip.chains = job.batch < 1000;
                chip.batch = (job.batch % 1000).clamp(4, STATES);
                profile(&mut chip, &mut key, &mut scratch, job.count)
            }
        };
        *RESULT.lock().unwrap() = Some(out);
        RUNNING.store(0, Ordering::Relaxed);
    }
}

fn handle(jobs: &Sender<Job>, req: &[u8]) -> Vec<u8> {
    match req {
        [OP_START, kind, c0, c1, b0, b1] => {
            if RUNNING.swap(1, Ordering::Relaxed) != 0 {
                return vec![BUSY];
            }
            *RESULT.lock().unwrap() = None;
            let job = Job {
                kind: *kind,
                count: u16::from_le_bytes([*c0, *c1]) as usize,
                batch: u16::from_le_bytes([*b0, *b1]) as usize,
            };
            match jobs.send(job) {
                Ok(()) => vec![OK],
                Err(_) => vec![BUSY],
            }
        }
        [OP_RESULT] => match &*RESULT.lock().unwrap() {
            Some(v) => [&[OK, 1][..], &v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>()].concat(),
            None => vec![OK, 0],
        },
        _ => vec![BAD_INPUT],
    }
}

fn main() -> ! {
    let app = tiffin_app::init();
    let (jobs, queue) = channel();
    std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || worker(queue))
        .map_err(|e| log::error!("no worker thread: {:?}", e))
        .ok();
    app.serve(move |_, req| handle(&jobs, req))
}
