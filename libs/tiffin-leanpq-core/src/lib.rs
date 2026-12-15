//! leanSPHINCS as ethereum/lean-sphincs specifies it (`formal/Scheme/Spec.lean` at commit b8baf1b; the
//! scheme is under audit and may change): the standard profile, byte for byte as its reference signer.
//!
//! FORS with 17 trees of height 10 under a hypertree of three layers (heights 5, 5 and 20, from the
//! bottom), WOTS+C with 40 chains of length 16 and target sum 375, hashes of 20 bytes: Keccak-256 for
//! the tweakable hashes, SHAKE256 for the secrets. Public key 40 bytes, message 40, signature 6,772.
//! The key keeps the first 2^10 leaves of the top tree (the standard profile): a signature grinds its
//! randomizer until it lands there, and the key may sign at most [`LIMIT`] times. Counting is the
//! caller's: this crate keeps no state.
//!
//! Made for a small device. Nearly every hash is done hundreds at a time ([`Keccak`]), so that hardware
//! can. Of the 2^10 kept leaves the key keeps only the 256 nodes above them at height 2 ([`CACHE_LEN`] bytes,
//! public); a signature makes the 4 leaves under its node again.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
pub use tiffin_leansphincs::keccak::State;
/// Keccak-f[1600] on the CPU.
pub use tiffin_leansphincs::keccak::f1600;
use tiffin_leansphincs::keccak::{LAST, RATE};
use zeroize::{Zeroize, Zeroizing};

/// Bytes of a hash value.
pub const N: usize = 20;
pub const SEED_LEN: usize = 32;
pub const PUBLIC_LEN: usize = 2 * N;
pub const MESSAGE_LEN: usize = 40;
pub const SIG_LEN: usize = N + FORS_LEN + layer_len(LAYERS[0]) + layer_len(LAYERS[1]) + layer_len(LAYERS[2]);
const _: () = assert!(SIG_LEN == 6772);
/// Signatures a key may make (requests, counting those that return none): 159 bits of security.
pub const LIMIT: u32 = 130_687;
/// The key's kept nodes, as [`SecretKey::cache`] writes them.
pub const CACHE_LEN: usize = KEPT_NODES * N;
/// Work (Keccak permutations, about) of making a key, and of a signature.
pub const KEYGEN_WORK: u32 = 628_748;
pub const SIGN_WORK: u32 = 96_000;

const K: usize = 17;
const A: usize = 10;
const V: usize = 40;
const W: u32 = 16;
const T: u32 = 375;
/// Heights of the layers, bottom first.
const LAYERS: [usize; 3] = [5, 5, 20];
/// The standard profile: the first 2^10 leaves of the top tree.
const PROFILE: usize = 10;
const KEPT_LEAVES: usize = 1 << PROFILE;
/// The key keeps the nodes above the kept leaves at this height.
#[cfg(not(feature = "bench"))]
const KEPT_HEIGHT: usize = 2;
#[cfg(feature = "bench")]
const KEPT_HEIGHT: usize = bench::KEPT_HEIGHT;
/// Leaves made at once when making the key: at least the kept nodes' share.
const KEYGEN_GROUP: usize = if 1 << KEPT_HEIGHT > 16 { 1 << KEPT_HEIGHT } else { 16 };
const KEPT_NODES: usize = KEPT_LEAVES >> KEPT_HEIGHT;
// a signature climbs them in the FORS scratch
const _: () = assert!(KEPT_NODES <= 1 << A);
const SURROGATES: usize = LAYERS[2] - PROFILE;
/// One-time keys made at once: a lower tree's.
const GROUP: usize = 1 << LAYERS[0];
const FORS_LEN: usize = K * (A + 1) * N;
const ATTEMPTS: u64 = 1 << 32;
const TAG: &[u8] = b"leanSPHINCS";
/// FIPS 205's framing of a message under the context "leanSPHINCS:160-v1".
const FRAME: &[u8; 20] = b"\x00\x12leanSPHINCS:160-v1";

const fn layer_len(height: usize) -> usize { 4 + V * N + height * N }

/// Where a signature's time goes, for apps/leanpq-bench: [`set_mark`](bench::set_mark) hears each phase as it
/// starts.
#[cfg(feature = "bench")]
pub mod bench {
    use core::sync::atomic::{AtomicUsize, Ordering};

    pub const RANDOMIZER: u8 = 0;
    pub const FORS_SECRETS: u8 = 1;
    pub const FORS_TREES: u8 = 2;
    pub const COUNTER: u8 = 3;
    /// The one-time keys of the two lower layers: secrets, chains, public keys.
    pub const LOW_SECRETS: u8 = 4;
    pub const LOW_CHAINS: u8 = 5;
    pub const LOW_PUBLIC: u8 = 6;
    pub const MERKLE: u8 = 7;
    /// The top layer's (the leaves under a kept node, made again).
    pub const TOP_SECRETS: u8 = 8;
    pub const TOP_CHAINS: u8 = 9;
    pub const TOP_PUBLIC: u8 = 10;
    pub const END: u8 = 11;
    pub const PHASES: usize = 12;

    const fn parse(s: &str) -> usize {
        let b = s.as_bytes();
        let mut i = 0;
        let mut n = 0;
        while i < b.len() {
            n = n * 10 + (b[i] - b'0') as usize;
            i += 1;
        }
        n
    }

    /// The kept height this build has (`LEANPQ_KEPT_HEIGHT`, 0 to 4; 2 is the app's).
    pub const KEPT_HEIGHT: usize = match option_env!("LEANPQ_KEPT_HEIGHT") {
        Some(s) => parse(s),
        None => 2,
    };
    const _: () = assert!(KEPT_HEIGHT <= 4);

    static MARK: AtomicUsize = AtomicUsize::new(0);

    pub fn set_mark(f: fn(u8)) { MARK.store(f as usize, Ordering::Relaxed) }

    pub(crate) fn mark(phase: u8) {
        let f = MARK.load(Ordering::Relaxed);
        if f != 0 {
            // safety: only ever a fn(u8), from set_mark
            unsafe { core::mem::transmute::<usize, fn(u8)>(f)(phase) }
        }
    }
}

#[cfg(feature = "bench")]
use bench::mark;
#[cfg(not(feature = "bench"))]
#[inline(always)]
fn mark(_: u8) {}

/// Phase numbers, as [`bench`] has them.
const P_RANDOMIZER: u8 = 0;
const P_FORS_SECRETS: u8 = 1;
const P_FORS_TREES: u8 = 2;
const P_COUNTER: u8 = 3;
const P_LOW: u8 = 4;
const P_MERKLE: u8 = 7;
const P_TOP: u8 = 8;
const P_END: u8 = 11;

// address types
const CHAIN: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;
const WOTS_PRF: u8 = 5;
const FORS_PRF: u8 = 6;
const ENCODING: u8 = 7;
const SURROGATE: u8 = 8;
const KEYS: u8 = 9;

// sponge padding
const KECCAK: u8 = 0x01;
const SHAKE: u8 = 0x1f;
/// Bytes absorbed per permutation.
const BLOCK: usize = RATE * 8;

type Node = [u8; N];

/// FIPS 205's compressed address (22 bytes): layer, tree (8 bytes), type, key pair and two words, big-endian.
#[derive(Clone, Copy)]
struct Adrs {
    layer: u8,
    tree: u64,
    kind: u8,
    pair: u32,
    w2: u32,
    w3: u32,
}

impl Adrs {
    const fn new(layer: usize, tree: u64, kind: u8, pair: u32) -> Self {
        Adrs { layer: layer as u8, tree, kind, pair, w2: 0, w3: 0 }
    }

    const fn at(self, w2: u32, w3: u32) -> Self { Adrs { w2, w3, ..self } }

    fn bytes(&self) -> [u8; 22] {
        let mut b = [0u8; 22];
        b[0] = self.layer;
        b[1..9].copy_from_slice(&self.tree.to_be_bytes());
        b[9] = self.kind;
        b[10..14].copy_from_slice(&self.pair.to_be_bytes());
        b[14..18].copy_from_slice(&self.w2.to_be_bytes());
        b[18..22].copy_from_slice(&self.w3.to_be_bytes());
        b
    }
}

/// Writes `parts` one after the other from the start of `b`.
fn put(b: &mut [u8], parts: &[&[u8]]) {
    let mut at = 0;
    for p in parts {
        b[at..at + p.len()].copy_from_slice(p);
        at += p.len();
    }
    debug_assert_eq!(at, b.len());
}

fn store(s: &State, out: &mut [u8]) {
    for (l, o) in s.iter().zip(out.chunks_mut(8)) {
        o.copy_from_slice(&l.to_le_bytes()[..o.len()]);
    }
}

/// A sponge on the CPU: Keccak-256 or SHAKE256 by `suffix`, squeezed into `out`.
fn sponge(parts: &[&[u8]], suffix: u8, out: &mut [u8]) {
    let mut a = [0u64; 25];
    let mut n = 0;
    for &b in parts.iter().flat_map(|p| p.iter()) {
        a[n / 8] ^= (b as u64) << (8 * (n % 8));
        n += 1;
        if n == BLOCK {
            f1600(&mut a);
            n = 0;
        }
    }
    a[n / 8] ^= (suffix as u64) << (8 * (n % 8));
    a[RATE - 1] ^= LAST;
    for chunk in out.chunks_mut(BLOCK) {
        f1600(&mut a);
        store(&a, chunk);
    }
    a.zeroize();
}

/// Keccak-256 (the EVM's) of `parts`, one after the other.
pub fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    sponge(parts, KECCAK, &mut out);
    out
}

fn shake256(parts: &[&[u8]], out: &mut [u8]) { sponge(parts, SHAKE, out) }

/// The tweakable hash: Keccak-256(P | address | x), cut to [`N`] bytes.
fn th(p: &Node, a: Adrs, x: &[u8]) -> Node {
    let h = keccak256(&[p, &a.bytes(), x]);
    h[..N].try_into().unwrap()
}

/// Lanes of the head of chains of hashes ([`Keccak::run20`]), and of a chain's job.
pub const HEAD: usize = 64;
pub const JOB: usize = 6;
/// Most hashes of a chain.
pub const STEPS: usize = 4;

/// Where a key's and its signatures' many Keccak permutations are done, a batch at a time.
pub trait Keccak {
    /// Room for the states of a batch (one at least).
    fn states(&mut self) -> &mut [State];
    /// Keccak-f on the first `n` states. Only the first `lanes` lanes of each result are used.
    fn permute(&mut self, n: usize, lanes: usize);
    /// Whether [`run20`](Self::run20) is worth it: it does chains faster than `permute`.
    fn chains(&self) -> bool { false }
    /// Chains of hashes of 20-byte nodes as tiffin-app's `Keccak::run20`, in the states' memory: a head of
    /// [`HEAD`] lanes, then the first `n` jobs of [`JOB`] lanes, of `steps` hashes (1 to [`STEPS`]).
    fn run20(&mut self, n: usize, steps: usize) { run20(self.states().as_flattened_mut(), n, steps) }
}

/// The first `n` chains of `steps` hashes in `lanes` ([`Keccak::run20`]), on the CPU.
pub fn run20(lanes: &mut [u64], n: usize, steps: usize) {
    let (head, jobs) = lanes.split_at_mut(HEAD);
    let mut s = [0u64; 25];
    for job in jobs.chunks_exact_mut(JOB).take(n) {
        let mut node = [job[2], job[3], job[4]];
        for step in 0..steps {
            s.copy_from_slice(&head[..25]);
            let later = if step == 0 { &head[3..8] } else { &head[20 + 5 * step..][..5] };
            for (l, (a, b)) in s[3..8].iter_mut().zip(later.iter().zip([job[0], job[1], node[0], node[1], node[2]])) {
                *l = a ^ b;
            }
            f1600(&mut s);
            node = placed(&s);
        }
        job[2..5].copy_from_slice(&node);
        node.zeroize();
    }
    s.zeroize();
}

/// A hash's 20 bytes as lanes 5 to 7 of a state have them: from byte 42 on.
fn placed(r: &[u64]) -> [u64; 3] {
    [r[0] << 16, r[0] >> 48 | r[1] << 16, r[1] >> 48 | (r[2] & 0xffff_ffff) << 16]
}

/// The CPU.
pub struct Soft {
    states: Vec<State>,
    chains: bool,
}

impl Soft {
    /// Batches of `states`.
    pub fn new(states: usize) -> Self { Soft { states: vec![[0; 25]; states.max(1)], chains: false } }

    /// The same, with chains ([`Keccak::run20`]).
    pub fn chained(states: usize) -> Self { Soft { chains: true, ..Self::new(states) } }
}

impl Keccak for Soft {
    fn states(&mut self) -> &mut [State] { &mut self.states }

    fn permute(&mut self, n: usize, _lanes: usize) {
        for s in &mut self.states[..n] {
            f1600(s);
        }
    }

    fn chains(&self) -> bool { self.chains }
}

/// Hashes `n` inputs of `len` bytes (less than a block) with the sponge of `suffix`, each squeezed to `out`
/// bytes: `input(data, i, bytes)` writes input `i`, `output(data, i, at, bytes)` gets its output from `at` on,
/// a block at a time. The inputs of a batch are all read before its outputs are handed on.
#[allow(clippy::too_many_arguments)]
fn batch<D: ?Sized>(
    k: &mut dyn Keccak,
    n: usize,
    len: usize,
    suffix: u8,
    out: usize,
    data: &mut D,
    input: impl Fn(&D, usize, &mut [u8]),
    mut output: impl FnMut(&mut D, usize, usize, &[u8]),
) {
    debug_assert!(len < BLOCK);
    let mut buf = [0u8; BLOCK];
    // the input's lanes, with the suffix; the rest of the block is zero but for its last bit
    let used = (len + 1).div_ceil(8);
    buf[len] = suffix;
    let mut got = [0u8; BLOCK];
    let mut start = 0;
    while start < n {
        let m = k.states().len().min(n - start);
        for (j, s) in k.states()[..m].iter_mut().enumerate() {
            // `input` writes all of its `len` bytes
            input(data, start + j, &mut buf[..len]);
            for (l, c) in s[..used].iter_mut().zip(buf.chunks_exact(8)) {
                *l = u64::from_le_bytes(c.try_into().unwrap());
            }
            s[used..].fill(0);
            s[RATE - 1] ^= LAST;
        }
        let mut done = 0;
        while done < out {
            let now = (out - done).min(BLOCK);
            let lanes = if done + now < out { 25 } else { now.div_ceil(8) };
            k.permute(m, lanes);
            for (j, s) in k.states()[..m].iter().enumerate() {
                store(s, &mut got[..now]);
                output(data, start + j, done, &got[..now]);
            }
            done += now;
        }
        start += m;
    }
    // they may be secret
    buf.zeroize();
    got.zeroize();
    let used = k.states().len().min(n);
    k.states()[..used].as_flattened_mut().zeroize();
}

/// Lanes 3 to 7 of the state of `th(p, a, node)`, a 64-byte input: bytes 24 to 63.
fn middle(p: &Node, a: Adrs, node: &Node) -> [u64; 5] {
    let mut b = [0u8; 64];
    put(&mut b[..N + 22 + N], &[p, &a.bytes(), node]);
    let mut out = [0u64; 5];
    for (l, c) in out.iter_mut().zip(b[24..].chunks_exact(8)) {
        *l = u64::from_le_bytes(c.try_into().unwrap());
    }
    b.zeroize();
    out
}

/// Each of `nodes` hashed `steps` times over with `th(p, adrs(i, s), node)`, on the chains of the [`Keccak`]
/// (`chains()`). Its addresses may differ only in bytes 4 to 19, by the same for every step; with one step, in
/// bytes 4 to 21.
fn chained(k: &mut dyn Keccak, p: &Node, nodes: &mut [Node], steps: usize, adrs: impl Fn(usize, usize) -> Adrs) {
    debug_assert!((1..=STEPS).contains(&steps));
    let room = ((k.states().len() * 25).saturating_sub(HEAD) / JOB).min(1024);
    assert!(room > 0, "no room for chains");
    let zero = [0u8; N];
    // the head: the first hash's state, then lanes 3 to 7 of the later ones', without the nodes
    let mut b = [0u8; N + 22 + N];
    put(&mut b, &[p, &adrs(0, 0).bytes(), &zero]);
    let mut first = [0u64; 25];
    for (l, c) in first.iter_mut().zip(b.chunks(8)) {
        let mut w = [0u8; 8];
        w[..c.len()].copy_from_slice(c);
        *l = u64::from_le_bytes(w);
    }
    first[(N + 22 + N) / 8] ^= (KECCAK as u64) << (8 * ((N + 22 + N) % 8));
    first[RATE - 1] ^= LAST;
    let base = middle(p, adrs(0, 0), &zero);
    // the padding, in lane 7
    let pad = first[7] ^ base[4];
    for start in (0..nodes.len()).step_by(room.max(1)) {
        let n = room.min(nodes.len() - start);
        let lanes = k.states().as_flattened_mut();
        lanes[..25].copy_from_slice(&first);
        for s in 1..steps {
            let mut m = middle(p, adrs(0, s), &zero);
            m[4] ^= pad;
            lanes[20 + 5 * s..][..5].copy_from_slice(&m);
        }
        for (i, job) in lanes[HEAD..].chunks_exact_mut(JOB).take(n).enumerate() {
            let m = middle(p, adrs(start + i, 0), &nodes[start + i]);
            debug_assert!(steps == 1 || (1..steps).all(|s| {
                let (a, z) = (middle(p, adrs(start + i, s), &zero), middle(p, adrs(0, s), &zero));
                a[0] ^ z[0] == m[0] ^ base[0] && a[1] ^ z[1] == m[1] ^ base[1] && a[2] & 0xffff == z[2] & 0xffff
            }));
            for (j, l) in job[..5].iter_mut().enumerate() {
                *l = m[j] ^ base[j];
            }
            job[5] = 0;
        }
        k.run20(n, steps);
        let lanes = k.states().as_flattened_mut();
        for (job, node) in lanes[HEAD..].chunks_exact(JOB).zip(&mut nodes[start..start + n]) {
            let mut w = [0u8; 24];
            for (c, l) in w.chunks_exact_mut(8).zip(&job[2..5]) {
                c.copy_from_slice(&l.to_le_bytes());
            }
            node.copy_from_slice(&w[2..2 + N]);
            w.zeroize();
        }
        lanes[..HEAD + n * JOB].zeroize();
    }
}

/// Called while working, with the Keccak permutations done since the last call; `false` stops.
pub type Progress<'a> = &'a mut dyn FnMut(u32) -> bool;

/// The digits of a WOTS+C code (the first 160 bits of `h`, 4 at a time), if they add up to the target.
fn digits(h: &[u8]) -> Option<[u8; V]> {
    let mut x = [0u8; V];
    for (two, b) in x.chunks_exact_mut(2).zip(h) {
        two[0] = b >> 4;
        two[1] = b & 15;
    }
    (x.iter().map(|&d| d as u32).sum::<u32>() == T).then_some(x)
}

/// The hypertree leaf a digest picks (bottom layer lowest, 30 bits), and the leaf each FORS tree opens.
fn split(d: &[u8; 32]) -> (u32, [u32; K]) {
    let mut indices = [0u32; K];
    for (c, x) in indices.iter_mut().enumerate() {
        for bit in c * A..(c + 1) * A {
            *x = *x << 1 | (d[bit / 8] >> (7 - bit % 8) & 1) as u32;
        }
    }
    const MD: usize = (K * A).div_ceil(8);
    let high = u32::from_be_bytes(d[MD..MD + 4].try_into().unwrap()) & ((1 << 25) - 1);
    (high << 5 | (d[MD + 4] & 31) as u32, indices)
}

/// (tree, leaf) of hypertree leaf `index` on `layer`.
fn position(index: u32, layer: usize) -> (u64, u32) {
    let e = index >> LAYERS[..layer].iter().sum::<usize>();
    ((e >> LAYERS[layer]) as u64, e & ((1 << LAYERS[layer]) - 1))
}

/// `r` + `i`, as big-endian numbers of [`N`] bytes.
fn add(r: &Node, i: u64) -> Node {
    let mut out = *r;
    let mut carry = i as u128;
    for b in out.iter_mut().rev() {
        carry += *b as u128;
        *b = carry as u8;
        carry >>= 8;
    }
    out
}

/// The memory a key's and its signatures' work needs (46 KB), made once: [`SecretKey::generate`] and
/// [`SecretKey::sign`] take it, so the heap stays as it is while they work. Cleared after each use.
pub struct Scratch {
    /// The chain values of a group of one-time keys.
    chains: Zeroizing<Vec<Node>>,
    /// The leaves of a FORS tree.
    nodes: Zeroizing<Vec<Node>>,
}

impl Scratch {
    pub fn new() -> Self {
        Scratch { chains: Zeroizing::new(vec![[0; N]; GROUP * V]), nodes: Zeroizing::new(vec![[0; N]; 1 << A]) }
    }
}

impl Default for Scratch {
    fn default() -> Self { Self::new() }
}

/// Node `i` at height `z` of the top tree.
fn top(z: u32, i: u32) -> Adrs { Adrs::new(2, 0, TREE, 0).at(z, i) }

/// A secret key with its kept nodes.
pub struct SecretKey {
    seed: Zeroizing<[u8; SEED_LEN]>,
    prf: Zeroizing<[u8; 32]>,
    p: Node,
    root: Node,
    /// The top tree's nodes at [`KEPT_HEIGHT`] above the kept leaves (on the heap: kilobytes).
    kept: Box<[Node; KEPT_NODES]>,
    /// The nodes of the top tree in place of the rest of it, from height 11 up: in every signature.
    surrogates: [Node; SURROGATES],
}

impl SecretKey {
    fn expand(seed: &[u8; SEED_LEN]) -> Self {
        let mut o = Zeroizing::new([0u8; N + 32]);
        // the profile in P's place: a key per profile
        shake256(&[TAG, &[0; N - 12], &[PROFILE as u8], &Adrs::new(0, 0, KEYS, 0).bytes(), seed], &mut o[..]);
        let mut key = SecretKey {
            seed: Zeroizing::new(*seed),
            prf: Zeroizing::new(o[N..].try_into().unwrap()),
            p: o[..N].try_into().unwrap(),
            root: [0; N],
            kept: Box::new([[0; N]; KEPT_NODES]),
            surrogates: [[0; N]; SURROGATES],
        };
        let mut s = [0u8; SURROGATES * N];
        shake256(&[&key.p, &Adrs::new(2, 0, SURROGATE, 0).bytes(), &key.seed[..]], &mut s);
        for (n, b) in key.surrogates.iter_mut().zip(s.chunks_exact(N)) {
            n.copy_from_slice(b);
        }
        key
    }

    /// Makes the key of `seed` ([`KEYGEN_WORK`]).
    pub fn generate(seed: &[u8; SEED_LEN], k: &mut dyn Keccak, scratch: &mut Scratch, progress: Progress) -> Option<Self> {
        let mut key = Self::expand(seed);
        let mut part = [[0u8; N]; KEYGEN_GROUP];
        let per = KEYGEN_GROUP >> KEPT_HEIGHT;
        for j in 0..KEPT_LEAVES / KEYGEN_GROUP {
            let first = (j * KEYGEN_GROUP) as u32;
            key.wots_leaves(k, &mut scratch.chains, 2, 0, first, &mut part, None, progress)?;
            key.levels(k, &mut part, |z, i| top(z, (first >> z) + i), KEPT_HEIGHT as u32, None, &mut []);
            key.kept[j * per..][..per].copy_from_slice(&part[..per]);
        }
        key.root = key.top_root(k);
        Some(key)
    }

    /// The key of `seed` from its kept nodes ([`cache`](Self::cache)), at once. Other nodes than this seed's
    /// give another public key, and no signature.
    pub fn from_cache(seed: &[u8; SEED_LEN], cache: &[u8; CACHE_LEN], k: &mut dyn Keccak) -> Self {
        let mut key = Self::expand(seed);
        for (n, b) in key.kept.iter_mut().zip(cache.chunks_exact(N)) {
            n.copy_from_slice(b);
        }
        key.root = key.top_root(k);
        key
    }

    /// What to keep for [`from_cache`](Self::from_cache). Not secret.
    pub fn cache(&self) -> Box<[u8; CACHE_LEN]> {
        let mut out = Box::new([0u8; CACHE_LEN]);
        out.copy_from_slice(self.kept.as_flattened());
        out
    }

    pub fn public(&self) -> [u8; PUBLIC_LEN] {
        let mut out = [0u8; PUBLIC_LEN];
        put(&mut out, &[&self.p, &self.root]);
        out
    }

    /// The root of the top tree, from the kept nodes and the surrogates.
    fn top_root(&self, k: &mut dyn Keccak) -> Node {
        let mut nodes = self.kept.clone();
        let kept = self.merkle(k, &mut nodes[..], |z, i| top(z + KEPT_HEIGHT as u32, i), None, &mut []);
        self.above_kept(kept)
    }

    fn above_kept(&self, mut n: Node) -> Node {
        for (z, s) in self.surrogates.iter().enumerate() {
            n = th(&self.p, top((PROFILE + 1 + z) as u32, 0), [n, *s].as_flattened());
        }
        n
    }

    /// The leaves of the one-time keys `first..first + out.len()` of (`layer`, `tree`) into `out`. With `sign`
    /// (leaf, digits, chain values): that key's chain values at its digits.
    #[allow(clippy::too_many_arguments)]
    fn wots_leaves(
        &self,
        k: &mut dyn Keccak,
        chains: &mut [Node],
        layer: usize,
        tree: u64,
        first: u32,
        out: &mut [Node],
        mut sign: Option<(u32, &[u8; V], &mut [Node; V])>,
        progress: Progress,
    ) -> Option<()> {
        let g = out.len();
        let (p, seed) = (&self.p, &self.seed[..]);
        let v = &mut chains[..g * V];
        let phase = if layer == 2 { P_TOP } else { P_LOW };
        mark(phase);
        batch(
            k,
            g,
            N + 22 + SEED_LEN,
            SHAKE,
            V * N,
            v,
            |_, i, b| put(b, &[p, &Adrs::new(layer, tree, WOTS_PRF, first + i as u32).bytes(), seed]),
            |v, i, at, bytes| v.as_flattened_mut()[i * V * N + at..][..bytes.len()].copy_from_slice(bytes),
        );
        let adrs = |i: usize, j: u32| Adrs::new(layer, tree, CHAIN, first + (i / V) as u32).at((i % V) as u32, j);
        // the signed key's chains at the steps its code says, from `v` at step `j`: in the `steps` after
        // that, on the CPU
        let mut capture = |v: &[Node], j: u32, steps: u32| {
            if let Some((leaf, x, y)) = &mut sign {
                if let Some(l) = leaf.checked_sub(first).filter(|&l| (l as usize) < g) {
                    for i in 0..V {
                        let c = l as usize * V + i;
                        if (j..j + steps).contains(&(x[i] as u32)) {
                            y[i] = (j..x[i] as u32).fold(v[c], |n, t| th(p, adrs(c, t), &n));
                        }
                    }
                }
            }
        };
        mark(phase + 1);
        let mut j = 0;
        while j < W - 1 {
            let steps = if k.chains() { (W - 1 - j).min(STEPS as u32) } else { 1 };
            capture(v, j, steps);
            if steps > 1 {
                chained(k, p, v, steps as usize, |i, s| adrs(i, j + s as u32));
            } else {
                batch(
                    k,
                    g * V,
                    N + 22 + N,
                    KECCAK,
                    N,
                    v,
                    |v, i, b| put(b, &[p, &adrs(i, j).bytes(), &v[i]]),
                    |v, i, _, h| v[i].copy_from_slice(h),
                );
            }
            j += steps;
            if !progress(g as u32 * V as u32 * steps) {
                v.as_flattened_mut().zeroize();
                return None;
            }
        }
        capture(v, W - 1, 1);
        mark(phase + 2);
        for (l, o) in out.iter_mut().enumerate() {
            *o = th(p, Adrs::new(layer, tree, WOTS_PK, first + l as u32), v[l * V..][..V].as_flattened());
        }
        v.as_flattened_mut().zeroize();
        progress(g as u32 * 13).then_some(())
    }

    /// The tree over `nodes` (2^height of them, which it overwrites): its root. The siblings on the way up
    /// from leaf `open` go into `path`. `adrs(z, i)`: the address of node `i` at height `z`.
    fn merkle(
        &self,
        k: &mut dyn Keccak,
        nodes: &mut [Node],
        adrs: impl Fn(u32, u32) -> Adrs,
        open: Option<u32>,
        path: &mut [Node],
    ) -> Node {
        self.levels(k, nodes, adrs, nodes.len().trailing_zeros(), open, path);
        nodes[0]
    }

    /// The tree over `nodes` up to height `upto`, in place: its nodes there are then at the start of `nodes`.
    fn levels(
        &self,
        k: &mut dyn Keccak,
        nodes: &mut [Node],
        adrs: impl Fn(u32, u32) -> Adrs,
        upto: u32,
        open: Option<u32>,
        path: &mut [Node],
    ) {
        let p = &self.p;
        for z in 1..=upto {
            if let Some(o) = open {
                path[z as usize - 1] = nodes[((o >> (z - 1)) ^ 1) as usize];
            }
            // in place: a node's children are at or after it, and a batch reads all before it writes
            batch(
                k,
                nodes.len() >> z,
                N + 22 + 2 * N,
                KECCAK,
                N,
                nodes,
                |v, i, b| put(b, &[p, &adrs(z, i as u32).bytes(), &v[2 * i], &v[2 * i + 1]]),
                |v, i, _, h| v[i].copy_from_slice(h),
            );
        }
    }

    /// Opens the FORS trees under bottom leaf (`tree`, `leaf`) into `sig`: the FORS public key. `nodes`: room
    /// for a tree's 2^10 leaves.
    #[allow(clippy::too_many_arguments)]
    fn fors(
        &self,
        k: &mut dyn Keccak,
        tree: u64,
        leaf: u32,
        indices: &[u32; K],
        sig: &mut [u8],
        nodes: &mut [Node],
        progress: Progress,
    ) -> Option<Node> {
        let p = &self.p;
        let at = Adrs::new(0, tree, FORS_TREE, leaf);
        let mut roots = [[0u8; N]; K];
        for (c, (root, out)) in roots.iter_mut().zip(sig.chunks_exact_mut((A + 1) * N)).enumerate() {
            let first = (c << A) as u32;
            mark(P_FORS_SECRETS);
            shake256(&[p, &Adrs::new(0, tree, FORS_PRF, leaf).at(0, first).bytes(), &self.seed[..]], nodes.as_flattened_mut());
            mark(P_FORS_TREES);
            let s = indices[c];
            out[..N].copy_from_slice(&nodes[s as usize]);
            if k.chains() {
                chained(k, p, nodes, 1, |j, _| at.at(0, first + j as u32));
            } else {
                batch(
                    k,
                    1 << A,
                    N + 22 + N,
                    KECCAK,
                    N,
                    nodes,
                    |v, j, b| put(b, &[p, &at.at(0, first + j as u32).bytes(), &v[j]]),
                    |v, j, _, h| v[j].copy_from_slice(h),
                );
            }
            let mut path = [[0u8; N]; A];
            *root = self.merkle(k, nodes, |z, i| at.at(z, ((c as u32) << (A as u32 - z)) + i), Some(s), &mut path);
            out[N..].copy_from_slice(path.as_flattened());
            if !progress(151 + (2 << A)) {
                nodes.as_flattened_mut().zeroize();
                return None;
            }
        }
        nodes.as_flattened_mut().zeroize();
        Some(th(p, Adrs::new(0, tree, FORS_ROOTS, leaf), roots.as_flattened()))
    }

    /// The least counter with which one-time key (`layer`, `tree`, `leaf`) signs `m`, and the digits it gives.
    fn counter(&self, k: &mut dyn Keccak, layer: usize, tree: u64, leaf: u32, m: &Node, progress: Progress) -> Option<(u32, [u8; V])> {
        let enc = Adrs::new(layer, tree, ENCODING, leaf).bytes();
        let mut from = 0u64;
        while from < ATTEMPTS {
            let n = (k.states().len() as u64).min(ATTEMPTS - from) as usize;
            let mut found = None;
            batch(
                k,
                n,
                N + 22 + N + 4,
                KECCAK,
                N,
                &mut found,
                |_, i, b| put(b, &[&self.p, &enc, m, &((from + i as u64) as u32).to_be_bytes()]),
                |f, i, _, h| {
                    if f.is_none() {
                        *f = digits(h).map(|x| ((from + i as u64) as u32, x));
                    }
                },
            );
            if found.is_some() {
                return found;
            }
            from += n as u64;
            if !progress(n as u32) {
                return None;
            }
        }
        None
    }

    /// The first randomizer, from the one the message gives on, whose leaf is a kept one: it, the leaf and the
    /// FORS leaves.
    fn randomizer(&self, k: &mut dyn Keccak, m: &[u8; MESSAGE_LEN], progress: Progress) -> Option<(Node, u32, [u32; K])> {
        let o = keccak256(&[&self.prf[..], &self.p, FRAME, m]);
        let r0: Node = o[..N].try_into().unwrap();
        let mut from = 0u64;
        while from < ATTEMPTS {
            let n = (k.states().len() as u64).min(ATTEMPTS - from) as usize;
            let mut found = None;
            batch(
                k,
                n,
                4 * N + MESSAGE_LEN,
                KECCAK,
                32,
                &mut found,
                |_, i, b| put(b, &[&add(&r0, from + i as u64), &self.p, &self.root, FRAME, m]),
                |f, i, _, d| {
                    let (index, indices) = split(d.try_into().unwrap());
                    if f.is_none() && position(index, 2).1 < KEPT_LEAVES as u32 {
                        *f = Some((add(&r0, from + i as u64), index, indices));
                    }
                },
            );
            if found.is_some() {
                return found;
            }
            from += n as u64;
            if !progress(n as u32) {
                return None;
            }
        }
        None
    }

    /// Signs `msg` ([`SIGN_WORK`]). `None` if `progress` stopped it, a search gave up, or what was made doesn't
    /// match the kept nodes (a fault, or nodes that aren't this seed's).
    pub fn sign(
        &self,
        msg: &[u8; MESSAGE_LEN],
        sig: &mut [u8; SIG_LEN],
        k: &mut dyn Keccak,
        scratch: &mut Scratch,
        progress: Progress,
    ) -> Option<()> {
        mark(P_RANDOMIZER);
        let (r, index, indices) = self.randomizer(k, msg, progress)?;
        sig[..N].copy_from_slice(&r);
        let Scratch { chains, nodes } = scratch;
        let (tree, leaf) = position(index, 0);
        let mut m = self.fors(k, tree, leaf, &indices, &mut sig[N..N + FORS_LEN], nodes, progress)?;
        let mut at = N + FORS_LEN;
        for (layer, &h) in LAYERS.iter().enumerate() {
            let (tree, leaf) = position(index, layer);
            mark(P_COUNTER);
            let (c, x) = self.counter(k, layer, tree, leaf, &m, progress)?;
            let mut y = [[0u8; N]; V];
            let mut path = [[0u8; N]; LAYERS[2]];
            let adrs = |z, i| Adrs::new(layer, tree, TREE, 0).at(z, i);
            if h == GROUP.trailing_zeros() as usize {
                let mut leaves = [[0u8; N]; GROUP];
                self.wots_leaves(k, chains, layer, tree, 0, &mut leaves, Some((leaf, &x, &mut y)), progress)?;
                mark(P_MERKLE);
                m = self.merkle(k, &mut leaves, adrs, Some(leaf), &mut path[..h]);
            } else {
                // the top tree, its leaf being a kept one: the leaves under its kept node, then the kept nodes
                let (part, first) = (leaf >> KEPT_HEIGHT, leaf >> KEPT_HEIGHT << KEPT_HEIGHT);
                let mut low = [[0u8; N]; 1 << KEPT_HEIGHT];
                self.wots_leaves(k, chains, layer, tree, first, &mut low, Some((leaf, &x, &mut y)), progress)?;
                mark(P_MERKLE);
                let made = self.merkle(k, &mut low, |z, i| top(z, (first >> z) + i), Some(leaf - first), &mut path[..KEPT_HEIGHT]);
                let kept = &mut nodes[..KEPT_NODES];
                kept.copy_from_slice(&self.kept[..]);
                let below = self.merkle(k, kept, |z, i| top(z + KEPT_HEIGHT as u32, i), Some(part), &mut path[KEPT_HEIGHT..PROFILE]);
                path[PROFILE..].copy_from_slice(&self.surrogates);
                if made != self.kept[part as usize] || self.above_kept(below) != self.root {
                    return None;
                }
            }
            put(&mut sig[at..at + layer_len(h)], &[&c.to_be_bytes(), y.as_flattened(), path[..h].as_flattened()]);
            y.zeroize();
            at += layer_len(h);
        }
        mark(P_END);
        Some(())
    }
}

/// Whether `sig` is `public`'s signature of `msg`.
pub fn verify(public: &[u8; PUBLIC_LEN], msg: &[u8; MESSAGE_LEN], sig: &[u8; SIG_LEN]) -> bool {
    let p: Node = public[..N].try_into().unwrap();
    let (index, indices) = split(&keccak256(&[&sig[..N], public, FRAME, msg]));
    // up a tree from node `n` at leaf `j`, with the siblings in `path`
    let climb = |mut n: Node, j: u32, path: &[u8], adrs: &dyn Fn(u32, u32) -> Adrs| {
        for (z, sibling) in (1..).zip(path.chunks_exact(N)) {
            let mut pair = [0u8; 2 * N];
            let (l, r) = if (j >> (z - 1)) & 1 == 0 { (&n[..], sibling) } else { (sibling, &n[..]) };
            put(&mut pair, &[l, r]);
            n = th(&p, adrs(z, j >> z), &pair);
        }
        n
    };
    let (tree, leaf) = position(index, 0);
    let at = Adrs::new(0, tree, FORS_TREE, leaf);
    let mut roots = [[0u8; N]; K];
    for (c, (root, o)) in roots.iter_mut().zip(sig[N..N + FORS_LEN].chunks_exact((A + 1) * N)).enumerate() {
        let (s, c) = (indices[c], c as u32);
        let n = th(&p, at.at(0, (c << A) + s), &o[..N]);
        *root = climb(n, s, &o[N..], &|z, i| at.at(z, (c << (A as u32 - z)) + i));
    }
    let mut m = th(&p, Adrs::new(0, tree, FORS_ROOTS, leaf), roots.as_flattened());
    let mut rest = &sig[N + FORS_LEN..];
    for (layer, &h) in LAYERS.iter().enumerate() {
        let (tree, leaf) = position(index, layer);
        let (part, r) = rest.split_at(layer_len(h));
        rest = r;
        let code = keccak256(&[&p, &Adrs::new(layer, tree, ENCODING, leaf).bytes(), &m, &part[..4]]);
        let Some(x) = digits(&code[..N]) else { return false };
        let mut ends = [[0u8; N]; V];
        for (i, (end, start)) in ends.iter_mut().zip(part[4..4 + V * N].chunks_exact(N)).enumerate() {
            end.copy_from_slice(start);
            for j in x[i] as u32..W - 1 {
                *end = th(&p, Adrs::new(layer, tree, CHAIN, leaf).at(i as u32, j), end);
            }
        }
        let n = th(&p, Adrs::new(layer, tree, WOTS_PK, leaf), ends.as_flattened());
        m = climb(n, leaf, &part[4 + V * N..], &|z, i| Adrs::new(layer, tree, TREE, 0).at(z, i));
    }
    m[..] == public[N..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shake_and_keccak_as_the_sha3_crate() {
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        use sha3::Digest;
        let data: Vec<u8> = (0..600u32).map(|i| (i * 7 + i / 3) as u8).collect();
        for n in [0, 1, 74, 135, 136, 137, 272, 600] {
            let want: [u8; 32] = sha3::Keccak256::digest(&data[..n]).into();
            assert_eq!(keccak256(&[&data[..n / 2], &data[n / 2..n]]), want, "{n}");
            let mut want = [0u8; 500];
            let mut x = sha3::Shake256::default();
            x.update(&data[..n]);
            x.finalize_xof().read(&mut want);
            let mut got = [0u8; 500];
            shake256(&[&data[..n]], &mut got);
            assert_eq!(got, want, "{n}");
        }
    }

    #[test]
    fn batches_as_the_cpu() {
        // every split of a batch, long outputs too
        for cap in [1, 3, 7, 128] {
            let mut k = Soft::new(cap);
            for (len, out) in [(62, 20), (74, 800), (120, 32)] {
                let mut got = vec![0u8; 10 * out];
                batch(
                    &mut k,
                    10,
                    len,
                    SHAKE,
                    out,
                    &mut got[..],
                    |_, i, b| b.fill(i as u8),
                    |g, i, at, h| g[i * out + at..][..h.len()].copy_from_slice(h),
                );
                for i in 0..10 {
                    let mut want = vec![0u8; out];
                    shake256(&[&vec![i as u8; len]], &mut want);
                    assert_eq!(&got[i * out..][..out], &want[..], "{cap} {len} {i}");
                }
            }
        }
    }

    #[test]
    fn chains_as_th() {
        let p = [3u8; N];
        let adrs = |i: usize, s: usize| Adrs::new(1, 77, CHAIN, 5 + i as u32 / 3).at(i as u32 % 3, 4 + s as u32);
        let start: Vec<Node> = (0..11).map(|i| [i as u8 * 9 + 1; N]).collect();
        // calls of 1 job, of 6, and of all
        for (cap, steps) in [(3, 4), (4, 3), (128, 1), (128, 2)] {
            let mut k = Soft::chained(cap);
            let mut got = start.clone();
            chained(&mut k, &p, &mut got, steps, adrs);
            for (i, n) in got.iter().enumerate() {
                let want = (0..steps).fold(start[i], |n, s| th(&p, adrs(i, s), &n));
                assert_eq!(*n, want, "{cap} {steps} {i}");
            }
        }
    }

    #[test]
    fn digest_and_positions() {
        let mut d = [0u8; 32];
        d[22..27].copy_from_slice(&[0xff; 5]);
        d[0] = 0x80;
        let (index, indices) = split(&d);
        assert_eq!(index, (1 << 30) - 1);
        assert_eq!(indices[0], 512);
        assert_eq!(position(index, 0), (((1 << 25) - 1) as u64, 31));
        assert_eq!(position(index, 2), (0, (1 << 20) - 1));
        assert_eq!(add(&[0xff; N], 1), [0; N]);
    }
}
