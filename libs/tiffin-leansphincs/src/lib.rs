//! leanSPHINCS: the stateless hash-based signature scheme EIP-8141 names for Ethereum accounts,
//! as specified by ethereum/EthLib's Cryptography/Sphincs at commit f0e41b61 (Tiffin `docs/ethpq.md`).
//!
//! SLH-DSA's (FIPS 205) layout on Keccak-256 cut to 16 bytes: FORS with 24 trees of height 10 under
//! a hypertree of three layers (heights 8, 8 and 10, from the bottom), WOTS+C with 64 chains of
//! length 4, target sum 128 and a counter. Public key 32 bytes, signature 7740, at most 2^30
//! signatures per key. Signing is deterministic and keeps no state.
//!
//! Made for a small device: trees are walked with a stack instead of held in RAM. The top tree
//! never changes, so the key keeps its 64 nodes at height 4 ([`TOP_CACHE_LEN`] bytes); a
//! signature then needs about 250,000 Keccak permutations instead of 525,000. Nearly all of them
//! are done hundreds at a time, so that hardware can ([`keccak::Keccak`]).
//!
//! [`SecretKey`] is the reference: EthLib's keys and signatures, byte for byte. [`Ahead`] does half of
//! its signatures' work before the message is known. [`FastKey`] makes signatures every verifier takes with a
//! third of the work, for fewer of them ([`FAST_LIMIT`]).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod ahead;
mod fast;
pub mod keccak;

pub use ahead::{AHEAD, Ahead};
pub use fast::{FAST_CACHE_LEN, FAST_KEYGEN_WORK, FAST_LIMIT, FAST_SIGN_WORK, FastKey};
use keccak::{JOBS, Keccak, LAST, RATE, State, f1600, f1600_16, keccak256, set_head};
pub use keccak::{BATCH, Soft};
use alloc::vec;
use zeroize::Zeroize;

pub const SEED_LEN: usize = 32;
pub const PUBLIC_LEN: usize = 32;
pub const MESSAGE_LEN: usize = 32;
pub const SIG_LEN: usize = 16 + FORS_TREES * 16 * (1 + FORS_HEIGHT) + layer_len(LOWER) + layer_len(LOWER) + layer_len(TOP);
/// The cached nodes of the top tree.
pub const TOP_CACHE_LEN: usize = TOP_NODES * 16;

const CHAINS: usize = 64;
/// One-time keys whose leaves are made at once.
const GROUP: usize = JOBS / CHAINS;
const _: () = assert!(BATCH >= CHAINS && GROUP == 8);
const CHAIN_MAX: u32 = 3;
const TARGET_SUM: u32 = 128;
const LOWER: usize = 8;
const TOP: usize = 10;
const LAYER_HEIGHT: [usize; 3] = [LOWER, LOWER, TOP];
const FORS_TREES: usize = 24;
const FORS_HEIGHT: usize = 10;
/// Trees that aren't made again whole are kept as their nodes at this height.
const KEPT_HEIGHT: usize = 4;
/// Of the top tree, and of one below.
const TOP_NODES: usize = 1 << (TOP - KEPT_HEIGHT);
const KEPT: usize = 1 << (LOWER - KEPT_HEIGHT);
/// FORS trees are made in parts of this height, as many leaves as a batch has; their nodes
/// at `FORS_LOW`, level by level, and what is above of all trees together.
const PART_HEIGHT: usize = JOBS.trailing_zeros() as usize;
const FORS_LOW: usize = 6;
/// Nodes of a FORS tree at `FORS_LOW`.
const FORS_NODES: usize = 1 << (FORS_HEIGHT - FORS_LOW);
/// Counters tried at once.
const TRIES: usize = 256;
const TAG: &[u8] = b"leanSPHINCS";

const fn layer_len(height: usize) -> usize { 4 + CHAINS * 16 + height * 16 }

// about how many Keccak permutations each step takes, for progress
const LEAF_COST: u32 = 64 * 4 + 8;
/// Work (Keccak permutations, about) of making a key.
pub const KEYGEN_WORK: u32 = (1 << TOP) * LEAF_COST;
/// Work of a signature; the counter search (44,000 on average) is not counted.
pub const SIGN_WORK: u32 = (FORS_TREES as u32 * 3 << FORS_HEIGHT) + ((2 << LOWER) + (1 << KEPT_HEIGHT)) * LEAF_COST;

// address types
const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;
const WOTS_ENC: u32 = 7;

/// 16 bytes, as two little-endian lanes.
type Node = [u64; 2];

fn node(b: &[u8]) -> Node {
    [u64::from_le_bytes(b[..8].try_into().unwrap()), u64::from_le_bytes(b[8..16].try_into().unwrap())]
}

fn bytes(n: Node) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&n[0].to_le_bytes());
    out[8..].copy_from_slice(&n[1].to_le_bytes());
    out
}

/// A FIPS 205 address, as four lanes: layer, tree (here below 2^32), type, key pair, two words.
#[derive(Clone, Copy)]
struct Adrs([u64; 4]);

const fn pair(a: u32, b: u32) -> u64 { a.swap_bytes() as u64 | (b.swap_bytes() as u64) << 32 }

impl Adrs {
    fn new(layer: u32, tree: u32, kind: u32, key_pair: u32) -> Self {
        Adrs([pair(layer, 0), pair(0, tree), pair(kind, key_pair), 0])
    }

    fn at(mut self, word2: u32, word3: u32) -> Self {
        self.0[3] = pair(word2, word3);
        self
    }
}

/// Keccak-256(PK.seed | address | payload), cut to 16 bytes.
struct Th(Node);

impl Th {
    #[inline(always)]
    fn start(&self, adrs: Adrs) -> State {
        let mut a = [0u64; 25];
        a[0] = self.0[0];
        a[1] = self.0[1];
        a[2..6].copy_from_slice(&adrs.0);
        a[RATE - 1] = LAST;
        a
    }

    /// The hash of one node, yet to be permuted.
    #[inline(always)]
    fn one(&self, adrs: Adrs, m: Node) -> State {
        let mut a = self.start(adrs);
        a[6] = m[0];
        a[7] = m[1];
        a[8] = 1;
        a
    }

    /// The hash of two nodes, yet to be permuted.
    #[inline(always)]
    fn two(&self, adrs: Adrs, l: Node, r: Node) -> State {
        let mut a = self.start(adrs);
        a[6] = l[0];
        a[7] = l[1];
        a[8] = r[0];
        a[9] = r[1];
        a[10] = 1;
        a
    }

    /// The hash of a node and a counter (big-endian), yet to be permuted.
    #[inline(always)]
    fn counted(&self, adrs: Adrs, m: Node, counter: u32) -> State {
        let mut a = self.start(adrs);
        a[6] = m[0];
        a[7] = m[1];
        a[8] = counter.swap_bytes() as u64 | 1 << 32;
        a
    }

    /// Many nodes.
    fn many(&self, adrs: Adrs, nodes: impl Iterator<Item = Node>) -> Node {
        let mut a = [0u64; 25];
        let mut at = 0;
        let head = [self.0, [adrs.0[0], adrs.0[1]], [adrs.0[2], adrs.0[3]]];
        for lane in head.into_iter().chain(nodes).flatten() {
            a[at] ^= lane;
            at += 1;
            if at == RATE {
                f1600(&mut a);
                at = 0;
            }
        }
        a[at] ^= 1;
        a[RATE - 1] ^= LAST;
        f1600_16(&mut a)
    }
}

/// One hash.
#[inline(always)]
fn hash(mut a: State) -> Node { f1600_16(&mut a) }

/// Permutes `n` states (at most [`BATCH`]) and hands on the results, whose first `lanes` lanes are set.
#[inline(always)]
fn permutations(
    k: &mut dyn Keccak,
    n: usize,
    lanes: usize,
    state: impl Fn(usize) -> State,
    mut out: impl FnMut(usize, &State),
) {
    for (i, s) in k.states()[..n].iter_mut().enumerate() {
        *s = state(i);
    }
    k.permute(n, lanes);
    for (i, s) in k.states()[..n].iter().enumerate() {
        out(i, s);
    }
}

/// The hashes of `n` states (at most [`BATCH`]).
#[inline(always)]
fn hashes(k: &mut dyn Keccak, n: usize, state: impl Fn(usize) -> State, mut out: impl FnMut(usize, Node)) {
    permutations(k, n, 2, state, |i, s| out(i, [s[0], s[1]]));
}

/// Walks a tree of `height` whose first leaf is `first` (a multiple of 2^height): its root, and the
/// siblings on the way up from leaf `open` into `path`. `None` if `leaf` gave up.
fn tree(
    height: usize,
    first: u32,
    open: u32,
    path: &mut [Node],
    mut leaf: impl FnMut(u32) -> Option<Node>,
    join: impl Fn(usize, u32, Node, Node) -> Node,
) -> Option<Node> {
    let mut stack = [[0u64; 2]; TOP + 1];
    for i in 0..1u32 << height {
        let (mut n, mut j, mut z) = (leaf(first + i)?, first + i, 0);
        loop {
            if z < height && z < path.len() && j == (open >> z) ^ 1 {
                path[z] = n;
            }
            // a left node waits for its sibling; so does the root
            if z == height || (i >> z) & 1 == 0 {
                break;
            }
            n = join(z + 1, j >> 1, stack[z], n);
            j >>= 1;
            z += 1;
        }
        stack[z] = n;
    }
    Some(stack[height])
}

/// One key pair of the hypertree: (layer, tree, leaf).
#[derive(Clone, Copy)]
struct Ots {
    layer: u32,
    tree: u32,
    leaf: u32,
}

impl Ots {
    /// The key pair on `layer` above leaf `idx` of the whole hypertree.
    fn above(layer: usize, idx: u32) -> Self {
        let below = layer * LOWER;
        let h = LAYER_HEIGHT[layer];
        Ots { layer: layer as u32, tree: idx >> (below + h), leaf: (idx >> below) & ((1 << h) - 1) }
    }

    fn adrs(&self, kind: u32) -> Adrs { Adrs::new(self.layer, self.tree, kind, self.leaf) }
}

/// The 64 base-4 digits of `d`, most significant first, if they add up to the target.
fn codeword(d: Node) -> Option<[u8; CHAINS]> {
    let mut x = [0u8; CHAINS];
    let mut sum = 0;
    for (four, b) in x.chunks_exact_mut(4).zip(bytes(d)) {
        for (i, v) in four.iter_mut().enumerate() {
            *v = (b >> (6 - 2 * i)) & 3;
            sum += *v as u32;
        }
    }
    (sum == TARGET_SUM).then_some(x)
}

/// The sum of the 64 base-4 digits of `d`, quickly.
#[inline(always)]
fn digit_sum(d: Node) -> u32 {
    let mut s = 0;
    for w in [d[0] as u32, (d[0] >> 32) as u32, d[1] as u32, (d[1] >> 32) as u32] {
        // pairs, then nibbles, then bytes: no popcount instruction on this CPU
        let n = (w & 0x3333_3333) + (w >> 2 & 0x3333_3333);
        let b = (n & 0x0f0f_0f0f) + (n >> 4 & 0x0f0f_0f0f);
        s += b.wrapping_mul(0x0101_0101) >> 24;
    }
    s
}

/// The message digest: which hypertree leaf signs, and which leaf of each FORS tree opens.
fn digest(r: &[u8; 16], public: &[u8; PUBLIC_LEN], msg: &[u8; MESSAGE_LEN]) -> (u32, [u32; FORS_TREES]) {
    let h = keccak256(&[r, public, msg, &[0, 0, 0, 0]]);
    let h2 = keccak256(&[r, public, msg, &[0, 0, 0, 1]]);
    let mut leaves = [0u32; FORS_TREES];
    for (k, l) in leaves.iter_mut().enumerate() {
        for bit in k * FORS_HEIGHT..(k + 1) * FORS_HEIGHT {
            *l = *l << 1 | (h[bit / 8] >> (7 - bit % 8) & 1) as u32;
        }
    }
    let tree = (h[30] as u32) << 16 | (h[31] as u32) << 8 | h2[0] as u32;
    ((tree & 0x3ffff) << 8 | h2[1] as u32, leaves)
}

/// Called while working, with the Keccak permutations done since the last call; `false` stops.
pub type Progress<'a> = &'a mut dyn FnMut(u32) -> bool;

/// Writes the signature from front to back.
struct Out<'a>(&'a mut [u8]);

impl Out<'_> {
    fn put(&mut self, b: &[u8]) {
        let (now, rest) = core::mem::take(&mut self.0).split_at_mut(b.len());
        now.copy_from_slice(b);
        self.0 = rest;
    }

    fn nodes(&mut self, nodes: &[Node]) {
        for &n in nodes {
            self.put(&bytes(n));
        }
    }

    /// One layer of the hypertree.
    fn layer(&mut self, counter: u32, chains: &[Node; CHAINS], path: &[Node]) {
        self.put(&counter.to_be_bytes());
        self.nodes(chains);
        self.nodes(path);
    }
}

/// How the many secret values are made from the seed.
#[derive(Clone, Copy)]
enum Secrets {
    /// Each is a hash, as in the reference.
    One,
    /// Eight from each hash: its first 128 bytes (the rate is 136).
    Eight,
}

impl Secrets {
    /// About how many permutations `hashes` hashes and `secrets` secret values take.
    const fn cost(self, hashes: u32, secrets: u32) -> u32 {
        match self {
            Secrets::One => hashes + secrets,
            Secrets::Eight => hashes + secrets / EIGHT as u32,
        }
    }
}

/// Secret values from one hash of [`Secrets::Eight`].
const EIGHT: usize = 8;

/// The secret part of a key, and what is made from it.
struct Core {
    seed: [Node; 2],
    prf: [u8; 32],
    pk_seed: Node,
    secrets: Secrets,
}

impl Drop for Core {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.prf.zeroize();
    }
}

impl Core {
    fn new(seed: &[u8; SEED_LEN], secrets: Secrets) -> Self {
        let mut s = keccak256(&[TAG, seed, &[0]]);
        let core = Core {
            seed: [node(&seed[..16]), node(&seed[16..])],
            prf: keccak256(&[TAG, seed, &[1]]),
            pk_seed: node(&s[..16]),
            secrets,
        };
        s.zeroize();
        core
    }

    /// The secret values `first..first + out.len()` (multiples of 8) at address `at(i)`.
    fn secrets(&self, th: &Th, k: &mut dyn Keccak, first: u32, at: impl Fn(u32) -> Adrs, out: &mut [Node]) {
        let state = |i: u32| th.two(at(i), self.seed[0], self.seed[1]);
        match self.secrets {
            Secrets::One => hashes(k, out.len(), |i| state(first + i as u32), |i, n| out[i] = n),
            Secrets::Eight => {
                let from = first / EIGHT as u32;
                permutations(
                    k,
                    out.len() / EIGHT,
                    2 * EIGHT,
                    |i| state(from + i as u32),
                    |i, s| {
                        for j in 0..EIGHT {
                            out[i * EIGHT + j] = [s[2 * j], s[2 * j + 1]];
                        }
                    },
                );
            }
        }
    }

    /// The randomizer of a message's signature (the reference's).
    fn randomizer(&self, msg: &[u8; MESSAGE_LEN]) -> [u8; 16] {
        let h = keccak256(&[&self.prf, &bytes(self.pk_seed), &[0, TAG.len() as u8], TAG, msg]);
        h[..16].try_into().unwrap()
    }

    /// Secret values `first..first + out.len()` (multiples of 8, any number of them) at address `at(i)`,
    /// with [`Secrets::Eight`].
    fn eights(&self, th: &Th, k: &mut dyn Keccak, first: u32, at: impl Fn(u32) -> Adrs, out: &mut [Node]) {
        for (i, part) in out.chunks_mut(BATCH * EIGHT).enumerate() {
            self.secrets(th, k, first + (i * BATCH * EIGHT) as u32, &at, part);
        }
    }

    /// The public leaves of the one-time keys from `ots` on, at most [`GROUP`].
    fn leaves(&self, th: &Th, ots: Ots, k: &mut dyn Keccak, out: &mut [Node]) {
        let key = |l: usize| Ots { leaf: ots.leaf + l as u32, ..ots };
        let n = out.len() * CHAINS;
        // the leaf's and chain's numbers come with the jobs
        let (prf, hash) = (Adrs::new(ots.layer, ots.tree, WOTS_PRF, 0), Adrs::new(ots.layer, ots.tree, WOTS_HASH, 0));
        let hashes: [State; 3] = core::array::from_fn(|s| th.one(hash.at(0, s as u32), [0; 2]));
        let own = |i: usize| [pair(0, key(i / CHAINS).leaf), pair((i % CHAINS) as u32, 0)];
        match self.secrets {
            Secrets::One => {
                let (head, jobs) = k.chains();
                let [a, b, c] = hashes;
                set_head(head, &[th.two(prf, self.seed[0], self.seed[1]), a, b, c]);
                for (i, job) in jobs[..n].iter_mut().enumerate() {
                    let [x, y] = own(i);
                    *job = [x, y, 0, 0, 0, 0];
                }
                k.run(n, 4);
            }
            Secrets::Eight => {
                let mut v = vec![[0u64; 2]; n];
                let per = CHAINS / EIGHT;
                // a key's secrets are numbered from 0, so its hashes are, too
                self.eights(th, k, 0, |i| key(i as usize / per).adrs(WOTS_PRF).at(i % per as u32, 0), &mut v);
                let (head, jobs) = k.chains();
                set_head(head, &hashes);
                for (i, (job, n)) in jobs.iter_mut().zip(&v).enumerate() {
                    let [x, y] = own(i);
                    *job = [x, y, n[0], n[1], 0, 0];
                }
                v.zeroize();
                k.run(n, 3);
            }
        }
        let (_, jobs) = k.chains();
        for (l, (leaf, ends)) in out.iter_mut().zip(jobs.chunks_exact(CHAINS)).enumerate() {
            *leaf = th.many(key(l).adrs(WOTS_PK), ends.iter().map(|j| [j[0], j[1]]));
        }
    }

    /// Walks the part of `ots`' tree whose first leaf is `first` (a multiple of 2^height): as `tree`, the
    /// leaves being those of one-time keys.
    #[allow(clippy::too_many_arguments)]
    fn ots_tree(
        &self,
        th: &Th,
        ots: Ots,
        height: usize,
        first: u32,
        path: &mut [Node],
        k: &mut dyn Keccak,
        progress: Progress,
        mut seen: impl FnMut(u32, Node),
    ) -> Option<Node> {
        let adrs = Adrs::new(ots.layer, ots.tree, TREE, 0);
        let mut some = [[0u64; 2]; GROUP];
        let cost = self.secrets.cost(CHAINS as u32 * CHAIN_MAX + 8, CHAINS as u32);
        tree(
            height,
            first,
            ots.leaf,
            path,
            |leaf| {
                let i = (leaf - first) as usize % GROUP;
                if i == 0 {
                    let n = GROUP.min(1 << height);
                    self.leaves(th, Ots { leaf, ..ots }, k, &mut some[..n]);
                    if !progress(n as u32 * cost) {
                        return None;
                    }
                }
                seen(leaf, some[i]);
                Some(some[i])
            },
            |z, j, l, r| hash(th.two(adrs.at(z as u32, j), l, r)),
        )
    }

    /// The public leaf of a one-time key; with `sign`, also the chain values at those digits.
    fn leaf(&self, th: &Th, ots: Ots, k: &mut dyn Keccak, mut sign: Option<(&[u8; CHAINS], &mut [Node; CHAINS])>) -> Node {
        let (prf, hash) = (ots.adrs(WOTS_PRF), ots.adrs(WOTS_HASH));
        let mut v = [[0u64; 2]; CHAINS];
        self.secrets(th, k, 0, |i| prf.at(i, 0), &mut v);
        for s in 0..=CHAIN_MAX {
            if let Some((x, y)) = &mut sign {
                for i in 0..CHAINS {
                    if x[i] as u32 == s {
                        y[i] = v[i];
                    }
                }
            }
            if s < CHAIN_MAX {
                let last = v;
                hashes(k, CHAINS, |i| th.one(hash.at(i as u32, s), last[i]), |i, n| v[i] = n);
            }
        }
        th.many(ots.adrs(WOTS_PK), v.into_iter())
    }

    /// Signs `m` with one-time key `ots` of a lower layer into `out`; its whole tree is made: the root.
    #[allow(clippy::too_many_arguments)]
    fn sign_whole(&self, th: &Th, ots: Ots, m: Node, out: &mut Out, k: &mut dyn Keccak, progress: Progress) -> Option<Node> {
        let (c, x) = counter(th, ots.adrs(WOTS_ENC), m, k, progress)?;
        let mut path = [[0u64; 2]; LOWER];
        let mut leaf = [0; 2];
        let root = self.ots_tree(th, ots, LOWER, 0, &mut path, k, progress, |i, n| {
            if i == ots.leaf {
                leaf = n;
            }
        })?;
        let mut y = [[0u64; 2]; CHAINS];
        // the leaf that signs is made twice: a difference is a fault
        if self.leaf(th, ots, k, Some((&x, &mut y))) != leaf {
            return None;
        }
        out.layer(c, &y, &path);
        Some(root)
    }

    /// Signs `m` with one-time key `ots` into `out`. Of its tree, whose kept nodes are `kept`, only the part
    /// around the key is made: the root, or `None` if that part isn't the tree's.
    #[allow(clippy::too_many_arguments)]
    fn sign_kept(
        &self,
        th: &Th,
        ots: Ots,
        kept: &[Node],
        m: Node,
        out: &mut Out,
        k: &mut dyn Keccak,
        progress: Progress,
    ) -> Option<Node> {
        let (c, x) = counter(th, ots.adrs(WOTS_ENC), m, k, progress)?;
        let mut path = [[0u64; 2]; TOP];
        let path = &mut path[..LAYER_HEIGHT[ots.layer as usize]];
        let (low, high) = path.split_at_mut(KEPT_HEIGHT);
        let part = ots.leaf >> KEPT_HEIGHT;
        let mut leaf = [0; 2];
        let made = self.ots_tree(th, ots, KEPT_HEIGHT, part << KEPT_HEIGHT, low, k, progress, |i, n| {
            if i == ots.leaf {
                leaf = n;
            }
        })?;
        let mut y = [[0u64; 2]; CHAINS];
        if made != kept[part as usize] || self.leaf(th, ots, k, Some((&x, &mut y))) != leaf {
            return None;
        }
        let root = kept_rest(th, ots, kept, part, high);
        out.layer(c, &y, path);
        Some(root)
    }

    /// Signs `m` with one-time key `ots` into `out`; the counter and the siblings on the way up its tree are
    /// known: the root.
    #[allow(clippy::too_many_arguments)]
    fn sign_ready(
        &self,
        th: &Th,
        ots: Ots,
        counter: u32,
        path: &[Node],
        m: Node,
        out: &mut Out,
        k: &mut dyn Keccak,
    ) -> Option<Node> {
        let mut y = [[0u64; 2]; CHAINS];
        let mut n = self.signed(th, ots, counter, m, &mut y, k)?;
        let adrs = Adrs::new(ots.layer, ots.tree, TREE, 0);
        let mut j = ots.leaf;
        for (z, &sibling) in path.iter().enumerate() {
            let (l, r) = if j & 1 == 1 { (sibling, n) } else { (n, sibling) };
            j >>= 1;
            n = hash(th.two(adrs.at(z as u32 + 1, j), l, r));
        }
        out.layer(counter, &y, path);
        Some(n)
    }

    /// Signs `m` with a one-time key and the counter found for it: the key's leaf.
    fn signed(&self, th: &Th, ots: Ots, counter: u32, m: Node, y: &mut [Node; CHAINS], k: &mut dyn Keccak) -> Option<Node> {
        let x = codeword(hash(th.counted(ots.adrs(WOTS_ENC), m, counter)))?;
        Some(self.leaf(th, ots, k, Some((&x, y))))
    }

    /// Opens the FORS trees of hypertree leaf `idx` into `out`: the FORS public key.
    #[inline(never)]
    fn fors(
        &self,
        th: &Th,
        idx: u32,
        leaves: &[u32; FORS_TREES],
        out: &mut Out,
        k: &mut dyn Keccak,
        progress: Progress,
    ) -> Option<Node> {
        let ots = Ots::above(0, idx);
        let (prf, adrs) = (ots.adrs(FORS_PRF), ots.adrs(FORS_TREE));
        const PART: usize = 1 << PART_HEIGHT;
        let open: [usize; FORS_TREES] = core::array::from_fn(|t| t << FORS_HEIGHT | leaves[t] as usize);
        // of each tree: the opened secret value, then the siblings on the way up
        let mut opened = vec![[[0u64; 2]; 1 + FORS_HEIGHT]; FORS_TREES];
        let mut nodes = vec![[0u64; 2]; FORS_TREES * FORS_NODES];
        let mut v = match self.secrets {
            Secrets::One => vec![],
            Secrets::Eight => vec![[0u64; 2]; PART],
        };
        for part in 0..FORS_TREES << (FORS_HEIGHT - PART_HEIGHT) {
            let first = part << PART_HEIGHT;
            let tree = part >> (FORS_HEIGHT - PART_HEIGHT);
            // the opened leaf, if it is in this part
            let here = Some(open[tree]).filter(|o| o >> PART_HEIGHT == part);
            let leaf = th.one(adrs.at(0, 0), [0; 2]);
            let at = |z: usize, i: usize| pair(z as u32, ((first >> z) + i) as u32);
            match self.secrets {
                Secrets::One => {
                    if let Some(o) = here {
                        opened[tree][0] = hash(th.two(prf.at(0, o as u32), self.seed[0], self.seed[1]));
                    }
                    let (head, jobs) = k.chains();
                    set_head(head, &[th.two(prf, self.seed[0], self.seed[1]), leaf]);
                    for (i, job) in jobs[..PART].iter_mut().enumerate() {
                        *job = [0, at(0, i), 0, 0, 0, 0];
                    }
                    k.run(PART, 2);
                }
                Secrets::Eight => {
                    self.eights(th, k, first as u32, |i| prf.at(0, i), &mut v);
                    if let Some(o) = here {
                        opened[tree][0] = v[o - first];
                    }
                    let (head, jobs) = k.chains();
                    set_head(head, &[leaf]);
                    for (i, (job, n)) in jobs.iter_mut().zip(&v).enumerate() {
                        *job = [0, at(0, i), n[0], n[1], 0, 0];
                    }
                    k.run(PART, 1);
                }
            }
            let (head, _) = k.chains();
            set_head(head, &[th.two(adrs, [0; 2], [0; 2])]);
            for z in 0..FORS_LOW {
                let (_, jobs) = k.chains();
                if let Some(o) = here {
                    let sibling = jobs[((o >> z) ^ 1) - (first >> z)];
                    opened[tree][1 + z] = [sibling[0], sibling[1]];
                }
                // in place: a node's children are at or after it
                let n = PART >> (z + 1);
                for i in 0..n {
                    let (l, r) = (jobs[2 * i], jobs[2 * i + 1]);
                    jobs[i] = [0, at(z + 1, i), l[0], l[1], r[0], r[1]];
                }
                k.run(n, 1);
            }
            let (_, jobs) = k.chains();
            for (n, j) in nodes[first >> FORS_LOW..].iter_mut().zip(&jobs[..PART >> FORS_LOW]) {
                *n = [j[0], j[1]];
            }
            if !progress(self.secrets.cost(2 << PART_HEIGHT, 1 << PART_HEIGHT)) {
                return None;
            }
        }
        v.zeroize();
        for z in FORS_LOW..FORS_HEIGHT {
            for (o, open) in opened.iter_mut().zip(&open) {
                o[1 + z] = nodes[(open >> z) ^ 1];
            }
            let n = FORS_TREES << (FORS_HEIGHT - z - 1);
            let (head, jobs) = k.chains();
            set_head(head, &[th.two(adrs, [0; 2], [0; 2])]);
            for (i, job) in jobs[..n].iter_mut().enumerate() {
                let (l, r) = (nodes[2 * i], nodes[2 * i + 1]);
                *job = [0, pair(z as u32 + 1, i as u32), l[0], l[1], r[0], r[1]];
            }
            k.run(n, 1);
            let (_, jobs) = k.chains();
            for (n, j) in nodes.iter_mut().zip(&jobs[..n]) {
                *n = [j[0], j[1]];
            }
        }
        for o in &opened {
            out.nodes(o);
        }
        Some(th.many(ots.adrs(FORS_ROOTS), nodes[..FORS_TREES].iter().copied()))
    }
}

/// `ots`' tree above its kept nodes: the root, and the siblings of kept node `open`.
fn kept_rest(th: &Th, ots: Ots, kept: &[Node], open: u32, path: &mut [Node]) -> Node {
    let adrs = Adrs::new(ots.layer, ots.tree, TREE, 0);
    tree(
        LAYER_HEIGHT[ots.layer as usize] - KEPT_HEIGHT,
        0,
        open,
        path,
        |i| Some(kept[i as usize]),
        |z, j, l, r| hash(th.two(adrs.at((z + KEPT_HEIGHT) as u32, j), l, r)),
    )
    .unwrap_or([0; 2])
}

/// The first randomizer from `first` on that has a leaf `ours` sign `msg`; `middle`: whether one of ours is
/// below that middle tree.
fn randomizer_for(
    public: &[u8; PUBLIC_LEN],
    msg: &[u8; MESSAGE_LEN],
    first: Node,
    middle: impl Fn(u32) -> bool,
    ours: impl Fn(u32) -> bool,
    k: &mut dyn Keccak,
    progress: Progress,
) -> Option<[u8; 16]> {
    let nth = |i: u32| [first[0], first[1].wrapping_add(i as u64)];
    // the digest's first hash: R, public key, message, a zero counter
    let mut a = [0u64; 25];
    for (l, b) in a[2..10].iter_mut().zip(public.chunks_exact(8).chain(msg.chunks_exact(8))) {
        *l = u64::from_le_bytes(b.try_into().unwrap());
    }
    a[10] = 1 << 32;
    a[RATE - 1] = LAST;
    let mut from = 0u32;
    loop {
        let mut found = None;
        permutations(
            k,
            BATCH,
            4,
            |i| {
                let mut a = a;
                [a[0], a[1]] = nth(from + i as u32);
                a
            },
            |i, s| {
                // its last bytes are the middle tree; the rest of the leaf's number is another hash
                let last = (s[3] >> 48) as u32;
                if found.is_none() && middle((last & 3) << 8 | last >> 8) {
                    let r = bytes(nth(from + i as u32));
                    if ours(digest(&r, public, msg).0) {
                        found = Some(r);
                    }
                }
            },
        );
        if found.is_some() {
            return found;
        }
        from = from.checked_add(BATCH as u32)?;
        if !progress(0) {
            return None;
        }
    }
}

/// The lowest counter with which one-time key `enc` can sign `m`, and the digits it then has.
fn counter(th: &Th, enc: Adrs, m: Node, k: &mut dyn Keccak, progress: Progress) -> Option<(u32, [u8; CHAINS])> {
    let mut first = 0u32;
    let mut found = None;
    while found.is_none() {
        let (head, jobs) = k.chains();
        set_head(head, &[th.counted(enc, m, 0)]);
        for (i, job) in jobs[..TRIES].iter_mut().enumerate() {
            *job = [0, 0, 0, 0, (first + i as u32).swap_bytes() as u64, 0];
        }
        k.run(TRIES, 1);
        let (_, jobs) = k.chains();
        found = jobs[..TRIES]
            .iter()
            .position(|j| digit_sum([j[0], j[1]]) == TARGET_SUM)
            .map(|i| (first + i as u32, [jobs[i][0], jobs[i][1]]));
        first = first.checked_add(TRIES as u32)?;
        if !progress(0) {
            return None;
        }
    }
    let (counter, d) = found?;
    Some((counter, codeword(d)?))
}

/// A secret key with the cached part of its top tree.
pub struct SecretKey {
    core: Core,
    pk_root: Node,
    top: [Node; TOP_NODES],
}

impl SecretKey {
    fn expand(seed: &[u8; SEED_LEN]) -> Self {
        SecretKey { core: Core::new(seed, Secrets::One), pk_root: [0; 2], top: [[0; 2]; TOP_NODES] }
    }

    /// Makes the key of `seed`: the whole top tree ([`KEYGEN_WORK`]).
    pub fn generate(seed: &[u8; SEED_LEN], k: &mut dyn Keccak, progress: Progress) -> Option<Self> {
        let mut key = Self::expand(seed);
        let th = Th(key.core.pk_seed);
        for i in 0..TOP_NODES {
            let ots = Ots { layer: 2, tree: 0, leaf: 0 };
            let first = (i as u32) << KEPT_HEIGHT;
            key.top[i] = key.core.ots_tree(&th, ots, KEPT_HEIGHT, first, &mut [], k, progress, |_, _| {})?;
        }
        key.pk_root = key.root();
        Some(key)
    }

    /// The key of `seed` from its cached top nodes ([`top_cache`](Self::top_cache)), at once. The
    /// nodes must be this seed's: check the public key.
    pub fn from_cache(seed: &[u8; SEED_LEN], cache: &[u8; TOP_CACHE_LEN]) -> Self {
        let mut key = Self::expand(seed);
        for (n, b) in key.top.iter_mut().zip(cache.chunks_exact(16)) {
            *n = node(b);
        }
        key.pk_root = key.root();
        key
    }

    /// The nodes to keep for [`from_cache`](Self::from_cache). Not secret.
    pub fn top_cache(&self) -> [u8; TOP_CACHE_LEN] {
        let mut out = [0u8; TOP_CACHE_LEN];
        Out(&mut out).nodes(&self.top);
        out
    }

    pub fn public(&self) -> [u8; PUBLIC_LEN] {
        let mut out = [0u8; PUBLIC_LEN];
        Out(&mut out).nodes(&[self.core.pk_seed, self.pk_root]);
        out
    }

    /// The top tree's root, from the cached nodes.
    fn root(&self) -> Node { kept_rest(&Th(self.core.pk_seed), Ots { layer: 2, tree: 0, leaf: 0 }, &self.top, 0, &mut []) }

    /// Signs `msg` ([`SIGN_WORK`]). `None` if `progress` stopped it, or the key's cached nodes
    /// don't match its seed.
    pub fn sign(
        &self,
        msg: &[u8; MESSAGE_LEN],
        sig: &mut [u8; SIG_LEN],
        k: &mut dyn Keccak,
        progress: Progress,
    ) -> Option<()> {
        self.sign_with(&self.core.randomizer(msg), msg, sig, k, progress)
    }

    /// Signs `msg` with that randomizer.
    fn sign_with(
        &self,
        r: &[u8; 16],
        msg: &[u8; MESSAGE_LEN],
        sig: &mut [u8; SIG_LEN],
        k: &mut dyn Keccak,
        progress: Progress,
    ) -> Option<()> {
        let th = &Th(self.core.pk_seed);
        let (idx, leaves) = digest(r, &self.public(), msg);
        let mut out = Out(sig);
        out.put(r);
        let mut m = self.core.fors(th, idx, &leaves, &mut out, k, progress)?;
        for layer in 0..2 {
            m = self.core.sign_whole(th, Ots::above(layer, idx), m, &mut out, k, progress)?;
        }
        self.core.sign_kept(th, Ots::above(2, idx), &self.top, m, &mut out, k, progress)?;
        Some(())
    }
}

/// Whether `sig` is `public`'s signature of `msg`.
pub fn verify(public: &[u8; PUBLIC_LEN], msg: &[u8; MESSAGE_LEN], sig: &[u8; SIG_LEN]) -> bool {
    let th = Th(node(&public[..16]));
    let (r, mut rest) = sig.split_at(16);
    let mut next = || {
        let (n, r) = rest.split_at(16);
        rest = r;
        node(n)
    };
    let (idx, leaves) = digest(r.try_into().unwrap(), public, msg);
    let climb = |adrs: Adrs, mut j: u32, mut n: Node, z: usize, sibling: Node| {
        let right = j & 1 == 1;
        j >>= 1;
        let (l, r) = if right { (sibling, n) } else { (n, sibling) };
        n = hash(th.two(adrs.at(z as u32 + 1, j), l, r));
        (j, n)
    };
    let ots = Ots::above(0, idx);
    let fors = ots.adrs(FORS_TREE);
    let mut roots = [[0u64; 2]; FORS_TREES];
    for (k, root) in roots.iter_mut().enumerate() {
        let mut j = ((k as u32) << FORS_HEIGHT) + leaves[k];
        let mut n = hash(th.one(fors.at(0, j), next()));
        for z in 0..FORS_HEIGHT {
            (j, n) = climb(fors, j, n, z, next());
        }
        *root = n;
    }
    let mut m = th.many(ots.adrs(FORS_ROOTS), roots.into_iter());
    for layer in 0..3 {
        let ots = Ots::above(layer, idx);
        let (c, r) = rest.split_at(4);
        rest = r;
        let Some(x) = codeword(hash(th.counted(ots.adrs(WOTS_ENC), m, u32::from_be_bytes(c.try_into().unwrap())))) else {
            return false;
        };
        let mut next = || {
            let (n, r) = rest.split_at(16);
            rest = r;
            node(n)
        };
        let chain = ots.adrs(WOTS_HASH);
        let mut ends = [[0u64; 2]; CHAINS];
        for (i, end) in ends.iter_mut().enumerate() {
            *end = next();
            for s in x[i] as u32..CHAIN_MAX {
                *end = hash(th.one(chain.at(i as u32, s), *end));
            }
        }
        let mut n = th.many(ots.adrs(WOTS_PK), ends.into_iter());
        let adrs = Adrs::new(ots.layer, ots.tree, TREE, 0);
        let mut j = ots.leaf;
        for z in 0..LAYER_HEIGHT[layer] {
            (j, n) = climb(adrs, j, n, z, next());
        }
        m = n;
    }
    m == node(&public[16..])
}
