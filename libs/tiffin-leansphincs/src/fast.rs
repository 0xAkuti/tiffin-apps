//! A key whose signatures take a third of the work, and that every leanSPHINCS verifier takes.
//! Not EthLib's signer: this is Tiffin's own variation, not reviewed by anyone else.
//!
//! - **Secret values eight at a time.** The reference hashes the seed for each; here one hash, used as
//!   the extendable-output function it is, gives eight. No one but the signer sees how they are made.
//! - **Signing with few hypertree leaves.** The signature's randomizer R picks, with the message, which
//!   of 2^26 leaves signs: the signer tries R after R until it is one of the first 2^13
//!   ([`TREES`] bottom trees of 256). What those need of the trees is made once, with the key.
//!
//! The price is how often the key may sign. Every signature opens 24 secret values of its leaf's
//! FORS key, and a forger needs a message whose 24 are all open. With the reference's limit
//! of 2^30 signatures a leaf signs 16 times on average; here it is 8 times at [`FAST_LIMIT`]. A forger's
//! message must also pick one of these leaves, 1 in 2^13. By the same estimate (the expected chance of a
//! random message over the number of times its leaf signed) that is 2^-158, against the
//! reference's 2^-130; its 16-byte hashes hold either to 2^-128. Past the limit it falls fast: **the caller
//! must count**.
//!
//! The upper layers' one-time keys sign the same nodes every time, and what is made again is checked
//! against what was kept, so a fault can't make them sign something else.

use alloc::boxed::Box;

use crate::keccak::Keccak;
use crate::*;

/// Signatures a [`FastKey`] may make.
pub const FAST_LIMIT: u32 = 1 << 16;

/// Bottom trees that sign: a power of two, at most 256.
const TREES: usize = 32;
const TREES_HEIGHT: usize = TREES.trailing_zeros() as usize;

const LEAF: u32 = Secrets::Eight.cost(64 * 3 + 8, 64);
/// Work (Keccak permutations, about) of making a fast key; the counter searches (480,000) aren't counted.
pub const FAST_KEYGEN_WORK: u32 = ((1 << TOP) + ((1 + TREES as u32) << LOWER)) * LEAF;
/// Work of a signature; the searches (23,000 on average) aren't counted.
pub const FAST_SIGN_WORK: u32 =
    Secrets::Eight.cost(FORS_TREES as u32 * 2 << FORS_HEIGHT, (FORS_TREES as u32) << FORS_HEIGHT) + (LEAF << KEPT_HEIGHT);

/// What [`FastKey::cache`] gives to be kept.
pub const FAST_CACHE_LEN: usize =
    16 * (1 + TOP + TREES + (LOWER - TREES_HEIGHT)) + 4 + TREES * (16 * KEPT + 4);

#[derive(Clone, Copy)]
struct Bottom {
    /// Its nodes at `KEPT_HEIGHT`.
    nodes: [Node; KEPT],
    /// The counter its root is signed with.
    counter: u32,
}

pub struct FastKey {
    core: Core,
    pk_root: Node,
    /// The top tree's siblings on the way up from leaf 0, and the counter the middle tree's root is signed with.
    top_path: [Node; TOP],
    top_counter: u32,
    /// The middle tree's first leaves (each signs a bottom tree), and the siblings above them.
    middle: [Node; TREES],
    middle_path: [Node; LOWER - TREES_HEIGHT],
    bottoms: [Bottom; TREES],
}

const TOP_KEY: Ots = Ots { layer: 2, tree: 0, leaf: 0 };

fn middle_key(leaf: u32) -> Ots { Ots { layer: 1, tree: 0, leaf } }

impl FastKey {
    #[inline(never)]
    fn expand(seed: &[u8; SEED_LEN]) -> Box<Self> {
        // nothing in common with the reference key of the same seed
        let mut own = keccak256(&[b"tiffin.leansphincs.fast.v1", seed]);
        let key = Box::new(FastKey {
            core: Core::new(&own, Secrets::Eight),
            pk_root: [0; 2],
            top_path: [[0; 2]; TOP],
            top_counter: 0,
            middle: [[0; 2]; TREES],
            middle_path: [[0; 2]; LOWER - TREES_HEIGHT],
            bottoms: [Bottom { nodes: [[0; 2]; KEPT], counter: 0 }; TREES],
        });
        own.zeroize();
        key
    }

    /// Makes the key of `seed` ([`FAST_KEYGEN_WORK`]).
    pub fn generate(seed: &[u8; SEED_LEN], k: &mut dyn Keccak, progress: Progress) -> Option<Box<Self>> {
        let mut key = Self::expand(seed);
        let FastKey { core, pk_root, top_path, top_counter, middle, middle_path, bottoms } = &mut *key;
        let th = &Th(core.pk_seed);
        *pk_root = core.ots_tree(th, TOP_KEY, TOP, 0, top_path, k, progress, |_, _| {})?;
        let mut path = [[0; 2]; LOWER];
        let root = core.ots_tree(th, middle_key(0), LOWER, 0, &mut path, k, progress, |leaf, n| {
            if let Some(kept) = middle.get_mut(leaf as usize) {
                *kept = n;
            }
        })?;
        middle_path.copy_from_slice(&path[TREES_HEIGHT..]);
        *top_counter = counter(th, TOP_KEY.adrs(WOTS_ENC), root, k, progress)?.0;
        for (b, bottom) in bottoms.iter_mut().enumerate() {
            let b = b as u32;
            let ots = Ots { layer: 0, tree: b, leaf: 0 };
            for (part, n) in bottom.nodes.iter_mut().enumerate() {
                let first = (part as u32) << KEPT_HEIGHT;
                *n = core.ots_tree(th, ots, KEPT_HEIGHT, first, &mut [], k, progress, |_, _| {})?;
            }
            let root = kept_rest(th, ots, &bottom.nodes, 0, &mut []);
            bottom.counter = counter(th, middle_key(b).adrs(WOTS_ENC), root, k, progress)?.0;
        }
        Some(key)
    }

    /// The key of `seed` from its [`cache`](Self::cache), at once. If the cache isn't this seed's,
    /// [`sign`](Self::sign) refuses or [`verify`] does.
    pub fn from_cache(seed: &[u8; SEED_LEN], cache: &[u8; FAST_CACHE_LEN]) -> Box<Self> {
        let mut key = Self::expand(seed);
        let mut rest = &cache[..];
        let mut take = |n: usize| {
            let (now, r) = rest.split_at(n);
            rest = r;
            now
        };
        key.pk_root = node(take(16));
        key.top_path.iter_mut().for_each(|n| *n = node(take(16)));
        key.middle.iter_mut().for_each(|n| *n = node(take(16)));
        key.middle_path.iter_mut().for_each(|n| *n = node(take(16)));
        key.top_counter = u32::from_be_bytes(take(4).try_into().unwrap());
        for b in &mut key.bottoms {
            b.nodes.iter_mut().for_each(|n| *n = node(take(16)));
            b.counter = u32::from_be_bytes(take(4).try_into().unwrap());
        }
        key
    }

    /// What to keep for [`from_cache`](Self::from_cache). Not secret.
    pub fn cache(&self) -> Box<[u8; FAST_CACHE_LEN]> {
        let mut all = Box::new([0u8; FAST_CACHE_LEN]);
        let mut out = Out(&mut all[..]);
        out.nodes(&[self.pk_root]);
        out.nodes(&self.top_path);
        out.nodes(&self.middle);
        out.nodes(&self.middle_path);
        out.put(&self.top_counter.to_be_bytes());
        for b in &self.bottoms {
            out.nodes(&b.nodes);
            out.put(&b.counter.to_be_bytes());
        }
        all
    }

    pub fn public(&self) -> [u8; PUBLIC_LEN] {
        let mut out = [0u8; PUBLIC_LEN];
        Out(&mut out).nodes(&[self.core.pk_seed, self.pk_root]);
        out
    }

    /// The first randomizer that has one of our leaves sign `msg`.
    fn randomizer(&self, msg: &[u8; MESSAGE_LEN], k: &mut dyn Keccak, progress: Progress) -> Option<[u8; 16]> {
        randomizer_for(&self.public(), msg, node(&self.core.randomizer(msg)), |middle| middle == 0, ours, k, progress)
    }

    /// Signs `msg` ([`FAST_SIGN_WORK`]), always with the same signature. `None` if `progress`
    /// stopped it, or the cache isn't this key's. Keep count of the signatures: [`FAST_LIMIT`].
    pub fn sign(
        &self,
        msg: &[u8; MESSAGE_LEN],
        sig: &mut [u8; SIG_LEN],
        k: &mut dyn Keccak,
        progress: Progress,
    ) -> Option<()> {
        let th = &Th(self.core.pk_seed);
        let r = self.randomizer(msg, k, progress)?;
        let (idx, leaves) = digest(&r, &self.public(), msg);
        if !ours(idx) {
            return None;
        }
        let mut out = Out(sig);
        out.put(&r);
        let m = self.core.fors(th, idx, &leaves, &mut out, k, progress)?;

        let ots = Ots::above(0, idx);
        let bottom = &self.bottoms[ots.tree as usize];
        let m = self.core.sign_kept(th, ots, &bottom.nodes, m, &mut out, k, progress)?;

        // the middle tree, from what was kept
        let ots = middle_key(ots.tree);
        let mut y = [[0u64; 2]; CHAINS];
        if self.core.signed(th, ots, bottom.counter, m, &mut y, k)? != self.middle[ots.leaf as usize] {
            return None;
        }
        let adrs = Adrs::new(1, 0, TREE, 0);
        let mut path = [[0u64; 2]; LOWER];
        let mut m = tree(
            TREES_HEIGHT,
            0,
            ots.leaf,
            &mut path[..TREES_HEIGHT],
            |i| Some(self.middle[i as usize]),
            |z, j, l, r| hash(th.two(adrs.at(z as u32, j), l, r)),
        )?;
        for (z, n) in self.middle_path.iter().enumerate() {
            path[TREES_HEIGHT + z] = *n;
            m = hash(th.two(adrs.at((TREES_HEIGHT + z + 1) as u32, 0), m, *n));
        }
        out.layer(bottom.counter, &y, &path);

        // the top tree: its first leaf
        let root = self.core.sign_ready(th, TOP_KEY, self.top_counter, &self.top_path, m, &mut out, k)?;
        (root == self.pk_root).then_some(())
    }
}

/// Whether this leaf of the hypertree is one that signs.
fn ours(idx: u32) -> bool { (idx as usize) < TREES << LOWER }

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn wots(core: &Core, ots: Ots) -> [Node; CHAINS] {
        let mut v = [[0; 2]; CHAINS];
        core.secrets(&Th(core.pk_seed), &mut Soft::new(), 0, |i| ots.adrs(WOTS_PRF).at(i, 0), &mut v);
        v
    }

    /// Against another Keccak: secret `i` is bytes `16 * (i % 8)..` of
    /// Keccak(PK.seed | address, whose last words are `i / 8` and 0 | seed) squeezed for 128 bytes.
    #[test]
    fn secrets_are_the_squeezed_hash() {
        use sha3::Digest;
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8 * 3 + 1);
        let key = FastKey::expand(&seed);
        let own = keccak256(&[b"tiffin.leansphincs.fast.v1", &seed]);
        let got = wots(&key.core, Ots { layer: 1, tree: 2, leaf: 3 });
        for (i, n) in got.iter().enumerate() {
            let mut m = bytes(key.core.pk_seed).to_vec();
            for w in [1u32, 0, 0, 2, WOTS_PRF, 3, i as u32 / 8, 0] {
                m.extend(w.to_be_bytes());
            }
            m.extend(own);
            // the whole state after the last permutation
            let state = sha3::Keccak256Full::digest(&m);
            assert_eq!(bytes(*n), state[16 * (i % 8)..][..16], "{i}");
        }
    }

    #[test]
    fn no_secret_is_used_twice() {
        let key = FastKey::expand(&[9; 32]);
        let core = &key.core;
        let th = Th(core.pk_seed);
        let mut seen = HashSet::new();
        let mut all = 0;
        let mut add = |v: &[Node]| {
            all += v.len();
            seen.extend(v.iter().copied());
        };
        for leaf in 0..1024 {
            add(&wots(core, Ots { leaf, ..TOP_KEY }));
        }
        for leaf in 0..256 {
            add(&wots(core, middle_key(leaf)));
            for tree in 0..TREES as u32 {
                add(&wots(core, Ots { layer: 0, tree, leaf }));
            }
        }
        for idx in [0, 1, 255, 256, (TREES as u32 * 256) - 1] {
            let prf = Ots::above(0, idx).adrs(FORS_PRF);
            for part in 0..(FORS_TREES << FORS_HEIGHT) / BATCH {
                let mut v = [[0; 2]; BATCH];
                core.secrets(&th, &mut Soft::new(), (part * BATCH) as u32, |i| prf.at(0, i), &mut v);
                add(&v);
            }
        }
        assert_eq!(seen.len(), all);
        assert_eq!(all, 64 * (1024 + 256 * 33) + 5 * 24 * 1024);
    }

    #[test]
    fn only_our_leaves_sign() {
        let key = FastKey::expand(&[9; 32]);
        let mut trees = HashSet::new();
        for m in 0..20 {
            let r = key.randomizer(&[m; 32], &mut Soft::new(), &mut |_| true).unwrap();
            let idx = digest(&r, &key.public(), &[m; 32]).0;
            assert!(ours(idx));
            trees.insert(idx >> 8);
        }
        assert!(trees.len() > 8, "{trees:?}");
    }
}
