//! Signatures of the reference key, with much of their work done before the message is known.
//! Every verifier takes them; the public key is the same. Not EthLib's signer: Tiffin's own variation,
//! not reviewed by anyone else.
//!
//! The randomizer R picks, with the message, which leaf of the hypertree signs. The trees above that leaf
//! don't depend on the message. So the signer makes some ([`AHEAD`]) lower trees and what is above them
//! while it has nothing else to do, and then tries R after R until a leaf of one of them is picked.
//!
//! Unlike the [`FastKey`](crate::FastKey), this takes nothing from the key's 2^30 signatures, because of two rules:
//! - Which tree is prepared is chosen at random, all 2^18 alike, before the message is known.
//! - It signs once, at most: it is gone as soon as an R is found for it, whether or not the signature is handed out.
//!
//! So the leaves that sign are spread as they are without this: each is a random one, whatever the messages
//! are, and what R was passed over for says nothing of the FORS leaves it opens, which are other bits of
//! the digest. Trees are kept in RAM only, so that no backup brings one back.

use alloc::vec::Vec;

use crate::*;

/// Most prepared trees.
pub const AHEAD: usize = 16;
/// With fewer, finding an R takes longer than the lower tree; then one is found for a middle tree only.
const WORTH: usize = 5;
/// Of 2^26 leaves.
const LOWER_TREES: u32 = 1 << (LOWER + TOP);
const TAG: &[u8] = b"tiffin.leansphincs.ahead.v1";

/// A lower tree, and what a signature needs of those above it.
struct Prepared {
    tree: u32,
    /// The lower and middle tree's nodes at `KEPT_HEIGHT`.
    lower: [Node; KEPT],
    middle: [Node; KEPT],
    /// The counter the lower tree's root is signed with, and the siblings on the way up the middle tree.
    middle_counter: u32,
    middle_path: [Node; LOWER],
    /// The same for the middle tree's.
    top_counter: u32,
    top_path: [Node; TOP],
}

impl Prepared {
    fn lower_key(&self) -> Ots { Ots { layer: 0, tree: self.tree, leaf: 0 } }

    fn middle_key(&self) -> Ots { Ots::above(1, self.tree << LOWER) }

    fn top_key(&self) -> Ots { Ots::above(2, self.tree << LOWER) }
}

/// One in the making.
struct Draft {
    prepared: Prepared,
    /// Steps done.
    done: usize,
}

const LOWER_SIGNED: usize = KEPT;
const MIDDLE: usize = LOWER_SIGNED + 1;
const MIDDLE_SIGNED: usize = MIDDLE + KEPT;
const ALL: usize = MIDDLE_SIGNED + 2;

impl Draft {
    /// The next step; `None` if `progress` stopped it.
    fn step(&mut self, key: &SecretKey, k: &mut dyn Keccak, progress: Progress) -> Option<()> {
        let th = &Th(key.core.pk_seed);
        let p = &mut self.prepared;
        let (lower, middle, top) = (p.lower_key(), p.middle_key(), p.top_key());
        let part = |ots, part: usize, path: &mut [Node], k: &mut dyn Keccak, progress: Progress| {
            key.core.ots_tree(th, ots, KEPT_HEIGHT, (part << KEPT_HEIGHT) as u32, path, k, progress, |_, _| {})
        };
        match self.done {
            n @ ..LOWER_SIGNED => p.lower[n] = part(lower, n, &mut [], k, progress)?,
            LOWER_SIGNED => {
                let root = kept_rest(th, lower, &p.lower, 0, &mut []);
                p.middle_counter = counter(th, middle.adrs(WOTS_ENC), root, k, progress)?.0;
            }
            n @ MIDDLE..MIDDLE_SIGNED => {
                p.middle[n - MIDDLE] = part(middle, n - MIDDLE, &mut p.middle_path[..KEPT_HEIGHT], k, progress)?;
            }
            MIDDLE_SIGNED => {
                let root = kept_rest(th, middle, &p.middle, middle.leaf >> KEPT_HEIGHT, &mut p.middle_path[KEPT_HEIGHT..]);
                p.top_counter = counter(th, top.adrs(WOTS_ENC), root, k, progress)?.0;
            }
            _ => {
                let at = top.leaf >> KEPT_HEIGHT;
                part(top, at as usize, &mut p.top_path[..KEPT_HEIGHT], k, progress)?;
                kept_rest(th, top, &key.top, at, &mut p.top_path[KEPT_HEIGHT..]);
            }
        }
        self.done += 1;
        Some(())
    }
}

/// Prepared trees of one [`SecretKey`].
pub struct Ahead {
    ready: Vec<Prepared>,
    draft: Option<Draft>,
    /// Changed by everything random, so that no choice is made twice if the caller's randomness fails.
    mixed: [u8; 32],
}

impl Drop for Ahead {
    fn drop(&mut self) { self.mixed.zeroize(); }
}

impl Default for Ahead {
    fn default() -> Self { Self::new() }
}

impl Ahead {
    pub fn new() -> Self { Ahead { ready: Vec::with_capacity(AHEAD), draft: None, mixed: [0; 32] } }

    /// Trees that are ready.
    pub fn len(&self) -> usize { self.ready.len() }

    pub fn is_empty(&self) -> bool { self.ready.is_empty() }

    pub fn is_full(&self) -> bool { self.ready.len() >= AHEAD }

    /// Forgets all trees.
    pub fn clear(&mut self) {
        self.ready.clear();
        self.draft = None;
    }

    /// 32 bytes no one else can know.
    fn mix(&mut self, key: &SecretKey, random: &[u8; 32], msg: &[u8]) -> [u8; 32] {
        self.mixed = keccak256(&[TAG, &[0], &key.core.prf, &self.mixed, random, msg]);
        keccak256(&[TAG, &[1], &key.core.prf, &self.mixed])
    }

    /// Does a small part (a 35th) of a tree's work. `random`: 32 random bytes, for a new tree. `None` if
    /// there are none, or `progress` stopped it, which loses this part only.
    pub fn prepare(
        &mut self,
        key: &SecretKey,
        random: impl FnOnce() -> Option<[u8; 32]>,
        k: &mut dyn Keccak,
        progress: Progress,
    ) -> Option<()> {
        if self.is_full() {
            return Some(());
        }
        if self.draft.is_none() {
            let r = self.mix(key, &random()?, &[]);
            self.draft = Some(Draft {
                prepared: Prepared {
                    tree: u32::from_le_bytes(r[..4].try_into().unwrap()) % LOWER_TREES,
                    lower: [[0; 2]; KEPT],
                    middle: [[0; 2]; KEPT],
                    middle_counter: 0,
                    middle_path: [[0; 2]; LOWER],
                    top_counter: 0,
                    top_path: [[0; 2]; TOP],
                },
                done: 0,
            });
        }
        self.draft.as_mut()?.step(key, k, progress)?;
        if let Some(d) = self.draft.take_if(|d| d.done == ALL) {
            self.ready.push(d.prepared);
        }
        Some(())
    }

    /// Signs `msg` with one of the trees, which is then gone; with none, as [`SecretKey::sign`]. `random`:
    /// 32 random bytes. `None` if `progress` stopped it, or the key or a tree is wrong.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        &mut self,
        key: &SecretKey,
        msg: &[u8; MESSAGE_LEN],
        random: &[u8; 32],
        sig: &mut [u8; SIG_LEN],
        k: &mut dyn Keccak,
        progress: Progress,
    ) -> Option<()> {
        if self.is_empty() {
            return key.sign(msg, sig, k, progress);
        }
        let th = &Th(key.core.pk_seed);
        let public = key.public();
        let first = node(&self.mix(key, random, msg)[..16]);
        // a lower tree's number begins with its middle tree's
        let lower = self.ready.len() >= WORTH;
        let same = |p: &Prepared, idx: u32| if lower { p.tree == idx >> LOWER } else { p.tree >> LOWER == idx >> (2 * LOWER) };
        let ready = &self.ready;
        let r = randomizer_for(
            &public,
            msg,
            first,
            |middle| ready.iter().any(|p| p.tree >> LOWER == middle),
            |idx| ready.iter().any(|p| same(p, idx)),
            k,
            progress,
        )?;
        let (idx, leaves) = digest(&r, &public, msg);
        let p = self.ready.swap_remove(self.ready.iter().position(|p| same(p, idx))?);
        // what needn't be done any more
        if !progress((1 + lower as u32) * LEAF_COST << LOWER) {
            return None;
        }

        let mut out = Out(sig);
        out.put(&r);
        let core = &key.core;
        let mut m = core.fors(th, idx, &leaves, &mut out, k, progress)?;
        let (bottom, middle) = (Ots::above(0, idx), Ots::above(1, idx));
        if lower {
            m = core.sign_kept(th, bottom, &p.lower, m, &mut out, k, progress)?;
            m = core.sign_ready(th, middle, p.middle_counter, &p.middle_path, m, &mut out, k)?;
            if m != kept_rest(th, middle, &p.middle, 0, &mut []) {
                return None;
            }
        } else {
            m = core.sign_whole(th, bottom, m, &mut out, k, progress)?;
            m = core.sign_kept(th, middle, &p.middle, m, &mut out, k, progress)?;
        }
        let root = core.sign_ready(th, Ots::above(2, idx), p.top_counter, &p.top_path, m, &mut out, k)?;
        (root == key.pk_root).then_some(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn fill(a: &mut Ahead, key: &SecretKey, n: usize) {
        while a.len() < n {
            a.prepare(key, || Some([1; 32]), &mut Soft::new(), &mut |_| true).unwrap();
        }
    }

    /// With the same R, these are the reference's signatures; every tree is used once; they are all different,
    /// even though the randomness here is always the same.
    #[test]
    fn signs_as_the_reference_and_uses_a_tree_once() {
        let key = SecretKey::generate(&[7; 32], &mut Soft::new(), &mut |_| true).unwrap();
        let mut a = Ahead::new();
        let n = 10;
        fill(&mut a, &key, n);
        let trees: HashSet<u32> = a.ready.iter().map(|p| p.tree).collect();
        assert_eq!(trees.len(), n);
        assert!(trees.iter().all(|&t| t < LOWER_TREES) && trees.iter().any(|&t| t >= LOWER_TREES / 2));
        let mut used = HashSet::new();
        let mut randomizers = HashSet::new();
        let msg = [3; 32];
        for left in (0..n).rev() {
            let before: Vec<u32> = a.ready.iter().map(|p| p.tree).collect();
            let mut sig = [0; SIG_LEN];
            a.sign(&key, &msg, &[2; 32], &mut sig, &mut Soft::new(), &mut |_| true).unwrap();
            assert!(verify(&key.public(), &msg, &sig), "{left}");
            assert_eq!(a.len(), left);
            let r: [u8; 16] = sig[..16].try_into().unwrap();
            assert!(randomizers.insert(r));
            let gone: Vec<u32> = before.into_iter().filter(|t| a.ready.iter().all(|p| p.tree != *t)).collect();
            assert_eq!(gone.len(), 1);
            assert!(used.insert(gone[0]));
            let idx = digest(&r, &key.public(), &msg).0;
            assert_eq!(idx >> 16, gone[0] >> 8);
            assert_eq!(idx >> 8 == gone[0], left + 1 >= WORTH);
            let mut reference = [0; SIG_LEN];
            key.sign_with(&r, &msg, &mut reference, &mut Soft::new(), &mut |_| true).unwrap();
            assert!(reference == sig, "{left}");
        }
        // none left: the reference
        let (mut sig, mut reference) = ([0; SIG_LEN], [0; SIG_LEN]);
        a.sign(&key, &msg, &[2; 32], &mut sig, &mut Soft::new(), &mut |_| true).unwrap();
        key.sign(&msg, &mut reference, &mut Soft::new(), &mut |_| true).unwrap();
        assert!(sig == reference);
    }

    /// A signature that is stopped costs its tree; a step that is stopped is done again.
    #[test]
    fn stopping() {
        let key = SecretKey::generate(&[7; 32], &mut Soft::new(), &mut |_| true).unwrap();
        let mut a = Ahead::new();
        fill(&mut a, &key, 1);
        let mut calls = 0;
        // every step is stopped at its first call, then done
        while a.len() < 2 {
            calls += 1;
            let step = a.draft.as_ref().map_or(0, |d| d.done);
            assert!(a.prepare(&key, || Some([1; 32]), &mut Soft::new(), &mut |_| false).is_none());
            assert_eq!(a.draft.as_ref().map_or(0, |d| d.done), step);
            a.prepare(&key, || Some([1; 32]), &mut Soft::new(), &mut |_| true).unwrap();
        }
        assert_eq!(calls, ALL);
        assert!(a.prepare(&key, || None, &mut Soft::new(), &mut |_| true).is_none());

        let mut sig = [0; SIG_LEN];
        let mut sign = |a: &mut Ahead, stop: u32| {
            a.sign(&key, &[3; 32], &[2; 32], &mut sig, &mut Soft::new(), &mut |n| n < stop).map(|()| verify(&key.public(), &[3; 32], &sig))
        };
        assert_eq!(sign(&mut a, 1), None);
        assert_eq!(a.len(), 1);
        assert_eq!(sign(&mut a, u32::MAX), Some(true));
        assert!(a.is_empty());
    }

    /// A tree that went wrong signs nothing, or it doesn't matter.
    #[test]
    fn a_wrong_tree_signs_nothing() {
        let key = SecretKey::generate(&[7; 32], &mut Soft::new(), &mut |_| true).unwrap();
        let wrongs: [fn(&mut Prepared); 5] = [
            |p| p.lower.iter_mut().for_each(|n| n[0] ^= 1),
            |p| p.middle.iter_mut().for_each(|n| n[1] ^= 1),
            |p| p.middle_counter ^= 1,
            |p| p.middle_path[7][0] ^= 1,
            |p| p.top_path[0][0] ^= 1,
        ];
        for (i, wrong) in wrongs.into_iter().enumerate() {
            let mut a = Ahead::new();
            fill(&mut a, &key, WORTH);
            a.ready.iter_mut().for_each(wrong);
            let mut sig = [0; SIG_LEN];
            assert!(a.sign(&key, &[3; 32], &[2; 32], &mut sig, &mut Soft::new(), &mut |_| true).is_none(), "{i}");
        }
    }
}
