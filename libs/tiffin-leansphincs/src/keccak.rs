//! Keccak-f[1600], and the Keccak-256 (the EVM's, padding 0x01) calls leanSPHINCS makes.

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000, 0x000000000000808b,
    0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008a, 0x0000000000000088,
    0x0000000080008009, 0x000000008000000a, 0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

/// The 25 lanes of Keccak-f[1600].
pub type State = [u64; 25];
/// States of a batch.
pub const BATCH: usize = 128;

/// Many chains of hashes at once: the first hash of each is of the head's state, changed by its job's
/// lanes, and every later one of the result before it.
///
/// What the chains of a batch have in common, in lanes: the first hash's state (25), then lanes 4 to
/// 10 of the second, third and fourth hash's (7 each; their other lanes are the first's).
pub type Head = [u64; HEAD];
const HEAD: usize = 64;
/// What is a chain's own: XORed into lanes 4 to 9 of its first hash's state. Of the later ones, lanes 4 and 5
/// get the same, and 6 and 7 the first two lanes of the last result. The last hash's first two
/// lanes come back in the job's first two.
pub type Job = [u64; 6];
/// Chains of a batch.
pub const JOBS: usize = 512;
/// Most hashes of a chain.
pub const STEPS: usize = 4;
const _: () = assert!(HEAD + JOBS * 6 <= BATCH * 25);

/// Where a signature's many Keccak permutations are done, a batch at a time.
pub trait Keccak {
    /// Room for [`BATCH`] states.
    fn states(&mut self) -> &mut [State];
    /// Keccak-f on the first `n` states. Only the first `lanes` lanes of each result are used.
    fn permute(&mut self, n: usize, lanes: usize);
    /// Room for the head and [`JOBS`] jobs of chains, in the memory of [`states`](Self::states).
    fn chains(&mut self) -> (&mut Head, &mut [Job]);
    /// The first `n` chains, of `steps` hashes each. Head and jobs are as they were, but for the results.
    fn run(&mut self, n: usize, steps: usize);
}

/// The memory of [`Keccak::states`] as that of [`Keccak::chains`].
pub fn split(states: &mut [State]) -> (&mut Head, &mut [Job]) {
    let (head, jobs) = states.as_flattened_mut().split_at_mut(HEAD);
    (head.try_into().unwrap(), jobs.as_chunks_mut().0)
}

/// Writes the head of chains whose hashes' states are `steps`.
pub fn set_head(head: &mut Head, steps: &[State]) {
    head[..25].copy_from_slice(&steps[0]);
    for (seven, s) in head[25..].chunks_exact_mut(7).zip(&steps[1..]) {
        debug_assert!(s[..4] == steps[0][..4] && s[11..] == steps[0][11..]);
        seven.copy_from_slice(&s[4..11]);
    }
}

/// Chains by the CPU.
pub fn run(head: &Head, jobs: &mut [Job], steps: usize) {
    for job in jobs {
        let mut last = [job[2], job[3]];
        for step in 0..steps {
            let mut a: State = head[..25].try_into().unwrap();
            if step > 0 {
                a[4..11].copy_from_slice(&head[18 + 7 * step..][..7]);
            }
            let [x, y] = if step > 0 { [0; 2] } else { [job[4], job[5]] };
            for (l, x) in a[4..10].iter_mut().zip([job[0], job[1], last[0], last[1], x, y]) {
                *l ^= x;
            }
            last = f1600_16(&mut a);
        }
        job[..2].copy_from_slice(&last);
    }
}

/// Keccak-f on each state by the CPU; only the first `lanes` lanes of each result are set.
pub fn permute(states: &mut [State], lanes: usize) {
    for s in states {
        if lanes > 2 {
            f1600(s);
            continue;
        }
        let [a, b] = f1600_16(s);
        s[0] = a;
        s[1] = b;
    }
}

/// The CPU.
pub struct Soft([State; BATCH]);

impl Soft {
    pub const fn new() -> Self { Soft([[0; 25]; BATCH]) }
}

impl Default for Soft {
    fn default() -> Self { Self::new() }
}

impl Keccak for Soft {
    fn states(&mut self) -> &mut [State] { &mut self.0 }

    fn permute(&mut self, n: usize, lanes: usize) { permute(&mut self.0[..n], lanes) }

    fn chains(&mut self) -> (&mut Head, &mut [Job]) { split(&mut self.0) }

    fn run(&mut self, n: usize, steps: usize) {
        let (head, jobs) = self.chains();
        run(head, &mut jobs[..n], steps);
    }
}

/// Rate of Keccak-256 in lanes (136 bytes).
pub const RATE: usize = 17;
pub const LAST: u64 = 0x80 << 56;

/// Keccak-f[1600].
#[cfg(not(target_arch = "riscv32"))]
pub fn f1600(a: &mut [u64; 25]) { rounds(a, &RC) }

/// Keccak-f[1600], the first two lanes of its result only.
#[cfg(not(target_arch = "riscv32"))]
#[inline(always)]
pub fn f1600_16(a: &mut [u64; 25]) -> [u64; 2] {
    rounds(a, &RC[..23]);
    last_round_16(a)
}

#[cfg(target_arch = "riscv32")]
mod rv32 {
    use core::mem::MaybeUninit;

    core::arch::global_asm!(include_str!("../asm/keccak_rv32.S"));

    unsafe extern "C" {
        fn tiffin_keccak_rv32(state: *mut u64, buffer: *mut u64, first: *const u64, end: *const u64);
    }

    /// The lanes the assembly keeps complemented.
    #[inline(always)]
    fn flip(a: &mut [u64; 25]) {
        for i in [1, 2, 8, 12, 17, 20] {
            a[i] = !a[i];
        }
    }

    /// Keccak-f[1600].
    pub fn f1600(a: &mut [u64; 25]) {
        let mut b = MaybeUninit::<[u64; 25]>::uninit();
        flip(a);
        let rc = super::RC.as_ptr_range();
        // safety: both are 25 lanes; 24 rounds end in `a`
        unsafe { tiffin_keccak_rv32(a.as_mut_ptr(), b.as_mut_ptr().cast(), rc.start, rc.end) };
        flip(a);
    }

    /// Keccak-f[1600], the first two lanes of its result only.
    #[inline(always)]
    pub fn f1600_16(a: &mut [u64; 25]) -> [u64; 2] {
        let mut b = MaybeUninit::<[u64; 25]>::uninit();
        flip(a);
        let rc = super::RC[..23].as_ptr_range();
        // safety: both are 25 lanes; every round writes a whole buffer, and 23 rounds end in `b`
        let b = unsafe {
            tiffin_keccak_rv32(a.as_mut_ptr(), b.as_mut_ptr().cast(), rc.start, rc.end);
            b.assume_init_mut()
        };
        flip(b);
        super::last_round_16(b)
    }
}

#[cfg(target_arch = "riscv32")]
pub use rv32::{f1600, f1600_16};

/// The last round's first two lanes.
#[inline(always)]
fn last_round_16(a: &[u64; 25]) -> [u64; 2] {
    let c = |x: usize| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    let (c0, c1, c2, c3, c4) = (c(0), c(1), c(2), c(3), c(4));
    let b0 = a[0] ^ c4 ^ c1.rotate_left(1);
    let b1 = (a[6] ^ c0 ^ c2.rotate_left(1)).rotate_left(44);
    let b2 = (a[12] ^ c1 ^ c3.rotate_left(1)).rotate_left(43);
    let b3 = (a[18] ^ c2 ^ c4.rotate_left(1)).rotate_left(21);
    [b0 ^ (!b1 & b2) ^ RC[23], b1 ^ (!b2 & b3)]
}

#[cfg(not(target_arch = "riscv32"))]
fn rounds(a: &mut [u64; 25], rc: &[u64]) {
    for &rc in rc {
        // theta
        let c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        let c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        let c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        let c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        let c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);
        // rho, pi
        let b0 = a[0] ^ d0;
        let b1 = (a[6] ^ d1).rotate_left(44);
        let b2 = (a[12] ^ d2).rotate_left(43);
        let b3 = (a[18] ^ d3).rotate_left(21);
        let b4 = (a[24] ^ d4).rotate_left(14);
        let b5 = (a[3] ^ d3).rotate_left(28);
        let b6 = (a[9] ^ d4).rotate_left(20);
        let b7 = (a[10] ^ d0).rotate_left(3);
        let b8 = (a[16] ^ d1).rotate_left(45);
        let b9 = (a[22] ^ d2).rotate_left(61);
        let b10 = (a[1] ^ d1).rotate_left(1);
        let b11 = (a[7] ^ d2).rotate_left(6);
        let b12 = (a[13] ^ d3).rotate_left(25);
        let b13 = (a[19] ^ d4).rotate_left(8);
        let b14 = (a[20] ^ d0).rotate_left(18);
        let b15 = (a[4] ^ d4).rotate_left(27);
        let b16 = (a[5] ^ d0).rotate_left(36);
        let b17 = (a[11] ^ d1).rotate_left(10);
        let b18 = (a[17] ^ d2).rotate_left(15);
        let b19 = (a[23] ^ d3).rotate_left(56);
        let b20 = (a[2] ^ d2).rotate_left(62);
        let b21 = (a[8] ^ d3).rotate_left(55);
        let b22 = (a[14] ^ d4).rotate_left(39);
        let b23 = (a[15] ^ d0).rotate_left(41);
        let b24 = (a[21] ^ d1).rotate_left(2);
        // chi, iota
        a[0] = b0 ^ (!b1 & b2) ^ rc;
        a[1] = b1 ^ (!b2 & b3);
        a[2] = b2 ^ (!b3 & b4);
        a[3] = b3 ^ (!b4 & b0);
        a[4] = b4 ^ (!b0 & b1);
        a[5] = b5 ^ (!b6 & b7);
        a[6] = b6 ^ (!b7 & b8);
        a[7] = b7 ^ (!b8 & b9);
        a[8] = b8 ^ (!b9 & b5);
        a[9] = b9 ^ (!b5 & b6);
        a[10] = b10 ^ (!b11 & b12);
        a[11] = b11 ^ (!b12 & b13);
        a[12] = b12 ^ (!b13 & b14);
        a[13] = b13 ^ (!b14 & b10);
        a[14] = b14 ^ (!b10 & b11);
        a[15] = b15 ^ (!b16 & b17);
        a[16] = b16 ^ (!b17 & b18);
        a[17] = b17 ^ (!b18 & b19);
        a[18] = b18 ^ (!b19 & b15);
        a[19] = b19 ^ (!b15 & b16);
        a[20] = b20 ^ (!b21 & b22);
        a[21] = b21 ^ (!b22 & b23);
        a[22] = b22 ^ (!b23 & b24);
        a[23] = b23 ^ (!b24 & b20);
        a[24] = b24 ^ (!b20 & b21);
    }
}

/// Keccak-256 of any bytes (the few hashes of a signature that aren't tweakable hashes).
pub fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    let mut a = [0u64; 25];
    let mut n = 0;
    for &b in parts.iter().flat_map(|p| p.iter()) {
        a[n / 8] ^= (b as u64) << (8 * (n % 8));
        n += 1;
        if n == RATE * 8 {
            f1600(&mut a);
            n = 0;
        }
    }
    a[n / 8] ^= 1 << (8 * (n % 8));
    a[RATE - 1] ^= LAST;
    f1600(&mut a);
    let mut out = [0u8; 32];
    for (o, l) in out.chunks_exact_mut(8).zip(a) {
        o.copy_from_slice(&l.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_short_one_is_the_start_of_the_whole() {
        let mut a: [u64; 25] = core::array::from_fn(|i| (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let short = super::f1600_16(&mut a.clone());
        super::f1600(&mut a);
        assert_eq!(short, a[..2]);
    }

    #[test]
    fn same_as_sha3_crate() {
        use sha3::Digest;
        let data: Vec<u8> = (0..500u32).map(|i| (i * 7 + i / 3) as u8).collect();
        for n in [0, 1, 7, 64, 80, 135, 136, 137, 271, 272, 273, 500] {
            let want: [u8; 32] = sha3::Keccak256::digest(&data[..n]).into();
            assert_eq!(super::keccak256(&[&data[..n / 2], &data[n / 2..n]]), want, "{n}");
        }
    }
}
