//! ML-DSA-44 (FIPS 204) in little memory: key generation from a seed and hedged signing, byte
//! for byte as the standard (checked against fips204 and NIST's vectors in `tests/`).
//!
//! What keeps it small, against implementations that hold the expanded key (the `ml-dsa` crate)
//! or put all of it on the stack (`fips204`, more than 160 KiB of stack on the board):
//!
//! - The key is kept in its 2560-byte encoding (FIPS 204's skEncode) and unpacked per signature:
//!   A (16 KiB) and the NTT forms of s1, s2 and t0 (12 KiB) are made once per signature, and y,
//!   w and a polynomial at a time are the rest, about 56 KiB of stack in all on x86-64.
//! - Nothing is kept between signatures but those 2560 bytes.
//!
//! (Multiplying by the challenge c as a sparse polynomial, 39 coefficients of ±1, would save the
//! 12 KiB, but took three quarters of an attempt's time.)
//!
//! The arithmetic (Montgomery NTT, reductions, Decompose, MakeHint) is the reference
//! implementation's (pq-crystals/dilithium), with the same bounds.
//!
//! The Keccak permutations go through [`Permute`], so the caller can have the independent SHAKE
//! streams of ExpandA (16), ExpandS (8) and ExpandMask (4) done at once elsewhere. [`Cpu`] uses
//! tiffin-leansphincs' Keccak (RISC-V assembly on the board). On the board, the device's Keccak
//! service (the hash engine and BIO cores) made no measurable difference: ML-DSA needs a few
//! hundred permutations, and its time goes to the arithmetic and to Ed25519.

use tiffin_leansphincs::keccak::f1600;
use zeroize::Zeroize;

const Q: i32 = 8_380_417;
/// q^-1 mod 2^32.
const QINV: i32 = 58_728_449;
const N: usize = 256;
const K: usize = 4;
const L: usize = 4;
const ETA: i32 = 2;
const TAU: usize = 39;
const BETA: i32 = 78;
const GAMMA1: i32 = 1 << 17;
const GAMMA2: i32 = (Q - 1) / 88;
const OMEGA: usize = 80;
const D: u32 = 13;
const CTILDE: usize = 32;

/// Public key length.
pub const PK_LEN: usize = 32 + K * 320;
/// Signing key length (skEncode).
pub const SK_LEN: usize = 32 + 32 + 64 + (L + K) * 96 + K * 416;
/// Signature length.
pub const SIG_LEN: usize = CTILDE + L * 576 + OMEGA + K;

type Poly = [i32; N];

/// Keccak-f[1600] on several independent states.
pub trait Permute {
    fn permute(&mut self, states: &mut [[u64; 25]]);
}

/// The CPU, one state after another (RISC-V assembly on the board, tiffin-leansphincs).
pub struct Cpu;

impl Permute for Cpu {
    fn permute(&mut self, states: &mut [[u64; 25]]) {
        for s in states {
            f1600(s);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Keccak sponges

const SHAKE128_RATE: usize = 168;
const SHAKE256_RATE: usize = 136;

fn xor_byte(s: &mut [u64; 25], i: usize, b: u8) {
    s[i / 8] ^= (b as u64) << (8 * (i % 8));
}

fn get_byte(s: &[u64; 25], i: usize) -> u8 {
    (s[i / 8] >> (8 * (i % 8))) as u8
}

/// A SHAKE sponge on the CPU, for the hashes that are one stream.
struct Shake {
    s: [u64; 25],
    pos: usize,
    rate: usize,
}

impl Shake {
    fn new(rate: usize) -> Self {
        Shake { s: [0; 25], pos: 0, rate }
    }

    fn absorb(&mut self, data: &[u8]) {
        for &b in data {
            xor_byte(&mut self.s, self.pos, b);
            self.pos += 1;
            if self.pos == self.rate {
                f1600(&mut self.s);
                self.pos = 0;
            }
        }
    }

    /// Pads (SHAKE's 0x1F) and permutes: output can be squeezed.
    fn finish(&mut self) {
        xor_byte(&mut self.s, self.pos, 0x1f);
        xor_byte(&mut self.s, self.rate - 1, 0x80);
        f1600(&mut self.s);
        self.pos = 0;
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        for o in out {
            if self.pos == self.rate {
                f1600(&mut self.s);
                self.pos = 0;
            }
            *o = get_byte(&self.s, self.pos);
            self.pos += 1;
        }
    }
}

impl Drop for Shake {
    fn drop(&mut self) {
        self.s.zeroize();
    }
}

#[inline(never)]
fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake::new(SHAKE256_RATE);
    for p in parts {
        h.absorb(p);
    }
    h.finish();
    h.squeeze(out);
}

/// A state with `data` (shorter than the rate) absorbed and padded, before its first permutation.
fn one_block(data: &[&[u8]], rate: usize) -> [u64; 25] {
    let mut s = [0u64; 25];
    let mut i = 0;
    for d in data {
        for &b in *d {
            xor_byte(&mut s, i, b);
            i += 1;
        }
    }
    debug_assert!(i < rate);
    xor_byte(&mut s, i, 0x1f);
    xor_byte(&mut s, rate - 1, 0x80);
    s
}

// ---------------------------------------------------------------------------------------------
// Arithmetic mod q (reference implementation)

const fn pow_mod(b: i64, mut e: u64) -> i64 {
    let q = Q as i64;
    let (mut r, mut b) = (1i64, b % q);
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % q;
        }
        b = b * b % q;
        e >>= 1;
    }
    r
}

/// 2^32 mod q.
const MONT: i64 = (1i64 << 32) % Q as i64;

/// ζ^brv8(k) in Montgomery form, centered (ζ = 1753); index 0 is unused.
const ZETAS: [i32; N] = {
    let mut z = [0i32; N];
    let mut k = 0;
    while k < N {
        let v = pow_mod(1753, (k as u8).reverse_bits() as u64) * MONT % Q as i64;
        z[k] = if v > (Q as i64) / 2 { v - Q as i64 } else { v } as i32;
        k += 1;
    }
    z
};

/// mont^2/256: the inverse NTT's last factor, which also leaves the Montgomery domain.
const F: i64 = MONT * MONT % Q as i64 * pow_mod(256, (Q - 2) as u64) % Q as i64;

/// a·2^-32 mod q, |result| < q, for |a| < 2^31·q.
#[inline(always)]
fn mont(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - t as i64 * Q as i64) >> 32) as i32
}

/// A representative in [-6283009, 6283007].
#[inline(always)]
fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

#[inline(always)]
fn caddq(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

/// The representative in [0, q).
#[inline(always)]
fn freeze(a: i32) -> i32 {
    caddq(reduce32(a))
}

fn ntt(a: &mut Poly) {
    let mut k = 0;
    let mut len = 128;
    while len > 0 {
        let mut start = 0;
        while start < N {
            k += 1;
            let zeta = ZETAS[k] as i64;
            for j in start..start + len {
                let t = mont(zeta * a[j + len] as i64);
                a[j + len] = a[j] - t;
                a[j] += t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// Inverse NTT, and out of the Montgomery domain. Input |a| < q, output |a| < q.
fn invntt_tomont(a: &mut Poly) {
    let mut k = N;
    let mut len = 1;
    while len < N {
        let mut start = 0;
        while start < N {
            k -= 1;
            let zeta = -(ZETAS[k] as i64);
            for j in start..start + len {
                let t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = mont(zeta * (t - a[j + len]) as i64);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for x in a.iter_mut() {
        *x = mont(F * *x as i64);
    }
}

/// acc += a ∘ b (Montgomery).
fn pointwise_acc(acc: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..N {
        acc[i] += mont(a[i] as i64 * b[i] as i64);
    }
}

/// (r1, r0) with r = r1·2^13 + r0, r in [0, q).
#[inline(always)]
fn power2round(a: i32) -> (i32, i32) {
    let a1 = (a + (1 << (D - 1)) - 1) >> D;
    (a1, a - (a1 << D))
}

/// (HighBits, LowBits) of a in [0, q), for γ2 = (q-1)/88.
#[inline(always)]
fn decompose(a: i32) -> (i32, i32) {
    let mut a1 = (a + 127) >> 7;
    a1 = (a1 * 11275 + (1 << 23)) >> 24;
    a1 ^= ((43 - a1) >> 31) & a1;
    let mut a0 = a - a1 * 2 * GAMMA2;
    a0 -= (((Q - 1) / 2 - a0) >> 31) & Q;
    (a1, a0)
}

#[inline(always)]
fn make_hint(a0: i32, a1: i32) -> bool {
    a0 > GAMMA2 || a0 < -GAMMA2 || (a0 == -GAMMA2 && a1 != 0)
}

/// out = a ∘ b (Montgomery), then out of the NTT domain: the exact product's representative
/// from reduce32, which is the product itself when that is small.
#[inline(never)]
fn mul_ntt(a: &Poly, b: &Poly, out: &mut Poly) {
    for i in 0..N {
        out[i] = mont(a[i] as i64 * b[i] as i64);
    }
    invntt_tomont(out);
    for x in out.iter_mut() {
        *x = reduce32(*x);
    }
}

/// The first bytes of the state, by lanes.
#[inline(always)]
fn lanes_to_bytes(s: &[u64; 25], out: &mut [u8]) {
    for (chunk, lane) in out.chunks_mut(8).zip(s) {
        chunk.copy_from_slice(&lane.to_le_bytes()[..chunk.len()]);
    }
}

// ---------------------------------------------------------------------------------------------
// Bit packing (least significant bit first)

fn pack(vals: impl Iterator<Item = u32>, bits: u32, out: &mut [u8]) {
    let (mut acc, mut n, mut o) = (0u64, 0u32, 0usize);
    for v in vals {
        acc |= (v as u64) << n;
        n += bits;
        while n >= 8 {
            out[o] = acc as u8;
            o += 1;
            acc >>= 8;
            n -= 8;
        }
    }
    debug_assert!(n == 0);
}

fn unpack(inp: &[u8], bits: u32, mut f: impl FnMut(usize, u32)) {
    let (mut acc, mut n, mut i) = (0u64, 0u32, 0usize);
    let mask = (1u64 << bits) - 1;
    for &b in inp {
        acc |= (b as u64) << n;
        n += 8;
        while n >= bits {
            f(i, (acc & mask) as u32);
            i += 1;
            acc >>= bits;
            n -= bits;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Sampling

/// Â = ExpandA(ρ), row by row (Â[i][j] at i·L + j), with the 16 SHAKE128 streams permuted together.
#[inline(never)]
fn expand_a(rho: &[u8; 32], a: &mut [Poly; K * L], p: &mut dyn Permute) {
    let mut st = [[0u64; 25]; K * L];
    for i in 0..K {
        for j in 0..L {
            st[i * L + j] = one_block(&[rho, &[j as u8, i as u8]], SHAKE128_RATE);
        }
    }
    let mut filled = [0usize; K * L];
    loop {
        p.permute(&mut st);
        let mut done = true;
        let mut bytes = [0u8; SHAKE128_RATE];
        for (idx, s) in st.iter().enumerate() {
            lanes_to_bytes(s, &mut bytes);
            for b in bytes.chunks_exact(3) {
                if filled[idx] == N {
                    break;
                }
                let z = b[0] as i32 | (b[1] as i32) << 8 | ((b[2] & 0x7f) as i32) << 16;
                if z < Q {
                    a[idx][filled[idx]] = z;
                    filled[idx] += 1;
                }
            }
            done &= filled[idx] == N;
        }
        if done {
            return;
        }
    }
}

/// (s1, s2) = ExpandS(ρ'), as s[0..L] and s[L..], with the 8 SHAKE256 streams permuted together.
#[inline(never)]
fn expand_s(rhop: &[u8], s: &mut [[i8; N]; K + L], p: &mut dyn Permute) {
    let mut st = [[0u64; 25]; K + L];
    for (r, state) in st.iter_mut().enumerate() {
        *state = one_block(&[rhop, &(r as u16).to_le_bytes()], SHAKE256_RATE);
    }
    let mut filled = [0usize; K + L];
    loop {
        p.permute(&mut st);
        let mut done = true;
        let mut bytes = [0u8; SHAKE256_RATE];
        for (idx, state) in st.iter().enumerate() {
            lanes_to_bytes(state, &mut bytes);
            for &z in &bytes {
                for t in [z & 15, z >> 4] {
                    if t < 15 && filled[idx] < N {
                        s[idx][filled[idx]] = (2 - (t % 5) as i32) as i8;
                        filled[idx] += 1;
                    }
                }
                if filled[idx] == N {
                    break;
                }
            }
            done &= filled[idx] == N;
        }
        if done {
            st.zeroize();
            bytes.zeroize();
            return;
        }
    }
}

/// y = ExpandMask(ρ'', κ): 18-bit values from 5 blocks of SHAKE256 each, permuted together.
#[inline(never)]
fn expand_mask(rhopp: &[u8; 64], kappa: u16, y: &mut [Poly; L], p: &mut dyn Permute) {
    let mut st = [[0u64; 25]; L];
    for (r, state) in st.iter_mut().enumerate() {
        *state = one_block(&[rhopp, &(kappa + r as u16).to_le_bytes()], SHAKE256_RATE);
    }
    let mut buf = [[0u8; 5 * SHAKE256_RATE]; L];
    for block in 0..5 {
        p.permute(&mut st);
        for (r, state) in st.iter().enumerate() {
            lanes_to_bytes(state, &mut buf[r][block * SHAKE256_RATE..][..SHAKE256_RATE]);
        }
    }
    for r in 0..L {
        unpack(&buf[r][..576], 18, |i, v| y[r][i] = GAMMA1 - v as i32);
    }
    st.zeroize();
    buf.zeroize();
}

/// c = SampleInBall(c̃): 39 coefficients of ±1, the rest 0.
#[inline(never)]
fn sample_in_ball(ct: &[u8]) -> Poly {
    let mut h = Shake::new(SHAKE256_RATE);
    h.absorb(ct);
    h.finish();
    let mut s8 = [0u8; 8];
    h.squeeze(&mut s8);
    let mut signs = u64::from_le_bytes(s8);
    let mut c = [0i32; N];
    for i in N - TAU..N {
        let mut b = [0u8];
        loop {
            h.squeeze(&mut b);
            if b[0] as usize <= i {
                break;
            }
        }
        let b = b[0] as usize;
        c[i] = c[b];
        c[b] = 1 - 2 * (signs & 1) as i32;
        signs >>= 1;
    }
    c
}

// ---------------------------------------------------------------------------------------------
// Keys and signatures

/// ML-DSA.KeyGen_internal(ξ): the public key and the signing key (skEncode).
pub fn keygen(xi: &[u8; 32], p: &mut dyn Permute, pk: &mut [u8; PK_LEN], sk: &mut [u8; SK_LEN]) {
    let mut seeds = [0u8; 128];
    shake256(&[xi, &[K as u8, L as u8]], &mut seeds);
    let rho: [u8; 32] = seeds[..32].try_into().unwrap();

    let mut a = [[0i32; N]; K * L];
    expand_a(&rho, &mut a, p);
    let mut s = [[0i8; N]; K + L];
    expand_s(&seeds[32..96], &mut s, p);

    let mut s1hat = [[0i32; N]; L];
    for j in 0..L {
        for (x, &v) in s1hat[j].iter_mut().zip(&s[j]) {
            *x = v as i32;
        }
        ntt(&mut s1hat[j]);
    }

    pk[..32].copy_from_slice(&rho);
    sk[..32].copy_from_slice(&rho);
    sk[32..64].copy_from_slice(&seeds[96..128]);
    for (j, s) in s.iter().enumerate() {
        pack(s.iter().map(|&v| (ETA - v as i32) as u32), 3, &mut sk[128 + j * 96..][..96]);
    }
    let t0_at = 128 + (K + L) * 96;
    for i in 0..K {
        let mut t = [0i32; N];
        for j in 0..L {
            pointwise_acc(&mut t, &a[i * L + j], &s1hat[j]);
        }
        for x in t.iter_mut() {
            *x = reduce32(*x);
        }
        invntt_tomont(&mut t);
        let mut t1 = [0u32; N];
        let mut t0 = [0u32; N];
        for c in 0..N {
            let (hi, lo) = power2round(freeze(t[c] + s[L + i][c] as i32));
            t1[c] = hi as u32;
            t0[c] = ((1 << (D - 1)) - lo) as u32;
        }
        pack(t1.into_iter(), 10, &mut pk[32 + i * 320..][..320]);
        pack(t0.into_iter(), 13, &mut sk[t0_at + i * 416..][..416]);
        t0.zeroize();
        t.zeroize();
    }
    let mut tr = [0u8; 64];
    shake256(&[&pk[..]], &mut tr);
    sk[64..128].copy_from_slice(&tr);

    seeds.zeroize();
    s.zeroize();
    s1hat.zeroize();
}

/// ML-DSA.Sign(sk, M, ctx) with randomness `rnd` (all zero: the deterministic variant). Returns
/// how many attempts it took (4.25 on average).
pub fn sign(sk: &[u8; SK_LEN], msg: &[u8], ctx: &[u8], rnd: &[u8; 32], p: &mut dyn Permute, sig: &mut [u8; SIG_LEN]) -> u16 {
    assert!(ctx.len() <= 255, "ctx too long");
    sign_internal(sk, &[&[0, ctx.len() as u8], ctx, msg], rnd, p, sig)
}

/// ML-DSA.Sign_internal(sk, M', rnd), M' given in parts; how many attempts it took.
pub fn sign_internal(sk: &[u8; SK_LEN], m: &[&[u8]], rnd: &[u8; 32], p: &mut dyn Permute, sig: &mut [u8; SIG_LEN]) -> u16 {
    let rho: [u8; 32] = sk[..32].try_into().unwrap();
    let key = &sk[32..64];
    let tr = &sk[64..128];
    // ŝ1 (0..L), ŝ2 (L..), t̂0
    let mut shat = [[0i32; N]; K + L];
    for (j, s) in shat.iter_mut().enumerate() {
        unpack(&sk[128 + j * 96..][..96], 3, |i, v| s[i] = ETA - v as i32);
        ntt(s);
    }
    let mut t0hat = [[0i32; N]; K];
    let t0_at = 128 + (K + L) * 96;
    for (i, t) in t0hat.iter_mut().enumerate() {
        unpack(&sk[t0_at + i * 416..][..416], 13, |c, v| t[c] = (1 << (D - 1)) - v as i32);
        ntt(t);
    }

    let mut mu = [0u8; 64];
    {
        let mut h = Shake::new(SHAKE256_RATE);
        h.absorb(tr);
        for part in m {
            h.absorb(part);
        }
        h.finish();
        h.squeeze(&mut mu);
    }
    let mut rhopp = [0u8; 64];
    shake256(&[key, rnd, &mu], &mut rhopp);

    let mut a = [[0i32; N]; K * L];
    expand_a(&rho, &mut a, p);

    let mut y = [[0i32; N]; L];
    let mut w = [[0i32; N]; K];
    let mut tmp = [0i32; N];
    let mut kappa: u16 = 0;
    loop {
        expand_mask(&rhopp, kappa, &mut y, p);
        kappa += L as u16;

        // w = A·NTT(y), then out of the NTT domain, in [0, q)
        for wi in w.iter_mut() {
            wi.fill(0);
        }
        for j in 0..L {
            tmp = y[j];
            ntt(&mut tmp);
            for i in 0..K {
                pointwise_acc(&mut w[i], &a[i * L + j], &tmp);
            }
        }
        for wi in w.iter_mut() {
            for x in wi.iter_mut() {
                *x = reduce32(*x);
            }
            invntt_tomont(wi);
            for x in wi.iter_mut() {
                *x = caddq(*x);
            }
        }

        // c̃ = H(μ || w1Encode(w1))
        let mut ct = [0u8; CTILDE];
        {
            let mut h = Shake::new(SHAKE256_RATE);
            h.absorb(&mu);
            let mut w1 = [0u8; 192];
            for wi in &w {
                pack(wi.iter().map(|&x| decompose(x).0 as u32), 6, &mut w1);
                h.absorb(&w1);
            }
            h.finish();
            h.squeeze(&mut ct);
        }
        let mut chat = sample_in_ball(&ct);
        ntt(&mut chat);

        // z = y + c·s1
        let mut ok = true;
        for j in 0..L {
            mul_ntt(&chat, &shat[j], &mut tmp);
            for (x, &yv) in tmp.iter_mut().zip(&y[j]) {
                *x += yv;
                ok &= x.abs() < GAMMA1 - BETA;
            }
            if !ok {
                break;
            }
            pack(tmp.iter().map(|&z| (GAMMA1 - z) as u32), 18, &mut sig[CTILDE + j * 576..][..576]);
        }
        if !ok {
            continue;
        }

        // the hint, from w0 - c·s2 + c·t0 and w1
        let hints = &mut [0u8; OMEGA + K];
        let mut n = 0;
        let mut cs = [0i32; N];
        'rows: for i in 0..K {
            mul_ntt(&chat, &shat[L + i], &mut tmp);
            mul_ntt(&chat, &t0hat[i], &mut cs);
            for col in 0..N {
                let (w1, w0) = decompose(w[i][col]);
                let r0 = w0 - tmp[col];
                if r0.abs() >= GAMMA2 - BETA || cs[col].abs() >= GAMMA2 {
                    ok = false;
                    break 'rows;
                }
                if make_hint(r0 + cs[col], w1) {
                    if n == OMEGA {
                        ok = false;
                        break 'rows;
                    }
                    hints[n] = col as u8;
                    n += 1;
                }
            }
            hints[OMEGA + i] = n as u8;
        }
        cs.zeroize();
        if !ok {
            continue;
        }
        sig[..CTILDE].copy_from_slice(&ct);
        sig[CTILDE + L * 576..].copy_from_slice(hints);
        break;
    }

    shat.zeroize();
    t0hat.zeroize();
    y.zeroize();
    w.zeroize();
    tmp.zeroize();
    rhopp.zeroize();
    kappa / L as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants() {
        assert_eq!(F, 41978);
        assert_eq!(ZETAS[1], 25847);
        assert_eq!(ZETAS[255], 1976782);
        assert_eq!((PK_LEN, SK_LEN, SIG_LEN), (1312, 2560, 2420));
    }

    /// How long the parts of one signing attempt take here (`--ignored --nocapture`).
    #[test]
    #[ignore]
    fn bench_parts() {
        extern crate std;
        use std::time::Instant;
        let reps = 2000u32;
        let mut a = [0i32; N];
        for (i, x) in a.iter_mut().enumerate() {
            *x = (i as i32 * 7919) % 1000;
        }
        let c = sample_in_ball(&[5; 32]);
        let mut out = [0i32; N];
        let time = |name: &str, f: &mut dyn FnMut()| {
            let t = Instant::now();
            for _ in 0..reps {
                f();
            }
            std::println!("{name}: {:.1} us", t.elapsed().as_secs_f64() * 1e6 / reps as f64);
        };
        time("ntt", &mut || ntt(core::hint::black_box(&mut a.clone())));
        time("invntt", &mut || invntt_tomont(core::hint::black_box(&mut a.clone())));
        time("pointwise", &mut || pointwise_acc(&mut out, core::hint::black_box(&a), &a));
        time("mul_ntt", &mut || mul_ntt(&c, core::hint::black_box(&a), &mut out));
        time("decompose x256", &mut || {
            for &x in core::hint::black_box(&a) {
                core::hint::black_box(decompose(x));
            }
        });
        time("pack 18", &mut || pack(a.iter().map(|&z| (GAMMA1 - z) as u32), 18, &mut [0u8; 576]));
        let rhopp = [3u8; 64];
        let mut y = [[0i32; N]; L];
        time("expand_mask (4 polys)", &mut || expand_mask(&rhopp, 0, &mut y, &mut Cpu));
        time("sample_in_ball", &mut || {
            core::hint::black_box(sample_in_ball(&[7; 32]));
        });
        let mut st = [0u64; 25];
        time("f1600", &mut || f1600(core::hint::black_box(&mut st)));
    }

    #[test]
    fn ntt_round_trip() {
        let mut a = [0i32; N];
        for (i, x) in a.iter_mut().enumerate() {
            *x = (i as i32 * 7919) % Q - Q / 2;
        }
        let orig = a;
        ntt(&mut a);
        for x in a.iter_mut() {
            *x = reduce32(*x);
        }
        // invntt_tomont leaves a factor 2^32 (the Montgomery factor pointwise products remove)
        invntt_tomont(&mut a);
        for (x, o) in a.iter().zip(orig) {
            assert_eq!(freeze(*x), freeze((o as i64 * MONT % Q as i64) as i32));
        }
    }
}
