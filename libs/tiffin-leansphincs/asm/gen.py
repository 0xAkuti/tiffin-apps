#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Writes keccak_rv32.S, Keccak-f[1600] for a 32-bit RISC-V CPU without rotate instructions, and
checks it in a small RV32 interpreter: `python3 gen.py` writes and checks, `--check` only checks.

How it works: state and a second buffer in RAM, read from one and written to the other, one
output plane at a time (theta's ten D words stay in registers). Six lanes are kept complemented
(the XKCP's "lane complementing"), so chi needs one NOT a plane. Loads and shifts are scheduled
away from their uses, which stall on this CPU (VexRiscv, no early shift results).
"""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "keccak_rv32.S")

RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
      0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
      0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
COMPLEMENTED = (1, 2, 8, 12, 17, 20)

SAVED = ["ra"] + [f"s{i}" for i in range(12)]
SRC, DST = "a0", "a1"
D = [("s0", "s1"), ("s2", "s3"), ("s4", "s5"), ("s6", "s7"), ("s8", "s9")]
L = [("a2", "a3"), ("a4", "a5"), ("a6", "a7"), ("s10", "s11"), ("t0", "t1")]
T = ["t2", "t3", "t4", "t5", "t6", "ra"]
FRAME = 64
RC_AT, RC_END = 52, 56  # the frame: 13 saved registers, then the round constants' place and end

code = []


def e(op, *args):
    code.append("    " + op + " " + ", ".join(str(a) for a in args))


def rotate(pairs):
    """Rotates lanes in place; `pairs` is [(lane, r)]: returns their (lo, hi) registers after it."""
    out = []
    for (lo, hi), r in pairs:
        if r >= 32:
            lo, hi, r = hi, lo, r - 32
        out.append((lo, hi, r))
    todo = [x for x in out if x[2]]
    # two lanes at a time, so that no shift's result is used by the next instruction
    for i in range(0, len(todo), 2):
        group = todo[i:i + 2]
        for k, (lo, hi, r) in enumerate(group):
            a, b = T[2 * k], T[2 * k + 1]
            e("srli", a, hi, 32 - r)
            e("srli", b, lo, 32 - r)
            e("slli", lo, lo, r)
            e("slli", hi, hi, r)
        for k, (lo, hi, r) in enumerate(group):
            a, b = T[2 * k], T[2 * k + 1]
            e("or", lo, lo, a)
            e("or", hi, hi, b)
    return [(lo, hi) for lo, hi, _ in out]


# chi with complemented lanes: per plane, (out, operation) with operands by lane; "~3" is lane 3 complemented
CHI = [
    [("0", "1", "|", "2"), ("1", "~2", "|", "3"), ("2", "3", "&", "4"), ("3", "4", "|", "0"), ("4", "0", "&", "1")],
    [("0", "1", "|", "2"), ("1", "2", "&", "3"), ("2", "3", "|", "~4"), ("3", "4", "|", "0"), ("4", "0", "&", "1")],
    [("0", "1", "|", "2"), ("1", "2", "&", "3"), ("2", "~3", "&", "4"), ("~3", "4", "|", "0"), ("4", "0", "&", "1")],
    [("0", "1", "&", "2"), ("1", "2", "|", "3"), ("2", "~3", "|", "4"), ("~3", "4", "&", "0"), ("4", "0", "|", "1")],
    [("0", "~1", "&", "2"), ("~1", "2", "|", "3"), ("2", "3", "&", "4"), ("3", "4", "|", "0"), ("4", "0", "&", "1")],
]


def plane(y):
    # output lane (x, y) is B[x][y]; B[y'][2x'+3y'] = rot(A[x'][y'])
    src = []
    for x in range(5):
        # find (x', y') with y' = x and 2x'+3y' = y
        yy = x
        xx = next(i for i in range(5) if (2 * i + 3 * yy) % 5 == y)
        src.append((xx, yy))
    # B[X][Y] = rot(A[x'][y'], r[x'][y']) with X = y', Y = 2x'+3y'
    for x, (xx, yy) in enumerate(src):
        lo, hi = L[x]
        e("lw", lo, f"{8 * (xx + 5 * yy)}({SRC})")
        e("lw", hi, f"{8 * (xx + 5 * yy) + 4}({SRC})")
    for x, (xx, yy) in enumerate(src):
        for h in range(2):
            e("xor", L[x][h], L[x][h], D[xx][h])
    b = rotate([(L[x], ROT[xx][yy]) for x, (xx, yy) in enumerate(src)])
    rows = CHI[y]
    neg = next(a for row in rows for a in (row[0], row[1], row[3]) if a[0] == "~")[1]
    for h in range(2):
        n = T[5]
        e("xori", n, b[int(neg)][h], -1)
        val = lambda s: n if s[0] == "~" else b[int(s)][h]
        outs = []
        for x, (base, p, op, q) in enumerate(rows):
            t = T[x]
            e("or" if op == "|" else "and", t, val(p), val(q))
            e("xor", t, t, val(base))
            outs.append(t)
        if y == 0:  # iota; n is free now
            e("lw", n, f"{RC_AT}(sp)")
            # (scheduled: the stores below don't depend on it)
            for x in range(1, 5):
                e("sw", outs[x], f"{8 * (x + 5 * y) + 4 * h}({DST})")
            e("lw", n, f"{4 * h}({n})")
            e("xor", outs[0], outs[0], n)
            e("sw", outs[0], f"{8 * (5 * y) + 4 * h}({DST})")
        else:
            for x in range(5):
                e("sw", outs[x], f"{8 * (x + 5 * y) + 4 * h}({DST})")


def build():
    code.clear()
    e("addi", "sp", "sp", -FRAME)
    for i, r in enumerate(SAVED):
        e("sw", r, f"{4 * i}(sp)")
    e("sw", "a2", f"{RC_AT}(sp)")
    e("sw", "a3", f"{RC_END}(sp)")
    code.append("1:")
    # theta: column parities into L, then D
    for h in range(2):
        for x in range(5):
            c = L[x][h]
            e("lw", c, f"{8 * x + 4 * h}({SRC})")
            for k in range(1, 5):
                e("lw", T[k], f"{8 * (x + 5 * k) + 4 * h}({SRC})")
            for k in range(1, 5):
                e("xor", c, c, T[k])
    for x in range(5):
        p, q = L[(x + 4) % 5], L[(x + 1) % 5]
        lo, hi = D[x]
        e("slli", lo, q[0], 1)
        e("slli", hi, q[1], 1)
        e("srli", T[0], q[1], 31)
        e("srli", T[1], q[0], 31)
        e("xor", lo, lo, p[0])
        e("xor", hi, hi, p[1])
        e("xor", lo, lo, T[0])
        e("xor", hi, hi, T[1])
    for y in range(5):
        plane(y)
    # next round: swap the buffers
    e("lw", T[0], f"{RC_AT}(sp)")
    e("lw", T[1], f"{RC_END}(sp)")
    e("mv", T[2], SRC)
    e("mv", SRC, DST)
    e("addi", T[0], T[0], 8)
    e("mv", DST, T[2])
    e("sw", T[0], f"{RC_AT}(sp)")
    e("bne", T[0], T[1], "1b")
    for i, r in enumerate(SAVED):
        e("lw", r, f"{4 * i}(sp)")
    e("addi", "sp", "sp", FRAME)
    e("ret")
    return list(code)


def text(lines):
    head = """# Keccak-f[1600] rounds for RV32I. Written by gen.py: change that, not this.
#
# tiffin_keccak_rv32(a0: state, a1: buffer, a2: first round constant, a3: end of the round constants)
# state and buffer are 25 lanes, six of them complemented (1 2 8 12 17 20). Every round reads one and
# writes the other: an even number of rounds ends in state, an odd one in buffer.
    .section .text.tiffin_keccak_rv32, "ax", @progbits
    .globl tiffin_keccak_rv32
    .type tiffin_keccak_rv32, @function
    .p2align 5
tiffin_keccak_rv32:
"""
    return head + "\n".join(lines) + "\n    .size tiffin_keccak_rv32, . - tiffin_keccak_rv32\n"


def run(lines, regs, mem):
    """Runs the routine: instructions done, and an estimate of the CPU's stalls."""
    M = 0xFFFFFFFF
    prog = [l.strip() for l in lines]
    label = prog.index("1:")
    pc = n = stalls = 0
    ready = {}
    while True:
        l = prog[pc]
        pc += 1
        if l == "1:":
            continue
        n += 1
        op, _, rest = l.partition(" ")
        a = [x.strip() for x in rest.split(",")] if rest else []
        if op == "ret":
            return n, stalls
        g = lambda r: 0 if r == "zero" else regs[r]
        used = [x for x in a[1:] if x in regs]
        if op in ("lw", "sw"):
            off, base = a[1][:-1].split("(")
            used = [base]
        if op in ("sw", "bne"):
            used.append(a[0])
        late = max([ready.get(u, 0) for u in used] + [0])
        now = n + stalls
        if late > now:
            stalls += late - now
        now = n + stalls
        if op == "lw":
            regs[a[0]] = mem[(g(base) + int(off)) // 4]
            ready[a[0]] = now + 3
        elif op == "sw":
            mem[(g(base) + int(off)) // 4] = g(a[0])
        elif op == "bne":
            if g(a[0]) != g(a[1]):
                pc = label
        else:
            if op in ("addi", "xori", "slli", "srli"):
                i = int(a[2])
                assert op not in ("slli", "srli") or 0 < i < 32, l
                v = {"addi": lambda x: x + i, "xori": lambda x: x ^ (i & M), "slli": lambda x: x << i, "srli": lambda x: x >> i}[op](g(a[1]))
            elif op == "mv":
                v = g(a[1])
            else:
                v = {"xor": int.__xor__, "and": int.__and__, "or": int.__or__}[op](g(a[1]), g(a[2]))
            regs[a[0]] = v & M
            ready[a[0]] = now + (2 if op in ("slli", "srli") else 1)


def reference(a):
    rol = lambda v, r: ((v << r) | (v >> (64 - r))) & (2**64 - 1) if r else v
    for rc in RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(a[x + 5 * y] ^ d[x], ROT[x][y])
        a = [b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y] & (2**64 - 1)) for y in range(5) for x in range(5)]
        a[0] ^= rc
    return a


def check(lines):
    random.seed(1)
    every = ["zero", "ra", "sp", "gp", "tp"] + [f"a{i}" for i in range(8)] + [f"t{i}" for i in range(7)] + [f"s{i}" for i in range(12)]
    for _ in range(5):
        a = [random.getrandbits(64) for _ in range(25)]
        flip = lambda s: [v ^ (2**64 - 1) if i in COMPLEMENTED else v for i, v in enumerate(s)]
        mem = {i: 0 for i in range(4096)}
        regs = {r: random.getrandbits(32) for r in every}
        regs.update(zero=0, sp=0x3000, a0=0x100, a1=0x200, a2=0x400, a3=0x400 + 8 * 24)
        for i, v in enumerate(flip(a)):
            mem[0x40 + 2 * i], mem[0x41 + 2 * i] = v & 0xFFFFFFFF, v >> 32
        for i, v in enumerate(RC):
            mem[0x100 + 2 * i], mem[0x101 + 2 * i] = v & 0xFFFFFFFF, v >> 32
        before = {r: regs[r] for r in ["sp", "gp", "tp", "ra"] + [f"s{i}" for i in range(12)]}
        n, stalls = run(lines, regs, mem)
        got = flip([mem[0x40 + 2 * i] | mem[0x41 + 2 * i] << 32 for i in range(25)])
        assert got == reference(a), "wrong result"
        assert all(regs[r] == v for r, v in before.items()), "a saved register changed"
    print(f"ok: {n} instructions and about {stalls} stalls a permutation, {sum(':' not in l for l in lines)} instructions long")


if __name__ == "__main__":
    lines = build()
    check(lines)
    if "--check" in sys.argv:
        assert open(OUT).read() == text(lines), "keccak_rv32.S isn't what gen.py writes"
    else:
        with open(OUT, "w") as f:
            f.write(text(lines))
