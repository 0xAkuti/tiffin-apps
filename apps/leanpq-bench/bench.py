#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Runs the PQ Account benchmark app on a Dabao and prints what it measured.

  TIFFIN=../tiffin TIFFIN_TRANSPORT=... bench.py micro
  TIFFIN=../tiffin TIFFIN_TRANSPORT=... bench.py profile [COUNT] [BATCH]   (BATCH + 1000: without chains)

TIFFIN: a tiffin checkout (its tools/tiffinlib). Install the app first (cargo tiffin build -p
tiffin-leanpq-bench, with LEANPQ_KEPT_HEIGHT for another kept height).
"""
import os
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.environ.get("TIFFIN", "../tiffin"), "tools"))
import tiffinlib  # noqa: E402

APP = "io.github.0xakuti.tiffin.leanpq.bench"
PHASES = ["randomizer", "FORS secrets (CPU)", "FORS trees", "WOTS+C counters", "lower keys: secrets",
          "lower keys: chains", "lower keys: public (CPU)", "Merkle trees", "top keys: secrets",
          "top keys: chains", "top keys: public (CPU)"]


def run(t, kind, count=0, batch=128):
    r = t.request(APP, bytes([1, kind]) + struct.pack("<HH", count, batch), 15)
    if not r or r[0] != 0:
        sys.exit(f"didn't start: {r!r}")
    while True:
        time.sleep(1)
        r = t.request(APP, bytes([2]), 15)
        if r and r[0] == 0 and r[1] == 1:
            return list(struct.unpack(f"<{(len(r) - 2) // 4}I", r[2:]))


def micro(v):
    print(f"CPU: {v[0] / 1000:.1f} us a permutation")
    print("Keccak service (op 0), by batch size:")
    i = 1
    rows = {}
    for _ in range(11 * 2):
        n, lanes, ns = v[i:i + 3]
        rows.setdefault(n, {})[lanes] = ns
        i += 3
    print(f"  {'states':>6} {'us/call, 3 lanes':>17} {'us/perm':>8} {'us/call, 25':>12} {'us/perm':>8}")
    for n, d in rows.items():
        print(f"  {n:>6} {d[3] / 1000:>17.0f} {d[3] / 1000 / n:>8.1f} {d[25] / 1000:>12.0f} {d[25] / 1000 / n:>8.1f}")
    for title in ["Chains (op 1), 16-byte nodes:", "Chains (op 2), 20-byte nodes:"]:
        print(title)
        while i + 3 <= len(v) and v[i] != 0xFFFFFFFF:
            n, steps, ns = v[i:i + 3]
            i += 3
            print(f"  {n:>5} chains x {steps} steps: {ns / 1000:.0f} us, {ns / 1000 / (n * steps):.1f} us/perm"
                  if ns else f"  {n} x {steps}: not in this firmware")
        i += 1
    if i + 2 <= len(v):
        print(f"FORS secrets, 17 sponges x 151 blocks: {v[i] / 1000:.1f} ms on the service, {v[i + 1] / 1000:.1f} on the CPU")


def profile(v):
    key_ms, kept, batch, count = v[:4]
    ms = v[4:4 + count]
    rest = v[4 + count:]
    print(f"kept height {kept}, batches of {batch}" + (f", key made in {key_ms} ms" if key_ms else ""))
    good = [m for m in ms if m]
    print(f"{len(good)} of {count} signatures checked out: {', '.join(map(str, ms))} ms; "
          f"mean {sum(good) / max(len(good), 1):.0f}")
    print(f"  {'phase':<26} {'ms/sig':>7} {'perms/sig':>10} {'calls/sig':>10} {'cpu perms':>10} {'us/perm':>8}")
    total = 0
    for p, name in enumerate(PHASES):
        us, perms, calls, cpu = rest[p * 4:p * 4 + 4]
        total += us
        per = f"{us / perms:.1f}" if perms else ""
        print(f"  {name:<26} {us / count / 1000:>7.1f} {perms / count:>10.0f} {calls / count:>10.0f} "
              f"{cpu / count:>10.0f} {per:>8}")
    print(f"  {'all':<26} {total / count / 1000:>7.1f}")


def main():
    t = tiffinlib.Transport(os.environ.get("TIFFIN_TRANSPORT"))
    t.resolve()
    what = sys.argv[1] if len(sys.argv) > 1 else "profile"
    if what == "micro":
        micro(run(t, 0))
    else:
        count = int(sys.argv[2]) if len(sys.argv) > 2 else 5
        batch = int(sys.argv[3]) if len(sys.argv) > 3 else 128
        profile(run(t, 1, count, batch))


if __name__ == "__main__":
    main()
