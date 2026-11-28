#!/usr/bin/env python3
"""Talks to the tiffin-hello app on a Tiffin device plugged into this computer.

Needs the tiffin CLI (it provides `tiffinlib`). Usage:
    tiffin-hello.py hello NAME
    tiffin-hello.py seal TEXT > blob
    tiffin-hello.py unseal < blob
"""
import sys

import tiffinlib

APP = "io.github.0xakuti.tiffin.hello"


def call(dev, op, data=b""):
    r = dev.request(APP, bytes([op]) + data)
    if not r or r[0] != 0:
        sys.exit(f"tiffin-hello: the app answered status {r[:1].hex() or 'nothing'}")
    return r[1:]


def main():
    dev = tiffinlib.Transport()
    cmd, args = (sys.argv[1], sys.argv[2:]) if len(sys.argv) > 1 else ("hello", [])
    if cmd == "hello":
        print(call(dev, 1, " ".join(args or ["world"]).encode()).decode())
    elif cmd == "seal":
        sys.stdout.write(call(dev, 3, " ".join(args).encode()).hex() + "\n")
    elif cmd == "unseal":
        print(call(dev, 4, bytes.fromhex(sys.stdin.read().strip())).decode())
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
