#!/usr/bin/env python3
"""Turn a raw .obu test stream into multi-call harness inputs (hunt8).

usage: mkseed.py IN.obu OUTDIR [variants=4]
Writes OUTDIR/<stem>.<k>.bin, each a script for harness.c: mode byte,
operating point, then random-size send ops with occasional flush / drain /
reopen. Deterministic: seeded from the file name.
"""
import hashlib
import os
import random
import struct
import sys

src, outdir = sys.argv[1], sys.argv[2]
variants = int(sys.argv[3]) if len(sys.argv) > 3 else 4
data = open(src, "rb").read()
os.makedirs(outdir, exist_ok=True)
stem = os.path.basename(src).rsplit(".", 1)[0]

for k in range(variants):
    seed = int.from_bytes(hashlib.sha256(f"{stem}.{k}".encode()).digest()[:8], "little")
    rnd = random.Random(seed)
    mode = rnd.randrange(256)
    out = bytearray([mode, rnd.randrange(32)])
    pos = 0
    if k == 0 and len(data) <= 65535:
        # variant 0: the whole stream in one send, no flush/reopen (OBU-aligned by construction)
        out.append(0)
        out += struct.pack("<H", len(data)) + data
        pos = len(data)
    while pos < len(data):
        r = rnd.random()
        if r < 0.03:
            out.append(6 | (rnd.randrange(4) << 3))  # reopen
        elif r < 0.06:
            out.append(4)  # flush
        elif r < 0.09:
            out.append(5)  # drain
        n = min(rnd.choice([rnd.randrange(1, 64), rnd.randrange(1, 4096), rnd.randrange(1, 65535)]), len(data) - pos, 65535)
        out.append(rnd.randrange(4))  # send op 0..3
        out += struct.pack("<H", n)
        out += data[pos:pos + n]
        pos += n
    path = os.path.join(outdir, f"{stem}.{k}.bin")
    open(path, "wb").write(bytes(out))
    print(path, len(out))
