#!/usr/bin/env python3
"""Follow a JSON-lines file from its current end and stamp each new line
with the wall clock (ns) at the moment we read it. This is "the alert reached
the node's disk", the earliest point a log shipper could pick it up.
Usage: stamp-tail.py IN.json OUT.jsonl   (stop with SIGTERM)
"""
import json
import os
import signal
import sys
import time

src, dst = sys.argv[1], sys.argv[2]
signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
while not os.path.exists(src):
    time.sleep(0.05)
out = open(dst, "a", buffering=1)
with open(src, "rb") as f:
    f.seek(0, os.SEEK_END)
    buf = b""
    while True:
        chunk = f.read(1 << 20)
        if not chunk:
            time.sleep(0.001)  # 1 ms poll: this bounds our own added delay
            continue
        now = time.time_ns()
        buf += chunk
        *lines, buf = buf.split(b"\n")
        for line in lines:
            if not line.strip():
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                ev = {"unparsed": line[:500].decode(errors="replace")}
            out.write(json.dumps({"rx_ns": now, "ev": ev}) + "\n")
