#!/usr/bin/env python3
"""The attacker's side, on the node's public IP.

:4444 plays a reverse-shell handler: it sends one command and records what
comes back. :3333 plays a mining pool: it records the login line.
Every connection is logged as one JSON line, so the enforcement tests can
show whether a blocked connection still reached us, and with what bytes.
Usage: listener.py OUT.jsonl
"""
import json
import socket
import sys
import threading
import time

out = open(sys.argv[1], "a", buffering=1)
lock = threading.Lock()


def log(rec):
    with lock:
        out.write(json.dumps(rec) + "\n")


def handle(conn, peer, port):
    rec = {"port": port, "peer": peer[0], "accept_ns": time.time_ns()}
    conn.settimeout(6)
    data = b""
    try:
        if port == 4444:
            conn.sendall(b"echo rtsec-revshell-ok; exit\n")
        while len(data) < 4096:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
    except (socket.timeout, ConnectionResetError) as e:
        rec["error"] = type(e).__name__
    finally:
        conn.close()
    rec.update(end_ns=time.time_ns(), bytes=len(data), data=data[:300].decode(errors="replace"))
    log(rec)


def serve(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    while True:
        conn, peer = s.accept()
        threading.Thread(target=handle, args=(conn, peer, port), daemon=True).start()


for p in (4444, 3333):
    threading.Thread(target=serve, args=(p,), daemon=True).start()
while True:
    time.sleep(3600)
