#!/usr/bin/env python3
"""The oracle grid: an endpoint that reuses its key share by a known rule, and
an observer that captures only some of its connections.

    python3 -I grid.py OUT_DIR [--only count|time|forms] [--workers N] [--limit N]

Three families, all run for the server side and the client side:

count  The oracle changes its key every K handshakes, K in 1 (the control: a new
       key each time), 2, 3, 4, 6, 8, 16 and 0 (never: one key for the process),
       in every phase 0..K-1. The observer sees 8 probe handshakes; between two
       probes the endpoint makes M other handshakes the observer does not see,
       M in 0, 1, 3, 7. Groups x25519 and x25519mlkem768.
time   The oracle changes its key every T ms (epoch: fixed boundaries, random
       offset) or keeps a key T ms from its first use (ttl), T in 500 and 2000.
       One handshake the observer does not see opens the run at 0; the 8 probes
       start after a random delay below T and are D = T/8, T/4, 3T/8, T/2, 5T/8,
       3T/4, T, 3T/2 apart; other handshakes run every T/10 or not at all. Eight
       repetitions with a new random phase. Group x25519mlkem768.
forms  The count family's rules for K in 1, 2, 4 and 0, M in 0 and 1, every
       phase, with the oracle writing its X25519 key in a different one of 16
       forms at each handshake (--forms of the oracle): the same key, other
       bytes. A control for the detector, added after the review of lab 024
       found that comparing bytes misses such a key. Groups x25519 and
       x25519mlkem768. Its ids follow the time family's, so theirs are unchanged.

Server side: the oracle serves; probes come from 127.0.0.10, the other
handshakes from 127.0.0.2, and the capture keeps host 127.0.0.10 only.
Client side: the oracle (127.0.0.20) connects to an observed server for the
probes and to another server for the rest; the capture keeps the observed
server's port only.
"""
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lab import Capture, listening, stop  # noqa: E402

PROBES = 8
SEED = 23


def specs():
    out = []
    for side in ("server", "client"):
        for group in ("x25519", "x25519mlkem768"):
            for k in (1, 2, 3, 4, 6, 8, 16, 0):
                for m in (0, 1, 3, 7):
                    for phase in range(max(k, 1)):
                        out.append({"family": "count", "side": side, "group": group, "k": k, "m": m,
                                    "phase": phase, "rule": f"count:{k}:{phase}"})
    rng = random.Random(SEED)
    for side in ("server", "client"):
        for rule in ("epoch", "ttl"):
            for t in (500, 2000):
                for num, den in ((1, 8), (1, 4), (3, 8), (1, 2), (5, 8), (3, 4), (1, 1), (3, 2)):
                    for bg in (False, True):
                        for rep in range(8):
                            offset = rng.randrange(t)
                            delay = rng.randrange(t)
                            out.append({"family": "time", "side": side, "group": "x25519mlkem768", "kind": rule,
                                        "t_ms": t, "ratio": f"{num}/{den}", "d_ms": t * num // den, "bg": bg,
                                        "rep": rep, "offset_ms": offset, "delay_ms": delay,
                                        "rule": f"epoch:{t}:{offset}" if rule == "epoch" else f"ttl:{t}"})
    for side in ("server", "client"):
        for group in ("x25519", "x25519mlkem768"):
            for k in (1, 2, 4, 0):
                for m in (0, 1):
                    for phase in range(max(k, 1)):
                        out.append({"family": "forms", "side": side, "group": group, "k": k, "m": m,
                                    "phase": phase, "rule": f"count:{k}:{phase}", "forms": True})
    for i, s in enumerate(out):
        s["id"] = f"{i:04d}"
        s["port"] = 20000 + 3 * i  # oracle server, or the observed server on the client side
    return out


def schedule(s):
    """[(t_ms, source, port, tag)] in the order the endpoint makes them."""
    probe_src = "127.0.0.10" if s["side"] == "server" else "127.0.0.20"
    bg_src = "127.0.0.2" if s["side"] == "server" else "127.0.0.20"
    probe_port = s["port"]
    bg_port = s["port"] if s["side"] == "server" else s["port"] + 1
    rows = []
    if s["family"] in ("count", "forms"):
        for i in range(PROBES):
            rows.append((0, probe_src, probe_port, "probe"))
            if i < PROBES - 1:
                rows += [(0, bg_src, bg_port, "bg")] * s["m"]
        return rows
    # A first handshake at 0 that the observer does not see. The first handshake
    # of a process starts late (tens to hundreds of ms); without it the first
    # probe would carry that delay, and in ttl the key would always be born at
    # the first probe (found on review).
    start, d, t = s["delay_ms"], s["d_ms"], s["t_ms"]
    rows = [(0, bg_src, bg_port, "warm")]
    rows += [(start + i * d, probe_src, probe_port, "probe") for i in range(PROBES)]
    if s["bg"]:
        step, end = t // 10, start + (PROBES - 1) * d + t // 10
        rows += [(j * step, bg_src, bg_port, "bg") for j in range(1, end // step + 1)]
    rank = {"warm": 0, "bg": 1, "probe": 2}
    return sorted(rows, key=lambda r: (r[0], rank[r[3]]))


def server(port, log, extra=()):
    p = subprocess.Popen(["rustls-lab", "server", "--port", str(port), "--no-tickets", "--log", log, *extra],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    for _ in range(400):
        if listening(port):
            return p
        time.sleep(0.025)
    raise RuntimeError(f"server on {port} did not start")


def run(s, out):
    d = os.path.join(out, s["id"])
    if os.path.exists(os.path.join(d, "done")):
        return s["id"], "cached"
    os.makedirs(d, exist_ok=True)
    # The logs are written inside the container and moved when the run ends.
    # Written line by line to the folder shared with the host, each line could
    # take hundreds of milliseconds under load, and the schedule of the time
    # runs stretched up to five times (first pass, README).
    w = tempfile.mkdtemp(prefix=f"grid-{s['id']}-", dir="/tmp")
    rows = schedule(s)
    with open(os.path.join(w, "schedule.txt"), "w") as f:
        f.writelines(f"{t} {src} {port} {tag}\n" for t, src, port, tag in rows)
    procs = []
    try:
        oracle = ["--oracle", s["group"], "--rule", s["rule"]] + (["--forms"] if s.get("forms") else [])
        if s["side"] == "server":
            procs.append(server(s["port"], os.path.join(w, "truth.jsonl"), oracle))
            bpf = f"host 127.0.0.10 and tcp port {s['port']}"
            client = ["rustls-lab", "client", "--schedule", os.path.join(w, "schedule.txt"),
                      "--log", os.path.join(w, "driver.jsonl")]
        else:
            procs.append(server(s["port"], os.path.join(w, "observed-server.jsonl")))
            procs.append(server(s["port"] + 1, os.path.join(w, "other-server.jsonl")))
            bpf = f"tcp port {s['port']}"
            client = ["rustls-lab", "client", "--schedule", os.path.join(w, "schedule.txt"),
                      "--log", os.path.join(w, "truth.jsonl"), *oracle]
        cap = Capture(os.path.join(d, "capture.pcap"), bpf)
        r = subprocess.run(client, capture_output=True, text=True, timeout=60 + rows[-1][0] / 1000)
        msg = cap.stop()
        for p in procs:
            stop(p)
        for name in os.listdir(w):
            shutil.move(os.path.join(w, name), os.path.join(d, name))
        with open(os.path.join(d, "spec.json"), "w") as f:
            json.dump({**s, "client_rc": r.returncode, "client_err": r.stderr[-400:], "tcpdump": msg}, f, indent=1)
        open(os.path.join(d, "done"), "w").close()
        return s["id"], "ok" if r.returncode == 0 else f"client rc {r.returncode}"
    finally:
        for p in procs:
            stop(p)
        shutil.rmtree(w, ignore_errors=True)


def main():
    out = sys.argv[1]
    args = sys.argv[2:]
    opt = lambda k, dflt: args[args.index(k) + 1] if k in args else dflt
    todo = [s for s in specs() if opt("--only", s["family"]) == s["family"]]
    todo = todo[: int(opt("--limit", len(todo)))]
    todo = todo[:: int(opt("--every", "1"))]
    workers = int(opt("--workers", "8"))
    os.makedirs(out, exist_ok=True)
    t0 = time.time()
    # Count runs are short and CPU-bound: fewer at once. Time runs mostly sleep.
    bad = []
    with ThreadPoolExecutor(workers) as ex:
        for i, (rid, status) in enumerate(ex.map(lambda s: run(s, out), todo), 1):
            if status not in ("ok", "cached"):
                bad.append((rid, status))
            if i % 50 == 0 or i == len(todo):
                print(f"{i}/{len(todo)} runs, {time.time() - t0:.0f} s, {len(bad)} with errors", flush=True)
    for rid, status in bad:
        print("error", rid, status)


if __name__ == "__main__":
    main()
