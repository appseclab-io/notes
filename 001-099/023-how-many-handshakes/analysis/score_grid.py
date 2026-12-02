#!/usr/bin/env python3
"""Score the oracle grid: detector against the truth, and the truth against the rule.

    python3 -I score_grid.py GRID_DIR OUT_DIR

For every run: the hellos are read from the capture twice (shares_pcap.py and
shares_tshark.py) and must agree. The observer's endpoint is the oracle; its
connections are taken in capture order and, for n = 1..8, the first n are given
to the detector. For each (run, n), three answers and an expectation:

  detector  does the detector see a key in two connections?     (read from the wire)
  detector_bytes  the same, comparing the bytes of each part, as before lab 024's review
  truth     did the oracle use one key in two of those n?        (the oracle's own log)
  rule      should it have, by the rule and the planned schedule? (count family only)
  p_detect  for windows of fixed length (epoch), the probability that the probes, at
            the times the capture shows, put two handshakes in one window

and what a check that compares whole key_exchange values would say.
Writes cells.csv (one row per run and n) and summary.json.
"""
import csv
import json
import math
import os
import subprocess
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import detect  # noqa: E402
import shares_pcap  # noqa: E402


def hellos_b(pcap):
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        shares_pcap.main(pcap)
    return [json.loads(l) for l in buf.getvalue().splitlines()]


def hellos_a(pcap):
    out = subprocess.run([sys.executable, "-I", os.path.join(HERE, "shares_tshark.py"), pcap, "20000-29999"],
                         capture_output=True, text=True, check=True).stdout
    return [json.loads(l) for l in out.splitlines()]


def canon(hs):
    return sorted((h["conn"], h["msg"], json.dumps(h["shares"]), h.get("psk"), h.get("selected_group")) for h in hs)


PROBE_SRC = {"server": "127.0.0.10", "client": "127.0.0.20"}


def truth_map(run_dir, spec):
    """(client address, client port) -> the oracle's record of the key it used, for the
    probe connections only. Keyed by address and port: on the server side the other
    handshakes come from another address and can get the same port (found on review).
    Returns (map, duplicates)."""
    out, dups = {}, 0
    with open(os.path.join(run_dir, "truth.jsonl")) as f:
        for line in f:
            r = json.loads(line)
            starts = r.get("oracle") or []
            if not r.get("ok") or len(starts) != 1:
                continue
            if spec["side"] == "server":
                k = (r["peer"], r["peer_port"])
            else:
                if r.get("tag") != "probe":
                    continue
                k = (r["src"], r["sport"])
            if k[0] != PROBE_SRC[spec["side"]]:
                continue
            dups += k in out
            out[k] = starts[0]
    return out, dups


def epoch_p_detect(ts, t):
    """Probability that two of the handshakes at times ts share a window, for windows
    of length t with a uniform phase: exact, from the measured times."""
    if len(ts) < 2:
        return 0.0
    ts = [x - ts[0] for x in ts]
    cuts = sorted({(-x) % t for x in ts} | {0.0, t})
    hit = 0.0
    for a, b in zip(cuts, cuts[1:]):
        if b > a:
            phi = (a + b) / 2
            w = [math.floor((x + phi) / t) for x in ts]
            if len(set(w)) < len(w):
                hit += b - a
    return hit / t


def rule_predicts(spec, n):
    if spec["family"] not in ("count", "forms") or n < 2:
        return None if spec["family"] not in ("count", "forms") else False
    k, s, phase = spec["k"], spec["m"] + 1, spec["phase"]
    if k == 0:
        return True
    windows = [(phase + i * s) // k for i in range(n)]
    return len(set(windows)) < n


def score(grid, out):
    os.makedirs(out, exist_ok=True)
    rows, problems = [], []
    agree = defaultdict(int)
    for rid in sorted(os.listdir(grid)):
        d = os.path.join(grid, rid)
        if not os.path.exists(os.path.join(d, "done")):
            problems.append((rid, "not done"))
            continue
        spec = json.load(open(os.path.join(d, "spec.json")))
        pcap = os.path.join(d, "capture.pcap")
        hb, ha = hellos_b(pcap), hellos_a(pcap)
        same = canon(ha) == canon(hb)
        agree["runs"] += 1
        agree["methods_agree"] += same
        with open(os.path.join(d, "hellos.jsonl"), "w") as f:
            f.writelines(json.dumps(h, separators=(",", ":")) + "\n" for h in hb)
        gens, dups = truth_map(d, spec)
        side = spec["side"]
        conns = detect.connections(hb)
        key = [k for k in conns if k[0] == side]
        if len(key) != 1:
            problems.append((rid, f"{len(key)} endpoints on the {side} side"))
            continue
        observed = sorted(conns[key[0]].items(), key=lambda kv: kv[1]["t"])
        cli = lambda c: (c.split(">")[0].rsplit(":", 1)[0], int(c.split(">")[0].rsplit(":", 1)[1]))
        calls = [gens[cli(c)]["call"] if cli(c) in gens else None for c, _ in observed]
        # A run with any of these is reported and not scored: "the first n captured"
        # must be "the first n probes", in the order the endpoint made them.
        bad = []
        if not same:
            bad.append("the two readers disagree")
        if len(observed) != 8:
            bad.append(f"{len(observed)} probe connections captured")
        if dups:
            bad.append(f"{dups} probes share an address and port in the oracle's log")
        if None in calls:
            bad.append("a probe has no record in the oracle's log")
        elif calls != sorted(calls):
            bad.append("capture order differs from the oracle's order")
        if bad:
            problems.append((rid, "; ".join(bad)))
            continue
        for n in range(1, len(observed) + 1):
            first = dict(observed[:n])
            names = set(first)
            sub = [h for h in hb if h["conn"] in names]
            v = detect.judge({c: r for c, r in detect.connections(sub)[key[0]].items()})
            vw = detect.judge({c: r for c, r in detect.connections(sub, whole=True)[key[0]].items()})
            vb = detect.judge({c: r for c, r in detect.connections(sub, by="bytes")[key[0]].items()})
            g = [gens[cli(c)]["gen"] for c in names]
            truth = len(set(g)) < len(g)
            rows.append({
                "id": rid, "family": spec["family"], "side": side, "group": spec["group"],
                "k": spec.get("k"), "m": spec.get("m"), "phase": spec.get("phase"),
                "kind": spec.get("kind", "count"), "t_ms": spec.get("t_ms"), "ratio": spec.get("ratio"),
                "d_ms": spec.get("d_ms"), "bg": spec.get("bg"), "rep": spec.get("rep"), "n": n,
                "span_ms": round((observed[n - 1][1]["t"] - observed[0][1]["t"]) * 1000, 1),
                "triple_ms": None if v["tightest_triple_s"] is None else round(v["tightest_triple_s"] * 1000, 1),
                "detector": v["verdict"] == "reuse", "detector_bytes": vb["verdict"] == "reuse",
                "whole_share": vw["verdict"] == "reuse", "forms": bool(spec.get("forms")),
                "truth": truth, "rule": rule_predicts(spec, n),
                "p_detect": round(epoch_p_detect([c["t"] for _, c in observed[:n]], spec["t_ms"] / 1000), 4)
                if spec.get("kind") == "epoch" else None,
                "endpoint_reuses": not (spec["family"] in ("count", "forms") and spec["k"] == 1),
            })
    with open(os.path.join(out, "cells.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    conf = defaultdict(int)
    for r in rows:
        if r["n"] < 2:  # one share: nothing to compare, "no" by definition
            continue
        conf[f"detector={r['detector']} truth={r['truth']}"] += 1
        conf[f"detector_bytes={r['detector_bytes']} truth={r['truth']}"] += 1
        conf[f"whole_share={r['whole_share']} truth={r['truth']}"] += 1
        if r["rule"] is not None:
            conf[f"rule={r['rule']} truth={r['truth']}"] += 1
    summary = {"runs": agree["runs"], "methods_agree": agree["methods_agree"], "cells": len(rows),
               "cells_n_at_least_2": sum(r["n"] >= 2 for r in rows),
               "confusion": dict(sorted(conf.items())), "problems": problems[:50], "problem_count": len(problems)}
    with open(os.path.join(out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    score(sys.argv[1], sys.argv[2])
