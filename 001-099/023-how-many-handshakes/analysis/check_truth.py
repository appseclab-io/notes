#!/usr/bin/env python3
"""Two checks on the oracle grid that do not go through the detector.

    python3 -I check_truth.py GRID_DIR OUT.json      (after score_grid.py)

1. The log against the wire. For every probe, the oracle logged the first 8
   bytes of the X25519 public value it sent (in the forms control, the bytes
   of the form it wrote, "x25519_sent"). The X25519 part of the share in the
   capture must start with the same bytes. This checks that the truth the
   grid is scored against is the key that went on the wire.
2. The spacing. The time runs plan their probes D ms apart. The machine was
   shared with other work while they ran (lab 024 among it), so the probes
   left late by some amount. The spacing is measured on the capture
   timestamps, from one hello of the oracle to the next (its ServerHellos on
   the server side, its ClientHellos on the client side), and reported
   against D.
"""
import json
import os
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import detect  # noqa: E402


def x25519_part(hello, side):
    for group, val in hello["shares"]:
        for label, v in detect.parts(group, val, side, by="bytes"):
            if label == "x25519":
                return v
    return None


def main(grid, out_path):
    checked = matched = 0
    mismatches = []
    devs = []  # (ratio, t_ms, deviation in ms) per gap
    worst = []
    for rid in sorted(os.listdir(grid)):
        d = os.path.join(grid, rid)
        hp = os.path.join(d, "hellos.jsonl")
        if not os.path.exists(hp):
            continue
        spec = json.load(open(os.path.join(d, "spec.json")))
        side = spec["side"]
        msg = "server_hello" if side == "server" else "client_hello"
        hellos = [json.loads(l) for l in open(hp)]
        wire = {}
        for h in hellos:
            if h["msg"] != msg:
                continue
            ip, port = h["conn"].split(">")[0].rsplit(":", 1)
            wire.setdefault((ip, int(port)), (h["t"], x25519_part(h, side)))
        truth = {}
        for line in open(os.path.join(d, "truth.jsonl")):
            r = json.loads(line)
            if not r.get("ok") or not r.get("oracle"):
                continue
            if side == "client" and r.get("tag") != "probe":
                continue
            # by address and port: other handshakes come from another address
            k = (r["peer"], r["peer_port"]) if side == "server" else (r["src"], r["sport"])
            o = r["oracle"][-1]
            truth[k] = o.get("x25519_sent", o["x25519"])
        for port, (_t, part) in wire.items():
            checked += 1
            if part is not None and port in truth and part.startswith(truth[port]):
                matched += 1
            else:
                mismatches.append({"run": rid, "client": f"{port[0]}:{port[1]}", "wire": (part or "")[:16], "log": truth.get(port)})
        if spec["family"] == "time":
            ts = sorted(t for t, _ in wire.values())
            gaps = [(b - a) * 1000 for a, b in zip(ts, ts[1:])]
            run_devs = [g - spec["d_ms"] for g in gaps]
            devs += [(spec["ratio"], spec["t_ms"], x) for x in run_devs]
            worst.append((max(abs(x) for x in run_devs), rid))

    def summary(xs):
        if not xs:
            return None
        xs = sorted(xs)
        q = lambda p: round(xs[min(len(xs) - 1, int(p * len(xs)))], 2)
        return {"gaps": len(xs), "median_ms": round(statistics.median(xs), 2), "p95_ms": q(0.95),
                "p99_ms": q(0.99), "max_ms": round(xs[-1], 2), "min_ms": round(xs[0], 2)}

    report = {
        "log_against_wire": {"probes": checked, "matched": matched, "mismatches": mismatches[:20],
                             "mismatch_count": len(mismatches)},
        # signed: below 0 the probe came early (its gap is short), above 0 late
        "spacing_minus_planned_D": {
            "all": summary([x for _, _, x in devs]),
            "all_absolute": summary([abs(x) for _, _, x in devs]),
            "T=500": summary([x for _, t, x in devs if t == 500]),
            "T=2000": summary([x for _, t, x in devs if t == 2000]),
            "worst_runs": [{"run": r, "max_abs_ms": round(m, 2)} for m, r in sorted(worst, reverse=True)[:5]],
        },
    }
    with open(out_path, "w") as f:
        json.dump(report, f, indent=1)
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:])
