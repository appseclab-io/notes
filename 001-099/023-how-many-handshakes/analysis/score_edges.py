#!/usr/bin/env python3
"""Score the edge cases of edges.py.

    python3 -I score_edges.py EDGES_DIR OUT.json

hrr, psk, psk_ke: the pair report of score_pairs.py for each folder.
accept: for each case, how many handshakes the oracle finished (its own log),
and whether the detector saw the oracle's share repeat on the wire.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import detect  # noqa: E402
import score_pairs  # noqa: E402
from score_grid import hellos_b  # noqa: E402


def oracle_log(d):
    """The oracle's per-connection records: the server log or the client log."""
    recs = []
    for name in ("server.log", "client.log"):
        p = os.path.join(d, name)
        if not os.path.exists(p):
            continue
        for line in open(p):
            line = line.strip()
            if line.startswith("{") and '"stack":"rustls"' in line.replace(" ", ""):
                r = json.loads(line)
                if r.get("oracle") is not None:
                    recs.append(r)
    return recs


def main(edges, out_path):
    report = {}
    for sub in ("hrr", "psk", "psk_ke"):
        d = os.path.join(edges, sub)
        if os.path.isdir(d):
            print(f"== {sub}")
            score_pairs.main(d, os.path.join(os.path.dirname(out_path), f"edges-{sub}.json"))
            report[sub] = json.load(open(os.path.join(os.path.dirname(out_path), f"edges-{sub}.json")))
    acc = {}
    d = os.path.join(edges, "accept")
    for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        cd = os.path.join(d, name)
        pcap = os.path.join(cd, "capture.pcap")
        if not os.path.exists(pcap):
            acc[name] = {"error": open(os.path.join(cd, "error.txt")).read()[:300] if os.path.exists(
                os.path.join(cd, "error.txt")) else "no capture"}
            continue
        recs = oracle_log(cd)
        side = "server" if name.startswith("oracle-") else "client"
        hs = hellos_b(pcap)
        verdicts = {k: v["verdict"] for k, v in detect.detect(hs).items() if k.startswith(side)}
        acc[name] = {
            "oracle_side": side,
            "handshakes": len(recs),
            "finished": sum(1 for r in recs if r.get("ok")),
            "keys_used": len({s["gen"] for r in recs for s in r["oracle"]}),
            "errors": sorted({r.get("err") for r in recs if not r.get("ok")} - {None})[:3],
            "detector_on_oracle": verdicts,
        }
    report["accept"] = acc
    with open(out_path, "w") as f:
        json.dump(report, f, indent=1)
    print("== accept")
    for k, v in acc.items():
        print(f"{k:50} {v.get('finished')}/{v.get('handshakes')} keys {v.get('keys_used')} "
              f"{list(v.get('detector_on_oracle', {}).values())} {v.get('errors') or v.get('error', '')}")


if __name__ == "__main__":
    main(*sys.argv[1:])
