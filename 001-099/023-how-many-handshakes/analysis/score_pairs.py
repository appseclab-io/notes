#!/usr/bin/env python3
"""Score a folder of pair captures (pairs.py or edges.py): per stack and side.

    python3 -I score_pairs.py RUN_DIR OUT.json

For each pair folder: hellos read twice (shares_pcap.py, shares_tshark.py),
which must agree; then each stack is judged on all its connections at once,
as a server across every client and as a client across every server.
"""
import json
import os
import subprocess
import sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import detect  # noqa: E402
from score_grid import canon, hellos_a, hellos_b  # noqa: E402

NAMES = {int(k): v["name"] for k, v in detect.GROUPS.items()}


def main(run_dir, out_path):
    per_pair, servers, clients = {}, defaultdict(dict), defaultdict(dict)
    whole_s, whole_c = defaultdict(dict), defaultdict(dict)
    bytes_s, bytes_c = defaultdict(dict), defaultdict(dict)
    for name in sorted(os.listdir(run_dir)):
        d = os.path.join(run_dir, name)
        pcap = os.path.join(d, "capture.pcap")
        if "__" not in name or not os.path.exists(pcap):
            continue
        srv, cli = name.split("__", 1)
        hb, ha = hellos_b(pcap), hellos_a(pcap)
        with open(os.path.join(d, "hellos.jsonl"), "w") as f:
            f.writelines(json.dumps(h, separators=(",", ":")) + "\n" for h in hb)
        conns = detect.connections(hb)
        cw = detect.connections(hb, whole=True)
        cb = detect.connections(hb, by="bytes")
        sh = [h for h in hb if h["msg"] == "server_hello"]
        ch = [h for h in hb if h["msg"] == "client_hello"]
        first_ch = {}
        for h in sorted(ch, key=lambda h: h["t"]):
            first_ch.setdefault(h["conn"], h)
        per_pair[name] = {
            "methods_agree": canon(ha) == canon(hb),
            "connections": len({h["conn"] for h in ch}),
            "server_hellos": len(sh),
            "hello_retry": sum(h["msg"] == "hello_retry_request" for h in hb),
            "psk_offered": sum(bool(h.get("psk")) for h in ch),
            "psk_accepted": sum(bool(h.get("psk")) for h in sh),
            "server_hello_without_share": sum(not h["key_share"] for h in sh),
            "group": dict(Counter(NAMES.get(h["shares"][0][0], h["shares"][0][0]) for h in sh if h["shares"])),
            "client_offers": dict(Counter(" + ".join(NAMES.get(g, str(g)) for g, _ in h["shares"]) or "(empty)"
                                          for h in first_ch.values())),
        }
        for (side, _ep), cs in conns.items():
            (servers[srv] if side == "server" else clients[cli]).update(cs)
        for (side, _ep), cs in cw.items():
            (whole_s[srv] if side == "server" else whole_c[cli]).update(cs)
        for (side, _ep), cs in cb.items():
            (bytes_s[srv] if side == "server" else bytes_c[cli]).update(cs)
    report = {
        "pairs": per_pair,
        "as_server": {s: detect.judge(cs) for s, cs in sorted(servers.items())},
        "as_client": {c: detect.judge(cs) for c, cs in sorted(clients.items())},
        "whole_share_as_server": {s: detect.judge(cs)["verdict"] for s, cs in sorted(whole_s.items())},
        "whole_share_as_client": {c: detect.judge(cs)["verdict"] for c, cs in sorted(whole_c.items())},
        "bytes_as_server": {s: detect.judge(cs)["verdict"] for s, cs in sorted(bytes_s.items())},
        "bytes_as_client": {c: detect.judge(cs)["verdict"] for c, cs in sorted(bytes_c.items())},
    }
    with open(out_path, "w") as f:
        json.dump(report, f, indent=1)
    bad = [k for k, v in per_pair.items() if not v["methods_agree"]]
    print(f"{len(per_pair)} pairs, methods disagree on {len(bad)}: {bad[:5]}")
    for side in ("as_server", "as_client"):
        for s, v in report[side].items():
            print(f"{side:9} {s:8} samples {v['samples']:4} distinct {v['distinct']} -> {v['verdict']}"
                  + (f" {v['reused'][:1]}" if v["reused"] else ""))


if __name__ == "__main__":
    main(*sys.argv[1:])
