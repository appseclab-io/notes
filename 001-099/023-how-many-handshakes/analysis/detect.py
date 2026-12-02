#!/usr/bin/env python3
"""The detector: compare key shares across connections, per endpoint and side.

    python3 -I detect.py hellos.jsonl [--whole | --bytes] [--client-by ip|conn] [--server-by ipport|ip]

Reads the hello records of shares_pcap.py or shares_tshark.py. A share is
split into its parts (groups.json, from RFC 10024 for the hybrid groups), and
parts of the same algorithm are compared wherever they appear: the X25519 part
of an X25519MLKEM768 share and a plain X25519 share are the same kind of value.
Each part is compared by the key it stands for (keyform.py), not by its bytes:
one X25519 key can be written as 16 different byte strings that give every
peer the same shared secret (found by the review of lab 024). A key seen in
two or more connections of the same endpoint is reuse. The same key twice
inside one connection (a hybrid and a plain share in one ClientHello, which
RFC 9954 allows) is not, and is counted apart.

--bytes compares the parts by their bytes, as this detector did before.
--whole compares each key_exchange value whole, by its bytes, as a naive check would.

The verdict says what the sample can and cannot show:
  reuse                 two connections carried the same value
  no reuse seen         n >= 2 samples, all values different; with n >= 3 the
                        tightest three consecutive samples bound the windows it
                        rules out: any reuse lasting longer than that span (in
                        time) would have put two of the three in one window
  inconclusive          fewer than two samples: one share proves nothing
"""
import json
import os
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import keyform  # noqa: E402

with open(os.path.join(HERE, "groups.json")) as f:
    GROUPS = {int(k): v for k, v in json.load(f)["groups"].items()}


def parts(group, hexval, side, whole=False, by="key"):
    """[(label, hex)] for one key_exchange value: by="key" gives the value each part is
    compared by (keyform.key), by="bytes" the bytes as they were."""
    g = GROUPS.get(group)
    if whole or g is None:
        return [(f"{g['name'] if g else group}:whole", hexval)]
    layout = g.get(side)
    if not layout:
        out = [(g["part"], hexval)]
    else:
        out, p = [], 0
        for label, n in layout:
            out.append((label, hexval[2 * p:2 * (p + n)]))
            p += n
        if 2 * p != len(hexval):  # length does not match the layout: keep it whole
            return [(f"{g['name']}:whole", hexval)]
    if by == "key":
        out = [(label, keyform.key(label, v)) for label, v in out]
    return out


def endpoint(conn, side, client_by="ip", server_by="ipport"):
    cli, srv = conn.split(">")
    if side == "client":
        return cli.rsplit(":", 1)[0] if client_by == "ip" else cli
    return srv if server_by == "ipport" else srv.rsplit(":", 1)[0]


def connections(hellos, whole=False, client_by="ip", server_by="ipport", by="key"):
    """{(side, endpoint): {conn: {"t": first hello time, "values": set, "dups": n, "msgs": [...]}}}"""
    out = defaultdict(dict)
    for h in sorted(hellos, key=lambda r: r["t"]):
        side = "client" if h["msg"] == "client_hello" else "server"
        ep = endpoint(h["conn"], side, client_by, server_by)
        c = out[(side, ep)].setdefault(h["conn"], {"t": h["t"], "values": set(), "dups": 0, "msgs": []})
        c["msgs"].append(h["msg"])
        for group, val in h["shares"]:
            for label, v in parts(group, val, side, whole, by):
                if (label, v) in c["values"]:
                    c["dups"] += 1
                c["values"].add((label, v))
    return out


def judge(conns):
    """Verdict for one endpoint and side, from {conn: record}."""
    seen = sorted(conns.items(), key=lambda kv: kv[1]["t"])
    samples = [(k, c) for k, c in seen if c["values"]]
    where = defaultdict(list)
    for k, c in samples:
        for v in c["values"]:
            where[v].append((c["t"], k))
    reused = []
    for (label, v), uses in where.items():
        if len(uses) > 1:
            reused.append({"part": label, "value": v[:16], "connections": len(uses),
                           "first_t": uses[0][0], "last_t": uses[-1][0]})
    ts = [c["t"] for _, c in samples]
    triple = min((ts[i + 2] - ts[i] for i in range(len(ts) - 2)), default=None)
    pair = min((ts[i + 1] - ts[i] for i in range(len(ts) - 1)), default=None)
    if reused:
        verdict = "reuse"
    elif len(samples) >= 2:
        verdict = "no reuse seen"
    else:
        verdict = "inconclusive"
    distinct = defaultdict(set)
    for k, c in samples:
        for label, v in c["values"]:
            distinct[label].add(v)
    return {
        "connections": len(seen),
        "samples": len(samples),
        "without_share": len(seen) - len(samples),
        "span_s": round(ts[-1] - ts[0], 6) if ts else None,
        "tightest_pair_s": None if pair is None else round(pair, 6),
        "tightest_triple_s": None if triple is None else round(triple, 6),
        "distinct": {k: len(v) for k, v in sorted(distinct.items())},
        "same_value_inside_one_connection": sum(c["dups"] for _, c in samples),
        "hello_retry_connections": sum(1 for _, c in seen if "hello_retry_request" in c["msgs"]),
        "reused": sorted(reused, key=lambda r: (-r["connections"], r["part"])),
        "verdict": verdict,
        "rules_out_reuse_longer_than_s": None if verdict != "no reuse seen" or triple is None else round(triple, 6),
    }


def detect(hellos, whole=False, client_by="ip", server_by="ipport", by="key"):
    return {f"{side} {ep}": judge(cs)
            for (side, ep), cs in sorted(connections(hellos, whole, client_by, server_by, by).items())}


def load(path):
    with open(path) as f:
        return [json.loads(l) for l in f if l.strip()]


if __name__ == "__main__":
    args = sys.argv[1:]
    opt = lambda k, d: args[args.index(k) + 1] if k in args else d
    res = detect(load(args[0]), "--whole" in args, opt("--client-by", "ip"), opt("--server-by", "ipport"),
                 "bytes" if "--bytes" in args else "key")
    print(json.dumps(res, indent=1))
