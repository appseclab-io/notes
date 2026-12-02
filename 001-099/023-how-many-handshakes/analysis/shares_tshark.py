#!/usr/bin/env python3
"""Method A: the key shares of TLS 1.3 hellos as Wireshark's dissector reads them.

    python3 -I shares_tshark.py capture.pcap [PORT_RANGE] > hellos.jsonl

PORT_RANGE (default 20000-29999) is decoded as TLS. The output has the same
shape as shares_pcap.py, so the two can be compared line by line.
"""
import json
import subprocess
import sys

HRR_RANDOM = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
FIELDS = [
    "frame.time_epoch", "tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport",
    "tls.handshake.type", "tls.handshake.random",
    "tls.handshake.extensions_key_share_group", "tls.handshake.extensions_key_share_key_exchange",
    "tls.handshake.extensions_key_share_selected_group", "tls.handshake.extension.type",
    "tls.extension.psk_ke_mode",
]


def run(pcap, ports):
    cmd = ["tshark", "-r", pcap, "-d", f"tcp.port=={ports},tls", "-o", "tcp.desegment_tcp_streams:TRUE",
           "-o", "tls.desegment_ssl_records:TRUE", "-Y", "tls.handshake.type == 1 || tls.handshake.type == 2",
           "-T", "json"] + sum((["-e", f] for f in FIELDS), [])
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    return json.loads(out or "[]")


def as_int(v):
    return int(v, 0) if isinstance(v, str) and v.startswith("0x") else int(v)


def main(pcap, ports="20000-29999"):
    syn_side = {}
    for pkt in run(pcap, ports):
        f = pkt["_source"]["layers"]
        g = lambda k: f.get(k, [])
        src = f"{g('ip.src')[0]}:{g('tcp.srcport')[0]}"
        dst = f"{g('ip.dst')[0]}:{g('tcp.dstport')[0]}"
        t = float(g("frame.time_epoch")[0])
        types = [as_int(x) for x in g("tls.handshake.type")]
        groups = [as_int(x) for x in g("tls.handshake.extensions_key_share_group")]
        values = [x.replace(":", "") for x in g("tls.handshake.extensions_key_share_key_exchange")]
        ext_types = [as_int(x) for x in g("tls.handshake.extension.type")]
        randoms = [x.replace(":", "") for x in g("tls.handshake.random")]
        for i, ht in enumerate(types):
            if ht == 1:
                conn = f"{src}>{dst}"
                modes = [as_int(x) for x in g("tls.extension.psk_ke_mode")]
                rec = {"msg": "client_hello", "key_share": 51 in ext_types,
                       "shares": [[gr, v] for gr, v in zip(groups, values)],
                       "psk": 41 in ext_types, "psk_modes": modes or None}
            elif ht == 2:
                conn = f"{dst}>{src}"
                if randoms and randoms[i if i < len(randoms) else 0] == HRR_RANDOM:
                    sel = g("tls.handshake.extensions_key_share_selected_group")
                    rec = {"msg": "hello_retry_request", "key_share": 51 in ext_types, "shares": [],
                           "selected_group": as_int(sel[0]) if sel else None, "psk": 41 in ext_types}
                else:
                    rec = {"msg": "server_hello", "key_share": 51 in ext_types,
                           "shares": [[gr, v] for gr, v in zip(groups, values)], "psk": 41 in ext_types}
            else:
                continue
            print(json.dumps({"conn": conn, "t": round(t, 6), **rec}, separators=(",", ":")))


if __name__ == "__main__":
    main(*sys.argv[1:])
