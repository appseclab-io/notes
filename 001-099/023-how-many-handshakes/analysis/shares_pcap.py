#!/usr/bin/env python3
"""Method B: read the key shares of TLS 1.3 hellos straight from a pcap file.

No Wireshark code: Ethernet/IPv4/TCP, stream reassembly by sequence number,
TLS records of type 22 until the first encrypted record, then the hello
messages field by field (RFC 9846, 4.1.2, 4.1.3, 4.3.8, 4.3.9, 4.3.11).

    python3 -I shares_pcap.py capture.pcap > hellos.jsonl

One JSON line per ClientHello, ServerHello or HelloRetryRequest:
  conn   client address:port > server address:port (the side that sent the SYN)
  t      capture time of the segment that holds the first byte of the message
  msg    client_hello | server_hello | hello_retry_request
  shares [[group codepoint, key_exchange hex], ...]   (empty when absent)
  key_share  true when the extension is there at all
  selected_group (HRR), psk (true when pre_shared_key is there), psk_modes (CH)
"""
import json
import struct
import sys

# RFC 9846, 4.1.3: the Random of a HelloRetryRequest is SHA-256("HelloRetryRequest")
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
EXT_PSK, EXT_PSK_MODES, EXT_KEY_SHARE = 41, 45, 51


def packets(path):
    with open(path, "rb") as f:
        head = f.read(24)
        magic = head[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            end = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            end = ">"
        else:
            raise SystemExit(f"{path}: not a pcap file (pcapng is not read)")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack(end + "I", head[20:24])[0]
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, frac, incl, _orig = struct.unpack(end + "IIII", h)
            data = f.read(incl)
            yield sec + frac / (1e9 if nano else 1e6), linktype, data


def tcp_segments(path):
    for t, linktype, d in packets(path):
        if linktype == 1:  # Ethernet (tcpdump on lo writes this)
            off = 14
            if struct.unpack("!H", d[12:14])[0] != 0x0800:
                continue
        elif linktype == 113:  # Linux cooked capture
            off = 16
        elif linktype == 101:  # raw IP
            off = 0
        else:
            raise SystemExit(f"link type {linktype} not handled")
        ip = d[off:]
        if ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 15) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        src, dst = ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20]))
        tcp = ip[ihl:total]
        sport, dport, seq = struct.unpack("!HHI", tcp[:8])
        flags = tcp[13]
        doff = (tcp[12] >> 4) * 4
        yield t, (src, sport), (dst, dport), seq, flags, tcp[doff:]


def streams(path):
    """{(client, server): {"c2s": [(seq, t, payload)], "s2c": [...]}}"""
    conns, isn = {}, {}
    for t, a, b, seq, flags, payload in tcp_segments(path):
        syn, ack = flags & 0x02, flags & 0x10
        if syn:
            isn[(a, b)] = seq
            key = (a, b) if not ack else (b, a)
            conns.setdefault(key, {"c2s": [], "s2c": []})
            continue
        if not payload:
            continue
        if (a, b) in conns:
            conns[(a, b)]["c2s"].append((seq, t, payload))
        elif (b, a) in conns:
            conns[(b, a)]["s2c"].append((seq, t, payload))
    return conns, isn


def reassemble(segs, first_seq):
    """Bytes in sequence order from first_seq, and the time of each byte's segment."""
    out, times, nxt = bytearray(), [], first_seq
    for seq, t, p in sorted(segs, key=lambda s: ((s[0] - first_seq) & 0xFFFFFFFF, s[1])):
        rel = (seq - nxt) & 0xFFFFFFFF
        if rel >= 0x80000000:  # starts before nxt: overlap or retransmission
            skip = (nxt - seq) & 0xFFFFFFFF
            if skip >= len(p):
                continue
            p, seq = p[skip:], nxt
        elif rel:
            break  # a hole: stop, as a reader of the wire would have to
        out += p
        times.append((len(out) - len(p), t))
        nxt = (seq + len(p)) & 0xFFFFFFFF
    return bytes(out), times


def time_at(times, pos):
    t = times[0][1]
    for start, ts in times:
        if start > pos:
            break
        t = ts
    return t


def handshake_messages(data, times):
    """Handshake messages carried in plaintext records (type 22) before the first encrypted one."""
    hs, origin, pos = bytearray(), [], 0
    while pos + 5 <= len(data):
        ctype, _ver, length = struct.unpack("!BHH", data[pos:pos + 5])
        frag = data[pos + 5:pos + 5 + length]
        if len(frag) < length:
            break
        if ctype == 23 or ctype == 21:
            break
        if ctype == 22:
            origin.append((len(hs), pos + 5))
            hs += frag
        pos += 5 + length
    p = 0
    while p + 4 <= len(hs):
        mtype = hs[p]
        mlen = int.from_bytes(hs[p + 1:p + 4], "big")
        body = hs[p + 4:p + 4 + mlen]
        if len(body) < mlen:
            break
        wire = next(o + (p - h) for h, o in reversed(origin) if h <= p)
        yield mtype, bytes(body), time_at(times, wire)
        p += 4 + mlen


def extensions(buf):
    n = struct.unpack("!H", buf[:2])[0]
    p, out = 2, {}
    while p + 4 <= 2 + n:
        et, el = struct.unpack("!HH", buf[p:p + 4])
        out[et] = buf[p + 4:p + 4 + el]
        p += 4 + el
    return out


def entries(buf):
    out, p = [], 0
    while p + 4 <= len(buf):
        g, l = struct.unpack("!HH", buf[p:p + 4])
        out.append([g, buf[p + 4:p + 4 + l].hex()])
        p += 4 + l
    return out


def client_hello(b):
    p = 2 + 32
    p += 1 + b[p]
    p += 2 + struct.unpack("!H", b[p:p + 2])[0]
    p += 1 + b[p]
    ext = extensions(b[p:]) if p < len(b) else {}
    ks = ext.get(EXT_KEY_SHARE)
    shares = entries(ks[2:2 + struct.unpack("!H", ks[:2])[0]]) if ks else []
    modes = ext.get(EXT_PSK_MODES)
    return {"msg": "client_hello", "key_share": ks is not None, "shares": shares,
            "psk": EXT_PSK in ext, "psk_modes": list(modes[1:1 + modes[0]]) if modes else None}


def server_hello(b):
    random = b[2:34]
    p = 34
    p += 1 + b[p]
    p += 2 + 1
    ext = extensions(b[p:]) if p < len(b) else {}
    ks = ext.get(EXT_KEY_SHARE)
    if random == HRR_RANDOM:
        return {"msg": "hello_retry_request", "key_share": ks is not None, "shares": [],
                "selected_group": struct.unpack("!H", ks[:2])[0] if ks else None, "psk": EXT_PSK in ext}
    return {"msg": "server_hello", "key_share": ks is not None, "shares": entries(ks) if ks else [],
            "psk": EXT_PSK in ext}


def main(path):
    conns, isn = streams(path)
    for (cli, srv), dirs in conns.items():
        conn = f"{cli[0]}:{cli[1]}>{srv[0]}:{srv[1]}"
        for d, src_dst in (("c2s", (cli, srv)), ("s2c", (srv, cli))):
            if src_dst not in isn or not dirs[d]:
                continue
            data, times = reassemble(dirs[d], (isn[src_dst] + 1) & 0xFFFFFFFF)
            for mtype, body, t in handshake_messages(data, times):
                if mtype == 1 and d == "c2s":
                    rec = client_hello(body)
                elif mtype == 2 and d == "s2c":
                    rec = server_hello(body)
                else:
                    continue
                print(json.dumps({"conn": conn, "t": round(t, 6), **rec}, separators=(",", ":")))


if __name__ == "__main__":
    main(sys.argv[1])
