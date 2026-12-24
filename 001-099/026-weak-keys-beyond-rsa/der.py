# from lab-standards edb89f0, lib/py/cryptostd/der.py
"""DER (ITU-T X.690) written and read byte by byte, so a lab can make and read what libraries refuse.

From lab 020 (der.py, Python) and lab 021 (der.mjs, JavaScript), made one. Two fixes over the labs:
  - an OID whose first two arcs give 40*X + Y >= 128 (any 2.Y with Y >= 48) is written in base 128, as
    X.690 8.19.4 asks; the labs wrote it as one byte, right only for the OIDs they used;
  - read() checks that the length fits in the buffer, and strict=True refuses what DER forbids
    (long form for a short length, leading zero length octets, indefinite length).
"""
import base64
import datetime
import re

# ---- writing -----------------------------------------------------------------------------------------------


def length(n, extra=0):
    """Length octets. extra > 0 writes the long form with that many leading zero octets (BER, not DER)."""
    if n < 0x80 and not extra:
        return bytes([n])
    body = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    body = b"\x00" * extra + body
    return bytes([0x80 | len(body)]) + body


def tlv(tag, content, extra=0):
    return bytes([tag]) + length(len(content), extra) + content


def seq(*items, extra=0):
    return tlv(0x30, b"".join(items), extra)


def set_of(*items, sort=True):
    """SET OF; DER orders the encodings (X.690 11.6)."""
    return tlv(0x31, b"".join(sorted(items) if sort else items))


def integer(n, pad=0, unsigned=False):
    """INTEGER in two's complement. pad adds zero octets in front (not minimal); unsigned writes the bare
    magnitude, so a top bit set reads as negative."""
    if n == 0:
        body = b"\x00"
    elif unsigned:
        body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    elif n > 0:
        body = n.to_bytes(n.bit_length() // 8 + 1, "big")
    else:
        body = n.to_bytes((n + 1).bit_length() // 8 + 1, "big", signed=True)
    return tlv(0x02, b"\x00" * pad + body)


def _base128(v):
    out = [v & 0x7F]
    v >>= 7
    while v:
        out.append(0x80 | (v & 0x7F))
        v >>= 7
    return bytes(reversed(out))


def oid_body(dotted):
    parts = [int(p) for p in dotted.split(".")]
    if len(parts) < 2 or parts[0] > 2 or (parts[0] < 2 and parts[1] > 39):
        raise ValueError(f"not a valid OID: {dotted}")
    return _base128(40 * parts[0] + parts[1]) + b"".join(_base128(p) for p in parts[2:])


def oid(dotted):
    return tlv(0x06, oid_body(dotted))


NULL = b"\x05\x00"
TRUE = b"\x01\x01\xff"


def bit_string(content, unused=0):
    return tlv(0x03, bytes([unused]) + content)


def octet_string(content):
    return tlv(0x04, content)


def explicit(n, content):
    """[n] EXPLICIT (context-specific, constructed)."""
    return tlv(0xA0 | n, content)


def utf8(s):
    return tlv(0x0C, s.encode())


def utc_time(t):
    return tlv(0x17, t.strftime("%y%m%d%H%M%SZ").encode())


def name(common_name):
    """A Name with one commonName."""
    return seq(set_of(seq(oid("2.5.4.3"), utf8(common_name))))


def algorithm_identifier(dotted, parameters=None):
    """AlgorithmIdentifier; parameters=None leaves them out (ML-KEM, ML-DSA, SLH-DSA, Ed25519), NULL for RSA."""
    return seq(oid(dotted), parameters) if parameters is not None else seq(oid(dotted))


def spki(algorithm_der, public_key):
    """SubjectPublicKeyInfo (RFC 5280 4.1.2.7) around raw public key bytes."""
    return seq(algorithm_der, bit_string(public_key))


def pem(label, der):
    b64 = base64.b64encode(der).decode()
    return f"-----BEGIN {label}-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + f"\n-----END {label}-----\n"


# ---- reading -----------------------------------------------------------------------------------------------


class DerError(ValueError):
    pass


def read(b, i=0, strict=False):
    """One TLV at offset i: (tag, content, offset after it). Single-octet tags only (all the labs need).
    strict=True refuses BER length forms that DER forbids."""
    if i + 2 > len(b):
        raise DerError(f"truncated at {i}")
    tag, first, j = b[i], b[i + 1], i + 2
    if tag & 0x1F == 0x1F:
        raise DerError("multi-octet tags are not supported")
    if first == 0x80:
        raise DerError("indefinite length")
    if first & 0x80:
        k = first & 0x7F
        if j + k > len(b):
            raise DerError("truncated length")
        n = int.from_bytes(b[j:j + k], "big")
        if strict and (b[j] == 0 or n < 0x80):
            raise DerError("length not in its shortest form")
        j += k
    else:
        n = first
    if j + n > len(b):
        raise DerError(f"length {n} runs past the end")
    return tag, b[j:j + n], j + n


def read_all(b, strict=False):
    """Every TLV in b, in order: [(tag, content), ...]. Raises on bytes left over that do not parse."""
    out, i = [], 0
    while i < len(b):
        tag, content, i = read(b, i, strict)
        out.append((tag, content))
    return out


def decode_oid(body):
    arcs, v = [], 0
    for octet in body:
        v = (v << 7) | (octet & 0x7F)
        if not octet & 0x80:
            arcs.append(v)
            v = 0
    if v or not arcs:
        raise DerError("OID ends inside an arc")
    first = arcs[0]
    head = [0, first] if first < 40 else [1, first - 40] if first < 80 else [2, first - 80]
    return ".".join(map(str, head + arcs[1:]))


def decode_integer(body):
    return int.from_bytes(body, "big", signed=True)


def read_spki(der, strict=False):
    """A SubjectPublicKeyInfo: {'oid', 'parameters' (raw TLV bytes or None), 'unused_bits', 'key' (bytes),
    'trailing' (bytes after the SPKI)}."""
    tag, body, end = read(der, 0, strict)
    if tag != 0x30:
        raise DerError("not a SEQUENCE")
    tag, algorithm, k = read(body, 0, strict)
    if tag != 0x30:
        raise DerError("AlgorithmIdentifier is not a SEQUENCE")
    tag, oid_bytes, m = read(algorithm, 0, strict)
    if tag != 0x06:
        raise DerError("no OID")
    parameters = algorithm[m:] or None
    tag, bits, _ = read(body, k, strict)
    if tag != 0x03 or not bits:
        raise DerError("no BIT STRING")
    return {"oid": decode_oid(oid_bytes), "parameters": parameters, "unused_bits": bits[0], "key": bits[1:],
            "trailing": der[end:]}


def read_rsa_public_key(key, strict=False):
    """(n, e) from RSAPublicKey (RFC 8017 A.1.1), every INTEGER read as signed, as DER says."""
    tag, body, _ = read(key, 0, strict)
    if tag != 0x30:
        raise DerError("RSAPublicKey is not a SEQUENCE")
    tag, n, k = read(body, 0, strict)
    tag2, e, _ = read(body, k, strict)
    if tag != 0x02 or tag2 != 0x02:
        raise DerError("RSAPublicKey without two INTEGERs")
    return decode_integer(n), decode_integer(e)


def from_pem(text, label=None):
    """The DER inside the first PEM block (of that label, if given)."""
    pattern = r"-----BEGIN ([^-]+)-----(.*?)-----END \1-----"
    for m in re.finditer(pattern, text, re.S):
        if label is None or m.group(1) == label:
            return base64.b64decode("".join(m.group(2).split()))
    raise DerError("no PEM block" + (f" labelled {label}" if label else ""))


def now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
