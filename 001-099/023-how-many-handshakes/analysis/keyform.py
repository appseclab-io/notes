#!/usr/bin/env python3
"""The key a part of a share stands for: what the detector compares.

One key can go on the wire as different bytes, and a peer that kept one
private key and wrote it differently each time would show no repeated bytes.
The review of lab 024 found this and showed it against OpenSSL; the method
here follows its oracle/wire.py. For each kind of part:

x25519, x448
    RFC 7748, section 5: the receiver of an X25519 value masks the top bit of
    its last byte, and takes a value that is not reduced as if it were
    reduced modulo p; the private scalar is a multiple of the cofactor, 8 for
    X25519 and 4 for X448 (k_list[0] &= 248, &= 252). So a public point and
    the same point plus a point of small order give every peer the same
    shared secret: section 7 says that each public key has "several publicly
    computable public keys that are equivalent to it". One X25519 key has 16
    byte strings (8 points of small order, top bit set or not), one X448 key
    4. The part is compared by the u-coordinate of the cofactor times its
    point, after masking and reducing.
secp256r1, secp384r1, secp521r1
    The x-coordinate modulo p. A point and its negative have the same x, and
    the shared secret is the x-coordinate of the ECDH point (RFC 9846,
    section 7.4.2), so the two are one key for a key exchange. A coordinate
    that is not reduced is refused by the validation of RFC 9846, section
    4.3.8.2, and is reduced here all the same.
mlkem512-ek, mlkem768-ek, mlkem1024-ek
    The 12-bit integers modulo q = 3329, written back, then the 32-byte seed.
    The modulus check of FIPS 203, section 7.2, refuses a key whose integers
    are not reduced, and RFC 10024 has the server run it; reduced here all
    the same.
everything else (ciphertexts, finite-field values, groups we do not know)
    The bytes.

Not looked for: keys that are related and not the same, such as a private
key and the next one, which give a peer different shared secrets.
"""
from functools import lru_cache

# RFC 7748, sections 4.1 and 4.2: p and A; the cofactor is 2^doublings.
MONTGOMERY = {
    "x25519": {"p": 2**255 - 19, "a": 486662, "doublings": 3, "bytes": 32, "mask": True},
    "x448": {"p": 2**448 - 2**224 - 1, "a": 156326, "doublings": 2, "bytes": 56, "mask": False},
}
# SP 800-186, section 3.2.1: p of each curve. The share is 04 || X || Y (RFC 9846, 4.3.8.2).
NIST = {
    "secp256r1": (2**256 - 2**224 + 2**192 + 2**96 - 1, 32),
    "secp384r1": (2**384 - 2**128 - 2**96 + 2**32 - 1, 48),
    "secp521r1": (2**521 - 1, 66),
}
MLKEM_Q = 3329  # FIPS 203, section 2.3; ByteDecode12 reduces modulo q (section 4.2.1)
INFINITY = "point-at-infinity"


def montgomery(label, raw):
    """u([cofactor] P) as little-endian bytes, or INFINITY."""
    c = MONTGOMERY[label]
    p, n = c["p"], c["bytes"]
    if len(raw) != n:
        return None
    u = int.from_bytes(raw, "little")
    if c["mask"]:
        u &= (1 << 255) - 1
    u %= p
    a24 = (c["a"] - 2) // 4  # the constant of the ladder of RFC 7748, section 5
    x, z = u, 1
    for _ in range(c["doublings"]):
        aa, bb = (x + z) ** 2 % p, (x - z) ** 2 % p
        e = (aa - bb) % p
        x, z = aa * bb % p, e * (aa + a24 * e) % p
    if z == 0:
        return INFINITY
    return (x * pow(z, p - 2, p) % p).to_bytes(n, "little").hex()


def nist(label, raw):
    p, n = NIST[label]
    if len(raw) != 1 + 2 * n or raw[0] != 4:
        return None
    return (int.from_bytes(raw[1:1 + n], "big") % p).to_bytes(n, "big").hex()


def mlkem_ek(raw):
    body, rho = raw[:-32], raw[-32:]
    if len(body) % 384:
        return None
    out = bytearray()
    for i in range(0, len(body), 3):
        b0, b1, b2 = body[i], body[i + 1], body[i + 2]
        d1 = (b0 | (b1 & 0x0F) << 8) % MLKEM_Q
        d2 = ((b1 >> 4) | b2 << 4) % MLKEM_Q
        out += bytes((d1 & 0xFF, (d1 >> 8) | (d2 & 0x0F) << 4, d2 >> 4))
    return (bytes(out) + rho).hex()


@lru_cache(maxsize=8192)
def key(label, hexval):
    """The value two parts with this label are compared by."""
    raw = bytes.fromhex(hexval)
    if label in MONTGOMERY:
        out = montgomery(label, raw)
    elif label in NIST:
        out = nist(label, raw)
    elif label.startswith("mlkem") and label.endswith("-ek"):
        out = mlkem_ek(raw)
    else:
        out = None
    return hexval if out is None else out
