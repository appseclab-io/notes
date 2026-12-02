#!/usr/bin/env python3
"""Checks keyform.py with arithmetic of its own, before the wire control.

    python3 -I keyform_check.py [KEYS]      (default 64 keys per curve)

For X25519 and X448: points added with the chord and tangent rule on
v^2 = u^3 + A u^2 + u, and, apart from it, the function X25519 / X448 of RFC
7748, section 5 (the ladder), checked first against the test vectors of
section 5.2. For each new private key k:
  - its byte strings: u(kB + T) for every point T of small order, and for
    X25519 each of those with the top bit of the last byte set: 16 and 4;
  - a peer's ladder gives one shared secret from all of them, the one the
    owner of k computes from the peer's public value: they are one key;
  - keyform.key gives one value for all of them, and a different value for
    every other key.
For P-256, a point and its negative give one value. For ML-KEM-768, an
encapsulation key with an integer written as itself plus q gives the value
of the key as written by FIPS 203. Prints counts; exits 1 on any failure.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import keyform  # noqa: E402

# RFC 7748, sections 4.1 and 4.2.
CURVES = {
    "x25519": {"p": 2**255 - 19, "a": 486662, "order": 2**252 + 0x14DEF9DEA2F79CD65812631A5CF5D3ED, "small": 8,
               "u": 9, "bytes": 32, "bits": 255},
    "x448": {"p": 2**448 - 2**224 - 1, "a": 156326,
             "order": 2**446 - 0x8335DC163BB124B65129C96FDE933D8D723A70AADC873D6D54A7BB0D, "small": 4,
             "u": 5, "bytes": 56, "bits": 448},
}
# RFC 7748, section 5.2: (scalar, u, output), the first vector of each function.
VECTORS = {
    "x25519": [("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
               ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")],
    "x448": [("3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
              "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
              "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f")],
}


def sqrt(c, x):
    p = c["p"]
    x %= p
    if p % 4 == 3:
        r = pow(x, (p + 1) // 4, p)
    else:
        r = pow(x, (p + 3) // 8, p)
        if (r * r - x) % p:
            r = r * pow(2, (p - 1) // 4, p) % p
    return r if (r * r - x) % p == 0 else None


def add(c, P, Q):
    p, a = c["p"], c["a"]
    if P is None:
        return Q
    if Q is None:
        return P
    (u1, v1), (u2, v2) = P, Q
    if u1 == u2:
        if (v1 + v2) % p == 0:
            return None
        lam = (3 * u1 * u1 + 2 * a * u1 + 1) * pow(2 * v1, -1, p) % p
    else:
        lam = (v2 - v1) * pow(u2 - u1, -1, p) % p
    u3 = (lam * lam - a - u1 - u2) % p
    return u3, (lam * (u1 - u3) - v1) % p


def mul(c, k, P):
    out = None
    while k:
        if k & 1:
            out = add(c, out, P)
        P = add(c, P, P)
        k >>= 1
    return out


def lift(c, u):
    v = sqrt(c, u ** 3 + c["a"] * u * u + u)
    return None if v is None else (u % c["p"], v)


def clamp(name, k):
    k = bytearray(k)
    if name == "x25519":
        k[0] &= 248
        k[31] &= 127
        k[31] |= 64
    else:
        k[0] &= 252
        k[55] |= 128
    return int.from_bytes(k, "little")


def ladder(name, k, u_bytes):
    """X25519 / X448 of RFC 7748, section 5, with the scalar already clamped."""
    c = CURVES[name]
    p, a24 = c["p"], (c["a"] - 2) // 4
    u = int.from_bytes(u_bytes, "little")
    if name == "x25519":
        u &= (1 << 255) - 1
    x1, x2, z2, x3, z3, swap = u % p, 1, 0, u % p, 1, 0
    for t in reversed(range(c["bits"])):
        b = (k >> t) & 1
        swap ^= b
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = b
        A, B = (x2 + z2) % p, (x2 - z2) % p
        AA, BB = A * A % p, B * B % p
        E = (AA - BB) % p
        C, D = (x3 + z3) % p, (x3 - z3) % p
        DA, CB = D * A % p, C * B % p
        x3, z3 = (DA + CB) ** 2 % p, x1 * (DA - CB) ** 2 % p
        x2, z2 = AA * BB % p, E * (AA + a24 * E) % p
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(c["bytes"], "little")


def small_points(c):
    """Every point of order dividing the cofactor, as the order times random points."""
    found = {None}
    while len(found) < c["small"]:
        P = lift(c, int.from_bytes(os.urandom(c["bytes"]), "little") % c["p"])
        if P is not None:
            found.add(mul(c, c["order"], P))
    return found


def enc(c, P):
    return P[0].to_bytes(c["bytes"], "little")


def main(keys):
    fail = 0
    for name, vecs in VECTORS.items():
        bad = sum(ladder(name, clamp(name, bytes.fromhex(k)), bytes.fromhex(u)).hex() != out for k, u, out in vecs)
        fail += bad
        print(f"{name}: RFC 7748 vectors {'pass' if not bad else 'FAIL'}")
    for name, c in CURVES.items():
        small = small_points(c)
        B = lift(c, c["u"])
        values, n_forms, one_secret, one_key = set(), set(), 0, 0
        for _ in range(keys):
            k = clamp(name, os.urandom(c["bytes"]))
            P = mul(c, k, B)
            forms = set()
            for T in small:
                Q = add(c, P, T)
                forms.add(enc(c, Q))
                if name == "x25519":
                    b = bytearray(enc(c, Q))
                    b[31] |= 0x80
                    forms.add(bytes(b))
            n_forms.add(len(forms))
            peer = clamp(name, os.urandom(c["bytes"]))
            want = ladder(name, k, ladder(name, peer, c["u"].to_bytes(c["bytes"], "little")))
            one_secret += all(ladder(name, peer, f) == want for f in forms)
            ks = {keyform.key(name, f.hex()) for f in forms}
            one_key += len(ks) == 1
            values |= ks
        ok = n_forms == {2 * c["small"] if name == "x25519" else c["small"]} and one_secret == keys \
            and one_key == keys and len(values) == keys
        fail += not ok
        print(f"{name}: {keys} keys, byte strings per key {sorted(n_forms)}, one shared secret for all of them "
              f"{one_secret}/{keys}, one value by keyform {one_key}/{keys}, distinct values {len(values)} "
              f"-> {'pass' if ok else 'FAIL'}")
    # P-256: the base point G of SP 800-186, section 3.2.1.3, and -G.
    p = keyform.NIST["secp256r1"][0]
    gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
    gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
    pt = lambda x, y: (b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")).hex()
    ok = keyform.key("secp256r1", pt(gx, gy)) == keyform.key("secp256r1", pt(gx, p - gy)) \
        and keyform.key("secp256r1", pt(gx, gy)) != keyform.key("secp256r1", pt(gx + 1, gy))
    fail += not ok
    print(f"secp256r1: G and -G one value, another x another value -> {'pass' if ok else 'FAIL'}")
    # ML-KEM-768: 768 integers below q, one of them written as itself plus q.
    q = keyform.MLKEM_Q
    bad = 0
    for _ in range(keys):
        ints = [int.from_bytes(os.urandom(2), "little") % q for _ in range(768)]
        i = next(j for j, v in enumerate(ints) if v + q < 4096)
        raw = lambda xs: b"".join(bytes((a & 0xFF, (a >> 8) | (b & 0x0F) << 4, b >> 4)) for a, b in zip(xs[::2], xs[1::2]))
        rho = os.urandom(32)
        alt = list(ints)
        alt[i] += q
        good, odd = (raw(ints) + rho).hex(), (raw(alt) + rho).hex()
        bad += not (odd != good and keyform.key("mlkem768-ek", odd) == good == keyform.key("mlkem768-ek", good))
    fail += bad
    print(f"mlkem768-ek: {keys} keys, an integer written plus q gives the key as written -> "
          f"{'pass' if not bad else 'FAIL'}")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 64)
