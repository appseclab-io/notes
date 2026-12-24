"""Builds the public keys of lab 026 in cases/, one JSON per case, and cases/spki/.

Controls come from pyca/cryptography. Every other key is the control's
AlgorithmIdentifier with other bytes in the BIT STRING, so no OID is typed here.
No private key is written: the controls' private keys are dropped in memory, and the
two keys whose private key is public come from RFC 7748 and RFC 8032 test vectors.
"""
import hashlib, json, os, sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519, mlkem, mldsa
sys.path.insert(0, str(Path(__file__).resolve().parent))
import oracle as O

HERE = Path(__file__).parent
OUT = HERE / "cases"
MSG = b"lab 026: any message"
SPKI = ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo
RAW = ser.Encoding.Raw, ser.PublicFormat.Raw


def tlv_len(n):
    return bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")


def algid(spki_der):
    i = 1 + (1 if spki_der[1] < 128 else 1 + (spki_der[1] & 0x7F))
    j = i + 1
    l = spki_der[j]
    if l < 128:
        n, j = l, j + 1
    else:
        n, j = int.from_bytes(spki_der[j + 1: j + 1 + (l & 0x7F)], "big"), j + 1 + (l & 0x7F)
    return spki_der[i: j + n]


def spki(alg, key):
    bs = b"\x03" + tlv_len(len(key) + 1) + b"\x00" + key
    body = alg + bs
    return b"\x30" + tlv_len(len(body)) + body


cases = []


def add(cid, family, group, what, key, alg, **extra):
    cases.append(dict(id=cid, family=family, group=group, what=what, key=key.hex(),
                      spki=spki(alg, key).hex(), **extra))


def le(n):
    return (n % 2**256).to_bytes(32, "little")


# ---------- X25519 ----------
ctl = x25519.X25519PrivateKey.generate().public_key()
alg = algid(ctl.public_bytes(*SPKI))
P = O.P25519
u8a = 325606250916557431795983626356110631294008115727848805560023387167927233504
u8b = 39382357235489614581723060781553021112529911719440698176882885853963445705823
for u in (0, 1, u8a, u8b, P - 1):  # small order: 8 * point = identity
    assert O.x25519((8).to_bytes(32, "little"), le(u), clamp=False) == bytes(32)
twist = next(u for u in range(2, 100) if pow((u**3 + 486662 * u * u + u) % P, (P - 1) // 2, P) == P - 1)
x_cases = [
    ("x01-control", "control", "made by pyca/cryptography", ctl.public_bytes(*RAW)),
    ("x02-u0", "small-order", "u = 0", le(0)),
    ("x03-u1", "small-order", "u = 1 (order 4)", le(1)),
    ("x04-order8a", "small-order", "point of order 8", le(u8a)),
    ("x05-order8b", "small-order", "the other point of order 8", le(u8b)),
    ("x06-p-1", "small-order", "u = p - 1 (order 2)", le(P - 1)),
    ("x07-p", "non-canonical", "u = p, the encoding of 0 not reduced", le(P)),
    ("x08-p+1", "non-canonical", "u = p + 1, the encoding of 1 not reduced", le(P + 1)),
    ("x09-twist", "twist", f"u = {twist}, on the twist, not on the curve", le(twist)),
    ("x10-rfc7748-alice", "published", "Alice's public key in RFC 7748 6.1 (its private key is in the RFC)",
     bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")),
]
for cid, g, w, k in x_cases:
    add(cid, "X25519", g, w, k, alg)

# ---------- Ed25519 ----------
ctl = ed25519.Ed25519PrivateKey.generate().public_key()
alg = algid(ctl.public_bytes(*SPKI))
ident = O.ed_encode((0, 1))
order2 = O.ed_encode((0, P - 1))
order4 = O.ed_encode((O.SQRT_M1, 0))
order8 = None
for y in range(2, 1000):
    Pt = O.ed_decode(y.to_bytes(32, "little"))
    if Pt and O.ed_order(O.ed_mul(O.L_ED, Pt)) == 8:
        order8 = O.ed_encode(O.ed_mul(O.L_ED, Pt))
        break
offc = next(y for y in range(2, 100) if O.ed_decode(y.to_bytes(32, "little")) is None)
ctl_raw = ctl.public_bytes(*RAW)
mixed = O.ed_encode(O.ed_add(O.ed_decode(ctl_raw), O.ed_decode(order8)))
e_cases = [
    ("e01-control", "control", "made by pyca/cryptography", ctl_raw),
    ("e02-identity", "small-order", "the identity point (0, 1)", ident),
    ("e03-order2", "small-order", "(0, -1), order 2", order2),
    ("e04-order4", "small-order", "(sqrt(-1), 0), order 4", order4),
    ("e05-order8", "small-order", "a point of order 8", order8),
    ("e06-identity-y=p+1", "non-canonical", "the identity written with y = p + 1", le(P + 1)),
    ("e07-off-curve", "off-curve", f"y = {offc}: no x satisfies the curve equation", le(offc)),
    ("e08-mixed", "mixed-order", "the control plus a point of order 8", mixed),
    ("e09-rfc8032-test1", "published", "TEST 1 public key of RFC 8032 7.1 (its private key is in the RFC)",
     bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")),
]
# The forged signature: R = identity, S = 0. It verifies when [k]A = identity.
forged = ident + bytes(32)
for cid, g, w, k in e_cases:
    expect = dict(strict=O.ed_verify(k, MSG, forged), cofactored=O.ed_verify(k, MSG, forged, cofactored=True),
                  loose=O.ed_verify(k, MSG, forged, loose=True),
                  loose_cofactored=O.ed_verify(k, MSG, forged, cofactored=True, loose=True))
    add(cid, "Ed25519", g, w, k, alg, message=MSG.hex(), forged_signature=forged.hex(), forged_verifies=expect)

# ---------- P-256 and P-384 ----------
for name, curve in (("P-256", ec.SECP256R1()), ("P-384", ec.SECP384R1())):
    c = O.CURVES[name]
    sz, p = c["size"], c["p"]
    pub = ec.generate_private_key(curve).public_key()
    alg = algid(pub.public_bytes(*SPKI))
    nums = pub.public_numbers()
    x, y = nums.x, nums.y
    assert O.ec_on_curve(c, x, y)
    pre = "p256" if name == "P-256" else "p384"
    bx = lambda v: v.to_bytes(sz, "big")
    small_x = next(t for t in range(0, 1000) if O.ec_y(c, t) is not None)
    x0 = c["gx"]  # (x0, 0) lies on y^2 = x^3 - 3x + b' for b' = -(x0^3 - 3 x0): order 2 there
    bad_x = next(t for t in range(1, 1000) if O.ec_y(c, t) is None)
    pts = [
        ("c01-control", "control", "made by pyca/cryptography", b"\x04" + bx(x) + bx(y), (x, y)),
        ("c02-off-curve", "off-curve", "the control with y + 1", b"\x04" + bx(x) + bx((y + 1) % p), (x, (y + 1) % p)),
        ("c03-x-plus-p", "non-canonical", f"a point with x = {small_x}, written with x + p", b"\x04" + bx(small_x + p) + bx(O.ec_y(c, small_x)), (small_x, O.ec_y(c, small_x))),
        ("c04-invalid-curve-order2", "invalid-curve", "(Gx, 0): a point of order 2 on another curve with the same a", b"\x04" + bx(x0) + bx(0), (x0, 0)),
        ("c05-identity", "identity", "the point at infinity, one byte 00", b"\x00", None),
        ("c06-compressed-bad-x", "off-curve", f"compressed, x = {bad_x}: no y exists", b"\x02" + bx(bad_x), None),
        ("c07-compressed-control", "control", "the control, compressed", bytes([2 + (y & 1)]) + bx(x), (x, y)),
    ]
    for cid, g, w, k, pt in pts:
        add(f"{pre}-{cid}", name, g, w, k, alg, point=[hex(pt[0]), hex(pt[1])] if pt else None)

# ---------- ML-KEM-768 ----------
ek = mlkem.MLKEM768PrivateKey.generate().public_key()
alg = algid(ek.public_bytes(*SPKI))
ek = ek.public_bytes(*RAW)
rho = ek[-32:]
t_zero = bytes(384 * 3) + rho
coeffs = O.byte_decode(ek[:1152], 12)
coeffs[0] = 4095
over = O.byte_encode(coeffs, 12) + rho
k_cases = [
    ("k01-control", "control", "made by pyca/cryptography", ek),
    ("k02-t-zero", "passes-checks", "t = 0, the control's rho: passes both checks of FIPS 203 7.2", t_zero),
    ("k03-coefficient-4095", "modulus-check", "the control with its first coefficient 4095 >= q", over),
    ("k04-short", "type-check", "the control less its last byte", ek[:-1]),
    ("k05-long", "type-check", "the control plus one zero byte", ek + b"\x00"),
    ("k06-all-zero", "passes-checks", "1,184 zero bytes", bytes(1184)),
]
for cid, g, w, k in k_cases:
    add(cid, "ML-KEM-768", g, w, k, alg, fips203_check=O.mlkem_ek_modulus_ok(k))

# ---------- ML-DSA-65 ----------
pk = mldsa.MLDSA65PrivateKey.generate().public_key()
alg = algid(pk.public_bytes(*SPKI))
pk = pk.public_bytes(*RAW)
d_cases = [
    ("d01-control", "control", "made by pyca/cryptography", pk),
    ("d02-t1-zero", "passes-decoding", "t1 = 0, the control's rho", pk[:32] + bytes(1920)),
    ("d03-short", "length", "the control less its last byte", pk[:-1]),
    ("d04-long", "length", "the control plus one zero byte", pk + b"\x00"),
    ("d05-all-zero", "passes-decoding", "1,952 zero bytes", bytes(1952)),
]
for cid, g, w, k in d_cases:
    sig = O.mldsa_forge_t1_zero(k, MSG) if len(k) == 1952 else b""
    add(cid, "ML-DSA-65", g, w, k, alg, message=MSG.hex(), forged_signature=sig.hex(),
        forged_verifies=(len(k) == 1952 and k[32:] == bytes(1920)))

OUT.mkdir(exist_ok=True)
(OUT / "spki").mkdir(exist_ok=True)
for f in list(OUT.glob("*.json")) + list((OUT / "spki").glob("*")):
    f.unlink()
for c in cases:
    (OUT / f"{c['id']}.json").write_text(json.dumps(c, indent=1) + "\n")
    der = bytes.fromhex(c["spki"])
    b64 = __import__("base64").b64encode(der).decode()
    pem = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + "\n-----END PUBLIC KEY-----\n"
    (OUT / "spki" / f"{c['id']}.pem").write_text(pem)
print(f"{len(cases)} cases written to cases/")
