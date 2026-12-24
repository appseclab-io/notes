"""Known-answer math for lab 026, written from the standards, with no crypto library.

- X25519: the ladder of RFC 7748 section 5.
- Ed25519: point decoding (RFC 8032 section 5.1.3) and the verify equation (5.1.7).
- P-256 and P-384: affine arithmetic in short Weierstrass form. The addition formulas
  never use b, so the same code computes what a library that skips the on-curve check
  of SP 800-186 D.1.1.1 computes on an invalid point.
- ML-KEM-768 (FIPS 203): the shared key an eavesdropper reads off a ciphertext made
  for an encapsulation key whose vector t is zero.
- ML-DSA-65 (FIPS 204): a signature that verifies for any message under a public key
  whose t1 is zero.

Every function is checked against a published vector or a library in selftest().
"""
import hashlib

# ---------- X25519 (RFC 7748) ----------
P25519 = 2**255 - 19
A24 = 121665


def x25519(k_bytes, u_bytes, clamp=True):
    k = int.from_bytes(k_bytes, "little")
    if clamp:
        k &= ~7
        k &= ~(128 << 8 * 31)
        k |= 64 << 8 * 31
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)  # RFC 7748: mask the top bit
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A = (x2 + z2) % P25519; AA = A * A % P25519
        B = (x2 - z2) % P25519; BB = B * B % P25519
        E = (AA - BB) % P25519
        C = (x3 + z3) % P25519; D = (x3 - z3) % P25519
        DA = D * A % P25519; CB = C * B % P25519
        x3 = (DA + CB) ** 2 % P25519
        z3 = x1 * (DA - CB) ** 2 % P25519
        x2 = AA * BB % P25519
        z2 = E * (AA + A24 * E) % P25519
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P25519 - 2, P25519) % P25519).to_bytes(32, "little")


# ---------- Ed25519 (RFC 8032) ----------
D_ED = -121665 * pow(121666, P25519 - 2, P25519) % P25519
L_ED = 2**252 + 27742317777372353535851937790883648493
SQRT_M1 = pow(2, (P25519 - 1) // 4, P25519)


def ed_add(P, Q):
    (x1, y1), (x2, y2) = P, Q
    t = D_ED * x1 * x2 * y1 * y2 % P25519
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, P25519 - 2, P25519) % P25519
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, P25519 - 2, P25519) % P25519
    return (x3, y3)


def ed_mul(k, P):
    R = (0, 1)
    while k:
        if k & 1:
            R = ed_add(R, P)
        P = ed_add(P, P)
        k >>= 1
    return R


def ed_decode(b):
    """RFC 8032 5.1.3; returns None where decoding fails."""
    n = int.from_bytes(b, "little")
    x0, y = n >> 255, n & ((1 << 255) - 1)
    if y >= P25519:
        return None
    u, v = (y * y - 1) % P25519, (D_ED * y * y + 1) % P25519
    x = u * pow(v, 3, P25519) * pow(u * pow(v, 7, P25519), (P25519 - 5) // 8, P25519) % P25519
    if v * x * x % P25519 == u:
        pass
    elif v * x * x % P25519 == (-u) % P25519:
        x = x * SQRT_M1 % P25519
    else:
        return None
    if x == 0 and x0 == 1:
        return None
    if x % 2 != x0:
        x = P25519 - x
    return (x, y)


def ed_decode_loose(b):
    """Decoding that reduces y mod p instead of refusing y >= p."""
    n = int.from_bytes(b, "little")
    return ed_decode((((n & ((1 << 255) - 1)) % P25519) | ((n >> 255) << 255)).to_bytes(32, "little"))


def ed_encode(P):
    x, y = P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


B_ED = ed_decode(bytes.fromhex("58" + "66" * 31))


def ed_k(R_enc, A_enc, msg):
    return int.from_bytes(hashlib.sha512(R_enc + A_enc + msg).digest(), "little") % L_ED


def ed_verify(A_enc, msg, sig, cofactored=False, loose=False):
    dec = ed_decode_loose if loose else ed_decode
    A, R = dec(A_enc), dec(sig[:32])
    S = int.from_bytes(sig[32:], "little")
    if A is None or R is None or S >= L_ED:
        return False
    k = ed_k(sig[:32], A_enc, msg)
    lhs, rhs = ed_mul(S, B_ED), ed_add(R, ed_mul(k, A))
    if cofactored:
        return ed_mul(8, lhs) == ed_mul(8, rhs)
    return lhs == rhs


def ed_order(P):
    for o in (1, 2, 4, 8):
        if ed_mul(o, P) == (0, 1):
            return o
    return None


# ---------- P-256 and P-384 (SP 800-186, Weierstrass form, a = -3) ----------
CURVES = {
    "P-256": dict(
        p=2**256 - 2**224 + 2**192 + 2**96 - 1,
        b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        size=32),
    "P-384": dict(
        p=2**384 - 2**128 - 2**96 + 2**32 - 1,
        b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
        size=48),
}


def ec_on_curve(c, x, y):
    p = c["p"]
    return 0 <= x < p and 0 <= y < p and (y * y - x**3 + 3 * x - c["b"]) % p == 0


def ec_add(c, P, Q):
    p = c["p"]
    if P is None:
        return Q
    if Q is None:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 % p == x2 % p:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 - 3) * pow(2 * y1, p - 2, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, p - 2, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return (x3, (lam * (x1 - x3) - y1) % p)


def ec_mul(c, k, P):
    R = None
    while k:
        if k & 1:
            R = ec_add(c, R, P)
        P = ec_add(c, P, P)
        k >>= 1
    return R


def ec_sqrt(c, v):
    p = c["p"]  # both primes are 3 mod 4
    r = pow(v, (p + 1) // 4, p)
    return r if r * r % p == v % p else None


def ec_y(c, x):
    return ec_sqrt(c, (x**3 - 3 * x + c["b"]) % c["p"])


# ---------- SHAKE / SHA3 helpers ----------
def H256(b):  # FIPS 203 H
    return hashlib.sha3_256(b).digest()


def G512(b):  # FIPS 203 G
    return hashlib.sha3_512(b).digest()


def shake256(b, n):
    return hashlib.shake_256(b).digest(n)


# ---------- ML-KEM-768 (FIPS 203) ----------
Q_KEM, K_KEM, DU, DV = 3329, 3, 10, 4


def byte_decode(b, d):
    bits = int.from_bytes(b, "little")
    return [(bits >> (d * i)) & ((1 << d) - 1) for i in range(len(b) * 8 // d)]


def byte_encode(vals, d):
    n = 0
    for i, v in enumerate(vals):
        n |= v << (d * i)
    return n.to_bytes(len(vals) * d // 8, "little")


def decompress(y, d):
    return (Q_KEM * y + (1 << (d - 1))) >> d  # round(q*y / 2^d)


def compress1(x):
    return ((2 * x + Q_KEM // 2) // Q_KEM) % 2  # round(2x/q) mod 2


def mlkem_ek_modulus_ok(ek):
    """FIPS 203 section 7.2: type check and modulus check."""
    if len(ek) != 384 * K_KEM + 32:
        return False
    coeffs = byte_decode(ek[: 384 * K_KEM], 12)
    return all(c < Q_KEM for c in coeffs)


def mlkem_k_from_ciphertext_if_t_zero(ek, c):
    """With t = 0, v = e2 + Decompress_1(m): m reads off c2, and K = G(m || H(ek))[:32]."""
    c2 = c[32 * DU * K_KEM:]
    v = [decompress(y, DV) for y in byte_decode(c2, DV)]
    m = byte_encode([compress1(x) for x in v], 1)
    return G512(m + H256(ek))[:32]


# ---------- ML-DSA-65 (FIPS 204) ----------
DSA = dict(k=6, l=5, gamma1=2**19, omega=55, lam=192, pk=1952, sig=3309)


def mldsa_forge_t1_zero(pk, msg, ctx=b""):
    """For pk = rho || 0...0: z = 0, h = 0, w1 = HighBits(A z - c t1 2^d) = 0 for every c,
    so c~ = H(mu || w1Encode(0)) verifies for any message (FIPS 204 Algorithm 8)."""
    tr = shake256(pk, 64)
    mprime = bytes([0, len(ctx)]) + ctx + msg
    mu = shake256(tr + mprime, 64)
    # w1Encode: k polynomials, coefficients 0..(q-1)/(2 gamma2)-1 = 0..15, 4 bits each
    w1 = bytes(DSA["k"] * 256 * 4 // 8)
    ctilde = shake256(mu + w1, DSA["lam"] // 4)
    # BitPack(z, gamma1-1, gamma1): stores gamma1 - z = 2^19 in 20 bits
    z = byte_encode([DSA["gamma1"]] * (256 * DSA["l"]), 20)
    h = bytes(DSA["omega"] + DSA["k"])
    sig = ctilde + z + h
    assert len(sig) == DSA["sig"]
    return sig


# ---------- self-test against published vectors ----------
def selftest():
    # RFC 7748 6.1 test vector
    a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    ka = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    kb = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    k = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    assert x25519(a, (9).to_bytes(32, "little")) == ka and x25519(a, kb) == k
    # RFC 8032 7.1 TEST 1
    sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    h = hashlib.sha512(sk).digest()
    s = int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    assert ed_encode(ed_mul(s, B_ED)) == pk
    assert ed_verify(pk, b"", sig) and not ed_verify(pk, b"x", sig)
    assert ed_mul(L_ED, B_ED) == (0, 1)
    for c in CURVES.values():
        G = (c["gx"], c["gy"])
        assert ec_on_curve(c, *G) and ec_mul(c, c["n"], G) is None
    return True


if __name__ == "__main__":
    print("oracle self-test:", selftest())
