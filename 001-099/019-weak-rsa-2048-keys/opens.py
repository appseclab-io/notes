"""Lab 019: RSA-2048 keys of our own, weak in four ways that have been public for years, and a key as OpenSSL makes
it as the control, which stays shut. Three of the ways open a key from the public key alone; the fourth, a public
exponent of 3, opens a short secret sealed with no padding, without the key. The keys are built here, in memory,
and nothing is written to disk. It tests the four properties, not RSA, and not any rumour about RSA.

usage: python3 opens.py"""
import math
import secrets
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
SMALL = [p for p in range(3, 2000, 2) if all(p % d for d in range(3, int(p**0.5) + 1, 2))]


def is_prime(n, rounds=32):
    if n < 2 or n % 2 == 0:
        return n == 2
    for p in SMALL:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def next_prime(n):
    n |= 1
    while not is_prime(n):
        n += 2
    return n


def rand_prime(bits):
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(c):
            return c


def strong_primes(e=65537):
    """Two 1,024-bit primes as OpenSSL makes them for a 2,048-bit key."""
    numbers = rsa.generate_private_key(public_exponent=e, key_size=2048).private_numbers()
    return numbers.p, numbers.q


def rebuild(p, q, e):
    """The private key, from the two primes."""
    d = pow(e, -1, (p - 1) * (q - 1))
    return rsa.RSAPrivateNumbers(
        p, q, d, rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q),
        rsa.RSAPublicNumbers(e, p * q),
    ).private_key()


def seal(n, e, secret):
    """What an outsider can do with the public key: encrypt with OAEP and SHA-256."""
    return rsa.RSAPublicNumbers(e, n).public_key().encrypt(secret, OAEP)


def opens(p, q, e, sealed, secret):
    return rebuild(p, q, e).decrypt(sealed, OAEP) == secret


# --- the four breaks, each from public values only -------------------------------------------------------------
def fermat(n, limit):
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for step in range(1, limit + 1):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b, step
        a += 1
    return None, None, limit


def wiener(n, e):
    """Small private exponent: d shows up as a denominator of the continued fraction of e/n."""
    a, b = e, n
    h0, h1, k0, k1 = 0, 1, 1, 0
    tried = 0
    while b:
        quotient = a // b
        a, b = b, a - quotient * b
        h0, h1 = h1, quotient * h1 + h0
        k0, k1 = k1, quotient * k1 + k0
        k, d = h1, k1
        tried += 1
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue
        root = math.isqrt(disc)
        if root * root == disc and (s + root) % 2 == 0:
            return (s - root) // 2, (s + root) // 2, tried
    return None, None, tried


def cube_root(c):
    lo, hi = 0, 1 << (c.bit_length() // 3 + 2)
    while lo < hi:
        mid = (lo + hi) // 2
        if mid**3 < c:
            lo = mid + 1
        else:
            hi = mid
    return lo


def timed(fn, *args):
    start = time.perf_counter()
    out = fn(*args)
    return out, (time.perf_counter() - start) * 1000


def line(name, bits, how, ms, verdict):
    print(f"{name:<34} {bits:>5} bits  {how:<44} {ms:>10.3f} ms  {verdict}")


secret = secrets.token_bytes(32)  # the kind of thing RSA carries: a 256-bit key
E = 65537

# 1. Two primes whose difference has about 500 bits (Hanno Böck found such keys in printers in 2022:
#    https://fermatattack.secvuln.info/).
p, _ = strong_primes()
q = next_prime(p + (1 << 499) + secrets.randbits(499))
n = p * q
sealed = seal(n, E, secret)
(fp, fq, steps), ms = timed(fermat, n, 100)
line("1 primes too close", n.bit_length(), f"Fermat, {steps} step(s)", ms,
     "OPENED" if fp and opens(fp, fq, E, sealed, secret) else "shut")

# 2. Two keys that share one prime (seen at scale in 2012, in keys made with too little randomness:
#    Heninger, Durumeric, Wustrow and Halderman, "Mining Your Ps and Qs").
p, q1 = strong_primes()
_, q2 = strong_primes()
n1, n2 = p * q1, p * q2
sealed1, sealed2 = seal(n1, E, secret), seal(n2, E, secret)
g, ms = timed(math.gcd, n1, n2)
both = g not in (1, n1, n2) and opens(g, n1 // g, E, sealed1, secret) and opens(g, n2 // g, E, sealed2, secret)
line("2 two keys, one prime in common", n1.bit_length(), "one gcd of the two public keys", ms,
     "BOTH OPENED" if both else "shut")

# 3. A small private exponent (Wiener, 1990): the public exponent comes out huge.
p, q = strong_primes()
n, phi = p * q, (p - 1) * (q - 1)
while True:
    d = rand_prime(500)
    if math.gcd(d, phi) == 1:
        break
e_big = pow(d, -1, phi)
sealed = seal(n, e_big, secret)
(wp, wq, tried), ms = timed(wiener, n, e_big)
line("3 small private exponent", n.bit_length(), f"continued fraction, {tried} tries", ms,
     "OPENED" if wp and opens(wp, wq, e_big, sealed, secret) else "shut")

# 4. Exponent 3 and no padding: the message opens with no key at all.
p, q = strong_primes(3)
n = p * q
c = pow(int.from_bytes(secret, "big"), 3, n)
m, ms = timed(cube_root, c)
line("4 exponent 3, no padding", n.bit_length(), "a cube root of the ciphertext, no key", ms,
     "OPENED" if m.to_bytes(32, "big") == secret else "shut")

# Control: a key as OpenSSL makes it. The same four methods, more work, nothing.
p, q = strong_primes()
_, other = strong_primes()
n = p * q
start = time.perf_counter()
fp, _, steps = fermat(n, 200_000)
g = math.gcd(n, other * strong_primes()[0])
wp, _, tried = wiener(n, E)
c = pow(int.from_bytes(secret, "big"), E, n)
m = cube_root(c)
ms = (time.perf_counter() - start) * 1000
broken = fp or g != 1 or wp or m.to_bytes((m.bit_length() + 7) // 8 or 1, "big") == secret
line("control: a key OpenSSL made", n.bit_length(), f"all four, Fermat {steps:,} steps", ms,
     "OPENED" if broken else "shut")
