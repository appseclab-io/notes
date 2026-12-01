"""What the public key alone gives away, for each of the sixteen keys, and a check of the eight forms in the bytes.

Part 1 reads each key from its file (grid/<key>/f1-der/c1-public-key.pub) and nothing else, and runs the same
attempts to factor it on every key. A key counts as FACTORED only when the factors found are prime and multiply
back to the modulus; the private exponent they give is then proven by opening a secret sealed with the public key.
The factors stay in memory: only their sizes are printed.
Part 2 reads the eight files of one key back, byte by byte, and checks that each form changed what it says it
changes and nothing else.

usage: python3 proofs.py
"""
import base64
import math
import pathlib
import secrets
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import der  # noqa: E402

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

TRIAL_LIMIT = 1_000_000   # trial division by every prime under it
PM1_BOUND = 100_000       # Pollard's p - 1 with every prime power up to it
FERMAT_STEPS = 200_000


def sieve(limit):
    flags = bytearray([1]) * limit
    flags[:2] = b"\x00\x00"
    for i in range(2, int(limit**0.5) + 1):
        if flags[i]:
            flags[i * i::i] = bytearray(len(flags[i * i::i]))
    return [i for i, f in enumerate(flags) if f]


PRIMES = sieve(TRIAL_LIMIT)
FIRST_126 = PRIMES[:126]


def is_prime(n, rounds=40):
    if n < 2:
        return False
    for p in PRIMES[:300]:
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


def read_key(path):
    body = "".join(line for line in path.read_text().splitlines() if not line.startswith("-----"))
    _, n, e = der.read_spki(base64.b64decode(body))
    return n, e


def icbrt(x):
    y = 1 << ((x.bit_length() + 2) // 3)
    while True:
        z = (2 * y + x // (y * y)) // 3
        if z >= y:
            return y
        y = z


# ---- the attempts: each returns (how, [factors]) when it finds a divisor of n -------------------------------


def fermat(n):
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for step in range(FERMAT_STEPS):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return f"Fermat's method, {step + 1} step(s)", [a - b, a + b]
        a += 1
    return None


def shared(n, others):
    for name, m in others:
        g = math.gcd(n, m)
        if 1 < g < n:
            return f"one gcd with the public key of {name}", [g, n // g]
    return None


def wiener(n, e):
    """Wiener's attack: a convergent k/d of e/n gives phi(n), and phi(n) gives the two primes."""
    num, den = e, n
    h0, h1, k0, k1 = 0, 1, 1, 0
    tries = 0
    while den:
        a = num // den
        num, den = den, num - a * den
        h0, h1 = h1, a * h1 + h0
        k0, k1 = k1, a * k1 + k0
        tries += 1
        k, d = h1, k1
        if k == 0 or (e * d - 1) % k:
            continue
        s = n - (e * d - 1) // k + 1          # p + q, if this is the right convergent
        disc = s * s - 4 * n
        if disc >= 0 and math.isqrt(disc) ** 2 == disc:
            root = math.isqrt(disc)
            return f"Wiener's continued fraction, {tries} tries", [(s - root) // 2, (s + root) // 2]
    return None


def trial(n):
    for p in PRIMES:
        if n % p == 0 and n != p:
            return f"trial division: {p}", [p, n // p]
    return None


def pollard_pm1(n):
    exponent = 1
    for p in PRIMES:
        if p > PM1_BOUND:
            break
        exponent *= p ** int(math.log(PM1_BOUND, p))
    g = math.gcd(pow(2, exponent, n) - 1, n)
    return ("Pollard's p - 1", [g, n // g]) if 1 < g < n else None


def roca(n):
    for r in FIRST_126:
        group, x = {1}, 65537 % r
        while x not in group:
            group.add(x)
            x = x * 65537 % r
        if n % r not in group:
            return False
    return True


def phi_of(factors):
    phi, seen = 1, {}
    for f in factors:
        seen[f] = seen.get(f, 0) + 1
    for f, k in seen.items():
        phi *= (f - 1) * f ** (k - 1)
    return phi


def opens(n, e, d):
    """Seals a random secret with (n, e) and opens it with d."""
    m = secrets.randbelow(n - 2) + 2
    while math.gcd(m, n) != 1:
        m = secrets.randbelow(n - 2) + 2
    return pow(pow(m, e, n), d, n) == m


def examine(key, n, e, others):
    """(result, how, what the factors are) for one key."""
    if is_prime(n):
        factors, how = [n], "the modulus is prime: phi(n) = n - 1"
    else:
        hit = fermat(n) or shared(n, others) or wiener(n, e) or trial(n) or pollard_pm1(n)
        how, factors = hit if hit else (None, None)
    if factors:
        if not (math.prod(factors) == n and all(is_prime(f) for f in factors)):
            return "CHECK FAILED", how, "the factors found are not prime or do not multiply back"
        if factors == [n]:
            label, sizes = "PRIME", f"none: the modulus is a prime of {n.bit_length()} bits"
        elif factors[0] == factors[1]:
            label, sizes = "FACTORED", f"one prime of {factors[0].bit_length()} bits, squared = n"
        else:
            label, sizes = "FACTORED", " x ".join(str(f.bit_length()) for f in factors) + " bits, both prime, product = n"
        if e == 1 or math.gcd(e, phi_of(factors)) != 1:
            return label, how, sizes
        d = pow(e, -1, phi_of(factors))
        return (f"{label}, OPENED" if opens(n, e, d) else f"{label}, did not open"), how, sizes
    if e == 1:
        m = secrets.randbelow(n)
        return ("OPEN" if pow(m, e, n) == m else "shut"), "sealing with e = 1 returns the block itself", "not factored"
    if e % 2 == 0:
        return "NO PRIVATE EXPONENT", "e is even: no inverse modulo phi(n); see in-use.py", "not factored"
    if e == 3:
        m = secrets.randbits(600)
        if icbrt(pow(m, 3, n)) == m:
            return "OPEN, NO PADDING", "a cube root opens a secret sealed with no padding", "not factored"
    if roca(n):
        return "FLAGGED", "ROCA's fingerprint matches; factoring it is not attempted", "not factored"
    return "shut", "no attempt finds a factor", "not factored"


def main():
    grid = HERE / "grid"
    keys = sorted(p.name for p in grid.iterdir() if p.is_dir())
    numbers = {k: read_key(grid / k / "f1-der" / "c1-public-key.pub") for k in keys}

    print("1. Each key from its public key file alone, the same attempts to factor it on all sixteen")
    print(f"{'key':<17} {'result':<20} {'how':<56} {'factors':<46} {'time':>9}")
    for key in keys:
        n, e = numbers[key]
        start = time.perf_counter()
        result, how, sizes = examine(key, n, e, [(k, numbers[k][0]) for k in keys if k != key])
        ms = (time.perf_counter() - start) * 1000
        print(f"{key:<17} {result:<20} {how:<56} {sizes:<46} {ms:>6.0f} ms")
    print(f"(attempts on every key, in this order: primality of the modulus, Fermat's method up to {FERMAT_STEPS:,} steps,"
          f" a gcd with each of the other fifteen moduli, Wiener's attack, trial division by every prime under {TRIAL_LIMIT:,},"
          f" Pollard's p - 1 with every prime power up to {PM1_BOUND:,}; then a cube root when e = 3, and ROCA's fingerprint."
          " FACTORED: the factors found are prime and multiply back to the modulus. PRIME: the modulus has no factors to"
          " find. OPENED: the private exponent they give opens a secret sealed with the public key. No factor is printed"
          " or written.)")

    print("\n2. The eight forms, read back from the bytes of k01-control's PUBLIC KEY file")
    n, e = numbers["k01-control"]
    canonical = rsa.RSAPublicNumbers(e, n).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    for form, what in der.FORMS.items():
        path = grid / "k01-control" / form / "c1-public-key.pub"
        data = base64.b64decode("".join(x for x in path.read_text().splitlines() if not x.startswith("-----")))
        _, body, _ = der.read_tlv(data, 0)
        _, algorithm, k = der.read_tlv(body, 0)
        _, bits, _ = der.read_tlv(body, k)
        _, got_n, got_e = der.read_spki(data)
        checks = {
            "f1-der": data == canonical,
            "f2-padded": bits[1:].find(b"\x02\x82\x01\x02\x00\x00") >= 0,
            "f3-unsigned": got_n < 0 and got_n + (1 << 2048) == n,
            "f4-no-null": algorithm == der.oid(der.RSA_ENCRYPTION),
            "f5-pss": algorithm == der.oid(der.RSASSA_PSS),
            "f6-trailing": bits[1:] == der.rsa_public_key(n, e, "f1-der") + b"\x00\x00",
            "f7-ber-length": bits[1:5] == b"\x30\x83\x00\x01",
            "f8-unused-bits": bits[0] == 1 and bits[1:] == der.rsa_public_key(n, e, "f1-der"),
        }
        same_numbers = (got_n + (1 << 2048) if form == "f3-unsigned" else got_n) == n and got_e == e
        print(f"  {form:<15} {'yes' if checks[form] and same_numbers else 'NO':<4} {what}")


if __name__ == "__main__":
    main()
