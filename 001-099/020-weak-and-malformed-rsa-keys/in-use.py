"""What happens when a library uses a key it read differently, and who can open what it sealed.

One RSA-2048 key of ours, made for this script, with its factors kept in memory. Its public key is written five
ways: as DER; with the last bit of the BIT STRING marked unused (form f8), which three libraries read as the
exponent 65,536; the same modulus with the exponents 1 and 65,536; and the exponent 3 with the unused bit, read
as 2. OpenSSL, LibreSSL and Node.js each seal one secret with each file, with OAEP. We then try to open each
sealed block three ways: with the owner's private exponent, with no key, and with the factors, by taking roots
modulo each prime.

Last, the factors are put to the test the other way round: given the roots of a random block under the exponent
65,536, one gcd returns a prime of the modulus. Whoever can open what the misread key seals can factor the
modulus, which is Rabin's 1979 argument for squares.

Only public keys and the secret are written, to work/in-use/, and removed at the end.
usage: python3 in-use.py <docker image of the scanner>
"""
import hashlib
import itertools
import json
import math
import pathlib
import secrets
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import der  # noqa: E402

from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

IMG = sys.argv[1]
OUT = HERE / "work" / "in-use"
K = 256

def twos(x):
    """The power of 2 that divides x."""
    return (x & -x).bit_length() - 1


# A key whose primes also allow the exponent 3, so the owner has a private exponent for it, and whose p - 1 and
# q - 1 are each divisible by 4 at most: a block sealed with 65,536 then has at most 16 roots to try. Without that
# limit an unlucky key has thousands or millions of roots, and the run does not end. Nine keys in sixteen pass it.
while True:
    numbers = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_numbers()
    p, q = numbers.p, numbers.q
    if math.gcd(3, (p - 1) * (q - 1)) == 1 and twos(p - 1) <= 2 and twos(q - 1) <= 2:
        break
n, phi = p * q, (p - 1) * (q - 1)
SECRET = secrets.token_bytes(32)

# name: (exponent written, form, exponent a lenient reader takes, the owner's private exponent)
KEYS = {
    "a  e = 65,537, DER": (65537, "f1-der", 65537, pow(65537, -1, phi)),
    "b  e = 65,537, unused bit": (65537, "f8-unused-bits", 65536, pow(65537, -1, phi)),
    "c  e = 3, unused bit": (3, "f8-unused-bits", 2, pow(3, -1, phi)),
    "d  e = 65,536, DER": (65536, "f1-der", 65536, None),
    "e  e = 1, DER": (1, "f1-der", 1, 1),
}


# ---- OAEP (RFC 8017 7.1.2) with SHA-1 and MGF1-SHA-1, the default of the three libraries -----------------------
def mgf1(seed, length):
    out = b""
    for i in itertools.count():
        if len(out) >= length:
            return out[:length]
        out += hashlib.sha1(seed + i.to_bytes(4, "big")).digest()


def oaep_open(block):
    """The message inside an OAEP block, or None when the block is not one. OAEP takes no key."""
    if block >= 1 << (8 * K):
        return None
    em = block.to_bytes(K, "big")
    h = 20
    seed = bytes(a ^ b for a, b in zip(em[1:1 + h], mgf1(em[1 + h:], h)))
    db = bytes(a ^ b for a, b in zip(em[1 + h:], mgf1(seed, K - h - 1)))
    if em[0] != 0 or db[:h] != hashlib.sha1(b"").digest():
        return None
    rest = db[h:].lstrip(b"\x00")
    return rest[1:] if rest[:1] == b"\x01" else None


# ---- roots modulo a prime, which is what the factors make possible -----------------------------------------------
def sqrt_mod(a, prime):
    """Both square roots of a modulo a prime (Tonelli-Shanks), or none when a is not a square."""
    a %= prime
    if pow(a, (prime - 1) // 2, prime) != 1:
        return []
    s, t = 0, prime - 1
    while t % 2 == 0:
        s, t = s + 1, t // 2
    z = 2
    while pow(z, (prime - 1) // 2, prime) != prime - 1:
        z += 1
    m, c, tt, r = s, pow(z, t, prime), pow(a, t, prime), pow(a, (t + 1) // 2, prime)
    while tt != 1:
        i, x = 0, tt
        while x != 1:
            x, i = x * x % prime, i + 1
        b = pow(c, 1 << (m - i - 1), prime)
        m, c, tt, r = i, b * b % prime, tt * b * b % prime, r * b % prime
    return [r, prime - r]


def roots_mod(c, e, prime):
    """Every x modulo a prime with x^e = c, for e = 2^j times an odd number coprime to prime - 1."""
    j = 0
    while e % 2 == 0:
        e, j = e // 2, j + 1
    level = {c % prime}
    for _ in range(j):
        level = {r for v in level for r in sqrt_mod(v, prime)}
    return {pow(v, pow(e, -1, prime - 1), prime) for v in level} if e > 1 else level


def roots(c, e):
    """Every x modulo n with x^e = c: the roots modulo p and modulo q, put together."""
    q_inverse = pow(q, -1, p)
    return [b + q * ((a - b) * q_inverse % p) for a in roots_mod(c, e, p) for b in roots_mod(c, e, q)]


# ---- the three libraries seal --------------------------------------------------------------------------------------
def cli(binary, path):
    r = subprocess.run([binary, "pkeyutl", "-encrypt", "-pubin", "-inkey", str(path), "-pkeyopt", "rsa_padding_mode:oaep",
                        "-in", str(OUT / "secret.bin")], capture_output=True)
    return int.from_bytes(r.stdout, "big") if r.returncode == 0 and len(r.stdout) == K else None


NODE = """
const c = require('crypto'), fs = require('fs');
const out = {};
for (const f of fs.readdirSync('/in-use').filter((x) => x.endsWith('.pub'))) {
  try {
    out[f] = c.publicEncrypt({ key: fs.readFileSync('/in-use/' + f), padding: c.constants.RSA_PKCS1_OAEP_PADDING },
      fs.readFileSync('/in-use/secret.bin')).toString('hex');
  } catch (e) { out[f] = null; }
}
console.log(JSON.stringify(out));
"""

shutil.rmtree(OUT, ignore_errors=True)
OUT.mkdir(parents=True)
(OUT / "secret.bin").write_bytes(SECRET)
files = {}
for i, (name, (e, form, _, _)) in enumerate(KEYS.items()):
    files[name] = OUT / f"{'abcde'[i]}.pub"
    files[name].write_text(der.pem("PUBLIC KEY", der.spki(n, e, form)))
node = json.loads(subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{OUT}:/in-use:ro", "--entrypoint", "node",
                                  IMG, "-e", NODE], capture_output=True, text=True, check=True).stdout)

print("1. One key of ours, its public key written five ways; each library seals one secret with each file (OAEP)")
OWNER = "the owner's private exponent"
print(f"{'public key file':<27} {'library':<12} {'seals':<6} {'sealed with':<12} {OWNER:<29} {'no key':<11} the factors")
for name, (e_written, form, e_read, d) in KEYS.items():
    for library in ("OpenSSL 4.1", "LibreSSL", "Node.js"):
        if library == "Node.js":
            hexed = node[files[name].name]
            block = int(hexed, 16) if hexed else None
        else:
            block = cli("/opt/homebrew/bin/openssl" if library == "OpenSSL 4.1" else "/usr/bin/openssl", files[name])
        if block is None:
            print(f"{name:<27} {library:<12} {'no':<6}")
            continue
        used, tried, count = None, 0, 0
        for e in dict.fromkeys((e_written, e_read)):
            candidates = roots(block, e)
            hit = next((i for i, x in enumerate(candidates) if oaep_open(x) == SECRET), None)
            if hit is not None:
                used, tried, count = e, hit + 1, len(candidates)
                break
        with_d = "none exists" if d is None else ("OPENS" if oaep_open(pow(block, d, n)) == SECRET else "does not open")
        with_nothing = "OPENS" if oaep_open(block) == SECRET else "does not"
        with_factors = f"OPEN: root {tried} of {count}" if used is not None else "do not open"
        print(f"{name:<27} {library:<12} {'yes':<6} {'e = ' + format(used, ',') if used is not None else '?':<12} {with_d:<29} {with_nothing:<11} {with_factors}")
print("(sealed with: the exponent whose roots, taken with the factors, give back the secret. The owner's private exponent"
      " is the one made for the exponent written in the file; for 65,536 none exists.)")

print("\n2. The other way round: the roots of a random block under the exponent 65,536 give a factor of the modulus")
r = secrets.randbelow(n - 2) + 2
block = pow(r, 65536, n)
found = 0
candidates = roots(block, 65536)
for x in candidates:
    a, b = x, r
    for _ in range(16):
        if a * a % n == b * b % n and a not in (b, n - b):
            g = math.gcd(a - b, n)
            found += g in (p, q)
            break
        a, b = a * a % n, b * b % n
print(f"a random number r, sealed as r^65536: {len(candidates)} roots; of them, {found} give p or q by one gcd with r"
      f" (the others are r and n - r, or differ from them the same way modulo both primes)")
print(f"p - 1 = 2^{twos(p - 1)} x odd, q - 1 = 2^{twos(q - 1)} x odd: the number of roots is the product of these two"
      " powers of 2 (this script only keeps a key where each is 2^2 at most)")
shutil.rmtree(OUT)
