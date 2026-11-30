"""Writes the public keys the scanner reads: six keys of ours, all RSA-2048, one as OpenSSL makes it and five weak
by construction, in four ways.

Each key is built here, its weak property is checked on the values we built it from, and only public data is
written, to uses/keys/ (git-ignored): each public key twice, as a file of its own (.pub) and inside a certificate
(.crt). The certificates are signed by a key made for the run and kept in memory. No private key ever reaches the
disk. That the four properties open a key from the public key alone is shown by opens.py; this script only makes
the keys and proves each has its property.

usage: python3 make-keys.py
"""
import datetime
import math
import pathlib
import secrets

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

OUT = pathlib.Path(__file__).parent / "uses" / "keys"
SMALL = [p for p in range(3, 2000, 2) if all(p % d for d in range(3, int(p**0.5) + 1, 2))]


def is_prime(n, rounds=40):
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


def openssl_primes(e=65537):
    """Two 1,024-bit primes as OpenSSL makes them for a 2,048-bit key."""
    numbers = rsa.generate_private_key(public_exponent=e, key_size=2048).private_numbers()
    return numbers.p, numbers.q


ISSUER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # signs the certificates; never written
ISSUER = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab 019 issuer")])


def certificate(name, public_key):
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"lab 019 {name}")]))
        .issuer_name(ISSUER)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(ISSUER_KEY, hashes.SHA256())
    )


def write(name, e, n):
    public_key = rsa.RSAPublicNumbers(e, n).public_key()
    (OUT / f"{name}.pub").write_bytes(
        public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    (OUT / f"{name}.crt").write_bytes(certificate(name, public_key).public_bytes(serialization.Encoding.PEM))
    return n.bit_length()


def report(name, bits, e, prop):
    print(f"{name:<10} {bits:>5}-bit modulus   public exponent {e.bit_length():>5} bits   {prop}")


OUT.mkdir(parents=True, exist_ok=True)
for old in [*OUT.glob("*.pub"), *OUT.glob("*.crt")]:
    old.unlink()

# control: a key exactly as OpenSSL makes it
p, q = openssl_primes()
n = p * q
assert abs(p - q).bit_length() > 1000, "control primes came out close"
report("control", write("control", 65537, n), 65537, "none: as OpenSSL makes it")

# close: two primes whose difference has about 500 bits
p, _ = openssl_primes()
q = next_prime(p + (1 << 499) + secrets.randbits(499))
n = p * q
gap = abs(p - q).bit_length()
assert gap <= 505, gap
report("close", write("close", 65537, n), 65537, f"the two primes differ in their last {gap} of 1,024 bits")

# shared: two keys that share one prime
p, q1 = openssl_primes()
_, q2 = openssl_primes()
na, nb = p * q1, p * q2
assert math.gcd(na, nb) == p
write("shared-a", 65537, na)
report("shared", write("shared-b", 65537, nb), 65537, "shared-a and shared-b have one prime in common")

# small-d: a small private exponent, so the public one comes out as large as the modulus
p, q = openssl_primes()
n, phi = p * q, (p - 1) * (q - 1)
while True:
    d = rand_prime(500)
    if math.gcd(d, phi) == 1:
        break
e = pow(d, -1, phi)
assert d.bit_length() <= 505 and 3 * d < math.isqrt(math.isqrt(n)), d.bit_length()
report("small-d", write("small-d", e, n), e, f"private exponent of {d.bit_length()} bits, under n^(1/4)/3")

# e3: public exponent 3 (the key is sound; with no padding a short message opens with no key)
p, q = openssl_primes(3)
n = p * q
report("e3", write("e3", 3, n), 3, "public exponent 3")

print(
    f"\nwrote {len(list(OUT.glob('*.pub')))} public keys and {len(list(OUT.glob('*.crt')))} certificates "
    "to uses/keys/, no private key"
)
