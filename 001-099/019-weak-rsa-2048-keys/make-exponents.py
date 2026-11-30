"""Writes twelve certificates, each with a fresh RSA-2048 key whose public exponent has a chosen size, from 17 bits
(65,537) to 2,045. None of these keys is weak: each has a private exponent of more than 1,000 bits (2,044 or more
in the runs so far). The size of the exponent is the one thing that changes on purpose, so they find where that
size alone makes a certificate leave the CBOM.

Only certificates are written, to exponents/certs/ (git-ignored); the keys and the issuer's key stay in memory.

usage: python3 make-exponents.py
"""
import datetime
import math
import pathlib
import secrets

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

OUT = pathlib.Path(__file__).parent / "exponents" / "certs"
SIZES = [17, 31, 32, 33, 62, 63, 64, 65, 66, 128, 512, 2045]

ISSUER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ISSUER = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab 019 exponents issuer")])
NOW = datetime.datetime.now(datetime.timezone.utc)

OUT.mkdir(parents=True, exist_ok=True)
for old in OUT.glob("*.crt"):
    old.unlink()

for bits in SIZES:
    while True:
        numbers = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_numbers()
        phi = (numbers.p - 1) * (numbers.q - 1)
        e = 65537 if bits == 17 else secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if math.gcd(e, phi) == 1:
            break
    d = pow(e, -1, phi)
    assert e.bit_length() == bits
    assert d.bit_length() > 1000, "a private exponent this short would make the key weak"
    public_key = rsa.RSAPublicNumbers(e, numbers.p * numbers.q).public_key()
    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"e {bits} bits")]))
        .issuer_name(ISSUER)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + datetime.timedelta(days=1))
        .sign(ISSUER_KEY, hashes.SHA256())
    )
    (OUT / f"e-{bits:04d}.crt").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    print(f"e-{bits:04d}.crt   public exponent {bits:>4} bits, private exponent {d.bit_length()} bits")

print(f"\nwrote {len(list(OUT.glob('*.crt')))} certificates to exponents/certs/, no private key")
