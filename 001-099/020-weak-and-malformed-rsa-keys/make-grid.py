"""Writes the 1,024 files the scanner reads: 16 RSA public keys x 8 ways to write the key x 8 files that carry it.

Each key is built here and its property is checked on the values it was built from (proofs.py then shows what
the public key alone gives away). Only public data is written: public keys and certificates. The certificates are
signed by an issuer key made for the run and kept in memory; no private key ever reaches the disk.

  grid/<key>/<form>/<container>   the 1,024 files (git-ignored), and grid/manifest.json
  extra/more/<key>/...            each key once more as PKCS #1, bare DER, OpenSSH and JWK (64 files)
  extra/negative/...              four files that are not RSA keys
  extra/written/...               one sound certificate written eighteen ordinary ways (line ends, columns, DER)
  extra/jks/...                   three Java truststores, with a certificate the plugin reads or refuses

usage: python3 make-grid.py
"""
import datetime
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

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

GRID, MORE, NEGATIVE = HERE / "grid", HERE / "extra" / "more", HERE / "extra" / "negative"
WRITTEN_DIR, JKS_DIR = HERE / "extra" / "written", HERE / "extra" / "jks"

# ---- primes ---------------------------------------------------------------------------------------------------

SMALL = [p for p in range(3, 2000, 2) if all(p % d for d in range(3, int(p**0.5) + 1, 2))]
FIRST_126 = [2, *SMALL][:126]  # 2 .. 701: their product is the M of the ROCA-shaped primes below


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


def rand_prime(bits, top=1):
    """A prime of `bits` bits whose `top` highest bits are set."""
    while True:
        c = secrets.randbits(bits) | (((1 << top) - 1) << (bits - top)) | 1
        if is_prime(c):
            return c


def openssl_primes(bits=2048, e=65537):
    """The two primes of a key as OpenSSL makes it (through pyca/cryptography)."""
    numbers = rsa.generate_private_key(public_exponent=e, key_size=bits).private_numbers()
    return numbers.p, numbers.q


def coprime_primes(e, bits=2048):
    """Two primes as OpenSSL makes them, drawn again until e has an inverse."""
    while True:
        p, q = openssl_primes(bits)
        if math.gcd(e, (p - 1) * (q - 1)) == 1:
            return p, q


def roca_fingerprint(n):
    """ROCA's test (Nemec et al., CCS 2017): n mod r lies in the group 65537 makes mod r, for every r of M."""
    for r in FIRST_126:
        group, x = {1}, 65537 % r
        while x not in group:
            group.add(x)
            x = x * 65537 % r
        if n % r not in group:
            return False
    return True


def roca_prime(bits=1024):
    """A prime of the form k * M + (65537^a mod M), M the product of the first 126 primes."""
    m = math.prod(FIRST_126)
    low, high = (3 << (bits - 2)) // m + 1, ((1 << bits) - 1) // m
    while True:
        p = (low + secrets.randbelow(high - low)) * m + pow(65537, secrets.randbits(600), m)
        if p.bit_length() == bits and is_prime(p):
            return p


# ---- the sixteen keys -----------------------------------------------------------------------------------------


def keys():
    """(name, group, what it is, n, e). Each assert checks the property on the values the key is built from."""
    p, q = openssl_primes()
    assert abs(p - q).bit_length() > 1000
    yield "k01-control", "sound", "as OpenSSL makes it: e = 65,537", p * q, 65537

    for name, bits in (("k02-e65bit", 64), ("k03-e257bit", 256)):
        e = (1 << bits) + 1
        p, q = coprime_primes(e)
        d = pow(e, -1, (p - 1) * (q - 1))
        assert d.bit_length() > 1000
        where = "inside" if bits < 256 else "just past"
        yield name, "sound", f"public exponent 2^{bits} + 1 ({e.bit_length()} bits), {where} SP 800-56B's 2^256", p * q, e

    while True:
        primes = [rand_prime(683), rand_prime(683), rand_prime(682)]
        n = math.prod(primes)
        if n.bit_length() == 2048 and math.gcd(65537, math.prod(r - 1 for r in primes)) == 1:
            break
    yield "k04-three-primes", "sound", "three primes of 682 or 683 bits, as RFC 8017 allows", n, 65537

    p, q = openssl_primes(4096)
    yield "k05-rsa4096", "sound", "4,096 bits, as OpenSSL makes it", p * q, 65537

    # weak, as in note 019: a secret sealed with it and no padding opens with no key, and 3 is under NIST's 65,537
    numbers = rsa.generate_private_key(public_exponent=3, key_size=2048).private_numbers()
    yield "k06-e3", "weak", "public exponent 3, as OpenSSL makes it when asked", numbers.public_numbers.n, 3

    p, q = openssl_primes(1024)
    yield "k07-rsa1024", "weak", "1,024 bits, as OpenSSL makes it", p * q, 65537

    p, _ = openssl_primes()
    q = next_prime(p + (1 << 499) + secrets.randbits(499))
    assert abs(p - q).bit_length() <= 505
    yield "k08-close", "weak", f"primes that differ by a {abs(p - q).bit_length()}-bit number", p * q, 65537

    p, q1 = openssl_primes()
    _, q2 = openssl_primes()
    assert math.gcd(p * q1, p * q2) == p
    yield "k09-shared-a", "weak", "one prime in common with k10", p * q1, 65537
    yield "k10-shared-b", "weak", "one prime in common with k09", p * q2, 65537

    p, q = openssl_primes()
    n, phi = p * q, (p - 1) * (q - 1)
    while True:
        d = rand_prime(500)
        if math.gcd(d, phi) == 1:
            break
    assert 3 * d < math.isqrt(math.isqrt(n))
    yield "k11-small-d", "weak", f"private exponent of {d.bit_length()} bits, under n^(1/4)/3", n, pow(d, -1, phi)

    while True:
        p = rand_prime(1024, top=2)
        if math.gcd(65537, p * (p - 1)) == 1:
            break
    assert (p * p).bit_length() == 2048
    yield "k12-square", "weak", "the modulus is the square of one prime", p * p, 65537

    while True:
        n = rand_prime(2048)
        if math.gcd(65537, n - 1) == 1:
            break
    yield "k13-prime", "weak", "the modulus is a prime", n, 65537

    while True:
        p, q = roca_prime(), roca_prime()
        if (p * q).bit_length() == 2048 and math.gcd(65537, (p - 1) * (q - 1)) == 1:
            break
    assert roca_fingerprint(p * q)
    yield "k14-roca", "weak", "primes of the form k * M + (65537^a mod M), as in ROCA", p * q, 65537

    p, q = openssl_primes()
    yield "k15-e1", "unusable", "public exponent 1", p * q, 1

    p, q = openssl_primes()
    assert math.gcd(65536, (p - 1) * (q - 1)) > 1
    yield "k16-e65536", "unusable", "public exponent 65,536 (even: no private exponent exists)", p * q, 65536


# ---- the eight containers -------------------------------------------------------------------------------------

CONTAINERS = {
    "c1-public-key.pub": "PUBLIC KEY, PEM",
    "c2-certificate.crt": "certificate, PEM",
    "c3-certificate.der": "certificate, DER",
    "c4-chain.pem": "the certificate, then its issuer, PEM",
    "c5-bundle.p7b": "PKCS #7 bundle with the issuer, DER",
    "c6-trusted.pem": "OpenSSL TRUSTED CERTIFICATE, PEM",
    "c7-truststore.p12": "PKCS #12 truststore with the issuer (password changeit)",
    "c8-secret.yaml": "Kubernetes TLS secret, the certificate only",
}

ISSUER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ISSUER_NAME = "lab 020 issuer"
ISSUER_CERT = der.certificate(
    ISSUER_NAME, ISSUER_NAME, der.spki(ISSUER_KEY.public_key().public_numbers().n, 65537, "f1-der"), ISSUER_KEY, ca=True
)


def containers(key, form, n, e):
    spki = der.spki(n, e, form)
    cert = der.certificate(f"lab 020 {key} {form}", ISSUER_NAME, spki, ISSUER_KEY)
    cert_pem = der.pem("CERTIFICATE", cert)
    return {
        "c1-public-key.pub": der.pem("PUBLIC KEY", spki).encode(),
        "c2-certificate.crt": cert_pem.encode(),
        "c3-certificate.der": cert,
        "c4-chain.pem": (cert_pem + der.pem("CERTIFICATE", ISSUER_CERT)).encode(),
        "c5-bundle.p7b": der.pkcs7_bundle(cert, ISSUER_CERT),
        "c6-trusted.pem": der.pem("TRUSTED CERTIFICATE", der.trusted_certificate(cert)).encode(),
        "c7-truststore.p12": der.pkcs12_truststore([cert, ISSUER_CERT]),
        "c8-secret.yaml": der.kubernetes_tls_secret(f"lab020-{key}-{form}", cert_pem).encode(),
    }


def armor(data, label="CERTIFICATE", width=64, eol="\n", indent="", trail="", blank=False, final=True):
    """PEM with the knobs that vary from one tool or one copy and paste to the next."""
    import base64

    b64 = base64.b64encode(data).decode()
    body = [b64[i:i + width] for i in range(0, len(b64), width)] if width else [b64]
    lines = [f"-----BEGIN {label}-----", *([""] if blank else []), *(indent + x + trail for x in body), f"-----END {label}-----"]
    return (eol.join(lines) + (eol if final else "")).encode()


WRITTEN = {
    "w01-standard.crt": ("PEM, 64 columns, LF", lambda c: armor(c)),
    "w02-crlf.crt": ("PEM with CRLF line ends (Windows)", lambda c: armor(c, eol="\r\n")),
    "w03-one-line.crt": ("PEM with the base64 on one line", lambda c: armor(c, width=0)),
    "w04-76-columns.crt": ("PEM, 76 columns (MIME)", lambda c: armor(c, width=76)),
    "w05-text-before.crt": ("PEM after the text openssl pkcs12 and s_client print", lambda c: b"Bag Attributes\n    friendlyName: lab 020\nsubject=CN = lab 020\nissuer=CN = lab 020 issuer\n" + armor(c)),
    "w06-no-final-newline.crt": ("PEM with no newline at the end", lambda c: armor(c, final=False)),
    "w07-utf8-bom.crt": ("PEM after a UTF-8 byte order mark", lambda c: b"\xef\xbb\xbf" + armor(c)),
    "w08-trailing-spaces.crt": ("PEM with spaces at the end of each line", lambda c: armor(c, trail="  ")),
    "w09-blank-line.crt": ("PEM with a blank line after BEGIN", lambda c: armor(c, blank=True)),
    "w10-indented.crt": ("PEM indented four spaces, as pasted from YAML", lambda c: b"\n".join(b"    " + x for x in armor(c).split(b"\n") if x) + b"\n"),
    "w11-old-label.crt": ("PEM with OpenSSL's old label, X509 CERTIFICATE", lambda c: armor(c, label="X509 CERTIFICATE")),
    "w12-der-in-crt.crt": ("DER in a .crt file", lambda c: c),
    "w13-der.cer": ("DER in a .cer file (Windows)", lambda c: c),
    "w14-pem-in-der.der": ("PEM in a .der file", lambda c: armor(c)),
    "w15-der-trailing-byte.der": ("DER with a newline after it", lambda c: c + b"\n"),
    "w16-cr-only.crt": ("PEM with CR line ends (old Mac)", lambda c: armor(c, eol="\r")),
    "w17-utf16.crt": ("PEM saved as UTF-16", lambda c: b"\xff\xfe" + armor(c).decode().encode("utf-16-le")),
    "w18-base64-no-armor.cer": ("base64 with no BEGIN and END lines", lambda c: b"\n".join(armor(c).split(b"\n")[1:-2]) + b"\n"),
}


def jks(entries, password="changeit"):
    """A Java KeyStore (JKS) of trusted certificates, as keytool -importcert writes it."""
    import hashlib
    import struct
    import time

    def utf(s):
        return struct.pack(">H", len(s.encode())) + s.encode()

    body = struct.pack(">IiI", 0xFEEDFEED, 2, len(entries))
    for alias, cert in entries:
        body += struct.pack(">i", 2) + utf(alias) + struct.pack(">q", int(time.time() * 1000)) + utf("X.509")
        body += struct.pack(">i", len(cert)) + cert
    return body + hashlib.sha1(password.encode("utf-16-be") + b"Mighty Aphrodite" + body).digest()


def negatives():
    """Four files a scanner should never call an RSA key."""
    yield "n1-garbage.pub", der.pem("PUBLIC KEY", der.seq(secrets.token_bytes(270))).encode()
    ec_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    ec_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab 020 n2 P-256")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ISSUER_NAME)]))
        .public_key(ec_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(ISSUER_KEY, hashes.SHA256())
    )
    yield "n2-ec-p256.crt", ec_cert.public_bytes(serialization.Encoding.PEM)
    mldsa = subprocess.run(
        ["/opt/homebrew/bin/openssl", "req", "-x509", "-newkey", "ML-DSA-65", "-nodes", "-keyout", "/dev/null",
         "-subj", "/CN=lab 020 n3 ML-DSA-65", "-days", "1"],
        capture_output=True, check=True,
    ).stdout
    yield "n3-ml-dsa-65.crt", mldsa
    yield "n4-random.der", b"\x30\x82\x01\x0a" + secrets.token_bytes(266)


if __name__ == "__main__":
    for folder in (GRID, HERE / "extra"):
        shutil.rmtree(folder, ignore_errors=True)
    manifest, key_list = [], []
    print(f"{'key':<17} {'group':<9} {'modulus':>8} {'exponent':>9}   what it is")
    for key, group, what, n, e in keys():
        key_list.append({"key": key, "group": group, "what": what, "n": hex(n), "e": hex(e)})
        print(f"{key:<17} {group:<9} {n.bit_length():>4} bits {e.bit_length():>4} bits   {what}")
        for form in der.FORMS:
            folder = GRID / key / form
            folder.mkdir(parents=True)
            for container, data in containers(key, form, n, e).items():
                (folder / container).write_bytes(data)
                manifest.append({"path": f"{key}/{form}/{container}", "key": key, "group": group, "form": form,
                                 "container": container})
        m = MORE / key
        m.mkdir(parents=True)
        (m / "m1-rsa-public-key.pem").write_text(der.pkcs1_pem(n, e))
        (m / "m2-spki.der").write_bytes(der.spki(n, e, "f1-der"))
        (m / "m3-openssh.pub").write_text(der.openssh_line(n, e, f"lab020-{key}"))
        (m / "m4-jwk.json").write_text(der.jwk(n, e))
    NEGATIVE.mkdir()
    for name, data in negatives():
        (NEGATIVE / name).write_bytes(data)
    # One sound key, canonical DER, in a certificate written eighteen ordinary ways.
    control_n, control_e = int(key_list[0]["n"], 16), int(key_list[0]["e"], 16)
    WRITTEN_DIR.mkdir()
    for name, (_, make) in WRITTEN.items():
        cert = der.certificate(f"lab 020 {name.split('.')[0]}", ISSUER_NAME, der.spki(control_n, control_e, "f1-der"), ISSUER_KEY)
        (WRITTEN_DIR / name).write_bytes(make(cert))
    # Java truststores: a certificate the plugin reads or refuses, with the issuer's beside it.
    JKS_DIR.mkdir()
    for name, form, issuer_first in (("j1-control.jks", "f1-der", False), ("j2-no-null.jks", "f4-no-null", False),
                                     ("j3-no-null-issuer-first.jks", "f4-no-null", True)):
        cert = der.certificate(f"lab 020 {name.split('.')[0]}", ISSUER_NAME, der.spki(control_n, control_e, form), ISSUER_KEY)
        entries = [("leaf", cert), ("issuer", ISSUER_CERT)]
        (JKS_DIR / name).write_bytes(jks(entries[::-1] if issuer_first else entries))
    (GRID / "manifest.json").write_text(json.dumps({"keys": key_list, "files": manifest}, indent=1))
    (HERE / "work").mkdir(exist_ok=True)
    (HERE / "work" / "issuer.crt").write_text(der.pem("CERTIFICATE", ISSUER_CERT))
    # One tree per kind of file, of hard links to the grid, so each kind is scanned alone: as in a repository
    # that holds a key in that kind of file only.
    by_container = HERE / "work" / "by-container"
    shutil.rmtree(by_container, ignore_errors=True)
    for item in manifest:
        link = by_container / item["container"].split("-", 1)[0] / item["path"]
        link.parent.mkdir(parents=True, exist_ok=True)
        link.hardlink_to(GRID / item["path"])
    count = sum(1 for p in GRID.rglob("*") if p.is_file() and p.name != "manifest.json")
    print(f"\nwrote {count} files to grid/ ({len(key_list)} keys x {len(der.FORMS)} forms x {len(CONTAINERS)} containers),"
          f" {sum(1 for p in MORE.rglob('*') if p.is_file())} to extra/more/, {len(list(NEGATIVE.iterdir()))} to extra/negative/,"
          f" {len(WRITTEN)} to extra/written/, {len(list(JKS_DIR.iterdir()))} to extra/jks/; no private key")
