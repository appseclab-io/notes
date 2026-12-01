"""A small DER writer, with the eight ways to write an RSA public key that the lab varies.

pyca/cryptography refuses to write a key it would not accept, so the SubjectPublicKeyInfo, the certificate body
(TBSCertificate), the PKCS #7 bundle, the PKCS #12 truststore and OpenSSL's TRUSTED CERTIFICATE are written here
byte by byte. Each form changes one thing, and only inside the public key: the rest of every file is plain DER.
"""
import base64
import datetime
import hashlib
import hmac
import secrets

# ---- the encoding itself (X.690) ----------------------------------------------------------------------------


def length(n, extra=0):
    """The length octets. extra > 0 writes the long form with that many leading zero bytes (BER, not DER)."""
    if n < 0x80 and not extra:
        return bytes([n])
    body = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    body = b"\x00" * extra + body
    return bytes([0x80 | len(body)]) + body


def tlv(tag, content, extra=0):
    return bytes([tag]) + length(len(content), extra) + content


def seq(*items, extra=0):
    return tlv(0x30, b"".join(items), extra)


def set_of(*items, sort=True):
    return tlv(0x31, b"".join(sorted(items) if sort else items))


def integer(n, pad=0, unsigned=False):
    """INTEGER. pad adds zero bytes in front (not minimal); unsigned writes the bare magnitude, so a top bit set
    reads as a negative number."""
    if n == 0:
        body = b"\x00"
    elif unsigned:
        body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    else:
        body = n.to_bytes(n.bit_length() // 8 + 1, "big")  # room for the sign bit
    return tlv(0x02, b"\x00" * pad + body)


def oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(chunk))
    return tlv(0x06, body)


NULL = b"\x05\x00"


def bit_string(content, unused=0):
    return tlv(0x03, bytes([unused]) + content)


def octet_string(content):
    return tlv(0x04, content)


def explicit(n, content):
    return tlv(0xA0 | n, content)


def implicit_constructed(n, content):
    return tlv(0xA0 | n, content)


def utf8(s):
    return tlv(0x0C, s.encode())


def utc_time(t):
    return tlv(0x17, t.strftime("%y%m%d%H%M%SZ").encode())


def name(common_name):
    return seq(set_of(seq(oid("2.5.4.3"), utf8(common_name))))


def pem(label, der):
    b64 = base64.b64encode(der).decode()
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


# ---- the eight forms of the public key ------------------------------------------------------------------------

RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
RSASSA_PSS = "1.2.840.113549.1.1.10"

FORMS = {
    "f1-der": "DER, as every library writes it",
    "f2-padded": "the modulus with one zero byte too many in front (not minimal)",
    "f3-unsigned": "the modulus with no sign byte, so it reads as a negative number",
    "f4-no-null": "rsaEncryption with its NULL parameters left out",
    "f5-pss": "the RSASSA-PSS identifier instead of rsaEncryption, with no parameters",
    "f6-trailing": "two bytes left over after the key, inside the BIT STRING",
    "f7-ber-length": "the length of the key's SEQUENCE with one octet more than it needs, a leading zero (BER)",
    "f8-unused-bits": "a BIT STRING that says its last bit is unused",
}


def rsa_public_key(n, e, form):
    """RSAPublicKey (RFC 8017 A.1.1) in the given form."""
    modulus = integer(n, pad=1 if form == "f2-padded" else 0, unsigned=form == "f3-unsigned")
    return seq(modulus, integer(e), extra=1 if form == "f7-ber-length" else 0)


def spki(n, e, form):
    """SubjectPublicKeyInfo (RFC 5280 4.1.2.7) in the given form."""
    if form == "f4-no-null":
        algorithm = seq(oid(RSA_ENCRYPTION))
    elif form == "f5-pss":
        algorithm = seq(oid(RSASSA_PSS))
    else:
        algorithm = seq(oid(RSA_ENCRYPTION), NULL)
    key = rsa_public_key(n, e, form)
    if form == "f6-trailing":
        key += b"\x00\x00"
    return seq(algorithm, bit_string(key, unused=1 if form == "f8-unused-bits" else 0))


# ---- certificates and the containers that carry them ----------------------------------------------------------

SHA256_RSA = "1.2.840.113549.1.1.11"


TRUE = b"\x01\x01\xff"


def certificate(subject, issuer, spki_der, issuer_key, ca=False, serial=None, now=None, days=1):
    """An X.509 v3 certificate whose body is written here and signed by issuer_key (kept in memory). A CA gets
    basicConstraints cA (critical) and keyUsage keyCertSign, cRLSign (critical); a leaf gets no extension."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    now = now or datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    serial = serial or (secrets.randbits(63) | 1 << 62)
    signature_algorithm = seq(oid(SHA256_RSA), NULL)
    extensions = b""
    if ca:
        basic_constraints = seq(oid("2.5.29.19"), TRUE, octet_string(seq(TRUE)))
        key_usage = seq(oid("2.5.29.15"), TRUE, octet_string(bit_string(b"\x06", unused=1)))
        extensions = implicit_constructed(3, seq(basic_constraints, key_usage))
    tbs = seq(
        explicit(0, integer(2)),
        integer(serial),
        signature_algorithm,
        name(issuer),
        seq(utc_time(now), utc_time(now + datetime.timedelta(days=days))),
        name(subject),
        spki_der,
        extensions,
    )
    signature = issuer_key.sign(tbs, padding.PKCS1v15(), hashes.SHA256())
    return seq(tbs, signature_algorithm, bit_string(signature))


def pkcs7_bundle(*cert_ders):
    """A PKCS #7 SignedData with certificates and no signer (RFC 5652 5.1), as openssl crl2pkcs7 -nocrl writes it."""
    signed_data = seq(
        integer(1),
        set_of(),
        seq(oid("1.2.840.113549.1.7.1")),
        implicit_constructed(0, b"".join(sorted(cert_ders))),  # a SET OF, so in DER order
        set_of(),
    )
    return seq(oid("1.2.840.113549.1.7.2"), explicit(0, signed_data))


def trusted_certificate(cert_der):
    """OpenSSL's TRUSTED CERTIFICATE: the certificate followed by X509_CERT_AUX, trusted for TLS servers."""
    aux = seq(seq(oid("1.3.6.1.5.5.7.3.1")))
    return cert_der + aux


def _pkcs12_kdf(password, salt, iterations, purpose, size):
    """RFC 7292 B.2 with SHA-256 (v = 64, u = 32)."""
    v, u = 64, 32
    pw = (password + "\x00").encode("utf-16-be") if password is not None else b""
    d = bytes([purpose]) * v
    s = (salt * ((v * ((len(salt) + v - 1) // v)) // len(salt) + 1))[: v * ((len(salt) + v - 1) // v)]
    p = (pw * ((v * ((len(pw) + v - 1) // v)) // len(pw) + 1))[: v * ((len(pw) + v - 1) // v)] if pw else b""
    i = bytearray(s + p)
    out = b""
    while len(out) < size:
        a = d + bytes(i)
        for _ in range(iterations):
            a = hashlib.sha256(a).digest()
        out += a
        b = (a * (v // u + 1))[:v]
        bn = int.from_bytes(b, "big") + 1
        for j in range(0, len(i), v):
            block = (int.from_bytes(i[j : j + v], "big") + bn) % (1 << (8 * v))
            i[j : j + v] = block.to_bytes(v, "big")
    return out[:size]


JAVA_TRUSTED = "2.16.840.1.113894.746875.1.1"  # Oracle's attribute for a trust anchor in a PKCS #12 truststore


def pkcs12_truststore(cert_ders, password="changeit", iterations=2048):
    """A PKCS #12 file with certificates only, each marked as a Java trust anchor, as keytool and
    openssl pkcs12 -export -nokeys -jdktrust write it: unencrypted safe, SHA-256 MAC."""
    bags = []
    for der in cert_ders:
        cert_bag = seq(oid("1.2.840.113549.1.9.22.1"), explicit(0, octet_string(der)))
        attributes = set_of(seq(oid(JAVA_TRUSTED), set_of(oid("2.5.29.37.0"))))
        bags.append(seq(oid("1.2.840.113549.1.12.10.1.3"), explicit(0, cert_bag), attributes))
    safe_contents = seq(*bags)
    authenticated_safe = seq(seq(oid("1.2.840.113549.1.7.1"), explicit(0, octet_string(safe_contents))))
    salt = secrets.token_bytes(16)
    key = _pkcs12_kdf(password, salt, iterations, 3, 32)
    mac = hmac.new(key, authenticated_safe, hashlib.sha256).digest()
    mac_data = seq(seq(seq(oid("2.16.840.1.101.3.4.2.1"), NULL), octet_string(mac)), octet_string(salt), integer(iterations))
    auth_safe = seq(oid("1.2.840.113549.1.7.1"), explicit(0, octet_string(authenticated_safe)))
    return seq(integer(3), auth_safe, mac_data)


def pkcs1_pem(n, e):
    """The bare RSAPublicKey of PKCS #1, as BEGIN RSA PUBLIC KEY."""
    return pem("RSA PUBLIC KEY", rsa_public_key(n, e, "f1-der"))


def openssh_line(n, e, comment):
    """An OpenSSH public key line (RFC 4253 6.6: string "ssh-rsa", mpint e, mpint n)."""

    def string(b):
        return len(b).to_bytes(4, "big") + b

    def mpint(v):
        return string(v.to_bytes(v.bit_length() // 8 + 1, "big") if v else b"")

    blob = string(b"ssh-rsa") + mpint(e) + mpint(n)
    return f"ssh-rsa {base64.b64encode(blob).decode()} {comment}\n"


def jwk(n, e):
    """A JSON Web Key (RFC 7518 6.3.1)."""
    import json

    def b64url(v):
        return base64.urlsafe_b64encode(v.to_bytes((v.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()

    return json.dumps({"kty": "RSA", "n": b64url(n), "e": b64url(e)}) + "\n"


def read_tlv(b, i):
    """One tag-length-value at offset i, lenient: long-form lengths with leading zeros are read too."""
    tag, n, j = b[i], b[i + 1], i + 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[j : j + k], "big")
        j += k
    return tag, b[j : j + n], j + n


def read_spki(spki_der):
    """(algorithm OID as hex, n, e) from a SubjectPublicKeyInfo, reading every INTEGER as signed."""
    _, body, _ = read_tlv(spki_der, 0)
    _, algorithm, k = read_tlv(body, 0)
    _, oid_bytes, _ = read_tlv(algorithm, 0)
    _, bits, _ = read_tlv(body, k)
    _, key, _ = read_tlv(bits[1:], 0)
    _, n, k = read_tlv(key, 0)
    _, e, _ = read_tlv(key, k)
    return oid_bytes.hex(), int.from_bytes(n, "big", signed=True), int.from_bytes(e, "big", signed=True)


def kubernetes_tls_secret(secret_name, cert_pem):
    """A Kubernetes Secret of type kubernetes.io/tls with the certificate and no private key."""
    b64 = base64.b64encode(cert_pem.encode()).decode()
    return (
        "apiVersion: v1\n"
        "kind: Secret\n"
        f"metadata:\n  name: {secret_name}\n"
        "type: kubernetes.io/tls\n"
        "data:\n"
        f"  tls.crt: {b64}\n"
        '  tls.key: ""\n'
    )
