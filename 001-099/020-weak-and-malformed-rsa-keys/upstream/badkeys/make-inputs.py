"""Writes one RSA modulus, as four keys, into every kind of input badkeys reads from a file.

The keys, all with the same sound 2,048-bit modulus, made for the run: `good` (e = 65,537), `e1` (e = 1), `e-even`
(e = 65,536), and `unused-bit`, which is `good` again with the last bit of its BIT STRING marked unused, so that
OpenSSL reads its exponent as 65,536. That fourth key exists only where the input holds a SubjectPublicKeyInfo.
The inputs, in work/inputs/<key>/:

  public-key.pem       PUBLIC KEY (SubjectPublicKeyInfo)
  rsa-public-key.pem   RSA PUBLIC KEY (PKCS #1)
  certificate.crt      a certificate with the key
  crt-lines.txt        the same certificate as one line of base64, for --crt-lines
  request.csr          a certificate request with the key
  ssh.pub              an OpenSSH public key line
  ssh-lines.txt        the same line, for --ssh-lines
  dkim.txt             a DKIM record, for --dkim
  dnskey.txt           a DNSKEY record (RFC 3110), for --dnssec
  jwk.json             a JSON Web Key, for --jwk

Certificates and the request are signed by an issuer key made here and kept in memory: an exponent of 1 or an even
one has no private key to sign with. No private key is written.

    python3 make-inputs.py              the inputs of a run, in work/inputs/ (git-ignored)
    python3 make-inputs.py --fixtures   the three certificates the report embeds, in fixtures/ (valid ten years)
"""
import base64
import pathlib
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
import der  # noqa: E402

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402

KEYS = {"good": (65537, "f1-der"), "e1": (1, "f1-der"), "e-even": (65536, "f1-der"), "unused-bit": (65537, "f8-unused-bits")}
WITH_SPKI = ("public-key.pem", "certificate.crt", "crt-lines.txt", "request.csr", "dkim.txt")
ISSUER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ISSUER = "badkeys report issuer"


def certificate(name, n, e, days=1, form="f1-der"):
    return der.certificate(name, ISSUER, der.spki(n, e, form), ISSUER_KEY, days=days)


def request(name, n, e, form="f1-der"):
    """A PKCS #10 request. Its signature is the issuer's, so it does not verify: badkeys does not check it."""
    info = der.seq(der.integer(0), der.name(name), der.spki(n, e, form), der.tlv(0xA0, b""))
    algorithm = der.seq(der.oid(der.SHA256_RSA), der.NULL)
    signature = ISSUER_KEY.sign(info, padding.PKCS1v15(), hashes.SHA256())
    return der.seq(info, algorithm, der.bit_string(signature))


def dnskey(n, e):
    """The RDATA of an RSA DNSKEY (RFC 3110): the length of the exponent, the exponent, the modulus."""
    e_bytes = e.to_bytes(max(1, (e.bit_length() + 7) // 8), "big")
    blob = bytes([len(e_bytes)]) + e_bytes + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return f"example.org. 3600 IN DNSKEY 257 3 8 {base64.b64encode(blob).decode()}\n"


def inputs(key, n, e, form="f1-der"):
    cert = certificate(f"badkeys report {key}", n, e, form=form)
    ssh = der.openssh_line(n, e, f"report-{key}")
    return {
        "public-key.pem": der.pem("PUBLIC KEY", der.spki(n, e, form)),
        "rsa-public-key.pem": der.pkcs1_pem(n, e),
        "certificate.crt": der.pem("CERTIFICATE", cert),
        "crt-lines.txt": base64.b64encode(cert).decode() + "\n",
        "request.csr": der.pem("CERTIFICATE REQUEST", request(f"badkeys report {key}", n, e, form)),
        "ssh.pub": ssh,
        "ssh-lines.txt": ssh,
        "dkim.txt": f"v=DKIM1; k=rsa; p={base64.b64encode(der.spki(n, e, form)).decode()}\n",
        "dnskey.txt": dnskey(n, e),
        "jwk.json": der.jwk(n, e),
    }


if __name__ == "__main__":
    n = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_numbers().n
    if "--fixtures" in sys.argv:
        (HERE / "fixtures").mkdir(exist_ok=True)
        for name, e, form in (("even-exponent", 65536, "f1-der"), ("exponent-1", 1, "f1-der"), ("unused-bit", 65537, "f8-unused-bits")):
            cert = certificate(f"badkeys report {name}", n, e, days=3650, form=form)
            (HERE / "fixtures" / f"{name}.crt").write_text(der.pem("CERTIFICATE", cert))
        print("wrote fixtures/even-exponent.crt, fixtures/exponent-1.crt and fixtures/unused-bit.crt")
    else:
        out = HERE / "work" / "inputs"
        shutil.rmtree(out, ignore_errors=True)
        count = 0
        for key, (e, form) in KEYS.items():
            (out / key).mkdir(parents=True)
            for name, text in inputs(key, n, e, form).items():
                if form == "f1-der" or name in WITH_SPKI:
                    (out / key / name).write_text(text)
                    count += 1
        # the two batches: a certificate badkeys cannot read, then one it can
        (out / "crt-lines-both.txt").write_text((out / "e-even" / "crt-lines.txt").read_text() + (out / "good" / "crt-lines.txt").read_text())
        print(f"wrote {count} inputs to work/inputs/: three keys in ten kinds of input, and a fourth in the five that hold a"
              " SubjectPublicKeyInfo; no private key")
