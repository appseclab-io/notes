"""Writes fixtures/no-null.crt, the one file of this report that openssl alone cannot make.

A self-signed RSA-2048 certificate, valid for ten years, whose public key says rsaEncryption with the NULL
parameters left out. Everything else is plain DER, and the signature is made with the certificate's own key, so
`openssl verify` accepts it as its own issuer. The private key is made here, signs once, and is never written.

The file in fixtures/ is the one the report embeds. Run this only to make another one:
    python3 make-no-null.py
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
import der  # noqa: E402

from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
numbers = key.public_key().public_numbers()
name = "no NULL parameters"
certificate = der.certificate(name, name, der.spki(numbers.n, numbers.e, "f4-no-null"), key, ca=True, days=3650)
(HERE / "fixtures").mkdir(exist_ok=True)
(HERE / "fixtures" / "no-null.crt").write_text(der.pem("CERTIFICATE", certificate))
print("wrote fixtures/no-null.crt")
