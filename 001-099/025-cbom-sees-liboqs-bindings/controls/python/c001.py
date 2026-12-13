# Only scanned, never run by the lab: classical calls a CBOM scanner should know.
import hashlib

from cryptography.hazmat.primitives.asymmetric import rsa

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
digest = hashlib.sha256(b"a release to sign").hexdigest()
print(private_key.key_size, digest)
