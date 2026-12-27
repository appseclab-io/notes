# Positive control for the Python scan: digests of Python's own library.
import hashlib
import hmac

print(hashlib.sha256(b"control").hexdigest())
print(hmac.new(b"not a secret", b"control", hashlib.sha512).hexdigest())
