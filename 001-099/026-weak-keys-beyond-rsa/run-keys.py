"""Prints, to stdout only, the private keys the readers use on the peer side: X25519,
P-256 and P-384, as PKCS #8 DER in base64. They come from a seed given in LAB029_SEED,
which run.sh draws fresh and never writes. The EC scalars are odd, so the order-2 point
of case c04 lands on itself and not on the identity."""
import base64, hashlib, json, os
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, x25519
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import oracle as O

seed = bytes.fromhex(os.environ["LAB029_SEED"])
out = {}
xk = hashlib.sha256(seed + b"x25519").digest()
out["X25519"] = dict(raw=xk.hex(), pkcs8=x25519.X25519PrivateKey.from_private_bytes(xk).private_bytes(
    ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
for name, curve in (("P-256", ec.SECP256R1()), ("P-384", ec.SECP384R1())):
    n = O.CURVES[name]["n"]
    d = int.from_bytes(hashlib.sha512(seed + name.encode()).digest(), "big") % n
    d |= 1
    out[name] = dict(raw=hex(d), pkcs8=ec.derive_private_key(d, curve).private_bytes(
        ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
print(json.dumps({k: dict(raw=v["raw"], pkcs8=base64.b64encode(v["pkcs8"]).decode()) for k, v in out.items()}))
