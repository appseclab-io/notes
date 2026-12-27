import base64
import json
import os

import oqs

DATA = b"a release to sign"
MECHANISM = os.environ.get("SIGNATURE_MECHANISM", "SLH_DSA_PURE_SHAKE_256F")

with oqs.Signature(MECHANISM) as signer:
    public = signer.generate_keypair()
    signature = signer.sign(DATA)
    verified = signer.verify(DATA, signature, public)
    print(json.dumps({"name": signer.details["name"], "public": base64.b64encode(public).decode(), "signature": len(signature), "verified": verified}))
