import base64
import json
import os

import oqs

DATA = b"a release to sign"
HASH = "SHAKE"
LEVEL = 256
PROFILE = "F"
MECHANISM = f"SLH_DSA_PURE_{HASH}_{LEVEL}{PROFILE}"

with oqs.Signature(MECHANISM) as signer:
    public = signer.generate_keypair()
    signature = signer.sign(DATA)
    verified = signer.verify(DATA, signature, public)
    print(json.dumps({"name": signer.details["name"], "public": base64.b64encode(public).decode(), "signature": len(signature), "verified": verified}))
