import os

import oqs

import report

ALGORITHM = os.environ.get("SIG_ALGORITHM", "ML-DSA-65")

with oqs.Signature(ALGORITHM) as signer:
    public_key = signer.generate_keypair()
    signature = signer.sign(report.MESSAGE)
    report.sig_line(signer, public_key, signer.export_secret_key(), signature, signer.verify(report.MESSAGE, signature, public_key), signer.verify(report.OTHER_MESSAGE, signature, public_key))
