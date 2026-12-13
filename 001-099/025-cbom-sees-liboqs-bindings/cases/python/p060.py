import oqs

import report

ALGORITHM = next(name for name in oqs.get_enabled_sig_mechanisms() if name.startswith("ML-DSA-") and name.endswith("-87"))

with oqs.Signature(ALGORITHM) as signer:
    public_key = signer.generate_keypair()
    signature = signer.sign(report.MESSAGE)
    report.sig_line(signer, public_key, signer.export_secret_key(), signature, signer.verify(report.MESSAGE, signature, public_key), signer.verify(report.OTHER_MESSAGE, signature, public_key))
