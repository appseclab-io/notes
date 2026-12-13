import oqs

import report


def run(name):
    with oqs.Signature(name) as signer:
        public_key = signer.generate_keypair()
        signature = signer.sign(report.MESSAGE)
        report.sig_line(signer, public_key, signer.export_secret_key(), signature, signer.verify(report.MESSAGE, signature, public_key), signer.verify(report.OTHER_MESSAGE, signature, public_key))


run("ML-DSA-87")
