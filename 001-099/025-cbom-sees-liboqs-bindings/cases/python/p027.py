import oqs

import report


def run(name):
    with oqs.KeyEncapsulation(name) as kem:
        public_key = kem.generate_keypair()
        ciphertext, shared_secret = kem.encap_secret(public_key)
        report.kem_line(kem, public_key, kem.export_secret_key(), ciphertext, shared_secret, kem.decap_secret(ciphertext))


run("ML-KEM-1024")
