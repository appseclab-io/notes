import sys

import oqs

import report

PLANNED = "ML-KEM-768"
print(f"planned: {PLANNED}", file=sys.stderr)

with oqs.KeyEncapsulation("ML-KEM-512") as kem:
    public_key = kem.generate_keypair()
    ciphertext, shared_secret = kem.encap_secret(public_key)
    report.kem_line(kem, public_key, kem.export_secret_key(), ciphertext, shared_secret, kem.decap_secret(ciphertext))
