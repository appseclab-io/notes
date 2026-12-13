import oqs

import report

ALGORITHM = next(name for name in oqs.get_enabled_kem_mechanisms() if name.startswith("ML-KEM-") and name.endswith("-1024"))

with oqs.KeyEncapsulation(ALGORITHM) as kem:
    public_key = kem.generate_keypair()
    ciphertext, shared_secret = kem.encap_secret(public_key)
    report.kem_line(kem, public_key, kem.export_secret_key(), ciphertext, shared_secret, kem.decap_secret(ciphertext))
