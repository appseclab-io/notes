import oqs

import report

kem = oqs.KeyEncapsulation("ML-KEM-1024")
public_key = kem.generate_keypair()
ciphertext, shared_secret = kem.encap_secret(public_key)
report.kem_line(kem, public_key, kem.export_secret_key(), ciphertext, shared_secret, kem.decap_secret(ciphertext))
kem.free()
