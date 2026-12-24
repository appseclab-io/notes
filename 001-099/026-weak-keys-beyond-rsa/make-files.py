"""Writes each case two ways, for the scanners: files/<case>.pub.pem (the SPKI) and
files/<case>.crt (an X.509 v3 leaf whose body is written byte by byte, signed with
ECDSA P-256 by an issuer key made for the run and kept in memory)."""
import datetime, json, os, secrets, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import der
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

HERE = Path(__file__).resolve().parent
OUT = HERE / "files"
OUT.mkdir(exist_ok=True)
for f in OUT.iterdir():
    f.unlink()
issuer = ec.generate_private_key(ec.SECP256R1())
# The signature algorithm, as pyca/cryptography names it in a certificate it signs itself.
from cryptography import x509
_n = x509.Name([])
_c = (x509.CertificateBuilder().subject_name(_n).issuer_name(_n).public_key(issuer.public_key()).serial_number(1)
      .not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2026, 1, 2)).sign(issuer, hashes.SHA256()))
sigalg = der.seq(der.oid(_c.signature_algorithm_oid.dotted_string))
now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
for f in sorted((HERE / "cases").glob("*.json")):
    c = json.loads(f.read_text())
    spki = bytes.fromhex(c["spki"])
    tbs = der.seq(der.explicit(0, der.integer(2)), der.integer(secrets.randbits(63) | 1 << 62), sigalg,
                  der.name("lab 029 issuer"), der.seq(der.utc_time(now), der.utc_time(now + datetime.timedelta(days=1))),
                  der.name(f"lab 029 {c['id']}"), spki)
    cert = der.seq(tbs, sigalg, der.bit_string(issuer.sign(tbs, ec.ECDSA(hashes.SHA256()))))
    (OUT / f"{c['id']}.pub.pem").write_text(der.pem("PUBLIC KEY", spki))
    (OUT / f"{c['id']}.crt").write_text(der.pem("CERTIFICATE", cert))
print(len(list(OUT.iterdir())), "files written to files/")
