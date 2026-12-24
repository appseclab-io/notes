"""What pyca/cryptography, OpenSSL 4.1 and LibreSSL do with each case.

stdin: the JSON of run-keys.py. stdout: one JSON line per reader and case.
OpenSSL gets the private key on stdin and the case from cases/spki/.
"""
import base64, json, subprocess, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519, mlkem, mldsa

HERE = Path(__file__).resolve().parent
priv = json.load(sys.stdin)
cases = [json.loads(f.read_text()) for f in sorted((HERE / "cases").glob("*.json"))]
OPENSSL = {"openssl-4.1": "/opt/homebrew/bin/openssl", "libressl": "/usr/bin/openssl"}


def emit(reader, c, **kw):
    print(json.dumps(dict(reader=reader, case=c["id"], **kw)), flush=True)


def short(e):
    return (str(e) or type(e).__name__).strip().splitlines()[0][:160]


def pyca(c):
    der = bytes.fromhex(c["spki"])
    try:
        key = ser.load_der_public_key(der)
    except Exception as e:
        return emit("pyca", c, load="refused", error=short(e))
    f = c["family"]
    try:
        if f == "X25519":
            sk = ser.load_der_private_key(base64.b64decode(priv["X25519"]["pkcs8"]), None)
            emit("pyca", c, load="ok", use="secret", value=sk.exchange(key).hex())
        elif f in ("P-256", "P-384"):
            sk = ser.load_der_private_key(base64.b64decode(priv[f]["pkcs8"]), None)
            emit("pyca", c, load="ok", use="secret", value=sk.exchange(ec.ECDH(), key).hex())
        elif f == "Ed25519":
            try:
                key.verify(bytes.fromhex(c["forged_signature"]), bytes.fromhex(c["message"]))
                emit("pyca", c, load="ok", use="verify", value=True)
            except Exception as e:
                emit("pyca", c, load="ok", use="verify", value=False, error=short(e))
        elif f == "ML-DSA-65":
            try:
                key.verify(bytes.fromhex(c["forged_signature"]), bytes.fromhex(c["message"]))
                emit("pyca", c, load="ok", use="verify", value=True)
            except Exception as e:
                emit("pyca", c, load="ok", use="verify", value=False, error=short(e))
        elif f == "ML-KEM-768":
            ss, ct = key.encapsulate()
            emit("pyca", c, load="ok", use="encaps", value=ss.hex(), ciphertext=ct.hex())
    except Exception as e:
        emit("pyca", c, load="ok", use="error", error=short(e))


def ossl(name, binary, c):
    pem = HERE / "cases" / "spki" / f"{c['id']}.pem"
    r = subprocess.run([binary, "pkey", "-pubin", "-in", str(pem), "-noout"], capture_output=True, text=True)
    if r.returncode:
        return emit(name, c, load="refused", error=short(r.stderr or r.stdout))
    f = c["family"]
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        if f in ("X25519", "P-256", "P-384"):
            k = base64.b64decode(priv[f]["pkcs8"])
            pk = "-----BEGIN PRIVATE KEY-----\n" + base64.encodebytes(k).decode() + "-----END PRIVATE KEY-----\n"
            r = subprocess.run([binary, "pkeyutl", "-derive", "-inkey", "/dev/stdin", "-peerkey", str(pem), "-out", str(t / "s")],
                               input=pk, capture_output=True, text=True)
            if r.returncode:
                return emit(name, c, load="ok", use="secret", value=None, error=short(r.stderr))
            return emit(name, c, load="ok", use="secret", value=(t / "s").read_bytes().hex())
        if f in ("Ed25519", "ML-DSA-65"):
            (t / "m").write_bytes(bytes.fromhex(c["message"]))
            (t / "g").write_bytes(bytes.fromhex(c["forged_signature"]))
            r = subprocess.run([binary, "pkeyutl", "-verify", "-pubin", "-inkey", str(pem), "-rawin", "-in", str(t / "m"),
                                "-sigfile", str(t / "g")], capture_output=True, text=True)
            ok = r.returncode == 0 and "Success" in r.stdout
            return emit(name, c, load="ok", use="verify", value=ok, **({} if ok else {"error": short(r.stderr or r.stdout)}))
        if f == "ML-KEM-768":
            r = subprocess.run([binary, "pkeyutl", "-encap", "-pubin", "-inkey", str(pem), "-out", str(t / "c"),
                                "-secret", str(t / "s")], capture_output=True, text=True)
            if r.returncode:
                return emit(name, c, load="ok", use="encaps", value=None, error=short(r.stderr))
            return emit(name, c, load="ok", use="encaps", value=(t / "s").read_bytes().hex(),
                        ciphertext=(t / "c").read_bytes().hex())


for c in cases:
    pyca(c)
    for n, b in OPENSSL.items():
        ossl(n, b, c)
