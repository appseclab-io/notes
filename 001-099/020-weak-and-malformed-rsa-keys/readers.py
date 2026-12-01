"""What OpenSSL, LibreSSL and pyca/cryptography read from each of the 1,024 files: the key, or a refusal.

One verdict per file and reader, for the key the file carries (for a chain, a bundle or a truststore: the
certificate that is not the issuer):
  same       the key read has the modulus and exponent we wrote
  other      a key was read, with other numbers
  cert-only  the certificate was read but its key was not
  refused    nothing was read
  no reader  the library has no reader for that container
usage: python3 readers.py   (reads grid/manifest.json, writes work/readers-local.json)
"""
import base64
import json
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import der  # noqa: E402

TOOLS = {"openssl": "/opt/homebrew/bin/openssl", "libressl": "/usr/bin/openssl"}


def run(cmd, data=None):
    r = subprocess.run(cmd, input=data, capture_output=True)
    return r.returncode, r.stdout


def pem_blocks(text, label="CERTIFICATE"):
    return re.findall(rf"-----BEGIN {label}-----.*?-----END {label}-----\n?", text, re.S)


def leaf_of(blocks, subject, binary):
    for block in blocks:
        code, out = run([binary, "x509", "-noout", "-subject"], block.encode())
        if code == 0 and subject in out.decode():
            return block
    return ""


def secret_certificate(path):
    return base64.b64decode(re.search(r"tls\.crt: (\S+)", path.read_text()).group(1)).decode()


def openssl(binary, path, container, subject):
    """The command line of each library: the leaf certificate as PEM, then its key as DER, which we read ourselves."""
    c = container[:2]
    if c == "c1":
        spki_pem, cert_read = path.read_bytes(), None
    else:
        if c == "c3":
            code, out = run([binary, "x509", "-inform", "DER", "-in", str(path)])
            leaf = out.decode() if code == 0 else ""
        elif c == "c5":
            code, out = run([binary, "pkcs7", "-inform", "DER", "-in", str(path), "-print_certs"])
            leaf = leaf_of(pem_blocks(out.decode()), subject, binary) if code == 0 else ""
        elif c == "c7":
            code, out = run([binary, "pkcs12", "-in", str(path), "-passin", "pass:changeit", "-nokeys"])
            leaf = leaf_of(pem_blocks(out.decode()), subject, binary) if code == 0 else ""
        elif c == "c8":
            leaf = secret_certificate(path)
        elif c == "c6":
            code, out = run([binary, "x509", "-in", str(path)])
            leaf = out.decode() if code == 0 else ""
        else:  # c2, c4: the first certificate of the file is ours
            leaf = path.read_text()
        cert_read = bool(leaf) and run([binary, "x509", "-noout", "-subject"], leaf.encode())[0] == 0
        if not cert_read:
            return "refused", None
        code, spki_pem = run([binary, "x509", "-noout", "-pubkey"], leaf.encode())
        if code != 0 or b"PUBLIC KEY" not in spki_pem:
            return "cert-only", None
    code, out = run([binary, "pkey", "-pubin", "-outform", "DER"], spki_pem)
    if code != 0 or not out:
        return ("cert-only" if cert_read else "refused"), None
    _, n, e = der.read_spki(out)
    return "read", (n, e)


def pyca(path, container, subject):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12

    c = container[:2]
    if c == "c6":
        return "no reader", "pyca/cryptography has no loader for TRUSTED CERTIFICATE"
    try:
        if c == "c1":
            nums = serialization.load_pem_public_key(path.read_bytes()).public_numbers()
            return "read", (nums.n, nums.e)
        data = path.read_bytes()
        if c == "c3":
            cert = x509.load_der_x509_certificate(data)
        elif c == "c5":
            cert = next(x for x in pkcs7.load_der_pkcs7_certificates(data) if subject in x.subject.rfc4514_string())
        elif c == "c7":
            certs = [b.certificate for b in pkcs12.load_pkcs12(data, b"changeit").additional_certs]
            cert = next(x for x in certs if subject in x.subject.rfc4514_string())
        elif c == "c8":
            cert = x509.load_pem_x509_certificate(secret_certificate(path).encode())
        else:
            cert = x509.load_pem_x509_certificate(data)
    except Exception as exc:  # noqa: BLE001 - a refusal is the verdict
        return "refused", str(exc).split("\n")[0][:90]
    try:
        nums = cert.public_key().public_numbers()
        return "read", (nums.n, nums.e)
    except Exception as exc:  # noqa: BLE001
        return "cert-only", str(exc).split("\n")[0][:90]


def verdict(kind, got, n, e):
    if kind != "read":
        return kind
    return "same" if got == (n, e) else "other"


if __name__ == "__main__":
    grid = HERE / "grid"
    manifest = json.loads((grid / "manifest.json").read_text())
    numbers = {k["key"]: (int(k["n"], 16), int(k["e"], 16)) for k in manifest["keys"]}
    result = {}
    for item in manifest["files"]:
        path = grid / item["path"]
        n, e = numbers[item["key"]]
        subject = f"CN=lab 020 {item['key']} {item['form']}"
        row = {}
        for name, binary in TOOLS.items():
            kind, got = openssl(binary, path, item["container"], subject)
            row[name] = verdict(kind, got, n, e)
            if row[name] == "other":
                row[name + " read"] = {"n": "negative" if got[0] < 0 else ("same" if got[0] == n else "other"),
                                       "e": got[1]}
        kind, got = pyca(path, item["container"], subject)
        row["pyca"] = verdict(kind, got, n, e)
        if kind not in ("read",):
            row["pyca says"] = got
        result[item["path"]] = row
    (HERE / "work").mkdir(exist_ok=True)
    (HERE / "work" / "readers-local.json").write_text(json.dumps(result, indent=1))
    print(f"{len(result)} files, each read by OpenSSL, LibreSSL and pyca/cryptography")

    # The eighteen ordinary ways to write one sound certificate: does the command line read each file as it is?
    # LibreSSL does not guess the format, so it is asked twice, as PEM and as DER.
    written = {}
    for path in sorted((HERE / "extra" / "written").iterdir()):
        row = {}
        for name, binary in TOOLS.items():
            ok = any(run([binary, "x509", "-in", str(path), "-noout", "-subject", *inform])[0] == 0
                     for inform in ([], ["-inform", "DER"]))
            row[name] = "reads" if ok else "refuses"
        written[path.name] = row
    (HERE / "work" / "readers-written.json").write_text(json.dumps(written, indent=1))
    print(f"{len(written)} ordinary ways to write a certificate, each read by OpenSSL and LibreSSL")
