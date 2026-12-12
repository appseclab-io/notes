"""Lab 023, stress test: the cases where a CBOM could look right on the grid and still
mislead. All names are neutral (random file names, random CNs). Writes repos/stress/<s>/
and work/stress.json.

  noroot    leaf + intermediate only, as a server's fullchain.pem: the root is not in the
            repository (it is in the browser's store). The 64 three-level chains, plus four.
  rollover  two CAs with the same name and different keys (P-256 and P-384), as in a
            key rollover; leaves from each. Name matching cannot tell them apart.
  noaki     the 64 three-level chains without SKI and AKI extensions.
  samename  two roots with the same name and no SKI/AKI; three pairs of different key
            types and three of the same type and curve, where only verifying the
            signature tells which root signed each leaf.
  noroot also has four chains whose P-384 root signs with SHA-256.
  container eight chains, each in other containers: PKCS#7 (.p7b), PKCS#12 without a
            password, a JKS truststore (keytool, password changeit), DER saved as .pem,
            PEM saved as .txt, a file without extension, and PEM inside a Java source.
"""
import hashlib, importlib.util, json, os, shutil, subprocess, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("mc", os.path.join(HERE, "make-chains.py"))
mc = importlib.util.module_from_spec(spec); spec.loader.exec_module(mc)
OUT = os.path.join(HERE, "repos", "stress")
KEYTOOL = shutil.which("keytool")


def rnd():
    return f"{mc.RNG.getrandbits(32):08x}"


def fp(node):
    return hashlib.sha256(mc.der(node)).hexdigest()


def put(s, rel, data):
    p = os.path.join(OUT, s, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "wb").write(data)
    return rel


def no_kid_sign(node, issuer, is_ca):
    """Like mc.sign, without SKI and AKI."""
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, node.cn),
                      x509.NameAttribute(x509.oid.NameOID.ORGANIZATION_NAME, "AppSecLab test")])
    b = (x509.CertificateBuilder().subject_name(name)
         .issuer_name(name if issuer is node else issuer.cert.subject)
         .public_key(node.key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(mc.NOW).not_valid_after(mc.NOW + mc.datetime.timedelta(days=3650 if is_ca else 397))
         .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True))
    if not is_ca:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(node.cn)]), critical=False)
    return b.sign(issuer.key, mc.default_hash(issuer.alg))


def chain3(spec_algs, kid=True):
    nodes = [mc.Node(r, a, mc.cn(r, a, "", True)) for r, a in zip(["leaf", "int1", "root"], spec_algs)]
    s = mc.sign if kid else (lambda n, i, ca: no_kid_sign(n, i, ca))
    nodes[2].cert = s(nodes[2], nodes[2], True)
    nodes[1].cert = s(nodes[1], nodes[2], True)
    nodes[0].cert = s(nodes[0], nodes[1], False)
    return nodes


def entry(nodes, files, paths=None):
    return dict(certs={fp(n): dict(alg=n.alg, role=n.role, subject=n.cert.subject.rfc4514_string(),
                                   issuer=n.cert.issuer.rfc4514_string(),
                                   spki=hashlib.sha256(n.cert.public_key().public_bytes(
                                       serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest(),
                                   der=mc.der(n).hex()) for n in nodes},
                paths=paths or [[fp(n) for n in nodes]], files=files)


def main():
    shutil.rmtree(OUT, ignore_errors=True)
    man = {"noroot": [], "rollover": [], "noaki": [], "samename": [], "container": []}
    combos = [(l, i, r) for l in mc.ALGS for i in mc.ALGS for r in mc.ALGS]
    for c in combos:
        n = chain3(c)
        d = rnd()
        f = put("noroot", f"{d}/{rnd()}.pem", mc.pem(n[0]) + mc.pem(n[1]))
        man["noroot"].append(entry(n, [f]))
        n = chain3(c, kid=False)
        d = rnd()
        fs = [put("noaki", f"{d}/{rnd()}.crt", mc.pem(x)) for x in n]
        man["noaki"].append(entry(n, fs))
    # rollover: same DN, old key P-256, new key P-384; and the reverse
    for old, new in (("P256", "P384"), ("P384", "P256"), ("P256", "R3072")):
        name = mc.cn("root", old, "", True)
        ro = mc.Node("root", old, name); ro.cert = mc.sign(ro, ro, True)
        rn = mc.Node("root", new, name); rn.cert = mc.sign(rn, rn, True)
        d = rnd()
        for r in (ro, rn):
            lf = mc.Node("leaf", "P384", mc.cn("leaf", "P384", "", True)); lf.cert = mc.sign(lf, r, False)
            fs = [put("rollover", f"{d}/{rnd()}.crt", mc.pem(x)) for x in (lf, r)]
            man["rollover"].append(entry([lf, r], fs))
    # samename: two roots with the same DN and no key identifiers; a leaf from each
    for a, b in (("P256", "P384"), ("P256", "R3072"), ("P384", "R2048"), ("P384", "P384"), ("P256", "P256"), ("R3072", "R3072")):
        name = mc.cn("root", a, "", True)
        ra = mc.Node("root", a, name); ra.cert = no_kid_sign(ra, ra, True)
        rb = mc.Node("root", b, name); rb.cert = no_kid_sign(rb, rb, True)
        d = rnd()
        for r in (ra, rb):
            lf = mc.Node("leaf", "P384", mc.cn("leaf", "P384", "", True)); lf.cert = no_kid_sign(lf, r, False)
            fs = [put("samename", f"{d}/{rnd()}.crt", mc.pem(x)) for x in (lf, r)]
            man["samename"].append(entry([lf, r], fs))
    # noroot with a P-384 root that signs with SHA-256 (the hash does not follow the curve)
    for i in mc.ALGS:
        root = mc.Node("root", "P384", mc.cn("root", "P384", "", True)); root.cert = mc.sign(root, root, True)
        it = mc.Node("int1", i, mc.cn("int1", i, "", True)); it.cert = mc.sign(it, root, True, h=hashes.SHA256())
        lf = mc.Node("leaf", "P256", mc.cn("leaf", "P256", "", True)); lf.cert = mc.sign(lf, it, False)
        f = put("noroot", f"{rnd()}/{rnd()}.pem", mc.pem(lf) + mc.pem(it))
        man["noroot"].append(entry([lf, it, root], [f]))
    # containers
    picks = [("P256", "P256", "R3072"), ("P256", "P384", "P384"), ("R2048", "R3072", "P256"), ("P384", "R3072", "R3072"),
             ("P384", "P384", "P256"), ("R3072", "R2048", "R2048"), ("P256", "R3072", "P384"), ("R2048", "P256", "P384")]
    for c in picks:
        n = chain3(c)
        d = rnd()
        fs = []
        fs.append(put("container", f"{d}/{rnd()}.p7b",
                      pkcs7.serialize_certificates([x.cert for x in n], serialization.Encoding.DER)))
        fs.append(put("container", f"{d}/{rnd()}.p12",
                      pkcs12.serialize_key_and_certificates(None, None, None, [x.cert for x in n[1:]], serialization.NoEncryption())))
        fs.append(put("container", f"{d}/{rnd()}.pem", mc.der(n[1])))          # DER bytes, .pem name
        fs.append(put("container", f"{d}/{rnd()}.txt", mc.pem(n[2])))          # PEM, .txt name
        fs.append(put("container", f"{d}/{rnd()}", mc.pem(n[0])))             # no extension
        java = ("package lab;\npublic final class C" + rnd() + " {\n  static final String CA = \"\"\n"
                + "".join(f"    + \"{line}\\n\"\n" for line in mc.pem(n[1]).decode().splitlines()) + "  ;\n}\n")
        fs.append(put("container", f"{d}/src/C{rnd()}.java", java.encode()))
        if KEYTOOL:
            jks = os.path.join(OUT, "container", d, rnd() + ".jks")
            for k, x in enumerate(n[1:]):
                t = os.path.join(HERE, "work", "tmp.crt"); open(t, "wb").write(mc.pem(x))
                subprocess.run([KEYTOOL, "-importcert", "-noprompt", "-storetype", "JKS", "-keystore", jks,
                                "-storepass", "changeit", "-alias", f"ca{k}", "-file", t], check=True, capture_output=True)
                os.unlink(t)
            fs.append(os.path.relpath(jks, os.path.join(OUT, "container")))
        man["container"].append(entry(n, fs))
    json.dump(man, open(os.path.join(HERE, "work", "stress.json"), "w"), indent=1)
    print({k: len(v) for k, v in man.items()})


if __name__ == "__main__":
    main()
