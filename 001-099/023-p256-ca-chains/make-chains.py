"""Lab 023: builds the certificate chains of the grid and writes them as files.

Every chain ends in a self-signed root. Keys are made for the run and only the leaf key
of each chain reaches the disk, inside the PKCS#12 keystore (password "changeit", a
test value). Writes:

  repos/<naming>/<format>/...   the files the tools scan
  work/manifest.json            what each file is, for read-results.py (never scanned)

naming: "named" (directory and CN say the algorithm) and "neutral" (random names and
CNs, so that nothing but the bytes says what is inside).
format: pem (one cert per .crt), der (one cert per .cer), bundle (fullchain.pem with
leaf + intermediates, as a server sends it, and ca.pem with the CAs), p12 (keystore.p12
with the leaf key and the whole chain).
"""
import datetime, hashlib, json, os, random, shutil, sys
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12

HERE = os.path.dirname(os.path.abspath(__file__))
ALGS = ["P256", "P384", "R2048", "R3072"]
NOW = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
RNG = random.Random(int(os.environ.get("LAB023_NAMES_SEED", "20261210")))


def newkey(alg):
    if alg == "P256":
        return ec.generate_private_key(ec.SECP256R1())
    if alg == "P384":
        return ec.generate_private_key(ec.SECP384R1())
    return rsa.generate_private_key(65537, int(alg[1:]))


def default_hash(issuer_alg):
    return hashes.SHA384() if issuer_alg == "P384" else hashes.SHA256()


class Node:
    """One certificate: a key, a subject, and the issuer node that signs it."""
    def __init__(self, role, alg, cn, key=None):
        self.role, self.alg, self.cn = role, alg, cn
        self.key = key or newkey(alg)
        self.cert = None


def sign(node, issuer, is_ca, path_len=None, h=None):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, node.cn),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AppSecLab test")])
    iss = name if issuer is node else issuer.cert.subject
    ikey = issuer.key
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(iss)
         .public_key(node.key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(NOW).not_valid_after(NOW + datetime.timedelta(days=3650 if is_ca else 397))
         .add_extension(x509.BasicConstraints(ca=is_ca, path_length=path_len), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(node.key.public_key()), critical=False))
    if issuer is not node:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ikey.public_key()), critical=False)
    if is_ca:
        b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    else:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(node.cn)]), critical=False)
        b = b.add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    alg = h or default_hash(issuer.alg)
    if isinstance(ikey, rsa.RSAPrivateKey):
        return b.sign(ikey, alg)
    return b.sign(ikey, alg)


def cn(role, alg, case, neutral):
    if neutral:
        return ("www-%04x.example" if role == "leaf" else "CA %06x") % RNG.getrandbits(16 if role == "leaf" else 24)
    if role == "leaf":
        return f"{case}-leaf-{alg.lower()}.example"
    return f"{case} {role} {alg}"


def build(case, spec, neutral):
    """spec: list of algs from leaf to root, e.g. ["P256", "R3072", "P384"].
    Returns a list of paths; each path is a list of certificate dicts, leaf first."""
    roles = ["leaf"] + [f"int{i}" for i in range(len(spec) - 2, 0, -1)] + ["root"]
    nodes = [Node(r, a, cn(r, a, case, neutral)) for r, a in zip(roles, spec)]
    root = nodes[-1]
    root.cert = sign(root, root, True)
    for i in range(len(nodes) - 2, -1, -1):
        nodes[i].cert = sign(nodes[i], nodes[i + 1], i > 0)
    return [nodes], nodes[0].key


def build_cross(case, neutral, int_alg, leaf_alg, roots):
    """One intermediate key and subject, issued twice: once by each root."""
    rs = [Node("root", a, cn("root", a, case + f"-r{i}", neutral)) for i, a in enumerate(roots)]
    for r in rs:
        r.cert = sign(r, r, True)
    paths = []
    ikey = newkey(int_alg)
    icn = cn("int1", int_alg, case, neutral)
    leaf = Node("leaf", leaf_alg, cn("leaf", leaf_alg, case, neutral))
    first = None
    for r in rs:
        it = Node("int1", int_alg, icn, key=ikey)
        it.cert = sign(it, r, True)
        if first is None:
            first = it
            leaf.cert = sign(leaf, it, False)
        paths.append([leaf, it, r])
    return paths, leaf.key


def build_hash(case, neutral, int_alg, h):
    """leaf P256 <- int (int_alg, signs the leaf with hash h) <- root R3072."""
    root = Node("root", "R3072", cn("root", "R3072", case, neutral)); root.cert = sign(root, root, True)
    it = Node("int1", int_alg, cn("int1", int_alg, case, neutral)); it.cert = sign(it, root, True)
    leaf = Node("leaf", "P256", cn("leaf", "P256", case, neutral)); leaf.cert = sign(leaf, it, False, h=h)
    return [[leaf, it, root]], leaf.key


def cases():
    out = []
    n = 0
    def add(kind, **kw):
        nonlocal n
        n += 1
        out.append(dict(case=f"c{n:03d}", kind=kind, **kw))
    for l in ALGS:
        for r in ALGS:
            add("len2", spec=[l, r])
    for l in ALGS:
        for i in ALGS:
            for r in ALGS:
                add("len3", spec=[l, i, r])
    for spec in (["P256", "P384", "P384", "P384"], ["P256", "P256", "P384", "P384"], ["P256", "P384", "P256", "P384"],
                 ["P256", "P384", "P384", "P256"], ["P384", "R3072", "R3072", "R3072"], ["R2048", "R3072", "P256", "R3072"],
                 ["P256", "R3072", "R3072", "P256"], ["R2048", "P384", "P384", "R3072"]):
        add("len4", spec=spec)
    add("cross", int_alg="P384", leaf_alg="P384", roots=["P256", "R3072"])
    add("cross", int_alg="P384", leaf_alg="P256", roots=["R3072", "P256"])
    add("cross", int_alg="P256", leaf_alg="P384", roots=["P384", "R3072"])
    add("cross", int_alg="R3072", leaf_alg="P256", roots=["P384", "R2048"])
    add("hash", int_alg="P384", h="SHA256")
    add("hash", int_alg="P256", h="SHA384")
    return out


def der(c):
    return c.cert.public_bytes(serialization.Encoding.DER)


def pem(c):
    return c.cert.public_bytes(serialization.Encoding.PEM)


def write(naming, case, paths, leafkey, manifest):
    neutral = naming == "neutral"
    base = {f: os.path.join(HERE, "repos", naming, f) for f in ("pem", "der", "bundle", "p12")}
    d = (f"{RNG.getrandbits(32):08x}" if neutral else case["case"])
    seen = {}
    for p in paths:
        for node in p:
            fp = hashlib.sha256(der(node)).hexdigest()
            if fp in seen:
                continue
            fname = (f"{RNG.getrandbits(32):08x}" if neutral else f"{node.role}-{node.alg.lower()}")
            if fname in seen.values():
                fname += f"-{len(seen)}"
            seen[fp] = fname
    for fmt, b in base.items():
        os.makedirs(os.path.join(b, d), exist_ok=True)
    files = {}
    for p in paths:
        for node in p:
            fp = hashlib.sha256(der(node)).hexdigest()
            if fp in files:
                continue
            fn = seen[fp]
            open(os.path.join(base["pem"], d, fn + ".crt"), "wb").write(pem(node))
            open(os.path.join(base["der"], d, fn + ".cer"), "wb").write(der(node))
            files[fp] = dict(role=node.role, alg=node.alg, subject=node.cert.subject.rfc4514_string(),
                             issuer=node.cert.issuer.rfc4514_string(),
                             files={"pem": f"{d}/{fn}.crt", "der": f"{d}/{fn}.cer"})
    first = paths[0]
    open(os.path.join(base["bundle"], d, "fullchain.pem"), "wb").write(b"".join(pem(x) for x in first[:-1]))
    cas = []
    for p in paths:
        for x in p[1:]:
            if pem(x) not in cas:
                cas.append(pem(x))
    open(os.path.join(base["bundle"], d, "ca.pem"), "wb").write(b"".join(cas))
    others = []
    for p in paths:
        for x in p[1:]:
            if x.cert not in others:
                others.append(x.cert)
    blob = pkcs12.serialize_key_and_certificates(b"server", leafkey, first[0].cert, others,
                                                 serialization.BestAvailableEncryption(b"changeit"))
    open(os.path.join(base["p12"], d, "keystore.p12"), "wb").write(blob)
    for fp, f in files.items():
        f["files"].update({"bundle": f"{d}/fullchain.pem" if any(hashlib.sha256(der(x)).hexdigest() == fp for x in first[:-1]) else f"{d}/ca.pem",
                           "p12": f"{d}/keystore.p12"})
    manifest[naming].append(dict(case=case, dir=d, certs=files,
                                 paths=[[hashlib.sha256(der(x)).hexdigest() for x in p] for p in paths]))


def main():
    shutil.rmtree(os.path.join(HERE, "repos"), ignore_errors=True)
    os.makedirs(os.path.join(HERE, "work"), exist_ok=True)
    manifest = {"named": [], "neutral": []}
    for naming in ("named", "neutral"):
        for c in cases():
            nt = naming == "neutral"
            if c["kind"] in ("len2", "len3", "len4"):
                paths, lk = build(c["case"], c["spec"], nt)
            elif c["kind"] == "cross":
                paths, lk = build_cross(c["case"], nt, c["int_alg"], c["leaf_alg"], c["roots"])
            else:
                paths, lk = build_hash(c["case"], nt, c["int_alg"], getattr(hashes, c["h"])())
            write(naming, c, paths, lk, manifest)
    json.dump(manifest, open(os.path.join(HERE, "work", "manifest.json"), "w"), indent=1)
    print(f"{len(manifest['named'])} cases, {sum(len(m['certs']) for m in manifest['named'])} certificates per naming")


if __name__ == "__main__":
    main()
