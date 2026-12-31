#!/usr/bin/env python3
"""Reads out/ against work/manifest.json and prints every table.
  python3 -I score.py  (from the lab folder)

An entry belongs to a case when one of its strings (name, bom-ref, location,
property value, file) names the case's file: the ids (k001, s093, n101) are
unique and say nothing about what is inside. Verdicts for a CBOM entry set:
  private    a related-crypto-material entry of type private-key
  secret     type secret-key or shared-secret (the schema's two words for a symmetric secret)
  key        type key, unknown or other
  credential type credential (CBOMkit 3's word for what its secret rules match)
  public     only public-key or certificate entries
  none       nothing
For a secret scanner: found (any finding on the file) or none. On a packed image a
finding can name the image and not the file inside: those are counted apart.
"""
import glob, hashlib, json, os, re, sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
M = json.load(open(os.path.join(HERE, "work", "manifest.json")))
CASES = M["cases"]
BY_ID = {c["id"]: c for c in CASES}
IDRE = re.compile(r"(?<![A-Za-z0-9])([kns]\d{3})(?![0-9])")


def strings(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k != "value" or "name" in o:  # a key's base64 is not read for an id; a property's value is
                yield from strings(v)
    elif isinstance(o, list):
        for v in o:
            yield from strings(v)
    elif isinstance(o, str):
        yield o


def ids_in(o):
    return {m for s in strings(o) for m in IDRE.findall(s) if m in BY_ID}


def cbom_entries(path):
    """case id -> list of (assetType, material type, algorithm name or ref)"""
    try:
        bom = json.load(open(path))
    except Exception:
        return None
    comps = []
    stack = list(bom.get("components") or [])
    while stack:
        c = stack.pop()
        comps.append(c)
        stack.extend(c.get("components") or [])
    refs = {c.get("bom-ref"): c for c in comps}
    out = defaultdict(list)
    unplaced = Counter()
    for c in comps:
        cp = c.get("cryptoProperties")
        if not cp:
            continue
        at = cp.get("assetType")
        rm = cp.get("relatedCryptoMaterialProperties") or {}
        alg = rm.get("algorithmRef") or (cp.get("certificateProperties") or {}).get("subjectPublicKeyRef")
        algname = (refs.get(alg) or {}).get("name") if alg else None
        row = (at, rm.get("type") or ("certificate" if at == "certificate" else at), algname or c.get("name"), rm.get("format"), rm.get("size"), cp.get("oid"), (c.get("description") or "")[:60])
        ids = ids_in(c)
        for i in ids:
            out[i].append(row)
        if not ids and at != "algorithm":
            unplaced[f"{row[1]} {row[2]}" if at != "certificate" else row[1]] += 1
    return out, unplaced


def verdict(rows):
    types = {r[1] for r in rows}
    if "private-key" in types:
        return "private"
    if types & {"secret-key", "shared-secret"}:
        return "secret"
    if types & {"key", "unknown", "other"}:
        return "key"
    if "credential" in types:
        return "credential"
    if types & {"public-key", "certificate"}:
        return "public"
    return "none"


def texts_of_case(c):
    """SHA-256, white space removed, of every PEM block and every config value in the case's file."""
    data = open(os.path.join(HERE, "work", "rootfs", c["path"]), "rb").read()
    hs = set()
    for m in re.finditer(rb"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", data, re.S):
        hs.add(hashlib.sha256(re.sub(rb"\s+", b"", m.group(0))).hexdigest())
    for m in re.finditer(rb"^(?:device_key|secret_key|boot_nonce)=(\S+)$", data, re.M):
        hs.add(hashlib.sha256(m.group(1)).hexdigest())
    return hs


TEXT = defaultdict(set)
for _c in CASES:
    for _h in texts_of_case(_c):
        TEXT[_h].add(_c["id"])


_shared = {h: ids for h, ids in TEXT.items() if len(ids) > 1}
if _shared:
    sys.exit(f"a text belongs to more than one case: {sorted(map(sorted, _shared.values()))}")


def secret_rows(path):
    out = defaultdict(list)
    unplaced = 0
    if not os.path.exists(path):
        return None
    for line in open(path):
        r = json.loads(line)
        ids = ids_in(r.get("file") or "") or TEXT.get(r.get("norm_sha256"), set())
        for i in ids:
            out[i].append(r.get("detector") or r.get("rule"))
        if not ids:
            unplaced += 1
    return out, unplaced


GROUPS = [  # (label, filter)
    ("private, PEM PKCS#8", lambda c: c["kind"] == "private" and c["form"] == "pem-pkcs8"),
    ("private, PEM traditional", lambda c: c["kind"] == "private" and c["form"] == "pem-traditional"),
    ("private, PEM PKCS#8 encrypted", lambda c: c["kind"] == "private" and c["form"] == "pem-pkcs8-encrypted"),
    ("private, PEM key + cert in one file", lambda c: c["kind"] == "private" and c["form"] == "pem-key-and-cert"),
    ("private, DER PKCS#8", lambda c: c["kind"] == "private" and c["form"] == "der-pkcs8"),
    ("private, DER traditional", lambda c: c["kind"] == "private" and c["form"] == "der-traditional"),
    ("private, raw bytes after a DER cert", lambda c: c["kind"] == "private" and c["form"] == "raw-beside-cert"),
    ("private, inside a blob (PEM)", lambda c: c["form"] == "blob-pem"),
    ("private, inside a blob (DER)", lambda c: c["form"] == "blob-der"),
    ("private, inside a blob (raw after cert)", lambda c: c["kind"] == "private" and c["form"] == "blob-raw"),
    ("private, in an ELF (PEM)", lambda c: c["form"] == "elf-pem"),
    ("private, in an ELF (DER)", lambda c: c["form"] == "elf-der"),
    ("shared, raw in a blob", lambda c: c["kind"] == "shared" and c["form"] == "blob-raw"),
    ("shared, hex in a config", lambda c: c["kind"] == "shared" and c["form"] == "config-hex"),
    ("shared, base64 in a config", lambda c: c["kind"] == "shared" and c["form"] == "config-base64"),
    ("shared, C array in an ELF", lambda c: c["form"] == "elf-array"),
    ("neg: public key", lambda c: c["kind"] == "public"),
    ("neg: certificate", lambda c: c["kind"] == "certificate"),
    ("neg: CSR", lambda c: c["kind"] == "csr"),
    ("neg: random / nonce / plain ELF", lambda c: c["kind"] == "random"),
    ("neg: private-key label on random bytes", lambda c: c["kind"] == "decoy"),
]

TARGETS = ["rootfs"] + sorted(M["images"], key=lambda n: (not n.startswith("rootfs"), n))


def in_target(c, t):
    """The etc-* images hold the tree's etc/ only."""
    return t.startswith("rootfs") or c["path"].startswith("etc/")
# cdxgen -t os is scanned but not read: it inventories the system it runs on (the
# AlmaLinux of its image), not the folder; see results.txt for its two entries.
CBOM_SCANS = ["cdxgen-universal", "cdxgen-rootfs", "theia", "cbomkit3", "cdxgen-old-universal", "cdxgen-old-rootfs", "theia-old"]
SECRET_SCANS = ["trufflehog", "gitleaks-d0", "gitleaks-d8"]
OUT = os.path.join(HERE, "out")
verdicts = {}

print(f"{len(CASES)} cases: " + ", ".join(f"{k} {v}" for k, v in sorted(Counter(c['kind'] for c in CASES).items())))
for t in TARGETS:
    print(f"\n== Target: {t}")
    res = {}
    for s in CBOM_SCANS:
        r = cbom_entries(os.path.join(OUT, f"{s}-{t}.json"))
        res[s] = r
    for s in SECRET_SCANS:
        res[s] = secret_rows(os.path.join(OUT, f"{s}-{t}.jsonl"))
    cols = CBOM_SCANS + SECRET_SCANS
    print("| Group | n | " + " | ".join(cols) + " |")
    print("| --- | --- |" + " --- |" * len(cols))
    for label, f in GROUPS:
        cs = [c for c in CASES if f(c) and in_target(c, t)]
        if not cs:
            continue
        cells = []
        for s in cols:
            r = res[s]
            if r is None:
                cells.append("no output"); continue
            if s in CBOM_SCANS:
                cnt = Counter(verdict(r[0].get(c["id"], [])) for c in cs)
                for c in cs:
                    verdicts[(c["id"], s, t)] = verdict(r[0].get(c["id"], []))
            else:
                cnt = Counter("found" if r[0].get(c["id"]) else "none" for c in cs)
                for c in cs:
                    verdicts[(c["id"], s, t)] = "found" if r[0].get(c["id"]) else "none"
            cells.append(", ".join(f"{k} {v}" for k, v in sorted(cnt.items())))
        print(f"| {label} | {len(cs)} | " + " | ".join(cells) + " |")
    un = []
    for s in cols:
        r = res[s]
        if r is None:
            continue
        u = r[1]
        if (sum(u.values()) if isinstance(u, Counter) else u):
            un.append(f"{s}: {dict(u) if isinstance(u, Counter) else u}")
    print("Entries that name no case file: " + ("; ".join(un) if un else "none"))

# Placement, for the loose private keys on the unpacked tree.
print("\n== Private keys on the unpacked tree, by folder: loose files, and in lib/firmware also the 12 blobs")
for place in ("std", "srv", "fw"):
    cs = [c for c in CASES if c["kind"] == "private" and c["note"] == place]
    row = []
    for s in ("cdxgen-universal", "cdxgen-rootfs", "theia", "cbomkit3", "cdxgen-old-universal", "cdxgen-old-rootfs", "theia-old"):
        row.append(f"{s}: " + ", ".join(f"{k} {v}" for k, v in sorted(Counter(verdicts.get((c['id'], s, 'rootfs')) for c in cs).items())))
    print(f"{place} ({cs[0]['path'].rsplit('/',1)[0]}, {len(cs)}): " + " | ".join(row))

# Algorithm: for entries marked private-key, does the CBOM name the key's algorithm?
_b = json.load(open(os.path.join(OUT, "cdxgen-os-rootfs.json")))
print("\n== cdxgen -t os on the tree: every cryptographic entry and where it is from")
for _c in _b.get("components") or []:
    if _c.get("cryptoProperties") or _c.get("type") == "cryptographic-asset" or "KEY" in (_c.get("name") or ""):
        print(f"{_c.get('name')}: {_c.get('description')}")

print("\n== Algorithm named on the private-key entries (unpacked tree)")
for s in ("cdxgen-universal", "cdxgen-rootfs", "theia", "cbomkit3", "cdxgen-old-universal", "cdxgen-old-rootfs", "theia-old"):
    r = cbom_entries(os.path.join(OUT, f"{s}-rootfs.json"))
    if not r:
        continue
    cnt = Counter()
    for c in CASES:
        for row in r[0].get(c["id"], []):
            if row[1] == "private-key":
                name = "(the file name)" if row[2] and IDRE.search(row[2]) else (row[2] or "-")
                cnt[(c["alg"], name, row[3] or "-", row[4] or "-", row[5] or "-", re.sub(r"[0-9a-f]{16,}", "…", row[6]) or "-")] += 1
    for (alg, name, fmt, size, oid, desc), v in sorted(cnt.items()):
        print(f"{s}: key {alg} -> name {name}, format {fmt}, size {size}, oid {oid}, description {desc}: {v}")

with open(os.path.join(HERE, "verdicts.csv"), "w") as f:
    cols = [(s, t) for t in TARGETS for s in CBOM_SCANS + SECRET_SCANS]
    f.write("id,kind,alg,form,path," + ",".join(f"{s}@{t}" for s, t in cols) + "\n")
    for c in CASES:
        f.write(",".join([c["id"], c["kind"], c["alg"], c["form"], c["path"]] +
                         [verdicts.get((c["id"], s, t), "") for s, t in cols]) + "\n")

# What each scanner says it read, from its log: the cause of a "none" is often here.
print("\n== What the scanners say they read (work/scan/*.log)")
LOG = os.path.join(HERE, "work", "scan")
for t in TARGETS:
    parts = []
    for th in ("theia", "theia-old"):
        tl = open(os.path.join(LOG, f"{th}-{t}.log")).read()
        parts.append(f"{th} skipped as too large: {len(set(re.findall(r'Skipping large file: ([^ ]+)', tl)))} file(s)")
        parts.append(f"{th}: {len(re.findall(r'could not parse its key material', tl))} PEM key(s) it could not parse")
    for d in ("d0", "d8"):
        m = re.search(r"scanned ~(\d+) bytes", open(os.path.join(LOG, f"gitleaks-{d}-{t}.log")).read())
        parts.append(f"gitleaks {d}: {m.group(1) if m else '?'} bytes")
    m = re.findall(r'"bytes":(\d+)', open(os.path.join(LOG, f"trufflehog-{t}.log")).read())
    parts.append(f"trufflehog: {m[-1] if m else '?'} bytes")
    print(f"{t}: " + "; ".join(parts))

# The first scans' versions against the current ones, case by case and target by target.
print("\n== Versions of 13 December against the current releases: verdicts that differ")
PAIRS = {"cdxgen-old-universal": "cdxgen-universal", "cdxgen-old-rootfs": "cdxgen-rootfs", "theia-old": "theia"}
diff = Counter()
for (cid, s_, t), v in verdicts.items():
    if s_ in PAIRS:
        m = verdicts[(cid, PAIRS[s_], t)]
        if m != v:
            c = BY_ID[cid]
            diff[(PAIRS[s_], t, c["kind"], c["form"], v, m)] += 1
for k, v in sorted(diff.items()):
    print(f"{k[0]} on {k[1]}: {k[2]} {k[3]}: before {k[4]}, now {k[5]}: {v}")
print(f"{sum(diff.values())} verdicts differ")

# The one trace of the bytes after a certificate: cdxgen's hash of the file against the certificate's fingerprint.
print("\n== DER certificates in cdxgen's CBOM (unpacked tree): SHA-256 of the file against the certificate's fingerprint")
for mode in ("universal", "rootfs"):
    cnt = Counter()
    for c in json.load(open(os.path.join(OUT, f"cdxgen-{mode}-rootfs.json")))["components"]:
        cp = (c.get("cryptoProperties") or {}).get("certificateProperties")
        if cp:
            h = {x["content"] for x in c.get("hashes") or [] if x["alg"] == "SHA-256"}
            for i in ids_in(c):
                if BY_ID[i]["form"] in ("raw-beside-cert", "cert-der"):
                    cnt[(BY_ID[i]["form"], "no file hash" if not h else "equal" if cp["fingerprint"]["content"] in h else "different")] += 1
    print(f"-t {mode}: " + ", ".join(f"{f} {r}: {v}" for (f, r), v in sorted(cnt.items())))

# The number the note's title gives: private keys no current CBOM scanner records as a private key.
print("\n== Private keys no CBOM scanner records as private-key (unpacked tree)")
for label, scans in (("note 029 (cdxgen 13.12.0, theia 1.3.0)", ["cdxgen-universal", "cdxgen-rootfs", "theia"]), ("cdxgen 13.12.0 alone", ["cdxgen-universal", "cdxgen-rootfs"]), ("CBOMkit 3.0.0 alone", ["cbomkit3"]), ("cdxgen 13.12.0 and CBOMkit 3.0.0", ["cdxgen-universal", "cdxgen-rootfs", "cbomkit3"]), ("all three", ["cdxgen-universal", "cdxgen-rootfs", "theia", "cbomkit3"]), ("before", list(PAIRS))):
    miss = Counter(c["form"] for c in CASES if c["kind"] == "private" and not any(verdicts[(c["id"], s, "rootfs")] == "private" for s in scans))
    print(f"{label}: {sum(miss.values())} of {sum(c['kind'] == 'private' for c in CASES)}: " + ", ".join(f"{k} {v}" for k, v in sorted(miss.items())))

r = cbom_entries(os.path.join(OUT, "cbomkit3-low-rootfs.json"))
print("\n== CBOMkit 3.0.0 with --confidence=low (unpacked tree): verdicts that differ from its default")
dl = Counter()
for c in CASES:
    v, w = verdicts[(c["id"], "cbomkit3", "rootfs")], verdict(r[0].get(c["id"], []))
    if v != w:
        dl[(c["kind"], c["form"], v, w)] += 1
for k, v in sorted(dl.items()):
    print(f"{k[0]} {k[1]}: default {k[2]}, low {k[3]}: {v}")

print("\n== CBOMkit 3.0.0 against CBOMkit-theia 1.3.0: verdicts that differ")
d3 = Counter()
for (cid, s_, t), v in verdicts.items():
    if s_ == "theia" and verdicts[(cid, "cbomkit3", t)] != v:
        d3[(t, BY_ID[cid]["kind"], BY_ID[cid]["form"], v, verdicts[(cid, "cbomkit3", t)])] += 1
for k, v in sorted(d3.items()):
    print(f"{k[0]}: {k[1]} {k[2]}: theia {k[3]}, cbomkit3 {k[4]}: {v}")
