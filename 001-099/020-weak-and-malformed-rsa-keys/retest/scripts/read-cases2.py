import json, pathlib, re, sys
out = pathlib.Path(sys.argv[1]); cases_dir = pathlib.Path(sys.argv[2]); sets = sys.argv[3:]
NAMES = {"release": "13.9.0", "fixed": "master + plugin main", "fixedold": "master + plugin 4.4.0", "fixednoplugin": "master, no plugin"}
def prop(c, n): return next((p["value"] for p in c.get("properties", []) if p["name"] == n), None)
for case in sorted(p.name for p in cases_dir.iterdir()):
    files = sorted(p.name for p in (cases_dir / case).iterdir())
    print(f"\n{case} ({', '.join(files)})")
    for s in sets:
        p = out / f"cbom-{s}-{case}.json"
        if not p.exists():
            print(f"  {NAMES[s]:<22} NO CBOM"); continue
        bom = json.loads(p.read_text())
        items = []
        for c in bom.get("components", []):
            cp = c.get("cryptoProperties", {}); at = cp.get("assetType")
            rcm = cp.get("relatedCryptoMaterialProperties", {})
            if at == "certificate":
                tags = [x for x in (prop(c, "cdx:crypto:parseIssues"),) if x]
                if prop(c, "cdx:crypto:certificateReadable") == "false": tags.insert(0, "certificateReadable=false")
                alg = prop(c, "cdx:crypto:algorithm")
                if alg is not None and alg not in ("RSA",): tags.append(f"algorithm={alg}")
                items.append(f"cert {c['name']}" + (f" [{'; '.join(tags)}]" if tags else ""))
            elif rcm.get("type") == "other":
                items.append("keystore" + (" [keystoreReadable=false]" if prop(c, "cdx:crypto:keystoreReadable") == "false" else ""))
            elif rcm.get("type") == "public-key" and not any("certificate" == prop(c, "cdx:crypto:sourceType") for _ in [0]):
                tags = [x for x in (prop(c, "cdx:crypto:parseIssues"),) if x]
                items.append(f"pubkey {c['name']}" + (f" [{'; '.join(tags)}]" if tags else ""))
        log = (out / f"log-{s}-{case}.txt").read_text(errors="replace")
        named = [l.strip() for l in log.splitlines() if any(f in l for f in files) and re.search(r"(?i)warn|unread|could not|fail|error|skip|malformed", l)]
        print(f"  {NAMES[s]:<22} {', '.join(sorted(items)) or 'nothing'}")
        for l in named[:3]:
            print(f"  {'':<22}   log: {l[:200]}")
