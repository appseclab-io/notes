import collections, importlib.util, pathlib, sys
lab = pathlib.Path(sys.argv[1]).resolve()
spec = importlib.util.spec_from_file_location("rg", lab / "read-grid.py")
rg = importlib.util.module_from_spec(spec); spec.loader.exec_module(rg)
sets = ["release", "noplugin", "fixed", "fixedold", "fixednoplugin"]
found = rg.extras(sets)
files = sorted(p.relative_to(lab / "extra").as_posix() for p in (lab / "extra").rglob("*") if p.is_file())
def said(s, p): return ", ".join(sorted(set(found[s].get(p, [])))) or "nothing"
for s in sets:
    print(f"== {s}")
    kinds = collections.Counter((p.rsplit("/", 1)[1], said(s, p)) for p in files if p.startswith("more/"))
    for (name, what), n in sorted(kinds.items()):
        print(f"  more/*/{name:<22} {n:>2} of 16: {what[:150]}")
    for p in files:
        if not p.startswith("more/"):
            w = said(s, p)
            if p.startswith("written/"):
                stem = p.split("/")[1].split(".")[0]
                w = "listed" if f"certificate 'lab 020 {stem}'" in found[s].get(p, []) else "NOT LISTED: " + w
            print(f"  {p:<40} {w[:170]}")
