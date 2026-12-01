import json, sys, urllib.request, urllib.error, urllib.parse, re, time
out = sys.argv[1]
# name, version exactly as cdxgen wrote them in pkg:pypi purls (decoded)
comps = [("fribidi-shim","1.x"),("pythoncapi-compat",None),("raqm","0.11.0"),("freetype","2.14.3"),
 ("fribidi","1.0.17"),("harfbuzz","14.5.0"),("libavif","1.4.2"),("libimagequant","4.4.1"),
 ("libjpeg / libjpeg-turbo","3.2.0"),("libtiff","4.7.2"),("libwebp","1.6.0"),("libxcb","1.17.0"),
 ("little cms 2","2.19.1"),("openjpeg","2.5.4"),("pybind11",None),("zlib","2.3.3")]
def get(url):
    req = urllib.request.Request(url, headers={"User-Agent":"sbom-probe/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, None
rows = []
for name, ver in comps:
    row = {"name": name, "version": ver}
    q = urllib.parse.quote(name, safe="")
    st, body = get(f"https://pypi.org/pypi/{q}/json")
    row["project"] = st
    if body:
        info = body["info"]
        row["pypi_name"] = info.get("name"); row["summary"] = (info.get("summary") or "")[:90]
        row["latest"] = info.get("version"); row["has_version"] = (ver in body.get("releases", {})) if ver else None
        row["home"] = info.get("home_page") or (info.get("project_urls") or {}).get("Homepage")
        rels = sorted(body.get("releases", {}).keys())
        row["n_releases"] = len(rels)
    st2, body2 = get(f"https://pypi.org/pypi/django-{q}/json")
    row["django_project"] = st2
    if body2:
        row["django_name"] = body2["info"].get("name"); row["django_summary"] = (body2["info"].get("summary") or "")[:90]
    rows.append(row); time.sleep(0.3)
json.dump(rows, open(out, "w"), indent=1)
for r in rows: print(r)
