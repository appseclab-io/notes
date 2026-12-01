import json, sys, urllib.request
out = sys.argv[1]
def post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type":"application/json","User-Agent":"sbom-probe/0.1"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)
res = {}
# 1. The purls cdxgen wrote for Pillow 13.0.0's bundled libraries, as a purl-matching scanner would send them
purls = ["pkg:pypi/freetype@2.14.3","pkg:pypi/libtiff@4.7.2","pkg:pypi/libwebp@1.6.0","pkg:pypi/zlib@2.3.3",
         "pkg:pypi/libimagequant@4.4.1","pkg:pypi/openjpeg@2.5.4","pkg:pypi/harfbuzz@14.5.0","pkg:pypi/libavif@1.4.2"]
r = post("https://api.osv.dev/v1/querybatch", {"queries":[{"package":{"purl":p}} for p in purls]})
res["current"] = {p:[v["id"] for v in (x.get("vulns") or [])] for p,x in zip(purls, r["results"])}
# 2. A known-vulnerable C version under the same purl shape: libwebp 1.3.1 (CVE-2023-4863), libtiff 4.5.0, freetype 2.12.1 (CVE-2025-27363)
old = ["pkg:pypi/libwebp@1.3.1","pkg:pypi/libtiff@4.5.0","pkg:pypi/freetype@2.12.1"]
r = post("https://api.osv.dev/v1/querybatch", {"queries":[{"package":{"purl":p}} for p in old]})
res["old_as_pypi"] = {p:[v["id"] for v in (x.get("vulns") or [])] for p,x in zip(old, r["results"])}
# 3. Any advisory at all for these names in the PyPI ecosystem, any version
names = ["freetype","libtiff","libwebp","zlib","libimagequant","openjpeg","harfbuzz","libavif","pybind11"]
r = post("https://api.osv.dev/v1/querybatch", {"queries":[{"package":{"name":n,"ecosystem":"PyPI"}} for n in names]})
res["pypi_any_version"] = {n:[v["id"] for v in (x.get("vulns") or [])] for n,x in zip(names, r["results"])}
# 4. The same C library under an ecosystem that tracks it, for contrast: CVE-2023-4863 record
v = urllib.request.urlopen(urllib.request.Request("https://api.osv.dev/v1/vulns/CVE-2023-4863", headers={"User-Agent":"sbom-probe/0.1"}), timeout=60)
d = json.load(v)
res["CVE-2023-4863_affected_ecosystems"] = sorted({(a.get("package") or {}).get("ecosystem","(none)")+":"+(a.get("package") or {}).get("name","") for a in d.get("affected",[])})[:40]
res["CVE-2023-4863_aliases"] = d.get("aliases"); res["CVE-2023-4863_related"]= d.get("related")
# 5. Where OSV does put that CVE in the PyPI ecosystem: on Pillow itself, which bundled the vulnerable libwebp
r = post("https://api.osv.dev/v1/query", {"package": {"purl": "pkg:pypi/pillow@10.0.0"}})
res["pkg:pypi/pillow@10.0.0_with_CVE-2023-4863"] = sorted(v["id"] for v in r.get("vulns", []) if "CVE-2023-4863" in (v.get("aliases") or []))
json.dump(res, open(out,"w"), indent=1)
print(json.dumps(res, indent=1))
