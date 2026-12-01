"""Writes the cases: one Python distribution per case, each carrying a PEP 770 SBOM with one component.

    python3 -I build.py

Every case is written twice, as a wheel file and as an installed distribution, because cdxgen reads the two by
different code (lib/ecosystems/pep770.js). Each copy sits alone in its own folder, so one scan sees one case.

Case p01 is Pillow 13.0.0 as an installed distribution and as a wheel, carrying the SBOM the Pillow wheel on PyPI
ships (fixtures/pillow-13.0.0.cdx.json, copied byte for byte; Pillow is MIT-CMU licensed). Only that document and
the distribution's METADATA are Pillow's; the rest of the wheel is not.

Also writes oracle.json: for each case and each component, the purl and the CPE the embedded document states, which
is what a faithful copy of the component carries. Only the standard library is used.
"""

import base64
import hashlib
import json
import shutil
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASES = HERE / "cases"
VERSION = "1.0.0"
SITE = Path(".venv/lib/python3.12/site-packages")

ZLIB = {"type": "library", "name": "zlib", "version": "1.3.1"}

# id: (what the case varies, document format, the one component or SPDX package)
CYCLONEDX = {
    "c01": ("library, no purl, no CPE", {**ZLIB, "bom-ref": "zlib"}),
    "c02": ("library, no purl, a CPE", {**ZLIB, "bom-ref": "zlib", "cpe": "cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*"}),
    "c03": ("library, no purl, a bom-ref that is a generic purl (Pillow's shape)", {**ZLIB, "bom-ref": "pkg:generic/zlib@1.3.1"}),
    "c04": ("library, a generic purl (control)", {**ZLIB, "bom-ref": "zlib", "purl": "pkg:generic/zlib@1.3.1"}),
    "c05": ("library, a github purl (control)", {**ZLIB, "bom-ref": "zlib", "purl": "pkg:github/madler/zlib@v1.3.1"}),
    "c06": ("library, a pypi purl (control)", {"type": "library", "name": "cffi", "version": "2.0.0", "bom-ref": "cffi", "purl": "pkg:pypi/cffi@2.0.0"}),
    "c07": ("library, no purl, a group", {**ZLIB, "group": "madler", "bom-ref": "zlib"}),
    "c08": ("library, no purl, no version", {"type": "library", "name": "zlib", "bom-ref": "zlib"}),
    "c09": ("library, no purl, a name with spaces", {"type": "library", "name": "Little CMS 2", "version": "2.17", "bom-ref": "lcms2"}),
    "c10": ("file, no purl (control)", {"type": "file", "name": "zlib.h", "version": "1.3.1", "bom-ref": "zlib.h"}),
    "c11": ("application, no purl, a plain bom-ref (control)", {"type": "application", "name": "nasm", "version": "2.16.03", "bom-ref": "nasm"}),
    "c12": ("application, no purl, a bom-ref that is a generic purl", {"type": "application", "name": "nasm", "version": "2.16.03", "bom-ref": "pkg:generic/nasm@2.16.03"}),
    "c13": ("firmware, no purl", {"type": "firmware", "name": "intel-ucode", "version": "20250812", "bom-ref": "intel-ucode"}),
    "c14": ("framework, no purl", {"type": "framework", "name": "Qt", "version": "6.9.1", "bom-ref": "qt"}),
}

SPDX2 = {
    "s01": ("SPDX 2.3 package, no purl", []),
    "s02": ("SPDX 2.3 package, a CPE only", [{"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*"}]),
    "s03": ("SPDX 2.3 package, a generic purl (control)", [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:generic/zlib@1.3.1"}]),
}

SPDX3 = {
    "t01": ("SPDX 3.0 package, no purl", {"type": "software_Package"}),
    "t02": ("SPDX 3.0 package, a generic purl (control)", {"type": "software_Package", "software_packageUrl": "pkg:generic/zlib@1.3.1"}),
    "t03": ("SPDX 3.0 file, no purl (control)", {"type": "software_File"}),
}


PILLOW = HERE / "fixtures" / "pillow-13.0.0.cdx.json"


def dist_name(case):
    return "pillow" if case == "p01" else f"pep770-case-{case}"


def dist_version(case):
    return "13.0.0" if case == "p01" else VERSION


def stated(component):
    """The purl and the CPE the embedded document states for its component."""
    return {"purl": component.get("purl"), "cpe": component.get("cpe")}


def cyclonedx(case, component):
    root = f"pkg:pypi/{dist_name(case)}@{VERSION}"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "library", "name": dist_name(case), "version": VERSION,
                                   "purl": root, "bom-ref": root}},
        "components": [component],
        "dependencies": [{"ref": root, "dependsOn": [component["bom-ref"]]}],
    }


def spdx2(case, refs):
    package = {"SPDXID": "SPDXRef-zlib", "name": "zlib", "versionInfo": "1.3.1", "downloadLocation": "NOASSERTION"}
    if refs:
        package["externalRefs"] = refs
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": dist_name(case),
        "documentNamespace": f"https://example.invalid/spdx/{dist_name(case)}",
        "creationInfo": {"created": "2026-12-01T00:00:00Z", "creators": ["Tool: build.py"]},
        "packages": [package],
    }


def spdx3(case, element):
    base = f"https://example.invalid/spdx/{dist_name(case)}"
    item = {"spdxId": f"{base}#zlib", "name": "zlib" if element["type"] == "software_Package" else "zlib.h",
            "software_packageVersion": "1.3.1", "creationInfo": "_:creation", **element}
    if element["type"] == "software_File":
        item.pop("software_packageVersion")
    return {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [
            {"type": "CreationInfo", "@id": "_:creation", "specVersion": "3.0.1",
             "created": "2026-12-01T00:00:00Z", "createdBy": [f"{base}#tool"]},
            {"type": "SpdxDocument", "spdxId": f"{base}#document", "creationInfo": "_:creation",
             "rootElement": [item["spdxId"]]},
            item,
        ],
    }


def metadata(case):
    return f"Metadata-Version: 2.4\nName: {dist_name(case)}\nVersion: {dist_version(case)}\n"


WHEEL = "Wheel-Version: 1.0\nGenerator: build.py\nRoot-Is-Purelib: true\nTag: py3-none-any\n"


def record_line(path, data):
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{path},sha256={digest},{len(data)}"


def files_of(case, sbom_name, sbom):
    """The files of the distribution, as paths inside a wheel or under site-packages.

    sbom is a document to write, or the bytes of one to copy as they are.
    """
    pkg = dist_name(case).replace("-", "_")
    info = f"{pkg}-{dist_version(case)}.dist-info"
    files = {
        f"{pkg}/__init__.py": b"",
        f"{info}/METADATA": metadata(case).encode(),
        f"{info}/WHEEL": WHEEL.encode(),
        f"{info}/sboms/{sbom_name}": sbom if isinstance(sbom, bytes) else (json.dumps(sbom, indent=2) + "\n").encode(),
    }
    record = [record_line(p, d) for p, d in files.items()] + [f"{info}/RECORD,,"]
    files[f"{info}/RECORD"] = ("\n".join(record) + "\n").encode()
    return pkg, files


def write_case(case, sbom_name, sbom):
    pkg, files = files_of(case, sbom_name, sbom)
    wheel_dir = CASES / case / "wheel"
    wheel_dir.mkdir(parents=True)
    with zipfile.ZipFile(wheel_dir / f"{pkg}-{dist_version(case)}-py3-none-any.whl", "w", zipfile.ZIP_DEFLATED) as zf:
        for path, data in files.items():
            info = zipfile.ZipInfo(path, date_time=(2026, 12, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
    installed = CASES / case / "installed" / SITE
    for path, data in files.items():
        target = installed / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def main():
    if CASES.exists():
        shutil.rmtree(CASES)
    # Each case: what it varies, the document format, and the components it lists, matched in the output by name.
    oracle = {}
    for case, (what, component) in CYCLONEDX.items():
        write_case(case, f"{dist_name(case)}.cdx.json", cyclonedx(case, component))
        oracle[case] = {"varies": what, "format": "cyclonedx-1.6",
                        "components": [{"name": component["name"], "type": component["type"], **stated(component)}]}
    for case, (what, refs) in SPDX2.items():
        write_case(case, f"{dist_name(case)}.spdx.json", spdx2(case, refs))
        purl = next((r["referenceLocator"] for r in refs if r["referenceType"] == "purl"), None)
        cpe = next((r["referenceLocator"] for r in refs if r["referenceType"] == "cpe23Type"), None)
        oracle[case] = {"varies": what, "format": "spdx-2.3",
                        "components": [{"name": "zlib", "type": "library", "purl": purl, "cpe": cpe}]}
    for case, (what, element) in SPDX3.items():
        write_case(case, f"{dist_name(case)}.spdx3.json", spdx3(case, element))
        is_file = element["type"] == "software_File"
        oracle[case] = {"varies": what, "format": "spdx-3.0",
                        "components": [{"name": "zlib.h" if is_file else "zlib", "type": "file" if is_file else "library",
                                        "purl": element.get("software_packageUrl"), "cpe": None}]}
    pillow = PILLOW.read_bytes()
    write_case("p01", PILLOW.name, pillow)
    doc = json.loads(pillow)
    oracle["p01"] = {"varies": "Pillow 13.0.0's own SBOM, as its PyPI wheel ships it",
                     "format": f"cyclonedx-{doc['specVersion']}",
                     "components": [{"name": c["name"], "type": c["type"], **stated(c)} for c in doc["components"]]}
    (HERE / "oracle.json").write_text(json.dumps(oracle, indent=1) + "\n")
    print(f"{len(oracle)} cases, each as a wheel and as an installed distribution, under {CASES.name}/")


if __name__ == "__main__":
    main()
