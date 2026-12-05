"""The same question on cdxgen's other embedded-SBOM reader: a jar with a CycloneDX document under META-INF/sbom/,
the place Quarkus writes one (lib/inventory/embeddedSbom.js).

    python3 -I jar.py build     writes cases-jar/app-1.0.0.jar
    python3 -I jar.py check     reads sboms/jar.json and prints each embedded component as cdxgen wrote it

The document lists three components: zlib with no purl and no group, the same with a group, and a Maven artifact
with its purl (the control).
"""

import json
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
JAR = HERE / "cases-jar" / "app-1.0.0.jar"
ROOT = "pkg:maven/com.example/app@1.0.0?type=jar"
QUARKUS = "pkg:maven/io.quarkus/quarkus-core@3.20.0?type=jar"
COMPONENTS = [
    {"type": "library", "name": "zlib", "version": "1.3.1", "bom-ref": "zlib"},
    {"type": "library", "group": "madler", "name": "zlib-grouped", "version": "1.3.1", "bom-ref": "zlib-grouped"},
    {"type": "library", "group": "io.quarkus", "name": "quarkus-core", "version": "3.20.0", "bom-ref": QUARKUS,
     "purl": QUARKUS},
]


def build():
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"component": {"type": "application", "group": "com.example", "name": "app",
                                      "version": "1.0.0", "purl": ROOT, "bom-ref": ROOT}},
           "components": COMPONENTS, "dependencies": []}
    JAR.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(JAR, "w") as zf:
        for name, text in (("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nImplementation-Title: app\n"
                                                    "Implementation-Version: 1.0.0\n"),
                           ("META-INF/sbom/dependency.cdx.json", json.dumps(doc, indent=2) + "\n")):
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 1, 0, 0, 0))
            zf.writestr(info, text)


def check():
    bom = json.loads((Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "sboms" / "jar.json").read_text())
    by_name = {}

    def walk(comps):  # at any depth: master nests what it reads from META-INF/sbom/
        for c in comps:
            by_name.setdefault(c.get("name"), c)
            walk(c.get("components", []))

    walk(bom.get("components", []))
    print(f"{'group':<11} {'name':<13} {'stated purl':<46} written purl")
    for want in COMPONENTS:
        comp = by_name.get(want["name"], {})
        print(f"{want.get('group', '-'):<11} {want['name']:<13} {want.get('purl', '-'):<46} {comp.get('purl') or '-'}")


if __name__ == "__main__":
    {"build": build, "check": check}[sys.argv[1]]()
