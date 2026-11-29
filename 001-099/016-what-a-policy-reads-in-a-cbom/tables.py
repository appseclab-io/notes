"""Prints the tables of results.txt from the answers that run.sh collected.

usage: python3 tables.py <inputs folder> <work folder> <section> [cbom]
"""
import csv
import json
import os
import sys

inputs, work, section = sys.argv[1:4]
argument = sys.argv[4] if len(sys.argv) > 4 else None
answers = os.path.join(work, "answers")
CBOMS = ("cbom-primitive", "cbom-keys")
LEVEL = {1: "Not Quantum Safe", 2: "Unknown", 3: "Quantum Safe", 4: "Not Applicable"}
AS_LEVEL = {"quantum-vulnerable": "Not Quantum Safe", "quantum-safe": "Quantum Safe", "NA": "Not Applicable"}
SMALLEST = (
    "control/08-ecdh-kdf",
    "min/cbom-primitive/10-id-ecDH-kdf",
    "min/cbom-primitive/08-hmacWithSHA256-signature",
    "min/cbom-primitive/14-rsa-none",
    "control/05-library",
)


def load(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as handle:
        return json.load(handle)


with open(os.path.join(inputs, "manifest.tsv"), encoding="utf-8") as handle:
    MANIFEST = list(csv.DictReader(handle, delimiter="\t"))


def policy_findings(version, relative, ref=None):
    data = load(answers, "policy-" + version, relative + ".json")
    found = data.get("policies", {}).get("quantum_safe", {}).get("findings", [])
    return [f for f in found if ref is None or f["bom-ref"] == ref]


def policy(version, relative, ref=None, rule=False):
    found = policy_findings(version, relative, ref)
    if not found:
        return "no finding"
    return " + ".join(sorted(("%s: %s" % (f["rule"], f["result"])) if rule else f["result"] for f in found))


def backend_answer(relative, mode="backend"):
    """mode: backend (its own check) or backend-policy (the same backend asking the policy on OPA)."""
    with open(os.path.join(answers, mode, relative + ".status"), encoding="utf-8") as handle:
        status = handle.read().strip()
    return status, (load(answers, mode, relative + ".json") if status == "200" else None)


def levels(report, ref=None):
    found = [f for f in report["findings"] if ref is None or f["bomRef"] == ref]
    return " + ".join(sorted(LEVEL[f["levelId"]] for f in found)) if found else "no finding"


def backend(relative, ref=None, mode="backend"):
    status, report = backend_answer(relative, mode)
    return levels(report, ref) if report else "HTTP " + status


def flag(report):
    return str(report["globalComplianceStatus"]).lower() if report else ""


def frontend(relative, ref=None):
    report = load(answers, "frontend", relative + ".json")
    return "error" if report.get("error") else levels(report, ref)


def judge(got, right):
    """got: a result of the policy or a level of the two other checks."""
    if right == "depends on the key":
        return "undetermined"
    if got == "no finding":
        return "no verdict"
    if got == "Unknown":
        return "unknown"
    if got in (right, AS_LEVEL[right]):
        return "right"
    return "WRONG"


def tally(states):
    order = ("right", "WRONG", "no verdict", "unknown", "undetermined")
    return ", ".join("%s %d" % (state, states.count(state)) for state in order if states.count(state))


def row(*cells):
    print("\t".join(cells))


def entries(cbom):
    return [r for r in MANIFEST if r["cbom"] == cbom]


if section == "cboms":
    for cbom in CBOMS:
        components = load(work, "in", "full", cbom + ".json")["components"]
        kinds = {}
        for component in components:
            kinds[component["type"]] = kinds.get(component["type"], 0) + 1
        labels = {}
        for entry in entries(cbom):
            labels[entry["primitive"] or "no primitive"] = labels.get(entry["primitive"] or "no primitive", 0) + 1
        print("%s.json: %d components (%s); primitive of the cryptographic ones: %s" % (
            cbom, len(components), ", ".join("%s %d" % item for item in sorted(kinds.items())),
            ", ".join("%s %d" % item for item in sorted(labels.items()))))

elif section == "policy":
    cbom = argument
    full = os.path.join("full", cbom)
    row("n", "name", "from", "primitive", "release 2.3.0", "main", "cut", "what follows from the algorithm", "main is")
    states = {"release": [], "main": []}
    for entry in entries(cbom):
        ref = entry["bom-ref"]
        cells = {v: policy(v, full, ref, rule=True) for v in ("release", "main")}
        cut = all(policy(v, os.path.join("min", cbom, entry["file"]), rule=True) == cells[v] for v in ("release", "main"))
        for version in ("release", "main"):
            states[version].append(judge(policy(version, full, ref), entry["right_verdict"]))
        row(entry["n"], entry["name"], entry["source"], entry["primitive"] or "none", cells["release"], cells["main"],
            "same" if cut else "DIFFERS", entry["right_verdict"], states["main"][-1])
    refs = {entry["bom-ref"] for entry in entries(cbom)}
    for version, label in (("release", "release 2.3.0"), ("main", "main")):
        found = policy_findings(version, full)
        print("%s: %d findings for %d cryptographic entries, %d for the other components; %s" % (
            label, len([f for f in found if f["bom-ref"] in refs]), len(refs),
            len([f for f in found if f["bom-ref"] not in refs]), tally(states[version])))

elif section == "backend-statuses":
    mode = argument or "backend"
    base = os.path.join(answers, mode)
    counts, services = {}, set()
    for root, _, files in os.walk(base):
        for name in files:
            if name.endswith(".status"):
                relative = os.path.relpath(os.path.join(root, name), base)[:-7]
                status, report = backend_answer(relative, mode)
                key = (relative.split(os.sep)[0], status)
                counts[key] = counts.get(key, 0) + 1
                if report:
                    services.add(report["complianceServiceName"])
    for (folder, status), count in sorted(counts.items()):
        print("%s: %d with HTTP %s" % (folder, count, status))
    print("complianceServiceName in the answers with HTTP 200: " + ", ".join(sorted(services)))

elif section == "backend-policy":
    cbom = argument
    full = os.path.join("full", cbom)
    status, report = backend_answer(full, "backend-policy")
    components = load(work, "in", "full", cbom + ".json")["components"]
    if report is None:
        sys.exit("as cdxgen wrote it, %d components: HTTP %s" % (len(components), status))
    print("as cdxgen wrote it, %d components: HTTP %s, %d findings, defaultComplianceLevel %s, globalComplianceStatus %s" % (
        len(components), status, len(report["findings"]), LEVEL[report["defaultComplianceLevel"]], flag(report)))
    row("n", "name", "primitive", "backend with the policy", "opa eval, same policy", "what follows from the algorithm", "the answer is")
    states = []
    for entry in entries(cbom):
        got = backend(full, entry["bom-ref"], "backend-policy")
        states.append(judge(got, entry["right_verdict"]))
        row(entry["n"], entry["name"], entry["primitive"] or "none", got, policy("release", full, entry["bom-ref"]),
            entry["right_verdict"], states[-1])
    print(tally(states))

elif section == "backend":
    cbom = argument
    components = load(work, "in", "full", cbom + ".json")["components"]
    print("as cdxgen wrote it, %d components: HTTP %s" % (len(components), backend_answer(os.path.join("full", cbom))[0]))
    only = os.path.join("crypto-only", cbom)
    status, report = backend_answer(only)
    print("cryptographic components only, %d: HTTP %s, %d findings, globalComplianceStatus %s" % (
        len(entries(cbom)), status, len(report["findings"]), flag(report)))
    row("n", "name", "primitive", "backend", "cut", "what follows from the algorithm", "backend is")
    states = []
    for entry in entries(cbom):
        got = backend(only, entry["bom-ref"])
        cut = backend(os.path.join("min", cbom, entry["file"])) == got
        states.append(judge(got, entry["right_verdict"]))
        row(entry["n"], entry["name"], entry["primitive"] or "none", got, "same" if cut else "DIFFERS",
            entry["right_verdict"], states[-1])
    print(tally(states))

elif section == "frontend":
    for cbom in CBOMS:
        full = os.path.join("full", cbom)
        report = load(answers, "frontend", full + ".json")
        components = load(work, "in", "full", cbom + ".json")["components"]
        different = [e for e in entries(cbom)
                     if frontend(full, e["bom-ref"]) != backend(os.path.join("crypto-only", cbom), e["bom-ref"])]
        print("%s.json as cdxgen wrote it: service '%s', %d findings for %d components, globalComplianceStatus %s" % (
            cbom, report["complianceServiceName"], len(report["findings"]), len(components),
            str(report["globalComplianceStatus"]).lower()))
        found = [frontend(full, e["bom-ref"]) for e in entries(cbom)]
        print("  levels: " + ", ".join("%s %d" % (level, found.count(level)) for level in sorted(set(found))))
        print("  entries whose level differs from the backend's answer on the cryptographic components: %d of %d" % (
            len(different), len(entries(cbom))))

elif section == "twins":
    row("cbom", "n", "name", "primitive written", "primitive put", "policy 2.3.0", "policy main", "backend", "frontend",
        "what follows from the algorithm")
    states = {"policy 2.3.0": [], "policy main": [], "backend": [], "frontend": []}
    for entry in MANIFEST:
        if not entry["twin"]:
            continue
        relative = os.path.join("twin", entry["cbom"], entry["twin"])
        got = {
            "policy 2.3.0": policy("release", relative), "policy main": policy("main", relative),
            "backend": backend(relative), "frontend": frontend(relative),
        }
        for name, value in got.items():
            states[name].append(judge(value, entry["right_verdict"]))
        row(entry["cbom"], entry["n"], entry["name"], entry["primitive"] or "none", entry["right_primitive"],
            got["policy 2.3.0"], got["policy main"], got["backend"], got["frontend"], entry["right_verdict"])
    print("right: " + ", ".join("%s %d of %d" % (name, values.count("right"), len(values)) for name, values in states.items()))

elif section == "controls":
    row("file", "name", "primitive", "policy 2.3.0", "policy main", "backend", "its globalComplianceStatus",
        "backend with the policy", "its globalComplianceStatus", "frontend")
    for name in sorted(os.listdir(os.path.join(inputs, "control"))):
        relative = os.path.join("control", name[:-5])
        component = load(inputs, "control", name)["components"][0]
        primitive = component.get("cryptoProperties", {}).get("algorithmProperties", {}).get("primitive", "none")
        row(name, component["name"], primitive, policy("release", relative), policy("main", relative),
            backend(relative), flag(backend_answer(relative)[1]),
            backend(relative, mode="backend-policy"), flag(backend_answer(relative, "backend-policy")[1]),
            frontend(relative))

elif section == "smallest":
    for relative in SMALLEST:
        print("%s.json" % relative)
        print("  input: " + json.dumps(load(work, "in", relative + ".json")["components"], separators=(",", ":")))
        found = [{"rule": f["rule"], "result": f["result"]} for f in policy_findings("main", relative)]
        print("  policy of main: findings " + json.dumps(found, separators=(",", ":")))
        status, report = backend_answer(relative)
        if report:
            found = [{"level": LEVEL[f["levelId"]], "message": f["message"]} for f in report["findings"]]
            print("  backend: HTTP %s, findings %s, globalComplianceStatus %s" % (
                status, json.dumps(found, separators=(",", ":")), str(report["globalComplianceStatus"]).lower()))
        else:
            print("  backend: HTTP " + status)
        status, report = backend_answer(relative, "backend-policy")
        if report:
            found = [{"level": LEVEL[f["levelId"]], "message": f["message"]} for f in report["findings"]]
            print("  backend with the policy of release 2.3.0: HTTP %s, findings %s, globalComplianceStatus %s" % (
                status, json.dumps(found, separators=(",", ":")), flag(report)))
        else:
            print("  backend with the policy of release 2.3.0: HTTP " + status)

else:
    sys.exit("unknown section: " + section)
