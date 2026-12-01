"""Runs badkeys (Hanno Boeck) on the keys of the grid and keeps what it says, without what it recovers.

badkeys prints the factors or the private exponent of a key it breaks. This script reads that output in memory,
checks it (the factors multiply back to the modulus; the private exponent opens a secret sealed with the public
key), and writes only the verdicts to work/badkeys.json: no factor and no private exponent reaches the disk.

  public key files   the 128 files c1 (16 keys x 8 forms), in one call
  certificates       the 128 files c2, one call per file, because a file badkeys crashes on ends the call
  moduli alone       the sixteen moduli, with no exponent (badkeys -m)
  a batch            a certificate badkeys crashes on, then a sound one, in one call

Every check runs but the blocklist, which needs a download.
usage: python3 badkeys-run.py /path/to/badkeys
"""
import json
import pathlib
import secrets
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
GRID, WORK = HERE / "grid", HERE / "work"
CHECKS = "fermat,roca,rsainvalid,rsapoly,sharedprimes,smalld,smallfactors,rsawarnings,rsabias,pattern,xzbackdoor"
SECRET_FIELDS = ("p", "q", "d", "a", "b", "debug")

badkeys = sys.argv[1]
manifest = json.loads((GRID / "manifest.json").read_text())
NUMBERS = {k["key"]: (int(k["n"], 16), int(k["e"], 16)) for k in manifest["keys"]}


def run(args, cwd=GRID):
    r = subprocess.run([badkeys, "-c", CHECKS, "-a", "-w", "-j", *args], capture_output=True, text=True, cwd=cwd)
    lines = [json.loads(x) for x in r.stdout.splitlines() if x.startswith("{")]
    crash = (r.stderr.strip().splitlines() or [""])[-1] if "Traceback" in r.stderr else ""
    return r.returncode, lines, crash


def as_int(value):
    for base in (16, 10):
        try:
            yield int(str(value), base)
        except ValueError:
            pass


def verdict(line, n, e):
    """What badkeys says about one key, with what it recovered checked here and then dropped."""
    if line.get("type") in ("unparseable", "unsupported"):
        return {"status": "cannot read", "says": line.get("errmsg", "").split(". ")[0][:80], "found": []}
    out = {"status": "reads", "found": [], "recovered": ""}
    for check, result in line.get("results", {}).items():
        out["found"].append(check + (f" ({result['subtest']})" if result.get("subtest") else ""))
        if "p" in result and "q" in result:
            ok = any(p * q == n for p in as_int(result["p"]) for q in as_int(result["q"]))
            out["recovered"] = "the factors: they multiply back to the modulus" if ok else "factors that do NOT multiply back"
        elif "d" in result:
            m = secrets.randbelow(n - 2) + 2
            ok = any(pow(pow(m, e, n), d, n) == m for d in as_int(result["d"]))
            out["recovered"] = "the private exponent: it opens a sealed secret" if ok else "a private exponent that does NOT open"
    return out


result = {"public key files": {}, "certificates": {}, "moduli": {}, "batch": {}}

files = [f for f in manifest["files"] if f["container"].startswith("c1")]
code, lines, crash = run([f["path"] for f in files])
by_where = {x["where"]: x for x in lines}
for f in files:
    line = by_where.get(f["path"])
    result["public key files"][f["path"]] = verdict(line, *NUMBERS[f["key"]]) if line else {"status": "no answer", "found": []}
print(f"public key files: {len(files)} in one call, exit code {code}, {len(lines)} answers" + (f", crash: {crash}" if crash else ""))

files = [f for f in manifest["files"] if f["container"].startswith("c2")]
crashes = 0
for f in files:
    code, lines, crash = run([f["path"]])
    if crash:
        crashes += 1
        result["certificates"][f["path"]] = {"status": "crash", "says": crash[:80], "found": [], "exit": code}
    else:
        result["certificates"][f["path"]] = verdict(lines[0], *NUMBERS[f["key"]]) if lines else {"status": "no answer", "found": []}
print(f"certificates: {len(files)}, one call each, {crashes} of them end in a Python traceback")

WORK.mkdir(exist_ok=True)
(WORK / "moduli.txt").write_text("".join(format(n, "x") + "\n" for n, _ in NUMBERS.values()))
code, lines, crash = run(["-m", str(WORK / "moduli.txt")])
by_n = {int(x["where"].split()[-1], 16): x for x in lines if x.get("where", "").startswith("modulus ")}
for key, (n, e) in NUMBERS.items():
    result["moduli"][key] = verdict(by_n[n], n, e) if n in by_n else {"status": "no answer", "found": []}
print(f"moduli alone: {len(NUMBERS)} in one call, exit code {code}, {len(lines)} answers")

bad = next(p for p, v in result["certificates"].items() if v["status"] == "crash" and "/f1-der/" in p)
good = "k01-control/f1-der/c2-certificate.crt"
code, lines, crash = run([bad, good])
result["batch"] = {"first": bad, "second": good, "exit": code, "answers": len(lines), "says": crash[:80]}
print(f"a batch of two certificates, {bad} then {good}: exit code {code}, {len(lines)} answers")

text = json.dumps(result, indent=1)
assert not any(f'"{field}":' in text for field in SECRET_FIELDS)
(WORK / "badkeys.json").write_text(text)
