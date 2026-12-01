"""Gives each input of work/inputs/ to badkeys and prints what it answers: four keys by ten kinds of input.

Every check runs but the blocklist, which needs a download. Then two calls with two certificates each, one badkeys
cannot read and one it can, to see whether the second is still checked.

usage: python3 grid.py /path/to/badkeys [label]
"""
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
INPUTS = HERE / "work" / "inputs"
CHECKS = "fermat,roca,rsainvalid,rsapoly,sharedprimes,smalld,smallfactors,rsawarnings,rsabias,pattern,xzbackdoor"
KINDS = {
    "public-key.pem": ("PUBLIC KEY, PEM", []),
    "rsa-public-key.pem": ("RSA PUBLIC KEY, PEM", []),
    "certificate.crt": ("certificate, PEM", []),
    "crt-lines.txt": ("certificate, --crt-lines", ["--crt-lines"]),
    "request.csr": ("certificate request", []),
    "ssh.pub": ("OpenSSH public key", []),
    "ssh-lines.txt": ("OpenSSH key, --ssh-lines", ["--ssh-lines"]),
    "dkim.txt": ("DKIM record, --dkim", ["--dkim"]),
    "dnskey.txt": ("DNSKEY record, --dnssec", ["--dnssec"]),
    "jwk.json": ("JSON Web Key, --jwk", ["--jwk"]),
}
KEYS = {"good": "e = 65,537", "e1": "e = 1", "e-even": "e = 65,536", "unused-bit": "e = 65,537, one bit marked unused"}

command = sys.argv[1].split()


def run(flags, files, checks=CHECKS):
    r = subprocess.run([*command, "-c", checks, "-a", "-w", "-j", *flags, *files], capture_output=True, text=True, cwd=INPUTS)
    answers = [json.loads(x) for x in r.stdout.splitlines() if x.startswith("{")]
    crash = (r.stderr.strip().splitlines() or [""])[-1] if "Traceback" in r.stderr else ""
    return r.returncode, answers, crash


def words(answer):
    kind = answer.get("type")
    if kind in ("unparseable", "unsupported", "notfound"):
        reason = answer.get("reason") or answer.get("errmsg", "")
        reason = reason.split(". ")[0].rstrip(".")
        return kind + (f" ({reason[:36]})" if reason else "")
    found = ", ".join(k + (f" ({v['subtest']})" if v.get("subtest") else "") for k, v in answer.get("results", {}).items())
    return f"{kind}: {found or 'nothing found'}"


print(f"{'input':<26} " + " ".join(f"{label:<44}" for label in KEYS.values()))
crashes = calls = 0
for name, (label, flags) in KINDS.items():
    row = []
    for key in KEYS:
        if not (INPUTS / key / name).exists():
            row.append("-")
            continue
        calls += 1
        code, answers, crash = run(flags, [f"{key}/{name}"])
        if crash:
            crashes += 1
            row.append(f"TRACEBACK, exit {code}: {crash.removeprefix('ValueError: ')}")
        else:
            row.append(words(answers[0]) if answers else f"no answer, exit {code}")
    print(f"{label:<26} " + " ".join(f"{x:<44}" for x in row))
print(f"\ncalls that end in a Python traceback: {crashes} of {calls}   (- : that kind of input holds no SubjectPublicKeyInfo)")

print("\nTwo certificates in one call, the one with e = 65,536 first:")
code, answers, crash = run([], ["e-even/certificate.crt", "good/certificate.crt"])
print(f"  two files:          exit code {code}, {len(answers)} of 2 answered" + (f", {crash}" if crash else ""))
code, answers, crash = run(["--crt-lines"], ["crt-lines-both.txt"])
print(f"  --crt-lines, 2 lines: exit code {code}, {len(answers)} of 2 answered" + (f", {crash}" if crash else ""))

print("\nThe even exponent where the numbers do not go through cryptography, with every check but rsawarnings, the one"
      "\nthat -w turns on:")
for name in ("dnskey.txt", "jwk.json"):
    code, answers, crash = run(KINDS[name][1], [f"e-even/{name}"], checks=CHECKS.replace(",rsawarnings", ""))
    print(f"  {KINDS[name][0]:<26} {words(answers[0]) if answers else 'no answer'}")
