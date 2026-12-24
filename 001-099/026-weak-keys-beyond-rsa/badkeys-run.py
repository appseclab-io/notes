"""Runs badkeys (Hanno Boeck) on the 44 public keys and keeps only its verdicts.

All checks run (-a), and the blocklist too when it was downloaded (badkeys --update-bl);
without it badkeys says so and the blocklist checks are left out. Whatever badkeys
recovers is dropped here: only the names of the checks that fired reach work/badkeys.jsonl.
usage: python3 badkeys-run.py /path/to/badkeys
"""
import json, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
badkeys = sys.argv[1]
with open(HERE / "work" / "badkeys.jsonl", "w") as out:
    for f in sorted((HERE / "files").glob("*.pub.pem")):
        cid = f.name[: -len(".pub.pem")]
        r = subprocess.run([badkeys, "-a", "-w", "-j", str(f)], capture_output=True, text=True)
        lines = [json.loads(x) for x in r.stdout.splitlines() if x.startswith("{")]
        if "Traceback" in r.stderr:
            v = "crash: " + r.stderr.strip().splitlines()[-1][:100]
        elif not lines:
            v = "no output: " + (r.stderr.strip().splitlines() or [""])[-1][:100]
        else:
            l = lines[0]
            if l.get("type") in ("unparseable", "unsupported"):
                v = f"{l['type']}: " + l.get("errmsg", "")[:80]
            else:
                found = sorted(l.get("results", {}))
                v = f"reads ({l.get('type', '?')}): " + (", ".join(found) if found else "nothing found")
        out.write(json.dumps({"case": cid, "verdict": v}) + "\n")
