#!/usr/bin/env python3
"""Reads JSON lines; replaces the base64 field named in argv[1] by the SHA-256 of
its decoded bytes, so no secret is kept."""
import base64, hashlib, json, re, sys

field = sys.argv[1]
for line in sys.stdin:
    row = json.loads(line)
    v = row.get(field)
    raw = base64.b64decode(v) if v else b""
    row[field] = hashlib.sha256(raw).hexdigest() if v else None
    # the same text with all white space removed: how score.py ties a finding inside a packed image to a case
    row["norm_sha256"] = hashlib.sha256(re.sub(rb"\s+", b"", raw)).hexdigest() if v else None
    print(json.dumps(row, sort_keys=True))
