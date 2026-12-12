#!/usr/bin/env python3
"""Print, per host, the result of each certificate verification in a Chrome net-log.

Usage: read-netlog.py LABEL NETLOG.json [HOST ...]
Prints LABEL, host, net error name and is_issued_by_known_root.
A net-log cut short by a killed browser lacks its closing ']}': it is added.
"""
import json
import sys


def load(path):
    try:
        lines = open(path).read().rstrip().splitlines()
    except FileNotFoundError:
        return None
    # Drop lines from the end until what is left closes into JSON: a killed
    # browser may leave a half-written last event.
    while lines:
        text = "\n".join(lines).rstrip().rstrip(",")
        for tail in ("", "]}"):
            try:
                return json.loads(text + tail)
            except json.JSONDecodeError:
                pass
        lines.pop()
    return None


def main():
    label, path, hosts = sys.argv[1], sys.argv[2], set(sys.argv[3:])
    log = load(path)
    if log is None:
        print(f"{label}\t{' '.join(sorted(hosts)) or '-'}\tNO-NETLOG")
        return 1
    event_name = {v: k for k, v in log["constants"]["logEventTypes"].items()}
    error_name = {v: k for k, v in log["constants"]["netError"].items()}
    host_of, seen = {}, {}
    for e in log["events"]:
        if event_name.get(e["type"]) != "CERT_VERIFY_PROC":
            continue
        sid, params = e["source"]["id"], e.get("params", {})
        if e.get("phase") == 1:
            host_of[sid] = params.get("host")
        elif e.get("phase") == 2:
            err = params.get("net_error", 0)
            name = error_name.get(err, "OK") if err else "OK"
            seen.setdefault(host_of.get(sid), set()).add(
                (name, params.get("is_issued_by_known_root")))
    shown = sorted(h for h in seen if h and (not hosts or h in hosts))
    if not shown:
        print(f"{label}\t{' '.join(sorted(hosts)) or '-'}\tNO-VERIFICATION-LOGGED")
    for host in shown:
        for name, known in sorted(seen[host], key=str):
            print(f"{label}\t{host}\t{name}\tknown_root={known}")
    return 0 if shown else 1


if __name__ == "__main__":
    sys.exit(main())
