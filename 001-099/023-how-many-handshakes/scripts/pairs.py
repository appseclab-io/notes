#!/usr/bin/env python3
"""Every TLS 1.3 stack of the image against every other, with default settings.

    python3 -I pairs.py OUT_DIR [--count N] [--stacks a,b,c]

For each server stack and client stack: the server starts, the capture starts
(tcp port of that server only), the client makes N connections one after
another, the capture stops. One folder per pair with the capture and the
logs of both ends. The client connects from its own address, 127.0.1.X, so a
capture can tell the client stacks apart where a stack can bind one; the
command-line clients (openssl, gnutls, botan, nss) connect from 127.0.0.1,
and the runner keeps their captures apart by pair.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lab import Capture, client_runs, run_clients, start_server, stop  # noqa: E402

STACKS = ["openssl", "gnutls", "go", "rustls", "java", "erlang", "botan", "nss", "wolfssl", "mbedtls"]


def main():
    out = sys.argv[1]
    args = sys.argv[2:]
    opt = lambda k, d: args[args.index(k) + 1] if k in args else d
    count = int(opt("--count", "32"))
    stacks = opt("--stacks", ",".join(STACKS)).split(",")
    port = 21000
    rows = []
    for si, srv in enumerate(stacks):
        for ci, cli in enumerate(stacks):
            port += 1
            d = os.path.join(out, f"{srv}__{cli}")
            os.makedirs(d, exist_ok=True)
            bind = f"127.0.1.{ci + 1}"
            p = None
            status = "ok"
            try:
                p = start_server(srv, port, os.path.join(d, "server.log"))
                cap = Capture(os.path.join(d, "capture.pcap"), f"tcp port {port}")
                t0 = time.time()
                try:
                    run_clients(client_runs(cli, port, count, bind), os.path.join(d, "client.log"))
                finally:
                    cap.stop()
                rows.append({"server": srv, "client": cli, "port": port, "bind": bind, "count": count,
                             "seconds": round(time.time() - t0, 2)})
            except Exception as e:  # noqa: BLE001 - recorded, the matrix goes on
                status = f"error: {e}"
                rows.append({"server": srv, "client": cli, "port": port, "error": str(e)[:300]})
            finally:
                stop(p)
            print(f"{srv:8} <- {cli:8} {status}", flush=True)
    with open(os.path.join(out, "pairs.json"), "w") as f:
        json.dump(rows, f, indent=1)


if __name__ == "__main__":
    main()
