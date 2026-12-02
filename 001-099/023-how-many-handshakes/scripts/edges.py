#!/usr/bin/env python3
"""The edge cases, with real stacks.

    python3 -I edges.py OUT_DIR

hrr     every client stack, with its default groups, against a rustls server that
        accepts secp256r1 only: a client whose first ClientHello has no secp256r1
        share gets a HelloRetryRequest and sends a second ClientHello with a new
        share, so one connection carries two client shares.
psk     every stack that resumes from its command line or program, against itself,
        resuming: psk_dhe_ke, where both hellos still carry a key share.
psk_ke  OpenSSL against itself with PSK-only resumption allowed and preferred: the
        ServerHello of a resumed connection has no key share at all.
accept  the oracle as server (one key for the whole process, and the fresh control)
        against every client stack, and the oracle as client against every server
        stack, in x25519 and x25519mlkem768: does the peer finish the handshake when
        the share repeats? RFC 9846, 4.3.8 says it must.
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lab import Capture, client_runs, run_clients, server_cmd, start_server, stop  # noqa: E402
from pairs import STACKS  # noqa: E402

N = 8


def case(d, server_argv, client_list, port, bpf=None):
    os.makedirs(d, exist_ok=True)
    p = None
    try:
        p = start_server("x", port, os.path.join(d, "server.log"), extra=server_argv)
        cap = Capture(os.path.join(d, "capture.pcap"), bpf or f"tcp port {port}")
        try:
            run_clients(client_list, os.path.join(d, "client.log"))
        finally:
            cap.stop()
        return "ok"
    except Exception as e:  # noqa: BLE001
        with open(os.path.join(d, "error.txt"), "w") as f:
            f.write(str(e))
        return f"error: {str(e)[:120]}"
    finally:
        stop(p)


def openssl_resume(port, extra=()):
    """N s_client runs: the first saves its session, the others resume from it.

    In TLS 1.3 the ticket comes after the handshake. s_client with nothing on
    its input closes at once and never reads it, so -reconnect resumed nothing
    in our first run. Here each client keeps its input open for 0.5 s."""
    sess = f"/tmp/psk-{port}.pem"
    base = (f"openssl s_client -connect 127.0.0.1:{port} -tls1_3 -CAfile /lab/pki/ca.crt "
            f"-servername lab.test -brief {' '.join(extra)} -sess_out {sess}")
    runs = [["sh", "-c", f"rm -f {sess}; sleep 0.5 | {base}"]]
    runs += [["sh", "-c", f"sleep 0.5 | {base} -sess_in {sess}"]] * (N - 1)
    return runs


def main():
    out = sys.argv[1]
    stacks = STACKS
    port = 26000
    report = {}

    for cli in stacks:  # HelloRetryRequest
        port += 1
        srv = ["rustls-lab", "server", "--port", str(port), "--groups", "secp256r1", "--log", "/dev/stdout"]
        report[f"hrr/rustls-p256__{cli}"] = case(os.path.join(out, "hrr", f"rustls-p256__{cli}"), srv,
                                                 client_runs(cli, port, N, "127.0.1.1"), port)

    resume = {  # PSK resumption, psk_dhe_ke
        "openssl": lambda p: openssl_resume(p),
        "gnutls": lambda p: [client_runs("gnutls", p, 1)[0][:-1] + ["--resume", "127.0.0.1"]] * (N // 2),
        "go": lambda p: client_runs("go", p, N, resume=True),
        "rustls": lambda p: client_runs("rustls", p, N, resume=True),
        "java": lambda p: client_runs("java", p, N, resume=True),
        "erlang": lambda p: client_runs("erlang", p, N, resume=True),
    }
    for s, mk in resume.items():
        port += 1
        report[f"psk/{s}__{s}"] = case(os.path.join(out, "psk", f"{s}__{s}"), server_cmd(s, port), mk(port), port)

    port += 1  # psk_ke: no key share in the resumed ServerHello
    srv = server_cmd("openssl", port) + ["-allow_no_dhe_kex", "-prefer_no_dhe_kex"]
    cli = openssl_resume(port, ["-allow_no_dhe_kex"])
    report["psk_ke/openssl__openssl"] = case(os.path.join(out, "psk_ke", "openssl__openssl"), srv, cli, port)

    for group in ("x25519", "x25519mlkem768"):  # does the peer accept a repeated share?
        for rule in ("fresh", "count:0"):
            tag = f"oracle-{group}-{'once' if rule == 'count:0' else 'fresh'}"
            for cli in stacks:
                port += 1
                srv = ["rustls-lab", "server", "--port", str(port), "--no-tickets", "--oracle", group, "--rule", rule]
                report[f"accept/{tag}__{cli}"] = case(os.path.join(out, "accept", f"{tag}__{cli}"), srv,
                                                      client_runs(cli, port, N, "127.0.1.1"), port)
            for srv_stack in stacks:
                port += 1
                cli = [["rustls-lab", "client", "--port", str(port), "--count", str(N), "--bind", "127.0.0.20",
                        "--oracle", group, "--rule", rule]]
                report[f"accept/{srv_stack}__{tag}"] = case(os.path.join(out, "accept", f"{srv_stack}__{tag}"),
                                                            server_cmd(srv_stack, port), cli, port)
    with open(os.path.join(out, "edges.json"), "w") as f:
        json.dump(report, f, indent=1)
    for k, v in report.items():
        print(f"{k:55} {v}")


if __name__ == "__main__":
    main()
