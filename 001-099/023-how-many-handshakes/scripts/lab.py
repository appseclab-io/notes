"""Shared pieces of the runners: how each stack is started, and the capture.

Every stack serves on 127.0.0.1:PORT with the certificate of pki.sh, one
connection at a time, TLS 1.3 only, and every client makes COUNT connections
one after another, does the handshake and closes. Groups are each stack's
defaults unless a runner asks for others.
"""
import json
import os
import signal
import subprocess
import time

PKI = "/lab/pki"
OPENSSL_GROUPS = {"x25519": "X25519", "secp256r1": "P-256", "secp384r1": "P-384", "x25519mlkem768": "X25519MLKEM768"}
GNUTLS_GROUPS = {"x25519": "GROUP-X25519", "secp256r1": "GROUP-SECP256R1", "secp384r1": "GROUP-SECP384R1",
                 "x25519mlkem768": "GROUP-X25519-MLKEM768"}
GNUTLS_BASE = "NORMAL:-VERS-ALL:+VERS-TLS1.3"


def gnutls_priority(groups):
    if not groups:
        return GNUTLS_BASE
    return GNUTLS_BASE + ":-GROUP-ALL:" + ":".join("+" + GNUTLS_GROUPS[g] for g in groups)


def server_cmd(stack, port, groups=None):
    g = groups or []
    if stack == "openssl":
        return ["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", f"{PKI}/server.crt",
                "-key", f"{PKI}/server.key", "-tls1_3", "-quiet", "-naccept", "100000"] + \
               (["-groups", ":".join(OPENSSL_GROUPS[x] for x in g)] if g else [])
    if stack == "gnutls":
        return ["gnutls-serv", "-p", str(port), "--x509certfile", f"{PKI}/server.crt", "--x509keyfile",
                f"{PKI}/server.key", "--priority", gnutls_priority(g), "-q"]
    if stack == "go":
        return ["go-lab", "server", "--port", str(port)] + (["--groups", ",".join(g)] if g else [])
    if stack == "rustls":
        return ["rustls-lab", "server", "--port", str(port)] + (["--groups", ",".join(g)] if g else [])
    if stack == "java":
        return ["java"] + ([f"-Djdk.tls.namedGroups={','.join(g)}"] if g else []) + \
               ["-cp", "/usr/local/lib/java-lab", "Lab", "server", str(port)]
    if stack == "erlang":
        return ["escript", "/lab/stacks/erlang/lab.escript", "server", str(port)] + g
    if stack == "botan":
        return ["botan", "tls_server", f"{PKI}/server.crt", f"{PKI}/server.key", f"--port={port}",
                "--policy=/lab/stacks/botan/tls13.txt"]
    if stack == "nss":
        return ["selfserv", "-d", f"sql:{PKI}/nss", "-n", "server", "-p", str(port), "-V", "tls1.3:tls1.3"]
    if stack in ("wolfssl", "mbedtls"):
        return [f"{stack}-lab", "server", str(port)]
    raise ValueError(stack)


def client_runs(stack, port, count, bind="127.0.0.1", groups=None, resume=False):
    """[(argv, stdin)] to run in turn; most stacks loop inside one process."""
    g = groups or []
    if stack == "openssl":
        one = ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-CAfile", f"{PKI}/ca.crt",
               "-servername", "lab.test", "-verify_return_error", "-brief"] + \
              (["-groups", ":".join(OPENSSL_GROUPS[x] for x in g)] if g else [])
        return [one] * count
    if stack == "gnutls":
        one = ["gnutls-cli", "-p", str(port), "--x509cafile", f"{PKI}/ca.crt", "--priority", gnutls_priority(g),
               "--sni-hostname", "lab.test", "--verify-hostname", "lab.test", "127.0.0.1"]
        return [one] * count
    if stack == "go":
        return [["go-lab", "client", "--port", str(port), "--count", str(count), "--bind", bind]
                + (["--groups", ",".join(g)] if g else []) + (["--resume"] if resume else [])]
    if stack == "rustls":
        return [["rustls-lab", "client", "--port", str(port), "--count", str(count), "--bind", bind]
                + (["--groups", ",".join(g)] if g else []) + (["--resume"] if resume else [])]
    if stack == "java":
        return [["java"] + ([f"-Djdk.tls.namedGroups={','.join(g)}"] if g else []) +
                ["-cp", "/usr/local/lib/java-lab", "Lab", "client", str(port), str(count), bind]
                + (["resume"] if resume else [])]
    if stack == "erlang":
        return [["escript", "/lab/stacks/erlang/lab.escript", "client", str(port), str(count), bind]
                + (["resume"] if resume else [])]
    if stack == "botan":
        one = ["botan", "tls_client", "127.0.0.1", f"--port={port}", f"--trusted-cas={PKI}/ca.crt",
               "--policy=/lab/stacks/botan/tls13.txt", "--skip-system-cert-store"]
        return [one] * count
    if stack == "nss":
        one = ["tstclnt", "-d", f"sql:{PKI}/nss", "-h", "127.0.0.1", "-p", str(port), "-a", "lab.test",
               "-V", "tls1.3:tls1.3", "-Q"]
        return [one] * count
    if stack in ("wolfssl", "mbedtls"):
        return [[f"{stack}-lab", "client", str(port), str(count), bind]]
    raise ValueError(stack)


def listening(port):
    out = subprocess.run(["ss", "-Hltn", f"sport = :{port}"], capture_output=True, text=True).stdout
    return bool(out.strip())


def start_server(stack, port, log_path, groups=None, extra=None, timeout=20):
    cmd = extra if extra is not None else server_cmd(stack, port, groups)
    log = open(log_path, "w")
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    end = time.time() + timeout
    while time.time() < end:
        if p.poll() is not None:
            raise RuntimeError(f"{stack} server exited: {open(log_path).read()[-500:]}")
        if listening(port):
            return p
        time.sleep(0.05)
    raise RuntimeError(f"{stack} server not listening on {port}")


def stop(p):
    if p and p.poll() is None:
        os.killpg(p.pid, signal.SIGTERM)
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()


def run_clients(runs, log_path, timeout=120):
    with open(log_path, "a") as log:
        for argv in runs:
            # tstclnt finishes the handshake with NSS's own selfserv but then waits:
            # selfserv keeps the connection open for a request. It is stopped after 3 s.
            wait = 3 if argv[0] == "tstclnt" else timeout
            try:
                r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   timeout=wait, text=True)
                log.write(json.dumps({"argv": argv[:3], "rc": r.returncode}) + "\n")
                log.write(r.stdout)
            except subprocess.TimeoutExpired as e:
                if argv[0] != "tstclnt":
                    raise
                out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
                log.write(json.dumps({"argv": argv[:3], "rc": "stopped after 3 s"}) + "\n")
                log.write(out)


class Capture:
    """tcpdump on the loopback interface, written packet by packet.

    The file is written inside the container first and moved when the capture
    stops: written straight to a folder shared with the host, tcpdump fell
    behind and lost packets without counting them as dropped (1 to 11 hellos
    in 16 connections in our first runs). The scorers check every capture
    against the connections the endpoints logged.
    """

    def __init__(self, path, bpf):
        import tempfile
        self.path = path
        fd, self.tmp = tempfile.mkstemp(suffix=".pcap", dir="/tmp")
        os.close(fd)
        os.chmod(self.tmp, 0o666)
        self.p = subprocess.Popen(["tcpdump", "-i", "lo", "--immediate-mode", "-U", "-n", "-s", "0", "-B", "65536",
                                   "-w", self.tmp, bpf],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        line = self.p.stderr.readline()
        if "listening" not in line:
            raise RuntimeError(f"tcpdump: {line}")

    def stop(self):
        import shutil
        time.sleep(0.3)
        self.p.send_signal(signal.SIGINT)
        err = self.p.communicate(timeout=10)[1]
        shutil.move(self.tmp, self.path)
        return err.strip()
