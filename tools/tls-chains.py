# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Loopback servers for net-tls chains. Only the existing probe CA is trusted."""

import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL)


def issue(name, issuer, *, leaf=False, rsa=False, expired=False, large=False, reuse=None):
    key = (reuse or name) + ".key"
    if not reuse:
        if rsa:
            openssl("genrsa", "-out", key, "2048")
        else:
            openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key)
    host = (reuse or name) + ".stafeto.test"
    openssl("req", "-new", "-key", key, "-subj", "/CN=" + host, "-out", name + ".csr")
    ext = ("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
           f"subjectAltName=DNS:{host}\n" if leaf else
           "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
    if large:
        ext += "1.3.6.1.4.1.55555.1=ASN1:UTF8String:" + "a" * 16500 + "\n"
    Path("extensions").write_text(ext + "subjectKeyIdentifier=hash\n")
    if issuer:
        # The running guest can lag the host clock during certificate generation.
        Path("index").touch()
        if not Path("serial").exists():
            Path("serial").write_text("A100\n")
        Path("ca.cnf").write_text("[ca]\ndefault_ca=local\n[local]\ndatabase=index\n"
                                  "serial=serial\nnew_certs_dir=.\ndefault_md=sha256\n"
                                  "policy=names\n[names]\ncommonName=supplied\n")
        validity = ["-enddate", "210101000000Z"] if expired else ["-days", "30"]
        openssl("ca", "-batch", "-notext", "-config", "ca.cnf", "-cert", issuer + ".crt",
                "-keyfile", issuer + ".key", "-in", name + ".csr", "-out", name + ".crt",
                "-startdate", "200101000000Z", *validity, "-extfile", "extensions")
    else:
        openssl("x509", "-req", "-in", name + ".csr", "-signkey", key, "-set_serial", "100",
                "-days", "30", "-extfile", "extensions", "-out", name + ".crt")


def fixtures(ca, fault):
    issue("first", ca, rsa=True)
    issue("second", "first")
    issue("alternate", None)
    issue("bridge", ca, reuse="alternate")
    issue("wide", ca, large=True)
    issue("old", ca, expired=fault != "expired")
    cases = {"one": ["first"], "two": ["second", "first"], "cross": ["bridge"],
             "long": ["wide"], "expired": ["old"], "reordered": ["first", "second"]}
    contexts = {}
    if fault == "wrong":
        cases["wrong"] = ["first"]
    for name, chain in cases.items():
        issuer = {"cross": "alternate", "reordered": "second"}.get(name, chain[0])
        issue(name, issuer, leaf=True, rsa=name == "two")
        certs = [Path(x + ".crt").read_text() for x in [name, *chain]]
        if name == "long":
            size = sum(len(ssl.PEM_cert_to_DER_cert(cert)) for cert in certs)
            if size <= 16384:
                raise ValueError("short DER chain")
            print(f"long chain: {size} DER bytes", file=sys.stderr)
        if name == fault and name in ("two", "cross", "long", "reordered"):
            certs.pop()
        Path(name + ".pem").write_text("".join(certs))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(name + ".pem", name + ".key")
        ctx.set_alpn_protocols(["http/1.1"])
        contexts[name] = ctx
    return contexts


def serve(listener, contexts, fault):
    def select(conn, hostname, _):
        name = (hostname or "").removesuffix(".stafeto.test")
        if name not in contexts or fault == "sni":
            name = "one"
        conn.context = contexts[name]
        conn.case = name

    base = contexts["one"]
    base.sni_callback = select
    while True:
        try:
            raw, _ = listener.accept()
        except OSError:
            return
        with raw:
            raw.settimeout(5)
            try:
                with base.wrap_socket(raw, server_side=True) as conn:
                    request = conn.recv(4096)
                    if request.startswith(b"GET / "):
                        body = ("fixture-" + conn.case + "\n").encode()
                        conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                                     + str(len(body)).encode() + b"\r\n\r\n" + body)
            except OSError:
                # The guest closes the connection on certificate rejection.
                continue


def run(ca, fault):
    contexts = fixtures(ca, fault)
    with socket.socket() as listener, socket.socket() as reserve:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        threading.Thread(target=serve, args=(listener, contexts, fault), daemon=True).start()
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
        reserve.close()
        Path("www").mkdir()
        Path("www/index.html").write_bytes(b"x" * 1024)
        cmd = ["nghttpd", "-a", "127.0.0.1", "-d", "www", "-m", "100", "-w", "16", "-W", "16",
               str(port), "one.key", "one.pem"]
        with subprocess.Popen(cmd, stdout=subprocess.DEVNULL) as server:
            try:
                for _ in range(100):
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=1):
                            break
                    except OSError:
                        time.sleep(.02)
                result = subprocess.check_output(
                    ["h2load", "-n", "100", "-m", "100", "-c", "1", "-w", "16", "-W", "16",
                     f"https://127.0.0.1:{port}/"], text=True, timeout=15)
                if "100 succeeded" not in result or "100 2xx" not in result or "protocol: h2" not in result:
                    raise ValueError(result)
                http = listener.getsockname()[1]
                print(http, http if fault == "alpn" else port, flush=True)
                sys.stdin.read()
            finally:
                server.terminate()


if __name__ == "__main__":
    root = str(Path(sys.argv[1]).resolve() / "ca")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        os.chdir(directory)
        run(root, os.getenv("STAFETO_TLS_BREAK"))
