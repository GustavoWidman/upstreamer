#!/usr/bin/env python3
"""Upgrades a running proxy from a release to this tree's program, and back.

    upgrade-release.py <the release's program> <this tree's program>

Each upgrade replaces the program's file and runs `upstreamer reload`, as a host does. New
connections are made all the while and none may fail, over HTTP or TLS. A tunnel opened before the
first upgrade goes on after the last. A cached page stays right, kept or fetched again: the versions
may store responses in different forms.
"""
import http.client
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HTTP, HTTPS, ORIGIN = 18180, 18543, 18181
PAGE = b"a page to keep\n" * 1000
CONFIG = """
version = 1
workers = 2
listen.http = ["127.0.0.1:{http}"]
listen.https = ["127.0.0.1:{https}"]
timeouts.shutdown = "2s"

[[sites]]
name = "plain"
hosts = ["*"]
routes = [{{ proxy = {{ to = "http://127.0.0.1:{origin}", cache = true }} }}]

[[sites]]
name = "tls"
hosts = ["app.test"]
# Neither file exists, so the site gets a self-signed certificate.
tls = {{ cert = "{dir}/cert.pem", key = "{dir}/key.pem" }}
routes = [{{ proxy = "http://127.0.0.1:{origin}" }}]
"""


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = -1
    fetched = 0

    def do_GET(self):
        if self.headers.get("Upgrade"):
            self.send_response(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "echo")
            self.end_headers()
            self.wfile.flush()
            while data := self.connection.recv(4096):
                self.connection.sendall(data)
            self.close_connection = True
            return
        Origin.fetched += self.path == "/page"
        self.send_response(200)
        self.send_header("Cache-Control", "max-age=600" if self.path == "/page" else "no-store")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *_):
        pass


def connect(tls):
    sock = socket.create_connection(("127.0.0.1", HTTPS if tls else HTTP), timeout=10)
    if not tls:
        return sock
    context = ssl._create_unverified_context()
    return context.wrap_socket(sock, server_hostname="app.test")


def get(path, tls=False):
    connection = http.client.HTTPConnection("app.test" if tls else "plain.test")
    connection.sock = connect(tls)
    connection.request("GET", path, headers={"Connection": "close"})
    response = connection.getresponse()
    assert (response.status, response.read()) == (200, PAGE), f"{path}: {response.status}"


class Tunnel:
    def __init__(self, tls):
        self.name = "TLS" if tls else "plain"
        self.sock = connect(tls)
        host = b"app.test" if tls else b"plain.test"
        self.sock.sendall(
            b"GET /echo HTTP/1.1\r\nHost: " + host + b"\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n"
        )
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            head += self.sock.recv(1)
        assert head.startswith(b"HTTP/1.1 101 "), head

    def echoes(self, text):
        self.sock.sendall(text)
        got = b""
        while len(got) < len(text):
            data = self.sock.recv(4096)
            assert data, f"the {self.name} tunnel was cut"
            got += data
        assert got == text, got


class Load(threading.Thread):
    """One new connection after another."""

    def __init__(self, tls):
        super().__init__(daemon=True)
        self.tls, self.served, self.failures, self.done = tls, 0, [], False

    def run(self):
        while not self.done:
            try:
                get("/any", self.tls)
                self.served += 1
            except Exception as error:
                self.failures.append(repr(error))


def eventually(what, holds, seconds=20):
    end = time.monotonic() + seconds
    while not holds():
        assert time.monotonic() < end, f"not within {seconds} s: {what}"
        time.sleep(0.05)


def answers():
    try:
        get("/any")
        return True
    except OSError:
        return False


def running(config):
    """The processes that serve `config`, by pid, with the version of the program each runs."""
    found = {}
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            if str(config).encode() in (entry / "cmdline").read_bytes().split(b"\0"):
                version = subprocess.check_output([entry / "exe", "--version"], text=True)
                found[int(entry.name)] = version.strip()
        except (OSError, subprocess.CalledProcessError):
            pass  # It ended meanwhile.
    return found


def main(release, tree):
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", ORIGIN), Origin).serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as name:
        directory = Path(name)
        config, program, asks = directory / "config.toml", directory / "upstreamer", directory / "reload"
        config.write_text(CONFIG.format(http=HTTP, https=HTTPS, origin=ORIGIN, dir=directory))

        def install(version):
            shutil.copy(version, directory / "next")
            os.rename(directory / "next", program)

        install(release)
        first = subprocess.Popen([program, "run", "--config", config, "--reload-socket", asks])
        try:
            eventually("an answer", answers)
            get("/page")
            tunnels = [Tunnel(tls) for tls in (False, True)]
            loads = [Load(tls) for tls in (False, True)]
            for load in loads:
                load.start()
            for version in (tree, release):
                (before, was), = running(config).items()
                fetched = Origin.fetched
                install(version)
                subprocess.run([program, "reload", "--reload-socket", asks], check=True, timeout=60)
                if before == first.pid:
                    first.wait(20)
                eventually("the old process ends", lambda: before not in running(config))
                (_, now), = running(config).items()
                for tunnel in tunnels:
                    tunnel.echoes(f"through {now}".encode())
                get("/page")
                kept = "kept" if Origin.fetched == fetched else "started empty"
                print(f"ok: {was} -> {now}, both tunnels went on, the cache {kept}", flush=True)
            for load in loads:
                load.done = True
                load.join()
                assert not load.failures, f"{len(load.failures)} requests failed: {load.failures[:3]}"
            print(f"ok: {sum(load.served for load in loads)} connections meanwhile, none failed")
        finally:
            for pid in running(config):
                os.kill(pid, 9)


if __name__ == "__main__":
    main(*(Path(argument).resolve() for argument in sys.argv[1:]))
