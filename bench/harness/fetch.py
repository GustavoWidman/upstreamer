"""Fetches a scenario's response a number of times over one keep-alive HTTP/1.1 connection, with
the headers the load sends, and prints each answer whole, as a line of JSON.

The load generators count bytes and do not keep a body, so this is how the harness reads what a
server answers. The runner starts it in the client's network namespace (Runner.check_answer).
"""

import argparse
import base64
import http.client
import json
import socket
import ssl


def main(a: argparse.Namespace) -> None:
    sock = socket.create_connection((a.connect, a.port), a.timeout)
    if a.tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        sock = ctx.wrap_socket(sock, server_hostname=a.host)
    # The Host header is the load's, port included: it is part of a cache's key.
    conn = http.client.HTTPConnection(a.host, a.port)
    conn.sock = sock
    conn.auto_open = 0
    for _ in range(a.requests):
        conn.request("GET", a.path, headers={"Accept-Encoding": a.encoding})
        r = conn.getresponse()
        body = r.read()
        print(json.dumps({"status": r.status, "headers": r.getheaders(), "body": base64.b64encode(body).decode()}))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--connect", required=True, help="the address to connect to")
    p.add_argument("--host", required=True, help="the host the requests name")
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--tls", action="store_true")
    p.add_argument("--path", required=True)
    p.add_argument("--encoding", required=True, help="the Accept-Encoding header")
    p.add_argument("--requests", type=int, default=1)
    p.add_argument("--timeout", type=float, default=10)
    main(p.parse_args())
