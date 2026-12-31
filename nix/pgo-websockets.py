"""Messages over WebSockets through the proxy at two ports, the second with TLS, to an echo:

pgo-websockets.py ROUNDS PORT TLS-PORT
"""

import socket
import ssl
import sys

CONNECTIONS = 32
OPEN = (
    b"GET /echo HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
    b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
)


def frame(payload, masked):
    # A mask of zeros leaves the payload as it is.
    bit, mask = (0x80, bytes(4)) if masked else (0, b"")
    size = len(payload)
    length = bytes([bit | size]) if size < 126 else bytes([bit | 126]) + size.to_bytes(2)
    return b"\x82" + length + mask + payload


def receive(conn, size):
    data = b""
    while len(data) < size:
        data += conn.recv(size - len(data)) or sys.exit("a WebSocket was cut")
    return data


def connect(port, tls):
    conn = socket.create_connection(("127.0.0.1", port), timeout=10)
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if tls:
        conn = tls.wrap_socket(conn, server_hostname="localhost")
    conn.sendall(OPEN)
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        head += receive(conn, 1)
    if not head.startswith(b"HTTP/1.1 101 "):
        sys.exit(f"no WebSocket: {head}")
    return conn


rounds, *ports = map(int, sys.argv[1:])
tls = ssl.create_default_context()
tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE
for port, over in zip(ports, (None, tls), strict=True):
    conns = [connect(port, over) for _ in range(CONNECTIONS)]
    for size in (64, 1024, 16384):
        message, answer = (frame(bytes(size), masked) for masked in (True, False))
        for _ in range(rounds):
            for conn in conns:
                conn.sendall(message)
            for conn in conns:
                if receive(conn, len(answer)) != answer:
                    sys.exit("another message came back")
