"""Sends datagrams of several sizes to the host and port in its arguments, and fails unless each
comes back whole and in order."""

import os
import socket
import sys

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(10)
sock.connect((sys.argv[1], int(sys.argv[2])))
for size in [1, 0, 1200, 1472, 1473, 8000, 60000]:
    # What is on its way at once fits into every socket's buffer.
    burst = [os.urandom(size) for _ in range(max(1, min(20, 40_000 // max(size, 1))))]
    for datagram in burst:
        sock.send(datagram)
    for datagram in burst:
        assert sock.recv(65536) == datagram, f"a datagram of {size} bytes"
