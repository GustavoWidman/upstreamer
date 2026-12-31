"""Idle-connection client: opens N TLS keep-alive connections, sends one
request on each, holds them idle, then checks each still answers. With
`--over tcp` the connections have no TLS, and with `--over udp` each is a
client with a socket of its own that sends a datagram and gets it back.

wrk cannot do this: its delay() hook also runs before a connection's first
request, so connections would open and never send anything.

Prints `BENCH_IDLE_READY ...` once every connection has its first response,
and `BENCH_IDLE_RESULT {json}` at the end. With `--gate`, it prints
`BENCH_IDLE_WAITING` once started and opens nothing until a line arrives on
stdin, so a caller can read the server's memory with this process already
running: its shared libraries are then mapped on both sides of the reading.
"""

import argparse
import asyncio
import json
import resource
import ssl
import sys
import time

# bench-origin sends a datagram of zeros back as it is.
DATAGRAM = bytes(64)
RESEND_S = 1


async def request(reader, writer, host_header: str, path: str, last: bool = False) -> int:
    """One request. After the `last` one the other side closes, so the connection holds no port here
    or at a proxy that passed it on."""
    close = "Connection: close\r\n" if last else ""
    writer.write(f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\n{close}\r\n".encode())
    await writer.drain()
    head = await reader.readuntil(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1])
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value)
    await reader.readexactly(length)
    if last:
        await reader.read()
    return status


class DatagramClient(asyncio.DatagramProtocol):
    def __init__(self):
        self.answers: asyncio.Queue[bytes] = asyncio.Queue()

    def datagram_received(self, data, addr):
        self.answers.put_nowait(data)

    async def ask(self, transport) -> int:
        """Sends the datagram until it comes back, as one may get lost."""
        while True:
            transport.sendto(DATAGRAM)
            try:
                return 200 if await asyncio.wait_for(self.answers.get(), RESEND_S) == DATAGRAM else 500
            except TimeoutError:
                continue


async def main(a: argparse.Namespace) -> dict:
    ctx = None
    if a.over == "tls":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["http/1.1"])
    gate = asyncio.Semaphore(a.concurrency)
    host_header = f"{a.sni}:{a.port}"
    errors: dict[str, int] = {}
    statuses: dict[int, int] = {}

    async def connect():
        """An open connection as what sends a request on it, and what it closes with."""
        if a.over == "udp":
            loop = asyncio.get_running_loop()
            transport, client = await loop.create_datagram_endpoint(DatagramClient, remote_addr=(a.host, a.port))
            return lambda last: client.ask(transport), transport
        reader, writer = await asyncio.open_connection(a.host, a.port, ssl=ctx, server_hostname=a.sni if ctx else None)
        return lambda last: request(reader, writer, host_header, a.path, last and not ctx), writer

    async def open_one():
        async with gate:
            try:
                ask, connection = await asyncio.wait_for(connect(), a.timeout)
                status = await asyncio.wait_for(ask(False), a.timeout)
            except Exception as e:
                errors[type(e).__name__] = errors.get(type(e).__name__, 0) + 1
                return None
            statuses[status] = statuses.get(status, 0) + 1
            return ask, connection

    if a.gate:
        print("BENCH_IDLE_WAITING", flush=True)
        await asyncio.get_running_loop().run_in_executor(None, sys.stdin.readline)
    start = time.monotonic()
    conns = [c for c in await asyncio.gather(*(open_one() for _ in range(a.connections))) if c]
    open_s = time.monotonic() - start
    print(f"BENCH_IDLE_READY open={len(conns)} seconds={open_s:.2f}", flush=True)
    await asyncio.sleep(a.hold)

    alive = 0

    async def check(ask):
        nonlocal alive
        try:
            if await asyncio.wait_for(ask(True), a.timeout) == 200:
                alive += 1
        except Exception:
            pass

    await asyncio.gather(*(check(ask) for ask, _ in conns))
    for _, connection in conns:
        connection.close()
    return {
        "connections": a.connections,
        "opened": len(conns),
        "open_seconds": open_s,
        "statuses": statuses,
        "errors": errors,
        "alive_after_hold": alive,
        "hold_seconds": a.hold,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--over", choices=("tls", "tcp", "udp"), default="tls")
    p.add_argument("--sni", default="localhost")
    p.add_argument("--path", default="/bytes/2")
    p.add_argument("--connections", type=int, default=10_000)
    p.add_argument("--concurrency", type=int, default=256, help="handshakes in flight at once")
    p.add_argument("--hold", type=float, default=10)
    p.add_argument("--timeout", type=float, default=30)
    p.add_argument("--gate", action="store_true", help="wait for a line on stdin before opening")
    a = p.parse_args()
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, a.connections + 4096), hard))
    print("BENCH_IDLE_RESULT " + json.dumps(asyncio.run(main(a))), flush=True)
