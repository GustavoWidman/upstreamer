"""An aioquic client for `quic_serve`: downloads over `hq-interop` on one connection.

    hq_client.py PORT BYTES COUNT

It fetches 1000 bytes, then COUNT downloads of BYTES bytes at once, and while they run it
updates its keys twice, moves to another of the server's connection ids and pings. It prints
`ok` when every download came back whole.
"""
import asyncio
import ssl
import sys

from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, StreamDataReceived


class Hq(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.got = {}
        self.done = {}

    def quic_event_received(self, event):
        if isinstance(event, StreamDataReceived):
            assert event.data.count(b"x") == len(event.data)
            self.got[event.stream_id] = self.got.get(event.stream_id, 0) + len(event.data)
            if event.end_stream:
                self.done[event.stream_id].set_result(self.got[event.stream_id])
        elif isinstance(event, ConnectionTerminated):
            for waiting in self.done.values():
                if not waiting.done():
                    waiting.set_exception(RuntimeError(f"closed: {event.error_code} {event.reason_phrase}"))

    def get(self, size):
        stream = self._quic.get_next_available_stream_id()
        self.done[stream] = asyncio.get_event_loop().create_future()
        self._quic.send_stream_data(stream, b"GET /%d\r\n" % size, end_stream=True)
        self.transmit()
        return self.done[stream]


async def main(port, size, count):
    config = QuicConfiguration(is_client=True, alpn_protocols=["hq-interop"], server_name="example.test")
    config.verify_mode = ssl.CERT_NONE
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Hq) as client:
        assert await client.get(1000) == 1000
        downloads = [client.get(size) for _ in range(count)]
        await asyncio.sleep(0.05)
        client._quic.request_key_update()
        client.transmit()
        await asyncio.sleep(0.05)
        client._quic.change_connection_id()
        client.transmit()
        await client.ping()
        await asyncio.sleep(0.05)
        client._quic.request_key_update()
        client.transmit()
        sizes = await asyncio.wait_for(asyncio.gather(*downloads), 60)
        assert all(got == size for got in sizes), sizes
        assert await client.get(77) == 77
        await client.ping()
        print("ok", count, "x", size)


asyncio.run(main(int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])))
