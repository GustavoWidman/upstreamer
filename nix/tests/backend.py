"""Upstream for the proxy tests: /ws echoes WebSocket text messages, a path ending in /fields
answers the request's fields as a JSON list of pairs, one ending in /zeros answers as many zero
bytes as the `size` in its query, and every other path answers "backend <method> <path>", after as
many seconds as a `wait` in its query says. On the same UDP port it sends datagrams back."""

import asyncio
import sys

from aiohttp import WSMsgType, web


async def echo(request):
    socket = web.WebSocketResponse()
    await socket.prepare(request)
    async for message in socket:
        if message.type == WSMsgType.TEXT:
            await socket.send_str(message.data)
    return socket


async def answer(request):
    wait = float(request.query.get("wait", 0))
    if wait:
        print(f"holding {request.path} for {wait:g} s", flush=True)
        await asyncio.sleep(wait)
    if request.path.endswith("/fields"):
        return web.json_response([list(field) for field in request.headers.items()])
    if request.path.endswith("/zeros"):
        return web.Response(body=bytes(int(request.query["size"])))
    return web.Response(text=f"backend {request.method} {request.path_qs}")


class Datagrams(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)


async def datagrams(app):
    loop = asyncio.get_running_loop()
    address = (sys.argv[1], int(sys.argv[2]))
    transport, _ = await loop.create_datagram_endpoint(Datagrams, local_addr=address)
    yield
    transport.close()


app = web.Application()
app.cleanup_ctx.append(datagrams)
app.router.add_get("/ws", echo)
app.router.add_route("*", "/{tail:.*}", answer)
web.run_app(app, host=sys.argv[1], port=int(sys.argv[2]))
