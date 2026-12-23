"""A UDP relay on 127.0.0.1 between one client and a server, with a bad network in between.

    lossy_relay.py LISTEN_PORT SERVER_PORT LOSS [SEED [SECONDS [REORDER]]]

Every datagram waits 2 ms. LOSS is the share that is dropped, REORDER (0.05 unless given) the
share that waits up to 20 ms more, and one in a hundred is sent twice. The relay ends after
SECONDS when given, and prints how many datagrams it saw and dropped.
"""
import heapq
import random
import select
import socket
import sys
import time

listen, server, loss = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
random.seed(int(sys.argv[4]) if len(sys.argv) > 4 else 1)
end = time.time() + float(sys.argv[5]) if len(sys.argv) > 5 else None
reorder = float(sys.argv[6]) if len(sys.argv) > 6 else 0.05

front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
front.bind(("127.0.0.1", listen))
back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
back.bind(("127.0.0.1", 0))

client = None
queue = []
order = 0
seen = dropped = 0
while end is None or time.time() < end:
    now = time.time()
    while queue and queue[0][0] <= now:
        _, _, sock, data, to = heapq.heappop(queue)
        sock.sendto(data, to)
    wait = max(0, queue[0][0] - now) if queue else 0.2
    for sock in select.select([front, back], [], [], wait)[0]:
        data, sender = sock.recvfrom(65535)
        if sock is front:
            client = sender
            out, to = back, ("127.0.0.1", server)
        elif client is None:
            continue
        else:
            out, to = front, client
        seen += 1
        if random.random() < loss:
            dropped += 1
            continue
        delay = 0.002 + (random.random() * 0.02 if random.random() < reorder else 0)
        for _ in range(2 if random.random() < 0.01 else 1):
            order += 1
            heapq.heappush(queue, (time.time() + delay, order, out, data, to))
print("relayed", seen, "dropped", dropped)
