"""The origin of the cache test. GET /<length>/<anything> answers with that many bytes, which the
path decides, and may be stored for an hour. POST answers once the file /tmp/release exists, and
creates /tmp/reached when it begins to wait."""

import hashlib
import http.server
import os
import time


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self, body):
        self.send_response(200)
        self.send_header("Cache-Control", "max-age=3600")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        length = int(self.path.split("/")[1])
        block = hashlib.sha256(self.path.encode()).digest() * 128
        self.answer((block * (length // len(block) + 1))[:length])

    def do_POST(self):
        open("/tmp/reached", "w").close()
        while not os.path.exists("/tmp/release"):
            time.sleep(0.05)
        self.answer(b"done")


http.server.ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
