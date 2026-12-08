#!/usr/bin/env python3
"""Internal canary for the Juice Shop SSRF proof.

The canary is on the same Docker network as Juice Shop and is not published to
the host. A request in /logs/canary.log therefore proves that the Juice Shop
server, not the PoC container, made the outbound request.
"""
from __future__ import annotations

import base64
import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LOG = Path("/logs/canary.log")
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y9Z1ZkAAAAASUVORK5CYII="
)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler API
        line = (
            f"{datetime.datetime.now(datetime.UTC).isoformat()} "
            f"{self.client_address[0]} {self.path} "
            f"ua={self.headers.get('User-Agent', '')!r}"
        )
        print(line, flush=True)
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with LOG.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        self.send_response(200)
        self.send_header("Content-Type", "image/png")
        self.send_header("Content-Length", str(len(PNG)))
        self.end_headers()
        self.wfile.write(PNG)

    def log_message(self, *_args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
