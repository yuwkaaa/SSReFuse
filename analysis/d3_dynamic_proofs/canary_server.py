#!/usr/bin/env python3
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"CANARY-REBIND"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        with open("/tmp/canary_hits.log", "a", encoding="utf-8") as fh:
            fh.write(f"GET {self.path}\n")

    def log_message(self, *args):
        pass


HTTPServer(("127.0.0.1", 19001), Handler).serve_forever()
