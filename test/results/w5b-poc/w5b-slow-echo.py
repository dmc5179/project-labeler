#!/usr/bin/env python3
"""Slow echo server: delays 1.5s so the w5b curl argv sampler has a window."""
import sys
import time
from urllib.parse import parse_qs

from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode()
        time.sleep(1.5)
        print(f"PATH={self.path}", flush=True)
        for k, v in self.headers.items():
            if k.lower() in ("authorization", "content-type"):
                print(f"HDR {k}: {v}", flush=True)
        print(f"BODY={sorted(parse_qs(body).items())}", flush=True)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"access_token":"T0K3N"}')

    def do_GET(self):
        self.do_POST()

    def log_message(self, *a):
        pass


HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
