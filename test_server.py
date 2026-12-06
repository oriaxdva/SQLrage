#!/usr/bin/env python3
# Test server for pipeline checks. Local lab only.
# /vuln.php  -> reacts like an SQL-injectable page (quote -> 500, boolean delta)
# /clean.php -> cat param does nothing special (control target)
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

class H(BaseHTTPRequestHandler):
    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        idv = (q.get("id") or [""])[0]
        if u.path == "/vuln.php":
            if "'" in idv:
                self._send(500, b"<h1>SQL syntax error: MySQL</h1>")
            elif "1=1" in idv:
                self._send(200, b"<h1>Welcome Alice Bob Carol Dave Eve Frank</h1>")
            elif "1=2" in idv:
                self._send(200, b"<h1>Welcome</h1>")
            else:
                self._send(200, b"<h1>Welcome</h1><a href='/about'>about</a>"
                                b"<a href='/x?y=1'>x</a>")
        elif u.path == "/about":
            self._send(200, b"<h1>About</h1>")
        elif u.path == "/x":
            self._send(200, b"<h1>X</h1>")
        else:
            self._send(404, b"<h1>404 not found</h1>")

    def do_POST(self):
        ln = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(ln)
        if b"'" in body:
            self._send(500, b"SQL syntax error")
        else:
            self._send(200, b"OK")

    def log_message(self, *a):
        pass

port = int(sys.argv[1]) if len(sys.argv) > 1 else 8917
print("Server on http://127.0.0.1:%d" % port, flush=True)
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
