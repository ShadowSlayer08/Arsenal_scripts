#!/usr/bin/env python3
"""testapp.py — a tiny, deliberately-weak local app used ONLY by tests/run.sh.

Binds 127.0.0.1 so the analysers can be exercised offline (no external target).
It is intentionally insecure (missing headers, reflected params, exposed paths,
GraphQL introspection, a redirect, an SSTI/LFI-signature responder) so the
scanners' detections can be asserted. Never deploy it.

  python3 tests/testapp.py [port]      # default 8771
"""
import sys
import http.server
import socketserver
from urllib.parse import urlparse, parse_qs


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _s(self, code, body, ct="text/html", loc=None, cookie=None):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if loc:
            self.send_header("Location", loc)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body.encode())

    def _authed(self):
        return "session=valid" in self.headers.get("Cookie", "")

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode() if n else ""
        if u.path == "/graphql":
            if "__schema" in raw:
                self._s(200, '{"data":{"__schema":{"queryType":{"name":"Query"}}}}', "application/json")
            else:
                self._s(400, '{"errors":["bad"]}', "application/json")
        elif u.path == "/login":
            # weak session cookie: no HttpOnly/Secure/SameSite, no __Host- prefix
            self._s(200, "<html><body>welcome</body></html>", cookie="session=valid; Path=/")
        else:
            self._s(404, "nope")

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/":
            self._s(200, '<html><head><title>Test App</title></head><body>'
                         '<form method=post action=/login><input type=password name=pw></form>'
                         '<a href="/search?q=hi">s</a><a href="/app.js">j</a><a href="/profile?id=1">p</a>'
                         '<a href="/render?tpl=x">r</a><a href="/go?url=x">g</a><a href="/read?file=x">f</a></body></html>')
        elif u.path == "/search":
            v = q.get("q", [""])[0]
            self._s(200, ("SQL syntax error near '%s'" % v) if "'" in v else "results %s" % v)
        elif u.path == "/render":
            self._s(200, "tpl=%s" % q.get("tpl", [""])[0].replace("{{7*7}}", "49"))
        elif u.path == "/read":
            f = q.get("file", [""])[0]
            self._s(200, "root:x:0:0:root:/root:/bin/bash\n" if "etc/passwd" in f else "file %s" % f)
        elif u.path == "/go":
            self._s(302, "redirecting", "text/html", loc=q.get("url", [""])[0])
        elif u.path == "/profile":
            self._s(200, "profile %s" % q.get("id", [""])[0])
        elif u.path == "/graphql":
            self._s(200, "POST a query")
        elif u.path == "/swagger.json":
            self._s(200, '{"openapi":"3.0.0","paths":{}}', "application/json")
        elif u.path == "/.git/HEAD":
            self._s(200, "ref: refs/heads/main\n", "text/plain")
        elif u.path == "/robots.txt":
            self._s(200, "User-agent: *\nDisallow: /admin\n", "text/plain")
        elif u.path == "/app.js":
            # includes the canonical AWS *example* key so secret detection can be tested
            self._s(200, 'fetch("/api/users?role=admin"); var k="AKIAIOSFODNN7EXAMPLE";', "application/javascript")
        elif u.path == "/login":
            self._s(200, '<html><head><title>Login</title></head><body>'
                         '<form method=post action=/login><input type=password name=password></form></body></html>')
        elif u.path in ("/account", "/settings", "/api/me", "/logout"):
            # authenticated area: only the session cookie unlocks it
            if not self._authed():
                self._s(302, "redirecting", loc="/login")
            elif u.path == "/api/me":
                self._s(200, '{"user":"alice","role":"admin"}', "application/json")
            elif u.path == "/logout":
                self._s(200, "<html><body>bye</body></html>")  # intentionally does NOT invalidate
            elif u.path == "/settings":
                self._s(200, '<html><body>settings <a href="/api/me">me</a></body></html>',
                        cookie="session=valid; Path=/")
            else:  # /account — weak reissued cookie + no-CSRF form + authed links
                self._s(200, '<html><head><title>Account</title></head><body>'
                             '<a href="/settings">settings</a> <a href="/api/me">api</a>'
                             '<form method=post action=/account/update>'
                             '<input type=text name=email><input type=submit></form></body></html>',
                        cookie="session=valid; Path=/")
        else:
            self._s(404, "not found")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8771
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", port), H) as s:
        s.serve_forever()
