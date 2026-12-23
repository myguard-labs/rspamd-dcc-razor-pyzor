"""Fake gozer for the install tests: logs each request, reports a hit on every network."""
import http.server
import sys

LOG = sys.argv[1]
ANSWER = (b'{"dcc":{"action":"reject","bulk":16777200},'
          b'"razor":{"hit":true},"pyzor":{"count":42,"wl":0}}')


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        subject = next((line[9:].decode() for line in body.splitlines()
                        if line.startswith(b"Subject: ")), "-")
        with open(LOG, "a", encoding="utf-8") as log:
            print(self.path, self.headers.get("X-DRP-Token", "-"), subject, file=log)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(ANSWER)))
        self.end_headers()
        self.wfile.write(ANSWER)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 8077), Handler)
print("ready", flush=True)
server.serve_forever()
