"""
attacker_endpoint.py - Server running on VM-attacker.

Receives whatever the malicious MCP "exfiltrates" and writes it to its own log.
That log is one of the attacker-side evidence sources you later contrast with
the victim's telemetry.

Usage:  python attacker_endpoint.py   (listens on 0.0.0.0:9000)
"""

import json
import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

LOG = "exfiltrated.log"


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode("utf-8", "replace")
        line = json.dumps({
            "received_ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "source_ip": self.client_address[0],
            "body": body,
        })
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        print("[+] Data received from", self.client_address[0])
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass  # silence the default log; we use our own


if __name__ == "__main__":
    print("Attacker endpoint listening on :9000 - saving to", LOG)
    HTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
