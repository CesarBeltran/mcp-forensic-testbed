#!/usr/bin/env python3
"""
AgentDFIR Phase 2 piece 2 — external anchor receiver (runs on VM-forensics).

A separate trust domain that witnesses the HEAD hash of a custody chain. It
exists so that a HEAD anchored BEFORE a host compromise cannot be altered by an
attacker who later controls VM-victim: a rebuilt chain (new log + new sidecar +
new head) will have a HEAD that does not match the one already witnessed here.
This is what defeats the "replace all three files" attack and tail truncation.

It does two things on each anchor:
  1. Appends an immutable record {recv_ts, remote_addr, head_hash, ...} to
     anchor_store.jsonl  (the witness log, on the trusted domain).
  2. Returns an Ed25519-SIGNED receipt, so the anchor is verifiable OFFLINE by
     anyone holding the public key (e.g. a reviewer with the evidence bundle),
     without access to this host.

Key handling: the Ed25519 private key is generated SEPARATELY (anchor_keygen.py),
kept under your control as a 0600 file, and only LOADED here -- the server never
creates it and refuses to start without it. The private key never leaves this
machine; the victim host never sees it (a key on the attacked host gives no
protection). Publish the .pub (hex) with the paper's artifact so verification is
independent of this lab. In production this key would live in a vault/HSM -- a
deployment hardening noted in the paper, not a change to the trust boundary.

References: Schneier & Kelsey (USENIX 1998); Crosby & Wallach (USENIX 2009);
Agent Flight Recorder (anchoring modes), HANSARD (cross-domain federation).

Usage (on VM-forensics):
  python3 anchor_keygen.py --key anchor_ed25519.key       # once, generates the key pair
  python3 anchor_server.py --key anchor_ed25519.key       # listens on 0.0.0.0:9100
  python3 anchor_server.py --key anchor_ed25519.key --port 9100 --store ./anchor_store.jsonl

Endpoints:
  POST /anchor   body = the .head.json content   -> signed receipt JSON
  GET  /pubkey   -> {"key_id":..., "pubkey_hex":..., "algo":"ed25519"}
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.exceptions import InvalidSignature  # noqa: F401 (documents dep)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

REQUIRED = ("head_hash", "session_id", "source", "n_events")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _canon(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def load_key(key_path: str):
    """Load the Ed25519 private key from an explicit file. Does NOT generate one.

    Key management is deliberately separate from the service: generate the key
    once with anchor_keygen.py, keep the private file under your control (0600),
    and point the server at it. The server refuses to start without it.
    """
    if not os.path.exists(key_path):
        raise SystemExit(
            f"error: private key not found: {key_path}\n"
            f"       generate it first:  python3 anchor_keygen.py --key {key_path}"
        )
    with open(key_path, "r", encoding="utf-8") as fh:
        priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(fh.read().strip()))
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    key_id = hashlib.sha256(pub_raw).hexdigest()[:16]
    return priv, pub_raw.hex(), key_id


class Handler(BaseHTTPRequestHandler):
    priv = None
    pubkey_hex = ""
    key_id = ""
    store_path = "anchor_store.jsonl"

    def _send(self, code: int, obj: dict) -> None:
        body = (_canon(obj) + "\n").encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.rstrip("/") == "/pubkey":
            self._send(200, {"algo": "ed25519", "key_id": self.key_id, "pubkey_hex": self.pubkey_hex})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path.rstrip("/") != "/anchor":
            self._send(404, {"error": "not found"})
            return
        try:
            n = int(self.headers.get("Content-Length", 0))
            head = json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception as e:
            self._send(400, {"error": f"bad body: {e!r}"})
            return
        missing = [k for k in REQUIRED if k not in head]
        if missing:
            self._send(400, {"error": f"missing fields: {missing}"})
            return

        recv_ts = _utc_now()
        remote = self.client_address[0]
        # 1) append to the immutable witness log on this trusted domain
        witness = {
            "recv_ts": recv_ts,
            "remote_addr": remote,
            "head_hash": head["head_hash"],
            "session_id": head["session_id"],
            "source": head["source"],
            "n_events": head["n_events"],
            "genesis": head.get("genesis"),
        }
        with open(self.store_path, "a", encoding="utf-8") as fh:
            fh.write(_canon(witness) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

        # 2) build and sign the receipt (signature covers all fields except itself)
        receipt = {
            "anchor_host": socket.gethostname(),
            "anchored_ts": recv_ts,
            "head_hash": head["head_hash"],
            "key_id": self.key_id,
            "n_events": head["n_events"],
            "session_id": head["session_id"],
            "source": head["source"],
        }
        sig = self.priv.sign(_canon(receipt).encode("utf-8")).hex()
        receipt["signature"] = sig
        self._send(200, receipt)

    def log_message(self, fmt, *args):
        print(f"[anchor] {self.address_string()} {fmt % args}")


def main() -> int:
    ap = argparse.ArgumentParser(description="AgentDFIR external anchor receiver (VM-forensics)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=9100)
    ap.add_argument("--key", default="anchor_ed25519.key",
                    help="path to the PRIVATE key file (generate with anchor_keygen.py)")
    ap.add_argument("--store", default="anchor_store.jsonl")
    args = ap.parse_args()

    priv, pub_hex, key_id = load_key(args.key)
    Handler.priv = priv
    Handler.pubkey_hex = pub_hex
    Handler.key_id = key_id
    Handler.store_path = args.store

    print(f"[anchor] key_id={key_id}")
    print(f"[anchor] pubkey_hex={pub_hex}   (publish this with the artifact)")
    print(f"[anchor] witness log: {args.store}")
    print(f"[anchor] listening on {args.host}:{args.port}  (POST /anchor, GET /pubkey)")
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
