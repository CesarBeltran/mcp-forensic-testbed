#!/usr/bin/env python3
"""
AgentDFIR Phase 2 piece 2 — anchor client (runs on VM-victim).

Sends the HEAD of a custody chain to the external anchor on VM-forensics and
saves the signed receipt next to the log. Run it right after hashchain.py, so the
HEAD is witnessed in the separate trust domain before any later compromise.

Usage:
  python3 anchor_client.py forensics/runs/.../agent_cb.jsonl --endpoint http://10.20.0.30:9100

Writes:
  <log>.receipt.json   the Ed25519-signed anchor receipt (verify with verify_chain.py --anchor)
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request


def anchor(path: str, endpoint: str, timeout: float) -> int:
    with open(path + ".head.json", "rb") as fh:
        head_bytes = fh.read()
    url = endpoint.rstrip("/") + "/anchor"
    req = urllib.request.Request(url, data=head_bytes,
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            receipt = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        print(f"[anchor] FAILED to reach {url}: {e!r}", file=sys.stderr)
        print("[anchor] is anchor_server.py running on VM-forensics and reachable?", file=sys.stderr)
        return 1

    out = path + ".receipt.json"
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(receipt, sort_keys=True, indent=2) + "\n")

    print(f"[anchor] HEAD anchored: {receipt.get('head_hash')}")
    print(f"         at          : {receipt.get('anchored_ts')} ({receipt.get('anchor_host')})")
    print(f"         key_id      : {receipt.get('key_id')}")
    print(f"         signature   : {'present' if receipt.get('signature') else 'MISSING'}")
    print(f"         wrote       : {out}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="AgentDFIR anchor client (VM-victim)")
    ap.add_argument("path", help="path to the chained log (the .jsonl/.log; reads its .head.json)")
    ap.add_argument("--endpoint", default="http://10.20.0.30:9100", help="anchor server URL")
    ap.add_argument("--timeout", type=float, default=10.0)
    args = ap.parse_args()
    return anchor(args.path, args.endpoint, args.timeout)


if __name__ == "__main__":
    raise SystemExit(main())
