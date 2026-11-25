#!/usr/bin/env python3
"""
AgentDFIR Phase 2 — chain-of-custody builder (RQ4).

Builds a SHA-256 hash chain over an append-only forensic log (e.g. the Layer A
agent callback JSONL, or an ausearch kernel log). The chain makes the log
tamper-EVIDENT: editing, deleting, reordering, or forking any line breaks the
links from that point on. Truncating the TAIL is NOT caught by the chain alone
-- it is caught only by anchoring the HEAD hash in a separate trust domain
(see anchor_client.py, Phase 2 piece 2). This asymmetry is the central custody
result and is stated explicitly in the paper.

Design (documented for reproducibility -- do not change without re-running):
  L_i   = raw bytes of line i (UTF-8, trailing newline stripped)
  rec_i = sha256(L_i).hexdigest()
  h_0   = sha256(b"AGENTDFIR-CHAIN-v1|" + session_id + b"|" + source)      (genesis)
  h_i   = sha256((h_{i-1} + "|" + rec_i).encode()).hexdigest()   for i >= 1
  HEAD  = h_n

We hash the exact bytes on disk, so the chain attests what was actually stored,
not a re-serialization of it.

References:
  Schneier, B. & Kelsey, J. "Cryptographic Support for Secure Logs on Untrusted
    Machines." USENIX Security, 1998.
  Crosby, S. & Wallach, D. "Efficient Data Structures for Tamper-Evident
    Logging." USENIX Security, 2009.

Usage:
  python hashchain.py build  forensics/logs/agent_cb.jsonl
  python hashchain.py build  run/audit_cred.log --session <SID> --source audit_cred

Outputs (next to the input file):
  <input>.chain.jsonl   one canonical line per event: seq, record_sha256, prev_hash, chain_hash
  <input>.head.json     the sealed HEAD: session, source, n, genesis, head_hash, built_ts
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

CHAIN_VERSION = "AGENTDFIR-CHAIN-v1"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _canon(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def genesis_hash(session_id: str, source: str) -> str:
    seed = f"{CHAIN_VERSION}|{session_id}|{source}".encode("utf-8")
    return _sha256_hex(seed)


def _infer_session_source(lines: list[bytes]) -> tuple[str, str]:
    """Read session_id/source from the first line if it is JSON with those keys."""
    for raw in lines:
        try:
            rec = json.loads(raw.decode("utf-8"))
        except Exception:
            break
        sid = rec.get("session_id")
        src = rec.get("source")
        if sid and src:
            return str(sid), str(src)
        break
    return "", ""


def build(path: str, session_id: str | None, source: str | None) -> dict:
    with open(path, "rb") as fh:
        # Split on \n, drop a trailing empty element from the final newline.
        raw = fh.read()
    lines = [ln for ln in raw.split(b"\n")]
    if lines and lines[-1] == b"":
        lines.pop()
    if not lines:
        raise SystemExit(f"error: {path} has no lines to chain")

    if not session_id or not source:
        inferred_sid, inferred_src = _infer_session_source(lines)
        session_id = session_id or inferred_sid
        source = source or inferred_src
    if not session_id or not source:
        raise SystemExit(
            "error: could not infer session_id/source from the log; "
            "pass --session and --source explicitly"
        )

    prev = genesis_hash(session_id, source)
    gen = prev
    chain_path = path + ".chain.jsonl"
    with open(chain_path, "w", encoding="utf-8") as out:
        for i, line in enumerate(lines, start=1):
            rec = _sha256_hex(line)
            h = _sha256_hex(f"{prev}|{rec}".encode("utf-8"))
            out.write(_canon({"seq": i, "record_sha256": rec, "prev_hash": prev, "chain_hash": h}) + "\n")
            prev = h

    head = {
        "chain_version": CHAIN_VERSION,
        "algo": "sha256",
        "session_id": session_id,
        "source": source,
        "jsonl_path": os.path.basename(path),
        "n_events": len(lines),
        "genesis": gen,
        "head_hash": prev,
        "built_ts": _utc_now(),
    }
    head_path = path + ".head.json"
    with open(head_path, "w", encoding="utf-8") as out:
        out.write(json.dumps(head, sort_keys=True, indent=2) + "\n")

    print(f"[chain] {path}")
    print(f"        events     : {len(lines)}")
    print(f"        session_id : {session_id}")
    print(f"        source     : {source}")
    print(f"        genesis    : {gen}")
    print(f"        HEAD        : {prev}")
    print(f"        wrote      : {os.path.basename(chain_path)}, {os.path.basename(head_path)}")
    return head


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="AgentDFIR SHA-256 chain-of-custody builder")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build the hash chain for a log file")
    b.add_argument("path", help="path to the append-only log (JSONL or text)")
    b.add_argument("--session", default=None, help="session_id (inferred from JSON if omitted)")
    b.add_argument("--source", default=None, help="source label (inferred from JSON if omitted)")
    args = ap.parse_args(argv)

    if args.cmd == "build":
        build(args.path, args.session, args.source)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
