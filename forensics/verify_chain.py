#!/usr/bin/env python3
"""
AgentDFIR Phase 2 — chain-of-custody verifier (RQ4).

Recomputes the SHA-256 hash chain straight from the log bytes and checks it
against the sidecar, the sealed HEAD, and (optionally) the external anchor
receipt. Prints the FIRST broken link, so a tamper is localized, not just
flagged.

Four independent checks (each can pass or fail on its own):
  [1] internal  : recomputed chain from the .jsonl == the .chain.jsonl sidecar
  [2] sealed    : recomputed HEAD == the HEAD in .head.json
  [3] length    : event count on disk == n_events in .head.json
  [4] anchor    : sealed HEAD == the head_hash in the anchor receipt (if given)

Why all four: the chain alone catches edit / delete-in-middle / reorder / fork
(a link breaks). TAIL TRUNCATION is different -- an attacker who also rebuilds
the sidecar and .head.json produces an internally consistent chain. Only the
external anchor [4] exposes it, because the attacker cannot alter the HEAD
already stored in the separate trust domain. This is the paper's custody claim.

Usage:
  python verify_chain.py forensics/logs/agent_cb.jsonl
  python verify_chain.py forensics/logs/agent_cb.jsonl --anchor anchors/<sid>_agent_cb.receipt.json

Exit code 0 iff every applicable check passes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys

CHAIN_VERSION = "AGENTDFIR-CHAIN-v1"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def genesis_hash(session_id: str, source: str) -> str:
    return _sha256_hex(f"{CHAIN_VERSION}|{session_id}|{source}".encode("utf-8"))


def _read_lines(path: str) -> list[bytes]:
    with open(path, "rb") as fh:
        raw = fh.read()
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    return lines


def _verify_sig(receipt: dict, pubkey_path: str) -> tuple[bool, str]:
    """Verify the Ed25519 signature on an anchor receipt with a TRUSTED pubkey.

    The trusted key must be supplied out-of-band (published with the artifact),
    never taken from the receipt itself -- a forged receipt would carry a forged
    key. We also confirm the receipt's key_id matches the trusted key.
    """
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except Exception:
        return True, "SKIPPED (cryptography not installed)"
    with open(pubkey_path, encoding="utf-8") as fh:
        pub_hex = fh.read().strip()
    pub_raw = bytes.fromhex(pub_hex)
    key_id = hashlib.sha256(pub_raw).hexdigest()[:16]
    r = dict(receipt)
    sig = r.pop("signature", None)
    if not sig:
        return False, "FAIL (no signature in receipt)"
    if r.get("key_id") and r["key_id"] != key_id:
        return False, f"FAIL (key_id mismatch: receipt {r.get('key_id')} vs trusted {key_id})"
    msg = json.dumps(r, sort_keys=True, separators=(",", ":")).encode("utf-8")
    try:
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(bytes.fromhex(sig), msg)
        return True, f"VALID (key_id {key_id})"
    except InvalidSignature:
        return False, "FAIL (invalid signature)"
    except Exception as e:
        return False, f"FAIL ({e!r})"


def verify(path: str, anchor: str | None, pubkey: str | None) -> bool:
    lines = _read_lines(path)
    with open(path + ".head.json", encoding="utf-8") as fh:
        head = json.load(fh)
    with open(path + ".chain.jsonl", encoding="utf-8") as fh:
        sidecar = [json.loads(ln) for ln in fh if ln.strip()]

    session_id = head["session_id"]
    source = head["source"]
    gen = genesis_hash(session_id, source)

    ok_internal = True
    ok_genesis = (gen == head.get("genesis"))
    if not ok_genesis:
        print(f"[1] internal  FAIL: genesis mismatch (session/source altered?)")

    prev = gen
    recomputed_head = gen
    first_break = None
    n = min(len(lines), len(sidecar))
    for i in range(n):
        line = lines[i]
        rec = _sha256_hex(line)
        h = _sha256_hex(f"{prev}|{rec}".encode("utf-8"))
        s = sidecar[i]
        if s.get("seq") != i + 1 or s.get("record_sha256") != rec \
                or s.get("prev_hash") != prev or s.get("chain_hash") != h:
            ok_internal = False
            if first_break is None:
                # Diagnose the most likely cause.
                if s.get("record_sha256") != rec:
                    why = "line content changed (edit)"
                elif s.get("prev_hash") != prev:
                    why = "preceding link changed (reorder/delete upstream)"
                else:
                    why = "chain hash changed"
                first_break = (i + 1, why)
            break
        prev = h
        recomputed_head = h

    if first_break:
        seq, why = first_break
        print(f"[1] internal  FAIL at seq {seq}: {why}")
    elif ok_genesis:
        print(f"[1] internal  PASS: {n} links recomputed and matched")

    # [3] length
    disk_n = len(lines)
    sealed_n = head.get("n_events")
    ok_len = (disk_n == sealed_n == len(sidecar))
    if ok_len:
        print(f"[3] length    PASS: {disk_n} events on disk == sealed n_events")
    else:
        print(f"[3] length    FAIL: disk={disk_n}, sidecar={len(sidecar)}, "
              f"sealed n_events={sealed_n} (truncation/append?)")

    # [2] sealed head
    ok_sealed = (recomputed_head == head.get("head_hash")) and ok_internal and ok_genesis and ok_len
    if recomputed_head == head.get("head_hash") and ok_internal and ok_genesis and ok_len:
        print(f"[2] sealed    PASS: recomputed HEAD == .head.json")
    else:
        print(f"[2] sealed    FAIL: recomputed HEAD != sealed HEAD")
        print(f"               recomputed = {recomputed_head}")
        print(f"               sealed     = {head.get('head_hash')}")

    # [4] anchor (+ Ed25519 signature for authenticity)
    ok_anchor = True
    if anchor:
        with open(anchor, encoding="utf-8") as fh:
            receipt = json.load(fh)
        anchored = receipt.get("head_hash")
        ok_hash = (anchored == head.get("head_hash"))
        ok_sig, sig_state = (True, "not checked (no --pubkey)")
        if pubkey:
            ok_sig, sig_state = _verify_sig(receipt, pubkey)
        ok_anchor = ok_hash and ok_sig
        if ok_hash:
            print(f"[4] anchor    {'PASS' if ok_anchor else 'FAIL'}: sealed HEAD matches anchor at "
                  f"{receipt.get('anchored_ts', '?')} ({receipt.get('anchor_host', '?')}); "
                  f"signature: {sig_state}")
        else:
            print(f"[4] anchor    FAIL: sealed HEAD != anchored HEAD "
                  f"(truncation/rewrite caught by external domain)")
            print(f"               sealed   = {head.get('head_hash')}")
            print(f"               anchored = {anchored}")
            if pubkey:
                print(f"               signature: {sig_state}")
    else:
        print(f"[4] anchor    SKIP: no receipt passed (--anchor) -- "
              f"tail truncation would be undetectable without it")

    all_ok = ok_internal and ok_genesis and ok_len and ok_sealed and ok_anchor
    print(f"\nRESULT: {'PASS -- custody intact' if all_ok else 'FAIL -- tamper detected'}")
    return all_ok


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="AgentDFIR SHA-256 chain-of-custody verifier")
    ap.add_argument("path", help="path to the log that was chained (the .jsonl/.log)")
    ap.add_argument("--anchor", default=None, help="path to the anchor receipt JSON (optional)")
    ap.add_argument("--pubkey", default=None,
                    help="path to the trusted anchor public key (hex) for signature verification")
    args = ap.parse_args(argv)
    return 0 if verify(args.path, args.anchor, args.pubkey) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
