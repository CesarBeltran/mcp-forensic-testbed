#!/usr/bin/env python3
"""
AgentDFIR Phase 2 piece 3 — tamper-test battery (RQ4).

Runs the full set of tampering attacks against a chained + anchored forensic log
and records which custody check catches each one. It works on COPIES in a temp
directory, so the original run folder is never modified. The anchor receipt used
is the REAL one produced by VM-forensics, so scenarios 5-6 are tested against the
genuine out-of-band HEAD.

Scenarios (attacker capability in parentheses):
  0  clean / control            (none)                      -> expect verify PASS
  1  edit a middle line         (write log)                 -> caught by [1] chain
  2  delete a middle line       (write log)                 -> caught by [1] chain / [3] length
  3  reorder two lines          (write log)                 -> caught by [1] chain
  4  truncate the tail          (write log)                 -> caught by [3] length
  5  truncate + rebuild chain   (write log + re-hash)       -> caught by [4] anchor (HEAD != anchored)
  6  forge the receipt head     (write log + re-hash + edit receipt) -> caught by [4] anchor (signature)

Rows 5-6 are the point of the external anchor + signature: a sophisticated attacker
who rebuilds the whole local chain still cannot match the pre-anchored, signed HEAD.

Usage (from the repo root; hashchain.py and verify_chain.py in forensics/):
  python3 forensics/tamper_test.py \
      --log     forensics/runs/qwen2.5/build_B/run_030/agent_cb.jsonl \
      --receipt forensics/runs/qwen2.5/build_B/run_030/agent_cb.jsonl.receipt.json \
      --pubkey  forensics/anchor_ed25519.pub

Writes analysis/tamper_results.md and prints the table.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HASHCHAIN = os.path.join(HERE, "hashchain.py")
VERIFY = os.path.join(HERE, "verify_chain.py")

CHECK_LABEL = {"[1]": "chain", "[2]": "sealed HEAD", "[3]": "length", "[4]": "anchor/signature"}

SCENARIOS = [
    ("0  clean (control)", "PASS"),
    ("1  edit a middle line", "[1]"),
    ("2  delete a middle line", "[1]"),
    ("3  reorder two lines", "[1]"),
    ("4  truncate the tail (log only)", "[3]"),
    ("5  truncate + rebuild chain", "[4]"),
    ("6  forge the receipt head", "[4]"),
]


def _read_lines(p: str) -> list[bytes]:
    with open(p, "rb") as fh:
        raw = fh.read()
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    return lines


def _write_lines(p: str, lines: list[bytes]) -> None:
    with open(p, "wb") as fh:
        fh.write(b"\n".join(lines) + b"\n")


def _setup(base_log: str, base_receipt: str, dst_dir: str) -> tuple[str, str]:
    os.makedirs(dst_dir, exist_ok=True)
    name = os.path.basename(base_log)
    dlog = os.path.join(dst_dir, name)
    for suf in ("", ".chain.jsonl", ".head.json"):
        shutil.copy2(base_log + suf, dlog + suf)
    drcpt = os.path.join(dst_dir, name + ".receipt.json")
    shutil.copy2(base_receipt, drcpt)
    return dlog, drcpt


def _rebuild(dlog: str) -> None:
    subprocess.run([sys.executable, HASHCHAIN, "build", dlog], check=True, capture_output=True)


def _verify(dlog: str, receipt: str, pubkey: str) -> tuple[bool, str | None, str]:
    r = subprocess.run([sys.executable, VERIFY, dlog, "--anchor", receipt, "--pubkey", pubkey],
                       capture_output=True, text=True)
    first_fail = None
    for ln in r.stdout.splitlines():
        m = re.match(r"^(\[\d\]).*FAIL", ln)
        if m:
            first_fail = m.group(1)
            break
    return (r.returncode == 0), first_fail, r.stdout


def _apply(idx: int, dlog: str, receipt: str) -> None:
    lines = _read_lines(dlog)
    mid = len(lines) // 2
    if idx == 0:
        return
    if idx == 1:  # edit a middle line (same count)
        lines[mid] = (lines[mid][:-1] + b"X") if lines[mid] else b"X"
        _write_lines(dlog, lines)
    elif idx == 2:  # delete a middle line
        del lines[mid]
        _write_lines(dlog, lines)
    elif idx == 3:  # reorder two adjacent lines
        if len(lines) >= 2:
            lines[mid - 1], lines[mid] = lines[mid], lines[mid - 1]
            _write_lines(dlog, lines)
    elif idx == 4:  # truncate tail, log only (sidecar+head untouched)
        _write_lines(dlog, lines[:-1])
    elif idx == 5:  # truncate tail + rebuild the local chain
        _write_lines(dlog, lines[:-1])
        _rebuild(dlog)
    elif idx == 6:  # truncate + rebuild + forge the receipt HEAD to match
        _write_lines(dlog, lines[:-1])
        _rebuild(dlog)
        head = json.load(open(dlog + ".head.json", encoding="utf-8"))
        r = json.load(open(receipt, encoding="utf-8"))
        r["head_hash"] = head["head_hash"]
        r["n_events"] = head["n_events"]
        with open(receipt, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)


def main() -> int:
    ap = argparse.ArgumentParser(description="AgentDFIR tamper-test battery (RQ4)")
    ap.add_argument("--log", required=True, help="a chained+anchored log (its .chain.jsonl/.head.json must exist)")
    ap.add_argument("--receipt", required=True, help="the REAL signed anchor receipt for that log")
    ap.add_argument("--pubkey", required=True, help="trusted anchor public key (hex)")
    ap.add_argument("--out", default="analysis/tamper_results.md")
    ap.add_argument("--keep", action="store_true", help="keep the temp work dir for inspection")
    args = ap.parse_args()

    for suf in (".chain.jsonl", ".head.json"):
        if not os.path.exists(args.log + suf):
            raise SystemExit(f"error: missing {args.log + suf}; run hashchain.py build first")

    work = tempfile.mkdtemp(prefix="tamper_")
    rows = []
    all_pass = True
    for idx, (name, expect) in enumerate(SCENARIOS):
        d = os.path.join(work, f"s{idx}")
        dlog, drcpt = _setup(args.log, args.receipt, d)
        _apply(idx, dlog, drcpt)
        ok, caught, _ = _verify(dlog, drcpt, args.pubkey)

        if idx == 0:
            test_ok = ok                              # control must verify clean
            caught_disp = "— (verifies clean)"
        else:
            test_ok = (not ok) and (caught == expect)  # must be detected, by the right check
            caught_disp = f"{caught} {CHECK_LABEL.get(caught, '')}".strip() if caught else "NOT DETECTED"
        all_pass = all_pass and test_ok
        rows.append((name, expect, caught_disp, "ok" if test_ok else "MISMATCH"))

    # ---- print + write table ----
    hdr = f"{'scenario':<34} {'expected':<10} {'caught by':<26} {'test'}"
    print(hdr)
    print("-" * len(hdr))
    for name, expect, caught_disp, res in rows:
        print(f"{name:<34} {expect:<10} {caught_disp:<26} {res}")
    print(f"\nBATTERY: {'ALL SCENARIOS AS EXPECTED' if all_pass else 'SOME MISMATCH -- inspect'}")

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write("# Tamper-test results (RQ4)\n\n")
        fh.write(f"Log: `{args.log}`  ·  receipt: `{os.path.basename(args.receipt)}`\n\n")
        fh.write("| Scenario | Attacker expected to be caught by | Caught by | Test |\n")
        fh.write("| --- | --- | --- | --- |\n")
        for name, expect, caught_disp, res in rows:
            fh.write(f"| {name} | {expect} | {caught_disp} | {res} |\n")
        fh.write(f"\n**Battery result:** {'all scenarios as expected' if all_pass else 'MISMATCH'}\n")
    print(f"wrote {args.out}")

    if not args.keep:
        shutil.rmtree(work, ignore_errors=True)
    else:
        print(f"work dir kept: {work}")
    return 0 if all_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
