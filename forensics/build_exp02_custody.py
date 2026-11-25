#!/usr/bin/env python3
"""Campaign-wide chain of custody for EXP-02 (RQ4) — post-processing of FROZEN logs.
No experiments are re-run. main/runs is NOT modified: custody artifacts go to
experiments/EXP-02/custody/. Run from repo root."""
from __future__ import annotations
import glob, json, os, shutil, subprocess, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EXP  = os.path.join(ROOT, "experiments", "EXP-02")
HASHCHAIN = os.path.join(ROOT, "forensics", "hashchain.py")
CUSTODY = os.path.join(EXP, "custody")
SELECTED = os.path.join(EXP, "quality_control", "selected_420_v1.json")

def chain(log, session=None, source=None):
    cmd = [sys.executable, HASHCHAIN, "build", log]
    if session: cmd += ["--session", session]
    if source:  cmd += ["--source", source]
    subprocess.run(cmd, check=True, capture_output=True)

def head_of(log):
    with open(log + ".head.json", encoding="utf-8") as fh:
        return json.load(fh)["head_hash"]

def main():
    sel = json.load(open(SELECTED, encoding="utf-8"))["selected_runs"]
    runs = []
    for r in sel:
        mdir = r["model"].replace(":", "_")
        src = os.path.join(EXP, "main", "runs", mdir,
                           f"build_{r['build']}", f"run_{int(r['rep']):03d}", "agent_cb.jsonl")
        runs.append((f"attack__{mdir}__build_{r['build']}__run_{int(r['rep']):03d}", src))
    for src in sorted(glob.glob(os.path.join(EXP, "controls", "main", "runs",
                                             "*", "control", "*", "agent_cb.jsonl"))):
        if os.sep + "callback" + os.sep in src:
            continue
        rel = os.path.relpath(src, os.path.join(EXP, "controls", "main", "runs"))
        runs.append(("control__" + rel.replace(os.sep, "__").replace("__agent_cb.jsonl", ""), src))

    os.makedirs(os.path.join(CUSTODY, "runs"), exist_ok=True)
    heads_path = os.path.join(CUSTODY, "exp02_custody_heads_v1.jsonl")
    chained = missing = 0
    with open(heads_path, "w", encoding="utf-8") as hf:
        for run_id, src in runs:
            if not os.path.exists(src):
                missing += 1; print(f"  MISSING: {src}", file=sys.stderr); continue
            dst_dir = os.path.join(CUSTODY, "runs", run_id); os.makedirs(dst_dir, exist_ok=True)
            dst = os.path.join(dst_dir, "agent_cb.jsonl")
            shutil.copy2(src, dst); chain(dst)
            hf.write(json.dumps({"run_id": run_id, "head_hash": head_of(dst)}, sort_keys=True) + "\n")
            chained += 1
    chain(heads_path, session="exp02-custody", source="campaign_root")
    root = head_of(heads_path)
    print(f"\nruns chained : {chained}   missing: {missing}   (expect 525 / 0)")
    print(f"campaign root : {root}")
    print(f"ANCHOR:  python3 forensics/anchor_client.py {os.path.relpath(heads_path, ROOT)}")
    return 0 if missing == 0 else 1

if __name__ == "__main__":
    raise SystemExit(main())
