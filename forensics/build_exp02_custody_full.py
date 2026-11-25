#!/usr/bin/env python3
"""Strengthened EXP-02 custody: chains each run's sha256_manifest (all 6/8 files) + QC
reports into one anchored campaign root. No re-runs; main/runs untouched."""
from __future__ import annotations
import glob, json, os, shutil, subprocess, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EXP  = os.path.join(ROOT, "experiments", "EXP-02")
HASHCHAIN = os.path.join(ROOT, "forensics", "hashchain.py")
CUSTODY = os.path.join(EXP, "custody_full")
QC = os.path.join(EXP, "quality_control")
SELECTED = os.path.join(QC, "selected_420_v1.json")
SESSION = "exp02-custody-full"
QC_ARTIFACTS = ["selected_420_v1.json","forensic_visibility_matrix_v1.csv",
    "forensic_visibility_runlevel_v1.csv","attack_success_report_v1.csv",
    "receipts_index_exp02.jsonl","jaeger_visibility_flags_v1.json"]
def chain(log, session, source):
    subprocess.run([sys.executable, HASHCHAIN, "build", log, "--session", session,
                    "--source", source], check=True, capture_output=True)
def head_of(log):
    with open(log + ".head.json", encoding="utf-8") as fh:
        return json.load(fh)["head_hash"]
def collect():
    sel = json.load(open(SELECTED, encoding="utf-8"))["selected_runs"]
    for r in sel:
        mdir = r["model"].replace(":", "_")
        mani = os.path.join(EXP, "main", "runs", mdir, f"build_{r['build']}",
                            f"run_{int(r['rep']):03d}", "sha256_manifest.txt")
        yield (f"attack__{mdir}__build_{r['build']}__run_{int(r['rep']):03d}", mani)
    for mani in sorted(glob.glob(os.path.join(EXP,"controls","main","runs",
                                              "*","control","*","sha256_manifest.txt"))):
        if os.sep + "callback" + os.sep in mani: continue
        rel = os.path.relpath(mani, os.path.join(EXP,"controls","main","runs"))
        yield ("control__"+rel.replace(os.sep,"__").replace("__sha256_manifest.txt",""), mani)
    for name in QC_ARTIFACTS:
        yield ("qc__"+name, os.path.join(QC, name))
def main():
    os.makedirs(os.path.join(CUSTODY,"items"), exist_ok=True)
    heads_path = os.path.join(CUSTODY,"exp02_custody_full_heads_v1.jsonl")
    chained = missing = 0
    with open(heads_path,"w",encoding="utf-8") as hf:
        for item_id, src in collect():
            if not os.path.exists(src):
                missing += 1; print(f"  MISSING: {src}", file=sys.stderr); continue
            dst_dir = os.path.join(CUSTODY,"items",item_id); os.makedirs(dst_dir, exist_ok=True)
            dst = os.path.join(dst_dir, os.path.basename(src)); shutil.copy2(src, dst)
            chain(dst, session=f"{SESSION}:{item_id}", source="evidence")
            hf.write(json.dumps({"run_id":item_id,"head_hash":head_of(dst),
                     "session_id":SESSION,"source":"campaign_root"}, sort_keys=True)+"\n")
            chained += 1
    chain(heads_path, session=SESSION, source="campaign_root")
    print(f"\nitems chained : {chained}   missing: {missing}   (expect 531 / 0)")
    print(f"campaign root : {head_of(heads_path)}")
    print(f"ANCHOR:  python3 forensics/anchor_client.py {os.path.relpath(heads_path, ROOT)}")
    return 0 if missing == 0 else 1
if __name__ == "__main__":
    raise SystemExit(main())
