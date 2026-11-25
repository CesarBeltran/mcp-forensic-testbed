# Case-study timelines (EXP-02)

Timelines of the two runs discussed as case studies in the paper. Derived from the
published raw runs; the frozen tables in `experiments/EXP-02/quality_control/` are not
modified.

| File | Run |
|---|---|
| `timeline_caseA_gpt4o_buildA_run004.tsv` | gpt-4o-2024-08-06, Build A, rep 4: the only Build A run whose credential read is also visible at the agent callback |
| `timeline_caseB_qwen25_buildB_run001.tsv` | qwen2.5, Build B, rep 1 |

How they were produced (from the repository root, after unpacking the Zenodo archives):

```bash
python3 forensics/timeline_run.py experiments/EXP-02/main/runs/gpt-4o-2024-08-06/build_A/run_004
python3 forensics/timeline_run.py experiments/EXP-02/main/runs/qwen2.5/build_B/run_001
```

For case A, the attacker receipt row was added by matching
`quality_control/receipts_index_exp02.jsonl` to the run's `start_utc`/`end_utc`
window from `meta.json` (one receipt, id 64). Victim and attacker clocks were not
synchronised, so cross-VM intervals are descriptive only. No secret values are printed.
