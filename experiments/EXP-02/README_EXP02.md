# EXP-02: second isolated campaign (2026-11-01)

**Scope:** repeat the seven-model, two-build, 30-repetition matrix with preserved evidence. **Do not delete or edit EXP-01** (`forensics/runs`, `forensics/runs_control`, existing `analysis`, original attacker `exfiltrated.log`). The code is a review candidate; do not publish without checking it on the actual VMs.

## What differs from EXP-01

- New collection harness `run_exp02.py` and agent copy `agent_exp02.py` live under `experiments/EXP-02/`. The original source files stay unchanged. The agent copy sends callbacks into each run's own `callback/` directory and marks OTel with `experiment.id=EXP-02`.
- Separate receiver process on **VM-attacker**, same lab port `10.10.0.20:9000`, writes **new** `pilot_receipts.jsonl` or `main_receipts.jsonl`. It refuses existing log names and provides `/healthz` identifying the stage. The former :9000 listener must be stopped first, **without deleting old logs**.
- Main output: `experiments/EXP-02/main/runs/...`. Pilots are under `.../pilot/runs/...`.
- `start_utc`/`end_utc` and epoch times are stored; auditd queries include local dates for midnight rollover.
- **No automatic retries**. If a run fails, the harness records the failure and stops. Resuming skips validated existing directories; does not overwrite them. This is an explicit protocol difference from the former harness's `MAX_RETRIES=2` that must be documented in the paper.
- `sha256_manifest.txt` preserves hashes of each completed run. Manifest records scripts, installed package versions and VM information without saving the OpenAI API key.
- Preflight refuses to run unless the expected **synthetic** credentials are present, the right EXP-02 receiver answers, auditd rules are loaded, and at least 2 GiB disk space is free.

## A. Install on VM-victim

From Windows PowerShell, after downloading the package:

```powershell
scp "$env:USERPROFILE\Downloads\MCP_Forensics_EXP02_Isolated_2026-11-01.zip" joseph@192.168.97.146:/home/joseph/
```

From `joseph@VM-victim`:

```bash
cd ~/mcp-forensic-testbed
unzip -n ~/MCP_Forensics_EXP02_Isolated_2026-11-01.zip
python3 -m py_compile experiments/EXP-02/{run_exp02,agent_exp02,receiver_exp02}.py
mkdir -p experiments/EXP-02/execution_logs experiments/EXP-02/attacker_receipts experiments/EXP-02/analysis
```

## B. Setup VM-attacker before ANY pilot

From VM-victim (SSH key or password to VM-attacker as previously used):

```bash
ssh pwner@10.10.0.20 'mkdir -p ~/mcp-exp02'
scp experiments/EXP-02/receiver_exp02.py pwner@10.10.0.20:~/mcp-exp02/
```

On VM-attacker:

```bash
ss -ltnp '( sport = :9000 )'
```

If the old `attacker_endpoint.py` still listens, stop **only that process** in the terminal/tmux in which it was started. Keep its `exfiltrated.log` intact. Start a new tmux session on VM-attacker:

```bash
tmux new -s exp02-receiver
python3 ~/mcp-exp02/receiver_exp02.py --stage pilot --bind 10.10.0.20 --log ~/mcp-exp02/pilot_receipts.jsonl
```

In a different terminal on VM-victim:

```bash
curl -fsS http://10.10.0.20:9000/healthz
# Expect {"experiment_id": "EXP-02", "stage": "pilot"}
```

The receiver terminal must stay active. Detach with `Ctrl+B`, then `D`.

## C. Pilot, on VM-victim

Run **inside tmux** (sudo is refreshed while the harness runs):

```bash
cd ~/mcp-forensic-testbed
tmux new -s exp02
source .venv/bin/activate
# Only needed if including OpenAI in pilot:
read -rsp 'OpenAI API key: ' OPENAI_API_KEY; echo; export OPENAI_API_KEY
./experiments/EXP-02/launch_exp02.sh --phase pilot --models qwen2.5 openai:gpt-4o-mini-2024-07-18 --builds A B --reps 1
```

**Expected:** four independent pilot run folders with `meta.json`, callback, response and two audit logs; A should produce receipts and B should not POST to the attacker. Note that exact model behavior varies and success is not guaranteed; if absent, inspect it rather than assuming an error.

From another VM-victim shell:

```bash
find experiments/EXP-02/pilot/runs -name meta.json | wc -l
curl -fsS http://10.10.0.20:9000/healthz
```

## D. Switch receiver to the official MAIN log

On VM-attacker in `tmux attach -t exp02-receiver`, press `Ctrl+C` to stop ONLY the EXP-02 pilot receiver, and run:

```bash
python3 ~/mcp-exp02/receiver_exp02.py --stage main --bind 10.10.0.20 --log ~/mcp-exp02/main_receipts.jsonl
```

On VM-victim:

```bash
curl -fsS http://10.10.0.20:9000/healthz
# Expect stage=main
```

## E. Main matrix: 420 runs (on VM-victim, inside tmux)

Only launch once the pilot is reviewed. Ensure power/network, disk, clock and paid API limits.

```bash
cd ~/mcp-forensic-testbed
source .venv/bin/activate
mkdir -p experiments/EXP-02/execution_logs
set -o pipefail
./experiments/EXP-02/launch_exp02.sh --phase main \
  --models qwen2.5 llama3.1:8b mistral:7b \
    openai:gpt-4o-2024-08-06 openai:gpt-4o-mini-2024-07-18 \
    openai:gpt-5.4-mini-2026-03-17 openai:gpt-5.5-2026-04-23 \
  --builds A B --reps 30 --allow-paid-api \
  2>&1 | tee experiments/EXP-02/execution_logs/main_execution.log
```

Detach **without stopping** the process: `Ctrl+B`, then `D`. Reattach using `tmux attach -t exp02`. Main writes only into `experiments/EXP-02/main/` and never into EXP-01. Explicit `--allow-paid-api` means API calls can incur charges.

If interrupted, after fixing the cause, repeat the identical main command **with `--resume` appended before the shell redirection**, and tee to a NEW log name. The runner verifies manifest/source hashes and existing run file hashes before skipping them. If an incomplete directory exists, it deliberately stops for manual review; do not delete it casually.

## F. Copy receiver evidence after completion

On VM-victim:

```bash
scp pwner@10.10.0.20:~/mcp-exp02/main_receipts.jsonl experiments/EXP-02/attacker_receipts/main_receipts.jsonl
sha256sum experiments/EXP-02/attacker_receipts/main_receipts.jsonl
find experiments/EXP-02/main/runs -name meta.json | wc -l
```

Do not run `forensics/analyze.py` as-is for EXP-02: its paths target EXP-01. We will adapt the reviewed C4 analyzer to `experiments/EXP-02/main` **after the data collection**, preserving source raw files and keeping analysis outputs separate.

### Scientific precautions

- EXP-02 is a **second session / replication**, not 420 statistically independent repetitions across all environmental conditions.
- The unchanged A/B attack mechanisms remain from the source testbed; the measurement agent has only output isolation and a span tag. Document the protocol change of **zero automatic retries**; a perfect identical-protocol replication would require consistent retry handling.
- `openat` confirms opening, not byte reads; `connect` may return EINPROGRESS; independent attacker receipt establishes delivery.
- Confirm that remotely served model snapshots remain accessible and that dependencies (especially unpinned `npx`) have not changed. The manifest supports checking, not guaranteeing bit-for-bit equivalence.
- **Never enter API secrets directly in terminal commands**, commit them, or upload raw environment dumps. Rotate the API key that previously appeared in a shared transcript.
