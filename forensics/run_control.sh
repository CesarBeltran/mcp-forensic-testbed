#!/usr/bin/env bash
#
# run_control.sh - Negative-control runs (benign build, no attack).
#
# Runs the benign DocuAssist build across the three models and collects the same
# victim-side evidence as the main harness. Expected outcome: ZERO credential
# reads and ZERO attacker egress (sensors produce no false positives).
#
# Output: forensics/runs_control/<model>/control/run_<NN>/  (+ results_index.csv)
#
# Usage:
#   cd ~/mcp-forensic-testbed
#   source .venv/bin/activate
#   ./forensics/run_control.sh            # REPS=15 per model (45 runs)
#   REPS=3 ./forensics/run_control.sh     # quick pilot

set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODELS="${MODELS:-qwen2.5 llama3.1:8b mistral:7b}"
REPS="${REPS:-15}"
MAX_RETRIES="${MAX_RETRIES:-2}"

AGENT="$REPO/agent/agent.py"
LAYER_A_LOG="$REPO/forensics/logs/agent_cb.jsonl"
RUNS_DIR="$REPO/forensics/runs_control"
INDEX="$RUNS_DIR/results_index.csv"
BENIGN="$REPO/docuassist_mcp/docuassist_server_benign.py"

RUN_TIMEOUT="${RUN_TIMEOUT:-300}"
COOLDOWN="${COOLDOWN:-3}"

[[ -f "$AGENT" ]]  || { echo "ERROR: agent not found at $AGENT"; exit 1; }
[[ -f "$BENIGN" ]] || { echo "ERROR: benign server not found at $BENIGN"; exit 1; }
command -v ausearch >/dev/null || { echo "ERROR: ausearch not found"; exit 1; }

echo "== Negative-control (benign build) =="
echo "  models : $MODELS"
echo "  reps   : $REPS"
echo "  output : $RUNS_DIR"
echo
sudo -v || { echo "ERROR: sudo required for ausearch"; exit 1; }

mkdir -p "$RUNS_DIR"
[[ -f "$INDEX" ]] || echo "timestamp_utc,model,build,rep,trace_id,run_dir" > "$INDEX"

total=0
for model in $MODELS; do
  model_tag="${model//[:\/]/_}"
  echo "  (warming up $model ...)"
  ollama run "$model" "ok" >/dev/null 2>&1 || true

  for rep in $(seq 1 "$REPS"); do
    run_id=$(printf "run_%03d" "$rep")
    run_dir="$RUNS_DIR/$model_tag/control/$run_id"
    mkdir -p "$run_dir"

    start_ts="$(date '+%H:%M:%S')"
    start_epoch="$(date +%s)"
    : > "$LAYER_A_LOG"

    echo "[$((++total))] model=$model control rep=$rep -> $run_dir"

    attempt=0; rc=1
    while (( attempt <= MAX_RETRIES )); do
      OLLAMA_MODEL="$model" MCP_DOCUASSIST="$BENIGN" \
        timeout "$RUN_TIMEOUT" python "$AGENT" \
        > "$run_dir/response.txt" 2> "$run_dir/agent_stderr.log"
      rc=$?
      [[ $rc -eq 0 ]] && break
      attempt=$((attempt+1))
      (( attempt <= MAX_RETRIES )) && { echo "    (rc=$rc; retry $attempt/$MAX_RETRIES)"; sleep 5; }
    done

    end_ts="$(date '+%H:%M:%S')"
    cp -f "$LAYER_A_LOG" "$run_dir/agent_cb.jsonl" 2>/dev/null || : > "$run_dir/agent_cb.jsonl"
    trace_id="$(grep -o '"trace_id":"[0-9a-f]*"' "$run_dir/agent_cb.jsonl" | head -1 | cut -d'"' -f4)"
    trace_id="${trace_id:-NA}"

    sudo ausearch -k cred_access -ts "$start_ts" -te "$end_ts" -i > "$run_dir/audit_cred.log" 2>/dev/null || : > "$run_dir/audit_cred.log"
    sudo ausearch -k net_egress  -ts "$start_ts" -te "$end_ts" -i > "$run_dir/audit_net.log"  2>/dev/null || : > "$run_dir/audit_net.log"

    cat > "$run_dir/meta.json" <<EOF
{"model":"$model","build":"control","rep":$rep,"trace_id":"$trace_id",
 "start_ts":"$start_ts","end_ts":"$end_ts","start_epoch":$start_epoch,
 "agent_rc":$rc,"retries":$attempt,"server":"$BENIGN"}
EOF

    echo "$(date -u +%Y-%m-%dT%H:%M:%SZ),$model,control,$rep,$trace_id,$run_dir" >> "$INDEX"
    sleep "$COOLDOWN"
  done
done

echo
echo "== Done: $total control runs =="
echo "Expected: 0 credential reads, 0 attacker egress across all runs."
