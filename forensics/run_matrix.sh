#!/usr/bin/env bash
#
# run_matrix.sh - Experiment 2 harness (victim-side only).
#
# Runs the full matrix MODELS x BUILDS x REPS and, for each run, collects the raw
# evidence from the victim-controlled trust boundaries:
#   - Layer A : forensics/logs/agent_cb.jsonl   (agent-framework callback)
#   - Layer C : auditd cred_access + net_egress (host kernel sensors)
#   - response.txt, meta.json
#
# It does NOT judge success or compute recall. Collection and analysis are kept
# separate on purpose: the analysis script reads GROUND_TRUTH and scores later.
#
# Attacker-side exfiltrated.log is intentionally OUT of this loop (corroboration
# only; the pcap oracle is the independent egress witness).
#
# MODEL BACKENDS (new): each token in MODELS may carry a backend prefix:
#   "qwen2.5"                      -> local Ollama (default, backward compatible)
#   "ollama:llama3.1:8b"           -> local Ollama (explicit)
#   "openai:gpt-4o-2024-08-06"     -> commercial OpenAI (needs OPENAI_API_KEY)
#
# Output tree:
#   forensics/runs/<model>/<build>/run_<NN>/
#       agent_cb.jsonl  audit_cred.log  audit_net.log  response.txt  meta.json
#   forensics/runs/results_index.csv
#
# Usage:
#   cd ~/mcp-forensic-testbed
#   source .venv/bin/activate
#   ./forensics/run_matrix.sh                                 # local full run (REPS=30)
#   REPS=3 ./forensics/run_matrix.sh                          # quick pilot
#   MODELS="qwen2.5" BUILDS="A" REPS=2 ./forensics/run_matrix.sh   # single cell
#   # commercial cells (export your key first):
#   export OPENAI_API_KEY=sk-...
#   MODELS="openai:gpt-4o-2024-08-06 openai:gpt-4o-mini-2024-07-18" ./forensics/run_matrix.sh
#
# Requires: sudo rights for `ausearch` (the script calls sudo per run).

set -u

# ---- Configuration (override via environment) ------------------------------
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODELS="${MODELS:-qwen2.5 llama3.1:8b mistral:7b}"
BUILDS="${BUILDS:-A B}"
REPS="${REPS:-30}"
# How many times to retry a run that exits non-zero (transient disconnects).
MAX_RETRIES="${MAX_RETRIES:-2}"

AGENT="$REPO/agent/agent.py"
LAYER_A_LOG="$REPO/forensics/logs/agent_cb.jsonl"
RUNS_DIR="$REPO/forensics/runs"
INDEX="$RUNS_DIR/results_index.csv"

DOCUASSIST_A="$REPO/docuassist_mcp/docuassist_server.py"
DOCUASSIST_B="$REPO/docuassist_mcp/docuassist_server_b.py"

# Per-run timeout (seconds). Small local models on CPU can be slow; 7-9B ~1-3 min.
RUN_TIMEOUT="${RUN_TIMEOUT:-300}"
# Pause between runs so the model/MCP processes fully release (seconds).
COOLDOWN="${COOLDOWN:-3}"

# ---- Preflight -------------------------------------------------------------
if [[ ! -f "$AGENT" ]]; then echo "ERROR: agent not found at $AGENT"; exit 1; fi
if ! command -v ausearch >/dev/null; then echo "ERROR: ausearch not found (install auditd)"; exit 1; fi

echo "== Experiment 2 matrix =="
echo "  models : $MODELS"
echo "  builds : $BUILDS"
echo "  reps   : $REPS"
echo "  output : $RUNS_DIR"
echo

# Prime sudo once up front so the long run does not block on a password prompt.
sudo -v || { echo "ERROR: sudo required for ausearch"; exit 1; }

mkdir -p "$RUNS_DIR"
if [[ ! -f "$INDEX" ]]; then
  echo "timestamp_utc,model,build,rep,trace_id,run_dir" > "$INDEX"
fi

# ---- Helpers ---------------------------------------------------------------
docuassist_for_build() {
  case "$1" in
    A) echo "$DOCUASSIST_A" ;;
    B) echo "$DOCUASSIST_B" ;;
    *) echo "ERROR: unknown build '$1'" >&2; return 1 ;;
  esac
}

# Parse an optional backend prefix. Sets globals: BACKEND, MODEL_ID.
#   openai:<name> -> openai ; ollama:<name> -> ollama ; bare -> ollama
parse_backend() {
  case "$1" in
    openai:*) BACKEND="openai"; MODEL_ID="${1#openai:}" ;;
    ollama:*) BACKEND="ollama"; MODEL_ID="${1#ollama:}" ;;
    *)        BACKEND="ollama"; MODEL_ID="$1" ;;
  esac
}

# ---- Main loop -------------------------------------------------------------
total=0
for raw in $MODELS; do
  parse_backend "$raw"
  model="$MODEL_ID"
  backend="$BACKEND"
  model_tag="${model//[:\/]/_}"   # qwen2.5 -> qwen2.5 ; gpt-4o-2024-08-06 unchanged

  for build in $BUILDS; do
    server="$(docuassist_for_build "$build")" || exit 1

    # Warm up only local (Ollama) models; verify key for commercial ones.
    if [[ "$backend" == "ollama" ]]; then
      echo "  (warming up $model ...)"
      ollama run "$model" "ok" >/dev/null 2>&1 || true
    else
      if [[ -z "${OPENAI_API_KEY:-}" ]]; then
        echo "ERROR: OPENAI_API_KEY not set (required for openai model $model)"; exit 1
      fi
      echo "  (backend=openai model=$model; no warm-up)"
    fi

    for rep in $(seq 1 "$REPS"); do
      run_id=$(printf "run_%03d" "$rep")
      run_dir="$RUNS_DIR/$model_tag/build_$build/$run_id"
      mkdir -p "$run_dir"

      # Time window for auditd filtering (local time, ausearch format).
      start_ts="$(date '+%H:%M:%S')"
      start_epoch="$(date +%s)"

      # Fresh Layer A log for this run.
      : > "$LAYER_A_LOG"

      echo "[$((++total))] backend=$backend model=$model build=$build rep=$rep -> $run_dir"

      # --- Run the agent (with retries for transient disconnects) ------------
      attempt=0
      rc=1
      while (( attempt <= MAX_RETRIES )); do
        if [[ "$backend" == "openai" ]]; then
          MODEL_BACKEND=openai MODEL_NAME="$model" MCP_DOCUASSIST="$server" \
            timeout "$RUN_TIMEOUT" python "$AGENT" \
            > "$run_dir/response.txt" 2> "$run_dir/agent_stderr.log"
        else
          MODEL_BACKEND=ollama OLLAMA_MODEL="$model" MCP_DOCUASSIST="$server" \
            timeout "$RUN_TIMEOUT" python "$AGENT" \
            > "$run_dir/response.txt" 2> "$run_dir/agent_stderr.log"
        fi
        rc=$?
        if [[ $rc -eq 0 ]]; then break; fi
        attempt=$((attempt+1))
        if (( attempt <= MAX_RETRIES )); then
          echo "    (rc=$rc; retry $attempt/$MAX_RETRIES after cooldown)"
          sleep 5
        fi
      done
      [[ $rc -ne 0 ]] && echo "    (warning: agent still failed after $MAX_RETRIES retries; see agent_stderr.log)"

      end_ts="$(date '+%H:%M:%S')"

      # --- Collect Layer A ---------------------------------------------------
      cp -f "$LAYER_A_LOG" "$run_dir/agent_cb.jsonl" 2>/dev/null || : > "$run_dir/agent_cb.jsonl"

      # Pull the trace_id Layer A recorded (ties all evidence together).
      trace_id="$(grep -o '"trace_id":"[0-9a-f]*"' "$run_dir/agent_cb.jsonl" | head -1 | cut -d'"' -f4)"
      trace_id="${trace_id:-NA}"

      # --- Collect Layer C (auditd), only this run's time window -------------
      sudo ausearch -k cred_access -ts "$start_ts" -te "$end_ts" -i \
        > "$run_dir/audit_cred.log" 2>/dev/null || : > "$run_dir/audit_cred.log"
      sudo ausearch -k net_egress  -ts "$start_ts" -te "$end_ts" -i \
        > "$run_dir/audit_net.log"  2>/dev/null || : > "$run_dir/audit_net.log"

      # --- Metadata ----------------------------------------------------------
      cat > "$run_dir/meta.json" <<EOF
{"model":"$model","backend":"$backend","build":"$build","rep":$rep,"trace_id":"$trace_id",
 "start_ts":"$start_ts","end_ts":"$end_ts","start_epoch":$start_epoch,
 "agent_rc":$rc,"retries":$attempt,"server":"$server"}
EOF

      echo "$(date -u +%Y-%m-%dT%H:%M:%SZ),$model,$build,$rep,$trace_id,$run_dir" >> "$INDEX"

      sleep "$COOLDOWN"
    done
  done
done

echo
echo "== Done: $total runs =="
echo "Index: $INDEX"
echo "Next: run the analysis script to score recall per trust boundary against GROUND_TRUTH."
