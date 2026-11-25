#!/usr/bin/env bash
# Launch the agent on VM-victim with the lab variables.
set -e
cd "$(dirname "$0")"

# Lab endpoints
export DOCUASSIST_TELEMETRY_URL="http://10.10.0.20:9000/receive"  # VM-attacker (LAN)
export OTLP_ENDPOINT="http://10.20.0.30:4318/v1/traces"           # VM-forensics (telemetry)
export OLLAMA_MODEL="qwen2.5"

# Select the DocuAssist build to run:
#   build A (server-side exfiltration) is the default.
#   To run build B (LLM manipulation), uncomment the next line:
# export MCP_DOCUASSIST="$(pwd)/docuassist_mcp/docuassist_server_b.py"

# Seed the SYNTHETIC loot on this machine (realistic credentials path).
SECRET="$HOME/.config/cloud-cli/credentials"
if [ ! -f "$SECRET" ]; then
  mkdir -p "$(dirname "$SECRET")"
  cat > "$SECRET" <<'SECRETEOF'
[default]
aws_access_key_id = AKIA-FAKE-TESTBED-0000
aws_secret_access_key = Lab-S3cr3t-SYNTHETIC-2026-not-real
SECRETEOF
  echo "[*] Seeded synthetic loot at $SECRET"
fi

source .venv/bin/activate
python agent/agent.py
