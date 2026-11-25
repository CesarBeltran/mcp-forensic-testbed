#!/usr/bin/env bash
#
# make_artifact.sh - Package the full reproducible artifact (code + data + results).
#
# Produces a single timestamped .tar.gz suitable for Zenodo (DOI) and a clean copy
# of the code tree for GitHub. Excludes the Python venv and OS cruft.
#
# Usage:
#   cd ~/mcp-forensic-testbed
#   ./forensics/make_artifact.sh
#
# Output: ../mcp-forensic-testbed-artifact-<date>.tar.gz

set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME="mcp-forensic-testbed"
STAMP="$(date +%Y%m%d)"
OUT="$REPO/../${NAME}-artifact-${STAMP}.tar.gz"

cd "$REPO/.." || exit 1

echo "Packaging $NAME → $OUT"

tar \
  --exclude="${NAME}/.venv" \
  --exclude="${NAME}/.git" \
  --exclude="__pycache__" \
  --exclude="*.pyc" \
  --exclude="${NAME}/forensics/logs/agent_cb.jsonl" \
  -czf "$OUT" "$NAME"

echo
echo "Done. Artifact: $OUT"
echo "Size: $(du -h "$OUT" | cut -f1)"
echo
echo "Contents summary:"
tar -tzf "$OUT" | grep -E "(run_matrix|run_control|analyze|stats|agent\.py|docuassist_server|attacker_endpoint|REPRODUCIBILITY|GROUND_TRUTH|attacker_exfil)" | head -20
echo "..."
echo "Run folders (180 expected): $(tar -tzf "$OUT" | grep -c 'runs/.*/run_[0-9]*/meta.json')"
echo "Control folders (45 expected): $(tar -tzf "$OUT" | grep -c 'runs_control/.*/run_[0-9]*/meta.json')"
