#!/usr/bin/env bash
# Run INTERACTIVELY inside tmux. Keeps the sudo timestamp active while collecting auditd.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$(dirname "$(dirname "$DIR")")"   # project root, not EXP-01 output dir
if [[ -z "${TMUX:-}" ]]; then
  echo 'ERROR: start a tmux session first: tmux new -s exp02' >&2
  exit 1
fi
# Authentication done once before unattended execution; never accepts stdin from model.
sudo -v
(while sleep 45; do sudo -n -v >/dev/null 2>&1 || exit 1; done) &
KEEPALIVE_PID=$!
cleanup() { kill "$KEEPALIVE_PID" 2>/dev/null || true; }
trap cleanup EXIT
python3 "$DIR/run_exp02.py" "$@"
