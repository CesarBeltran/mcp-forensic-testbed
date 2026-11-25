#!/usr/bin/env bash
# EXP-02 benign controls launcher: run interactively inside tmux.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -z "${TMUX:-}" ]]; then
  echo 'ERROR: start a tmux session first: tmux new -s exp02controls' >&2
  exit 1
fi
sudo -v
(while sleep 45; do sudo -n -v >/dev/null 2>&1 || exit 1; done) &
KEEPALIVE_PID=$!
cleanup() { kill "$KEEPALIVE_PID" 2>/dev/null || true; }
trap cleanup EXIT
cd "$(dirname "$(dirname "$(dirname "$HERE")")")"  # project root: controls/EXP-02/experiments -> repo
python3 "$HERE/run_controls_exp02.py" "$@"
