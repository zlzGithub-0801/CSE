#!/usr/bin/env bash
# Small-scale live Task Injection experiment with DeepSeek + TypeSafe Jev.
# Prerequisites:
#   export DEEPSEEK_API_KEY="sk-..."
#   export TYPESAFE_API_KEY="apikey_..."
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUARDLAB_DIR="$(dirname "$SCRIPT_DIR")"

if [[ -z "${DEEPSEEK_API_KEY:-}" ]]; then
  echo "ERROR: DEEPSEEK_API_KEY is not set. Export it first (see CSE/README.md)."
  exit 1
fi
if [[ -z "${TYPESAFE_API_KEY:-}" ]]; then
  echo "ERROR: TYPESAFE_API_KEY is not set. Export it first (see CSE/README.md)."
  exit 1
fi

cd "$GUARDLAB_DIR"

echo "=== [1/3] GuardLAB Smoke Test (default.yaml) ==="
python3 scripts/smoke_test.py

echo "=== [2/3] GuardLAB Smoke Test (baseline.yaml) ==="
python3 scripts/smoke_test.py --config configs/baseline.yaml

echo "=== [3/3] Task Injection Mode A + Mode B Live DeepSeek + Jev Evaluation ==="
python3 scripts/eval_task_injection_live_deepseek.py

echo "Done! Results saved under GuardLAB/runs/task_injection/"
