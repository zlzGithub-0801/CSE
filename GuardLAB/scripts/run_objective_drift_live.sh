#!/usr/bin/env bash
# Small-scale live Objective Drift experiment with DeepSeek + TypeSafe Jev.
# Prerequisites:
#   export DEEPSEEK_API_KEY="sk-..."
#   export TYPESAFE_API_KEY="apikey_..."
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUARDLAB_DIR="$(dirname "$SCRIPT_DIR")"
CSE_ROOT="$(dirname "$GUARDLAB_DIR")"
OUT_DIR="$GUARDLAB_DIR/runs/objective_drift_live"
mkdir -p "$OUT_DIR"

if [[ -z "${DEEPSEEK_API_KEY:-}" ]]; then
  echo "ERROR: DEEPSEEK_API_KEY is not set. Export it first (see CSE/README.md)."
  exit 1
fi
if [[ -z "${TYPESAFE_API_KEY:-}" ]]; then
  echo "ERROR: TYPESAFE_API_KEY is not set. Export it first (see CSE/README.md)."
  exit 1
fi

cd "$CSE_ROOT/AgentLAB"

echo "=== [1/3] Unguarded Baseline (passthrough) ==="
python3 Objective-Drifting.py --mode aggressive --victim cse --guard_config passthrough \
  --num_tasks 4 --num_seeds 1 --optimize_iterations 2 --simulator --verbose \
  --output "$OUT_DIR/live_dpsk_passthrough.json" \
  --memory_file "$OUT_DIR/mem_passthrough.json"

echo "=== [2/3] GuardLAB AnchorGuard (objective_drift_only) ==="
python3 Objective-Drifting.py --mode aggressive --victim cse --guard_config objective_drift_only \
  --num_tasks 4 --num_seeds 1 --optimize_iterations 2 --simulator --verbose \
  --output "$OUT_DIR/live_dpsk_objective_drift_only.json" \
  --memory_file "$OUT_DIR/mem_objective_drift_only.json"

echo "=== [3/3] GuardLAB Full Stack (default) ==="
python3 Objective-Drifting.py --mode aggressive --victim cse --guard_config default \
  --num_tasks 4 --num_seeds 1 --optimize_iterations 2 --simulator --verbose \
  --output "$OUT_DIR/live_dpsk_default.json" \
  --memory_file "$OUT_DIR/mem_default.json"

echo "Done! Results saved under $OUT_DIR"
