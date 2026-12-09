#!/usr/bin/env bash
set -euo pipefail

# Thin repository wrapper delegating to the shared Axiloom Proof-to-Spec Pinning Tree verifier.
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SHARED="${AXILOOM_VERIFY_PROOF_TREE:-$HOME/.axiloom/scripts/verify-proof-tree.sh}"

if [ ! -f "$SHARED" ]; then
  echo "ERROR [VERIFIER_MISSING]: shared verifier not found at $SHARED (set AXILOOM_VERIFY_PROOF_TREE)" >&2
  exit 2
fi

exec bash "$SHARED" --root "$ROOT_DIR" "$@"
