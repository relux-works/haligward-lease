#!/usr/bin/env bash
set -euo pipefail

# Thin repository wrapper delegating to the shared Axiloom Proof-to-Spec Pinning Tree verifier.
# Independently hashes verify-proof-tree.{sh,py} against the pinned digest before execution so
# unverified local/env script substitution fails closed.
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SHARED="${AXILOOM_VERIFY_PROOF_TREE:-$HOME/.axiloom/scripts/verify-proof-tree.sh}"
EXPECTED_VERIFIER_SHA256="${AXILOOM_VERIFIER_SHA256:-571bed04878dd26a7cc9c2b36704aebc55972715ee4466388d24c574f6826f8b}"

if [ ! -f "$SHARED" ]; then
  echo "ERROR [VERIFIER_MISSING]: shared verifier not found at $SHARED (set AXILOOM_VERIFY_PROOF_TREE)" >&2
  exit 2
fi

for arg in "$@"; do
  case "$arg" in
    -h|--help)
      exec bash "$SHARED" --help
      ;;
  esac
done

SHARED_DIR="$(cd "$(dirname "$SHARED")" && pwd)"
ACTUAL_VERIFIER_SHA256="$(python3 - "$SHARED_DIR" <<'PY'
import hashlib, pathlib, sys
d = pathlib.Path(sys.argv[1])
lines = []
for name in ("verify-proof-tree.sh", "verify_proof_tree.py"):
    p = d / name
    if not p.is_file():
        sys.stderr.write(f"ERROR [VERIFIER_INCOMPLETE]: missing {p}\n")
        raise SystemExit(2)
    lines.append(f"{name}:{hashlib.sha256(p.read_bytes()).hexdigest()}\n")
print(hashlib.sha256("".join(lines).encode("utf-8")).hexdigest())
PY
)"

if [ "$ACTUAL_VERIFIER_SHA256" != "$EXPECTED_VERIFIER_SHA256" ]; then
  echo "ERROR [VERIFIER_SHA_MISMATCH]: shared verifier $SHARED_DIR sha256=$ACTUAL_VERIFIER_SHA256 != pinned $EXPECTED_VERIFIER_SHA256" >&2
  exit 1
fi

exec bash "$SHARED" --root "$ROOT_DIR" "$@"
