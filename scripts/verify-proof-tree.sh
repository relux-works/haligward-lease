#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
REMOTE_HOST=""
OFFLINE=0
SPEC_REVS_FILE=""
WRITE_ATTESTATION=""
SKIP_CARGO_TEST=0

while [ $# -gt 0 ]; do
  case "$1" in
    --offline)
      OFFLINE=1
      shift
      ;;
    --remote)
      REMOTE_HOST="${2:-}"
      [ -n "$REMOTE_HOST" ] || { echo "ERROR: --remote requires an SSH host alias" >&2; exit 2; }
      shift 2
      ;;
    --spec-revs-file)
      SPEC_REVS_FILE="${2:-}"
      [ -n "$SPEC_REVS_FILE" ] || { echo "ERROR: --spec-revs-file requires a file path" >&2; exit 2; }
      shift 2
      ;;
    --write-attestation)
      WRITE_ATTESTATION="${2:-}"
      [ -n "$WRITE_ATTESTATION" ] || { echo "ERROR: --write-attestation requires a file path" >&2; exit 2; }
      shift 2
      ;;
    --skip-cargo-test)
      SKIP_CARGO_TEST=1
      shift
      ;;
    -h|--help)
      cat <<'USAGE'
Usage: scripts/verify-proof-tree.sh [OPTIONS]
  --offline                    Skip live Axiloom board query (isolated CI/tamper tests)
  --remote <ssh-host>          Run live Axiloom check locally and offload Charon/Aeneas/Lean/Cargo to <ssh-host>
  --spec-revs-file <path>      Verify manifest spec_rev_ids against a pre-captured JSON map
  --write-attestation <path>   Write canonical JSON attestation to <path>
  --skip-cargo-test            Skip cargo test execution (unit testing tamper gates only)
USAGE
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -n "$REMOTE_HOST" ]; then
  TMP_LOCAL="$(mktemp -d)"
  trap 'rm -rf "$TMP_LOCAL"' EXIT
  REVS_ARG=""
  if [ "$OFFLINE" -eq 1 ]; then
    REVS_ARG="--offline"
  elif [ -n "$SPEC_REVS_FILE" ]; then
    cp "$SPEC_REVS_FILE" "$TMP_LOCAL/spec_revs.json"
    REVS_ARG="--spec-revs-file /tmp/hl-proof-tree-run/spec_revs.json"
  else
    python3 "$ROOT_DIR/scripts/verify_proof_tree.py" --root "$ROOT_DIR" --dump-live-revs "$TMP_LOCAL/spec_revs.json"
    REVS_ARG="--spec-revs-file /tmp/hl-proof-tree-run/spec_revs.json"
  fi

  REMOTE_DIR="/tmp/hl-proof-tree-run"
  ssh "$REMOTE_HOST" "mkdir -p '$REMOTE_DIR/repo'"
  rsync -az --delete \
    --exclude='.git' --exclude='target' --exclude='lean/.lake' \
    --exclude='.temp' --exclude='.axiloom.json' \
    "$ROOT_DIR/" "$REMOTE_HOST:$REMOTE_DIR/repo/"
  if [ -f "$TMP_LOCAL/spec_revs.json" ]; then
    rsync -az "$TMP_LOCAL/spec_revs.json" "$REMOTE_HOST:$REMOTE_DIR/spec_revs.json"
  fi

  EXTRA_ARGS=""
  if [ "$SKIP_CARGO_TEST" -eq 1 ]; then
    EXTRA_ARGS="--skip-cargo-test"
  fi
  LAKE_CACHE_REMOTE="${HALIGWARD_LEASE_LAKE_CACHE:-}"
  TARGET_REMOTE="${CARGO_TARGET_DIR:-/tmp/hl-proof-tree-target}"
  ATTEST_JSON="$(ssh "$REMOTE_HOST" "set -euo pipefail
export PATH=\"\$HOME/work/toolchains/aeneas:\$HOME/work/toolchains/bin:\$HOME/.elan/bin:\$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin\"
export CARGO_TARGET_DIR='$TARGET_REMOTE'
export HALIGWARD_LEASE_LAKE_CACHE='$LAKE_CACHE_REMOTE'
cd '$REMOTE_DIR/repo'
./scripts/verify-proof-tree.sh $REVS_ARG $EXTRA_ARGS")"

  if [ -n "$WRITE_ATTESTATION" ]; then
    printf '%s\n' "$ATTEST_JSON" > "$WRITE_ATTESTATION"
  fi
  printf '%s\n' "$ATTEST_JSON"
  exit 0
fi

TOOLCHAIN_AENEAS="${AENEAS_HOME:-$HOME/work/toolchains/aeneas}"
TOOLCHAIN_CHARON="${CHARON_HOME:-$HOME/work/toolchains/charon}"
for d in "$HOME/.cargo/bin" "$HOME/.elan/bin" "$TOOLCHAIN_CHARON" "$HOME/work/toolchains/bin" "$TOOLCHAIN_AENEAS"; do
  if [ -d "$d" ]; then
    PATH="$d:$PATH"
  fi
done
export PATH

PY_ARGS=(--root "$ROOT_DIR")
if [ "$OFFLINE" -eq 1 ]; then
  PY_ARGS+=(--offline)
fi
if [ -n "$SPEC_REVS_FILE" ]; then
  PY_ARGS+=(--spec-revs-file "$SPEC_REVS_FILE")
fi
if [ -n "$WRITE_ATTESTATION" ]; then
  PY_ARGS+=(--write-attestation "$WRITE_ATTESTATION")
fi
if [ "$SKIP_CARGO_TEST" -eq 1 ]; then
  PY_ARGS+=(--skip-cargo-test)
fi

exec python3 "$ROOT_DIR/scripts/verify_proof_tree.py" "${PY_ARGS[@]}"
