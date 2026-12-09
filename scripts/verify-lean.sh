#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TOOLCHAIN_AENEAS="${AENEAS_HOME:-$HOME/work/toolchains/aeneas}"
TOOLCHAIN_CHARON="${CHARON_HOME:-$HOME/work/toolchains/charon}"
LAKE_CACHE="${AXILOOM_LAKE_CACHE:-${HALIGWARD_LEASE_LAKE_CACHE:-$HOME/work/toolchains/lake-packages}}"
for d in "$HOME/.cargo/bin" "$HOME/.elan/bin" "$TOOLCHAIN_CHARON" "$HOME/work/toolchains/bin" "$TOOLCHAIN_AENEAS"; do
  if [ -d "$d" ]; then
    PATH="$d:$PATH"
  fi
done
export PATH

echo "==> [1/4] Extracting crates/haligward-lease-core to LLBC via Charon (--no-default-features)"
(
  cd "$ROOT_DIR/crates/haligward-lease-core"
  RUSTUP_TOOLCHAIN=nightly-2026-11-25 charon cargo --preset=aeneas --dest-file "$ROOT_DIR/lean/haligward_lease_core.llbc" -- --no-default-features
)

echo "==> [2/4] Translating LLBC to Lean 4 via Aeneas"
mkdir -p "$ROOT_DIR/lean/HaligwardLeaseCore"
aeneas -backend lean -dest "$ROOT_DIR/lean/HaligwardLeaseCore" "$ROOT_DIR/lean/haligward_lease_core.llbc"

echo "==> [3/4] Checking Lean 4 proof hygiene (0 sorry / 0 admit / 0 custom axiom / 0 noncomputable / 0 bv_decide)"
if grep -rnE '\b(sorry|admit|bv_decide)\b|^[[:space:]]*(noncomputable|axiom)\b' "$ROOT_DIR/lean/HaligwardLeaseCore.lean" "$ROOT_DIR/lean/HaligwardLeaseCore/" --include='*.lean'; then
  echo "ERROR: Forbidden proof escape hatch or extraction axiom detected!" >&2
  exit 1
fi

echo "==> [4/4] Verifying all 17 Lean 4 safety theorems & CheckAxioms gate via lake build"
(
  cd "$ROOT_DIR/lean"
  if [ ! -e ".lake/packages" ] && [ -n "$LAKE_CACHE" ] && [ -d "$LAKE_CACHE" ]; then
    mkdir -p .lake
    ln -s "$LAKE_CACHE" .lake/packages
  elif [ ! -d ".lake/packages/aeneas" ]; then
    lake update
  fi
  if [ -d "$TOOLCHAIN_AENEAS/backends/lean/.lake/build" ] && [ ! -f ".lake/packages/aeneas/backends/lean/.lake/build/lib/lean/Aeneas.olean" ]; then
    mkdir -p ".lake/packages/aeneas/backends/lean/.lake"
    cp -R "$TOOLCHAIN_AENEAS/backends/lean/.lake/build" ".lake/packages/aeneas/backends/lean/.lake/"
  fi
  lake build
)
echo "OK: haligward-lease-core extracted and all 17 safety theorems verified in Lean 4 (0 sorry, standard axioms only)!"
