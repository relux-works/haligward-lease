#!/usr/bin/env bash
set -euo pipefail

# Positive + negative tamper/drift test suite for scripts/verify-proof-tree.sh.
# Runs strictly inside isolated /tmp copies; NEVER mutates the working tree.
# Execute on the configured Rust/Lean build host (never locally on constrained hosts).

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
LAKE_CACHE_DIR="${HALIGWARD_LEASE_LAKE_CACHE:-}"
if [ -z "$LAKE_CACHE_DIR" ] && [ -d "$ROOT_DIR/lean/.lake/packages" ]; then
  LAKE_CACHE_DIR="$ROOT_DIR/lean/.lake/packages"
fi
export HALIGWARD_LEASE_LAKE_CACHE="$LAKE_CACHE_DIR"

TMP_BASE="$(mktemp -d "${TMPDIR:-/tmp}/hl-proof-tree-test.XXXXXX")"
trap 'rm -rf "$TMP_BASE"' EXIT

make_sandbox() {
  local name="$1"
  local dst="$TMP_BASE/$name"
  mkdir -p "$dst"
  rsync -a --exclude='.git' --exclude='target' --exclude='lean/.lake' --exclude='.temp' --exclude='.axiloom.json' \
    "$ROOT_DIR/" "$dst/"
  # Reuse pre-built .lake/build & .lake/packages if present so negative tests complete in seconds.
  if [ -d "$ROOT_DIR/lean/.lake" ]; then
    mkdir -p "$dst/lean/.lake"
    if [ -e "$ROOT_DIR/lean/.lake/packages" ]; then
      ln -s "$(cd "$ROOT_DIR/lean/.lake" && pwd -P)/packages" "$dst/lean/.lake/packages"
    fi
    if [ -d "$ROOT_DIR/lean/.lake/build" ]; then
      cp -R "$ROOT_DIR/lean/.lake/build" "$dst/lean/.lake/build"
    fi
    if [ -f "$ROOT_DIR/lean/.lake/package-overrides.json" ]; then
      cp "$ROOT_DIR/lean/.lake/package-overrides.json" "$dst/lean/.lake/"
    fi
  fi
  printf '%s\n' "$dst"
}

assert_fails_with() {
  local label="$1"
  local expected_code="$2"
  shift 2
  local out_file="$TMP_BASE/${label}.out"
  if "$@" >"$out_file" 2>&1; then
    echo "FAIL [$label]: expected non-zero exit with [$expected_code], but succeeded!" >&2
    cat "$out_file" >&2
    exit 1
  fi
  if ! grep -q "$expected_code" "$out_file"; then
    echo "FAIL [$label]: expected error code [$expected_code], got:" >&2
    cat "$out_file" >&2
    exit 1
  fi
  echo "PASS [$label]: failed closed with [$expected_code]"
}

echo "==> [1/7] Positive control: clean repo passes verify-proof-tree.sh (--offline + deterministic digest)"
SB_POS="$(make_sandbox pos)"
OUT1="$TMP_BASE/pos1.json"
OUT2="$TMP_BASE/pos2.json"
"$SB_POS/scripts/verify-proof-tree.sh" --offline --skip-cargo-test > "$OUT1"
"$SB_POS/scripts/verify-proof-tree.sh" --offline --skip-cargo-test > "$OUT2"
diff -u "$OUT1" "$OUT2"
DIGEST="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert len(d["proof_tree_sha256"])==64; assert d["counts"]["proven"]==26; assert d["counts"]["conformance_only"]==44; assert d["counts"]["gap"]==2; print(d["proof_tree_sha256"])' "$OUT1")"
echo "PASS [positive-control]: deterministic proof_tree_sha256=$DIGEST"

echo "==> [2/7] Negative (a): stale spec_rev_id triggers SPEC_REV_DRIFT"
SB_A="$(make_sandbox neg-stale-spec)"
python3 - "$SB_A/lean/proof-manifest.json" "$TMP_BASE/live_revs_stale.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
revs = dict(m["specs"])
revs["SPEC-001"] = "rev_tampered_newer_board_head"
json.dump(revs, open(sys.argv[2], "w"))
PY
assert_fails_with "neg-a-stale-spec-rev" "SPEC_REV_DRIFT" \
  "$SB_A/scripts/verify-proof-tree.sh" --spec-revs-file "$TMP_BASE/live_revs_stale.json" --skip-cargo-test

echo "==> [3/7] Negative (b): modified Rust core causing Aeneas drift triggers AENEAS_DRIFT"
SB_B="$(make_sandbox neg-aeneas-drift)"
python3 - "$SB_B/crates/haligward-lease-core/src/policy.rs" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
txt = p.read_text()
assert "priority < 0" in txt
p.write_text(txt.replace("priority < 0", "priority < -1", 1))
PY
assert_fails_with "neg-b-aeneas-drift" "AENEAS_DRIFT" \
  "$SB_B/scripts/verify-proof-tree.sh" --offline --skip-cargo-test

echo "==> [4/7] Negative (c1): theorem removed from CheckAxioms.lean triggers CHECK_AXIOMS_MISSING"
SB_C1="$(make_sandbox neg-check-axioms)"
python3 - "$SB_C1/lean/HaligwardLeaseCore/CheckAxioms.lean" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
lines = [l for l in p.read_text().splitlines(True) if "pool_policy_bounds_sound" not in l]
p.write_text("".join(lines))
PY
assert_fails_with "neg-c1-missing-check-axioms" "CHECK_AXIOMS_MISSING" \
  "$SB_C1/scripts/verify-proof-tree.sh" --offline --skip-cargo-test

echo "==> [5/7] Negative (c2): sorry injected into Proofs.lean triggers PROOF_HYGIENE_FAILED"
SB_C2="$(make_sandbox neg-sorry)"
python3 - "$SB_C2/lean/HaligwardLeaseCore/Proofs.lean" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
txt = p.read_text()
p.write_text(txt + "\nprivate theorem tampered_sorry : True := by sorry\n")
PY
assert_fails_with "neg-c2-sorry-injected" "PROOF_HYGIENE_FAILED" \
  "$SB_C2/scripts/verify-proof-tree.sh" --offline --skip-cargo-test

echo "==> [6/7] Negative (c3): theorem not referencing claimed aeneas_def triggers THEOREM_DEF_UNREFERENCED"
SB_C3="$(make_sandbox neg-unref-def)"
python3 - "$SB_C3/lean/proof-manifest.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
m = json.loads(p.read_text())
# Point pool_policy_bounds_sound at an unrelated real Aeneas def (rbac.evaluate_rbac)
for item in m["proven"]:
    if item["rule_id"] == "HL-CORE-003":
        item["aeneas_def"] = "rbac.evaluate_rbac"
p.write_text(json.dumps(m, indent=2) + "\n")
PY
assert_fails_with "neg-c3-theorem-def-unreferenced" "THEOREM_DEF_UNREFERENCED" \
  "$SB_C3/scripts/verify-proof-tree.sh" --offline --skip-cargo-test

echo "==> [7/7] Negative (d): missing conformance_only test_symbol triggers CONFORMANCE_SYMBOL_MISSING"
SB_D="$(make_sandbox neg-conf-sym)"
python3 - "$SB_D/lean/proof-manifest.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
m = json.loads(p.read_text())
m["conformance_only"][0]["test_symbol"] = "nonexistent_tampered_conformance_test_symbol"
p.write_text(json.dumps(m, indent=2) + "\n")
PY
assert_fails_with "neg-d-missing-conformance-symbol" "CONFORMANCE_SYMBOL_MISSING" \
  "$SB_D/scripts/verify-proof-tree.sh" --offline --skip-cargo-test

echo "OK: All 7 Proof-to-Spec Pinning Tree tests passed (1 positive + 6 fail-closed tamper/drift gates)!"
