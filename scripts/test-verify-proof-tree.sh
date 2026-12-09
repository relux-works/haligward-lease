#!/usr/bin/env bash
set -euo pipefail

# Positive + negative tamper/drift test suite for scripts/verify-proof-tree.sh (schema_version 2).
# Runs strictly inside isolated /tmp copies; NEVER mutates the working tree.
# Execute on the configured Rust/Lean build host (or pass --remote <ssh-host>).

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
REMOTE_HOST=""
while [ $# -gt 0 ]; do
  case "$1" in
    --remote)
      REMOTE_HOST="${2:-}"
      [ -n "$REMOTE_HOST" ] || { echo "ERROR: --remote requires an SSH host alias" >&2; exit 2; }
      shift 2
      ;;
    -h|--help)
      echo "Usage: scripts/test-verify-proof-tree.sh [--remote <ssh-host>]"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

SHARED_VERIFIER="${AXILOOM_VERIFY_PROOF_TREE:-$HOME/.axiloom/scripts/verify-proof-tree.sh}"

if [ -n "$REMOTE_HOST" ]; then
  SHARED_DIR="$(cd "$(dirname "$SHARED_VERIFIER")" && pwd)"
  REMOTE_DIR="/tmp/hl-proof-tree-test-remote"
  ssh "$REMOTE_HOST" "mkdir -p '$REMOTE_DIR/repo' '$REMOTE_DIR/verifier'"
  trap 'ssh "$REMOTE_HOST" "rm -rf '\''$REMOTE_DIR'\''" >/dev/null 2>&1 || true' EXIT
  rsync -az --delete \
    --exclude='.git' --exclude='target' --exclude='lean/.lake' \
    --exclude='.temp' --exclude='.axiloom.json' \
    "$ROOT_DIR/" "$REMOTE_HOST:$REMOTE_DIR/repo/"
  rsync -az "$SHARED_DIR/verify-proof-tree.sh" "$SHARED_DIR/verify_proof_tree.py" "$REMOTE_HOST:$REMOTE_DIR/verifier/"
  ssh "$REMOTE_HOST" "set -euo pipefail
export PATH=\"\$HOME/work/toolchains/aeneas:\$HOME/work/toolchains/bin:\$HOME/.elan/bin:\$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin\"
export AXILOOM_VERIFY_PROOF_TREE='$REMOTE_DIR/verifier/verify-proof-tree.sh'
export AXILOOM_LAKE_CACHE=\"\${AXILOOM_LAKE_CACHE:-\$HOME/work/toolchains/lake-packages}\"
export CARGO_TARGET_DIR=\"\${CARGO_TARGET_DIR:-$REMOTE_DIR/target}\"
cd '$REMOTE_DIR/repo'
./scripts/test-verify-proof-tree.sh"
  exit 0
fi

export AXILOOM_VERIFY_PROOF_TREE="$SHARED_VERIFIER"
LAKE_CACHE_DIR="${AXILOOM_LAKE_CACHE:-${HALIGWARD_LEASE_LAKE_CACHE:-$HOME/work/toolchains/lake-packages}}"
if [ ! -d "$LAKE_CACHE_DIR" ] && [ -d "$ROOT_DIR/lean/.lake/packages" ]; then
  LAKE_CACHE_DIR="$ROOT_DIR/lean/.lake/packages"
fi
export AXILOOM_LAKE_CACHE="$LAKE_CACHE_DIR"

TMP_BASE="$(mktemp -d "${TMPDIR:-/tmp}/hl-proof-tree-test.XXXXXX")"
trap 'rm -rf "$TMP_BASE"' EXIT

# Pre-build a single clean sandbox lake cache once so all 11 checks run in seconds.
SEED_SB="$TMP_BASE/_seed"
mkdir -p "$SEED_SB"
rsync -a --exclude='.git' --exclude='target' --exclude='lean/.lake' --exclude='.temp' --exclude='.axiloom.json' \
  "$ROOT_DIR/" "$SEED_SB/"
"$SEED_SB/scripts/verify-proof-tree.sh" --offline --strict-fspec --strict-shell-seam --skip-cargo-test >/dev/null

make_sandbox() {
  local name="$1"
  local dst="$TMP_BASE/$name"
  mkdir -p "$dst"
  rsync -a --exclude='.git' --exclude='target' --exclude='lean/.lake' --exclude='.temp' --exclude='.axiloom.json' \
    "$ROOT_DIR/" "$dst/"
  mkdir -p "$dst/lean/.lake"
  if [ -e "$SEED_SB/lean/.lake/packages" ]; then
    ln -s "$(cd "$SEED_SB/lean/.lake" && pwd -P)/packages" "$dst/lean/.lake/packages"
  fi
  if [ -d "$SEED_SB/lean/.lake/build" ]; then
    cp -R "$SEED_SB/lean/.lake/build" "$dst/lean/.lake/build"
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

echo "==> [1/11] Positive control: clean repo passes verify-proof-tree.sh (--offline --strict-fspec --strict-shell-seam)"
SB_POS="$(make_sandbox pos)"
OUT1="$TMP_BASE/pos1.json"
OUT2="$TMP_BASE/pos2.json"
"$SB_POS/scripts/verify-proof-tree.sh" --offline --strict-fspec --strict-shell-seam --skip-cargo-test > "$OUT1"
"$SB_POS/scripts/verify-proof-tree.sh" --offline --strict-fspec --strict-shell-seam --skip-cargo-test > "$OUT2"
diff -u "$OUT1" "$OUT2"
DIGEST="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["schema_version"]==2; assert len(d["proof_tree_sha256"])==64; assert d["counts"]["proven"]==40; assert d["counts"]["conformance_only"]==44; assert d["counts"]["gap"]==2; assert d["counts"]["theorems_check_axioms_gated"]==17; assert d["shell_seam_audit"]["unproven_called_core_fns"]==[]; print(d["proof_tree_sha256"])' "$OUT1")"
echo "PASS [positive-control]: deterministic proof_tree_sha256=$DIGEST"

echo "==> [2/11] Negative (a): stale spec_rev_id triggers SPEC_REV_DRIFT"
SB_A="$(make_sandbox neg-stale-spec)"
python3 - "$SB_A/lean/proof-manifest.json" "$TMP_BASE/live_revs_stale.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
revs = dict(m["specs"])
revs["FSPEC-001"] = "rev_tampered_newer_board_head"
json.dump(revs, open(sys.argv[2], "w"))
PY
assert_fails_with "neg-a-stale-spec-rev" "SPEC_REV_DRIFT" \
  "$SB_A/scripts/verify-proof-tree.sh" --spec-revs-file "$TMP_BASE/live_revs_stale.json" --strict-fspec --strict-shell-seam --skip-cargo-test

echo "==> [3/11] Negative (b): modified Rust core causing Aeneas drift triggers AENEAS_DRIFT"
SB_B="$(make_sandbox neg-aeneas-drift)"
python3 - "$SB_B/crates/haligward-lease-core/src/policy.rs" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
txt = p.read_text()
assert "priority < 0" in txt
p.write_text(txt.replace("priority < 0", "priority < -1", 1))
PY
assert_fails_with "neg-b-aeneas-drift" "AENEAS_DRIFT" \
  "$SB_B/scripts/verify-proof-tree.sh" --offline --strict-fspec --strict-shell-seam --skip-cargo-test

echo "==> [4/11] Negative (c1): theorem removed from CheckAxioms.lean triggers CHECK_AXIOMS_MISSING"
SB_C1="$(make_sandbox neg-check-axioms)"
python3 - "$SB_C1/lean/HaligwardLeaseCore/CheckAxioms.lean" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
lines = [l for l in p.read_text().splitlines(True) if "disable_if_saturated_sound" not in l]
p.write_text("".join(lines))
PY
assert_fails_with "neg-c1-missing-check-axioms" "CHECK_AXIOMS_MISSING" \
  "$SB_C1/scripts/verify-proof-tree.sh" --offline --strict-fspec --strict-shell-seam --skip-cargo-test

echo "==> [5/11] Negative (c2): sorry injected into Proofs.lean triggers PROOF_HYGIENE_FAILED"
SB_C2="$(make_sandbox neg-sorry)"
python3 - "$SB_C2/lean/HaligwardLeaseCore/Proofs.lean" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text() + "\nprivate theorem tampered_sorry : True := by sorry\n")
PY
assert_fails_with "neg-c2-sorry-injected" "PROOF_HYGIENE_FAILED" \
  "$SB_C2/scripts/verify-proof-tree.sh" --offline --strict-fspec --strict-shell-seam --skip-cargo-test

echo "==> [6/11] Negative (c3): theorem not referencing claimed aeneas_def triggers THEOREM_DEF_UNREFERENCED"
SB_C3="$(make_sandbox neg-unref-def)"
python3 - "$SB_C3/lean/proof-manifest.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
m = json.loads(p.read_text())
for item in m["proven"]:
    if item["rule_id"] == "HL-FCORE-014":
        item["aeneas_def"] = "rbac.evaluate_rbac"
p.write_text(json.dumps(m, indent=2) + "\n")
PY
assert_fails_with "neg-c3-theorem-def-unreferenced" "THEOREM_DEF_UNREFERENCED" \
  "$SB_C3/scripts/verify-proof-tree.sh" --offline --strict-fspec --strict-shell-seam --skip-cargo-test

echo "==> [7/11] Negative (d): missing conformance_only test_symbol triggers CONFORMANCE_SYMBOL_MISSING"
SB_D="$(make_sandbox neg-conf-sym)"
python3 - "$SB_D/lean/proof-manifest.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
m = json.loads(p.read_text())
m["conformance_only"][0]["test_symbol"] = "nonexistent_tampered_conformance_test_symbol"
p.write_text(json.dumps(m, indent=2) + "\n")
PY
assert_fails_with "neg-d-missing-conformance-symbol" "CONFORMANCE_SYMBOL_MISSING" \
  "$SB_D/scripts/verify-proof-tree.sh" --offline --strict-fspec --strict-shell-seam --skip-cargo-test

echo "==> [8/11] Negative (e): FSPEC rule placed in conformance_only triggers FSPEC_LOOPHOLE_REFUSED"
SB_E="$(make_sandbox neg-fspec-loophole)"
python3 - "$SB_E/lean/proof-manifest.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
m = json.loads(p.read_text())
moved = next(x for x in m["proven"] if x["rule_id"] == "HL-FCORE-001")
m["proven"] = [x for x in m["proven"] if x["rule_id"] != "HL-FCORE-001"]
m["conformance_only"].append({
    "rule_id": moved["rule_id"],
    "spec_key": moved["spec_key"],
    "spec_rev_id": moved["spec_rev_id"],
    "boundary_reason": "os",
    "conf_key": "CONF-001",
    "test_crate": "haligward-lease-server",
    "test_symbol": "seam_waiter_outranks_matches_sqlite_promotion_order",
})
p.write_text(json.dumps(m, indent=2) + "\n")
PY
assert_fails_with "neg-e-fspec-loophole" "FSPEC_LOOPHOLE_REFUSED" \
  "$SB_E/scripts/verify-proof-tree.sh" --offline --strict-fspec --strict-shell-seam --skip-cargo-test

echo "==> [9/11] Negative (f): model_only entry missing seam_test_symbol triggers MODEL_ONLY_UNMITIGATED"
SB_F="$(make_sandbox neg-model-unmitigated)"
python3 - "$SB_F/lean/proof-manifest.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
m = json.loads(p.read_text())
for item in m["proven"]:
    if item["rule_id"] == "HL-FCORE-016":
        item.pop("seam_test_symbol", None)
p.write_text(json.dumps(m, indent=2) + "\n")
PY
assert_fails_with "neg-f-model-only-unmitigated" "MODEL_ONLY_UNMITIGATED" \
  "$SB_F/scripts/verify-proof-tree.sh" --offline --strict-fspec --strict-shell-seam --skip-cargo-test

echo "==> [10/11] Negative (g): uncalled core model marked direct_call triggers MODEL_ONLY_MISLABELED"
SB_G="$(make_sandbox neg-model-mislabeled)"
python3 - "$SB_G/lean/proof-manifest.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
m = json.loads(p.read_text())
for item in m["proven"]:
    if item["rule_id"] == "HL-FCORE-016":
        item["binding_kind"] = "direct_call"
        item.pop("seam_test_crate", None)
        item.pop("seam_test_symbol", None)
p.write_text(json.dumps(m, indent=2) + "\n")
PY
assert_fails_with "neg-g-model-only-mislabeled" "MODEL_ONLY_MISLABELED" \
  "$SB_G/scripts/verify-proof-tree.sh" --offline --strict-fspec --strict-shell-seam --skip-cargo-test

echo "==> [11/11] Negative (h): production shell call to unproven core fn triggers UNPROVEN_CORE_CALLER"
SB_H="$(make_sandbox neg-unproven-caller)"
python3 - "$SB_H/crates/haligward-lease-server/src/rbac.rs" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text() + "\n#[allow(dead_code)]\nfn _tampered_unproven_call() -> bool { haligward_lease_core::is_lease_terminal(haligward_lease_core::LeaseState::Active) }\n")
PY
assert_fails_with "neg-h-unproven-core-caller" "UNPROVEN_CORE_CALLER" \
  "$SB_H/scripts/verify-proof-tree.sh" --offline --strict-fspec --strict-shell-seam --skip-cargo-test

echo "OK: All 11 Proof-to-Spec Pinning Tree v2 tests passed (1 positive + 10 fail-closed tamper/drift/seam gates)!"
