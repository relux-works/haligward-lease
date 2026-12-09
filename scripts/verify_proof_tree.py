#!/usr/bin/env python3
"""Fail-closed Proof-to-Spec Pinning Tree verifier for Haligward Lease."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ALLOWED_BOUNDARIES = {"io", "sqlite", "http", "os"}
FORBIDDEN_LEAN_RE = re.compile(
    r"\b(sorry|admit|bv_decide)\b|^[ \t]*(noncomputable|axiom|opaque|unsafe|extern|implemented_by)\b",
    re.M,
)


def fail(code: str, detail: str) -> None:
    sys.stderr.write(f"ERROR [{code}]: {detail}\n")
    raise SystemExit(1)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    return sha256_bytes(path.read_bytes())


def strip_lean_comments(src: str) -> str:
    # Remove /- ... -/ block comments (respecting nesting) and -- line comments.
    out: list[str] = []
    i = 0
    n = len(src)
    depth = 0
    while i < n:
        if depth == 0 and src[i : i + 2] == "--":
            while i < n and src[i] != "\n":
                i += 1
        elif src[i : i + 2] == "/-":
            depth += 1
            i += 2
        elif depth > 0 and src[i : i + 2] == "-/":
            depth -= 1
            i += 2
        elif depth == 0:
            out.append(src[i])
            i += 1
        else:
            if src[i] == "\n":
                out.append("\n")
            i += 1
    return "".join(out)


def query_live_spec_revs(spec_keys: list[str]) -> dict[str, str]:
    live: dict[str, str] = {}
    for key in sorted(spec_keys):
        try:
            proc = subprocess.run(
                ["axiloom", "-format", "json", "q", f'detail(key="{key}")'],
                capture_output=True,
                text=True,
                check=False,
            )
        except FileNotFoundError:
            fail("SPEC_REV_DRIFT", "axiloom CLI not found (pass --offline only for isolated CI)")
        if proc.returncode != 0:
            fail("SPEC_REV_DRIFT", f"axiloom query failed for {key}: {proc.stderr.strip() or proc.stdout.strip()}")
        try:
            data = json.loads(proc.stdout)
            rev = data["result"]["node"]["head_revision_id"]
        except Exception as exc:
            fail("SPEC_REV_DRIFT", f"unexpected axiloom response for {key}: {exc}")
        if not isinstance(rev, str) or not rev:
            fail("SPEC_REV_DRIFT", f"empty head_revision_id for {key}")
        live[key] = rev
    return live


def step_a_spec_freshness(
    root: pathlib.Path,
    manifest: dict,
    offline: bool,
    spec_revs_file: pathlib.Path | None,
) -> dict[str, str]:
    if manifest.get("schema_version") != 1:
        fail("MANIFEST_INVALID", "schema_version must equal 1")
    specs = manifest.get("specs")
    if not isinstance(specs, dict) or not specs:
        fail("MANIFEST_INVALID", "manifest specs map is required")

    seen: set[tuple[str, str]] = set()
    for bucket in ("proven", "conformance_only", "gap"):
        items = manifest.get(bucket)
        if not isinstance(items, list):
            fail("MANIFEST_INVALID", f"manifest.{bucket} must be a list")
        for item in items:
            sk = item.get("spec_key")
            rid = item.get("rule_id")
            srev = item.get("spec_rev_id")
            if sk not in specs or specs[sk] != srev:
                fail("SPEC_REV_DRIFT", f"{rid}: spec_rev_id {srev!r} does not match specs[{sk!r}]={specs.get(sk)!r}")
            if (sk, rid) in seen:
                fail("MANIFEST_INVALID", f"duplicate rule entry {(sk, rid)}")
            seen.add((sk, rid))
            if bucket == "proven" and item.get("check_axioms_gated") is not True:
                fail("CHECK_AXIOMS_MISSING", f"{rid}: check_axioms_gated must be true")
            if bucket == "conformance_only" and item.get("boundary_reason") not in ALLOWED_BOUNDARIES:
                fail("MANIFEST_INVALID", f"{rid}: invalid boundary_reason {item.get('boundary_reason')!r}")

    # Check completeness against local .spec/specs/SPEC-*.md snapshots if present.
    spec_rules: set[tuple[str, str]] = set()
    for sk in sorted(specs):
        sp = root / ".spec" / "specs" / f"{sk}.md"
        if not sp.is_file():
            fail("MANIFEST_RULE_DRIFT", f"missing spec snapshot {sp}")
        for m in re.findall(r"^\| `(HL-[A-Z0-9-]+)` \|", sp.read_text(), re.M):
            spec_rules.add((sk, m))
    missing = sorted(spec_rules - seen)
    extra = sorted(seen - spec_rules)
    if missing or extra:
        fail("MANIFEST_RULE_DRIFT", f"rule inventory mismatch missing={missing} extra={extra}")

    if spec_revs_file is not None:
        live = json.loads(spec_revs_file.read_text())
    elif offline:
        return dict(specs)
    else:
        live = query_live_spec_revs(list(specs.keys()))

    for sk, pinned in sorted(specs.items()):
        actual = live.get(sk)
        if actual != pinned:
            fail("SPEC_REV_DRIFT", f"{sk}: manifest pinned {pinned!r} != live {actual!r}")
    return {k: live[k] for k in sorted(specs)}


def step_b_zero_extraction_drift(root: pathlib.Path, manifest: dict) -> None:
    core_dir = root / manifest["core_crate"]
    committed = root / manifest["aeneas_lean"]
    if not committed.is_file():
        fail("AENEAS_DRIFT", f"missing committed Aeneas file {committed}")

    with tempfile.TemporaryDirectory(prefix="hl-aeneas-drift-") as tmp:
        tmp_path = pathlib.Path(tmp)
        llbc = tmp_path / "haligward_lease_core.llbc"
        out_dir = tmp_path / "out"
        out_dir.mkdir(parents=True, exist_ok=True)

        env = os.environ.copy()
        env["RUSTUP_TOOLCHAIN"] = env.get("CHARON_RUSTUP_TOOLCHAIN", "nightly-2026-11-25")
        p1 = subprocess.run(
            [
                "charon",
                "cargo",
                "--preset=aeneas",
                "--dest-file",
                str(llbc),
                "--",
                "--no-default-features",
            ],
            cwd=core_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if p1.returncode != 0:
            fail("AENEAS_DRIFT", f"charon extraction failed:\n{p1.stderr}\n{p1.stdout}")

        p2 = subprocess.run(
            ["aeneas", "-backend", "lean", "-dest", str(out_dir), str(llbc)],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        if p2.returncode != 0:
            fail("AENEAS_DRIFT", f"aeneas translation failed:\n{p2.stderr}\n{p2.stdout}")

        fresh = out_dir / "HaligwardLeaseCore.lean"
        if not fresh.is_file():
            fail("AENEAS_DRIFT", f"aeneas did not emit {fresh}")

        diff = subprocess.run(
            ["diff", "-u", str(committed), str(fresh)],
            capture_output=True,
            text=True,
            check=False,
        )
        if diff.returncode != 0:
            preview = "\n".join(diff.stdout.splitlines()[:80])
            fail("AENEAS_DRIFT", f"committed HaligwardLeaseCore.lean drifted from fresh Charon+Aeneas extraction:\n{preview}")


def step_c_theorem_and_axiom_gate(root: pathlib.Path, manifest: dict) -> None:
    lean_dir = root / "lean"
    aeneas_path = root / manifest["aeneas_lean"]
    check_path = root / manifest["check_axioms_lean"]

    # 1. Static proof hygiene scan (0 sorry/admit/bv_decide/noncomputable/axiom/opaque/unsafe/extern)
    lean_files = [lean_dir / "HaligwardLeaseCore.lean", *sorted((lean_dir / "HaligwardLeaseCore").glob("*.lean"))]
    for lf in lean_files:
        cleaned = strip_lean_comments(lf.read_text())
        m = FORBIDDEN_LEAN_RE.search(cleaned)
        if m:
            fail("PROOF_HYGIENE_FAILED", f"forbidden Lean construct {m.group(0)!r} in {lf.relative_to(root)}")

    # 2. CheckAxioms.lean requiredTheorems coverage
    check_cleaned = strip_lean_comments(check_path.read_text())
    req_thms = set(re.findall(r"``(HaligwardLeaseCore\.Proofs\.[A-Za-z0-9_]+)", check_cleaned))
    if not req_thms:
        fail("CHECK_AXIOMS_MISSING", "no requiredTheorems found in CheckAxioms.lean")

    # 3. Aeneas definition existence in HaligwardLeaseCore.lean
    aeneas_text = aeneas_path.read_text()
    pairs: list[tuple[str, str]] = []
    for item in manifest["proven"]:
        thm = item["lean_theorem"]
        adef = item["aeneas_def"]
        if thm not in req_thms:
            fail("CHECK_AXIOMS_MISSING", f"{item['rule_id']}: theorem {thm} missing from CheckAxioms.lean requiredTheorems")
        if not re.search(rf"^def {re.escape(adef)}\b", aeneas_text, re.M):
            fail("AENEAS_DEF_MISSING", f"{item['rule_id']}: def {adef} not found in {manifest['aeneas_lean']}")
        pairs.append((thm, f"haligward_lease_core.{adef}"))

    # 4. Prepare .lake/packages cache symlink if configured, then run lake build (0 errors/warnings)
    lake_cache = os.environ.get("HALIGWARD_LEASE_LAKE_CACHE", "")
    packages_link = lean_dir / ".lake" / "packages"
    if not packages_link.exists() and lake_cache and pathlib.Path(lake_cache).is_dir():
        packages_link.parent.mkdir(parents=True, exist_ok=True)
        packages_link.symlink_to(lake_cache)

    lb = subprocess.run(["lake", "build"], cwd=lean_dir, capture_output=True, text=True, check=False)
    combined = (lb.stdout or "") + "\n" + (lb.stderr or "")
    if lb.returncode != 0:
        fail("LAKE_BUILD_FAILED", f"lake build failed (exit {lb.returncode}):\n{combined[-3000:]}")
    if re.search(r"(^|\n)warning: ", combined) or re.search(r"(^|\n)error: ", combined):
        fail("LAKE_BUILD_FAILED", f"lake build emitted warnings/errors:\n{combined[-3000:]}")

    # 5. Kernel-level Lean Meta check: every (theorem, aeneas_def) pair MUST genuinely reference
    #    haligward_lease_core.<aeneas_def> inside the theorem statement (transitively expanding
    #    HaligwardLeaseCore.Proofs.* helpers), AND satisfy the strict 3-axiom allowlist.
    dedup_pairs = sorted(set(pairs))
    pair_literals = ", ".join(f"(``{t}, ``{d})" for t, d in dedup_pairs)
    lean_probe = f"""
import Lean
import HaligwardLeaseCore.CheckAxioms
open Lean

partial def collectRefs (env : Environment) (fuel : Nat) (visited : NameSet) (queue : List Name) : NameSet :=
  match fuel, queue with
  | 0, _ => visited
  | _, [] => visited
  | fuel + 1, n :: rest =>
    if visited.contains n then
      collectRefs env fuel visited rest
    else
      let visited' := visited.insert n
      let expand := n.toString.startsWith "HaligwardLeaseCore.Proofs."
      let next :=
        if expand then
          match env.find? n with
          | some info =>
            let fromType := info.type.getUsedConstants.toList
            let fromVal := match info.value? with
              | some v => v.getUsedConstants.toList
              | none => []
            fromType ++ fromVal ++ rest
          | none => rest
        else
          rest
      collectRefs env fuel visited' next

#eval show MetaM Unit from do
  let env ← getEnv
  let allowed : List Name := [``propext, ``Classical.choice, ``Quot.sound]
  let pairs : List (Name × Name) := [{pair_literals}]
  for (thm, targetDef) in pairs do
    let axioms ← collectAxioms thm
    for ax in axioms do
      if !allowed.contains ax then
        throwError "FORBIDDEN_AXIOM {{ax}} in {{thm}}"
    let some info := env.find? thm
      | throwError "THEOREM_MISSING {{thm}}"
    let roots := info.type.getUsedConstants.toList
    let refs := collectRefs env 500 {{}} roots
    if !refs.contains targetDef then
      throwError "THEOREM_DEF_UNREFERENCED {{thm}} does not reference {{targetDef}}"
"""
    probe = subprocess.run(
        ["lake", "env", "lean", "--stdin"],
        cwd=lean_dir,
        input=lean_probe,
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        fail("THEOREM_DEF_UNREFERENCED", f"Lean kernel binding/axiom audit failed:\n{probe.stderr}\n{probe.stdout}")


def step_d_conformance_gate(root: pathlib.Path, manifest: dict, skip_cargo_test: bool) -> dict[str, list[str]]:
    by_crate: dict[str, set[str]] = {}
    for item in manifest["conformance_only"]:
        crate = item["test_crate"]
        sym = item["test_symbol"]
        crate_dir = root / "crates" / crate
        if not crate_dir.is_dir():
            fail("CONFORMANCE_SYMBOL_MISSING", f"{item['rule_id']}: missing crate dir {crate_dir}")
        found = any(
            re.search(rf"\bfn {re.escape(sym)}\b", p.read_text())
            for p in crate_dir.rglob("*.rs")
        )
        if not found:
            fail("CONFORMANCE_SYMBOL_MISSING", f"{item['rule_id']}: test symbol {sym} not found in crates/{crate}")
        by_crate.setdefault(crate, set()).add(sym)

    sorted_map = {k: sorted(v) for k, v in sorted(by_crate.items())}
    if skip_cargo_test:
        return sorted_map

    if "haligward-lease-conformance" in sorted_map:
        b = subprocess.run(
            ["cargo", "build", "--bins", "-p", "haligward-lease-cli"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        if b.returncode != 0:
            fail("CONFORMANCE_TEST_FAILED", f"cargo build --bins failed:\n{b.stderr[-2000:]}")

    for crate, syms in sorted_map.items():
        cmd = ["cargo", "test", "-p", crate, "--all-targets", "--", *syms]
        p = subprocess.run(cmd, cwd=root, capture_output=True, text=True, check=False)
        out = (p.stdout or "") + "\n" + (p.stderr or "")
        if p.returncode != 0:
            fail("CONFORMANCE_TEST_FAILED", f"cargo test failed for {crate}:\n{out[-3000:]}")
        for sym in syms:
            if not re.search(rf"^test (?:[A-Za-z0-9_:]+::)?{re.escape(sym)} \.\.\. ok$", out, re.M):
                fail("CONFORMANCE_TEST_FAILED", f"test symbol {sym} in {crate} did not execute and pass")
    return sorted_map


def step_e_attestation(root: pathlib.Path, manifest: dict, verified_specs: dict[str, str], offline: bool, skip_cargo_test: bool) -> dict:
    # 1. spec_revs_sha256
    spec_lines = "".join(f"{k}:{verified_specs[k]}\n" for k in sorted(verified_specs))
    spec_revs_sha = sha256_bytes(spec_lines.encode("utf-8"))

    # 2. rust_core_files_sha256
    core_root = root / manifest["core_crate"]
    core_files = [core_root / "Cargo.toml", *sorted((core_root / "src").rglob("*.rs"))]
    core_lines = "".join(
        f"{p.relative_to(root).as_posix()}:{sha256_file(p)}\n"
        for p in sorted(core_files, key=lambda x: x.relative_to(root).as_posix())
    )
    rust_core_sha = sha256_bytes(core_lines.encode("utf-8"))

    # 3. Lean artifact digests
    aeneas_sha = sha256_file(root / manifest["aeneas_lean"])
    proofs_sha = sha256_file(root / manifest["proofs_lean"])
    check_axioms_sha = sha256_file(root / manifest["check_axioms_lean"])

    # 4. Canonical manifest rules digest
    rules_canonical = json.dumps(
        {
            "conformance_only": manifest["conformance_only"],
            "gap": manifest["gap"],
            "proven": manifest["proven"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    manifest_rules_sha = sha256_bytes(rules_canonical)

    # 5. Deterministic tree root digest
    tree_payload = {
        "aeneas_lean_sha256": aeneas_sha,
        "check_axioms_sha256": check_axioms_sha,
        "manifest_rules_sha256": manifest_rules_sha,
        "proofs_lean_sha256": proofs_sha,
        "rust_core_files_sha256": rust_core_sha,
        "spec_revs": {k: verified_specs[k] for k in sorted(verified_specs)},
        "spec_revs_sha256": spec_revs_sha,
    }
    proof_tree_sha = sha256_bytes(
        json.dumps(tree_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )

    theorems = sorted({item["lean_theorem"] for item in manifest["proven"]})
    return {
        "schema_version": 1,
        "project": manifest["project"],
        "verification_mode": "offline" if offline else "online",
        "conformance_tests_executed": not skip_cargo_test,
        "proof_tree_sha256": proof_tree_sha,
        "counts": {
            "specs": len(verified_specs),
            "rules_total": len(manifest["proven"]) + len(manifest["conformance_only"]) + len(manifest["gap"]),
            "proven": len(manifest["proven"]),
            "conformance_only": len(manifest["conformance_only"]),
            "gap": len(manifest["gap"]),
            "theorems_check_axioms_gated": len(theorems),
        },
        "theorems": theorems,
        "leaves": tree_payload,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=pathlib.Path, required=True)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--spec-revs-file", type=pathlib.Path, default=None)
    parser.add_argument("--dump-live-revs", type=pathlib.Path, default=None)
    parser.add_argument("--write-attestation", type=pathlib.Path, default=None)
    parser.add_argument("--skip-cargo-test", action="store_true")
    args = parser.parse_args()

    root = args.root.resolve()
    manifest_path = root / "lean" / "proof-manifest.json"
    if not manifest_path.is_file():
        fail("MANIFEST_MISSING", f"missing {manifest_path}")
    manifest = json.loads(manifest_path.read_text())

    if args.dump_live_revs is not None:
        live = query_live_spec_revs(list(manifest["specs"].keys()))
        args.dump_live_revs.write_text(json.dumps(live, indent=2, sort_keys=True) + "\n")
        return

    verified_specs = step_a_spec_freshness(root, manifest, args.offline, args.spec_revs_file)
    step_b_zero_extraction_drift(root, manifest)
    step_c_theorem_and_axiom_gate(root, manifest)
    step_d_conformance_gate(root, manifest, args.skip_cargo_test)
    attestation = step_e_attestation(root, manifest, verified_specs, args.offline, args.skip_cargo_test)
    rendered = json.dumps(attestation, indent=2, sort_keys=True) + "\n"
    if args.write_attestation is not None:
        args.write_attestation.write_text(rendered)
    sys.stdout.write(rendered)


if __name__ == "__main__":
    main()
