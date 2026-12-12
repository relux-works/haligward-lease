#![cfg(not(miri))]
#![forbid(unsafe_code)]

//! SPEC-004 / CONF-004 static purity, Lean hygiene, theorem-coverage, and axiom-gate verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn workspace_root() -> TestResult<PathBuf> {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "unable to resolve workspace root".into())
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let w = word.as_bytes();
    if w.is_empty() || w.len() > bytes.len() {
        return false;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let left_ok = abs == 0 || !is_ident(bytes[abs - 1]);
        let right_idx = abs + w.len();
        let right_ok = right_idx == bytes.len() || !is_ident(bytes[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn is_dep_segment(seg: &str) -> bool {
    let clean = seg.trim().trim_matches('"').trim_matches('\'');
    matches!(clean, "dependencies" | "dev-dependencies" | "build-dependencies")
}

fn validate_core_cargo_toml(cargo_toml: &str) -> Result<(), String> {
    let mut has_edition = false;
    let mut has_lints_workspace = false;
    let mut has_default_debug = false;
    let mut has_debug_feature = false;
    let mut section = String::new();

    for raw_line in cargo_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line.trim_matches(|c| c == '[' || c == ']').trim();
            section = header.to_owned();
            let segments: Vec<&str> = header.split('.').collect();
            if segments.iter().any(|s| is_dep_segment(s)) {
                // Subtable like `[dependencies.foo]` or `[target.'cfg(unix)'.dependencies.bar]` is immediately a dependency!
                let dep_pos = segments.iter().position(|s| is_dep_segment(s)).unwrap_or(0);
                if dep_pos + 1 < segments.len() {
                    return Err(format!("forbidden dependency subtable: [{header}]"));
                }
            }
            continue;
        }
        let in_dep_section = section.split('.').any(is_dep_segment);
        if in_dep_section {
            return Err(format!("forbidden dependency entry under [{section}]: {line}"));
        }
        if let Some((lhs, rhs)) = line.split_once('=') {
            let key = lhs.trim();
            let val = rhs.trim();
            if key.split('.').any(is_dep_segment) {
                return Err(format!("forbidden inline dependency key: {line}"));
            }
            if section == "package" && key == "edition.workspace" && val == "true" {
                has_edition = true;
            }
            if (section == "lints" && key == "workspace" && val == "true")
                || (key == "lints.workspace" && val == "true")
            {
                has_lints_workspace = true;
            }
            if section == "features" && key == "default" && val.replace(' ', "") == "[\"debug\"]" {
                has_default_debug = true;
            }
            if section == "features" && key == "debug" && val.replace(' ', "") == "[]" {
                has_debug_feature = true;
            }
        }
    }

    if !has_edition {
        return Err("missing edition.workspace = true".into());
    }
    if !has_lints_workspace {
        return Err("missing workspace lints inheritance".into());
    }
    if !has_default_debug || !has_debug_feature {
        return Err("missing default = [\"debug\"] and debug = [] features".into());
    }
    Ok(())
}

fn strip_rust_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            out.push('"');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    out.push('"');
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn validate_core_source(name: &str, content: &str) -> Result<(), String> {
    let stripped = strip_rust_comments_and_strings(content);
    // Reject ANY `#[cfg(...)]` gating `feature` regardless of whitespace/formatting
    // (only `#[cfg_attr(...)]` derives are permitted).
    let compact: String = stripped.chars().filter(|c| !c.is_whitespace()).collect();
    let mut scan = 0usize;
    while let Some(pos) = compact[scan..].find("#[cfg(") {
        let abs = scan + pos;
        let rest = &compact[abs..];
        let end = rest.find(")]").map(|e| e + 2).unwrap_or(rest.len());
        let attr = &rest[..end];
        if attr.contains("feature=") {
            return Err(format!("{name}: forbidden feature-gated item attribute `{attr}`"));
        }
        scan = abs + 6;
    }

    // Reject multiline or single-line `pub const ... << ... ;` definitions.
    let mut const_scan = 0usize;
    while let Some(pos) = stripped[const_scan..].find("pub const ") {
        let abs = const_scan + pos;
        let rest = &stripped[abs..];
        let end = rest.find(';').unwrap_or(rest.len());
        let stmt = &rest[..end];
        if stmt.contains("<<") {
            return Err(format!(
                "{name}: pub const must use precomputed hex literals instead of `<<`: `{stmt}`"
            ));
        }
        const_scan = abs + 10;
    }

    if contains_word(&stripped, "unsafe") {
        return Err(format!("{name}: forbidden `unsafe` token"));
    }
    for panic_tok in [".unwrap(", ".expect(", "panic!("] {
        if compact.contains(panic_tok) {
            return Err(format!("{name}: forbidden panic-capable call `{panic_tok}`"));
        }
    }
    Ok(())
}

fn manifest_json(root: &Path) -> TestResult<Value> {
    let raw = fs::read_to_string(root.join("lean/proof-manifest.json"))?;
    Ok(serde_json::from_str(&raw)?)
}

fn manifest_theorems(manifest: &Value) -> TestResult<BTreeSet<String>> {
    let proven = manifest["proven"]
        .as_array()
        .ok_or("manifest.proven must be an array")?;
    let mut out = BTreeSet::new();
    for entry in proven {
        let thm = entry["lean_theorem"]
            .as_str()
            .ok_or("proven entry missing lean_theorem")?;
        out.insert(thm.to_owned());
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TheoremBindingRow {
    rules: BTreeSet<String>,
    symbols: BTreeSet<String>,
    kinds: BTreeSet<String>,
}

fn extract_backtick_tokens(cell: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = cell;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        if let Some(end) = after.find('`') {
            out.push(after[..end].to_owned());
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    out
}

fn parse_proof_matrix(markdown: &str) -> Result<BTreeMap<String, TheoremBindingRow>, String> {
    let mut rows = BTreeMap::new();
    let mut in_matrix = false;
    for line in markdown.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## 2.") {
            in_matrix = true;
            continue;
        }
        if in_matrix && trimmed.starts_with("## ") {
            break;
        }
        if !in_matrix || !trimmed.starts_with('|') {
            continue;
        }
        let cols: Vec<&str> = trimmed
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        if cols.len() != 5 || cols[0] == "#" || cols[0].starts_with("---") {
            continue;
        }
        let thm = extract_backtick_tokens(cols[1])
            .into_iter()
            .next()
            .ok_or_else(|| format!("missing theorem name in row: {trimmed}"))?;
        let rules: BTreeSet<String> = extract_backtick_tokens(cols[2]).into_iter().collect();
        let symbols: BTreeSet<String> = extract_backtick_tokens(cols[3]).into_iter().collect();
        let kinds: BTreeSet<String> = extract_backtick_tokens(cols[4])
            .into_iter()
            .filter(|tok| tok == "direct_call" || tok == "model_only")
            .collect();
        if rows
            .insert(
                thm.clone(),
                TheoremBindingRow {
                    rules,
                    symbols,
                    kinds,
                },
            )
            .is_some()
        {
            return Err(format!("duplicate theorem `{thm}` in PROOF-001 matrix"));
        }
    }
    Ok(rows)
}

#[test]
fn c4_01_hl_rust_002_core_purity_no_std_no_deps_no_debug_methods() -> TestResult {
    let root = workspace_root()?;
    let core_dir = root.join("crates/haligward-lease-core");
    let cargo_toml = fs::read_to_string(core_dir.join("Cargo.toml"))?;
    validate_core_cargo_toml(&cargo_toml).map_err(|e| format!("core Cargo.toml: {e}"))?;

    // Negative fixtures proving subtable deps, target deps, formatted cfg(feature), and multiline shifts are caught.
    assert!(validate_core_cargo_toml(&format!("{cargo_toml}\n[dependencies.serde]\nversion = \"1\"\n")).is_err());
    assert!(validate_core_cargo_toml(&format!("{cargo_toml}\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n")).is_err());
    assert!(validate_core_cargo_toml(&format!("{cargo_toml}\n[package]\ndependencies.foo = \"1\"\n")).is_err());
    assert!(validate_core_source("neg-cfg", "#[ cfg ( feature = \"debug\" ) ]\npub fn leak() {}").is_err());
    assert!(validate_core_source("neg-shift", "pub const BAD: i64 =\n    1 << 62;").is_err());

    let lib_rs = fs::read_to_string(core_dir.join("src/lib.rs"))?;
    assert!(lib_rs.contains("#![no_std]"));
    assert!(lib_rs.contains("#![forbid(unsafe_code)]"));

    let mut rs_files = Vec::new();
    for entry in fs::read_dir(core_dir.join("src"))? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            rs_files.push(path);
        }
    }
    assert!(
        rs_files.len() >= 6,
        "expected core modules under crates/haligward-lease-core/src"
    );
    for path in rs_files {
        let content = fs::read_to_string(&path)?;
        validate_core_source(&path.display().to_string(), &content)?;
    }
    Ok(())
}

#[test]
fn c4_02_hl_rust_003_aeneas_extracted_lean_hygiene() -> TestResult {
    let root = workspace_root()?;
    let testing_toml = fs::read_to_string(root.join("rust-testing.toml"))?;
    assert!(testing_toml.contains("proof_dir = \"lean\""));
    assert!(testing_toml.contains("HaligwardLeaseCore.Proofs"));
    assert!(testing_toml.contains("HaligwardLeaseCore.CheckAxioms"));

    let extracted =
        fs::read_to_string(root.join("lean/HaligwardLeaseCore/HaligwardLeaseCore.lean"))?;
    assert!(
        extracted.len() > 1024,
        "extracted HaligwardLeaseCore.lean unexpectedly small"
    );
    for (idx, raw_line) in extracted.lines().enumerate() {
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with("--") || trimmed.starts_with("/-") {
            continue;
        }
        let code = raw_line.split("--").next().unwrap_or("");
        for forbidden in ["sorry", "admit", "bv_decide", "implemented_by"] {
            assert!(
                !contains_word(code, forbidden),
                "HaligwardLeaseCore.lean:{} contains forbidden `{forbidden}`",
                idx + 1
            );
        }
        for decl_prefix in [
            "axiom ",
            "noncomputable ",
            "opaque ",
            "unsafe ",
            "extern ",
            "@[extern",
            "@[implemented_by",
        ] {
            assert!(
                !trimmed.starts_with(decl_prefix),
                "HaligwardLeaseCore.lean:{} contains forbidden `{decl_prefix}` declaration",
                idx + 1
            );
        }
    }
    Ok(())
}

#[test]
fn c4_03_hl_rust_004_proof_modules_coverage_and_loc_budget() -> TestResult {
    let root = workspace_root()?;
    let manifest = manifest_json(&root)?;
    assert_eq!(manifest["schema_version"], 2);
    assert_eq!(manifest["strict_fspec"], true);
    assert_eq!(manifest["strict_shell_seam"], true);
    if let Some(arr) = manifest.get("wire_boundary_methods").and_then(Value::as_array) {
        assert!(arr.is_empty(), "wire_boundary_methods must be empty");
    }
    if let Some(arr) = manifest.get("seam_waivers").and_then(Value::as_array) {
        assert!(arr.is_empty(), "seam_waivers must be empty");
    }

    let subordinate = [
        "Common.lean",
        "SpecModel.lean",
        "Resource.lean",
        "Policy.lean",
        "LeaseFsm.lean",
        "Rbac.lean",
        "Scope.lean",
    ];
    for file in subordinate {
        let path = root.join("lean/HaligwardLeaseCore/Proofs").join(file);
        let content = fs::read_to_string(&path)?;
        let line_count = content.lines().count();
        assert!(
            line_count <= 500,
            "{file} has {line_count} lines, exceeding the 500-LOC modular budget"
        );
        for (idx, raw_line) in content.lines().enumerate() {
            let trimmed = raw_line.trim_start();
            if trimmed.starts_with("--") || trimmed.starts_with("/-") {
                continue;
            }
            let code = raw_line.split("--").next().unwrap_or("");
            for forbidden in ["sorry", "admit", "bv_decide"] {
                assert!(
                    !contains_word(code, forbidden),
                    "{file}:{} contains forbidden `{forbidden}`",
                    idx + 1
                );
            }
            assert!(
                !trimmed.starts_with("axiom "),
                "{file}:{} declares a custom axiom",
                idx + 1
            );
        }
    }

    let proofs_lean = fs::read_to_string(root.join("lean/HaligwardLeaseCore/Proofs.lean"))?;
    let mut declared = BTreeSet::new();
    for line in proofs_lean.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("theorem ")
            && let Some(name) = rest
                .split(|c: char| c.is_whitespace() || c == '(' || c == ':')
                .next()
            && !name.is_empty()
        {
            declared.insert(format!("HaligwardLeaseCore.Proofs.{name}"));
        }
    }
    let manifest_thms = manifest_theorems(&manifest)?;
    assert_eq!(manifest_thms.len(), 38, "expected 38 distinct gated theorems");
    for thm in &manifest_thms {
        assert!(
            declared.contains(thm),
            "manifest theorem `{thm}` is not declared at top level in Proofs.lean"
        );
    }

    // Build exact expected (theorem -> rules, symbols, binding_kinds) map from proof-manifest.json
    // and assert 1:1 row-level equality against `.spec/specs/PROOF-001.md`.
    let proven = manifest["proven"]
        .as_array()
        .ok_or("manifest.proven must be an array")?;
    let mut expected_matrix: BTreeMap<String, TheoremBindingRow> = BTreeMap::new();
    for entry in proven {
        let thm = entry["lean_theorem"]
            .as_str()
            .ok_or("missing lean_theorem")?
            .strip_prefix("HaligwardLeaseCore.Proofs.")
            .ok_or("unexpected theorem prefix")?
            .to_owned();
        let row = expected_matrix.entry(thm).or_insert_with(|| TheoremBindingRow {
            rules: BTreeSet::new(),
            symbols: BTreeSet::new(),
            kinds: BTreeSet::new(),
        });
        row.rules
            .insert(entry["rule_id"].as_str().ok_or("missing rule_id")?.to_owned());
        row.symbols.insert(
            entry["rust_symbol"]
                .as_str()
                .ok_or("missing rust_symbol")?
                .to_owned(),
        );
        row.kinds.insert(
            entry["binding_kind"]
                .as_str()
                .ok_or("missing binding_kind")?
                .to_owned(),
        );
    }

    let proof_doc = fs::read_to_string(root.join(".spec/specs/PROOF-001.md"))?;
    let parsed_matrix = parse_proof_matrix(&proof_doc)?;
    assert_eq!(
        parsed_matrix, expected_matrix,
        "PROOF-001.md matrix rows (theorem -> rules, symbols, binding kinds) drifted from lean/proof-manifest.json"
    );

    // Negative control: swapping HL-FCORE-050 and HL-FCORE-051 between rows MUST fail equality.
    let swapped_doc = proof_doc
        .replace("`HL-FCORE-050`", "__TMP_RULE_50__")
        .replace("`HL-FCORE-051`", "`HL-FCORE-050`")
        .replace("__TMP_RULE_50__", "`HL-FCORE-051`");
    let swapped_matrix = parse_proof_matrix(&swapped_doc)?;
    assert_ne!(
        swapped_matrix, expected_matrix,
        "matrix correspondence check failed to detect swapped rule bindings"
    );
    Ok(())
}

#[test]
fn c4_04_hl_rust_005_check_axioms_allowlist_and_completeness() -> TestResult {
    let root = workspace_root()?;
    let manifest = manifest_json(&root)?;
    let manifest_thms = manifest_theorems(&manifest)?;
    let check_axioms =
        fs::read_to_string(root.join("lean/HaligwardLeaseCore/CheckAxioms.lean"))?;

    assert!(check_axioms.contains("collectAxioms"));
    assert!(check_axioms.contains("throwError"));

    // Extract exact `allowedAxioms` list and verify strict 3-axiom allowlist.
    let allow_pos = check_axioms
        .find("def allowedAxioms")
        .ok_or("missing allowedAxioms definition in CheckAxioms.lean")?;
    let allow_tail = &check_axioms[allow_pos..];
    let start = allow_tail.find('[').ok_or("missing '[' in allowedAxioms")?;
    let end = allow_tail[start..]
        .find(']')
        .ok_or("missing ']' in allowedAxioms")?;
    let parsed_axioms: Vec<&str> = allow_tail[start + 1..start + end]
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    assert_eq!(
        parsed_axioms,
        vec!["``propext", "``Classical.choice", "``Quot.sound"],
        "CheckAxioms.lean allowlist must contain strictly the 3 standard Lean 4 axioms"
    );

    // Extract every ``HaligwardLeaseCore.Proofs.<name> entry from `requiredTheorems`.
    let mut gated = BTreeSet::new();
    let mut in_required = false;
    for line in check_axioms.lines() {
        let trimmed = line.trim();
        if trimmed.contains("def requiredTheorems") {
            in_required = true;
            continue;
        }
        if in_required {
            if let Some(idx) = trimmed.find("HaligwardLeaseCore.Proofs.") {
                let tail = &trimmed[idx..];
                let end = tail
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
                    .unwrap_or(tail.len());
                gated.insert(tail[..end].to_owned());
            }
            if trimmed == "]" {
                break;
            }
        }
    }
    assert_eq!(
        gated, manifest_thms,
        "CheckAxioms.lean requiredTheorems must match 100% of manifest proven theorems"
    );
    Ok(())
}
