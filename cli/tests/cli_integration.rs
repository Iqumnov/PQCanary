use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_workspace(name: &str) -> std::path::PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("pqcanary_cli_it_{}_{}_{}", name, std::process::id(), ts));
    fs::create_dir_all(&dir).expect("create temp workspace");
    dir
}

fn pqcanary_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pqcanary")
}

#[test]
fn cli_scan_clean_file_has_zero_findings() {
    let dir = temp_workspace("clean");
    let file = dir.join("clean.rs");
    fs::write(
        &file,
        "pub fn greet(name: &str) -> String {\n    format!(\"hello {}\", name)\n}\n",
    )
    .unwrap();

    let out = Command::new(pqcanary_bin())
        .args(["scan", file.to_str().unwrap(), "--format", "json", "--fail-on", "critical"])
        .output()
        .expect("run pqcanary scan");
    assert!(out.status.success(), "expected exit 0, stderr: {}", String::from_utf8_lossy(&out.stderr));
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(parsed.as_array().map(|a| a.len()), Some(0));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_scan_detects_crypto_and_enforces_gates_and_formats() {
    let dir = temp_workspace("vuln");
    let file = dir.join("crypto_service.js");
    fs::write(
        &file,
        "const crypto = require('crypto');\nfunction hashIt(x) { return crypto.createHash('md5').update(x).digest('hex'); }\nconst { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n",
    )
    .unwrap();

    // 1. JSON output & non-zero exit with --fail-on high
    let fail_out = Command::new(pqcanary_bin())
        .args(["scan", dir.to_str().unwrap(), "--format", "json", "--fail-on", "high"])
        .output()
        .expect("run pqcanary scan --fail-on high");
    assert_eq!(fail_out.status.code(), Some(1), "expected exit 1 on HIGH/CRITICAL findings");
    let findings: Vec<serde_json::Value> = serde_json::from_slice(&fail_out.stdout).expect("valid json");
    assert!(!findings.is_empty(), "expected findings for MD5 and RSA-2048");

    // 2. SARIF 2.1.0 output (written outside scanned dir so it isn't re-scanned)
    let artifacts_dir = temp_workspace("vuln_artifacts");
    let sarif_path = artifacts_dir.join("out.sarif");
    let sarif_out = Command::new(pqcanary_bin())
        .args(["scan", dir.to_str().unwrap(), "--format", "sarif", "--output", sarif_path.to_str().unwrap(), "--fail-on", "none"])
        .output()
        .expect("run pqcanary sarif");
    assert!(sarif_out.status.success());
    let sarif: serde_json::Value = serde_json::from_str(&fs::read_to_string(&sarif_path).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());

    // 3. CycloneDX 1.7 CBOM output
    let cbom_out = Command::new(pqcanary_bin())
        .args(["scan", dir.to_str().unwrap(), "--format", "cbom", "--fail-on", "none"])
        .output()
        .expect("run pqcanary cbom");
    assert!(cbom_out.status.success());
    let cbom: serde_json::Value = serde_json::from_slice(&cbom_out.stdout).unwrap();
    assert_eq!(cbom["bomFormat"], "CycloneDX");
    assert_eq!(cbom["specVersion"], "1.7");
    assert_eq!(cbom["$schema"], "http://cyclonedx.org/schema/bom-1.7.schema.json");

    // 4. Baseline regression gate (--baseline + --fail-on new)
    let base_path = artifacts_dir.join("baseline.json");
    fs::write(&base_path, &fail_out.stdout).unwrap();
    let base_ok = Command::new(pqcanary_bin())
        .args(["scan", dir.to_str().unwrap(), "--baseline", base_path.to_str().unwrap(), "--fail-on", "new"])
        .output()
        .expect("run baseline check");
    assert!(base_ok.status.success(), "no new regressions should exit 0");

    let _ = fs::remove_dir_all(&artifacts_dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_classify_and_constant_time_succeed() {
    let cls = Command::new(pqcanary_bin())
        .args(["classify", "RSA-2048"])
        .output()
        .expect("run classify");
    assert!(cls.status.success());

    let ct = Command::new(pqcanary_bin())
        .args(["constant-time", "ML-KEM-768", "--samples", "500"])
        .output()
        .expect("run constant-time");
    assert!(ct.status.success());
}

#[test]
fn cli_scan_catches_cross_file_ast_constant_propagation() {
    let dir = temp_workspace("dataflow");
    fs::write(
        dir.join("config.js"),
        "export const WEAK_DIGEST_ALG = \"md5\";\n",
    )
    .unwrap();
    fs::write(
        dir.join("service.js"),
        "import { WEAK_DIGEST_ALG } from './config';\nconst crypto = require('crypto');\nexport function digest(v) { return crypto.createHash(WEAK_DIGEST_ALG).update(v).digest('hex'); }\n",
    )
    .unwrap();

    let out = Command::new(pqcanary_bin())
        .args(["scan", dir.to_str().unwrap(), "--format", "json", "--fail-on", "none"])
        .output()
        .expect("run dataflow scan");
    assert!(out.status.success());
    let findings: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout).unwrap();
    let has_ast_dataflow = findings.iter().any(|f| {
        f["file_path"].as_str().unwrap_or("").ends_with("service.js")
            && f["rule_id"].as_str() == Some("AST-CRYPTO-CALL-001")
    });
    assert!(has_ast_dataflow, "expected AST-CRYPTO-CALL-001 in service.js via cross-file constant propagation, got: {:?}", findings);

    let _ = fs::remove_dir_all(&dir);
}
