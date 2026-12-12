//! Live Runtime Cryptographic Telemetry Ingestion & Classification Engine
//!
//! Ingests empirical JSONL telemetry produced by PQCanary's native `LD_PRELOAD` agent
//! (`agents/native-preload`), JVM `-javaagent:` agent (`agents/jvm-agent`), or eBPF
//! TLS handshake collector (`agents/ebpf-tls`), classifies every runtime call against
//! NIST FIPS 203/204/205 & CNSA 2.0 quantum-safety rules, and exports standard
//! `ComprehensiveFinding` items for CBOM, QRAMM, OSCAL, OpenTelemetry, and Fleet Mesh.
//!
//! 100% `#![forbid(unsafe_code)]`, native + `wasm32-unknown-unknown` compatible.

use std::collections::{BTreeMap, BTreeSet};
use serde::{Deserialize, Serialize};
use crate::scanner::orchestrator::ComprehensiveFinding;
use crate::scanner::patterns::compute_finding_fingerprint;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeTelemetryEvent {
    #[serde(default)]
    pub ts_unix_ms: u64,
    #[serde(default)]
    pub pid: i64,
    #[serde(default)]
    pub comm: String,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub api: String,
    #[serde(default)]
    pub algorithm: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub enforced_override: Option<String>,
}

fn default_mode() -> String {
    "observe".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeClassification {
    SafePqc,
    HybridPqc,
    SymmetricStrong,
    ClassicalQuantumVulnerable,
    BrokenClassical,
    Informational,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatedRuntimeUsage {
    pub agent: String,
    pub comm: String,
    pub api: String,
    pub algorithm: String,
    pub provider: String,
    pub mode: String,
    pub enforced_override: Option<String>,
    pub classification: RuntimeClassification,
    pub severity: String,
    pub quantum_risk: String,
    pub call_count: u64,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeTelemetryReport {
    pub total_events_ingested: usize,
    pub malformed_lines_skipped: usize,
    pub unique_crypto_usages: usize,
    pub agents_observed: Vec<String>,
    pub processes_observed: Vec<String>,
    pub safe_pqc_count: usize,
    pub hybrid_pqc_count: usize,
    pub symmetric_strong_count: usize,
    pub classical_quantum_vulnerable_count: usize,
    pub broken_classical_count: usize,
    pub informational_count: usize,
    #[serde(default)]
    pub provider_inventory_count: usize,
    pub enforced_overrides_count: usize,
    pub pqc_readiness_pct: f64,
    pub usages: Vec<AggregatedRuntimeUsage>,
}

pub struct RuntimeTelemetryEngine;

impl RuntimeTelemetryEngine {
    /// Classifies a single runtime cryptographic algorithm/protocol string (plus optional enforcement override).
    pub fn classify_algorithm(
        algorithm: &str,
        enforced_override: Option<&str>,
    ) -> (RuntimeClassification, &'static str, &'static str, &'static str) {
        let effective = enforced_override
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(algorithm);
        let raw_low = effective.trim().to_ascii_lowercase();
        // Support legacy "TLSv1.0:TLS_RSA_WITH_..." combined JFR format by checking both protocol and suite segments
        let (proto_part, suite_part) = match raw_low.split_once(':') {
            Some((p, s)) if p.starts_with("tls") || p.starts_with("ssl") => (p.trim(), s.trim()),
            _ => (raw_low.as_str(), raw_low.as_str()),
        };
        let low = if proto_part == "tlsv1" || proto_part == "tlsv1.0" || proto_part == "tlsv1.1" || proto_part.contains("sslv2") || proto_part.contains("sslv3") {
            proto_part.to_string()
        } else {
            suite_part.to_string()
        };

        if low.is_empty()
            || low.contains("scsv")
            || low == "default"
            || low == "unknown"
            || low == "tls"
            || low == "ssl"
        {
            return (
                RuntimeClassification::Informational,
                "INFO",
                "SAFE",
                "Signaling or generic provider entry; no cryptographic migration required.",
            );
        }

        // 1. Hybrid Post-Quantum TLS / KEM (IETF draft-ietf-tls-ecdhe-mlkem / CNSA 2.0)
        if low.contains("x25519mlkem")
            || low.contains("secp256r1mlkem")
            || low.contains("secp384r1mlkem")
            || low.contains("curvesm2mlkem")
            || low.contains("x448mlkem")
            || low.contains("x25519kyber")
            || low.contains("secp256r1kyber")
            || low.contains("p256_mlkem")
            || low.contains("p384_mlkem")
            || low.contains("0x11ec")
            || low.contains("0x11eb")
            || low.contains("0x11ed")
            || low.contains("0x11ee")
            || low.contains("0x6399")
            || low.contains("0x639a")
        {
            return (
                RuntimeClassification::HybridPqc,
                "INFO",
                "HYBRID",
                "Hybrid classical+PQC key exchange active; maintain alignment with IETF draft-ietf-tls-ecdhe-mlkem.",
            );
        }

        // 2. Pure NIST Standardized Post-Quantum Cryptography (FIPS 203 / 204 / 205 / SP 800-208)
        if low.contains("ml-kem")
            || low.contains("mlkem")
            || low.contains("ml-dsa")
            || low.contains("mldsa")
            || low.contains("slh-dsa")
            || low.contains("slhdsa")
            || low.contains("sphincs")
            || low.contains("falcon")
            || low.contains("fn-dsa")
            || low.contains("hqc")
            || low.contains("lms")
            || low.contains("xmss")
            || low.contains("frodo")
        {
            return (
                RuntimeClassification::SafePqc,
                "INFO",
                "SAFE",
                "Post-quantum algorithm active in live runtime; verify FIPS 203/204/205 parameter compliance.",
            );
        }

        // 3. Broken Classical Cryptography (immediate classical + quantum compromise)
        if low == "md2"
            || low == "md4"
            || low == "md5"
            || low.contains("md5with")
            || low.contains("md2with")
            || low.contains("hmacmd5")
            || low == "sha1"
            || low == "sha-1"
            || low == "sha"
            || low.starts_with("sha1with")
            || low.contains("hmacsha1")
            || low.contains("ripemd")
            || low == "des"
            || low.starts_with("des/")
            || low.contains("desede")
            || low.contains("3des")
            || low.contains("_des_")
            || low.contains("rc2")
            || low.contains("rc4")
            || low.contains("arcfour")
            || low.contains("blowfish")
            || low.contains("/ecb/")
            || low.ends_with("-ecb")
            || low.contains("sslv2")
            || low.contains("sslv3")
            || low == "tlsv1"
            || low == "tlsv1.0"
            || low == "tlsv1.1"
            || low.contains("_null_")
            || low.contains("_anon_")
            || low.contains("_export_")
            || (low.starts_with("tls_") && low.ends_with("_cbc_sha"))
            || (low.starts_with("ssl_") && low.contains("_cbc_"))
        {
            return (
                RuntimeClassification::BrokenClassical,
                "CRITICAL",
                "VULNERABLE",
                "Eliminate broken classical primitive immediately; migrate to AES-256-GCM, SHA-384/SHA3-384, TLS 1.3, and FIPS 203/204/205.",
            );
        }

        // 4. Shor-Vulnerable Classical Asymmetric Cryptography & Legacy TLS 1.2 Suites
        if low.contains("rsa")
            || low.contains("ecdsa")
            || low.contains("ecdh")
            || low.contains("ecdhe")
            || low == "ec"
            || low == "dsa"
            || low.contains("withdsa")
            || low.contains("_dss_")
            || low.contains("_dhe_")
            || low == "dh"
            || low == "diffiehellman"
            || low.contains("ed25519")
            || low.contains("ed448")
            || low.contains("eddsa")
            || low.contains("x25519")
            || low.contains("x448")
            || low.contains("xdh")
            || low.contains("secp")
            || low.contains("prime256")
            || low.contains("p-256")
            || low.contains("p-384")
            || low == "tlsv1.2"
        {
            return (
                RuntimeClassification::ClassicalQuantumVulnerable,
                "HIGH",
                "VULNERABLE",
                "Shor-vulnerable asymmetric primitive active at runtime; migrate to hybrid X25519MLKEM768 (TLS 1.3), ML-KEM-768/1024, ML-DSA-65/87, or SLH-DSA.",
            );
        }

        // 5. Quantum-Resistant Symmetric Ciphers, AEAD, Hashes & TLS 1.3 AEAD Suites
        if low.contains("aes")
            || low.contains("chacha20")
            || low.contains("sha-256")
            || low.contains("sha256")
            || low.contains("sha-384")
            || low.contains("sha384")
            || low.contains("sha-512")
            || low.contains("sha512")
            || low.contains("sha3")
            || low.contains("shake")
            || low.contains("blake2")
            || low.contains("blake3")
            || low.contains("hkdf")
            || low.contains("pbkdf2")
            || low.contains("scrypt")
            || low.contains("argon2")
            || low.contains("poly1305")
            || low.contains("hmac")
            || low == "tlsv1.3"
        {
            return (
                RuntimeClassification::SymmetricStrong,
                "INFO",
                "SAFE",
                "Symmetric/hash primitive meets Grover security margin (prefer 256-bit keys and SHA-384/SHA3-384 for CNSA 2.0).",
            );
        }

        (
            RuntimeClassification::Informational,
            "INFO",
            "SAFE",
            "Observed runtime provider entry; review manually if custom non-standard cryptography.",
        )
    }

    /// Ingests raw JSONL lines emitted by PQCanary runtime agents into an aggregated report.
    pub fn ingest_jsonl(jsonl: &str) -> RuntimeTelemetryReport {
        let mut total_events = 0usize;
        let mut malformed = 0usize;
        let mut agents = BTreeSet::new();
        let mut processes = BTreeSet::new();

        type GroupKey = (String, String, String, String, String, String, Option<String>);
        let mut grouped: BTreeMap<GroupKey, (u64, u64, u64)> = BTreeMap::new();

        for raw_line in jsonl.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            match serde_json::from_str::<RuntimeTelemetryEvent>(line) {
                Ok(ev) => {
                    total_events += 1;
                    let agent = if ev.agent.is_empty() { "unknown-agent".to_string() } else { ev.agent };
                    let comm = if ev.comm.is_empty() { "unknown-proc".to_string() } else { ev.comm };
                    let api = if ev.api.is_empty() { "unknown-api".to_string() } else { ev.api };
                    let alg = if ev.algorithm.is_empty() { "unknown".to_string() } else { ev.algorithm };
                    let prov = if ev.provider.is_empty() { "default".to_string() } else { ev.provider };
                    let mode = if ev.mode.is_empty() { "observe".to_string() } else { ev.mode };
                    agents.insert(agent.clone());
                    processes.insert(comm.clone());

                    let key = (agent, comm, api, alg, prov, mode, ev.enforced_override);
                    grouped
                        .entry(key)
                        .and_modify(|(count, first_ms, last_ms)| {
                            *count += 1;
                            if ev.ts_unix_ms > 0 && (*first_ms == 0 || ev.ts_unix_ms < *first_ms) {
                                *first_ms = ev.ts_unix_ms;
                            }
                            if ev.ts_unix_ms > *last_ms {
                                *last_ms = ev.ts_unix_ms;
                            }
                        })
                        .or_insert((1, ev.ts_unix_ms, ev.ts_unix_ms));
                }
                Err(_) => {
                    malformed += 1;
                }
            }
        }

        let mut usages = Vec::with_capacity(grouped.len());
        let mut safe_pqc_count = 0usize;
        let mut hybrid_pqc_count = 0usize;
        let mut symmetric_strong_count = 0usize;
        let mut classical_vuln_count = 0usize;
        let mut broken_count = 0usize;
        let mut info_count = 0usize;
        let mut inventory_count = 0usize;
        let mut enforced_count = 0usize;

        for ((agent, comm, api, algorithm, provider, mode, enforced_override), (call_count, first_seen_ms, last_seen_ms)) in grouped {
            if enforced_override.as_deref().map(|s| !s.is_empty()).unwrap_or(false) {
                enforced_count += 1;
            }
            let is_passive_inventory = mode.eq_ignore_ascii_case("inventory") || api.starts_with("JCA.Inventory.");
            let (classification, severity, quantum_risk, remediation) = if is_passive_inventory {
                inventory_count += 1;
                (
                    RuntimeClassification::Informational,
                    "INFO",
                    "INVENTORY",
                    "Registered JCA/JSSE provider capability inventory (not an active runtime invocation).",
                )
            } else {
                Self::classify_algorithm(&algorithm, enforced_override.as_deref())
            };
            match classification {
                RuntimeClassification::SafePqc => safe_pqc_count += 1,
                RuntimeClassification::HybridPqc => hybrid_pqc_count += 1,
                RuntimeClassification::SymmetricStrong => symmetric_strong_count += 1,
                RuntimeClassification::ClassicalQuantumVulnerable => classical_vuln_count += 1,
                RuntimeClassification::BrokenClassical => broken_count += 1,
                RuntimeClassification::Informational => info_count += 1,
            }
            usages.push(AggregatedRuntimeUsage {
                agent,
                comm,
                api,
                algorithm,
                provider,
                mode,
                enforced_override,
                classification,
                severity: severity.to_string(),
                quantum_risk: quantum_risk.to_string(),
                call_count,
                first_seen_ms,
                last_seen_ms,
                remediation: remediation.to_string(),
            });
        }

        let crypto_scored_total = safe_pqc_count + hybrid_pqc_count + symmetric_strong_count + classical_vuln_count + broken_count;
        let pqc_readiness_pct = if total_events == 0 {
            0.0
        } else if crypto_scored_total == 0 {
            100.0
        } else {
            let safe_total = safe_pqc_count + hybrid_pqc_count + symmetric_strong_count;
            ((safe_total as f64 / crypto_scored_total as f64) * 1000.0).round() / 10.0
        };

        RuntimeTelemetryReport {
            total_events_ingested: total_events,
            malformed_lines_skipped: malformed,
            unique_crypto_usages: usages.len(),
            agents_observed: agents.into_iter().collect(),
            processes_observed: processes.into_iter().collect(),
            safe_pqc_count,
            hybrid_pqc_count,
            symmetric_strong_count,
            classical_quantum_vulnerable_count: classical_vuln_count,
            broken_classical_count: broken_count,
            informational_count: info_count,
            provider_inventory_count: inventory_count,
            enforced_overrides_count: enforced_count,
            pqc_readiness_pct,
            usages,
        }
    }

    /// Converts live runtime telemetry findings into standard PQCanary `ComprehensiveFinding`s
    /// for CBOM, QRAMM, OSCAL, OpenTelemetry, and Fleet Mesh ingestion.
    pub fn to_comprehensive_findings(report: &RuntimeTelemetryReport) -> Vec<ComprehensiveFinding> {
        let mut findings = Vec::new();
        for u in &report.usages {
            let (include, rule_id, vuln_class) = match u.classification {
                RuntimeClassification::BrokenClassical => (
                    true,
                    "PQC-RUNTIME-BROKEN-001",
                    "Live Runtime Telemetry (Broken Classical Crypto)",
                ),
                RuntimeClassification::ClassicalQuantumVulnerable => (
                    true,
                    "PQC-RUNTIME-QUANTUM-002",
                    "Live Runtime Telemetry (Quantum-Vulnerable Asymmetric)",
                ),
                RuntimeClassification::SafePqc | RuntimeClassification::HybridPqc => (
                    true,
                    "PQC-RUNTIME-PQC-003",
                    "Live Runtime Telemetry (Post-Quantum Verified)",
                ),
                RuntimeClassification::SymmetricStrong | RuntimeClassification::Informational => {
                    (false, "", "")
                }
            };
            if !include {
                continue;
            }
            let target = format!("runtime://{}/{}", u.agent, u.comm);
            let desc = if let Some(ref ovr) = u.enforced_override {
                format!(
                    "Live process '{}' via {} invoked {}('{}', provider='{}') {}x — PQCanary ENFORCED override '{}'.",
                    u.comm, u.agent, u.api, u.algorithm, u.provider, u.call_count, ovr
                )
            } else {
                format!(
                    "Live process '{}' via {} invoked {}('{}', provider='{}') {}x (mode={}).",
                    u.comm, u.agent, u.api, u.algorithm, u.provider, u.call_count, u.mode
                )
            };
            let fp = compute_finding_fingerprint(&target, rule_id, &format!("{}:{}", u.api, u.algorithm));
            findings.push(ComprehensiveFinding {
                file_path: target,
                vulnerability_class: vuln_class.to_string(),
                description: desc,
                severity: u.severity.clone(),
                line_number: 1,
                remediation: u.remediation.clone(),
                rule_id: Some(rule_id.to_string()),
                quantum_risk: Some(u.quantum_risk.clone()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("{}({}) [{}x]", u.api, u.algorithm, u.call_count)),
                column_number: Some(1),
                fingerprint: Some(fp),
            });
        }
        findings
    }
}

