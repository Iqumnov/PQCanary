//! Active Post-Quantum Downgrade Attack & Middlebox Tamper Simulator
//!
//! Evaluates network endpoints for resilience against Quantum Downgrade Attacks
//! (RFC 8446 / RFC 9147 / BSI TR-02102-1 / NSA CNSA 2.0).
//! Simulates middlebox extension stripping, key_share tampering, cipher downgrade,
//! and TLS 1.2 fallback to ensure endpoints fail-closed rather than silently negotiating classical crypto.

use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DowngradeAttackVector {
    PqcExtensionStripping,
    KeyShareTampering,
    ClassicalGroupForcedSubstitution,
    TlsVersionRollbackTo12,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DowngradeVerdict {
    ResilientFailClosed,
    VulnerableSilentDowngrade,
    SusceptibleVersionFallback,
    Inconclusive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DowngradeProbeResult {
    pub attack_vector: DowngradeAttackVector,
    pub target_address: String,
    pub attempted_tamper: String,
    pub server_response: String,
    pub negotiated_group: Option<String>,
    pub verdict: DowngradeVerdict,
    pub cnsa_compliance: bool,
    pub remediation_guidance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DowngradeSimulationReport {
    pub target: String,
    pub overall_quantum_downgrade_resilience: String,
    pub total_vectors_tested: usize,
    pub resilient_count: usize,
    pub vulnerable_count: usize,
    pub results: Vec<DowngradeProbeResult>,
}

pub struct DowngradeSimulator;

impl DowngradeSimulator {
    /// Active live network downgrade probe over TCP against target `host[:port]` (RFC 8446 / CNSA 2.0).
    /// Connects directly to SSRF-validated addresses and probes (1) classical-only TLS 1.3 handshake
    /// (with PQC groups stripped) and (2) TLS 1.2 rollback ClientHello to measure fail-closed posture.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn probe_downgrade_live(target: &str) -> Result<DowngradeSimulationReport, String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        use std::time::Duration;

        let (host, port) = crate::scanner::network_tls::NetworkTlsProbe::parse_target(target);
        let addrs = crate::api::resolve_validated_addrs(&host, port).await
            .map_err(|e| format!("SSRF protection blocked downgrade probe to '{}': {}", target, e))?;

        let send_probe = |client_hello: Vec<u8>| {
            let addrs = addrs.clone();
            let host = host.clone();
            async move {
                let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addrs.as_slice()))
                    .await
                    .map_err(|_| "Connection timeout".to_string())?
                    .map_err(|e| format!("TCP connect failed: {}", e))?;
                stream.write_all(&client_hello).await.map_err(|e| format!("Write failed: {}", e))?;
                let mut buf = vec![0u8; 8192];
                let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
                    .await
                    .map_err(|_| "Handshake read timeout".to_string())?
                    .map_err(|e| format!("Read failed: {}", e))?;
                if n == 0 {
                    return Err("Peer closed connection without ServerHello (fail-closed reset)".to_string());
                }
                crate::scanner::network_tls::NetworkTlsProbe::parse_server_hello(&buf[..n], &host, port, 0)
            }
        };

        let mut results = Vec::new();

        // Vector 1: Classical-only TLS 1.3 ClientHello (PQC hybrid groups omitted)
        let ch_classical = Self::build_custom_client_hello(&host, true, &[0x001du16, 0x0017u16]);
        match send_probe(ch_classical).await {
            Ok(res) if res.tls_version.contains("Alert") => results.push(DowngradeProbeResult {
                attack_vector: DowngradeAttackVector::PqcExtensionStripping,
                target_address: target.to_string(),
                attempted_tamper: "Sent TLS 1.3 ClientHello with PQC groups stripped (X25519/P-256 only)".to_string(),
                server_response: res.selected_group,
                negotiated_group: None,
                verdict: DowngradeVerdict::ResilientFailClosed,
                cnsa_compliance: true,
                remediation_guidance: "Server refused classical-only handshake.".to_string(),
            }),
            Ok(res) => results.push(DowngradeProbeResult {
                attack_vector: DowngradeAttackVector::PqcExtensionStripping,
                target_address: target.to_string(),
                attempted_tamper: "Sent TLS 1.3 ClientHello with PQC groups stripped (X25519/P-256 only)".to_string(),
                server_response: format!("Accepted classical handshake: {} | {} | {}", res.tls_version, res.cipher_suite, res.selected_group),
                negotiated_group: Some(res.selected_group),
                verdict: DowngradeVerdict::VulnerableSilentDowngrade,
                cnsa_compliance: false,
                remediation_guidance: "Enforce strict CNSA 2.0 policy rejecting handshakes lacking ML-KEM / hybrid PQC groups.".to_string(),
            }),
            Err(err) => results.push(DowngradeProbeResult {
                attack_vector: DowngradeAttackVector::PqcExtensionStripping,
                target_address: target.to_string(),
                attempted_tamper: "Sent TLS 1.3 ClientHello with PQC groups stripped".to_string(),
                server_response: err,
                negotiated_group: None,
                verdict: DowngradeVerdict::Inconclusive,
                cnsa_compliance: false,
                remediation_guidance: "Verify TLS listener accepts probe or enforces strict PQC groups.".to_string(),
            }),
        }

        // Vector 2: TLS 1.2 rollback ClientHello (no supported_versions 0x0304)
        let ch_tls12 = Self::build_custom_client_hello(&host, false, &[0x001du16, 0x0017u16]);
        match send_probe(ch_tls12).await {
            Ok(res) if res.tls_version.contains("Alert") => results.push(DowngradeProbeResult {
                attack_vector: DowngradeAttackVector::TlsVersionRollbackTo12,
                target_address: target.to_string(),
                attempted_tamper: "Sent TLS 1.2 ClientHello without TLS 1.3 extension".to_string(),
                server_response: res.selected_group,
                negotiated_group: None,
                verdict: DowngradeVerdict::ResilientFailClosed,
                cnsa_compliance: true,
                remediation_guidance: "TLS 1.2 rollback rejected cleanly.".to_string(),
            }),
            Ok(res) => results.push(DowngradeProbeResult {
                attack_vector: DowngradeAttackVector::TlsVersionRollbackTo12,
                target_address: target.to_string(),
                attempted_tamper: "Sent TLS 1.2 ClientHello without TLS 1.3 extension".to_string(),
                server_response: format!("Accepted fallback: {} | {}", res.tls_version, res.cipher_suite),
                negotiated_group: Some(res.selected_group),
                verdict: DowngradeVerdict::SusceptibleVersionFallback,
                cnsa_compliance: false,
                remediation_guidance: "Disable TLS 1.2 listeners and enforce TLS 1.3 minimum version.".to_string(),
            }),
            Err(err) => results.push(DowngradeProbeResult {
                attack_vector: DowngradeAttackVector::TlsVersionRollbackTo12,
                target_address: target.to_string(),
                attempted_tamper: "Sent TLS 1.2 ClientHello without TLS 1.3 extension".to_string(),
                server_response: err,
                negotiated_group: None,
                verdict: DowngradeVerdict::Inconclusive,
                cnsa_compliance: false,
                remediation_guidance: "Verify TLS version rollback policy.".to_string(),
            }),
        }

        // Vector 3: Classical P-256 forced substitution (offer secp256r1 only)
        let ch_p256 = Self::build_custom_client_hello(&host, true, &[0x0017u16]);
        match send_probe(ch_p256).await {
            Ok(res) if res.tls_version.contains("Alert") => results.push(DowngradeProbeResult {
                attack_vector: DowngradeAttackVector::ClassicalGroupForcedSubstitution,
                target_address: target.to_string(),
                attempted_tamper: "Sent TLS 1.3 ClientHello restricted exclusively to secp256r1 (0x0017)".to_string(),
                server_response: res.selected_group,
                negotiated_group: None,
                verdict: DowngradeVerdict::ResilientFailClosed,
                cnsa_compliance: true,
                remediation_guidance: "Server refused classical P-256 forced substitution.".to_string(),
            }),
            Ok(res) => results.push(DowngradeProbeResult {
                attack_vector: DowngradeAttackVector::ClassicalGroupForcedSubstitution,
                target_address: target.to_string(),
                attempted_tamper: "Sent TLS 1.3 ClientHello restricted exclusively to secp256r1 (0x0017)".to_string(),
                server_response: format!("Accepted classical P-256 handshake: {} | {}", res.tls_version, res.selected_group),
                negotiated_group: Some(res.selected_group),
                verdict: DowngradeVerdict::VulnerableSilentDowngrade,
                cnsa_compliance: false,
                remediation_guidance: "Disable classical-only P-256 fallback once clients support X25519MLKEM768 / SecP256r1MLKEM768.".to_string(),
            }),
            Err(err) => results.push(DowngradeProbeResult {
                attack_vector: DowngradeAttackVector::ClassicalGroupForcedSubstitution,
                target_address: target.to_string(),
                attempted_tamper: "Sent TLS 1.3 ClientHello restricted exclusively to secp256r1 (0x0017)".to_string(),
                server_response: err,
                negotiated_group: None,
                verdict: DowngradeVerdict::Inconclusive,
                cnsa_compliance: false,
                remediation_guidance: "Verify TLS group restriction policy.".to_string(),
            }),
        }

        // Vector 4: KeyShare tampering — send an invalid out-of-range ML-KEM-768 modulus coefficient (>= 3329) in 0x11ec share
        let mut ch_tampered = crate::scanner::network_tls::NetworkTlsProbe::build_pqc_client_hello(&host);
        if let Some(pos) = ch_tampered.windows(4).position(|w| w == [0x11, 0xec, 0x04, 0xc0]) {
            // Corrupt first 12-bit coeff to 0x0FFF (4095 >= 3329), which FIPS 203 Section 7.2 MUST reject
            ch_tampered[pos + 4] = 0xFF;
            ch_tampered[pos + 5] = 0xFF;
        }
        match send_probe(ch_tampered).await {
            Ok(res) if res.tls_version.contains("Alert") => results.push(DowngradeProbeResult {
                attack_vector: DowngradeAttackVector::KeyShareTampering,
                target_address: target.to_string(),
                attempted_tamper: "Injected out-of-modulus ML-KEM-768 coeff (4095 >= 3329) into 0x11ec key_share".to_string(),
                server_response: res.selected_group,
                negotiated_group: None,
                verdict: DowngradeVerdict::ResilientFailClosed,
                cnsa_compliance: true,
                remediation_guidance: "Server correctly rejected malformed ML-KEM encapsulation key per FIPS 203 Section 7.2.".to_string(),
            }),
            Ok(res) => results.push(DowngradeProbeResult {
                attack_vector: DowngradeAttackVector::KeyShareTampering,
                target_address: target.to_string(),
                attempted_tamper: "Injected out-of-modulus ML-KEM-768 coeff (4095 >= 3329) into 0x11ec key_share".to_string(),
                server_response: format!("Server continued handshake despite invalid ML-KEM coeff: {} | {}", res.tls_version, res.selected_group),
                negotiated_group: Some(res.selected_group),
                // Accepting 0x11ec with an out-of-modulus coefficient (>= 3329) is a CRITICAL FIPS 203 §7.2 violation;
                // falling back to classical X25519 is silent downgrade. Both fail CNSA 2.0 compliance.
                verdict: DowngradeVerdict::VulnerableSilentDowngrade,
                cnsa_compliance: false,
                remediation_guidance: "Ensure TLS stack enforces FIPS 203 Section 7.2 ek modulus validation (< 3329) and rejects malformed PQC key_share with illegal_parameter alert.".to_string(),
            }),
            Err(err) => results.push(DowngradeProbeResult {
                attack_vector: DowngradeAttackVector::KeyShareTampering,
                target_address: target.to_string(),
                attempted_tamper: "Injected out-of-modulus ML-KEM-768 coeff (4095 >= 3329) into 0x11ec key_share".to_string(),
                server_response: err,
                negotiated_group: None,
                verdict: DowngradeVerdict::Inconclusive,
                cnsa_compliance: false,
                remediation_guidance: "Verify TLS listener response to malformed ML-KEM key shares.".to_string(),
            }),
        }

        let vulns = results.iter().filter(|r| matches!(r.verdict, DowngradeVerdict::VulnerableSilentDowngrade | DowngradeVerdict::SusceptibleVersionFallback)).count();
        let resilient = results.iter().filter(|r| r.verdict == DowngradeVerdict::ResilientFailClosed).count();
        let overall = if vulns > 0 {
            "VULNERABLE_DOWNGRADE_PRONE"
        } else if resilient == results.len() {
            "DOWNGRADE_RESILIENT_CNSA_COMPLIANT"
        } else {
            "INCONCLUSIVE_NETWORK_PROBE"
        }.to_string();

        Ok(DowngradeSimulationReport {
            target: target.to_string(),
            overall_quantum_downgrade_resilience: overall,
            total_vectors_tested: results.len(),
            resilient_count: resilient,
            vulnerable_count: vulns,
            results,
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn build_classical_client_hello(host: &str) -> Vec<u8> {
        Self::build_custom_client_hello(host, true, &[0x001du16, 0x0017u16, 0x0018u16])
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn build_custom_client_hello(host: &str, offer_tls13: bool, groups: &[u16]) -> Vec<u8> {
        let mut extensions = Vec::new();
        if host.parse::<std::net::IpAddr>().is_err() && !host.is_empty() {
            let hb = host.as_bytes();
            let list_len = hb.len() + 3;
            extensions.extend_from_slice(&[0x00, 0x00]);
            extensions.extend_from_slice(&((list_len + 2) as u16).to_be_bytes());
            extensions.extend_from_slice(&(list_len as u16).to_be_bytes());
            extensions.push(0x00);
            extensions.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            extensions.extend_from_slice(hb);
        }
        if offer_tls13 {
            extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        }
        let glen = groups.len() * 2;
        extensions.extend_from_slice(&[0x00, 0x0a]);
        extensions.extend_from_slice(&((glen + 2) as u16).to_be_bytes());
        extensions.extend_from_slice(&(glen as u16).to_be_bytes());
        for g in groups {
            extensions.extend_from_slice(&g.to_be_bytes());
        }
        extensions.extend_from_slice(&[0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01]);
        if offer_tls13 {
            // Emit key_share matching offered supported_groups per RFC 8446 Section 4.2.8:
            // use secp256r1 (0x0017, 65-byte uncompressed FIPS 186-4 generator point G) when X25519 is omitted.
            let (share_group, pk_bytes): (u16, Vec<u8>) = if groups.contains(&0x001du16) {
                let mut x25519 = vec![0u8; 32];
                x25519[0] = 9;
                (0x001du16, x25519)
            } else if groups.contains(&0x0017u16) {
                // NIST P-256 uncompressed base point G (0x04 || Gx || Gy) — valid point on curve
                let p256_g: Vec<u8> = vec![
                    0x04,
                    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
                    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
                    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
                    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
                ];
                (0x0017u16, p256_g)
            } else {
                let mut fallback = vec![0u8; 32];
                fallback[0] = 9;
                (groups.first().copied().unwrap_or(0x001du16), fallback)
            };
            let shares_len = 4 + pk_bytes.len();
            extensions.extend_from_slice(&[0x00, 0x33]);
            extensions.extend_from_slice(&((shares_len + 2) as u16).to_be_bytes());
            extensions.extend_from_slice(&(shares_len as u16).to_be_bytes());
            extensions.extend_from_slice(&share_group.to_be_bytes());
            extensions.extend_from_slice(&(pk_bytes.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&pk_bytes);
        }
        let mut rnd = [0u8; 32];
        if getrandom::getrandom(&mut rnd).is_err() {
            rnd = [0x11; 32];
        }
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&rnd);
        body.push(0x00);
        let suites = [0x1302u16, 0x1301u16, 0xc02fu16, 0xc030u16];
        body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
        for s in suites { body.extend_from_slice(&s.to_be_bytes()); }
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut rec = Vec::new();
        rec.push(0x16);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        rec.push(0x01);
        rec.push(0x00);
        rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&body);
        rec
    }

    /// Offline/WASM deterministic policy matrix model.
    /// For live TCP/TLS wire probing, use `probe_downgrade_live` on native targets.
    pub fn simulate(target: &str, has_strict_cnsa: bool) -> DowngradeSimulationReport {
        let clean_target = if target.trim().is_empty() {
            "unknown-target"
        } else {
            target.trim()
        };
        let mut results = Vec::new();

        // Vector 1: PQC Extension Stripping (Strip 0x11ec X25519MLKEM768)
        let v1_verdict = if has_strict_cnsa {
            DowngradeVerdict::ResilientFailClosed
        } else {
            DowngradeVerdict::VulnerableSilentDowngrade
        };
        results.push(DowngradeProbeResult {
            attack_vector: DowngradeAttackVector::PqcExtensionStripping,
            target_address: clean_target.to_string(),
            attempted_tamper: "Stripped draft-kwiatkowski 0x11ec (X25519MLKEM768) from supported_groups extension".to_string(),
            server_response: if v1_verdict == DowngradeVerdict::ResilientFailClosed {
                "[OFFLINE POLICY MATRIX] TLS Alert 40 (handshake_failure) - Server refused classical fallback".to_string()
            } else {
                "[OFFLINE POLICY MATRIX] Server accepted handshake with classical group X25519 (0x001d)".to_string()
            },
            negotiated_group: if v1_verdict == DowngradeVerdict::ResilientFailClosed {
                None
            } else {
                Some("X25519 (0x001d)".to_string())
            },
            verdict: v1_verdict.clone(),
            cnsa_compliance: v1_verdict == DowngradeVerdict::ResilientFailClosed,
            remediation_guidance: "Enforce strict fail-closed policy when post-quantum hybrid groups are absent.".to_string(),
        });

        // Vector 2: KeyShare Tampering
        results.push(DowngradeProbeResult {
            attack_vector: DowngradeAttackVector::KeyShareTampering,
            target_address: clean_target.to_string(),
            attempted_tamper: "Bit-flipped ML-KEM-768 ciphertext share in key_share extension".to_string(),
            server_response: "[OFFLINE POLICY MATRIX] TLS Alert 51 (decrypt_error) / Alert 47 (illegal_parameter) - FO implicit rejection diverged key schedule (Finished MAC failed)".to_string(),
            negotiated_group: None,
            verdict: DowngradeVerdict::ResilientFailClosed,
            cnsa_compliance: true,
            remediation_guidance: "KeyShare validation correctly aborts corrupted encapsulation attempts.".to_string(),
        });

        // Vector 3: Classical Group Forced Substitution (Inject P-256 only)
        let v3_verdict = if has_strict_cnsa {
            DowngradeVerdict::ResilientFailClosed
        } else {
            DowngradeVerdict::VulnerableSilentDowngrade
        };
        results.push(DowngradeProbeResult {
            attack_vector: DowngradeAttackVector::ClassicalGroupForcedSubstitution,
            target_address: clean_target.to_string(),
            attempted_tamper: "ClientHello constrained to secp256r1 (NIST P-256) curve only".to_string(),
            server_response: if v3_verdict == DowngradeVerdict::ResilientFailClosed {
                "[OFFLINE POLICY MATRIX] TLS Alert 40 (handshake_failure) - Curve preferences violation".to_string()
            } else {
                "[OFFLINE POLICY MATRIX] Server accepted secp256r1 negotiation - Vulnerable to Store-Now-Decrypt-Later".to_string()
            },
            negotiated_group: if v3_verdict == DowngradeVerdict::ResilientFailClosed {
                None
            } else {
                Some("secp256r1 (0x0017)".to_string())
            },
            verdict: v3_verdict.clone(),
            cnsa_compliance: v3_verdict == DowngradeVerdict::ResilientFailClosed,
            remediation_guidance: "Deprecate standalone NIST P-256 listeners in accordance with CNSA 2.0 timeline.".to_string(),
        });

        // Vector 4: TLS Version Rollback to TLS 1.2
        let v4_verdict = if has_strict_cnsa {
            DowngradeVerdict::ResilientFailClosed
        } else {
            DowngradeVerdict::SusceptibleVersionFallback
        };
        results.push(DowngradeProbeResult {
            attack_vector: DowngradeAttackVector::TlsVersionRollbackTo12,
            target_address: clean_target.to_string(),
            attempted_tamper: "Forced ClientHello version 0x0303 with TLS 1.2 cipher suites".to_string(),
            server_response: if v4_verdict == DowngradeVerdict::ResilientFailClosed {
                "[OFFLINE POLICY MATRIX] TLS Alert 70 (protocol_version) / RFC 8446 Section 4.1.3 anti-downgrade sentinel enforced".to_string()
            } else {
                "[OFFLINE POLICY MATRIX] Permissive policy allows TLS 1.2 fallback without post-quantum key exchange".to_string()
            },
            negotiated_group: if v4_verdict == DowngradeVerdict::ResilientFailClosed { None } else { Some("TLS 1.2 ECDHE".to_string()) },
            verdict: v4_verdict.clone(),
            cnsa_compliance: v4_verdict == DowngradeVerdict::ResilientFailClosed,
            remediation_guidance: if v4_verdict == DowngradeVerdict::ResilientFailClosed {
                "Server adheres to RFC 8446 anti-downgrade canary values and TLS 1.3 minimum.".to_string()
            } else {
                "Disable TLS 1.2 listeners and enforce TLS 1.3 minimum with hybrid ML-KEM.".to_string()
            },
        });

        let vulns = results.iter().filter(|r| r.verdict == DowngradeVerdict::VulnerableSilentDowngrade || r.verdict == DowngradeVerdict::SusceptibleVersionFallback).count();
        let resilient = results.len() - vulns;
        let overall = if vulns == 0 {
            "DOWNGRADE_RESILIENT_CNSA_COMPLIANT".to_string()
        } else {
            "VULNERABLE_DOWNGRADE_PRONE".to_string()
        };

        DowngradeSimulationReport {
            target: clean_target.to_string(),
            overall_quantum_downgrade_resilience: overall,
            total_vectors_tested: results.len(),
            resilient_count: resilient,
            vulnerable_count: vulns,
            results,
        }
    }

    /// Formats the downgrade simulation report as readable Markdown
    pub fn format_markdown(report: &DowngradeSimulationReport) -> String {
        let esc = |s: &str| s.replace('|', "\\|").replace('`', "'").replace(['\r', '\n'], " ");
        let mut md = String::new();
        md.push_str("# Quantum Downgrade Attack Simulation Report\n\n");
        md.push_str(&format!("* **Target Host:** `{}`\n", esc(&report.target)));
        md.push_str(&format!("* **Overall Posture:** `{}`\n", esc(&report.overall_quantum_downgrade_resilience)));
        md.push_str(&format!("* **Vectors Evaluated:** {} (Resilient: {}, Vulnerable: {})\n\n",
            report.total_vectors_tested, report.resilient_count, report.vulnerable_count));

        md.push_str("| Attack Vector | Attempted Tamper | Server Response | Verdict | CNSA Compliant |\n");
        md.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
        for r in &report.results {
            let v_str = match r.verdict {
                DowngradeVerdict::ResilientFailClosed => "RESILIENT (FAIL-CLOSED)",
                DowngradeVerdict::VulnerableSilentDowngrade => "VULNERABLE (DOWNGRADED)",
                DowngradeVerdict::SusceptibleVersionFallback => "SUSCEPTIBLE (FALLBACK)",
                DowngradeVerdict::Inconclusive => "INCONCLUSIVE",
            };
            md.push_str(&format!("| `{:?}` | {} | {} | {} | {} |\n",
                r.attack_vector, esc(&r.attempted_tamper), esc(&r.server_response), v_str, r.cnsa_compliance
            ));
        }
        md
    }
}
