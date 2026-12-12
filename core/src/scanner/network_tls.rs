//! Active Network TLS & Post-Quantum Cryptographic Handshake Probe
//!
//! Connects directly to remote endpoints over TCP, issuing a live TLS 1.3 ClientHello offering:
//! - IANA Standardized NIST FIPS 203 Hybrid Group: `0x11ec` (X25519MLKEM768)
//! - Cloudflare / Google Hybrid Group: `0x6399` (X25519Kyber768Draft00)
//! - Classical Curves: `0x001d` (X25519), `0x0017` (secp256r1), `0x0018` (secp384r1)
//!
//! Analyzes the live ServerHello response to verify whether the target endpoint has
//! achieved true Post-Quantum TLS Readiness or remains vulnerable to Store-Now-Decrypt-Later.

use std::time::Duration;
use std::sync::{Arc, Mutex};
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use crate::scanner::orchestrator::ComprehensiveFinding;
use crate::scanner::certificate_scanner::CertificateScanner;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TlsCertificateSummary {
    pub position: usize,
    pub subject: String,
    pub issuer: String,
    pub public_key_algorithm: String,
    pub key_size_bits: usize,
    pub signature_algorithm: String,
    pub signature_oid: String,
    pub is_quantum_safe: bool,
    pub is_weak_signature: bool,
    pub is_expired: bool,
    pub expiration_str: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TlsProbeResult {
    pub host: String,
    pub port: u16,
    pub tls_version: String,
    pub cipher_suite: String,
    pub selected_group: String,
    pub is_post_quantum_safe: bool,
    pub is_hybrid: bool,
    pub rtt_ms: u128,
    /// True if extension `0xca34` (TLS Trust Anchor IDs) appeared in the cleartext ServerHello.
    /// Note: per `draft-ietf-tls-trust-anchor-ids`, TLS 1.3 servers normally emit `trust_anchors`
    /// inside `EncryptedExtensions` (encrypted after key exchange); a raw cleartext ServerHello
    /// probe therefore only observes `0xca34` if echoed in cleartext extensions.
    #[serde(default)]
    pub trust_anchors_offered: bool,
    #[serde(default)]
    pub certificate_chain: Vec<TlsCertificateSummary>,
    #[serde(default)]
    pub certificate_trust_verified: Option<bool>,
}

/// Rate limiter providing IDS/IPS-safe pacing with randomized timing jitter.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    pub max_rate: f64,
    pub jitter_secs: f64,
    last_call: std::sync::Arc<tokio::sync::Mutex<Option<std::time::Instant>>>,
}

impl RateLimiter {
    pub fn new(max_rate: f64, jitter_secs: f64) -> Self {
        Self {
            max_rate,
            jitter_secs,
            last_call: std::sync::Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    /// IDS-Safe mode: 3 req/sec with 0.2s timing jitter to evade threshold-based IDS/IPS alert rules.
    pub fn ids_safe() -> Self {
        Self::new(3.0, 0.2)
    }

    /// Stealth mode: 0.5 req/sec (1 request every 2 seconds) with 1.0s randomized timing jitter.
    pub fn stealth() -> Self {
        Self::new(0.5, 1.0)
    }

    /// Paces the execution according to configured rate limit and timing jitter.
    pub async fn pace(&self) {
        if self.max_rate <= 0.0 || !self.max_rate.is_finite() || !self.jitter_secs.is_finite() {
            return;
        }
        let inv_rate = 1.0 / self.max_rate;
        if !inv_rate.is_finite() || inv_rate > 3_600.0 {
            return;
        }
        let mut last_guard = self.last_call.lock().await;
        let now = std::time::Instant::now();
        let min_interval = Duration::from_secs_f64(inv_rate);
        
        let target_delay = if self.jitter_secs > 0.0 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos();
            let jitter_ratio = ((nanos % 1000) as f64 / 500.0) - 1.0;
            let jitter = jitter_ratio * self.jitter_secs;
            let secs = (min_interval.as_secs_f64() + jitter).clamp(0.01, 3_600.0);
            Duration::from_secs_f64(secs)
        } else {
            min_interval
        };

        if let Some(prev) = *last_guard {
            let elapsed = now.duration_since(prev);
            if elapsed < target_delay {
                tokio::time::sleep(target_delay - elapsed).await;
            }
        }
        *last_guard = Some(std::time::Instant::now());
    }
}

pub struct NetworkTlsProbe;

impl NetworkTlsProbe {
    /// Extracts host and port from a target URL or host string (e.g. `https://cloudflare.com` -> `("cloudflare.com", 443)`).
    /// Strips schemes case-insensitively (`https://`, `http://`, `ssh://`, `git://`), normalizes
    /// backslash authority separators (`\`) to prevent WHATWG parser confusion, and supports IPv6 brackets.
    pub fn parse_target(target: &str) -> (String, u16) {
        let trimmed = target.trim();
        let lower = trimmed.to_ascii_lowercase();
        let after_scheme = if lower.starts_with("https://") {
            &trimmed[8..]
        } else if lower.starts_with("http://") {
            &trimmed[7..]
        } else if lower.starts_with("ssh://") || lower.starts_with("git://") {
            &trimmed[6..]
        } else {
            trimmed
        };

        let clean = after_scheme
            .split(['/', '\\', '?', '#'])
            .next()
            .unwrap_or(after_scheme);

        let clean = if let Some((_user, host_part)) = clean.rsplit_once('@') {
            host_part
        } else {
            clean
        };

        if clean.starts_with('[') {
            if let Some(end_bracket) = clean.find(']') {
                let host = &clean[1..end_bracket];
                let rest = &clean[end_bracket + 1..];
                let port = rest.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()).unwrap_or(443);
                return (host.to_string(), port);
            }
        }

        // If the entire clean string is a valid IPv6 address without brackets, do not split on colons
        if clean.parse::<std::net::Ipv6Addr>().is_ok() {
            return (clean.to_string(), 443);
        }

        if let Some((h, p)) = clean.split_once(':') {
            (h.to_string(), p.parse::<u16>().unwrap_or(443))
        } else {
            (clean.to_string(), 443)
        }
    }

    /// Performs live TLS 1.3 / PQC handshake probe against target host:port.
    pub async fn probe_endpoint(host: &str, port: u16) -> Result<TlsProbeResult, String> {
        let validated_addrs = crate::api::resolve_validated_addrs(host, port).await
            .map_err(|e| format!("SSRF protection blocked probe to '{}': {}", host, e))?;

        let addr_display = if host.contains(':') && !host.starts_with('[') {
            format!("[{}]:{}", host, port)
        } else {
            format!("{}:{}", host, port)
        };
        let start_time = std::time::Instant::now();

        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect(validated_addrs.as_slice()),
        )
        .await
        .map_err(|_| format!("Connection timeout to {}", addr_display))?
        .map_err(|e| format!("Failed to connect to {}: {}", addr_display, e))?;

        let client_hello = Self::build_pqc_client_hello(host);
        stream.write_all(&client_hello).await
            .map_err(|e| format!("Failed to send ClientHello to {}: {}", addr_display, e))?;

        let mut buffer = vec![0u8; 20480];
        let mut bytes_read = tokio::time::timeout(
            Duration::from_secs(5),
            stream.read(&mut buffer),
        )
        .await
        .map_err(|_| format!("Handshake read timeout from {}", addr_display))?
        .map_err(|e| format!("Failed to read ServerHello from {}: {}", addr_display, e))?;

        let rtt_ms = start_time.elapsed().as_millis();

        if bytes_read < 5 || (buffer[0] != 0x16 && buffer[0] != 0x15) {
            return Err(format!("Invalid TLS handshake response from {}", addr_display));
        }

        let record_len = u16::from_be_bytes([buffer[3], buffer[4]]) as usize;
        let expected_total = (5 + record_len).min(buffer.len());

        // Read remaining TCP segments if the TLS record was fragmented across packets
        while bytes_read < expected_total {
            let n = match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buffer[bytes_read..expected_total])).await {
                Ok(Ok(n)) if n > 0 => n,
                _ => break,
            };
            bytes_read += n;
        }

        let mut result = Self::parse_server_hello(&buffer[..bytes_read], host, port, rtt_ms)?;
        if result.tls_version != "Handshake Rejected (Alert)" {
            let (chain, trust_verified) = Self::inspect_tls_certificates(host, port, &validated_addrs).await;
            result.certificate_chain = chain;
            result.certificate_trust_verified = trust_verified;
        }
        Ok(result)
    }

    async fn inspect_tls_certificates(
        host: &str,
        _port: u16,
        validated_addrs: &[std::net::SocketAddr],
    ) -> (Vec<TlsCertificateSummary>, Option<bool>) {
        struct CapturingCertVerifier {
            inner: rustls::client::WebPkiVerifier,
            captured: Arc<Mutex<Vec<Vec<u8>>>>,
            trust_ok: Arc<Mutex<Option<bool>>>,
        }

        impl rustls::client::ServerCertVerifier for CapturingCertVerifier {
            fn verify_server_cert(
                &self,
                end_entity: &rustls::Certificate,
                intermediates: &[rustls::Certificate],
                server_name: &rustls::ServerName,
                scts: &mut dyn Iterator<Item = &[u8]>,
                ocsp_response: &[u8],
                now: std::time::SystemTime,
            ) -> Result<rustls::client::ServerCertVerified, rustls::Error> {
                if let Ok(mut guard) = self.captured.lock() {
                    guard.clear();
                    guard.push(end_entity.0.clone());
                    for inter in intermediates {
                        guard.push(inter.0.clone());
                    }
                }
                let ok = self
                    .inner
                    .verify_server_cert(end_entity, intermediates, server_name, scts, ocsp_response, now)
                    .is_ok();
                if let Ok(mut t) = self.trust_ok.lock() {
                    *t = Some(ok);
                }
                Ok(rustls::client::ServerCertVerified::assertion())
            }
        }

        let server_name = match rustls::ServerName::try_from(host) {
            Ok(sn) => sn,
            Err(_) => return (Vec::new(), None),
        };

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add_trust_anchors(webpki_roots::TLS_SERVER_ROOTS.iter().map(|ta| {
            rustls::OwnedTrustAnchor::from_subject_spki_name_constraints(
                ta.subject,
                ta.spki,
                ta.name_constraints,
            )
        }));

        let captured = Arc::new(Mutex::new(Vec::new()));
        let trust_ok = Arc::new(Mutex::new(None));
        let verifier = Arc::new(CapturingCertVerifier {
            inner: rustls::client::WebPkiVerifier::new(Arc::new(root_store), None),
            captured: Arc::clone(&captured),
            trust_ok: Arc::clone(&trust_ok),
        });

        let config = rustls::ClientConfig::builder()
            .with_safe_defaults()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));

        let tcp = match tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(validated_addrs)).await {
            Ok(Ok(s)) => s,
            _ => return (Vec::new(), None),
        };

        let _ = tokio::time::timeout(Duration::from_secs(4), connector.connect(server_name, tcp)).await;

        let raw_certs = captured.lock().map(|g| g.clone()).unwrap_or_default();
        let trust_verified = trust_ok.lock().ok().and_then(|t| *t);

        let chain = raw_certs
            .iter()
            .enumerate()
            .filter_map(|(idx, der)| {
                CertificateScanner::parse_der_bytes(der).map(|parsed| TlsCertificateSummary {
                    position: idx,
                    subject: parsed.subject,
                    issuer: parsed.issuer,
                    public_key_algorithm: parsed.public_key_algorithm,
                    key_size_bits: parsed.key_size_bits,
                    signature_algorithm: parsed.signature_algorithm,
                    signature_oid: parsed.signature_oid,
                    is_quantum_safe: parsed.is_quantum_safe,
                    is_weak_signature: parsed.is_weak_signature,
                    is_expired: parsed.is_expired,
                    expiration_str: parsed.expiration_str,
                })
            })
            .collect();

        (chain, trust_verified)
    }

    /// Converts a TLS probe result into standard PQCanary findings for reporting.
    pub fn to_findings(probe: &TlsProbeResult) -> Vec<ComprehensiveFinding> {
        let mut findings = Vec::new();
        let target_str = if probe.host.contains(':') && !probe.host.starts_with('[') {
            format!("https://[{}]:{}", probe.host, probe.port)
        } else {
            format!("https://{}:{}", probe.host, probe.port)
        };

        let is_hrr_probe = probe.tls_version.contains("HelloRetryRequest");
        if probe.is_post_quantum_safe && is_hrr_probe {
            findings.push(ComprehensiveFinding {
                file_path: target_str.clone(),
                vulnerability_class: "Post-Quantum Transport Requested (HelloRetryRequest)".to_string(),
                description: format!(
                    "Live TLS server returned RFC 8446 HelloRetryRequest requesting Post-Quantum Group '{}' with Cipher Suite '{}' ({}). Server requires PQC key exchange (awaiting second ClientHello to complete handshake).",
                    probe.selected_group, probe.cipher_suite, probe.tls_version
                ),
                severity: "INFO".to_string(),
                line_number: 1,
                remediation: "Server enforces PQC key exchange via HRR; verify clients include this key_share in their initial ClientHello to avoid the extra RTT.".to_string(),
                rule_id: Some("PQC-TLS-PROBE-HRR".to_string()),
                quantum_risk: Some("SAFE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("HRR Requested: {} | {} | {}", probe.tls_version, probe.cipher_suite, probe.selected_group)),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-tls-hrr:{}:{}", probe.host, probe.selected_group)),
            });
        } else if probe.is_post_quantum_safe {
            findings.push(ComprehensiveFinding {
                file_path: target_str.clone(),
                vulnerability_class: "Post-Quantum Cryptographic Transport (Verified)".to_string(),
                description: format!(
                    "Live TLS Handshake negotiated Post-Quantum Hybrid Group '{}' with Cipher Suite '{}' ({}). Endpoint is resilient against quantum harvest-now-decrypt-later attacks.",
                    probe.selected_group, probe.cipher_suite, probe.tls_version
                ),
                severity: "INFO".to_string(),
                line_number: 1,
                remediation: "NIST Post-Quantum TLS standard active. Maintain current key exchange configuration.".to_string(),
                rule_id: Some("PQC-TLS-PROBE-SAFE".to_string()),
                quantum_risk: Some("SAFE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Negotiated: {} | {} | {}", probe.tls_version, probe.cipher_suite, probe.selected_group)),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-tls:{}:{}", probe.host, probe.selected_group)),
            });
        } else {
            findings.push(ComprehensiveFinding {
                file_path: target_str.clone(),
                vulnerability_class: "Quantum-Vulnerable Key Exchange (Store-Now-Decrypt-Later)".to_string(),
                description: format!(
                    "Live TLS Handshake negotiated classical Key Exchange Group '{}' with Cipher Suite '{}' ({}). Traffic can be recorded today and decrypted by a cryptanalytically relevant quantum computer (CRQC).",
                    probe.selected_group, probe.cipher_suite, probe.tls_version
                ),
                severity: "HIGH".to_string(),
                line_number: 1,
                remediation: "Configure edge servers (Nginx, Cloudflare, Envoy) to enable X25519MLKEM768 (0x11ec) or SecP256r1MLKEM768 (0x11eb) hybrid key exchange.".to_string(),
                rule_id: Some("PQC-TLS-PROBE-VULNERABLE".to_string()),
                quantum_risk: Some("VULNERABLE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Negotiated: {} | {} | {}", probe.tls_version, probe.cipher_suite, probe.selected_group)),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-tls:{}:{}", probe.host, probe.selected_group)),
            });
        }

        if probe.certificate_trust_verified == Some(false) {
            findings.push(ComprehensiveFinding {
                file_path: target_str.clone(),
                vulnerability_class: "Untrusted X.509 Certificate Chain".to_string(),
                description: format!("Live TLS certificate chain presented by {} failed WebPKI root trust verification (expired, untrusted CA, or SAN mismatch).", target_str),
                severity: "HIGH".to_string(),
                line_number: 1,
                remediation: "Install a valid certificate chain signed by a trusted public/enterprise CA covering the target SAN.".to_string(),
                rule_id: Some("PQC-TLS-CERT-UNTRUSTED".to_string()),
                quantum_risk: Some("VULNERABLE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: probe.certificate_chain.first().map(|c| c.subject.clone()),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-tls-cert-untrusted:{}:{}", probe.host, probe.port)),
            });
        }

        for cert in &probe.certificate_chain {
            if cert.is_expired {
                findings.push(ComprehensiveFinding {
                    file_path: target_str.clone(),
                    vulnerability_class: "Expired X.509 Certificate in Live TLS Chain".to_string(),
                    description: format!(
                        "Certificate #{} ('{}') is expired (notAfter: {}).",
                        cert.position, cert.subject, cert.expiration_str
                    ),
                    severity: "HIGH".to_string(),
                    line_number: 1,
                    remediation: "Renew and deploy a valid certificate chain via ACME/PKI automation before clients reject connections.".to_string(),
                    rule_id: Some("PQC-TLS-CERT-EXPIRED".to_string()),
                    quantum_risk: Some("VULNERABLE".to_string()),
                    confidence: Some("HIGH".to_string()),
                    snippet: Some(format!("{} | expired {}", cert.subject, cert.expiration_str)),
                    column_number: Some(1),
                    fingerprint: Some(format!("pqc-tls-cert-expired:{}:{}", probe.host, cert.position)),
                });
            }
            if cert.is_weak_signature {
                findings.push(ComprehensiveFinding {
                    file_path: target_str.clone(),
                    vulnerability_class: "Weak X.509 Certificate Signature in Live TLS Chain".to_string(),
                    description: format!("Certificate #{} ('{}') signed with deprecated algorithm {} ({}).", cert.position, cert.subject, cert.signature_algorithm, cert.signature_oid),
                    severity: "CRITICAL".to_string(),
                    line_number: 1,
                    remediation: "Re-issue leaf/intermediate certificates using SHA-256/384/512 or NIST FIPS 204 ML-DSA.".to_string(),
                    rule_id: Some("PQC-TLS-CERT-WEAK-SIG".to_string()),
                    quantum_risk: Some("VULNERABLE".to_string()),
                    confidence: Some("HIGH".to_string()),
                    snippet: Some(format!("{} | {}", cert.subject, cert.signature_algorithm)),
                    column_number: Some(1),
                    fingerprint: Some(format!("pqc-tls-cert-weaksig:{}:{}", probe.host, cert.position)),
                });
            }
            if !cert.is_quantum_safe {
                findings.push(ComprehensiveFinding {
                    file_path: target_str.clone(),
                    vulnerability_class: "Classical-Only TLS Authentication Certificate".to_string(),
                    description: format!(
                        "Live TLS chain cert #{} ('{}') relies on classical {} ({}-bit) / {}. Susceptible to Shor's algorithm forgery against endpoint identity once CRQCs arrive.",
                        cert.position, cert.subject, cert.public_key_algorithm, cert.key_size_bits, cert.signature_algorithm
                    ),
                    severity: "MEDIUM".to_string(),
                    line_number: 1,
                    remediation: "Plan leaf/CA migration to ML-DSA (RFC 9881), SLH-DSA (RFC 9909), Composite ML-DSA (RFC 10073), or Merkle Tree Certificates (trust_anchors 0xCA34).".to_string(),
                    rule_id: Some("PQC-TLS-CERT-CLASSICAL".to_string()),
                    quantum_risk: Some("VULNERABLE".to_string()),
                    confidence: Some("HIGH".to_string()),
                    snippet: Some(format!("Cert[{}] {} | {} {}-bit", cert.position, cert.subject, cert.public_key_algorithm, cert.key_size_bits)),
                    column_number: Some(1),
                    fingerprint: Some(format!("pqc-tls-cert-classical:{}:{}", probe.host, cert.position)),
                });
            }
        }

        findings
    }

    /// Constructs a binary TLS 1.3 ClientHello packet offering PQC hybrid groups.
    pub fn build_pqc_client_hello(host: &str) -> Vec<u8> {
        let mut extensions = Vec::new();

        // 1. SNI Extension (0x0000) - RFC 6066 forbids literal IP addresses in HostName SNI
        if host.parse::<std::net::IpAddr>().is_err() && !host.is_empty() {
            let host_bytes = host.as_bytes();
            let sni_list_len = host_bytes.len() + 3;
            let mut sni_ext = vec![0x00, 0x00]; // Extension Type: SNI
            sni_ext.extend_from_slice(&((sni_list_len + 2) as u16).to_be_bytes()); // Ext len
            sni_ext.extend_from_slice(&(sni_list_len as u16).to_be_bytes()); // List len
            sni_ext.push(0x00); // HostName type
            sni_ext.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
            sni_ext.extend_from_slice(host_bytes);
            extensions.extend_from_slice(&sni_ext);
        }

        // 2. Supported Versions Extension (0x002b): TLS 1.3 (0x0304) and TLS 1.2 (0x0303)
        let mut supp_versions = vec![0x00, 0x2b];
        supp_versions.extend_from_slice(&[0x00, 0x05]); // Length: 5 bytes
        supp_versions.extend_from_slice(&[0x04]); // Versions length: 4 bytes
        supp_versions.extend_from_slice(&[0x03, 0x04]); // TLS 1.3
        supp_versions.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        extensions.extend_from_slice(&supp_versions);

        // 3. Supported Groups Extension (0x000a) offering full PQC & Classical suite:
        //    0x11ec: X25519MLKEM768 (IANA Standard FIPS 203 Hybrid)
        //    0x11eb: SECP256R1MLKEM768 (NIST Hybrid)
        //    0x11ed: SECP384R1MLKEM1024 (NIST Hybrid)
        //    0x0201: MLKEM768 (Standalone FIPS 203)
        //    0x0202: MLKEM1024 (Standalone FIPS 203)
        //    0x0200: MLKEM512 (Standalone FIPS 203)
        //    0x6399: X25519Kyber768Draft00 (Draft Hybrid)
        //    0x639a: secp256r1Kyber768Draft00 (Draft Hybrid)
        //    0x001d: X25519 (Classical)
        //    0x0017: secp256r1 (Classical)
        //    0x0018: secp384r1 (Classical)
        let mut groups_ext = vec![0x00, 0x0a];
        let groups = [
            0x11ecu16, 0x11ebu16, 0x11edu16,
            0x0201u16, 0x0202u16, 0x0200u16,
            0x6399u16, 0x639au16,
            0x001du16, 0x0017u16, 0x0018u16,
        ];
        let groups_len = groups.len() * 2;
        groups_ext.extend_from_slice(&((groups_len + 2) as u16).to_be_bytes());
        groups_ext.extend_from_slice(&(groups_len as u16).to_be_bytes());
        for g in groups {
            groups_ext.extend_from_slice(&g.to_be_bytes());
        }
        extensions.extend_from_slice(&groups_ext);

        // 4. Signature Algorithms Extension (0x000d) including FIPS 204/205 & full classical TLS 1.3/1.2 schemes
        let mut sig_ext = vec![0x00, 0x0d];
        let sigs = [
            0x0904u16, // mldsa44
            0x0905u16, // mldsa65
            0x0906u16, // mldsa87
            0x0911u16, // slhdsa_sha2_128s
            0x0912u16, // slhdsa_sha2_128f
            0x0403u16, // ecdsa_secp256r1_sha256
            0x0503u16, // ecdsa_secp384r1_sha384
            0x0603u16, // ecdsa_secp521r1_sha512
            0x0807u16, // ed25519
            0x0808u16, // ed448
            0x0804u16, // rsa_pss_rsae_sha256
            0x0805u16, // rsa_pss_rsae_sha384
            0x0806u16, // rsa_pss_rsae_sha512
            0x0401u16, // rsa_pkcs1_sha256
            0x0501u16, // rsa_pkcs1_sha384
        ];
        let sigs_len = sigs.len() * 2;
        sig_ext.extend_from_slice(&((sigs_len + 2) as u16).to_be_bytes());
        sig_ext.extend_from_slice(&(sigs_len as u16).to_be_bytes());
        for s in sigs {
            sig_ext.extend_from_slice(&s.to_be_bytes());
        }
        extensions.extend_from_slice(&sig_ext);

        // 5. Key Share Extension (0x0033) offering both PQC hybrid X25519MLKEM768 (0x11ec, 1216B)
        //    and classical X25519 (0x001d, 32B) so PQC servers negotiate 0x11ec in 1-RTT without
        //    silently falling back to classical X25519 to avoid HelloRetryRequest.
        let mut mlkem_x25519_share = Vec::with_capacity(1216);
        // 1152 bytes = 384 pairs of 12-bit packed NTT coefficients (each = 1 and 17 < q=3329)
        for _ in 0..384 {
            mlkem_x25519_share.extend_from_slice(&[0x01, 0x10, 0x01]);
        }
        // 32-byte FIPS 203 public matrix seed rho
        mlkem_x25519_share.extend_from_slice(&[0x42u8; 32]);
        // 32-byte RFC 7748 X25519 generator point (u = 9)
        let mut x25519_pub = [0u8; 32];
        x25519_pub[0] = 9;
        mlkem_x25519_share.extend_from_slice(&x25519_pub);

        let mut key_share = vec![0x00, 0x33];
        let client_shares_len = (4 + mlkem_x25519_share.len()) + (4 + x25519_pub.len());
        key_share.extend_from_slice(&((client_shares_len + 2) as u16).to_be_bytes());
        key_share.extend_from_slice(&(client_shares_len as u16).to_be_bytes());
        key_share.extend_from_slice(&0x11ecu16.to_be_bytes()); // Group: X25519MLKEM768
        key_share.extend_from_slice(&(mlkem_x25519_share.len() as u16).to_be_bytes());
        key_share.extend_from_slice(&mlkem_x25519_share);
        key_share.extend_from_slice(&0x001du16.to_be_bytes()); // Group: X25519
        key_share.extend_from_slice(&(x25519_pub.len() as u16).to_be_bytes());
        key_share.extend_from_slice(&x25519_pub);
        extensions.extend_from_slice(&key_share);

        let mut random_bytes = [0u8; 32];
        let mut session_id = [0u8; 32];
        if getrandom::getrandom(&mut random_bytes).is_err() {
            random_bytes[0] = 0x50;
        }
        if getrandom::getrandom(&mut session_id).is_err() {
            session_id[0] = 0x51;
        }

        // Assemble ClientHello Handshake
        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&[0x03, 0x03]); // Legacy Client Version: TLS 1.2
        hello_body.extend_from_slice(&random_bytes); // 32 bytes CSPRNG Random
        hello_body.push(0x20); // Session ID len: 32
        hello_body.extend_from_slice(&session_id); // 32 bytes CSPRNG Session ID

        // Cipher suites (TLS 1.3 + TLS 1.2 modern ECDHE-ECDSA & ECDHE-RSA)
        let cipher_suites = [
            0x1302u16, // TLS_AES_256_GCM_SHA384
            0x1301u16, // TLS_AES_128_GCM_SHA256
            0x1303u16, // TLS_CHACHA20_POLY1305_SHA256
            0xc02bu16, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0xc02cu16, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            0xcca9u16, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            0xc02fu16, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xc030u16, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            0xcca8u16, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        ];
        let cs_len = cipher_suites.len() * 2;
        hello_body.extend_from_slice(&(cs_len as u16).to_be_bytes());
        for cs in cipher_suites {
            hello_body.extend_from_slice(&cs.to_be_bytes());
        }

        hello_body.extend_from_slice(&[0x01, 0x00]); // Compression methods: null (1 byte)
        hello_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello_body.extend_from_slice(&extensions);

        // Record Layer Header
        let mut record = Vec::new();
        record.push(0x16); // Handshake
        record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 (Record Version)
        let handshake_len = hello_body.len() + 4;
        record.extend_from_slice(&(handshake_len as u16).to_be_bytes());

        record.push(0x01); // Handshake Type: ClientHello
        record.push(0x00);
        record.extend_from_slice(&(hello_body.len() as u16).to_be_bytes());
        record.extend_from_slice(&hello_body);

        record
    }

    /// Parses ServerHello response bytes to extract negotiated parameters.
    pub fn parse_server_hello(buf: &[u8], host: &str, port: u16, rtt_ms: u128) -> Result<TlsProbeResult, String> {
        if buf.len() < 6 || (buf[0] != 0x16 && buf[0] != 0x15) {
            return Err("Invalid TLS record header (expected Handshake 0x16 or Alert 0x15)".to_string());
        }
        // Check for TLS Alert Record (0x15)
        if buf[0] == 0x15 {
            let level = if buf.len() > 5 { buf[5] } else { 0 };
            let code = if buf.len() > 6 { buf[6] } else { 0 };
            let level_str = match level {
                1 => "Warning",
                2 => "Fatal",
                _ => "Unknown",
            };
            let code_str = match code {
                0 => "close_notify (0)",
                10 => "unexpected_message (10)",
                20 => "bad_record_mac (20)",
                22 => "record_overflow (22)",
                40 => "handshake_failure (40)",
                42 => "bad_certificate (42)",
                43 => "unsupported_certificate (43)",
                44 => "certificate_revoked (44)",
                45 => "certificate_expired (45)",
                46 => "certificate_unknown (46)",
                47 => "illegal_parameter (47)",
                48 => "unknown_ca (48)",
                49 => "access_denied (49)",
                50 => "decode_error (50)",
                51 => "decrypt_error (51)",
                70 => "protocol_version (70)",
                71 => "insufficient_security (71)",
                80 => "internal_error (80)",
                86 => "inappropriate_fallback (86)",
                90 => "user_canceled (90)",
                109 => "missing_extension (109)",
                110 => "unsupported_extension (110)",
                112 => "unrecognized_name (112)",
                115 => "unknown_psk_identity (115)",
                116 => "certificate_required (116)",
                120 => "no_application_protocol (120)",
                _ => "unrecognized_alert",
            };
            return Ok(TlsProbeResult {
                host: host.to_string(),
                port,
                tls_version: "Handshake Rejected (Alert)".to_string(),
                cipher_suite: "None (Alert Terminated)".to_string(),
                selected_group: format!("Server Alert: {} - {}", level_str, code_str),
                is_post_quantum_safe: false,
                is_hybrid: false,
                rtt_ms,
                trust_anchors_offered: false,
                certificate_chain: Vec::new(),
                certificate_trust_verified: None,
            });
        }

        let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        let mut pos = 5; // Skip record header
        if pos + 4 > buf.len() || buf[pos] != 0x02 { // Handshake Type: ServerHello
            return Ok(TlsProbeResult {
                host: host.to_string(),
                port,
                tls_version: "TLS 1.2 or older".to_string(),
                cipher_suite: "Standard Cipher Suite".to_string(),
                selected_group: "Classical (Legacy Negotiation)".to_string(),
                is_post_quantum_safe: false,
                is_hybrid: false,
                rtt_ms,
                trust_anchors_offered: false,
                certificate_chain: Vec::new(),
                certificate_trust_verified: None,
            });
        }

        let hs_len = ((buf[pos + 1] as usize) << 16)
            | ((buf[pos + 2] as usize) << 8)
            | (buf[pos + 3] as usize);
        let msg_end = (pos + 4)
            .saturating_add(hs_len)
            .min(5usize.saturating_add(record_len))
            .min(buf.len());

        pos += 4; // Skip Handshake Type + 3-byte length
        if pos + 2 > msg_end {
            return Err("Truncated ServerHello version".to_string());
        }
        let legacy_ver = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        pos += 2;
        if pos + 32 > msg_end {
            return Err("Truncated ServerHello random".to_string());
        }
        // RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random
        const HRR_MAGIC: [u8; 32] = [
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
            0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
            0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
            0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
        ];
        let is_hrr = buf[pos..pos + 32] == HRR_MAGIC;
        pos += 32; // Advance past random

        if pos >= msg_end {
            return Err("Truncated ServerHello response".to_string());
        }

        let session_id_len = buf[pos] as usize;
        pos = match pos.checked_add(1 + session_id_len) {
            Some(p) => p,
            None => return Err("Invalid session ID length in ServerHello".to_string()),
        };

        if pos.checked_add(3).map(|p| p > msg_end).unwrap_or(true) {
            return Err("Missing cipher suite in ServerHello".to_string());
        }

        let cs_id = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        pos += 2;
        pos += 1; // Skip compression method

        let cipher_name = match cs_id {
            0x1301 => "TLS_AES_128_GCM_SHA256",
            0x1302 => "TLS_AES_256_GCM_SHA384",
            0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
            0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            _ => "Unknown Cipher Suite",
        };

        let mut tls_ver = match legacy_ver {
            0x0300 => "SSL 3.0",
            0x0301 => "TLS 1.0",
            0x0302 => "TLS 1.1",
            0x0303 => "TLS 1.2",
            _ => "TLS 1.2 or older",
        };
        let mut group_name = "Classical ECDHE";
        let mut is_pqc = false;
        let mut is_hybrid = false;
        let mut trust_anchors_offered = false;

        // Parse extensions strictly within the ServerHello handshake/record boundary
        if pos + 2 <= msg_end {
            let ext_total_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            pos += 2;
            let end = pos.saturating_add(ext_total_len).min(msg_end);

            while pos + 4 <= end {
                let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
                let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
                pos += 4;

                if pos + ext_len > end { break; }
                let ext_data = &buf[pos..pos + ext_len];

                if ext_type == 0xca34 {
                    trust_anchors_offered = true;
                }

                // Extension 0x002b: Supported Versions
                if ext_type == 0x002b && ext_data.len() >= 2 {
                    let ver = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                    match ver {
                        0x0304 => tls_ver = "TLS 1.3",
                        0x0303 => tls_ver = "TLS 1.2",
                        0x0302 => tls_ver = "TLS 1.1",
                        0x0301 => tls_ver = "TLS 1.0",
                        _ => {}
                    }
                }

                // Extension 0x0033: Key Share (RFC 8446 §4.2.8: 2-byte NamedGroup in HRR,
                // or 2-byte NamedGroup + 2-byte key_exchange length + payload in ServerHello)
                let key_share_len_valid = if is_hrr {
                    ext_data.len() == 2
                } else {
                    ext_data.len() >= 4
                        && 4usize
                            .checked_add(u16::from_be_bytes([ext_data[2], ext_data[3]]) as usize)
                            .map(|need| need <= ext_data.len())
                            .unwrap_or(false)
                };
                if ext_type == 0x0033 && key_share_len_valid {
                    let group_id = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                    match group_id {
                        0x11ec => {
                            group_name = "X25519MLKEM768 (IANA Standard FIPS 203 Hybrid)";
                            is_pqc = true;
                            is_hybrid = true;
                        }
                        0x11eb => {
                            group_name = "SECP256R1MLKEM768 (NIST Hybrid PQC)";
                            is_pqc = true;
                            is_hybrid = true;
                        }
                        0x11ed => {
                            group_name = "SECP384R1MLKEM1024 (NIST High-Security Hybrid)";
                            is_pqc = true;
                            is_hybrid = true;
                        }
                        0x11ee => {
                            group_name = "curveSM2MLKEM768 (Hybrid SM2 + ML-KEM)";
                            is_pqc = true;
                            is_hybrid = true;
                        }
                        0x0201 => {
                            group_name = "MLKEM768 (Standalone NIST FIPS 203)";
                            is_pqc = true;
                            is_hybrid = false;
                        }
                        0x0202 => {
                            group_name = "MLKEM1024 (Standalone NIST FIPS 203)";
                            is_pqc = true;
                            is_hybrid = false;
                        }
                        0x0200 => {
                            group_name = "MLKEM512 (Standalone NIST FIPS 203)";
                            is_pqc = true;
                            is_hybrid = false;
                        }
                        0x6399 => {
                            group_name = "X25519Kyber768Draft00 (Draft Hybrid PQC)";
                            is_pqc = true;
                            is_hybrid = true;
                        }
                        0x639a => {
                            group_name = "secp256r1Kyber768Draft00 (Draft Hybrid PQC)";
                            is_pqc = true;
                            is_hybrid = true;
                        }
                        0x001d => {
                            group_name = "X25519 (Classical)";
                        }
                        0x0017 => {
                            group_name = "secp256r1 (Classical P-256)";
                        }
                        0x0018 => {
                            group_name = "secp384r1 (Classical P-384)";
                        }
                        _ => {
                            group_name = "Other Key Exchange Group";
                        }
                    }
                }

                pos += ext_len;
            }
        }

        let tls_version_out = if is_hrr && tls_ver == "TLS 1.3" {
            "TLS 1.3 (HelloRetryRequest)".to_string()
        } else {
            tls_ver.to_string()
        };

        Ok(TlsProbeResult {
            host: host.to_string(),
            port,
            tls_version: tls_version_out,
            cipher_suite: cipher_name.to_string(),
            selected_group: group_name.to_string(),
            is_post_quantum_safe: is_pqc,
            is_hybrid,
            rtt_ms,
            trust_anchors_offered,
            certificate_chain: Vec::new(),
            certificate_trust_verified: None,
        })
    }
}
