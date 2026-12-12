use crate::scanner::orchestrator::{MasterOrchestrator, ComprehensiveFinding};
use crate::scanner::concolic::{ConcolicOrchestrator, ConcolicConfig};
#[cfg(feature = "experimental-models")]
use crate::omega::thermodynamics::ThermodynamicsAnalyzer;
use crate::scanner::telemetry::MetricsRegistry;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use axum::{
    routing::{post, get},
    Router, Json,
    http::{StatusCode, HeaderMap, Method, HeaderName},
    response::IntoResponse,
    middleware,
    extract::{State, Query},
};
use tower_http::cors::{CorsLayer, Any, AllowOrigin};
use axum::http::HeaderValue;
use std::sync::{Arc, Mutex};

// ─── Request/Response Types ───────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct ThermoQuery {
    pub temp: Option<f64>,
    pub gates: Option<usize>,
    pub erased: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct ScanRequest {
    /// Absolute or relative path to the directory to scan.
    pub path: String,
}

#[derive(Debug, Deserialize)]
pub struct SnippetRequest {
    /// Raw source code snippet to pass to the concolic engine.
    pub snippet: String,
}

#[derive(Debug, Deserialize)]
pub struct HottRequest {
    /// Cryptographic algorithm name (e.g., "AES256", "Kyber512", "RSA-2048")
    pub algorithm: String,
}

#[derive(Debug, Deserialize)]
pub struct PatchRequest {
    /// File path to patch
    pub file_path: String,
    /// Raw source code of the file
    pub source: String,
}

#[derive(Debug, Serialize)]
pub struct ThermoResponse {
    pub temperature_kelvin: f64,
    pub min_entropy_cost_joules: f64,
    pub total_dissipation_joules: f64,
    pub total_dissipation_femtojoules: f64,
    pub irreversible_fraction: f64,
    pub vulnerable_to_sca: bool,
}

#[derive(Debug, Serialize)]
pub struct ConcolicResponse {
    pub status: &'static str,
    pub details: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PatchResponse {
    pub changed: bool,
    pub rules_applied: Vec<String>,
    pub unified_diff: String,
    pub patched_source: String,
}

// ─── Shared App State ─────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct AppState {
    /// Optional global admin bearer token for API authentication.
    pub api_token: Option<String>,
    /// Optional per-tenant RBAC bearer tokens (`PQCANARY_TENANT_TOKENS="tenantA:tokA,tenantB:tokB"`).
    pub tenant_tokens: std::collections::HashMap<String, String>,
    /// Shared metrics registry for Prometheus scraping.
    pub metrics: Arc<Mutex<MetricsRegistry>>,
}

fn extract_tenant_from_headers(headers: &HeaderMap) -> String {
    let raw = headers
        .get("x-pqcanary-tenant")
        .and_then(|v| v.to_str().ok());
    crate::scanner::mesh::FleetMeshBus::sanitize_tenant_id(raw)
}

// ─── Request Handlers ─────────────────────────────────────────────────────────

/// Audit a remote website URL for cryptographic and security header compliance.
pub async fn audit_remote_url(target_url: &str) -> Vec<ComprehensiveFinding> {
    let mut findings = Vec::new();

    if let Err(e) = validate_network_target_async(target_url).await {
        return vec![ComprehensiveFinding {
            file_path: target_url.to_string(),
            vulnerability_class: "SSRF Protection Rejected".to_string(),
            description: e,
            severity: "CRITICAL".to_string(),
            line_number: 0,
            remediation: "Provide a public internet domain or set PQCANARY_STRICT_NETWORK=0 for local network audits.".to_string(),
            ..Default::default()
        }];
    }

    // Auto-normalize domain URLs missing scheme (e.g. "vk.ru" -> "https://vk.ru")
    let initial_url = if !target_url.starts_with("http://") && !target_url.starts_with("https://") {
        format!("https://{}", target_url.trim())
    } else {
        target_url.trim().to_string()
    };

    // Check 1: Insecure initial HTTP Protocol
    if initial_url.starts_with("http://") {
        findings.push(ComprehensiveFinding {
            file_path: initial_url.clone(),
            vulnerability_class: "Transport Layer Security".to_string(),
            description: "Target URL uses unencrypted HTTP protocol. All data is transmitted in cleartext.".to_string(),
            severity: "CRITICAL".to_string(),
            line_number: 1,
            remediation: "Enforce HTTPS with TLS 1.3 and migrate to post-quantum hybrid KEM (X25519MLKEM768).".to_string(),
            ..Default::default()
        });
    }

    let start_time = std::time::Instant::now();
    let mut current_url = initial_url.clone();
    let mut final_resp: Option<reqwest::Response> = None;
    let mut fetch_err: Option<String> = None;

    for hop in 0..=5 {
        if let Err(e) = validate_network_target_async(&current_url).await {
            fetch_err = Some(e);
            break;
        }
        let parsed = match reqwest::Url::parse(&current_url) {
            Ok(u) => u,
            Err(e) => {
                fetch_err = Some(format!("Invalid URL '{}': {}", current_url, e));
                break;
            }
        };
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            fetch_err = Some(format!("Unsupported URL scheme '{}'", parsed.scheme()));
            break;
        }
        let Some(raw_host) = parsed.host_str() else {
            fetch_err = Some(format!("Missing host in URL '{}'", current_url));
            break;
        };
        let host = raw_host.trim_start_matches('[').trim_end_matches(']').to_string();
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });

        let addrs = match resolve_validated_addrs(&host, port).await {
            Ok(a) => a,
            Err(e) => {
                fetch_err = Some(e);
                break;
            }
        };

        let client = match reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(12))
            .danger_accept_invalid_certs(false)
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(&host, &addrs)
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                return vec![ComprehensiveFinding {
                    file_path: current_url,
                    vulnerability_class: "Network Error".to_string(),
                    description: format!("Failed to initialize HTTP client: {}", e),
                    severity: "HIGH".to_string(),
                    line_number: 0,
                    remediation: "Check URL validity and network connectivity.".to_string(),
                    ..Default::default()
                }];
            }
        };

        match client.get(&current_url).send().await {
            Ok(resp) => {
                if resp.status().is_redirection() {
                    if hop == 5 {
                        fetch_err = Some("too many redirects".to_string());
                        break;
                    }
                    let Some(loc) = resp.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()) else {
                        final_resp = Some(resp);
                        break;
                    };
                    match parsed.join(loc) {
                        Ok(next_url) => {
                            current_url = next_url.to_string();
                            continue;
                        }
                        Err(e) => {
                            fetch_err = Some(format!("Invalid redirect location '{}': {}", loc, e));
                            break;
                        }
                    }
                } else {
                    final_resp = Some(resp);
                    break;
                }
            }
            Err(e) => {
                fetch_err = Some(e.to_string());
                break;
            }
        }
    }

    let full_url = current_url;
    if full_url != initial_url && full_url.starts_with("http://") {
        findings.push(ComprehensiveFinding {
            file_path: full_url.clone(),
            vulnerability_class: "Transport Layer Security".to_string(),
            description: "Redirected endpoint uses unencrypted HTTP protocol. All data is transmitted in cleartext.".to_string(),
            severity: "CRITICAL".to_string(),
            line_number: 1,
            remediation: "Enforce HTTPS redirects with TLS 1.3 and HSTS.".to_string(),
            ..Default::default()
        });
    }

    if let Some(resp) = final_resp {
        let rtt_ms = start_time.elapsed().as_millis();
        let status = resp.status();
        let headers = resp.headers();

            // Check 2: Missing HSTS
            if !headers.contains_key("strict-transport-security") {
                findings.push(ComprehensiveFinding {
                    file_path: full_url.clone(),
                    vulnerability_class: "TLS Hardening (HSTS)".to_string(),
                    description: format!("HTTP {} from {} lacks Strict-Transport-Security (HSTS) header.", status.as_u16(), full_url),
                    severity: "HIGH".to_string(),
                    line_number: 1,
                    remediation: "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload".to_string(),
            ..Default::default()
        });
            }

            // Check 3: Server & Tech Stack Disclosure
            if let Some(server) = headers.get("server").and_then(|v| v.to_str().ok()) {
                findings.push(ComprehensiveFinding {
                    file_path: full_url.clone(),
                    vulnerability_class: "Information Disclosure (Server)".to_string(),
                    description: format!("Server header leaks software banner: '{}'", server),
                    severity: "LOW".to_string(),
                    line_number: 1,
                    remediation: "Suppress or obfuscate the Server header in web server configuration.".to_string(),
            ..Default::default()
        });
            }

            if let Some(powered_by) = headers.get("x-powered-by").and_then(|v| v.to_str().ok()) {
                findings.push(ComprehensiveFinding {
                    file_path: full_url.clone(),
                    vulnerability_class: "Information Disclosure (X-Powered-By)".to_string(),
                    description: format!("X-Powered-By header leaks technology stack: '{}'", powered_by),
                    severity: "LOW".to_string(),
                    line_number: 1,
                    remediation: "Remove the X-Powered-By header in application framework configuration.".to_string(),
            ..Default::default()
        });
            }

            // Check 4: Missing Content-Security-Policy (CSP)
            if !headers.contains_key("content-security-policy") {
                findings.push(ComprehensiveFinding {
                    file_path: full_url.clone(),
                    vulnerability_class: "Web Defense (CSP)".to_string(),
                    description: format!("Endpoint {} missing Content-Security-Policy (CSP) header.", full_url),
                    severity: "MEDIUM".to_string(),
                    line_number: 1,
                    remediation: "Implement a strict Content-Security-Policy header restricting script and object sources.".to_string(),
            ..Default::default()
        });
            }

            // Check 5: Missing X-Frame-Options (Clickjacking Protection)
            if !headers.contains_key("x-frame-options") {
                findings.push(ComprehensiveFinding {
                    file_path: full_url.clone(),
                    vulnerability_class: "Clickjacking Protection".to_string(),
                    description: "Missing X-Frame-Options header. Page can be embedded in malicious iframes.".to_string(),
                    severity: "LOW".to_string(),
                    line_number: 1,
                    remediation: "Set X-Frame-Options: DENY or SAMEORIGIN.".to_string(),
            ..Default::default()
        });
            }

            // Check 6: Missing X-Content-Type-Options (MIME Sniffing)
            if !headers.contains_key("x-content-type-options") {
                findings.push(ComprehensiveFinding {
                    file_path: full_url.clone(),
                    vulnerability_class: "MIME Sniffing Defense".to_string(),
                    description: "Missing X-Content-Type-Options header. Browsers may misinterpret response content types.".to_string(),
                    severity: "LOW".to_string(),
                    line_number: 1,
                    remediation: "Set X-Content-Type-Options: nosniff.".to_string(),
            ..Default::default()
        });
            }

            // Check 7: Missing Referrer-Policy
            if !headers.contains_key("referrer-policy") {
                findings.push(ComprehensiveFinding {
                    file_path: full_url.clone(),
                    vulnerability_class: "Referrer Privacy Policy".to_string(),
                    description: "Missing Referrer-Policy header. Sensitive URL parameters may leak to third-party domains.".to_string(),
                    severity: "LOW".to_string(),
                    line_number: 1,
                    remediation: "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.".to_string(),
            ..Default::default()
        });
            }

            // Check 8: Missing Permissions-Policy
            if !headers.contains_key("permissions-policy") {
                findings.push(ComprehensiveFinding {
                    file_path: full_url.clone(),
                    vulnerability_class: "Browser API Permissions Policy".to_string(),
                    description: "Missing Permissions-Policy header. Hardware APIs (camera, microphone, geolocation) not explicitly restricted.".to_string(),
                    severity: "LOW".to_string(),
                    line_number: 1,
                    remediation: "Set Permissions-Policy: camera=(), microphone=(), geolocation=().".to_string(),
            ..Default::default()
        });
            }

            // Check 9: Cross-Origin Isolation Headers (COOP / COEP)
            if !headers.contains_key("cross-origin-opener-policy") {
                findings.push(ComprehensiveFinding {
                    file_path: full_url.clone(),
                    vulnerability_class: "Cross-Origin Isolation (COOP)".to_string(),
                    description: "Missing Cross-Origin-Opener-Policy (COOP) header.".to_string(),
                    severity: "LOW".to_string(),
                    line_number: 1,
                    remediation: "Set Cross-Origin-Opener-Policy: same-origin.".to_string(),
            ..Default::default()
        });
            }

            // Check 10: Real Post-Quantum TLS 1.3 Key Exchange Probe
            let is_https = full_url.starts_with("https://");
            if is_https {
                let (host, port) = crate::scanner::network_tls::NetworkTlsProbe::parse_target(&full_url);
                let host_port_display = if host.contains(':') && !host.starts_with('[') {
                    format!("[{}]:{}", host, port)
                } else {
                    format!("{}:{}", host, port)
                };
                match crate::scanner::network_tls::NetworkTlsProbe::probe_endpoint(&host, port).await {
                    Ok(tls_res) => {
                        let is_hrr = tls_res.tls_version.contains("HelloRetryRequest");
                        if tls_res.is_hybrid && tls_res.is_post_quantum_safe {
                            findings.push(ComprehensiveFinding {
                                file_path: host_port_display.clone(),
                                vulnerability_class: if is_hrr {
                                    "Post-Quantum Hybrid TLS Requested (HelloRetryRequest)".to_string()
                                } else {
                                    "Post-Quantum Hybrid TLS Active".to_string()
                                },
                                description: format!(
                                    "Live endpoint {} {} hybrid key exchange '{}' (cipher: {}, version: {}) in {} ms.",
                                    host_port_display,
                                    if is_hrr { "requested via HelloRetryRequest" } else { "negotiated" },
                                    tls_res.selected_group,
                                    tls_res.cipher_suite,
                                    tls_res.tls_version,
                                    tls_res.rtt_ms
                                ),
                                severity: "INFO".to_string(),
                                line_number: 1,
                                remediation: "Maintain NIST FIPS 203 ML-KEM hybrid key exchange (X25519MLKEM768) and phase out draft Kyber codepoints if still active.".to_string(),
                                rule_id: Some(if is_hrr { "PQC-NET-TLS-HRR" } else { "PQC-NET-TLS-HYBRID" }.to_string()),
                                quantum_risk: Some("HYBRID".to_string()),
                                confidence: Some("HIGH".to_string()),
                                ..Default::default()
                            });
                        } else if tls_res.is_post_quantum_safe {
                            findings.push(ComprehensiveFinding {
                                file_path: host_port_display.clone(),
                                vulnerability_class: if is_hrr {
                                    "Post-Quantum TLS 1.3 Requested (HelloRetryRequest)".to_string()
                                } else {
                                    "Post-Quantum TLS 1.3 Active".to_string()
                                },
                                description: format!(
                                    "Live endpoint {} {} Post-Quantum key exchange '{}' (cipher: {}, version: {}) in {} ms. Immune to Store-Now-Decrypt-Later harvesting.",
                                    host_port_display,
                                    if is_hrr { "requested via HelloRetryRequest" } else { "successfully negotiated" },
                                    tls_res.selected_group,
                                    tls_res.cipher_suite,
                                    tls_res.tls_version,
                                    tls_res.rtt_ms
                                ),
                                severity: "INFO".to_string(),
                                line_number: 1,
                                remediation: "Maintain Post-Quantum TLS 1.3 key exchange according to NIST FIPS 203.".to_string(),
                                rule_id: Some(if is_hrr { "PQC-NET-TLS-HRR" } else { "PQC-NET-TLS-SAFE" }.to_string()),
                                quantum_risk: Some("SAFE".to_string()),
                                confidence: Some("HIGH".to_string()),
                                ..Default::default()
                            });
                        } else if !tls_res.selected_group.is_empty() {
                            findings.push(ComprehensiveFinding {
                                file_path: host_port_display.clone(),
                                vulnerability_class: "Post-Quantum TLS Migration Needed".to_string(),
                                description: format!(
                                    "Live endpoint {} negotiated classical key exchange '{}' (cipher: {}, protocol: {}) despite client offering ML-KEM-768. Vulnerable to Store-Now-Decrypt-Later (SNDL) quantum harvesting.",
                                    host_port_display, tls_res.selected_group, tls_res.cipher_suite, tls_res.tls_version
                                ),
                                severity: "MEDIUM".to_string(),
                                line_number: 1,
                                remediation: "Enable X25519MLKEM768 (0x11ec) or X25519Kyber768 (0x6399) hybrid key exchange in web server / CDN.".to_string(),
                                rule_id: Some("PQC-NET-TLS-CLASSICAL".to_string()),
                                quantum_risk: Some("VULNERABLE".to_string()),
                                confidence: Some("HIGH".to_string()),
                                ..Default::default()
                            });
                        } else {
                            findings.push(ComprehensiveFinding {
                                file_path: host_port_display.clone(),
                                vulnerability_class: "TLS Configuration Audit".to_string(),
                                description: format!(
                                    "Live endpoint {} negotiated {} with cipher {}. Post-quantum hybrid key exchange not detected.",
                                    host_port_display, tls_res.tls_version, tls_res.cipher_suite
                                ),
                                severity: "MEDIUM".to_string(),
                                line_number: 1,
                                remediation: "Upgrade to TLS 1.3 with NIST FIPS 203 ML-KEM hybrid key exchange.".to_string(),
                                rule_id: Some("PQC-NET-TLS-LEGACY".to_string()),
                                quantum_risk: Some("VULNERABLE".to_string()),
                                confidence: Some("HIGH".to_string()),
                                ..Default::default()
                            });
                        }

                        // Include live X.509 certificate chain findings (trust, expiration, weak signature, classical auth)
                        for cert_finding in crate::scanner::network_tls::NetworkTlsProbe::to_findings(&tls_res) {
                            if cert_finding
                                .rule_id
                                .as_deref()
                                .is_some_and(|id| id.starts_with("PQC-TLS-CERT-"))
                            {
                                findings.push(cert_finding);
                            }
                        }
                    }
                    Err(err) => {
                        findings.push(ComprehensiveFinding {
                            file_path: full_url.clone(),
                            vulnerability_class: "TLS PQC Handshake Probe Error".to_string(),
                            description: format!(
                                "HTTPS connection succeeded ({} ms), but active PQC ServerHello probe failed to verify negotiated group: {}. Key exchange remains unverified.",
                                rtt_ms, err
                            ),
                            severity: "HIGH".to_string(),
                            line_number: 1,
                            remediation: "Verify TLS 1.3 handshake reachability and configure reverse proxy / CDN to negotiate X25519MLKEM768.".to_string(),
                            rule_id: Some("PQC-NET-TLS-UNKNOWN".to_string()),
                            quantum_risk: Some("UNKNOWN".to_string()),
                            confidence: Some("LOW".to_string()),
                            ..Default::default()
                        });
                    }
                }
            }

            // Check 11: Measured Optical Fiber RTT Bound Diagnostic
            let clean_domain = full_url.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/');
            let fiber_speed_km_s = 299792.458 / 1.4682;
            let fiber_dist_km = math_round((((rtt_ms as f64 / 2.0) / 1000.0) * fiber_speed_km_s).min(20000.0));

            findings.push(ComprehensiveFinding {
                file_path: full_url.clone(),
                vulnerability_class: "Relativistic Optical-Fiber RTT Telemetry".to_string(),
                description: format!(
                    "Measured HTTPS/TLS RTT telemetry for {}: {} ms (max physical one-way optical fiber propagation bound at c / 1.4682 = {} km/s is ~{} km).",
                    clean_domain, rtt_ms, math_round(fiber_speed_km_s), fiber_dist_km
                ),
                severity: "INFO".to_string(),
                line_number: 1,
                remediation: "Informational RTT propagation telemetry from local vantage point.".to_string(),
                rule_id: Some("PQC-NET-RTT-TELEMETRY".to_string()),
                quantum_risk: Some("NONE".to_string()),
                confidence: Some("HIGH".to_string()),
                ..Default::default()
            });
        } else if let Some(err_str) = fetch_err {
            let (v_class, desc, remed) = if err_str.contains("handshake") || err_str.contains("EOF") || err_str.contains("ssl") {
                (
                    "TLS Handshake Protocol Mismatch".to_string(),
                    format!("Remote host rejected TLS handshake: {}. Endpoint may require SNI hostname or specific TLS 1.3 cipher suites.", err_str),
                    "Verify TLS configuration and ensure the server supports standard TLS 1.2/1.3 cipher suites.".to_string()
                )
            } else {
                (
                    "Remote Audit Failure".to_string(),
                    format!("Could not complete remote TLS/HTTP audit for {}: {}", full_url, err_str),
                    "Ensure the remote endpoint is accessible over the internet.".to_string()
                )
            };
            findings.push(ComprehensiveFinding {
                file_path: full_url.clone(),
                vulnerability_class: v_class,
                description: desc,
                severity: "HIGH".to_string(),
                line_number: 0,
                remediation: remed,
                ..Default::default()
            });
        }

    findings
}

fn math_round(val: f64) -> u64 {
    if val < 0.0 { 0 } else { val.round() as u64 }
}


/// Helper to unpack IPv4-mapped (`::ffff:a.b.c.d`), SIIT IPv4-translated (`::ffff:0:a.b.c.d`),
/// and deprecated IPv4-compatible (`::a.b.c.d`) IPv6 addresses into native IPv4 so SSRF filters apply uniformly.
pub fn unpack_ipv4_mapped(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                std::net::IpAddr::V4(v4)
            } else if !v6.is_loopback() && !v6.is_unspecified() {
                let segs = v6.segments();
                let is_v4_compat = segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0;
                let is_siit_v4 = segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0xffff && segs[5] == 0;
                if is_v4_compat || is_siit_v4 {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                        (segs[6] >> 8) as u8,
                        (segs[6] & 0xFF) as u8,
                        (segs[7] >> 8) as u8,
                        (segs[7] & 0xFF) as u8,
                    ))
                } else {
                    std::net::IpAddr::V6(v6)
                }
            } else {
                std::net::IpAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

fn parse_flexible_part(p: &str) -> Option<u64> {
    if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if p.len() > 1 && p.starts_with('0') && p.chars().all(|c| c.is_digit(8)) {
        u64::from_str_radix(p, 8).ok()
    } else {
        p.parse::<u64>().ok()
    }
}

/// Parse flexible IPv4 notations according to POSIX inet_aton rules:
/// 4-part (a.b.c.d), 3-part (a.b.c), 2-part (a.b), and 1-part (a) with decimal, octal (0...), and hex (0x...).
pub fn parse_flexible_ipv4(s: &str) -> Option<std::net::Ipv4Addr> {
    let parts: Vec<&str> = s.split('.').collect();
    match parts.len() {
        4 => {
            let p0 = parse_flexible_part(parts[0])?;
            let p1 = parse_flexible_part(parts[1])?;
            let p2 = parse_flexible_part(parts[2])?;
            let p3 = parse_flexible_part(parts[3])?;
            if p0 > 255 || p1 > 255 || p2 > 255 || p3 > 255 { return None; }
            Some(std::net::Ipv4Addr::new(p0 as u8, p1 as u8, p2 as u8, p3 as u8))
        }
        3 => {
            let p0 = parse_flexible_part(parts[0])?;
            let p1 = parse_flexible_part(parts[1])?;
            let p2 = parse_flexible_part(parts[2])?;
            if p0 > 255 || p1 > 255 || p2 > 0xFFFF { return None; }
            Some(std::net::Ipv4Addr::new(p0 as u8, p1 as u8, (p2 >> 8) as u8, p2 as u8))
        }
        2 => {
            let p0 = parse_flexible_part(parts[0])?;
            let p1 = parse_flexible_part(parts[1])?;
            if p0 > 255 || p1 > 0xFF_FFFF { return None; }
            Some(std::net::Ipv4Addr::new(p0 as u8, (p1 >> 16) as u8, (p1 >> 8) as u8, p1 as u8))
        }
        1 => {
            let p0 = parse_flexible_part(parts[0])?;
            if p0 > 0xFFFF_FFFF { return None; }
            Some(std::net::Ipv4Addr::from(p0 as u32))
        }
        _ => None,
    }
}

/// Helper to detect if an IP address is private, loopback, link-local, tunneling, reserved, or cloud metadata.
pub fn is_restricted_ip(ip: std::net::IpAddr) -> bool {
    let effective_ip = unpack_ipv4_mapped(ip);
    match effective_ip {
        std::net::IpAddr::V4(ipv4) => {
            let oct = ipv4.octets();
            // Loopback (127.0.0.0/8)
            ipv4.is_loopback()
            // Private (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
            || ipv4.is_private()
            // Link-local / AWS & GCP cloud metadata (169.254.0.0/16)
            || ipv4.is_link_local()
            // "This network" (RFC 1122: 0.0.0.0/8), Broadcast, Unspecified, Multicast (224.0.0.0/4)
            || oct[0] == 0
            || ipv4.is_broadcast()
            || ipv4.is_unspecified()
            || ipv4.is_multicast()
            // Shared address space / CGNAT & Alibaba IMDS (RFC 6598: 100.64.0.0/10, 100.100.100.200)
            || (oct[0] == 100 && (oct[1] & 0xc0) == 64)
            // IETF Protocol Assignments (RFC 6890: 192.0.0.0/24)
            || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
            // Benchmarking (RFC 2544: 198.18.0.0/15)
            || (oct[0] == 198 && (oct[1] & 0xfe) == 18)
            // Documentation (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
            || (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)
            || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
            || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113)
            // Reserved for future use (RFC 1112: 240.0.0.0/4)
            || oct[0] >= 240
        }
        std::net::IpAddr::V6(ipv6) => {
            let segs = ipv6.segments();
            ipv6.is_loopback()
            || ipv6.is_unspecified()
            || ipv6.is_multicast()
            // Unique local (fc00::/7)
            || ((segs[0] & 0xfe00) == 0xfc00)
            // Link-local unicast (fe80::/10) & deprecated site-local (fec0::/10)
            || ((segs[0] & 0xffc0) == 0xfe80)
            || ((segs[0] & 0xffc0) == 0xfec0)
            // 6to4 tunneling (RFC 3056: 2002::/16) — can encapsulate private IPv4
            || segs[0] == 0x2002
            // Teredo tunneling (RFC 4380: 2001::/32)
            || (segs[0] == 0x2001 && segs[1] == 0x0000)
            // Documentation (RFC 3849: 2001:db8::/32)
            || (segs[0] == 0x2001 && segs[1] == 0x0db8)
            // NAT64 well-known prefix (RFC 6052: 64:ff9b::/96)
            || (segs[0] == 0x0064 && segs[1] == 0xff9b)
            // Discard-only address block (RFC 6666: 100::/64)
            || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
        }
    }
}

/// Validates literal/syntax SSRF rules synchronously without performing DNS lookups.
pub fn validate_network_target_syntax(target: &str) -> Result<(String, Option<std::net::IpAddr>, bool), String> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.contains('\\') || trimmed.contains('\0') {
        return Err("Request rejected: Target contains empty host, backslash, or NUL byte (SSRF defense).".to_string());
    }
    let lower = trimmed.to_lowercase();
    // Always block cloud metadata endpoints (IPv4, IPv6 AWS IMDS, Google, Alibaba)
    if lower.contains("169.254.169.254")
        || lower.contains("metadata.google.internal")
        || lower.contains("100.100.100.200")
        || lower.contains("fd00:ec2::254")
    {
        return Err("Request rejected: Access to cloud instance metadata service is prohibited (SSRF defense).".to_string());
    }

    let (host, _) = crate::scanner::network_tls::NetworkTlsProbe::parse_target(trimmed);
    if host.is_empty() {
        return Err("Request rejected: Could not parse a non-empty hostname from target.".to_string());
    }

    // Parse direct IP or decimal/hex/octal integer encoded IP representations (strip trailing FQDN dot)
    let host_no_dot = host.trim_end_matches('.');
    let parsed_ip = host_no_dot.parse::<std::net::IpAddr>().ok().map(unpack_ipv4_mapped).or_else(|| {
        parse_flexible_ipv4(host_no_dot).map(std::net::IpAddr::V4)
    });

    // Unconditionally block link-local addresses and cloud metadata IPv6 literals regardless of strict mode
    if let Some(ip) = parsed_ip {
        let aws_imds_v6 = std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
        let is_link_local = match ip {
            std::net::IpAddr::V4(v4) => v4.is_link_local(),
            std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80 || v6 == aws_imds_v6,
        };
        if is_link_local {
            return Err("Request rejected: Access to link-local cloud metadata service is prohibited (SSRF defense).".to_string());
        }
    }

    // Strict SSRF protection is enabled by default; set PQCANARY_STRICT_NETWORK=0 only for trusted LAN/lab audits
    let strict_mode = std::env::var("PQCANARY_STRICT_NETWORK")
        .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
        .unwrap_or(true);

    let host_norm = host.to_ascii_lowercase();
    let host_trimmed = host_norm.trim_end_matches('.');
    if strict_mode {
        if let Some(ip) = parsed_ip {
            if is_restricted_ip(ip) {
                return Err(format!("Request rejected: Probing restricted IP address '{}' is prohibited in strict network mode (SSRF defense).", ip));
            }
        } else if host_trimmed == "localhost"
            || host_trimmed.ends_with(".localhost")
            || host_trimmed.ends_with(".local")
            || host_trimmed.ends_with(".internal")
        {
            return Err(format!("Request rejected: Probing internal host '{}' is prohibited in strict network mode.", host));
        }
    }

    if let Some(ip) = parsed_ip {
        check_ip_allowed(ip, &host, strict_mode)?;
    }

    Ok((host, parsed_ip, strict_mode))
}

/// Validates whether a remote network target (URL, host, or IP) is safe to probe.
/// In strict network mode (or by default for cloud metadata), blocks SSRF attempts.
pub fn validate_network_target(target: &str) -> Result<(), String> {
    let (host, parsed_ip, strict_mode) = validate_network_target_syntax(target)?;

    if parsed_ip.is_none() {
        use std::net::ToSocketAddrs;
        if let Ok(addrs) = (host.as_str(), 80).to_socket_addrs() {
            for sa in addrs {
                check_ip_allowed(sa.ip(), &host, strict_mode)?;
            }
        }
    }

    Ok(())
}

/// Async SSRF validation without blocking Tokio worker threads during DNS lookup.
pub async fn validate_network_target_async(target: &str) -> Result<(), String> {
    let (host, parsed_ip, strict_mode) = validate_network_target_syntax(target)?;

    if parsed_ip.is_none() {
        if let Ok(addrs) = tokio::net::lookup_host((host.as_str(), 80)).await {
            for sa in addrs {
                check_ip_allowed(sa.ip(), &host, strict_mode)?;
            }
        }
    }

    Ok(())
}

fn check_ip_allowed(raw_ip: std::net::IpAddr, host: &str, strict_mode: bool) -> Result<std::net::IpAddr, String> {
    let ip = unpack_ipv4_mapped(raw_ip);
    let aws_imds_v6 = std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
    let alibaba_imds_v4 = std::net::Ipv4Addr::new(100, 100, 100, 200);
    let is_cloud_imds = match ip {
        std::net::IpAddr::V4(v4) => v4.is_link_local() || v4 == alibaba_imds_v4,
        std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80 || v6 == aws_imds_v6,
    };
    if is_cloud_imds {
        return Err(format!("Request rejected: Target '{}' resolves to cloud metadata/link-local address '{}' (SSRF defense).", host, ip));
    }
    if strict_mode && is_restricted_ip(ip) {
        return Err(format!("Request rejected: Target '{}' resolves to restricted IP '{}' in strict network mode (SSRF defense).", host, ip));
    }
    Ok(ip)
}

/// Async SSRF-safe DNS resolution returning pinned, validated `SocketAddr` targets.
/// Prevents blocking Tokio worker threads and eliminates DNS-rebinding TOCTOU by connecting
/// directly to the returned `SocketAddr` slice.
pub async fn resolve_validated_addrs(host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>, String> {
    let (parsed_host, parsed_ip, strict_mode) = validate_network_target_syntax(host)?;

    if let Some(ip) = parsed_ip {
        let checked = check_ip_allowed(ip, &parsed_host, strict_mode)?;
        return Ok(vec![std::net::SocketAddr::new(checked, port)]);
    }

    let resolved: Vec<std::net::SocketAddr> = tokio::net::lookup_host((parsed_host.as_str(), port))
        .await
        .map_err(|e| format!("DNS resolution failed for '{}': {}", parsed_host, e))?
        .collect();

    if resolved.is_empty() {
        return Err(format!("DNS resolution returned no addresses for '{}'", parsed_host));
    }

    let mut validated = Vec::with_capacity(resolved.len());
    for sa in resolved {
        let checked_ip = check_ip_allowed(sa.ip(), &parsed_host, strict_mode)?;
        validated.push(std::net::SocketAddr::new(checked_ip, port));
    }

    Ok(validated)
}

/// Validate that a local filesystem path is safe to scan (prevents path traversal).
/// Returns the canonicalized path string, or an error message.
pub fn validate_local_path(raw: &str) -> Result<String, Box<ComprehensiveFinding>> {
    use std::path::Path;
    let trimmed = raw.trim();

    // Reject empty path
    if trimmed.is_empty() {
        return Err(Box::new(ComprehensiveFinding {
            file_path: raw.to_string(),
            vulnerability_class: "Invalid Path Rejected".to_string(),
            description: "Scan path cannot be empty. Request rejected.".to_string(),
            severity: "CRITICAL".to_string(),
            line_number: 0,
            remediation: "Provide a valid non-empty filesystem path.".to_string(),
            ..Default::default()
        }));
    }

    // Reject clearly dangerous traversal sequences or invalid control characters
    if raw.contains("..") || raw.contains('*') || raw.contains('\0') || raw.chars().any(|c| c.is_control()) {
        return Err(Box::new(ComprehensiveFinding {
            file_path: raw.to_string(),
            vulnerability_class: "Path Traversal Rejected".to_string(),
            description: "Scan path contains directory traversal sequences or invalid control characters. Request rejected.".to_string(),
            severity: "CRITICAL".to_string(),
            line_number: 0,
            remediation: "Provide an absolute or relative path without '..' components.".to_string(),
            ..Default::default()
        }));
    }

    // Reject direct Windows device namespaces
    if trimmed.starts_with(r"\\.\") || trimmed.starts_with(r"//./") || trimmed.starts_with(r"\??\") {
        return Err(Box::new(ComprehensiveFinding {
            file_path: raw.to_string(),
            vulnerability_class: "Device Namespace Rejected".to_string(),
            description: "Access to Windows device namespaces is prohibited.".to_string(),
            severity: "CRITICAL".to_string(),
            line_number: 0,
            remediation: "Provide a regular filesystem directory path.".to_string(),
            ..Default::default()
        }));
    }

    // Reject DOS reserved device names on Windows
    #[cfg(windows)]
    {
        let file_stem = Path::new(trimmed)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        const DOS_DEVICES: &[&str] = &[
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        ];
        if DOS_DEVICES.contains(&file_stem.as_str()) {
            return Err(Box::new(ComprehensiveFinding {
                file_path: raw.to_string(),
                vulnerability_class: "Reserved Device Name Rejected".to_string(),
                description: format!("Access to DOS/Windows device name '{}' is prohibited.", file_stem),
                severity: "CRITICAL".to_string(),
                line_number: 0,
                remediation: "Specify a standard non-device path.".to_string(),
                ..Default::default()
            }));
        }
    }

    // Reject NTFS Alternate Data Stream descriptors
    let colon_count = trimmed.chars().filter(|&c| c == ':').count();
    let has_stream = if cfg!(windows) {
        if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
            colon_count > 1
        } else {
            colon_count > 0
        }
    } else {
        colon_count > 0
    };

    if has_stream {
        return Err(Box::new(ComprehensiveFinding {
            file_path: raw.to_string(),
            vulnerability_class: "Stream Syntax Rejected".to_string(),
            description: "Access to NTFS Alternate Data Streams or colon syntax is prohibited.".to_string(),
            severity: "CRITICAL".to_string(),
            line_number: 0,
            remediation: "Provide a regular filesystem path without stream descriptors.".to_string(),
            ..Default::default()
        }));
    }

    // Attempt canonical resolution (including nearest existing ancestor for non-existent paths to prevent symlink escapes)
    let strip_win_prefix = |p: &Path| -> String {
        let s = p.to_string_lossy().to_string();
        s.strip_prefix(r"\\?\").map(|x| x.to_string()).unwrap_or(s)
    };
    let canonical = match std::fs::canonicalize(Path::new(trimmed)) {
        Ok(canon) => strip_win_prefix(&canon),
        Err(_) => {
            let abs = if Path::new(trimmed).is_absolute() {
                Path::new(trimmed).to_path_buf()
            } else {
                std::env::current_dir().unwrap_or_default().join(trimmed)
            };
            let lex = normalize_lexical_path(&abs);
            let mut ancestor = lex.as_path();
            let mut suffix = Vec::new();
            let mut resolved = None;
            while let Some(parent) = ancestor.parent() {
                if let Ok(canon_anc) = std::fs::canonicalize(ancestor) {
                    let mut out = std::path::PathBuf::from(strip_win_prefix(&canon_anc));
                    for part in suffix.iter().rev() {
                        out.push(part);
                    }
                    resolved = Some(out.to_string_lossy().to_string());
                    break;
                }
                if let Some(name) = ancestor.file_name() {
                    suffix.push(name.to_os_string());
                }
                ancestor = parent;
            }
            resolved.unwrap_or_else(|| lex.to_string_lossy().to_string())
        }
    };

    // If PQCANARY_SCAN_ROOT is configured, enforce boundary containment
    if let Ok(root_var) = std::env::var("PQCANARY_SCAN_ROOT") {
        let root_trimmed = root_var.trim();
        if !root_trimmed.is_empty() {
            let canon_root = match std::fs::canonicalize(Path::new(root_trimmed)) {
                Ok(c) => {
                    let s = c.to_string_lossy().to_string();
                    if let Some(stripped) = s.strip_prefix(r"\\?\") {
                        stripped.to_string()
                    } else {
                        s
                    }
                }
                Err(_) => root_trimmed.to_string(),
            };

            let norm_canon = if cfg!(windows) {
                canonical.replace('\\', "/").to_ascii_lowercase()
            } else {
                canonical.replace('\\', "/")
            };
            let norm_root = if cfg!(windows) {
                canon_root.replace('\\', "/").to_ascii_lowercase()
            } else {
                canon_root.replace('\\', "/")
            };
            let norm_root_slash = if norm_root.ends_with('/') {
                norm_root.clone()
            } else {
                format!("{}/", norm_root)
            };

            if !norm_canon.starts_with(&norm_root_slash) && norm_canon != norm_root {
                return Err(Box::new(ComprehensiveFinding {
                    file_path: raw.to_string(),
                    vulnerability_class: "Scan Root Boundary Violation".to_string(),
                    description: format!("Target path is outside the allowed PQCANARY_SCAN_ROOT ('{}').", root_trimmed),
                    severity: "CRITICAL".to_string(),
                    line_number: 0,
                    remediation: "Constrain scan operations to the permitted root repository directory.".to_string(),
                    ..Default::default()
                }));
            }
        }
    }

    Ok(canonical)
}

fn normalize_lexical_path(path: &std::path::Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut out = std::path::PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !path.has_root() {
                    out.push(comp.as_os_str());
                }
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

/// Validates that a local path exists on disk in addition to passing `validate_local_path`.
pub fn validate_existing_local_path(raw: &str) -> Result<String, Box<ComprehensiveFinding>> {
    let safe = validate_local_path(raw)?;
    if !std::path::Path::new(&safe).exists() {
        return Err(Box::new(ComprehensiveFinding {
            file_path: raw.to_string(),
            vulnerability_class: "Target Path Not Found".to_string(),
            description: format!("Target local path '{}' does not exist on disk.", raw),
            severity: "HIGH".to_string(),
            line_number: 0,
            remediation: "Verify the file or directory path exists before running the audit.".to_string(),
            ..Default::default()
        }));
    }
    Ok(safe)
}

/// Heuristic to determine if a string is a remote web URL or naked domain,
/// preventing non-existent local file paths (e.g. `foo.rs`, `main.py`) from triggering outbound network probes.
pub fn is_likely_web_url_or_domain(target: &str) -> bool {
    let t = target.trim();
    if t.starts_with("http://") || t.starts_with("https://") {
        return true;
    }
    // Paths containing slashes or backslashes are filesystem paths, not naked domains
    if t.contains('/') || t.contains('\\') {
        return false;
    }
    // Existing paths inside the validated workspace root are local filesystem targets
    if let Ok(safe) = validate_local_path(t) {
        if std::path::Path::new(&safe).exists() {
            return false;
        }
    }
    // Check dot and extension
    if let Some((_, ext)) = t.rsplit_once('.') {
        let ext_lower = ext.to_ascii_lowercase();
        const CODE_EXTS: &[&str] = &[
            "rs", "ts", "js", "jsx", "tsx", "py", "go", "c", "cpp", "h", "hpp", "java", "kt",
            "rb", "cs", "php", "swift", "m", "scala", "sh", "bash", "zsh", "bat", "ps1",
            "json", "toml", "yaml", "yml", "xml", "html", "css", "scss", "sass", "md", "txt",
            "lock", "wasm", "sql", "proto", "graphql", "dockerfile", "env", "cfg", "ini", "conf",
            "log", "csv", "tsv", "svg", "png", "jpg", "jpeg", "gif", "ico", "bin", "exe", "dll",
            "so", "dylib", "tar", "gz", "zip", "7z", "rar",
        ];
        if CODE_EXTS.contains(&ext_lower.as_str()) {
            return false;
        }
        if ext.len() >= 2 && ext.len() <= 24 && ext.chars().all(|c| c.is_ascii_alphabetic()) {
            return t.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
        }
    }
    false
}

struct ApiTempDirGuard(std::path::PathBuf);

impl Drop for ApiTempDirGuard {
    fn drop(&mut self) {
        crate::scanner::git_cloner::GitRepositoryFetcher::cleanup_temp_dir(&self.0);
    }
}

async fn execute_target_scan_async(
    target: &str,
    git_err_label: Option<&str>,
) -> Result<(Vec<ComprehensiveFinding>, Option<String>), String> {
    if crate::scanner::git_cloner::GitRepositoryFetcher::is_git_repository_url(target) {
        let fetcher = crate::scanner::git_cloner::GitRepositoryFetcher::new();
        match fetcher.fetch_repository(target).await {
            Ok(temp_dir) => {
                let guard = ApiTempDirGuard(temp_dir.clone());
                let temp_str = temp_dir.to_string_lossy().to_string();
                let temp_prefix = temp_dir.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let _keep = guard;
                    let orchestrator = MasterOrchestrator::new(&temp_str);
                    let mut raw_findings = orchestrator.execute_full_scan();
                    for f in &mut raw_findings {
                        if let Ok(rel) = std::path::Path::new(&f.file_path).strip_prefix(&temp_prefix) {
                            f.file_path = rel.to_string_lossy().to_string();
                        }
                    }
                    raw_findings
                })
                .await
                .map_err(|e| format!("Scan worker join error: {}", e))?;
                Ok((res, None))
            }
            Err(e) => {
                if let Some(prefix) = git_err_label {
                    Ok((
                        vec![ComprehensiveFinding {
                            file_path: target.to_string(),
                            vulnerability_class: "Repository Fetch Failure".to_string(),
                            description: format!("{}: {}", prefix, e),
                            severity: "HIGH".to_string(),
                            line_number: 0,
                            remediation: "Ensure the repository URL is public and accessible.".to_string(),
                            ..Default::default()
                        }],
                        None,
                    ))
                } else {
                    Err(format!("Git fetch error: {}", e))
                }
            }
        }
    } else if is_likely_web_url_or_domain(target) {
        Ok((audit_remote_url(target).await, None))
    } else {
        match validate_existing_local_path(target) {
            Ok(safe_path) => {
                let sp = safe_path.clone();
                let findings = tokio::task::spawn_blocking(move || {
                    MasterOrchestrator::new(&sp).execute_full_scan()
                })
                .await
                .map_err(|e| format!("Scan worker join error: {}", e))?;
                Ok((findings, Some(safe_path)))
            }
            Err(e) => Ok((vec![*e], None)),
        }
    }
}

/// POST /scan — Run the full MasterOrchestrator scan on a directory, Git repo, or public website URL.
async fn handle_scan(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ScanRequest>,
) -> Json<Vec<ComprehensiveFinding>> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }

    let target = req.path.trim();
    let findings = match execute_target_scan_async(target, Some("Failed to fetch remote Git repository")).await {
        Ok((f, _)) => f,
        Err(e) => vec![ComprehensiveFinding::new(target, "Scan Execution Failure", e, "HIGH", 0, "Check target input")],
    };

    if let Ok(mut m) = state.metrics.lock() {
        for f in &findings { m.record_finding(&f.severity); }
    }
    Json(findings)
}

#[derive(Debug, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Deserialize)]
pub struct BatchScanRequest {
    pub files: Vec<FileEntry>,
}

/// POST /scan/files — Batch scan in-memory file entries (for hosted web mode directory picker).
async fn handle_scan_files(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BatchScanRequest>,
) -> Json<Vec<ComprehensiveFinding>> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }

    if req.files.len() > 10_000 {
        return Json(vec![ComprehensiveFinding {
            file_path: "batch_scan".to_string(),
            vulnerability_class: "Batch Limit Exceeded".to_string(),
            description: "Batch request contains more than 10,000 files. Request rejected to prevent resource exhaustion.".to_string(),
            severity: "HIGH".to_string(),
            line_number: 0,
            remediation: "Divide batch scan requests into batches under 10,000 files.".to_string(),
            ..Default::default()
        }]);
    }

    let findings = tokio::task::spawn_blocking(move || {
        let ast_engine = crate::scanner::tree_sitter::CoreAstEngine::new();

        let paths: Vec<std::path::PathBuf> = req.files.iter().map(|f| std::path::PathBuf::from(&f.path)).collect();
        let mut file_tuples: Vec<(&std::path::Path, &str)> = Vec::new();

        for (i, f) in req.files.iter().enumerate() {
            if f.content.len() > 20 * 1024 * 1024 {
                continue;
            }
            file_tuples.push((&paths[i], &f.content));
        }

        let raw_findings = ast_engine.scan_monorepo(file_tuples);
        let mut findings: Vec<ComprehensiveFinding> = Vec::new();

        for rf in raw_findings {
            findings.push(ComprehensiveFinding {
                file_path: rf.file_path,
                vulnerability_class: rf.category,
                description: rf.description,
                severity: rf.severity,
                line_number: rf.line_number,
                remediation: rf.remediation,
                rule_id: Some(rf.rule_id),
                quantum_risk: Some(rf.quantum_risk),
                confidence: Some(rf.confidence),
                snippet: Some(rf.snippet),
                column_number: Some(rf.column_number),
                fingerprint: Some(rf.fingerprint),
            });
        }

        for f in &req.files {
            if f.content.len() > 20 * 1024 * 1024 {
                continue;
            }
            let p = std::path::Path::new(&f.path);
            let dep_findings = crate::scanner::dependency_scanner::DependencyScanner::scan_manifest(p, &f.content);
            findings.extend(dep_findings);

            let cert_findings = crate::scanner::certificate_scanner::CertificateScanner::scan_certificate_file(p, &f.content, None);
            findings.extend(cert_findings);

            let ks_report = crate::scanner::keystore_scanner::KeystoreScanner::scan_text_keystore(p, &f.content);
            findings.extend(ks_report.findings);
        }

        // Cross-file 8-language interprocedural dataflow analysis (bounded to 2,000 files / 20 MiB total)
        let mut df_pairs: Vec<(String, String)> = Vec::new();
        let mut df_total_bytes: usize = 0;
        for f in &req.files {
            if df_pairs.len() >= 2000 {
                break;
            }
            if f.content.len() > 2 * 1024 * 1024 || df_total_bytes + f.content.len() > 20 * 1024 * 1024 {
                continue;
            }
            df_total_bytes += f.content.len();
            df_pairs.push((f.path.clone(), f.content.clone()));
        }
        if !df_pairs.is_empty() {
            let df_report = crate::scanner::dataflow_engine::InterproceduralDataflowEngine::analyze_files(&df_pairs);
            findings.extend(
                crate::scanner::dataflow_engine::InterproceduralDataflowEngine::to_comprehensive_findings(&df_report),
            );
        }

        let mut seen_keys = std::collections::HashSet::with_capacity(findings.len());
        findings.retain(|f| {
            let key = match &f.fingerprint {
                Some(fp) => format!("{}:{}", fp, f.line_number),
                None => format!("{}:{}:{}", f.file_path, f.rule_id.as_deref().unwrap_or(&f.vulnerability_class), f.line_number),
            };
            seen_keys.insert(key)
        });
        findings
    })
    .await
    .unwrap_or_default();

    if let Ok(mut m) = state.metrics.lock() {
        for f in &findings { m.record_finding(&f.severity); }
    }

    Json(findings)
}

/// POST /concolic — Test a source code snippet with the concolic engine.
async fn handle_concolic(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SnippetRequest>,
) -> Json<ConcolicResponse> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let snippet = req.snippet;
    let res = tokio::task::spawn_blocking(move || {
        let mut engine = ConcolicOrchestrator::new(ConcolicConfig::default());
        engine.analyze_source(&snippet, "<api_snippet>")
    })
    .await;

    match res {
        Ok(Ok(findings)) if !findings.is_empty() => Json(ConcolicResponse {
            status: "vulnerable",
            details: Some(findings[0].description.clone()),
        }),
        Ok(Ok(_)) => Json(ConcolicResponse { status: "safe", details: None }),
        Ok(Err(e)) => {
            if let Ok(mut m) = state.metrics.lock() { m.inc_api_error(); }
            Json(ConcolicResponse {
                status: "error",
                details: Some(format!("Concolic engine error (z3 required): {}", e)),
            })
        }
        Err(e) => {
            if let Ok(mut m) = state.metrics.lock() { m.inc_api_error(); }
            Json(ConcolicResponse {
                status: "error",
                details: Some(format!("Concolic worker failed: {}", e)),
            })
        }
    }
}

/// GET /thermodynamics — Simulate the Landauer limit for configured or default parameters.
#[cfg(feature = "experimental-models")]
async fn handle_thermodynamics(Query(query): Query<ThermoQuery>) -> Json<ThermoResponse> {
    let temp = query.temp.unwrap_or(300.0);
    let gates = query.gates.unwrap_or(10_000);
    let erased = query.erased.unwrap_or(4_000);

    let analyzer = ThermodynamicsAnalyzer::new(temp);
    let report = analyzer.simulate_landauer_limit(gates, erased);
    Json(ThermoResponse {
        temperature_kelvin: report.temperature_kelvin,
        min_entropy_cost_joules: report.landauer_limit_joules,
        total_dissipation_joules: report.total_dissipation_joules,
        total_dissipation_femtojoules: report.total_dissipation_femtojoules,
        irreversible_fraction: report.irreversible_fraction,
        vulnerable_to_sca: report.thermal_side_channel_risk,
    })
}

/// POST /hott/export — Export a Lean 4 formal proof for the given algorithm.
async fn handle_hott_export(
    Json(req): Json<HottRequest>,
) -> axum::response::Response {
    let prover = crate::omega::hott_prover::HottProver::new();
    let proof = prover.export_lean_proof(&req.algorithm);
    let classification = prover.classify_algorithm(&req.algorithm);
    let full_response = serde_json::json!({
        "algorithm": req.algorithm,
        "classification": classification.severity_message(),
        "is_safe": classification.is_safe(),
        "lean4_proof": proof,
    });
    Json(full_response).into_response()
}

#[derive(Debug, Deserialize)]
pub struct QpuGenRequest {
    pub num_qubits: u32,
    pub target_bitstring: String,
}

#[derive(Debug, Deserialize)]
pub struct DecoherenceSimRequest {
    pub t1_sec: f64,
    pub t2_sec: f64,
    pub simulation_time_sec: f64,
}

/// POST /qpu/generate — Generate OpenQASM 2.0 Grover search circuit for physical QPU.
#[cfg(feature = "experimental-models")]
async fn handle_qpu_generate(Json(req): Json<QpuGenRequest>) -> Json<serde_json::Value> {
    let qasm = crate::omega::qpu_offload::QpuOffloadEngine::generate_grover_oracle_qasm(
        req.num_qubits,
        &req.target_bitstring,
    );
    Json(serde_json::json!({
        "num_qubits": req.num_qubits,
        "target_bitstring": req.target_bitstring,
        "openqasm": qasm,
    }))
}

/// GET /bio/parts — Query the iGEM / BioBrick genetic part database for biological computing logic gates.
#[cfg(feature = "experimental-models")]
async fn handle_bio_parts() -> Json<serde_json::Value> {
    let parts = crate::bio::in_vivo_crypto::get_part_database();
    let serialized: Vec<serde_json::Value> = parts.iter().map(|p| {
        serde_json::json!({
            "id": p.id,
            "part_type": format!("{:?}", p.part_type),
            "sequence": p.sequence,
            "strength": p.strength,
            "expression_level": p.expression_level,
            "repressed_by": p.repressed_by,
            "leakage": p.leakage,
        })
    }).collect();
    Json(serde_json::json!({ "parts": serialized }))
}

/// POST /decoherence/simulate — Simulate Lindblad master equation density matrix evolution over time.
#[cfg(feature = "experimental-models")]
async fn handle_decoherence_simulate(Json(req): Json<DecoherenceSimRequest>) -> Json<serde_json::Value> {
    let sim = crate::bio::decoherence::DecoherenceSimulator::from_t1_t2(req.t1_sec, req.t2_sec);
    let rho_init = crate::bio::decoherence::DensityMatrix::plus_state();
    let report = sim.decoherence_report(&rho_init, req.simulation_time_sec);

    Json(serde_json::json!({
        "time_s": report.time_s,
        "coherence_magnitude": report.coherence_magnitude,
        "purity": report.purity,
        "von_neumann_entropy": report.von_neumann_entropy,
        "trace_preserved": report.trace_preserved,
        "rho_t_real": [
            [report.rho_t.re(0, 0), report.rho_t.re(0, 1)],
            [report.rho_t.re(1, 0), report.rho_t.re(1, 1)],
        ]
    }))
}

/// POST /patch — Apply automated cryptographic remediation patches to source code.
async fn handle_patch(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PatchRequest>,
) -> Json<PatchResponse> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let result = tokio::task::spawn_blocking(move || {
        let patcher = crate::refactor::autonomous_pr::SemanticPatcher::new();
        patcher.patch_file(&req.file_path, &req.source)
    })
    .await
    .unwrap_or_else(|_| crate::refactor::autonomous_pr::PatchResult {
        file_path: String::new(),
        original_source: String::new(),
        patched_source: String::new(),
        rules_applied: Vec::new(),
        unified_diff: String::new(),
    });
    Json(PatchResponse {
        changed: result.is_changed(),
        rules_applied: result.rules_applied,
        unified_diff: result.unified_diff,
        patched_source: result.patched_source,
    })
}

/// GET /metrics — Prometheus exposition format metrics endpoint.
/// Scrape with: curl http://localhost:8080/metrics
async fn handle_metrics(
    State(state): State<Arc<AppState>>,
) -> axum::response::Response {
    let metrics_text = state.metrics.lock()
        .map(|m| m.export_prometheus_format())
        .unwrap_or_else(|_| "# ERROR: metrics lock poisoned\n".to_string());

    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        metrics_text,
    ).into_response()
}

/// GET /health — Kubernetes/load-balancer liveness probe.
async fn handle_health() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "pqcanary-api",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

/// GET /version — Detailed version and capability information.
async fn handle_version() -> Json<serde_json::Value> {
    #[cfg_attr(not(feature = "experimental-models"), allow(unused_mut))]
    let mut capabilities = vec![
        "AST & 8-language cross-file interprocedural dataflow (Rust, TypeScript, JavaScript, Python, Go, Java, C, C++)",
        "Compiler-IR & Bytecode analyzers (LLVM .ll SSA + JVM .class/.jar/.war bytecode)",
        "Live TLS 1.3 / SSH / ACME RFC 8555+9773 / IETF PLANTS MTC verification",
        "Runtime telemetry ingestion (C LD_PRELOAD, JVM ByteBuddy/ASM, Linux TC eBPF, Windows CNG)",
        "CycloneDX 1.7 CBOM, OASIS SARIF 2.1.0, NIST OSCAL, QRAMM readiness scoring",
        "Concolic symbolic execution (Z3 SMT)",
        "HoTT Lean 4 machine-checkable formal proofs",
        "Automated cryptographic remediation patches",
        "FFI taint traceability & empirical Dudect constant-time testing",
        "DPA leakage resiliency (Boolean masking)",
    ];
    #[cfg(feature = "experimental-models")]
    {
        capabilities.extend([
            "Thermodynamic side-channel analysis (Landauer, experimental)",
            "Neuromorphic complexity analysis (SNN/LIF, experimental)",
            "BB84 QKD & Lindblad decoherence simulation (experimental)",
            "Reed-Solomon exotic storage QEC (experimental)",
        ]);
    }
    Json(serde_json::json!({
        "name": "PQCanary Post-Quantum Cryptographic Scanner",
        "version": env!("CARGO_PKG_VERSION"),
        "experimental_models_enabled": cfg!(feature = "experimental-models"),
        "capabilities": capabilities
    }))
}

/// POST /cbom — Generate CycloneDX 1.7 Cryptographic Bill of Materials (CBOM).
async fn handle_cbom(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ScanRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let target = req.path.trim().to_string();
    let (findings, _) = execute_target_scan_async(&target, Some("Failed to fetch repository for CBOM"))
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
    let cbom = tokio::task::spawn_blocking(move || {
        crate::scanner::cbom::CbomGenerator::generate_cbom(&findings, &target)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?;
    Ok(Json(serde_json::to_value(&cbom).unwrap_or_default()))
}

#[derive(Debug, Deserialize)]
pub struct ClassifyRequest {
    pub algorithm: String,
}

#[derive(Debug, Serialize)]
pub struct ClassifyResponse {
    pub algorithm: String,
    pub is_post_quantum_safe: bool,
    pub verdict: String,
    pub lean4_proof: String,
}

/// POST /classify — Classify a cryptographic algorithm against NIST PQC standards.
async fn handle_classify(Json(req): Json<ClassifyRequest>) -> Json<ClassifyResponse> {
    let prover = crate::omega::hott_prover::HottProver::new();
    let classification = prover.classify_algorithm(&req.algorithm);
    let proof = prover.export_lean_proof(&req.algorithm);
    Json(ClassifyResponse {
        algorithm: req.algorithm,
        is_post_quantum_safe: classification.is_safe(),
        verdict: classification.severity_message(),
        lean4_proof: proof,
    })
}

#[derive(Debug, Deserialize)]
pub struct RulesQuery {
    pub category: Option<String>,
    pub severity: Option<String>,
    pub quantum_risk: Option<String>,
}

/// GET /rules — Query the built-in cryptographic rule catalog (199 patterns).
async fn handle_rules(Query(q): Query<RulesQuery>) -> Json<Vec<crate::scanner::patterns::PatternDefinition>> {
    let defs = crate::scanner::patterns::get_all_pattern_definitions();
    let filtered = defs.into_iter().filter(|d| {
        if let Some(ref cat) = q.category {
            let trimmed = cat.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("all")
                && !d.category.to_lowercase().contains(&trimmed.to_lowercase())
            {
                return false;
            }
        }
        if let Some(ref sev) = q.severity {
            let trimmed = sev.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("all")
                && !d.severity.eq_ignore_ascii_case(trimmed)
            {
                return false;
            }
        }
        if let Some(ref qr) = q.quantum_risk {
            let trimmed = qr.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("all")
                && !d.quantum_risk.as_str().eq_ignore_ascii_case(trimmed)
            {
                return false;
            }
        }
        true
    }).collect();
    Json(filtered)
}

#[derive(Debug, Deserialize)]
pub struct CognitiveRequest {
    pub snippet: String,
}

#[derive(Debug, Serialize)]
pub struct CognitiveResponse {
    pub vocabulary: usize,
    pub length: usize,
    pub volume: f64,
    pub difficulty: f64,
    pub effort: f64,
    pub time_seconds: f64,
    pub estimated_bugs: f64,
    pub cyclomatic_complexity: u32,
    pub risk_level: String,
}

/// POST /cognitive — Compute Halstead software complexity metrics for a code snippet.
async fn handle_cognitive(Json(req): Json<CognitiveRequest>) -> Json<CognitiveResponse> {
    let (metrics, cyclomatic) = tokio::task::spawn_blocking(move || {
        let analyzer = crate::refactor::cognitive_security::CognitiveSecurityAnalyzer::new();
        let metrics = analyzer.analyze_halstead(&req.snippet);
        let cyclomatic = analyzer.compute_cyclomatic_complexity(&req.snippet);
        (metrics, cyclomatic)
    })
    .await
    .unwrap_or_else(|_| (Default::default(), 1));
    let risk_level = if metrics.difficulty() > 50.0 || cyclomatic > 15 {
        "HIGH: Cognitive complexity is dangerous for cryptographic correctness."
    } else if metrics.difficulty() > 20.0 || cyclomatic > 7 {
        "MEDIUM: Elevated complexity — recommend peer review of crypto logic."
    } else {
        "LOW: Complexity within acceptable bounds for cryptographic code."
    };
    Json(CognitiveResponse {
        vocabulary: metrics.vocabulary(),
        length: metrics.length(),
        volume: metrics.volume(),
        difficulty: metrics.difficulty(),
        effort: metrics.effort(),
        time_seconds: metrics.time_required(),
        estimated_bugs: metrics.delivered_bugs(),
        cyclomatic_complexity: cyclomatic as u32,
        risk_level: risk_level.to_string(),
    })
}


/// GET /sandbox — Run the formal linear memory safety sandbox test.
async fn handle_sandbox() -> Json<serde_json::Value> {
    let report = tokio::task::spawn_blocking(move || {
        let orchestrator = MasterOrchestrator::new(".");
        orchestrator.run_memory_sandbox_test()
    })
    .await
    .unwrap_or_else(|e| format!("Sandbox execution failed: {}", e));
    Json(serde_json::json!({
        "report": report,
        "description": "WebAssembly formal linear memory sandbox: heap overflow and use-after-free detection"
    }))
}

// ─── Server Bootstrap ─────────────────────────────────────────────────────────

/// Authentication middleware: checks Authorization: Bearer <TOKEN> if token is configured.
/// Uses constant-time comparison via the `subtle` crate to prevent timing side-channel attacks.
async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = request.uri().path();
    // Allow CORS preflight, public health/metrics/version probes, and GET static frontend assets
    let is_public_static_get = request.method() == Method::GET
        && (path == "/"
            || path == "/docs"
            || path.starts_with("/docs/")
            || path.starts_with("/assets/")
            || path.starts_with("/_build/")
            || path.starts_with("/wasm/")
            || path.starts_with("/icons/")
            || matches!(
                path,
                "/favicon.png"
                    | "/manifest.json"
                    | "/manifest.webmanifest"
                    | "/sw.js"
                    | "/PQCanary.svg"
                    | "/PQCanary-dark.svg"
                    | "/og-banner.png"
                    | "/og-banner.svg"
                    | "/robots.txt"
                    | "/sitemap.xml"
            ));
    if request.method() == Method::OPTIONS
        || path == "/health"
        || path == "/metrics"
        || path == "/version"
        || is_public_static_get
    {
        return next.run(request).await;
    }

    if state.api_token.is_some() || !state.tenant_tokens.is_empty() {
        use sha2::{Sha256, Digest};
        let auth_header = headers
            .get("Authorization")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("");
        let provided_token = auth_header.strip_prefix("Bearer ").unwrap_or("");
        let provided_digest = Sha256::digest(provided_token.as_bytes());

        let mut is_admin = false;
        let mut authorized = false;
        if let Some(ref expected_token) = state.api_token {
            let expected_digest = Sha256::digest(expected_token.as_bytes());
            if bool::from(expected_digest.as_slice().ct_eq(provided_digest.as_slice())) {
                authorized = true;
                is_admin = true;
            }
        }
        if !authorized && !state.tenant_tokens.is_empty() {
            let req_tenant = extract_tenant_from_headers(&headers);
            let mut matched_tenant: Option<&str> = None;
            for (tid, tok) in &state.tenant_tokens {
                let tok_digest = Sha256::digest(tok.as_bytes());
                if bool::from(tok_digest.as_slice().ct_eq(provided_digest.as_slice())) {
                    matched_tenant = Some(tid.as_str());
                }
            }
            if let Some(mt) = matched_tenant {
                if mt == req_tenant {
                    // Enforce strict tenant RBAC: tenant-scoped tokens may only access tenant fleet
                    // routes and pure stateless analysis routes — never admin/host/outbound-probe routes.
                    let tenant_allowed = matches!(
                        path,
                        "/mesh/summary"
                            | "/mesh/nodes"
                            | "/mesh/stream"
                            | "/mesh/register"
                            | "/mesh/event"
                            | "/mesh/sync"
                            | "/runtime/ingest"
                            | "/scan/files"
                            | "/dataflow"
                            | "/cbom/diff"
                            | "/mtc/verify"
                            | "/hott/export"
                            | "/patch"
                            | "/classify"
                            | "/cognitive"
                            | "/concolic"
                            | "/sandbox"
                            | "/rules"
                            | "/hndl/evaluate"
                            | "/constant-time"
                            | "/cloud-kms/audit"
                    );
                    if !tenant_allowed {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({"error": "Tenant-scoped token is not authorized for host/admin or cross-tenant route"})),
                        )
                            .into_response();
                    }
                    authorized = true;
                } else {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({"error": "Tenant token is not authorized for the requested X-PQCanary-Tenant"})),
                    )
                        .into_response();
                }
            }
        }
        let _ = is_admin;
        if !authorized {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "Invalid or missing API token"})),
            )
                .into_response();
        }
    }
    next.run(request).await
}

/// Attaches defense-in-depth security response headers to all API responses.
async fn security_headers_middleware(
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        axum::http::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        axum::http::header::X_FRAME_OPTIONS,
        axum::http::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' http://localhost:* https:; frame-ancestors 'none';",
        ),
    );
    headers.insert(
        axum::http::HeaderName::from_static("x-xss-protection"),
        axum::http::HeaderValue::from_static("0"),
    );
    headers.insert(
        axum::http::HeaderName::from_static("referrer-policy"),
        axum::http::HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        axum::http::HeaderName::from_static("permissions-policy"),
        axum::http::HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    response
}

/// POST /sarif — Generate OASIS SARIF 2.1.0 output for GitHub Code Scanning.
async fn handle_sarif(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ScanRequest>,
) -> Json<serde_json::Value> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let target = req.path.trim();
    let (findings, base_dir) = match execute_target_scan_async(target, Some("Failed to fetch")).await {
        Ok(res) => res,
        Err(e) => (vec![ComprehensiveFinding::new(target, "SARIF Scan Error", e, "HIGH", 0, "Retry")], None),
    };
    let sarif = tokio::task::spawn_blocking(move || {
        crate::scanner::sarif::SarifGenerator::generate_sarif(&findings, base_dir.as_deref())
    })
    .await
    .ok();
    Json(sarif.and_then(|s| serde_json::to_value(&s).ok()).unwrap_or_default())
}

#[derive(Debug, Deserialize)]
pub struct BaselineCompareRequest {
    pub current_path: String,
    pub baseline_path: String,
}

/// POST /baseline/compare — Compare scan findings with baseline JSON/SARIF.
async fn handle_baseline_compare(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BaselineCompareRequest>,
) -> Result<Json<crate::scanner::baseline::BaselineComparisonReport>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let safe_baseline = validate_local_path(&req.baseline_path)
        .map_err(|e| (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": e.description}))))?;
    let safe_current = validate_local_path(&req.current_path)
        .map_err(|e| (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": e.description}))))?;

    let report = tokio::task::spawn_blocking(move || {
        let baseline_findings = crate::scanner::baseline::BaselineEngine::load_baseline(&safe_baseline)
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e}))))?;
        let current_findings = MasterOrchestrator::new(&safe_current).execute_full_scan();
        Ok::<_, (StatusCode, Json<serde_json::Value>)>(crate::scanner::baseline::BaselineEngine::compare(&current_findings, &baseline_findings))
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))))??;
    Ok(Json(report))
}

#[derive(Debug, Deserialize)]
pub struct DiffRequest {
    pub base_path: String,
    pub target_path: String,
}

/// POST /diff — Differential scan comparing two codebases, branches, directories, or snapshots.
async fn handle_diff(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DiffRequest>,
) -> Result<Json<crate::scanner::baseline::BaselineComparisonReport>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let safe_base = validate_local_path(&req.base_path)
        .map_err(|e| (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": e.description}))))?;
    let safe_target = validate_local_path(&req.target_path)
        .map_err(|e| (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": e.description}))))?;

    let report = tokio::task::spawn_blocking(move || {
        let base_findings = if std::path::Path::new(&safe_base).is_file() {
            crate::scanner::baseline::BaselineEngine::load_baseline(&safe_base)
                .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e}))))?
        } else {
            MasterOrchestrator::new(&safe_base).execute_full_scan()
        };

        let target_findings = if std::path::Path::new(&safe_target).is_file() {
            crate::scanner::baseline::BaselineEngine::load_baseline(&safe_target)
                .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e}))))?
        } else {
            MasterOrchestrator::new(&safe_target).execute_full_scan()
        };

        Ok::<_, (StatusCode, Json<serde_json::Value>)>(crate::scanner::baseline::BaselineEngine::compare(&target_findings, &base_findings))
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))))??;
    Ok(Json(report))
}

#[derive(Debug, Deserialize)]
pub struct CbomDiffRequest {
    pub base: String,
    pub target: String,
}

/// POST /cbom/diff — Compare two CycloneDX 1.7 CBOM JSON payloads for cryptographic drift/downgrade regressions.
async fn handle_cbom_diff(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CbomDiffRequest>,
) -> Result<Json<crate::scanner::cbom_diff::CbomDriftReport>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let report = tokio::task::spawn_blocking(move || {
        crate::scanner::cbom_diff::CbomDiffEngine::diff_json_strings(&req.base, &req.target)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))))?
    .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e}))))?;
    Ok(Json(report))
}

#[derive(Debug, Deserialize)]
pub struct DataflowFileInput {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Deserialize)]
pub struct DataflowRequest {
    pub files: Vec<DataflowFileInput>,
}

/// POST /dataflow — Run 8-language cross-file interprocedural cryptographic dataflow analysis.
async fn handle_dataflow(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DataflowRequest>,
) -> Result<Json<crate::scanner::dataflow_engine::DataflowAuditReport>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    if req.files.is_empty() {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "files array must not be empty"}))));
    }
    if req.files.len() > 2_000 {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, Json(serde_json::json!({"error": "files array exceeds maximum 2,000 files per /dataflow request"}))));
    }
    let total_bytes: usize = req.files.iter().map(|f| f.content.len()).sum();
    if total_bytes > 20 * 1024 * 1024 {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, Json(serde_json::json!({"error": "Total /dataflow payload exceeds 20 MiB limit"}))));
    }
    let pairs: Vec<(String, String)> = req.files.into_iter().map(|f| (f.path, f.content)).collect();
    let report = tokio::task::spawn_blocking(move || {
        crate::scanner::dataflow_engine::InterproceduralDataflowEngine::analyze_files(&pairs)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))))?;
    Ok(Json(report))
}

#[derive(Debug, Deserialize)]
pub struct RuntimeIngestRequest {
    pub jsonl: String,
    #[serde(default)]
    pub emit_cbom: bool,
}

/// POST /runtime/ingest — Ingest live JSONL cryptographic telemetry from C LD_PRELOAD, JVM, Windows, or eBPF agents
/// and automatically publish observed runtime findings into the tenant's persistent Fleet Control Plane.
async fn handle_runtime_ingest(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RuntimeIngestRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let tenant_id = extract_tenant_from_headers(&headers);
    let emit_cbom = req.emit_cbom;
    let (report, findings, qramm) = tokio::task::spawn_blocking(move || {
        let report = crate::scanner::runtime_telemetry::RuntimeTelemetryEngine::ingest_jsonl(&req.jsonl);
        let findings = crate::scanner::runtime_telemetry::RuntimeTelemetryEngine::to_comprehensive_findings(&report);
        let qramm = crate::scanner::qramm::QrammEngine::calculate_score(&findings);
        (report, findings, qramm)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))))?;

    // Sync live runtime findings directly into the tenant's Fleet Control Plane
    if !findings.is_empty() {
        let node_id = format!("runtime-agent-{}", tenant_id);
        crate::scanner::mesh::FleetMeshBus::ingest_findings_for_tenant(
            &tenant_id,
            &node_id,
            crate::scanner::mesh::OperationalMedium::KubernetesDaemonSet,
            findings.clone(),
        )
        .await;
    }

    let payload = if emit_cbom {
        let cbom = crate::scanner::cbom::CbomGenerator::generate_cbom(&findings, "runtime-telemetry");
        serde_json::json!({
            "tenant_id": tenant_id,
            "telemetry_report": report,
            "qramm": qramm,
            "findings_count": findings.len(),
            "cbom": cbom,
        })
    } else {
        serde_json::json!({
            "tenant_id": tenant_id,
            "telemetry_report": report,
            "qramm": qramm,
            "findings": findings,
        })
    };
    Ok(Json(payload))
}

#[derive(Debug, Deserialize)]
pub struct MtcVerifyRequest {
    pub inclusion_proof: Option<crate::scanner::mtc_verifier::MtcInclusionProof>,
    pub consistency_proof: Option<crate::scanner::mtc_verifier::MtcConsistencyProof>,
}

/// POST /mtc/verify — Verify an IETF PLANTS Merkle Tree Certificate (MTC) inclusion or consistency proof.
async fn handle_mtc_verify(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MtcVerifyRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    if let Some(inc) = req.inclusion_proof {
        let res = crate::scanner::mtc_verifier::MtcVerifier::verify_inclusion_proof(&inc)
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e}))))?;
        return Ok(Json(serde_json::to_value(&res).unwrap_or_default()));
    }
    if let Some(cons) = req.consistency_proof {
        let res = crate::scanner::mtc_verifier::MtcVerifier::verify_consistency_proof(&cons)
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e}))))?;
        return Ok(Json(serde_json::to_value(&res).unwrap_or_default()));
    }
    Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Provide either 'inclusion_proof' or 'consistency_proof'"}))))
}

#[derive(Debug, Deserialize)]
pub struct AcmeProbeRequest {
    pub directory_url: String,
}

/// POST /acme/probe-live — SSRF-validated live HTTPS ACME RFC 8555 & RFC 9773 ARI directory probe.
async fn handle_acme_probe_live(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AcmeProbeRequest>,
) -> Result<Json<crate::scanner::pqc_acme_enrollment::LiveAcmeDirectoryReport>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let report = crate::scanner::pqc_acme_enrollment::PqcAcmeEnrollmentEngine::probe_acme_directory_live(&req.directory_url)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e}))))?;
    Ok(Json(report))
}

#[derive(Debug, Deserialize)]
pub struct QpuSimulateRequest {
    pub qubits: u32,
    pub target: String,
    pub shots: Option<u32>,
}

/// POST /qpu/simulate — Real statevector quantum simulation on Grover circuit.
#[cfg(feature = "experimental-models")]
async fn handle_qpu_simulate(
    Json(req): Json<QpuSimulateRequest>,
) -> Json<crate::omega::qpu_offload::QuantumSimulationReport> {
    let engine = crate::omega::qpu_offload::QpuOffloadEngine::new(None);
    let shots = req.shots.unwrap_or(1024);
    let report = engine.simulate_statevector(req.qubits, &req.target, shots);
    Json(report)
}

#[derive(Debug, Deserialize)]
pub struct ProbeRequest {
    pub target: String,
    pub port: Option<u16>,
    #[serde(default)]
    pub starttls: Option<String>,
    #[serde(default)]
    pub concurrency: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct ReportRequest {
    pub path: String,
    #[serde(default = "default_html_format")]
    pub format: String,
}

fn default_html_format() -> String {
    "html".to_string()
}

/// POST /probe — Active live TLS 1.3 / STARTTLS / bounded CIDR Post-Quantum Handshake Probe.
async fn handle_probe(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ProbeRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let starttls_proto = match req.starttls.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(
            crate::scanner::network_tls::StartTlsProtocol::parse(raw)
                .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?,
        ),
        None => None,
    };

    let is_cidr = req
        .target
        .trim()
        .split_once('/')
        .is_some_and(|(lhs, rhs)| lhs.parse::<std::net::Ipv4Addr>().is_ok() && rhs.parse::<u32>().is_ok());
    if is_cidr {
        let port = req
            .port
            .or_else(|| starttls_proto.map(|p| p.default_port()))
            .unwrap_or(443);
        let conc = req.concurrency.unwrap_or(8);
        let report = crate::scanner::network_tls::NetworkTlsProbe::sweep_cidr(
            req.target.trim(),
            port,
            starttls_proto,
            conc,
        )
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
        return Ok(Json(serde_json::to_value(&report).unwrap_or_default()));
    }

    if let Err(e) = validate_network_target_async(&req.target).await {
        return Err((StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": e }))));
    }
    let (host, parsed_port) = crate::scanner::network_tls::NetworkTlsProbe::parse_target(&req.target);
    let explicit_port = req.target.trim().rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        && req.target.trim().parse::<std::net::Ipv6Addr>().is_err();
    let port = req.port.unwrap_or_else(|| {
        if explicit_port {
            parsed_port
        } else if let Some(proto) = starttls_proto {
            proto.default_port()
        } else {
            parsed_port
        }
    });
    let res = match starttls_proto {
        Some(proto) => crate::scanner::network_tls::NetworkTlsProbe::probe_starttls(&host, port, proto).await,
        None => crate::scanner::network_tls::NetworkTlsProbe::probe_endpoint(&host, port).await,
    };
    match res {
        Ok(res) => Ok(Json(serde_json::to_value(&res).unwrap_or_default())),
        Err(e) => Err((StatusCode::BAD_GATEWAY, Json(serde_json::json!({ "error": e })))),
    }
}

/// POST /probe/ssh — Active live SSH 2.0 Post-Quantum Handshake Probe.
async fn handle_probe_ssh(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ProbeRequest>,
) -> Result<Json<crate::scanner::network_ssh::SshProbeResult>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    if let Err(e) = validate_network_target_async(&req.target).await {
        return Err((StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": e }))));
    }
    let (host, parsed_port) = crate::scanner::network_ssh::NetworkSshProbe::parse_target(&req.target);
    let port = req.port.unwrap_or(parsed_port);
    match crate::scanner::network_ssh::NetworkSshProbe::probe_endpoint(&host, port).await {
        Ok(res) => Ok(Json(res)),
        Err(e) => Err((StatusCode::BAD_GATEWAY, Json(serde_json::json!({ "error": e })))),
    }
}

/// POST /report — Generate Multi-Format Security Audit Report (HTML, Markdown, or CSV).
async fn handle_report(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ReportRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let target = req.path.trim().to_string();
    let (findings, _) = execute_target_scan_async(&target, None)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;

    let fmt = req.format.to_lowercase();
    tokio::task::spawn_blocking(move || match fmt.as_str() {
        "csv" => {
            let csv = crate::scanner::reporters::CsvReporter::generate(&findings);
            ([(axum::http::header::CONTENT_TYPE, "text/csv; charset=utf-8")], csv).into_response()
        }
        "markdown" | "md" => {
            let md = crate::scanner::reporters::MarkdownReporter::generate(&findings, &target);
            ([(axum::http::header::CONTENT_TYPE, "text/markdown; charset=utf-8")], md).into_response()
        }
        _ => {
            let html = crate::scanner::reporters::HtmlReporter::generate(&findings, &target);
            ([(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
        }
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))
}

/// POST /cbom/audit — Evaluate CycloneDX 1.7 CBOM against OPA / NIST SP 800-53 policies.
async fn handle_cbom_audit(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ScanRequest>,
) -> Result<Json<crate::scanner::cbom::PolicyEvaluationReport>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let target = req.path.trim().to_string();
    let (findings, _) = execute_target_scan_async(&target, None)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
    let report = tokio::task::spawn_blocking(move || {
        let cbom = crate::scanner::cbom::CbomGenerator::generate_cbom(&findings, &target);
        crate::scanner::cbom::CbomGenerator::evaluate_quantum_policy(&cbom)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?;
    Ok(Json(report))
}

/// POST /qramm — Standardized Quantum Risk Assessment & Migration Model (QRAMM) Scorecard.
async fn handle_qramm(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ScanRequest>,
) -> Result<Json<crate::scanner::qramm::QrammScore>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let target = req.path.trim();
    let (findings, _) = execute_target_scan_async(target, None)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
    let score = tokio::task::spawn_blocking(move || {
        crate::scanner::qramm::QrammEngine::calculate_score(&findings)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?;
    Ok(Json(score))
}

/// GET /audit/host — Inspect host OS cryptographic libraries and quantum readiness.
async fn handle_audit_host() -> Result<Json<crate::scanner::os_crypto::HostCryptoAuditReport>, (StatusCode, Json<serde_json::Value>)> {
    let report = tokio::task::spawn_blocking(crate::scanner::os_crypto::OsCryptoAuditor::audit_host)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))))?;
    Ok(Json(report))
}

#[derive(Debug, Deserialize)]
pub struct BinaryScanRequest {
    pub path: Option<String>,
    pub file_name: Option<String>,
    pub base64_content: Option<String>,
}

pub fn decode_simple_base64(input: &str) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const MAX_B64_DECODE_BYTES: usize = 50 * 1024 * 1024;
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for &b in input.as_bytes() {
        if out.len() >= MAX_B64_DECODE_BYTES { break; }
        if b == b'=' || b.is_ascii_whitespace() { continue; }
        if let Some(val) = TABLE.iter().position(|&c| c == b) {
            buf = (buf << 6) | (val as u32);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buf >> bits) as u8);
                buf &= (1 << bits) - 1;
            }
        }
    }
    out
}

pub fn decode_strict_base64(input: &str) -> Result<Vec<u8>, String> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const MAX_B64_DECODE_BYTES: usize = 50 * 1024 * 1024;
    let filtered: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if filtered.is_empty() {
        return Err("Empty base64 payload provided.".to_string());
    }
    if filtered.len() > 70_000_000 {
        return Err("Base64 payload exceeds 50 MiB decoded limit.".to_string());
    }
    if !filtered.len().is_multiple_of(4) {
        return Err("Invalid base64 length (must be a multiple of 4 non-whitespace chars).".to_string());
    }
    let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
    let mut pad_seen = false;
    for chunk in filtered.as_chunks::<4>().0 {
        if pad_seen {
            return Err("Invalid base64 padding in middle of payload.".to_string());
        }
        let mut vals = [0u8; 4];
        let mut pad_count = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad_seen = true;
                pad_count += 1;
                vals[i] = 0;
            } else {
                if pad_seen {
                    return Err("Invalid base64 character after '=' padding.".to_string());
                }
                let Some(pos) = TABLE.iter().position(|&c| c == b) else {
                    return Err(format!("Invalid base64 byte 0x{:02x}.", b));
                };
                vals[i] = pos as u8;
            }
        }
        if pad_count > 2 {
            return Err("Invalid base64 padding count.".to_string());
        }
        let word = ((vals[0] as u32) << 18) | ((vals[1] as u32) << 12) | ((vals[2] as u32) << 6) | (vals[3] as u32);
        out.push(((word >> 16) & 0xff) as u8);
        if chunk[2] != b'=' {
            out.push(((word >> 8) & 0xff) as u8);
        }
        if chunk[3] != b'=' {
            out.push((word & 0xff) as u8);
        }
        if out.len() > MAX_B64_DECODE_BYTES {
            return Err("Decoded binary exceeds 50 MiB limit.".to_string());
        }
    }
    Ok(out)
}

/// POST /binary/scan — Disassemble compiled executables/DLLs/ELF and scan machine-code crypto constants.
async fn handle_binary_scan(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BinaryScanRequest>,
) -> Result<Json<crate::scanner::binary_scanner::BinaryInspectionReport>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    if let Some(ref b64) = req.base64_content {
        let name = req.file_name.unwrap_or_else(|| "executable.bin".to_string());
        let bytes = decode_strict_base64(b64)
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e}))))?;
        let report = tokio::task::spawn_blocking(move || {
            crate::scanner::binary_scanner::BinaryScanner::scan_buffer(&name, &bytes)
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))))?;
        return Ok(Json(report));
    }
    if let Some(ref p) = req.path {
        let safe_path = validate_local_path(p)
            .map_err(|e| (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": e.description}))))?;
        let fallback_name = req.file_name;
        let report = tokio::task::spawn_blocking(move || {
            let path_obj = std::path::Path::new(&safe_path);
            if !path_obj.is_file() {
                return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Target path is not a regular file."}))));
            }
            let meta = std::fs::metadata(&safe_path)
                .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))))?;
            if meta.len() > 50 * 1024 * 1024 {
                return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Binary file exceeds 50 MiB limit."}))));
            }
            let bytes = std::fs::read(&safe_path)
                .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()}))))?;
            if bytes.is_empty() {
                return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Target binary file is empty."}))));
            }
            let resolved_name = path_obj
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .or(fallback_name)
                .unwrap_or_else(|| "executable.bin".to_string());
            Ok(crate::scanner::binary_scanner::BinaryScanner::scan_buffer(&resolved_name, &bytes))
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))))??;
        return Ok(Json(report));
    }
    Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "Provide either base64_content or path to disassemble."}))))
}

#[derive(Debug, Deserialize)]
pub struct HndlEvaluateRequest {
    pub migration_years: Option<f32>,
    pub shelf_life_years: Option<f32>,
    pub crqc_horizon_years: Option<f32>,
}

/// POST /hndl/evaluate — Mosca's Theorem (X + Y > Z) risk calculation and automated migration playbooks.
async fn handle_hndl_evaluate(
    Json(req): Json<HndlEvaluateRequest>,
) -> Json<crate::scanner::hndl_advisor::HndlEvaluationReport> {
    let rep = crate::scanner::hndl_advisor::HndlAdvisor::evaluate_risk(
        req.migration_years,
        req.shelf_life_years,
        req.crqc_horizon_years,
    );
    Json(rep)
}

/// GET /runtime/processes — Inspect running OS processes for active cryptographic library handles.
async fn handle_runtime_processes() -> Result<Json<crate::scanner::runtime_tracer::RuntimeProcessAuditReport>, (StatusCode, Json<serde_json::Value>)> {
    let rep = tokio::task::spawn_blocking(crate::scanner::runtime_tracer::RuntimeProcessAuditor::audit_system_processes)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))))?;
    Ok(Json(rep))
}

#[derive(Debug, Deserialize)]
pub struct MeshSyncRequest {
    pub node_id: String,
    pub medium: Option<String>,
    pub findings: Vec<ComprehensiveFinding>,
}

#[derive(Debug, Deserialize)]
pub struct MeshEventRequest {
    pub source_node_id: String,
    pub source_medium: Option<String>,
    pub title: String,
    pub details: String,
    pub severity: Option<String>,
}

/// GET /mesh/summary — Get real-time status of all connected fleet mediums for a tenant
async fn handle_mesh_summary(headers: HeaderMap) -> Json<crate::scanner::mesh::FleetMeshSummary> {
    let tenant_id = extract_tenant_from_headers(&headers);
    let summary = crate::scanner::mesh::FleetMeshBus::get_summary_for_tenant(&tenant_id).await;
    Json(summary)
}

/// GET /mesh/tenants — List active tenant namespaces in the multi-tenant Fleet Control Plane
async fn handle_mesh_tenants() -> Json<serde_json::Value> {
    let tenants = crate::scanner::mesh::FleetMeshBus::list_tenants().await;
    Json(serde_json::json!({ "tenants": tenants }))
}

struct MeshSseStream {
    rx: tokio::sync::broadcast::Receiver<crate::scanner::mesh::MeshEvent>,
    sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl futures_core::Stream for MeshSseStream {
    type Item = Result<axum::response::sse::Event, std::convert::Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use std::future::Future;
        match self.rx.try_recv() {
            Ok(evt) => {
                let data = serde_json::to_string(&evt).unwrap_or_default();
                std::task::Poll::Ready(Some(Ok(axum::response::sse::Event::default().event("mesh_event").data(data))))
            }
            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(skipped)) => {
                let msg = serde_json::json!({"warning": format!("lagged {} events", skipped)}).to_string();
                std::task::Poll::Ready(Some(Ok(axum::response::sse::Event::default().event("lagged").data(msg))))
            }
            Err(tokio::sync::broadcast::error::TryRecvError::Closed) => std::task::Poll::Ready(None),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {
                // Single reusable timer per SSE connection (zero detached task spawning on poll)
                if self.sleep.as_mut().poll(cx).is_ready() {
                    self.sleep.as_mut().reset(tokio::time::Instant::now() + std::time::Duration::from_millis(250));
                    let _ = self.sleep.as_mut().poll(cx);
                }
                std::task::Poll::Pending
            }
        }
    }
}

/// GET /mesh/stream — Real-time Server-Sent Events (SSE) stream of tenant fleet telemetry events
async fn handle_mesh_stream(
    headers: HeaderMap,
) -> axum::response::sse::Sse<MeshSseStream> {
    let tenant_id = extract_tenant_from_headers(&headers);
    let rx = crate::scanner::mesh::FleetMeshBus::subscribe_for_tenant(&tenant_id).await;
    let sleep = Box::pin(tokio::time::sleep(std::time::Duration::from_millis(250)));
    axum::response::sse::Sse::new(MeshSseStream { rx, sleep })
        .keep_alive(axum::response::sse::KeepAlive::default())
}

#[derive(Debug, Deserialize)]
pub struct MeshRegisterRequest {
    pub node_id: String,
    pub medium: Option<String>,
    pub label: Option<String>,
    pub version: Option<String>,
    pub endpoint: Option<String>,
    pub status: Option<crate::scanner::mesh::MeshNodeStatus>,
    #[serde(default)]
    pub registered_at_epoch: u64,
    #[serde(default)]
    pub last_heartbeat_epoch: u64,
    pub active_context: Option<String>,
    #[serde(default)]
    pub findings_count: usize,
    #[serde(default)]
    pub scans_count: usize,
    #[serde(default)]
    pub patches_applied: usize,
}

/// POST /mesh/register — Register or send heartbeat for an operational medium node
async fn handle_mesh_register(
    headers: HeaderMap,
    Json(req): Json<MeshRegisterRequest>,
) -> Json<serde_json::Value> {
    let tenant_id = extract_tenant_from_headers(&headers);
    let medium = parse_operational_medium(
        req.medium.as_deref(),
        crate::scanner::mesh::OperationalMedium::Cli,
    );
    let node_label = req.label.unwrap_or_else(|| format!("{} ({})", medium.as_str(), req.node_id));
    let node = crate::scanner::mesh::MeshNode {
        node_id: req.node_id,
        medium,
        label: node_label,
        version: req.version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()),
        endpoint: req.endpoint,
        status: req.status.unwrap_or(crate::scanner::mesh::MeshNodeStatus::Online),
        registered_at_epoch: req.registered_at_epoch,
        last_heartbeat_epoch: req.last_heartbeat_epoch,
        active_context: req.active_context,
        findings_count: req.findings_count,
        scans_count: req.scans_count,
        patches_applied: req.patches_applied,
    };
    crate::scanner::mesh::FleetMeshBus::register_or_heartbeat_for_tenant(&tenant_id, node).await;
    Json(serde_json::json!({
        "status": "registered",
        "tenant_id": tenant_id,
        "timestamp": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
    }))
}

fn parse_operational_medium(
    s: Option<&str>,
    default: crate::scanner::mesh::OperationalMedium,
) -> crate::scanner::mesh::OperationalMedium {
    match s.map(|v| v.to_ascii_lowercase()).as_deref() {
        Some("cli") => crate::scanner::mesh::OperationalMedium::Cli,
        Some("vscode") | Some("vs_code") => crate::scanner::mesh::OperationalMedium::VsCode,
        Some("neovim") | Some("vim") => crate::scanner::mesh::OperationalMedium::Neovim,
        Some("browser") | Some("chrome") | Some("firefox") | Some("browserextension") | Some("browser_extension") => {
            crate::scanner::mesh::OperationalMedium::BrowserExtension
        }
        Some("k8s") | Some("kubernetes") | Some("kubernetesdaemonset") | Some("kubernetes_daemon_set") => {
            crate::scanner::mesh::OperationalMedium::KubernetesDaemonSet
        }
        Some("mcp") | Some("ai") | Some("mcpagent") | Some("mcp_agent") => {
            crate::scanner::mesh::OperationalMedium::McpAgent
        }
        Some("desktop") | Some("tauri") | Some("tauridesktop") | Some("tauri_desktop") => {
            crate::scanner::mesh::OperationalMedium::TauriDesktop
        }
        Some("docker") | Some("container") | Some("dockercontainer") | Some("docker_container") => {
            crate::scanner::mesh::OperationalMedium::DockerContainer
        }
        Some("api") | Some("head") | Some("apiheadnode") | Some("api_head_node") => {
            crate::scanner::mesh::OperationalMedium::ApiHeadNode
        }
        Some("web") | Some("dashboard") | Some("webdashboard") | Some("web_dashboard") => {
            crate::scanner::mesh::OperationalMedium::WebDashboard
        }
        _ => default,
    }
}

/// POST /mesh/event — Broadcast a telemetry event across all connected mediums in a tenant
async fn handle_mesh_event(
    headers: HeaderMap,
    Json(req): Json<MeshEventRequest>,
) -> Json<serde_json::Value> {
    let tenant_id = extract_tenant_from_headers(&headers);
    let med = parse_operational_medium(
        req.source_medium.as_deref(),
        crate::scanner::mesh::OperationalMedium::WebDashboard,
    );
    let event = crate::scanner::mesh::MeshEvent {
        event_id: crate::scanner::mesh::FleetMeshBus::next_event_id("cmd"),
        timestamp_epoch: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
        source_node_id: req.source_node_id,
        source_medium: med,
        event_type: crate::scanner::mesh::MeshEventType::DirectCommand,
        title: req.title,
        details: req.details,
        severity: req.severity.unwrap_or_else(|| "INFO".to_string()),
        payload_json: None,
    };
    crate::scanner::mesh::FleetMeshBus::broadcast_event_for_tenant(&tenant_id, event).await;
    Json(serde_json::json!({ "status": "broadcast_sent", "tenant_id": tenant_id }))
}

/// POST /mesh/sync — Ingest findings from a CLI or agent scan into an isolated tenant's fleet registry
async fn handle_mesh_sync(
    headers: HeaderMap,
    Json(req): Json<MeshSyncRequest>,
) -> Json<serde_json::Value> {
    let tenant_id = extract_tenant_from_headers(&headers);
    let med = parse_operational_medium(
        req.medium.as_deref(),
        crate::scanner::mesh::OperationalMedium::Cli,
    );
    let count = req.findings.len();
    crate::scanner::mesh::FleetMeshBus::ingest_findings_for_tenant(&tenant_id, &req.node_id, med, req.findings).await;
    Json(serde_json::json!({ "status": "synced", "tenant_id": tenant_id, "items_ingested": count }))
}

#[derive(Debug, Deserialize)]
pub struct CloudKmsAuditRequest {
    pub content: String,
}

/// POST /cloud-kms/audit — Audit cloud KMS key specifications and Terraform infrastructure
async fn handle_cloud_kms_audit(
    Json(req): Json<CloudKmsAuditRequest>,
) -> Json<crate::scanner::cloud_kms::CloudKmsAuditReport> {
    let report = tokio::task::spawn_blocking(move || {
        crate::scanner::cloud_kms::CloudKmsAuditor::audit_raw_content(&req.content)
    })
    .await
    .unwrap_or_else(|_| crate::scanner::cloud_kms::CloudKmsAuditor::audit_raw_content(""));
    Json(report)
}

#[derive(Debug, Deserialize)]
pub struct VaultLiveAuditRequest {
    pub vault_addr: String,
    #[serde(default)]
    pub mount: Option<String>,
}

/// POST /cloud-kms/vault-live — SSRF-validated live HashiCorp Vault Transit Engine key audit
/// (reads Vault token from `X-Vault-Token` request header; admin-only route).
async fn handle_cloud_kms_vault_live(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<VaultLiveAuditRequest>,
) -> Result<Json<crate::scanner::cloud_kms::CloudKmsAuditReport>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    let token = headers
        .get("x-vault-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let mount = req.mount.as_deref().unwrap_or("transit");
    let report = crate::scanner::cloud_kms::CloudKmsAuditor::audit_live_vault(&req.vault_addr, token, mount)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
    Ok(Json(report))
}

#[derive(Debug, Deserialize)]
pub struct DowngradeProbeRequest {
    pub target: String,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub strict: bool,
}

/// POST /downgrade — Live SSRF-validated TCP/TLS 1.3 post-quantum downgrade & middlebox tamper probe.
/// Never falls back to offline simulation unless caller explicitly sets `offline: true`.
async fn handle_downgrade(
    Json(req): Json<DowngradeProbeRequest>,
) -> Result<Json<crate::scanner::downgrade_sim::DowngradeSimulationReport>, (StatusCode, Json<serde_json::Value>)> {
    if req.target.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Target host is required" }))));
    }
    if req.offline {
        return Ok(Json(crate::scanner::downgrade_sim::DowngradeSimulator::simulate(&req.target, req.strict)));
    }
    match crate::scanner::downgrade_sim::DowngradeSimulator::probe_downgrade_live(&req.target).await {
        Ok(report) => Ok(Json(report)),
        Err(e) => Err((StatusCode::BAD_GATEWAY, Json(serde_json::json!({ "error": e })))),
    }
}

#[derive(Debug, Deserialize)]
pub struct PqcLatencyRequest {
    pub target: String,
    #[serde(default)]
    pub samples: Option<usize>,
    #[serde(default)]
    pub base_rtt_ms: Option<f64>,
    #[serde(default)]
    pub offline: bool,
}

/// POST /pqc-latency — Live SSRF-validated TLS 1.3 handshake latency profiler (X25519 vs X25519MLKEM768 vs ML-KEM-1024).
/// Never falls back to analytical RTT model unless caller explicitly sets `offline: true`.
async fn handle_pqc_latency(
    Json(req): Json<PqcLatencyRequest>,
) -> Result<Json<crate::scanner::pqc_latency_profiler::PqcLatencyProfileReport>, (StatusCode, Json<serde_json::Value>)> {
    if req.target.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Target host is required" }))));
    }
    let samples = req.samples.unwrap_or(5).clamp(3, 50);
    if req.offline {
        return Ok(Json(crate::scanner::pqc_latency_profiler::PqcLatencyProfiler::profile_endpoint(
            &req.target,
            samples,
            req.base_rtt_ms,
        )));
    }
    match crate::scanner::pqc_latency_profiler::PqcLatencyProfiler::profile_endpoint_live(&req.target, samples).await {
        Ok(report) => Ok(Json(report)),
        Err(e) => Err((StatusCode::BAD_GATEWAY, Json(serde_json::json!({ "error": e })))),
    }
}

#[derive(Debug, Deserialize)]
pub struct ConstantTimeRequest {
    #[serde(default)]
    pub routine: Option<String>,
    #[serde(default)]
    pub samples: Option<usize>,
    #[serde(default)]
    pub class0_samples: Option<Vec<f64>>,
    #[serde(default)]
    pub class1_samples: Option<Vec<f64>>,
    #[serde(default)]
    pub samples_text: Option<String>,
}

/// POST /constant-time — Empirical Dudect Welch's t-test over either caller-supplied external
/// cycle/ns timing traces OR live native FIPS 203/204 constant-time primitives.
async fn handle_constant_time(
    Json(req): Json<ConstantTimeRequest>,
) -> Result<Json<crate::scanner::constant_time::ConstantTimeReport>, (StatusCode, Json<serde_json::Value>)> {
    let routine = req.routine.unwrap_or_else(|| "PQCanary FIPS 203/204 Native Audit".to_string());
    if let (Some(c0), Some(c1)) = (req.class0_samples, req.class1_samples) {
        let eval = crate::scanner::constant_time::ConstantTimeVerifier::evaluate_samples(&routine, &c0, &c1);
        let status = match eval.verdict {
            crate::scanner::constant_time::TimingLeakageVerdict::DefiniteTimingLeak => "TIMING_SIDE_CHANNEL_DEFECTS_DETECTED",
            crate::scanner::constant_time::TimingLeakageVerdict::SuspectedTimingLeak => "SUSPECTED_TIMING_LEAKAGE",
            crate::scanner::constant_time::TimingLeakageVerdict::InsufficientSamples => "INCONCLUSIVE_INSUFFICIENT_SAMPLES",
            crate::scanner::constant_time::TimingLeakageVerdict::ConstantTimePass => "CONSTANT_TIME_VERIFIED_DUDECT_PASS",
        };
        return Ok(Json(crate::scanner::constant_time::ConstantTimeReport {
            target_binary_or_routine: format!("{} (external traces)", routine),
            overall_constant_time_status: status.to_string(),
            evaluations: vec![eval],
        }));
    }
    if let Some(raw_text) = req.samples_text {
        let eval = crate::scanner::constant_time::ConstantTimeVerifier::evaluate_samples_from_text(&routine, &raw_text)
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
        let status = match eval.verdict {
            crate::scanner::constant_time::TimingLeakageVerdict::DefiniteTimingLeak => "TIMING_SIDE_CHANNEL_DEFECTS_DETECTED",
            crate::scanner::constant_time::TimingLeakageVerdict::SuspectedTimingLeak => "SUSPECTED_TIMING_LEAKAGE",
            crate::scanner::constant_time::TimingLeakageVerdict::InsufficientSamples => "INCONCLUSIVE_INSUFFICIENT_SAMPLES",
            crate::scanner::constant_time::TimingLeakageVerdict::ConstantTimePass => "CONSTANT_TIME_VERIFIED_DUDECT_PASS",
        };
        return Ok(Json(crate::scanner::constant_time::ConstantTimeReport {
            target_binary_or_routine: format!("{} (external traces)", routine),
            overall_constant_time_status: status.to_string(),
            evaluations: vec![eval],
        }));
    }
    let samples = req.samples.unwrap_or(500).clamp(30, 10_000);
    let report = tokio::task::spawn_blocking(move || {
        crate::scanner::constant_time::ConstantTimeVerifier::audit_library(&routine, samples)
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": format!("Timing audit task failed: {}", e) }))))?;
    Ok(Json(report))
}

#[derive(Debug, Deserialize)]
pub struct IrScanRequest {
    pub path: Option<String>,
    pub file_name: Option<String>,
    pub ir_source: Option<String>,
    pub base64_class: Option<String>,
    pub base64_jar: Option<String>,
}

/// POST /ir/scan — Compiler-IR (LLVM `.ll` SSA) & JVM Bytecode (`.class`/`.jar`/`.war`) analysis.
async fn handle_ir_scan(
    State(state): State<Arc<AppState>>,
    Json(req): Json<IrScanRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    if let Some(ir_src) = req.ir_source {
        let fname = req.file_name.unwrap_or_else(|| "module.ll".to_string());
        let rep = tokio::task::spawn_blocking(move || {
            crate::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::analyze_ir(&fname, &ir_src)
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?;
        let findings = crate::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::to_comprehensive_findings(&rep);
        return Ok(Json(serde_json::json!({ "kind": "llvm_ir", "report": rep, "findings": findings })));
    }
    if let Some(b64_cls) = req.base64_class {
        let fname = req.file_name.unwrap_or_else(|| "App.class".to_string());
        let bytes = decode_strict_base64(&b64_cls)
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
        let rep = tokio::task::spawn_blocking(move || {
            crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_class_bytes(&fname, &bytes)
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
        let findings = crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&rep);
        return Ok(Json(serde_json::json!({ "kind": "jvm_class", "report": rep, "findings": findings })));
    }
    if let Some(b64_jar) = req.base64_jar {
        let fname = req.file_name.unwrap_or_else(|| "app.jar".to_string());
        let bytes = decode_strict_base64(&b64_jar)
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
        let rep = tokio::task::spawn_blocking(move || {
            crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_jar_bytes(&fname, &bytes)
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
        let findings = crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&rep);
        return Ok(Json(serde_json::json!({ "kind": "jvm_jar", "report": rep, "findings": findings })));
    }
    if let Some(p) = req.path {
        let safe = validate_existing_local_path(&p)
            .map_err(|e| (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": e.description }))))?;
        let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, (StatusCode, Json<serde_json::Value>)> {
            let path_obj = std::path::Path::new(&safe);
            let meta = std::fs::metadata(path_obj)
                .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
            if meta.is_file() {
                if meta.len() > 50 * 1024 * 1024 {
                    return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Artifact exceeds 50 MiB limit." }))));
                }
                let ext = path_obj.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
                if ext == "ll" {
                    let src = std::fs::read_to_string(path_obj)
                        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
                    let rep = crate::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::analyze_ir(&safe, &src);
                    let findings = crate::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::to_comprehensive_findings(&rep);
                    return Ok(serde_json::json!({ "kind": "llvm_ir", "report": rep, "findings": findings }));
                } else if ext == "class" {
                    let bytes = std::fs::read(path_obj)
                        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
                    let rep = crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_class_bytes(&safe, &bytes)
                        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
                    let findings = crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&rep);
                    return Ok(serde_json::json!({ "kind": "jvm_class", "report": rep, "findings": findings }));
                } else if ext == "jar" || ext == "war" {
                    let bytes = std::fs::read(path_obj)
                        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
                    let rep = crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_jar_bytes(&safe, &bytes)
                        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
                    let findings = crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&rep);
                    return Ok(serde_json::json!({ "kind": "jvm_jar", "report": rep, "findings": findings }));
                }
                return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Unsupported file extension; provide .ll, .class, .jar, or .war." }))));
            }
            let walker = crate::scanner::walker::MonorepoWalker::new(&safe);
            let mut ll_mods = Vec::new();
            let mut all_findings = Vec::new();
            for fp in walker.collect_files() {
                let ext = fp.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
                if let Ok(m) = std::fs::metadata(&fp) {
                    if m.len() > 20 * 1024 * 1024 { continue; }
                }
                if ext == "ll" {
                    if let Ok(src) = std::fs::read_to_string(&fp) {
                        ll_mods.push((fp.to_string_lossy().to_string(), src));
                    }
                } else if ext == "class" {
                    if let Ok(bytes) = std::fs::read(&fp) {
                        if let Ok(rep) = crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_class_bytes(&fp.to_string_lossy(), &bytes) {
                            all_findings.extend(crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&rep));
                        }
                    }
                } else if ext == "jar" || ext == "war" {
                    if let Ok(bytes) = std::fs::read(&fp) {
                        if let Ok(rep) = crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_jar_bytes(&fp.to_string_lossy(), &bytes) {
                            all_findings.extend(crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&rep));
                        }
                    }
                }
            }
            if !ll_mods.is_empty() {
                let rep = crate::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::analyze_modules(&ll_mods);
                all_findings.extend(crate::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::to_comprehensive_findings(&rep));
            }
            Ok(serde_json::json!({ "kind": "directory_ir_bytecode", "findings": all_findings }))
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))??;
        return Ok(Json(res));
    }
    Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Provide ir_source, base64_class, base64_jar, or path." }))))
}

#[derive(Debug, Deserialize)]
pub struct KeystoreScanRequest {
    pub path: Option<String>,
    pub file_name: Option<String>,
    pub base64_content: Option<String>,
    pub text_content: Option<String>,
}

/// POST /keystore/scan — Audit JKS/JCEKS/PKCS#12/PKCS#7/OpenSSH/K8s TLS Secret containers.
async fn handle_keystore_scan(
    State(state): State<Arc<AppState>>,
    Json(req): Json<KeystoreScanRequest>,
) -> Result<Json<crate::scanner::keystore_scanner::KeystoreAuditReport>, (StatusCode, Json<serde_json::Value>)> {
    if let Ok(mut m) = state.metrics.lock() { m.inc_api_request(); }
    if let Some(b64) = req.base64_content {
        let fname = req.file_name.unwrap_or_else(|| "keystore.jks".to_string());
        let bytes = decode_strict_base64(&b64)
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
        let rep = tokio::task::spawn_blocking(move || {
            crate::scanner::keystore_scanner::KeystoreScanner::scan_binary_keystore(&fname, &bytes)
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?;
        return Ok(Json(rep));
    }
    if let Some(text) = req.text_content {
        let fname = req.file_name.unwrap_or_else(|| "authorized_keys".to_string());
        let rep = tokio::task::spawn_blocking(move || {
            crate::scanner::keystore_scanner::KeystoreScanner::scan_text_keystore(std::path::Path::new(&fname), &text)
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))?;
        return Ok(Json(rep));
    }
    if let Some(p) = req.path {
        let safe = validate_existing_local_path(&p)
            .map_err(|e| (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": e.description }))))?;
        let rep = tokio::task::spawn_blocking(move || -> Result<crate::scanner::keystore_scanner::KeystoreAuditReport, (StatusCode, Json<serde_json::Value>)> {
            let meta = std::fs::metadata(&safe)
                .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
            if meta.len() > 50 * 1024 * 1024 {
                return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Keystore file exceeds 50 MiB limit." }))));
            }
            let bytes = std::fs::read(&safe)
                .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
            Ok(crate::scanner::keystore_scanner::KeystoreScanner::scan_binary_keystore(&safe, &bytes))
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))))??;
        return Ok(Json(rep));
    }
    Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Provide base64_content, text_content, or path." }))))
}

pub struct ApiDaemon;

impl ApiDaemon {
    /// Boots the physical TCP server on 0.0.0.0:8080.
    /// This function blocks forever and must be spawned inside a Tokio runtime.
    ///
    /// Environment variables:
    ///   PQCANARY_API_TOKEN      — Bearer token for authentication (optional)
    ///   PQCANARY_ALLOWED_ORIGINS — Comma-separated list of allowed CORS origins
    ///                             e.g. "https://pqcanary.iqumnov.com,http://localhost:3000"
    ///                             If unset, defaults to allowing localhost:3000 only.
    pub async fn start_server() -> Result<(), std::io::Error> {
        Self::start_server_on_port(8080).await
    }

    /// Boots the HTTP/REST server on the configured or safe default bind host.
    pub async fn start_server_on_port(port: u16) -> Result<(), std::io::Error> {
        Self::start_server_on_port_and_host(port, None).await
    }

    /// Boots the HTTP/REST server on `<host>:<port>` (or env `PQCANARY_BIND_ADDR`,
    /// defaulting to `0.0.0.0` when `PQCANARY_API_TOKEN` is set and `127.0.0.1` otherwise).
    pub async fn start_server_on_port_and_host(port: u16, host_override: Option<String>) -> Result<(), std::io::Error> {
        let api_token = std::env::var("PQCANARY_API_TOKEN")
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());

        let mut tenant_tokens = std::collections::HashMap::new();
        if let Ok(raw_tenants) = std::env::var("PQCANARY_TENANT_TOKENS") {
            for entry in raw_tenants.split(',') {
                if let Some((tid, tok)) = entry.split_once(':') {
                    let raw_tid = tid.trim();
                    let valid_tid = !raw_tid.is_empty()
                        && raw_tid.len() <= 64
                        && raw_tid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
                    let clean_tok = tok.trim();
                    if valid_tid && !clean_tok.is_empty() {
                        tenant_tokens.insert(raw_tid.to_ascii_lowercase(), clean_tok.to_string());
                    } else if !entry.trim().is_empty() {
                        eprintln!("PQCanary REST API: Ignoring malformed PQCANARY_TENANT_TOKENS entry '{}'", raw_tid);
                    }
                }
            }
        }

        let has_token = api_token.is_some() || !tenant_tokens.is_empty();
        if has_token {
            println!("PQCanary REST API: Bearer token authentication ENABLED ({} tenant-scoped tokens).", tenant_tokens.len());
        } else {
            println!("PQCanary REST API: WARNING — no PQCANARY_API_TOKEN set. Auth disabled; binding loopback 127.0.0.1 unless overridden.");
        }

        let state = Arc::new(AppState {
            api_token,
            tenant_tokens,
            metrics: Arc::new(Mutex::new(MetricsRegistry::new())),
        });

        let allowed_origins_str = std::env::var("PQCANARY_ALLOWED_ORIGINS")
            .unwrap_or_else(|_| "http://localhost:3000".to_string());

        let cors = if allowed_origins_str.trim() == "*" {
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
                .allow_headers([
                    HeaderName::from_static("authorization"),
                    HeaderName::from_static("content-type"),
                    HeaderName::from_static("accept"),
                    HeaderName::from_static("x-pqcanary-tenant"),
                ])
        } else {
            let origins: Vec<HeaderValue> = allowed_origins_str
                .split(',')
                .filter_map(|s| s.trim().parse().ok())
                .collect();
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
                .allow_headers([
                    HeaderName::from_static("authorization"),
                    HeaderName::from_static("content-type"),
                    HeaderName::from_static("accept"),
                    HeaderName::from_static("x-pqcanary-tenant"),
                ])
        };

        #[cfg_attr(not(feature = "experimental-models"), allow(unused_mut))]
        let mut app = Router::new()
            .route("/scan", post(handle_scan))
            .route("/scan/files", post(handle_scan_files))
            .route("/concolic", post(handle_concolic))
            .route("/hott/export", post(handle_hott_export))
            .route("/patch", post(handle_patch))
            .route("/cbom", post(handle_cbom))
            .route("/sarif", post(handle_sarif))
            .route("/probe", post(handle_probe))
            .route("/probe/ssh", post(handle_probe_ssh))
            .route("/downgrade", post(handle_downgrade))
            .route("/pqc-latency", post(handle_pqc_latency))
            .route("/constant-time", post(handle_constant_time))
            .route("/report", post(handle_report))
            .route("/cbom/audit", post(handle_cbom_audit))
            .route("/qramm", post(handle_qramm))
            .route("/audit/host", get(handle_audit_host))
            .route(
                "/binary/scan",
                post(handle_binary_scan).layer(axum::extract::DefaultBodyLimit::max(72 * 1024 * 1024)),
            )
            .route("/hndl/evaluate", post(handle_hndl_evaluate))
            .route("/runtime/processes", get(handle_runtime_processes))
            .route("/runtime/ingest", post(handle_runtime_ingest))
            .route("/dataflow", post(handle_dataflow))
            .route(
                "/ir/scan",
                post(handle_ir_scan).layer(axum::extract::DefaultBodyLimit::max(72 * 1024 * 1024)),
            )
            .route(
                "/keystore/scan",
                post(handle_keystore_scan).layer(axum::extract::DefaultBodyLimit::max(72 * 1024 * 1024)),
            )
            .route("/mtc/verify", post(handle_mtc_verify))
            .route("/acme/probe-live", post(handle_acme_probe_live))
            .route("/mesh/summary", get(handle_mesh_summary))
            .route("/mesh/nodes", get(handle_mesh_summary))
            .route("/mesh/tenants", get(handle_mesh_tenants))
            .route("/mesh/stream", get(handle_mesh_stream))
            .route("/mesh/register", post(handle_mesh_register))
            .route("/mesh/event", post(handle_mesh_event))
            .route("/mesh/sync", post(handle_mesh_sync))
            .route("/cloud-kms/audit", post(handle_cloud_kms_audit))
            .route("/cloud-kms/vault-live", post(handle_cloud_kms_vault_live))
            .route("/baseline/compare", post(handle_baseline_compare))
            .route("/diff", post(handle_diff))
            .route("/cbom/diff", post(handle_cbom_diff))
            .route("/classify", post(handle_classify))
            .route("/cognitive", post(handle_cognitive))
            .route("/sandbox", get(handle_sandbox))
            .route("/metrics", get(handle_metrics))
            .route("/rules", get(handle_rules))
            .route("/health", get(handle_health))
            .route("/version", get(handle_version));

        #[cfg(feature = "experimental-models")]
        {
            app = app
                .route("/thermodynamics", get(handle_thermodynamics))
                .route("/qpu/generate", post(handle_qpu_generate))
                .route("/qpu/simulate", post(handle_qpu_simulate))
                .route("/bio/parts", get(handle_bio_parts))
                .route("/decoherence/simulate", post(handle_decoherence_simulate));
        }

        // Static web assets serving attached BEFORE outer security_headers/cors layers so SPA assets receive full CSP + headers
        let web_dist_dirs = [
            std::env::var("PQCANARY_WEB_DIR").ok(),
            Some("/app/web_dist".to_string()),
            Some("/app/web/.output/public".to_string()),
            Some("./web/dist".to_string()),
            Some("./web/.output/public".to_string()),
            Some("../web/dist".to_string()),
            Some("../web/.output/public".to_string()),
        ];

        if let Some(dir) = web_dist_dirs.into_iter().flatten().find(|p| std::path::Path::new(p).exists()) {
            println!("PQCanary Web UI: Serving production web frontend from '{}'", dir);
            let index_path = format!("{}/index.html", dir);
            if std::path::Path::new(&index_path).exists() {
                let serve_dir = tower_http::services::ServeDir::new(&dir)
                    .fallback(tower_http::services::ServeFile::new(index_path));
                app = app.fallback_service(serve_dir);
            } else {
                let serve_dir = tower_http::services::ServeDir::new(&dir);
                app = app.fallback_service(serve_dir);
            }
        }

        let app = app
            .layer(middleware::from_fn_with_state(state.clone(), auth_middleware))
            .layer(cors)
            .layer(middleware::from_fn(security_headers_middleware))
            .layer(axum::extract::DefaultBodyLimit::max(25 * 1024 * 1024))
            .with_state(state);

        let default_host = if has_token { "0.0.0.0" } else { "127.0.0.1" };
        let bind_host = host_override
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .or_else(|| {
                std::env::var("PQCANARY_BIND_ADDR")
                    .ok()
                    .map(|h| h.trim().to_string())
                    .filter(|h| !h.is_empty())
            })
            .unwrap_or_else(|| default_host.to_string());
        let bind_addr = format!("{}:{}", bind_host, port);
        let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
        let actual_addr = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| bind_addr.clone());
        crate::scanner::mesh::FleetMeshBus::register_api_daemon(&actual_addr).await;
        let hb_addr = actual_addr.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(120));
            interval.tick().await;
            loop {
                interval.tick().await;
                crate::scanner::mesh::FleetMeshBus::register_api_daemon(&hb_addr).await;
            }
        });
        println!("PQCanary REST API Daemon listening on {}", actual_addr);
        println!("Endpoints:");
        println!("  POST /scan                  — scan directory, GitHub URL, or website");
        println!("  POST /scan/files            — batch scan in-memory file entries");
        println!("  POST /dataflow              — 8-language cross-file interprocedural crypto dataflow");
        println!("  POST /ir/scan               — Compiler-IR (LLVM .ll SSA) & JVM (.class/.jar/.war) bytecode analysis");
        println!("  POST /keystore/scan         — JKS/JCEKS/PKCS#12/PKCS#7/OpenSSH/K8s TLS Secret keystore audit");
        println!("  POST /runtime/ingest        — ingest live C LD_PRELOAD / JVM / eBPF JSONL telemetry");
        println!("  POST /mtc/verify            — verify IETF PLANTS Merkle Tree Certificate proofs");
        println!("  POST /acme/probe-live       — live HTTPS ACME RFC 8555 & RFC 9773 ARI directory probe");
        println!("  POST /downgrade             — live TCP/TLS 1.3 post-quantum downgrade resistance probe");
        println!("  POST /pqc-latency           — live empirical TLS 1.3 PQC handshake latency profiler");
        println!("  POST /constant-time         — empirical Dudect Welch's t-test (native or external traces)");
        println!("  POST /sarif                 — generate OASIS SARIF 2.1.0 output");
        println!("  POST /baseline/compare      — compare findings against baseline JSON/SARIF");
        println!("  POST /concolic              — Z3 concolic analysis of code snippet");
        println!("  POST /classify              — classify algorithm vs NIST PQC standards");
        println!("  POST /cognitive             — Halstead complexity metrics");
        println!("  GET  /sandbox               — formal linear memory safety sandbox");
        println!("  POST /hott/export           — export Lean 4 formal proof");
        println!("  POST /patch                 — generate automated remediation patch");
        println!("  POST /cbom                  — generate CycloneDX 1.7 CBOM");
        #[cfg(feature = "experimental-models")]
        {
            println!("  GET  /thermodynamics        — Landauer thermal side-channel report (experimental)");
            println!("  POST /qpu/generate          — generate OpenQASM 2.0 Grover circuit (experimental)");
            println!("  POST /qpu/simulate          — exact statevector quantum circuit simulation (experimental)");
            println!("  GET  /bio/parts             — iGEM BioBrick genetic logic gate parts (experimental)");
            println!("  POST /decoherence/simulate  — Lindblad density matrix simulation (experimental)");
        }
        println!("  GET  /metrics               — Prometheus metrics endpoint");
        println!("  GET  /health                — health check for load balancers");
        println!("  GET  /version               — API version and capabilities");
        axum::serve(listener, app).await
    }
}
