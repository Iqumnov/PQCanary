//! Active Network SSH & Post-Quantum Cryptographic Handshake Probe
//!
//! Connects directly to remote SSH servers over TCP (default port 22), executing
//! the initial SSH 2.0 transport protocol handshake (RFC 4253):
//! 1. Exchanging client/server identification strings (e.g. `SSH-2.0-OpenSSH_9.6p1`).
//! 2. Parsing the binary `SSH_MSG_KEXINIT` packet (type 20).
//! 3. Extracting and analyzing offered Key Exchange (`kex_algorithms`) and host key algorithms.
//!
//! Evaluates whether the SSH endpoint supports Post-Quantum Hybrid KEX:
//! - `sntrup761x25519-sha512@openssh.com` (OpenSSH 9.0+ default hybrid)
//! - `mlkem768x25519-sha256` (NIST FIPS 203 hybrid draft)
//! - `mlkem768x25519-sha512`
//! - `frodo640aes-sha384`
//!
//! Or is restricted to classical algorithms vulnerable to Store-Now-Decrypt-Later
//! (`curve25519-sha256`, `ecdh-sha2-nistp256`, `diffie-hellman-group14-sha1`).

use std::time::Duration;
use tokio::net::TcpStream;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use crate::scanner::orchestrator::ComprehensiveFinding;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SshProbeResult {
    pub host: String,
    pub port: u16,
    pub server_banner: String,
    pub kex_algorithms: Vec<String>,
    pub host_key_algorithms: Vec<String>,
    pub ciphers_c2s: Vec<String>,
    pub is_post_quantum_safe: bool,
    pub pqc_kex_supported: Vec<String>,
    pub weak_kex_detected: Vec<String>,
    #[serde(default)]
    pub pqc_host_keys_supported: Vec<String>,
    #[serde(default)]
    pub weak_host_keys_detected: Vec<String>,
    #[serde(default)]
    pub weak_ciphers_detected: Vec<String>,
    #[serde(default)]
    pub ciphers_s2c: Vec<String>,
    #[serde(default)]
    pub macs_c2s: Vec<String>,
    #[serde(default)]
    pub macs_s2c: Vec<String>,
    #[serde(default)]
    pub supports_strict_kex: bool,
    #[serde(default)]
    pub terrapin_vulnerable: bool,
    pub rtt_ms: u128,
}

pub struct NetworkSshProbe;

impl NetworkSshProbe {
    /// Known Post-Quantum and Hybrid SSH Key Exchange algorithms.
    pub const PQC_KEX_ALGORITHMS: &'static [&'static str] = &[
        "sntrup761x25519-sha512@openssh.com",
        "mlkem768x25519-sha256",
        "mlkem768x25519-sha512",
        "mlkem768nistp256-sha256",
        "mlkem1024nistp384-sha384",
        "sntrup761x25519-sha512",
        "frodo640aes-sha384",
        "frodo976aes-sha384",
        "kyber512-sha256",
        "kyber768-sha384",
        "kyber1024-sha512",
    ];

    /// Deprecated or broken classical SSH Key Exchange algorithms.
    pub const WEAK_KEX_ALGORITHMS: &'static [&'static str] = &[
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1",
        "gss-gex-sha1-",
        "gss-group1-sha1-",
        "gss-group14-sha1-",
    ];

    /// Weak or deprecated SSH host key algorithms (RFC 8332 removed SHA-1 ssh-rsa; RFC 4253 ssh-dss broken).
    pub const WEAK_HOST_KEY_ALGORITHMS: &'static [&'static str] = &[
        "ssh-dss",
        "ssh-rsa",
        "ssh-dss-cert-v01@openssh.com",
        "ssh-rsa-cert-v01@openssh.com",
    ];

    /// Known PQC host key signature identifiers (draft / emerging OpenSSH / PQ-SSH).
    pub const PQC_HOST_KEY_PREFIXES: &'static [&'static str] = &[
        "ssh-mldsa",
        "mldsa",
        "ssh-slhdsa",
        "slh-dsa",
        "ssh-xmss",
        "ssh-hss",
        "dilithium",
    ];

    /// Deprecated or weak SSH symmetric ciphers (CBC modes, RC4, 3DES).
    pub const WEAK_CIPHERS: &'static [&'static str] = &[
        "3des-cbc",
        "arcfour",
        "arcfour128",
        "arcfour256",
        "blowfish-cbc",
        "cast128-cbc",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "rijndael-cbc@lysator.liu.se",
    ];

    /// Extracts host and port from target string (e.g. `ssh://git.example.com:2222` -> `("git.example.com", 2222)`).
    /// Strips schemes case-insensitively, blocks backslash authority confusion, and supports IPv6 brackets.
    pub fn parse_target(target: &str) -> (String, u16) {
        let trimmed = target.trim();
        let lower = trimmed.to_ascii_lowercase();
        let after_scheme = if lower.starts_with("ssh://") {
            &trimmed[6..]
        } else if lower.starts_with("https://") {
            &trimmed[8..]
        } else if lower.starts_with("http://") {
            &trimmed[7..]
        } else if lower.starts_with("git://") {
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
                let port = rest.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()).unwrap_or(22);
                return (host.to_string(), port);
            }
        }

        // If the entire clean string is a valid IPv6 address without brackets, do not split on colons
        if clean.parse::<std::net::Ipv6Addr>().is_ok() {
            return (clean.to_string(), 22);
        }

        if let Some((h, p)) = clean.split_once(':') {
            (h.to_string(), p.parse::<u16>().unwrap_or(22))
        } else {
            (clean.to_string(), 22)
        }
    }

    /// Performs live SSH 2.0 handshake probe against target host:port.
    pub async fn probe_endpoint(host: &str, port: u16) -> Result<SshProbeResult, String> {
        let validated_addrs = crate::api::resolve_validated_addrs(host, port).await
            .map_err(|e| format!("SSRF protection blocked probe to '{}': {}", host, e))?;

        let addr_display = if host.contains(':') && !host.starts_with('[') {
            format!("[{}]:{}", host, port)
        } else {
            format!("{}:{}", host, port)
        };
        let start_time = std::time::Instant::now();

        let stream = tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect(validated_addrs.as_slice()),
        )
        .await
        .map_err(|_| format!("Connection timeout to SSH endpoint {}", addr_display))?
        .map_err(|e| format!("Failed to connect to SSH endpoint {}: {}", addr_display, e))?;

        // Wrap stream in BufReader so banner lines AND coalesced KEXINIT binary packets share one buffer safely
        let mut reader = BufReader::new(stream);

        // 1. Read Server Identification Banner line-by-line (RFC 4253 Section 4.2 allows pre-banner lines)
        let mut clean_banner = String::new();
        let mut total_banner_bytes = 0usize;
        let mut line_buf = Vec::new();
        for _ in 0..32 {
            line_buf.clear();
            let remaining = 8192usize.saturating_sub(total_banner_bytes);
            if remaining == 0 {
                break;
            }
            let n = {
                let mut limited = (&mut reader).take(remaining as u64);
                tokio::time::timeout(Duration::from_secs(3), limited.read_until(b'\n', &mut line_buf))
                    .await
                    .map_err(|_| "SSH banner read timeout".to_string())?
                    .map_err(|e| format!("Failed to read SSH banner: {}", e))?
            };

            if n == 0 {
                break;
            }
            total_banner_bytes += n;
            let trimmed = String::from_utf8_lossy(&line_buf).trim().to_string();
            if trimmed.starts_with("SSH-") {
                clean_banner = trimmed;
                break;
            }
        }

        if !clean_banner.starts_with("SSH-") {
            return Err(format!("Invalid SSH protocol banner from {}: '{}'", addr_display, clean_banner));
        }

        // 2. Send Client Identification Banner
        let client_banner = format!("SSH-2.0-PQCanary_{}\r\n", env!("CARGO_PKG_VERSION"));
        reader.get_mut().write_all(client_banner.as_bytes()).await
            .map_err(|e| format!("Failed to write SSH client banner: {}", e))?;

        // 3. Read Server SSH_MSG_KEXINIT packet via the same BufReader (preserves coalesced bytes)
        let mut pkt_len_buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(3), reader.read_exact(&mut pkt_len_buf))
            .await
            .map_err(|_| "SSH packet length read timeout".to_string())?
            .map_err(|e| format!("Failed to read SSH packet length: {}", e))?;

        let packet_length = u32::from_be_bytes(pkt_len_buf) as usize;
        if packet_length == 0 || packet_length > 35000 {
            return Err(format!("Unreasonable SSH packet length: {}", packet_length));
        }

        let mut payload_buf = vec![0u8; packet_length];
        tokio::time::timeout(Duration::from_secs(3), reader.read_exact(&mut payload_buf))
            .await
            .map_err(|_| "SSH packet payload read timeout".to_string())?
            .map_err(|e| format!("Failed to read SSH packet payload: {}", e))?;

        let rtt_ms = start_time.elapsed().as_millis();

        Self::parse_kexinit_payload(&payload_buf, host, port, &clean_banner, rtt_ms)
    }

    /// Parses the raw body of an SSH_MSG_KEXINIT packet (excluding the 4-byte packet length).
    pub fn parse_kexinit_payload(
        payload: &[u8],
        host: &str,
        port: u16,
        server_banner: &str,
        rtt_ms: u128,
    ) -> Result<SshProbeResult, String> {
        if payload.len() < 18 {
            return Err("SSH_MSG_KEXINIT packet too short".to_string());
        }

        let padding_length = payload[0] as usize;
        let msg_type = payload[1];

        if msg_type != 20 {
            return Err(format!("Expected SSH_MSG_KEXINIT (20), received message type {}", msg_type));
        }

        // RFC 4253 §6: exclude trailing random_padding bytes before parsing name-lists
        let effective_end = payload.len().saturating_sub(padding_length);
        if effective_end < 18 {
            return Err("SSH_MSG_KEXINIT padding exceeds packet body length".to_string());
        }
        let body = &payload[..effective_end];

        // Skip 1 byte padding_len + 1 byte msg_type + 16 bytes cookie = 18 bytes
        let mut cursor = 18;

        let kex_algorithms = Self::read_name_list(body, &mut cursor)?;
        let host_key_algorithms = Self::read_name_list(body, &mut cursor)?;
        let ciphers_c2s = Self::read_name_list(body, &mut cursor)?;
        let ciphers_s2c = Self::read_name_list(body, &mut cursor).unwrap_or_default();
        let macs_c2s = Self::read_name_list(body, &mut cursor).unwrap_or_default();
        let macs_s2c = Self::read_name_list(body, &mut cursor).unwrap_or_default();

        let mut pqc_kex_supported = Vec::new();
        let mut weak_kex_detected = Vec::new();
        let mut supports_strict_kex = false;

        for algo in &kex_algorithms {
            let lower = algo.to_ascii_lowercase();
            // CVE-2023-48795 (Terrapin): servers MUST advertise kex-strict-s-v00@openssh.com
            if lower == "kex-strict-s-v00@openssh.com" {
                supports_strict_kex = true;
            }
            if Self::PQC_KEX_ALGORITHMS.iter().any(|&pqc| lower == pqc) {
                pqc_kex_supported.push(algo.clone());
            }
            if Self::WEAK_KEX_ALGORITHMS.iter().any(|&weak| lower == weak || lower.starts_with(weak)) {
                weak_kex_detected.push(algo.clone());
            }
        }

        let mut pqc_host_keys_supported = Vec::new();
        let mut weak_host_keys_detected = Vec::new();
        for hk in &host_key_algorithms {
            let lower = hk.to_ascii_lowercase();
            if Self::PQC_HOST_KEY_PREFIXES.iter().any(|&pfx| lower.contains(pfx)) {
                pqc_host_keys_supported.push(hk.clone());
            }
            if Self::WEAK_HOST_KEY_ALGORITHMS.iter().any(|&weak| lower == weak) {
                weak_host_keys_detected.push(hk.clone());
            }
        }

        let mut weak_ciphers_detected = Vec::new();
        let mut has_chacha = false;
        let mut has_cbc = false;
        for cipher in ciphers_c2s.iter().chain(ciphers_s2c.iter()) {
            let lower = cipher.to_ascii_lowercase();
            if lower == "chacha20-poly1305@openssh.com" {
                has_chacha = true;
            }
            if lower.ends_with("-cbc") {
                has_cbc = true;
            }
            if (Self::WEAK_CIPHERS.iter().any(|&weak| lower == weak) || lower.ends_with("-cbc"))
                && !weak_ciphers_detected.contains(cipher)
            {
                weak_ciphers_detected.push(cipher.clone());
            }
        }
        let has_etm_mac = macs_c2s.iter().chain(macs_s2c.iter()).any(|m| m.to_ascii_lowercase().ends_with("-etm@openssh.com"));
        // CVE-2023-48795 (Terrapin): affects servers lacking kex-strict-s-v00@openssh.com that offer
        // chacha20-poly1305@openssh.com OR (CBC cipher + EtM MAC).
        let terrapin_vulnerable = !supports_strict_kex && (has_chacha || (has_cbc && has_etm_mac));

        let is_post_quantum_safe = !pqc_kex_supported.is_empty() && weak_kex_detected.is_empty();

        Ok(SshProbeResult {
            host: host.to_string(),
            port,
            server_banner: server_banner.to_string(),
            kex_algorithms,
            host_key_algorithms,
            ciphers_c2s,
            is_post_quantum_safe,
            pqc_kex_supported,
            weak_kex_detected,
            pqc_host_keys_supported,
            weak_host_keys_detected,
            weak_ciphers_detected,
            ciphers_s2c,
            macs_c2s,
            macs_s2c,
            supports_strict_kex,
            terrapin_vulnerable,
            rtt_ms,
        })
    }

    /// Reads an SSH string/name-list: 4 bytes big-endian length followed by comma-separated ASCII string.
    fn read_name_list(data: &[u8], cursor: &mut usize) -> Result<Vec<String>, String> {
        let header_end = cursor.checked_add(4)
            .ok_or_else(|| "Integer overflow reading SSH name-list length".to_string())?;
        if header_end > data.len() {
            return Err("Unexpected end of SSH packet reading name-list length".to_string());
        }

        let len = u32::from_be_bytes([
            data[*cursor],
            data[*cursor + 1],
            data[*cursor + 2],
            data[*cursor + 3],
        ]) as usize;
        *cursor += 4;

        let content_end = cursor.checked_add(len)
            .ok_or_else(|| "Integer overflow reading SSH name-list contents".to_string())?;
        if content_end > data.len() {
            return Err("Unexpected end of SSH packet reading name-list contents".to_string());
        }

        let name_bytes = &data[*cursor..content_end];
        *cursor += len;

        let name_str = std::str::from_utf8(name_bytes)
            .map_err(|e| format!("Invalid UTF-8 in SSH name-list: {}", e))?;

        if name_str.trim().is_empty() {
            Ok(Vec::new())
        } else {
            Ok(name_str.split(',').map(|s| s.trim().to_string()).collect())
        }
    }

    /// Converts an SSH probe result into standard PQCanary findings for reporting.
    pub fn to_findings(probe: &SshProbeResult) -> Vec<ComprehensiveFinding> {
        let mut findings = Vec::new();
        let target_str = if probe.host.contains(':') && !probe.host.starts_with('[') {
            format!("ssh://[{}]:{}", probe.host, probe.port)
        } else {
            format!("ssh://{}:{}", probe.host, probe.port)
        };

        if probe.is_post_quantum_safe {
            findings.push(ComprehensiveFinding {
                file_path: target_str.clone(),
                vulnerability_class: "Post-Quantum Cryptographic SSH Transport (Verified)".to_string(),
                description: format!(
                    "Live SSH handshake with '{}' verified support for Post-Quantum Hybrid KEX: [{}]. Server is protected against quantum Store-Now-Decrypt-Later attacks.",
                    probe.server_banner, probe.pqc_kex_supported.join(", ")
                ),
                severity: "INFO".to_string(),
                line_number: 1,
                remediation: "OpenSSH Post-Quantum hybrid key exchange is active. Maintain modern OpenSSH 9.0+ configuration.".to_string(),
                rule_id: Some("PQC-SSH-PROBE-SAFE".to_string()),
                quantum_risk: Some("SAFE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Server: {} | PQC KEX: {}", probe.server_banner, probe.pqc_kex_supported.join(", "))),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-ssh-safe:{}:{}", probe.host, probe.pqc_kex_supported.first().unwrap_or(&"pqc".to_string()))),
            });
        } else if !probe.pqc_kex_supported.is_empty() {
            findings.push(ComprehensiveFinding {
                file_path: target_str.clone(),
                vulnerability_class: "Post-Quantum Cryptographic SSH Transport (Degraded by Legacy Weak KEX)".to_string(),
                description: format!(
                    "Live SSH handshake with '{}' advertises Post-Quantum Hybrid KEX [{}], but also enables weak legacy KEX [{}], allowing active downgrade attacks.",
                    probe.server_banner, probe.pqc_kex_supported.join(", "), probe.weak_kex_detected.join(", ")
                ),
                severity: "MEDIUM".to_string(),
                line_number: 1,
                remediation: "Remove weak SHA-1 / small-DH KEX algorithms from /etc/ssh/sshd_config so clients cannot be downgraded out of post-quantum KEX.".to_string(),
                rule_id: Some("PQC-SSH-PROBE-PARTIAL".to_string()),
                quantum_risk: Some("PARTIAL".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Server: {} | PQC KEX: {} | Weak KEX: {}", probe.server_banner, probe.pqc_kex_supported.join(", "), probe.weak_kex_detected.join(", "))),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-ssh-partial:{}:{}", probe.host, probe.port)),
            });
        } else {
            findings.push(ComprehensiveFinding {
                file_path: target_str.clone(),
                vulnerability_class: "Quantum-Vulnerable SSH Key Exchange (Store-Now-Decrypt-Later)".to_string(),
                description: format!(
                    "Live SSH handshake with '{}' revealed NO Post-Quantum Hybrid KEX algorithms. Server offers only classical key exchange (e.g. {}). Encrypted terminal sessions can be archived today and decrypted by a CRQC.",
                    probe.server_banner, probe.kex_algorithms.first().cloned().unwrap_or_else(|| "classical".to_string())
                ),
                severity: "HIGH".to_string(),
                line_number: 1,
                remediation: "Upgrade server to OpenSSH 9.9+/10.0 and ensure `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com` is enabled in /etc/ssh/sshd_config.".to_string(),
                rule_id: Some("PQC-SSH-PROBE-VULNERABLE".to_string()),
                quantum_risk: Some("VULNERABLE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Server: {} | Offered KEX: {}", probe.server_banner, probe.kex_algorithms.iter().take(4).cloned().collect::<Vec<_>>().join(", "))),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-ssh-vuln:{}:{}", probe.host, probe.port)),
            });
        }

        if !probe.weak_kex_detected.is_empty() {
            findings.push(ComprehensiveFinding {
                file_path: target_str.clone(),
                vulnerability_class: "Classically Broken SSH Key Exchange (SHA-1 / Small DH)".to_string(),
                description: format!(
                    "Server advertises obsolete, classically vulnerable SSH key exchange algorithms: [{}].",
                    probe.weak_kex_detected.join(", ")
                ),
                severity: "CRITICAL".to_string(),
                line_number: 1,
                remediation: "Immediately remove diffie-hellman-group1-sha1 and SHA-1 key exchange groups from sshd_config.".to_string(),
                rule_id: Some("PQC-SSH-WEAK-KEX".to_string()),
                quantum_risk: Some("VULNERABLE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Weak KEX: {}", probe.weak_kex_detected.join(", "))),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-ssh-weak:{}:{}", probe.host, probe.weak_kex_detected.join("-"))),
            });
        }

        if !probe.weak_host_keys_detected.is_empty() {
            findings.push(ComprehensiveFinding {
                file_path: target_str.clone(),
                vulnerability_class: "Deprecated SSH Host Key Signature Algorithm (SHA-1 RSA / DSA)".to_string(),
                description: format!(
                    "Server advertises broken classical SSH host key algorithms [{}] susceptible to SHA-1/small-field forgery.",
                    probe.weak_host_keys_detected.join(", ")
                ),
                severity: "HIGH".to_string(),
                line_number: 1,
                remediation: "Disable `ssh-rsa` and `ssh-dss` in `HostKeyAlgorithms` and `PubkeyAcceptedAlgorithms`; require `ssh-ed25519` or `rsa-sha2-512` while migrating to PQC host certificates.".to_string(),
                rule_id: Some("PQC-SSH-WEAK-HOSTKEY".to_string()),
                quantum_risk: Some("VULNERABLE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Weak HostKeys: {}", probe.weak_host_keys_detected.join(", "))),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-ssh-weak-hk:{}:{}", probe.host, probe.weak_host_keys_detected.join("-"))),
            });
        }

        if !probe.host_key_algorithms.is_empty() && probe.pqc_host_keys_supported.is_empty() {
            findings.push(ComprehensiveFinding {
                file_path: target_str.clone(),
                vulnerability_class: "Classical-Only SSH Server Authentication Host Keys".to_string(),
                description: format!(
                    "Server authenticates via classical host keys only [{}]; authentication signatures remain exposed to future CRQC impersonation once KEX is quantum-safe.",
                    probe.host_key_algorithms.join(", ")
                ),
                severity: "MEDIUM".to_string(),
                line_number: 1,
                remediation: "Prepare SSH CA & host key rotation plan toward ML-DSA/PQ-SSH host authentication drafts when OpenSSH/vendor support lands.".to_string(),
                rule_id: Some("PQC-SSH-HOSTKEY-CLASSICAL".to_string()),
                quantum_risk: Some("VULNERABLE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("HostKeys: {}", probe.host_key_algorithms.join(", "))),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-ssh-hk-classical:{}:{}", probe.host, probe.port)),
            });
        }

        if probe.terrapin_vulnerable {
            findings.push(ComprehensiveFinding {
                file_path: target_str.clone(),
                vulnerability_class: "SSH Prefix Truncation Vulnerability (CVE-2023-48795 Terrapin)".to_string(),
                description: format!(
                    "SSH endpoint '{}' offers chacha20-poly1305@openssh.com or CBC+EtM without advertising strict KEX (`kex-strict-s-v00@openssh.com`).",
                    probe.server_banner
                ),
                severity: "HIGH".to_string(),
                line_number: 1,
                remediation: "Upgrade OpenSSH to >= 9.6 (or enable strict KEX countermeasure `kex-strict-s-v00@openssh.com`) and disable CBC/EtM combinations.".to_string(),
                rule_id: Some("PQC-SSH-TERRAPIN-CVE-2023-48795".to_string()),
                quantum_risk: Some("VULNERABLE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Server: {} | strict_kex: false", probe.server_banner)),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-ssh-terrapin:{}:{}", probe.host, probe.port)),
            });
        }

        if !probe.weak_ciphers_detected.is_empty() {
            findings.push(ComprehensiveFinding {
                file_path: target_str,
                vulnerability_class: "Weak or Terrapin-Exposed SSH Symmetric Cipher (CBC / RC4 / 3DES)".to_string(),
                description: format!(
                    "Server offers deprecated or CBC-mode SSH ciphers [{}] vulnerable to padding-oracle, 64-bit block, or truncation attacks.",
                    probe.weak_ciphers_detected.join(", ")
                ),
                severity: "HIGH".to_string(),
                line_number: 1,
                remediation: "Restrict `Ciphers` in `/etc/ssh/sshd_config` to `aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr` (avoid CBC, 3DES, arcfour).".to_string(),
                rule_id: Some("PQC-SSH-WEAK-CIPHER".to_string()),
                quantum_risk: Some("VULNERABLE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Weak Ciphers: {}", probe.weak_ciphers_detected.join(", "))),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-ssh-weak-cipher:{}:{}", probe.host, probe.weak_ciphers_detected.join("-"))),
            });
        }

        findings
    }
}
