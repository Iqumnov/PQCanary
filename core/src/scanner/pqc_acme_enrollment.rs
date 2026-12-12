//! Post-Quantum Automated Certificate Management Environment (ACME RFC 8555, ARI RFC 9773 & EST RFC 7030)
//!
//! Provides BOTH:
//!   1. **Live ACME RFC 8555 & RFC 9773 (ARI) Directory Probing** (native async HTTPS with SSRF validation):
//!      queries live ACME CA directories, verifies active `Replay-Nonce` issuance via `HEAD newNonce`,
//!      detects RFC 9773 Renewal Information (`renewalInfo`) support, and audits `meta.profiles`
//!      for PQC / short-lived / MTC certificate profiles.
//!   2. **Real Cryptographically Signed NIST FIPS 204 ML-DSA PKCS#10 CSR Generation** (native OpenSSL 3.5+):
//!      generates real ML-DSA-65 / ML-DSA-87 private keys and self-verified PKCS#10 CSRs (RFC 2986 / RFC 9881),
//!      with clean fallback to an explicitly labeled unsigned ASN.1 DER structural template in offline/WASM builds.
//!   3. **Deployment Artifact Synthesis**: Kubernetes `cert-manager` ClusterIssuer CRDs, HashiCorp Vault
//!      PKI HCL roles, and RFC 7030 EST `/simpleenroll` HTTP payloads.
//!
//! Enforces `#![forbid(unsafe_code)]` with 100% memory safety.

use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AcmeChallengeType {
    Http01,
    Dns01,
    TlsAlpn01,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeOrderPayload {
    pub identifiers: Vec<String>,
    pub not_before_iso: String,
    pub not_after_iso: String,
    pub primary_pqc_algorithm: String,
    pub composite_classical_algorithm: String,
    pub challenge_type: AcmeChallengeType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealPqcCsrResult {
    pub domain: String,
    pub algorithm: String,
    pub csr_pem: String,
    pub signature_verified: bool,
    pub openssl_version: String,
    pub private_key_saved_path: Option<String>,
}

/// Real RFC 8555 ACME Account Key (ES256 / P-256) with RFC 7638 canonical JWK & SHA-256 Thumbprint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeAccountKey {
    pub alg: String,
    pub kty: String,
    pub crv: String,
    pub x_b64u: String,
    pub y_b64u: String,
    pub canonical_jwk_json: String,
    pub jwk_thumbprint_sha256: String,
    #[serde(skip_serializing)]
    pub private_key_pem: String,
    pub public_key_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeJwsResponse {
    pub url: String,
    pub http_status: u16,
    pub location: Option<String>,
    pub replay_nonce: Option<String>,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveAcmeDirectoryReport {
    pub directory_url: String,
    pub reachable: bool,
    pub http_status: u16,
    pub new_nonce_url: Option<String>,
    pub new_account_url: Option<String>,
    pub new_order_url: Option<String>,
    pub revoke_cert_url: Option<String>,
    pub key_change_url: Option<String>,
    pub renewal_info_url: Option<String>,
    pub ari_rfc9773_supported: bool,
    pub replay_nonce_verified: bool,
    pub profiles: Vec<String>,
    pub pqc_or_shortlived_profiles: Vec<String>,
    pub caa_identities: Vec<String>,
    pub cnsa20_readiness_notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcAcmeEnrollmentPlan {
    pub domain_name: String,
    pub primary_pqc_algorithm: String,
    pub acme_directory_url: String,
    pub acme_order_json: String,
    pub generated_pkcs10_csr_pem: String,
    pub generated_k8s_cert_manager_crd: String,
    pub generated_vault_acme_role_hcl: String,
    pub est_rfc7030_enroll_payload: String,
    pub cnsa20_compliance_status: String,
    pub deployment_steps: Vec<String>,
}

pub struct PqcAcmeEnrollmentEngine;

impl PqcAcmeEnrollmentEngine {
    fn sanitize_domain(raw: &str) -> String {
        let cleaned: String = raw
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
            .take(253)
            .collect();
        let trimmed = cleaned.trim_matches('.');
        if trimmed.is_empty() {
            "invalid.example.internal".to_string()
        } else {
            trimmed.to_string()
        }
    }

    fn sanitize_acme_url(raw: &str) -> (String, String) {
        let no_ctl: String = raw
            .trim()
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace())
            .collect();
        let normalized = if no_ctl.starts_with("https://") {
            no_ctl
        } else if let Some(rest) = no_ctl.strip_prefix("http://") {
            format!("https://{}", rest)
        } else if no_ctl.is_empty() {
            "https://acme.example.internal/directory".to_string()
        } else {
            format!("https://{}", no_ctl.trim_start_matches('/'))
        };
        let host = normalized
            .strip_prefix("https://")
            .unwrap_or(&normalized)
            .split('/')
            .next()
            .unwrap_or("acme.example.internal")
            .to_string();
        (normalized, host)
    }

    /// Generates a real, cryptographically signed NIST FIPS 204 ML-DSA-65 or ML-DSA-87 PKCS#10 CSR
    /// using local OpenSSL 3.5+ (`openssl genpkey` + `openssl req -new` + `openssl req -verify`).
    ///
    /// If `key_out_path` is `Some(path)`, writes the newly generated ML-DSA private key there with
    /// restrictive `0600` permissions on Unix; otherwise generates the CSR and immediately removes
    /// the ephemeral key material from disk.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate_real_pqc_csr(
        domain: &str,
        pqc_algo: &str,
        key_out_path: Option<&std::path::Path>,
    ) -> Result<RealPqcCsrResult, String> {
        let safe_domain = Self::sanitize_domain(domain);
        let algo_upper = pqc_algo.to_uppercase();
        let ossl_alg = if algo_upper.contains("87") {
            "ML-DSA-87"
        } else if algo_upper.contains("44") {
            "ML-DSA-44"
        } else {
            "ML-DSA-65"
        };

        let ver_out = std::process::Command::new("openssl")
            .arg("version")
            .output()
            .map_err(|e| format!("OpenSSL binary unavailable: {}", e))?;
        if !ver_out.status.success() {
            return Err("OpenSSL binary returned non-zero status".to_string());
        }
        let openssl_version = String::from_utf8_lossy(&ver_out.stdout).trim().to_string();

        let unique = format!(
            "pqcanary_acme_csr_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let tmp_dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&tmp_dir)
            .map_err(|e| format!("Failed to create temporary CSR workspace: {}", e))?;

        let key_path = tmp_dir.join("pqc_leaf.key.pem");
        let csr_path = tmp_dir.join("pqc_leaf.csr.pem");

        let result = (|| -> Result<RealPqcCsrResult, String> {
            let gen = std::process::Command::new("openssl")
                .args(["genpkey", "-algorithm", ossl_alg, "-out"])
                .arg(&key_path)
                .output()
                .map_err(|e| format!("Failed to invoke openssl genpkey: {}", e))?;
            if !gen.status.success() {
                return Err(format!(
                    "OpenSSL ({}) does not support {} key generation: {}",
                    openssl_version,
                    ossl_alg,
                    String::from_utf8_lossy(&gen.stderr).trim()
                ));
            }

            let subj = format!("/CN={}", safe_domain);
            let san = format!("subjectAltName=DNS:{}", safe_domain);
            let req = std::process::Command::new("openssl")
                .args(["req", "-new", "-key"])
                .arg(&key_path)
                .args(["-subj", &subj, "-addext", &san, "-out"])
                .arg(&csr_path)
                .output()
                .map_err(|e| format!("Failed to invoke openssl req: {}", e))?;
            if !req.status.success() {
                return Err(format!(
                    "OpenSSL PKCS#10 CSR signing failed: {}",
                    String::from_utf8_lossy(&req.stderr).trim()
                ));
            }

            let ver = std::process::Command::new("openssl")
                .args(["req", "-in"])
                .arg(&csr_path)
                .args(["-verify", "-noout"])
                .output()
                .map_err(|e| format!("Failed to invoke openssl req -verify: {}", e))?;
            if !ver.status.success() {
                return Err(format!(
                    "Generated {} CSR failed cryptographic self-signature verification: {}",
                    ossl_alg,
                    String::from_utf8_lossy(&ver.stderr).trim()
                ));
            }

            let csr_pem = std::fs::read_to_string(&csr_path)
                .map_err(|e| format!("Failed to read signed CSR PEM: {}", e))?
                .trim()
                .to_string();

            let mut saved_key_path = None;
            if let Some(dest) = key_out_path {
                let key_bytes = std::fs::read(&key_path)
                    .map_err(|e| format!("Failed to read generated key: {}", e))?;
                #[cfg(unix)]
                {
                    use std::io::Write;
                    use std::os::unix::fs::OpenOptionsExt;
                    let mut f = std::fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .mode(0o600)
                        .open(dest)
                        .map_err(|e| format!("Failed to open private key output path: {}", e))?;
                    f.write_all(&key_bytes)
                        .map_err(|e| format!("Failed to write private key: {}", e))?;
                }
                #[cfg(not(unix))]
                {
                    std::fs::write(dest, &key_bytes)
                        .map_err(|e| format!("Failed to write private key: {}", e))?;
                }
                saved_key_path = Some(dest.to_string_lossy().to_string());
            }

            Ok(RealPqcCsrResult {
                domain: safe_domain,
                algorithm: ossl_alg.to_string(),
                csr_pem,
                signature_verified: true,
                openssl_version,
                private_key_saved_path: saved_key_path,
            })
        })();

        // Always wipe temporary directory & ephemeral key file
        let _ = std::fs::remove_dir_all(&tmp_dir);
        result
    }

    /// Parses a raw ACME RFC 8555 / RFC 9773 directory JSON body into a structured readiness report.
    pub fn parse_acme_directory_json(
        directory_url: &str,
        http_status: u16,
        body: &str,
        replay_nonce_verified: bool,
    ) -> Result<LiveAcmeDirectoryReport, String> {
        let val: serde_json::Value = serde_json::from_str(body)
            .map_err(|e| format!("Invalid ACME directory JSON: {}", e))?;

        let get_str = |k: &str| val.get(k).and_then(|v| v.as_str()).map(|s| s.to_string());
        let new_nonce_url = get_str("newNonce");
        let new_account_url = get_str("newAccount");
        let new_order_url = get_str("newOrder");
        let revoke_cert_url = get_str("revokeCert");
        let key_change_url = get_str("keyChange");
        let renewal_info_url = get_str("renewalInfo");
        let ari_rfc9773_supported = renewal_info_url.is_some();

        let mut profiles = Vec::new();
        let mut pqc_or_shortlived = Vec::new();
        if let Some(prof_obj) = val.get("meta").and_then(|m| m.get("profiles")).and_then(|p| p.as_object()) {
            for (name, desc_val) in prof_obj {
                let desc = desc_val.as_str().unwrap_or("");
                profiles.push(if desc.is_empty() {
                    name.clone()
                } else {
                    format!("{}: {}", name, desc)
                });
                let low = format!("{} {}", name, desc).to_ascii_lowercase();
                if low.contains("pqc")
                    || low.contains("ml-dsa")
                    || low.contains("mldsa")
                    || low.contains("quantum")
                    || low.contains("mtc")
                    || low.contains("merkle")
                    || low.contains("shortlived")
                    || low.contains("short-lived")
                {
                    pqc_or_shortlived.push(name.clone());
                }
            }
        }
        profiles.sort();
        pqc_or_shortlived.sort();

        let mut caa_identities = Vec::new();
        if let Some(caa_arr) = val.get("meta").and_then(|m| m.get("caaIdentities")).and_then(|c| c.as_array()) {
            for item in caa_arr {
                if let Some(s) = item.as_str() {
                    caa_identities.push(s.to_string());
                }
            }
        }

        let mut notes = Vec::new();
        if ari_rfc9773_supported {
            notes.push("RFC 9773 ACME Renewal Information (ARI) endpoint advertised — supports automated short-lived & emergency PQC rotation.".to_string());
        } else {
            notes.push("RFC 9773 ARI (`renewalInfo`) NOT advertised by this ACME directory; configure shorter certificate lifetimes manually.".to_string());
        }
        if !pqc_or_shortlived.is_empty() {
            notes.push(format!("Detected PQC / short-lived ACME profiles: {}.", pqc_or_shortlived.join(", ")));
        } else {
            notes.push("No explicit PQC / MTC / short-lived ACME profile advertised in `meta.profiles`.".to_string());
        }
        if replay_nonce_verified {
            notes.push("Live `HEAD newNonce` returned an active RFC 8555 `Replay-Nonce` header.".to_string());
        }

        Ok(LiveAcmeDirectoryReport {
            directory_url: directory_url.to_string(),
            reachable: (200..300).contains(&http_status),
            http_status,
            new_nonce_url,
            new_account_url,
            new_order_url,
            revoke_cert_url,
            key_change_url,
            renewal_info_url,
            ari_rfc9773_supported,
            replay_nonce_verified,
            profiles,
            pqc_or_shortlived_profiles: pqc_or_shortlived,
            caa_identities,
            cnsa20_readiness_notes: notes,
        })
    }

    /// Parses an HTTPS ACME URL strictly with WHATWG `Url::parse` (rejecting backslashes,
    /// embedded credentials, and non-HTTPS schemes) and returns a pinned, SSRF-validated `reqwest::Client`.
    #[cfg(not(target_arch = "wasm32"))]
    async fn build_pinned_acme_client(raw_url: &str, timeout_secs: u64, ua: &str) -> Result<(String, reqwest::Client), String> {
        let trimmed = raw_url.trim();
        if trimmed.contains('\\') || trimmed.contains('\0') {
            return Err("ACME URL contains prohibited backslash or NUL character (SSRF defense).".to_string());
        }
        let parsed = reqwest::Url::parse(trimmed)
            .map_err(|e| format!("Invalid ACME HTTPS URL '{}': {}", trimmed, e))?;
        if parsed.scheme() != "https" {
            return Err(format!("ACME URL must use https:// scheme (got '{}://').", parsed.scheme()));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("Embedded credentials in ACME URL are prohibited (SSRF defense).".to_string());
        }
        let host = parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| "ACME URL missing valid hostname.".to_string())?
            .to_string();
        let port = parsed.port_or_known_default().unwrap_or(443);

        // Fail-closed async SSRF resolution + IP pinning (eliminates DNS-rebinding TOCTOU)
        let validated_addrs = crate::api::resolve_validated_addrs(&host, port).await?;
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(timeout_secs))
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(&host, &validated_addrs)
            .user_agent(ua)
            .build()
            .map_err(|e| format!("Failed to construct pinned HTTPS ACME client: {}", e))?;

        Ok((parsed.to_string(), client))
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn create_private_temp_dir(prefix: &str) -> Result<std::path::PathBuf, String> {
        let unique = format!(
            "{}_{}_{}",
            prefix,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let tmp_dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&tmp_dir)
            .map_err(|e| format!("Failed to create private temporary ACME workspace: {}", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(tmp_dir)
    }

    /// Performs a live, SSRF-validated, IP-pinned HTTPS ACME RFC 8555 directory + `HEAD newNonce` + RFC 9773 ARI probe.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn probe_acme_directory_live(directory_url: &str) -> Result<LiveAcmeDirectoryReport, String> {
        let (safe_url, client) = Self::build_pinned_acme_client(directory_url, 10, "PQCanary-ACME-Probe/0.1").await?;

        let resp = client
            .get(&safe_url)
            .send()
            .await
            .map_err(|e| format!("Failed to fetch ACME directory '{}': {}", safe_url, e))?;
        let status = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .map_err(|e| format!("Failed to read ACME directory response body: {}", e))?;

        let mut report = Self::parse_acme_directory_json(&safe_url, status, &body, false)?;

        // Probe `HEAD newNonce` using a freshly validated & IP-pinned HTTPS client (blocks attacker-redirected SSRF)
        if let Some(ref nonce_url) = report.new_nonce_url {
            if let Ok((safe_nonce_url, nonce_client)) =
                Self::build_pinned_acme_client(nonce_url, 10, "PQCanary-ACME-Probe/0.1").await
            {
                if let Ok(n_resp) = nonce_client.head(&safe_nonce_url).send().await {
                    if n_resp.headers().contains_key("replay-nonce") {
                        report.replay_nonce_verified = true;
                        report.cnsa20_readiness_notes.push(
                            "Live `HEAD newNonce` returned an active RFC 8555 `Replay-Nonce` header.".to_string(),
                        );
                    }
                }
            }
        }

        Ok(report)
    }

    /// RFC 4648 §5 Base64URL encoding without padding (required by RFC 7515 JWS / RFC 7638 JWK / RFC 8555 ACME).
    pub fn base64url_encode(input: &[u8]) -> String {
        Self::base64_encode(input)
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_string()
    }

    /// RFC 8555 §8.1 HTTP-01 Key Authorization (`token || "." || base64url(Thumbprint(accountKey))`).
    pub fn compute_http01_key_authorization(token: &str, jwk_thumbprint: &str) -> String {
        format!("{}.{}", token.trim(), jwk_thumbprint.trim())
    }

    /// RFC 8555 §8.4 DNS-01 `_acme-challenge.<domain>` TXT record value (`base64url(SHA-256(keyAuthorization))`).
    pub fn compute_dns01_txt_value(token: &str, jwk_thumbprint: &str) -> String {
        use sha2::{Digest, Sha256};
        let key_auth = Self::compute_http01_key_authorization(token, jwk_thumbprint);
        let digest = Sha256::digest(key_auth.as_bytes());
        Self::base64url_encode(&digest)
    }

    /// Generates a real NIST P-256 (ES256) ACME RFC 8555 Account Key via OpenSSL and computes
    /// its canonical RFC 7638 JWK and SHA-256 JWK Thumbprint.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate_es256_account_key() -> Result<AcmeAccountKey, String> {
        use sha2::{Digest, Sha256};

        let tmp_dir = Self::create_private_temp_dir("pqcanary_acme_acct")?;

        let sk_path = tmp_dir.join("acct.key.pem");
        let pk_pem_path = tmp_dir.join("acct.pub.pem");
        let pk_der_path = tmp_dir.join("acct.pub.der");

        let res = (|| -> Result<AcmeAccountKey, String> {
            let gen = std::process::Command::new("openssl")
                .args(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out"])
                .arg(&sk_path)
                .output()
                .map_err(|e| format!("Failed to invoke openssl genpkey EC P-256: {}", e))?;
            if !gen.status.success() {
                return Err(format!("OpenSSL P-256 keygen failed: {}", String::from_utf8_lossy(&gen.stderr)));
            }

            let pub_pem_cmd = std::process::Command::new("openssl")
                .args(["pkey", "-in"])
                .arg(&sk_path)
                .args(["-pubout", "-out"])
                .arg(&pk_pem_path)
                .output()
                .map_err(|e| format!("Failed to extract P-256 PEM public key: {}", e))?;
            if !pub_pem_cmd.status.success() {
                return Err("Failed to export P-256 public PEM".to_string());
            }

            let pub_der_cmd = std::process::Command::new("openssl")
                .args(["pkey", "-in"])
                .arg(&sk_path)
                .args(["-pubout", "-outform", "DER", "-out"])
                .arg(&pk_der_path)
                .output()
                .map_err(|e| format!("Failed to extract P-256 DER public key: {}", e))?;
            if !pub_der_cmd.status.success() {
                return Err("Failed to export P-256 public DER".to_string());
            }

            let der = std::fs::read(&pk_der_path)
                .map_err(|e| format!("Failed to read P-256 SPKI DER: {}", e))?;
            // Standard X.509 SPKI for uncompressed P-256 ends with 65-byte SEC1 point: 0x04 || x(32) || y(32)
            if der.len() < 65 || der[der.len() - 65] != 0x04 {
                return Err("Unexpected P-256 SPKI DER encoding (expected uncompressed SEC1 0x04 point)".to_string());
            }
            let pt = &der[der.len() - 65..];
            let x_b64u = Self::base64url_encode(&pt[1..33]);
            let y_b64u = Self::base64url_encode(&pt[33..65]);
            // RFC 7638 §3.2 exact lexicographically ordered canonical JSON (no whitespace)
            let canonical_jwk_json = format!(
                "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
                x_b64u, y_b64u
            );
            let thumb_bytes = Sha256::digest(canonical_jwk_json.as_bytes());
            let jwk_thumbprint_sha256 = Self::base64url_encode(&thumb_bytes);

            let private_key_pem = std::fs::read_to_string(&sk_path)
                .map_err(|e| format!("Failed to read account private key: {}", e))?;
            let public_key_pem = std::fs::read_to_string(&pk_pem_path)
                .map_err(|e| format!("Failed to read account public key: {}", e))?;

            Ok(AcmeAccountKey {
                alg: "ES256".to_string(),
                kty: "EC".to_string(),
                crv: "P-256".to_string(),
                x_b64u,
                y_b64u,
                canonical_jwk_json,
                jwk_thumbprint_sha256,
                private_key_pem,
                public_key_pem,
            })
        })();

        let _ = std::fs::remove_dir_all(&tmp_dir);
        res
    }

    /// Converts an ASN.1 DER ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`) into the
    /// fixed 64-byte IEEE P1363 `r(32B) || s(32B)` format mandated by RFC 7515 §3.4 (ES256).
    #[cfg(not(target_arch = "wasm32"))]
    fn der_ecdsa_sig_to_p1363(der: &[u8]) -> Result<[u8; 64], String> {
        if der.len() < 8 || der[0] != 0x30 {
            return Err("Invalid ASN.1 DER ECDSA signature header".to_string());
        }
        let mut idx = 2usize;
        if der[1] & 0x80 != 0 {
            let len_bytes = (der[1] & 0x7f) as usize;
            idx = 2 + len_bytes;
        }
        if idx + 2 > der.len() || der[idx] != 0x02 {
            return Err("Missing INTEGER r in DER ECDSA signature".to_string());
        }
        let r_len = der[idx + 1] as usize;
        idx += 2;
        if idx + r_len > der.len() {
            return Err("Truncated INTEGER r in DER ECDSA signature".to_string());
        }
        let r_slice = &der[idx..idx + r_len];
        idx += r_len;

        if idx + 2 > der.len() || der[idx] != 0x02 {
            return Err("Missing INTEGER s in DER ECDSA signature".to_string());
        }
        let s_len = der[idx + 1] as usize;
        idx += 2;
        if idx + s_len > der.len() {
            return Err("Truncated INTEGER s in DER ECDSA signature".to_string());
        }
        let s_slice = &der[idx..idx + s_len];

        let mut out = [0u8; 64];
        let copy_be32 = |src: &[u8], dst: &mut [u8]| -> Result<(), String> {
            let trimmed = src.iter().position(|&b| b != 0).map(|p| &src[p..]).unwrap_or(&[]);
            if trimmed.len() > 32 {
                return Err(format!("ECDSA scalar exceeds 32 bytes ({})", trimmed.len()));
            }
            dst[32 - trimmed.len()..].copy_from_slice(trimmed);
            Ok(())
        };
        copy_be32(r_slice, &mut out[0..32])?;
        copy_be32(s_slice, &mut out[32..64])?;
        Ok(out)
    }

    /// Converts a fixed 64-byte IEEE P1363 `r || s` ES256 JWS signature back into ASN.1 DER
    /// for independent cryptographic verification with OpenSSL.
    #[cfg(not(target_arch = "wasm32"))]
    fn p1363_to_der_ecdsa_sig(raw: &[u8]) -> Result<Vec<u8>, String> {
        if raw.len() != 64 {
            return Err(format!("ES256 raw signature must be 64 bytes, got {}", raw.len()));
        }
        let encode_int = |bytes: &[u8]| -> Vec<u8> {
            let trimmed = bytes.iter().position(|&b| b != 0).map(|p| &bytes[p..]).unwrap_or(&[0u8]);
            let mut val = Vec::with_capacity(trimmed.len() + 1);
            if trimmed[0] & 0x80 != 0 {
                val.push(0x00);
            }
            val.extend_from_slice(trimmed);
            Self::encode_der_tlv(0x02, &val)
        };
        let mut seq = encode_int(&raw[0..32]);
        seq.extend_from_slice(&encode_int(&raw[32..64]));
        Ok(Self::encode_der_tlv(0x30, &seq))
    }

    /// Signs a real RFC 7515 Flattened JSON Web Signature (ES256) for ACME RFC 8555 endpoints
    /// (`newAccount`, `newOrder`, `challenge`, `finalize`, `POST-as-GET` when `payload_json` is empty).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign_flattened_jws_es256(
        account_key: &AcmeAccountKey,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload_json: &str,
    ) -> Result<String, String> {
        let protected_val = if let Some(kid_url) = kid {
            serde_json::json!({
                "alg": "ES256",
                "kid": kid_url,
                "nonce": nonce,
                "url": url
            })
        } else {
            let jwk: serde_json::Value = serde_json::from_str(&account_key.canonical_jwk_json)
                .map_err(|e| format!("Invalid account JWK: {}", e))?;
            serde_json::json!({
                "alg": "ES256",
                "jwk": jwk,
                "nonce": nonce,
                "url": url
            })
        };
        let protected_b64u = Self::base64url_encode(protected_val.to_string().as_bytes());
        let payload_b64u = if payload_json.is_empty() {
            String::new() // RFC 8555 §6.3 POST-as-GET empty payload
        } else {
            Self::base64url_encode(payload_json.as_bytes())
        };
        let signing_input = format!("{}.{}", protected_b64u, payload_b64u);

        let tmp_dir = Self::create_private_temp_dir("pqcanary_jws")?;
        let sk_path = tmp_dir.join("acct.key.pem");
        let in_path = tmp_dir.join("signing_input.txt");
        let sig_path = tmp_dir.join("sig.der");

        let res = (|| -> Result<String, String> {
            std::fs::write(&sk_path, &account_key.private_key_pem)
                .map_err(|e| format!("Failed to stage key for JWS signing: {}", e))?;
            std::fs::write(&in_path, signing_input.as_bytes())
                .map_err(|e| format!("Failed to write JWS signing input: {}", e))?;

            let out = std::process::Command::new("openssl")
                .args(["dgst", "-sha256", "-sign"])
                .arg(&sk_path)
                .args(["-out"])
                .arg(&sig_path)
                .arg(&in_path)
                .output()
                .map_err(|e| format!("Failed to execute OpenSSL ES256 signing: {}", e))?;
            if !out.status.success() {
                return Err(format!("OpenSSL ES256 sign failed: {}", String::from_utf8_lossy(&out.stderr)));
            }
            let der_sig = std::fs::read(&sig_path)
                .map_err(|e| format!("Failed to read DER signature: {}", e))?;
            let raw64 = Self::der_ecdsa_sig_to_p1363(&der_sig)?;
            let sig_b64u = Self::base64url_encode(&raw64);

            Ok(serde_json::json!({
                "protected": protected_b64u,
                "payload": payload_b64u,
                "signature": sig_b64u
            })
            .to_string())
        })();

        let _ = std::fs::remove_dir_all(&tmp_dir);
        res
    }

    /// Cryptographically verifies a Flattened RFC 7515 ES256 JWS against `account_key.public_key_pem`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn verify_flattened_jws_es256(
        account_key: &AcmeAccountKey,
        jws_json: &str,
    ) -> Result<bool, String> {
        let val: serde_json::Value = serde_json::from_str(jws_json)
            .map_err(|e| format!("Invalid JWS JSON: {}", e))?;
        let protected = val.get("protected").and_then(|v| v.as_str()).ok_or("Missing 'protected'")?;
        let payload = val.get("payload").and_then(|v| v.as_str()).ok_or("Missing 'payload'")?;
        let sig_b64u = val.get("signature").and_then(|v| v.as_str()).ok_or("Missing 'signature'")?;

        let mut std_b64 = sig_b64u.replace('-', "+").replace('_', "/");
        while !std_b64.len().is_multiple_of(4) {
            std_b64.push('=');
        }
        let raw64 = crate::api::decode_strict_base64(&std_b64)?;
        let der_sig = Self::p1363_to_der_ecdsa_sig(&raw64)?;
        let signing_input = format!("{}.{}", protected, payload);

        let unique = format!(
            "pqcanary_jws_ver_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let tmp_dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&tmp_dir)
            .map_err(|e| format!("Failed to create JWS verify workspace: {}", e))?;
        let pk_path = tmp_dir.join("acct.pub.pem");
        let in_path = tmp_dir.join("signing_input.txt");
        let sig_path = tmp_dir.join("sig.der");

        let res = (|| -> Result<bool, String> {
            std::fs::write(&pk_path, &account_key.public_key_pem)
                .map_err(|e| format!("Failed to stage public key: {}", e))?;
            std::fs::write(&in_path, signing_input.as_bytes())
                .map_err(|e| format!("Failed to stage signing input: {}", e))?;
            std::fs::write(&sig_path, &der_sig)
                .map_err(|e| format!("Failed to stage DER sig: {}", e))?;

            let out = std::process::Command::new("openssl")
                .args(["dgst", "-sha256", "-verify"])
                .arg(&pk_path)
                .args(["-signature"])
                .arg(&sig_path)
                .arg(&in_path)
                .output()
                .map_err(|e| format!("Failed to invoke OpenSSL ES256 verify: {}", e))?;
            Ok(out.status.success())
        })();

        let _ = std::fs::remove_dir_all(&tmp_dir);
        res
    }

    /// Sends a real, SSRF-validated, IP-pinned, ES256 JWS-signed ACME RFC 8555 POST (`application/jose+json`)
    /// to a live ACME endpoint (`newAccount`, `newOrder`, `challenge`, `finalize`).
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn post_signed_acme_jws(
        account_key: &AcmeAccountKey,
        endpoint_url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload_json: &str,
    ) -> Result<AcmeJwsResponse, String> {
        let (safe_url, client) = Self::build_pinned_acme_client(endpoint_url, 15, "PQCanary-ACME-Client/0.1").await?;
        let jws_body = Self::sign_flattened_jws_es256(account_key, &safe_url, nonce, kid, payload_json)?;

        let resp = client
            .post(&safe_url)
            .header("Content-Type", "application/jose+json")
            .body(jws_body)
            .send()
            .await
            .map_err(|e| format!("ACME JWS POST to '{}' failed: {}", safe_url, e))?;

        let status = resp.status().as_u16();
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let replay_nonce = resp
            .headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let body = resp.text().await.unwrap_or_default();

        Ok(AcmeJwsResponse {
            url: safe_url,
            http_status: status,
            location,
            replay_nonce,
            body,
        })
    }

    /// Plans and generates an automated PQC ACME / EST certificate enrollment bundle.
    /// On native hosts with OpenSSL 3.5+, automatically generates and verifies a real
    /// cryptographically signed NIST FIPS 204 ML-DSA PKCS#10 CSR; on WASM or older OpenSSL
    /// hosts, falls back cleanly to an explicitly labeled unsigned ASN.1 DER structural template.
    pub fn plan_enrollment(
        domain: &str,
        pqc_algo: &str,
        acme_directory: &str,
        challenge_type: &str,
    ) -> PqcAcmeEnrollmentPlan {
        let safe_domain = Self::sanitize_domain(domain);
        let safe_k8s_slug = safe_domain.replace('.', "-");
        let (safe_acme_url, safe_est_host) = Self::sanitize_acme_url(acme_directory);

        let algo_upper = pqc_algo.to_uppercase();
        let is_mldsa87 = algo_upper.contains("87");
        let primary_pqc = if is_mldsa87 { "ML-DSA-87 (FIPS 204 Level 5)" } else { "ML-DSA-65 (FIPS 204 Level 3 / CNSA 2.0)" };
        let composite_classical = "ECDSA-P384 (RFC 10073 Dual-Signature Composite)";

        let c_type = match challenge_type.to_lowercase().as_str() {
            "dns" | "dns-01" => AcmeChallengeType::Dns01,
            "tls-alpn" | "tls-alpn-01" => AcmeChallengeType::TlsAlpn01,
            _ => AcmeChallengeType::Http01,
        };

        let (not_before_iso, not_after_iso) = Self::current_validity_window_iso(90);

        // Synthesize ACME RFC 8555 newOrder payload
        let order_json = format!(
            "{{\n  \"identifiers\": [\n    {{\"type\": \"dns\", \"value\": \"{}\"}}\n  ],\n  \"notBefore\": \"{}\",\n  \"notAfter\": \"{}\",\n  \"pqcExtensions\": {{\n    \"algorithm\": \"{}\",\n    \"compositeCompanion\": \"{}\",\n    \"cnsa20Mandate\": true\n  }}\n}}",
            safe_domain, not_before_iso, not_after_iso, primary_pqc, composite_classical
        );

        // Prefer real cryptographically signed FIPS 204 ML-DSA CSR on native OpenSSL 3.5+;
        // cleanly fall back to unsigned structural DER template on WASM or hosts without OpenSSL 3.5+.
        #[cfg(not(target_arch = "wasm32"))]
        let (csr_pem, csr_b64, compliance_status) = match Self::generate_real_pqc_csr(&safe_domain, pqc_algo, None) {
            Ok(real_csr) => {
                let b64: String = real_csr
                    .csr_pem
                    .lines()
                    .filter(|l| !l.starts_with("-----"))
                    .collect();
                (
                    real_csr.csr_pem,
                    b64,
                    format!(
                        "CRYPTOGRAPHICALLY_SIGNED_FIPS204_CSR: Real {} PKCS#10 CSR generated & self-verified via {} (ephemeral key wiped; use `--real-csr --key-out <path>` to persist key for CA submission)",
                        real_csr.algorithm, real_csr.openssl_version
                    ),
                )
            }
            Err(_) => {
                let csr_der = Self::generate_unsigned_pkcs10_template_der(&safe_domain, is_mldsa87);
                let b64 = Self::base64_encode(&csr_der);
                let pem = Self::der_to_pem(&csr_der);
                (
                    pem,
                    b64,
                    "UNSIGNED_CSR_TEMPLATE: Embeds NIST FIPS 204 ML-DSA OID & RFC 5280 SAN (requires HSM/OpenSSL 3.5+ signing before CA submission)".to_string(),
                )
            }
        };

        #[cfg(target_arch = "wasm32")]
        let (csr_pem, csr_b64, compliance_status) = {
            let csr_der = Self::generate_unsigned_pkcs10_template_der(&safe_domain, is_mldsa87);
            let b64 = Self::base64_encode(&csr_der);
            let pem = Self::der_to_pem(&csr_der);
            (
                pem,
                b64,
                "UNSIGNED_CSR_TEMPLATE: Embeds NIST FIPS 204 ML-DSA OID & RFC 5280 SAN (WASM offline build; sign via HSM/OpenSSL 3.5+ before CA submission)".to_string(),
            )
        };

        // Synthesize Kubernetes cert-manager ClusterIssuer manifest (companion ECDSA P-384 signer for composite transition)
        let k8s_crd = format!(
            "apiVersion: cert-manager.io/v1\n\
             kind: ClusterIssuer\n\
             metadata:\n\
               name: pqc-acme-issuer\n\
             spec:\n\
               acme:\n\
                 server: {}\n\
                 email: security@{}\n\
                 privateKeySecretRef:\n\
                   name: pqc-acme-account-key\n\
                 solvers:\n\
                 - {}:\n\
                     ingress:\n\
                       class: nginx\n\
                 # Target PQC leaf signature: {} (sign externally or via PQC-enabled issuer)\n\
             ---\n\
             apiVersion: cert-manager.io/v1\n\
             kind: Certificate\n\
             metadata:\n\
               name: {}-pqc-cert\n\
             spec:\n\
               secretName: {}-tls-pqc\n\
               issuerRef:\n\
                 name: pqc-acme-issuer\n\
                 kind: ClusterIssuer\n\
               commonName: {}\n\
               dnsNames:\n\
               - {}\n\
               privateKey:\n\
                 algorithm: ECDSA\n\
                 size: 384\n\
                 # Target FIPS 204 leaf key type when issuer CRD supports PQC natively: {}\n",
            safe_acme_url, safe_domain, match c_type {
                AcmeChallengeType::Dns01 => "dns01",
                AcmeChallengeType::TlsAlpn01 => "tlsAlpn01",
                AcmeChallengeType::Http01 => "http01",
            },
            if is_mldsa87 { "ML-DSA-87" } else { "ML-DSA-65" },
            safe_k8s_slug, safe_k8s_slug, safe_domain, safe_domain,
            if is_mldsa87 { "ML-DSA-87" } else { "ML-DSA-65" }
        );

        // Synthesize HashiCorp Vault ACME / PKI Role HCL
        let vault_hcl = format!(
            "# HashiCorp Vault Post-Quantum ACME Role Configuration\n\
             path \"pki_pqc/issue/{}\" {{\n\
               capabilities = [\"create\", \"update\"]\n\
             }}\n\n\
             resource \"vault_pki_secret_backend_role\" \"pqc_role\" {{\n\
               backend          = \"pki_pqc\"\n\
               name             = \"{}-role\"\n\
               ttl              = 7776000 # 90 days\n\
               max_ttl          = 15552000 # 180 days\n\
               allow_subdomains = true\n\
               allowed_domains  = [\"{}\"]\n\
               key_type         = \"{}\"\n\
               require_cn       = true\n\
             }}\n",
            safe_k8s_slug, safe_k8s_slug, safe_domain,
            if is_mldsa87 { "ml-dsa-87" } else { "ml-dsa-65" }
        );

        // Synthesize RFC 7030 EST /simpleenroll POST body
        let est_payload = format!(
            "POST /.well-known/est/simpleenroll HTTP/1.1\r\n\
             Host: {}\r\n\
             Content-Type: application/pkcs10\r\n\
             Content-Transfer-Encoding: base64\r\n\
             User-Agent: PQCanary-EST-Agent/1.0\r\n\r\n\
             {}\r\n",
            safe_est_host,
            csr_b64
        );

        let steps = vec![
            format!("Probe ACME directory '{}' for RFC 8555 endpoints, RFC 9773 ARI (`renewalInfo`), and PQC/short-lived profiles.", safe_acme_url),
            format!("Register ACME account key and submit `newOrder` for '{}' requesting '{}'.", safe_domain, primary_pqc),
            "Solve authorization challenge (HTTP-01 / DNS-01 / TLS-ALPN-01) and verify CAA policy records.".to_string(),
            format!("Generate persistent HSM or OpenSSL 3.5+ keypair (`pqcanary acme-enroll {} --real-csr --key-out leaf.key.pem`) and submit signed PKCS#10 CSR to `finalize`.", safe_domain),
            "Retrieve issued post-quantum certificate chain, monitor ARI renewal windows, and rotate ingress TLS secret.".to_string(),
        ];

        PqcAcmeEnrollmentPlan {
            domain_name: safe_domain,
            primary_pqc_algorithm: primary_pqc.to_string(),
            acme_directory_url: safe_acme_url,
            acme_order_json: order_json,
            generated_pkcs10_csr_pem: csr_pem,
            generated_k8s_cert_manager_crd: k8s_crd,
            generated_vault_acme_role_hcl: vault_hcl,
            est_rfc7030_enroll_payload: est_payload,
            cnsa20_compliance_status: compliance_status,
            deployment_steps: steps,
        }
    }

    /// Formats the enrollment plan as Markdown
    pub fn format_markdown(plan: &PqcAcmeEnrollmentPlan) -> String {
        let mut md = String::new();
        md.push_str("# Post-Quantum ACME (RFC 8555 / ARI RFC 9773) & EST (RFC 7030) Automated Enrollment Plan\n\n");
        md.push_str(&format!("* **Domain:** `{}`\n", plan.domain_name));
        md.push_str(&format!("* **Primary Algorithm:** `{}`\n", plan.primary_pqc_algorithm));
        md.push_str(&format!("* **ACME Directory:** `{}`\n", plan.acme_directory_url));
        md.push_str(&format!("* **Status:** **{}**\n\n", plan.cnsa20_compliance_status));

        md.push_str("### Kubernetes cert-manager ClusterIssuer & Certificate CRD\n\n```yaml\n");
        md.push_str(&plan.generated_k8s_cert_manager_crd);
        md.push_str("```\n\n");

        md.push_str("### HashiCorp Vault ACME / PKI Role HCL\n\n```hcl\n");
        md.push_str(&plan.generated_vault_acme_role_hcl);
        md.push_str("```\n\n");

        md.push_str("### ACME RFC 8555 newOrder Request Payload\n\n```json\n");
        md.push_str(&plan.acme_order_json);
        md.push_str("\n```\n\n");

        md.push_str("### Automated Execution Steps\n\n");
        for (i, s) in plan.deployment_steps.iter().enumerate() {
            md.push_str(&format!("{}. {}\n", i + 1, s));
        }

        md
    }

    /// Structural fallback for WASM / hosts without OpenSSL 3.5+: encodes an explicitly unsigned
    /// ASN.1 DER PKCS#10 CertificationRequest template with finalized NIST FIPS 204 OID and RFC 5280
    /// `SubjectAltName` (`2.5.29.17`) dNSName extension.
    fn generate_unsigned_pkcs10_template_der(domain: &str, is_mldsa87: bool) -> Vec<u8> {
        // 1. version: INTEGER 0
        let version = Self::encode_der_tlv(0x02, &[0x00]);

        // 2. subject: Name = SEQUENCE { SET { SEQUENCE { id-at-commonName, UTF8String(domain) } } }
        let cn_oid = [0x06, 0x03, 0x55, 0x04, 0x03]; // 2.5.4.3
        let cn_val = Self::encode_der_tlv(0x0C, domain.as_bytes());
        let mut atv = Vec::new();
        atv.extend_from_slice(&cn_oid);
        atv.extend_from_slice(&cn_val);
        let atv_seq = Self::encode_der_tlv(0x30, &atv);
        let rdn_set = Self::encode_der_tlv(0x31, &atv_seq);
        let subject = Self::encode_der_tlv(0x30, &rdn_set);

        // 3. subjectPKInfo: finalized NIST FIPS 204 CSOR OID + empty unsigned BIT STRING marker
        //   ML-DSA-65: 2.16.840.1.101.3.4.3.18
        //   ML-DSA-87: 2.16.840.1.101.3.4.3.19
        let alg_oid = if is_mldsa87 {
            vec![0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]
        } else {
            vec![0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]
        };
        let alg_id = Self::encode_der_tlv(0x30, &alg_oid);
        let spk_bitstring = Self::encode_der_tlv(0x03, &[0x00]);
        let mut spki_content = Vec::new();
        spki_content.extend_from_slice(&alg_id);
        spki_content.extend_from_slice(&spk_bitstring);
        let spki = Self::encode_der_tlv(0x30, &spki_content);

        // 4. attributes [0] IMPLICIT: PKCS#9 extensionRequest (1.2.840.113549.1.9.14)
        //    carrying RFC 5280 SubjectAltName (2.5.29.17) GeneralNames { dNSName [2] IA5String }
        let ext_req_oid = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E];
        let san_oid = [0x06, 0x03, 0x55, 0x1D, 0x11]; // 2.5.29.17 id-ce-subjectAltName
        let dns_general_name = Self::encode_der_tlv(0x82, domain.as_bytes()); // [2] IMPLICIT IA5String
        let general_names = Self::encode_der_tlv(0x30, &dns_general_name);
        let san_ext_val = Self::encode_der_tlv(0x04, &general_names);
        let mut ext_inner = Vec::new();
        ext_inner.extend_from_slice(&san_oid);
        ext_inner.extend_from_slice(&san_ext_val);
        let ext_seq = Self::encode_der_tlv(0x30, &ext_inner);
        let extensions_seq = Self::encode_der_tlv(0x30, &ext_seq);
        let ext_set = Self::encode_der_tlv(0x31, &extensions_seq);

        let mut attr_content = Vec::new();
        attr_content.extend_from_slice(&ext_req_oid);
        attr_content.extend_from_slice(&ext_set);
        let attr_seq = Self::encode_der_tlv(0x30, &attr_content);
        let attributes = Self::encode_der_tlv(0xA0, &attr_seq);

        // 5. CertificationRequestInfo = SEQUENCE { version, subject, subjectPKInfo, attributes }
        let mut cri_content = Vec::new();
        cri_content.extend_from_slice(&version);
        cri_content.extend_from_slice(&subject);
        cri_content.extend_from_slice(&spki);
        cri_content.extend_from_slice(&attributes);
        let cri = Self::encode_der_tlv(0x30, &cri_content);

        // 6. Empty unsigned signature BIT STRING marker
        let sig_bitstring = Self::encode_der_tlv(0x03, &[0x00]);

        // 7. CertificationRequest = SEQUENCE { cri, alg_id, sig_bitstring }
        let mut cr_content = Vec::new();
        cr_content.extend_from_slice(&cri);
        cr_content.extend_from_slice(&alg_id);
        cr_content.extend_from_slice(&sig_bitstring);
        Self::encode_der_tlv(0x30, &cr_content)
    }

    /// Formats DER bytes as RFC 7468 PEM with 64-character wrapped lines
    fn der_to_pem(der: &[u8]) -> String {
        let b64 = Self::base64_encode(der);
        let mut pem = String::from("-----BEGIN CERTIFICATE REQUEST-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE REQUEST-----");
        pem
    }

    /// Standard RFC 4648 Base64 encoder
    fn base64_encode(input: &[u8]) -> String {
        const CHARSET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        let mut i = 0;
        while i < input.len() {
            let b0 = input[i];
            let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
            let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };

            let idx0 = (b0 >> 2) as usize;
            let idx1 = (((b0 & 0x03) << 4) | (b1 >> 4)) as usize;
            let idx2 = (((b1 & 0x0f) << 2) | (b2 >> 6)) as usize;
            let idx3 = (b2 & 0x3f) as usize;

            out.push(CHARSET[idx0] as char);
            out.push(CHARSET[idx1] as char);
            if i + 1 < input.len() {
                out.push(CHARSET[idx2] as char);
            } else {
                out.push('=');
            }
            if i + 2 < input.len() {
                out.push(CHARSET[idx3] as char);
            } else {
                out.push('=');
            }
            i += 3;
        }
        out
    }

    /// Encodes ASN.1 DER Tag-Length-Value
    fn encode_der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(tag);
        let len = content.len();
        if len < 128 {
            out.push(len as u8);
        } else if len < 256 {
            out.push(0x81);
            out.push(len as u8);
        } else if len < 65536 {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        } else {
            out.push(0x83);
            out.push((len >> 16) as u8);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn current_validity_window_iso(days: u64) -> (String, String) {
        let now_secs = crate::current_unix_secs();
        let end_secs = now_secs.saturating_add(days.saturating_mul(86400));
        (Self::unix_secs_to_iso_date(now_secs), Self::unix_secs_to_iso_date(end_secs))
    }

    fn unix_secs_to_iso_date(secs: u64) -> String {
        let mut days = (secs / 86400) as u32;
        let rem = (secs % 86400) as u32;
        let hh = rem / 3600;
        let mm = (rem % 3600) / 60;
        let ss = rem % 60;
        let is_leap = |y: u32| (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
        let mut y = 1970u32;
        loop {
            let diy = if is_leap(y) { 366 } else { 365 };
            if days < diy { break; }
            days -= diy;
            y += 1;
        }
        let mdays = [31u32, if is_leap(y) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        let mut m = 1u32;
        for &md in &mdays {
            if days < md { break; }
            days -= md;
            m += 1;
        }
        format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, days + 1, hh, mm, ss)
    }
}
