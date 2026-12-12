//! PQCanary Enterprise HNDL Risk Engine & Migration Playbook Advisor
//!
//! Direct parity with IBM Quantum Safe Advisor & Remediator.
//! Implements Mosca's Theorem (X + Y > Z) for Harvest Now, Decrypt Later (HNDL) risk calculations,
//! regulatory compliance mapping (NIST FIPS 203/204, CNSA 2.0, OMB M-23-02),
//! and generates drop-in crypto-agility migration playbooks (Nginx, Envoy, OpenSSH, AWS KMS).

use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegulatoryTimeline {
    pub standard_name: String,
    pub authority: String,
    pub deadline_year: u32,
    pub compliance_status: String,
    pub mandatory_algorithm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataCategoryRisk {
    pub category: String,
    pub retention_years: u32,
    pub hndl_urgency: String, // "CRITICAL_IMMEDIATE" | "HIGH" | "MEDIUM" | "LOW"
    pub compromise_year: u32,
    pub exposure_impact: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationPlaybook {
    pub target_technology: String, // "Nginx Ingress Proxy", "Envoy Cloud Gateway", "OpenSSH Server", "Node.js Crypto"
    pub file_path_hint: String,
    pub description: String,
    pub configuration_content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HndlEvaluationReport {
    pub migration_time_years_x: f32,
    pub shelf_life_years_y: f32,
    pub quantum_threat_years_z: f32,
    pub mosca_theorem_satisfied: bool, // true if X + Y > Z (DANGER)
    pub hndl_criticality_index: f32,   // 0.0 .. 10.0
    pub overall_posture: String,
    pub estimated_year_of_compromise: u32,
    pub regulatory_timelines: Vec<RegulatoryTimeline>,
    pub data_category_risks: Vec<DataCategoryRisk>,
    pub migration_playbooks: Vec<MigrationPlaybook>,
}

pub struct HndlAdvisor;

impl HndlAdvisor {
    /// Evaluates HNDL exposure using Mosca's Theorem:
    /// X = Time to migrate infrastructure (years)
    /// Y = Shelf-life requirement of sensitive data (years)
    /// Z = Time until Cryptographically Relevant Quantum Computer (years, default: 6 years ~ 2032)
    pub fn evaluate_risk(migration_years: Option<f32>, shelf_life_years: Option<f32>, crqc_horizon_years: Option<f32>) -> HndlEvaluationReport {
        let x = migration_years.filter(|v| v.is_finite() && *v >= 0.0).unwrap_or(3.0);
        let y = shelf_life_years.filter(|v| v.is_finite() && *v >= 0.0).unwrap_or(10.0);
        let z = crqc_horizon_years.filter(|v| v.is_finite() && *v >= 0.0).unwrap_or(6.0);
        let current_year: u32 = {
            let secs = crate::current_unix_secs();
            let (yr, _, _, _, _, _) = crate::unix_secs_to_utc_ymdhms(if secs > 0 { secs } else { 1_767_225_600 });
            yr
        };

        let mosca_breached = (x + y) > z;
        let diff = (x + y) - z;
        let criticality = if diff <= 0.0 {
            1.5
        } else {
            (2.0 + (diff / 2.0)).min(10.0)
        };

        // Estimated year in which ciphertext captured today becomes decryptable by a CRQC.
        let est_compromise_year = (current_year as f32 + z).round().max(current_year as f32) as u32;

        let overall_posture = if !mosca_breached {
            "SAFE: Cryptographic migration and data shelf-life complete within quantum threat horizon.".to_string()
        } else if diff > 10.0 {
            "CRITICAL: Immediate HNDL exposure. Encrypted assets stored today will be readable before legal confidentiality obligations expire.".to_string()
        } else {
            "HIGH URGENCY: Active Harvest Now, Decrypt Later vulnerability window. Immediate PQC transition required.".to_string()
        };

        let regulatory_timelines = vec![
            RegulatoryTimeline {
                standard_name: "NSA / CISA / ONCD Dec 2026 Accelerated PQC & Agility Advisory".to_string(),
                authority: "NSA, CISA, and White House ONCD".to_string(),
                deadline_year: 2027,
                compliance_status: "Immediate PQC acceleration & multi-family crypto-agility following Dec 2026 AI cryptanalysis disclosures".to_string(),
                mandatory_algorithm: "Crypto-Agile Hybrid: FIPS 203 (ML-KEM) + FIPS 205 (SLH-DSA) / SP 800-208 (LMS/XMSS) / HQC fallback".to_string(),
            },
            RegulatoryTimeline {
                standard_name: "Cloudflare Project Quantum Leap & WebPKI Merkle Tree Certificates (Dec 3, 2026)".to_string(),
                authority: "Cloudflare / IETF PLANTS WG / NIST Dec 3 Statement".to_string(),
                deadline_year: 2027,
                compliance_status: "Q1 2027 MTC WebPKI launch & full PQC migration pulled forward to End of 2027; NIST accelerating legacy deprecation ahead of IR 8547".to_string(),
                mandatory_algorithm: "X25519MLKEM768 + Merkle Tree Certificates (MTC) / Hash-Based Diversity (SLH-DSA FIPS 205)".to_string(),
            },
            RegulatoryTimeline {
                standard_name: "Anthropic & OpenAI Frontier Security Cutover (Dec 5, 2026 Joint Statement)".to_string(),
                authority: "Frontier AI Labs Joint Cryptographic Disclosure".to_string(),
                deadline_year: 2027,
                compliance_status: "H1 2027 internal PQC migration triggered by AI-discovered legacy internet cryptography weaknesses".to_string(),
                mandatory_algorithm: "FIPS 203 (ML-KEM) + FIPS 204/205 Multi-Family Crypto-Agility".to_string(),
            },
            RegulatoryTimeline {
                standard_name: "NIST IR 8547 & SP 800-227 (Transition & KEM Mandates)".to_string(),
                authority: "National Institute of Standards and Technology (NIST)".to_string(),
                deadline_year: 2030,
                compliance_status: "Finalized Sep 2025 (SP 800-227) & Oct 2026 (IR 8547): deprecates classical RSA/ECDSA/DH past 2030 and disallows by 2035 (accelerated review Dec 2026)".to_string(),
                mandatory_algorithm: "FIPS 203 (ML-KEM) + FIPS 204 (ML-DSA) + FIPS 205 (SLH-DSA) + HQC backup".to_string(),
            },
            RegulatoryTimeline {
                standard_name: "Chrome Legacy ECDSA Root Sunset & WebPKI PQC Agility".to_string(),
                authority: "Google Chrome / CA/Browser Forum Root Store Programs".to_string(),
                deadline_year: 2027,
                compliance_status: "Chrome legacy ECDSA P-256 root trust cleanup starting March 15, 2027; Q1 2027 MTC & Q2 2027 PQC JWT transition".to_string(),
                mandatory_algorithm: "IETF PLANTS MTC + RFC 9881/9909/10073 Certificates + X25519MLKEM768".to_string(),
            },
            RegulatoryTimeline {
                standard_name: "NSA CNSA 2.0 (Commercial National Security Algorithm)".to_string(),
                authority: "National Security Agency (NSA / White House)".to_string(),
                deadline_year: 2030,
                compliance_status: "Mandatory for Web/Cloud Gateways by 2030".to_string(),
                mandatory_algorithm: "ML-KEM-1024 (FIPS 203) & ML-DSA-87 (FIPS 204)".to_string(),
            },
            RegulatoryTimeline {
                standard_name: "White House OMB M-23-02 Migration Mandate".to_string(),
                authority: "Office of Management and Budget (OMB)".to_string(),
                deadline_year: 2035,
                compliance_status: "Annual cryptographic inventory and prioritized migration".to_string(),
                mandatory_algorithm: "NIST FIPS 203 / 204 / 205".to_string(),
            },
            RegulatoryTimeline {
                standard_name: "NIST SP 800-53 Rev. 5 (Control SC-13 Cryptographic Protection)".to_string(),
                authority: "National Institute of Standards and Technology (NIST)".to_string(),
                deadline_year: 2028,
                compliance_status: "Federal and defense systems must deploy quantum-resilient algorithms".to_string(),
                mandatory_algorithm: "FIPS 203 (ML-KEM-768)".to_string(),
            },
            RegulatoryTimeline {
                standard_name: "Payment Card Industry (PCI-DSS v4.0.1 Cryptographic Agility)".to_string(),
                authority: "PCI Security Standards Council".to_string(),
                deadline_year: 2029,
                compliance_status: "Phase out deprecated classical RSA < 2048 and 3DES; establish PQC agility".to_string(),
                mandatory_algorithm: "AES-256-GCM + ML-KEM-768 Hybrid".to_string(),
            },
        ];

        // Compute dynamic compromise window per data category from Mosca's theorem:
        // harvest-now risk begins at max(current_year, crqc_year - retention_years)
        let crqc_year = current_year.saturating_add(z.round().max(0.0) as u32);
        let harvest_start = |retention: u32| -> u32 {
            crqc_year.saturating_sub(retention).max(current_year)
        };
        let urgency_for = |retention: u32| -> String {
            let margin = z - (x + retention as f32);
            if margin < -10.0 {
                "CRITICAL_IMMEDIATE".to_string()
            } else if margin < 0.0 {
                "HIGH".to_string()
            } else if margin < 3.0 {
                "MEDIUM".to_string()
            } else {
                "LOW".to_string()
            }
        };

        let data_category_risks = vec![
            DataCategoryRisk {
                category: "National Defense / Sovereign Secrets".to_string(),
                retention_years: 30,
                hndl_urgency: urgency_for(30),
                compromise_year: harvest_start(30),
                exposure_impact: "Classified military transmissions intercepted today are vulnerable to retrospective decryption.".to_string(),
                recommendation: "Deploy FIPS 203 ML-KEM-1024 immediately with stateful QKD or one-time pad backup.".to_string(),
            },
            DataCategoryRisk {
                category: "Healthcare & Genomic Records (HIPAA / GINA)".to_string(),
                retention_years: 25,
                hndl_urgency: urgency_for(25),
                compromise_year: harvest_start(25),
                exposure_impact: "Patient DNA sequences and lifelong clinical history will remain decipherable throughout patient lifespan.".to_string(),
                recommendation: "Re-encrypt electronic health records (EHR) databases with post-quantum envelope keys.".to_string(),
            },
            DataCategoryRisk {
                category: "Banking, Financial & Corporate M&A (PCI-DSS / FINRA)".to_string(),
                retention_years: 10,
                hndl_urgency: urgency_for(10),
                compromise_year: harvest_start(10),
                exposure_impact: "Long-term financial instruments, trading models, and corporate trade secrets exposed.".to_string(),
                recommendation: "Upgrade TLS 1.3 reverse proxies to hybrid X25519MLKEM768.".to_string(),
            },
            DataCategoryRisk {
                category: "Customer PII & Identity Verification (GDPR / CCPA)".to_string(),
                retention_years: 5,
                hndl_urgency: urgency_for(5),
                compromise_year: harvest_start(5),
                exposure_impact: "Stored passport scans, biometric data, and hashed passwords.".to_string(),
                recommendation: "Migrate key derivation functions to Argon2id and digital signatures to ML-DSA-65.".to_string(),
            },
            DataCategoryRisk {
                category: "Digital Assets & Blockchain Custody (secp256k1 ECDSA / Schnorr)".to_string(),
                retention_years: 20,
                hndl_urgency: urgency_for(20),
                compromise_year: harvest_start(20),
                exposure_impact: "Public keys exposed on-chain (reused addresses, Taproot/P2PK) are long-term targets for Shor's algorithm on future CRQCs; unaffected by recent theoretical lattice papers.".to_string(),
                recommendation: "Avoid address reuse, enforce crypto-agile custody abstractions, and plan migration toward hash-based (FIPS 205 SLH-DSA) or diversified PQC signature schemes.".to_string(),
            },
            DataCategoryRisk {
                category: "Ephemeral Web Sessions & Transient API Traffic".to_string(),
                retention_years: 1,
                hndl_urgency: urgency_for(1),
                compromise_year: harvest_start(1),
                exposure_impact: "Short-lived session cookies and transient payloads.".to_string(),
                recommendation: "Enable post-quantum key encapsulation on cloud CDN edge.".to_string(),
            },
        ];

        let migration_playbooks = vec![
            MigrationPlaybook {
                target_technology: "Nginx Ingress / Web Reverse Proxy".to_string(),
                file_path_hint: "/etc/nginx/conf.d/pqc_ssl.conf".to_string(),
                description: "Hardens Nginx with TLS 1.3 and NIST FIPS 203 hybrid ML-KEM key exchange curves.".to_string(),
                configuration_content: r#"# PQCanary Auto-Generated Post-Quantum Migration Playbook
# Target: Nginx 1.25+ built with OpenSSL 3.5+ / 3.6+ native PQC or BoringSSL

ssl_protocols TLSv1.3;
ssl_prefer_server_ciphers off;

# Enable Post-Quantum Hybrid Key Exchange Groups (RFC 10024 IANA standards)
ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:x25519:secp384r1;

# Quantum-Resistant Symmetric Cipher Suites (256-bit Grover Margin)
ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256;

ssl_session_cache shared:SSL:10m;
ssl_session_timeout 1d;
ssl_session_tickets off;

# HTTP Strict Transport Security (HSTS)
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
"#.to_string(),
            },
            MigrationPlaybook {
                target_technology: "Envoy Cloud-Native Gateway".to_string(),
                file_path_hint: "/etc/envoy/envoy.yaml".to_string(),
                description: "Configures Envoy Downstream & Upstream TLS Context for hybrid post-quantum cipher suites.".to_string(),
                configuration_content: r#"# PQCanary Envoy Gateway PQC Transport Socket Configuration
transport_socket:
  name: envoy.transport_sockets.tls
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
    common_tls_context:
      tls_params:
        tls_minimum_protocol_version: TLSv1_3
        tls_maximum_protocol_version: TLSv1_3
        cipher_suites:
          - TLS_AES_256_GCM_SHA384
          - TLS_CHACHA20_POLY1305_SHA256
        ecdh_curves:
          - X25519MLKEM768
          - SecP256r1MLKEM768
          - X25519
"#.to_string(),
            },
            MigrationPlaybook {
                target_technology: "OpenSSH Server Daemon".to_string(),
                file_path_hint: "/etc/ssh/sshd_config.d/99-pqc.conf".to_string(),
                description: "Enforces quantum-resistant hybrid KEX and modern host keys for secure shell access.".to_string(),
                configuration_content: r#"# PQCanary Hardened Post-Quantum OpenSSH Configuration
# Compatible with OpenSSH 9.0+ (sntrup761) & OpenSSH 9.9+/10.0+ (RFC 10042 ML-KEM)

KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,mlkem768nistp256-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512
"#.to_string(),
            },
        ];

        HndlEvaluationReport {
            migration_time_years_x: x,
            shelf_life_years_y: y,
            quantum_threat_years_z: z,
            mosca_theorem_satisfied: mosca_breached,
            hndl_criticality_index: (criticality * 10.0).round() / 10.0,
            overall_posture,
            estimated_year_of_compromise: est_compromise_year,
            regulatory_timelines,
            data_category_risks,
            migration_playbooks,
        }
    }
}
