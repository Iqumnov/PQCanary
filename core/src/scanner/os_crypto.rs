//! Native Host & Container OS Cryptographic Environment Auditor
//!
//! Inspects the host operating system's installed cryptographic runtimes, dynamic libraries,
//! OpenSSL / LibreSSL engines, and system trust stores to evaluate whether the host environment
//! possesses native Post-Quantum Cryptography (PQC) capabilities or remains bound to legacy classical cryptography.

#[cfg(not(target_arch = "wasm32"))]
use std::process::Command;
use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemCryptoLibrary {
    pub name: String,
    pub path: String,
    pub detected: bool,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostCryptoAuditReport {
    pub os_name: String,
    pub os_family: String,
    pub arch: String,
    pub openssl_detected: bool,
    pub openssl_version: Option<String>,
    pub openssl_pqc_ready: bool,
    pub system_crypto_libraries: Vec<SystemCryptoLibrary>,
    pub trust_store_path: Option<String>,
    pub quantum_readiness_posture: String, // "QUANTUM_RESILIENT", "TRANSITIONING", "LEGACY_AT_RISK"
    pub recommendations: Vec<String>,
}

pub struct OsCryptoAuditor;

impl OsCryptoAuditor {
    /// Perform a deep cryptographic inspection of the local host system environment.
    pub fn audit_host() -> HostCryptoAuditReport {
        #[cfg(target_arch = "wasm32")]
        {
            HostCryptoAuditReport {
                os_name: "wasm32".to_string(),
                os_family: "browser".to_string(),
                arch: "wasm32".to_string(),
                openssl_detected: false,
                openssl_version: None,
                openssl_pqc_ready: false,
                system_crypto_libraries: Vec::new(),
                trust_store_path: None,
                quantum_readiness_posture: "UNSUPPORTED_ON_WASM".to_string(),
                recommendations: vec!["Run `pqcanary` native CLI on host Linux/macOS/Windows to inspect kernel /proc/crypto, TPM, and shared libraries.".to_string()],
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        Self::audit_host_native()
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn audit_host_native() -> HostCryptoAuditReport {
        let os_family = std::env::consts::FAMILY.to_string();
        let os_name = std::env::consts::OS.to_string();
        let arch = std::env::consts::ARCH.to_string();

        let mut libraries = Vec::new();
        let mut recommendations = Vec::new();

        // 1. Probe for OpenSSL binary and version
        let (openssl_detected, openssl_version, openssl_pqc_ready) = Self::probe_openssl(&mut libraries);

        // 2. Probe platform-specific cryptographic system libraries & kernel interfaces
        Self::probe_platform_libraries(&os_name, &mut libraries);

        // 3. Locate system root trust store
        let trust_store_path = Self::locate_system_trust_store(&os_name);

        // 4. Formulate recommendations and calculate quantum posture
        let posture = if openssl_pqc_ready {
            "QUANTUM_RESILIENT".to_string()
        } else if openssl_detected {
            recommendations.push("Host OpenSSL does not support native NIST FIPS 203 ML-KEM or OQS provider. Upgrade to OpenSSL 3.5+ native PQC or install `oqs-provider`.".to_string());
            "TRANSITIONING".to_string()
        } else {
            recommendations.push("No standard OpenSSL runtime detected in PATH. Ensure TLS termination proxies support hybrid post-quantum key exchange.".to_string());
            "LEGACY_AT_RISK".to_string()
        };

        if os_name == "windows" {
            recommendations.push("Ensure Windows CNG (Cryptography Next Generation) and Schannel are updated for post-quantum TLS 1.3 curve support.".to_string());
        }

        HostCryptoAuditReport {
            os_name,
            os_family,
            arch,
            openssl_detected,
            openssl_version,
            openssl_pqc_ready,
            system_crypto_libraries: libraries,
            trust_store_path,
            quantum_readiness_posture: posture,
            recommendations,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn probe_openssl(libraries: &mut Vec<SystemCryptoLibrary>) -> (bool, Option<String>, bool) {
        let output = Command::new("openssl")
            .arg("version")
            .output();

        match output {
            Ok(out) if out.status.success() => {
                let ver_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let lower = ver_str.to_lowercase();
                let mut is_pqc = lower.contains("oqs") || lower.contains("mlkem") || lower.contains("kyber") || lower.contains("pqc");
                let mut pqc_caps = Vec::new();

                if let Ok(kems) = Command::new("openssl").args(["list", "-kem-algorithms"]).output() {
                    if kems.status.success() {
                        let kem_txt = String::from_utf8_lossy(&kems.stdout).to_lowercase();
                        if kem_txt.contains("ml-kem") || kem_txt.contains("mlkem") || kem_txt.contains("kyber") {
                            is_pqc = true;
                            pqc_caps.push("ML-KEM");
                        }
                    }
                }
                if let Ok(sigs) = Command::new("openssl").args(["list", "-signature-algorithms"]).output() {
                    if sigs.status.success() {
                        let sig_txt = String::from_utf8_lossy(&sigs.stdout).to_lowercase();
                        if sig_txt.contains("ml-dsa") || sig_txt.contains("mldsa") {
                            is_pqc = true;
                            pqc_caps.push("ML-DSA");
                        }
                        if sig_txt.contains("slh-dsa") || sig_txt.contains("slhdsa") {
                            is_pqc = true;
                            pqc_caps.push("SLH-DSA");
                        }
                    }
                }
                if !is_pqc {
                    if let Ok(prov) = Command::new("openssl").args(["list", "-providers"]).output() {
                        if prov.status.success() {
                            let prov_txt = String::from_utf8_lossy(&prov.stdout).to_lowercase();
                            if prov_txt.contains("oqsprovider") || prov_txt.contains("oqs provider") {
                                is_pqc = true;
                                pqc_caps.push("oqsprovider");
                            }
                        }
                    }
                }

                let resolved_path = std::env::var("PATH")
                    .ok()
                    .and_then(|p| {
                        p.split(':').map(|dir| std::path::Path::new(dir).join("openssl")).find(|cand| cand.is_file())
                    })
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|| "PATH/openssl".to_string());

                let details = if pqc_caps.is_empty() {
                    ver_str.clone()
                } else {
                    format!("{} [PQC: {}]", ver_str, pqc_caps.join(", "))
                };

                libraries.push(SystemCryptoLibrary {
                    name: "OpenSSL CLI Runtime".to_string(),
                    path: resolved_path,
                    detected: true,
                    details,
                });

                (true, Some(ver_str), is_pqc)
            }
            _ => {
                libraries.push(SystemCryptoLibrary {
                    name: "OpenSSL CLI Runtime".to_string(),
                    path: "PATH/openssl".to_string(),
                    detected: false,
                    details: "Not found in system PATH".to_string(),
                });
                (false, None, false)
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn probe_platform_libraries(os: &str, libraries: &mut Vec<SystemCryptoLibrary>) {
        if os == "windows" {
            let win_dir = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".to_string());
            let bcrypt_path = format!("{}\\System32\\bcrypt.dll", win_dir);
            let schannel_path = format!("{}\\System32\\schannel.dll", win_dir);
            let ncrypt_path = format!("{}\\System32\\ncrypt.dll", win_dir);

            libraries.push(SystemCryptoLibrary {
                name: "Windows CNG Core (bcrypt.dll)".to_string(),
                path: bcrypt_path.clone(),
                detected: std::path::Path::new(&bcrypt_path).exists(),
                details: "Windows Cryptography Next Generation Kernel Primitive Provider".to_string(),
            });

            libraries.push(SystemCryptoLibrary {
                name: "Windows Secure Channel (schannel.dll)".to_string(),
                path: schannel_path.clone(),
                detected: std::path::Path::new(&schannel_path).exists(),
                details: "Windows Security Support Provider (SSP) for TLS/SSL Handshakes".to_string(),
            });

            libraries.push(SystemCryptoLibrary {
                name: "Windows Key Storage Provider (ncrypt.dll)".to_string(),
                path: ncrypt_path.clone(),
                detected: std::path::Path::new(&ncrypt_path).exists(),
                details: "Windows Cryptographic Hardware and Software Key Storage Provider".to_string(),
            });
        } else {
            let lib_names = [
                ("libcrypto.so", &["libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so"][..]),
                ("libssl.so", &["libssl.so.3", "libssl.so.1.1", "libssl.so"]),
                ("libgnutls.so", &["libgnutls.so.30", "libgnutls.so"]),
                ("libsodium.so", &["libsodium.so.23", "libsodium.so.26", "libsodium.so"]),
                ("libgcrypt.so", &["libgcrypt.so.20", "libgcrypt.so"]),
                ("libnss3.so", &["libnss3.so"]),
                ("oqsprovider.so", &["ossl-modules/oqsprovider.so", "oqsprovider.so"]),
            ];
            let search_dirs = [
                "/usr/lib/x86_64-linux-gnu",
                "/lib/x86_64-linux-gnu",
                "/usr/lib/aarch64-linux-gnu",
                "/lib/aarch64-linux-gnu",
                "/usr/lib64",
                "/lib64",
                "/usr/lib",
                "/lib",
            ];

            for (name, aliases) in lib_names {
                let mut found_path: Option<String> = None;
                for dir in search_dirs {
                    for alias in aliases {
                        let cand = format!("{}/{}", dir, alias);
                        if std::path::Path::new(&cand).exists() {
                            found_path = Some(cand);
                            break;
                        }
                    }
                    if found_path.is_some() {
                        break;
                    }
                }
                libraries.push(SystemCryptoLibrary {
                    name: name.to_string(),
                    path: found_path.clone().unwrap_or_else(|| format!("/usr/lib/{}", name)),
                    detected: found_path.is_some(),
                    details: if found_path.is_some() {
                        "Installed system shared library".to_string()
                    } else {
                        "Not found in standard multiarch library paths".to_string()
                    },
                });
            }

            if let Ok(proc_crypto) = std::fs::read_to_string("/proc/crypto") {
                let cipher_count = proc_crypto.lines().filter(|l| l.starts_with("name")).count();
                libraries.push(SystemCryptoLibrary {
                    name: "Linux Kernel Crypto API (/proc/crypto)".to_string(),
                    path: "/proc/crypto".to_string(),
                    detected: true,
                    details: format!("{} kernel cipher/hash implementations registered", cipher_count),
                });
            }
            for (dev_name, dev_path, desc) in [
                ("Hardware RNG Device", "/dev/hwrng", "Physical kernel hardware entropy device"),
                ("TPM 2.0 Resource Manager", "/dev/tpmrm0", "Hardware Trusted Platform Module 2.0 interface"),
            ] {
                if std::path::Path::new(dev_path).exists() {
                    libraries.push(SystemCryptoLibrary {
                        name: dev_name.to_string(),
                        path: dev_path.to_string(),
                        detected: true,
                        details: desc.to_string(),
                    });
                }
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn locate_system_trust_store(os: &str) -> Option<String> {
        if os == "windows" {
            Some("Windows CryptoAPI System Certificate Store (Cert:\\LocalMachine\\Root)".to_string())
        } else {
            let paths = [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem",
                "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                "/etc/ssl/cert.pem",
            ];
            for p in paths {
                if std::path::Path::new(p).exists() {
                    return Some(p.to_string());
                }
            }
            None
        }
    }

    /// Formats the audit report as a clean terminal / markdown summary card.
    pub fn format_markdown(report: &HostCryptoAuditReport) -> String {
        let mut out = String::new();
        out.push_str("# PQCanary Host Cryptographic Environment Audit\n\n");
        out.push_str(&format!("- **Operating System**: {} ({}) [{}]\n", report.os_name, report.os_family, report.arch));
        out.push_str(&format!("- **Quantum Posture**: `{}`\n", report.quantum_readiness_posture));
        if let Some(ref ver) = report.openssl_version {
            out.push_str(&format!("- **OpenSSL Version**: `{}` (PQC Capable: {})\n", ver, report.openssl_pqc_ready));
        } else {
            out.push_str("- **OpenSSL CLI**: Not detected in system PATH\n");
        }
        if let Some(ref ts) = report.trust_store_path {
            out.push_str(&format!("- **System Trust Store**: `{}`\n", ts));
        }

        out.push_str("\n### Discovered Cryptographic Runtimes & Providers\n\n");
        out.push_str("| Provider / Runtime | Path | Status | Details |\n");
        out.push_str("|---|---|---|---|\n");
        for lib in &report.system_crypto_libraries {
            let status = if lib.detected { "Detected" } else { "Missing" };
            out.push_str(&format!("| {} | `{}` | {} | {} |\n", lib.name, lib.path, status, lib.details));
        }

        if !report.recommendations.is_empty() {
            out.push_str("\n### Quantum Migration Recommendations\n\n");
            for rec in &report.recommendations {
                out.push_str(&format!("- Warning: {}\n", rec));
            }
        }

        out
    }
}
