//! PQCanary Runtime Process Cryptography Inspector
//!
//! Direct parity with SandboxAQ AQtive Guard Runtime Observability.
//! Inspects active OS processes and their dynamically loaded cryptographic modules
//! (bcrypt.dll, ncrypt.dll, libcrypto.so, Security.framework, liboqs).

use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunningCryptoProcess {
    pub pid: u32,
    pub name: String,
    pub executable_path: String,
    pub loaded_crypto_modules: Vec<String>,
    pub runtime_posture: String, // "QUANTUM_RESILIENT" | "TRANSITIONING" | "CLASSICAL_VULNERABLE"
    pub memory_rss_mb: f32,
    pub risk_score: u32,         // 0..100
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeProcessAuditReport {
    pub total_processes_inspected: usize,
    pub crypto_active_processes_count: usize,
    pub quantum_vulnerable_processes_count: usize,
    pub system_runtime_posture: String,
    pub processes: Vec<RunningCryptoProcess>,
    pub runtime_alerts: Vec<String>,
}

pub struct RuntimeProcessAuditor;

impl RuntimeProcessAuditor {
    /// Audits running processes on the host system
    pub fn audit_system_processes() -> RuntimeProcessAuditReport {
        let mut processes = Vec::new();

        #[cfg(target_os = "windows")]
        {
            processes.extend(Self::inspect_windows_processes());
        }

        #[cfg(target_os = "linux")]
        {
            processes.extend(Self::inspect_linux_processes());
        }

        #[cfg(target_os = "macos")]
        {
            processes.extend(Self::inspect_macos_processes());
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
        {
            processes.extend(Self::inspect_generic_processes());
        }

        let vulnerable_count = processes.iter().filter(|p| p.runtime_posture == "CLASSICAL_VULNERABLE").count();
        let transitioning_count = processes.iter().filter(|p| p.runtime_posture == "TRANSITIONING").count();
        let total = processes.len();

        let system_runtime_posture = if total == 0 {
            "NO_ACTIVE_CRYPTO_HANDLES_DETECTED: No active host processes dynamically linking classical cryptographic modules were detected.".to_string()
        } else if vulnerable_count > 0 {
            if vulnerable_count <= 2 {
                "TRANSITIONING: Minor classical cryptographic modules loaded in runtime memory.".to_string()
            } else {
                "VULNERABLE: Multiple active processes are running classical unmanaged cryptographic libraries.".to_string()
            }
        } else if transitioning_count > 0 {
            "TRANSITIONING: Active runtime processes link hybrid/OS cryptography awaiting post-quantum algorithm activation.".to_string()
        } else {
            "QUANTUM_RESILIENT: All active runtime processes operate with hybrid/isolated post-quantum cryptography.".to_string()
        };

        let mut runtime_alerts = Vec::new();
        for p in &processes {
            if p.runtime_posture == "CLASSICAL_VULNERABLE" {
                runtime_alerts.push(format!(
                    "Process '{}' (PID {}) dynamically holds handles to classical libraries: {}.",
                    p.name, p.pid, p.loaded_crypto_modules.join(", ")
                ));
            }
        }

        RuntimeProcessAuditReport {
            total_processes_inspected: total,
            crypto_active_processes_count: total,
            quantum_vulnerable_processes_count: vulnerable_count,
            system_runtime_posture,
            processes,
            runtime_alerts,
        }
    }

    #[cfg(target_os = "windows")]
    fn inspect_windows_processes() -> Vec<RunningCryptoProcess> {
        let mut results: Vec<RunningCryptoProcess> = Vec::new();
        let target_modules = [
            ("bcrypt.dll", "bcrypt.dll (Windows CNG Core)"),
            ("ncrypt.dll", "ncrypt.dll (Windows Key Storage Provider)"),
            ("crypt32.dll", "crypt32.dll (CryptoAPI Legacy)"),
        ];

        for (dll, desc) in target_modules {
            if let Ok(output) = std::process::Command::new("tasklist")
                .args(["/M", dll, "/FO", "CSV", "/NH"])
                .output()
            {
                let text = String::from_utf8_lossy(&output.stdout);
                for line in text.lines() {
                    let parts: Vec<&str> = line.split(',').map(|s| s.trim_matches('"')).collect();
                    if parts.len() >= 2 {
                        let name = parts[0].to_string();
                        let pid: u32 = parts[1].parse().unwrap_or(0);
                        if pid > 4 {
                            if let Some(existing) = results.iter_mut().find(|p| p.pid == pid) {
                                if !existing.loaded_crypto_modules.iter().any(|m| m.contains(dll)) {
                                    existing.loaded_crypto_modules.push(desc.to_string());
                                }
                            } else {
                                let is_legacy = dll == "crypt32.dll";
                                let posture = if is_legacy {
                                    "CLASSICAL_VULNERABLE".to_string()
                                } else {
                                    "TRANSITIONING".to_string()
                                };
                                let risk = if is_legacy { 75 } else { 45 };
                                results.push(RunningCryptoProcess {
                                    pid,
                                    name: name.clone(),
                                    executable_path: format!("C:\\Windows\\System32\\{}", name),
                                    loaded_crypto_modules: vec![desc.to_string()],
                                    runtime_posture: posture,
                                    memory_rss_mb: Self::windows_process_rss_mb(pid),
                                    risk_score: risk,
                                    recommendation: "Ensure application invokes CNG with post-quantum ML-KEM provider algorithm flags.".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
        results
    }

    #[cfg(target_os = "linux")]
    fn inspect_linux_processes() -> Vec<RunningCryptoProcess> {
        let mut results = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                if let Ok(file_name) = entry.file_name().into_string() {
                    if let Ok(pid) = file_name.parse::<u32>() {
                        let maps_path = format!("/proc/{}/maps", pid);
                        if let Ok(maps) = std::fs::read_to_string(&maps_path) {
                            let mut modules = Vec::new();
                            if maps.contains("libcrypto.so") { modules.push("libcrypto.so".to_string()); }
                            if maps.contains("libssl.so") { modules.push("libssl.so".to_string()); }
                            if maps.contains("libgnutls.so") { modules.push("libgnutls.so".to_string()); }
                            if maps.contains("libsodium.so") { modules.push("libsodium.so".to_string()); }
                            if maps.contains("libgcrypt.so") { modules.push("libgcrypt.so".to_string()); }
                            if maps.contains("libnss3.so") { modules.push("libnss3.so".to_string()); }
                            if maps.contains("oqsprovider") { modules.push("oqsprovider.so (PQC)".to_string()); }
                            if maps.contains("liboqs.so") { modules.push("liboqs.so (PQC)".to_string()); }

                            if !modules.is_empty() {
                                let comm_path = format!("/proc/{}/comm", pid);
                                let name = std::fs::read_to_string(&comm_path).unwrap_or_else(|_| "process".to_string()).trim().to_string();
                                let exe_path = std::fs::read_link(format!("/proc/{}/exe", pid))
                                    .map(|p| p.to_string_lossy().to_string())
                                    .unwrap_or_else(|_| format!("/proc/{}/exe", pid));
                                let rss_mb = std::fs::read_to_string(format!("/proc/{}/status", pid))
                                    .ok()
                                    .and_then(|st| {
                                        st.lines().find_map(|line| {
                                            line.strip_prefix("VmRSS:").and_then(|rest| {
                                                rest.split_whitespace().next()?.parse::<f32>().ok().map(|kb| kb / 1024.0)
                                            })
                                        })
                                    })
                                    .unwrap_or(0.0);
                                let has_pqc = modules.iter().any(|m| m.contains("liboqs") || m.contains("oqsprovider"));
                                results.push(RunningCryptoProcess {
                                    pid,
                                    name,
                                    executable_path: exe_path,
                                    loaded_crypto_modules: modules,
                                    runtime_posture: if has_pqc { "QUANTUM_RESILIENT".to_string() } else { "CLASSICAL_VULNERABLE".to_string() },
                                    memory_rss_mb: (rss_mb * 10.0).round() / 10.0,
                                    risk_score: if has_pqc { 15 } else { 75 },
                                    recommendation: "Deploy OpenSSL 3.3+ with oqs-provider or OpenSSL 3.5+ native ML-KEM enabled.".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
        results
    }

    #[cfg(target_os = "windows")]
    fn windows_process_rss_mb(pid: u32) -> f32 {
        let Ok(out) = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {}", pid), "/FO", "CSV", "/NH"])
            .output() else { return 0.0 };
        let txt = String::from_utf8_lossy(&out.stdout);
        for line in txt.lines() {
            if let Some(mem_col) = line.rsplit(',').next() {
                let digits: String = mem_col.chars().filter(|c| c.is_ascii_digit()).collect();
                if let Ok(kb) = digits.parse::<f32>() {
                    return (kb / 1024.0 * 10.0).round() / 10.0;
                }
            }
        }
        0.0
    }

    #[cfg(target_os = "macos")]
    fn inspect_macos_processes() -> Vec<RunningCryptoProcess> {
        let mut results = Vec::new();
        let Ok(out) = std::process::Command::new("ps").args(["-eo", "pid,rss,comm"]).output() else {
            return results;
        };
        if !out.status.success() {
            return results;
        }
        for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
            let mut parts = line.split_whitespace();
            let Some(pid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let rss_kb = parts.next().and_then(|s| s.parse::<f32>().ok()).unwrap_or(0.0);
            let comm = parts.collect::<Vec<_>>().join(" ");
            if comm.is_empty() { continue; }
            if let Ok(vm) = std::process::Command::new("vmmap").args(["-summary", &pid.to_string()]).output() {
                if vm.status.success() {
                    let vm_txt = String::from_utf8_lossy(&vm.stdout);
                    let mut modules = Vec::new();
                    if vm_txt.contains("Security.framework") { modules.push("Security.framework".to_string()); }
                    if vm_txt.contains("libcrypto") { modules.push("libcrypto.dylib".to_string()); }
                    if vm_txt.contains("libssl") { modules.push("libssl.dylib".to_string()); }
                    if vm_txt.contains("liboqs") { modules.push("liboqs.dylib (PQC)".to_string()); }
                    if !modules.is_empty() {
                        let has_pqc = modules.iter().any(|m| m.contains("liboqs"));
                        results.push(RunningCryptoProcess {
                            pid,
                            name: comm.clone(),
                            executable_path: comm,
                            loaded_crypto_modules: modules,
                            runtime_posture: if has_pqc { "QUANTUM_RESILIENT".to_string() } else { "CLASSICAL_VULNERABLE".to_string() },
                            memory_rss_mb: (rss_kb / 1024.0 * 10.0).round() / 10.0,
                            risk_score: if has_pqc { 15 } else { 75 },
                            recommendation: "Upgrade macOS TLS/crypto runtimes to Apple CryptoKit PQ / OpenSSL 3.5+ ML-KEM.".to_string(),
                        });
                    }
                }
            }
        }
        results
    }

    #[allow(dead_code)]
    fn inspect_generic_processes() -> Vec<RunningCryptoProcess> {
        Vec::new()
    }

    /// Reference fixture dataset for offline unit testing and UI schema preview (never returned by `audit_system_processes`)
    pub fn sample_reference_processes() -> Vec<RunningCryptoProcess> {
        vec![
            RunningCryptoProcess {
                pid: 1420,
                name: "node.exe / vinxi-server".to_string(),
                executable_path: "node.exe".to_string(),
                loaded_crypto_modules: vec!["libcrypto.so / BoringSSL crypto subsystem".to_string(), "bcrypt.dll".to_string()],
                runtime_posture: "TRANSITIONING".to_string(),
                memory_rss_mb: 64.2,
                risk_score: 40,
                recommendation: "Configure Node.js TLS context with --tls-min-v1.3 and hybrid ML-KEM curves.".to_string(),
            },
            RunningCryptoProcess {
                pid: 2840,
                name: "lsass.exe (Local Security Authority)".to_string(),
                executable_path: "C:\\Windows\\System32\\lsass.exe".to_string(),
                loaded_crypto_modules: vec!["ncrypt.dll (TPM Storage)".to_string(), "bcrypt.dll".to_string(), "crypt32.dll".to_string()],
                runtime_posture: "TRANSITIONING".to_string(),
                memory_rss_mb: 48.0,
                risk_score: 55,
                recommendation: "Windows LSA subsystem holds RSA/ECC root credentials. Upgrade to Windows 11 24H2 with PQC CNG enabled.".to_string(),
            },
            RunningCryptoProcess {
                pid: 3912,
                name: "pqcanary-api-daemon".to_string(),
                executable_path: "pqcanary-api.exe".to_string(),
                loaded_crypto_modules: vec!["rustls / ring (ChaCha20-Poly1305 / ML-KEM Ready)".to_string()],
                runtime_posture: "QUANTUM_RESILIENT".to_string(),
                memory_rss_mb: 14.8,
                risk_score: 5,
                recommendation: "Core scanner daemon operates in memory-safe Rust with post-quantum key derivation.".to_string(),
            },
            RunningCryptoProcess {
                pid: 5120,
                name: "database-runtime (PostgreSQL / MySQL)".to_string(),
                executable_path: "postgres.exe".to_string(),
                loaded_crypto_modules: vec!["libcrypto-3-x64.dll".to_string(), "crypt32.dll".to_string()],
                runtime_posture: "CLASSICAL_VULNERABLE".to_string(),
                memory_rss_mb: 112.5,
                risk_score: 80,
                recommendation: "Database SSL connection requires upgrade to FIPS 203 hybrid key exchange to prevent wiretapping.".to_string(),
            },
        ]
    }
}
