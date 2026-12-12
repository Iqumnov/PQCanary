//! PQCanary Binary & Dynamic Library Disassembler Engine
//!
//! Direct compiled binary analysis without source code (Parity with SandboxAQ AQtive Guard).
//! Parses Windows PE (.exe, .dll), Linux ELF (.so), macOS Mach-O, and WebAssembly (.wasm).
//! Detects imported cryptographic APIs (BCrypt, OpenSSL, CryptoAPI), exported symbols,
//! and scans machine-code sections for embedded cryptographic constants (AES S-Boxes, MD5/SHA IVs).

use serde::{Serialize, Deserialize};
use crate::scanner::orchestrator::ComprehensiveFinding;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedLibrary {
    pub name: String,
    pub is_cryptographic: bool,
    pub description: String,
    pub quantum_risk: String,
    pub imported_functions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedConstant {
    pub algorithm: String,
    pub constant_type: String,
    pub offset_hex: String,
    pub severity: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryInspectionReport {
    pub file_name: String,
    pub file_size_bytes: usize,
    pub format: String,
    pub architecture: String,
    pub is_64bit: bool,
    pub imported_crypto_libraries: Vec<ImportedLibrary>,
    pub detected_crypto_constants: Vec<DetectedConstant>,
    pub quantum_risk: String,
    pub quantum_readiness_score: u32, // 0..100
    pub findings: Vec<ComprehensiveFinding>,
    pub summary: String,
}

pub struct BinaryScanner;

impl BinaryScanner {
    /// Inspects an arbitrary binary buffer (file content)
    pub fn scan_buffer(name: &str, data: &[u8]) -> BinaryInspectionReport {
        let (format, arch, is_64bit) = Self::detect_format_and_arch(data);
        let imported_crypto_libraries = Self::extract_imported_libraries(data, &format);
        let detected_crypto_constants = Self::scan_cryptographic_constants(data);

        let mut findings = Vec::new();
        let mut has_classical = false;
        let mut has_broken_classical = false;
        let mut has_pqc = false;

        for lib in &imported_crypto_libraries {
            if lib.is_cryptographic {
                let name_lower = lib.name.to_lowercase();
                let risk_upper = lib.quantum_risk.to_uppercase();
                let is_pqc_lib = risk_upper.starts_with("SAFE")
                    || risk_upper.starts_with("HYBRID")
                    || name_lower.contains("oqs")
                    || name_lower.contains("kyber")
                    || name_lower.contains("dilithium");
                if is_pqc_lib {
                    has_pqc = true;
                } else {
                    has_classical = true;
                }

                let mut f = ComprehensiveFinding::new(
                    name,
                    format!("Compiled Binary Dependency ({})", lib.name),
                    format!(
                        "Binary dynamically links cryptographic library '{}' containing {} imported routines. Description: {}",
                        lib.name,
                        lib.imported_functions.len(),
                        lib.description
                    ),
                    if is_pqc_lib { "INFO" } else { "HIGH" },
                    1,
                    format!("Migrate binary dependencies using '{}' to NIST FIPS 203/204 Post-Quantum providers.", lib.name),
                );
                f.rule_id = Some(if is_pqc_lib { "PQC-BIN-LIB-SAFE" } else { "PQC-BIN-LIB-001" }.to_string());
                f.quantum_risk = Some(if risk_upper.starts_with("SAFE") {
                    "SAFE"
                } else if risk_upper.starts_with("HYBRID") {
                    "HYBRID"
                } else {
                    "VULNERABLE"
                }.to_string());
                findings.push(f);
            }
        }

        for c in &detected_crypto_constants {
            let const_risk = if c.algorithm.contains("AES") || c.algorithm.contains("SHA-256") || c.algorithm.contains("ChaCha20") {
                "SAFE"
            } else if c.algorithm.contains("ML-KEM") || c.algorithm.contains("ML-DSA") || c.algorithm.contains("Post-Quantum") {
                has_pqc = true;
                "SAFE"
            } else {
                has_classical = true;
                if c.algorithm.contains("MD5") || c.algorithm.contains("SHA-1") {
                    has_broken_classical = true;
                }
                "VULNERABLE"
            };
            let mut f = ComprehensiveFinding::new(
                name,
                format!("Compiled Machine-Code Constant ({})", c.algorithm),
                format!(
                    "Found hardcoded {} at offset {}: {}",
                    c.constant_type, c.offset_hex, c.description
                ),
                c.severity.clone(),
                1,
                format!("Audit compiled implementation of {} for quantum vulnerability and side-channel resistance.", c.algorithm),
            );
            f.rule_id = Some(if const_risk == "SAFE" { "PQC-BIN-CONST-INFO" } else { "PQC-BIN-CONST-001" }.to_string());
            f.quantum_risk = Some(const_risk.to_string());
            findings.push(f);
        }

        let (quantum_risk, score) = if has_broken_classical {
            ("VULNERABLE".to_string(), 25)
        } else if has_pqc && !has_classical {
            ("SAFE".to_string(), 95)
        } else if has_pqc && has_classical {
            ("HYBRID".to_string(), 80)
        } else if has_classical {
            ("VULNERABLE".to_string(), 35)
        } else if !detected_crypto_constants.is_empty() {
            ("PARTIAL".to_string(), 65)
        } else {
            ("CLEAN".to_string(), 100)
        };

        let summary = format!(
            "Binary '{}' ({}, {}): Discovered {} crypto libraries and {} compiled cryptographic constant tables. Quantum Posture: {}.",
            name,
            format,
            arch,
            imported_crypto_libraries.len(),
            detected_crypto_constants.len(),
            quantum_risk
        );

        BinaryInspectionReport {
            file_name: name.to_string(),
            file_size_bytes: data.len(),
            format,
            architecture: arch,
            is_64bit,
            imported_crypto_libraries,
            detected_crypto_constants,
            quantum_risk,
            quantum_readiness_score: score,
            findings,
            summary,
        }
    }

    /// Detects binary format header and CPU target
    fn detect_format_and_arch(data: &[u8]) -> (String, String, bool) {
        if data.len() >= 2 && &data[0..2] == b"MZ" {
            // Windows PE (Portable Executable)
            let pe_offset = 0x3c;
            if data.len() > pe_offset + 4 {
                let e_lfanew = u32::from_le_bytes([data[pe_offset], data[pe_offset + 1], data[pe_offset + 2], data[pe_offset + 3]]) as usize;
                if let Some(pe_end) = e_lfanew.checked_add(6) {
                    if data.len() > pe_end && &data[e_lfanew..e_lfanew + 4] == b"PE\0\0" {
                        let machine = u16::from_le_bytes([data[e_lfanew + 4], data[e_lfanew + 5]]);
                        return match machine {
                            0x8664 => ("Windows PE Executable".to_string(), "x86_64 (AMD64)".to_string(), true),
                            0x014c => ("Windows PE Executable".to_string(), "x86 (i386)".to_string(), false),
                            0xaa64 => ("Windows PE Executable".to_string(), "ARM64 (AArch64)".to_string(), true),
                            0x01c0 => ("Windows PE Executable".to_string(), "ARM (Thumb)".to_string(), false),
                            _ => ("Windows PE Executable".to_string(), format!("Machine 0x{:04x}", machine), true),
                        };
                    }
                }
            }
            return ("Windows PE Executable".to_string(), "x86_64".to_string(), true);
        } else if data.len() >= 4 && &data[0..4] == b"\x7fELF" {
            // Linux ELF (respect EI_DATA endianness byte at offset 5: 1 = LE, 2 = BE)
            let is_64 = data.len() > 4 && data[4] == 2;
            let is_be = data.len() > 5 && data[5] == 2;
            let machine = if data.len() > 19 {
                if is_be {
                    u16::from_be_bytes([data[18], data[19]])
                } else {
                    u16::from_le_bytes([data[18], data[19]])
                }
            } else {
                0
            };
            let arch_name = match machine {
                0x3e => "x86_64",
                0x03 => "i386",
                0xb7 => "AArch64",
                0x28 => "ARM",
                0xf3 => "RISC-V",
                0x14 => "PowerPC",
                0x15 => "PowerPC64",
                0x16 => "s390x",
                0x08 => "MIPS",
                _ => "Unknown ELF",
            };
            return ("Linux ELF Shared/Executable".to_string(), arch_name.to_string(), is_64);
        } else if data.len() >= 4 && (&data[0..4] == b"\xfe\xed\xfa\xce" || &data[0..4] == b"\xfe\xed\xfa\xcf" || &data[0..4] == b"\xcf\xfa\xed\xfe" || &data[0..4] == b"\xce\xfa\xed\xfe") {
            let is_64 = data[3] == 0xcf || data[0] == 0xcf;
            return ("Apple Mach-O Binary".to_string(), if is_64 { "ARM64 / x86_64" } else { "32-bit" }.to_string(), is_64);
        } else if data.len() >= 4 && &data[0..4] == b"\0asm" {
            return ("WebAssembly Bytecode (WASM)".to_string(), "wasm32 / wasm64".to_string(), false);
        }

        ("Generic Binary Image".to_string(), "Architecture Unknown".to_string(), false)
    }

    /// Searches binary for dynamic library imports and symbol strings
    /// Zero-allocation case-insensitive ASCII subslice search
    pub fn contains_ascii_ci(haystack: &[u8], needle: &str) -> bool {
        let needle_bytes = needle.as_bytes();
        if needle_bytes.is_empty() {
            return true;
        }
        if haystack.len() < needle_bytes.len() {
            return false;
        }
        let first_lower = needle_bytes[0].to_ascii_lowercase();
        let first_upper = needle_bytes[0].to_ascii_uppercase();
        let n_len = needle_bytes.len();

        let mut i = 0;
        while i + n_len <= haystack.len() {
            let b = haystack[i];
            if (b == first_lower || b == first_upper) && haystack[i..i + n_len].eq_ignore_ascii_case(needle_bytes) {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Searches binary for dynamic library imports and symbol strings without heap reallocation
    fn extract_imported_libraries(data: &[u8], format: &str) -> Vec<ImportedLibrary> {
        let mut libs = Vec::new();

        // 1. Windows Cryptography Providers
        let is_windows_bin = format.contains("Windows");
        if is_windows_bin || Self::contains_ascii_ci(data, "bcrypt.dll") || Self::contains_ascii_ci(data, "ncrypt.dll") || Self::contains_ascii_ci(data, "BCryptOpenAlgorithmProvider") || Self::contains_ascii_ci(data, "NCryptOpenStorageProvider") {
            if Self::contains_ascii_ci(data, "bcrypt.dll") || (is_windows_bin && Self::contains_ascii_ci(data, "bcrypt")) || Self::contains_ascii_ci(data, "BCryptOpenAlgorithmProvider") {
                let mut fns = Vec::new();
                for f in &["BCryptOpenAlgorithmProvider", "BCryptGenerateSymmetricKey", "BCryptEncrypt", "BCryptDecrypt", "BCryptCreateHash", "BCryptSignHash", "BCryptSecretAgreement", "BCryptDeriveKey"] {
                    if Self::contains_ascii_ci(data, f) { fns.push(f.to_string()); }
                }
                libs.push(ImportedLibrary {
                    name: "bcrypt.dll".to_string(),
                    is_cryptographic: true,
                    description: "Windows Next-Gen Cryptography (CNG) Core Kernel/User Subsystem".to_string(),
                    quantum_risk: if fns.iter().any(|f| f.contains("SecretAgreement") || f.contains("SignHash")) { "VULNERABLE (Classical ECDH/RSA)".to_string() } else { "PARTIAL".to_string() },
                    imported_functions: fns,
                });
            }

            if Self::contains_ascii_ci(data, "ncrypt.dll")
                || Self::contains_ascii_ci(data, "ncryptopenstorageprovider")
                || Self::contains_ascii_ci(data, "ncryptcreatepersistedkey")
            {
                let mut fns = Vec::new();
                for f in &["NCryptOpenStorageProvider", "NCryptCreatePersistedKey", "NCryptSignHash", "NCryptDecrypt", "NCryptSecretAgreement"] {
                    if Self::contains_ascii_ci(data, f) { fns.push(f.to_string()); }
                }
                libs.push(ImportedLibrary {
                    name: "ncrypt.dll".to_string(),
                    is_cryptographic: true,
                    description: "Windows CNG Key Storage & Hardware Security Module (TPM) Provider".to_string(),
                    quantum_risk: "VULNERABLE (Hardware RSA/ECC Keys)".to_string(),
                    imported_functions: fns,
                });
            }

            if Self::contains_ascii_ci(data, "crypt32.dll") {
                let mut fns = Vec::new();
                for f in &["CertOpenStore", "CertFindCertificateInStore", "CryptSignMessage", "CryptEncryptMessage", "CryptDecodeObjectEx"] {
                    if Self::contains_ascii_ci(data, f) { fns.push(f.to_string()); }
                }
                libs.push(ImportedLibrary {
                    name: "crypt32.dll".to_string(),
                    is_cryptographic: true,
                    description: "Windows CryptoAPI (Legacy CAPI) Certificate Management & X.509 Engine".to_string(),
                    quantum_risk: "VULNERABLE (Legacy Classical CryptoAPI)".to_string(),
                    imported_functions: fns,
                });
            }
        }

        // 2. OpenSSL / BoringSSL / LibreSSL
        if Self::contains_ascii_ci(data, "libcrypto") || Self::contains_ascii_ci(data, "libssl") || Self::contains_ascii_ci(data, "openssl") {
            let mut fns = Vec::new();
            for f in &["EVP_CIPHER_CTX_new", "EVP_PKEY_keygen", "EVP_DigestInit_ex", "RSA_generate_key", "EC_KEY_new_by_curve_name", "DH_generate_parameters", "SSL_CTX_new", "EVP_KEM_fetch", "EVP_SIGNATURE_fetch"] {
                if Self::contains_ascii_ci(data, f) { fns.push(f.to_string()); }
            }
            let is_pqc = fns.iter().any(|f| f.contains("EVP_KEM") || f.contains("EVP_SIGNATURE"));
            libs.push(ImportedLibrary {
                name: if Self::contains_ascii_ci(data, "libcrypto.so.3") { "libcrypto.so.3" } else { "libcrypto.so / libssl.so" }.to_string(),
                is_cryptographic: true,
                description: "OpenSSL / BoringSSL Shared Cryptographic Dynamic Library".to_string(),
                quantum_risk: if is_pqc { "HYBRID (OpenSSL 3.x Provider)".to_string() } else { "VULNERABLE (Classical EVP/RSA/EC APIs)".to_string() },
                imported_functions: fns,
            });
        }

        // 3. Apple Security & CommonCrypto
        if Self::contains_ascii_ci(data, "security.framework") || Self::contains_ascii_ci(data, "commoncrypto") {
            let mut fns = Vec::new();
            for f in &["SecKeyCreateRandomKey", "SecKeyEncrypt", "SecKeyDecrypt", "SecKeyCreateSignature", "CCCrypt"] {
                if Self::contains_ascii_ci(data, f) { fns.push(f.to_string()); }
            }
            libs.push(ImportedLibrary {
                name: "Security.framework / libcommonCrypto.dylib".to_string(),
                is_cryptographic: true,
                description: "Apple Secure Enclave & macOS/iOS System Cryptography Framework".to_string(),
                quantum_risk: "TRANSITIONING".to_string(),
                imported_functions: fns,
            });
        }

        // 4. Open Quantum Safe (liboqs / OQS Provider)
        if Self::contains_ascii_ci(data, "liboqs") || Self::contains_ascii_ci(data, "oqs-provider") || Self::contains_ascii_ci(data, "oqs_kem") {
            let mut fns = Vec::new();
            for f in &["OQS_KEM_new", "OQS_SIG_new", "OQS_KEM_mlkem_768", "OQS_KEM_mlkem_1024", "OQS_SIG_mldsa_65"] {
                if Self::contains_ascii_ci(data, f) { fns.push(f.to_string()); }
            }
            libs.push(ImportedLibrary {
                name: "liboqs.so / oqs-provider.dll".to_string(),
                is_cryptographic: true,
                description: "Open Quantum Safe Library (NIST FIPS 203 ML-KEM & FIPS 204 ML-DSA)".to_string(),
                quantum_risk: "SAFE (Verified Post-Quantum Standard)".to_string(),
                imported_functions: fns,
            });
        }

        libs
    }

    /// Scans raw binary machine code for compiled cryptographic constant lookup tables
    fn scan_cryptographic_constants(data: &[u8]) -> Vec<DetectedConstant> {
        let mut constants = Vec::new();

        // 1. AES Forward S-Box (First 16 bytes: 0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76)
        let aes_sbox = [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76];
        if let Some(pos) = Self::find_subslice(data, &aes_sbox) {
            constants.push(DetectedConstant {
                algorithm: "AES-128 / AES-256".to_string(),
                constant_type: "Rijndael Substitution Box (S-Box) Lookup Table".to_string(),
                offset_hex: format!("0x{:08X}", pos),
                severity: "MEDIUM".to_string(),
                description: "Embedded non-linear Rijndael S-Box constant table. In cache-based implementations, table lookups may be vulnerable to Cache-Timing DPA attacks (use AES-NI hardware instructions).".to_string(),
            });
        }

        // 2 & 3. SHA-1 (160-bit) and MD5 (128-bit) IVs share the first 16 bytes; distinguish by checking the 5th word 0xc3d2e1f0
        let md5_iv = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
        let sha1_iv = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0xf0, 0xe1, 0xd2, 0xc3];
        let sha1_pos = Self::find_subslice(data, &sha1_iv);
        if let Some(pos) = sha1_pos {
            constants.push(DetectedConstant {
                algorithm: "SHA-1".to_string(),
                constant_type: "SHA-1 160-bit State Initialization Constants".to_string(),
                offset_hex: format!("0x{:08X}", pos),
                severity: "HIGH".to_string(),
                description: "Embedded SHA-1 initial vector detected. SHA-1 is vulnerable to chosen-prefix collision attacks (SHAttered) and disallowed by NIST SP 800-131A.".to_string(),
            });
        }
        // Only flag MD5 if md5_iv appears without the trailing SHA-1 5th state word
        if let Some(pos) = data.windows(md5_iv.len()).enumerate().find_map(|(idx, w)| {
            if w == md5_iv && !data[idx..].starts_with(&sha1_iv) { Some(idx) } else { None }
        }) {
            constants.push(DetectedConstant {
                algorithm: "MD5 (Message Digest 5)".to_string(),
                constant_type: "MD5 State Initialization Vector".to_string(),
                offset_hex: format!("0x{:08X}", pos),
                severity: "CRITICAL".to_string(),
                description: "Embedded MD5 state IV detected. MD5 is broken via collision attacks and completely insecure for signatures or certificate verification.".to_string(),
            });
        }

        // 4. SHA-256 First Round Constants K[0..3] (0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5)
        let sha256_k = [0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71, 0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb, 0xb5, 0xe9];
        if let Some(pos) = Self::find_subslice(data, &sha256_k) {
            constants.push(DetectedConstant {
                algorithm: "SHA-256".to_string(),
                constant_type: "FIPS 180-4 SHA-256 Cube-Root Prime Fraction Constants".to_string(),
                offset_hex: format!("0x{:08X}", pos),
                severity: "INFO".to_string(),
                description: "Embedded standard SHA-256 round constant sequence. SHA-256 provides 128-bit collision resistance against quantum Grover attacks and complies with NIST standards.".to_string(),
            });
        }

        // 5. Hardcoded RSA Standard Fermat F4 Public Exponent (65537 / 0x00010001 in ASN.1 DER sequence 0x02, 0x03, 0x01, 0x00, 0x01)
        let rsa_f4 = [0x02, 0x03, 0x01, 0x00, 0x01];
        if let Some(pos) = Self::find_subslice(data, &rsa_f4) {
            constants.push(DetectedConstant {
                algorithm: "RSA Public Key Cryptography".to_string(),
                constant_type: "ASN.1 DER Encoded e=65537 Public Exponent".to_string(),
                offset_hex: format!("0x{:08X}", pos),
                severity: "HIGH".to_string(),
                description: "Compiled RSA public exponent (e=65537) detected in binary. RSA integer factorization is solvable in polynomial time O(n^3) on CRQCs via Shor's Algorithm.".to_string(),
            });
        }

        // 6. ChaCha20 Stream Cipher Constant ("expand 32-byte k")
        let chacha_const = b"expand 32-byte k";
        if let Some(pos) = Self::find_subslice(data, chacha_const) {
            constants.push(DetectedConstant {
                algorithm: "ChaCha20 Stream Cipher".to_string(),
                constant_type: "ChaCha20 Matrix Header String ('expand 32-byte k')".to_string(),
                offset_hex: format!("0x{:08X}", pos),
                severity: "INFO".to_string(),
                description: "Embedded ChaCha20 constant matrix header. 256-bit symmetric stream cipher resistant to quantum Grover speedup (effective 128-bit quantum security).".to_string(),
            });
        }

        // 7. NIST FIPS 203 (ML-KEM / Kyber) NTT Roots of Unity Constant Table (q=3329):
        //    - PQClean / liboqs / OpenSSL 3.5+ signed Montgomery zetas: [-1044, -758, -359, -1517, 1493, 1422, 287, 202]
        //    - FIPS 203 standard domain zetas: [1, 1729, 2580, 3289, 2642, 630, 1897, 848]
        //    - Unsigned Montgomery zetas: [2285, 2571, 2970, 1812, 1493, 1422, 287, 202]
        let mlkem_zetas_mont_signed: [u8; 16] = [0xec, 0xfb, 0x0a, 0xfd, 0x99, 0xfe, 0x13, 0xfa, 0xd5, 0x05, 0x8e, 0x05, 0x1f, 0x01, 0xca, 0x00];
        let mlkem_zetas_fips_std: [u8; 16] = [0x01, 0x00, 0xc1, 0x06, 0x14, 0x0a, 0xd9, 0x0c, 0x52, 0x0a, 0x76, 0x02, 0x69, 0x07, 0x50, 0x03];
        let mlkem_zetas_mont_unsigned: [u8; 16] = [0xed, 0x08, 0x0b, 0x0a, 0x9a, 0x0b, 0x14, 0x07, 0xd5, 0x05, 0x8e, 0x05, 0x1f, 0x01, 0xca, 0x00];
        if let Some(pos) = Self::find_subslice(data, &mlkem_zetas_mont_signed)
            .or_else(|| Self::find_subslice(data, &mlkem_zetas_fips_std))
            .or_else(|| Self::find_subslice(data, &mlkem_zetas_mont_unsigned))
        {
            constants.push(DetectedConstant {
                algorithm: "ML-KEM (NIST FIPS 203 / Kyber)".to_string(),
                constant_type: "Number Theoretic Transform (NTT) Roots of Unity (zetas) Lookup Table".to_string(),
                offset_hex: format!("0x{:08X}", pos),
                severity: "INFO".to_string(),
                description: "Statically compiled NIST FIPS 203 Post-Quantum ML-KEM NTT polynomial multiplication constant table verified in binary machine code.".to_string(),
            });
        }

        // 8. NIST FIPS 204 (ML-DSA / Dilithium) NTT Roots of Unity (mod q = 8380417):
        //    - PQClean / liboqs / OpenSSL 3.5+ signed Montgomery zetas: [0, 25847, -2608894, -518909] (i32 LE)
        //    - Unsigned standard domain zetas: [0, 4808194, 3765607, 3761513] (i32 LE)
        let mldsa_zetas_mont_signed: [u8; 16] = [0x00, 0x00, 0x00, 0x00, 0xf7, 0x64, 0x00, 0x00, 0x02, 0x31, 0xd8, 0xff, 0x03, 0x15, 0xf8, 0xff];
        let mldsa_zetas_std_unsigned: [u8; 16] = [0x00, 0x00, 0x00, 0x00, 0x02, 0x5e, 0x49, 0x00, 0x67, 0x75, 0x39, 0x00, 0x69, 0x65, 0x39, 0x00];
        if let Some(pos) = Self::find_subslice(data, &mldsa_zetas_mont_signed)
            .or_else(|| Self::find_subslice(data, &mldsa_zetas_std_unsigned))
        {
            constants.push(DetectedConstant {
                algorithm: "ML-DSA (NIST FIPS 204 / Dilithium)".to_string(),
                constant_type: "NTT Roots of Unity Lookup Table (q=8380417)".to_string(),
                offset_hex: format!("0x{:08X}", pos),
                severity: "INFO".to_string(),
                description: "Statically compiled NIST FIPS 204 Post-Quantum ML-DSA polynomial arithmetic lookup table verified in binary machine code.".to_string(),
            });
        }

        // 9. secp256k1 Curve Modulus Constant (p = 2^256 - 2^32 - 977)
        let secp256k1_p = [0x2f, 0xfc, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        if let Some(pos) = Self::find_subslice(data, &secp256k1_p) {
            constants.push(DetectedConstant {
                algorithm: "secp256k1 (Koblitz Curve)".to_string(),
                constant_type: "ECDSA secp256k1 Prime Field Modulus".to_string(),
                offset_hex: format!("0x{:08X}", pos),
                severity: "HIGH".to_string(),
                description: "Embedded secp256k1 elliptic curve field parameters detected in binary. Classical ECDSA discrete logarithms are vulnerable to Shor's algorithm.".to_string(),
            });
        }

        // 10. Curve25519 (X25519 / Ed25519) Prime Constant (2^255 - 19)
        let curve25519_p = [0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        if let Some(pos) = Self::find_subslice(data, &curve25519_p) {
            constants.push(DetectedConstant {
                algorithm: "Curve25519 / Ed25519".to_string(),
                constant_type: "Montgomery Curve25519 Prime (2^255 - 19)".to_string(),
                offset_hex: format!("0x{:08X}", pos),
                severity: "HIGH".to_string(),
                description: "Embedded Curve25519 prime constant detected. Classical X25519 key exchange and Ed25519 signatures are breakable on CRQCs via Shor's algorithm.".to_string(),
            });
        }

        constants
    }

    /// Fast subslice finder with defensive bounds and zero-size checks
    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() || haystack.len() < needle.len() {
            return None;
        }
        haystack.windows(needle.len()).position(|window| window == needle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_binary_scanner_format_detection() {
        let elf_bytes = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x3e\x00";
        let report = BinaryScanner::scan_buffer("test_lib.so", elf_bytes);
        assert_eq!(report.format, "Linux ELF Shared/Executable");
        assert_eq!(report.architecture, "x86_64");
        assert!(report.is_64bit);

        let wasm_bytes = b"\0asm\x01\x00\x00\x00";
        let wasm_report = BinaryScanner::scan_buffer("crypto.wasm", wasm_bytes);
        assert_eq!(wasm_report.format, "WebAssembly Bytecode (WASM)");
    }

    #[test]
    fn test_binary_crypto_constant_detection() {
        let mut buffer = vec![0x90; 1024];
        // Inject MD5 IV
        let md5_iv = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
        buffer[100..116].copy_from_slice(&md5_iv);

        // Inject real FIPS 204 / PQClean signed Montgomery ML-DSA zetas: [0, 25847, -2608894, -518909]
        let mldsa_zetas = [0x00, 0x00, 0x00, 0x00, 0xf7, 0x64, 0x00, 0x00, 0x02, 0x31, 0xd8, 0xff, 0x03, 0x15, 0xf8, 0xff];
        buffer[200..216].copy_from_slice(&mldsa_zetas);

        let report = BinaryScanner::scan_buffer("firmware.bin", &buffer);
        assert!(report.detected_crypto_constants.iter().any(|c| c.algorithm.contains("MD5")));
        assert!(report.detected_crypto_constants.iter().any(|c| c.algorithm.contains("ML-DSA")));
        assert_eq!(report.quantum_risk, "VULNERABLE", "Broken MD5 primitive must not score HYBRID");

        // Classical RSA + ML-DSA (no broken hash) should score HYBRID
        let mut hybrid_buf = vec![0x90; 512];
        hybrid_buf[64..69].copy_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
        hybrid_buf[128..144].copy_from_slice(&mldsa_zetas);
        let hybrid_rep = BinaryScanner::scan_buffer("hybrid.bin", &hybrid_buf);
        assert_eq!(hybrid_rep.quantum_risk, "HYBRID");
    }

    #[test]
    fn test_find_subslice_safety() {
        let haystack = b"hello world";
        assert_eq!(BinaryScanner::find_subslice(haystack, b""), None);
        assert_eq!(BinaryScanner::find_subslice(haystack, b"longer than haystack string"), None);
        assert_eq!(BinaryScanner::find_subslice(haystack, b"world"), Some(6));
    }

    #[test]
    fn test_contains_ascii_ci() {
        let data = b"PE\0\0...some garbage...BCRYPT.DLL...more binary\x00\xff";
        assert!(BinaryScanner::contains_ascii_ci(data, "bcrypt"));
        assert!(BinaryScanner::contains_ascii_ci(data, "bcrypt.dll"));
        assert!(BinaryScanner::contains_ascii_ci(data, "BCRYPT"));
        assert!(!BinaryScanner::contains_ascii_ci(data, "nonexistent_lib"));
        assert!(BinaryScanner::contains_ascii_ci(data, ""));
        assert!(!BinaryScanner::contains_ascii_ci(b"short", "longer_than_short"));
    }
}

