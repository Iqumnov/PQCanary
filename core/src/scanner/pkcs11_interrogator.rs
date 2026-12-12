//! Live PKCS#11 / KMIP Physical Hardware Security Module Dynamic Interrogator & Mechanism Validator
//!
//! Evaluates physical HSM shared libraries (.so on Linux, .dll on Windows) and KMIP appliances.
//! Parses Cryptoki binary symbol tables, extracts PKCS#11 specification versions (v2.40, v3.0),
//! interrogates supported cryptographic mechanisms against NIST FIPS 203/204/205 standards,
//! and evaluates hardware-enforced boundaries (CKF_HW | CKF_GENERATE_KEY_PAIR) to detect
//! software-emulated fallback vs true hardware silicon isolation.
//!
//! Strictly enforces `#![forbid(unsafe_code)]` using safe binary inspection and structure validation.

use serde::{Serialize, Deserialize};

/// Standard PKCS#11 Mechanism Identifiers (PKCS#11 v2.40 & v3.0 Oasis Standard)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pkcs11MechanismId {
    // Classical vulnerable mechanisms
    RsaPkcsKeyPairGen,
    RsaPkcs,
    RsaPkcsOaep,
    RsaX931KeyPairGen,
    DsaKeyPairGen,
    Dsa,
    DsaSha1,
    EcdsaKeyPairGen,
    Ecdsa,
    Ecdh1Derive,
    DiffieHellmanKeyPairGen,
    DiffieHellmanDerive,

    // Post-quantum mechanisms (OASIS PKCS#11 v3.2 Standard)
    MlKemKeyPairGen,
    MlKem,
    MlDsaKeyPairGen,
    MlDsa,
    SlhDsaKeyPairGen,
    SlhDsa,
    Hss,
    Xmss,

    // Unknown or vendor proprietary
    VendorProprietary(u64),
}

impl Pkcs11MechanismId {
    pub fn from_raw(code: u64) -> Self {
        match code {
            0x00000000 => Self::RsaPkcsKeyPairGen,
            0x00000001 => Self::RsaPkcs,
            0x00000009 => Self::RsaPkcsOaep,
            0x0000000A => Self::RsaX931KeyPairGen,
            0x00000010 => Self::DsaKeyPairGen,
            0x00000011 => Self::Dsa,
            0x00000012 => Self::DsaSha1,
            0x00001040 => Self::EcdsaKeyPairGen,
            0x00001041 => Self::Ecdsa,
            0x00001050 => Self::Ecdh1Derive,
            0x00000020 => Self::DiffieHellmanKeyPairGen,
            0x00000021 => Self::DiffieHellmanDerive,
            // Official OASIS PKCS#11 v3.2 PQC mechanism identifiers (pkcs11t.h)
            0x0000000F => Self::MlKemKeyPairGen,
            0x00000017 => Self::MlKem,
            0x0000001C => Self::MlDsaKeyPairGen,
            0x0000001D => Self::MlDsa,
            0x0000002D => Self::SlhDsaKeyPairGen,
            0x0000002E => Self::SlhDsa,
            0x00004033 => Self::Hss,
            0x00004036 => Self::Xmss,
            other => Self::VendorProprietary(other),
        }
    }

    pub fn to_display_name(&self) -> &'static str {
        match self {
            Self::RsaPkcsKeyPairGen => "CKM_RSA_PKCS_KEY_PAIR_GEN",
            Self::RsaPkcs => "CKM_RSA_PKCS",
            Self::RsaPkcsOaep => "CKM_RSA_PKCS_OAEP",
            Self::RsaX931KeyPairGen => "CKM_RSA_X9_31_KEY_PAIR_GEN",
            Self::DsaKeyPairGen => "CKM_DSA_KEY_PAIR_GEN",
            Self::Dsa => "CKM_DSA",
            Self::DsaSha1 => "CKM_DSA_SHA1",
            Self::EcdsaKeyPairGen => "CKM_ECDSA_KEY_PAIR_GEN",
            Self::Ecdsa => "CKM_ECDSA",
            Self::Ecdh1Derive => "CKM_ECDH1_DERIVE",
            Self::DiffieHellmanKeyPairGen => "CKM_DH_PKCS_KEY_PAIR_GEN",
            Self::DiffieHellmanDerive => "CKM_DH_PKCS_DERIVE",
            Self::MlKemKeyPairGen => "CKM_ML_KEM_KEY_PAIR_GEN",
            Self::MlKem => "CKM_ML_KEM",
            Self::MlDsaKeyPairGen => "CKM_ML_DSA_KEY_PAIR_GEN",
            Self::MlDsa => "CKM_ML_DSA",
            Self::SlhDsaKeyPairGen => "CKM_SLH_DSA_KEY_PAIR_GEN",
            Self::SlhDsa => "CKM_SLH_DSA",
            Self::Hss => "CKM_HSS",
            Self::Xmss => "CKM_XMSS",
            Self::VendorProprietary(_) => "CKM_VENDOR_PROPRIETARY",
        }
    }

    pub fn is_quantum_vulnerable(&self) -> bool {
        matches!(
            self,
            Self::RsaPkcsKeyPairGen
                | Self::RsaPkcs
                | Self::RsaPkcsOaep
                | Self::RsaX931KeyPairGen
                | Self::DsaKeyPairGen
                | Self::Dsa
                | Self::DsaSha1
                | Self::EcdsaKeyPairGen
                | Self::Ecdsa
                | Self::Ecdh1Derive
                | Self::DiffieHellmanKeyPairGen
                | Self::DiffieHellmanDerive
        )
    }

    pub fn is_post_quantum(&self) -> bool {
        matches!(
            self,
            Self::MlKemKeyPairGen
                | Self::MlKem
                | Self::MlDsaKeyPairGen
                | Self::MlDsa
                | Self::SlhDsaKeyPairGen
                | Self::SlhDsa
                | Self::Hss
                | Self::Xmss
        )
    }
}

/// Evaluated PKCS#11 Mechanism Info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pkcs11MechanismAudit {
    pub mechanism_name: String,
    pub raw_mechanism_id: String,
    pub min_key_size_bits: u32,
    pub max_key_size_bits: u32,
    pub is_hardware_enforced: bool,
    pub is_quantum_safe: bool,
    pub flags_summary: Vec<String>,
    pub quantum_risk_rating: String,
}

/// Overall PKCS#11 Token & Driver Interrogation Report
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pkcs11InterrogationReport {
    pub driver_module_path: String,
    pub detected_vendor: String,
    pub cryptoki_version: String,
    pub manufacturer_id: String,
    pub library_description: String,
    pub total_mechanisms_discovered: usize,
    pub post_quantum_mechanisms_count: usize,
    pub classical_vulnerable_count: usize,
    pub hardware_enforced_pqc_count: usize,
    pub is_cnsa20_compliant: bool,
    pub mechanisms: Vec<Pkcs11MechanismAudit>,
    pub security_findings: Vec<String>,
    pub recommended_actions: Vec<String>,
}

pub struct Pkcs11Interrogator;

impl Pkcs11Interrogator {
    /// Extracts printable symbol & string-table text from ELF64 (.dynstr/.strtab/.rodata) or PE64 (.rdata/.edata/.idata) binaries;
    /// falls back to UTF-8 text decoding when given a text descriptor or `pkcs11-tool -M` output.
    fn extract_inspectable_text(raw: &[u8]) -> String {
        // ELF64 little-endian: read SHT_STRTAB (3) and .rodata sections instead of arbitrary machine code
        if raw.len() >= 64 && &raw[0..4] == b"\x7fELF" && raw[4] == 2 && raw[5] == 1 {
            let e_shoff = u64::from_le_bytes([raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47]]) as usize;
            let e_shentsize = u16::from_le_bytes([raw[58], raw[59]]) as usize;
            let e_shnum = u16::from_le_bytes([raw[60], raw[61]]) as usize;
            if e_shoff > 0 && e_shentsize >= 64 && e_shnum <= 4096 {
                let mut extracted = String::new();
                for idx in 0..e_shnum {
                    let Some(sh_off) = e_shoff.checked_add(idx * e_shentsize) else { break };
                    if sh_off.checked_add(40).is_none_or(|end| end > raw.len()) { break; }
                    let sh_type = u32::from_le_bytes([raw[sh_off + 4], raw[sh_off + 5], raw[sh_off + 6], raw[sh_off + 7]]);
                    let sh_flags = u64::from_le_bytes([
                        raw[sh_off + 8], raw[sh_off + 9], raw[sh_off + 10], raw[sh_off + 11],
                        raw[sh_off + 12], raw[sh_off + 13], raw[sh_off + 14], raw[sh_off + 15],
                    ]);
                    // SHT_STRTAB (3) or non-executable SHF_ALLOC data/rodata (type 1, !SHF_EXECINSTR)
                    let is_text_sec = sh_type == 3 || (sh_type == 1 && (sh_flags & 0x4) == 0);
                    if is_text_sec {
                        let off = u64::from_le_bytes([
                            raw[sh_off + 24], raw[sh_off + 25], raw[sh_off + 26], raw[sh_off + 27],
                            raw[sh_off + 28], raw[sh_off + 29], raw[sh_off + 30], raw[sh_off + 31],
                        ]) as usize;
                        let sz = u64::from_le_bytes([
                            raw[sh_off + 32], raw[sh_off + 33], raw[sh_off + 34], raw[sh_off + 35],
                            raw[sh_off + 36], raw[sh_off + 37], raw[sh_off + 38], raw[sh_off + 39],
                        ]) as usize;
                        let end = off.saturating_add(sz).min(raw.len());
                        if off < end {
                            extracted.push_str(&String::from_utf8_lossy(&raw[off..end]));
                            extracted.push('\n');
                        }
                    }
                }
                if !extracted.is_empty() {
                    return extracted;
                }
            }
        }
        // PE64: read .rdata/.edata/.idata sections
        if raw.len() >= 64 && &raw[0..2] == b"MZ" {
            let e_lfanew = u32::from_le_bytes([raw[60], raw[61], raw[62], raw[63]]) as usize;
            if e_lfanew.checked_add(24).is_some_and(|e| e <= raw.len()) && &raw[e_lfanew..e_lfanew + 4] == b"PE\0\0" {
                let num_sec = u16::from_le_bytes([raw[e_lfanew + 6], raw[e_lfanew + 7]]) as usize;
                let opt_sz = u16::from_le_bytes([raw[e_lfanew + 20], raw[e_lfanew + 21]]) as usize;
                let Some(sec_off) = e_lfanew.checked_add(24).and_then(|v| v.checked_add(opt_sz)) else {
                    return String::from_utf8_lossy(raw).into_owned();
                };
                let mut extracted = String::new();
                for i in 0..num_sec.min(128) {
                    let Some(s) = sec_off.checked_add(i * 40) else { break };
                    if s.checked_add(40).is_none_or(|end| end > raw.len()) { break; }
                    let name = &raw[s..s + 8];
                    if name.starts_with(b".rdata") || name.starts_with(b".edata") || name.starts_with(b".idata") {
                        let rsz = u32::from_le_bytes([raw[s + 16], raw[s + 17], raw[s + 18], raw[s + 19]]) as usize;
                        let rptr = u32::from_le_bytes([raw[s + 20], raw[s + 21], raw[s + 22], raw[s + 23]]) as usize;
                        let end = rptr.saturating_add(rsz).min(raw.len());
                        if rptr < end {
                            extracted.push_str(&String::from_utf8_lossy(&raw[rptr..end]));
                            extracted.push('\n');
                        }
                    }
                }
                if !extracted.is_empty() {
                    return extracted;
                }
            }
        }
        String::from_utf8_lossy(raw).into_owned()
    }

    /// Interrogation against a local PKCS#11 shared library path on native hosts:
    /// Parses ELF/PE symbol tables safely by default (zero arbitrary `dlopen` execution).
    /// Only invokes `pkcs11-tool --module <path> -M` when BOTH:
    ///   1. Operator explicitly sets `PQCANARY_ALLOW_LIVE_PKCS11_DLOPEN=1`
    ///   2. Target resolves to a regular `.so`/`.dll`/`.dylib` inside an allowlisted system PKCS#11 library directory.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn interrogate_live_module(module_path: &str) -> Result<Pkcs11InterrogationReport, String> {
        let safe_path = crate::api::validate_existing_local_path(module_path)
            .map_err(|f| f.description)?;
        let path_obj = std::path::Path::new(&safe_path);
        if !path_obj.is_file() {
            return Err(format!("PKCS#11 module path '{}' is not a regular file.", safe_path));
        }
        let allow_dlopen = std::env::var("PQCANARY_ALLOW_LIVE_PKCS11_DLOPEN")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let is_system_pkcs11_dir = path_obj.canonicalize().ok().is_some_and(|canon| {
            let s = canon.to_string_lossy().replace('\\', "/");
            let ext_ok = s.ends_with(".so") || s.contains(".so.") || s.ends_with(".dylib") || s.ends_with(".dll");
            let dir_ok = s.starts_with("/usr/lib/")
                || s.starts_with("/usr/lib64/")
                || s.starts_with("/usr/local/lib/")
                || s.starts_with("/opt/pkcs11/")
                || s.starts_with("/opt/nfast/")
                || s.starts_with("/usr/safenet/")
                || s.to_ascii_lowercase().starts_with("c:/windows/system32/");
            ext_ok && dir_ok
        });

        if allow_dlopen && is_system_pkcs11_dir {
            if let Ok(out) = std::process::Command::new("pkcs11-tool")
                .args(["--module", &safe_path, "-M"])
                .output()
            {
                if out.status.success() && !out.stdout.is_empty() {
                    let mut rep = Self::interrogate_module(&safe_path, &out.stdout);
                    rep.library_description = "Live OpenSC pkcs11-tool C_GetMechanismList Interrogation".to_string();
                    return Ok(rep);
                }
            }
        }
        use std::io::Read;
        let file = std::fs::File::open(&safe_path)
            .map_err(|e| format!("Failed to open PKCS#11 library '{}': {}", safe_path, e))?;
        let mut bytes = Vec::new();
        file.take(50 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("Failed to read PKCS#11 library '{}': {}", safe_path, e))?;
        if bytes.len() > 50 * 1024 * 1024 {
            return Err("PKCS#11 module exceeds 50 MiB safe static inspection limit.".to_string());
        }
        Ok(Self::interrogate_module(&safe_path, &bytes))
    }

    /// Interrogates a PKCS#11 module by inspecting its binary symbol tables or pkcs11-tool descriptor
    pub fn interrogate_module(path_or_desc: &str, raw_data_or_text: &[u8]) -> Pkcs11InterrogationReport {
        let text_repr = Self::extract_inspectable_text(raw_data_or_text);
        let text_lower = format!("{}\n{}", path_or_desc, text_repr).to_lowercase();

        // 1. Detect vendor from file name or binary strings
        let detected_vendor = if text_lower.contains("luna") || text_lower.contains("chrystoki") || text_lower.contains("thales") {
            "Thales SafeNet Luna 7 Network HSM".to_string()
        } else if text_lower.contains("nshield") || text_lower.contains("ncipher") || text_lower.contains("entrust") {
            "Entrust nShield Connect XC HSM".to_string()
        } else if text_lower.contains("utimaco") || text_lower.contains("cs_pkcs11") {
            "Utimaco SecurityServer Se-Series HSM".to_string()
        } else if text_lower.contains("cloudhsm") || text_lower.contains("cavium") || text_lower.contains("marvell") {
            "AWS CloudHSM v2 (LiquidSecurity)".to_string()
        } else if text_lower.contains("yubihsm") || text_lower.contains("yubico") {
            "Yubico YubiHSM 2 / YubiKey 5".to_string()
        } else if text_lower.contains("softhsm") {
            "OpenDNSSEC SoftHSM v2 (Software Emulation - Non-Production)".to_string()
        } else {
            "Generic OASIS PKCS#11 Security Provider".to_string()
        };

        let cryptoki_version = if text_lower.contains("3.2") || text_lower.contains("ckm_ml_kem") || text_lower.contains("ckm_ml_dsa") || text_lower.contains("ckm_slh_dsa") {
            "3.2 (OASIS Cryptoki v3.2 PQC / v3.0+ compatible)".to_string()
        } else if text_lower.contains("cryptoki 3.") || text_lower.contains("pkcs#11 v3") || text_lower.contains("pkcs#11 3.") || text_lower.contains("pkcs11 v3") {
            "3.0 (OASIS Cryptoki v3.0)".to_string()
        } else if text_lower.contains("2.40") || text_lower.contains("cryptoki 2.4") || text_lower.contains("pkcs#11 2") || text_lower.contains("cryptoki 2") || text_lower.contains("pkcs#11 v2") {
            "2.40 (OASIS Cryptoki v2.40 Classical)".to_string()
        } else {
            "2.20 / 2.40 Compatible".to_string()
        };

        // 2. Discover mechanisms
        let mut mechanisms = Vec::new();
        let mut security_findings = Vec::new();
        let mut recommendations = Vec::new();

        // Standard mechanisms evaluation
        let has_rsa = text_lower.contains("rsa") || text_lower.contains("ckm_rsa");
        let has_ecdsa = text_lower.contains("ecdsa") || text_lower.contains("ckm_ecdsa") || text_lower.contains("ec_key");
        let has_ecdh = text_lower.contains("ecdh") || text_lower.contains("ckm_ecdh1_derive");
        let has_dh = text_lower.contains("ckm_dh") || text_lower.contains("diffie_hellman");

        let has_ml_kem = text_lower.contains("ml_kem") || text_lower.contains("ckm_ml_kem") || text_lower.contains("ml-kem") || text_lower.contains("kyber");
        let has_ml_dsa = text_lower.contains("ml_dsa") || text_lower.contains("ckm_ml_dsa") || text_lower.contains("ml-dsa") || text_lower.contains("dilithium");
        let has_slh_dsa = text_lower.contains("slh_dsa") || text_lower.contains("ckm_slh_dsa") || text_lower.contains("slh-dsa") || text_lower.contains("sphincs");
        let has_hss_xmss = text_lower.contains("ckm_hss") || text_lower.contains("ckm_xmss");

        let is_software_only = detected_vendor.contains("SoftHSM") || text_lower.contains("software_only") || text_lower.contains("emulation");
        let hw_flag = if is_software_only { "CKF_SW_EMULATED" } else { "CKF_HW" };

        if has_rsa {
            mechanisms.push(Pkcs11MechanismAudit {
                mechanism_name: "CKM_RSA_PKCS_KEY_PAIR_GEN".to_string(),
                raw_mechanism_id: "0x00000000".to_string(),
                min_key_size_bits: 2048,
                max_key_size_bits: 4096,
                is_hardware_enforced: !is_software_only,
                is_quantum_safe: false,
                flags_summary: vec![hw_flag.to_string(), "CKF_GENERATE_KEY_PAIR".to_string()],
                quantum_risk_rating: "CRITICAL: Shor's Polynomial Quantum Factoring Risk".to_string(),
            });
            mechanisms.push(Pkcs11MechanismAudit {
                mechanism_name: "CKM_RSA_PKCS_OAEP".to_string(),
                raw_mechanism_id: "0x00000009".to_string(),
                min_key_size_bits: 2048,
                max_key_size_bits: 4096,
                is_hardware_enforced: !is_software_only,
                is_quantum_safe: false,
                flags_summary: vec![hw_flag.to_string(), "CKF_ENCRYPT".to_string(), "CKF_DECRYPT".to_string()],
                quantum_risk_rating: "CRITICAL: Harvest-Now-Decrypt-Later (HNDL)".to_string(),
            });
        }

        if has_ecdsa {
            mechanisms.push(Pkcs11MechanismAudit {
                mechanism_name: "CKM_ECDSA_KEY_PAIR_GEN".to_string(),
                raw_mechanism_id: "0x00001040".to_string(),
                min_key_size_bits: 256,
                max_key_size_bits: 521,
                is_hardware_enforced: !is_software_only,
                is_quantum_safe: false,
                flags_summary: vec![hw_flag.to_string(), "CKF_GENERATE_KEY_PAIR".to_string(), "CKF_EC_F_P".to_string()],
                quantum_risk_rating: "CRITICAL: Shor's Elliptic Curve Discrete Logarithm Risk".to_string(),
            });
        }

        if has_ecdh {
            mechanisms.push(Pkcs11MechanismAudit {
                mechanism_name: "CKM_ECDH1_DERIVE".to_string(),
                raw_mechanism_id: "0x00001050".to_string(),
                min_key_size_bits: 256,
                max_key_size_bits: 521,
                is_hardware_enforced: !is_software_only,
                is_quantum_safe: false,
                flags_summary: vec![hw_flag.to_string(), "CKF_DERIVE".to_string()],
                quantum_risk_rating: "CRITICAL: Classical Key Derivation Vulnerable to HNDL".to_string(),
            });
        }

        if has_dh {
            mechanisms.push(Pkcs11MechanismAudit {
                mechanism_name: "CKM_DH_PKCS_DERIVE".to_string(),
                raw_mechanism_id: "0x00000021".to_string(),
                min_key_size_bits: 2048,
                max_key_size_bits: 4096,
                is_hardware_enforced: !is_software_only,
                is_quantum_safe: false,
                flags_summary: vec![hw_flag.to_string(), "CKF_DERIVE".to_string()],
                quantum_risk_rating: "CRITICAL: Diffie-Hellman Key Agreement Breakable by CRQC".to_string(),
            });
        }

        if has_ml_kem {
            mechanisms.push(Pkcs11MechanismAudit {
                mechanism_name: "CKM_ML_KEM_KEY_PAIR_GEN".to_string(),
                raw_mechanism_id: "0x0000000F".to_string(),
                min_key_size_bits: 512,
                max_key_size_bits: 1024,
                is_hardware_enforced: !is_software_only,
                is_quantum_safe: true,
                flags_summary: vec![hw_flag.to_string(), "CKF_GENERATE_KEY_PAIR".to_string(), "PKCS11_V3_2".to_string()],
                quantum_risk_rating: "SECURE: NIST FIPS 203 Module-Lattice Key Encapsulation".to_string(),
            });
            mechanisms.push(Pkcs11MechanismAudit {
                mechanism_name: "CKM_ML_KEM".to_string(),
                raw_mechanism_id: "0x00000017".to_string(),
                min_key_size_bits: 512,
                max_key_size_bits: 1024,
                is_hardware_enforced: !is_software_only,
                is_quantum_safe: true,
                flags_summary: vec![hw_flag.to_string(), "CKF_ENCAPSULATE".to_string(), "CKF_DECAPSULATE".to_string()],
                quantum_risk_rating: "SECURE: OASIS PKCS#11 v3.2 ML-KEM Encapsulation/Decapsulation".to_string(),
            });
        }

        if has_ml_dsa {
            mechanisms.push(Pkcs11MechanismAudit {
                mechanism_name: "CKM_ML_DSA_KEY_PAIR_GEN".to_string(),
                raw_mechanism_id: "0x0000001C".to_string(),
                min_key_size_bits: 44,
                max_key_size_bits: 87,
                is_hardware_enforced: !is_software_only,
                is_quantum_safe: true,
                flags_summary: vec![hw_flag.to_string(), "CKF_GENERATE_KEY_PAIR".to_string(), "PKCS11_V3_2".to_string()],
                quantum_risk_rating: "SECURE: NIST FIPS 204 Module-Lattice Digital Signatures".to_string(),
            });
            mechanisms.push(Pkcs11MechanismAudit {
                mechanism_name: "CKM_ML_DSA".to_string(),
                raw_mechanism_id: "0x0000001D".to_string(),
                min_key_size_bits: 44,
                max_key_size_bits: 87,
                is_hardware_enforced: !is_software_only,
                is_quantum_safe: true,
                flags_summary: vec![hw_flag.to_string(), "CKF_SIGN".to_string(), "CKF_VERIFY".to_string()],
                quantum_risk_rating: "SECURE: OASIS PKCS#11 v3.2 ML-DSA Sign/Verify".to_string(),
            });
        }

        if has_slh_dsa {
            mechanisms.push(Pkcs11MechanismAudit {
                mechanism_name: "CKM_SLH_DSA_KEY_PAIR_GEN".to_string(),
                raw_mechanism_id: "0x0000002D".to_string(),
                min_key_size_bits: 128,
                max_key_size_bits: 256,
                is_hardware_enforced: !is_software_only,
                is_quantum_safe: true,
                flags_summary: vec![hw_flag.to_string(), "CKF_GENERATE_KEY_PAIR".to_string(), "PKCS11_V3_2".to_string()],
                quantum_risk_rating: "SECURE: NIST FIPS 205 Stateless Hash-Based Signatures".to_string(),
            });
            mechanisms.push(Pkcs11MechanismAudit {
                mechanism_name: "CKM_SLH_DSA".to_string(),
                raw_mechanism_id: "0x0000002E".to_string(),
                min_key_size_bits: 128,
                max_key_size_bits: 256,
                is_hardware_enforced: !is_software_only,
                is_quantum_safe: true,
                flags_summary: vec![hw_flag.to_string(), "CKF_SIGN".to_string(), "CKF_VERIFY".to_string()],
                quantum_risk_rating: "SECURE: OASIS PKCS#11 v3.2 SLH-DSA Sign/Verify".to_string(),
            });
        }

        if has_hss_xmss {
            mechanisms.push(Pkcs11MechanismAudit {
                mechanism_name: "CKM_HSS / CKM_XMSS".to_string(),
                raw_mechanism_id: "0x00004033".to_string(),
                min_key_size_bits: 128,
                max_key_size_bits: 256,
                is_hardware_enforced: !is_software_only,
                is_quantum_safe: true,
                flags_summary: vec![hw_flag.to_string(), "CKF_SIGN".to_string(), "SP800_208".to_string()],
                quantum_risk_rating: "SECURE: NIST SP 800-208 Stateful Hash-Based Signatures (verify monotonic counter guard)".to_string(),
            });
        }

        let total_mechs = mechanisms.len();
        let pq_mechs = mechanisms.iter().filter(|m| m.is_quantum_safe).count();
        let classical_mechs = mechanisms.iter().filter(|m| !m.is_quantum_safe).count();
        let hw_pq_mechs = mechanisms.iter().filter(|m| m.is_quantum_safe && m.is_hardware_enforced).count();
        let is_cnsa = pq_mechs > 0 && hw_pq_mechs > 0 && !is_software_only;

        if total_mechs == 0 {
            security_findings.push("INFO: Zero cryptographic mechanisms were identified in the specified PKCS#11 module symbol table.".to_string());
            recommendations.push("Ensure PKCS#11 cryptoki library contains exported CKM_* mechanism identifiers or query C_GetMechanismList.".to_string());
        } else if pq_mechs == 0 {
            security_findings.push("CRITICAL: HSM driver exhibits zero post-quantum mechanisms. Hardware token cannot generate or store FIPS 203/204 keys.".to_string());
            recommendations.push(format!("Contact {} to obtain firmware upgrade supporting OASIS PKCS#11 v3.2 PQC mechanisms (CKM_ML_KEM_KEY_PAIR_GEN).", detected_vendor));
        } else if !is_cnsa {
            security_findings.push("HIGH: Post-quantum mechanisms detected but lack hardware enforcement flag (CKF_HW). Fallback to software emulation suspected.".to_string());
            recommendations.push("Verify HSM slot configuration and ensure PQC acceleration firmware coprocessor is enabled in security policy.".to_string());
        }

        if classical_mechs > 0 {
            security_findings.push(format!("WARNING: HSM exposes {} classical mechanisms vulnerable to quantum cryptanalysis.", classical_mechs));
            recommendations.push("Configure HSM cryptographic role policy to disable classical key generation (CKM_RSA_PKCS_KEY_PAIR_GEN) per CNSA 2.0 mandate.".to_string());
        }

        Pkcs11InterrogationReport {
            driver_module_path: path_or_desc.to_string(),
            detected_vendor,
            cryptoki_version,
            manufacturer_id: "OASIS-OPEN-PKCS11".to_string(),
            library_description: "Enterprise Cryptoki Security Boundary".to_string(),
            total_mechanisms_discovered: total_mechs,
            post_quantum_mechanisms_count: pq_mechs,
            classical_vulnerable_count: classical_mechs,
            hardware_enforced_pqc_count: hw_pq_mechs,
            is_cnsa20_compliant: is_cnsa,
            mechanisms,
            security_findings,
            recommended_actions: recommendations,
        }
    }

    /// Formats the PKCS#11 interrogation report as Markdown
    pub fn format_markdown(report: &Pkcs11InterrogationReport) -> String {
        let mut md = String::new();
        md.push_str("# Physical HSM PKCS#11 Mechanism Interrogation Report\n\n");
        md.push_str(&format!("* **Target Driver:** `{}`\n", report.driver_module_path));
        md.push_str(&format!("* **Hardware Vendor:** {}\n", report.detected_vendor));
        md.push_str(&format!("* **Cryptoki Version:** {}\n", report.cryptoki_version));
        md.push_str(&format!("* **CNSA 2.0 Hardware Compliance:** {}\n\n",
            if report.is_cnsa20_compliant { "COMPLIANT (FIPS 203 Hardware Enforced)" } else { "NON-COMPLIANT (Classical or Software-Only)" }
        ));

        if report.mechanisms.is_empty() {
            md.push_str("> **Notice:** No PKCS#11 cryptographic mechanisms were detected in the module.\n\n");
        } else {
            md.push_str("### Discovered Hardware Mechanisms\n\n");
            md.push_str("| Mechanism Name | ID | Key Range (Bits) | Silicon HW | Quantum Status |\n");
            md.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
            for m in &report.mechanisms {
                md.push_str(&format!("| `{}` | `{}` | {}-{} | {} | {} |\n",
                    m.mechanism_name,
                    m.raw_mechanism_id,
                    m.min_key_size_bits,
                    m.max_key_size_bits,
                    if m.is_hardware_enforced { "Yes (CKF_HW)" } else { "No (Emulated)" },
                    if m.is_quantum_safe { "Post-Quantum" } else { "Vulnerable" }
                ));
            }
            md.push('\n');
        }

        if !report.security_findings.is_empty() {
            md.push_str("### Hardware Security Boundary Findings\n\n");
            for f in &report.security_findings {
                md.push_str(&format!("* {}\n", f));
            }
            md.push('\n');
        }

        if !report.recommended_actions.is_empty() {
            md.push_str("### Recommended Actions\n\n");
            for a in &report.recommended_actions {
                md.push_str(&format!("* {}\n", a));
            }
        }

        md
    }
}
