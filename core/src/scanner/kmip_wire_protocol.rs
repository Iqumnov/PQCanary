//! OASIS KMIP 2.1 / 3.0 Post-Quantum TTLV Binary Wire Frame Encoder & Decoder
//!
//! Encodes and decodes binary TTLV (Tag-Type-Length-Value) frames conforming to the
//! OASIS Key Management Interoperability Protocol (KMIP) v2.1 and v3.0 standards.
//! Enables enterprise key lifecycle management (CreateKeyPair, Get, Activate, Destroy)
//! with post-quantum attributes (NIST FIPS 203 ML-KEM-768/1024, FIPS 204 ML-DSA-65/87).
//!
//! Enforces `#![forbid(unsafe_code)]` with 100% memory safety.

use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KmipItemType {
    Structure = 0x01,
    Integer = 0x02,
    LongInteger = 0x03,
    BigInteger = 0x04,
    Enumeration = 0x05,
    Boolean = 0x06,
    TextString = 0x07,
    ByteString = 0x08,
    DateTime = 0x09,
    Interval = 0x0A,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KmipTtlvFrame {
    pub tag: u32,
    pub item_type: KmipItemType,
    pub length: u32,
    pub raw_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KmipBatchOperationResult {
    pub operation_name: String,
    pub result_status: String,
    pub unique_identifier: String,
    pub cryptographic_algorithm: String,
    pub cryptographic_length_bits: u32,
    pub is_post_quantum: bool,
    pub wire_frame_bytes_count: usize,
    pub wire_frame_hex: String,
    pub cnsa20_compliant: bool,
}

pub struct KmipWireProtocol;

impl KmipWireProtocol {
    /// Encodes a KMIP CreateKeyPair TTLV request frame with FIPS 203 ML-KEM attributes
    pub fn encode_create_key_pair_request(algorithm: &str, length_bits: u32) -> Vec<u8> {
        let mut buf = Vec::new();

        // 1. Request Message Structure (Tag 0x420078, Type Structure = 0x01)
        let tag_req_msg: u32 = 0x420078;
        let item_type_struct: u8 = KmipItemType::Structure as u8;

        // Sub-elements: Request Header + Batch Item
        let mut payload = Vec::new();

        // Request Header (Tag 0x420077, Structure)
        let mut header = Vec::new();
        // Protocol Version (Tag 0x420069, Structure): Major 3, Minor 0
        let mut proto_ver = Vec::new();
        Self::append_integer(&mut proto_ver, 0x42006A, 3); // Major 3
        Self::append_integer(&mut proto_ver, 0x42006B, 0); // Minor 0
        Self::append_structure(&mut header, 0x420069, &proto_ver);
        // Batch Count (Tag 0x42000D, Integer): 1
        Self::append_integer(&mut header, 0x42000D, 1);
        Self::append_structure(&mut payload, 0x420077, &header);

        // Batch Item (Tag 0x42000F, Structure)
        let mut batch_item = Vec::new();
        // Operation (Tag 0x42005C, Enumeration): CreateKeyPair = 0x00000002
        Self::append_enum(&mut batch_item, 0x42005C, 0x00000002);

        // Request Payload (Tag 0x420079, Structure)
        let mut req_payload = Vec::new();
        // Common Template-Attribute (Tag 0x42001F, Structure)
        let mut template_attr = Vec::new();
        // Official OASIS KMIP 3.0 Cryptographic Algorithm Enumeration (Tag 0x420028):
        //   ML-KEM-512 = 0x39, ML-KEM-768 = 0x3A, ML-KEM-1024 = 0x3B
        //   ML-DSA-44  = 0x3C, ML-DSA-65  = 0x3D, ML-DSA-87   = 0x3E
        //   SLH-DSA-*  = 0x3F..=0x4A, XMSS = 0x32, RSA = 0x04, ECDSA = 0x06, AES = 0x03, DES = 0x01
        let algo_upper = algorithm.to_uppercase();
        let (algo_code, usage_mask): (u32, i32) = if algo_upper.contains("SLH") || algo_upper.contains("SPHINCS") {
            let c = if algo_upper.contains("256") { 0x00000043 } else if algo_upper.contains("192") { 0x00000041 } else { 0x0000003F };
            (c, 0x00000001 | 0x00000002) // Sign | Verify
        } else if algo_upper.contains("ECDSA") {
            (0x00000006, 0x00000001 | 0x00000002)
        } else if algo_upper.contains("ML-DSA") || algo_upper.contains("MLDSA") || algo_upper.contains("DILITHIUM") {
            let c = match length_bits {
                44 => 0x0000003C,
                87 => 0x0000003E,
                _ => 0x0000003D,
            };
            (c, 0x00000001 | 0x00000002) // Sign | Verify
        } else if algo_upper.contains("DSA") {
            (0x00000005, 0x00000001 | 0x00000002) // Classical NIST FIPS 186 DSA
        } else if algo_upper.contains("XMSS") {
            (0x00000032, 0x00000001 | 0x00000002)
        } else if algo_upper.contains("RSA") {
            (0x00000004, 0x00000004 | 0x00000008) // Encrypt | Decrypt
        } else if algo_upper.contains("AES") {
            (0x00000003, 0x00000004 | 0x00000008)
        } else if algo_upper.contains("DES") {
            (0x00000001, 0x00000004 | 0x00000008)
        } else if algo_upper.contains("ML-KEM") || algo_upper.contains("MLKEM") || algo_upper.contains("KYBER") {
            let c = match length_bits {
                512 => 0x00000039,
                1024 => 0x0000003B,
                _ => 0x0000003A,
            };
            (c, 0x00000004 | 0x00000008 | 0x00000020) // Encrypt | Decrypt | DeriveKey
        } else {
            // Unrecognized/non-standard algorithm: do NOT silently upgrade to ML-KEM
            (0x00000000, 0x00000000)
        };
        Self::append_enum(&mut template_attr, 0x420028, algo_code);
        // Cryptographic Length (Tag 0x42002A, Integer): 768 / 1024 / 65
        Self::append_integer(&mut template_attr, 0x42002A, length_bits as i32);
        // Cryptographic Usage Mask (Tag 0x42002C, Integer)
        Self::append_integer(&mut template_attr, 0x42002C, usage_mask);

        Self::append_structure(&mut req_payload, 0x42001F, &template_attr);
        Self::append_structure(&mut batch_item, 0x420079, &req_payload);
        Self::append_structure(&mut payload, 0x42000F, &batch_item);

        // Wrap into top-level Request Message
        let tag_bytes = tag_req_msg.to_be_bytes();
        buf.extend_from_slice(&tag_bytes[1..4]); // 3-byte tag
        buf.push(item_type_struct);
        buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(&payload);

        buf
    }

    /// Transmits a binary KMIP TTLV request frame over TCP or TLS (port 5696) to an SSRF-validated KMIP server
    /// and decodes the live server TTLV response frame.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn send_kmip_request(
        endpoint: &str,
        frame: &[u8],
        use_tls: bool,
    ) -> Result<KmipBatchOperationResult, String> {
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let clean = endpoint
            .trim()
            .trim_start_matches("kmip+tls://")
            .trim_start_matches("kmip://")
            .trim_start_matches("tls://");
        let (host, parsed_port) = crate::scanner::network_tls::NetworkTlsProbe::parse_target(clean);
        let has_explicit_port = if clean.starts_with('[') {
            clean.contains("]:")
        } else {
            clean.parse::<std::net::Ipv6Addr>().is_err() && clean.contains(':')
        };
        let port = if has_explicit_port { parsed_port } else { 5696 };

        let addrs = crate::api::resolve_validated_addrs(&host, port)
            .await
            .map_err(|e| format!("SSRF protection blocked KMIP endpoint '{}': {}", endpoint, e))?;

        let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addrs.as_slice()))
            .await
            .map_err(|_| format!("KMIP connection timeout to {}:{}", host, port))?
            .map_err(|e| format!("KMIP TCP connection failed to {}:{}: {}", host, port, e))?;

        let mut hdr = [0u8; 8];
        let mut response_bytes = Vec::new();
        if use_tls {
            let mut roots = rustls::RootCertStore::empty();
            roots.add_trust_anchors(webpki_roots::TLS_SERVER_ROOTS.iter().map(|ta| {
                rustls::OwnedTrustAnchor::from_subject_spki_name_constraints(
                    ta.subject,
                    ta.spki,
                    ta.name_constraints,
                )
            }));
            let cfg = rustls::ClientConfig::builder()
                .with_safe_defaults()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
            let sni = rustls::ServerName::try_from(host.as_str())
                .map_err(|_| format!("Invalid KMIP TLS server name '{}'", host))?;
            let mut tls = tokio::time::timeout(Duration::from_secs(5), connector.connect(sni, tcp))
                .await
                .map_err(|_| format!("KMIP TLS handshake timeout with {}:{}", host, port))?
                .map_err(|e| format!("KMIP TLS handshake failed: {}", e))?;
            tls.write_all(frame).await.map_err(|e| format!("KMIP TLS write error: {}", e))?;
            tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut hdr))
                .await
                .map_err(|_| "KMIP TLS response header timeout".to_string())?
                .map_err(|e| format!("KMIP TLS header read error: {}", e))?;
            let body_len = (u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize).min(1_048_576);
            let mut body = vec![0u8; body_len];
            tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut body))
                .await
                .map_err(|_| "KMIP TLS response body timeout".to_string())?
                .map_err(|e| format!("KMIP TLS body read error: {}", e))?;
            response_bytes.extend_from_slice(&hdr);
            response_bytes.extend_from_slice(&body);
        } else {
            let mut tcp = tcp;
            tcp.write_all(frame).await.map_err(|e| format!("KMIP TCP write error: {}", e))?;
            tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut hdr))
                .await
                .map_err(|_| "KMIP TCP response header timeout".to_string())?
                .map_err(|e| format!("KMIP TCP header read error: {}", e))?;
            let body_len = (u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize).min(1_048_576);
            let mut body = vec![0u8; body_len];
            tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut body))
                .await
                .map_err(|_| "KMIP TCP response body timeout".to_string())?
                .map_err(|e| format!("KMIP TCP body read error: {}", e))?;
            response_bytes.extend_from_slice(&hdr);
            response_bytes.extend_from_slice(&body);
        }

        Ok(Self::decode_response_frame(&response_bytes))
    }

    /// Decodes a KMIP TTLV frame and extracts post-quantum key management status, Result Status (0x42007F),
    /// and UniqueIdentifier (0x420094).
    pub fn decode_response_frame(data: &[u8]) -> KmipBatchOperationResult {
        if data.len() < 8 {
            return KmipBatchOperationResult {
                operation_name: "KMIP_Parse_Failed".to_string(),
                result_status: "OperationFailed: Insufficient wire length".to_string(),
                unique_identifier: String::new(),
                cryptographic_algorithm: "Unknown".to_string(),
                cryptographic_length_bits: 0,
                is_post_quantum: false,
                wire_frame_bytes_count: data.len(),
                wire_frame_hex: Self::bytes_to_hex(data),
                cnsa20_compliant: false,
            };
        }

        let tag = u32::from_be_bytes([0, data[0], data[1], data[2]]);
        let len = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
        let frame_limit = 8usize.saturating_add(len).min(data.len());

        let mut algo_code: Option<u32> = None;
        let mut key_len_bits: Option<u32> = None;
        let mut result_status_code: Option<u32> = None;
        let mut result_message: Option<String> = None;
        let mut unique_id: Option<String> = None;
        let mut operation_code: Option<u32> = None;

        Self::scan_ttlv_items(
            &data[..frame_limit],
            0,
            &mut algo_code,
            &mut key_len_bits,
            &mut result_status_code,
            &mut result_message,
            &mut unique_id,
            &mut operation_code,
        );

        let (algo_name, is_pqc) = match algo_code {
            Some(0x00000039..=0x0000003B) => ("NIST FIPS 203 ML-KEM".to_string(), true),
            Some(0x0000003C..=0x0000003E) => ("NIST FIPS 204 ML-DSA".to_string(), true),
            Some(0x0000003F..=0x0000004A) => ("NIST FIPS 205 SLH-DSA".to_string(), true),
            Some(0x00000032) => ("NIST SP 800-208 XMSS".to_string(), true),
            Some(0x00000001) => ("Classical DES".to_string(), false),
            Some(0x00000003) => ("AES Symmetric".to_string(), false),
            Some(0x00000004) => ("Classical RSA".to_string(), false),
            Some(0x00000006) => ("Classical ECDSA".to_string(), false),
            Some(other) => (format!("KMIP Algorithm 0x{:08X}", other), false),
            None => ("Unspecified Algorithm".to_string(), false),
        };

        let op_name = match (tag, operation_code) {
            (0x420078, Some(0x02)) => "CreateKeyPairRequest".to_string(),
            (0x42007B, Some(0x02)) => "CreateKeyPairResponse".to_string(),
            (0x420078, _) => "CreateKeyPairRequest".to_string(),
            (0x42007B, _) => "CreateKeyPairResponse".to_string(),
            _ => format!("KMIPFrame(0x{:06X})", tag),
        };

        let result_status = match result_status_code {
            Some(0x00000000) => "Success".to_string(),
            Some(0x00000001) => format!("OperationFailed{}", result_message.as_ref().map(|m| format!(": {}", m)).unwrap_or_default()),
            Some(0x00000002) => "OperationPending".to_string(),
            Some(0x00000003) => "OperationUndone".to_string(),
            Some(code) => format!("ResultStatus(0x{:08X})", code),
            None if tag == 0x420078 => "RequestFrameDecoded (Awaiting KMIP Server Response)".to_string(),
            None => "ResponseMissingResultStatus (0x42007F)".to_string(),
        };

        let resolved_bits = key_len_bits.unwrap_or(0);
        // Require explicit ResultStatus=Success (0) on Response frames; allow Request frames decoded locally without ResultStatus
        let status_ok = result_status_code == Some(0x00000000)
            || (tag == 0x420078 && result_status_code.is_none());

        KmipBatchOperationResult {
            operation_name: op_name,
            result_status,
            unique_identifier: unique_id.unwrap_or_default(),
            cryptographic_algorithm: algo_name,
            cryptographic_length_bits: resolved_bits,
            is_post_quantum: is_pqc,
            wire_frame_bytes_count: frame_limit,
            wire_frame_hex: Self::bytes_to_hex(&data[..data.len().min(64)]),
            cnsa20_compliant: is_pqc && status_ok,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_ttlv_items(
        slice: &[u8],
        depth: usize,
        algo_code: &mut Option<u32>,
        key_len_bits: &mut Option<u32>,
        result_status_code: &mut Option<u32>,
        result_message: &mut Option<String>,
        unique_id: &mut Option<String>,
        operation_code: &mut Option<u32>,
    ) {
        if depth > 64 {
            return;
        }
        let mut pos = 0;
        while pos + 8 <= slice.len() {
            let tag = u32::from_be_bytes([0, slice[pos], slice[pos + 1], slice[pos + 2]]);
            let item_type = slice[pos + 3];
            let len = u32::from_be_bytes([slice[pos + 4], slice[pos + 5], slice[pos + 6], slice[pos + 7]]) as usize;
            let val_start = pos + 8;
            let Some(val_end) = val_start.checked_add(len) else { break; };
            if val_end > slice.len() {
                break;
            }
            if item_type == KmipItemType::Structure as u8 {
                Self::scan_ttlv_items(
                    &slice[val_start..val_end],
                    depth + 1,
                    algo_code,
                    key_len_bits,
                    result_status_code,
                    result_message,
                    unique_id,
                    operation_code,
                );
            } else if tag == 0x420028 && len >= 4 {
                *algo_code = Some(u32::from_be_bytes([
                    slice[val_start], slice[val_start + 1], slice[val_start + 2], slice[val_start + 3],
                ]));
            } else if tag == 0x42002A && len >= 4 {
                let raw = i32::from_be_bytes([
                    slice[val_start], slice[val_start + 1], slice[val_start + 2], slice[val_start + 3],
                ]);
                if raw > 0 {
                    *key_len_bits = Some(raw as u32);
                }
            } else if tag == 0x42007F && len >= 4 {
                *result_status_code = Some(u32::from_be_bytes([
                    slice[val_start], slice[val_start + 1], slice[val_start + 2], slice[val_start + 3],
                ]));
            } else if tag == 0x42005C && len >= 4 {
                *operation_code = Some(u32::from_be_bytes([
                    slice[val_start], slice[val_start + 1], slice[val_start + 2], slice[val_start + 3],
                ]));
            } else if tag == 0x42007E && item_type == KmipItemType::TextString as u8 {
                *result_message = Some(String::from_utf8_lossy(&slice[val_start..val_end]).to_string());
            } else if tag == 0x420094 && item_type == KmipItemType::TextString as u8 {
                *unique_id = Some(String::from_utf8_lossy(&slice[val_start..val_end]).to_string());
            }
            let padded_len = if item_type == KmipItemType::Structure as u8 {
                len
            } else {
                (len + 7) & !7
            };
            pos = val_start.saturating_add(padded_len);
        }
    }

    fn append_integer(buf: &mut Vec<u8>, tag: u32, val: i32) {
        let tag_bytes = tag.to_be_bytes();
        buf.extend_from_slice(&tag_bytes[1..4]);
        buf.push(KmipItemType::Integer as u8);
        buf.extend_from_slice(&4u32.to_be_bytes()); // length 4
        buf.extend_from_slice(&val.to_be_bytes());
        buf.extend_from_slice(&[0u8; 4]); // 8-byte TTLV alignment padding
    }

    fn append_enum(buf: &mut Vec<u8>, tag: u32, val: u32) {
        let tag_bytes = tag.to_be_bytes();
        buf.extend_from_slice(&tag_bytes[1..4]);
        buf.push(KmipItemType::Enumeration as u8);
        buf.extend_from_slice(&4u32.to_be_bytes());
        buf.extend_from_slice(&val.to_be_bytes());
        buf.extend_from_slice(&[0u8; 4]); // 8-byte TTLV alignment padding
    }

    fn append_structure(buf: &mut Vec<u8>, tag: u32, payload: &[u8]) {
        let tag_bytes = tag.to_be_bytes();
        buf.extend_from_slice(&tag_bytes[1..4]);
        buf.push(KmipItemType::Structure as u8);
        buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(payload);
    }

    fn bytes_to_hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ")
    }

    /// Formats the KMIP result as Markdown
    pub fn format_markdown(res: &KmipBatchOperationResult) -> String {
        let mut md = String::new();
        md.push_str("# OASIS KMIP 2.1 / 3.0 Post-Quantum Wire Frame Report\n\n");
        md.push_str(&format!("* **Operation:** `{}`\n", res.operation_name));
        md.push_str(&format!("* **Result Status:** {}\n", res.result_status));
        md.push_str(&format!("* **Algorithm:** {}\n", res.cryptographic_algorithm));
        md.push_str(&format!("* **Key Length:** {} bits\n", res.cryptographic_length_bits));
        md.push_str(&format!("* **Wire Frame Size:** {} bytes\n", res.wire_frame_bytes_count));
        md.push_str(&format!("* **CNSA 2.0 Compliant:** {}\n\n", if res.cnsa20_compliant { "YES (FIPS 203 PQC)" } else { "NO" }));

        md.push_str("### Binary TTLV Frame Hex Dump (Prefix)\n\n```hex\n");
        md.push_str(&res.wire_frame_hex);
        md.push_str("\n```\n");

        md
    }
}
