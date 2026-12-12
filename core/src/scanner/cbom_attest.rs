//! Cryptographic Supply Chain Provenance & Sigstore Attestation for CBOMs
//!
//! Generates in-toto SLSA Provenance v1.0 and Sigstore / Cosign keyless digital
//! signing envelopes (DSSE) for CycloneDX 1.7 Cryptographic Bill of Materials (CBOM).
//! Provides non-repudiation and cryptographic integrity for regulatory submissions.

use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CbomAttestationEnvelope {
    pub cbom_artifact_sha256: String,
    pub cbom_artifact_sha512: String,
    pub predicate_type: String,
    pub dsse_envelope_json: String,
    pub cosign_verification_command: String,
    pub slsa_provenance_summary: String,
}

pub struct CbomAttestor;

impl CbomAttestor {
    /// Generates an unsigned in-toto SLSA Provenance v1.0 statement and DSSE envelope template for a CBOM.
    pub fn attest_cbom(
        cbom_json: &str,
        project_name: &str,
        signer_identity: &str,
    ) -> CbomAttestationEnvelope {
        // Calculate SHA-256 and SHA-512 digests of input CBOM
        use sha2::{Sha256, Sha512, Digest};
        let mut hasher256 = Sha256::new();
        hasher256.update(cbom_json.as_bytes());
        let sha256_hex = hasher256.finalize().iter().map(|b| format!("{:02x}", b)).collect::<String>();

        let mut hasher512 = Sha512::new();
        hasher512.update(cbom_json.as_bytes());
        let sha512_hex = hasher512.finalize().iter().map(|b| format!("{:02x}", b)).collect::<String>();

        let predicate_type = "https://slsa.dev/provenance/v1".to_string();
        let clean_project = project_name.replace(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.', "-");

        let in_toto_statement = serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {
                    "name": format!("{}-cbom.json", clean_project),
                    "digest": {
                        "sha256": sha256_hex,
                        "sha512": sha512_hex
                    }
                }
            ],
            "predicateType": predicate_type,
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://github.com/Iqumnov/PQCanary/attestation/cbom/v1",
                    "externalParameters": {
                        "project": project_name,
                        "signerIdentity": signer_identity
                    }
                },
                "runDetails": {
                    "builder": {
                        "id": format!("pkg:cargo/pqcanary-core@{}", env!("CARGO_PKG_VERSION"))
                    },
                    "metadata": {
                        "invocationId": format!("inv-{}", &sha256_hex[..sha256_hex.len().min(12)])
                    }
                }
            }
        });

        let statement_json = in_toto_statement.to_string();
        let encoded_payload = base64_encode(statement_json.as_bytes());

        // Unsigned DSSE envelope template ready for keyless OIDC signing via cosign
        let dsse_envelope = serde_json::json!({
            "payloadType": "application/vnd.in-toto+json",
            "payload": encoded_payload,
            "signatures": []
        });

        let dsse_json = dsse_envelope.to_string();

        let shell_quote = |s: &str| -> String {
            format!("'{}'", s.replace('\'', "'\\''"))
        };
        let cosign_cmd = format!(
            "cosign verify-blob-attestation --bundle {} --type slsaprovenance1 --certificate-identity {} --certificate-oidc-issuer https://token.actions.githubusercontent.com -- {}",
            shell_quote(&format!("{}-cbom.sigstore.json", clean_project)),
            shell_quote(signer_identity),
            shell_quote(&format!("{}-cbom.json", clean_project))
        );

        let summary = format!(
            "Unsigned in-toto SLSA Provenance v1.0 DSSE envelope generated for {} (SHA-256: {}); sign with cosign before verification.",
            project_name, &sha256_hex[..sha256_hex.len().min(16)]
        );

        CbomAttestationEnvelope {
            cbom_artifact_sha256: sha256_hex,
            cbom_artifact_sha512: sha512_hex,
            predicate_type,
            dsse_envelope_json: dsse_json,
            cosign_verification_command: cosign_cmd,
            slsa_provenance_summary: summary,
        }
    }

    /// Formats the CBOM attestation envelope as readable Markdown
    pub fn format_markdown(envelope: &CbomAttestationEnvelope) -> String {
        let esc = |s: &str| s.replace('`', "'").replace(['\r', '\n'], " ");
        let mut md = String::new();
        md.push_str("# Cryptographic Bill of Materials (CBOM) Supply Chain Attestation\n\n");
        md.push_str(&format!("* **CBOM SHA-256 Digest:** `{}`\n", esc(&envelope.cbom_artifact_sha256)));
        md.push_str(&format!("* **Predicate Specification:** `{}`\n", esc(&envelope.predicate_type)));
        md.push_str(&format!("* **Provenance Status:** {}\n\n", esc(&envelope.slsa_provenance_summary)));

        md.push_str("### Sigstore Cosign Verification Command\n\n```bash\n");
        md.push_str(&envelope.cosign_verification_command);
        md.push_str("\n```\n\n");

        md.push_str("### Dead Simple Signing Envelope (DSSE Envelope Preview)\n\n```json\n");
        md.push_str(&envelope.dsse_envelope_json);
        md.push_str("\n```\n");
        md
    }
}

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
