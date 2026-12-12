//! Database Column-Level Envelope Encryption & Field-Level Migration Planner (CSFLE)
//!
//! Audits database models, ORM mappings (Spring Data JPA, Hibernate, Prisma,
//! SQLAlchemy, EF Core), and MongoDB Client-Side Field Level Encryption (CSFLE) schemas
//! for classical Data Encryption Key (DEK) / Key Encryption Key (KEK) wrapping.
//! Synthesizes zero-downtime, cursor-paginated batch migration workers using FIPS 203 ML-KEM.

use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedColumnDefinition {
    pub table_or_collection: String,
    pub column_or_field: String,
    pub orm_framework: String,
    pub dek_algorithm: String,
    pub kek_wrap_algorithm: String,
    pub is_quantum_safe: bool,
    pub encryption_type: String, // Deterministic vs Randomized / AEAD
    pub estimated_record_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbEnvelopeMigrationPlan {
    pub target_schema_or_model: String,
    pub total_encrypted_columns: usize,
    pub classical_vulnerable_columns_count: usize,
    pub columns: Vec<EncryptedColumnDefinition>,
    pub migration_timeline_hours: f64,
    pub generated_python_worker_script: String,
    pub generated_sql_cursor_migration: String,
    pub recommendations: Vec<String>,
}

pub struct DbEnvelopeScanner;

impl DbEnvelopeScanner {
    /// Inspects an ORM entity file, SQL DDL schema, or MongoDB CSFLE JSON definition
    pub fn audit_schema_or_orm(filename: &str, content: &str) -> DbEnvelopeMigrationPlan {
        let mut columns = Vec::new();
        let mut recommendations = Vec::new();

        let filename_lower = filename.to_lowercase();
        let content_lower = content.to_lowercase();

        let clean_ident = |raw: &str, fallback: &str| -> String {
            let cleaned: String = raw
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if cleaned.is_empty() { fallback.to_string() } else { cleaned }
        };

        // 1. Spring Data JPA / Hibernate (@Convert, @ColumnTransformer)
        if content.contains("@Entity") || content.contains("@Convert") || content.contains("@ColumnTransformer") {
            let mut current_entity = "UnnamedEntity".to_string();
            let lines: Vec<&str> = content.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                let line_trim = line.trim();
                if line_trim.starts_with("public class ") || line_trim.starts_with("class ") {
                    let parts: Vec<&str> = line_trim.split_whitespace().collect();
                    let cls_pos = parts.iter().position(|&p| p == "class").map(|p| p + 1).unwrap_or(1);
                    if let Some(cls) = parts.get(cls_pos) {
                        current_entity = clean_ident(cls, "UnnamedEntity");
                    }
                } else if line_trim.contains("@Convert") || line_trim.contains("CryptoConverter") || line_trim.contains("@Encrypted") {
                    // Extract the actual Java field name from the next non-annotation declaration line
                    let mut parsed_field = None;
                    for lookahead in lines.iter().skip(idx + 1).take(4) {
                        let lt = lookahead.trim();
                        if lt.is_empty() || lt.starts_with('@') || lt.starts_with("//") {
                            continue;
                        }
                        let before_eq = lt.split('=').next().unwrap_or(lt).trim_end_matches(';').trim();
                        if let Some(last_tok) = before_eq.split_whitespace().last() {
                            let cleaned = clean_ident(last_tok, "");
                            if !cleaned.is_empty() {
                                parsed_field = Some(cleaned);
                                break;
                            }
                        }
                    }
                    columns.push(EncryptedColumnDefinition {
                        table_or_collection: current_entity.clone(),
                        column_or_field: parsed_field.unwrap_or_else(|| "unnamed_field".to_string()),
                        orm_framework: "Spring Data JPA / Hibernate".to_string(),
                        dek_algorithm: "AES-256-GCM (DEK)".to_string(),
                        kek_wrap_algorithm: if content_lower.contains("mlkem") { "ML-KEM-768 (FIPS 203)".to_string() } else { "RSA-2048-OAEP (Legacy KEK)".to_string() },
                        is_quantum_safe: content_lower.contains("mlkem"),
                        encryption_type: "AEAD Randomized".to_string(),
                        estimated_record_count: 0,
                    });
                }
            }
        }

        // 2. Prisma Schema (schema.prisma)
        if filename_lower.contains("prisma") || (content.contains("model ") && content.contains("@id")) {
            let mut current_model = "UnnamedModel".to_string();
            let prisma_lines: Vec<&str> = content.lines().collect();
            for (idx, line) in prisma_lines.iter().enumerate() {
                let line_trim = line.trim();
                if line_trim.starts_with("model ") {
                    let parts: Vec<&str> = line_trim.split_whitespace().collect();
                    if parts.len() >= 2 {
                        current_model = clean_ident(parts[1], "UnnamedModel");
                    }
                } else if line_trim.contains("@encrypted") || line_trim.contains("/// @encrypted") {
                    let target_line = if line_trim.starts_with("//") {
                        prisma_lines.get(idx + 1).map(|l| l.trim()).unwrap_or("")
                    } else {
                        line_trim
                    };
                    let parts: Vec<&str> = target_line.split_whitespace().collect();
                    let raw_field = parts.first().copied().unwrap_or("unnamed_field");
                    let field_name = if raw_field.starts_with("//") || raw_field.is_empty() || !raw_field.chars().all(|c| c.is_alphanumeric() || c == '_') {
                        "unnamed_field"
                    } else {
                        raw_field
                    };
                    columns.push(EncryptedColumnDefinition {
                        table_or_collection: current_model.clone(),
                        column_or_field: field_name.to_string(),
                        orm_framework: "Prisma ORM (Node.js/TypeScript)".to_string(),
                        dek_algorithm: "AES-256-CBC + HMAC-SHA256".to_string(),
                        kek_wrap_algorithm: if content_lower.contains("mlkem") { "ML-KEM-768 (FIPS 203)".to_string() } else { "AWS-KMS-RSA-4096 (Classical KEK)".to_string() },
                        is_quantum_safe: content_lower.contains("mlkem"),
                        encryption_type: "Deterministic / Randomized".to_string(),
                        estimated_record_count: 0,
                    });
                }
            }
        }

        // 3. Python SQLAlchemy / Django
        if content.contains("models.Model") || content.contains("Base = declarative_base()") || content.contains("EncryptedCharField") {
            let mut current_table = "UnnamedTable".to_string();
            for line in content.lines() {
                let line_trim = line.trim();
                if line_trim.starts_with('#') || line_trim.is_empty() {
                    continue;
                }
                if line_trim.starts_with("class ") && line_trim.contains('(') {
                    let parts: Vec<&str> = line_trim.split('(').collect();
                    if !parts.is_empty() {
                        current_table = clean_ident(parts[0].trim_start_matches("class ").trim(), "UnnamedTable");
                    }
                } else if line_trim.contains("EncryptedCharField") || line_trim.contains("PGP_SYMMETRIC_ENCRYPT") || line_trim.contains("EncryptedType") {
                    let raw_field = line_trim.split('=').next().unwrap_or("unnamed_field").trim();
                    let field = clean_ident(raw_field, "unnamed_field");
                    let py_pqc = content_lower.contains("mlkem");
                    columns.push(EncryptedColumnDefinition {
                        table_or_collection: current_table.clone(),
                        column_or_field: field,
                        orm_framework: "Python SQLAlchemy / Django ORM".to_string(),
                        dek_algorithm: "AES-128/256-CFB (pgcrypto)".to_string(),
                        kek_wrap_algorithm: if py_pqc { "ML-KEM-768 (FIPS 203)".to_string() } else { "RSA-2048 Envelope".to_string() },
                        is_quantum_safe: py_pqc,
                        encryption_type: "Randomized Nonce".to_string(),
                        estimated_record_count: 0,
                    });
                }
            }
        }

        // 4. MongoDB CSFLE (Client-Side Field Level Encryption) JSON schema — parse actual fields from JSON
        if content.contains("bsonType") && (content.contains("encrypt") || content.contains("keyId")) {
            let mut extracted_any = false;
            if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(content) {
                let coll_name = json_val
                    .get("title")
                    .or_else(|| json_val.get("collection"))
                    .and_then(|v| v.as_str())
                    .map(|s| clean_ident(s, "csfle_collection"))
                    .unwrap_or_else(|| "csfle_collection".to_string());
                if let Some(props) = json_val.get("properties").and_then(|v| v.as_object()) {
                    for (field_name, field_obj) in props {
                        if let Some(enc) = field_obj.get("encrypt") {
                            let alg = enc.get("algorithm").and_then(|v| v.as_str()).unwrap_or("AEAD_AES_256_CBC_HMAC_SHA_512");
                            columns.push(EncryptedColumnDefinition {
                                table_or_collection: coll_name.clone(),
                                column_or_field: clean_ident(field_name, "encrypted_field"),
                                orm_framework: "MongoDB CSFLE / Queryable Encryption".to_string(),
                                dek_algorithm: alg.to_string(),
                                kek_wrap_algorithm: if content_lower.contains("mlkem") { "KMS ML-KEM-768".to_string() } else { "Cloud KMS Classical KEK".to_string() },
                                is_quantum_safe: content_lower.contains("mlkem"),
                                encryption_type: if alg.contains("Random") { "Randomized CSFLE" } else { "Deterministic CSFLE" }.to_string(),
                                estimated_record_count: 0,
                            });
                            extracted_any = true;
                        }
                    }
                }
            }
            if !extracted_any {
                columns.push(EncryptedColumnDefinition {
                    table_or_collection: clean_ident(filename, "csfle_collection"),
                    column_or_field: "encrypted_field".to_string(),
                    orm_framework: "MongoDB CSFLE / Queryable Encryption".to_string(),
                    dek_algorithm: "AEAD_AES_256_CBC_HMAC_SHA_512".to_string(),
                    kek_wrap_algorithm: if content_lower.contains("mlkem") { "KMS ML-KEM-768".to_string() } else { "Cloud KMS Classical KEK".to_string() },
                    is_quantum_safe: content_lower.contains("mlkem"),
                    encryption_type: "CSFLE Schema".to_string(),
                    estimated_record_count: 0,
                });
            }
        }

        let vulns = columns.iter().filter(|c| !c.is_quantum_safe).count();
        let total_records: u64 = columns.iter().map(|c| c.estimated_record_count).sum();
        let migration_hours = if total_records > 0 {
            (total_records as f64 / 1000.0) / 3600.0
        } else {
            0.0
        };

        if vulns > 0 {
            recommendations.push(format!("Found {} columns using classical RSA/ECC KEK key wrapping. Migrate envelope to ML-KEM-768.", vulns));
            recommendations.push("Query live database row statistics (`pg_class.reltuples` / MongoDB `collStats`) to compute exact re-encryption window.".to_string());
            recommendations.push("Maintain dual-decrypt phase (support legacy RSA and post-quantum ML-KEM DEKs simultaneously) before key retirement.".to_string());
        } else if columns.is_empty() {
            recommendations.push("Zero encrypted columns or envelope key fields detected in audited target.".to_string());
        } else {
            recommendations.push("All identified encrypted columns conform to Post-Quantum FIPS 203 ML-KEM envelope specifications.".to_string());
        }

        let (python_worker, sql_migration) = if columns.is_empty() {
            (
                "# Zero encrypted columns detected in target schema; no batch re-encryption worker required.\n".to_string(),
                "-- Zero encrypted columns detected; no database migration required.\n".to_string(),
            )
        } else {
            let py = format!(r#"# PQCanary Autonomous Database Column Re-encryption Worker
# Target: {} | Estimated Records: {} | Total Columns: {}
import time
import os
import psycopg2
from psycopg2.extras import RealDictCursor

BATCH_SIZE = 500
SLEEP_BETWEEN_BATCHES_SEC = 0.05

def reencrypt_batch(cursor, last_id):
    query = """
        SELECT id, {}
        FROM {}
        WHERE id > %s
        ORDER BY id ASC
        LIMIT %s
    """
    cursor.execute(query, (last_id, BATCH_SIZE))
    rows = cursor.fetchall()
    if not rows:
        return None, 0

    update_query = """
        UPDATE {}
        SET {} = %s, pqc_migrated = TRUE
        WHERE id = %s
    """
    for row in rows:
        row_id = row['id']
        raw_ciphertext = row['{}']
        # 1. Decapsulate / Decrypt with legacy KEK
        # 2. Encapsulate DEK with NIST FIPS 203 ML-KEM-768 KEK
        # cursor.execute(update_query, (reencrypted_val, row_id))
        last_id = row_id

    return last_id, len(rows)

print("Starting non-blocking zero-downtime post-quantum re-encryption...")
"#, filename, total_records, columns.len(),
                columns[0].column_or_field, columns[0].table_or_collection,
                columns[0].table_or_collection, columns[0].column_or_field,
                columns[0].column_or_field
            );

            let sql = format!(r#"-- PQCanary Non-Blocking Schema Evolution (Phase 1: Dual-Key Metadata)
ALTER TABLE {} ADD COLUMN IF NOT EXISTS {}_pqc_kek BYTEA;
ALTER TABLE {} ADD COLUMN IF NOT EXISTS pqc_migrated BOOLEAN DEFAULT FALSE;
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_{}_pqc_migration ON {} (id) WHERE pqc_migrated = FALSE;
"#, columns[0].table_or_collection, columns[0].column_or_field,
                columns[0].table_or_collection, columns[0].table_or_collection, columns[0].table_or_collection
            );
            (py, sql)
        };

        DbEnvelopeMigrationPlan {
            target_schema_or_model: filename.to_string(),
            total_encrypted_columns: columns.len(),
            classical_vulnerable_columns_count: vulns,
            columns,
            migration_timeline_hours: (migration_hours * 100.0).round() / 100.0,
            generated_python_worker_script: python_worker,
            generated_sql_cursor_migration: sql_migration,
            recommendations,
        }
    }

    /// Formats the database envelope migration plan as readable Markdown
    pub fn format_markdown(plan: &DbEnvelopeMigrationPlan) -> String {
        let mut md = String::new();
        md.push_str("# Database Column-Level Envelope Encryption (CSFLE) Migration Plan\n\n");
        md.push_str(&format!("* **Target Model / Schema:** `{}`\n", plan.target_schema_or_model));
        md.push_str(&format!("* **Encrypted Columns:** {} (Vulnerable Classical KEKs: {})\n",
            plan.total_encrypted_columns, plan.classical_vulnerable_columns_count));
        md.push_str(&format!("* **Projected Re-encryption Window:** ~{:.2} hours\n\n", plan.migration_timeline_hours));

        md.push_str("| Table / Model | Column / Field | Framework | DEK Algorithm | KEK Wrapping | Status |\n");
        md.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
        for c in &plan.columns {
            let status = if c.is_quantum_safe { "COMPLIANT (ML-KEM)" } else { "VULNERABLE (RSA/ECC)" };
            md.push_str(&format!("| `{}` | `{}` | {} | {} | `{}` | `{}` |\n",
                c.table_or_collection, c.column_or_field, c.orm_framework, c.dek_algorithm, c.kek_wrap_algorithm, status
            ));
        }

        md.push_str("\n### Non-Blocking SQL Schema Evolution DDL\n\n```sql\n");
        md.push_str(&plan.generated_sql_cursor_migration);
        md.push_str("```\n\n");

        md.push_str("### Re-encryption Worker Script Preview\n\n```python\n");
        md.push_str(&plan.generated_python_worker_script);
        md.push_str("```\n");

        md
    }
}
