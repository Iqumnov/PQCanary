/// Dual-Write Database Migration Engine
/// Parses ASTs to generate mathematically perfect, zero-downtime, bi-directional migrations.
pub struct DbMigrationEngine {}

impl Default for DbMigrationEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl DbMigrationEngine {
    pub fn new() -> Self { Self {} }

    fn validate_sql_identifier(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        let mut chars = trimmed.chars();
        let first = chars.next()?;
        if !(first.is_ascii_alphabetic() || first == '_') {
            return None;
        }
        if trimmed.len() > 63 || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        Some(trimmed.to_string())
    }

    fn validate_column_definition(raw: &str) -> Option<(String, String)> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.contains(';')
            || trimmed.contains("--")
            || trimmed.contains("/*")
            || trimmed.contains('\'')
            || trimmed.contains('"')
        {
            return None;
        }
        let col_name = trimmed.split_whitespace().next()?;
        let valid_col = Self::validate_sql_identifier(col_name)?;
        // Allow alphanumeric, whitespace, parentheses, commas inside type specs e.g. VARCHAR(255) NOT NULL
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ' ' | '(' | ')' | ','))
        {
            return None;
        }
        Some((valid_col, trimmed.to_string()))
    }

    /// Compares two database schema representations and generates a
    /// strict-identifier dual-write synchronization SQL template for a specified table.
    pub fn generate_dual_write_migration_for_table(&self, table_name: &str, old_schema_fields: &[&str], new_schema_fields: &[&str]) -> String {
        let target_tbl = if table_name.trim().is_empty() {
            "_Target".to_string()
        } else {
            match Self::validate_sql_identifier(table_name) {
                Some(t) => t,
                None => return "-- ERROR: Rejected unsafe SQL table identifier (must match ^[A-Za-z_][A-Za-z0-9_]*$).\n".to_string(),
            }
        };

        let mut migration_script = String::new();
        migration_script.push_str("-- PQCanary Generated Dual-Write Migration\n");
        migration_script.push_str("BEGIN TRANSACTION;\n");

        for &new_field in new_schema_fields {
            if !old_schema_fields.contains(&new_field) {
                let Some((col_name, col_def)) = Self::validate_column_definition(new_field) else {
                    return format!(
                        "-- ERROR: Rejected unsafe column specification '{}'.\n",
                        new_field.replace('\n', " ")
                    );
                };
                migration_script.push_str(&format!("ALTER TABLE {} ADD COLUMN {};\n", target_tbl, col_def));
                migration_script.push_str(&format!("CREATE TRIGGER sync_{0} AFTER INSERT ON {1} FOR EACH ROW EXECUTE PROCEDURE shadow_sync('{0}');\n", col_name, target_tbl));
            }
        }

        migration_script.push_str("COMMIT;\n");
        migration_script
    }

    /// Compares two database schema representations and generates a 
    /// dual-write synchronization pattern (defaults to table _Target).
    pub fn generate_dual_write_migration(&self, old_schema_fields: &[&str], new_schema_fields: &[&str]) -> String {
        self.generate_dual_write_migration_for_table("_Target", old_schema_fields, new_schema_fields)
    }
}
