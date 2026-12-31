use crate::engine::PersistedStore;
use crate::models::{
    AuditEntry, AuditVerificationResult, EvaluationRun, ExecutionJob, ReasoningRecord,
};
use crate::security::sha256_str;
use crate::CoreError;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct SqliteStore {
    conn: Connection,
}

impl SqliteStore {
    pub fn open_file(path: &Path) -> Result<Self, CoreError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<(), CoreError> {
        self.conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            );
            "#,
        )?;

        let current_version: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);

        if current_version < 1 {
            let tx = self.conn.unchecked_transaction()?;
            tx.execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS kv_state (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS investigations (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    lifecycle_stage TEXT NOT NULL,
                    execution_mode TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sources (
                    id TEXT PRIMARY KEY,
                    investigation_id TEXT,
                    domain TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    policy_status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS reasoning_records (
                    id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    confidence_score INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS execution_jobs (
                    id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    priority INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evaluation_runs (
                    id TEXT PRIMARY KEY,
                    suite_name TEXT NOT NULL,
                    precision_pct REAL NOT NULL,
                    recall_pct REAL NOT NULL,
                    payload_json TEXT NOT NULL,
                    executed_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                INSERT INTO schema_migrations (version, name, applied_at)
                VALUES (1, '0001_initial_relational_schema', datetime('now'));
                "#,
            )?;
            tx.commit()?;
        }
        Ok(())
    }

    pub fn load_snapshot(&self) -> Result<Option<PersistedStore>, CoreError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value_json FROM kv_state WHERE key = 'persisted_store_v1'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    pub fn save_snapshot(&mut self, store: &PersistedStore) -> Result<(), CoreError> {
        let now = Utc::now().to_rfc3339();
        let tx = self.conn.transaction()?;
        let full_json = serde_json::to_string(store)?;
        tx.execute(
            "INSERT INTO kv_state (key, value_json, updated_at)
             VALUES ('persisted_store_v1', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![full_json, now],
        )?;

        tx.execute("DELETE FROM investigations", [])?;
        for inv in &store.investigations {
            let payload = serde_json::to_string(inv)?;
            let stage_json = serde_json::to_string(&inv.lifecycle_stage)?;
            let mode_json = serde_json::to_string(&inv.execution_mode)?;
            tx.execute(
                "INSERT INTO investigations (id, name, lifecycle_stage, execution_mode, payload_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![inv.id, inv.name, stage_json, mode_json, payload, now],
            )?;
        }

        tx.execute("DELETE FROM sources", [])?;
        for src in &store.sources {
            let payload = serde_json::to_string(src)?;
            let policy_json = serde_json::to_string(&src.policy_status)?;
            tx.execute(
                "INSERT INTO sources (id, investigation_id, domain, content_sha256, policy_status, payload_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    src.id,
                    src.investigation_id,
                    src.domain,
                    src.content_sha256,
                    policy_json,
                    payload,
                    now
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn upsert_reasoning_record(&self, rec: &ReasoningRecord) -> Result<(), CoreError> {
        let payload = serde_json::to_string(rec)?;
        let cat = serde_json::to_string(&rec.category)?;
        self.conn.execute(
            "INSERT INTO reasoning_records (id, investigation_id, category, confidence_score, payload_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET payload_json = excluded.payload_json, confidence_score = excluded.confidence_score",
            params![
                rec.id,
                rec.investigation_id,
                cat,
                rec.confidence_score as i64,
                payload,
                rec.created_at
            ],
        )?;
        Ok(())
    }

    pub fn upsert_job(&self, job: &ExecutionJob) -> Result<(), CoreError> {
        let payload = serde_json::to_string(job)?;
        let stage = serde_json::to_string(&job.stage)?;
        let status = serde_json::to_string(&job.status)?;
        self.conn.execute(
            "INSERT INTO execution_jobs (id, investigation_id, stage, priority, status, payload_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET status = excluded.status, payload_json = excluded.payload_json, updated_at = excluded.updated_at",
            params![
                job.id,
                job.investigation_id,
                stage,
                job.priority as i64,
                status,
                payload,
                job.updated_at
            ],
        )?;
        Ok(())
    }

    pub fn list_jobs(&self) -> Result<Vec<ExecutionJob>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT payload_json FROM execution_jobs ORDER BY priority DESC, updated_at DESC",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn insert_eval_run(&self, run: &EvaluationRun) -> Result<(), CoreError> {
        let payload = serde_json::to_string(run)?;
        self.conn.execute(
            "INSERT INTO evaluation_runs (id, suite_name, precision_pct, recall_pct, payload_json, executed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET payload_json = excluded.payload_json",
            params![
                run.id,
                run.suite_name,
                run.precision_pct,
                run.recall_pct,
                payload,
                run.executed_at
            ],
        )?;
        Ok(())
    }

    pub fn list_eval_runs(&self) -> Result<Vec<EvaluationRun>, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload_json FROM evaluation_runs ORDER BY executed_at DESC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn append_audit(
        &self,
        actor: &str,
        action: &str,
        target_id: &str,
        payload_summary: &str,
    ) -> Result<AuditEntry, CoreError> {
        let timestamp = Utc::now().to_rfc3339();
        let payload_sha256 = sha256_str(payload_summary);
        let (last_seq, prev_hash): (i64, String) = self
            .conn
            .query_row(
                "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .unwrap_or((0, GENESIS_HASH.to_string()));

        let next_seq = last_seq + 1;
        let canonical = format!(
            "{next_seq}|{timestamp}|{actor}|{action}|{target_id}|{payload_sha256}|{prev_hash}"
        );
        let entry_hash = sha256_str(&canonical);

        self.conn.execute(
            "INSERT INTO audit_log (seq, timestamp, actor, action, target_id, payload_sha256, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                next_seq,
                timestamp,
                actor,
                action,
                target_id,
                payload_sha256,
                prev_hash,
                entry_hash
            ],
        )?;

        Ok(AuditEntry {
            seq: next_seq,
            timestamp,
            actor: actor.to_string(),
            action: action.to_string(),
            target_id: target_id.to_string(),
            payload_sha256,
            prev_hash,
            entry_hash,
        })
    }

    pub fn list_audit_entries(&self, limit: usize) -> Result<Vec<AuditEntry>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, timestamp, actor, action, target_id, payload_sha256, prev_hash, entry_hash
             FROM audit_log ORDER BY seq DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit as i64], |row| {
            Ok(AuditEntry {
                seq: row.get(0)?,
                timestamp: row.get(1)?,
                actor: row.get(2)?,
                action: row.get(3)?,
                target_id: row.get(4)?,
                payload_sha256: row.get(5)?,
                prev_hash: row.get(6)?,
                entry_hash: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn verify_audit_chain(&self) -> Result<AuditVerificationResult, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, timestamp, actor, action, target_id, payload_sha256, prev_hash, entry_hash
             FROM audit_log ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AuditEntry {
                seq: row.get(0)?,
                timestamp: row.get(1)?,
                actor: row.get(2)?,
                action: row.get(3)?,
                target_id: row.get(4)?,
                payload_sha256: row.get(5)?,
                prev_hash: row.get(6)?,
                entry_hash: row.get(7)?,
            })
        })?;

        let mut expected_prev = GENESIS_HASH.to_string();
        let mut count = 0usize;
        for row in rows {
            let entry = row?;
            count += 1;
            if entry.prev_hash != expected_prev {
                return Ok(AuditVerificationResult {
                    valid: false,
                    entries_checked: count,
                    broken_at_seq: Some(entry.seq),
                    message: format!("Previous hash mismatch at audit seq {}.", entry.seq),
                });
            }
            let canonical = format!(
                "{}|{}|{}|{}|{}|{}|{}",
                entry.seq,
                entry.timestamp,
                entry.actor,
                entry.action,
                entry.target_id,
                entry.payload_sha256,
                entry.prev_hash
            );
            let recomputed = sha256_str(&canonical);
            if recomputed != entry.entry_hash {
                return Ok(AuditVerificationResult {
                    valid: false,
                    entries_checked: count,
                    broken_at_seq: Some(entry.seq),
                    message: format!("Entry digest mismatch at audit seq {}.", entry.seq),
                });
            }
            expected_prev = entry.entry_hash;
        }

        Ok(AuditVerificationResult {
            valid: true,
            entries_checked: count,
            broken_at_seq: None,
            message: format!("Verified {count} SHA-256 chained audit entries."),
        })
    }
}
