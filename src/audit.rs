//! The audit log. Every request is recorded, accepted or refused, with the reason.
//! Values are never stored, only who asked, from where, for what, why, and what happened.
//!
//! Two layers protect it:
//! - Triggers refuse edits and deletes made through SQLite.
//! - Each entry stores the hash of the entry before it. Anyone who edits the file by other
//!   means breaks the chain, and `middleman verify-log` names the first broken entry.
//!
//! Budgets are counted from this log, so they survive restarts. The same file holds the
//! approval queue for actions waiting on a person.

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::path::Path;

pub struct Audit {
    conn: Connection,
}

pub struct Entry<'a> {
    pub requester: &'a str,
    pub machine: &'a str,
    pub ip: &'a str,
    pub transport: &'a str,
    pub action: &'a str,
    pub reason: &'a str,
    pub outcome: &'a str,
    pub detail: &'a str,
    pub rows: i64,
    pub level: i64,
}

pub struct Pending {
    pub id: String,
    pub ts: String,
    pub requester: String,
    pub action: String,
    pub reason: String,
    pub summary: String,
}

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS log (
    id        INTEGER PRIMARY KEY,
    ts        TEXT    NOT NULL,
    requester TEXT    NOT NULL,
    machine   TEXT    NOT NULL,
    ip        TEXT    NOT NULL,
    transport TEXT    NOT NULL,
    action    TEXT    NOT NULL,
    reason    TEXT    NOT NULL,
    outcome   TEXT    NOT NULL,
    detail    TEXT    NOT NULL,
    rows      INTEGER NOT NULL,
    level     INTEGER NOT NULL,
    prev      TEXT    NOT NULL,
    hash      TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS log_by_requester ON log (requester, ts);
CREATE INDEX IF NOT EXISTS log_by_ip ON log (ip, ts);
CREATE TRIGGER IF NOT EXISTS log_no_update BEFORE UPDATE ON log
    BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS log_no_delete BEFORE DELETE ON log
    BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;

CREATE TABLE IF NOT EXISTS approvals (
    id         TEXT PRIMARY KEY,
    ts         TEXT NOT NULL,
    requester  TEXT NOT NULL,
    action     TEXT NOT NULL,
    reason     TEXT NOT NULL,
    summary    TEXT NOT NULL,
    status     TEXT NOT NULL,
    decided_by TEXT,
    decided_ts TEXT
);
";

const NOW: &str = "strftime('%Y-%m-%dT%H:%M:%fZ', 'now')";

/// The hash of one entry. Each field is length-prefixed so no two different entries can
/// ever serialize to the same text.
fn entry_hash(prev: &str, ts: &str, e: &Entry) -> String {
    let mut h = Sha256::new();
    let rows = e.rows.to_string();
    let level = e.level.to_string();
    for field in [
        prev, ts, e.requester, e.machine, e.ip, e.transport, e.action, e.reason, e.outcome, e.detail, &rows, &level,
    ] {
        h.update(field.len().to_string().as_bytes());
        h.update(b":");
        h.update(field.as_bytes());
        h.update(b";");
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

impl Audit {
    pub fn open(path: &Path) -> Result<Audit, String> {
        let conn = Connection::open(path).map_err(|e| format!("cannot open audit log {}: {e}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_millis(5000)).map_err(|e| e.to_string())?;
        let old_format: bool = conn
            .query_row("SELECT COUNT(*) FROM pragma_table_info('log') WHERE name = 'requester'", [], |r| {
                r.get::<_, i64>(0)
            })
            .map(|n| n > 0)
            .unwrap_or(false)
            && conn
                .query_row("SELECT COUNT(*) FROM pragma_table_info('log') WHERE name = 'hash'", [], |r| r.get::<_, i64>(0))
                .map(|n| n == 0)
                .unwrap_or(false);
        if old_format {
            return Err(format!(
                "audit log {} was made by version 1; point 'audit' at a new file",
                path.display()
            ));
        }
        conn.execute_batch(SCHEMA).map_err(|e| format!("cannot prepare audit log: {e}"))?;
        Ok(Audit { conn })
    }

    pub fn record(&mut self, e: &Entry) -> Result<(), String> {
        let fail = |err: rusqlite::Error| format!("cannot write audit log: {err}");
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(fail)?;
        let ts: String = tx.query_row(&format!("SELECT {NOW}"), [], |r| r.get(0)).map_err(fail)?;
        let prev: String = tx
            .query_row("SELECT hash FROM log ORDER BY id DESC LIMIT 1", [], |r| r.get(0))
            .optional()
            .map_err(fail)?
            .unwrap_or_else(|| GENESIS.to_owned());
        let hash = entry_hash(&prev, &ts, e);
        tx.execute(
            "INSERT INTO log (ts, requester, machine, ip, transport, action, reason, outcome, detail, rows, level, prev, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![ts, e.requester, e.machine, e.ip, e.transport, e.action, e.reason, e.outcome, e.detail, e.rows, e.level, prev, hash],
        )
        .map_err(fail)?;
        tx.commit().map_err(fail)
    }

    /// Recomputes the whole chain. Returns how many entries were checked, or the id of
    /// the first entry that does not match.
    pub fn verify(&self) -> Result<usize, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, ts, requester, machine, ip, transport, action, reason, outcome, detail, rows, level, prev, hash
                 FROM log ORDER BY id",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut expected_prev = GENESIS.to_owned();
        let mut count = 0usize;
        while let Some(r) = rows.next().map_err(|e| e.to_string())? {
            let get = |i: usize| -> Result<String, String> { r.get::<_, String>(i).map_err(|e| e.to_string()) };
            let id: i64 = r.get(0).map_err(|e| e.to_string())?;
            let (ts, requester, machine, ip, transport) = (get(1)?, get(2)?, get(3)?, get(4)?, get(5)?);
            let (action, reason, outcome, detail) = (get(6)?, get(7)?, get(8)?, get(9)?);
            let rows_n: i64 = r.get(10).map_err(|e| e.to_string())?;
            let level: i64 = r.get(11).map_err(|e| e.to_string())?;
            let (prev, hash) = (get(12)?, get(13)?);
            if prev != expected_prev {
                return Err(format!("entry {id} does not follow the entry before it; something was removed or reordered"));
            }
            let entry = Entry {
                requester: &requester,
                machine: &machine,
                ip: &ip,
                transport: &transport,
                action: &action,
                reason: &reason,
                outcome: &outcome,
                detail: &detail,
                rows: rows_n,
                level,
            };
            if entry_hash(&prev, &ts, &entry) != hash {
                return Err(format!("entry {id} was changed after it was written"));
            }
            expected_prev = hash;
            count += 1;
        }
        Ok(count)
    }

    /// Calls made and rows returned or changed by `requester` in the last `window_secs`.
    pub fn usage(&self, requester: &str, window_secs: u32) -> Result<(u64, u64), String> {
        self.conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(rows), 0) FROM log
                 WHERE requester = ?1 AND outcome IN ('ok', 'refused') AND ts >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?2)",
                params![requester, format!("-{window_secs} seconds")],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
            )
            .map_err(|e| format!("cannot read audit log: {e}"))
    }

    /// Failed sign-ins from `ip` in the last `window_secs`, for slowing down key guessing.
    pub fn failures_from(&self, ip: &str, window_secs: u32) -> Result<u64, String> {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM log WHERE ip = ?1 AND detail = 'bad_key'
                 AND ts >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?2)",
                params![ip, format!("-{window_secs} seconds")],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n as u64)
            .map_err(|e| format!("cannot read audit log: {e}"))
    }

    /// The latest `count` entries, newest first, as display strings.
    pub fn recent(&self, count: usize) -> Result<Vec<String>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT ts, requester, ip, transport, action, reason, outcome, detail, rows, level
                 FROM log ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([count as i64], |r| {
                Ok(format!(
                    "{}  {:<20} {:<15} {:<9} {:<16} {:<10} {:<9} {:<22} rows={} level={}",
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    pub fn create_approval(&self, id: &str, requester: &str, action: &str, reason: &str, summary: &str) -> Result<(), String> {
        self.conn
            .execute(
                &format!(
                    "INSERT INTO approvals (id, ts, requester, action, reason, summary, status)
                     VALUES (?1, {NOW}, ?2, ?3, ?4, ?5, 'pending')"
                ),
                params![id, requester, action, reason, summary],
            )
            .map(|_| ())
            .map_err(|e| format!("cannot queue approval: {e}"))
    }

    pub fn approval_status(&self, id: &str) -> Result<Option<(String, Option<String>)>, String> {
        self.conn
            .query_row("SELECT status, decided_by FROM approvals WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(|e| e.to_string())
    }

    /// Marks a still-pending approval as expired and forgets its summary.
    pub fn expire(&self, id: &str) -> Result<(), String> {
        self.conn
            .execute(
                &format!(
                    "UPDATE approvals SET status = 'expired', summary = '', decided_ts = {NOW}
                     WHERE id = ?1 AND status = 'pending'"
                ),
                [id],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Pending approvals younger than `max_age_secs`. Older ones are expired on the way.
    pub fn pending(&self, max_age_secs: u64) -> Result<Vec<Pending>, String> {
        self.conn
            .execute(
                &format!(
                    "UPDATE approvals SET status = 'expired', summary = '', decided_ts = {NOW}
                     WHERE status = 'pending' AND ts < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)"
                ),
                [format!("-{max_age_secs} seconds")],
            )
            .map_err(|e| e.to_string())?;
        let mut stmt = self
            .conn
            .prepare("SELECT id, ts, requester, action, reason, summary FROM approvals WHERE status = 'pending' ORDER BY ts")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(Pending {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    requester: r.get(2)?,
                    action: r.get(3)?,
                    reason: r.get(4)?,
                    summary: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    /// Records a person's decision. Nobody may decide their own request. The summary,
    /// which holds the request's values, is erased once decided.
    pub fn decide(&self, id: &str, approver: &str, approve: bool) -> Result<String, String> {
        let row: Option<(String, String)> = self
            .conn
            .query_row("SELECT requester, status FROM approvals WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((requester, status)) = row else {
            return Err("there is no approval with that id".into());
        };
        if status != "pending" {
            return Err(format!("that approval is already {status}"));
        }
        if requester == approver {
            return Err("nobody may approve their own request".into());
        }
        let status = if approve { "approved" } else { "denied" };
        let n = self
            .conn
            .execute(
                &format!(
                    "UPDATE approvals SET status = ?1, decided_by = ?2, summary = '', decided_ts = {NOW}
                     WHERE id = ?3 AND status = 'pending'"
                ),
                params![status, approver, id],
            )
            .map_err(|e| e.to_string())?;
        if n != 1 {
            return Err("that approval was decided or expired a moment ago".into());
        }
        Ok(requester)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry<'a>(detail: &'a str) -> Entry<'a> {
        Entry {
            requester: "r",
            machine: "m",
            ip: "local",
            transport: "cli",
            action: "a",
            reason: "x",
            outcome: "ok",
            detail,
            rows: 1,
            level: 0,
        }
    }

    #[test]
    fn the_chain_catches_edits_made_behind_the_log_s_back() {
        let path = std::env::temp_dir().join(format!("middleman-audit-unit-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut a = Audit::open(&path).unwrap();
        for d in ["one", "two", "three"] {
            a.record(&entry(d)).unwrap();
        }
        assert_eq!(a.verify().unwrap(), 3);
        a.conn
            .execute_batch("DROP TRIGGER log_no_update; UPDATE log SET outcome = 'refused' WHERE id = 2;")
            .unwrap();
        assert!(a.verify().unwrap_err().contains("entry 2 was changed"));
        drop(a);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn nobody_approves_their_own_request() {
        let path = std::env::temp_dir().join(format!("middleman-approvals-unit-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let a = Audit::open(&path).unwrap();
        a.create_approval("a_0000000000000001", "alice", "write", "x", "summary with values").unwrap();
        assert!(a.decide("a_0000000000000001", "alice", true).unwrap_err().contains("own request"));
        assert_eq!(a.decide("a_0000000000000001", "bob", true).unwrap(), "alice");
        assert!(a.decide("a_0000000000000001", "carol", false).unwrap_err().contains("already approved"));
        let summary: String = a.conn.query_row("SELECT summary FROM approvals", [], |r| r.get(0)).unwrap();
        assert_eq!(summary, "", "values are forgotten once decided");
        drop(a);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn hashes_cannot_collide_by_shifting_text_between_fields() {
        let mut a = entry("d");
        a.action = "ab";
        a.reason = "c";
        let mut b = entry("d");
        b.action = "a";
        b.reason = "bc";
        assert_ne!(entry_hash(GENESIS, "t", &a), entry_hash(GENESIS, "t", &b));
    }
}
