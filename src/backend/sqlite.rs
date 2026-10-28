//! The SQLite backend. Plans become SQL with numbered parameters. Values are always
//! bound, never pasted into the SQL text.
//!
//! Settings:
//! ```text
//! source shop
//!   kind      sqlite
//!   path      shop.db       # must already exist
//!   writable  yes           # optional, default no
//! ```

use super::{Backend, Setting, SettingReader};
use crate::plan::{BackendError, Filter, Limits, Outcome, Plan, Val};
use rusqlite::types::Value as SqlValue;
use rusqlite::{params_from_iter, Connection, ErrorCode, OpenFlags};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct Sqlite {
    name: String,
    read: Mutex<Connection>,
    write: Option<Mutex<Connection>>,
}

impl Sqlite {
    pub fn open(source: &str, line: usize, settings: &[Setting], base: &Path) -> Result<Sqlite, String> {
        let mut s = SettingReader::new(source, settings);
        let path_setting = s.required("path", "sqlite", line)?;
        let writable = s.yes_no("writable", false)?;
        let path = base.join(&path_setting.value);
        let missing = s.err(path_setting.line, format!("database file {} does not exist", path.display()));
        s.finish("sqlite")?;
        if !path.is_file() {
            return Err(missing);
        }
        let fail = |what: &str, e: rusqlite::Error| format!("source '{source}': cannot {what}: {e}");

        let read = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| fail("open", e))?;
        read.execute_batch("PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;").map_err(|e| fail("configure", e))?;
        read.busy_timeout(Duration::from_millis(500)).map_err(|e| fail("configure", e))?;

        let write = if writable {
            let w = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(|e| fail("open for writing", e))?;
            w.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = ON;").map_err(|e| fail("configure", e))?;
            w.busy_timeout(Duration::from_millis(500)).map_err(|e| fail("configure", e))?;
            Some(Mutex::new(w))
        } else {
            None
        };
        Ok(Sqlite { name: source.to_owned(), read: Mutex::new(read), write })
    }
}

fn quote(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn push_filters(sql: &mut String, filters: &[Filter]) {
    for (n, f) in filters.iter().enumerate() {
        sql.push_str(if n == 0 { " WHERE " } else { " AND " });
        sql.push_str(&format!("{} {} ?{}", quote(&f.column), f.op.symbol(), f.param + 1));
    }
}

/// The SQL for a plan. The same plan always gives the same text, so statements cache well.
pub fn sql(plan: &Plan) -> String {
    match plan {
        Plan::Read { table, columns, filters, order, limit } => {
            let cols: Vec<String> = columns.iter().map(|c| quote(c)).collect();
            let mut s = format!("SELECT {} FROM {}", cols.join(", "), quote(table));
            push_filters(&mut s, filters);
            if let Some((c, desc)) = order {
                s.push_str(&format!(" ORDER BY {} {}", quote(c), if *desc { "DESC" } else { "ASC" }));
            }
            s.push_str(&format!(" LIMIT {limit}"));
            s
        }
        Plan::Insert { table, columns } => {
            let cols: Vec<String> = columns.iter().map(|c| quote(c)).collect();
            let marks: Vec<String> = (1..=columns.len()).map(|n| format!("?{n}")).collect();
            format!("INSERT INTO {} ({}) VALUES ({})", quote(table), cols.join(", "), marks.join(", "))
        }
        Plan::Update { table, sets, filters, .. } => {
            let assigns: Vec<String> = sets.iter().map(|(c, p)| format!("{} = ?{}", quote(c), p + 1)).collect();
            let mut s = format!("UPDATE {} SET {}", quote(table), assigns.join(", "));
            push_filters(&mut s, filters);
            s
        }
    }
}

fn to_sql(v: &Val) -> SqlValue {
    match v {
        Val::Null => SqlValue::Null,
        Val::Int(i) => SqlValue::Integer(*i),
        Val::Real(f) => SqlValue::Real(*f),
        Val::Text(s) => SqlValue::Text(s.clone()),
        Val::Bytes(b) => SqlValue::Blob(b.clone()),
    }
}

fn from_sql(v: SqlValue) -> Val {
    match v {
        SqlValue::Null => Val::Null,
        SqlValue::Integer(i) => Val::Int(i),
        SqlValue::Real(f) => Val::Real(f),
        SqlValue::Text(s) => Val::Text(s),
        SqlValue::Blob(b) => Val::Bytes(b),
    }
}

fn with_deadline<T>(conn: &Connection, ms: u64, f: impl FnOnce() -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    let deadline = Instant::now() + Duration::from_millis(ms);
    conn.progress_handler(1000, Some(move || Instant::now() > deadline));
    let out = f();
    conn.progress_handler(0, None::<fn() -> bool>);
    out
}

fn map_err(e: rusqlite::Error) -> BackendError {
    match e.sqlite_error_code() {
        Some(ErrorCode::OperationInterrupted) => BackendError::Timeout,
        Some(ErrorCode::ConstraintViolation) => BackendError::Rejected(e.to_string()),
        _ => BackendError::Failed(e.to_string()),
    }
}

fn poisoned<T>(_: T) -> BackendError {
    BackendError::Failed("a database lock was poisoned".into())
}

impl Backend for Sqlite {
    fn kind(&self) -> &'static str {
        "sqlite"
    }

    fn columns(&self, table: &str) -> Result<Option<Vec<String>>, String> {
        let conn = self.read.lock().map_err(|_| "a database lock was poisoned".to_owned())?;
        let mut stmt = conn
            .prepare("SELECT name FROM pragma_table_info(?1)")
            .map_err(|e| format!("source '{}': cannot read the schema: {e}", self.name))?;
        let cols: Vec<String> = stmt
            .query_map([table], |r| r.get(0))
            .and_then(|rows| rows.collect())
            .map_err(|e| format!("source '{}': cannot read the schema: {e}", self.name))?;
        Ok(if cols.is_empty() { None } else { Some(cols) })
    }

    fn check(&self, plan: &Plan) -> Result<(), String> {
        let text = sql(plan);
        let compile = |conn: &Connection| conn.prepare(&text).map(|_| ()).map_err(|e| e.to_string());
        if plan.is_write() {
            let Some(w) = &self.write else {
                return Err(format!("source '{}' is read-only; add 'writable yes' to allow writes", self.name));
            };
            let guard = w.lock().map_err(|_| "a database lock was poisoned".to_owned())?;
            compile(&*guard)
        } else {
            let guard = self.read.lock().map_err(|_| "a database lock was poisoned".to_owned())?;
            compile(&*guard)
        }
    }

    fn run(
        &self,
        plan: &Plan,
        params: &[Val],
        limits: &Limits,
        before_commit: &mut dyn FnMut(usize) -> Result<(), String>,
    ) -> Result<Outcome, BackendError> {
        let text = sql(plan);
        let values: Vec<SqlValue> = params.iter().map(to_sql).collect();
        if !plan.is_write() {
            let conn = self.read.lock().map_err(poisoned)?;
            let rows = with_deadline(&conn, limits.timeout_ms, || {
                let mut stmt = conn.prepare_cached(&text)?;
                let n = stmt.column_count();
                let mapped = stmt.query_map(params_from_iter(values.iter()), |row| {
                    (0..n).map(|i| row.get::<_, SqlValue>(i)).collect::<rusqlite::Result<Vec<_>>>()
                })?;
                mapped.collect::<rusqlite::Result<Vec<_>>>()
            })
            .map_err(map_err)?;
            return Ok(Outcome::Rows(rows.into_iter().map(|r| r.into_iter().map(from_sql).collect()).collect()));
        }

        let w = self.write.as_ref().ok_or_else(|| BackendError::Failed("source is read-only".into()))?;
        let conn = w.lock().map_err(poisoned)?;
        let tx = conn.unchecked_transaction().map_err(map_err)?;
        let changed = with_deadline(&conn, limits.timeout_ms, || tx.execute(&text, params_from_iter(values.iter())))
            .map_err(map_err)?;
        if let Plan::Update { max_rows, .. } = plan {
            if changed > *max_rows as usize {
                return Err(BackendError::TooManyRows(changed)); // dropping `tx` rolls back
            }
        }
        before_commit(changed).map_err(BackendError::CommitGate)?;
        tx.commit().map_err(map_err)?;
        Ok(Outcome::Changed(changed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::Op;

    #[test]
    fn plans_become_parameterized_sql() {
        let read = Plan::Read {
            table: "customers".into(),
            columns: vec!["name".into(), "ssn".into()],
            filters: vec![Filter { column: "id".into(), op: Op::Eq, param: 0 }],
            order: Some(("id".into(), true)),
            limit: 5,
        };
        assert_eq!(sql(&read), "SELECT \"name\", \"ssn\" FROM \"customers\" WHERE \"id\" = ?1 ORDER BY \"id\" DESC LIMIT 5");
        let update = Plan::Update {
            table: "customers".into(),
            sets: vec![("phone".into(), 0)],
            filters: vec![Filter { column: "id".into(), op: Op::Eq, param: 1 }],
            max_rows: 1,
        };
        assert_eq!(sql(&update), "UPDATE \"customers\" SET \"phone\" = ?1 WHERE \"id\" = ?2");
        assert_eq!(quote("we\"ird"), "\"we\"\"ird\"");
    }
}
