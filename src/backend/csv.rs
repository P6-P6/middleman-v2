//! The CSV backend: each table is a `.csv` file in the source's folder. Read-only.
//!
//! The first line names the columns, and every name must be a plain identifier. Cells that
//! are whole numbers written one canonical way become integers; everything else is text.
//! Filtering, sorting and limits run in memory, so this suits files up to a few megabytes.
//!
//! This backend is also the smallest example of a new kind latching onto the gate: it has
//! no SQL and no files to write, only a plan to follow.
//!
//! Settings:
//! ```text
//! source reports
//!   kind       csv
//!   root       data            # holds orders.csv for the table orders
//!   max-bytes  10000000        # optional, largest file read
//! ```

use super::{Backend, Setting, SettingReader};
use crate::plan::{BackendError, Limits, Outcome, Plan, Val};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub struct Csv {
    name: String,
    root: PathBuf,
    max_bytes: u64,
}

struct Sheet {
    header: Vec<String>,
    rows: Vec<Vec<Val>>,
}

impl Csv {
    pub fn open(source: &str, line: usize, settings: &[Setting], base: &Path) -> Result<Csv, String> {
        let mut s = SettingReader::new(source, settings);
        let root_setting = s.required("root", "csv", line)?;
        let max_bytes = match s.take("max-bytes")? {
            None => 10_000_000,
            Some(m) => match m.value.parse::<u64>() {
                Ok(n) if (1..=100_000_000).contains(&n) && !m.value.starts_with('0') => n,
                _ => return Err(s.err(m.line, "max-bytes must be a whole number from 1 to 100000000")),
            },
        };
        if let Some(w) = s.take("writable")? {
            return Err(s.err(w.line, "csv sources are read-only"));
        }
        let root_line = root_setting.line;
        let root = base.join(&root_setting.value);
        s.finish("csv")?;
        let root = fs::canonicalize(&root)
            .map_err(|e| format!("line {root_line}: source '{source}': cannot open folder {}: {e}", root.display()))?;
        if !root.is_dir() {
            return Err(format!("line {root_line}: source '{source}': {} is not a folder", root.display()));
        }
        Ok(Csv { name: source.to_owned(), root, max_bytes })
    }

    fn file(&self, table: &str) -> Option<PathBuf> {
        if table.is_empty() || !table.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        let p = self.root.join(format!("{table}.csv"));
        let meta = fs::symlink_metadata(&p).ok()?;
        if !meta.file_type().is_file() {
            return None;
        }
        let canon = fs::canonicalize(&p).ok()?;
        (canon.parent() == Some(self.root.as_path())).then_some(canon)
    }

    fn load(&self, table: &str) -> Result<Option<Sheet>, String> {
        let Some(path) = self.file(table) else { return Ok(None) };
        let e = |m: String| format!("source '{}': {table}.csv: {m}", self.name);
        let mut bytes = Vec::new();
        fs::File::open(&path)
            .and_then(|f| f.take(self.max_bytes + 1).read_to_end(&mut bytes))
            .map_err(|err| e(err.to_string()))?;
        if bytes.len() as u64 > self.max_bytes {
            return Err(e("the file is larger than max-bytes".into()));
        }
        let text = String::from_utf8(bytes).map_err(|_| e("the file is not UTF-8 text".into()))?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let mut records = parse_csv(text).map_err(e)?.into_iter();
        let header = records.next().ok_or_else(|| e("the file is empty".into()))?;
        for (i, h) in header.iter().enumerate() {
            let ident = h.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if !ident {
                return Err(e(format!("column name '{h}' must use letters, digits and underscores")));
            }
            if header[..i].contains(h) {
                return Err(e(format!("column '{h}' appears twice in the header")));
            }
        }
        let mut rows = Vec::new();
        for (n, r) in records.enumerate() {
            if r.len() != header.len() {
                return Err(e(format!("record {} has {} fields, the header has {}", n + 2, r.len(), header.len())));
            }
            rows.push(r.into_iter().map(cell).collect());
        }
        Ok(Some(Sheet { header, rows }))
    }
}

/// Whole numbers written one canonical way become integers. Everything else stays text.
fn cell(s: String) -> Val {
    let digits = s.strip_prefix('-').unwrap_or(&s);
    let canonical = !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
        && s != "-0";
    match canonical.then(|| s.parse::<i64>().ok()).flatten() {
        Some(i) => Val::Int(i),
        None => Val::Text(s),
    }
}

/// A strict RFC 4180 reader: quoted fields may hold commas, line breaks and doubled quotes.
/// A quote in the middle of a bare field, text after a closing quote, or a bare carriage
/// return is an error rather than a guess. Completely empty lines are skipped.
pub fn parse_csv(text: &str) -> Result<Vec<Vec<String>>, String> {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut field_started = false;
    let mut line = 1usize;
    let mut chars = text.chars().peekable();
    let end_record = |record: &mut Vec<String>, field: &mut String, records: &mut Vec<Vec<String>>| {
        record.push(std::mem::take(field));
        let r = std::mem::take(record);
        if !(r.len() == 1 && r[0].is_empty()) {
            records.push(r);
        }
    };
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => {
                    quoted = false;
                    if !matches!(chars.peek(), Some(',') | Some('\n') | Some('\r') | None) {
                        return Err(format!("line {line}: text after a closing quote"));
                    }
                }
                '\n' => {
                    line += 1;
                    field.push('\n');
                }
                _ => field.push(c),
            }
            continue;
        }
        match c {
            '"' if !field_started => {
                quoted = true;
                field_started = true;
            }
            '"' => return Err(format!("line {line}: a quote in the middle of a field")),
            ',' => {
                record.push(std::mem::take(&mut field));
                field_started = false;
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\r' => return Err(format!("line {line}: a carriage return without a line feed")),
            '\n' => {
                end_record(&mut record, &mut field, &mut records);
                field_started = false;
                line += 1;
            }
            _ => {
                field.push(c);
                field_started = true;
            }
        }
    }
    if quoted {
        return Err("the file ends inside a quoted field".into());
    }
    if field_started || !record.is_empty() {
        end_record(&mut record, &mut field, &mut records);
    }
    Ok(records)
}

impl Backend for Csv {
    fn kind(&self) -> &'static str {
        "csv"
    }

    fn columns(&self, table: &str) -> Result<Option<Vec<String>>, String> {
        Ok(self.load(table)?.map(|s| s.header))
    }

    fn check(&self, plan: &Plan) -> Result<(), String> {
        if plan.is_write() {
            return Err(format!("source '{}' is a csv source, and csv sources are read-only", self.name));
        }
        Ok(())
    }

    fn run(
        &self,
        plan: &Plan,
        params: &[Val],
        limits: &Limits,
        _before_commit: &mut dyn FnMut(usize) -> Result<(), String>,
    ) -> Result<Outcome, BackendError> {
        let Plan::Read { table, columns, filters, order, limit } = plan else {
            return Err(BackendError::Failed("csv sources are read-only".into()));
        };
        let deadline = Instant::now() + Duration::from_millis(limits.timeout_ms);
        let sheet = self
            .load(table)
            .map_err(BackendError::Failed)?
            .ok_or_else(|| BackendError::Failed(format!("{table}.csv is missing")))?;
        let index = |c: &str| {
            sheet.header.iter().position(|h| h == c).ok_or_else(|| BackendError::Failed(format!("column '{c}' is missing")))
        };
        let wanted: Vec<usize> = columns.iter().map(|c| index(c)).collect::<Result<_, _>>()?;
        let tests: Vec<(usize, &crate::plan::Filter)> =
            filters.iter().map(|f| index(&f.column).map(|i| (i, f))).collect::<Result<_, _>>()?;
        let mut picked: Vec<&Vec<Val>> = Vec::new();
        for (n, row) in sheet.rows.iter().enumerate() {
            if n % 1024 == 0 && Instant::now() > deadline {
                return Err(BackendError::Timeout);
            }
            if tests.iter().all(|(i, f)| f.op.holds(&row[*i], &params[f.param])) {
                picked.push(row);
            }
        }
        if let Some((c, desc)) = order {
            let i = index(c)?;
            picked.sort_by(|a, b| {
                let o = a[i].compare(&b[i]);
                if *desc { o.reverse() } else { o }
            });
        }
        picked.truncate(*limit as usize);
        Ok(Outcome::Rows(picked.into_iter().map(|r| wanted.iter().map(|&i| r[i].clone()).collect()).collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_csv() {
        let r = parse_csv("a,b\r\n1,\"x, \"\"y\"\"\nz\"\n\n2,\n").unwrap();
        assert_eq!(r, vec![vec!["a", "b"], vec!["1", "x, \"y\"\nz"], vec!["2", ""]]);
        assert!(parse_csv("a,b\n1,x\"y\n").is_err(), "quote in the middle");
        assert!(parse_csv("a,b\n1,\"x\"y\n").is_err(), "text after a closing quote");
        assert!(parse_csv("a,b\n1,\"open\n").is_err(), "unterminated quote");
        assert!(parse_csv("a,b\r1,2\n").is_err(), "bare carriage return");
        assert_eq!(parse_csv("a\nlast").unwrap(), vec![vec!["a"], vec!["last"]]);
    }

    #[test]
    fn numbers_only_when_canonical() {
        assert_eq!(cell("42".into()), Val::Int(42));
        assert_eq!(cell("-7".into()), Val::Int(-7));
        assert_eq!(cell("007".into()), Val::Text("007".into()));
        assert_eq!(cell("1e3".into()), Val::Text("1e3".into()));
        assert_eq!(cell("99999999999999999999".into()), Val::Text("99999999999999999999".into()));
    }
}
