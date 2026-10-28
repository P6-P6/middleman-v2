//! The files backend: a folder of files behaves like a small table.
//!
//! Each table is a subfolder of the source's root, with the table's name. Every file in it
//! is one row with four columns: `name`, `content`, `size` and `modified`. File names are
//! checked again here, whatever the rules allow, so no request can ever reach outside its
//! folder, follow a link, or touch a hidden or unexpected file.
//!
//! Settings:
//! ```text
//! source library
//!   kind        files
//!   root        files          # folder holding one subfolder per table
//!   extensions  txt, md        # the only file types this source will touch
//!   max-bytes   65536          # optional, largest file read or written
//!   writable    yes            # optional, default no
//! ```

use super::{Backend, Setting, SettingReader};
use crate::plan::{BackendError, Limits, Op, Outcome, Plan, Val};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const COLUMNS: [&str; 4] = ["name", "content", "size", "modified"];

pub struct Files {
    name: String,
    root: PathBuf,
    extensions: Vec<String>,
    max_bytes: u64,
    writable: bool,
}

struct Entry {
    name: String,
    path: PathBuf,
    size: u64,
    modified: Option<SystemTime>,
}

impl Files {
    pub fn open(source: &str, line: usize, settings: &[Setting], base: &Path) -> Result<Files, String> {
        let mut s = SettingReader::new(source, settings);
        let root_setting = s.required("root", "files", line)?;
        let ext_setting = s.required("extensions", "files", line)?;
        let max_bytes = match s.take("max-bytes")? {
            None => 65_536,
            Some(m) => match m.value.parse::<u64>() {
                Ok(n) if (1..=10_000_000).contains(&n) && !m.value.starts_with('0') => n,
                _ => return Err(s.err(m.line, "max-bytes must be a whole number from 1 to 10000000")),
            },
        };
        let writable = s.yes_no("writable", false)?;
        let mut extensions: Vec<String> = Vec::new();
        for e in ext_setting.value.split(',') {
            let e = e.trim();
            if e.is_empty() || e.len() > 10 || !e.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
                return Err(s.err(ext_setting.line, format!("'{e}' is not an extension, write them like: txt, md")));
            }
            if extensions.iter().any(|x| x == e) {
                return Err(s.err(ext_setting.line, format!("extension '{e}' is listed twice")));
            }
            extensions.push(e.to_owned());
        }
        let root_line = root_setting.line;
        let root = base.join(&root_setting.value);
        s.finish("files")?;
        let root = fs::canonicalize(&root)
            .map_err(|e| format!("line {root_line}: source '{source}': cannot open folder {}: {e}", root.display()))?;
        if !root.is_dir() {
            return Err(format!("line {root_line}: source '{source}': {} is not a folder", root.display()));
        }
        Ok(Files { name: source.to_owned(), root, extensions, max_bytes, writable })
    }

    /// The real folder behind a table, if it exists and is a plain folder inside the root.
    fn folder(&self, table: &str) -> Option<PathBuf> {
        if table.is_empty() || !table.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        let p = self.root.join(table);
        let meta = fs::symlink_metadata(&p).ok()?;
        if !meta.file_type().is_dir() {
            return None; // links and junctions are refused
        }
        let canon = fs::canonicalize(&p).ok()?;
        (canon.parent() == Some(self.root.as_path())).then_some(canon)
    }

    fn entry(&self, folder: &Path, name: &str) -> Option<Entry> {
        if !valid_file_name(name, &self.extensions) {
            return None;
        }
        let path = folder.join(name);
        let meta = fs::symlink_metadata(&path).ok()?;
        if !meta.file_type().is_file() {
            return None;
        }
        Some(Entry { name: name.to_owned(), path, size: meta.len(), modified: meta.modified().ok() })
    }

    fn read_content(&self, path: &Path) -> Result<Val, BackendError> {
        let file = fs::File::open(path).map_err(|e| BackendError::Failed(e.to_string()))?;
        let mut buf = Vec::new();
        file.take(self.max_bytes + 1).read_to_end(&mut buf).map_err(|e| BackendError::Failed(e.to_string()))?;
        let cut = buf.len() as u64 > self.max_bytes;
        if cut {
            buf.truncate(self.max_bytes as usize);
        }
        Ok(match String::from_utf8(buf) {
            Ok(mut s) => {
                if cut {
                    s.push_str("...[cut]");
                }
                Val::Text(s)
            }
            Err(e) => {
                let err = e.utf8_error();
                if cut && err.error_len().is_none() {
                    // The cut landed in the middle of a character. Keep the whole characters.
                    let mut bytes = e.into_bytes();
                    bytes.truncate(err.valid_up_to());
                    let mut s = String::from_utf8(bytes).unwrap_or_default();
                    s.push_str("...[cut]");
                    Val::Text(s)
                } else {
                    Val::Bytes(e.into_bytes())
                }
            }
        })
    }

    fn folder_or_fail(&self, table: &str) -> Result<PathBuf, BackendError> {
        self.folder(table).ok_or_else(|| BackendError::Failed(format!("folder for table '{table}' is missing")))
    }

    fn name_param<'p>(&self, v: &'p Val) -> Result<&'p str, BackendError> {
        match v {
            Val::Text(n) if valid_file_name(n, &self.extensions) => Ok(n),
            _ => Err(BackendError::Rejected("file name not allowed by this source".into())),
        }
    }

    fn content_param(&self, v: &Val) -> Result<Vec<u8>, BackendError> {
        let bytes = match v {
            Val::Text(s) => s.as_bytes().to_vec(),
            Val::Int(i) => i.to_string().into_bytes(),
            Val::Real(f) => f.to_string().into_bytes(),
            Val::Bytes(b) => b.clone(),
            Val::Null => Vec::new(),
        };
        if bytes.len() as u64 > self.max_bytes {
            return Err(BackendError::Rejected("content is larger than max-bytes".into()));
        }
        Ok(bytes)
    }
}

/// A plain file name: letters, digits, hyphens and underscores, one dot, an allowed extension.
/// No paths, no hidden files, no Windows device names.
pub fn valid_file_name(name: &str, extensions: &[String]) -> bool {
    if name.is_empty() || name.len() > 128 {
        return false;
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_') {
        return false;
    }
    if !name.as_bytes()[0].is_ascii_alphanumeric() {
        return false;
    }
    let Some((stem, ext)) = name.split_once('.') else {
        return false;
    };
    if stem.is_empty() || ext.is_empty() || ext.contains('.') {
        return false;
    }
    if !extensions.iter().any(|e| e.eq_ignore_ascii_case(ext)) {
        return false;
    }
    let upper = stem.to_ascii_uppercase();
    let device = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((upper.starts_with("COM") || upper.starts_with("LPT")) && upper.len() == 4 && upper.as_bytes()[3].is_ascii_digit());
    !device
}

fn iso8601(t: SystemTime) -> Option<String> {
    let secs = t.duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    Some(format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, (rem % 3600) / 60, rem % 60))
}

/// Days since 1970-01-01 to a calendar date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_name(name: &str) -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(".{name}.{}-{nanos}-{n}.tmp", std::process::id())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), BackendError> {
    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|e| {
        if e.kind() == ErrorKind::AlreadyExists {
            BackendError::Rejected("a file with that name already exists".into())
        } else {
            BackendError::Failed(e.to_string())
        }
    })?;
    let result = f.write_all(bytes).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = result {
        let _ = fs::remove_file(path);
        return Err(BackendError::Failed(e.to_string()));
    }
    Ok(())
}

impl Backend for Files {
    fn kind(&self) -> &'static str {
        "files"
    }

    fn columns(&self, table: &str) -> Result<Option<Vec<String>>, String> {
        Ok(self.folder(table).map(|_| COLUMNS.iter().map(|c| (*c).to_owned()).collect()))
    }

    fn check(&self, plan: &Plan) -> Result<(), String> {
        let e = |m: &str| format!("source '{}' (files): {m}", self.name);
        let read_only = || e("this source is read-only; add 'writable yes' to allow writes");
        let by_name = |filters: &[crate::plan::Filter]| filters.len() == 1 && filters[0].column == "name" && filters[0].op == Op::Eq;
        match plan {
            Plan::Read { filters, order, .. } => {
                if !filters.is_empty() && !by_name(filters) {
                    return Err(e("files can only be filtered by name with ="));
                }
                if matches!(order, Some((c, _)) if c == "content") {
                    return Err(e("files cannot be sorted by content"));
                }
            }
            Plan::Insert { columns, .. } => {
                if !self.writable {
                    return Err(read_only());
                }
                let mut cols: Vec<&str> = columns.iter().map(String::as_str).collect();
                cols.sort_unstable();
                if cols != ["content", "name"] {
                    return Err(e("an insert must set exactly name and content"));
                }
            }
            Plan::Update { sets, filters, .. } => {
                if !self.writable {
                    return Err(read_only());
                }
                if sets.len() != 1 || sets[0].0 != "content" {
                    return Err(e("an update can only set content"));
                }
                if !by_name(filters) {
                    return Err(e("an update must pick its file with: where name = <input>"));
                }
            }
        }
        Ok(())
    }

    fn run(
        &self,
        plan: &Plan,
        params: &[Val],
        limits: &Limits,
        before_commit: &mut dyn FnMut(usize) -> Result<(), String>,
    ) -> Result<Outcome, BackendError> {
        let deadline = Instant::now() + Duration::from_millis(limits.timeout_ms);
        let late = || Instant::now() > deadline;
        match plan {
            Plan::Read { table, columns, filters, order, limit } => {
                let folder = self.folder_or_fail(table)?;
                let mut entries: Vec<Entry> = if let Some(f) = filters.first() {
                    let name = self.name_param(&params[f.param])?;
                    self.entry(&folder, name).into_iter().collect()
                } else {
                    let dir = fs::read_dir(&folder).map_err(|e| BackendError::Failed(e.to_string()))?;
                    let mut found = Vec::new();
                    for d in dir {
                        if late() {
                            return Err(BackendError::Timeout);
                        }
                        let Ok(d) = d else { continue };
                        let Ok(name) = d.file_name().into_string() else { continue };
                        if let Some(entry) = self.entry(&folder, &name) {
                            found.push(entry);
                        }
                    }
                    found
                };
                let (key, desc) = order.clone().unwrap_or_else(|| ("name".into(), false));
                entries.sort_by(|a, b| {
                    let o = match key.as_str() {
                        "size" => a.size.cmp(&b.size),
                        "modified" => a.modified.cmp(&b.modified),
                        _ => a.name.cmp(&b.name),
                    };
                    if desc { o.reverse() } else { o }
                });
                entries.truncate(*limit as usize);
                let mut rows = Vec::with_capacity(entries.len());
                for e in &entries {
                    if late() {
                        return Err(BackendError::Timeout);
                    }
                    let mut row = Vec::with_capacity(columns.len());
                    for c in columns {
                        row.push(match c.as_str() {
                            "name" => Val::Text(e.name.clone()),
                            "size" => Val::Int(e.size as i64),
                            "modified" => e.modified.and_then(iso8601).map(Val::Text).unwrap_or(Val::Null),
                            "content" => self.read_content(&e.path)?,
                            _ => Val::Null,
                        });
                    }
                    rows.push(row);
                }
                Ok(Outcome::Rows(rows))
            }
            Plan::Insert { table, columns } => {
                if !self.writable {
                    return Err(BackendError::Failed("source is read-only".into()));
                }
                let folder = self.folder_or_fail(table)?;
                let at = |col: &str| columns.iter().position(|c| c == col).map(|i| &params[i]);
                let name = self.name_param(at("name").unwrap_or(&Val::Null))?;
                let bytes = self.content_param(at("content").unwrap_or(&Val::Null))?;
                let path = folder.join(name);
                write_new(&path, &bytes)?;
                if let Err(e) = before_commit(1) {
                    let _ = fs::remove_file(&path);
                    return Err(BackendError::CommitGate(e));
                }
                Ok(Outcome::Changed(1))
            }
            Plan::Update { table, sets, filters, .. } => {
                if !self.writable {
                    return Err(BackendError::Failed("source is read-only".into()));
                }
                let folder = self.folder_or_fail(table)?;
                let name = self.name_param(&params[filters[0].param])?;
                let bytes = self.content_param(&params[sets[0].1])?;
                let Some(entry) = self.entry(&folder, name) else {
                    before_commit(0).map_err(BackendError::CommitGate)?;
                    return Ok(Outcome::Changed(0));
                };
                let temp = folder.join(temp_name(name));
                write_new(&temp, &bytes)?;
                if let Err(e) = before_commit(1) {
                    let _ = fs::remove_file(&temp);
                    return Err(BackendError::CommitGate(e));
                }
                if let Err(e) = fs::rename(&temp, &entry.path) {
                    let _ = fs::remove_file(&temp);
                    return Err(BackendError::Failed(e.to_string()));
                }
                Ok(Outcome::Changed(1))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_names_with_allowed_extensions_pass() {
        let ext = vec!["txt".to_owned(), "md".to_owned()];
        for ok in ["blank.txt", "Blank.TXT", "notes-2024_v2.md", "a.txt"] {
            assert!(valid_file_name(ok, &ext), "{ok} should pass");
        }
        for bad in [
            "../secret.txt", "..\\secret.txt", "dir/blank.txt", ".env.txt", "blank", "blank.exe",
            "blank.txt.exe", "blank.tar.txt", "CON.txt", "com1.md", "nul.txt", "blank.txt ", "-x.txt",
            "C:blank.txt", "blank.txt\u{0}.exe", "bl\u{430}nk.txt", "",
        ] {
            assert!(!valid_file_name(bad, &ext), "{bad:?} should fail");
        }
    }

    #[test]
    fn dates_are_iso() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(iso8601(UNIX_EPOCH + Duration::from_secs(86_399)).unwrap(), "1970-01-01T23:59:59Z");
    }
}
