//! Backends: the places data actually lives.
//!
//! A backend never sees a request. It only ever sees a `Plan` that was written from the
//! rules at startup, plus values the gate has already checked. To add a new kind of
//! storage, implement `Backend` and add one line to `open`. See docs/ADDING_A_BACKEND.md.

pub mod csv;
pub mod files;
pub mod sqlite;

use crate::plan::{BackendError, Limits, Outcome, Plan, Val};
use std::path::Path;

/// One `key value` line from a `source` block, passed to the backend to interpret.
#[derive(Debug, Clone)]
pub struct Setting {
    pub line: usize,
    pub key: String,
    pub value: String,
}

pub trait Backend: Send + Sync {
    /// The kind name used in rules files, such as "sqlite".
    fn kind(&self) -> &'static str;

    /// The columns `table` has in the real source, or `None` if there is no such table.
    /// The gate uses this to insist that every real column has a level.
    fn columns(&self, table: &str) -> Result<Option<Vec<String>>, String>;

    /// Called once for every plan at startup. Refuse anything this backend cannot do
    /// exactly as written, so a bad rule stops the middleman before any request arrives.
    fn check(&self, plan: &Plan) -> Result<(), String>;

    /// Runs a plan with checked values. For writes, call `before_commit` with the number
    /// of changed rows after making the change but before saving it. If it returns an
    /// error, undo the change and return `BackendError::CommitGate`.
    fn run(
        &self,
        plan: &Plan,
        params: &[Val],
        limits: &Limits,
        before_commit: &mut dyn FnMut(usize) -> Result<(), String>,
    ) -> Result<Outcome, BackendError>;
}

/// Every kind this build knows about.
pub const KINDS: &[&str] = &["sqlite", "files", "csv"];

/// The registry. A new kind of storage latches on here.
/// `line` is where the source block starts, for error messages. Relative paths in
/// settings are resolved against `base`, the folder holding the rules file.
pub fn open(source: &str, line: usize, kind: &str, settings: &[Setting], base: &Path) -> Result<Box<dyn Backend>, String> {
    match kind {
        "sqlite" => Ok(Box::new(sqlite::Sqlite::open(source, line, settings, base)?)),
        "files" => Ok(Box::new(files::Files::open(source, line, settings, base)?)),
        "csv" => Ok(Box::new(csv::Csv::open(source, line, settings, base)?)),
        other => Err(format!(
            "source '{source}': '{other}' is not a kind this build knows. Built in: {}. \
             See docs/ADDING_A_BACKEND.md to add one.",
            KINDS.join(", ")
        )),
    }
}

/// Reads a backend's settings strictly: each key at most once, and no unknown keys.
pub struct SettingReader<'a> {
    source: &'a str,
    settings: &'a [Setting],
    used: Vec<bool>,
}

impl<'a> SettingReader<'a> {
    pub fn new(source: &'a str, settings: &'a [Setting]) -> Self {
        SettingReader { source, settings, used: vec![false; settings.len()] }
    }

    pub fn err(&self, line: usize, msg: impl AsRef<str>) -> String {
        format!("line {line}: source '{}': {}", self.source, msg.as_ref())
    }

    /// The setting named `key`, if present.
    pub fn take(&mut self, key: &str) -> Result<Option<&'a Setting>, String> {
        let mut found: Option<&'a Setting> = None;
        for (i, s) in self.settings.iter().enumerate() {
            if s.key == key {
                if found.is_some() {
                    return Err(self.err(s.line, format!("'{key}' is set twice")));
                }
                self.used[i] = true;
                found = Some(s);
            }
        }
        Ok(found)
    }

    pub fn required(&mut self, key: &str, kind: &str, block_line: usize) -> Result<&'a Setting, String> {
        self.take(key)?.ok_or_else(|| self.err(block_line, format!("a {kind} source needs '{key}'")))
    }

    pub fn yes_no(&mut self, key: &str, default: bool) -> Result<bool, String> {
        match self.take(key)? {
            None => Ok(default),
            Some(s) if s.value == "yes" => Ok(true),
            Some(s) if s.value == "no" => Ok(false),
            Some(s) => Err(self.err(s.line, format!("'{key}' is yes or no"))),
        }
    }

    /// Fails on any setting nobody asked for, which is almost always a typo.
    pub fn finish(self, kind: &str) -> Result<(), String> {
        for (i, s) in self.settings.iter().enumerate() {
            if !self.used[i] {
                return Err(self.err(s.line, format!("unknown setting '{}' for a {kind} source", s.key)));
            }
        }
        Ok(())
    }
}
