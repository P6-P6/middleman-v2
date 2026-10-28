//! Backend-neutral plans and values.
//!
//! An action compiles into a `Plan` that says *what* to read or write, never *how*.
//! Each backend turns a plan into its own native operation: SQL for SQLite, file
//! operations for a folder, and so on. This is the seam new kinds of storage latch onto.

use std::cmp::Ordering;

/// A value moving between the gate and a backend.
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Bytes(Vec<u8>),
}

impl Val {
    /// Orders values the way SQLite does: null, numbers, text, bytes.
    pub fn compare(&self, other: &Val) -> Ordering {
        fn rank(v: &Val) -> u8 {
            match v {
                Val::Null => 0,
                Val::Int(_) | Val::Real(_) => 1,
                Val::Text(_) => 2,
                Val::Bytes(_) => 3,
            }
        }
        match (self, other) {
            (Val::Int(a), Val::Int(b)) => a.cmp(b),
            (Val::Int(a), Val::Real(b)) => (*a as f64).partial_cmp(b).unwrap_or(Ordering::Equal),
            (Val::Real(a), Val::Int(b)) => a.partial_cmp(&(*b as f64)).unwrap_or(Ordering::Equal),
            (Val::Real(a), Val::Real(b)) => a.partial_cmp(b).unwrap_or(Ordering::Equal),
            (Val::Text(a), Val::Text(b)) => a.cmp(b),
            (Val::Bytes(a), Val::Bytes(b)) => a.cmp(b),
            _ => rank(self).cmp(&rank(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Op {
    pub fn parse(s: &str) -> Option<Op> {
        Some(match s {
            "=" => Op::Eq,
            "<" => Op::Lt,
            "<=" => Op::Le,
            ">" => Op::Gt,
            ">=" => Op::Ge,
            _ => return None,
        })
    }

    pub fn symbol(self) -> &'static str {
        match self {
            Op::Eq => "=",
            Op::Lt => "<",
            Op::Le => "<=",
            Op::Gt => ">",
            Op::Ge => ">=",
        }
    }

    /// Whether `left op right` holds, for backends that filter in memory.
    pub fn holds(self, left: &Val, right: &Val) -> bool {
        let o = left.compare(right);
        match self {
            Op::Eq => o == Ordering::Equal,
            Op::Lt => o == Ordering::Less,
            Op::Le => o != Ordering::Greater,
            Op::Gt => o == Ordering::Greater,
            Op::Ge => o != Ordering::Less,
        }
    }
}

/// `column op params[param]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Filter {
    pub column: String,
    pub op: Op,
    pub param: usize,
}

/// What an action does, independent of any backend. Parameter indexes point into the
/// list of checked values the gate passes at run time. Every index from 0 up to the
/// number of parameters is used exactly once.
#[derive(Debug, Clone, PartialEq)]
pub enum Plan {
    Read {
        table: String,
        columns: Vec<String>,
        filters: Vec<Filter>,
        /// Column, and whether the order is descending.
        order: Option<(String, bool)>,
        limit: u32,
    },
    /// Adds one row. `columns[i]` gets `params[i]`.
    Insert { table: String, columns: Vec<String> },
    Update {
        table: String,
        /// Column and the index of its new value.
        sets: Vec<(String, usize)>,
        filters: Vec<Filter>,
        /// The change is undone if it would touch more rows than this.
        max_rows: u32,
    },
}

impl Plan {
    pub fn table(&self) -> &str {
        match self {
            Plan::Read { table, .. } | Plan::Insert { table, .. } | Plan::Update { table, .. } => table,
        }
    }

    pub fn is_write(&self) -> bool {
        !matches!(self, Plan::Read { .. })
    }
}

pub struct Limits {
    pub timeout_ms: u64,
}

pub enum Outcome {
    Rows(Vec<Vec<Val>>),
    Changed(usize),
}

/// What went wrong inside a backend. The text is for the operator's log only and is never
/// shown to the requester.
#[derive(Debug)]
pub enum BackendError {
    Timeout,
    /// The source refused the operation, such as a constraint or an existing file.
    Rejected(String),
    TooManyRows(usize),
    /// The gate's own pre-commit step, usually writing the audit log, failed.
    CommitGate(String),
    Failed(String),
}

impl BackendError {
    pub fn code(&self) -> &'static str {
        match self {
            BackendError::Timeout => "timeout",
            BackendError::Rejected(_) => "rejected_by_source",
            BackendError::TooManyRows(_) => "too_many_rows",
            BackendError::CommitGate(_) => "audit_unavailable",
            BackendError::Failed(_) => "source_error",
        }
    }

    pub fn detail(&self) -> String {
        match self {
            BackendError::Timeout => "timed out".into(),
            BackendError::Rejected(s) | BackendError::CommitGate(s) | BackendError::Failed(s) => s.clone(),
            BackendError::TooManyRows(n) => format!("would change {n} rows"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparisons_follow_sqlite_order() {
        assert!(Op::Lt.holds(&Val::Int(1), &Val::Real(1.5)));
        assert!(Op::Eq.holds(&Val::Text("a".into()), &Val::Text("a".into())));
        assert!(Op::Lt.holds(&Val::Int(99), &Val::Text("1".into())), "numbers sort before text");
        assert!(Op::Gt.holds(&Val::Bytes(vec![0]), &Val::Text("z".into())));
        assert!(Op::Ge.holds(&Val::Null, &Val::Null));
    }
}
