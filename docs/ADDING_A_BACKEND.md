# Adding a backend

A backend is any place data lives: a database, a folder, a spreadsheet, a web API. The gate never
lets a request touch a backend. It hands the backend a **plan** that was written from the rules at
startup, plus values it has already checked. So a new backend only has to do one thing well: carry
out a plan exactly, and refuse any plan it cannot carry out exactly.

The three built-in kinds are good models:

| Kind | File | Shows how to |
|---|---|---|
| `sqlite` | [src/backend/sqlite.rs](../src/backend/sqlite.rs) | Turn plans into a query language with bound parameters, and use transactions. |
| `files` | [src/backend/files.rs](../src/backend/files.rs) | Guard a resource that has no query language, and re-check names inside the backend. |
| `csv` | [src/backend/csv.rs](../src/backend/csv.rs) | Filter, sort and limit in memory with `Op::holds` and `Val::compare`. The smallest example. |

## The four steps

### 1. Write the backend

Create `src/backend/yourkind.rs` and implement the `Backend` trait from
[src/backend/mod.rs](../src/backend/mod.rs):

```rust
pub trait Backend: Send + Sync {
    fn kind(&self) -> &'static str;
    fn columns(&self, table: &str) -> Result<Option<Vec<String>>, String>;
    fn check(&self, plan: &Plan) -> Result<(), String>;
    fn run(&self, plan: &Plan, params: &[Val], limits: &Limits,
           before_commit: &mut dyn FnMut(usize) -> Result<(), String>) -> Result<Outcome, BackendError>;
}
```

- **`kind`** returns the word used in rules files. The engine checks that it matches what was asked for.
- **`columns`** returns the real columns of a table, or `None` if the table does not exist. The gate uses
  this to insist that every real column has a level. Return every column, including ones you would
  rather hide. Hiding is the rules' job.
- **`check`** runs once per plan at startup. Refuse anything you cannot do exactly as written, with a
  message that says what to change. A refused plan stops the middleman before any request arrives.
- **`run`** carries out a plan. Parameter indexes in the plan point into `params`, and each index is
  used exactly once. For writes, make the change, call `before_commit` with the number of changed rows,
  and only then save. If `before_commit` fails, undo the change and return `BackendError::CommitGate`.
  That is how the audit log gets written before anything becomes permanent.

### 2. Read settings strictly

Use `SettingReader` in your `open` function. It refuses unknown and repeated settings, so a typo in a
rules file stops the middleman instead of being silently ignored.

```rust
pub fn open(source: &str, line: usize, settings: &[Setting], base: &Path) -> Result<YourKind, String> {
    let mut s = SettingReader::new(source, settings);
    let url = s.required("url", "yourkind", line)?;
    let writable = s.yes_no("writable", false)?;
    s.finish("yourkind")?;
    // connect, check, and return
}
```

Resolve relative paths against `base`, the folder holding the rules file.

### 3. Register it

Add the module and one line to the registry in [src/backend/mod.rs](../src/backend/mod.rs):

```rust
pub mod yourkind;

pub const KINDS: &[&str] = &["sqlite", "files", "csv", "yourkind"];

"yourkind" => Ok(Box::new(yourkind::YourKind::open(source, line, settings, base)?)),
```

### 4. Test it like an attacker would

Add unit tests next to the code, and an end-to-end test in [tests/attacks.rs](../tests/attacks.rs) that
builds a real source and tries to break out of it.

## Rules every backend must keep

1. **Never build a command by pasting values into text.** Bind them, or use an API that takes them separately.
2. **Re-check anything that becomes a name.** A file name, a URL path segment or a key prefix must be
   validated inside the backend too, even though the rules already checked it. The files backend does
   this with `valid_file_name`.
3. **Never follow links out of the source.** Resolve paths and confirm they stay inside the root.
4. **Honor the limits.** Respect `limits.timeout_ms` and the plan's row limit. Return `BackendError::Timeout`
   rather than hanging.
5. **Keep errors for the operator.** The text inside a `BackendError` goes to the middleman's own log,
   never to the requester. Put whatever helps you debug in it.
6. **Fail closed.** If something is unexpected, return an error. The gate turns it into a refusal.

## Ideas for the next kinds

- **postgres** and **mysql**: like `sqlite`, with a connection pool and the database's own statement timeout.
- **http**: each table is an endpoint template with fixed method, host and path; plan filters become
  query parameters; responses are parsed as JSON rows. Never let a value change the host.
- **jsonl**: a file of JSON lines, filtered in memory like `csv`.
- **kv**: a key-value store where the only filter allowed is `key = <input>`.
