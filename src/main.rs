//! The middleman: a gatekeeper that rips up every data request and rebuilds it
//! from an approved menu. See README.md for the rules language.

mod audit;
mod backend;
mod engine;
mod handles;
mod http;
mod inputs;
mod mcp;
mod plan;
mod rules;
mod strict_json;

use engine::{Approval, ApprovalRequest, Approver, Door, Engine, QueueApprover};
use rules::{Kind, Offer, Show, Transport};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

const USAGE: &str = "\
middleman: rips up every data request and rebuilds it from an approved menu.

usage:
  middleman serve <rules>                       MCP server on stdin and stdout
  middleman http <rules>                        network door, at the address in the rules
  middleman call <rules> <action> name=value... one request; reason=... is required
  middleman check <rules>                       check the rules against the real sources, print menus
  middleman log <rules> [count]                 newest audit log entries
  middleman verify-log <rules>                  recompute the audit log's hash chain
  middleman approvals <rules>                   actions waiting for a person (approver key)
  middleman approve <rules> <id>                approve one waiting action (approver key)
  middleman deny <rules> <id>                   deny one waiting action (approver key)
  middleman new-key                             make a random key and its key-sha256
  middleman hash-key                            read a key from stdin, print its key-sha256
  middleman demo-db <path>                      create the demo database

The requester is identified by its key, read from the MIDDLEMAN_KEY environment variable.";

const DEMO_SEED: &str = include_str!("../examples/seed.sql");

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a = |i: usize| args[i].as_str();
    let result = match (args.first().map(String::as_str), args.len()) {
        (Some("serve"), 2) => serve(a(1)),
        (Some("http"), 2) => http_door(a(1)),
        (Some("call"), n) if n >= 3 => call(a(1), a(2), &args[3..]),
        (Some("check"), 2) => check(a(1)),
        (Some("log"), 2 | 3) => log(a(1), args.get(2)),
        (Some("verify-log"), 2) => verify_log(a(1)),
        (Some("approvals"), 2) => approvals(a(1)),
        (Some("approve"), 3) => decide(a(1), a(2), true),
        (Some("deny"), 3) => decide(a(1), a(2), false),
        (Some("new-key"), 1) => new_key(),
        (Some("hash-key"), 1) => hash_key(),
        (Some("demo-db"), 2) => demo_db(a(1)),
        _ => Err(USAGE.to_owned()),
    };
    match result {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(1)
        }
    }
}

fn open(rules_path: &str) -> Result<Engine, String> {
    Engine::open(rules::load(Path::new(rules_path))?)
}

fn key_from_env() -> Result<String, String> {
    std::env::var("MIDDLEMAN_KEY").map_err(|_| "set MIDDLEMAN_KEY to the requester's key".to_owned())
}

fn serve(rules_path: &str) -> Result<ExitCode, String> {
    let engine = open(rules_path)?;
    let gate = engine.gate(&key_from_env()?, Transport::Mcp, Door::Local)?;
    eprintln!(
        "middleman: serving '{}' on {} with {} action(s)",
        gate.tags.requester,
        gate.tags.machine,
        gate.items().count()
    );
    mcp::serve(&gate).map_err(|e| format!("middleman: connection failed: {e}"))?;
    Ok(ExitCode::SUCCESS)
}

fn http_door(rules_path: &str) -> Result<ExitCode, String> {
    let engine = Arc::new(open(rules_path)?);
    http::serve(engine)?;
    Ok(ExitCode::SUCCESS)
}

/// Asks the person at the terminal. Without a terminal, the request waits in the queue.
struct CliApprover<'e> {
    queue: QueueApprover<'e>,
}

impl Approver for CliApprover<'_> {
    fn ask(&mut self, r: &ApprovalRequest) -> Approval {
        if !io::stdin().is_terminal() {
            return self.queue.ask(r);
        }
        eprintln!("\n{}\nType yes to approve: ", r.summary);
        let _ = io::stderr().flush();
        let mut line = String::new();
        let who = "the person at the terminal".to_owned();
        match io::stdin().lock().read_line(&mut line) {
            Ok(_) if line.trim() == "yes" => Approval::Approved(who),
            _ => Approval::Declined(who),
        }
    }
}

fn call(rules_path: &str, action: &str, pairs: &[String]) -> Result<ExitCode, String> {
    let engine = open(rules_path)?;
    let gate = engine.gate(&key_from_env()?, Transport::Cli, Door::Local)?;
    let mut parsed = Vec::new();
    for p in pairs {
        let (k, v) = p.split_once('=').ok_or_else(|| format!("'{p}' should look like name=value"))?;
        parsed.push((k.to_owned(), v.to_owned()));
    }
    let args = gate.args_from_cli(action, &parsed)?;
    let reply = gate.call(action, &args, &mut CliApprover { queue: gate.queue_approver() });
    println!("{}", serde_json::to_string_pretty(&reply.body).unwrap_or_default());
    Ok(if reply.ok { ExitCode::SUCCESS } else { ExitCode::from(2) })
}

fn check(rules_path: &str) -> Result<ExitCode, String> {
    let engine = open(rules_path)?;
    let r = &engine.rules;
    println!("Rules OK. Every column in every guarded table has a level, and every action fits its source.\n");
    for s in &r.sources {
        let tables: Vec<&str> = r.tables.values().filter(|t| t.source == s.name).map(|t| t.name.as_str()).collect();
        println!("source {} ({}): {}", s.name, s.kind, tables.join(", "));
    }
    println!("audit log: {}", r.audit.display());
    match &r.http {
        Some(h) => println!("network door: {}{}", h.listen, if h.insecure_network { " (UNENCRYPTED, network)" } else { "" }),
        None => println!("network door: off"),
    }
    let approvers: Vec<&str> = r.requesters.iter().filter(|q| q.approves).map(|q| q.name.as_str()).collect();
    println!("approvers: {}\n", if approvers.is_empty() { "none".to_owned() } else { approvers.join(", ") });

    for req in &r.requesters {
        let machines = req.machines.as_ref().map(|m| m.join(", ")).unwrap_or_else(|| "any".into());
        let networks = req
            .networks
            .as_ref()
            .map(|n| n.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
            .unwrap_or_else(|| "any".into());
        let doors: Vec<&str> = req.transports.iter().map(|t| t.word()).collect();
        println!(
            "requester {}  clearance {} ({})  reasons: {}",
            req.name,
            req.clearance,
            r.level_name(req.clearance),
            req.reasons.join(", ")
        );
        println!("  doors: {}  machines: {machines}  networks: {networks}", doors.join(", "));
        for b in &req.budgets {
            let what = if b.kind == rules::BudgetKind::Calls { "calls" } else { "rows" };
            let per = match b.window_secs {
                60 => "minute",
                3600 => "hour",
                _ => "day",
            };
            println!("  budget: {} {what} per {per}", b.limit);
        }
        for (i, a) in r.actions.iter().enumerate() {
            match r.offer(req, i) {
                Offer::Yes(item) => {
                    let source = r.source_of(&a.table);
                    let mut line = format!("  CAN  {:<20} {} {} (source {source})", a.name, a.kind.word(), a.table);
                    if a.kind == Kind::Read {
                        let seen: Vec<String> = item
                            .view
                            .iter()
                            .filter_map(|v| match v.show {
                                Show::Full => Some(v.column.clone()),
                                Show::Masked(m) => Some(format!("{} ({})", v.column, m.describe())),
                                Show::Sealed => Some(format!("{} (sealed)", v.column)),
                                Show::Withheld => None,
                            })
                            .collect();
                        let withheld: Vec<&str> =
                            item.view.iter().filter(|v| v.show == Show::Withheld).map(|v| v.column.as_str()).collect();
                        line.push_str(&format!("\n         sees: {}", seen.join(", ")));
                        if !withheld.is_empty() {
                            line.push_str(&format!("\n         withheld: {}", withheld.join(", ")));
                        }
                        line.push_str(&format!("\n         reply level {} ({})", item.reply_level, r.level_name(item.reply_level)));
                    } else {
                        let cols: Vec<String> = a
                            .sets
                            .iter()
                            .map(|(c, i)| match a.input_type(i) {
                                Some(inputs::InputType::Handle { table, column }) => format!("{c} (from a sealed {table}.{column})"),
                                _ => c.clone(),
                            })
                            .collect();
                        line.push_str(&format!("\n         writes: {}", cols.join(", ")));
                    }
                    line.push_str(&format!("\n         reasons: {}", item.reasons.join(", ")));
                    if a.confirm {
                        line.push_str("\n         needs a person's approval");
                    }
                    println!("{line}");
                }
                Offer::No(why) => println!("  NOT  {:<20} {why}", a.name),
            }
        }
        println!();
    }
    Ok(ExitCode::SUCCESS)
}

/// The audit log can be read even when a source is broken, so these commands open it alone.
fn open_audit(rules_path: &str) -> Result<audit::Audit, String> {
    let r = rules::load(Path::new(rules_path))?;
    audit::Audit::open(&r.audit)
}

fn log(rules_path: &str, count: Option<&String>) -> Result<ExitCode, String> {
    let n = match count {
        Some(c) => c.parse::<usize>().map_err(|_| "count must be a number".to_owned())?,
        None => 20,
    };
    for line in open_audit(rules_path)?.recent(n.min(10_000))? {
        println!("{line}");
    }
    Ok(ExitCode::SUCCESS)
}

fn verify_log(rules_path: &str) -> Result<ExitCode, String> {
    match open_audit(rules_path)?.verify() {
        Ok(n) => {
            println!("audit log OK: {n} entries, chain unbroken");
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            println!("audit log BROKEN: {e}");
            Ok(ExitCode::from(3))
        }
    }
}

fn approvals(rules_path: &str) -> Result<ExitCode, String> {
    let engine = open(rules_path)?;
    let gate = engine.gate(&key_from_env()?, Transport::Cli, Door::Local)?;
    let pending = gate.pending()?;
    if pending.is_empty() {
        println!("nothing is waiting");
    }
    for p in pending {
        println!("{}  waiting since {}  {} wants '{}' (reason: {})", p.id, p.ts, p.requester, p.action, p.reason);
        for line in p.summary.lines() {
            println!("    {line}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn decide(rules_path: &str, id: &str, approve: bool) -> Result<ExitCode, String> {
    let engine = open(rules_path)?;
    let gate = engine.gate(&key_from_env()?, Transport::Cli, Door::Local)?;
    let requester = gate.decide(id, approve)?;
    println!("{} {id} from {requester}", if approve { "approved" } else { "denied" });
    Ok(ExitCode::SUCCESS)
}

fn new_key() -> Result<ExitCode, String> {
    let key = format!("mm_{}", handles::random_hex(24)?);
    println!("key:        {key}");
    println!("key-sha256: {}", engine::hex(&engine::hash_key(&key)));
    println!("Give the key to the requester. Put only the key-sha256 line in the rules.");
    Ok(ExitCode::SUCCESS)
}

fn hash_key() -> Result<ExitCode, String> {
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    let key = line.trim_end_matches(['\r', '\n']);
    if key.chars().count() < engine::MIN_KEY_LEN {
        return Err(format!("the key must be at least {} characters", engine::MIN_KEY_LEN));
    }
    println!("{}", engine::hex(&engine::hash_key(key)));
    Ok(ExitCode::SUCCESS)
}

fn demo_db(path: &str) -> Result<ExitCode, String> {
    if Path::new(path).exists() {
        return Err(format!("{path} already exists; delete it first to rebuild the demo"));
    }
    let conn = rusqlite::Connection::open(path).map_err(|e| e.to_string())?;
    conn.execute_batch(DEMO_SEED).map_err(|e| format!("cannot build demo database: {e}"))?;
    println!("created {path}");
    Ok(ExitCode::SUCCESS)
}
