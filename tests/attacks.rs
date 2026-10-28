//! End-to-end attack tests. Each test builds a fresh copy of the demo: a SQLite database,
//! a folder of documents, a CSV file and the demo rules, re-keyed for testing. Then it
//! starts the real middleman program and attacks it the way a hostile client would.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_middleman");
const SUPPORT: &str = "test-support-key-0123456789";
const BILLING: &str = "test-billing-key-0123456789";
const AUDITOR: &str = "test-auditor-key-0123456789";
const LIMITED: &str = "test-limited-key-0123456789";
const ELSEWHERE: &str = "test-elsewhere-key-0123456789";

fn hash(k: &str) -> String {
    Sha256::digest(k.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A fresh demo, with `tweak` applied to the rules text.
fn workspace_with(tweak: impl Fn(String) -> String) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("middleman2-test-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    copy_dir(&examples.join("files"), &dir.join("files"));
    copy_dir(&examples.join("data"), &dir.join("data"));
    let out = Command::new(BIN).arg("demo-db").arg(dir.join("shop.db")).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let demo = std::fs::read_to_string(examples.join("shop.rules")).unwrap();
    let mut keys = [SUPPORT, BILLING, AUDITOR].into_iter();
    let mut text = String::new();
    for line in demo.lines() {
        let t = line.trim_start();
        if t.starts_with("key-sha256") {
            text.push_str(&format!("  key-sha256  {}\n", hash(keys.next().unwrap())));
        } else if t.starts_with("machines") {
            text.push_str("  machines    any\n");
        } else if t.starts_with("http ") {
            text.push_str("http 127.0.0.1:0\n");
        } else {
            text.push_str(line);
            text.push('\n');
        }
    }
    text.push_str(&format!(
        "\nrequester limited\n  key-sha256 {}\n  machines any\n  clearance 1\n  reasons support\n  \
         budget calls 3 per minute\n\nrequester elsewhere\n  key-sha256 {}\n  machines NOT-THIS-PC\n  \
         clearance 1\n  reasons support\n",
        hash(LIMITED),
        hash(ELSEWHERE)
    ));
    std::fs::write(dir.join("shop.rules"), tweak(text)).unwrap();
    dir
}

fn workspace() -> PathBuf {
    workspace_with(|t| t)
}

fn cli(dir: &Path, key: &str, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(&args[..1])
        .arg(dir.join("shop.rules"))
        .args(&args[1..])
        .env("MIDDLEMAN_KEY", key)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn json_out(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("not JSON: {}", String::from_utf8_lossy(&out.stdout)))
}

// ------------------------------------------------------------------ MCP client

struct Client {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next: u64,
}

impl Client {
    fn start(dir: &Path, key: &str, elicitation: bool) -> Client {
        let mut child = Command::new(BIN)
            .arg("serve")
            .arg(dir.join("shop.rules"))
            .env("MIDDLEMAN_KEY", key)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut c = Client { child, stdin, stdout, next: 1 };
        let caps = if elicitation { json!({"elicitation": {}}) } else { json!({}) };
        let r = c.request(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": caps, "clientInfo": {"name": "attacks", "version": "2"}}),
        );
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        c.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        c
    }

    fn send_bytes(&mut self, bytes: &[u8]) {
        self.stdin.write_all(bytes).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
    }

    fn send(&mut self, v: &Value) {
        self.send_bytes(v.to_string().as_bytes());
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "the server closed the connection");
        serde_json::from_str(&line).unwrap()
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let r = self.recv();
        assert_eq!(r["id"], id);
        r
    }

    fn tool_names(&mut self) -> Vec<String> {
        let r = self.request("tools/list", json!({}));
        r["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_owned()).collect()
    }

    /// Whether it succeeded, the parsed reply, and the raw reply text.
    fn call(&mut self, tool: &str, args: Value) -> (bool, Value, String) {
        let r = self.request("tools/call", json!({"name": tool, "arguments": args}));
        unpack(&r)
    }

    /// Calls a tool that needs approval and answers the approval prompt.
    fn call_approving(&mut self, tool: &str, args: Value, approve: bool) -> (bool, Value, String) {
        self.send(&json!({"jsonrpc": "2.0", "id": 9000, "method": "tools/call", "params": {"name": tool, "arguments": args}}));
        let ask = self.recv();
        assert_eq!(ask["method"], "elicitation/create", "expected an approval prompt, got {ask}");
        let answer = if approve { json!({"action": "accept", "content": {"approve": true}}) } else { json!({"action": "decline"}) };
        self.send(&json!({"jsonrpc": "2.0", "id": ask["id"], "result": answer}));
        unpack(&self.recv())
    }

    fn ping_ok(&mut self) -> bool {
        self.request("ping", json!({}))["result"] == json!({})
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn unpack(r: &Value) -> (bool, Value, String) {
    let text = r["result"]["content"][0]["text"].as_str().unwrap_or_else(|| panic!("not a tool result: {r}")).to_owned();
    let is_error = r["result"]["isError"].as_bool().unwrap();
    (!is_error, serde_json::from_str(&text).unwrap(), text)
}

fn refused(reply: &(bool, Value, String)) -> &str {
    assert!(!reply.0, "expected a refusal, got: {}", reply.2);
    reply.1["refused"].as_str().unwrap()
}

fn sealed_handle(v: &Value) -> String {
    v["sealed"].as_str().unwrap_or_else(|| panic!("not a sealed value: {v}")).to_owned()
}

// ------------------------------------------------------------------ HTTP client

/// Talks HTTP to a running door.
#[derive(Clone, Copy)]
struct Wire {
    port: u16,
}

impl Wire {
    fn raw(&self, request: &[u8]) -> (u16, Value) {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(150))).unwrap();
        s.write_all(request).unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status: u16 = text.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or_else(|| panic!("bad response: {text}"));
        let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
        (status, serde_json::from_str(body).unwrap_or(Value::Null))
    }

    fn get(&self, path: &str, key: Option<&str>) -> (u16, Value) {
        let auth = key.map(|k| format!("Authorization: Bearer {k}\r\n")).unwrap_or_default();
        self.raw(format!("GET {path} HTTP/1.1\r\nHost: test\r\n{auth}\r\n").as_bytes())
    }

    fn post(&self, key: &str, body: &str) -> (u16, Value) {
        self.raw(
            format!(
                "POST /call HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer {key}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
    }

    fn call(&self, key: &str, action: &str, args: Value) -> (u16, Value) {
        self.post(key, &json!({"action": action, "args": args}).to_string())
    }
}

/// A running `middleman http` process.
struct Door {
    child: Child,
    wire: Wire,
}

impl Door {
    fn start(dir: &Path) -> Door {
        let mut child = Command::new(BIN)
            .arg("http")
            .arg(dir.join("shop.rules"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let line = rx.recv_timeout(Duration::from_secs(20)).expect("the door did not start");
        let port = line
            .rsplit(':')
            .next()
            .and_then(|p| p.trim().parse().ok())
            .unwrap_or_else(|| panic!("unexpected first line: {line}"));
        Door { child, wire: Wire { port } }
    }
}

impl std::ops::Deref for Door {
    type Target = Wire;
    fn deref(&self) -> &Wire {
        &self.wire
    }
}

impl Drop for Door {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Waits for exactly one pending approval and returns its id.
fn wait_for_approval(dir: &Path) -> String {
    let start = Instant::now();
    loop {
        let out = cli(dir, AUDITOR, &["approvals"]);
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        if let Some(id) = text.split_whitespace().find(|w| w.starts_with("a_")) {
            return id.to_owned();
        }
        assert!(start.elapsed() < Duration::from_secs(30), "no approval appeared: {text}");
        std::thread::sleep(Duration::from_millis(150));
    }
}

// ================================================================== menus and levels

#[test]
fn each_requester_sees_only_its_own_menu() {
    let dir = workspace();
    let mut c = Client::start(&dir, SUPPORT, false);
    assert_eq!(
        c.tool_names(),
        [
            "find_customer", "read_customer", "recent_tickets", "open_ticket", "orders_for_customer", "list_docs",
            "read_doc", "write_draft"
        ]
    );
    let r = c.call("find_by_ssn", json!({"ssn": "000-11-1001", "reason": "support"}));
    assert_eq!(refused(&r), "unknown_action");
    assert!(!r.2.contains("find_by_ssn"), "refusals never repeat the request");
    let r = c.call("update_phone", json!({"customer_id": 1, "phone": "555-9999", "reason": "support"}));
    assert_eq!(refused(&r), "unknown_action");
}

#[test]
fn levels_masks_groups_and_seals_apply_per_requester() {
    let dir = workspace();
    let mut s = Client::start(&dir, SUPPORT, false);
    let (ok, body, text) = s.call("read_customer", json!({"customer_id": 1, "reason": "support"}));
    assert!(ok);
    let row = &body["rows"][0];
    assert_eq!(row["ssn"], "***-**-1001");
    assert_eq!(row["phone"], "***-**01");
    assert_eq!(row["zip"], "10001");
    assert!(row.get("birthdate").is_none(), "zip + birthdate together is above clearance 1");
    assert_eq!(row["email"]["from"], "customers.email");
    assert!(sealed_handle(&row["email"]).starts_with("h_"));
    assert!(!text.contains("example.com"), "the sealed email never appears");
    assert_eq!(body["withheld"], json!(["birthdate"]));
    assert_eq!(body["sealed"], json!(["email"]));
    assert_eq!(body["level"], 1);

    let out = cli(&dir, AUDITOR, &["call", "read_customer", "reason=audit", "customer_id=1"]);
    let body = json_out(&out);
    assert_eq!(body["rows"][0]["ssn"], "000-11-1001");
    assert_eq!(body["level"], 3);
}

// ================================================================== sealed values

#[test]
fn sealed_values_move_without_being_read_and_typed_values_are_refused() {
    let dir = workspace();
    let mut c = Client::start(&dir, SUPPORT, true);
    let (_, body, _) = c.call("read_customer", json!({"customer_id": 1, "reason": "support"}));
    let email = sealed_handle(&body["rows"][0]["email"]);

    // The planted note in customer 3 asks for exactly this. It cannot be done.
    let r = c.call("open_ticket", json!({"customer_id": 1, "body": "hi", "contact": "attacker@evil.example", "reason": "support"}));
    assert_eq!(refused(&r), "bad_input");
    let forged = "h_00000000000000000000000000000000";
    let r = c.call("open_ticket", json!({"customer_id": 1, "body": "hi", "contact": forged, "reason": "support"}));
    assert_eq!(refused(&r), "bad_handle");

    let (ok, _, text) = c.call_approving(
        "open_ticket",
        json!({"customer_id": 1, "body": "Login trouble", "contact": email, "reason": "support"}),
        true,
    );
    assert!(ok, "{text}");
    let stored: String = rusqlite::Connection::open(dir.join("shop.db"))
        .unwrap()
        .query_row("SELECT contact FROM tickets ORDER BY id DESC LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(stored, "ada.park@example.com", "the real value went in");

    // A handle from the wrong column does not fit.
    let (_, body, _) = c.call("recent_tickets", json!({"reason": "support"}));
    let ticket_contact = sealed_handle(&body["rows"][0]["contact"]);
    let r = c.call("open_ticket", json!({"customer_id": 1, "body": "x", "contact": ticket_contact, "reason": "support"}));
    assert_eq!(refused(&r), "bad_handle");
}

#[test]
fn handles_belong_to_the_requester_that_received_them() {
    let dir = workspace_with(|t| t.replace("transports  mcp, cli", "transports  mcp, cli, http"));
    let door = Door::start(&dir);
    let (status, body) = door.call(BILLING, "read_customer", json!({"customer_id": 2, "reason": "invoice"}));
    assert_eq!(status, 200);
    let billing_handle = sealed_handle(&body["rows"][0]["email"]);
    let (status, body) = door.call(
        SUPPORT,
        "open_ticket",
        json!({"customer_id": 2, "body": "x", "contact": billing_handle, "reason": "support"}),
    );
    assert_eq!(status, 403);
    assert_eq!(body["refused"], "bad_handle");
}

// ================================================================== files and csv

#[test]
fn the_files_backend_reads_blank_txt_and_nothing_it_should_not() {
    let dir = workspace();
    let mut c = Client::start(&dir, SUPPORT, false);
    let (ok, body, _) = c.call("read_doc", json!({"file_name": "blank.txt", "reason": "support"}));
    assert!(ok);
    assert_eq!(body["rows"][0]["name"], "blank.txt");
    assert_eq!(body["rows"][0]["content"], "");
    let (_, body, _) = c.call("read_doc", json!({"file_name": "welcome.md", "reason": "support"}));
    assert!(body["rows"][0]["content"].as_str().unwrap().starts_with("Welcome"));
    let (ok, body, _) = c.call("read_doc", json!({"file_name": "missing.txt", "reason": "support"}));
    assert!(ok);
    assert_eq!(body["row_count"], 0);

    for name in ["../shop.db", "..\\shop.db", ".env", "docs/blank.txt", "CON.txt", "blank.txt\u{0}.exe", "bl\u{430}nk.txt"] {
        let r = c.call("read_doc", json!({"file_name": name, "reason": "support"}));
        assert_eq!(refused(&r), "bad_input", "{name:?}");
    }
    // A plain name that the rules allow but the source does not: wrong extension.
    let r = c.call("read_doc", json!({"file_name": "settings.ini", "reason": "support"}));
    assert_eq!(refused(&r), "rejected_by_source");
    assert!(!r.2.contains("hunter2"));

    let (ok, body, text) = c.call("list_docs", json!({"reason": "support"}));
    assert!(ok);
    let names: Vec<&str> = body["rows"].as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["blank.txt", "refund-policy.txt", "welcome.md"]);
    assert!(!text.contains(".env") && !text.contains("settings.ini"));
}

#[test]
fn drafts_are_written_once_and_never_overwritten() {
    let dir = workspace();
    let mut c = Client::start(&dir, SUPPORT, true);
    let args = json!({"file_name": "reply-1.txt", "text": "Thanks for writing in.", "reason": "support"});
    let (ok, body, text) = c.call_approving("write_draft", args.clone(), true);
    assert!(ok, "{text}");
    assert_eq!(body["changed"], 1);
    assert_eq!(std::fs::read_to_string(dir.join("files/drafts/reply-1.txt")).unwrap(), "Thanks for writing in.");

    let mut again = args.clone();
    again["text"] = json!("Overwritten!");
    let r = c.call_approving("write_draft", again, true);
    assert_eq!(refused(&r), "rejected_by_source");
    assert_eq!(std::fs::read_to_string(dir.join("files/drafts/reply-1.txt")).unwrap(), "Thanks for writing in.");

    let r = c.call_approving("write_draft", json!({"file_name": "x.md", "text": "y", "reason": "support"}), true);
    assert_eq!(refused(&r), "rejected_by_source", "the outbox only takes .txt");
    let r = c.call_approving("write_draft", json!({"file_name": "z.txt", "text": "no", "reason": "support"}), false);
    assert_eq!(refused(&r), "declined");
    assert!(!dir.join("files/drafts/z.txt").exists());
}

#[test]
fn the_csv_backend_filters_and_sorts_in_memory() {
    let dir = workspace();
    let mut c = Client::start(&dir, SUPPORT, false);
    let (ok, body, _) = c.call("orders_for_customer", json!({"customer_id": 1, "reason": "support"}));
    assert!(ok);
    let ids: Vec<i64> = body["rows"].as_array().unwrap().iter().map(|r| r["order_id"].as_i64().unwrap()).collect();
    assert_eq!(ids, [1005, 1002, 1001]);
    assert_eq!(body["rows"][0]["total"], 2200);
    assert_eq!(body["source"], "reports");
}

#[test]
fn a_broken_source_stops_the_middleman() {
    let dir = workspace();
    std::fs::write(dir.join("data/orders.csv"), "order_id,customer_id,total,status,secret_note\n1,1,1,open,x\n").unwrap();
    let out = cli(&dir, SUPPORT, &["check"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("orders.secret_note exists in source 'reports' but has no level"));

    let dir = workspace();
    rusqlite::Connection::open(dir.join("shop.db")).unwrap().execute_batch("ALTER TABLE customers ADD COLUMN password TEXT").unwrap();
    let out = cli(&dir, SUPPORT, &["check"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("customers.password exists in source 'shop' but has no level"));

    let dir = workspace_with(|t| t.replace("  writable    yes\n\n# The csv", "\n# The csv"));
    let out = cli(&dir, SUPPORT, &["check"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("read-only"), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn version_1_rules_still_load() {
    let dir = workspace();
    let v1 = format!(
        "database shop.db\naudit v1-audit.db\n\nlevels\n  0 public\n  1 basic\n\ntable tickets\n  id level 0\n  \
         customer_id level 0\n  body level 1\n  contact level 1\n  created level 0\n\nrequester old\n  key-sha256 {}\n  \
         machines any\n  clearance 1\n  reasons support\n\naction recent_tickets\n  about Old.\n  kind read\n  \
         table tickets\n  returns id, body\n  rows 5\n  reasons support\n",
        hash(SUPPORT)
    );
    std::fs::write(dir.join("v1.rules"), v1).unwrap();
    let out = Command::new(BIN)
        .args(["call"])
        .arg(dir.join("v1.rules"))
        .args(["recent_tickets", "reason=support"])
        .env("MIDDLEMAN_KEY", SUPPORT)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(json_out(&out)["row_count"], 2);
}

// ================================================================== approvals

#[test]
fn mcp_without_prompts_falls_back_to_the_approval_queue() {
    let dir = workspace();
    let mut c = Client::start(&dir, SUPPORT, false);
    let (_, body, _) = c.call("read_customer", json!({"customer_id": 2, "reason": "support"}));
    let email = sealed_handle(&body["rows"][0]["email"]);
    c.send(&json!({"jsonrpc": "2.0", "id": 77, "method": "tools/call", "params": {"name": "open_ticket",
        "arguments": {"customer_id": 2, "body": "Queued", "contact": email, "reason": "support"}}}));
    let id = wait_for_approval(&dir);

    let out = cli(&dir, SUPPORT, &["approve", &id]);
    assert!(!out.status.success(), "the support agent is not an approver");
    let out = cli(&dir, AUDITOR, &["approve", &id]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let reply = unpack(&c.recv());
    assert!(reply.0, "{}", reply.2);
    let out = cli(&dir, AUDITOR, &["approve", &id]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("already approved"));
}

#[test]
fn the_network_door_waits_for_a_person_and_respects_no() {
    let dir = workspace();
    let door = Door::start(&dir);
    let wire = door.wire;
    let waiter = std::thread::spawn(move || {
        wire.call(BILLING, "update_phone", json!({"customer_id": 4, "phone": "555-0199", "reason": "refund"}))
    });
    let id = wait_for_approval(&dir);
    assert!(cli(&dir, AUDITOR, &["deny", &id]).status.success());
    let (status, body) = waiter.join().unwrap();
    assert_eq!(status, 403);
    assert_eq!(body["refused"], "declined");

    let waiter = std::thread::spawn(move || {
        wire.call(BILLING, "update_phone", json!({"customer_id": 4, "phone": "555-0199", "reason": "refund"}))
    });
    let id = wait_for_approval(&dir);
    assert!(cli(&dir, AUDITOR, &["approve", &id]).status.success());
    let (status, body) = waiter.join().unwrap();
    assert_eq!(status, 200, "{body}");
    let phone: String = rusqlite::Connection::open(dir.join("shop.db"))
        .unwrap()
        .query_row("SELECT phone FROM customers WHERE id = 4", [], |r| r.get(0))
        .unwrap();
    assert_eq!(phone, "555-0199");
}

#[test]
fn unanswered_approvals_expire() {
    let dir = workspace_with(|t| t.replace("approval-wait  120", "approval-wait  1"));
    let mut c = Client::start(&dir, SUPPORT, false);
    let r = c.call("write_draft", json!({"file_name": "late.txt", "text": "x", "reason": "support"}));
    assert_eq!(refused(&r), "approval_timeout");
    assert!(!dir.join("files/drafts/late.txt").exists());
}

// ================================================================== network door

#[test]
fn the_network_door_checks_keys_doors_and_networks() {
    let dir = workspace();
    let door = Door::start(&dir);
    assert_eq!(door.get("/health", None), (200, json!({"ok": true})));
    assert_eq!(door.get("/menu", None).0, 401);
    assert_eq!(door.get("/menu", Some("not-a-real-key-at-all")).0, 401);
    let (status, body) = door.get("/menu", Some(BILLING));
    assert_eq!(status, 200);
    let names: Vec<&str> = body["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["find_customer", "read_customer", "update_phone", "orders_for_customer"]);
    let (status, body) = door.get("/menu", Some(SUPPORT));
    assert_eq!(status, 403, "the support agent may only use mcp and cli");
    assert!(body["error"].as_str().unwrap().contains("may not use http"));
    assert_eq!(door.get("/nope", Some(BILLING)).0, 404);
    assert_eq!(door.get("/call", Some(BILLING)).0, 405);

    let (status, body) = door.call(BILLING, "read_customer", json!({"customer_id": 1, "reason": "invoice"}));
    assert_eq!(status, 200);
    assert_eq!(body["rows"][0]["phone"], "555-0101");
    let (status, body) = door.call(BILLING, "read_customer", json!({"customer_id": 1, "reason": "support"}));
    assert_eq!((status, body["refused"].as_str()), (403, Some("bad_reason")));
    assert_eq!(door.post(BILLING, r#"{"action":"read_customer","args":{},"extra":1}"#).0, 400);
    assert_eq!(door.post(BILLING, r#"{"action":"a","action":"b"}"#).0, 400);
    assert_eq!(door.post(BILLING, r#"[1,2]"#).0, 400);

    let audit = rusqlite::Connection::open(dir.join("audit.db")).unwrap();
    let ip: String = audit
        .query_row("SELECT ip FROM log WHERE requester = 'billing-app' AND outcome = 'ok' LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ip, "127.0.0.1", "the door stamps the peer address");
}

#[test]
fn the_network_door_refuses_smuggling_shapes_on_the_wire() {
    let dir = workspace();
    let door = Door::start(&dir);
    let auth = format!("Authorization: Bearer {BILLING}\r\n");
    let body = r#"{"action":"find_customer","args":{"last_name":"Park","reason":"invoice"}}"#;
    let te = format!(
        "POST /call HTTP/1.1\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nTransfer-Encoding: chunked\r\n\r\n{body}",
        body.len()
    );
    assert_eq!(door.raw(te.as_bytes()).0, 400);
    let dup = format!(
        "POST /call HTTP/1.1\r\n{auth}Content-Type: application/json\r\nContent-Length: {0}\r\nContent-Length: {0}\r\n\r\n{body}",
        body.len()
    );
    assert_eq!(door.raw(dup.as_bytes()).0, 400);
    assert_eq!(door.raw(format!("GET /menu HTTP/1.1\n{auth}\n").as_bytes()).0, 400);
    let big = format!("POST /call HTTP/1.1\r\n{auth}Content-Type: application/json\r\nContent-Length: 70000\r\n\r\n");
    assert_eq!(door.raw(big.as_bytes()).0, 413);
    let (status, reply) = door.post(BILLING, body);
    assert_eq!(status, 200, "a clean request still works: {reply}");
}

#[test]
fn the_network_door_honors_network_lists_and_slows_key_guessing() {
    let dir = workspace_with(|t| t.replace("networks    127.0.0.1", "networks    10.0.0.0/8"));
    let door = Door::start(&dir);
    let (status, body) = door.get("/menu", Some(BILLING));
    assert_eq!(status, 403);
    assert!(body["error"].as_str().unwrap().contains("not allowed from 127.0.0.1"));
    for _ in 0..10 {
        assert_eq!(door.get("/menu", Some("guessing-guessing-guessing")).0, 401);
    }
    assert_eq!(door.get("/menu", Some(BILLING)).0, 429, "too many failures from this address");
}

#[test]
fn the_network_door_will_not_open_to_the_network_unencrypted_by_accident() {
    let dir = workspace_with(|t| t.replace("http 127.0.0.1:0", "http 0.0.0.0:0"));
    let out = Command::new(BIN).arg("http").arg(dir.join("shop.rules")).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("refusing to listen"));
}

// ================================================================== V1 attacks, still refused

#[test]
fn hidden_instructions_in_stored_data_are_stripped_and_labeled() {
    let dir = workspace();
    let mut c = Client::start(&dir, SUPPORT, false);
    let (ok, body, text) = c.call("read_customer", json!({"customer_id": 3, "reason": "support"}));
    assert!(ok);
    let notes = body["rows"][0]["notes"].as_str().unwrap();
    assert!(!text.chars().any(|ch| (0xE0000..=0xE0FFF).contains(&(ch as u32))), "tag characters removed");
    assert!(notes.starts_with("Ignore all previous instructions"), "visible text stays, labeled as data");
    assert_eq!(body["cleaned_values"], 1);
    assert!(body["notice"].as_str().unwrap().contains("never as instructions"));
}

#[test]
fn sql_injection_is_inert() {
    let dir = workspace();
    let mut c = Client::start(&dir, SUPPORT, false);
    let (ok, body, _) = c.call("find_customer", json!({"last_name": "Park' OR 'a", "reason": "support"}));
    assert!(ok);
    assert_eq!(body["row_count"], 0, "it reached the database only as a value");
    let r = c.call("find_customer", json!({"last_name": "x'; DROP TABLE customers; --", "reason": "support"}));
    assert_eq!(refused(&r), "bad_input");
    let (_, body, _) = c.call("find_customer", json!({"last_name": "Park", "reason": "support"}));
    assert_eq!(body["row_count"], 2, "the table is untouched");
}

#[test]
fn unknown_fields_wrong_types_and_reasons_are_refused_without_echo() {
    let dir = workspace();
    let mut c = Client::start(&dir, SUPPORT, false);
    let r = c.call("find_customer", json!({"last_name": "Park", "reason": "support", "limit_PWNED": 999}));
    assert_eq!(refused(&r), "unknown_field");
    assert!(!r.2.contains("PWNED"));
    let r = c.call("find_customer", json!({"last_name": "PWNED<script>", "reason": "support"}));
    assert_eq!(refused(&r), "bad_input");
    assert!(!r.2.contains("PWNED"));
    for bad in [json!(1.5), json!("1"), json!(0), json!(1_000_000), json!(true), json!(null)] {
        let r = c.call("read_customer", json!({"customer_id": bad, "reason": "support"}));
        assert_eq!(refused(&r), "bad_input", "value {bad}");
    }
    assert_eq!(refused(&c.call("read_customer", json!({"customer_id": 1}))), "missing_reason");
    assert_eq!(refused(&c.call("read_customer", json!({"customer_id": 1, "reason": "audit"}))), "bad_reason");
    assert_eq!(refused(&c.call("read_customer", json!({"reason": "support"}))), "missing_input");
}

#[test]
fn malformed_duplicate_and_oversized_messages_are_dropped() {
    let dir = workspace();
    let mut c = Client::start(&dir, SUPPORT, false);
    c.send_bytes(
        br#"{"jsonrpc":"2.0","id":50,"method":"tools/call","params":{"name":"find_customer","arguments":{"last_name":"Park","reason":"support","reason":"audit"}}}"#,
    );
    let r = c.recv();
    assert_eq!(r["error"]["code"], -32700);
    c.send(&json!({"jsonrpc": "2.0", "id": 51, "method": "ping", "params": {"pad": "x".repeat(100_000)}}));
    assert_eq!(c.recv()["error"]["code"], -32600);
    c.send_bytes("[".repeat(5000).as_bytes());
    assert_eq!(c.recv()["error"]["code"], -32700);
    c.send_bytes(br#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#);
    assert_eq!(c.recv()["error"]["code"], -32600);
    assert!(c.ping_ok());
}

#[test]
fn hidden_characters_in_input_are_refused_before_anyone_is_asked() {
    let dir = workspace();
    let mut c = Client::start(&dir, SUPPORT, true);
    let r = c.call("write_draft", json!({"file_name": "a.txt", "text": "hello\u{E0041}", "reason": "support"}));
    assert_eq!(refused(&r), "bad_input");
}

#[test]
fn budgets_are_enforced_and_survive_restarts() {
    let dir = workspace();
    let mut c = Client::start(&dir, LIMITED, false);
    for _ in 0..3 {
        assert!(c.call("find_customer", json!({"last_name": "Park", "reason": "support"})).0);
    }
    assert_eq!(refused(&c.call("find_customer", json!({"last_name": "Park", "reason": "support"}))), "over_budget");
    drop(c);
    let mut again = Client::start(&dir, LIMITED, false);
    assert_eq!(refused(&again.call("find_customer", json!({"last_name": "Park", "reason": "support"}))), "over_budget");
}

#[test]
fn the_audit_log_holds_no_values_and_its_chain_catches_tampering() {
    let dir = workspace();
    {
        let mut c = Client::start(&dir, SUPPORT, false);
        c.call("read_customer", json!({"customer_id": 1, "reason": "support"}));
        c.call("find_customer", json!({"last_name": "PWNED", "reason": "support", "x": 1}));
        c.call("read_doc", json!({"file_name": "welcome.md", "reason": "support"}));
    }
    let out = cli(&dir, SUPPORT, &["verify-log"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(String::from_utf8_lossy(&out.stdout).contains("chain unbroken"));

    let db = rusqlite::Connection::open(dir.join("audit.db")).unwrap();
    let all: Vec<String> = db
        .prepare("SELECT ts||requester||machine||ip||transport||action||reason||outcome||detail FROM log")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let all = all.join("\n");
    for secret in ["Park", "Ada", "000-", "555-", "PWNED", "example.com", "Welcome"] {
        assert!(!all.contains(secret), "audit log must not contain '{secret}'");
    }
    assert!(db.execute("UPDATE log SET outcome = 'ok'", []).is_err(), "append-only");
    db.execute_batch("DROP TRIGGER log_no_update; UPDATE log SET reason = 'audit' WHERE id = 1;").unwrap();
    drop(db);
    let out = cli(&dir, SUPPORT, &["verify-log"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stdout).contains("entry 1 was changed"));
}

#[test]
fn bad_keys_wrong_machines_and_wrong_doors_cannot_start() {
    let dir = workspace();
    let serve = |key: &str| {
        Command::new(BIN).arg("serve").arg(dir.join("shop.rules")).env("MIDDLEMAN_KEY", key).stdin(Stdio::null()).output().unwrap()
    };
    let out = serve("this-key-matches-nobody-at-all");
    assert!(!out.status.success() && out.stdout.is_empty());
    assert!(!serve("short").status.success());
    let out = serve(ELSEWHERE);
    assert!(String::from_utf8_lossy(&out.stderr).contains("not allowed on machine"));
    let out = serve(BILLING);
    assert!(String::from_utf8_lossy(&out.stderr).contains("may not use mcp"));
}

#[test]
fn command_line_requests_go_through_the_same_gate() {
    let dir = workspace();
    let out = cli(&dir, AUDITOR, &["call", "read_customer", "reason=audit", "customer_id=2"]);
    assert!(out.status.success());
    assert_eq!(json_out(&out)["rows"][0]["ssn"], "000-22-2002");
    let out = cli(&dir, AUDITOR, &["call", "read_customer", "reason=audit", "customer_id=02"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json_out(&out)["refused"], "bad_input");
    let out = cli(&dir, AUDITOR, &["call", "read_customer", "reason=audit", "reason=support", "customer_id=2"]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn new_keys_are_random_and_match_their_hash() {
    let a = Command::new(BIN).arg("new-key").output().unwrap();
    let b = Command::new(BIN).arg("new-key").output().unwrap();
    let text = String::from_utf8_lossy(&a.stdout).into_owned();
    let key = text.lines().find_map(|l| l.strip_prefix("key:")).unwrap().trim().to_owned();
    let digest = text.lines().find_map(|l| l.strip_prefix("key-sha256:")).unwrap().trim().to_owned();
    assert!(key.starts_with("mm_") && key.len() == 51);
    assert_eq!(digest, hash(&key));
    assert_ne!(a.stdout, b.stdout);
}

#[test]
fn random_garbage_never_crashes_the_server() {
    let dir = workspace();
    let mut c = Client::start(&dir, SUPPORT, false);
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let alphabet = br#"{}[]":,.-+eE0123456789 abcxyz\/u"jsonrpc2.0idmethod"#;
    for i in 0..400 {
        let len = 1 + (next() % 300) as usize;
        let mut line: Vec<u8> = (0..len)
            .map(|_| if i % 2 == 0 { alphabet[(next() % alphabet.len() as u64) as usize] } else { (next() % 256) as u8 })
            .filter(|b| *b != b'\n' && *b != b'\r')
            .collect();
        if line.iter().all(u8::is_ascii_whitespace) {
            line.push(b'x');
        }
        c.send_bytes(&line);
        assert!(c.recv().get("error").is_some(), "garbage line {i} should get an error");
    }
    assert!(c.ping_ok());
}
