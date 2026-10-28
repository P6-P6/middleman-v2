//! The network door: a small JSON API over HTTP/1.1, for apps and services.
//!
//! ```text
//! GET  /health   {"ok": true}                         no key needed
//! GET  /menu     the requester's actions               key needed
//! POST /call     {"action": "...", "args": {...}}      key needed
//! ```
//!
//! The key travels in the header `Authorization: Bearer <key>`. The peer's IP address is
//! stamped on every request and checked against the requester's `networks` list.
//!
//! The parser accepts one narrow, unambiguous shape of HTTP and refuses everything else:
//! no chunked bodies, no duplicate lengths, no folded headers, no bare line feeds, no
//! non-ASCII bytes in the head, one request per connection. Those are the usual ingredients
//! of request smuggling, where two programs disagree about where one request ends.

use crate::engine::{Door, Engine};
use crate::mcp;
use crate::rules::Transport;
use crate::strict_json;
use serde_json::{json, Map, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MAX_HEAD_BYTES: usize = 8 * 1024;
const MAX_HEADERS: usize = 32;
pub const MAX_BODY: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_FAILED_KEYS_PER_MINUTE: u64 = 10;

#[derive(Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

#[derive(Debug)]
pub struct Request {
    pub method: Method,
    pub path: String,
    /// Names are lowercased.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct HttpError {
    pub status: u16,
    pub message: &'static str,
}

fn bad(status: u16, message: &'static str) -> HttpError {
    HttpError { status, message }
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Reads one line, ending in a line feed, of at most `limit` bytes.
fn read_line_limited<R: BufRead>(r: &mut R, out: &mut Vec<u8>, limit: usize) -> Result<(), HttpError> {
    loop {
        let buf = r.fill_buf().map_err(|_| bad(408, "the request did not arrive in time"))?;
        if buf.is_empty() {
            return Ok(());
        }
        let take = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => i + 1,
            None => buf.len(),
        };
        if out.len() + take > limit {
            return Err(bad(431, "the request head is too large"));
        }
        out.extend_from_slice(&buf[..take]);
        r.consume(take);
        if out.last() == Some(&b'\n') {
            return Ok(());
        }
    }
}

/// Parses exactly one request, or refuses it.
pub fn parse_request<R: BufRead>(r: &mut R) -> Result<Request, HttpError> {
    let mut used = 0usize;
    let mut lines: Vec<String> = Vec::new();
    loop {
        let mut line = Vec::new();
        read_line_limited(r, &mut line, MAX_HEAD_BYTES - used)?;
        if line.is_empty() {
            return Err(bad(400, "the request ended early"));
        }
        used += line.len();
        if !line.ends_with(b"\r\n") {
            return Err(bad(400, "lines must end with CR LF"));
        }
        line.truncate(line.len() - 2);
        if line.is_empty() {
            if lines.is_empty() {
                return Err(bad(400, "the request starts with an empty line"));
            }
            break;
        }
        if !line.iter().all(|&b| b == b'\t' || (0x20..0x7f).contains(&b)) {
            return Err(bad(400, "the request head may only contain visible ASCII"));
        }
        if lines.len() > MAX_HEADERS {
            return Err(bad(431, "too many headers"));
        }
        lines.push(String::from_utf8(line).map_err(|_| bad(400, "bad bytes"))?);
    }

    let parts: Vec<&str> = lines[0].split(' ').collect();
    if parts.len() != 3 {
        return Err(bad(400, "the request line must be: METHOD /path HTTP/1.1"));
    }
    let method = match parts[0] {
        "GET" => Method::Get,
        "POST" => Method::Post,
        _ => return Err(bad(405, "only GET and POST are accepted")),
    };
    let path = parts[1];
    if !path.starts_with('/') || path.len() > 256 || path.contains(&['%', '?', '#', '\\'][..]) {
        return Err(bad(400, "the path must be a plain path"));
    }
    if parts[2] != "HTTP/1.1" {
        return Err(bad(505, "only HTTP/1.1 is accepted"));
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in &lines[1..] {
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(bad(400, "folded headers are not accepted"));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(bad(400, "a header is missing its colon"));
        };
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(bad(400, "a header name is not valid"));
        }
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        let single = ["content-length", "content-type", "authorization", "host"];
        if single.contains(&name.as_str()) && headers.iter().any(|(n, _)| *n == name) {
            return Err(bad(400, "a header that may appear once appears twice"));
        }
        headers.push((name, value.to_owned()));
    }
    if headers.iter().any(|(n, _)| n == "transfer-encoding") {
        return Err(bad(400, "chunked or encoded bodies are not accepted"));
    }
    let length = match headers.iter().find(|(n, _)| n == "content-length") {
        None => None,
        Some((_, v)) => {
            let canonical = !v.is_empty() && v.len() <= 7 && v.bytes().all(|b| b.is_ascii_digit()) && (v == "0" || !v.starts_with('0'));
            let n: usize = if canonical { v.parse().map_err(|_| bad(400, "bad Content-Length"))? } else {
                return Err(bad(400, "bad Content-Length"));
            };
            if n > MAX_BODY {
                return Err(bad(413, "the body is too large"));
            }
            Some(n)
        }
    };
    let body_len = match method {
        Method::Get => {
            if length.unwrap_or(0) != 0 {
                return Err(bad(400, "a GET request has no body"));
            }
            0
        }
        Method::Post => {
            let n = length.ok_or(bad(411, "a POST request needs Content-Length"))?;
            let ct = headers.iter().find(|(n, _)| n == "content-type").map(|(_, v)| v.to_ascii_lowercase());
            let json_type = matches!(ct.as_deref(), Some("application/json") | Some("application/json; charset=utf-8"));
            if !json_type {
                return Err(bad(415, "the body must be application/json"));
            }
            n
        }
    };
    let mut body = vec![0u8; body_len];
    r.read_exact(&mut body).map_err(|_| bad(400, "the body is shorter than Content-Length"))?;
    Ok(Request { method, path: path.to_owned(), headers, body })
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

fn respond<W: Write>(w: &mut W, status: u16, body: &Value) {
    let bytes = serde_json::to_vec_pretty(body).unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        status_text(status),
        bytes.len()
    );
    let _ = w.write_all(head.as_bytes());
    let _ = w.write_all(&bytes);
    let _ = w.flush();
}

/// Listens on the address in the rules until the process is stopped.
pub fn serve(engine: Arc<Engine>) -> Result<(), String> {
    let cfg = engine.rules.http.clone().ok_or("the rules have no 'http' line, so there is no network door")?;
    let loopback = cfg.listen.ip().is_loopback();
    if !loopback && !cfg.insecure_network {
        return Err(format!(
            "refusing to listen on {} without encryption: keys would cross the network in plain text. \
             Use a 127.0.0.1 address, or add 'http-insecure-network yes' if you accept that risk.",
            cfg.listen
        ));
    }
    let listener = TcpListener::bind(cfg.listen).map_err(|e| format!("cannot listen on {}: {e}", cfg.listen))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    eprintln!("middleman: http listening on {addr}");
    if !loopback {
        eprintln!("middleman: WARNING: this door is reachable from the network without encryption");
    }
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(mut stream) = conn else { continue };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            respond(&mut stream, 503, &json!({"error": "too many connections, try again"}));
            continue;
        }
        let engine = Arc::clone(&engine);
        let active = Arc::clone(&active);
        std::thread::spawn(move || {
            handle(&engine, stream);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

fn handle(engine: &Engine, mut stream: TcpStream) {
    let Ok(peer) = stream.peer_addr().map(|a| a.ip()) else { return };
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let parsed = {
        let mut reader = BufReader::new(&stream);
        parse_request(&mut reader)
    };
    let (status, body) = match parsed {
        Ok(req) => route(engine, peer, &req),
        Err(e) => (e.status, json!({"error": e.message})),
    };
    respond(&mut stream, status, &body);
    let _ = stream.shutdown(Shutdown::Both);
}

fn route(engine: &Engine, peer: IpAddr, req: &Request) -> (u16, Value) {
    match (req.path.as_str(), &req.method) {
        ("/health", Method::Get) => return (200, json!({"ok": true})),
        ("/menu", Method::Get) | ("/call", Method::Post) => {}
        ("/health" | "/menu" | "/call", _) => return (405, json!({"error": "method not allowed"})),
        _ => return (404, json!({"error": "not found"})),
    }
    let ip = peer.to_string();
    if engine.failures_from(&ip) >= MAX_FAILED_KEYS_PER_MINUTE {
        return (429, json!({"error": "too many failed keys from this address; wait a minute"}));
    }
    let key = req.header("authorization").and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    let gate = match engine.gate(key, Transport::Http, Door::Network(peer)) {
        Ok(g) => g,
        Err(d) if d.bad_key => return (401, json!({"error": "unauthorized"})),
        Err(d) => return (403, json!({"error": d.message})),
    };
    if req.path == "/menu" {
        return (200, json!({"requester": gate.tags.requester, "tools": mcp::tools(&gate)}));
    }
    let Ok(Value::Object(body)) = strict_json::parse(&req.body) else {
        return (400, json!({"error": "the body must be one JSON object, with no duplicate keys"}));
    };
    if body.keys().any(|k| k != "action" && k != "args") {
        return (400, json!({"error": "the body may only contain 'action' and 'args'"}));
    }
    let Some(action) = body.get("action").and_then(Value::as_str).filter(|a| a.len() <= 64) else {
        return (400, json!({"error": "'action' must be a short string"}));
    };
    let empty = Map::new();
    let args = match body.get("args") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(o)) => o,
        Some(_) => return (400, json!({"error": "'args' must be an object"})),
    };
    let reply = gate.call(action, args, &mut gate.queue_approver());
    (if reply.ok { 200 } else { 403 }, reply.body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn parse(raw: &[u8]) -> Result<Request, HttpError> {
        parse_request(&mut Cursor::new(raw.to_vec()))
    }

    fn status(raw: &[u8]) -> u16 {
        parse(raw).map(|_| 200).unwrap_or_else(|e| e.status)
    }

    #[test]
    fn good_requests_parse() {
        let r = parse(b"GET /menu HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer abc\r\n\r\n").unwrap();
        assert_eq!(r.method, Method::Get);
        assert_eq!(r.header("authorization"), Some("Bearer abc"));
        let r = parse(b"POST /call HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}").unwrap();
        assert_eq!(r.body, b"{}");
    }

    #[test]
    fn smuggling_shapes_are_refused() {
        let post = |extra: &str| format!("POST /call HTTP/1.1\r\nContent-Type: application/json\r\n{extra}\r\n{{}}");
        assert_eq!(status(post("Content-Length: 2\r\nTransfer-Encoding: chunked\r\n").as_bytes()), 400);
        assert_eq!(status(post("Content-Length: 2\r\nContent-Length: 2\r\n").as_bytes()), 400);
        assert_eq!(status(post("Content-Length: 02\r\n").as_bytes()), 400);
        assert_eq!(status(post("Content-Length: +2\r\n").as_bytes()), 400);
        assert_eq!(status(post("Content-Length: 2\r\nX-A: 1\r\n continued\r\n").as_bytes()), 400);
        assert_eq!(status(b"GET /menu HTTP/1.1\nHost: x\n\n"), 400, "bare line feeds");
        assert_eq!(status(b"GET /menu HTTP/1.1\r\nHost: x\rY: z\r\n\r\n"), 400, "bare carriage return");
        assert_eq!(status(b"GET /menu HTTP/1.1\r\nHo st: x\r\n\r\n"), 400);
        assert_eq!(status(b"GET /menu HTTP/1.1\r\nHost : x\r\n\r\n"), 400, "space before the colon");
        assert_eq!(status("GET /menu HTTP/1.1\r\nX: caf\u{e9}\r\n\r\n".as_bytes()), 400, "non-ASCII header");
        assert_eq!(status(b"GET  /menu HTTP/1.1\r\n\r\n"), 400);
        assert_eq!(status(b"GET /menu HTTP/1.0\r\n\r\n"), 505);
        assert_eq!(status(b"DELETE /menu HTTP/1.1\r\n\r\n"), 405);
        assert_eq!(status(b"GET /menu?x=1 HTTP/1.1\r\n\r\n"), 400);
        assert_eq!(status(b"GET /%2e%2e HTTP/1.1\r\n\r\n"), 400);
        assert_eq!(status(b"GET /menu HTTP/1.1\r\nContent-Length: 1\r\n\r\nx"), 400, "GET with a body");
        assert_eq!(status(b"GET /menu HTTP/1.1\r\nAuthorization: a\r\nAuthorization: b\r\n\r\n"), 400);
    }

    #[test]
    fn size_and_shape_limits() {
        let big = format!("GET /menu HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(9000));
        assert_eq!(status(big.as_bytes()), 431);
        let many: String = (0..40).map(|i| format!("X{i}: y\r\n")).collect();
        assert_eq!(status(format!("GET /menu HTTP/1.1\r\n{many}\r\n").as_bytes()), 431);
        assert_eq!(status(b"POST /call HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 99999999\r\n\r\n"), 400);
        assert_eq!(status(b"POST /call HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 70000\r\n\r\n"), 413);
        assert_eq!(status(b"POST /call HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"), 411);
        assert_eq!(status(b"POST /call HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}"), 415);
        assert_eq!(status(b"POST /call HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\n{}"), 400);
        assert_eq!(status(b""), 400);
        assert_eq!(status(b"\r\n"), 400);
    }

    #[test]
    fn random_bytes_never_panic_the_parser() {
        let mut seed: u64 = 0xDEAD_BEEF_CAFE_F00D;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let pieces: [&[u8]; 10] = [
            b"GET ", b"POST ", b"/call", b" HTTP/1.1", b"\r\n", b"Content-Length: ", b"7", b"Transfer-Encoding: x",
            b":", b"\n",
        ];
        for _ in 0..20_000 {
            let mut raw = Vec::new();
            for _ in 0..next() % 12 {
                if next() % 3 == 0 {
                    raw.push((next() % 256) as u8);
                } else {
                    raw.extend_from_slice(pieces[(next() % pieces.len() as u64) as usize]);
                }
            }
            let _ = parse(&raw);
        }
    }
}
