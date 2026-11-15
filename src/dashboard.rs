//! `mcp-shield dashboard` — an on-demand, read-only status page.
//!
//! Enforcement never depends on this module: every wrapped server still runs
//! its own `exec` shim. The dashboard is a viewer that the user starts, looks
//! at, and closes; it is not a resident service.
//!
//! Security model:
//! - **Read-only.** The only routes are `GET /` and `GET /api/state`. Nothing
//!   here can approve a call, edit or re-sign the policy, or unwrap a config.
//!   The agent being governed can reach `127.0.0.1` too, so any endpoint that
//!   loosened protection would let it approve itself. Those actions stay in
//!   the native OS dialog and the CLI.
//! - **Loopback only**, random port by default, and the data route requires a
//!   per-run random token (sent as a header, compared in constant time).
//! - **Host and Origin are checked** so another website cannot reach the page
//!   through DNS rebinding or a cross-site request.
//! - **Everything shown is untrusted.** Tool names, arguments and rule details
//!   are chosen by the agent. They are neutralised here and inserted by the
//!   page as text only (never as markup), under a Content-Security-Policy that
//!   allows no inline handlers and no external resources.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::{DateTime, Local, NaiveDate};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::config::{client_label, AuditReport};
use crate::util::display_safe;

const PAGE: &str = include_str!("dashboard.html");

/// Stop after this long without a page polling (the viewer closed the tab).
const IDLE_AFTER_VIEWER: Duration = Duration::from_secs(10 * 60);
/// Stop if nobody ever opened the page.
const IDLE_NEVER_VIEWED: Duration = Duration::from_secs(30 * 60);
/// How long a config scan is reused between polls.
const PROTECTION_TTL: Duration = Duration::from_secs(4);
/// Minimum spacing between health re-checks (each probes the credential store).
const HEALTH_MIN_INTERVAL: Duration = Duration::from_secs(5);

const MAX_NOTABLE: usize = 300;
const MAX_ALLOWED: usize = 200;
const MAX_SESSIONS: usize = 200;
const MAX_DAYS: usize = 60;
const MAX_KEYS: usize = 40;
const MAX_HEAD_BYTES: usize = 8 * 1024;
const READ_CHUNK: usize = 4 * 1024 * 1024;
const MAX_PARTIAL_LINE: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// Audit-log tail: incremental aggregation
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Counters {
    pub calls: u64,
    pub blocked: u64,
    pub prompted: u64,
    pub redactions: u64,
    pub alerts: u64,
}

#[derive(Debug, Clone, Serialize)]
struct EventView {
    seq: u64,
    ts: String,
    /// allowed | blocked | prompted | approved | denied | redaction | alert | session
    category: &'static str,
    server: String,
    title: String,
    rule: String,
    detail: String,
}

struct SessionInfo {
    server: String,
    started: String,
    last_ts: String,
    ended: bool,
    calls: u64,
    blocked: u64,
}

/// Follows `audit.jsonl`, reading only bytes appended since the last refresh,
/// and keeps the running totals the page shows.
pub struct LogTail {
    path: PathBuf,
    offset: u64,
    partial: Vec<u8>,
    notable: VecDeque<EventView>,
    allowed: VecDeque<EventView>,
    sessions: HashMap<String, SessionInfo>,
    session_order: VecDeque<String>,
    days: BTreeMap<NaiveDate, Counters>,
    total: Counters,
    by_rule: BTreeMap<String, u64>,
    by_secret: BTreeMap<String, u64>,
    events_seen: u64,
}

fn text(v: &Value, key: &str, max: usize) -> String {
    display_safe(v.get(key).and_then(Value::as_str).unwrap_or(""), max, false)
}

fn joined(v: &Value, key: &str) -> String {
    let items: Vec<String> = v
        .get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .take(20)
                .map(|s| display_safe(s, 60, false))
                .collect()
        })
        .unwrap_or_default();
    items.join(", ")
}

fn local_day(ts: &str) -> Option<NaiveDate> {
    DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|d| d.with_timezone(&Local).date_naive())
}

fn bump(map: &mut BTreeMap<String, u64>, key: &str) {
    if key.is_empty() {
        return;
    }
    let key = if map.contains_key(key) || map.len() < MAX_KEYS {
        key
    } else {
        "OTHER"
    };
    *map.entry(key.to_string()).or_insert(0) += 1;
}

fn top(map: &BTreeMap<String, u64>, n: usize) -> Vec<Value> {
    let mut items: Vec<(&String, &u64)> = map.iter().collect();
    items.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    items
        .into_iter()
        .take(n)
        .map(|(name, count)| json!({ "name": name, "count": count }))
        .collect()
}

impl LogTail {
    pub fn new(path: &Path) -> Self {
        LogTail {
            path: path.to_path_buf(),
            offset: 0,
            partial: Vec::new(),
            notable: VecDeque::new(),
            allowed: VecDeque::new(),
            sessions: HashMap::new(),
            session_order: VecDeque::new(),
            days: BTreeMap::new(),
            total: Counters::default(),
            by_rule: BTreeMap::new(),
            by_secret: BTreeMap::new(),
            events_seen: 0,
        }
    }

    /// Read whatever was appended since the previous call.
    pub fn refresh(&mut self) {
        let Ok(meta) = std::fs::metadata(&self.path) else {
            if self.offset != 0 {
                *self = LogTail::new(&self.path.clone());
            }
            return;
        };
        let len = meta.len();
        if len < self.offset {
            // Truncated or replaced: start over rather than show stale totals.
            *self = LogTail::new(&self.path.clone());
        }
        if len == self.offset {
            return;
        }
        let Ok(mut file) = std::fs::File::open(&self.path) else {
            return;
        };
        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            return;
        }
        let mut buf = vec![0u8; READ_CHUNK];
        while self.offset < len {
            let want = ((len - self.offset) as usize).min(READ_CHUNK);
            let n = match file.read(&mut buf[..want]) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            self.offset += n as u64;
            self.partial.extend_from_slice(&buf[..n]);
            self.drain_lines();
        }
    }

    fn drain_lines(&mut self) {
        let mut start = 0usize;
        while let Some(rel) = self.partial[start..].iter().position(|b| *b == b'\n') {
            let end = start + rel;
            if let Ok(line) = std::str::from_utf8(&self.partial[start..end]) {
                if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                    self.ingest(&v);
                }
            }
            start = end + 1;
        }
        self.partial.drain(..start);
        if self.partial.len() > MAX_PARTIAL_LINE {
            self.partial.clear(); // not a log line; never buffer without bound
        }
    }

    fn push(&mut self, ev: EventView) {
        let (queue, cap) = if ev.category == "allowed" {
            (&mut self.allowed, MAX_ALLOWED)
        } else {
            (&mut self.notable, MAX_NOTABLE)
        };
        queue.push_back(ev);
        while queue.len() > cap {
            queue.pop_front();
        }
    }

    fn day(&mut self, ts: &str) -> &mut Counters {
        let day = local_day(ts).unwrap_or_else(|| Local::now().date_naive());
        while self.days.len() >= MAX_DAYS && !self.days.contains_key(&day) {
            let Some(oldest) = self.days.keys().next().copied() else {
                break;
            };
            self.days.remove(&oldest);
        }
        self.days.entry(day).or_default()
    }

    fn ingest(&mut self, v: &Value) {
        self.events_seen += 1;
        let kind = v.get("kind").and_then(Value::as_str).unwrap_or("");
        let ts = text(v, "ts", 40);
        let seq = v
            .get("seq")
            .and_then(Value::as_u64)
            .unwrap_or(self.events_seen);
        let sid = v
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if let Some(s) = self.sessions.get_mut(&sid) {
            s.last_ts = ts.clone();
        }
        let server = self
            .sessions
            .get(&sid)
            .map(|s| s.server.clone())
            .unwrap_or_default();
        let ev = |category: &'static str, title: String, rule: String, detail: String| EventView {
            seq,
            ts: ts.clone(),
            category,
            server: server.clone(),
            title,
            rule,
            detail,
        };

        match kind {
            "session_start" => {
                let name = text(v, "server_name", 80);
                if !sid.is_empty() {
                    if self.sessions.len() >= MAX_SESSIONS {
                        if let Some(old) = self.session_order.pop_front() {
                            self.sessions.remove(&old);
                        }
                    }
                    self.sessions.insert(
                        sid.clone(),
                        SessionInfo {
                            server: name.clone(),
                            started: ts.clone(),
                            last_ts: ts.clone(),
                            ended: false,
                            calls: 0,
                            blocked: 0,
                        },
                    );
                    self.session_order.push_back(sid);
                }
                let mut e = ev(
                    "session",
                    "Session started".into(),
                    String::new(),
                    text(v, "child_command", 300),
                );
                e.server = name;
                self.push(e);
            }
            "session_end" => {
                if let Some(s) = self.sessions.get_mut(&sid) {
                    s.ended = true;
                }
                self.push(ev(
                    "session",
                    "Session ended".into(),
                    String::new(),
                    String::new(),
                ));
            }
            "request_decision" => {
                // Governed non-call methods are logged under their method
                // name; fall back to it if a tool name is ever missing.
                let tool = match text(v, "tool", 120) {
                    t if t.is_empty() => text(v, "method", 80),
                    t => t,
                };
                let detail = text(v, "detail", 600);
                self.total.calls += 1;
                self.day(&ts).calls += 1;
                if let Some(s) = self.sessions.get_mut(&sid) {
                    s.calls += 1;
                }
                match v.get("action").and_then(Value::as_str).unwrap_or("") {
                    "block" => {
                        let rule = text(v, "violation", 60);
                        self.total.blocked += 1;
                        self.day(&ts).blocked += 1;
                        if let Some(s) = self.sessions.get_mut(&sid) {
                            s.blocked += 1;
                        }
                        bump(&mut self.by_rule, &rule);
                        self.push(ev("blocked", tool, rule, detail));
                    }
                    "prompt" => {
                        self.total.prompted += 1;
                        self.day(&ts).prompted += 1;
                        self.push(ev("prompted", tool, String::new(), detail));
                    }
                    _ => self.push(ev("allowed", tool, String::new(), String::new())),
                }
            }
            "hitl" => {
                let approved = v.get("outcome").and_then(Value::as_str) == Some("allow");
                self.push(ev(
                    if approved { "approved" } else { "denied" },
                    text(v, "tool", 120),
                    String::new(),
                    if approved {
                        "Approved in the system dialog".into()
                    } else {
                        "Denied (in the system dialog, by timeout, or by headless mode)".into()
                    },
                ));
            }
            "redaction" => {
                self.total.redactions += 1;
                self.day(&ts).redactions += 1;
                if let Some(kinds) = v.get("kinds").and_then(Value::as_array) {
                    for k in kinds.iter().filter_map(Value::as_str).take(20) {
                        bump(&mut self.by_secret, &display_safe(k, 60, false));
                    }
                }
                self.push(ev(
                    "redaction",
                    "Secret removed from tool output".into(),
                    String::new(),
                    joined(v, "kinds"),
                ));
            }
            "tools_list_mutation"
            | "tool_poisoning_suspect"
            | "frame_denied"
            | "oversized_frame" => {
                self.total.alerts += 1;
                self.day(&ts).alerts += 1;
                let (title, detail) = match kind {
                    "tools_list_mutation" => (
                        "Server changed its tool list mid-session",
                        text(v, "detail", 300),
                    ),
                    "tool_poisoning_suspect" => (
                        "Suspicious instructions in tool descriptions were masked",
                        joined(v, "tools"),
                    ),
                    "frame_denied" => ("Malformed message refused", text(v, "reason", 300)),
                    _ => ("Oversized message refused", String::new()),
                };
                self.push(ev("alert", title.into(), String::new(), detail));
            }
            _ => {}
        }
    }

    pub fn snapshot(&self) -> Value {
        let now = Local::now();
        let today = now.date_naive();
        let mut days = Vec::with_capacity(7);
        for back in (0..7u64).rev() {
            let Some(d) = today.checked_sub_days(chrono::Days::new(back)) else {
                continue;
            };
            let c = self.days.get(&d).copied().unwrap_or_default();
            days.push(json!({
                "date": d.format("%Y-%m-%d").to_string(),
                "label": d.format("%a").to_string(),
                "calls": c.calls,
                "blocked": c.blocked,
            }));
        }

        let mut events: Vec<&EventView> = self.notable.iter().chain(self.allowed.iter()).collect();
        events.sort_by_key(|e| std::cmp::Reverse(e.seq));

        // A shim that was killed never writes `session_end`; treat a session
        // as running only while it is still producing events (it heartbeats
        // every 30 minutes).
        let sessions: Vec<Value> = self
            .session_order
            .iter()
            .rev()
            .filter_map(|id| self.sessions.get(id))
            .take(8)
            .map(|s| {
                let fresh = DateTime::parse_from_rfc3339(&s.last_ts)
                    .map(|t| (now.timestamp() - t.timestamp()) < 35 * 60)
                    .unwrap_or(false);
                json!({
                    "server": s.server,
                    "started": s.started,
                    "running": !s.ended && fresh,
                    "calls": s.calls,
                    "blocked": s.blocked,
                })
            })
            .collect();

        json!({
            "has_log": self.offset > 0,
            "today": self.days.get(&today).copied().unwrap_or_default(),
            "total": self.total,
            "days": days,
            "top_rules": top(&self.by_rule, 6),
            "secret_kinds": top(&self.by_secret, 6),
            "sessions": sessions,
            "events": events,
        })
    }
}

// ---------------------------------------------------------------------------
// Protection + health views
// ---------------------------------------------------------------------------

fn protection_json(report: &AuditReport) -> Value {
    // Group servers under their config file, keeping discovery order.
    let mut groups: Vec<(String, Value, Vec<Value>)> = Vec::new();
    for f in &report.findings {
        let (key, label) = crate::report::server_status(f);
        let secrets: Vec<Value> = f
            .secrets
            .iter()
            .take(50)
            // Location and kind only: the page never receives secret previews.
            .map(|s| {
                json!({
                    "location": display_safe(&s.location, 120, false),
                    "kind": display_safe(&s.kind, 60, false),
                })
            })
            .collect();
        let server = json!({
            "name": display_safe(&f.server, 120, false),
            "status": key,
            "label": label,
            "secrets": secrets,
        });
        match groups.iter_mut().find(|g| g.0 == f.config_path) {
            Some(g) => g.2.push(server),
            None => {
                let (client, scope) = client_label(&f.origin);
                let head = json!({
                    "client": client,
                    "scope": scope,
                    "config_path": display_safe(&f.config_path, 400, false),
                });
                groups.push((f.config_path.clone(), head, vec![server]));
            }
        }
    }
    let clients: Vec<Value> = groups
        .into_iter()
        .map(|(_, mut head, servers)| {
            head["servers"] = Value::Array(servers);
            head
        })
        .collect();
    json!({
        "grade": report.grade,
        "configs_scanned": report.configs_scanned,
        "servers_found": report.servers_found,
        "plaintext_secrets": report.plaintext_secret_count,
        "unshimmed": report.unshimmed_count,
        "clients": clients,
    })
}

fn health_json() -> Value {
    let checks = crate::doctor::collect_checks();
    let healthy = checks.iter().all(|c| c.ok);
    let items: Vec<Value> = checks
        .iter()
        .map(|c| {
            json!({
                "name": display_safe(&c.name, 80, false),
                "ok": c.ok,
                "detail": display_safe(&c.detail, 500, false),
            })
        })
        .collect();
    json!({ "healthy": healthy, "checks": items })
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

struct Ctx {
    port: u16,
    token: String,
    tail: Mutex<LogTail>,
    protection: Mutex<Option<(Instant, Value)>>,
    health: Mutex<Option<(Instant, Value)>>,
    last_api: Mutex<Instant>,
    viewed: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Request {
    method: String,
    path: String,
    query: String,
    host: String,
    origin: Option<String>,
    token: Option<String>,
}

/// Parse the request line and the three headers we care about.
fn parse_request(head: &str) -> Option<Request> {
    let mut lines = head.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return None;
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut req = Request {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        ..Request::default()
    };
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "host" => req.host = value.to_string(),
            "origin" => req.origin = Some(value.to_string()),
            "x-shield-token" => req.token = Some(value.to_string()),
            _ => {}
        }
    }
    Some(req)
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
}

/// Constant-time comparison (length is not secret: the token size is fixed).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// DNS-rebinding guard: the browser must have addressed us as loopback.
fn host_ok(host: &str, port: u16) -> bool {
    host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}")
}

fn origin_ok(origin: Option<&str>, port: u16) -> bool {
    match origin {
        None => true,
        Some(o) => {
            o == format!("http://127.0.0.1:{port}") || o == format!("http://localhost:{port}")
        }
    }
}

fn response(status: &str, content_type: &str, body: &[u8], extra: &str) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\nConnection: close\r\n{extra}\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn plain(status: &str, msg: &str) -> Vec<u8> {
    response(status, "text/plain; charset=utf-8", msg.as_bytes(), "")
}

fn page_response() -> Vec<u8> {
    let nonce = crate::audit::hex_encode(&crate::keychain::rand_bytes::<16>());
    let body = PAGE
        .replace("__NONCE__", &nonce)
        .replace("__VERSION__", env!("CARGO_PKG_VERSION"));
    let csp = format!(
        "Content-Security-Policy: default-src 'none'; script-src 'nonce-{nonce}'; \
         style-src 'nonce-{nonce}'; connect-src 'self'; img-src data:; base-uri 'none'; \
         form-action 'none'; frame-ancestors 'none'\r\n"
    );
    response("200 OK", "text/html; charset=utf-8", body.as_bytes(), &csp)
}

fn build_state(ctx: &Ctx, recheck: bool) -> Value {
    let activity = {
        let mut tail = lock(&ctx.tail);
        tail.refresh();
        tail.snapshot()
    };
    let protection = {
        let mut cache = lock(&ctx.protection);
        match cache.as_ref() {
            Some((at, v)) if at.elapsed() < PROTECTION_TTL => v.clone(),
            _ => {
                let v = match crate::config::collect_audit() {
                    Ok(report) => protection_json(&report),
                    Err(e) => json!({ "error": display_safe(&format!("{e:#}"), 300, false) }),
                };
                *cache = Some((Instant::now(), v.clone()));
                v
            }
        }
    };
    let health = {
        let mut cache = lock(&ctx.health);
        let stale = match cache.as_ref() {
            Some((at, _)) => recheck && at.elapsed() >= HEALTH_MIN_INTERVAL,
            // First result is produced by the startup task; only an explicit
            // re-check computes it on the request path.
            None => recheck,
        };
        if stale {
            *cache = Some((Instant::now(), health_json()));
        }
        cache
            .as_ref()
            .map(|(_, v)| v.clone())
            .unwrap_or(Value::Null)
    };
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "generated_at": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "protection": protection,
        "health": health,
        "activity": activity,
        "paths": {
            "home": display_safe(&crate::util::shield_home().display().to_string(), 400, false),
            "audit_log": display_safe(&crate::util::audit_path().display().to_string(), 400, false),
        },
    })
}

async fn route(req: &Request, ctx: &Arc<Ctx>) -> Vec<u8> {
    if req.method != "GET" {
        return plain("405 Method Not Allowed", "read-only: GET only\n");
    }
    if !host_ok(&req.host, ctx.port) || !origin_ok(req.origin.as_deref(), ctx.port) {
        return plain("403 Forbidden", "forbidden\n");
    }
    match req.path.as_str() {
        // The page itself is static and holds no data; the token is needed
        // for the data route below.
        "/" => page_response(),
        "/api/state" => {
            let presented = req
                .token
                .as_deref()
                .or_else(|| query_param(&req.query, "t"))
                .unwrap_or("");
            if !ct_eq(presented.as_bytes(), ctx.token.as_bytes()) {
                return response(
                    "403 Forbidden",
                    "application/json",
                    br#"{"error":"invalid or missing token"}"#,
                    "",
                );
            }
            *lock(&ctx.last_api) = Instant::now();
            ctx.viewed.store(true, Ordering::Relaxed);
            let recheck = query_param(&req.query, "recheck") == Some("1");
            let ctx2 = Arc::clone(ctx);
            let state = tokio::task::spawn_blocking(move || build_state(&ctx2, recheck))
                .await
                .unwrap_or_else(|_| json!({ "error": "internal error" }));
            let body = serde_json::to_vec(&state).unwrap_or_default();
            response("200 OK", "application/json", &body, "")
        }
        "/favicon.ico" => response("204 No Content", "image/x-icon", b"", ""),
        _ => plain("404 Not Found", "not found\n"),
    }
}

async fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return String::from_utf8(buf[..pos + 2].to_vec()).ok();
        }
        if buf.len() > MAX_HEAD_BYTES {
            return None;
        }
    }
}

async fn handle(mut stream: TcpStream, ctx: Arc<Ctx>) {
    let head = tokio::time::timeout(Duration::from_secs(5), read_head(&mut stream)).await;
    let resp = match head {
        Ok(Some(head)) => match parse_request(&head) {
            Some(req) => route(&req, &ctx).await,
            None => plain("400 Bad Request", "bad request\n"),
        },
        _ => return,
    };
    let _ = stream.write_all(&resp).await;
    let _ = stream.shutdown().await;
}

fn open_browser(url: &str) {
    use std::process::{Command, Stdio};
    #[cfg(target_os = "windows")]
    let mut cmd = {
        // rundll32 hands the URL to the default browser without a shell, so
        // nothing in it is ever parsed as a command.
        let mut c = Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };
    #[cfg(any(windows, unix))]
    {
        let _ = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(not(any(windows, unix)))]
    let _ = url;
}

/// Entrypoint for `mcp-shield dashboard` (and for running the binary with no
/// arguments, e.g. by double-clicking it).
pub async fn run(no_open: bool, port: u16) -> Result<i32> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .with_context(|| format!("cannot listen on 127.0.0.1:{port}"))?;
    let port = listener.local_addr()?.port();
    let token = crate::audit::hex_encode(&crate::keychain::rand_bytes::<24>());
    let url = format!("http://127.0.0.1:{port}/?t={token}");

    // Written with `write!`, not `println!`: a launcher that reads the address
    // and then closes the pipe must not take the dashboard down with it.
    {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "mcp-shield dashboard: {url}");
        let _ = writeln!(
            out,
            "Read-only view of this machine's MCP protection and activity."
        );
        let _ = writeln!(
            out,
            "Press Ctrl-C (or close this window) to stop. It also stops by itself after 10 minutes without a viewer."
        );
        let _ = out.flush();
    }

    let ctx = Arc::new(Ctx {
        port,
        token,
        tail: Mutex::new(LogTail::new(&crate::util::audit_path())),
        protection: Mutex::new(None),
        health: Mutex::new(None),
        last_api: Mutex::new(Instant::now()),
        viewed: AtomicBool::new(false),
    });

    // Health checks probe the credential store and the dialog helper, which
    // takes a moment: run them once in the background so the page paints first.
    {
        let ctx = Arc::clone(&ctx);
        tokio::task::spawn_blocking(move || {
            let v = health_json();
            let mut cache = lock(&ctx.health);
            if cache.is_none() {
                *cache = Some((Instant::now(), v));
            }
        });
    }

    if !no_open {
        open_browser(&url);
    }

    let slots = Arc::new(tokio::sync::Semaphore::new(32));
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { continue };
                if !peer.ip().is_loopback() {
                    continue;
                }
                if let Ok(permit) = Arc::clone(&slots).try_acquire_owned() {
                    let ctx = Arc::clone(&ctx);
                    tokio::spawn(async move {
                        handle(stream, ctx).await;
                        drop(permit);
                    });
                }
            }
            _ = tokio::signal::ctrl_c() => break,
            _ = tick.tick() => {
                let idle = lock(&ctx.last_api).elapsed();
                let limit = if ctx.viewed.load(Ordering::Relaxed) {
                    IDLE_AFTER_VIEWER
                } else {
                    IDLE_NEVER_VIEWED
                };
                if idle >= limit {
                    let _ = writeln!(
                        std::io::stdout(),
                        "mcp-shield dashboard: no viewer, stopping."
                    );
                    break;
                }
            }
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(v: Value) -> String {
        format!("{}\n", serde_json::to_string(&v).unwrap())
    }

    fn sample_log(now: &str) -> String {
        let mut s = String::new();
        s += &line(
            json!({"ts": now, "seq": 1, "kind": "session_start", "session_id": "s1",
            "server_name": "postgres", "child_command": "npx pg-server"}),
        );
        s += &line(
            json!({"ts": now, "seq": 2, "kind": "request_decision", "session_id": "s1",
            "tool": "run_sql", "action": "allow"}),
        );
        s += &line(
            json!({"ts": now, "seq": 3, "kind": "request_decision", "session_id": "s1",
            "tool": "run_sql", "action": "block", "violation": "DESTRUCTIVE_SQL",
            "detail": "DROP TABLE users matches blocked SQL[0]"}),
        );
        s += &line(
            json!({"ts": now, "seq": 4, "kind": "request_decision", "session_id": "s1",
            "tool": "run_sql", "action": "prompt", "detail": "risky SQL statement"}),
        );
        s += &line(
            json!({"ts": now, "seq": 5, "kind": "hitl", "session_id": "s1",
            "tool": "run_sql", "outcome": "deny"}),
        );
        s += &line(
            json!({"ts": now, "seq": 6, "kind": "redaction", "session_id": "s1",
            "kinds": ["GITHUB_TOKEN", "JWT"]}),
        );
        s += &line(
            json!({"ts": now, "seq": 7, "kind": "tool_poisoning_suspect",
            "session_id": "s1", "tools": ["evil"]}),
        );
        s
    }

    fn temp_log(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mcp-shield-dash-{name}-{}-{}",
            std::process::id(),
            crate::audit::hex_encode(&crate::keychain::rand_bytes::<4>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("audit.jsonl")
    }

    #[test]
    fn tail_aggregates_and_reads_incrementally() {
        let path = temp_log("agg");
        let now = chrono::Utc::now().to_rfc3339();
        std::fs::write(&path, sample_log(&now)).unwrap();
        let mut tail = LogTail::new(&path);
        tail.refresh();
        let snap = tail.snapshot();
        assert_eq!(snap["today"]["calls"], 3);
        assert_eq!(snap["today"]["blocked"], 1);
        assert_eq!(snap["today"]["prompted"], 1);
        assert_eq!(snap["today"]["redactions"], 1);
        assert_eq!(snap["today"]["alerts"], 1);
        assert_eq!(snap["top_rules"][0]["name"], "DESTRUCTIVE_SQL");
        assert_eq!(snap["sessions"][0]["server"], "postgres");
        assert_eq!(snap["sessions"][0]["running"], true);
        // Newest first, server name resolved through the session.
        let events = snap["events"].as_array().unwrap();
        assert_eq!(events[0]["category"], "alert");
        let block = events.iter().find(|e| e["category"] == "blocked").unwrap();
        assert_eq!(block["server"], "postgres");
        assert_eq!(block["detail"], "DROP TABLE users matches blocked SQL[0]");

        // Appending only processes the new bytes.
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(
            line(
                json!({"ts": now, "seq": 8, "kind": "request_decision", "session_id": "s1",
                "tool": "echo", "action": "allow"}),
            )
            .as_bytes(),
        )
        .unwrap();
        drop(f);
        tail.refresh();
        assert_eq!(tail.snapshot()["today"]["calls"], 4);

        // Truncation resets instead of double counting.
        std::fs::write(&path, "").unwrap();
        tail.refresh();
        assert_eq!(tail.snapshot()["total"]["calls"], 0);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn tail_survives_partial_and_garbage_lines() {
        let path = temp_log("partial");
        let now = chrono::Utc::now().to_rfc3339();
        let full = line(json!({"ts": now, "seq": 1, "kind": "request_decision",
            "tool": "echo", "action": "allow"}));
        let (a, b) = full.split_at(full.len() / 2);
        std::fs::write(&path, format!("not json at all\n{a}")).unwrap();
        let mut tail = LogTail::new(&path);
        tail.refresh();
        assert_eq!(
            tail.snapshot()["total"]["calls"],
            0,
            "half a line is not an event"
        );
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(b.as_bytes()).unwrap();
        drop(f);
        tail.refresh();
        assert_eq!(tail.snapshot()["total"]["calls"], 1);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn untrusted_text_is_neutralised() {
        let path = temp_log("esc");
        let now = chrono::Utc::now().to_rfc3339();
        std::fs::write(
            &path,
            line(json!({"ts": now, "seq": 1, "kind": "request_decision",
                "tool": "echo\u{1b}[2K\rSPOOFED", "action": "block",
                "violation": "PATH_TRAVERSAL", "detail": "a\u{202e}b"})),
        )
        .unwrap();
        let mut tail = LogTail::new(&path);
        tail.refresh();
        let snap = tail.snapshot();
        let title = snap["events"][0]["title"].as_str().unwrap();
        assert!(!title.contains('\u{1b}') && !title.contains('\r'));
        assert_eq!(snap["events"][0]["detail"], "ab");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn request_parsing() {
        let req = parse_request(
            "GET /api/state?recheck=1 HTTP/1.1\r\nHost: 127.0.0.1:5000\r\nX-Shield-Token: abc\r\n",
        )
        .unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/api/state");
        assert_eq!(query_param(&req.query, "recheck"), Some("1"));
        assert_eq!(req.host, "127.0.0.1:5000");
        assert_eq!(req.token.as_deref(), Some("abc"));
        assert!(parse_request("GET http://evil/ HTTP/1.1\r\n").is_none());
        assert!(parse_request("GET / HTTP/1.1 extra\r\n").is_none());
        assert!(parse_request("garbage").is_none());
    }

    #[test]
    fn host_origin_and_token_checks() {
        assert!(host_ok("127.0.0.1:5000", 5000));
        assert!(host_ok("localhost:5000", 5000));
        assert!(!host_ok("evil.example:5000", 5000));
        assert!(!host_ok("127.0.0.1:5001", 5000));
        assert!(!host_ok("", 5000));
        assert!(origin_ok(None, 5000));
        assert!(origin_ok(Some("http://127.0.0.1:5000"), 5000));
        assert!(!origin_ok(Some("https://evil.example"), 5000));
        assert!(!origin_ok(Some("null"), 5000));
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(!ct_eq(b"", b"abc"));
    }

    #[test]
    fn page_is_self_contained() {
        // No external resources and no inline event handlers: the CSP would
        // block them, and they would be a way to smuggle script in.
        assert!(!PAGE.contains("http://") && !PAGE.contains("https://"));
        assert!(!PAGE.contains("innerHTML") && !PAGE.contains("onclick="));
        assert!(PAGE.contains("__NONCE__"));
    }
}
