//! Append-only, tamper-evident JSONL audit log with a SHA-256 hash chain.
//!
//! Every event links `event_hash = SHA256(prev_hash || canonical_json)` so any
//! modification, deletion, or reordering of log entries is detectable offline.
//! Compatible with OpenTelemetry-style structured log ingestion (Splunk,
//! Datadog, etc. via file/OTel collectors).

use std::fs::{File, OpenOptions};
use std::io::{BufRead, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{SecondsFormat, Utc};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::util::audit_path;

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex_encode(&hasher.finalize())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Append-only hash-chained audit logger.
///
/// Multi-process safety: every append is serialized with an atomic lock
/// directory (mkdir is atomic on all supported platforms) and the chain head
/// is re-read from the file tail whenever another writer has appended since
/// this logger's last event, so any number of concurrent shim processes can
/// share one audit log without forking the chain.
pub struct AuditLogger {
    path: PathBuf,
    prev_hash: String,
    seq: u64,
    hmac_key: Option<[u8; 32]>,
    /// Length of the log right after this logger's last append. While the
    /// file is still that long, `prev_hash`/`seq` are its tail and need no
    /// re-read. `None` until the first append.
    synced_len: Option<u64>,
}

fn hmac_hex(key: &[u8; 32], data: &str) -> String {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<sha2::Sha256>;
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data.as_bytes());
    hex_encode(&mac.finalize().into_bytes())
}

/// Load the audit HMAC key. Logging works without it, but events are then
/// only hash-chained (a full rewrite from genesis stays undetectable), so
/// `verify` reports the log as UNKEYED. Never panics.
pub fn audit_hmac_key() -> Option<[u8; 32]> {
    if cfg!(test) {
        // Unit tests use a fixed key rather than the machine's secret store.
        return Some([0x5a; 32]);
    }
    static KEY: std::sync::OnceLock<Option<[u8; 32]>> = std::sync::OnceLock::new();
    *KEY.get_or_init(|| {
        let store = crate::keychain::open_store().ok()?;
        crate::keychain::stored_random_key(store.as_ref(), "__audit_hmac_key__")
    })
}

impl AuditLogger {
    /// Open (or create) the audit log, resuming the hash chain from the last entry.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            crate::util::ensure_private_dir(parent)?;
        }
        let (prev_hash, seq) = read_tail(path)?.unwrap_or_else(|| (GENESIS.to_string(), 0));
        // Touch the file so the append handle exists.
        OpenOptions::new().create(true).append(true).open(path)?;
        crate::util::set_private_file(path);
        Ok(AuditLogger {
            path: path.to_path_buf(),
            prev_hash,
            seq,
            hmac_key: audit_hmac_key(),
            synced_len: None,
        })
    }

    /// Open the default audit log (`$MCP_SHIELD_HOME/audit.jsonl`).
    pub fn open_default() -> Result<Self> {
        Self::open(&audit_path())
    }

    /// Append an event to the log. `fields` are merged into the event object.
    pub fn log(&mut self, kind: &str, fields: Map<String, Value>) -> Result<()> {
        let _guard = LockGuard::acquire(&self.path)?;
        let mut file = OpenOptions::new().append(true).open(&self.path)?;
        // Re-sync the chain head when another process appended since our last
        // event (the file is no longer the length we left it at). Skipping the
        // read otherwise matters: opening a just-modified file for reading is
        // what on-access antivirus scanning makes slow (milliseconds per
        // event on Windows), and this runs on every governed call.
        if self.synced_len != Some(file.metadata()?.len()) {
            if let Some((hash, seq)) = read_tail(&self.path)? {
                self.prev_hash = hash;
                self.seq = seq;
            }
        }
        self.seq += 1;
        let mut obj = Map::new();
        obj.insert(
            "ts".to_string(),
            Value::String(Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)),
        );
        obj.insert("seq".to_string(), Value::from(self.seq));
        obj.insert(
            "prev_hash".to_string(),
            Value::String(self.prev_hash.clone()),
        );
        obj.insert("kind".to_string(), Value::String(kind.to_string()));
        for (k, v) in fields {
            obj.insert(k, v);
        }
        // Canonical JSON: serde_json::Map is a BTreeMap (sorted keys) by default.
        let payload = serde_json::to_string(&obj)?;
        let hash = sha256_hex(&format!("{}:{payload}", self.prev_hash));
        obj.insert("event_hash".to_string(), Value::String(hash.clone()));
        if let Some(key) = &self.hmac_key {
            obj.insert("event_mac".to_string(), Value::String(hmac_hex(key, &hash)));
        }
        let line = serde_json::to_string(&obj)?;
        // Until the write is known to be complete, the next event re-reads.
        self.synced_len = None;
        writeln!(file, "{line}")?;
        file.flush()?;
        self.prev_hash = hash;
        self.synced_len = file.metadata().ok().map(|m| m.len());
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Read the last well-formed event's `(event_hash, seq)` by walking backwards
/// from the end of the file.
fn read_tail(path: &Path) -> Result<Option<(String, u64)>> {
    Ok(read_tail_opt(path))
}

fn read_tail_opt(path: &Path) -> Option<(String, u64)> {
    if !path.exists() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let file_len = file.metadata().ok()?.len();
    if file_len == 0 {
        return None;
    }
    const CHUNK: u64 = 4096;
    let mut cursor = file_len;
    let mut tail: Vec<u8> = Vec::new();
    loop {
        let take = CHUNK.min(cursor);
        cursor -= take;
        file.seek(std::io::SeekFrom::Start(cursor)).ok()?;
        let mut buf = vec![0u8; take as usize];
        file.read_exact(&mut buf).ok()?;
        tail.splice(0..0, buf);
        if tail.contains(&b'\n') || cursor == 0 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&tail);
    let last_line = text.lines().rev().find(|l| !l.trim().is_empty())?;
    let v: Value = serde_json::from_str(last_line.trim()).ok()?;
    let hash = v.get("event_hash").and_then(Value::as_str)?.to_string();
    let seq = v.get("seq").and_then(Value::as_u64).unwrap_or(0);
    Some((hash, seq))
}

/// Poor-man's advisory lock: atomic directory creation. Stale locks (crashed
/// holder) are stolen after two minutes.
struct LockGuard {
    dir: PathBuf,
}

impl LockGuard {
    fn acquire(path: &Path) -> Result<Self> {
        let dir = path.with_extension("lock");
        let start = std::time::Instant::now();
        loop {
            match std::fs::create_dir(&dir) {
                Ok(()) => return Ok(LockGuard { dir }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let stale = std::fs::metadata(&dir)
                        .and_then(|m| m.modified())
                        .map(|t| t.elapsed().unwrap_or_default() > Duration::from_secs(120))
                        .unwrap_or(false);
                    if stale {
                        let _ = std::fs::remove_dir(&dir);
                        continue;
                    }
                    if start.elapsed() > Duration::from_secs(10) {
                        anyhow::bail!("timed out acquiring audit log lock {}", dir.display());
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => return Err(e).with_context(|| format!("cannot lock {}", dir.display())),
            }
        }
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Result of an offline chain-integrity verification pass.
#[derive(Debug, Clone)]
pub struct ChainReport {
    pub events: u64,
    pub valid: bool,
    pub broken_at_seq: Option<u64>,
    pub macs_present: u64,
    pub macs_invalid: u64,
    pub decisions: u64,
    pub blocked: u64,
    pub redacted: u64,
    pub hitl_prompts: u64,
    pub max_latency_us: u64,
    pub p99_latency_us: f64,
}

/// Recompute the full SHA-256 hash chain of an audit log, checking MACs with
/// the key held in this machine's secret store.
pub fn verify_chain(path: &Path) -> Result<ChainReport> {
    verify_chain_with_key(path, audit_hmac_key())
}

/// As `verify_chain`, with the MAC key supplied by the caller (`None` checks
/// the hash chain only).
pub fn verify_chain_with_key(path: &Path, hmac_key: Option<[u8; 32]>) -> Result<ChainReport> {
    let f =
        File::open(path).with_context(|| format!("cannot open audit log {}", path.display()))?;
    let reader = std::io::BufReader::new(f);
    let mut prev = GENESIS.to_string();
    let mut seq: u64 = 0;
    let mut events: u64 = 0;
    let mut broken: Option<u64> = None;
    let mut decisions = 0u64;
    let mut blocked = 0u64;
    let mut redacted = 0u64;
    let mut hitl = 0u64;
    let mut latencies: Vec<u64> = Vec::new();
    let mut macs_present = 0u64;
    let mut macs_invalid = 0u64;
    // Upgrades: events written before HMAC keying existed form a legacy
    // prefix. MACs are enforced from the first MACed event onward; a rewrite
    // of history is still caught because the hash chain covers the prefix.
    let mut seen_mac = false;

    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut v: Map<String, Value> = match serde_json::from_str(trimmed) {
            Ok(Value::Object(m)) => m,
            _ => {
                broken.get_or_insert(seq + 1);
                continue;
            }
        };
        let stored_hash = v
            .get("event_hash")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let stored_prev = v
            .get("prev_hash")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        seq = v.get("seq").and_then(Value::as_u64).unwrap_or(seq + 1);
        let stored_mac = v
            .get("event_mac")
            .and_then(Value::as_str)
            .map(|s| s.to_string());
        v.remove("event_hash");
        v.remove("event_mac");
        let payload = serde_json::to_string(&v)?;
        let expected = sha256_hex(&format!("{prev}:{payload}"));
        let hash_ok = stored_hash == expected && stored_prev == prev;
        if let Some(key) = &hmac_key {
            match &stored_mac {
                Some(mac) => {
                    seen_mac = true;
                    macs_present += 1;
                    if mac != &hmac_hex(key, &expected) {
                        macs_invalid += 1;
                        if broken.is_none() {
                            broken = Some(seq);
                        }
                    }
                }
                None if seen_mac
                    // An event AFTER keying began with no MAC: either an
                    // editor's rewrite or log truncation — treat as broken.
                    && broken.is_none() =>
                {
                    broken = Some(seq);
                }
                None => {
                    // Legacy prefix (written before HMAC keying): the hash
                    // chain still covers it.
                }
            }
        }
        if !hash_ok && broken.is_none() {
            broken = Some(seq);
        }
        // Gather stats from well-formed events.
        if let Some(kind) = v.get("kind").and_then(Value::as_str) {
            match kind {
                "request_decision" => {
                    decisions += 1;
                    if v.get("action").and_then(Value::as_str) == Some("block") {
                        blocked += 1;
                    }
                    if let Some(lat) = v.get("latency_us").and_then(Value::as_u64) {
                        latencies.push(lat);
                    }
                }
                "redaction" => redacted += 1,
                "hitl" => hitl += 1,
                _ => {}
            }
        }
        events += 1;
        prev = stored_hash;
    }

    latencies.sort_unstable();
    let max_latency_us = latencies.last().copied().unwrap_or(0);
    let p99_latency_us = if latencies.is_empty() {
        0.0
    } else {
        let idx = ((latencies.len() as f64) * 0.99).ceil() as usize;
        latencies[idx.saturating_sub(1).min(latencies.len() - 1)] as f64
    };

    Ok(ChainReport {
        events,
        valid: broken.is_none(),
        broken_at_seq: broken,
        macs_present,
        macs_invalid,
        decisions,
        blocked,
        redacted,
        hitl_prompts: hitl,
        max_latency_us,
        p99_latency_us,
    })
}

/// `mcp-shield log` - human-readable digest of audit activity: what the shim
/// decided, what it blocked, what it redacted. Answers "what did my agent do
/// today?" without reading JSONL by hand.
#[allow(clippy::regex_creation_in_loops)] // OnceLock-guarded lazy init, not per-iteration work
pub fn print_log(verbose: bool) -> Result<i32> {
    let path = audit_path();
    if !path.exists() {
        println!(
            "no audit log yet at {} — events appear once wrapped servers run.",
            path.display()
        );
        return Ok(0);
    }
    let f = File::open(&path)?;
    let reader = std::io::BufReader::new(f);
    let today = Utc::now().format("%Y-%m-%d").to_string();
    let mut shown = 0usize;
    let mut today_decisions = 0usize;
    let mut today_blocked = 0usize;
    let mut today_redactions = 0usize;

    println!("mcp-shield activity ({})\n", path.display());
    for line in reader.lines() {
        let line = line?;
        let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        let ts = v.get("ts").and_then(Value::as_str).unwrap_or("");
        let is_today = ts.starts_with(&today);
        match v.get("kind").and_then(Value::as_str) {
            Some("request_decision") => {
                if is_today {
                    today_decisions += 1;
                }
                let action = v.get("action").and_then(Value::as_str).unwrap_or("?");
                let interesting = action != "allow" || verbose;
                if !interesting {
                    continue;
                }
                let tool = v.get("tool").and_then(Value::as_str).unwrap_or("?");
                let violation = v.get("violation").and_then(Value::as_str);
                let detail = v.get("detail").and_then(Value::as_str).unwrap_or("");
                // Rule labels carry an internal "[n]" suffix - hide it here.
                static RULE_SUFFIX: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
                let detail = RULE_SUFFIX
                    .get_or_init(|| regex::Regex::new(r" \[\d+\]$").expect("static regex"))
                    .replace(detail, "")
                    .into_owned();
                let mark = match action {
                    "block" => {
                        if is_today {
                            today_blocked += 1;
                        }
                        "BLOCKED"
                    }
                    "prompt" => "PROMPTED",
                    _ => "allowed",
                };
                let rule = violation.map(|x| format!(" [{x}]")).unwrap_or_default();
                println!(
                    "{}{} {}{}{}",
                    if is_today { "" } else { "(earlier) " },
                    mark,
                    tool,
                    rule,
                    if detail.is_empty() {
                        String::new()
                    } else {
                        format!(" — {detail}")
                    }
                );
                shown += 1;
            }
            Some("redaction") => {
                if is_today {
                    today_redactions += 1;
                }
                let kinds: Vec<String> = v
                    .get("kinds")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                println!(
                    "{}secret redacted from child output: {}",
                    if is_today { "" } else { "(earlier) " },
                    kinds.join(", ")
                );
                shown += 1;
            }
            Some("hitl") if verbose => {
                let tool = v.get("tool").and_then(Value::as_str).unwrap_or("?");
                let outcome = v.get("outcome").and_then(Value::as_str).unwrap_or("?");
                println!("HITL {tool}: {outcome}");
                shown += 1;
            }
            _ => {}
        }
    }
    println!();
    println!(
        "today: {today_decisions} decision(s), {today_blocked} blocked, {today_redactions} redaction(s); {shown} line(s) shown{}",
        if verbose { "" } else { " (use --verbose for allowed calls)" }
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn temp_log(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "mcp-shield-audit-test-{name}-{}",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn chain_is_valid_and_tamper_evident() {
        let path = temp_log("chain");
        {
            let mut log = AuditLogger::open(&path).unwrap();
            let mut f = Map::new();
            f.insert("detail".to_string(), Value::String("a".to_string()));
            log.log("session_start", f.clone()).unwrap();
            log.log("request_decision", {
                let mut m = Map::new();
                m.insert("action".to_string(), Value::String("block".to_string()));
                m.insert("latency_us".to_string(), Value::from(42u64));
                m
            })
            .unwrap();
            log.log("session_end", f).unwrap();
        }
        let report = verify_chain(&path).unwrap();
        assert!(report.valid);
        assert_eq!(report.events, 3);
        assert_eq!(report.decisions, 1);
        assert_eq!(report.blocked, 1);

        // Append a forged line -> chain must break.
        {
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            writeln!(f, "{{\"seq\":4,\"prev_hash\":\"{GENESIS}\",\"event_hash\":\"{GENESIS}\",\"kind\":\"forged\"}}").unwrap();
        }
        let report = verify_chain(&path).unwrap();
        assert!(!report.valid);

        // Mutate an existing line -> chain must break.
        let mut contents = String::new();
        File::open(&path)
            .unwrap()
            .read_to_string(&mut contents)
            .unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        let mut f = File::create(&path).unwrap();
        for (i, line) in lines.iter().enumerate() {
            if i == 1 {
                writeln!(f, "{}", line.replace("\"a\"", "\"tampered\"")).unwrap();
            } else {
                writeln!(f, "{line}").unwrap();
            }
        }
        drop(f);
        let report = verify_chain(&path).unwrap();
        assert!(!report.valid);

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn logger_resumes_chain_across_reopen() {
        let path = temp_log("resume");
        {
            let mut log = AuditLogger::open(&path).unwrap();
            log.log("session_start", Map::new()).unwrap();
        }
        {
            let mut log = AuditLogger::open(&path).unwrap();
            log.log("session_end", Map::new()).unwrap();
        }
        let report = verify_chain(&path).unwrap();
        assert!(report.valid);
        assert_eq!(report.events, 2);
        std::fs::remove_file(&path).ok();
    }

    /// Several shim processes append to one log. A writer skips re-reading the
    /// tail only while nobody else has appended, so the chain must stay whole
    /// whichever way the appends interleave.
    #[test]
    fn interleaved_writers_share_one_chain() {
        let path = temp_log("interleave");
        let mut a = AuditLogger::open(&path).unwrap();
        let mut b = AuditLogger::open(&path).unwrap();
        for _ in 0..5 {
            a.log("request_decision", Map::new()).unwrap();
            a.log("request_decision", Map::new()).unwrap();
            b.log("heartbeat", Map::new()).unwrap();
            b.log("heartbeat", Map::new()).unwrap();
            a.log("request_decision", Map::new()).unwrap();
        }
        let report = verify_chain(&path).unwrap();
        assert!(report.valid, "broken at {:?}", report.broken_at_seq);
        assert_eq!(report.events, 25);
        assert_eq!(report.macs_present, 25);
        assert_eq!(report.macs_invalid, 0);

        let mut contents = String::new();
        File::open(&path)
            .unwrap()
            .read_to_string(&mut contents)
            .unwrap();
        let seqs: Vec<u64> = contents
            .lines()
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["seq"]
                    .as_u64()
                    .unwrap()
            })
            .collect();
        assert_eq!(seqs, (1..=25).collect::<Vec<u64>>());

        // A log cut short behind a writer's back is not silently continued
        // from memory as if nothing happened.
        let keep: String = contents
            .lines()
            .take(10)
            .map(|l| format!("{l}\n"))
            .collect();
        std::fs::write(&path, keep).unwrap();
        a.log("request_decision", Map::new()).unwrap();
        let report = verify_chain(&path).unwrap();
        assert!(report.valid, "broken at {:?}", report.broken_at_seq);
        assert_eq!(report.events, 11);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn hex_roundtrip() {
        let data = [0xde, 0xad, 0xbe, 0xef, 0x00, 0xff];
        assert_eq!(hex_decode(&hex_encode(&data)).unwrap(), data);
        assert!(hex_decode("xyz").is_none());
    }
}
