//! Desktop notification when a tool call is blocked.
//!
//! Without it a block is invisible: the agent receives an error and the person
//! at the keyboard only notices that the assistant "could not do something".
//! A short notification says what was stopped and why.
//!
//! A notification is a courtesy, never part of enforcement: the block has
//! already happened and been logged by the time this runs, every failure here
//! is silent, and nothing waits for the helper process.
//!
//! - Off when `MCP_SHIELD_NOTIFY` is `off`/`0`/`false`/`no`.
//! - Off in headless mode (`MCP_SHIELD_HITL` set to anything but
//!   interactive), so CI, `verify` and scripted runs never raise one.
//! - At most one every 15 seconds per server session; the next one says how
//!   many blocks were skipped in between, so a looping agent cannot flood the
//!   desktop.

use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::util::display_safe;

const MIN_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Debug, Default)]
struct Limiter {
    last: Option<Instant>,
    skipped: u64,
}

impl Limiter {
    /// `Some(n)` when a notification may be shown now (`n` = blocks skipped
    /// since the previous one); `None` when this one is skipped.
    fn admit(&mut self, now: Instant) -> Option<u64> {
        match self.last {
            Some(prev) if now.duration_since(prev) < MIN_INTERVAL => {
                self.skipped += 1;
                None
            }
            _ => {
                self.last = Some(now);
                Some(std::mem::take(&mut self.skipped))
            }
        }
    }
}

static LIMITER: Mutex<Limiter> = Mutex::new(Limiter {
    last: None,
    skipped: 0,
});

fn enabled() -> bool {
    let off = std::env::var("MCP_SHIELD_NOTIFY")
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "off" | "0" | "false" | "no"
            )
        })
        .unwrap_or(false);
    !off && crate::hitl::hitl_mode() == "interactive"
}

/// Title and body. Server and tool names are chosen by the configuration and
/// the agent, so they are neutralised and capped; the rule code is ours.
fn message(server: &str, tool: &str, violation: &str, skipped: u64) -> (String, String) {
    let tool = match display_safe(tool, 80, false) {
        t if t.is_empty() => "a request".to_string(),
        t => t,
    };
    let mut body = format!(
        "{tool} on {} was stopped by rule {}.",
        display_safe(server, 60, false),
        display_safe(violation, 60, false)
    );
    if skipped > 0 {
        body.push_str(&format!(" {skipped} more blocked since the last notice."));
    }
    ("mcp-shield blocked a tool call".to_string(), body)
}

/// Tell the user a call was blocked. Returns immediately.
pub fn blocked(server: &str, tool: &str, violation: &str) {
    if !enabled() {
        return;
    }
    let skipped = {
        let mut limiter = LIMITER.lock().unwrap_or_else(|e| e.into_inner());
        match limiter.admit(Instant::now()) {
            Some(n) => n,
            None => return,
        }
    };
    let (title, body) = message(server, tool, violation, skipped);
    if let Ok(mut child) = spawn_helper(&title, &body, false) {
        // Reap the helper off the request path.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

#[cfg(target_os = "windows")]
const TOAST_SCRIPT: &str = include_str!("notify_toast.ps1");

#[cfg(target_os = "windows")]
fn spawn_helper(title: &str, body: &str, capture: bool) -> std::io::Result<Child> {
    use std::io::Write;
    use std::os::windows::process::CommandExt;
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", TOAST_SCRIPT])
        .stdin(Stdio::piped())
        .stdout(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::null())
        .creation_flags(crate::util::CREATE_NO_WINDOW)
        .spawn()?;
    // Text travels as data on stdin, never inside the script. It is far
    // smaller than the pipe buffer, so this write cannot block.
    if let Some(mut stdin) = child.stdin.take() {
        let payload = serde_json::json!({ "title": title, "body": body }).to_string();
        let _ = stdin.write_all(payload.as_bytes());
    }
    Ok(child)
}

#[cfg(target_os = "macos")]
fn spawn_helper(title: &str, body: &str, capture: bool) -> std::io::Result<Child> {
    Command::new("osascript")
        .args([
            "-e",
            "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run",
            "--",
            title,
            body,
        ])
        .stdin(Stdio::null())
        .stdout(if capture { Stdio::piped() } else { Stdio::null() })
        .stderr(Stdio::null())
        .spawn()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn spawn_helper(title: &str, body: &str, capture: bool) -> std::io::Result<Child> {
    // Notification bodies may be rendered as markup by the desktop.
    let body = crate::report::html_escape(body);
    Command::new("notify-send")
        .args(["--app-name=mcp-shield", "--", title, body.as_str()])
        .stdin(Stdio::null())
        .stdout(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::null())
        .spawn()
}

#[cfg(not(any(windows, unix)))]
fn spawn_helper(_title: &str, _body: &str, _capture: bool) -> std::io::Result<Child> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "no notification helper on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_spaces_notifications_and_counts_the_skipped() {
        let mut l = Limiter::default();
        let t0 = Instant::now();
        assert_eq!(l.admit(t0), Some(0));
        assert_eq!(l.admit(t0 + Duration::from_secs(1)), None);
        assert_eq!(l.admit(t0 + Duration::from_secs(14)), None);
        assert_eq!(l.admit(t0 + Duration::from_secs(16)), Some(2));
        assert_eq!(l.admit(t0 + Duration::from_secs(40)), Some(0));
    }

    #[test]
    fn message_is_neutralised() {
        let (title, body) = message(
            "files",
            "write_file\nFAKE LINE\u{1b}[0m",
            "PATH_TRAVERSAL",
            0,
        );
        assert_eq!(title, "mcp-shield blocked a tool call");
        assert!(!body.contains('\n') && !body.contains('\u{1b}'));
        assert!(body.contains("on files was stopped by rule PATH_TRAVERSAL."));
        let (_, body) = message("files", "", "MALFORMED", 3);
        assert!(body.starts_with("a request on files"));
        assert!(body.ends_with("3 more blocked since the last notice."));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn toast_script_is_safe_to_pass_as_one_argument() {
        assert!(!TOAST_SCRIPT.contains('"'));
    }

    /// Raises one real notification.
    /// Run by hand: `cargo test --release -- --ignored real_notification`.
    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "raises a desktop notification"]
    fn real_notification_is_accepted_by_windows() {
        let (title, body) = message("filesystem", "delete_file", "DESTRUCTIVE_TOOL", 0);
        let child = spawn_helper(&title, &body, true).expect("powershell starts");
        let out = child.wait_with_output().expect("helper finishes");
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "SHOWN");
    }
}
