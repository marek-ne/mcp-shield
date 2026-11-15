//! Human-in-the-Loop approval: native OS confirmation dialogs for risky
//! (non-destructive) tool calls.
//!
//! - Windows: a small WPF window (see `hitl_dialog.ps1`) that shows the server,
//!   the tool, the rule that fired and the arguments. The request arrives over
//!   **stdin** as JSON and is only assigned to text properties; it is never
//!   embedded in the script text.
//! - macOS: `osascript` modal dialog (defaults to Deny, gives up at the
//!   timeout); the message is passed as an *argument* (`argv`), never
//!   interpolated into the script.
//! - Linux: `zenity --question` (exit code = decision; message is a data arg,
//!   markup-escaped).
//! - Headless/CI: `MCP_SHIELD_HITL=auto-deny` always honored;
//!   `auto-allow` is honored ONLY when the signed policy explicitly allows it.
//!
//! The approval surface is deliberately a separate OS window rather than
//! anything reachable over a local port: the agent being governed must not be
//! able to answer its own approval request.
//!
//! Fail-closed: any dialog error, timeout, or missing helper defaults to Deny.

use std::time::Duration;

use serde_json::Value;

use crate::util::display_safe;

/// Outcome of a HITL prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitlOutcome {
    Allow,
    Deny,
}

/// What the human is asked to approve.
#[derive(Debug, Clone, Copy)]
pub struct Approval<'a> {
    /// Logical MCP server name (from the wrapped config).
    pub server: &'a str,
    pub tool: &'a str,
    /// The policy rule that asked for approval.
    pub reason: &'a str,
    pub args: &'a Value,
}

/// Read the HITL mode from the environment.
pub fn hitl_mode() -> String {
    std::env::var("MCP_SHIELD_HITL")
        .unwrap_or_else(|_| "interactive".to_string())
        .to_ascii_lowercase()
}

/// Ask the user to approve a risky tool call.
///
/// `allow_auto_allow` comes from the signed policy: `MCP_SHIELD_HITL=auto-allow`
/// is ignored unless the policy explicitly permits it — an env var must not be
/// a kill switch for human approval. `auto-deny` is always honored.
pub async fn ask(req: &Approval<'_>, timeout: Duration, allow_auto_allow: bool) -> HitlOutcome {
    match hitl_mode().as_str() {
        "auto-allow" | "allow" | "always-allow" if allow_auto_allow => {
            return HitlOutcome::Allow;
        }
        "auto-deny" | "deny" | "always-deny" => return HitlOutcome::Deny,
        _ => {}
    }
    interactive_ask(req, timeout).await
}

/// Arguments as indented JSON, neutralised for display and capped.
///
/// Tool arguments are chosen by the agent: control characters, terminal
/// escapes and bidirectional overrides are removed so the text shown is the
/// text that will run.
fn args_for_display(args: &Value, max_chars: usize) -> String {
    let pretty = match args {
        Value::Null => "(no arguments)".to_string(),
        v => serde_json::to_string_pretty(v).unwrap_or_default(),
    };
    display_safe(&pretty, max_chars, true)
}

/// JSON handed to the Windows dialog on stdin.
#[cfg(any(target_os = "windows", test))]
fn dialog_payload(req: &Approval<'_>, timeout: Duration) -> String {
    serde_json::json!({
        "server": display_safe(req.server, 120, false),
        "tool": display_safe(req.tool, 160, false),
        "reason": display_safe(req.reason, 400, false),
        "args": args_for_display(req.args, 2000),
        "timeout_secs": timeout.as_secs(),
    })
    .to_string()
}

/// Plain-text layout for the simpler macOS / Linux dialogs. The rule comes
/// first: even when the arguments are cut short, the human sees WHICH rule
/// fired.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn plain_message(req: &Approval<'_>) -> String {
    format!(
        "An AI agent wants to run an action that your policy marks as risky.\n\n\
         Server: {}\nTool: {}\nWhy: {}\n\nArguments:\n{}\n\n\
         Allowing lets this one call through. It does not change the policy.",
        display_safe(req.server, 120, false),
        display_safe(req.tool, 160, false),
        display_safe(req.reason, 300, false),
        args_for_display(req.args, 600),
    )
}

#[cfg(target_os = "windows")]
const DIALOG_SCRIPT: &str = include_str!("hitl_dialog.ps1");

async fn interactive_ask(req: &Approval<'_>, timeout: Duration) -> HitlOutcome {
    #[cfg(target_os = "macos")]
    let cmd_result = run_dialog(
        "osascript",
        &[
            "-e".to_string(),
            format!(
                "on run argv\nset m to item 1 of argv\ndisplay dialog m buttons {{\"Deny\", \"Allow\"}} default button \"Deny\" cancel button \"Deny\" with icon caution giving up after {}\nend run",
                timeout.as_secs()
            ),
            "--".to_string(),
            plain_message(req),
        ],
        None,
        timeout,
        |out, _status| out.contains("button returned:Allow") || out.contains("Allow"),
    )
    .await;

    // The window counts down and denies by itself; the wait here is a
    // backstop with room for PowerShell's start-up time.
    #[cfg(target_os = "windows")]
    let cmd_result = run_dialog(
        "powershell.exe",
        &[
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-STA".to_string(),
            "-Command".to_string(),
            DIALOG_SCRIPT.to_string(),
        ],
        Some(&dialog_payload(req, timeout)),
        timeout + Duration::from_secs(10),
        |out, _status| out.trim() == "ALLOW",
    )
    .await;

    #[cfg(target_os = "linux")]
    let cmd_result = run_dialog(
        "zenity",
        &[
            "--question".to_string(),
            "--title=mcp-shield approval".to_string(),
            // zenity renders Pango markup: escape so `<` or `&` in tool
            // arguments cannot restyle or break the dialog text.
            format!("--text={}", crate::report::html_escape(&plain_message(req))),
            "--ok-label=Allow".to_string(),
            "--cancel-label=Deny".to_string(),
        ],
        None,
        timeout,
        // zenity signals approval by EXIT CODE 0 and prints nothing.
        |_out, status| status.success(),
    )
    .await;

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    let cmd_result = {
        let _ = (req, timeout);
        eprintln!(
            "[mcp-shield] HITL: no native dialog support on this platform; denying (fail-closed)"
        );
        HitlOutcome::Deny
    };

    cmd_result
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
async fn run_dialog(
    program: &str,
    args: &[String],
    stdin_data: Option<&str>,
    timeout: Duration,
    is_allow: impl Fn(&str, &std::process::ExitStatus) -> bool,
) -> HitlOutcome {
    let mut command = tokio::process::Command::new(program);
    command
        .args(args)
        .stdin(if stdin_data.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    // The shim usually has no console of its own; without this flag Windows
    // would flash an empty console window next to the dialog.
    #[cfg(target_os = "windows")]
    command.creation_flags(crate::util::CREATE_NO_WINDOW);
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "[mcp-shield] HITL: cannot spawn '{program}' ({e}); denying (fail-closed). \
                 Set MCP_SHIELD_HITL=auto-allow|auto-deny for headless operation."
            );
            return HitlOutcome::Deny;
        }
    };
    // The dialog text is untrusted tool output: it travels as DATA (stdin or
    // argv), never interpolated into the dialog program itself.
    if let Some(data) = stdin_data {
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(data.as_bytes()).await;
            let _ = stdin.flush().await;
        }
    }
    // Read stdout on a separate task so a chatty child can never deadlock the wait.
    let stdout_pipe = child.stdout.take();
    let read_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            use tokio::io::AsyncReadExt;
            let _ = pipe.read_to_end(&mut buf).await;
        }
        buf
    });
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            let output = read_task.await.unwrap_or_default();
            let stdout = String::from_utf8_lossy(&output);
            if is_allow(&stdout, &status) {
                HitlOutcome::Allow
            } else {
                HitlOutcome::Deny
            }
        }
        Ok(Err(e)) => {
            read_task.abort();
            eprintln!("[mcp-shield] HITL dialog error: {e}; denying (fail-closed)");
            HitlOutcome::Deny
        }
        Err(_) => {
            // Timeout: kill the dialog and deny.
            let _ = child.kill().await;
            read_task.abort();
            eprintln!(
                "[mcp-shield] HITL dialog timed out after {}s; denying",
                timeout.as_secs()
            );
            HitlOutcome::Deny
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn req<'a>(args: &'a Value) -> Approval<'a> {
        Approval {
            server: "filesystem",
            tool: "write_file",
            reason: "risky tool 'write_file'",
            args,
        }
    }

    #[tokio::test]
    async fn auto_modes() {
        let args = json!({});
        std::env::set_var("MCP_SHIELD_HITL", "auto-allow");
        // Without policy consent, auto-allow must NOT grant approval.
        assert_eq!(
            ask(&req(&args), Duration::from_secs(1), false).await,
            HitlOutcome::Deny
        );
        // With policy consent it may.
        assert_eq!(
            ask(&req(&args), Duration::from_secs(1), true).await,
            HitlOutcome::Allow
        );
        // auto-deny is always honored.
        std::env::set_var("MCP_SHIELD_HITL", "auto-deny");
        assert_eq!(
            ask(&req(&args), Duration::from_secs(1), true).await,
            HitlOutcome::Deny
        );
        std::env::remove_var("MCP_SHIELD_HITL");
    }

    #[test]
    fn long_args_are_capped() {
        let args = json!({ "content": "x".repeat(5000) });
        let shown = args_for_display(&args, 2000);
        assert!(shown.chars().count() <= 2001);
        assert!(shown.ends_with('…'));
        assert_eq!(args_for_display(&Value::Null, 2000), "(no arguments)");
    }

    #[test]
    fn payload_is_structured_and_neutralised() {
        // A tool name that tries to draw a fake second line, and an argument
        // that hides its real text behind a right-to-left override.
        let args = json!({ "path": "/tmp/a\u{202e}txt.exe", "n": 1 });
        let r = Approval {
            server: "files",
            tool: "write_file\r\nWhy: harmless",
            reason: "risky tool 'write_file'",
            args: &args,
        };
        let payload: Value = serde_json::from_str(&dialog_payload(&r, Duration::from_secs(30)))
            .expect("payload is valid JSON");
        assert_eq!(payload["server"], "files");
        assert_eq!(payload["timeout_secs"], 30);
        let tool = payload["tool"].as_str().unwrap();
        assert!(!tool.contains('\n') && !tool.contains('\r'));
        let shown = payload["args"].as_str().unwrap();
        assert!(!shown.contains('\u{202e}'));
        assert!(shown.contains('\n'), "arguments keep their indentation");
        assert!(shown.contains("\"n\": 1"));

        let text = plain_message(&r);
        assert!(text.contains("Server: files"));
        assert_eq!(
            text.matches("Why: ").count(),
            2,
            "spoofed line stays on the Tool line"
        );
        assert!(text.contains("Tool: write_file  Why: harmless"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn dialog_script_is_safe_to_pass_as_one_argument() {
        assert!(!DIALOG_SCRIPT.contains('"'));
        assert!(DIALOG_SCRIPT.contains("IsDefault='True' IsCancel='True'"));
        assert!(DIALOG_SCRIPT.len() < 16_000);
    }

    /// Opens the real window for three seconds and lets it count down.
    /// Run by hand: `cargo test --release -- --ignored real_dialog`.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    #[ignore = "opens a window on the desktop"]
    async fn real_dialog_times_out_to_deny() {
        let args = json!({ "path": "C:\\Users\\me\\notes.txt", "content": "hello" });
        let started = std::time::Instant::now();
        let out = interactive_ask(&req(&args), Duration::from_secs(3)).await;
        assert_eq!(out, HitlOutcome::Deny);
        // The window's own countdown ended it, not the backstop kill.
        assert!(started.elapsed() < Duration::from_secs(12));
        assert!(started.elapsed() >= Duration::from_secs(2));
    }
}
