//! Self-contained HTML rendering of the workstation audit (`audit --html`).
//!
//! The file is static: no scripts, no external resources, and a
//! Content-Security-Policy that forbids both, so it is safe to open, attach to
//! a ticket or forward. Secret values are never written, not even the short
//! preview the terminal shows: a report is meant to be shared.

use crate::config::{client_label, AuditReport, ServerFinding};
use crate::util::display_safe;

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Config paths, server names and env keys come from files an agent can
/// write, so everything is neutralised and escaped before it reaches HTML.
fn esc(s: &str) -> String {
    html_escape(&display_safe(s, 400, false))
}

/// Status of one server entry: `(machine key, label)`.
pub fn server_status(f: &ServerFinding) -> (&'static str, &'static str) {
    if f.origin.ends_with("-backup") {
        ("exposed", "Plaintext backup")
    } else if !f.secrets.is_empty() {
        if f.shimmed {
            ("exposed", "Secrets remain")
        } else {
            ("exposed", "Exposed")
        }
    } else if f.shimmed {
        ("protected", "Protected")
    } else {
        ("ungoverned", "Ungoverned")
    }
}

const STYLE: &str = r#"
:root{--bg:#f6f7f9;--card:#fff;--ink:#16191d;--muted:#5d6672;--line:#e3e6ea;
--ok:#16794a;--okbg:#e4f5ec;--warn:#8a5a00;--warnbg:#fdf1d6;--bad:#b3261e;--badbg:#fde8e6;--accent:#2f5bea}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:980px;margin:0 auto;padding:28px 20px 48px}
header{display:flex;align-items:center;gap:10px;margin-bottom:20px}
header .logo{color:var(--accent);display:flex}
header .name{font-weight:650;font-size:18px}
header .meta{margin-left:auto;color:var(--muted);font-size:13px;text-align:right}
.grade{display:flex;align-items:center;gap:18px;padding:20px 22px;border-radius:12px;border:1px solid var(--line);background:var(--card)}
.grade .badge{font-weight:700;letter-spacing:.04em;padding:8px 14px;border-radius:999px;font-size:14px;white-space:nowrap}
.grade h1{margin:0;font-size:20px}
.grade p{margin:4px 0 0;color:var(--muted)}
.g-critical .badge{background:var(--badbg);color:var(--bad)}
.g-warn .badge{background:var(--warnbg);color:var(--warn)}
.g-pass .badge{background:var(--okbg);color:var(--ok)}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:14px 0 26px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.tile .n{font-size:26px;font-weight:650}
.tile .l{color:var(--muted);font-size:13px}
h2{font-size:15px;margin:0 0 10px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:10px 14px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);background:#fafbfc}
tr:last-child td{border-bottom:0}
td:first-child{white-space:nowrap}
.chip{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12.5px;font-weight:600;white-space:nowrap}
.s-protected{background:var(--okbg);color:var(--ok)}
.s-ungoverned{background:var(--warnbg);color:var(--warn)}
.s-exposed{background:var(--badbg);color:var(--bad)}
.sub{color:var(--muted);font-size:12.5px}
.path{font:12px ui-monospace,SFMono-Regular,Consolas,monospace;color:var(--muted);word-break:break-all}
ul.f{margin:0;padding-left:16px}
.empty{background:var(--card);border:1px dashed var(--line);border-radius:12px;padding:22px;color:var(--muted)}
.steps{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:6px 22px;margin-top:8px}
code{font:13px ui-monospace,SFMono-Regular,Consolas,monospace;background:#eef1f5;padding:2px 6px;border-radius:5px}
footer{margin-top:26px;color:var(--muted);font-size:12.5px}
@media (max-width:720px){.tiles{grid-template-columns:repeat(2,1fr)}}
@media print{body{background:#fff}.wrap{padding:0}}
"#;

const LOGO: &str = r#"<svg viewBox="0 0 24 24" width="26" height="26" aria-hidden="true"><path fill="currentColor" d="M12 2 20 5v6c0 5-3.4 9.4-8 11-4.6-1.6-8-6-8-11V5l8-3Zm-1.2 13.4 5.3-5.3-1.4-1.4-3.9 3.9-1.8-1.8-1.4 1.4 3.2 3.2Z"/></svg>"#;

/// Render the audit report as one self-contained HTML document.
pub fn audit_html(report: &AuditReport) -> String {
    let (grade_class, headline, advice) = match report.grade.as_str() {
        "CRITICAL" => (
            "g-critical",
            "Plaintext credentials found",
            "API keys or passwords are stored in readable form in AI client configuration files.",
        ),
        "WARN" => (
            "g-warn",
            "Ungoverned MCP servers found",
            "No plaintext credentials, but some servers run without policy enforcement or an audit trail.",
        ),
        _ => (
            "g-pass",
            "No plaintext credentials; every server is governed",
            "All discovered MCP servers start through mcp-shield.",
        ),
    };

    let mut rows = String::new();
    for f in &report.findings {
        let (client, scope) = client_label(&f.origin);
        let (key, label) = server_status(f);
        let mut findings = String::new();
        if f.secrets.is_empty() {
            findings.push_str("<span class=\"sub\">none</span>");
        } else {
            findings.push_str("<ul class=\"f\">");
            for s in &f.secrets {
                findings.push_str(&format!(
                    "<li>{} <span class=\"sub\">({})</span></li>",
                    esc(&s.location),
                    esc(&s.kind)
                ));
            }
            findings.push_str("</ul>");
        }
        rows.push_str(&format!(
            "<tr><td>{}<div class=\"sub\">{}</div></td><td>{}</td>\
             <td><span class=\"chip s-{key}\">{label}</span></td><td>{findings}</td>\
             <td class=\"path\">{}</td></tr>\n",
            esc(&client),
            esc(scope),
            esc(&f.server),
            esc(&f.config_path),
        ));
    }
    let table = if report.findings.is_empty() {
        "<div class=\"empty\">No MCP configuration files were found in the standard locations, \
         so there is nothing to audit on this machine.</div>"
            .to_string()
    } else {
        format!(
            "<table><thead><tr><th>Client</th><th>Server</th><th>Status</th>\
             <th>Credentials in plaintext</th><th>Configuration file</th></tr></thead>\
             <tbody>\n{rows}</tbody></table>"
        )
    };

    let steps = match report.grade.as_str() {
        "PASS" => "<ol><li>Nothing to do. Re-run <code>mcp-shield audit</code> after adding a new MCP server.</li></ol>",
        _ => "<ol>\
              <li>Preview the change: <code>mcp-shield wrap --target all --dry-run</code></li>\
              <li>Move credentials into the system credential store and route every server through the shim: <code>mcp-shield wrap --target all</code></li>\
              <li>Confirm the result: <code>mcp-shield audit</code> should report PASS. <code>mcp-shield unwrap</code> restores the original files at any time.</li>\
              </ol>",
    };

    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default();
    let generated = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
    let meta = if host.is_empty() {
        generated.clone()
    } else {
        format!("{}<br>{generated}", esc(&host))
    };

    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
         <title>mcp-shield workstation audit</title><style>{STYLE}</style></head>\n<body><div class=\"wrap\">\n\
         <header><span class=\"logo\">{LOGO}</span><span class=\"name\">mcp-shield workstation audit</span>\
         <span class=\"meta\">{meta}</span></header>\n\
         <section class=\"grade {grade_class}\"><span class=\"badge\">{grade}</span>\
         <div><h1>{headline}</h1><p>{advice}</p></div></section>\n\
         <section class=\"tiles\">\
         <div class=\"tile\"><div class=\"n\">{configs}</div><div class=\"l\">configuration files scanned</div></div>\
         <div class=\"tile\"><div class=\"n\">{servers}</div><div class=\"l\">MCP servers found</div></div>\
         <div class=\"tile\"><div class=\"n\">{secrets}</div><div class=\"l\">credentials in plaintext</div></div>\
         <div class=\"tile\"><div class=\"n\">{unshimmed}</div><div class=\"l\">servers without governance</div></div>\
         </section>\n<h2>MCP servers</h2>\n{table}\n<h2 style=\"margin-top:26px\">Next steps</h2>\n\
         <div class=\"steps\">{steps}</div>\n\
         <footer>Generated by mcp-shield {version}. This report lists where credentials are stored, never their values.</footer>\n\
         </div></body></html>\n",
        grade = html_escape(&report.grade),
        configs = report.configs_scanned,
        servers = report.servers_found,
        secrets = report.plaintext_secret_count,
        unshimmed = report.unshimmed_count,
        version = env!("CARGO_PKG_VERSION"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SecretFinding;

    fn finding(server: &str, shimmed: bool, secrets: Vec<SecretFinding>) -> ServerFinding {
        ServerFinding {
            origin: "claude-code-global".into(),
            config_path: "/home/x/.claude.json".into(),
            server: server.into(),
            shimmed,
            secrets,
        }
    }

    #[test]
    fn escapes_markup_and_never_prints_previews() {
        let report = AuditReport {
            grade: "CRITICAL".into(),
            configs_scanned: 1,
            servers_found: 1,
            plaintext_secret_count: 1,
            unshimmed_count: 1,
            findings: vec![finding(
                "<script>alert(1)</script>",
                false,
                vec![SecretFinding {
                    location: "env:GITHUB_TOKEN".into(),
                    kind: "GITHUB_TOKEN".into(),
                    preview: "ghp_…40chars".into(),
                }],
            )],
        };
        let html = audit_html(&report);
        assert!(!html.contains("<script>"), "server name must be escaped");
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(
            !html.contains("ghp_"),
            "secret previews must not be written"
        );
        assert!(html.contains("env:GITHUB_TOKEN"));
        assert!(html.contains("s-exposed"));
    }

    #[test]
    fn status_labels() {
        assert_eq!(server_status(&finding("a", true, vec![])).0, "protected");
        assert_eq!(server_status(&finding("a", false, vec![])).0, "ungoverned");
        let mut backup = finding("(backup file)", true, vec![]);
        backup.origin = "vscode-user-backup".into();
        assert_eq!(server_status(&backup).1, "Plaintext backup");
    }

    #[test]
    fn empty_report_explains_itself() {
        let report = AuditReport {
            grade: "PASS".into(),
            configs_scanned: 0,
            servers_found: 0,
            plaintext_secret_count: 0,
            unshimmed_count: 0,
            findings: vec![],
        };
        assert!(audit_html(&report).contains("nothing to audit"));
    }
}
