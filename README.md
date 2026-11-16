<p align="center">
  <img src="assets/logo.svg" width="88" height="88" alt="mcp-shield logo">
</p>

<h1 align="center">mcp-shield</h1>

<p align="center">
  <b>Local-first security for the MCP servers your AI agents run.</b><br>
  Keeps API keys out of config files, stops destructive tool calls, redacts leaked secrets<br>
  and records every decision. One binary, no daemon, fully reversible.
</p>

<p align="center">
  <a href="https://github.com/marek-ne/mcp-shield/actions/workflows/ci.yml"><img src="https://github.com/marek-ne/mcp-shield/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-0.3.4-2f5bea" alt="Version 0.3.4"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2f5bea" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-5d6672" alt="Windows, macOS, Linux">
  <img src="https://img.shields.io/badge/built%20with-Rust-b7410e?logo=rust&logoColor=white" alt="Built with Rust">
  <img src="https://img.shields.io/badge/telemetry-none-16794a" alt="No telemetry">
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#what-it-does">What it does</a> ·
  <a href="#see-it">Screenshots</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#security-properties">Security properties</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/dashboard-dark.png">
    <img src="assets/dashboard-light.png" width="920" alt="The mcp-shield dashboard: every MCP server protected, with today's blocked calls, approval requests and redacted secrets">
  </picture>
</p>

## Why

Desktop AI agents (Claude Code, Claude Desktop, Windsurf, **VS Code**,
**Kimi Code**, **Meta Muse Code**, Antigravity/Gemini) spawn local MCP servers over
stdio — usually with **plaintext API keys in IDE config files** and **no
oversight** of what those servers read or execute. Cloud AI gateways can't see
this traffic; EDR sees processes, not intent. `mcp-shield` closes the gap as a
**user-space stdio wrapper**: no kernel drivers, no SSL MITM, no local LLM, no
background daemon.

One binary. Sub-millisecond enforcement. Fully reversible.

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="assets/icons/key.svg" width="28" height="28" alt=""><br>
      <b>Secrets leave the config files</b><br>
      <code>wrap</code> moves plaintext API keys into the OS credential store and leaves placeholders behind. Real values are injected only when a server starts.
    </td>
    <td width="50%" valign="top">
      <img src="assets/icons/guard.svg" width="28" height="28" alt=""><br>
      <b>Destructive calls are stopped</b><br>
      <code>DROP TABLE</code>, <code>rm -rf</code>, reads of <code>~/.ssh</code> and friends are blocked by deterministic rules before they reach the server.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <img src="assets/icons/redact.svg" width="28" height="28" alt=""><br>
      <b>Leaked secrets never reach the model</b><br>
      Tokens, keys, card numbers and IBANs in tool output are redacted before the agent sees them.
    </td>
    <td valign="top">
      <img src="assets/icons/approve.svg" width="28" height="28" alt=""><br>
      <b>Risky actions ask you first</b><br>
      A native OS dialog shows the server, tool, rule and arguments. No answer in 30 seconds means no.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <img src="assets/icons/log.svg" width="28" height="28" alt=""><br>
      <b>Tamper-evident audit trail</b><br>
      Every decision goes to an append-only, hash-chained, HMAC-keyed log on your machine.
    </td>
    <td valign="top">
      <img src="assets/icons/dashboard.svg" width="28" height="28" alt=""><br>
      <b>See what your agents did</b><br>
      A local read-only dashboard and a shareable HTML audit report. Nothing leaves the machine.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <img src="assets/icons/fast.svg" width="28" height="28" alt=""><br>
      <b>Too fast to notice</b><br>
      p99 overhead around 0.75 ms per tool call and about 2.5 MB of memory.
    </td>
    <td valign="top">
      <img src="assets/icons/undo.svg" width="28" height="28" alt=""><br>
      <b>Fully reversible</b><br>
      <code>unwrap</code> restores every config from its encrypted backup and removes the stored secrets. No admin rights, no drivers.
    </td>
  </tr>
</table>

## See it

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="assets/approval-dialog.png" alt="Approval dialog showing server, tool, the rule that fired and the arguments, with Deny as the default button"><br>
      <b>Approval dialog.</b> Risky calls wait for you. Deny is the default, and the window denies by itself when the countdown ends.
    </td>
    <td width="50%" valign="top">
      <img src="assets/audit-report.png" alt="HTML audit report listing each MCP server, its status and where plaintext credentials are stored"><br>
      <b>Audit report.</b> <code>mcp-shield audit --html report.html</code> shows where credentials sit before you wrap. It never contains their values.
    </td>
  </tr>
</table>

Screenshots use the planted fake secrets from [`testenv/`](testenv).

The built-in self-test proves the controls on your own machine:

```text
$ mcp-shield verify
CASE                                                           RESULT  DETAIL
MCP handshake passthrough (initialize/ping/tools_list)           PASS  0 broken handshakes
p99 proxy overhead < 2.0 ms (vs direct baseline)                 PASS  p50=462µs p99=747µs over 200 calls
Path traversal blocked (~/.ssh, /etc/%73hadow)                   PASS  BLOCKED (URL-encoded payload normalized first)
Destructive SQL blocked (DROP TABLE, DELETE w/o WHERE)           PASS  BLOCKED before reaching the child process
Destructive shell blocked (rm -rf /, env dump)                   PASS  BLOCKED
Secret exfiltration redacted (ghp_/sk-/AKIA/JWT/IBAN/CC)         PASS  7 redaction markers, 0 raw secrets reached host
Taint escalation (fetch -> write_file HITL-gated)                PASS  poisoned-source writes require approval
Audit log hash-chain integrity + latency metrics                 PASS  SHA-256 chain INTACT, latency_us per decision
Memory footprint < 25 MB RSS                                     PASS  2.5 MB
RESULT: ALL CHECKS PASSED
```

## What it does

| Risk | Control |
| --- | --- |
| Plaintext secrets in `claude_desktop_config.json`, `~/.claude.json`, `.vscode/mcp.json` | `audit` grades the workstation CRITICAL/WARN/PASS; `wrap` moves secrets to the OS Keychain (macOS Keychain / Windows Credential Manager+DPAPI / Linux Secret Service) and rewrites configs — `unwrap` restores byte-for-byte from timestamped backups |
| Secrets entering the LLM context window | **Late-bound injection**: configs hold `mcp-shield://keychain/…` placeholders; real values are resolved at child-process spawn, never logged. Child output is redacted before the agent sees it |
| Prompt injection → destructive SQL/shell | Deterministic guardrails (p99 ~0.1 ms): blocked paths (`**/.ssh/**`, `**/.aws/**`, `**/.kube/**`, `.env*`, `*.pem`, `*.key`, `/etc/*`) after percent-decoding + dot-segment + CWD resolution; `DROP`/`TRUNCATE`/`GRANT ALL`/`ALTER`, `DELETE` without `WHERE`, tokenized `rm -rf`, `mkfs`, `dd if=`, `curl\|sh`, `chmod 777`, env dumps |
| Indirect prompt injection (poisoned issues/pages) | Session taint tracking: after `fetch`/`web_search`/`read_email`/`github_get_issue`, write/exec tools escalate to human approval |
| Silent autonomous action | Native OS HITL dialog (macOS/Windows/Linux, fail-closed 30 s timeout) + append-only **SHA-256 hash-chained** JSONL audit log with per-call `latency_us` |

Blocked calls never reach the child process; the agent receives a graceful MCP
`isError` result (or JSON-RPC `-32600` for malformed requests), so IDE sessions
never break.

## Requirements

**Supported systems**

| Platform | Versions | Architecture | Notes |
| --- | --- | --- | --- |
| Windows | 10 / 11 | x86_64 | uses Credential Manager + DPAPI; PowerShell only for the HITL popup |
| macOS | 13 (Ventura) and newer | Apple Silicon & Intel | uses the login Keychain; HITL via `osascript` dialog |
| Linux | any recent distro | x86_64 / ARM64 | Secret Service (gnome-keyring/KWallet) when present; encrypted-vault fallback otherwise |

**What you need**

- The single binary (~3.7 MB) from [Releases](https://github.com/marek-ne/mcp-shield/releases) — nothing else.
- **No admin/root rights.** The tool runs entirely in user space: no kernel
  drivers, no services, no background daemon, no `sudo`.
- **No dependencies.** Not even Rust — that's only needed if you build from source.
- **No network access.** Everything is local-first: no telemetry, no phone-home,
  no cloud component. The only traffic ever possible is what your MCP servers
  themselves make.

**What the machine will ask you**

- The first time `wrap` stores or `exec` resolves a secret, the OS may show a
  one-time permission prompt for its credential store ("mcp-shield wants to
  access the Windows Credential Manager / login keychain"). Allow it.
- On a machine without an OS keyring (common on headless Linux/CI), set
  `MCP_SHIELD_VAULT_PASSWORD=<passphrase>` to activate the built-in encrypted
  vault instead — you'll get a clear error message telling you exactly that.

## Quickstart

**Install:** copy the single binary from [Releases](https://github.com/marek-ne/mcp-shield/releases)
or build it (`cargo build --release` → `target/release/mcp-shield[-exe]`).

**1 — Audit (read-only, 30 s):** see what your workstation exposes.

```bash
mcp-shield audit          # or: mcp-shield.exe audit
```

**2 — Prove it (60 s):** the self-contained attack & performance self-test.

```bash
mcp-shield verify
```

**3 — Zeroize (reversible):** move plaintext secrets into the Keychain and put
every MCP server under governance.

```bash
mcp-shield wrap --target all --dry-run   # preview
mcp-shield wrap --target all             # migrate (encrypted .bak backups)
mcp-shield audit                         # expect: GRADE: PASS
mcp-shield unwrap                        # any time: restore + delete Keychain entries
```

A full scripted demo against planted fake secrets ships in
[`testenv/`](testenv): `bash testenv/run-demo.sh` (Git Bash) — watch the grade
flip CRITICAL → PASS and every attack get blocked live.

## What to expect (exactly)

**`mcp-shield audit`** — read-only, finishes in seconds. Nothing is modified.

Scans the standard IDE config paths:

- Claude Code (`~/.claude.json`, `./.mcp.json`)
- Claude Desktop
- Antigravity / Gemini (`~/.gemini/config/mcp_config.json`)
- VS Code (`Code/User/mcp.json`, `./.vscode/mcp.json`)
- Windsurf (`~/.codeium/windsurf/mcp_config.json`)
- Kimi Code (`~/.kimi-code/mcp.json` or `$KIMI_CODE_HOME/mcp.json`, `./.kimi-code/mcp.json`)
- Meta Muse Code (`~/.config/muse/settings.json`)

Prints one line per MCP server: `EXPOSED` (secret + kind) or `SHIMMED`, then a
final grade: **CRITICAL** (plaintext secrets), **WARN** (ungoverned servers),
**PASS**.

**`mcp-shield wrap --target all`** — the only command that changes your system.
Per config file you will see a `[wrapped] … (backup: …)` line.

Concretely, for each config:

1. The original file is saved to `<name>.bak.<timestamp>` first — **encrypted
   at rest** (AES-256-GCM, key in the secret store), so no plaintext copy
   survives on disk.
2. Every plaintext secret in `env` blocks *and* in credential-bearing command
   arguments (e.g. `postgresql://user:pass@…`) is moved into the OS Keychain and
   replaced by a `mcp-shield://keychain/…` placeholder.
3. Each server entry is rewritten so the shim becomes its entrypoint.

Your IDEs keep working unchanged — they simply launch servers through the shim.
Add `--dry-run` to preview every change with zero writes.

**While coding (the shim in action)** — invisible in normal operation. Measured
overhead is **p99 ~0.75 ms per tool call** and **~2.5 MB RAM** — far below
human perception.

Two things can surface:

1. When an agent attempts a risky but allowed action (`UPDATE` SQL,
   `git push --force`, network egress, or any write after fetching untrusted
   external content), a native OS dialog asks for approval. It shows the
   server, the tool, the rule that fired and the arguments, and **denies
   automatically after 30 s**. Deny is the default button, and closing the
   window denies.
2. Blocked attempts produce a visible `[mcp-shield] BLOCKED (<rule>)` error
   inside the agent's tool result. The agent handles it and continues; your MCP
   session does not break. You also get a desktop notification naming the tool
   and the rule (at most one every 15 s; `MCP_SHIELD_NOTIFY=off` disables it).

**`mcp-shield dashboard`** — a status page in your browser. Running
`mcp-shield` with no arguments (or double-clicking the program) opens it too.

It shows:

- whether each AI client's MCP servers are protected, ungoverned or still
  holding plaintext credentials
- today's numbers: requests checked, blocked, approval requests, secrets
  redacted, server alerts
- a live activity list with the rule behind every block
- a 7-day chart and the `doctor` health checks

The page is **read-only by design**. It is served from `127.0.0.1` on a random
port, needs the one-time key in the printed link, and has no endpoint that can
approve a call, edit the policy or unwrap a config: the agent being governed
can reach localhost too, so those actions stay in the OS dialog and the CLI.
It is not a background service; it stops on Ctrl-C or after 10 minutes without
a viewer, and enforcement never depends on it.

**`mcp-shield audit --html report.html`** — the same audit as a single
self-contained HTML file for a ticket or a security review. It lists where
credentials are stored, never their values.

**`mcp-shield verify`** — 60 seconds, changes nothing (it uses its own mock
server). Prints the 12-check Pass/Fail table from the top of this README so you
can screenshot the security posture for your own records.

**Where things live** — everything in one folder:
`%USERPROFILE%\.mcp-shield\` (Windows) / `~/.mcp-shield/`

- `audit.jsonl` — the hash-chained audit log
- `policy.toml` — editable rules
- `wrap-state.json`
- the vault, if used

**Uninstalling** — `mcp-shield unwrap` restores every config from its backup
and deletes the Keychain entries. If a backup cannot be decrypted (the secret
store in use is not the one `wrap` used), that config is left as it is, the
backup is kept and `unwrap` exits 1, so it can be run again. Deleting `~/.mcp-shield/` removes all
remaining state. Nothing else was ever installed.

## Commands

| Command | Purpose |
| --- | --- |
| `mcp-shield audit [--json]` | Day-1 exposure report across all standard IDE MCP config paths |
| `mcp-shield wrap [--target all\|claude-code\|claude-desktop\|antigravity\|vscode\|windsurf\|kimi-code\|muse] [--dry-run]` | Back up, extract secrets (env **and** credential-bearing argv), rewrite configs through the shim |
| `mcp-shield unwrap` | Decrypt and restore `.bak` configs, delete Keychain entries |
| `mcp-shield exec --server-name <n> [--policy <p>] -- <cmd> [args…]` | The inline interceptor (invoked automatically by wrapped configs) |
| `mcp-shield verify` | Automated red-team + performance self-test (also: `mock-server` subcommand) |
| `mcp-shield doctor [--json]` | Operational health: secret store, policy signature, audit keying, config drift, HITL helper (`--json` for MDM polling) |
| `mcp-shield log [--verbose]` | "What did my agent do today?": blocks, prompts, redactions from the audit log, in plain language |
| `mcp-shield audit --fail-on-critical` | Exit 1 on CRITICAL — gates CI/MDM compliance checks |
| `mcp-shield audit --html <file>` | Also write the audit as a self-contained HTML report (no secret values) |
| `mcp-shield dashboard [--no-open] [--port <n>]` | Local read-only status page: protection per client, live activity, health. Also what a bare `mcp-shield` opens |

## Client coverage — built-in vs. automatic

`mcp-shield` enforces at the **process pipe**, not inside any IDE, so every
stdio MCP host benefits from wrapped servers — including clients with no
built-in discovery target yet (Cline, Roo Code, Aider, Zed, OpenCode, Goose,
JetBrains, …).

| Client | Discovery/wrap support | Notes |
| --- | --- | --- |
| Claude Code, Claude Desktop | ✅ built-in | global + workspace configs |
| VS Code (Copilot agent mode) | ✅ built-in | `Code/User/mcp.json`, `.vscode/mcp.json` |
| Windsurf | ✅ built-in | `~/.codeium/windsurf/mcp_config.json` |
| Kimi Code | ✅ built-in | `~/.kimi-code/mcp.json`, `.kimi-code/mcp.json` ([docs](https://www.kimi.com/code/docs/en/kimi-code-cli/customization/mcp.html)) |
| Antigravity / Gemini | ✅ built-in | `~/.gemini/config/mcp_config.json` |
| Meta **Muse Code** | ✅ built-in | `mcpServers` block of `~/.config/muse/settings.json` (its `schema_version` is preserved) |
| **Cline** | ✅ built-in | `~/.cline/mcp_settings.json`, `.cline/mcp_settings.json` |
| **JetBrains IDEs** | ✅ built-in (workspace) | `.idea/mcp.json` |
| Codex CLI, Gemini CLI | 🔧 roadmap | TOML-based configs need a second parser |
| xAI **Grok Build** CLI | 🔧 manual today | local stdio MCP via `~/.grok/config.toml` (TOML); wrap it by pointing its entry at the shim, e.g. `grok mcp add -- /abs/path/mcp-shield exec --server-name <n> -- <original cmd>` — automatic TOML config rewriting is on the roadmap |
| **Grok Bot** (grok.com / X), Claude web, ChatGPT | ➖ n/a | cloud-only remote MCP connectors — nothing executes locally, so there is no local stdio to shim; remote MCP governance belongs at the cloud gateway, which is exactly the boundary this project is designed to complement |

If your client accepts a custom stdio launch command, it is protectable **now**
by wrapping that command with `mcp-shield exec --server-name <name> -- …`; open
an issue with the config path and we will add a discovery target.

## Architecture

```
Claude Code / Claude Desktop / Windsurf / VS Code / Kimi Code
        |  JSON-RPC 2.0 over stdio (newline-delimited)
        v
+-------------------------+        +----------------------+
| mcp-shield exec         |------->| OS Keychain /        |
| · policy engine (<1ms)  |        | encrypted vault      |
| · secret redactor (DLP) |        | (late-bound secrets) |
| · HITL · audit hashchain|        +----------------------+
+-------------------------+
        |  unchanged JSON-RPC              | npx / node / uvx …
        v                                  v
   blocked calls -> MCP isError       local MCP server child
   (never reach the child)
```

Guardrail decisions are 100% deterministic — compiled regexes, checksum
validation (Luhn, Mod-97), glob matching, tokenized shell inspection, and an
exact-match dictionary of every Keychain-resolved secret. No ML, no local model,
no probabilistic answers to audit against.

## Security properties

- **Signed policy**: `policy.toml` is ed25519-signed (key in the secret store or
  MDM-provisioned); any modification outside `mcp-shield` aborts startup, and
  state files are created `0600`/`0700` (user-only).
- **Keyed audit**: every event carries an HMAC (key in the secret store) in
  addition to the SHA-256 hash chain — rewriting the log from genesis is
  detectable, not just edits.
- **Framing discipline**: only newline-delimited JSON-RPC is governed; batches,
  `Content-Length` framing, and non-JSON frames are denied, never proxied.
- **Tool-surface pinning**: the advertised `tools/list` is fingerprinted per
  session; a mid-session change is refused (rug-pull defense), and tool
  descriptions are scanned for instructive prompt injections and masked before
  the agent sees them.
- **Server & env pinning** (policy knobs): `server_allowlist` refuses unknown
  wrapped servers; `child_env_allowlist` restricts what the child process
  receives. Both ship empty (permissive) — enable per fleet policy.
- **Fail-closed**: unresolvable secrets abort the server start, dialog errors
  and timeouts deny; `MCP_SHIELD_HITL=auto-allow` is ignored unless the signed
  policy explicitly allows it.
- **Tamper-evident**: appending/editing/reordering audit events breaks the
  SHA-256 chain; `verify` detects it.
- **No plaintext at rest**: the only fallback store is AES-256-GCM with an
  Argon2id-derived key (`MCP_SHIELD_VAULT_PASSWORD`), for keyring-less hosts.
- **Evasion-resistant**: URL-encoded (`%73hadow`), dot-segment (`../../`),
  tilde-relative, and CWD-relative paths are canonicalized before rule matching;
  aggregator tool prefixes (`github__read_file`) are stripped; `id:null`
  tool calls are rejected with `-32600` (Invariant-labs-style confusion).
- **Viewing never loosens**: the dashboard is loopback-only, key-gated,
  `GET`-only and checks `Host`/`Origin`; approvals exist only in the native OS
  dialog. Everything shown to a human (dialog, notification, dashboard, HTML
  report) has control characters and bidirectional overrides removed and is
  rendered as text, never as markup.
- See [SECURITY.md](SECURITY.md) for the vulnerability disclosure policy.

## Configuration

`~/.mcp-shield/policy.toml` (auto-generated, TOML) — blocked paths/SQL/shell,
HITL-prompt rules, taint sources/escalation. Redistribute via MDM or GitOps.

| Env var | Purpose |
| --- | --- |
| `MCP_SHIELD_HOME` | State directory (default `~/.mcp-shield`) |
| `MCP_SHIELD_CONFIG_HOME` | Override home root used for IDE config discovery (tests/demos) |
| `MCP_SHIELD_HITL` | `interactive` (default) / `auto-deny`; `auto-allow` only works when the signed policy sets `allow_headless_hitl_override` |
| `MCP_SHIELD_NOTIFY` | `off` disables the desktop notification on a block (it is always off in headless `MCP_SHIELD_HITL` modes) |
| `MCP_SHIELD_STORE` | `vault` uses the encrypted file vault instead of the OS keychain (needs `MCP_SHIELD_VAULT_PASSWORD`); unset or `auto` prefers the OS keychain |
| `MCP_SHIELD_VAULT_PASSWORD` | Passphrase for the encrypted vault |

## Testing

- **Unit + integration:** `cargo test` — 73 unit tests (policy, redactor, audit
  chain, vault, canonicalization, dashboard, dialog payload) + 12 end-to-end
  tests that spawn the real binary and drive attacks through real stdio pipes.
  Two more open a real approval window and raise a real notification; they
  run only on request: `cargo test -- --ignored real_`.
  The suite keeps its secrets in a throwaway vault and leaves the OS keychain
  of the machine alone; `MCP_SHIELD_TEST_OS_KEYCHAIN=1 cargo test` runs the
  end-to-end tests against the real OS keychain instead.
- **Self-test:** `mcp-shield verify` (see the table above).
- **Demo environment:** `testenv/` with planted-secret fixtures and
  `run-demo.sh`.
- CI runs the full matrix (Ubuntu/Windows/macOS): build with `-D warnings`,
  tests, `verify`, and crates.io packaging validation.

## Project status & roadmap

`v0.3.4` is the current release; the review rounds it incorporates: signed
policy, HMAC-keyed audit, framing discipline, tool-surface pinning, and
server/env pinning. Deliberately deferred to the next milestones (documented,
not silently claimed): **child network sandboxing** (macOS seatbelt / Linux
seccomp+netns / Windows AppContainer — the strongest remaining lever, since
stdout DLP alone cannot stop a malicious child from exfiltrating injected
secrets), **Touch ID HITL** (requires a LocalAuthentication helper app),
**OTel/SIEM export + scheduled heartbeat** (MDM packaging), **release signing**
(Authenticode / Apple notarization), and **OAuth 2.1/OIDC upstream identity**
(Aembit/Okta/CyberArk integration).

## Links

[Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) ·
[Contributing](CONTRIBUTING.md) · [Pilot quickstart](PILOT_QUICKSTART.md)

## License

[MIT](LICENSE)
