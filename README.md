<p align="center">
  <img src="assets/logo.svg" width="88" height="88" alt="mcp-shield logo">
</p>

<h1 align="center">mcp-shield</h1>

<p align="center">
  <b>Local-first security for the MCP servers your AI agents run.</b><br>
  API keys stay out of config files. Destructive tool calls stop before they run.<br>
  Every decision is recorded on the machine. One binary, no daemon, reversible.
</p>

<p align="center">
  <a href="https://github.com/marek-ne/mcp-shield/actions/workflows/ci.yml"><img src="https://github.com/marek-ne/mcp-shield/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-0.3.4-2f5bea" alt="Version 0.3.4"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2f5bea" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-5d6672" alt="Windows, macOS, Linux">
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#what-you-get">What you get</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#security">Security</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/dashboard-dark.png">
    <img src="assets/dashboard-light.png" width="920" alt="The mcp-shield dashboard: protection status for each AI client, with today's blocked calls, approval requests and redacted secrets">
  </picture>
</p>

Desktop agents start local MCP servers with API keys sitting in IDE config files, and nothing checks what those servers are asked to do. mcp-shield is the program those servers are launched through. It runs in user space, on the machine, and it does not phone home.

## What you get

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="assets/icons/key.svg" width="28" height="28" alt=""><br>
      <b>Keys leave the config files</b><br>
      <code>wrap</code> moves API keys into the OS credential store and leaves placeholders behind. The real value is handed to the server only when it starts.
    </td>
    <td width="50%" valign="top">
      <img src="assets/icons/guard.svg" width="28" height="28" alt=""><br>
      <b>Destructive calls are stopped</b><br>
      <code>DROP TABLE</code>, <code>rm -rf</code>, and reads of <code>~/.ssh</code> are blocked by signed rules before they reach the server.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <img src="assets/icons/approve.svg" width="28" height="28" alt=""><br>
      <b>Risky calls wait for you</b><br>
      A native dialog shows the server, the tool, the rule, and the arguments. Deny is the default. Silence, or closing the window, denies.
    </td>
    <td valign="top">
      <img src="assets/icons/redact.svg" width="28" height="28" alt=""><br>
      <b>Leaked secrets stay out of the model</b><br>
      Tokens, keys, card numbers, and IBANs in tool output are redacted before the agent sees them.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <img src="assets/icons/dashboard.svg" width="28" height="28" alt=""><br>
      <b>You can see what happened</b><br>
      A local read-only dashboard, an HTML audit, and a hash-chained log. All of it stays on the machine.
    </td>
    <td valign="top">
      <img src="assets/icons/undo.svg" width="28" height="28" alt=""><br>
      <b>You can take it out</b><br>
      <code>unwrap</code> restores every config from its encrypted backup and deletes the stored secrets.
    </td>
  </tr>
</table>

## See it

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="assets/approval-dialog.png" alt="Approval dialog with the server, tool, rule, and arguments, and Deny as the default button"><br>
      Approval dialog. The window denies on its own when the countdown ends.
    </td>
    <td width="50%" valign="top">
      <img src="assets/audit-report.png" alt="HTML audit report listing each MCP server and where its credentials are stored"><br>
      <code>audit --html</code> for a review. The report names where credentials sit, never their values.
    </td>
  </tr>
</table>

Screenshots use the planted secrets in [`testenv/`](testenv).

## Quickstart

Windows 10/11, macOS 13 or newer, and current Linux. No admin rights. Rust is needed only to build.

```bash
cargo build --release
# binary: target/release/mcp-shield   (mcp-shield.exe on Windows)

mcp-shield audit                 # read-only grade: CRITICAL, WARN, or PASS
mcp-shield verify                # attack checks on this machine; changes nothing
mcp-shield wrap --target all --dry-run
mcp-shield wrap --target all     # encrypted backup, then the configs are rewritten
mcp-shield unwrap                # restore the configs, delete the stored secrets
```

`wrap` is the only command that changes the machine. IDEs keep working: they launch each server through the shim.

`mcp-shield` with no arguments, or `mcp-shield dashboard`, opens the status page in a browser. It is served on `127.0.0.1`, it can only be read, and it stops when you close it.

A scripted demo against the planted secrets is `bash testenv/run-demo.sh`. The longer walkthrough is [PILOT_QUICKSTART.md](PILOT_QUICKSTART.md).

## How it works

```
AI client  -- JSON-RPC over stdio -->  mcp-shield  -->  MCP server
                                          |
                                          +--> OS credential store
                                          +--> hash-chained audit log
```

Rules are compiled and deterministic: path canonicalization, SQL and shell checks, and an exact dictionary of the secrets this machine stored. There is no model in the decision.

A blocked call never reaches the server. The agent gets an MCP error and the session continues. After the agent reads something untrusted, such as a fetched page or an issue, a later write waits for approval.

## Commands

| Command | What it does |
| --- | --- |
| `mcp-shield audit [--json] [--html FILE] [--fail-on-critical]` | Grade every discovered MCP config. `--html` writes a report with no secret values. `--fail-on-critical` exits 1. |
| `mcp-shield wrap [--target TARGET] [--dry-run]` | Move secrets into the credential store and rewrite configs. Targets: `all`, `claude-code`, `claude-desktop`, `vscode`, `windsurf`, `kimi-code`, `muse`, `antigravity`, `cline`, `jetbrains`. |
| `mcp-shield unwrap` | Restore configs from their encrypted backups and delete the stored secrets. |
| `mcp-shield dashboard [--no-open] [--port N]` | Local read-only status page. Also what a bare `mcp-shield` opens. |
| `mcp-shield verify` | Attack and performance self-test. Fails if a call adds 2 ms or the process exceeds 25 MB. |
| `mcp-shield doctor [--json]` | Secret store, policy signature, audit log, and dialog helper. |
| `mcp-shield log [--verbose]` | Recent blocks, approvals, and redactions in plain language. |
| `mcp-shield exec --server-name NAME [--repo-policy FILE] -- COMMAND…` | The interceptor a wrapped config launches. Use it directly for a client mcp-shield does not discover. Without `--repo-policy`, exec uses the nearest `.mcp-shield.toml` up to the git root. |

## Security

- The policy file is signed. A change made outside mcp-shield stops startup.
- The audit log is append-only, hash-chained, and HMAC-keyed. Rewriting it is detectable.
- Only newline-delimited JSON-RPC is forwarded. Batches and other framing are denied.
- A secret that cannot be resolved aborts the server start. A dialog error or a timeout denies the call.
- The dashboard cannot approve a call, edit the policy, or unwrap a config. Those stay in the dialog and the CLI.
- Text shown to a person is treated as text: control characters and bidirectional overrides are removed.
- A `.mcp-shield.toml` in the git repository can only add rules (including which tools a server may call). It cannot turn approvals off or widen the signed policy. Deleting the file returns to that policy. `verify` checks this.

Report a vulnerability through [SECURITY.md](SECURITY.md). Do not open a public issue for one.

## Reference

**Clients discovered automatically:** Claude Code, Claude Desktop, VS Code, Windsurf, Kimi Code, Antigravity, Muse Code, Cline, and JetBrains (`.idea/mcp.json`). Any other client that can set a stdio command can use `mcp-shield exec`. JSON is the format `wrap` rewrites; TOML configs are pointed at the shim by hand.

**State** lives in `~/.mcp-shield/` (`%USERPROFILE%\.mcp-shield\` on Windows): `audit.jsonl`, `policy.toml`, `wrap-state.json`, and the vault if you use one. Removing that folder after `unwrap` removes the rest. Nothing else is installed.

**Platforms**

| Platform | Architecture | Credential store |
| --- | --- | --- |
| Windows 10/11 | x86_64 | Credential Manager and DPAPI. The approval window uses PowerShell. |
| macOS 13+ | Apple Silicon and Intel | Login keychain. The approval window uses `osascript`. |
| Linux | x86_64 and ARM64 | Secret Service when present, otherwise the encrypted file vault. |

The first time a secret is stored, the OS may ask once for permission to its credential store. On a machine with no keyring, set `MCP_SHIELD_VAULT_PASSWORD` and `MCP_SHIELD_STORE=vault`.

| Variable | Purpose |
| --- | --- |
| `MCP_SHIELD_HOME` | State directory. Default `~/.mcp-shield`. |
| `MCP_SHIELD_CONFIG_HOME` | Root used to find IDE configs. For tests and demos. |
| `MCP_SHIELD_HITL` | `interactive` (default) or `auto-deny`. `auto-allow` works only when the signed policy allows it. |
| `MCP_SHIELD_NOTIFY` | `off` disables the desktop notification on a block. |
| `MCP_SHIELD_STORE` | `vault` uses the encrypted file vault. Unset or `auto` uses the OS store. |
| `MCP_SHIELD_VAULT_PASSWORD` | Passphrase for the encrypted vault. |

Policy rules live in `~/.mcp-shield/policy.toml`, created on first use. Distribute it with MDM or GitOps.

CI runs on Ubuntu, Windows, and macOS: formatting, warnings denied, tests, `verify`, and crate packaging. Current version: 0.3.4. [Changelog](CHANGELOG.md).

[Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Pilot quickstart](PILOT_QUICKSTART.md)

## License

[MIT](LICENSE)
