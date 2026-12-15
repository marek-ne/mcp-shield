//! CLI definition (`clap` derive).

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "mcp-shield",
    version,
    about = "Enterprise Local-First MCP Runtime Security Shim, Secret Broker & Policy Enforcement",
    long_about = "mcp-shield wraps local MCP server invocations (Claude Code, Claude Desktop, \
                  Windsurf, VS Code, Kimi Code, Antigravity) to zeroize plaintext secrets into the OS \
                  Keychain, enforce deterministic <2ms policy guardrails on JSON-RPC stdio traffic, \
                  redact leaked secrets before they reach the LLM, and write tamper-evident audit logs."
)]
pub struct Cli {
    /// With no subcommand, an interactive launch (double-click, or a bare
    /// `mcp-shield` in a terminal) opens the dashboard.
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Scan standard IDE MCP config paths for plaintext secrets and unshimmed servers
    Audit {
        /// Emit the report as JSON
        #[arg(long)]
        json: bool,
        /// Exit 1 when the grade is CRITICAL (for CI/MDM gating)
        #[arg(long)]
        fail_on_critical: bool,
        /// Also write a self-contained HTML report to this file
        #[arg(long, value_name = "FILE")]
        html: Option<PathBuf>,
    },
    /// Open a local, read-only status page (protection, activity, health)
    Dashboard {
        /// Print the address but do not open a browser
        #[arg(long)]
        no_open: bool,
        /// Port on 127.0.0.1 (default: a free port chosen by the OS)
        #[arg(long, default_value_t = 0)]
        port: u16,
    },
    /// Human-readable summary of shim activity (decisions, blocks, redactions)
    Log {
        /// Show every decision, not just blocks and prompts
        #[arg(long)]
        verbose: bool,
    },
    /// Migrate IDE MCP configs so every server is governed by mcp-shield
    Wrap {
        /// Which configs to migrate
        #[arg(long, default_value = "all")]
        target: String,
        /// Preview changes without writing configs or storing secrets
        #[arg(long)]
        dry_run: bool,
    },
    /// Restore original configs from .bak backups and remove Keychain entries
    Unwrap,
    /// Inline stdio JSON-RPC interceptor (invoked automatically by wrapped configs)
    Exec {
        /// Logical MCP server name (used for Keychain accounts & audit log)
        #[arg(long)]
        server_name: String,
        /// Path to a policy TOML (default: ~/.mcp-shield/policy.toml)
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Tighten-only repo policy (default: discover `.mcp-shield.toml` from the working directory)
        #[arg(long)]
        repo_policy: Option<PathBuf>,
        /// The original MCP server command, after `--`
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Run the automated attack & performance self-test (red-team suite)
    Verify,
    /// Operational health check for IT/DevEx (store, policy, drift, HITL)
    Doctor {
        /// Machine-readable output for MDM polling
        #[arg(long)]
        json: bool,
    },
    /// Re-sign the policy after admin review (updates the sig and trust pin)
    ResignPolicy {
        /// Policy file to sign (default: ~/.mcp-shield/policy.toml)
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Run the built-in mock MCP server (used by `verify` and tests)
    MockServer,
}
