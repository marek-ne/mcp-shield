//! mcp-shield entrypoint.

use clap::Parser;

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let cli = mcp_shield::cli::Cli::parse();
    let code = match dispatch(cli).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            2
        }
    };
    std::process::exit(code);
}

async fn dispatch(cli: mcp_shield::cli::Cli) -> anyhow::Result<i32> {
    use mcp_shield::cli::Commands;
    let Some(command) = cli.command else {
        // Double-clicking the program (or typing just `mcp-shield`) opens the
        // dashboard. A non-interactive caller gets the help text instead, so
        // a script or an agent never pops a browser window by accident.
        use std::io::IsTerminal;
        if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
            return mcp_shield::dashboard::run(false, 0).await;
        }
        use clap::CommandFactory;
        mcp_shield::cli::Cli::command().print_help()?;
        return Ok(2);
    };
    match command {
        Commands::Audit {
            json,
            fail_on_critical,
            html,
        } => Ok(mcp_shield::config::run_audit(
            json,
            fail_on_critical,
            html.as_deref(),
        )?),
        Commands::Dashboard { no_open, port } => mcp_shield::dashboard::run(no_open, port).await,
        Commands::Log { verbose } => mcp_shield::audit::print_log(verbose),
        Commands::Wrap { target, dry_run } => Ok(mcp_shield::config::run_wrap(&target, dry_run)?),
        Commands::Unwrap => Ok(mcp_shield::config::run_unwrap()?),
        Commands::Exec {
            server_name,
            policy,
            repo_policy,
            command,
        } => mcp_shield::proxy::run(server_name, policy, repo_policy, command).await,
        Commands::Verify => mcp_shield::verify::run().await,
        Commands::Doctor { json } => mcp_shield::doctor::run_doctor(json),
        Commands::ResignPolicy { policy } => mcp_shield::policy::resign_policy(policy),
        Commands::MockServer => {
            mcp_shield::mock_server::run()?;
            Ok(0)
        }
    }
}
