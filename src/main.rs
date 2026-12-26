use anyhow::Result;
use rmcp::{transport::stdio, ServiceExt};
use tracing_subscriber::{fmt, EnvFilter};

mod audit;
mod broker;
#[cfg(all(test, unix))]
mod broker_tests;
mod confirm;
#[cfg(any(windows, unix))]
mod daemon;
#[cfg(all(test, unix))]
mod daemon_tests;
mod inventory;
mod known_hosts;
mod policy;
mod put;
mod server;
mod session;
mod ssh_config;
mod state;
mod tools;
mod tunnel;
#[cfg(test)]
mod tunnel_tests;

/// The package version with the build number, as `initialize` reports it.
pub const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "+", env!("SSH_MCP_BUILD"));

use broker::Election;
use server::SshMcpServer;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(any(windows, unix))]
    match args.first().and_then(|a| a.to_str()) {
        Some("--version") => {
            println!("ssh-mcp {}", VERSION);
            return Ok(());
        }
        Some("daemon") => {
            // The daemon's stderr is its log file.
            fmt()
                .with_env_filter(
                    EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| EnvFilter::new("ssh_mcp=info")),
                )
                .with_writer(std::io::stderr)
                .with_ansi(false)
                .init();
            std::process::exit(daemon::command(&args[1..]).await);
        }
        _ => {}
    }

    // MCP uses stdout for JSON-RPC — all logging must go to stderr
    fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();

    if !args.is_empty() {
        tracing::warn!(?args, "unknown arguments are ignored");
    }
    tracing::info!("Starting ssh-mcp server");

    // Find or start the process that holds the SSH connections of all chats.
    let server = match broker::elect().await {
        #[cfg(any(windows, unix))]
        Election::Owner(listener) => {
            let owner = SshMcpServer::new();
            tokio::spawn(daemon::serve(listener, owner.clone(), None));
            owner
        }
        #[cfg(any(windows, unix))]
        Election::Proxy(link) => SshMcpServer::new_proxy(link),
        Election::OwnerLocal => SshMcpServer::new(),
    };

    let service = server
        .serve(stdio())
        .await
        .inspect_err(|e| tracing::error!("Server error: {:?}", e))?;

    service.waiting().await?;
    Ok(())
}
