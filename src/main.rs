use anyhow::Result;
use rmcp::{transport::stdio, ServiceExt};
use tracing_subscriber::{fmt, EnvFilter};

mod audit;
mod broker;
#[cfg(all(test, unix))]
mod broker_tests;
mod confirm;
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

use broker::Election;
use server::SshMcpServer;

#[tokio::main]
async fn main() -> Result<()> {
    // MCP uses stdout for JSON-RPC — all logging must go to stderr
    fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();

    tracing::info!("Starting ssh-mcp server");

    // Elect a broker role so multiple instances share one set of live sessions.
    let server = match broker::elect().await {
        #[cfg(any(windows, unix))]
        Election::Owner(listener) => {
            let owner = SshMcpServer::new();
            tokio::spawn(broker::serve_owner(listener, owner.clone()));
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
