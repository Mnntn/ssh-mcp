use rmcp::{
    ServerHandler,
    handler::server::router::tool::ToolRouter,
    handler::server::tool::ToolCallContext,
    model::*,
    service::RequestContext,
    tool_handler,
    RoleServer,
};

use crate::state::ConnectionPool;

/// The broker role this process plays (see [`crate::broker`]).
///
/// An **Owner** holds the live connections and dispatches tool calls locally; a
/// **Proxy** forwards every `tools/call` to the owner over a named pipe so all
/// MCP clients share one set of sessions / COM ports. Tool *schemas* are
/// identical across processes, so `tools/list` always answers locally.
#[derive(Clone)]
pub enum ServerRole {
    Owner,
    #[cfg(any(windows, unix))]
    Proxy(rmcp::Peer<rmcp::RoleClient>),
}

/// The MCP server struct. Must be Clone — every field is Arc-backed.
///
/// [`pool`](Self::pool) holds the exec-per-channel SSH connections used by all
/// tools (`ssh_connect`/`ssh_exec`, `vps_*`, `ubuntu_service_control`); they
/// capture exit codes and run SFTP.
#[derive(Clone)]
pub struct SshMcpServer {
    pub pool: ConnectionPool,
    pub role: ServerRole,
    pub(crate) tool_router: ToolRouter<SshMcpServer>,
}

impl SshMcpServer {
    fn build_router() -> ToolRouter<SshMcpServer> {
        Self::ssh_tool_router()
            + Self::system_tool_router()
            + Self::file_tool_router()
            + Self::service_tool_router()
            + Self::extras_tool_router()
            + Self::health_tool_router()
    }

    /// Build an Owner server with fresh local state.
    pub fn new() -> Self {
        Self {
            pool: ConnectionPool::new(),
            role: ServerRole::Owner,
            tool_router: Self::build_router(),
        }
    }

    /// Build a Proxy server that forwards tool calls to the broker owner over
    /// the given client peer. Local state stays empty (unused).
    #[cfg(any(windows, unix))]
    pub fn new_proxy(peer: rmcp::Peer<rmcp::RoleClient>) -> Self {
        Self {
            pool: ConnectionPool::new(),
            role: ServerRole::Proxy(peer),
            tool_router: Self::build_router(),
        }
    }
}

/// Wire the composed tool_router into the MCP ServerHandler.
/// The macro generates call_tool(), list_tools(), and get_tool() using self.tool_router.
/// We provide get_info() manually so the macro skips auto-generation.
#[tool_handler(router = self.tool_router)]
impl ServerHandler for SshMcpServer {
    /// Broker-aware dispatch. An Owner runs the tool against its live
    /// connections; a Proxy forwards the whole `tools/call` to the owner over
    /// the named pipe so sessions are shared across all MCP clients.
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        match &self.role {
            ServerRole::Owner => {
                let tcc = ToolCallContext::new(self, request, context);
                self.tool_router.call(tcc).await
            }
            #[cfg(any(windows, unix))]
            ServerRole::Proxy(peer) => peer.call_tool(request).await.map_err(|e| {
                ErrorData::internal_error(format!("broker proxy call failed: {e}"), None)
            }),
        }
    }

    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(
            ServerCapabilities::builder()
                .enable_tools()
                .build(),
        )
        .with_server_info(Implementation::new(
            "ssh-mcp",
            env!("CARGO_PKG_VERSION"),
        ))
        .with_instructions(
            "ssh-mcp: SSH administration of Linux servers. \
             Call ssh_connect first (host may be a ~/.ssh/config alias), then ssh_exec (exit codes), \
             ssh_upload_file/ssh_download_file/ssh_list_files (SFTP), \
             vps_system_stats, vps_logs, vps_process, vps_file_read, vps_file_ops, vps_cron, vps_docker, \
             ubuntu_service_control, vps_health_check (one-call structured health battery). \
             Call ssh_disconnect when done."
                .to_string(),
        )
    }
}
