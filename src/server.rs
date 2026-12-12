use rmcp::{
    handler::server::router::tool::ToolRouter, handler::server::tool::ToolCallContext, model::*,
    service::RequestContext, tool_handler, RoleServer, ServerHandler,
};

use std::path::PathBuf;
use std::sync::Arc;

use russh_sftp::client::SftpSession;
use tokio::sync::{Mutex, OwnedMutexGuard};

use crate::inventory::{self, InventoryStore, LoadState, Resolved, Server, ADHOC_PREFIX};
use crate::ssh_config::{self, Credentials, HostDefaults};
use crate::state::{
    client_config, exec_command, host_key_policy, ConnectionPool, ExecError, SshConnection,
    VpsClientHandler,
};

/// The broker role this process plays (see [`crate::broker`]).
///
/// An **Owner** holds the live connections and dispatches tool calls locally; a
/// **Proxy** forwards every `tools/call` to the owner over a named pipe so all
/// MCP clients share one set of sessions / COM ports. Tool *schemas* are
/// identical across processes, so `tools/list` always answers locally.
#[derive(Clone)]
pub enum ServerRole {
    Owner,
    /// Forwards to the owner. The cell receives this process's stdio peer, so
    /// the owner's confirmation requests reach the human (ADR 3.3).
    #[cfg(any(windows, unix))]
    Proxy(rmcp::Peer<rmcp::RoleClient>, crate::broker::StdioPeer),
}

/// The MCP server struct. Must be Clone — every field is Arc-backed.
///
/// [`pool`](Self::pool) holds the exec-per-channel SSH connections used by all
/// tools (`ssh_connect`/`ssh_exec`, `vps_*`, `ubuntu_service_control`); they
/// capture exit codes and run SFTP.
#[derive(Clone)]
pub struct SshMcpServer {
    pub pool: ConnectionPool,
    /// Server inventory. Only the owner reads it; a proxy forwards every call.
    pub inventory: Arc<InventoryStore>,
    /// OpenSSH client config to read. `None` means `~/.ssh/config` and plain
    /// `ssh -G`; tests set a file of their own (`ssh -F`).
    pub ssh_config: Option<PathBuf>,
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
        Self::with_paths(InventoryStore::default_path(), None)
    }

    /// An Owner server with an explicit inventory path and ssh config.
    pub fn with_paths(inventory: PathBuf, ssh_config: Option<PathBuf>) -> Self {
        Self {
            pool: ConnectionPool::new(),
            inventory: Arc::new(InventoryStore::new(inventory)),
            ssh_config,
            role: ServerRole::Owner,
            tool_router: Self::build_router(),
        }
    }

    /// Build a Proxy server that forwards tool calls to the broker owner over
    /// the given client peer. Local state stays empty (unused).
    #[cfg(any(windows, unix))]
    pub fn new_proxy(peer: rmcp::Peer<rmcp::RoleClient>, stdio: crate::broker::StdioPeer) -> Self {
        Self {
            pool: ConnectionPool::new(),
            inventory: Arc::new(InventoryStore::new(InventoryStore::default_path())),
            ssh_config: None,
            role: ServerRole::Proxy(peer, stdio),
            tool_router: Self::build_router(),
        }
    }
}

fn internal_err(msg: impl ToString) -> ErrorData {
    ErrorData::internal_error(msg.to_string(), None)
}

fn invalid_err(msg: impl ToString) -> ErrorData {
    ErrorData::invalid_params(msg.to_string(), None)
}

/// Address and login of a named server: `ssh -G` with inventory overrides
/// (ADR 1.3).
pub(crate) struct Endpoint {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub identity_files: Vec<PathBuf>,
}

impl Endpoint {
    pub(crate) fn of(server: &Server, d: HostDefaults) -> Self {
        let mut identity_files: Vec<PathBuf> = server.identity_file.iter().cloned().collect();
        identity_files.extend(d.identity_files);
        Self {
            host: server
                .host
                .clone()
                .or(d.hostname)
                .unwrap_or_else(|| server.ssh_alias.clone()),
            port: server.port.or(d.port).unwrap_or(22),
            user: server.user.clone().or(d.username),
            identity_files,
        }
    }
}

impl SshMcpServer {
    fn ssh_config_file(&self) -> PathBuf {
        self.ssh_config
            .clone()
            .unwrap_or_else(inventory::default_ssh_config)
    }

    /// Concrete `Host` aliases of the OpenSSH client config.
    pub(crate) fn ssh_aliases(&self) -> Vec<String> {
        inventory::ssh_config_aliases(&self.ssh_config_file())
    }

    /// `ssh -G` for one alias, against this server's ssh config.
    pub(crate) async fn ssh_lookup(&self, alias: &str) -> HostDefaults {
        ssh_config::lookup_with(alias, self.ssh_config.as_deref()).await
    }

    pub(crate) async fn endpoint(&self, server: &Server) -> Endpoint {
        Endpoint::of(server, self.ssh_lookup(&server.ssh_alias).await)
    }

    /// Resolve a `server` argument (ADR 1.5).
    pub(crate) async fn resolve(&self, server: &str) -> Result<Resolved, ErrorData> {
        let state = self.inventory.current();
        let adhoc_live = server.starts_with(ADHOC_PREFIX) && self.pool.get(server).await.is_some();
        let aliases = if server.starts_with(ADHOC_PREFIX) {
            Vec::new()
        } else {
            self.ssh_aliases()
        };
        let resolved =
            inventory::resolve(server, &state, &aliases, adhoc_live).map_err(invalid_err)?;
        // A bare ~/.ssh/config alias must not reach an inventory server's
        // address with [defaults] instead of that server's policy.
        if let Resolved::Named(s) = &resolved {
            if s.source == inventory::Source::SshConfig {
                let ep = self.endpoint(s).await;
                let owners = self.inventory_addresses(&state).await;
                if let Some(owner) = inventory::address_owner((&ep.host, ep.port), &owners) {
                    return Err(invalid_err(format!(
                        "'{server}' points to {}:{}, the address of inventory server '{owner}'. \
                         Call it as server=\"{owner}\", so its policy applies",
                        ep.host, ep.port
                    )));
                }
            }
        }
        Ok(resolved)
    }

    /// Open and authenticate a connection to a named server.
    async fn connect_server(&self, server: &Server) -> Result<SshConnection, String> {
        let ep = self.endpoint(server).await;
        let username = ep.user.clone().ok_or_else(|| {
            format!(
                "no username for '{}': set `user` in the inventory or User in ~/.ssh/config",
                server.name
            )
        })?;
        let (password, passphrase) = inventory::env_secrets(&server.name);
        let mut session = open_session(&ep.host, ep.port).await?;
        let used = ssh_config::authenticate(
            &mut session,
            Credentials {
                username: username.clone(),
                password,
                identity_files: ep.identity_files,
                passphrase,
                use_agent: server.use_agent,
            },
        )
        .await
        .map_err(|e| format!("{}: {e}", server.name))?;
        tracing::info!(server = %server.name, host = %ep.host, port = ep.port, auth = %used, "SSH connected");
        Ok(SshConnection {
            handle: session,
            host: ep.host,
            port: ep.port,
            username,
        })
    }

    /// A live connection for `target`, locked for one operation. Connects a
    /// named server when it has no connection; replaces a connection that
    /// has closed (ADR 1.6).
    async fn checked_connection(
        &self,
        target: &Resolved,
    ) -> Result<(Arc<Mutex<SshConnection>>, OwnedMutexGuard<SshConnection>), ErrorData> {
        let key = target_key(target);
        for _ in 0..2 {
            let conn = match target {
                Resolved::Adhoc(id) => self.pool.get(id).await.ok_or_else(|| {
                    invalid_err(format!(
                        "no one-off connection '{id}'; call ssh_connect again"
                    ))
                })?,
                Resolved::Named(server) => self
                    .pool
                    .get_or_connect(&server.name, || self.connect_server(server))
                    .await
                    .map_err(internal_err)?,
            };
            let guard = conn.clone().lock_owned().await;
            if !guard.handle.is_closed() {
                return Ok((conn, guard));
            }
            drop(guard);
            self.pool.evict(key, &conn).await;
            tracing::info!(server = %key, "connection was closed; dropped from the pool");
            if let Resolved::Adhoc(id) = target {
                return Err(internal_err(format!(
                    "one-off connection '{id}' was closed; call ssh_connect again"
                )));
            }
        }
        Err(internal_err(format!(
            "{key}: the connection closed right after it was opened"
        )))
    }

    /// Run one command on `server`, connecting first if needed.
    ///
    /// Retries once on a new connection when the failure happened before the
    /// command was sent. Never retries after the command was sent: it may
    /// have run (ADR 1.6, decision 8).
    pub(crate) async fn exec(
        &self,
        server: &str,
        command: &str,
        timeout_ms: u64,
    ) -> Result<(i32, String, String), ErrorData> {
        let target = self.resolve(server).await?;
        let key = target_key(&target);
        let mut retried = false;
        loop {
            let (conn, mut guard) = self.checked_connection(&target).await?;
            match exec_command(&mut guard.handle, command, timeout_ms).await {
                Ok(out) => return Ok(out),
                Err(ExecError::NotSent(e)) => {
                    drop(guard);
                    self.pool.evict(key, &conn).await;
                    if retried || matches!(target, Resolved::Adhoc(_)) {
                        return Err(internal_err(format!("{key}: {e}")));
                    }
                    tracing::warn!(server = %key, error = %e, "command not sent; reconnecting and retrying once");
                    retried = true;
                }
                Err(ExecError::Lost(e)) => {
                    drop(guard);
                    self.pool.evict(key, &conn).await;
                    return Err(internal_err(lost_message(key, &e)));
                }
                Err(ExecError::Failed(e)) => return Err(internal_err(e)),
            }
        }
    }

    /// Open an SFTP session on `server`, with the same connect and retry
    /// rules as [`Self::exec`]. Opening the subsystem sends no command.
    pub(crate) async fn sftp(&self, server: &str) -> Result<SftpSession, ErrorData> {
        let target = self.resolve(server).await?;
        let key = target_key(&target);
        let mut retried = false;
        loop {
            let (conn, mut guard) = self.checked_connection(&target).await?;
            match open_sftp(&mut guard.handle).await {
                Ok(sftp) => return Ok(sftp),
                Err(ExecError::NotSent(e)) => {
                    drop(guard);
                    self.pool.evict(key, &conn).await;
                    if retried || matches!(target, Resolved::Adhoc(_)) {
                        return Err(internal_err(format!("{key}: {e}")));
                    }
                    tracing::warn!(server = %key, error = %e, "SFTP not started; reconnecting and retrying once");
                    retried = true;
                }
                Err(e) => return Err(internal_err(format!("{key}: {e}"))),
            }
        }
    }

    /// Addresses of all inventory servers, invalid entries included, for the
    /// one-off connection check of ADR 1.7.
    pub(crate) async fn inventory_addresses(
        &self,
        state: &LoadState,
    ) -> Vec<(String, String, u16)> {
        let LoadState::Loaded(inv) = state else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (name, entry) in &inv.servers {
            match entry {
                Ok(server) => {
                    let ep = self.endpoint(server).await;
                    out.push((name.clone(), ep.host, ep.port));
                }
                Err(e) => {
                    let d = self.ssh_lookup(&e.ssh_alias).await;
                    let host = e
                        .host
                        .clone()
                        .or(d.hostname)
                        .unwrap_or_else(|| e.ssh_alias.clone());
                    out.push((name.clone(), host, e.port.or(d.port).unwrap_or(22)));
                }
            }
        }
        out
    }
}

fn target_key(target: &Resolved) -> &str {
    match target {
        Resolved::Adhoc(id) => id,
        Resolved::Named(s) => &s.name,
    }
}

fn lost_message(key: &str, e: &str) -> String {
    format!(
        "{key}: {e}. The result is unknown: the command may or may not have run. \\
         It was not retried. Check the server state before running it again; \\
         the next call opens a new connection."
    )
}

/// TCP connect and key exchange, with keepalive on.
pub(crate) async fn open_session(
    host: &str,
    port: u16,
) -> Result<russh::client::Handle<VpsClientHandler>, String> {
    let handler = VpsClientHandler {
        host: host.to_string(),
        port,
        policy: host_key_policy(),
    };
    let addr = format!("{host}:{port}");
    russh::client::connect(client_config(), addr.as_str(), handler)
        .await
        .map_err(|e| format!("SSH connect to {addr}: {e}"))
}

/// Open an SFTP subsystem session on an existing SSH handle.
async fn open_sftp(
    handle: &mut russh::client::Handle<VpsClientHandler>,
) -> Result<SftpSession, ExecError> {
    let channel = handle
        .channel_open_session()
        .await
        .map_err(|e| ExecError::NotSent(format!("cannot open SSH channel: {e}")))?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| ExecError::NotSent(format!("cannot start SFTP subsystem: {e}")))?;
    SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| ExecError::Failed(format!("SFTP session init failed: {e}")))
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
                // PROTOTYPE (#18, step 1): ask for confirmation before every
                // call when SSH_MCP_ELICIT_PROBE is set. Replaced by the policy.
                if std::env::var_os("SSH_MCP_ELICIT_PROBE").is_some() {
                    let id = crate::confirm::request_id();
                    let msg = format!(
                        "[ssh-mcp] probe\n{}: {}\nЗапрос {id}",
                        request.name,
                        serde_json::to_string(&request.arguments).unwrap_or_default()
                    );
                    let (outcome, ms) =
                        crate::confirm::ask(&context.peer, msg, crate::confirm::TIMEOUT).await;
                    tracing::info!(id = %id, outcome = ?outcome, ms, "probe confirmation");
                    if outcome != crate::confirm::Outcome::Accepted {
                        return Ok(CallToolResult::error(vec![Content::text(format!(
                            "policy: {} (request {id})",
                            outcome.refusal()
                        ))]));
                    }
                }
                let tcc = ToolCallContext::new(self, request, context);
                self.tool_router.call(tcc).await
            }
            #[cfg(any(windows, unix))]
            ServerRole::Proxy(peer, stdio) => {
                // The stdio client is the one this call came from.
                let _ = stdio.set(context.peer.clone());
                peer.call_tool(request).await.map_err(|e| {
                    ErrorData::internal_error(format!("broker proxy call failed: {e}"), None)
                })
            }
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
             Call ssh_list_servers to see server names, then pass `server` (a name) to any tool: \
             the connection opens on first use, no ssh_connect needed. \
             ssh_connect is only for one-off hosts that are not configured; it returns an adhoc- ID. \
             Tools: ssh_exec (exit codes), \
             ssh_upload_file/ssh_download_file/ssh_list_files (SFTP), \
             vps_system_stats, vps_logs, vps_process, vps_file_read, vps_file_ops, vps_cron, vps_docker, \
             ubuntu_service_control, vps_health_check (one-call structured health battery). \
             ssh_disconnect closes a connection."
                .to_string(),
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! Auto-connect and reconnect against an in-process SSH server on
    //! 127.0.0.1. No real host is contacted.

    use super::*;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::PrivateKey;
    use russh::server::{Auth, Msg, Session};
    use russh::{Channel, ChannelId, Disconnect};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[derive(Clone, Default)]
    pub(crate) struct Counters {
        pub(crate) conns: Arc<AtomicUsize>,
        execs: Arc<AtomicUsize>,
        handles: Arc<std::sync::Mutex<Vec<russh::server::Handle>>>,
    }

    struct TestHandler {
        c: Counters,
    }

    impl russh::server::Handler for TestHandler {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            _user: &str,
            password: &str,
        ) -> Result<Auth, Self::Error> {
            Ok(if password == "pw" {
                Auth::Accept
            } else {
                Auth::reject()
            })
        }

        async fn channel_open_session(
            &mut self,
            _channel: Channel<Msg>,
            _session: &mut Session,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        /// Echoes the command back, except `drop`, which closes the whole
        /// connection while the command "runs".
        async fn exec_request(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.c.execs.fetch_add(1, Ordering::SeqCst);
            session.channel_success(channel)?;
            if data == b"drop" {
                session.disconnect(Disconnect::ByApplication, "bye", "")?;
                return Ok(());
            }
            session.data(channel, data.to_vec())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            Ok(())
        }
    }

    /// Start the test server; returns its port and counters.
    pub(crate) async fn start_server() -> (u16, Counters) {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[7u8; 32]));
        let config = Arc::new(russh::server::Config {
            keys: vec![key],
            auth_rejection_time: Duration::from_millis(1),
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let c = Counters::default();
        let counters = c.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counters.conns.fetch_add(1, Ordering::SeqCst);
                let handler = TestHandler {
                    c: counters.clone(),
                };
                if let Ok(running) =
                    russh::server::run_stream(config.clone(), stream, handler).await
                {
                    counters.handles.lock().unwrap().push(running.handle());
                    tokio::spawn(running);
                }
            }
        });
        (port, c)
    }

    /// An owner server whose inventory has `name` at the test server.
    pub(crate) fn owner(name: &str, port: u16) -> (SshMcpServer, PathBuf) {
        owner_with_ssh_config(name, port, "")
    }

    /// [`owner`] with the given text as the OpenSSH client config.
    fn owner_with_ssh_config(name: &str, port: u16, ssh_config: &str) -> (SshMcpServer, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "ssh-mcp-test-server-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let inv = dir.join("servers.toml");
        std::fs::write(
            &inv,
            format!(
                "[servers.{name}]\nhost = \"127.0.0.1\"\nport = {port}\nuser = \"tester\"\nuse_agent = false\n"
            ),
        )
        .unwrap();
        // Our own ssh config keeps the user's ~/.ssh/config out of the test.
        let cfg = dir.join("ssh_config");
        std::fs::write(&cfg, ssh_config).unwrap();
        // Password auth comes first in the ladder, so no key file is read.
        std::env::set_var(
            format!("SSH_MCP_{}_PASSWORD", inventory::env_stem(name)),
            "pw",
        );
        (SshMcpServer::with_paths(inv, Some(cfg)), dir)
    }

    #[tokio::test]
    async fn exec_by_name_connects_without_ssh_connect() {
        let (port, c) = start_server().await;
        let (mcp, dir) = owner("itest-auto", port);

        let (code, out, _) = mcp.exec("itest-auto", "first", 5_000).await.unwrap();
        assert_eq!((code, out.as_str()), (0, "first"));
        let (_, out, _) = mcp.exec("itest-auto", "second", 5_000).await.unwrap();
        assert_eq!(out, "second");
        assert_eq!(
            c.conns.load(Ordering::SeqCst),
            1,
            "the connection is reused"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn next_call_after_a_dropped_connection_reconnects() {
        let (port, c) = start_server().await;
        let (mcp, dir) = owner("itest-drop", port);

        mcp.exec("itest-drop", "before", 5_000).await.unwrap();
        let handles: Vec<_> = c.handles.lock().unwrap().clone();
        for h in handles {
            h.disconnect(Disconnect::ByApplication, "forced".into(), String::new())
                .await
                .ok();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        let (_, out, _) = mcp.exec("itest-drop", "after", 5_000).await.unwrap();
        assert_eq!(out, "after");
        assert_eq!(c.conns.load(Ordering::SeqCst), 2);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn drop_during_a_command_is_reported_and_not_retried() {
        let (port, c) = start_server().await;
        let (mcp, dir) = owner("itest-lost", port);

        let err = mcp.exec("itest-lost", "drop", 5_000).await.unwrap_err();
        assert!(err.message.contains("result is unknown"), "{}", err.message);
        assert_eq!(c.execs.load(Ordering::SeqCst), 1, "not retried");

        // The dead connection left the pool; the next call reconnects.
        let (_, out, _) = mcp.exec("itest-lost", "again", 5_000).await.unwrap();
        assert_eq!(out, "again");
        assert_eq!(c.conns.load(Ordering::SeqCst), 2);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn concurrent_first_calls_open_one_connection() {
        let (port, c) = start_server().await;
        let (mcp, dir) = owner("itest-flight", port);

        let calls = (0..6).map(|i| {
            let mcp = mcp.clone();
            tokio::spawn(async move { mcp.exec("itest-flight", &format!("c{i}"), 5_000).await })
        });
        for call in calls {
            call.await.unwrap().unwrap();
        }
        assert_eq!(c.conns.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn bare_alias_to_an_inventory_address_is_refused() {
        let (port, c) = start_server().await;
        let (mcp, dir) = owner_with_ssh_config(
            "itest-addr",
            port,
            &format!("Host other-name\n  HostName 127.0.0.1\n  Port {port}\n"),
        );

        let err = mcp.exec("other-name", "x", 5_000).await.unwrap_err();
        assert!(
            err.message.contains("server=\"itest-addr\""),
            "{}",
            err.message
        );
        assert_eq!(
            c.conns.load(Ordering::SeqCst),
            0,
            "refused before connecting"
        );

        // ssh_list_servers does not show it as a separate row.
        let list = mcp.ssh_list_servers().await.unwrap();
        let text = format!("{:?}", list.content);
        assert!(!text.contains("other-name"), "{text}");
        assert!(text.contains("itest-addr"));
        std::fs::remove_dir_all(dir).ok();
    }
}
