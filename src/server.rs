use rmcp::{
    handler::server::router::tool::ToolRouter, handler::server::tool::ToolCallContext, model::*,
    service::RequestContext, tool_handler, Peer, RoleServer, ServerHandler,
};

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Map, Value};

use russh_sftp::client::SftpSession;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::audit::AuditLog;
use crate::confirm::{self, Outcome};
use crate::inventory::HostKeyMode;
use crate::inventory::{self, InventoryStore, LoadState, Resolved, Server, ADHOC_PREFIX};
use crate::known_hosts::{self, HostCheck};
use crate::policy::{self, Decision, Plan, Settings};
use crate::session::Sessions;
use crate::ssh_config::{self, Credentials, HostDefaults, Proxy};
use crate::state::{
    client_config, exec_command, ChannelSlot, ConnectionPool, ExecError, Remote, SshConnection,
    VpsClientHandler, OUTPUT_LIMIT, PARTIAL_OUTPUT,
};
use crate::tunnel::Tunnels;

/// The broker role this process plays (see [`crate::broker`]).
///
/// An **Owner** holds the live connections and dispatches tool calls locally; a
/// **Proxy** forwards every `tools/call` to the owner over a named pipe so all
/// MCP clients share one set of sessions / COM ports. Tool *schemas* are
/// identical across processes, so `tools/list` always answers locally.
/// A proxy whose owner is gone may take over as owner (issue #20); its calls
/// then run locally through `guarded_call`.
#[derive(Clone)]
pub enum ServerRole {
    Owner,
    /// Forwards to the owner. The link's cell receives this process's stdio
    /// peer, so the owner's confirmation requests reach the human (ADR 3.3).
    #[cfg(any(windows, unix))]
    Proxy(Arc<crate::broker::ProxyLink>),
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
    /// Audit log writer, shared by every instance of the owner.
    pub audit: Arc<AuditLog>,
    /// Open SSH tunnels of the owner.
    pub(crate) tunnels: Tunnels,
    /// ssh-mcp's own known_hosts file and the old read-only ones.
    pub known_hosts: known_hosts::Store,
    /// Persistent shell sessions of the owner.
    pub(crate) sessions: Sessions,
    /// Clients and running calls of the owner.
    #[cfg(any(windows, unix))]
    pub(crate) life: Arc<crate::daemon::Life>,
    /// Name of the MCP client behind the proxy that this instance serves, for
    /// the audit log.
    pub(crate) client: Arc<std::sync::OnceLock<String>>,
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
            + Self::sync_tool_router()
            + Self::tunnel_tool_router()
            + Self::group_tool_router()
            + Self::host_key_tool_router()
            + Self::session_tool_router()
            + Self::job_tool_router()
            + Self::db_tool_router()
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
            audit: Arc::new(AuditLog::default()),
            tunnels: Tunnels::default(),
            known_hosts: known_hosts::Store::default_paths(),
            sessions: Sessions::default(),
            #[cfg(any(windows, unix))]
            life: Default::default(),
            client: Default::default(),
            tool_router: Self::build_router(),
        }
    }

    /// Build a Proxy server that forwards tool calls to the broker owner
    /// over `link`. Its local state is that of a fresh owner: it stays unused
    /// unless this process takes over as owner.
    #[cfg(any(windows, unix))]
    pub fn new_proxy(link: Arc<crate::broker::ProxyLink>) -> Self {
        Self {
            role: ServerRole::Proxy(link),
            ..Self::new()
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
    pub known_hosts: known_hosts::SshKnownHosts,
    pub proxy: Proxy,
    /// What the owner types to check the key by hand (ADR 4.2).
    pub ssh_hint: String,
}

impl Endpoint {
    pub(crate) fn of(server: &Server, d: HostDefaults) -> Self {
        let mut identity_files: Vec<PathBuf> = server.identity_file.iter().cloned().collect();
        identity_files.extend(d.identity_files);
        let host = server
            .host
            .clone()
            .or(d.hostname)
            .unwrap_or_else(|| server.ssh_alias.clone());
        let port = server.port.or(d.port).unwrap_or(22);
        let ssh_hint = if server.host.is_none() && server.port.is_none() {
            format!("ssh {}", server.ssh_alias)
        } else {
            ssh_hint(&host, port)
        };
        Self {
            host,
            port,
            user: server.user.clone().or(d.username),
            identity_files,
            known_hosts: d.known_hosts,
            proxy: d.proxy,
            ssh_hint,
        }
    }
}

/// `ssh host` or `ssh -p port host`.
pub(crate) fn ssh_hint(host: &str, port: u16) -> String {
    if port == 22 {
        format!("ssh {host}")
    } else {
        format!("ssh -p {port} {host}")
    }
}

impl SshMcpServer {
    /// The host key check of one connection (ADR 4.1).
    pub(crate) fn host_check(
        &self,
        host: &str,
        port: u16,
        ssh: &known_hosts::SshKnownHosts,
        mode: HostKeyMode,
    ) -> HostCheck {
        HostCheck::new(host, port, ssh, &self.known_hosts, mode)
    }

    /// Close every session and tunnel, before the process exits. `cut`: calls
    /// were running.
    pub(crate) async fn close_all(&self, cut: bool) {
        let sessions = self.sessions.close_everything();
        for tunnel in self.tunnels.list() {
            self.tunnels.close(&tunnel.tunnel_id).await;
        }
        if cut || sessions > 0 {
            // Their processes are told to stop over the network.
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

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

    /// Open and authenticate a connection to a named server. `forward_to` is
    /// the local port of a remote tunnel that uses this connection.
    pub(crate) async fn connect_server(
        &self,
        server: &Server,
        forward_to: Option<u16>,
    ) -> Result<SshConnection, String> {
        let ep = self.endpoint(server).await;
        let username = ep.user.clone().ok_or_else(|| {
            format!(
                "no username for '{}': set `user` in the inventory or User in ~/.ssh/config",
                server.name
            )
        })?;
        let (password, passphrase) = inventory::env_secrets(&server.name);
        let check = self.host_check(&ep.host, ep.port, &ep.known_hosts, server.host_key);
        let mut session = open_session(
            &ep.host,
            ep.port,
            &check,
            Some(&server.name),
            &ep.ssh_hint,
            forward_to,
            self.jump(ep.proxy, server.use_agent).await?,
        )
        .await?;
        self.note_host_key(server, &check);
        let used = log_in(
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
        Ok(SshConnection::new(
            session, ep.host, ep.port, username, true,
        ))
    }

    /// Connect to the jump hosts of `proxy`, each through the one before, and
    /// return the last connection. Their host keys are always checked
    /// strictly. The keys, the user and the address of a jump host come from
    /// its own `Host` block, a password from `SSH_MCP_<HOST>_PASSWORD`.
    pub(crate) async fn jump(
        &self,
        proxy: Proxy,
        use_agent: bool,
    ) -> Result<Option<SshHandle>, String> {
        const MAX_JUMPS: usize = 8;
        let unsupported = |of: &str| {
            format!(
                "{of}~/.ssh/config sets ProxyCommand (or a ProxyJump that ssh-mcp cannot read) \
                 for this host. ssh-mcp supports only ProxyJump"
            )
        };
        let mut hops = std::collections::VecDeque::new();
        // The first jump host may have a ProxyJump of its own. For the others
        // the list says how to reach them, as in OpenSSH.
        let mut next = proxy;
        loop {
            let jumps = match next {
                Proxy::None => break,
                Proxy::Command => {
                    let of = hops
                        .front()
                        .map(|(j, _): &(ssh_config::Jump, _)| format!("jump host '{}': ", j.host));
                    return Err(unsupported(&of.unwrap_or_default()));
                }
                Proxy::Jump(jumps) => jumps,
            };
            for jump in jumps.into_iter().rev() {
                let defaults = self.ssh_lookup(&jump.host).await;
                hops.push_front((jump, defaults));
            }
            if hops.len() > MAX_JUMPS {
                return Err(format!(
                    "over {MAX_JUMPS} jump hosts: does a jump host in ~/.ssh/config jump to itself?"
                ));
            }
            next = hops
                .front()
                .map(|(_, d)| d.proxy.clone())
                .unwrap_or_default();
        }

        let mut last = None;
        for (jump, d) in hops {
            let of = |e: String| format!("jump host '{}': {e}", jump.host);
            let host = d.hostname.unwrap_or_else(|| jump.host.clone());
            let port = jump.port.or(d.port).unwrap_or(22);
            let username = jump
                .user
                .or(d.username)
                .ok_or_else(|| of("no username: set User in ~/.ssh/config".into()))?;
            let check = self.host_check(&host, port, &d.known_hosts, HostKeyMode::Strict);
            let hint = match jump.port {
                Some(port) => ssh_hint(&jump.host, port),
                None => format!("ssh {}", jump.host),
            };
            let mut session = open_session(&host, port, &check, None, &hint, None, last)
                .await
                .map_err(of)?;
            let (password, passphrase) = inventory::env_secrets(&jump.host);
            let credentials = Credentials {
                username,
                password,
                identity_files: d.identity_files,
                passphrase,
                use_agent,
            };
            log_in(&mut session, credentials).await.map_err(of)?;
            last = Some(session);
        }
        Ok(last)
    }

    /// Warn and audit what the host key check let through without a match:
    /// `accept-any` on every connect, `accept-new` when it learned a key
    /// (ADR 4.4).
    fn note_host_key(&self, server: &Server, check: &HostCheck) {
        let Some(seen) = check.seen() else { return };
        let event = match (server.host_key, seen.learned) {
            (HostKeyMode::AcceptAny, _) => {
                tracing::warn!(
                    server = %server.name,
                    key = %known_hosts::describe(&seen.key),
                    status = seen.verdict.status(),
                    "host_key = accept-any: the host key was NOT checked"
                );
                "unchecked"
            }
            (HostKeyMode::AcceptNew, Some(line)) => {
                tracing::info!(
                    server = %server.name,
                    key = %known_hosts::describe(&seen.key),
                    file = %check.own.display(),
                    line,
                    "host_key = accept-new: learned a new host key"
                );
                "learned"
            }
            _ => return,
        };
        if !server.audit {
            return;
        }
        let state = self.inventory.current();
        let record = json!({
            "id": confirm::request_id(),
            "ts": crate::audit::now(),
            "phase": "host_key",
            "server": server.name,
            "host_key": server.host_key.as_str(),
            "event": event,
            "lookup": check.name,
            "status": seen.verdict.status(),
            "key": known_hosts::describe(&seen.key),
            "pid": std::process::id(),
        });
        if let Value::Object(o) = record {
            self.audit.write(&self.audit_path(&state), &o);
        }
    }

    /// A live connection for `target`, shared with other calls. Connects a
    /// named server when it has no connection; replaces a connection that
    /// has closed (ADR 1.6).
    async fn checked_connection(&self, target: &Resolved) -> Result<Arc<SshConnection>, ErrorData> {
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
                    .get_or_connect(&server.name, || self.connect_server(server, None))
                    .await
                    .map_err(internal_err)?,
            };
            if !conn.handle.is_closed() {
                return Ok(conn);
            }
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
        self.exec_input(server, command, None, timeout_ms, OUTPUT_LIMIT)
            .await
    }

    /// The `export` statements of the server's `env` table (#47).
    pub(crate) async fn env_prefix(&self, server: &str) -> Result<String, ErrorData> {
        Ok(match self.resolve(server).await? {
            Resolved::Named(s) => s.env_prefix(),
            Resolved::Adhoc(_) => String::new(),
        })
    }

    /// [`Self::exec`] for a command the agent wrote: with the server's `env`.
    /// The policy and the audit log see `command` alone.
    pub(crate) async fn exec_agent(
        &self,
        server: &str,
        command: &str,
        timeout_ms: u64,
    ) -> Result<(i32, String, String), ErrorData> {
        let command = format!("{}{command}", self.env_prefix(server).await?);
        self.exec(server, &command, timeout_ms).await
    }

    /// [`Self::exec`] that writes `input` to the command's stdin, then EOF.
    /// For secrets that must stay out of the command line. Each output stream
    /// is cut to `limit` bytes.
    pub(crate) async fn exec_input(
        &self,
        server: &str,
        command: &str,
        input: Option<&[u8]>,
        timeout_ms: u64,
        limit: usize,
    ) -> Result<(i32, String, String), ErrorData> {
        let target = self.resolve(server).await?;
        let key = target_key(&target);
        let mut retried = false;
        loop {
            let conn = self.checked_connection(&target).await?;
            match exec_command(&conn, command, input, timeout_ms, limit).await {
                Ok(out) => {
                    let _ = LAST_EXIT.try_with(|c| c.set(Some(out.0)));
                    return Ok(out);
                }
                Err(ExecError::NotSent(e)) => {
                    self.pool.evict(key, &conn).await;
                    if retried || matches!(target, Resolved::Adhoc(_)) {
                        return Err(internal_err(format!("{key}: {e}")));
                    }
                    tracing::warn!(server = %key, error = %e, "command not sent; reconnecting and retrying once");
                    retried = true;
                }
                Err(ExecError::Busy(e)) => return Err(internal_err(format!("{key}: {e}"))),
                Err(ExecError::Lost(e)) => {
                    self.pool.evict(key, &conn).await;
                    return Err(internal_err(lost_message(key, &e)));
                }
                Err(ExecError::Failed(e)) => return Err(internal_err(e)),
            }
        }
    }

    /// Open an SFTP session on `server`, with the same connect and retry
    /// rules as [`Self::exec`]. Opening the subsystem sends no command.
    pub(crate) async fn sftp(&self, server: &str) -> Result<Sftp, ErrorData> {
        let target = self.resolve(server).await?;
        let key = target_key(&target);
        let mut retried = false;
        loop {
            let conn = self.checked_connection(&target).await?;
            match open_sftp(&conn).await {
                Ok(sftp) => return Ok(sftp),
                Err(ExecError::NotSent(e)) => {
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

    /// Start `bash` without a PTY on a new channel of `server`'s connection,
    /// for a persistent session. Returns the server's pool key with it. Same
    /// connect and retry rules as [`Self::sftp`].
    pub(crate) async fn shell(&self, server: &str) -> Result<(String, Remote), ErrorData> {
        let target = self.resolve(server).await?;
        let key = target_key(&target);
        let mut retried = false;
        loop {
            let conn = self.checked_connection(&target).await?;
            match Remote::shell(&conn, CHANNEL_WAIT).await {
                Ok(shell) => return Ok((key.to_string(), shell)),
                Err(ExecError::Busy(e) | ExecError::Failed(e)) => {
                    return Err(internal_err(format!("{key}: {e}")))
                }
                Err(e) => {
                    self.pool.evict(key, &conn).await;
                    if retried || matches!(target, Resolved::Adhoc(_)) {
                        return Err(internal_err(format!("{key}: {e}")));
                    }
                    tracing::warn!(server = %key, error = %e, "shell not started; reconnecting and retrying once");
                    retried = true;
                }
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

tokio::task_local! {
    /// Exit code of the last command a tool ran in this call, for the audit
    /// `result` line.
    static LAST_EXIT: std::cell::Cell<Option<i32>>;
}

/// Record the exit code of a tool that runs a local process (`ssh_sync`).
pub(crate) fn note_exit(code: i32) {
    let _ = LAST_EXIT.try_with(|c| c.set(Some(code)));
}

/// Where a call goes and the settings that apply to it.
struct Target {
    settings: Settings,
    source: &'static str,
    audit: bool,
}

impl SshMcpServer {
    /// Audit log path: `[audit].path` of the inventory, else the default.
    pub(crate) fn audit_path(&self, state: &LoadState) -> PathBuf {
        match state {
            LoadState::Loaded(inv) => inv
                .audit
                .path
                .as_deref()
                .map(inventory::expand_home)
                .unwrap_or_else(crate::audit::default_path),
            _ => crate::audit::default_path(),
        }
    }

    /// Policy settings of a resolved server.
    fn target_of(&self, resolved: &Resolved, state: &LoadState) -> Result<Target, String> {
        Ok(match resolved {
            Resolved::Named(s) => Target {
                settings: Settings {
                    server: s.name.clone(),
                    mode: s.mode,
                    confirm: s.confirm,
                    allow: s.allow_patterns.clone(),
                    deny: s.deny_patterns.clone(),
                },
                source: s.source.as_str(),
                audit: s.audit,
            },
            // ADR 1.7: one-off connections get [defaults].
            Resolved::Adhoc(id) => {
                let d = state.defaults().ok_or_else(|| {
                    "server inventory is broken, so the [defaults] of one-off connections are \
                     unknown; fix the file first"
                        .to_string()
                })?;
                Target {
                    settings: Settings {
                        server: id.clone(),
                        mode: d.mode,
                        confirm: d.confirm,
                        allow: Vec::new(),
                        deny: Vec::new(),
                    },
                    source: "adhoc",
                    audit: d.audit,
                }
            }
        })
    }

    /// The owner's `tools/call` with the policy in front (ADR 2.5):
    /// plan, resolve, then [`Self::checked_run`].
    pub(crate) async fn guarded_call(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        #[cfg(any(windows, unix))]
        let _running = self.life.call();
        let args = request.arguments.clone().unwrap_or_default();
        let planned = crate::tools::plan_call(&request.name, &args, &self.inventory.current())
            .map_err(invalid_err)?;
        let Some(server) = planned.server else {
            // Local tools do not reach a server. `ssh_execute_group` checks
            // each of its servers itself.
            let tcc = ToolCallContext::new(self, request, context);
            return self.tool_router.call(tcc).await;
        };
        let tool = request.name.to_string();
        let peer = context.peer.clone();
        let cancel = context.ct.clone();
        let tcc = ToolCallContext::new(self, request, context);
        let call = PolicyCall {
            server: &server,
            tool: &tool,
            plan: &planned.plan,
            args: &args,
            peer: &peer,
            cancel: &cancel,
            group: None,
        };
        match self.checked_run(call, self.tool_router.call(tcc)).await? {
            Checked::Ran(result) => result,
            Checked::Denied { mode, reason } => Ok(CallToolResult::error(vec![Content::text(
                format!("policy: {server} ({mode}): {reason}"),
            )])),
        }
    }

    /// The policy step of one call to one server: resolve, decide, confirm,
    /// audit `decision`, run, audit `result`. `run` is polled only when the
    /// call is allowed. `Err` means the server could not be resolved.
    pub(crate) async fn checked_run<T: Audited>(
        &self,
        call: PolicyCall<'_>,
        run: impl Future<Output = Result<T, ErrorData>>,
    ) -> Result<Checked<T>, ErrorData> {
        let PolicyCall {
            server,
            tool,
            plan,
            args,
            peer,
            cancel,
            group,
        } = call;
        let resolved = self.resolve(server).await?;
        let state = self.inventory.current();
        let target = self.target_of(&resolved, &state).map_err(invalid_err)?;
        let s = &target.settings;

        let id = confirm::request_id();
        let mut confirm_info = Value::Null;
        let (decision, reason) = match policy::decide(s, plan) {
            Decision::Allow(r) => ("allow", r),
            Decision::Deny(r) => ("deny", r),
            Decision::Ask(r) => {
                let msg = policy::confirm_message(s, tool, plan, &r, &id);
                // A group asks one question at a time, so that a queued
                // question does not use up its timeout.
                let _turn = match group {
                    Some(g) => Some(g.asking.lock().await),
                    None => None,
                };
                let (outcome, ms) = confirm::ask(peer, msg, confirm::TIMEOUT).await;
                confirm_info = json!({"result": outcome.result(), "ms": ms});
                if outcome == Outcome::Accepted {
                    ("confirmed", r)
                } else {
                    (outcome.decision(), format!("{r}; {}", outcome.refusal()))
                }
            }
        };

        let audit_path = self.audit_path(&state);
        if target.audit {
            let mut masked = crate::audit::mask_args(&Value::Object(args.clone()));
            if let Some(o) = masked.as_object_mut() {
                for k in ["server", "connectionId", "command"] {
                    o.remove(k);
                }
                // The text of `ssh_write_file`; the plan has its size.
                if o.contains_key("content") {
                    o.insert("content".into(), json!("(not logged)"));
                }
            }
            let client = match self.client.get() {
                Some(name) => Some(name.clone()),
                None => peer.peer_info().map(|i| i.client_info.name.clone()),
            };
            let mut record = json!({
                "id": id,
                "ts": crate::audit::now(),
                "phase": "decision",
                "server": s.server,
                "source": target.source,
                "tool": tool,
                "action": plan.action,
                "class": plan.class.as_str(),
                "mode": s.mode.as_str(),
                "command": crate::audit::mask_text(&plan.command),
                "args": masked,
                "decision": decision,
                "reason": reason,
                "confirm": confirm_info,
                "client": client,
                "pid": std::process::id(),
            });
            if let Some(g) = group {
                record["group_id"] = json!(g.id);
            }
            if let Value::Object(o) = record {
                self.audit.write(&audit_path, &o);
            }
        }

        if !matches!(decision, "allow" | "confirmed") {
            return Ok(Checked::Denied {
                mode: s.mode.as_str(),
                reason,
            });
        }

        let start = std::time::Instant::now();
        let (result, exit) = LAST_EXIT
            .scope(std::cell::Cell::new(None), async {
                // Dropping `run` stops its command (see `state::Running`).
                let r = tokio::select! {
                    biased;
                    _ = cancelled(cancel, peer) => Err(internal_err(
                        "cancelled by the client; a command that was already running was told \
                         to stop. Check that it ended before you start it again",
                    )),
                    // The client may have left before.
                    _ = self.life.stopped() => Err(internal_err(
                        "the ssh-mcp daemon was stopped; a command that was already running was \
                         told to stop. Check that it ended before you start it again",
                    )),
                    r = run => r,
                };
                (r, LAST_EXIT.with(|c| c.get()))
            })
            .await;

        if target.audit {
            let error = match &result {
                Err(e) => Some(e.message.to_string()),
                Ok(r) => r.audit_error(),
            }
            .map(|mut e| {
                // Command output does not go to the log.
                e.truncate(e.find(PARTIAL_OUTPUT).unwrap_or(e.len()));
                e
            });
            let mut record = json!({
                "id": id,
                "ts": crate::audit::now(),
                "phase": "result",
                "server": s.server,
                "exit_code": exit,
                "duration_ms": start.elapsed().as_millis() as u64,
                "error": error.map(|e| crate::audit::mask_text(&e)),
            });
            if let Some(g) = group {
                record["group_id"] = json!(g.id);
            }
            if let Value::Object(o) = record {
                self.audit.write(&audit_path, &o);
            }
        }
        Ok(Checked::Ran(result))
    }
}

/// One call to one server, as [`SshMcpServer::checked_run`] checks it.
pub(crate) struct PolicyCall<'a> {
    pub server: &'a str,
    pub tool: &'a str,
    /// What `run` will do.
    pub plan: &'a Plan,
    /// Tool arguments, for the audit log.
    pub args: &'a Map<String, Value>,
    pub peer: &'a Peer<RoleServer>,
    /// The client's cancellation of this call.
    pub cancel: &'a CancellationToken,
    /// The group this call is a part of.
    pub group: Option<&'a GroupCall>,
}

/// Wait until the client cancels the call. A client that disconnects also
/// ends its token, but that is not a wish to stop: its command runs on.
pub(crate) async fn cancelled(cancel: &CancellationToken, peer: &Peer<RoleServer>) {
    cancel.cancelled().await;
    if peer.is_transport_closed() {
        std::future::pending::<()>().await;
    }
}

/// What the calls of one `ssh_execute_group` share.
pub(crate) struct GroupCall {
    /// `group_id` of their audit lines.
    pub id: String,
    /// Held while one of them asks the human.
    pub asking: Mutex<()>,
}

/// What came of [`SshMcpServer::checked_run`].
pub(crate) enum Checked<T> {
    /// The policy or the human refused.
    Denied {
        mode: &'static str,
        reason: String,
    },
    Ran(Result<T, ErrorData>),
}

/// The error text a successful return still carries, for the audit log.
pub(crate) trait Audited {
    fn audit_error(&self) -> Option<String> {
        None
    }
}

impl Audited for CallToolResult {
    fn audit_error(&self) -> Option<String> {
        (self.is_error == Some(true)).then(|| {
            self.content
                .iter()
                .filter_map(|c| c.as_text().map(|t| t.text.clone()))
                .collect::<Vec<_>>()
                .join(" ")
        })
    }
}

/// Exit code, stdout, stderr of [`SshMcpServer::exec`].
impl Audited for (i32, String, String) {}

fn target_key(target: &Resolved) -> &str {
    match target {
        Resolved::Adhoc(id) => id,
        Resolved::Named(s) => &s.name,
    }
}

fn lost_message(key: &str, e: &str) -> String {
    let (e, output) = e.split_at(e.find(PARTIAL_OUTPUT).unwrap_or(e.len()));
    format!(
        "{key}: {e}. The result is unknown: the command may or may not have run. \\
         It was not retried. Check the server state before running it again; \\
         the next call opens a new connection.{output}"
    )
}

/// TCP connect and key exchange, with keepalive on. The host key is judged
/// by `check`; a refused key gives the error of ADR 4.2. `server` is the
/// name for `ssh_host_key accept`, `None` for one-off hosts.
pub(crate) async fn open_session(
    host: &str,
    port: u16,
    check: &HostCheck,
    server: Option<&str>,
    ssh_hint: &str,
    forward_to: Option<u16>,
    via: Option<SshHandle>,
) -> Result<SshHandle, String> {
    let addr = format!("{host}:{port}");
    let result = connect_raw(host, port, check, forward_to, via).await;
    match result {
        Ok(h) => Ok(h),
        Err(e) => Err(match check.seen() {
            Some(seen) if !seen.accepted => {
                format!(
                    "SSH connect to {addr}: {}",
                    check.refusal(&seen, server, ssh_hint)
                )
            }
            _ => format!("SSH connect to {addr}: {e}"),
        }),
    }
}

/// Limit for all authentication attempts of one connection.
const AUTH_TIMEOUT: Duration = Duration::from_secs(60);

/// [`ssh_config::authenticate`] with a time limit.
pub(crate) async fn log_in(
    session: &mut russh::client::Handle<VpsClientHandler>,
    credentials: Credentials,
) -> Result<ssh_config::AuthUsed, String> {
    tokio::time::timeout(AUTH_TIMEOUT, ssh_config::authenticate(session, credentials))
        .await
        .unwrap_or_else(|_| {
            Err(format!(
                "SSH authentication did not finish in {} s",
                AUTH_TIMEOUT.as_secs()
            ))
        })
}

pub(crate) type SshHandle = russh::client::Handle<VpsClientHandler>;

/// TCP connect, or a channel of the jump host `via`, and key exchange only.
pub(crate) async fn connect_raw(
    host: &str,
    port: u16,
    check: &HostCheck,
    forward_to: Option<u16>,
    via: Option<SshHandle>,
) -> Result<SshHandle, russh::Error> {
    let config = client_config(&check.known_algorithms());
    // russh runs the session in a task of its own, which goes on when the
    // server falls silent during the key exchange. So on a failure we close
    // its stream.
    let cut = CancellationToken::new();
    let guard = cut.clone().drop_guard();
    let connect = async {
        let (read, write): (Reader, Writer) = match &via {
            None => {
                let stream = tokio::net::TcpStream::connect((host, port)).await?;
                let (read, write) = stream.into_split();
                (Box::new(read), Box::new(write))
            }
            Some(jump) => {
                let channel = jump
                    .channel_open_direct_tcpip(host, port.into(), "127.0.0.1", 0)
                    .await?;
                let (read, write) = tokio::io::split(channel.into_stream());
                (Box::new(read_ahead(read)), Box::new(write))
            }
        };
        let stream = tokio::io::join(Cuttable::new(read, cut), write);
        let handler = VpsClientHandler {
            check: check.clone(),
            forward_to,
            forwarded: Default::default(),
            _via: via,
        };
        russh::client::connect_stream(config, stream, handler).await
    };
    let handle = tokio::time::timeout(CONNECT_TIMEOUT, connect)
        .await
        .unwrap_or(Err(russh::Error::ConnectionTimeout))?;
    guard.disarm();
    Ok(handle)
}

type Reader = Box<dyn tokio::io::AsyncRead + Send + Unpin>;
type Writer = Box<dyn tokio::io::AsyncWrite + Send + Unpin>;

/// A reader that ends when its token is cancelled.
struct Cuttable {
    read: Reader,
    cut: std::pin::Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>,
}

impl Cuttable {
    fn new(read: Reader, cut: CancellationToken) -> Self {
        Self {
            read,
            cut: Box::pin(cut.cancelled_owned()),
        }
    }
}

impl tokio::io::AsyncRead for Cuttable {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.cut.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

/// What [`read_ahead`] returns. Its task ends when this is dropped.
struct ReadAhead {
    read: tokio::io::ReadHalf<tokio::io::SimplexStream>,
    _open: tokio_util::sync::DropGuard,
}

impl tokio::io::AsyncRead for ReadAhead {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

/// Most that [`read_ahead`] holds. The server sends no more than the open
/// windows of its channels, 2 MB each, before we read, so an honest one does
/// not get there.
const READ_AHEAD: usize = 256 * 1024 * 1024;

/// Take everything from `read` at once and hold it until it is wanted.
///
/// A russh session does not read while it writes. When it runs through a
/// channel of another one, its writes wait until the outer session reads a
/// window update, and that one waits until somebody takes the data of the
/// channel. Without this the two wait for each other for ever.
pub(crate) fn read_ahead(
    mut read: impl tokio::io::AsyncRead + Send + Unpin + 'static,
) -> impl tokio::io::AsyncRead + Send + Unpin {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (out, mut hold) = tokio::io::simplex(READ_AHEAD);
    let open = CancellationToken::new();
    let closed = open.clone();
    let pump = async move {
        let mut buf = vec![0; 64 * 1024];
        while let Ok(n @ 1..) = read.read(&mut buf).await {
            // Full: end the connection rather than wait for ever.
            let put = tokio::time::timeout(CONNECT_TIMEOUT, hold.write_all(&buf[..n]));
            if !matches!(put.await, Ok(Ok(()))) {
                tracing::warn!("a connection through a jump host does not read; closing it");
                break;
            }
        }
        let _ = hold.shutdown().await;
    };
    tokio::spawn(async move {
        // The channel closes only when nobody holds a part of it.
        tokio::select! {
            _ = closed.cancelled() => {}
            _ = pump => {}
        }
    });
    ReadAhead {
        read: out,
        _open: open.drop_guard(),
    }
}

/// Limit for the TCP connect and the key exchange. The system's own limit is
/// over a minute.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 20 });

/// How long SFTP and new sessions wait for a free channel.
const CHANNEL_WAIT: Duration = Duration::from_secs(60);

/// An SFTP session with its place among the connection's channels.
pub(crate) struct Sftp {
    session: SftpSession,
    _slot: ChannelSlot,
}

impl std::ops::Deref for Sftp {
    type Target = SftpSession;

    fn deref(&self) -> &SftpSession {
        &self.session
    }
}

/// Open an SFTP subsystem session on an existing connection.
async fn open_sftp(conn: &Arc<SshConnection>) -> Result<Sftp, ExecError> {
    let (channel, slot) = conn.open_channel(CHANNEL_WAIT).await?;
    if let Err(e) = channel.request_subsystem(true, "sftp").await {
        let _ = channel.close().await;
        return Err(ExecError::NotSent(format!(
            "cannot start SFTP subsystem: {e}"
        )));
    }
    let session = SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| ExecError::Failed(format!("SFTP session init failed: {e}")))?;
    Ok(Sftp {
        session,
        _slot: slot,
    })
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
            ServerRole::Owner => self.guarded_call(request, context).await,
            #[cfg(any(windows, unix))]
            ServerRole::Proxy(link) => {
                // The stdio client is the one this call came from.
                let _ = link.stdio.set(context.peer.clone());
                // If this process wins a re-election, it serves the endpoint
                // with an owner copy that shares its state.
                let make_owner = || SshMcpServer {
                    role: ServerRole::Owner,
                    ..self.clone()
                };
                match link.forward(request, &context, &make_owner).await {
                    crate::broker::Forwarded::Done(result) => result,
                    crate::broker::Forwarded::Local(request) => {
                        self.guarded_call(request, context).await
                    }
                }
            }
        }
    }

    /// Requests between ssh-mcp processes (see [`crate::daemon`]).
    #[cfg(any(windows, unix))]
    async fn on_custom_request(
        &self,
        request: CustomRequest,
        _context: RequestContext<RoleServer>,
    ) -> Result<CustomResult, ErrorData> {
        match &self.role {
            ServerRole::Owner => crate::daemon::answer(self, request).await,
            ServerRole::Proxy(_) => Err(ErrorData::new(
                ErrorCode::METHOD_NOT_FOUND,
                request.method,
                None,
            )),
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
            crate::VERSION,
        ))
        .with_instructions(
            "ssh-mcp: SSH administration of Linux servers. \
             Call ssh_list_servers to see server names, then pass `server` (a name) to any tool: \
             the connection opens on first use, no ssh_connect needed. \
             ssh_connect is only for one-off hosts that are not configured; it returns an adhoc- ID. \
             Tools: ssh_exec (exit codes), ssh_execute_group (one command on an inventory group), \
             ssh_upload_file/ssh_download_file/ssh_list_files, ssh_write_file (text to a file), ssh_sync (rsync), \
             vps_system_stats, vps_logs, vps_process, vps_file_read, vps_file_ops, vps_cron, vps_docker, \
             ubuntu_service_control, vps_health_check (one-call structured health battery). \
             ssh_session_start/send/list/close keep a bash session with its cwd and variables. \
             ssh_job_start/status/cancel/list run long commands in the background; they survive a \
             dropped connection. \
             ssh_disconnect closes a connection. \
             Host keys are checked strictly against known_hosts: an unknown or changed key refuses \
             the connection; ssh_host_key shows, verifies and (with a checked fingerprint) accepts keys."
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Clone, Default)]
    pub(crate) struct Counters {
        pub(crate) conns: Arc<AtomicUsize>,
        pub(crate) execs: Arc<AtomicUsize>,
        pub(crate) handles: Arc<std::sync::Mutex<Vec<russh::server::Handle>>>,
        /// Run every exec request with the system `bash -c`, stdin from
        /// the channel, instead of echoing it (see [`start_shell_server`]).
        pub(crate) run: bool,
        /// Session channels one connection may have open; 0: no limit.
        /// As in sshd, a channel counts until its command has ended.
        pub(crate) max_channels: Arc<AtomicUsize>,
    }

    struct TestHandler {
        c: Counters,
        /// stdin of the system `bash` behind each shell-session channel.
        shells: std::collections::HashMap<ChannelId, tokio::process::ChildStdin>,
        /// Channels whose command frees their place when it ends.
        ran: std::collections::HashSet<ChannelId>,
        /// Channels that count for `max_channels`.
        open: Arc<AtomicUsize>,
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
            let max = self.c.max_channels.load(Ordering::SeqCst);
            if max > 0 && self.open.load(Ordering::SeqCst) >= max {
                return Ok(false);
            }
            self.open.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        }

        // No `signal`: sshd ignores signals too in a root login on Ubuntu.

        /// Echoes the command back, except `drop`, which closes the whole
        /// connection while the command "runs".
        async fn exec_request(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            let whole = String::from_utf8_lossy(data).to_string();
            let data = crate::state::without_pid_line(&whole).as_bytes();
            // Requests that stop a command do not count.
            if data.len() < whole.len() {
                self.c.execs.fetch_add(1, Ordering::SeqCst);
            }
            if data == b"refuse" {
                // Like some SFTP-only servers: the channel stays open.
                session.channel_failure(channel)?;
                return Ok(());
            }
            session.channel_success(channel)?;
            if data == b"bash" || self.c.run {
                let stdin = spawn_bash(channel, session.handle(), whole, self.open.clone());
                self.shells.insert(channel, stdin);
                self.ran.insert(channel);
                return Ok(());
            }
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

        async fn data(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            if let Some(stdin) = self.shells.get_mut(&channel) {
                let _ = stdin.write_all(data).await;
            }
            Ok(())
        }

        /// EOF from the client ends the stdin of its `bash`.
        async fn channel_eof(
            &mut self,
            channel: ChannelId,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.shells.remove(&channel);
            Ok(())
        }

        /// The client closed the channel: end of stdin ends its `bash`.
        async fn channel_close(
            &mut self,
            channel: ChannelId,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.shells.remove(&channel);
            if !self.ran.remove(&channel) {
                self.open.fetch_sub(1, Ordering::SeqCst);
            }
            Ok(())
        }
    }

    /// `bash -c <command>`, wired to one channel of the test server.
    fn spawn_bash(
        id: ChannelId,
        handle: russh::server::Handle,
        command: String,
        open: Arc<AtomicUsize>,
    ) -> tokio::process::ChildStdin {
        use std::process::Stdio;
        let mut cmd = tokio::process::Command::new("bash");
        cmd.arg("-c").arg(command);
        // A session of its own, as sshd gives each command.
        #[cfg(unix)]
        // SAFETY: a plain system call between fork and exec.
        unsafe {
            cmd.pre_exec(|| match libc::setsid() {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            });
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let mut out = child.stdout.take().unwrap();
        let mut err = child.stderr.take().unwrap();
        tokio::spawn(async move {
            let (mut o, mut e) = ([0u8; 4096], [0u8; 4096]);
            let (mut out_open, mut err_open) = (true, true);
            while out_open || err_open {
                tokio::select! {
                    n = out.read(&mut o), if out_open => match n {
                        Ok(n) if n > 0 => { let _ = handle.data(id, o[..n].to_vec()).await; }
                        _ => out_open = false,
                    },
                    n = err.read(&mut e), if err_open => match n {
                        Ok(n) if n > 0 => {
                            let _ = handle.extended_data(id, 1, e[..n].to_vec()).await;
                        }
                        _ => err_open = false,
                    },
                }
            }
            let status = child.wait().await;
            open.fetch_sub(1, Ordering::SeqCst);
            match status.ok().and_then(|s| s.code()) {
                Some(code) => {
                    let _ = handle.exit_status_request(id, code as u32).await;
                }
                None => {
                    let sig = russh::Sig::KILL;
                    let _ = handle
                        .exit_signal_request(id, sig, false, String::new(), String::new())
                        .await;
                }
            }
            let _ = handle.eof(id).await;
            let _ = handle.close(id).await;
        });
        stdin
    }

    /// Seed of the host key of [`start_server`].
    pub(crate) const TEST_SEED: u8 = 7;

    /// The public host key of a test server started with `seed`.
    pub(crate) fn test_host_key(seed: u8) -> russh::keys::PublicKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
            .public_key()
            .clone()
    }

    /// Global options of every test ssh config: known_hosts files inside
    /// `dir`, so the user's own files never take part.
    pub(crate) fn ssh_config_header(dir: &std::path::Path) -> String {
        format!(
            "UserKnownHostsFile \"{}\"\nGlobalKnownHostsFile \"{}\"\n",
            dir.join("user_known_hosts").display(),
            dir.join("global_known_hosts").display()
        )
    }

    /// ssh-mcp's own known_hosts in `dir`, trusting the key of the test
    /// server on `port` when `trust` is set.
    pub(crate) fn test_store(dir: &std::path::Path, port: u16, trust: bool) -> known_hosts::Store {
        let own = dir.join("known_hosts");
        if trust {
            known_hosts::append(
                &own,
                &format!("[127.0.0.1]:{port}"),
                &test_host_key(TEST_SEED),
                false,
            )
            .unwrap();
        }
        known_hosts::Store {
            own,
            legacy: Vec::new(),
        }
    }

    /// Put `dirs` first in our PATH, which the commands of the test server
    /// inherit. For good: tests run side by side.
    #[cfg(unix)]
    pub(crate) fn prepend_path(dirs: &[&std::path::Path]) {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _turn = LOCK.lock().unwrap();
        let path = std::env::var_os("PATH").unwrap_or_default();
        let old: Vec<_> = std::env::split_paths(&path).collect();
        let dirs = dirs.iter().map(|d| d.to_path_buf()).chain(old);
        std::env::set_var("PATH", std::env::join_paths(dirs).unwrap());
    }

    /// Start the test server; returns its port and counters.
    pub(crate) async fn start_server() -> (u16, Counters) {
        start_server_with_key(TEST_SEED).await
    }

    /// A test server that runs each command with the system `bash -c`.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) async fn start_shell_server() -> (u16, Counters) {
        start(TEST_SEED, true).await
    }

    /// [`start_server`] with the host key from `seed`.
    pub(crate) async fn start_server_with_key(seed: u8) -> (u16, Counters) {
        start(seed, false).await
    }

    async fn start(seed: u8, run: bool) -> (u16, Counters) {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]));
        let config = Arc::new(russh::server::Config {
            keys: vec![key],
            auth_rejection_time: Duration::from_millis(1),
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let c = Counters {
            run,
            ..Default::default()
        };
        let counters = c.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counters.conns.fetch_add(1, Ordering::SeqCst);
                let handler = TestHandler {
                    c: counters.clone(),
                    shells: Default::default(),
                    ran: Default::default(),
                    open: Default::default(),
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
    pub(crate) fn owner_with_ssh_config(
        name: &str,
        port: u16,
        ssh_config: &str,
    ) -> (SshMcpServer, PathBuf) {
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
        std::fs::write(&cfg, format!("{}{ssh_config}", ssh_config_header(&dir))).unwrap();
        // Password auth comes first in the ladder, so no key file is read.
        std::env::set_var(
            format!("SSH_MCP_{}_PASSWORD", inventory::env_stem(name)),
            "pw",
        );
        let mut mcp = SshMcpServer::with_paths(inv, Some(cfg));
        mcp.known_hosts = test_store(&dir, port, true);
        (mcp, dir)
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

    /// Start `command` in the background.
    #[cfg(unix)]
    fn start_exec(
        mcp: &SshMcpServer,
        server: &'static str,
        command: String,
        timeout: u64,
    ) -> tokio::task::JoinHandle<Result<(i32, String, String), ErrorData>> {
        let mcp = mcp.clone();
        tokio::spawn(async move { mcp.exec(server, &command, timeout).await })
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_short_command_does_not_wait_for_a_long_one() {
        let (port, c) = start_shell_server().await;
        let (mcp, dir) = owner("itest-par", port);
        mcp.exec("itest-par", "true", 5_000).await.unwrap();

        let long = start_exec(&mcp, "itest-par", "sleep 2; echo long".into(), 10_000);
        let doomed = start_exec(&mcp, "itest-par", "echo part; sleep 30".into(), 500);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let t = std::time::Instant::now();
        let (_, out, _) = mcp.exec("itest-par", "echo short", 5_000).await.unwrap();
        assert_eq!(out, "short");
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());

        // A timeout ends its own command only and keeps its output.
        let e = doomed.await.unwrap().unwrap_err();
        assert!(e.message.contains("timed out after 500 ms"), "{e}");
        assert!(e.message.contains("part"), "{e}");
        assert_eq!(long.await.unwrap().unwrap().1, "long");
        assert_eq!(c.conns.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn calls_wait_for_a_free_channel_on_the_same_connection() {
        let (port, c) = start_shell_server().await;
        let (mcp, dir) = owner("itest-slots", port);
        // `0`: only our own limit. `3`: the server allows fewer than we do.
        for max in [0, 3] {
            c.max_channels.store(max, Ordering::SeqCst);
            let calls: Vec<_> = (0..14)
                .map(|i| start_exec(&mcp, "itest-slots", format!("sleep 0.3; echo {i}"), 20_000))
                .collect();
            for (i, call) in calls.into_iter().enumerate() {
                assert_eq!(call.await.unwrap().unwrap().1, i.to_string());
            }
        }
        c.max_channels.store(1, Ordering::SeqCst);
        let long = start_exec(&mcp, "itest-slots", "sleep 1.5".into(), 5_000);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let runs = c.execs.load(Ordering::SeqCst);
        let e = mcp.exec("itest-slots", "true", 500).await.unwrap_err();
        assert!(e.message.contains("was not sent"), "{e}");
        assert_eq!(c.execs.load(Ordering::SeqCst), runs);
        long.await.unwrap().unwrap();
        assert_eq!(c.conns.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_result_is_what_the_command_did() {
        let (port, _) = start_shell_server().await;
        let (mcp, dir) = owner("itest-result", port);
        let run = |cmd: &'static str| mcp.exec("itest-result", cmd, 5_000);

        let (code, _, err) = run("kill -9 $$").await.unwrap();
        assert_eq!(code, 137);
        assert!(err.contains("signal KILL"), "{err}");
        // Nothing to read on stdin: EOF, not a hang.
        let (code, out, _) = run("cat; echo done").await.unwrap();
        assert_eq!((code, out.as_str()), (0, "done"));
        let (_, out, _) = run("printf '  a: 1\\n  b: 2\\n'").await.unwrap();
        assert_eq!(out, "  a: 1\n  b: 2");
        let (_, out, _) = run("head -c 3000000 /dev/zero | tr '\\0' x").await.unwrap();
        assert!(out.len() < OUTPUT_LIMIT + 500 && out.contains("of 3000000 bytes left out"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(unix)]
    fn runs(pid: &str) -> bool {
        let out = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", pid])
            .output()
            .unwrap();
        let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
        !state.is_empty() && !state.starts_with('Z')
    }

    /// The test server ignores SSH signals, like sshd in a root login.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_timeout_or_a_cancel_stops_the_command_and_its_children() {
        let (port, c) = start_shell_server().await;
        let (mcp, dir) = owner("itest-stop", port);
        c.max_channels.store(10, Ordering::SeqCst);
        let pid = |name: &str| {
            let text = std::fs::read_to_string(dir.join(name)).unwrap();
            text.trim().to_string()
        };
        let child =
            |name: &str| format!("sleep 60 & echo $! >'{}'; wait", dir.join(name).display());

        let e = mcp.exec("itest-stop", &child("a"), 500).await.unwrap_err();
        assert!(e.message.contains("it was stopped"), "{e}");
        assert!(!e.message.contains("ssh-mcp-"), "{e}");
        assert!(!runs(&pid("a")));

        // Every channel is in use: the one that stops commands is still free.
        let names: Vec<String> = (0..9).map(|i| format!("b{i}")).collect();
        let calls: Vec<_> = names
            .iter()
            .map(|n| start_exec(&mcp, "itest-stop", child(n), 30_000))
            .collect();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(names.iter().all(|n| runs(&pid(n))));
        calls.iter().for_each(|c| c.abort());
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if !names.iter().any(|n| runs(&pid(n))) {
                break;
            }
        }
        assert!(!names.iter().any(|n| runs(&pid(n))));
        mcp.exec("itest-stop", "true", 5_000).await.unwrap();
        assert_eq!(c.conns.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Programs such as `timeout` leave the process group of the shell.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_reaches_other_process_groups_of_the_session() {
        let (port, _) = start_shell_server().await;
        let (mcp, dir) = owner("itest-group", port);
        let file = dir.join("pid");
        let cmd = format!(
            "set -m; sleep 60 >/dev/null 2>&1 & echo $! >'{}'; set +m; wait",
            file.display()
        );
        let e = mcp.exec("itest-group", &cmd, 700).await.unwrap_err();
        assert!(e.message.contains("it was stopped"), "{e}");
        let pid = std::fs::read_to_string(&file).unwrap();
        assert!(!runs(pid.trim()));
        std::fs::remove_dir_all(dir).ok();
    }

    /// Cancelled at any moment, a command or a new session leaves nothing.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_early_cancel_leaves_no_process_and_no_channel() {
        let (port, c) = start_shell_server().await;
        let (mcp, dir) = owner("itest-early", port);
        c.max_channels.store(10, Ordering::SeqCst);
        mcp.exec("itest-early", "true", 5_000).await.unwrap();
        for ms in [0, 1, 2, 4, 8, 15, 30] {
            let file = dir.join(format!("p{ms}"));
            let cmd = format!("echo $$ >'{}'; sleep 60; true", file.display());
            let exec = start_exec(&mcp, "itest-early", cmd, 60_000);
            let session = tokio::spawn({
                let mcp = mcp.clone();
                let p = serde_json::from_value(json!({"server": "itest-early"})).unwrap();
                async move {
                    mcp.ssh_session_start(rmcp::handler::server::wrapper::Parameters(p))
                        .await
                }
            });
            tokio::time::sleep(Duration::from_millis(ms)).await;
            exec.abort();
            session.abort();
            // It may have been faster than the cancel.
            if session.await.is_ok() {
                mcp.sessions.close_server("itest-early");
            }
        }
        tokio::time::sleep(Duration::from_secs(4)).await;
        for file in std::fs::read_dir(&dir).unwrap().flatten() {
            if file.file_name().to_string_lossy().starts_with('p') {
                let pid = std::fs::read_to_string(file.path()).unwrap();
                assert!(pid.is_empty() || !runs(pid.trim()), "{file:?}");
            }
        }
        assert_eq!(
            serde_json::to_value(mcp.sessions.list()).unwrap(),
            json!([])
        );
        // Every place is free again on the same connection.
        let calls: Vec<_> = (0..9)
            .map(|_| start_exec(&mcp, "itest-early", "sleep 0.5".into(), 3_000))
            .collect();
        for call in calls {
            call.await.unwrap().unwrap();
        }
        assert_eq!(c.conns.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Commands that ignore SIGTERM keep their channels on the server.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn commands_that_do_not_stop_do_not_block_the_server() {
        let (port, c) = start_shell_server().await;
        let (mcp, dir) = owner("itest-stuck", port);
        c.max_channels.store(3, Ordering::SeqCst);
        let calls: Vec<_> = (0..2)
            .map(|_| {
                let cmd = "trap '' TERM; sleep 25".to_string();
                start_exec(&mcp, "itest-stuck", cmd, 300)
            })
            .collect();
        for call in calls {
            let e = call.await.unwrap().unwrap_err();
            assert!(e.message.contains("MAY STILL BE RUNNING"), "{e}");
        }
        let long = start_exec(&mcp, "itest-stuck", "sleep 2; echo ok".into(), 9_000);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (_, out, _) = mcp.exec("itest-stuck", "echo in", 5_000).await.unwrap();
        assert_eq!(out, "in");
        assert_eq!(c.conns.load(Ordering::SeqCst), 2);
        // The command on the replaced connection goes on.
        assert_eq!(long.await.unwrap().unwrap().1, "ok");

        // Stuck commands in all places but one: a stop still gets through.
        c.max_channels.store(10, Ordering::SeqCst);
        let calls: Vec<_> = (0..8)
            .map(|_| {
                let cmd = "trap '' TERM; sleep 25".to_string();
                start_exec(&mcp, "itest-stuck", cmd, 300)
            })
            .collect();
        for call in calls {
            call.await.unwrap().unwrap_err();
        }
        for _ in 0..2 {
            let e = mcp.exec("itest-stuck", "sleep 60", 500).await.unwrap_err();
            assert!(e.message.contains("it was stopped"), "{e}");
        }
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

#[cfg(all(test, unix))]
mod policy_tests {
    //! The policy end to end: an in-process SSH server on 127.0.0.1, the
    //! owner, and an MCP client that talks to it directly or through a
    //! broker proxy over a Unix socket in a temporary directory (ADR 2.5).
    //! The same cases run on both paths.

    use super::tests::{
        ssh_config_header, start_server, start_server_with_key, test_host_key, test_store,
        Counters, TEST_SEED,
    };
    use super::*;
    use rmcp::model::{CreateElicitationRequestParams, CreateElicitationResult, ElicitationAction};
    use rmcp::service::RunningService;
    use rmcp::{ClientHandler, RoleClient, ServiceExt};
    use std::sync::atomic::Ordering;

    /// MCP client of the test. `answer: None` means no elicitation support.
    #[derive(Clone)]
    struct Human {
        answer: Option<ElicitationAction>,
        asked: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl ClientHandler for Human {
        fn get_info(&self) -> rmcp::model::ClientInfo {
            let mut caps = ClientCapabilities::default();
            if self.answer.is_some() {
                caps.elicitation = Some(ElicitationCapability {
                    form: Some(FormElicitationCapability::default()),
                    url: None,
                });
            }
            InitializeRequestParams::new(caps, Implementation::new("human", "0"))
        }

        async fn create_elicitation(
            &self,
            request: CreateElicitationRequestParams,
            _context: RequestContext<RoleClient>,
        ) -> Result<CreateElicitationResult, ErrorData> {
            if let CreateElicitationRequestParams::FormElicitationParams { message, .. } = request {
                self.asked.lock().unwrap().push(message);
            }
            Ok(CreateElicitationResult::new(
                self.answer.clone().unwrap_or(ElicitationAction::Decline),
            ))
        }
    }

    struct Rig {
        dir: PathBuf,
        counters: Counters,
        owner: SshMcpServer,
        audit: PathBuf,
        _keep: Vec<RunningService<RoleServer, SshMcpServer>>,
    }

    /// Servers of the test inventory, all at the in-process SSH server.
    const SERVERS: &str = r#"
[servers.ro]
groups = ["pair"]
mode = "readonly"
deny_patterns = ['^cat /etc/shadow']

[servers.rs]
mode = "restricted"
allow_patterns = ['^uptime$', "^systemctl (status|restart) 'app'$"]
deny_patterns = ['restart']

[servers.uw]
groups = ["ask"]
mode = "unrestricted"
confirm = "writes"
allow_patterns = ['^uptime$']
deny_patterns = ['(?i)drop\s+database']

[servers.un]
groups = ["pair", "ask-none"]
mode = "unrestricted"
confirm = "never"
deny_patterns = ['^rm -rf /$']

[servers.bad]
groups = ["broken"]
mode = "restricted"
allow_patterns = ['^ls(']
"#;

    async fn rig(tag: &str) -> Rig {
        let (port, counters) = start_server().await;
        rig_with(tag, SERVERS, port, counters, true)
    }

    /// A rig for `servers` at the test server on `port`. `trust`: the
    /// server's key is in ssh-mcp's known_hosts.
    fn rig_with(tag: &str, servers: &str, port: u16, counters: Counters, trust: bool) -> Rig {
        let dir = std::env::temp_dir().join(format!(
            "smt-{tag}-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let audit = dir.join("audit").join("audit.jsonl");
        let mut text = format!("[audit]\npath = {:?}\n", audit.display().to_string());
        for block in servers
            .split("\n[servers.")
            .filter(|b| !b.trim().is_empty())
        {
            let (name, body) = block.split_once(']').unwrap();
            text.push_str(&format!(
                "\n[servers.{name}]\nhost = \"127.0.0.1\"\nport = {port}\nuser = \"tester\"\nuse_agent = false{body}"
            ));
            std::env::set_var(
                format!("SSH_MCP_{}_PASSWORD", inventory::env_stem(name)),
                "pw",
            );
        }
        let inv = dir.join("servers.toml");
        std::fs::write(&inv, text).unwrap();
        let cfg = dir.join("ssh_config");
        std::fs::write(&cfg, ssh_config_header(&dir)).unwrap();
        let mut owner = SshMcpServer::with_paths(inv, Some(cfg));
        owner.known_hosts = test_store(&dir, port, trust);
        Rig {
            dir,
            counters,
            owner,
            audit,
            _keep: Vec::new(),
        }
    }

    /// A client connected straight to the owner.
    async fn direct(rig: &mut Rig, human: Human) -> RunningService<RoleClient, Human> {
        let (a, b) = tokio::io::duplex(1 << 16);
        let owner = rig.owner.clone();
        let server = tokio::spawn(async move { owner.serve(a).await.unwrap() });
        let client = human.serve(b).await.unwrap();
        rig._keep.push(server.await.unwrap());
        client
    }

    /// A client connected to a broker proxy, which talks to the owner over a
    /// Unix socket.
    async fn via_proxy(rig: &mut Rig, human: Human) -> RunningService<RoleClient, Human> {
        let sock = rig.dir.join("b.sock");
        if !sock.exists() {
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            tokio::spawn(crate::daemon::serve(
                crate::broker::OwnerListener::new(listener),
                rig.owner.clone(),
                None,
            ));
        }
        let stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let stdio = crate::broker::StdioPeer::default();
        let peer = crate::broker::handshake_client(stream, stdio.clone())
            .await
            .unwrap();
        let link = crate::broker::ProxyLink::new(sock, stdio, None, peer);
        let proxy = SshMcpServer::new_proxy(Arc::new(link));
        let (a, b) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move { proxy.serve(a).await.unwrap() });
        let client = human.serve(b).await.unwrap();
        rig._keep.push(server.await.unwrap());
        client
    }

    fn human(answer: Option<ElicitationAction>) -> Human {
        Human {
            answer,
            asked: Default::default(),
        }
    }

    /// Call a tool; `Ok(text)` when it ran, `Err(text)` when refused or failed.
    async fn call(
        c: &RunningService<RoleClient, Human>,
        tool: &'static str,
        args: Value,
    ) -> Result<String, String> {
        let req =
            CallToolRequestParams::new(tool).with_arguments(args.as_object().unwrap().clone());
        match c.peer().call_tool(req).await {
            Ok(r) => {
                let text: String = r
                    .content
                    .iter()
                    .filter_map(|c| c.as_text().map(|t| t.text.clone()))
                    .collect();
                if r.is_error == Some(true) {
                    Err(text)
                } else {
                    Ok(text)
                }
            }
            Err(e) => Err(e.to_string()),
        }
    }

    fn exec(server: &str, command: &str) -> Value {
        json!({"server": server, "command": command})
    }

    fn execs(rig: &Rig) -> usize {
        rig.counters.execs.load(Ordering::SeqCst)
    }

    fn audit_lines(rig: &Rig) -> Vec<Value> {
        std::fs::read_to_string(&rig.audit)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// The cases that must hold on both paths.
    async fn policy_cases(rig: &mut Rig, proxied: bool) {
        async fn connect(
            rig: &mut Rig,
            h: Human,
            proxied: bool,
        ) -> RunningService<RoleClient, Human> {
            if proxied {
                via_proxy(rig, h).await
            } else {
                direct(rig, h).await
            }
        }
        let yes = human(Some(ElicitationAction::Accept));
        let c = connect(rig, yes.clone(), proxied).await;

        // readonly: reads and harmless commands run; writes and the denylist do not.
        let before = execs(rig);
        let e = call(&c, "ssh_exec", exec("ro", "touch /tmp/ssh-mcp-test-x"))
            .await
            .unwrap_err();
        assert!(e.starts_with("policy: ro (readonly):"), "{e}");
        let e = call(
            &c,
            "ubuntu_service_control",
            json!({"server": "ro", "service": "app", "action": "restart"}),
        )
        .await
        .unwrap_err();
        assert!(e.contains("readonly"), "{e}");
        let e = call(&c, "ssh_exec", exec("ro", "cat /etc/shadow"))
            .await
            .unwrap_err();
        assert!(e.contains("deny_patterns"), "{e}");
        assert_eq!(execs(rig), before, "refused before reaching the server");
        assert_eq!(
            call(&c, "ssh_exec", exec("ro", "uptime")).await.unwrap(),
            "exit_code: 0\nstdout:\nuptime\nstderr:\n"
        );
        let out = call(
            &c,
            "ubuntu_service_control",
            json!({"server": "ro", "service": "app", "action": "status", "sudo": false}),
        )
        .await
        .unwrap();
        assert!(out.contains("systemctl status 'app'"), "{out}");

        // restricted: allow list, deny wins, substitution never passes.
        assert!(call(&c, "ssh_exec", exec("rs", "uptime")).await.is_ok());
        let e = call(&c, "ssh_exec", exec("rs", "ls")).await.unwrap_err();
        assert!(e.contains("allow_patterns"), "{e}");
        let e = call(
            &c,
            "ubuntu_service_control",
            json!({"server": "rs", "service": "app", "action": "restart", "sudo": false}),
        )
        .await
        .unwrap_err();
        assert!(e.contains("deny_patterns"), "{e}");
        assert!(call(
            &c,
            "ubuntu_service_control",
            json!({"server": "rs", "service": "app", "action": "status", "sudo": false})
        )
        .await
        .is_ok());
        assert!(call(&c, "ssh_exec", exec("rs", "uptime; rm -rf /"))
            .await
            .is_err());

        // unrestricted + confirm=never: runs without asking; deny still refuses.
        assert!(call(&c, "ssh_exec", exec("un", "rm -rf /tmp/x"))
            .await
            .is_ok());
        assert!(call(&c, "ssh_exec", exec("un", "rm -rf /")).await.is_err());
        assert!(
            yes.asked.lock().unwrap().is_empty(),
            "confirm=never never asks"
        );

        // unrestricted + confirm=writes: allow runs, the rest is asked.
        assert!(call(&c, "ssh_exec", exec("uw", "uptime")).await.is_ok());
        assert!(yes.asked.lock().unwrap().is_empty());
        let out = call(&c, "ssh_exec", exec("uw", "echo hi")).await.unwrap();
        assert!(out.contains("echo hi"), "{out}");
        let asked = yes.asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 1);
        assert!(
            asked[0]
                .starts_with("[ssh-mcp] uw (unrestricted, confirm=writes)\nssh_exec: echo hi\n"),
            "{}",
            asked[0]
        );
        let e = call(&c, "ssh_exec", exec("uw", "psql -c 'DROP DATABASE x'"))
            .await
            .unwrap_err();
        assert!(e.contains("deny_patterns"), "{e}");
        assert_eq!(yes.asked.lock().unwrap().len(), 1, "deny is not asked");

        let no = connect(rig, human(Some(ElicitationAction::Decline)), proxied).await;
        let before = execs(rig);
        let e = call(&no, "ssh_exec", exec("uw", "echo hi"))
            .await
            .unwrap_err();
        assert!(e.contains("отклонил"), "{e}");
        let cancel = connect(rig, human(Some(ElicitationAction::Cancel)), proxied).await;
        let e = call(&cancel, "ssh_exec", exec("uw", "echo hi"))
            .await
            .unwrap_err();
        assert!(e.contains("отменено"), "{e}");
        let mute = connect(rig, human(None), proxied).await;
        let e = call(&mute, "ssh_exec", exec("uw", "echo hi"))
            .await
            .unwrap_err();
        assert!(e.contains("не поддерживает подтверждение"), "{e}");
        // Without elicitation, confirm=never servers still work.
        assert!(call(&mute, "ssh_exec", exec("un", "echo hi")).await.is_ok());
        assert_eq!(execs(rig), before + 1, "only the confirm=never call ran");

        // A broken regex refuses the server.
        let e = call(&c, "ssh_exec", exec("bad", "ls")).await.unwrap_err();
        assert!(e.contains("invalid inventory entry"), "{e}");

        // Bad parameters are refused before planning reaches the server.
        let e = call(
            &c,
            "vps_logs",
            json!({"server": "un", "service": "journalctl", "unit": "x; touch /tmp/p"}),
        )
        .await
        .unwrap_err();
        assert!(e.contains("unit"), "{e}");
    }

    async fn check_audit(rig: &Rig) {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&rig.audit).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let lines = audit_lines(rig);
        let decisions: Vec<&Value> = lines.iter().filter(|l| l["phase"] == "decision").collect();
        for want in [
            "allow",
            "deny",
            "confirmed",
            "declined",
            "cancelled",
            "unsupported",
        ] {
            assert!(
                decisions.iter().any(|d| d["decision"] == want),
                "no {want} in {decisions:?}"
            );
        }
        // Every allowed decision has a result line with the same id and exit code.
        for d in decisions
            .iter()
            .filter(|d| d["decision"] == "allow" || d["decision"] == "confirmed")
        {
            let r = lines
                .iter()
                .find(|l| l["phase"] == "result" && l["id"] == d["id"])
                .unwrap();
            assert_eq!(r["exit_code"], 0, "{r}");
        }
        // Refused calls have no result line.
        for d in decisions.iter().filter(|d| d["decision"] == "deny") {
            assert!(!lines
                .iter()
                .any(|l| l["phase"] == "result" && l["id"] == d["id"]));
        }
        let restart = decisions
            .iter()
            .find(|d| {
                d["tool"] == "ubuntu_service_control"
                    && d["server"] == "rs"
                    && d["action"] == "restart"
            })
            .unwrap();
        assert_eq!(restart["command"], "systemctl restart 'app'");
        assert_eq!(restart["class"], "W");
        assert_eq!(restart["mode"], "restricted");
        let confirmed = decisions
            .iter()
            .find(|d| d["decision"] == "confirmed")
            .unwrap();
        assert_eq!(confirmed["confirm"]["result"], "accept");
    }

    #[tokio::test]
    async fn policy_direct() {
        let mut rig = rig("d").await;
        policy_cases(&mut rig, false).await;
        check_audit(&rig).await;
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    #[tokio::test]
    async fn policy_through_the_broker_proxy() {
        let mut rig = rig("p").await;
        policy_cases(&mut rig, true).await;
        check_audit(&rig).await;
        let lines = audit_lines(&rig);
        // The client behind the proxy, not the proxy.
        assert!(lines.iter().any(|l| l["client"] == "human"));
        assert!(lines.iter().all(|l| l["client"] != "ssh-mcp-proxy"));
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    /// `ssh_execute_group` and its answer.
    async fn group(c: &RunningService<RoleClient, Human>, args: Value) -> Value {
        serde_json::from_str(&call(c, "ssh_execute_group", args).await.unwrap()).unwrap()
    }

    fn statuses(answer: &Value) -> Vec<(&str, &str)> {
        answer["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["server"].as_str().unwrap(), r["status"].as_str().unwrap()))
            .collect()
    }

    /// The case of #23, direct and through the broker proxy.
    #[tokio::test]
    async fn a_group_checks_the_policy_of_each_server() {
        for proxied in [false, true] {
            let mut rig = rig("g").await;
            let c = if proxied {
                via_proxy(&mut rig, human(None)).await
            } else {
                direct(&mut rig, human(None)).await
            };
            let out = group(&c, json!({"group": "pair", "command": "touch /tmp/x"})).await;
            assert_eq!(statuses(&out), [("ro", "denied"), ("un", "allowed")]);
            let (ro, un) = (&out["results"][0], &out["results"][1]);
            assert!(ro["reason"].as_str().unwrap().contains("readonly"), "{ro}");
            assert_eq!(un["exit_code"], 0);
            assert_eq!(un["stdout"], "touch /tmp/x");
            assert_eq!(un["stderr"], "");
            assert_eq!(execs(&rig), 1, "only the unrestricted server ran it");

            let lines = audit_lines(&rig);
            assert_eq!(lines.len(), 3, "{lines:?}");
            assert!(lines.iter().all(|l| l["group_id"] == out["group_id"]));
            let decisions: Vec<(&str, &str)> = lines
                .iter()
                .filter(|l| l["phase"] == "decision")
                .map(|l| {
                    assert_eq!(l["tool"], "ssh_execute_group");
                    assert_eq!(l["command"], "touch /tmp/x");
                    (
                        l["server"].as_str().unwrap(),
                        l["decision"].as_str().unwrap(),
                    )
                })
                .collect();
            assert!(decisions.contains(&("ro", "deny")), "{decisions:?}");
            assert!(decisions.contains(&("un", "allow")), "{decisions:?}");
            std::fs::remove_dir_all(&rig.dir).ok();
        }
    }

    /// The case of #44: a cancelled call stops its command; a client that
    /// only goes away does not.
    #[tokio::test]
    async fn a_cancelled_call_stops_its_command() {
        use rmcp::model::{CallToolRequest, CancelledNotificationParam, ClientRequest};
        use rmcp::service::PeerRequestOptions;

        for proxied in [false, true] {
            let (port, counters) = super::tests::start_shell_server().await;
            let mut rig = rig_with("c", SERVERS, port, counters, true);
            let start = |c: &RunningService<RoleClient, Human>, tool: &'static str, args: Value| {
                let peer = c.peer().clone();
                let call = CallToolRequestParams::new(tool)
                    .with_arguments(args.as_object().unwrap().clone());
                async move {
                    let request = ClientRequest::CallToolRequest(CallToolRequest::new(call));
                    let handle = peer
                        .send_request_with_option(request, PeerRequestOptions::no_options())
                        .await
                        .unwrap();
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    (peer, handle)
                }
            };
            let c = if proxied {
                via_proxy(&mut rig, human(None)).await
            } else {
                direct(&mut rig, human(None)).await
            };
            let id = call(&c, "ssh_session_start", json!({"server": "un"}))
                .await
                .unwrap();
            let id: Value = serde_json::from_str(&id).unwrap();
            let marks = ["exec", "group", "session", "gone"].map(|m| rig.dir.join(m));
            let command = |i: usize| format!("echo out; sleep 1.5; touch '{}'", marks[i].display());
            for (tool, args) in [
                ("ssh_exec", exec("un", &command(0))),
                (
                    "ssh_execute_group",
                    json!({"group": "ask-none", "command": command(1)}),
                ),
                (
                    "ssh_session_send",
                    json!({"sessionId": id["sessionId"], "command": command(2)}),
                ),
            ] {
                let (peer, handle) = start(&c, tool, args).await;
                peer.notify_cancelled(CancelledNotificationParam {
                    request_id: handle.id.clone(),
                    reason: None,
                })
                .await
                .unwrap();
            }
            // Neighbours and the connection stay.
            let text = call(&c, "ssh_exec", exec("un", "echo still"))
                .await
                .unwrap();
            assert!(text.contains("still"), "{text}");
            let _running = start(&c, "ssh_exec", exec("un", &command(3))).await;
            c.cancel().await.unwrap();

            tokio::time::sleep(Duration::from_millis(2500)).await;
            let ran: Vec<bool> = marks.iter().map(|m| m.exists()).collect();
            assert_eq!(ran, [false, false, false, true], "proxied: {proxied}");
            assert_eq!(rig.counters.conns.load(Ordering::SeqCst), 1);
            let cancelled = audit_lines(&rig)
                .iter()
                .filter(|l| {
                    l["error"]
                        .as_str()
                        .is_some_and(|e| e.starts_with("cancelled by the client"))
                })
                .count();
            assert_eq!(cancelled, 3);
            std::fs::remove_dir_all(&rig.dir).ok();
        }
    }

    #[tokio::test]
    async fn the_audit_log_has_the_command_without_output_and_env() {
        let servers = "\n[servers.un]\nmode = \"unrestricted\"\nconfirm = \"never\"\n\
                       groups = [\"g\"]\nenv = { WHO = \"me\" }\n";
        let (port, counters) = super::tests::start_shell_server().await;
        let mut rig = rig_with("o", servers, port, counters, true);
        let c = direct(&mut rig, human(None)).await;
        // The server's `env` reaches the command, but not the policy or the log.
        let text = call(&c, "ssh_exec", exec("un", "echo hi $WHO"))
            .await
            .unwrap();
        assert!(text.contains("hi me"), "{text}");
        let out = group(&c, json!({"group": "g", "command": "echo $WHO"})).await;
        assert_eq!(out["results"][0]["stdout"], "me");
        let id = call(&c, "ssh_session_start", json!({"server": "un"}))
            .await
            .unwrap();
        let id: Value = serde_json::from_str(&id).unwrap();
        let send = json!({"sessionId": id["sessionId"], "command": "echo in $WHO"});
        assert!(call(&c, "ssh_session_send", send)
            .await
            .unwrap()
            .contains("in me"));
        assert_eq!(audit_lines(&rig)[0]["command"], "echo hi $WHO");
        let list = call(&c, "ssh_list_servers", json!({})).await.unwrap();
        assert!(
            list.contains("\"WHO\"") && !list.contains("\"me\""),
            "{list}"
        );

        let args = json!({"server": "un", "command": "echo $((40 + 2))x; sleep 9", "timeout": 400});
        let e = call(&c, "ssh_exec", args).await.unwrap_err();
        assert!(e.contains("42x"), "{e}");
        let lines = audit_lines(&rig);
        let error = lines.last().unwrap()["error"].as_str().unwrap();
        assert!(error.contains("timed out after 400 ms"), "{error}");
        assert!(!error.contains("42x"), "{error}");
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    #[tokio::test]
    async fn a_sequential_group_stops_on_error() {
        let mut rig = rig("q").await;
        let c = direct(&mut rig, human(None)).await;
        let args = json!({"group": "pair", "command": "touch /tmp/x",
                          "strategy": "sequential", "stopOnError": true});
        let out = group(&c, args).await;
        assert_eq!(statuses(&out), [("ro", "denied"), ("un", "skipped")]);
        assert_eq!(out["summary"]["skipped"], 1);
        assert_eq!(execs(&rig), 0);

        // Without stopOnError the next step runs.
        let args = json!({"group": "pair", "command": "touch /tmp/x",
                          "strategy": "rolling", "delay": 1});
        let out = group(&c, args).await;
        assert_eq!(statuses(&out), [("ro", "denied"), ("un", "allowed")]);
        assert_eq!(execs(&rig), 1);
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    #[tokio::test]
    async fn a_group_does_not_skip_confirmation_or_broken_entries() {
        let mut rig = rig("c").await;
        let no = human(Some(ElicitationAction::Decline));
        let c = direct(&mut rig, no.clone()).await;
        let out = group(&c, json!({"group": "ask", "command": "echo hi"})).await;
        assert_eq!(statuses(&out), [("uw", "denied")]);
        assert_eq!(no.asked.lock().unwrap().len(), 1);
        let out = group(&c, json!({"group": "broken", "command": "ls"})).await;
        assert_eq!(statuses(&out), [("bad", "denied")]);
        assert_eq!(execs(&rig), 0);
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    #[tokio::test]
    async fn an_unknown_group_is_refused() {
        let mut rig = rig("u").await;
        let c = direct(&mut rig, human(None)).await;
        let e = call(
            &c,
            "ssh_execute_group",
            json!({"group": "nope", "command": "uptime"}),
        )
        .await
        .unwrap_err();
        assert!(e.contains("unknown group 'nope'"), "{e}");
        assert!(e.contains("pair"), "{e}");
        assert_eq!(execs(&rig), 0);
        assert!(!rig.audit.exists());
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    #[tokio::test]
    async fn secrets_stay_out_of_the_audit_log() {
        let mut rig = rig("s").await;
        let c = direct(&mut rig, human(None)).await;
        call(
            &c,
            "ssh_exec",
            exec("un", "PGPASSWORD=hunter2 psql -c 'select 1'"),
        )
        .await
        .unwrap();
        let text = std::fs::read_to_string(&rig.audit).unwrap();
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains("PGPASSWORD=***"), "{text}");
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    #[tokio::test]
    async fn audit_off_writes_nothing() {
        let mut rig = rig("o").await;
        let inv = std::fs::read_to_string(rig.owner.inventory.path()).unwrap();
        std::fs::write(
            rig.owner.inventory.path(),
            inv.replace("confirm = \"never\"", "confirm = \"never\"\naudit = false"),
        )
        .unwrap();
        let c = direct(&mut rig, human(None)).await;
        call(&c, "ssh_exec", exec("un", "uptime")).await.unwrap();
        assert!(!rig.audit.exists());
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    // ── host keys (ADR section 4) ──

    const HK_SERVERS: &str = r#"
[servers.un]
mode = "unrestricted"
confirm = "never"

[servers.ro]
mode = "readonly"
"#;

    fn hk(action: &str, server: &str) -> Value {
        json!({"action": action, "server": server})
    }

    #[tokio::test]
    async fn unknown_host_is_refused_until_accepted_with_its_fingerprint() {
        let (port, counters) = start_server().await;
        let mut rig = rig_with("hku", HK_SERVERS, port, counters, false);
        let own = rig.owner.known_hosts.own.clone();
        let c = direct(&mut rig, human(None)).await;
        let fp = known_hosts::fingerprint(&test_host_key(TEST_SEED));

        let e = call(&c, "ssh_exec", exec("un", "uptime"))
            .await
            .unwrap_err();
        assert!(e.contains("is unknown"), "{e}");
        assert!(e.contains(&fp), "{e}");
        assert!(e.contains(&format!("[127.0.0.1]:{port}")), "{e}");
        assert!(e.contains("ssh_host_key"), "{e}");
        assert_eq!(execs(&rig), 0, "refused before authentication");

        let out = call(&c, "ssh_host_key", hk("show", "un")).await.unwrap();
        assert!(out.contains(&fp), "{out}");
        let out = call(&c, "ssh_host_key", hk("verify", "un")).await.unwrap();
        assert!(out.contains("\"status\": \"unknown\""), "{out}");

        // readonly: accept and remove are refused by the policy.
        let mut accept_ro = hk("accept", "ro");
        accept_ro["fingerprint"] = json!(fp);
        let e = call(&c, "ssh_host_key", accept_ro).await.unwrap_err();
        assert!(e.starts_with("policy: ro (readonly):"), "{e}");
        let e = call(&c, "ssh_host_key", hk("remove", "ro"))
            .await
            .unwrap_err();
        assert!(e.contains("readonly"), "{e}");

        // A wrong fingerprint saves nothing.
        let mut wrong = hk("accept", "un");
        wrong["fingerprint"] = json!(known_hosts::fingerprint(&test_host_key(8)));
        let e = call(&c, "ssh_host_key", wrong).await.unwrap_err();
        assert!(e.contains("fingerprint mismatch"), "{e}");
        assert!(!own.exists());
        let e = call(&c, "ssh_host_key", hk("accept", "un"))
            .await
            .unwrap_err();
        assert!(e.contains("`fingerprint` is required"), "{e}");

        // The right fingerprint saves the key; the server then connects.
        let mut right = hk("accept", "un");
        right["fingerprint"] = json!(fp.trim_start_matches("SHA256:"));
        let out = call(&c, "ssh_host_key", right).await.unwrap();
        assert!(out.contains("\"saved\""), "{out}");
        let text = std::fs::read_to_string(&own).unwrap();
        assert!(
            text.starts_with(&format!("[127.0.0.1]:{port} ssh-ed25519 ")),
            "{text}"
        );
        assert!(call(&c, "ssh_exec", exec("un", "uptime")).await.is_ok());
        let out = call(&c, "ssh_host_key", hk("verify", "un")).await.unwrap();
        assert!(out.contains("\"status\": \"known\""), "{out}");
        let out = call(&c, "ssh_host_key", json!({"action": "list"}))
            .await
            .unwrap();
        assert!(out.contains(&fp), "{out}");

        let out = call(&c, "ssh_host_key", hk("remove", "un")).await.unwrap();
        assert!(out.contains(&format!("[127.0.0.1]:{port}")), "{out}");
        assert_eq!(std::fs::read_to_string(&own).unwrap(), "");

        // Calls are audited like any other.
        let lines = audit_lines(&rig);
        assert!(lines.iter().any(|l| l["tool"] == "ssh_host_key"
            && l["action"] == "accept"
            && l["decision"] == "deny"));
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    #[tokio::test]
    async fn changed_host_key_is_refused() {
        // The server presents key 8; ssh-mcp's file has key 7 for it.
        let (port, counters) = start_server_with_key(8).await;
        let mut rig = rig_with("hkc", HK_SERVERS, port, counters, true);
        let c = direct(&mut rig, human(None)).await;
        let new_fp = known_hosts::fingerprint(&test_host_key(8));

        let e = call(&c, "ssh_exec", exec("un", "uptime"))
            .await
            .unwrap_err();
        assert!(e.contains("HOST KEY CHANGED"), "{e}");
        assert!(e.contains(&new_fp), "{e}");
        assert!(
            e.contains(&format!("{}:1", rig.owner.known_hosts.own.display())),
            "{e}"
        );
        assert_eq!(execs(&rig), 0);

        // accept does not replace a key of the same type.
        let mut accept = hk("accept", "un");
        accept["fingerprint"] = json!(new_fp);
        let e = call(&c, "ssh_host_key", accept.clone()).await.unwrap_err();
        assert!(e.contains("action=\"remove\" first"), "{e}");
        call(&c, "ssh_host_key", hk("remove", "un")).await.unwrap();
        call(&c, "ssh_host_key", accept).await.unwrap();
        assert!(call(&c, "ssh_exec", exec("un", "uptime")).await.is_ok());
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    #[tokio::test]
    async fn changed_key_in_user_known_hosts_cannot_be_accepted() {
        let (port, counters) = start_server_with_key(8).await;
        let mut rig = rig_with("hkx", HK_SERVERS, port, counters, false);
        known_hosts::append(
            &rig.dir.join("user_known_hosts"),
            &format!("[127.0.0.1]:{port}"),
            &test_host_key(TEST_SEED),
            false,
        )
        .unwrap();
        let c = direct(&mut rig, human(None)).await;
        let mut accept = hk("accept", "un");
        accept["fingerprint"] = json!(known_hosts::fingerprint(&test_host_key(8)));
        let e = call(&c, "ssh_host_key", accept).await.unwrap_err();
        assert!(e.contains("ssh-keygen -R"), "{e}");
        assert!(!rig.owner.known_hosts.own.exists());
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    #[tokio::test]
    async fn hashed_and_bracketed_names_from_ssh_config_files_are_read() {
        let (port, counters) = start_server().await;
        let mut rig = rig_with("hkh", HK_SERVERS, port, counters, false);
        // UserKnownHostsFile of the test ssh config, hashed as with
        // HashKnownHosts yes.
        known_hosts::append(
            &rig.dir.join("user_known_hosts"),
            &format!("[127.0.0.1]:{port}"),
            &test_host_key(TEST_SEED),
            true,
        )
        .unwrap();
        let text = std::fs::read_to_string(rig.dir.join("user_known_hosts")).unwrap();
        assert!(text.starts_with("|1|"), "{text}");
        let c = direct(&mut rig, human(None)).await;
        assert!(call(&c, "ssh_exec", exec("un", "uptime")).await.is_ok());
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    #[tokio::test]
    async fn revoked_key_in_the_global_file_is_refused() {
        let (port, counters) = start_server().await;
        let mut rig = rig_with("hkr", HK_SERVERS, port, counters, true);
        let key = test_host_key(TEST_SEED).to_openssh().unwrap();
        std::fs::write(
            rig.dir.join("global_known_hosts"),
            format!("@revoked\t[127.0.0.1]:*,!other {key}\n"),
        )
        .unwrap();
        let c = direct(&mut rig, human(None)).await;
        let e = call(&c, "ssh_exec", exec("un", "uptime"))
            .await
            .unwrap_err();
        assert!(e.contains("@revoked"), "{e}");
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    #[tokio::test]
    async fn accept_new_learns_a_new_host_and_refuses_a_changed_one() {
        let servers = "\n[servers.an]\nmode = \"unrestricted\"\nhost_key = \"accept-new\"\n";
        let (port, counters) = start_server().await;
        let mut rig = rig_with("hkn", servers, port, counters, false);
        let c = direct(&mut rig, human(None)).await;
        assert!(call(&c, "ssh_exec", exec("an", "uptime")).await.is_ok());
        let text = std::fs::read_to_string(&rig.owner.known_hosts.own).unwrap();
        assert!(text.contains(&format!("[127.0.0.1]:{port}")), "{text}");
        let lines = audit_lines(&rig);
        assert!(lines
            .iter()
            .any(|l| l["phase"] == "host_key" && l["event"] == "learned"));
        std::fs::remove_dir_all(&rig.dir).ok();

        let (port, counters) = start_server_with_key(8).await;
        let mut rig = rig_with("hkn2", servers, port, counters, true);
        let c = direct(&mut rig, human(None)).await;
        let e = call(&c, "ssh_exec", exec("an", "uptime"))
            .await
            .unwrap_err();
        assert!(e.contains("HOST KEY CHANGED"), "{e}");
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    #[tokio::test]
    async fn accept_any_connects_and_is_audited() {
        let servers = "\n[servers.aa]\nmode = \"unrestricted\"\nhost_key = \"accept-any\"\n";
        let (port, counters) = start_server_with_key(8).await;
        let mut rig = rig_with("hka", servers, port, counters, true);
        let c = direct(&mut rig, human(None)).await;
        assert!(call(&c, "ssh_exec", exec("aa", "uptime")).await.is_ok());
        let lines = audit_lines(&rig);
        let l = lines
            .iter()
            .find(|l| l["phase"] == "host_key")
            .expect("host_key line");
        assert_eq!(l["event"], "unchecked");
        assert_eq!(l["status"], "changed");
        std::fs::remove_dir_all(&rig.dir).ok();
    }

    // ── Postgres (issue #25) ──

    /// A throwaway Postgres in a temporary directory, with password auth.
    struct TestPg {
        dir: PathBuf,
        bin: PathBuf,
    }

    const PG_PASSWORD: &str = "s3cret-pg-pw";

    impl TestPg {
        /// `None` when `initdb` is not installed.
        fn start() -> Option<Self> {
            let bin = pg_bin()?;
            // A short path: a Unix socket path is limited to ~100 bytes.
            let dir = PathBuf::from(format!(
                "/tmp/smpg-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            ));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("pw"), PG_PASSWORD).unwrap();
            let run = |cmd: &str, args: &[&str]| {
                let out = std::process::Command::new(bin.join(cmd))
                    .args(args)
                    .env("PGPASSWORD", PG_PASSWORD)
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "{cmd} {args:?}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            };
            let data = dir.join("data");
            let (d, sock) = (data.to_str().unwrap(), dir.to_str().unwrap());
            let pwfile = format!("--pwfile={}", dir.join("pw").display());
            run(
                "initdb",
                &[
                    "-D",
                    d,
                    "-U",
                    "postgres",
                    "-A",
                    "scram-sha-256",
                    &pwfile,
                    "--no-locale",
                    "-E",
                    "UTF8",
                ],
            );
            let opts = format!("-k {sock} -c listen_addresses='' -p 5432");
            let log = dir.join("log");
            run(
                "pg_ctl",
                &[
                    "-D",
                    d,
                    "-o",
                    &opts,
                    "-l",
                    log.to_str().unwrap(),
                    "-w",
                    "start",
                ],
            );
            let pg = TestPg {
                dir: dir.clone(),
                bin: bin.clone(),
            };
            let psql = |db: &str, sql: &str| {
                run(
                    "psql",
                    &[
                        "-X",
                        "-q",
                        "-v",
                        "ON_ERROR_STOP=1",
                        "-h",
                        sock,
                        "-U",
                        "postgres",
                        "-d",
                        db,
                        "-c",
                        sql,
                    ],
                );
            };
            psql("postgres", "CREATE DATABASE app");
            psql(
                "app",
                "CREATE TABLE items (id int, name text, updated_at timestamptz DEFAULT now());
                 INSERT INTO items (id, name) VALUES (1, 'one'), (2, 'two, \"2\"'), (3, 'three');
                 CREATE TABLE secret_table (x int);
                 CREATE FUNCTION bump() RETURNS int LANGUAGE sql
                   AS 'INSERT INTO items (id, name) VALUES (99, ''x'') RETURNING 1';",
            );
            Some(pg)
        }
    }

    impl Drop for TestPg {
        fn drop(&mut self) {
            let _ = std::process::Command::new(self.bin.join("pg_ctl"))
                .args([
                    "-D",
                    self.dir.join("data").to_str().unwrap(),
                    "-m",
                    "immediate",
                    "stop",
                ])
                .output();
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    /// Directory of `initdb`: PATH, Homebrew, Debian/Ubuntu.
    fn pg_bin() -> Option<PathBuf> {
        let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();
        dirs.push("/opt/homebrew/bin".into());
        dirs.push("/usr/local/bin".into());
        if let Ok(rd) = std::fs::read_dir("/usr/lib/postgresql") {
            dirs.extend(rd.flatten().map(|e| e.path().join("bin")));
        }
        dirs.into_iter().find(|d| d.join("initdb").is_file())
    }

    #[tokio::test]
    async fn postgres_list_query_and_dump() {
        let Some(pg) = TestPg::start() else {
            eprintln!("SKIP postgres_list_query_and_dump: initdb is not installed");
            return;
        };
        // A fake `kubectl` that runs the command after `--` in place, and
        // names one pod for `get pod`.
        let fake = pg.dir.join("bin");
        std::fs::create_dir_all(&fake).unwrap();
        std::fs::write(
            fake.join("kubectl"),
            "#!/bin/sh\ncase \" $* \" in *' get pod '*) echo pod/pg-0; exit 0;; esac\n\
             while [ \"$1\" != -- ]; do shift; done; shift; exec \"$@\"\n",
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(fake.join("kubectl"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        // `bash -c` of the test server finds psql and kubectl on PATH. The
        // fake is in a per-test directory, so it shadows nothing else.
        super::tests::prepend_path(&[&fake, &pg.bin]);
        let (port, counters) = super::tests::start_shell_server().await;
        let sock = pg.dir.display().to_string();
        let servers = format!(
            r#"
[servers.pgr]
mode = "readonly"
deny_patterns = ['(?i)secret_table']
postgres = {{ host = "{sock}", port = 5432, user = "postgres", database = "app" }}

[servers.pgw]
mode = "unrestricted"
confirm = "never"
postgres = {{ host = "{sock}", user = "postgres", database = "app", port = 5432 }}

[servers.pgk]
mode = "readonly"
postgres = {{ exec = "kubectl", namespace = "db", selector = "app=pg", container = "pg", host = "{sock}", port = 5432, user = "postgres", database = "app" }}

[servers.nopg]
mode = "unrestricted"
"#
        );
        let mut rig = rig_with("pg", &servers, port, counters, true);
        for s in ["PGR", "PGW", "PGK"] {
            std::env::set_var(format!("SSH_MCP_{s}_PG_PASSWORD"), PG_PASSWORD);
        }
        let c = direct(&mut rig, human(None)).await;

        // db_list: databases, then tables.
        let dbs = call(&c, "db_list", json!({"server": "pgr"})).await.unwrap();
        assert!(dbs.lines().any(|l| l == "app"), "{dbs}");
        let tables = call(&c, "db_list", json!({"server": "pgr", "database": "app"}))
            .await
            .unwrap();
        assert!(tables.lines().any(|l| l == "public.items"), "{tables}");

        // The same through `kubectl exec`, password piped into the pod.
        let out = call(
            &c,
            "db_query",
            json!({"server": "pgk", "query": "SELECT name FROM items WHERE id = 1"}),
        )
        .await
        .unwrap();
        assert_eq!(out, "name\none\n(1 rows)");

        // db_query: CSV with a row count; the limit cuts.
        let q = |query: &str, limit: Option<u32>| {
            let mut a = json!({"server": "pgr", "query": query});
            if let Some(l) = limit {
                a["limit"] = json!(l);
            }
            a
        };
        let out = call(
            &c,
            "db_query",
            q("SELECT id, name FROM items ORDER BY id", None),
        )
        .await
        .unwrap();
        assert_eq!(
            out, "id,name\n1,one\n2,\"two, \"\"2\"\"\"\n3,three\n(3 rows)",
            "{out}"
        );
        let out = call(
            &c,
            "db_query",
            q("SELECT id FROM items ORDER BY id;", Some(2)),
        )
        .await
        .unwrap();
        assert!(out.starts_with("id\n1\n2\n("), "{out}");
        assert!(out.contains("2 rows shown"), "{out}");

        // The check refuses before anything runs.
        let before = execs(&rig);
        let e = call(&c, "db_query", q("SELECT 1; DELETE FROM items", None))
            .await
            .unwrap_err();
        assert!(e.contains("one statement"), "{e}");
        // deny_patterns see the SQL even for an R call.
        let e = call(&c, "db_query", q("SELECT * FROM secret_table", None))
            .await
            .unwrap_err();
        assert!(e.contains("deny_patterns"), "{e}");
        // db_dump is W: refused in readonly.
        let dump = |server: &str, file: &std::path::Path| json!({"server": server, "outputPath": file.display().to_string()});
        let file = pg.dir.join("app.dump");
        let e = call(&c, "db_dump", dump("pgr", &file)).await.unwrap_err();
        assert!(e.contains("readonly"), "{e}");
        // No postgres table: a clear refusal.
        let e = call(&c, "db_list", json!({"server": "nopg"}))
            .await
            .unwrap_err();
        assert!(e.contains("[servers.nopg.postgres]"), "{e}");
        assert_eq!(execs(&rig), before);

        // READ ONLY is the second line: a function that writes passes the
        // word check and is stopped by Postgres.
        let e = call(&c, "db_query", q("SELECT bump()", None))
            .await
            .unwrap_err();
        assert!(e.contains("read-only transaction"), "{e}");
        let out = call(&c, "db_query", q("SELECT count(*) AS n FROM items", None))
            .await
            .unwrap();
        assert!(out.starts_with("n\n3\n"), "{out}");

        // db_dump writes a new file and never overwrites it.
        let out = call(&c, "db_dump", dump("pgw", &file)).await.unwrap();
        assert!(out.contains("app.dump"), "{out}");
        assert!(std::fs::metadata(&file).unwrap().len() > 0);
        let e = call(&c, "db_dump", dump("pgw", &file)).await.unwrap_err();
        assert!(e.contains("exit_code"), "{e}");

        // The password reaches Postgres (scram auth passed) but not the
        // audit log.
        let audit = std::fs::read_to_string(&rig.audit).unwrap();
        assert!(!audit.contains(PG_PASSWORD), "{audit}");
        assert!(audit.contains("IFS= read -r PGPASSWORD"), "{audit}");
        let lines = audit_lines(&rig);
        assert!(lines
            .iter()
            .any(|l| l["tool"] == "db_query" && l["class"] == "R" && l["decision"] == "allow"));

        // Without the password the same call fails to authenticate.
        std::env::remove_var("SSH_MCP_PGR_PG_PASSWORD");
        let e = call(&c, "db_list", json!({"server": "pgr"}))
            .await
            .unwrap_err();
        assert!(e.contains("password"), "{e}");
        std::fs::remove_dir_all(&rig.dir).ok();
    }
}
