//! Single-owner broker so multiple `ssh-mcp` instances (one spawned per MCP
//! client) cooperate and share one set of live SSH connections.
//!
//! The **owner** is a process of its own, `ssh-mcp daemon` (ADR 0002, see
//! [`crate::daemon`]). It holds all live SSH connections and serves a
//! per-machine rendezvous endpoint:
//! - **Windows:** a named pipe (`\\.\pipe\ssh-mcp-broker-v2`).
//! - **Unix (Linux/macOS):** a Unix domain socket `broker-v2.sock` in a
//!   private directory `ssh-mcp-<uid>` (mode 0700) under `$XDG_RUNTIME_DIR`,
//!   falling back to the temp dir. When that path is longer than `sun_path`
//!   allows, the directory moves to `/tmp/ssh-mcp-<uid>`. The socket itself
//!   is 0600.
//!
//! `v1` was the endpoint of versions up to 0.2.0, whose owner cannot give it
//! up. With another name old and new processes run side by side.
//!
//! The processes of the chats are **proxies**: they open the endpoint as an
//! MCP *client* and forward every `tools/call` to the owner. Each proxy gets a
//! full MCP server bound to the *same* Arc-backed state, so `ssh_connect` in
//! one client and `ssh_exec` from another operate on the same connection.
//! `tools/list` is always answered locally.
//!
//! **Election.** A proxy that finds no owner, at startup or later, starts the
//! daemon; see [`ProxyLink`]. It does so under a lock, so two proxies start
//! one daemon. An owner with an older version gives up the endpoint and a new
//! daemon takes it. If the daemon does not start, the proxy becomes the owner
//! itself.
//!
//! On a platform with neither transport, every instance is a standalone owner.

use crate::server::SshMcpServer;

#[cfg(windows)]
const DEFAULT_PIPE: &str = r"\\.\pipe\ssh-mcp-broker-v2";

/// The outcome of broker election, used by `main` to build the server.
pub enum Election {
    /// Standalone owner with no cross-process sharing (no broker transport).
    OwnerLocal,
    /// This instance owns the broker; carries the platform listener so the
    /// accept loop can be spawned once the server is built.
    #[cfg(any(windows, unix))]
    Owner(OwnerListener),
    /// This instance forwards tool calls to an existing owner.
    #[cfg(any(windows, unix))]
    Proxy(std::sync::Arc<ProxyLink>),
}

/// Opaque wrapper over the platform's accept endpoint, so `main` stays
/// platform-neutral.
#[cfg(windows)]
pub struct OwnerListener {
    addr: Addr,
    next: tokio::net::windows::named_pipe::NamedPipeServer,
}
#[cfg(unix)]
pub struct OwnerListener {
    listener: tokio::net::UnixListener,
    /// The socket's path and what identifies the file there.
    place: Option<(Addr, (u64, u64))>,
}

/// The stdio peer of a proxy process: the MCP client (Claude Code, T3, …)
/// that started it. Filled once the stdio side has initialized.
pub type StdioPeer = std::sync::Arc<std::sync::OnceLock<rmcp::Peer<rmcp::RoleServer>>>;

/// The client handler a proxy uses towards the owner (ADR 0001, 3.3).
///
/// It declares form elicitation and forwards the owner's confirmation
/// requests to the proxy's own stdio client. The proxy connects to the owner
/// before its stdio client has initialized, so the stdio peer is read from a
/// cell that is filled later. When the stdio client cannot be asked (not
/// connected yet, or no form elicitation), the handler declines with
/// [`crate::confirm::PROXY_UNSUPPORTED`] in `_meta`, and the owner refuses
/// the call as `unsupported`.
#[derive(Clone, Default)]
pub struct ProxyClient {
    pub stdio: StdioPeer,
}

impl rmcp::ClientHandler for ProxyClient {
    fn get_info(&self) -> rmcp::model::ClientInfo {
        use rmcp::model::{
            ClientCapabilities, ElicitationCapability, FormElicitationCapability, Implementation,
            InitializeRequestParams,
        };
        let mut caps = ClientCapabilities::default();
        caps.elicitation = Some(ElicitationCapability {
            form: Some(FormElicitationCapability::default()),
            url: None,
        });
        InitializeRequestParams::new(
            caps,
            Implementation::new("ssh-mcp-proxy", env!("CARGO_PKG_VERSION")),
        )
    }

    async fn create_elicitation(
        &self,
        request: rmcp::model::CreateElicitationRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleClient>,
    ) -> Result<rmcp::model::CreateElicitationResult, rmcp::ErrorData> {
        let Some(stdio) = self.stdio.get() else {
            tracing::warn!(
                "broker proxy: confirmation requested before the stdio client connected"
            );
            return Ok(crate::confirm::proxy_unsupported());
        };
        if !crate::confirm::supported(stdio) {
            return Ok(crate::confirm::proxy_unsupported());
        }
        // The owner keeps its own 5-minute limit; this one only stops a
        // forgotten request from hanging the proxy forever.
        let limit = crate::confirm::TIMEOUT + std::time::Duration::from_secs(30);
        match stdio
            .create_elicitation_with_timeout(request, Some(limit))
            .await
        {
            Ok(r) => Ok(r),
            Err(rmcp::service::ServiceError::Timeout { .. }) => Ok(
                rmcp::model::CreateElicitationResult::new(rmcp::model::ElicitationAction::Cancel),
            ),
            Err(e) => Err(rmcp::ErrorData::internal_error(
                format!("broker proxy: forwarding the confirmation failed: {e}"),
                None,
            )),
        }
    }
}

/// Complete the MCP client handshake to the owner over any duplex stream,
/// returning the link used to forward calls. `stdio` is the proxy's cell for
/// its stdio peer; it survives re-elections.
#[cfg(any(windows, unix))]
pub(crate) async fn handshake_client<S>(stream: S, stdio: StdioPeer) -> Option<Link>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    use rmcp::ServiceExt;
    let client = ProxyClient { stdio };
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, client.serve(stream)).await {
        Ok(Ok(running)) => Some(Link {
            peer: running.peer().clone(),
            _running: running,
        }),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "ssh-mcp: proxy handshake to owner failed");
            None
        }
        Err(_) => {
            tracing::warn!("ssh-mcp: proxy handshake to owner timed out");
            None
        }
    }
}

/// An open link to the owner. It closes when this is dropped, so the owner
/// does not count a client that has left.
#[cfg(any(windows, unix))]
pub(crate) struct Link {
    pub peer: rmcp::Peer<rmcp::RoleClient>,
    _running: rmcp::service::RunningService<rmcp::RoleClient, ProxyClient>,
}

#[cfg(any(windows, unix))]
impl Link {
    /// The owner's version.
    fn version(&self) -> String {
        self.peer
            .peer_info()
            .map(|i| i.server_info.version.clone())
            .unwrap_or_default()
    }
}

/// How long a proxy waits for the owner's `initialize` answer.
#[cfg(any(windows, unix))]
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long to wait for the election lock. One round may start a daemon.
#[cfg(any(windows, unix))]
const LOCK_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

/// The rendezvous endpoint: a socket path on Unix, a pipe name on Windows.
#[cfg(any(windows, unix))]
pub type Addr = std::path::PathBuf;

/// The result of one election round at an endpoint.
#[cfg(any(windows, unix))]
pub(crate) enum Role {
    Owner(OwnerListener),
    Proxy(Link),
    /// Neither bind nor connect worked; the reason is already logged.
    Standalone,
}

/// Elect at the platform endpoint (see the module docs).
#[cfg(any(windows, unix))]
pub async fn elect() -> Election {
    // Read now: after an upgrade Linux reports a deleted file.
    let exe = std::env::current_exe()
        .inspect_err(|e| tracing::error!(error = %e, "ssh-mcp: own path unknown; no daemon"))
        .ok();
    match endpoint() {
        Ok(addr) => elect_at(addr, exe).await,
        Err(e) => {
            tracing::error!(
                error = %e,
                "ssh-mcp: no usable broker endpoint; running standalone owner \
                 (connections are not shared with other ssh-mcp processes)"
            );
            Election::OwnerLocal
        }
    }
}

/// Elect at `addr`. `exe` is the program to start as the daemon; without it
/// this process becomes the owner. Tests pass a socket in a temporary
/// directory.
#[cfg(any(windows, unix))]
pub async fn elect_at(addr: Addr, exe: Option<std::path::PathBuf>) -> Election {
    let stdio = StdioPeer::default();
    match elect_round(&addr, &stdio, exe.as_deref()).await {
        Role::Owner(l) => Election::Owner(l),
        Role::Proxy(link) => {
            Election::Proxy(std::sync::Arc::new(ProxyLink::new(addr, stdio, exe, link)))
        }
        Role::Standalone => Election::OwnerLocal,
    }
}

/// How long a new daemon may take until it accepts.
#[cfg(any(windows, unix))]
const LAUNCH_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// One election round at `addr`, under the election lock.
#[cfg(any(windows, unix))]
async fn elect_round(addr: &Addr, stdio: &StdioPeer, exe: Option<&std::path::Path>) -> Role {
    let fail = |e: String| {
        tracing::error!(
            endpoint = %addr.display(),
            error = %e,
            "ssh-mcp: broker election failed; running standalone owner \
             (connections are not shared with other ssh-mcp processes)"
        );
        Role::Standalone
    };
    let _lock = match ElectionLock::acquire(addr).await {
        Ok(l) => l,
        Err(e) => return fail(e),
    };

    if let Some(link) = attach(addr, stdio).await {
        let theirs = link.version();
        if exe.is_none() || !crate::daemon::older(&theirs, crate::VERSION) {
            tracing::info!(endpoint = %addr.display(), "ssh-mcp: PROXY to existing broker");
            return Role::Proxy(link);
        }
        match crate::daemon::release(&link.peer).await {
            Ok(()) => tracing::info!(%theirs, "ssh-mcp: an older owner gave up the endpoint"),
            Err(e) => {
                tracing::warn!(%theirs, error = %e, "ssh-mcp: PROXY to an older owner that keeps the endpoint");
                return Role::Proxy(link);
            }
        }
    }

    if let Some(exe) = exe {
        match start_daemon(exe, addr, stdio).await {
            Ok(link) => return Role::Proxy(link),
            Err(e) => tracing::error!(
                error = %e,
                "ssh-mcp: the daemon did not start; this process holds the connections itself, \
                 and they end with it"
            ),
        }
    }
    match bind_free(addr).await {
        Ok(listener) => {
            tracing::info!(endpoint = %addr.display(), "ssh-mcp: BROKER OWNER (holds connections, serves peers)");
            Role::Owner(listener)
        }
        Err(e) => fail(e),
    }
}

/// Start the daemon and connect to it.
#[cfg(any(windows, unix))]
async fn start_daemon(
    exe: &std::path::Path,
    addr: &Addr,
    stdio: &StdioPeer,
) -> Result<Link, String> {
    crate::daemon::launch(exe, addr).map_err(|e| format!("cannot start {}: {e}", exe.display()))?;
    let deadline = tokio::time::Instant::now() + LAUNCH_LIMIT;
    loop {
        if let Some(link) = attach(addr, stdio).await {
            tracing::info!(endpoint = %addr.display(), "ssh-mcp: PROXY to a new daemon");
            return Ok(link);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("no answer in {} s", LAUNCH_LIMIT.as_secs()));
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// A proxy's link to the owner, with re-election (issue #20).
///
/// The link notices that the owner is gone in two ways: the client task of
/// the socket ended (`is_transport_closed`), or a forwarded call failed in
/// transport. It then runs the startup election again, under the same lock,
/// which starts a new daemon. When that fails, this process becomes the owner:
/// it serves the endpoint with an owner copy of its own server and runs this
/// and every later call locally through `guarded_call`, so the policy is
/// checked here as in any owner (ADR 2.5).
///
/// A call is repeated after the election at most once, and only when it
/// cannot have reached the owner: it never entered the socket, or writing it
/// failed. When the owner went away after the call was written, the result
/// is unknown (ADR 1.6) and the call is not repeated.
#[cfg(any(windows, unix))]
pub struct ProxyLink {
    addr: Addr,
    /// The stdio peer of this process, for forwarded confirmations (ADR 3.3).
    pub stdio: StdioPeer,
    /// The program to start as the daemon.
    exe: Option<std::path::PathBuf>,
    state: tokio::sync::Mutex<LinkState>,
}

#[cfg(any(windows, unix))]
enum LinkState {
    /// Forwarding to the owner over this link. `introduced`: the owner knows
    /// who our client is.
    Proxy {
        link: std::sync::Arc<Link>,
        introduced: bool,
    },
    /// A call could not be written to the owner; elect before the next one.
    Lost,
    /// This process won a re-election, or runs standalone after a failed
    /// one. Calls run locally.
    Owner,
}

/// Builds the owner server this process serves the endpoint with after it
/// wins a re-election.
#[cfg(any(windows, unix))]
pub type MakeOwner<'a> = dyn Fn() -> SshMcpServer + Send + Sync + 'a;

/// What [`ProxyLink::forward`] did with a call.
#[cfg(any(windows, unix))]
pub enum Forwarded {
    /// The owner answered, or the call failed for good.
    Done(Result<rmcp::model::CallToolResult, rmcp::ErrorData>),
    /// This process is the owner now: run the call locally.
    Local(rmcp::model::CallToolRequestParams),
}

#[cfg(any(windows, unix))]
impl ProxyLink {
    pub(crate) fn new(
        addr: Addr,
        stdio: StdioPeer,
        exe: Option<std::path::PathBuf>,
        link: Link,
    ) -> Self {
        Self {
            addr,
            stdio,
            exe,
            state: tokio::sync::Mutex::new(LinkState::Proxy {
                link: link.into(),
                introduced: false,
            }),
        }
    }

    /// True when this process has taken over as owner.
    #[cfg(test)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub async fn is_owner(&self) -> bool {
        matches!(*self.state.lock().await, LinkState::Owner)
    }

    /// True when the socket to the owner has closed and no election ran yet.
    #[cfg(test)]
    pub async fn owner_gone(&self) -> bool {
        match &*self.state.lock().await {
            LinkState::Proxy { link, .. } => link.peer.is_transport_closed(),
            LinkState::Lost => true,
            LinkState::Owner => false,
        }
    }

    /// The link to forward over, or `None` when calls run locally. Runs the
    /// election when the owner is gone. `make_owner` builds the server that
    /// serves the endpoint if this process becomes the owner.
    async fn route(&self, make_owner: &MakeOwner<'_>) -> Option<std::sync::Arc<Link>> {
        let mut state = self.state.lock().await;
        let gone = match &*state {
            LinkState::Owner => return None,
            LinkState::Proxy { link, .. } => link.peer.is_transport_closed(),
            LinkState::Lost => true,
        };
        if gone {
            tracing::warn!(endpoint = %self.addr.display(), "ssh-mcp: broker owner is gone; electing a new one");
            *state = match elect_round(&self.addr, &self.stdio, self.exe.as_deref()).await {
                Role::Proxy(link) => LinkState::Proxy {
                    link: link.into(),
                    introduced: false,
                },
                Role::Owner(listener) => {
                    tokio::spawn(crate::daemon::serve(listener, make_owner(), None));
                    LinkState::Owner
                }
                Role::Standalone => LinkState::Owner,
            };
        }
        let LinkState::Proxy { link, introduced } = &mut *state else {
            return None;
        };
        if !std::mem::replace(introduced, true) {
            let client = self.stdio.get().and_then(|p| p.peer_info());
            let name = client.map(|i| i.client_info.name.clone());
            crate::daemon::introduce(&link.peer, &name.unwrap_or_default()).await;
        }
        Some(link.clone())
    }

    /// The owner's answer, or `Cancelled` when the client cancels the call.
    async fn await_owner(
        &self,
        handle: rmcp::service::RequestHandle<rmcp::RoleClient>,
        peer: &rmcp::Peer<rmcp::RoleClient>,
        context: &rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ServerResult, rmcp::service::ServiceError> {
        let id = handle.id.clone();
        let answer = handle.await_response();
        tokio::pin!(answer);
        tokio::select! {
            r = &mut answer => return r,
            _ = crate::server::cancelled(&context.ct, &context.peer) => {}
        }
        // This also ends `answer` with `Cancelled`.
        let _ = peer
            .notify_cancelled(rmcp::model::CancelledNotificationParam {
                request_id: id,
                reason: Some("cancelled by the client".into()),
            })
            .await;
        answer.await
    }

    async fn mark_lost(&self, lost: &std::sync::Arc<Link>) {
        let mut state = self.state.lock().await;
        // Another call may have found a new owner already.
        if matches!(&*state, LinkState::Proxy { link, .. } if std::sync::Arc::ptr_eq(link, lost)) {
            *state = LinkState::Lost;
        }
    }

    /// Forward `request` to the owner, electing a new one when it is gone.
    /// A cancellation by this process's client goes to the owner too.
    pub async fn forward(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: &rmcp::service::RequestContext<rmcp::RoleServer>,
        make_owner: &MakeOwner<'_>,
    ) -> Forwarded {
        use rmcp::model::{CallToolRequest, ClientRequest, ServerResult};
        use rmcp::service::{PeerRequestOptions, ServiceError};
        use rmcp::ErrorData;

        for attempt in 0..2 {
            let Some(link) = self.route(make_owner).await else {
                return Forwarded::Local(request);
            };
            let peer = &link.peer;
            let req = ClientRequest::CallToolRequest(CallToolRequest::new(request.clone()));
            let sent = peer
                .send_request_with_option(req, PeerRequestOptions::no_options())
                .await;
            let outcome = match sent {
                // Never entered the socket.
                Err(_) => Err(()),
                Ok(handle) => match self.await_owner(handle, peer, context).await {
                    Ok(ServerResult::CallToolResult(r)) => return Forwarded::Done(Ok(r)),
                    Ok(_) => {
                        return Forwarded::Done(Err(ErrorData::internal_error(
                            "broker proxy: unexpected answer from the owner",
                            None,
                        )))
                    }
                    Err(ServiceError::McpError(e)) => return Forwarded::Done(Err(e)),
                    // Writing the call failed: the owner did not read it.
                    Err(ServiceError::TransportSend(_)) => Err(()),
                    // Written, then the owner went away.
                    Err(ServiceError::TransportClosed) => Ok(()),
                    Err(e) => {
                        return Forwarded::Done(Err(ErrorData::internal_error(
                            format!("broker proxy call failed: {e}"),
                            None,
                        )))
                    }
                },
            };
            self.mark_lost(&link).await;
            if outcome.is_ok() {
                return Forwarded::Done(Err(ErrorData::internal_error(
                    format!(
                        "broker: the ssh-mcp owner process went away during `{}`. \
                         The result is unknown: the call may or may not have run. \
                         It was not retried. Check the server state before running it again; \
                         the next call goes to a newly elected owner.",
                        request.name
                    ),
                    None,
                )));
            }
            tracing::warn!(attempt, tool = %request.name, "broker: call did not reach the owner");
        }
        Forwarded::Done(Err(ErrorData::internal_error(
            format!(
                "broker: `{}` did not reach an ssh-mcp owner process, even after a new election; \
                 it did not run",
                request.name
            ),
            None,
        )))
    }
}

// ---- Windows: named-pipe broker -------------------------------------------

#[cfg(windows)]
pub(crate) fn endpoint() -> Result<Addr, String> {
    // For tests.
    let name = std::env::var_os("SSH_MCP_PIPE");
    Ok(name.map_or_else(|| DEFAULT_PIPE.into(), Addr::from))
}

/// The pipe `<endpoint>-lock`, held for one election round: only one process
/// can create its first instance, and Windows removes it with the process.
#[cfg(windows)]
struct ElectionLock(#[allow(dead_code)] tokio::net::windows::named_pipe::NamedPipeServer);

#[cfg(windows)]
impl ElectionLock {
    async fn acquire(addr: &Addr) -> Result<Self, String> {
        let mut name = addr.clone().into_os_string();
        name.push("-lock");
        let deadline = tokio::time::Instant::now() + LOCK_LIMIT;
        loop {
            let first = tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(true)
                .create(&name);
            match first {
                Ok(pipe) => return Ok(Self(pipe)),
                Err(e) if tokio::time::Instant::now() >= deadline => {
                    return Err(format!("cannot get the election lock: {e}"))
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        }
    }
}

/// Connect to a live owner.
#[cfg(windows)]
pub(crate) async fn attach(addr: &Addr, stdio: &StdioPeer) -> Option<Link> {
    use tokio::net::windows::named_pipe::ClientOptions;
    const ERROR_PIPE_BUSY: i32 = 231;
    for _ in 0..40 {
        match ClientOptions::new().open(addr) {
            Ok(client) => return handshake_client(client, stdio.clone()).await,
            // An owner is there, between two instances of its pipe; or an old
            // one that serves its clients and takes no new ones.
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await
            }
            Err(_) => return None,
        }
    }
    None
}

/// Serve `addr`. An older owner may still have instances of this pipe for its
/// clients, so ours need not be the first; the election lock keeps others out.
#[cfg(windows)]
pub(crate) async fn bind_free(addr: &Addr) -> Result<OwnerListener, String> {
    let next = tokio::net::windows::named_pipe::ServerOptions::new()
        .create(addr)
        .map_err(|e| format!("cannot create the pipe: {e}"))?;
    Ok(OwnerListener {
        addr: addr.clone(),
        next,
    })
}

#[cfg(windows)]
impl OwnerListener {
    /// A pipe has its name as long as it is open.
    pub(crate) fn in_place(&self) -> bool {
        true
    }

    /// The next client. Nothing is lost when this future is dropped.
    pub(crate) async fn accept(
        &mut self,
    ) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
        let connected = self.next.connect().await;
        let next = tokio::net::windows::named_pipe::ServerOptions::new().create(&self.addr)?;
        let client = std::mem::replace(&mut self.next, next);
        connected.map(|()| client)
    }
}

// ---- Unix (Linux/macOS): domain-socket broker -----------------------------

#[cfg(unix)]
const SOCKET_NAME: &str = "broker-v2.sock";

/// The socket path for this user: see the module docs.
#[cfg(unix)]
pub(crate) fn endpoint() -> Result<Addr, String> {
    let base = match std::env::var("XDG_RUNTIME_DIR") {
        Ok(dir) if !dir.is_empty() => std::path::PathBuf::from(dir),
        _ => std::env::temp_dir(),
    };
    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    socket_path_in(&base, uid)
}

/// The longest socket path `sun_path` holds (103 on macOS, 107 on Linux).
#[cfg(unix)]
fn max_socket_path() -> usize {
    // SAFETY: sockaddr_un is plain data; all zeroes is a valid value.
    let addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_path.len() - 1
}

/// `<base>/ssh-mcp-<uid>/broker-v2.sock`, or `/tmp/ssh-mcp-<uid>/...` when
/// that is too long for `sun_path`. A too-long path used to make every
/// process a silent standalone owner (#18).
#[cfg(unix)]
pub(crate) fn socket_path_in(base: &std::path::Path, uid: u32) -> Result<Addr, String> {
    let dir = format!("ssh-mcp-{uid}");
    let max = max_socket_path();
    let preferred = base.join(&dir).join(SOCKET_NAME);
    if preferred.as_os_str().len() <= max {
        return Ok(preferred);
    }
    let short = std::path::Path::new("/tmp").join(&dir).join(SOCKET_NAME);
    if short.as_os_str().len() <= max {
        tracing::warn!(
            preferred = %preferred.display(),
            used = %short.display(),
            max,
            "ssh-mcp: broker socket path is too long for sun_path; using the short one"
        );
        return Ok(short);
    }
    Err(format!(
        "broker socket path {} is longer than the {max} bytes sun_path allows",
        preferred.display()
    ))
}

/// Create `dir` with mode 0700, or check an existing one: a real directory
/// (not a link), owned by this user, with no access for others. Other users
/// must not be able to plant a socket where proxies send their calls.
#[cfg(unix)]
pub(crate) fn private_dir(dir: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("cannot create {}: {e}", dir.display())),
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    if !meta.file_type().is_dir() || meta.uid() != uid {
        return Err(format!(
            "{} is not a directory owned by uid {uid}; refusing to use it for the broker socket",
            dir.display()
        ));
    }
    if meta.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot chmod 0700 {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Bind the socket and make it 0600.
#[cfg(unix)]
pub(crate) fn bind_private(path: &std::path::Path) -> std::io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// An exclusive `flock` on `<socket>.lock`, held for one election round, so
/// two processes never both find no owner and both bind.
#[cfg(unix)]
struct ElectionLock(#[allow(dead_code)] std::fs::File);

#[cfg(unix)]
impl ElectionLock {
    async fn acquire(socket: &std::path::Path) -> Result<Self, String> {
        if let Some(dir) = socket.parent() {
            private_dir(dir)?;
        }
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let path = socket.with_extension("lock");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let deadline = tokio::time::Instant::now() + LOCK_LIMIT;
        loop {
            // SAFETY: the descriptor is open for the lifetime of `file`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                return Ok(Self(file));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::WouldBlock {
                return Err(format!("cannot lock {}: {err}", path.display()));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!("timed out waiting for the lock {}", path.display()));
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
}

/// Connect to a live owner.
#[cfg(unix)]
pub(crate) async fn attach(path: &Addr, stdio: &StdioPeer) -> Option<Link> {
    let stream = tokio::net::UnixStream::connect(path).await.ok()?;
    handshake_client(stream, stdio.clone()).await
}

/// Serve `path`, in place of the stale socket of a dead owner. The caller, or
/// the process that started it, holds the election lock.
#[cfg(unix)]
pub(crate) async fn bind_free(path: &Addr) -> Result<OwnerListener, String> {
    let _ = std::fs::remove_file(path);
    bind_private(path)
        .map(OwnerListener::new)
        .map_err(|e| format!("cannot bind: {e}"))
}

#[cfg(unix)]
fn file_id(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.dev(), m.ino()))
}

#[cfg(unix)]
impl OwnerListener {
    pub(crate) fn new(listener: tokio::net::UnixListener) -> Self {
        let path = listener
            .local_addr()
            .ok()
            .and_then(|a| a.as_pathname().map(Addr::from));
        let place = path.and_then(|p| file_id(&p).map(|id| (p, id)));
        Self { listener, place }
    }

    /// Whether clients still find this socket. Its directory can be removed
    /// (systemd does that after the last logout), and another owner can take
    /// the path of one that did not answer.
    pub(crate) fn in_place(&self) -> bool {
        match &self.place {
            Some((path, id)) => file_id(path) == Some(*id),
            None => true,
        }
    }

    /// The next client. Nothing is lost when this future is dropped.
    pub(crate) async fn accept(&mut self) -> std::io::Result<tokio::net::UnixStream> {
        self.listener.accept().await.map(|(stream, _)| stream)
    }
}

// ---- Platforms with neither transport -------------------------------------

#[cfg(not(any(windows, unix)))]
pub async fn elect() -> Election {
    Election::OwnerLocal
}
