//! Single-owner broker so multiple `ssh-mcp` instances (one spawned per MCP
//! client) cooperate and share one set of live SSH connections.
//!
//! On startup each instance tries to own a per-machine rendezvous endpoint:
//! - **Windows:** a named pipe (`\\.\pipe\ssh-mcp-broker-v1`).
//! - **Unix (Linux/macOS):** a Unix domain socket `broker-v1.sock` in a
//!   private directory `ssh-mcp-<uid>` (mode 0700) under `$XDG_RUNTIME_DIR`,
//!   falling back to the temp dir. When that path is longer than `sun_path`
//!   allows, the directory moves to `/tmp/ssh-mcp-<uid>`. The socket itself
//!   is 0600.
//!
//! The winner is the **owner**: it holds the real connection registries (all
//! live SSH connections) and serves the endpoint to
//! peers. Each connecting peer gets a full MCP server bound to the *same*
//! Arc-backed state, so `ssh_connect` in one client and `ssh_exec` from another
//! operate on the same connection. The losers are **proxies**: they open the
//! endpoint as an MCP *client* and the stdio-facing server forwards every
//! `tools/call` to the owner. Tool *schemas* are identical across processes
//! (same binary), so `tools/list` is always answered locally.
//!
//! **Re-election.** A proxy that finds the owner gone (the socket closed, or a
//! forwarded call failed in transport) runs the startup election again; see
//! [`ProxyLink`]. Exactly one process wins: on Unix the election runs under an
//! exclusive lock file next to the socket, on Windows `first_pipe_instance`
//! is atomic. The winner serves the endpoint and runs later calls locally,
//! policy included; the others reconnect to it as proxies.
//!
//! On a platform with neither transport, every instance is a standalone owner.

use crate::server::SshMcpServer;

#[cfg(windows)]
pub const DEFAULT_PIPE: &str = r"\\.\pipe\ssh-mcp-broker-v1";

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
pub struct OwnerListener(tokio::net::windows::named_pipe::NamedPipeServer);
#[cfg(unix)]
pub struct OwnerListener(pub(crate) tokio::net::UnixListener);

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
/// returning the client peer used to forward calls. `stdio` is the proxy's
/// cell for its stdio peer; it survives re-elections. The running client
/// task is kept alive until the owner closes the stream.
#[cfg(any(windows, unix))]
pub(crate) async fn handshake_client<S>(
    stream: S,
    stdio: StdioPeer,
) -> Option<rmcp::Peer<rmcp::RoleClient>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    use rmcp::ServiceExt;
    let client = ProxyClient { stdio };
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, client.serve(stream)).await {
        Ok(Ok(running)) => {
            let peer = running.peer().clone();
            tokio::spawn(async move {
                let _ = running.waiting().await;
            });
            Some(peer)
        }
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

/// How long a proxy waits for the owner's `initialize` answer.
#[cfg(any(windows, unix))]
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The rendezvous endpoint: a socket path on Unix, a pipe name on Windows.
#[cfg(any(windows, unix))]
pub type Addr = std::path::PathBuf;

/// The result of one election round at an endpoint.
#[cfg(any(windows, unix))]
pub(crate) enum Role {
    Owner(OwnerListener),
    Proxy(rmcp::Peer<rmcp::RoleClient>),
    /// Neither bind nor connect worked; the reason is already logged.
    Standalone,
}

/// Elect at the platform endpoint (see the module docs).
#[cfg(any(windows, unix))]
pub async fn elect() -> Election {
    match endpoint() {
        Ok(addr) => elect_at(addr).await,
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

/// Elect at `addr`. Tests pass a socket in a temporary directory.
#[cfg(any(windows, unix))]
pub async fn elect_at(addr: Addr) -> Election {
    let stdio = StdioPeer::default();
    match elect_round(&addr, &stdio).await {
        Role::Owner(l) => Election::Owner(l),
        Role::Proxy(peer) => {
            Election::Proxy(std::sync::Arc::new(ProxyLink::new(addr, stdio, peer)))
        }
        Role::Standalone => Election::OwnerLocal,
    }
}

/// A proxy's link to the owner, with re-election (issue #20).
///
/// The link notices that the owner is gone in two ways: the client task of
/// the socket ended (`is_transport_closed`), or a forwarded call failed in
/// transport. It then runs the startup election again, under the same lock.
/// When this process wins, it spawns [`serve_owner`] with an owner copy of
/// its own server and runs this and every later call locally through
/// `guarded_call`, so the policy is checked here as in any owner (ADR 2.5).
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
    state: tokio::sync::Mutex<LinkState>,
}

#[cfg(any(windows, unix))]
enum LinkState {
    /// Forwarding to the owner over this peer.
    Proxy(rmcp::Peer<rmcp::RoleClient>),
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
    pub fn new(addr: Addr, stdio: StdioPeer, peer: rmcp::Peer<rmcp::RoleClient>) -> Self {
        Self {
            addr,
            stdio,
            state: tokio::sync::Mutex::new(LinkState::Proxy(peer)),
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
            LinkState::Proxy(peer) => peer.is_transport_closed(),
            LinkState::Lost => true,
            LinkState::Owner => false,
        }
    }

    /// The peer to forward to, or `None` when calls run locally. Runs the
    /// election when the owner is gone. `make_owner` builds the server that
    /// serves the endpoint if this process wins.
    async fn route(&self, make_owner: &MakeOwner<'_>) -> Option<rmcp::Peer<rmcp::RoleClient>> {
        let mut state = self.state.lock().await;
        match &*state {
            LinkState::Owner => return None,
            LinkState::Proxy(peer) if !peer.is_transport_closed() => return Some(peer.clone()),
            _ => {}
        }
        tracing::warn!(endpoint = %self.addr.display(), "ssh-mcp: broker owner is gone; electing a new one");
        match elect_round(&self.addr, &self.stdio).await {
            Role::Proxy(peer) => {
                tracing::info!(endpoint = %self.addr.display(), "ssh-mcp: PROXY to the new broker owner");
                *state = LinkState::Proxy(peer.clone());
                Some(peer)
            }
            Role::Owner(listener) => {
                tracing::info!(endpoint = %self.addr.display(), "ssh-mcp: took over as BROKER OWNER");
                tokio::spawn(serve_owner(listener, make_owner()));
                *state = LinkState::Owner;
                None
            }
            Role::Standalone => {
                tracing::error!(
                    "ssh-mcp: re-election failed; this process runs standalone from now on \
                     (its connections are not shared)"
                );
                *state = LinkState::Owner;
                None
            }
        }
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

    async fn mark_lost(&self) {
        let mut state = self.state.lock().await;
        if matches!(*state, LinkState::Proxy(_)) {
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
            let Some(peer) = self.route(make_owner).await else {
                return Forwarded::Local(request);
            };
            let req = ClientRequest::CallToolRequest(CallToolRequest::new(request.clone()));
            let sent = peer
                .send_request_with_option(req, PeerRequestOptions::no_options())
                .await;
            let outcome = match sent {
                // Never entered the socket.
                Err(_) => Err(()),
                Ok(handle) => match self.await_owner(handle, &peer, context).await {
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
            self.mark_lost().await;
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
fn endpoint() -> Result<Addr, String> {
    Ok(Addr::from(DEFAULT_PIPE))
}

#[cfg(windows)]
pub(crate) async fn elect_round(addr: &Addr, stdio: &StdioPeer) -> Role {
    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};

    match ServerOptions::new().first_pipe_instance(true).create(addr) {
        Ok(server) => {
            tracing::info!(
                pipe = %addr.display(),
                "ssh-mcp: BROKER OWNER (holds connections, serves peers)"
            );
            Role::Owner(OwnerListener(server))
        }
        Err(_) => {
            for _ in 0..40 {
                if let Ok(client) = ClientOptions::new().open(addr) {
                    if let Some(peer) = handshake_client(client, stdio.clone()).await {
                        tracing::info!(pipe = %addr.display(), "ssh-mcp: PROXY to existing broker");
                        return Role::Proxy(peer);
                    }
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            tracing::warn!("ssh-mcp: no broker reachable; running standalone owner");
            Role::Standalone
        }
    }
}

#[cfg(windows)]
pub async fn serve_owner(listener: OwnerListener, owner: SshMcpServer) {
    use rmcp::ServiceExt;
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut server = listener.0;
    // Peer tasks end with the accept loop.
    let mut peers = tokio::task::JoinSet::new();
    loop {
        if let Err(e) = server.connect().await {
            tracing::warn!(error = %e, "broker: pipe accept failed");
            break;
        }
        let next = match ServerOptions::new().create(DEFAULT_PIPE) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "broker: could not create next pipe instance");
                break;
            }
        };
        let conn = std::mem::replace(&mut server, next);
        let peer_server = owner.clone();
        while peers.try_join_next().is_some() {}
        peers.spawn(async move {
            match peer_server.serve(conn).await {
                Ok(running) => {
                    let _ = running.waiting().await;
                }
                Err(e) => tracing::warn!(error = %e, "broker: peer service ended"),
            }
        });
    }
}

// ---- Unix (Linux/macOS): domain-socket broker -----------------------------

#[cfg(unix)]
const SOCKET_NAME: &str = "broker-v1.sock";

/// The socket path for this user: see the module docs.
#[cfg(unix)]
fn endpoint() -> Result<Addr, String> {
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

/// `<base>/ssh-mcp-<uid>/broker-v1.sock`, or `/tmp/ssh-mcp-<uid>/...` when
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
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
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

/// One election round at `path`, under the election lock: attach to a live
/// owner, or clear a stale socket and bind it.
#[cfg(unix)]
pub(crate) async fn elect_round(path: &Addr, stdio: &StdioPeer) -> Role {
    use tokio::net::UnixStream;

    let fail = |e: String| {
        tracing::error!(
            socket = %path.display(),
            error = %e,
            "ssh-mcp: broker election failed; running standalone owner \
             (connections are not shared with other ssh-mcp processes)"
        );
        Role::Standalone
    };
    if let Some(dir) = path.parent() {
        if let Err(e) = private_dir(dir) {
            return fail(e);
        }
    }
    let _lock = match ElectionLock::acquire(path).await {
        Ok(l) => l,
        Err(e) => return fail(e),
    };

    // A live owner is listening: attach as a proxy.
    if let Ok(stream) = UnixStream::connect(path).await {
        if let Some(peer) = handshake_client(stream, stdio.clone()).await {
            tracing::info!(socket = %path.display(), "ssh-mcp: PROXY to existing broker");
            return Role::Proxy(peer);
        }
    }

    // No live owner. Clear a stale socket left by a dead owner and bind.
    let _ = std::fs::remove_file(path);
    match bind_private(path) {
        Ok(listener) => {
            tracing::info!(socket = %path.display(), "ssh-mcp: BROKER OWNER (holds connections, serves peers)");
            Role::Owner(OwnerListener(listener))
        }
        Err(e) => fail(format!("cannot bind: {e}")),
    }
}

#[cfg(unix)]
pub async fn serve_owner(listener: OwnerListener, owner: SshMcpServer) {
    use rmcp::ServiceExt;

    let listener = listener.0;
    // Peer tasks end with the accept loop: stopping the owner closes every
    // proxy's socket, and the proxies elect again.
    let mut peers = tokio::task::JoinSet::new();
    loop {
        match listener.accept().await {
            Ok((stream, _addr)) => {
                let peer_server = owner.clone();
                while peers.try_join_next().is_some() {}
                peers.spawn(async move {
                    match peer_server.serve(stream).await {
                        Ok(running) => {
                            let _ = running.waiting().await;
                        }
                        Err(e) => tracing::warn!(error = %e, "broker: peer service ended"),
                    }
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "broker: socket accept failed");
                break;
            }
        }
    }
}

// ---- Platforms with neither transport -------------------------------------

#[cfg(not(any(windows, unix)))]
pub async fn elect() -> Election {
    Election::OwnerLocal
}
