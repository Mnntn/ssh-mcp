//! `ssh-mcp daemon`: the process that owns the SSH connections, apart from
//! the chats (ADR 0002).
//!
//! A proxy that finds no owner starts it (see [`launch`]). It leaves the
//! chat's process tree, so it lives on when the chat ends, and exits by itself
//! when nobody needs it (see [`Limits`]).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rmcp::model::{ClientRequest, CustomRequest, CustomResult, ErrorCode, ErrorData, ServerResult};
use rmcp::service::{Peer, PeerRequestOptions, RoleClient, ServiceError};
use serde_json::{json, Value};
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::broker::{self, Addr, OwnerListener};
use crate::server::SshMcpServer;
use crate::VERSION;

/// `0.3.0+1766700000` as numbers that compare in order of age.
fn version_key(v: &str) -> (Vec<u64>, u64) {
    let (version, build) = v.split_once('+').unwrap_or((v, "0"));
    let numbers = version.split('.').map(|n| n.parse().unwrap_or(0));
    (numbers.collect(), build.parse().unwrap_or(0))
}

pub fn older(theirs: &str, ours: &str) -> bool {
    version_key(theirs) < version_key(ours)
}

// ── state shared with the peers ──────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Accepts new clients.
    Open,
    /// A newer version asked for the endpoint.
    Releasing,
    /// The endpoint is free. Clients that are connected are still served.
    Released,
    /// Exit now.
    Stopping,
}

/// What an owner process knows about its clients.
pub struct Life {
    phase: watch::Sender<Phase>,
    clients: AtomicUsize,
    calls: AtomicUsize,
    /// Cancelled when the process is about to exit.
    stop: CancellationToken,
    /// Set in a daemon. The process of a chat that serves the endpoint itself
    /// cannot be stopped by others.
    daemon: OnceLock<()>,
}

impl Default for Life {
    fn default() -> Self {
        Self {
            phase: watch::Sender::new(Phase::Open),
            clients: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
            stop: CancellationToken::new(),
            daemon: OnceLock::new(),
        }
    }
}

/// Counts one running call.
pub struct Call(Arc<Life>);

impl Drop for Call {
    fn drop(&mut self) {
        self.0.calls.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Life {
    pub fn call(self: &Arc<Self>) -> Call {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Call(self.clone())
    }

    /// Wait until the process is about to exit.
    pub async fn stopped(&self) {
        self.stop.cancelled().await
    }
}

// ── requests between ssh-mcp processes ───────────────────────────────────────

/// Free the endpoint for a newer version; answered when it is free.
const RELEASE: &str = "ssh-mcp/release";
/// Exit.
const STOP: &str = "ssh-mcp/stop";
const STATUS: &str = "ssh-mcp/status";
/// Who the proxy's own client is: `{"name", "authSock"}`.
const CLIENT: &str = "ssh-mcp/client";

/// Limit for the answer to one of these requests.
const ASK_LIMIT: Duration = Duration::from_secs(5);

/// The owner's side of these requests.
pub(crate) async fn answer(
    server: &SshMcpServer,
    request: CustomRequest,
) -> Result<CustomResult, ErrorData> {
    let life = &server.life;
    match request.method.as_str() {
        RELEASE => {
            life.phase.send_if_modified(|p| {
                *p == Phase::Open && {
                    *p = Phase::Releasing;
                    true
                }
            });
            let mut phase = life.phase.subscribe();
            let _ = phase
                .wait_for(|p| matches!(p, Phase::Released | Phase::Stopping))
                .await;
        }
        STOP if life.daemon.get().is_some() => {
            life.phase.send_replace(Phase::Stopping);
        }
        STOP => {
            return Err(ErrorData::invalid_request(
                "a chat's own ssh-mcp process holds the connections, not a daemon; \
                 it ends with its chat",
                None,
            ))
        }
        STATUS => {}
        CLIENT => {
            let field = |k: &str| {
                let v = request.params.as_ref()?.get(k)?.as_str()?;
                (!v.is_empty()).then(|| v.to_string())
            };
            if let Some(name) = field("name") {
                let _ = server.client.set(name);
            }
            if let Some(sock) = field("authSock") {
                crate::ssh_config::set_client_agent(sock);
            }
        }
        other => {
            return Err(ErrorData::new(
                ErrorCode::METHOD_NOT_FOUND,
                other.to_string(),
                None,
            ))
        }
    }
    Ok(CustomResult::new(json!({
        "version": VERSION,
        "pid": std::process::id(),
        "daemon": life.daemon.get().is_some(),
        "clients": life.clients.load(Ordering::SeqCst),
        "calls": life.calls.load(Ordering::SeqCst),
        "sessions": server.sessions.open_count(),
        "tunnels": server.tunnels.list().len(),
    })))
}

async fn ask(
    peer: &Peer<RoleClient>,
    method: &str,
    params: Option<Value>,
) -> Result<Value, ServiceError> {
    let request = ClientRequest::CustomRequest(CustomRequest::new(method, params));
    let answer = peer
        .send_request_with_option(request, PeerRequestOptions::with_timeout(ASK_LIMIT))
        .await?
        .await_response()
        .await?;
    Ok(match answer {
        ServerResult::CustomResult(r) => r.0,
        other => serde_json::to_value(other).unwrap_or_default(),
    })
}

/// Ask an older owner to free the endpoint.
pub(crate) async fn release(peer: &Peer<RoleClient>) -> Result<(), String> {
    ask(peer, RELEASE, None)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Ask a daemon to exit. Returns its last status.
pub(crate) async fn stop(peer: &Peer<RoleClient>) -> Result<Value, String> {
    ask(peer, STOP, None).await.map_err(|e| e.to_string())
}

/// Tell the owner who our client is. It only loses a name in the audit log if
/// this fails.
pub(crate) async fn introduce(peer: &Peer<RoleClient>, name: &str) {
    let sock = std::env::var("SSH_AUTH_SOCK").unwrap_or_default();
    let who = json!({"name": name, "authSock": sock});
    if let Err(e) = ask(peer, CLIENT, Some(who)).await {
        tracing::warn!(error = %e, "the owner did not take the name of this client");
    }
}

// ── serving ──────────────────────────────────────────────────────────────────

/// When a daemon that nobody uses exits.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Without clients, calls, sessions and tunnels.
    pub idle: Duration,
    /// Without clients and calls, but with sessions or tunnels.
    pub alone: Duration,
}

pub const LIMITS: Limits = Limits {
    idle: Duration::from_secs(10 * 60),
    alone: Duration::from_secs(12 * 60 * 60),
};

/// Limit for a new peer to finish `initialize`.
const HELLO_LIMIT: Duration = Duration::from_secs(30);

/// Limit for closing sessions and tunnels before the exit.
const CLOSE_LIMIT: Duration = Duration::from_secs(20);

/// Serve the endpoint. A daemon passes its `limits`, and then this returns
/// when the daemon should exit. A chat's own process passes `None` and serves
/// as long as it lives.
pub async fn serve(listener: OwnerListener, owner: SshMcpServer, limits: Option<Limits>) {
    use rmcp::ServiceExt;

    let life = owner.life.clone();
    if limits.is_some() {
        let _ = life.daemon.set(());
    }
    let mut phase = life.phase.subscribe();
    let mut listener = Some(listener);
    // Peer tasks end with this future: every proxy sees its socket close, and
    // finds a new owner.
    let mut peers = tokio::task::JoinSet::new();
    let look = limits.map_or(Duration::from_secs(3600), |l| {
        (l.idle / 20).clamp(Duration::from_millis(10), Duration::from_secs(15))
    });
    let mut tick = tokio::time::interval(look);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Since when there are no clients and calls, and since when nothing at all.
    let (mut alone, mut idle) = (None, None);

    loop {
        let accept = async {
            match listener.as_mut() {
                Some(l) => l.accept().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            accepted = accept => match accepted {
                Ok(stream) => {
                    let peer = SshMcpServer {
                        client: Default::default(),
                        ..owner.clone()
                    };
                    peers.spawn(async move {
                        match tokio::time::timeout(HELLO_LIMIT, peer.serve(stream)).await {
                            Ok(Ok(running)) => {
                                let _ = running.waiting().await;
                            }
                            Ok(Err(e)) => tracing::warn!(error = %e, "broker: peer service ended"),
                            Err(_) => tracing::warn!("broker: a peer did not initialize"),
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "broker: accept failed");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            },
            Some(_) = peers.join_next() => {}
            _ = phase.changed() => {}
            _ = tick.tick() => {}
        }

        life.clients.store(peers.len(), Ordering::SeqCst);
        let now = *phase.borrow_and_update();
        match now {
            Phase::Releasing => {
                listener = None;
                life.phase.send_if_modified(|p| {
                    *p == Phase::Releasing && {
                        *p = Phase::Released;
                        true
                    }
                });
                tracing::info!("a newer ssh-mcp took the endpoint; serving the connected clients");
            }
            Phase::Stopping => {
                tracing::info!("asked to stop");
                break;
            }
            Phase::Open if listener.as_ref().is_some_and(|l| !l.in_place()) => {
                listener = None;
                life.phase.send_replace(Phase::Released);
                tracing::warn!("the endpoint is gone; serving the connected clients");
            }
            Phase::Open | Phase::Released => {}
        }

        let Some(limits) = limits else { continue };
        if !peers.is_empty() || life.calls.load(Ordering::SeqCst) > 0 {
            (alone, idle) = (None, None);
            continue;
        }
        let alone_since = *alone.get_or_insert_with(Instant::now);
        if owner.sessions.open_count() > 0 || !owner.tunnels.list().is_empty() {
            idle = None;
            if alone_since.elapsed() >= limits.alone {
                tracing::info!("no clients for too long; closing sessions and tunnels");
                break;
            }
            continue;
        }
        let idle_since = *idle.get_or_insert_with(Instant::now);
        // After a release no new client can come.
        if listener.is_none() || idle_since.elapsed() >= limits.idle {
            tracing::info!("nothing to do; exiting");
            break;
        }
    }

    drop(listener);
    let cut = life.calls.load(Ordering::SeqCst) > 0;
    life.stop.cancel();
    // Time for the answers to go out.
    tokio::time::sleep(Duration::from_millis(100)).await;
    peers.shutdown().await;
    let close = owner.close_all(cut);
    if tokio::time::timeout(CLOSE_LIMIT, close).await.is_err() {
        tracing::warn!("sessions or tunnels did not close in time");
    }
}

// ── starting ─────────────────────────────────────────────────────────────────

/// `~/.local/state/ssh-mcp/daemon.log`, next to the default audit log.
fn log_path() -> PathBuf {
    crate::audit::default_path().with_file_name("daemon.log")
}

/// A log larger than this is set aside when a daemon starts.
const MAX_LOG: u64 = 5 * 1024 * 1024;

fn open_log() -> std::io::Result<std::fs::File> {
    let path = log_path();
    if let Some(dir) = path.parent() {
        crate::audit::create_private_dir(dir)?;
    }
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG) {
        let _ = std::fs::rename(&path, path.with_extension("log.old"));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)
}

/// Start `exe daemon` at `addr`, outside the process tree of this chat. The
/// caller holds the election lock. The daemon is up when it accepts.
pub(crate) fn launch(exe: &Path, addr: &Addr) -> std::io::Result<()> {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(exe);
    cmd.arg("daemon").arg("--socket").arg(addr);
    cmd.stdin(Stdio::null()).stdout(Stdio::null());
    cmd.stderr(match open_log() {
        Ok(log) => Stdio::from(log),
        Err(e) => {
            tracing::warn!(error = %e, file = %log_path().display(), "no log for the daemon");
            Stdio::null()
        }
    });
    // The daemon has another working directory.
    for name in [
        crate::inventory::INVENTORY_ENV,
        crate::known_hosts::KNOWN_HOSTS_ENV,
    ] {
        if let Some(path) = std::env::var_os(name).filter(|p| !p.is_empty()) {
            if !Path::new(&path).starts_with("~") {
                cmd.env(name, std::path::absolute(path)?);
            }
        }
    }
    detach(cmd)
}

#[cfg(unix)]
fn detach(mut cmd: std::process::Command) -> std::io::Result<()> {
    use std::os::unix::process::CommandExt;
    cmd.current_dir("/");
    // SAFETY: the closure runs between fork and exec and calls only
    // async-signal-safe functions.
    unsafe {
        cmd.pre_exec(|| {
            // Files that this process got from its client must not stay open
            // in the daemon.
            for fd in 3..1024 {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                }
            }
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // The parent of the daemon ends here, so a client that stops our
            // child processes does not find the daemon.
            match libc::fork() {
                -1 => Err(std::io::Error::last_os_error()),
                0 => Ok(()),
                _ => libc::_exit(0),
            }
        });
    }
    // The process that ended above.
    cmd.spawn()?.wait().map(|_| ())
}

#[cfg(windows)]
fn detach(mut cmd: std::process::Command) -> std::io::Result<()> {
    use std::os::windows::process::CommandExt;

    const DETACHED_PROCESS: u32 = 0x8;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(which: u32) -> isize;
        fn SetHandleInformation(handle: isize, mask: u32, flags: u32) -> i32;
    }
    // Child processes get every inheritable handle. The daemon must not keep
    // the client's pipes open.
    for which in [-10i32, -11, -12] {
        // SAFETY: plain calls on this process's own standard handles; an
        // invalid handle only makes the second call fail.
        unsafe {
            let handle = GetStdHandle(which as u32);
            SetHandleInformation(handle, 1, 0);
        }
    }
    // When the client's job forbids to leave it, this fails: a daemon inside
    // the job would end with the client.
    cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB)
        .spawn()
        .map(|_| ())
}

// ── command line ─────────────────────────────────────────────────────────────

const USAGE: &str = "usage: ssh-mcp                 MCP server on stdin and stdout
       ssh-mcp daemon status   show the process that holds the SSH connections
       ssh-mcp daemon stop     stop it; closes its sessions and tunnels
       ssh-mcp --version";

/// `ssh-mcp daemon ...`. Returns the exit code.
pub async fn command(args: &[OsString]) -> i32 {
    let words: Vec<_> = args.iter().map(|a| a.to_str().unwrap_or("")).collect();
    let addr = match words[..] {
        ["--socket", _] => Ok(Addr::from(&args[1])),
        _ => broker::endpoint(),
    };
    let addr = match addr {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ssh-mcp: {e}");
            return 1;
        }
    };
    match words[..] {
        ["--socket", _] => run(addr).await,
        ["status"] => match broker::attach(&addr, &Default::default()).await {
            None => {
                println!("not running");
                1
            }
            Some(link) => match ask(&link.peer, STATUS, None).await {
                Ok(v) => {
                    println!("{v:#}");
                    0
                }
                Err(e) => {
                    eprintln!("ssh-mcp: {e}");
                    1
                }
            },
        },
        ["stop"] => match broker::attach(&addr, &Default::default()).await {
            None => {
                println!("not running");
                0
            }
            Some(link) => match stop(&link.peer).await {
                Ok(v) => {
                    let pid = v["pid"].as_i64().unwrap_or_default();
                    let end = Instant::now() + CLOSE_LIMIT + Duration::from_secs(10);
                    while !link.peer.is_transport_closed() || runs(pid) {
                        if Instant::now() >= end {
                            eprintln!("ssh-mcp: process {pid} did not end: {v:#}");
                            return 1;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    println!("stopped: {v:#}");
                    0
                }
                Err(e) => {
                    eprintln!("ssh-mcp: {e}");
                    1
                }
            },
        },
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

/// Whether the process runs; a zombie does not. On Windows only its closed pipe tells.
fn runs(pid: i64) -> bool {
    #[cfg(unix)]
    // SAFETY: signal 0 only checks that the process is there.
    let there = pid > 0 && unsafe { libc::kill(pid as libc::pid_t, 0) } == 0;
    #[cfg(unix)]
    return there
        && !std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|s| s.rsplit_once(") ").is_some_and(|(_, r)| r.starts_with('Z')));
    #[cfg(windows)]
    return pid < 0;
}

/// The daemon itself. The proxy that started it holds the election lock.
async fn run(addr: Addr) -> i32 {
    // That proxy may have given up on us and serve the endpoint itself.
    if broker::attach(&addr, &Default::default()).await.is_some() {
        tracing::warn!(endpoint = %addr.display(), "another owner is there; daemon not started");
        return 1;
    }
    let listener = match broker::bind_free(&addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(endpoint = %addr.display(), error = %e, "daemon not started");
            return 1;
        }
    };
    tracing::info!(version = VERSION, pid = std::process::id(), endpoint = %addr.display(), "daemon started");
    serve(listener, SshMcpServer::new(), Some(LIMITS)).await;
    tracing::info!(pid = std::process::id(), "daemon ended");
    0
}
