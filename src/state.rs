use std::{
    collections::HashMap,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    sync::Arc,
};

use russh::client::Handle;
use tokio::sync::Mutex;

/// How to treat the server's host key on connect.
///
/// Default is [`HostKeyPolicy::AcceptAny`] so existing flows keep working. Set
/// the `SSH_MCP_HOST_KEY_CHECK` env var (or the older `SSHCONNECT_HOST_KEY_CHECK`
/// / `VPS_HOST_KEY_CHECK`) to `tofu` (or `1`/`true`/`on`/`yes`) to enable trust-on-first-use
/// verification against `~/.ssh-mcp/known_hosts`: the first key seen for a
/// host is recorded, and any later mismatch refuses the connection (possible
/// MITM).
#[derive(Clone)]
pub enum HostKeyPolicy {
    AcceptAny,
    Tofu(PathBuf),
}

/// Resolve the host-key policy from the environment, once per connect.
pub fn host_key_policy() -> HostKeyPolicy {
    let enabled = |var: &str| {
        std::env::var(var)
            .ok()
            .map(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "tofu" | "1" | "true" | "on" | "yes"
                )
            })
            .unwrap_or(false)
    };
    if enabled("SSH_MCP_HOST_KEY_CHECK")
        || enabled("SSHCONNECT_HOST_KEY_CHECK")
        || enabled("VPS_HOST_KEY_CHECK")
    {
        HostKeyPolicy::Tofu(known_hosts_path())
    } else {
        HostKeyPolicy::AcceptAny
    }
}

fn known_hosts_path() -> PathBuf {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    let path = home.join(".ssh-mcp").join("known_hosts");
    // Keep using the pins of the pre-rename `~/.ssh-connect/` directory when
    // only that one exists.
    let old = home.join(".ssh-connect").join("known_hosts");
    if !path.exists() && old.exists() {
        return old;
    }
    path
}

/// SSH client handler. Carries the target identity and host-key policy so
/// `check_server_key` can do trust-on-first-use when enabled.
pub struct VpsClientHandler {
    pub host: String,
    pub port: u16,
    pub policy: HostKeyPolicy,
    /// Local port that receives the connections of a remote tunnel.
    pub forward_to: Option<u16>,
    /// Those connections; they end with the SSH session.
    pub forwarded: tokio::task::JoinSet<()>,
}

impl russh::client::Handler for VpsClientHandler {
    type Error = russh::Error;

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        while self.forwarded.try_join_next().is_some() {}
        let Some(port) = self.forward_to else {
            // We asked for no forwarding on this connection.
            let _ = channel.close().await;
            return Ok(());
        };
        self.forwarded.spawn(async move {
            match tokio::net::TcpStream::connect(crate::tunnel::loopback(port)).await {
                Ok(mut local) => {
                    let mut remote = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                }
                Err(e) => {
                    tracing::warn!(port, error = %e, "remote tunnel: nothing to forward to");
                    let _ = channel.close().await;
                }
            }
        });
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKey,
    ) -> Result<bool, Self::Error> {
        let path = match &self.policy {
            HostKeyPolicy::AcceptAny => return Ok(true),
            HostKeyPolicy::Tofu(p) => p,
        };

        // Serialize the key to its authorized_keys form for storage/comparison.
        let key_line = match server_public_key.to_openssh() {
            Ok(k) => k.trim().to_string(),
            Err(_) => return Ok(false), // unencodable key — refuse rather than guess
        };
        let id = format!("{}:{}", self.host, self.port);

        // Look for an existing pin for this host:port.
        if let Ok(contents) = std::fs::read_to_string(path) {
            for line in contents.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((stored_id, stored_key)) = line.split_once(' ') {
                    if stored_id == id {
                        if stored_key.trim() == key_line {
                            return Ok(true);
                        }
                        tracing::error!(
                            host = %id,
                            "host key MISMATCH — refusing connection (possible MITM). \
                             Remove the stale line from {} if this change is expected.",
                            path.display()
                        );
                        return Ok(false);
                    }
                }
            }
        }

        // First time we've seen this host — learn it (TOFU).
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(f, "{} {}", id, key_line);
        }
        let fp = server_public_key.fingerprint(Default::default());
        tracing::info!(host = %id, fingerprint = %fp, "learned new host key (TOFU)");
        Ok(true)
    }
}

/// Keepalive interval for every SSH connection (ADR 1.6): a dead connection
/// is noticed before the next call rather than by it.
pub const KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(30);

/// Client config shared by all connections.
pub fn client_config() -> Arc<russh::client::Config> {
    Arc::new(russh::client::Config {
        keepalive_interval: Some(KEEPALIVE),
        ..Default::default()
    })
}

/// A single live SSH session.
#[allow(dead_code)]
pub struct SshConnection {
    pub handle: Handle<VpsClientHandler>,
    pub host: String,
    pub port: u16,
    pub username: String,
}

/// Whether a pooled connection is still usable.
pub trait Liveness {
    fn is_closed(&self) -> bool;
}

impl Liveness for SshConnection {
    fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }
}

/// One pool entry. The gate serializes connects to one key: callers that
/// arrive while a connect is running wait for it and share its result
/// (single-flight, ADR 1.6).
struct Slot<C> {
    gate: Mutex<SlotState<C>>,
    /// Number of finished connect attempts. Read before waiting on the gate,
    /// so a waiter can tell that an attempt finished while it waited.
    finished: AtomicU64,
}

struct SlotState<C> {
    conn: Option<Arc<Mutex<C>>>,
    /// Error of the last failed attempt and that attempt's number.
    last_err: Option<(u64, String)>,
}

impl<C> Slot<C> {
    fn new(conn: Option<Arc<Mutex<C>>>) -> Self {
        Self {
            gate: Mutex::new(SlotState {
                conn,
                last_err: None,
            }),
            finished: AtomicU64::new(0),
        }
    }
}

/// State of a pool key, for `ssh_list_servers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotStatus {
    Connected,
    Closed,
    Connecting,
}

/// Thread-safe pool of SSH connections, keyed by canonical server name or by
/// an `adhoc-…` ID.
///
/// The outer mutex guards the map. Each key has a gate (see [`Slot`]) and
/// each connection its own mutex held during an SSH operation, so calls to
/// different servers never wait for each other.
pub struct ConnectionPool<C = SshConnection> {
    inner: Arc<Mutex<HashMap<String, Arc<Slot<C>>>>>,
}

impl<C> Clone for ConnectionPool<C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<C> Default for ConnectionPool<C> {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl<C: Liveness + Send + 'static> ConnectionPool<C> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a connection under `id`, replacing any previous one.
    pub async fn insert(&self, id: String, conn: C) {
        let slot = Arc::new(Slot::new(Some(Arc::new(Mutex::new(conn)))));
        self.inner.lock().await.insert(id, slot);
    }

    /// The stored connection, without connecting.
    pub async fn get(&self, id: &str) -> Option<Arc<Mutex<C>>> {
        let slot = self.inner.lock().await.get(id).cloned()?;
        let state = slot.gate.lock().await;
        state.conn.clone()
    }

    /// Forget `id`. Dropping the last reference closes the connection.
    pub async fn remove(&self, id: &str) -> bool {
        let Some(slot) = self.inner.lock().await.remove(id) else {
            return false;
        };
        let had = slot.gate.lock().await.conn.is_some();
        had
    }

    /// Drop `conn` from `id`, but only if it is still the stored connection:
    /// another caller may already have replaced it.
    pub async fn evict(&self, id: &str, conn: &Arc<Mutex<C>>) {
        let Some(slot) = self.inner.lock().await.get(id).cloned() else {
            return;
        };
        let mut state = slot.gate.lock().await;
        if state.conn.as_ref().is_some_and(|c| Arc::ptr_eq(c, conn)) {
            state.conn = None;
        }
    }

    /// The connection for `id`, connecting with `connect` when there is none.
    /// Only one connect per key runs at a time; callers that wait for it get
    /// its connection or its error instead of starting their own.
    pub async fn get_or_connect<F, Fut>(
        &self,
        id: &str,
        connect: F,
    ) -> Result<Arc<Mutex<C>>, String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<C, String>>,
    {
        let slot = self
            .inner
            .lock()
            .await
            .entry(id.to_string())
            .or_insert_with(|| Arc::new(Slot::new(None)))
            .clone();
        let seen = slot.finished.load(Ordering::SeqCst);
        let mut state = slot.gate.lock().await;
        if let Some(conn) = &state.conn {
            return Ok(conn.clone());
        }
        if let Some((n, e)) = &state.last_err {
            if *n > seen {
                return Err(e.clone());
            }
        }
        let result = connect().await;
        let n = slot.finished.fetch_add(1, Ordering::SeqCst) + 1;
        match result {
            Ok(c) => {
                let conn = Arc::new(Mutex::new(c));
                state.conn = Some(conn.clone());
                state.last_err = None;
                Ok(conn)
            }
            Err(e) => {
                state.last_err = Some((n, e.clone()));
                Err(e)
            }
        }
    }

    /// Every key with its state. Does not wait for running connects or
    /// operations.
    pub async fn snapshot(&self) -> Vec<(String, SlotStatus)> {
        let slots: Vec<(String, Arc<Slot<C>>)> = self
            .inner
            .lock()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut out = Vec::new();
        for (key, slot) in slots {
            let status = match slot.gate.try_lock() {
                Err(_) => SlotStatus::Connecting,
                Ok(state) => match &state.conn {
                    None => continue,
                    Some(c) => match c.try_lock() {
                        Ok(g) if g.is_closed() => SlotStatus::Closed,
                        // Busy with an operation, so it was alive a moment ago.
                        _ => SlotStatus::Connected,
                    },
                },
            };
            out.push((key, status));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// Why a command did not produce a result.
#[derive(Debug)]
pub enum ExecError {
    /// Failed before the command was sent (opening the channel). Nothing ran
    /// on the server, so one retry on a new connection is safe.
    NotSent(String),
    /// The connection dropped after the command was sent. It may have run.
    Lost(String),
    /// Any other failure, such as a timeout.
    Failed(String),
}

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecError::NotSent(e) | ExecError::Lost(e) | ExecError::Failed(e) => f.write_str(e),
        }
    }
}

/// Wait up to ~200 ms for the handle to report a closed connection. A channel
/// can end a moment before the session task notices the dropped socket.
async fn closed_soon(handle: &Handle<VpsClientHandler>) -> bool {
    for _ in 0..10 {
        if handle.is_closed() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    handle.is_closed()
}

/// Execute a command on a live SSH handle and return (exit_code, stdout, stderr).
/// Each call opens a fresh session channel, runs the command, and closes the channel.
///
/// On timeout this **terminates the remote command** (best-effort `SIGTERM` then
/// channel EOF/close) and returns an `Err` — it does NOT silently return an empty
/// `Ok`. That distinction matters: a silent timeout previously let long commands
/// (e.g. `certbot renew`, `apt upgrade`) keep running server-side and hold locks
/// while the caller saw an empty success. Note that OpenSSH commonly ignores
/// `signal` requests on a non-PTY exec channel, so termination is best-effort;
/// for genuinely long operations prefer the run-detached-and-poll pattern
/// (see the vps-management skill) over a large timeout.
///
/// Errors say whether the command was sent (see [`ExecError`]), so the caller
/// knows whether a retry is safe.
pub async fn exec_command(
    handle: &mut Handle<VpsClientHandler>,
    command: &str,
    timeout_ms: u64,
) -> Result<(i32, String, String), ExecError> {
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| ExecError::NotSent(format!("cannot open SSH channel: {e}")))?;
    if let Err(e) = channel.exec(true, command).await {
        return Err(if closed_soon(handle).await {
            ExecError::Lost(format!("connection dropped while sending the command: {e}"))
        } else {
            ExecError::Failed(format!("exec request failed: {e}"))
        });
    }

    let mut stdout = String::new();
    let mut stderr = String::new();
    let mut exit_code = 0i32;
    let mut got_status = false;
    let mut timed_out = false;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);

    loop {
        match tokio::time::timeout_at(deadline, channel.wait()).await {
            Err(_elapsed) => {
                timed_out = true;
                break;
            }
            Ok(None) => break,
            Ok(Some(russh::ChannelMsg::Data { ref data })) => {
                stdout.push_str(&String::from_utf8_lossy(data));
            }
            Ok(Some(russh::ChannelMsg::ExtendedData { ref data, ext: 1 })) => {
                stderr.push_str(&String::from_utf8_lossy(data));
            }
            Ok(Some(russh::ChannelMsg::ExitStatus { exit_status })) => {
                exit_code = exit_status as i32;
                got_status = true;
            }
            Ok(Some(russh::ChannelMsg::Eof)) => {}
            Ok(Some(_)) => {}
        }
    }

    if timed_out {
        if handle.is_closed() {
            return Err(ExecError::Lost(format!(
                "connection dropped while the command was running (no result after {timeout_ms} ms)"
            )));
        }
        // Best-effort terminate the remote command so it can't linger and hold
        // locks, then tear the channel down.
        let _ = channel.signal(russh::Sig::TERM).await;
        let _ = channel.eof().await;
        let _ = channel.close().await;
        return Err(ExecError::Failed(format!(
            "command timed out after {timeout_ms} ms (remote command signaled to terminate; \
             for long-running operations run them detached and poll a log file)"
        )));
    }

    if !got_status && closed_soon(handle).await {
        return Err(ExecError::Lost(
            "connection dropped while the command was running".to_string(),
        ));
    }

    Ok((
        exit_code,
        stdout.trim().to_string(),
        stderr.trim().to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    struct Fake {
        closed: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Liveness for Fake {
        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }
    }

    fn fake() -> Fake {
        Fake {
            closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_connect() {
        let pool: ConnectionPool<Fake> = ConnectionPool::new();
        let connects = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let pool = pool.clone();
            let connects = connects.clone();
            tasks.push(tokio::spawn(async move {
                pool.get_or_connect("srv", || async move {
                    connects.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Ok(fake())
                })
                .await
                .map(|_| ())
            }));
        }
        for t in tasks {
            t.await.unwrap().unwrap();
        }
        assert_eq!(connects.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn waiters_share_a_failed_connect() {
        let pool: ConnectionPool<Fake> = ConnectionPool::new();
        let connects = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..5 {
            let pool = pool.clone();
            let connects = connects.clone();
            tasks.push(tokio::spawn(async move {
                pool.get_or_connect("srv", || async move {
                    connects.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Err::<Fake, _>("refused".to_string())
                })
                .await
                .map(|_| ())
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap().unwrap_err(), "refused");
        }
        assert_eq!(connects.load(Ordering::SeqCst), 1);

        // A caller that arrives after the failure tries again.
        pool.get_or_connect("srv", || async { Ok(fake()) })
            .await
            .unwrap();
        assert_eq!(connects.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn different_keys_connect_in_parallel() {
        let pool: ConnectionPool<Fake> = ConnectionPool::new();
        let started = std::time::Instant::now();
        let a = pool.get_or_connect("a", || async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(fake())
        });
        let b = pool.get_or_connect("b", || async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(fake())
        });
        let (a, b) = tokio::join!(a, b);
        a.unwrap();
        b.unwrap();
        assert!(started.elapsed() < Duration::from_millis(390));
    }

    #[tokio::test]
    async fn evict_replaces_only_the_same_connection() {
        let pool: ConnectionPool<Fake> = ConnectionPool::new();
        let first = pool
            .get_or_connect("s", || async { Ok(fake()) })
            .await
            .unwrap();
        pool.evict("s", &first).await;
        assert!(pool.get("s").await.is_none());

        let second = pool
            .get_or_connect("s", || async { Ok(fake()) })
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        // A stale evict of the old connection must not drop the new one.
        pool.evict("s", &first).await;
        assert!(pool.get("s").await.is_some());
    }

    #[tokio::test]
    async fn snapshot_reports_closed_connections() {
        let pool: ConnectionPool<Fake> = ConnectionPool::new();
        let f = fake();
        let flag = f.closed.clone();
        pool.insert("adhoc-1".into(), f).await;
        assert_eq!(
            pool.snapshot().await,
            vec![("adhoc-1".to_string(), SlotStatus::Connected)]
        );
        flag.store(true, Ordering::SeqCst);
        assert_eq!(
            pool.snapshot().await,
            vec![("adhoc-1".to_string(), SlotStatus::Closed)]
        );
        assert!(pool.remove("adhoc-1").await);
        assert!(pool.snapshot().await.is_empty());
    }
}
