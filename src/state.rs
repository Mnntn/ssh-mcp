use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    sync::Arc,
};

use russh::client::{Handle, Msg};
use russh::{Channel, ChannelMsg, Sig};
use tokio::io::AsyncWriteExt;
use tokio::sync::{oneshot, Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout, timeout_at, Duration, Instant};

use crate::known_hosts::HostCheck;
use crate::policy::shell_quote;

/// SSH client handler. Judges the server's host key with the known_hosts
/// files (ADR section 4); see [`HostCheck`].
pub struct VpsClientHandler {
    pub check: HostCheck,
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
        Ok(self.check.check(server_public_key))
    }
}

/// Keepalive interval for every SSH connection (ADR 1.6): a dead connection
/// is noticed before the next call rather than by it.
pub const KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(30);

/// Client config of one connection. Host key types in `known` go first, so
/// the server presents a key type that known_hosts already has, as OpenSSH
/// does.
pub fn client_config(known: &[russh::keys::Algorithm]) -> Arc<russh::client::Config> {
    let mut preferred = russh::Preferred::default();
    if !known.is_empty() {
        use russh::keys::Algorithm;
        let rsa = |a: &Algorithm| matches!(a, Algorithm::Rsa { .. });
        let is_known = |a: &Algorithm| known.iter().any(|k| k == a || (rsa(k) && rsa(a)));
        let (mut first, rest): (Vec<_>, Vec<_>) =
            preferred.key.iter().cloned().partition(|a| is_known(a));
        first.extend(rest);
        preferred.key = first.into();
    }
    Arc::new(russh::client::Config {
        keepalive_interval: Some(KEEPALIVE),
        preferred,
        ..Default::default()
    })
}

/// A single live SSH session.
pub struct SshConnection {
    pub handle: Handle<VpsClientHandler>,
    pub host: String,
    pub port: u16,
    pub username: String,
    /// One permit per open session channel.
    slots: Arc<Semaphore>,
    /// The channel that stops commands, one at a time.
    stopper: Semaphore,
    /// Channels we closed while their command went on. The server still
    /// counts them, so it may refuse new ones for no reason we can see.
    stuck: AtomicUsize,
}

/// Session channels on one connection: commands, SFTP and shell sessions
/// together. sshd allows 10 by default (`MaxSessions`); the last one is for
/// stopping a command (see [`SshConnection::kill`]). Port forwarding does not
/// count.
pub const MAX_CHANNELS: usize = 9;

/// How long the server may take to answer a request for a channel. A dead
/// connection is replaced after this time.
const OPEN_TIMEOUT: Duration = Duration::from_secs(15);

/// How often to ask again when the server refuses a channel.
const REFUSED_RETRY: Duration = Duration::from_millis(200);

/// A place among the [`MAX_CHANNELS`] of a connection. Keep it as long as the
/// channel is open. It also keeps the connection open after another one has
/// taken its place in the pool.
pub struct ChannelSlot {
    conn: Arc<SshConnection>,
    _permit: OwnedSemaphorePermit,
}

enum Opened {
    Channel(Channel<Msg>),
    Refused(russh::ChannelOpenFailure),
    Failed(String),
}

impl SshConnection {
    pub fn new(
        handle: Handle<VpsClientHandler>,
        host: String,
        port: u16,
        username: String,
    ) -> Self {
        Self {
            handle,
            host,
            port,
            username,
            slots: Arc::new(Semaphore::new(MAX_CHANNELS)),
            stopper: Semaphore::new(1),
            stuck: AtomicUsize::new(0),
        }
    }

    /// Ask the server for a session channel once.
    async fn request_channel(self: &Arc<Self>) -> Opened {
        // In a task of its own: if this call is dropped while the server
        // answers, the channel is closed instead of staying open.
        let (tx, rx) = oneshot::channel();
        let conn = self.clone();
        tokio::spawn(async move {
            if let Err(Ok(channel)) = tx.send(conn.handle.channel_open_session().await) {
                let _ = channel.close().await;
            }
        });
        match timeout(OPEN_TIMEOUT, rx).await {
            Ok(Ok(Ok(channel))) => Opened::Channel(channel),
            Ok(Ok(Err(russh::Error::ChannelOpenFailure(why)))) if !self.handle.is_closed() => {
                Opened::Refused(why)
            }
            Ok(Ok(Err(e))) => Opened::Failed(e.to_string()),
            Ok(Err(_)) | Err(_) => Opened::Failed("no answer from the server".into()),
        }
    }

    /// Open a session channel. Waits up to `wait` while all channels of the
    /// connection are in use. No error here means that anything ran.
    pub async fn open_channel(
        self: &Arc<Self>,
        wait: Duration,
    ) -> Result<(Channel<Msg>, ChannelSlot), ExecError> {
        let deadline = Instant::now() + wait;
        let busy = |why: &str| {
            ExecError::Busy(format!(
                "{why} for {} ms; the command was not sent. Wait for the running commands or \
                 close sessions (ssh_session_list)",
                wait.as_millis()
            ))
        };
        let slot = match timeout_at(deadline, self.slots.clone().acquire_owned()).await {
            Ok(Ok(permit)) => ChannelSlot {
                conn: self.clone(),
                _permit: permit,
            },
            _ => return Err(busy("all SSH channels to this server were in use")),
        };
        let mut refused = 0;
        loop {
            match self.request_channel().await {
                Opened::Channel(channel) => return Ok((channel, slot)),
                Opened::Refused(why) if self.stuck.load(Ordering::SeqCst) > 0 => {
                    return Err(ExecError::NotSent(format!(
                        "the server refused an SSH channel ({why:?}): commands that did not stop \
                         still hold channels of this connection"
                    )))
                }
                // The server has a lower limit than ours, or has not yet
                // closed a finished channel. The connection itself is fine.
                Opened::Refused(why) => {
                    refused += 1;
                    // With no other channel of ours open, waiting frees none.
                    let alone = self.slots.available_permits() == MAX_CHANNELS - 1;
                    if Instant::now() + REFUSED_RETRY >= deadline || (alone && refused > 10) {
                        return Err(busy(&format!(
                            "the server refused an SSH channel ({why:?})"
                        )));
                    }
                    tokio::time::sleep(REFUSED_RETRY).await;
                }
                Opened::Failed(e) => {
                    return Err(ExecError::NotSent(format!("cannot open SSH channel: {e}")))
                }
            }
        }
    }

    /// Run a script of [`stop_script`]; true when no process of the group is
    /// left. Its channel is free again in moments, for other stops.
    async fn stop_step(self: &Arc<Self>, script: &str) -> Option<bool> {
        let _turn = self.stopper.acquire().await.ok()?;
        let mut channel = loop {
            match self.request_channel().await {
                Opened::Channel(channel) => break channel,
                Opened::Refused(_) => tokio::time::sleep(REFUSED_RETRY).await,
                Opened::Failed(_) => return None,
            }
        };
        let mut out = Vec::new();
        if channel.exec(true, script).await.is_ok() {
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => out.extend_from_slice(&data),
                    ChannelMsg::Failure => break,
                    _ => {}
                }
            }
        }
        let _ = channel.close().await;
        Some(String::from_utf8_lossy(&out).contains("ssh-mcp-stopped"))
    }

    /// Send `SIGTERM` to the process group `pid` and wait a little; true when
    /// no process of it is left. OpenSSH up to at least 9.6 (Ubuntu 24.04)
    /// ignores SSH signals in a root login, so this does not use them.
    async fn kill(self: &Arc<Self>, pid: u32) -> bool {
        let run = async {
            let mut gone = self.stop_step(&stop_script(pid, true)).await?;
            let deadline = Instant::now() + STOP_GRACE;
            while !gone && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(500)).await;
                gone = self.stop_step(&stop_script(pid, false)).await?;
            }
            Some(gone)
        };
        timeout(STOP_LIMIT, run).await.ok().flatten() == Some(true)
    }
}

/// Time for a stopped command to clean up before we stop waiting for it.
const STOP_GRACE: Duration = Duration::from_secs(3);

/// Limit for [`SshConnection::kill`], with the wait for its channel.
const STOP_LIMIT: Duration = Duration::from_secs(15);

/// Looks for processes of the group `pid`, zombies aside; with `kill` stops
/// them first. The list is "state pgid"; minimal systems have no `ps`. One
/// line without `!`, for csh.
fn stop_script(pid: u32, kill: bool) -> String {
    let kill = if kill {
        format!(
            "kill -TERM -{pid} 2>/dev/null || kill -TERM {pid} 2>/dev/null; \
             sleep 0.1 2>/dev/null; "
        )
    } else {
        String::new()
    };
    let script = format!(
        "{kill}if [ -r /proc/self/stat ]; then cat /proc/[0-9]*/stat 2>/dev/null | \
         sed \"s/^[0-9]* (.*) \\(.\\) [0-9]* \\([0-9]*\\) .*/\\1 \\2/\"; \
         else ps -A -o stat= -o pgid=; fi | grep -q \"^ *[^Z ][^ ]*  *{pid} *$\" || \
         kill -0 {pid} 2>/dev/null || echo ssh-mcp-stopped"
    );
    format!("sh -c {}", shell_quote(&script))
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
    conn: Option<Arc<C>>,
    /// Error of the last failed attempt and that attempt's number.
    last_err: Option<(u64, String)>,
}

impl<C> Slot<C> {
    fn new(conn: Option<Arc<C>>) -> Self {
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
/// The mutex guards the map and each key has a gate (see [`Slot`]). Nothing
/// is locked during an SSH operation: calls to one server run side by side,
/// each on its own channel (see [`SshConnection::open_channel`]).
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
        let slot = Arc::new(Slot::new(Some(Arc::new(conn))));
        self.inner.lock().await.insert(id, slot);
    }

    /// The stored connection, without connecting.
    pub async fn get(&self, id: &str) -> Option<Arc<C>> {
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
    pub async fn evict(&self, id: &str, conn: &Arc<C>) {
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
    pub async fn get_or_connect<F, Fut>(&self, id: &str, connect: F) -> Result<Arc<C>, String>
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
                let conn = Arc::new(c);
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
                    Some(c) if c.is_closed() => SlotStatus::Closed,
                    Some(_) => SlotStatus::Connected,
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
    /// No channel was free, or the server refused one. Nothing ran and the
    /// connection works, so it stays in the pool.
    Busy(String),
    /// The connection dropped after the command was sent. It may have run.
    Lost(String),
    /// Any other failure, such as a timeout.
    Failed(String),
}

/// The server answered "no" to the request to run a command, as some
/// SFTP-only servers do. Nothing ran.
pub const EXEC_REFUSED: &str = "the server refused to run a command";

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecError::NotSent(e)
            | ExecError::Busy(e)
            | ExecError::Lost(e)
            | ExecError::Failed(e) => f.write_str(e),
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
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    handle.is_closed()
}

/// Bytes of each output stream that go back to the model.
pub const OUTPUT_LIMIT: usize = 200_000;

/// Separates an error from the output the command printed before it. The
/// audit log drops everything from here on: it holds no command output.
pub const PARTIAL_OUTPUT: &str = "\noutput before that:\n";

/// One output stream: all of it up to `limit` bytes, else its first and last
/// halves of `limit`. Bytes, because a UTF-8 character can be split between
/// two packets.
pub struct Collected {
    limit: usize,
    head: Vec<u8>,
    tail: std::collections::VecDeque<u8>,
    total: usize,
}

impl Collected {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            head: Vec::new(),
            tail: Default::default(),
            total: 0,
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        self.total += data.len();
        let half = self.limit / 2;
        let (a, b) = data.split_at(data.len().min(half - self.head.len().min(half)));
        self.head.extend_from_slice(a);
        self.tail.extend(b);
        let extra = self.tail.len().saturating_sub(self.limit - half);
        self.tail.drain(..extra);
    }

    /// The text without trailing line breaks.
    pub fn text(&self) -> String {
        let tail: Vec<u8> = self.tail.iter().copied().collect();
        let omitted = self.total - self.head.len() - tail.len();
        let text = if omitted == 0 {
            String::from_utf8_lossy(&[self.head.as_slice(), &tail].concat()).into_owned()
        } else {
            // Do not show the halves of a character that was cut.
            let next = |b: &u8| b & 0xC0 == 0x80;
            let head = match std::str::from_utf8(&self.head) {
                Err(e) if e.error_len().is_none() => &self.head[..e.valid_up_to()],
                _ => &self.head,
            };
            let skip = tail.iter().take(3).take_while(|b| next(b)).count();
            format!(
                "{}\n[ssh-mcp: {omitted} of {} bytes left out here; filter the output on the \
                 server, or write it to a file and use ssh_download_file]\n{}",
                String::from_utf8_lossy(head),
                self.total,
                String::from_utf8_lossy(&tail[skip..])
            )
        };
        text.trim_end_matches(['\n', '\r']).to_string()
    }
}

/// The line that goes before every command (ADR 1.8): it prints the process
/// ID of the login shell, which leads the process group of the command. The
/// form with a separate `sh` works in csh and fish too.
fn with_pid_line(mark: &str, command: &str) -> String {
    format!("sh -c 'echo \"{mark} $PPID\" >&2'; {command}")
}

/// The command without the line of [`with_pid_line`].
#[cfg(test)]
pub(crate) fn without_pid_line(command: &str) -> &str {
    command
        .strip_prefix("sh -c 'echo \"ssh-mcp-")
        .and_then(|c| c.split_once(" $PPID\" >&2'; "))
        .map_or(command, |(_, c)| c)
}

/// Finds the line of [`with_pid_line`] in stderr and takes it out. Text of a
/// login script may come before it.
struct PidLine {
    mark: String,
    held: Vec<u8>,
    done: bool,
}

impl PidLine {
    fn new() -> Self {
        Self {
            // Random, so that nothing else can print it first.
            mark: format!("ssh-mcp-{}", uuid::Uuid::new_v4().simple()),
            held: Vec::new(),
            done: false,
        }
    }

    /// Take the next piece of stderr; what is not our line goes to `out`.
    fn push(&mut self, data: &[u8], pid: &mut Option<u32>, out: &mut Collected) {
        if self.done {
            return out.push(data);
        }
        self.held.extend_from_slice(data);
        let mark = self.mark.as_bytes();
        if let Some(at) = self.held.windows(mark.len()).position(|w| w == mark) {
            let rest = &self.held[at + mark.len()..];
            if let Some(end) = rest.iter().position(|b| *b == b'\n') {
                *pid = std::str::from_utf8(&rest[..end])
                    .ok()
                    .and_then(|p| p.trim().parse().ok())
                    .filter(|p| *p > 1);
                let after = at + mark.len() + end + 1;
                self.held.drain(at..after);
                self.end(out);
            }
        } else if self.held.len() > 64 * 1024 {
            self.end(out);
        }
    }

    /// Nothing more to look for: give back what was held.
    fn end(&mut self, out: &mut Collected) {
        self.done = true;
        out.push(&std::mem::take(&mut self.held));
    }
}

/// A started command with its channel.
pub struct Remote {
    pub channel: Channel<Msg>,
    slot: ChannelSlot,
    /// Leader of its process group, once it is known.
    pid: Option<u32>,
}

impl Remote {
    /// Stop the command with its child processes and close the channel. True
    /// when they are known to have ended.
    pub async fn stop(self) -> bool {
        let Remote {
            mut channel,
            slot,
            pid,
        } = self;
        let conn = &slot.conn;
        // Not both: some programs take a second SIGTERM as an order to skip
        // their cleanup.
        if pid.is_none() {
            let _ = channel.signal(Sig::TERM).await;
        }
        let _ = channel.eof().await;
        let mut ended = false;
        let stopped = {
            let kill = async {
                match pid {
                    Some(pid) => conn.kill(pid).await,
                    None => {
                        tokio::time::sleep(STOP_GRACE).await;
                        false
                    }
                }
            };
            tokio::pin!(kill);
            loop {
                // The output must be read: unread data of one channel stops
                // the whole connection.
                tokio::select! {
                    done = &mut kill => break done,
                    msg = channel.wait(), if !ended => {
                        ended = msg.is_none();
                        if ended && pid.is_none() {
                            break true;
                        }
                    }
                }
            }
        };
        if !ended {
            ended = timeout(Duration::from_secs(1), async {
                while channel.wait().await.is_some() {}
            })
            .await
            .is_ok();
        }
        if !ended {
            conn.stuck.fetch_add(1, Ordering::SeqCst);
        }
        let _ = channel.close().await;
        // An open channel means that some process still has the output open.
        stopped && ended && !conn.handle.is_closed()
    }

    /// Start `bash`, which reads its commands from the channel.
    pub async fn shell(conn: &Arc<SshConnection>, wait: Duration) -> Result<Self, ExecError> {
        let (mut channel, slot) = conn.open_channel(wait).await?;
        let mut line = PidLine::new();
        channel
            .exec(true, with_pid_line(&line.mark, "bash"))
            .await
            .map_err(|e| ExecError::NotSent(format!("cannot start bash: {e}")))?;
        let (mut pid, mut noise) = (None, Collected::new(1000));
        let ready = timeout(OPEN_TIMEOUT, async {
            while !line.done {
                match channel.wait().await {
                    Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                        line.push(&data, &mut pid, &mut noise)
                    }
                    Some(ChannelMsg::Failure | ChannelMsg::Close) | None => return false,
                    Some(_) => {}
                }
            }
            true
        })
        .await;
        if !matches!(ready, Ok(true)) {
            line.end(&mut noise);
            let _ = channel.close().await;
            return Err(if conn.handle.is_closed() {
                ExecError::NotSent("cannot start bash: the connection dropped".into())
            } else {
                ExecError::Failed(format!("cannot start bash: {}", noise.text()))
            });
        }
        Ok(Self { channel, slot, pid })
    }
}

/// A running command. Dropping it before [`Running::finish`] stops the
/// command: that is how a cancelled call ends it.
struct Running(Option<Remote>);

impl Running {
    fn remote(&mut self) -> &mut Remote {
        self.0.as_mut().expect("the command is running")
    }

    fn finish(&mut self) {
        self.0 = None;
    }

    /// See [`Remote::stop`]. It goes on when the caller stops waiting.
    fn stop(&mut self) -> Option<tokio::task::JoinHandle<bool>> {
        let runtime = tokio::runtime::Handle::try_current().ok()?;
        self.0.take().map(|r| runtime.spawn(r.stop()))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Exit code for a process ended by `signal`, as a shell reports it.
fn signal_exit_code(signal: &Sig) -> i32 {
    128 + match signal {
        Sig::HUP => 1,
        Sig::INT => 2,
        Sig::QUIT => 3,
        Sig::ILL => 4,
        Sig::ABRT => 6,
        Sig::FPE => 8,
        Sig::KILL => 9,
        Sig::USR1 => 10,
        Sig::SEGV => 11,
        Sig::PIPE => 13,
        Sig::ALRM => 14,
        Sig::TERM => 15,
        Sig::Custom(_) => 0,
    }
}

/// Run a command on its own channel; returns (exit_code, stdout, stderr).
///
/// `timeout_ms` limits first the wait for a free channel, then the command.
/// On a timeout the command gets `SIGTERM` (see [`Remote::stop`]); the error
/// says whether it ended and carries the output so far. `limit` is the size of each stream that is kept.
///
/// A command ended by a signal has the exit code 128 + the signal's number.
/// Exit code -1: the server closed the channel without a status.
///
/// Errors say whether the command was sent (see [`ExecError`]), so the caller
/// knows whether a retry is safe.
pub async fn exec_command(
    conn: &Arc<SshConnection>,
    command: &str,
    input: Option<&[u8]>,
    timeout_ms: u64,
    limit: usize,
) -> Result<(i32, String, String), ExecError> {
    let time = Duration::from_millis(timeout_ms);
    let (channel, slot) = conn.open_channel(time).await?;
    let mut running = Running(Some(Remote {
        channel,
        slot,
        pid: None,
    }));
    let mut line = PidLine::new();
    let command = with_pid_line(&line.mark, command);
    let deadline = Instant::now() + time;
    let (mut stdout, mut stderr) = (Collected::new(limit), Collected::new(limit));
    let mut status: Option<(i32, Option<Sig>)> = None;

    let run = async {
        let Remote { channel, pid, .. } = running.remote();
        if let Err(e) = channel.exec(true, command).await {
            return Err(if closed_soon(&conn.handle).await {
                ExecError::Lost(format!("connection dropped while sending the command: {e}"))
            } else {
                ExecError::Failed(format!("exec request failed: {e}"))
            });
        }
        // Standard input, then EOF, so a command that reads it does not hang.
        // It goes out while the output is read: a command may end without
        // reading all of it, and the exit code tells what happened.
        let mut stdin = channel.make_writer();
        let send = async move {
            if stdin.write_all(input.unwrap_or_default()).await.is_ok() {
                let _ = stdin.shutdown().await;
            }
        };
        tokio::pin!(send);
        let mut sent = false;
        loop {
            let msg = tokio::select! {
                _ = &mut send, if !sent => {
                    sent = true;
                    continue;
                }
                msg = channel.wait() => msg,
            };
            let Some(msg) = msg else { break };
            match msg {
                ChannelMsg::Data { data } => stdout.push(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => line.push(&data, pid, &mut stderr),
                ChannelMsg::Failure => {
                    let _ = channel.close().await;
                    return Ok(false);
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    status = Some((exit_status as i32, None));
                }
                ChannelMsg::ExitSignal { signal_name, .. } => {
                    status = Some((signal_exit_code(&signal_name), Some(signal_name)));
                }
                _ => {}
            }
        }
        Ok(true)
    };
    let ended = timeout_at(deadline, run).await;
    line.end(&mut stderr);

    let partial = || {
        let (out, err) = (stdout.text(), stderr.text());
        if out.is_empty() && err.is_empty() {
            String::new()
        } else {
            format!("{PARTIAL_OUTPUT}stdout:\n{out}\nstderr:\n{err}")
        }
    };
    match ended {
        Err(_) if conn.handle.is_closed() => {
            return Err(ExecError::Lost(format!(
                "connection dropped while the command was running (no result after \
                 {timeout_ms} ms){}",
                partial()
            )))
        }
        Err(_) => {
            let pid = running.remote().pid;
            let stopped = match running.stop() {
                Some(stopping) => stopping.await.unwrap_or(false),
                None => false,
            };
            let state = match (stopped, pid) {
                (true, _) => "it was stopped".to_string(),
                (false, Some(pid)) => format!(
                    "it was told to stop but MAY STILL BE RUNNING: look at process group {pid} \
                     before you start it again"
                ),
                (false, None) => "it was told to stop but MAY STILL BE RUNNING: check before you \
                                  start it again"
                    .to_string(),
            };
            return Err(ExecError::Failed(format!(
                "command timed out after {timeout_ms} ms; {state}. Run long operations with \
                 ssh_job_start{}",
                partial()
            )));
        }
        Ok(result) => {
            if !result? {
                running.finish();
                return Err(ExecError::Failed(EXEC_REFUSED.into()));
            }
        }
    }
    running.finish();

    let mut err = stderr.text();
    let mut note = |text: String| {
        if !err.is_empty() {
            err.push('\n');
        }
        err.push_str(&text);
    };
    let code = match status {
        Some((code, None)) => code,
        Some((code, Some(signal))) => {
            let name = match &signal {
                Sig::Custom(name) => name.clone(),
                known => format!("{known:?}"),
            };
            note(format!("[ssh-mcp: the command was ended by signal {name}]"));
            code
        }
        None if closed_soon(&conn.handle).await => {
            return Err(ExecError::Lost(format!(
                "connection dropped while the command was running{}",
                partial()
            )))
        }
        None => {
            note("[ssh-mcp: the server closed the channel without an exit code; the result is unknown]".into());
            -1
        }
    };
    Ok((code, stdout.text(), err))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_keeps_split_characters_and_indentation() {
        let text = "  a: 1\nпривет\n\n";
        for cut in 0..text.len() {
            let mut c = Collected::new(1000);
            c.push(&text.as_bytes()[..cut]);
            c.push(&text.as_bytes()[cut..]);
            assert_eq!(c.text(), "  a: 1\nпривет", "{cut}");
        }
    }

    #[test]
    fn the_pid_line_is_found_in_any_pieces_and_removed() {
        let mark = PidLine::new().mark;
        let whole = format!("motd\n{mark} 4711\nerr {mark} 1\n");
        for cut in 0..whole.len() {
            let (mut out, mut pid) = (Collected::new(1000), None);
            let mut line = PidLine::new();
            line.mark = mark.clone();
            line.push(&whole.as_bytes()[..cut], &mut pid, &mut out);
            line.push(&whole.as_bytes()[cut..], &mut pid, &mut out);
            assert_eq!(pid, Some(4711), "{cut}");
            assert_eq!(out.text(), format!("motd\nerr {mark} 1"), "{cut}");
        }
        let (mut out, mut pid) = (Collected::new(1000), None);
        let mut line = PidLine::new();
        line.push(b"no line", &mut pid, &mut out);
        line.end(&mut out);
        assert_eq!((pid, out.text().as_str()), (None, "no line"));
        assert_eq!(without_pid_line(&with_pid_line(&mark, "a 'b'")), "a 'b'");
    }

    #[test]
    fn long_output_keeps_its_start_and_end() {
        let text = format!("start{}end", "ж".repeat(500));
        for (limit, chunk) in [(100, 7), (101, 64), (102, 2000)] {
            let mut c = Collected::new(limit);
            text.as_bytes().chunks(chunk).for_each(|b| c.push(b));
            let got = c.text();
            assert!(got.starts_with("startж") && got.ends_with("жend"), "{got}");
            assert!(got.contains(&format!("of {} bytes left out", text.len())));
            assert!(!got.contains('\u{FFFD}'), "{got}");
        }
        let mut c = Collected::new(6);
        c.push(b"abcdef");
        assert_eq!(c.text(), "abcdef");
    }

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
