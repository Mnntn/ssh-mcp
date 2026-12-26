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
    /// The connection to the jump host that this one goes through. It ends
    /// with this one.
    pub _via: Option<Handle<VpsClientHandler>>,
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
    /// counts them, so their permits never come back.
    stuck: AtomicUsize,
    /// ssh-mcp can open this connection again itself. Not so for a one-off
    /// connection: its credentials are not kept.
    replaceable: bool,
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
    permit: OwnedSemaphorePermit,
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
        replaceable: bool,
    ) -> Self {
        Self {
            handle,
            host,
            port,
            username,
            slots: Arc::new(Semaphore::new(MAX_CHANNELS)),
            stopper: Semaphore::new(1),
            stuck: AtomicUsize::new(0),
            replaceable,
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
            let stuck = match self.stuck.load(Ordering::SeqCst) {
                0 => String::new(),
                n => format!(
                    ". Commands that did not stop hold {n} of {MAX_CHANNELS} channels; \
                     ssh_disconnect frees them"
                ),
            };
            ExecError::Busy(format!(
                "{why} for {} ms; the command was not sent. Wait for the running commands or \
                 close sessions (ssh_session_list){stuck}",
                wait.as_millis()
            ))
        };
        let stuck = |why: &str| {
            ExecError::NotSent(format!(
                "{why}: commands that did not stop still hold channels of this connection"
            ))
        };
        let replace = || self.replaceable && self.stuck.load(Ordering::SeqCst) > 0;
        let permit = self.slots.clone().acquire_owned();
        tokio::pin!(permit);
        let permit = loop {
            let look = (Instant::now() + REFUSED_RETRY).min(deadline);
            match timeout_at(look, &mut permit).await {
                Ok(Ok(permit)) => break permit,
                // Channels of stuck commands do not come back.
                _ if replace() => return Err(stuck("no SSH channel is free")),
                _ if Instant::now() >= deadline => {
                    return Err(busy("all SSH channels to this server were in use"))
                }
                _ => {}
            }
        };
        let slot = ChannelSlot {
            conn: self.clone(),
            permit,
        };
        let mut refused = 0;
        loop {
            match self.request_channel().await {
                Opened::Channel(channel) => return Ok((channel, slot)),
                Opened::Refused(why) if replace() => {
                    return Err(stuck(&format!(
                        "the server refused an SSH channel ({why:?})"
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

    /// Run a script of [`Pid::script`] and return what it printed. Its channel
    /// is free again in moments, for other stops. `None`: it did not run.
    async fn stop_step(self: &Arc<Self>, script: &str) -> Option<String> {
        let _turn = self.stopper.acquire().await.ok()?;
        let open = async {
            loop {
                match self.request_channel().await {
                    Opened::Channel(channel) => break Some(channel),
                    Opened::Refused(_) => tokio::time::sleep(REFUSED_RETRY).await,
                    Opened::Failed(_) => break None,
                }
            }
        };
        let mut channel = timeout(STEP_LIMIT, open).await.ok()??;
        let mut out = Vec::new();
        let run = async {
            let mut ran = channel.exec(true, script).await.is_ok();
            while ran {
                match channel.wait().await {
                    Some(ChannelMsg::Data { data }) => out.extend_from_slice(&data),
                    Some(ChannelMsg::Failure) => ran = false,
                    Some(_) => {}
                    None => break,
                }
            }
            ran
        };
        // After the limit too: what it printed says whether a signal was sent.
        let ran = timeout(STEP_LIMIT, run).await.unwrap_or(true);
        let _ = channel.close().await;
        ran.then(|| String::from_utf8_lossy(&out).into_owned())
    }

    /// Send `SIGTERM` to every process of the command and wait a little.
    /// OpenSSH up to at least 9.6 (Ubuntu 24.04) ignores SSH signals in a root
    /// login, so this does not use them.
    async fn kill(self: &Arc<Self>, pid: &Pid) -> Stopped {
        let Some(mut out) = self.stop_step(&pid.script(true)).await else {
            return Stopped::NotTold;
        };
        let told = out.contains("ssh-mcp-told");
        let deadline = Instant::now() + STOP_GRACE;
        loop {
            if out.contains("ssh-mcp-gone") {
                return Stopped::Yes;
            }
            if Instant::now() >= deadline {
                return if told {
                    Stopped::Told
                } else {
                    Stopped::NotTold
                };
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            out = self.stop_step(&pid.script(false)).await.unwrap_or_default();
        }
    }
}

/// What became of a command that ssh-mcp stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// No process of it is left.
    Yes,
    /// It got `SIGTERM`; it may still run.
    Told,
    /// Nothing reached it.
    NotTold,
}

/// Time for a stopped command to clean up before we stop waiting for it.
const STOP_GRACE: Duration = Duration::from_secs(3);

/// Limit for one script of [`SshConnection::kill`].
const STEP_LIMIT: Duration = Duration::from_secs(15);

/// How long a caller waits for the result of a stop. The stop itself goes on.
const STOP_WAIT: Duration = Duration::from_secs(20);

/// The login shell of a command. sshd starts it as the leader of a session of
/// its own, so its process ID is also the session ID of its child processes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pid {
    pid: u32,
    /// Start time from `/proc`, which tells the shell from a later process
    /// with the same number.
    start: Option<u64>,
}

impl Pid {
    /// Parse `<pid> [<line of /proc/<pid>/stat>]`.
    fn parse(text: &str) -> Option<Self> {
        let (pid, stat) = text.trim().split_once(' ').unwrap_or((text.trim(), ""));
        // The name in brackets may have spaces; field 22 is 20th after it.
        let start = stat
            .rsplit_once(") ")
            .and_then(|(_, rest)| rest.split(' ').nth(19)?.parse().ok());
        let pid = pid.parse().ok().filter(|p| *p > 1)?;
        Some(Self { pid, start })
    }

    /// Looks for the processes of the session, zombies aside, and with `kill`
    /// stops them first. Programs such as `timeout` have a process group of
    /// their own there. Without `/proc` (macOS, BSD) only the shell's group is
    /// found. Prints `ssh-mcp-told` when a signal was sent and `ssh-mcp-gone`
    /// when no process is left; not if some may be hidden from this user.
    ///
    /// While a process of the session is left, the system does not give its
    /// number to another one. One line, for csh.
    fn script(&self, kill: bool) -> String {
        let pid = self.pid;
        let same = self.start.map_or(String::new(), |start| {
            format!(
                "s=$(sed \"s/.*) //\" /proc/{pid}/stat 2>/dev/null | cut -d\" \" -f20); \
                 case \"$s\" in \"\"|{start}) ;; *) echo ssh-mcp-gone; exit ;; esac; "
            )
        });
        let kill = if kill {
            "for g in $(groups | sort -u); do \
             [ $g -gt 1 ] && kill -TERM -$g 2>/dev/null && echo ssh-mcp-told; done; \
             sleep 0.1 2>/dev/null; "
        } else {
            ""
        };
        // Any user can name a process ") S 1 1 <pid> ". So only numbers may
        // follow, and more of them than a name can hold (15 bytes).
        let rest = r"[-0-9 ]\{40,\}$";
        let script = format!(
            "{same}groups() {{ if [ -r /proc/self/stat ]; then \
             cat /proc/[0-9]*/stat 2>/dev/null | sed -n \
             -e \"s/^.*) [^Z] [0-9]* \\([0-9]*\\) {pid} {rest}/\\1/p\" \
             -e \"s/^.*) [^Z] [0-9]* {pid} {rest}/{pid}/p\"; \
             else ps -A -o stat= -o pgid= | \
             sed -n \"s/^ *[^Z ][^ ]*  *{pid} *$/{pid}/p\"; fi; }}; {kill}\
             if [ -z \"$(groups)\" ] && {{ kill -0 {pid} 2>/dev/null && exit; \
             [ $(id -u) = 0 ] || [ -r /proc/1/stat ] || [ ! -e /proc/self/stat ]; }}; \
             then echo ssh-mcp-gone; fi"
        );
        format!("sh -c {}", shell_quote(&script))
    }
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
/// ID of the login shell and its line of `/proc`. The form with a separate
/// `sh` works in csh and fish too.
fn with_pid_line(mark: &str, command: &str) -> String {
    format!(
        "sh -c '{{ read -r s </proc/$PPID/stat; }} 2>/dev/null; \
         echo \"{mark} $PPID $s\" >&2'\n{command}"
    )
}

/// The command without the line of [`with_pid_line`].
#[cfg(test)]
pub(crate) fn without_pid_line(command: &str) -> &str {
    match command.split_once('\n') {
        Some((line, rest)) if line.contains("\"ssh-mcp-") => rest,
        _ => command,
    }
}

/// Finds the line of [`with_pid_line`] in stderr and takes it out. Text of a
/// login script may come before it.
struct PidLine {
    mark: String,
    held: Vec<u8>,
    done: bool,
    pid: Option<Pid>,
}

impl PidLine {
    fn new() -> Self {
        Self {
            // Random, so that nothing else can print it first.
            mark: format!("ssh-mcp-{}", uuid::Uuid::new_v4().simple()),
            held: Vec::new(),
            done: false,
            pid: None,
        }
    }

    /// Take the next piece of stderr; what is not our line goes to `out`.
    fn push(&mut self, data: &[u8], out: &mut Collected) {
        if self.done {
            return out.push(data);
        }
        self.held.extend_from_slice(data);
        let mark = self.mark.as_bytes();
        let mut from = 0;
        // `set -x` in a login script shows the command first: a line counts
        // only with a number in it.
        while let Some(at) = self.held[from..]
            .windows(mark.len())
            .position(|w| w == mark)
            .map(|at| from + at)
        {
            from = at + mark.len();
            let Some(end) = self.held[from..].iter().position(|b| *b == b'\n') else {
                return;
            };
            let text = String::from_utf8_lossy(&self.held[from..from + end]);
            if let Some(pid) = Pid::parse(&text) {
                self.pid = Some(pid);
                self.held.drain(at..from + end + 1);
                return self.end(out);
            }
        }
        if self.held.len() > 64 * 1024 {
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
    line: PidLine,
}

impl Remote {
    /// Stop the command with its child processes and close the channel.
    pub async fn stop(self) -> Stopped {
        let Remote {
            mut channel,
            slot: ChannelSlot { conn, permit },
            mut line,
        } = self;
        let mut ended = false;
        // The command has just started: its line is still on the way.
        let _ = timeout(OPEN_TIMEOUT, async {
            let mut noise = Collected::new(0);
            while !line.done && !ended {
                match channel.wait().await {
                    Some(ChannelMsg::ExtendedData { data, ext: 1 }) => line.push(&data, &mut noise),
                    Some(ChannelMsg::Failure) | None => ended = true,
                    Some(_) => {}
                }
            }
        })
        .await;
        let mut stopped = Stopped::NotTold;
        if let Some(pid) = &line.pid {
            let kill = conn.kill(pid);
            tokio::pin!(kill);
            stopped = loop {
                // The output must be read: unread data of one channel stops
                // the whole connection.
                tokio::select! {
                    stopped = &mut kill => break stopped,
                    msg = channel.wait(), if !ended => ended = msg.is_none(),
                }
            };
        }
        // The last resort. Not after our own signal: some programs take a
        // second one as an order to skip their cleanup.
        if stopped == Stopped::NotTold && !ended && channel.signal(Sig::TERM).await.is_ok() {
            tracing::warn!(
                "no channel to stop a command; sent an SSH signal, which sshd may ignore"
            );
        }
        let _ = channel.eof().await;
        if !ended {
            ended = timeout(Duration::from_secs(1), async {
                while channel.wait().await.is_some() {}
            })
            .await
            .is_ok();
        }
        let _ = channel.close().await;
        if !ended {
            permit.forget();
            conn.stuck.fetch_add(1, Ordering::SeqCst);
        }
        if conn.handle.is_closed() {
            return Stopped::NotTold;
        }
        match stopped {
            // Some process still has the output open.
            Stopped::Yes if !ended => Stopped::Told,
            other => other,
        }
    }

    /// Start `bash`, which reads its commands from the channel.
    pub async fn shell(conn: &Arc<SshConnection>, wait: Duration) -> Result<Self, ExecError> {
        let (channel, slot) = conn.open_channel(wait).await?;
        let line = PidLine::new();
        let command = with_pid_line(&line.mark, "bash");
        // Stops it if the call is cancelled here.
        let mut running = Running(Some(Remote {
            channel,
            slot,
            line,
        }));
        let Remote { channel, line, .. } = running.remote();
        channel
            .exec(true, command)
            .await
            .map_err(|e| ExecError::NotSent(format!("cannot start bash: {e}")))?;
        let mut noise = Collected::new(1000);
        let ready = timeout(OPEN_TIMEOUT, async {
            while !line.done {
                match channel.wait().await {
                    Some(ChannelMsg::ExtendedData { data, ext: 1 }) => line.push(&data, &mut noise),
                    Some(ChannelMsg::Failure | ChannelMsg::Close) | None => return false,
                    Some(_) => {}
                }
            }
            true
        })
        .await;
        if ready == Ok(true) {
            return Ok(running.0.take().expect("the shell is running"));
        }
        Err(if conn.handle.is_closed() {
            ExecError::NotSent("cannot start bash: the connection dropped".into())
        } else {
            line.end(&mut noise);
            ExecError::Failed(format!("cannot start bash: {}", noise.text()))
        })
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
    fn stop(&mut self) -> Option<tokio::task::JoinHandle<Stopped>> {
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
    let line = PidLine::new();
    let command = with_pid_line(&line.mark, command);
    let mut running = Running(Some(Remote {
        channel,
        slot,
        line,
    }));
    let deadline = Instant::now() + time;
    let (mut stdout, mut stderr) = (Collected::new(limit), Collected::new(limit));
    let mut status: Option<(i32, Option<Sig>)> = None;

    let run = async {
        let Remote { channel, line, .. } = running.remote();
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
                ChannelMsg::ExtendedData { data, ext: 1 } => line.push(&data, &mut stderr),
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
    let line = &mut running.remote().line;
    if !line.done {
        // A line that arrives later still tells `stop` the process.
        stderr.push(&line.held);
    }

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
            let pid = running.remote().line.pid.as_ref().map(|p| p.pid);
            let stopped = match running.stop() {
                Some(stop) => match timeout(STOP_WAIT, stop).await {
                    Ok(Ok(stopped)) => stopped,
                    _ => Stopped::NotTold,
                },
                None => Stopped::NotTold,
            };
            let look = match pid {
                Some(pid) => format!("look at the processes of session {pid} (ps -s {pid})"),
                None => "look at its processes".to_string(),
            };
            let state = match stopped {
                Stopped::Yes => "it was stopped".to_string(),
                Stopped::Told => format!(
                    "it was told to stop but MAY STILL BE RUNNING: {look} before you start it again"
                ),
                Stopped::NotTold => format!(
                    "ssh-mcp could not stop it, it MAY STILL BE RUNNING: {look} before you start \
                     it again"
                ),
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
        let stat = format!("4711 (a b) c) S 1 4711{} 987 5", " 0".repeat(16));
        let trace = format!("+ sh -c 'echo \"{mark} $PPID\"'");
        let whole = format!("motd\n{trace}\n{mark} 4711 {stat}\nerr {mark} 1\n");
        let find = |parts: &[&[u8]]| {
            let (mut out, mut line) = (Collected::new(1000), PidLine::new());
            line.mark = mark.clone();
            parts.iter().for_each(|p| line.push(p, &mut out));
            line.end(&mut out);
            (line.pid, out.text())
        };
        let pid = |start| Some(Pid { pid: 4711, start });
        for cut in 0..whole.len() {
            let (a, b) = whole.as_bytes().split_at(cut);
            let text = format!("motd\n{trace}\nerr {mark} 1");
            assert_eq!(find(&[a, b]), (pid(Some(987)), text), "{cut}");
        }
        // No /proc on the server.
        assert_eq!(
            find(&[format!("{mark} 4711 \n").as_bytes()]),
            (pid(None), "".into())
        );
        assert_eq!(find(&[b"no line"]), (None, "no line".into()));
        assert_eq!(
            without_pid_line(&with_pid_line(&mark, "a 'b'\nc")),
            "a 'b'\nc"
        );
    }

    /// Any user of the server can choose the names of their processes.
    #[cfg(unix)]
    #[test]
    fn a_process_name_cannot_direct_a_stop() {
        let stat = |pid: u32, name: &str, state: &str, group: u32, session: u32| {
            let rest = "0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987 123456 78 18446744073709551615";
            format!("{pid} ({name}) {state} 1 {group} {session} {rest} 1 1 0 0 0 0\n")
        };
        let lines = [
            stat(4711, "bash", "S", 4711, 4711),
            stat(4712, "a) b (c", "S", 4712, 4711),
            stat(4713, "dead", "Z", 4713, 4711),
            stat(5000, ") S 1 1 4711 ", "S", 5000, 5000),
            stat(5001, ") S 1 77 4711 ", "S", 5001, 5001),
            stat(5002, "x\n9 (y) S 1 88 4711 ", "S", 5002, 5002),
            stat(5003, ") S  4711 ", "S", 5003, 5003),
        ];
        let file = std::env::temp_dir().join(format!("smt-{}", uuid::Uuid::new_v4().simple()));
        std::fs::write(&file, lines.concat()).unwrap();
        let pid = Pid {
            pid: 4711,
            start: None,
        };
        let script = pid
            .script(true)
            .replace("/proc/[0-9]*/stat", "\"$SMT_STAT\"")
            .replace("[ -r /proc/self/stat ]", "true")
            .replace("kill -TERM -$g", "echo group $g");
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .env("SMT_STAT", &file)
            .output()
            .unwrap();
        let out = String::from_utf8(out.stdout).unwrap();
        let groups: Vec<_> = out.lines().filter(|l| l.starts_with("group")).collect();
        assert_eq!(groups, ["group 4711", "group 4712"], "{out}");
        std::fs::remove_file(&file).ok();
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
