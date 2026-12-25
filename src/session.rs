//! Persistent shell sessions (#21): one `bash` without a PTY per session, on
//! its own channel of the server's pooled connection.
//!
//! A task per session owns the channel. It runs the commands one by one and
//! reads the channel between them, so output of background jobs never stalls
//! the shared connection and a dropped connection removes the session.
//!
//! The end of a command is a marker with a fresh id on each stream, so no
//! timeout is needed to find it. The command goes through `eval` with stdin
//! from /dev/null: an open quote or a command that reads stdin cannot swallow
//! the marker.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use russh::client::Msg;
use russh::{Channel, ChannelMsg, Sig};
use serde::Serialize;
use tokio::sync::{mpsc, oneshot};

use crate::policy::shell_quote;
use crate::state::{ChannelSlot, Collected, OUTPUT_LIMIT};

/// Half of the connection's channels ([`crate::state::MAX_CHANNELS`]); the
/// rest stays for `ssh_exec` and SFTP.
const MAX_PER_SERVER: usize = crate::state::MAX_CHANNELS / 2;

/// What one command produced.
pub(crate) struct Output {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    /// The command ended the shell, and the session with it.
    pub closed: bool,
}

#[derive(Debug)]
pub(crate) enum SessionError {
    NotFound,
    /// An earlier command timed out; the shell is gone.
    Broken,
    TimedOut(u64),
    /// The connection dropped or the session was closed during the command.
    Lost,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionInfo {
    session_id: String,
    server: String,
    /// `ready`, `busy` or `broken`.
    state: &'static str,
    age_seconds: u64,
    idle_seconds: u64,
}

struct Job {
    command: String,
    timeout_ms: u64,
    reply: oneshot::Sender<Result<Output, SessionError>>,
}

struct Entry {
    server: String,
    created: Instant,
    last_used: Instant,
    busy: bool,
    broken: bool,
    jobs: mpsc::Sender<Job>,
    /// Dropping the entry closes the channel, even during a command.
    _close: oneshot::Sender<()>,
}

/// The owner's open sessions.
#[derive(Clone, Default)]
pub(crate) struct Sessions {
    inner: Arc<Mutex<HashMap<String, Entry>>>,
}

impl Sessions {
    fn map(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Register a channel that already runs `bash`. The id is
    /// `<server>/<uuid>`, so the policy knows the server from the id alone.
    pub(crate) fn open(
        &self,
        server: &str,
        channel: Channel<Msg>,
        slot: ChannelSlot,
    ) -> Result<String, String> {
        let id = format!("{server}/{}", uuid::Uuid::new_v4().simple());
        let (jobs, jobs_rx) = mpsc::channel(8);
        let (close, closed) = oneshot::channel();
        {
            let mut map = self.map();
            let open = map.values().filter(|e| e.server == server && !e.broken);
            if open.count() >= MAX_PER_SERVER {
                tokio::spawn(async move {
                    let _ = channel.close().await;
                    drop(slot);
                });
                return Err(format!(
                    "{server}: {MAX_PER_SERVER} sessions are already open; \
                     close one with ssh_session_close"
                ));
            }
            map.insert(
                id.clone(),
                Entry {
                    server: server.to_string(),
                    created: Instant::now(),
                    last_used: Instant::now(),
                    busy: false,
                    broken: false,
                    jobs,
                    _close: close,
                },
            );
        }
        let session = run(self.clone(), id.clone(), channel, jobs_rx, closed);
        tokio::spawn(async move {
            session.await;
            drop(slot);
        });
        Ok(id)
    }

    /// Run `command` in the session; waits for the commands queued before it.
    pub(crate) async fn send(
        &self,
        id: &str,
        command: &str,
        timeout_ms: u64,
    ) -> Result<Output, SessionError> {
        let jobs = match self.map().get(id) {
            None => return Err(SessionError::NotFound),
            Some(e) if e.broken => return Err(SessionError::Broken),
            Some(e) => e.jobs.clone(),
        };
        let (reply, result) = oneshot::channel();
        let job = Job {
            command: command.to_string(),
            timeout_ms,
            reply,
        };
        // A failed send drops `reply`, so the wait below reports it.
        let _ = jobs.send(job).await;
        match result.await {
            Ok(r) => r,
            // The session ended before it reached this command.
            Err(_) => Err(match self.map().get(id) {
                Some(e) if e.broken => SessionError::Broken,
                _ => SessionError::Lost,
            }),
        }
    }

    pub(crate) fn close(&self, id: &str) -> bool {
        self.map().remove(id).is_some()
    }

    /// Close every session of `server`; returns how many there were.
    pub(crate) fn close_server(&self, server: &str) -> usize {
        let mut map = self.map();
        let before = map.len();
        map.retain(|_, e| e.server != server);
        before - map.len()
    }

    pub(crate) fn list(&self) -> Vec<SessionInfo> {
        let mut out: Vec<SessionInfo> = self
            .map()
            .iter()
            .map(|(id, e)| SessionInfo {
                session_id: id.clone(),
                server: e.server.clone(),
                state: match (e.broken, e.busy) {
                    (true, _) => "broken",
                    (_, true) => "busy",
                    _ => "ready",
                },
                age_seconds: e.created.elapsed().as_secs(),
                idle_seconds: e.last_used.elapsed().as_secs(),
            })
            .collect();
        out.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        out
    }

    fn update(&self, id: &str, f: impl FnOnce(&mut Entry)) {
        if let Some(e) = self.map().get_mut(id) {
            f(e);
            e.last_used = Instant::now();
        }
    }
}

/// How a session's task ended.
enum End {
    /// The channel is already finished.
    Gone,
    /// The shell may still run something: signal it.
    Kill,
}

async fn run(
    sessions: Sessions,
    id: String,
    mut channel: Channel<Msg>,
    mut jobs: mpsc::Receiver<Job>,
    mut closed: oneshot::Receiver<()>,
) {
    let end = tokio::select! {
        _ = &mut closed => End::Kill,
        end = serve(&sessions, &id, &mut channel, &mut jobs) => end,
    };
    // Best effort: OpenSSH may ignore a signal on a channel without a PTY.
    if matches!(end, End::Kill) {
        let _ = channel.signal(Sig::TERM).await;
    }
    let _ = channel.eof().await;
    let _ = channel.close().await;
}

/// Run queued commands until the shell or the connection ends. The registry is
/// updated before each reply, so the caller's next call sees the new state.
async fn serve(
    sessions: &Sessions,
    id: &str,
    channel: &mut Channel<Msg>,
    jobs: &mut mpsc::Receiver<Job>,
) -> End {
    loop {
        tokio::select! {
            job = jobs.recv() => {
                let Some(mut job) = job else { return End::Kill };
                // Cancelled while it waited for the commands before it.
                if job.reply.is_closed() {
                    continue;
                }
                sessions.update(id, |e| e.busy = true);
                let limit = Duration::from_millis(job.timeout_ms);
                let ran = tokio::select! {
                    r = tokio::time::timeout(limit, run_command(channel, &job.command)) => r,
                    // The caller cancelled: the shell stops like after a timeout.
                    _ = job.reply.closed() => {
                        sessions.update(id, |e| (e.busy, e.broken) = (false, true));
                        return End::Kill;
                    }
                };
                match ran {
                    Err(_) => {
                        sessions.update(id, |e| (e.busy, e.broken) = (false, true));
                        let _ = job.reply.send(Err(SessionError::TimedOut(job.timeout_ms)));
                        return End::Kill;
                    }
                    Ok(Ok(out)) if !out.closed => {
                        sessions.update(id, |e| e.busy = false);
                        let _ = job.reply.send(Ok(out));
                    }
                    Ok(result) => {
                        sessions.close(id);
                        let _ = job.reply.send(result);
                        return End::Gone;
                    }
                }
            }
            // Between commands: drop late output of background jobs.
            msg = channel.wait() => {
                if matches!(msg, None | Some(ChannelMsg::Close)) {
                    sessions.close(id);
                    return End::Gone;
                }
            }
        }
    }
}

async fn run_command(channel: &mut Channel<Msg>, command: &str) -> Result<Output, SessionError> {
    let mark = uuid::Uuid::new_v4().simple().to_string();
    // The marker is assembled by printf, so `set -x` or `set -v` cannot fake it.
    let script = format!(
        "eval -- {} </dev/null\n\
         printf '\\n__SSHMCP_%s_%d__\\n' {mark} \"$?\"; printf '\\n__SSHMCP_%s__\\n' {mark} >&2\n",
        shell_quote(command)
    );
    channel
        .data(script.as_bytes())
        .await
        .map_err(|_| SessionError::Lost)?;

    let out_mark = format!("\n__SSHMCP_{mark}_").into_bytes();
    let err_mark = format!("\n__SSHMCP_{mark}__\n").into_bytes();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let (mut status, mut err_end, mut exit) = (None, None, None);
    let text = |b: &[u8]| {
        let mut c = Collected::new(OUTPUT_LIMIT);
        c.push(b);
        c.text()
    };
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Data { data }) => {
                let from = stdout.len();
                stdout.extend_from_slice(&data);
                status = status.or_else(|| find_status(&stdout, &out_mark, from));
            }
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                let from = stderr.len();
                stderr.extend_from_slice(&data);
                err_end = err_end.or_else(|| find(&stderr, &err_mark, from));
            }
            Some(ChannelMsg::ExitStatus { exit_status }) => exit = Some(exit_status as i32),
            Some(ChannelMsg::Close) | None => {
                // `exit` or `set -e` in the command; without a status the
                // connection is gone.
                return Ok(Output {
                    exit_code: exit.ok_or(SessionError::Lost)?,
                    stdout: text(&stdout),
                    stderr: text(&stderr),
                    closed: true,
                });
            }
            Some(_) => {}
        }
        if let (Some((end, exit_code)), Some(err_end)) = (status, err_end) {
            return Ok(Output {
                exit_code,
                stdout: text(&stdout[..end]),
                stderr: text(&stderr[..err_end]),
                closed: false,
            });
        }
    }
}

/// Position of `needle`, which may start a little before `new`, the length of
/// `buf` before the last chunk.
fn find(buf: &[u8], needle: &[u8], new: usize) -> Option<usize> {
    let from = new.saturating_sub(needle.len() + 16);
    buf[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| from + i)
}

/// The complete stdout marker `<mark><exit code>__\n`: its position and code.
fn find_status(buf: &[u8], mark: &[u8], new: usize) -> Option<(usize, i32)> {
    let at = find(buf, mark, new)?;
    let rest = &buf[at + mark.len()..];
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if !rest[digits..].starts_with(b"__\n") {
        return None;
    }
    let code = std::str::from_utf8(&rest[..digits]).ok()?.parse().ok()?;
    Some((at, code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_marker_may_arrive_in_pieces() {
        let mark = b"\n__M_";
        let whole = b"out\n__M_12__\n";
        for cut in 1..whole.len() {
            assert_eq!(find_status(&whole[..cut], mark, 0), None, "{cut}");
            assert_eq!(find_status(whole, mark, cut), Some((3, 12)), "{cut}");
        }
    }
}
