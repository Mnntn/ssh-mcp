//! `ssh_job_*`: commands that outlive the SSH connection (#46).
//!
//! A job is a process group of its own on the server. Everything about it is
//! in `${XDG_STATE_HOME:-~/.local/state}/ssh-mcp/jobs/<id>/` there, so any
//! client can ask for it later:
//!
//! - `cmd`: the command; `log`: its stdout and stderr together;
//! - `pid`, `ident`: the group leader, and what tells it from a later process
//!   with the same number (boot id and start time);
//! - `started`, `finished`: Unix times; `exit`: the exit code, written last;
//! - `cancelled`: present after `ssh_job_cancel`;
//! - `server`: the name it was started under, whose policy allowed it.
//!
//! The leader stays until the last process of its group ends. So a child the
//! command left behind can still be stopped, and the group's number is not
//! given to other processes meanwhile.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    tool, tool_router, ErrorData,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::inventory::Resolved;
use crate::policy::{shell_quote, Class, Plan};
use crate::server::SshMcpServer;
use crate::state::OUTPUT_LIMIT;

const MAX_WAIT_SECONDS: u64 = 3600;
/// Time a cancelled job has to end before it is killed.
const CANCEL_SECONDS: u32 = 10;

fn invalid_err(msg: impl ToString) -> ErrorData {
    ErrorData::invalid_params(msg.to_string(), None)
}

fn default_lines() -> u32 {
    50
}

// ── param structs ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct JobStartParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// Shell command to run in the background. Its stdin is empty.
    command: String,
    /// Working directory (default: the login directory)
    cwd: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct JobStatusParams {
    /// ID from ssh_job_start or ssh_job_list.
    job_id: String,
    /// Wait up to this many seconds for the job to end (default: 0, at most
    /// 3600). Returns as soon as it ends.
    #[serde(default)]
    wait_seconds: u64,
    /// How many of the last output lines to return (default: 50)
    #[serde(default = "default_lines")]
    lines: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct JobCancelParams {
    /// ID from ssh_job_start or ssh_job_list.
    job_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct JobListParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
}

// ── plans (ADR 2.1) ──────────────────────────────────────────────────────────

/// Class C like `ssh_exec`: the policy checks the agent's command.
pub(crate) fn plan_job_start(p: &JobStartParams) -> Result<Plan, String> {
    if p.command.trim().is_empty() {
        return Err("empty command".into());
    }
    let command = match &p.cwd {
        Some(cwd) => format!("cd {} && {}", shell_quote(cwd), p.command),
        None => p.command.clone(),
    };
    Ok(Plan::new(Class::C, None, command))
}

/// Split `<server>/<id>`. The id goes into scripts, so its form is checked.
fn split_id(job_id: &str) -> Result<(&str, &str), String> {
    job_id
        .rsplit_once('/')
        .filter(|(_, id)| {
            id.len() == 12 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
        .ok_or_else(|| format!("invalid jobId {job_id:?}: use the ID from ssh_job_start"))
}

pub(crate) fn plan_job_status(p: &JobStatusParams) -> Result<(String, Plan), String> {
    let (server, id) = split_id(&p.job_id)?;
    if p.wait_seconds > MAX_WAIT_SECONDS {
        return Err(format!("waitSeconds must be at most {MAX_WAIT_SECONDS}"));
    }
    let plan = Plan::new(Class::R, None, format!("job status {id}"));
    Ok((server.to_string(), plan))
}

/// Class R although it stops a process: it reaches only jobs started under the
/// same server name, so the policy of that name allowed them.
pub(crate) fn plan_job_cancel(p: &JobCancelParams) -> Result<(String, Plan), String> {
    let (server, id) = split_id(&p.job_id)?;
    let plan = Plan::new(Class::R, None, format!("job cancel {id}"));
    Ok((server.to_string(), plan))
}

pub(crate) fn plan_job_list(_: &JobListParams) -> Plan {
    Plan::new(Class::R, None, "job list")
}

// ── scripts ──────────────────────────────────────────────────────────────────

/// Definitions shared by the scripts. `state <dir>` prints one line:
/// `running`, `exited <code>`, `cancelled <code>`, `lost` (the process is
/// gone without an exit code: killed, or the server restarted). `alive`: some
/// process of the job is left, also after its command has ended.
const COMMON: &str = r#"
jobs="${XDG_STATE_HOME:-$HOME/.local/state}/ssh-mcp/jobs"
ident() {
  cat /proc/sys/kernel/random/boot_id 2>/dev/null
  cut -d' ' -f22 "/proc/$1/stat" 2>/dev/null
  :
}
alive() {
  p=$(cat "$1/pid" 2>/dev/null) && [ -n "$p" ] && kill -0 "$p" 2>/dev/null &&
    [ "$(ident "$p")" = "$(cat "$1/ident" 2>/dev/null)" ]
}
state() {
  if [ ! -e "$1/exit" ] && alive "$1"; then echo running; return; fi
  if [ -e "$1/cancelled" ]; then w=cancelled; else w=exited; fi
  if [ ! -e "$1/exit" ]; then echo lost; return; fi
  if alive "$1"; then more=' (child processes still running)'; else more=; fi
  echo "$w $(cat "$1/exit")$more"
}
"#;

/// Runs in the job's own session with the job directory as `$1` and the
/// login's umask as `$2`: the command must not get the one of our files. The traps
/// let it record the exit code after a cancel; unlike ignored signals they
/// are not inherited by the command.
const RUNNER: &str = r#"
trap : HUP INT TERM
{ cat /proc/sys/kernel/random/boot_id; cut -d" " -f22 "/proc/$$/stat"; } >"$1/ident" 2>/dev/null
date +%s >"$1/started"
echo $$ >"$1/pid.new"; mv "$1/pid.new" "$1/pid"
(umask "$2"; exec "${SHELL:-/bin/sh}" "$1/cmd") & c=$!
while :; do wait "$c"; r=$?; kill -0 "$c" 2>/dev/null || break; done
date +%s >"$1/finished"
echo "$r" >"$1/exit.new"; mv "$1/exit.new" "$1/exit"
# "pid ppid pgid" of every process. Minimal Linux systems have no `ps`.
list() {
  if [ -r /proc/self/stat ]; then
    cat /proc/[0-9]*/stat | sed "s/^\([0-9]*\) .*) . \([0-9]*\) \([0-9]*\) .*/\1 \2 \3/"
  else ps -A -o pid= -o ppid= -o pgid=; fi
}
# Children the command left have another parent now; the tools here have us.
while list >"$1/ps" 2>/dev/null
  awk -v g=$$ '$3 == g && $1 != g && $2 != g { n = 1 } END { exit !n }' "$1/ps"
do sleep 2; done
rm -f "$1/ps"
"#;

fn sh(script: &str) -> String {
    format!("sh -c {}", shell_quote(&format!("{COMMON}{script}")))
}

/// Reads the command from stdin, `size` bytes: a dropped connection must not
/// start a part of it. Also removes jobs that ended over a week ago.
fn start_script(id: &str, name: &str, size: usize) -> String {
    sh(&format!(
        r#"
mask=$(umask)
umask 077
mkdir -p "$jobs" || exit 1
find "$jobs" -mindepth 1 -maxdepth 1 -type d -mtime +7 2>/dev/null | while read -r old; do
  alive "$old" || rm -rf -- "$old"
done
j="$jobs/{id}"
mkdir "$j" && cat >"$j/cmd" && printf '%s\n' {name} >"$j/server" || exit 1
if [ "$(wc -c <"$j/cmd")" -ne {size} ]; then
  echo "the command arrived incomplete, nothing was started" >&2; rm -rf -- "$j"; exit 1
fi
if command -v setsid >/dev/null 2>&1; then
  setsid sh -c {runner} ssh-mcp-job "$j" "$mask" </dev/null >"$j/log" 2>&1 &
elif command -v perl >/dev/null 2>&1; then
  perl -e 'use POSIX; setsid(); exec @ARGV' sh -c {runner} ssh-mcp-job "$j" "$mask" </dev/null >"$j/log" 2>&1 &
else
  echo "the server has neither setsid nor perl, one is needed to start a job" >&2; rm -rf -- "$j"; exit 1
fi
n=0
while [ ! -e "$j/pid" ] && [ $n -lt 50 ]; do sleep 0.1; n=$((n+1)); done
if [ ! -e "$j/pid" ]; then
  echo "job {id} has not confirmed its start in 5 s; it may still start. Look at ssh_job_list before you start it again. $(cat "$j/log")" >&2
  exit 1
fi
echo "log: $j/log"
"#,
        runner = shell_quote(RUNNER),
        name = shell_quote(name),
    ))
}

/// The job's directory in `$j`, and a report on it as the function `report`.
fn on_job(id: &str, lines: u32, script: &str) -> String {
    sh(&format!(
        r#"
j="$jobs/{id}"
if [ ! -d "$j" ]; then echo "no such job on this server; jobs are removed a week after they end" >&2; exit 1; fi
report() {{
  s=$(state "$j")
  a=$(cat "$j/started" 2>/dev/null || date +%s); b=$(cat "$j/finished" 2>/dev/null || date +%s)
  echo "state: $s"
  if [ "$s" = lost ]; then echo "the process is gone without an exit code: it was killed or the server restarted"
  else echo "seconds: $((b-a))"; fi
  echo "log: $j/log ($(($(wc -c <"$j/log"))) bytes)"
  echo "last lines:"
  tail -n {lines} "$j/log"
}}
{script}"#
    ))
}

fn status_script(id: &str, wait: u64, lines: u32) -> String {
    on_job(
        id,
        lines,
        &format!(
            r#"n=0
while [ $n -lt {wait} ] && [ "$(state "$j")" = running ]; do sleep 1; n=$((n+1)); done
report
"#
        ),
    )
}

/// `kill` without `--` before the group: dash takes that for a number.
fn cancel_script(id: &str, name: &str) -> String {
    on_job(
        id,
        20,
        &format!(
            r#"by=$(cat "$j/server")
if [ "$by" != {name} ]; then
  echo "the job was started as server '$by'; cancel it under that name" >&2; exit 1
fi
if ! alive "$j"; then echo "the job had already ended"; report; exit 0; fi
p=$(cat "$j/pid")
if [ -e "$j/exit" ]; then echo "the command had already ended; stopping its child processes"
else : >"$j/cancelled"; fi
kill -TERM "-$p"
n=0
while kill -0 "-$p" 2>/dev/null && [ $n -lt {CANCEL_SECONDS} ]; do sleep 1; n=$((n+1)); done
if kill -0 "-$p" 2>/dev/null; then
  echo "it did not end in {CANCEL_SECONDS} s after SIGTERM and was killed"
  kill -KILL "-$p"
  [ -e "$j/exit" ] || {{ date +%s >"$j/finished"; echo 137 >"$j/exit"; }}
  sleep 1
fi
report
"#,
            name = shell_quote(name)
        ),
    )
}

const LIST_SCRIPT: &str = r#"
[ -d "$jobs" ] || exit 0
cd "$jobs" || exit 1
for j in $(ls -t); do
  [ -e "$j/cmd" ] || continue
  a=$(cat "$j/started" 2>/dev/null || date +%s); b=$(cat "$j/finished" 2>/dev/null || date +%s)
  printf '%s\n' "$j|$(state "$j")|$((b-a)) s|$(head -n 1 "$j/cmd" | cut -c 1-120)"
done
"#;

// ── tools ────────────────────────────────────────────────────────────────────

impl SshMcpServer {
    /// The name a job belongs to. One-off connections share the policy of
    /// `[defaults]` and get a new ID each time, so they share one name.
    async fn job_owner(&self, server: &str) -> Result<String, ErrorData> {
        Ok(match self.resolve(server).await? {
            Resolved::Named(s) => s.name,
            Resolved::Adhoc(_) => "adhoc".into(),
        })
    }

    /// Run a job script; the text it printed, or its error.
    async fn job_script(
        &self,
        server: &str,
        script: &str,
        input: Option<&[u8]>,
        timeout_ms: u64,
    ) -> Result<String, ErrorData> {
        // The job inherits this environment; XDG_STATE_HOME in it moves the jobs.
        let script = format!("{}{script}", self.env_prefix(server).await?);
        let (code, out, err) = self
            .exec_input(server, &script, input, timeout_ms, OUTPUT_LIMIT)
            .await?;
        if code != 0 {
            return Err(ErrorData::internal_error(format!("{server}: {err}"), None));
        }
        Ok(out)
    }
}

#[tool_router(router = job_tool_router, vis = "pub(crate)")]
impl SshMcpServer {
    #[tool(
        description = "Start a long shell command as a background job on the server and return its jobId at once. The job keeps running when the connection drops or this chat closes. Then use ssh_job_status with waitSeconds instead of polling loops. The server's policy checks the command as in ssh_exec."
    )]
    async fn ssh_job_start(
        &self,
        Parameters(p): Parameters<JobStartParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let command = plan_job_start(&p).map_err(invalid_err)?.command + "\n";
        let id = &uuid::Uuid::new_v4().simple().to_string()[..12];
        let name = self.job_owner(&p.server).await?;
        let out = self
            .job_script(
                &p.server,
                &start_script(id, &name, command.len()),
                Some(command.as_bytes()),
                30_000,
            )
            .await?;
        Ok(CallToolResult::success(vec![Content::text(format!(
            "jobId: {}/{id}\n{out}",
            p.server
        ))]))
    }

    #[tool(
        description = "State of a background job: running, exited <code>, cancelled <code> or lost, with its run time and last output lines. waitSeconds waits for the end of the job on the server."
    )]
    async fn ssh_job_status(
        &self,
        Parameters(p): Parameters<JobStatusParams>,
    ) -> Result<CallToolResult, ErrorData> {
        plan_job_status(&p).map_err(invalid_err)?;
        let (server, id) = split_id(&p.job_id).map_err(invalid_err)?;
        let script = status_script(id, p.wait_seconds, p.lines);
        let out = self
            .job_script(server, &script, None, (p.wait_seconds + 30) * 1000)
            .await?;
        Ok(CallToolResult::success(vec![Content::text(out)]))
    }

    #[tool(
        description = "Stop a background job and its child processes: SIGTERM, then SIGKILL after 10 seconds. Also stops child processes that a finished command left. Returns the final state."
    )]
    async fn ssh_job_cancel(
        &self,
        Parameters(p): Parameters<JobCancelParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let (server, id) = split_id(&p.job_id).map_err(invalid_err)?;
        let name = self.job_owner(server).await?;
        let out = self
            .job_script(server, &cancel_script(id, &name), None, 60_000)
            .await?;
        Ok(CallToolResult::success(vec![Content::text(out)]))
    }

    #[tool(
        description = "Background jobs on a server, newest first: jobId | state | run time | command. Shows jobs of every client; they are removed a week after they end."
    )]
    async fn ssh_job_list(
        &self,
        Parameters(p): Parameters<JobListParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = self
            .job_script(&p.server, &sh(LIST_SCRIPT), None, 30_000)
            .await?;
        let text = if out.is_empty() {
            "no jobs".to_string()
        } else {
            out.lines()
                .map(|l| format!("{}/{l}", p.server))
                .collect::<Vec<_>>()
                .join("\n")
        };
        Ok(CallToolResult::success(vec![Content::text(text)]))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::server::tests::{owner, start_shell_server};
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn a_job_id_cannot_carry_shell_text() {
        assert_eq!(
            split_id("adhoc-a/0123456789ab"),
            Ok(("adhoc-a", "0123456789ab"))
        );
        for bad in [
            "s/../../x",
            "s/$(id)xxxxxxx",
            "0123456789ab",
            "s/0123456789AB",
        ] {
            assert!(split_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_part_of_a_command_is_not_started() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let dir = std::env::temp_dir().join(format!("smt-{}", uuid::Uuid::new_v4().simple()));
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(start_script("0123456789ab", "s", 100))
            .env("XDG_STATE_HOME", &dir)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let ran = dir.join("ran");
        let part = format!("touch '{}'", ran.display());
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(part.as_bytes()).unwrap();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("incomplete"));
        std::thread::sleep(Duration::from_millis(500));
        assert!(!ran.exists());
        assert!(!dir.join("ssh-mcp/jobs/0123456789ab").exists());
        std::fs::remove_dir_all(dir).ok();
    }

    fn text(r: CallToolResult) -> String {
        r.content[0].as_text().unwrap().text.clone()
    }

    #[tokio::test]
    async fn a_job_outlives_its_connection_and_can_be_cancelled() {
        let (port, c) = start_shell_server().await;
        let (mcp, dir) = owner("itest-job", port);
        // Jobs of the test stay out of the home directory.
        let inv = dir.join("servers.toml");
        let mut toml = std::fs::read_to_string(&inv).unwrap();
        let (_, table) = toml.split_once("]\n").unwrap();
        let state = format!("XDG_STATE_HOME = {:?}\n", dir.join("state"));
        toml = format!(
            "{toml}[servers.itest-job.env]\n{state}GREETING = \"it's $HOME\"\n\
             [servers.itest-job-ro]\n{table}[servers.itest-job-ro.env]\n{state}"
        );
        std::env::set_var("SSH_MCP_ITEST_JOB_RO_PASSWORD", "pw");
        std::fs::write(&inv, toml).unwrap();

        let start = |cmd: String| {
            let p = json!({"server": "itest-job", "command": cmd, "cwd": dir});
            let mcp = mcp.clone();
            async move {
                let p = serde_json::from_value(p).unwrap();
                let out = text(mcp.ssh_job_start(Parameters(p)).await.unwrap());
                let id = out.lines().next().unwrap();
                id.strip_prefix("jobId: ").unwrap().to_string()
            }
        };
        let status = |id: &str, wait: u64| {
            let p = json!({"jobId": id, "waitSeconds": wait});
            let mcp = mcp.clone();
            async move {
                let p = serde_json::from_value(p).unwrap();
                text(mcp.ssh_job_status(Parameters(p)).await.unwrap())
            }
        };

        let id = start("echo \"$GREETING\"; sleep 1.5; pwd >&2; exit 7".into()).await;
        assert!(status(&id, 0).await.starts_with("state: running"));
        // Every connection drops while the job runs.
        let handles: Vec<_> = c.handles.lock().unwrap().clone();
        for h in handles {
            h.disconnect(russh::Disconnect::ByApplication, "x".into(), String::new())
                .await
                .ok();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let out = status(&id, 20).await;
        assert!(out.starts_with("state: exited 7"), "{out}");
        let home = std::env::var("HOME").unwrap();
        assert!(out.contains(&format!("it's {home}")), "{out}");
        assert!(
            out.contains(dir.file_name().unwrap().to_str().unwrap()),
            "{out}"
        );

        // The command has the umask of the login, not the one of our files.
        let id_mask = start("umask".into()).await;
        let out = status(&id_mask, 10).await;
        let login = mcp.exec("itest-job", "umask", 5_000).await.unwrap().1;
        let mask = out.split("last lines:\n").nth(1).unwrap().lines().next();
        let octal = |s: &str| u32::from_str_radix(s, 8).unwrap();
        assert_eq!(octal(mask.unwrap()), octal(&login), "{out}");

        // Cancel reaches the children, and one that ignores SIGTERM is killed.
        let (soft, hard) = (dir.join("soft"), dir.join("hard"));
        for (mark, trap, end) in [(&soft, "", "143"), (&hard, "trap '' TERM;", "137")] {
            let cmd = format!(
                "{trap} (sleep 14; touch '{}') & wait; sleep 14",
                mark.display()
            );
            let id = start(cmd).await;
            let p = serde_json::from_value(json!({"jobId": id})).unwrap();
            let out = text(mcp.ssh_job_cancel(Parameters(p)).await.unwrap());
            assert!(out.contains(&format!("state: cancelled {end}")), "{out}");
        }
        // A child left by a finished command can still be stopped.
        let left = dir.join("left");
        let cmd = format!("(sleep 6; touch '{}') & exit 0", left.display());
        let id2 = start(cmd).await;
        let out = status(&id2, 10).await;
        assert!(
            out.starts_with("state: exited 0 (child processes still running)"),
            "{out}"
        );
        let cancel = |id: String| {
            let p = serde_json::from_value(json!({"jobId": id})).unwrap();
            let mcp = mcp.clone();
            async move { mcp.ssh_job_cancel(Parameters(p)).await }
        };
        // Another name for the same account has its own policy.
        let other = id2.replace("itest-job", "itest-job-ro");
        let e = cancel(other).await.unwrap_err();
        assert!(e.message.contains("started as server 'itest-job'"), "{e}");
        let out = text(cancel(id2.clone()).await.unwrap());
        assert!(out.contains("state: exited 0\n"), "{out}");
        let out = text(cancel(id2).await.unwrap());
        assert!(out.starts_with("the job had already ended"), "{out}");

        let p = serde_json::from_value(json!({"server": "itest-job"})).unwrap();
        let list = text(mcp.ssh_job_list(Parameters(p)).await.unwrap());
        assert_eq!(list.lines().count(), 5, "{list}");
        assert!(list.contains(&format!("{id}|exited 7|")), "{list}");
        assert!(!list.contains("XDG_STATE_HOME"), "{list}");
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!soft.exists() && !hard.exists() && !left.exists());
        std::fs::remove_dir_all(dir).ok();
    }
}
