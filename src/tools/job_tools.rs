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
//! - `cancelled`: present after `ssh_job_cancel`.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    tool, tool_router, ErrorData,
};
use schemars::JsonSchema;
use serde::Deserialize;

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

/// Class R although it stops a process: it reaches only jobs that the policy
/// let an agent start, like closing a shell session.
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
/// gone without an exit code: killed, or the server restarted).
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
  if [ -e "$1/exit" ]; then echo "$w $(cat "$1/exit")"; else echo lost; fi
}
"#;

/// Runs in the job's own session with the job directory as `$1`. The traps
/// let it record the exit code after a cancel; unlike ignored signals they
/// are not inherited by the command.
const RUNNER: &str = r#"
trap : HUP INT TERM
{ cat /proc/sys/kernel/random/boot_id; cut -d" " -f22 "/proc/$$/stat"; } >"$1/ident" 2>/dev/null
date +%s >"$1/started"
echo $$ >"$1/pid.new"; mv "$1/pid.new" "$1/pid"
"${SHELL:-/bin/sh}" "$1/cmd" & c=$!
while :; do wait "$c"; r=$?; kill -0 "$c" 2>/dev/null || break; done
date +%s >"$1/finished"
echo "$r" >"$1/exit.new"; mv "$1/exit.new" "$1/exit"
"#;

fn sh(script: &str) -> String {
    format!("sh -c {}", shell_quote(&format!("{COMMON}{script}")))
}

/// Reads the command from stdin. Also removes jobs that ended over a week ago.
fn start_script(id: &str) -> String {
    sh(&format!(
        r#"
umask 077
mkdir -p "$jobs" || exit 1
find "$jobs" -mindepth 1 -maxdepth 1 -type d -mtime +7 2>/dev/null | while read -r old; do
  case "$(state "$old")" in running) ;; *) rm -rf -- "$old" ;; esac
done
j="$jobs/{id}"
mkdir "$j" && cat >"$j/cmd" || exit 1
if command -v setsid >/dev/null 2>&1; then
  setsid sh -c {runner} ssh-mcp-job "$j" </dev/null >"$j/log" 2>&1 &
elif command -v perl >/dev/null 2>&1; then
  perl -e 'use POSIX; setsid(); exec @ARGV' sh -c {runner} ssh-mcp-job "$j" </dev/null >"$j/log" 2>&1 &
else
  echo "the server has neither setsid nor perl, one is needed to start a job" >&2; rm -rf -- "$j"; exit 1
fi
n=0
while [ ! -e "$j/pid" ] && [ $n -lt 50 ]; do sleep 0.1; n=$((n+1)); done
if [ ! -e "$j/pid" ]; then echo "the job did not start: $(cat "$j/log")" >&2; exit 1; fi
echo "log: $j/log"
"#,
        runner = shell_quote(RUNNER)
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
fn cancel_script(id: &str) -> String {
    on_job(
        id,
        20,
        &format!(
            r#"if [ "$(state "$j")" != running ]; then echo "the job had already ended"; report; exit 0; fi
p=$(cat "$j/pid")
: >"$j/cancelled"
kill -TERM "-$p"
n=0
while kill -0 "-$p" 2>/dev/null && [ $n -lt {CANCEL_SECONDS} ]; do sleep 1; n=$((n+1)); done
if kill -0 "-$p" 2>/dev/null; then
  echo "it did not end in {CANCEL_SECONDS} s after SIGTERM and was killed"
  kill -KILL "-$p"
  [ -e "$j/exit" ] || {{ date +%s >"$j/finished"; echo 137 >"$j/exit"; }}
fi
report
"#
        ),
    )
}

const LIST_SCRIPT: &str = r#"
[ -d "$jobs" ] || exit 0
cd "$jobs" || exit 1
for j in $(ls -t); do
  [ -e "$j/cmd" ] || continue
  a=$(cat "$j/started" 2>/dev/null || date +%s); b=$(cat "$j/finished" 2>/dev/null || date +%s)
  echo "$j|$(state "$j")|$((b-a)) s|$(head -n 1 "$j/cmd" | cut -c 1-120)"
done
"#;

// ── tools ────────────────────────────────────────────────────────────────────

impl SshMcpServer {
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
        let command = plan_job_start(&p).map_err(invalid_err)?.command;
        let id = &uuid::Uuid::new_v4().simple().to_string()[..12];
        let out = self
            .job_script(
                &p.server,
                &start_script(id),
                Some(format!("{command}\n").as_bytes()),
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
        description = "Stop a background job and its child processes: SIGTERM, then SIGKILL after 10 seconds. Returns its final state."
    )]
    async fn ssh_job_cancel(
        &self,
        Parameters(p): Parameters<JobCancelParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let (server, id) = split_id(&p.job_id).map_err(invalid_err)?;
        let out = self
            .job_script(server, &cancel_script(id), None, 60_000)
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
        toml.push_str(&format!(
            "[servers.itest-job.env]\nXDG_STATE_HOME = {:?}\nGREETING = \"it's $HOME\"\n",
            dir.join("state")
        ));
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
        let p = serde_json::from_value(json!({"server": "itest-job"})).unwrap();
        let list = text(mcp.ssh_job_list(Parameters(p)).await.unwrap());
        assert_eq!(list.lines().count(), 3, "{list}");
        assert!(list.contains(&format!("{id}|exited 7|")), "{list}");
        assert!(!list.contains("XDG_STATE_HOME"), "{list}");
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!soft.exists() && !hard.exists(), "children were stopped");
        std::fs::remove_dir_all(dir).ok();
    }
}
