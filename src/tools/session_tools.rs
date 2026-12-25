use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    tool, tool_router, ErrorData,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

use crate::policy::{shell_quote, Class, Plan};
use crate::server::{note_exit, SshMcpServer};
use crate::session::{Output, SessionError, Sessions};

/// Limit of the first command of a new session (`cd`).
const START_TIMEOUT_MS: u64 = 30_000;

fn invalid_err(msg: impl ToString) -> ErrorData {
    ErrorData::invalid_params(msg.to_string(), None)
}

fn internal_err(msg: impl ToString) -> ErrorData {
    ErrorData::internal_error(msg.to_string(), None)
}

fn default_timeout() -> u64 {
    60_000
}

fn session_err(id: &str, e: SessionError) -> ErrorData {
    const AGAIN: &str = "open a new one with ssh_session_start";
    match e {
        SessionError::NotFound => invalid_err(format!(
            "no session '{id}': it was closed or its connection dropped; {AGAIN}"
        )),
        SessionError::Broken => {
            invalid_err(format!("session '{id}' is broken after a timeout; {AGAIN}"))
        }
        SessionError::TimedOut(ms) => internal_err(format!(
            "command timed out after {ms} ms; session '{id}' is broken. ssh-mcp is \
             stopping the command, but it may still be running on the server. Check it, then {AGAIN}"
        )),
        SessionError::Lost => internal_err(format!(
            "session '{id}' ended during the command (connection dropped or session closed). \
             The result is unknown: check the server state, then {AGAIN}"
        )),
    }
}

fn text_result(text: String) -> CallToolResult {
    CallToolResult::success(vec![Content::text(text)])
}

// ── param structs ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionStartParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// Directory to start in (default: the login directory).
    cwd: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionSendParams {
    /// ID from ssh_session_start or ssh_session_list.
    pub(crate) session_id: String,
    /// Shell command to run in the session. Its stdin is /dev/null.
    command: String,
    /// Timeout in milliseconds (default: 60000). A timeout breaks the session.
    #[serde(default = "default_timeout")]
    timeout: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionCloseParams {
    /// ID from ssh_session_start or ssh_session_list.
    session_id: String,
}

// ── plans (ADR 2.1) ──────────────────────────────────────────────────────────

pub(crate) fn plan_session_start(p: &SessionStartParams) -> Plan {
    let command = match &p.cwd {
        Some(cwd) => format!("cd {}", shell_quote(cwd)),
        None => "bash".into(),
    };
    Plan::new(Class::R, None, command)
}

pub(crate) fn plan_session_send(p: &SessionSendParams) -> Plan {
    Plan::new(Class::C, None, p.command.clone())
}

/// The server part of a `<server>/<uuid>` session id.
pub(crate) fn session_server(id: &str) -> Result<&str, String> {
    id.rsplit_once('/')
        .map(|(server, _)| server)
        .ok_or_else(|| format!("invalid sessionId {id:?}: use the ID from ssh_session_start"))
}

// ── tools ────────────────────────────────────────────────────────────────────

/// Closes a session that did not start, also when the call was cancelled:
/// nobody would know its ID.
struct Opening<'a>(Option<(&'a Sessions, &'a str)>);

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        if let Some((sessions, id)) = self.0 {
            sessions.close(id);
        }
    }
}

#[tool_router(router = session_tool_router, vis = "pub(crate)")]
impl SshMcpServer {
    #[tool(
        description = "Open a persistent bash session (no PTY) on a server: cd, export and shell variables survive between ssh_session_send calls. Returns sessionId."
    )]
    pub(crate) async fn ssh_session_start(
        &self,
        Parameters(p): Parameters<SessionStartParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let env = self.env_prefix(&p.server).await?;
        let (server, shell) = self.shell(&p.server).await?;
        let id = self.sessions.open(&server, shell).map_err(invalid_err)?;
        let mut opening = Opening(Some((&self.sessions, &id)));
        // A first command proves that bash runs and applies cwd.
        let first = match p.cwd {
            Some(_) => plan_session_start(&p).command,
            None => ":".into(),
        };
        let first = format!("{env}{first}");
        let failed = match self.sessions.send(&id, &first, START_TIMEOUT_MS).await {
            Ok(Output {
                exit_code: 0,
                closed: false,
                ..
            }) => None,
            Ok(out) => Some(internal_err(format!(
                "{server}: cannot start the session: exit_code {}: {}",
                out.exit_code, out.stderr
            ))),
            Err(e) => Some(session_err(&id, e)),
        };
        if let Some(e) = failed {
            return Err(e);
        }
        opening.0 = None;
        note_exit(0);
        Ok(text_result(
            json!({"sessionId": id, "server": server}).to_string(),
        ))
    }

    #[tool(
        description = "Run a command in a session from ssh_session_start. Returns exit code, stdout, and stderr. The server's policy checks every command. A timeout breaks the session."
    )]
    async fn ssh_session_send(
        &self,
        Parameters(p): Parameters<SessionSendParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let command = plan_session_send(&p).command;
        let out = self
            .sessions
            .send(&p.session_id, &command, p.timeout)
            .await
            .map_err(|e| session_err(&p.session_id, e))?;
        note_exit(out.exit_code);
        let mut text = format!(
            "exit_code: {}\nstdout:\n{}\nstderr:\n{}",
            out.exit_code, out.stdout, out.stderr
        );
        if out.closed {
            text.push_str("\nsession closed: the shell exited");
        }
        Ok(text_result(text))
    }

    #[tool(description = "List the open shell sessions: sessionId, server, state, age, idle time.")]
    async fn ssh_session_list(&self) -> Result<CallToolResult, ErrorData> {
        let text = serde_json::to_string_pretty(&self.sessions.list()).map_err(internal_err)?;
        Ok(text_result(text))
    }

    #[tool(description = "Close a shell session.")]
    async fn ssh_session_close(
        &self,
        Parameters(p): Parameters<SessionCloseParams>,
    ) -> Result<CallToolResult, ErrorData> {
        if self.sessions.close(&p.session_id) {
            Ok(text_result(format!("Closed: {}", p.session_id)))
        } else {
            Err(invalid_err(format!("no session '{}'", p.session_id)))
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    //! Sessions end to end: the owner with its policy, an MCP client, and an
    //! in-process SSH server that runs the system `bash`.

    use std::time::Duration;

    use rmcp::model::CallToolRequestParams;
    use rmcp::service::RunningService;
    use rmcp::{RoleClient, ServiceExt};
    use serde_json::{json, Value};

    use crate::server::tests::{owner, start_server, Counters};
    use crate::server::SshMcpServer;

    struct Rig {
        client: RunningService<RoleClient, ()>,
        counters: Counters,
        server: &'static str,
        dir: std::path::PathBuf,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    /// One inventory server with the default policy: readonly.
    async fn rig(server: &'static str) -> Rig {
        let (port, counters) = start_server().await;
        let (mcp, dir) = owner(server, port);
        let inv = std::fs::read_to_string(dir.join("servers.toml")).unwrap();
        let audit = dir.join("audit.jsonl").display().to_string();
        std::fs::write(
            dir.join("servers.toml"),
            format!("[audit]\npath = {audit:?}\n{inv}"),
        )
        .unwrap();
        let (a, b) = tokio::io::duplex(1 << 16);
        let serving = tokio::spawn(async move {
            let running = SshMcpServer::serve(mcp, a).await.unwrap();
            running.waiting().await.ok();
        });
        drop(serving);
        let client = ().serve(b).await.unwrap();
        Rig {
            client,
            counters,
            server,
            dir,
        }
    }

    /// `Ok(text)` when the tool ran, `Err(text)` when refused or failed.
    async fn call(rig: &Rig, tool: &'static str, args: Value) -> Result<String, String> {
        let req =
            CallToolRequestParams::new(tool).with_arguments(args.as_object().unwrap().clone());
        match rig.client.peer().call_tool(req).await {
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

    async fn start(rig: &Rig, cwd: Option<&str>) -> String {
        let text = call(
            rig,
            "ssh_session_start",
            json!({"server": rig.server, "cwd": cwd}),
        )
        .await
        .unwrap();
        serde_json::from_str::<Value>(&text).unwrap()["sessionId"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn send(rig: &Rig, id: &str, command: &str) -> Result<String, String> {
        call(
            rig,
            "ssh_session_send",
            json!({"sessionId": id, "command": command}),
        )
        .await
    }

    fn out(stdout: &str) -> String {
        format!("exit_code: 0\nstdout:\n{stdout}\nstderr:\n")
    }

    async fn list(rig: &Rig) -> Vec<Value> {
        let text = call(rig, "ssh_session_list", json!({})).await.unwrap();
        serde_json::from_str(&text).unwrap()
    }

    #[tokio::test]
    async fn cd_and_export_survive_between_calls() {
        let rig = rig("sess-state").await;
        let id = start(&rig, None).await;

        send(&rig, &id, "cd /tmp").await.unwrap();
        assert_eq!(send(&rig, &id, "pwd").await.unwrap(), out("/tmp"));
        send(&rig, &id, "export X=1").await.unwrap();
        assert_eq!(send(&rig, &id, "echo $X").await.unwrap(), out("1"));
        // One connection, one channel for the whole session.
        use std::sync::atomic::Ordering;
        assert_eq!(rig.counters.conns.load(Ordering::SeqCst), 1);
        assert_eq!(rig.counters.execs.load(Ordering::SeqCst), 1);

        let id2 = start(&rig, Some("/tmp")).await;
        assert_eq!(send(&rig, &id2, "pwd").await.unwrap(), out("/tmp"));
        let e = call(
            &rig,
            "ssh_session_start",
            json!({"server": rig.server, "cwd": "/no/such/dir"}),
        )
        .await
        .unwrap_err();
        assert!(e.contains("/no/such/dir"), "{e}");
        assert_eq!(list(&rig).await.len(), 2, "a failed start leaves nothing");
    }

    #[tokio::test]
    async fn exit_code_stderr_and_odd_commands() {
        let rig = rig("sess-odd").await;
        let id = start(&rig, None).await;

        assert_eq!(
            send(&rig, &id, "echo a; echo b >&2; false").await.unwrap(),
            "exit_code: 1\nstdout:\na\nstderr:\nb"
        );
        // Commands that would swallow the next line of a plain shell pipe.
        assert_eq!(send(&rig, &id, "cat").await.unwrap(), out(""));
        let r = send(&rig, &id, "echo 'open quote").await.unwrap();
        assert!(!r.starts_with("exit_code: 0"), "{r}");
        send(&rig, &id, "echo trailing \\").await.unwrap();
        assert_eq!(
            send(&rig, &id, "printf no-newline").await.unwrap(),
            out("no-newline")
        );
    }

    #[tokio::test]
    async fn readonly_refuses_a_write_in_a_session() {
        let rig = rig("sess-ro").await;
        let id = start(&rig, None).await;

        let file = rig.dir.join("x");
        let e = send(&rig, &id, &format!("touch {}", file.display()))
            .await
            .unwrap_err();
        assert!(e.starts_with("policy: sess-ro (readonly):"), "{e}");
        assert!(!file.exists(), "refused before reaching the shell");
        // The session goes on.
        assert_eq!(send(&rig, &id, "echo ok").await.unwrap(), out("ok"));
    }

    #[tokio::test]
    async fn a_timeout_breaks_the_session() {
        let rig = rig("sess-slow").await;
        let id = start(&rig, None).await;

        let e = call(
            &rig,
            "ssh_session_send",
            json!({"sessionId": id, "command": "sleep 3", "timeout": 200}),
        )
        .await
        .unwrap_err();
        assert!(e.contains("timed out"), "{e}");
        let e = send(&rig, &id, "echo after").await.unwrap_err();
        assert!(e.contains("ssh_session_start"), "{e}");
        assert_eq!(list(&rig).await[0]["state"], "broken");

        call(&rig, "ssh_session_close", json!({"sessionId": id}))
            .await
            .unwrap();
        assert!(list(&rig).await.is_empty());
        assert!(send(&rig, &id, "echo gone").await.is_err());
    }

    #[tokio::test]
    async fn a_session_ends_with_its_shell_or_connection() {
        let rig = rig("sess-end").await;

        let id = start(&rig, None).await;
        let r = send(&rig, &id, "echo bye; exit 3").await.unwrap();
        assert!(r.starts_with("exit_code: 3\nstdout:\nbye\n"), "{r}");
        assert!(r.contains("session closed"), "{r}");
        assert!(list(&rig).await.is_empty());

        start(&rig, None).await;
        let handles: Vec<_> = rig.counters.handles.lock().unwrap().clone();
        for h in handles {
            h.disconnect(russh::Disconnect::ByApplication, "forced".into(), "".into())
                .await
                .ok();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(list(&rig).await.is_empty());

        start(&rig, None).await;
        call(&rig, "ssh_disconnect", json!({"server": "sess-end"}))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(list(&rig).await.is_empty());
    }
}
