use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    tool, tool_router, ErrorData,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::server::SshMcpServer;

fn invalid_err(msg: impl ToString) -> ErrorData {
    ErrorData::invalid_params(msg.to_string(), None)
}

fn default_lines_50() -> u32 {
    50
}

// ── param structs ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct DockerParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    server: String,
    /// Action: ps | start | stop | restart | logs | exec | pull | inspect
    action: String,
    /// Container name or ID (required for most actions)
    container: Option<String>,
    /// Command to run inside container (required for exec action)
    command: Option<String>,
    /// Image name (required for pull action)
    image: Option<String>,
    /// Number of log lines to show (default: 50)
    #[serde(default = "default_lines_50")]
    lines: u32,
    /// Prefix with sudo (default: false)
    #[serde(default)]
    sudo: bool,
    /// Override the timeout in milliseconds for slow actions like 'pull' (default: 300000).
    #[serde(default)]
    timeout_ms: Option<u64>,
}

// ── tool implementations ──────────────────────────────────────────────────────

#[tool_router(router = extras_tool_router, vis = "pub(crate)")]
impl SshMcpServer {
    #[tool(
        description = "Docker container management. action: ps | start | stop | restart | logs | exec | pull | inspect. Use 'container' for name/ID, 'command' for exec, 'image' for pull."
    )]
    async fn vps_docker(
        &self,
        Parameters(params): Parameters<DockerParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let sudo = if params.sudo { "sudo " } else { "" };

        let require_container = || {
            params
                .container
                .as_deref()
                .ok_or_else(|| invalid_err("'container' required for this action"))
        };

        let cmd = match params.action.as_str() {
            "ps" => format!("{sudo}docker ps -a"),
            "start"   => format!("{sudo}docker start {}", shell_quote(require_container()?)),
            "stop"    => format!("{sudo}docker stop {}", shell_quote(require_container()?)),
            "restart" => format!("{sudo}docker restart {}", shell_quote(require_container()?)),
            "inspect" => format!("{sudo}docker inspect {}", shell_quote(require_container()?)),
            "logs" => format!(
                "{sudo}docker logs --tail={} {}",
                params.lines,
                shell_quote(require_container()?)
            ),
            "exec" => {
                let container = require_container()?;
                let command = params.command.as_deref()
                    .ok_or_else(|| invalid_err("'command' required for exec action"))?;
                format!("{sudo}docker exec {} {}", shell_quote(container), command)
            }
            "pull" => {
                let image = params.image.as_deref()
                    .ok_or_else(|| invalid_err("'image' required for pull action"))?;
                format!("{sudo}docker pull {}", shell_quote(image))
            }
            other => return Err(invalid_err(format!(
                "Unknown action '{}'. Use: ps | start | stop | restart | logs | exec | pull | inspect", other
            ))),
        };

        let timeout_ms = params.timeout_ms.unwrap_or(if params.action == "pull" {
            300_000
        } else {
            60_000
        });

        let (exit_code, stdout, stderr) = self.exec(&params.server, &cmd, timeout_ms).await?;

        Ok(CallToolResult::success(vec![Content::text(format!(
            "exit_code: {}\n{}{}",
            exit_code,
            stdout,
            if stderr.is_empty() {
                String::new()
            } else {
                format!("\n[stderr]\n{}", stderr)
            }
        ))]))
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
