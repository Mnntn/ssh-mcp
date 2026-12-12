use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    tool, tool_router, ErrorData,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::policy::{shell_quote, Class, Plan};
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
pub(crate) struct DockerParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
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
        let cmd = plan_docker(&params).map_err(invalid_err)?.command;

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

pub(crate) fn plan_docker(p: &DockerParams) -> Result<Plan, String> {
    let sudo = if p.sudo { "sudo " } else { "" };
    let container = || {
        p.container
            .as_deref()
            .map(shell_quote)
            .ok_or_else(|| "'container' required for this action".to_string())
    };
    let action = p.action.as_str();
    let (class, cmd) = match action {
        "ps" => (Class::R, format!("{sudo}docker ps -a")),
        "inspect" => (Class::R, format!("{sudo}docker inspect {}", container()?)),
        "logs" => (
            Class::R,
            format!("{sudo}docker logs --tail={} {}", p.lines, container()?),
        ),
        "start" | "stop" | "restart" => (
            Class::W,
            format!("{sudo}docker {action} {}", container()?),
        ),
        "pull" => {
            let image = p.image.as_deref().ok_or("'image' required for pull action")?;
            (Class::W, format!("{sudo}docker pull {}", shell_quote(image)))
        }
        "exec" => {
            let c = container()?;
            let command = p
                .command
                .as_deref()
                .ok_or("'command' required for exec action")?;
            (Class::C, format!("{sudo}docker exec {c} {command}"))
        }
        other => {
            return Err(format!(
                "Unknown action '{other}'. Use: ps | start | stop | restart | logs | exec | pull | inspect"
            ))
        }
    };
    Ok(Plan::new(class, Some(action), cmd))
}
