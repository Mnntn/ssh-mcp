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

fn default_sudo_true() -> bool {
    true
}

// ── param structs ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ServiceControlParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    server: String,
    /// systemd unit name e.g. mysql, php8.2-fpm, redis-server, cron
    service: String,
    /// Action: start | stop | restart | reload | status | enable | disable | is-active | is-enabled | logs
    action: String,
    /// Lines of journalctl output (only for 'logs' action, default: 50)
    #[serde(default = "default_lines_50")]
    lines: u32,
    /// Prefix with sudo (default: true)
    #[serde(default = "default_sudo_true")]
    sudo: bool,
}

// ── tool implementations ──────────────────────────────────────────────────────

#[tool_router(router = service_tool_router, vis = "pub(crate)")]
impl SshMcpServer {
    #[tool(
        description = "Control any systemd service. action: start | stop | restart | reload | status | enable | disable | is-active | is-enabled | logs. Examples: mysql, php8.2-fpm, redis-server, cron, nginx."
    )]
    async fn ubuntu_service_control(
        &self,
        Parameters(params): Parameters<ServiceControlParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let sudo = if params.sudo { "sudo " } else { "" };
        let svc = shell_quote(&params.service);

        let cmd = if params.action == "logs" {
            format!(
                "{sudo}journalctl -u {} -n {} --no-pager 2>&1",
                svc, params.lines
            )
        } else {
            match params.action.as_str() {
                "start" | "stop" | "restart" | "reload" | "status"
                | "enable" | "disable" | "is-active" | "is-enabled" => {
                    format!("{sudo}systemctl {} {}", params.action, svc)
                }
                other => return Err(invalid_err(format!(
                    "Unknown action '{}'. Use: start | stop | restart | reload | status | enable | disable | is-active | is-enabled | logs",
                    other
                ))),
            }
        };

        let (exit_code, stdout, stderr) = self.exec(&params.server, &cmd, 30_000).await?;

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
