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

fn default_sudo_true() -> bool {
    true
}

// ── param structs ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServiceControlParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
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
        let cmd = plan_service_control(&params).map_err(invalid_err)?.command;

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

pub(crate) fn plan_service_control(p: &ServiceControlParams) -> Result<Plan, String> {
    let sudo = if p.sudo { "sudo " } else { "" };
    let svc = shell_quote(&p.service);
    let action = p.action.as_str();
    let (class, cmd) = match action {
        "logs" => (
            Class::R,
            format!("{sudo}journalctl -u {svc} -n {} --no-pager 2>&1", p.lines),
        ),
        "status" | "is-active" | "is-enabled" => {
            (Class::R, format!("{sudo}systemctl {action} {svc}"))
        }
        "start" | "stop" | "restart" | "reload" | "enable" | "disable" => {
            (Class::W, format!("{sudo}systemctl {action} {svc}"))
        }
        other => return Err(format!(
            "Unknown action '{other}'. Use: start | stop | restart | reload | status | enable | disable | is-active | is-enabled | logs"
        )),
    };
    Ok(Plan::new(class, Some(action), cmd))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_is_a_write_with_the_adr_command() {
        let p: ServiceControlParams = serde_json::from_value(serde_json::json!({
            "server": "s", "service": "k3s", "action": "restart", "sudo": false
        }))
        .unwrap();
        let plan = plan_service_control(&p).unwrap();
        assert_eq!(
            (plan.class, plan.command.as_str()),
            (Class::W, "systemctl restart 'k3s'")
        );
    }
}
