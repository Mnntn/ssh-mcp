use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    tool, tool_router, ErrorData,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::policy::{self, shell_quote, Class, Plan};
use crate::server::SshMcpServer;

fn invalid_err(msg: impl ToString) -> ErrorData {
    ErrorData::invalid_params(msg.to_string(), None)
}

fn default_lines_100() -> u32 {
    100
}

fn default_sudo_true() -> bool {
    true
}

// ── param structs ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SystemStatsParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LogsParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// Log source: nginx-access | nginx-error | syslog | auth | mysql | php | journalctl
    service: String,
    /// Number of lines to tail (default: 100)
    #[serde(default = "default_lines_100")]
    lines: u32,
    /// Case-insensitive grep filter (optional)
    filter: Option<String>,
    /// journalctl unit name (only used when service = "journalctl")
    unit: Option<String>,
    /// Prefix commands with sudo (default: true)
    #[serde(default = "default_sudo_true")]
    sudo: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProcessParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// Action: list | find | kill
    action: String,
    /// Process name (for find or kill-by-name)
    name: Option<String>,
    /// PID to kill (for kill-by-pid)
    pid: Option<u32>,
    /// Signal to send (default: TERM)
    signal: Option<String>,
    /// Prefix kill commands with sudo (default: false)
    #[serde(default)]
    sudo: bool,
}

// ── tool implementations ──────────────────────────────────────────────────────

#[tool_router(router = system_tool_router, vis = "pub(crate)")]
impl SshMcpServer {
    #[tool(
        description = "Get disk usage, memory, CPU count, load average, and OS info in a single call. Good first check for any VPS issue."
    )]
    async fn vps_system_stats(
        &self,
        Parameters(params): Parameters<SystemStatsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let plan = plan_system_stats(&params);
        let (_, stdout, stderr) = self.exec(&params.server, &plan.command, 15_000).await?;

        let out = if stderr.is_empty() {
            stdout
        } else {
            format!("{}\n[stderr]\n{}", stdout, stderr)
        };
        Ok(CallToolResult::success(vec![Content::text(out)]))
    }

    #[tool(
        description = "Tail a log file or journalctl unit. service: nginx-access | nginx-error | syslog | auth | mysql | php | journalctl. Use 'unit' for journalctl service name. Use 'filter' for grep pattern."
    )]
    async fn vps_logs(
        &self,
        Parameters(params): Parameters<LogsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let cmd = plan_logs(&params).map_err(invalid_err)?.command;

        let (_, stdout, stderr) = self.exec(&params.server, &cmd, 30_000).await?;

        let out = if stderr.is_empty() || stdout.contains(&*stderr) {
            stdout
        } else {
            format!("{}\n[stderr]\n{}", stdout, stderr)
        };
        Ok(CallToolResult::success(vec![Content::text(out)]))
    }

    #[tool(
        description = "List, find, or kill processes. action: list (top 30 by CPU) | find (by name) | kill (by pid or name). signal: TERM | KILL | HUP | USR1 | USR2 (default: TERM)."
    )]
    async fn vps_process(
        &self,
        Parameters(params): Parameters<ProcessParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let cmd = plan_process(&params).map_err(invalid_err)?.command;

        let (exit_code, stdout, stderr) = self.exec(&params.server, &cmd, 15_000).await?;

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

// ── plans (ADR 2.1) ─────────────────────────────────────────────────────────

pub(crate) fn plan_system_stats(_p: &SystemStatsParams) -> Plan {
    Plan::new(
        Class::R,
        None,
        "echo '===DISK===' && df -h && \
         echo '===MEM===' && free -m && \
         echo '===CPU===' && nproc && uname -m && \
         echo '===LOAD===' && uptime && \
         echo '===OS===' && grep PRETTY_NAME /etc/os-release",
    )
}

pub(crate) fn plan_logs(p: &LogsParams) -> Result<Plan, String> {
    let sudo = if p.sudo { "sudo " } else { "" };
    let n = p.lines;
    let base = match p.service.as_str() {
        "nginx-access" => format!("{sudo}tail -n {n} /var/log/nginx/access.log 2>&1"),
        "nginx-error" => format!("{sudo}tail -n {n} /var/log/nginx/error.log 2>&1"),
        "syslog" => format!("{sudo}tail -n {n} /var/log/syslog 2>&1"),
        "auth" => format!("{sudo}tail -n {n} /var/log/auth.log 2>&1"),
        "mysql" => format!("{sudo}tail -n {n} /var/log/mysql/error.log 2>&1"),
        "php" => format!(
            "{sudo}tail -n {n} $(ls /var/log/php*/error.log 2>/dev/null | head -1) 2>&1"
        ),
        "journalctl" => {
            let unit = p.unit.as_deref().unwrap_or("");
            if unit.is_empty() {
                return Err("'unit' is required when service = 'journalctl'".into());
            }
            policy::check_unit(unit)?;
            format!("{sudo}journalctl -u {} -n {n} --no-pager 2>&1", shell_quote(unit))
        }
        other => {
            return Err(format!(
                "Unknown service '{other}'. Use: nginx-access | nginx-error | syslog | auth | mysql | php | journalctl"
            ))
        }
    };
    let cmd = match &p.filter {
        Some(f) => format!("{base} | grep -i {}", shell_quote(f)),
        None => base,
    };
    Ok(Plan::new(Class::R, Some(&p.service), cmd))
}

pub(crate) fn plan_process(p: &ProcessParams) -> Result<Plan, String> {
    let sudo = if p.sudo { "sudo " } else { "" };
    let action = p.action.as_str();
    match action {
        "list" => Ok(Plan::new(
            Class::R,
            Some(action),
            "ps aux --sort=-%cpu | head -30",
        )),
        "find" => {
            let name = p.name.as_deref().ok_or("'name' required for find")?;
            Ok(Plan::new(
                Class::R,
                Some(action),
                format!("ps aux | grep -i {} | grep -v grep", shell_quote(name)),
            ))
        }
        "kill" => {
            let signal = p.signal.as_deref().unwrap_or("TERM");
            policy::check_signal(signal)?;
            let cmd = if let Some(pid) = p.pid {
                format!("{sudo}kill -{signal} {pid}")
            } else if let Some(name) = &p.name {
                format!("{sudo}pkill -{signal} {}", shell_quote(name))
            } else {
                return Err("'pid' or 'name' required for kill".into());
            };
            Ok(Plan::new(Class::W, Some(action), cmd))
        }
        other => Err(format!("Unknown action '{other}'. Use: list | find | kill")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn logs(unit: &str) -> LogsParams {
        serde_json::from_value(serde_json::json!({
            "server": "s", "service": "journalctl", "unit": unit, "sudo": false
        }))
        .unwrap()
    }

    #[test]
    fn logs_unit_is_checked_and_quoted() {
        let p = plan_logs(&logs("nginx.service")).unwrap();
        assert_eq!(
            p.command,
            "journalctl -u 'nginx.service' -n 100 --no-pager 2>&1"
        );
        assert_eq!(p.class, Class::R);
        assert!(plan_logs(&logs("x; touch /tmp/pwn")).is_err());
        assert!(plan_logs(&logs("$(id)")).is_err());
    }

    fn process(action: &str, signal: Option<&str>) -> ProcessParams {
        serde_json::from_value(serde_json::json!({
            "server": "s", "action": action, "pid": 42, "signal": signal
        }))
        .unwrap()
    }

    #[test]
    fn process_signal_is_checked() {
        let p = plan_process(&process("kill", Some("HUP"))).unwrap();
        assert_eq!((p.class, p.command.as_str()), (Class::W, "kill -HUP 42"));
        assert!(plan_process(&process("kill", Some("9; touch /tmp/x"))).is_err());
        assert!(plan_process(&process("kill", Some("KILL 1;"))).is_err());
        assert_eq!(
            plan_process(&process("list", None)).unwrap().class,
            Class::R
        );
        assert!(plan_process(&process("nuke", None)).is_err());
    }
}
