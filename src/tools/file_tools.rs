use crate::inventory::Resolved;
use crate::policy::{self, shell_quote, Class, Plan};
use crate::server::SshMcpServer;
use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    tool, tool_router, ErrorData,
};
use schemars::JsonSchema;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

fn internal_err(msg: impl ToString) -> ErrorData {
    ErrorData::internal_error(msg.to_string(), None)
}

fn invalid_err(msg: impl ToString) -> ErrorData {
    ErrorData::invalid_params(msg.to_string(), None)
}

/// The lock of [`SshMcpServer::vps_cron`] for one server.
fn cron_lock(server: &str) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: LazyLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
        LazyLock::new(Default::default);
    let mut locks = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    locks.entry(server.to_string()).or_default().clone()
}

// ── param structs ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FileReadParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// Remote file path to read
    path: String,
    /// Limit output to this many lines (optional)
    lines: Option<u32>,
    /// If true and lines is set, tail from end instead of head from start (default: false)
    #[serde(default)]
    from_end: bool,
    /// Prefix with sudo (default: false)
    #[serde(default)]
    sudo: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FileOpsParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// Operation: delete | mkdir | chmod | chown | find | copy | move
    action: String,
    /// Source path
    path: String,
    /// Destination path (required for copy and move)
    destination: Option<String>,
    /// Permission bits e.g. "755" or "644" (for chmod)
    permissions: Option<String>,
    /// Owner spec e.g. "www-data:www-data" (for chown)
    owner: Option<String>,
    /// Glob pattern e.g. "*.log" (for find)
    pattern: Option<String>,
    /// Apply recursively (default: false)
    #[serde(default)]
    recursive: bool,
    /// Prefix with sudo (default: false)
    #[serde(default)]
    sudo: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CronParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// Action: list | add | remove
    action: String,
    /// Run as this user (requires sudo); omit for current user
    user: Option<String>,
    /// Full cron entry to add e.g. "*/5 * * * * /usr/bin/php /path/to/cron.php"
    entry: Option<String>,
    /// Fixed-string pattern matching lines to remove (for remove action)
    pattern: Option<String>,
    /// Use sudo for user-targeted crontab (default: false)
    #[serde(default)]
    sudo: bool,
}

// ── tool implementations ──────────────────────────────────────────────────────

#[tool_router(router = file_tool_router, vis = "pub(crate)")]
impl SshMcpServer {
    #[tool(
        description = "Read a remote file's contents. Optionally limit to N lines from the start (head) or end (from_end=true, tail). Good for inspecting nginx configs, PHP ini, .env files, phpBB3 config.php."
    )]
    async fn vps_file_read(
        &self,
        Parameters(params): Parameters<FileReadParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let cmd = plan_file_read(&params).command;

        let (exit_code, stdout, stderr) = self.exec(&params.server, &cmd, 30_000).await?;

        if exit_code != 0 && stdout.is_empty() {
            return Err(internal_err(format!(
                "Command failed (exit {}): {}",
                exit_code,
                if stderr.is_empty() {
                    "no output"
                } else {
                    &stderr
                }
            )));
        }

        Ok(CallToolResult::success(vec![Content::text(stdout)]))
    }

    #[tool(
        description = "Remote file system operations. action: delete | mkdir | chmod | chown | find | copy | move. Use recursive=true for directory operations. sudo=true for protected paths."
    )]
    async fn vps_file_ops(
        &self,
        Parameters(params): Parameters<FileOpsParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let cmd = plan_file_ops(&params).map_err(invalid_err)?.command;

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

    #[tool(
        description = "Manage cron jobs. action: list | add | remove. Use 'entry' for the full cron line when adding (e.g. '*/5 * * * * /usr/bin/php /path/cron.php'). Use 'pattern' to match lines for removal."
    )]
    async fn vps_cron(
        &self,
        Parameters(params): Parameters<CronParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let cmd = plan_cron(&params).map_err(invalid_err)?.command;

        // A change reads the table and writes it back: one at a time per
        // server, or parallel calls lose each other's lines.
        let lock = cron_lock(&match self.resolve(&params.server).await? {
            Resolved::Named(s) => s.name,
            Resolved::Adhoc(id) => id,
        });
        let _turn = lock.lock().await;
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

pub(crate) fn plan_file_read(p: &FileReadParams) -> Plan {
    let sudo = if p.sudo { "sudo " } else { "" };
    let path = shell_quote(&p.path);
    let cmd = match p.lines {
        None => format!("{sudo}cat {path}"),
        Some(n) if p.from_end => format!("{sudo}tail -n {n} {path}"),
        Some(n) => format!("{sudo}head -n {n} {path}"),
    };
    Plan::new(Class::R, None, cmd)
}

pub(crate) fn plan_file_ops(p: &FileOpsParams) -> Result<Plan, String> {
    let sudo = if p.sudo { "sudo " } else { "" };
    let r = if p.recursive { " -r" } else { "" };
    let r_upper = if p.recursive { " -R" } else { "" };
    let path = shell_quote(&p.path);
    let action = p.action.as_str();
    let dest = || {
        p.destination
            .as_deref()
            .map(shell_quote)
            .ok_or_else(|| format!("'destination' required for {action}"))
    };
    let cmd = match action {
        "find" => {
            let pattern = p.pattern.as_deref().unwrap_or("*");
            return Ok(Plan::new(
                Class::R,
                Some(action),
                format!("find {path} -name {} 2>&1", shell_quote(pattern)),
            ));
        }
        "delete" => {
            let flag = if p.recursive { "-rf" } else { "-f" };
            format!("{sudo}rm {flag} {path}")
        }
        "mkdir" => format!("{sudo}mkdir -p {path}"),
        "chmod" => {
            let perms = p
                .permissions
                .as_deref()
                .ok_or("'permissions' required for chmod")?;
            policy::check_permissions(perms)?;
            format!("{sudo}chmod{r_upper} {perms} {path}")
        }
        "chown" => {
            let owner = p.owner.as_deref().ok_or("'owner' required for chown")?;
            format!("{sudo}chown{r_upper} {} {path}", shell_quote(owner))
        }
        "copy" => format!("{sudo}cp{r} {path} {}", dest()?),
        "move" => format!("{sudo}mv {path} {}", dest()?),
        other => {
            return Err(format!(
                "Unknown action '{other}'. Use: delete | mkdir | chmod | chown | find | copy | move"
            ))
        }
    };
    Ok(Plan::new(Class::W, Some(action), cmd))
}

pub(crate) fn plan_cron(p: &CronParams) -> Result<Plan, String> {
    if let Some(u) = &p.user {
        policy::check_cron_user(u)?;
    }
    let user_flag = match (&p.user, p.sudo) {
        (Some(u), true) => format!("sudo crontab -u {u} "),
        (Some(u), false) => format!("crontab -u {u} "),
        (None, true) => "sudo crontab ".to_string(),
        (None, false) => "crontab ".to_string(),
    };
    // The current table in `$c`. Only a user without one starts from nothing:
    // after any other failure a write would erase the table. BusyBox says
    // "can't open 'root': No such file or directory".
    let read = format!(
        "c=$({user_flag}-l 2>/dev/null) || {{ e=$(LC_ALL=C {user_flag}-l 2>&1 >/dev/null); \
         case \"$e\" in *'no crontab'*|*'No such file'*) c= ;; \
         *) echo \"cannot read the crontab, nothing changed: $e\" >&2; exit 1 ;; esac; }}; "
    );
    let action = p.action.as_str();
    let (class, cmd) = match action {
        "list" => (
            Class::R,
            format!("{user_flag}-l 2>/dev/null || echo '(no crontab)'"),
        ),
        "add" => {
            let entry = p
                .entry
                .as_deref()
                .filter(|e| !e.trim().is_empty())
                .ok_or("'entry' required for add action")?;
            (
                Class::W,
                format!(
                    "{read}{{ [ -z \"$c\" ] || printf '%s\\n' \"$c\"; printf '%s\\n' {}; }} \
                     | {user_flag}-",
                    shell_quote(entry)
                ),
            )
        }
        "remove" => {
            let pattern = p
                .pattern
                .as_deref()
                .filter(|p| !p.trim().is_empty())
                .ok_or("'pattern' required for remove action; an empty one matches every line")?;
            // grep takes each line as a pattern of its own, empty ones too.
            if pattern.contains(['\n', '\r']) {
                return Err("'pattern' must be one line".into());
            }
            let pattern = shell_quote(pattern);
            (
                Class::W,
                format!(
                    "{read}n=$(printf '%s\\n' \"$c\" | grep -cF -- {pattern}); \
                     if [ \"$n\" = 0 ]; then echo 'no line matches, nothing changed' >&2; exit 1; fi; \
                     printf '%s\\n' \"$c\" | grep -vF -- {pattern} | {user_flag}- \
                     && echo \"removed lines: $n\""
                ),
            )
        }
        other => {
            return Err(format!(
                "Unknown action '{other}'. Use: list | add | remove"
            ))
        }
    };
    Ok(Plan::new(class, Some(action), cmd))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ops(v: serde_json::Value) -> FileOpsParams {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn chmod_permissions_are_checked() {
        let p = plan_file_ops(&ops(json!({
            "server": "s", "action": "chmod", "path": "/srv/a b", "permissions": "0640"
        })))
        .unwrap();
        assert_eq!(
            (p.class, p.command.as_str()),
            (Class::W, "chmod 0640 '/srv/a b'")
        );
        for bad in ["755 /etc; touch /tmp/x", "$(id)", "u+x /"] {
            let r = plan_file_ops(&ops(json!({
                "server": "s", "action": "chmod", "path": "/x", "permissions": bad
            })));
            assert!(r.is_err(), "{bad}");
        }
    }

    #[test]
    fn find_is_a_read_and_the_rest_are_writes() {
        let find = plan_file_ops(&ops(json!({"server": "s", "action": "find", "path": "/x"})));
        assert_eq!(find.unwrap().class, Class::R);
        let rm = plan_file_ops(&ops(
            json!({"server": "s", "action": "delete", "path": "/x"}),
        ));
        assert_eq!(rm.unwrap().command, "rm -f '/x'");
        let bad = plan_file_ops(&ops(
            json!({"server": "s", "action": "shred", "path": "/x"}),
        ));
        assert!(bad.is_err());
    }

    fn cron(v: serde_json::Value) -> CronParams {
        serde_json::from_value(v).unwrap()
    }

    /// Runs the generated commands against a fake `crontab`.
    #[cfg(unix)]
    #[test]
    fn cron_changes_only_what_was_asked() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("smt-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let (bin, table) = (dir.join("crontab"), dir.join("table"));
        std::fs::write(
            &bin,
            "#!/bin/sh\ncd \"${0%/*}\"\n\
             if [ \"$1\" = -l ]; then\n\
             if [ -e broken ]; then echo 'disk error' >&2; exit 1; fi\n\
             if [ -e table ]; then cat table; else echo 'no crontab for x' >&2; exit 1; fi\n\
             else cat > table; fi\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap());
        let run = |v: serde_json::Value| {
            let cmd = plan_cron(&cron(v)).unwrap().command;
            let mut sh = std::process::Command::new("sh");
            let out = sh.arg("-c").arg(cmd).env("PATH", &path).output().unwrap();
            out.status.success()
        };
        let add = |e: &str| run(json!({"server": "s", "action": "add", "entry": e}));
        let remove = |p: &str| run(json!({"server": "s", "action": "remove", "pattern": p}));
        let now = || std::fs::read_to_string(&table).unwrap();

        assert!(add("* * * * * a \\n %"));
        assert!(add("* * * * * -b"));
        assert_eq!(now(), "* * * * * a \\n %\n* * * * * -b\n");
        assert!(!remove("absent"));
        std::fs::write(dir.join("broken"), "").unwrap();
        assert!(!add("* * * * * c") && !remove("-b"));
        assert_eq!(now(), "* * * * * a \\n %\n* * * * * -b\n");
        std::fs::remove_file(dir.join("broken")).unwrap();
        assert!(remove("-b"));
        assert_eq!(now(), "* * * * * a \\n %\n");
        std::fs::remove_dir_all(&dir).ok();

        for bad in ["", "  ", "a\n"] {
            let p = cron(json!({"server": "s", "action": "remove", "pattern": bad}));
            assert!(plan_cron(&p).is_err(), "{bad:?}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn parallel_cron_changes_do_not_lose_lines() {
        use crate::server::tests::{owner, start_shell_server};
        use std::os::unix::fs::PermissionsExt;
        let (port, _) = start_shell_server().await;
        let (mcp, dir) = owner("itest-cron", port);
        let bin = dir.join("crontab");
        std::fs::write(
            &bin,
            "#!/bin/sh\ncd \"${0%/*}\"\nif [ \"$1\" = -l ]; then\n\
             if [ -e table ]; then cat table; else echo 'no crontab for x' >&2; exit 1; fi\n\
             else sleep 0.1; cat > new; mv new table; fi\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sudo = dir.join("sudo");
        std::fs::write(&sudo, "#!/bin/sh\nexec \"${0%/*}/$1\" \"$2\"\n").unwrap();
        std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).unwrap();
        // The test server's commands inherit our PATH.
        let path = std::env::var("PATH").unwrap();
        std::env::set_var("PATH", format!("{}:{path}", dir.display()));
        let calls: Vec<_> = (0..6)
            .map(|i| {
                let mcp = mcp.clone();
                let p = cron(json!({
                    "server": "itest-cron", "action": "add", "sudo": true,
                    "entry": format!("{i} * * * * x")
                }));
                tokio::spawn(async move { mcp.vps_cron(Parameters(p)).await.unwrap() })
            })
            .collect();
        for call in calls {
            call.await.unwrap();
        }
        std::env::set_var("PATH", path);
        let table = std::fs::read_to_string(dir.join("table")).unwrap();
        assert_eq!(table.lines().count(), 6, "{table}");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn cron_user_is_checked() {
        let p = plan_cron(&cron(
            json!({"server": "s", "action": "list", "user": "www-data"}),
        ));
        assert_eq!(
            p.unwrap().command,
            "crontab -u www-data -l 2>/dev/null || echo '(no crontab)'"
        );
        for bad in ["root; touch /tmp/x", "$(id)", "Root", "a b"] {
            let r = plan_cron(&cron(json!({"server": "s", "action": "list", "user": bad})));
            assert!(r.is_err(), "{bad}");
        }
        let add = plan_cron(&cron(
            json!({"server": "s", "action": "add", "entry": "* * * * * x"}),
        ));
        assert_eq!(add.unwrap().class, Class::W);
    }
}
