//! `ssh_sync`: directory sync with the local `rsync` over the system `ssh`.
//!
//! rsync starts without a local shell. The host key is checked by the system
//! ssh with the user's own settings.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    tool, tool_router, ErrorData,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::inventory::{self, Resolved, Server};
use crate::policy::{shell_quote, Class, Plan};
use crate::server::{note_exit, Endpoint, SshMcpServer};
use crate::ssh_config;
use crate::tools::local_path;

const DEFAULT_TIMEOUT_MS: u64 = 300_000;
/// How much of rsync's output goes back to the model (the end of it).
const OUTPUT_LIMIT: usize = 20_000;

fn default_timeout() -> u64 {
    DEFAULT_TIMEOUT_MS
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SshSyncParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias). One-off adhoc- connections are not supported.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// `local:<path>` or `remote:<path>`. A trailing `/` copies the contents
    /// of the directory, as in rsync.
    source: String,
    /// `local:<path>` or `remote:<path>`; the other side from `source`.
    destination: String,
    /// Show what would change and change nothing (default: false)
    #[serde(default)]
    dry_run: bool,
    /// Delete files in the destination that are not in the source (default: false)
    #[serde(default)]
    delete: bool,
    /// rsync exclude patterns
    #[serde(default)]
    exclude: Vec<String>,
    /// Timeout in milliseconds (default: 300000)
    #[serde(default = "default_timeout")]
    timeout: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Push,
    Pull,
}

struct Paths<'a> {
    direction: Direction,
    local: &'a str,
    remote: &'a str,
}

fn paths(p: &SshSyncParams) -> Result<Paths<'_>, String> {
    let side = |s: &'static str, v: &'_ str| -> Result<(bool, String), String> {
        let (local, path) = match v.split_once(':') {
            Some(("local", path)) => (true, path),
            Some(("remote", path)) => (false, path),
            _ => return Err(format!("{s} must start with local: or remote:")),
        };
        if path.is_empty() || path.contains(['\0', '\n', '\r']) {
            return Err(format!("{s}: empty path or a path with a line break"));
        }
        Ok((local, path.to_string()))
    };
    let (src_local, _) = side("source", &p.source)?;
    let (dst_local, _) = side("destination", &p.destination)?;
    let after = |v: &'_ str| v.find(':').map_or(0, |i| i + 1);
    let src = &p.source[after(&p.source)..];
    let dst = &p.destination[after(&p.destination)..];
    let paths = match (src_local, dst_local) {
        (true, false) => Paths {
            direction: Direction::Push,
            local: src,
            remote: dst,
        },
        (false, true) => Paths {
            direction: Direction::Pull,
            local: dst,
            remote: src,
        },
        _ => return Err("one of source and destination must be local:, the other remote:".into()),
    };
    local_path(paths.local)?;
    Ok(paths)
}

/// A path as it appears in the plan: quoted only when it has characters that
/// could change how the policy reads the line.
fn plan_path(side: &str) -> String {
    let (prefix, path) = side.split_once(':').unwrap_or(("", side));
    let plain = path
        .chars()
        .all(|c| c.is_alphanumeric() || "/._~:@%+=,-".contains(c));
    if plain {
        format!("{prefix}:{path}")
    } else {
        format!("{prefix}:{}", shell_quote(path))
    }
}

/// Push changes the server (W); pull and every dry run only read it (R).
pub(crate) fn plan_sync(p: &SshSyncParams) -> Result<Plan, String> {
    let direction = paths(p)?.direction;
    let class = if direction == Direction::Push && !p.dry_run {
        Class::W
    } else {
        Class::R
    };
    let flags: Vec<&str> = [(p.delete, "delete"), (p.dry_run, "dry-run")]
        .iter()
        .filter_map(|&(on, name)| on.then_some(name))
        .collect();
    let mut command = format!(
        "rsync {} {} -> {}",
        match direction {
            Direction::Push => "push",
            Direction::Pull => "pull",
        },
        plan_path(&p.source),
        plan_path(&p.destination)
    );
    if !flags.is_empty() {
        command.push_str(&format!(" ({})", flags.join(", ")));
    }
    Ok(Plan::new(class, None, command))
}

/// One word of the `-e` command. rsync splits it itself: single quotes, and a
/// doubled quote inside them stands for one quote.
fn rsh_word(word: &str) -> String {
    if !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._@%+=:,-".contains(c))
    {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "''"))
    }
}

/// The path for the remote shell. `~/` is dropped, because the remote side
/// starts in the home directory and quoting would stop tilde expansion.
fn remote_arg(path: &str) -> String {
    let path = match path {
        "~" => ".",
        _ => path
            .strip_prefix("~/")
            .map_or(path, |p| if p.is_empty() { "." } else { p }),
    };
    shell_quote(path)
}

/// How the system ssh reaches the server.
#[derive(Debug, PartialEq, Eq)]
struct Transport {
    /// What ssh is asked for: the alias, so its `Host` block applies, or the
    /// address.
    host: String,
    /// `-o HostName=`: the inventory address of a server that also has an alias.
    host_name: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    keys: Vec<PathBuf>,
    use_agent: bool,
}

/// With the alias, `~/.ssh/config` supplies everything (ProxyJump,
/// IdentitiesOnly and so on) and only the inventory's own values are added. A
/// server with `host` and no `ssh_alias` of its own is reached by address, with
/// the port, user and keys of `endpoint()`.
fn transport(server: &Server, ep: Endpoint) -> Transport {
    let by_address = server.host.is_some() && server.ssh_alias == server.name;
    if by_address {
        Transport {
            host: ep.host,
            host_name: None,
            port: Some(ep.port),
            user: ep.user,
            keys: ep
                .identity_files
                .into_iter()
                .filter(|k| k.exists())
                .collect(),
            use_agent: server.use_agent,
        }
    } else {
        Transport {
            host: server.ssh_alias.clone(),
            host_name: server.host.clone(),
            port: server.port,
            user: server.user.clone(),
            keys: server.identity_file.iter().cloned().collect(),
            use_agent: server.use_agent,
        }
    }
}

/// The rsync argument list. `local` is already expanded and absolute.
fn rsync_args(
    ssh: &str,
    config: Option<&Path>,
    t: &Transport,
    direction: Direction,
    local: &str,
    remote: &str,
    p: &SshSyncParams,
) -> Vec<String> {
    let mut rsh = vec![ssh.to_string()];
    if let Some(config) = config {
        rsh.extend(["-F".into(), config.display().to_string()]);
    }
    if let Some(name) = &t.host_name {
        rsh.extend(["-o".into(), format!("HostName={name}")]);
    }
    if let Some(port) = t.port {
        rsh.extend(["-p".into(), port.to_string()]);
    }
    if let Some(user) = &t.user {
        rsh.extend(["-l".into(), user.clone()]);
    }
    for key in &t.keys {
        rsh.extend(["-i".into(), key.display().to_string()]);
    }
    rsh.extend(["-o".into(), "BatchMode=yes".into()]);
    rsh.extend(["-o".into(), "ConnectTimeout=10".into()]);
    if !t.use_agent {
        rsh.extend(["-o".into(), "IdentityAgent=none".into()]);
    }

    let mut args = vec!["-avz".to_string(), "--stats".to_string()];
    if p.dry_run {
        args.push("--dry-run".into());
    }
    if p.delete {
        args.push("--delete".into());
    }
    args.extend(p.exclude.iter().map(|e| format!("--exclude={e}")));
    args.push("-e".into());
    args.push(
        rsh.iter()
            .map(|w| rsh_word(w))
            .collect::<Vec<_>>()
            .join(" "),
    );
    args.push("--".into());

    let host = if t.host.contains(':') {
        format!("[{}]", t.host)
    } else {
        t.host.clone()
    };
    let remote = format!("{host}:{}", remote_arg(remote));
    match direction {
        Direction::Push => args.extend([local.to_string(), remote]),
        Direction::Pull => args.extend([remote, local.to_string()]),
    }
    args
}

/// The `--stats` block of GNU rsync and openrsync. A line that is absent is
/// left out of the result, so zero always means rsync said zero.
fn parse_stats(output: &str) -> Map<String, Value> {
    const FIELDS: [(&str, &str); 8] = [
        ("Number of files:", "files"),
        ("Number of deleted files:", "filesDeleted"),
        // rsync 3.x says "regular files", rsync 2.x and openrsync "files".
        ("Number of regular files transferred:", "filesTransferred"),
        ("Number of files transferred:", "filesTransferred"),
        ("Total file size:", "totalSize"),
        ("Total transferred file size:", "transferredSize"),
        ("Total bytes sent:", "bytesSent"),
        ("Total bytes received:", "bytesReceived"),
    ];
    const OPENRSYNC: [(&str, &str); 2] = [
        ("Total sent:", "bytesSent"),
        ("Total received:", "bytesReceived"),
    ];
    let mut out = Map::new();
    for line in output.lines() {
        for (label, key) in FIELDS.iter().chain(&OPENRSYNC) {
            if let Some(rest) = line.strip_prefix(label) {
                // The first word; separators only group thousands (LC_ALL=C
                // prints none, old builds may).
                let digits: String = rest
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || matches!(c, ',' | '.'))
                    .filter(char::is_ascii_digit)
                    .collect();
                if let Ok(n) = digits.parse::<u64>() {
                    out.insert((*key).to_string(), json!(n));
                }
            }
        }
    }
    out
}

fn tail(s: &str) -> &str {
    let mut start = s.len().saturating_sub(OUTPUT_LIMIT);
    while !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

struct Run {
    exit: Option<i32>,
    stdout: String,
    stderr: String,
}

fn rsync_command(args: &[String]) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("rsync");
    cmd.args(args)
        // The stats labels are parsed.
        .env("LC_ALL", "C")
        // GNU rsync 3.2.4+ would escape the remote path a second time after
        // `remote_arg`; these keep its old behaviour. Its own escaping is not
        // used: it leaves wildcards open, so `x [1]` would match `x 1`.
        // Older builds and openrsync ignore the variables.
        .env("RSYNC_OLD_ARGS", "1")
        .env("RSYNC_PROTECT_ARGS", "0")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    cmd
}

/// `agent`: the agent's socket. The one in our environment may be gone.
async fn run_rsync(args: &[String], agent: Option<&str>, timeout: Duration) -> Result<Run, String> {
    let mut cmd = rsync_command(args);
    if let Some(socket) = agent {
        cmd.env("SSH_AUTH_SOCK", socket);
    }
    let out = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| {
            format!(
                "rsync did not finish in {} ms and was stopped; the destination may be \
                 partly updated",
                timeout.as_millis()
            )
        })?
        .map_err(|e| format!("cannot start rsync (is it installed here?): {e}"))?;
    Ok(Run {
        exit: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

impl SshMcpServer {
    async fn sync(&self, p: &SshSyncParams, ssh: &str) -> Result<CallToolResult, ErrorData> {
        let invalid = |m: String| ErrorData::invalid_params(m, None);
        let paths = paths(p).map_err(invalid)?;
        let Resolved::Named(server) = self.resolve(&p.server).await? else {
            return Err(invalid(
                "ssh_sync needs a named server: add the host to the inventory or ~/.ssh/config"
                    .into(),
            ));
        };
        let ep = self.endpoint(&server).await;
        let has_key = ep.identity_files.iter().any(|k| k.exists());
        let has_password = inventory::env_secrets(&server.name).0.is_some();
        let agent_socket = match server.use_agent {
            true => ssh_config::live_agent_socket().await,
            false => None,
        };
        // Even when no agent answers here, ssh may know one (`IdentityAgent`).
        let agent = agent_socket.is_some()
            || (server.use_agent && std::env::var_os("SSH_AUTH_SOCK").is_some());
        let password_hint = format!(
            "'{}' has SSH_MCP_{}_PASSWORD set. ssh_sync never passes a password to rsync: \
             it needs a key file or a key in ssh-agent. For single files use ssh_upload_file \
             or ssh_download_file",
            server.name,
            inventory::env_stem(&server.name)
        );
        if has_password && !has_key && !agent {
            return Ok(CallToolResult::error(vec![Content::text(password_hint)]));
        }
        let transport = transport(&server, ep);
        if transport.host.starts_with('-') {
            return Err(invalid(format!("invalid host {:?}", transport.host)));
        }

        let local = inventory::expand_home(paths.local).display().to_string();
        let args = rsync_args(
            ssh,
            self.ssh_config.as_deref(),
            &transport,
            paths.direction,
            &local,
            paths.remote,
            p,
        );
        let start = std::time::Instant::now();
        let run = run_rsync(
            &args,
            agent_socket.as_deref(),
            Duration::from_millis(p.timeout),
        )
        .await
        .map_err(|e| ErrorData::internal_error(e, None))?;
        if let Some(code) = run.exit {
            note_exit(code);
        }

        let mut result = json!({
            "direction": if paths.direction == Direction::Push { "push" } else { "pull" },
            "dryRun": p.dry_run,
            "delete": p.delete,
            "exitCode": run.exit,
            "durationMs": start.elapsed().as_millis() as u64,
            "stats": parse_stats(&run.stdout),
            "output": tail(&run.stdout),
        });
        let ok = run.exit == Some(0);
        if !run.stderr.trim().is_empty() {
            result["stderr"] = json!(tail(&run.stderr));
        }
        if !ok && has_password && run.stderr.contains("Permission denied") {
            result["hint"] = json!(password_hint);
        }
        let content = vec![Content::text(format!("{result:#}"))];
        Ok(if ok {
            CallToolResult::success(content)
        } else {
            CallToolResult::error(content)
        })
    }
}

#[tool_router(router = sync_tool_router, vis = "pub(crate)")]
impl SshMcpServer {
    #[tool(
        description = "Sync a directory or file between this machine and a named server with rsync over ssh. source and destination are local:<path> and remote:<path>, one of each; local paths are absolute or ~/. dryRun previews without changing anything. delete removes destination files that are not in the source (destructive, also on a pull). Needs rsync on both sides and login by key or ssh-agent: passwords are not supported. A push (local to remote) is refused on readonly and restricted servers."
    )]
    pub(crate) async fn ssh_sync(
        &self,
        Parameters(p): Parameters<SshSyncParams>,
    ) -> Result<CallToolResult, ErrorData> {
        self.sync(&p, "ssh").await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{self, Decision, Settings};

    fn params(v: Value) -> SshSyncParams {
        serde_json::from_value(v).unwrap()
    }

    fn sync(source: &str, destination: &str) -> SshSyncParams {
        params(json!({"server": "s", "source": source, "destination": destination}))
    }

    #[test]
    fn stats_of_rsync_3_and_openrsync() {
        let gnu = "sending incremental file list\n\n\
                   Number of files: 1,205 (reg: 1,200, dir: 5)\n\
                   Number of created files: 2\n\
                   Number of deleted files: 1 (reg: 1)\n\
                   Number of regular files transferred: 3\n\
                   Total file size: 2,345,678 bytes\n\
                   Total transferred file size: 1,024 bytes\n\
                   Total bytes sent: 1,500\n\
                   Total bytes received: 80\n";
        assert_eq!(
            Value::Object(parse_stats(gnu)),
            json!({"files": 1205, "filesDeleted": 1, "filesTransferred": 3,
                   "totalSize": 2345678, "transferredSize": 1024,
                   "bytesSent": 1500, "bytesReceived": 80})
        );
        let openrsync = "Number of files: 4\n\
                         Number of files transferred: 2\n\
                         Total file size: 5 B\n\
                         Total transferred file size: 5 B\n\
                         Total sent: 263 B\n\
                         Total received: 70 B\n";
        assert_eq!(
            Value::Object(parse_stats(openrsync)),
            json!({"files": 4, "filesTransferred": 2, "totalSize": 5,
                   "transferredSize": 5, "bytesSent": 263, "bytesReceived": 70})
        );
        assert!(parse_stats("rsync: connection closed").is_empty());
    }

    #[test]
    fn arguments_are_an_array_and_the_remote_path_is_quoted() {
        let p = params(json!({
            "server": "s", "source": "local:/a b/", "destination": "remote:/srv/it's here",
            "dryRun": true, "delete": true, "exclude": ["*.log", "it's"],
        }));
        let keys = [PathBuf::from("/k d/id's")];
        let t = Transport {
            host: "10.0.0.1".into(),
            host_name: None,
            port: Some(2222),
            user: Some("deploy".into()),
            keys: keys.to_vec(),
            use_agent: true,
        };
        assert_eq!(
            rsync_args(
                "ssh",
                None,
                &t,
                Direction::Push,
                "/a b/",
                "/srv/it's here",
                &p
            ),
            [
                "-avz",
                "--stats",
                "--dry-run",
                "--delete",
                "--exclude=*.log",
                "--exclude=it's",
                "-e",
                "ssh -p 2222 -l deploy -i '/k d/id''s' -o BatchMode=yes -o ConnectTimeout=10",
                "--",
                "/a b/",
                r"10.0.0.1:'/srv/it'\''s here'",
            ]
        );
        let t = Transport {
            host: "::1".into(),
            use_agent: false,
            keys: Vec::new(),
            ..t
        };
        let args = rsync_args("ssh", None, &t, Direction::Pull, "/l", "~/x y", &p);
        assert!(args
            .iter()
            .any(|a| a.ends_with("-o IdentityAgent=none") && !a.contains("StrictHostKey")));
        assert_eq!(args[args.len() - 2..], ["[::1]:'x y'", "/l"]);
    }

    #[test]
    fn the_alias_is_the_host_unless_the_server_has_only_an_address() {
        let endpoint = || Endpoint {
            host: "10.0.0.1".into(),
            port: 2200,
            user: Some("from-config".into()),
            identity_files: Vec::new(),
            known_hosts: Default::default(),
            proxy: Default::default(),
            ssh_hint: String::new(),
        };
        let rsh = |server: &Server| {
            let t = transport(server, endpoint());
            let p = sync("local:/a", "remote:/b");
            let args = rsync_args("ssh", None, &t, Direction::Push, "/a", "/b", &p);
            let e = args.iter().position(|a| a == "-e").unwrap();
            (args[e + 1].clone(), args.last().unwrap().clone())
        };
        let options = "-o BatchMode=yes -o ConnectTimeout=10";

        let mut s = Server::from_alias("web", &Default::default());
        assert_eq!(rsh(&s), (format!("ssh {options}"), "web:'/b'".into()));

        s.port = Some(22);
        s.user = Some("deploy".into());
        s.identity_file = Some("/k/id".into());
        assert_eq!(
            rsh(&s),
            (
                format!("ssh -p 22 -l deploy -i /k/id {options}"),
                "web:'/b'".into()
            )
        );

        // `host` and no alias: the address, with what endpoint() resolved.
        s.host = Some("10.0.0.1".into());
        assert_eq!(
            rsh(&s),
            (
                format!("ssh -p 2200 -l from-config {options}"),
                "10.0.0.1:'/b'".into()
            )
        );

        // Both: the alias block applies, the inventory address wins.
        s.ssh_alias = "web-jump".into();
        assert_eq!(
            rsh(&s),
            (
                format!("ssh -o HostName=10.0.0.1 -p 22 -l deploy -i /k/id {options}"),
                "web-jump:'/b'".into()
            )
        );
    }

    #[test]
    fn gnu_rsync_must_not_escape_the_quoted_path_again() {
        let cmd = rsync_command(&[]);
        let env: Vec<_> = cmd.as_std().get_envs().collect();
        for (name, value) in [("RSYNC_OLD_ARGS", "1"), ("RSYNC_PROTECT_ARGS", "0")] {
            assert!(
                env.contains(&(name.as_ref(), Some(value.as_ref()))),
                "{env:?}"
            );
        }
    }

    #[test]
    fn plan_and_class() {
        let push = plan_sync(&sync("local:/a", "remote:/b")).unwrap();
        assert_eq!(
            (push.class, push.command.as_str()),
            (Class::W, "rsync push local:/a -> remote:/b")
        );
        let pull = plan_sync(&sync("remote:/b", "local:/a")).unwrap();
        assert_eq!(
            (pull.class, pull.command.as_str()),
            (Class::R, "rsync pull remote:/b -> local:/a")
        );
        let mut p = sync("local:/a", "remote:/b");
        (p.delete, p.dry_run) = (true, true);
        let dry = plan_sync(&p).unwrap();
        assert_eq!(
            (dry.class, dry.command.as_str()),
            (
                Class::R,
                "rsync push local:/a -> remote:/b (delete, dry-run)"
            )
        );
        assert_eq!(
            plan_sync(&sync("local:/a b", "remote:/b'c"))
                .unwrap()
                .command,
            r"rsync push local:'/a b' -> remote:'/b'\''c'"
        );

        for (s, d) in [
            ("/a", "remote:/b"),
            ("local:/a", "local:/b"),
            ("remote:/a", "remote:/b"),
            ("local:rel", "remote:/b"),
            ("local:", "remote:/b"),
            ("local:/a", "remote:/b\nrm"),
        ] {
            assert!(plan_sync(&sync(s, d)).is_err(), "{s} {d}");
        }
    }

    #[test]
    fn readonly_and_restricted_refuse_a_push() {
        let push = plan_sync(&sync("local:/a", "remote:/b")).unwrap();
        let pull = plan_sync(&sync("remote:/b", "local:/a")).unwrap();
        for mode in [inventory::Mode::Readonly, inventory::Mode::Restricted] {
            let s = Settings {
                server: "s".into(),
                mode,
                confirm: inventory::Confirm::Never,
                allow: Vec::new(),
                deny: Vec::new(),
            };
            assert!(matches!(policy::decide(&s, &push), Decision::Deny(_)));
            assert!(matches!(policy::decide(&s, &pull), Decision::Allow(_)));
        }
    }

    /// The real rsync with a stand-in for ssh that runs the "remote" command
    /// in a local shell, so no sshd is needed.
    #[cfg(unix)]
    #[tokio::test]
    async fn push_and_pull_with_the_real_rsync() {
        use std::os::unix::fs::PermissionsExt;
        if std::process::Command::new("rsync")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = std::env::temp_dir().join(format!("smt-sync-{}", uuid::Uuid::new_v4().simple()));
        let (src, remote, back) = (dir.join("src"), dir.join("re mote's"), dir.join("back"));
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::create_dir_all(&remote).unwrap();
        std::fs::write(src.join("a b"), "one").unwrap();
        std::fs::write(src.join("sub/c"), "two").unwrap();
        std::fs::write(src.join("skip.log"), "no").unwrap();
        let ssh = dir.join("fake ssh");
        std::fs::write(
            &ssh,
            "#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in -p|-l|-i|-o|-F) shift 2;; \
             *) break;; esac; done\nshift\nexec sh -c \"$*\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let inv = dir.join("servers.toml");
        std::fs::write(&inv, "[servers.sync-test]\nhost = \"127.0.0.1\"\n").unwrap();
        let cfg = dir.join("ssh_config");
        std::fs::write(&cfg, "").unwrap();
        let mcp = SshMcpServer::with_paths(inv, Some(cfg));

        let run = |source: String, destination: String, dry_run: bool| {
            let mcp = mcp.clone();
            let ssh = ssh.display().to_string();
            async move {
                let p = params(json!({
                    "server": "sync-test", "source": source, "destination": destination,
                    "dryRun": dry_run, "delete": true, "exclude": ["*.log"],
                }));
                let r = mcp.sync(&p, &ssh).await.unwrap();
                let text = r.content[0].as_text().unwrap().text.clone();
                assert_ne!(r.is_error, Some(true), "{text}");
                serde_json::from_str::<Value>(&text).unwrap()
            }
        };
        let local_src = format!("local:{}/", src.display());
        let remote_dir = format!("remote:{}/", remote.display());
        std::fs::write(remote.join("stale"), "old").unwrap();

        run(local_src.clone(), remote_dir.clone(), true).await;
        assert_eq!(std::fs::read_dir(&remote).unwrap().count(), 1, "dry run");
        assert!(remote.join("stale").exists());

        let r = run(local_src, remote_dir.clone(), false).await;
        assert_eq!(r["stats"]["filesTransferred"], 2, "{r}");
        assert!(!remote.join("stale").exists());
        assert!(!remote.join("skip.log").exists());

        run(remote_dir, format!("local:{}/", back.display()), false).await;
        for f in ["a b", "sub/c"] {
            assert_eq!(
                std::fs::read(back.join(f)).unwrap(),
                std::fs::read(src.join(f)).unwrap()
            );
        }
        std::fs::remove_dir_all(dir).ok();
    }
}
