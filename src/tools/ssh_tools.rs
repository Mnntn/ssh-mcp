use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    tool, tool_router, ErrorData,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::inventory::{self, HostKeyMode, LoadState, Server, ADHOC_PREFIX};
use crate::policy::{self, shell_quote, Class, Plan};
use crate::put::{remote_path, Outcome, Put};
use crate::server::{log_in, open_session, Endpoint, SshMcpServer};
use crate::ssh_config::{self, Credentials};
use crate::state::{SlotStatus, SshConnection};
use crate::tools::local_path;

// ── helpers ──────────────────────────────────────────────────────────────────

fn internal_err(msg: impl ToString) -> ErrorData {
    ErrorData::internal_error(msg.to_string(), None)
}

fn invalid_err(msg: impl ToString) -> ErrorData {
    ErrorData::invalid_params(msg.to_string(), None)
}

fn default_timeout() -> u64 {
    60_000
}

// ── parameter structs ─────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct SshConnectParams {
    /// Hostname or IP of a host that is NOT in ssh_list_servers. A configured
    /// server is used by name in the other tools, without ssh_connect. The
    /// local `ssh -G` still resolves HostName/User/Port/IdentityFile.
    host: String,
    /// SSH port. Overrides the alias; defaults to 22.
    port: Option<u16>,
    /// SSH username. Optional when the alias resolves a User.
    username: Option<String>,
    /// Password. It ends up in the model context: prefer ssh-agent or a key.
    password: Option<String>,
    /// Path to a private key file. Overrides the alias's IdentityFile.
    private_key_path: Option<String>,
    /// Passphrase to decrypt the private key (if encrypted)
    passphrase: Option<String>,
    /// ssh-agent identities are offered automatically; pass false to disable.
    use_agent: Option<bool>,
    /// Custom ID; `adhoc-` is prepended when missing. Generated if omitted.
    connection_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SshExecParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// Shell command to execute on the remote server
    command: String,
    /// Working directory; prepended as `cd '<cwd>' && <command>`
    cwd: Option<String>,
    /// Timeout in milliseconds (default: 60000)
    #[serde(default = "default_timeout")]
    timeout: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SshUploadParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// Local file to upload: an absolute path or ~/
    local_path: String,
    /// Destination path on the remote server
    remote_path: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SshWriteParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// File on the server. Its directory must exist.
    path: String,
    /// The whole new content, as it should be in the file
    content: String,
    /// Permission bits, e.g. "600". Default: those of the existing file
    permissions: Option<String>,
    /// Copy the existing file to <path>.bak-<id> first (default: false)
    #[serde(default)]
    backup: bool,
    /// Write with sudo (default: false)
    #[serde(default)]
    sudo: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SshDownloadParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// Source path on the remote server
    remote_path: String,
    /// Local destination: an absolute path or ~/
    local_path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SshListParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// Remote directory path to list
    remote_path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SshDisconnectParams {
    /// Server name or adhoc- ID whose connection to close.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
}

// ── tool implementations ──────────────────────────────────────────────────────

#[tool_router(router = ssh_tool_router, vis = "pub(crate)")]
impl SshMcpServer {
    #[tool(
        description = "List the servers you can use by name: inventory servers (~/.config/ssh-mcp/servers.toml) and ~/.ssh/config aliases, plus open one-off connections. Shows name, source, address, user, description, groups, policy mode, confirm, host_key, patterns, whether connected, and config errors. No secrets."
    )]
    pub(crate) async fn ssh_list_servers(&self) -> Result<CallToolResult, ErrorData> {
        let state = self.inventory.current();
        let pool: HashMap<String, SlotStatus> = self.pool.snapshot().await.into_iter().collect();
        let status = |name: &str| match pool.get(name) {
            Some(SlotStatus::Connected) => json!(true),
            Some(SlotStatus::Connecting) => json!("connecting"),
            Some(SlotStatus::Closed) | None => json!(false),
        };

        let path = self.inventory.path();
        let mut inventory = json!({ "path": path.display().to_string() });
        let mut servers: Vec<Value> = Vec::new();
        let mut named: Vec<Server> = Vec::new();

        match &*state {
            LoadState::Missing => {
                inventory["status"] = json!("missing");
            }
            LoadState::Failed(e) => {
                inventory["status"] = json!("error");
                inventory["error"] = json!(e);
            }
            LoadState::Loaded(inv) => {
                inventory["status"] = json!("ok");
                for (name, entry) in &inv.servers {
                    match entry {
                        Ok(server) => named.push(server.clone()),
                        Err(e) => servers.push(json!({
                            "name": name,
                            "source": "inventory",
                            "connected": status(name),
                            "config_error": e.reason,
                        })),
                    }
                }
            }
        }
        if let Some(w) = inventory::writable_warning(path) {
            inventory["warning"] = json!(w);
        }
        let mut audit = json!({ "path": self.audit_path(&state).display().to_string() });
        if let Some(e) = self.audit.last_error() {
            audit["error"] = json!(e);
        }

        if let Some(defaults) = state.defaults() {
            for alias in self.ssh_aliases() {
                // Inventory names and ssh_alias values of inventory servers
                // resolve to the inventory entry, not to a separate row.
                let taken = match &*state {
                    LoadState::Loaded(inv) => {
                        inv.servers.contains_key(&alias) || !inv.alias_owners(&alias).is_empty()
                    }
                    _ => false,
                };
                if !taken {
                    named.push(Server::from_alias(&alias, &defaults));
                }
            }
        }

        // `ssh -G` for every name at once: tens of aliases cost one round.
        let mut lookups = tokio::task::JoinSet::new();
        for (i, server) in named.iter().enumerate() {
            let alias = server.ssh_alias.clone();
            let cfg = self.ssh_config.clone();
            lookups
                .spawn(async move { (i, ssh_config::lookup_with(&alias, cfg.as_deref()).await) });
        }
        let mut resolved: Vec<Option<ssh_config::HostDefaults>> = vec![None; named.len()];
        while let Some(Ok((i, d))) = lookups.join_next().await {
            resolved[i] = Some(d);
        }

        // Bare aliases that point at an inventory server's address are
        // refused by name resolution, so they are not listed either.
        let owners = self.inventory_addresses(&state).await;
        for (server, d) in named.iter().zip(resolved) {
            let ep = Endpoint::of(server, d.unwrap_or_default());
            if server.source == inventory::Source::SshConfig
                && inventory::address_owner((&ep.host, ep.port), &owners).is_some()
            {
                continue;
            }
            servers.push(json!({
                "name": server.name,
                "source": server.source.as_str(),
                "address": format!("{}:{}", ep.host, ep.port),
                "user": ep.user,
                "description": server.description,
                "groups": server.groups,
                "mode": server.mode.as_str(),
                "confirm": server.confirm.as_str(),
                "host_key": server.host_key.as_str(),
                "allow_patterns": server.allow_patterns,
                "deny_patterns": server.deny_patterns,
                "env": server.env.keys().collect::<Vec<_>>(),
                "connected": status(&server.name),
                "config_error": Value::Null,
            }));
        }

        let defaults = state.defaults().unwrap_or_default();
        for (id, st) in &pool {
            if !id.starts_with(ADHOC_PREFIX) || *st == SlotStatus::Closed {
                continue;
            }
            let addr = match self.pool.get(id).await {
                Some(c) => {
                    json!({"address": format!("{}:{}", c.host, c.port), "user": c.username})
                }
                None => continue,
            };
            let mut entry = json!({
                "name": id,
                "source": "adhoc",
                "description": "",
                "groups": [],
                "mode": defaults.mode.as_str(),
                "confirm": defaults.confirm.as_str(),
                "host_key": "strict",
                "allow_patterns": [],
                "deny_patterns": [],
                "connected": status(id),
                "config_error": Value::Null,
            });
            if let (Some(e), Some(a)) = (entry.as_object_mut(), addr.as_object()) {
                e.extend(a.clone());
            }
            servers.push(entry);
        }

        let text = serde_json::to_string_pretty(&json!({
            "inventory": inventory,
            "audit": audit,
            "servers": servers,
        }))
        .map_err(internal_err)?;
        Ok(CallToolResult::success(vec![Content::text(text)]))
    }

    #[tool(
        description = "Connect to a one-off host that is NOT in ssh_list_servers and return its adhoc- ID. Configured servers need no ssh_connect: pass their name as `server` to any tool. Refused when the address belongs to an inventory server. `host` may be a ~/.ssh/config alias; HostName/User/Port/IdentityFile come from the local `ssh -G`. Authenticates with password, private key, or ssh-agent (tried in that order)."
    )]
    async fn ssh_connect(
        &self,
        Parameters(params): Parameters<SshConnectParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let state = self.inventory.current();
        if let LoadState::Failed(e) = &*state {
            return Err(invalid_err(format!(
                "server inventory is broken, so ssh_connect cannot check that the host is not an \
                 inventory server. Fix the file first: {e}"
            )));
        }

        // ~/.ssh/config supplies whatever the caller left out; explicit
        // arguments always win.
        let defaults = self.ssh_lookup(&params.host).await;
        let host = defaults.hostname.unwrap_or_else(|| params.host.clone());
        let port = params.port.or(defaults.port).unwrap_or(22);

        // ADR 1.7: a one-off connection must not bypass an inventory server.
        let owners = self.inventory_addresses(&state).await;
        if let Some(name) = inventory::address_owner((&host, port), &owners) {
            return Err(invalid_err(format!(
                "{host}:{port} is inventory server '{name}'. Do not use ssh_connect for it: pass \
                 server=\"{name}\" to the other tools, so its policy applies"
            )));
        }

        let username = params
            .username
            .or(defaults.username)
            .ok_or_else(|| {
                invalid_err(format!(
                    "no username for '{}': pass 'username', set User for this host in ~/.ssh/config, or set USER/USERNAME in the environment",
                    params.host
                ))
            })?;

        // Explicit key first, then the alias's IdentityFile entries.
        let mut identity_files: Vec<PathBuf> = Vec::new();
        if let Some(path) = params.private_key_path.as_deref() {
            identity_files.push(PathBuf::from(path));
        }
        identity_files.extend(defaults.identity_files);

        // ADR 4.4: one-off connections are always strict.
        let check = self.host_check(&host, port, &defaults.known_hosts, HostKeyMode::Strict);
        let hint = crate::server::ssh_hint(&host, port);
        let use_agent = params.use_agent.unwrap_or(true);
        let via = self
            .jump(defaults.proxy, use_agent)
            .await
            .map_err(internal_err)?;
        let mut session = open_session(&host, port, &check, None, &hint, None, via)
            .await
            .map_err(internal_err)?;

        let used = log_in(
            &mut session,
            Credentials {
                username: username.clone(),
                password: params.password,
                identity_files,
                passphrase: params.passphrase,
                use_agent,
            },
        )
        .await
        .map_err(internal_err)?;

        let conn_id = inventory::adhoc_id(params.connection_id.as_deref());

        tracing::info!(conn_id = %conn_id, host = %host, auth = %used, "SSH connected (one-off)");

        self.pool
            .insert(
                conn_id.clone(),
                SshConnection::new(session, host.clone(), port, username.clone(), false),
            )
            .await;

        Ok(CallToolResult::success(vec![Content::text(format!(
            "Connected to {username}@{host}:{port} using {used}\nServer: {conn_id} (pass server=\"{conn_id}\" to other tools)"
        ))]))
    }

    #[tool(
        description = "Execute a shell command on the remote server. Returns exit code, stdout, and stderr. Use cwd to set the working directory. Calls to one server run in parallel. Of a long output only the first and last 100 KB per stream come back. Stdin is empty."
    )]
    async fn ssh_exec(
        &self,
        Parameters(params): Parameters<SshExecParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let command = plan_exec(&params).command;

        let (exit_code, stdout, stderr) = self
            .exec_agent(&params.server, &command, params.timeout)
            .await?;

        Ok(CallToolResult::success(vec![Content::text(format!(
            "exit_code: {}\nstdout:\n{}\nstderr:\n{}",
            exit_code, stdout, stderr
        ))]))
    }

    #[tool(
        description = "Upload a local file to the remote server. localPath is absolute or ~/. The file appears complete or not at all; an existing file keeps its mode and owner."
    )]
    async fn ssh_upload_file(
        &self,
        Parameters(params): Parameters<SshUploadParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let local = local_path(&params.local_path).map_err(invalid_err)?;
        let data = tokio::fs::read(&local)
            .await
            .map_err(|e| internal_err(format!("Cannot read '{}': {}", params.local_path, e)))?;
        let put = Put {
            path: &params.remote_path,
            ..Put::default()
        };
        let notes = match self.put(&params.server, &put, &data).await? {
            Outcome::Done(notes) => notes,
            Outcome::NoShell(why) => {
                tracing::info!(server = %params.server, why, "no shell; uploading over SFTP");
                self.sftp_put(&params.server, &params.remote_path, &data)
                    .await?;
                "written directly over SFTP".into()
            }
        };
        Ok(CallToolResult::success(vec![Content::text(with_notes(
            format!(
                "Uploaded '{}' ({} bytes) → '{}'",
                params.local_path,
                data.len(),
                params.remote_path
            ),
            &notes,
        ))]))
    }

    #[tool(
        description = "Write text to a file on the server, without a local file or a heredoc. Replaces the whole file; it appears complete or not at all. An existing file keeps its mode and owner. The content is not logged. backup=true keeps a copy of the previous file and returns its path."
    )]
    async fn ssh_write_file(
        &self,
        Parameters(params): Parameters<SshWriteParams>,
    ) -> Result<CallToolResult, ErrorData> {
        plan_write(&params).map_err(invalid_err)?;
        let put = Put {
            path: &params.path,
            mode: params.permissions.as_deref(),
            backup: params.backup,
            sudo: params.sudo,
        };
        let data = params.content.as_bytes();
        match self.put(&params.server, &put, data).await? {
            Outcome::Done(notes) => Ok(CallToolResult::success(vec![Content::text(with_notes(
                format!("Wrote {} bytes to '{}'", data.len(), params.path),
                &notes,
            ))])),
            Outcome::NoShell(why) => Err(internal_err(why)),
        }
    }

    #[tool(
        description = "Download a file from the remote server via SFTP. localPath is absolute or ~/. Creates local parent directories as needed."
    )]
    async fn ssh_download_file(
        &self,
        Parameters(params): Parameters<SshDownloadParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let local = local_path(&params.local_path).map_err(invalid_err)?;
        let sftp = self.sftp(&params.server).await?;

        let mut remote_file = sftp
            .open(remote_path(&params.remote_path))
            .await
            .map_err(|e| {
                internal_err(format!(
                    "Cannot open remote '{}': {}",
                    params.remote_path, e
                ))
            })?;

        let mut buf = Vec::new();
        remote_file
            .read_to_end(&mut buf)
            .await
            .map_err(|e| internal_err(format!("Read failed: {e}")))?;

        write_local(&local, &buf)
            .await
            .map_err(|e| internal_err(format!("Cannot write '{}': {}", params.local_path, e)))?;

        Ok(CallToolResult::success(vec![Content::text(format!(
            "Downloaded '{}' ({} bytes) → '{}'",
            params.remote_path,
            buf.len(),
            params.local_path
        ))]))
    }

    #[tool(
        description = "List files and directories in a remote path via SFTP. Returns name, type, and size for each entry."
    )]
    async fn ssh_list_files(
        &self,
        Parameters(params): Parameters<SshListParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let sftp = self.sftp(&params.server).await?;

        let entries = sftp
            .read_dir(remote_path(&params.remote_path))
            .await
            .map_err(|e| internal_err(format!("Cannot list '{}': {}", params.remote_path, e)))?;

        let mut lines = vec![format!("Contents of '{}':", params.remote_path)];
        for entry in entries {
            let meta = entry.metadata();
            let kind = if meta.is_dir() { "dir " } else { "file" };
            let size = meta.size.unwrap_or(0);
            lines.push(format!("  {} {:>12}  {}", kind, size, entry.file_name()));
        }

        Ok(CallToolResult::success(vec![Content::text(
            lines.join("\n"),
        )]))
    }

    #[tool(description = "Disconnect and close an active SSH connection.")]
    async fn ssh_disconnect(
        &self,
        Parameters(params): Parameters<SshDisconnectParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let sessions = self.sessions.close_server(&params.server);
        if self.pool.remove(&params.server).await || sessions > 0 {
            tracing::info!(server = %params.server, "SSH disconnected");
            Ok(CallToolResult::success(vec![Content::text(format!(
                "Disconnected: {}",
                params.server
            ))]))
        } else {
            Err(invalid_err(format!(
                "No open connection for '{}'",
                params.server
            )))
        }
    }
}

fn with_notes(mut text: String, notes: &str) -> String {
    if !notes.is_empty() {
        text.push('\n');
        text.push_str(notes);
    }
    text
}

/// Replace a local file: write next to it, then rename. Follows a symlink and
/// keeps the permissions of an existing file. Creates parent directories.
async fn write_local(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let path = &tokio::fs::canonicalize(path)
        .await
        .unwrap_or_else(|_| path.to_path_buf());
    let old = tokio::fs::metadata(path).await.ok();
    // A device or a pipe is written to, not replaced.
    if old.as_ref().is_some_and(|m| !m.is_file()) {
        return tokio::fs::write(path, data).await;
    }
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let staged = path.with_file_name(format!(".ssh-mcp-{}", uuid::Uuid::new_v4().simple()));
    let result = async {
        tokio::fs::write(&staged, data).await?;
        if let Some(old) = old {
            tokio::fs::set_permissions(&staged, old.permissions()).await?;
        }
        tokio::fs::rename(&staged, path).await
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&staged).await;
    }
    result
}

impl SshMcpServer {
    /// Write a file straight over SFTP, for accounts without a shell.
    async fn sftp_put(&self, server: &str, path: &str, data: &[u8]) -> Result<(), ErrorData> {
        let sftp = self.sftp(server).await?;
        let mut file = sftp
            .create(remote_path(path))
            .await
            .map_err(|e| internal_err(format!("Cannot create remote '{path}': {e}")))?;
        file.write_all(data)
            .await
            .map_err(|e| internal_err(format!("Write failed: {e}")))?;
        file.shutdown()
            .await
            .map_err(|e| internal_err(format!("Flush failed: {e}")))
    }
}

// ── plans (ADR 2.1) ─────────────────────────────────────────────────────────

pub(crate) fn plan_exec(p: &SshExecParams) -> Plan {
    let cmd = match &p.cwd {
        Some(cwd) => format!("cd {} && {}", shell_quote(cwd), p.command),
        None => p.command.clone(),
    };
    Plan::new(Class::C, None, cmd)
}

/// A remote path for [`SshMcpServer::put`]: not empty, not a directory.
fn check_file_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.ends_with('/') || path == "~" || path.contains('\0') {
        return Err(format!("the remote path {path:?} must name a file"));
    }
    // An allow pattern for `/srv/app/` must not let `/srv/app/../../etc` in.
    if path.split('/').any(|part| part == "..") {
        return Err(format!("write the remote path {path:?} without '..'"));
    }
    Ok(())
}

pub(crate) fn plan_upload(p: &SshUploadParams) -> Result<Plan, String> {
    local_path(&p.local_path)?;
    check_file_path(&p.remote_path)?;
    Ok(Plan::new(
        Class::W,
        None,
        format!("sftp put {}", shell_quote(&p.remote_path)),
    ))
}

pub(crate) fn plan_download(p: &SshDownloadParams) -> Result<Plan, String> {
    local_path(&p.local_path)?;
    Ok(Plan::new(
        Class::R,
        None,
        format!("sftp get {}", shell_quote(&p.remote_path)),
    ))
}

/// The plan names the file and the size, not the content.
pub(crate) fn plan_write(p: &SshWriteParams) -> Result<Plan, String> {
    check_file_path(&p.path)?;
    let mut command = format!("write {} ({} bytes", shell_quote(&p.path), p.content.len());
    if let Some(mode) = &p.permissions {
        policy::check_permissions(mode)?;
        command.push_str(&format!(", chmod {mode}"));
    }
    if p.sudo {
        command.push_str(", sudo");
    }
    command.push(')');
    Ok(Plan::new(Class::W, None, command))
}

pub(crate) fn plan_list(p: &SshListParams) -> Plan {
    Plan::new(
        Class::R,
        None,
        format!("sftp ls {}", shell_quote(&p.remote_path)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::tests::{owner, start_server};

    #[test]
    fn exec_cwd_is_quoted() {
        let p: SshExecParams = serde_json::from_value(json!({
            "server": "s", "command": "ls", "cwd": "/tmp; touch /tmp/pwn"
        }))
        .unwrap();
        let plan = plan_exec(&p);
        assert_eq!(plan.command, "cd '/tmp; touch /tmp/pwn' && ls");
        assert_eq!(plan.class, Class::C);
        let p: SshExecParams =
            serde_json::from_value(json!({"server": "s", "command": "ls", "cwd": "/a'b"})).unwrap();
        assert_eq!(plan_exec(&p).command, r"cd '/a'\''b' && ls");
    }

    #[test]
    fn a_relative_local_path_is_refused() {
        let args = |v: Value| v.as_object().unwrap().clone();
        for tool in ["ssh_upload_file", "ssh_download_file"] {
            let plan = |local: &str| {
                let a = args(json!({"server": "s", "localPath": local, "remotePath": "/x"}));
                crate::tools::plan_call(tool, &a, &LoadState::Missing)
            };
            assert!(plan("~/x").is_ok() && plan("/tmp/x").is_ok());
            let e = plan("got.txt").unwrap_err();
            assert!(e.contains("absolute"), "{e}");
        }
    }

    #[test]
    fn the_plan_of_a_write_has_no_content() {
        let p: SshWriteParams = serde_json::from_value(json!({
            "server": "s", "path": "/etc/app.env", "content": "KEY=hunter2", "permissions": "600"
        }))
        .unwrap();
        let plan = plan_write(&p).unwrap();
        assert_eq!(plan.command, "write '/etc/app.env' (11 bytes, chmod 600)");
        assert_eq!(plan.class, Class::W);
        for (path, mode) in [
            ("/etc/", "600"),
            ("", "600"),
            ("/srv/../etc/x", "600"),
            ("/x", "600; id"),
        ] {
            let p: SshWriteParams = serde_json::from_value(json!({
                "server": "s", "path": path, "content": "", "permissions": mode
            }))
            .unwrap();
            assert!(plan_write(&p).is_err(), "{path} {mode}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_download_replaces_the_local_file_and_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("smt-{}", uuid::Uuid::new_v4().simple()));
        let file = dir.join("new/dir/f");
        write_local(&file, b"one").await.unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        write_local(&link, b"two").await.unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"two");
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(dir).ok();
    }

    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn ssh_connect_is_refused_for_an_inventory_address() {
        let (port, c) = start_server().await;
        let (mcp, dir) = owner("itest-adhoc", port);

        let params: SshConnectParams = serde_json::from_value(json!({
            "host": "127.0.0.1",
            "port": port,
            "username": "tester",
            "password": "pw",
        }))
        .unwrap();
        let err = mcp.ssh_connect(Parameters(params)).await.unwrap_err();
        assert!(err.message.contains("itest-adhoc"), "{}", err.message);
        assert_eq!(
            c.conns.load(Ordering::SeqCst),
            0,
            "refused before connecting"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn connection_id_still_works_as_an_alias_of_server() {
        let old: SshExecParams =
            serde_json::from_value(json!({"connectionId": "prod-1", "command": "uptime"})).unwrap();
        assert_eq!(old.server, "prod-1");
        let new: SshExecParams =
            serde_json::from_value(json!({"server": "prod-1", "command": "uptime"})).unwrap();
        assert_eq!(new.server, "prod-1");

        let schema = serde_json::to_value(schemars::schema_for!(SshExecParams)).unwrap();
        assert!(schema["properties"]["server"].is_object(), "{schema}");
        assert!(schema["required"]
            .as_array()
            .unwrap()
            .contains(&json!("server")));
    }
}
