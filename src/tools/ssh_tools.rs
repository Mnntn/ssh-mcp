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
use crate::policy::{shell_quote, Class, Plan};
use crate::server::{open_session, Endpoint, SshMcpServer};
use crate::ssh_config::{self, Credentials};
use crate::state::{SlotStatus, SshConnection};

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
    /// Local file path to upload
    local_path: String,
    /// Destination path on the remote server
    remote_path: String,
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
    /// Local destination path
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
                Some(c) => match c.try_lock() {
                    Ok(g) => {
                        json!({"address": format!("{}:{}", g.host, g.port), "user": g.username})
                    }
                    Err(_) => json!({}),
                },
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
        let mut session = open_session(&host, port, &check, None, &hint, None)
            .await
            .map_err(internal_err)?;

        let used = ssh_config::authenticate(
            &mut session,
            Credentials {
                username: username.clone(),
                password: params.password,
                identity_files,
                passphrase: params.passphrase,
                use_agent: params.use_agent.unwrap_or(true),
            },
        )
        .await
        .map_err(internal_err)?;

        let conn_id = inventory::adhoc_id(params.connection_id.as_deref());

        tracing::info!(conn_id = %conn_id, host = %host, auth = %used, "SSH connected (one-off)");

        self.pool
            .insert(
                conn_id.clone(),
                SshConnection {
                    handle: session,
                    host: host.clone(),
                    port,
                    username: username.clone(),
                },
            )
            .await;

        Ok(CallToolResult::success(vec![Content::text(format!(
            "Connected to {username}@{host}:{port} using {used}\nServer: {conn_id} (pass server=\"{conn_id}\" to other tools)"
        ))]))
    }

    #[tool(
        description = "Execute a shell command on the remote server. Returns exit code, stdout, and stderr. Use cwd to set the working directory."
    )]
    async fn ssh_exec(
        &self,
        Parameters(params): Parameters<SshExecParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let command = plan_exec(&params).command;

        let (exit_code, stdout, stderr) =
            self.exec(&params.server, &command, params.timeout).await?;

        Ok(CallToolResult::success(vec![Content::text(format!(
            "exit_code: {}\nstdout:\n{}\nstderr:\n{}",
            exit_code, stdout, stderr
        ))]))
    }

    #[tool(description = "Upload a local file to the remote server via SFTP.")]
    async fn ssh_upload_file(
        &self,
        Parameters(params): Parameters<SshUploadParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let local_data = tokio::fs::read(&params.local_path)
            .await
            .map_err(|e| internal_err(format!("Cannot read '{}': {}", params.local_path, e)))?;

        let sftp = self.sftp(&params.server).await?;

        let mut remote_file = sftp.create(&params.remote_path).await.map_err(|e| {
            internal_err(format!(
                "Cannot create remote '{}': {}",
                params.remote_path, e
            ))
        })?;

        remote_file
            .write_all(&local_data)
            .await
            .map_err(|e| internal_err(format!("Write failed: {e}")))?;
        remote_file
            .shutdown()
            .await
            .map_err(|e| internal_err(format!("Flush failed: {e}")))?;

        Ok(CallToolResult::success(vec![Content::text(format!(
            "Uploaded '{}' ({} bytes) → '{}'",
            params.local_path,
            local_data.len(),
            params.remote_path
        ))]))
    }

    #[tool(
        description = "Download a file from the remote server via SFTP. Creates local parent directories as needed."
    )]
    async fn ssh_download_file(
        &self,
        Parameters(params): Parameters<SshDownloadParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let sftp = self.sftp(&params.server).await?;

        let mut remote_file = sftp.open(&params.remote_path).await.map_err(|e| {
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

        if let Some(parent) = Path::new(&params.local_path).parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|e| internal_err(format!("Cannot create local dir: {e}")))?;
            }
        }

        tokio::fs::write(&params.local_path, &buf)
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
            .read_dir(&params.remote_path)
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

// ── plans (ADR 2.1) ─────────────────────────────────────────────────────────

pub(crate) fn plan_exec(p: &SshExecParams) -> Plan {
    let cmd = match &p.cwd {
        Some(cwd) => format!("cd {} && {}", shell_quote(cwd), p.command),
        None => p.command.clone(),
    };
    Plan::new(Class::C, None, cmd)
}

pub(crate) fn plan_upload(p: &SshUploadParams) -> Plan {
    Plan::new(
        Class::W,
        None,
        format!("sftp put {}", shell_quote(&p.remote_path)),
    )
}

pub(crate) fn plan_download(p: &SshDownloadParams) -> Plan {
    Plan::new(
        Class::R,
        None,
        format!("sftp get {}", shell_quote(&p.remote_path)),
    )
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
