//! Server inventory (`~/.config/ssh-mcp/servers.toml`), ADR 0001, section 1.
//!
//! The inventory names the servers agents may reach and carries their policy
//! settings. Address and login still come from `ssh -G` (section 1.3); the
//! inventory only overrides them when a field is set.
//!
//! Only the broker owner reads the file. It re-reads it whenever the file's
//! modification time or size changes, which costs one `stat` per call. A file
//! that does not parse is never replaced by an older good version: every call
//! to a named server is refused until the owner fixes the file (section 1.1).
//!
//! This module parses and checks the policy fields (`mode`, `confirm`,
//! `allow_patterns`, `deny_patterns`, `audit`, `host_key`). `crate::policy`
//! enforces them; `crate::known_hosts` enforces `host_key`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use serde::Deserialize;

/// Prefix of every one-off connection ID made by `ssh_connect`.
pub const ADHOC_PREFIX: &str = "adhoc-";

/// Environment variable that replaces the default inventory path.
pub const INVENTORY_ENV: &str = "SSH_MCP_INVENTORY";

// ── value types ──────────────────────────────────────────────────────────────

/// Policy mode (ADR section 2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Unrestricted,
    Readonly,
    Restricted,
}

/// Human confirmation setting (ADR section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Confirm {
    Never,
    Writes,
}

/// Host key mode (ADR section 4), enforced by `crate::known_hosts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostKeyMode {
    Strict,
    AcceptNew,
    AcceptAny,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Unrestricted => "unrestricted",
            Mode::Readonly => "readonly",
            Mode::Restricted => "restricted",
        }
    }
}

impl Confirm {
    pub fn as_str(self) -> &'static str {
        match self {
            Confirm::Never => "never",
            Confirm::Writes => "writes",
        }
    }
}

impl HostKeyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            HostKeyMode::Strict => "strict",
            HostKeyMode::AcceptNew => "accept-new",
            HostKeyMode::AcceptAny => "accept-any",
        }
    }
}

/// Where a server name came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Inventory,
    SshConfig,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Inventory => "inventory",
            Source::SshConfig => "ssh_config",
        }
    }
}

/// The `[defaults]` table. Applies to `~/.ssh/config` aliases that are not in
/// `[servers]`, to one-off connections, and to inventory fields left unset.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Defaults {
    pub mode: Mode,
    pub confirm: Confirm,
    pub host_key: HostKeyMode,
    pub audit: bool,
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            mode: Mode::Readonly,
            confirm: Confirm::Never,
            host_key: HostKeyMode::Strict,
            audit: true,
        }
    }
}

/// The `[audit]` table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSection {
    pub path: Option<String>,
}

/// One `[servers.<name>]` table, as written in the file.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerTable {
    ssh_alias: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    identity_file: Option<String>,
    use_agent: Option<bool>,
    description: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    mode: Option<Mode>,
    confirm: Option<Confirm>,
    #[serde(default)]
    allow_patterns: Vec<String>,
    #[serde(default)]
    deny_patterns: Vec<String>,
    audit: Option<bool>,
    host_key: Option<HostKeyMode>,
    postgres: Option<Postgres>,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

/// Where `psql` and `pg_dump` run (issue #25).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PgExec {
    /// On the server itself.
    #[default]
    Host,
    /// Inside a pod, through `kubectl exec` on the server.
    Kubectl,
}

/// The `[servers.<name>.postgres]` table: how the db_* tools reach Postgres
/// on that server. The password is never here: it comes from
/// `SSH_MCP_<STEM>_PG_PASSWORD`, or there is none (peer/trust auth).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Postgres {
    #[serde(default)]
    pub exec: PgExec,
    /// `-h`: a host or a socket directory. Unset: the default socket.
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    /// Database used when a call names none.
    pub database: Option<String>,
    /// Prefix the command with `sudo -n`, e.g. for a root-only kubeconfig.
    #[serde(default)]
    pub sudo: bool,
    // ── exec = "kubectl" ──
    pub namespace: Option<String>,
    /// Pod name, or `type/name` such as `statefulset/postgres`.
    pub pod: Option<String>,
    /// Label selector; the first matching pod is used. Instead of `pod`.
    pub selector: Option<String>,
    pub container: Option<String>,
    pub kubeconfig: Option<String>,
}

impl Postgres {
    /// Errors that make the server's entry invalid.
    fn validate(&self) -> Result<(), String> {
        let kube = [
            ("namespace", &self.namespace),
            ("pod", &self.pod),
            ("selector", &self.selector),
            ("container", &self.container),
            ("kubeconfig", &self.kubeconfig),
        ];
        match self.exec {
            PgExec::Host => {
                if let Some((k, _)) = kube.iter().find(|(_, v)| v.is_some()) {
                    return Err(format!("postgres.{k} needs exec = \"kubectl\""));
                }
            }
            PgExec::Kubectl => match (&self.pod, &self.selector) {
                (None, None) => {
                    return Err("postgres: exec = \"kubectl\" needs pod or selector".into())
                }
                (Some(_), Some(_)) => return Err("postgres: set pod or selector, not both".into()),
                _ => {}
            },
        }
        Ok(())
    }
}

/// Effective settings of one named server: inventory fields with
/// `[defaults]` filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub name: String,
    pub source: Source,
    /// Name passed to `ssh -G`.
    pub ssh_alias: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub identity_file: Option<PathBuf>,
    pub use_agent: bool,
    pub description: String,
    pub groups: Vec<String>,
    pub mode: Mode,
    pub confirm: Confirm,
    pub allow_patterns: Vec<String>,
    pub deny_patterns: Vec<String>,
    pub audit: bool,
    pub host_key: HostKeyMode,
    /// `[servers.<name>.postgres]`, for the db_* tools.
    pub postgres: Option<Postgres>,
    /// `[servers.<name>.env]`: variables for the agent's commands (#47).
    pub env: BTreeMap<String, String>,
}

impl Server {
    /// A `~/.ssh/config` alias that is not in the inventory: `[defaults]` only.
    pub fn from_alias(name: &str, defaults: &Defaults) -> Self {
        Self {
            name: name.to_string(),
            source: Source::SshConfig,
            ssh_alias: name.to_string(),
            host: None,
            port: None,
            user: None,
            identity_file: None,
            use_agent: true,
            description: String::new(),
            groups: Vec::new(),
            mode: defaults.mode,
            confirm: defaults.confirm,
            allow_patterns: Vec::new(),
            deny_patterns: Vec::new(),
            audit: defaults.audit,
            host_key: defaults.host_key,
            postgres: None,
            env: BTreeMap::new(),
        }
    }

    /// `export` statements for `env`, to put before an agent's command.
    /// `$NAME` and `${NAME}` in a value are expanded on the server, so
    /// `PATH = "$HOME/bin:$PATH"` works. Nothing else is.
    pub fn env_prefix(&self) -> String {
        let name = regex::Regex::new(r"^\$([A-Za-z_]|\{[A-Za-z_][A-Za-z0-9_]*\})").expect("static");
        let mut out = String::new();
        for (key, value) in &self.env {
            out.push_str(&format!("export {key}=\""));
            for (i, c) in value.char_indices() {
                if matches!(c, '"' | '\\' | '`') || (c == '$' && !name.is_match(&value[i..])) {
                    out.push('\\');
                }
                out.push(c);
            }
            out.push_str("\"; ");
        }
        out
    }
}

/// An inventory server that failed to load. Calls to it are refused; the
/// other servers keep working. The address fields are read loosely so that
/// `ssh_connect` can still refuse a one-off connection to the same address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerError {
    pub reason: String,
    pub ssh_alias: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    /// So that a group shows a broken member instead of skipping it.
    pub groups: Vec<String>,
}

/// A parsed inventory file.
#[derive(Debug, Clone, Default)]
pub struct Inventory {
    pub defaults: Defaults,
    pub audit: AuditSection,
    pub servers: BTreeMap<String, Result<Server, ServerError>>,
}

impl Inventory {
    /// Inventory servers (valid or not) whose `ssh_alias` is `alias`, other
    /// than a server named `alias` itself. Sorted by name.
    pub fn alias_owners(&self, alias: &str) -> Vec<&str> {
        self.servers
            .iter()
            .filter(|(name, entry)| {
                name.as_str() != alias
                    && match entry {
                        Ok(s) => s.ssh_alias == alias,
                        Err(e) => e.ssh_alias == alias,
                    }
            })
            .map(|(name, _)| name.as_str())
            .collect()
    }
}

/// What the owner currently knows about the inventory file.
#[derive(Debug, Clone)]
pub enum LoadState {
    /// No file: no inventory servers, built-in `[defaults]`.
    Missing,
    Loaded(Inventory),
    /// The file exists but cannot be used. Every named call is refused.
    Failed(String),
}

impl LoadState {
    /// `[defaults]` in effect, or `None` when the file is broken.
    pub fn defaults(&self) -> Option<Defaults> {
        match self {
            LoadState::Missing => Some(Defaults::default()),
            LoadState::Loaded(inv) => Some(inv.defaults.clone()),
            LoadState::Failed(_) => None,
        }
    }
}

// ── parsing ──────────────────────────────────────────────────────────────────

/// Parse the inventory text. `path` is used only in error messages.
///
/// A whole-file error (`Err`) is returned for TOML syntax errors, for
/// `password`/`passphrase` anywhere in the file, and for a broken top-level
/// table (`version`, `[defaults]`, `[audit]`, unknown top-level keys). An
/// error in one `[servers.<name>]` table marks only that server.
pub fn parse(text: &str, path: &Path) -> Result<Inventory, String> {
    let file = path.display();
    let doc: toml::Table = text
        .parse()
        .map_err(|e: toml::de::Error| format!("{file}: {}", e.to_string().trim()))?;

    // Secrets first: the owner must remove them before anything loads.
    let mut secrets = Vec::new();
    find_secret_keys(&toml::Value::Table(doc.clone()), "", &mut secrets);
    if let Some(key) = secrets.first() {
        let line = secret_line(text)
            .map(|l| format!(":{l}"))
            .unwrap_or_default();
        return Err(format!(
            "{file}{line}: field `{key}` is not allowed in the inventory. Remove it and use \
             ssh-agent, or the SSH_MCP_<NAME>_PASSWORD / SSH_MCP_<NAME>_PASSPHRASE environment \
             variables of the broker owner"
        ));
    }

    let mut inv = Inventory::default();
    let mut servers = toml::Table::new();
    for (key, value) in doc {
        match key.as_str() {
            "version" => match value.as_integer() {
                Some(1) => {}
                _ => return Err(format!("{file}: unsupported `version` {value}; expected 1")),
            },
            "defaults" => {
                inv.defaults = value
                    .try_into()
                    .map_err(|e: toml::de::Error| format!("{file}: [defaults]: {}", msg(&e)))?;
                // ADR 4.4: only one named server may loosen the check.
                if inv.defaults.host_key != HostKeyMode::Strict {
                    return Err(format!(
                        "{file}: [defaults]: host_key = \"{}\" is not allowed; [defaults] is \
                         always strict. Set it in [servers.<name>] for one server",
                        inv.defaults.host_key.as_str()
                    ));
                }
            }
            "audit" => {
                inv.audit = value
                    .try_into()
                    .map_err(|e: toml::de::Error| format!("{file}: [audit]: {}", msg(&e)))?;
            }
            "servers" => {
                let toml::Value::Table(t) = value else {
                    return Err(format!("{file}: `servers` must be a table"));
                };
                servers = t;
            }
            other => {
                return Err(format!(
                    "{file}: unknown top-level key `{other}`; expected version, defaults, audit, servers"
                ))
            }
        }
    }

    // After the loop, so that [defaults] is final whatever the key order.
    for (name, body) in &servers {
        let entry = parse_server(name, body, &inv.defaults);
        inv.servers.insert(name.clone(), entry);
    }
    Ok(inv)
}

fn msg(e: &toml::de::Error) -> String {
    e.message().trim().to_string()
}

/// Loose read of the address fields of a server table, kept even when the
/// table is invalid.
fn placeholder(name: &str, body: &toml::Value) -> ServerError {
    let get_str = |k: &str| body.get(k).and_then(|v| v.as_str()).map(str::to_string);
    ServerError {
        reason: String::new(),
        ssh_alias: get_str("ssh_alias").unwrap_or_else(|| name.to_string()),
        host: get_str("host"),
        port: body
            .get("port")
            .and_then(|v| v.as_integer())
            .and_then(|p| u16::try_from(p).ok()),
        groups: body
            .get("groups")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|g| g.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn parse_server(
    name: &str,
    body: &toml::Value,
    defaults: &Defaults,
) -> Result<Server, ServerError> {
    let fail = |reason: String| {
        let mut e = placeholder(name, body);
        e.reason = reason;
        e
    };

    validate_name(name).map_err(fail)?;
    if !body.is_table() {
        return Err(fail(format!("[servers.{name}] must be a table")));
    }
    let t: ServerTable = body
        .clone()
        .try_into()
        .map_err(|e: toml::de::Error| fail(msg(&e)))?;

    for (field, list) in [
        ("allow_patterns", &t.allow_patterns),
        ("deny_patterns", &t.deny_patterns),
    ] {
        for p in list {
            regex::Regex::new(p).map_err(|e| fail(format!("{field}: invalid regex {p:?}: {e}")))?;
        }
    }
    // ADR 2.4: an unanchored allow pattern would let `kubectl get` allow
    // `rm -rf / # kubectl get`.
    if let Some(p) = t.allow_patterns.iter().find(|p| !p.starts_with('^')) {
        return Err(fail(format!("allow_patterns: {p:?} must start with `^`")));
    }
    if let Some(pg) = &t.postgres {
        pg.validate().map_err(fail)?;
    }
    let name_ok = regex::Regex::new("^[A-Za-z_][A-Za-z0-9_]*$").expect("static");
    for (key, value) in &t.env {
        if !name_ok.is_match(key) {
            return Err(fail(format!("env: invalid variable name {key:?}")));
        }
        // bash refuses to set these, and the command would run without them.
        if [
            "UID",
            "EUID",
            "PPID",
            "BASHOPTS",
            "SHELLOPTS",
            "BASH_VERSINFO",
        ]
        .contains(&key.as_str())
        {
            return Err(fail(format!("env.{key}: the shell does not let it be set")));
        }
        if value.chars().any(char::is_control) {
            return Err(fail(format!("env.{key}: control character in the value")));
        }
    }

    Ok(Server {
        name: name.to_string(),
        source: Source::Inventory,
        ssh_alias: t.ssh_alias.unwrap_or_else(|| name.to_string()),
        host: t.host,
        port: t.port,
        user: t.user,
        identity_file: t.identity_file.as_deref().map(expand_home),
        use_agent: t.use_agent.unwrap_or(true),
        description: t.description.unwrap_or_default(),
        groups: t.groups,
        mode: t.mode.unwrap_or(defaults.mode),
        confirm: t.confirm.unwrap_or(defaults.confirm),
        allow_patterns: t.allow_patterns,
        deny_patterns: t.deny_patterns,
        audit: t.audit.unwrap_or(defaults.audit),
        // ADR 1.2: `host_key` defaults to `strict`, not to [defaults].
        host_key: t.host_key.unwrap_or(HostKeyMode::Strict),
        postgres: t.postgres,
        env: t.env,
    })
}

/// Server names: `[a-z0-9._-]`, not starting with `adhoc-`.
fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "invalid server name {name:?}: use only a-z, 0-9, '.', '_' and '-'"
        ));
    }
    if name.starts_with(ADHOC_PREFIX) {
        return Err(format!(
            "invalid server name {name:?}: the prefix `{ADHOC_PREFIX}` is reserved for ssh_connect"
        ));
    }
    Ok(())
}

fn find_secret_keys(value: &toml::Value, prefix: &str, out: &mut Vec<String>) {
    match value {
        toml::Value::Table(t) => {
            for (k, v) in t {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                if matches!(k.to_ascii_lowercase().as_str(), "password" | "passphrase") {
                    out.push(path.clone());
                }
                find_secret_keys(v, &path, out);
            }
        }
        toml::Value::Array(a) => {
            for v in a {
                find_secret_keys(v, prefix, out);
            }
        }
        _ => {}
    }
}

/// 1-based line of the first `password = …` / `passphrase = …` key.
fn secret_line(text: &str) -> Option<usize> {
    let re = regex::Regex::new(r#"(?i)(^|[\s{,])["']?(password|passphrase)["']?\s*="#)
        .expect("static regex");
    text.lines().position(|l| re.is_match(l)).map(|i| i + 1)
}

pub(crate) fn expand_home(path: &str) -> PathBuf {
    match path
        .strip_prefix("~/")
        .and_then(|rest| Some((dirs::home_dir()?, rest)))
    {
        Some((home, rest)) => home.join(rest),
        None => PathBuf::from(path),
    }
}

// ── the owner's cached view of the file ──────────────────────────────────────

/// File identity used to notice edits: modification time and size.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stamp {
    Missing,
    File(Option<SystemTime>, u64),
    Unreadable(String),
}

struct Cache {
    stamp: Option<Stamp>,
    state: Arc<LoadState>,
}

/// The inventory as the broker owner sees it. Re-reads the file when its
/// modification time or size changes.
pub struct InventoryStore {
    path: PathBuf,
    cache: Mutex<Cache>,
}

impl InventoryStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: Mutex::new(Cache {
                stamp: None,
                state: Arc::new(LoadState::Missing),
            }),
        }
    }

    /// `SSH_MCP_INVENTORY`, else `~/.config/ssh-mcp/servers.toml`.
    pub fn default_path() -> PathBuf {
        if let Ok(p) = std::env::var(INVENTORY_ENV) {
            if !p.is_empty() {
                return expand_home(&p);
            }
        }
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config")
            .join("ssh-mcp")
            .join("servers.toml")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The current inventory, re-read if the file changed since the last call.
    pub fn current(&self) -> Arc<LoadState> {
        let stamp = match std::fs::metadata(&self.path) {
            Ok(m) => Stamp::File(m.modified().ok(), m.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Stamp::Missing,
            Err(e) => Stamp::Unreadable(e.to_string()),
        };
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.stamp.as_ref() == Some(&stamp) {
            return cache.state.clone();
        }
        let state = match &stamp {
            Stamp::Missing => LoadState::Missing,
            Stamp::Unreadable(e) => {
                LoadState::Failed(format!("{}: cannot read: {e}", self.path.display()))
            }
            Stamp::File(..) => match std::fs::read_to_string(&self.path) {
                Ok(text) => match parse(&text, &self.path) {
                    Ok(inv) => LoadState::Loaded(inv),
                    Err(e) => LoadState::Failed(e),
                },
                Err(e) => LoadState::Failed(format!("{}: cannot read: {e}", self.path.display())),
            },
        };
        match &state {
            LoadState::Failed(e) => tracing::error!(error = %e, "inventory rejected"),
            LoadState::Loaded(inv) => {
                tracing::info!(path = %self.path.display(), servers = inv.servers.len(), "inventory loaded")
            }
            LoadState::Missing => {}
        }
        cache.stamp = Some(stamp);
        cache.state = Arc::new(state);
        cache.state.clone()
    }
}

/// Decision 5 of the ADR: warn when the current user can write the inventory
/// file or its directory. An agent running as that user could then change its
/// own policy. Returns `None` when there is no file.
pub fn writable_warning(path: &Path) -> Option<String> {
    if !path.exists() {
        return None;
    }
    let mut what = Vec::new();
    if is_writable(path) {
        what.push(format!("the file {}", path.display()));
    }
    if let Some(dir) = path.parent() {
        if is_writable(dir) {
            what.push(format!("its directory {}", dir.display()));
        }
    }
    if what.is_empty() {
        return None;
    }
    Some(format!(
        "the current user can write {}. An agent running as this user can change its own policy. \
         Consider making the inventory owned by another user and read-only for this one.",
        what.join(" and ")
    ))
}

#[cfg(unix)]
fn is_writable(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c` is a valid NUL-terminated string that outlives the call.
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

#[cfg(not(unix))]
fn is_writable(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|m| !m.permissions().readonly())
        .unwrap_or(false)
}

// ── ~/.ssh/config aliases (ADR 1.3, item 3) ──────────────────────────────────

/// `~/.ssh/config`.
pub fn default_ssh_config() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".ssh")
        .join("config")
}

/// Concrete `Host` names in an OpenSSH client config and the files it
/// `Include`s. Patterns with `*`, `?` or `!` are skipped. Sorted, no
/// duplicates. A missing or unreadable file yields nothing.
pub fn ssh_config_aliases(config: &Path) -> Vec<String> {
    let base = config
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let mut out = BTreeSet::new();
    let mut seen = BTreeSet::new();
    collect_hosts(config, &base, 0, &mut out, &mut seen);
    out.into_iter().collect()
}

fn collect_hosts(
    file: &Path,
    base: &Path,
    depth: usize,
    out: &mut BTreeSet<String>,
    seen: &mut BTreeSet<PathBuf>,
) {
    // OpenSSH caps Include nesting at 16 as well.
    if depth > 16 || !seen.insert(file.to_path_buf()) {
        return;
    }
    let Ok(text) = std::fs::read_to_string(file) else {
        return;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, rest) = split_directive(line);
        if key.eq_ignore_ascii_case("host") {
            for pat in split_args(rest) {
                if !pat.contains(['*', '?', '!']) && !pat.is_empty() {
                    out.insert(pat);
                }
            }
        } else if key.eq_ignore_ascii_case("include") {
            for arg in split_args(rest) {
                for inc in expand_include(&arg, base) {
                    collect_hosts(&inc, base, depth + 1, out, seen);
                }
            }
        }
    }
}

/// `Key value`, `Key=value` or `Key = value`.
fn split_directive(line: &str) -> (&str, &str) {
    let end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let (key, rest) = line.split_at(end);
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    (key, rest)
}

/// Whitespace-separated arguments, with double quotes grouping.
fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in s.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Resolve one `Include` argument. Relative paths are relative to the
/// directory of the user config (`~/.ssh`). Wildcards are supported in the
/// last path component only.
fn expand_include(arg: &str, base: &Path) -> Vec<PathBuf> {
    let p = expand_home(arg);
    let p = if p.is_absolute() { p } else { base.join(p) };
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !name.contains(['*', '?']) {
        return vec![p];
    }
    let Some(dir) = p.parent() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|e| wildcard_match(&name, &e.file_name().to_string_lossy()))
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    files
}

/// Glob match with `*` and `?`.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

// ── name resolution (ADR 1.5) ────────────────────────────────────────────────

/// What a `server` argument refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    /// A live one-off connection from `ssh_connect`.
    Adhoc(String),
    /// An inventory server or a `~/.ssh/config` alias.
    Named(Box<Server>),
}

/// Resolve a `server` argument, in the order of ADR 1.5:
/// 1. one-off connection `adhoc-…` in the pool;
/// 2. inventory server;
/// 3. `~/.ssh/config` alias;
/// 4. otherwise an error that lists the known names.
pub fn resolve(
    name: &str,
    state: &LoadState,
    aliases: &[String],
    adhoc_live: bool,
) -> Result<Resolved, String> {
    if name.starts_with(ADHOC_PREFIX) {
        return if adhoc_live {
            Ok(Resolved::Adhoc(name.to_string()))
        } else {
            Err(format!(
                "no one-off connection '{name}': it was closed or the broker restarted. \
                 Call ssh_connect again, or use a server name from ssh_list_servers"
            ))
        };
    }

    let inv = match state {
        LoadState::Failed(e) => {
            return Err(format!(
                "server inventory is broken, all named servers are refused until it is fixed: {e}"
            ))
        }
        LoadState::Loaded(inv) => Some(inv),
        LoadState::Missing => None,
    };

    if let Some(inv) = inv {
        match inv.servers.get(name) {
            Some(Ok(server)) => return Ok(Resolved::Named(Box::new(server.clone()))),
            Some(Err(e)) => {
                return Err(format!(
                    "server '{name}' has an invalid inventory entry and is refused: {}",
                    e.reason
                ))
            }
            None => {}
        }

        // An ssh_alias of an inventory server reaches that server, with its
        // policy, never the [defaults] of a bare alias.
        let owners = inv.alias_owners(name);
        match owners.as_slice() {
            [] => {}
            [owner] => {
                return match &inv.servers[*owner] {
                    Ok(server) => Ok(Resolved::Named(Box::new(server.clone()))),
                    Err(e) => Err(format!(
                        "'{name}' is the ssh_alias of server '{owner}', which has an invalid \
                         inventory entry and is refused: {}",
                        e.reason
                    )),
                };
            }
            many => {
                return Err(format!(
                    "'{name}' is the ssh_alias of several inventory servers ({}); call one of them \
                     by name",
                    many.join(", ")
                ))
            }
        }
    }

    if aliases.iter().any(|a| a == name) {
        let defaults = state.defaults().unwrap_or_default();
        return Ok(Resolved::Named(Box::new(Server::from_alias(
            name, &defaults,
        ))));
    }

    let mut known: Vec<String> = inv
        .map(|i| i.servers.keys().cloned().collect())
        .unwrap_or_default();
    for a in aliases {
        if !known.contains(a) {
            known.push(a.clone());
        }
    }
    Err(if known.is_empty() {
        format!(
            "unknown server '{name}'. No inventory servers or ~/.ssh/config aliases are defined; \
             use ssh_connect for a one-off host"
        )
    } else {
        format!(
            "unknown server '{name}'. Known servers: {}. Use ssh_list_servers for details, or \
             ssh_connect for a host that is not configured",
            known.join(", ")
        )
    })
}

/// The ID `ssh_connect` gives a one-off connection: always `adhoc-…`.
pub fn adhoc_id(requested: Option<&str>) -> String {
    match requested.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) if id.starts_with(ADHOC_PREFIX) => id.to_string(),
        Some(id) => format!("{ADHOC_PREFIX}{id}"),
        None => {
            let id = uuid::Uuid::new_v4().simple().to_string();
            format!("{ADHOC_PREFIX}{}", &id[..8])
        }
    }
}

/// The inventory server whose address equals `addr`, if any (ADR 1.7).
/// Hosts compare case-insensitively.
pub fn address_owner<'a>(
    addr: (&str, u16),
    servers: &'a [(String, String, u16)],
) -> Option<&'a str> {
    servers
        .iter()
        .find(|(_, h, p)| *p == addr.1 && h.eq_ignore_ascii_case(addr.0))
        .map(|(n, _, _)| n.as_str())
}

/// `SSH_MCP_<STEM>_PASSWORD` stem: upper case, other characters become `_`.
pub fn env_stem(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Password and passphrase for a server, from the owner's environment.
pub fn env_secrets(name: &str) -> (Option<String>, Option<String>) {
    let stem = env_stem(name);
    let get = |suffix: &str| {
        std::env::var(format!("SSH_MCP_{stem}_{suffix}"))
            .ok()
            .filter(|v| !v.is_empty())
    };
    (get("PASSWORD"), get("PASSPHRASE"))
}

/// Postgres password for a server: `SSH_MCP_<STEM>_PG_PASSWORD` (issue #25).
pub fn env_pg_password(name: &str) -> Option<String> {
    std::env::var(format!("SSH_MCP_{}_PG_PASSWORD", env_stem(name)))
        .ok()
        .filter(|v| !v.is_empty())
}

// ── tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const ADR_EXAMPLE: &str = r#"
version = 1

[defaults]
mode = "readonly"
confirm = "never"
host_key = "strict"
audit = true

[audit]
path = "~/.local/state/ssh-mcp/audit.jsonl"

[servers.prod-1]
description = "k3s control plane, Postgres primary"
groups = ["prod", "k3s"]
mode = "unrestricted"
confirm = "writes"
allow_patterns = [
  '^kubectl (get|describe|logs|top|explain|version)( |$)',
  '^(uptime|df|free|ps|ss|ip|lsblk|journalctl)( |$)',
]
deny_patterns = ['(?i)\bdrop\s+(table|database|schema)\b']

[servers.vault-1]
ssh_alias = "vault"
description = "Vault"
groups = ["prod"]
mode = "restricted"
allow_patterns = ['^vault status$']

[servers.home]
host = "192.168.1.10"
user = "admin"
description = "Ubuntu"
mode = "unrestricted"
host_key = "accept-new"
"#;

    fn p() -> PathBuf {
        PathBuf::from("/x/servers.toml")
    }

    /// Unique scratch directory under the system temp dir.
    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ssh-mcp-test-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn parses_the_adr_example() {
        let inv = parse(ADR_EXAMPLE, &p()).unwrap();
        assert_eq!(inv.defaults, Defaults::default());
        assert_eq!(
            inv.audit.path.as_deref(),
            Some("~/.local/state/ssh-mcp/audit.jsonl")
        );
        let prod = inv.servers["prod-1"].as_ref().unwrap();
        assert_eq!(prod.ssh_alias, "prod-1");
        assert_eq!(prod.mode, Mode::Unrestricted);
        assert_eq!(prod.confirm, Confirm::Writes);
        assert_eq!(prod.groups, vec!["prod", "k3s"]);
        assert_eq!(prod.allow_patterns.len(), 2);
        assert_eq!(prod.host_key, HostKeyMode::Strict);
        assert!(prod.use_agent);
        let vault = inv.servers["vault-1"].as_ref().unwrap();
        assert_eq!(vault.ssh_alias, "vault");
        assert_eq!(vault.mode, Mode::Restricted);
        assert_eq!(vault.confirm, Confirm::Never, "taken from [defaults]");
        let home = inv.servers["home"].as_ref().unwrap();
        assert_eq!(home.host.as_deref(), Some("192.168.1.10"));
        assert_eq!(home.user.as_deref(), Some("admin"));
        assert_eq!(home.host_key, HostKeyMode::AcceptNew);
    }

    #[test]
    fn defaults_cannot_loosen_host_key() {
        for mode in ["accept-new", "accept-any"] {
            let e = parse(&format!("[defaults]\nhost_key = \"{mode}\"\n"), &p()).unwrap_err();
            assert!(e.contains("[defaults] is always strict"), "{e}");
        }
        parse("[defaults]\nhost_key = \"strict\"\n", &p()).unwrap();
    }

    #[test]
    fn defaults_are_readonly_when_absent() {
        let inv = parse("[servers.a]\n", &p()).unwrap();
        assert_eq!(inv.defaults.mode, Mode::Readonly);
        let a = inv.servers["a"].as_ref().unwrap();
        assert_eq!(a.mode, Mode::Readonly);
        assert_eq!(a.confirm, Confirm::Never);
        assert!(a.audit);
    }

    #[test]
    fn defaults_table_applies_to_unset_server_fields() {
        let inv = parse(
            "[defaults]\nmode = \"restricted\"\naudit = false\n[servers.a]\n[servers.b]\nmode = \"unrestricted\"\n",
            &p(),
        )
        .unwrap();
        let a = inv.servers["a"].as_ref().unwrap();
        assert_eq!(a.mode, Mode::Restricted);
        assert!(!a.audit);
        assert_eq!(inv.servers["b"].as_ref().unwrap().mode, Mode::Unrestricted);
    }

    #[test]
    fn bad_server_entries_fail_alone() {
        let inv = parse(
            r#"
[servers.good]
[servers.unknown-field]
colour = "red"
[servers.bad-mode]
mode = "yolo"
[servers.bad-regex]
allow_patterns = ['(']
[servers.Upper]
[servers.adhoc-x]
"#,
            &p(),
        )
        .unwrap();
        assert!(inv.servers["good"].is_ok());
        let reason = |n: &str| inv.servers[n].as_ref().unwrap_err().reason.clone();
        assert!(
            reason("unknown-field").contains("colour"),
            "{}",
            reason("unknown-field")
        );
        assert!(
            reason("bad-mode").contains("yolo"),
            "{}",
            reason("bad-mode")
        );
        assert!(reason("bad-regex").contains("invalid regex"));
        assert!(reason("Upper").contains("invalid server name"));
        assert!(reason("adhoc-x").contains("reserved"));
    }

    #[test]
    fn invalid_entry_keeps_its_address_for_the_adhoc_check() {
        let inv = parse(
            "[servers.box]\nhost = \"10.0.0.5\"\nport = 2222\nmode = \"bogus\"\n",
            &p(),
        )
        .unwrap();
        let e = inv.servers["box"].as_ref().unwrap_err();
        assert_eq!(e.host.as_deref(), Some("10.0.0.5"));
        assert_eq!(e.port, Some(2222));
        assert_eq!(e.ssh_alias, "box");
    }

    #[test]
    fn env_expands_variables_and_nothing_else() {
        let text = "[servers.a]\nhost = \"h\"\n[servers.a.env]\n\
                    B = '$HOME/x:${A} \"q\" `id` $(id) $5 \\'\nA = 'one'\n";
        let inv = parse(text, &p()).unwrap();
        let prefix = inv.servers["a"].as_ref().unwrap().env_prefix();
        assert_eq!(
            prefix,
            r#"export A="one"; export B="$HOME/x:${A} \"q\" \`id\` \$(id) \$5 \\"; "#
        );
        for bad in ["'A B' = 'x'", "UID = '0'", "A = \"x\\ny\"", "A = 1"] {
            let text = format!("[servers.a]\nhost = \"h\"\n[servers.a.env]\n{bad}\n");
            assert!(parse(&text, &p()).unwrap().servers["a"].is_err(), "{bad}");
        }
    }

    #[test]
    fn password_rejects_the_whole_file_with_its_line() {
        let text = "[servers.a]\nhost = \"h\"\n\n[servers.b]\npassword = \"hunter2\"\n";
        let e = parse(text, &p()).unwrap_err();
        assert!(e.contains("/x/servers.toml:5:"), "{e}");
        assert!(e.contains("servers.b.password"), "{e}");
        assert!(!e.contains("hunter2"), "the secret must not be echoed: {e}");

        let e = parse("[defaults]\npassphrase = \"x\"\n", &p()).unwrap_err();
        assert!(e.contains("passphrase"), "{e}");
    }

    #[test]
    fn syntax_error_names_file_and_line() {
        let e = parse("[servers.a]\nmode = \n", &p()).unwrap_err();
        assert!(e.starts_with("/x/servers.toml:"), "{e}");
        assert!(e.contains("line 2"), "{e}");
    }

    #[test]
    fn broken_top_level_rejects_the_file() {
        assert!(parse("version = 2\n", &p()).is_err());
        assert!(parse("[defaults]\nmode = \"open\"\n", &p()).is_err());
        assert!(parse("[defaults]\nfoo = 1\n", &p()).is_err());
        assert!(parse("[audit]\nfoo = 1\n", &p()).is_err());
        assert!(parse("[serverz.a]\n", &p()).is_err());
    }

    #[test]
    fn store_reloads_on_change_and_never_falls_back() {
        let dir = tmpdir("store");
        let path = dir.join("servers.toml");
        let store = InventoryStore::new(path.clone());
        assert!(matches!(*store.current(), LoadState::Missing));

        std::fs::write(&path, "[servers.a]\n").unwrap();
        let LoadState::Loaded(inv) = &*store.current() else {
            panic!("expected loaded")
        };
        assert!(inv.servers.contains_key("a"));

        // Different size, so the change is seen even within one mtime tick.
        std::fs::write(&path, "[servers.a]\nmode = \n").unwrap();
        assert!(matches!(*store.current(), LoadState::Failed(_)));

        std::fs::write(&path, "[servers.bb]\n").unwrap();
        let LoadState::Loaded(inv) = &*store.current() else {
            panic!("expected loaded")
        };
        assert!(inv.servers.contains_key("bb"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn warns_when_inventory_is_writable() {
        let dir = tmpdir("writable");
        let path = dir.join("servers.toml");
        assert_eq!(writable_warning(&path), None, "no file, no warning");
        std::fs::write(&path, "").unwrap();
        let w = writable_warning(&path).unwrap();
        assert!(w.contains("servers.toml"), "{w}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn lists_concrete_host_aliases_with_includes() {
        let dir = tmpdir("sshcfg");
        std::fs::create_dir_all(dir.join("config.d")).unwrap();
        let mut f = std::fs::File::create(dir.join("config")).unwrap();
        writeln!(
            f,
            "Host dorm-ts web1 web2\n  HostName x\nHost *.corp !bad ?x\nHost=eq-form\n\
             Include config.d/*.conf\nMatch host foo\n  User u\n"
        )
        .unwrap();
        std::fs::write(dir.join("config.d/a.conf"), "Host \"quoted\"\n").unwrap();
        std::fs::write(dir.join("config.d/skip.txt"), "Host never\n").unwrap();

        let aliases = ssh_config_aliases(&dir.join("config"));
        assert_eq!(
            aliases,
            vec!["dorm-ts", "eq-form", "quoted", "web1", "web2"]
        );
        assert!(ssh_config_aliases(&dir.join("absent")).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn wildcards() {
        assert!(wildcard_match("*.conf", "a.conf"));
        assert!(!wildcard_match("*.conf", "a.txt"));
        assert!(wildcard_match("a?c*", "abcdef"));
        assert!(wildcard_match("*", ""));
    }

    fn loaded(text: &str) -> LoadState {
        LoadState::Loaded(parse(text, &p()).unwrap())
    }

    #[test]
    fn resolution_order() {
        let state = loaded("[servers.prod-1]\nmode = \"unrestricted\"\n[servers.web1]\ndescription = \"inv\"\n[servers.broken]\nmode = \"x\"\n");
        let aliases = vec!["web1".to_string(), "dorm-ts".to_string()];

        // 1. adhoc IDs come from the pool only.
        assert_eq!(
            resolve("adhoc-1234", &state, &aliases, true).unwrap(),
            Resolved::Adhoc("adhoc-1234".into())
        );
        assert!(resolve("adhoc-1234", &state, &aliases, false)
            .unwrap_err()
            .contains("ssh_connect"));

        // 2. inventory wins over an ssh_config alias of the same name.
        let Resolved::Named(s) = resolve("web1", &state, &aliases, false).unwrap() else {
            panic!()
        };
        assert_eq!(s.source, Source::Inventory);
        assert_eq!(s.description, "inv");

        // 3. alias only: [defaults], i.e. readonly.
        let Resolved::Named(s) = resolve("dorm-ts", &state, &aliases, false).unwrap() else {
            panic!()
        };
        assert_eq!(s.source, Source::SshConfig);
        assert_eq!(s.mode, Mode::Readonly);

        // Invalid entry: refused with its reason.
        assert!(resolve("broken", &state, &aliases, false)
            .unwrap_err()
            .contains("invalid inventory entry"));

        // 4. unknown: the error lists what exists.
        let e = resolve("nope", &state, &aliases, false).unwrap_err();
        assert!(e.contains("prod-1") && e.contains("dorm-ts"), "{e}");
    }

    #[test]
    fn ssh_alias_of_one_server_resolves_to_that_server() {
        let state = loaded("[servers.vault-1]\nssh_alias = \"vault\"\nmode = \"restricted\"\n");
        let aliases = vec!["vault".to_string()];
        let Resolved::Named(s) = resolve("vault", &state, &aliases, false).unwrap() else {
            panic!()
        };
        assert_eq!(s.name, "vault-1");
        assert_eq!(s.source, Source::Inventory);
        assert_eq!(s.mode, Mode::Restricted);
        // Also when the alias is not in ~/.ssh/config at all.
        assert!(resolve("vault", &state, &[], false).is_ok());
    }

    #[test]
    fn ssh_alias_of_several_servers_is_refused() {
        let state =
            loaded("[servers.a]\nssh_alias = \"shared\"\n[servers.b]\nssh_alias = \"shared\"\n");
        let e = resolve("shared", &state, &["shared".into()], false).unwrap_err();
        assert!(e.contains("a, b"), "{e}");
    }

    #[test]
    fn ssh_alias_of_a_broken_server_is_refused() {
        let state = loaded("[servers.v]\nssh_alias = \"vault\"\nmode = \"x\"\n");
        let e = resolve("vault", &state, &["vault".into()], false).unwrap_err();
        assert!(e.contains("'v'") && e.contains("invalid"), "{e}");
    }

    #[test]
    fn broken_inventory_refuses_every_named_server() {
        let state = LoadState::Failed("bad file".into());
        let aliases = vec!["dorm-ts".to_string()];
        assert!(resolve("dorm-ts", &state, &aliases, false)
            .unwrap_err()
            .contains("bad file"));
        // A live one-off connection keeps working.
        assert!(resolve("adhoc-1", &state, &aliases, true).is_ok());
    }

    #[test]
    fn missing_inventory_uses_aliases_with_builtin_defaults() {
        let Resolved::Named(s) =
            resolve("dorm-ts", &LoadState::Missing, &["dorm-ts".into()], false).unwrap()
        else {
            panic!()
        };
        assert_eq!(s.mode, Mode::Readonly);
        assert_eq!(s.host_key, HostKeyMode::Strict);
    }

    #[test]
    fn adhoc_ids_always_carry_the_prefix() {
        assert_eq!(adhoc_id(Some("mine")), "adhoc-mine");
        assert_eq!(adhoc_id(Some("adhoc-mine")), "adhoc-mine");
        let generated = adhoc_id(None);
        assert!(
            generated.starts_with("adhoc-") && generated.len() == 14,
            "{generated}"
        );
        assert!(adhoc_id(Some("  ")).starts_with("adhoc-"));
    }

    #[test]
    fn adhoc_address_matching_an_inventory_server_is_found() {
        let servers = vec![
            ("prod-1".to_string(), "203.0.113.10".to_string(), 22),
            ("home".to_string(), "Home.Lan".to_string(), 2222),
        ];
        assert_eq!(
            address_owner(("203.0.113.10", 22), &servers),
            Some("prod-1")
        );
        assert_eq!(address_owner(("home.lan", 2222), &servers), Some("home"));
        assert_eq!(address_owner(("home.lan", 22), &servers), None);
        assert_eq!(address_owner(("198.51.100.1", 22), &servers), None);
    }

    #[test]
    fn env_stem_matches_the_adr() {
        assert_eq!(env_stem("prod-1"), "PROD_1");
        assert_eq!(env_stem("vault.a_b"), "VAULT_A_B");
    }
}
