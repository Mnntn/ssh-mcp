//! Host key checking (ADR 0001, section 4).
//!
//! ssh-mcp checks the server's host key against the same files `ssh` uses
//! (`UserKnownHostsFile` and `GlobalKnownHostsFile` from `ssh -G`), plus its
//! own file `~/.config/ssh-mcp/known_hosts`. ssh-mcp writes only to its own
//! file. Two older files of the pre-#19 TOFU mode are read as fallbacks, in
//! their own `host:port <key>` format.
//!
//! The OpenSSH format is parsed here rather than with
//! `russh::keys::check_known_hosts_path`, which in 0.60 splits on one space
//! only, knows no patterns, negation or `@revoked`, and fails the whole file
//! on one bad line.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use data_encoding::BASE64;
use hmac::{Hmac, Mac};
use russh::keys::{Algorithm, HashAlg, PublicKey};
use sha1::Sha1;

use crate::inventory::HostKeyMode;

/// Environment variable that replaces the path of ssh-mcp's own file.
pub const KNOWN_HOSTS_ENV: &str = "SSH_MCP_KNOWN_HOSTS";

// ── files ────────────────────────────────────────────────────────────────────

/// Format of a known_hosts file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// OpenSSH `known_hosts(5)`.
    OpenSsh,
    /// The pre-#19 TOFU file: `host:port <type> <base64>` per line.
    Legacy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsFile {
    pub path: PathBuf,
    pub format: Format,
}

/// The files ssh-mcp itself owns or reads besides the ones from `ssh -G`.
#[derive(Debug, Clone)]
pub struct Store {
    /// `~/.config/ssh-mcp/known_hosts`: the only file ssh-mcp writes.
    pub own: PathBuf,
    /// Read-only fallbacks of the old TOFU mode.
    pub legacy: Vec<PathBuf>,
}

impl Store {
    /// `SSH_MCP_KNOWN_HOSTS`, else `~/.config/ssh-mcp/known_hosts`; the old
    /// `~/.ssh-mcp/known_hosts` and `~/.ssh-connect/known_hosts` as fallbacks.
    pub fn default_paths() -> Self {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let own = match std::env::var(KNOWN_HOSTS_ENV) {
            Ok(p) if !p.is_empty() => crate::inventory::expand_home(&p),
            _ => home.join(".config").join("ssh-mcp").join("known_hosts"),
        };
        Self {
            own,
            legacy: vec![
                home.join(".ssh-mcp").join("known_hosts"),
                home.join(".ssh-connect").join("known_hosts"),
            ],
        }
    }
}

/// Known-hosts settings of one host from `ssh -G`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshKnownHosts {
    /// `HostKeyAlias`.
    pub alias: Option<String>,
    /// `UserKnownHostsFile`, in order.
    pub user_files: Vec<PathBuf>,
    /// `GlobalKnownHostsFile`, in order.
    pub global_files: Vec<PathBuf>,
    /// `HashKnownHosts yes`.
    pub hash: bool,
}

impl SshKnownHosts {
    /// OpenSSH's built-in files, for when `ssh -G` could not be asked.
    fn builtin() -> (Vec<PathBuf>, Vec<PathBuf>) {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        (
            vec![
                home.join(".ssh").join("known_hosts"),
                home.join(".ssh").join("known_hosts2"),
            ],
            vec![
                PathBuf::from("/etc/ssh/ssh_known_hosts"),
                PathBuf::from("/etc/ssh/ssh_known_hosts2"),
            ],
        )
    }
}

/// The name a host is looked up by: `HostKeyAlias` as is, otherwise the
/// host, as `[host]:port` when the port is not 22. Lower case, as `ssh`
/// does.
pub fn lookup_name(host: &str, port: u16, alias: Option<&str>) -> String {
    match alias {
        Some(a) => a.to_ascii_lowercase(),
        None if port == 22 => host.to_ascii_lowercase(),
        None => format!("[{}]:{port}", host.to_ascii_lowercase()),
    }
}

// ── parsing ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marker {
    None,
    Revoked,
    CertAuthority,
}

/// One known_hosts line that matched the host.
#[derive(Debug, Clone)]
pub struct Entry {
    pub path: PathBuf,
    /// 1-based line number.
    pub line: usize,
    pub marker: Marker,
    pub key: PublicKey,
}

impl Entry {
    pub fn location(&self) -> String {
        format!("{}:{}", self.path.display(), self.line)
    }
}

/// A parsed OpenSSH line, before host matching.
struct Line<'a> {
    marker: Marker,
    hosts: &'a str,
    key_b64: &'a str,
}

/// Split one OpenSSH known_hosts line. `None` for blanks and comments;
/// `Err` for a line that cannot be read, which is skipped with a warning.
fn split_line(raw: &str) -> Option<Result<Line<'_>, String>> {
    let text = raw.trim();
    if text.is_empty() || text.starts_with('#') {
        return None;
    }
    let mut fields = text.split_ascii_whitespace();
    let mut first = fields.next()?;
    let marker = match first {
        "@revoked" => Marker::Revoked,
        "@cert-authority" => Marker::CertAuthority,
        m if m.starts_with('@') => return Some(Err(format!("unknown marker {m}"))),
        _ => Marker::None,
    };
    if marker != Marker::None {
        first = match fields.next() {
            Some(f) => f,
            None => return Some(Err("marker without hosts".into())),
        };
    }
    let (Some(_key_type), Some(key_b64)) = (fields.next(), fields.next()) else {
        return Some(Err("expected `hosts keytype key`".into()));
    };
    Some(Ok(Line {
        marker,
        hosts: first,
        key_b64,
    }))
}

/// HMAC-SHA1 of `name` with `salt`, as in `|1|salt|hash`.
fn hmac_sha1(salt: &[u8], name: &str) -> Vec<u8> {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(salt).expect("HMAC takes any key length");
    mac.update(name.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// `|1|salt|hash` for `name` with a fresh random salt.
pub fn hash_name(name: &str) -> String {
    let mut salt = Vec::with_capacity(20);
    salt.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    salt.extend_from_slice(&uuid::Uuid::new_v4().as_bytes()[..4]);
    format!(
        "|1|{}|{}",
        BASE64.encode(&salt),
        BASE64.encode(&hmac_sha1(&salt, name))
    )
}

/// Glob match with `*` and `?`, as OpenSSH `match_pattern`.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some((p, t));
            p += 1;
        } else if let Some((sp, st)) = star {
            p = sp + 1;
            t = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

/// Whether the hosts field of a line names `name` (already lower case).
/// Hashed fields compare the HMAC; plain fields are comma-separated
/// patterns, where a matching `!pattern` excludes the line.
pub fn hosts_match(field: &str, name: &str) -> bool {
    if let Some(rest) = field.strip_prefix("|1|") {
        let Some((salt, hash)) = rest.split_once('|') else {
            return false;
        };
        let (Ok(salt), Ok(hash)) = (
            BASE64.decode(salt.as_bytes()),
            BASE64.decode(hash.as_bytes()),
        ) else {
            return false;
        };
        return hmac_sha1(&salt, name) == hash;
    }
    let mut found = false;
    for pat in field.split(',') {
        let (negated, pat) = match pat.strip_prefix('!') {
            Some(p) => (true, p),
            None => (false, pat),
        };
        if glob(pat.to_ascii_lowercase().as_bytes(), name.as_bytes()) {
            if negated {
                return false;
            }
            found = true;
        }
    }
    found
}

/// Lines of `files` that name the host. Unreadable lines are skipped with
/// a warning; a missing file is no error.
pub fn matching_entries(files: &[HostsFile], names: &[String], legacy_id: &str) -> Vec<Entry> {
    let mut out = Vec::new();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file.path) else {
            continue;
        };
        for (i, raw) in text.lines().enumerate() {
            let line = i + 1;
            match file.format {
                Format::OpenSsh => {
                    let parsed = match split_line(raw) {
                        None => continue,
                        Some(Ok(l)) => l,
                        Some(Err(e)) => {
                            tracing::warn!(file = %file.path.display(), line, "known_hosts: {e}; line skipped");
                            continue;
                        }
                    };
                    if !names.iter().any(|n| hosts_match(parsed.hosts, n)) {
                        continue;
                    }
                    match russh::keys::parse_public_key_base64(parsed.key_b64) {
                        Ok(key) => out.push(Entry {
                            path: file.path.clone(),
                            line,
                            marker: parsed.marker,
                            key,
                        }),
                        Err(e) => tracing::warn!(
                            file = %file.path.display(), line,
                            "known_hosts: cannot read the key: {e}; line skipped"
                        ),
                    }
                }
                Format::Legacy => {
                    let text = raw.trim();
                    let Some((id, key)) = text.split_once(char::is_whitespace) else {
                        continue;
                    };
                    if id != legacy_id || text.starts_with('#') {
                        continue;
                    }
                    match PublicKey::from_openssh(key.trim()) {
                        Ok(key) => out.push(Entry {
                            path: file.path.clone(),
                            line,
                            marker: Marker::None,
                            key,
                        }),
                        Err(e) => tracing::warn!(
                            file = %file.path.display(), line,
                            "known_hosts: cannot read the key: {e}; line skipped"
                        ),
                    }
                }
            }
        }
    }
    let ca: Vec<String> = out
        .iter()
        .filter(|e| e.marker == Marker::CertAuthority)
        .map(Entry::location)
        .collect();
    if !ca.is_empty() {
        tracing::warn!(
            lines = %ca.join(", "),
            "known_hosts: @cert-authority is not supported; those lines are ignored"
        );
    }
    out
}

// ── verdict ──────────────────────────────────────────────────────────────────

/// What the known_hosts files say about a presented key.
#[derive(Debug, Clone)]
pub enum Verdict {
    /// The key is listed for the host.
    Known(Entry),
    /// The key is marked `@revoked`.
    Revoked(Entry),
    /// The host has a different key of the same type.
    Changed(Entry),
    /// The host is known only with keys of other types.
    OtherTypes(Vec<Entry>),
    /// The host is trusted only through `@cert-authority`, which ssh-mcp
    /// does not support.
    CertAuthority(Entry),
    /// The host is not in any file.
    Unknown,
}

impl Verdict {
    pub fn status(&self) -> &'static str {
        match self {
            Verdict::Known(_) => "known",
            Verdict::Revoked(_) => "revoked",
            Verdict::Changed(_) => "changed",
            Verdict::OtherTypes(_) => "other-types",
            Verdict::CertAuthority(_) => "cert-authority",
            Verdict::Unknown => "unknown",
        }
    }
}

fn same_type(a: &Algorithm, b: &Algorithm) -> bool {
    (matches!(a, Algorithm::Rsa { .. }) && matches!(b, Algorithm::Rsa { .. })) || a == b
}

/// Judge `key` against the matching entries. A revoked key always loses;
/// otherwise a listed key wins over a different key of the same type, as in
/// OpenSSH.
pub fn verdict(entries: &[Entry], key: &PublicKey) -> Verdict {
    let plain = || entries.iter().filter(|e| e.marker == Marker::None);
    if let Some(e) = entries
        .iter()
        .find(|e| e.marker == Marker::Revoked && e.key.key_data() == key.key_data())
    {
        return Verdict::Revoked(e.clone());
    }
    if let Some(e) = plain().find(|e| e.key.key_data() == key.key_data()) {
        return Verdict::Known(e.clone());
    }
    if let Some(e) = plain().find(|e| same_type(&e.key.algorithm(), &key.algorithm())) {
        return Verdict::Changed(e.clone());
    }
    let others: Vec<Entry> = plain().cloned().collect();
    if !others.is_empty() {
        return Verdict::OtherTypes(others);
    }
    if let Some(e) = entries.iter().find(|e| e.marker == Marker::CertAuthority) {
        return Verdict::CertAuthority(e.clone());
    }
    Verdict::Unknown
}

pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// `ssh-ed25519 SHA256:…`.
pub fn describe(key: &PublicKey) -> String {
    format!("{} {}", key.algorithm().as_str(), fingerprint(key))
}

/// Normalize a fingerprint argument: optional `SHA256:` prefix, no padding.
pub fn normalize_fingerprint(fp: &str) -> String {
    let fp = fp.trim();
    let fp = fp.strip_prefix("SHA256:").unwrap_or(fp);
    format!("SHA256:{}", fp.trim_end_matches('='))
}

// ── writing ──────────────────────────────────────────────────────────────────

/// Serializes writes to ssh-mcp's own file within this process.
static WRITE_LOCK: Mutex<()> = Mutex::new(());

#[cfg(unix)]
fn private_options(opts: &mut std::fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
}

#[cfg(not(unix))]
fn private_options(_opts: &mut std::fs::OpenOptions) {}

fn create_parent(path: &Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() && !dir.exists() {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(dir)?;
        }
    }
    Ok(())
}

/// Append `name key` to `path`; the name is hashed when `hash` is set.
/// Returns the line number written.
pub fn append(path: &Path, name: &str, key: &PublicKey, hash: bool) -> Result<usize, String> {
    let _g = WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let err = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
    create_parent(path).map_err(err)?;
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let key_text = key
        .to_openssh()
        .map_err(|e| format!("cannot encode the key: {e}"))?;
    let host = if hash {
        hash_name(name)
    } else {
        name.to_string()
    };
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    private_options(&mut opts);
    let mut f = opts.open(path).map_err(err)?;
    let mut text = String::new();
    if !existing.is_empty() && !existing.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!("{host} {}\n", key_text.trim()));
    f.write_all(text.as_bytes()).map_err(err)?;
    Ok(existing.lines().count() + 1)
}

/// Remove every line of `path` whose hosts field names `name`. Returns the
/// removed lines as `line: text`.
pub fn remove(path: &Path, name: &str) -> Result<Vec<String>, String> {
    let _g = WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let mut kept = String::new();
    let mut removed = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let hit = matches!(split_line(raw), Some(Ok(l)) if hosts_match(l.hosts, name));
        if hit {
            removed.push(format!("{}: {raw}", i + 1));
        } else {
            kept.push_str(raw);
            kept.push('\n');
        }
    }
    if removed.is_empty() {
        return Ok(removed);
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let err = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        private_options(&mut opts);
        let mut f = opts.open(&tmp).map_err(err)?;
        f.write_all(kept.as_bytes()).map_err(err)?;
    }
    std::fs::rename(&tmp, path).map_err(err)?;
    Ok(removed)
}

/// One line of ssh-mcp's own file, for `ssh_host_key list`.
pub fn list_file(path: &Path) -> Vec<serde_json::Value> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let Some(Ok(l)) = split_line(raw) else {
            continue;
        };
        let key = russh::keys::parse_public_key_base64(l.key_b64).ok();
        out.push(serde_json::json!({
            "line": i + 1,
            "hosts": l.hosts,
            "marker": match l.marker {
                Marker::None => None,
                Marker::Revoked => Some("@revoked"),
                Marker::CertAuthority => Some("@cert-authority"),
            },
            "type": key.as_ref().map(|k| k.algorithm().as_str().to_string()),
            "fingerprint": key.as_ref().map(fingerprint),
        }));
    }
    out
}

// ── the check of one connection ──────────────────────────────────────────────

/// What the handler saw during key exchange.
#[derive(Debug, Clone)]
pub struct Seen {
    pub key: PublicKey,
    pub verdict: Verdict,
    /// `accept-new` wrote the key to ssh-mcp's file, at this line.
    pub learned: Option<usize>,
    /// The error `accept-new` met writing the key.
    pub write_error: Option<String>,
    /// The handler let the connection go on.
    pub accepted: bool,
}

/// Everything the client handler needs to judge one server's key.
#[derive(Debug, Clone)]
pub struct HostCheck {
    pub mode: HostKeyMode,
    /// The name looked up in the files (see [`lookup_name`]).
    pub name: String,
    /// `host:port`, the id of the legacy files.
    pub legacy_id: String,
    pub files: Vec<HostsFile>,
    /// ssh-mcp's own file, where `accept-new` writes.
    pub own: PathBuf,
    pub hash: bool,
    /// Record the key and end the connection before authentication
    /// (`ssh_host_key show|verify|accept`).
    pub probe: bool,
    pub seen: Arc<Mutex<Option<Seen>>>,
}

impl HostCheck {
    pub fn new(
        host: &str,
        port: u16,
        ssh: &SshKnownHosts,
        store: &Store,
        mode: HostKeyMode,
    ) -> Self {
        let (mut user, mut global) = (ssh.user_files.clone(), ssh.global_files.clone());
        if user.is_empty() && global.is_empty() {
            (user, global) = SshKnownHosts::builtin();
        }
        let mut files: Vec<HostsFile> = user
            .into_iter()
            .chain(global)
            .chain(std::iter::once(store.own.clone()))
            .map(|path| HostsFile {
                path,
                format: Format::OpenSsh,
            })
            .collect();
        files.extend(store.legacy.iter().map(|path| HostsFile {
            path: path.clone(),
            format: Format::Legacy,
        }));
        Self {
            mode,
            name: lookup_name(host, port, ssh.alias.as_deref()),
            legacy_id: format!("{host}:{port}"),
            files,
            own: store.own.clone(),
            hash: ssh.hash,
            probe: false,
            seen: Arc::new(Mutex::new(None)),
        }
    }

    pub fn entries(&self) -> Vec<Entry> {
        matching_entries(
            &self.files,
            std::slice::from_ref(&self.name),
            &self.legacy_id,
        )
    }

    /// Key types already known for the host, so the server is asked for one
    /// of them first.
    pub fn known_algorithms(&self) -> Vec<Algorithm> {
        let mut out: Vec<Algorithm> = Vec::new();
        for e in self.entries() {
            if e.marker == Marker::None && !out.contains(&e.key.algorithm()) {
                out.push(e.key.algorithm());
            }
        }
        out
    }

    /// Decide on the presented key. Records what it saw in [`Self::seen`].
    pub fn check(&self, key: &PublicKey) -> bool {
        let verdict = verdict(&self.entries(), key);
        let mut seen = Seen {
            key: key.clone(),
            verdict,
            learned: None,
            write_error: None,
            accepted: false,
        };
        let ok = if self.probe {
            false
        } else {
            match self.mode {
                HostKeyMode::AcceptAny => true,
                HostKeyMode::Strict => matches!(seen.verdict, Verdict::Known(_)),
                HostKeyMode::AcceptNew => match seen.verdict {
                    Verdict::Known(_) => true,
                    Verdict::Unknown => match append(&self.own, &self.name, key, self.hash) {
                        Ok(line) => {
                            seen.learned = Some(line);
                            true
                        }
                        Err(e) => {
                            seen.write_error = Some(e);
                            false
                        }
                    },
                    _ => false,
                },
            }
        };
        seen.accepted = ok;
        *self.seen.lock().unwrap_or_else(|p| p.into_inner()) = Some(seen);
        ok
    }

    pub fn seen(&self) -> Option<Seen> {
        self.seen.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// The error for a refused key (ADR 4.2). `server` is the name for
    /// `ssh_host_key`; `None` for one-off hosts, which only a human adds.
    pub fn refusal(&self, seen: &Seen, server: Option<&str>, ssh_hint: &str) -> String {
        let presented = describe(&seen.key);
        let name = &self.name;
        let how = || {
            let mut s = format!(
                "To trust it: (1) the owner runs `{ssh_hint}` in a terminal and compares the \
                 fingerprint; this is the preferred way"
            );
            match server {
                Some(srv) => s.push_str(&format!(
                    "; or (2) after checking the fingerprint, call ssh_host_key with \
                     action=\"accept\", server=\"{srv}\", fingerprint=\"{}\".",
                    fingerprint(&seen.key)
                )),
                None => s.push_str(". One-off connections are always strict."),
            }
            s
        };
        if let Some(e) = &seen.write_error {
            return format!("host key of {name} ({presented}) is new, but cannot be saved: {e}");
        }
        match &seen.verdict {
            Verdict::Known(_) => format!("host key of {name} ({presented}) was not accepted"),
            Verdict::Unknown => format!(
                "host key of {name} is unknown: the server presents {presented}. ssh-mcp does \
                 not connect to unknown hosts. {}",
                how()
            ),
            Verdict::Changed(e) => format!(
                "HOST KEY CHANGED for {name}: the server presents {presented}, but {} lists a \
                 different {} key ({}). This may be a man-in-the-middle attack; the connection \
                 is refused. If the change is expected, the owner removes the old line (for \
                 ~/.ssh/known_hosts: `ssh-keygen -R '{name}'`) and checks the new fingerprint.",
                e.location(),
                e.key.algorithm().as_str(),
                fingerprint(&e.key)
            ),
            Verdict::Revoked(e) => format!(
                "host key of {name} ({presented}) is marked @revoked in {}; the connection is \
                 refused.",
                e.location()
            ),
            Verdict::OtherTypes(list) => format!(
                "{name} is known only with other key types ({}), but the server presents \
                 {presented}. {}",
                list.iter()
                    .map(|e| format!("{} at {}", e.key.algorithm().as_str(), e.location()))
                    .collect::<Vec<_>>()
                    .join(", "),
                how()
            ),
            Verdict::CertAuthority(e) => format!(
                "{name} is trusted only through @cert-authority ({}); ssh-mcp does not support \
                 host certificates. The server presents {presented}. {}",
                e.location(),
                how()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::PrivateKey;

    fn key(seed: u8) -> PublicKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
            .public_key()
            .clone()
    }

    fn line(k: &PublicKey) -> String {
        k.to_openssh().unwrap()
    }

    fn tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ssh-mcp-kh-{tag}-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn openssh(path: &Path) -> Vec<HostsFile> {
        vec![HostsFile {
            path: path.to_path_buf(),
            format: Format::OpenSsh,
        }]
    }

    #[test]
    fn lookup_names() {
        assert_eq!(lookup_name("Example.COM", 22, None), "example.com");
        assert_eq!(lookup_name("10.0.0.1", 2222, None), "[10.0.0.1]:2222");
        assert_eq!(lookup_name("10.0.0.1", 2222, Some("Prod-1")), "prod-1");
    }

    #[test]
    fn patterns_and_negation() {
        assert!(hosts_match("a.example.com,b.example.com", "b.example.com"));
        assert!(hosts_match("*.example.com", "x.example.com"));
        assert!(hosts_match("web?.example.com", "web1.example.com"));
        assert!(!hosts_match("web?.example.com", "web12.example.com"));
        assert!(!hosts_match(
            "*.example.com,!bad.example.com",
            "bad.example.com"
        ));
        assert!(hosts_match(
            "*.example.com,!bad.example.com",
            "ok.example.com"
        ));
        assert!(hosts_match("[10.0.0.1]:2222", "[10.0.0.1]:2222"));
        assert!(!hosts_match("10.0.0.1", "[10.0.0.1]:2222"));
        assert!(hosts_match("[10.0.0.*]:2222", "[10.0.0.9]:2222"));
        assert!(hosts_match("EXAMPLE.com", "example.com"));
    }

    #[test]
    fn hashed_names() {
        let h = hash_name("[example.com]:2222");
        assert!(h.starts_with("|1|"));
        assert!(hosts_match(&h, "[example.com]:2222"));
        assert!(!hosts_match(&h, "example.com"));
        // Written by OpenSSH `ssh-keygen -H` for "[127.0.0.1]:2222".
        let openssh = "|1|aMn3rfCpgKmijUD8Gr0XKg4kI4Q=|7TINg8hzekdUEmWkvF/hHQtC1ew=";
        assert!(hosts_match(openssh, "[127.0.0.1]:2222"));
        assert!(!hosts_match(openssh, "127.0.0.1"));
        // A fixed vector: HMAC-SHA1(salt = 20 zero bytes, "localhost").
        let salt = [0u8; 20];
        let fixed = format!(
            "|1|{}|{}",
            BASE64.encode(&salt),
            BASE64.encode(&hmac_sha1(&salt, "localhost"))
        );
        assert!(hosts_match(&fixed, "localhost"));
        assert!(!hosts_match("|1|bad|data", "localhost"));
    }

    #[test]
    fn verdicts() {
        let dir = tmp("v");
        let f = dir.join("known_hosts");
        let (a, b) = (key(1), key(2));
        // A real public ECDSA key; only its type matters here.
        let ecdsa = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAwBDma3FcI0a90Xetg+F5BvDa8oBQhuaI68y05ukQRyI6wPfB5wscMlKe4hNmApC3FTQlCv8amGQLkA00XEWcQ=";
        std::fs::write(
            &f,
            format!(
                "# comment\n\n\
                 garbage line\n\
                 good.example.com\t{}\n\
                 changed.example.com {}\n\
                 @revoked * {}\n\
                 @cert-authority *.ca.example.com {}\n\
                 other.example.com {ecdsa}\n",
                line(&a),
                line(&b),
                line(&key(9)),
                line(&b),
            ),
        )
        .unwrap();
        let files = openssh(&f);
        let v =
            |name: &str, k: &PublicKey| verdict(&matching_entries(&files, &[name.into()], ""), k);
        assert!(matches!(v("good.example.com", &a), Verdict::Known(e) if e.line == 4));
        assert!(matches!(v("changed.example.com", &a), Verdict::Changed(e) if e.line == 5));
        assert!(matches!(v("any.example.com", &key(9)), Verdict::Revoked(_)));
        assert!(matches!(
            v("x.ca.example.com", &a),
            Verdict::CertAuthority(_)
        ));
        assert!(matches!(v("nowhere", &a), Verdict::Unknown));
        assert!(matches!(v("other.example.com", &a), Verdict::OtherTypes(l) if l.len() == 1));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn legacy_format_is_read() {
        let dir = tmp("l");
        let f = dir.join("known_hosts");
        let (a, b) = (key(1), key(2));
        std::fs::write(&f, format!("10.0.0.1:22 {}\n", line(&a))).unwrap();
        let files = vec![HostsFile {
            path: f.clone(),
            format: Format::Legacy,
        }];
        let e = matching_entries(&files, &["10.0.0.1".into()], "10.0.0.1:22");
        assert!(matches!(verdict(&e, &a), Verdict::Known(_)));
        assert!(matches!(verdict(&e, &b), Verdict::Changed(_)));
        let e = matching_entries(&files, &["10.0.0.1".into()], "10.0.0.1:2222");
        assert!(matches!(verdict(&e, &a), Verdict::Unknown));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn append_hash_and_remove() {
        let dir = tmp("w");
        let f = dir.join("sub").join("known_hosts");
        let a = key(1);
        assert_eq!(append(&f, "[h]:2222", &a, true).unwrap(), 1);
        assert_eq!(append(&f, "other", &a, false).unwrap(), 2);
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(text.starts_with("|1|"), "{text}");
        assert!(!text.contains("[h]"), "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let e = matching_entries(&openssh(&f), &["[h]:2222".into()], "");
        assert!(matches!(verdict(&e, &a), Verdict::Known(_)));
        let removed = remove(&f, "[h]:2222").unwrap();
        assert_eq!(removed.len(), 1);
        let text = std::fs::read_to_string(&f).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.starts_with("other "));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn fingerprints_normalize() {
        assert_eq!(normalize_fingerprint("SHA256:abc="), "SHA256:abc");
        assert_eq!(normalize_fingerprint(" abc "), "SHA256:abc");
        let fp = fingerprint(&key(1));
        assert!(fp.starts_with("SHA256:"));
        assert_eq!(normalize_fingerprint(&fp), fp);
    }
}
