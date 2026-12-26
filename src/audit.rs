//! Audit log (ADR 0001, section 2.6).
//!
//! One JSONL file per machine. Every call to a server writes two lines with a
//! common `id`: `decision` before the command runs and `result` after it. The
//! file is created with mode 0600. Each line is one `write` with `O_APPEND`
//! and stays under 4 KB: long fields are cut.
//!
//! A failed write never stops the call. ssh-mcp warns on stderr once per path
//! and `ssh_list_servers` shows the last error.
//!
//! Secrets are masked by field name and, heuristically, inside the command
//! and string arguments. Stdout and stderr are never logged.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde_json::{Map, Value};

/// Longest line written, newline included.
const MAX_LINE: usize = 4000;
const MASK: &str = "***";

/// `~/.local/state/ssh-mcp/audit.jsonl`.
pub fn default_path() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local")
        .join("state")
        .join("ssh-mcp")
        .join("audit.jsonl")
}

/// The writer. Shared by all server instances of the owner.
#[derive(Default)]
pub struct AuditLog {
    warned: Mutex<HashSet<PathBuf>>,
    last_error: Mutex<Option<String>>,
}

impl AuditLog {
    /// Append one record. Errors are reported, never returned.
    pub fn write(&self, path: &Path, record: &Map<String, Value>) {
        let line = encode(record);
        match append(path, line.as_bytes()) {
            Ok(()) => {
                *self.last_error.lock().unwrap_or_else(|p| p.into_inner()) = None;
            }
            Err(e) => {
                let msg = format!("{}: {e}", path.display());
                let first = self
                    .warned
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(path.to_path_buf());
                if first {
                    tracing::warn!(error = %msg, "audit log write failed; calls continue");
                }
                *self.last_error.lock().unwrap_or_else(|p| p.into_inner()) = Some(msg);
            }
        }
    }

    /// The error of the last failed write, if the latest write failed.
    pub fn last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

/// Create `dir` with mode 0700 when it does not exist.
pub(crate) fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    if dir.as_os_str().is_empty() || dir.exists() {
        return Ok(());
    }
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
}

fn append(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        create_private_dir(dir)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = f.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    let n = f.write(bytes)?;
    if n != bytes.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            format!("short write: {n} of {} bytes", bytes.len()),
        ));
    }
    Ok(())
}

/// One JSON line under [`MAX_LINE`] bytes. Long strings are cut first; if
/// the line is still too long, `args` is replaced by a marker.
pub fn encode(record: &Map<String, Value>) -> String {
    let mut r = record.clone();
    for limit in [1000, 300, 100] {
        cut_strings(&mut r, limit);
        let line = to_line(&r);
        if line.len() <= MAX_LINE {
            return line;
        }
    }
    r.insert("args".into(), Value::String("(cut)".into()));
    to_line(&r)
}

fn to_line(r: &Map<String, Value>) -> String {
    let mut s = serde_json::to_string(r).unwrap_or_else(|_| "{}".into());
    s.push('\n');
    s
}

fn cut_strings(r: &mut Map<String, Value>, limit: usize) {
    fn cut(v: &mut Value, limit: usize) {
        match v {
            Value::String(s) if s.chars().count() > limit => {
                let mut t: String = s.chars().take(limit).collect();
                t.push_str("…(cut)");
                *s = t;
            }
            Value::Array(a) => a.iter_mut().for_each(|v| cut(v, limit)),
            Value::Object(o) => o.values_mut().for_each(|v| cut(v, limit)),
            _ => {}
        }
    }
    r.values_mut().for_each(|v| cut(v, limit));
}

// ── masking ──────────────────────────────────────────────────────────────────

/// Field names whose values are never logged. Compared in lower case with
/// `_` and `-` removed.
const SECRET_FIELDS: [&str; 9] = [
    "password",
    "passphrase",
    "sudopassword",
    "token",
    "secret",
    "apikey",
    "privatekey",
    "authorization",
    "vaulttoken",
];

fn is_secret_field(name: &str) -> bool {
    let n: String = name
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .collect::<String>()
        .to_ascii_lowercase();
    SECRET_FIELDS.contains(&n.as_str())
}

/// Mask secrets in tool arguments: by field name, then inside every string.
pub fn mask_args(v: &Value) -> Value {
    match v {
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| {
                    let v = if is_secret_field(k) && !v.is_null() {
                        Value::String(MASK.into())
                    } else {
                        mask_args(v)
                    };
                    (k.clone(), v)
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(mask_args).collect()),
        Value::String(s) => Value::String(mask_text(s)),
        other => other.clone(),
    }
}

fn value_rules() -> &'static [(Regex, &'static str)] {
    static RULES: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    RULES.get_or_init(|| {
        // A value: quoted, or up to the next blank.
        const V: &str = r#"('[^']*'|"[^"]*"|[^\s'"]+)"#;
        [
            (r"(^|\s)(-p)[^\s'\x22]\S*".to_string(), "${1}${2}***"),
            (format!(r"(--password[= ]){V}"), "${1}***"),
            (
                format!(
                    r"(?i)\b(PGPASSWORD|MYSQL_PWD|VAULT_TOKEN|REDISCLI_AUTH|[A-Za-z0-9_]*_(TOKEN|SECRET|PASSWORD))={V}"
                ),
                "${1}=***",
            ),
            (
                r#"(?i)(authorization:\s*bearer\s+)[^\s'"]+"#.to_string(),
                "${1}***",
            ),
            (format!(r"(\bredis-cli\b[^|;&\n]*?\s-a\s+){V}"), "${1}***"),
            (
                r"([A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:)[^@\s/]+@".to_string(),
                "${1}***@",
            ),
        ]
        .into_iter()
        .map(|(re, rep)| (Regex::new(&re).expect("static mask regex"), rep))
        .collect()
    })
}

/// Mask secrets inside a command or string argument. A heuristic: a secret
/// in an unusual form passes.
pub fn mask_text(s: &str) -> String {
    let mut out = s.to_string();
    for (re, rep) in value_rules() {
        out = re.replace_all(&out, *rep).into_owned();
    }
    out
}

// ── time ─────────────────────────────────────────────────────────────────────

/// UTC time as `2026-12-11T10:15:02.331Z`.
pub fn now() -> String {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_ts(d.as_secs() as i64, d.subsec_millis())
}

fn format_ts(secs: i64, ms: u32) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn masks_by_field_name() {
        let v = mask_args(&json!({
            "password": "hunter2", "sudo_password": "x", "privateKey": "k",
            "nested": {"apiKey": "k", "Token": "t"}, "privateKeyPath": "/k", "cwd": "/root"
        }));
        assert_eq!(v["password"], "***");
        assert_eq!(v["sudo_password"], "***");
        assert_eq!(v["privateKey"], "***");
        assert_eq!(v["nested"]["apiKey"], "***");
        assert_eq!(v["nested"]["Token"], "***");
        assert_eq!(v["privateKeyPath"], "/k");
        assert_eq!(v["cwd"], "/root");
    }

    #[test]
    fn masks_inside_commands() {
        for (cmd, want) in [
            ("mysql -uroot -phunter2 db", "mysql -uroot -p*** db"),
            ("app --password=hunter2 x", "app --password=*** x"),
            ("app --password hunter2", "app --password ***"),
            ("PGPASSWORD=hunter2 psql", "PGPASSWORD=*** psql"),
            ("MYSQL_PWD='a b' mysql", "MYSQL_PWD=*** mysql"),
            (
                "VAULT_TOKEN=s.abc vault status",
                "VAULT_TOKEN=*** vault status",
            ),
            ("GITHUB_TOKEN=ghp_x gh", "GITHUB_TOKEN=*** gh"),
            ("DB_PASSWORD=x ./run", "DB_PASSWORD=*** ./run"),
            ("APP_SECRET=x ./run", "APP_SECRET=*** ./run"),
            (
                "curl -H 'Authorization: Bearer abc.def' https://x",
                "curl -H 'Authorization: Bearer ***' https://x",
            ),
            (
                "redis-cli -h db -a hunter2 ping",
                "redis-cli -h db -a *** ping",
            ),
            (
                "psql postgres://app:hunter2@db/x",
                "psql postgres://app:***@db/x",
            ),
        ] {
            let got = mask_text(cmd);
            assert_eq!(got, want, "{cmd}");
            assert!(!got.contains("hunter2"));
        }
        // Ordinary commands stay as they are.
        for cmd in ["mkdir -p /srv/x", "ps -ef", "kubectl get pods -n app"] {
            assert_eq!(mask_text(cmd), cmd);
        }
    }

    #[test]
    fn lines_stay_short() {
        let mut r = Map::new();
        r.insert("command".into(), json!("x".repeat(50_000)));
        r.insert("args".into(), json!({"a": "y".repeat(50_000)}));
        let line = encode(&r);
        assert!(line.len() <= MAX_LINE, "{}", line.len());
        assert!(line.ends_with('\n'));
        assert!(serde_json::from_str::<Value>(line.trim()).is_ok());
    }

    #[test]
    fn timestamps() {
        assert_eq!(format_ts(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_ts(1_796_984_102, 331), "2026-12-11T10:15:02.331Z");
        assert_eq!(format_ts(951_782_400, 5), "2000-02-29T00:00:00.005Z");
    }

    #[cfg(unix)]
    #[test]
    fn file_is_created_0600_with_its_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "ssh-mcp-test-audit-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let path = dir.join("sub").join("audit.jsonl");
        let log = AuditLog::default();
        let mut r = Map::new();
        r.insert("id".into(), json!("A"));
        log.write(&path, &r);
        log.write(&path, &r);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(log.last_error().is_none());
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_write_is_reported_not_raised() {
        let log = AuditLog::default();
        let mut r = Map::new();
        r.insert("id".into(), json!("A"));
        log.write(Path::new("/dev/null/x/audit.jsonl"), &r);
        assert!(log.last_error().is_some());
    }
}
