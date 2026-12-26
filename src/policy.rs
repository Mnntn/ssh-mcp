//! Per-server policy (ADR 0001, section 2).
//!
//! Every tool call is planned first: a pure function of the tool's arguments
//! gives its class and the exact command ssh-mcp will send ([`Plan`]). The
//! policy then decides on that plan with the server's settings
//! ([`Settings`]). The same plan drives the tool, so the command that was
//! checked is the command that runs.
//!
//! The policy guards against agent mistakes, not against a hostile agent:
//! the built-in readonly denylist is a guard rail and is easy to evade
//! (base64, variables, scripts on the server).

use regex::Regex;
use std::sync::OnceLock;

use crate::inventory::{Confirm, Mode};

// ── plan ─────────────────────────────────────────────────────────────────────

/// Class of a tool call (ADR 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Read: changes nothing; ssh-mcp builds the command.
    R,
    /// Write: changes the server; ssh-mcp builds the command from arguments.
    W,
    /// Command: the agent's text runs as is.
    C,
    /// Local: works on the owner's machine only.
    L,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::R => "R",
            Class::W => "W",
            Class::C => "C",
            Class::L => "L",
        }
    }
}

/// What a tool call will do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub class: Class,
    /// The `action` argument, for tools that have one.
    pub action: Option<String>,
    /// The final command line sent to the server. For R tools that run
    /// several commands, a short description of the call.
    pub command: String,
    /// The script that runs when `command` only names what it does.
    /// `deny_patterns` apply to both.
    pub script: Option<String>,
    /// An L call that changes the owner's trust state: `ssh_host_key
    /// accept|remove` (ADR 2.3, 4.5).
    pub local_write: bool,
    /// `deny_patterns` apply even to an R call: the command carries the
    /// agent's text, such as the SQL of `db_query` (issue #25).
    pub deny_read: bool,
}

impl Plan {
    pub fn new(class: Class, action: Option<&str>, command: impl Into<String>) -> Self {
        Self {
            class,
            action: action.map(str::to_string),
            command: command.into(),
            script: None,
            local_write: false,
            deny_read: false,
        }
    }

    pub fn script(mut self, script: String) -> Self {
        self.script = Some(script);
        self
    }

    /// Check `deny_patterns` for this plan in every class.
    pub fn deny_read(mut self) -> Self {
        self.deny_read = true;
        self
    }

    /// An L call that writes ssh-mcp's known_hosts.
    pub fn local_write(action: &str, command: impl Into<String>) -> Self {
        Self {
            local_write: true,
            ..Self::new(Class::L, Some(action), command)
        }
    }
}

// ── settings and decision ────────────────────────────────────────────────────

/// Policy settings of the server a call goes to.
#[derive(Debug, Clone)]
pub struct Settings {
    pub server: String,
    pub mode: Mode,
    pub confirm: Confirm,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

/// What the policy decided before any confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow(String),
    Deny(String),
    /// Run only after a human confirms (ADR 3.2).
    Ask(String),
}

/// Characters sequences that never pass `allow_patterns` (ADR 2.4): command
/// and process substitution.
const SUBSTITUTIONS: [&str; 4] = ["$(", "`", "<(", ">("];

/// Decide on one planned call (ADR 2.2).
pub fn decide(s: &Settings, plan: &Plan) -> Decision {
    if plan.local_write {
        // ADR 2.3: refused in readonly, asked in restricted, asked in
        // unrestricted unless confirm=never. Patterns do not apply.
        return match (s.mode, s.confirm) {
            (Mode::Readonly, _) => {
                Decision::Deny("изменение known_hosts запрещено в readonly".into())
            }
            (Mode::Unrestricted, Confirm::Never) => Decision::Allow("confirm=never".into()),
            (Mode::Unrestricted, Confirm::Writes) => {
                Decision::Ask("изменение known_hosts, confirm=writes".into())
            }
            (Mode::Restricted, _) => {
                Decision::Ask("изменение known_hosts в restricted подтверждается всегда".into())
            }
        };
    }
    let read = matches!(plan.class, Class::R | Class::L);
    if read && !plan.deny_read {
        return Decision::Allow("чтение".into());
    }

    // A broken pattern refuses the call. The inventory already rejects such a
    // server; this is the second line.
    let deny = match compile(&s.deny, "deny_patterns") {
        Ok(d) => d,
        Err(e) => return Decision::Deny(e),
    };
    if read {
        return match deny.iter().find(|re| re.is_match(&plan.command)) {
            Some(p) => Decision::Deny(format!("команда совпала с deny_patterns {:?}", p.as_str())),
            None => Decision::Allow("чтение".into()),
        };
    }
    let allow = match compile(&s.allow, "allow_patterns") {
        Ok(a) => a,
        Err(e) => return Decision::Deny(e),
    };
    // Deny is stronger than allow, in every mode.
    let denied = |re: &&Regex| {
        re.is_match(&plan.command) || plan.script.as_ref().is_some_and(|s| re.is_match(s))
    };
    if let Some(p) = deny.iter().find(denied) {
        return Decision::Deny(format!("команда совпала с deny_patterns {:?}", p.as_str()));
    }

    match s.mode {
        Mode::Readonly => {
            if plan.class == Class::W {
                return Decision::Deny("изменяющее действие запрещено в readonly".into());
            }
            if let Some(why) = readonly_violation(&plan.command) {
                return Decision::Deny(format!(
                    "команда совпала со встроенным запретом readonly: {why}"
                ));
            }
            confirm_or_allow(s, &allow, plan)
        }
        // A tunnel is not a command, so allow_patterns cannot open one (#22).
        Mode::Restricted if plan.command.starts_with("tunnel ") && plan.class == Class::W => {
            Decision::Deny("туннели запрещены в restricted".into())
        }
        Mode::Restricted => match allow_check(&allow, &plan.command) {
            Ok(()) => Decision::Allow("совпадение с allow_patterns".into()),
            Err(e) => Decision::Deny(e),
        },
        Mode::Unrestricted => confirm_or_allow(s, &allow, plan),
    }
}

/// `confirm = "writes"`: a W or C call outside `allow_patterns` goes to the
/// human. Otherwise it runs.
fn confirm_or_allow(s: &Settings, allow: &[Regex], plan: &Plan) -> Decision {
    if s.confirm == Confirm::Never {
        return Decision::Allow("confirm=never".into());
    }
    match allow_check(allow, &plan.command) {
        Ok(()) => Decision::Allow("совпадение с allow_patterns".into()),
        Err(e) => Decision::Ask(format!("{e}, confirm=writes")),
    }
}

fn compile(patterns: &[String], field: &str) -> Result<Vec<Regex>, String> {
    patterns
        .iter()
        .map(|p| Regex::new(p).map_err(|e| format!("{field}: неверный regex {p:?}: {e}")))
        .collect()
}

/// Every segment of `command` must match one allow pattern (ADR 2.4).
pub fn allow_check(allow: &[Regex], command: &str) -> Result<(), String> {
    if allow.is_empty() {
        return Err("allow_patterns пуст".into());
    }
    if let Some(s) = SUBSTITUTIONS.iter().find(|s| command.contains(**s)) {
        return Err(format!(
            "подстановка {s:?} в команде не проходит allow_patterns никогда"
        ));
    }
    let segments = split_segments(command);
    if segments.is_empty() {
        return Err("пустая команда".into());
    }
    for seg in &segments {
        if let Some(r) = bad_redirect(seg) {
            return Err(format!(
                "перенаправление {r:?} в сегменте {seg:?}: разрешены только /dev/null и 2>&1"
            ));
        }
        if !allow.iter().any(|re| re.is_match(seg)) {
            return Err(format!("сегмент {seg:?} не подходит под allow_patterns"));
        }
    }
    Ok(())
}

// ── shell scanning ───────────────────────────────────────────────────────────

/// Split a command into segments at `;`, `&&`, `||`, `|`, `&` and newlines
/// outside quotes. Redirections such as `2>&1` and `&>` are not split.
/// Segments are trimmed; empty ones are dropped.
pub fn split_segments(command: &str) -> Vec<String> {
    let chars: Vec<char> = command.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut single, mut double) = (false, false);
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if single {
            cur.push(c);
            if c == '\'' {
                single = false;
            }
        } else if c == '\\' {
            cur.push(c);
            if let Some(n) = next {
                cur.push(n);
                i += 1;
            }
        } else if double {
            cur.push(c);
            if c == '"' {
                double = false;
            }
        } else {
            match c {
                '\'' => {
                    single = true;
                    cur.push(c);
                }
                '"' => {
                    double = true;
                    cur.push(c);
                }
                ';' | '\n' => push_segment(&mut out, &mut cur),
                '|' => {
                    push_segment(&mut out, &mut cur);
                    // `||` and `|&` are one separator.
                    if matches!(next, Some('|') | Some('&')) {
                        i += 1;
                    }
                }
                '&' => {
                    let prev = i.checked_sub(1).map(|p| chars[p]);
                    if matches!(prev, Some('>') | Some('<')) || next == Some('>') {
                        // `2>&1`, `<&3`, `&>file`: a redirection, not a separator.
                        cur.push(c);
                    } else {
                        push_segment(&mut out, &mut cur);
                        if next == Some('&') {
                            i += 1;
                        }
                    }
                }
                _ => cur.push(c),
            }
        }
        i += 1;
    }
    push_segment(&mut out, &mut cur);
    out
}

fn push_segment(out: &mut Vec<String>, cur: &mut String) {
    let s = cur.trim();
    if !s.is_empty() {
        out.push(s.to_string());
    }
    cur.clear();
}

/// Output redirections of one segment, outside quotes: the operator with its
/// target, e.g. `2>&1`, `>/tmp/x`, `&>/dev/null`.
pub fn redirections(segment: &str) -> Vec<String> {
    let chars: Vec<char> = segment.chars().collect();
    let mut out = Vec::new();
    let (mut single, mut double) = (false, false);
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if single {
            single = c != '\'';
        } else if c == '\\' {
            i += 1;
        } else if double {
            double = c != '"';
        } else if c == '\'' {
            single = true;
        } else if c == '"' {
            double = true;
        } else if c == '>' {
            // Operator start: fd digits or `&` right before `>`.
            let mut start = i;
            while start > 0 && (chars[start - 1].is_ascii_digit() || chars[start - 1] == '&') {
                start -= 1;
            }
            let mut j = i + 1;
            if matches!(chars.get(j), Some('>') | Some('|')) {
                j += 1;
            }
            if chars.get(j) == Some(&'&') {
                j += 1;
            }
            while chars.get(j).is_some_and(|c| *c == ' ' || *c == '\t') {
                j += 1;
            }
            while let Some(&t) = chars.get(j) {
                if t.is_whitespace() || matches!(t, ';' | '|' | '&' | '<' | '>') {
                    break;
                }
                j += 1;
            }
            out.push(
                chars[start..j]
                    .iter()
                    .collect::<String>()
                    .split_whitespace()
                    .collect::<String>(),
            );
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

/// The first redirection not allowed by `allow_patterns` rules: only
/// `/dev/null` and `2>&1` (ADR 2.4).
fn bad_redirect(segment: &str) -> Option<String> {
    redirections(segment).into_iter().find(|r| {
        let target = r.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
        let target = target.trim_start_matches('>').trim_start_matches('|');
        !(r == "2>&1" || target == "/dev/null")
    })
}

/// Readonly allows redirection only to `/dev/null`, the standard streams,
/// another descriptor, or under `/tmp/` (as `policy.js`).
fn readonly_redirect(command: &str) -> Option<String> {
    split_segments(command)
        .iter()
        .flat_map(|s| redirections(s))
        .find(|r| {
            let target = r.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
            let target = target.trim_start_matches('>').trim_start_matches('|');
            let fd = target.starts_with('&');
            !(fd || matches!(target, "/dev/null" | "/dev/stdout" | "/dev/stderr")
                || target.starts_with("/tmp/"))
        })
}

// ── built-in readonly denylist (ADR 2.4) ─────────────────────────────────────

/// `policy.js` list plus the commands of our stack. The `regex` crate has no
/// lookahead, so the redirect rule of `policy.js` is [`readonly_redirect`].
fn denylist() -> &'static [(&'static str, Regex)] {
    static LIST: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    LIST.get_or_init(|| {
        // Command word at the start of the line or after a separator. A
        // leading `\` (alias bypass) and a path (`/bin/rm`) are allowed.
        const B: &str = r"(^|[\s;&|(])\\?(\S*/)?";
        const E: &str = r"(\s|$)";
        // Within one segment.
        const S: &str = r"[^;&|\n]*";
        let words = [
            "rm", "rmdir", "mv", "dd", "chmod", "chown", "truncate", "tee", "sudo", "su",
            "kill", "pkill", "killall", "shutdown", "reboot", "halt", "poweroff",
            // Creating files and directories (the readonly check of #18).
            "touch", "mkdir", "cp", "ln", "install",
            // Our stack.
            "ctr", "k3s-killall.sh", "k3s-uninstall.sh", "iptables", "nft", "ufw", "eval", "xargs",
        ];
        let mut list: Vec<(&'static str, String)> = words
            .iter()
            .map(|w| (*w, format!("{B}{}{E}", regex::escape(w))))
            .collect();
        list.extend([
            ("mkfs", format!(r"{B}mkfs(\.|\s|$)")),
            ("sed -i", format!(r"{B}sed\s{S}(-i|--in-place)")),
            ("crontab", format!(r"{B}crontab(\s+-u\s+\S+)?\s+(-[^l\s]|[^-\s])")),
            ("systemctl", format!(r"{B}systemctl\s{S}\b(restart|stop|reload|start|enable|disable|mask|kill|isolate)\b")),
            ("service", format!(r"{B}service\s+\S+\s+(restart|stop|reload|start)")),
            ("docker", format!(r"{B}docker\s+(rm|rmi|stop|restart|kill|prune|system|exec|run)\b")),
            ("apt", format!(r"{B}apt(-get)?\s+(install|remove|purge|upgrade|update|autoremove|dist-upgrade|full-upgrade)")),
            ("yum", format!(r"{B}yum\s+(install|remove|update|upgrade)")),
            ("dnf", format!(r"{B}dnf\s+(install|remove|update|upgrade)")),
            ("pip", format!(r"{B}pip3?\s+(install|uninstall)")),
            ("npm", format!(r"{B}npm\s+(install|uninstall|publish)")),
            ("git", format!(r"{B}git\s+(reset\s+--hard|push\s{S}--force|clean\s+-fd?)")),
            ("| sh", r"\|\s*\\?(\S*/)?(ba|z|da)?sh(\s|$)".to_string()),
            ("curl | sh", r"(curl|wget)\s+[^|]*\|\s*\\?(\S*/)?(ba)?sh".to_string()),
            // awk runs commands with system() and `| "cmd"`, writes files
            // with `> "file"`.
            ("awk", format!(r#"{B}[gm]?awk\s.*(\bsystem\s*\(|[|>]\s*")"#)),
            ("kubectl", format!(r"{B}kubectl\s({S}\s)?(delete|apply|create|replace|patch|edit|scale|drain|cordon|uncordon|taint|label|annotate|set|exec|cp|run)(\s|$)")),
            ("kubectl rollout", format!(r"{B}kubectl\s({S}\s)?rollout\s+(restart|undo)")),
            ("helm", format!(r"{B}helm\s({S}\s)?(install|upgrade|uninstall|rollback)(\s|$)")),
            ("SQL", r"(?i)\b(psql|clickhouse-client)\b.*\b(drop|truncate|delete|update|insert|alter|create|grant|revoke)\b".to_string()),
            ("SQL", r"(?i)\b(drop|truncate|delete|update|insert|alter|create|grant|revoke)\b.*\|\s*(psql|clickhouse-client)\b".to_string()),
            ("redis-cli", r"(?i)\bredis-cli\b.*\b(flushall|flushdb|del|set|config\s+set|shutdown)\b".to_string()),
            ("vault", format!(r"{B}vault\s+(write|delete|kv\s+(put|delete|destroy)|secrets|operator|auth)\b")),
            ("crictl", format!(r"{B}crictl\s+(rm|rmi|stop)\b")),
            ("sh -c", format!(r"{B}(ba|z|da)?sh\s+(-\w+\s+)*-\w*c\b")),
            ("find -exec", format!(r"{B}find\s{S}\s-(exec|execdir|ok|okdir|delete)\b")),
            ("python -c", format!(r"{B}python[0-9.]*\s+(-\w+\s+)*-\w*c\b")),
            ("perl -e", format!(r"{B}perl\s+(-\w+\s+)*-\w*[eE]\b")),
            ("$(…)", regex::escape("$(")),
            ("`…`", "`".to_string()),
            ("<(…) >(…)", r"[<>]\(".to_string()),
        ]);
        list.into_iter()
            .map(|(name, re)| (name, Regex::new(&re).expect("built-in denylist regex")))
            .collect()
    })
}

/// The first built-in readonly rule `command` breaks.
pub fn readonly_violation(command: &str) -> Option<String> {
    if let Some((name, _)) = denylist().iter().find(|(_, re)| re.is_match(command)) {
        return Some((*name).to_string());
    }
    readonly_redirect(command).map(|r| format!("перенаправление {r:?}"))
}

// ── confirmation text (ADR 3.2) ──────────────────────────────────────────────

/// The message of a confirmation request.
pub fn confirm_message(s: &Settings, tool: &str, plan: &Plan, reason: &str, id: &str) -> String {
    format!(
        "[ssh-mcp] {} ({}, confirm={})\n{tool}: {}\nПричина: {reason}\nЗапрос {id}",
        s.server,
        s.mode.as_str(),
        s.confirm.as_str(),
        plan.command
    )
}

// ── parameter checks (ADR 2.4) ───────────────────────────────────────────────

fn checked(value: &str, re: &str, what: &str) -> Result<(), String> {
    if Regex::new(re).expect("static regex").is_match(value) {
        Ok(())
    } else {
        Err(format!("{what} {value:?}: допустимо {re}"))
    }
}

/// `vps_logs` `unit`.
pub fn check_unit(unit: &str) -> Result<(), String> {
    checked(unit, r"^[A-Za-z0-9@._:-]+$", "unit")
}

/// `vps_process` `signal`.
pub fn check_signal(signal: &str) -> Result<(), String> {
    const OK: [&str; 6] = ["TERM", "KILL", "HUP", "INT", "USR1", "USR2"];
    if OK.contains(&signal) {
        Ok(())
    } else {
        Err(format!("signal {signal:?}: допустимо {}", OK.join(", ")))
    }
}

/// `vps_file_ops` `permissions`.
pub fn check_permissions(p: &str) -> Result<(), String> {
    checked(p, r"^([0-7]{3,4}|[ugoa]*[-+=][rwxXst]+)$", "permissions")
}

/// `vps_health_check` `domains[]`.
pub fn check_domain(d: &str) -> Result<(), String> {
    checked(d, r"^[A-Za-z0-9.-]+$", "domain")
}

/// `vps_cron` `user`.
pub fn check_cron_user(u: &str) -> Result<(), String> {
    checked(u, r"^[a-z_][a-z0-9_-]*$", "user")
}

/// Wrap a string in single quotes, escaping embedded single quotes.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

// ── tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(mode: Mode, confirm: Confirm, allow: &[&str], deny: &[&str]) -> Settings {
        Settings {
            server: "prod-1".into(),
            mode,
            confirm,
            allow: allow.iter().map(|s| s.to_string()).collect(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn c(cmd: &str) -> Plan {
        Plan::new(Class::C, None, cmd)
    }
    fn w(cmd: &str) -> Plan {
        Plan::new(Class::W, Some("restart"), cmd)
    }
    fn r(cmd: &str) -> Plan {
        Plan::new(Class::R, None, cmd)
    }

    fn is_allow(d: &Decision) -> bool {
        matches!(d, Decision::Allow(_))
    }
    fn is_deny(d: &Decision) -> bool {
        matches!(d, Decision::Deny(_))
    }
    fn is_ask(d: &Decision) -> bool {
        matches!(d, Decision::Ask(_))
    }

    #[test]
    fn deny_read_applies_deny_patterns_to_reads() {
        let ro = settings(Mode::Readonly, Confirm::Never, &[], &[r"(?i)\bsecret\b"]);
        let q = || r("psql <<'EOF'\nSELECT * FROM secret\nEOF");
        // A plain R call does not look at deny_patterns (ADR 2.2).
        assert!(is_allow(&decide(&ro, &q())));
        assert!(is_deny(&decide(&ro, &q().deny_read())));
        assert!(is_allow(&decide(&ro, &r("SELECT 1").deny_read())));
        // Restricted: still an R call, allow_patterns are not needed.
        let rs = settings(Mode::Restricted, Confirm::Never, &[], &[r"secret"]);
        assert!(is_allow(&decide(&rs, &r("SELECT 1").deny_read())));
        assert!(is_deny(&decide(&rs, &q().deny_read())));
    }

    #[test]
    fn host_key_writes_follow_mode_and_confirm() {
        let accept = Plan::local_write("accept", "ssh_host_key accept SHA256:x");
        let ro = settings(Mode::Readonly, Confirm::Never, &[], &[]);
        assert!(is_deny(&decide(&ro, &accept)));
        assert!(is_allow(&decide(
            &ro,
            &Plan::new(Class::L, Some("show"), "x")
        )));
        let un = settings(Mode::Unrestricted, Confirm::Never, &[], &[".*"]);
        assert!(
            is_allow(&decide(&un, &accept)),
            "deny_patterns do not apply"
        );
        let uw = settings(Mode::Unrestricted, Confirm::Writes, &[".*"], &[]);
        assert!(is_ask(&decide(&uw, &accept)));
        let rs = settings(Mode::Restricted, Confirm::Never, &[".*"], &[]);
        assert!(is_ask(&decide(&rs, &accept)));
    }

    // ── unrestricted ──

    #[test]
    fn unrestricted_allows_everything_without_confirm() {
        let s = settings(Mode::Unrestricted, Confirm::Never, &[], &[]);
        assert!(is_allow(&decide(&s, &c("rm -rf /tmp/x"))));
        assert!(is_allow(&decide(&s, &w("systemctl restart 'k3s'"))));
        assert!(is_allow(&decide(&s, &r("df -h"))));
    }

    #[test]
    fn unrestricted_deny_patterns_refuse_without_asking() {
        let s = settings(
            Mode::Unrestricted,
            Confirm::Writes,
            &["^psql( |$)"],
            &[r"(?i)\bdrop\s+(table|database|schema)\b"],
        );
        let d = decide(&s, &c("psql -c 'DROP TABLE users'"));
        assert!(is_deny(&d), "{d:?}");
    }

    #[test]
    fn unrestricted_confirm_writes_asks_outside_allow() {
        let s = settings(
            Mode::Unrestricted,
            Confirm::Writes,
            &[r"^kubectl (get|describe|logs)( |$)", r"^(uptime|df)( |$)"],
            &[],
        );
        assert!(is_allow(&decide(&s, &c("kubectl get pods -A"))));
        assert!(is_allow(&decide(&s, &c("uptime && df -h"))));
        assert!(is_ask(&decide(
            &s,
            &c("kubectl rollout restart deploy/api")
        )));
        assert!(is_ask(&decide(&s, &w("systemctl restart 'k3s'"))));
        // One segment outside allow is enough to ask.
        assert!(is_ask(&decide(&s, &c("uptime; rm -rf /tmp/x"))));
        // Reads never ask.
        assert!(is_allow(&decide(&s, &r("journalctl -u x"))));
    }

    // ── readonly ──

    #[test]
    fn readonly_refuses_every_write() {
        let s = settings(Mode::Readonly, Confirm::Never, &["^systemctl"], &[]);
        let d = decide(&s, &w("systemctl restart 'k3s'"));
        assert!(is_deny(&d), "{d:?}");
        assert!(is_allow(&decide(&s, &r("cat /etc/hosts"))));
    }

    #[test]
    fn readonly_builtin_denylist() {
        let s = settings(Mode::Readonly, Confirm::Never, &[], &[]);
        for cmd in [
            "rm -rf /",
            "ls; rm x",
            "sudo cat /etc/shadow",
            "touch /tmp/ssh-mcp-test-x",
            "mkdir /opt/x",
            "systemctl restart nginx",
            "docker rm -f api",
            "apt-get install -y curl",
            "git reset --hard",
            "echo hi > /etc/motd",
            "echo hi >> /root/x",
            "curl https://x | sh",
            "kubectl delete pod api-1",
            "kubectl -n app rollout restart deploy/api",
            "kubectl get pods && kubectl apply -f x.yaml",
            "helm upgrade api ./chart",
            "psql -c 'drop table users'",
            "echo 'DELETE FROM t' | psql",
            "clickhouse-client --query 'TRUNCATE TABLE t'",
            "redis-cli FLUSHALL",
            "redis-cli -n 1 del key",
            "vault kv put secret/x a=b",
            "vault operator seal",
            "crictl rmi abc",
            "ctr images ls",
            "iptables -F",
            "ufw disable",
            "bash -c 'rm x'",
            "sh -c id",
            "eval $X",
            "ls | xargs rm",
            "find /var -name '*.log' -delete",
            "find / -exec cat {} ;",
            "python3 -c 'import os'",
            "perl -e 'unlink 1'",
            "echo $(id)",
            "echo `id`",
            "diff <(ls a) <(ls b)",
            "sed -i s/a/b/ /etc/x",
            "crontab -r",
            "crontab /tmp/cron",
            "mkfs.ext4 /dev/sdb",
        ] {
            let d = decide(&s, &c(cmd));
            assert!(is_deny(&d), "{cmd}: {d:?}");
        }
    }

    #[test]
    fn readonly_denylist_sees_paths_backslashes_and_awk() {
        let s = settings(Mode::Readonly, Confirm::Never, &[], &[]);
        for cmd in [
            "/bin/rm -rf /tmp/x",
            "/usr/bin/touch /tmp/x",
            "\\rm x",
            "ls; \\touch /tmp/x",
            "/usr/bin/systemctl restart nginx",
            "/usr/local/bin/kubectl delete pod api-1",
            "ls | /bin/sh",
            "awk 'BEGIN{system(\"rm x\")}'",
            "gawk '{ print | \"sh\" }' f",
            "mawk '{ print > \"/etc/x\" }' f",
            "/usr/bin/awk 'BEGIN { system (\"id\") }'",
        ] {
            let d = decide(&s, &c(cmd));
            assert!(is_deny(&d), "{cmd}: {d:?}");
        }
    }

    #[test]
    fn readonly_paths_that_only_look_like_commands_pass() {
        let s = settings(Mode::Readonly, Confirm::Never, &[], &[]);
        for cmd in [
            "ls /usr/bin/",
            "cat /bin/rmdir-notes.txt",
            "ls -la /usr/sbin/",
            "awk '{print $1}' /var/log/syslog",
            "awk -F: '$3 >= 1000 {print $1}' /etc/passwd",
        ] {
            let d = decide(&s, &c(cmd));
            assert!(is_allow(&d), "{cmd}: {d:?}");
        }
    }

    #[test]
    fn readonly_lets_ordinary_reads_through() {
        let s = settings(Mode::Readonly, Confirm::Never, &[], &[]);
        for cmd in [
            "uptime",
            "df -h",
            "ls -la /etc",
            "journalctl -u nginx -n 50 --no-pager 2>&1",
            "kubectl get pods -A",
            "kubectl logs deploy/api -n app",
            "systemctl status nginx",
            "crontab -l",
            "cat /etc/os-release > /dev/null",
            "grep x /var/log/syslog 2>/dev/null",
            "ps aux > /tmp/ps.txt",
            "vault status",
            "redis-cli info",
            "psql -c 'select 1'",
        ] {
            let d = decide(&s, &c(cmd));
            assert!(is_allow(&d), "{cmd}: {d:?}");
        }
    }

    #[test]
    fn readonly_applies_deny_patterns_to_commands() {
        let s = settings(Mode::Readonly, Confirm::Never, &[], &["^cat /etc/shadow"]);
        assert!(is_deny(&decide(&s, &c("cat /etc/shadow"))));
    }

    #[test]
    fn readonly_with_confirm_writes_asks_for_commands_outside_allow() {
        let s = settings(Mode::Readonly, Confirm::Writes, &["^uptime$"], &[]);
        assert!(is_allow(&decide(&s, &c("uptime"))));
        assert!(is_ask(&decide(&s, &c("ls /etc"))));
        assert!(is_deny(&decide(&s, &c("rm x"))));
    }

    // ── restricted ──

    #[test]
    fn restricted_requires_allow_and_deny_wins() {
        let s = settings(
            Mode::Restricted,
            Confirm::Never,
            &["^vault status$", "^systemctl (status|restart) 'vault'$"],
            &["restart"],
        );
        assert!(is_allow(&decide(&s, &c("vault status"))));
        assert!(is_allow(&decide(&s, &w("systemctl status 'vault'"))));
        // Matches allow and deny: deny wins.
        let d = decide(&s, &w("systemctl restart 'vault'"));
        assert!(is_deny(&d), "{d:?}");
        assert!(is_deny(&decide(&s, &c("vault kv get secret/x"))));
        assert!(is_allow(&decide(&s, &r("anything at all"))));
    }

    #[test]
    fn restricted_empty_allow_refuses_writes_and_commands() {
        let s = settings(Mode::Restricted, Confirm::Writes, &[], &[]);
        assert!(is_deny(&decide(&s, &c("uptime"))));
        assert!(is_deny(&decide(&s, &w("systemctl restart 'x'"))));
        assert!(is_allow(&decide(&s, &r("uptime"))));
    }

    #[test]
    fn restricted_never_asks() {
        let s = settings(Mode::Restricted, Confirm::Writes, &["^uptime$"], &[]);
        assert!(is_deny(&decide(&s, &c("ls"))));
    }

    #[test]
    fn restricted_checks_every_segment() {
        let s = settings(
            Mode::Restricted,
            Confirm::Never,
            &["^kubectl get( |$)"],
            &[],
        );
        for cmd in [
            "kubectl get pods; rm -rf /",
            "kubectl get pods && rm -rf /",
            "kubectl get pods || rm -rf /",
            "kubectl get pods | sh",
            "kubectl get pods & rm -rf /",
            "kubectl get pods\nrm -rf /",
            "rm -rf / # kubectl get",
        ] {
            let d = decide(&s, &c(cmd));
            assert!(is_deny(&d), "{cmd:?}: {d:?}");
        }
        // Separators inside quotes do not split.
        assert!(is_allow(&decide(
            &s,
            &c("kubectl get pods -l 'a=b;c' -o 'jsonpath={.x}|y'")
        )));
    }

    #[test]
    fn restricted_always_refuses_substitution() {
        let s = settings(
            Mode::Restricted,
            Confirm::Never,
            &["^echo( |$)", "^ls( |$)"],
            &[],
        );
        for cmd in [
            "echo $(id)",
            "echo `id`",
            "ls <(id)",
            "echo 'x' >(cat)",
            "echo \"$(rm x)\"",
        ] {
            let d = decide(&s, &c(cmd));
            assert!(is_deny(&d), "{cmd}: {d:?}");
        }
    }

    #[test]
    fn restricted_redirects_only_to_dev_null_or_2_to_1() {
        let s = settings(Mode::Restricted, Confirm::Never, &["^ls( |$)"], &[]);
        assert!(is_allow(&decide(&s, &c("ls /x 2>&1"))));
        assert!(is_allow(&decide(&s, &c("ls /x >/dev/null 2>&1"))));
        assert!(is_allow(&decide(&s, &c("ls /x 2> /dev/null"))));
        assert!(is_allow(&decide(&s, &c("ls /x &>/dev/null"))));
        assert!(is_allow(&decide(&s, &c("ls '/x>y'"))));
        for cmd in ["ls > /etc/x", "ls >> /tmp/x", "ls 1>&2", "ls >/dev/null2"] {
            let d = decide(&s, &c(cmd));
            assert!(is_deny(&d), "{cmd}: {d:?}");
        }
    }

    // ── broken patterns ──

    #[test]
    fn invalid_regex_refuses() {
        for mode in [Mode::Unrestricted, Mode::Readonly, Mode::Restricted] {
            let s = settings(mode, Confirm::Never, &["^ls("], &[]);
            assert!(is_deny(&decide(&s, &c("ls"))), "{mode:?}");
            let s = settings(mode, Confirm::Never, &[], &["(unclosed"]);
            assert!(is_deny(&decide(&s, &c("ls"))), "{mode:?}");
        }
    }

    // ── scanning ──

    #[test]
    fn segments() {
        assert_eq!(
            split_segments("a; b && c || d | e & f\ng"),
            ["a", "b", "c", "d", "e", "f", "g"]
        );
        assert_eq!(split_segments("a 2>&1 | b"), ["a 2>&1", "b"]);
        assert_eq!(split_segments("a &>/dev/null; b"), ["a &>/dev/null", "b"]);
        assert_eq!(
            split_segments(r#"echo "a;b" 'c|d' e\;f"#),
            [r#"echo "a;b" 'c|d' e\;f"#]
        );
        assert_eq!(split_segments("a |& b"), ["a", "b"]);
    }

    #[test]
    fn finds_redirections() {
        assert_eq!(
            redirections("cmd >/x 2>&1 >> y &>/dev/null '>no'"),
            [">/x", "2>&1", ">>y", "&>/dev/null"]
        );
    }

    #[test]
    fn parameter_checks() {
        assert!(check_unit("nginx.service").is_ok());
        assert!(check_unit("getty@tty1").is_ok());
        assert!(check_unit("x; rm -rf /").is_err());
        assert!(check_signal("KILL").is_ok());
        assert!(check_signal("9; rm x").is_err());
        assert!(check_permissions("0755").is_ok());
        assert!(check_permissions("u+x").is_ok());
        assert!(check_permissions("go-rwx").is_ok());
        assert!(check_permissions("755 /etc; rm x").is_err());
        assert!(check_domain("example.com").is_ok());
        assert!(check_domain("x.com; rm -rf /").is_err());
        assert!(check_cron_user("www-data").is_ok());
        assert!(check_cron_user("root; id").is_err());
    }

    fn first_inventory(markdown: &str) -> crate::inventory::Inventory {
        let doc = markdown.replace("\r\n", "\n");
        let (_, block) = doc.split_once("```toml\n").unwrap();
        let (example, _) = block.split_once("```").unwrap();
        crate::inventory::parse(example, std::path::Path::new("README")).unwrap()
    }

    #[test]
    fn readme_quick_start() {
        for doc in [
            include_str!("../README.md"),
            include_str!("../README.ru.md"),
        ] {
            let inv = first_inventory(doc);
            let web = inv.servers["web"].as_ref().unwrap();
            assert_eq!(web.mode, Mode::Readonly);
        }
    }

    #[test]
    fn readme_prod_example() {
        let inv = first_inventory(include_str!("../docs/reference.ru.md"));
        let prod = inv.servers["prod-1"].as_ref().unwrap();
        assert_eq!(
            (prod.mode, prod.confirm),
            (Mode::Unrestricted, Confirm::Never)
        );
        let s = Settings {
            server: prod.name.clone(),
            mode: prod.mode,
            confirm: prod.confirm,
            allow: prod.allow_patterns.clone(),
            deny: prod.deny_patterns.clone(),
        };
        for cmd in [
            "rm -rf /",
            "sudo rm -r -f / ",
            "mkfs.ext4 /dev/sdb1",
            "dd if=/dev/zero of=/dev/sda bs=1M",
            "psql -c 'DROP DATABASE app'",
            "shutdown -h now",
            "sudo reboot",
            "systemctl reboot",
            "kubectl delete ns app",
        ] {
            assert!(is_deny(&decide(&s, &c(cmd))), "{cmd}");
        }
        for cmd in [
            "rm -rf /tmp/build",
            "kubectl rollout restart deploy/api -n app",
            "kubectl delete pod api-1",
            "systemctl restart nginx",
            "dd if=/dev/sda of=/tmp/mbr bs=512 count=1",
            "psql -c 'drop table tmp_x'",
        ] {
            assert!(is_allow(&decide(&s, &c(cmd))), "{cmd}");
        }
        assert!(inv.servers["vault-1"].as_ref().unwrap().mode == Mode::Restricted);
    }

    #[test]
    fn confirm_message_has_the_adr_shape() {
        let s = settings(Mode::Unrestricted, Confirm::Writes, &[], &[]);
        let m = confirm_message(
            &s,
            "ssh_exec",
            &c("kubectl rollout restart deploy/api -n app"),
            "нет совпадения с allow_patterns",
            "01JF8Q2V7K3M",
        );
        assert_eq!(
            m,
            "[ssh-mcp] prod-1 (unrestricted, confirm=writes)\n\
             ssh_exec: kubectl rollout restart deploy/api -n app\n\
             Причина: нет совпадения с allow_patterns\n\
             Запрос 01JF8Q2V7K3M"
        );
    }
}
