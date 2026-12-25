//! Postgres tools: `db_list`, `db_query`, `db_dump` (issue #25).
//!
//! How to reach Postgres is set per server in `[servers.<name>.postgres]`:
//! `psql` on the server itself, or inside a pod through `kubectl exec`.
//!
//! The password, if any, comes from `SSH_MCP_<STEM>_PG_PASSWORD` and goes to
//! the command's stdin. The command reads it into `PGPASSWORD`, so it is
//! never in a process's command line, in the plan or in the audit log. SQL
//! goes in a quoted heredoc: the shell does not expand it, and the policy
//! sees it in the command.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    tool, tool_router, ErrorData,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::inventory::{self, LoadState, PgExec, Postgres, Resolved};
use crate::policy::{shell_quote, Class, Plan};
use crate::server::SshMcpServer;

fn invalid_err(msg: impl ToString) -> ErrorData {
    ErrorData::invalid_params(msg.to_string(), None)
}

/// Heredoc delimiter for SQL. A query that contains it is refused.
const SQL_EOF: &str = "__SSH_MCP_SQL__";
const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 10_000;
const QUERY_TIMEOUT_MS: u64 = 60_000;
/// `statement_timeout` of `db_query`, below the SSH timeout.
const STATEMENT_TIMEOUT_MS: u64 = 50_000;
const DUMP_TIMEOUT_MS: u64 = 600_000;

// ── param structs ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DbListParams {
    /// Inventory server name that has a `[servers.<name>.postgres]` table.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// Without it: list databases. With it: list the tables of this database.
    database: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DbQueryParams {
    /// Inventory server name that has a `[servers.<name>.postgres]` table.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// One SELECT statement. No `;` inside, no comments, no backslashes.
    query: String,
    /// Database; default: `postgres.database` of the server.
    database: Option<String>,
    /// Maximum rows returned (default 100, at most 10000).
    limit: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DbDumpParams {
    /// Inventory server name that has a `[servers.<name>.postgres]` table.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// Absolute path of the dump file on the server. An existing file is
    /// never overwritten.
    output_path: String,
    /// Database; default: `postgres.database` of the server.
    database: Option<String>,
    /// Dump only these tables (`pg_dump -t`).
    #[serde(default)]
    tables: Vec<String>,
    /// `custom` (default, for pg_restore) or `plain` (SQL text).
    format: Option<String>,
    /// Timeout in milliseconds (default 600000).
    timeout_ms: Option<u64>,
}

// ── target ────────────────────────────────────────────────────────────────────

/// Postgres settings of one server, with the password from the environment.
pub(crate) struct PgTarget {
    pub(crate) cfg: Postgres,
    password: Option<String>,
}

impl PgTarget {
    #[cfg(test)]
    pub(crate) fn new(cfg: Postgres, password: Option<&str>) -> Self {
        Self {
            cfg,
            password: password.map(str::to_string),
        }
    }

    /// What goes to the command's stdin: the password line, or nothing.
    fn stdin(&self) -> Option<Vec<u8>> {
        self.password
            .as_ref()
            .map(|p| format!("{p}\n").into_bytes())
    }
}

/// Find the `postgres` table of `server`. Only inventory servers have one,
/// so one-off connections and bare `~/.ssh/config` aliases are refused.
pub(crate) fn pg_target(server: &str, state: &LoadState) -> Result<PgTarget, String> {
    let missing = || {
        format!(
            "server '{server}' has no Postgres settings. Add a [servers.{server}.postgres] table \
             to the inventory (see README, «Postgres»)"
        )
    };
    let s = match inventory::resolve(server, state, &[], false) {
        Ok(Resolved::Named(s)) => s,
        Ok(Resolved::Adhoc(_)) => return Err(missing()),
        Err(e) if server.starts_with(inventory::ADHOC_PREFIX) => {
            return Err(format!("{e}. db_* tools work only with inventory servers"))
        }
        Err(e) if e.starts_with("unknown server") => return Err(missing()),
        Err(e) => return Err(e),
    };
    let cfg = s.postgres.clone().ok_or_else(missing)?;
    let password = inventory::env_pg_password(&s.name);
    if password.as_deref().is_some_and(|p| p.contains('\n')) {
        return Err(format!(
            "SSH_MCP_{}_PG_PASSWORD contains a newline",
            inventory::env_stem(&s.name)
        ));
    }
    Ok(PgTarget { cfg, password })
}

// ── SELECT check ──────────────────────────────────────────────────────────────

/// Words that make a query unsafe. The first line is the list of the
/// reference `isSafeQuery`; the rest are additions.
const FORBIDDEN_WORDS: &[&str] = &[
    "insert",
    "update",
    "delete",
    "drop",
    "create",
    "alter",
    "truncate",
    "grant",
    "revoke",
    "exec",
    "execute", //
    "into",
    "merge",
    "copy",
    "call",
    "do",
    "lock",
    "vacuum",
    "analyze",
    "cluster",
    "reindex",
    "refresh",
    "listen",
    "notify",
    "prepare",
    "set_config",
    "nextval",
    "setval",
];

/// Function names that change or reach outside the database even in a
/// READ ONLY transaction.
const FORBIDDEN_FUNCTIONS: &[&str] = &[
    "pg_terminate_backend",
    "pg_cancel_backend",
    "pg_reload_conf",
    "pg_rotate_logfile",
    "pg_switch_wal",
    "pg_promote",
    "pg_logical_emit_message",
    "pg_stat_file",
    "pg_import_system_collations",
];
const FORBIDDEN_PREFIXES: &[&str] = &[
    "pg_create_",
    "pg_drop_",
    "pg_read_",
    "pg_ls_",
    "pg_file_",
    "pg_stat_reset",
    "pg_advisory",
    "pg_try_advisory",
    "lo_",
    "dblink",
];

/// Check that `query` is one SELECT, as the reference `isSafeQuery` does,
/// and stricter. Returns the query without a trailing `;`.
///
/// Rules:
/// - starts with `SELECT` (so a data-modifying CTE, which Postgres allows
///   only at the top level, cannot appear);
/// - no `;` except one at the end, so there is one statement;
/// - no comments and no backslash: psql meta-commands such as `\!` run
///   shell commands, and `E''`/`U&""` escapes could hide a word;
/// - no forbidden word, function or prefix anywhere, strings included.
///   Unlike the reference, words are matched whole: `updated_at` passes.
///
/// This is the first line. The second is `BEGIN READ ONLY` around the query.
pub(crate) fn check_select(query: &str) -> Result<String, String> {
    let q = query.trim();
    let q = q.strip_suffix(';').unwrap_or(q).trim_end();
    if q.is_empty() {
        return Err("empty query".into());
    }
    let lower = q.to_ascii_lowercase();
    let first: String = lower
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if first != "select" {
        return Err("only SELECT queries are allowed".into());
    }
    if q.contains(';') {
        return Err("only one statement is allowed: remove `;` inside the query".into());
    }
    if q.contains("--") || q.contains("/*") {
        return Err("comments (`--`, `/*`) are not allowed in a query".into());
    }
    if q.contains('\\') {
        return Err("backslashes are not allowed in a query (psql meta-commands)".into());
    }
    if q.contains(SQL_EOF) {
        return Err(format!("the query must not contain {SQL_EOF}"));
    }
    if let Some(c) = q
        .chars()
        .find(|c| c.is_control() && !matches!(c, '\n' | '\t' | '\r'))
    {
        return Err(format!("control character {c:?} in the query"));
    }
    for word in lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
        .filter(|w| !w.is_empty())
    {
        if FORBIDDEN_WORDS.contains(&word) || FORBIDDEN_FUNCTIONS.contains(&word) {
            return Err(format!(
                "only SELECT queries are allowed: `{word}` is forbidden"
            ));
        }
        if let Some(p) = FORBIDDEN_PREFIXES.iter().find(|p| word.starts_with(**p)) {
            return Err(format!(
                "only SELECT queries are allowed: `{word}` ({p}*) is forbidden"
            ));
        }
    }
    Ok(q.to_string())
}

// ── command building ──────────────────────────────────────────────────────────

/// Database of a call: the argument, else the server's default.
fn database(arg: Option<&str>, cfg: &Postgres) -> Result<String, String> {
    match arg.or(cfg.database.as_deref()) {
        Some(d) if !d.is_empty() => Ok(d.to_string()),
        _ => Err("no database: pass `database` or set postgres.database".into()),
    }
}

/// `psql`/`pg_dump` and their connection arguments.
fn client(bin: &str, cfg: &Postgres, database: &str, extra: &str) -> String {
    let mut c = bin.to_string();
    if bin == "psql" {
        c.push_str(" -X -q -v ON_ERROR_STOP=1");
    }
    if let Some(h) = &cfg.host {
        c.push_str(&format!(" -h {}", shell_quote(h)));
    }
    if let Some(p) = cfg.port {
        c.push_str(&format!(" -p {p}"));
    }
    if let Some(u) = &cfg.user {
        c.push_str(&format!(" -U {}", shell_quote(u)));
    }
    c.push_str(&format!(" -d {}", shell_quote(database)));
    if !extra.is_empty() {
        c.push(' ');
        c.push_str(extra);
    }
    c
}

/// `kubectl` with the server's sudo and kubeconfig.
fn kubectl(cfg: &Postgres) -> String {
    let mut c = String::from(if cfg.sudo {
        "sudo -n kubectl"
    } else {
        "kubectl"
    });
    if let Some(k) = &cfg.kubeconfig {
        c.push_str(&format!(" --kubeconfig {}", shell_quote(k)));
    }
    c
}

/// `kubectl exec -i … --`, ready for the command inside the pod.
fn kubectl_exec(cfg: &Postgres) -> String {
    let ns = cfg
        .namespace
        .as_ref()
        .map(|n| format!(" -n {}", shell_quote(n)))
        .unwrap_or_default();
    let pod = match (&cfg.pod, &cfg.selector) {
        (Some(p), _) => shell_quote(p),
        // The first pod with the label, as `pod/<name>`.
        (None, Some(sel)) => format!(
            "\"$({}{ns} get pod -l {} -o name | head -n 1)\"",
            kubectl(cfg),
            shell_quote(sel)
        ),
        (None, None) => "''".into(),
    };
    let container = cfg
        .container
        .as_ref()
        .map(|c| format!(" -c {}", shell_quote(c)))
        .unwrap_or_default();
    format!("{} exec -i{ns}{container} {pod} --", kubectl(cfg))
}

/// Reads the password line from stdin into `PGPASSWORD`.
const READ_PASSWORD: &str = "IFS= read -r PGPASSWORD && export PGPASSWORD";

/// The full command that runs `client` where the server's settings say,
/// with `sql` (if any) on the client's stdin through a quoted heredoc and
/// the password (if any) read from the channel's stdin. `tail` is appended
/// after the client, e.g. an output redirect.
fn wrap(t: &PgTarget, client: &str, sql: Option<&str>, tail: &str) -> String {
    let pw = t.password.is_some();
    let heredoc_open = if sql.is_some() {
        format!(" <<'{SQL_EOF}'")
    } else {
        String::new()
    };
    let mut cmd = match (t.cfg.exec, pw) {
        (PgExec::Host, false) => {
            let sudo = if t.cfg.sudo { "sudo -n " } else { "" };
            format!("{sudo}{client}{tail}{heredoc_open}")
        }
        (PgExec::Host, true) => {
            // `sudo` would drop PGPASSWORD; pass it through the inner shell.
            if t.cfg.sudo {
                let inner = format!("{READ_PASSWORD} && exec {client}");
                format!("sudo -n sh -c {}{tail}{heredoc_open}", shell_quote(&inner))
            } else {
                format!("{READ_PASSWORD} && {client}{tail}{heredoc_open}")
            }
        }
        (PgExec::Kubectl, false) => {
            format!("{} {client}{tail}{heredoc_open}", kubectl_exec(&t.cfg))
        }
        (PgExec::Kubectl, true) => {
            // The outer shell reads the password into a plain variable and
            // `printf` (a builtin) sends it into the pod ahead of the SQL.
            let inner = format!("{READ_PASSWORD} && exec {client}");
            let feed = match sql {
                Some(_) => {
                    format!("{{ IFS= read -r p && printf '%s\\n' \"$p\" && cat{heredoc_open}; }}")
                }
                None => "IFS= read -r p && printf '%s\\n' \"$p\"".to_string(),
            };
            format!(
                "{feed} | {} sh -c {}{tail}",
                kubectl_exec(&t.cfg),
                shell_quote(&inner)
            )
        }
    };
    if let Some(sql) = sql {
        cmd.push('\n');
        cmd.push_str(sql);
        cmd.push('\n');
        cmd.push_str(SQL_EOF);
    }
    cmd
}

pub(crate) fn plan_db_list(p: &DbListParams, t: &PgTarget) -> Result<Plan, String> {
    let (db, sql) = match &p.database {
        None => (
            database(None, &t.cfg).unwrap_or_else(|_| "postgres".into()),
            "SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY 1;",
        ),
        Some(d) => (
            database(Some(d), &t.cfg)?,
            "SELECT table_schema || '.' || table_name FROM information_schema.tables \
             WHERE table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY 1;",
        ),
    };
    let cmd = wrap(t, &client("psql", &t.cfg, &db, "-At"), Some(sql), "");
    Ok(Plan::new(Class::R, None, cmd).deny_read())
}

/// Rows a query may return.
fn limit(p: &DbQueryParams) -> Result<u32, String> {
    match p.limit.unwrap_or(DEFAULT_LIMIT) {
        0 => Err("limit must be at least 1".into()),
        n if n > MAX_LIMIT => Err(format!("limit must be at most {MAX_LIMIT}")),
        n => Ok(n),
    }
}

pub(crate) fn plan_db_query(p: &DbQueryParams, t: &PgTarget) -> Result<Plan, String> {
    let query = check_select(&p.query)?;
    let db = database(p.database.as_deref(), &t.cfg)?;
    let limit = limit(p)?;
    // One extra row tells that the result was cut.
    let sql = format!(
        "BEGIN READ ONLY;\nSET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS};\n\
         SELECT * FROM (\n{query}\n) AS ssh_mcp_q LIMIT {};\nROLLBACK;",
        limit + 1
    );
    let cmd = wrap(t, &client("psql", &t.cfg, &db, "--csv"), Some(&sql), "");
    Ok(Plan::new(Class::R, None, cmd).deny_read())
}

pub(crate) fn plan_db_dump(p: &DbDumpParams, t: &PgTarget) -> Result<Plan, String> {
    let path = p.output_path.trim();
    if !path.starts_with('/') {
        return Err("outputPath must be an absolute path".into());
    }
    if path.chars().any(char::is_control) {
        return Err("outputPath must not contain control characters".into());
    }
    let db = database(p.database.as_deref(), &t.cfg)?;
    let format = match p.format.as_deref().unwrap_or("custom") {
        "custom" => "-Fc",
        "plain" => "-Fp",
        other => return Err(format!("unknown format '{other}': use custom or plain")),
    };
    let mut extra = format.to_string();
    for table in &p.tables {
        if table.is_empty() {
            return Err("empty table name".into());
        }
        extra.push_str(&format!(" -t {}", shell_quote(table)));
    }
    let path = shell_quote(path);
    // `set -C`: the redirect refuses to overwrite an existing file.
    let dump = wrap(
        t,
        &client("pg_dump", &t.cfg, &db, &extra),
        None,
        &format!(" > {path}"),
    );
    let cmd = format!("set -C && {dump} && ls -l {path}");
    Ok(Plan::new(Class::W, None, cmd).deny_read())
}

/// Keep the header and the first `limit` records of psql's CSV output.
/// Returns the text and whether rows were cut. Quoted fields may contain
/// newlines, so records are counted outside quotes.
fn cut_csv(out: &str, limit: u32) -> (String, usize, bool) {
    let mut records = 0usize;
    let mut quoted = false;
    for (i, c) in out.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '\n' if !quoted => {
                records += 1;
                // Header plus `limit` rows.
                if records == limit as usize + 1 && !out[i + 1..].trim_end().is_empty() {
                    return (out[..=i].to_string(), limit as usize, true);
                }
            }
            _ => {}
        }
    }
    if !out.is_empty() && !out.ends_with('\n') {
        records += 1;
    }
    (out.to_string(), records.saturating_sub(1), false)
}

// ── tool implementations ──────────────────────────────────────────────────────

fn output(exit: i32, stdout: String, stderr: String) -> Option<CallToolResult> {
    (exit != 0).then(|| {
        CallToolResult::error(vec![Content::text(format!(
            "exit_code: {exit}\n{stdout}{}",
            if stderr.is_empty() {
                String::new()
            } else {
                format!("\n[stderr]\n{stderr}")
            }
        ))])
    })
}

#[tool_router(router = db_tool_router, vis = "pub(crate)")]
impl SshMcpServer {
    fn pg(&self, server: &str) -> Result<PgTarget, ErrorData> {
        pg_target(server, &self.inventory.current()).map_err(invalid_err)
    }

    #[tool(
        description = "Postgres: list databases, or the tables of `database`. Needs [servers.<name>.postgres] in the inventory. Read-only."
    )]
    async fn db_list(
        &self,
        Parameters(params): Parameters<DbListParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let t = self.pg(&params.server)?;
        let cmd = plan_db_list(&params, &t).map_err(invalid_err)?.command;
        let input = t.stdin();
        let (exit, stdout, stderr) = self
            .exec_input(&params.server, &cmd, input.as_deref(), 30_000, usize::MAX)
            .await?;
        if let Some(err) = output(exit, stdout.clone(), stderr) {
            return Ok(err);
        }
        Ok(CallToolResult::success(vec![Content::text(stdout)]))
    }

    #[tool(
        description = "Postgres: run one SELECT and return CSV. Only SELECT: no `;` inside, no comments, no INSERT/UPDATE/DELETE/INTO etc. Runs in BEGIN READ ONLY with a row limit (default 100, max 10000). Needs [servers.<name>.postgres] in the inventory."
    )]
    async fn db_query(
        &self,
        Parameters(params): Parameters<DbQueryParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let t = self.pg(&params.server)?;
        let cmd = plan_db_query(&params, &t).map_err(invalid_err)?.command;
        let limit = limit(&params).map_err(invalid_err)?;
        let input = t.stdin();
        let (exit, stdout, stderr) = self
            .exec_input(
                &params.server,
                &cmd,
                input.as_deref(),
                QUERY_TIMEOUT_MS,
                usize::MAX,
            )
            .await?;
        if let Some(err) = output(exit, stdout.clone(), stderr) {
            return Ok(err);
        }
        let (mut text, rows, cut) = cut_csv(&stdout, limit);
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        let note = if cut {
            format!("({rows} rows shown; there are more, raise `limit` up to {MAX_LIMIT})")
        } else {
            format!("({rows} rows)")
        };
        Ok(CallToolResult::success(vec![Content::text(format!(
            "{text}{note}"
        ))]))
    }

    #[tool(
        description = "Postgres: pg_dump a database (or `tables`) to a new file on the server, at the absolute `outputPath`. Never overwrites an existing file. format: custom (default) | plain. Writes to the server. Needs [servers.<name>.postgres] in the inventory."
    )]
    async fn db_dump(
        &self,
        Parameters(params): Parameters<DbDumpParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let t = self.pg(&params.server)?;
        let cmd = plan_db_dump(&params, &t).map_err(invalid_err)?.command;
        let input = t.stdin();
        let timeout = params.timeout_ms.unwrap_or(DUMP_TIMEOUT_MS);
        let (exit, stdout, stderr) = self
            .exec_input(&params.server, &cmd, input.as_deref(), timeout, usize::MAX)
            .await?;
        if let Some(err) = output(exit, stdout.clone(), stderr) {
            return Ok(err);
        }
        Ok(CallToolResult::success(vec![Content::text(stdout)]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> Postgres {
        Postgres {
            user: Some("app".into()),
            database: Some("appdb".into()),
            ..Default::default()
        }
    }

    fn kube() -> Postgres {
        Postgres {
            exec: PgExec::Kubectl,
            namespace: Some("db".into()),
            pod: Some("postgres-0".into()),
            container: Some("postgres".into()),
            kubeconfig: Some("/etc/rancher/k3s/k3s.yaml".into()),
            user: Some("postgres".into()),
            database: Some("appdb".into()),
            ..Default::default()
        }
    }

    fn query(q: &str) -> DbQueryParams {
        serde_json::from_value(serde_json::json!({"server": "s", "query": q})).unwrap()
    }

    // ── SELECT check ──

    #[test]
    fn reference_cases() {
        // isSafeQuery of the reference: SELECT passes, the rest does not.
        for ok in [
            "SELECT * FROM users",
            "select id, name from users where id = 1",
            "  SELECT 1  ",
            "SELECT * FROM users;",
        ] {
            assert!(check_select(ok).is_ok(), "{ok}");
        }
        for bad in [
            "INSERT INTO users VALUES (1)",
            "UPDATE users SET name = 'x'",
            "DELETE FROM users",
            "DROP TABLE users",
            "CREATE TABLE x (id int)",
            "ALTER TABLE users ADD c int",
            "TRUNCATE users",
            "GRANT ALL ON users TO x",
            "REVOKE ALL ON users FROM x",
            "EXEC sp_x",
            "EXECUTE p",
            "SELECT * FROM users; DROP TABLE users",
            "SELECT 1; DELETE FROM users",
            "select * from t where x = (delete from t returning 1)",
            "SHOW ALL",
            "WITH x AS (SELECT 1) SELECT * FROM x",
            "",
            "   ",
        ] {
            assert!(check_select(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bypasses_are_refused() {
        for bad in [
            // A second statement after `;`, in any spacing.
            "SELECT 1;DELETE FROM users",
            "SELECT 1 ; ; ",
            "SELECT 1;\nUPDATE t SET a = 1",
            // Comments.
            "SELECT 1 -- ; DROP TABLE t",
            "SELECT 1 /* */",
            "SELECT/**/1",
            // A data-modifying CTE.
            "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
            "SELECT * FROM (WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d) x",
            // SELECT ... INTO creates a table.
            "SELECT * INTO new_table FROM users",
            "select 1 into temp t",
            // psql meta-commands and escapes.
            "SELECT 1 \\! rm -rf /",
            "SELECT 1\n\\g /tmp/x",
            "SELECT U&\"\\0064elete\"",
            "SELECT E'\\x41'",
            // Functions with side effects.
            "SELECT pg_terminate_backend(123)",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT lo_export(1, '/tmp/x')",
            "SELECT dblink_exec('x', 'y')",
            "SELECT set_config('a', 'b', false)",
            "SELECT nextval('s')",
            "SELECT pg_advisory_lock(1)",
            "SELECT * FROM t FOR UPDATE",
            // Case games.
            "SeLeCt 1 FrOm t WhErE 1 = (DeLeTe)",
            // The heredoc delimiter and control characters.
            "SELECT '__SSH_MCP_SQL__'",
            "SELECT 1\u{0}",
            // Not a SELECT at all.
            "selectx 1",
            "VALUES (1)",
            "COPY t TO '/tmp/x'",
        ] {
            assert!(check_select(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn whole_words_only() {
        // The reference refuses these by substring; we do not.
        for ok in [
            "SELECT updated_at, created_at FROM orders",
            "SELECT id FROM deleted_items",
            "SELECT count(*) FROM pg_stat_activity",
            "SELECT 'a;b' IS NULL",
        ] {
            let r = check_select(ok);
            if ok.contains(';') {
                assert!(r.is_err(), "{ok}");
            } else {
                assert!(r.is_ok(), "{ok}: {r:?}");
            }
        }
        assert_eq!(check_select(" SELECT 1 ;\n").unwrap(), "SELECT 1");
    }

    // ── commands ──

    #[test]
    fn query_on_the_host() {
        let t = PgTarget::new(host(), None);
        let plan = plan_db_query(&query("SELECT 1"), &t).unwrap();
        assert_eq!(plan.class, Class::R);
        assert!(plan.deny_read);
        assert_eq!(
            plan.command,
            "psql -X -q -v ON_ERROR_STOP=1 -U 'app' -d 'appdb' --csv <<'__SSH_MCP_SQL__'\n\
             BEGIN READ ONLY;\nSET LOCAL statement_timeout = 50000;\n\
             SELECT * FROM (\nSELECT 1\n) AS ssh_mcp_q LIMIT 101;\nROLLBACK;\n__SSH_MCP_SQL__"
        );
    }

    #[test]
    fn query_on_the_host_with_a_password() {
        let t = PgTarget::new(host(), Some("hunter2"));
        let plan = plan_db_query(&query("SELECT 1"), &t).unwrap();
        assert!(plan.command.starts_with(
            "IFS= read -r PGPASSWORD && export PGPASSWORD && psql -X -q -v ON_ERROR_STOP=1 -U 'app'"
        ));
        assert!(!plan.command.contains("hunter2"));
        assert_eq!(t.stdin().unwrap(), b"hunter2\n");
    }

    #[test]
    fn query_through_kubectl() {
        let t = PgTarget::new(kube(), None);
        let plan = plan_db_query(&query("SELECT 1"), &t).unwrap();
        assert!(
            plan.command.starts_with(
                "kubectl --kubeconfig '/etc/rancher/k3s/k3s.yaml' exec -i -n 'db' -c 'postgres' \
                 'postgres-0' -- psql -X -q -v ON_ERROR_STOP=1 -U 'postgres' -d 'appdb' --csv \
                 <<'__SSH_MCP_SQL__'\nBEGIN READ ONLY;"
            ),
            "{}",
            plan.command
        );
    }

    #[test]
    fn query_through_kubectl_with_a_password_and_a_selector() {
        let cfg = Postgres {
            pod: None,
            selector: Some("app=postgres".into()),
            kubeconfig: None,
            container: None,
            sudo: true,
            ..kube()
        };
        let t = PgTarget::new(cfg, Some("hunter2"));
        let plan = plan_db_query(&query("SELECT 1"), &t).unwrap();
        assert!(
            plan.command.starts_with(
                "{ IFS= read -r p && printf '%s\\n' \"$p\" && cat <<'__SSH_MCP_SQL__'; } | \
                 sudo -n kubectl exec -i -n 'db' \
                 \"$(sudo -n kubectl -n 'db' get pod -l 'app=postgres' -o name | head -n 1)\" -- \
                 sh -c 'IFS= read -r PGPASSWORD && export PGPASSWORD && exec psql -X -q -v \
                 ON_ERROR_STOP=1 -U '\\''postgres'\\'' -d '\\''appdb'\\'' --csv'\n"
            ),
            "{}",
            plan.command
        );
        assert!(!plan.command.contains("hunter2"));
    }

    #[test]
    fn list_databases_and_tables() {
        let t = PgTarget::new(kube(), None);
        let p: DbListParams = serde_json::from_value(serde_json::json!({"server": "s"})).unwrap();
        let plan = plan_db_list(&p, &t).unwrap();
        assert_eq!(plan.class, Class::R);
        assert!(plan.command.contains("-d 'appdb' -At <<"));
        assert!(plan.command.contains("FROM pg_database"));
        let p: DbListParams =
            serde_json::from_value(serde_json::json!({"server": "s", "database": "x'y"})).unwrap();
        let plan = plan_db_list(&p, &t).unwrap();
        assert!(plan.command.contains("-d 'x'\\''y' -At"));
        assert!(plan.command.contains("information_schema.tables"));
    }

    #[test]
    fn dump_quotes_the_path_and_is_a_write() {
        let p: DbDumpParams = serde_json::from_value(serde_json::json!({
            "server": "s", "outputPath": "/backups/a b'; rm -rf /.dump", "tables": ["public.users"]
        }))
        .unwrap();
        let plan = plan_db_dump(&p, &PgTarget::new(host(), None)).unwrap();
        assert_eq!(plan.class, Class::W);
        assert_eq!(
            plan.command,
            "set -C && pg_dump -U 'app' -d 'appdb' -Fc -t 'public.users' \
             > '/backups/a b'\\''; rm -rf /.dump' && ls -l '/backups/a b'\\''; rm -rf /.dump'"
        );
        let plan = plan_db_dump(&p, &PgTarget::new(kube(), Some("pw"))).unwrap();
        assert!(plan.command.starts_with(
            "set -C && IFS= read -r p && printf '%s\\n' \"$p\" | kubectl --kubeconfig"
        ));
        assert!(plan.command.contains("exec pg_dump -U '\\''postgres'\\''"));
        assert!(plan.command.contains("' > '/backups/a b'\\''"));

        for bad in ["relative.dump", "/tmp/x\ny"] {
            let p: DbDumpParams =
                serde_json::from_value(serde_json::json!({"server": "s", "outputPath": bad}))
                    .unwrap();
            assert!(plan_db_dump(&p, &PgTarget::new(host(), None)).is_err());
        }
    }

    #[test]
    fn limits() {
        let mut p = query("SELECT 1");
        p.limit = Some(0);
        assert!(plan_db_query(&p, &PgTarget::new(host(), None)).is_err());
        p.limit = Some(MAX_LIMIT + 1);
        assert!(plan_db_query(&p, &PgTarget::new(host(), None)).is_err());
        p.limit = Some(5);
        let plan = plan_db_query(&p, &PgTarget::new(host(), None)).unwrap();
        assert!(plan.command.contains("LIMIT 6;"));
    }

    #[test]
    fn csv_is_cut_by_records() {
        let out = "a,b\n1,\"x\ny\"\n2,z\n3,w\n";
        assert_eq!(cut_csv(out, 5), (out.to_string(), 3, false));
        assert_eq!(cut_csv(out, 3), (out.to_string(), 3, false));
        assert_eq!(
            cut_csv(out, 2),
            ("a,b\n1,\"x\ny\"\n2,z\n".to_string(), 2, true)
        );
        assert_eq!(cut_csv("", 2), (String::new(), 0, false));
    }

    #[test]
    fn missing_settings_are_refused() {
        let inv = inventory::parse(
            "[servers.a]\nhost = \"h\"\n[servers.b]\nhost = \"h\"\n[servers.b.postgres]\nuser = \"u\"\n",
            std::path::Path::new("/x"),
        )
        .unwrap();
        let state = LoadState::Loaded(inv);
        let e = pg_target("a", &state).err().unwrap();
        assert!(e.contains("[servers.a.postgres]"), "{e}");
        let e = pg_target("nope", &state).err().unwrap();
        assert!(e.contains("no Postgres settings"), "{e}");
        let e = pg_target("adhoc-x", &state).err().unwrap();
        assert!(e.contains("inventory servers"), "{e}");
        assert!(pg_target("b", &state).is_ok());
    }
}
