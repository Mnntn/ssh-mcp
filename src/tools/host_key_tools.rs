//! `ssh_host_key`: known host keys (ADR 0001, section 4.3).

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    tool, tool_router, ErrorData,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::inventory::{HostKeyMode, LoadState, Resolved, Server};
use crate::known_hosts::{self, Entry, HostCheck, Marker, Seen, Verdict};
use crate::policy::{Class, Plan};
use crate::server::{connect_raw, Endpoint, SshMcpServer};

fn internal_err(msg: impl ToString) -> ErrorData {
    ErrorData::internal_error(msg.to_string(), None)
}

fn invalid_err(msg: impl ToString) -> ErrorData {
    ErrorData::invalid_params(msg.to_string(), None)
}

/// How long `show`, `verify` and `accept` wait for the key exchange.
const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HostKeyParams {
    /// list | show | verify | accept | remove.
    /// list: entries of ssh-mcp's known_hosts and matches for inventory
    /// servers (or for `server`). show: the key the server presents, nothing
    /// saved. verify: compare that key with known_hosts. accept: save it to
    /// ssh-mcp's known_hosts; needs `fingerprint`. remove: delete the
    /// server's entries from ssh-mcp's known_hosts.
    pub(crate) action: String,
    /// Server name from ssh_list_servers. Required except for list.
    #[serde(default, alias = "connectionId")]
    pub(crate) server: Option<String>,
    /// For accept: the SHA256 fingerprint you checked, e.g. "SHA256:abc…".
    /// The key is saved only if the server presents this exact key.
    pub(crate) fingerprint: Option<String>,
}

/// Plan of one call (ADR 2.3): L; accept and remove change the owner's
/// trust state.
pub(crate) fn plan_host_key(p: &HostKeyParams) -> Result<Plan, String> {
    let action = p.action.as_str();
    let server = p.server.as_deref().unwrap_or("");
    if action != "list" && server.is_empty() {
        return Err(format!("ssh_host_key {action}: `server` is required"));
    }
    Ok(match action {
        "list" | "show" | "verify" => Plan::new(
            Class::L,
            Some(action),
            format!("ssh_host_key {action} {server}").trim_end().to_string(),
        ),
        "accept" => {
            let fp = p
                .fingerprint
                .as_deref()
                .filter(|f| !f.trim().is_empty())
                .ok_or("ssh_host_key accept: `fingerprint` is required; get it with action=\"show\" and check it")?;
            Plan::local_write(
                "accept",
                format!(
                    "ssh_host_key accept {server} {}",
                    known_hosts::normalize_fingerprint(fp)
                ),
            )
        }
        "remove" => Plan::local_write("remove", format!("ssh_host_key remove {server}")),
        other => {
            return Err(format!(
                "Unknown action '{other}' for ssh_host_key; expected list, show, verify, accept, remove"
            ))
        }
    })
}

fn entry_json(e: &Entry) -> Value {
    json!({
        "file": e.path.display().to_string(),
        "line": e.line,
        "marker": match e.marker {
            Marker::None => None,
            Marker::Revoked => Some("@revoked"),
            Marker::CertAuthority => Some("@cert-authority"),
        },
        "type": e.key.algorithm().as_str(),
        "fingerprint": known_hosts::fingerprint(&e.key),
    })
}

fn text(v: Value) -> Result<CallToolResult, ErrorData> {
    let s = serde_json::to_string_pretty(&v).map_err(internal_err)?;
    Ok(CallToolResult::success(vec![Content::text(s)]))
}

impl SshMcpServer {
    /// A named server for `ssh_host_key`; one-off connections are refused.
    async fn host_key_server(&self, name: &str) -> Result<Server, ErrorData> {
        match self.resolve(name).await? {
            Resolved::Named(s) => Ok(*s),
            Resolved::Adhoc(id) => Err(invalid_err(format!(
                "ssh_host_key works with server names, not one-off connections ('{id}'). \
                 One-off hosts are always strict; the owner adds their key with `ssh <host>`"
            ))),
        }
    }

    /// The strict check of a server, with its endpoint.
    async fn host_key_check(&self, server: &Server) -> (Endpoint, HostCheck) {
        let ep = self.endpoint(server).await;
        let check = self.host_check(&ep.host, ep.port, &ep.known_hosts, HostKeyMode::Strict);
        (ep, check)
    }

    /// Connect up to the key exchange and return what the server presented.
    async fn probe(
        &self,
        ep: &Endpoint,
        mut check: HostCheck,
        use_agent: bool,
    ) -> Result<Seen, ErrorData> {
        check.probe = true;
        let addr = format!("{}:{}", ep.host, ep.port);
        let via = self
            .jump(ep.proxy.clone(), use_agent)
            .await
            .map_err(internal_err)?;
        let connect = connect_raw(&ep.host, ep.port, &check, None, via);
        let result = tokio::time::timeout(PROBE_TIMEOUT, connect).await;
        if let Some(seen) = check.seen() {
            return Ok(seen);
        }
        Err(internal_err(match result {
            Err(_) => format!("{addr}: no host key within {}s", PROBE_TIMEOUT.as_secs()),
            Ok(Err(e)) => format!("{addr}: {e}"),
            Ok(Ok(_)) => format!("{addr}: the server presented no host key"),
        }))
    }

    async fn host_key_list(&self, server: Option<&str>) -> Result<CallToolResult, ErrorData> {
        let mut matches = Vec::new();
        let servers: Vec<Server> = match server {
            Some(name) => vec![self.host_key_server(name).await?],
            None => match &*self.inventory.current() {
                LoadState::Loaded(inv) => inv
                    .servers
                    .values()
                    .filter_map(|e| e.as_ref().ok().cloned())
                    .collect(),
                _ => Vec::new(),
            },
        };
        for s in &servers {
            let (ep, check) = self.host_key_check(s).await;
            matches.push(json!({
                "server": s.name,
                "address": format!("{}:{}", ep.host, ep.port),
                "lookup": check.name,
                "host_key": s.host_key.as_str(),
                "entries": check.entries().iter().map(entry_json).collect::<Vec<_>>(),
            }));
        }
        let own = &self.known_hosts.own;
        text(json!({
            "file": own.display().to_string(),
            "entries": known_hosts::list_file(own),
            "servers": matches,
        }))
    }

    async fn host_key_action(&self, p: HostKeyParams) -> Result<CallToolResult, ErrorData> {
        let name = p.server.clone().unwrap_or_default();
        let server = self.host_key_server(&name).await?;
        let (ep, check) = self.host_key_check(&server).await;
        let own = check.own.clone();
        let base = json!({
            "server": server.name,
            "address": format!("{}:{}", ep.host, ep.port),
            "lookup": check.name,
        });
        let with = |extra: Value| {
            let mut v = base.clone();
            if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
                o.extend(e.clone());
            }
            v
        };

        if p.action == "remove" {
            let removed = known_hosts::remove(&own, &check.name).map_err(internal_err)?;
            return text(with(json!({
                "file": own.display().to_string(),
                "removed": removed,
                "note": if removed.is_empty() {
                    "nothing to remove: ssh-mcp removes only entries of its own file"
                } else {
                    "removed"
                },
            })));
        }

        let seen = self.probe(&ep, check.clone(), server.use_agent).await?;
        let presented = json!({
            "type": seen.key.algorithm().as_str(),
            "fingerprint": known_hosts::fingerprint(&seen.key),
            "key": seen.key.to_openssh().unwrap_or_default().trim(),
        });
        match p.action.as_str() {
            "show" => text(with(json!({ "presented": presented }))),
            "verify" => {
                let mut v = with(json!({
                    "presented": presented,
                    "status": seen.verdict.status(),
                }));
                match &seen.verdict {
                    Verdict::Known(e)
                    | Verdict::Changed(e)
                    | Verdict::Revoked(e)
                    | Verdict::CertAuthority(e) => v["entry"] = entry_json(e),
                    Verdict::OtherTypes(l) => {
                        v["entries"] = json!(l.iter().map(entry_json).collect::<Vec<_>>())
                    }
                    Verdict::Unknown => {}
                }
                if !matches!(seen.verdict, Verdict::Known(_)) {
                    v["message"] = json!(check.refusal(&seen, Some(&server.name), &ep.ssh_hint));
                }
                text(v)
            }
            "accept" => {
                let want =
                    known_hosts::normalize_fingerprint(p.fingerprint.as_deref().unwrap_or(""));
                let got = known_hosts::fingerprint(&seen.key);
                if want != got {
                    return Err(invalid_err(format!(
                        "fingerprint mismatch for {}: the server presents {}, the argument is \
                         {want}. Nothing was saved.",
                        server.name,
                        known_hosts::describe(&seen.key)
                    )));
                }
                match &seen.verdict {
                    Verdict::Known(e) => text(with(json!({
                        "presented": presented,
                        "note": format!("already known at {}; nothing written", e.location()),
                    }))),
                    Verdict::Revoked(e) => Err(invalid_err(format!(
                        "the key is marked @revoked in {}; it cannot be accepted",
                        e.location()
                    ))),
                    // ADR 4.3: accept does not override a different key of
                    // the same type; the owner removes it.
                    Verdict::Changed(e) if e.path == own => Err(invalid_err(format!(
                        "{} has a different {} key at {}. If the change is expected, call \
                         ssh_host_key with action=\"remove\" first, then accept again",
                        server.name,
                        e.key.algorithm().as_str(),
                        e.location()
                    ))),
                    Verdict::Changed(e) => Err(invalid_err(format!(
                        "{} has a different {} key at {}; accept does not override other files. \
                         If the change is expected, the owner runs `ssh-keygen -R '{}'` (or \
                         edits that file) and checks the new fingerprint",
                        server.name,
                        e.key.algorithm().as_str(),
                        e.location(),
                        check.name
                    ))),
                    Verdict::Unknown | Verdict::OtherTypes(_) | Verdict::CertAuthority(_) => {
                        let line =
                            known_hosts::append(&own, &check.name, &seen.key, ep.known_hosts.hash)
                                .map_err(internal_err)?;
                        tracing::info!(
                            server = %server.name,
                            key = %known_hosts::describe(&seen.key),
                            file = %own.display(),
                            line,
                            "host key accepted"
                        );
                        text(with(json!({
                            "presented": presented,
                            "saved": format!("{}:{line}", own.display()),
                            "hashed": ep.known_hosts.hash,
                        })))
                    }
                }
            }
            other => Err(invalid_err(format!("Unknown action '{other}'"))),
        }
    }
}

#[tool_router(router = host_key_tool_router, vis = "pub(crate)")]
impl SshMcpServer {
    #[tool(
        description = "Known host keys. ssh-mcp refuses servers whose host key is unknown or changed. action: list (ssh-mcp's known_hosts and matches for inventory servers), show (the key a server presents, fingerprint only), verify (known/changed/unknown/revoked), accept (save the server's key to ~/.config/ssh-mcp/known_hosts; requires `fingerprint`, which must match the key the server presents), remove (delete the server's entries from that file). accept and remove are refused for readonly servers. Prefer that a human checks the fingerprint with `ssh <server>` before accept."
    )]
    pub(crate) async fn ssh_host_key(
        &self,
        Parameters(p): Parameters<HostKeyParams>,
    ) -> Result<CallToolResult, ErrorData> {
        plan_host_key(&p).map_err(invalid_err)?;
        if p.action == "list" {
            return self.host_key_list(p.server.as_deref()).await;
        }
        self.host_key_action(p).await
    }
}
