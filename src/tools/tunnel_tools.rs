use std::sync::Arc;

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    tool, tool_router, ErrorData,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

use crate::inventory::Resolved;
use crate::policy::{Class, Plan};
use crate::server::SshMcpServer;
use crate::tunnel::{loopback, Forward, Link, TunnelInfo};

fn invalid_err(msg: impl ToString) -> ErrorData {
    ErrorData::invalid_params(msg.to_string(), None)
}

fn internal_err(msg: impl ToString) -> ErrorData {
    ErrorData::internal_error(msg.to_string(), None)
}

fn json_result(value: &impl Serialize) -> Result<CallToolResult, ErrorData> {
    let text = serde_json::to_string_pretty(value).map_err(internal_err)?;
    Ok(CallToolResult::success(vec![Content::text(text)]))
}

// ── param structs ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum TunnelType {
    Local,
    Remote,
    Dynamic,
}

impl TunnelType {
    fn as_str(self) -> &'static str {
        match self {
            TunnelType::Local => "local",
            TunnelType::Remote => "remote",
            TunnelType::Dynamic => "dynamic",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TunnelCreateParams {
    /// Server name from ssh_list_servers (inventory server or ~/.ssh/config
    /// alias), or an adhoc- ID from ssh_connect. Connects on first use.
    #[serde(alias = "connectionId")]
    pub(crate) server: String,
    /// local: a port of this machine to remoteHost:remotePort seen from the
    /// server. remote: a port of the server back to localPort of this machine.
    /// dynamic: a SOCKS5 proxy on this machine.
    #[serde(rename = "type")]
    kind: TunnelType,
    /// Port on 127.0.0.1 of this machine. local and dynamic listen on it (0
    /// picks a free port); remote forwards to it.
    local_port: u16,
    /// local: host to reach from the server (required). remote: address the
    /// server listens on (default 127.0.0.1). Not used by dynamic.
    remote_host: Option<String>,
    /// local: port to reach (required). remote: port the server listens on (0
    /// lets the server pick). Not used by dynamic.
    remote_port: Option<u16>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub(crate) struct TunnelListParams {
    /// Show only the tunnels of this server.
    server: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TunnelCloseParams {
    /// ID from ssh_tunnel_create or ssh_tunnel_list.
    tunnel_id: String,
}

// ── plan (ADR 2.1) ───────────────────────────────────────────────────────────

/// Checked arguments of `ssh_tunnel_create`.
enum Spec<'a> {
    Local(&'a str, u16),
    Remote(&'a str, u16),
    Dynamic,
}

fn spec(p: &TunnelCreateParams) -> Result<Spec<'_>, String> {
    let host = |h: &str| {
        let ok = !h.is_empty()
            && h.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c));
        if ok {
            Ok(())
        } else {
            Err(format!("invalid remoteHost {h:?}"))
        }
    };
    Ok(match p.kind {
        TunnelType::Local => {
            let h = p.remote_host.as_deref().ok_or("'remoteHost' required")?;
            host(h)?;
            match p.remote_port {
                Some(port) if port > 0 => Spec::Local(h, port),
                _ => return Err("'remotePort' required".into()),
            }
        }
        TunnelType::Remote => {
            let h = p.remote_host.as_deref().unwrap_or("127.0.0.1");
            host(h)?;
            if p.local_port == 0 {
                return Err("'localPort' of a remote tunnel is the target port, not 0".into());
            }
            Spec::Remote(h, p.remote_port.ok_or("'remotePort' required")?)
        }
        TunnelType::Dynamic => Spec::Dynamic,
    })
}

pub(crate) fn plan_tunnel_create(p: &TunnelCreateParams) -> Result<Plan, String> {
    let local = p.local_port;
    let what = match spec(p)? {
        Spec::Local(host, port) => format!("local {} -> {host}:{port}", loopback(local)),
        Spec::Remote(host, port) => format!("remote {host}:{port} -> {}", loopback(local)),
        Spec::Dynamic => format!("dynamic {}", loopback(local)),
    };
    Ok(Plan::new(
        Class::W,
        Some(p.kind.as_str()),
        format!("tunnel {what}"),
    ))
}

// ── tool implementations ──────────────────────────────────────────────────────

#[tool_router(router = tunnel_tool_router, vis = "pub(crate)")]
impl SshMcpServer {
    #[tool(
        description = "Open an SSH tunnel that runs until ssh_tunnel_close or until its SSH connection drops. type: local (127.0.0.1:localPort on this machine -> remoteHost:remotePort from the server), remote (remotePort on the server -> 127.0.0.1:localPort of this machine), dynamic (SOCKS5 proxy on 127.0.0.1:localPort). Returns tunnelId and the listening address."
    )]
    async fn ssh_tunnel_create(
        &self,
        Parameters(params): Parameters<TunnelCreateParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let spec = spec(&params).map_err(invalid_err)?;
        let target = self.resolve(&params.server).await?;

        // Bind first: a busy port is reported without connecting.
        let listener = match spec {
            Spec::Remote(..) => None,
            _ => {
                let addr = loopback(params.local_port);
                let l = TcpListener::bind(addr)
                    .await
                    .map_err(|e| invalid_err(format!("cannot listen on {addr}: {e}")))?;
                Some(l)
            }
        };
        let forward_to = matches!(spec, Spec::Remote(..)).then_some(params.local_port);

        let (server, link) = match &target {
            Resolved::Named(s) => {
                let conn = self
                    .connect_server(s, forward_to)
                    .await
                    .map_err(internal_err)?;
                (s.name.clone(), Link::Own(Arc::new(conn)))
            }
            Resolved::Adhoc(id) => {
                if forward_to.is_some() {
                    return Err(invalid_err(
                        "a remote tunnel needs a configured server, not a one-off connection",
                    ));
                }
                let conn = self.pool.get(id).await.ok_or_else(|| {
                    invalid_err(format!(
                        "no one-off connection '{id}'; call ssh_connect again"
                    ))
                })?;
                (id.clone(), Link::OneOff(Arc::downgrade(&conn)))
            }
        };

        let (listen, to, listener) = match (spec, listener) {
            (Spec::Remote(host, port), _) => {
                let Link::Own(conn) = &link else {
                    return Err(internal_err("remote tunnel without its own connection"));
                };
                let got = conn
                    .handle
                    .tcpip_forward(host, port.into())
                    .await
                    .map_err(|e| {
                        internal_err(format!("{server} refused to listen on {host}:{port}: {e}"))
                    })?;
                // The server reports a port only when asked to pick one.
                let port = if port == 0 { got } else { port.into() };
                let to = loopback(params.local_port).to_string();
                (format!("{host}:{port}"), Some(to), None)
            }
            (spec, Some(l)) => {
                let listen = l.local_addr().map_err(internal_err)?.to_string();
                let forward = match spec {
                    Spec::Local(host, port) => Forward::To(host.to_string(), port),
                    _ => Forward::Socks5,
                };
                let to = match &forward {
                    Forward::To(host, port) => Some(format!("{host}:{port}")),
                    Forward::Socks5 => None,
                };
                (listen, to, Some((l, forward)))
            }
            (_, None) => return Err(internal_err("tunnel without a listener")),
        };

        let info = TunnelInfo {
            tunnel_id: format!("tun-{}", uuid::Uuid::new_v4().simple()),
            server,
            kind: params.kind.as_str(),
            listen,
            target: to,
            created: crate::audit::now(),
        };
        tracing::info!(tunnel = %info.tunnel_id, server = %info.server, listen = %info.listen, "tunnel opened");
        let out = json_result(&info);
        self.tunnels.start(info, link, listener);
        out
    }

    #[tool(description = "List open SSH tunnels: tunnelId, server, type, listen and target.")]
    async fn ssh_tunnel_list(
        &self,
        Parameters(params): Parameters<TunnelListParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let mut tunnels = self.tunnels.list();
        if let Some(server) = &params.server {
            // An ssh_alias names the same server.
            let name = match self.resolve(server).await {
                Ok(Resolved::Named(s)) => s.name,
                _ => server.clone(),
            };
            tunnels.retain(|t| t.server == name);
        }
        json_result(&tunnels)
    }

    #[tool(description = "Close an SSH tunnel and free its port.")]
    async fn ssh_tunnel_close(
        &self,
        Parameters(params): Parameters<TunnelCloseParams>,
    ) -> Result<CallToolResult, ErrorData> {
        match self.tunnels.close(&params.tunnel_id).await {
            Some(t) => json_result(&t),
            None => Err(invalid_err(format!("no tunnel '{}'", params.tunnel_id))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(args: serde_json::Value) -> (Class, String) {
        let p: TunnelCreateParams = serde_json::from_value(args).unwrap();
        let plan = plan_tunnel_create(&p).unwrap();
        (plan.class, plan.command)
    }

    #[test]
    fn every_type_is_a_write_with_a_readable_command() {
        use serde_json::json;
        assert_eq!(
            plan(json!({"server": "s", "type": "local", "localPort": 15432,
                        "remoteHost": "db", "remotePort": 5432})),
            (Class::W, "tunnel local 127.0.0.1:15432 -> db:5432".into())
        );
        assert_eq!(
            plan(json!({"server": "s", "type": "dynamic", "localPort": 1080})),
            (Class::W, "tunnel dynamic 127.0.0.1:1080".into())
        );
        assert_eq!(
            plan(json!({"server": "s", "type": "remote", "localPort": 3000,
                        "remotePort": 9000})),
            (
                Class::W,
                "tunnel remote 127.0.0.1:9000 -> 127.0.0.1:3000".into()
            )
        );
    }
}
