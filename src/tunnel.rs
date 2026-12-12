//! SSH tunnels (#22): local and remote port forwarding and a SOCKS5 proxy.
//!
//! Tunnels live in the broker owner. Each tunnel to a named server has its own
//! SSH connection: a pooled connection is locked for the whole of every
//! command, so a tunnel on it would stall. A one-off connection cannot be
//! opened again (its credentials are not kept), so its tunnels borrow it.
//!
//! Local ports listen on 127.0.0.1 only. A tunnel is one task: it owns the
//! listener and the forwarded connections, and ends when the SSH connection
//! closes.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use russh::client::Msg;
use russh::{Channel, Disconnect};
use serde::Serialize;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

use crate::state::SshConnection;

/// How often a tunnel checks that its SSH connection is still open.
const CHECK_EVERY: Duration = Duration::from_millis(500);

/// Limit for the server to open one forwarded connection.
const OPEN_TIMEOUT: Duration = Duration::from_secs(30);

/// The SSH connection a tunnel forwards through.
#[derive(Clone)]
pub(crate) enum Link {
    /// Opened for this tunnel.
    Own(Arc<SshConnection>),
    /// A one-off connection of the pool. Weak, so `ssh_disconnect` closes it.
    OneOff(Weak<tokio::sync::Mutex<SshConnection>>),
}

impl Link {
    fn alive(&self) -> bool {
        match self {
            Link::Own(c) => !c.handle.is_closed(),
            Link::OneOff(weak) => match weak.upgrade() {
                None => false,
                // Locked by a running command, so it was alive a moment ago.
                Some(c) => c.try_lock().map_or(true, |g| !g.handle.is_closed()),
            },
        }
    }

    async fn open_direct(&self, host: &str, port: u16) -> Result<Channel<Msg>, String> {
        let open = async {
            let channel = match self {
                Link::Own(c) => {
                    c.handle
                        .channel_open_direct_tcpip(host, port.into(), "127.0.0.1", 0)
                        .await
                }
                Link::OneOff(weak) => {
                    let c = weak.upgrade().ok_or("the connection was closed")?;
                    let c = c.lock().await;
                    c.handle
                        .channel_open_direct_tcpip(host, port.into(), "127.0.0.1", 0)
                        .await
                }
            };
            channel.map_err(|e| e.to_string())
        };
        tokio::time::timeout(OPEN_TIMEOUT, open)
            .await
            .map_err(|_| "timed out".to_string())?
    }
}

/// What a listening tunnel does with an accepted connection.
#[derive(Clone)]
pub(crate) enum Forward {
    To(String, u16),
    Socks5,
}

/// A tunnel as `ssh_tunnel_list` shows it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TunnelInfo {
    pub tunnel_id: String,
    pub server: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Where connections come in: a local address, or for `remote` an address
    /// on the server.
    pub listen: String,
    /// Where they go. `None` for a SOCKS5 proxy: the client chooses.
    pub target: Option<String>,
    pub created: String,
}

struct Entry {
    info: TunnelInfo,
    link: Link,
    task: JoinHandle<()>,
}

/// The open tunnels of this process.
#[derive(Clone, Default)]
pub(crate) struct Tunnels(Arc<Mutex<HashMap<String, Entry>>>);

impl Tunnels {
    /// Run a tunnel until it is closed or `link` drops. `listener` is `None`
    /// for a remote tunnel: the server listens, and the connection's handler
    /// forwards.
    pub(crate) fn start(
        &self,
        info: TunnelInfo,
        link: Link,
        listener: Option<(TcpListener, Forward)>,
    ) {
        let id = info.tunnel_id.clone();
        let map = self.0.clone();
        // The task removes its entry under this lock, so it cannot do that
        // before the entry is in.
        let mut entries = self.0.lock().unwrap();
        let task = tokio::spawn({
            let (id, link) = (id.clone(), link.clone());
            async move {
                run(link, listener).await;
                tracing::info!(tunnel = %id, "SSH connection closed; tunnel closed");
                map.lock().unwrap().remove(&id);
            }
        });
        entries.insert(id, Entry { info, link, task });
    }

    /// Open tunnels, oldest first. A dead tunnel stays listed until its task
    /// has closed its port and removed it.
    pub(crate) fn list(&self) -> Vec<TunnelInfo> {
        let mut out: Vec<TunnelInfo> = self
            .0
            .lock()
            .unwrap()
            .values()
            .map(|e| e.info.clone())
            .collect();
        out.sort_by(|a, b| (&a.created, &a.tunnel_id).cmp(&(&b.created, &b.tunnel_id)));
        out
    }

    /// Close a tunnel. Its local port is free when this returns.
    pub(crate) async fn close(&self, id: &str) -> Option<TunnelInfo> {
        let entry = self.0.lock().unwrap().remove(id)?;
        entry.task.abort();
        let _ = entry.task.await;
        if let Link::Own(c) = &entry.link {
            let _ = c
                .handle
                .disconnect(Disconnect::ByApplication, "tunnel closed", "en")
                .await;
        }
        Some(entry.info)
    }
}

/// Serve one tunnel until its SSH connection closes. Dropping this future
/// closes the listener and every forwarded connection.
async fn run(link: Link, listener: Option<(TcpListener, Forward)>) {
    let mut conns = JoinSet::new();
    let mut check = tokio::time::interval(CHECK_EVERY);
    loop {
        let accept = async {
            match &listener {
                Some((l, forward)) => (l.accept().await, forward),
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = check.tick() => if !link.alive() {
                return;
            },
            (accepted, forward) = accept => match accepted {
                Ok((stream, peer)) => {
                    let (link, forward) = (link.clone(), forward.clone());
                    conns.spawn(async move {
                        if let Err(e) = serve(stream, &link, forward).await {
                            tracing::warn!(%peer, error = %e, "tunnel connection failed");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "tunnel accept failed");
                    tokio::time::sleep(CHECK_EVERY).await;
                }
            },
            Some(_) = conns.join_next() => {}
        }
    }
}

async fn serve(mut stream: TcpStream, link: &Link, forward: Forward) -> Result<(), String> {
    let channel = match forward {
        Forward::To(host, port) => link.open_direct(&host, port).await?,
        Forward::Socks5 => socks5(&mut stream, link).await?,
    };
    // An error here is one side closing its connection.
    let _ = copy_bidirectional(&mut stream, &mut channel.into_stream()).await;
    Ok(())
}

/// SOCKS5 (RFC 1928): no authentication, `CONNECT` only. The listener is on
/// 127.0.0.1, so only this machine reaches it.
async fn socks5(s: &mut TcpStream, link: &Link) -> Result<Channel<Msg>, String> {
    const NO_METHOD: u8 = 0xff;
    const FAILURE: u8 = 1;
    const BAD_COMMAND: u8 = 7;
    const BAD_ADDRESS: u8 = 8;
    let io = |e: std::io::Error| format!("SOCKS5: {e}");

    let mut head = [0u8; 2];
    s.read_exact(&mut head).await.map_err(io)?;
    if head[0] != 5 {
        return Err("not a SOCKS5 client".into());
    }
    let mut methods = vec![0u8; head[1].into()];
    s.read_exact(&mut methods).await.map_err(io)?;
    let method = if methods.contains(&0) { 0 } else { NO_METHOD };
    s.write_all(&[5, method]).await.map_err(io)?;
    if method == NO_METHOD {
        return Err("SOCKS5 client requires authentication".into());
    }

    let mut request = [0u8; 4];
    s.read_exact(&mut request).await.map_err(io)?;
    let host = match request[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await.map_err(io)?;
            Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut name = vec![0u8; s.read_u8().await.map_err(io)?.into()];
            s.read_exact(&mut name).await.map_err(io)?;
            String::from_utf8(name).map_err(|_| "SOCKS5: the host name is not UTF-8")?
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await.map_err(io)?;
            Ipv6Addr::from(a).to_string()
        }
        other => {
            reply(s, BAD_ADDRESS).await.map_err(io)?;
            return Err(format!("SOCKS5: unknown address type {other}"));
        }
    };
    let port = s.read_u16().await.map_err(io)?;
    if request[1] != 1 {
        reply(s, BAD_COMMAND).await.map_err(io)?;
        return Err("SOCKS5: only CONNECT is supported".into());
    }
    match link.open_direct(&host, port).await {
        Ok(channel) => {
            reply(s, 0).await.map_err(io)?;
            Ok(channel)
        }
        Err(e) => {
            reply(s, FAILURE).await.map_err(io)?;
            Err(format!("SOCKS5 to {host}:{port}: {e}"))
        }
    }
}

/// A SOCKS5 reply with the bound address 0.0.0.0:0.
async fn reply(s: &mut TcpStream, code: u8) -> std::io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// `127.0.0.1:port`, the only local address tunnels use.
pub(crate) fn loopback(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}
