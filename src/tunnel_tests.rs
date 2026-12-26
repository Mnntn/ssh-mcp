//! Tunnels end to end: the owner, an MCP client and an in-process SSH server
//! with port forwarding, all on 127.0.0.1.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rmcp::model::CallToolRequestParams;
use rmcp::service::RunningService;
use rmcp::{RoleClient, RoleServer, ServiceExt};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::PrivateKey;
use russh::server::{Auth, Msg, Session};
use russh::{Channel, Disconnect};
use serde_json::{json, Value};
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::server::tests::owner;
use crate::server::SshMcpServer;

// ── SSH server with forwarding ───────────────────────────────────────────────

#[derive(Clone, Default)]
struct Sshd {
    conns: Arc<AtomicUsize>,
    live: Arc<AtomicUsize>,
    handles: Arc<std::sync::Mutex<Vec<russh::server::Handle>>>,
}

impl Sshd {
    async fn drop_all(&self) {
        let handles: Vec<_> = self.handles.lock().unwrap().clone();
        for h in handles {
            h.disconnect(Disconnect::ByApplication, "forced".into(), String::new())
                .await
                .ok();
        }
    }
}

/// One connection. Its forwarded ports live as long as it does.
#[derive(Default)]
struct Conn {
    forwards: JoinSet<()>,
}

impl russh::server::Handler for Conn {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if password == "pw" {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _originator: &str,
        _originator_port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let Ok(mut target) = TcpStream::connect((host, port as u16)).await else {
            return Ok(false);
        };
        tokio::spawn(async move {
            let _ = copy_bidirectional(&mut channel.into_stream(), &mut target).await;
        });
        Ok(true)
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let Ok(listener) = TcpListener::bind((address, *port as u16)).await else {
            return Ok(false);
        };
        *port = u32::from(listener.local_addr()?.port());
        let (handle, address, port) = (session.handle(), address.to_string(), *port);
        self.forwards.spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let Ok(channel) = handle
                    .channel_open_forwarded_tcpip(address.clone(), port, "127.0.0.1", 0)
                    .await
                else {
                    break;
                };
                tokio::spawn(async move {
                    let _ = copy_bidirectional(&mut channel.into_stream(), &mut stream).await;
                });
            }
        });
        Ok(true)
    }
}

async fn start_sshd() -> (u16, Sshd) {
    let config = Arc::new(russh::server::Config {
        keys: vec![PrivateKey::from(Ed25519Keypair::from_seed(&[7u8; 32]))],
        auth_rejection_time: Duration::from_millis(1),
        auth_rejection_time_initial: Some(Duration::ZERO),
        // OpenSSH reads on while it writes; a russh server does not, unless
        // there is room for all that may come.
        channel_buffer_size: 100_000,
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let sshd = Sshd::default();
    let state = sshd.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            state.conns.fetch_add(1, Ordering::SeqCst);
            let (read, write) = stream.into_split();
            let stream = tokio::io::join(crate::server::read_ahead(read), write);
            if let Ok(running) =
                russh::server::run_stream(config.clone(), stream, Conn::default()).await
            {
                state.handles.lock().unwrap().push(running.handle());
                state.live.fetch_add(1, Ordering::SeqCst);
                let live = state.live.clone();
                tokio::spawn(async move {
                    let _ = running.await;
                    live.fetch_sub(1, Ordering::SeqCst);
                });
            }
        }
    });
    (port, sshd)
}

// ── TCP targets ──────────────────────────────────────────────────────────────

async fn start_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

async fn start_http() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                )
                .await;
        }
    });
    port
}

async fn roundtrip(port: u16) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
        .await
        .expect("no reply through the tunnel")
        .unwrap();
    assert_eq!(&buf, b"ping");
    s
}

// ── MCP side ─────────────────────────────────────────────────────────────────

struct Rig {
    client: RunningService<RoleClient, ()>,
    _server: RunningService<RoleServer, SshMcpServer>,
    sshd: Sshd,
    dir: std::path::PathBuf,
}

impl Drop for Rig {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

/// An owner with one inventory server `name` in `mode`, and a client of it.
async fn rig(name: &str, mode: &str) -> Rig {
    let (port, sshd) = start_sshd().await;
    let (mcp, dir) = owner(name, port);
    let inv = dir.join("servers.toml");
    let text = std::fs::read_to_string(&inv).unwrap();
    std::fs::write(
        &inv,
        format!("{text}mode = \"{mode}\"\n[defaults]\nmode = \"unrestricted\"\naudit = false\n"),
    )
    .unwrap();
    let (a, b) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move { mcp.serve(a).await.unwrap() });
    let client = ().serve(b).await.unwrap();
    Rig {
        client,
        _server: server.await.unwrap(),
        sshd,
        dir,
    }
}

impl Rig {
    async fn call(&self, tool: &'static str, args: Value) -> Result<String, String> {
        let req =
            CallToolRequestParams::new(tool).with_arguments(args.as_object().unwrap().clone());
        match self.client.peer().call_tool(req).await {
            Ok(r) => {
                let text: String = r
                    .content
                    .iter()
                    .filter_map(|c| c.as_text().map(|t| t.text.clone()))
                    .collect();
                if r.is_error == Some(true) {
                    Err(text)
                } else {
                    Ok(text)
                }
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// Create a tunnel; returns its description.
    async fn create(&self, args: Value) -> Value {
        serde_json::from_str(&self.call("ssh_tunnel_create", args).await.unwrap()).unwrap()
    }

    async fn list(&self) -> Vec<Value> {
        let text = self.call("ssh_tunnel_list", json!({})).await.unwrap();
        serde_json::from_str(&text).unwrap()
    }

    /// Wait until the tunnel list is empty.
    async fn wait_no_tunnels(&self) {
        for _ in 0..100 {
            if self.list().await.is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("tunnel still listed: {:?}", self.list().await);
    }
}

fn port_of(tunnel: &Value, key: &str) -> u16 {
    let addr = tunnel[key].as_str().unwrap();
    addr.rsplit_once(':').unwrap().1.parse().unwrap()
}

fn local(server: &str, target: u16) -> Value {
    json!({"server": server, "type": "local", "localPort": 0,
           "remoteHost": "127.0.0.1", "remotePort": target})
}

// ── tests ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn local_tunnel_forwards_data() {
    let rig = rig("tun-local", "unrestricted").await;
    let echo = start_echo().await;

    let t = rig.create(local("tun-local", echo)).await;
    assert!(
        t["listen"].as_str().unwrap().starts_with("127.0.0.1:"),
        "{t}"
    );
    roundtrip(port_of(&t, "listen")).await;

    let list = rig.list().await;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["tunnelId"], t["tunnelId"]);
    assert_eq!(list[0]["server"], "tun-local");
    assert_eq!(list[0]["type"], "local");
}

#[tokio::test]
async fn http_request_goes_through_the_socks5_tunnel() {
    let rig = rig("tun-socks", "unrestricted").await;
    let http = start_http().await;
    let t = rig
        .create(json!({"server": "tun-socks", "type": "dynamic", "localPort": 0}))
        .await;

    // A domain name and an IPv4 address.
    let mut by_name = vec![5, 1, 0, 3, 9];
    by_name.extend(b"localhost");
    for mut request in [by_name, vec![5, 1, 0, 1, 127, 0, 0, 1]] {
        request.extend(http.to_be_bytes());
        let mut s = TcpStream::connect(("127.0.0.1", port_of(&t, "listen")))
            .await
            .unwrap();
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        s.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        s.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0, "{reply:?}");
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut body = String::new();
        tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut body))
            .await
            .unwrap()
            .unwrap();
        assert!(body.ends_with("hello"), "{body}");
    }
}

#[tokio::test]
async fn remote_tunnel_forwards_data_back_to_this_machine() {
    let rig = rig("tun-remote", "unrestricted").await;
    let echo = start_echo().await;
    let t = rig
        .create(json!({"server": "tun-remote", "type": "remote",
                       "remotePort": 0, "localPort": echo}))
        .await;
    assert_eq!(t["target"], format!("127.0.0.1:{echo}"));
    let remote = port_of(&t, "listen");
    roundtrip(remote).await;

    rig.call("ssh_tunnel_close", json!({"tunnelId": t["tunnelId"]}))
        .await
        .unwrap();
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", remote)).await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the server still listens on the forwarded port");
}

#[tokio::test]
async fn close_frees_the_port_and_cuts_open_connections() {
    let rig = rig("tun-close", "unrestricted").await;
    let echo = start_echo().await;
    let t = rig.create(local("tun-close", echo)).await;
    let port = port_of(&t, "listen");
    let mut open = roundtrip(port).await;

    let id = json!({"tunnelId": t["tunnelId"]});
    rig.call("ssh_tunnel_close", id.clone()).await.unwrap();

    // Other tests start processes. Between fork and exec such a child holds a
    // copy of the listener, so the port may stay busy for a moment.
    let mut bound = TcpListener::bind(("127.0.0.1", port)).await;
    for _ in 0..50 {
        if bound.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        bound = TcpListener::bind(("127.0.0.1", port)).await;
    }
    bound.expect("the port is free after close");
    let n = tokio::time::timeout(Duration::from_secs(5), open.read(&mut [0u8; 1]))
        .await
        .expect("the open connection is cut");
    assert!(matches!(n, Ok(0) | Err(_)), "{n:?}");
    assert!(rig.list().await.is_empty());
    let e = rig.call("ssh_tunnel_close", id).await.unwrap_err();
    assert!(e.contains("no tunnel"), "{e}");
}

#[tokio::test]
async fn a_dropped_ssh_connection_closes_the_tunnel() {
    let rig = rig("tun-drop", "unrestricted").await;
    let t = rig.create(local("tun-drop", start_echo().await)).await;
    let port = port_of(&t, "listen");
    roundtrip(port).await;

    rig.sshd.drop_all().await;
    rig.wait_no_tunnels().await;
    TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("the port is free");
}

#[tokio::test]
async fn ssh_disconnect_closes_tunnels_of_a_one_off_connection() {
    let rig = rig("tun-adhoc-inv", "unrestricted").await;
    let (port, _other) = start_sshd().await;
    // One-off connections are strict: trust the second server's key.
    crate::known_hosts::append(
        &rig.dir.join("known_hosts"),
        &format!("[127.0.0.1]:{port}"),
        &crate::server::tests::test_host_key(crate::server::tests::TEST_SEED),
        false,
    )
    .unwrap();
    let out = rig
        .call(
            "ssh_connect",
            json!({"host": "127.0.0.1", "port": port, "username": "t", "password": "pw",
                   "useAgent": false}),
        )
        .await
        .unwrap();
    let id = &out[out.find("Server: ").unwrap() + 8..];
    let id = id.split_whitespace().next().unwrap().to_string();

    let t = rig.create(local(&id, start_echo().await)).await;
    roundtrip(port_of(&t, "listen")).await;

    let e = rig
        .call(
            "ssh_tunnel_create",
            json!({"server": id, "type": "remote", "remotePort": 0, "localPort": 1}),
        )
        .await
        .unwrap_err();
    assert!(e.contains("one-off"), "{e}");

    rig.call("ssh_disconnect", json!({"server": id}))
        .await
        .unwrap();
    rig.wait_no_tunnels().await;
}

#[tokio::test]
async fn readonly_and_restricted_refuse_to_create_a_tunnel() {
    for mode in ["readonly", "restricted"] {
        let name = format!("tun-{mode}");
        let rig = rig(&name, mode).await;
        for args in [
            local(&name, 22),
            json!({"server": name, "type": "dynamic", "localPort": 0}),
            json!({"server": name, "type": "remote", "remotePort": 0, "localPort": 22}),
        ] {
            let e = rig.call("ssh_tunnel_create", args).await.unwrap_err();
            assert!(e.starts_with(&format!("policy: {name} ({mode}):")), "{e}");
        }
        assert_eq!(rig.sshd.conns.load(Ordering::SeqCst), 0);
        assert!(rig.list().await.is_empty());
    }
}

#[tokio::test]
async fn bad_arguments_are_refused_before_connecting() {
    let rig = rig("tun-args", "unrestricted").await;
    for args in [
        json!({"server": "tun-args", "type": "local", "localPort": 0}),
        json!({"server": "tun-args", "type": "local", "localPort": 0,
               "remoteHost": "db; rm", "remotePort": 1}),
        json!({"server": "tun-args", "type": "remote", "localPort": 0, "remotePort": 1}),
    ] {
        rig.call("ssh_tunnel_create", args).await.unwrap_err();
    }
    assert_eq!(rig.sshd.conns.load(Ordering::SeqCst), 0);
}

// ── ProxyJump (#49) ──────────────────────────────────────────────────────────

#[tokio::test]
async fn a_command_goes_through_the_jump_hosts() {
    use crate::server::tests::{owner_with_ssh_config, start_server, test_host_key};
    let (target, counters) = start_server().await;
    let (port_a, gate_a) = start_sshd().await;
    let (port_b, gate_b) = start_sshd().await;
    // `pj-b` is reached through `pj-a`, by its own block.
    let config = format!(
        "Host pj-target\n\tProxyJump pj-b\n\
         Host pj-b\n\tHostName 127.0.0.1\n\tPort {port_b}\n\tUser b\n\tProxyJump a@pj-a:{port_a}\n\
         Host pj-a\n\tHostName 127.0.0.1\n\
         Host pj-loop\n\tHostName 127.0.0.1\n\tProxyJump pj-loop\n\
         Host pj-cmd\n\tHostName 127.0.0.1\n\tProxyCommand nc %h %p\n"
    );
    let (mcp, dir) = owner_with_ssh_config("pj-target", target, &config);
    for host in ["PJ_A", "PJ_B"] {
        std::env::set_var(format!("SSH_MCP_{host}_PASSWORD"), "pw");
    }
    let trust = |port: u16| {
        let name = format!("[127.0.0.1]:{port}");
        crate::known_hosts::append(&mcp.known_hosts.own, &name, &test_host_key(7), false).unwrap()
    };

    // The key of each jump host is checked, before the next one is asked.
    let e = mcp.exec("pj-target", "hi", 5_000).await.unwrap_err();
    assert!(
        e.message.contains("jump host 'pj-a'") && e.message.contains("is unknown"),
        "{e}"
    );
    trust(port_a);
    let e = mcp.exec("pj-target", "hi", 5_000).await.unwrap_err();
    assert!(
        e.message.contains("jump host 'pj-b'") && e.message.contains("is unknown"),
        "{e}"
    );
    assert_eq!(counters.conns.load(Ordering::SeqCst), 0);
    trust(port_b);
    mcp.exec("pj-target", "hi", 5_000).await.unwrap();
    assert_eq!(counters.conns.load(Ordering::SeqCst), 1);
    let live = || {
        (
            gate_a.live.load(Ordering::SeqCst),
            gate_b.live.load(Ordering::SeqCst),
        )
    };
    assert_eq!(live(), (1, 1));

    // The connections to the jump hosts end with the one to the server.
    mcp.pool.remove("pj-target").await;
    for _ in 0..100 {
        if live() == (0, 0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(live(), (0, 0));

    for (alias, why) in [("pj-loop", "jump to itself"), ("pj-cmd", "ProxyCommand")] {
        let e = mcp.exec(alias, "hi", 5_000).await.unwrap_err();
        assert!(e.message.contains(why), "{e}");
    }
    std::fs::remove_dir_all(dir).ok();
}

/// A server `name` behind one jump host, with `target` as its port.
async fn behind_a_jump(name: &str, target: u16) -> (SshMcpServer, std::path::PathBuf, Sshd) {
    use crate::server::tests::{owner_with_ssh_config, test_host_key};
    let (port, gate) = start_sshd().await;
    let config = format!(
        "Host {name}\n\tProxyJump {name}-gate\n\
         Host {name}-gate\n\tHostName 127.0.0.1\n\tPort {port}\n\tUser g\n"
    );
    let (mcp, dir) = owner_with_ssh_config(name, target, &config);
    let stem = crate::inventory::env_stem(&format!("{name}-gate"));
    std::env::set_var(format!("SSH_MCP_{stem}_PASSWORD"), "pw");
    let known = format!("[127.0.0.1]:{port}");
    crate::known_hosts::append(&mcp.known_hosts.own, &known, &test_host_key(7), false).unwrap();
    (mcp, dir, gate)
}

/// Parallel traffic in both directions, far over every window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_jump_host_carries_much_data_both_ways() {
    const SIZE: usize = 12 * 1024 * 1024;
    let (target, _sshd) = start_sshd().await;
    let (mcp, dir, _gate) = behind_a_jump("pj-bulk", target).await;
    let inv = dir.join("servers.toml");
    let text = std::fs::read_to_string(&inv).unwrap();
    std::fs::write(
        &inv,
        format!("{text}mode = \"unrestricted\"\naudit = false\n"),
    )
    .unwrap();
    let (a, b) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move { mcp.serve(a).await.unwrap() });
    let client = ().serve(b).await.unwrap();
    let args = local("pj-bulk", start_echo().await);
    let req = CallToolRequestParams::new("ssh_tunnel_create")
        .with_arguments(args.as_object().unwrap().clone());
    let answer = client.peer().call_tool(req).await.unwrap();
    let text = answer.content[0].as_text().unwrap().text.clone();
    let port = port_of(&serde_json::from_str(&text).unwrap(), "listen");

    let mut all = JoinSet::new();
    for _ in 0..4 {
        all.spawn(async move {
            let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let (mut r, mut w) = s.into_split();
            let send = tokio::spawn(async move {
                let block = vec![7u8; 64 * 1024];
                for _ in 0..SIZE / block.len() {
                    w.write_all(&block).await.unwrap();
                }
                w
            });
            let mut got = vec![0; SIZE];
            r.read_exact(&mut got).await.unwrap();
            assert!(got.iter().all(|b| *b == 7));
            drop(send.await.unwrap());
        });
    }
    let done = tokio::time::timeout(Duration::from_secs(90), async {
        while let Some(r) = all.join_next().await {
            r.unwrap();
        }
    });
    done.await
        .expect("the traffic through the jump host stalled");
    drop(server);
    std::fs::remove_dir_all(dir).ok();
}

/// Servers that go silent: after the banner, or before it, or that do not even
/// close when we do.
#[tokio::test]
async fn a_silent_server_leaves_no_connection_behind() {
    tokio::join!(
        silent("pj-silent-a", b"SSH-2.0-silent\r\n", false),
        silent("pj-silent-b", b"", false),
        silent("pj-silent-c", b"SSH-2.0-silent\r\n", true),
    );
}

async fn silent(name: &'static str, banner: &'static [u8], ignores_eof: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let open = Arc::new(AtomicUsize::new(0));
    let count = open.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let count = count.clone();
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                s.write_all(banner).await.ok();
                tokio::io::copy(&mut s, &mut tokio::io::sink()).await.ok();
                if ignores_eof {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
                count.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    let (mcp, dir, gate) = behind_a_jump(name, port).await;
    assert!(mcp.exec(name, "hi", 1_000).await.is_err());
    let direct_name = format!("{name}-direct");
    let (direct, dir2) = owner(&direct_name, port);
    assert!(direct.exec(&direct_name, "hi", 1_000).await.is_err());
    // The sockets of a server that does not close are not our leak.
    let left = || {
        let theirs = match ignores_eof {
            true => 0,
            false => open.load(Ordering::SeqCst),
        };
        (gate.live.load(Ordering::SeqCst), theirs)
    };
    for _ in 0..60 {
        if left() == (0, 0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(left(), (0, 0), "{name}");
    std::fs::remove_dir_all(dir).ok();
    std::fs::remove_dir_all(dir2).ok();
}
