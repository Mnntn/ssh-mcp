//! The daemon's life (ADR 0002) in one process: short limits, a socket in a
//! temporary directory and the test SSH server. `tests/daemon.rs` runs the
//! real program.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rmcp::model::CallToolRequestParams;
use serde_json::{json, Value};
use tokio::task::JoinHandle;

use crate::broker::{self, Link};
use crate::daemon::{self, Limits};
use crate::server::tests::{owner, start_shell_server};
use crate::server::SshMcpServer;

const SHORT: Limits = Limits {
    idle: Duration::from_millis(300),
    alone: Duration::from_millis(1500),
};

struct Rig {
    sock: PathBuf,
    server: SshMcpServer,
    daemon: JoinHandle<()>,
    dir: PathBuf,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.daemon.abort();
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

async fn start(server: SshMcpServer, sock: &PathBuf, limits: Limits) -> JoinHandle<()> {
    let listener = broker::bind_free(sock).await.unwrap();
    tokio::spawn(daemon::serve(listener, server, Some(limits)))
}

/// A daemon with the server `name` in unrestricted mode.
async fn rig(name: &str, limits: Limits) -> Rig {
    let (port, _) = start_shell_server().await;
    let (server, dir) = owner(name, port);
    let inv = dir.join("servers.toml");
    let text = std::fs::read_to_string(&inv).unwrap();
    std::fs::write(
        &inv,
        format!(
            "[audit]\npath = {:?}\n{text}\nmode = \"unrestricted\"\nconfirm = \"never\"\n",
            dir.join("audit.jsonl")
        ),
    )
    .unwrap();
    let id = uuid::Uuid::new_v4().simple().to_string();
    let sock = std::env::temp_dir().join(format!("smd-{}.sock", &id[..8]));
    let daemon = start(server.clone(), &sock, limits).await;
    Rig {
        sock,
        server,
        daemon,
        dir,
    }
}

async fn client(sock: &Path) -> Link {
    broker::attach(&sock.to_path_buf(), &Default::default())
        .await
        .expect("the daemon answers")
}

async fn call(c: &Link, tool: &'static str, args: Value) -> Result<String, String> {
    let req = CallToolRequestParams::new(tool).with_arguments(args.as_object().unwrap().clone());
    let r = c.peer.call_tool(req).await.map_err(|e| e.to_string())?;
    let text: String = r
        .content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.clone()))
        .collect();
    match r.is_error {
        Some(true) => Err(text),
        _ => Ok(text),
    }
}

async fn ends(daemon: &mut JoinHandle<()>, limit: Duration) -> bool {
    match tokio::time::timeout(limit, daemon).await {
        Ok(ended) => {
            ended.expect("the daemon panicked");
            true
        }
        Err(_) => false,
    }
}

#[tokio::test]
async fn an_unused_daemon_exits_and_a_used_one_does_not() {
    let mut rig = rig("dm-idle", SHORT).await;
    let c = client(&rig.sock).await;
    assert!(!ends(&mut rig.daemon, Duration::from_millis(900)).await);
    drop(c);
    assert!(ends(&mut rig.daemon, Duration::from_secs(10)).await);
}

#[tokio::test]
async fn a_call_goes_on_after_its_client_left() {
    let mut rig = rig("dm-call", SHORT).await;
    let mark = rig.dir.join("done");
    let c = client(&rig.sock).await;
    let command = format!("sleep 2; touch {}", mark.display());
    let args = json!({"server": "dm-call", "command": command});
    // The client leaves while its call runs.
    let left = tokio::time::timeout(Duration::from_millis(800), call(&c, "ssh_exec", args));
    assert!(left.await.is_err());
    drop(c);
    assert!(ends(&mut rig.daemon, Duration::from_secs(20)).await);
    assert!(mark.exists(), "the daemon exited before the command ended");
}

#[tokio::test]
async fn a_stop_also_stops_the_command_of_a_client_that_left() {
    let limits = Limits {
        idle: Duration::from_secs(600),
        alone: Duration::from_secs(600),
    };
    let mut rig = rig("dm-stop", limits).await;
    let mark = rig.dir.join("done");
    let c = client(&rig.sock).await;
    let command = format!("sleep 9; touch {}", mark.display());
    let args = json!({"server": "dm-stop", "command": command});
    let left = tokio::time::timeout(Duration::from_millis(800), call(&c, "ssh_exec", args));
    assert!(left.await.is_err());
    drop(c);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let asks = client(&rig.sock).await;
    daemon::stop(&asks.peer).await.unwrap();
    assert!(ends(&mut rig.daemon, Duration::from_secs(15)).await);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!mark.exists(), "the command ran on");
}

#[tokio::test]
async fn a_session_outlives_its_client_until_the_long_limit() {
    let mut rig = rig("dm-sess", SHORT).await;
    let first = client(&rig.sock).await;
    let text = call(&first, "ssh_session_start", json!({"server": "dm-sess"}))
        .await
        .unwrap();
    let id = serde_json::from_str::<Value>(&text).unwrap()["sessionId"].clone();
    call(
        &first,
        "ssh_session_send",
        json!({"sessionId": id, "command": "x=kept"}),
    )
    .await
    .unwrap();
    drop(first);
    // Longer than the idle limit.
    assert!(!ends(&mut rig.daemon, Duration::from_millis(900)).await);
    let second = client(&rig.sock).await;
    let out = call(
        &second,
        "ssh_session_send",
        json!({"sessionId": id, "command": "echo $x"}),
    )
    .await
    .unwrap();
    assert!(out.contains("kept"), "{out}");
    drop(second);
    assert!(ends(&mut rig.daemon, Duration::from_secs(20)).await);
    assert_eq!(rig.server.sessions.open_count(), 0);
}

#[tokio::test]
async fn a_released_daemon_serves_its_clients_and_then_exits() {
    let limits = Limits {
        idle: Duration::from_secs(600),
        alone: Duration::from_secs(600),
    };
    let mut rig = rig("dm-rel", limits).await;
    let old = client(&rig.sock).await;
    let args = json!({"server": "dm-rel", "command": "sleep 2; echo finished"});
    let running = call(&old, "ssh_exec", args);
    let replace = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let asks = client(&rig.sock).await;
        daemon::release(&asks.peer).await.unwrap();
        // Again, as a second proxy may.
        daemon::release(&asks.peer).await.unwrap();
        assert!(broker::attach(&rig.sock, &Default::default())
            .await
            .is_none());
        let (server, dir) = owner("dm-new", 1);
        let new = start(server, &rig.sock, limits).await;
        let c = client(&rig.sock).await;
        let list = call(&c, "ssh_list_servers", json!({})).await.unwrap();
        assert!(
            list.contains("dm-new") && !list.contains("dm-rel"),
            "{list}"
        );
        new.abort();
        std::fs::remove_dir_all(dir).ok();
    };
    let (out, ()) = tokio::join!(running, replace);
    assert!(out.unwrap().contains("finished"));
    assert!(call(&old, "ssh_session_list", json!({})).await.is_ok());
    assert!(!ends(&mut rig.daemon, Duration::from_millis(500)).await);
    drop(old);
    assert!(ends(&mut rig.daemon, Duration::from_secs(40)).await);
}

#[tokio::test]
async fn a_daemon_that_lost_its_socket_exits_when_unused() {
    let limits = Limits {
        idle: Duration::from_secs(2),
        alone: Duration::from_secs(600),
    };
    let mut rig = rig("dm-lost", limits).await;
    let c = client(&rig.sock).await;
    // Another owner took the path.
    std::fs::remove_file(&rig.sock).unwrap();
    std::fs::write(&rig.sock, "").unwrap();
    assert!(!ends(&mut rig.daemon, Duration::from_millis(500)).await);
    assert!(call(&c, "ssh_session_list", json!({})).await.is_ok());
    drop(c);
    // At once, not after the idle limit.
    assert!(ends(&mut rig.daemon, Duration::from_millis(1500)).await);
    std::fs::remove_file(&rig.sock).ok();
}

#[tokio::test]
async fn the_audit_log_names_the_client_behind_the_proxy() {
    let rig = rig("dm-name", SHORT).await;
    let c = client(&rig.sock).await;
    daemon::introduce(&c.peer, "some-editor").await;
    let args = json!({"server": "dm-name", "command": "true"});
    call(&c, "ssh_exec", args).await.unwrap();
    let audit = std::fs::read_to_string(rig.dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains(r#""client":"some-editor""#), "{audit}");
}

#[test]
fn versions_compare_by_number_and_build() {
    for (older, newer) in [
        ("0.2.0", "0.3.0+0"),
        ("0.3.0+5", "0.3.0+10"),
        ("0.9.0+99", "0.10.0+1"),
        ("", "0.3.0+0"),
    ] {
        assert!(daemon::older(older, newer), "{older} {newer}");
        assert!(!daemon::older(newer, older), "{newer} {older}");
    }
    assert!(!daemon::older(crate::VERSION, crate::VERSION));
}
