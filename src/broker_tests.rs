//! Broker re-election (issue #20) and the socket's permissions, in one
//! process: every "process" is an `SshMcpServer` with its own inventory, and
//! the broker socket lives in a temporary directory. No test touches the
//! broker of a real ssh-mcp on this machine.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rmcp::model::{
    CallToolRequestParams, ClientCapabilities, CreateElicitationRequestParams,
    CreateElicitationResult, ElicitationCapability, FormElicitationCapability, Implementation,
    InitializeRequestParams,
};
use rmcp::service::{RequestContext, RunningService};
use rmcp::{ClientHandler, ErrorData, RoleClient, ServiceExt};
use serde_json::{json, Value};

use crate::broker::{self, Election, ProxyLink};
use crate::server::{ServerRole, SshMcpServer};

/// One simulated ssh-mcp process.
struct Proc {
    server: SshMcpServer,
    /// Its own inventory file; `ssh_list_servers` prints the path, so the
    /// answer shows which process ran the call.
    inventory: PathBuf,
    audit: PathBuf,
}

/// A temporary directory with a short path, so the socket fits `sun_path`.
fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "smb-{tag}-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A process with a readonly server `ro` and a server `ask` that asks for
/// confirmation of writes. Neither is ever connected to.
fn process(dir: &Path, name: &str) -> Proc {
    let own = dir.join(name);
    std::fs::create_dir_all(&own).unwrap();
    let audit = own.join("audit.jsonl");
    let inventory = own.join("servers.toml");
    std::fs::write(
        &inventory,
        format!(
            "[audit]\npath = {:?}\n\n\
             [servers.ro]\nhost = \"127.0.0.1\"\nport = 1\nuser = \"t\"\nuse_agent = false\nmode = \"readonly\"\n\n\
             [servers.ask]\nhost = \"127.0.0.1\"\nport = 1\nuser = \"t\"\nuse_agent = false\nmode = \"unrestricted\"\nconfirm = \"writes\"\n",
            audit.display().to_string()
        ),
    )
    .unwrap();
    let cfg = own.join("ssh_config");
    std::fs::write(&cfg, "").unwrap();
    let mut server = SshMcpServer::with_paths(inventory.clone(), Some(cfg));
    server.known_hosts = crate::known_hosts::Store {
        own: own.join("known_hosts"),
        legacy: Vec::new(),
    };
    Proc {
        server,
        inventory,
        audit,
    }
}

/// Make `p` the owner at `sock`. The returned task is the owner: aborting it
/// closes the socket and every proxy connection, as when the process exits.
async fn start_owner(p: &Proc, sock: &Path) -> tokio::task::JoinHandle<()> {
    let Election::Owner(listener) = broker::elect_at(sock.to_path_buf(), None).await else {
        panic!("expected to become the owner");
    };
    tokio::spawn(crate::daemon::serve(listener, p.server.clone(), None))
}

/// Make `p` a proxy at `sock` and return its link.
async fn start_proxy(p: &mut Proc, sock: &Path) -> Arc<ProxyLink> {
    let Election::Proxy(link) = broker::elect_at(sock.to_path_buf(), None).await else {
        panic!("expected to become a proxy");
    };
    p.server.role = ServerRole::Proxy(link.clone());
    link
}

/// The MCP client of a process (its stdio side). With `block`, it never
/// answers a confirmation request and counts it instead.
#[derive(Clone, Default)]
struct Client {
    block: bool,
    asked: Arc<AtomicUsize>,
}

impl ClientHandler for Client {
    fn get_info(&self) -> rmcp::model::ClientInfo {
        let mut caps = ClientCapabilities::default();
        caps.elicitation = Some(ElicitationCapability {
            form: Some(FormElicitationCapability::default()),
            url: None,
        });
        InitializeRequestParams::new(caps, Implementation::new("client", "0"))
    }

    async fn create_elicitation(
        &self,
        _request: CreateElicitationRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<CreateElicitationResult, ErrorData> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if self.block {
            std::future::pending::<()>().await;
        }
        Ok(CreateElicitationResult::new(
            rmcp::model::ElicitationAction::Decline,
        ))
    }
}

async fn connect(p: &Proc, client: Client) -> RunningService<RoleClient, Client> {
    let (a, b) = tokio::io::duplex(1 << 16);
    let server = p.server.clone();
    tokio::spawn(async move {
        let running = server.serve(a).await.unwrap();
        let _ = running.waiting().await;
    });
    client.serve(b).await.unwrap()
}

async fn call(
    c: &RunningService<RoleClient, Client>,
    tool: &'static str,
    args: Value,
) -> Result<String, String> {
    let req = CallToolRequestParams::new(tool).with_arguments(args.as_object().unwrap().clone());
    match c.peer().call_tool(req).await {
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

/// The inventory path that answered `ssh_list_servers`.
async fn who_answers(c: &RunningService<RoleClient, Client>) -> String {
    let text = call(c, "ssh_list_servers", json!({})).await.unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    v["inventory"]["path"].as_str().unwrap().to_string()
}

/// Wait until every link has seen its owner's socket close.
async fn wait_owner_gone(links: &[&Arc<ProxyLink>]) {
    for link in links {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !link.owner_gone().await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the proxy did not notice that the owner is gone");
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test]
async fn proxy_takes_over_when_the_owner_exits() {
    let dir = temp_dir("takeover");
    let sock = dir.join("b").join("broker-v1.sock");
    let a = process(&dir, "a");
    let mut b = process(&dir, "b");
    let owner = start_owner(&a, &sock).await;
    let link = start_proxy(&mut b, &sock).await;
    let client = connect(&b, Client::default()).await;

    // Forwarded: the owner's inventory answers.
    assert_eq!(
        who_answers(&client).await,
        a.inventory.display().to_string()
    );

    owner.abort();
    wait_owner_gone(&[&link]).await;

    // The next call goes through: B elected itself and runs it locally.
    assert_eq!(
        who_answers(&client).await,
        b.inventory.display().to_string()
    );
    assert!(link.is_owner().await);

    // B has the owner state of a fresh start: an empty, working session
    // registry.
    let sessions = call(&client, "ssh_session_list", json!({})).await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&sessions).unwrap(), json!([]));
    let gone = call(&client, "ssh_session_close", json!({"sessionId": "nope"}))
        .await
        .unwrap_err();
    assert!(gone.contains("no session 'nope'"), "{gone}");

    // B checks the policy itself, through guarded_call, and audits it.
    let denied = call(
        &client,
        "ssh_exec",
        json!({"server": "ro", "command": "rm -f /tmp/x"}),
    )
    .await
    .unwrap_err();
    assert!(denied.starts_with("policy: ro (readonly)"), "{denied}");
    let audit = std::fs::read_to_string(&b.audit).unwrap();
    let decided = audit
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .any(|l| l["phase"] == "decision" && l["client"] == "client" && l["server"] == "ro");
    assert!(decided, "{audit}");
    assert!(!a.audit.exists() || !std::fs::read_to_string(&a.audit).unwrap().contains("rm -f"));

    // The socket B now serves is private, and a new process attaches to it.
    assert_eq!(mode(&sock), 0o600);
    assert_eq!(mode(sock.parent().unwrap()), 0o700);
    let mut c = process(&dir, "c");
    start_proxy(&mut c, &sock).await;
    let client_c = connect(&c, Client::default()).await;
    assert_eq!(
        who_answers(&client_c).await,
        b.inventory.display().to_string()
    );
}

#[tokio::test]
async fn two_proxies_elect_exactly_one_new_owner() {
    let dir = temp_dir("two");
    let sock = dir.join("b").join("broker-v1.sock");
    let a = process(&dir, "a");
    let mut b = process(&dir, "b");
    let mut c = process(&dir, "c");
    let owner = start_owner(&a, &sock).await;
    let link_b = start_proxy(&mut b, &sock).await;
    let link_c = start_proxy(&mut c, &sock).await;
    let client_b = connect(&b, Client::default()).await;
    let client_c = connect(&c, Client::default()).await;

    owner.abort();
    wait_owner_gone(&[&link_b, &link_c]).await;

    // Both call at once, so both run the election.
    let (from_b, from_c) = tokio::join!(who_answers(&client_b), who_answers(&client_c));
    let owners = [link_b.is_owner().await, link_c.is_owner().await];
    assert_eq!(owners.iter().filter(|o| **o).count(), 1, "{owners:?}");
    let winner = if owners[0] { &b } else { &c };
    assert_eq!(from_b, winner.inventory.display().to_string());
    assert_eq!(from_c, winner.inventory.display().to_string());
}

#[tokio::test]
async fn a_call_cut_off_by_the_owner_exit_is_not_repeated() {
    let dir = temp_dir("unknown");
    let sock = dir.join("b").join("broker-v1.sock");
    let a = process(&dir, "a");
    let mut b = process(&dir, "b");
    let owner = start_owner(&a, &sock).await;
    let link = start_proxy(&mut b, &sock).await;
    let human = Client {
        block: true,
        ..Default::default()
    };
    let client = connect(&b, human.clone()).await;

    // The owner holds the call while it waits for the confirmation.
    let peer = client.peer().clone();
    let pending = tokio::spawn(async move {
        let req = CallToolRequestParams::new("ssh_exec").with_arguments(
            json!({"server": "ask", "command": "touch /tmp/x"})
                .as_object()
                .unwrap()
                .clone(),
        );
        peer.call_tool(req).await
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while human.asked.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the owner did not ask for confirmation");

    // rmcp drains in-flight handlers for up to 2 s (cancelled owner) and
    // 5 s (the proxy's pending confirmation) before it closes, so the error
    // takes about 7 s here.
    owner.abort();
    let err = match pending.await.unwrap() {
        Ok(r) => panic!("expected an error, got {r:?}"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("result is unknown"), "{err}");
    // Not repeated: B, the new owner, never asked again.
    assert_eq!(human.asked.load(Ordering::SeqCst), 1);
    assert!(!link.is_owner().await);

    // The next call elects B and runs.
    assert_eq!(
        who_answers(&client).await,
        b.inventory.display().to_string()
    );
    assert!(link.is_owner().await);
}

#[test]
fn the_socket_directory_and_socket_are_private() {
    let dir = temp_dir("perm");
    let private = dir.join("p");
    // An existing directory that others can read is tightened.
    std::fs::create_dir(&private).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o755)).unwrap();
    broker::private_dir(&private).unwrap();
    assert_eq!(mode(&private), 0o700);

    let sock = private.join("broker-v1.sock");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _listener = rt.block_on(async { broker::bind_private(&sock).unwrap() });
    assert_eq!(mode(&sock), 0o600);

    // A symlink in place of the directory is refused.
    let link = dir.join("l");
    std::os::unix::fs::symlink(&private, &link).unwrap();
    assert!(broker::private_dir(&link).is_err());
}

#[test]
fn a_long_socket_path_moves_to_tmp() {
    let base = PathBuf::from(format!("/var/{}", "x".repeat(150)));
    let path = broker::socket_path_in(&base, 501).unwrap();
    assert_eq!(path, PathBuf::from("/tmp/ssh-mcp-501/broker-v2.sock"));

    let short = PathBuf::from("/run/user/501");
    assert_eq!(
        broker::socket_path_in(&short, 501).unwrap(),
        PathBuf::from("/run/user/501/ssh-mcp-501/broker-v2.sock")
    );
}
