//! The real program: chats start one daemon, and it outlives them (ADR 0002).

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// A home directory and an endpoint of its own.
struct Place(PathBuf);

impl Place {
    fn new() -> Self {
        let id = format!("{:x}", std::process::id());
        #[cfg(unix)]
        let dir = PathBuf::from("/tmp").join(format!("smi-{id}"));
        #[cfg(windows)]
        let dir = std::env::temp_dir().join(format!("smi-{id}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_ssh-mcp"));
        c.env("HOME", &self.0)
            .env("XDG_RUNTIME_DIR", &self.0)
            .env(
                "SSH_MCP_PIPE",
                format!(r"\\.\pipe\ssh-mcp-test-{}", std::process::id()),
            )
            .env_remove("RUST_LOG");
        c
    }

    fn daemon(&self, what: &str) -> (bool, String) {
        let out = self.command().args(["daemon", what]).output().unwrap();
        eprint!("{}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        (out.status.success(), text)
    }

    fn status(&self) -> Value {
        let (ok, text) = self.daemon("status");
        assert!(ok, "{text}");
        serde_json::from_str(&text).unwrap()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.daemon("stop");
        let log = self.0.join(".local/state/ssh-mcp/daemon.log");
        eprintln!("{}", std::fs::read_to_string(log).unwrap_or_default());
        std::fs::remove_dir_all(&self.0).ok();
    }
}

struct Chat {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
}

impl Drop for Chat {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Chat {
    fn start(place: &Place) -> Self {
        let mut child = place
            .command()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let out = BufReader::new(child.stdout.take().unwrap());
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let mut chat = Self {
            child,
            stdin,
            lines,
        };
        chat.send(
            json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test-chat", "version": "0"}}}),
        );
        chat
    }

    fn send(&mut self, v: Value) {
        writeln!(self.stdin.as_mut().unwrap(), "{v}").unwrap();
    }

    fn answer(&self, id: u64) -> Value {
        loop {
            let line = self
                .lines
                .recv_timeout(Duration::from_secs(30))
                .expect("an answer");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v["id"] == id {
                return v;
            }
        }
    }

    fn ready(&mut self) {
        self.answer(0);
        self.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    }

    fn list_sessions(&mut self, id: u64) {
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "ssh_session_list", "arguments": {}}}));
        let v = self.answer(id);
        assert_eq!(v["result"]["content"][0]["text"], "[]", "{v}");
    }
}

#[test]
fn chats_share_one_daemon_that_outlives_them() {
    let place = Place::new();
    assert!(!place.daemon("status").0);

    // Two chats at once start one daemon.
    let (mut a, mut b) = (Chat::start(&place), Chat::start(&place));
    a.ready();
    b.ready();
    a.list_sessions(1);
    b.list_sessions(1);
    let status = place.status();
    let pid = status["pid"].clone();
    assert_eq!(status["daemon"], true, "{status}");
    // The third client is the status command.
    assert_eq!(status["clients"], 3, "{status}");
    assert!(pid != a.child.id() && pid != b.child.id());

    // The chat's end, by force, does not touch the daemon.
    drop(a);
    b.list_sessions(2);
    assert_eq!(place.status()["pid"], pid);

    // Nor does it hold the pipes of a chat that ended: the reader sees EOF.
    b.stdin = None;
    let end = Instant::now() + Duration::from_secs(20);
    while b.lines.recv_timeout(Duration::from_millis(100))
        != Err(mpsc::RecvTimeoutError::Disconnected)
    {
        assert!(Instant::now() < end, "stdout of an ended chat stays open");
    }
    let _ = b.child.wait();
    assert_eq!(place.status()["pid"], pid);

    // A chat finds a new daemon when its own is gone.
    let mut c = Chat::start(&place);
    c.ready();
    c.list_sessions(1);
    let (ok, text) = place.daemon("stop");
    assert!(ok && text.contains("stopped"), "{text}");
    c.list_sessions(2);
    let new = place.status();
    assert!(new["pid"] != pid && new["daemon"] == true, "{new}");
}
