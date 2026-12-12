"""Stdio test driver for broker re-election (#20).

Usage: python3 -I scripts/reelect_driver.py <binary> <short-workdir>
The workdir holds XDG_RUNTIME_DIR, so the broker socket lands in
<workdir>/ssh-mcp-<uid>/; keep it short (`mktemp -d` is fine). No SSH server
is contacted: the only tool called is ssh_list_servers.

Starts the real binary twice with the same XDG_RUNTIME_DIR and a different
SSH_MCP_INVENTORY each: A becomes the owner, B a proxy. ssh_list_servers
prints the inventory path, so the answer shows which process ran it.
  1. via B: answered by A (forwarded);
  2. kill A (SIGTERM), then via B again: the call passes and B answers
     itself; B's log says it took over;
  3. the socket is 0600 and its directory 0700;
  4. a new process C becomes a proxy of B.
"""
import json, os, queue, signal, stat, subprocess, sys, threading, time

BIN, WORK = sys.argv[1], sys.argv[2]
os.makedirs(WORK, exist_ok=True)
RUNTIME = os.path.join(WORK, "run")
os.makedirs(RUNTIME, mode=0o700, exist_ok=True)


def inventory(name):
    path = os.path.join(WORK, f"{name}.toml")
    with open(path, "w") as f:
        f.write(f"""version = 1
[audit]
path = "{os.path.join(WORK, name + '-audit.jsonl')}"

[servers.{name}-only]
host = "127.0.0.1"
port = 1
user = "nobody"
use_agent = false
mode = "readonly"
""")
    return path


class Proc:
    def __init__(self, name):
        self.name = name
        self.inv = inventory(name)
        env = dict(os.environ, XDG_RUNTIME_DIR=RUNTIME, SSH_MCP_INVENTORY=self.inv, RUST_LOG="info")
        self.log = os.path.join(WORK, f"{name}.log")
        self.p = subprocess.Popen([BIN], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=open(self.log, "w"), env=env, text=True)
        self.q = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        self.next = 1
        r = self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                        "clientInfo": {"name": "driver", "version": "0"}})
        assert "result" in r, r
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _read(self):
        for line in self.p.stdout:
            self.q.put(json.loads(line))

    def send(self, m):
        self.p.stdin.write(json.dumps(m) + "\n")
        self.p.stdin.flush()

    def request(self, method, params):
        rid = self.next
        self.next += 1
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        while True:
            m = self.q.get(timeout=30)
            if m.get("id") == rid and "method" not in m:
                return m

    def who_answers(self):
        r = self.request("tools/call", {"name": "ssh_list_servers", "arguments": {}})
        res = r.get("result")
        assert res and not res.get("isError"), r
        return json.loads(res["content"][0]["text"])["inventory"]["path"]

    def log_text(self):
        with open(self.log) as f:
            return f.read()

    def stop(self):
        if self.p.poll() is None:
            self.p.stdin.close()
            try:
                self.p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.p.kill()


def check(ok, what):
    print(("PASS " if ok else "FAIL ") + what)
    if not ok:
        raise SystemExit(1)


a = Proc("a")
time.sleep(0.3)
b = Proc("b")
c = None
try:
    check("BROKER OWNER" in a.log_text(), "A is the owner")
    check("PROXY to existing broker" in b.log_text(), "B is a proxy")
    check(b.who_answers() == a.inv, "via B, A answers ssh_list_servers")

    os.kill(a.p.pid, signal.SIGTERM)
    a.p.wait(timeout=5)
    check(True, f"A killed (exit {a.p.returncode})")

    check(b.who_answers() == b.inv, "via B after the kill: the call passes, B answers itself")
    check("took over as BROKER OWNER" in b.log_text(), "B's log: took over as owner")

    sock_dir = os.path.join(RUNTIME, f"ssh-mcp-{os.getuid()}")
    sock = os.path.join(sock_dir, "broker-v1.sock")
    check(stat.S_IMODE(os.stat(sock).st_mode) == 0o600, "socket mode 0600")
    check(stat.S_IMODE(os.stat(sock_dir).st_mode) == 0o700, "socket directory mode 0700")

    c = Proc("c")
    check("PROXY to existing broker" in c.log_text(), "C is a proxy")
    check(c.who_answers() == b.inv, "via C, B answers")
    print("ALL PASS")
finally:
    for p in (a, b, c):
        if p:
            p.stop()
