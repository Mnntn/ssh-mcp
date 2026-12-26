"""Stdio test driver for confirmation through MCP elicitation (#18).

Usage: python3 -I scripts/elicit_driver.py <binary> <short-workdir>
The workdir path must be short: it holds the broker's Unix socket (macOS
limits socket paths to 104 bytes). `mktemp -d` is fine.

Starts the real binary for each client (same XDG_RUNTIME_DIR, so one daemon) with a
test inventory: server `uw`, unrestricted, confirm = "writes", address
127.0.0.1:1 (nothing listens there). Checks:
  (a) the client that started the daemon: accept passes the policy, decline and cancel refuse;
  (b) the same with a second client, and a client without elicitation
      gets "unsupported".
"Passes the policy" shows as an SSH connect error to 127.0.0.1:1: no SSH
connection is ever made. The audit log goes to the workdir.
"""
import json, os, subprocess, sys, threading, queue, time

BIN, WORK = sys.argv[1], sys.argv[2]
os.makedirs(WORK, exist_ok=True)
INV = os.path.join(WORK, "servers.toml")
with open(INV, "w") as f:
    f.write(f"""version = 1
[audit]
path = "{os.path.join(WORK, 'audit.jsonl')}"

[servers.uw]
host = "127.0.0.1"
port = 1
user = "nobody"
use_agent = false
mode = "unrestricted"
confirm = "writes"
allow_patterns = ['^uptime$']
""")
ENV = dict(os.environ, XDG_RUNTIME_DIR=WORK, SSH_MCP_INVENTORY=INV, RUST_LOG="info",
           SSH_MCP_PIPE=rf"\\.\pipe\ssh-mcp-driver-{os.getpid()}")


class Client:
    def __init__(self, name, elicit=True):
        self.name = name
        self.p = subprocess.Popen([BIN], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=open(os.path.join(WORK, f"{name}.log"), "w"), env=ENV, text=True)
        self.q = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        self.next = 1
        self.seen = []
        caps = {"elicitation": {"form": {}}} if elicit else {}
        r = self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": caps,
                                        "clientInfo": {"name": "driver", "version": "0"}})
        assert "result" in r, r
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _read(self):
        for line in self.p.stdout:
            self.q.put(json.loads(line))

    def send(self, m):
        self.p.stdin.write(json.dumps(m) + "\n")
        self.p.stdin.flush()

    def request(self, method, params, answer=None):
        rid = self.next
        self.next += 1
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        while True:
            m = self.q.get(timeout=20)
            if m.get("id") == rid and "method" not in m:
                return m
            if m.get("method") == "elicitation/create":
                self.seen.append(m["params"])
                self.send({"jsonrpc": "2.0", "id": m["id"], "result": {"action": answer}})

    def call(self, answer):
        r = self.request("tools/call", {"name": "ssh_exec", "arguments": {"server": "uw", "command": "echo hi"}}, answer)
        res = r.get("result") or {}
        text = " ".join(c.get("text", "") for c in res.get("content", [])) or json.dumps(r.get("error"))
        return text

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=10)


fails = 0


def check(label, cond, detail):
    global fails
    print(("PASS " if cond else "FAIL ") + label + " :: " + detail[:160])
    fails += 0 if cond else 1


def scenario(tag, c):
    t = c.call("accept")
    check(f"{tag} accept passes the policy", "policy:" not in t and "127.0.0.1:1" in t, t)
    m = c.seen[-1] if c.seen else {}
    check(f"{tag} form with empty schema", m.get("mode", "form") == "form"
          and m.get("requestedSchema") == {"type": "object", "properties": {}}, json.dumps(m))
    t = c.call("decline")
    check(f"{tag} decline refuses", "policy: uw" in t and "отклонил" in t, t)
    t = c.call("cancel")
    check(f"{tag} cancel refuses", "отменено" in t, t)
    check(f"{tag} message names server and command",
          m.get("message", "").startswith("[ssh-mcp] uw (unrestricted, confirm=writes)\nssh_exec: echo hi\n"),
          m.get("message", ""))
    ids = [s["message"].split("Запрос ")[-1] for s in c.seen]
    check(f"{tag} unique request IDs", len(set(ids)) == len(ids) == 3, str(ids))


owner = Client("owner")
time.sleep(0.5)
proxy = Client("proxy")
plain_owner = None
try:
    scenario("(a) first client", owner)
    scenario("(b) proxy", proxy)
    plain = Client("proxy-noelicit", elicit=False)
    t = plain.call("accept")
    check("(b) proxy, client without elicitation -> unsupported", "не поддерживает" in t, t)
    check("(b) no request reached that client", plain.seen == [], str(plain.seen))
    plain.close()
finally:
    proxy.close()
    owner.close()
    subprocess.run([BIN, "daemon", "stop"], env=ENV, stdout=subprocess.DEVNULL)

audit = [json.loads(l) for l in open(os.path.join(WORK, "audit.jsonl"))]
decisions = sorted({a["decision"] for a in audit if a["phase"] == "decision"})
check("audit has every outcome", decisions == ["cancelled", "confirmed", "declined", "unsupported"], str(decisions))
logs = open(os.path.join(WORK, "proxy.log")).read()
check("proxy process really was a proxy", "PROXY to existing broker" in logs, "")
sys.exit(1 if fails else 0)
