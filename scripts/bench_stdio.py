"""Compare two local MCP servers without opening SSH connections (macOS/Linux)."""
import json
import os
from pathlib import Path
import signal
import statistics
import subprocess
import sys
import tempfile
import time


def request(proc, method, params, ident=None):
    msg = dict(jsonrpc="2.0", method=method, params=params)
    if ident is not None:
        msg["id"] = ident
    proc.stdin.write(json.dumps(msg).encode() + b"\n")
    proc.stdin.flush()
    if ident is None:
        return
    while True:
        reply = json.loads(proc.stdout.readline())
        if reply.get("id") == ident:
            if "error" in reply:
                raise RuntimeError(reply["error"])
            return reply["result"]


def rss(processes):
    time.sleep(1)
    pids = ",".join(str(p.pid) for p in processes)
    values = subprocess.check_output(["ps", "-o", "rss=", "-p", pids]).split()
    if len(values) != len(processes):
        raise RuntimeError("Server exited before RSS sampling")
    return sum(map(int, values)) / 1024


def batch(command):
    processes = []
    with tempfile.TemporaryDirectory(dir="/tmp") as home:
        env = dict(PATH=os.environ["PATH"], HOME=home, XDG_RUNTIME_DIR=home,
                   TMPDIR=home, SSH_MCP_INVENTORY=home + "/servers.toml")
        try:
            signal.alarm(30)
            for i in range(5):
                start = time.perf_counter()
                proc = subprocess.Popen(command, cwd=home, env=env,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
                processes.append(proc)
                request(proc, "initialize", dict(protocolVersion="2025-06-18",
                        capabilities={}, clientInfo=dict(name="bench", version="1")), 1)
                request(proc, "notifications/initialized", {})
                tools = request(proc, "tools/list", {}, 2)["tools"]
                if i == 0:
                    ms = (time.perf_counter() - start) * 1000
                    size = len(json.dumps(tools, ensure_ascii=False,
                                          separators=(",", ":")).encode())
                    single = rss(processes)
            return dict(ms=ms, one_mib=single, five_mib=rss(processes),
                        tools=len(tools), tool_bytes=size)
        finally:
            signal.alarm(0)
            for proc in processes:
                proc.stdin.close()
            for proc in processes:
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    rust, node = map(lambda arg: str(Path(arg).resolve(strict=True)), sys.argv[1:])
    commands = {"Rust": [rust], "Node": ["node", node]}
    samples = {name: [] for name in commands}
    for run in range(8):
        for name in list(commands)[::1 if run % 2 == 0 else -1]:
            row = batch(commands[name])
            print(run, name, json.dumps(row), flush=True)
            if run:
                samples[name].append(row)
    for name, rows in samples.items():
        print(name, {k: statistics.median(r[k] for r in rows) for k in rows[0]})
