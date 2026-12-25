# ssh-mcp

**English** · [Русский](README.ru.md) · [Operator guide](docs/reference.md) · [Benchmarks](docs/benchmarks.md)

Give an AI agent access to Linux servers over SSH through the [Model Context Protocol](https://modelcontextprotocol.io/). The agent can ask for logs, run a command on a group of hosts, or query PostgreSQL by server name. You choose the SSH account and the policy for each host.

> “Check disk usage on every staging server. If any filesystem is over 90% full, show me the largest log files. Leave the files in place.”

For this task the agent can discover the `staging` group with `ssh_list_servers` and run `df -h` through `ssh_execute_group`. Each host gets its own policy decision, exit status and output.

## Why this project exists

We used [mcp-ssh-manager](https://github.com/bvisible/mcp-ssh-manager) with multiple coding agents. Each stdio client started another Node.js process and maintained its own SSH connections. Even idle agents had a measurable cost. We also wanted every client to check the same host keys and apply the same rules before running a command.

We forked [SSH-Connect](https://github.com/mixelpixx/SSH-Connect), a Rust MCP server with a local connection broker. We kept the broker and focused the fork on Linux administration. The first process owns the SSH connections. Other processes forward calls to it. The owner resolves the inventory, checks policy and records decisions. Each client still starts a process.

## How it compares with Node.js

Medians from seven runs on an Apple M3 Pro, macOS 26.4.1. Both servers advertised their default tools. No SSH connections were open.

| Measurement | ssh-mcp | mcp-ssh-manager 3.7.0 |
| --- | ---: | ---: |
| One process, RSS | 9.4 MiB | 89.3 MiB |
| Five live processes, summed RSS | 48.5 MiB | 445.0 MiB |
| Launch to first tool list | 11.4 ms | 146.7 ms |
| Tools advertised | 29 | 37 |
| Tool definitions, compact JSON | 25,451 bytes | 39,873 bytes |

With five clients, summed RSS was **89% lower**. Shared memory can be counted more than once. Startup time matters when opening sessions. It tells you little about how long a remote command will take.

The Node.js project has dedicated backup scheduling, deployment, hooks and database import tools. Keep those workflows in mind before migrating. It can also advertise a smaller tool set. [See the method, full results and feature comparison](docs/benchmarks.md).

## Quick start

### 1. Build the server

Install stable Rust, a C compiler for `ring` and the OpenSSH client for SSH configuration lookup.

```sh
git clone https://github.com/Mnntn/ssh-mcp.git
cd ssh-mcp
cargo build --release --locked
```

The binary is `target/release/ssh-mcp` (`ssh-mcp.exe` on Windows). It speaks MCP over stdio. Your MCP client starts it.

### 2. Choose a host

If you already use OpenSSH aliases, you can start without an inventory. To add a group and a shorter name, create `~/.config/ssh-mcp/servers.toml`. Replace `web-staging` with an existing alias from `~/.ssh/config`.

```toml
version = 1

[defaults]
mode = "readonly"
host_key = "strict"

[servers.web]
ssh_alias = "web-staging"
groups = ["staging"]
```

Use a low-privilege account and a key file or SSH agent. Check the host fingerprint through a trusted channel before adding it to `known_hosts`. Strict mode rejects unknown, changed and revoked keys.

### 3. Register with your client

For Claude Code, run this from the repository root on macOS or Linux.

```sh
claude mcp add ssh-mcp --scope user -- "$PWD/target/release/ssh-mcp"
```

For clients using `mcpServers`, replace the example path with the absolute path to the binary.

```json
{
  "mcpServers": {
    "ssh-mcp": {
      "command": "/absolute/path/to/ssh-mcp/target/release/ssh-mcp"
    }
  }
}
```

### 4. Check the connection

Call `ssh_list_servers` and check that `web` has no configuration errors. Then call `ssh_exec` with these arguments.

```json
{"server":"web","command":"hostname"}
```

Expect the remote hostname and exit code 0. Named servers connect on first use. Reserve `ssh_connect` for one-off hosts.

## Access and audit

- **`readonly`** is the default. It blocks built-in writes and checks shell commands against a denylist.
- **`restricted`** requires allow rules for shell commands and supported writes. Built-in reads remain available.
- **`unrestricted`** permits writes. Use `deny_patterns` for explicit exclusions and `confirm = "writes"` to request human approval through a compatible MCP client.

These rules help prevent mistakes. An agent with local shell access may be able to edit its own inventory or use SSH directly. Enforce access limits on the server. Review decisions in `~/.local/state/ssh-mcp/audit.jsonl`. Command text may contain sensitive data.

## Explore the tools

| Task | Start with |
| --- | --- |
| Check services, containers and logs | `vps_health_check`, `vps_docker`, `vps_logs` |
| Keep a working directory between commands | `ssh_session_start`, `ssh_session_send` |
| Run a long command in the background | `ssh_job_start`, `ssh_job_status` |
| Write text to a server file | `ssh_write_file` |
| Transfer files or preview a sync | `ssh_upload_file`, `ssh_download_file`, `ssh_sync` |
| Forward a port or open a SOCKS5 proxy | `ssh_tunnel_create`, `ssh_tunnel_close` |
| Inspect PostgreSQL on a host or in Kubernetes | `db_list`, `db_query`, `db_dump` |

The [operator guide](docs/reference.md) covers all 29 tools, [Postgres](docs/reference.md#postgres), configuration and broker recovery. The repository also includes [skills](skills/) and [Claude agents](.claude/agents/).

Run `cargo test --locked --bin ssh-mcp` to test locally. [MIT license](LICENSE).
