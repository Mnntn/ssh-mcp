# ssh-mcp operator guide

[Overview](../README.md) · [Русский справочник](reference.ru.md)

## Tools

- **SSH:** `ssh_list_servers`, `ssh_connect`, `ssh_exec`, `ssh_upload_file`, `ssh_download_file`, `ssh_write_file`,
  `ssh_list_files`, `ssh_sync`, `ssh_disconnect`, `ssh_execute_group`, `ssh_host_key`
- **Server administration:** `vps_system_stats`, `vps_logs`, `vps_process`,
  `vps_file_read`, `vps_file_ops`, `vps_cron`, `vps_docker`, `ubuntu_service_control`,
  `vps_health_check`
- **Tunnels:** `ssh_tunnel_create`, `ssh_tunnel_list`, `ssh_tunnel_close`
- **Sessions:** `ssh_session_start`, `ssh_session_send`, `ssh_session_list`, `ssh_session_close`
- **Background jobs:** `ssh_job_start`, `ssh_job_status`, `ssh_job_cancel`, `ssh_job_list`
- **Postgres:** `db_list`, `db_query`, `db_dump` (see [Postgres](#postgres))

For tools targeting a single host, pass its name as `server`; the connection opens on
first use. `ssh_connect` is only for one-off hosts that are not configured.

On timeout, `ssh_exec` (and the `vps_*`/`ubuntu_*` tools) stop the remote command and
return an error that says whether it ended (see [Command results](#command-results)). `vps_docker` accepts an optional
`timeoutMs`. For operations that can run for minutes, use
[background jobs](#background-jobs).

## Skills (`skills/`)

- **vps-management** — safe-change discipline and standard workflows (patch + reboot,
  service recovery, long-running-operation polling).
- **vps-health-report** — a standardized HTML server health report (plus JSON sidecar
  and delta), driven by `vps_health_check`.

## Agents (`.claude/agents/`)

`vps-troubleshooter`, `deployment-runner`, `vps-health-reporter`.

## Configuration

- **Environment variable prefix:** `SSH_MCP_`. The old `SSHCONNECT_` names are still read
  as a fallback.
- **Host-key checking:** strict by default, against the known_hosts files of `ssh -G`
  and `~/.config/ssh-mcp/known_hosts` (`SSH_MCP_KNOWN_HOSTS` overrides the path). See the
  [Host keys](#host-keys) section below. The old `SSH_MCP_HOST_KEY_CHECK`, `SSHCONNECT_HOST_KEY_CHECK`
  and `VPS_HOST_KEY_CHECK` variables are gone.
- **SSH client config:** resolution is delegated to the local OpenSSH client —
  `ssh_connect` runs `ssh -G <host>` and uses the HostName, User, Port and IdentityFile
  it reports, so `Host`/`Match` blocks, `Include`s, wildcards, percent tokens,
  canonicalization and OpenSSH's own defaults (User = the local account, Port 22) all
  behave exactly as they do for `ssh` itself. Explicit arguments still win. With no
  `ssh` on PATH, only the local account name is inferred.
- **ProxyJump** from `~/.ssh/config` works in every tool, with several hosts too. The
  address, user and keys of a jump host come from its own `Host` block, a password from
  `SSH_MCP_<HOST>_PASSWORD`. Its host key is always checked strictly, whatever `host_key`
  the server has; add it with `ssh <jump host>` in a terminal. The policy of the target
  server applies; there is none for the jump host. With `ProxyCommand` the tools return an
  error; only `ssh_sync` supports it.
- **ssh-agent:** identities held by the agent are offered after any password and key file.
  On Unix the socket comes from `SSH_AUTH_SOCK`; on Windows the OpenSSH named pipe
  (`\\.\pipe\openssh-ssh-agent`) is used when that variable is unset. Pass
  `useAgent: false` to force a specific credential instead. RSA identities are signed
  with the strongest hash the server advertises, so agent auth also works against
  OpenSSH 8.8+, which rejects SHA-1 `ssh-rsa`.

## Inventory

The daemon reads `~/.config/ssh-mcp/servers.toml` or `SSH_MCP_INVENTORY`.
It reloads on a change in size or modification time. Check `ssh_list_servers`
after editing. A syntax error blocks named calls. An invalid server entry
can leave that server unavailable while others continue to work.

```toml
version = 1

[defaults]
mode = "readonly"
audit = true

[servers.web]
ssh_alias = "web-staging"
groups = ["staging"]
mode = "restricted"
allow_patterns = ['^hostname$', '^uptime$']

[servers.db]
host = "db.example.org"
user = "observer"
identity_file = "~/.ssh/id_ed25519"
```

A unique `ssh_alias` resolves to the same entry. A different alias pointing to
an inventory endpoint can be rejected with a hint to use the configured name.
Passwords and passphrases are forbidden in TOML. If needed, supply
`SSH_MCP_WEB_PASSWORD` or `SSH_MCP_WEB_PASSPHRASE` to the owner. Uppercase
the server name and replace punctuation with underscores.

### Server environment

Variables for the agent's commands on one server:

```toml
[servers.web.env]
KUBECONFIG = "/etc/rancher/k3s/k3s.yaml"
PATH = "$HOME/bin:$PATH"
```

They apply to `ssh_exec`, `ssh_execute_group`, sessions and background jobs.
`$NAME` and `${NAME}` are expanded on the server, other shell syntax is not.
The policy and the audit log see the command without them. Do not put secrets
here. `ssh_list_servers` shows the names only.

### Policy and audit

| Mode | Built-in read operations | Built-in writes | Shell commands |
| --- | --- | --- | --- |
| `readonly` | Allowed | Denied | Built-in denylist |
| `restricted` | Allowed | Require an allow rule where supported | Each segment must match an allow rule |
| `unrestricted` | Allowed | Allowed | Allowed |

Deny rules override allow rules for writes and commands. They also apply to
`db_list` and `db_query`. Start each allow regex with `^`. Use `$` for an exact match.
A restricted server still allows built-in reads, including file reads.
Use OS permissions to limit what the account can see.

With `confirm = "writes"`, eligible writes and shell commands outside the
allowlist prompt through MCP elicitation. A denial cannot be overridden by
confirmation. Missing client support, cancellation and a five-minute timeout
all cause refusal. Even a command like `hostname` can prompt.

Audit records go to `~/.local/state/ssh-mcp/audit.jsonl` by default.
Set `[audit].path` to relocate the file. A decision and its result share an ID.
Denied calls have only a decision. Output is omitted, but command text can
contain secrets. Redaction is best effort. Check `audit.error` in
`ssh_list_servers` because logging failures do not block operations.

## Host keys

The default `strict` mode rejects unknown, changed and revoked keys.
Use `ssh_host_key` with `action: "verify"` to check a named host.
Verify a new fingerprint through an independent channel before trusting it.
For planned rotation, check the file and line reported by the error.
The tool can only edit its own file. OpenSSH entries must be updated separately.

Per-server `accept-new` records a first key automatically. `accept-any`
disables verification, even for revoked keys. Neither is valid in defaults.
One-off connections always use strict checking. Hosts trusted only through
`@cert-authority` are unsupported.

## Groups and sessions

Example arguments for `ssh_execute_group` on a group containing several hosts:

```json
{"group":"staging","command":"uptime","strategy":"rolling","batchSize":2,"stopOnError":true}
```

The default is parallel execution. Use `sequential` or `rolling` to stop
before the next host or batch on error. Policy applies to each member separately.

For persistent working directories or variables, start a session, then pass
the returned `sessionId` to `ssh_session_send` and `ssh_session_close`.
A server can have five open sessions.
Each command is checked. Bash runs without a PTY. Commands that consume stdin
can swallow the completion marker. Open a new session after a timeout.

### Command results

Calls to one server run in parallel, each on its own channel of one
connection. Commands, SFTP and sessions share 9 channels; the tenth of the
`MaxSessions` default of sshd is for stopping commands. When all are busy, `ssh_exec` waits up to its `timeout`; the
error then says that the command was not sent. Connecting may take 20 seconds,
authentication 60.

- A command ended by a signal has `exit_code` 128 + the signal number and a
  note in stderr. `-1` means that the server closed the channel without a code.
- Of a stream over 200 KB only the first and last 100 KB come back, with a
  note between them. The `db_*` tools have no such limit.
- On a timeout every process of the command gets `SIGTERM`. The error says "it
  was stopped" only when none is left. Otherwise, after 3 seconds, it says "MAY
  STILL BE RUNNING", with the session number for `ps -s` when it is known. A process that left
  the session (`setsid`, a systemd service) goes on. On a server without
  `/proc` (macOS, BSD) only the process group of the shell is checked. Dropbear
  gives commands no session, so there ssh-mcp cannot stop them; the error says
  so. The `ssh_exec` error includes the
  output so far; the audit log does not.
- To find the processes, ssh-mcp puts one line before each command, which
  prints the process ID of the shell, and takes its output out of stderr. So
  the shell counts your first line as line 2. An account with a forced
  `command=` sees the line in `SSH_ORIGINAL_COMMAND`.
- Commands that do not stop keep their channels. When they get in the way,
  ssh-mcp opens a new connection. For an `adhoc-` one, call `ssh_disconnect`.
- A cancelled call also stops its command, and breaks its session. A client
  that only disconnects does not stop it.
- Stdin is empty.

## Background jobs

`ssh_job_start` runs a command apart from the SSH connection and returns a
`jobId`. The job survives a dropped connection and the end of the chat.
`ssh_job_status` with `waitSeconds` waits for its end; `ssh_job_cancel` stops
it with its child processes; `ssh_job_list` shows the jobs of a server.

- State is on the server in `~/.local/state/ssh-mcp/jobs`: the command, its
  output (stdout and stderr together, without a size limit) and the exit code.
  Starting a job removes jobs that ended over a week ago.
- The policy checks the command like `ssh_exec`. Status, list and cancel are
  allowed in every mode.
- The server needs `setsid` (util-linux, BusyBox) or `perl`.
- With `KillUserProcesses=yes` in `logind.conf`, systemd ends the jobs of a
  user who logs out. Set it to `no`, or list the user in `KillExcludeUsers`.
- `exited 0 (child processes still running)`: the command ended but left
  processes in the background. `ssh_job_cancel` stops them. It works only under
  the server name that started the job. A process that the command detached with
  `setsid`, or handed to systemd, is no longer a part of the job.

## Files

`ssh_write_file` writes text to a file on the server; `permissions`, `backup`
and `sudo` are optional. `ssh_upload_file` and `ssh_download_file` take a local
path that is absolute or starts with `~/`.

- The data is staged next to the target, its size is checked, then it is moved
  into place. A dropped connection leaves the old file as it was.
- An existing file keeps its mode, owner and group, and a symlink stays a
  symlink. The file gets a new inode, so a container that mounts this single
  file keeps the old content until it restarts.
- When the owner, group or ACL cannot be kept, or the file has a second hard
  link, it is rewritten in place instead, which is not atomic. If that fails, the error names a file on the
  server with the whole new content.
- The remote path of a write must not contain `..`.
- The account needs a POSIX `sh`. Uploads to an SFTP-only account go straight
  into the target file.
- The audit log gets the path and size, not the content.

## Tunnels and sync

`ssh_tunnel_create` supports local and remote forwarding and dynamic SOCKS5.
For example, forward a free loopback port to the database as seen from `web`:

```json
{"server":"web","type":"local","localPort":0,"remoteHost":"db","remotePort":5432}
```

Creating tunnels and pushing files require `unrestricted` mode. The example
inventory above will deny both. Close tunnels explicitly with `ssh_tunnel_close`.
Named hosts use dedicated tunnel connections that survive `ssh_disconnect`.

`ssh_sync` requires rsync on both ends. It uses system SSH and its host-key
settings. Start with a dry run. With `delete`, a pull can delete local files.

```json
{"server":"web","source":"remote:/srv/site/","destination":"local:~/site/","dryRun":true}
```

## Postgres

Add one of these tables to an existing inventory. Install the PostgreSQL
client utilities where the commands run.

```toml
[servers.db.postgres]
user = "observer"
database = "app"

[servers.web.postgres]
exec = "kubectl"
namespace = "data"
selector = "app=postgres,role=primary"
user = "observer"
database = "app"
```

Use a selector matching the intended pod or set `pod` instead.
Supply a password through `SSH_MCP_DB_PG_PASSWORD` for server `db` if needed.
`db_list` lists databases, or tables when given a database.
`db_query` accepts a single SELECT in a read-only transaction with a
50-second statement timeout and a default limit of 100 rows.
`db_dump` writes a new file to an absolute path on the remote host.
It requires unrestricted mode.

## Broker (multi-instance connection sharing)

One process, `ssh-mcp daemon`, holds the SSH connections, sessions and tunnels
of all clients ([ADR 0002](adr/0002-connection-daemon.md)). The process that a
client starts forwards `tools/call` to it, so a connection opened in one client
is usable from another, and closing a client breaks nothing for the others. The
first client starts the daemon. There is no service to install.

The daemon exits:

- after 10 minutes without clients, running calls, sessions and tunnels;
- after 12 hours without clients when sessions or tunnels are open. It closes
  them, also a tunnel that carries traffic;
- on `ssh-mcp daemon stop`. That closes sessions and tunnels and cuts running
  calls.

`ssh-mcp daemon status` shows its version, process ID, clients, running calls,
sessions and tunnels. Its log is `~/.local/state/ssh-mcp/daemon.log`.

**Upgrade.** Replace the binary; use a new file and `mv`, not a write into the
old one. The first client with the new version starts a new daemon. The old one
serves the clients it has until they leave, with their sessions and tunnels. New
clients do not see those. Versions up to 0.2.0 use another endpoint, so old and
new processes run side by side and share nothing.

**Environment.** The daemon keeps the environment of the client that started
it, with `SSH_MCP_INVENTORY` and `SSH_MCP_*_PASSWORD`. After a change there
close the old clients, run `ssh-mcp daemon stop`, then start new ones: an old
client would start the daemon with the old environment. When its ssh-agent is gone, it uses the `SSH_AUTH_SOCK`
of the client that connected last.

**Endpoint.**

- **Windows:** the named pipe `\\.\pipe\ssh-mcp-broker-v2`.
- **Linux/macOS:** the Unix socket `broker-v2.sock` in the directory `ssh-mcp-<uid>`
  under `$XDG_RUNTIME_DIR` (or the temp dir when it is unset). The directory is 0700 and
  must belong to the current user; the socket is 0600. If that path is longer than the
  `sun_path` limit (103 bytes on macOS), the directory is `/tmp/ssh-mcp-<uid>` instead.

**Failures.** If the daemon does not start (on Windows also when the client's job
forbids to leave it), the client's own process holds the
connections and serves the endpoint; they end with that client. The reason goes
to stderr. If there is no usable endpoint, each process works alone.

When the daemon is gone, the next call starts a new one. Connections, sessions
and tunnels of the old one are lost; a call that names a server opens its
connection again. A call is repeated once, and only if it never reached the old
daemon. If the daemon ended while the call was running, the result is unknown:
the call returns an error and is not repeated. Check the server state before you
run it again.

## Migrating from mcp-ssh-manager

1. Copy host definitions from `~/.ssh-manager/.env` to the inventory. Keep passwords out of TOML.
2. Check each fingerprint independently and run `ssh_host_key` with `action: "verify"`.
3. [Register ssh-mcp](../README.md), test `hostname` and remove the previous MCP entry once the new connection works.
4. If agents should only use MCP, restrict direct SSH access in the client and at the OS level.
