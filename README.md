# ssh-mcp

Форк [mixelpixx/SSH-Connect](https://github.com/mixelpixx/SSH-Connect): MCP-сервер на Rust для работы агентов с серверами по SSH. Мы адаптируем его под администрирование своих серверов и прода, вместо Node-версии [mcp-ssh-manager](https://github.com/bvisible/mcp-ssh-manager).

Что уже сделано относительно оригинала:

- убрали Telnet, Serial, инструменты для сетевого оборудования и ненужные серверные инструменты (nginx, certbot, ufw, mysql, redis, обновление пакетов, деплой сайта);
- переименовали крейт, бинарник и префикс переменных окружения (`SSHCONNECT_` → `SSH_MCP_`).

Что ещё планируем (план в issues репозитория):

- имя сервера работает как ID соединения, сервер подключается сам при первом вызове;
- политика `readonly` и `restricted`, журнал аудита, строгая проверка host key по умолчанию;
- переносим из mcp-ssh-manager туннели, группы серверов, сессии с состоянием, Postgres и rsync.

Замер 11.12.2026 на macOS arm64: процесс-владелец с открытым соединением занимает 10,7 МБ RSS, прокси брокера 9,6 МБ. Node-версия mcp-ssh-manager 3.7.0 на той же работе заняла 93,2 МБ.

Папка `reference/mcp-ssh-manager-3.7.0/` содержит исходник mcp-ssh-manager (MIT). По нему мы переносим недостающие инструменты.

Ниже — README оригинала, сокращённый под оставшиеся инструменты.

---

# ssh-mcp

A Rust [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server for
administering Linux servers over **SSH**, with a set of bundled skills and agents.

Each command runs on its own SSH channel and reports an exit code. File transfer uses
SFTP. Optional trust-on-first-use host-key checking is available. A broker (Windows
named pipe / Unix domain socket) lets multiple MCP clients share one set of live
connections.

Built on the `rmcp` MCP SDK. SSH is pure Rust via `russh` (no OpenSSL/C dependency).

**Download:** prebuilt binaries for Linux, macOS, and Windows are on the
[Releases page](https://github.com/mixelpixx/SSH-Connect/releases/latest) — no Rust
toolchain required to run them.

## Tools

- **SSH:** `ssh_connect`, `ssh_exec`, `ssh_upload_file`, `ssh_download_file`,
  `ssh_list_files`, `ssh_disconnect`
- **Server administration:** `vps_system_stats`, `vps_logs`, `vps_process`,
  `vps_file_read`, `vps_file_ops`, `vps_cron`, `vps_docker`, `ubuntu_service_control`,
  `vps_health_check`

Connect first with `ssh_connect`, then pass the returned connection id to the other tools.

On timeout, `ssh_exec` (and the `vps_*`/`ubuntu_*` tools) return an error and make a
best-effort attempt to terminate the remote command. The attempt is not guaranteed —
OpenSSH may ignore a signal on a non-PTY exec channel. `vps_docker` accepts an optional
`timeoutMs`. For operations that can run for minutes, run them detached and poll a log
file rather than relying on a long timeout (see the `vps-management` skill).

## Skills (`skills/`)

- **vps-management** — safe-change discipline and standard workflows (patch + reboot,
  service recovery, long-running-operation polling).
- **vps-health-report** — a standardized HTML server health report (plus JSON sidecar
  and delta), driven by `vps_health_check`.

## Agents (`.claude/agents/`)

`vps-troubleshooter`, `deployment-runner`, `vps-health-reporter`.

## Build

Requires a recent stable Rust toolchain. Rust dependencies (including `rmcp = "1.8"`
from crates.io) are fetched by Cargo. No system packages are needed on any platform.

```sh
cargo build --release
# Binary: target/release/ssh-mcp  (ssh-mcp.exe on Windows)
```

Prebuilt binaries for Linux, macOS, and Windows are attached to every tagged release on
the [Releases page](https://github.com/mixelpixx/SSH-Connect/releases/latest) (produced
by the `release` GitHub Actions workflow).

## Register with an MCP client

Claude Code:

```sh
claude mcp add ssh-mcp --scope user -- /path/to/ssh-mcp/target/release/ssh-mcp
```

Or in an MCP settings file:

```json
{
  "mcpServers": {
    "ssh-mcp": {
      "command": "/path/to/ssh-mcp/target/release/ssh-mcp"
    }
  }
}
```

The server speaks MCP over stdio; all logging goes to stderr (set `RUST_LOG=info` to see
broker/role messages).

## Configuration

- **Environment variable prefix:** `SSH_MCP_`. The old `SSHCONNECT_` names are still read
  as a fallback.
- **Host-key checking:** accepts any key by default. Set `SSH_MCP_HOST_KEY_CHECK=tofu`
  (the old `SSHCONNECT_HOST_KEY_CHECK` and `VPS_HOST_KEY_CHECK` are also accepted) to
  enable trust-on-first-use against `~/.ssh-mcp/known_hosts`, which refuses a later key
  mismatch. If only the old `~/.ssh-connect/known_hosts` exists, it is used instead.
- **SSH client config:** resolution is delegated to the local OpenSSH client —
  `ssh_connect` runs `ssh -G <host>` and uses the HostName, User, Port and IdentityFile
  it reports, so `Host`/`Match` blocks, `Include`s, wildcards, percent tokens,
  canonicalization and OpenSSH's own defaults (User = the local account, Port 22) all
  behave exactly as they do for `ssh` itself. Explicit arguments still win. With no
  `ssh` on PATH, only the local account name is inferred.
- **ssh-agent:** identities held by the agent are offered after any password and key file.
  On Unix the socket comes from `SSH_AUTH_SOCK`; on Windows the OpenSSH named pipe
  (`\\.\pipe\openssh-ssh-agent`) is used when that variable is unset. Pass
  `useAgent: false` to force a specific credential instead. RSA identities are signed
  with the strongest hash the server advertises, so agent auth also works against
  OpenSSH 8.8+, which rejects SHA-1 `ssh-rsa`.

## Broker (multi-instance connection sharing)

The first instance becomes the owner of a per-machine rendezvous endpoint — a named
pipe (`\\.\pipe\ssh-mcp-broker-v1`) on Windows, or a Unix domain socket under
`$XDG_RUNTIME_DIR` (falling back to the temp dir) on Linux/macOS — and holds the live
connections. Later instances act as proxies that forward `tools/call` to the owner, so a
connection opened in one client is usable from another. Tool schemas are served locally
by every instance. On a platform with neither transport, each instance is a standalone
owner.

Limitation: if the owner process exits, existing proxies do not currently re-elect a new
owner mid-session — restart the affected client. A newly started instance always elects
correctly (and clears a stale socket).

## Tests

```sh
cargo test --bin ssh-mcp
```

Unit tests cover `ssh -G` alias resolution and the legacy SSH algorithm set. Protocol and
broker behavior are checked by sending an `initialize` + `tools/list` sequence to the
binary and by running two instances to confirm owner/proxy election.

## License

MIT — see [LICENSE](LICENSE).
