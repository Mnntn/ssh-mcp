---
name: vps-management
description: Use when administering a Linux/Ubuntu VPS or server over the ssh-mcp server — running shell commands with exit codes, transferring files over SFTP, controlling systemd services, inspecting logs and processes, and operating Docker. Emphasizes safe-change discipline (back up, change, verify) for production systems.
---

# VPS / Server Management

The playbook for driving the **ssh-mcp** server's tools to administer
Linux/Ubuntu hosts. Call **`ssh_list_servers`** and pass the server name as `server`;
run commands with **`ssh_exec`**, which captures **exit code, stdout, and stderr** —
use the exit code to decide success, never guess from text.

## The cardinal rule: back up before you change

Before any change to a production service or config:

1. Capture current state (config file, DB dump, service status, package list).
2. Make the change.
3. Verify it took effect (re-read config, `is-active`, HTTP check, query).
4. Only then treat it as done. If verification fails, roll back from step 1.

## Connecting & running commands

```
ssh_list_servers {}                                -> server names
ssh_exec         { server, command, cwd?, timeout? } -> exit_code / stdout / stderr
```

- The connection opens on first use. `ssh_connect` is only for a one-off host that is not
  configured; it returns an `adhoc-` ID to pass as `server`.
- Check `exit_code == 0` for success. A non-zero code with empty stderr still failed.
- Long operations (package upgrades, backups, `docker pull`) need a larger `timeout`.
- Prefer the dedicated tools below over raw `ssh_exec` when one fits — they encode
  the safe form of the operation and parse results for you.

## Services & containers

| Task | Tool |
|------|------|
| Any systemd unit (status/start/stop/enable/logs) | `ubuntu_service_control` |
| Docker ps/start/stop/restart/logs/exec/pull/inspect | `vps_docker` |
| Run a long command (upgrade, build, backup) | `ssh_job_start`, then `ssh_job_status` with `waitSeconds` |
| Write text to a file (config, script, .env) | `ssh_write_file` |
| Upload / download / list files | `ssh_upload_file`, `ssh_download_file`, `ssh_list_files` |

Package updates, firewall rules, web-server and database changes have no dedicated
tool: use `ssh_exec` with the safe form of the command, and back up first.

## Inspecting a host

- `vps_system_stats` — disk (df), memory, CPU count, load average, OS info. Start here.
- `vps_logs` — tail syslog/auth/journalctl and service log files, with
  an optional grep filter. Filter by recency/keyword rather than dumping everything.
- `vps_process` — list (top by CPU) / find / kill (choose the signal deliberately).
- `vps_file_read` / `vps_file_ops` — read files; delete/mkdir/chmod/chown/find/copy/
  move (recursive + sudo where needed). `vps_cron` — list/add/remove cron jobs.

## Standard health check

For a full read-only assessment + HTML report, use the **`vps-health-report`** skill
(or the `vps-health-reporter` agent). The fast path is the **`vps_health_check`** tool —
one call returns structured JSON across system, security, SSL/web, and maintenance:

```
vps_health_check { server, domains?: ["orchis.ai", ...] }
```

## Standard workflows

Run these the same way every time so results are predictable and safe.

### Patch + reboot
1. **Snapshot:** record state to compare against — `vps_system_stats`, `ubuntu_service_control status` for key units, and the running kernel (`ssh_exec uname -r`).
2. **Update:** `ssh_exec` `apt-get update && apt-get -y upgrade` with a larger `timeout`. For very long upgrades use the long-op pattern below instead.
3. **Reboot:** `ssh_exec` a detached reboot so the call returns cleanly — `nohup bash -c 'sleep 2; systemctl reboot' >/dev/null 2>&1 &`.
4. **Wait + reconnect:** the SSH connection drops. Wait ~60–90s, then call `ssh_exec` with the same `server`, retrying with backoff until it answers (ssh-mcp reconnects by itself; for an `adhoc-` host call `ssh_connect` again).
5. **Verify:** new kernel (`uname -r`), `reboot-required` cleared, all services `is-active`, sites returning expected HTTP codes. A `vps_health_check` here is the cleanest confirmation.

### Service recovery
`ubuntu_service_control status` → `vps_logs` (the unit's journal) → fix the root cause → restart → verify `is-active`. Escalate to reboot only if a unit can't be recovered in place.

### Long-running operations (the reliable pattern)
`ssh_exec`'s timeout **stops** the remote command and returns an error. If the error says `MAY STILL BE RUNNING`, check its processes before you start the command again. For multi-minute work (big upgrades, image pulls, DB restores), don't just raise the timeout — run it as a **background job**, which survives a dropped connection:

```
ssh_job_start: { server, command: "<long cmd>" }        # returns a jobId
ssh_job_status: { jobId, waitSeconds: 60 }              # state, exit code, last lines
```

Repeat `ssh_job_status` until the state is no longer `running` and has no `(child processes still running)`. Then check the exit code before the next step.

### Usage notes
- **Sequence dependent calls.** Tool calls execute concurrently; let any prerequisite fully return before issuing calls that depend on it.
- **Secrets discipline.** Prefer key auth; never put a password in `ssh_exec` output; pass DB passwords via env, not on the command line. Don't echo secrets into reports.

## Quick troubleshooting

| Symptom | First checks |
|---------|--------------|
| Site down | `ubuntu_service_control { service: "<unit>", action: "status" }`, `vps_logs` for the unit, `vps_system_stats` (disk full?) |
| 502 / upstream error | Is the app/container up? `vps_docker ps` / `ubuntu_service_control status`; app logs via `vps_logs` |
| High load | `vps_process` (top CPU), `vps_system_stats` (load avg / memory pressure) |
