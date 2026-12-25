pub mod db_tools;
pub mod extras_tools;
pub mod file_tools;
pub mod group_tools;
pub mod health_tools;
pub mod host_key_tools;
pub mod job_tools;
pub mod service_tools;
pub mod session_tools;
pub mod ssh_tools;
pub mod sync_tools;
pub mod system_tools;
pub mod tunnel_tools;

use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::inventory::LoadState;
use crate::policy::{Class, Plan};

/// A tool call as the policy sees it: the server it goes to (none for local
/// tools) and its plan.
#[derive(Debug, Clone)]
pub(crate) struct Planned {
    pub server: Option<String>,
    pub plan: Plan,
}

/// A path on this machine, absolute or `~/`. The owner process has its own
/// working directory, so a relative path would point somewhere the agent does
/// not expect.
pub(crate) fn local_path(path: &str) -> Result<std::path::PathBuf, String> {
    // `has_root`, not `is_absolute`: on Windows `/cygdrive/c/x` has no drive.
    if path == "~" || path.starts_with("~/") || std::path::Path::new(path).has_root() {
        Ok(crate::inventory::expand_home(path))
    } else {
        Err(format!(
            "the local path {path:?} must be absolute or start with ~/"
        ))
    }
}

fn parse<T: DeserializeOwned>(args: &Map<String, Value>) -> Result<T, String> {
    serde_json::from_value(Value::Object(args.clone()))
        .map_err(|e| format!("invalid arguments: {e}"))
}

/// Plan one `tools/call` (ADR 2.1). The tools call the same plan functions,
/// so the checked command is the command that runs. An unknown tool is an
/// error: a tool without a plan must not run unchecked. `state` gives the
/// db_* tools the server's Postgres settings.
pub(crate) fn plan_call(
    name: &str,
    args: &Map<String, Value>,
    state: &LoadState,
) -> Result<Planned, String> {
    use db_tools::*;
    use extras_tools::*;
    use file_tools::*;
    use health_tools::*;
    use host_key_tools::*;
    use job_tools::*;
    use service_tools::*;
    use session_tools::*;
    use ssh_tools::*;
    use sync_tools::*;
    use system_tools::*;
    use tunnel_tools::*;

    let local = |what: &str| Planned {
        server: None,
        plan: Plan::new(Class::L, None, what),
    };
    macro_rules! remote {
        ($ty:ty, $plan:expr) => {{
            let p: $ty = parse(args)?;
            Planned {
                server: Some(p.server.clone()),
                plan: $plan(&p)?,
            }
        }};
    }
    macro_rules! db {
        ($ty:ty, $plan:expr) => {{
            let p: $ty = parse(args)?;
            let t = pg_target(&p.server, state)?;
            Planned {
                server: Some(p.server.clone()),
                plan: $plan(&p, &t)?,
            }
        }};
    }
    fn ok<T>(f: impl Fn(&T) -> Plan) -> impl Fn(&T) -> Result<Plan, String> {
        move |p| Ok(f(p))
    }

    Ok(match name {
        "ssh_list_servers" => local("ssh_list_servers"),
        "ssh_connect" => local("ssh_connect"),
        "ssh_disconnect" => local("ssh_disconnect"),
        // ADR 2.3: with a server, the call goes through that server's
        // policy; accept and remove are refused in readonly.
        "ssh_host_key" => {
            let p: HostKeyParams = parse(args)?;
            Planned {
                server: p.server.clone().filter(|s| !s.is_empty()),
                plan: plan_host_key(&p)?,
            }
        }
        "ssh_exec" => remote!(SshExecParams, ok(plan_exec)),
        // No single server: the tool checks each member of the group.
        "ssh_execute_group" => local("ssh_execute_group"),
        "ssh_upload_file" => remote!(SshUploadParams, plan_upload),
        "ssh_download_file" => remote!(SshDownloadParams, plan_download),
        "ssh_write_file" => remote!(SshWriteParams, plan_write),
        "ssh_list_files" => remote!(SshListParams, ok(plan_list)),
        "ssh_sync" => remote!(SshSyncParams, plan_sync),
        "vps_system_stats" => remote!(SystemStatsParams, ok(plan_system_stats)),
        "vps_logs" => remote!(LogsParams, plan_logs),
        "vps_process" => remote!(ProcessParams, plan_process),
        "vps_file_read" => remote!(FileReadParams, ok(plan_file_read)),
        "vps_file_ops" => remote!(FileOpsParams, plan_file_ops),
        "vps_cron" => remote!(CronParams, plan_cron),
        "vps_docker" => remote!(DockerParams, plan_docker),
        "vps_health_check" => remote!(HealthCheckParams, plan_health),
        "ubuntu_service_control" => remote!(ServiceControlParams, plan_service_control),
        "ssh_tunnel_create" => remote!(TunnelCreateParams, plan_tunnel_create),
        "ssh_tunnel_list" => local("ssh_tunnel_list"),
        "ssh_tunnel_close" => local("ssh_tunnel_close"),
        "ssh_session_start" => remote!(SessionStartParams, ok(plan_session_start)),
        "ssh_session_send" => {
            let p: SessionSendParams = parse(args)?;
            Planned {
                server: Some(session_server(&p.session_id)?.to_string()),
                plan: plan_session_send(&p),
            }
        }
        "ssh_job_start" => remote!(JobStartParams, plan_job_start),
        "ssh_job_list" => remote!(JobListParams, ok(plan_job_list)),
        "ssh_job_status" => {
            let (server, plan) = plan_job_status(&parse(args)?)?;
            Planned {
                server: Some(server),
                plan,
            }
        }
        "ssh_job_cancel" => {
            let (server, plan) = plan_job_cancel(&parse(args)?)?;
            Planned {
                server: Some(server),
                plan,
            }
        }
        "db_list" => db!(DbListParams, plan_db_list),
        "db_query" => db!(DbQueryParams, plan_db_query),
        "db_dump" => db!(DbDumpParams, plan_db_dump),
        "ssh_session_list" => local("ssh_session_list"),
        "ssh_session_close" => local("ssh_session_close"),
        other => return Err(format!("unknown tool '{other}'")),
    })
}
