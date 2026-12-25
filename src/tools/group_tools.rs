//! `ssh_execute_group`: one command on every inventory server of a group
//! (#23). Strategies follow `server-groups.js` of mcp-ssh-manager.
//!
//! Each server goes through [`SshMcpServer::checked_run`] with its own
//! policy, confirmation and audit lines, like a `ssh_exec` to it.

use std::sync::Arc;
use std::time::Duration;

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    service::RequestContext,
    tool, tool_router, ErrorData, Peer, RoleServer,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::inventory::LoadState;
use crate::policy::{Class, Plan};
use crate::server::{Checked, GroupCall, PolicyCall, SshMcpServer};

const TOOL: &str = "ssh_execute_group";

fn default_timeout() -> u64 {
    60_000
}

fn default_batch() -> usize {
    1
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum Strategy {
    /// All servers at once.
    #[default]
    Parallel,
    /// One server after another.
    Sequential,
    /// Steps of `batchSize` servers with a pause of `delay` between steps.
    Rolling,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct SshExecuteGroupParams {
    /// Group name: the inventory servers that list it in `groups`.
    group: String,
    /// Shell command to execute on each server
    command: String,
    /// parallel (default), sequential or rolling
    #[serde(default)]
    strategy: Strategy,
    /// Skip the remaining servers after a refusal, an error or a non-zero
    /// exit code. Not for parallel.
    #[serde(default)]
    stop_on_error: bool,
    /// Timeout of the command on each server, in milliseconds (default: 60000)
    #[serde(default = "default_timeout")]
    timeout: u64,
    /// rolling: servers per step (default: 1)
    #[serde(default = "default_batch")]
    batch_size: usize,
    /// rolling: pause between steps in milliseconds (default: 0)
    #[serde(default)]
    delay: u64,
}

/// What one server of the group needs to run.
struct Job {
    server: SshMcpServer,
    peer: Peer<RoleServer>,
    cancel: CancellationToken,
    call: GroupCall,
    plan: Plan,
    args: Map<String, Value>,
    timeout: u64,
}

impl Job {
    /// Run on one server; returns its entry of the answer and whether it
    /// succeeded.
    async fn run(&self, name: &str) -> (Value, bool) {
        let call = PolicyCall {
            server: name,
            tool: TOOL,
            plan: &self.plan,
            args: &self.args,
            peer: &self.peer,
            cancel: &self.cancel,
            group: Some(&self.call),
        };
        let exec = self
            .server
            .exec_agent(name, &self.plan.command, self.timeout);
        match self.server.checked_run(call, exec).await {
            Ok(Checked::Ran(Ok((code, stdout, stderr)))) => (
                json!({"server": name, "status": "allowed", "exit_code": code,
                       "stdout": stdout, "stderr": stderr}),
                code == 0,
            ),
            Ok(Checked::Ran(Err(e))) => (
                json!({"server": name, "status": "allowed", "error": e.message}),
                false,
            ),
            Ok(Checked::Denied { mode, reason }) => (
                json!({"server": name, "status": "denied", "mode": mode, "reason": reason}),
                false,
            ),
            // The server did not resolve, for example a broken entry.
            Err(e) => (
                json!({"server": name, "status": "denied", "reason": e.message}),
                false,
            ),
        }
    }
}

/// Run `names` at once; answers in the order of `names`.
async fn run_step(job: &Arc<Job>, names: &[String]) -> Vec<(Value, bool)> {
    let mut tasks = JoinSet::new();
    for (i, name) in names.iter().cloned().enumerate() {
        let job = job.clone();
        tasks.spawn(async move { (i, job.run(&name).await) });
    }
    let mut out: Vec<(Value, bool)> = names
        .iter()
        .map(|n| {
            (
                json!({"server": n, "status": "allowed",
                       "error": "internal error; the result is unknown"}),
                false,
            )
        })
        .collect();
    while let Some(done) = tasks.join_next().await {
        if let Ok((i, result)) = done {
            out[i] = result;
        }
    }
    out
}

impl SshMcpServer {
    /// Names of the inventory servers in `group`, broken entries included.
    fn group_members(&self, group: &str) -> Result<Vec<String>, String> {
        let state = self.inventory.current();
        let inv = match &*state {
            LoadState::Loaded(inv) => inv,
            LoadState::Failed(e) => return Err(format!("server inventory is broken: {e}")),
            LoadState::Missing => {
                return Err(format!(
                    "unknown group '{group}': there is no server inventory"
                ))
            }
        };
        let mut members = Vec::new();
        let mut known = std::collections::BTreeSet::new();
        for (name, entry) in &inv.servers {
            let groups = match entry {
                Ok(s) => &s.groups,
                Err(e) => &e.groups,
            };
            known.extend(groups.iter().map(String::as_str));
            if groups.iter().any(|g| g == group) {
                members.push(name.clone());
            }
        }
        if members.is_empty() {
            let known: Vec<&str> = known.into_iter().collect();
            return Err(format!(
                "unknown group '{group}': no inventory server has it in `groups`. Known groups: {}",
                if known.is_empty() {
                    "none".to_string()
                } else {
                    known.join(", ")
                }
            ));
        }
        Ok(members)
    }
}

#[tool_router(router = group_tool_router, vis = "pub(crate)")]
impl SshMcpServer {
    #[tool(
        description = "Execute one shell command on every inventory server of a group (the `groups` field, see ssh_list_servers). Strategy: parallel (default), sequential, or rolling (batchSize servers, then a pause of delay ms). The policy of each server is checked separately. Returns one result per server: allowed (exit_code, stdout, stderr), denied (reason) or skipped (after stopOnError)."
    )]
    async fn ssh_execute_group(
        &self,
        Parameters(params): Parameters<SshExecuteGroupParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        if params.batch_size == 0 {
            return Err(ErrorData::invalid_params(
                "batchSize must be 1 or more",
                None,
            ));
        }
        let members = self
            .group_members(&params.group)
            .map_err(|e| ErrorData::invalid_params(e, None))?;
        let args = match serde_json::to_value(&params) {
            Ok(Value::Object(o)) => o,
            _ => Map::new(),
        };
        let id = crate::confirm::request_id();
        let job = Arc::new(Job {
            server: self.clone(),
            peer: context.peer,
            cancel: context.ct,
            call: GroupCall {
                id: id.clone(),
                asking: Mutex::new(()),
            },
            // Class C, like ssh_exec: the agent's text runs as is.
            plan: Plan::new(Class::C, None, params.command),
            args,
            timeout: params.timeout,
        });

        let step = match params.strategy {
            Strategy::Parallel => members.len(),
            Strategy::Sequential => 1,
            Strategy::Rolling => params.batch_size,
        };
        let mut results: Vec<Value> = Vec::new();
        let (mut succeeded, mut stopped) = (0, false);
        for (i, names) in members.chunks(step).enumerate() {
            let cancelled = job.cancel.is_cancelled() && !job.peer.is_transport_closed();
            if stopped || cancelled {
                results.extend(
                    names
                        .iter()
                        .map(|n| json!({"server": n, "status": "skipped"})),
                );
                continue;
            }
            if i > 0 && params.strategy == Strategy::Rolling {
                tokio::time::sleep(Duration::from_millis(params.delay)).await;
            }
            for (result, ok) in run_step(&job, names).await {
                succeeded += usize::from(ok);
                stopped |= params.stop_on_error && !ok;
                results.push(result);
            }
        }

        let count = |status: &str| results.iter().filter(|r| r["status"] == status).count();
        let (denied, skipped) = (count("denied"), count("skipped"));
        let text = serde_json::to_string_pretty(&json!({
            "group": params.group,
            "group_id": id,
            "strategy": params.strategy,
            "summary": {
                "total": results.len(),
                "succeeded": succeeded,
                "failed": results.len() - succeeded - denied - skipped,
                "denied": denied,
                "skipped": skipped,
            },
            "results": results,
        }))
        .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        Ok(CallToolResult::success(vec![Content::text(text)]))
    }
}
