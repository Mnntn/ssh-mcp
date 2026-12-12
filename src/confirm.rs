//! Human confirmation through MCP elicitation (ADR 0001, section 3).
//!
//! The broker owner asks the client of the call that needs confirmation. The
//! request is a form with an empty schema: the answer is only the `action`
//! (`accept`, `decline`, `cancel`). The message carries a unique request ID,
//! so a client that remembers accepted messages (T3 does) never accepts a
//! repeated command without asking.
//!
//! The rule is one: if confirmation fails for any reason, the command does
//! not run.

use std::time::{Duration, Instant};

use rmcp::model::{
    CreateElicitationRequestParams, CreateElicitationResult, ElicitationAction, ElicitationSchema,
    Meta,
};
use rmcp::service::ServiceError;
use rmcp::{Peer, RoleServer};

/// How long the owner waits for the human (ADR 3.2).
pub const TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// `_meta` key a broker proxy sets on its `decline` when its own stdio
/// client cannot be asked (ADR 3.3, item 4). The owner reports such a
/// decline as `unsupported`, not as a human decision.
pub const PROXY_REASON_KEY: &str = "ssh-mcp/decline-reason";
/// Value of [`PROXY_REASON_KEY`] when the stdio client has no form
/// elicitation or is not connected yet.
pub const PROXY_UNSUPPORTED: &str = "unsupported";

/// What came of one confirmation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    Declined,
    Cancelled,
    /// The client did not declare form elicitation.
    Unsupported,
    TimedOut,
    /// Transport or protocol failure.
    Failed(String),
}

impl Outcome {
    /// Value of the audit `decision` field (ADR 2.6).
    pub fn decision(&self) -> &'static str {
        match self {
            Outcome::Accepted => "confirmed",
            Outcome::Declined => "declined",
            Outcome::Cancelled | Outcome::Failed(_) => "cancelled",
            Outcome::Unsupported => "unsupported",
            Outcome::TimedOut => "timeout",
        }
    }

    /// Value of the audit `confirm.result` field.
    pub fn result(&self) -> &'static str {
        match self {
            Outcome::Accepted => "accept",
            Outcome::Declined => "decline",
            Outcome::Cancelled => "cancel",
            Outcome::Unsupported => "unsupported",
            Outcome::TimedOut => "timeout",
            Outcome::Failed(_) => "error",
        }
    }

    /// Why the call was refused, for the error text the agent sees.
    pub fn refusal(&self) -> String {
        match self {
            Outcome::Accepted => String::new(),
            Outcome::Declined => "the human declined the confirmation".into(),
            Outcome::Cancelled => "the confirmation was cancelled".into(),
            Outcome::Unsupported => "the client does not support confirmation (MCP elicitation). \
                 Run the command yourself, or add it to allow_patterns"
                .into(),
            Outcome::TimedOut => format!(
                "no answer to the confirmation within {} minutes",
                TIMEOUT.as_secs() / 60
            ),
            Outcome::Failed(e) => format!("the confirmation request failed: {e}"),
        }
    }
}

/// A short unique ID for a request: 12 upper-case hex characters.
pub fn request_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..12].to_ascii_uppercase()
}

/// The form request: an empty object schema, so the answer is the action.
pub fn form(message: String) -> CreateElicitationRequestParams {
    CreateElicitationRequestParams::FormElicitationParams {
        meta: None,
        message,
        requested_schema: ElicitationSchema::new(Default::default()),
    }
}

/// Map a client answer to an outcome.
pub fn outcome_of(result: &CreateElicitationResult) -> Outcome {
    match result.action {
        ElicitationAction::Accept => Outcome::Accepted,
        ElicitationAction::Cancel => Outcome::Cancelled,
        ElicitationAction::Decline => {
            let proxy_unsupported = result
                .meta
                .as_ref()
                .and_then(|m| m.get(PROXY_REASON_KEY))
                .and_then(|v| v.as_str())
                == Some(PROXY_UNSUPPORTED);
            if proxy_unsupported {
                Outcome::Unsupported
            } else {
                Outcome::Declined
            }
        }
    }
}

/// Whether the peer declared form elicitation at `initialize`.
pub fn supported(peer: &Peer<RoleServer>) -> bool {
    peer.supported_elicitation_modes()
        .contains(&rmcp::service::ElicitationMode::Form)
}

/// Ask the client of `peer` to confirm. Returns the outcome and how long the
/// request took.
pub async fn ask(peer: &Peer<RoleServer>, message: String, timeout: Duration) -> (Outcome, u64) {
    let start = Instant::now();
    if !supported(peer) {
        return (Outcome::Unsupported, 0);
    }
    let res = peer
        .create_elicitation_with_timeout(form(message), Some(timeout))
        .await;
    let ms = start.elapsed().as_millis() as u64;
    let outcome = match res {
        Ok(r) => outcome_of(&r),
        Err(ServiceError::Timeout { .. }) => Outcome::TimedOut,
        Err(e) => Outcome::Failed(e.to_string()),
    };
    (outcome, ms)
}

/// The `decline` a broker proxy sends when it cannot ask its own client.
pub fn proxy_unsupported() -> CreateElicitationResult {
    let mut meta = Meta::new();
    meta.insert(PROXY_REASON_KEY.into(), PROXY_UNSUPPORTED.into());
    CreateElicitationResult::new(ElicitationAction::Decline).with_meta(meta)
}
