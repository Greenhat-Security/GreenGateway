//! `ggctl plan`, `apply`, `status`, `history` and `rollback` (issue #242;
//! ADR-0008, "Plan, risk acknowledgment, and conditional apply").
//!
//! These commands read and change the configuration of the gateway `--server`
//! names, through its configuration admin API. The gateway decides
//! everything: it compiles the submitted bundle itself, keeps the plan,
//! checks the acknowledged risks and every permission again, and records the
//! change under `If-Match`. `ggctl` first holds the bundle to the same
//! reader and validators, so an invalid one is never sent.
//!
//! A change is sent once and never resent. Its idempotency key is made from
//! the plan's ID, so the same command run again answers with the revision
//! the first run recorded and records nothing new. When the answer is lost,
//! `ggctl` asks the gateway what that key recorded and reports what it finds
//! (`change.outcome_unknown` when it cannot tell).
//!
//! An answer is repeated only when it is exactly the record `gateway-config`
//! defines and every string in it is safe to show; a refusal is reported by
//! its status and stable `reason`, never by its text.

use std::{
    io::{self, Write},
    time::{Duration, Instant},
};

use gateway_config::{
    bundle::ProductionBundle,
    capabilities::{
        GatewayCapabilities, OPERATION_ACTIVATE, OPERATION_PLAN, OPERATION_ROLLBACK,
        OPERATION_STAGE,
    },
    ledger::{PlanId, RevisionId},
    revisions::report::{
        AppliedRecord, PlanRecord, RevisionPageRecord, RevisionRecord, StateRecord,
    },
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Map, Value};

use crate::{
    cli::Invocation,
    diagnostic::{Code, Diagnostic, Exit},
    policy::{is_entity_tag, is_safe_value},
    remote::{
        self, AdminClient, Exchange, Handshake, Method, RemoteArguments, Reply, JSON_MEDIA_TYPE,
    },
    report::{self, Format, Io, ReportDiagnostic},
    validate::{self, BundleRecord},
};

const STATE_PATH: &str = "/config";
const REVISIONS_PATH: &str = "/config/revisions";
const PLANS_PATH: &str = "/config/plans";
const ROLLBACK_PATH: &str = "/config/rollback";
const OPERATIONS_PATH: &str = "/config/operations";
/// The most bytes of any answer read.
const MAX_ANSWER_BYTES: usize = 8 * 1024 * 1024;
/// The revisions `history` lists without `--limit`, and the most it lists.
const DEFAULT_HISTORY: usize = 20;
const MAX_HISTORY: usize = 1000;
/// The gateway's largest page.
const MAX_PAGE: usize = 100;
/// How long `--wait` polls, and how often.
const WAIT_LIMIT: Duration = Duration::from_secs(600);
const FIRST_POLL_INTERVAL: Duration = Duration::from_millis(250);
const MAX_POLL_INTERVAL: Duration = Duration::from_secs(5);

const HINT_RERUN: &str =
    "run the same command again: it answers with the recorded revision if there is one, and records nothing twice";
const HINT_PLAN: &str = "run `ggctl plan` for the plan ID and ETag";
const HINT_ACKNOWLEDGE: &str =
    "review the plan's changes, then name each of its risk codes with --acknowledge";
const HINT_DEPLOYMENT: &str =
    "make this change through the deployment channel, for example `ggctl ledger rollback` with the gateway stopped";

/// A refused request: its status, and its stable reason when it had one.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub(crate) struct Refusal {
    status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// The `plan` result.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanResult {
    /// `BUNDLE`, once its manifest was read; absent with `--rollback`.
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle: Option<BundleRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<PlanRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal: Option<Refusal>,
}

/// The `apply` and `rollback` result.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct ChangeResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle: Option<BundleRecord>,
    /// The plan, when the gateway still held it.
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<PlanRecord>,
    /// The revision recorded, and where the ledger's pointer is.
    #[serde(skip_serializing_if = "Option::is_none")]
    change: Option<AppliedRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal: Option<Refusal>,
}

/// The `status` result.
#[derive(Debug, Default, Serialize)]
struct StatusResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<StateRecord>,
}

/// The `history` result.
#[derive(Debug, Default, Serialize)]
struct HistoryResult {
    /// Newest first.
    revisions: Vec<RevisionRecord>,
    /// Older revisions exist beyond `--limit`.
    more: bool,
}

/// A request that did not end in its command's result.
pub(crate) struct Refused {
    pub(crate) diagnostic: Diagnostic,
    pub(crate) refusal: Option<Refusal>,
}

impl From<Diagnostic> for Refused {
    fn from(diagnostic: Diagnostic) -> Self {
        Self {
            diagnostic,
            refusal: None,
        }
    }
}

impl From<Code> for Refused {
    fn from(code: Code) -> Self {
        Diagnostic::new(code).into()
    }
}

impl Refused {
    fn reason_is(&self, reason: &str) -> bool {
        self.refusal
            .as_ref()
            .is_some_and(|refusal| refusal.reason.as_deref() == Some(reason))
    }

    /// An answer that is not the request's result.
    pub(crate) fn of(reply: &Reply) -> Self {
        let code = match reply.status {
            400 | 404 | 413 | 415 | 422 => Code::ChangeRefused,
            409 | 410 | 412 | 428 => Code::ChangeConflict,
            408 | 429 => Code::ChangeBusy,
            503 => Code::ServerUnavailable,
            _ => Code::UnexpectedStatus,
        };
        let reason = reply
            .body
            .as_deref()
            .and_then(|body| serde_json::from_slice::<Value>(body).ok())
            .and_then(|answer| Some(answer.get("reason")?.as_str()?.to_owned()))
            .filter(|reason| is_reason(reason));
        Self {
            diagnostic: Diagnostic::new(code),
            refusal: Some(Refusal {
                status: reply.status,
                reason,
            }),
        }
    }
}

/// A stable reason: lowercase snake segments, optionally in families.
fn is_reason(text: &str) -> bool {
    text.len() <= 64
        && text.split('.').all(|segment| {
            segment.starts_with(|first: char| first.is_ascii_lowercase())
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        })
}

/// An answer that is exactly a `T` and safe to show.
fn read<T: DeserializeOwned>(body: &[u8]) -> Result<T, Code> {
    serde_json::from_slice::<Value>(body)
        .ok()
        .filter(is_safe_value)
        .and_then(|value| serde_json::from_value(value).ok())
        .ok_or(Code::ChangeResponseInvalid)
}

pub(crate) fn answer<T: DeserializeOwned>(reply: &Reply) -> Result<T, Refused> {
    Ok(read(reply.body.as_deref().unwrap_or_default())?)
}

pub(crate) async fn post(
    client: &AdminClient,
    path: &str,
    request_headers: &[(&'static str, &str)],
    body: &Value,
) -> Result<Reply, Code> {
    client
        .exchange(&Exchange {
            method: Method::Post,
            path,
            request_headers,
            body: Some(body.to_string().into_bytes()),
            accept: JSON_MEDIA_TYPE,
            headers: &[],
            maximum: MAX_ANSWER_BYTES,
        })
        .await
}

/// The handshake before anything is planned or changed.
pub(crate) async fn require_operation(
    client: &AdminClient,
    operation: &str,
) -> Result<GatewayCapabilities, Refused> {
    match remote::handshake(client).await? {
        Handshake::Compatible(capabilities) if capabilities.supports_operation(operation) => {
            Ok(capabilities)
        }
        Handshake::Compatible(_) => Err(Code::OperationUnavailable.into()),
        Handshake::Incompatible { reason, .. } => Err(reason.into()),
    }
}

pub(crate) fn connect(remote: RemoteArguments, io: &mut Io<'_>) -> Result<AdminClient, Refused> {
    Ok(remote
        .load(io.stdin_is_terminal, io.stdin)
        .and_then(AdminClient::new)?)
}

/// The bundle's files as a request carries them: exactly the bytes read. The
/// reader accepted them, so each is UTF-8.
pub(crate) fn files(bundle: &ProductionBundle) -> Option<Value> {
    bundle
        .source_files()
        .iter()
        .map(|file| {
            let text = std::str::from_utf8(&file.bytes).ok()?;
            Some((file.name.as_str().to_owned(), Value::from(text)))
        })
        .collect::<Option<Map<_, _>>>()
        .map(Value::Object)
}

/// What a plan is made from, or a change records.
enum Subject {
    Bundle { files: Value, source_digest: String },
    Rollback(RevisionId),
}

impl Subject {
    /// Reads `BUNDLE` strictly, as the gateway will.
    fn bundle(
        path: &str,
        record: &mut Option<BundleRecord>,
        diagnostics: &mut Vec<ReportDiagnostic>,
    ) -> Option<Self> {
        let read = validate::read_path(path.as_ref(), true);
        *record = BundleRecord::of(&read);
        diagnostics.extend(validate::diagnostics(&read));
        let bundle = read.bundle.as_ref()?;
        Some(Self::Bundle {
            files: files(bundle)?,
            source_digest: bundle.source_digest.clone(),
        })
    }

    /// Whether `revision` is what recording this would have recorded.
    fn recorded_as(&self, revision: &RevisionRecord) -> bool {
        match self {
            Self::Bundle { source_digest, .. } => {
                revision.operation == "apply" && revision.bundle.source_digest == *source_digest
            }
            Self::Rollback(target) => revision.rollback_of.as_deref() == Some(target.as_str()),
        }
    }
}

fn revision_argument(text: &str, position: usize) -> Result<RevisionId, Diagnostic> {
    RevisionId::parse(text).ok_or(Diagnostic::at(Code::InvalidValue, position))
}

/// `ggctl plan (BUNDLE | --rollback REVISION) --server URL`.
pub(crate) fn plan(invocation: &Invocation, io: &mut Io<'_>) -> Exit {
    let mut result = PlanResult::default();
    let mut diagnostics = Vec::new();
    let arguments = RemoteArguments::required(invocation).and_then(|remote| {
        let target = match (invocation.positional(0), invocation.text("--rollback")) {
            (Some((first, _)), Some((second, _))) => {
                return Err(Diagnostic::at(Code::ConflictingOptions, first.max(second)))
            }
            (None, None) => return Err(Diagnostic::new(Code::MissingArgument)),
            (Some(_), None) => None,
            (None, Some((position, revision))) => Some(revision_argument(revision, position)?),
        };
        Ok((remote, target))
    });
    let (remote, target) = match arguments {
        Ok(arguments) => arguments,
        Err(diagnostic) => return report::error(io, diagnostic),
    };
    let subject = match target {
        Some(target) => Some(Subject::Rollback(target)),
        None => invocation
            .positional(0)
            .and_then(|(_, path)| Subject::bundle(path, &mut result.bundle, &mut diagnostics)),
    };
    if let Some(subject) = subject {
        let planned = connect(remote, io)
            .and_then(|client| Ok(remote::block_on(make_plan(&client, &subject))?))
            .and_then(|planned| planned);
        match planned {
            Ok(plan) => result.plan = Some(plan),
            Err(refused) => {
                diagnostics.push(refused.diagnostic.into());
                result.refusal = refused.refusal;
            }
        }
    }
    report::finish_report(
        io,
        Format::of(invocation),
        invocation.command.name,
        &result,
        &diagnostics,
        write_plan_result,
    )
}

async fn make_plan(client: &AdminClient, subject: &Subject) -> Result<PlanRecord, Refused> {
    require_operation(client, OPERATION_PLAN).await?;
    let body = match subject {
        Subject::Bundle { files, .. } => json!({ "files": files }),
        Subject::Rollback(target) => json!({ "rollbackTo": target.as_str() }),
    };
    let reply = post(client, PLANS_PATH, &[], &body).await?;
    if reply.status != 201 {
        return Err(Refused::of(&reply));
    }
    answer(&reply)
}

/// The activation class of a change a gateway can serve without a restart.
const LIVE: &str = "live";
const IDEMPOTENCY_CONFLICT: &str = "apply.idempotency_conflict";

/// When the gateway is asked to serve the change.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Timing {
    AtOnce,
    NextStart,
    /// The gateway is too old to be asked: it waits for its next start.
    Unstated,
}

/// What `apply` and `rollback` were asked to record.
struct Change {
    plan: PlanId,
    if_match: String,
    acknowledged: Vec<String>,
    stage_only: bool,
    wait: bool,
}

impl Change {
    fn from_invocation(invocation: &Invocation) -> Result<Self, Diagnostic> {
        let required = |name| {
            invocation
                .text(name)
                .ok_or(Diagnostic::new(Code::MissingOption).with_hint(HINT_PLAN))
        };
        let (position, plan) = required("--plan")?;
        let plan = PlanId::parse(plan).ok_or(Diagnostic::at(Code::InvalidValue, position))?;
        let (position, if_match) = required("--if-match")?;
        if if_match.starts_with("W/") || !is_entity_tag(if_match) {
            return Err(Diagnostic::at(Code::InvalidValue, position));
        }
        let mut acknowledged: Vec<String> = invocation
            .texts("--acknowledge")
            .into_iter()
            .map(|(_, code)| code.to_owned())
            .collect();
        acknowledged.sort_unstable();
        acknowledged.dedup();
        Ok(Self {
            plan,
            if_match: if_match.to_owned(),
            acknowledged,
            stage_only: invocation.flag("--stage-only").is_some(),
            wait: invocation.flag("--wait").is_some(),
        })
    }

    /// The same for every run of the same change, so none records it twice.
    fn idempotency_key(&self) -> String {
        format!("ggctl.{}", self.plan.as_str())
    }
}

/// `ggctl apply BUNDLE --server URL --if-match ETAG --plan PLAN_ID
/// [--acknowledge RISK_CODE]... [--stage-only] [--wait]`.
pub(crate) fn apply(invocation: &Invocation, io: &mut Io<'_>) -> Exit {
    let Some((_, path)) = invocation.positional(0) else {
        return report::error(io, Diagnostic::new(Code::MissingArgument));
    };
    let arguments = RemoteArguments::required(invocation)
        .and_then(|remote| Ok((remote, Change::from_invocation(invocation)?)));
    let (remote, change) = match arguments {
        Ok(arguments) => arguments,
        Err(diagnostic) => return report::error(io, diagnostic),
    };
    let mut result = ChangeResult::default();
    let mut diagnostics = Vec::new();
    let subject = Subject::bundle(path, &mut result.bundle, &mut diagnostics);
    run_change(
        invocation,
        io,
        remote,
        &change,
        subject,
        result,
        diagnostics,
    )
}

/// `ggctl rollback REVISION --server URL --if-match ETAG --plan PLAN_ID
/// [--acknowledge RISK_CODE]... [--stage-only] [--wait]`.
pub(crate) fn rollback(invocation: &Invocation, io: &mut Io<'_>) -> Exit {
    let Some((position, revision)) = invocation.positional(0) else {
        return report::error(io, Diagnostic::new(Code::MissingArgument));
    };
    let arguments = revision_argument(revision, position).and_then(|target| {
        let remote = RemoteArguments::required(invocation)?;
        Ok((target, remote, Change::from_invocation(invocation)?))
    });
    let (target, remote, change) = match arguments {
        Ok(arguments) => arguments,
        Err(diagnostic) => return report::error(io, diagnostic),
    };
    let subject = Some(Subject::Rollback(target));
    run_change(
        invocation,
        io,
        remote,
        &change,
        subject,
        ChangeResult::default(),
        Vec::new(),
    )
}

fn run_change(
    invocation: &Invocation,
    io: &mut Io<'_>,
    remote: RemoteArguments,
    change: &Change,
    subject: Option<Subject>,
    mut result: ChangeResult,
    mut diagnostics: Vec<ReportDiagnostic>,
) -> Exit {
    if let Some(subject) = subject {
        let outcome = connect(remote, io)
            .and_then(|client| {
                Ok(remote::block_on(record(
                    &client,
                    change,
                    &subject,
                    &mut result,
                ))?)
            })
            .and_then(|outcome| outcome);
        if let Err(refused) = outcome {
            diagnostics.push(refused.diagnostic.into());
            result.refusal = refused.refusal;
        }
    }
    report::finish_report(
        io,
        Format::of(invocation),
        invocation.command.name,
        &result,
        &diagnostics,
        write_change,
    )
}

/// Acknowledges the plan's risks, records the change and, with `--wait`,
/// waits until the gateway serves it.
async fn record(
    client: &AdminClient,
    change: &Change,
    subject: &Subject,
    result: &mut ChangeResult,
) -> Result<(), Refused> {
    let operation = match subject {
        Subject::Bundle { .. } => OPERATION_STAGE,
        Subject::Rollback(_) => OPERATION_ROLLBACK,
    };
    let capabilities = require_operation(client, operation).await?;
    let mut timing = if !capabilities.supports_operation(OPERATION_ACTIVATE) {
        Timing::Unstated
    } else if change.stage_only {
        Timing::NextStart
    } else {
        Timing::AtOnce
    };
    let mut known = true;
    let plan_path = format!("{PLANS_PATH}/{}", change.plan.as_str());
    let reply = client
        .exchange(&Exchange::get(&plan_path, MAX_ANSWER_BYTES))
        .await?;
    match reply.status {
        200 => {
            let plan: PlanRecord = answer(&reply)?;
            let plan = result.plan.insert(plan);
            acknowledge(client, &plan_path, plan, &change.acknowledged).await?;
            // Any other change can only wait for a restart.
            if timing == Timing::AtOnce && plan.activation.as_deref() != Some(LIVE) {
                timing = Timing::NextStart;
            }
        }
        // A plan is gone once it was used, so an earlier run may have
        // recorded this change; the gateway answers for its key.
        404 => known = false,
        _ => return Err(Refused::of(&reply)),
    }
    let sent = match send(client, change, subject, timing).await {
        // Without the plan, how the earlier run asked is not known. The key
        // recorded the other way: nothing was written, and that way answers.
        Err(refused)
            if !known && timing == Timing::AtOnce && refused.reason_is(IDEMPOTENCY_CONFLICT) =>
        {
            send(client, change, subject, Timing::NextStart).await?
        }
        sent => sent?,
    };
    let applied = result.change.insert(sent);
    if change.wait && !applied.active {
        wait(client, applied).await?;
    }
    Ok(())
}

/// Every risk code has to be named, and nothing else.
async fn acknowledge(
    client: &AdminClient,
    plan_path: &str,
    plan: &mut PlanRecord,
    acknowledged: &[String],
) -> Result<(), Refused> {
    if !plan.risk_codes.is_empty() && !plan.acknowledgeable_online {
        return Err(Diagnostic::new(Code::NotAcknowledgeableOnline)
            .with_hint(HINT_DEPLOYMENT)
            .into());
    }
    if plan.risk_codes != acknowledged {
        return Err(Diagnostic::new(Code::ChangeAcknowledgementRequired)
            .with_hint(HINT_ACKNOWLEDGE)
            .into());
    }
    if acknowledged.is_empty() {
        return Ok(());
    }
    let path = format!("{plan_path}/acknowledgements");
    let reply = post(client, &path, &[], &json!({ "riskCodes": acknowledged })).await?;
    if reply.status != 200 {
        return Err(Refused::of(&reply));
    }
    *plan = answer(&reply)?;
    Ok(())
}

/// Sends the change once. When its answer does not say what happened, asks
/// for what its key recorded.
async fn send(
    client: &AdminClient,
    change: &Change,
    subject: &Subject,
    timing: Timing,
) -> Result<AppliedRecord, Refused> {
    let plan = change.plan.as_str();
    let (path, mut body) = match subject {
        Subject::Bundle { files, .. } => (
            REVISIONS_PATH.to_owned(),
            json!({ "planId": plan, "files": files }),
        ),
        Subject::Rollback(target) => (
            format!("{ROLLBACK_PATH}/{}", target.as_str()),
            json!({ "planId": plan }),
        ),
    };
    match timing {
        Timing::Unstated => {}
        Timing::NextStart => body["stageOnly"] = true.into(),
        Timing::AtOnce => body["stageOnly"] = false.into(),
    }
    let key = change.idempotency_key();
    let headers = [
        ("if-match", change.if_match.as_str()),
        ("idempotency-key", key.as_str()),
    ];
    let unanswered = match post(client, &path, &headers, &body).await {
        // The request never reached the gateway, or was refused before it.
        Err(code @ (Code::ConnectFailed | Code::Unauthenticated | Code::Forbidden)) => {
            return Err(code.into())
        }
        Err(_) => None,
        Ok(reply) => match reply.status {
            200 | 201 => match answer::<AppliedRecord>(&reply) {
                Ok(applied) if subject.recorded_as(&applied.revision) => return Ok(applied),
                _ => None,
            },
            500..=599 => Some(reply),
            _ => return Err(Refused::of(&reply)),
        },
    };
    let path = format!("{OPERATIONS_PATH}/{key}");
    let found = client
        .exchange(&Exchange::get(&path, MAX_ANSWER_BYTES))
        .await;
    if let Ok(reply) = found {
        match (reply.status, answer::<AppliedRecord>(&reply)) {
            (200, Ok(applied)) if subject.recorded_as(&applied.revision) => return Ok(applied),
            // The gateway answered, and what it answered was that it had
            // recorded nothing.
            (404, _) => {
                if let Some(refused) = unanswered.as_ref().filter(|reply| reply.status == 503) {
                    return Err(Refused::of(refused));
                }
            }
            _ => {}
        }
    }
    Err(Refused {
        diagnostic: Diagnostic::new(Code::ChangeOutcomeUnknown).with_hint(HINT_RERUN),
        refusal: unanswered.and_then(|reply| Refused::of(&reply).refusal),
    })
}

/// Polls until the gateway serves the recorded revision. It has to restart
/// for that, so being unreachable for a while is expected.
async fn wait(client: &AdminClient, applied: &mut AppliedRecord) -> Result<(), Refused> {
    let deadline = Instant::now() + WAIT_LIMIT;
    let mut interval = FIRST_POLL_INTERVAL;
    loop {
        if Instant::now() + interval > deadline {
            return Err(Code::ChangeWaitTimedOut.into());
        }
        tokio::time::sleep(interval).await;
        interval = (interval * 2).min(MAX_POLL_INTERVAL);
        let state = match client
            .exchange(&Exchange::get(STATE_PATH, MAX_ANSWER_BYTES))
            .await
        {
            Ok(reply) if reply.status == 200 => answer::<StateRecord>(&reply)?,
            Ok(reply) if matches!(reply.status, 429 | 502..=504) => continue,
            Ok(reply) => return Err(Refused::of(&reply)),
            Err(Code::ConnectFailed | Code::Timeout | Code::TransportFailed) => continue,
            Err(code) => return Err(code.into()),
        };
        let Some(ledger) = state.ledger else {
            return Err(Code::ChangeSuperseded.into());
        };
        applied.desired = ledger.desired.revision == applied.revision.revision;
        applied.active = ledger.active.as_deref() == Some(applied.revision.revision.as_str());
        applied.restart_pending = ledger.restart_pending;
        if applied.active {
            return Ok(());
        }
        if !applied.desired {
            return Err(Code::ChangeSuperseded.into());
        }
    }
}

/// The `GET` routes answer `404` when the gateway is too old to have them or
/// has no policy.
const READ_REFUSALS: &[(u16, Code)] = &[(404, Code::CapabilitiesUnavailable)];

/// `ggctl status --server URL`.
pub(crate) fn status(invocation: &Invocation, io: &mut Io<'_>) -> Exit {
    let remote = match RemoteArguments::required(invocation) {
        Ok(remote) => remote,
        Err(diagnostic) => return report::error(io, diagnostic),
    };
    let mut result = StatusResult::default();
    let mut diagnostics = Vec::new();
    let state = connect(remote, io)
        .and_then(|client| {
            Ok(remote::block_on(async {
                let body = client
                    .get_json(STATE_PATH, &[], MAX_ANSWER_BYTES, READ_REFUSALS)
                    .await?;
                read(&body)
            })?)
        })
        .and_then(|state| Ok(state?));
    match state {
        Ok(state) => result.state = Some(state),
        Err(Refused { diagnostic, .. }) => diagnostics.push(diagnostic),
    }
    report::finish(
        io,
        Format::of(invocation),
        invocation.command.name,
        &result,
        &diagnostics,
        write_status,
    )
}

/// `ggctl history --server URL [--limit N]`.
pub(crate) fn history(invocation: &Invocation, io: &mut Io<'_>) -> Exit {
    let limit = match invocation.text("--limit") {
        None => Ok(DEFAULT_HISTORY),
        Some((position, text)) => text
            .parse::<usize>()
            .ok()
            .filter(|limit| (1..=MAX_HISTORY).contains(limit))
            .ok_or(Diagnostic::at(Code::InvalidValue, position)),
    };
    let arguments = limit.and_then(|limit| Ok((limit, RemoteArguments::required(invocation)?)));
    let (limit, remote) = match arguments {
        Ok(arguments) => arguments,
        Err(diagnostic) => return report::error(io, diagnostic),
    };
    let mut result = HistoryResult::default();
    let mut diagnostics = Vec::new();
    let listed = connect(remote, io)
        .and_then(|client| Ok(remote::block_on(list(&client, limit, &mut result))?))
        .and_then(|listed| Ok(listed?));
    if let Err(Refused { diagnostic, .. }) = listed {
        diagnostics.push(diagnostic);
    }
    report::finish(
        io,
        Format::of(invocation),
        invocation.command.name,
        &result,
        &diagnostics,
        write_history,
    )
}

/// Reads pages until `limit` revisions were read or none is left. Each page
/// has to go further back, so a wrong answer cannot keep this going.
async fn list(client: &AdminClient, limit: usize, result: &mut HistoryResult) -> Result<(), Code> {
    let mut before: Option<u64> = None;
    while result.revisions.len() < limit {
        let size = (limit - result.revisions.len()).min(MAX_PAGE);
        let (page_size, cursor) = (size.to_string(), before.map(|before| before.to_string()));
        let mut query = vec![("limit", page_size.as_str())];
        if let Some(cursor) = &cursor {
            query.push(("before", cursor));
        }
        let body = client
            .get_json(REVISIONS_PATH, &query, MAX_ANSWER_BYTES, READ_REFUSALS)
            .await?;
        let page: RevisionPageRecord = read(&body)?;
        let descends = page
            .next_before
            .is_none_or(|next| before.is_none_or(|before| next < before));
        if page.revisions.len() > size || !descends {
            return Err(Code::ChangeResponseInvalid);
        }
        result.revisions.extend(page.revisions);
        before = page.next_before;
        result.more = before.is_some();
        if before.is_none() {
            break;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Human reports.

fn write_plan_result(result: &PlanResult, out: &mut dyn Write) -> io::Result<()> {
    write_refusal(result.refusal.as_ref(), out)?;
    let Some(plan) = &result.plan else {
        return writeln!(out, "nothing planned");
    };
    write_plan(plan, out)?;
    if plan.activation.is_none() {
        return writeln!(out, "nothing to apply");
    }
    let (command, subject) = match &plan.rollback_of {
        Some(target) => ("rollback", target.as_str()),
        None => ("apply", "BUNDLE"),
    };
    write!(
        out,
        "to record it:\n  ggctl {command} {subject} --server URL --plan {} --if-match '{}'",
        plan.id, plan.base_etag
    )?;
    for code in &plan.risk_codes {
        write!(out, " --acknowledge {code}")?;
    }
    writeln!(out)
}

fn write_plan(plan: &PlanRecord, out: &mut dyn Write) -> io::Result<()> {
    let list = |items: &[String]| match items {
        [] => "none".to_owned(),
        items => items.join(", "),
    };
    write_diff(&plan.diff, out)?;
    writeln!(out, "plan {} ({})", plan.id, plan.operation)?;
    writeln!(out, "  base           {}", plan.base)?;
    writeln!(out, "  ETag           {}", plan.base_etag)?;
    writeln!(out, "  sections       {}", list(&plan.changed_sections))?;
    writeln!(out, "  permissions    {}", list(&plan.required_permissions))?;
    writeln!(out, "  risks          {}", list(&plan.risk_codes))?;
    if !plan.acknowledgeable_online {
        writeln!(
            out,
            "  these risks cannot be acknowledged online: use the deployment channel"
        )?;
    }
    Ok(())
}

/// One line per change of a served diff, in `ggctl diff`'s form.
pub(crate) fn write_diff(diff: &Value, out: &mut dyn Write) -> io::Result<()> {
    let text = |value: &Value| value.as_str().unwrap_or("?").to_owned();
    let changes = diff["changes"].as_array().map_or(&[][..], Vec::as_slice);
    if changes.is_empty() {
        return writeln!(out, "no changes");
    }
    for change in changes {
        let value = &change["value"];
        let shown = match value["display"].as_str() {
            Some("shown") => format!("{} -> {}", value["before"], value["after"]),
            Some("reference") => "reference changed".to_owned(),
            _ => "value withheld".to_owned(),
        };
        write!(
            out,
            "{:<6}  {}  {} {shown}, {}, {}",
            text(&change["severity"]),
            text(&change["field"]),
            text(&change["kind"]),
            text(&change["class"]),
            text(&change["effect"]),
        )?;
        let codes: Vec<&str> = change["riskCodes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if !codes.is_empty() {
            write!(out, "  [{}]", codes.join(", "))?;
        }
        writeln!(out)?;
    }
    Ok(())
}

pub(crate) fn write_refusal(refusal: Option<&Refusal>, out: &mut dyn Write) -> io::Result<()> {
    match refusal {
        Some(Refusal {
            status,
            reason: Some(reason),
        }) => writeln!(out, "refused: {reason} (HTTP {status})"),
        Some(Refusal { status, .. }) => writeln!(out, "refused (HTTP {status})"),
        None => Ok(()),
    }
}

fn write_revision(revision: &RevisionRecord, out: &mut dyn Write) -> io::Result<()> {
    write!(
        out,
        "{} (sequence {}, {}",
        revision.revision, revision.sequence, revision.operation
    )?;
    if let Some(target) = &revision.rollback_of {
        write!(out, " of {target}")?;
    }
    write!(out, ", bundle {}", revision.bundle.name)?;
    if !revision.changed_sections.is_empty() {
        write!(out, ", changed {}", revision.changed_sections.join(", "))?;
    }
    writeln!(out, ")")
}

fn write_change(result: &ChangeResult, out: &mut dyn Write) -> io::Result<()> {
    write_refusal(result.refusal.as_ref(), out)?;
    let Some(change) = &result.change else {
        if let Some(plan) = &result.plan {
            write_plan(plan, out)?;
        }
        return writeln!(out, "no recorded revision to report");
    };
    write!(
        out,
        "{}: ",
        if change.replayed {
            "already recorded"
        } else {
            "recorded"
        }
    )?;
    write_revision(&change.revision, out)?;
    match (change.active, change.desired) {
        (true, _) => writeln!(out, "the gateway serves it"),
        (false, true) => writeln!(out, "the gateway serves it once it restarts"),
        (false, false) => writeln!(out, "a later revision has replaced it"),
    }
}

fn write_status(result: &StatusResult, out: &mut dyn Write) -> io::Result<()> {
    let Some(state) = &result.state else {
        return writeln!(out, "status: not read");
    };
    writeln!(out, "source mode: {}", state.source_mode)?;
    if let Some(bundle) = &state.bundle {
        writeln!(out, "serving:")?;
        writeln!(out, "  source digest    {}", bundle.source_digest)?;
        writeln!(out, "  semantic digest  {}", bundle.semantic_digest)?;
    }
    match state.drift.as_deref() {
        Some("changed") => writeln!(
            out,
            "the mounted bundle has changed; the gateway reads it when it restarts"
        )?,
        Some("unreadable") => writeln!(
            out,
            "the mounted bundle cannot be read; the gateway would not start with it"
        )?,
        _ => {}
    }
    for (source, supplied) in [
        ("environment", "the environment"),
        ("bundle", "the bundle"),
        ("ledger", "the active revision"),
        ("profile", "the bundle's profile"),
        ("bootstrap", "host inputs beside the bundle"),
    ] {
        let settings: Vec<&str> = state
            .settings
            .iter()
            .filter(|setting| setting.source == source)
            .map(|setting| setting.setting.as_str())
            .collect();
        if !settings.is_empty() {
            writeln!(out, "set by {supplied}: {}", settings.join(", "))?;
        }
    }
    let Some(ledger) = &state.ledger else {
        return Ok(());
    };
    write!(out, "desired: ")?;
    write_revision(&ledger.desired, out)?;
    writeln!(
        out,
        "active: {}",
        ledger.active.as_deref().unwrap_or("none")
    )?;
    if ledger.restart_pending {
        writeln!(
            out,
            "the gateway serves the desired revision once it restarts"
        )?;
    }
    Ok(())
}

fn write_history(result: &HistoryResult, out: &mut dyn Write) -> io::Result<()> {
    if result.revisions.is_empty() {
        return writeln!(out, "no revisions");
    }
    for revision in &result.revisions {
        write_revision(revision, out)?;
    }
    if result.more {
        writeln!(out, "older revisions exist; list more with --limit")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_is_repeated_only_in_its_grammar() {
        for reason in ["plan.unknown", "config_source_read_only", "ledger.full"] {
            assert!(is_reason(reason), "{reason}");
        }
        for reason in [
            "",
            ".",
            "plan.",
            "Plan",
            "plan unknown",
            "plan\u{1b}[2J",
            "1a",
        ] {
            assert!(!is_reason(reason), "{reason:?}");
        }
        assert!(!is_reason(&"a".repeat(65)));
    }

    #[test]
    fn the_key_is_the_plans_and_in_the_gateways_grammar() {
        let plan = PlanId::from_random([7; 16]);
        let change = Change {
            plan: plan.clone(),
            if_match: "\"sha256:0\"".to_owned(),
            acknowledged: Vec::new(),
            stage_only: false,
            wait: false,
        };
        let key = change.idempotency_key();
        assert_eq!(key, format!("ggctl.{}", plan.as_str()));
        assert!(key.len() <= 128);
        assert!(key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte)));
    }
}
