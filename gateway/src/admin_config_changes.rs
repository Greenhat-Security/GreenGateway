//! Changing the configuration through the admin API (issue #242, ADR-0008,
//! "Plan, risk acknowledgment, and conditional apply").
//!
//! - `POST /config/validate` runs a submitted bundle through the production
//!   validators and keeps nothing. It works in every source mode.
//! - `POST /config/comparisons` compares a submitted bundle with the one this
//!   gateway is configured with and keeps nothing. It works wherever there is
//!   one.
//! - `POST /config/plans` compares a submitted bundle, or an earlier
//!   revision, with the desired revision and records an expiring plan only its
//!   creator can read, acknowledge or stage.
//! - `POST /config/plans/{id}/acknowledgements` accepts exactly the plan's
//!   risk codes.
//! - `POST /config/revisions` and `POST /config/rollback/{id}` record the
//!   planned revision as the desired one. The running gateway keeps serving the
//!   active revision, and the next start activates the desired one, unless
//!   the request asks for a `live` change to take effect at once
//!   ([`super::admin_config_activation`]).
//! - `GET /config/operations/{id}` reads what an idempotency key recorded, for
//!   a client that lost the answer.
//!
//! Every decision is [`gateway_config::revisions::RevisionService`]'s, which
//! compiles what it is given itself. The ledger record is the change's
//! evidence, written in the commit; the audit event follows it.
use super::*;
use gateway_config::{
    bundle::{
        read_bundle_files, BundleDiagnostic, FileName, ProductionBundle, ProductionValidators,
        ReadOptions, MAX_BUNDLE_BYTES, MAX_DIRECTORY_ENTRIES,
    },
    ledger::{AuthMode, LedgerActor, LedgerError, Operation, PlanId, RevisionId},
    revisions::{
        bundle_semantic_digest,
        report::{AppliedRecord, ComparisonRecord, PlanRecord, ServedBundleRecord},
        revision_etag, Applied, ApplyRequest, PlanSubject, RevisionError, ADMIN_CONFIG_WRITE,
    },
    semantic_diff::compare_production_bundles,
};
use std::{collections::BTreeMap, fmt, time::SystemTime};

/// The largest body that is not a bundle.
const MAX_SMALL_BODY_BYTES: usize = 64 * 1024;

/// A submitted bundle: each file's text by its name in the flat bundle
/// directory. A repeated or malformed name is refused, never resolved.
struct SubmittedFiles(BTreeMap<FileName, Vec<u8>>);

impl<'de> Deserialize<'de> for SubmittedFiles {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Files;
        impl<'de> serde::de::Visitor<'de> for Files {
            type Value = SubmittedFiles;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("the bundle's files by name")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut entries: A,
            ) -> Result<SubmittedFiles, A::Error> {
                use serde::de::Error;
                let mut files = BTreeMap::new();
                while let Some((name, text)) = entries.next_entry::<String, String>()? {
                    let name =
                        FileName::parse(&name).ok_or_else(|| A::Error::custom("file name"))?;
                    if files.len() == MAX_DIRECTORY_ENTRIES
                        || files.insert(name, text.into_bytes()).is_some()
                    {
                        return Err(A::Error::custom("files"));
                    }
                }
                Ok(SubmittedFiles(files))
            }
        }
        deserializer.deserialize_map(Files)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateBody {
    files: SubmittedFiles,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PlanBody {
    files: Option<SubmittedFiles>,
    rollback_to: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AcknowledgeBody {
    risk_codes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StageBody {
    plan_id: String,
    files: SubmittedFiles,
    #[serde(default = "staged")]
    stage_only: bool,
}

/// A change waits for the next start unless the request says otherwise.
fn staged() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RollbackBody {
    plan_id: String,
    #[serde(default = "staged")]
    stage_only: bool,
}

/// One problem with a submitted bundle, as `ggctl validate` reports it: a
/// stable code and a place, never a value.
#[derive(Serialize)]
struct DiagnosticRecord {
    severity: &'static str,
    code: &'static str,
    message: &'static str,
    file: Option<String>,
    pointer: String,
    line: Option<u32>,
    column: Option<u32>,
}

impl DiagnosticRecord {
    fn of(diagnostic: &BundleDiagnostic) -> Self {
        Self {
            severity: diagnostic.severity.as_str(),
            code: diagnostic.code.as_str(),
            message: diagnostic.code.message(),
            file: diagnostic
                .file
                .as_ref()
                .map(|file| file.as_str().to_owned()),
            pointer: diagnostic.pointer.to_string(),
            line: diagnostic.position.map(|position| position.line),
            column: diagnostic.position.map(|position| position.column),
        }
    }
}

/// `POST /config/validate`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ValidationResult {
    valid: bool,
    /// Present when valid.
    bundle: Option<ServedBundleRecord>,
    diagnostics: Vec<DiagnosticRecord>,
}

/// `POST /v1{ADMIN_PREFIX}/config/validate`: `admin:config:validate`.
pub(super) async fn config_validate_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    record_request(CONFIG_VALIDATE_ADMIN_ROUTE);
    let validated = async {
        authorize(&state, principal, &[ADMIN_CONFIG_VALIDATE_PERMISSION])?;
        let body: ValidateBody = json_body(&headers, body, bundle_body_limit(&state)).await?;
        let result = tokio::task::spawn_blocking(move || validate(body.files.0))
            .await
            .map_err(|_| unfinished())?;
        Ok(no_store(result))
    };
    settle(validated.await)
}

fn validate(files: BTreeMap<FileName, Vec<u8>>) -> ValidationResult {
    let report = read_bundle_files(files, ReadOptions { strict: true }, &ProductionValidators);
    let bundle = report.bundle.as_ref().and_then(identity);
    ValidationResult {
        valid: bundle.is_some(),
        bundle,
        diagnostics: report
            .diagnostics
            .iter()
            .map(DiagnosticRecord::of)
            .collect(),
    }
}

/// A bundle by its digests; `None` when it has no normal form.
fn identity(bundle: &ProductionBundle) -> Option<ServedBundleRecord> {
    Some(ServedBundleRecord {
        api_version: bundle.api_version.as_str().to_owned(),
        source_digest: bundle.source_digest.clone(),
        semantic_digest: bundle_semantic_digest(bundle)?,
    })
}

/// `POST /v1{ADMIN_PREFIX}/config/comparisons`: `admin:config:validate` and
/// `admin:config:read`, as for a plan, whose diff it is.
pub(super) async fn config_comparisons_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    record_request(CONFIG_COMPARISONS_ADMIN_ROUTE);
    let compared = async {
        let permissions = [
            ADMIN_CONFIG_VALIDATE_PERMISSION,
            ADMIN_CONFIG_READ_PERMISSION,
        ];
        authorize(&state, principal, &permissions)?;
        let Some(owner) = state.config.bundle.clone() else {
            return Err(Box::new(refused(
                StatusCode::CONFLICT,
                "this gateway's configuration comes from its environment, which a bundle cannot be compared with",
                "config_source_not_comparable",
            )));
        };
        let body: ValidateBody = json_body(&headers, body, bundle_body_limit(&state)).await?;
        let record = tokio::task::spawn_blocking(move || compare(&owner, body.files.0))
            .await
            .map_err(|_| unfinished())??;
        Ok(no_store(record))
    };
    settle(compared.await)
}

fn compare(
    owner: &config::bundle::BundleAuthority,
    files: BTreeMap<FileName, Vec<u8>>,
) -> ResponseResult<ComparisonRecord> {
    let read = read_bundle_files(files, ReadOptions { strict: true }, &ProductionValidators);
    let candidate = read
        .bundle
        .ok_or_else(|| configuration_refusal(RevisionError::Invalid(read.diagnostics)))?;
    let (base, revision) = owner
        .configured()
        .map_err(configuration_refusal)?
        .ok_or_else(|| configuration_refusal(RevisionError::BaseInvalid))?;
    let normal = |bundle| {
        identity(bundle).ok_or_else(|| configuration_refusal(RevisionError::NotNormalizable))
    };
    let diff = serde_json::to_value(compare_production_bundles(&base, &candidate))
        .map_err(|_| unfinished())?;
    Ok(ComparisonRecord {
        source_mode: owner.source_mode().as_str().to_owned(),
        revision: revision.map(|revision| revision.as_str().to_owned()),
        base: normal(&base)?,
        candidate: normal(&candidate)?,
        diff,
    })
}

/// `POST /v1{ADMIN_PREFIX}/config/plans`: `admin:config:validate` and
/// `admin:config:read`, because a plan shows the change from what is
/// configured now.
pub(super) async fn config_plans_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    record_request(CONFIG_PLANS_ADMIN_ROUTE);
    let planned = async {
        let permissions = [
            ADMIN_CONFIG_VALIDATE_PERMISSION,
            ADMIN_CONFIG_READ_PERMISSION,
        ];
        let (principal, _) = authorize(&state, principal, &permissions)?;
        require_ledger(&state)?;
        let actor = ledger_actor(&principal)?;
        let body: PlanBody = json_body(&headers, body, bundle_body_limit(&state)).await?;
        let subject = match (body.files, body.rollback_to) {
            (Some(files), None) => PlanSubject::Bundle(files.0),
            (None, Some(target)) => PlanSubject::Rollback(
                RevisionId::parse(&target)
                    .ok_or_else(|| configuration_refusal(RevisionError::RollbackTargetUnknown))?,
            ),
            _ => return Err(invalid_body()),
        };
        let id = new_plan_id()?;
        let plan = with_ledger(&state, move |ledger| {
            ledger.create_plan(id, actor, subject, SystemTime::now())
        })
        .await?;
        plan_response(StatusCode::CREATED, &plan)
    };
    settle(planned.await)
}

/// `GET /v1{ADMIN_PREFIX}/config/plans/{id}`: `admin:config:read`, and only
/// the plan's creator.
pub(super) async fn config_plan_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
    id: Result<Path<String>, axum::extract::rejection::PathRejection>,
) -> Response {
    record_request(CONFIG_PLAN_ADMIN_ROUTE);
    let read = async {
        let (principal, _) = authorize(&state, principal, &[ADMIN_CONFIG_READ_PERMISSION])?;
        let actor = ledger_actor(&principal)?;
        // Another actor's plan is as unknown as an expired one, and so is
        // every plan outside ledger mode.
        let unknown = || {
            refused(
                StatusCode::NOT_FOUND,
                "no live plan of yours has this ID",
                RevisionError::PlanUnknown.code(),
            )
        };
        let id = plan_id(id).ok_or_else(|| Box::new(unknown()))?;
        let plan = read_ledger(&state, move |ledger| {
            Ok(ledger.plan(&id, &actor, SystemTime::now()))
        })
        .await?
        .flatten()
        .ok_or_else(|| Box::new(unknown()))?;
        plan_response(StatusCode::OK, &plan)
    };
    settle(read.await)
}

/// `POST /v1{ADMIN_PREFIX}/config/plans/{id}/acknowledgements`:
/// `admin:config:write`, and only the plan's creator.
pub(super) async fn config_acknowledgements_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
    id: Result<Path<String>, axum::extract::rejection::PathRejection>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    record_request(CONFIG_ACKNOWLEDGEMENTS_ADMIN_ROUTE);
    let acknowledged = async {
        let (principal, _) = authorize(&state, principal, &[ADMIN_CONFIG_WRITE])?;
        require_ledger(&state)?;
        let actor = ledger_actor(&principal)?;
        let body: AcknowledgeBody = json_body(&headers, body, MAX_SMALL_BODY_BYTES).await?;
        let id = plan_id(id).ok_or_else(|| configuration_refusal(RevisionError::PlanUnknown))?;
        let plan = with_ledger(&state, move |ledger| {
            ledger.acknowledge(&id, &actor, &body.risk_codes, SystemTime::now())
        })
        .await?;
        plan_response(StatusCode::OK, &plan)
    };
    settle(acknowledged.await)
}

/// `POST /v1{ADMIN_PREFIX}/config/revisions`: `admin:config:write` and the
/// union of permissions the plan names. `If-Match` and `Idempotency-Key` are
/// required.
pub(super) async fn config_stage_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
    request: AxumRequest,
) -> Response {
    record_request(CONFIG_REVISIONS_ADMIN_ROUTE);
    let (parts, body) = request.into_parts();
    let pins = parts.extensions.clone();
    let staged = async move {
        let caller = authorize(&state, principal, &[ADMIN_CONFIG_WRITE])?;
        require_ledger(&state)?;
        let body: StageBody = json_body(&parts.headers, body, bundle_body_limit(&state)).await?;
        let subject = PlanSubject::Bundle(body.files.0);
        stage(
            &state,
            caller,
            &parts,
            &body.plan_id,
            subject,
            body.stage_only,
        )
        .await
    };
    document_change_to_completion(
        pins,
        Box::pin(async { counted("apply", settle(staged.await)) }),
    )
    .await
}

/// `POST /v1{ADMIN_PREFIX}/config/rollback/{id}`: as
/// [`config_stage_endpoint`], for a plan made with `rollbackTo`.
pub(super) async fn config_rollback_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
    target: Result<Path<String>, axum::extract::rejection::PathRejection>,
    request: AxumRequest,
) -> Response {
    record_request(CONFIG_ROLLBACK_ADMIN_ROUTE);
    let (parts, body) = request.into_parts();
    let pins = parts.extensions.clone();
    let staged = async move {
        let caller = authorize(&state, principal, &[ADMIN_CONFIG_WRITE])?;
        require_ledger(&state)?;
        let body: RollbackBody = json_body(&parts.headers, body, MAX_SMALL_BODY_BYTES).await?;
        let target = target
            .ok()
            .and_then(|Path(target)| RevisionId::parse(&target))
            .ok_or_else(|| configuration_refusal(RevisionError::RollbackTargetUnknown))?;
        let subject = PlanSubject::Rollback(target);
        stage(
            &state,
            caller,
            &parts,
            &body.plan_id,
            subject,
            body.stage_only,
        )
        .await
    };
    document_change_to_completion(
        pins,
        Box::pin(async { counted("rollback", settle(staged.await)) }),
    )
    .await
}

/// Counts a request to record a revision by how it ended.
fn counted(operation: &'static str, response: Response) -> Response {
    let result = match response.status() {
        status if status.is_success() => "recorded",
        status if status.is_server_error() => "failed",
        _ => "refused",
    };
    ::metrics::counter!(
        metrics::CONFIG_CHANGES_TOTAL,
        "operation" => operation,
        "result" => result
    )
    .increment(1);
    response
}

/// Records a planned revision as the desired one. With `stage_only` unset it
/// takes effect at once ([`activate`]), or is refused when it cannot.
async fn stage(
    state: &StatusAdminState,
    (principal, rbac): Caller,
    parts: &http::request::Parts,
    plan: &str,
    subject: PlanSubject,
    stage_only: bool,
) -> ResponseResult<Response> {
    let if_match = match exact_strong_if_match(&parts.headers) {
        Ok(etag) => Some(etag),
        Err(ToolPlaygroundIfMatchError::Missing) => None,
        Err(ToolPlaygroundIfMatchError::Invalid) => {
            return Err(Box::new(refused(
                StatusCode::BAD_REQUEST,
                "If-Match must be exactly one strong entity tag",
                "invalid_if_match",
            )))
        }
    };
    let request = ApplyRequest {
        plan: PlanId::parse(plan)
            .ok_or_else(|| configuration_refusal(RevisionError::PlanUnknown))?,
        actor: ledger_actor(&principal)?,
        if_match,
        idempotency_key: idempotency_key(&parts.headers)?,
        subject,
        stage_only,
    };
    if !stage_only {
        return activate(state, (principal, rbac), parts, request).await;
    }
    let plan = request.plan.clone();
    let (planned, owner) = (plan.clone(), request.actor.clone());
    let permissions = with_ledger(state, move |ledger| {
        Ok(ledger
            .plan(&planned, &owner, SystemTime::now())
            .map(|plan| plan.required_permissions))
    })
    .await?;
    // A plan that is gone is refused, or answered as a replay, below; an
    // apply that no longer matches its plan is refused as stale.
    refuse_staged_policy_change(&state.policy, &permissions.unwrap_or_default())?;
    let holder = principal.clone();
    let applied = with_ledger(state, move |ledger| {
        ledger.apply(
            request,
            |permission| rbac.principal_has_permission(&holder, permission),
            SystemTime::now(),
        )
    })
    .await?;
    if !applied.replayed {
        emit_staged(state, parts, &principal, &plan, &applied);
    }
    let status = if applied.replayed {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    applied_response(status, &applied)
}

/// `GET /v1{ADMIN_PREFIX}/config/operations/{id}`: `admin:config:read`. The
/// ID is the idempotency key the change was sent with.
pub(super) async fn config_operation_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
    id: Result<Path<String>, axum::extract::rejection::PathRejection>,
) -> Response {
    record_request(CONFIG_OPERATION_ADMIN_ROUTE);
    let read = async {
        authorize(&state, principal, &[ADMIN_CONFIG_READ_PERMISSION])?;
        let found = match id {
            Ok(Path(key)) => read_ledger(&state, move |ledger| ledger.operation(&key)).await?,
            Err(_) => None,
        };
        let applied = found.flatten().ok_or_else(|| {
            Box::new(refused(
                StatusCode::NOT_FOUND,
                "no configuration change was recorded under this idempotency key",
                "operation_not_found",
            ))
        })?;
        applied_response(StatusCode::OK, &applied)
    };
    settle(read.await)
}

pub(super) type Caller = (auth::Principal, middleware::rbac::RbacState);

/// The caller, once it holds every one of `permissions`. Nothing of the
/// request is read before.
pub(super) fn authorize(
    state: &StatusAdminState,
    principal: Option<Extension<auth::Principal>>,
    permissions: &[&str],
) -> ResponseResult<Caller> {
    let Some(Extension(principal)) = principal else {
        return Err(Box::new(unauthorized()));
    };
    let mut rbac = None;
    for permission in permissions {
        rbac = Some(authorize_config(state, &principal, permission)?.clone());
    }
    match rbac {
        Some(rbac) => Ok((principal, rbac)),
        None => Err(Box::new(internal_server_error("no permission was asked"))),
    }
}

/// Only a ledger can be planned against and changed.
fn require_ledger(state: &StatusAdminState) -> ResponseResult<()> {
    if source_mode(state) == SourceMode::Ledger {
        return Ok(());
    }
    Err(Box::new(refused(
        StatusCode::CONFLICT,
        "this gateway's configuration comes from its environment or a mounted bundle, which the admin API does not change",
        CONFIG_SOURCE_READ_ONLY_REASON,
    )))
}

/// [`read_ledger`] for a request [`require_ledger`] admitted, with the
/// service's refusals answered as ADR-0008 answers them.
async fn with_ledger<T: Send + 'static>(
    state: &StatusAdminState,
    change: impl FnOnce(&mut config::bundle::ConfigRevisions) -> Result<T, RevisionError>
        + Send
        + 'static,
) -> ResponseResult<T> {
    match read_ledger(state, move |ledger| Ok(change(ledger))).await? {
        Some(Ok(value)) => Ok(value),
        Some(Err(error)) => Err(configuration_refusal(error)),
        None => Err(unfinished()),
    }
}

/// A refused change as ADR-0008 answers it, with a stable `reason`.
pub(super) fn configuration_refusal(error: RevisionError) -> Box<Response> {
    let status = match &error {
        RevisionError::PreconditionRequired(_) => StatusCode::PRECONDITION_REQUIRED,
        RevisionError::IdempotencyKeyInvalid => StatusCode::BAD_REQUEST,
        RevisionError::PreconditionFailed { .. } => StatusCode::PRECONDITION_FAILED,
        RevisionError::RollbackTargetUnknown => StatusCode::NOT_FOUND,
        RevisionError::Invalid(_)
        | RevisionError::NotNormalizable
        | RevisionError::Unclassified
        | RevisionError::AcknowledgementMismatch => StatusCode::UNPROCESSABLE_ENTITY,
        RevisionError::QuotaExceeded => StatusCode::TOO_MANY_REQUESTS,
        RevisionError::Forbidden(_) => StatusCode::FORBIDDEN,
        RevisionError::RollbackTargetIsHead
        | RevisionError::BaseInvalid
        | RevisionError::NotApplicable(_)
        | RevisionError::PlanIdInUse
        | RevisionError::PlanUnknown
        | RevisionError::PlanStale
        | RevisionError::NoChange
        | RevisionError::AcknowledgementRequired
        | RevisionError::NothingToAcknowledge
        | RevisionError::NotAcknowledgeable(_)
        | RevisionError::IdempotencyConflict
        | RevisionError::RestartRequired
        | RevisionError::RestartPending
        | RevisionError::OfflineActorRequired
        | RevisionError::Ledger(LedgerError::Full) => StatusCode::CONFLICT,
        RevisionError::Ledger(_) => return Box::new(ledger_unavailable(&error)),
    };
    let mut body = json!({ "error": error.to_string(), "reason": error.code() });
    if let RevisionError::Invalid(diagnostics) = &error {
        body["diagnostics"] = json!(diagnostics
            .iter()
            .map(DiagnosticRecord::of)
            .collect::<Vec<_>>());
    }
    Box::new((status, Json(body)).into_response())
}

pub(super) fn unfinished() -> Box<Response> {
    Box::new(internal_server_error(
        "the configuration request did not finish",
    ))
}

pub(super) fn settle(outcome: ResponseResult<Response>) -> Response {
    outcome.unwrap_or_else(|response| *response)
}

/// A bundle body's bound: `MAX_BODY_SIZE`, and never more than a bundle can
/// need as JSON text, where a byte takes at most six.
fn bundle_body_limit(state: &StatusAdminState) -> usize {
    state
        .config
        .max_body_size
        .min(MAX_BUNDLE_BYTES.saturating_mul(6))
}

pub(super) async fn json_body<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> ResponseResult<T> {
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        // As the request pipeline answers a type VALIDATION_ALLOWED_CONTENT_TYPES
        // does not list.
        return Err(Box::new(
            (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Json(json!({
                    "error": "unsupported media type",
                    "allowed_content_types": ["application/json"],
                })),
            )
                .into_response(),
        ));
    }
    let bytes = read_request_body(body, limit).await?;
    // The parser's message can quote the body, so it is not repeated.
    serde_json::from_slice(&bytes).map_err(|_| invalid_body())
}

fn invalid_body() -> Box<Response> {
    Box::new(refused(
        StatusCode::BAD_REQUEST,
        "the request body is not the JSON object this route accepts",
        "invalid_body",
    ))
}

fn idempotency_key(headers: &HeaderMap) -> ResponseResult<Option<String>> {
    let mut values = headers.get_all("idempotency-key").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    match (value.to_str(), values.next()) {
        (Ok(value), None) => Ok(Some(value.to_owned())),
        _ => Err(configuration_refusal(RevisionError::IdempotencyKeyInvalid)),
    }
}

fn plan_id(id: Result<Path<String>, axum::extract::rejection::PathRejection>) -> Option<PlanId> {
    id.ok().and_then(|Path(id)| PlanId::parse(&id))
}

fn new_plan_id() -> ResponseResult<PlanId> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| {
        Box::new(service_unavailable(
            "the operating system's random source is unavailable",
        ))
    })?;
    Ok(PlanId::from_random(random))
}

/// The identity a plan belongs to and a revision records: subject, canonical
/// issuer and kind, never a role, an email address or a credential.
pub(super) fn ledger_actor(principal: &auth::Principal) -> ResponseResult<LedgerActor> {
    let actor = auth::change_actor::ChangeActor::from_principal(principal);
    let mode = match principal.auth_method {
        auth::AuthMethod::Cookie => AuthMode::SessionCookie,
        auth::AuthMethod::Bearer => AuthMode::BearerToken,
        auth::AuthMethod::ClientCertificate => AuthMode::ClientCertificate,
        auth::AuthMethod::ServiceToken => AuthMode::ServiceToken,
    };
    let recorded = match mode {
        AuthMode::ServiceToken => LedgerActor::service_token(actor.subject()),
        _ => LedgerActor::principal(actor.subject(), actor.issuer(), mode),
    };
    recorded.map_err(|_| {
        Box::new(refused(
            StatusCode::FORBIDDEN,
            "this caller's identity cannot be recorded in the configuration ledger",
            "actor_not_recordable",
        ))
    })
}

fn plan_response(
    status: StatusCode,
    plan: &gateway_config::revisions::Plan,
) -> ResponseResult<Response> {
    let record = PlanRecord::of(plan).map_err(|_| unfinished())?;
    let mut response = no_store(record);
    *response.status_mut() = status;
    Ok(response)
}

/// The `ETag` names the revision the change recorded: the `If-Match` of the
/// next one, while nothing else follows it.
pub(super) fn applied_response(status: StatusCode, applied: &Applied) -> ResponseResult<Response> {
    let etag =
        HeaderValue::from_str(&revision_etag(&applied.revision)).map_err(|_| unfinished())?;
    let mut response = no_store(AppliedRecord::of(applied));
    *response.status_mut() = status;
    response.headers_mut().insert(header::ETAG, etag);
    Ok(response)
}

/// What is wrong with a document the ledger refused, for a route that answers
/// in its own form: where, and a fixed text, never a value. `None` when the
/// document was not the reason.
pub(super) fn edit_problems(error: &RevisionError) -> Option<Vec<String>> {
    let RevisionError::Invalid(diagnostics) = error else {
        return None;
    };
    Some(
        diagnostics
            .iter()
            .map(|diagnostic| format!("{}: {}", diagnostic.pointer, diagnostic.code.message()))
            .collect(),
    )
}

/// `config.activated` for a policy or tools change this gateway recorded in
/// its ledger and serves: who made it, under which plan, and what changed by
/// codes.
pub(super) fn emit_configuration_edited(
    audit_log: &audit::AuditLog,
    client_ip_policy: &client_ip::ClientIpPolicy,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    edit: &config::bundle::RecordedEdit,
    plan: Option<&PlanId>,
) {
    let mut payload = edit.activated_payload();
    if let Some(plan) = plan {
        payload["plan"] = plan.as_str().into();
    }
    audit_log.emit(audit::AuditEvent::new(
        audit::event::CONFIG_ACTIVATED,
        client_ip::request_id(&parts.headers, &parts.extensions),
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, client_ip_policy),
        Some(auth::actor_from_principal(principal)),
        payload,
    ));
}

/// `config.revision_staged` or `config.rolled_back`: opaque IDs, section names
/// and codes, never a value.
pub(super) fn emit_staged(
    state: &StatusAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    plan: &PlanId,
    applied: &Applied,
) {
    let revision = &applied.revision;
    let mut payload = json!({
        "revision": revision.revision.as_str(),
        "parent": revision.parent.as_ref().map(|parent| parent.revision.as_str()),
        "plan": plan.as_str(),
        "api_version": revision.bundle.api_version.as_str(),
        "changed_sections": revision.codes.changed_sections(),
        "risk_codes": revision.codes.risk_codes(),
        "restart_pending": applied.restart_pending,
    });
    let event = match &revision.operation {
        Operation::Rollback { target } => {
            payload["rollback_of"] = target.as_str().into();
            audit::event::CONFIG_ROLLED_BACK
        }
        Operation::Seed | Operation::Apply => audit::event::CONFIG_REVISION_STAGED,
    };
    let client_ip_policy = client_ip::ClientIpPolicy::from_config(&state.config);
    state.audit.emit(audit::AuditEvent::new(
        event,
        client_ip::request_id(&parts.headers, &parts.extensions),
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &client_ip_policy),
        Some(auth::actor_from_principal(principal)),
        payload,
    ));
}
