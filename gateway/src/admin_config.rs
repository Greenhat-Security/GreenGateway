//! The reads of the configuration admin API (issue #242, ADR-0008).
//! `admin_config_changes` holds the routes that take configuration.
//!
//! - `GET /v1{ADMIN_PREFIX}/config/capabilities` is the version handshake:
//!   the `GatewayCapabilities` document `ggctl` reads before any
//!   configuration operation, built by the shared `gateway-config` crate that
//!   `ggctl` reads it with.
//! - `GET /v1{ADMIN_PREFIX}/config` reports where the configuration this
//!   gateway serves came from, by digest, and the ledger's pointer.
//! - `GET /v1{ADMIN_PREFIX}/config/revisions` and `.../revisions/{id}` read
//!   the ledger's history. A gateway with no ledger has none.
//!
//! No answer holds a setting's value, a path or document content.
use super::*;
use gateway_config::{
    capabilities::GatewayCapabilities,
    ledger::{RevisionId, MAX_REVISION_PAGE},
    revisions::{
        report::{LedgerRecord, RevisionRecord},
        revision_etag, RevisionError,
    },
    semantic_diff::SemanticDiff,
};

pub(super) use gateway_config::capabilities::SourceMode;

/// Revisions on a page when the request names no `limit`.
const DEFAULT_REVISION_PAGE: usize = 50;

/// Every configuration read needs a principal holding `admin:config:read`.
fn authorize_read(
    state: &StatusAdminState,
    principal: Option<Extension<auth::Principal>>,
) -> ResponseResult<()> {
    let Some(Extension(principal)) = principal else {
        return Err(Box::new(unauthorized()));
    };
    authorize_config(state, &principal, ADMIN_CONFIG_READ_PERMISSION).map(drop)
}

pub(super) fn authorize_config<'a>(
    state: &'a StatusAdminState,
    principal: &auth::Principal,
    permission: &str,
) -> ResponseResult<&'a middleware::rbac::RbacState> {
    match authorized_status_state(state, principal, permission) {
        Ok(rbac) => Ok(rbac),
        Err(AdminReadAuthzError::NotConfigured) => Err(Box::new(config_rbac_not_configured())),
        Err(AdminReadAuthzError::Forbidden(permission)) => {
            Err(Box::new(admin_permission_denied_response(permission)))
        }
    }
}

pub(super) fn no_store(body: impl Serialize) -> Response {
    let mut response = Json(body).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `GET /v1{ADMIN_PREFIX}/config/capabilities`: `admin:config:read`, behind
/// the admin authentication and RBAC layers like every admin read route.
pub(super) async fn config_capabilities_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
) -> Response {
    record_request(CONFIG_CAPABILITIES_ADMIN_ROUTE);
    if let Err(response) = authorize_read(&state, principal) {
        return *response;
    }
    no_store(GatewayCapabilities::serving(
        env!("CARGO_PKG_VERSION"),
        source_mode(&state),
    ))
}

pub(super) fn source_mode(state: &StatusAdminState) -> SourceMode {
    state
        .config
        .bundle
        .as_ref()
        .map_or(SourceMode::Environment, |bundle| bundle.source_mode())
}

/// `GET /config`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigState {
    source_mode: &'static str,
    /// The bundle this process compiled and serves; `null` when the process
    /// environment is the configuration.
    bundle: Option<ServedBundle>,
    /// The ledger's pointer; `null` outside ledger mode.
    ledger: Option<LedgerRecord>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ServedBundle {
    pub(super) api_version: &'static str,
    pub(super) source_digest: String,
    pub(super) semantic_digest: String,
}

/// `GET /v1{ADMIN_PREFIX}/config`: `admin:config:read`. In ledger mode the
/// `ETag` is the strong validator of the desired revision.
pub(super) async fn config_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
) -> Response {
    record_request(CONFIG_ADMIN_ROUTE);
    if let Err(response) = authorize_read(&state, principal) {
        return *response;
    }
    let pointer = match read_ledger(&state, |ledger| ledger.state()).await {
        Ok(pointer) => pointer,
        Err(response) => return *response,
    };
    let etag = pointer
        .as_ref()
        .map(|pointer| HeaderValue::from_str(&revision_etag(&pointer.desired)));
    let mut response = no_store(ConfigState {
        source_mode: source_mode(&state).as_str(),
        bundle: state.config.bundle.as_ref().map(|bundle| ServedBundle {
            api_version: bundle.api_version(),
            source_digest: bundle.source_digest().to_owned(),
            semantic_digest: bundle.semantic_digest().to_owned(),
        }),
        ledger: pointer.as_ref().map(LedgerRecord::of),
    });
    match etag {
        None => {}
        Some(Ok(etag)) => {
            response.headers_mut().insert(header::ETAG, etag);
        }
        Some(Err(_)) => return internal_server_error("the configuration ETag is not a header"),
    }
    response
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfigRevisionsParams {
    /// Only revisions with a smaller sequence.
    before: Option<u64>,
    limit: Option<usize>,
}

/// `GET /config/revisions`, newest first.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevisionPage {
    revisions: Vec<RevisionRecord>,
    /// The `before` of the next page; `null` on the last one.
    next_before: Option<u64>,
}

/// `GET /v1{ADMIN_PREFIX}/config/revisions`: `admin:config:read`.
pub(super) async fn config_revisions_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
    params: Result<Query<ConfigRevisionsParams>, axum::extract::rejection::QueryRejection>,
) -> Response {
    record_request(CONFIG_REVISIONS_ADMIN_ROUTE);
    if let Err(response) = authorize_read(&state, principal) {
        return *response;
    }
    let limit = |params: &ConfigRevisionsParams| params.limit.unwrap_or(DEFAULT_REVISION_PAGE);
    let params = match params {
        Ok(Query(params)) if (1..=MAX_REVISION_PAGE).contains(&limit(&params)) => params,
        // Fixed text: the query is never echoed.
        _ => return refused(
            StatusCode::BAD_REQUEST,
            "the query accepts before, a revision sequence, and limit, 1 to 100, each at most once",
            "invalid_query",
        ),
    };
    let limit = limit(&params);
    let page = read_ledger(&state, move |ledger| ledger.history(params.before, limit)).await;
    let page = match page {
        Ok(page) => page.unwrap_or_default(),
        Err(response) => return *response,
    };
    // The seed is sequence 1, so a page that reaches it is the last one.
    let next_before = page
        .last()
        .map(|oldest| oldest.sequence)
        .filter(|oldest| page.len() == limit && *oldest > 1);
    no_store(RevisionPage {
        revisions: page.iter().map(RevisionRecord::of).collect(),
        next_before,
    })
}

/// `GET /config/revisions/{id}`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevisionDetail {
    revision: RevisionRecord,
    /// The parent's revision ID; `null` for the first revision.
    parent: Option<String>,
    /// `compared`, `first_revision` or `not_comparable`: one of the two no
    /// longer passes this gateway's validators.
    comparison: &'static str,
    /// The redacted change from the parent, when compared.
    diff: Option<SemanticDiff>,
}

/// `GET /v1{ADMIN_PREFIX}/config/revisions/{id}`: `admin:config:read`.
pub(super) async fn config_revision_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
    id: Result<Path<String>, axum::extract::rejection::PathRejection>,
) -> Response {
    record_request(CONFIG_REVISION_ADMIN_ROUTE);
    if let Err(response) = authorize_read(&state, principal) {
        return *response;
    }
    // An ID outside the grammar names no revision, like any unknown one.
    let id = id.ok().and_then(|Path(id)| RevisionId::parse(&id));
    let view = match id {
        None => None,
        Some(id) => match read_ledger(&state, move |ledger| ledger.revision(&id)).await {
            Ok(view) => view.flatten(),
            Err(response) => return *response,
        },
    };
    let Some(view) = view else {
        return refused(
            StatusCode::NOT_FOUND,
            "this gateway has no such configuration revision",
            "revision_not_found",
        );
    };
    let (comparison, diff) = match view.change {
        None => ("first_revision", None),
        Some(Ok(diff)) => ("compared", Some(diff)),
        Some(Err(_)) => ("not_comparable", None),
    };
    no_store(RevisionDetail {
        revision: RevisionRecord::of(&view.summary),
        parent: view
            .summary
            .parent
            .map(|parent| parent.revision.as_str().to_owned()),
        comparison,
        diff,
    })
}

/// Runs `read` on the ledger off the async workers: it reads SQLite, waits
/// for any other reader and may compile bundles. `None` outside ledger mode.
pub(super) async fn read_ledger<T: Send + 'static>(
    state: &StatusAdminState,
    read: impl FnOnce(&mut config::bundle::ConfigRevisions) -> Result<T, RevisionError> + Send + 'static,
) -> ResponseResult<Option<T>> {
    let Some(bundle) = state.config.bundle.clone() else {
        return Ok(None);
    };
    let outcome =
        tokio::task::spawn_blocking(move || bundle.revisions().map(|mut ledger| read(&mut ledger)))
            .await;
    match outcome {
        Ok(None) => Ok(None),
        Ok(Some(Ok(value))) => Ok(Some(value)),
        Ok(Some(Err(error))) => Err(Box::new(ledger_unavailable(&error))),
        Err(_) => Err(Box::new(internal_server_error(
            "the configuration ledger read did not finish",
        ))),
    }
}

pub(super) fn ledger_unavailable(error: &RevisionError) -> Response {
    tracing::error!(code = error.code(), "the configuration ledger failed");
    refused(
        StatusCode::SERVICE_UNAVAILABLE,
        "the configuration ledger is unavailable",
        error.code(),
    )
}

/// A refusal with a stable `reason`.
pub(super) fn refused(status: StatusCode, error: &'static str, reason: &'static str) -> Response {
    (status, Json(json!({ "error": error, "reason": reason }))).into_response()
}
