//! `POST /v1{ADMIN_PREFIX}/diagnostics` (issue #242; ADR-0008, "Doctor"):
//! whether this gateway can reach what it is configured with.
//!
//! The checks and their targets are fixed by the configuration this process
//! serves. A caller chooses among the check IDs and supplies nothing else: no
//! URL, header, name or path. Each check runs through the production egress
//! client of its target, so it is held to the same destination policy, DNS
//! pinning, TLS trust, redirects and timeouts as the traffic it stands for,
//! and it changes nothing this process serves: a fetched key set is checked
//! and dropped.
//!
//! One run at a time and one every ten seconds, for the whole process,
//! recorded in the audit log before the first request is sent. A caller that
//! goes away cancels its run. Managed connections keep their own test.
use super::*;
use futures_util::StreamExt;
use gateway_config::revisions::report::{DiagnosticRecord, DiagnosticsRecord};

/// The largest request: the check IDs.
const MAX_DIAGNOSTICS_BODY_BYTES: usize = 1024;
const RUN_INTERVAL: Duration = Duration::from_secs(10);
/// What one run may take, and one check within it.
const RUN_TIMEOUT: Duration = Duration::from_secs(20);
const CHECK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_CHECKS: usize = 8;
/// The most targets one run reaches; the others are reported, not checked.
const MAX_TARGETS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
enum CheckId {
    /// Fetches the provider's signing keys, discovering where they are first
    /// when the provider names only its issuer.
    #[serde(rename = "identity.key_set")]
    IdentityKeySet,
    /// The destination of a cookie-session provider's introspection endpoint.
    #[serde(rename = "identity.introspection")]
    IdentityIntrospection,
    /// The destination of a configured upstream endpoint.
    #[serde(rename = "upstream.destination")]
    UpstreamDestination,
    /// Opens an MCP session with the server and reads one page of what it
    /// lists. No tool is called.
    #[serde(rename = "mcp_server.session")]
    McpServerSession,
}

impl CheckId {
    const ALL: [Self; 4] = [
        Self::IdentityKeySet,
        Self::IdentityIntrospection,
        Self::UpstreamDestination,
        Self::McpServerSession,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::IdentityKeySet => "identity.key_set",
            Self::IdentityIntrospection => "identity.introspection",
            Self::UpstreamDestination => "upstream.destination",
            Self::McpServerSession => "mcp_server.session",
        }
    }

    /// Whether the target itself sees a request. A destination check resolves
    /// the name and applies the egress policy, and connects to nothing: an
    /// introspection endpoint wants a caller's credential, and a request to an
    /// upstream can mean anything.
    const fn sends_request(self) -> bool {
        matches!(self, Self::IdentityKeySet | Self::McpServerSession)
    }
}

/// The process-wide bound on diagnostic runs, and the egress client identity
/// providers and MCP servers are reached through.
pub(super) struct Diagnostics {
    egress: Arc<egress::EgressClient>,
    /// Held for the length of a run; when the last one started.
    last_run: tokio::sync::Mutex<Option<tokio::time::Instant>>,
}

impl Diagnostics {
    pub(super) fn new(egress: Arc<egress::EgressClient>) -> Self {
        Self {
            egress,
            last_run: tokio::sync::Mutex::new(None),
        }
    }
}

struct Target {
    check: CheckId,
    name: String,
    probe: Probe,
}

enum Probe {
    KeySet(Box<config::AuthProviderConfig>),
    Destination(Arc<egress::EgressClient>, String),
    McpServer(config::McpUpstreamServerConfig),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiagnosticsBody {
    /// Every check when absent.
    checks: Option<Vec<CheckId>>,
}

/// `admin:diagnostics:run`.
pub(super) async fn diagnostics_endpoint(
    State(state): State<StatusAdminState>,
    principal: Option<Extension<auth::Principal>>,
    request: AxumRequest,
) -> Response {
    record_request(DIAGNOSTICS_ADMIN_ROUTE);
    let (parts, body) = request.into_parts();
    let run = async {
        let (principal, _) = authorize(&state, principal, &[ADMIN_DIAGNOSTICS_RUN_PERMISSION])?;
        let body: DiagnosticsBody =
            json_body(&parts.headers, body, MAX_DIAGNOSTICS_BODY_BYTES).await?;
        let requested = |check: &CheckId| {
            body.checks
                .as_ref()
                .is_none_or(|checks| checks.contains(check))
        };

        let now = tokio::time::Instant::now();
        let mut last_run = state
            .diagnostics
            .last_run
            .try_lock()
            .map_err(|_| busy(RUN_TIMEOUT))?;
        if let Some(wait) = last_run
            .map(|last| (last + RUN_INTERVAL).saturating_duration_since(now))
            .filter(|wait| !wait.is_zero())
        {
            return Err(busy(wait));
        }

        let targets: Vec<_> = targets(&state)
            .into_iter()
            .filter(|target| requested(&target.check))
            .collect();
        record_run(&state, &parts, &principal, targets.len()).await?;
        *last_run = Some(now);
        let mut checks = check_all(&state, targets, now + RUN_TIMEOUT).await;
        for check in CheckId::ALL {
            let reason = if !requested(&check) {
                "not_requested"
            } else if checks.iter().any(|record| record.id == check.as_str()) {
                continue;
            } else {
                "not_configured"
            };
            checks.push(record(check, None, "skipped", reason, Duration::ZERO));
        }
        Ok(no_store(DiagnosticsRecord { checks }))
    };
    settle(run.await)
}

fn busy(wait: Duration) -> Box<Response> {
    let mut response = refused(
        StatusCode::TOO_MANY_REQUESTS,
        "diagnostics run one at a time, at most once every ten seconds",
        "diagnostics_busy",
    );
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    Box::new(response)
}

/// Everything the served configuration names, in its order.
fn targets(state: &StatusAdminState) -> Vec<Target> {
    let mut targets = Vec::new();
    for provider in &state.config.auth_providers {
        let (check, probe) = match (&provider.provider_type, &provider.introspection_url) {
            (config::AuthProviderType::Jwt, _) => (
                CheckId::IdentityKeySet,
                Probe::KeySet(Box::new(provider.clone())),
            ),
            (config::AuthProviderType::CookieSession, Some(url)) => (
                CheckId::IdentityIntrospection,
                Probe::Destination(Arc::clone(&state.diagnostics.egress), url.clone()),
            ),
            (config::AuthProviderType::CookieSession, None) => continue,
        };
        targets.push(Target {
            check,
            name: provider.name.clone(),
            probe,
        });
    }
    let endpoints = state
        .proxy
        .iter()
        .flat_map(ProxyState::configured_endpoints);
    targets.extend(endpoints.map(|(name, client, url)| Target {
        check: CheckId::UpstreamDestination,
        name,
        probe: Probe::Destination(client, url),
    }));
    let servers = state.config.mcp_upstream_servers.iter();
    targets.extend(servers.map(|server| Target {
        check: CheckId::McpServerSession,
        name: server.name.clone(),
        probe: Probe::McpServer(server.clone()),
    }));
    targets
}

async fn check_all(
    state: &StatusAdminState,
    targets: Vec<Target>,
    deadline: tokio::time::Instant,
) -> Vec<DiagnosticRecord> {
    futures_util::stream::iter(targets.into_iter().enumerate())
        .map(|(index, target)| async move {
            if index >= MAX_TARGETS {
                return record(
                    target.check,
                    Some(target.name),
                    "skipped",
                    "target_limit",
                    Duration::ZERO,
                );
            }
            let started = tokio::time::Instant::now();
            let until = deadline.min(started + CHECK_TIMEOUT);
            let outcome = tokio::time::timeout_at(until, probe(state, &target.probe))
                .await
                .unwrap_or(Err("deadline_exceeded"));
            let (status, reason) = match outcome {
                Ok(()) => ("pass", "passed"),
                Err(reason) => ("fail", reason),
            };
            record(
                target.check,
                Some(target.name),
                status,
                reason,
                started.elapsed(),
            )
        })
        .buffered(MAX_CONCURRENT_CHECKS)
        .collect()
        .await
}

/// `Err` holds a fixed reason, never an error's text: that can name a host, an
/// address or a certificate.
async fn probe(state: &StatusAdminState, probe: &Probe) -> Result<(), &'static str> {
    let egress = &state.diagnostics.egress;
    match probe {
        Probe::KeySet(provider) => auth::check_key_set(provider, egress).await,
        Probe::Destination(client, url) => client
            .checked_destination(url)
            .await
            .map(drop)
            .map_err(|error| error.safe_category()),
        Probe::McpServer(server) => {
            tools::mcp_upstream::check_server(server, &state.config, egress).await
        }
    }
}

fn record(
    check: CheckId,
    target: Option<String>,
    status: &'static str,
    reason: &str,
    took: Duration,
) -> DiagnosticRecord {
    ::metrics::counter!(
        metrics::CONFIG_DIAGNOSTICS_TOTAL,
        "check" => check.as_str(),
        "status" => status
    )
    .increment(1);
    DiagnosticRecord {
        id: check.as_str().to_owned(),
        target,
        status: status.to_owned(),
        reason: reason.to_owned(),
        sends_request: check.sends_request(),
        duration_ms: u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
    }
}

/// `diagnostic.run`, on the record before anything is sent.
async fn record_run(
    state: &StatusAdminState,
    parts: &http::request::Parts,
    principal: &auth::Principal,
    targets: usize,
) -> ResponseResult<()> {
    let client_ip_policy = client_ip::ClientIpPolicy::from_config(&state.config);
    let event = audit::AuditEvent::new(
        audit::event::DIAGNOSTIC_RUN,
        client_ip::request_id(&parts.headers, &parts.extensions),
        client_ip::canonical_client_ip(&parts.headers, &parts.extensions, &client_ip_policy),
        Some(auth::actor_from_principal(principal)),
        json!({ "targets": targets.min(MAX_TARGETS) }),
    );
    let receipt = state.audit.record(event);
    state.audit.confirm(receipt).await.map_err(|error| {
        tracing::error!(error = %error, "a diagnostic run was not recorded; it is refused");
        Box::new(refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "the run could not be recorded; nothing was checked",
            "diagnostics_audit_unavailable",
        ))
    })
}
