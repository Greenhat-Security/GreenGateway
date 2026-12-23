use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fmt,
    future::Future,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use serde_json::{json, Value};
use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time,
};
use tokio_util::sync::CancellationToken;

use crate::{
    audit::{self, Actor, AuditEvent, AuditLog},
    auth::{AuthMethod, Principal},
    config::{
        Config, DEFAULT_TOOL_RUNTIME_DEFAULT_TIMEOUT_MS, DEFAULT_TOOL_RUNTIME_GLOBAL_CONCURRENCY,
        DEFAULT_TOOL_RUNTIME_QUEUE_DEPTH, DEFAULT_TOOL_RUNTIME_QUEUE_TIMEOUT_MS,
    },
    connections::{caller_assertion::AttestedCaller, model::ConnectionId},
    middleware::{
        decision::{PolicyDecisionFacts, POLICY_DECISION_FACTS_MEMBER},
        rbac::{MatchedRuleDecision, RbacPolicyState, RbacState, ToolInvocationVerdict},
    },
    policy_eval::{
        tools::{SourceRequestContext, SourceRequestDecision, TOOL_CONTEXT_VERSION},
        Fact,
    },
    rbac::{policy, rule::principal_identity_matches, Policy, RuleAction},
    request_bounds::MAX_TOOL_NAME_BYTES,
    tools::lease::{self, ExecutionLease, ExecutionLeaseStore, LeaseAttempt},
};

use super::enum_source::{EnumSourceFailureReason, SourceAuthorizer};

const AUTHZ_ALLOWED: &str = "authz.allowed";
const AUTHZ_DENIED: &str = "authz.denied";
const AUTHZ_WOULD_DENY: &str = "authz.would_deny";
const MCP_TOOL_OBSERVATION_METHOD: &str = "MCP";

#[allow(dead_code)] // Issue #32's tool registry and issue #33's MCP endpoint will invoke this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolRuntimeToolConfig {
    pub enabled: bool,
    pub allowed_roles: Vec<String>,
    pub issuers: Vec<String>,
    pub auth_methods: Vec<String>,
    pub timeout: Duration,
    pub max_concurrent: usize,
}

#[allow(dead_code)] // Issue #32's tool registry and issue #33's MCP endpoint will invoke this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultToolPolicy {
    Deny,
    Allow,
}

#[allow(dead_code)] // Issue #32's tool registry and issue #33's MCP endpoint will invoke this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolRuntimeConfig {
    pub max_queue: usize,
    pub queue_timeout: Duration,
    pub max_concurrent_global: usize,
    pub default_policy: DefaultToolPolicy,
    pub default_timeout: Duration,
    /// The runtime's own tool entries. With an `RbacState` they only seed the
    /// per-tool limiters, and the policy decides; without one they decide.
    /// There are no rules here: a runtime without an `RbacState` has no
    /// policy, so no rule can judge its calls, and a rule that could be set
    /// here and silently not enforced would be worse than none.
    pub tools: HashMap<String, ToolRuntimeToolConfig>,
}

impl Default for ToolRuntimeConfig {
    fn default() -> Self {
        Self {
            max_queue: DEFAULT_TOOL_RUNTIME_QUEUE_DEPTH,
            queue_timeout: Duration::from_millis(DEFAULT_TOOL_RUNTIME_QUEUE_TIMEOUT_MS),
            max_concurrent_global: DEFAULT_TOOL_RUNTIME_GLOBAL_CONCURRENCY,
            default_policy: DefaultToolPolicy::Deny,
            default_timeout: Duration::from_millis(DEFAULT_TOOL_RUNTIME_DEFAULT_TIMEOUT_MS),
            tools: HashMap::new(),
        }
    }
}

impl ToolRuntimeConfig {
    #[allow(dead_code)] // Issue #32's tool registry and issue #33's MCP endpoint will invoke this.
    pub fn from_env_defaults(config: &Config) -> Self {
        Self {
            max_queue: config.tool_runtime_queue_depth,
            queue_timeout: Duration::from_millis(config.tool_runtime_queue_timeout_ms),
            max_concurrent_global: config.tool_runtime_global_concurrency,
            default_timeout: Duration::from_millis(config.tool_runtime_default_timeout_ms),
            ..Self::default()
        }
    }

    /// The tool entries of a policy, for a test runtime given the `RbacState`
    /// built from the same policy. The policy decides through that state.
    #[cfg(test)]
    pub fn from_policy(policy: &Policy) -> Option<Self> {
        if policy.tools.is_empty() && !policy.rules.iter().any(|rule| rule.tool_name.is_some()) {
            return None;
        }

        Some(Self {
            tools: policy
                .tools
                .iter()
                .map(|(name, entry)| (name.clone(), tool_config_from_policy(entry)))
                .collect(),
            ..Self::default()
        })
    }

    /// Seed the per-tool limiters from a policy's tool entries, for a runtime
    /// given the `RbacState` built from the same policy. Every decision is
    /// that state's; the policy's rules apply only through it.
    pub fn with_policy_tools(mut self, policy: &Policy) -> Self {
        self.tools = policy
            .tools
            .iter()
            .map(|(name, entry)| (name.clone(), tool_config_from_policy(entry)))
            .collect();
        self
    }
}

#[allow(dead_code)] // Issue #32's tool registry and issue #33's MCP endpoint will invoke this.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ToolInvocationSource {
    Mcp,
    AdminPlayground,
    #[default]
    Internal,
}

impl ToolInvocationSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mcp => "mcp",
            Self::AdminPlayground => "admin_playground",
            Self::Internal => "internal",
        }
    }
}

#[allow(dead_code)] // Issue #32's tool registry and issue #33's MCP endpoint will invoke this.
#[derive(Debug, Clone)]
pub struct ToolInvocationContext {
    pub request_id: String,
    pub source_ip: String,
    pub actor: Option<Actor>,
    /// The organization authentication verified for the principal the call
    /// entered with (`Principal::org_id`): the one identity fact an identity
    /// mapping reads that `actor`, audit's projection, does not carry. A
    /// policy fact only, taken from the authenticated principal and never
    /// from a header: it is not audited, signed or sent upstream.
    pub organization: Option<String>,
    /// The OAuth scopes authentication verified for the principal the call
    /// entered with (`Principal::scopes`; `None` when it captured no scope
    /// fact), which a `scope` condition and an identity mapping's `scopes`
    /// read. Like `organization`, a policy fact taken from the authenticated
    /// principal only: never audited, signed or sent upstream.
    pub scopes: Option<Vec<String>>,
    /// The allowlisted claims authentication verified for that principal
    /// (`Principal::verified_claims`), which a `claim` condition reads. A
    /// policy fact only, like `scopes`.
    pub verified_claims: Vec<crate::auth::VerifiedClaim>,
    /// The canonical client address the call entered the gateway from
    /// (`client_ip::canonical_client_addr`, under the gateway's trusted-proxy
    /// policy), the fact a `source_network` condition reads. `None` when the
    /// entry point had no connection peer, and for internal calls: the
    /// `source_ip` audit records for those is a placeholder, never a fact.
    pub source_address: Option<std::net::IpAddr>,
    /// The caller a Connection's signed caller assertion names, built from the
    /// authenticated principal where the call entered the gateway. Kept apart
    /// from `actor`, which is audit's projection of the same principal: only
    /// this is ever signed. `None` for an anonymous call or a service token,
    /// which an attesting Connection refuses.
    pub caller: Option<Arc<AttestedCaller>>,
    pub source: ToolInvocationSource,
    /// The hard execution deadline assigned after runtime admission. Internal
    /// work such as composite compensation uses this to reserve time without
    /// acquiring another permit or creating another invocation lifecycle.
    pub admitted_deadline: Option<time::Instant>,
}

impl Default for ToolInvocationContext {
    fn default() -> Self {
        // The runtime is request-agnostic. Future HTTP/MCP callers should pass
        // real attribution with execute_with_context; this default is for
        // non-request-triggered or transitional callers.
        Self {
            request_id: "tool-runtime".to_owned(),
            source_ip: "127.0.0.1".to_owned(),
            actor: None,
            organization: None,
            scopes: None,
            verified_claims: Vec::new(),
            source_address: None,
            caller: None,
            source: ToolInvocationSource::Internal,
            admitted_deadline: None,
        }
    }
}

#[allow(dead_code)] // Issue #32's tool registry and issue #33's MCP endpoint will invoke this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolRuntimeError {
    UnknownTool {
        tool_name: String,
    },
    Disabled {
        tool_name: String,
    },
    RoleDenied {
        tool_name: String,
        allowed_roles: Vec<String>,
    },
    Rejected {
        tool_name: String,
        reason: String,
    },
    QueueTimeout {
        tool_name: String,
    },
    Timeout {
        tool_name: String,
    },
    Cancelled {
        tool_name: String,
    },
    /// The cluster's lease authority could not be consulted for admission:
    /// the invocation was refused before any work started (fail closed).
    AuthorityUnavailable {
        tool_name: String,
    },
    /// The invocation's execution lease was lost (it could not be renewed
    /// in time, or the authority became unreachable), so the local work was
    /// cancelled before the slot could be reclaimed by another replica.
    LeaseLost {
        tool_name: String,
    },
    WorkFailed {
        tool_name: String,
        message: String,
        reason: Option<String>,
        /// Bounded, caller-safe metadata supplied by the executor. This is
        /// deliberately separate from `message`: transports may expose these
        /// fields without parsing display text or risking upstream values.
        details: Option<Value>,
    },
}

pub(crate) enum ToolWorkErrorDisposition {
    Failure {
        // Classifiers provide fixed categories, never a display error or an
        // upstream response. These categories are also safe to log and audit.
        reason: Option<&'static str>,
        details: Option<Value>,
        audit_problems: Vec<ToolAuditValidationProblem>,
    },
    Rejected(String),
}

/// Separate from caller-facing details, which can contain dynamic enum values
/// and caller-selected property names that must never enter durable evidence.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ToolAuditValidationProblem {
    pub path: String,
    pub keyword: String,
    pub message: &'static str,
}

impl fmt::Display for ToolRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownTool { tool_name } => {
                write!(formatter, "tool '{tool_name}' is not configured")
            }
            Self::Disabled { tool_name } => write!(formatter, "tool '{tool_name}' is disabled"),
            Self::RoleDenied {
                tool_name,
                allowed_roles,
            } => write!(
                formatter,
                "tool '{tool_name}' requires one of the allowed roles: {}",
                allowed_roles.join(", ")
            ),
            Self::Rejected { tool_name, reason } => {
                write!(formatter, "tool '{tool_name}' was rejected: {reason}")
            }
            Self::QueueTimeout { tool_name } => {
                write!(
                    formatter,
                    "tool '{tool_name}' timed out while waiting for runtime admission"
                )
            }
            Self::Timeout { tool_name } => {
                write!(formatter, "tool '{tool_name}' timed out during execution")
            }
            Self::Cancelled { tool_name } => {
                write!(formatter, "tool '{tool_name}' invocation was cancelled")
            }
            Self::AuthorityUnavailable { tool_name } => write!(
                formatter,
                "tool '{tool_name}' could not be admitted: the execution lease authority is unavailable"
            ),
            Self::LeaseLost { tool_name } => {
                write!(formatter, "tool '{tool_name}' invocation lost its execution lease")
            }
            Self::WorkFailed {
                tool_name, message, ..
            } => {
                write!(formatter, "tool '{tool_name}' failed: {message}")
            }
        }
    }
}

impl Error for ToolRuntimeError {}

#[allow(dead_code)] // Issue #32's tool registry and issue #33's MCP endpoint will invoke this.
#[derive(Clone)]
pub struct ToolRuntime {
    inner: Arc<ToolRuntimeInner>,
}

struct ToolRuntimeInner {
    config: ToolRuntimeConfig,
    audit: AuditLog,
    queue: Arc<Semaphore>,
    global: Arc<Semaphore>,
    per_tool: Mutex<HashMap<String, Arc<ToolLimiter>>>,
    rbac_state: Option<RbacState>,
    /// Cluster mode's lease authority: the global and per-tool limits are
    /// slots leased here, so they bound the whole cluster, not one replica.
    /// None in standalone mode, where the semaphores alone bound them.
    leases: Option<Arc<dyn ExecutionLeaseStore>>,
}

struct ToolExecutionState {
    config: ToolRuntimeToolConfig,
    limiter: Option<Arc<ToolLimiter>>,
}

struct AdmittedInvocation {
    config: ToolRuntimeToolConfig,
    _permits: ExecutionPermits,
    /// Cancelled by a lease's renewal task when the lease is lost; None
    /// when no lease is held (standalone mode).
    lease_lost: Option<CancellationToken>,
    /// The facts policy admitted the invocation with, for its start record.
    decision_facts: Option<PolicyDecisionFacts>,
}

impl AdmittedInvocation {
    /// Resolves when a held lease is lost; never, when none is held.
    async fn lease_lost(&self) {
        match &self.lease_lost {
            Some(token) => token.cancelled().await,
            None => std::future::pending().await,
        }
    }
}

struct AuthorizedToolInvocation {
    state: ToolExecutionState,
    rule_decision: Option<MatchedRuleDecision>,
}

struct HttpRuleAudit<'a> {
    tool_name: &'a str,
    method: &'a str,
    path: &'a str,
    /// `matched_rule` for a rule decision, else the refusal's stable reason.
    reason: &'a str,
    /// None only for a refusal, which no rule decided.
    matched_rule_id: Option<&'a str>,
}

struct ExecutionPermits {
    _queue: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
    _tool: Option<ToolPermit>,
    /// Held cluster leases (global, then per-tool); released on drop.
    _leases: Vec<LeaseGuard>,
}

/// What the cluster asks of one admission: the authority, the two
/// capacities (per-tool only when the tool has a limit), the invocation
/// the slots are held for, and the token its renewal tasks cancel.
struct LeasePlan {
    store: Arc<dyn ExecutionLeaseStore>,
    global_capacity: u32,
    tool_capacity: Option<u32>,
    invocation: String,
    lost: CancellationToken,
}

/// One held lease and the task renewing it. Dropping the guard stops
/// renewal and releases the slot at once; if the release cannot be sent
/// the slot lapses by database-time expiry instead.
struct LeaseGuard {
    store: Arc<dyn ExecutionLeaseStore>,
    lease: ExecutionLease,
    renewal: JoinHandle<()>,
}

impl LeaseGuard {
    fn start(
        store: Arc<dyn ExecutionLeaseStore>,
        lease: ExecutionLease,
        lost: CancellationToken,
    ) -> Self {
        let renewal = tokio::spawn(renew_until_lost(Arc::clone(&store), lease.clone(), lost));
        Self {
            store,
            lease,
            renewal,
        }
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        self.renewal.abort();
        let store = Arc::clone(&self.store);
        let lease = self.lease.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(error) = store.release(&lease).await {
                    lease::record_lease_failure(lease::LEASE_FAILURE_RELEASE_FAILED);
                    tracing::warn!(
                        scope = %lease.scope,
                        slot = lease.slot,
                        error = %error,
                        "execution lease release failed; the slot lapses by expiry"
                    );
                }
            });
        }
    }
}

/// Renew `lease` at a third of its TTL until it is lost. A renewal that
/// reports the lease gone cancels `lost` at once; a renewal the authority
/// cannot answer is retried briefly, and `lost` is cancelled once half the
/// TTL has passed since the last successful renewal -- always before the
/// slot can be reclaimed at the TTL. Shared with the discovery projector and
/// the maintenance singleton (`cluster_maintenance.rs`), whose leader terms
/// are one long-held lease renewed the same way.
pub(crate) async fn renew_until_lost(
    store: Arc<dyn ExecutionLeaseStore>,
    lease: ExecutionLease,
    lost: CancellationToken,
) {
    let ttl = store.ttl();
    let interval = lease::renewal_interval(ttl);
    let retry = (interval / 4).max(Duration::from_millis(5));
    let mut last_renewed = time::Instant::now();
    loop {
        time::sleep(interval).await;
        loop {
            match store.renew(&lease).await {
                Ok(true) => {
                    last_renewed = time::Instant::now();
                    break;
                }
                Ok(false) => {
                    lease::record_lease_failure(lease::LEASE_FAILURE_LOST);
                    tracing::warn!(
                        scope = %lease.scope,
                        slot = lease.slot,
                        "execution lease lost; cancelling the invocation"
                    );
                    lost.cancel();
                    return;
                }
                Err(error) => {
                    if last_renewed.elapsed() >= ttl / 2 {
                        lease::record_lease_failure(lease::LEASE_FAILURE_RENEW_EXPIRED);
                        tracing::warn!(
                            scope = %lease.scope,
                            slot = lease.slot,
                            error = %error,
                            "execution lease could not be renewed in time; cancelling the invocation"
                        );
                        lost.cancel();
                        return;
                    }
                    time::sleep(retry).await;
                }
            }
        }
    }
}

struct ToolLimiter {
    state: Mutex<ToolLimiterState>,
    notify: Notify,
}

struct ToolLimiterState {
    max_concurrent: usize,
    running: usize,
}

struct ToolPermit {
    limiter: Arc<ToolLimiter>,
}

impl ToolLimiter {
    fn new(max_concurrent: usize) -> Self {
        Self {
            state: Mutex::new(ToolLimiterState {
                max_concurrent: normalized_tool_limit(max_concurrent),
                running: 0,
            }),
            notify: Notify::new(),
        }
    }

    fn set_limit(&self, max_concurrent: usize) {
        let should_notify = {
            let mut state = lock_unpoisoned(&self.state);
            let max_concurrent = normalized_tool_limit(max_concurrent);
            let increased = max_concurrent > state.max_concurrent;
            state.max_concurrent = max_concurrent;

            increased && state.running < state.max_concurrent
        };

        if should_notify {
            self.notify.notify_waiters();
        }
    }

    async fn acquire(self: Arc<Self>) -> ToolPermit {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = lock_unpoisoned(&self.state);
                if state.running < state.max_concurrent {
                    state.running += 1;
                    return ToolPermit {
                        limiter: Arc::clone(&self),
                    };
                }
            }

            notified.await;
        }
    }

    fn is_idle(&self) -> bool {
        lock_unpoisoned(&self.state).running == 0
    }
}

impl Drop for ToolPermit {
    fn drop(&mut self) {
        let should_notify = {
            let mut state = lock_unpoisoned(&self.limiter.state);
            debug_assert!(state.running > 0);
            state.running = state.running.saturating_sub(1);
            state.running < state.max_concurrent
        };

        if should_notify {
            self.limiter.notify.notify_one();
        }
    }
}

fn normalized_tool_limit(max_concurrent: usize) -> usize {
    max_concurrent.max(1)
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl ToolRuntime {
    #[allow(dead_code)] // Issue #32's tool registry and issue #33's MCP endpoint will invoke this.
    pub fn new(config: ToolRuntimeConfig, audit: AuditLog) -> Self {
        Self::new_with_rbac_state(config, audit, None)
    }

    #[allow(dead_code)] // Main runtime wiring uses this once RBAC is configured.
    pub(crate) fn new_with_rbac_state(
        config: ToolRuntimeConfig,
        audit: AuditLog,
        rbac_state: Option<RbacState>,
    ) -> Self {
        Self::new_with_rbac_state_and_leases(config, audit, rbac_state, None)
    }

    /// Cluster mode: the global and per-tool limits are leased from
    /// `leases`, so they bound the cluster; the local semaphores stay as the
    /// per-replica bound.
    pub(crate) fn new_with_rbac_state_and_leases(
        config: ToolRuntimeConfig,
        audit: AuditLog,
        rbac_state: Option<RbacState>,
        leases: Option<Arc<dyn ExecutionLeaseStore>>,
    ) -> Self {
        let per_tool = config
            .tools
            .iter()
            .map(|(name, tool_config)| {
                (
                    name.clone(),
                    Arc::new(ToolLimiter::new(tool_config.max_concurrent)),
                )
            })
            .collect();
        Self {
            inner: Arc::new(ToolRuntimeInner {
                queue: Arc::new(Semaphore::new(config.max_queue.max(1))),
                global: Arc::new(Semaphore::new(config.max_concurrent_global.max(1))),
                per_tool: Mutex::new(per_tool),
                config,
                audit,
                rbac_state,
                leases,
            }),
        }
    }

    #[allow(dead_code)] // Issue #32's tool registry and issue #33's MCP endpoint will invoke this.
    pub async fn execute<F, Fut, T>(
        &self,
        tool_name: &str,
        cancel: CancellationToken,
        work: F,
    ) -> Result<T, ToolRuntimeError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = T>,
    {
        self.execute_with_context(tool_name, ToolInvocationContext::default(), cancel, work)
            .await
    }

    #[allow(dead_code)] // Issue #32's tool registry and issue #33's MCP endpoint will invoke this.
    pub async fn execute_with_context<F, Fut, T>(
        &self,
        tool_name: &str,
        context: ToolInvocationContext,
        cancel: CancellationToken,
        work: F,
    ) -> Result<T, ToolRuntimeError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = T>,
    {
        self.with_request_policy_snapshot(Box::pin(
            self.run_with_context(tool_name, context, cancel, work),
        ))
        .await
    }

    /// Run `work` with the request's policy snapshot pinned (#422): one
    /// invocation, from admission through the queue wait to the end of its
    /// work, or one `tools/list` listing
    /// ([`ToolExecutor::list_visible_tools`](crate::tools::executor::ToolExecutor::list_visible_tools)).
    ///
    /// Every tool-lane policy read the invocation makes -- admission, the
    /// rendered-HTTP rule, composite leaf enablement, the playground's
    /// execution precondition -- goes through that one snapshot, in standalone
    /// mode as in cluster mode, so a revision installed while the call is
    /// queued or running cannot pair one snapshot's admission with another's
    /// rules and allow what neither allows. That revision judges the next
    /// invocation. A listing likewise asks every tool's visibility of that one
    /// snapshot. In cluster mode the snapshot is the one the revision gate
    /// already pinned for the request; without an RBAC state nothing is read.
    ///
    /// An invocation is boxed before it is wrapped: an executor's work future
    /// is large, and the scope would otherwise hold another copy of it.
    pub(crate) async fn with_request_policy_snapshot<Fut: Future>(&self, work: Fut) -> Fut::Output {
        match &self.inner.rbac_state {
            Some(rbac_state) => rbac_state.with_request_policy_snapshot(work).await,
            None => work.await,
        }
    }

    #[allow(dead_code)] // Reached only through `execute_with_context`.
    async fn run_with_context<F, Fut, T>(
        &self,
        tool_name: &str,
        context: ToolInvocationContext,
        cancel: CancellationToken,
        work: F,
    ) -> Result<T, ToolRuntimeError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = T>,
    {
        let admitted = self
            .prepare_invocation(tool_name, &context, &cancel, no_arguments)
            .await?;

        self.emit_with_decision_facts(
            audit::event::TOOL_INVOKE_START,
            &context,
            tool_name,
            "started",
            None,
            admitted.decision_facts.as_ref(),
        );

        tokio::select! {
            _ = admitted.lease_lost() => {
                self.emit(
                    audit::event::TOOL_INVOKE_FAILURE,
                    &context,
                    tool_name,
                    "failure",
                    Some("lease_lost"),
                );
                Err(ToolRuntimeError::LeaseLost {
                    tool_name: tool_name.to_owned(),
                })
            }
            _ = cancel.cancelled() => {
                self.emit(
                    audit::event::TOOL_INVOKE_FAILURE,
                    &context,
                    tool_name,
                    "failure",
                    Some("cancelled"),
                );
                Err(ToolRuntimeError::Cancelled {
                    tool_name: tool_name.to_owned(),
                })
            }
            result = time::timeout(admitted.config.timeout, work()) => {
                match result {
                    Ok(value) => {
                        self.emit(
                            audit::event::TOOL_INVOKE_SUCCESS,
                            &context,
                            tool_name,
                            "success",
                            None,
                        );
                        Ok(value)
                    }
                    Err(_) => {
                        self.emit(
                            audit::event::TOOL_INVOKE_FAILURE,
                            &context,
                            tool_name,
                            "failure",
                            Some("timeout"),
                        );
                        Err(ToolRuntimeError::Timeout {
                            tool_name: tool_name.to_owned(),
                        })
                    }
                }
            }
        }
    }

    #[allow(dead_code)] // Issue #32's tool registry and issue #33's MCP endpoint will invoke this.
    pub async fn execute_result<F, Fut, T, E>(
        &self,
        tool_name: &str,
        cancel: CancellationToken,
        work: F,
    ) -> Result<T, ToolRuntimeError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
        E: fmt::Display,
    {
        self.execute_result_with_context(tool_name, ToolInvocationContext::default(), cancel, work)
            .await
    }

    #[allow(dead_code)] // Issue #32's tool registry and issue #33's MCP endpoint will invoke this.
    pub async fn execute_result_with_context<F, Fut, T, E>(
        &self,
        tool_name: &str,
        context: ToolInvocationContext,
        cancel: CancellationToken,
        work: F,
    ) -> Result<T, ToolRuntimeError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
        E: fmt::Display,
    {
        self.execute_result_with_context_and_reason(
            tool_name,
            context,
            cancel,
            move |_| work(),
            |_| ToolWorkErrorDisposition::Failure {
                reason: None,
                details: None,
                audit_problems: Vec::new(),
            },
        )
        .await
    }

    pub(crate) async fn execute_result_with_context_and_reason<F, Fut, T, E, R>(
        &self,
        tool_name: &str,
        context: ToolInvocationContext,
        cancel: CancellationToken,
        work: F,
        failure_reason: R,
    ) -> Result<T, ToolRuntimeError>
    where
        F: FnOnce(ToolInvocationContext) -> Fut,
        Fut: Future<Output = Result<T, E>>,
        E: fmt::Display,
        R: Fn(&E) -> ToolWorkErrorDisposition,
    {
        self.execute_result_with_context_and_outcome(
            tool_name,
            context,
            cancel,
            work,
            failure_reason,
            |_| None,
            None::<fn(&[String]) -> Result<Fact<Value>, E>>,
        )
        .await
    }

    /// Every entry point that runs work except `execute_with_context` arrives
    /// here, the executor's included; both run the invocation inside
    /// [`ToolRuntime::with_request_policy_snapshot`].
    ///
    /// `arguments` is the call's argument stage, for a caller whose call
    /// carries arguments: admission runs it only when the tool's tool-name
    /// rules read an argument and nothing else has decided the call (see
    /// [`RbacState::evaluate_tool_authorization`]), after the policy has
    /// admitted the caller and before any queue permit, capacity or lease is
    /// taken. Handed the pointers those rules read, it validates the
    /// arguments against the tool's input schema and answers with the
    /// argument fact, or with the work error a failed validation is, which
    /// refuses the call as that failure would have -- classified by
    /// `failure_reason` and audited as a rejection, since no work started.
    /// `None` brings no arguments, so such a rule refuses the call as
    /// undetermined.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_result_with_context_and_outcome<F, Fut, T, E, R, O, A>(
        &self,
        tool_name: &str,
        context: ToolInvocationContext,
        cancel: CancellationToken,
        work: F,
        failure_reason: R,
        application_failure: O,
        arguments: Option<A>,
    ) -> Result<T, ToolRuntimeError>
    where
        F: FnOnce(ToolInvocationContext) -> Fut,
        Fut: Future<Output = Result<T, E>>,
        E: fmt::Display,
        R: Fn(&E) -> ToolWorkErrorDisposition,
        O: Fn(&T) -> Option<&'static str>,
        A: FnOnce(&[String]) -> Result<Fact<Value>, E>,
    {
        self.with_request_policy_snapshot(Box::pin(self.run_with_context_and_outcome(
            tool_name,
            context,
            cancel,
            work,
            failure_reason,
            application_failure,
            arguments,
        )))
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_with_context_and_outcome<F, Fut, T, E, R, O, A>(
        &self,
        tool_name: &str,
        mut context: ToolInvocationContext,
        cancel: CancellationToken,
        work: F,
        failure_reason: R,
        application_failure: O,
        arguments: Option<A>,
    ) -> Result<T, ToolRuntimeError>
    where
        F: FnOnce(ToolInvocationContext) -> Fut,
        Fut: Future<Output = Result<T, E>>,
        E: fmt::Display,
        R: Fn(&E) -> ToolWorkErrorDisposition,
        O: Fn(&T) -> Option<&'static str>,
        A: FnOnce(&[String]) -> Result<Fact<Value>, E>,
    {
        let admitted =
            self.prepare_invocation(tool_name, &context, &cancel, |pointers: &[String]| {
                match arguments {
                    Some(validate) => validate(pointers).map_err(|error| {
                        self.refuse_arguments(&context, tool_name, &failure_reason, &error)
                    }),
                    None => Ok(Fact::Uncaptured),
                }
            })
            .await?;
        let admitted_deadline = time::Instant::now() + admitted.config.timeout;
        context.admitted_deadline = Some(admitted_deadline);
        let work_context = context.clone();

        self.emit_with_decision_facts(
            audit::event::TOOL_INVOKE_START,
            &context,
            tool_name,
            "started",
            None,
            admitted.decision_facts.as_ref(),
        );

        tokio::select! {
            _ = admitted.lease_lost() => {
                self.emit(
                    audit::event::TOOL_INVOKE_FAILURE,
                    &context,
                    tool_name,
                    "failure",
                    Some("lease_lost"),
                );
                Err(ToolRuntimeError::LeaseLost {
                    tool_name: tool_name.to_owned(),
                })
            }
            _ = cancel.cancelled() => {
                self.emit(
                    audit::event::TOOL_INVOKE_FAILURE,
                    &context,
                    tool_name,
                    "failure",
                    Some("cancelled"),
                );
                Err(ToolRuntimeError::Cancelled {
                    tool_name: tool_name.to_owned(),
                })
            }
            result = time::timeout_at(admitted_deadline, work(work_context)) => {
                match result {
                    Ok(Ok(value)) => {
                        let reason = application_failure(&value);
                        self.emit(
                            if reason.is_some() {
                                audit::event::TOOL_INVOKE_FAILURE
                            } else {
                                audit::event::TOOL_INVOKE_SUCCESS
                            },
                            &context,
                            tool_name,
                            if reason.is_some() { "failure" } else { "success" },
                            reason,
                        );
                        Ok(value)
                    }
                    Ok(Err(err)) => {
                        match failure_reason(&err) {
                            ToolWorkErrorDisposition::Failure { reason, details, audit_problems } => {
                                let message = err.to_string();
                                self.emit_work_failure(
                                    &context,
                                    tool_name,
                                    reason,
                                    &audit_problems,
                                );
                                Err(ToolRuntimeError::WorkFailed {
                                    tool_name: tool_name.to_owned(),
                                    message,
                                    reason: reason.map(str::to_owned),
                                    details,
                                })
                            }
                            ToolWorkErrorDisposition::Rejected(reason) => {
                                self.emit_rejected(&context, tool_name, &reason, None);
                                Err(ToolRuntimeError::Rejected {
                                    tool_name: tool_name.to_owned(),
                                    reason,
                                })
                            }
                        }
                    }
                    Err(_) => {
                        self.emit(
                            audit::event::TOOL_INVOKE_FAILURE,
                            &context,
                            tool_name,
                            "failure",
                            Some("timeout"),
                        );
                        Err(ToolRuntimeError::Timeout {
                            tool_name: tool_name.to_owned(),
                        })
                    }
                }
            }
        }
    }

    async fn prepare_invocation(
        &self,
        tool_name: &str,
        context: &ToolInvocationContext,
        cancel: &CancellationToken,
        arguments: impl FnOnce(&[String]) -> Result<Fact<Value>, ToolRuntimeError>,
    ) -> Result<AdmittedInvocation, ToolRuntimeError> {
        let (state, decision_facts) = self.admit_invocation(tool_name, context, arguments)?;

        let queue_permit = match Arc::clone(&self.inner.queue).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                self.emit_rejected(context, tool_name, "queue_full", decision_facts.as_ref());
                return Err(ToolRuntimeError::Rejected {
                    tool_name: tool_name.to_owned(),
                    reason: "queue_full".to_owned(),
                });
            }
        };

        let lease_lost = self.inner.leases.as_ref().map(|_| CancellationToken::new());
        let lease_plan = self.inner.leases.as_ref().map(|store| LeasePlan {
            store: Arc::clone(store),
            global_capacity: u32::try_from(self.inner.config.max_concurrent_global.max(1))
                .unwrap_or(u32::MAX),
            tool_capacity: state.limiter.as_ref().map(|_| {
                u32::try_from(normalized_tool_limit(state.config.max_concurrent))
                    .unwrap_or(u32::MAX)
            }),
            invocation: context.request_id.clone(),
            lost: lease_lost.clone().unwrap_or_default(),
        });
        let acquire = Self::acquire_execution_permits(
            queue_permit,
            Arc::clone(&self.inner.global),
            state.limiter.clone(),
            tool_name.to_owned(),
            lease_plan,
        );

        let permits = tokio::select! {
            _ = cancel.cancelled() => {
                self.emit_rejected(context, tool_name, "cancelled", decision_facts.as_ref());
                return Err(ToolRuntimeError::Cancelled {
                    tool_name: tool_name.to_owned(),
                });
            }
            result = time::timeout(self.inner.config.queue_timeout, acquire) => {
                match result {
                    Ok(Ok(permits)) => permits,
                    Ok(Err(error)) => {
                        self.emit_rejected_error(
                            context,
                            tool_name,
                            &error,
                            decision_facts.as_ref(),
                        );
                        return Err(error);
                    }
                    Err(_) => {
                        self.emit_rejected(
                            context,
                            tool_name,
                            "queue_timeout",
                            decision_facts.as_ref(),
                        );
                        return Err(ToolRuntimeError::QueueTimeout {
                            tool_name: tool_name.to_owned(),
                        });
                    }
                }
            }
        };

        Ok(AdmittedInvocation {
            config: state.config,
            _permits: permits,
            lease_lost,
            decision_facts,
        })
    }

    /// The policy half of admission: authorize the call, audit the tool rule
    /// that decided it, and refuse it if that rule denies. A tool-name rule
    /// that reads the call's arguments is decided only once `arguments` has
    /// validated them; a refusal of its own has already been audited there.
    /// Capacity is acquired afterwards, by the caller, with the facts policy
    /// decided by, which every admission record of the invocation carries.
    fn admit_invocation(
        &self,
        tool_name: &str,
        context: &ToolInvocationContext,
        arguments: impl FnOnce(&[String]) -> Result<Fact<Value>, ToolRuntimeError>,
    ) -> Result<(ToolExecutionState, Option<PolicyDecisionFacts>), ToolRuntimeError> {
        // The argument stage's own refusal is returned as it is: it has
        // already been audited, and policy decided nothing.
        let (decision_facts, authorization) =
            self.authorize_tool_call(tool_name, context, arguments)?;
        let authorization = match authorization {
            Ok(authorization) => authorization,
            Err(error) => {
                self.emit_rejected_error(context, tool_name, &error, decision_facts.as_ref());
                return Err(error);
            }
        };
        let state =
            self.enforce_tool_rule(tool_name, context, authorization, decision_facts.as_ref())?;
        Ok((state, decision_facts))
    }

    /// Translate the argument stage's refusal of a call into the error and
    /// audit record of a call refused before any work started. The error is
    /// the one the same failure inside the work would have been, so a caller
    /// is told about invalid arguments exactly as before; the record is a
    /// rejection carrying the failure's fixed reason and bounded problem
    /// metadata, never an argument value.
    fn refuse_arguments<E: fmt::Display>(
        &self,
        context: &ToolInvocationContext,
        tool_name: &str,
        failure_reason: &impl Fn(&E) -> ToolWorkErrorDisposition,
        error: &E,
    ) -> ToolRuntimeError {
        match failure_reason(error) {
            ToolWorkErrorDisposition::Failure {
                reason,
                details,
                audit_problems,
            } => {
                let mut payload = tool_audit_payload(
                    tool_name,
                    "rejected",
                    Some(reason.unwrap_or("work_error")),
                    context.source,
                );
                if !audit_problems.is_empty() {
                    payload["problems"] = bounded_audit_problems(&audit_problems);
                }
                self.inner.audit.emit(AuditEvent::new(
                    audit::event::TOOL_INVOKE_REJECTED,
                    &context.request_id,
                    &context.source_ip,
                    context.actor.clone(),
                    payload,
                ));
                ToolRuntimeError::WorkFailed {
                    tool_name: tool_name.to_owned(),
                    message: error.to_string(),
                    reason: reason.map(str::to_owned),
                    details,
                }
            }
            ToolWorkErrorDisposition::Rejected(reason) => {
                self.emit_rejected(context, tool_name, &reason, None);
                ToolRuntimeError::Rejected {
                    tool_name: tool_name.to_owned(),
                    reason,
                }
            }
        }
    }

    fn enforce_tool_rule(
        &self,
        tool_name: &str,
        context: &ToolInvocationContext,
        authorization: AuthorizedToolInvocation,
        decision_facts: Option<&PolicyDecisionFacts>,
    ) -> Result<ToolExecutionState, ToolRuntimeError> {
        let state = authorization.state;

        let principal = principal_from_tool_context(context);
        if let Some(rule_decision) = authorization.rule_decision {
            let matched_rule_id = rule_decision.matched_rule_id;
            match rule_decision.action {
                RuleAction::Allow => {
                    self.emit_tool_rule_event(
                        AUTHZ_ALLOWED,
                        context,
                        tool_name,
                        principal.as_ref(),
                        &matched_rule_id,
                        decision_facts,
                    );
                }
                RuleAction::Shadow => {
                    self.emit_tool_rule_event(
                        AUTHZ_WOULD_DENY,
                        context,
                        tool_name,
                        principal.as_ref(),
                        &matched_rule_id,
                        decision_facts,
                    );
                }
                RuleAction::Deny => {
                    self.emit_tool_rule_event(
                        AUTHZ_DENIED,
                        context,
                        tool_name,
                        principal.as_ref(),
                        &matched_rule_id,
                        decision_facts,
                    );
                    self.emit_rejected(context, tool_name, "matched_rule", decision_facts);
                    return Err(ToolRuntimeError::Rejected {
                        tool_name: tool_name.to_owned(),
                        reason: "matched_rule".to_owned(),
                    });
                }
            }
        }
        Ok(state)
    }

    /// Authorize one call, with the facts policy decided it by: `None`
    /// without a policy, or for a refusal, which policy did not answer. The
    /// outer error is the argument stage's own refusal of the call.
    fn authorize_tool_call(
        &self,
        tool_name: &str,
        context: &ToolInvocationContext,
        arguments: impl FnOnce(&[String]) -> Result<Fact<Value>, ToolRuntimeError>,
    ) -> Result<
        (
            Option<PolicyDecisionFacts>,
            Result<AuthorizedToolInvocation, ToolRuntimeError>,
        ),
        ToolRuntimeError,
    > {
        let principal = principal_from_tool_context(context);
        if let Some(rbac_state) = &self.inner.rbac_state {
            // The shared evaluator decides (#422 PR 2); this only translates its
            // verdict into the runtime's existing errors and limits.
            return rbac_state.evaluate_tool_authorization(
                tool_name,
                principal.as_ref(),
                context.source_address,
                arguments,
                |authorization| {
                    self.prune_idle_limiters(authorization.tools.keys());
                    let decision_facts = authorization.decision_facts;
                    let (tool, rule_decision) = match authorization.verdict {
                        ToolInvocationVerdict::Entry {
                            tool,
                            rule_decision,
                        } => (tool, rule_decision),
                        ToolInvocationVerdict::UnknownTool => {
                            return (
                                decision_facts,
                                Err(ToolRuntimeError::UnknownTool {
                                    tool_name: tool_name.to_owned(),
                                }),
                            )
                        }
                        ToolInvocationVerdict::Disabled => {
                            return (
                                decision_facts,
                                Err(ToolRuntimeError::Disabled {
                                    tool_name: tool_name.to_owned(),
                                }),
                            )
                        }
                        ToolInvocationVerdict::RoleNotAllowed { allowed_roles } => {
                            return (
                                decision_facts,
                                Err(ToolRuntimeError::RoleDenied {
                                    tool_name: tool_name.to_owned(),
                                    allowed_roles: allowed_roles.to_vec(),
                                }),
                            )
                        }
                        ToolInvocationVerdict::Refused(refusal) => {
                            return (
                                decision_facts,
                                Err(ToolRuntimeError::Rejected {
                                    tool_name: tool_name.to_owned(),
                                    reason: refusal.reason().to_owned(),
                                }),
                            )
                        }
                    };
                    let config = tool_config_from_policy(tool);
                    let limiter = self.limiter_for_tool(tool_name, config.max_concurrent);
                    (
                        decision_facts,
                        Ok(AuthorizedToolInvocation {
                            state: ToolExecutionState {
                                config,
                                limiter: Some(limiter),
                            },
                            rule_decision,
                        }),
                    )
                },
            );
        }
        Ok((None, self.authorize_without_policy(tool_name, context)))
    }

    /// Without an RBAC state there is no policy: the runtime's own entries
    /// and default decide, and no rule exists to match the call or read its
    /// arguments.
    fn authorize_without_policy(
        &self,
        tool_name: &str,
        context: &ToolInvocationContext,
    ) -> Result<AuthorizedToolInvocation, ToolRuntimeError> {
        let state = self.lookup_tool(tool_name)?;
        if !state.config.enabled {
            return Err(ToolRuntimeError::Disabled {
                tool_name: tool_name.to_owned(),
            });
        }

        if !tool_principal_matches(
            &state.config.allowed_roles,
            &state.config.issuers,
            &state.config.auth_methods,
            context,
        ) {
            return Err(ToolRuntimeError::RoleDenied {
                tool_name: tool_name.to_owned(),
                allowed_roles: state.config.allowed_roles.clone(),
            });
        }

        Ok(AuthorizedToolInvocation {
            state,
            rule_decision: None,
        })
    }

    pub(crate) fn authorize_http_operation(
        &self,
        tool_name: &str,
        method: &str,
        path: &str,
        context: &ToolInvocationContext,
    ) -> bool {
        // Without an RBAC state there is no policy, so no rule exists to
        // match the rendered request and nothing here can refuse it. Such a
        // runtime admits only what its own entries and default admit.
        let Some(rbac_state) = &self.inner.rbac_state else {
            return true;
        };
        let principal = principal_from_tool_context(context);
        let decision = match rbac_state.evaluate_tool_http_rule(
            tool_name,
            method,
            path,
            principal.as_ref(),
            context.source_address,
        ) {
            Ok(decision) => decision,
            Err(refusal) => {
                // No answer is a block, audited like a denying rule but
                // with the refusal's stable reason and no rule attributed.
                self.emit_http_rule_event(
                    AUTHZ_DENIED,
                    context,
                    principal.as_ref(),
                    HttpRuleAudit {
                        tool_name,
                        method,
                        path,
                        reason: refusal.reason(),
                        matched_rule_id: None,
                    },
                );
                return false;
            }
        };

        let Some(decision) = decision else {
            return true;
        };

        let event_type = match decision.action {
            RuleAction::Allow => AUTHZ_ALLOWED,
            RuleAction::Shadow => AUTHZ_WOULD_DENY,
            RuleAction::Deny => AUTHZ_DENIED,
        };
        self.emit_http_rule_event(
            event_type,
            context,
            principal.as_ref(),
            HttpRuleAudit {
                tool_name,
                method,
                path,
                reason: "matched_rule",
                matched_rule_id: Some(&decision.matched_rule_id),
            },
        );

        decision.action != RuleAction::Deny
    }

    /// [`ToolRuntime::authorize_http_operation`] judged by the live policy lane
    /// rather than the invocation's pinned snapshot, audited the same way.
    ///
    /// Only the admin playground's last check calls it, after its execution
    /// precondition and after the pinned rendered-HTTP check has allowed the
    /// same request. It can only refuse: a deny published while the
    /// precondition ran still stops the call, but nothing the pinned snapshot
    /// refused can be allowed here, so the pair never allows what the pinned
    /// snapshot alone does not.
    pub(crate) fn authorize_http_operation_live(
        &self,
        tool_name: &str,
        method: &str,
        path: &str,
        context: &ToolInvocationContext,
    ) -> bool {
        match &self.inner.rbac_state {
            Some(rbac_state) => rbac_state.with_live_policy(|| {
                self.authorize_http_operation(tool_name, method, path, context)
            }),
            None => self.authorize_http_operation(tool_name, method, path, context),
        }
    }

    /// Check only the policy enable bit for a leaf executed under a composite
    /// grant. Roles, issuers, auth methods, tool-name rules, admission, and
    /// permits belong to the already-admitted composite. Rendered HTTP rules
    /// are evaluated separately for every actual leaf request.
    pub(crate) fn composite_leaf_enabled(&self, tool_name: &str) -> bool {
        if let Some(rbac_state) = &self.inner.rbac_state {
            return rbac_state.composite_leaf_enabled(tool_name);
        }

        self.lookup_tool(tool_name)
            .is_ok_and(|state| state.config.enabled)
    }

    pub(crate) fn tool_visible_to_context(
        &self,
        tool_name: &str,
        context: &ToolInvocationContext,
    ) -> bool {
        if let Some(rbac_state) = &self.inner.rbac_state {
            let principal = principal_from_tool_context(context);
            return rbac_state.tool_visible(tool_name, principal.as_ref(), context.source_address);
        }

        let Ok(state) = self.lookup_tool(tool_name) else {
            return false;
        };

        // No policy, so no rule hides it: the runtime's own entry decides.
        if !state.config.enabled {
            return false;
        }

        tool_principal_matches(
            &state.config.allowed_roles,
            &state.config.issuers,
            &state.config.auth_methods,
            context,
        )
    }

    async fn acquire_execution_permits(
        queue: OwnedSemaphorePermit,
        global: Arc<Semaphore>,
        tool: Option<Arc<ToolLimiter>>,
        tool_name: String,
        lease_plan: Option<LeasePlan>,
    ) -> Result<ExecutionPermits, ToolRuntimeError> {
        // Do not reserve fleet-wide capacity for a caller still waiting on
        // its narrower tool limit.
        let tool = match tool {
            Some(tool) => Some(tool.acquire().await),
            None => None,
        };
        let mut leases = Vec::new();
        if let Some(plan) = lease_plan.as_ref() {
            if let Some(capacity) = plan.tool_capacity {
                leases.push(
                    Self::lease_slot(plan, lease::tool_scope(&tool_name), capacity, &tool_name)
                        .await?,
                );
            }
        }
        let global = global
            .acquire_owned()
            .await
            .map_err(|_| ToolRuntimeError::Rejected {
                tool_name: tool_name.clone(),
                reason: "runtime_closed".to_owned(),
            })?;
        // Global capacity is acquired only after both tool-scoped limits.
        // Queue cancellation drops every reservation, including shared leases.
        if let Some(plan) = lease_plan {
            leases.push(
                Self::lease_slot(
                    &plan,
                    lease::GLOBAL_SCOPE.to_owned(),
                    plan.global_capacity,
                    &tool_name,
                )
                .await?,
            );
        }
        Ok(ExecutionPermits {
            _queue: queue,
            _global: global,
            _tool: tool,
            _leases: leases,
        })
    }

    /// Take one slot in `scope`, waiting with jittered backoff while the
    /// scope is full. The caller's queue timeout bounds the wait; an
    /// authority that cannot be consulted refuses the invocation.
    async fn lease_slot(
        plan: &LeasePlan,
        scope: String,
        capacity: u32,
        tool_name: &str,
    ) -> Result<LeaseGuard, ToolRuntimeError> {
        use std::hash::BuildHasher;
        let mut backoff = Duration::from_millis(10);
        loop {
            match plan
                .store
                .try_acquire(&scope, capacity, &plan.invocation)
                .await
            {
                Ok(LeaseAttempt::Acquired(lease)) => {
                    return Ok(LeaseGuard::start(
                        Arc::clone(&plan.store),
                        lease,
                        plan.lost.clone(),
                    ));
                }
                Ok(LeaseAttempt::Full) => {
                    let jitter = Duration::from_millis(
                        std::collections::hash_map::RandomState::new().hash_one(0u8) % 16,
                    );
                    time::sleep(backoff + jitter).await;
                    backoff = (backoff * 2).min(Duration::from_millis(200));
                }
                Err(error) => {
                    tracing::warn!(
                        tool = tool_name,
                        scope = %scope,
                        error = %error,
                        "execution lease authority unavailable; refusing admission"
                    );
                    return Err(ToolRuntimeError::AuthorityUnavailable {
                        tool_name: tool_name.to_owned(),
                    });
                }
            }
        }
    }

    fn lookup_tool(&self, tool_name: &str) -> Result<ToolExecutionState, ToolRuntimeError> {
        if let Some(tool_config) = self.inner.config.tools.get(tool_name).cloned() {
            let limiter = self.limiter_for_tool(tool_name, tool_config.max_concurrent);
            return Ok(ToolExecutionState {
                config: tool_config,
                limiter: Some(limiter),
            });
        }

        match self.inner.config.default_policy {
            DefaultToolPolicy::Deny => Err(ToolRuntimeError::UnknownTool {
                tool_name: tool_name.to_owned(),
            }),
            DefaultToolPolicy::Allow => Ok(ToolExecutionState {
                config: ToolRuntimeToolConfig {
                    enabled: true,
                    allowed_roles: Vec::new(),
                    issuers: Vec::new(),
                    auth_methods: Vec::new(),
                    timeout: self.inner.config.default_timeout,
                    max_concurrent: self.inner.config.max_concurrent_global,
                },
                limiter: None,
            }),
        }
    }

    fn limiter_for_tool(&self, tool_name: &str, max_concurrent: usize) -> Arc<ToolLimiter> {
        let limiter = {
            let mut per_tool = lock_unpoisoned(&self.inner.per_tool);
            per_tool
                .entry(tool_name.to_owned())
                .or_insert_with(|| Arc::new(ToolLimiter::new(max_concurrent)))
                .clone()
        };
        limiter.set_limit(max_concurrent);
        limiter
    }

    fn prune_idle_limiters<'a>(&self, active_tool_names: impl IntoIterator<Item = &'a String>) {
        let active_tool_names = active_tool_names
            .into_iter()
            .cloned()
            .collect::<HashSet<_>>();
        let mut per_tool = lock_unpoisoned(&self.inner.per_tool);
        per_tool.retain(|tool_name, limiter| {
            active_tool_names.contains(tool_name)
                || Arc::strong_count(limiter) > 1
                || !limiter.is_idle()
        });
    }

    fn emit_rejected_error(
        &self,
        context: &ToolInvocationContext,
        tool_name: &str,
        error: &ToolRuntimeError,
        decision_facts: Option<&PolicyDecisionFacts>,
    ) {
        let reason = match error {
            ToolRuntimeError::UnknownTool { .. } => "unknown_tool",
            ToolRuntimeError::Disabled { .. } => "disabled",
            ToolRuntimeError::RoleDenied { .. } => "role_not_allowed",
            ToolRuntimeError::Rejected { reason, .. } => reason,
            ToolRuntimeError::QueueTimeout { .. } => "queue_timeout",
            ToolRuntimeError::Timeout { .. } => "timeout",
            ToolRuntimeError::Cancelled { .. } => "cancelled",
            ToolRuntimeError::AuthorityUnavailable { .. } => "authority_unavailable",
            ToolRuntimeError::LeaseLost { .. } => "lease_lost",
            ToolRuntimeError::WorkFailed { .. } => "work_error",
        };
        self.emit_rejected(context, tool_name, reason, decision_facts);
    }

    /// A `tool.invoke_rejected` record. One written at admission carries the
    /// facts policy decided by; one written after the work started has none.
    fn emit_rejected(
        &self,
        context: &ToolInvocationContext,
        tool_name: &str,
        reason: &str,
        decision_facts: Option<&PolicyDecisionFacts>,
    ) {
        self.emit_with_decision_facts(
            audit::event::TOOL_INVOKE_REJECTED,
            context,
            tool_name,
            "rejected",
            Some(reason),
            decision_facts,
        );
    }

    fn emit_tool_rule_event(
        &self,
        event_type: &'static str,
        context: &ToolInvocationContext,
        tool_name: &str,
        principal: Option<&Principal>,
        matched_rule_id: &str,
        decision_facts: Option<&PolicyDecisionFacts>,
    ) {
        let mut payload = json!({
            "tool_name": tool_name,
            "path": tool_observation_path(tool_name),
            "method": MCP_TOOL_OBSERVATION_METHOD,
            "reason": "matched_rule",
            "matched_rule_id": matched_rule_id,
            "invocation_source": context.source.as_str(),
        });
        with_decision_facts(&mut payload, decision_facts);
        self.inner.audit.emit(AuditEvent::new(
            event_type,
            &context.request_id,
            &context.source_ip,
            principal.map(crate::auth::actor_from_principal),
            payload,
        ));
    }

    fn emit_http_rule_event(
        &self,
        event_type: &'static str,
        context: &ToolInvocationContext,
        principal: Option<&Principal>,
        observation: HttpRuleAudit<'_>,
    ) {
        let path = if context.source == ToolInvocationSource::AdminPlayground {
            tool_observation_path(observation.tool_name)
        } else {
            observation.path.to_owned()
        };
        self.inner.audit.emit(AuditEvent::new(
            event_type,
            &context.request_id,
            &context.source_ip,
            principal.map(crate::auth::actor_from_principal),
            json!({
                "tool_name": observation.tool_name,
                "path": path,
                "method": observation.method,
                "reason": observation.reason,
                "matched_rule_id": observation.matched_rule_id,
                "invocation_source": context.source.as_str(),
            }),
        ));
    }

    fn emit_work_failure(
        &self,
        context: &ToolInvocationContext,
        tool_name: &str,
        failure_reason: Option<&'static str>,
        problems: &[ToolAuditValidationProblem],
    ) {
        let mut payload =
            tool_audit_payload(tool_name, "failure", Some("work_error"), context.source);
        if let Some(reason) = failure_reason {
            payload["failure_reason"] = json!(reason);
        }
        if !problems.is_empty() {
            payload["problems"] = bounded_audit_problems(problems);
        }
        tracing::warn!(
            tool_name = %bounded_audit_text(tool_name, 128),
            failure_reason = failure_reason.unwrap_or("work_error"),
            "tool invocation work failed"
        );
        self.inner.audit.emit(AuditEvent::new(
            audit::event::TOOL_INVOKE_FAILURE,
            &context.request_id,
            &context.source_ip,
            context.actor.clone(),
            payload,
        ));
    }

    fn emit(
        &self,
        event_type: &'static str,
        context: &ToolInvocationContext,
        tool_name: &str,
        outcome: &'static str,
        reason: Option<&str>,
    ) {
        self.emit_with_decision_facts(event_type, context, tool_name, outcome, reason, None);
    }

    fn emit_with_decision_facts(
        &self,
        event_type: &'static str,
        context: &ToolInvocationContext,
        tool_name: &str,
        outcome: &'static str,
        reason: Option<&str>,
        decision_facts: Option<&PolicyDecisionFacts>,
    ) {
        let mut payload = tool_audit_payload(tool_name, outcome, reason, context.source);
        with_decision_facts(&mut payload, decision_facts);
        self.inner.audit.emit(AuditEvent::new(
            event_type,
            &context.request_id,
            &context.source_ip,
            context.actor.clone(),
            payload,
        ));
    }
}

impl SourceAuthorizer for ToolRuntime {
    fn authorize(
        &self,
        connection_id: &ConnectionId,
        source_id: &str,
        tool: Option<&str>,
        rendered_path_and_query: &str,
        audit_path_template: &str,
    ) -> Result<(), EnumSourceFailureReason> {
        // One read of the live lane's installed snapshot for both checks, so
        // the enable bit and the deny rules come from the same snapshot even
        // when an install lands while the precheck runs (#422). It reads the
        // live lane on purpose. The background refresher runs outside any
        // request, so nothing is pinned there. An admin overlay install also
        // resolves its sources, inside the admin request; there the live lane
        // is the policy that install's read-modify-write baseline
        // (`current_policy`) builds on, which is the one these sources must
        // agree with.
        let policy = self
            .inner
            .rbac_state
            .as_ref()
            .map(RbacState::live_policy_snapshot);
        self.authorize_source_request(
            policy.as_deref(),
            connection_id,
            source_id,
            tool,
            rendered_path_and_query,
            audit_path_template,
        )
    }
}

impl ToolRuntime {
    /// The enum-source precheck, judged entirely by `policy`: the shared
    /// evaluator answers both the tool's enable bit and the deny rules from
    /// that one compiled snapshot, which the caller read once, and the rule a
    /// denial names is attributed by the same snapshot's rule ids. Nothing
    /// here reads a policy of its own, so the two checks cannot straddle an
    /// install.
    ///
    /// Without an RBAC state (`None`) there is no policy: the runtime's own
    /// entry decides the enable bit and no rule exists to deny the request.
    fn authorize_source_request(
        &self,
        policy: Option<&RbacPolicyState>,
        connection_id: &ConnectionId,
        source_id: &str,
        tool: Option<&str>,
        rendered_path_and_query: &str,
        audit_path_template: &str,
    ) -> Result<(), EnumSourceFailureReason> {
        // Fixed overlay query values are not authorization metadata and may
        // themselves be sensitive. Strip them before either policy matching
        // or a denial audit is possible.
        let rendered_path = rendered_path_and_query
            .split_once('?')
            .map_or(rendered_path_and_query, |(path, _)| path);
        // Query mappings can also render path placeholders. Rules must see the
        // concrete path, but audit metadata must retain only the operator's
        // safe template so those mapped values can never be disclosed.
        let audit_path = audit_path_template
            .split_once('?')
            .map_or(audit_path_template, |(path, _)| path);
        let deny = |reason: &'static str, matched_rule_id: Option<&str>, failure| {
            self.emit_enum_source_denial(
                connection_id,
                source_id,
                tool,
                audit_path,
                reason,
                matched_rule_id,
            );
            Err(failure)
        };

        let Some(policy) = policy else {
            if let Some(tool_name) = tool {
                if !self
                    .lookup_tool(tool_name)
                    .is_ok_and(|state| state.config.enabled)
                {
                    return deny("tool_disabled", None, EnumSourceFailureReason::ToolDisabled);
                }
            }
            return Ok(());
        };

        // Policy validation refuses a longer tool key, so no entry can name
        // this tool: it is absent from the policy, and refused as an absent
        // tool is, without asking the evaluator a question it would refuse.
        if tool.is_some_and(|name| name.len() > MAX_TOOL_NAME_BYTES) {
            return deny("tool_disabled", None, EnumSourceFailureReason::ToolDisabled);
        }
        // Source requests have no caller principal or inbound route. Only an
        // explicit deny can block this contextless internal GET; allow and
        // shadow rules cannot grant additional authority. The rendered path
        // identity is matched, excluding the deterministic query string.
        let compiled = policy.compiled();
        let context = SourceRequestContext {
            version: TOOL_CONTEXT_VERSION,
            snapshot: compiled.snapshot(),
            tool_name: tool.map(str::to_owned),
            path: rendered_path.to_owned(),
        };
        let refused = match compiled.evaluate_source_request(&context) {
            Ok(SourceRequestDecision::Allowed) => return Ok(()),
            Ok(SourceRequestDecision::ToolDisabled) => {
                return deny("tool_disabled", None, EnumSourceFailureReason::ToolDisabled);
            }
            // A deny whose conditions read a fact no source request has: the
            // source is refused as incomplete, before any I/O, with no rule.
            Ok(SourceRequestDecision::Undetermined) => {
                return deny(
                    "policy_evaluation_incomplete",
                    None,
                    EnumSourceFailureReason::HttpRuleDenied,
                );
            }
            Ok(SourceRequestDecision::Denied { index }) => match policy.rule_ids().get(index) {
                Some(matched_rule_id) => {
                    return deny(
                        "http_rule_denied",
                        Some(matched_rule_id),
                        EnumSourceFailureReason::HttpRuleDenied,
                    );
                }
                None => crate::policy_eval::EvaluationError::InternalInvariant,
            },
            Err(error) => error,
        };
        // No answer, or one naming a rule this snapshot does not have: the
        // source is refused as a policy refusal, before any I/O, and audited
        // with the refusal's reason and no rule. Overlay compilation holds a
        // source path to a stricter check than the evaluator's, so a compiled
        // source does not reach here.
        tracing::warn!(error = ?refused, "enum-source policy evaluation refused");
        deny(
            "policy_evaluation_error",
            None,
            EnumSourceFailureReason::HttpRuleDenied,
        )
    }

    fn emit_enum_source_denial(
        &self,
        connection_id: &ConnectionId,
        source_id: &str,
        tool_name: Option<&str>,
        path: &str,
        reason: &'static str,
        matched_rule_id: Option<&str>,
    ) {
        self.inner.audit.emit(AuditEvent::new(
            AUTHZ_DENIED,
            "enum-source-refresh",
            "internal",
            Some(Actor {
                user_id: "system".to_owned(),
                issuer: None,
                email: None,
                roles: None,
                auth_mode: "system".to_owned(),
            }),
            json!({
                "connection_id": connection_id,
                "source_id": source_id,
                "tool_name": tool_name,
                "path": path,
                "method": "GET",
                "reason": reason,
                "matched_rule_id": matched_rule_id,
                "invocation_source": "enum_source",
            }),
        ));
    }
}

fn tool_config_from_policy(entry: &policy::ToolPolicyEntry) -> ToolRuntimeToolConfig {
    ToolRuntimeToolConfig {
        enabled: entry.enabled,
        allowed_roles: entry.allowed_roles.clone(),
        issuers: entry.issuers.clone(),
        auth_methods: entry.auth_methods.clone(),
        timeout: Duration::from_millis(entry.timeout_ms),
        max_concurrent: entry.max_concurrent as usize,
    }
}

fn tool_principal_matches(
    allowed_roles: &[String],
    issuers: &[String],
    auth_methods: &[String],
    context: &ToolInvocationContext,
) -> bool {
    if allowed_roles.is_empty() && issuers.is_empty() && auth_methods.is_empty() {
        return true;
    }

    let Some(principal) = principal_from_tool_context(context) else {
        return false;
    };

    principal_identity_matches(issuers, auth_methods, &principal)
        && (allowed_roles.is_empty()
            || allowed_roles
                .iter()
                .any(|allowed_role| principal.roles.iter().any(|role| role == allowed_role)))
}

/// The principal the tool lane judges for an invocation: its actor's
/// projection ([`principal_from_tool_actor`]), carrying the organization,
/// scopes and allowlisted claims the context recorded for it, so an identity
/// mapping or condition reads the same verified facts here as on the HTTP
/// lane the call entered by.
fn principal_from_tool_context(context: &ToolInvocationContext) -> Option<Principal> {
    let mut principal = principal_from_tool_actor(context.actor.as_ref()?, &context.request_id)?;
    principal.org_id = context.organization.clone();
    principal.scopes = context.scopes.clone();
    principal.verified_claims = context.verified_claims.clone();
    Some(principal)
}

/// The principal the tool lane judges for an invocation's `actor`: one of the
/// four modes a principal authenticates by, or none, which the lane judges as
/// anonymous. Policy replay (#243) projects a recorded tool invocation's actor
/// through this same function, so a replayed tool decision cannot read the
/// actor differently from the invocation it replays. It carries no
/// organization, scopes or claims, because audit records none: a live call
/// adds the ones its context recorded ([`principal_from_tool_context`]), and
/// replay leaves them not recorded.
pub(crate) fn principal_from_tool_actor(actor: &Actor, session_id: &str) -> Option<Principal> {
    let auth_method = auth_method_from_audit_mode(&actor.auth_mode)?;

    Some(Principal {
        user_id: actor.user_id.clone(),
        issuer: actor.issuer.clone(),
        email: actor.email.clone(),
        org_id: None,
        roles: actor.roles.clone().unwrap_or_default(),
        session_id: session_id.to_owned(),
        auth_method,
        scopes: None,
        verified_claims: Vec::new(),
    })
}

fn auth_method_from_audit_mode(auth_mode: &str) -> Option<AuthMethod> {
    match auth_mode {
        crate::rbac::rule::AUTH_METHOD_BEARER_TOKEN => Some(AuthMethod::Bearer),
        crate::rbac::rule::AUTH_METHOD_SESSION_COOKIE => Some(AuthMethod::Cookie),
        crate::rbac::rule::AUTH_METHOD_SERVICE_TOKEN => Some(AuthMethod::ServiceToken),
        crate::rbac::rule::AUTH_METHOD_CLIENT_CERTIFICATE => Some(AuthMethod::ClientCertificate),
        _ => None,
    }
}

/// The argument stage of a call that brings none to admission: a task call,
/// refused whatever its arguments, or work run without any. A tool-name rule
/// that reads an argument leaves such a call undetermined, and refused.
fn no_arguments(_pointers: &[String]) -> Result<Fact<Value>, ToolRuntimeError> {
    Ok(Fact::Uncaptured)
}

/// At most 16 validation problems, each field bounded, for an audit record.
fn bounded_audit_problems(problems: &[ToolAuditValidationProblem]) -> Value {
    Value::Array(
        problems
            .iter()
            .take(16)
            .map(|problem| {
                json!({
                    "path": bounded_audit_text(&problem.path, 64),
                    "keyword": bounded_audit_text(&problem.keyword, 64),
                    "message": bounded_audit_text(problem.message, 128),
                })
            })
            .collect(),
    )
}

fn tool_audit_payload(
    tool_name: &str,
    outcome: &'static str,
    reason: Option<&str>,
    source: ToolInvocationSource,
) -> Value {
    let mut payload = json!({
        "tool_name": tool_name,
        "outcome": outcome,
        "invocation_source": source.as_str(),
    });

    if let Some(reason) = reason {
        payload["reason"] = json!(reason);
    }

    payload
}

/// Add the facts policy decided an invocation by to one of its admission
/// records: codes, versions, digests and policy positions, never an argument.
fn with_decision_facts(payload: &mut Value, decision_facts: Option<&PolicyDecisionFacts>) {
    if let (Some(facts), Some(object)) = (decision_facts, payload.as_object_mut()) {
        object.insert(POLICY_DECISION_FACTS_MEMBER.to_owned(), facts.to_json());
    }
}

fn tool_observation_path(tool_name: &str) -> String {
    format!("/mcp/tools/{tool_name}")
}

fn bounded_audit_text(value: &str, max_chars: usize) -> String {
    value
        .chars()
        .take(max_chars)
        .map(|character| {
            if character.is_control() {
                '\u{fffd}'
            } else {
                character
            }
        })
        .collect()
}

#[cfg(test)]
#[path = "runtime_legacy_tests.rs"]
pub(crate) mod legacy;

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        fs,
        path::{Path, PathBuf},
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            Arc,
        },
        time::{Duration, Instant},
    };

    use serde_json::json;
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::audit::{
        sink::{tests::CaptureSink, AuditSink},
        Actor, AuditEvent, AuditLog,
    };
    use crate::rbac::{policy::PolicyFile, Policy, PrincipalMatcher, Rule, RuleAction};

    #[tokio::test]
    async fn unknown_tool_is_rejected_and_audited_once() {
        let (runtime, capture) = runtime_with_tools([("known", enabled_tool(100, 1))], 2, 1, 100);

        let error = runtime
            .execute_with_context("missing", context(), CancellationToken::new(), || async {
                "should not run"
            })
            .await
            .expect_err("unknown tool should be rejected");

        assert!(matches!(error, ToolRuntimeError::UnknownTool { .. }));
        assert_rejected_events(&capture, "missing", "unknown_tool", 1).await;
    }

    #[tokio::test]
    async fn caller_safe_work_failure_details_cross_the_runtime_boundary() {
        let (runtime, _capture) = runtime_with_tools([("tool", enabled_tool(100, 1))], 2, 1, 100);

        let error = runtime
            .execute_result_with_context_and_reason(
                "tool",
                context(),
                CancellationToken::new(),
                |_| async { Err::<(), _>("safe failure") },
                |_| ToolWorkErrorDisposition::Failure {
                    reason: Some("invalid_params"),
                    audit_problems: Vec::new(),
                    details: Some(json!({
                        "problems": [{
                            "path": "/amount",
                            "keyword": "codec",
                            "reason": "fractional precision is too large",
                        }],
                    })),
                },
            )
            .await
            .expect_err("work failure should retain safe structured details");

        assert!(matches!(
            error,
            ToolRuntimeError::WorkFailed {
                reason: Some(ref reason),
                details: Some(ref details),
                ..
            } if reason == "invalid_params" && details["problems"][0]["path"] == json!("/amount")
        ));
    }

    #[derive(Clone, Default)]
    struct WorkFailureLogs(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for WorkFailureLogs {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("test log lock should be healthy")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn work_failure_audit_preserves_categories_and_never_copies_caller_details() {
        let logs = WorkFailureLogs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(move || writer.clone())
            .finish();
        let guard = crate::tracing_test_guard(subscriber);
        let (runtime, capture) = runtime_with_tools([("tool", enabled_tool(500, 1))], 2, 1, 100);
        for reason in [
            Some("invalid_params"),
            Some("host_not_allowed"),
            Some("catalog_stale"),
            Some("composite_failed"),
            None,
        ] {
            runtime.execute_result_with_context_and_reason(
                "tool", context(), CancellationToken::new(),
                |_| async { Err::<(), _>("raw-display-error-canary") },
                |_| ToolWorkErrorDisposition::Failure {
                    reason,
                    details: Some(json!({
                        "allowed": ["enum-value-canary"],
                        "token": "credential-canary",
                        "problems": [{"path": "/caller-key-canary", "message": "caller-message-canary"}],
                    })),
                    audit_problems: Vec::new(),
                },
            ).await.expect_err("work should fail");
        }
        drop(guard);
        wait_until(Duration::from_secs(2), || capture.events().len() == 10).await;
        let events = capture.events();
        let failures: Vec<_> = events
            .iter()
            .filter(|event| event.event_type == audit::event::TOOL_INVOKE_FAILURE)
            .collect();
        assert_eq!(failures.len(), 5);
        for (event, reason) in failures.iter().zip([
            Some("invalid_params"),
            Some("host_not_allowed"),
            Some("catalog_stale"),
            Some("composite_failed"),
            None,
        ]) {
            let mut expected = json!({
                "tool_name": "tool",
                "outcome": "failure",
                "reason": "work_error",
                "invocation_source": "internal",
            });
            if let Some(reason) = reason {
                expected["failure_reason"] = json!(reason);
            }
            assert_eq!(event.payload, expected);
        }
        let logs = String::from_utf8(
            logs.0
                .lock()
                .expect("test log lock should be healthy")
                .clone(),
        )
        .expect("logs should be UTF-8");
        assert!(logs.contains("tool_name=tool"));
        assert!(logs.contains("failure_reason"));
        assert!(logs.contains("invalid_params"));
        assert!(logs.contains("work_error"));
        let evidence = format!(
            "{logs}{}",
            serde_json::to_string(&events).expect("audit should serialize")
        );
        for canary in [
            "raw-display-error-canary",
            "enum-value-canary",
            "credential-canary",
            "caller-key-canary",
            "caller-message-canary",
        ] {
            assert!(
                !evidence.contains(canary),
                "work failure evidence must not copy {canary}"
            );
        }
    }

    #[tokio::test]
    async fn disabled_tool_is_rejected_and_audited_once() {
        let (runtime, capture) =
            runtime_with_tools([("disabled", disabled_tool(100, 1))], 2, 1, 100);

        let error = runtime
            .execute_with_context("disabled", context(), CancellationToken::new(), || async {
                "should not run"
            })
            .await
            .expect_err("disabled tool should be rejected");

        assert!(matches!(error, ToolRuntimeError::Disabled { .. }));
        assert_rejected_events(&capture, "disabled", "disabled", 1).await;
    }

    #[tokio::test]
    async fn enum_source_authorization_denies_before_egress_and_never_audits_query_values() {
        let query_canary = "metadata-api-key-must-not-enter-audit";
        let path_canary = "tenant-secret-must-not-enter-audit";
        let policy = Policy::validate_json_value(json!({
            "schema_version": "0.1.0",
            "tools": {
                "metadata": {
                    "timeout_ms": 5000,
                    "max_concurrent": 2
                }
            },
            "rules": [{
                "id": "deny-metadata-source",
                "methods": ["GET"],
                "path": format!("/metadata/{path_canary}/statuses"),
                "action": "deny"
            }]
        }))
        .expect("enum source policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let config = ToolRuntimeConfig::from_policy(&policy)
            .expect("the source tool should configure the runtime");
        let runtime = ToolRuntime::new_with_rbac_state(config, audit, Some(rbac_state));
        let connection_id =
            ConnectionId::parse("metadata-api").expect("test Connection id should parse");

        let denied = runtime.authorize(
            &connection_id,
            "statuses",
            Some("metadata"),
            &format!("/metadata/{path_canary}/statuses?api_key={query_canary}"),
            "/metadata/{tenant}/statuses",
        );

        assert_eq!(denied, Err(EnumSourceFailureReason::HttpRuleDenied));
        wait_until(Duration::from_secs(1), || capture.len() == 1).await;
        let events = capture.events();
        assert_eq!(events.len(), 1, "{events:#?}");
        assert_eq!(events[0].event_type, AUTHZ_DENIED);
        assert_eq!(events[0].payload["connection_id"], json!("metadata-api"));
        assert_eq!(
            events[0].payload["path"],
            json!("/metadata/{tenant}/statuses")
        );
        assert_eq!(
            events[0].payload["matched_rule_id"],
            json!("deny-metadata-source")
        );
        let serialized = serde_json::to_string(&events).expect("audit events should serialize");
        assert!(!serialized.contains(query_canary));
        assert!(!serialized.contains(path_canary));
    }

    #[tokio::test]
    async fn role_restricted_tool_requires_any_allowed_role_and_audits_rejection() {
        let (runtime, capture) = runtime_with_tools(
            [("tool", role_restricted_tool(100, 1, &["operator"]))],
            2,
            1,
            100,
        );

        let denied = runtime
            .execute_with_context(
                "tool",
                context_with_roles(&["viewer"]),
                CancellationToken::new(),
                || async { "should not run" },
            )
            .await
            .expect_err("viewer should not satisfy operator role policy");

        assert!(matches!(
            denied,
            ToolRuntimeError::RoleDenied {
                ref allowed_roles,
                ..
            } if allowed_roles.as_slice() == ["operator"]
        ));
        assert_rejected_events(&capture, "tool", "role_not_allowed", 1).await;

        let allowed = runtime
            .execute_with_context(
                "tool",
                context_with_roles(&["viewer", "operator"]),
                CancellationToken::new(),
                || async { "allowed" },
            )
            .await
            .expect("any overlapping role should allow invocation");

        assert_eq!(allowed, "allowed");
    }

    #[tokio::test]
    async fn tool_policy_separates_colliding_roles_by_issuer_and_auth_method() {
        let mut tool = role_restricted_tool(100, 1, &["operator"]);
        tool.issuers = vec!["https://idp-a.example/".to_owned()];
        tool.auth_methods = vec!["bearer_token".to_owned()];
        let (runtime, _capture) = runtime_with_tools([("tool", tool)], 2, 1, 100);

        let denied = runtime
            .execute_with_context(
                "tool",
                context_with_identity(
                    &["operator"],
                    Some("https://idp-b.example/"),
                    "bearer_token",
                ),
                CancellationToken::new(),
                || async { "should not run" },
            )
            .await
            .expect_err("same role from another issuer must not invoke the tool");
        assert!(matches!(denied, ToolRuntimeError::RoleDenied { .. }));

        let allowed = runtime
            .execute_with_context(
                "tool",
                context_with_identity(
                    &["operator"],
                    Some("https://idp-a.example/"),
                    "bearer_token",
                ),
                CancellationToken::new(),
                || async { "allowed" },
            )
            .await
            .expect("matching issuer and auth method should allow invocation");

        assert_eq!(allowed, "allowed");
    }

    #[tokio::test]
    async fn empty_allowed_roles_do_not_constrain_actor_roles() {
        let (runtime, _capture) = runtime_with_tools([("tool", enabled_tool(100, 1))], 2, 1, 100);

        let empty_roles_actor = runtime
            .execute_with_context(
                "tool",
                context_with_roles(&[]),
                CancellationToken::new(),
                || async { "empty-roles" },
            )
            .await
            .expect("empty allowed_roles should accept an actor with no roles");
        let unauthenticated = runtime
            .execute_with_context("tool", context(), CancellationToken::new(), || async {
                "unauthenticated"
            })
            .await
            .expect("empty allowed_roles should not require authentication");

        assert_eq!(empty_roles_actor, "empty-roles");
        assert_eq!(unauthenticated, "unauthenticated");
    }

    #[tokio::test]
    async fn tool_name_deny_rule_blocks_tool_allowed_by_empty_allowed_roles() {
        let (runtime, capture) = policy_runtime_with_tools_and_rules(
            [("tool", enabled_tool(100, 1))],
            vec![tool_rule(
                Some("deny-tool-for-viewers"),
                "tool",
                &["viewer"],
                RuleAction::Deny,
            )],
        );

        let denied = runtime
            .execute_with_context(
                "tool",
                context_with_roles(&["viewer"]),
                CancellationToken::new(),
                || async { "should not run" },
            )
            .await
            .expect_err("matching Deny rule should block even with empty allowed_roles");

        assert!(matches!(
            denied,
            ToolRuntimeError::Rejected { ref reason, .. } if reason == "matched_rule"
        ));
        assert_rejected_events(&capture, "tool", "matched_rule", 1).await;
        let events = audit_events(&capture, 2).await;
        assert!(
            events.iter().any(|event| {
                event.event_type == "authz.denied"
                    && event.payload["method"] == json!("MCP")
                    && event.payload["path"] == json!("/mcp/tools/tool")
                    && event.payload["matched_rule_id"] == json!("deny-tool-for-viewers")
                    && event.payload["invocation_source"] == json!("internal")
            }),
            "tool Deny rule should emit an authz.denied direct-rule event: {events:#?}"
        );
    }

    #[tokio::test]
    async fn tool_name_deny_rule_hides_tool_from_matching_context() {
        let (runtime, _capture) = policy_runtime_with_tools_and_rules(
            [("tool", enabled_tool(100, 1))],
            vec![tool_rule(
                Some("deny-tool-for-viewers"),
                "tool",
                &["viewer"],
                RuleAction::Deny,
            )],
        );

        assert!(
            !runtime.tool_visible_to_context("tool", &context_with_roles(&["viewer"])),
            "matching deny rule should hide tool from discovery"
        );
        assert!(
            runtime.tool_visible_to_context("tool", &context_with_roles(&["operator"])),
            "non-matching context should still see the tool"
        );
    }

    /// The tool lane reads the organization the invocation's context carries
    /// from the authenticated principal (#243), the one identity fact the
    /// audit actor lacks: an organization mapping admits a call from that
    /// organization only, and the actor's own claims never stand in for it.
    #[tokio::test]
    async fn an_organization_mapping_reads_the_organization_the_context_carries() {
        const ISSUER: &str = "https://idp.example.test";
        let policy = Policy::validate_json_value(json!({
            "schema_version": "1.0.0",
            "roles": { "operator": { "permissions": [] } },
            "identity_mappings": [{
                "id": "acme-operators",
                "issuer": ISSUER,
                "organizations": ["acme"],
                "grant_roles": ["operator"]
            }],
            "tools": {
                "tool": { "allowed_roles": ["operator"], "timeout_ms": 100, "max_concurrent": 1 }
            }
        }))
        .expect("the mapped tool policy validates");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let config = ToolRuntimeConfig::from_policy(&policy)
            .expect("the tool policy should configure the runtime");
        let runtime = ToolRuntime::new_with_rbac_state(config, audit, Some(rbac_state));
        let context = |organization: Option<&str>| {
            let mut context = context_with_identity(&["operator"], Some(ISSUER), "bearer_token");
            context.organization = organization.map(str::to_owned);
            context
        };

        assert!(runtime.tool_visible_to_context("tool", &context(Some("acme"))));
        for organization in [None, Some("globex")] {
            assert!(
                !runtime.tool_visible_to_context("tool", &context(organization)),
                "{organization:?}"
            );
        }
        let admitted = runtime
            .execute_with_context(
                "tool",
                context(Some("acme")),
                CancellationToken::new(),
                || async { "admitted" },
            )
            .await
            .expect("the mapped operator is admitted");
        assert_eq!(admitted, "admitted");
        let denied = runtime
            .execute_with_context("tool", context(None), CancellationToken::new(), || async {
                "should not run"
            })
            .await
            .expect_err("no verified organization grants no role");
        assert!(matches!(denied, ToolRuntimeError::RoleDenied { .. }));
        // Audit records the actor, never the organization.
        let serialized = serde_json::to_string(&capture.events()).expect("events serialize");
        assert!(!serialized.contains("acme"));
    }

    /// The tool lane reads the scopes and allowlisted claims the invocation's
    /// context carries from the authenticated principal (#243), which the
    /// audit actor lacks: a scope mapping and a claim condition decide a call
    /// from what that principal's issuer verified, a context that captured no
    /// scope fact is refused rather than read as holding none, and the actor's
    /// roles, claimed or a service token's scopes, never stand in for them.
    #[tokio::test]
    async fn scope_mappings_and_claim_conditions_read_what_the_context_carries() {
        const ISSUER: &str = "https://idp.example.test";
        let policy = Policy::validate_json_value(json!({
            "schema_version": "1.0.0",
            "roles": { "operator": { "permissions": [] } },
            "identity_mappings": [{
                "id": "tool-operators",
                "issuer": ISSUER,
                "scopes": ["tools.run"],
                "grant_roles": ["operator"]
            }],
            "rules": [{
                "id": "engineering-only",
                "tool_name": "tool",
                "action": "deny",
                "conditions": { "not": { "claim": {
                    "issuer": ISSUER,
                    "name": "department",
                    "in": ["engineering"]
                } } }
            }],
            "tools": {
                "tool": { "allowed_roles": ["operator"], "timeout_ms": 100, "max_concurrent": 1 }
            }
        }))
        .expect("the mapped tool policy validates");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let config = ToolRuntimeConfig::from_policy(&policy)
            .expect("the tool policy should configure the runtime");
        let runtime = ToolRuntime::new_with_rbac_state(config, audit, Some(rbac_state));
        let context = |scopes: Option<&[&str]>, department: Option<&str>| {
            let mut context = context_with_identity(&["tools.run"], Some(ISSUER), "bearer_token");
            context.scopes =
                scopes.map(|scopes| scopes.iter().map(|scope| (*scope).to_owned()).collect());
            context.verified_claims = vec![crate::auth::VerifiedClaim {
                name: "department".to_owned(),
                values: department.map(|value| json!(value)).into_iter().collect(),
            }];
            context
        };

        assert!(runtime
            .tool_visible_to_context("tool", &context(Some(&["tools.run"]), Some("engineering"))));
        for (scopes, department) in [
            (Some(&["tools.read"][..]), Some("engineering")),
            (Some(&["tools.run"][..]), Some("sales")),
            (Some(&["tools.run"][..]), None),
            (None, Some("engineering")),
        ] {
            assert!(
                !runtime.tool_visible_to_context("tool", &context(scopes, department)),
                "{scopes:?} {department:?}"
            );
        }
        let admitted = runtime
            .execute_with_context(
                "tool",
                context(Some(&["tools.run"]), Some("engineering")),
                CancellationToken::new(),
                || async { "admitted" },
            )
            .await
            .expect("the scoped engineer is admitted");
        assert_eq!(admitted, "admitted");
        for context in [
            context(Some(&["tools.read"]), Some("engineering")),
            context(None, Some("engineering")),
        ] {
            runtime
                .execute_with_context("tool", context, CancellationToken::new(), || async {
                    "should not run"
                })
                .await
                .expect_err("no verified scope grants no role");
        }
        // Audit records the actor, never the scopes or claims.
        let serialized = serde_json::to_string(&capture.events()).expect("events serialize");
        assert!(!serialized.contains("engineering"));
        assert!(!serialized.contains("tools.read"));
    }

    #[tokio::test]
    async fn tool_name_shadow_rule_emits_would_deny_and_allows_execution() {
        let (runtime, capture) = policy_runtime_with_tools_and_rules(
            [("tool", enabled_tool(100, 1))],
            vec![tool_rule(
                Some("shadow-tool-for-viewers"),
                "tool",
                &["viewer"],
                RuleAction::Shadow,
            )],
        );
        let work_ran = Arc::new(AtomicBool::new(false));
        let work_ran_in_closure = Arc::clone(&work_ran);

        let result = runtime
            .execute_with_context(
                "tool",
                context_with_roles(&["viewer"]),
                CancellationToken::new(),
                || async move {
                    work_ran_in_closure.store(true, Ordering::SeqCst);
                    "allowed"
                },
            )
            .await
            .expect("shadow tool_name rule should not block execution");

        assert_eq!(result, "allowed");
        assert!(
            work_ran.load(Ordering::SeqCst),
            "work closure should run under shadow tool_name rule"
        );

        let events = audit_events(&capture, 3).await;
        let would_deny: Vec<_> = events
            .iter()
            .filter(|event| event.event_type == "authz.would_deny")
            .collect();
        assert_eq!(would_deny.len(), 1, "{events:#?}");
        let event = would_deny[0];
        assert_eq!(event.payload["tool_name"], json!("tool"));
        assert_eq!(event.payload["method"], json!("MCP"));
        assert_eq!(event.payload["path"], json!("/mcp/tools/tool"));
        assert_eq!(
            event.payload["matched_rule_id"],
            json!("shadow-tool-for-viewers")
        );
    }

    #[tokio::test]
    async fn policy_reload_updates_live_tool_name_rules_for_same_runtime() {
        let file = TempPolicyFile::new(&tool_policy_document_without_rules());
        let initial_policy =
            Policy::from_file(file.path()).expect("initial tool policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            initial_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let runtime_config = ToolRuntimeConfig::from_policy(&initial_policy)
            .expect("initial tool policy should configure runtime");
        let runtime =
            ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state.clone()));

        let allowed = runtime
            .execute_with_context(
                "echo",
                context_with_roles(&["admin"]),
                CancellationToken::new(),
                || async { "allowed-before-reload" },
            )
            .await
            .expect("tool call should be allowed before rule reload");
        assert_eq!(allowed, "allowed-before-reload");

        file.write(&tool_policy_document_with_deny_rule());
        crate::middleware::rbac::reload_policy_from_file(&rbac_state, file.path())
            .await
            .expect("valid tool policy reload should succeed");

        let denied = runtime
            .execute_with_context(
                "echo",
                context_with_roles(&["admin"]),
                CancellationToken::new(),
                || async { "should not run after reload" },
            )
            .await
            .expect_err("same runtime should use reloaded tool-name Deny rule");

        assert!(matches!(
            denied,
            ToolRuntimeError::Rejected { ref reason, .. } if reason == "matched_rule"
        ));
    }

    #[tokio::test]
    async fn policy_reload_updates_live_http_rules_for_tool_operations() {
        let file = TempPolicyFile::new(&tool_policy_document_without_rules());
        let initial_policy =
            Policy::from_file(file.path()).expect("initial tool policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            initial_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let runtime_config = ToolRuntimeConfig::from_policy(&initial_policy)
            .expect("initial tool policy should configure runtime");
        let runtime =
            ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state.clone()));
        let context = context_with_roles(&["admin"]);

        assert!(runtime.authorize_http_operation("echo", "POST", "/v1/echo", &context));

        file.write(&tool_policy_document_with_http_deny_rule());
        crate::middleware::rbac::reload_policy_from_file(&rbac_state, file.path())
            .await
            .expect("valid direct HTTP rule reload should succeed");

        assert!(!runtime.authorize_http_operation("echo", "POST", "/v1/echo", &context));

        let events = audit_events(&capture, 1).await;
        assert_eq!(events[0].event_type, "authz.denied");
        assert_eq!(events[0].payload["tool_name"], json!("echo"));
        assert_eq!(events[0].payload["method"], json!("POST"));
        assert_eq!(events[0].payload["path"], json!("/v1/echo"));
        assert_eq!(
            events[0].payload["matched_rule_id"],
            json!("deny-echo-http-after-reload")
        );
        assert_eq!(events[0].payload["invocation_source"], json!("internal"));
    }

    /// Inside a pinned request the rendered-HTTP rule is judged by the policy
    /// the gate pinned at admission, as tool admission is; a revision
    /// installed afterwards is invisible to it and visible outside the pin.
    /// Reading the live lane here would admit the tool under one snapshot and
    /// judge its rendered request under another.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn tool_http_operation_reads_the_pinned_policy_not_the_live_lane() {
        let pinned_policy = Policy::validate_json_value(json!({
            "schema_version": "0.1.0",
            "tools": {
                "echo": {
                    "timeout_ms": 5000,
                    "max_concurrent": 2
                }
            },
            "rules": [{
                "id": "allow-echo-http-pinned",
                "methods": ["POST"],
                "path": "/v1/echo",
                "action": "allow"
            }]
        }))
        .expect("pinned tool policy should parse");
        let live_policy = Policy::validate_json_value(json!({
            "schema_version": "0.1.0",
            "tools": {
                "echo": {
                    "enabled": false,
                    "timeout_ms": 5000,
                    "max_concurrent": 2
                }
            },
            "rules": [{
                "id": "deny-echo-http-live",
                "methods": ["POST"],
                "path": "/v1/echo",
                "action": "deny"
            }]
        }))
        .expect("live tool policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            pinned_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let runtime_config = ToolRuntimeConfig::from_policy(&pinned_policy)
            .expect("pinned tool policy should configure runtime");
        let runtime =
            ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state.clone()));
        let context = context_with_roles(&["admin"]);
        let pinned = rbac_state.policy_handle().load_full();

        // A reconcile installs the next revision after the request's admission.
        rbac_state
            .install_revision_snapshot(live_policy, 1)
            .await
            .expect("the live lane installs revision 1");

        let (visible_inside, allowed_inside) =
            crate::middleware::rbac::with_pinned_policy(pinned, async {
                (
                    runtime.tool_visible_to_context("echo", &context),
                    runtime.authorize_http_operation("echo", "POST", "/v1/echo", &context),
                )
            })
            .await;
        assert!(visible_inside, "tool admission reads the pinned snapshot");
        assert!(
            allowed_inside,
            "a pinned request never sees a rule installed after its admission"
        );
        let events = audit_events(&capture, 1).await;
        assert_eq!(events.len(), 1, "{events:#?}");
        assert_eq!(events[0].event_type, AUTHZ_ALLOWED);
        assert_eq!(
            events[0].payload["matched_rule_id"],
            json!("allow-echo-http-pinned")
        );

        assert!(
            !runtime.tool_visible_to_context("echo", &context),
            "outside the pin the live lane is read"
        );
        assert!(
            !runtime.authorize_http_operation("echo", "POST", "/v1/echo", &context),
            "outside the pin the live lane is read"
        );
        let events = audit_events(&capture, 2).await;
        assert_eq!(events.len(), 2, "{events:#?}");
        assert_eq!(events[1].event_type, AUTHZ_DENIED);
        assert_eq!(
            events[1].payload["matched_rule_id"],
            json!("deny-echo-http-live")
        );
    }

    /// Standalone mode pins nothing per request, so the runtime pins each
    /// invocation itself (#422). Here the next revision installs from inside
    /// the work, after admission and before the rendered request is judged.
    /// The admitted snapshot enables `echo` and denies its rendered path; the
    /// next one disables `echo` and drops the rule. Admission from the first
    /// paired with rules from the second would send a request that neither
    /// snapshot allows, so every read the invocation makes must answer from the
    /// first, and only later invocations see the second.
    #[tokio::test]
    async fn a_revision_installed_after_admission_never_judges_the_rest_of_the_invocation() {
        let file = TempPolicyFile::new(&tool_policy_document_with_http_deny_rule());
        let admitted_policy =
            Policy::from_file(file.path()).expect("the admitted policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            admitted_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let runtime_config = ToolRuntimeConfig::from_policy(&admitted_policy)
            .expect("the admitted policy should configure the runtime");
        let runtime =
            ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state.clone()));
        let context = context_with_roles(&["admin"]);

        let (rendered_allowed, leaf_enabled, visible) = runtime
            .execute_with_context(
                "echo",
                context.clone(),
                CancellationToken::new(),
                || async {
                    file.write(&tool_policy_document_with_echo_enabled(false));
                    crate::middleware::rbac::reload_policy_from_file(&rbac_state, file.path())
                        .await
                        .expect("the next revision installs while the invocation runs");
                    (
                        runtime.authorize_http_operation("echo", "POST", "/v1/echo", &context),
                        runtime.composite_leaf_enabled("echo"),
                        runtime.tool_visible_to_context("echo", &context),
                    )
                },
            )
            .await
            .expect("the invocation was admitted before the next revision installed");
        assert!(
            !rendered_allowed,
            "the admitted snapshot's deny rule judges the rendered request"
        );
        assert!(
            leaf_enabled,
            "enablement answers from the admitted snapshot"
        );
        assert!(visible, "visibility answers from the admitted snapshot");
        // Audit delivery is asynchronous: wait for the denial itself rather than
        // for any first event, which can be one recorded before it.
        wait_until(Duration::from_secs(5), || {
            capture
                .events()
                .iter()
                .any(|event| event.event_type == AUTHZ_DENIED)
        })
        .await;
        let events = capture.events();
        let denied = events
            .iter()
            .find(|event| event.event_type == AUTHZ_DENIED)
            .expect("the rendered request is denied by the admitted snapshot's rule");
        assert_eq!(
            denied.payload["matched_rule_id"],
            json!("deny-echo-http-after-reload")
        );

        assert!(
            runtime.authorize_http_operation("echo", "POST", "/v1/echo", &context),
            "outside the invocation the installed revision, with no rule, answers"
        );
        assert!(!runtime.composite_leaf_enabled("echo"));
        let next = runtime
            .execute_with_context("echo", context, CancellationToken::new(), || async {
                "must not run under the installed revision"
            })
            .await
            .expect_err("the next invocation is judged by the installed revision");
        assert!(
            matches!(next, ToolRuntimeError::Disabled { .. }),
            "{next:?}"
        );
    }

    /// The queue wait is the longest window between admission and rendering.
    /// An invocation admitted under one snapshot and queued behind a busy tool
    /// still renders under that snapshot when the next revision installs while
    /// it waits.
    #[tokio::test]
    async fn a_revision_installed_while_an_invocation_is_queued_never_judges_its_rendered_request()
    {
        let file = TempPolicyFile::new(
            &json!({
                "schema_version": "0.1.0",
                "tools": {
                    "echo": {
                        "timeout_ms": 5000,
                        "max_concurrent": 1
                    }
                },
                "rules": [
                    {
                        "id": "allow-echo-admission",
                        "tool_name": "echo",
                        "principal": { "roles": ["admin"] },
                        "action": "allow"
                    },
                    {
                        "id": "deny-echo-http-admitted",
                        "methods": ["POST"],
                        "path": "/v1/echo",
                        "action": "deny"
                    }
                ]
            })
            .to_string(),
        );
        let admitted_policy =
            Policy::from_file(file.path()).expect("the admitted policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            admitted_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let runtime_config = ToolRuntimeConfig::from_policy(&admitted_policy)
            .expect("the admitted policy should configure the runtime");
        let runtime =
            ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state.clone()));

        let release = ReleaseGate::new();
        let blocker = spawn_blocking_invocation(runtime.clone(), "echo", release.clone());
        wait_until(Duration::from_secs(1), || {
            capture
                .events()
                .iter()
                .any(|event| event.event_type == audit::event::TOOL_INVOKE_START)
        })
        .await;

        let queued = tokio::spawn({
            let runtime = runtime.clone();
            async move {
                let context = context_with_roles(&["admin"]);
                runtime
                    .execute_with_context(
                        "echo",
                        context.clone(),
                        CancellationToken::new(),
                        || async {
                            runtime.authorize_http_operation("echo", "POST", "/v1/echo", &context)
                        },
                    )
                    .await
            }
        });
        // Its tool rule is audited at admission, before it queues for the
        // permit the blocker holds.
        wait_until(Duration::from_secs(1), || {
            capture.events().iter().any(|event| {
                event.event_type == AUTHZ_ALLOWED
                    && event.payload["matched_rule_id"] == json!("allow-echo-admission")
            })
        })
        .await;
        assert!(!queued.is_finished(), "the second invocation is queued");

        file.write(&tool_policy_document_with_echo_enabled(false));
        crate::middleware::rbac::reload_policy_from_file(&rbac_state, file.path())
            .await
            .expect("the next revision installs while the invocation is queued");
        release.release();

        blocker
            .await
            .expect("the blocking invocation should join")
            .expect("the blocking invocation was admitted first");
        let rendered_allowed = queued
            .await
            .expect("the queued invocation should join")
            .expect("the queued invocation was admitted before the revision installed");
        assert!(
            !rendered_allowed,
            "the admitted snapshot's deny rule judges the rendered request"
        );
        // The deny is handed to the audit writer thread when the rendered
        // request is judged and delivered asynchronously, so joining the
        // invocation does not mean it was delivered: wait for the denial
        // itself before reading what was captured.
        wait_until(Duration::from_secs(5), || {
            capture
                .events()
                .iter()
                .any(|event| event.event_type == AUTHZ_DENIED)
        })
        .await;
        let events = capture.events();
        let denied = events
            .iter()
            .find(|event| event.event_type == AUTHZ_DENIED)
            .expect("the rendered request is denied by the admitted snapshot's rule");
        assert_eq!(
            denied.payload["matched_rule_id"],
            json!("deny-echo-http-admitted")
        );
    }

    /// The playground's last rendered-HTTP check reads the live lane, so a deny
    /// published after the pinned check allowed the request still refuses it;
    /// outside that check the invocation keeps answering from its snapshot.
    #[tokio::test]
    async fn the_live_rendered_http_check_refuses_inside_a_pinned_invocation() {
        let file = TempPolicyFile::new(&tool_policy_document_without_rules());
        let admitted_policy =
            Policy::from_file(file.path()).expect("the admitted policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            admitted_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let runtime_config = ToolRuntimeConfig::from_policy(&admitted_policy)
            .expect("the admitted policy should configure the runtime");
        let runtime =
            ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state.clone()));
        let context = context_with_roles(&["admin"]);

        let (pinned, live) = runtime
            .execute_with_context(
                "echo",
                context.clone(),
                CancellationToken::new(),
                || async {
                    file.write(&tool_policy_document_with_http_deny_rule());
                    crate::middleware::rbac::reload_policy_from_file(&rbac_state, file.path())
                        .await
                        .expect("a deny rule publishes while the invocation runs");
                    (
                        runtime.authorize_http_operation("echo", "POST", "/v1/echo", &context),
                        runtime.authorize_http_operation_live("echo", "POST", "/v1/echo", &context),
                    )
                },
            )
            .await
            .expect("the invocation was admitted before the deny published");
        assert!(pinned, "the admitted snapshot has no rule for the request");
        assert!(!live, "the live check refuses under the published deny");
        // `tool.invoke_start` is written ahead of the deny, and the writer
        // thread delivers in order, so the deny is the second event.
        let events = audit_events(&capture, 2).await;
        let denied = events
            .iter()
            .find(|event| event.event_type == AUTHZ_DENIED)
            .expect("the live check audits the rule that refused");
        assert_eq!(
            denied.payload["matched_rule_id"],
            json!("deny-echo-http-after-reload")
        );
    }

    /// The enum-source precheck takes the enable bit and the deny rules from
    /// the one snapshot it is handed, never a second read. The live lane here
    /// disagrees with that snapshot on both, so either check reading live
    /// would refuse a source the snapshot allows.
    #[tokio::test]
    async fn the_enum_source_precheck_judges_enablement_and_denies_by_one_snapshot() {
        let live_policy = Policy::validate_json_value(json!({
            "schema_version": "0.1.0",
            "tools": {
                "metadata": {
                    "enabled": false,
                    "timeout_ms": 5000,
                    "max_concurrent": 2
                }
            },
            "rules": [{
                "id": "deny-metadata-source-live",
                "methods": ["GET"],
                "path": "/metadata/statuses",
                "action": "deny"
            }]
        }))
        .expect("the live policy should parse");
        let snapshot = Policy::validate_json_value(json!({
            "schema_version": "0.1.0",
            "tools": {
                "metadata": {
                    "timeout_ms": 5000,
                    "max_concurrent": 2
                }
            }
        }))
        .expect("the snapshot policy should parse");
        let mut denying_snapshot = snapshot.clone();
        denying_snapshot.rules = live_policy.rules.clone();
        denying_snapshot.rules[0].id = Some("deny-metadata-source-snapshot".to_owned());
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            live_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let config = ToolRuntimeConfig::from_policy(&snapshot)
            .expect("the source tool should configure the runtime");
        let runtime = ToolRuntime::new_with_rbac_state(config, audit, Some(rbac_state));
        let connection_id =
            ConnectionId::parse("metadata-api").expect("test Connection id should parse");
        // Each policy as an installed snapshot, compiled once, as the live
        // lane holds it.
        let check = |policy: &Policy| {
            let installed = crate::middleware::rbac::RbacState::new(
                policy.clone(),
                Vec::new(),
                false,
                AuditLog::new(Arc::new(CaptureSink::new()) as Arc<dyn AuditSink>),
            )
            .live_policy_snapshot();
            runtime.authorize_source_request(
                Some(&installed),
                &connection_id,
                "statuses",
                Some("metadata"),
                "/metadata/statuses",
                "/metadata/statuses",
            )
        };

        assert_eq!(check(&snapshot), Ok(()));
        assert_eq!(
            check(&denying_snapshot),
            Err(EnumSourceFailureReason::HttpRuleDenied)
        );
        assert_eq!(
            check(&live_policy),
            Err(EnumSourceFailureReason::ToolDisabled)
        );
        // The trait entry point reads the live lane, once, for both checks.
        assert_eq!(
            runtime.authorize(
                &connection_id,
                "statuses",
                Some("metadata"),
                "/metadata/statuses",
                "/metadata/statuses",
            ),
            Err(EnumSourceFailureReason::ToolDisabled)
        );
        wait_until(Duration::from_secs(1), || capture.len() == 3).await;
        let events = capture.events();
        assert_eq!(events.len(), 3, "{events:#?}");
        assert_eq!(
            events[0].payload["matched_rule_id"],
            json!("deny-metadata-source-snapshot")
        );
        assert_eq!(events[1].payload["reason"], json!("tool_disabled"));
        assert_eq!(events[2].payload["reason"], json!("tool_disabled"));
    }

    /// A source the evaluator will not answer for is refused as a policy
    /// refusal before any I/O, in shadow mode too, and audited with the
    /// refusal's reason and no rule. Overlay compilation refuses such a path
    /// first, so only a precheck asked directly can reach this.
    #[tokio::test]
    async fn an_enum_source_the_evaluator_refuses_is_refused_and_audited_without_a_rule() {
        let policy = Policy::validate_json_value(json!({
            "schema_version": "0.1.0",
            "enforcement_mode": "shadow",
            "default_action": "allow",
            "tools": {"metadata": {"timeout_ms": 5000, "max_concurrent": 2}}
        }))
        .expect("the source policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let installed = rbac_state.live_policy_snapshot();
        let config = ToolRuntimeConfig::from_policy(&policy)
            .expect("the source tool should configure the runtime");
        let runtime = ToolRuntime::new_with_rbac_state(config, audit, Some(rbac_state));
        let connection_id =
            ConnectionId::parse("metadata-api").expect("test Connection id should parse");

        for (tool, rendered) in [
            (Some("metadata"), "/metadata/../statuses"),
            (None, "/metadata/%GG"),
            (None, "metadata/statuses"),
        ] {
            assert_eq!(
                runtime.authorize_source_request(
                    Some(&installed),
                    &connection_id,
                    "statuses",
                    tool,
                    rendered,
                    "/metadata/{status}",
                ),
                Err(EnumSourceFailureReason::HttpRuleDenied),
                "{rendered}"
            );
        }
        wait_until(Duration::from_secs(1), || capture.len() == 3).await;
        for event in capture.events() {
            assert_eq!(event.event_type, AUTHZ_DENIED);
            assert_eq!(event.payload["reason"], json!("policy_evaluation_error"));
            assert_eq!(event.payload["matched_rule_id"], Value::Null);
            assert_eq!(event.payload["path"], json!("/metadata/{status}"));
        }
    }

    #[tokio::test]
    async fn admin_playground_http_rule_audit_never_contains_rendered_arguments() {
        let canary = "submitted-path-canary";
        let rendered_path = format!("/v1/echo/{canary}");
        let policy = Policy::validate_json_value(json!({
            "schema_version": "0.1.0",
            "tools": {
                "echo": {
                    "timeout_ms": 5000,
                    "max_concurrent": 2
                }
            },
            "rules": [{
                "id": "deny-rendered-playground-path",
                "methods": ["POST"],
                "path": rendered_path,
                "action": "deny"
            }]
        }))
        .expect("tool policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let runtime_config =
            ToolRuntimeConfig::from_policy(&policy).expect("tool policy should configure runtime");
        let runtime = ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state));
        let mut context = context_with_roles(&["admin"]);
        context.source = ToolInvocationSource::AdminPlayground;

        assert!(!runtime.authorize_http_operation("echo", "POST", &rendered_path, &context,));

        let events = audit_events(&capture, 1).await;
        assert_eq!(events[0].event_type, "authz.denied");
        assert_eq!(events[0].payload["path"], json!("/mcp/tools/echo"));
        assert_eq!(
            events[0].payload["invocation_source"],
            json!("admin_playground")
        );
        assert!(
            !serde_json::to_string(&events)
                .expect("audit events should serialize")
                .contains(canary),
            "playground argument values must not enter audit payloads"
        );
    }

    #[tokio::test]
    async fn tool_http_operation_skips_dispatch_bound_allow_with_live_rbac_state() {
        let policy = tool_policy_with_contextless_allow_before_unbound_deny();
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let runtime_config =
            ToolRuntimeConfig::from_policy(&policy).expect("tool policy should configure runtime");
        let runtime = ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state));

        assert!(!runtime.authorize_http_operation("echo", "POST", "/v1/echo", &context()));

        let events = audit_events(&capture, 1).await;
        assert_eq!(events[0].event_type, AUTHZ_DENIED);
        assert_eq!(events[0].payload["matched_rule_id"], json!("deny-global"));
    }

    #[tokio::test]
    async fn policy_reload_updates_live_allowed_roles_for_same_runtime() {
        let file = TempPolicyFile::new(&tool_policy_document_with_allowed_roles(&["operator"]));
        let initial_policy =
            Policy::from_file(file.path()).expect("initial tool policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            initial_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let runtime_config = ToolRuntimeConfig::from_policy(&initial_policy)
            .expect("initial tool policy should configure runtime");
        let runtime =
            ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state.clone()));

        let allowed = runtime
            .execute_with_context(
                "echo",
                context_with_roles(&["operator"]),
                CancellationToken::new(),
                || async { "allowed-before-reload" },
            )
            .await
            .expect("initial allowed_roles should admit operator");
        assert_eq!(allowed, "allowed-before-reload");

        file.write(&tool_policy_document_with_allowed_roles(&["admin"]));
        crate::middleware::rbac::reload_policy_from_file(&rbac_state, file.path())
            .await
            .expect("valid tool policy reload should succeed");

        let denied = runtime
            .execute_with_context(
                "echo",
                context_with_roles(&["operator"]),
                CancellationToken::new(),
                || async { "should not run after reload" },
            )
            .await
            .expect_err("same runtime should use reloaded allowed_roles");

        assert!(matches!(
            denied,
            ToolRuntimeError::RoleDenied {
                ref allowed_roles,
                ..
            } if allowed_roles.as_slice() == ["admin"]
        ));
        assert_rejected_events(&capture, "echo", "role_not_allowed", 1).await;

        let allowed = runtime
            .execute_with_context(
                "echo",
                context_with_roles(&["admin"]),
                CancellationToken::new(),
                || async { "allowed-after-reload" },
            )
            .await
            .expect("reloaded allowed_roles should admit admin");
        assert_eq!(allowed, "allowed-after-reload");
    }

    #[tokio::test]
    async fn policy_reload_disables_tool_for_same_runtime() {
        let file = TempPolicyFile::new(&tool_policy_document_without_rules());
        let initial_policy =
            Policy::from_file(file.path()).expect("initial tool policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            initial_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let runtime_config = ToolRuntimeConfig::from_policy(&initial_policy)
            .expect("initial tool policy should configure runtime");
        let runtime =
            ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state.clone()));

        let allowed = runtime
            .execute_with_context("echo", context(), CancellationToken::new(), || async {
                "allowed-before-reload"
            })
            .await
            .expect("tool call should be allowed before disabling reload");
        assert_eq!(allowed, "allowed-before-reload");

        file.write(&tool_policy_document_with_echo_enabled(false));
        crate::middleware::rbac::reload_policy_from_file(&rbac_state, file.path())
            .await
            .expect("valid tool policy reload should succeed");

        let disabled = runtime
            .execute_with_context("echo", context(), CancellationToken::new(), || async {
                "should not run after reload"
            })
            .await
            .expect_err("same runtime should use reloaded enabled=false state");

        assert!(matches!(disabled, ToolRuntimeError::Disabled { .. }));
        assert_rejected_events(&capture, "echo", "disabled", 1).await;
    }

    #[tokio::test]
    async fn policy_reload_removes_tool_membership_for_same_runtime() {
        let file = TempPolicyFile::new(&tool_policy_document_without_rules());
        let initial_policy =
            Policy::from_file(file.path()).expect("initial tool policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            initial_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let runtime_config = ToolRuntimeConfig::from_policy(&initial_policy)
            .expect("initial tool policy should configure runtime");
        let runtime =
            ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state.clone()));

        let allowed = runtime
            .execute_with_context("echo", context(), CancellationToken::new(), || async {
                "allowed-before-reload"
            })
            .await
            .expect("tool call should be allowed before removal reload");
        assert_eq!(allowed, "allowed-before-reload");
        assert!(
            lock_unpoisoned(&runtime.inner.per_tool).contains_key("echo"),
            "initial call should populate an echo limiter"
        );

        file.write(&tool_policy_document_without_tools());
        crate::middleware::rbac::reload_policy_from_file(&rbac_state, file.path())
            .await
            .expect("valid tool policy reload should succeed");

        let removed = runtime
            .execute_with_context("echo", context(), CancellationToken::new(), || async {
                "should not run after reload"
            })
            .await
            .expect_err("same runtime should use reloaded tool membership");

        assert!(matches!(removed, ToolRuntimeError::UnknownTool { .. }));
        assert_rejected_events(&capture, "echo", "unknown_tool", 1).await;
        assert!(
            !lock_unpoisoned(&runtime.inner.per_tool).contains_key("echo"),
            "idle limiter for removed tool should be pruned"
        );
    }

    #[tokio::test]
    async fn policy_reload_updates_live_max_concurrent_for_same_runtime() {
        let file = TempPolicyFile::new(&tool_policy_document_with_echo_max_concurrent(1));
        let initial_policy =
            Policy::from_file(file.path()).expect("initial tool policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            initial_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let mut runtime_config = ToolRuntimeConfig::from_policy(&initial_policy)
            .expect("initial tool policy should configure runtime");
        runtime_config.max_queue = 4;
        runtime_config.max_concurrent_global = 2;
        runtime_config.queue_timeout = Duration::from_secs(1);
        let runtime =
            ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state.clone()));

        file.write(&tool_policy_document_with_echo_max_concurrent(2));
        crate::middleware::rbac::reload_policy_from_file(&rbac_state, file.path())
            .await
            .expect("valid tool policy reload should succeed");

        let tracker = Arc::new(ConcurrencyTracker::default());
        let release = ReleaseGate::new();
        let handles = vec![
            spawn_tracked_invocation(
                runtime.clone(),
                "echo",
                Arc::clone(&tracker),
                release.clone(),
            ),
            spawn_tracked_invocation(
                runtime.clone(),
                "echo",
                Arc::clone(&tracker),
                release.clone(),
            ),
        ];

        tracker.wait_for_started(2).await;
        release.release();

        for handle in handles {
            handle
                .await
                .expect("invocation task should join")
                .expect("invocation should succeed");
        }
        assert_eq!(tracker.max_running.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn policy_reload_readd_keeps_limiter_owned_by_globally_queued_call() {
        let file = TempPolicyFile::new(&tool_policy_document_with_echo_max_concurrent(1));
        let initial_policy =
            Policy::from_file(file.path()).expect("initial tool policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            initial_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let mut runtime_config = ToolRuntimeConfig::from_policy(&initial_policy)
            .expect("initial tool policy should configure runtime");
        runtime_config.max_queue = 4;
        runtime_config.max_concurrent_global = 1;
        runtime_config.queue_timeout = Duration::from_secs(2);
        let runtime =
            ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state.clone()));

        let blocker_release = ReleaseGate::new();
        let blocker = spawn_blocking_invocation(runtime.clone(), "echo", blocker_release.clone());
        wait_until(Duration::from_secs(1), || {
            runtime.inner.global.available_permits() == 0
        })
        .await;

        let tracker = Arc::new(ConcurrencyTracker::default());
        let queued_release = ReleaseGate::new();
        let queued_before_reload = spawn_tracked_invocation(
            runtime.clone(),
            "echo",
            Arc::clone(&tracker),
            queued_release.clone(),
        );
        wait_until(Duration::from_secs(1), || {
            lock_unpoisoned(&runtime.inner.per_tool)
                .get("echo")
                .is_some_and(|limiter| Arc::strong_count(limiter) > 1)
        })
        .await;

        file.write(&tool_policy_document_without_tools());
        crate::middleware::rbac::reload_policy_from_file(&rbac_state, file.path())
            .await
            .expect("valid tool removal reload should succeed");
        let _ = runtime
            .execute_with_context("missing", context(), CancellationToken::new(), || async {
                "trigger-prune"
            })
            .await
            .expect_err("unknown tool should be rejected");
        assert!(
            lock_unpoisoned(&runtime.inner.per_tool).contains_key("echo"),
            "queued call's limiter should not be pruned while it has outside owners"
        );

        file.write(&tool_policy_document_with_echo_max_concurrent(1));
        crate::middleware::rbac::reload_policy_from_file(&rbac_state, file.path())
            .await
            .expect("valid tool re-add reload should succeed");

        let after_readd_release = ReleaseGate::new();
        let after_readd = spawn_tracked_invocation(
            runtime.clone(),
            "echo",
            Arc::clone(&tracker),
            after_readd_release.clone(),
        );

        blocker_release.release();
        blocker
            .await
            .expect("blocker task should join")
            .expect("blocker invocation should succeed");
        tracker.wait_for_started(1).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            tracker.started.load(Ordering::SeqCst),
            1,
            "re-added tool should reuse the limiter owned by the queued call"
        );

        queued_release.release();
        queued_before_reload
            .await
            .expect("queued invocation task should join")
            .expect("queued invocation should succeed");

        tracker.wait_for_started(2).await;
        after_readd_release.release();
        after_readd
            .await
            .expect("post-readd invocation task should join")
            .expect("post-readd invocation should succeed");
        assert_eq!(tracker.max_running.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn policy_reload_added_tool_uses_reloaded_max_concurrent() {
        let file = TempPolicyFile::new(&tool_policy_document_with_echo_max_concurrent(2));
        let initial_policy =
            Policy::from_file(file.path()).expect("initial tool policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            initial_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let mut runtime_config = ToolRuntimeConfig::from_policy(&initial_policy)
            .expect("initial tool policy should configure runtime");
        runtime_config.max_queue = 4;
        runtime_config.max_concurrent_global = 4;
        runtime_config.queue_timeout = Duration::from_secs(1);
        let runtime =
            ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state.clone()));

        file.write(&tool_policy_document_with_echo_and_search_max_concurrent(
            2, 1,
        ));
        crate::middleware::rbac::reload_policy_from_file(&rbac_state, file.path())
            .await
            .expect("valid tool policy reload should succeed");

        let tracker = Arc::new(ConcurrencyTracker::default());
        let release = ReleaseGate::new();
        let handles = vec![
            spawn_tracked_invocation(
                runtime.clone(),
                "search",
                Arc::clone(&tracker),
                release.clone(),
            ),
            spawn_tracked_invocation(
                runtime.clone(),
                "search",
                Arc::clone(&tracker),
                release.clone(),
            ),
        ];

        tracker.wait_for_started(1).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            tracker.started.load(Ordering::SeqCst),
            1,
            "the reloaded tool should enforce its per-tool limit instead of falling back to the global limit"
        );
        release.release();

        for handle in handles {
            handle
                .await
                .expect("invocation task should join")
                .expect("invocation should succeed");
        }
        assert!(tracker.max_running.load(Ordering::SeqCst) <= 1);
    }

    #[tokio::test]
    async fn policy_reload_updates_allowed_roles_and_tool_name_rules_from_same_snapshot() {
        let file = TempPolicyFile::new(&tool_policy_document_with_allowed_roles_and_deny_rule(
            &["operator"],
            "deny-operator-before",
            "operator",
        ));
        let initial_policy =
            Policy::from_file(file.path()).expect("initial tool policy should parse");
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            initial_policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let runtime_config = ToolRuntimeConfig::from_policy(&initial_policy)
            .expect("initial tool policy should configure runtime");
        let runtime =
            ToolRuntime::new_with_rbac_state(runtime_config, audit, Some(rbac_state.clone()));

        file.write(&tool_policy_document_with_allowed_roles_and_deny_rule(
            &["admin"],
            "deny-admin-after",
            "admin",
        ));
        crate::middleware::rbac::reload_policy_from_file(&rbac_state, file.path())
            .await
            .expect("valid tool policy reload should succeed");

        let denied = runtime
            .execute_with_context(
                "echo",
                context_with_roles(&["admin"]),
                CancellationToken::new(),
                || async { "should not run after reload" },
            )
            .await
            .expect_err("same runtime should use reloaded role gate and rule matcher");

        assert!(matches!(
            denied,
            ToolRuntimeError::Rejected { ref reason, .. } if reason == "matched_rule"
        ));
        let events = audit_events(&capture, 2).await;
        assert!(
            events.iter().any(|event| {
                event.event_type == "authz.denied"
                    && event.payload["matched_rule_id"] == json!("deny-admin-after")
            }),
            "tool authorization should use the reloaded rule after passing reloaded allowed_roles: {events:#?}"
        );
        assert!(
            events.iter().all(|event| {
                event.event_type != "tool.invoke_rejected"
                    || event.payload["reason"] != json!("role_not_allowed")
            }),
            "admin should pass the reloaded allowed_roles gate before the reloaded rule denies: {events:#?}"
        );
    }

    #[tokio::test]
    async fn allowed_roles_still_blocks_tool_call_even_when_tool_rule_allows() {
        let (runtime, capture) = policy_runtime_with_tools_and_rules(
            [("tool", role_restricted_tool(100, 1, &["operator"]))],
            vec![tool_rule(
                Some("allow-viewer-tool"),
                "tool",
                &["viewer"],
                RuleAction::Allow,
            )],
        );

        let denied = runtime
            .execute_with_context(
                "tool",
                context_with_roles(&["viewer"]),
                CancellationToken::new(),
                || async { "should not run" },
            )
            .await
            .expect_err("allowed_roles should remain an independent restriction");

        assert!(matches!(denied, ToolRuntimeError::RoleDenied { .. }));
        assert_rejected_events(&capture, "tool", "role_not_allowed", 1).await;
        assert!(
            capture
                .events()
                .iter()
                .all(|event| event.event_type != "authz.allowed"),
            "allowed_roles denial should not be overridden by a matching Allow rule"
        );
    }

    #[tokio::test]
    async fn unauthenticated_call_to_role_restricted_tool_is_rejected() {
        let (runtime, capture) = runtime_with_tools(
            [("tool", role_restricted_tool(100, 1, &["operator"]))],
            2,
            1,
            100,
        );

        let error = runtime
            .execute_with_context("tool", context(), CancellationToken::new(), || async {
                "should not run"
            })
            .await
            .expect_err("actor-less invocation should not satisfy role policy");

        assert!(matches!(error, ToolRuntimeError::RoleDenied { .. }));
        assert_rejected_events(&capture, "tool", "role_not_allowed", 1).await;
    }

    #[tokio::test]
    async fn default_policy_controls_unlisted_tools() {
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let deny_runtime = ToolRuntime::new(
            ToolRuntimeConfig {
                default_policy: DefaultToolPolicy::Deny,
                tools: HashMap::new(),
                ..runtime_base_config()
            },
            audit,
        );

        let denied = deny_runtime
            .execute_with_context("unlisted", context(), CancellationToken::new(), || async {
                "should not run"
            })
            .await
            .expect_err("default deny should reject unlisted tools");

        assert!(matches!(denied, ToolRuntimeError::UnknownTool { .. }));
        assert_rejected_events(&capture, "unlisted", "unknown_tool", 1).await;

        let allow_runtime = ToolRuntime::new(
            ToolRuntimeConfig {
                default_policy: DefaultToolPolicy::Allow,
                tools: HashMap::new(),
                ..runtime_base_config()
            },
            AuditLog::new(Arc::new(CaptureSink::new()) as Arc<dyn AuditSink>),
        );
        let allowed = allow_runtime
            .execute_with_context("unlisted", context(), CancellationToken::new(), || async {
                "allowed"
            })
            .await
            .expect("default allow should admit unlisted tools");

        assert_eq!(allowed, "allowed");
    }

    #[tokio::test]
    async fn exhausted_queue_rejects_immediately_and_audits_once() {
        let (runtime, capture) = runtime_with_tools([("tool", enabled_tool(500, 1))], 1, 1, 500);
        let release = Arc::new(Notify::new());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let running_release = Arc::clone(&release);
        let running = tokio::spawn({
            let runtime = runtime.clone();
            async move {
                runtime
                    .execute_with_context("tool", context(), CancellationToken::new(), || async {
                        let _ = started_tx.send(());
                        running_release.notified().await;
                        "first"
                    })
                    .await
            }
        });
        started_rx
            .await
            .expect("first invocation should start before queue exhaustion check");

        let started = Instant::now();
        let error = runtime
            .execute_with_context("tool", context(), CancellationToken::new(), || async {
                "second"
            })
            .await
            .expect_err("queue should reject immediately");

        assert!(
            started.elapsed() < Duration::from_millis(50),
            "queue-full rejection should not wait: {:?}",
            started.elapsed()
        );
        assert!(matches!(
            error,
            ToolRuntimeError::Rejected { ref reason, .. } if reason == "queue_full"
        ));
        assert_rejected_events(&capture, "tool", "queue_full", 1).await;

        release.notify_waiters();
        let result = running.await.expect("task should join");
        assert_eq!(result.expect("first invocation should finish"), "first");
    }

    #[tokio::test]
    async fn queue_timeout_is_distinct_from_execution_timeout() {
        let (runtime, capture) = runtime_with_tools([("tool", enabled_tool(500, 1))], 2, 1, 25);
        let release = Arc::new(Notify::new());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let running_release = Arc::clone(&release);
        let running = tokio::spawn({
            let runtime = runtime.clone();
            async move {
                runtime
                    .execute_with_context("tool", context(), CancellationToken::new(), || async {
                        let _ = started_tx.send(());
                        running_release.notified().await;
                        "first"
                    })
                    .await
            }
        });
        started_rx
            .await
            .expect("first invocation should occupy global concurrency");

        let error = runtime
            .execute_with_context("tool", context(), CancellationToken::new(), || async {
                "second"
            })
            .await
            .expect_err("second invocation should time out waiting for permits");

        assert!(matches!(error, ToolRuntimeError::QueueTimeout { .. }));
        assert_rejected_events(&capture, "tool", "queue_timeout", 1).await;

        release.notify_waiters();
        let _ = running.await.expect("task should join");
    }

    #[tokio::test]
    async fn a_saturated_tool_does_not_reserve_global_capacity_while_waiting() {
        let (runtime, _) = runtime_with_tools(
            [
                ("alpha", enabled_tool(5_000, 1)),
                ("beta", enabled_tool(5_000, 1)),
            ],
            8,
            2,
            1_000,
        );
        let tracker = Arc::new(ConcurrencyTracker::default());
        let release = ReleaseGate::new();
        let first = spawn_tracked_invocation(
            runtime.clone(),
            "alpha",
            Arc::clone(&tracker),
            release.clone(),
        );
        tracker.wait_for_started(1).await;
        let queued = spawn_tracked_invocation(
            runtime.clone(),
            "alpha",
            Arc::clone(&tracker),
            release.clone(),
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        tokio::time::timeout(
            Duration::from_millis(300),
            runtime.execute_with_context("beta", context(), CancellationToken::new(), || async {}),
        )
        .await
        .expect("beta must start while alpha remains saturated")
        .expect("beta succeeds");
        queued.abort();
        let _ = queued.await;
        release.release();
        first.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn application_errors_preserve_the_result_and_emit_failure() {
        let (runtime, capture) = runtime_with_tools([("tool", enabled_tool(500, 1))], 2, 1, 100);
        let value = runtime
            .execute_result_with_context_and_outcome(
                "tool",
                context(),
                CancellationToken::new(),
                |_| async { Ok::<_, String>(true) },
                |_| ToolWorkErrorDisposition::Failure {
                    reason: None,
                    details: None,
                    audit_problems: Vec::new(),
                },
                |is_error| is_error.then_some("mcp_tool_error"),
                None::<fn(&[String]) -> Result<Fact<Value>, String>>,
            )
            .await
            .unwrap();
        assert!(value, "the MCP result remains available to the caller");
        wait_until(Duration::from_secs(2), || {
            capture
                .events()
                .iter()
                .any(|event| event.event_type == audit::event::TOOL_INVOKE_FAILURE)
        })
        .await;
        let events = capture.events();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.event_type == audit::event::TOOL_INVOKE_SUCCESS)
                .count(),
            0
        );
        assert_eq!(
            events
                .iter()
                .find(|event| event.event_type == audit::event::TOOL_INVOKE_FAILURE)
                .unwrap()
                .payload["reason"],
            "mcp_tool_error"
        );
    }

    #[tokio::test]
    async fn queue_timeout_after_partial_acquire_releases_global_permit() {
        let (runtime, _capture) = runtime_with_tools(
            [
                ("alpha", enabled_tool(500, 1)),
                ("beta", enabled_tool(500, 2)),
            ],
            4,
            2,
            25,
        );
        let release_alpha = Arc::new(Notify::new());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let running_release = Arc::clone(&release_alpha);
        let running = tokio::spawn({
            let runtime = runtime.clone();
            async move {
                runtime
                    .execute_with_context("alpha", context(), CancellationToken::new(), || async {
                        let _ = started_tx.send(());
                        running_release.notified().await;
                    })
                    .await
            }
        });
        started_rx
            .await
            .expect("alpha should occupy its per-tool permit");

        let error = runtime
            .execute_with_context("alpha", context(), CancellationToken::new(), || async {})
            .await
            .expect_err("second alpha should time out waiting for the per-tool permit");
        assert!(matches!(error, ToolRuntimeError::QueueTimeout { .. }));

        release_alpha.notify_waiters();
        running
            .await
            .expect("alpha task should join")
            .expect("alpha should finish");

        let tracker = Arc::new(ConcurrencyTracker::default());
        let release_beta = ReleaseGate::new();
        let first = spawn_tracked_invocation(
            runtime.clone(),
            "beta",
            Arc::clone(&tracker),
            release_beta.clone(),
        );
        let second =
            spawn_tracked_invocation(runtime, "beta", Arc::clone(&tracker), release_beta.clone());

        tracker.wait_for_started(2).await;
        release_beta.release();

        first
            .await
            .expect("first beta task should join")
            .expect("first beta should succeed");
        second
            .await
            .expect("second beta task should join")
            .expect("second beta should succeed");
    }

    #[tokio::test]
    async fn execution_timeout_aborts_work_and_releases_permits_for_next_call() {
        let (runtime, _capture) = runtime_with_tools([("tool", enabled_tool(20, 1))], 1, 1, 100);

        let error = runtime
            .execute_with_context("tool", context(), CancellationToken::new(), || async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                "late"
            })
            .await
            .expect_err("long-running work should time out");

        assert!(matches!(error, ToolRuntimeError::Timeout { .. }));

        let retry = runtime
            .execute_with_context("tool", context(), CancellationToken::new(), || async {
                "retry"
            })
            .await
            .expect("timeout should release queue/global/per-tool permits");
        assert_eq!(retry, "retry");
    }

    #[tokio::test]
    async fn cancelled_waiter_releases_queue_slot_for_retry() {
        let (runtime, _capture) = runtime_with_tools(
            [
                ("alpha", enabled_tool(500, 1)),
                ("beta", enabled_tool(500, 1)),
            ],
            2,
            1,
            500,
        );
        let release = Arc::new(Notify::new());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let running_release = Arc::clone(&release);
        let running = tokio::spawn({
            let runtime = runtime.clone();
            async move {
                runtime
                    .execute_with_context("alpha", context(), CancellationToken::new(), || async {
                        let _ = started_tx.send(());
                        running_release.notified().await;
                        "alpha"
                    })
                    .await
            }
        });
        started_rx
            .await
            .expect("alpha should occupy the global permit");

        let cancel = CancellationToken::new();
        let waiting = tokio::spawn({
            let runtime = runtime.clone();
            let cancel = cancel.clone();
            async move {
                runtime
                    .execute_with_context("beta", context(), cancel, || async { "cancelled" })
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel.cancel();
        let error = waiting
            .await
            .expect("waiting task should join")
            .expect_err("cancelled waiter should return cancelled");
        assert!(matches!(error, ToolRuntimeError::Cancelled { .. }));

        let retry = tokio::spawn({
            let runtime = runtime.clone();
            async move {
                runtime
                    .execute_with_context("beta", context(), CancellationToken::new(), || async {
                        "retry"
                    })
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_waiters();

        assert_eq!(
            running
                .await
                .expect("alpha task should join")
                .expect("alpha should finish"),
            "alpha"
        );
        assert_eq!(
            retry
                .await
                .expect("retry task should join")
                .expect("retry should proceed after cancellation"),
            "retry"
        );
    }

    #[tokio::test]
    async fn cancellation_during_execution_releases_permits_for_next_call() {
        let (runtime, _capture) = runtime_with_tools([("tool", enabled_tool(500, 1))], 1, 1, 100);
        let cancel = CancellationToken::new();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let running = tokio::spawn({
            let runtime = runtime.clone();
            let cancel = cancel.clone();
            async move {
                runtime
                    .execute_with_context("tool", context(), cancel, || async {
                        let _ = started_tx.send(());
                        std::future::pending::<()>().await;
                        "never"
                    })
                    .await
            }
        });
        started_rx
            .await
            .expect("tool work should start before cancellation");
        cancel.cancel();

        let error = running
            .await
            .expect("running task should join")
            .expect_err("cancelled execution should return cancelled");
        assert!(matches!(error, ToolRuntimeError::Cancelled { .. }));

        let retry = runtime
            .execute_with_context("tool", context(), CancellationToken::new(), || async {
                "retry"
            })
            .await
            .expect("cancelled execution should release permits");
        assert_eq!(retry, "retry");
    }

    #[tokio::test]
    async fn global_concurrency_is_enforced_across_tools() {
        let (runtime, _capture) = runtime_with_tools(
            [
                ("alpha", enabled_tool(500, 4)),
                ("beta", enabled_tool(500, 4)),
            ],
            8,
            2,
            500,
        );
        let tracker = Arc::new(ConcurrencyTracker::default());
        let release = ReleaseGate::new();
        let mut handles = Vec::new();

        for tool_name in ["alpha", "beta", "alpha", "beta"] {
            handles.push(spawn_tracked_invocation(
                runtime.clone(),
                tool_name,
                Arc::clone(&tracker),
                release.clone(),
            ));
        }

        tracker.wait_for_started(2).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            tracker.started.load(Ordering::SeqCst),
            2,
            "only two invocations should start before the global gate opens"
        );
        release.release();

        for handle in handles {
            handle
                .await
                .expect("invocation task should join")
                .expect("invocation should succeed");
        }
        assert_eq!(tracker.started.load(Ordering::SeqCst), 4);
        assert!(
            tracker.max_running.load(Ordering::SeqCst) <= 2,
            "global concurrency exceeded: {}",
            tracker.max_running.load(Ordering::SeqCst)
        );
    }

    // ------------------------------------------------------------------
    // Execution leases (issue #241, PR 10)
    // ------------------------------------------------------------------

    /// Two runtimes (two replicas) sharing one lease authority: the global
    /// limit each was configured with bounds the pair together, not each.
    #[tokio::test]
    async fn leases_bound_the_global_limit_across_runtimes() {
        use crate::tools::lease::memory::MemoryLeaseStore;
        let store = MemoryLeaseStore::new(Duration::from_secs(5));
        let leases: Arc<dyn ExecutionLeaseStore> = Arc::new(store.clone());
        let (replica_a, _capture_a) = runtime_with_leases(
            [("alpha", enabled_tool(2_000, 4))],
            8,
            2,
            2_000,
            leases.clone(),
        );
        let (replica_b, _capture_b) =
            runtime_with_leases([("alpha", enabled_tool(2_000, 4))], 8, 2, 2_000, leases);
        let tracker = Arc::new(ConcurrencyTracker::default());
        let release = ReleaseGate::new();
        let mut handles = Vec::new();
        for runtime in [&replica_a, &replica_b, &replica_a, &replica_b] {
            handles.push(spawn_tracked_invocation(
                runtime.clone(),
                "alpha",
                Arc::clone(&tracker),
                release.clone(),
            ));
        }
        tracker.wait_for_started(2).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            tracker.started.load(Ordering::SeqCst),
            2,
            "each replica allows two locally, but the cluster bound is two in total"
        );
        assert_eq!(store.held(lease::GLOBAL_SCOPE), 2);
        release.release();
        for handle in handles {
            handle
                .await
                .expect("invocation task should join")
                .expect("invocation should succeed");
        }
        assert_eq!(tracker.started.load(Ordering::SeqCst), 4);
        assert!(tracker.max_running.load(Ordering::SeqCst) <= 2);
        wait_for_held(&store, lease::GLOBAL_SCOPE, 0).await;
    }

    /// A per-tool limit is leased in the tool's own scope, so two tools
    /// with a limit of one each run concurrently while a second invocation
    /// of either waits.
    #[tokio::test]
    async fn per_tool_leases_are_scoped_by_tool() {
        use crate::tools::lease::memory::MemoryLeaseStore;
        let store = MemoryLeaseStore::new(Duration::from_secs(5));
        let leases: Arc<dyn ExecutionLeaseStore> = Arc::new(store.clone());
        let (runtime, _capture) = runtime_with_leases(
            [
                ("alpha", enabled_tool(2_000, 1)),
                ("beta", enabled_tool(2_000, 1)),
            ],
            8,
            4,
            2_000,
            leases,
        );
        let tracker = Arc::new(ConcurrencyTracker::default());
        let release = ReleaseGate::new();
        let mut handles = Vec::new();
        for tool_name in ["alpha", "alpha", "beta"] {
            handles.push(spawn_tracked_invocation(
                runtime.clone(),
                tool_name,
                Arc::clone(&tracker),
                release.clone(),
            ));
        }
        tracker.wait_for_started(2).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(tracker.started.load(Ordering::SeqCst), 2);
        assert_eq!(store.held(&lease::tool_scope("alpha")), 1);
        assert_eq!(store.held(&lease::tool_scope("beta")), 1);
        assert_eq!(store.held(lease::GLOBAL_SCOPE), 2);
        release.release();
        for handle in handles {
            handle
                .await
                .expect("invocation task should join")
                .expect("invocation should succeed");
        }
        wait_for_held(&store, &lease::tool_scope("alpha"), 0).await;
        wait_for_held(&store, lease::GLOBAL_SCOPE, 0).await;
    }

    /// A lease that cannot be renewed cancels the running work: the
    /// invocation ends as LeaseLost well before the slot's TTL, so a
    /// successor can never run alongside it.
    #[tokio::test]
    async fn a_lost_lease_cancels_the_running_invocation() {
        use crate::tools::lease::memory::MemoryLeaseStore;
        let store = MemoryLeaseStore::new(Duration::from_millis(300));
        let leases: Arc<dyn ExecutionLeaseStore> = Arc::new(store.clone());
        let (runtime, capture) =
            runtime_with_leases([("alpha", enabled_tool(5_000, 1))], 8, 4, 1_000, leases);
        let tracker = Arc::new(ConcurrencyTracker::default());
        let release = ReleaseGate::new();
        let handle = spawn_tracked_invocation(
            runtime.clone(),
            "alpha",
            Arc::clone(&tracker),
            release.clone(),
        );
        tracker.wait_for_started(1).await;
        // The authority's clock jumps past the TTL: the next renewal finds
        // the lease gone.
        store.advance(Duration::from_secs(2));
        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("the invocation ends once its lease is lost")
            .expect("invocation task should join");
        assert!(
            matches!(result, Err(ToolRuntimeError::LeaseLost { ref tool_name }) if tool_name == "alpha"),
            "expected LeaseLost, got {result:?}"
        );
        assert_eq!(
            tracker.running.load(Ordering::SeqCst),
            0,
            "the work future was dropped with the invocation"
        );
        let failure_events = || {
            capture
                .events()
                .into_iter()
                .filter(|event| event.event_type == audit::event::TOOL_INVOKE_FAILURE)
                .count()
        };
        wait_until(Duration::from_secs(2), || failure_events() == 1).await;
        assert_eq!(failure_events(), 1, "one failure event for the lost lease");
        release.release();
    }

    /// An authority that cannot be consulted refuses admission before any
    /// work starts, as AuthorityUnavailable (a 503 at the API), never as a
    /// silent local-only admission.
    #[tokio::test]
    async fn an_unavailable_authority_refuses_admission_before_work_starts() {
        use crate::tools::lease::memory::MemoryLeaseStore;
        let store = MemoryLeaseStore::new(Duration::from_secs(5));
        store.set_unavailable(true);
        let leases: Arc<dyn ExecutionLeaseStore> = Arc::new(store.clone());
        let (runtime, _capture) =
            runtime_with_leases([("alpha", enabled_tool(1_000, 1))], 8, 4, 1_000, leases);
        let started = Arc::new(AtomicBool::new(false));
        let started_flag = Arc::clone(&started);
        let result = runtime
            .execute_with_context(
                "alpha",
                context(),
                CancellationToken::new(),
                || async move {
                    started_flag.store(true, Ordering::SeqCst);
                },
            )
            .await;
        assert!(
            matches!(result, Err(ToolRuntimeError::AuthorityUnavailable { ref tool_name }) if tool_name == "alpha"),
            "expected AuthorityUnavailable, got {result:?}"
        );
        assert!(
            !started.load(Ordering::SeqCst),
            "no work may start without a lease"
        );
        assert_eq!(store.held(lease::GLOBAL_SCOPE), 0);
    }

    /// Waiting for a slot is bounded by the queue timeout, and the slot
    /// frees the moment the holder finishes.
    #[tokio::test]
    async fn a_full_scope_waits_only_for_the_queue_timeout() {
        use crate::tools::lease::memory::MemoryLeaseStore;
        let store = MemoryLeaseStore::new(Duration::from_secs(5));
        let leases: Arc<dyn ExecutionLeaseStore> = Arc::new(store.clone());
        let (runtime, _capture) =
            runtime_with_leases([("alpha", enabled_tool(5_000, 4))], 8, 1, 200, leases);
        let tracker = Arc::new(ConcurrencyTracker::default());
        let release = ReleaseGate::new();
        let holder = spawn_tracked_invocation(
            runtime.clone(),
            "alpha",
            Arc::clone(&tracker),
            release.clone(),
        );
        tracker.wait_for_started(1).await;
        let started_wait = std::time::Instant::now();
        let waiter = runtime
            .execute_with_context("alpha", context(), CancellationToken::new(), || async {})
            .await;
        assert!(
            matches!(waiter, Err(ToolRuntimeError::QueueTimeout { .. })),
            "expected QueueTimeout, got {waiter:?}"
        );
        assert!(started_wait.elapsed() >= Duration::from_millis(180));
        release.release();
        holder
            .await
            .expect("holder task should join")
            .expect("holder should succeed");
        wait_for_held(&store, lease::GLOBAL_SCOPE, 0).await;
        runtime
            .execute_with_context("alpha", context(), CancellationToken::new(), || async {})
            .await
            .expect("a freed slot admits the next invocation");
    }

    /// The in-memory authority keeps the fencing contract the PostgreSQL
    /// one is tested against: a successor's fence supersedes a lapsed
    /// holder, and the lapsed holder can neither renew nor release it.
    #[tokio::test]
    async fn a_lapsed_holder_cannot_renew_or_release_a_successors_slot() {
        use crate::tools::lease::memory::MemoryLeaseStore;
        let store = MemoryLeaseStore::new(Duration::from_millis(100));
        let first = match store
            .try_acquire("global", 1, "req-1")
            .await
            .expect("acquire")
        {
            LeaseAttempt::Acquired(lease) => lease,
            LeaseAttempt::Full => panic!("an empty scope has a free slot"),
        };
        assert!(matches!(
            store
                .try_acquire("global", 1, "req-2")
                .await
                .expect("acquire"),
            LeaseAttempt::Full
        ));
        store.advance(Duration::from_millis(150));
        let successor = match store
            .try_acquire("global", 1, "req-3")
            .await
            .expect("acquire")
        {
            LeaseAttempt::Acquired(lease) => lease,
            LeaseAttempt::Full => panic!("an expired slot is reclaimable"),
        };
        assert_eq!(successor.slot, first.slot);
        assert!(successor.fence > first.fence, "fences strictly increase");
        assert!(!store.renew(&first).await.expect("renew"));
        assert!(!store.is_current(&first).await.expect("check"));
        assert!(store.is_current(&successor).await.expect("check"));
        store.release(&first).await.expect("release");
        assert!(
            store.is_current(&successor).await.expect("check"),
            "a stale holder's release must not free the successor's slot"
        );
        assert_eq!(store.held("global"), 1);
    }

    #[tokio::test]
    async fn per_tool_concurrency_is_independent_between_tools() {
        let (runtime, _capture) = runtime_with_tools(
            [
                ("alpha", enabled_tool(500, 1)),
                ("beta", enabled_tool(500, 1)),
            ],
            8,
            4,
            500,
        );
        let alpha = Arc::new(ConcurrencyTracker::default());
        let beta = Arc::new(ConcurrencyTracker::default());
        let release = ReleaseGate::new();
        let handles = vec![
            spawn_tracked_invocation(
                runtime.clone(),
                "alpha",
                Arc::clone(&alpha),
                release.clone(),
            ),
            spawn_tracked_invocation(
                runtime.clone(),
                "alpha",
                Arc::clone(&alpha),
                release.clone(),
            ),
            spawn_tracked_invocation(runtime.clone(), "beta", Arc::clone(&beta), release.clone()),
            spawn_tracked_invocation(runtime.clone(), "beta", Arc::clone(&beta), release.clone()),
        ];

        wait_until(Duration::from_secs(1), || {
            alpha.started.load(Ordering::SeqCst) + beta.started.load(Ordering::SeqCst) == 2
        })
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(alpha.started.load(Ordering::SeqCst), 1);
        assert_eq!(beta.started.load(Ordering::SeqCst), 1);

        release.release();
        for handle in handles {
            handle
                .await
                .expect("invocation task should join")
                .expect("invocation should succeed");
        }

        assert_eq!(alpha.started.load(Ordering::SeqCst), 2);
        assert_eq!(beta.started.load(Ordering::SeqCst), 2);
        assert!(alpha.max_running.load(Ordering::SeqCst) <= 1);
        assert!(beta.max_running.load(Ordering::SeqCst) <= 1);
    }

    #[tokio::test]
    async fn successful_call_emits_start_then_success_with_context_and_payload() {
        let (runtime, capture) = runtime_with_tools([("tool", enabled_tool(100, 1))], 2, 1, 100);

        let result = runtime
            .execute_with_context(
                "tool",
                ToolInvocationContext {
                    request_id: "request-tool-1".to_owned(),
                    source_ip: "203.0.113.24".to_owned(),
                    actor: Some(Actor {
                        user_id: "user-123".to_owned(),
                        issuer: None,
                        email: None,
                        roles: Some(vec!["operator".to_owned()]),
                        auth_mode: "bearer_token".to_owned(),
                    }),
                    source: ToolInvocationSource::AdminPlayground,
                    organization: None,
                    source_address: None,
                    caller: None,
                    admitted_deadline: None,
                    scopes: None,
                    verified_claims: Vec::new(),
                },
                CancellationToken::new(),
                || async { 42 },
            )
            .await
            .expect("tool invocation should succeed");

        assert_eq!(result, 42);
        let events = audit_events(&capture, 2).await;
        assert_eq!(events[0].event_type, "tool.invoke_start");
        assert_eq!(events[1].event_type, "tool.invoke_success");
        for event in &events {
            assert_eq!(event.request_id, "request-tool-1");
            assert_eq!(event.source_ip, "203.0.113.24");
            assert_eq!(
                event.actor.as_ref().map(|actor| actor.user_id.as_str()),
                Some("user-123")
            );
            assert_eq!(event.payload["tool_name"], json!("tool"));
            assert_eq!(
                event.payload["invocation_source"],
                json!("admin_playground")
            );
        }
        assert_eq!(events[0].payload["outcome"], json!("started"));
        assert_eq!(events[1].payload["outcome"], json!("success"));
    }

    #[test]
    fn runtime_config_from_policy_reads_tools_and_returns_none_when_absent() {
        let policy_without_tools =
            Policy::validate_json_value(json!({ "schema_version": "0.1.0" }))
                .expect("policy without tools should parse");
        assert!(
            ToolRuntimeConfig::from_policy(&policy_without_tools).is_none(),
            "missing tools section should not force runtime configuration"
        );

        let policy_with_tools = Policy::validate_json_value(json!({
            "schema_version": "0.1.0",
            "tools": {
                "lookup": {},
                "report": {
                    "enabled": false,
                    "allowed_roles": ["operator"],
                    "timeout_ms": 1500,
                    "max_concurrent": 3
                }
            }
        }))
        .expect("policy with tools should parse");

        let runtime_config = ToolRuntimeConfig::from_policy(&policy_with_tools)
            .expect("tools section should map into runtime config");

        assert_eq!(runtime_config.tools.len(), 2);
        assert_eq!(
            runtime_config.tools["lookup"],
            ToolRuntimeToolConfig {
                enabled: true,
                allowed_roles: Vec::new(),
                issuers: Vec::new(),
                auth_methods: Vec::new(),
                timeout: Duration::from_millis(30_000),
                max_concurrent: 8,
            }
        );
        assert_eq!(
            runtime_config.tools["report"],
            ToolRuntimeToolConfig {
                enabled: false,
                allowed_roles: vec!["operator".to_owned()],
                issuers: Vec::new(),
                auth_methods: Vec::new(),
                timeout: Duration::from_millis(1500),
                max_concurrent: 3,
            }
        );
    }

    fn runtime_with_tools<const N: usize>(
        tools: [(&str, ToolRuntimeToolConfig); N],
        max_queue: usize,
        max_concurrent_global: usize,
        queue_timeout_ms: u64,
    ) -> (ToolRuntime, CaptureSink) {
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let runtime = ToolRuntime::new(
            ToolRuntimeConfig {
                max_queue,
                queue_timeout: Duration::from_millis(queue_timeout_ms),
                max_concurrent_global,
                default_policy: DefaultToolPolicy::Deny,
                default_timeout: Duration::from_millis(100),
                tools: tools
                    .into_iter()
                    .map(|(name, config)| (name.to_owned(), config))
                    .collect::<HashMap<_, _>>(),
            },
            audit,
        );

        (runtime, capture)
    }

    /// A runtime whose tool entries and rules are a policy, decided through
    /// the `RbacState` built from it, which is the only way a policy's rules
    /// judge tool calls.
    fn policy_runtime_with_tools_and_rules<const N: usize>(
        tools: [(&str, ToolRuntimeToolConfig); N],
        rules: Vec<Rule>,
    ) -> (ToolRuntime, CaptureSink) {
        let policy = Policy {
            schema_version: "0.1.0".to_owned(),
            id: None,
            default_action: crate::rbac::DefaultAction::default(),
            enforcement_mode: crate::rbac::EnforcementMode::default(),
            roles: HashMap::new(),
            routes: Vec::new(),
            rules,
            egress: crate::rbac::EgressPolicy::default(),
            rate_limits: Vec::new(),
            tools: tools
                .into_iter()
                .map(|(name, tool)| {
                    (
                        name.to_owned(),
                        policy::ToolPolicyEntry {
                            enabled: tool.enabled,
                            allowed_roles: tool.allowed_roles,
                            issuers: tool.issuers,
                            auth_methods: tool.auth_methods,
                            timeout_ms: u64::try_from(tool.timeout.as_millis())
                                .expect("a test timeout fits in milliseconds"),
                            max_concurrent: u32::try_from(tool.max_concurrent)
                                .expect("a test limit fits the policy field"),
                        },
                    )
                })
                .collect(),
            identity_mappings: None,
        };
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let rbac_state = crate::middleware::rbac::RbacState::new(
            policy.clone(),
            Vec::new(),
            false,
            audit.clone(),
        );
        let config = ToolRuntimeConfig::from_policy(&policy)
            .expect("the tool policy should configure the runtime");
        let runtime = ToolRuntime::new_with_rbac_state(config, audit, Some(rbac_state));

        (runtime, capture)
    }

    fn runtime_with_leases<const N: usize>(
        tools: [(&str, ToolRuntimeToolConfig); N],
        max_queue: usize,
        max_concurrent_global: usize,
        queue_timeout_ms: u64,
        leases: Arc<dyn ExecutionLeaseStore>,
    ) -> (ToolRuntime, CaptureSink) {
        let capture = CaptureSink::new();
        let audit = AuditLog::new(Arc::new(capture.clone()) as Arc<dyn AuditSink>);
        let runtime = ToolRuntime::new_with_rbac_state_and_leases(
            ToolRuntimeConfig {
                max_queue,
                queue_timeout: Duration::from_millis(queue_timeout_ms),
                max_concurrent_global,
                default_policy: DefaultToolPolicy::Deny,
                default_timeout: Duration::from_millis(100),
                tools: tools
                    .into_iter()
                    .map(|(name, config)| (name.to_owned(), config))
                    .collect::<HashMap<_, _>>(),
            },
            audit,
            None,
            Some(leases),
        );

        (runtime, capture)
    }

    /// Wait until `held` reports `expected` for `scope`, so a release that
    /// runs on a spawned task can be observed without a fixed sleep.
    async fn wait_for_held(
        store: &crate::tools::lease::memory::MemoryLeaseStore,
        scope: &str,
        expected: usize,
    ) {
        wait_until(Duration::from_secs(1), || store.held(scope) == expected).await;
        assert_eq!(store.held(scope), expected, "held leases in {scope}");
    }

    fn enabled_tool(timeout_ms: u64, max_concurrent: usize) -> ToolRuntimeToolConfig {
        ToolRuntimeToolConfig {
            enabled: true,
            allowed_roles: Vec::new(),
            issuers: Vec::new(),
            auth_methods: Vec::new(),
            timeout: Duration::from_millis(timeout_ms),
            max_concurrent,
        }
    }

    fn disabled_tool(timeout_ms: u64, max_concurrent: usize) -> ToolRuntimeToolConfig {
        ToolRuntimeToolConfig {
            enabled: false,
            allowed_roles: Vec::new(),
            issuers: Vec::new(),
            auth_methods: Vec::new(),
            timeout: Duration::from_millis(timeout_ms),
            max_concurrent,
        }
    }

    fn role_restricted_tool(
        timeout_ms: u64,
        max_concurrent: usize,
        allowed_roles: &[&str],
    ) -> ToolRuntimeToolConfig {
        ToolRuntimeToolConfig {
            enabled: true,
            allowed_roles: allowed_roles
                .iter()
                .map(|role| (*role).to_owned())
                .collect(),
            issuers: Vec::new(),
            auth_methods: Vec::new(),
            timeout: Duration::from_millis(timeout_ms),
            max_concurrent,
        }
    }

    fn runtime_base_config() -> ToolRuntimeConfig {
        ToolRuntimeConfig {
            max_queue: 2,
            queue_timeout: Duration::from_millis(100),
            max_concurrent_global: 1,
            default_policy: DefaultToolPolicy::Deny,
            default_timeout: Duration::from_millis(100),
            tools: HashMap::new(),
        }
    }

    fn tool_rule(id: Option<&str>, tool_name: &str, roles: &[&str], action: RuleAction) -> Rule {
        Rule {
            id: id.map(str::to_owned),
            metadata: None,
            enabled: true,
            methods: Vec::new(),
            path: String::new(),
            tool_name: Some(tool_name.to_owned()),
            dispatch: None,
            principal: PrincipalMatcher {
                roles: roles.iter().map(|role| (*role).to_owned()).collect(),
                issuers: Vec::new(),
                auth_methods: Vec::new(),
                principal_ids: Vec::new(),
            },
            action,
            conditions: None,
        }
    }

    fn tool_policy_document_without_rules() -> String {
        json!({
            "schema_version": "0.1.0",
            "tools": {
                "echo": {
                    "timeout_ms": 5000,
                    "max_concurrent": 2
                }
            }
        })
        .to_string()
    }

    fn tool_policy_document_with_echo_max_concurrent(max_concurrent: u32) -> String {
        json!({
            "schema_version": "0.1.0",
            "tools": {
                "echo": {
                    "timeout_ms": 5000,
                    "max_concurrent": max_concurrent
                }
            }
        })
        .to_string()
    }

    fn tool_policy_document_with_echo_and_search_max_concurrent(
        echo_max_concurrent: u32,
        search_max_concurrent: u32,
    ) -> String {
        json!({
            "schema_version": "0.1.0",
            "tools": {
                "echo": {
                    "timeout_ms": 5000,
                    "max_concurrent": echo_max_concurrent
                },
                "search": {
                    "timeout_ms": 5000,
                    "max_concurrent": search_max_concurrent
                }
            }
        })
        .to_string()
    }

    fn tool_policy_document_with_allowed_roles(allowed_roles: &[&str]) -> String {
        json!({
            "schema_version": "0.1.0",
            "tools": {
                "echo": {
                    "allowed_roles": allowed_roles,
                    "timeout_ms": 5000,
                    "max_concurrent": 2
                }
            }
        })
        .to_string()
    }

    fn tool_policy_document_with_echo_enabled(enabled: bool) -> String {
        json!({
            "schema_version": "0.1.0",
            "tools": {
                "echo": {
                    "enabled": enabled,
                    "timeout_ms": 5000,
                    "max_concurrent": 2
                }
            }
        })
        .to_string()
    }

    fn tool_policy_document_without_tools() -> String {
        json!({
            "schema_version": "0.1.0"
        })
        .to_string()
    }

    fn tool_policy_document_with_allowed_roles_and_deny_rule(
        allowed_roles: &[&str],
        rule_id: &str,
        rule_role: &str,
    ) -> String {
        json!({
            "schema_version": "0.1.0",
            "tools": {
                "echo": {
                    "allowed_roles": allowed_roles,
                    "timeout_ms": 5000,
                    "max_concurrent": 2
                }
            },
            "rules": [
                {
                    "id": rule_id,
                    "tool_name": "echo",
                    "principal": {
                        "roles": [rule_role]
                    },
                    "action": "deny"
                }
            ]
        })
        .to_string()
    }

    fn tool_policy_document_with_deny_rule() -> String {
        json!({
            "schema_version": "0.1.0",
            "tools": {
                "echo": {
                    "timeout_ms": 5000,
                    "max_concurrent": 2
                }
            },
            "rules": [
                {
                    "id": "deny-echo-after-reload",
                    "tool_name": "echo",
                    "principal": {
                        "roles": ["admin"]
                    },
                    "action": "deny"
                }
            ]
        })
        .to_string()
    }

    fn tool_policy_document_with_http_deny_rule() -> String {
        json!({
            "schema_version": "0.1.0",
            "tools": {
                "echo": {
                    "timeout_ms": 5000,
                    "max_concurrent": 2
                }
            },
            "rules": [
                {
                    "id": "deny-echo-http-after-reload",
                    "methods": ["POST"],
                    "path": "/v1/echo",
                    "action": "deny"
                }
            ]
        })
        .to_string()
    }

    fn tool_policy_with_contextless_allow_before_unbound_deny() -> Policy {
        Policy::validate_json_value(json!({
            "schema_version": "0.1.0",
            "tools": {
                "echo": {}
            },
            "rules": [
                {
                    "id": "allow-contextless",
                    "methods": ["POST"],
                    "path": "/v1/echo",
                    "dispatch": {
                        "kind": "contextless"
                    },
                    "action": "allow"
                },
                {
                    "id": "deny-global",
                    "methods": ["POST"],
                    "path": "/v1/echo",
                    "action": "deny"
                },
                {
                    "id": "allow-global-later",
                    "methods": ["POST"],
                    "path": "/v1/echo",
                    "action": "allow"
                }
            ]
        }))
        .expect("tool HTTP policy should parse")
    }

    fn context() -> ToolInvocationContext {
        ToolInvocationContext {
            request_id: "request-test".to_owned(),
            source_ip: "127.0.0.1".to_owned(),
            actor: None,
            source: ToolInvocationSource::Internal,
            organization: None,
            source_address: None,
            caller: None,
            admitted_deadline: None,
            scopes: None,
            verified_claims: Vec::new(),
        }
    }

    fn context_with_roles(roles: &[&str]) -> ToolInvocationContext {
        context_with_identity(roles, None, "bearer_token")
    }

    fn context_with_identity(
        roles: &[&str],
        issuer: Option<&str>,
        auth_mode: &str,
    ) -> ToolInvocationContext {
        ToolInvocationContext {
            request_id: "request-test".to_owned(),
            source_ip: "127.0.0.1".to_owned(),
            actor: Some(Actor {
                user_id: "user-123".to_owned(),
                issuer: issuer.map(str::to_owned),
                email: None,
                roles: Some(roles.iter().map(|role| (*role).to_owned()).collect()),
                auth_mode: auth_mode.to_owned(),
            }),
            source: ToolInvocationSource::Internal,
            organization: None,
            source_address: None,
            caller: None,
            admitted_deadline: None,
            scopes: None,
            verified_claims: Vec::new(),
        }
    }

    async fn assert_rejected_events(
        capture: &CaptureSink,
        tool_name: &str,
        reason: &str,
        count: usize,
    ) {
        wait_until(Duration::from_secs(1), || {
            capture
                .events()
                .iter()
                .filter(|event| event.event_type == "tool.invoke_rejected")
                .count()
                >= count
        })
        .await;
        let events = capture.events();
        let rejected: Vec<_> = events
            .iter()
            .filter(|event| event.event_type == "tool.invoke_rejected")
            .collect();
        assert_eq!(rejected.len(), count, "{events:#?}");
        for event in rejected {
            assert_eq!(event.payload["tool_name"], json!(tool_name));
            assert_eq!(event.payload["reason"], json!(reason));
            assert_eq!(event.payload["outcome"], json!("rejected"));
        }
    }

    async fn audit_events(capture: &CaptureSink, expected_count: usize) -> Vec<AuditEvent> {
        wait_until(Duration::from_secs(1), || capture.len() >= expected_count).await;
        capture.events()
    }

    async fn wait_until(timeout: Duration, condition: impl Fn() -> bool) {
        let started = Instant::now();

        while started.elapsed() < timeout {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert!(
            condition(),
            "condition did not become true within {timeout:?}"
        );
    }

    #[derive(Default)]
    struct ConcurrencyTracker {
        started: AtomicUsize,
        running: AtomicUsize,
        max_running: AtomicUsize,
    }

    impl ConcurrencyTracker {
        async fn wait_for_started(&self, expected: usize) {
            wait_until(Duration::from_secs(1), || {
                self.started.load(Ordering::SeqCst) >= expected
            })
            .await;
        }

        fn enter(&self) -> RunningGuard<'_> {
            self.started.fetch_add(1, Ordering::SeqCst);
            let current = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_running.fetch_max(current, Ordering::SeqCst);
            RunningGuard { tracker: self }
        }
    }

    struct RunningGuard<'a> {
        tracker: &'a ConcurrencyTracker,
    }

    impl Drop for RunningGuard<'_> {
        fn drop(&mut self) {
            self.tracker.running.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn spawn_tracked_invocation(
        runtime: ToolRuntime,
        tool_name: &'static str,
        tracker: Arc<ConcurrencyTracker>,
        release: ReleaseGate,
    ) -> tokio::task::JoinHandle<Result<(), ToolRuntimeError>> {
        tokio::spawn(async move {
            runtime
                .execute_with_context(tool_name, context(), CancellationToken::new(), || async {
                    let _guard = tracker.enter();
                    release.wait().await;
                })
                .await
        })
    }

    fn spawn_blocking_invocation(
        runtime: ToolRuntime,
        tool_name: &'static str,
        release: ReleaseGate,
    ) -> tokio::task::JoinHandle<Result<(), ToolRuntimeError>> {
        tokio::spawn(async move {
            runtime
                .execute_with_context(tool_name, context(), CancellationToken::new(), || async {
                    release.wait().await;
                })
                .await
        })
    }

    #[derive(Clone)]
    struct ReleaseGate {
        released: Arc<AtomicBool>,
        notify: Arc<Notify>,
    }

    impl ReleaseGate {
        fn new() -> Self {
            Self {
                released: Arc::new(AtomicBool::new(false)),
                notify: Arc::new(Notify::new()),
            }
        }

        fn release(&self) {
            self.released.store(true, Ordering::SeqCst);
            self.notify.notify_waiters();
        }

        async fn wait(&self) {
            while !self.released.load(Ordering::SeqCst) {
                self.notify.notified().await;
            }
        }
    }

    struct TempPolicyFile {
        path: PathBuf,
    }

    impl TempPolicyFile {
        fn new(contents: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "greengateway-tool-runtime-policy-test-{}.json",
                uuid::Uuid::new_v4()
            ));
            fs::write(&path, contents)
                .unwrap_or_else(|err| panic!("failed to write {}: {err}", path.display()));

            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn write(&self, contents: &str) {
            fs::write(&self.path, contents)
                .unwrap_or_else(|err| panic!("failed to write {}: {err}", self.path.display()));
        }
    }

    impl Drop for TempPolicyFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }
}
