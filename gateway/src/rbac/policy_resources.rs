//! Policy resource snapshots and cross-resource validation (issue #243,
//! checklist item 8).
//!
//! A policy document can be well formed and still be wrong for the gateway it
//! is published to. It can name a tool the gateway does not have, lean on a
//! role it never defines, or leave nobody able to change it again. Nothing in
//! the document shows any of that, so [`validate_resources`] asks the other
//! resources, and [`PolicyResourceSnapshot`] names exactly which versions of
//! them it asked.
//!
//! ## What a snapshot binds
//!
//! The snapshot records the identity of every resource the checks read, never
//! its content: the gateway build, the evaluator semantics and context
//! versions of each lane, the static configuration fingerprint the cluster
//! roster already compares (routing, authentication providers, exempt paths
//! and the environment's egress restrictions among it), the digest of the
//! effective static egress controls, a digest of the tool registry, the
//! Connection collection's ETag and, in cluster mode, the security revision of
//! the installed snapshot. Its own digest is the ADR-0004 `semantic` frame over
//! the RFC 8785 form of those components, so two validations that read the
//! same resources share one digest, and a validation that read anything else
//! does not. A resource that could not be read is named in `unavailable`, the
//! snapshot is not `complete`, and the checks that needed it did not run; the
//! result never guesses what it would have said. A policy write that names the
//! snapshot digest it was reviewed against is refused as stale when the
//! current snapshot differs, rather than re-judged silently.
//!
//! ## What is checked
//!
//! Errors block publication, and only publication: the policy can still be
//! simulated and tested.
//!
//! - `policy_write_unreachable`: the live policy lets some principal hold
//!   `admin:policy:write` and the candidate lets none, so after publication
//!   no principal could change the policy through the policy API. In
//!   claimed-role mode a principal can hold any role that grants it; in
//!   mapped-role mode only a role an identity mapping grants, for an issuer
//!   and authentication method the role admits. A service token carries no
//!   issuer, so no mapping grants it a role, and mapped-role mode strips
//!   every writer that was one. A live policy that already lets nobody write
//!   is managed some other way -- nobody can publish through the API at all
//!   -- and its successor is not refused for staying that way.
//! - `publisher_policy_write_lost`: the principal publishing can replace the
//!   live policy and could not replace the candidate. Both answers come from
//!   the shared evaluator: the admin permission check, then the HTTP lane for
//!   that principal's own `PUT` of the policy route, from the host it used,
//!   unless the RBAC stage exempts that route. Each is asked with the facts
//!   the serving lanes capture for the publisher, so in mapped-role mode it
//!   is judged by the internal roles its identity mappings grant, exactly as
//!   the admin API and the RBAC stage would judge it. The pointer names what
//!   refuses it -- the deciding rule or route, the default, or the roles.
//! - `egress_change_requires_restart`: the egress section differs from the
//!   live one, which the policy API has always refused with `409`.
//! - `claim_not_captured`: an enabled rule's `claim` condition reads a claim
//!   that no JWT provider for the condition's issuer lists in
//!   `verified_claims` ([`ClaimAllowlists`]), so no principal ever carries it
//!   and every request the condition decides would be refused as
//!   undetermined. The allowlists are static configuration, identified by
//!   the configuration fingerprint the snapshot already binds.
//! - `condition_pointer_ineligible`: a tool-name rule's `tool_argument`
//!   condition reads a pointer the named tool's registered input schema does
//!   not make eligible (`rbac::conditions::tool_argument_pointer_eligible`):
//!   one that does not resolve through declared `properties` to a scalar, or
//!   resolves to a secret-marked one. A tool lane captures no arguments for
//!   such a call, so the rule could only ever refuse it as undetermined.
//!   A rule for a tool the registry does not hold is not judged here; it is
//!   the `tool_not_registered` warning below, and a tool registered later
//!   with such a schema has its calls refused, never decided on the field.
//!
//! Warnings block nothing; each is a reference another resource contradicts:
//! a role that no `roles` entry defines, a route permission no role grants, a
//! tool rule the tool lane can never reach, a tool name the registry does not
//! hold, a Connection endpoint the egress controls refuse, two role or two
//! tool names that differ only in case, an issuer no authentication source of
//! this gateway puts on a principal (`issuer_not_configured`, against
//! [`PrincipalIssuers`]: each JWT and cookie-session provider, and the
//! client-certificate label when client certificates are enabled; reported
//! once per entry and issuer), and a role's `admin:` grant that neither an
//! admin API route (`ADMIN_PERMISSIONS`) nor a route of the policy checks
//! (`admin_permission_unknown`). Risks name an exposure the publisher
//! should know about -- a permissive default, global shadow enforcement, a
//! wildcard grant. They block nothing here and a publication records them;
//! publishing a draft that carries any needs them acknowledged
//! (`admin_policy_risks`).
//!
//! ## What is not checked
//!
//! Secret references are not judged: a policy holds none. A Connection's
//! secret references are checked when the Connection is enabled. Startup and
//! `POLICY_FILE` reloads are not checked either: editing the file is how an
//! operator recovers from a lockout.
//!
//! Every check is pure. It reads the views it is handed and the candidate, and
//! performs no DNS, HTTP, store or provider work: a Connection endpoint is
//! judged by the static egress lane without resolution facts.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
};

use http::Method;
use serde::Serialize;
use url::Url;

use crate::{
    app_state::ADMIN_PERMISSIONS,
    auth::{
        client_certificate::CLIENT_CERTIFICATE_PROVIDER,
        principal::{canonical_issuer, provider_issuer},
        JwtValidator, Principal,
    },
    canonical_json,
    config::{AuthProviderConfig, AuthProviderType},
    connections::control_plane::ConnectionControlPlane,
    discovery::suggestion_binding::{FreshnessStatus, COMPARED_COMPONENTS},
    policy_eval::{
        egress::{
            CompiledEgressPolicy, EgressDestination, EgressEvaluationContext, EgressOutcome,
            ResolutionFact, EGRESS_CONTEXT_VERSION, EGRESS_SEMANTICS_VERSION,
        },
        framed_digest,
        tools::{TOOL_CONTEXT_VERSION, TOOL_SEMANTICS_VERSION},
        CompiledPolicy, HostFact, HttpTarget, LogicalDecision, PolicyEffect,
        PolicyEvaluationContext, PrincipalFact, PrincipalIdentity, RuleReference, CONTEXT_VERSION,
        HTTP_SEMANTICS_VERSION,
    },
    rbac::{
        conditions::tool_argument_pointer_eligible,
        engine::grants_permission,
        identity_mappings::admitted_auth_methods,
        policy_document::{
            is_valid_element_id, pointer_token, DiagnosticSeverity, IssueCode, PolicyDiagnostic,
        },
        DefaultAction, EnforcementMode, Policy,
    },
    tools::definitions::{ToolDefinition, ToolRegistry},
};

/// The exact schema version of a [`PolicyResourceSnapshot`].
pub(crate) const RESOURCE_SNAPSHOT_SCHEMA_VERSION: &str = "1.0.0";
/// The media type a snapshot digest frames.
const RESOURCE_SNAPSHOT_MEDIA_TYPE: &str =
    "application/vnd.greengateway.policy-resource-snapshot+json";
/// Frame kind for the tool registry digest. Outside ADR-0004's reserved
/// `source`/`semantic` namespace: the registry serialization is this
/// gateway's own, with no published normalization contract.
const TOOL_REGISTRY_DIGEST_KIND: &str = "gg.policy-resource.tools.v1";

/// The live resources a policy is validated against, attached to the RBAC
/// state once at startup.
///
/// Every handle is the instance the gateway serves from, not a copy taken at
/// boot. The tool registry and the Connection control plane change while the
/// gateway runs, and a check made against a copy would answer for a gateway
/// that no longer exists.
#[derive(Clone)]
pub(crate) struct PolicyResourceSources {
    pub(crate) tools: ToolRegistry,
    pub(crate) connections: ConnectionControlPlane,
    /// The static egress lane the egress client decides every destination by.
    pub(crate) egress: Arc<CompiledEgressPolicy>,
    /// The static configuration fingerprint of the configuration this
    /// process started with, as `sha256:<hex>`.
    pub(crate) configuration_fingerprint: String,
    /// `/v1{ADMIN_PREFIX}/policy`, where a `PUT` replaces the whole policy.
    pub(crate) policy_route: String,
    /// The claims each issuer's JWT validation captures, from this process's
    /// static configuration.
    pub(crate) verified_claims: ClaimAllowlists,
    /// The issuers this process's authentication sources stamp on
    /// principals, from its static configuration.
    pub(crate) principal_issuers: PrincipalIssuers,
}

impl PolicyResourceSources {
    /// What the resources say now, read once.
    ///
    /// `policy_route_exempt` and `security_revision` are the RBAC state's to
    /// answer, so the caller supplies them.
    pub(crate) fn read(
        &self,
        policy_route_exempt: bool,
        security_revision: Option<i64>,
    ) -> PolicyResourceView {
        PolicyResourceView {
            configuration: Some(self.configuration_fingerprint.clone()),
            egress: Some(Arc::clone(&self.egress)),
            tools: tool_inventory(&self.tools),
            connections: Some(connection_inventory(&self.connections)),
            admin: Some(AdminSurface {
                policy_route: self.policy_route.clone(),
                policy_route_exempt,
            }),
            security_revision,
            verified_claims: self.verified_claims.clone(),
            principal_issuers: Some(self.principal_issuers.clone()),
        }
    }
}

/// What the resources said when they were read, for one validation. `None`
/// is a resource that could not be read, which is never the same as an empty
/// one.
#[derive(Clone, Debug, Default)]
pub(crate) struct PolicyResourceView {
    pub(crate) configuration: Option<String>,
    pub(crate) egress: Option<Arc<CompiledEgressPolicy>>,
    pub(crate) tools: Option<ToolInventory>,
    pub(crate) connections: Option<ConnectionInventory>,
    pub(crate) admin: Option<AdminSurface>,
    /// Cluster mode only; standalone snapshots are not revisioned.
    pub(crate) security_revision: Option<i64>,
    /// The claims each issuer's JWT validation captures. Static
    /// configuration, never unavailable: a view without sources has none,
    /// so every `claim` condition is reported as never captured.
    pub(crate) verified_claims: ClaimAllowlists,
    /// The issuers principals of this gateway can carry. Static
    /// configuration; `None` only for a view without sources, where issuers
    /// are not judged.
    pub(crate) principal_issuers: Option<PrincipalIssuers>,
}

/// The claims each issuer's JWT validation captures as verified facts: its
/// provider's `verified_claims` allowlist, keyed by the canonical issuer its
/// principals carry. An issuer with no JWT provider, or whose provider lists
/// none, captures no claim.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClaimAllowlists(BTreeMap<String, BTreeSet<String>>);

impl ClaimAllowlists {
    /// The allowlists of the JWT providers in `providers`, each keyed by the
    /// issuer its validator stamps on principals
    /// ([`JwtValidator::provider_principal_issuer`]). Configuration keeps
    /// effective issuers unique; were two providers to share one, a claim
    /// would count as captured only when both capture it, since a principal
    /// of either could reach a condition bound to that issuer.
    pub(crate) fn from_providers(providers: &[AuthProviderConfig]) -> Self {
        let mut allowlists: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for provider in providers
            .iter()
            .filter(|provider| provider.provider_type == AuthProviderType::Jwt)
        {
            let Some(issuer) = jwt_principal_issuer(provider) else {
                continue;
            };
            let names: BTreeSet<String> = provider.verified_claims.iter().cloned().collect();
            allowlists
                .entry(issuer)
                .and_modify(|captured| captured.retain(|name| names.contains(name)))
                .or_insert(names);
        }
        Self(allowlists)
    }

    /// Whether principals of `issuer`, already canonical, carry `claim`.
    fn captures(&self, issuer: &str, claim: &str) -> bool {
        self.0
            .get(issuer)
            .is_some_and(|names| names.contains(claim))
    }
}

/// The canonical issuer a JWT provider's validator stamps on its principals
/// ([`JwtValidator::provider_principal_issuer`]), or `None` when its
/// configured issuer does not normalize.
fn jwt_principal_issuer(provider: &AuthProviderConfig) -> Option<String> {
    let issuer = match provider.issuer.as_deref() {
        Some(issuer) => JwtValidator::issuer_boundary(issuer).ok(),
        None => Some(provider_issuer(&provider.name)),
    };
    issuer.as_deref().and_then(canonical_issuer)
}

/// The canonical issuers this gateway's authentication sources put on
/// principals: each JWT provider's, each cookie-session provider's
/// `provider:<name>` label, and the client-certificate label when client
/// certificate authentication is enabled. Service tokens carry no issuer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PrincipalIssuers(BTreeSet<String>);

impl PrincipalIssuers {
    pub(crate) fn from_config(
        providers: &[AuthProviderConfig],
        client_certificate_auth: bool,
    ) -> Self {
        let mut issuers = BTreeSet::new();
        for provider in providers {
            let issuer = match provider.provider_type {
                AuthProviderType::Jwt => jwt_principal_issuer(provider),
                AuthProviderType::CookieSession => {
                    canonical_issuer(&provider_issuer(&provider.name))
                }
            };
            issuers.extend(issuer);
        }
        if client_certificate_auth {
            issuers.extend(canonical_issuer(&provider_issuer(
                CLIENT_CERTIFICATE_PROVIDER,
            )));
        }
        Self(issuers)
    }

    /// Exactly `issuers`, each canonicalized: what a test's static
    /// validators stamp.
    #[cfg(test)]
    pub(crate) fn from_issuers<'a>(issuers: impl IntoIterator<Item = &'a str>) -> Self {
        Self(issuers.into_iter().filter_map(canonical_issuer).collect())
    }

    /// Whether some principal can carry `issuer`, already canonical.
    fn contains(&self, issuer: &str) -> bool {
        self.0.contains(issuer)
    }
}

/// The registered tools: their names, their definitions, and a digest over
/// those definitions.
#[derive(Clone, Debug)]
pub(crate) struct ToolInventory {
    pub(crate) names: BTreeSet<String>,
    /// Each registered definition by name, for the input schema a
    /// `tool_argument` pointer is judged against.
    pub(crate) definitions: BTreeMap<String, Arc<ToolDefinition>>,
    pub(crate) digest: String,
}

/// The Connections: the collection ETag, and the endpoint of every enabled
/// one -- a managed Connection's base URL, a legacy projection's origin.
#[derive(Clone, Debug)]
pub(crate) struct ConnectionInventory {
    pub(crate) etag: String,
    pub(crate) endpoints: Vec<String>,
}

/// Where the policy is replaced, and whether the RBAC stage evaluates policy
/// there at all.
#[derive(Clone, Debug)]
pub(crate) struct AdminSurface {
    pub(crate) policy_route: String,
    pub(crate) policy_route_exempt: bool,
}

fn tool_inventory(registry: &ToolRegistry) -> Option<ToolInventory> {
    let definitions = registry.list();
    let by_name: BTreeMap<&str, _> = definitions
        .iter()
        .map(|definition| (definition.name.as_str(), definition.as_ref()))
        .collect();
    // `serde_json` writes struct members in declaration order and maps in key
    // order, so one registry state always serializes to the same bytes. A
    // registry that will not serialize has no identity, and is unavailable
    // rather than given a made-up one.
    let bytes = serde_json::to_vec(&by_name).ok()?;
    Some(ToolInventory {
        names: by_name.keys().map(|name| (*name).to_owned()).collect(),
        definitions: definitions
            .iter()
            .map(|definition| (definition.name.clone(), Arc::clone(definition)))
            .collect(),
        digest: digest_text(framed_digest(
            TOOL_REGISTRY_DIGEST_KIND,
            "application/json",
            RESOURCE_SNAPSHOT_SCHEMA_VERSION,
            &bytes,
        )),
    })
}

fn connection_inventory(control_plane: &ConnectionControlPlane) -> ConnectionInventory {
    let snapshot = control_plane.runtime_snapshot();
    let mut endpoints: Vec<String> = snapshot
        .managed()
        .values()
        .filter(|record| record.write.enabled)
        .map(|record| record.write.endpoint.base_url.clone())
        .collect();
    endpoints.extend(
        snapshot
            .legacy()
            .iter()
            .filter_map(|projection| projection.sanitized_origin().map(str::to_owned)),
    );
    ConnectionInventory {
        etag: snapshot.collection_etag().to_owned(),
        endpoints,
    }
}

fn digest_text(digest: [u8; 32]) -> String {
    format!("sha256:{}", hex::encode(digest))
}

/// The versions and digests one validation read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct PolicyResourceSnapshot {
    schema_version: &'static str,
    /// `sha256:` over the ADR-0004 `semantic` frame of the RFC 8785 form of
    /// `{schema_version, components}`.
    #[serde(skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
    complete: bool,
    components: SnapshotComponents,
    /// The components that apply here and could not be read. `admin_routes`
    /// is the policy route and whether the RBAC stage exempts it, which the
    /// publisher check needs and the configuration fingerprint identifies.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unavailable: Vec<&'static str>,
}

/// Every value is a string or a small integer, so the canonical form always
/// exists. The security revision is written in decimal for that reason: a
/// watermark past 2^53 has no I-JSON number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct SnapshotComponents {
    gateway_build: &'static str,
    evaluator: EvaluatorVersions,
    configuration: Option<String>,
    egress: Option<String>,
    tools: Option<String>,
    connections: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    security_revision: Option<String>,
}

#[derive(Serialize)]
struct SnapshotDocument<'a> {
    schema_version: &'static str,
    components: &'a SnapshotComponents,
}

/// The semantics and context version of every evaluator lane a policy decides
/// through. A change to any of them is a change to what the policy means.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
struct EvaluatorVersions {
    http: &'static str,
    http_context: u16,
    tools: &'static str,
    tool_context: u16,
    egress: &'static str,
    egress_context: u16,
}

impl PolicyResourceSnapshot {
    /// The snapshot of what `view` read, without running a check: what a
    /// policy analysis and its suppressions bind (issue #243, slice 15).
    pub(crate) fn of(view: &PolicyResourceView) -> Self {
        let components = SnapshotComponents {
            gateway_build: env!("CARGO_PKG_VERSION"),
            evaluator: EvaluatorVersions {
                http: HTTP_SEMANTICS_VERSION,
                http_context: CONTEXT_VERSION,
                tools: TOOL_SEMANTICS_VERSION,
                tool_context: TOOL_CONTEXT_VERSION,
                egress: EGRESS_SEMANTICS_VERSION,
                egress_context: EGRESS_CONTEXT_VERSION,
            },
            configuration: view.configuration.clone(),
            egress: view
                .egress
                .as_ref()
                .map(|egress| digest_text(egress.snapshot().controls_digest())),
            tools: view.tools.as_ref().map(|tools| tools.digest.clone()),
            connections: view
                .connections
                .as_ref()
                .map(|connections| connections.etag.clone()),
            security_revision: view.security_revision.map(|revision| revision.to_string()),
        };
        let mut unavailable = Vec::new();
        for (name, present) in [
            ("configuration", components.configuration.is_some()),
            ("egress", components.egress.is_some()),
            ("tools", components.tools.is_some()),
            ("connections", components.connections.is_some()),
            ("admin_routes", view.admin.is_some()),
        ] {
            if !present {
                unavailable.push(name);
            }
        }
        // Unreachable for these components; a snapshot without its digest
        // is reported incomplete rather than given a made-up one.
        let digest = snapshot_digest(&components);
        Self {
            schema_version: RESOURCE_SNAPSHOT_SCHEMA_VERSION,
            complete: unavailable.is_empty() && digest.is_some(),
            digest,
            components,
            unavailable,
        }
    }

    pub(crate) fn digest(&self) -> Option<&str> {
        self.digest.as_deref()
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.complete
    }

    /// The components a discovery suggestion binds (issue #243, item 19):
    /// every component except the cluster security revision, which advances
    /// on every security change and alone never makes a suggestion stale.
    /// `gateway_build` is the crate version, not a per-build identity, so it
    /// moves only when that version does; a planner change is marked by
    /// `RULE_SUGGESTION_GENERATOR_VERSION`, not by this component.
    pub(crate) fn binding_components(&self) -> serde_json::Value {
        let mut components = serde_json::to_value(&self.components)
            .unwrap_or_else(|_| serde_json::Value::Object(serde_json::Map::new()));
        if let Some(components) = components.as_object_mut() {
            components.remove("security_revision");
        }
        components
    }

    /// Whether the policy resources changed between this read and `live`, a
    /// later read for the same request. The rules are those of a discovery
    /// suggestion's freshness (#835): each changed component in
    /// `COMPARED_COMPONENTS` order, then `resource_snapshot_incomplete` when
    /// either side is incomplete; `current` only when there is no reason.
    /// The cluster security revision is never compared.
    ///
    /// It says only whether the resources changed during this request, or
    /// that one of the two reads was incomplete.
    /// Within one process only `tools` and `connections` can change, and
    /// synthetic evaluation reads neither, so `stale` never means the outcome
    /// differs. It is not staleness against a caller's pin (D6).
    pub(crate) fn freshness_against(&self, live: &PolicyResourceSnapshot) -> ResourceFreshness {
        let mut reasons = changed_components(&self.binding_components(), live);
        if !self.is_complete() || !live.is_complete() {
            reasons.push("resource_snapshot_incomplete");
        }
        let status = if reasons.is_empty() {
            FreshnessStatus::Current
        } else {
            FreshnessStatus::Stale
        };
        ResourceFreshness { status, reasons }
    }
}

/// The `COMPARED_COMPONENTS` reasons for which `recorded` components are not
/// `live`'s, in that order.
fn changed_components(
    recorded: &serde_json::Value,
    live: &PolicyResourceSnapshot,
) -> Vec<&'static str> {
    let current = live.binding_components();
    COMPARED_COMPONENTS
        .into_iter()
        .filter(|(component, _)| recorded.get(component) != current.get(component))
        .map(|(_, reason)| reason)
        .collect()
}

/// How the resources pinned to a policy draft or a replay job compare with
/// the ones live now (issue #243, items 8 and 9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PinnedResourceFreshness {
    pub(crate) freshness: ResourceFreshness,
    /// Whether a pinned component has changed: what refuses a publication
    /// that does not name the current snapshot, and a replay result offered
    /// as evidence. A snapshot that is only incomplete does not, because
    /// neither saving the draft or running the job again nor naming a
    /// snapshot could clear that, and the cross-resource checks report it at
    /// publication in any case.
    pub(crate) resources_changed: bool,
}

/// [`PolicyResourceSnapshot::freshness_against`] for a snapshot read back
/// from a draft or a replay job: `recorded` is its serialized form, or
/// `None` when no pin was recorded, which is `unbound` and never `current`.
pub(crate) fn pinned_resource_freshness(
    recorded: Option<&serde_json::Value>,
    live: &PolicyResourceSnapshot,
) -> PinnedResourceFreshness {
    let Some(recorded) = recorded else {
        return PinnedResourceFreshness {
            freshness: ResourceFreshness {
                status: FreshnessStatus::Unbound,
                reasons: vec!["binding_not_recorded"],
            },
            resources_changed: false,
        };
    };
    let mut reasons = changed_components(&recorded["components"], live);
    if recorded["schema_version"] != RESOURCE_SNAPSHOT_SCHEMA_VERSION {
        reasons.push("resource_snapshot_schema_changed");
    }
    let resources_changed = !reasons.is_empty();
    if recorded["complete"] != true || !live.is_complete() {
        reasons.push("resource_snapshot_incomplete");
    }
    let status = if reasons.is_empty() {
        FreshnessStatus::Current
    } else {
        FreshnessStatus::Stale
    };
    PinnedResourceFreshness {
        freshness: ResourceFreshness { status, reasons },
        resources_changed,
    }
}

/// Whether the policy resources a simulation or test run was evaluated
/// against changed while it ran: `current` or `stale`, with the reason codes
/// behind it. See [`PolicyResourceSnapshot::freshness_against`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ResourceFreshness {
    pub(crate) status: FreshnessStatus,
    pub(crate) reasons: Vec<&'static str>,
}

fn snapshot_digest(components: &SnapshotComponents) -> Option<String> {
    let value = serde_json::to_value(SnapshotDocument {
        schema_version: RESOURCE_SNAPSHOT_SCHEMA_VERSION,
        components,
    })
    .ok()?;
    canonical_json::semantic_digest(
        RESOURCE_SNAPSHOT_MEDIA_TYPE,
        RESOURCE_SNAPSHOT_SCHEMA_VERSION,
        &value,
    )
    .ok()
}

/// One finding: its diagnostic, and for an error the free-text detail the
/// caller who sent the document is told. The detail may name values from the
/// document; the diagnostic never does.
#[derive(Clone, Debug)]
pub(crate) struct ResourceFinding {
    pub(crate) diagnostic: PolicyDiagnostic,
    pub(crate) detail: Option<String>,
}

/// Everything the cross-resource checks found, and the snapshot they read.
#[derive(Clone, Debug)]
pub(crate) struct ResourceValidation {
    findings: Vec<ResourceFinding>,
    snapshot: PolicyResourceSnapshot,
}

impl ResourceValidation {
    pub(crate) fn findings(&self) -> &[ResourceFinding] {
        &self.findings
    }

    pub(crate) fn snapshot(&self) -> &PolicyResourceSnapshot {
        &self.snapshot
    }

    pub(crate) fn into_parts(self) -> (Vec<ResourceFinding>, PolicyResourceSnapshot) {
        (self.findings, self.snapshot)
    }

    /// Whether any finding stands in the way of publication.
    pub(crate) fn blocks_publication(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.diagnostic.blocks.publication)
    }

    /// The codes of the findings that block publication, sorted and unique.
    pub(crate) fn blocking_codes(&self) -> Vec<&'static str> {
        self.codes(|diagnostic| diagnostic.blocks.publication)
    }

    /// The diagnostics of the risks found.
    pub(crate) fn risks(&self) -> impl Iterator<Item = &PolicyDiagnostic> {
        self.findings
            .iter()
            .map(|finding| &finding.diagnostic)
            .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Risk)
    }

    /// The codes of the risks found, sorted and unique.
    pub(crate) fn risk_codes(&self) -> Vec<&'static str> {
        self.codes(|diagnostic| diagnostic.severity == DiagnosticSeverity::Risk)
    }

    fn codes(&self, keep: impl Fn(&PolicyDiagnostic) -> bool) -> Vec<&'static str> {
        let codes: BTreeSet<&'static str> = self
            .findings
            .iter()
            .map(|finding| &finding.diagnostic)
            .filter(|diagnostic| keep(diagnostic))
            .map(|diagnostic| diagnostic.code)
            .collect();
        codes.into_iter().collect()
    }
}

/// The principal a validation is made for: the one who would publish.
pub(crate) struct Publisher<'a> {
    pub(crate) principal: &'a Principal,
    /// The request host without its port, as the RBAC stage compares it.
    pub(crate) request_host: Option<String>,
}

/// Validates `candidate` against the resources in `view`, as a replacement
/// for `live`, for `publisher` when one is known.
pub(crate) fn validate_resources(
    candidate: &Policy,
    live: &Policy,
    view: &PolicyResourceView,
    publisher: Option<&Publisher<'_>>,
) -> ResourceValidation {
    let mut findings = Findings::default();

    check_policy_write_reachable(candidate, live, &mut findings);
    if let Some(publisher) = publisher {
        check_publisher_keeps_policy_write(
            candidate,
            live,
            view.admin.as_ref(),
            publisher,
            &mut findings,
        );
    }
    if candidate.egress != live.egress {
        findings.error(
            IssueCode::EgressChangeRequiresRestart,
            "/egress".to_owned(),
            None,
            "egress allowlist changes cannot be applied via the policy API; edit POLICY_FILE \
             and restart the gateway to change egress rules"
                .to_owned(),
        );
    }

    check_role_references(candidate, &mut findings);
    check_route_permissions(candidate, &mut findings);
    check_tool_rules(candidate, &mut findings);
    if let Some(tools) = view.tools.as_ref() {
        check_tool_registration(candidate, tools, &mut findings);
        check_tool_argument_pointers(candidate, tools, &mut findings);
    }
    if let (Some(egress), Some(connections)) = (view.egress.as_ref(), view.connections.as_ref()) {
        check_connection_endpoints(egress, connections, &mut findings);
    }
    check_claims_captured(candidate, &view.verified_claims, &mut findings);
    check_name_collisions(candidate, &mut findings);
    if let Some(issuers) = view.principal_issuers.as_ref() {
        check_issuers(candidate, issuers, &mut findings);
    }
    check_admin_permissions(candidate, &mut findings);

    let snapshot = PolicyResourceSnapshot::of(view);
    if !snapshot.is_complete() {
        findings.note(IssueCode::ResourceUnavailable, String::new(), None);
    }

    check_risks(candidate, &mut findings);

    ResourceValidation {
        findings: findings.0,
        snapshot,
    }
}

#[derive(Default)]
struct Findings(Vec<ResourceFinding>);

impl Findings {
    fn error(
        &mut self,
        code: IssueCode,
        pointer: String,
        element_id: Option<String>,
        detail: String,
    ) {
        self.0.push(ResourceFinding {
            diagnostic: PolicyDiagnostic::finding(code, pointer, element_id),
            detail: Some(detail),
        });
    }

    /// A warning or a risk: the code says which.
    fn note(&mut self, code: IssueCode, pointer: String, element_id: Option<String>) {
        self.0.push(ResourceFinding {
            diagnostic: PolicyDiagnostic::finding(code, pointer, element_id),
            detail: None,
        });
    }
}

/// The stable id of an element, when it has a valid one.
fn element_id(id: Option<&str>) -> Option<String> {
    id.filter(|id| is_valid_element_id(id)).map(str::to_owned)
}

fn sorted_keys<V>(map: &HashMap<String, V>) -> Vec<&String> {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    keys
}

/// Whether some principal could hold `admin:policy:write` under `policy`.
///
/// In claimed-role mode a principal holds whatever roles it claims, so any
/// role that grants the permission can be held. In mapped-role mode it holds
/// only the roles an identity mapping grants it, and a role's own `issuers`
/// and `auth_methods` still decide whether that principal may activate it:
/// a writer role counts only when some mapping grants it for the mapping's
/// issuer and an authentication method both admit. A service token carries
/// no issuer, so no mapping applies to one; a mapping that admits only
/// service tokens grants nothing.
fn grants_policy_write(policy: &Policy) -> bool {
    let writes = |role: &crate::rbac::policy::RoleEntry| {
        grants_permission(&role.permissions, crate::ADMIN_POLICY_WRITE_PERMISSION)
    };
    let Some(mappings) = policy.identity_mappings.as_deref() else {
        return policy.roles.values().any(writes);
    };
    mappings.iter().any(|mapping| {
        mapping.grant_roles.iter().any(|name| {
            policy.roles.get(name).is_some_and(|role| {
                writes(role)
                    && (role.issuers.is_empty() || role.issuers.contains(&mapping.issuer))
                    && admitted_auth_methods(mapping).any(|method| {
                        role.auth_methods.is_empty()
                            || role.auth_methods.iter().any(|allowed| allowed == method)
                    })
            })
        })
    })
}

/// The loss of every policy-write principal: a change that takes the
/// permission from the last role holding it, or, in mapped-role mode, from
/// every principal the identity mappings could grant it to.
fn check_policy_write_reachable(candidate: &Policy, live: &Policy, findings: &mut Findings) {
    if grants_policy_write(live) && !grants_policy_write(candidate) {
        let (pointer, detail) = if candidate.identity_mappings.is_some() {
            (
                "/identity_mappings",
                format!(
                    "no identity mapping grants a role holding {} or \"*\" to a principal \
                     that role admits, so after this change no principal could change the \
                     policy through the policy API; in mapped-role mode a service token holds \
                     no role",
                    crate::ADMIN_POLICY_WRITE_PERMISSION
                ),
            )
        } else {
            (
                "/roles",
                format!(
                    "no role grants {} or \"*\", so after this change no principal could \
                     change the policy through the policy API",
                    crate::ADMIN_POLICY_WRITE_PERMISSION
                ),
            )
        };
        findings.error(
            IssueCode::PolicyWriteUnreachable,
            pointer.to_owned(),
            None,
            detail,
        );
    }
}

/// Whether the publisher could replace a policy, and if not, what refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteReach {
    Reachable,
    /// No role the publisher holds grants the permission, for its issuer and
    /// authentication method.
    NoPermission,
    /// The HTTP lane refuses the publisher's `PUT` of the policy route.
    Refused(Option<RuleReference>),
    /// The HTTP lane could not answer, which the RBAC stage refuses too.
    Unanswered,
}

fn policy_write_reach(
    policy: &CompiledPolicy,
    admin: Option<&AdminSurface>,
    publisher: &Publisher<'_>,
) -> WriteReach {
    if !policy.principal_has_permission(publisher.principal, crate::ADMIN_POLICY_WRITE_PERMISSION) {
        return WriteReach::NoPermission;
    }
    // Without the admin surface only the permission can be judged; the
    // snapshot names it unavailable.
    let Some(admin) = admin else {
        return WriteReach::Reachable;
    };
    if admin.policy_route_exempt {
        return WriteReach::Reachable;
    }
    // The request the RBAC stage would judge: gateway-owned, so never a
    // classified proxy dispatch, from the publisher's own host.
    let context = PolicyEvaluationContext {
        version: CONTEXT_VERSION,
        snapshot: policy.snapshot(),
        method: Some(Method::PUT),
        path: Some(admin.policy_route.clone()),
        principal: PrincipalFact::Authenticated(PrincipalIdentity::from_principal(
            publisher.principal,
        )),
        target: HttpTarget::Contextless,
        request_host: publisher
            .request_host
            .clone()
            .map_or(HostFact::Absent, HostFact::Present),
        dispatch: None,
    };
    // The facts the RBAC stage would read for this publisher: in mapped-role
    // mode its verified organization, so its internal roles are the ones the
    // permission check above resolved.
    let facts = policy.serving_facts(Some(publisher.principal));
    match policy.evaluate_with_facts(&context, &facts) {
        Ok(evaluation)
            if evaluation.is_complete()
                && evaluation.logical() != LogicalDecision::Indeterminate =>
        {
            if evaluation.effect() == PolicyEffect::Block {
                WriteReach::Refused(evaluation.matched())
            } else {
                WriteReach::Reachable
            }
        }
        _ => WriteReach::Unanswered,
    }
}

fn check_publisher_keeps_policy_write(
    candidate: &Policy,
    live: &Policy,
    admin: Option<&AdminSurface>,
    publisher: &Publisher<'_>,
    findings: &mut Findings,
) {
    // Only a publisher who can replace the live policy has anything to lose.
    if policy_write_reach(
        &CompiledPolicy::for_analysis(live.clone()),
        admin,
        publisher,
    ) != WriteReach::Reachable
    {
        return;
    }
    let reach = policy_write_reach(
        &CompiledPolicy::for_analysis(candidate.clone()),
        admin,
        publisher,
    );
    let route = admin.map_or("the policy route", |admin| admin.policy_route.as_str());
    let (pointer, element, reason) = match reach {
        WriteReach::Reachable => return,
        WriteReach::NoPermission if candidate.identity_mappings.is_some() => (
            "/identity_mappings".to_owned(),
            None,
            format!(
                "no role its identity mappings grant would grant {} for its issuer and \
                 authentication method",
                crate::ADMIN_POLICY_WRITE_PERMISSION
            ),
        ),
        WriteReach::NoPermission => (
            "/roles".to_owned(),
            None,
            format!(
                "no role it holds would grant {} for its issuer and authentication method",
                crate::ADMIN_POLICY_WRITE_PERMISSION
            ),
        ),
        WriteReach::Refused(Some(RuleReference::Direct(index))) => (
            format!("/rules/{index}"),
            candidate
                .rules
                .get(index)
                .and_then(|rule| element_id(rule.id.as_deref())),
            format!("rules[{index}] would refuse its PUT {route}"),
        ),
        WriteReach::Refused(Some(RuleReference::Route(index))) => (
            format!("/routes/{index}"),
            candidate
                .routes
                .get(index)
                .and_then(|route| element_id(route.id.as_deref())),
            format!("routes[{index}] would refuse its PUT {route}"),
        ),
        WriteReach::Refused(None) => (
            "/default_action".to_owned(),
            None,
            format!("the default action would refuse its PUT {route}"),
        ),
        WriteReach::Unanswered => (
            String::new(),
            None,
            format!("its PUT {route} could not be evaluated under the candidate"),
        ),
    };
    findings.error(
        IssueCode::PublisherPolicyWriteLost,
        pointer,
        element,
        format!("the principal making this change could not replace the policy after it: {reason}"),
    );
}

fn check_role_references(candidate: &Policy, findings: &mut Findings) {
    let defined = |role: &String| candidate.roles.contains_key(role);
    for name in sorted_keys(&candidate.tools) {
        let entry = &candidate.tools[name];
        for (index, role) in entry.allowed_roles.iter().enumerate() {
            if !defined(role) {
                findings.note(
                    IssueCode::RoleNotDefined,
                    format!("/tools/{}/allowed_roles/{index}", pointer_token(name)),
                    None,
                );
            }
        }
    }
    for (rule_index, rule) in candidate.rules.iter().enumerate() {
        for (index, role) in rule.principal.roles.iter().enumerate() {
            if !defined(role) {
                findings.note(
                    IssueCode::RoleNotDefined,
                    format!("/rules/{rule_index}/principal/roles/{index}"),
                    element_id(rule.id.as_deref()),
                );
            }
        }
    }
    for (limit_index, limit) in candidate.rate_limits.iter().enumerate() {
        for (index, role) in limit.principal.roles.iter().enumerate() {
            if !defined(role) {
                findings.note(
                    IssueCode::RoleNotDefined,
                    format!("/rate_limits/{limit_index}/principal/roles/{index}"),
                    element_id(limit.id.as_deref()),
                );
            }
        }
    }
}

fn check_route_permissions(candidate: &Policy, findings: &mut Findings) {
    for (index, route) in candidate.routes.iter().enumerate() {
        let granted = candidate
            .roles
            .values()
            .any(|role| grants_permission(&role.permissions, &route.permission));
        if !granted {
            findings.note(
                IssueCode::RoutePermissionUngranted,
                format!("/routes/{index}/permission"),
                element_id(route.id.as_deref()),
            );
        }
    }
}

/// A tool-name rule decides only an invocation the tool lane has admitted,
/// and the lane admits nothing for a tool without an enabled entry.
fn check_tool_rules(candidate: &Policy, findings: &mut Findings) {
    for (index, rule) in candidate.rules.iter().enumerate() {
        let Some(tool_name) = rule.tool_name.as_deref() else {
            continue;
        };
        if !rule.enabled {
            continue;
        }
        let admitted = candidate
            .tools
            .get(tool_name)
            .is_some_and(|entry| entry.enabled);
        if !admitted {
            findings.note(
                IssueCode::ToolRuleNeverDecides,
                format!("/rules/{index}/tool_name"),
                element_id(rule.id.as_deref()),
            );
        }
    }
}

fn check_tool_registration(candidate: &Policy, tools: &ToolInventory, findings: &mut Findings) {
    for name in sorted_keys(&candidate.tools) {
        if !tools.names.contains(name.as_str()) {
            findings.note(
                IssueCode::ToolNotRegistered,
                format!("/tools/{}", pointer_token(name)),
                None,
            );
        }
    }
    for (index, rule) in candidate.rules.iter().enumerate() {
        let Some(tool_name) = rule.tool_name.as_deref() else {
            continue;
        };
        if !tools.names.contains(tool_name) {
            findings.note(
                IssueCode::ToolNotRegistered,
                format!("/rules/{index}/tool_name"),
                element_id(rule.id.as_deref()),
            );
        }
    }
}

/// A `claim` condition reads only a claim the JWT validation of its issuer
/// captures. Any other is never verified for any principal, so the condition
/// is undetermined for every principal of that issuer, and a serving lane
/// refuses every request it decides. A disabled rule decides nothing.
fn check_claims_captured(
    candidate: &Policy,
    allowlists: &ClaimAllowlists,
    findings: &mut Findings,
) {
    for (index, rule) in candidate.rules.iter().enumerate() {
        let Some(conditions) = rule.conditions.as_ref().filter(|_| rule.enabled) else {
            continue;
        };
        conditions.for_each_claim(
            &format!("/rules/{index}/conditions"),
            &mut |leaf, pointer| {
                // Policy loading canonicalized the leaf's issuer already.
                if allowlists.captures(&leaf.issuer, &leaf.name) {
                    return;
                }
                findings.error(
                    IssueCode::ClaimNotCaptured,
                    format!("{pointer}/name"),
                    element_id(rule.id.as_deref()),
                    format!(
                    "rules[{index}] reads claim '{}' for issuer '{}', which no JWT provider for \
                     that issuer lists in verified_claims, so the claim is never captured",
                    leaf.name, leaf.issuer
                ),
                );
            },
        );
    }
}

/// Every `tool_argument` pointer a tool-name rule reads that the named
/// tool's registered input schema does not make eligible, located at the
/// leaf's `pointer` member. A tool the registry does not hold has no schema
/// to judge the pointer by, and is left to [`check_tool_registration`].
fn check_tool_argument_pointers(
    candidate: &Policy,
    tools: &ToolInventory,
    findings: &mut Findings,
) {
    for (index, rule) in candidate.rules.iter().enumerate() {
        let (Some(tool_name), Some(conditions)) =
            (rule.tool_name.as_deref(), rule.conditions.as_ref())
        else {
            continue;
        };
        let Some(definition) = tools.definitions.get(tool_name) else {
            continue;
        };
        let mut leaves = Vec::new();
        conditions.tool_argument_leaves(&format!("/rules/{index}/conditions"), &mut leaves);
        for (location, pointer) in leaves {
            if !tool_argument_pointer_eligible(&definition.input_schema, pointer) {
                findings.error(
                    IssueCode::ConditionPointerIneligible,
                    location,
                    element_id(rule.id.as_deref()),
                    format!(
                        "rules[{index}] reads tool argument '{pointer}' of tool '{tool_name}', \
                         which its input schema does not declare as a string, integer, number \
                         or boolean property a condition may read"
                    ),
                );
            }
        }
    }
}

/// One warning, however many endpoints are refused, and without naming
/// them: Connection identities belong to the Connections API and its
/// permissions, not to a policy reader.
fn check_connection_endpoints(
    egress: &CompiledEgressPolicy,
    connections: &ConnectionInventory,
    findings: &mut Findings,
) {
    let refused = connections.endpoints.iter().any(|endpoint| {
        // A base URL that does not parse is the Connections API's to refuse.
        let Ok(url) = Url::parse(endpoint) else {
            return false;
        };
        let destination = EgressDestination::from_url(&url);
        let context = EgressEvaluationContext {
            version: EGRESS_CONTEXT_VERSION,
            snapshot: egress.snapshot(),
            destination: &destination,
            resolution: ResolutionFact::Missing,
        };
        matches!(
            egress
                .evaluate(&context)
                .map(|evaluation| evaluation.outcome()),
            Ok(EgressOutcome::Deny(_))
        )
    });
    if refused {
        findings.note(
            IssueCode::ConnectionEndpointEgressDenied,
            "/egress".to_owned(),
            None,
        );
    }
}

/// Role and tool names compare exactly. Two that differ only in case are two
/// names, and almost never meant to be.
fn check_name_collisions(candidate: &Policy, findings: &mut Findings) {
    for (section, names) in [
        ("roles", sorted_keys(&candidate.roles)),
        ("tools", sorted_keys(&candidate.tools)),
    ] {
        let mut seen = BTreeSet::new();
        for name in names {
            if !seen.insert(name.to_ascii_lowercase()) {
                findings.note(
                    IssueCode::NameCaseCollision,
                    format!("/{section}/{}", pointer_token(name)),
                    None,
                );
            }
        }
    }
}

/// An issuer no authentication source of this gateway stamps matches no
/// principal. Each distinct issuer is reported once per entry, at its first
/// pointer, so a policy shared across environments does not flood the
/// diagnostics with one warning per leaf. Policy loading canonicalized every
/// issuer already.
fn check_issuers(candidate: &Policy, issuers: &PrincipalIssuers, findings: &mut Findings) {
    let mut report =
        |entry: &mut BTreeSet<String>, issuer: &str, pointer: String, id: Option<&str>| {
            if !issuers.contains(issuer) && entry.insert(issuer.to_owned()) {
                findings.note(IssueCode::IssuerNotConfigured, pointer, element_id(id));
            }
        };
    for name in sorted_keys(&candidate.roles) {
        let mut entry = BTreeSet::new();
        for (index, issuer) in candidate.roles[name].issuers.iter().enumerate() {
            let pointer = format!("/roles/{}/issuers/{index}", pointer_token(name));
            report(&mut entry, issuer, pointer, None);
        }
    }
    for (index, mapping) in candidate.identity_mappings.iter().flatten().enumerate() {
        let pointer = format!("/identity_mappings/{index}/issuer");
        report(
            &mut BTreeSet::new(),
            &mapping.issuer,
            pointer,
            Some(&mapping.id),
        );
    }
    for (rule_index, rule) in candidate.rules.iter().enumerate() {
        let mut entry = BTreeSet::new();
        let id = rule.id.as_deref();
        for (index, issuer) in rule.principal.issuers.iter().enumerate() {
            let pointer = format!("/rules/{rule_index}/principal/issuers/{index}");
            report(&mut entry, issuer, pointer, id);
        }
        if let Some(conditions) = rule.conditions.as_ref() {
            conditions.for_each_issuer(
                &format!("/rules/{rule_index}/conditions"),
                &mut |issuer, pointer| {
                    report(&mut entry, issuer, format!("{pointer}/issuer"), id);
                },
            );
        }
    }
    for (limit_index, limit) in candidate.rate_limits.iter().enumerate() {
        let mut entry = BTreeSet::new();
        for (index, issuer) in limit.principal.issuers.iter().enumerate() {
            let pointer = format!("/rate_limits/{limit_index}/principal/issuers/{index}");
            report(&mut entry, issuer, pointer, limit.id.as_deref());
        }
    }
    for name in sorted_keys(&candidate.tools) {
        let mut entry = BTreeSet::new();
        for (index, issuer) in candidate.tools[name].issuers.iter().enumerate() {
            let pointer = format!("/tools/{}/issuers/{index}", pointer_token(name));
            report(&mut entry, issuer, pointer, None);
        }
    }
}

/// A role grant in the `admin:` namespace that neither the gateway's admin
/// API nor any route of the candidate checks grants nothing, and is almost
/// always a misspelling. Names an operator routes themselves, such as
/// `admin:mcp:use`, are checked by their route and never reported. Route
/// permissions are `route_permission_ungranted`'s to judge.
fn check_admin_permissions(candidate: &Policy, findings: &mut Findings) {
    let checked = |permission: &str| {
        ADMIN_PERMISSIONS.contains(&permission)
            || candidate
                .routes
                .iter()
                .any(|route| route.permission == permission)
    };
    // Not a `const`: the registry's source scan reads every `admin:` constant
    // as a permission.
    let namespace = "admin:";
    for name in sorted_keys(&candidate.roles) {
        for (index, permission) in candidate.roles[name].permissions.iter().enumerate() {
            let in_namespace = permission
                .get(..namespace.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(namespace));
            if in_namespace && !checked(permission) {
                findings.note(
                    IssueCode::AdminPermissionUnknown,
                    format!("/roles/{}/permissions/{index}", pointer_token(name)),
                    None,
                );
            }
        }
    }
}

fn check_risks(candidate: &Policy, findings: &mut Findings) {
    if candidate.default_action == DefaultAction::Allow {
        findings.note(
            IssueCode::DefaultActionAllow,
            "/default_action".to_owned(),
            None,
        );
    }
    if candidate.enforcement_mode == EnforcementMode::Shadow {
        findings.note(
            IssueCode::EnforcementModeShadow,
            "/enforcement_mode".to_owned(),
            None,
        );
    }
    for name in sorted_keys(&candidate.roles) {
        for (index, permission) in candidate.roles[name].permissions.iter().enumerate() {
            if permission == "*" {
                findings.note(
                    IssueCode::WildcardPermission,
                    format!("/roles/{}/permissions/{index}", pointer_token(name)),
                    None,
                );
            }
        }
    }
}

#[cfg(test)]
#[path = "policy_resources_tests.rs"]
mod tests;
