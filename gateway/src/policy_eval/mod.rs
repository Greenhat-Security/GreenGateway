//! Pure policy foundation for issue #421, used by the live HTTP/RBAC adapter,
//! the live tool-lane adapters, the live rate-lane selector, the live static
//! egress checks ([`egress`]) and the admin analysis consumers ([`analysis`],
//! #422 PR 4). Legacy retirement is tracked in #422.
//!
//! PR 1 supported contextless HTTP direct rules, ordinary permission routes and
//! defaults. The routing lane added host-qualified routes and dispatch-scoped
//! direct rules, for both contextless requests and a classified proxy dispatch.
//! This slice adds MCP alias identities.
//!
//! ## An alias decides under a different precedence order
//!
//! An MCP endpoint reachable by a path that is not its canonical policy identity
//! has *two* identities, and both decide. They are not evaluated twice and the
//! results combined, because the combination is not expressible that way: the
//! pair uses action-major precedence -- the most restrictive action present
//! anywhere in the rulebase wins, scanned over the union of both paths -- while a
//! single identity uses rule-index-major, the first matching rule in source
//! order whatever its action.
//!
//! Those orders disagree. Given `[allow /x, deny /x]` the single identity answers
//! allow and the pair answers deny. Action-major is what stops an allow written
//! against one identity from suppressing a deny or shadow written against the
//! other, so the kernel carries both orders rather than deriving one from the
//! other; see [`CompiledPolicy::match_direct`].
//!
//! The route lane is asymmetric for the same reason, in the other direction: an
//! alias matches a route's `path_prefix` *exactly* on the request path, and only
//! then by prefix on the canonical identity. Prefix-matching the request path
//! would let an MCP endpoint mounted under a public prefix inherit that prefix's
//! weaker permission. See [`CompiledPolicy::match_route`].
//!
//! ## Host qualification is the one place a direct allow does not decide
//!
//! Direct rules otherwise run before, and win over, the route/permission model.
//! When a virtual upstream has been selected, that inverts: a direct deny still
//! blocks, but a direct allow or shadow cannot authorize the selected upstream,
//! and authorization must come from a host-bound route. Losing that asymmetry
//! would let a broad `/**` allow authorize every virtual host on the gateway,
//! so the kernel reproduces it rather than simplifying it.
//!
//! A first-matching shadow rule on such a request still records a would-deny
//! observation before the route decides. That observation is a second, separate
//! output, reported as [`Evaluation::observation`]: the kernel emits nothing
//! itself, and an adapter that dropped it would silently lose telemetry the
//! live path produces today.
//!
//! ## Selecting a rate lane is not deciding one
//!
//! [`CompiledPolicy::select_rate_lane`] answers which configured override governs
//! a request, first match in source order. It does not answer whether the request
//! fits inside that lane, and the split is the point: which lane applies is a
//! policy question and deterministic, while remaining capacity is mutable state
//! that ADR-0004 puts outside the pure verdict. The limiter, its token buckets
//! and their capacity stay where they are, and `mutable_capacity` stays listed as
//! not evaluated.
//!
//! Alias identities do not participate: the pre-cutover selector matched the
//! request path only, so consulting a canonical identity here would invent a
//! second behaviour rather than mirror the existing one. An anonymous caller
//! reaches no override at all, because `policy_rate_limit_request` returns
//! before selecting when a request carries no principal -- that is the live
//! bypass reproduced. The cutover kept it, in both places at once: the adapter
//! still returns early, and the kernel still answers `NoOverride`.
//!
//! ## Facts, not guesses
//!
//! A fact this lane needs and does not have is [`LogicalDecision::Indeterminate`]
//! with a stable limitation, never a default. The request host is a three-state
//! [`HostFact`] for that reason: a request that genuinely carried no `Host`
//! header is a different input from one whose host was never captured, and only
//! the second is unanswerable. The host fact is required only when the compiled
//! policy actually has host-qualified routes, so a caller is never asked for a
//! fact that cannot change the result.
//!
//! ## Typed matchers read facts the context does not carry
//!
//! A policy v1 document may map verified identities to internal roles and give
//! direct rules typed conditions (issue #243, item 16). Both read
//! [`PolicyFacts`] -- the principal's verified organization, OAuth scopes and
//! allowlisted claims, the canonical client address, named headers and query
//! parameters, validated tool arguments, an injected clock -- which every
//! lane takes beside its context.
//!
//! Identity mappings and every condition leaf are served. Every serving
//! adapter evaluates with the facts the compiled policy reads
//! ([`CompiledPolicy::fact_needs`]) and no others: the organization, scopes
//! and allowlisted claims authentication verified for the principal
//! ([`CompiledPolicy::serving_facts`]: `Principal::org_id`, `Principal::scopes`
//! and `Principal::verified_claims`, never a request header), and on the lanes
//! that have them the canonical client address, the referenced headers, the
//! strictly decoded query parameters and an injected clock
//! (`middleware::policy_facts`). The HTTP lane, the tool lanes, rate-lane
//! selection and the management lane all resolve roles from the same verified
//! facts. A policy that reads no fact
//! is evaluated with none captured, exactly as before facts were served.
//! Tool invocation admission is the one lane that asks twice: a call whose
//! tool-name rules reach a `tool_argument` leaf is decided again, after its
//! arguments have passed the tool's input schema and before any capacity is
//! taken, with only the eligible scalars those leaves read
//! (`middleware::policy_facts::tool_argument_facts`); no other lane ever
//! captures arguments. A mapping or condition that reads an uncaptured fact
//! makes the answer [`Limitation::MissingMatcherFact`], never a guessed match,
//! and every live lane refuses an indeterminate answer.
//!
//! In mapped-role mode each lane resolves the principal's internal roles once,
//! on entry, and judges every role constraint -- route permissions, rule
//! principals, tool and rate-override roles -- against those, so one request is
//! never judged by two role sets.
//!
//! No runtime handle, store, audit sink, provider, resolver, or callback enters
//! this API. Principal inputs contain only policy facts, never credentials.

pub(crate) mod analysis;
#[cfg(test)]
pub(crate) mod condition_properties;
#[cfg(test)]
mod decision_properties;
pub(crate) mod egress;
pub(crate) mod input;
#[cfg(test)]
mod property_tests;
pub(crate) mod stages;
#[cfg(test)]
mod tests;
pub(crate) mod tools;
#[cfg(test)]
mod typed_matcher_tests;

use std::{borrow::Cow, fmt};

use http::Method;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    auth::{AuthMethod, Principal},
    path_match::{is_canonical_encoded_path, path_prefix_matches},
    rbac::{
        identity_mappings::CompiledIdentityMappings,
        matcher::{method_matches, path_pattern_matches, RuleDispatchContext, RuleScan},
        policy::{RouteRule, KNOWN_TOP_LEVEL_KEYS},
        rule::PrincipalMatch,
        DefaultAction, EnforcementMode, Policy, PolicyEngine, RateLimitRule, RuleAction,
        RuleMatcher,
    },
    request_bounds::{
        MAX_DISPATCH_FACT_BYTES, MAX_REQUEST_HOST_BYTES, MAX_REQUEST_METHOD_BYTES,
        MAX_REQUEST_PATH_BYTES,
    },
    upstream_route::is_bare_host,
};

use stages::{
    DefaultMatch, DirectAction, DirectMatch, HostUse, HttpStage, NoStages, PermissionCheck,
    RateStage, RouteMatch, StageSink, UpstreamBinding,
};

pub(crate) use crate::rbac::conditions::{Fact, FactNeeds, PolicyFacts, UNCAPTURED_FACTS};

/// Most header or query entries, or tool-argument scalars, one evaluation's
/// facts may carry.
pub(crate) const MAX_FACT_ENTRIES: usize = 128;
/// Longest header or query name a fact may carry, in bytes.
pub(crate) const MAX_FACT_NAME_BYTES: usize = 256;
/// Longest header or query value, organization, or tool-argument string a
/// fact may carry, in bytes.
pub(crate) const MAX_FACT_VALUE_BYTES: usize = 8192;

/// Each lane that adds a required fact bumps this, so a context built for an
/// earlier shape is refused rather than silently reinterpreted under a later one.
pub(crate) const CONTEXT_VERSION: u16 = 3;
/// v2: a shadow rule never lets through a request the rest of the policy
/// refuses. Under v1 a first-matching shadow decided the request and let it
/// through, so an outcome may differ from a v1 record's without a policy
/// change.
/// v3: a deny or shadow rule on a path covers that path with or without its
/// final slash, so a request a v2 record let past such a rule may be refused
/// by it.
pub(crate) const HTTP_SEMANTICS_VERSION: &str = "gg-http-alias-v3";
pub(crate) const HTTP_DOMAIN: &str = "http_alias_v1";
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "offline compilation and trace reuse remain outside the live HTTP adapter"
    )
)]
pub(crate) const MAX_TRACE_BYTES: usize = 2048;
/// Frame kind for the in-memory install path's digest. Outside ADR-0004's
/// reserved `source`/`semantic` namespace on purpose; see [`PolicyDigest`].
const VALIDATED_POLICY_DIGEST_KIND: &str = "gg.validated-policy.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PolicyAuthority {
    /// A source digest, not an invented persistent standalone revision.
    Standalone,
    /// The watermark supplied by the existing cluster admission mechanism.
    PostgreSql { security_revision: i64 },
}

/// How a compiled policy's identity was established.
///
/// The ADR requires both a source-document digest and a normalized semantic one,
/// and requires a result that lacks the digest it needs to be unreusable rather
/// than reused under a guessed value. Keeping them as distinct variants is what
/// makes that honest: the live install paths hand over an already-parsed
/// `Policy`, never the bytes it came from, and `Policy` canonicalizes as it loads
/// (issuer trailing slashes, for one), so bytes cannot be reconstructed from it.
/// Reporting a reconstruction as a source digest would quietly break the
/// guarantee that identical pinned inputs produce identical trace bytes, and the
/// break would only surface when somebody diffed an offline trace against a
/// production one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PolicyDigest {
    /// Over the exact accepted source-document bytes.
    #[cfg_attr(
        all(not(test), feature = "postgres"),
        expect(
            dead_code,
            reason = "offline compilation and trace reuse remain outside the live HTTP adapter"
        )
    )]
    Source([u8; 32]),
    /// Over a deterministic encoding of the already-validated policy, for an
    /// install path that never held the source bytes.
    ///
    /// Deliberately *not* called semantic. ADR-0004 reserves that word for the
    /// RFC 8785 canonical byte sequence, says a version without normative
    /// normalization has no semantic digest, and rejects "ad hoc key sorting or
    /// implementation-dependent map iteration for digests" by name -- which is
    /// exactly what this is. Framing it as `semantic` would put a different value
    /// under the frame the real JCS digest will use, with nothing in the frame to
    /// tell the two apart: the same hazard as a fabricated source digest, in the
    /// same place, found the same way. Its own frame kind keeps that namespace
    /// free for the digest slice that earns it.
    ValidatedPolicy([u8; 32]),
}

/// The complete immutable resource domain for this slice is the policy itself.
/// Routing, tools, Connections and configuration are deliberately not guessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ResourceSnapshot {
    digest: PolicyDigest,
    authority: PolicyAuthority,
    context_version: u16,
    semantics_version: &'static str,
}

pub(crate) struct CompiledPolicy {
    engine: PolicyEngine,
    matcher: RuleMatcher,
    snapshot: ResourceSnapshot,
    /// Whether any route is host-qualified. Only then does the request host
    /// change a result, and only then is the caller asked to supply it.
    host_qualified_routes: bool,
    /// The identity mappings of a policy in mapped-role mode; `None` when the
    /// policy's claimed roles are its internal roles.
    identity: Option<CompiledIdentityMappings>,
    /// The facts this policy's identity mappings and rule conditions read,
    /// so a serving lane captures those and no others.
    fact_needs: FactNeeds,
}

impl fmt::Debug for CompiledPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompiledPolicy")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "offline compilation and trace reuse remain outside the live HTTP adapter"
    )
)]
pub(crate) enum CompileError {
    InputTooLarge,
    InvalidJson,
    UnknownField,
    UnsupportedSchema,
    InvalidPolicy,
    InvalidRevision,
}

impl CompiledPolicy {
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "offline compilation and trace reuse remain outside the live HTTP adapter"
        )
    )]
    pub(crate) fn compile(source: &[u8], authority: PolicyAuthority) -> Result<Self, CompileError> {
        validate_authority(authority)?;
        let value = input::parse(source)?;
        let object = value.as_object().ok_or(CompileError::InvalidPolicy)?;
        if object
            .keys()
            .any(|key| !KNOWN_TOP_LEVEL_KEYS.contains(&key.as_str()))
        {
            return Err(CompileError::UnknownField);
        }
        // This new offline API has exact dispatch. The legacy parser and live
        // startup keep their existing 0.x acceptance contract unchanged.
        if object
            .get("schema_version")
            .and_then(|value| value.as_str())
            != Some("0.1.0")
        {
            return Err(CompileError::UnsupportedSchema);
        }
        // Reuse the existing normalizer and semantic validator. All top-level
        // keys have been checked, so its unknown-key warning cannot be emitted.
        let policy = Policy::validate_json_value(value).map_err(|_| CompileError::InvalidPolicy)?;
        Ok(Self::assemble(
            policy,
            PolicyDigest::Source(framed_digest("source", "application/json", "0.1.0", source)),
            authority,
        ))
    }

    /// Compiles a policy the gateway has already parsed and validated.
    ///
    /// The live install paths hold a `Policy`, not the document it came from, so
    /// this is how the kernel becomes reachable from them. It deliberately does
    /// not reuse [`Self::compile`]: that path has exact `0.1.0` schema dispatch
    /// and rejects unknown top-level keys, which is right for an offline caller
    /// handed arbitrary bytes but would fail-close policies this gateway accepts
    /// today. Narrowing what production accepts is not a change to smuggle in as
    /// a side effect of reusing a constructor.
    ///
    /// Fallible only in the authority. Every rejection `compile` performs is a
    /// judgement about untrusted bytes and this caller has none -- but the
    /// authority is not bytes, it is a caller-supplied watermark, so it is
    /// checked here exactly as it is there.
    pub(crate) fn from_validated_policy(
        policy: Policy,
        authority: PolicyAuthority,
    ) -> Result<Self, CompileError> {
        // The policy is already validated; the authority is not. It is a caller
        // supplied integer, and `policy_active.security_revision` carries no
        // database CHECK, so a corrupt or out-of-band-edited row reaches here as
        // a negative watermark. `compile` already refuses that, and the adapter
        // this constructor exists for must not be the one path that accepts it:
        // the result would be a complete allow bound to an invalid revision.
        validate_authority(authority)?;
        let digest = PolicyDigest::ValidatedPolicy(validated_policy_digest(&policy));
        Ok(Self::assemble(policy, digest, authority))
    }

    fn assemble(policy: Policy, digest: PolicyDigest, authority: PolicyAuthority) -> Self {
        let host_qualified_routes = policy.routes.iter().any(|route| !route.hosts.is_empty());
        let identity = policy
            .identity_mappings
            .as_deref()
            .map(CompiledIdentityMappings::new);
        let fact_needs = FactNeeds::of(&policy.rules, policy.identity_mappings.as_deref());
        let snapshot = ResourceSnapshot {
            digest,
            authority,
            context_version: CONTEXT_VERSION,
            semantics_version: HTTP_SEMANTICS_VERSION,
        };
        Self {
            matcher: RuleMatcher::new(&policy.rules),
            engine: PolicyEngine::new(policy),
            snapshot,
            host_qualified_routes,
            identity,
            fact_needs,
        }
    }

    /// The facts this policy's typed matchers read. A serving lane captures
    /// exactly these (`middleware::policy_facts`), and nothing when the
    /// policy has neither identity mappings nor rule conditions.
    pub(crate) fn fact_needs(&self) -> &FactNeeds {
        &self.fact_needs
    }

    /// The principal every lane judges: `principal` itself when the policy's
    /// claimed roles are its internal roles, or, in mapped-role mode, a copy
    /// holding exactly the internal roles its identity mappings grant.
    ///
    /// `None` when a mapping reads a fact that was not captured, so the
    /// internal roles cannot be told. A lane answers that as
    /// [`Limitation::MissingMatcherFact`].
    pub(crate) fn effective_principal<'a>(
        &self,
        principal: &'a Principal,
        facts: &PolicyFacts,
    ) -> Option<Cow<'a, Principal>> {
        let Some(mappings) = &self.identity else {
            return Some(Cow::Borrowed(principal));
        };
        let roles = mappings.effective_roles(principal, facts)?;
        let mut mapped = principal.clone();
        mapped.roles = roles;
        Some(Cow::Owned(mapped))
    }

    /// The facts a serving lane captures for `principal` alone under this
    /// policy, before any request fact.
    ///
    /// When an identity mapping or an `organization` condition reads it, that
    /// is the organization authentication verified for the principal: its
    /// `org_id`, and `Captured(None)` when authentication verified none or
    /// the caller is anonymous. When a `scope` condition or a mapping's
    /// `scopes` reads them, the principal's verified scopes, uncaptured when
    /// its authentication captured no scope fact; and for the names `claim`
    /// conditions read, the principal's verified claims of those names and no
    /// others. Each is read from the authenticated principal only, never from
    /// a request header, so a caller cannot name its own organization, scope
    /// or claim. Otherwise nothing is captured: a policy that reads no fact
    /// decides exactly as it did before facts were served, as the host fact
    /// is asked for only when a route can turn on it.
    ///
    /// The request facts -- client address, headers, query, clock -- are
    /// added by the lane that has them (`middleware::policy_facts`), and only
    /// those [`Self::fact_needs`] names. Tool arguments are added only by tool
    /// invocation admission, once the call's arguments are validated.
    pub(crate) fn serving_facts(&self, principal: Option<&Principal>) -> PolicyFacts {
        let mut facts = PolicyFacts::uncaptured();
        if self.fact_needs.organization {
            facts.organization =
                Fact::Captured(principal.and_then(|principal| principal.org_id.clone()));
        }
        if self.fact_needs.scopes {
            facts.scopes = match principal {
                // Anonymous: verified to hold none, and no scope matcher is
                // bound to a caller without an issuer anyway.
                None => Fact::Captured(Vec::new()),
                Some(principal) => principal
                    .scopes
                    .clone()
                    .map_or(Fact::Uncaptured, Fact::Captured),
            };
        }
        if !self.fact_needs.claims.is_empty() {
            facts.claims = Fact::Captured(
                principal
                    .map(|principal| {
                        principal
                            .verified_claims
                            .iter()
                            .filter(|claim| self.fact_needs.claims.contains(&claim.name))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default(),
            );
        }
        facts
    }

    /// The principal the management lane asks this policy's permission
    /// engine about: [`Self::effective_principal`], with the facts a serving
    /// lane captures for it ([`Self::serving_facts`]).
    ///
    /// Management permission checks have no indeterminate answer, so a
    /// principal whose internal roles cannot be told, or whose facts are past
    /// the bounds every lane refuses ([`validate_facts`]), holds none: it is
    /// refused every permission, never granted one on a guess.
    pub(crate) fn management_principal<'a>(&self, principal: &'a Principal) -> Cow<'a, Principal> {
        // Only identity mappings change management roles; an organization
        // condition on a direct rule has no say here.
        if self.identity.is_none() {
            return Cow::Borrowed(principal);
        }
        let facts = self.serving_facts(Some(principal));
        validate_facts(&facts)
            .ok()
            .and_then(|()| self.effective_principal(principal, &facts))
            .unwrap_or_else(|| {
                let mut stripped = principal.clone();
                stripped.roles = Vec::new();
                Cow::Owned(stripped)
            })
    }

    /// The principal a lane judges for `fact`, already validated: `Ok(None)`
    /// for an anonymous caller, and the limitation for one whose internal
    /// roles cannot be told or that was never captured.
    fn judged_principal<'a>(
        &self,
        fact: &'a PrincipalFact,
        facts: &PolicyFacts,
    ) -> Result<Option<Cow<'a, Principal>>, Limitation> {
        match fact {
            PrincipalFact::Missing => Err(Limitation::MissingPrincipalFact),
            PrincipalFact::Anonymous => Ok(None),
            PrincipalFact::Authenticated(identity) => self
                .effective_principal(&identity.0, facts)
                .map(Some)
                .ok_or(Limitation::MissingMatcherFact),
        }
    }

    pub(crate) fn snapshot(&self) -> ResourceSnapshot {
        self.snapshot
    }

    /// The rate-limit overrides [`Self::select_rate_lane`] indexes, in source
    /// order.
    ///
    /// The live rate stage builds its token buckets from this exact vector,
    /// rather than from another copy of the policy, so a selected index can
    /// only name the bucket built for that override. The policy data is
    /// handed out; capacity is not, and stays with the limiter.
    pub(crate) fn rate_limit_rules(&self) -> &[RateLimitRule] {
        &self.engine.policy().rate_limits
    }

    /// The routes [`Self::evaluate`] matches, in source order: a
    /// [`RuleReference::Route`] index names an entry of exactly this slice.
    ///
    /// The live HTTP adapter resolves a matched route's permission and path
    /// prefix for its audit record and policy decision here, from the instance
    /// that matched it, rather than from a second copy of the policy that
    /// agrees with this one only by construction.
    pub(crate) fn routes(&self) -> &[RouteRule] {
        &self.engine.policy().routes
    }

    /// The permission engine this instance grants route permissions by, over
    /// the policy it was compiled from.
    ///
    /// The live lane's management permissions, delegated-role checks and the
    /// policy copies it hands out read this engine, so a route permission the
    /// evaluator grants and a management permission the gateway grants are
    /// answered by one engine over one policy.
    pub(crate) fn engine(&self) -> &PolicyEngine {
        &self.engine
    }

    /// First deciding direct rule, over one path identity or an alias pair.
    ///
    /// The two cases use **different precedence orders**, and neither is a
    /// special case of the other:
    ///
    /// - One identity is *rule-index-major*: the first rule in source order that
    ///   matches, whatever its action.
    /// - An alias pair is *action-major*: the most restrictive action present
    ///   anywhere in the rulebase wins -- deny, then shadow, then allow -- each
    ///   scanned over the union of both identities.
    ///
    /// They disagree, and not only in theory. Given `[allow /x, deny /x]` the
    /// single-identity order answers allow and the pair answers deny. Action-major
    /// is what stops an allow written against one identity from suppressing a deny
    /// or shadow written against the other, which is the whole reason an alias
    /// evaluates as a pair rather than twice. Collapsing them into one rule would
    /// silently change one of the two.
    ///
    /// Narrowing to denies composes with either: the action set shrinks to
    /// `[deny]`, and over a single action the two orders coincide.
    ///
    /// A rule whose conditions read an uncaptured fact, reached before any
    /// rule that certainly matches, makes the scan [`RuleScan::Undetermined`].
    #[allow(clippy::too_many_arguments)]
    fn match_direct(
        &self,
        method: &str,
        path: &str,
        canonical_path: Option<&str>,
        principal: Option<&Principal>,
        dispatch_context: RuleDispatchContext<'_>,
        denies_only: bool,
        facts: &PolicyFacts,
    ) -> RuleScan {
        match canonical_path {
            Some(canonical) => self.matcher.scan_equivalent_paths_with_dispatch(
                method,
                &[canonical, path],
                principal,
                dispatch_context,
                denies_only,
                facts,
            ),
            None if denies_only => self.matcher.scan_denies_with_dispatch(
                method,
                path,
                principal,
                dispatch_context,
                facts,
            ),
            None => {
                self.matcher
                    .scan_with_dispatch(method, path, principal, dispatch_context, facts)
            }
        }
    }

    /// [`Self::match_direct`] over the rulebase without its shadow rules: the
    /// rule that decides a request whose first match was a shadow.
    fn match_enforced(
        &self,
        method: &str,
        path: &str,
        canonical_path: Option<&str>,
        principal: Option<&Principal>,
        dispatch_context: RuleDispatchContext<'_>,
        facts: &PolicyFacts,
    ) -> RuleScan {
        match canonical_path {
            Some(canonical) => self.matcher.scan_enforced_equivalent_paths_with_dispatch(
                method,
                &[canonical, path],
                principal,
                dispatch_context,
                facts,
            ),
            None => self.matcher.scan_enforced_with_dispatch(
                method,
                path,
                principal,
                dispatch_context,
                facts,
            ),
        }
    }

    /// Which configured rate-limit override governs a request.
    ///
    /// First match in source order over method, path pattern and principal --
    /// the same three predicates the live selector uses, over the same matchers,
    /// so the pattern syntax and method folding cannot drift apart from it.
    ///
    /// Selection only, and the distinction is the point: which lane applies is a
    /// policy question and deterministic, while whether this request fits inside
    /// that lane is mutable state. ADR-0004 puts dynamic rate capacity outside
    /// the pure verdict, so the limiter, its buckets and their capacity stay
    /// exactly where they are. An allow here is not a statement that a request
    /// will be admitted.
    ///
    /// Alias identities do not apply: the pre-cutover selector matched the
    /// request path only, so reading a canonical identity here would invent a
    /// second behaviour rather than mirror one. Routing and host facts are not
    /// read either; the live rate adapter supplies them as missing, so a later
    /// change that started reading them would answer incomplete there rather
    /// than mistake an uncaptured fact for an absent one.
    ///
    /// An anonymous caller reaches no override at all. That is the live bypass,
    /// not a simplification: `policy_rate_limit_request` returns before selecting
    /// when a request carries no `Principal`, so it only ever selects for an
    /// authenticated one. Passing `None` to the matcher here instead would let an
    /// unconstrained override match, and simulation and replay would report a
    /// lane governing traffic that live never rate-limits. The cutover kept the
    /// bypass in both places, so the two cannot drift apart.
    pub(crate) fn select_rate_lane(
        &self,
        context: &PolicyEvaluationContext,
    ) -> Result<RateLaneSelection, EvaluationError> {
        self.select_rate_lane_with_facts(context, &UNCAPTURED_FACTS, &mut NoStages)
    }

    /// [`Self::select_rate_lane`] with the facts an identity mapping may
    /// read. Rate overrides carry no conditions, so only mapped-role mode
    /// reads them, to resolve the roles an override's principal constrains.
    /// Each stage it runs is reported to `stages`: the selection code, not a
    /// copy of it. The live rate adapter passes [`NoStages`], which keeps
    /// nothing; a simulation passes a collecting sink. See [`stages`].
    pub(crate) fn select_rate_lane_with_facts(
        &self,
        context: &PolicyEvaluationContext,
        facts: &PolicyFacts,
        stages: &mut impl StageSink<RateStage>,
    ) -> Result<RateLaneSelection, EvaluationError> {
        context.validate(self.snapshot)?;
        validate_facts(facts)?;
        let binding = context.binding()?.with_facts(facts);
        // A fact this lane matches on that was not supplied is an incomplete
        // result, not an evaluator error: ordinary replay over retained data is
        // missing facts routinely, and failing the run would turn "we did not
        // record that" into "the analysis is broken".
        let limitation = if context.method.is_none() {
            Some(Limitation::MissingMethod)
        } else if context.path.is_none() {
            Some(Limitation::MissingPath)
        } else if matches!(context.principal, PrincipalFact::Missing) {
            // A rule may constrain the principal, so not knowing it is not the
            // same as there being none.
            Some(Limitation::MissingPrincipalFact)
        } else {
            None
        };
        if let Some(limitation) = limitation {
            stages.record(RateStage::Facts(Some(limitation)));
            return Ok(RateLaneSelection {
                binding,
                outcome: RateLaneOutcome::Indeterminate(limitation),
            });
        }
        let (Some(method), Some(path)) = (&context.method, &context.path) else {
            return Err(EvaluationError::InternalInvariant);
        };
        let effective = match self.judged_principal(&context.principal, facts) {
            Ok(Some(effective)) => effective,
            // The live bypass, above.
            Ok(None) => {
                stages.record(RateStage::Facts(None));
                stages.record(RateStage::AnonymousBypass(true));
                return Ok(RateLaneSelection {
                    binding,
                    outcome: RateLaneOutcome::NoOverride,
                });
            }
            Err(Limitation::MissingMatcherFact) => {
                stages.record(RateStage::Facts(Some(Limitation::MissingMatcherFact)));
                return Ok(RateLaneSelection {
                    binding,
                    outcome: RateLaneOutcome::Indeterminate(Limitation::MissingMatcherFact),
                });
            }
            Err(_) => return Err(EvaluationError::InternalInvariant),
        };
        stages.record(RateStage::Facts(None));
        stages.record(RateStage::AnonymousBypass(false));
        let principal: &Principal = &effective;
        let selected = self
            .engine
            .policy()
            .rate_limits
            .iter()
            .enumerate()
            .find(|(_, rule)| {
                rule.principal.matches(Some(principal))
                    && method_matches(&rule.methods, method.as_str())
                    && rule
                        .path
                        .as_ref()
                        .is_none_or(|pattern| path_pattern_matches(pattern, path))
            });
        stages.record(RateStage::Overrides(selected.map(|(index, _)| index)));
        Ok(RateLaneSelection {
            binding,
            outcome: match selected {
                Some((index, rule)) => RateLaneOutcome::Override {
                    index,
                    limit: RateLimit {
                        requests_per_second: rule.requests_per_second,
                        burst: rule.burst,
                    },
                },
                None => RateLaneOutcome::NoOverride,
            },
        })
    }

    /// First matching route, over one path identity or an alias pair.
    ///
    /// For a single identity this is prefix matching in source order. For an
    /// alias it is deliberately asymmetric: an **exact** `path_prefix` match on
    /// the request path, and only then a **prefix** match on the canonical
    /// identity. The request path is never prefix-matched.
    ///
    /// That asymmetry is load-bearing. An MCP endpoint mounted under a public
    /// prefix -- `/base/mcp` where a `/base` route grants something weaker --
    /// must not inherit the broad route's permission by prefix. Prefix-matching
    /// the request path would hand `/base/mcp` the `/base` permission and quietly
    /// widen who may reach the MCP endpoint.
    fn match_route(
        &self,
        method: &str,
        path: &str,
        canonical_path: Option<&str>,
        host: Option<&str>,
        host_binding_required: bool,
    ) -> Option<(usize, &RouteRule)> {
        let routes = self.routes();
        let admissible = |route: &RouteRule| {
            method_matches(&route.methods, method)
                && route_host_matches(&route.hosts, host, host_binding_required)
        };
        match canonical_path {
            Some(canonical) => routes
                .iter()
                .enumerate()
                .find(|(_, route)| route.path_prefix == path && admissible(route))
                .or_else(|| {
                    routes.iter().enumerate().find(|(_, route)| {
                        path_prefix_matches(canonical, &route.path_prefix) && admissible(route)
                    })
                }),
            // The existing prefix and method matchers preserve segment
            // boundaries, wildcard methods and case folding.
            None => routes.iter().enumerate().find(|(_, route)| {
                path_prefix_matches(path, &route.path_prefix) && admissible(route)
            }),
        }
    }

    /// The HTTP decision with no typed-matcher fact captured, for a consumer
    /// whose input records none: replay, the analyzer, coverage. The live
    /// adapter calls [`Self::evaluate_with_facts`].
    pub(crate) fn evaluate(
        &self,
        context: &PolicyEvaluationContext,
    ) -> Result<Evaluation, EvaluationError> {
        self.decide(context, &UNCAPTURED_FACTS, &mut NoStages)
    }

    /// [`Self::evaluate_with_facts`], reporting each stage it runs to
    /// `stages`.
    ///
    /// This is the decision code, not a copy of it: `evaluate_with_facts` is
    /// this function with a sink that keeps nothing, so a stage trace can only
    /// ever describe the decision production makes. See [`stages`].
    pub(crate) fn evaluate_with_stages<S: StageSink>(
        &self,
        context: &PolicyEvaluationContext,
        facts: &PolicyFacts,
        stages: &mut S,
    ) -> Result<Evaluation, EvaluationError> {
        self.decide(context, facts, stages)
    }

    /// [`Self::evaluate`] with the facts typed matchers read: the call the
    /// live HTTP adapter makes, with [`Self::serving_facts`]. A direct shadow
    /// rule's observation is part of the same decision, so it is judged by
    /// the same internal roles as the verdict.
    pub(crate) fn evaluate_with_facts(
        &self,
        context: &PolicyEvaluationContext,
        facts: &PolicyFacts,
    ) -> Result<Evaluation, EvaluationError> {
        self.decide(context, facts, &mut NoStages)
    }

    fn decide(
        &self,
        context: &PolicyEvaluationContext,
        facts: &PolicyFacts,
        stages: &mut impl StageSink,
    ) -> Result<Evaluation, EvaluationError> {
        context.validate(self.snapshot)?;
        validate_facts(facts)?;
        let binding = context.binding()?.with_facts(facts);
        let mut missing = if context.method.is_none() {
            Some(Limitation::MissingMethod)
        } else if context.path.is_none() {
            Some(Limitation::MissingPath)
        } else if matches!(context.principal, PrincipalFact::Missing) {
            Some(Limitation::MissingPrincipalFact)
        } else {
            match &context.target {
                HttpTarget::Missing => Some(Limitation::MissingDispatchFact),
                HttpTarget::Contextless | HttpTarget::McpAlias { .. } => None,
                HttpTarget::ProxyDispatch if context.dispatch.is_none() => {
                    Some(Limitation::MissingDispatchFact)
                }
                HttpTarget::ProxyDispatch => None,
            }
        };
        // The internal roles are a fact too: in mapped-role mode one the
        // mappings may be unable to tell.
        let mut effective = None;
        if missing.is_none() {
            match self.judged_principal(&context.principal, facts) {
                Ok(principal) => effective = principal,
                Err(limitation) => missing = Some(limitation),
            }
        }
        stages.record(HttpStage::Facts(missing));
        if let Some(limitation) = missing {
            return Ok(Evaluation::indeterminate(binding, limitation));
        }
        let (Some(method), Some(path)) = (&context.method, &context.path) else {
            return Err(EvaluationError::InternalInvariant);
        };
        let principal = effective.as_deref();

        let dispatch = context.dispatch.as_ref();
        // A selected virtual upstream, which production identifies by the route
        // carrying a bound host. Its presence, not the mere existence of a
        // classified dispatch, is what makes a route's host binding mandatory.
        let required_host = dispatch.and_then(|facts| facts.route_host.as_deref());
        let host_binding_required = required_host.is_some();
        // The host routes are matched against: the selected upstream's when one
        // was chosen, otherwise the request's own.
        let effective_host = match (required_host, &context.request_host) {
            (Some(host), _) => {
                stages.record(HttpStage::RequestHost(HostUse::SelectedUpstream));
                Some(host)
            }
            (None, HostFact::Present(host)) => {
                stages.record(HttpStage::RequestHost(HostUse::Request));
                Some(host.as_str())
            }
            (None, HostFact::Absent) => {
                stages.record(HttpStage::RequestHost(HostUse::Absent));
                None
            }
            (None, HostFact::Missing) => {
                // Only unanswerable when a route could actually turn on it.
                if self.host_qualified_routes {
                    stages.record(HttpStage::RequestHost(HostUse::Missing));
                    return Ok(Evaluation::indeterminate(
                        binding,
                        Limitation::MissingHostFact,
                    ));
                }
                stages.record(HttpStage::RequestHost(HostUse::NotRequired));
                None
            }
        };
        let dispatch_context = match (&context.target, dispatch) {
            (HttpTarget::Contextless | HttpTarget::McpAlias { .. }, _) => {
                RuleDispatchContext::contextless()
            }
            (HttpTarget::ProxyDispatch, Some(facts)) => {
                RuleDispatchContext::classified_with_route_id(
                    facts.route_id.as_deref(),
                    facts.route_host.as_deref(),
                    facts.route_path_prefix.as_deref(),
                    Some(facts.upstream_origin.as_str()),
                )
            }
            _ => return Err(EvaluationError::InternalInvariant),
        };
        // The canonical policy identity, when this request reached an MCP
        // endpoint by another path. Both identities decide together.
        let canonical_path = match &context.target {
            HttpTarget::McpAlias { canonical_path } => Some(canonical_path.as_str()),
            _ => None,
        };

        // Direct rules first. A shadow rule observes and never opens access:
        // when the first match is one, the rest of the policy is asked what
        // it would answer without the shadow rules. Where that answer lets
        // the request through, the shadow stands as the decision, a logical
        // deny that is only observed. Where it refuses, the refusal stands
        // and the shadow is reported beside it as an observation. A selected
        // upstream narrows the deciding rules further, to denies: an allow
        // must not authorize a virtual host.
        let first_direct = match self.match_direct(
            method.as_str(),
            path,
            canonical_path,
            principal,
            dispatch_context,
            false,
            facts,
        ) {
            RuleScan::Matched(decision) => Some(decision),
            RuleScan::NoMatch => None,
            // Which direct rule decides, or which shadow a bound request
            // would record, cannot be told.
            RuleScan::Undetermined { .. } => {
                return Ok(Evaluation::indeterminate(
                    binding,
                    Limitation::MissingMatcherFact,
                ))
            }
        };
        stages.record(HttpStage::DirectRules(first_direct.as_ref().map(
            |decision| DirectMatch {
                rule: decision.rule_index,
                action: DirectAction::from(&decision.action),
            },
        )));
        let shadow_first = first_direct
            .as_ref()
            .is_some_and(|decision| decision.action == RuleAction::Shadow);
        let observation = first_direct.as_ref().and_then(|decision| {
            shadow_first.then_some(RuleReference::Direct(decision.rule_index))
        });
        // The answer a first-matching shadow gives in place of one that lets
        // the request through. A bound request keeps the answer of the rule
        // or route that decided, with the observation beside it, as before.
        let finish = |logical, effect, reason, matched| match observation {
            Some(shadow) if !host_binding_required && effect != PolicyEffect::Block => {
                Evaluation::complete(
                    binding,
                    LogicalDecision::Deny,
                    PolicyEffect::Observe,
                    Reason::MatchedRule,
                    Some(shadow),
                    None,
                )
            }
            _ => Evaluation::complete(binding, logical, effect, reason, matched, observation),
        };
        let deciding_direct = if host_binding_required {
            let deny = match self.match_direct(
                method.as_str(),
                path,
                canonical_path,
                principal,
                dispatch_context,
                true,
                facts,
            ) {
                RuleScan::Matched(decision) => Some(decision),
                RuleScan::NoMatch => None,
                RuleScan::Undetermined { .. } => {
                    return Ok(Evaluation::indeterminate(
                        binding,
                        Limitation::MissingMatcherFact,
                    ))
                }
            };
            stages.record(HttpStage::UpstreamBinding(UpstreamBinding::DenyOnly(
                deny.as_ref().map(|decision| decision.rule_index),
            )));
            deny
        } else {
            stages.record(HttpStage::UpstreamBinding(UpstreamBinding::NotSelected));
            if shadow_first {
                let enforced = match self.match_enforced(
                    method.as_str(),
                    path,
                    canonical_path,
                    principal,
                    dispatch_context,
                    facts,
                ) {
                    RuleScan::Matched(decision) => Some(decision),
                    RuleScan::NoMatch => None,
                    RuleScan::Undetermined { .. } => {
                        return Ok(Evaluation::indeterminate(
                            binding,
                            Limitation::MissingMatcherFact,
                        ))
                    }
                };
                stages.record(HttpStage::EnforcedRules(enforced.as_ref().map(
                    |decision| DirectMatch {
                        rule: decision.rule_index,
                        action: DirectAction::from(&decision.action),
                    },
                )));
                enforced
            } else {
                first_direct
            }
        };
        if let Some(decision) = deciding_direct {
            let (logical, effect) = match decision.action {
                RuleAction::Allow => (LogicalDecision::Allow, PolicyEffect::Allow),
                RuleAction::Deny => (LogicalDecision::Deny, PolicyEffect::Block),
                // Neither scan that decides returns a shadow.
                RuleAction::Shadow => return Err(EvaluationError::InternalInvariant),
            };
            return Ok(finish(
                logical,
                effect,
                Reason::MatchedRule,
                Some(RuleReference::Direct(decision.rule_index)),
            ));
        }
        let policy = self.engine.policy();
        if let Some((index, route)) = self.match_route(
            method.as_str(),
            path,
            canonical_path,
            effective_host,
            host_binding_required,
        ) {
            let allowed = principal.is_some_and(|principal| {
                self.engine
                    .principal_has_permission(principal, &route.permission)
            });
            let reason = if allowed {
                Reason::MatchedRule
            } else if principal.is_some() {
                Reason::MissingPermission
            } else {
                Reason::MissingPrincipal
            };
            let mode = route.enforcement_mode.unwrap_or(policy.enforcement_mode);
            stages.record(HttpStage::Routes(Some(RouteMatch {
                route: index,
                permission: if allowed {
                    PermissionCheck::Granted
                } else if principal.is_some() {
                    PermissionCheck::Missing
                } else {
                    PermissionCheck::NoPrincipal
                },
                mode,
                mode_inherited: route.enforcement_mode.is_none(),
            })));
            return Ok(finish(
                if allowed {
                    LogicalDecision::Allow
                } else {
                    LogicalDecision::Deny
                },
                effect(allowed, mode),
                reason,
                Some(RuleReference::Route(index)),
            ));
        }
        stages.record(HttpStage::Routes(None));
        // A selected upstream that no host-bound route authorizes is refused
        // outright. The policy default does not apply and shadow enforcement
        // does not soften it: `default_action: allow` must not become blanket
        // authorization for every virtual host the gateway can reach, and a
        // gateway in shadow mode must not forward to one on that basis.
        if host_binding_required {
            stages.record(HttpStage::HostPolicyRequired);
            return Ok(Evaluation::complete(
                binding,
                LogicalDecision::Deny,
                PolicyEffect::Block,
                Reason::HostPolicyRequired,
                None,
                observation,
            ));
        }
        let allowed = policy.default_action == DefaultAction::Allow;
        stages.record(HttpStage::Default(DefaultMatch {
            allow: allowed,
            mode: policy.enforcement_mode,
        }));
        Ok(finish(
            if allowed {
                LogicalDecision::Allow
            } else {
                LogicalDecision::Deny
            },
            effect(allowed, policy.enforcement_mode),
            if allowed {
                Reason::DefaultAllow
            } else {
                Reason::DefaultDeny
            },
            None,
        ))
    }
}

/// Whether a route's host binding admits this request.
///
/// An unbound route serves any host, but only while no virtual upstream was
/// selected: once one is, an unbound route can no longer authorize it. Bound
/// routes compare ASCII-case-insensitively, matching how hosts are compared
/// everywhere else.
fn route_host_matches(
    hosts: &[String],
    request_host: Option<&str>,
    binding_required: bool,
) -> bool {
    if hosts.is_empty() {
        return !binding_required;
    }
    request_host.is_some_and(|request_host| {
        hosts
            .iter()
            .any(|host| host.eq_ignore_ascii_case(request_host))
    })
}

fn effect(allowed: bool, mode: EnforcementMode) -> PolicyEffect {
    if allowed {
        PolicyEffect::Allow
    } else if mode == EnforcementMode::Shadow {
        PolicyEffect::Observe
    } else {
        PolicyEffect::Block
    }
}

/// A policy-only projection. Never retain email, organization, scopes,
/// verified claims, session ID, credential material, token claims, or a
/// reference to the original principal: the verified identity facts a typed
/// matcher reads travel as [`PolicyFacts`] instead.
#[derive(Clone)]
pub(crate) struct PrincipalIdentity(Principal);

impl PrincipalIdentity {
    pub(crate) fn from_principal(principal: &Principal) -> Self {
        Self(Principal {
            user_id: principal.user_id.clone(),
            issuer: principal.issuer.clone(),
            roles: principal.roles.clone(),
            auth_method: principal.auth_method.clone(),
            email: None,
            org_id: None,
            session_id: String::new(),
            scopes: None,
            verified_claims: Vec::new(),
        })
    }
}

#[derive(Clone)]
pub(crate) enum PrincipalFact {
    /// Never captured. Live HTTP admission always supplies the fact; the tool
    /// lane's composite enablement supplies this, because a leaf run under an
    /// admitted composite grant is judged by its enable bit alone.
    Missing,
    Anonymous,
    Authenticated(PrincipalIdentity),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HttpTarget {
    /// Routing was never classified for this request, so a dispatch-scoped rule
    /// would silently not apply. Unanswerable rather than answered permissively.
    Missing,
    Contextless,
    ProxyDispatch,
    /// An MCP endpoint reached by a path that is not its canonical policy
    /// identity. Both identities decide together; see [`AliasPrecedence`].
    ///
    /// The canonical path lives in the variant so that naming this target
    /// without supplying the second identity is not expressible. A separate
    /// optional field would be meaningful for exactly one target, which is the
    /// shape a later caller forgets to populate.
    McpAlias {
        canonical_path: String,
    },
}

/// The request host, distinguishing "no `Host` header" from "never captured".
///
/// Collapsing the two would let an uncaptured host be answered as though the
/// request had none, which for a host-qualified route is the difference between
/// no match and an unanswerable question.
///
/// The HTTP adapter always captures the host, so it never supplies `Missing`.
/// The rate adapter does, because rate selection does not read the host: it
/// states that the fact was not captured rather than claim the request had none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HostFact {
    Missing,
    Absent,
    Present(String),
}

/// Trusted routing facts established before policy evaluation.
///
/// Every field is supplied by the caller. The kernel resolves nothing: it does
/// not parse an origin, consult routing tables, or select an upstream.
///
/// The shape mirrors `ProxyRouteObservationContext`, which is the single place
/// production establishes these, deliberately closely. Two earlier differences
/// both turned out to be ways to fail open:
///
/// - A separate `required_host` field. Production derives the required host from
///   `route_host` alone -- `authorization_context()` yields one exactly when
///   `route_host` is set -- so carrying it twice let a caller supply the route
///   host without it, leaving host binding unenforced and a broad allow or a
///   permissive default free to authorize a virtual upstream. The host binding
///   is now derived here too, so the two cannot disagree.
/// - An optional `upstream_origin`. A classified dispatch always has one, and
///   making it optional created a dispatch with no identity at all, which
///   `kind: contextless` rules match -- so a contextless-only allow could
///   authorize what the caller labeled a proxy dispatch. It is required, as it
///   is in production.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DispatchFacts {
    pub(crate) route_id: Option<String>,
    /// The route's bound host. Its presence is what makes a virtual upstream
    /// selected, and therefore a route's own host binding mandatory.
    pub(crate) route_host: Option<String>,
    pub(crate) route_path_prefix: Option<String>,
    pub(crate) upstream_origin: String,
}

#[derive(Clone)]
pub(crate) struct PolicyEvaluationContext {
    pub(crate) version: u16,
    pub(crate) snapshot: ResourceSnapshot,
    pub(crate) method: Option<Method>,
    /// Exact already-separated URI path; never query, fragment or full URL.
    pub(crate) path: Option<String>,
    pub(crate) principal: PrincipalFact,
    pub(crate) target: HttpTarget,
    /// Host header value without port, as the routing lane compares it.
    pub(crate) request_host: HostFact,
    /// Required when `target` is [`HttpTarget::ProxyDispatch`], and rejected on
    /// any other target rather than ignored: facts that would change the answer
    /// must never be silently discarded because a tag disagrees with them.
    pub(crate) dispatch: Option<DispatchFacts>,
}

impl fmt::Debug for PolicyEvaluationContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PolicyEvaluationContext")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EvaluationError {
    UnsupportedContextVersion,
    SnapshotMismatch,
    MalformedPath,
    ContextTooLarge,
    InvalidPrincipal,
    InvalidHost,
    InconsistentContext,
    InternalInvariant,
    TraceEncoding,
    #[cfg_attr(
        all(not(test), feature = "postgres"),
        expect(
            dead_code,
            reason = "offline compilation and trace reuse remain outside the live HTTP adapter"
        )
    )]
    TraceTooLarge,
}

impl PolicyEvaluationContext {
    fn validate(&self, expected: ResourceSnapshot) -> Result<(), EvaluationError> {
        if self.version != CONTEXT_VERSION {
            return Err(EvaluationError::UnsupportedContextVersion);
        }
        if self.snapshot != expected {
            return Err(EvaluationError::SnapshotMismatch);
        }
        if let Some(path) = &self.path {
            validate_path(path)?;
        }
        // The canonical identity is a path that decides, matched against direct
        // rules and routes exactly as the request path is, so it is checked
        // exactly as the request path is. Validating only the first identity
        // would let a malformed or oversized second one reach matching, produce
        // a complete decision -- an allow, under a permissive default -- and
        // escape the bound the context size limit exists to impose.
        if let HttpTarget::McpAlias { canonical_path } = &self.target {
            validate_path(canonical_path)?;
        }
        // The bounds below are the ones request admission and authentication
        // enforce (`request_bounds`, `auth::principal`), read from the same
        // constants and predicates, so a request the gateway served cannot
        // reach these arms. They stay here because the kernel is pure: it
        // states its own work limit rather than trusting a caller to have
        // applied one.
        if self
            .method
            .as_ref()
            .is_some_and(|method| method.as_str().len() > MAX_REQUEST_METHOD_BYTES)
        {
            return Err(EvaluationError::ContextTooLarge);
        }
        if let PrincipalFact::Authenticated(identity) = &self.principal {
            if let Err(problem) = identity.0.check_shape() {
                return Err(if problem.is_size() {
                    EvaluationError::ContextTooLarge
                } else {
                    EvaluationError::InvalidPrincipal
                });
            }
        }
        if let HostFact::Present(host) = &self.request_host {
            if host.len() > MAX_REQUEST_HOST_BYTES {
                return Err(EvaluationError::ContextTooLarge);
            }
            if !is_bare_host(host) {
                return Err(EvaluationError::InvalidHost);
            }
        }
        if let Some(facts) = &self.dispatch {
            // Dispatch facts on a target that does not evaluate them would be
            // read by one and ignored by the other, and `route_host` is exactly
            // the fact whose loss turns a refusal into an allow.
            if self.target != HttpTarget::ProxyDispatch {
                return Err(EvaluationError::InconsistentContext);
            }
            for value in [
                facts.route_id.as_deref(),
                facts.route_host.as_deref(),
                facts.route_path_prefix.as_deref(),
                Some(facts.upstream_origin.as_str()),
            ]
            .into_iter()
            .flatten()
            {
                if value.len() > MAX_DISPATCH_FACT_BYTES {
                    return Err(EvaluationError::ContextTooLarge);
                }
            }
            // A classified dispatch always has an origin; an empty one would
            // leave it with no identity, which `kind: contextless` rules match.
            if facts.upstream_origin.is_empty() {
                return Err(EvaluationError::InconsistentContext);
            }
            if facts
                .route_host
                .as_ref()
                .is_some_and(|host| !is_bare_host(host))
            {
                return Err(EvaluationError::InvalidHost);
            }
        }
        Ok(())
    }

    fn binding(&self) -> Result<InputBinding, EvaluationError> {
        let principal = match &self.principal {
            PrincipalFact::Missing => ("missing", None),
            PrincipalFact::Anonymous => ("anonymous", None),
            PrincipalFact::Authenticated(identity) => {
                let principal = &identity.0;
                let method = match principal.auth_method {
                    AuthMethod::Cookie => "cookie",
                    AuthMethod::Bearer => "bearer",
                    AuthMethod::ServiceToken => "service_token",
                    AuthMethod::ClientCertificate => "client_certificate",
                };
                (
                    "authenticated",
                    Some((
                        &principal.user_id,
                        &principal.issuer,
                        &principal.roles,
                        method,
                    )),
                )
            }
        };
        let host = match &self.request_host {
            HostFact::Missing => ("missing", None),
            HostFact::Absent => ("absent", None),
            HostFact::Present(host) => ("present", Some(host)),
        };
        // Every routing fact binds the result. A dispatch that differs in any
        // field is a different question, so a prior answer cannot be reused.
        let dispatch = self.dispatch.as_ref().map(|facts| {
            (
                &facts.route_id,
                &facts.route_host,
                &facts.route_path_prefix,
                &facts.upstream_origin,
            )
        });
        let bytes = serde_json::to_vec(&(
            self.version,
            &self.target,
            self.method.as_ref().map(Method::as_str),
            &self.path,
            principal,
            host,
            dispatch,
        ))
        .map_err(|_| EvaluationError::TraceEncoding)?;
        Ok(InputBinding {
            snapshot: self.snapshot,
            context_digest: framed_digest(
                "context",
                "application/json",
                &CONTEXT_VERSION.to_string(),
                &bytes,
            ),
            facts: FactsUse::Uncaptured,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
struct InputBinding {
    snapshot: ResourceSnapshot,
    context_digest: [u8; 32],
    /// Whether the answer was given with typed-matcher facts. Absent from the
    /// trace when none was captured, so a trace without them is unchanged.
    #[serde(skip_serializing_if = "FactsUse::is_uncaptured")]
    facts: FactsUse,
}

impl InputBinding {
    /// This binding, marked as given with `facts`. An answer given with
    /// captured facts is never reusable: its values are not part of the
    /// context a later question is compared by, and binding them by digest
    /// would put a dictionary-searchable hash of each in the trace.
    fn with_facts(mut self, facts: &PolicyFacts) -> Self {
        self.facts = FactsUse::of(facts);
        self
    }
}

/// Whether an answer read typed-matcher facts the caller captured.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FactsUse {
    Uncaptured,
    Captured,
}

impl FactsUse {
    pub(crate) fn of(facts: &PolicyFacts) -> Self {
        if facts.any_captured() {
            Self::Captured
        } else {
            Self::Uncaptured
        }
    }

    pub(crate) fn is_uncaptured(&self) -> bool {
        *self == Self::Uncaptured
    }
}

/// Refuses facts past the work bounds every lane states for itself, as it
/// does for the context. The organization is held to the bound a subject is,
/// header and query entries to bounds no request the gateway admits exceeds,
/// scopes and claims to the bounds authentication captures them within, and
/// tool arguments -- already reduced to the scalars conditions read -- to
/// the same entry and value bounds, nested no deeper than a condition's
/// pointer reaches.
pub(crate) fn validate_facts(facts: &PolicyFacts) -> Result<(), EvaluationError> {
    use crate::auth::principal::{
        MAX_PRINCIPAL_SCOPES, MAX_PRINCIPAL_SCOPE_BYTES, MAX_VERIFIED_CLAIMS,
        MAX_VERIFIED_CLAIM_NAME_BYTES, MAX_VERIFIED_CLAIM_VALUES, MAX_VERIFIED_CLAIM_VALUE_BYTES,
    };
    use crate::rbac::conditions::Fact;

    if let Fact::Captured(Some(organization)) = &facts.organization {
        if organization.len() > MAX_FACT_VALUE_BYTES {
            return Err(EvaluationError::ContextTooLarge);
        }
    }
    if let Fact::Captured(scopes) = &facts.scopes {
        if scopes.len() > MAX_PRINCIPAL_SCOPES
            || scopes
                .iter()
                .any(|scope| scope.len() > MAX_PRINCIPAL_SCOPE_BYTES)
        {
            return Err(EvaluationError::ContextTooLarge);
        }
    }
    if let Fact::Captured(claims) = &facts.claims {
        if claims.len() > MAX_VERIFIED_CLAIMS
            || claims.iter().any(|claim| {
                claim.name.len() > MAX_VERIFIED_CLAIM_NAME_BYTES
                    || claim.values.len() > MAX_VERIFIED_CLAIM_VALUES
                    || claim.values.iter().any(|value| {
                        value
                            .as_str()
                            .is_some_and(|text| text.len() > MAX_VERIFIED_CLAIM_VALUE_BYTES)
                    })
            })
        {
            return Err(EvaluationError::ContextTooLarge);
        }
        // Authentication captures strings, booleans and numbers only; a fact
        // that holds anything else was not one it could have captured.
        if claims.iter().any(|claim| {
            claim
                .values
                .iter()
                .any(|value| !(value.is_string() || value.is_boolean() || value.is_number()))
        }) {
            return Err(EvaluationError::InvalidPrincipal);
        }
    }
    for entries in [&facts.headers, &facts.query] {
        if let Fact::Captured(entries) = entries {
            if entries.len() > MAX_FACT_ENTRIES
                || entries.iter().any(|(name, value)| {
                    name.len() > MAX_FACT_NAME_BYTES || value.len() > MAX_FACT_VALUE_BYTES
                })
            {
                return Err(EvaluationError::ContextTooLarge);
            }
        }
    }
    if let Fact::Captured(arguments) = &facts.tool_arguments {
        let mut scalars = 0;
        if !arguments_within_bounds(arguments, 0, &mut scalars) {
            return Err(EvaluationError::ContextTooLarge);
        }
    }
    Ok(())
}

/// Whether `value`, `depth` objects below the argument root, stays within
/// the tool-argument fact bounds, counting its scalars into `scalars`.
fn arguments_within_bounds(value: &Value, depth: usize, scalars: &mut usize) -> bool {
    match value {
        Value::Object(members) => {
            depth < crate::rbac::conditions::MAX_TOOL_ARGUMENT_POINTER_TOKENS
                && members.iter().all(|(name, member)| {
                    name.len() <= MAX_FACT_NAME_BYTES
                        && arguments_within_bounds(member, depth + 1, scalars)
                })
        }
        Value::Array(_) => false,
        Value::String(text) => {
            *scalars += 1;
            text.len() <= MAX_FACT_VALUE_BYTES && *scalars <= MAX_FACT_ENTRIES
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {
            *scalars += 1;
            *scalars <= MAX_FACT_ENTRIES
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LogicalDecision {
    Allow,
    Deny,
    Indeterminate,
}

/// Effect within this logical lane only. Allow/Observe never promise forwarding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PolicyEffect {
    Allow,
    Block,
    Observe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RuleReference {
    Direct(usize),
    Route(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reason {
    MatchedRule,
    MissingPermission,
    MissingPrincipal,
    DefaultAllow,
    DefaultDeny,
    /// A virtual upstream was selected and no host-bound route authorized it.
    HostPolicyRequired,
    Incomplete,
}

impl Reason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::MatchedRule => "matched_rule",
            Self::MissingPermission => "missing_permission",
            Self::MissingPrincipal => "missing_principal",
            Self::DefaultAllow => "default_allow",
            Self::DefaultDeny => "default_deny",
            Self::HostPolicyRequired => "host_policy_required",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Why an evaluation could not complete, as a stable code.
///
/// Every variant now shares the `Missing` prefix, because every one of them is a
/// fact that was not supplied -- the kernel has no "unsupported" limitation left
/// to report since every target is evaluated. The names are not free to change:
/// they serialize into the trace as the stable limitation codes ADR-0004
/// requires, so dropping the prefix to satisfy a naming lint would edit a
/// published contract for cosmetic reasons.
#[allow(
    clippy::enum_variant_names,
    reason = "variant names are the stable limitation codes in the trace"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Limitation {
    MissingMethod,
    MissingPath,
    MissingPrincipalFact,
    MissingDispatchFact,
    MissingHostFact,
    /// A fact an identity mapping or a rule condition reads was not
    /// captured, and the answer turns on it.
    MissingMatcherFact,
}

pub(crate) const NOT_EVALUATED: &[&str] = &[
    "authentication",
    "csrf",
    "request_admission",
    "management_permissions",
    "mcp",
    "tools",
    "rate_selection",
    "mutable_capacity",
    "egress",
    "dns",
    "transport",
    "upstream_execution",
    "live_revision_freshness",
    "gateway_build_identity",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Evaluation {
    binding: InputBinding,
    domain: &'static str,
    not_evaluated: &'static [&'static str],
    logical: LogicalDecision,
    effect: PolicyEffect,
    reason: Reason,
    matched: Option<RuleReference>,
    /// A shadow rule that matched first and did not decide, because the rest
    /// of the policy refused the request or a selected upstream narrowed the
    /// rules to denies. Separate from `matched`, which is what decided.
    observation: Option<RuleReference>,
    /// Complete only for the named HTTP routing policy domain.
    complete: bool,
    limitation: Option<Limitation>,
}

impl Evaluation {
    pub(crate) fn logical(&self) -> LogicalDecision {
        self.logical
    }

    pub(crate) fn effect(&self) -> PolicyEffect {
        self.effect
    }

    pub(crate) fn reason(&self) -> Reason {
        self.reason
    }

    pub(crate) fn matched(&self) -> Option<RuleReference> {
        self.matched
    }

    /// The would-deny observation this evaluation also produced, if any. An
    /// adapter that ignores it loses telemetry the live path records today.
    pub(crate) fn observation(&self) -> Option<RuleReference> {
        self.observation
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.complete
    }

    pub(crate) fn limitation(&self) -> Option<Limitation> {
        self.limitation
    }

    /// This answer with its reason and references replaced, for a test that
    /// reaches an adapter's guards against a reference the kernel never
    /// returns. The binding, completeness and effect are kept, so it is still
    /// a complete answer to the question that was asked.
    #[cfg(test)]
    pub(crate) fn crafted(
        mut self,
        reason: Reason,
        matched: Option<RuleReference>,
        observation: Option<RuleReference>,
    ) -> Self {
        self.reason = reason;
        self.matched = matched;
        self.observation = observation;
        self
    }

    fn complete(
        binding: InputBinding,
        logical: LogicalDecision,
        effect: PolicyEffect,
        reason: Reason,
        matched: Option<RuleReference>,
        observation: Option<RuleReference>,
    ) -> Self {
        Self {
            binding,
            domain: HTTP_DOMAIN,
            not_evaluated: NOT_EVALUATED,
            logical,
            effect,
            reason,
            matched,
            observation,
            complete: true,
            limitation: None,
        }
    }

    fn indeterminate(binding: InputBinding, limitation: Limitation) -> Self {
        Self {
            binding,
            domain: HTTP_DOMAIN,
            not_evaluated: NOT_EVALUATED,
            logical: LogicalDecision::Indeterminate,
            effect: PolicyEffect::Block,
            reason: Reason::Incomplete,
            matched: None,
            observation: None,
            complete: false,
            limitation: Some(limitation),
        }
    }

    /// Fixed-schema JSON trace: only bounded enums, ordinals, digests and numeric
    /// revisions. No authored IDs, permissions, paths or identity values escape.
    /// This deterministic encoding is not the future policy semantic/JCS digest.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "offline compilation and trace reuse remain outside the live HTTP adapter"
        )
    )]
    pub(crate) fn canonical_trace_bytes(&self) -> Result<Vec<u8>, EvaluationError> {
        let bytes = serde_json::to_vec(self).map_err(|_| EvaluationError::TraceEncoding)?;
        if bytes.len() > MAX_TRACE_BYTES {
            return Err(EvaluationError::TraceTooLarge);
        }
        Ok(bytes)
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "offline compilation and trace reuse remain outside the live HTTP adapter"
        )
    )]
    pub(crate) fn reusable_for(&self, context: &PolicyEvaluationContext) -> bool {
        self.complete
            && context.validate(self.binding.snapshot).is_ok()
            && context
                .binding()
                .is_ok_and(|binding| binding == self.binding)
    }
}

/// Rejects a path that is not an exact, already-separated request path.
///
/// Shared by every path identity in a context. A check that covered only the
/// first one would be a check the others are missing, and each of them decides.
pub(crate) fn validate_path(path: &str) -> Result<(), EvaluationError> {
    if path.len() > MAX_REQUEST_PATH_BYTES {
        return Err(EvaluationError::ContextTooLarge);
    }
    if !path.starts_with('/')
        || path.contains(['?', '#'])
        || path.bytes().any(|byte| byte <= b' ' || byte == 127)
        // The one spelling an opted-in route produces (ADR-0012) is a path
        // like any other here; every other escape is still malformed.
        || !is_canonical_encoded_path(path)
    {
        return Err(EvaluationError::MalformedPath);
    }
    Ok(())
}

/// Rejects an authority that cannot be a real watermark.
///
/// Shared by both constructors on purpose: a revision check that lives in only
/// one of them is a revision check the other path is missing.
fn validate_authority(authority: PolicyAuthority) -> Result<(), CompileError> {
    match authority {
        PolicyAuthority::PostgreSql { security_revision } if security_revision < 0 => {
            Err(CompileError::InvalidRevision)
        }
        _ => Ok(()),
    }
}

/// Digest over a deterministic encoding of an already-validated policy.
///
/// `Policy::roles` is a `HashMap`, so serializing it straight to JSON gives a
/// different byte string per process and a digest that identifies nothing. Object
/// keys are therefore sorted explicitly rather than trusting `serde_json::Map` to
/// be ordered -- it is a `BTreeMap` only while nothing in the dependency graph
/// turns on `preserve_order`, which is a feature-unification accident away from
/// being false and would fail silently if it happened.
///
/// This is deterministic, not canonical in the ADR's sense: key order here is
/// byte-wise UTF-8 where JCS mandates UTF-16 code units, and numbers defer to
/// serde_json rather than ECMAScript shortest-representation. Both differences are
/// reachable with operator-authored keys, so this cannot be relabelled JCS later
/// by adding a validation step -- it is a different algorithm, which is why it
/// carries its own frame kind.
fn validated_policy_digest(policy: &Policy) -> [u8; 32] {
    let mut payload = Vec::new();
    match serde_json::to_value(policy) {
        Ok(value) => write_canonical(&value, &mut payload),
        // A policy that will not serialize cannot be given a stable identity, and
        // a constant would make two different policies share one. Make the digest
        // unique to this failure instead, so nothing can be reused across it.
        Err(error) => {
            payload.extend_from_slice(b"unserializable\0");
            payload.extend_from_slice(error.to_string().as_bytes());
        }
    }
    framed_digest(
        VALIDATED_POLICY_DIGEST_KIND,
        "application/json",
        "0.1.0",
        &payload,
    )
}

/// Writes `value` with object keys in sorted order.
fn write_canonical(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Object(map) => {
            out.push(b'{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_json_scalar(&Value::String((*key).clone()), out);
                out.push(b':');
                match map.get(*key) {
                    Some(member) => write_canonical(member, out),
                    // Unreachable: the key came from this map.
                    None => out.extend_from_slice(b"null"),
                }
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_canonical(item, out);
            }
            out.push(b']');
        }
        scalar => write_json_scalar(scalar, out),
    }
}

fn write_json_scalar(value: &Value, out: &mut Vec<u8>) {
    match serde_json::to_string(value) {
        Ok(text) => out.extend_from_slice(text.as_bytes()),
        // Scalars do not fail to serialize; a marker still keeps the digest
        // defined rather than silently dropping a field.
        Err(_) => out.extend_from_slice(b"\"\\u0000unencodable\""),
    }
}

pub(crate) fn framed_digest(
    kind: &str,
    media_type: &str,
    version: &str,
    payload: &[u8],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"GGDIGEST\0");
    for part in [
        kind.as_bytes(),
        media_type.as_bytes(),
        version.as_bytes(),
        payload,
    ] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part);
    }
    digest.finalize().into()
}

/// Which configured rate-limit override governs a request, and the limit it
/// declares.
///
/// Selection only. The limiter, its token buckets, their capacity and every
/// decision about whether *this* request fits within the limit stay where they
/// are: those are mutable state, and ADR-0004 puts dynamic rate capacity outside
/// the pure verdict. A selection is a statement about policy, not about whether
/// a request will be admitted -- `NOT_EVALUATED` keeps listing `mutable_capacity`
/// for exactly that reason.
/// It carries its input binding for the same reason [`Evaluation`] does. A bare
/// index and a pair of numbers are indistinguishable from the same index and
/// numbers produced under a replacement policy, so a selection retained or
/// serialized across a reload could be applied with stale rates and nothing in
/// the value would say so. Validating the context before producing the value
/// protects the production of it, not its later use.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub(crate) struct RateLaneSelection {
    binding: InputBinding,
    outcome: RateLaneOutcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RateLaneOutcome {
    /// No configured override governs this request: either none matched, or the
    /// caller is anonymous and the live path never consults an override for one.
    NoOverride,
    Override {
        /// First match in source order.
        index: usize,
        /// What that override declares. Policy data, not a live budget.
        limit: RateLimit,
    },
    /// A fact this lane matches on was not supplied. Not an evaluator error:
    /// replay over retained data is routinely missing facts, and failing the run
    /// would turn "we did not record that" into "the analysis is broken".
    Indeterminate(Limitation),
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub(crate) struct RateLimit {
    requests_per_second: f64,
    burst: u32,
}

impl RateLaneSelection {
    /// The selection's answer. The live rate adapter matches on this, and on
    /// nothing narrower, so a variant added here is a decision it must make.
    pub(crate) fn outcome(&self) -> RateLaneOutcome {
        self.outcome
    }

    /// The override index, for a selection that found one. The policy
    /// analyzer reads a selection this way; the live rate adapter matches on
    /// its outcome.
    pub(crate) fn matched(&self) -> Option<usize> {
        match self.outcome {
            RateLaneOutcome::Override { index, .. } => Some(index),
            _ => None,
        }
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "offline analysis reads a selection this way; the live rate adapter matches on its outcome"
        )
    )]
    pub(crate) fn limit(&self) -> Option<RateLimit> {
        match self.outcome {
            RateLaneOutcome::Override { limit, .. } => Some(limit),
            _ => None,
        }
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "offline analysis reads a selection this way; the live rate adapter matches on its outcome"
        )
    )]
    pub(crate) fn limitation(&self) -> Option<Limitation> {
        match self.outcome {
            RateLaneOutcome::Indeterminate(limitation) => Some(limitation),
            _ => None,
        }
    }

    /// Whether this selection may be applied to `context`.
    ///
    /// An indeterminate selection is never reusable: it is the absence of an
    /// answer, and reusing it would hand a caller a stale "no lane" where the
    /// facts may since have arrived.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "trace reuse remains outside the live rate adapter, which selects afresh for every request"
        )
    )]
    pub(crate) fn reusable_for(&self, context: &PolicyEvaluationContext) -> bool {
        !matches!(self.outcome, RateLaneOutcome::Indeterminate(_))
            && context.validate(self.binding.snapshot).is_ok()
            && context
                .binding()
                .is_ok_and(|binding| binding == self.binding)
    }
}

impl RateLimit {
    pub(crate) fn requests_per_second(&self) -> f64 {
        self.requests_per_second
    }

    pub(crate) fn burst(&self) -> u32 {
        self.burst
    }
}
