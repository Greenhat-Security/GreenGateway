//! The `policy-tests.v1` document: a strict, exact-version list of synthetic
//! cases, each a typed hypothetical input and an expectation.
//!
//! The parser reads a `serde_json::Value` by hand rather than through derived
//! deserializers so that every refusal is a [`Diagnostic`] with a stable code
//! and a JSON Pointer, and so that no refusal ever echoes an input value: a
//! serde error message quotes the offending value, and a fixture value is
//! exactly what must not reach a log, an error body or an audit record.
//!
//! What a case can say is deliberately narrow. Identity is a typed set of
//! policy facts -- subject, issuer, roles, authentication method and the
//! organization, OAuth scopes and allowlisted claims authentication verified
//! -- and never a token, cookie or credential: there is no field to put one
//! in, and a member named like one is refused with its own code rather than
//! as an ordinary typo. The request facts a rule condition reads -- source
//! address, headers, query parameters, the evaluation instant and a tool
//! invocation's arguments -- are an optional typed `facts` member, whose
//! header and query names are held to the same rule conditions are: a name
//! that can carry a credential, an identity or hop-by-hop routing is refused
//! with `forbidden_field`. No fact value, an argument least of all, is ever
//! quoted back.

use std::net::IpAddr;

use http::{HeaderName, Method};
use serde::Serialize;
use serde_json::{Map, Value};
use url::Url;

use crate::{
    auth::{
        claims::{is_scope_token, is_verified_claim_text, verified_claim_name_problem},
        principal::{
            canonical_issuer, check_principal_shape, MAX_PRINCIPAL_ISSUER_BYTES,
            MAX_PRINCIPAL_SCOPES, MAX_VERIFIED_CLAIMS, MAX_VERIFIED_CLAIM_VALUES,
        },
        AuthMethod, Principal, VerifiedClaim,
    },
    canonical_json,
    policy_eval::{
        tools::{validate_rendered_http_path, ToolOperation},
        validate_path, DispatchFacts, LogicalDecision, PolicyEffect, Reason, MAX_FACT_ENTRIES,
        MAX_FACT_NAME_BYTES, MAX_FACT_VALUE_BYTES,
    },
    rbac::conditions::{
        header_name_is_readable, parse_utc_instant, query_name_is_readable,
        MAX_TOOL_ARGUMENT_POINTER_TOKENS,
    },
    rbac::rule::{
        AUTH_METHOD_BEARER_TOKEN, AUTH_METHOD_CLIENT_CERTIFICATE, AUTH_METHOD_SERVICE_TOKEN,
        AUTH_METHOD_SESSION_COOKIE,
    },
    request_bounds::{
        MAX_DISPATCH_FACT_BYTES, MAX_REQUEST_HOST_BYTES, MAX_REQUEST_METHOD_BYTES,
        MAX_TOOL_NAME_BYTES,
    },
    upstream_route::is_bare_host,
};

/// The only schema version this parser implements. Exact dispatch: a later
/// version is refused, never read as this one.
pub(crate) const SUITE_SCHEMA_VERSION: &str = "policy-tests.v1";
/// The media type the suite digest is framed with.
pub(crate) const SUITE_MEDIA_TYPE: &str = "application/vnd.greengateway.policy-tests+json";
/// Most cases one suite may declare. Each is one evaluator call, so this and
/// the request-body limit together bound the work of one run.
pub(crate) const MAX_CASES: usize = 512;
/// Longest case identifier, in bytes.
pub(crate) const MAX_CASE_ID_BYTES: usize = 128;
/// Longest suite or case description, in bytes.
pub(crate) const MAX_DESCRIPTION_BYTES: usize = 1024;
/// Most diagnostics one refusal reports; the rest are summarized as truncated.
pub(crate) const MAX_DIAGNOSTICS: usize = 64;
/// Largest route or rate-override position an expectation may name: far
/// beyond any realistic policy, and small enough that it is never a lossy
/// number on any platform or in any JSON reader.
pub(crate) const MAX_EXPECTED_INDEX: u64 = 1 << 20;
/// Longest member name a diagnostic pointer repeats; a longer one is
/// described instead of quoted.
const MAX_POINTER_MEMBER_BYTES: usize = 64;
/// Most steps one isolated rate sequence may take. Each step is one bucket
/// check, and each is reported, so this bounds both the work and the result.
pub(crate) const MAX_RATE_SEQUENCE_STEPS: usize = 64;
/// Latest virtual instant a rate sequence may name, in milliseconds since its
/// origin: one day, far past any refill a burst could need, and an exact
/// number in every JSON reader.
pub(crate) const MAX_VIRTUAL_MS: u64 = 86_400_000;
/// Most hypothetical addresses one egress case may supply.
pub(crate) const MAX_HYPOTHETICAL_ADDRESSES: usize = 16;
/// Longest hypothetical address, in bytes: room for any IPv6 socket address.
const MAX_ADDRESS_BYTES: usize = 64;
/// Longest destination scheme an egress case may state, in bytes.
const MAX_SCHEME_BYTES: usize = 32;

/// Member names that only a credential would be filed under. A case has no
/// such field, so these are already unknown; naming them separately tells the
/// author that the problem is what they tried to supply, not a typo.
const FORBIDDEN_MEMBERS: &[&str] = &[
    "access_token",
    "api_key",
    "apikey",
    "authorization",
    "bearer",
    "client_secret",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "headers",
    "id_token",
    "jwt",
    "password",
    "refresh_token",
    "secret",
    "session",
    "session_id",
    "token",
];

/// One reason a suite was refused: a stable code, where, and a fixed sentence
/// that never contains an input value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Diagnostic {
    pub(crate) code: &'static str,
    pub(crate) pointer: String,
    pub(crate) message: String,
}

/// Every diagnostic a refused suite produced, up to [`MAX_DIAGNOSTICS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Diagnostics {
    pub(crate) diagnostics: Vec<Diagnostic>,
    pub(crate) truncated: bool,
}

impl Diagnostics {
    pub(crate) fn new() -> Self {
        Self {
            diagnostics: Vec::new(),
            truncated: false,
        }
    }

    pub(crate) fn push(&mut self, code: &'static str, pointer: &str, message: impl Into<String>) {
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics.push(Diagnostic {
                code,
                pointer: pointer.to_owned(),
                message: message.into(),
            });
        } else {
            self.truncated = true;
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.diagnostics.is_empty() && !self.truncated
    }
}

/// An accepted suite. Only [`parse_suite`] builds one, so every case in it has
/// already been checked against the bounds the evaluator enforces.
///
/// None of the suite's types derive `Debug`: a case holds fixture values, and
/// a formatted case in a log line is exactly the secondary output ADR-0004
/// keeps them out of. The suite itself formats as its digest and size.
pub(crate) struct Suite {
    pub(crate) digest: String,
    pub(crate) cases: Vec<Case>,
}

impl std::fmt::Debug for Suite {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Suite")
            .field("digest", &self.digest)
            .field("cases", &self.cases.len())
            .finish()
    }
}

pub(crate) struct Case {
    pub(crate) id: String,
    /// The JSON Pointer of the case in the submitted suite, for reports.
    pub(crate) pointer: String,
    pub(crate) input: CaseInput,
    pub(crate) facts: CaseFacts,
}

/// The request facts a case states for the rule conditions a policy may
/// carry (issue #243): the optional `facts` member.
///
/// A member the case omits is a fact it does not state, and a condition that
/// reads it cannot be decided: the answer is indeterminate, never a guessed
/// match or no-match. An empty `headers` or `query` object states a request
/// that carried none. Only an `http` case may state headers or a query; a
/// tool call has neither, on the live lane or here. Only a `tool` case of the
/// `invocation` operation may state `arguments`: no other lane, and no
/// listing or eligibility preview, ever has a call's arguments.
#[derive(Default)]
pub(crate) struct CaseFacts {
    /// The canonical client address, as the gateway derives it after
    /// trusted-proxy processing.
    pub(crate) source_ip: Option<IpAddr>,
    /// Header field lines, one entry per occurrence, names lowercase.
    pub(crate) headers: Option<Vec<(String, String)>>,
    /// Decoded query parameters, one entry per occurrence.
    pub(crate) query: Option<Vec<(String, String)>>,
    /// The evaluation instant, in whole seconds since the Unix epoch.
    pub(crate) now: Option<i64>,
    /// The invocation's arguments, as they stand once they have passed the
    /// tool's input schema: the evaluator reads only the scalars at the
    /// pointers the tool's rules read, as the live lane captures them. The
    /// tool's schema is not consulted here, so which pointers it makes
    /// eligible is not either; publication checks that against the
    /// registry.
    pub(crate) arguments: Option<Value>,
}

/// What a case asks, per lane. Each variant carries the expectation that lane
/// can answer, so an HTTP case cannot carry a rate expectation by accident.
pub(crate) enum CaseInput {
    Http {
        request: HttpRequest,
        principal: SyntheticPrincipal,
        expect: DecisionExpectation<Reason>,
    },
    Tool {
        operation: ToolOperation,
        tool_name: String,
        principal: SyntheticPrincipal,
        expect: DecisionExpectation<crate::policy_eval::tools::ToolReason>,
    },
    ToolHttp {
        tool_name: String,
        method: Method,
        path: String,
        principal: SyntheticPrincipal,
        expect: DecisionExpectation<crate::policy_eval::tools::ToolReason>,
    },
    Rate {
        method: Method,
        path: String,
        principal: SyntheticPrincipal,
        sequence: Option<RateSequence>,
        expect: RateCaseExpectation,
    },
    Egress {
        egress: EgressCase,
        expect: DecisionExpectation<&'static str>,
    },
}

impl CaseInput {
    pub(crate) fn kind(&self) -> CaseKind {
        match self {
            Self::Http { .. } => CaseKind::Http,
            Self::Tool { .. } => CaseKind::Tool,
            Self::ToolHttp { .. } => CaseKind::ToolHttp,
            Self::Rate { .. } => CaseKind::Rate,
            Self::Egress { .. } => CaseKind::Egress,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CaseKind {
    Http,
    Tool,
    ToolHttp,
    Rate,
    Egress,
}

impl CaseKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tool => "tool",
            Self::ToolHttp => "tool_http",
            Self::Rate => "rate",
            Self::Egress => "egress",
        }
    }
}

/// An isolated rate sequence: virtual instants, in milliseconds since the
/// sequence's origin, never decreasing. Each is one request against a fresh
/// bucket for the lane the case selects (issue #243, slice 12).
pub(crate) struct RateSequence {
    pub(crate) at_ms: Vec<u64>,
}

/// One step of a rate sequence: whether its request was within the bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StepOutcome {
    Allowed,
    Limited,
}

impl StepOutcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Limited => "limited",
        }
    }
}

/// A hypothetical outbound destination and the only resolution evidence a
/// synthetic case can carry: an explicitly hypothetical address list. With no
/// list the destination has no resolution evidence at all, and nothing is
/// ever looked up to supply one.
pub(crate) struct EgressCase {
    pub(crate) destination: crate::policy_eval::egress::EgressDestination,
    pub(crate) hypothetical_addresses: Option<Vec<std::net::SocketAddr>>,
}

/// What a rate case expects: which override governs, and, for a case with a
/// sequence, optionally the outcome of each of its steps.
pub(crate) struct RateCaseExpectation {
    pub(crate) selected: RateExpectation,
    pub(crate) steps: Option<Vec<StepOutcome>>,
}

pub(crate) struct HttpRequest {
    pub(crate) method: Method,
    pub(crate) path: String,
    /// `None` is a request with no `Host` header, which is a fact, not a gap:
    /// a synthetic case states every fact it depends on.
    pub(crate) host: Option<String>,
    pub(crate) target: SyntheticTarget,
}

pub(crate) enum SyntheticTarget {
    Contextless,
    McpAlias {
        canonical_path: String,
    },
    ProxyDispatch(DispatchFacts),
    /// The target this gateway's own configuration gives the request's path
    /// and host. A simulation fills it in before it evaluates anything; one
    /// still empty is evaluated as an unknown target, never as contextless.
    GatewayRouting(Option<Box<SyntheticTarget>>),
}

pub(crate) enum SyntheticPrincipal {
    Anonymous,
    Authenticated(Principal),
}

impl SyntheticPrincipal {
    /// The principal a live lane would hold for this case, if any.
    pub(crate) fn principal(&self) -> Option<&Principal> {
        match self {
            Self::Anonymous => None,
            Self::Authenticated(principal) => Some(principal),
        }
    }
}

/// What an HTTP or tool case expects. `logical` is required; the rest are
/// asserted only when present.
#[derive(Debug)]
pub(crate) struct DecisionExpectation<R> {
    pub(crate) logical: LogicalDecision,
    pub(crate) effect: Option<PolicyEffect>,
    pub(crate) reason: Option<R>,
    pub(crate) matched: Option<MatchedExpectation>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MatchedExpectation {
    None,
    /// A direct rule by its effective identifier: its `id`, or its position
    /// for a rule without one, as every other policy API names it.
    Rule(String),
    /// A route by position; v0 routes carry no identifier.
    Route(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RateExpectation {
    NoOverride,
    Override(usize),
}

/// Parse and validate a suite, or say every reason it is refused.
///
/// The digest is the ADR-0004 semantic digest of the accepted document: its
/// RFC 8785 bytes, framed with [`SUITE_MEDIA_TYPE`] and
/// [`SUITE_SCHEMA_VERSION`]. This version defines no normalization beyond
/// JCS, so two suites have the same digest exactly when they are the same
/// JSON value.
pub(crate) fn parse_suite(value: &Value) -> Result<Suite, Diagnostics> {
    let mut diagnostics = Diagnostics::new();
    let Some(root) = object(value, "", &mut diagnostics) else {
        return Err(diagnostics);
    };
    check_members(
        root,
        "",
        &["schema_version", "description", "cases"],
        &mut diagnostics,
    );
    match root.get("schema_version") {
        None => diagnostics.push(
            "missing_field",
            "/schema_version",
            "schema_version is required",
        ),
        Some(Value::String(version)) if version == SUITE_SCHEMA_VERSION => {}
        Some(_) => {
            // Refuse before reading anything else: a different version may
            // give the same members a different meaning.
            diagnostics.push(
                "unsupported_schema_version",
                "/schema_version",
                format!("schema_version must be exactly \"{SUITE_SCHEMA_VERSION}\""),
            );
            return Err(diagnostics);
        }
    }
    if let Some(description) = root.get("description") {
        bounded_string(
            description,
            "/description",
            MAX_DESCRIPTION_BYTES,
            &mut diagnostics,
        );
    }
    let cases = parse_case_list(
        root.get("cases"),
        "/cases",
        MAX_CASES,
        (
            "empty_suite",
            "a suite needs at least one case; an empty suite proves nothing",
        ),
        parse_case,
        |case| &case.id,
        &mut diagnostics,
    );
    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }
    match canonical_json::semantic_digest(SUITE_MEDIA_TYPE, SUITE_SCHEMA_VERSION, value) {
        Ok(digest) => Ok(Suite { digest, cases }),
        // Unreachable for an accepted suite, whose only numbers are bounded
        // positions; refused rather than digested some other way.
        Err(_) => {
            diagnostics.push(
                "unsupported_number",
                "",
                "every number in a suite must be an integer within the I-JSON safe range",
            );
            Err(diagnostics)
        }
    }
}

/// A synthetic input with no expectation: what a simulation evaluates
/// (issue #243, slice 10). It is parsed by exactly the functions a test case
/// is, so a simulation and a test can never disagree about what a case means.
pub(crate) struct SyntheticCase {
    pub(crate) id: String,
    /// The JSON Pointer of the case in the submitted document, for results.
    pub(crate) pointer: String,
    pub(crate) context: CaseContext,
    pub(crate) facts: CaseFacts,
}

/// What a case asks, per lane, without what it expects.
pub(crate) enum CaseContext {
    Http {
        request: HttpRequest,
        principal: SyntheticPrincipal,
    },
    Tool {
        operation: ToolOperation,
        tool_name: String,
        principal: SyntheticPrincipal,
    },
    ToolHttp {
        tool_name: String,
        method: Method,
        path: String,
        principal: SyntheticPrincipal,
    },
    Rate {
        method: Method,
        path: String,
        principal: SyntheticPrincipal,
        sequence: Option<RateSequence>,
    },
    Egress {
        egress: EgressCase,
    },
}

impl CaseContext {
    pub(crate) fn kind(&self) -> CaseKind {
        match self {
            Self::Http { .. } => CaseKind::Http,
            Self::Tool { .. } => CaseKind::Tool,
            Self::ToolHttp { .. } => CaseKind::ToolHttp,
            Self::Rate { .. } => CaseKind::Rate,
            Self::Egress { .. } => CaseKind::Egress,
        }
    }
}

/// What a case expects, per lane.
enum CaseExpectation {
    Http(DecisionExpectation<Reason>),
    Tool(DecisionExpectation<crate::policy_eval::tools::ToolReason>),
    Rate(RateCaseExpectation),
    Egress(DecisionExpectation<&'static str>),
}

/// Parse a list of cases at `pointer`: present, an array, non-empty, within
/// `max_cases`, and with unique ids. Shared by a test suite and a simulation,
/// so both bound and identify their cases the same way.
pub(crate) fn parse_case_list<T>(
    value: Option<&Value>,
    pointer: &str,
    max_cases: usize,
    (empty_code, empty_message): (&'static str, &'static str),
    parse_one: fn(&Value, &str, &mut Diagnostics) -> Option<T>,
    id_of: fn(&T) -> &str,
    diagnostics: &mut Diagnostics,
) -> Vec<T> {
    let mut cases = Vec::new();
    match value {
        None => diagnostics.push(
            "missing_field",
            pointer,
            format!("{} is required", pointer.trim_start_matches('/')),
        ),
        Some(Value::Array(items)) if items.is_empty() => {
            diagnostics.push(empty_code, pointer, empty_message)
        }
        Some(Value::Array(items)) if items.len() > max_cases => diagnostics.push(
            "too_many_cases",
            pointer,
            format!("at most {max_cases} cases may be declared"),
        ),
        Some(Value::Array(items)) => {
            let mut seen = std::collections::HashSet::new();
            for (index, item) in items.iter().enumerate() {
                let case_pointer = format!("{pointer}/{index}");
                if let Some(case) = parse_one(item, &case_pointer, diagnostics) {
                    if !seen.insert(id_of(&case).to_owned()) {
                        diagnostics.push(
                            "duplicate_case_id",
                            &format!("{case_pointer}/id"),
                            "case ids must be unique",
                        );
                    }
                    cases.push(case);
                }
            }
        }
        Some(_) => diagnostics.push("invalid_type", pointer, "cases must be an array"),
    }
    cases
}

/// One simulation case: a test case's members less `expect`, which is refused
/// as an unknown member because a simulation asserts nothing.
pub(crate) fn parse_synthetic_case(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<SyntheticCase> {
    let before = diagnostics.diagnostics.len();
    let (map, id, kind) = parse_case_header(value, pointer, false, diagnostics)?;
    let context = parse_case_context(map, pointer, kind, diagnostics);
    let facts = parse_case_facts(map, pointer, kind, diagnostics);
    check_arguments_apply(context.as_ref(), facts.as_ref(), pointer, diagnostics);
    if diagnostics.diagnostics.len() != before || diagnostics.truncated {
        return None;
    }
    Some(SyntheticCase {
        id: id?,
        pointer: pointer.to_owned(),
        context: context?,
        facts: facts?,
    })
}

/// [`parse_synthetic_case`] for a document whose answers must not depend on
/// the gateway that runs it: `gateway_routing` is refused.
pub(crate) fn parse_portable_case(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<SyntheticCase> {
    let case = parse_synthetic_case(value, pointer, diagnostics)?;
    refuse_gateway_routing(&case.context, pointer, diagnostics).then_some(case)
}

/// Refuses a target that reads this gateway's configuration; `false` when it
/// did.
fn refuse_gateway_routing(
    context: &CaseContext,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> bool {
    let CaseContext::Http { request, .. } = context else {
        return true;
    };
    if !matches!(request.target, SyntheticTarget::GatewayRouting(_)) {
        return true;
    }
    diagnostics.push(
        "invalid_value",
        &format!("{pointer}/request/target/kind"),
        "\"gateway_routing\" is accepted by a policy simulation only; state the routing facts",
    );
    false
}

fn parse_case(value: &Value, pointer: &str, diagnostics: &mut Diagnostics) -> Option<Case> {
    let before = diagnostics.diagnostics.len();
    let (map, id, kind) = parse_case_header(value, pointer, true, diagnostics)?;
    let context = parse_case_context(map, pointer, kind, diagnostics);
    if let Some(context) = &context {
        refuse_gateway_routing(context, pointer, diagnostics);
    }
    let facts = parse_case_facts(map, pointer, kind, diagnostics);
    check_arguments_apply(context.as_ref(), facts.as_ref(), pointer, diagnostics);
    let expect_pointer = format!("{pointer}/expect");
    let expect = required(map, "expect", pointer, diagnostics).and_then(|value| match kind {
        CaseKind::Http => {
            parse_decision_expectation(value, &expect_pointer, parse_http_reason, true, diagnostics)
                .map(CaseExpectation::Http)
        }
        CaseKind::Tool | CaseKind::ToolHttp => parse_decision_expectation(
            value,
            &expect_pointer,
            parse_tool_reason,
            false,
            diagnostics,
        )
        .map(CaseExpectation::Tool),
        CaseKind::Rate => {
            parse_rate_expectation(value, &expect_pointer, diagnostics).map(CaseExpectation::Rate)
        }
        CaseKind::Egress => parse_egress_expectation(value, &expect_pointer, diagnostics)
            .map(CaseExpectation::Egress),
    });
    if diagnostics.diagnostics.len() != before || diagnostics.truncated {
        return None;
    }
    // Step outcomes are asserted against a sequence the case takes, one for
    // each of its steps; anything else could never be compared.
    if let (
        Some(CaseContext::Rate { sequence, .. }),
        Some(CaseExpectation::Rate(RateCaseExpectation {
            steps: Some(steps), ..
        })),
    ) = (&context, &expect)
    {
        let steps_pointer = format!("{expect_pointer}/steps");
        match sequence {
            None => {
                diagnostics.push(
                    "inconsistent_case",
                    &steps_pointer,
                    "steps can only be expected of a case that takes a sequence",
                );
                return None;
            }
            Some(sequence) if sequence.at_ms.len() != steps.len() => {
                diagnostics.push(
                    "inconsistent_case",
                    &steps_pointer,
                    "steps must list exactly one outcome for each step of the sequence",
                );
                return None;
            }
            Some(_) => {}
        }
    }
    let input = match (context?, expect?) {
        (CaseContext::Http { request, principal }, CaseExpectation::Http(expect)) => {
            CaseInput::Http {
                request,
                principal,
                expect,
            }
        }
        (
            CaseContext::Tool {
                operation,
                tool_name,
                principal,
            },
            CaseExpectation::Tool(expect),
        ) => CaseInput::Tool {
            operation,
            tool_name,
            principal,
            expect,
        },
        (
            CaseContext::ToolHttp {
                tool_name,
                method,
                path,
                principal,
            },
            CaseExpectation::Tool(expect),
        ) => CaseInput::ToolHttp {
            tool_name,
            method,
            path,
            principal,
            expect,
        },
        (
            CaseContext::Rate {
                method,
                path,
                principal,
                sequence,
            },
            CaseExpectation::Rate(expect),
        ) => CaseInput::Rate {
            method,
            path,
            principal,
            sequence,
            expect,
        },
        (CaseContext::Egress { egress }, CaseExpectation::Egress(expect)) => {
            CaseInput::Egress { egress, expect }
        }
        // Both halves are parsed for the one kind read above, so they always
        // pair. Refused with a diagnostic rather than dropped, because a case
        // that vanished without one would leave a suite that runs fewer cases
        // than its author wrote.
        _ => {
            diagnostics.push(
                "inconsistent_case",
                pointer,
                "the case's input and expectation are for different kinds",
            );
            return None;
        }
    };
    Some(Case {
        id: id?,
        pointer: pointer.to_owned(),
        input,
        facts: facts?,
    })
}

/// A case's id, description and kind, and the member check for that kind:
/// the members both a test case and a simulation case carry, plus `expect`
/// when `expectation` is set.
fn parse_case_header<'a>(
    value: &'a Value,
    pointer: &str,
    expectation: bool,
    diagnostics: &mut Diagnostics,
) -> Option<(&'a Map<String, Value>, Option<String>, CaseKind)> {
    let map = object(value, pointer, diagnostics)?;
    let id = required(map, "id", pointer, diagnostics).and_then(|value| {
        let pointer = format!("{pointer}/id");
        let id = bounded_string(value, &pointer, MAX_CASE_ID_BYTES, diagnostics)?;
        if !valid_case_id(&id) {
            diagnostics.push(
                "invalid_case_id",
                &pointer,
                "a case id starts with an ASCII letter or digit and contains only ASCII letters, digits, '.', '_', ':' and '-'",
            );
            return None;
        }
        Some(id)
    });
    if let Some(description) = map.get("description") {
        bounded_string(
            description,
            &format!("{pointer}/description"),
            MAX_DESCRIPTION_BYTES,
            diagnostics,
        );
    }
    let kind = required(map, "kind", pointer, diagnostics).and_then(|value| {
        let kind = match value.as_str() {
            Some("http") => Some(CaseKind::Http),
            Some("tool") => Some(CaseKind::Tool),
            Some("tool_http") => Some(CaseKind::ToolHttp),
            Some("rate") => Some(CaseKind::Rate),
            Some("egress") => Some(CaseKind::Egress),
            _ => None,
        };
        if kind.is_none() {
            diagnostics.push(
                "invalid_value",
                &format!("{pointer}/kind"),
                "kind must be one of \"http\", \"tool\", \"tool_http\", \"rate\" or \"egress\"",
            );
        }
        kind
    });
    let mut members: Vec<&str> = match kind {
        // Without a kind the other members have no defined meaning; report
        // only what is wrong regardless of kind.
        None => vec![
            "id",
            "description",
            "kind",
            "principal",
            "request",
            "tool",
            "sequence",
            "destination",
            "resolution",
            "facts",
        ],
        Some(CaseKind::Http) => {
            vec!["id", "description", "kind", "principal", "request", "facts"]
        }
        Some(CaseKind::Rate) => {
            vec![
                "id",
                "description",
                "kind",
                "principal",
                "request",
                "sequence",
            ]
        }
        Some(CaseKind::Tool) => vec!["id", "description", "kind", "principal", "tool", "facts"],
        Some(CaseKind::ToolHttp) => {
            vec![
                "id",
                "description",
                "kind",
                "principal",
                "tool",
                "request",
                "facts",
            ]
        }
        // An outbound destination is decided by the egress controls alone:
        // no caller identity takes part, so a case states none.
        Some(CaseKind::Egress) => {
            vec!["id", "description", "kind", "destination", "resolution"]
        }
    };
    if expectation {
        members.push("expect");
    }
    check_members(map, pointer, &members, diagnostics);
    Some((map, id, kind?))
}

/// The typed input of a case of `kind`.
fn parse_case_context(
    map: &Map<String, Value>,
    pointer: &str,
    kind: CaseKind,
    diagnostics: &mut Diagnostics,
) -> Option<CaseContext> {
    if kind == CaseKind::Egress {
        let destination = required(map, "destination", pointer, diagnostics).and_then(|value| {
            parse_egress_destination(value, &format!("{pointer}/destination"), diagnostics)
        });
        let hypothetical_addresses = match map.get("resolution") {
            None => Some(None),
            Some(value) => {
                parse_resolution(value, &format!("{pointer}/resolution"), diagnostics).map(Some)
            }
        };
        return Some(CaseContext::Egress {
            egress: EgressCase {
                destination: destination?,
                hypothetical_addresses: hypothetical_addresses?,
            },
        });
    }
    let principal = required(map, "principal", pointer, diagnostics)
        .and_then(|value| parse_principal(value, &format!("{pointer}/principal"), diagnostics));
    match kind {
        CaseKind::Http => {
            let request = required(map, "request", pointer, diagnostics).and_then(|value| {
                parse_http_request(value, &format!("{pointer}/request"), diagnostics)
            });
            Some(CaseContext::Http {
                request: request?,
                principal: principal?,
            })
        }
        CaseKind::Tool => {
            let tool = required(map, "tool", pointer, diagnostics)
                .and_then(|value| parse_tool(value, &format!("{pointer}/tool"), true, diagnostics));
            let (operation, tool_name) = tool?;
            let principal = principal?;
            // The inventory API that eligibility mirrors is
            // authenticated-only; the evaluator refuses the combination.
            if operation == ToolOperation::PolicyEligibility
                && matches!(principal, SyntheticPrincipal::Anonymous)
            {
                diagnostics.push(
                    "inconsistent_case",
                    &format!("{pointer}/principal"),
                    "tool eligibility is only defined for an authenticated principal",
                );
                return None;
            }
            Some(CaseContext::Tool {
                operation,
                tool_name,
                principal,
            })
        }
        CaseKind::ToolHttp => {
            let tool = required(map, "tool", pointer, diagnostics).and_then(|value| {
                parse_tool(value, &format!("{pointer}/tool"), false, diagnostics)
            });
            let request = required(map, "request", pointer, diagnostics).and_then(|value| {
                parse_method_and_path(
                    value,
                    &format!("{pointer}/request"),
                    PathKind::Rendered,
                    diagnostics,
                )
            });
            let ((_, tool_name), (method, path)) = (tool?, request?);
            Some(CaseContext::ToolHttp {
                tool_name,
                method,
                path,
                principal: principal?,
            })
        }
        CaseKind::Rate => {
            let request = required(map, "request", pointer, diagnostics).and_then(|value| {
                parse_method_and_path(
                    value,
                    &format!("{pointer}/request"),
                    PathKind::Request,
                    diagnostics,
                )
            });
            let sequence = match map.get("sequence") {
                None => Some(None),
                Some(value) => {
                    parse_rate_sequence(value, &format!("{pointer}/sequence"), diagnostics)
                        .map(Some)
                }
            };
            let (method, path) = request?;
            Some(CaseContext::Rate {
                method,
                path,
                principal: principal?,
                sequence: sequence?,
            })
        }
        // Decided above, before a principal is asked for.
        CaseKind::Egress => None,
    }
}

/// An isolated rate sequence: `{ "at_ms": [<virtual instant>, ...] }`, one
/// to [`MAX_RATE_SEQUENCE_STEPS`] integers from 0 to [`MAX_VIRTUAL_MS`], none
/// earlier than the one before it. The instants are a virtual clock the case
/// states; no step reads the time.
fn parse_rate_sequence(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<RateSequence> {
    let map = object(value, pointer, diagnostics)?;
    check_members(map, pointer, &["at_ms"], diagnostics);
    let steps_pointer = format!("{pointer}/at_ms");
    let Value::Array(items) = required(map, "at_ms", pointer, diagnostics)? else {
        diagnostics.push(
            "invalid_type",
            &steps_pointer,
            "at_ms must be an array of virtual instants in milliseconds",
        );
        return None;
    };
    if items.is_empty() {
        diagnostics.push(
            "empty_sequence",
            &steps_pointer,
            "a sequence needs at least one step",
        );
        return None;
    }
    if items.len() > MAX_RATE_SEQUENCE_STEPS {
        diagnostics.push(
            "too_many_steps",
            &steps_pointer,
            format!("a sequence may take at most {MAX_RATE_SEQUENCE_STEPS} steps"),
        );
        return None;
    }
    let mut at_ms = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let item_pointer = format!("{steps_pointer}/{index}");
        let Some(instant) = item.as_u64().filter(|instant| *instant <= MAX_VIRTUAL_MS) else {
            diagnostics.push(
                "invalid_value",
                &item_pointer,
                format!("a virtual instant is an integer from 0 to {MAX_VIRTUAL_MS} milliseconds"),
            );
            return None;
        };
        if at_ms.last().is_some_and(|previous| instant < *previous) {
            diagnostics.push(
                "sequence_not_monotonic",
                &item_pointer,
                "a virtual instant is never earlier than the one before it",
            );
            return None;
        }
        at_ms.push(instant);
    }
    Some(RateSequence { at_ms })
}

/// A hypothetical outbound destination, in the facts the static egress lane
/// reads from a URL: its scheme, its host (absent for a URL without one), its
/// port -- explicit or the scheme's default, absent for a URL with neither --
/// and whether it carried userinfo or a fragment. Whether is all a case can
/// say: a destination has no member that could hold credentials, a path or a
/// query.
fn parse_egress_destination(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<crate::policy_eval::egress::EgressDestination> {
    let map = object(value, pointer, diagnostics)?;
    check_members(
        map,
        pointer,
        &["scheme", "host", "port", "userinfo", "fragment"],
        diagnostics,
    );
    let scheme = required(map, "scheme", pointer, diagnostics).and_then(|value| {
        let pointer = format!("{pointer}/scheme");
        let scheme = bounded_string(value, &pointer, MAX_SCHEME_BYTES, diagnostics)?;
        let mut bytes = scheme.bytes();
        let valid = bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
            && bytes.all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+-.".contains(&byte)
            });
        if !valid {
            diagnostics.push(
                "invalid_value",
                &pointer,
                "scheme must be a lowercase URL scheme",
            );
            return None;
        }
        Some(scheme)
    });
    let host = match map.get("host") {
        None => Some(None),
        Some(value) => {
            let pointer = format!("{pointer}/host");
            bounded_string(value, &pointer, MAX_REQUEST_HOST_BYTES, diagnostics).and_then(
                |host| {
                    if host
                        .bytes()
                        .any(|byte| byte <= b' ' || byte == 127 || b"/?#@".contains(&byte))
                    {
                        diagnostics.push(
                            "invalid_host",
                            &pointer,
                            "host must be a URL host without whitespace, control characters, '/', '?', '#' or '@'",
                        );
                        return None;
                    }
                    // The live adapter reads a URL's host lowercased, and
                    // the controls compare it that way.
                    Some(Some(host.to_ascii_lowercase()))
                },
            )
        }
    };
    let port = match map.get("port") {
        None => Some(None),
        Some(value) => match value.as_u64().and_then(|port| u16::try_from(port).ok()) {
            Some(port) => Some(Some(port)),
            None => {
                diagnostics.push(
                    "invalid_value",
                    &format!("{pointer}/port"),
                    "port must be an integer from 0 to 65535",
                );
                None
            }
        },
    };
    let flag = |key: &str, diagnostics: &mut Diagnostics| match map.get(key) {
        None => Some(false),
        Some(Value::Bool(flag)) => Some(*flag),
        Some(_) => {
            diagnostics.push(
                "invalid_type",
                &format!("{pointer}/{key}"),
                "expected a boolean",
            );
            None
        }
    };
    let userinfo = flag("userinfo", diagnostics);
    let fragment = flag("fragment", diagnostics);
    Some(crate::policy_eval::egress::EgressDestination::from_parts(
        scheme?, host?, port?, userinfo?, fragment?,
    ))
}

/// The resolution evidence an egress case supplies:
/// `{ "hypothetical_addresses": ["<ip>:<port>", ...] }`, at most
/// [`MAX_HYPOTHETICAL_ADDRESSES`], in the order a resolver would answer. The
/// member name is the label: these are what the author supposes a resolver
/// would return, never what one did. An empty list is a name that resolves
/// to nothing.
fn parse_resolution(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<Vec<std::net::SocketAddr>> {
    let map = object(value, pointer, diagnostics)?;
    check_members(map, pointer, &["hypothetical_addresses"], diagnostics);
    let list_pointer = format!("{pointer}/hypothetical_addresses");
    let Value::Array(items) = required(map, "hypothetical_addresses", pointer, diagnostics)? else {
        diagnostics.push(
            "invalid_type",
            &list_pointer,
            "hypothetical_addresses must be an array of socket addresses",
        );
        return None;
    };
    if items.len() > MAX_HYPOTHETICAL_ADDRESSES {
        diagnostics.push(
            "too_many_addresses",
            &list_pointer,
            format!("at most {MAX_HYPOTHETICAL_ADDRESSES} hypothetical addresses may be supplied"),
        );
        return None;
    }
    let mut addresses = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let item_pointer = format!("{list_pointer}/{index}");
        let address = bounded_string(item, &item_pointer, MAX_ADDRESS_BYTES, diagnostics)?;
        match address.parse::<std::net::SocketAddr>() {
            Ok(address) => addresses.push(address),
            Err(_) => {
                diagnostics.push(
                    "invalid_address",
                    &item_pointer,
                    "a hypothetical address is an IP address and port, such as 192.0.2.10:443 or [2001:db8::10]:443",
                );
                return None;
            }
        }
    }
    Some(addresses)
}

/// A case's optional `facts` member; see [`CaseFacts`].
fn parse_case_facts(
    map: &Map<String, Value>,
    pointer: &str,
    kind: CaseKind,
    diagnostics: &mut Diagnostics,
) -> Option<CaseFacts> {
    // Only the lanes a rule condition can decide state facts: rate overrides
    // carry no conditions and an egress destination involves no caller, so
    // their cases have no `facts` member and the member check refuses one.
    let Some(value) = map
        .get("facts")
        .filter(|_| matches!(kind, CaseKind::Http | CaseKind::Tool | CaseKind::ToolHttp))
    else {
        return Some(CaseFacts::default());
    };
    let pointer = format!("{pointer}/facts");
    let facts = object(value, &pointer, diagnostics)?;
    let request_facts = kind == CaseKind::Http;
    let invocation_facts = kind == CaseKind::Tool;
    // `headers`, `query` and `arguments` pass the member check for every
    // kind, so a case naming one its lane does not have is told the fact does
    // not apply rather than that it tried to supply a credential.
    check_members(
        facts,
        &pointer,
        &["source_ip", "headers", "query", "now", "arguments"],
        diagnostics,
    );
    if !request_facts {
        for member in ["headers", "query"] {
            if facts.contains_key(member) {
                diagnostics.push(
                    "fact_not_applicable",
                    &format!("{pointer}/{member}"),
                    "headers and query are facts of an inbound HTTP request; only an http case states them",
                );
            }
        }
    }
    if !invocation_facts && facts.contains_key("arguments") {
        diagnostics.push(
            "fact_not_applicable",
            &format!("{pointer}/arguments"),
            "arguments are facts of a tool invocation; only a tool case states them",
        );
    }
    let source_ip = match facts.get("source_ip") {
        None => Some(None),
        Some(value) => {
            let member = format!("{pointer}/source_ip");
            match value.as_str().map(str::parse::<IpAddr>) {
                Some(Ok(address)) => Some(Some(address.to_canonical())),
                _ => {
                    diagnostics.push(
                        "invalid_value",
                        &member,
                        "source_ip must be an IPv4 or IPv6 address without a port",
                    );
                    None
                }
            }
        }
    };
    let now = match facts.get("now") {
        None => Some(None),
        Some(value) => match value.as_str().and_then(parse_utc_instant) {
            Some(now) => Some(Some(now)),
            None => {
                diagnostics.push(
                    "invalid_value",
                    &format!("{pointer}/now"),
                    "now must be an RFC 3339 UTC instant written YYYY-MM-DDTHH:MM:SSZ",
                );
                None
            }
        },
    };
    let headers = match facts.get("headers") {
        Some(value) if request_facts => parse_fact_entries(
            value,
            &format!("{pointer}/headers"),
            FactKind::Header,
            diagnostics,
        )
        .map(Some),
        _ => Some(None),
    };
    let query = match facts.get("query") {
        Some(value) if request_facts => parse_fact_entries(
            value,
            &format!("{pointer}/query"),
            FactKind::Query,
            diagnostics,
        )
        .map(Some),
        _ => Some(None),
    };
    let arguments = match facts.get("arguments") {
        Some(value) if invocation_facts => {
            parse_tool_arguments(value, &format!("{pointer}/arguments"), diagnostics).map(Some)
        }
        _ => Some(None),
    };
    Some(CaseFacts {
        source_ip: source_ip?,
        headers: headers?,
        query: query?,
        now: now?,
        arguments: arguments?,
    })
}

/// A tool case's `arguments`: one JSON object, nested no deeper than a
/// condition's pointer reaches, of at most [`MAX_FACT_ENTRIES`] values with
/// member names of at most [`MAX_FACT_NAME_BYTES`] bytes and strings of at
/// most [`MAX_FACT_VALUE_BYTES`]. A refusal names where, never what.
fn parse_tool_arguments(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<Value> {
    if !value.is_object() {
        diagnostics.push(
            "invalid_type",
            pointer,
            "arguments must be an object, as a tool call's arguments are",
        );
        return None;
    }
    let mut values = 0;
    match bounded_arguments(value, 0, &mut values) {
        ArgumentsBound::Within => Some(value.clone()),
        ArgumentsBound::TooMany => {
            diagnostics.push(
                "too_many_facts",
                pointer,
                format!("arguments may hold at most {MAX_FACT_ENTRIES} values"),
            );
            None
        }
        ArgumentsBound::TooLarge => {
            diagnostics.push(
                "invalid_value",
                pointer,
                format!(
                    "arguments nest at most {MAX_TOOL_ARGUMENT_POINTER_TOKENS} levels deep, with \
                     member names of at most {MAX_FACT_NAME_BYTES} bytes and strings of at most \
                     {MAX_FACT_VALUE_BYTES} bytes"
                ),
            );
            None
        }
    }
}

enum ArgumentsBound {
    Within,
    TooMany,
    TooLarge,
}

/// Whether `value`, `depth` levels below the arguments object, keeps within
/// the bounds of [`parse_tool_arguments`], counting every value below the
/// object into `values`.
fn bounded_arguments(value: &Value, depth: usize, values: &mut usize) -> ArgumentsBound {
    if depth > 0 {
        *values += 1;
        if *values > MAX_FACT_ENTRIES {
            return ArgumentsBound::TooMany;
        }
    }
    if depth > MAX_TOOL_ARGUMENT_POINTER_TOKENS {
        return ArgumentsBound::TooLarge;
    }
    match value {
        Value::Object(members) => {
            if members.keys().any(|name| name.len() > MAX_FACT_NAME_BYTES) {
                return ArgumentsBound::TooLarge;
            }
            bounded_children(members.values(), depth, values)
        }
        Value::Array(items) => bounded_children(items.iter(), depth, values),
        Value::String(text) if text.len() > MAX_FACT_VALUE_BYTES => ArgumentsBound::TooLarge,
        Value::String(_) | Value::Null | Value::Bool(_) | Value::Number(_) => {
            ArgumentsBound::Within
        }
    }
}

fn bounded_children<'a>(
    children: impl Iterator<Item = &'a Value>,
    depth: usize,
    values: &mut usize,
) -> ArgumentsBound {
    for child in children {
        match bounded_arguments(child, depth + 1, values) {
            ArgumentsBound::Within => {}
            refused => return refused,
        }
    }
    ArgumentsBound::Within
}

/// Refuses `arguments` stated for a tool case that is not an invocation: a
/// listing or an eligibility preview is decided without any call, live and
/// here, so the arguments could only be ignored.
fn check_arguments_apply(
    context: Option<&CaseContext>,
    facts: Option<&CaseFacts>,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) {
    if let (
        Some(CaseContext::Tool { operation, .. }),
        Some(CaseFacts {
            arguments: Some(_), ..
        }),
    ) = (context, facts)
    {
        if *operation != ToolOperation::Invocation {
            diagnostics.push(
                "fact_not_applicable",
                &format!("{pointer}/facts/arguments"),
                "arguments are facts of a tool invocation; a visibility or eligibility preview has none",
            );
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FactKind {
    Header,
    Query,
}

/// `headers` or `query`: an object from each name to the values of its
/// occurrences, in order, flattened to one entry per occurrence. Names are
/// checked as a condition's are; values are never quoted in a diagnostic.
fn parse_fact_entries(
    value: &Value,
    pointer: &str,
    kind: FactKind,
    diagnostics: &mut Diagnostics,
) -> Option<Vec<(String, String)>> {
    let map = object(value, pointer, diagnostics)?;
    let mut entries = Vec::new();
    let mut valid = true;
    for (name, values) in map {
        let member = member_pointer(pointer, name);
        // Readability first, and in any letter case, so `Authorization` is
        // refused as what it is rather than for its spelling.
        let readable = match kind {
            FactKind::Header => header_name_is_readable(&name.to_ascii_lowercase()),
            FactKind::Query => query_name_is_readable(name),
        };
        if !readable {
            diagnostics.push(
                "forbidden_field",
                &member,
                "a name that can carry credentials, identity or hop-by-hop routing is never a case fact; no condition may read it",
            );
            valid = false;
            continue;
        }
        let well_formed = match kind {
            FactKind::Header => {
                name.len() <= MAX_FACT_NAME_BYTES
                    && HeaderName::from_bytes(name.as_bytes()).is_ok()
                    && !name.bytes().any(|byte| byte.is_ascii_uppercase())
            }
            FactKind::Query => {
                !name.is_empty()
                    && name.len() <= MAX_FACT_NAME_BYTES
                    && !name.chars().any(char::is_control)
            }
        };
        if !well_formed {
            diagnostics.push(
                "invalid_value",
                &member,
                match kind {
                    FactKind::Header => "a header name is a lowercase HTTP field name of at most 256 bytes",
                    FactKind::Query => "a query parameter name is 1 to 256 bytes of text without control characters",
                },
            );
            valid = false;
            continue;
        }
        let Value::Array(occurrences) = values else {
            diagnostics.push("invalid_type", &member, "expected an array of strings");
            valid = false;
            continue;
        };
        if occurrences.is_empty() {
            diagnostics.push(
                "invalid_value",
                &member,
                "list at least one occurrence, or omit the name",
            );
            valid = false;
            continue;
        }
        for (index, occurrence) in occurrences.iter().enumerate() {
            let occurrence_pointer = format!("{member}/{index}");
            match occurrence {
                Value::String(text)
                    if text.len() <= MAX_FACT_VALUE_BYTES
                        && !text.chars().any(char::is_control) =>
                {
                    entries.push((name.clone(), text.clone()));
                }
                Value::String(_) => {
                    diagnostics.push(
                        "invalid_value",
                        &occurrence_pointer,
                        "a value is at most 8192 bytes of text without control characters",
                    );
                    valid = false;
                }
                _ => {
                    diagnostics.push("invalid_type", &occurrence_pointer, "expected a string");
                    valid = false;
                }
            }
        }
    }
    if entries.len() > MAX_FACT_ENTRIES {
        diagnostics.push(
            "too_many_facts",
            pointer,
            format!("at most {MAX_FACT_ENTRIES} occurrences may be stated"),
        );
        return None;
    }
    valid.then_some(entries)
}

fn valid_case_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric())
        && bytes
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

fn parse_principal(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<SyntheticPrincipal> {
    if value.as_str() == Some("anonymous") {
        return Some(SyntheticPrincipal::Anonymous);
    }
    let Value::Object(map) = value else {
        diagnostics.push(
            "invalid_type",
            pointer,
            "principal must be \"anonymous\" or an object of identity facts",
        );
        return None;
    };
    check_members(
        map,
        pointer,
        &[
            "subject",
            "issuer",
            "roles",
            "auth_method",
            "organization",
            "scopes",
            "claims",
        ],
        diagnostics,
    );
    let subject = required(map, "subject", pointer, diagnostics).and_then(|value| {
        // The shape check below owns the bound; this only reads the string.
        string(value, &format!("{pointer}/subject"), diagnostics)
    });
    let issuer = match map.get("issuer") {
        None => Some(None),
        Some(value) => {
            let pointer = format!("{pointer}/issuer");
            string(value, &pointer, diagnostics).and_then(|issuer| {
                if issuer.len() > MAX_PRINCIPAL_ISSUER_BYTES {
                    diagnostics.push(
                        "too_long",
                        &pointer,
                        format!("issuer may be at most {MAX_PRINCIPAL_ISSUER_BYTES} bytes"),
                    );
                    return None;
                }
                // Authentication canonicalizes issuers before a principal
                // exists, and policy does the same when it loads, so a case
                // does too: an issuer written with a trailing slash matches
                // exactly what it would match on a real request.
                match canonical_issuer(&issuer) {
                    Some(issuer) => Some(Some(issuer)),
                    None => {
                        diagnostics.push(
                            "invalid_value",
                            &pointer,
                            "issuer must not be blank; omit it for a principal without one",
                        );
                        None
                    }
                }
            })
        }
    };
    let roles = match map.get("roles") {
        None => Some(Vec::new()),
        Some(Value::Array(items)) => {
            let mut roles = Vec::with_capacity(items.len());
            let mut valid = true;
            for (index, item) in items.iter().enumerate() {
                match string(item, &format!("{pointer}/roles/{index}"), diagnostics) {
                    Some(role) => roles.push(role),
                    None => valid = false,
                }
            }
            valid.then_some(roles)
        }
        Some(_) => {
            diagnostics.push(
                "invalid_type",
                &format!("{pointer}/roles"),
                "roles must be an array of strings",
            );
            None
        }
    };
    let auth_method = required(map, "auth_method", pointer, diagnostics).and_then(|value| {
        let method = match value.as_str() {
            Some(AUTH_METHOD_BEARER_TOKEN) => Some(AuthMethod::Bearer),
            Some(AUTH_METHOD_SESSION_COOKIE) => Some(AuthMethod::Cookie),
            Some(AUTH_METHOD_SERVICE_TOKEN) => Some(AuthMethod::ServiceToken),
            Some(AUTH_METHOD_CLIENT_CERTIFICATE) => Some(AuthMethod::ClientCertificate),
            _ => None,
        };
        if method.is_none() {
            diagnostics.push(
                "invalid_value",
                &format!("{pointer}/auth_method"),
                "auth_method must be one of the names a policy's auth_methods accepts",
            );
        }
        method
    });
    // The organization authentication verified, which a live lane reads from
    // the principal and an identity mapping may test. Absent is a principal
    // whose authentication verified none, never an unknown one.
    let organization = match map.get("organization") {
        None => Some(None),
        Some(value) => bounded_string(
            value,
            &format!("{pointer}/organization"),
            MAX_FACT_VALUE_BYTES,
            diagnostics,
        )
        .map(Some),
    };
    let scopes = match map.get("scopes") {
        None => Some(None),
        Some(value) => parse_scopes(value, &format!("{pointer}/scopes"), diagnostics).map(Some),
    };
    let verified_claims = match map.get("claims") {
        None => Some(Vec::new()),
        Some(value) => parse_claims(value, &format!("{pointer}/claims"), diagnostics),
    };
    let (subject, issuer, roles, auth_method, organization, scopes, verified_claims) = (
        subject?,
        issuer?,
        roles?,
        auth_method?,
        organization?,
        scopes?,
        verified_claims?,
    );
    // The predicate authentication applies before any principal exists, so a
    // case cannot describe an identity no credential could produce.
    if let Err(problem) = check_principal_shape(&subject, issuer.as_deref(), &roles) {
        diagnostics.push(
            "invalid_principal",
            pointer,
            format!("principal is outside the shape authentication admits: {problem}"),
        );
        return None;
    }
    Some(SyntheticPrincipal::Authenticated(Principal {
        user_id: subject,
        issuer,
        // Display and session metadata are not policy facts. They stay empty
        // so nothing beyond what a case states can influence a result.
        email: None,
        org_id: organization,
        roles,
        session_id: String::new(),
        auth_method,
        scopes,
        verified_claims,
    }))
}

/// A principal's `scopes`: the OAuth scopes its authentication verified, as
/// JWT validation captures them -- each a scope token, at most
/// [`MAX_PRINCIPAL_SCOPES`], kept sorted and unique. Omitted, the case states
/// no scope fact, so a matcher that reads scopes is indeterminate; `[]` is a
/// token that granted none.
fn parse_scopes(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<Vec<String>> {
    let Value::Array(items) = value else {
        diagnostics.push(
            "invalid_type",
            pointer,
            "scopes must be an array of strings",
        );
        return None;
    };
    if items.len() > MAX_PRINCIPAL_SCOPES {
        diagnostics.push(
            "too_many_facts",
            pointer,
            format!("at most {MAX_PRINCIPAL_SCOPES} scopes may be stated"),
        );
        return None;
    }
    let mut scopes = Vec::with_capacity(items.len());
    let mut valid = true;
    for (index, item) in items.iter().enumerate() {
        match item.as_str() {
            Some(scope) if is_scope_token(scope) => scopes.push(scope.to_owned()),
            Some(_) => {
                diagnostics.push(
                    "invalid_value",
                    &format!("{pointer}/{index}"),
                    "a scope is an OAuth scope token: 1 to 256 bytes of visible ASCII without a space, a quote or a backslash",
                );
                valid = false;
            }
            None => {
                diagnostics.push(
                    "invalid_type",
                    &format!("{pointer}/{index}"),
                    "expected a string",
                );
                valid = false;
            }
        }
    }
    scopes.sort_unstable();
    scopes.dedup();
    valid.then_some(scopes)
}

/// A principal's `claims`: an object from each allowlisted claim name its
/// JWT validation verified to what it carried -- a string, boolean or
/// number, or a list of at most [`MAX_VERIFIED_CLAIM_VALUES`] strings, `[]`
/// being a claim the token did not carry. A name it omits was not captured,
/// so a `claim` condition that reads it is indeterminate. Names are held to
/// the rule an allowlist is; values are never quoted in a diagnostic.
fn parse_claims(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<Vec<VerifiedClaim>> {
    let map = object(value, pointer, diagnostics)?;
    if map.len() > MAX_VERIFIED_CLAIMS {
        diagnostics.push(
            "too_many_facts",
            pointer,
            format!("at most {MAX_VERIFIED_CLAIMS} claims may be stated"),
        );
        return None;
    }
    let mut claims = Vec::with_capacity(map.len());
    let mut valid = true;
    for (name, value) in map {
        let member = member_pointer(pointer, name);
        if verified_claim_name_problem(name).is_some() {
            diagnostics.push(
                "forbidden_field",
                &member,
                "a claim is one a verified_claims allowlist may list: 1 to 256 bytes, and never the issuer, subject, audience, scopes, email or credential metadata",
            );
            valid = false;
            continue;
        }
        let values = match value {
            Value::String(text) if is_verified_claim_text(text) => vec![value.clone()],
            Value::Bool(_) | Value::Number(_) => vec![value.clone()],
            Value::Array(items)
                if items.len() <= MAX_VERIFIED_CLAIM_VALUES
                    && items
                        .iter()
                        .all(|item| item.as_str().is_some_and(is_verified_claim_text)) =>
            {
                items.clone()
            }
            _ => {
                diagnostics.push(
                    "invalid_value",
                    &member,
                    "a claim is a string of at most 256 bytes without control characters, a boolean, a number, or a list of at most 32 such strings",
                );
                valid = false;
                continue;
            }
        };
        claims.push(VerifiedClaim {
            name: name.clone(),
            values,
        });
    }
    claims.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    valid.then_some(claims)
}

fn parse_http_request(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<HttpRequest> {
    let map = object(value, pointer, diagnostics)?;
    check_members(
        map,
        pointer,
        &["method", "path", "host", "target"],
        diagnostics,
    );
    let method = required(map, "method", pointer, diagnostics)
        .and_then(|value| parse_method(value, &format!("{pointer}/method"), diagnostics));
    let path = required(map, "path", pointer, diagnostics).and_then(|value| {
        parse_path(
            value,
            &format!("{pointer}/path"),
            PathKind::Request,
            diagnostics,
        )
    });
    let host = match map.get("host") {
        None => Some(None),
        Some(value) => parse_host(value, &format!("{pointer}/host"), diagnostics).map(Some),
    };
    let target = match map.get("target") {
        None => Some(SyntheticTarget::Contextless),
        Some(value) => parse_target(value, &format!("{pointer}/target"), diagnostics),
    };
    Some(HttpRequest {
        method: method?,
        path: path?,
        host: host?,
        target: target?,
    })
}

fn parse_target(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<SyntheticTarget> {
    let map = object(value, pointer, diagnostics)?;
    let kind_pointer = format!("{pointer}/kind");
    let kind = match required(map, "kind", pointer, diagnostics)?.as_str() {
        Some(kind @ ("contextless" | "mcp_alias" | "proxy_dispatch" | "gateway_routing")) => kind,
        _ => {
            diagnostics.push(
                "invalid_value",
                &kind_pointer,
                "target kind must be one of \"contextless\", \"mcp_alias\", \"proxy_dispatch\" or, in a simulation, \"gateway_routing\"",
            );
            return None;
        }
    };
    match kind {
        "contextless" => {
            check_members(map, pointer, &["kind"], diagnostics);
            Some(SyntheticTarget::Contextless)
        }
        "gateway_routing" => {
            check_members(map, pointer, &["kind"], diagnostics);
            Some(SyntheticTarget::GatewayRouting(None))
        }
        "mcp_alias" => {
            check_members(map, pointer, &["kind", "canonical_path"], diagnostics);
            let canonical_path =
                required(map, "canonical_path", pointer, diagnostics).and_then(|value| {
                    parse_path(
                        value,
                        &format!("{pointer}/canonical_path"),
                        PathKind::Request,
                        diagnostics,
                    )
                })?;
            Some(SyntheticTarget::McpAlias { canonical_path })
        }
        _ => {
            check_members(
                map,
                pointer,
                &[
                    "kind",
                    "upstream_origin",
                    "route_id",
                    "route_host",
                    "route_path_prefix",
                ],
                diagnostics,
            );
            let upstream_origin =
                required(map, "upstream_origin", pointer, diagnostics).and_then(|value| {
                    parse_upstream_origin(value, &format!("{pointer}/upstream_origin"), diagnostics)
                });
            let route_id = optional_fact(map, "route_id", pointer, diagnostics);
            let route_host = match map.get("route_host") {
                None => Some(None),
                Some(value) => {
                    parse_host(value, &format!("{pointer}/route_host"), diagnostics).map(Some)
                }
            };
            let route_path_prefix = optional_fact(map, "route_path_prefix", pointer, diagnostics)
                .and_then(|prefix| match prefix {
                    Some(prefix) if !prefix.starts_with('/') => {
                        diagnostics.push(
                            "invalid_value",
                            &format!("{pointer}/route_path_prefix"),
                            "route_path_prefix must be an absolute path prefix",
                        );
                        None
                    }
                    prefix => Some(prefix),
                });
            Some(SyntheticTarget::ProxyDispatch(DispatchFacts {
                route_id: route_id?,
                route_host: route_host?,
                route_path_prefix: route_path_prefix?,
                upstream_origin: upstream_origin?,
            }))
        }
    }
}

/// A dispatch fact that is bounded, non-empty and free of whitespace and
/// control characters; `Ok(None)` when absent.
fn optional_fact(
    map: &Map<String, Value>,
    key: &str,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<Option<String>> {
    let Some(value) = map.get(key) else {
        return Some(None);
    };
    let pointer = format!("{pointer}/{key}");
    let fact = bounded_string(value, &pointer, MAX_DISPATCH_FACT_BYTES, diagnostics)?;
    if fact.bytes().any(|byte| byte <= b' ' || byte == 127) {
        diagnostics.push(
            "invalid_value",
            &pointer,
            "a dispatch fact must not contain whitespace or control characters",
        );
        return None;
    }
    Some(Some(fact))
}

/// The selected upstream's origin, in the form production records it: the
/// ASCII serialization of an `http` or `https` origin, or a logical pool
/// origin `pool:<route id>`. It is a label the evaluator compares, never an
/// address anything connects to, so a URL with credentials, a path, a query
/// or a fragment is refused rather than reduced to its origin.
fn parse_upstream_origin(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<String> {
    let origin = bounded_string(value, pointer, MAX_DISPATCH_FACT_BYTES, diagnostics)?;
    let invalid = |diagnostics: &mut Diagnostics| {
        diagnostics.push(
            "invalid_origin",
            pointer,
            "upstream_origin must be an http or https origin without credentials, path, query or fragment, or \"pool:<route id>\"",
        );
        None
    };
    if let Some(route_id) = origin.strip_prefix("pool:") {
        if route_id.is_empty() || route_id.bytes().any(|byte| byte <= b' ' || byte == 127) {
            return invalid(diagnostics);
        }
        return Some(origin);
    }
    let Ok(url) = Url::parse(&origin) else {
        return invalid(diagnostics);
    };
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return invalid(diagnostics);
    }
    Some(url.origin().ascii_serialization())
}

fn parse_host(value: &Value, pointer: &str, diagnostics: &mut Diagnostics) -> Option<String> {
    let host = bounded_string(value, pointer, MAX_REQUEST_HOST_BYTES, diagnostics)?;
    // The routing lane compares hosts without their port, and so does the
    // evaluator, so a case states the host the way that lane sees it.
    if !is_bare_host(&host) || host.bytes().any(|byte| byte <= b' ' || byte == 127) {
        diagnostics.push(
            "invalid_host",
            pointer,
            "host must be a bare host name or address without a port",
        );
        return None;
    }
    Some(host)
}

#[derive(Clone, Copy)]
enum PathKind {
    /// An inbound request path, under the evaluator's request-path rules.
    Request,
    /// A rendered tool HTTP path, which may carry percent-escapes.
    Rendered,
}

fn parse_method_and_path(
    value: &Value,
    pointer: &str,
    kind: PathKind,
    diagnostics: &mut Diagnostics,
) -> Option<(Method, String)> {
    let map = object(value, pointer, diagnostics)?;
    check_members(map, pointer, &["method", "path"], diagnostics);
    let method = required(map, "method", pointer, diagnostics)
        .and_then(|value| parse_method(value, &format!("{pointer}/method"), diagnostics));
    let path = required(map, "path", pointer, diagnostics)
        .and_then(|value| parse_path(value, &format!("{pointer}/path"), kind, diagnostics));
    Some((method?, path?))
}

fn parse_method(value: &Value, pointer: &str, diagnostics: &mut Diagnostics) -> Option<Method> {
    let method = bounded_string(value, pointer, MAX_REQUEST_METHOD_BYTES, diagnostics)?;
    match Method::from_bytes(method.as_bytes()) {
        Ok(method) => Some(method),
        Err(_) => {
            diagnostics.push(
                "invalid_method",
                pointer,
                "method must be an HTTP method token",
            );
            None
        }
    }
}

fn parse_path(
    value: &Value,
    pointer: &str,
    kind: PathKind,
    diagnostics: &mut Diagnostics,
) -> Option<String> {
    let path = string(value, pointer, diagnostics)?;
    // The evaluator's own predicates, so a case the parser accepts is never
    // one the evaluator refuses as malformed or oversized.
    let checked = match kind {
        PathKind::Request => validate_path(&path),
        PathKind::Rendered => validate_rendered_http_path(&path),
    };
    if checked.is_err() {
        diagnostics.push(
            "invalid_path",
            pointer,
            match kind {
                PathKind::Request => "path must be an absolute, already-separated request path without query, fragment, dot segments or control characters, within the request path limit",
                PathKind::Rendered => "path must be an absolute rendered tool path with valid percent-escapes, without query, fragment, dot segments or control characters, within the request path limit",
            },
        );
        return None;
    }
    Some(path)
}

/// `(operation, tool name)`. Only a `tool` case may name an operation; a
/// `tool_http` case is always the rendered-request lane.
fn parse_tool(
    value: &Value,
    pointer: &str,
    allow_operation: bool,
    diagnostics: &mut Diagnostics,
) -> Option<(ToolOperation, String)> {
    let map = object(value, pointer, diagnostics)?;
    let members: &[&str] = if allow_operation {
        &["name", "operation"]
    } else {
        &["name"]
    };
    check_members(map, pointer, members, diagnostics);
    let name = required(map, "name", pointer, diagnostics).and_then(|value| {
        bounded_string(
            value,
            &format!("{pointer}/name"),
            MAX_TOOL_NAME_BYTES,
            diagnostics,
        )
    });
    let operation = if !allow_operation {
        Some(ToolOperation::RenderedHttp)
    } else {
        match map.get("operation") {
            None => Some(ToolOperation::Invocation),
            Some(value) => {
                let operation = match value.as_str() {
                    Some("invocation") => Some(ToolOperation::Invocation),
                    Some("visibility") => Some(ToolOperation::Visibility),
                    Some("eligibility") => Some(ToolOperation::PolicyEligibility),
                    _ => None,
                };
                if operation.is_none() {
                    diagnostics.push(
                        "invalid_value",
                        &format!("{pointer}/operation"),
                        "operation must be one of \"invocation\", \"visibility\" or \"eligibility\"",
                    );
                }
                operation
            }
        }
    };
    Some((operation?, name?))
}

fn parse_decision_expectation<R>(
    value: &Value,
    pointer: &str,
    parse_reason: fn(&str) -> Option<R>,
    routes: bool,
    diagnostics: &mut Diagnostics,
) -> Option<DecisionExpectation<R>> {
    let map = object(value, pointer, diagnostics)?;
    check_members(
        map,
        pointer,
        &["logical", "effect", "reason", "matched"],
        diagnostics,
    );
    let logical = required(map, "logical", pointer, diagnostics).and_then(|value| {
        // `indeterminate` is not an expectation: every case states every fact
        // it depends on, so an indeterminate answer means the evaluator could
        // not decide, and a run reports that as incomplete, never as a pass.
        let logical = match value.as_str() {
            Some("allow") => Some(LogicalDecision::Allow),
            Some("deny") => Some(LogicalDecision::Deny),
            _ => None,
        };
        if logical.is_none() {
            diagnostics.push(
                "invalid_value",
                &format!("{pointer}/logical"),
                "logical must be \"allow\" or \"deny\"",
            );
        }
        logical
    });
    let effect = match map.get("effect") {
        None => Some(None),
        Some(value) => {
            let effect = match value.as_str() {
                Some("allow") => Some(PolicyEffect::Allow),
                Some("block") => Some(PolicyEffect::Block),
                Some("observe") => Some(PolicyEffect::Observe),
                _ => None,
            };
            if effect.is_none() {
                diagnostics.push(
                    "invalid_value",
                    &format!("{pointer}/effect"),
                    "effect must be \"allow\", \"block\" or \"observe\"",
                );
            }
            effect.map(Some)
        }
    };
    let reason = match map.get("reason") {
        None => Some(None),
        Some(value) => {
            let reason = value.as_str().and_then(parse_reason);
            if reason.is_none() {
                diagnostics.push(
                    "invalid_value",
                    &format!("{pointer}/reason"),
                    "reason must be one of the stable reason codes this lane reports",
                );
            }
            reason.map(Some)
        }
    };
    let matched = match map.get("matched") {
        None => Some(None),
        Some(value) => {
            parse_matched(value, &format!("{pointer}/matched"), routes, diagnostics).map(Some)
        }
    };
    Some(DecisionExpectation {
        logical: logical?,
        effect: effect?,
        reason: reason?,
        matched: matched?,
    })
}

fn parse_matched(
    value: &Value,
    pointer: &str,
    routes: bool,
    diagnostics: &mut Diagnostics,
) -> Option<MatchedExpectation> {
    if value.as_str() == Some("none") {
        return Some(MatchedExpectation::None);
    }
    let shape = if routes {
        "matched must be \"none\", {\"rule\": \"<rule id>\"} or {\"route\": <position>}"
    } else {
        "matched must be \"none\" or {\"rule\": \"<rule id>\"}"
    };
    let Value::Object(map) = value else {
        diagnostics.push("invalid_type", pointer, shape);
        return None;
    };
    match (map.len(), map.get("rule"), map.get("route")) {
        (1, Some(rule), None) => {
            let id = bounded_string(
                rule,
                &format!("{pointer}/rule"),
                MAX_DISPATCH_FACT_BYTES,
                diagnostics,
            )?;
            Some(MatchedExpectation::Rule(id))
        }
        (1, None, Some(route)) if routes => {
            index(route, &format!("{pointer}/route"), diagnostics).map(MatchedExpectation::Route)
        }
        _ => {
            diagnostics.push("invalid_value", pointer, shape);
            None
        }
    }
}

fn parse_rate_expectation(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<RateCaseExpectation> {
    let map = object(value, pointer, diagnostics)?;
    check_members(map, pointer, &["rate_override", "steps"], diagnostics);
    let selected =
        required(map, "rate_override", pointer, diagnostics).and_then(|value| match value {
            Value::Null => Some(RateExpectation::NoOverride),
            value => index(value, &format!("{pointer}/rate_override"), diagnostics)
                .map(RateExpectation::Override),
        });
    let steps = match map.get("steps") {
        None => Some(None),
        Some(value) => {
            parse_step_outcomes(value, &format!("{pointer}/steps"), diagnostics).map(Some)
        }
    };
    Some(RateCaseExpectation {
        selected: selected?,
        steps: steps?,
    })
}

/// The outcome expected of each step of a sequence, in order. Only the
/// outcomes: a test asserts what a bucket answered, never a trace.
fn parse_step_outcomes(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<Vec<StepOutcome>> {
    let Value::Array(items) = value else {
        diagnostics.push(
            "invalid_type",
            pointer,
            "steps must be an array of \"allowed\" or \"limited\"",
        );
        return None;
    };
    let mut steps = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        match item.as_str() {
            Some("allowed") => steps.push(StepOutcome::Allowed),
            Some("limited") => steps.push(StepOutcome::Limited),
            _ => {
                diagnostics.push(
                    "invalid_value",
                    &format!("{pointer}/{index}"),
                    "a step outcome is \"allowed\" or \"limited\"",
                );
                return None;
            }
        }
    }
    Some(steps)
}

/// What an egress case expects: the static egress lane's verdict, and
/// optionally the stable reason it gives. As for every lane, `indeterminate`
/// is not an expectation: a destination admitted without resolution evidence
/// is undecided, and a run reports it as incomplete, never as a pass.
fn parse_egress_expectation(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<DecisionExpectation<&'static str>> {
    let map = object(value, pointer, diagnostics)?;
    check_members(map, pointer, &["logical", "reason"], diagnostics);
    let logical = required(map, "logical", pointer, diagnostics).and_then(|value| {
        let logical = match value.as_str() {
            Some("allow") => Some(LogicalDecision::Allow),
            Some("deny") => Some(LogicalDecision::Deny),
            _ => None,
        };
        if logical.is_none() {
            diagnostics.push(
                "invalid_value",
                &format!("{pointer}/logical"),
                "logical must be \"allow\" or \"deny\"",
            );
        }
        logical
    });
    let reason = match map.get("reason") {
        None => Some(None),
        Some(value) => {
            let reason = value.as_str().and_then(parse_egress_reason);
            if reason.is_none() {
                diagnostics.push(
                    "invalid_value",
                    &format!("{pointer}/reason"),
                    "reason must be one of the stable reason codes the egress lane reports",
                );
            }
            reason.map(Some)
        }
    };
    Some(DecisionExpectation {
        logical: logical?,
        effect: None,
        reason: reason?,
        matched: None,
    })
}

/// The decisive reason codes of the static egress lane: `allowed`, and each
/// refusal in the order the lane checks. `incomplete` is absent on purpose;
/// see [`parse_egress_expectation`].
pub(crate) const EGRESS_REASONS: &[&str] = &[
    "allowed",
    "missing_host",
    "userinfo",
    "fragment",
    "scheme_not_allowed",
    "host_not_allowed",
    "missing_port",
    "port_not_allowed",
    "empty_resolution",
    "unexpected_resolved_port",
    "non_global_address",
];

pub(crate) fn parse_egress_reason(code: &str) -> Option<&'static str> {
    EGRESS_REASONS
        .iter()
        .copied()
        .find(|reason| *reason == code)
}

pub(crate) fn index(value: &Value, pointer: &str, diagnostics: &mut Diagnostics) -> Option<usize> {
    match value
        .as_u64()
        .filter(|index| *index <= MAX_EXPECTED_INDEX)
        .and_then(|index| usize::try_from(index).ok())
    {
        Some(index) => Some(index),
        None => {
            diagnostics.push(
                "invalid_value",
                pointer,
                format!("a position must be an integer from 0 to {MAX_EXPECTED_INDEX}"),
            );
            None
        }
    }
}

pub(crate) fn parse_http_reason(code: &str) -> Option<Reason> {
    // `incomplete` is absent on purpose; see `parse_decision_expectation`.
    match code {
        "matched_rule" => Some(Reason::MatchedRule),
        "missing_permission" => Some(Reason::MissingPermission),
        "missing_principal" => Some(Reason::MissingPrincipal),
        "default_allow" => Some(Reason::DefaultAllow),
        "default_deny" => Some(Reason::DefaultDeny),
        "host_policy_required" => Some(Reason::HostPolicyRequired),
        _ => None,
    }
}

pub(crate) fn parse_tool_reason(code: &str) -> Option<crate::policy_eval::tools::ToolReason> {
    use crate::policy_eval::tools::ToolReason;
    match code {
        "unknown_tool" => Some(ToolReason::UnknownTool),
        "disabled" => Some(ToolReason::Disabled),
        "role_not_allowed" => Some(ToolReason::RoleNotAllowed),
        "matched_rule" => Some(ToolReason::MatchedRule),
        "allowed" => Some(ToolReason::Allowed),
        "not_in_policy" => Some(ToolReason::NotInPolicy),
        "policy_disabled" => Some(ToolReason::PolicyDisabled),
        "principal_not_eligible" => Some(ToolReason::PrincipalNotEligible),
        "policy_denied" => Some(ToolReason::PolicyDenied),
        "eligible" => Some(ToolReason::Eligible),
        "no_http_rule" => Some(ToolReason::NoHttpRule),
        _ => None,
    }
}

pub(crate) fn object<'a>(
    value: &'a Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<&'a Map<String, Value>> {
    match value {
        Value::Object(map) => Some(map),
        _ => {
            diagnostics.push("invalid_type", pointer, "expected an object");
            None
        }
    }
}

pub(crate) fn required<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<&'a Value> {
    let value = map.get(key);
    if value.is_none() {
        diagnostics.push(
            "missing_field",
            &format!("{pointer}/{key}"),
            format!("{key} is required"),
        );
    }
    value
}

/// Refuse every member not in `allowed`, naming a credential-shaped one
/// separately. The member's value is never read.
pub(crate) fn check_members(
    map: &Map<String, Value>,
    pointer: &str,
    allowed: &[&str],
    diagnostics: &mut Diagnostics,
) {
    for key in map.keys() {
        if allowed.contains(&key.as_str()) {
            continue;
        }
        let member_pointer = member_pointer(pointer, key);
        if FORBIDDEN_MEMBERS.contains(&key.to_ascii_lowercase().as_str()) {
            diagnostics.push(
                "forbidden_field",
                &member_pointer,
                "a synthetic case never carries credentials, tokens, cookies or headers; describe the identity with principal facts instead",
            );
        } else {
            diagnostics.push("unknown_field", &member_pointer, "unknown member");
        }
    }
}

/// `pointer/key` with RFC 6901 escaping, or a placeholder for a member name
/// too long to repeat.
fn member_pointer(pointer: &str, key: &str) -> String {
    if key.len() > MAX_POINTER_MEMBER_BYTES {
        return format!("{pointer}/<member name longer than {MAX_POINTER_MEMBER_BYTES} bytes>");
    }
    format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1"))
}

pub(crate) fn string(
    value: &Value,
    pointer: &str,
    diagnostics: &mut Diagnostics,
) -> Option<String> {
    match value {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::String(_) => {
            diagnostics.push("invalid_value", pointer, "must not be empty");
            None
        }
        _ => {
            diagnostics.push("invalid_type", pointer, "expected a string");
            None
        }
    }
}

pub(crate) fn bounded_string(
    value: &Value,
    pointer: &str,
    max_bytes: usize,
    diagnostics: &mut Diagnostics,
) -> Option<String> {
    let text = string(value, pointer, diagnostics)?;
    if text.len() > max_bytes {
        diagnostics.push(
            "too_long",
            pointer,
            format!("may be at most {max_bytes} bytes"),
        );
        return None;
    }
    Some(text)
}
