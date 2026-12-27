use crate::auth::Principal;

use super::conditions::{CompiledCondition, PolicyFacts, Truth};
use super::rule::{
    PrincipalMatch, PrincipalMatcher, Rule, RuleAction, RuleDispatchKind, RuleDispatchMatcher,
};
use url::Url;

/// Precompiled first-match-wins evaluator for direct firewall rules.
///
/// The shared policy evaluator (`policy_eval::CompiledPolicy`) is its only
/// serving consumer: every live decision and analysis question that matches a
/// direct or tool-name rule asks the evaluator, which holds one of these per
/// compiled snapshot (#422). Other construction is confined to tests and the
/// frozen pre-cutover oracles they compare against; see
/// `docs/architecture/policy-evaluation-parity.md`.
#[derive(Debug, Clone)]
pub struct RuleMatcher {
    rules: Vec<CompiledRule>,
}

/// Decision returned by the first matching direct firewall rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDecision {
    pub rule_index: usize,
    pub action: RuleAction,
}

/// Trusted request dispatch identity established before RBAC evaluation.
#[derive(Clone, Copy, Debug)]
pub struct RuleDispatchContext<'a> {
    routing_context_known: bool,
    route_id: Option<&'a str>,
    route_host: Option<&'a str>,
    route_path_prefix: Option<&'a str>,
    upstream_origin: Option<&'a str>,
}

impl<'a> RuleDispatchContext<'a> {
    pub fn unknown() -> Self {
        Self {
            routing_context_known: false,
            route_id: None,
            route_host: None,
            route_path_prefix: None,
            upstream_origin: None,
        }
    }

    pub fn contextless() -> Self {
        Self {
            routing_context_known: true,
            route_id: None,
            route_host: None,
            route_path_prefix: None,
            upstream_origin: None,
        }
    }

    #[cfg(test)]
    pub fn classified(
        route_host: Option<&'a str>,
        route_path_prefix: Option<&'a str>,
        upstream_origin: Option<&'a str>,
    ) -> Self {
        Self {
            routing_context_known: true,
            route_id: None,
            route_host,
            route_path_prefix,
            upstream_origin,
        }
    }

    pub fn classified_with_route_id(
        route_id: Option<&'a str>,
        route_host: Option<&'a str>,
        route_path_prefix: Option<&'a str>,
        upstream_origin: Option<&'a str>,
    ) -> Self {
        Self {
            routing_context_known: true,
            route_id,
            route_host,
            route_path_prefix,
            upstream_origin,
        }
    }
}

/// What a scan of the direct rules found, under the precedence order the
/// caller asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RuleScan {
    /// The first rule the order reaches that certainly matches.
    Matched(RuleDecision),
    /// No rule matches.
    NoMatch,
    /// The order reached a rule whose conditions read a fact that was not
    /// captured before any rule that certainly matches, so which rule decides
    /// -- and whether any does -- cannot be told. Never an answer to act on.
    Undetermined { rule_index: usize },
}

impl RuleScan {
    /// The deciding rule, for a test over a rulebase without conditions,
    /// whose scans are always determined.
    #[cfg(test)]
    fn decided(self) -> Option<RuleDecision> {
        match self {
            Self::Matched(decision) => Some(decision),
            Self::NoMatch => None,
            Self::Undetermined { rule_index } => {
                panic!("rule {rule_index} reads a fact this test did not capture")
            }
        }
    }
}

impl RuleMatcher {
    pub fn new(rules: &[Rule]) -> Self {
        Self {
            rules: rules
                .iter()
                .enumerate()
                .map(|(rule_index, rule)| CompiledRule::new(rule_index, rule))
                .collect(),
        }
    }

    #[cfg(test)]
    pub fn evaluate(
        &self,
        method: &str,
        path: &str,
        principal: Option<&Principal>,
    ) -> Option<RuleDecision> {
        self.evaluate_with_dispatch(method, path, principal, RuleDispatchContext::contextless())
    }

    /// [`Self::scan_with_dispatch`] with no fact captured, for a test over a
    /// rulebase without conditions.
    #[cfg(test)]
    pub fn evaluate_with_dispatch(
        &self,
        method: &str,
        path: &str,
        principal: Option<&Principal>,
        dispatch_context: RuleDispatchContext<'_>,
    ) -> Option<RuleDecision> {
        self.scan_with_dispatch(
            method,
            path,
            principal,
            dispatch_context,
            &super::conditions::UNCAPTURED_FACTS,
        )
        .decided()
    }

    /// The first rule in source order that matches an HTTP request against
    /// the proxy origin selected before RBAC.
    pub(crate) fn scan_with_dispatch(
        &self,
        method: &str,
        path: &str,
        principal: Option<&Principal>,
        dispatch_context: RuleDispatchContext<'_>,
        facts: &PolicyFacts,
    ) -> RuleScan {
        first_match(self.rules.iter().map(|rule| {
            (
                rule,
                rule.http_truth(method, path, principal, dispatch_context, facts),
            )
        }))
    }

    /// The first rule in source order that enforces something and matches:
    /// [`Self::scan_with_dispatch`] over the rulebase without its shadow
    /// rules. A shadow rule records what it would refuse and decides nothing,
    /// so this is the rule that decides a request whose first match was one.
    pub(crate) fn scan_enforced_with_dispatch(
        &self,
        method: &str,
        path: &str,
        principal: Option<&Principal>,
        dispatch_context: RuleDispatchContext<'_>,
        facts: &PolicyFacts,
    ) -> RuleScan {
        first_match(
            self.rules
                .iter()
                .filter(|rule| rule.action != RuleAction::Shadow)
                .map(|rule| {
                    (
                        rule,
                        rule.enforced_http_truth(method, path, principal, dispatch_context, facts),
                    )
                }),
        )
    }

    /// [`Self::scan_equivalent_paths_with_dispatch`] over the rulebase
    /// without its shadow rules: a deny on either identity, else an allow.
    pub(crate) fn scan_enforced_equivalent_paths_with_dispatch(
        &self,
        method: &str,
        paths: &[&str],
        principal: Option<&Principal>,
        dispatch_context: RuleDispatchContext<'_>,
        facts: &PolicyFacts,
    ) -> RuleScan {
        for action in [RuleAction::Deny, RuleAction::Allow] {
            let scan = first_match(self.rules.iter().map(|rule| {
                let truth = if rule.action == action {
                    paths.iter().fold(Truth::False, |truth, path| {
                        truth.or_else(|| {
                            rule.enforced_http_truth(
                                method,
                                path,
                                principal,
                                dispatch_context,
                                facts,
                            )
                        })
                    })
                } else {
                    Truth::False
                };
                (rule, truth)
            }));
            if scan != RuleScan::NoMatch {
                return scan;
            }
        }
        RuleScan::NoMatch
    }

    /// Returns the first matching deny while ignoring allow and shadow rules,
    /// contextless.
    #[cfg(test)]
    pub fn evaluate_denies(
        &self,
        method: &str,
        path: &str,
        principal: Option<&Principal>,
    ) -> Option<RuleDecision> {
        self.evaluate_denies_with_dispatch(
            method,
            path,
            principal,
            RuleDispatchContext::contextless(),
        )
    }

    /// [`Self::scan_denies_with_dispatch`] with no fact captured, for a test
    /// over a rulebase without conditions.
    #[cfg(test)]
    pub fn evaluate_denies_with_dispatch(
        &self,
        method: &str,
        path: &str,
        principal: Option<&Principal>,
        dispatch_context: RuleDispatchContext<'_>,
    ) -> Option<RuleDecision> {
        self.scan_denies_with_dispatch(
            method,
            path,
            principal,
            dispatch_context,
            &super::conditions::UNCAPTURED_FACTS,
        )
        .decided()
    }

    /// The first dispatch-compatible deny, ignoring every other rule.
    pub(crate) fn scan_denies_with_dispatch(
        &self,
        method: &str,
        path: &str,
        principal: Option<&Principal>,
        dispatch_context: RuleDispatchContext<'_>,
        facts: &PolicyFacts,
    ) -> RuleScan {
        self.scan_matching_paths_by_action(
            method,
            &[path],
            principal,
            dispatch_context,
            &[RuleAction::Deny],
            facts,
        )
    }

    /// [`Self::scan_equivalent_paths_with_dispatch`] with no fact captured,
    /// for a test over a rulebase without conditions.
    #[cfg(test)]
    pub fn evaluate_equivalent_paths_with_dispatch(
        &self,
        method: &str,
        paths: &[&str],
        principal: Option<&Principal>,
        dispatch_context: RuleDispatchContext<'_>,
        denies_only: bool,
    ) -> Option<RuleDecision> {
        self.scan_equivalent_paths_with_dispatch(
            method,
            paths,
            principal,
            dispatch_context,
            denies_only,
            &super::conditions::UNCAPTURED_FACTS,
        )
        .decided()
    }

    /// Evaluates one request against equivalent path identities, preferring the
    /// most restrictive matching action across the full rulebase. This is used
    /// for MCP aliases where both the raw public path and canonical `/mcp`
    /// identity must participate without allowing either path's allow rule to
    /// suppress a deny or shadow on the other identity.
    pub(crate) fn scan_equivalent_paths_with_dispatch(
        &self,
        method: &str,
        paths: &[&str],
        principal: Option<&Principal>,
        dispatch_context: RuleDispatchContext<'_>,
        denies_only: bool,
        facts: &PolicyFacts,
    ) -> RuleScan {
        if denies_only {
            self.scan_matching_paths_by_action(
                method,
                paths,
                principal,
                dispatch_context,
                &[RuleAction::Deny],
                facts,
            )
        } else {
            self.scan_matching_paths_by_action(
                method,
                paths,
                principal,
                dispatch_context,
                &[RuleAction::Deny, RuleAction::Shadow, RuleAction::Allow],
                facts,
            )
        }
    }

    /// Action-major precedence: the first rule of the first action, in
    /// `actions` order, that matches any of `paths`. An undetermined rule
    /// stops the scan where it stands: under a more restrictive action it
    /// could be the decision, and under a less restrictive one it is reached
    /// only when nothing more restrictive matched.
    fn scan_matching_paths_by_action(
        &self,
        method: &str,
        paths: &[&str],
        principal: Option<&Principal>,
        dispatch_context: RuleDispatchContext<'_>,
        actions: &[RuleAction],
        facts: &PolicyFacts,
    ) -> RuleScan {
        for action in actions {
            let scan = first_match(self.rules.iter().map(|rule| {
                let truth = if &rule.action == action {
                    paths.iter().fold(Truth::False, |truth, path| {
                        truth.or_else(|| {
                            rule.http_truth(method, path, principal, dispatch_context, facts)
                        })
                    })
                } else {
                    Truth::False
                };
                (rule, truth)
            }));
            if scan != RuleScan::NoMatch {
                return scan;
            }
        }
        RuleScan::NoMatch
    }

    /// [`Self::scan_tool`] with no fact captured, for a test over a rulebase
    /// without conditions.
    #[cfg(test)]
    pub fn evaluate_tool(
        &self,
        tool_name: &str,
        principal: Option<&Principal>,
    ) -> Option<RuleDecision> {
        self.scan_tool(tool_name, principal, &super::conditions::UNCAPTURED_FACTS)
            .decided()
    }

    /// The first tool-name rule in source order that matches a tool call.
    pub(crate) fn scan_tool(
        &self,
        tool_name: &str,
        principal: Option<&Principal>,
        facts: &PolicyFacts,
    ) -> RuleScan {
        first_match(
            self.rules
                .iter()
                .map(|rule| (rule, rule.tool_truth(tool_name, principal, facts))),
        )
    }

    /// [`Self::scan_tool`] over the rulebase without its shadow rules.
    pub(crate) fn scan_enforced_tool(
        &self,
        tool_name: &str,
        principal: Option<&Principal>,
        facts: &PolicyFacts,
    ) -> RuleScan {
        first_match(
            self.rules
                .iter()
                .filter(|rule| rule.action != RuleAction::Shadow)
                .map(|rule| (rule, rule.tool_truth(tool_name, principal, facts))),
        )
    }
}

/// The first certain match in `rules`, unless an undetermined rule comes
/// first.
fn first_match<'a>(rules: impl Iterator<Item = (&'a CompiledRule, Truth)>) -> RuleScan {
    for (rule, truth) in rules {
        match truth {
            Truth::True => {
                return RuleScan::Matched(RuleDecision {
                    rule_index: rule.rule_index,
                    action: rule.action.clone(),
                })
            }
            Truth::Unknown => {
                return RuleScan::Undetermined {
                    rule_index: rule.rule_index,
                }
            }
            Truth::False => {}
        }
    }
    RuleScan::NoMatch
}

/// Standalone method matcher reusing the hardened, anchored implementation
/// backing `RuleMatcher`, for callers (e.g. rate-limit overrides) that need
/// the same semantics without a full `Rule`.
///
/// It answers what `MethodMatcher::new(methods).matches(method)` answers,
/// without building the matcher: this runs for every route a request reaches,
/// and the matcher copies the list each time it is built.
pub(crate) fn method_matches(methods: &[String], method: &str) -> bool {
    methods.is_empty()
        || methods.iter().any(|configured| configured.trim() == "*")
        || methods
            .iter()
            .any(|configured| configured.trim().eq_ignore_ascii_case(method))
}

/// Standalone path-pattern matcher reusing the hardened, anchored
/// implementation backing `RuleMatcher`, for callers (e.g. rate-limit
/// overrides) that need the same semantics without a full `Rule`.
pub(crate) fn path_pattern_matches(pattern: &str, path: &str) -> bool {
    PathPattern::new(pattern).matches(path)
}

/// One segment of a direct-rule path pattern, as the matcher compiles it.
///
/// For an analysis that reasons about which paths a pattern can match rather
/// than matching one path: [`pattern_segments`] reads a pattern with the
/// matcher's own segment parser, so an analysis and the matcher can never
/// disagree about what a segment is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PatternSegment<'a> {
    /// Matches exactly this path segment, which may be empty.
    Literal(&'a str),
    /// `*` or a valid `{name}` capture: exactly one non-empty segment.
    One,
    /// `**`: zero or more complete segments.
    Any,
    /// A capture-like segment that is not a valid capture: matches nothing.
    Never,
}

/// The segments of `pattern` as the matcher compiles them, or `None` for a
/// pattern that is not absolute and so matches no path.
pub(crate) fn pattern_segments(pattern: &str) -> Option<Vec<PatternSegment<'_>>> {
    absolute_path_segments(pattern).map(|segments| {
        segments
            .into_iter()
            .map(|segment| match PathSegment::new(segment) {
                PathSegment::Literal(_) => PatternSegment::Literal(segment),
                PathSegment::SingleWildcard | PathSegment::Capture => PatternSegment::One,
                PathSegment::DeepWildcard => PatternSegment::Any,
                PathSegment::Never => PatternSegment::Never,
            })
            .collect()
    })
}

/// Whether a method list matches every request method, as the matcher reads
/// it: empty, or naming `*`.
pub(crate) fn matches_every_method(methods: &[String]) -> bool {
    matches!(MethodMatcher::new(methods), MethodMatcher::Any)
}

/// Whether every request method `covered` matches is one `covering` matches,
/// both read as the matcher reads them. Exact: a list that matches every
/// method is covered only by another such list, and named methods compare
/// ASCII-case-insensitively, as a request's method does.
pub(crate) fn methods_cover(covering: &[String], covered: &[String]) -> bool {
    match (MethodMatcher::new(covering), MethodMatcher::new(covered)) {
        (MethodMatcher::Any, _) => true,
        (MethodMatcher::Exact(_), MethodMatcher::Any) => false,
        (MethodMatcher::Exact(covering), MethodMatcher::Exact(covered)) => {
            covered.iter().all(|method| {
                covering
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(method))
            })
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    rule_index: usize,
    enabled: bool,
    target: RuleTarget,
    principal: PrincipalMatcher,
    dispatch: Option<CompiledDispatchMatcher>,
    conditions: Option<CompiledCondition>,
    action: RuleAction,
}

#[derive(Debug, Clone)]
enum RuleTarget {
    Http {
        methods: MethodMatcher,
        path: PathPattern,
        /// The rule's `case_insensitive`: `path` was compiled from the
        /// pattern in ASCII lower case, and a request path is folded the
        /// same way before it is matched. Folding happens here rather than
        /// in `PathPattern`, which the pure-path microbenchmark compiles
        /// alone and pins.
        fold_ascii_case: bool,
        /// Set for a rule that refuses or would refuse (`deny`, `shadow`):
        /// `path` was compiled from the pattern without one final slash, and
        /// a request path loses one final slash before it is matched, so the
        /// rule covers `/orders` and `/orders/` alike whichever of the two
        /// its pattern spells. Upstreams commonly serve both as one
        /// resource, and a refusal that the other spelling walks past
        /// protects nothing. An allow rule matches as written: it must not
        /// reach a path nobody named.
        ///
        either_final_slash: bool,
        /// The rule's pattern exactly as written, kept when `path` holds it
        /// without its final slash. Everything the pattern matched as
        /// written it still matches: the slash-free look is added to the
        /// look as written and never replaces it. A pattern with an empty
        /// segment inside it, such as `/orders/**//**`, matches
        /// `/orders/7/` only with that final slash in place.
        path_as_written: Option<PathPattern>,
    },
    Tool {
        tool_name: String,
    },
}

#[derive(Debug, Clone)]
struct CompiledDispatchMatcher {
    kind: RuleDispatchKind,
    upstream_origin: Option<String>,
    route_id: Option<String>,
    valid: bool,
}

impl CompiledDispatchMatcher {
    fn new(matcher: &RuleDispatchMatcher) -> Self {
        let upstream_origin = matcher
            .upstream_origin
            .as_deref()
            .and_then(|origin| Url::parse(origin).ok())
            .map(|origin| origin.origin().ascii_serialization());
        let valid = match matcher.kind {
            RuleDispatchKind::Contextless => {
                matcher.upstream_origin.is_none() && matcher.route_id.is_none()
            }
            RuleDispatchKind::Legacy => upstream_origin.is_some() && matcher.route_id.is_none(),
            RuleDispatchKind::Route => {
                matcher.upstream_origin.is_none() && matcher.route_id.is_some()
            }
        };

        Self {
            kind: matcher.kind,
            upstream_origin,
            route_id: matcher.route_id.clone(),
            valid,
        }
    }

    fn matches(&self, context: RuleDispatchContext<'_>) -> bool {
        if !self.valid || !context.routing_context_known {
            return false;
        }

        match self.kind {
            RuleDispatchKind::Contextless => {
                context.route_id.is_none()
                    && context.route_host.is_none()
                    && context.route_path_prefix.is_none()
                    && context.upstream_origin.is_none()
            }
            RuleDispatchKind::Legacy => {
                context.route_host.is_none()
                    && context.route_path_prefix.is_none()
                    && self.upstream_origin.as_deref() == context.upstream_origin
            }
            RuleDispatchKind::Route => self.route_id.as_deref() == context.route_id,
        }
    }
}

/// `path` without one final slash. The root path is left as it is, and so
/// is a second final slash: `/orders//` is not a spelling of `/orders`.
///
/// It stands above `MethodMatcher` on purpose: the path microbenchmark
/// compiles everything from there down as a crate of its own, with warnings
/// denied, and nothing there calls this.
fn without_final_slash(path: &str) -> &str {
    match path.strip_suffix('/') {
        Some(rest) if !rest.is_empty() && !rest.ends_with('/') => rest,
        _ => path,
    }
}

impl CompiledRule {
    fn new(rule_index: usize, rule: &Rule) -> Self {
        let target = match rule.tool_name.as_ref() {
            Some(tool_name) => RuleTarget::Tool {
                tool_name: tool_name.clone(),
            },
            None => {
                let either_final_slash =
                    matches!(rule.action, RuleAction::Deny | RuleAction::Shadow);
                let pattern = if either_final_slash {
                    without_final_slash(&rule.path)
                } else {
                    rule.path.as_str()
                };
                let compile = |pattern: &str| {
                    if rule.case_insensitive {
                        PathPattern::new(&pattern.to_ascii_lowercase())
                    } else {
                        PathPattern::new(pattern)
                    }
                };
                RuleTarget::Http {
                    methods: MethodMatcher::new(&rule.methods),
                    path: compile(pattern),
                    fold_ascii_case: rule.case_insensitive,
                    either_final_slash,
                    path_as_written: (pattern.len() != rule.path.len())
                        .then(|| compile(&rule.path)),
                }
            }
        };

        Self {
            rule_index,
            enabled: rule.enabled,
            target,
            principal: rule.principal.clone(),
            dispatch: rule.dispatch.as_ref().map(CompiledDispatchMatcher::new),
            conditions: rule.conditions.as_ref().map(CompiledCondition::new),
            action: rule.action.clone(),
        }
    }

    /// Whether this rule matches an HTTP request. Conditions are read only
    /// once every other predicate holds, so a rule that cannot match for a
    /// known reason is never undetermined.
    fn http_truth(
        &self,
        method: &str,
        path: &str,
        principal: Option<&Principal>,
        dispatch_context: RuleDispatchContext<'_>,
        facts: &PolicyFacts,
    ) -> Truth {
        let RuleTarget::Http {
            methods,
            path: rule_path,
            fold_ascii_case,
            either_final_slash,
            path_as_written,
        } = &self.target
        else {
            return Truth::False;
        };

        // A rule that refuses looks twice: at the path and the pattern with
        // one final slash gone from each, and at both exactly as written.
        // The second look runs only where it differs from the first, so a
        // path and a pattern that both end without a slash are matched
        // once, as for an allow rule.
        let matches_either_spelling = |path: &str| {
            if !*either_final_slash {
                return rule_path.matches(path);
            }
            let trimmed = without_final_slash(path);
            if rule_path.matches(trimmed) {
                return true;
            }
            match path_as_written {
                Some(as_written) => as_written.matches(path),
                None => trimmed.len() != path.len() && rule_path.matches(path),
            }
        };
        let path_matches = || {
            if *fold_ascii_case {
                matches_either_spelling(&path.to_ascii_lowercase())
            } else {
                matches_either_spelling(path)
            }
        };
        let predicates_hold = self.enabled
            && methods.matches(method)
            && path_matches()
            && self
                .dispatch
                .as_ref()
                .is_none_or(|dispatch| dispatch.matches(dispatch_context))
            && self.principal.matches(principal);
        self.with_conditions(predicates_hold, principal, facts)
    }

    /// [`Self::http_truth`] for the scan a first-matching shadow rule adds.
    /// That scan is extra work on a request the shadow would have ended, so
    /// a rule whose first path segment already rules it out is answered here,
    /// without the matcher's allocations.
    fn enforced_http_truth(
        &self,
        method: &str,
        path: &str,
        principal: Option<&Principal>,
        dispatch_context: RuleDispatchContext<'_>,
        facts: &PolicyFacts,
    ) -> Truth {
        if self.first_segment_rules_out(path) {
            return Truth::False;
        }
        self.http_truth(method, path, principal, dispatch_context, facts)
    }

    /// Whether the rule's path cannot match `path` because the pattern opens
    /// with a literal segment that is not the path's first segment. A literal
    /// in first place matches exactly that segment and nothing else can stand
    /// before it, so this is the matcher's own answer for these rules. `false`
    /// means only "not told here".
    fn first_segment_rules_out(&self, path: &str) -> bool {
        let RuleTarget::Http {
            path: rule_path,
            fold_ascii_case: false,
            ..
        } = &self.target
        else {
            return false;
        };
        let Some(PathSegment::Literal(literal)) =
            rule_path.segments.as_deref().and_then(<[_]>::first)
        else {
            return false;
        };
        let Some(tail) = path.strip_prefix('/') else {
            return false;
        };
        tail.split('/').next() != Some(literal.as_str())
    }

    fn tool_truth(
        &self,
        tool_name: &str,
        principal: Option<&Principal>,
        facts: &PolicyFacts,
    ) -> Truth {
        let RuleTarget::Tool {
            tool_name: rule_tool_name,
        } = &self.target
        else {
            return Truth::False;
        };

        let predicates_hold =
            self.enabled && rule_tool_name == tool_name && self.principal.matches(principal);
        self.with_conditions(predicates_hold, principal, facts)
    }

    fn with_conditions(
        &self,
        predicates_hold: bool,
        principal: Option<&Principal>,
        facts: &PolicyFacts,
    ) -> Truth {
        if !predicates_hold {
            return Truth::False;
        }
        self.conditions.as_ref().map_or(Truth::True, |conditions| {
            conditions.evaluate(principal, facts)
        })
    }
}

#[derive(Debug, Clone)]
enum MethodMatcher {
    Any,
    Exact(Vec<String>),
}

impl MethodMatcher {
    fn new(methods: &[String]) -> Self {
        if methods.is_empty() {
            return Self::Any;
        }

        let mut exact_methods = Vec::with_capacity(methods.len());
        for method in methods {
            let method = method.trim();
            if method == "*" {
                return Self::Any;
            }
            exact_methods.push(method.to_owned());
        }

        Self::Exact(exact_methods)
    }

    fn matches(&self, method: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(methods) => methods
                .iter()
                .any(|configured| configured.eq_ignore_ascii_case(method)),
        }
    }
}

#[derive(Debug, Clone)]
struct PathPattern {
    segments: Option<Vec<PathSegment>>,
}

impl PathPattern {
    fn new(pattern: &str) -> Self {
        let segments = absolute_path_segments(pattern).map(|segments| {
            segments
                .iter()
                .map(|segment| PathSegment::new(segment))
                .collect()
        });

        Self { segments }
    }

    fn matches(&self, path: &str) -> bool {
        let Some(pattern_segments) = self.segments.as_deref() else {
            return false;
        };
        let Some(path_segments) = absolute_path_segments(path) else {
            return false;
        };

        path_segments_match(pattern_segments, &path_segments)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathSegment {
    Literal(String),
    SingleWildcard,
    DeepWildcard,
    Capture,
    Never,
}

impl PathSegment {
    fn new(segment: &str) -> Self {
        match segment {
            "*" => Self::SingleWildcard,
            "**" => Self::DeepWildcard,
            _ if is_capture_segment(segment) => Self::Capture,
            _ if has_capture_delimiter(segment) => Self::Never,
            _ => Self::Literal(segment.to_owned()),
        }
    }

    fn matches(&self, path_segment: &str) -> bool {
        match self {
            Self::Literal(literal) => literal == path_segment,
            Self::SingleWildcard | Self::Capture => !path_segment.is_empty(),
            Self::DeepWildcard | Self::Never => false,
        }
    }
}

fn absolute_path_segments(value: &str) -> Option<Vec<&str>> {
    let tail = value.strip_prefix('/')?;

    if tail.is_empty() {
        return Some(Vec::new());
    }

    Some(tail.split('/').collect())
}

fn path_segments_match(pattern: &[PathSegment], path: &[&str]) -> bool {
    let mut reachable = vec![false; path.len() + 1];
    reachable[0] = true;

    for segment in pattern {
        let mut next_reachable = vec![false; path.len() + 1];

        if *segment == PathSegment::DeepWildcard {
            let mut can_reach_here = false;
            for index in 0..=path.len() {
                can_reach_here |= reachable[index];
                next_reachable[index] = can_reach_here;
            }
        } else {
            for (index, path_segment) in path.iter().enumerate() {
                if reachable[index] && segment.matches(path_segment) {
                    next_reachable[index + 1] = true;
                }
            }
        }

        reachable = next_reachable;
    }

    reachable[path.len()]
}

fn is_capture_segment(segment: &str) -> bool {
    let Some(name) = segment
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
    else {
        return false;
    };

    is_valid_capture_name(name)
}

fn has_capture_delimiter(segment: &str) -> bool {
    segment.bytes().any(|byte| matches!(byte, b'{' | b'}'))
}

fn is_valid_capture_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };

    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use proptest::strategy::ValueTree;
    use proptest::test_runner::{Config as ProptestConfig, TestRunner};

    use gateway_config::rbac::find_malformed_capture_segment;

    use super::*;
    use crate::auth::{AuthMethod, Principal};

    #[test]
    fn example_rule_matches_one_user_segment_for_role() {
        let matcher = RuleMatcher::new(&[Rule {
            case_insensitive: false,
            id: None,
            metadata: None,
            enabled: true,
            methods: vec!["GET".to_owned()],
            path: "/api/users/*".to_owned(),
            tool_name: None,
            dispatch: None,
            principal: PrincipalMatcher {
                roles: vec!["support".to_owned()],
                issuers: Vec::new(),
                auth_methods: Vec::new(),
                principal_ids: Vec::new(),
            },
            action: RuleAction::Allow,
            conditions: None,
        }]);
        let principal = test_principal("user-123", &["support"], AuthMethod::Bearer);

        assert_eq!(
            matcher.evaluate("GET", "/api/users/42", Some(&principal)),
            Some(RuleDecision {
                rule_index: 0,
                action: RuleAction::Allow,
            })
        );
        assert_eq!(
            matcher.evaluate("GET", "/api/users/42/sessions", Some(&principal)),
            None
        );
        assert_eq!(
            matcher.evaluate("GET", "/api/users", Some(&principal)),
            None
        );
        assert_eq!(matcher.evaluate("GET", "/api/users/42", None), None);
    }

    #[test]
    fn dispatch_bound_rules_match_only_the_authored_proxy_origin() {
        let mut legacy_bound = rule(&["GET"], "/reports/{id}", RuleAction::Allow);
        legacy_bound.dispatch = Some(RuleDispatchMatcher::legacy(
            "http://127.0.0.1:41001".to_owned(),
        ));
        let matcher = RuleMatcher::new(&[legacy_bound]);

        assert!(matcher
            .evaluate_with_dispatch(
                "GET",
                "/reports/123",
                None,
                RuleDispatchContext::classified(None, None, Some("http://127.0.0.1:41001")),
            )
            .is_some());
        assert_eq!(
            matcher.evaluate_with_dispatch(
                "GET",
                "/reports/123",
                None,
                RuleDispatchContext::classified(None, None, Some("http://127.0.0.1:41002")),
            ),
            None
        );
        assert_eq!(
            matcher.evaluate_with_dispatch(
                "GET",
                "/reports/123",
                None,
                RuleDispatchContext::classified(
                    None,
                    Some("/reports"),
                    Some("http://127.0.0.1:41001"),
                ),
            ),
            None
        );
        assert_eq!(
            matcher.evaluate_with_dispatch(
                "GET",
                "/reports/123",
                None,
                RuleDispatchContext::unknown(),
            ),
            None
        );
        assert_eq!(matcher.evaluate("GET", "/reports/123", None), None);

        let mut normalized = rule(&["GET"], "/normalized/{id}", RuleAction::Allow);
        normalized.dispatch = Some(RuleDispatchMatcher::legacy(
            "https://EXAMPLE.TEST:443".to_owned(),
        ));
        let matcher = RuleMatcher::new(&[normalized]);
        assert!(matcher
            .evaluate_with_dispatch(
                "GET",
                "/normalized/123",
                None,
                RuleDispatchContext::classified(None, None, Some("https://example.test")),
            )
            .is_some());

        let mut contextless = rule(&["GET"], "/local/{id}", RuleAction::Allow);
        contextless.dispatch = Some(RuleDispatchMatcher::contextless());
        let matcher = RuleMatcher::new(&[contextless]);
        assert!(matcher.evaluate("GET", "/local/123", None).is_some());
        assert_eq!(
            matcher.evaluate_with_dispatch(
                "GET",
                "/local/123",
                None,
                RuleDispatchContext::classified(None, None, Some("http://127.0.0.1:41002")),
            ),
            None
        );
    }

    #[test]
    fn route_dispatch_matches_only_the_trusted_logical_route_id() {
        let mut route_bound = rule(&["GET"], "/reports/{id}", RuleAction::Deny);
        route_bound.dispatch = Some(RuleDispatchMatcher::route("payments".to_owned()));
        let matcher = RuleMatcher::new(&[route_bound]);

        assert!(matcher
            .evaluate_with_dispatch(
                "GET",
                "/reports/123",
                None,
                RuleDispatchContext::classified_with_route_id(
                    Some("payments"),
                    None,
                    None,
                    Some("pool:payments"),
                ),
            )
            .is_some());
        for context in [
            RuleDispatchContext::classified_with_route_id(
                Some("inventory"),
                None,
                None,
                Some("pool:inventory"),
            ),
            RuleDispatchContext::classified(None, None, Some("pool:payments")),
            RuleDispatchContext::unknown(),
            RuleDispatchContext::contextless(),
        ] {
            assert_eq!(
                matcher.evaluate_with_dispatch("GET", "/reports/123", None, context),
                None
            );
        }

        assert!(matcher
            .evaluate_with_dispatch(
                "GET",
                "/reports/123",
                None,
                RuleDispatchContext::classified_with_route_id(
                    Some("payments"),
                    Some("payments.example.test"),
                    Some("/reports"),
                    Some("pool:payments"),
                ),
            )
            .is_some());
    }

    #[test]
    fn rules_without_dispatch_binding_remain_global() {
        let matcher = RuleMatcher::new(&[rule(&["GET"], "/reports/{id}", RuleAction::Deny)]);

        assert!(matcher.evaluate("GET", "/reports/123", None).is_some());
        assert!(matcher
            .evaluate_with_dispatch(
                "GET",
                "/reports/123",
                None,
                RuleDispatchContext::classified(
                    None,
                    Some("/reports"),
                    Some("http://127.0.0.1:41002"),
                ),
            )
            .is_some());
    }

    #[test]
    fn path_patterns_are_anchored_to_whole_segments() {
        let user_matcher = RuleMatcher::new(&[rule(&[], "/api/users/*", RuleAction::Allow)]);

        assert_eq!(
            user_matcher.evaluate("GET", "/api/users/42", None),
            Some(RuleDecision {
                rule_index: 0,
                action: RuleAction::Allow,
            })
        );
        assert_eq!(
            user_matcher.evaluate("GET", "/api/users/42/extra", None),
            None
        );
        assert_eq!(user_matcher.evaluate("GET", "/api/usersXYZ", None), None);

        let deep_matcher = RuleMatcher::new(&[rule(&[], "/api/**", RuleAction::Deny)]);
        assert_eq!(deep_matcher.evaluate("GET", "/apiFOO", None), None);
    }

    #[test]
    fn deep_wildcard_matches_zero_or_more_complete_segments() {
        let matcher = RuleMatcher::new(&[rule(&[], "/api/**", RuleAction::Allow)]);

        assert_eq!(
            matcher.evaluate("GET", "/api", None),
            Some(RuleDecision {
                rule_index: 0,
                action: RuleAction::Allow,
            })
        );
        assert_eq!(
            matcher.evaluate("GET", "/api/a/b/c", None),
            Some(RuleDecision {
                rule_index: 0,
                action: RuleAction::Allow,
            })
        );
        assert_eq!(matcher.evaluate("GET", "/apiFOO", None), None);
    }

    #[test]
    fn capture_matches_exactly_one_non_empty_segment() {
        let matcher = RuleMatcher::new(&[rule(&[], "/api/{name}/profile", RuleAction::Allow)]);

        assert_eq!(
            matcher.evaluate("GET", "/api/alice/profile", None),
            Some(RuleDecision {
                rule_index: 0,
                action: RuleAction::Allow,
            })
        );
        assert_eq!(matcher.evaluate("GET", "/api//profile", None), None);
        assert_eq!(
            matcher.evaluate("GET", "/api/alice/photos/profile", None),
            None
        );
    }

    #[test]
    fn method_matching_is_exact_case_insensitive_token_matching() {
        let matcher = RuleMatcher::new(&[rule(&["GET"], "/data", RuleAction::Allow)]);

        assert_eq!(
            matcher.evaluate("get", "/data", None),
            Some(RuleDecision {
                rule_index: 0,
                action: RuleAction::Allow,
            })
        );
        assert_eq!(matcher.evaluate("GETX", "/data", None), None);
        assert_eq!(matcher.evaluate("POST", "/data", None), None);
    }

    #[test]
    fn first_matching_rule_wins() {
        let matcher = RuleMatcher::new(&[
            rule(&["GET"], "/admin/**", RuleAction::Deny),
            rule(&["GET"], "/admin/settings", RuleAction::Allow),
        ]);

        assert_eq!(
            matcher.evaluate("GET", "/admin/settings", None),
            Some(RuleDecision {
                rule_index: 0,
                action: RuleAction::Deny,
            })
        );
    }

    #[test]
    fn a_rule_that_refuses_covers_a_path_with_or_without_its_final_slash() {
        let decision = |action: RuleAction, pattern: &str, path: &str| {
            RuleMatcher::new(&[rule(&["GET"], pattern, action)])
                .evaluate("GET", path, None)
                .is_some()
        };

        for action in [RuleAction::Deny, RuleAction::Shadow] {
            for (pattern, path) in [
                ("/orders", "/orders/"),
                ("/orders/", "/orders"),
                ("/orders/", "/orders/"),
                ("/orders", "/orders"),
                ("/orders/{id}", "/orders/7/"),
                ("/orders/*/", "/orders/7"),
                ("/orders/**", "/orders/"),
                ("/orders/**", "/orders/7/"),
                // An empty segment inside a pattern needs the path's final
                // slash to match at all, so the look as written must stay.
                ("/orders/**//**", "/orders/7/"),
                ("/orders//", "/orders//"),
                ("/", "/"),
            ] {
                assert!(
                    decision(action.clone(), pattern, path),
                    "{action:?} {pattern} {path}"
                );
            }
            // One slash, and only a final one: nothing else is a spelling
            // of the same resource.
            for (pattern, path) in [
                ("/orders", "/orders//"),
                ("/orders", "/orders/7"),
                ("/orders", "/orders-old/"),
                ("/orders/*", "/orders/"),
                ("/orders/", "/"),
                ("/", "/orders/"),
            ] {
                assert!(
                    !decision(action.clone(), pattern, path),
                    "{action:?} {pattern} {path}"
                );
            }
        }

        // An allow rule matches as written, so it never reaches a path
        // nobody named.
        assert!(decision(RuleAction::Allow, "/orders", "/orders"));
        assert!(!decision(RuleAction::Allow, "/orders", "/orders/"));
        assert!(!decision(RuleAction::Allow, "/orders/", "/orders"));

        // With letter case ignored as well.
        let mut folded = rule(&["GET"], "/Orders", RuleAction::Deny);
        folded.case_insensitive = true;
        assert!(RuleMatcher::new(&[folded])
            .evaluate("GET", "/ORDERS/", None)
            .is_some());
    }

    #[test]
    fn a_case_insensitive_deny_rule_folds_ascii_letters_in_literal_segments_only() {
        let mut folded = rule(&["GET"], "/Vault/{Key}/**", RuleAction::Deny);
        folded.case_insensitive = true;
        let matcher = RuleMatcher::new(&[folded, rule(&["GET"], "/files/*", RuleAction::Deny)]);
        let denied = Some(RuleDecision {
            rule_index: 0,
            action: RuleAction::Deny,
        });

        for path in [
            "/Vault/keys",
            "/vault/keys",
            "/VAULT/Keys/1",
            "/vAuLt/k/a/b",
        ] {
            assert_eq!(matcher.evaluate("GET", path, None), denied, "{path}");
        }
        // The capture still needs one segment, and nothing but the 26 ASCII
        // letters folds: no prefix, suffix or lookalike is drawn in.
        for path in [
            "/vault",
            "/vaults/keys",
            "/v\u{e4}ult/keys",
            "/vault\u{212a}/keys",
        ] {
            assert_eq!(matcher.evaluate("GET", path, None), None, "{path}");
        }
        // A rule that did not ask for it keeps matching exactly.
        assert_eq!(matcher.evaluate("GET", "/Files/1", None), None);
        assert_eq!(
            matcher.evaluate("GET", "/files/1", None),
            Some(RuleDecision {
                rule_index: 1,
                action: RuleAction::Deny,
            })
        );
    }

    #[test]
    fn deny_only_evaluation_skips_earlier_allow_and_shadow_rules() {
        let matcher = RuleMatcher::new(&[
            rule(&["GET"], "/admin/**", RuleAction::Allow),
            rule(&["GET"], "/admin/**", RuleAction::Shadow),
            rule(&["GET"], "/admin/settings", RuleAction::Deny),
        ]);

        assert_eq!(
            matcher.evaluate_denies("GET", "/admin/settings", None),
            Some(RuleDecision {
                rule_index: 2,
                action: RuleAction::Deny,
            })
        );
    }

    #[test]
    fn disabled_rules_are_skipped_by_first_match_evaluation() {
        let mut disabled_deny = rule(&["GET"], "/admin/**", RuleAction::Deny);
        disabled_deny.enabled = false;
        let matcher = RuleMatcher::new(&[
            disabled_deny,
            rule(&["GET"], "/admin/settings", RuleAction::Allow),
        ]);

        assert_eq!(
            matcher.evaluate("GET", "/admin/settings", None),
            Some(RuleDecision {
                rule_index: 1,
                action: RuleAction::Allow,
            })
        );
    }

    #[test]
    fn tool_name_rules_and_http_path_rules_do_not_cross_match() {
        let principal = test_principal("user-123", &["operator"], AuthMethod::Bearer);
        let tool_only = RuleMatcher::new(&[tool_rule(
            Some("deny-export"),
            "reports.export",
            &["operator"],
            RuleAction::Deny,
        )]);
        let path_only = RuleMatcher::new(&[rule(
            &["MCP"],
            "/mcp/tools/reports.export",
            RuleAction::Deny,
        )]);

        assert_eq!(
            tool_only.evaluate("MCP", "/mcp/tools/reports.export", Some(&principal)),
            None,
            "tool_name rules must not match HTTP-shaped requests"
        );
        assert_eq!(
            path_only.evaluate_tool("reports.export", Some(&principal)),
            None,
            "HTTP path rules must not match MCP tool calls"
        );
        assert_eq!(
            tool_only.evaluate_tool("reports.export", Some(&principal)),
            Some(RuleDecision {
                rule_index: 0,
                action: RuleAction::Deny,
            })
        );
    }

    #[test]
    fn malformed_capture_segments_never_match() {
        let matcher = RuleMatcher::new(&[rule(&[], "/api/{bad-name}", RuleAction::Allow)]);

        assert_eq!(matcher.evaluate("GET", "/api/alice", None), None);
    }

    #[test]
    fn find_malformed_capture_segment_flags_capture_like_but_invalid_segments() {
        let malformed = [
            "/api/{bad-name}",
            "/api/{}",
            "/api/{id}extra",
            "/api/{123}",
            "/api/prefix{id}",
        ];
        for pattern in malformed {
            assert!(
                find_malformed_capture_segment(pattern).is_some(),
                "expected {pattern:?} to be flagged as malformed"
            );
        }

        let valid = ["/api/{id}", "/api/*", "/api/**", "/api/{_id}", "/", "/api"];
        for pattern in valid {
            assert_eq!(
                find_malformed_capture_segment(pattern),
                None,
                "expected {pattern:?} to be accepted"
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// Policy validation (`gateway_config::rbac`, issue #242) keeps its
        /// own copy of the capture grammar, because the pure-path benchmark
        /// pins this file's. It must refuse exactly the segments this matcher
        /// compiles to a segment that never matches.
        #[test]
        fn validation_refuses_exactly_the_segments_the_matcher_never_matches(
            segment in "[a-zA-Z0-9_*{}-]{0,8}",
        ) {
            prop_assert_eq!(
                find_malformed_capture_segment(&format!("/{segment}")).is_some(),
                PathSegment::new(&segment) == PathSegment::Never,
                "segment={:?}",
                segment
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(160))]

        #[test]
        fn path_pattern_matching_matches_reference(
            pattern in path_pattern_strategy(),
            path in request_path_strategy(),
        ) {
            let actual = PathPattern::new(&pattern).matches(&path);
            let expected = reference_pattern_matches(&pattern, &path);

            prop_assert_eq!(actual, expected, "pattern={:?} path={:?}", pattern, path);
        }

        #[test]
        fn generated_negative_path_cases_are_rejected(
            (pattern, path) in non_matching_pattern_path_strategy(),
        ) {
            prop_assert!(
                !reference_pattern_matches(&pattern, &path),
                "negative generator produced a matching case: pattern={pattern:?} path={path:?}"
            );
            prop_assert!(!PathPattern::new(&pattern).matches(&path));
        }

        #[test]
        fn optimized_rule_matcher_matches_naive_first_match_scan(
            rules in rule_list_strategy(),
            method in method_strategy(),
            path in request_path_strategy(),
            principal in optional_principal_strategy(),
        ) {
            let matcher = RuleMatcher::new(&rules);
            let actual = matcher.evaluate(&method, &path, principal.as_ref());
            let expected = reference_first_match(&rules, &method, &path, principal.as_ref());

            prop_assert_eq!(actual, expected);
        }
    }

    #[test]
    fn pattern_generator_exercises_negative_space() {
        let mut runner = TestRunner::new(ProptestConfig::with_cases(64));
        let strategy = (path_pattern_strategy(), request_path_strategy());
        let mut saw_negative = false;

        for _ in 0..64 {
            let (pattern, path) = strategy
                .new_tree(&mut runner)
                .expect("path strategy should generate values")
                .current();

            if !reference_pattern_matches(&pattern, &path) {
                saw_negative = true;
                assert!(!PathPattern::new(&pattern).matches(&path));
            }
        }

        assert!(
            saw_negative,
            "path generator produced no non-matching cases"
        );
    }

    fn reference_first_match(
        rules: &[Rule],
        method: &str,
        path: &str,
        principal: Option<&Principal>,
    ) -> Option<RuleDecision> {
        rules
            .iter()
            .enumerate()
            .find(|(_, rule)| reference_rule_matches(rule, method, path, principal))
            .map(|(rule_index, rule)| RuleDecision {
                rule_index,
                action: rule.action.clone(),
            })
    }

    fn reference_rule_matches(
        rule: &Rule,
        method: &str,
        path: &str,
        principal: Option<&Principal>,
    ) -> bool {
        rule.tool_name.is_none()
            && reference_method_matches(&rule.methods, method)
            && rule.enabled
            && reference_rule_path_matches(rule, path)
            && rule.principal.matches(principal)
    }

    /// A rule that refuses matches as written or with one final slash gone
    /// from its pattern and from the path; an allow rule only as written.
    fn reference_rule_path_matches(rule: &Rule, path: &str) -> bool {
        fn trimmed(text: &str) -> &str {
            match text.strip_suffix('/') {
                Some(rest) if !rest.is_empty() && !rest.ends_with('/') => rest,
                _ => text,
            }
        }
        reference_pattern_matches(&rule.path, path)
            || (matches!(rule.action, RuleAction::Deny | RuleAction::Shadow)
                && reference_pattern_matches(trimmed(&rule.path), trimmed(path)))
    }

    #[test]
    fn method_matches_answers_what_the_compiled_matcher_answers() {
        let lists: [&[&str]; 7] = [
            &[],
            &["GET"],
            &["get", " POST "],
            &["*"],
            &["GET", " * "],
            &[""],
            &["DELETE", "PATCH"],
        ];
        for list in lists {
            let methods: Vec<String> = list.iter().map(|method| (*method).to_owned()).collect();
            for method in ["GET", "get", "POST", "PATCH", "", "*", "OPTIONS"] {
                assert_eq!(
                    method_matches(&methods, method),
                    MethodMatcher::new(&methods).matches(method),
                    "{methods:?} {method:?}"
                );
            }
        }
    }

    #[test]
    fn the_first_segment_check_never_disagrees_with_the_matcher() {
        let patterns = [
            "/orders/**",
            "/orders/{id}/export",
            "/**",
            "/*",
            "/",
            "//x",
            "/Orders",
            "/a/b",
            "/{id}",
            "/orders",
            "/or{x}ders/y",
        ];
        let paths = [
            "/orders",
            "/orders/1/export",
            "/",
            "//x",
            "/Orders",
            "/a/b",
            "/a",
            "orders",
            "",
            "/orders/",
            "/b/a",
        ];
        for pattern in patterns {
            for fold in [false, true] {
                let rule: Rule = serde_json::from_value(serde_json::json!({
                    "path": pattern,
                    "action": "deny",
                    "case_insensitive": fold,
                }))
                .expect("a rule");
                let matcher = RuleMatcher::new(&[rule]);
                let compiled = &matcher.rules[0];
                for path in paths {
                    let facts = &super::super::conditions::UNCAPTURED_FACTS;
                    let context = RuleDispatchContext::contextless();
                    assert_eq!(
                        compiled.enforced_http_truth("GET", path, None, context, facts),
                        compiled.http_truth("GET", path, None, context, facts),
                        "{pattern} {path} fold={fold}"
                    );
                }
            }
        }
    }

    fn reference_method_matches(methods: &[String], method: &str) -> bool {
        methods.is_empty()
            || methods.iter().any(|configured| {
                let configured = configured.trim();
                configured == "*" || configured.eq_ignore_ascii_case(method)
            })
    }

    fn reference_pattern_matches(pattern: &str, path: &str) -> bool {
        let Some(pattern_segments) = reference_absolute_segments(pattern) else {
            return false;
        };
        let Some(path_segments) = reference_absolute_segments(path) else {
            return false;
        };

        reference_segments_match(&pattern_segments, &path_segments)
    }

    fn reference_absolute_segments(value: &str) -> Option<Vec<&str>> {
        let tail = value.strip_prefix('/')?;

        if tail.is_empty() {
            return Some(Vec::new());
        }

        Some(tail.split('/').collect())
    }

    fn reference_segments_match(pattern: &[&str], path: &[&str]) -> bool {
        let Some((head, pattern_tail)) = pattern.split_first() else {
            return path.is_empty();
        };

        if *head == "**" {
            return reference_segments_match(pattern_tail, path)
                || path
                    .split_first()
                    .is_some_and(|(_, path_tail)| reference_segments_match(pattern, path_tail));
        }

        path.split_first().is_some_and(|(path_head, path_tail)| {
            reference_segment_matches(head, path_head)
                && reference_segments_match(pattern_tail, path_tail)
        })
    }

    fn reference_segment_matches(pattern: &str, path: &str) -> bool {
        match pattern {
            "*" => !path.is_empty(),
            _ if reference_is_capture_segment(pattern) => !path.is_empty(),
            _ if pattern.bytes().any(|byte| matches!(byte, b'{' | b'}')) => false,
            _ => pattern == path,
        }
    }

    fn reference_is_capture_segment(segment: &str) -> bool {
        let Some(name) = segment
            .strip_prefix('{')
            .and_then(|value| value.strip_suffix('}'))
        else {
            return false;
        };

        reference_is_valid_capture_name(name)
    }

    fn reference_is_valid_capture_name(name: &str) -> bool {
        let mut chars = name.chars();
        let Some(first) = chars.next() else {
            return false;
        };

        (first.is_ascii_alphabetic() || first == '_')
            && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    }

    fn path_pattern_strategy() -> impl Strategy<Value = String> {
        prop::collection::vec(pattern_segment_strategy(), 0..7)
            .prop_map(|segments| absolute_path_from_segments(&segments))
    }

    fn request_path_strategy() -> impl Strategy<Value = String> {
        prop::collection::vec(path_segment_strategy(), 0..7)
            .prop_map(|segments| absolute_path_from_segments(&segments))
    }

    fn non_matching_pattern_path_strategy() -> impl Strategy<Value = (String, String)> {
        prop_oneof![
            Just(("/api/users/*".to_owned(), "/api/users".to_owned())),
            Just(("/api/users/*".to_owned(), "/api/users/42/extra".to_owned())),
            Just(("/api/users/*".to_owned(), "/api/usersXYZ".to_owned())),
            Just(("/api/**".to_owned(), "/apiFOO".to_owned())),
            Just(("/api/{name}/profile".to_owned(), "/api//profile".to_owned())),
            Just((
                "/api/{name}/profile".to_owned(),
                "/api/alice/photos/profile".to_owned()
            )),
            path_segment_strategy().prop_map(|segment| {
                (
                    format!("/root/{segment}/leaf"),
                    format!("/root/{segment}/leaf/extra"),
                )
            }),
        ]
    }

    fn pattern_segment_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            5 => path_segment_strategy(),
            2 => Just("*".to_owned()),
            2 => Just("**".to_owned()),
            2 => capture_name_strategy().prop_map(|name| format!("{{{name}}}")),
            1 => Just("{bad-name}".to_owned()),
            1 => Just("prefix{bad}".to_owned()),
            1 => Just("bad}".to_owned()),
        ]
    }

    fn path_segment_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            2 => Just(String::new()),
            3 => Just("api".to_owned()),
            3 => Just("users".to_owned()),
            2 => Just("42".to_owned()),
            2 => Just("alice".to_owned()),
            1 => Just("GET".to_owned()),
            1 => Just("*".to_owned()),
            1 => Just("**".to_owned()),
            1 => Just("{id}".to_owned()),
            2 => "[a-z0-9_-]{1,5}".prop_map(|value| value),
        ]
    }

    fn capture_name_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("id".to_owned()),
            Just("_name".to_owned()),
            Just("v2".to_owned()),
            "[A-Za-z_][A-Za-z0-9_]{0,4}".prop_map(|value| value),
        ]
    }

    fn rule_list_strategy() -> impl Strategy<Value = Vec<Rule>> {
        prop::collection::vec(rule_strategy(), 0..16)
    }

    fn rule_strategy() -> impl Strategy<Value = Rule> {
        (
            any::<bool>(),
            prop::collection::vec(configured_method_strategy(), 0..4),
            path_pattern_strategy(),
            principal_matcher_strategy(),
            action_strategy(),
        )
            .prop_map(|(enabled, methods, path, principal, action)| Rule {
                case_insensitive: false,
                id: None,
                metadata: None,
                enabled,
                methods,
                path,
                tool_name: None,
                dispatch: None,
                principal,
                action,
                conditions: None,
            })
    }

    fn configured_method_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("*".to_owned()),
            Just("GET".to_owned()),
            Just("get".to_owned()),
            Just(" GET ".to_owned()),
            Just("POST".to_owned()),
            Just("HEAD".to_owned()),
            Just("GETX".to_owned()),
        ]
    }

    fn method_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("GET".to_owned()),
            Just("get".to_owned()),
            Just("POST".to_owned()),
            Just("HEAD".to_owned()),
            Just("DELETE".to_owned()),
            Just("GETX".to_owned()),
            Just(String::new()),
        ]
    }

    fn principal_matcher_strategy() -> impl Strategy<Value = PrincipalMatcher> {
        (
            prop::collection::vec(role_strategy(), 0..3),
            prop::collection::vec(auth_method_name_strategy(), 0..2),
            prop::collection::vec(principal_id_strategy(), 0..2),
        )
            .prop_map(|(roles, auth_methods, principal_ids)| PrincipalMatcher {
                roles,
                issuers: Vec::new(),
                auth_methods,
                principal_ids,
            })
    }

    fn optional_principal_strategy() -> impl Strategy<Value = Option<Principal>> {
        prop_oneof![Just(None), principal_strategy().prop_map(Some)]
    }

    fn principal_strategy() -> impl Strategy<Value = Principal> {
        (
            principal_id_strategy(),
            prop::collection::vec(role_strategy(), 0..3),
            prop_oneof![
                Just(AuthMethod::Bearer),
                Just(AuthMethod::Cookie),
                Just(AuthMethod::ServiceToken)
            ],
        )
            .prop_map(|(user_id, roles, auth_method)| Principal {
                user_id,
                issuer: None,
                email: Some("user@example.test".to_owned()),
                org_id: None,
                roles,
                session_id: "session-123".to_owned(),
                auth_method,
                scopes: None,
                verified_claims: Vec::new(),
            })
    }

    fn auth_method_name_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("bearer_token".to_owned()),
            Just("session_cookie".to_owned()),
            Just("service_token".to_owned()),
        ]
    }

    fn role_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("admin".to_owned()),
            Just("support".to_owned()),
            Just("reader".to_owned()),
            Just("writer".to_owned()),
        ]
    }

    fn principal_id_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("user-123".to_owned()),
            Just("user-999".to_owned()),
            Just("service-account".to_owned()),
        ]
    }

    fn action_strategy() -> impl Strategy<Value = RuleAction> {
        prop_oneof![
            Just(RuleAction::Allow),
            Just(RuleAction::Deny),
            Just(RuleAction::Shadow),
        ]
    }

    fn absolute_path_from_segments(segments: &[String]) -> String {
        if segments.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", segments.join("/"))
        }
    }

    fn rule(methods: &[&str], path: &str, action: RuleAction) -> Rule {
        Rule {
            case_insensitive: false,
            id: None,
            metadata: None,
            enabled: true,
            methods: methods.iter().map(|method| (*method).to_owned()).collect(),
            path: path.to_owned(),
            tool_name: None,
            dispatch: None,
            principal: PrincipalMatcher::default(),
            action,
            conditions: None,
        }
    }

    fn tool_rule(id: Option<&str>, tool_name: &str, roles: &[&str], action: RuleAction) -> Rule {
        Rule {
            case_insensitive: false,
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

    fn test_principal(user_id: &str, roles: &[&str], auth_method: AuthMethod) -> Principal {
        Principal {
            user_id: user_id.to_owned(),
            issuer: None,
            email: Some("user@example.test".to_owned()),
            org_id: None,
            roles: roles.iter().map(|role| (*role).to_owned()).collect(),
            session_id: "session-123".to_owned(),
            auth_method,
            scopes: None,
            verified_claims: Vec::new(),
        }
    }
}
