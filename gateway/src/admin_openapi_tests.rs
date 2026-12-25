//! The admin OpenAPI route ledger (issue #242 PR 12): every admin API path
//! the gateway registers is named here once, with where it is documented,
//! and the published OpenAPI documents are held to it in both directions.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

/// The document this ledger grows, one route family at a time.
const ADMIN_DOCUMENT: &str = "admin.v1alpha1.openapi.json";
/// The published connections, secrets, tools and mutation-approvals contract.
const CONNECTIONS_DOCUMENT: &str = "admin-connections.v1.openapi.json";
/// The published MCP client templates contract.
const MCP_CLIENTS_DOCUMENT: &str = "admin-mcp-client-configs.v1alpha1.openapi.json";

/// Where an admin API path is documented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coverage {
    /// In `docs/openapi/admin.v1alpha1.openapi.json`.
    Documented,
    /// In an existing published document, named by its file name under
    /// `docs/openapi`.
    PublishedIn(&'static str),
}

use Coverage::{Documented, PublishedIn};

/// Every admin API path the gateway registers, spelled as `KEYED_ROUTES`
/// spells it (`/v1{ADMIN_PREFIX}/...` with the router's `{name}`
/// parameters), exactly once, whatever methods it serves.
const ADMIN_ROUTE_LEDGER: &[(&str, Coverage)] = &[
    // Cluster status.
    ("/v1{ADMIN_PREFIX}/cluster", Documented),
    ("/v1{ADMIN_PREFIX}/cluster/replicas", Documented),
    // Status and capabilities.
    ("/v1{ADMIN_PREFIX}/status", Documented),
    ("/v1{ADMIN_PREFIX}/config/capabilities", Documented),
    ("/v1{ADMIN_PREFIX}/capabilities", Documented),
    ("/v1{ADMIN_PREFIX}/openapi.json", Documented),
    // Configuration state and revisions.
    ("/v1{ADMIN_PREFIX}/config", Documented),
    ("/v1{ADMIN_PREFIX}/config/revisions", Documented),
    ("/v1{ADMIN_PREFIX}/config/revisions/{id}", Documented),
    ("/v1{ADMIN_PREFIX}/config/validate", Documented),
    ("/v1{ADMIN_PREFIX}/config/comparisons", Documented),
    ("/v1{ADMIN_PREFIX}/config/exports", Documented),
    ("/v1{ADMIN_PREFIX}/diagnostics", Documented),
    ("/v1{ADMIN_PREFIX}/setup/status", Documented),
    ("/v1{ADMIN_PREFIX}/config/plans", Documented),
    ("/v1{ADMIN_PREFIX}/config/plans/{id}", Documented),
    (
        "/v1{ADMIN_PREFIX}/config/plans/{id}/acknowledgements",
        Documented,
    ),
    ("/v1{ADMIN_PREFIX}/config/rollback/{id}", Documented),
    ("/v1{ADMIN_PREFIX}/config/operations/{id}", Documented),
    // Audit.
    ("/v1{ADMIN_PREFIX}/audit", Documented),
    ("/v1{ADMIN_PREFIX}/audit/integrity", Documented),
    ("/v1{ADMIN_PREFIX}/events/stream", Documented),
    // Service tokens.
    ("/v1{ADMIN_PREFIX}/tokens", Documented),
    ("/v1{ADMIN_PREFIX}/tokens/{id}", Documented),
    ("/v1{ADMIN_PREFIX}/tokens/{id}/revoke", Documented),
    ("/v1{ADMIN_PREFIX}/tokens/{id}/rotate", Documented),
    // Observability: schema, signals, traffic and principals: the seven
    // read routes (spec s19g, 19g-A) and the four mutations (19g-B).
    ("/v1{ADMIN_PREFIX}/schema/coverage", Documented),
    ("/v1{ADMIN_PREFIX}/schema/inferred", Documented),
    ("/v1{ADMIN_PREFIX}/signals", Documented),
    ("/v1{ADMIN_PREFIX}/signals/{id}/acknowledge", Documented),
    ("/v1{ADMIN_PREFIX}/signals/{id}/dismiss", Documented),
    ("/v1{ADMIN_PREFIX}/traffic/endpoints", Documented),
    ("/v1{ADMIN_PREFIX}/traffic/endpoint", Documented),
    ("/v1{ADMIN_PREFIX}/traffic/endpoints/review", Documented),
    ("/v1{ADMIN_PREFIX}/principals", Documented),
    ("/v1{ADMIN_PREFIX}/principal", Documented),
    (
        "/v1{ADMIN_PREFIX}/principal/delegated-tokens/revoke",
        Documented,
    ),
    // Who is signed in to the admin console, and ending their sessions.
    ("/v1{ADMIN_PREFIX}/principals/sessions", Documented),
    ("/v1{ADMIN_PREFIX}/principals/sessions/end", Documented),
    // Admin sign-in.
    ("/v1{ADMIN_PREFIX}/auth/login", Documented),
    ("/v1{ADMIN_PREFIX}/auth/callback", Documented),
    ("/v1{ADMIN_PREFIX}/auth/session", Documented),
    ("/v1{ADMIN_PREFIX}/auth/logout", Documented),
    ("/v1{ADMIN_PREFIX}/auth/config", Documented),
    // Legacy tool registration, which admin-connections.v1 does not cover.
    ("/v1{ADMIN_PREFIX}/tools/openapi/preview", Documented),
    ("/v1{ADMIN_PREFIX}/tools/openapi/register", Documented),
    // Policy Studio and suggestions.
    ("/v1{ADMIN_PREFIX}/policy", Documented),
    ("/v1{ADMIN_PREFIX}/policy/history", Documented),
    ("/v1{ADMIN_PREFIX}/policy/rollback/{version}", Documented),
    ("/v1{ADMIN_PREFIX}/policy/rules/preview", Documented),
    ("/v1{ADMIN_PREFIX}/policy/rules/hits", Documented),
    ("/v1{ADMIN_PREFIX}/policy/rules/shadow-review", Documented),
    ("/v1{ADMIN_PREFIX}/policy/validate", Documented),
    ("/v1{ADMIN_PREFIX}/policy/convert", Documented),
    ("/v1{ADMIN_PREFIX}/policy/tests", Documented),
    ("/v1{ADMIN_PREFIX}/policy/tests/runs", Documented),
    ("/v1{ADMIN_PREFIX}/policy/simulations", Documented),
    ("/v1{ADMIN_PREFIX}/policy/replays", Documented),
    ("/v1{ADMIN_PREFIX}/policy/analyses", Documented),
    ("/v1{ADMIN_PREFIX}/policy/analyses/suppressions", Documented),
    (
        "/v1{ADMIN_PREFIX}/policy/analyses/suppressions/{id}",
        Documented,
    ),
    ("/v1{ADMIN_PREFIX}/policy/replays/{id}", Documented),
    ("/v1{ADMIN_PREFIX}/policy/evidence", Documented),
    ("/v1{ADMIN_PREFIX}/policy/evidence/{id}", Documented),
    (
        "/v1{ADMIN_PREFIX}/policy/evidence/{id}/attestation",
        Documented,
    ),
    ("/v1{ADMIN_PREFIX}/policy/rules", Documented),
    ("/v1{ADMIN_PREFIX}/policy/rules/{id}", Documented),
    ("/v1{ADMIN_PREFIX}/policy/rules/order", Documented),
    ("/v1{ADMIN_PREFIX}/policy/drafts", Documented),
    ("/v1{ADMIN_PREFIX}/policy/drafts/{id}", Documented),
    ("/v1{ADMIN_PREFIX}/policy/drafts/{id}/publish", Documented),
    ("/v1{ADMIN_PREFIX}/policy/approvals", Documented),
    ("/v1{ADMIN_PREFIX}/policy/approvals/{id}", Documented),
    (
        "/v1{ADMIN_PREFIX}/policy/approvals/{id}/decision",
        Documented,
    ),
    (
        "/v1{ADMIN_PREFIX}/policy/approvals/{id}/publish",
        Documented,
    ),
    ("/v1{ADMIN_PREFIX}/suggestions", Documented),
    ("/v1{ADMIN_PREFIX}/suggestions/generate", Documented),
    ("/v1{ADMIN_PREFIX}/suggestions/{id}/accept", Documented),
    ("/v1{ADMIN_PREFIX}/suggestions/{id}/dismiss", Documented),
    ("/v1{ADMIN_PREFIX}/suggestions/{id}/draft", Documented),
    // Connections, secrets, tools and mutation approvals (published).
    (
        "/v1{ADMIN_PREFIX}/connections",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/connections/{id}",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/connections/{id}/refresh",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/connections/{id}/test",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/connections/{id}/openapi/preview",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/connections/{id}/openapi/register",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/connections/{id}/overlay",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/connection-secrets",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/connection-secrets/{id}",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    ("/v1{ADMIN_PREFIX}/tools", PublishedIn(CONNECTIONS_DOCUMENT)),
    (
        "/v1{ADMIN_PREFIX}/tools/{id}",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/tools/{id}/execute",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/tools/{id}/mutation-approvals",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/tools/{id}/mutation-approvals/{approval_id}/execute",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/mutation-approvals/{id}",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/mutation-approvals/{id}/review",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    (
        "/v1{ADMIN_PREFIX}/mutation-approvals/{id}/revoke",
        PublishedIn(CONNECTIONS_DOCUMENT),
    ),
    // MCP client templates (published).
    (
        "/v1{ADMIN_PREFIX}/mcp/client-configs",
        PublishedIn(MCP_CLIENTS_DOCUMENT),
    ),
];

/// The admin API paths `routing.rs` mounts from an inline expression rather
/// than an `AdminRoutes` field: the ledger path, and the first argument of
/// its `.route(` call exactly as written today with all whitespace removed.
const INLINE_ADMIN_ROUTES: &[(&str, &str)] = &[
    (
        "/v1{ADMIN_PREFIX}/capabilities",
        r#"&format!("{}/capabilities",routes.admin.api_prefix)"#,
    ),
    (
        "/v1{ADMIN_PREFIX}/auth/session",
        r#"format!("/v1{}/auth/session",state.admin_prefix).as_str()"#,
    ),
    (
        "/v1{ADMIN_PREFIX}/auth/logout",
        r#"format!("/v1{}/auth/logout",state.admin_prefix).as_str()"#,
    ),
    (
        "/v1{ADMIN_PREFIX}/auth/config",
        r#"format!("/v1{}/auth/config",state.admin_prefix).as_str()"#,
    ),
];

/// The first argument of every `.route(` call `routing.rs` makes outside
/// `add_admin_api_routes` and `admin_auth_router`, with all whitespace
/// removed. None of them is an admin API path: the probes, metrics, the
/// well-known and JWKS documents, the admin UI shell, the MCP paths and the
/// test-only principal probe. An admin API path mounted anywhere else in
/// `routing.rs` is not on this list, so the ledger cannot miss it.
const NON_ADMIN_API_ROUTE_EXPRESSIONS: &[&str] = &[
    r#""/health""#,
    r#""/livez""#,
    r#""/startupz""#,
    r#""/readyz""#,
    r#""/version""#,
    r#""/metrics""#,
    "auth::protected_resource::WELL_KNOWN_PATH",
    "auth::protected_resource::WELL_KNOWN_SUFFIX_ROUTE",
    "connections::caller_assertion::JWKS_PATH",
    "routes.admin.ui_prefix.as_str()",
    "routes.admin.ui_slash_route.as_str()",
    "routes.admin.ui_asset_route.as_str()",
    "route_path.as_str()",
    r#""/__test/principal""#,
];

/// How the routers in the two admin route functions may be bound, with all
/// whitespace removed: built fresh, wrapped in a layer, or (for `auth`)
/// taken from `admin_auth_router`, which the scan also reads. A binding
/// from anything else, such as a helper that adds routes, is refused.
const ADMIN_ROUTER_BINDINGS: &[&str] = &[
    "Router::new()",
    "api.layer(",
    "admin_auth_router(routes,",
    "ifstate.sessions.is_some(){Router::new()",
    "ifstate.login.is_some(){router.route(",
];

/// `AdminRoutes` field names with their values.
type RouteFields = Vec<(&'static str, String)>;

/// The `AdminRoutes` fields of the default prefix, split into the ones that
/// are not admin API routes (the UI paths and the API prefix itself) and
/// the API route fields, each with its field name.
///
/// The destructuring names every field and uses no `..`, so a new
/// `AdminRoutes` field does not compile until it is classified here.
fn classified_admin_route_fields() -> (RouteFields, RouteFields) {
    let AdminRoutes {
        ui_prefix,
        ui_slash_route,
        ui_asset_route,
        api_prefix,
        audit_route,
        audit_integrity_route,
        events_stream_route,
        auth_login_route,
        auth_callback_route,
        status_route,
        config_route,
        config_capabilities_route,
        config_revisions_route,
        config_revision_route,
        config_validate_route,
        config_exports_route,
        setup_status_route,
        config_comparisons_route,
        diagnostics_route,
        config_plans_route,
        config_plan_route,
        config_acknowledgements_route,
        config_rollback_route,
        config_operation_route,
        mcp_client_configs_route,
        openapi_route,
        cluster_route,
        cluster_replicas_route,
        policy_route,
        policy_history_route,
        policy_rollback_route,
        policy_rule_preview_route,
        policy_rule_hits_route,
        policy_rule_shadow_review_route,
        policy_validate_route,
        policy_convert_route,
        policy_tests_route,
        policy_test_runs_route,
        policy_simulations_route,
        policy_replays_route,
        policy_analyses_route,
        policy_analysis_suppressions_route,
        policy_analysis_suppression_route,
        policy_replay_route,
        policy_evidence_route,
        policy_evidence_run_route,
        policy_evidence_attestation_route,
        policy_rules_route,
        policy_rule_route,
        policy_rules_order_route,
        policy_drafts_route,
        policy_draft_route,
        policy_draft_publish_route,
        policy_approvals_route,
        policy_approval_route,
        policy_approval_decision_route,
        policy_approval_publish_route,
        tokens_route,
        token_route,
        token_keyed_revoke_route,
        token_rotate_route,
        connections_route,
        connection_route,
        connection_refresh_route,
        connection_test_route,
        connection_openapi_preview_route,
        connection_openapi_register_route,
        connection_openapi_overlay_route,
        connection_secrets_route,
        connection_secret_route,
        tools_route,
        tool_route,
        tool_execute_route,
        tool_mutation_approval_create_route,
        tool_mutation_approval_execute_route,
        mutation_approval_route,
        mutation_approval_review_route,
        mutation_approval_revoke_route,
        tools_openapi_preview_route,
        tools_openapi_register_route,
        schema_coverage_route,
        signals_route,
        signal_acknowledge_route,
        signal_dismiss_route,
        suggestions_route,
        suggestions_generate_route,
        suggestion_accept_route,
        suggestion_dismiss_route,
        suggestion_draft_route,
        schema_inferred_route,
        traffic_endpoints_route,
        traffic_endpoint_detail_route,
        traffic_endpoint_review_route,
        principals_route,
        principal_detail_route,
        principal_delegated_tokens_revoke_route,
        principal_sessions_route,
        principal_sessions_end_route,
    } = AdminRoutes::from_prefix(config::DEFAULT_ADMIN_PREFIX);

    let not_api = vec![
        ("ui_prefix", ui_prefix),
        ("ui_slash_route", ui_slash_route),
        ("ui_asset_route", ui_asset_route),
        ("api_prefix", api_prefix),
    ];
    let api = vec![
        ("audit_route", audit_route),
        ("audit_integrity_route", audit_integrity_route),
        ("events_stream_route", events_stream_route),
        ("auth_login_route", auth_login_route),
        ("auth_callback_route", auth_callback_route),
        ("status_route", status_route),
        ("config_route", config_route),
        ("config_capabilities_route", config_capabilities_route),
        ("config_revisions_route", config_revisions_route),
        ("config_revision_route", config_revision_route),
        ("config_validate_route", config_validate_route),
        ("config_exports_route", config_exports_route),
        ("setup_status_route", setup_status_route),
        ("config_comparisons_route", config_comparisons_route),
        ("diagnostics_route", diagnostics_route),
        ("config_plans_route", config_plans_route),
        ("config_plan_route", config_plan_route),
        (
            "config_acknowledgements_route",
            config_acknowledgements_route,
        ),
        ("config_rollback_route", config_rollback_route),
        ("config_operation_route", config_operation_route),
        ("mcp_client_configs_route", mcp_client_configs_route),
        ("openapi_route", openapi_route),
        ("cluster_route", cluster_route),
        ("cluster_replicas_route", cluster_replicas_route),
        ("policy_route", policy_route),
        ("policy_history_route", policy_history_route),
        ("policy_rollback_route", policy_rollback_route),
        ("policy_rule_preview_route", policy_rule_preview_route),
        ("policy_rule_hits_route", policy_rule_hits_route),
        (
            "policy_rule_shadow_review_route",
            policy_rule_shadow_review_route,
        ),
        ("policy_validate_route", policy_validate_route),
        ("policy_convert_route", policy_convert_route),
        ("policy_tests_route", policy_tests_route),
        ("policy_test_runs_route", policy_test_runs_route),
        ("policy_simulations_route", policy_simulations_route),
        ("policy_replays_route", policy_replays_route),
        ("policy_analyses_route", policy_analyses_route),
        (
            "policy_analysis_suppressions_route",
            policy_analysis_suppressions_route,
        ),
        (
            "policy_analysis_suppression_route",
            policy_analysis_suppression_route,
        ),
        ("policy_replay_route", policy_replay_route),
        ("policy_evidence_route", policy_evidence_route),
        ("policy_evidence_run_route", policy_evidence_run_route),
        (
            "policy_evidence_attestation_route",
            policy_evidence_attestation_route,
        ),
        ("policy_rules_route", policy_rules_route),
        ("policy_rule_route", policy_rule_route),
        ("policy_rules_order_route", policy_rules_order_route),
        ("policy_drafts_route", policy_drafts_route),
        ("policy_draft_route", policy_draft_route),
        ("policy_draft_publish_route", policy_draft_publish_route),
        ("policy_approvals_route", policy_approvals_route),
        ("policy_approval_route", policy_approval_route),
        (
            "policy_approval_decision_route",
            policy_approval_decision_route,
        ),
        (
            "policy_approval_publish_route",
            policy_approval_publish_route,
        ),
        ("tokens_route", tokens_route),
        ("token_route", token_route),
        ("token_keyed_revoke_route", token_keyed_revoke_route),
        ("token_rotate_route", token_rotate_route),
        ("connections_route", connections_route),
        ("connection_route", connection_route),
        ("connection_refresh_route", connection_refresh_route),
        ("connection_test_route", connection_test_route),
        (
            "connection_openapi_preview_route",
            connection_openapi_preview_route,
        ),
        (
            "connection_openapi_register_route",
            connection_openapi_register_route,
        ),
        (
            "connection_openapi_overlay_route",
            connection_openapi_overlay_route,
        ),
        ("connection_secrets_route", connection_secrets_route),
        ("connection_secret_route", connection_secret_route),
        ("tools_route", tools_route),
        ("tool_route", tool_route),
        ("tool_execute_route", tool_execute_route),
        (
            "tool_mutation_approval_create_route",
            tool_mutation_approval_create_route,
        ),
        (
            "tool_mutation_approval_execute_route",
            tool_mutation_approval_execute_route,
        ),
        ("mutation_approval_route", mutation_approval_route),
        (
            "mutation_approval_review_route",
            mutation_approval_review_route,
        ),
        (
            "mutation_approval_revoke_route",
            mutation_approval_revoke_route,
        ),
        ("tools_openapi_preview_route", tools_openapi_preview_route),
        ("tools_openapi_register_route", tools_openapi_register_route),
        ("schema_coverage_route", schema_coverage_route),
        ("signals_route", signals_route),
        ("signal_acknowledge_route", signal_acknowledge_route),
        ("signal_dismiss_route", signal_dismiss_route),
        ("suggestions_route", suggestions_route),
        ("suggestions_generate_route", suggestions_generate_route),
        ("suggestion_accept_route", suggestion_accept_route),
        ("suggestion_dismiss_route", suggestion_dismiss_route),
        ("suggestion_draft_route", suggestion_draft_route),
        ("schema_inferred_route", schema_inferred_route),
        ("traffic_endpoints_route", traffic_endpoints_route),
        (
            "traffic_endpoint_detail_route",
            traffic_endpoint_detail_route,
        ),
        (
            "traffic_endpoint_review_route",
            traffic_endpoint_review_route,
        ),
        ("principals_route", principals_route),
        ("principal_detail_route", principal_detail_route),
        (
            "principal_delegated_tokens_revoke_route",
            principal_delegated_tokens_revoke_route,
        ),
        ("principal_sessions_route", principal_sessions_route),
        ("principal_sessions_end_route", principal_sessions_end_route),
    ];
    (not_api, api)
}

/// A path of the default prefix (`/v1/admin/...`) in the ledger's spelling.
fn ledger_spelling(path: &str) -> String {
    let suffix = path
        .strip_prefix(DEFAULT_ADMIN_API_PREFIX)
        .unwrap_or_else(|| panic!("{path} is not under {DEFAULT_ADMIN_API_PREFIX}"));
    format!("{KEYED_ROUTE_PREFIX}{suffix}")
}

/// A ledger path as the published documents spell it, with the default
/// `ADMIN_PREFIX`.
fn document_spelling(ledger_path: &str) -> String {
    ledger_path.replace("{ADMIN_PREFIX}", config::DEFAULT_ADMIN_PREFIX)
}

/// One of the committed documents under `docs/openapi`, by file name.
pub(super) fn openapi_document(file_name: &str) -> Value {
    let path = format!("{}/../docs/openapi/{file_name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{path} should be committed: {error}"));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("{path} should be JSON: {error}"))
}

/// `docs/openapi/admin.v1alpha1.openapi.json`.
pub(super) fn admin_openapi_document() -> Value {
    openapi_document(ADMIN_DOCUMENT)
}

/// A validator for one of the admin document's component schemas, with the
/// document's components alongside so internal `$ref`s resolve, and the
/// draft pinned to 2020-12 (OpenAPI 3.1's) rather than the crate default.
pub(super) fn admin_openapi_validator(
    document: &Value,
    schema_name: &str,
) -> jsonschema::Validator {
    assert!(
        document["components"]["schemas"].get(schema_name).is_some(),
        "the admin OpenAPI document has no schema {schema_name}"
    );
    let wrapper = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": format!("#/components/schemas/{schema_name}"),
        "components": document["components"],
    });
    jsonschema::validator_for(&wrapper)
        .unwrap_or_else(|error| panic!("schema {schema_name} should compile: {error}"))
}

/// The path keys of one published document.
fn document_paths(document: &Value) -> BTreeSet<String> {
    document["paths"]
        .as_object()
        .expect("an OpenAPI document has paths")
        .keys()
        .cloned()
        .collect()
}

/// The ledger's paths under one coverage, in the documents' spelling.
fn ledger_paths_with(coverage: Coverage) -> BTreeSet<String> {
    ADMIN_ROUTE_LEDGER
        .iter()
        .filter(|(_, entry)| *entry == coverage)
        .map(|(path, _)| document_spelling(path))
        .collect()
}

#[test]
fn admin_openapi_ledger_names_every_admin_route_field() {
    let (not_api, api) = classified_admin_route_fields();

    let mut ledger = BTreeSet::new();
    for (path, _) in ADMIN_ROUTE_LEDGER {
        assert!(
            ledger.insert(*path),
            "{path} is in the admin route ledger more than once"
        );
        assert!(
            path.starts_with(KEYED_ROUTE_PREFIX),
            "{path} is not spelled {KEYED_ROUTE_PREFIX}/..."
        );
    }

    let mut expected = BTreeMap::new();
    for (field, value) in &api {
        let spelled = ledger_spelling(value);
        if let Some(other) = expected.insert(spelled.clone(), *field) {
            panic!("{field} and {other} are both {spelled}");
        }
    }
    for (path, _) in INLINE_ADMIN_ROUTES {
        assert!(
            expected.insert((*path).to_owned(), "inline").is_none(),
            "the inline route {path} is also an AdminRoutes field"
        );
    }

    let missing: Vec<_> = expected
        .iter()
        .filter(|(path, _)| !ledger.contains(path.as_str()))
        .map(|(path, field)| format!("{field} ({path})"))
        .collect();
    assert!(
        missing.is_empty(),
        "admin routes with no ledger entry: {missing:?}"
    );
    let extra: Vec<_> = ledger
        .iter()
        .filter(|path| !expected.contains_key(**path))
        .collect();
    assert!(
        extra.is_empty(),
        "ledger entries that name no admin route: {extra:?}"
    );

    // NOT_API: the UI paths and the API prefix are not admin API routes,
    // so none of them may be in the ledger.
    for (field, value) in &not_api {
        let as_ledger = value.replacen(config::DEFAULT_ADMIN_PREFIX, "{ADMIN_PREFIX}", 1);
        assert!(
            !ledger.contains(as_ledger.as_str()) && !ledger.contains(value.as_str()),
            "{field} ({value}) is not an admin API route and must stay out of the ledger"
        );
    }
    assert_eq!(
        not_api.iter().map(|(field, _)| *field).collect::<Vec<_>>(),
        [
            "ui_prefix",
            "ui_slash_route",
            "ui_asset_route",
            "api_prefix"
        ]
    );
}

/// `source` with comments removed and every whitespace character outside
/// string literals dropped.
fn strip_comments_and_whitespace(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut index = 0;
    while index < chars.len() {
        let current = chars[index];
        let next = chars.get(index + 1).copied();
        if current == '"' {
            out.push(current);
            index += 1;
            while index < chars.len() {
                out.push(chars[index]);
                if chars[index] == '\\' {
                    if let Some(escaped) = chars.get(index + 1) {
                        out.push(*escaped);
                    }
                    index += 2;
                    continue;
                }
                index += 1;
                if chars[index - 1] == '"' {
                    break;
                }
            }
        } else if current == '/' && next == Some('/') {
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
        } else if current == '/' && next == Some('*') {
            index += 2;
            while index + 1 < chars.len() && !(chars[index] == '*' && chars[index + 1] == '/') {
                index += 1;
            }
            index += 2;
        } else {
            if !current.is_whitespace() {
                out.push(current);
            }
            index += 1;
        }
    }
    out
}

/// The body of `fn <name>(` in stripped source, braces included.
fn function_body<'a>(stripped: &'a str, name: &str) -> &'a str {
    let signature = format!("fn{name}(");
    let start = stripped
        .find(&signature)
        .unwrap_or_else(|| panic!("routing.rs has no fn {name}"));
    let open = start
        + stripped[start..]
            .find('{')
            .unwrap_or_else(|| panic!("fn {name} has no body"));
    let end = balanced_end(stripped, open);
    &stripped[open..end]
}

/// The index just past the bracket that closes the one at `open`, skipping
/// string literals.
fn balanced_end(text: &str, open: usize) -> usize {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (offset, character) in text[open..].char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
            continue;
        }
        match character {
            '"' => in_string = true,
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return open + offset + character.len_utf8();
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced brackets in routing.rs");
}

/// The first argument of every `<call>(` in `body`.
fn first_arguments<'a>(body: &'a str, call: &str) -> Vec<&'a str> {
    let mut arguments = Vec::new();
    let mut search = 0;
    while let Some(found) = body[search..].find(call) {
        let open = search + found + call.len() - 1;
        let close = balanced_end(body, open);
        let inner = &body[open + 1..close - 1];
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        let mut end = inner.len();
        for (offset, character) in inner.char_indices() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if character == '\\' {
                    escaped = true;
                } else if character == '"' {
                    in_string = false;
                }
                continue;
            }
            match character {
                '"' => in_string = true,
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    end = offset;
                    break;
                }
                _ => {}
            }
        }
        arguments.push(&inner[..end]);
        search = open + 1;
    }
    arguments
}

/// The right-hand side of every `let <name> =`, `let mut <name> =` and
/// `<name> =` statement in stripped `body`.
fn router_bindings<'a>(body: &'a str, name: &str) -> Vec<&'a str> {
    let mut bindings = Vec::new();
    for lead in ["let", "letmut", ";", "{", "}"] {
        let pattern = format!("{lead}{name}=");
        let mut search = 0;
        while let Some(found) = body[search..].find(&pattern) {
            let rhs = search + found + pattern.len();
            if !body[rhs..].starts_with('=') {
                bindings.push(&body[rhs..]);
            }
            search = rhs;
        }
    }
    bindings
}

/// Every place stripped `body` passes `name` whole as a call argument other
/// than `.merge(<name>)`, with the text just before it for the message.
fn router_passed_elsewhere<'a>(body: &'a str, name: &str) -> Vec<&'a str> {
    let mut places = Vec::new();
    for (found, _) in body.match_indices(name) {
        let before = body[..found].trim_end_matches("mut").trim_end_matches('&');
        let after = &body[found + name.len()..];
        let is_argument = (before.ends_with('(') || before.ends_with(','))
            && (after.starts_with(')') || after.starts_with(','));
        if is_argument && !(body[..found].ends_with(".merge(") && after.starts_with(')')) {
            let context = before.len().saturating_sub(40);
            let context = (context..=before.len())
                .find(|index| body.is_char_boundary(*index))
                .unwrap_or(before.len());
            places.push(&body[context..found + name.len()]);
        }
    }
    places
}

#[test]
fn admin_openapi_ledger_names_every_inline_admin_route() {
    let stripped = strip_comments_and_whitespace(include_str!("routing.rs"));
    let bodies = [
        function_body(&stripped, "add_admin_api_routes"),
        function_body(&stripped, "admin_auth_router"),
    ];
    let (not_api, api) = classified_admin_route_fields();
    let api_fields: BTreeSet<&str> = api.iter().map(|(field, _)| *field).collect();
    let not_api_fields: BTreeSet<&str> = not_api.iter().map(|(field, _)| *field).collect();

    let mut mounted_fields: BTreeMap<&str, usize> = BTreeMap::new();
    let mut mounted_inline: BTreeMap<&str, usize> = BTreeMap::new();
    let mut unmatched = Vec::new();
    for body in bodies {
        for argument in first_arguments(body, ".route(") {
            if let Some(rest) = argument.strip_prefix("routes.admin.") {
                let field_end = rest
                    .find(|character: char| {
                        !(character.is_ascii_alphanumeric() || character == '_')
                    })
                    .unwrap_or(rest.len());
                let (field, tail) = rest.split_at(field_end);
                if api_fields.contains(field) && (tail.is_empty() || tail == ".as_str()") {
                    *mounted_fields.entry(field).or_default() += 1;
                    continue;
                }
                assert!(
                    !not_api_fields.contains(field),
                    "the admin API mounts the non-API field {field}: {argument}"
                );
            } else if let Some((_, expression)) = INLINE_ADMIN_ROUTES
                .iter()
                .find(|(_, expression)| *expression == argument)
            {
                *mounted_inline.entry(expression).or_default() += 1;
                continue;
            }
            unmatched.push(argument.to_owned());
        }

        for forbidden in [".fallback(", ".fallback_service("] {
            assert!(
                !body.contains(forbidden),
                "the admin API mounts with {forbidden}, which bypasses the route ledger"
            );
        }
        for argument in first_arguments(body, ".merge(") {
            assert!(
                argument.starts_with("Router::new()") || argument == "api" || argument == "auth",
                "the admin API merges a router the route ledger cannot see: {argument}"
            );
        }
        for name in ["api", "auth", "router"] {
            for rhs in router_bindings(body, name) {
                assert!(
                    ADMIN_ROUTER_BINDINGS
                        .iter()
                        .any(|allowed| rhs.starts_with(allowed)),
                    "the admin router {name} is bound from something the route ledger cannot see: {rhs:.80}"
                );
            }
            let handed_on = router_passed_elsewhere(body, name);
            assert!(
                handed_on.is_empty(),
                "the admin router {name} is handed to a call that could add routes the ledger cannot see: {handed_on:?}"
            );
        }
    }

    // The rest of routing.rs mounts no admin API path, and nothing in the
    // file mounts by a mechanism the scan does not read.
    let mut rest = stripped.clone();
    for body in bodies {
        rest = rest.replacen(body, "", 1);
    }
    let elsewhere: Vec<&str> = first_arguments(&rest, ".route(")
        .into_iter()
        .filter(|argument| !NON_ADMIN_API_ROUTE_EXPRESSIONS.contains(argument))
        .collect();
    assert!(
        elsewhere.is_empty(),
        "routing.rs mounts routes outside the admin route functions that are not on the reviewed non-admin list: {elsewhere:?}"
    );
    for forbidden in [".route_service(", ".nest(", ".nest_service(", ".merge("] {
        let found = if forbidden == ".merge(" {
            rest.contains(forbidden)
        } else {
            stripped.contains(forbidden)
        };
        assert!(
            !found,
            "routing.rs mounts with {forbidden} where the route ledger cannot see it"
        );
    }
    assert!(
        unmatched.is_empty(),
        ".route( calls that name neither an AdminRoutes field nor a reviewed inline expression: {unmatched:?}"
    );

    for field in &api_fields {
        assert_eq!(
            mounted_fields.get(field).copied().unwrap_or(0),
            1,
            "the admin route field {field} should be the first argument of exactly one .route( call"
        );
    }
    for (path, expression) in INLINE_ADMIN_ROUTES {
        assert_eq!(
            mounted_inline.get(expression).copied().unwrap_or(0),
            1,
            "the inline admin route {path} should be mounted exactly once as {expression}"
        );
        assert!(
            ADMIN_ROUTE_LEDGER.iter().any(|(ledger, _)| ledger == path),
            "the inline admin route {path} has no ledger entry"
        );
    }
}

#[test]
fn admin_openapi_documented_paths_match_the_ledger() {
    let admin = document_paths(&admin_openapi_document());
    assert_eq!(
        admin,
        ledger_paths_with(Documented),
        "the admin OpenAPI document's paths and the ledger's Documented entries differ"
    );

    let mut published_files = BTreeSet::new();
    for (_, coverage) in ADMIN_ROUTE_LEDGER {
        if let PublishedIn(file) = coverage {
            published_files.insert(*file);
        }
    }
    assert_eq!(
        published_files,
        BTreeSet::from([CONNECTIONS_DOCUMENT, MCP_CLIENTS_DOCUMENT]),
        "the ledger should name exactly the two existing published documents"
    );
    for file in published_files {
        let published = document_paths(&openapi_document(file));
        assert_eq!(
            published,
            ledger_paths_with(PublishedIn(file)),
            "{file}'s paths and the ledger's PublishedIn({file}) entries differ"
        );
        let overlap: Vec<_> = admin.intersection(&published).collect();
        assert!(
            overlap.is_empty(),
            "{ADMIN_DOCUMENT} repeats paths {file} already publishes: {overlap:?}"
        );
    }
}

/// The development stack denies by default, so an admin route its policy leaves
/// out answers `403` to everyone, the administrator included.
#[test]
fn the_development_policy_routes_every_admin_operation() {
    let policy: Value = serde_json::from_str(
        &std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../dev/policy.json"),
        )
        .expect("dev/policy.json is readable"),
    )
    .expect("dev/policy.json is JSON");
    let rules = policy["routes"].as_array().expect("the policy has routes");
    let mut missing = Vec::new();
    for file in [ADMIN_DOCUMENT, CONNECTIONS_DOCUMENT, MCP_CLIENTS_DOCUMENT] {
        let document = openapi_document(file);
        for (path, item) in document["paths"].as_object().expect("paths") {
            // The gateway answers these without a route rule.
            if path == "/v1/admin/capabilities" || path.starts_with("/v1/admin/auth/") {
                continue;
            }
            for method in item.as_object().expect("a path item").keys() {
                if !HTTP_METHODS.contains(&method.as_str()) {
                    continue;
                }
                let routed = rules.iter().any(|rule| {
                    let prefix = rule["path_prefix"].as_str().expect("a prefix");
                    rule["methods"]
                        .as_array()
                        .expect("methods")
                        .contains(&json!(method.to_uppercase()))
                        && crate::path_match::path_prefix_matches(path, prefix)
                });
                if !routed {
                    missing.push(format!("{} {path}", method.to_uppercase()));
                }
            }
        }
    }
    assert!(
        missing.is_empty(),
        "dev/policy.json routes none of {missing:#?}"
    );
}

const HTTP_METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// Every `$ref` in `value` (examples aside), with the JSON pointer of the
/// object that holds it.
fn collect_references<'a>(value: &'a Value, at: &str, references: &mut Vec<(String, &'a str)>) {
    match value {
        Value::Object(object) => {
            for (key, child) in object {
                if key == "$ref" {
                    if let Some(reference) = child.as_str() {
                        references.push((at.to_owned(), reference));
                    }
                } else if key != "example" && key != "examples" {
                    let escaped = key.replace('~', "~0").replace('/', "~1");
                    collect_references(child, &format!("{at}/{escaped}"), references);
                }
            }
        }
        Value::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                collect_references(child, &format!("{at}/{index}"), references);
            }
        }
        _ => {}
    }
}

/// The published schemas the admin document may reference rather than copy,
/// spelled as the document spells the reference (relative to
/// `docs/openapi`). Each may appear once, under `/paths` only:
/// `admin_openapi_validator` embeds all of `components` in its wrapper, where
/// a relative reference cannot resolve.
const PUBLISHED_SCHEMA_REFERENCES: &[&str] =
    &["../schemas/gateway-capabilities.v1alpha1.schema.json"];

/// The operations that require an authenticated principal but no
/// permission: only they may set `x-greengateway-permission` to `null`.
const PERMISSIONLESS_OPERATIONS: &[&str] = &["getAdminCapabilities"];

/// How a permissionless operation's description starts.
const PERMISSIONLESS_DESCRIPTION: &str = "Requires an authenticated principal; no permission.";

/// The sign-in operations, which require no authenticated principal and no
/// permission: their paths are auth- and RBAC-exempt (spec s19e, owner
/// decision 1). Only they may set `x-greengateway-permission` to `null`
/// with `UNAUTHENTICATED_DESCRIPTION`.
pub(super) const UNAUTHENTICATED_OPERATIONS: [&str; 6] = [
    "startAdminSignIn",
    "receiveAdminSignInCallback",
    "completeAdminSignIn",
    "beginAdminSessionWithToken",
    "endAdminSession",
    "getAdminSignInConfig",
];

/// How an unauthenticated operation's description starts.
const UNAUTHENTICATED_DESCRIPTION: &str = "Requires no authenticated principal and no permission.";

/// Checks every `$ref` in `document`: a local one must resolve, and any
/// other must be an allow-listed published schema, referenced exactly once,
/// from under `/paths`, naming the committed file whose `$id` is the
/// embedded published schema's.
fn check_references(document: &Value) -> Result<(), String> {
    let mut references = Vec::new();
    collect_references(document, "", &mut references);
    if references.is_empty() {
        return Err("the document should use $ref".to_owned());
    }
    for (at, reference) in &references {
        if let Some(pointer) = reference
            .strip_prefix('#')
            .filter(|pointer| pointer.starts_with('/'))
        {
            if document.pointer(pointer).is_none() {
                return Err(format!("{reference:?} at {at} does not resolve"));
            }
            continue;
        }
        if !PUBLISHED_SCHEMA_REFERENCES.contains(reference) {
            return Err(format!(
                "{reference:?} at {at} is neither a local #/ reference nor an allow-listed published schema"
            ));
        }
        let uses = references
            .iter()
            .filter(|(_, other)| other == reference)
            .count();
        if uses != 1 {
            return Err(format!(
                "{reference:?} is referenced {uses} times, not once"
            ));
        }
        if !at.starts_with("/paths/") {
            return Err(format!("{reference:?} at {at} is not under /paths"));
        }
        let name = reference
            .strip_prefix("../schemas/")
            .ok_or_else(|| format!("{reference:?} is not under ../schemas/"))?;
        let published = gateway_config::documents::published_schema(
            gateway_config::documents::API_VERSION_V1ALPHA1,
            gateway_config::documents::CAPABILITIES_KIND,
        )
        .ok_or("the capabilities schema is not published")?;
        if published.file_name != name {
            return Err(format!(
                "{reference:?} does not name the published {}",
                published.file_name
            ));
        }
        let path = format!("{}/../docs/openapi/{reference}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("{reference:?} does not name a committed file: {error}"))?;
        let file: Value = serde_json::from_str(&text)
            .map_err(|error| format!("{reference:?} is not JSON: {error}"))?;
        let embedded: Value = serde_json::from_str(published.json)
            .map_err(|error| format!("the published schema is not JSON: {error}"))?;
        if file["$id"].as_str().is_none() || file["$id"] != embedded["$id"] {
            return Err(format!(
                "{reference:?}'s $id {} is not the published schema's {}",
                file["$id"], embedded["$id"]
            ));
        }
    }
    Ok(())
}

/// Checks that an operation names its permission and that its description
/// starts by stating it; only a `PERMISSIONLESS_OPERATIONS` entry may name
/// `null`, and its description then says it needs only a principal, or an
/// `UNAUTHENTICATED_OPERATIONS` entry, whose description then says it needs
/// neither a principal nor a permission.
fn check_operation_permission(operation: &Value, at: &str) -> Result<(), String> {
    let description = operation["description"]
        .as_str()
        .ok_or_else(|| format!("{at} has no description"))?;
    match operation.get("x-greengateway-permission") {
        Some(Value::String(permission)) => {
            if !description.starts_with(&format!("Requires {permission}.")) {
                return Err(format!(
                    "{at}'s description should start with \"Requires {permission}.\""
                ));
            }
        }
        Some(Value::Null) => {
            let operation_id = operation["operationId"].as_str().unwrap_or_default();
            let prefix = if PERMISSIONLESS_OPERATIONS.contains(&operation_id) {
                PERMISSIONLESS_DESCRIPTION
            } else if UNAUTHENTICATED_OPERATIONS.contains(&operation_id) {
                UNAUTHENTICATED_DESCRIPTION
            } else {
                return Err(format!(
                    "{at} sets x-greengateway-permission to null but is neither a permissionless nor an unauthenticated operation"
                ));
            };
            if !description.starts_with(prefix) {
                return Err(format!("{at}'s description should start with \"{prefix}\""));
            }
        }
        _ => return Err(format!("{at} has no x-greengateway-permission")),
    }
    Ok(())
}

/// The `security` every mutation tagged with a `MUTATION_SECURITY_TAGS` tag must set,
/// exactly as admin-connections.v1 sets it on its mutations: a bearer
/// credential, or the session cookie with the double-submit CSRF cookie and
/// header (spec s19d, owner decision 1).
const MUTATION_SECURITY: &str =
    r#"[{"bearerAuth":[]},{"cookieAuth":[],"csrfCookie":[],"csrfHeader":[]}]"#;

/// The tags whose mutations must set `MUTATION_SECURITY`: the service-token
/// routes, the legacy tool-registration routes (spec s19f, owner decision
/// 2), the observability routes (spec s19g, owner decision 2), the
/// configuration routes, the policy routes and the signed-in people. Every other operation, the
/// reads under these tags included, inherits the document's security. A later
/// family with mutations adds its own narrow exception.
const MUTATION_SECURITY_TAGS: [&str; 6] = [
    "Tokens",
    "ToolsImport",
    "Observability",
    "Configuration",
    "Policy",
    "Sessions",
];

/// The methods that change state, and so need the CSRF schemes when a
/// session cookie authenticates them.
const MUTATION_METHODS: [&str; 4] = ["post", "put", "patch", "delete"];

/// `MUTATION_SECURITY` as JSON.
pub(super) fn mutation_security() -> Value {
    serde_json::from_str(MUTATION_SECURITY).expect("MUTATION_SECURITY is JSON")
}

/// The tag of the sign-in operations, whose `security` is `SIGN_IN_SECURITY`.
const SIGN_IN_TAG: &str = "SignIn";

/// The exact `security` of each sign-in operation, by operationId: none on
/// the three GETs, and the CSRF cookie and header only on the completion and
/// the logout, since no credential is verified there (spec s19e, owner
/// decision 2). The token exchange verifies the bearer token it is sent, and
/// needs the CSRF pair with it.
const SIGN_IN_SECURITY: [(&str, &str); 6] = [
    ("startAdminSignIn", "[]"),
    ("receiveAdminSignInCallback", "[]"),
    (
        "completeAdminSignIn",
        r#"[{"csrfCookie":[],"csrfHeader":[]}]"#,
    ),
    (
        "beginAdminSessionWithToken",
        r#"[{"bearerAuth":[],"csrfCookie":[],"csrfHeader":[]}]"#,
    ),
    ("endAdminSession", r#"[{"csrfCookie":[],"csrfHeader":[]}]"#),
    ("getAdminSignInConfig", "[]"),
];

/// Checks an operation's `security`: an operation tagged `SIGN_IN_TAG` must
/// set exactly its `SIGN_IN_SECURITY` entry; a mutation tagged with a
/// `MUTATION_SECURITY_TAGS` tag must set exactly `MUTATION_SECURITY`, so none of
/// them omits CSRF; any other operation must leave it out or repeat the
/// document's.
fn check_operation_security(
    method: &str,
    operation: &Value,
    top_level_security: &Value,
    at: &str,
) -> Result<(), String> {
    let tagged_with = |name: &str| {
        operation["tags"]
            .as_array()
            .is_some_and(|tags| tags.iter().any(|tag| tag == name))
    };
    if tagged_with(SIGN_IN_TAG) {
        let operation_id = operation["operationId"].as_str().unwrap_or_default();
        let (_, expected) = SIGN_IN_SECURITY
            .iter()
            .find(|(id, _)| *id == operation_id)
            .ok_or_else(|| {
                format!("{at} is tagged {SIGN_IN_TAG} but is not a sign-in operation")
            })?;
        let expected: Value =
            serde_json::from_str(expected).expect("SIGN_IN_SECURITY entries are JSON");
        if operation.get("security") != Some(&expected) {
            return Err(format!(
                "{at} is a {SIGN_IN_TAG} operation and must set security to {expected}"
            ));
        }
        return Ok(());
    }
    if let Some(tag) = MUTATION_SECURITY_TAGS
        .into_iter()
        .find(|tag| tagged_with(tag))
        .filter(|_| MUTATION_METHODS.contains(&method))
    {
        if operation.get("security") != Some(&mutation_security()) {
            return Err(format!(
                "{at} is a {tag} mutation and must set security to {MUTATION_SECURITY}"
            ));
        }
    } else if let Some(security) = operation.get("security") {
        if security != top_level_security {
            return Err(format!("{at} overrides the document's security"));
        }
    }
    Ok(())
}

/// The object members a schema declares but does not require, by the JSON
/// pointer (`#/...`) of the schema: the code omits each of them when unset,
/// never sending null (spec s19d, owner decision 2).
const OPTIONAL_MEMBERS: &[(&str, &str)] = &[
    // A gateway that keeps no chain answers `enabled: false` alone, and only
    // a chain that does not hold has a first failure, which names what it can.
    ("#/components/schemas/AuditIntegrity", "verified"),
    ("#/components/schemas/AuditIntegrity", "events_checked"),
    ("#/components/schemas/AuditIntegrity", "events_before_chain"),
    ("#/components/schemas/AuditIntegrity", "pruned_through"),
    ("#/components/schemas/AuditIntegrity", "head"),
    ("#/components/schemas/AuditIntegrity", "first_failure"),
    ("#/components/schemas/AuditIntegrityFailure", "sequence"),
    ("#/components/schemas/AuditIntegrityFailure", "event_id"),
    // Only a rollback names what it restored, and only a set or list counts
    // its entries.
    ("#/components/schemas/ConfigRevisionRecord", "rollbackOf"),
    ("#/components/schemas/ConfigChange", "entries"),
    ("#/components/schemas/ConfigPlan", "rollbackOf"),
    // Only an invalid candidate has diagnostics.
    ("#/components/schemas/ConfigError", "diagnostics"),
    ("#/components/schemas/ConfigError", "checks"),
    ("#/components/schemas/ConfigError", "approval"),
    ("#/components/schemas/ConfigError", "max_open_requests"),
    ("#/components/schemas/ConfigError", "max_candidate_bytes"),
    ("#/components/schemas/ConfigStageRequest", "stageOnly"),
    ("#/components/schemas/ConfigRollbackRequest", "stageOnly"),
    // Absent when no login provider is set, so only a pasted token begins a
    // session.
    ("#/components/schemas/AdminSessionOffer", "login_url"),
    ("#/components/schemas/AdminSessionOffer", "completion_url"),
    // Optional in the request, defaulting to a plain export.
    ("#/components/schemas/ConfigExportRequest", "template"),
    ("#/components/schemas/DiagnosticsRequest", "checks"),
    // Only a single request carries its candidate; a listing does not.
    ("#/components/schemas/PolicyApproval", "policy"),
    // Each quota refusal names its own bound.
    (
        "#/components/schemas/PolicyApprovalRequired",
        "max_open_requests",
    ),
    (
        "#/components/schemas/PolicyApprovalRequired",
        "max_candidate_bytes",
    ),
    ("#/components/schemas/ServiceTokenRecord", "name"),
    ("#/components/schemas/ServiceTokenRecord", "expires_at"),
    ("#/components/schemas/CreateServiceTokenRequest", "name"),
    ("#/components/schemas/ServiceTokenRecord", "last_used_at"),
    ("#/components/schemas/ServiceTokenRecord", "revoked_at"),
    (
        "#/components/schemas/CreateServiceTokenRequest",
        "expires_at",
    ),
    // Optional in the request, defaulting to bearer (spec s19e, owner
    // decision 3).
    ("#/components/schemas/AdminSignInCompletionRequest", "mode"),
    // Omitted when the operation has none, or, for `property_name`, for
    // every reason but `body_property_parameter_name_collision` (spec s19f,
    // owner decision 3).
    (
        "#/components/schemas/OpenApiToolNameFallback",
        "original_operation_id",
    ),
    (
        "#/components/schemas/OpenApiSkippedOperation",
        "original_operation_id",
    ),
    (
        "#/components/schemas/OpenApiSkippedOperation",
        "property_name",
    ),
    // The observability read bodies omit these when unset: routing context
    // nobody recorded, an operation without operationId or summary, a field
    // name kept only as its hash (or only as its name), `open_signals`
    // without admin:signals:read, a principal without an issuer, and the
    // recent-events cursor on the last page (spec s19g, owner decision 3).
    ("#/components/schemas/SchemaObservedEndpoint", "route_host"),
    (
        "#/components/schemas/SchemaObservedEndpoint",
        "route_path_prefix",
    ),
    (
        "#/components/schemas/SchemaObservedEndpoint",
        "upstream_origin",
    ),
    (
        "#/components/schemas/SchemaObservedEndpoint",
        "routing_context_known_since",
    ),
    (
        "#/components/schemas/SchemaOpenApiOperation",
        "operation_id",
    ),
    ("#/components/schemas/SchemaOpenApiOperation", "summary"),
    ("#/components/schemas/InferredQueryParam", "name"),
    ("#/components/schemas/InferredQueryParam", "name_hash"),
    ("#/components/schemas/InferredJsonBodyKey", "name"),
    ("#/components/schemas/InferredJsonBodyKey", "name_hash"),
    (
        "#/components/schemas/TrafficEndpointSummary",
        "open_signals",
    ),
    ("#/components/schemas/TrafficEndpointDetail", "open_signals"),
    ("#/components/schemas/TrafficRoutingContext", "route_host"),
    (
        "#/components/schemas/TrafficRoutingContext",
        "route_path_prefix",
    ),
    ("#/components/schemas/TrafficEndpointPrincipal", "issuer"),
    (
        "#/components/schemas/TrafficEndpointAuditAvailable",
        "recent_events_next_cursor",
    ),
    // The delegated-token purge omits the security revision in standalone
    // mode, where nothing records it (spec s19g, owner decision 3).
    (
        "#/components/schemas/DelegatedTokensPurged",
        "security_revision",
    ),
    // The policy routes omit each of these when there is nothing to say; the
    // schema descriptions name the case.
    ("#/components/schemas/PolicyDiagnostic", "element_id"),
    (
        "#/components/schemas/PolicyResourceSnapshotComponents",
        "security_revision",
    ),
    ("#/components/schemas/PolicyResourceSnapshot", "digest"),
    ("#/components/schemas/PolicyResourceSnapshot", "unavailable"),
    ("#/components/schemas/PolicyInspection", "errors"),
    ("#/components/schemas/PolicyInspection", "schema_version"),
    ("#/components/schemas/PolicyInspection", "source_digest"),
    ("#/components/schemas/PolicyInspection", "semantic_digest"),
    ("#/components/schemas/PolicyInspection", "resource_snapshot"),
    (
        "#/components/schemas/PolicyInspection",
        "risk_acknowledgement",
    ),
    ("#/components/schemas/PolicyConversionChange", "element_id"),
    ("#/components/schemas/PolicyConversionChange", "previous_id"),
    (
        "#/components/schemas/PolicyConversionRefused",
        "source_schema_version",
    ),
    (
        "#/components/schemas/PolicyEvaluationRefused",
        "diagnostics",
    ),
    (
        "#/components/schemas/PolicyEvaluationRefused",
        "diagnostics_truncated",
    ),
    ("#/components/schemas/PolicyEvaluationRefused", "errors"),
    (
        "#/components/schemas/PolicyEvaluationRefused",
        "current_etag",
    ),
    ("#/components/schemas/PolicyEvaluationRefused", "version"),
    ("#/components/schemas/PolicyEvaluationRefused", "pointer"),
    ("#/components/schemas/PolicyEvaluationRefused", "code"),
    ("#/components/schemas/PolicyEvaluationRefused", "state"),
    ("#/components/schemas/PolicyEvaluationRefused", "base_etag"),
    (
        "#/components/schemas/PolicyEvaluationRefused",
        "policy_etag",
    ),
    (
        "#/components/schemas/PolicyEvaluationRefused",
        "candidate_etag",
    ),
    (
        "#/components/schemas/PolicyEvaluationRefused",
        "published_etag",
    ),
    (
        "#/components/schemas/PolicyEvaluationRefused",
        "max_evidence_runs_per_owner",
    ),
    (
        "#/components/schemas/PolicyEvaluationRefused",
        "max_evidence_runs",
    ),
    ("#/components/schemas/PolicySuppressionActor", "issuer"),
    ("#/components/schemas/PolicySuppression", "withdrawn_at"),
    (
        "#/components/schemas/PolicySuppressionRefused",
        "diagnostics",
    ),
    (
        "#/components/schemas/PolicySuppressionRefused",
        "current_etag",
    ),
    (
        "#/components/schemas/PolicySuppressionRefused",
        "suppression_id",
    ),
    (
        "#/components/schemas/PolicySuppressionRefused",
        "max_ttl_seconds",
    ),
    (
        "#/components/schemas/PolicySuppressionRefused",
        "max_suppressions",
    ),
    (
        "#/components/schemas/PolicyEvidenceRun",
        "publication_version",
    ),
    ("#/components/schemas/PolicyEvidenceRun", "draft_id"),
    ("#/components/schemas/PolicyEvidenceRun", "draft_revision"),
    ("#/components/schemas/PolicyTestRunRequest", "policy"),
    ("#/components/schemas/PolicyTestRunRequest", "candidate"),
    ("#/components/schemas/PolicyTestRunRequest", "format"),
    ("#/components/schemas/PolicyDraft", "policy"),
    ("#/components/schemas/PolicyDraftCreate", "policy"),
    ("#/components/schemas/PolicyDraftPatch", "policy"),
    ("#/components/schemas/PolicyDraftPatch", "base_etag"),
    ("#/components/schemas/PolicyDraftRefused", "published_etag"),
    ("#/components/schemas/PolicyDraftRefused", "base_etag"),
    ("#/components/schemas/PolicyDraftRefused", "policy_etag"),
    (
        "#/components/schemas/PolicyDraftRefused",
        "max_candidate_bytes",
    ),
    (
        "#/components/schemas/PolicyDraftRefused",
        "max_drafts_per_owner",
    ),
    ("#/components/schemas/PolicyDraftRefused", "max_drafts"),
    ("#/components/schemas/PolicyRisksRefused", "stale"),
    ("#/components/schemas/PolicyDraftPublish", "suggestion"),
    (
        "#/components/schemas/PolicyDraftPublish",
        "risk_acknowledgement",
    ),
    ("#/components/schemas/SuggestionDraftRequest", "draft_id"),
    ("#/components/schemas/SuggestionRefused", "freshness"),
    ("#/components/schemas/PolicyVersion", "policy"),
    // Only the page that ends a history carries the policy it started from,
    // and only a standalone history keeps one.
    ("#/components/schemas/PolicyHistoryPage", "baseline"),
    ("#/components/schemas/PolicyBaseline", "policy"),
    ("#/components/schemas/PolicyRulePatch", "enabled"),
    ("#/components/schemas/PolicyRulePatch", "methods"),
    ("#/components/schemas/PolicyRulePatch", "path"),
    ("#/components/schemas/PolicyRulePatch", "tool_name"),
    ("#/components/schemas/PolicyRulePatch", "case_insensitive"),
    ("#/components/schemas/PolicyRulePatch", "metadata"),
    ("#/components/schemas/PolicyRulePatch", "principal"),
    ("#/components/schemas/PolicyRulePatch", "action"),
    ("#/components/schemas/PolicyRulePatch", "shadow_review"),
    ("#/components/schemas/PolicyRulePreviewRequest", "from"),
    ("#/components/schemas/PolicyRulePreviewRequest", "to"),
    (
        "#/components/schemas/PolicyRulePreviewRequest",
        "sample_limit",
    ),
    ("#/components/schemas/PolicyAuditActor", "issuer"),
    ("#/components/schemas/PolicyAuditActor", "email"),
    ("#/components/schemas/PolicyAuditActor", "roles"),
    ("#/components/schemas/PolicyRulePreviewSample", "user_agent"),
    (
        "#/components/schemas/PolicyRulePreviewSample",
        "policy_decision",
    ),
    (
        "#/components/schemas/PolicyRulePreviewSample",
        "matched_rule_id",
    ),
    (
        "#/components/schemas/PolicyRulePreviewUnevaluated",
        "malformed_observation",
    ),
    (
        "#/components/schemas/PolicyRulePreviewUnevaluated",
        "missing_method",
    ),
    (
        "#/components/schemas/PolicyRulePreviewUnevaluated",
        "missing_path",
    ),
    (
        "#/components/schemas/PolicyRulePreviewUnevaluated",
        "missing_principal_fact",
    ),
    (
        "#/components/schemas/PolicyRulePreviewUnevaluated",
        "missing_dispatch_fact",
    ),
    (
        "#/components/schemas/PolicyRulePreviewUnevaluated",
        "missing_host_fact",
    ),
    (
        "#/components/schemas/PolicyRulePreviewUnevaluated",
        "missing_matcher_fact",
    ),
    ("#/components/schemas/PolicyShadowPrincipal", "issuer"),
];

/// The observability schemas that hold `OPTIONAL_MEMBERS` entries (spec
/// s19g, 19g-A and 19g-B).
const OBSERVABILITY_OPTIONAL_SCHEMAS: [&str; 10] = [
    "SchemaObservedEndpoint",
    "SchemaOpenApiOperation",
    "InferredQueryParam",
    "InferredJsonBodyKey",
    "TrafficEndpointSummary",
    "TrafficEndpointDetail",
    "TrafficRoutingContext",
    "TrafficEndpointPrincipal",
    "TrafficEndpointAuditAvailable",
    "DelegatedTokensPurged",
];

/// Every object schema reachable in `value` (examples aside) rejects
/// undeclared fields and requires every field it declares, so a body that
/// omits a field fails as surely as one that adds a field. The only
/// exceptions are the `OPTIONAL_MEMBERS` at their own schema.
/// The object schemas whose member names the caller chooses, so only their
/// values are typed.
const OPEN_MAPS: [&str; 1] = ["#/components/schemas/ConfigBundleFiles"];

fn check_object_schemas_are_closed(value: &Value, at: &str) -> Result<(), String> {
    match value {
        Value::Object(object) => {
            let is_object_type = match object.get("type") {
                Some(Value::String(kind)) => kind == "object",
                Some(Value::Array(kinds)) => kinds.iter().any(|kind| kind == "object"),
                _ => false,
            };
            if OPEN_MAPS.contains(&at) {
                // A map from any name to one closed type of value.
                if object.get("properties").is_some()
                    || object.get("additionalProperties") != Some(&json!({"type": "string"}))
                {
                    return Err(format!("the map at {at} must hold only typed values"));
                }
            } else if is_object_type || object.get("properties").is_some_and(Value::is_object) {
                if object.get("additionalProperties") != Some(&Value::Bool(false)) {
                    return Err(format!(
                        "the object schema at {at} must set additionalProperties: false"
                    ));
                }
                let optional: BTreeSet<&str> = OPTIONAL_MEMBERS
                    .iter()
                    .filter(|(pointer, _)| *pointer == at)
                    .map(|(_, member)| *member)
                    .collect();
                let properties: BTreeSet<&str> = object
                    .get("properties")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flat_map(|properties| properties.keys().map(String::as_str))
                    .collect();
                let mut required = BTreeSet::new();
                for name in object
                    .get("required")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let name = name
                        .as_str()
                        .ok_or_else(|| format!("{at}: a required name is not a string"))?;
                    required.insert(name);
                }
                let expected: BTreeSet<&str> = properties.difference(&optional).copied().collect();
                if required != expected {
                    return Err(format!(
                        "the object schema at {at} must require exactly the properties it declares, less its OPTIONAL_MEMBERS: it requires {required:?}, not {expected:?}"
                    ));
                }
            }
            for (key, child) in object {
                if key != "example" && key != "examples" {
                    check_object_schemas_are_closed(child, &format!("{at}/{key}"))?;
                }
            }
        }
        Value::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                check_object_schemas_are_closed(child, &format!("{at}/{index}"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[test]
fn admin_openapi_document_is_well_formed() {
    let document = admin_openapi_document();
    assert_eq!(document["openapi"], json!("3.1.0"));

    if let Err(problem) = check_references(&document) {
        panic!("{problem}");
    }

    let top_level_security = document
        .get("security")
        .expect("the document declares top-level security");
    let mut operation_ids = BTreeSet::new();
    for (path, item) in document["paths"].as_object().expect("paths") {
        let item = item.as_object().expect("a path item is an object");
        for (method, operation) in item {
            assert!(
                HTTP_METHODS.contains(&method.as_str()),
                "{path} has an unexpected key {method}"
            );
            let operation_id = operation["operationId"]
                .as_str()
                .unwrap_or_else(|| panic!("{method} {path} has no operationId"));
            assert!(
                operation_ids.insert(operation_id.to_owned()),
                "operationId {operation_id} is not unique"
            );
            if let Err(problem) = check_operation_permission(operation, &format!("{method} {path}"))
            {
                panic!("{problem}");
            }
            if let Err(problem) = check_operation_security(
                method,
                operation,
                top_level_security,
                &format!("{method} {path}"),
            ) {
                panic!("{problem}");
            }

            // The examples are the document's own claims about a body, so
            // they must validate too.
            for (status, response) in operation["responses"].as_object().expect("responses") {
                let response = match response["$ref"].as_str() {
                    Some(reference) => document
                        .pointer(reference.trim_start_matches('#'))
                        .expect("response $ref resolves"),
                    None => response,
                };
                let Some(media) = response["content"]["application/json"].as_object() else {
                    continue;
                };
                let Some(example) = media.get("example") else {
                    continue;
                };
                let schema_name = media["schema"]["$ref"]
                    .as_str()
                    .and_then(|reference| reference.strip_prefix("#/components/schemas/"))
                    .unwrap_or_else(|| {
                        panic!("{method} {path} {status} should reference a component schema")
                    });
                let validator = admin_openapi_validator(&document, schema_name);
                let errors: Vec<String> = validator
                    .iter_errors(example)
                    .map(|error| error.to_string())
                    .collect();
                assert!(
                    errors.is_empty(),
                    "the {method} {path} {status} example does not match {schema_name}: {errors:?}"
                );
            }
        }
    }
    assert!(!operation_ids.is_empty(), "the document has no operations");

    if let Err(problem) = check_object_schemas_are_closed(&document, "#") {
        panic!("{problem}");
    }

    // The two allow-lists admit exactly what they name, where they name it.
    let published = PUBLISHED_SCHEMA_REFERENCES[0];
    let config_schema =
        "/paths/~1v1~1admin~1config~1capabilities/get/responses/200/content/application~1json/schema";
    assert_eq!(
        document.pointer(config_schema),
        Some(&json!({ "$ref": published }))
    );
    let mut copied = document.clone();
    copied["components"]["schemas"]["Copied"] = json!({ "$ref": published });
    assert!(
        check_references(&copied).is_err(),
        "a second use is refused"
    );
    let mut moved = copied.clone();
    *moved.pointer_mut(config_schema).expect("schema") =
        json!({ "$ref": "#/components/schemas/Copied" });
    assert!(
        check_references(&moved).is_err(),
        "a use under /components is refused"
    );
    let mut unlisted = document.clone();
    *unlisted.pointer_mut(config_schema).expect("schema") =
        json!({ "$ref": "../schemas/gateway-bundle.v1alpha1.schema.json" });
    assert!(
        check_references(&unlisted).is_err(),
        "an unlisted reference is refused"
    );

    let capabilities = &document["paths"]["/v1/admin/capabilities"]["get"];
    let cluster = &document["paths"]["/v1/admin/cluster"]["get"];
    let mut null_cluster = cluster.clone();
    null_cluster["x-greengateway-permission"] = Value::Null;
    assert!(check_operation_permission(&null_cluster, "cluster").is_err());
    let mut missing = capabilities.clone();
    missing
        .as_object_mut()
        .expect("operation")
        .remove("x-greengateway-permission");
    assert!(check_operation_permission(&missing, "capabilities").is_err());
    let mut misdescribed = capabilities.clone();
    misdescribed["description"] = json!("Requires admin:status:read.");
    assert!(check_operation_permission(&misdescribed, "capabilities").is_err());

    // Only the five sign-in operations may need no principal, and only
    // they say so.
    let sign_in = &document["paths"]["/v1/admin/auth/login"]["get"];
    assert!(check_operation_permission(sign_in, "login").is_ok());
    let mut principal_sign_in = sign_in.clone();
    principal_sign_in["description"] =
        json!(format!("{PERMISSIONLESS_DESCRIPTION} Starts a sign-in."));
    assert!(
        check_operation_permission(&principal_sign_in, "login").is_err(),
        "a sign-in operation described as permissionless is refused"
    );
    let mut unauthenticated_cluster = null_cluster.clone();
    unauthenticated_cluster["description"] = json!(format!(
        "{UNAUTHENTICATED_DESCRIPTION} Reports the cluster."
    ));
    assert!(
        check_operation_permission(&unauthenticated_cluster, "cluster").is_err(),
        "an unlisted operation described as unauthenticated is refused"
    );
    let mut unauthenticated_capabilities = capabilities.clone();
    unauthenticated_capabilities["description"] = json!(format!(
        "{UNAUTHENTICATED_DESCRIPTION} Reports the capabilities."
    ));
    assert!(
        check_operation_permission(&unauthenticated_capabilities, "capabilities").is_err(),
        "a permissionless operation described as unauthenticated is refused"
    );

    // Mutation security is required on, and only on, the mutations tagged
    // `Tokens` (or `ToolsImport`, below), and it is the value
    // admin-connections.v1 sets.
    let connections = openapi_document(CONNECTIONS_DOCUMENT);
    assert_eq!(
        connections["paths"]["/v1/admin/connections"]["post"]["security"],
        mutation_security(),
        "MUTATION_SECURITY is admin-connections.v1's mutation security"
    );
    let tokens = &document["paths"]["/v1/admin/tokens"];
    let token_get = &tokens["get"];
    let token_post = &tokens["post"];
    assert!(check_operation_security("get", token_get, top_level_security, "get").is_ok());
    assert!(check_operation_security("post", token_post, top_level_security, "post").is_ok());
    let mut secured_get = token_get.clone();
    secured_get["security"] = mutation_security();
    assert!(
        check_operation_security("get", &secured_get, top_level_security, "get").is_err(),
        "a Tokens get with MUTATION_SECURITY is refused"
    );
    let mut unsecured_post = token_post.clone();
    unsecured_post
        .as_object_mut()
        .expect("operation")
        .remove("security");
    assert!(
        check_operation_security("post", &unsecured_post, top_level_security, "post").is_err(),
        "a Tokens post without MUTATION_SECURITY is refused"
    );
    let mut top_level_post = token_post.clone();
    top_level_post["security"] = top_level_security.clone();
    assert!(
        check_operation_security("post", &top_level_post, top_level_security, "post").is_err(),
        "a Tokens post with only the document's security is refused"
    );
    let mut cookie_only_csrf = token_post.clone();
    cookie_only_csrf["security"] =
        json!([{"bearerAuth": []}, {"cookieAuth": [], "csrfCookie": []}]);
    assert!(
        check_operation_security("post", &cookie_only_csrf, top_level_security, "post").is_err(),
        "a Tokens post with only csrfCookie is refused"
    );
    let mut untagged = token_post.clone();
    untagged.as_object_mut().expect("operation").remove("tags");
    assert!(
        check_operation_security("post", &untagged, top_level_security, "post").is_err(),
        "an untagged post with MUTATION_SECURITY is refused"
    );

    // The rule also covers the mutations tagged `ToolsImport`, and no other
    // tag (spec s19f, owner decision 2).
    let tools_register = &document["paths"]["/v1/admin/tools/openapi/register"]["post"];
    let tools_preview = &document["paths"]["/v1/admin/tools/openapi/preview"]["post"];
    for tools_post in [tools_register, tools_preview] {
        assert_eq!(tools_post["tags"], json!(["ToolsImport"]));
        assert!(check_operation_security("post", tools_post, top_level_security, "post").is_ok());
    }
    let mut unsecured_tools_post = tools_register.clone();
    unsecured_tools_post
        .as_object_mut()
        .expect("operation")
        .remove("security");
    assert!(
        check_operation_security("post", &unsecured_tools_post, top_level_security, "post")
            .is_err(),
        "a ToolsImport post without MUTATION_SECURITY is refused"
    );
    let mut cookie_only_csrf_tools_post = tools_register.clone();
    cookie_only_csrf_tools_post["security"] =
        json!([{"bearerAuth": []}, {"cookieAuth": [], "csrfCookie": []}]);
    assert!(
        check_operation_security(
            "post",
            &cookie_only_csrf_tools_post,
            top_level_security,
            "post"
        )
        .is_err(),
        "a ToolsImport post with only csrfCookie is refused"
    );
    let mut retagged_tools_post = tools_register.clone();
    retagged_tools_post["tags"] = json!(["Status"]);
    assert!(
        check_operation_security("post", &retagged_tools_post, top_level_security, "post").is_err(),
        "a post with MUTATION_SECURITY under another tag is still refused"
    );
    let mut secured_tools_get = tools_register.clone();
    assert!(
        check_operation_security("get", &secured_tools_get, top_level_security, "get").is_err(),
        "a ToolsImport get with MUTATION_SECURITY is refused"
    );
    secured_tools_get
        .as_object_mut()
        .expect("operation")
        .remove("security");
    assert!(
        check_operation_security("get", &secured_tools_get, top_level_security, "get").is_ok(),
        "a ToolsImport get inherits the document's security"
    );

    // The rule also covers the four observability mutations, while the
    // seven observability reads keep inheriting the document's security
    // (spec s19g, owner decision 2).
    let observability_posts = [
        "/v1/admin/signals/{id}/acknowledge",
        "/v1/admin/signals/{id}/dismiss",
        "/v1/admin/traffic/endpoints/review",
        "/v1/admin/principal/delegated-tokens/revoke",
    ];
    for path in observability_posts {
        let observability_post = &document["paths"][path]["post"];
        assert_eq!(
            observability_post["tags"],
            json!(["Observability"]),
            "{path}"
        );
        assert_eq!(
            observability_post["security"],
            mutation_security(),
            "{path}"
        );
        assert!(
            check_operation_security("post", observability_post, top_level_security, path).is_ok()
        );
    }
    let signals_get = &document["paths"]["/v1/admin/signals"]["get"];
    assert_eq!(signals_get["tags"], json!(["Observability"]));
    assert!(signals_get.get("security").is_none());
    assert!(check_operation_security("get", signals_get, top_level_security, "get").is_ok());
    let acknowledge = &document["paths"][observability_posts[0]]["post"];
    let mut unsecured_observability_post = acknowledge.clone();
    unsecured_observability_post
        .as_object_mut()
        .expect("operation")
        .remove("security");
    assert!(
        check_operation_security(
            "post",
            &unsecured_observability_post,
            top_level_security,
            "post"
        )
        .is_err(),
        "an Observability post without MUTATION_SECURITY is refused"
    );
    let mut top_level_observability_post = acknowledge.clone();
    top_level_observability_post["security"] = top_level_security.clone();
    assert!(
        check_operation_security(
            "post",
            &top_level_observability_post,
            top_level_security,
            "post"
        )
        .is_err(),
        "an Observability post with only the document's security is refused"
    );
    let mut secured_observability_get = signals_get.clone();
    secured_observability_get["security"] = mutation_security();
    assert!(
        check_operation_security("get", &secured_observability_get, top_level_security, "get")
            .is_err(),
        "an Observability get with MUTATION_SECURITY is refused"
    );

    // Each sign-in operation sets exactly its own security, and no other
    // operation may set none or the CSRF pair alone.
    let completion = &document["paths"]["/v1/admin/auth/callback"]["post"];
    assert!(check_operation_security("post", completion, top_level_security, "post").is_ok());
    let mut open_completion = completion.clone();
    open_completion["security"] = json!([]);
    assert!(
        check_operation_security("post", &open_completion, top_level_security, "post").is_err(),
        "completeAdminSignIn without the CSRF pair is refused"
    );
    let mut inherited_sign_in = sign_in.clone();
    inherited_sign_in
        .as_object_mut()
        .expect("operation")
        .remove("security");
    assert!(
        check_operation_security("get", &inherited_sign_in, top_level_security, "get").is_err(),
        "startAdminSignIn inheriting the document's security is refused"
    );
    let mut open_token_get = token_get.clone();
    open_token_get["security"] = json!([]);
    assert!(
        check_operation_security("get", &open_token_get, top_level_security, "get").is_err(),
        "a Tokens get with no security is refused"
    );
    let mut csrf_only_token_post = token_post.clone();
    csrf_only_token_post["security"] = json!([{"csrfCookie": [], "csrfHeader": []}]);
    assert!(
        check_operation_security("post", &csrf_only_token_post, top_level_security, "post")
            .is_err(),
        "a Tokens post with only the CSRF pair is refused"
    );
    let mut tagged_cluster = cluster.clone();
    tagged_cluster["tags"] = json!([SIGN_IN_TAG]);
    tagged_cluster["security"] = json!([]);
    assert!(
        check_operation_security("get", &tagged_cluster, top_level_security, "get").is_err(),
        "an operation tagged SignIn that is not a sign-in operation is refused"
    );
    let mut untagged_sign_in = sign_in.clone();
    untagged_sign_in
        .as_object_mut()
        .expect("operation")
        .remove("tags");
    assert!(
        check_operation_security("get", &untagged_sign_in, top_level_security, "get").is_err(),
        "a sign-in operation without the SignIn tag cannot keep its empty security"
    );
    let mut sign_in_operations = BTreeSet::new();
    for item in document["paths"].as_object().expect("paths").values() {
        for operation in item.as_object().expect("a path item").values() {
            if operation["tags"]
                .as_array()
                .is_some_and(|tags| tags.iter().any(|tag| tag == SIGN_IN_TAG))
            {
                sign_in_operations.insert(operation["operationId"].as_str().expect("operationId"));
            }
        }
    }
    assert_eq!(
        sign_in_operations,
        BTreeSet::from(UNAUTHENTICATED_OPERATIONS),
        "the SignIn operations are exactly the unauthenticated ones"
    );
    assert_eq!(
        SIGN_IN_SECURITY
            .iter()
            .map(|(id, _)| *id)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(UNAUTHENTICATED_OPERATIONS),
        "SIGN_IN_SECURITY names exactly the unauthenticated operations"
    );

    // Each optional member is declared at its schema, and only the listed
    // members may go unrequired there.
    for (pointer, member) in OPTIONAL_MEMBERS {
        let schema = document
            .pointer(pointer.trim_start_matches('#'))
            .unwrap_or_else(|| panic!("{pointer} does not resolve"));
        assert!(
            schema["properties"].get(*member).is_some(),
            "{pointer} does not declare {member}"
        );
        assert!(
            !schema["required"]
                .as_array()
                .expect("required")
                .contains(&json!(member)),
            "{pointer} requires {member}"
        );
    }
    let record = "/components/schemas/ServiceTokenRecord";
    let mut required_optional = document.clone();
    required_optional
        .pointer_mut(&format!("{record}/required"))
        .and_then(Value::as_array_mut)
        .expect("required")
        .push(json!("expires_at"));
    assert!(
        check_object_schemas_are_closed(&required_optional, "#").is_err(),
        "requiring a listed optional member is refused"
    );
    let mut omitted_unlisted = document.clone();
    omitted_unlisted
        .pointer_mut(&format!("{record}/required"))
        .and_then(Value::as_array_mut)
        .expect("required")
        .retain(|name| name != "created_at");
    assert!(
        check_object_schemas_are_closed(&omitted_unlisted, "#").is_err(),
        "omitting an unlisted member from required is refused"
    );
    let mut elsewhere = document.clone();
    elsewhere["components"]["schemas"]["CopiedRecord"] =
        document["components"]["schemas"]["ServiceTokenRecord"].clone();
    assert!(
        check_object_schemas_are_closed(&elsewhere, "#").is_err(),
        "a member listed for one schema is not optional at another"
    );

    // The tools-import members are optional exactly where they are listed
    // (spec s19f, owner decision 3).
    let tools_import_optional: Vec<(&str, &str)> = OPTIONAL_MEMBERS
        .iter()
        .copied()
        .filter(|(pointer, _)| pointer.starts_with("#/components/schemas/OpenApi"))
        .collect();
    assert_eq!(
        tools_import_optional,
        [
            (
                "#/components/schemas/OpenApiToolNameFallback",
                "original_operation_id"
            ),
            (
                "#/components/schemas/OpenApiSkippedOperation",
                "original_operation_id"
            ),
            (
                "#/components/schemas/OpenApiSkippedOperation",
                "property_name"
            ),
        ]
    );
    for (schema, member) in [
        ("OpenApiToolNameFallback", "generated_name"),
        ("OpenApiSkippedOperation", "reason"),
    ] {
        let mut omitted = document.clone();
        omitted
            .pointer_mut(&format!("/components/schemas/{schema}/required"))
            .and_then(Value::as_array_mut)
            .expect("required")
            .retain(|name| name != member);
        assert!(
            check_object_schemas_are_closed(&omitted, "#").is_err(),
            "{schema} leaving the unlisted {member} unrequired is refused"
        );
    }
    let mut skipped_property_elsewhere = document.clone();
    skipped_property_elsewhere["components"]["schemas"]["OpenApiToolNameFallback"]["properties"]
        ["property_name"] = json!({"type": "string"});
    assert!(
        check_object_schemas_are_closed(&skipped_property_elsewhere, "#").is_err(),
        "property_name is optional at OpenApiSkippedOperation only"
    );
    let mut copied_skip = document.clone();
    copied_skip["components"]["schemas"]["CopiedSkip"] =
        document["components"]["schemas"]["OpenApiSkippedOperation"].clone();
    assert!(
        check_object_schemas_are_closed(&copied_skip, "#").is_err(),
        "OpenApiSkippedOperation's optional members are not optional at a copy"
    );

    // The observability read members are optional exactly where they are
    // listed, and nowhere else (spec s19g, owner decision 3).
    let observability_optional: Vec<(&str, &str)> = OPTIONAL_MEMBERS
        .iter()
        .copied()
        .filter(|(pointer, _)| {
            pointer
                .strip_prefix("#/components/schemas/")
                .is_some_and(|name| OBSERVABILITY_OPTIONAL_SCHEMAS.contains(&name))
        })
        .collect();
    assert_eq!(
        observability_optional,
        [
            ("#/components/schemas/SchemaObservedEndpoint", "route_host"),
            (
                "#/components/schemas/SchemaObservedEndpoint",
                "route_path_prefix"
            ),
            (
                "#/components/schemas/SchemaObservedEndpoint",
                "upstream_origin"
            ),
            (
                "#/components/schemas/SchemaObservedEndpoint",
                "routing_context_known_since"
            ),
            (
                "#/components/schemas/SchemaOpenApiOperation",
                "operation_id"
            ),
            ("#/components/schemas/SchemaOpenApiOperation", "summary"),
            ("#/components/schemas/InferredQueryParam", "name"),
            ("#/components/schemas/InferredQueryParam", "name_hash"),
            ("#/components/schemas/InferredJsonBodyKey", "name"),
            ("#/components/schemas/InferredJsonBodyKey", "name_hash"),
            (
                "#/components/schemas/TrafficEndpointSummary",
                "open_signals"
            ),
            ("#/components/schemas/TrafficEndpointDetail", "open_signals"),
            ("#/components/schemas/TrafficRoutingContext", "route_host"),
            (
                "#/components/schemas/TrafficRoutingContext",
                "route_path_prefix"
            ),
            ("#/components/schemas/TrafficEndpointPrincipal", "issuer"),
            (
                "#/components/schemas/TrafficEndpointAuditAvailable",
                "recent_events_next_cursor"
            ),
            (
                "#/components/schemas/DelegatedTokensPurged",
                "security_revision"
            ),
        ]
    );
    // A nullable member is not an optional one: `upstream_origin` is sent as
    // null in a routing context, so it stays required there.
    for (schema, member) in [
        ("TrafficRoutingContext", "upstream_origin"),
        ("TrafficEndpointSummary", "latency"),
        ("TrafficEndpointPrincipal", "user_id"),
        ("InferredQueryParam", "redacted"),
        ("TrafficEndpointAuditAvailable", "recent_events"),
        ("DelegatedTokensPurged", "purged_entries"),
        ("DelegatedTokenPurgeNotRecorded", "purged_entries"),
        ("TrafficEndpointReview", "reviewed_at"),
    ] {
        let mut omitted = document.clone();
        omitted
            .pointer_mut(&format!("/components/schemas/{schema}/required"))
            .and_then(Value::as_array_mut)
            .expect("required")
            .retain(|name| name != member);
        assert!(
            check_object_schemas_are_closed(&omitted, "#").is_err(),
            "{schema} leaving the unlisted {member} unrequired is refused"
        );
    }
    let mut required_route_host = document.clone();
    required_route_host
        .pointer_mut("/components/schemas/SchemaObservedEndpoint/required")
        .and_then(Value::as_array_mut)
        .expect("required")
        .push(json!("route_host"));
    assert!(
        check_object_schemas_are_closed(&required_route_host, "#").is_err(),
        "requiring the listed SchemaObservedEndpoint.route_host is refused"
    );
    let mut cursor_when_omitted = document.clone();
    cursor_when_omitted["components"]["schemas"]["TrafficEndpointAuditOmitted"]["properties"]
        ["recent_events_next_cursor"] = json!({"type": "integer"});
    assert!(
        check_object_schemas_are_closed(&cursor_when_omitted, "#").is_err(),
        "recent_events_next_cursor is optional at TrafficEndpointAuditAvailable only"
    );
    let mut copied_summary = document.clone();
    copied_summary["components"]["schemas"]["CopiedSummary"] =
        document["components"]["schemas"]["TrafficEndpointSummary"].clone();
    assert!(
        check_object_schemas_are_closed(&copied_summary, "#").is_err(),
        "TrafficEndpointSummary's open_signals is not optional at a copy"
    );
    let mut revision_when_not_recorded = document.clone();
    revision_when_not_recorded["components"]["schemas"]["DelegatedTokenPurgeNotRecorded"]
        ["properties"]["security_revision"] = json!({"type": "integer"});
    assert!(
        check_object_schemas_are_closed(&revision_when_not_recorded, "#").is_err(),
        "security_revision is optional at DelegatedTokensPurged only"
    );
}
