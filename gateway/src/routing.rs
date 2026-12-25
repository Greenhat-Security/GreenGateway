//! routing boundary extracted from the application composition root.
use super::*;

/// Builds the gRPC listener's router, or `None` when `GRPC_LISTEN_ADDR` is unset.
///
/// Returning `None` is what makes "no HTTP/2 server is ever constructed by
/// default" a fact rather than a claim: `lifecycle` binds and serves a listener
/// only when this is `Some`, and nothing else in the tree can reach
/// `hyper::server::conn::http2`.
///
/// The router goes through the SAME `apply_middleware` function, over the same
/// middleware state values, as the data listener: the same audit log, rate
/// limiter, observation state, RBAC state, auth state, CSRF configuration, and
/// proxy dispatch state. That is the whole structural argument for the
/// zero-bytes invariant -- authentication, rate limiting, CSRF, request
/// validation, route classification, RBAC and direct policy are the same
/// layers, in the same order, so a gRPC call is subject to exactly the
/// decisions an HTTP request is.
///
/// Three things differ, and all three are narrowings:
///
/// * Request validation is given the gRPC media types as its allow-list instead
///   of the deployment's HTTP list. This listener serves one protocol, so
///   `application/json` has no business being accepted on it.
/// * The router carries NO admin routes and no gateway-owned probe routes. Its
///   only route is a fallback into the gRPC proxy, which refuses any route
///   without an explicit `grpc` policy block.
/// * `AUTH_EXEMPT_PATHS` and `RBAC_EXEMPT_PATHS` do not apply here at all. See
///   below -- this one is a security property, not a convenience.
///
/// One layer is added, outermost, so it wraps everything above: the middleware
/// stack answers in HTTP, and a gRPC client needs a gRPC status.
///
/// # Why the exempt lists are dropped on this listener
///
/// The exempt lists exist to let gateway-owned surfaces through without a
/// credential: the admin UI and its assets, the admin login callback, the fixed
/// probe routes. #306 settled the rule that makes them safe -- *a gateway-owned
/// exempt entry can only grant exemptions inside gateway-owned space* -- and
/// the startup warning at [`GatewayRoutes::unowned_exempt_paths`] filters
/// gateway-owned entries out on exactly that reasoning.
///
/// None of it holds here. This listener serves ONE thing, a fallback into the
/// gRPC proxy; there is no gateway-owned space on it for an exemption to land
/// in. So every exemption that matches on this listener, without exception, is
/// an unauthenticated and unauthorized call proxied to an upstream:
///
/// * `default_admin_exempt_paths` puts `ADMIN_PREFIX` in both lists by default,
///   and entries are segment-boundary prefixes, so the default configuration
///   exempts `/admin/<Method>` -- which is a well-formed gRPC method path,
///   because `admin` and `Method` are both valid protobuf identifiers. The
///   operator gets no warning, because the entry IS gateway-owned and the
///   warning's premise is that a gateway-owned entry cannot be forwarded.
/// * An operator-added entry such as `/public`, written about HTTP paths on the
///   data listener, silently reads on this listener as "the gRPC service named
///   `public` needs no credential". One decision, two protocols, two listeners.
///
/// An exemption mechanism whose every match is a bypass is not a mechanism with
/// a bug in it. So the lists are emptied for this router, explicitly and in one
/// place, rather than each hole being patched as it is found. A deployment that
/// genuinely needs an unauthenticated gRPC method -- a load balancer calling
/// `grpc.health.v1.Health/Check`, say -- needs a setting that names canonical
/// method paths and is matched exactly, on this listener only; that is a
/// deliberate follow-up, not something to reach by leaving an HTTP path list
/// applying here.
///
/// `CSRF_EXEMPT_PATHS` is deliberately NOT emptied. CSRF exemption grants
/// nothing on its own -- an exempt call still has to authenticate and still has
/// to pass policy -- so it is not the same defect class, and it is the
/// documented way an operator relieves gRPC clients of the CSRF rule.
pub(super) fn grpc_app(
    config: &config::Config,
    app_state: &AppState,
    middleware_stack: &MiddlewareStack,
) -> Option<GrpcApp> {
    let address = config.grpc_listen_addr?;
    let mut grpc_config = middleware_stack.config.clone();
    grpc_config.validation_allowed_content_types = proxy::grpc::protocol::GRPC_CONTENT_TYPES
        .iter()
        .map(|content_type| (*content_type).to_owned())
        .collect();
    let grpc_stack = MiddlewareStack {
        config: grpc_config,
        audit_log: middleware_stack.audit_log.clone(),
        csrf_config: middleware_stack.csrf_config.clone(),
        rate_limit_state: middleware_stack.rate_limit_state.clone(),
        observation_state: middleware_stack.observation_state.clone(),
        rbac_state: middleware_stack.rbac_state.clone().map(|mut state| {
            state.exempt_paths = Vec::new();
            state
        }),
        auth_state: middleware_stack.auth_state.clone().map(|mut state| {
            state.exempt_paths = Vec::new();
            state.admin_sessions = None;
            state
        }),
        proxy_dispatch_state: middleware_stack.proxy_dispatch_state.clone(),
    };

    let router = Router::new()
        .fallback(any(grpc_endpoint))
        .with_state(Arc::new(app_state.clone()));

    Some(GrpcApp {
        address,
        router: apply_middleware(router, &grpc_stack, true)
            .layer(axum::middleware::from_fn(proxy::grpc::shape_response)),
        limits: proxy::grpc::GrpcListenerLimits {
            max_concurrent_streams: config.grpc_max_concurrent_streams,
            max_metadata_bytes: config.grpc_max_metadata_bytes,
        },
    })
}

pub(super) async fn grpc_endpoint(
    State(state): State<Arc<AppState>>,
    request: AxumRequest,
) -> Response {
    record_request(GRPC_FALLBACK_ROUTE);

    // The same pair of refusals `proxy_fallback` makes, for the same reasons,
    // and stated here rather than inherited because this is a different router
    // with a different fallback. `grpc_app` also empties the auth and RBAC
    // exempt lists for this listener, which is the primary fix; this is the
    // defence in depth behind it, and it holds even if some future caller
    // reaches `handle_call` by another route.
    //
    // `is_gateway_owned_path` matters here for a reason that is easy to miss:
    // a gateway-owned path on THIS listener is not gateway-owned by anything.
    // The router serves no admin, probe or well-known routes, so without this
    // the gateway's own reserved namespace is simply proxy space -- and
    // `proxy_dispatch_context_middleware` skips route classification for those
    // paths on the premise that they never reach a proxy.
    let path = request.uri().path();
    if path_match::is_unsafe_request_path(path) {
        return proxy::grpc::not_proxyable_response("unsafe_path");
    }
    if state.routes.is_gateway_owned_path(path) {
        return proxy::grpc::not_proxyable_response("gateway_owned_path");
    }

    let Some(proxy) = state.proxy.as_ref() else {
        // No proxy configured at all. Answered as a gRPC status rather than a
        // 404 so the client sees a protocol-correct refusal.
        return proxy::grpc::unimplemented_response();
    };

    let source_ip = client_ip::canonical_client_ip(
        request.headers(),
        request.extensions(),
        &state.client_ip_policy,
    );

    // A browser keeps cookies by host, not by port, so this listener's answers
    // are held to the same rule as the others'.
    let guard = AdminCookieGuard::new(&state.audit_log, &request, &source_ip);
    let mut response = proxy.handle_grpc_call(request, &source_ip).await;
    guard.apply(response.headers_mut());
    response
}

pub(super) fn unified_router(
    routes: &GatewayRoutes,
    app_state: AppState,
    admin_api_states: AdminApiStates,
) -> Router {
    let router = Router::new()
        .route("/health", get(health))
        .route("/livez", get(livez))
        .route("/startupz", get(startupz))
        .route("/readyz", get(readyz))
        .route("/version", get(version))
        .route("/metrics", get(metrics_endpoint))
        .route(
            auth::protected_resource::WELL_KNOWN_PATH,
            get(oauth_protected_resource_metadata_endpoint),
        )
        .route(
            auth::protected_resource::WELL_KNOWN_SUFFIX_ROUTE,
            get(oauth_protected_resource_metadata_endpoint),
        )
        .route(
            connections::caller_assertion::JWKS_PATH,
            get(caller_assertion_jwks_endpoint),
        )
        .route(routes.admin.ui_prefix.as_str(), get(admin_ui_index))
        .route(routes.admin.ui_slash_route.as_str(), get(admin_ui_index))
        .route(routes.admin.ui_asset_route.as_str(), get(admin_ui_asset));
    let router = add_mcp_routes(router, routes);

    let router =
        with_proxy_fallback_if_configured(router, &app_state).with_state(Arc::new(app_state));
    let router = add_admin_api_routes(router, routes, admin_api_states);

    #[cfg(test)]
    let router = router.route(
        "/__test/principal",
        get(principal_probe).options(principal_probe),
    );

    router
}

pub(super) fn data_router(app_state: AppState) -> Router {
    let router = Router::new()
        .route("/health", get(health))
        .route("/livez", get(livez))
        .route("/startupz", get(startupz))
        .route("/readyz", get(readyz))
        .route("/version", get(version))
        .route("/metrics", get(metrics_endpoint))
        .route(
            auth::protected_resource::WELL_KNOWN_PATH,
            get(oauth_protected_resource_metadata_endpoint),
        )
        .route(
            auth::protected_resource::WELL_KNOWN_SUFFIX_ROUTE,
            get(oauth_protected_resource_metadata_endpoint),
        )
        .route(
            connections::caller_assertion::JWKS_PATH,
            get(caller_assertion_jwks_endpoint),
        );
    let router = add_mcp_routes(router, &app_state.routes);

    with_proxy_fallback_if_configured(router, &app_state).with_state(Arc::new(app_state))
}

pub(super) fn add_mcp_routes(
    mut router: Router<Arc<AppState>>,
    routes: &GatewayRoutes,
) -> Router<Arc<AppState>> {
    for route_path in &routes.mcp_route_paths {
        router = router.route(route_path.as_str(), any(mcp::mcp_endpoint));
    }
    router
}

pub(super) fn admin_router(
    routes: &GatewayRoutes,
    app_state: AppState,
    admin_api_states: AdminApiStates,
) -> Router {
    let router = Router::new()
        .route(routes.admin.ui_prefix.as_str(), get(admin_ui_index))
        .route(routes.admin.ui_slash_route.as_str(), get(admin_ui_index))
        .route(routes.admin.ui_asset_route.as_str(), get(admin_ui_asset))
        .with_state(Arc::new(app_state));

    add_admin_api_routes(router, routes, admin_api_states)
}

pub(super) fn with_proxy_fallback_if_configured(
    router: Router<Arc<AppState>>,
    app_state: &AppState,
) -> Router<Arc<AppState>> {
    if app_state.proxy.is_some() {
        router.fallback(any(proxy_fallback))
    } else {
        router
    }
}

pub(super) fn add_admin_api_routes(
    router: Router,
    routes: &GatewayRoutes,
    admin_api_states: AdminApiStates,
) -> Router {
    let decision_audit = (
        admin_api_states.policy.audit.clone(),
        admin_api_states.policy.client_ip_policy.clone(),
    );
    // One replay job registry per router, shared by the routes that start,
    // poll and cancel its jobs: its quotas belong to this application.
    let replay_jobs = admin_api_states.replay_jobs;
    // The admin API (minus the pre-authorization auth routes, merged
    // separately below) is one router so cluster mode can gate all of it
    // with one layer: every endpoint here authorizes against the compiled
    // policy snapshot, and that check must never see a stale revision.
    #[cfg_attr(not(feature = "postgres"), allow(unused_mut))]
    let mut api = Router::new()
        .merge(
            Router::new()
                .route(routes.admin.audit_route.as_str(), get(audit_query_endpoint))
                .route(
                    routes.admin.audit_integrity_route.as_str(),
                    get(audit_integrity_endpoint),
                )
                .route(
                    routes.admin.events_stream_route.as_str(),
                    get(audit_events_stream_endpoint),
                )
                .with_state(admin_api_states.audit),
        )
        .merge(
            Router::new()
                .route(routes.admin.status_route.as_str(), get(status_endpoint))
                .route(
                    routes.admin.config_capabilities_route.as_str(),
                    get(config_capabilities_endpoint),
                )
                .route(routes.admin.config_route.as_str(), get(config_endpoint))
                .route(
                    routes.admin.config_revisions_route.as_str(),
                    get(config_revisions_endpoint).post(config_stage_endpoint),
                )
                .route(
                    routes.admin.config_revision_route.as_str(),
                    get(config_revision_endpoint),
                )
                .route(
                    routes.admin.config_validate_route.as_str(),
                    post(config_validate_endpoint),
                )
                .route(
                    routes.admin.setup_status_route.as_str(),
                    get(setup_status_endpoint),
                )
                .route(
                    routes.admin.config_exports_route.as_str(),
                    post(config_exports_endpoint),
                )
                .route(
                    routes.admin.config_comparisons_route.as_str(),
                    post(config_comparisons_endpoint),
                )
                .route(
                    routes.admin.diagnostics_route.as_str(),
                    post(diagnostics_endpoint),
                )
                .route(
                    routes.admin.config_plans_route.as_str(),
                    post(config_plans_endpoint),
                )
                .route(
                    routes.admin.config_plan_route.as_str(),
                    get(config_plan_endpoint),
                )
                .route(
                    routes.admin.config_acknowledgements_route.as_str(),
                    post(config_acknowledgements_endpoint),
                )
                .route(
                    routes.admin.config_rollback_route.as_str(),
                    post(config_rollback_endpoint),
                )
                .route(
                    routes.admin.config_operation_route.as_str(),
                    get(config_operation_endpoint),
                )
                .route(
                    routes.admin.mcp_client_configs_route.as_str(),
                    get(mcp_client_configs_endpoint),
                )
                .route(
                    routes.admin.openapi_route.as_str(),
                    get(admin_openapi_endpoint),
                )
                .route(
                    &format!("{}/capabilities", routes.admin.api_prefix),
                    get(admin_capabilities_endpoint),
                )
                .with_state(admin_api_states.status),
        )
        .merge(
            Router::new()
                .route(routes.admin.cluster_route.as_str(), get(cluster_endpoint))
                .route(
                    routes.admin.cluster_replicas_route.as_str(),
                    get(cluster_replicas_endpoint),
                )
                .with_state(admin_api_states.cluster),
        )
        .merge(
            Router::new()
                .route(
                    routes.admin.schema_coverage_route.as_str(),
                    get(schema_coverage_endpoint),
                )
                .route(
                    routes.admin.schema_inferred_route.as_str(),
                    get(schema_inferred_endpoint),
                )
                .with_state(admin_api_states.schema),
        )
        .merge(
            Router::new()
                .route(
                    routes.admin.signals_route.as_str(),
                    get(signals_list_endpoint),
                )
                .route(
                    routes.admin.signal_acknowledge_route.as_str(),
                    post(signal_acknowledge_endpoint),
                )
                .route(
                    routes.admin.signal_dismiss_route.as_str(),
                    post(signal_dismiss_endpoint),
                )
                .with_state(admin_api_states.signals),
        )
        .merge(
            Router::new()
                .route(
                    routes.admin.suggestions_route.as_str(),
                    get(rule_suggestions_list_endpoint),
                )
                .route(
                    routes.admin.suggestions_generate_route.as_str(),
                    post(rule_suggestions_generate_endpoint),
                )
                .route(
                    routes.admin.suggestion_accept_route.as_str(),
                    post(rule_suggestion_accept_endpoint),
                )
                .route(
                    routes.admin.suggestion_dismiss_route.as_str(),
                    post(rule_suggestion_dismiss_endpoint),
                )
                .route(
                    routes.admin.suggestion_draft_route.as_str(),
                    post(rule_suggestion_draft_endpoint),
                )
                // A draft publication may accept a suggestion it is bound
                // to (issue #243), so it shares this router's lifecycle
                // lock and engine; one that is not bound uses only the
                // policy state inside.
                .route(
                    routes.admin.policy_draft_publish_route.as_str(),
                    post(policy_draft_publish_endpoint),
                )
                .with_state(admin_api_states.suggestions),
        )
        .merge(
            Router::new()
                .route(
                    routes.admin.policy_route.as_str(),
                    get(policy_get_endpoint).put(policy_put_endpoint),
                )
                .route(
                    routes.admin.policy_history_route.as_str(),
                    get(policy_history_endpoint),
                )
                .route(
                    routes.admin.policy_rollback_route.as_str(),
                    post(policy_rollback_endpoint),
                )
                .route(
                    routes.admin.policy_rule_preview_route.as_str(),
                    // Its own limiter: a preview scans retained traffic,
                    // and never takes an evaluation endpoint's slots.
                    post(policy_rule_preview_endpoint).layer(Extension(Arc::new(
                        PolicyEvaluationLimiter::new(MAX_CONCURRENT_POLICY_RULE_PREVIEWS),
                    ))),
                )
                .route(
                    routes.admin.policy_rule_hits_route.as_str(),
                    get(policy_rule_hits_endpoint),
                )
                .route(
                    routes.admin.policy_rule_shadow_review_route.as_str(),
                    get(policy_rule_shadow_review_endpoint),
                )
                .route(
                    routes.admin.policy_validate_route.as_str(),
                    post(policy_validate_endpoint),
                )
                .route(
                    routes.admin.policy_convert_route.as_str(),
                    post(policy_convert_endpoint),
                )
                .route(
                    routes.admin.policy_tests_route.as_str(),
                    get(policy_tests_get_endpoint).put(policy_tests_put_endpoint),
                )
                .route(
                    routes.admin.policy_test_runs_route.as_str(),
                    // One limiter per route and router: its concurrency
                    // bounds belong to this endpoint of this application,
                    // not to the process.
                    post(policy_test_runs_endpoint).layer(Extension(Arc::new(
                        PolicyEvaluationLimiter::new(MAX_CONCURRENT_POLICY_TEST_RUNS),
                    ))),
                )
                .route(
                    routes.admin.policy_simulations_route.as_str(),
                    // Its own limiter, so simulations and test runs never
                    // take each other's slots.
                    post(policy_simulations_endpoint).layer((
                        Extension(Arc::new(PolicyEvaluationLimiter::new(
                            MAX_CONCURRENT_POLICY_SIMULATIONS,
                        ))),
                        Extension(admin_api_states.proxy_dispatch.clone()),
                    )),
                )
                .route(
                    routes.admin.policy_replays_route.as_str(),
                    post(policy_replay_create_endpoint).layer(Extension(Arc::clone(&replay_jobs))),
                )
                .route(
                    routes.admin.policy_replay_route.as_str(),
                    get(policy_replay_get_endpoint)
                        .delete(policy_replay_delete_endpoint)
                        .layer(Extension(Arc::clone(&replay_jobs))),
                )
                .route(
                    routes.admin.policy_evidence_route.as_str(),
                    // Its own limiter, and the replay registry a package
                    // binds a finished job from.
                    post(policy_evidence_endpoint)
                        .layer::<_, Infallible>(Extension(Arc::new(PolicyEvaluationLimiter::new(
                            MAX_CONCURRENT_POLICY_EVIDENCE,
                        ))))
                        .layer(Extension(Arc::clone(&replay_jobs)))
                        // Added after the layers, so it carries neither
                        // extension. A stored run is read, never evaluated:
                        // no limiter.
                        .get(policy_evidence_runs_list_endpoint),
                )
                .route(
                    routes.admin.policy_evidence_run_route.as_str(),
                    // A stored run is read, never evaluated: no limiter.
                    get(policy_evidence_run_get_endpoint),
                )
                .route(
                    routes.admin.policy_evidence_attestation_route.as_str(),
                    // The signer bounds its own concurrency.
                    post(policy_evidence_attestation_endpoint),
                )
                .route(
                    routes.admin.policy_analyses_route.as_str(),
                    // Its own limiter, so analyses never take a simulation's,
                    // test run's or replay's slots.
                    post(policy_analyses_endpoint)
                        .layer::<_, Infallible>(Extension(Arc::new(PolicyEvaluationLimiter::new(
                            MAX_CONCURRENT_POLICY_ANALYSES,
                        ))))
                        .layer(Extension(Arc::clone(&replay_jobs))),
                )
                .route(
                    routes.admin.policy_analysis_suppressions_route.as_str(),
                    get(policy_analysis_suppressions_list_endpoint)
                        .post(policy_analysis_suppression_create_endpoint),
                )
                .route(
                    routes.admin.policy_analysis_suppression_route.as_str(),
                    axum::routing::delete(policy_analysis_suppression_delete_endpoint),
                )
                .route(
                    routes.admin.policy_rules_route.as_str(),
                    post(policy_rule_post_endpoint),
                )
                .route(
                    routes.admin.policy_rule_route.as_str(),
                    patch(policy_rule_patch_endpoint).delete(policy_rule_delete_endpoint),
                )
                .route(
                    routes.admin.policy_rules_order_route.as_str(),
                    put(policy_rules_order_put_endpoint),
                )
                .route(
                    routes.admin.policy_drafts_route.as_str(),
                    get(policy_drafts_list_endpoint).post(policy_draft_create_endpoint),
                )
                .route(
                    routes.admin.policy_draft_route.as_str(),
                    get(policy_draft_get_endpoint)
                        .patch(policy_draft_patch_endpoint)
                        .delete(policy_draft_delete_endpoint),
                )
                .route(
                    routes.admin.policy_approvals_route.as_str(),
                    get(policy_approvals_list_endpoint),
                )
                .route(
                    routes.admin.policy_approval_route.as_str(),
                    get(policy_approval_get_endpoint),
                )
                .route(
                    routes.admin.policy_approval_decision_route.as_str(),
                    post(policy_approval_decision_endpoint),
                )
                .route(
                    routes.admin.policy_approval_publish_route.as_str(),
                    post(policy_approval_publish_endpoint),
                )
                .with_state(admin_api_states.policy),
        )
        .merge(
            Router::new()
                .route(
                    routes.admin.tokens_route.as_str(),
                    get(token_list_endpoint).post(token_create_endpoint),
                )
                .route(
                    routes.admin.token_route.as_str(),
                    get(token_get_endpoint).delete(token_revoke_endpoint),
                )
                .route(
                    routes.admin.token_keyed_revoke_route.as_str(),
                    post(token_revoke_endpoint),
                )
                .route(
                    routes.admin.token_rotate_route.as_str(),
                    post(token_rotate_endpoint),
                )
                .with_state(admin_api_states.tokens),
        )
        .merge(
            Router::new()
                .route(
                    routes.admin.connections_route.as_str(),
                    get(connection_list_endpoint).post(connection_create_endpoint),
                )
                .route(
                    routes.admin.connection_route.as_str(),
                    get(connection_get_endpoint)
                        .put(connection_put_endpoint)
                        .delete(connection_delete_endpoint),
                )
                .route(
                    routes.admin.connection_refresh_route.as_str(),
                    post(connection_refresh_endpoint),
                )
                .route(
                    routes.admin.connection_test_route.as_str(),
                    post(connection_test_endpoint),
                )
                .route(
                    routes.admin.connection_openapi_preview_route.as_str(),
                    post(connection_openapi_preview_endpoint),
                )
                .route(
                    routes.admin.connection_openapi_register_route.as_str(),
                    post(connection_openapi_register_endpoint),
                )
                .route(
                    routes.admin.connection_openapi_overlay_route.as_str(),
                    get(connection_openapi_overlay_get_endpoint)
                        .put(connection_openapi_overlay_put_endpoint)
                        .delete(connection_openapi_overlay_delete_endpoint),
                )
                .route(
                    routes.admin.connection_secrets_route.as_str(),
                    get(connection_secret_list_endpoint).post(connection_secret_create_endpoint),
                )
                .route(
                    routes.admin.connection_secret_route.as_str(),
                    put(connection_secret_rotate_endpoint)
                        .delete(connection_secret_delete_endpoint),
                )
                .with_state(admin_api_states.connections),
        )
        .merge(
            Router::new()
                .route(
                    routes.admin.tools_route.as_str(),
                    get(tool_inventory_list_endpoint),
                )
                .route(
                    routes.admin.tool_route.as_str(),
                    get(tool_inventory_detail_endpoint),
                )
                .route(
                    routes.admin.tool_execute_route.as_str(),
                    post(tool_playground_execute_endpoint),
                )
                .route(
                    routes.admin.tool_mutation_approval_create_route.as_str(),
                    post(tool_mutation_approval_create_endpoint)
                        .put(tool_mutation_approval_create_endpoint),
                )
                .route(
                    routes.admin.tool_mutation_approval_execute_route.as_str(),
                    post(tool_mutation_approval_execute_endpoint),
                )
                .route(
                    routes.admin.mutation_approval_route.as_str(),
                    get(tool_mutation_approval_get_endpoint),
                )
                .route(
                    routes.admin.mutation_approval_review_route.as_str(),
                    post(tool_mutation_approval_review_endpoint),
                )
                .route(
                    routes.admin.mutation_approval_revoke_route.as_str(),
                    post(tool_mutation_approval_revoke_endpoint),
                )
                .route(
                    routes.admin.tools_openapi_preview_route.as_str(),
                    post(tools_openapi_preview_endpoint),
                )
                .route(
                    routes.admin.tools_openapi_register_route.as_str(),
                    post(tools_openapi_register_endpoint),
                )
                .with_state(admin_api_states.tools),
        )
        .merge(
            Router::new()
                .route(
                    routes.admin.principals_route.as_str(),
                    get(principal_list_endpoint),
                )
                .route(
                    routes.admin.principal_detail_route.as_str(),
                    get(principal_detail_endpoint),
                )
                .route(
                    routes
                        .admin
                        .principal_delegated_tokens_revoke_route
                        .as_str(),
                    post(principal_delegated_tokens_revoke_endpoint),
                )
                .route(
                    routes.admin.principal_sessions_route.as_str(),
                    get(principal_sessions_endpoint),
                )
                .route(
                    routes.admin.principal_sessions_end_route.as_str(),
                    post(principal_sessions_end_endpoint),
                )
                .with_state(admin_api_states.principals),
        )
        .merge(
            Router::new()
                .route(
                    routes.admin.traffic_endpoints_route.as_str(),
                    get(traffic_endpoint_list_endpoint),
                )
                .route(
                    routes.admin.traffic_endpoint_detail_route.as_str(),
                    get(traffic_endpoint_detail_endpoint),
                )
                .route(
                    routes.admin.traffic_endpoint_review_route.as_str(),
                    post(traffic_endpoint_review_endpoint),
                )
                .with_state(admin_api_states.traffic),
        );

    api = api.layer(axum::middleware::from_fn_with_state(
        decision_audit,
        admin_decision_audit_middleware,
    ));

    // Cluster mode's strict revision check for the admin plane: an admin
    // request whose replica cannot prove a current compiled snapshot fails
    // closed with 503, exactly like a protected data-plane request, and is
    // never authorized under a stale allow.
    #[cfg(feature = "postgres")]
    if let Some(gate) = admin_api_states.revision_gate.clone() {
        api = api.layer(axum::middleware::from_fn_with_state(
            gate,
            admin_revision_gate_middleware,
        ));
    }

    // Outermost on the admin API, so an `Idempotency-Key` this build does not
    // honour is refused before the revision gate reads the authority or any
    // handler runs (issue #425).
    let keyed_routes = KeyedRouteGuard::new(&routes.admin);
    let api = api.layer(axum::middleware::from_fn_with_state(
        keyed_routes.clone(),
        idempotency_key_guard_middleware,
    ));
    let auth = admin_auth_router(routes, admin_api_states.auth).layer(
        axum::middleware::from_fn_with_state(keyed_routes, idempotency_key_guard_middleware),
    );

    router.merge(api).merge(auth)
}

/// One admin route that honours an `Idempotency-Key`: its method and its
/// route pattern, spelled as the evidence inventory's qualified paths spell
/// them (`/v1{ADMIN_PREFIX}/...`, with the router's `{name}` parameters).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct KeyedRoute {
    pub(super) method: &'static str,
    pub(super) route: &'static str,
}

/// The prefix every [`KeyedRoute`] starts with: the admin API prefix,
/// `/v1` followed by `ADMIN_PREFIX`.
pub(super) const KEYED_ROUTE_PREFIX: &str = "/v1{ADMIN_PREFIX}";

/// Every admin route that honours an `Idempotency-Key` (issue #425). This is
/// a reviewed table: the router refuses the header on every other admin
/// mutation route with `400 idempotency_key_unsupported` before the handler
/// runs, so a key is honoured or refused, never ignored. A route that starts
/// binding keys is added here in the change that binds them, and the
/// authority evidence checker (`scripts/check-authority-evidence.mjs`) holds
/// this table and its `QUALIFIED_PATHS` to the same methods and routes.
pub(super) const KEYED_ROUTES: &[KeyedRoute] = &[
    // Configuration revisions (issue #242): the key is kept in the revision's
    // own ledger record, not in the authority event journal.
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/config/revisions",
    },
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/config/rollback/{id}",
    },
    // Keyed service-token revocation (issue #765).
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/tokens/{id}/revoke",
    },
    // Keyed service-token issue and rotation (issue #425).
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/tokens",
    },
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/tokens/{id}/rotate",
    },
    // Keyed approval preparation (issue #794).
    KeyedRoute {
        method: "PUT",
        route: "/v1{ADMIN_PREFIX}/tools/{id}/mutation-approvals",
    },
    // Keyed Connection create, replace and delete (issue #425).
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/connections",
    },
    KeyedRoute {
        method: "PUT",
        route: "/v1{ADMIN_PREFIX}/connections/{id}",
    },
    KeyedRoute {
        method: "DELETE",
        route: "/v1{ADMIN_PREFIX}/connections/{id}",
    },
    // Keyed catalog publication and overlay changes (issue #425).
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/connections/{id}/refresh",
    },
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/connections/{id}/openapi/register",
    },
    KeyedRoute {
        method: "PUT",
        route: "/v1{ADMIN_PREFIX}/connections/{id}/overlay",
    },
    KeyedRoute {
        method: "DELETE",
        route: "/v1{ADMIN_PREFIX}/connections/{id}/overlay",
    },
    // Keyed local-secret create, rotate and delete (issue #425).
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/connection-secrets",
    },
    KeyedRoute {
        method: "PUT",
        route: "/v1{ADMIN_PREFIX}/connection-secrets/{id}",
    },
    KeyedRoute {
        method: "DELETE",
        route: "/v1{ADMIN_PREFIX}/connection-secrets/{id}",
    },
    // Keyed policy, tools and policy test changes (issue #425). Cluster
    // mode honours the key; standalone mode refuses it.
    KeyedRoute {
        method: "PUT",
        route: "/v1{ADMIN_PREFIX}/policy",
    },
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/policy/rollback/{version}",
    },
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/policy/rules",
    },
    KeyedRoute {
        method: "PATCH",
        route: "/v1{ADMIN_PREFIX}/policy/rules/{id}",
    },
    KeyedRoute {
        method: "DELETE",
        route: "/v1{ADMIN_PREFIX}/policy/rules/{id}",
    },
    KeyedRoute {
        method: "PUT",
        route: "/v1{ADMIN_PREFIX}/policy/rules/order",
    },
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/suggestions/{id}/accept",
    },
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/policy/drafts/{id}/publish",
    },
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/policy/approvals/{id}/publish",
    },
    KeyedRoute {
        method: "POST",
        route: "/v1{ADMIN_PREFIX}/tools/openapi/register",
    },
    KeyedRoute {
        method: "PUT",
        route: "/v1{ADMIN_PREFIX}/policy/tests",
    },
];

/// [`KEYED_ROUTES`] resolved against this router's admin API prefix.
#[derive(Clone)]
pub(super) struct KeyedRouteGuard {
    honoured: Arc<[(Method, String)]>,
}

impl KeyedRouteGuard {
    pub(super) fn new(routes: &AdminRoutes) -> Self {
        let honoured = KEYED_ROUTES
            .iter()
            .filter_map(|keyed| {
                let suffix = keyed.route.strip_prefix(KEYED_ROUTE_PREFIX)?;
                let method = Method::from_bytes(keyed.method.as_bytes()).ok()?;
                Some((method, format!("{}{suffix}", routes.api_prefix)))
            })
            .collect();
        Self { honoured }
    }

    /// Whether `method` on the route pattern `matched` honours a key.
    pub(super) fn honours(&self, method: &Method, matched: &str) -> bool {
        self.honoured
            .iter()
            .any(|(honoured, route)| honoured == method && route == matched)
    }
}

/// Refuse an `Idempotency-Key` on an admin mutation (any method but `GET`,
/// `HEAD` and `OPTIONS`) whose route is not in [`KEYED_ROUTES`]: before this
/// change such a route ignored the header, and a client retrying under it
/// would have applied its change twice. A request whose route cannot be
/// read is refused too. Reads ignore the header: they change nothing.
pub(super) async fn idempotency_key_guard_middleware(
    State(guard): State<KeyedRouteGuard>,
    request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let method = request.method();
    if request.headers().contains_key("idempotency-key")
        && !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
    {
        let honoured = request
            .extensions()
            .get::<axum::extract::MatchedPath>()
            .is_some_and(|matched| guard.honours(method, matched.as_str()));
        if !honoured {
            return idempotency_key_unsupported();
        }
    }
    next.run(request).await
}

/// The admin API's revision gate (issue #241, PR 7): one bound-checked read
/// of the authority before any admin endpoint runs. Without this layer the
/// admin routes -- which the RBAC middleware exempts and which authorize
/// through `RbacState`'s local snapshot -- would accept `admin:*` decisions
/// from a stale revision for as long as the replica lags the authority.
#[cfg(feature = "postgres")]
pub(super) async fn admin_revision_gate_middleware(
    State(gate): State<Arc<dyn middleware::rbac::SecurityRevisionGate>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    match gate.ensure_current_revision().await {
        Ok(_) => next.run(request).await,
        Err(_) => service_unavailable("policy state unavailable"),
    }
}

pub(super) fn admin_auth_router(routes: &GatewayRoutes, state: Option<AdminAuthState>) -> Router {
    let Some(state) = state else {
        return Router::new();
    };

    let router = if state.sessions.is_some() {
        Router::new()
            .route(
                format!("/v1{}/auth/session", state.admin_prefix).as_str(),
                post(admin_auth_token_session_endpoint),
            )
            .route(
                format!("/v1{}/auth/logout", state.admin_prefix).as_str(),
                post(admin_auth_logout_endpoint),
            )
            .route(
                format!("/v1{}/auth/config", state.admin_prefix).as_str(),
                get(admin_auth_config_endpoint),
            )
    } else {
        Router::new()
    };
    // Without a login provider the pair is neither served nor exempt.
    let router = if state.login.is_some() {
        router
            .route(
                routes.admin.auth_login_route.as_str(),
                get(admin_auth_login_endpoint),
            )
            .route(
                routes.admin.auth_callback_route.as_str(),
                get(admin_auth_callback_endpoint).post(admin_auth_completion_endpoint),
            )
    } else {
        router
    };
    router
        .layer(axum::middleware::map_response(admin_auth_no_store))
        .with_state(state)
}

pub(super) async fn admin_auth_no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

pub(super) fn apply_middleware(
    router: Router,
    stack: &MiddlewareStack,
    proxy_fallback_enabled: bool,
) -> Router {
    let request_id_header = request_id_header();

    // Later axum layers run earlier at runtime. Observation wraps proxy dispatch
    // classification, which must complete before any validation, rate limiting,
    // auth, or RBAC layer can short-circuit the request.
    let router = if let Some(rbac_state) = stack.rbac_state.clone() {
        router.layer(axum::middleware::from_fn_with_state(
            Arc::new(rbac_state),
            middleware::rbac::rbac_middleware,
        ))
    } else {
        router
    };

    let router = router.layer(axum::middleware::from_fn_with_state(
        Arc::new(stack.rate_limit_state.clone()),
        middleware::rate_limit::policy_rate_limit_request,
    ));

    let router = if let Some(auth_state) = stack.auth_state.clone() {
        router.layer(axum::middleware::from_fn_with_state(
            Arc::new(auth_state),
            middleware::auth::auth_middleware,
        ))
    } else {
        router
    };

    let router = router.layer(axum::middleware::from_fn_with_state(
        Arc::new(stack.csrf_config.clone()),
        middleware::csrf::csrf_middleware,
    ));
    let router = if stack.config.admin_session.is_some() {
        router.layer(axum::middleware::from_fn_with_state(
            Arc::new((stack.config.clone(), stack.audit_log.clone())),
            admin_session_csrf_audit_middleware,
        ))
    } else {
        router
    };
    let router = router
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(stack.config.clone()),
            middleware::validate::validate_request,
        ))
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(stack.rate_limit_state.clone()),
            middleware::rate_limit::rate_limit_request,
        ));

    // Classification runs immediately inside observation and stamps every
    // observed request, including gateway-owned and contextless requests. This
    // keeps early auth/rate-limit/validation rejections route-aware while still
    // preventing proxy policy from replacing local route policy.
    let router = router.layer(axum::middleware::from_fn_with_state(
        Arc::new(ProxyDispatchState {
            routes: stack.proxy_dispatch_state.routes.clone(),
            classifier: proxy_fallback_enabled
                .then(|| stack.proxy_dispatch_state.classifier.clone())
                .flatten(),
        }),
        proxy_dispatch_context_middleware,
    ));

    let router = router
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(stack.observation_state.clone()),
            middleware::observation::observation_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            middleware::headers::TransportSecurityPolicy::from_config(&stack.config),
            middleware::headers::header_hardening_middleware,
        ))
        .layer(cors_layer(&stack.config))
        .layer(PropagateRequestIdLayer::new(request_id_header.clone()))
        .layer(TraceLayer::new_for_http())
        .layer(SetRequestIdLayer::new(request_id_header, MakeRequestUuid))
        .layer(axum::middleware::from_fn(take_client_request_id));

    #[cfg(test)]
    let router = router.layer(axum::middleware::from_fn(audit_extension_probe_middleware));

    let router = router.layer(Extension(stack.audit_log.clone()));
    let admin_routes = AdminRoutes::from_prefix(&stack.config.admin_prefix);
    router.layer(axum::middleware::from_fn_with_state(
        Arc::<str>::from(admin_routes.api_prefix),
        admin_api_no_store_middleware,
    ))
}

/// Takes a caller's `x-request-id` off the request, so `SetRequestIdLayer`
/// always generates the gateway's own. The request ID is what ties the
/// records of one request together, so a caller must not be able to choose
/// it: reusing another request's ID would mix the two in every lookup.
///
/// One short identifier ([`is_request_id`]) is kept beside it as
/// [`crate::client_ip::ClientRequestId`], for the request record to carry as
/// `client_request_id`, so a caller can still find their request by the ID
/// they sent. Anything else is dropped.
pub(super) async fn take_client_request_id(
    mut request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let kept = {
        let mut values = request.headers().get_all(REQUEST_ID_HEADER).iter();
        match (values.next(), values.next()) {
            (Some(value), None) if is_request_id(value.as_bytes()) => {
                value.to_str().ok().map(str::to_owned)
            }
            _ => None,
        }
    };
    request.headers_mut().remove(REQUEST_ID_HEADER);
    if let Some(value) = kept {
        request
            .extensions_mut()
            .insert(crate::client_ip::ClientRequestId(value));
    }
    next.run(request).await
}

/// Every answer under the admin API prefix is `Cache-Control: no-store`: it
/// describes the deployment, its policy, its traffic or its people to one
/// signed-in operator. A handler's own value stands when it says so already.
pub(super) async fn admin_api_no_store_middleware(
    State(api_prefix): State<Arc<str>>,
    request: AxumRequest,
    next: axum::middleware::Next,
) -> Response {
    let admin_api = is_admin_api_path(request.uri().path(), &api_prefix);
    let mut response = next.run(request).await;
    if admin_api
        && !response
            .headers()
            .get_all(header::CACHE_CONTROL)
            .iter()
            .any(|value| {
                value.to_str().is_ok_and(|value| {
                    value
                        .split(',')
                        .any(|directive| directive.trim().eq_ignore_ascii_case("no-store"))
                })
            })
    {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

pub(super) fn is_admin_api_path(path: &str, api_prefix: &str) -> bool {
    path.strip_prefix(api_prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

pub(super) async fn proxy_dispatch_context_middleware(
    State(state): State<Arc<ProxyDispatchState>>,
    mut request: Request<Body>,
    next: axum::middleware::Next,
) -> Response {
    request
        .extensions_mut()
        .insert(upstream_route::ProxyRouteClassificationCompleted);
    let path = request.uri().path();
    let encoded = path.contains('%');
    let observation_context = if !state.routes.is_gateway_owned_path(path) {
        state.classifier.as_ref().and_then(|classifier| {
            classifier.observation_context_for_request(request.uri(), request.headers())
        })
    } else {
        None
    };
    // Whatever a client put in this slot is not an admission.
    request
        .extensions_mut()
        .remove::<upstream_route::CanonicalRequestPath>();
    if observation_context.is_some() && encoded {
        let admitted = state.classifier.as_ref().and_then(|classifier| {
            classifier.admitted_encoded_path(request.uri(), request.headers())
        });
        if let Some(canonical) = admitted {
            request.extensions_mut().insert(canonical);
        }
    }
    if let Some(context) = observation_context.as_ref() {
        request.extensions_mut().insert(context.clone());
        if let Some(authorization_context) = context.authorization_context() {
            request.extensions_mut().insert(authorization_context);
        }
    }

    let mut response = next.run(request).await;
    response
        .extensions_mut()
        .insert(upstream_route::ProxyRouteClassificationCompleted);
    if let Some(context) = observation_context {
        response.extensions_mut().insert(context);
    }
    response
}

/// Install the process-wide Prometheus recorder, then describe and seed its
/// registry. `cluster` is whether this replica runs on the PostgreSQL
/// authority, which decides the cluster-only counters it seeds.
pub(super) fn install_metrics_recorder(
    cluster: bool,
) -> Result<PrometheusHandle, metrics_exporter_prometheus::BuildError> {
    let handle = metrics_recorder_builder().install_recorder()?;
    register_metrics(cluster);
    Ok(handle)
}

/// The exporter configuration [`install_metrics_recorder`] installs, so a
/// test can render a fresh registry exactly as `/metrics` would.
pub(super) fn metrics_recorder_builder() -> PrometheusBuilder {
    PrometheusBuilder::new()
        .with_recommended_naming(true)
        .set_buckets_for_metric(
            metrics_exporter_prometheus::Matcher::Full(
                metrics::POLICY_SIMULATION_DURATION_SECONDS.to_owned(),
            ),
            &[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0],
        )
        .expect("static policy simulation duration buckets are valid")
        .set_buckets_for_metric(
            metrics_exporter_prometheus::Matcher::Full(
                metrics::HTTP_REQUEST_DURATION_SECONDS.to_owned(),
            ),
            &[
                0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
            ],
        )
        .expect("static request duration buckets are valid")
}

/// Everything [`install_metrics_recorder`] does to the registry once the
/// recorder is in place.
pub(super) fn register_metrics(cluster: bool) {
    ::metrics::describe_counter!(REQUEST_COUNTER, "HTTP requests served by GreenGateway");
    ::metrics::describe_counter!(
        metrics::HTTP_RESPONSES_TOTAL,
        "Responses sent, by HTTP method and status class"
    );
    ::metrics::describe_histogram!(
        metrics::HTTP_REQUEST_DURATION_SECONDS,
        "Seconds from a request's arrival to its response headers, by status class"
    );
    ::metrics::describe_gauge!(
        metrics::READYZ_READY,
        "1 when /readyz would answer 200, 0 for any reason it would not"
    );
    ::metrics::describe_counter!(
        metrics::POLICY_SIMULATIONS_TOTAL,
        "Authorized policy simulation responses by outcome"
    );
    ::metrics::describe_histogram!(
        metrics::POLICY_SIMULATION_DURATION_SECONDS,
        "Seconds from authorization to a policy simulation response"
    );
    ::metrics::describe_counter!(
        metrics::POLICY_SIMULATION_TRACES_TRUNCATED_TOTAL,
        "Policy simulation responses with truncated stage traces"
    );
    ::metrics::describe_counter!(
        audit::AUDIT_EVENTS_DROPPED_TOTAL,
        "Audit events dropped by the bounded asynchronous audit channel"
    );
    ::metrics::describe_counter!(
        audit::AUDIT_SQLITE_FLUSH_ERRORS_TOTAL,
        "SQLite audit sink flush or retention prune errors"
    );
    ::metrics::describe_counter!(
        auth::principal_directory::PRINCIPAL_DIRECTORY_EVENTS_DROPPED_TOTAL,
        "Principal directory observations dropped by the bounded asynchronous channel"
    );
    ::metrics::describe_counter!(
        auth::principal_directory::PRINCIPAL_DIRECTORY_SQLITE_FLUSH_ERRORS_TOTAL,
        "SQLite principal directory flush errors"
    );
    ::metrics::describe_counter!(
        metrics::LOCK_POISON_RECOVERIES_TOTAL,
        "Lock poison recoveries by component and lock"
    );
    ::metrics::describe_counter!(
        metrics::EGRESS_CLIENT_CACHE_REQUESTS_TOTAL,
        "Exact-pinned egress client cache lookups by bounded result category"
    );
    ::metrics::describe_counter!(
        metrics::EGRESS_CLIENT_CACHE_EVICTIONS_TOTAL,
        "Exact-pinned egress client cache evictions by bounded reason"
    );
    ::metrics::describe_gauge!(
        metrics::CONFIG_BUNDLE_DRIFT,
        "Whether the mounted configuration bundle differs from the served one, by bounded reason"
    );
    ::metrics::describe_gauge!(
        metrics::EGRESS_CLIENT_CACHE_ENTRIES,
        "Exact-pinned egress clients currently retained across process caches"
    );

    seed_alerted_counters(cluster);
}

/// Export at `0`, from the moment the recorder is installed, every counter
/// series a single-event alert in `docs/deployment/alerts/greengateway.rules.yml`
/// reads with `increase(...[5m]) > 0`.
///
/// A counter series created by its first event appears at `1` with no
/// earlier sample, and `increase()` needs two samples of one series to see a
/// change. Unseeded, the first refused authority change, request refused for
/// its audit record, dropped audit event, failed audit flush or pool timeout
/// after a process start -- often the only one, and for a refusal the one
/// that matters -- would never page. `increment(0)` creates a series without
/// changing it, and every label value below is one the emitter itself uses,
/// so each family keeps exactly its bounded vocabulary.
/// `scripts/test_alert_rules.py` fails when a rule reads a counter that is
/// not seeded here.
///
/// The durability refusal reasons are seeded whatever `AUDIT_DURABILITY`
/// says: under `best_effort` nothing is ever refused, and a series that
/// stays at `0` says exactly that.
///
/// A standalone replica seeds its SQLite evidence-failure counter for both
/// stores, configured or not, and a cluster replica the PostgreSQL one: each
/// mode exports only the refusal counter its own authority stores can move.
///
/// `greengateway_authority_event_delivery_failures_total` is deliberately
/// not seeded: its rule waits for failures sustained over ten minutes, and
/// the series' presence is how the delivery-lag rule tells a replica with
/// `AUTHORITY_EVENT_SINK` from one without.
fn seed_alerted_counters(cluster: bool) {
    for reason in audit::LOCAL_DROP_REASONS {
        ::metrics::counter!(audit::AUDIT_EVENTS_DROPPED_TOTAL, "reason" => reason).increment(0);
    }
    ::metrics::counter!(metrics::AUDIT_FLUSH_TOTAL, "outcome" => audit::FLUSH_FAILURE).increment(0);
    for reason in audit::durable::AUDIT_DURABILITY_REFUSAL_REASONS {
        ::metrics::counter!(metrics::AUDIT_DURABILITY_REFUSALS_TOTAL, "reason" => reason)
            .increment(0);
    }
    #[cfg(feature = "postgres")]
    if cluster {
        ::metrics::counter!(
            audit::AUDIT_EVENTS_DROPPED_TOTAL,
            "reason" => audit::postgres_sink::POSTGRES_DROP_REASON
        )
        .increment(0);
        ::metrics::counter!(metrics::DATABASE_POOL_TIMEOUTS_TOTAL).increment(0);
        for outcome in storage::postgres_outage::OUTAGE_WAIT_OUTCOMES {
            ::metrics::counter!(metrics::DATABASE_OUTAGE_WAITS_TOTAL, "outcome" => outcome)
                .increment(0);
        }
        ::metrics::counter!(metrics::AUTHORITY_EVENT_CAPACITY_REFUSALS_TOTAL).increment(0);
        ::metrics::counter!(metrics::AUTHORITY_EVENT_EVIDENCE_FAILURES_TOTAL).increment(0);
    }
    if !cluster {
        for store in storage::STANDALONE_EVIDENCE_STORES {
            ::metrics::counter!(metrics::STANDALONE_EVIDENCE_FAILURES_TOTAL, "store" => store)
                .increment(0);
        }
    }
}

pub(super) fn cors_layer(config: &config::Config) -> CorsLayer {
    let allowed_origins: Vec<HeaderValue> = config
        .cors_allow_origins
        .iter()
        .map(|origin| {
            origin
                .parse::<HeaderValue>()
                .expect("validated CORS origin should be a valid HTTP header value")
        })
        .collect();
    let allowed_headers = vec![
        header::CONTENT_TYPE,
        header::AUTHORIZATION,
        header::COOKIE,
        header::ACCEPT,
        HeaderName::from_static("idempotency-key"),
        header::IF_MATCH,
        config
            .csrf_header_name
            .parse::<HeaderName>()
            .expect("validated CSRF header name should be a valid HTTP header name"),
        request_id_header(),
    ];

    CorsLayer::new()
        .allow_origin(allowed_origins)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers(allowed_headers)
        .allow_credentials(true)
}

pub(super) fn request_id_header() -> HeaderName {
    HeaderName::from_static(REQUEST_ID_HEADER)
}
