//! The admin OpenAPI document's policy operations (issue #243, item 22).
//! The ledger and the document's own shape are held in
//! `admin_openapi_tests.rs`; the tests below hold what the document says
//! about these routes to what the router answers.
use super::admin_openapi_tests::admin_openapi_document;
use super::admin_policy_app_tests::{
    policy_admin_router_with_history, seed_rule_preview_events,
    seed_shadow_reports_would_deny_events, shadow_review_binding, shadow_review_policy_document,
};
use super::admin_policy_evidence_attestation_tests::{exporter, sign, signing, stored_package};
use super::admin_suggestion_acceptance_tests::{admin_request, gateway, seed_suggestion};
use super::admin_tokens_openapi_tests::assert_token_answer;
use super::*;
use std::collections::BTreeSet;

/// Every component schema this family adds.
pub(super) const POLICY_FAMILY_SCHEMAS: [&str; 97] = [
    "PolicyDiagnosticBlocks",
    "PolicyDiagnostic",
    "PolicyEvaluatorVersions",
    "PolicyResourceSnapshotComponents",
    "PolicyResourceSnapshot",
    "PolicyAcknowledgedRisk",
    "PolicyRiskAcknowledgement",
    "PolicyInspection",
    "PolicyConversionChange",
    "PolicyDocument",
    "PolicyConversion",
    "PolicyConversionRefused",
    "PolicyRule",
    "PolicyVersion",
    "PolicyHistoryPage",
    "PolicyBaseline",
    "PolicyErrors",
    "PolicyPublicationRefused",
    "PolicyResourceSnapshotStale",
    "PolicyTestsSummary",
    "PolicyRequiredTests",
    "PolicyRequiredTestsRefused",
    "PolicyOperationReceipt",
    "PolicyRuleDeleted",
    "PolicyRulesReordered",
    "PolicyShadowEvidenceWindow",
    "PolicyShadowReviewBinding",
    "PolicyRulePatch",
    "PolicyRuleHitCount",
    "PolicyRuleHits",
    "PolicyRulePreviewRequest",
    "PolicyAuditActor",
    "PolicyRulePreviewSample",
    "PolicyRulePreviewUnevaluated",
    "PolicyRulePreview",
    "PolicyShadowPrincipal",
    "PolicyShadowSample",
    "PolicyShadowRuleReview",
    "PolicyShadowReview",
    "PolicyRulesOrderRequest",
    "PolicyDraftFreshness",
    "PolicyDraft",
    "PolicyDraftLimits",
    "PolicyDraftList",
    "PolicyDraftCreate",
    "PolicyDraftPatch",
    "PolicyDraftRefused",
    "PolicyDraftResourcesStale",
    "PolicyRisksRefused",
    "SuggestionReference",
    "PolicyDraftPublish",
    "PolicyApprovalPerson",
    "PolicyApproval",
    "PolicyApprovalList",
    "PolicyApprovalDecision",
    "PolicyApprovalFiled",
    "PolicyApprovalRequired",
    "SuggestionGeneration",
    "RuleSuggestion",
    "SuggestionFreshness",
    "ListedRuleSuggestion",
    "RuleSuggestionPage",
    "BaselineSuggestionRun",
    "AnomalySuggestionRun",
    "RuleSuggestionRun",
    "SuggestionAccepted",
    "SuggestionDraftRequest",
    "SuggestionDrafted",
    "SuggestionRefused",
    "PolicySimulationRequest",
    "PolicySimulationResults",
    "PolicyTestSuite",
    "PolicyTestResults",
    "PolicyAnalysisRequest",
    "PolicyAnalysisResults",
    "PolicyReplayRequest",
    "PolicyReplayJob",
    "PolicyEvidenceRequest",
    "PolicyEvidencePackage",
    "PolicyResultsSarif",
    "PolicyRequestDiagnostic",
    "PolicyEvaluationRefused",
    "PolicyReplayResourcesStale",
    "PolicySuppressionRequest",
    "PolicySuppressionActor",
    "PolicySuppressionBinding",
    "PolicySuppression",
    "PolicySuppressionLimits",
    "PolicySuppressionList",
    "PolicySuppressionRefused",
    "PolicyEvidenceSections",
    "PolicyEvidenceRun",
    "PolicyEvidenceRunLimits",
    "PolicyEvidenceRunList",
    "PolicyEvidenceEnvelopeSignature",
    "PolicyEvidenceEnvelope",
    "PolicyTestRunRequest",
];

/// Sends `request` and holds its answer to the document: the status is
/// `expected` and documented, the body is a `member`, and a success sends
/// the documented `Cache-Control` and `ETag`. Returns the body.
async fn documented_answer(
    router: &Router,
    document: &Value,
    path: &str,
    request: Request<Body>,
    expected: StatusCode,
    member: &str,
) -> Value {
    let method = request.method().as_str().to_ascii_lowercase();
    let response = router
        .clone()
        .oneshot(request)
        .await
        .expect("the request completes");
    let status = response.status();
    let headers = response.headers().clone();
    let body = json_body(response).await;
    assert_eq!(status, expected, "{method} {path}: {body}");
    assert_token_answer(document, path, &method, status, &body, Some(member));
    if status.is_success() {
        // A success documents exactly the caching and ETag headers it sends,
        // each with the value sent when the document fixes one.
        let declared = &document["paths"][path][&method]["responses"][status.as_str()]["headers"];
        for name in ["Cache-Control", "ETag"] {
            let sent = headers
                .get(name)
                .map(|value| value.to_str().expect("the header is text"));
            let reference = declared[name]["$ref"].as_str();
            assert_eq!(
                reference.is_some(),
                sent.is_some(),
                "{method} {path}: {name}"
            );
            let fixed = reference
                .and_then(|reference| document.pointer(reference.trim_start_matches('#')))
                .and_then(|header| header["schema"]["const"].as_str());
            if fixed.is_some() {
                assert_eq!(fixed, sent, "{method} {path}: {name}");
            }
        }
    }
    body
}

fn post(path: &str, roles: Option<&[&str]>, body: String) -> Request<Body> {
    policy_admin_request(
        Method::POST,
        path,
        roles.map(test_principal),
        Some(body),
        None,
    )
}

/// A v1 document that parses and carries risks: it allows by default.
fn risky_v1_document() -> Value {
    let mut policy = policy_document("risky", "test:new");
    policy["schema_version"] = json!("1.0.0");
    policy["default_action"] = json!("allow");
    for (index, route) in policy["routes"]
        .as_array_mut()
        .expect("routes")
        .iter_mut()
        .enumerate()
    {
        route["id"] = json!(format!("route-{index}"));
    }
    policy
}

#[tokio::test]
async fn admin_openapi_policy_validation_and_conversion_match_the_router() {
    let document = admin_openapi_document();
    let policy = TempPolicyFile::new(&policy_document_string("live", "test:old"));
    let router = policy_admin_router(Some(&policy), test_audit_log());
    let reader: Option<&[&str]> = Some(&["policy-reader"]);
    let candidate = policy_document_string("candidate", "test:new");
    let (validate, convert) = (POLICY_VALIDATE_ADMIN_ROUTE, POLICY_CONVERT_ADMIN_ROUTE);
    let (ok, bad) = (StatusCode::OK, StatusCode::BAD_REQUEST);
    let mut answered = BTreeSet::new();

    for (path, body, expected, member) in [
        (validate, candidate.clone(), ok, "PolicyInspection"),
        (validate, "{".to_owned(), bad, "PolicyInspection"),
        (
            validate,
            json!({"schema_version": "2.0.0"}).to_string(),
            bad,
            "PolicyInspection",
        ),
        (convert, candidate.clone(), ok, "PolicyConversion"),
        (convert, "{".to_owned(), bad, "PolicyConversionRefused"),
        (
            convert,
            risky_v1_document().to_string(),
            bad,
            "PolicyConversionRefused",
        ),
    ] {
        documented_answer(
            &router,
            &document,
            path,
            post(path, reader, body),
            expected,
            member,
        )
        .await;
        answered.insert(expected.as_u16());
    }

    // A valid document that carries risks shows the largest body: both
    // digests, the snapshot and the acknowledgement to send back.
    let risky = documented_answer(
        &router,
        &document,
        validate,
        post(validate, Some(&["admin"]), risky_v1_document().to_string()),
        ok,
        "PolicyInspection",
    )
    .await;
    for member in [
        "semantic_digest",
        "resource_snapshot",
        "risk_acknowledgement",
    ] {
        assert!(risky[member] != Value::Null, "{member} is missing: {risky}");
    }

    let unconfigured = policy_admin_router(None, test_audit_log());
    for path in [validate, convert] {
        for (router, roles, expected) in [
            (&router, None, StatusCode::UNAUTHORIZED),
            (&router, Some(&["reader"][..]), StatusCode::FORBIDDEN),
            (&unconfigured, reader, StatusCode::NOT_FOUND),
        ] {
            documented_answer(
                router,
                &document,
                path,
                post(path, roles, candidate.clone()),
                expected,
                "AdminError",
            )
            .await;
            answered.insert(expected.as_u16());
        }
        let mut keyed = post(path, reader, candidate.clone());
        keyed.headers_mut().insert(
            "idempotency-key",
            HeaderValue::from_static("00000000-0000-7000-8000-000000000000"),
        );
        let refused =
            documented_answer(&router, &document, path, keyed, bad, "AdminReasonedError").await;
        assert_eq!(refused["reason"], json!("idempotency_key_unsupported"));
        // One byte over the limit the harness and the example share.
        let limit = document["components"]["responses"]["PolicyBodyTooLarge"]["content"]
            ["application/json"]["example"]["max_body_size"]
            .as_u64()
            .and_then(|limit| usize::try_from(limit).ok())
            .expect("the example names a limit");
        documented_answer(
            &router,
            &document,
            path,
            post(path, reader, " ".repeat(limit + 1)),
            StatusCode::PAYLOAD_TOO_LARGE,
            "PayloadTooLarge",
        )
        .await;
        answered.insert(413);

        // 500 is an internal fault and 503 needs cluster mode; every other
        // documented status was answered above.
        let documented: BTreeSet<u16> = document["paths"][path]["post"]["responses"]
            .as_object()
            .expect("responses")
            .keys()
            .map(|status| status.parse().expect("a status"))
            .collect();
        answered.extend([500, 503]);
        assert_eq!(documented, answered, "{path}");
    }
}

/// One request to `uri`, documented as `path`, by `roles`.
fn request(
    method: Method,
    uri: &str,
    roles: Option<&[&str]>,
    body: Option<Value>,
    if_match: Option<&str>,
) -> Request<Body> {
    policy_admin_request(
        method,
        uri,
        roles.map(test_principal),
        body.map(|body| body.to_string()),
        if_match,
    )
}

const ADMIN: Option<&[&str]> = Some(&["admin"]);

#[tokio::test]
async fn admin_openapi_policy_document_and_history_match_the_router() {
    let document = admin_openapi_document();
    let policy = TempPolicyFile::new(&policy_document_string("first", "test:old"));
    let history_db = TempDb::new("openapi-policy-history");
    let router = policy_admin_router_with_history(Some(&policy), &history_db);
    let rollback = POLICY_ROLLBACK_ADMIN_ROUTE;
    let check = |path: &'static str, request, status, member: &'static str| {
        let (router, document) = (&router, &document);
        async move { documented_answer(router, document, path, request, status, member).await }
    };

    let (first_etag, _) = current_policy(&router).await;
    check(
        POLICY_ADMIN_ROUTE,
        request(Method::GET, POLICY_ADMIN_ROUTE, ADMIN, None, None),
        StatusCode::OK,
        "PolicyDocument",
    )
    .await;
    let second = policy_document("second", "test:new");
    check(
        POLICY_ADMIN_ROUTE,
        request(
            Method::PUT,
            POLICY_ADMIN_ROUTE,
            ADMIN,
            Some(second.clone()),
            Some(&first_etag),
        ),
        StatusCode::OK,
        "PolicyDocument",
    )
    .await;

    let (etag, _) = current_policy(&router).await;
    let mut egress_changed = second.clone();
    egress_changed["egress"] = json!({"hosts": ["example.com"]});
    let mut locked_out = second.clone();
    locked_out["roles"]["admin"]["permissions"] = json!([]);
    let put = |body: &Value, if_match: Option<&str>| {
        request(
            Method::PUT,
            POLICY_ADMIN_ROUTE,
            ADMIN,
            Some(body.clone()),
            if_match,
        )
    };
    for (body, if_match, status, member) in [
        (
            &second,
            Some(first_etag.as_str()),
            StatusCode::PRECONDITION_FAILED,
            "AdminError",
        ),
        (
            &second,
            None,
            StatusCode::PRECONDITION_REQUIRED,
            "AdminError",
        ),
        (
            &json!({"schema_version": "9.0.0"}),
            Some(etag.as_str()),
            StatusCode::BAD_REQUEST,
            "PolicyErrors",
        ),
        (
            &egress_changed,
            Some(etag.as_str()),
            StatusCode::CONFLICT,
            "AdminError",
        ),
        (
            &locked_out,
            Some(etag.as_str()),
            StatusCode::BAD_REQUEST,
            "PolicyPublicationRefused",
        ),
    ] {
        check(POLICY_ADMIN_ROUTE, put(body, if_match), status, member).await;
    }
    let mut keyed = put(&second, Some(&etag));
    keyed.headers_mut().insert(
        "idempotency-key",
        HeaderValue::from_static("00000000-0000-7000-8000-000000000000"),
    );
    let refused = check(
        POLICY_ADMIN_ROUTE,
        keyed,
        StatusCode::BAD_REQUEST,
        "AdminReasonedError",
    )
    .await;
    assert_eq!(
        refused["reason"],
        json!("standalone_caller_key_unsupported")
    );
    let mut stale = put(&second, Some(&etag));
    stale.headers_mut().insert(
        "x-greengateway-resource-snapshot",
        HeaderValue::from_static("sha256:0"),
    );
    check(
        POLICY_ADMIN_ROUTE,
        stale,
        StatusCode::CONFLICT,
        "PolicyResourceSnapshotStale",
    )
    .await;

    for (uri, status, member) in [
        (
            "/v1/admin/policy/rollback/1",
            StatusCode::OK,
            "PolicyDocument",
        ),
        (
            "/v1/admin/policy/rollback/404",
            StatusCode::NOT_FOUND,
            "AdminError",
        ),
        (
            "/v1/admin/policy/rollback/zero",
            StatusCode::BAD_REQUEST,
            "AdminError",
        ),
    ] {
        check(
            rollback,
            request(Method::POST, uri, ADMIN, None, Some(&etag)),
            status,
            member,
        )
        .await;
    }

    for (query, status, member) in [
        ("?include_policy=true", StatusCode::OK, "PolicyHistoryPage"),
        ("?limit=1", StatusCode::OK, "PolicyHistoryPage"),
        ("?limit=0", StatusCode::BAD_REQUEST, "AdminError"),
    ] {
        let uri = format!("{POLICY_HISTORY_ADMIN_ROUTE}{query}");
        let page = check(
            POLICY_HISTORY_ADMIN_ROUTE,
            request(Method::GET, &uri, ADMIN, None, None),
            status,
            member,
        )
        .await;
        if status == StatusCode::OK {
            assert!(!page["versions"].as_array().expect("versions").is_empty());
        }
    }
}

#[tokio::test]
async fn admin_openapi_policy_rules_match_the_router() {
    let document = admin_openapi_document();
    let policy = TempPolicyFile::new(&shadow_review_policy_document());
    let db = TempDb::new("openapi-policy-rules");
    create_audit_schema(&db.path);
    seed_rule_preview_events(&db.path);
    seed_shadow_reports_would_deny_events(&db.path);
    let router = policy_admin_router_with_sqlite(Some(&policy), test_audit_log(), Some(&db.path));
    let rule_uri = |id: &str| format!("{POLICY_RULES_ADMIN_ROUTE}/{id}");
    let check = |path: &'static str, request, status, member: &'static str| {
        let (router, document) = (&router, &document);
        async move { documented_answer(router, document, path, request, status, member).await }
    };
    let (ok, bad) = (StatusCode::OK, StatusCode::BAD_REQUEST);

    // The reads.
    let hits = check(
        POLICY_RULE_HITS_ADMIN_ROUTE,
        request(Method::GET, POLICY_RULE_HITS_ADMIN_ROUTE, ADMIN, None, None),
        ok,
        "PolicyRuleHits",
    )
    .await;
    assert!(!hits["rules"].as_array().expect("rules").is_empty());
    let review = check(
        POLICY_RULE_SHADOW_REVIEW_ADMIN_ROUTE,
        request(
            Method::GET,
            POLICY_RULE_SHADOW_REVIEW_ADMIN_ROUTE,
            ADMIN,
            None,
            None,
        ),
        ok,
        "PolicyShadowReview",
    )
    .await;
    assert!(!review["rules"][0]["samples"]
        .as_array()
        .expect("samples")
        .is_empty());
    let candidate = json!({
        "rule": {"methods": ["GET"], "path": "/api/items/{id}", "action": "deny"},
        "from": "2024-06-01T00:00:00Z",
    });
    let preview = check(
        POLICY_RULE_PREVIEW_ADMIN_ROUTE,
        request(
            Method::POST,
            POLICY_RULE_PREVIEW_ADMIN_ROUTE,
            ADMIN,
            Some(candidate),
            None,
        ),
        ok,
        "PolicyRulePreview",
    )
    .await;
    assert!(!preview["samples"].as_array().expect("samples").is_empty());
    check(
        POLICY_RULE_PREVIEW_ADMIN_ROUTE,
        request(
            Method::POST,
            POLICY_RULE_PREVIEW_ADMIN_ROUTE,
            ADMIN,
            Some(json!({"rule": {"tool_name": "example", "action": "deny"}})),
            None,
        ),
        bad,
        "PolicyErrors",
    )
    .await;

    // A bound promotion, then the same binding against the changed policy.
    let binding = shadow_review_binding(&router, "shadow-reports").await;
    let reviewed = binding["policy_etag"].as_str().expect("an ETag").to_owned();
    let promote = |patch: Value, if_match: &str| {
        let mut patch = patch;
        patch["shadow_review"] = binding.clone();
        request(
            Method::PATCH,
            &rule_uri("shadow-reports"),
            ADMIN,
            Some(patch),
            Some(if_match),
        )
    };
    check(
        POLICY_RULE_ADMIN_ROUTE,
        promote(json!({"methods": ["GET"]}), &reviewed),
        bad,
        "AdminReasonedError",
    )
    .await;
    check(
        POLICY_RULE_ADMIN_ROUTE,
        promote(json!({"action": "deny"}), &reviewed),
        ok,
        "PolicyRule",
    )
    .await;
    let (etag, _) = current_policy(&router).await;
    check(
        POLICY_RULE_ADMIN_ROUTE,
        promote(json!({"action": "deny"}), &etag),
        StatusCode::PRECONDITION_FAILED,
        "AdminReasonedError",
    )
    .await;

    // Create, change, reorder and delete one rule.
    let created = check(
        POLICY_RULES_ADMIN_ROUTE,
        request(
            Method::POST,
            POLICY_RULES_ADMIN_ROUTE,
            ADMIN,
            Some(json!({"id": "added", "path": "/added", "action": "allow"})),
            Some(&etag),
        ),
        StatusCode::CREATED,
        "PolicyRule",
    )
    .await;
    assert_eq!(created["id"], json!("added"));
    let (etag, live) = current_policy(&router).await;
    for (method, uri, body, path, status, member) in [
        (
            Method::POST,
            POLICY_RULES_ADMIN_ROUTE.to_owned(),
            Some(json!({"id": "added", "path": "/again", "action": "allow"})),
            POLICY_RULES_ADMIN_ROUTE,
            bad,
            "AdminError",
        ),
        (
            Method::PATCH,
            rule_uri("added"),
            Some(json!({})),
            POLICY_RULE_ADMIN_ROUTE,
            bad,
            "AdminError",
        ),
        (
            Method::PATCH,
            rule_uri("missing"),
            Some(json!({"enabled": false})),
            POLICY_RULE_ADMIN_ROUTE,
            StatusCode::NOT_FOUND,
            "AdminError",
        ),
        (
            Method::PUT,
            POLICY_RULES_ORDER_ADMIN_ROUTE.to_owned(),
            Some(json!(["added"])),
            POLICY_RULES_ORDER_ADMIN_ROUTE,
            bad,
            "PolicyErrors",
        ),
    ] {
        check(
            path,
            request(method, &uri, ADMIN, body, Some(&etag)),
            status,
            member,
        )
        .await;
    }
    let mut order: Vec<Value> = live["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|rule| rule["id"].clone())
        .collect();
    order.reverse();
    check(
        POLICY_RULES_ORDER_ADMIN_ROUTE,
        request(
            Method::PUT,
            POLICY_RULES_ORDER_ADMIN_ROUTE,
            ADMIN,
            Some(json!(order)),
            Some(&etag),
        ),
        ok,
        "PolicyRulesReordered",
    )
    .await;
    let (etag, _) = current_policy(&router).await;
    check(
        POLICY_RULE_ADMIN_ROUTE,
        request(Method::DELETE, &rule_uri("added"), ADMIN, None, Some(&etag)),
        ok,
        "PolicyRuleDeleted",
    )
    .await;
}

/// One request of the drafts and suggestions tests, by a caller who may read
/// and change both the policy and the suggestions.
fn reviewed(
    method: Method,
    uri: &str,
    body: Option<Value>,
    headers: &[(&str, &str)],
) -> Request<Body> {
    let reviewer = Some(test_principal(&["suggestions-policy-writer"]));
    admin_request(method, uri, reviewer, body, headers)
}

/// The live policy and its ETag.
async fn reviewed_policy(router: &Router) -> (String, Value) {
    let response = router
        .clone()
        .oneshot(reviewed(Method::GET, POLICY_ADMIN_ROUTE, None, &[]))
        .await
        .expect("the request completes");
    assert_eq!(response.status(), StatusCode::OK);
    let etag = policy_etag_header(&response);
    (etag, json_body(response).await)
}

#[tokio::test]
async fn admin_openapi_policy_drafts_match_the_router() {
    let document = admin_openapi_document();
    let policy = TempPolicyFile::new(&suggestions_policy_document_string());
    let discovery = TempDb::new("openapi-policy-drafts");
    create_rule_suggestion_schema(&discovery.path);
    let (router, _capture) = gateway(&discovery.path, &policy);
    let check = |path: &'static str, request, status, member: &'static str| {
        let (router, document) = (&router, &document);
        async move { documented_answer(router, document, path, request, status, member).await }
    };
    let (drafts, one, publish) = (
        POLICY_DRAFTS_ADMIN_ROUTE,
        POLICY_DRAFT_ADMIN_ROUTE,
        POLICY_DRAFT_PUBLISH_ADMIN_ROUTE,
    );
    let uri = |id: &str| format!("{drafts}/{id}");
    let publish_uri = |id: &str| format!("{drafts}/{id}/publish");
    let id_of = |draft: &Value| draft["draft_id"].as_str().expect("an id").to_owned();
    let draft_etag = |id: String| {
        let router = &router;
        async move {
            let response = router
                .clone()
                .oneshot(reviewed(Method::GET, &uri(&id), None, &[]))
                .await
                .expect("the request completes");
            policy_etag_header(&response)
        }
    };

    // Create, from a copy and from a candidate with risks.
    let (live, base) = reviewed_policy(&router).await;
    let if_live = [("if-match", live.as_str())];
    let create =
        |body: Value, headers: &[(&str, &str)]| reviewed(Method::POST, drafts, Some(body), headers);
    let copy = check(
        drafts,
        create(json!({}), &if_live),
        StatusCode::CREATED,
        "PolicyDraft",
    )
    .await;
    assert_eq!(copy["policy"], base);
    let mut risky = base.clone();
    risky["default_action"] = json!("allow");
    let risky = check(
        drafts,
        create(json!({ "policy": risky }), &if_live),
        StatusCode::CREATED,
        "PolicyDraft",
    )
    .await;
    for (body, headers, status, member) in [
        (
            json!({}),
            &[][..],
            StatusCode::PRECONDITION_REQUIRED,
            "AdminError",
        ),
        (
            json!({}),
            &[("if-match", "\"other\"")][..],
            StatusCode::PRECONDITION_FAILED,
            "PolicyDraftRefused",
        ),
        (
            json!({"policy": {"schema_version": "9.0.0"}}),
            &if_live[..],
            StatusCode::BAD_REQUEST,
            "PolicyErrors",
        ),
        (
            json!("text"),
            &if_live[..],
            StatusCode::BAD_REQUEST,
            "AdminError",
        ),
    ] {
        check(drafts, create(body, headers), status, member).await;
    }

    // Read and list.
    let list = check(
        drafts,
        reviewed(Method::GET, drafts, None, &[]),
        StatusCode::OK,
        "PolicyDraftList",
    )
    .await;
    assert_eq!(list["drafts"].as_array().map(Vec::len), Some(2));
    let (copy_id, risky_id) = (id_of(&copy), id_of(&risky));
    check(
        one,
        reviewed(Method::GET, &uri(&copy_id), None, &[]),
        StatusCode::OK,
        "PolicyDraft",
    )
    .await;
    check(
        one,
        reviewed(Method::GET, &uri("pd_missing"), None, &[]),
        StatusCode::NOT_FOUND,
        "PolicyDraftRefused",
    )
    .await;

    // Change.
    let etag = draft_etag(copy_id.clone()).await;
    let mut changed = base.clone();
    changed["rules"] = json!([{"id": "added", "path": "/added", "action": "allow"}]);
    for (body, if_match, status, member) in [
        (
            json!({}),
            Some(etag.as_str()),
            StatusCode::BAD_REQUEST,
            "PolicyDraftRefused",
        ),
        (
            json!({ "policy": changed }),
            None,
            StatusCode::PRECONDITION_REQUIRED,
            "PolicyDraftRefused",
        ),
        (
            json!({ "policy": changed }),
            Some(etag.as_str()),
            StatusCode::OK,
            "PolicyDraft",
        ),
        (
            json!({ "policy": changed }),
            Some(etag.as_str()),
            StatusCode::PRECONDITION_FAILED,
            "PolicyDraftRefused",
        ),
    ] {
        let headers: Vec<_> = if_match
            .map(|etag| ("if-match", etag))
            .into_iter()
            .collect();
        check(
            one,
            reviewed(Method::PATCH, &uri(&copy_id), Some(body), &headers),
            status,
            member,
        )
        .await;
    }

    // Publish: risks unconfirmed, a suggestion that is not there, success,
    // then the published draft and the draft whose base has moved.
    let copy_etag = draft_etag(copy_id.clone()).await;
    let risky_etag = draft_etag(risky_id.clone()).await;
    let send = |id: &str, etag: &str, live: &str, body: Option<Value>| {
        reviewed(
            Method::POST,
            &publish_uri(id),
            body,
            &[(POLICY_DRAFT_ETAG_HEADER, etag), ("if-match", live)],
        )
    };
    let risks = check(
        publish,
        send(&risky_id, &risky_etag, &live, None),
        StatusCode::CONFLICT,
        "PolicyRisksRefused",
    )
    .await;
    assert_eq!(risks["reason"], json!("policy_risks_unacknowledged"));
    let bound = json!({"suggestion": {"id": "missing", "revision": 1}});
    check(
        publish,
        send(&copy_id, &copy_etag, &live, Some(bound)),
        StatusCode::NOT_FOUND,
        "AdminError",
    )
    .await;
    check(
        publish,
        send(&copy_id, &copy_etag, &live, None),
        StatusCode::OK,
        "PolicyDocument",
    )
    .await;
    let (now_live, _) = reviewed_policy(&router).await;
    let copy_etag = draft_etag(copy_id.clone()).await;
    for (id, etag, reason) in [
        (&copy_id, &copy_etag, "policy_draft_published"),
        (&risky_id, &risky_etag, "policy_draft_base_stale"),
    ] {
        let refused = check(
            publish,
            send(id, etag, &now_live, None),
            StatusCode::CONFLICT,
            "PolicyDraftRefused",
        )
        .await;
        assert_eq!(refused["reason"], json!(reason));
    }

    // Delete, whose success has no body.
    let bearer = ("authorization", "Bearer test-token");
    check(
        one,
        reviewed(Method::DELETE, &uri(&risky_id), None, &[bearer]),
        StatusCode::PRECONDITION_REQUIRED,
        "PolicyDraftRefused",
    )
    .await;
    let deleted = router
        .clone()
        .oneshot(reviewed(
            Method::DELETE,
            &uri(&risky_id),
            None,
            &[bearer, ("if-match", &risky_etag)],
        ))
        .await
        .expect("the request completes");
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert!(document["paths"][one]["delete"]["responses"]["204"]["content"].is_null());
}

#[tokio::test]
async fn admin_openapi_rule_suggestions_match_the_router() {
    let document = admin_openapi_document();
    let policy = TempPolicyFile::new(&suggestions_policy_document_string());
    let discovery = TempDb::new("openapi-rule-suggestions");
    create_rule_suggestion_schema(&discovery.path);
    for (id, path) in [
        ("sug-accept", "/accept/{id}"),
        ("sug-draft", "/draft/{id}"),
        ("sug-dismiss", "/dismiss/{id}"),
    ] {
        seed_suggestion(&discovery.path, id, path, "allow", None);
    }
    let (router, _capture) = gateway(&discovery.path, &policy);
    bind_seeded_suggestions(&router, &discovery.path).await;
    seed_suggestion(
        &discovery.path,
        "sug-unbound",
        "/unbound/{id}",
        "allow",
        None,
    );
    let check = |path: &'static str, request, status, member: &'static str| {
        let (router, document) = (&router, &document);
        async move { documented_answer(router, document, path, request, status, member).await }
    };
    let list = SUGGESTIONS_ADMIN_ROUTE;
    let post = |uri: &str, body: Option<Value>, headers: &[(&str, &str)]| {
        reviewed(Method::POST, &format!("{list}/{uri}"), body, headers)
    };

    let page = check(
        list,
        reviewed(Method::GET, list, None, &[]),
        StatusCode::OK,
        "RuleSuggestionPage",
    )
    .await;
    let rows = page["suggestions"].as_array().expect("suggestions");
    assert_eq!(rows.len(), 4);
    // Both with and without a recorded generation.
    assert!(rows.iter().any(|row| row["generation"].is_null()));
    assert!(rows.iter().any(|row| row["generation"].is_object()));
    check(
        list,
        reviewed(Method::GET, &format!("{list}?state=gone"), None, &[]),
        StatusCode::BAD_REQUEST,
        "AdminError",
    )
    .await;

    // Drafts: a new one, the same one again, and what is refused.
    let draft = SUGGESTION_DRAFT_ADMIN_ROUTE;
    let (live, _) = reviewed_policy(&router).await;
    let opened = router
        .clone()
        .oneshot(post("sug-draft/draft", None, &[("if-match", &live)]))
        .await
        .expect("the request completes");
    let draft_etag = policy_etag_header(&opened);
    let opened = json_body(opened).await;
    let into = json!({ "draft_id": opened["draft"]["draft_id"] });
    check(
        draft,
        post("sug-accept/draft", None, &[("if-match", &live)]),
        StatusCode::CREATED,
        "SuggestionDrafted",
    )
    .await;
    let both = [
        ("if-match", live.as_str()),
        (POLICY_DRAFT_ETAG_HEADER, draft_etag.as_str()),
    ];
    for (uri, headers, status, member) in [
        (
            "sug-draft/draft",
            &both[..],
            StatusCode::CONFLICT,
            "PolicyDraftRefused",
        ),
        (
            "sug-accept/draft",
            &both[..1],
            StatusCode::PRECONDITION_REQUIRED,
            "PolicyDraftRefused",
        ),
        (
            "sug-accept/draft",
            &both[..],
            StatusCode::OK,
            "SuggestionDrafted",
        ),
        (
            "sug-accept/draft",
            &both[..],
            StatusCode::PRECONDITION_FAILED,
            "PolicyDraftRefused",
        ),
        (
            "missing/draft",
            &both[..],
            StatusCode::NOT_FOUND,
            "AdminError",
        ),
    ] {
        check(
            draft,
            post(uri, Some(into.clone()), headers),
            status,
            member,
        )
        .await;
    }

    // Accept and dismiss, then each again on a suggestion no longer open.
    let accept = SUGGESTION_ACCEPT_ADMIN_ROUTE;
    let dismiss = SUGGESTION_DISMISS_ADMIN_ROUTE;
    let old_revision = [
        ("if-match", live.as_str()),
        (SUGGESTION_REVISION_HEADER, "99"),
    ];
    for (uri, path, headers, status, member) in [
        (
            "sug-accept/accept",
            accept,
            &[][..],
            StatusCode::PRECONDITION_REQUIRED,
            "AdminError",
        ),
        (
            "sug-accept/accept",
            accept,
            &old_revision[..],
            StatusCode::CONFLICT,
            "SuggestionRefused",
        ),
        (
            "sug-unbound/accept",
            accept,
            &both[..1],
            StatusCode::CONFLICT,
            "SuggestionRefused",
        ),
        (
            "sug-accept/accept",
            accept,
            &both[..1],
            StatusCode::CREATED,
            "SuggestionAccepted",
        ),
        (
            "sug-accept/accept",
            accept,
            &both[..1],
            StatusCode::CONFLICT,
            "SuggestionRefused",
        ),
        (
            "sug-dismiss/dismiss",
            dismiss,
            &[("if-match", "revision")][..],
            StatusCode::BAD_REQUEST,
            "AdminError",
        ),
        (
            "sug-dismiss/dismiss",
            dismiss,
            &[][..],
            StatusCode::OK,
            "RuleSuggestion",
        ),
        (
            "sug-dismiss/dismiss",
            dismiss,
            &[][..],
            StatusCode::CONFLICT,
            "SuggestionRefused",
        ),
        (
            "missing/dismiss",
            dismiss,
            &[][..],
            StatusCode::NOT_FOUND,
            "AdminError",
        ),
    ] {
        check(path, post(uri, None, headers), status, member).await;
    }

    let run = check(
        SUGGESTIONS_GENERATE_ADMIN_ROUTE,
        post("generate", None, &[]),
        StatusCode::OK,
        "RuleSuggestionRun",
    )
    .await;
    assert!(run["baseline"].is_object() && run["anomaly"].is_object());
}

/// A policy whose `admin` may do everything the evaluation routes ask for,
/// with one duplicated rule for an analysis to find.
fn evaluated_policy_document() -> Value {
    json!({
        "schema_version": "0.1.0",
        "default_action": "deny",
        "roles": {
            "admin": { "permissions": [
                ADMIN_POLICY_READ_PERMISSION,
                ADMIN_POLICY_WRITE_PERMISSION,
                ADMIN_POLICY_SIMULATE_PERMISSION,
                ADMIN_POLICY_ANALYZE_PERMISSION,
                ADMIN_POLICY_EVIDENCE_READ_PERMISSION,
                ADMIN_AUDIT_READ_PERMISSION
            ] }
        },
        "rules": [
            { "id": "reports", "methods": ["GET"], "path": "/reports/**", "action": "allow" },
            { "id": "hidden", "methods": ["GET"], "path": "/reports/admin", "action": "deny" }
        ]
    })
}

/// The RFC 3339 time `days` from now.
fn days_from_now(days: i64) -> String {
    (OffsetDateTime::now_utc() + time::Duration::days(days))
        .format(&Rfc3339)
        .expect("a time formats")
}

/// A gateway over `policy` and the audit database `audit_db`, admitting more
/// writes than the default burst.
fn evaluating_router(policy: &TempPolicyFile, audit_db: &TempDb) -> Router {
    let mut config = policy_admin_config_with_sqlite(Some(policy), Some(&audit_db.path));
    config.rate_limit_write_burst = 1_000;
    app(
        config,
        PrometheusBuilder::new().build_recorder().handle(),
        test_audit_log(),
        test_audit_event_sender(),
    )
    .expect("app should build")
}

/// Checks a success whose body is not `application/json`: `media` is
/// documented with `schema`, and the body, when it is JSON, is one.
async fn documented_media_answer(
    response: Response,
    document: &Value,
    path: &str,
    method: &str,
    media: &str,
    schema: &str,
) {
    assert_eq!(response.status(), StatusCode::OK, "{method} {path}");
    let documented = &document["paths"][path][method]["responses"]["200"];
    for name in documented["headers"].as_object().expect("headers").keys() {
        // The run's own verdict header is on every format; so are these.
        assert!(response.headers().contains_key(name.as_str()), "{name}");
    }
    assert_eq!(response.headers()[header::CONTENT_TYPE], media);
    assert_eq!(
        documented["content"][media]["schema"]["$ref"],
        json!(format!("#/components/schemas/{schema}"))
    );
    let body = json_body(response).await;
    let validator = super::admin_openapi_tests::admin_openapi_validator(document, schema);
    let problems: Vec<String> = validator
        .iter_errors(&body)
        .map(|error| error.to_string())
        .collect();
    assert!(problems.is_empty(), "{method} {path}: {problems:?}");
}

#[tokio::test]
async fn admin_openapi_policy_evaluations_match_the_router() {
    let document = admin_openapi_document();
    let policy = TempPolicyFile::new(&evaluated_policy_document().to_string());
    let audit_db = TempDb::new("openapi-policy-evaluations");
    create_audit_schema(&audit_db.path);
    let router = evaluating_router(&policy, &audit_db);
    let check = |path: &'static str, request, status, member: &'static str| {
        let (router, document) = (&router, &document);
        async move { documented_answer(router, document, path, request, status, member).await }
    };
    let (ok, bad) = (StatusCode::OK, StatusCode::BAD_REQUEST);
    let send =
        |path: &str, body: &Value| request(Method::POST, path, ADMIN, Some(body.clone()), None);
    let (etag, _) = current_policy(&router).await;

    // Each route evaluates the live policy, then refuses a pin that is not
    // live, an invalid candidate and draft, a malformed document and text.
    let case = json!({
        "id": "reports", "kind": "http", "principal": "anonymous",
        "request": { "method": "GET", "path": "/reports/1" }
    });
    let simulation = json!({
        "schema_version": "policy-simulation.v1", "base_etag": etag,
        "candidate": { "source": "active" }, "cases": [case]
    });
    let analysis = json!({
        "schema_version": "policy-analysis.v1", "base_etag": etag,
        "candidate": { "source": "active" }
    });
    let (simulations, analyses) = (POLICY_SIMULATIONS_ADMIN_ROUTE, POLICY_ANALYSES_ADMIN_ROUTE);
    let replays = POLICY_REPLAYS_ADMIN_ROUTE;
    let replay = json!({
        "schema_version": "policy-replay.v1", "base_etag": etag,
        "candidate": { "source": "active" }, "window": { "from": days_from_now(-2) }
    });
    check(
        simulations,
        send(simulations, &simulation),
        ok,
        "PolicySimulationResults",
    )
    .await;
    let report = check(
        analyses,
        send(analyses, &analysis),
        ok,
        "PolicyAnalysisResults",
    )
    .await;
    for (path, valid) in [
        (simulations, &simulation),
        (analyses, &analysis),
        (replays, &replay),
    ] {
        let mut stale = valid.clone();
        stale["base_etag"] = json!("\"sha256:0\"");
        let mut invalid = valid.clone();
        invalid["candidate"] =
            json!({ "source": "inline", "policy": { "schema_version": "9.0.0" } });
        let mut missing = valid.clone();
        missing["candidate"] = json!({
            "source": "draft",
            "draft_id": "pd_00000000000000000000000000000000",
            "draft_etag": "\"sha256:0\""
        });
        let mut revision = valid.clone();
        revision["candidate"] = json!({ "source": "revision", "version": 404 });
        for (body, status) in [
            (stale, StatusCode::PRECONDITION_FAILED),
            (invalid, StatusCode::UNPROCESSABLE_ENTITY),
            (missing, StatusCode::NOT_FOUND),
            (revision, StatusCode::NOT_FOUND),
            (json!({}), StatusCode::UNPROCESSABLE_ENTITY),
        ] {
            check(path, send(path, &body), status, "PolicyEvaluationRefused").await;
        }
        check(
            path,
            post(path, ADMIN, "{".to_owned()),
            bad,
            "PolicyEvaluationRefused",
        )
        .await;
    }

    // The stored suite, and runs of it in each format.
    let (tests, runs) = (POLICY_TESTS_ADMIN_ROUTE, POLICY_TEST_RUNS_ADMIN_ROUTE);
    let mut suite = json!({ "schema_version": "policy-tests.v1", "cases": [case] });
    suite["cases"][0]["expect"] = json!({ "logical": "allow", "matched": { "rule": "reports" } });
    let store = |body: &Value, precondition: Option<(&'static str, &str)>| {
        let mut request = request(Method::PUT, tests, ADMIN, Some(body.clone()), None);
        if let Some((name, value)) = precondition {
            request
                .headers_mut()
                .insert(name, HeaderValue::from_str(value).expect("a header"));
        }
        request
    };
    let first = Some(("if-none-match", "*"));
    let read = || request(Method::GET, tests, ADMIN, None, None);
    check(tests, read(), StatusCode::NOT_FOUND, "AdminReasonedError").await;
    for (body, precondition, status, member) in [
        (
            &suite,
            None,
            StatusCode::PRECONDITION_REQUIRED,
            "AdminReasonedError",
        ),
        (
            &json!({}),
            first,
            StatusCode::UNPROCESSABLE_ENTITY,
            "PolicyEvaluationRefused",
        ),
        (&suite, first, StatusCode::CREATED, "PolicyTestSuite"),
        (
            &suite,
            first,
            StatusCode::PRECONDITION_FAILED,
            "AdminReasonedError",
        ),
        (
            &suite,
            Some(("if-match", "weak")),
            bad,
            "AdminReasonedError",
        ),
    ] {
        check(tests, store(body, precondition), status, member).await;
    }
    check(tests, read(), ok, "PolicyTestSuite").await;
    let stored = json!({ "suite": { "source": "stored" } });
    let run = check(runs, send(runs, &stored), ok, "PolicyTestResults").await;
    assert_eq!(run["status"], json!("passed"));
    for (body, status) in [
        (json!({ "suite": suite, "extra": true }), bad),
        (json!({ "suite": {} }), StatusCode::UNPROCESSABLE_ENTITY),
        (
            json!({ "suite": suite, "policy": { "schema_version": "9.0.0" } }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "suite": { "source": "stored", "etag": "\"other\"" } }),
            StatusCode::PRECONDITION_FAILED,
        ),
    ] {
        check(runs, send(runs, &body), status, "PolicyEvaluationRefused").await;
    }
    for (path, mut body) in [(runs, stored), (analyses, analysis.clone())] {
        body["format"] = json!("sarif");
        let response = router
            .clone()
            .oneshot(send(path, &body))
            .await
            .expect("the request completes");
        let media = "application/sarif+json";
        documented_media_answer(
            response,
            &document,
            path,
            "post",
            media,
            "PolicyResultsSarif",
        )
        .await;
    }

    // Suppress the finding, once, and withdraw it, once.
    let (suppressions, one) = (
        POLICY_ANALYSIS_SUPPRESSIONS_ADMIN_ROUTE,
        POLICY_ANALYSIS_SUPPRESSION_ADMIN_ROUTE,
    );
    let finding = json!({
        "fingerprint": report["findings"][0]["fingerprint"],
        "code": report["findings"][0]["code"],
        "reason": "reviewed",
        "expires_at": days_from_now(7),
        "resource_snapshot_digest": report["resource_snapshot"]["digest"],
    });
    let mut other_resources = finding.clone();
    other_resources["resource_snapshot_digest"] = json!(format!("sha256:{}", "0".repeat(64)));
    let mut unknown_code = finding.clone();
    unknown_code["code"] = json!("unknown");
    let suppress = |body: &Value, if_match: Option<&str>| {
        request(
            Method::POST,
            suppressions,
            ADMIN,
            Some(body.clone()),
            if_match,
        )
    };
    let live = Some(etag.as_str());
    let refused = "PolicySuppressionRefused";
    let created = check(
        suppressions,
        suppress(&finding, live),
        StatusCode::CREATED,
        "PolicySuppression",
    )
    .await;
    for (body, if_match, status, member) in [
        (&finding, live, StatusCode::CONFLICT, refused),
        (
            &other_resources,
            live,
            StatusCode::CONFLICT,
            "PolicyResourceSnapshotStale",
        ),
        (
            &unknown_code,
            live,
            StatusCode::UNPROCESSABLE_ENTITY,
            refused,
        ),
        (&json!({}), live, bad, refused),
        (
            &finding,
            Some("\"other\""),
            StatusCode::PRECONDITION_FAILED,
            refused,
        ),
        (
            &finding,
            None,
            StatusCode::PRECONDITION_REQUIRED,
            "AdminError",
        ),
    ] {
        check(suppressions, suppress(body, if_match), status, member).await;
    }
    let uri = format!(
        "{suppressions}/{}",
        created["suppression_id"].as_str().expect("an id")
    );
    let withdraw = |if_match: Option<&str>| request(Method::DELETE, &uri, ADMIN, None, if_match);
    let current = created["etag"].as_str();
    for (if_match, status, member) in [
        (None, StatusCode::PRECONDITION_REQUIRED, refused),
        (Some("\"other\""), StatusCode::PRECONDITION_FAILED, refused),
        (current, ok, "PolicySuppression"),
        (current, StatusCode::GONE, refused),
    ] {
        check(one, withdraw(if_match), status, member).await;
    }
    let list = check(
        suppressions,
        request(Method::GET, suppressions, ADMIN, None, None),
        ok,
        "PolicySuppressionList",
    )
    .await;
    assert!(list["suppressions"][0]["withdrawn_at"].is_string());
}

#[tokio::test]
async fn admin_openapi_policy_replays_and_evidence_match_the_router() {
    let document = admin_openapi_document();
    let policy = TempPolicyFile::new(&evaluated_policy_document().to_string());
    let audit_db = TempDb::new("openapi-policy-replays");
    create_audit_schema(&audit_db.path);
    let router = evaluating_router(&policy, &audit_db);
    let check = |path: &'static str, request, status, member: &'static str| {
        let (router, document) = (&router, &document);
        async move { documented_answer(router, document, path, request, status, member).await }
    };
    let ok = StatusCode::OK;
    let (etag, live) = current_policy(&router).await;

    // One job, found again by its key, polled to its end and deleted.
    let (replays, one) = (POLICY_REPLAYS_ADMIN_ROUTE, POLICY_REPLAY_ADMIN_ROUTE);
    let mut body = json!({
        "schema_version": "policy-replay.v1", "base_etag": etag,
        "candidate": { "source": "active" }, "window": { "from": days_from_now(-2) },
        "idempotency_key": "openapi-replay"
    });
    let start = |body: &Value| request(Method::POST, replays, ADMIN, Some(body.clone()), None);
    let job = check(
        replays,
        start(&body),
        StatusCode::ACCEPTED,
        "PolicyReplayJob",
    )
    .await;
    let uri = format!("{replays}/{}", job["job_id"].as_str().expect("an id"));
    let read = || request(Method::GET, &uri, ADMIN, None, None);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let job = check(one, read(), ok, "PolicyReplayJob").await;
        if !matches!(job["state"].as_str(), Some("queued" | "running")) {
            assert!(job["result"].is_object(), "{job}");
            break;
        }
        assert!(Instant::now() < deadline, "the replay should finish");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    check(replays, start(&body), ok, "PolicyReplayJob").await;
    body["window"]["from"] = json!(days_from_now(-1));
    let conflict = "PolicyEvaluationRefused";
    check(replays, start(&body), StatusCode::CONFLICT, conflict).await;
    let deleted = router
        .clone()
        .oneshot(request(Method::DELETE, &uri, ADMIN, None, None))
        .await
        .expect("the request completes");
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert!(document["paths"][one]["delete"]["responses"]["204"]["content"].is_null());
    check(
        one,
        read(),
        StatusCode::NOT_FOUND,
        "PolicyEvaluationRefused",
    )
    .await;

    // A package of the one version a write recorded, read back and listed.
    let (evidence, run) = (POLICY_EVIDENCE_ADMIN_ROUTE, POLICY_EVIDENCE_RUN_ADMIN_ROUTE);
    let written = request(
        Method::PUT,
        POLICY_ADMIN_ROUTE,
        ADMIN,
        Some(live),
        Some(&etag),
    );
    check(POLICY_ADMIN_ROUTE, written, ok, "PolicyDocument").await;
    let export = |version: i64| {
        let body = json!({
            "schema_version": "policy-evidence-request.v1",
            "publication": { "version": version }
        });
        request(Method::POST, evidence, ADMIN, Some(body), None)
    };
    let response = router
        .clone()
        .oneshot(export(1))
        .await
        .expect("the request completes");
    let media = "application/vnd.greengateway.policy-evidence+json";
    documented_media_answer(
        response,
        &document,
        evidence,
        "post",
        media,
        "PolicyEvidencePackage",
    )
    .await;
    let list = check(
        evidence,
        request(Method::GET, evidence, ADMIN, None, None),
        ok,
        "PolicyEvidenceRunList",
    )
    .await;
    let run_uri = format!(
        "{evidence}/{}",
        list["runs"][0]["run_id"].as_str().expect("an id")
    );
    let response = router
        .clone()
        .oneshot(request(Method::GET, &run_uri, ADMIN, None, None))
        .await
        .expect("the request completes");
    documented_media_answer(
        response,
        &document,
        run,
        "get",
        media,
        "PolicyEvidencePackage",
    )
    .await;
    let refused = "PolicyEvaluationRefused";
    check(evidence, export(404), StatusCode::NOT_FOUND, refused).await;
    let empty = request(Method::POST, evidence, ADMIN, Some(json!({})), None);
    check(evidence, empty, StatusCode::UNPROCESSABLE_ENTITY, refused).await;
    let missing = format!("{evidence}/missing");
    let missing = request(Method::GET, &missing, ADMIN, None, None);
    check(run, missing, StatusCode::NOT_FOUND, refused).await;

    // A signature needs a configured key, which only this harness has.
    let signer = signing("openapi-policy-attestation").await;
    let (run_id, _) = stored_package(&signer.runs.router).await;
    let signed = sign(&signer.runs.router, exporter(), &run_id).await;
    documented_media_answer(
        signed,
        &document,
        POLICY_EVIDENCE_ATTESTATION_ADMIN_ROUTE,
        "post",
        "application/vnd.dsse.envelope.v1+json",
        "PolicyEvidenceEnvelope",
    )
    .await;
}

/// Every operation of these routes refuses a caller without a principal,
/// one without the permission, and any caller where no policy is configured,
/// as documented; and the audit-backed reads say when there is no store.
#[tokio::test]
async fn admin_openapi_policy_refusals_match_the_router() {
    let document = admin_openapi_document();
    let policy = TempPolicyFile::new(&policy_document_string("live", "test:old"));
    // More writes than the global write lane's default burst admits.
    let refusing = |policy: Option<&TempPolicyFile>| {
        let mut config = policy_admin_config_with_sqlite(policy, None);
        config.rate_limit_write_burst = 1_000;
        config
            .rbac_exempt_paths
            .push(SUGGESTIONS_ADMIN_ROUTE.to_owned());
        app(
            config,
            PrometheusBuilder::new().build_recorder().handle(),
            test_audit_log(),
            test_audit_event_sender(),
        )
        .expect("app should build")
    };
    let router = refusing(Some(&policy));
    let unconfigured = refusing(None);
    let mut operations = 0;
    for (path, item) in document["paths"].as_object().expect("paths") {
        for (method, operation) in item.as_object().expect("a path item") {
            if operation["tags"] != json!(["Policy"]) {
                continue;
            }
            operations += 1;
            let uri = path.replace("{version}", "1").replace("{id}", "example");
            let method =
                Method::from_bytes(method.to_ascii_uppercase().as_bytes()).expect("a method");
            for (router, roles, status) in [
                (&router, None, StatusCode::UNAUTHORIZED),
                (&router, Some(&["reader"][..]), StatusCode::FORBIDDEN),
                (&unconfigured, ADMIN, StatusCode::NOT_FOUND),
            ] {
                documented_answer(
                    router,
                    &document,
                    path,
                    request(method.clone(), &uri, roles, Some(json!({})), None),
                    status,
                    "AdminError",
                )
                .await;
            }
        }
    }
    assert!(operations >= 39, "{operations} policy operations");

    for (method, path) in [
        (Method::GET, POLICY_RULE_HITS_ADMIN_ROUTE),
        (Method::GET, POLICY_RULE_SHADOW_REVIEW_ADMIN_ROUTE),
        (Method::POST, POLICY_RULE_PREVIEW_ADMIN_ROUTE),
    ] {
        documented_answer(
            &router,
            &document,
            path,
            request(method, path, Some(&["policy-audit-reader"]), None, None),
            StatusCode::SERVICE_UNAVAILABLE,
            "AdminReasonedError",
        )
        .await;
    }
}
