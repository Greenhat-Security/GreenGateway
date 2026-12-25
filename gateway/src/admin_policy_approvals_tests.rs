//! `POLICY_APPROVAL_REQUIRED` through the application in standalone mode:
//! every publication path the policy routes serve waits for a second person,
//! and one approval admits one commit of exactly what was approved. The store
//! contract, for both backends, is in `storage::contract_tests`; suggestion
//! acceptance (both modes) is in `admin_observability_app_tests`, the
//! configuration ledger in `admin_config_changes_app_tests`, and the cluster
//! commit in `cluster_policy_tests`. Every answer to an approval route, and
//! every refusal of a publication, is held to the admin OpenAPI document.
use super::admin_openapi_tests::{admin_openapi_document, admin_openapi_validator};
use super::cluster_app_tests::{assert_valid, resolve_local_ref};
use super::*;

const ISSUER: &str = "https://idp.example.test";

/// The roles of the policy under test. `approver` can decide and not write.
fn policy_document(rules: Value) -> Value {
    json!({
        "schema_version": "0.1.0",
        "id": "two-person-policy",
        "default_action": "deny",
        "enforcement_mode": "enforce",
        "roles": {
            "writer": { "permissions": [
                ADMIN_POLICY_READ_PERMISSION, ADMIN_POLICY_WRITE_PERMISSION
            ] },
            "approver": { "permissions": [
                ADMIN_POLICY_READ_PERMISSION, ADMIN_POLICY_APPROVE_PERMISSION
            ] },
            "owner": { "permissions": [
                ADMIN_POLICY_READ_PERMISSION, ADMIN_POLICY_WRITE_PERMISSION,
                ADMIN_POLICY_APPROVE_PERMISSION
            ] },
            "reader": { "permissions": [ADMIN_POLICY_READ_PERMISSION] }
        },
        "rules": rules
    })
}

fn rule(id: &str, action: &str) -> Value {
    json!({ "id": id, "methods": ["GET"], "path": format!("/{id}"), "action": action })
}

fn seed_rules() -> Value {
    json!([rule("health", "allow"), rule("secret", "deny")])
}

fn person(name: &str, role: &str) -> auth::Principal {
    let mut principal = test_principal(&[role]);
    principal.user_id = name.to_owned();
    principal.issuer = Some(ISSUER.to_owned());
    principal
}

/// Asks for every change below; holds every policy permission.
fn alice() -> auth::Principal {
    person("alice", "owner")
}

/// The second person.
fn bob() -> auth::Principal {
    person("bob", "approver")
}

struct Harness {
    router: Router,
    capture: audit::sink::tests::CaptureSink,
    policy: TempPolicyFile,
    history: TempDb,
}

fn harness(required: bool) -> Harness {
    let capture = audit::sink::tests::CaptureSink::new();
    let audit_log = audit::AuditLog::new(Arc::new(capture.clone()) as Arc<dyn audit::AuditSink>);
    let policy = TempPolicyFile::new(&policy_document(seed_rules()).to_string());
    let history = TempDb::new("policy-approvals");
    let mut config = policy_admin_config_with_sqlite(Some(&policy), None);
    config.policy_history_sqlite_path = Some(history.path.to_string_lossy().into_owned());
    config.rate_limit_write_burst = 1_000;
    config.policy_approval_required = required;
    let recorder = PrometheusBuilder::new().build_recorder();
    let router = app(
        config,
        recorder.handle(),
        audit_log,
        test_audit_event_sender(),
    )
    .expect("app should build");
    Harness {
        router,
        capture,
        policy,
        history,
    }
}

struct Change {
    method: Method,
    route: &'static str,
    id: String,
    body: Option<Value>,
    headers: Vec<(&'static str, String)>,
}

impl Harness {
    async fn call(&self, who: auth::Principal, change: &Change) -> (StatusCode, Value) {
        let mut request = policy_admin_request(
            change.method.clone(),
            &change
                .route
                .replace("{id}", &change.id)
                .replace("{version}", &change.id),
            Some(who),
            change.body.as_ref().map(Value::to_string),
            None,
        );
        for (name, value) in &change.headers {
            request.headers_mut().insert(
                HeaderName::from_static(name),
                HeaderValue::from_str(value).expect("header value"),
            );
        }
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("request should complete");
        let status = response.status();
        let body = json_body(response).await;
        if change.route.starts_with(POLICY_APPROVALS_ADMIN_ROUTE)
            || status == StatusCode::CONFLICT
            || status == StatusCode::SERVICE_UNAVAILABLE
        {
            assert_documented(change, status, &body);
        }
        (status, body)
    }

    async fn etag(&self) -> String {
        current_policy_as(&self.router, alice()).await.0
    }

    async fn put(&self, who: auth::Principal, rules: Value) -> (StatusCode, Value) {
        self.call(who, &replace(&self.etag().await, rules)).await
    }

    async fn decide(&self, who: auth::Principal, id: &str, decision: &str) -> (StatusCode, Value) {
        self.call(
            who,
            &approval_call(
                Method::POST,
                POLICY_APPROVAL_DECISION_ADMIN_ROUTE,
                id,
                Some(json!({ "decision": decision })),
            ),
        )
        .await
    }

    async fn publish(&self, who: auth::Principal, id: &str) -> (StatusCode, Value) {
        self.call(
            who,
            &approval_call(Method::POST, POLICY_APPROVAL_PUBLISH_ADMIN_ROUTE, id, None),
        )
        .await
    }

    async fn approval(&self, who: auth::Principal, id: &str) -> (StatusCode, Value) {
        self.call(
            who,
            &approval_call(Method::GET, POLICY_APPROVAL_ADMIN_ROUTE, id, None),
        )
        .await
    }

    async fn list(&self, who: auth::Principal) -> Value {
        let (status, body) = self
            .call(
                who,
                &approval_call(Method::GET, POLICY_APPROVALS_ADMIN_ROUTE, "", None),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    /// Alice asks for `rules`; the request's identifier.
    async fn ask(&self, rules: Value) -> String {
        let (status, body) = self.put(alice(), rules).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        filed(&body)
    }

    /// The payloads of `event_type`, once at least `expected` have arrived.
    fn events(&self, event_type: &str, expected: usize) -> Vec<Value> {
        let found = || -> Vec<Value> {
            self.capture
                .events()
                .into_iter()
                .filter(|event| event.event_type == event_type)
                .map(|event| event.payload)
                .collect()
        };
        assert_eventually(Duration::from_secs(5), || found().len() >= expected);
        found()
    }

    fn history_versions(&self) -> i64 {
        rusqlite::Connection::open(&self.history.path)
            .and_then(|db| {
                db.query_row("SELECT COUNT(*) FROM policy_versions", [], |row| row.get(0))
            })
            .expect("history should count")
    }
}

async fn current_policy_as(router: &Router, who: auth::Principal) -> (String, Value) {
    let response = router
        .clone()
        .oneshot(policy_admin_request(
            Method::GET,
            POLICY_ADMIN_ROUTE,
            Some(who),
            None,
            None,
        ))
        .await
        .expect("policy GET should complete");
    assert_eq!(response.status(), StatusCode::OK);
    let etag = policy_etag_header(&response);
    (etag, json_body(response).await)
}

/// Hold a body to the schema the document names for the route and status.
fn assert_documented(change: &Change, status: StatusCode, body: &Value) {
    let document = admin_openapi_document();
    let method = change.method.as_str().to_ascii_lowercase();
    let operation = &document["paths"][change.route][&method];
    let response = resolve_local_ref(&document, &operation["responses"][status.as_str()]);
    let schema = &response["content"]["application/json"]["schema"];
    assert!(schema.is_object(), "{method} {} {status}", change.route);
    // The schema may name several shapes, so it is held as it stands.
    let mut document = document.clone();
    document["components"]["schemas"]["ThisAnswer"] = schema.clone();
    assert_valid(
        &admin_openapi_validator(&document, "ThisAnswer"),
        body,
        &format!("{method} {} {status}", change.route),
    );
}

fn approval_call(method: Method, route: &'static str, id: &str, body: Option<Value>) -> Change {
    Change {
        method,
        route,
        id: id.to_owned(),
        body,
        headers: Vec::new(),
    }
}

fn change(
    method: Method,
    route: &'static str,
    id: &str,
    body: Option<Value>,
    etag: &str,
) -> Change {
    Change {
        headers: vec![("if-match", etag.to_owned())],
        ..approval_call(method, route, id, body)
    }
}

fn replace(etag: &str, rules: Value) -> Change {
    change(
        Method::PUT,
        POLICY_ADMIN_ROUTE,
        "",
        Some(policy_document(rules)),
        etag,
    )
}

fn filed(body: &Value) -> String {
    assert_eq!(body["reason"], "policy_approval_required", "{body}");
    body["approval"]["approval_id"]
        .as_str()
        .unwrap_or_else(|| panic!("a filed request: {body}"))
        .to_owned()
}

fn is_refused(answer: &(StatusCode, Value), status: StatusCode, reason: &str) {
    assert_eq!(
        (answer.0, answer.1["reason"].as_str()),
        (status, Some(reason)),
        "{}",
        answer.1
    );
}

/// Every way the policy routes publish a change waits for a second person,
/// writes nothing until then, and commits once when the same request is sent
/// again after the approval.
#[tokio::test]
async fn every_publication_path_waits_for_a_second_person() {
    for path in [
        "policy_replaced",
        "rollback",
        "rule_created",
        "rule_updated",
        "rule_deleted",
        "rules_reordered",
        "draft",
    ] {
        let harness = harness(true);
        if path == "rollback" {
            for rules in [
                json!([rule("health", "deny")]),
                json!([rule("health", "allow")]),
            ] {
                let id = harness.ask(rules).await;
                assert_eq!(
                    harness.decide(bob(), &id, "approve").await.0,
                    StatusCode::OK
                );
                assert_eq!(harness.publish(alice(), &id).await.0, StatusCode::OK);
            }
        }
        let etag = harness.etag().await;
        let one_rule = format!("{POLICY_RULES_ADMIN_ROUTE}/{{id}}");
        assert_eq!(one_rule, POLICY_RULE_ADMIN_ROUTE);
        let request = match path {
            "policy_replaced" => replace(&etag, json!([rule("health", "deny")])),
            "rollback" => change(Method::POST, POLICY_ROLLBACK_ADMIN_ROUTE, "1", None, &etag),
            "rule_created" => change(
                Method::POST,
                POLICY_RULES_ADMIN_ROUTE,
                "",
                // Without an ID, which the server makes up.
                Some(json!({ "methods": ["GET"], "path": "/about", "action": "allow" })),
                &etag,
            ),
            "rule_updated" => change(
                Method::PATCH,
                POLICY_RULE_ADMIN_ROUTE,
                "health",
                Some(json!({ "action": "deny" })),
                &etag,
            ),
            "rule_deleted" => change(
                Method::DELETE,
                POLICY_RULE_ADMIN_ROUTE,
                "health",
                None,
                &etag,
            ),
            "rules_reordered" => change(
                Method::PUT,
                POLICY_RULES_ORDER_ADMIN_ROUTE,
                "",
                Some(json!(["secret", "health"])),
                &etag,
            ),
            _ => {
                let created = harness
                    .router
                    .clone()
                    .oneshot(policy_admin_request(
                        Method::POST,
                        POLICY_DRAFTS_ADMIN_ROUTE,
                        Some(alice()),
                        Some(json!({ "policy": policy_document(json!([])) }).to_string()),
                        Some(&etag),
                    ))
                    .await
                    .expect("draft create should complete");
                assert_eq!(created.status(), StatusCode::CREATED);
                let draft_etag = policy_etag_header(&created);
                let draft = json_body(created).await;
                let mut publish = change(
                    Method::POST,
                    POLICY_DRAFT_PUBLISH_ADMIN_ROUTE,
                    draft["draft_id"].as_str().expect("a draft id"),
                    None,
                    &etag,
                );
                publish.headers.push((POLICY_DRAFT_ETAG_HEADER, draft_etag));
                publish
            }
        };
        let disk = fs::read(&harness.policy.path).expect("policy file");
        let versions = harness.history_versions();

        // Asked twice, it is one request.
        let (status, body) = harness.call(alice(), &request).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {body}");
        let id = filed(&body);
        let (status, body) = harness.call(alice(), &request).await;
        assert_eq!(
            (status, filed(&body)),
            (StatusCode::CONFLICT, id.clone()),
            "{path}"
        );
        // Alice holds the approval permission too, and it is no use to her.
        let own = harness.decide(alice(), &id, "approve").await;
        is_refused(&own, StatusCode::FORBIDDEN, "policy_approval_own_request");
        assert_eq!(
            harness.call(alice(), &request).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(harness.etag().await, etag, "{path}");
        assert_eq!(fs::read(&harness.policy.path).expect("policy file"), disk);
        assert_eq!(harness.history_versions(), versions, "{path}");
        let refusal = harness.events(audit::event::POLICY_PUBLICATION_REFUSED, 1);
        assert_eq!(
            refusal.last().expect("a refusal")["codes"],
            json!(["policy_approval_required"]),
            "{path}"
        );

        let (status, approved) = harness.decide(bob(), &id, "approve").await;
        assert_eq!(status, StatusCode::OK, "{approved}");
        assert_eq!(approved["state"], "approved");
        assert_eq!(harness.etag().await, etag, "approving publishes nothing");
        let published = harness.events(audit::event::POLICY_CHANGED, 0).len();
        let (status, body) = harness.call(alice(), &request).await;
        assert!(status.is_success(), "{path}: {status} {body}");
        assert_ne!(harness.etag().await, etag, "{path}");
        assert_eq!(harness.history_versions(), versions + 1, "{path}");
        let changed = harness.events(audit::event::POLICY_CHANGED, published + 1);
        let mut evidence = changed.last().expect("a change")["approval"].clone();
        let approved_at = evidence["approved_at"].take();
        assert_eq!(
            evidence,
            json!({
                "approval_id": id,
                "requested_by": { "issuer": ISSUER, "subject": "alice" },
                "approved_by": { "issuer": ISSUER, "subject": "bob" },
                "approved_at": null
            }),
            "{path}"
        );
        // The approval has its own time, apart from the publication's.
        assert_eq!(
            approved_at, approved["decided_at"],
            "{path}: the change names when it was approved"
        );
        assert!(approved_at.is_string(), "{path}");
        assert_eq!(
            harness.approval(bob(), &id).await.1["state"],
            "published",
            "{path}"
        );

        // It admitted that one commit and no other.
        let again = harness.publish(alice(), &id).await;
        is_refused(&again, StatusCode::CONFLICT, "policy_approval_closed");
    }
}

/// An approved change put back and made again needs a new approval, though
/// both policies are ones an approval has named before.
#[tokio::test]
async fn an_approval_is_used_once() {
    let harness = harness(true);
    let open = json!([rule("health", "allow")]);
    for rules in [open.clone(), seed_rules()] {
        let id = harness.ask(rules).await;
        assert_eq!(
            harness.decide(bob(), &id, "approve").await.0,
            StatusCode::OK
        );
        assert_eq!(harness.publish(alice(), &id).await.0, StatusCode::OK);
    }
    harness.ask(open).await;
    let listed = harness.list(bob()).await;
    assert_eq!(listed["required"], true);
    let mut states: Vec<_> = listed["approvals"]
        .as_array()
        .expect("approvals")
        .iter()
        .map(|approval| approval["state"].as_str().expect("a state"))
        .collect();
    states.sort_unstable();
    assert_eq!(states, ["pending", "published", "published"]);
}

/// When two people asked for the same change, publishing one request uses
/// that one's approval and not the other's.
#[tokio::test]
async fn publishing_a_request_uses_its_own_approval() {
    let harness = harness(true);
    let rules = json!([rule("health", "allow")]);
    let first = harness.ask(rules.clone()).await;
    let (_, body) = harness.put(person("carol", "writer"), rules).await;
    let second = filed(&body);
    assert_ne!(first, second);
    for id in [&first, &second] {
        assert_eq!(harness.decide(bob(), id, "approve").await.0, StatusCode::OK);
    }
    assert_eq!(harness.publish(alice(), &second).await.0, StatusCode::OK);
    for (id, state) in [(&first, "approved"), (&second, "published")] {
        assert_eq!(harness.approval(bob(), id).await.1["state"], state);
    }
}

/// The publish route commits what was approved, for any writer, and nothing
/// that is not approved or no longer applies to the live policy.
#[tokio::test]
async fn only_an_approved_and_current_request_is_published() {
    let harness = harness(true);
    let first = harness.ask(json!([rule("health", "allow")])).await;
    let second = harness.ask(json!([rule("secret", "deny")])).await;
    is_refused(
        &harness.publish(alice(), &first).await,
        StatusCode::CONFLICT,
        "policy_approval_not_approved",
    );
    for id in [&first, &second] {
        assert_eq!(harness.decide(bob(), id, "approve").await.0, StatusCode::OK);
    }
    // An approver without the write permission publishes nothing.
    assert_eq!(
        harness.publish(bob(), &first).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, body) = harness.publish(person("carol", "writer"), &first).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, live) = current_policy_as(&harness.router, alice()).await;
    assert_eq!(live["rules"].as_array().map(Vec::len), Some(1));
    assert_eq!(live["rules"][0]["id"], "health");

    // The second was approved over a policy that is no longer live.
    is_refused(
        &harness.publish(alice(), &second).await,
        StatusCode::CONFLICT,
        "policy_approval_stale",
    );
    assert_eq!(harness.approval(bob(), &second).await.1["stale"], true);
    // Neither does its approval carry over to the same document sent again.
    let third = harness.ask(json!([rule("secret", "deny")])).await;
    assert_ne!(third, second);

    // A pending request the live policy has moved past cannot be approved.
    let fourth = harness.ask(json!([])).await;
    assert_eq!(
        harness.decide(bob(), &third, "approve").await.0,
        StatusCode::OK
    );
    assert_eq!(harness.publish(alice(), &third).await.0, StatusCode::OK);
    is_refused(
        &harness.decide(bob(), &fourth, "approve").await,
        StatusCode::CONFLICT,
        "policy_approval_stale",
    );
}

#[tokio::test]
async fn a_request_is_rejected_by_another_person_and_withdrawn_by_its_own() {
    let harness = harness(true);
    let first = harness.ask(json!([])).await;
    is_refused(
        &harness.decide(alice(), &first, "reject").await,
        StatusCode::FORBIDDEN,
        "policy_approval_own_request",
    );
    is_refused(
        &harness
            .decide(person("carol", "writer"), &first, "withdraw")
            .await,
        StatusCode::FORBIDDEN,
        "policy_approval_not_requester",
    );
    for who in [person("carol", "writer"), person("dave", "reader")] {
        let (status, _) = harness.decide(who, &first, "approve").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    // An approval can be taken back until the change is published.
    assert_eq!(
        harness.decide(bob(), &first, "approve").await.0,
        StatusCode::OK
    );
    let (status, rejected) = harness.decide(bob(), &first, "reject").await;
    assert_eq!(
        (status, &rejected["state"]),
        (StatusCode::OK, &json!("rejected"))
    );
    is_refused(
        &harness.publish(alice(), &first).await,
        StatusCode::CONFLICT,
        "policy_approval_closed",
    );
    is_refused(
        &harness.decide(bob(), &first, "approve").await,
        StatusCode::CONFLICT,
        "policy_approval_closed",
    );

    let second = harness.ask(json!([])).await;
    assert_ne!(first, second);
    let (status, withdrawn) = harness.decide(alice(), &second, "withdraw").await;
    assert_eq!(
        (status, &withdrawn["state"]),
        (StatusCode::OK, &json!("withdrawn"))
    );
    for (event, id) in [
        (audit::event::POLICY_APPROVAL_REQUESTED, &first),
        (audit::event::POLICY_APPROVAL_APPROVED, &first),
        (audit::event::POLICY_APPROVAL_REJECTED, &first),
        (audit::event::POLICY_APPROVAL_WITHDRAWN, &second),
    ] {
        let payloads = harness.events(event, 1);
        assert_eq!(&payloads[0]["approval_id"], id, "{event}");
        assert!(!payloads[0].to_string().contains("roles"), "{event}");
    }

    for id in ["pa_00000000000000000000000000000000", "nothing"] {
        is_refused(
            &harness.decide(bob(), id, "approve").await,
            StatusCode::NOT_FOUND,
            "policy_approval_not_found",
        );
        is_refused(
            &harness.approval(bob(), id).await,
            StatusCode::NOT_FOUND,
            "policy_approval_not_found",
        );
    }
}

/// Whoever may issue a token could hold two, so nothing but a signed-in
/// person asks or approves; and the same subject at another issuer is
/// another person.
#[tokio::test]
async fn only_signed_in_people_ask_and_approve() {
    let harness = harness(true);
    let machine = |method| {
        let mut principal = alice();
        principal.auth_method = method;
        principal
    };
    let mut nameless = alice();
    nameless.issuer = None;
    for who in [
        machine(auth::AuthMethod::ServiceToken),
        machine(auth::AuthMethod::ClientCertificate),
        nameless.clone(),
    ] {
        let (status, body) = harness.put(who, json!([])).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["reason"], "policy_approval_required");
        assert_eq!(body["approval"], Value::Null, "nothing is filed: {body}");
    }
    assert_eq!(harness.list(bob()).await["approvals"], json!([]));

    let id = harness.ask(json!([])).await;
    for who in [
        machine(auth::AuthMethod::ServiceToken),
        machine(auth::AuthMethod::ClientCertificate),
        nameless,
    ] {
        is_refused(
            &harness.decide(who, &id, "approve").await,
            StatusCode::FORBIDDEN,
            "policy_approval_person_required",
        );
    }
    let view = harness.approval(alice(), &id).await.1;
    assert_eq!(
        (&view["requested_by_caller"], &view["caller_may_decide"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(view["policy"]["rules"], json!([]));
    let mut elsewhere = alice();
    elsewhere.issuer = Some("https://other-idp.example.test".to_owned());
    let view = harness.approval(elsewhere.clone(), &id).await.1;
    assert_eq!(view["caller_may_decide"], true);
    let (status, body) = harness.decide(elsewhere, &id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A machine may publish what two people agreed on.
    let (status, body) = harness
        .put(machine(auth::AuthMethod::ServiceToken), json!([]))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A request that cannot be stored or read leaves the policy as it is.
#[tokio::test]
async fn an_approval_store_that_cannot_answer_refuses_the_change() {
    let harness = harness(true);
    let etag = harness.etag().await;
    rusqlite::Connection::open(&harness.history.path)
        .and_then(|db| db.execute_batch("DROP TABLE policy_approvals"))
        .expect("the table should drop");
    is_refused(
        &harness.put(alice(), json!([])).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "policy_approvals_unavailable",
    );
    assert_eq!(harness.etag().await, etag);
    // What changes nothing needs nobody's approval.
    assert_eq!(harness.put(alice(), seed_rules()).await.0, StatusCode::OK);
}

/// A commit that wrote nothing gives its approval back.
#[tokio::test]
async fn a_failed_commit_leaves_its_approval_usable() {
    let harness = harness(true);
    let id = harness.ask(json!([])).await;
    assert_eq!(
        harness.decide(bob(), &id, "approve").await.0,
        StatusCode::OK
    );
    // A directory in the file's place is what a rename cannot replace.
    let kept = harness.policy.path.with_extension("kept");
    fs::rename(&harness.policy.path, &kept).expect("move the policy aside");
    fs::create_dir(&harness.policy.path).expect("a directory in its place");
    let (status, body) = harness.publish(alice(), &id).await;
    assert!(status.is_server_error(), "{status} {body}");
    assert_eq!(harness.approval(alice(), &id).await.1["state"], "approved");
    fs::remove_dir(&harness.policy.path).expect("remove the directory");
    fs::rename(&kept, &harness.policy.path).expect("put the policy back");
    let (status, body) = harness.publish(alice(), &id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Off, the default, nothing waits, nothing is filed, and what an approval
/// admitted earlier is not needed.
#[tokio::test]
async fn without_the_setting_a_change_publishes_as_before() {
    let harness = harness(false);
    let (status, body) = harness.put(alice(), json!([])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        harness.list(bob()).await,
        json!({ "required": false, "approvals": [] })
    );
    let changed = harness.events(audit::event::POLICY_CHANGED, 1);
    assert_eq!(changed[0].get("approval"), None);
}
