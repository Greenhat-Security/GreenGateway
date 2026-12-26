//! The admin OpenAPI document's legacy tool-registration operations (issue
//! #242, PR 12): `POST /v1{ADMIN_PREFIX}/tools/openapi/preview` and
//! `POST /v1{ADMIN_PREFIX}/tools/openapi/register`, the legacy tools-file
//! import, which admin-connections.v1 does not cover. The ledger and the
//! document's own shape are held in `admin_openapi_tests.rs`; the tests below
//! hold what the document claims about these routes.
//!
//! A preview body carries tool definitions, so no assertion here prints a
//! whole body: failures name the status, the member or the schema location.
use super::admin_openapi_tests::{admin_openapi_document, admin_openapi_validator};
use super::admin_tokens_openapi_tests::{assert_token_answer, check_example_string};
use super::admin_tools_app_tests::{
    tools_openapi_preview_request, tools_openapi_preview_request_with_content_type,
};
use super::cluster_app_tests::{numeric, schema_types, NumericType};
use super::*;
use std::collections::BTreeSet;

/// Every component schema this family adds.
pub(super) const TOOLS_IMPORT_FAMILY_SCHEMAS: [&str; 10] = [
    "OpenApiToolsPreview",
    "OpenApiToolNameFallback",
    "OpenApiSkippedOperation",
    "OpenApiUnmappedParameter",
    "OpenApiApiKeyHeaderAuthRequirement",
    "OpenApiToolsRegisterRequest",
    "OpenApiToolsRegistration",
    "ToolsOperationReceipt",
    "ToolNameConflict",
    "UnsupportedToolAuthRequirements",
];

/// The shared components this family adds beside its schemas.
const TOOLS_IMPORT_RESPONSES: [&str; 4] = [
    "ToolsNotFound",
    "ToolsStoreFailed",
    "ToolsUnavailable",
    "ToolsChangeUnavailable",
];
const TOOLS_IMPORT_PARAMETERS: [&str; 2] = ["ToolsIfMatch", "ToolsIdempotencyKey"];
const TOOLS_IMPORT_HEADERS: [&str; 1] = ["ToolsETag"];

const PREVIEW: &str = TOOLS_OPENAPI_PREVIEW_ADMIN_ROUTE;
const REGISTER: &str = TOOLS_OPENAPI_REGISTER_ADMIN_ROUTE;

/// A canonical lowercase UUIDv7 key, distinct per `seed`.
fn caller_key(seed: u8) -> String {
    crate::authority_events::caller_operation::test_caller_key(seed).to_string()
}

/// An ETag no tools document has: the all-zero digest the document shows.
const ZERO_ETAG: &str =
    "\"sha256:0000000000000000000000000000000000000000000000000000000000000000\"";

/// The documented responses of each operation.
const PREVIEW_STATUSES: [&str; 8] = ["200", "400", "401", "403", "404", "413", "500", "503"];
const REGISTER_STATUSES: [&str; 12] = [
    "200", "201", "400", "401", "403", "404", "409", "412", "413", "428", "500", "503",
];

/// A validator for docs/schemas/tools.v0.schema.json, built the way
/// `tools::definitions`' own tests build theirs (that one is private to
/// its module, which stays unchanged).
pub(super) fn tools_v0_validator() -> jsonschema::Validator {
    let path = format!(
        "{}/../docs/schemas/tools.v0.schema.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let schema = fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"));
    let schema: Value =
        serde_json::from_str(&schema).unwrap_or_else(|error| panic!("{path}: {error}"));
    jsonschema::validator_for(&schema).unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// A preview's `tools` array, wrapped as a tools document, is valid against
/// tools.v0. Failures name schema and instance locations only.
pub(super) fn assert_preview_tools_are_tools_v0(
    validator: &jsonschema::Validator,
    preview: &Value,
) {
    let document = json!({"schema_version": "0.1.0", "tools": preview["tools"]});
    let problems: Vec<String> = validator
        .iter_errors(&document)
        .map(|error| format!("{} at {}", error.schema_path(), error.instance_path()))
        .collect();
    assert!(
        problems.is_empty(),
        "the preview's tools are not a tools.v0 document: {problems:?}"
    );
}

/// The standalone tools harness with the tools policy and an empty tools
/// file; `configure` adjusts the rest.
async fn tools_harness(configure: impl FnOnce(&mut config::Config)) -> ToolsAdminTestHarness {
    tools_admin_harness_with_options(
        empty_tools_document(),
        test_audit_log(),
        "http://127.0.0.1:65535".to_owned(),
        tools_policy_document(),
        configure,
        GatewayAppBuildOverrides::default(),
    )
    .await
}

/// One tools import request: a bearer when `token` is given, the
/// `Content-Type`, an `If-Match` sent as raw bytes (so a non-ASCII value
/// can be sent), and each of `keys` as an `Idempotency-Key`.
fn tools_request(
    method: Method,
    uri: &str,
    token: Option<&str>,
    content_type: Option<&str>,
    body: impl Into<Body>,
    if_match: Option<&[u8]>,
    keys: &[&str],
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(content_type) = content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    if let Some(if_match) = if_match {
        builder = builder.header(
            header::IF_MATCH,
            HeaderValue::from_bytes(if_match).expect("an If-Match header value"),
        );
    }
    let mut request = builder.body(body.into()).expect("the request builds");
    for key in keys {
        request.headers_mut().append(
            "idempotency-key",
            HeaderValue::from_str(key).expect("a key is a header value"),
        );
    }
    request
}

/// A register request as an admin client sends it: JSON, a bearer, the
/// `If-Match` and the keys.
fn register_request(
    token: &str,
    body: &str,
    if_match: Option<&str>,
    keys: &[&str],
) -> Request<Body> {
    tools_request(
        Method::POST,
        REGISTER,
        Some(token),
        Some("application/json"),
        body.to_owned(),
        if_match.map(str::as_bytes),
        keys,
    )
}

/// A register body selecting `names` from `widget_openapi_spec`.
fn register_body(names: &[&str]) -> String {
    json!({"spec": widget_openapi_spec(), "selected_tool_names": names}).to_string()
}

/// The status, headers and JSON body (`null` when there is none) of one
/// request. Every answer on these routes carries `Cache-Control: no-store`.
async fn exchange(router: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Value) {
    let what = format!("{} {}", request.method(), request.uri());
    let response = router
        .clone()
        .oneshot(request)
        .await
        .expect("the request completes");
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store")),
        "{what} answered {} without Cache-Control: no-store",
        response.status()
    );
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the body reads");
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, body)
}

/// The `ETag` of an answer.
fn etag_of(headers: &HeaderMap) -> String {
    headers
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .expect("the answer carries an ETag")
        .to_owned()
}

/// The current tools ETag, from a preview of `widget_openapi_spec`.
async fn preview_etag(router: &Router, token: &str) -> String {
    let (status, headers, _) = exchange(
        router,
        tools_openapi_preview_request(token, widget_openapi_spec()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the preview answers 200");
    etag_of(&headers)
}

/// `body` answered `status` on `path`; the error member is shown, never the
/// whole body.
fn assert_answer(
    document: &Value,
    path: &str,
    status: StatusCode,
    expected: StatusCode,
    body: &Value,
    member: Option<&str>,
    what: &str,
) {
    assert_eq!(status, expected, "{what}: error {:?}", body["error"]);
    assert_token_answer(document, path, "post", status, body, member);
}

/// What an operation's response for `status` says: a Reference Object's own
/// description, then the description of what it references.
fn documented_description(document: &Value, path: &str, status: &str) -> String {
    let response = &document["paths"][path]["post"]["responses"][status];
    assert!(response.is_object(), "POST {path} documents no {status}");
    let mut description = response["description"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    if let Some(reference) = response["$ref"].as_str() {
        let name = reference
            .strip_prefix("#/components/responses/")
            .expect("a local response reference");
        description.push(' ');
        description.push_str(
            document["components"]["responses"][name]["description"]
                .as_str()
                .unwrap_or_default(),
        );
    }
    description
}

/// The names of a schema's properties.
fn schema_property_names(document: &Value, schema_name: &str) -> BTreeSet<String> {
    document["components"]["schemas"][schema_name]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{schema_name} has no properties"))
        .keys()
        .cloned()
        .collect()
}

fn names<const N: usize>(names: [&str; N]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// The members a value serializes to.
fn serialized_members(value: impl Serialize) -> BTreeSet<String> {
    serde_json::to_value(value)
        .expect("the value serializes")
        .as_object()
        .expect("the value is an object")
        .keys()
        .cloned()
        .collect()
}

/// Under `ADMIN_PREFIX=/ops` both routes answer at `/v1/ops/...`, their
/// bodies match the document's `/v1/admin` spelling, and the default
/// spellings answer nothing successful.
#[tokio::test]
async fn admin_openapi_tools_import_paths_follow_a_custom_admin_prefix() {
    let document = admin_openapi_document();
    let ops = AdminRoutes::from_prefix("/ops");
    let (preview_route, register_route) = (
        ops.tools_openapi_preview_route.clone(),
        ops.tools_openapi_register_route.clone(),
    );
    assert_eq!(preview_route, PREVIEW.replacen("/v1/admin", "/v1/ops", 1));
    assert_eq!(register_route, REGISTER.replacen("/v1/admin", "/v1/ops", 1));
    // The tools policy's route rules name the `/v1/admin` spellings and
    // deny the rest, so the custom spellings are exempt from the policy
    // stage; the handlers still check the permission themselves.
    let harness = tools_harness(|config| {
        config.admin_prefix = "/ops".to_owned();
        config
            .rbac_exempt_paths
            .push(ops.tools_openapi_preview_route);
        config
            .rbac_exempt_paths
            .push(ops.tools_openapi_register_route);
        config.rate_limit_write_burst = 1000;
        config.rate_limit_write_rps = 1000.0;
    })
    .await;
    let router = &harness.router;

    let (status, headers, preview) = exchange(
        router,
        tools_request(
            Method::POST,
            &preview_route,
            Some(&harness.admin_token),
            Some("text/plain"),
            widget_openapi_spec(),
            None,
            &[],
        ),
    )
    .await;
    assert_answer(
        &document,
        PREVIEW,
        status,
        StatusCode::OK,
        &preview,
        None,
        "POST /v1/ops/tools/openapi/preview",
    );
    let etag = etag_of(&headers);

    // The `/v1/admin` spellings are not mounted: each request here would
    // succeed if they were (the ETag is current, `createWidget` is generated
    // and not yet registered, and `application/json` is admitted on any
    // path, the handler parsing the YAML text whatever the Content-Type).
    // Unmounted, they fall through to the proxy, whose upstream
    // (127.0.0.1:65535) is unreachable, so the only answer that satisfies the
    // check is the proxy's 502.
    for (uri, body) in [
        (PREVIEW, widget_openapi_spec().to_owned()),
        (REGISTER, register_body(&["createWidget"])),
    ] {
        let response = router
            .clone()
            .oneshot(tools_request(
                Method::POST,
                uri,
                Some(&harness.admin_token),
                Some("application/json"),
                body,
                Some(etag.as_bytes()),
                &[],
            ))
            .await
            .expect("the request completes");
        assert_eq!(
            response.status(),
            StatusCode::BAD_GATEWAY,
            "POST {uri} should fall through to the proxy under ADMIN_PREFIX=/ops"
        );
    }

    let (status, _, registered) = exchange(
        router,
        tools_request(
            Method::POST,
            &register_route,
            Some(&harness.admin_token),
            Some("application/json"),
            register_body(&["createWidget"]),
            Some(etag.as_bytes()),
            &[],
        ),
    )
    .await;
    assert_answer(
        &document,
        REGISTER,
        status,
        StatusCode::CREATED,
        &registered,
        None,
        "POST /v1/ops/tools/openapi/register",
    );
}

/// The document lists exactly the routed methods with their permissions,
/// tags, security, parameters, media types and statuses, and every answer
/// the router gives these routes is valid against the response the document
/// gives that status.
#[tokio::test]
async fn the_admin_openapi_tools_import_operations_match_the_router() {
    let document = admin_openapi_document();

    // Shape.
    for (path, permission, statuses, media_types) in [
        (
            PREVIEW,
            ADMIN_TOOLS_READ_PERMISSION,
            &PREVIEW_STATUSES[..],
            &[
                "application/json",
                "text/plain",
                "application/yaml",
                "application/x-yaml",
            ][..],
        ),
        (
            REGISTER,
            ADMIN_TOOLS_WRITE_PERMISSION,
            &REGISTER_STATUSES[..],
            &["application/json"][..],
        ),
    ] {
        let item = document["paths"][path]
            .as_object()
            .unwrap_or_else(|| panic!("the document has no path {path}"));
        assert_eq!(
            item.keys().map(String::as_str).collect::<Vec<_>>(),
            ["post"],
            "{path} routes POST only"
        );
        let operation = &item["post"];
        assert_eq!(
            operation["x-greengateway-permission"],
            json!(permission),
            "POST {path}"
        );
        let description = operation["description"].as_str().unwrap_or_default();
        assert!(
            description.starts_with(&format!("Requires {permission}.")),
            "POST {path}: {description}"
        );
        assert_eq!(operation["tags"], json!(["ToolsImport"]), "POST {path}");
        assert_eq!(
            operation["security"],
            json!([
                {"bearerAuth": []},
                {"cookieAuth": [], "csrfCookie": [], "csrfHeader": []}
            ]),
            "POST {path} needs CSRF with a cookie"
        );
        let documented: BTreeSet<&str> = operation["responses"]
            .as_object()
            .expect("an operation has responses")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            documented,
            statuses.iter().copied().collect::<BTreeSet<_>>(),
            "POST {path}"
        );
        assert_eq!(
            operation["requestBody"]["required"],
            json!(true),
            "POST {path}"
        );
        let content: BTreeSet<&str> = operation["requestBody"]["content"]
            .as_object()
            .expect("a request body has content")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            content,
            media_types.iter().copied().collect::<BTreeSet<_>>(),
            "POST {path}"
        );
    }
    assert!(document["paths"][PREVIEW]["post"]
        .get("parameters")
        .is_none());
    let parameters: Vec<(String, String, bool)> = document["paths"][REGISTER]["post"]["parameters"]
        .as_array()
        .expect("the register route has parameters")
        .iter()
        .map(|parameter| {
            let name = parameter["$ref"]
                .as_str()
                .and_then(|reference| reference.strip_prefix("#/components/parameters/"))
                .expect("a component parameter");
            let parameter = &document["components"]["parameters"][name];
            assert_eq!(parameter["in"], json!("header"), "{name}");
            (
                name.to_owned(),
                parameter["name"].as_str().unwrap_or_default().to_owned(),
                parameter["required"].as_bool().unwrap_or(false),
            )
        })
        .collect();
    assert_eq!(
        parameters,
        [
            ("ToolsIfMatch".to_owned(), "If-Match".to_owned(), true),
            (
                "ToolsIdempotencyKey".to_owned(),
                "Idempotency-Key".to_owned(),
                false
            ),
        ]
    );

    let harness = tools_harness(|config| {
        config.rate_limit_write_burst = 1000;
        config.rate_limit_write_rps = 1000.0;
    })
    .await;
    let router = &harness.router;
    let admin = harness.admin_token.as_str();
    let etag = preview_etag(router, admin).await;
    let valid = register_body(&["createWidget"]);

    // 401: a bearer that names no principal.
    for (path, content_type, body) in [
        (PREVIEW, "text/plain", widget_openapi_spec().to_owned()),
        (REGISTER, "application/json", valid.clone()),
    ] {
        let (status, headers, body) = exchange(
            router,
            tools_request(
                Method::POST,
                path,
                Some("not-a-gateway-token"),
                Some(content_type),
                body,
                Some(etag.as_bytes()),
                &[],
            ),
        )
        .await;
        assert_answer(
            &document,
            path,
            status,
            StatusCode::UNAUTHORIZED,
            &body,
            None,
            "no principal",
        );
        let challenge = headers
            .get(header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        assert!(
            challenge.starts_with("Bearer"),
            "POST {path}: {challenge:?}"
        );
    }

    // 403: the permission, and CSRF for a cookie without its header.
    for (path, token, content_type, body) in [
        (
            PREVIEW,
            harness.blocked_token.as_str(),
            "text/plain",
            widget_openapi_spec().to_owned(),
        ),
        (
            REGISTER,
            harness.reader_token.as_str(),
            "application/json",
            valid.clone(),
        ),
    ] {
        let (status, _, body) = exchange(
            router,
            tools_request(
                Method::POST,
                path,
                Some(token),
                Some(content_type),
                body,
                Some(etag.as_bytes()),
                &[],
            ),
        )
        .await;
        assert_answer(
            &document,
            path,
            status,
            StatusCode::FORBIDDEN,
            &body,
            None,
            "without the permission",
        );
        assert_eq!(body, json!({"error": "forbidden"}), "POST {path}");

        let mut request = tools_request(
            Method::POST,
            path,
            None,
            Some("application/json"),
            valid.clone(),
            Some(etag.as_bytes()),
            &[],
        );
        request.headers_mut().insert(
            header::COOKIE,
            HeaderValue::from_static("csrf_token=tools-openapi-csrf"),
        );
        let (status, _, body) = exchange(router, request).await;
        assert_answer(
            &document,
            path,
            status,
            StatusCode::FORBIDDEN,
            &body,
            None,
            "a cookie without the CSRF header",
        );
        assert_eq!(
            body,
            json!({"error": "csrf token missing or invalid"}),
            "POST {path}"
        );
        assert!(
            documented_description(&document, path, "403")
                .contains("csrf token missing or invalid"),
            "POST {path} 403 should quote the CSRF refusal"
        );
    }

    // 404: no POLICY_FILE; no TOOLS_FILE.
    for (configure, message) in [
        (
            (|config: &mut config::Config| config.policy_file = None) as fn(&mut config::Config),
            "tools API requires POLICY_FILE to be configured",
        ),
        (
            (|config: &mut config::Config| config.tools_file = None) as fn(&mut config::Config),
            "tools API requires TOOLS_FILE to be configured",
        ),
    ] {
        let unconfigured = tools_harness(configure).await;
        for (path, content_type, body) in [
            (PREVIEW, "text/plain", widget_openapi_spec().to_owned()),
            (REGISTER, "application/json", valid.clone()),
        ] {
            let (status, _, body) = exchange(
                &unconfigured.router,
                tools_request(
                    Method::POST,
                    path,
                    Some(&unconfigured.admin_token),
                    Some(content_type),
                    body,
                    Some(etag.as_bytes()),
                    &[],
                ),
            )
            .await;
            assert_answer(
                &document,
                path,
                status,
                StatusCode::NOT_FOUND,
                &body,
                None,
                message,
            );
            assert_eq!(body, json!({"error": message}), "POST {path}");
            assert!(
                documented_description(&document, path, "404").contains(message),
                "POST {path} 404 should quote {message}"
            );
        }
    }

    // 400 on the preview.
    let (status, _, body) = exchange(
        router,
        tools_request(
            Method::POST,
            PREVIEW,
            Some(admin),
            Some("text/plain"),
            vec![0xff_u8, 0xfe, 0x00],
            None,
            &[],
        ),
    )
    .await;
    assert_answer(
        &document,
        PREVIEW,
        status,
        StatusCode::BAD_REQUEST,
        &body,
        Some("AdminError"),
        "a body that is not UTF-8",
    );
    assert!(body["error"]
        .as_str()
        .is_some_and(|error| error.starts_with("invalid OpenAPI spec UTF-8: ")));
    for spec in ["openapi: [", "{\"swagger\": \"2.0\", \"paths\": {}}"] {
        let (status, _, body) = exchange(router, tools_openapi_preview_request(admin, spec)).await;
        assert_answer(
            &document,
            PREVIEW,
            status,
            StatusCode::BAD_REQUEST,
            &body,
            Some("AdminError"),
            "an invalid specification",
        );
        assert!(body["error"]
            .as_str()
            .is_some_and(|error| error.starts_with("invalid OpenAPI spec: ")));
    }
    let (status, _, body) = exchange(
        router,
        tools_request(
            Method::POST,
            PREVIEW,
            Some(admin),
            Some("text/plain"),
            widget_openapi_spec(),
            None,
            &[&caller_key(1)],
        ),
    )
    .await;
    assert_answer(
        &document,
        PREVIEW,
        status,
        StatusCode::BAD_REQUEST,
        &body,
        Some("AdminReasonedError"),
        "a preview with a key",
    );
    assert_eq!(body["reason"], json!("idempotency_key_unsupported"));

    // 400 on the register route, standalone.
    let refused_bodies: [(&str, String, &[&str], &str, &str); 9] = [
        (
            "an empty object",
            "{}".to_owned(),
            &[],
            "AdminError",
            "invalid OpenAPI tools register JSON: ",
        ),
        (
            "an extra member",
            json!({"spec": widget_openapi_spec(), "selected_tool_names": ["createWidget"], "extra": 1})
                .to_string(),
            &[],
            "AdminError",
            "invalid OpenAPI tools register JSON: ",
        ),
        (
            "an empty selection",
            register_body(&[]),
            &[],
            "AdminError",
            "selected_tool_names must include at least one tool name",
        ),
        (
            "a duplicate name",
            register_body(&["createWidget", "createWidget"]),
            &[],
            "AdminError",
            "selected_tool_names contains duplicate names: ",
        ),
        (
            "an unknown name",
            register_body(&["noSuchTool"]),
            &[],
            "AdminError",
            "selected tool names were not generated: ",
        ),
        (
            "an API-key-header tool",
            register_body(&["createWidget", "getWidget"]),
            &[],
            "UnsupportedToolAuthRequirements",
            "cannot register selected OpenAPI tools: ",
        ),
        (
            "a key in standalone mode",
            valid.clone(),
            &["00000000-0000-7000-8000-000000000001"],
            "AdminReasonedError",
            "standalone mode records no Idempotency-Key for this change; nothing was changed",
        ),
        (
            "a malformed key in standalone mode",
            valid.clone(),
            &["not-a-uuid"],
            "AdminReasonedError",
            "standalone mode records no Idempotency-Key for this change; nothing was changed",
        ),
        (
            "a keyed body that is not a register request",
            "{}".to_owned(),
            &["00000000-0000-7000-8000-000000000001"],
            "AdminError",
            "invalid OpenAPI tools register JSON: ",
        ),
    ];
    for (what, body, keys, member, message) in refused_bodies {
        let (status, _, body) =
            exchange(router, register_request(admin, &body, Some(&etag), keys)).await;
        assert_answer(
            &document,
            REGISTER,
            status,
            StatusCode::BAD_REQUEST,
            &body,
            Some(member),
            what,
        );
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|error| error.starts_with(message)),
            "{what}: error {:?}",
            body["error"]
        );
        if member == "AdminReasonedError" {
            assert_eq!(
                body["reason"],
                json!("standalone_caller_key_unsupported"),
                "{what}"
            );
        }
        if member == "UnsupportedToolAuthRequirements" {
            assert_eq!(body["unsupported_tool_names"], json!(["getWidget"]));
        }
    }
    let (status, _, body) = exchange(
        router,
        tools_request(
            Method::POST,
            REGISTER,
            Some(admin),
            Some("application/json"),
            valid.clone(),
            Some("\"\u{e9}\"".as_bytes()),
            &[],
        ),
    )
    .await;
    assert_answer(
        &document,
        REGISTER,
        status,
        StatusCode::BAD_REQUEST,
        &body,
        Some("AdminError"),
        "a non-ASCII If-Match",
    );
    assert_eq!(
        body,
        json!({"error": "If-Match header must be valid ASCII"})
    );

    // 413: a body over MAX_BODY_SIZE with no declared length, which only
    // the handler's own read can refuse.
    let max_body_size = test_config(Vec::new()).max_body_size;
    for (path, content_type, body) in [
        (
            PREVIEW,
            "text/plain",
            format!("{}{}", widget_openapi_spec(), " ".repeat(max_body_size)),
        ),
        (
            REGISTER,
            "application/json",
            format!("{valid}{}", " ".repeat(max_body_size)),
        ),
    ] {
        let (status, _, body) = exchange(
            router,
            tools_request(
                Method::POST,
                path,
                Some(admin),
                Some(content_type),
                body,
                Some(etag.as_bytes()),
                &[],
            ),
        )
        .await;
        assert_answer(
            &document,
            path,
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            &body,
            None,
            "an oversized body",
        );
        assert_eq!(body["max_body_size"], json!(max_body_size));
    }

    // 415: the pipeline's refusal, which no operation documents; the
    // refused media type is not one the document lists.
    for (path, content_type, body) in [
        (PREVIEW, "application/xml", widget_openapi_spec().to_owned()),
        (REGISTER, "text/plain", valid.clone()),
    ] {
        let (status, _, body) = exchange(
            router,
            tools_request(
                Method::POST,
                path,
                Some(admin),
                Some(content_type),
                body,
                Some(etag.as_bytes()),
                &[],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "POST {path}");
        assert_eq!(
            body.as_object()
                .map(|object| object.keys().cloned().collect::<BTreeSet<_>>()),
            Some(names(["error", "allowed_content_types"])),
            "POST {path}"
        );
        assert_eq!(body["error"], json!("unsupported media type"));
        assert!(body["allowed_content_types"].is_array(), "POST {path}");
        assert!(
            document["paths"][path]["post"]["requestBody"]["content"]
                .get(content_type)
                .is_none(),
            "POST {path} should not document {content_type}"
        );
    }

    // 428 and 412.
    let (status, _, body) = exchange(router, register_request(admin, &valid, None, &[])).await;
    assert_answer(
        &document,
        REGISTER,
        status,
        StatusCode::PRECONDITION_REQUIRED,
        &body,
        None,
        "no If-Match",
    );
    assert_eq!(body, json!({"error": "If-Match header is required"}));
    let (status, _, body) = exchange(
        router,
        register_request(admin, &valid, Some(ZERO_ETAG), &[]),
    )
    .await;
    assert_answer(
        &document,
        REGISTER,
        status,
        StatusCode::PRECONDITION_FAILED,
        &body,
        None,
        "a stale If-Match",
    );
    assert_eq!(
        body,
        json!({"error": "If-Match does not match the current tools ETag"})
    );

    // 201, then 409 for the same name under the new ETag.
    let (status, headers, body) = exchange(
        router,
        register_request(admin, &valid, Some(&format!("{ZERO_ETAG}, {etag}")), &[]),
    )
    .await;
    assert_answer(
        &document,
        REGISTER,
        status,
        StatusCode::CREATED,
        &body,
        None,
        "a registration",
    );
    let registered_etag = etag_of(&headers);
    assert_ne!(registered_etag, etag);
    let (status, _, body) = exchange(
        router,
        register_request(admin, &valid, Some(&registered_etag), &[]),
    )
    .await;
    assert_answer(
        &document,
        REGISTER,
        status,
        StatusCode::CONFLICT,
        &body,
        Some("ToolNameConflict"),
        "a colliding name",
    );
    assert_eq!(
        body,
        json!({"error": "tool name collision", "conflicts": ["createWidget"]})
    );

    // 405 on every other method: status and no-store only. The tools
    // policy denies every method its route rules do not name, so the paths
    // are exempt from the policy stage here and the router answers.
    let exempt = tools_harness(|config| {
        config.rbac_exempt_paths.push(PREVIEW.to_owned());
        config.rbac_exempt_paths.push(REGISTER.to_owned());
    })
    .await;
    for path in [PREVIEW, REGISTER] {
        for method in [Method::GET, Method::PUT, Method::PATCH, Method::DELETE] {
            let (status, _, _) = exchange(
                &exempt.router,
                tools_request(
                    method.clone(),
                    path,
                    Some(&exempt.admin_token),
                    Some("application/json"),
                    Body::empty(),
                    None,
                    &[],
                ),
            )
            .await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
        }
    }

    // Standalone with required evidence: the route registers nothing.
    let required = tools_harness(|config| {
        config.authority_events.durability = config::AuthorityEvidenceDurability::Required;
    })
    .await;
    let required_etag = preview_etag(&required.router, &required.admin_token).await;
    let (status, _, body) = exchange(
        &required.router,
        register_request(&required.admin_token, &valid, Some(&required_etag), &[]),
    )
    .await;
    assert_answer(
        &document,
        REGISTER,
        status,
        StatusCode::CONFLICT,
        &body,
        Some("AuthorityEvidenceUnsupported"),
        "unkeyed, required evidence",
    );
    assert_eq!(body["reason"], json!("authority_evidence_unsupported"));
    let (status, _, body) = exchange(
        &required.router,
        register_request(
            &required.admin_token,
            &valid,
            Some(&required_etag),
            &[&caller_key(2)],
        ),
    )
    .await;
    assert_answer(
        &document,
        REGISTER,
        status,
        StatusCode::BAD_REQUEST,
        &body,
        Some("AdminReasonedError"),
        "keyed, required evidence",
    );
    assert_eq!(body["reason"], json!("standalone_caller_key_unsupported"));
    let register_description = document["paths"][REGISTER]["post"]["description"]
        .as_str()
        .unwrap_or_default();
    assert!(
        register_description.contains("AUTHORITY_EVIDENCE_DURABILITY=required")
            && register_description.contains("registers nothing in that configuration"),
        "the register description should state finding (e)"
    );

    // The faults this test cannot drive.
    for (paths, message) in [
        (&[PREVIEW, REGISTER][..], "tools file read failed"),
        (
            &[PREVIEW, REGISTER][..],
            "tools file ETag computation failed",
        ),
        (&[REGISTER][..], "tools file merge failed"),
        (&[REGISTER][..], "tools file persist failed"),
        (&[REGISTER][..], "the caller operation could not be bound"),
        (&[REGISTER][..], "the keyed change could not be admitted"),
    ] {
        let failed = json_body(internal_server_error(message)).await;
        for path in paths {
            assert_token_answer(
                &document,
                path,
                "post",
                StatusCode::INTERNAL_SERVER_ERROR,
                &failed,
                None,
            );
            assert!(
                documented_description(&document, path, "500").contains(message),
                "POST {path} 500 should quote {message}"
            );
        }
    }
    // The preview's 500 comes only from reading the standalone tools file
    // (`current_tools_document`); it never merges or writes, and cluster mode
    // answers 503 instead.
    let preview_failed = documented_description(&document, PREVIEW, "500");
    assert!(
        preview_failed.contains(
            "Standalone only: `tools file read failed` or `tools file ETag computation failed`"
        ) && preview_failed.contains("Cluster mode never answers 500 here"),
        "the preview 500 should label both of its messages standalone only"
    );
    for absent in ["merge failed", "persist failed", "Both modes"] {
        assert!(
            !preview_failed.contains(absent),
            "the preview 500 should not mention {absent}"
        );
    }
    // Register's new-ETag computation runs after the commit, so its 500 must
    // not claim that nothing was changed.
    let register_failed = documented_description(&document, REGISTER, "500");
    assert!(
        register_failed.contains("after the registration is committed")
            && !register_failed.contains("The tools store failed; nothing was changed"),
        "the register 500 should say the ETag failure can follow a commit"
    );
    for (paths, message) in [
        (&[PREVIEW, REGISTER][..], "tools control plane unavailable"),
        (&[REGISTER][..], "tools mutation could not be committed"),
        (
            &[REGISTER][..],
            "tools document committed but not activated locally",
        ),
        (&[REGISTER][..], "the change could not be completed"),
        (&[REGISTER][..], "the caller operation could not be read"),
    ] {
        let unavailable = json_body(service_unavailable(message)).await;
        for path in paths {
            assert_token_answer(
                &document,
                path,
                "post",
                StatusCode::SERVICE_UNAVAILABLE,
                &unavailable,
                (*path == REGISTER).then_some("AdminError"),
            );
            assert!(
                documented_description(&document, path, "503").contains(message),
                "POST {path} 503 should quote {message}"
            );
        }
    }
    for message in [
        "OpenAPI tools conflict with the active tool registry",
        "tool name 'createWidget' is already published by the connection lane (owner)",
    ] {
        let conflict = json_body(conflict(message)).await;
        assert_token_answer(
            &document,
            REGISTER,
            "post",
            StatusCode::CONFLICT,
            &conflict,
            Some("AdminError"),
        );
    }
    let register_conflicts = documented_description(&document, REGISTER, "409");
    for quoted in [
        "OpenAPI tools conflict with the active tool registry",
        "is already published by the",
        "caller_operation_conflict",
    ] {
        assert!(
            register_conflicts.contains(quoted),
            "POST {REGISTER} 409 should quote {quoted}"
        );
    }
    #[cfg(feature = "postgres")]
    {
        let lacking = operation_refused(
            &storage::compatibility::OperationRefusal::MembersLackRequirement {
                lacking: vec![uuid::Uuid::nil()],
                live: 2,
            },
        );
        assert_eq!(lacking.status(), StatusCode::CONFLICT);
        let lacking = json_body(lacking).await;
        assert_token_answer(
            &document,
            REGISTER,
            "post",
            StatusCode::CONFLICT,
            &lacking,
            Some("AdminReasonedError"),
        );
        let roster =
            operation_refused(&storage::compatibility::OperationRefusal::RosterUnavailable);
        assert_eq!(roster.status(), StatusCode::SERVICE_UNAVAILABLE);
        let roster = json_body(roster).await;
        assert_token_answer(
            &document,
            REGISTER,
            "post",
            StatusCode::SERVICE_UNAVAILABLE,
            &roster,
            Some("AdminReasonedError"),
        );
    }
}

/// The register body schema refuses every body the handler refuses for its
/// JSON shape, accepts the bodies the handler refuses only for what the
/// document states in prose, and names exactly the request DTO's members;
/// the key pattern accepts the keys the cluster honours and refuses the
/// malformed ones.
#[tokio::test]
async fn the_admin_openapi_tools_import_request_schemas_match_what_the_handler_accepts() {
    let document = admin_openapi_document();
    let request_schema = admin_openapi_validator(&document, "OpenApiToolsRegisterRequest");
    let harness = tools_harness(|config| {
        config.rate_limit_write_burst = 1000;
        config.rate_limit_write_rps = 1000.0;
    })
    .await;
    let router = &harness.router;
    let admin = harness.admin_token.as_str();
    let etag = preview_etag(router, admin).await;

    // Refused for their shape, by both.
    let spec = widget_openapi_spec();
    for (what, body) in [
        ("an empty object", json!({})),
        ("an array", json!([])),
        ("no selection", json!({"spec": spec})),
        ("no spec", json!({"selected_tool_names": ["createWidget"]})),
        (
            "a numeric spec",
            json!({"spec": 1, "selected_tool_names": ["createWidget"]}),
        ),
        (
            "a string selection",
            json!({"spec": spec, "selected_tool_names": "createWidget"}),
        ),
        (
            "a numeric name",
            json!({"spec": spec, "selected_tool_names": [1]}),
        ),
        (
            "an extra member",
            json!({"spec": spec, "selected_tool_names": ["createWidget"], "unexpected": 1}),
        ),
        (
            "an empty selection",
            json!({"spec": spec, "selected_tool_names": []}),
        ),
        (
            "a duplicate name",
            json!({"spec": spec, "selected_tool_names": ["createWidget", "createWidget"]}),
        ),
    ] {
        assert!(!request_schema.is_valid(&body), "the schema accepts {what}");
        let (status, _, refused) = exchange(
            router,
            register_request(admin, &body.to_string(), Some(&etag), &[]),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{what}: error {:?}",
            refused["error"]
        );
    }

    // Accepted by the schema, refused by the handler for what the document
    // states in prose. The Swagger 2.0 document is one the managed
    // Connections routes would accept; the legacy routes take OpenAPI 3.x
    // only.
    let swagger_2_spec = json!({
        "swagger": "2.0",
        "info": {"title": "Widgets", "version": "1.0.0"},
        "paths": {
            "/widgets": {
                "post": {
                    "operationId": "createWidget",
                    "responses": {"201": {"description": "created"}}
                }
            }
        }
    })
    .to_string();
    let request_description =
        document["components"]["schemas"]["OpenApiToolsRegisterRequest"].to_string();
    let register_400 = documented_description(&document, REGISTER, "400");
    for (what, body, prose) in [
        (
            "an unknown name",
            json!({"spec": spec, "selected_tool_names": ["noSuchTool"]}),
            "selected tool names were not generated",
        ),
        (
            "an API-key-header tool",
            json!({"spec": spec, "selected_tool_names": ["getWidget"]}),
            OPENAPI_TOOLS_UNSUPPORTED_AUTH_REQUIREMENTS_ERROR,
        ),
        (
            "a specification that does not parse",
            json!({"spec": "openapi: [", "selected_tool_names": ["createWidget"]}),
            "invalid OpenAPI spec",
        ),
        (
            "a well-formed Swagger 2.0 specification",
            json!({"spec": swagger_2_spec, "selected_tool_names": ["createWidget"]}),
            "Only OpenAPI 3.x is accepted",
        ),
    ] {
        assert!(request_schema.is_valid(&body), "the schema refuses {what}");
        let (status, _, refused) = exchange(
            router,
            register_request(admin, &body.to_string(), Some(&etag), &[]),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{what}: error {:?}",
            refused["error"]
        );
        assert!(
            register_400.contains(prose) || request_description.contains(prose),
            "the document should state {prose:?}"
        );
        if what.contains("specification") {
            assert!(
                refused["error"]
                    .as_str()
                    .is_some_and(|error| error.starts_with("invalid OpenAPI spec: ")),
                "{what}: error {:?}",
                refused["error"]
            );
        }
    }
    assert!(
        request_schema.is_valid(&json!({"spec": spec, "selected_tool_names": ["createWidget"]}))
    );

    // The key pattern.
    let key_schema = &document["components"]["parameters"]["ToolsIdempotencyKey"]["schema"];
    let key_validator = jsonschema::validator_for(&json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": key_schema["type"],
        "pattern": key_schema["pattern"],
    }))
    .expect("the key schema compiles");
    for seed in [1, 2, 50, 255] {
        assert!(
            key_validator.is_valid(&json!(caller_key(seed))),
            "seed {seed}"
        );
    }
    let uppercase = caller_key(3).to_uppercase();
    for malformed in [
        "not-a-uuid",
        uppercase.as_str(),
        "00000000-0000-4000-8000-000000000001",
        "",
    ] {
        assert!(!key_validator.is_valid(&json!(malformed)), "{malformed:?}");
    }

    // The request members, by an exhaustive destructuring.
    let request: OpenApiToolsRegisterRequest =
        serde_json::from_value(json!({"spec": "", "selected_tool_names": []}))
            .expect("a register request parses");
    let OpenApiToolsRegisterRequest {
        spec: _,
        selected_tool_names: _,
    } = request;
    assert_eq!(
        schema_property_names(&document, "OpenApiToolsRegisterRequest"),
        names(["spec", "selected_tool_names"])
    );
}

/// A specification whose preview has a fallback of both kinds, a skip of
/// each reason (with and without an operationId) and an API-key
/// requirement. It names no host.
const SHAPES_SPEC: &str = r#"
openapi: 3.0.3
info:
  title: Shapes
  version: 1.0.0
components:
  securitySchemes:
    ApiKeyAuth:
      type: apiKey
      in: header
      name: X-API-Key
paths:
  /widgets:
    get:
      summary: List widgets
    trace:
      operationId: traceWidgets
  /widgets/{widgetId}:
    parameters:
      - in: path
        name: widgetId
        required: true
        schema:
          type: string
    get:
      operationId: getWidget
      security:
        - ApiKeyAuth: []
    put:
      operationId: "replace widget!"
    post:
      operationId: renameWidget
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                widgetId:
                  type: string
    trace:
      summary: Trace a widget
"#;

/// Every body the routes send validates against the schema the document
/// names for it; the closed schemas name exactly what the DTOs serialize,
/// optional members are shown absent and present, and the preview's tools
/// are tools.v0 tool definitions.
#[tokio::test]
async fn the_admin_openapi_tools_import_schemas_accept_every_body_the_routes_send() {
    let document = admin_openapi_document();
    let schemas = &document["components"]["schemas"];
    for name in TOOLS_IMPORT_FAMILY_SCHEMAS {
        assert!(
            schemas[name].is_object(),
            "the document has no schema {name}"
        );
    }
    let tools_v0 = tools_v0_validator();
    let harness = tools_harness(|config| {
        config.rate_limit_write_burst = 1000;
        config.rate_limit_write_rps = 1000.0;
    })
    .await;
    let router = &harness.router;
    let admin = harness.admin_token.as_str();

    // Preview bodies from the router.
    let mut previews = Vec::new();
    for (spec, content_type) in [
        (widget_openapi_spec(), "text/plain"),
        (SHAPES_SPEC, "application/yaml"),
        (SHAPES_SPEC, "application/x-yaml"),
        (SHAPES_SPEC, "application/json"),
    ] {
        let (status, _, preview) = exchange(
            router,
            tools_openapi_preview_request_with_content_type(admin, spec, content_type),
        )
        .await;
        assert_answer(
            &document,
            PREVIEW,
            status,
            StatusCode::OK,
            &preview,
            None,
            content_type,
        );
        assert_preview_tools_are_tools_v0(&tools_v0, &preview);
        previews.push(preview);
    }
    let shapes = &previews[1];
    let reasons = |list: &str| -> BTreeSet<String> {
        shapes[list]
            .as_array()
            .expect("a list")
            .iter()
            .map(|item| item["reason"].as_str().expect("a reason").to_owned())
            .collect()
    };
    assert_eq!(
        reasons("operation_id_fallbacks"),
        names(["missing_operation_id", "invalid_operation_id"])
    );
    assert_eq!(
        reasons("skipped_operations"),
        names([
            "unsafe_trace_method",
            "body_property_parameter_name_collision"
        ])
    );
    assert_eq!(
        shapes["api_key_header_auth_requirements"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    // Each optional member, absent and present, in what the router sent.
    for (list, member) in [
        ("operation_id_fallbacks", "original_operation_id"),
        ("skipped_operations", "original_operation_id"),
        ("skipped_operations", "property_name"),
    ] {
        let items = shapes[list].as_array().expect("a list");
        assert!(
            items.iter().any(|item| item.get(member).is_some()),
            "{list}: no item has {member}"
        );
        assert!(
            items.iter().any(|item| item.get(member).is_none()),
            "{list}: every item has {member}"
        );
    }

    // The register 201.
    let etag = preview_etag(router, admin).await;
    let (status, _, registered) = exchange(
        router,
        register_request(admin, &register_body(&["createWidget"]), Some(&etag), &[]),
    )
    .await;
    assert_answer(
        &document,
        REGISTER,
        status,
        StatusCode::CREATED,
        &registered,
        None,
        "a registration",
    );

    // The DTOs, built for every reason.
    let fallback_codes: Vec<&str> = [
        tools::openapi::OpenApiToolNameFallbackReason::MissingOperationId,
        tools::openapi::OpenApiToolNameFallbackReason::InvalidOperationId,
        tools::openapi::OpenApiToolNameFallbackReason::DuplicateToolName,
    ]
    .into_iter()
    .map(|reason| {
        // An exhaustive match: a fourth reason stops this from compiling
        // until it is built above.
        match reason {
            tools::openapi::OpenApiToolNameFallbackReason::MissingOperationId
            | tools::openapi::OpenApiToolNameFallbackReason::InvalidOperationId
            | tools::openapi::OpenApiToolNameFallbackReason::DuplicateToolName => {}
        }
        openapi_tool_name_fallback_response(tools::openapi::OpenApiToolNameFallback {
            method: "GET".to_owned(),
            path_template: "/widgets".to_owned(),
            original_operation_id: None,
            generated_name: "get_widgets".to_owned(),
            reason,
        })
        .reason
    })
    .collect();
    assert_eq!(
        schemas["OpenApiToolNameFallback"]["properties"]["reason"]["enum"],
        json!(fallback_codes)
    );
    let skip_reasons = [
        tools::openapi::OpenApiSkippedOperationReason::BodyPropertyParameterNameCollision {
            property_name: "widgetId".to_owned(),
        },
        tools::openapi::OpenApiSkippedOperationReason::UnsafeTraceMethod,
    ];
    let skip_codes: Vec<&str> = skip_reasons
        .iter()
        .map(|reason| {
            match reason {
                tools::openapi::OpenApiSkippedOperationReason::BodyPropertyParameterNameCollision {
                    ..
                }
                | tools::openapi::OpenApiSkippedOperationReason::UnsafeTraceMethod => {}
            }
            openapi_skipped_operation_response(tools::openapi::OpenApiSkippedOperation {
                method: "TRACE".to_owned(),
                path_template: "/widgets".to_owned(),
                original_operation_id: None,
                reason: reason.clone(),
            })
            .reason
        })
        .collect();
    assert_eq!(
        schemas["OpenApiSkippedOperation"]["properties"]["reason"]["enum"],
        json!(skip_codes)
    );

    let fallback_validator = admin_openapi_validator(&document, "OpenApiToolNameFallback");
    let skip_validator = admin_openapi_validator(&document, "OpenApiSkippedOperation");
    for original in [None, Some("replace widget!".to_owned())] {
        let fallback = serde_json::to_value(openapi_tool_name_fallback_response(
            tools::openapi::OpenApiToolNameFallback {
                method: "PUT".to_owned(),
                path_template: "/widgets/{widgetId}".to_owned(),
                original_operation_id: original.clone(),
                generated_name: "put_widgets_widget_id".to_owned(),
                reason: tools::openapi::OpenApiToolNameFallbackReason::DuplicateToolName,
            },
        ))
        .expect("a fallback serializes");
        assert_eq!(
            fallback.get("original_operation_id").is_some(),
            original.is_some()
        );
        assert!(fallback_validator.is_valid(&fallback), "a fallback");
        for reason in &skip_reasons {
            let skipped = serde_json::to_value(openapi_skipped_operation_response(
                tools::openapi::OpenApiSkippedOperation {
                    method: "POST".to_owned(),
                    path_template: "/widgets/{widgetId}".to_owned(),
                    original_operation_id: original.clone(),
                    reason: reason.clone(),
                },
            ))
            .expect("a skip serializes");
            assert_eq!(
                skipped.get("original_operation_id").is_some(),
                original.is_some()
            );
            assert!(skip_validator.is_valid(&skipped), "a skip");
        }
    }

    // `"unexpected": 1` at the top and inside each item type.
    let preview_validator = admin_openapi_validator(&document, "OpenApiToolsPreview");
    let mut extra = shapes.clone();
    extra["unexpected"] = json!(1);
    assert!(!preview_validator.is_valid(&extra), "a top-level member");
    for list in [
        "operation_id_fallbacks",
        "skipped_operations",
        "api_key_header_auth_requirements",
    ] {
        let mut extra = shapes.clone();
        extra[list][0]["unexpected"] = json!(1);
        assert!(
            !preview_validator.is_valid(&extra),
            "a member inside {list}/0"
        );
    }
    for (schema_name, body) in [
        ("OpenApiToolsRegistration", registered.clone()),
        (
            "ToolsOperationReceipt",
            json!({
                "operation_id": "00000000-0000-7000-8000-000000000001",
                "operation": "tools.publish",
                "resource_id": "tools",
                "revision": 1,
                "committed_at": "2026-01-01T00:00:00Z"
            }),
        ),
        (
            "ToolNameConflict",
            json!({"error": "tool name collision", "conflicts": ["createWidget"]}),
        ),
        (
            "UnsupportedToolAuthRequirements",
            json!({"error": "x", "unsupported_tool_names": ["getWidget"]}),
        ),
    ] {
        let validator = admin_openapi_validator(&document, schema_name);
        assert!(validator.is_valid(&body), "{schema_name}");
        let mut extra = body;
        extra["unexpected"] = json!(1);
        assert!(!validator.is_valid(&extra), "{schema_name} with a member");
    }
    let receipt_validator = admin_openapi_validator(&document, "ToolsOperationReceipt");
    for (member, value) in [
        ("revision", json!(null)),
        ("operation", json!("token.issue")),
        ("resource_id", json!("policy")),
        ("operation_id", json!("not-a-uuid")),
    ] {
        let mut receipt = json!({
            "operation_id": "00000000-0000-7000-8000-000000000001",
            "operation": "tools.publish",
            "resource_id": "tools",
            "revision": 1,
            "committed_at": "2026-01-01T00:00:00Z"
        });
        receipt[member] = value;
        assert_eq!(
            receipt_validator.is_valid(&receipt),
            member == "revision",
            "a receipt with that {member}"
        );
    }

    // The closed schemas name exactly what the DTOs serialize.
    let preview = OpenApiToolsPreviewResponse {
        tools: Vec::new(),
        operation_id_fallbacks: Vec::new(),
        skipped_operations: Vec::new(),
        unmapped_parameters: Vec::new(),
        api_key_header_auth_requirements: Vec::new(),
    };
    let OpenApiToolsPreviewResponse {
        tools: _,
        operation_id_fallbacks: _,
        skipped_operations: _,
        unmapped_parameters: _,
        api_key_header_auth_requirements: _,
    } = &preview;
    let fallback = OpenApiToolNameFallbackResponse {
        method: String::new(),
        path_template: String::new(),
        original_operation_id: Some(String::new()),
        generated_name: String::new(),
        reason: "",
    };
    let OpenApiToolNameFallbackResponse {
        method: _,
        path_template: _,
        original_operation_id: _,
        generated_name: _,
        reason: _,
    } = &fallback;
    let skipped = OpenApiSkippedOperationResponse {
        method: String::new(),
        path_template: String::new(),
        original_operation_id: Some(String::new()),
        reason: "",
        property_name: Some(String::new()),
    };
    let OpenApiSkippedOperationResponse {
        method: _,
        path_template: _,
        original_operation_id: _,
        reason: _,
        property_name: _,
    } = &skipped;
    let requirement = OpenApiApiKeyHeaderAuthRequirementResponse {
        tool_name: String::new(),
        method: String::new(),
        path_template: String::new(),
        scheme_name: String::new(),
        header_name: String::new(),
    };
    let OpenApiApiKeyHeaderAuthRequirementResponse {
        tool_name: _,
        method: _,
        path_template: _,
        scheme_name: _,
        header_name: _,
    } = &requirement;
    let registration = OpenApiToolsRegisterResponse {
        registered_tool_names: Vec::new(),
        tool_count: 0,
    };
    let OpenApiToolsRegisterResponse {
        registered_tool_names: _,
        tool_count: _,
    } = &registration;
    let conflict = ToolNameConflictResponse {
        error: "",
        conflicts: Vec::new(),
    };
    let ToolNameConflictResponse {
        error: _,
        conflicts: _,
    } = &conflict;
    let unsupported = UnsupportedOpenApiToolAuthRequirementsResponse {
        error: "",
        unsupported_tool_names: Vec::new(),
    };
    let UnsupportedOpenApiToolAuthRequirementsResponse {
        error: _,
        unsupported_tool_names: _,
    } = &unsupported;
    let receipt = authority_events::caller_operation::OperationReceipt {
        operation_id: String::new(),
        operation: String::new(),
        resource_id: String::new(),
        revision: Some(0),
        committed_at: String::new(),
    };
    let authority_events::caller_operation::OperationReceipt {
        operation_id: _,
        operation: _,
        resource_id: _,
        revision: _,
        committed_at: _,
    } = &receipt;
    for (schema_name, members, listed) in [
        (
            "OpenApiToolsPreview",
            serialized_members(&preview),
            names([
                "tools",
                "operation_id_fallbacks",
                "skipped_operations",
                "unmapped_parameters",
                "api_key_header_auth_requirements",
            ]),
        ),
        (
            "OpenApiToolNameFallback",
            serialized_members(&fallback),
            names([
                "method",
                "path_template",
                "original_operation_id",
                "generated_name",
                "reason",
            ]),
        ),
        (
            "OpenApiSkippedOperation",
            serialized_members(&skipped),
            names([
                "method",
                "path_template",
                "original_operation_id",
                "reason",
                "property_name",
            ]),
        ),
        (
            "OpenApiUnmappedParameter",
            serialized_members(&OpenApiUnmappedParameterResponse {
                method: "POST".to_owned(),
                path_template: "/customers/{customer_id}/notes".to_owned(),
                tool_name: "addNote".to_owned(),
                name: "X-Tenant".to_owned(),
                location: "header".to_owned(),
                required: true,
            }),
            names([
                "method",
                "path_template",
                "tool_name",
                "name",
                "location",
                "required",
            ]),
        ),
        (
            "OpenApiApiKeyHeaderAuthRequirement",
            serialized_members(&requirement),
            names([
                "tool_name",
                "method",
                "path_template",
                "scheme_name",
                "header_name",
            ]),
        ),
        (
            "OpenApiToolsRegistration",
            serialized_members(&registration),
            names(["registered_tool_names", "tool_count"]),
        ),
        (
            "ToolNameConflict",
            serialized_members(&conflict),
            names(["error", "conflicts"]),
        ),
        (
            "UnsupportedToolAuthRequirements",
            serialized_members(&unsupported),
            names(["error", "unsupported_tool_names"]),
        ),
        (
            "ToolsOperationReceipt",
            serialized_members(&receipt),
            names([
                "operation_id",
                "operation",
                "resource_id",
                "revision",
                "committed_at",
            ]),
        ),
    ] {
        assert_eq!(members, listed, "{schema_name}: the DTO");
        assert_eq!(
            schema_property_names(&document, schema_name),
            listed,
            "{schema_name}: the schema"
        );
    }

    // Numeric members, typed by the compiler.
    let numeric_fields: Vec<(&str, &str, NumericType)> = vec![
        (
            "OpenApiToolsRegistration",
            "tool_count",
            numeric(|registration: &OpenApiToolsRegisterResponse| &registration.tool_count),
        ),
        (
            "ToolsOperationReceipt",
            "revision",
            numeric(
                |receipt: &authority_events::caller_operation::OperationReceipt| &receipt.revision,
            ),
        ),
    ];
    let mut numeric_properties = BTreeSet::new();
    for schema_name in TOOLS_IMPORT_FAMILY_SCHEMAS {
        for (field, property) in schemas[schema_name]["properties"]
            .as_object()
            .into_iter()
            .flatten()
        {
            if schema_types(property)
                .iter()
                .any(|kind| matches!(*kind, "integer" | "number"))
            {
                numeric_properties.insert((schema_name, field.as_str()));
            }
        }
    }
    assert_eq!(
        numeric_properties,
        numeric_fields
            .iter()
            .map(|(schema_name, field, _)| (*schema_name, *field))
            .collect::<BTreeSet<_>>(),
        "numeric properties"
    );
    for (schema_name, field, rust_type) in &numeric_fields {
        let property = &schemas[schema_name]["properties"][field];
        let expected = if rust_type.nullable {
            vec![rust_type.kind, "null"]
        } else {
            vec![rust_type.kind]
        };
        assert_eq!(schema_types(property), expected, "{schema_name}.{field}");
        if rust_type.unsigned {
            assert_eq!(property["minimum"], json!(0), "{schema_name}.{field}");
        }
    }

    // No example of this family names a host, an address or a real digest.
    let mut example_values = Vec::new();
    for path in [PREVIEW, REGISTER] {
        collect_examples(&document["paths"][path], path, &mut example_values);
    }
    for (kind, names) in [
        ("responses", &TOOLS_IMPORT_RESPONSES[..]),
        ("parameters", &TOOLS_IMPORT_PARAMETERS[..]),
        ("headers", &TOOLS_IMPORT_HEADERS[..]),
        ("schemas", &TOOLS_IMPORT_FAMILY_SCHEMAS[..]),
    ] {
        for name in names {
            let component = &document["components"][kind][name];
            assert!(component.is_object(), "the document has no {kind} {name}");
            collect_examples(component, &format!("{kind}/{name}"), &mut example_values);
        }
    }
    assert!(
        example_values.len() >= 5,
        "the family shows its examples ({} found)",
        example_values.len()
    );
    for (at, text) in example_values {
        if let Err(problem) = check_example_string(&text, &at) {
            panic!("{problem}");
        }
        if let Some((_, digest)) = text.split_once("sha256:") {
            assert!(
                digest
                    .trim_end_matches('"')
                    .bytes()
                    .all(|byte| byte == b'0'),
                "{at} shows a digest that is not all zeros"
            );
        }
    }
}

/// Every string under an `example` or `examples` key in `value`, with where
/// it is.
fn collect_examples(value: &Value, at: &str, found: &mut Vec<(String, String)>) {
    fn strings(value: &Value, at: &str, found: &mut Vec<(String, String)>) {
        match value {
            Value::String(text) => found.push((at.to_owned(), text.clone())),
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    strings(item, &format!("{at}/{index}"), found);
                }
            }
            Value::Object(object) => {
                for (key, item) in object {
                    strings(item, &format!("{at}/{key}"), found);
                }
            }
            _ => {}
        }
    }
    match value {
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                collect_examples(item, &format!("{at}/{index}"), found);
            }
        }
        Value::Object(object) => {
            for (key, item) in object {
                let item_at = format!("{at}/{key}");
                if key == "example" || key == "examples" {
                    strings(item, &item_at, found);
                } else {
                    collect_examples(item, &item_at, found);
                }
            }
        }
        _ => {}
    }
}
