//! The admin OpenAPI document's service-token operations (issue #242,
//! PR 12): `GET`/`POST /v1{ADMIN_PREFIX}/tokens`, `GET`/`DELETE
//! /v1{ADMIN_PREFIX}/tokens/{id}`, `POST .../tokens/{id}/revoke` and
//! `POST .../tokens/{id}/rotate`. The ledger and the document's own shape
//! are held in `admin_openapi_tests.rs`; the tests below hold what the
//! document claims about these routes.
use super::admin_openapi_tests::{admin_openapi_document, admin_openapi_validator};
use super::admin_tokens_app_tests::{
    keyed_token_admin, keyed_token_admin_request, keyed_token_required, keyed_token_router,
    service_token_caller, token_exchange, token_key,
};
use super::cluster_app_tests::{
    numeric, resolve_local_ref, schema_types, send_cluster_request, NumericType,
};
use super::*;
use std::collections::BTreeSet;

/// Every component schema this family adds.
pub(super) const TOKEN_FAMILY_SCHEMAS: [&str; 9] = [
    "ServiceTokenRecord",
    "CreateServiceTokenRequest",
    "CreatedServiceToken",
    "ServiceTokenPage",
    "ServiceTokenOperationReceipt",
    "ServiceTokenRevocationReceipt",
    "AdminReasonedError",
    "AuthorityEvidenceUnsupported",
    "PayloadTooLarge",
];

/// The four paths this family documents, spelled with `ADMIN_PREFIX=/admin`.
const TOKEN_FAMILY_PATHS: [&str; 4] = [
    TOKENS_ADMIN_ROUTE,
    TOKEN_ADMIN_ROUTE,
    TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
    TOKEN_ROTATE_ADMIN_ROUTE,
];

/// Every string inside `value`, with its JSON pointer.
fn strings_in<'a>(value: &'a Value, at: &str, strings: &mut Vec<(String, &'a str)>) {
    match value {
        Value::String(text) => strings.push((at.to_owned(), text)),
        Value::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                strings_in(child, &format!("{at}/{index}"), strings);
            }
        }
        Value::Object(object) => {
            for (key, child) in object {
                strings_in(child, &format!("{at}/{key}"), strings);
            }
        }
        _ => {}
    }
}

/// Every string under an `example` or `examples` key in `value`, with its
/// JSON pointer. Descriptions, patterns and other prose are not examples.
fn example_strings<'a>(value: &'a Value, at: &str, strings: &mut Vec<(String, &'a str)>) {
    match value {
        Value::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                example_strings(child, &format!("{at}/{index}"), strings);
            }
        }
        Value::Object(object) => {
            for (key, child) in object {
                let child_at = format!("{at}/{key}");
                if key == "example" || key == "examples" {
                    strings_in(child, &child_at, strings);
                } else {
                    example_strings(child, &child_at, strings);
                }
            }
        }
        _ => {}
    }
}

/// The 36-character UUID spellings in `text`.
fn uuids_in(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut uuids = Vec::new();
    let mut start = 0;
    while start + 36 <= bytes.len() {
        let candidate = &bytes[start..start + 36];
        let shaped = candidate.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        });
        if shaped {
            uuids.push(&text[start..start + 36]);
            start += 36;
        } else {
            start += 1;
        }
    }
    uuids
}

/// A string must not be, or look like, a credential: a `ggw_` value is
/// zero-filled and a UUID's leading group is all zeros.
fn check_no_credential(text: &str, at: &str) -> Result<(), String> {
    if text.contains("ggw_") {
        let zero_filled = text
            .strip_prefix("ggw_")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte == b'0'));
        if !zero_filled {
            return Err(format!(
                "{at} holds a ggw_ value that is not a zero-filled placeholder"
            ));
        }
    }
    for uuid in uuids_in(text) {
        if !uuid.starts_with("00000000-") {
            return Err(format!(
                "{at} holds a UUID whose leading group is not all zeros"
            ));
        }
    }
    Ok(())
}

/// A string the document or a test shows as an example of a body must not
/// be, or look like, a credential ([`check_no_credential`]), and must not
/// name an e-mail address or a URL.
pub(super) fn check_example_string(text: &str, at: &str) -> Result<(), String> {
    check_no_credential(text, at)?;
    if text.contains('@') || text.contains("http") {
        return Err(format!("{at} names an address or a URL"));
    }
    Ok(())
}

/// Every string in `body`, a test fixture body compared with a document
/// example, passes [`check_example_string`].
pub(super) fn check_example_body(body: &Value, at: &str) -> Result<(), String> {
    let mut strings = Vec::new();
    strings_in(body, at, &mut strings);
    for (at, text) in strings {
        check_example_string(text, &at)?;
    }
    Ok(())
}

/// The example strings the token family's operations show, their shared
/// responses (`$ref`s resolved) included.
fn token_family_example_strings(document: &Value) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for path in TOKEN_FAMILY_PATHS {
        let item = document["paths"][path]
            .as_object()
            .unwrap_or_else(|| panic!("the document has no path {path}"));
        for (method, operation) in item {
            let at = format!("{path} {method}");
            let mut strings = Vec::new();
            example_strings(operation, &at, &mut strings);
            found.extend(strings.into_iter().map(|(at, text)| (at, text.to_owned())));
            for (status, response) in operation["responses"].as_object().expect("responses") {
                if let Some(reference) = response["$ref"].as_str() {
                    let resolved = document
                        .pointer(reference.trim_start_matches('#'))
                        .unwrap_or_else(|| panic!("{reference} does not resolve"));
                    let mut strings = Vec::new();
                    example_strings(
                        resolved,
                        &format!("{at} {status} {reference}"),
                        &mut strings,
                    );
                    found.extend(strings.into_iter().map(|(at, text)| (at, text.to_owned())));
                }
            }
        }
    }
    found
}

/// Checks the example strings of the token family, and the `ggw_` and UUID
/// rules on every example string in the document.
fn check_document_examples(document: &Value) -> Result<(), String> {
    for (at, text) in token_family_example_strings(document) {
        check_example_string(&text, &at)?;
    }
    let mut strings = Vec::new();
    example_strings(document, "#", &mut strings);
    for (at, text) in strings {
        // Other families' examples may show a URL (the status example's
        // CORS origin); a credential-shaped value is refused anywhere.
        check_no_credential(text, &at)?;
    }
    Ok(())
}

#[test]
fn the_admin_openapi_token_examples_carry_no_credential() {
    let document = admin_openapi_document();
    if let Err(problem) = check_document_examples(&document) {
        panic!("{problem}");
    }

    // The family shows the placeholders it should: a zero-filled secret and
    // display prefix, and the placeholder token and operation IDs.
    let examples: Vec<String> = token_family_example_strings(&document)
        .into_iter()
        .map(|(_, text)| text)
        .collect();
    for placeholder in [
        format!("ggw_{}", "0".repeat(64)),
        "ggw_0000000000".to_owned(),
        "token_00000000-0000-4000-8000-000000000001".to_owned(),
        "00000000-0000-7000-8000-000000000001".to_owned(),
    ] {
        assert!(
            examples.contains(&placeholder),
            "the token family's examples do not show the placeholder {placeholder}"
        );
    }

    // A real-looking secret in an example is refused, wherever it is.
    let created_example = format!(
        "/paths/{}/post/responses/201/content/application~1json/example/plaintext_token",
        TOKENS_ADMIN_ROUTE.replace('/', "~1")
    );
    let mut leaked = document.clone();
    *leaked
        .pointer_mut(&created_example)
        .expect("the create 201 example has a plaintext_token") =
        json!(format!("ggw_{}", "1f".repeat(32)));
    assert!(
        check_document_examples(&leaked).is_err(),
        "a non-zero ggw_ secret in an example is refused"
    );
    let mut elsewhere = document.clone();
    elsewhere["components"]["responses"]["Unauthorized"]["content"]["application/json"]
        ["example"]["error"] = json!(format!("ggw_{}", "a".repeat(64)));
    assert!(
        check_document_examples(&elsewhere).is_err(),
        "a ggw_ secret in any example is refused"
    );

    // The rules themselves, on single strings and fixture bodies.
    assert!(check_example_string("ggw_", "bare prefix").is_err());
    assert!(check_example_string("token_12345678-0000-4000-8000-000000000001", "uuid").is_err());
    assert!(check_example_string("operator@example.test", "email").is_err());
    assert!(check_example_string("https://admin.example.test", "url").is_err());
    assert!(check_example_body(
        &json!({"token": {"id": "token_00000000-0000-4000-8000-000000000001"}}),
        "body"
    )
    .is_ok());
    assert!(check_example_body(&json!({"tokens": [{"created_by": "a@b"}]}), "body").is_err());
}

/// Every operation this family documents, as `(path, method)`.
const TOKEN_OPERATIONS: [(&str, &str); 6] = [
    (TOKENS_ADMIN_ROUTE, "get"),
    (TOKENS_ADMIN_ROUTE, "post"),
    (TOKEN_ADMIN_ROUTE, "get"),
    (TOKEN_ADMIN_ROUTE, "delete"),
    (TOKEN_KEYED_REVOKE_ADMIN_ROUTE, "post"),
    (TOKEN_ROTATE_ADMIN_ROUTE, "post"),
];

/// The two refusals of a malformed `Idempotency-Key` (`caller_operation_id`).
const KEY_MALFORMED: &str = "Idempotency-Key must be one canonical lowercase UUIDv7";
const KEY_REPEATED: &str = "Idempotency-Key must occur exactly once";

/// Keys the keyed routes refuse: not a UUID, an uppercase UUIDv7 and a
/// UUIDv4.
const MALFORMED_KEYS: [&str; 3] = [
    "not-a-uuid",
    "AAAAAAAA-AAAA-7AAA-8AAA-AAAAAAAAAAAA",
    "00000000-0000-4000-8000-000000000001",
];

/// The members the document marks optional in this family: the code omits
/// them rather than sending `null`.
const TOKEN_OPTIONAL_MEMBERS: [(&str, &str); 6] = [
    ("ServiceTokenRecord", "name"),
    ("ServiceTokenRecord", "expires_at"),
    ("ServiceTokenRecord", "last_used_at"),
    ("ServiceTokenRecord", "revoked_at"),
    ("CreateServiceTokenRequest", "name"),
    ("CreateServiceTokenRequest", "expires_at"),
];

fn token_openapi_policy() -> TempPolicyFile {
    TempPolicyFile::new(&token_policy_document_string())
}

/// `token_admin_router`'s app under `admin_prefix`, over `token_db`, with
/// room for the writes a test makes; `configure` adjusts the rest.
fn token_openapi_router(
    admin_prefix: &str,
    token_db: &TempDb,
    policy: &TempPolicyFile,
    configure: impl FnOnce(&mut config::Config),
) -> Router {
    let tokens_route = AdminRoutes::from_prefix(admin_prefix).tokens_route;
    let admin_prefix = admin_prefix.to_owned();
    keyed_token_router(token_db, policy, test_audit_log(), move |config| {
        config.admin_prefix = admin_prefix;
        config.rbac_exempt_paths.push(tokens_route);
        configure(config);
    })
}

/// `route`, spelled with `ADMIN_PREFIX=/admin`, for the token `id`.
fn on(route: &str, id: &str) -> String {
    route.replace("{id}", id)
}

/// A token admin request (a bearer on `POST` and `DELETE`, as
/// `token_admin_request` sends) carrying each of `keys` as an
/// `Idempotency-Key`.
fn token_request(
    method: Method,
    uri: &str,
    principal: Option<auth::Principal>,
    body: Option<String>,
    keys: &[&str],
) -> Request<Body> {
    let mut request = token_admin_request(method, uri, principal, body);
    for key in keys {
        request.headers_mut().append(
            "idempotency-key",
            key.parse().expect("a key is a header value"),
        );
    }
    request
}

async fn send(router: &Router, request: Request<Body>) -> Response {
    router
        .clone()
        .oneshot(request)
        .await
        .expect("the request completes")
}

fn content_type(response: &Response) -> String {
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// A cookie-authenticated mutation: no `Authorization`, the CSRF cookie,
/// and the CSRF header only when `header_token` is given.
fn cookie_request(
    method: Method,
    uri: &str,
    principal: auth::Principal,
    header_token: Option<&str>,
    body: Option<String>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, "csrf_token=token-openapi-csrf");
    if let Some(token) = header_token {
        builder = builder.header("x-csrf-token", token);
    }
    let mut request = builder
        .body(Body::from(body.unwrap_or_default()))
        .expect("the request builds");
    request.extensions_mut().insert(principal);
    request
}

/// A body that never finishes arriving, and a signal for when the handler
/// first asks for it (built like `stalled_replay_body`).
fn stalled_body() -> (Body, tokio::sync::oneshot::Receiver<()>) {
    let (polled, polled_signal) = tokio::sync::oneshot::channel();
    let chunks = stream::once(async move {
        let _ = polled.send(());
        std::future::pending::<Result<Bytes, std::convert::Infallible>>().await
    });
    (Body::from_stream(chunks), polled_signal)
}

/// The operations the document lists on this family's paths.
fn documented_token_operations(document: &Value) -> BTreeSet<(String, String)> {
    let mut operations = BTreeSet::new();
    for path in TOKEN_FAMILY_PATHS {
        let item = document["paths"][path]
            .as_object()
            .unwrap_or_else(|| panic!("the admin OpenAPI document has no path {path}"));
        for method in item.keys() {
            operations.insert((path.to_owned(), method.to_owned()));
        }
    }
    operations
}

/// The response an operation documents for `status`, `$ref` resolved.
fn documented_response<'a>(
    document: &'a Value,
    path: &str,
    method: &str,
    status: &str,
) -> &'a Value {
    let response = &document["paths"][path][method]["responses"][status];
    assert!(
        response.is_object(),
        "{method} {path} documents no {status}"
    );
    resolve_local_ref(document, response)
}

/// What an operation's response for `status` says: a Reference Object's own
/// description, then the description of what it references.
fn documented_description(document: &Value, path: &str, method: &str, status: &str) -> String {
    let response = &document["paths"][path][method]["responses"][status];
    let resolved = documented_response(document, path, method, status);
    let mut description = response["description"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    if !std::ptr::eq(response, resolved) {
        description.push(' ');
        description.push_str(resolved["description"].as_str().unwrap_or_default());
    }
    description
}

/// The `application/json` example of an operation's response for `status`.
fn documented_example<'a>(
    document: &'a Value,
    path: &str,
    method: &str,
    status: &str,
) -> &'a Value {
    let example = &documented_response(document, path, method, status)["content"]
        ["application/json"]["example"];
    assert!(
        !example.is_null(),
        "{method} {path} {status} has no application/json example"
    );
    example
}

/// `body` is the example the document shows for this answer. A body
/// compared with an example passes the example rules of test 5.
fn assert_is_example(document: &Value, path: &str, method: &str, status: &str, body: &Value) {
    let what = format!("{method} {path} {status}");
    if let Err(problem) = check_example_body(body, &what) {
        panic!("{problem}");
    }
    assert_eq!(
        body,
        documented_example(document, path, method, status),
        "{what}"
    );
}

/// A validator for the JSON schema an operation's response for `status`
/// gives its body, a `oneOf` included, with the document's components
/// alongside and the draft pinned to 2020-12.
pub(super) fn token_response_validator(
    document: &Value,
    path: &str,
    method: &str,
    status: &str,
) -> jsonschema::Validator {
    let schema = &documented_response(document, path, method, status)["content"]
        ["application/json"]["schema"];
    assert!(
        schema.is_object(),
        "{method} {path} {status} has no JSON schema"
    );
    let wrapper = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/$defs/response",
        "$defs": {"response": schema},
        "components": document["components"],
    });
    jsonschema::validator_for(&wrapper)
        .unwrap_or_else(|error| panic!("{method} {path} {status} should compile: {error}"))
}

/// Where `body` breaks `validator`, by schema and instance location only:
/// a body may carry a token's secret, which no failure message may print.
fn schema_problems(validator: &jsonschema::Validator, body: &Value) -> Vec<String> {
    validator
        .iter_errors(body)
        .map(|error| format!("{} at {}", error.schema_path(), error.instance_path()))
        .collect()
}

/// The component schemas a response for `status` names: its `$ref`, or
/// each member of its `oneOf`.
fn documented_members(document: &Value, path: &str, method: &str, status: &str) -> Vec<String> {
    let schema = &documented_response(document, path, method, status)["content"]
        ["application/json"]["schema"];
    let references: Vec<&Value> = match schema["oneOf"].as_array() {
        Some(members) => members.iter().map(|member| &member["$ref"]).collect(),
        None => vec![&schema["$ref"]],
    };
    references
        .into_iter()
        .map(|reference| {
            reference
                .as_str()
                .and_then(|reference| reference.strip_prefix("#/components/schemas/"))
                .unwrap_or_else(|| panic!("{method} {path} {status} names no component schema"))
                .to_owned()
        })
        .collect()
}

/// `body`, answered with `status` by `method` on `path`, is valid against
/// the schema the document gives that answer, and against `member`, the
/// one of its components the body is expected to be. `member` is required
/// for a `oneOf` answer.
pub(super) fn assert_token_answer(
    document: &Value,
    path: &str,
    method: &str,
    status: StatusCode,
    body: &Value,
    member: Option<&str>,
) {
    let status = status.as_str();
    let what = format!("{} {path} {status}", method.to_ascii_uppercase());
    let problems = schema_problems(
        &token_response_validator(document, path, method, status),
        body,
    );
    assert!(
        problems.is_empty(),
        "{what} does not match the document: {problems:?}"
    );
    let members = documented_members(document, path, method, status);
    let member = match member {
        Some(member) => member.to_owned(),
        None => {
            assert_eq!(
                members.len(),
                1,
                "{what} is a oneOf: name the member the body is expected to be"
            );
            members[0].clone()
        }
    };
    assert!(
        members.contains(&member),
        "{what}: {member} is not one of {members:?}"
    );
    let problems = schema_problems(&admin_openapi_validator(document, &member), body);
    assert!(
        problems.is_empty(),
        "{what} is not a {member}: {problems:?}"
    );
}

/// The document lists a `Cache-Control` header on the answer `method` gives on
/// `path` with `status` exactly when the handler sets one itself, which it
/// does on an answer that carries a secret or its receipt: `cache_control` is
/// then the value the router sent, and `None` otherwise. Every other answer
/// gets `no-store` from the admin API's own layer, which the document states
/// once. Only the header is compared, never a body.
pub(super) fn assert_token_cache_control(
    document: &Value,
    path: &str,
    method: &str,
    status: StatusCode,
    cache_control: Option<&str>,
) {
    let status = status.as_str();
    let what = format!("{} {path} {status}", method.to_ascii_uppercase());
    let declared =
        &document["paths"][path][method]["responses"][status]["headers"]["Cache-Control"];
    match cache_control {
        Some(value) => {
            assert_eq!(
                declared,
                &json!({"$ref": "#/components/headers/NoStore"}),
                "{what} sets Cache-Control, so the document declares it as NoStore"
            );
            assert_eq!(
                document["components"]["headers"]["NoStore"]["schema"]["const"].as_str(),
                Some(value),
                "{what} sends the Cache-Control value NoStore names"
            );
        }
        None => assert!(
            declared.is_null(),
            "{what} gets Cache-Control from the shared layer, so the document lists none"
        ),
    }
}

/// The status and JSON body of one request.
async fn answer(router: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let (status, _, body) = token_exchange(router, request).await;
    (status, body)
}

/// Creates a token holding `scopes` as `principal`, unkeyed, and returns
/// its ID.
async fn create_token(router: &Router, principal: &auth::Principal, scopes: &[&str]) -> String {
    let (status, created) = answer(
        router,
        token_request(
            Method::POST,
            TOKENS_ADMIN_ROUTE,
            Some(principal.clone()),
            Some(json!({ "scopes": scopes }).to_string()),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    created["token"]["id"]
        .as_str()
        .expect("a created token has an ID")
        .to_owned()
}

/// Create bodies the handler refuses with `400`: what each is, the body,
/// the start of the error, and whether `CreateServiceTokenRequest` can
/// refuse it too. Three cannot, and the document states them as prose
/// bounds: a scope over 256 bytes that is at most 256 characters (the
/// schema's `maxLength` counts characters, the handler UTF-8 bytes), the
/// serialized size of the scope list and an unparsable `expires_at`.
fn refused_create_bodies() -> Vec<(&'static str, Value, &'static str, bool)> {
    let widest = "a".repeat(256);
    vec![
        ("no scopes", json!({}), "invalid token create JSON: ", true),
        (
            "scopes that are not a list",
            json!({"scopes": "a"}),
            "invalid token create JSON: ",
            true,
        ),
        (
            "an unknown member",
            json!({"scopes": [], "x": 1}),
            "invalid token create JSON: ",
            true,
        ),
        (
            "an empty scope",
            json!({"scopes": [""]}),
            "service-token scopes out of bounds: ",
            true,
        ),
        (
            "257 scopes",
            json!({ "scopes": vec!["a"; 257] }),
            "service-token scopes out of bounds: ",
            true,
        ),
        (
            "a 257-byte scope",
            json!({ "scopes": ["a".repeat(257)] }),
            "service-token scopes out of bounds: ",
            true,
        ),
        (
            "a 129-character scope of 258 bytes in UTF-8",
            json!({ "scopes": ["\u{e9}".repeat(129)] }),
            "service-token scopes out of bounds: ",
            false,
        ),
        (
            "an unparsable expires_at",
            json!({"scopes": [], "expires_at": "soon"}),
            "invalid service-token expires_at timestamp",
            false,
        ),
        (
            "a scope list over 65,536 bytes serialized",
            json!({ "scopes": vec![widest; 256] }),
            "service-token scopes exceed the maximum serialized size",
            false,
        ),
    ]
}

/// One operation parameter by name, `$ref` resolved.
fn token_parameter<'a>(document: &'a Value, operation: &'a Value, name: &str) -> &'a Value {
    operation["parameters"]
        .as_array()
        .expect("the operation has parameters")
        .iter()
        .map(|parameter| resolve_local_ref(document, parameter))
        .find(|parameter| parameter["name"] == name)
        .unwrap_or_else(|| panic!("no parameter {name}"))
}

/// The names of an operation's parameters that sit `location`.
fn token_parameter_names(document: &Value, operation: &Value, location: &str) -> BTreeSet<String> {
    operation["parameters"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|parameter| resolve_local_ref(document, parameter))
        .filter(|parameter| parameter["in"] == location)
        .map(|parameter| {
            parameter["name"]
                .as_str()
                .expect("a parameter has a name")
                .to_owned()
        })
        .collect()
}

fn names<const N: usize>(names: [&str; N]) -> BTreeSet<String> {
    names.into_iter().map(str::to_owned).collect()
}

/// The query parameters `token_list_endpoint` reads. The destructuring
/// names every field and uses no `..`, so a new field does not compile
/// until it is listed here, and then fails until the document lists it.
fn token_list_parameter_names() -> BTreeSet<String> {
    let TokenListParams { limit, cursor } =
        serde_json::from_value(json!({})).expect("every token list parameter is optional");
    [("limit", limit), ("cursor", cursor)]
        .into_iter()
        .map(|(name, value)| {
            assert!(value.is_none(), "{name} is optional");
            name.to_owned()
        })
        .collect()
}

/// The members of a create body, held the same way.
fn create_request_member_names() -> BTreeSet<String> {
    let CreateTokenAdminRequest {
        name,
        scopes,
        expires_at,
    } = serde_json::from_value(json!({"scopes": []})).expect("an empty scope list parses");
    assert!(name.is_none() && scopes.is_empty() && expires_at.is_none());
    names(["name", "scopes", "expires_at"])
}

/// A record with every member set.
fn full_token_record() -> auth::tokens::TokenRecord {
    auth::tokens::TokenRecord {
        id: String::new(),
        name: Some(String::new()),
        token_prefix: String::new(),
        scopes: Vec::new(),
        created_by: String::new(),
        created_at: String::new(),
        expires_at: Some(String::new()),
        last_used_at: Some(String::new()),
        revoked_at: Some(String::new()),
    }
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

/// The members of `TokenRecord`: an exhaustive destructuring, checked
/// against what a record with every member set serializes to.
fn token_record_member_names() -> BTreeSet<String> {
    let record = full_token_record();
    let auth::tokens::TokenRecord {
        id: _,
        name: _,
        token_prefix: _,
        scopes: _,
        created_by: _,
        created_at: _,
        expires_at: _,
        last_used_at: _,
        revoked_at: _,
    } = &record;
    let listed = names([
        "id",
        "name",
        "token_prefix",
        "scopes",
        "created_by",
        "created_at",
        "expires_at",
        "last_used_at",
        "revoked_at",
    ]);
    assert_eq!(serialized_members(&record), listed, "TokenRecord");
    listed
}

/// The members of `TokenPage`, held the same way.
fn token_page_member_names() -> BTreeSet<String> {
    let page = auth::tokens::TokenPage {
        tokens: Vec::new(),
        next_cursor: None,
    };
    let auth::tokens::TokenPage {
        tokens: _,
        next_cursor: _,
    } = &page;
    let listed = names(["tokens", "next_cursor"]);
    assert_eq!(serialized_members(&page), listed, "TokenPage");
    listed
}

/// The members of `CreatedTokenAdminResponse`, held the same way.
fn created_token_member_names() -> BTreeSet<String> {
    let created = CreatedTokenAdminResponse {
        plaintext_token: String::new(),
        plaintext_token_notice: "",
        token: full_token_record(),
    };
    let CreatedTokenAdminResponse {
        plaintext_token: _,
        plaintext_token_notice: _,
        token: _,
    } = &created;
    let listed = names(["plaintext_token", "plaintext_token_notice", "token"]);
    assert_eq!(
        serialized_members(&created),
        listed,
        "CreatedTokenAdminResponse"
    );
    listed
}

/// The members of a token receipt: `OperationReceipt`, held the same way,
/// and the `secret_returned` that `token_operation_receipt` adds.
fn token_receipt_member_names() -> BTreeSet<String> {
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
    let listed = names([
        "operation_id",
        "operation",
        "resource_id",
        "revision",
        "committed_at",
    ]);
    assert_eq!(serialized_members(&receipt), listed, "OperationReceipt");
    let mut members = listed;
    members.insert("secret_returned".to_owned());
    members
}

/// The operation code of each keyed token change. The `match` names each
/// variant and has no `_` arm, so a third variant stops this test from
/// compiling until it gets an arm and is built in the array.
fn keyed_token_operation_codes() -> Vec<&'static str> {
    [KeyedTokenChange::Issue, KeyedTokenChange::Rotate]
        .into_iter()
        .map(|change| match change {
            KeyedTokenChange::Issue => KeyedTokenChange::Issue.operation().code(),
            KeyedTokenChange::Rotate => KeyedTokenChange::Rotate.operation().code(),
        })
        .collect()
}

/// The property names of one component schema.
fn schema_property_names(document: &Value, schema_name: &str) -> BTreeSet<String> {
    document["components"]["schemas"][schema_name]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{schema_name} has properties"))
        .keys()
        .cloned()
        .collect()
}

/// Whether `value` holds `key` anywhere.
fn holds_member(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(object) => object
            .iter()
            .any(|(name, child)| name == key || holds_member(child, key)),
        Value::Array(array) => array.iter().any(|child| holds_member(child, key)),
        _ => false,
    }
}

/// The document's paths are spelled with `ADMIN_PREFIX=/admin`. Under
/// another prefix the same paths, with `/v1/admin` replaced, serve every
/// documented operation's success with a body the document describes, and
/// the default spelling serves none of them.
#[tokio::test]
async fn admin_openapi_token_paths_follow_a_custom_admin_prefix() {
    let document = admin_openapi_document();
    assert_eq!(
        documented_token_operations(&document),
        TOKEN_OPERATIONS
            .iter()
            .map(|(path, method)| ((*path).to_owned(), (*method).to_owned()))
            .collect::<BTreeSet<_>>()
    );
    let db = TempDb::new("token-openapi-prefix");
    let policy = token_openapi_policy();
    // The default spellings are exempt from the policy stage too, so the
    // probe at the end reaches the router rather than a policy refusal.
    let router = token_openapi_router("/ops", &db, &policy, |settings| {
        settings
            .rbac_exempt_paths
            .push(AdminRoutes::from_prefix(config::DEFAULT_ADMIN_PREFIX).tokens_route);
    });
    // A principal with an issuer, so that it may own a key.
    let admin = keyed_token_admin(&["token-admin"]);
    let ops = |route: &str, id: &str| on(route, id).replacen("/v1/admin", "/v1/ops", 1);

    let (status, _, created) = token_exchange(
        &router,
        keyed_token_admin_request(
            Method::POST,
            &ops(TOKENS_ADMIN_ROUTE, ""),
            admin.clone(),
            Some(json!({"scopes": ["token-admin"]}).to_string()),
            Some(&token_key(1)),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "POST /v1/ops/tokens");
    assert_token_answer(
        &document,
        TOKENS_ADMIN_ROUTE,
        "post",
        status,
        &created,
        None,
    );
    let id = created["token"]["id"].as_str().expect("an ID").to_owned();

    let (status, _, page) = token_exchange(
        &router,
        keyed_token_admin_request(
            Method::GET,
            &ops(TOKENS_ADMIN_ROUTE, ""),
            admin.clone(),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "GET /v1/ops/tokens");
    assert_token_answer(&document, TOKENS_ADMIN_ROUTE, "get", status, &page, None);

    let (status, _, record) = token_exchange(
        &router,
        keyed_token_admin_request(
            Method::GET,
            &ops(TOKEN_ADMIN_ROUTE, &id),
            admin.clone(),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "GET /v1/ops/tokens/{{id}}");
    assert_token_answer(&document, TOKEN_ADMIN_ROUTE, "get", status, &record, None);

    let (status, _, rotated) = token_exchange(
        &router,
        keyed_token_admin_request(
            Method::POST,
            &ops(TOKEN_ROTATE_ADMIN_ROUTE, &id),
            admin.clone(),
            None,
            Some(&token_key(2)),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "POST /v1/ops/tokens/{{id}}/rotate");
    assert_token_answer(
        &document,
        TOKEN_ROTATE_ADMIN_ROUTE,
        "post",
        status,
        &rotated,
        Some("CreatedServiceToken"),
    );

    let (status, _, revoked) = token_exchange(
        &router,
        keyed_token_admin_request(
            Method::POST,
            &ops(TOKEN_KEYED_REVOKE_ADMIN_ROUTE, &id),
            admin.clone(),
            None,
            Some(&token_key(3)),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "POST /v1/ops/tokens/{{id}}/revoke");
    assert_token_answer(
        &document,
        TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
        "post",
        status,
        &revoked,
        None,
    );

    let (status, _, other) = token_exchange(
        &router,
        keyed_token_admin_request(
            Method::POST,
            &ops(TOKENS_ADMIN_ROUTE, ""),
            admin.clone(),
            Some(json!({"scopes": []}).to_string()),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "POST /v1/ops/tokens");
    let other_id = other["token"]["id"].as_str().expect("an ID").to_owned();
    let (status, _, deleted) = token_exchange(
        &router,
        keyed_token_admin_request(
            Method::DELETE,
            &ops(TOKEN_ADMIN_ROUTE, &other_id),
            admin.clone(),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "DELETE /v1/ops/tokens/{{id}}");
    assert_token_answer(
        &document,
        TOKEN_ADMIN_ROUTE,
        "delete",
        status,
        &deleted,
        None,
    );

    let live_id = create_token_at(&router, &ops(TOKENS_ADMIN_ROUTE, ""), &admin).await;
    // No Idempotency-Key: the key guard refuses a key on any route it does
    // not know as keyed, which would answer before routing. Were the keyed
    // revoke mounted here, it would answer 400 for the missing key.
    for (path, method) in TOKEN_OPERATIONS {
        let uri = on(path, &live_id);
        let method = Method::from_bytes(method.to_ascii_uppercase().as_bytes())
            .expect("a documented method");
        let body = (path == TOKENS_ADMIN_ROUTE && method == Method::POST)
            .then(|| json!({"scopes": []}).to_string());
        let response = send(
            &router,
            token_request(method.clone(), &uri, Some(admin.clone()), body, &[]),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "{method} {uri} should not be routed under ADMIN_PREFIX=/ops"
        );
    }
}

/// Creates a token with no scopes at `uri`, unkeyed, and returns its ID.
async fn create_token_at(router: &Router, uri: &str, principal: &auth::Principal) -> String {
    let (status, created) = answer(
        router,
        token_request(
            Method::POST,
            uri,
            Some(principal.clone()),
            Some(json!({"scopes": []}).to_string()),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "POST {uri}");
    created["token"]["id"].as_str().expect("an ID").to_owned()
}

/// Each operation names the permission its handler enforces, exactly the
/// parameters it reads and exactly the statuses the router gives, and
/// every answer the router gives validates against what the document says
/// of it. Every method the document does not list answers `405`.
#[tokio::test]
async fn the_admin_openapi_token_operations_match_the_router() {
    let document = admin_openapi_document();
    assert_eq!(
        documented_token_operations(&document),
        TOKEN_OPERATIONS
            .iter()
            .map(|(path, method)| ((*path).to_owned(), (*method).to_owned()))
            .collect::<BTreeSet<_>>(),
        "the document should list exactly the five routed methods"
    );

    // Permissions and statuses.
    for ((path, method), permission, statuses) in [
        (
            TOKEN_OPERATIONS[0],
            ADMIN_TOKENS_READ_PERMISSION,
            &["200", "400", "401", "403", "404", "500", "503"][..],
        ),
        (
            TOKEN_OPERATIONS[1],
            ADMIN_TOKENS_WRITE_PERMISSION,
            &[
                "200", "201", "400", "401", "403", "404", "409", "413", "500", "503",
            ][..],
        ),
        (
            TOKEN_OPERATIONS[2],
            ADMIN_TOKENS_READ_PERMISSION,
            &["200", "400", "401", "403", "404", "500", "503"][..],
        ),
        (
            TOKEN_OPERATIONS[3],
            ADMIN_TOKENS_WRITE_PERMISSION,
            &["200", "400", "401", "403", "404", "500", "503"][..],
        ),
        (
            TOKEN_OPERATIONS[4],
            ADMIN_TOKENS_WRITE_PERMISSION,
            &[
                "200", "400", "401", "403", "404", "408", "409", "500", "503",
            ][..],
        ),
        (
            TOKEN_OPERATIONS[5],
            ADMIN_TOKENS_WRITE_PERMISSION,
            &["200", "400", "401", "403", "404", "409", "500", "503"][..],
        ),
    ] {
        let operation = &document["paths"][path][method];
        assert_eq!(
            operation["x-greengateway-permission"],
            json!(permission),
            "{method} {path}"
        );
        let description = operation["description"].as_str().unwrap_or_default();
        assert!(
            description.starts_with(&format!("Requires {permission}.")),
            "{method} {path}: {description}"
        );
        assert_eq!(operation["tags"], json!(["Tokens"]), "{method} {path}");
        if method == "get" {
            assert!(
                operation.get("security").is_none(),
                "{method} {path} should inherit the document's security"
            );
        } else {
            assert_eq!(
                operation["security"],
                json!([
                    {"bearerAuth": []},
                    {"cookieAuth": [], "csrfCookie": [], "csrfHeader": []}
                ]),
                "{method} {path} is a mutation and must require CSRF with a cookie"
            );
        }
        let documented_statuses: BTreeSet<&str> = operation["responses"]
            .as_object()
            .expect("an operation has responses")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            documented_statuses,
            statuses.iter().copied().collect::<BTreeSet<_>>(),
            "{method} {path}"
        );
    }

    // Parameters, and bounds tied to the constants the handler uses.
    let list = &document["paths"][TOKENS_ADMIN_ROUTE]["get"];
    assert_eq!(
        token_parameter_names(&document, list, "query"),
        token_list_parameter_names(),
        "GET {TOKENS_ADMIN_ROUTE} query parameters"
    );
    let limit = token_parameter(&document, list, "limit");
    assert_eq!(limit["schema"]["default"], json!(DEFAULT_AUDIT_QUERY_LIMIT));
    assert!(
        limit["schema"].get("maximum").is_none(),
        "values above the maximum are clamped, not refused"
    );
    let limit_description = limit["description"].as_str().expect("limit description");
    assert!(
        limit_description.contains(&MAX_AUDIT_QUERY_LIMIT.to_string()),
        "the limit description should name {MAX_AUDIT_QUERY_LIMIT}: {limit_description}"
    );
    for (path, method, keyed, key_required) in [
        (TOKENS_ADMIN_ROUTE, "get", false, false),
        (TOKENS_ADMIN_ROUTE, "post", true, false),
        (TOKEN_ADMIN_ROUTE, "get", false, false),
        (TOKEN_ADMIN_ROUTE, "delete", false, false),
        (TOKEN_KEYED_REVOKE_ADMIN_ROUTE, "post", true, true),
        (TOKEN_ROTATE_ADMIN_ROUTE, "post", true, false),
    ] {
        let operation = &document["paths"][path][method];
        let headers = token_parameter_names(&document, operation, "header");
        if keyed {
            assert_eq!(headers, names(["Idempotency-Key"]), "{method} {path}");
            assert_eq!(
                token_parameter(&document, operation, "Idempotency-Key")["required"],
                json!(key_required),
                "{method} {path}"
            );
        } else {
            assert!(headers.is_empty(), "{method} {path}");
        }
        let in_path = token_parameter_names(&document, operation, "path");
        if path == TOKENS_ADMIN_ROUTE {
            assert!(in_path.is_empty(), "{method} {path}");
        } else {
            assert_eq!(in_path, names(["id"]), "{method} {path}");
        }
    }

    let db = TempDb::new("token-openapi-router");
    let policy = token_openapi_policy();
    let router = token_openapi_router(config::DEFAULT_ADMIN_PREFIX, &db, &policy, |_| {});
    let admin = keyed_token_admin(&["superadmin"]);
    let live_id = create_token(&router, &admin, &["tokens-reader"]).await;

    // 401: no principal.
    for (path, method) in TOKEN_OPERATIONS {
        let uri = on(path, &live_id);
        let verb = Method::from_bytes(method.to_ascii_uppercase().as_bytes()).expect("a method");
        let body = (path == TOKENS_ADMIN_ROUTE && verb == Method::POST)
            .then(|| json!({"scopes": []}).to_string());
        let response = send(&router, token_request(verb, &uri, None, body, &[])).await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {uri}"
        );
        let challenge = response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        assert!(
            challenge.starts_with("Bearer"),
            "{method} {uri}: the challenge {challenge:?} is not a Bearer challenge"
        );
        let body = json_body(response).await;
        assert_token_answer(
            &document,
            path,
            method,
            StatusCode::UNAUTHORIZED,
            &body,
            None,
        );
        assert_is_example(&document, path, method, "401", &body);
    }

    // 403: a reader writes, a writer reads nothing it may not, a scope the
    // caller lacks, a key owner without a canonical issuer, and CSRF.
    for (path, method, principal) in [
        (TOKENS_ADMIN_ROUTE, "get", test_principal(&["probe-reader"])),
        (
            TOKENS_ADMIN_ROUTE,
            "post",
            test_principal(&["tokens-reader"]),
        ),
        (TOKEN_ADMIN_ROUTE, "get", test_principal(&["probe-reader"])),
        (
            TOKEN_ADMIN_ROUTE,
            "delete",
            test_principal(&["tokens-reader"]),
        ),
        (
            TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
            "post",
            keyed_token_admin(&["tokens-reader"]),
        ),
        (
            TOKEN_ROTATE_ADMIN_ROUTE,
            "post",
            test_principal(&["tokens-reader"]),
        ),
    ] {
        let uri = on(path, &live_id);
        let verb = Method::from_bytes(method.to_ascii_uppercase().as_bytes()).expect("a method");
        let body = (path == TOKENS_ADMIN_ROUTE && verb == Method::POST)
            .then(|| json!({"scopes": []}).to_string());
        let key = token_key(10);
        let keys: &[&str] = if path == TOKEN_KEYED_REVOKE_ADMIN_ROUTE {
            &[key.as_str()]
        } else {
            &[]
        };
        let (status, body) = answer(
            &router,
            token_request(verb, &uri, Some(principal), body, keys),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        assert_token_answer(&document, path, method, status, &body, None);
        assert_is_example(&document, path, method, "403", &body);
    }
    let (status, body) = answer(
        &router,
        token_request(
            Method::POST,
            TOKENS_ADMIN_ROUTE,
            Some(keyed_token_admin(&["token-admin"])),
            Some(json!({"scopes": ["superadmin"]}).to_string()),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        body,
        json!({"error": "requested scopes exceed creator authority: superadmin"})
    );
    assert_token_answer(&document, TOKENS_ADMIN_ROUTE, "post", status, &body, None);
    let without_issuer = test_principal(&["superadmin"]);
    for (path, body, seed) in [
        (
            TOKENS_ADMIN_ROUTE,
            Some(json!({"scopes": []}).to_string()),
            11,
        ),
        (TOKEN_ROTATE_ADMIN_ROUTE, None, 12),
        (TOKEN_KEYED_REVOKE_ADMIN_ROUTE, None, 13),
    ] {
        let uri = on(path, &live_id);
        let key = token_key(seed);
        let (status, refused) = answer(
            &router,
            token_request(
                Method::POST,
                &uri,
                Some(without_issuer.clone()),
                body,
                &[&key],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "POST {uri}");
        assert_token_answer(&document, path, "post", status, &refused, None);
        assert_is_example(&document, path, "post", "403", &refused);
    }
    // The keyed revoke checks the caller before it reads the key, so a
    // caller without a canonical issuer is 403 whatever key it sends.
    for keys in [&[][..], &["not-a-uuid"][..]] {
        let uri = on(TOKEN_KEYED_REVOKE_ADMIN_ROUTE, &live_id);
        let (status, refused) = answer(
            &router,
            token_request(Method::POST, &uri, Some(without_issuer.clone()), None, keys),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "POST {uri} with {keys:?}");
        assert_eq!(refused, json!({"error": "forbidden"}), "POST {uri}");
    }
    // Create and rotate read the key first: a malformed key is 400 even
    // from a caller that could not own one.
    for (path, body) in [
        (TOKENS_ADMIN_ROUTE, Some(json!({"scopes": []}).to_string())),
        (TOKEN_ROTATE_ADMIN_ROUTE, None),
    ] {
        let uri = on(path, &live_id);
        let (status, refused) = answer(
            &router,
            token_request(
                Method::POST,
                &uri,
                Some(without_issuer.clone()),
                body,
                &["not-a-uuid"],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "POST {uri}");
        assert_eq!(refused, json!({"error": KEY_MALFORMED}), "POST {uri}");
    }
    // A gateway service token has no issuer but can own a key: its keyed
    // create and keyed revoke are honoured.
    let service_token = service_token_caller(&["superadmin"]);
    let create_key = token_key(50);
    let (status, created) = answer(
        &router,
        token_request(
            Method::POST,
            TOKENS_ADMIN_ROUTE,
            Some(service_token.clone()),
            Some(json!({"scopes": ["tokens-reader"]}).to_string()),
            &[&create_key],
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "keyed create by a service token"
    );
    assert_token_answer(
        &document,
        TOKENS_ADMIN_ROUTE,
        "post",
        status,
        &created,
        None,
    );
    let service_created = created["token"]["id"]
        .as_str()
        .expect("a created token has an ID")
        .to_owned();
    let revoke_key = token_key(51);
    let (status, revoked) = answer(
        &router,
        token_request(
            Method::POST,
            &on(TOKEN_KEYED_REVOKE_ADMIN_ROUTE, &service_created),
            Some(service_token),
            None,
            &[&revoke_key],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "keyed revoke by a service token");
    assert_token_answer(
        &document,
        TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
        "post",
        status,
        &revoked,
        None,
    );
    for (path, method, verb) in [
        (TOKENS_ADMIN_ROUTE, "post", Method::POST),
        (TOKEN_ADMIN_ROUTE, "delete", Method::DELETE),
    ] {
        let uri = on(path, &live_id);
        let body = (verb == Method::POST).then(|| json!({"scopes": []}).to_string());
        let (status, refused) = answer(
            &router,
            cookie_request(verb, &uri, admin.clone(), None, body),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        assert_eq!(refused, json!({"error": "csrf token missing or invalid"}));
        assert_token_answer(&document, path, method, status, &refused, None);
        assert!(
            documented_description(&document, path, method, "403")
                .contains("csrf token missing or invalid"),
            "{method} {path} 403"
        );
    }
    let (status, _) = answer(
        &router,
        cookie_request(
            Method::POST,
            TOKENS_ADMIN_ROUTE,
            admin.clone(),
            Some("token-openapi-csrf"),
            Some(json!({"scopes": []}).to_string()),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "a matching CSRF cookie and header pass to the handler"
    );

    // 404: no policy, no store, an unknown token.
    let without_policy =
        token_openapi_router(config::DEFAULT_ADMIN_PREFIX, &db, &policy, |config| {
            config.policy_file = None;
        });
    let storeless_db = TempDb::new("token-openapi-storeless");
    let storeless = token_openapi_router(
        config::DEFAULT_ADMIN_PREFIX,
        &storeless_db,
        &policy,
        |config| {
            config.service_token_sqlite_path = None;
        },
    );
    let not_found = documented_description(&document, TOKENS_ADMIN_ROUTE, "get", "404");
    for (app, uri, error) in [
        (
            &without_policy,
            TOKENS_ADMIN_ROUTE.to_owned(),
            "token API requires POLICY_FILE to be configured",
        ),
        (
            &storeless,
            TOKENS_ADMIN_ROUTE.to_owned(),
            "token API requires SERVICE_TOKEN_SQLITE_PATH to be configured",
        ),
        (
            &router,
            on(TOKEN_ADMIN_ROUTE, "token_unknown"),
            "service token was not found",
        ),
    ] {
        let (status, body) = answer(
            app,
            token_request(Method::GET, &uri, Some(admin.clone()), None, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "GET {uri}");
        assert_eq!(body, json!({ "error": error }), "GET {uri}");
        assert_token_answer(&document, TOKENS_ADMIN_ROUTE, "get", status, &body, None);
        assert!(not_found.contains(error), "the 404 should quote {error}");
    }
    let (_, body) = answer(
        &without_policy,
        token_request(
            Method::GET,
            TOKENS_ADMIN_ROUTE,
            Some(admin.clone()),
            None,
            &[],
        ),
    )
    .await;
    assert_is_example(&document, TOKENS_ADMIN_ROUTE, "get", "404", &body);

    // 400: list queries the handler refuses, and one the framework cannot
    // read.
    for (query, name) in [
        ("limit=0", "limit"),
        ("limit=x", "limit"),
        ("cursor=zz", "cursor"),
        ("cursor=", "cursor"),
    ] {
        let uri = format!("{TOKENS_ADMIN_ROUTE}?{query}");
        let (status, body) = answer(
            &router,
            token_request(Method::GET, &uri, Some(admin.clone()), None, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "GET {uri}");
        assert_eq!(
            body,
            json!({"error": format!("invalid query parameter: {name}")}),
            "GET {uri}"
        );
        assert_token_answer(&document, TOKENS_ADMIN_ROUTE, "get", status, &body, None);
        if query == "limit=0" {
            assert_is_example(&document, TOKENS_ADMIN_ROUTE, "get", "400", &body);
        }
    }
    let repeated = send(
        &router,
        token_request(
            Method::GET,
            &format!("{TOKENS_ADMIN_ROUTE}?limit=1&limit=2"),
            Some(admin.clone()),
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(repeated.status(), StatusCode::BAD_REQUEST);
    assert!(content_type(&repeated).starts_with("text/plain"));
    assert_eq!(
        documented_response(&document, TOKENS_ADMIN_ROUTE, "get", "400")["content"]["text/plain"]
            ["schema"],
        json!({"type": "string"})
    );

    // An `{id}` segment holding a percent-escape that is not UTF-8. With a
    // policy loaded, the policy stage refuses any percent-encoded path
    // before routing (`unsafe_path`); without one, the path extractor
    // refuses it in text/plain before the handler.
    for (path, method) in &TOKEN_OPERATIONS[2..] {
        let uri = on(path, "%FF");
        let verb = Method::from_bytes(method.to_ascii_uppercase().as_bytes()).expect("a method");
        let (status, refused) = answer(
            &router,
            token_request(verb.clone(), &uri, Some(admin.clone()), None, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        assert_token_answer(&document, path, method, status, &refused, None);
        assert_is_example(&document, path, method, "403", &refused);
        let description = document["paths"][path][method]["description"]
            .as_str()
            .unwrap_or_default();
        assert!(
            description.contains("percent-encoding") && description.contains("unsafe_path"),
            "{method} {path} should say a percent-encoded path is 403 unsafe_path"
        );
        let response = send(
            &without_policy,
            token_request(verb, &uri, Some(admin.clone()), None, &[]),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{method} {uri}");
        let content_type = content_type(&response);
        assert!(
            content_type.starts_with("text/plain"),
            "{method} {uri}: {content_type:?}"
        );
        let bad_request = documented_response(&document, path, method, "400");
        assert_eq!(
            bad_request["content"]["text/plain"]["schema"],
            json!({"type": "string"}),
            "{method} {path} 400"
        );
        assert!(
            bad_request["description"]
                .as_str()
                .unwrap_or_default()
                .contains("only without a POLICY_FILE"),
            "{method} {path} 400 should say when the framework answers it"
        );
    }

    // 400: create bodies the handler refuses.
    for (what, body, error, _) in refused_create_bodies() {
        let (status, refused) = answer(
            &router,
            token_request(
                Method::POST,
                TOKENS_ADMIN_ROUTE,
                Some(admin.clone()),
                Some(body.to_string()),
                &[],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{what}");
        let message = refused["error"].as_str().unwrap_or_default();
        assert!(message.starts_with(error), "{what}: {message}");
        assert_token_answer(
            &document,
            TOKENS_ADMIN_ROUTE,
            "post",
            status,
            &refused,
            None,
        );
        if what == "an unparsable expires_at" {
            assert_is_example(&document, TOKENS_ADMIN_ROUTE, "post", "400", &refused);
        }
    }

    // 400: malformed and repeated keys on the three keyed routes, and the
    // keyed revoke's own refusals.
    let repeated_key = token_key(14);
    for path in [
        TOKENS_ADMIN_ROUTE,
        TOKEN_ROTATE_ADMIN_ROUTE,
        TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
    ] {
        let uri = on(path, &live_id);
        let body = (path == TOKENS_ADMIN_ROUTE).then(|| json!({"scopes": []}).to_string());
        let mut cases: Vec<(Vec<&str>, &str)> = MALFORMED_KEYS
            .iter()
            .map(|key| (vec![*key], KEY_MALFORMED))
            .collect();
        cases.push((
            vec![repeated_key.as_str(), repeated_key.as_str()],
            KEY_REPEATED,
        ));
        for (keys, error) in cases {
            let (status, refused) = answer(
                &router,
                token_request(Method::POST, &uri, Some(admin.clone()), body.clone(), &keys),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "POST {uri} {keys:?}");
            assert_eq!(refused, json!({ "error": error }), "POST {uri} {keys:?}");
            assert_token_answer(&document, path, "post", status, &refused, None);
        }
    }
    let revoke_uri = on(TOKEN_KEYED_REVOKE_ADMIN_ROUTE, &live_id);
    let revoke_key = token_key(15);
    let mut conditional = token_request(
        Method::POST,
        &revoke_uri,
        Some(admin.clone()),
        None,
        &[&revoke_key],
    );
    conditional
        .headers_mut()
        .insert(header::IF_MATCH, "*".parse().expect("a header value"));
    for (what, request, error) in [
        (
            "no key",
            token_request(Method::POST, &revoke_uri, Some(admin.clone()), None, &[]),
            KEY_MALFORMED,
        ),
        (
            "a query",
            token_request(
                Method::POST,
                &format!("{revoke_uri}?a=1"),
                Some(admin.clone()),
                None,
                &[&revoke_key],
            ),
            "keyed service-token revocation accepts no query or conditional headers",
        ),
        (
            "If-Match",
            conditional,
            "keyed service-token revocation accepts no query or conditional headers",
        ),
        (
            "a body",
            token_request(
                Method::POST,
                &revoke_uri,
                Some(admin.clone()),
                Some("{}".to_owned()),
                &[&revoke_key],
            ),
            "keyed service-token revocation requires an empty body",
        ),
    ] {
        let (status, refused) = answer(&router, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{what}");
        assert_eq!(refused, json!({ "error": error }), "{what}");
        assert_token_answer(
            &document,
            TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
            "post",
            status,
            &refused,
            None,
        );
        if what == "no key" {
            assert_is_example(
                &document,
                TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
                "post",
                "400",
                &refused,
            );
        }
    }
    let (status, refused) = answer(
        &router,
        token_request(
            Method::DELETE,
            &on(TOKEN_ADMIN_ROUTE, &live_id),
            Some(admin.clone()),
            None,
            &[&token_key(16)],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_token_answer(
        &document,
        TOKEN_ADMIN_ROUTE,
        "delete",
        status,
        &refused,
        None,
    );
    assert_is_example(&document, TOKEN_ADMIN_ROUTE, "delete", "400", &refused);

    // 413: a create body over `max_body_size`.
    let max_body_size = test_config(Vec::new()).max_body_size;
    let oversized = format!("{}{}", json!({"scopes": []}), " ".repeat(max_body_size));
    let (status, refused) = answer(
        &router,
        token_request(
            Method::POST,
            TOKENS_ADMIN_ROUTE,
            Some(admin.clone()),
            Some(oversized),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_token_answer(
        &document,
        TOKENS_ADMIN_ROUTE,
        "post",
        status,
        &refused,
        None,
    );
    assert_is_example(&document, TOKENS_ADMIN_ROUTE, "post", "413", &refused);

    // 408: a keyed revoke whose body never finishes, in real time.
    let (stalled, polled) = stalled_body();
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(&revoke_uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer test-token")
        .header("idempotency-key", token_key(17))
        .body(stalled)
        .expect("the request builds");
    request.extensions_mut().insert(admin.clone());
    let started = std::time::Instant::now();
    let response = router
        .clone()
        .oneshot(request)
        .await
        .expect("the stalled request completes");
    let elapsed = started.elapsed();
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    polled.await.expect("the handler read the stalled body");
    assert!(
        elapsed >= Duration::from_secs(4) && elapsed < Duration::from_secs(30),
        "the keyed revoke waits about 5 s for its body: {elapsed:?}"
    );
    let timed_out = json_body(response).await;
    assert_token_answer(
        &document,
        TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
        "post",
        StatusCode::REQUEST_TIMEOUT,
        &timed_out,
        None,
    );
    assert_is_example(
        &document,
        TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
        "post",
        "408",
        &timed_out,
    );
    let (status, unrevoked) = answer(
        &router,
        token_request(
            Method::GET,
            &on(TOKEN_ADMIN_ROUTE, &live_id),
            Some(admin.clone()),
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        unrevoked.get("revoked_at").is_none(),
        "a timed-out keyed revoke revokes nothing"
    );

    // 409: rotating a revoked token, a fresh key for a revoked token, a key
    // another keyed change used, and a key bound to another request.
    let revoked_id = create_token(&router, &admin, &[]).await;
    let (status, _) = answer(
        &router,
        token_request(
            Method::DELETE,
            &on(TOKEN_ADMIN_ROUTE, &revoked_id),
            Some(admin.clone()),
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, refused) = answer(
        &router,
        token_request(
            Method::POST,
            &on(TOKEN_ROTATE_ADMIN_ROUTE, &revoked_id),
            Some(admin.clone()),
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        refused,
        json!({"error": "cannot rotate revoked service token"})
    );
    assert_token_answer(
        &document,
        TOKEN_ROTATE_ADMIN_ROUTE,
        "post",
        status,
        &refused,
        Some("AdminError"),
    );
    let issue_key = token_key(18);
    let (status, _) = answer(
        &router,
        token_request(
            Method::POST,
            TOKENS_ADMIN_ROUTE,
            Some(admin.clone()),
            Some(json!({"scopes": []}).to_string()),
            &[&issue_key],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    for (what, id, key) in [
        (
            "a fresh key for a revoked token",
            &revoked_id,
            token_key(19),
        ),
        ("a key a keyed issue used", &live_id, issue_key.clone()),
    ] {
        let (status, refused) = answer(
            &router,
            token_request(
                Method::POST,
                &on(TOKEN_KEYED_REVOKE_ADMIN_ROUTE, id),
                Some(admin.clone()),
                None,
                &[&key],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{what}");
        assert_token_answer(
            &document,
            TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
            "post",
            status,
            &refused,
            None,
        );
        assert_is_example(
            &document,
            TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
            "post",
            "409",
            &refused,
        );
    }
    let (status, refused) = answer(
        &router,
        token_request(
            Method::POST,
            TOKENS_ADMIN_ROUTE,
            Some(admin.clone()),
            Some(json!({"scopes": ["tokens-reader"]}).to_string()),
            &[&issue_key],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["reason"], json!("caller_operation_conflict"));
    assert_token_answer(
        &document,
        TOKENS_ADMIN_ROUTE,
        "post",
        status,
        &refused,
        Some("AdminReasonedError"),
    );
    let rotation_key = token_key(20);
    let other_id = create_token(&router, &admin, &[]).await;
    for (id, expected) in [
        (&live_id, StatusCode::OK),
        (&other_id, StatusCode::CONFLICT),
    ] {
        let (status, body) = answer(
            &router,
            token_request(
                Method::POST,
                &on(TOKEN_ROTATE_ADMIN_ROUTE, id),
                Some(admin.clone()),
                None,
                &[&rotation_key],
            ),
        )
        .await;
        assert_eq!(status, expected);
        if status == StatusCode::CONFLICT {
            assert_eq!(body["reason"], json!("caller_operation_conflict"));
            assert_token_answer(
                &document,
                TOKEN_ROTATE_ADMIN_ROUTE,
                "post",
                status,
                &body,
                Some("AdminReasonedError"),
            );
        }
    }
    let required_db = TempDb::new("token-openapi-required");
    let events = TempDb::new("token-openapi-required-events");
    let required = token_openapi_router(
        config::DEFAULT_ADMIN_PREFIX,
        &required_db,
        &policy,
        |config| keyed_token_required(config, &events),
    );
    let (status, refused) = answer(
        &required,
        token_request(
            Method::POST,
            TOKENS_ADMIN_ROUTE,
            Some(admin.clone()),
            Some(json!({"scopes": []}).to_string()),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["reason"], json!("authority_evidence_unsupported"));
    assert_token_answer(
        &document,
        TOKENS_ADMIN_ROUTE,
        "post",
        status,
        &refused,
        Some("AuthorityEvidenceUnsupported"),
    );

    // 405: every method the document does not list, sent with a bearer and
    // no key, so that neither the CSRF layer nor the key guard answers.
    for (path, refused_methods) in [
        (
            TOKENS_ADMIN_ROUTE,
            &[Method::PUT, Method::PATCH, Method::DELETE][..],
        ),
        (
            TOKEN_ADMIN_ROUTE,
            &[Method::POST, Method::PUT, Method::PATCH][..],
        ),
        (
            TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
            &[Method::GET, Method::PUT, Method::PATCH, Method::DELETE][..],
        ),
        (
            TOKEN_ROTATE_ADMIN_ROUTE,
            &[Method::GET, Method::PUT, Method::PATCH, Method::DELETE][..],
        ),
    ] {
        let uri = on(path, &live_id);
        for refused_method in refused_methods {
            let response =
                send_cluster_request(&router, refused_method.clone(), &uri, Some(admin.clone()))
                    .await;
            assert_eq!(
                response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{refused_method} {uri}"
            );
        }
    }

    // A cursor that decodes but whose timestamp does not parse: standalone
    // mode answers an empty page.
    let cursor = hex::encode(json!({"created_at": "x", "id": "token_x"}).to_string());
    let (status, page) = answer(
        &router,
        token_request(
            Method::GET,
            &format!("{TOKENS_ADMIN_ROUTE}?cursor={cursor}"),
            Some(admin.clone()),
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["tokens"], json!([]));
    assert_token_answer(&document, TOKENS_ADMIN_ROUTE, "get", status, &page, None);

    // A read ignores an Idempotency-Key.
    for uri in [
        TOKENS_ADMIN_ROUTE.to_owned(),
        on(TOKEN_ADMIN_ROUTE, &live_id),
    ] {
        let (status, _) = answer(
            &router,
            token_request(
                Method::GET,
                &uri,
                Some(admin.clone()),
                None,
                &[&token_key(21)],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "GET {uri} with a key");
    }

    // The faults this test cannot drive.
    let store_unavailable =
        json_body(service_unavailable("service-token store is unavailable")).await;
    assert_is_example(
        &document,
        TOKENS_ADMIN_ROUTE,
        "get",
        "503",
        &store_unavailable,
    );
    let store_failed = json_body(internal_server_error(
        "service-token store operation failed",
    ))
    .await;
    assert_is_example(&document, TOKENS_ADMIN_ROUTE, "get", "500", &store_failed);
    for (path, method) in TOKEN_OPERATIONS {
        assert_token_answer(
            &document,
            path,
            method,
            StatusCode::SERVICE_UNAVAILABLE,
            &store_unavailable,
            Some("AdminError"),
        );
        assert_token_answer(
            &document,
            path,
            method,
            StatusCode::INTERNAL_SERVER_ERROR,
            &store_failed,
            None,
        );
    }
    for message in [
        "the caller operation could not be bound",
        "the keyed change could not be admitted",
    ] {
        let defect = json_body(internal_server_error(message)).await;
        for path in [TOKENS_ADMIN_ROUTE, TOKEN_ROTATE_ADMIN_ROUTE] {
            assert_token_answer(
                &document,
                path,
                "post",
                StatusCode::INTERNAL_SERVER_ERROR,
                &defect,
                None,
            );
            assert!(
                documented_description(&document, path, "post", "500").contains(message),
                "POST {path} 500 should quote {message}"
            );
        }
    }
    for message in [
        "the caller operation could not be read",
        "service-token state is unavailable",
    ] {
        let unavailable = json_body(service_unavailable(message)).await;
        for path in [TOKENS_ADMIN_ROUTE, TOKEN_ROTATE_ADMIN_ROUTE] {
            assert_token_answer(
                &document,
                path,
                "post",
                StatusCode::SERVICE_UNAVAILABLE,
                &unavailable,
                Some("AdminError"),
            );
            assert!(
                documented_description(&document, path, "post", "503").contains(message),
                "POST {path} 503 should quote {message}"
            );
        }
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
        let roster =
            operation_refused(&storage::compatibility::OperationRefusal::RosterUnavailable);
        assert_eq!(roster.status(), StatusCode::SERVICE_UNAVAILABLE);
        let roster = json_body(roster).await;
        for path in [TOKENS_ADMIN_ROUTE, TOKEN_ROTATE_ADMIN_ROUTE] {
            assert_token_answer(
                &document,
                path,
                "post",
                StatusCode::CONFLICT,
                &lacking,
                Some("AdminReasonedError"),
            );
            assert_token_answer(
                &document,
                path,
                "post",
                StatusCode::SERVICE_UNAVAILABLE,
                &roster,
                Some("AdminReasonedError"),
            );
        }
    }
}

/// The create body schema refuses what the handler refuses, except two
/// bounds the document states in prose; it accepts what the handler
/// accepts; the key pattern accepts a key the handler honours and refuses
/// every malformed one; and the request members are exactly the DTO's.
#[tokio::test]
async fn the_admin_openapi_token_request_schemas_match_what_the_handlers_accept() {
    let document = admin_openapi_document();
    let request_schema = admin_openapi_validator(&document, "CreateServiceTokenRequest");
    let scopes_description = document["components"]["schemas"]["CreateServiceTokenRequest"]
        ["properties"]["scopes"]["description"]
        .as_str()
        .expect("scopes description")
        .to_owned();
    let expires_description = document["components"]["schemas"]["CreateServiceTokenRequest"]
        ["properties"]["expires_at"]["description"]
        .as_str()
        .expect("expires_at description")
        .to_owned();
    let db = TempDb::new("token-openapi-requests");
    let policy = token_openapi_policy();
    let router = token_openapi_router(config::DEFAULT_ADMIN_PREFIX, &db, &policy, |_| {});
    // A wildcard creator, so that delegation refuses nothing.
    let admin = keyed_token_admin(&["superadmin"]);

    for (what, body, error, schema_refuses) in refused_create_bodies() {
        let (status, cache_control, refused) = token_exchange(
            &router,
            token_request(
                Method::POST,
                TOKENS_ADMIN_ROUTE,
                Some(admin.clone()),
                Some(body.to_string()),
                &[],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{what}");
        // An error carries no secret, and is not to be stored either.
        assert_eq!(cache_control.as_deref(), Some("no-store"), "{what}");
        assert_token_cache_control(&document, TOKENS_ADMIN_ROUTE, "post", status, None);
        assert!(
            refused["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with(error),
            "{what}"
        );
        assert_eq!(
            request_schema.is_valid(&body),
            !schema_refuses,
            "{what}: the schema should {} it",
            if schema_refuses { "refuse" } else { "accept" }
        );
        if !schema_refuses {
            // A bound the schema cannot express is stated in prose.
            let stated = if error == "service-token scopes out of bounds: " {
                scopes_description.contains("256 bytes in UTF-8")
                    && scopes_description.contains(error)
            } else {
                scopes_description.contains("65,536") && scopes_description.contains(error)
                    || expires_description.contains(error)
            };
            assert!(stated, "{what}: the document should state {error}");
        }
    }

    for (what, body) in [
        ("an empty scope list", json!({"scopes": []})),
        (
            "a null expires_at",
            json!({"scopes": ["tokens-reader"], "expires_at": null}),
        ),
        ("256 one-byte scopes", json!({ "scopes": vec!["a"; 256] })),
        ("one 256-byte scope", json!({ "scopes": ["a".repeat(256)] })),
    ] {
        assert!(
            request_schema.is_valid(&body),
            "{what}: the schema accepts it"
        );
        let (status, _) = answer(
            &router,
            token_request(
                Method::POST,
                TOKENS_ADMIN_ROUTE,
                Some(admin.clone()),
                Some(body.to_string()),
                &[],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{what}");
    }

    for name in ["TokenIdempotencyKey", "TokenRevokeIdempotencyKey"] {
        let key = jsonschema::validator_for(&document["components"]["parameters"][name]["schema"])
            .unwrap_or_else(|error| panic!("{name} should compile: {error}"));
        for seed in [0, 1, 200, 255] {
            assert!(key.is_valid(&json!(token_key(seed))), "{name} {seed}");
        }
        for malformed in MALFORMED_KEYS {
            assert!(!key.is_valid(&json!(malformed)), "{name} {malformed}");
        }
    }

    assert_eq!(
        schema_property_names(&document, "CreateServiceTokenRequest"),
        create_request_member_names()
    );
}

/// Every body the token routes send validates against what the document
/// says of it, and the closed schemas name exactly the members the DTOs
/// serialize.
#[tokio::test]
async fn the_admin_openapi_token_schemas_accept_every_body_the_routes_send() {
    let document = admin_openapi_document();
    let schemas = &document["components"]["schemas"];
    for schema_name in TOKEN_FAMILY_SCHEMAS {
        assert!(
            schemas.get(schema_name).is_some(),
            "{schema_name} is missing"
        );
    }
    let db = TempDb::new("token-openapi-bodies");
    let policy = token_openapi_policy();
    let router = token_openapi_router(config::DEFAULT_ADMIN_PREFIX, &db, &policy, |_| {});
    let admin = keyed_token_admin(&["superadmin"]);
    let request_schema = admin_openapi_validator(&document, "CreateServiceTokenRequest");
    let record_schema = admin_openapi_validator(&document, "ServiceTokenRecord");
    // Bodies that may carry the secret, and bodies that must not.
    let mut secret_bodies = Vec::new();
    let mut other_bodies = Vec::new();
    let mut records = Vec::new();

    // Create, with and without an expiry: each carries the secret, so each
    // is not to be stored.
    let mut created_ids = Vec::new();
    for request in [
        json!({"name": "Nightly export", "scopes": ["tokens-reader"], "expires_at": "2999-01-01T00:00:00Z"}),
        json!({"scopes": ["tokens-reader"]}),
    ] {
        assert!(request_schema.is_valid(&request));
        let (status, cache_control, created) = token_exchange(
            &router,
            token_request(
                Method::POST,
                TOKENS_ADMIN_ROUTE,
                Some(admin.clone()),
                Some(request.to_string()),
                &[],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            cache_control.as_deref(),
            Some("no-store"),
            "the 201 carries the secret and is not to be stored"
        );
        assert_token_cache_control(
            &document,
            TOKENS_ADMIN_ROUTE,
            "post",
            status,
            cache_control.as_deref(),
        );
        assert_token_answer(
            &document,
            TOKENS_ADMIN_ROUTE,
            "post",
            status,
            &created,
            None,
        );
        created_ids.push(created["token"]["id"].as_str().expect("an ID").to_owned());
        records.push(created["token"].clone());
        secret_bodies.push(created);
    }
    assert!(
        records[0].get("expires_at").is_some() && records[1].get("expires_at").is_none(),
        "an expiry is shown when set and omitted when not"
    );

    // List, a first page of one with a cursor, then the page it names. The
    // answers that carry no secret are no-store by the admin API's own rule,
    // not by their handler's.
    let (status, cache_control, page) = token_exchange(
        &router,
        token_request(
            Method::GET,
            TOKENS_ADMIN_ROUTE,
            Some(admin.clone()),
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        cache_control.as_deref(),
        Some("no-store"),
        "the list is not to be stored"
    );
    assert_token_cache_control(&document, TOKENS_ADMIN_ROUTE, "get", status, None);
    assert_token_answer(&document, TOKENS_ADMIN_ROUTE, "get", status, &page, None);
    assert_eq!(page["next_cursor"], Value::Null);
    other_bodies.push(page);
    let (status, cache_control, first) = token_exchange(
        &router,
        token_request(
            Method::GET,
            &format!("{TOKENS_ADMIN_ROUTE}?limit=1"),
            Some(admin.clone()),
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        cache_control.as_deref(),
        Some("no-store"),
        "a first page is not to be stored"
    );
    assert_token_cache_control(&document, TOKENS_ADMIN_ROUTE, "get", status, None);
    assert_token_answer(&document, TOKENS_ADMIN_ROUTE, "get", status, &first, None);
    let cursor = first["next_cursor"]
        .as_str()
        .expect("a first page of one has a cursor")
        .to_owned();
    let (status, cache_control, second) = token_exchange(
        &router,
        token_request(
            Method::GET,
            &format!("{TOKENS_ADMIN_ROUTE}?limit=1&cursor={cursor}"),
            Some(admin.clone()),
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        cache_control.as_deref(),
        Some("no-store"),
        "a later page is not to be stored"
    );
    assert_token_cache_control(&document, TOKENS_ADMIN_ROUTE, "get", status, None);
    assert_token_answer(&document, TOKENS_ADMIN_ROUTE, "get", status, &second, None);
    assert_eq!(second["tokens"].as_array().map(Vec::len), Some(1));
    other_bodies.push(first);
    other_bodies.push(second);

    // Get, after the token was verified as a bearer is, so that it shows
    // when it was last used.
    let store = auth::tokens::SqliteTokenStore::open(&db.path).expect("the token store opens");
    let plaintext = secret_bodies[1]["plaintext_token"]
        .as_str()
        .expect("the 201 carries the secret")
        .to_owned();
    assert!(matches!(
        auth::tokens::TokenStore::verify(&store, &plaintext),
        Ok(auth::tokens::TokenVerification::Valid(_))
    ));
    let (status, cache_control, used) = token_exchange(
        &router,
        token_request(
            Method::GET,
            &on(TOKEN_ADMIN_ROUTE, &created_ids[1]),
            Some(admin.clone()),
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        cache_control.as_deref(),
        Some("no-store"),
        "a record is not to be stored"
    );
    assert_token_cache_control(&document, TOKEN_ADMIN_ROUTE, "get", status, None);
    assert_token_answer(&document, TOKEN_ADMIN_ROUTE, "get", status, &used, None);
    assert!(used.get("last_used_at").is_some(), "the token was used");
    records.push(used.clone());
    other_bodies.push(used);

    // DELETE revokes.
    let (status, cache_control, deleted) = token_exchange(
        &router,
        token_request(
            Method::DELETE,
            &on(TOKEN_ADMIN_ROUTE, &created_ids[1]),
            Some(admin.clone()),
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        cache_control.as_deref(),
        Some("no-store"),
        "DELETE is not to be stored"
    );
    assert_token_cache_control(&document, TOKEN_ADMIN_ROUTE, "delete", status, None);
    assert_token_answer(
        &document,
        TOKEN_ADMIN_ROUTE,
        "delete",
        status,
        &deleted,
        None,
    );
    assert!(deleted.get("revoked_at").is_some(), "the token is revoked");
    records.push(deleted.clone());
    other_bodies.push(deleted);

    // A keyed issue and its retry: the retry is a receipt, never the
    // secret, and is not to be stored.
    let issue_key = token_key(30);
    let issue = json!({"scopes": ["tokens-reader"]}).to_string();
    let mut issued_id = String::new();
    for attempt in 0..2 {
        let (status, cache_control, body) = token_exchange(
            &router,
            token_request(
                Method::POST,
                TOKENS_ADMIN_ROUTE,
                Some(admin.clone()),
                Some(issue.clone()),
                &[&issue_key],
            ),
        )
        .await;
        assert_token_cache_control(
            &document,
            TOKENS_ADMIN_ROUTE,
            "post",
            status,
            cache_control.as_deref(),
        );
        if attempt == 0 {
            assert_eq!(status, StatusCode::CREATED);
            assert_eq!(
                cache_control.as_deref(),
                Some("no-store"),
                "the keyed 201 carries the secret and is not to be stored"
            );
            assert_token_answer(&document, TOKENS_ADMIN_ROUTE, "post", status, &body, None);
            issued_id = body["token"]["id"].as_str().expect("an ID").to_owned();
            records.push(body["token"].clone());
            secret_bodies.push(body);
        } else {
            assert_eq!(status, StatusCode::OK);
            assert_eq!(cache_control.as_deref(), Some("no-store"));
            assert_token_answer(&document, TOKENS_ADMIN_ROUTE, "post", status, &body, None);
            assert_eq!(body["secret_returned"], json!(false));
            assert_eq!(body["operation"], json!("service_token.issue"));
            assert_eq!(body["resource_id"], json!(issued_id));
            other_bodies.push(body);
        }
    }

    // An unkeyed rotation carries the new secret, so it is not to be stored.
    let (status, cache_control, rotated) = token_exchange(
        &router,
        token_request(
            Method::POST,
            &on(TOKEN_ROTATE_ADMIN_ROUTE, &created_ids[0]),
            Some(admin.clone()),
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        cache_control.as_deref(),
        Some("no-store"),
        "the unkeyed rotation carries the secret and is not to be stored"
    );
    assert_token_cache_control(
        &document,
        TOKEN_ROTATE_ADMIN_ROUTE,
        "post",
        status,
        cache_control.as_deref(),
    );
    assert_token_answer(
        &document,
        TOKEN_ROTATE_ADMIN_ROUTE,
        "post",
        status,
        &rotated,
        Some("CreatedServiceToken"),
    );
    records.push(rotated["token"].clone());
    secret_bodies.push(rotated);

    // A keyed rotation and its retry. Only the committed rotation carries
    // the new secret; it and the retry's receipt are both not to be stored.
    let rotation_key = token_key(31);
    for attempt in 0..2 {
        let (status, cache_control, body) = token_exchange(
            &router,
            token_request(
                Method::POST,
                &on(TOKEN_ROTATE_ADMIN_ROUTE, &created_ids[0]),
                Some(admin.clone()),
                None,
                &[&rotation_key],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_token_cache_control(
            &document,
            TOKEN_ROTATE_ADMIN_ROUTE,
            "post",
            status,
            cache_control.as_deref(),
        );
        if attempt == 0 {
            assert_eq!(
                cache_control.as_deref(),
                Some("no-store"),
                "the committed rotation carries the secret and is not to be stored"
            );
            assert_token_answer(
                &document,
                TOKEN_ROTATE_ADMIN_ROUTE,
                "post",
                status,
                &body,
                Some("CreatedServiceToken"),
            );
            records.push(body["token"].clone());
            secret_bodies.push(body);
        } else {
            assert_eq!(cache_control.as_deref(), Some("no-store"));
            assert_token_answer(
                &document,
                TOKEN_ROTATE_ADMIN_ROUTE,
                "post",
                status,
                &body,
                Some("ServiceTokenOperationReceipt"),
            );
            assert_eq!(body["secret_returned"], json!(false));
            assert_eq!(body["operation"], json!("service_token.rotate"));
            assert_eq!(body["resource_id"], json!(created_ids[0]));
            other_bodies.push(body);
        }
    }

    // A keyed revoke and its retry answer the same body.
    let revoke_key = token_key(32);
    let mut receipts = Vec::new();
    for _ in 0..2 {
        let (status, cache_control, body) = token_exchange(
            &router,
            token_request(
                Method::POST,
                &on(TOKEN_KEYED_REVOKE_ADMIN_ROUTE, &issued_id),
                Some(admin.clone()),
                None,
                &[&revoke_key],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            cache_control.as_deref(),
            Some("no-store"),
            "a keyed revoke is not to be stored"
        );
        assert_token_cache_control(
            &document,
            TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
            "post",
            status,
            None,
        );
        assert_token_answer(
            &document,
            TOKEN_KEYED_REVOKE_ADMIN_ROUTE,
            "post",
            status,
            &body,
            None,
        );
        receipts.push(body);
    }
    assert_eq!(receipts[0], receipts[1], "a retry answers the same body");
    other_bodies.extend(receipts);

    // Rotating the revoked token is refused.
    let (status, cache_control, refused) = token_exchange(
        &router,
        token_request(
            Method::POST,
            &on(TOKEN_ROTATE_ADMIN_ROUTE, &issued_id),
            Some(admin.clone()),
            None,
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        cache_control.as_deref(),
        Some("no-store"),
        "an error is not to be stored"
    );
    assert_token_cache_control(&document, TOKEN_ROTATE_ADMIN_ROUTE, "post", status, None);
    other_bodies.push(refused);

    // The secret is in the create 201 and the committed rotation only.
    let secrets: Vec<String> = secret_bodies
        .iter()
        .map(|body| {
            body["plaintext_token"]
                .as_str()
                .expect("a 201 or committed rotation carries the secret")
                .to_owned()
        })
        .collect();
    for (index, body) in other_bodies.iter().enumerate() {
        assert!(
            !holds_member(body, "plaintext_token"),
            "body {index} names plaintext_token"
        );
        let text = body.to_string();
        assert!(
            secrets.iter().all(|secret| !text.contains(secret.as_str())),
            "body {index} carries a secret"
        );
    }

    // Every optional member is shown absent and present.
    for (schema_name, member) in TOKEN_OPTIONAL_MEMBERS {
        let required: Vec<&str> = schemas[schema_name]["required"]
            .as_array()
            .expect("required")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(!required.contains(&member), "{schema_name}.{member}");
        if schema_name == "ServiceTokenRecord" {
            for record in &records {
                assert!(record_schema.is_valid(record));
            }
            assert!(
                records.iter().any(|record| record.get(member).is_some()),
                "{member} is shown present"
            );
            assert!(
                records.iter().any(|record| record.get(member).is_none()),
                "{member} is shown absent"
            );
        }
    }

    // A member the schemas do not name is refused at every level.
    let created_validator = admin_openapi_validator(&document, "CreatedServiceToken");
    let page_validator = admin_openapi_validator(&document, "ServiceTokenPage");
    let mut extra = secret_bodies[0].clone();
    extra["unexpected"] = json!(1);
    assert!(!created_validator.is_valid(&extra), "a top-level member");
    let mut extra = secret_bodies[0].clone();
    extra["token"]["unexpected"] = json!(1);
    assert!(!created_validator.is_valid(&extra), "a member inside token");
    let mut extra = other_bodies[0].clone();
    extra["tokens"][0]["unexpected"] = json!(1);
    assert!(!page_validator.is_valid(&extra), "a member inside tokens/0");

    // The closed schemas name exactly what the DTOs serialize.
    for (schema_name, members) in [
        ("ServiceTokenRecord", token_record_member_names()),
        ("ServiceTokenPage", token_page_member_names()),
        ("CreatedServiceToken", created_token_member_names()),
        ("ServiceTokenOperationReceipt", token_receipt_member_names()),
    ] {
        assert_eq!(
            schema_property_names(&document, schema_name),
            members,
            "{schema_name}"
        );
    }
    assert_eq!(
        schemas["ServiceTokenOperationReceipt"]["properties"]["operation"]["enum"],
        json!(keyed_token_operation_codes())
    );

    // Numeric members, typed by the compiler.
    let numeric_fields: Vec<(&str, &str, NumericType)> = vec![
        (
            "ServiceTokenOperationReceipt",
            "revision",
            numeric(
                |receipt: &authority_events::caller_operation::OperationReceipt| &receipt.revision,
            ),
        ),
        (
            "PayloadTooLarge",
            "max_body_size",
            numeric(|config: &config::Config| &config.max_body_size),
        ),
    ];
    let mut numeric_properties = BTreeSet::new();
    for schema_name in TOKEN_FAMILY_SCHEMAS {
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
}
