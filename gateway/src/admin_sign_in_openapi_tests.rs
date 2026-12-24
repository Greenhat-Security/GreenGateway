//! The admin OpenAPI document's sign-in operations (issue #242, PR 12):
//! `GET /v1{ADMIN_PREFIX}/auth/login`, `GET`/`POST .../auth/callback`,
//! `POST .../auth/session`, `POST .../auth/logout` and `GET .../auth/config`. The ledger and the
//! document's own shape are held in `admin_openapi_tests.rs`; the tests below
//! hold what the document claims about these routes.
use super::admin_identity_app_tests::UnavailablePendingLoginBackend;
use super::admin_openapi_tests::{
    admin_openapi_document, admin_openapi_validator, UNAUTHENTICATED_OPERATIONS,
};
use super::cluster_app_tests::{numeric, resolve_local_ref, schema_types, NumericType};
use super::*;
use axum::body::to_bytes;
use std::collections::BTreeSet;
use std::env::VarError;

/// Every component schema this family adds.
pub(super) const SIGN_IN_FAMILY_SCHEMAS: [&str; 5] = [
    "AdminSignInConfig",
    "AdminSessionOffer",
    "AdminSignInCompletionRequest",
    "AdminSignInBearerCompletion",
    "AdminSessionIssued",
];

/// The five paths this family documents, spelled with `ADMIN_PREFIX=/admin`.
const SIGN_IN_FAMILY_PATHS: [&str; 5] = [
    "/v1/admin/auth/login",
    "/v1/admin/auth/callback",
    "/v1/admin/auth/session",
    "/v1/admin/auth/logout",
    "/v1/admin/auth/config",
];

/// The documents' spelling of the admin API prefix.
const DOCUMENTED_API_PREFIX: &str = "/v1/admin";

/// The six sign-in operations, as `(path, method, operation)`.
fn sign_in_operations(document: &Value) -> Vec<(String, String, &Value)> {
    let mut found = Vec::new();
    for (path, item) in document["paths"].as_object().expect("paths") {
        for (method, operation) in item.as_object().expect("a path item") {
            let operation_id = operation["operationId"].as_str().unwrap_or_default();
            if UNAUTHENTICATED_OPERATIONS.contains(&operation_id) {
                found.push((path.clone(), method.clone(), operation));
            }
        }
    }
    found
}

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

/// Every `example` or `examples` value in `value` and in every local
/// component it references, transitively, each with where it was found.
fn examples_in<'a>(
    document: &'a Value,
    value: &'a Value,
    at: &str,
    seen: &mut BTreeSet<String>,
    found: &mut Vec<(String, &'a Value)>,
) {
    match value {
        Value::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                examples_in(document, child, &format!("{at}/{index}"), seen, found);
            }
        }
        Value::Object(object) => {
            if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
                if let Some(pointer) = reference.strip_prefix('#') {
                    if seen.insert(reference.to_owned()) {
                        let resolved = document
                            .pointer(pointer)
                            .unwrap_or_else(|| panic!("{reference} does not resolve"));
                        examples_in(document, resolved, reference, seen, found);
                    }
                }
            }
            for (key, child) in object {
                let child_at = format!("{at}/{key}");
                if key == "example" || key == "examples" {
                    found.push((child_at, child));
                } else {
                    examples_in(document, child, &child_at, seen, found);
                }
            }
        }
        _ => {}
    }
}

/// The example values in `value`, its references followed.
fn examples_under<'a>(document: &'a Value, value: &'a Value, at: &str) -> Vec<(String, &'a Value)> {
    let mut found = Vec::new();
    examples_in(document, value, at, &mut BTreeSet::new(), &mut found);
    found
}

/// The length of the longest run of `text`'s characters that `accept` holds.
fn longest_run(text: &str, accept: impl Fn(char) -> bool) -> usize {
    let mut longest = 0;
    let mut current = 0;
    for character in text.chars() {
        if accept(character) {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    longest
}

/// An example string must not look like a JWT, a code, a state, a nonce,
/// a cookie value, an address or a URL. The message names where it is, not
/// what it holds.
fn check_sign_in_example_string(text: &str, at: &str) -> Result<(), String> {
    if text.contains("eyJ") {
        return Err(format!("{at} holds a JWT-shaped value"));
    }
    if text.contains('@') || text.contains("http") {
        return Err(format!("{at} names an address or a URL"));
    }
    if longest_run(text, |character| character.is_ascii_hexdigit()) >= 32 {
        return Err(format!("{at} holds a run of 32 or more hex characters"));
    }
    if longest_run(text, |character| {
        character.is_ascii_alphanumeric() || character == '-' || character == '_'
    }) >= 43
    {
        return Err(format!(
            "{at} holds a run of 43 or more base64url characters"
        ));
    }
    Ok(())
}

/// Checks the examples of the six sign-in operations and of the components
/// they reference: the credential-bearing completion 200, the request body,
/// the query parameters and every response header show no example, and no
/// example string is credential-shaped.
fn check_sign_in_examples(document: &Value) -> Result<(), String> {
    let operations = sign_in_operations(document);
    if operations.len() != UNAUTHENTICATED_OPERATIONS.len() {
        return Err(format!(
            "the document has {} of the {} sign-in operations",
            operations.len(),
            UNAUTHENTICATED_OPERATIONS.len()
        ));
    }
    for (path, method, operation) in operations {
        let at = format!("{method} {path}");
        let mut unexampled = Vec::new();
        if let Some(parameters) = operation.get("parameters") {
            unexampled.push((format!("{at} parameters"), parameters));
        }
        if let Some(body) = operation.get("requestBody") {
            unexampled.push((format!("{at} requestBody"), body));
        }
        let responses = operation["responses"]
            .as_object()
            .ok_or_else(|| format!("{at} has no responses"))?;
        for (status, response) in responses {
            let resolved = match response["$ref"].as_str() {
                Some(reference) => document
                    .pointer(reference.trim_start_matches('#'))
                    .ok_or_else(|| format!("{reference} does not resolve"))?,
                None => response,
            };
            if let Some(headers) = resolved.get("headers") {
                unexampled.push((format!("{at} {status} headers"), headers));
            }
            if operation["operationId"] == "completeAdminSignIn" && status == "200" {
                unexampled.push((format!("{at} {status}"), resolved));
            }
        }
        for (part, value) in unexampled {
            if let Some((found, _)) = examples_under(document, value, &part).first() {
                return Err(format!("{part} shows an example at {found}"));
            }
        }
        for (found, example) in examples_under(document, operation, &at) {
            let mut strings = Vec::new();
            strings_in(example, &found, &mut strings);
            for (string_at, text) in strings {
                check_sign_in_example_string(text, &string_at)?;
            }
        }
    }
    Ok(())
}

#[test]
fn the_admin_openapi_sign_in_examples_carry_no_credential() {
    let document = admin_openapi_document();
    if let Err(problem) = check_sign_in_examples(&document) {
        panic!("{problem}");
    }

    // The config example is the family's one example of a 200 body, and it
    // holds no value a browser would keep secret.
    let config_example =
        "/paths/~1v1~1admin~1auth~1config/get/responses/200/content/application~1json/example";
    assert!(
        document.pointer(config_example).is_some(),
        "the config 200 shows its example"
    );

    // Credential-shaped values are built here from short fragments, so no
    // such literal reaches the source.
    let jwt_shaped = format!("{}{}.{}", "ey", "J0", "x".repeat(12));
    let hex_run = "ab".repeat(16);
    let base64url_run = format!("{}{}", "Q".repeat(40), "_-9");
    let address = format!("{}{}{}", "operator", '@', "example.test");
    let url = format!("{}{}", "http", "s://admin.example.test");
    for leaked in [&jwt_shaped, &hex_run, &base64url_run, &address, &url] {
        let mut copy = document.clone();
        *copy
            .pointer_mut(&format!("{config_example}/admin_session/login_url"))
            .expect("the config example has a login_url") = json!(leaked);
        assert!(
            check_sign_in_examples(&copy).is_err(),
            "a credential-shaped config example is refused"
        );
    }
    let mut referenced = document.clone();
    referenced["components"]["responses"]["SignInUnavailable"]["content"]["application/json"]
        ["example"]["error"] = json!(jwt_shaped);
    assert!(
        check_sign_in_examples(&referenced).is_err(),
        "a credential-shaped example in a referenced component is refused"
    );

    // The credential-bearing parts show no example at all.
    let completion = "/paths/~1v1~1admin~1auth~1callback/post";
    for (part, example) in [
        (
            "/responses/200/content/application~1json",
            json!({"access_token": "redacted"}),
        ),
        (
            "/requestBody/content/application~1json",
            json!({"code": "redacted", "state": "redacted"}),
        ),
    ] {
        let mut copy = document.clone();
        copy.pointer_mut(&format!("{completion}{part}"))
            .and_then(Value::as_object_mut)
            .unwrap_or_else(|| panic!("{completion}{part} should be an object"))
            .insert("example".to_owned(), example);
        assert!(
            check_sign_in_examples(&copy).is_err(),
            "an example at {part} is refused"
        );
    }
    let callback_query = "/paths/~1v1~1admin~1auth~1callback/get/parameters/0";
    let mut query_example = document.clone();
    query_example
        .pointer_mut(callback_query)
        .and_then(Value::as_object_mut)
        .expect("the callback has a query parameter")
        .insert("example".to_owned(), json!("redacted"));
    assert!(
        check_sign_in_examples(&query_example).is_err(),
        "an example of a query parameter is refused"
    );
    let login_location = "/paths/~1v1~1admin~1auth~1login/get/responses/302/headers/Location";
    let mut location_example = document.clone();
    location_example
        .pointer_mut(login_location)
        .and_then(Value::as_object_mut)
        .expect("the login 302 has a Location header")
        .insert("example".to_owned(), json!("/admin/"));
    assert!(
        check_sign_in_examples(&location_example).is_err(),
        "an example of a Location is refused"
    );

    // The rules themselves, on single strings.
    assert!(check_sign_in_example_string("standalone_memory", "storage").is_ok());
    assert!(check_sign_in_example_string("/v1/admin/auth/login", "url path").is_ok());
    assert!(check_sign_in_example_string(&"f".repeat(31), "short hex").is_ok());
    assert!(check_sign_in_example_string(&"q".repeat(42), "short run").is_ok());
}

/// The admin API path `documented` (spelled with `/v1/admin`) under
/// `ADMIN_PREFIX=prefix`.
fn under_prefix(documented: &str, prefix: &str) -> String {
    let suffix = documented
        .strip_prefix(DOCUMENTED_API_PREFIX)
        .unwrap_or_else(|| panic!("{documented} is not under {DOCUMENTED_API_PREFIX}"));
    format!("/v1{prefix}{suffix}")
}

#[test]
fn the_admin_openapi_sign_in_operations_are_exactly_the_exempt_routes() {
    let document = admin_openapi_document();
    let prefix = "/operations";
    let provider = r#"[{"name":"primary","type":"jwt","audience":"greengateway","issuer":"https://issuer.example.test","client_id":"admin-ui","client_secret":"generated-fixture-placeholder","redirect_uri":"https://management.example.test/v1/operations/auth/callback"}]"#;
    // The real compiler, not a fixture's hand-pushed exempt lists.
    let config = crate::config::Config::from_env_vars(|name| match name {
        "ADMIN_LOGIN_PROVIDER" => Ok("primary".to_owned()),
        "AUTH_PROVIDERS" => Ok(provider.to_owned()),
        "ADMIN_PREFIX" => Ok(prefix.to_owned()),
        "ADMIN_SESSION_MODE" => Ok("standalone_memory".to_owned()),
        _ => Err(VarError::NotPresent),
    })
    .expect("a session-mode configuration should parse");

    let documented_sign_in: BTreeSet<&str> = sign_in_operations(&document)
        .into_iter()
        .map(|(path, _, _)| {
            SIGN_IN_FAMILY_PATHS
                .into_iter()
                .find(|known| *known == path)
                .unwrap_or_else(|| panic!("{path} is not a sign-in path"))
        })
        .collect();
    assert_eq!(
        documented_sign_in,
        BTreeSet::from(SIGN_IN_FAMILY_PATHS),
        "the sign-in operations are on exactly the five sign-in paths"
    );

    // "In a list" is the auth layer's matching, not string equality.
    let in_list = |path: &str, list: &[String]| {
        list.iter()
            .any(|entry| gateway_config::path_match::exempt_path_matches(path, entry))
    };
    for documented in document["paths"].as_object().expect("paths").keys() {
        let path = under_prefix(documented, prefix);
        let sign_in = SIGN_IN_FAMILY_PATHS.contains(&documented.as_str());
        assert_eq!(
            in_list(&path, &config.auth_exempt_paths),
            sign_in,
            "{path} should be auth-exempt exactly when it is a sign-in path"
        );
        assert_eq!(
            in_list(&path, &config.rbac_exempt_paths),
            sign_in,
            "{path} should be RBAC-exempt exactly when it is a sign-in path"
        );
        assert!(
            !in_list(&path, &config.csrf_exempt_paths),
            "{path} should not be CSRF-exempt"
        );
    }
}

/// Each sign-in operation as `(documented path, method, documented
/// statuses)`: the routes `admin_auth_router` mounts in a session mode.
const SIGN_IN_ROUTES: [(&str, &str, &[&str]); 6] = [
    (LOGIN, "get", &["302", "500", "503"]),
    (CALLBACK, "get", &["302", "400", "500"]),
    (
        CALLBACK,
        "post",
        &["200", "400", "401", "403", "422", "500", "503"],
    ),
    (SESSION, "post", &["200", "400", "401", "403", "503"]),
    (LOGOUT, "post", &["204", "400", "403", "500", "503"]),
    (CONFIG, "get", &["200"]),
];

const LOGIN: &str = "/v1/admin/auth/login";
const CALLBACK: &str = "/v1/admin/auth/callback";
const SESSION: &str = "/v1/admin/auth/session";
const LOGOUT: &str = "/v1/admin/auth/logout";
const CONFIG: &str = "/v1/admin/auth/config";

/// The origin of the session apps' https redirect_uri.
const SESSION_ORIGIN: &str = "https://management.example.test";
/// The origin of `admin_oidc_login_config`'s http redirect_uri.
const LOGIN_ORIGIN: &str = "http://gateway.example.test";
/// ADMIN_SESSION_TTL_SECS of the session apps.
const SESSION_TTL_SECS: u64 = 60;
const CSRF_COOKIE: &str = "csrf_token";
const CSRF_HEADER: &str = "x-csrf-token";
const FIXTURE_CODE: &str = "generated-fixture-code";
/// A bearer credential nothing verifies on the exempt sign-in paths.
const BEARER: &str = "Bearer probe";

/// The cookies as the document states them, values as placeholders.
const BINDING_SET: &str =
    "<name>=<value>; Path=/; HttpOnly; SameSite=Lax; Max-Age=<ADMIN_LOGIN_PENDING_TTL_SECS>";
const BINDING_CLEARED: &str = "<name>=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0";
const SECURE_APPENDED: &str = "with `; Secure` appended when the redirect_uri is https";
const CSRF_MINTED: &str = "<CSRF_COOKIE_NAME>=<value>; Path=/; SameSite=Lax; Secure";
const CSRF_RESET: &str =
    "<CSRF_COOKIE_NAME>=<value>; Path=/; SameSite=Lax; Secure; Max-Age=<ADMIN_SESSION_TTL_SECS>";
const SESSION_SET: &str = "__Host-ggw-admin-session-<16>=<value>; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=<ADMIN_SESSION_TTL_SECS>";
const SESSION_EXPIRED: &str =
    "__Host-ggw-admin-session-<16>=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0";

/// One answer of the router, read whole.
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: axum::body::Bytes,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(name)
            .map(|value| value.to_str().expect("a visible header value"))
    }

    fn content_type(&self) -> String {
        self.header("content-type")
            .unwrap_or_default()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("the body should be JSON")
    }

    /// The `error` member of a JSON body, or the text of any other body.
    fn error(&self) -> String {
        match serde_json::from_slice::<Value>(&self.body) {
            Ok(body) => body["error"].as_str().unwrap_or_default().to_owned(),
            Err(_) => String::from_utf8_lossy(&self.body).into_owned(),
        }
    }

    fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().expect("a visible cookie").to_owned())
            .collect()
    }

    fn location(&self) -> String {
        self.header("location")
            .expect("the answer should carry a Location")
            .to_owned()
    }
}

async fn send(router: &Router, request: Request<Body>) -> Answer {
    let response = router
        .clone()
        .oneshot(request)
        .await
        .expect("the router answers");
    let (parts, body) = response.into_parts();
    Answer {
        status: parts.status,
        headers: parts.headers,
        body: to_bytes(body, usize::MAX)
            .await
            .expect("the body is readable"),
    }
}

fn get(uri: &str, cookies: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    if let Some(cookies) = cookies {
        builder = builder.header(header::COOKIE, cookies);
    }
    builder.body(Body::empty()).expect("a GET request")
}

/// A POST with `headers`; a non-empty body is sent as JSON.
fn post(uri: &str, headers: &[(&str, &str)], body: &str) -> Request<Body> {
    let mut builder = Request::builder().method(Method::POST).uri(uri);
    if !body.is_empty() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder
        .body(Body::from(body.to_owned()))
        .expect("a POST request")
}

fn with_header(mut request: Request<Body>, name: &'static str, value: &str) -> Request<Body> {
    request
        .headers_mut()
        .insert(name, value.parse().expect("a header value"));
    request
}

/// The cookie named `name` among `cookies`, whole.
fn cookie_named<'a>(cookies: &'a [String], name: &str) -> Option<&'a str> {
    cookies
        .iter()
        .find(|cookie| cookie.split_once('=').map(|(found, _)| found) == Some(name))
        .map(String::as_str)
}

/// A `Set-Cookie` value's `name=value` pair.
fn cookie_pair(cookie: &str) -> &str {
    cookie.split(';').next().expect("a cookie pair")
}

/// A `Set-Cookie` value's value.
fn cookie_value(cookie: &str) -> &str {
    cookie_pair(cookie)
        .split_once('=')
        .map(|(_, value)| value)
        .expect("a cookie value")
}

fn is_base64url(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .chars()
            .all(|character| matches!(character, '0'..='9' | 'a'..='f'))
}

/// Asserts that `description` states the cookie as `documented` and that
/// `cookie`'s attributes are the documented ones, with `fills` put in for
/// their placeholders and `appended` added. Only attributes are printed.
fn assert_cookie(
    description: &str,
    documented: &str,
    cookie: &str,
    fills: &[(&str, String)],
    appended: &str,
    what: &str,
) {
    assert!(
        description.contains(documented),
        "the document should state {what} as {documented}"
    );
    let (_, documented_attributes) = documented
        .split_once("; ")
        .expect("a documented cookie has attributes");
    let mut expected = documented_attributes.to_owned();
    for (placeholder, value) in fills {
        expected = expected.replace(placeholder, value);
    }
    expected.push_str(appended);
    let attributes = cookie
        .split_once("; ")
        .map(|(_, attributes)| attributes)
        .unwrap_or_default();
    assert_eq!(attributes, expected, "{what}'s attributes");
}

/// A validator for one schema of the document, the components alongside.
fn schema_validator(document: &Value, schema: &Value) -> jsonschema::Validator {
    let wrapper = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "allOf": [schema],
        "components": document["components"],
    });
    jsonschema::validator_for(&wrapper).expect("the schema should compile")
}

/// Asserts `body` matches; the message names where, never the body.
fn assert_matches(validator: &jsonschema::Validator, body: &Value, what: &str) {
    let problems: Vec<String> = validator
        .iter_errors(body)
        .map(|error| error.instance_path().to_string())
        .collect();
    assert!(
        problems.is_empty(),
        "{what} does not match the document at {problems:?}"
    );
}

/// The operation's documented response for `status`, its `$ref` followed.
fn documented_response<'a>(
    document: &'a Value,
    path: &str,
    method: &str,
    status: &str,
) -> &'a Value {
    let response = document["paths"][path][method]["responses"]
        .get(status)
        .unwrap_or_else(|| panic!("{method} {path} does not document {status}"));
    resolve_local_ref(document, response)
}

fn set_cookie_description(document: &Value, path: &str, method: &str, status: &str) -> String {
    documented_response(document, path, method, status)["headers"]["Set-Cookie"]["description"]
        .as_str()
        .unwrap_or_else(|| panic!("{method} {path} {status} should describe Set-Cookie"))
        .to_owned()
}

/// Checks `answer` against the documented response for its status: the
/// status is listed, a body is one of the listed media types and matches
/// its schema, and no body comes where none is documented. Returns the JSON
/// body, if any.
fn check_answer(
    document: &Value,
    path: &str,
    method: &str,
    answer: &Answer,
    what: &str,
) -> Option<Value> {
    let response = documented_response(document, path, method, answer.status.as_str());
    let Some(content) = response.get("content") else {
        assert!(answer.body.is_empty(), "{what}: no body is documented");
        return None;
    };
    let media_type = answer.content_type();
    let media = content
        .get(&media_type)
        .unwrap_or_else(|| panic!("{what}: {media_type:?} is not documented"));
    if media_type == "application/json" {
        let body = answer.json();
        assert_matches(&schema_validator(document, &media["schema"]), &body, what);
        Some(body)
    } else {
        assert_eq!(media_type, "text/plain", "{what}");
        assert!(std::str::from_utf8(&answer.body).is_ok(), "{what}");
        None
    }
}

/// A gateway with the admin sign-in routes.
struct SignInApp {
    router: Router,
    admin_prefix: &'static str,
    origin: &'static str,
    https: bool,
    login_ttl_secs: u64,
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: MockOidcTokenEndpoint,
}

/// One started sign-in: the binding cookie's pair and the CSRF cookie's
/// value the login set, and the login's state and nonce.
struct Login {
    binding: String,
    csrf: String,
    state: String,
    nonce: String,
}

impl Login {
    fn cookies(&self) -> String {
        format!("{}; {CSRF_COOKIE}={}", self.binding, self.csrf)
    }
}

/// The http login-only app is `admin_oidc_login_config` (ADMIN_PREFIX
/// `/admin`, no session mode). The session app copies
/// admin_session_app_tests.rs's: an https redirect_uri, `standalone_memory`,
/// a 60-second session and the five sign-in paths exempt. A JWKS serves
/// the fixture keys, so the access token passes the gateway's validator.
async fn sign_in_app(
    admin_prefix: &'static str,
    session: bool,
    unavailable_store: bool,
) -> SignInApp {
    let jwks_addr = spawn_test_jwks_server().await;
    let token_endpoint = spawn_mock_oidc_token_endpoint(Ipv4Addr::new(127, 0, 0, 2), None).await;
    let oidc = spawn_mock_oidc_discovery_endpoint(Some(token_endpoint.url.clone()));
    token_endpoint.set_access_token(signed_token_with_issuer(
        "admin-operator",
        &["admin"],
        &oidc.issuer,
    ));
    let mut config = admin_oidc_login_config(&oidc.issuer);
    config.auth_providers[0].jwks_url =
        Some(format!("http://127.0.0.1:{}/jwks.json", jwks_addr.port()));
    config.egress_deny_private_ips = false;
    let origin = if session {
        config.admin_prefix = admin_prefix.to_owned();
        config.admin_session = Some(auth::admin_session::AdminSessionConfig {
            storage: auth::admin_session::AdminSessionStorage::StandaloneMemory,
            ttl: Duration::from_secs(SESSION_TTL_SECS),
            idle_timeout: Duration::from_secs(SESSION_TTL_SECS),
            max_entries: 8,
        });
        config.auth_providers[0].redirect_uri =
            Some(format!("{SESSION_ORIGIN}/v1{admin_prefix}/auth/callback"));
        config.gateway_public_url = Some("https://public.example.test/mcp".to_owned());
        for route in ["login", "callback", "session", "logout", "config"] {
            let path = format!("/v1{admin_prefix}/auth/{route}");
            config.auth_exempt_paths.push(path.clone());
            config.rbac_exempt_paths.push(path);
        }
        SESSION_ORIGIN
    } else {
        assert_eq!(admin_prefix, "/admin", "the login-only app's prefix");
        LOGIN_ORIGIN
    };
    let login_ttl_secs = config.admin_login_pending_ttl_secs;
    let overrides = if unavailable_store {
        GatewayAppBuildOverrides {
            pending_login_backend: Some(Arc::new(UnavailablePendingLoginBackend)),
            ..GatewayAppBuildOverrides::default()
        }
    } else {
        GatewayAppBuildOverrides::default()
    };
    let apps = gateway_app_with_process_started_at_and_overrides(
        config,
        PrometheusBuilder::new().build_recorder().handle(),
        test_audit_log(),
        test_audit_event_sender(),
        Instant::now(),
        overrides,
    )
    .expect("the sign-in app should build");
    let GatewayApp::Unified(router) = apps.http else {
        panic!("the sign-in app should be unified");
    };
    let issuer = oidc.issuer.clone();
    let authorization_endpoint = oidc.authorization_endpoint.clone();
    oidc.finish();
    SignInApp {
        router,
        admin_prefix,
        origin,
        https: session,
        login_ttl_secs,
        issuer,
        authorization_endpoint,
        token_endpoint,
    }
}

impl SignInApp {
    fn uri(&self, route: &str) -> String {
        format!("/v1{}/auth/{route}", self.admin_prefix)
    }

    /// The first 16 lowercase hex characters of SHA-256 of ADMIN_PREFIX.
    fn digest(&self) -> String {
        hex::encode(Sha256::digest(self.admin_prefix.as_bytes()))[..16].to_owned()
    }

    fn binding_name(&self) -> String {
        let name = format!("ggw-admin-login-{}", self.digest());
        if self.https {
            format!("__Host-{name}")
        } else {
            name
        }
    }

    fn session_name(&self) -> String {
        format!("__Host-ggw-admin-session-{}", self.digest())
    }

    fn secure_suffix(&self) -> &'static str {
        if self.https {
            "; Secure"
        } else {
            ""
        }
    }

    /// Starts a sign-in with no cookie, and arms the fake provider with an
    /// ID token for its nonce.
    async fn log_in(&self) -> (Login, Answer) {
        let answer = send(&self.router, get(&self.uri("login"), None)).await;
        assert_eq!(answer.status, StatusCode::FOUND, "the login redirects");
        let cookies = answer.set_cookies();
        let binding = cookie_pair(
            cookie_named(&cookies, &self.binding_name()).expect("the login sets the binding"),
        )
        .to_owned();
        let csrf = cookie_value(
            cookie_named(&cookies, CSRF_COOKIE).expect("the login sets the CSRF cookie"),
        )
        .to_owned();
        let query = url_query_pairs(&Url::parse(&answer.location()).expect("an absolute URL"));
        let login = Login {
            binding,
            csrf,
            state: query["state"].clone(),
            nonce: query["nonce"].clone(),
        };
        self.token_endpoint.set_id_token(signed_admin_id_token(
            &self.issuer,
            "admin-ui",
            &login.nonce,
        ));
        (login, answer)
    }

    /// A completion carrying the login's cookies, its CSRF header and the
    /// redirect_uri's Origin.
    fn complete(&self, login: &Login, body: &str) -> Request<Body> {
        post(
            &self.uri("callback"),
            &[
                ("cookie", &login.cookies()),
                (CSRF_HEADER, &login.csrf),
                ("origin", self.origin),
            ],
            body,
        )
    }

    /// A token exchange carrying the login's CSRF pair and the Origin.
    fn exchange(&self, login: &Login, authorization: &str) -> Request<Body> {
        with_header(
            post(
                &self.uri("session"),
                &[
                    ("cookie", &login.cookies()),
                    (CSRF_HEADER, &login.csrf),
                    ("origin", self.origin),
                ],
                "{}",
            ),
            "authorization",
            authorization,
        )
    }

    /// A logout carrying `cookies`, the CSRF header and the Origin.
    fn log_out(&self, cookies: &str, csrf: &str) -> Request<Body> {
        post(
            &self.uri("logout"),
            &[
                ("cookie", cookies),
                (CSRF_HEADER, csrf),
                ("origin", self.origin),
            ],
            "",
        )
    }
}

fn completion_body(login: &Login, mode: Option<&str>) -> String {
    let mut body = json!({"code": FIXTURE_CODE, "state": login.state});
    if let Some(mode) = mode {
        body["mode"] = json!(mode);
    }
    body.to_string()
}

/// What a case's body must be.
enum Shape {
    Empty,
    Text,
    /// Exactly this JSON body.
    Json(Value),
    /// A JSON body the schema accepts.
    Valid,
}

/// One request the router answered, with what the document says of it.
struct Case {
    label: String,
    path: &'static str,
    method: &'static str,
    status: StatusCode,
    shape: Shape,
    /// The exact Location, prefix substituted.
    location: Option<String>,
    /// For a completion: the binding cookie's name, whether the answer
    /// clears it, and the `; Secure` it then carries.
    clears: Option<(String, bool, &'static str)>,
    /// Answered by a layer in front of the handlers (the CSRF layer's 403,
    /// the Idempotency-Key 400).
    outside_handler: bool,
    /// For a GET: whether the request carried a CSRF cookie, so the CSRF
    /// layer mints none.
    sent_csrf: bool,
    answer: Answer,
}

fn case(
    label: impl Into<String>,
    path: &'static str,
    method: &'static str,
    status: StatusCode,
    shape: Shape,
    answer: Answer,
) -> Case {
    Case {
        label: label.into(),
        path,
        method,
        status,
        shape,
        location: None,
        clears: None,
        outside_handler: false,
        sent_csrf: false,
        answer,
    }
}

impl Case {
    fn redirects(mut self, location: String) -> Self {
        self.location = Some(location);
        self
    }

    fn clears(mut self, app: &SignInApp, cleared: bool) -> Self {
        self.clears = Some((app.binding_name(), cleared, app.secure_suffix()));
        self
    }

    fn outside(mut self) -> Self {
        self.outside_handler = true;
        self
    }

    fn sends_csrf(mut self) -> Self {
        self.sent_csrf = true;
        self
    }
}

/// Every answer tests 2 and 3 hold: the GETs without a credential, the
/// callback's redirect shapes, and each refusal and success of the two
/// POSTs, on the http login-only app, the https session app (`/ops`) and
/// an app whose login state store is unavailable.
async fn sign_in_cases(document: &Value) -> Vec<Case> {
    let error = |text: &str| Shape::Json(json!({ "error": text }));
    let key_refusal = document
        .pointer(
            "/components/responses/SignInIdempotencyKeyUnsupported/content/application~1json/example",
        )
        .cloned()
        .expect("the Idempotency-Key refusal shows its body");
    let key = crate::auth::tokens::test_revoke_operation_id(9).to_string();
    let mut cases = Vec::new();
    let http = sign_in_app("/admin", false, false).await;
    let session = sign_in_app("/ops", true, false).await;

    // The GETs without any cookie or credential.
    for app in [&http, &session] {
        let answer = send(&app.router, get(&app.uri("login"), None)).await;
        cases.push(case(
            "login",
            LOGIN,
            "get",
            StatusCode::FOUND,
            Shape::Empty,
            answer,
        ));
        let answer = send(&app.router, get(&app.uri("callback"), None)).await;
        cases.push(
            case(
                "callback without parameters",
                CALLBACK,
                "get",
                StatusCode::FOUND,
                Shape::Empty,
                answer,
            )
            .redirects(format!(
                "{}/#/auth/error?error=missing_code",
                app.admin_prefix
            )),
        );
        let repeated = format!("{}?code=a&code=b", app.uri("callback"));
        let answer = send(&app.router, get(&repeated, None)).await;
        cases.push(case(
            "a repeated code",
            CALLBACK,
            "get",
            StatusCode::BAD_REQUEST,
            Shape::Text,
            answer,
        ));
    }
    let answer = send(&session.router, get(&session.uri("config"), None)).await;
    cases.push(case(
        "config",
        CONFIG,
        "get",
        StatusCode::OK,
        Shape::Valid,
        answer,
    ));

    // The callback's redirect shapes, from a browser that started a login.
    for app in [&http, &session] {
        let (login, _) = app.log_in().await;
        let cookies = login.cookies();
        for (label, query, reason) in [
            ("a provider error", "?error=x", "provider_error"),
            ("a missing code", "?state=s", "missing_code"),
            ("a missing state", "?code=c", "invalid_state"),
            (
                "an unbound state",
                "?code=c&state=unbound-fixture-state",
                "invalid_state",
            ),
        ] {
            let uri = format!("{}{query}", app.uri("callback"));
            let answer = send(&app.router, get(&uri, Some(&cookies))).await;
            cases.push(
                case(
                    label,
                    CALLBACK,
                    "get",
                    StatusCode::FOUND,
                    Shape::Empty,
                    answer,
                )
                .redirects(format!("{}/#/auth/error?error={reason}", app.admin_prefix))
                .sends_csrf(),
            );
        }
        let uri = format!(
            "{}?code=%20generated%20fixture%20code%20&state={}",
            app.uri("callback"),
            login.state
        );
        let answer = send(&app.router, get(&uri, Some(&cookies))).await;
        cases.push(
            case(
                "a bound callback",
                CALLBACK,
                "get",
                StatusCode::FOUND,
                Shape::Empty,
                answer,
            )
            .redirects(format!(
                "{}/#/auth/complete?code=generated+fixture+code&state={}",
                app.admin_prefix, login.state
            ))
            .sends_csrf(),
        );
    }

    // Completion refusals before the code exchange, then a bearer
    // completion and its repetition, on the login-only app.
    let (login, _) = http.log_in().await;
    let refusals = [
        (
            "cookie mode without a session mode",
            completion_body(&login, Some("cookie")),
            StatusCode::BAD_REQUEST,
            error("cookie_session_unavailable"),
        ),
        (
            "a code over 8192 bytes",
            json!({"code": "c".repeat(8193), "state": login.state}).to_string(),
            StatusCode::BAD_REQUEST,
            error("invalid_state"),
        ),
        (
            "a body that is not JSON",
            "{".to_owned(),
            StatusCode::BAD_REQUEST,
            Shape::Text,
        ),
        (
            "an empty object",
            "{}".to_owned(),
            StatusCode::UNPROCESSABLE_ENTITY,
            Shape::Text,
        ),
        (
            "an unknown member",
            json!({"code": FIXTURE_CODE, "state": login.state, "unexpected": 1}).to_string(),
            StatusCode::UNPROCESSABLE_ENTITY,
            Shape::Text,
        ),
        (
            "an unknown mode",
            completion_body(&login, Some("x")),
            StatusCode::UNPROCESSABLE_ENTITY,
            Shape::Text,
        ),
    ];
    for (label, body, status, shape) in refusals {
        let answer = send(&http.router, http.complete(&login, &body)).await;
        cases.push(case(label, CALLBACK, "post", status, shape, answer).clears(&http, false));
    }
    let bearer_body = completion_body(&login, None);
    let answer = send(
        &http.router,
        post(
            &http.uri("callback"),
            &[("cookie", &login.binding), ("origin", http.origin)],
            &bearer_body,
        ),
    )
    .await;
    cases.push(
        case(
            "a completion without a CSRF pair or a bearer",
            CALLBACK,
            "post",
            StatusCode::FORBIDDEN,
            error("csrf token missing or invalid"),
            answer,
        )
        .clears(&http, false)
        .outside(),
    );
    let wrong_origin = with_header(
        http.complete(&login, &bearer_body),
        "origin",
        "https://other.example.test",
    );
    let answer = send(&http.router, wrong_origin).await;
    cases.push(
        case(
            "a completion from another origin",
            CALLBACK,
            "post",
            StatusCode::FORBIDDEN,
            error("invalid_origin"),
            answer,
        )
        .clears(&http, false),
    );
    let keyed = with_header(http.complete(&login, &bearer_body), "idempotency-key", &key);
    let answer = send(&http.router, keyed).await;
    cases.push(
        case(
            "a completion with an Idempotency-Key",
            CALLBACK,
            "post",
            StatusCode::BAD_REQUEST,
            Shape::Json(key_refusal.clone()),
            answer,
        )
        .clears(&http, false)
        .outside(),
    );
    let answer = send(&http.router, http.complete(&login, &bearer_body)).await;
    cases.push(
        case(
            "a bearer completion",
            CALLBACK,
            "post",
            StatusCode::OK,
            Shape::Valid,
            answer,
        )
        .clears(&http, true),
    );
    let answer = send(&http.router, http.complete(&login, &bearer_body)).await;
    cases.push(
        case(
            "a repeated completion",
            CALLBACK,
            "post",
            StatusCode::BAD_REQUEST,
            error("invalid_state"),
            answer,
        )
        .clears(&http, true),
    );

    // The session app: the cookie-mode and logout refusals, the logout
    // that withdraws an attempt, the completion it makes fail, and a
    // cookie-mode sign-in.
    let (login, _) = session.log_in().await;
    let answer = send(
        &session.router,
        post(
            &session.uri("callback"),
            &[
                ("cookie", &login.binding),
                ("origin", session.origin),
                ("authorization", BEARER),
            ],
            &completion_body(&login, Some("cookie")),
        ),
    )
    .await;
    cases.push(
        case(
            "cookie mode with a bearer and no CSRF pair",
            CALLBACK,
            "post",
            StatusCode::FORBIDDEN,
            error("invalid_origin_or_csrf"),
            answer,
        )
        .clears(&session, false),
    );
    let answer = send(
        &session.router,
        post(
            &session.uri("logout"),
            &[("origin", session.origin), ("authorization", BEARER)],
            "",
        ),
    )
    .await;
    cases.push(case(
        "a logout with a bearer and no CSRF pair",
        LOGOUT,
        "post",
        StatusCode::FORBIDDEN,
        error("invalid_origin_or_csrf"),
        answer,
    ));
    let answer = send(
        &session.router,
        post(&session.uri("logout"), &[("origin", session.origin)], ""),
    )
    .await;
    cases.push(
        case(
            "a logout without a CSRF pair or a bearer",
            LOGOUT,
            "post",
            StatusCode::FORBIDDEN,
            error("csrf token missing or invalid"),
            answer,
        )
        .outside(),
    );
    let keyed = with_header(
        session.log_out(&login.cookies(), &login.csrf),
        "idempotency-key",
        &key,
    );
    let answer = send(&session.router, keyed).await;
    cases.push(
        case(
            "a logout with an Idempotency-Key",
            LOGOUT,
            "post",
            StatusCode::BAD_REQUEST,
            Shape::Json(key_refusal.clone()),
            answer,
        )
        .outside(),
    );
    let answer = send(
        &session.router,
        session.log_out(&login.cookies(), &login.csrf),
    )
    .await;
    cases.push(case(
        "a logout that withdraws the attempt",
        LOGOUT,
        "post",
        StatusCode::NO_CONTENT,
        Shape::Empty,
        answer,
    ));
    let answer = send(
        &session.router,
        session.complete(&login, &completion_body(&login, Some("cookie"))),
    )
    .await;
    cases.push(
        case(
            "a cookie-mode completion of a withdrawn attempt",
            CALLBACK,
            "post",
            StatusCode::UNAUTHORIZED,
            error("unauthorized"),
            answer,
        )
        .clears(&session, true),
    );
    let (login, _) = session.log_in().await;
    let answer = send(
        &session.router,
        session.complete(&login, &completion_body(&login, Some("cookie"))),
    )
    .await;
    cases.push(
        case(
            "a cookie-mode completion",
            CALLBACK,
            "post",
            StatusCode::OK,
            Shape::Valid,
            answer,
        )
        .clears(&session, true),
    );

    // The token exchange: a good token, one no provider accepts, one without
    // the CSRF pair, and one with an Idempotency-Key.
    let bearer = format!(
        "Bearer {}",
        signed_token_with_issuer("admin-operator", &["admin"], &session.issuer)
    );
    let answer = send(&session.router, session.exchange(&login, &bearer)).await;
    cases.push(case(
        "a token exchange",
        SESSION,
        "post",
        StatusCode::OK,
        Shape::Valid,
        answer,
    ));
    let answer = send(&session.router, session.exchange(&login, BEARER)).await;
    cases.push(case(
        "an exchange of a refused token",
        SESSION,
        "post",
        StatusCode::UNAUTHORIZED,
        error("unauthorized"),
        answer,
    ));
    let answer = send(
        &session.router,
        post(
            &session.uri("session"),
            &[("origin", session.origin), ("authorization", &bearer)],
            "{}",
        ),
    )
    .await;
    cases.push(case(
        "a token exchange without the CSRF pair",
        SESSION,
        "post",
        StatusCode::FORBIDDEN,
        error("invalid_origin_or_csrf"),
        answer,
    ));
    let keyed = with_header(session.exchange(&login, &bearer), "idempotency-key", &key);
    let answer = send(&session.router, keyed).await;
    cases.push(
        case(
            "a token exchange with an Idempotency-Key",
            SESSION,
            "post",
            StatusCode::BAD_REQUEST,
            Shape::Json(key_refusal),
            answer,
        )
        .outside(),
    );

    // A login state store that cannot be consulted.
    let unavailable = sign_in_app("/admin", false, true).await;
    let answer = send(&unavailable.router, get(&unavailable.uri("login"), None)).await;
    cases.push(case(
        "a login with the state store unavailable",
        LOGIN,
        "get",
        StatusCode::SERVICE_UNAVAILABLE,
        error("login state store is unavailable"),
        answer,
    ));
    cases
}

/// The names `AdminAuthCallbackParams` reads. The destructuring is
/// exhaustive, so a parameter the handler gains fails to compile here.
fn callback_query_names() -> BTreeSet<String> {
    let crate::api_contracts::AdminAuthCallbackParams {
        code: _,
        state: _,
        error: _,
    } = crate::api_contracts::AdminAuthCallbackParams {
        code: None,
        state: None,
        error: None,
    };
    ["code", "state", "error"].map(str::to_owned).into()
}

/// The members `AdminAuthCompletionParams` reads, exhaustively.
fn completion_request_members() -> BTreeSet<String> {
    let crate::api_contracts::AdminAuthCompletionParams {
        code: _,
        state: _,
        mode: _,
    } = crate::api_contracts::AdminAuthCompletionParams {
        code: String::new(),
        state: String::new(),
        mode: crate::api_contracts::AdminAuthCompletionMode::default(),
    };
    ["code", "state", "mode"].map(str::to_owned).into()
}

fn completion_mode_name(mode: &crate::api_contracts::AdminAuthCompletionMode) -> &'static str {
    match mode {
        crate::api_contracts::AdminAuthCompletionMode::Bearer => "bearer",
        crate::api_contracts::AdminAuthCompletionMode::Cookie => "cookie",
    }
}

fn session_storage_name(storage: auth::admin_session::AdminSessionStorage) -> &'static str {
    match storage {
        auth::admin_session::AdminSessionStorage::StandaloneMemory
        | auth::admin_session::AdminSessionStorage::ClusterPostgres => storage.as_str(),
    }
}

/// The members `AdminSessionCapabilities` serializes; the destructuring is
/// exhaustive.
fn session_offer_members() -> BTreeSet<String> {
    let offer = crate::api_contracts::AdminSessionCapabilities {
        storage: "standalone_memory",
        completion_mode: "cookie",
        login_url: Some(String::new()),
        completion_url: Some(String::new()),
        token_url: String::new(),
        logout_url: String::new(),
        max_age_seconds: 0,
    };
    let crate::api_contracts::AdminSessionCapabilities {
        storage: _,
        completion_mode: _,
        login_url: _,
        completion_url: _,
        token_url: _,
        logout_url: _,
        max_age_seconds: _,
    } = offer.clone();
    serde_json::to_value(offer)
        .expect("the offer serializes")
        .as_object()
        .expect("an object")
        .keys()
        .cloned()
        .collect()
}

fn schema_property_names(document: &Value, schema_name: &str) -> BTreeSet<String> {
    document["components"]["schemas"][schema_name]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{schema_name} has properties"))
        .keys()
        .cloned()
        .collect()
}

fn app_router(config: config::Config) -> Router {
    app(
        config,
        PrometheusBuilder::new().build_recorder().handle(),
        test_audit_log(),
        test_audit_event_sender(),
    )
    .expect("the app should build")
}

/// The document's paths are spelled with `ADMIN_PREFIX=/admin`. Under
/// `/ops` the same paths, `/v1/admin` replaced, serve each sign-in
/// operation, and the default spelling serves none of them.
#[tokio::test]
async fn admin_openapi_sign_in_paths_follow_a_custom_admin_prefix() {
    let document = admin_openapi_document();
    let app = sign_in_app("/ops", true, false).await;
    assert_eq!(app.uri("login"), under_prefix(LOGIN, "/ops"));

    let config = send(&app.router, get(&app.uri("config"), None)).await;
    assert_eq!(config.status, StatusCode::OK);
    let body = check_answer(&document, CONFIG, "get", &config, "config").expect("a JSON body");
    assert_eq!(body["admin_session"]["login_url"], app.uri("login"));
    assert_eq!(body["admin_session"]["completion_url"], app.uri("callback"));
    assert_eq!(body["admin_session"]["token_url"], app.uri("session"));
    assert_eq!(body["admin_session"]["logout_url"], app.uri("logout"));

    let (login, answer) = app.log_in().await;
    check_answer(&document, LOGIN, "get", &answer, "login");

    let callback = format!(
        "{}?code={FIXTURE_CODE}&state={}",
        app.uri("callback"),
        login.state
    );
    let answer = send(&app.router, get(&callback, Some(&login.cookies()))).await;
    assert_eq!(answer.status, StatusCode::FOUND);
    assert!(
        answer.location().starts_with("/ops/#/auth/complete?"),
        "the callback forwards to the admin UI under /ops"
    );
    check_answer(&document, CALLBACK, "get", &answer, "callback");

    let completion = send(
        &app.router,
        app.complete(&login, &completion_body(&login, Some("cookie"))),
    )
    .await;
    assert_eq!(completion.status, StatusCode::OK);
    check_answer(&document, CALLBACK, "post", &completion, "completion");
    let session = cookie_pair(
        cookie_named(&completion.set_cookies(), &app.session_name()).expect("a session cookie"),
    )
    .to_owned();

    let logout = send(
        &app.router,
        app.log_out(&format!("{}; {session}", login.cookies()), &login.csrf),
    )
    .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    check_answer(&document, LOGOUT, "post", &logout, "logout");

    // The default spelling serves none of them.
    let (login, _) = app.log_in().await;
    for (path, method) in [
        (LOGIN, "get"),
        (CALLBACK, "get"),
        (CALLBACK, "post"),
        (SESSION, "post"),
        (LOGOUT, "post"),
        (CONFIG, "get"),
    ] {
        let request = if method == "get" {
            get(path, Some(&login.cookies()))
        } else {
            post(
                path,
                &[
                    ("cookie", &login.cookies()),
                    (CSRF_HEADER, &login.csrf),
                    ("origin", app.origin),
                ],
                &completion_body(&login, Some("cookie")),
            )
        };
        let answer = send(&app.router, request).await;
        assert!(
            !answer.status.is_success() && answer.status != StatusCode::FOUND,
            "{method} {path} should not be served under /ops, got {}",
            answer.status
        );
    }
}

#[tokio::test]
async fn the_admin_openapi_sign_in_operations_match_the_router() {
    let document = admin_openapi_document();

    // The documented operations are exactly the routes, with exactly
    // the statuses the handlers and the layers in front of them answer.
    let documented: BTreeSet<(String, String)> = sign_in_operations(&document)
        .into_iter()
        .map(|(path, method, _)| (path, method))
        .collect();
    let routes: BTreeSet<(String, String)> = SIGN_IN_ROUTES
        .iter()
        .map(|(path, method, _)| ((*path).to_owned(), (*method).to_owned()))
        .collect();
    assert_eq!(documented, routes);
    for (path, method, statuses) in SIGN_IN_ROUTES {
        let listed: BTreeSet<&str> = document["paths"][path][method]["responses"]
            .as_object()
            .expect("responses")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            listed,
            statuses.iter().copied().collect(),
            "{method} {path}"
        );
    }

    // The callback's query parameters are exactly what the handler reads.
    let parameters = document["paths"][CALLBACK]["get"]["parameters"]
        .as_array()
        .expect("the callback has parameters");
    let mut names = BTreeSet::new();
    for parameter in parameters {
        assert_eq!(parameter["in"], "query");
        assert_eq!(parameter["required"], false);
        assert_eq!(parameter["schema"], json!({"type": "string"}));
        names.insert(parameter["name"].as_str().expect("a name").to_owned());
    }
    assert_eq!(names, callback_query_names());

    // Every answer is documented and its body matches.
    for case in sign_in_cases(&document).await {
        let what = format!("{} ({} {})", case.label, case.method, case.path);
        assert_eq!(case.answer.status, case.status, "{what}");
        let body = check_answer(&document, case.path, case.method, &case.answer, &what);
        match &case.shape {
            Shape::Empty => assert!(case.answer.body.is_empty(), "{what}"),
            Shape::Text => assert_eq!(case.answer.content_type(), "text/plain", "{what}"),
            Shape::Json(expected) => assert_eq!(body.as_ref(), Some(expected), "{what}"),
            Shape::Valid => assert!(body.is_some(), "{what}"),
        }
        if case.status == StatusCode::UNAUTHORIZED {
            assert_eq!(
                case.answer.header("www-authenticate"),
                Some("Bearer"),
                "{what}"
            );
        }
    }

    // Methods the routes do not serve are 405, and not documented.
    let app = sign_in_app("/ops", true, false).await;
    let mut probes = vec![
        ("login", LOGIN, Method::POST),
        ("config", CONFIG, Method::POST),
        ("session", SESSION, Method::GET),
        ("logout", LOGOUT, Method::GET),
    ];
    for (route, path) in [
        ("login", LOGIN),
        ("callback", CALLBACK),
        ("session", SESSION),
        ("logout", LOGOUT),
        ("config", CONFIG),
    ] {
        for method in [Method::PUT, Method::PATCH, Method::DELETE] {
            probes.push((route, path, method));
        }
    }
    for (route, path, method) in probes {
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(app.uri(route))
            .header(header::AUTHORIZATION, BEARER);
        let body = if method == Method::GET {
            Body::empty()
        } else {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from("{}")
        };
        let answer = send(&app.router, builder.body(body).expect("a probe")).await;
        assert_eq!(
            answer.status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {path}"
        );
        assert!(
            document["paths"][path]
                .get(method.as_str().to_ascii_lowercase())
                .is_none(),
            "{method} {path} is not documented"
        );
    }

    // Unmounted paths: what the descriptions say an unmatched admin path
    // answers.
    let csrf_pair = [
        ("cookie", "csrf_token=fixture-pair"),
        (CSRF_HEADER, "fixture-pair"),
    ];
    let mut unauthenticated = test_config(Vec::new());
    unauthenticated.auth_enabled = false;
    let router = app_router(unauthenticated);
    for path in [LOGIN, CALLBACK, CONFIG] {
        let answer = send(&router, get(path, None)).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "GET {path} unmounted");
    }
    for path in [CALLBACK, SESSION, LOGOUT] {
        let answer = send(&router, post(path, &csrf_pair, "{}")).await;
        assert_eq!(
            answer.status,
            StatusCode::NOT_FOUND,
            "POST {path} unmounted"
        );
        let answer = send(&router, post(path, &[], "{}")).await;
        assert_eq!(
            answer.status,
            StatusCode::FORBIDDEN,
            "POST {path} unmounted"
        );
        assert_eq!(answer.error(), "csrf token missing or invalid");
        // An empty body without a Content-Type (what the admin UI sends to
        // log out) is the pipeline's 415 before the CSRF layer.
        let answer = send(&router, post(path, &csrf_pair, "")).await;
        assert_eq!(
            answer.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "POST {path} unmounted, empty body"
        );
    }
    let mut observed = Vec::new();
    let router = app_router(test_config(Vec::new()));
    for path in [LOGIN, CONFIG] {
        observed.push((path, "get", send(&router, get(path, None)).await));
    }
    let http = sign_in_app("/admin", false, false).await;
    observed.push((CONFIG, "get", send(&http.router, get(CONFIG, None)).await));
    observed.push((
        LOGOUT,
        "post",
        // An empty body without a Content-Type is the pipeline's 415 on an
        // unmounted logout path; the empty-body exemption is the mounted
        // route's.
        send(&http.router, post(LOGOUT, &csrf_pair, "{}")).await,
    ));
    for (path, method, answer) in observed {
        assert_eq!(
            (answer.status, answer.error().as_str()),
            (StatusCode::UNAUTHORIZED, "unauthorized"),
            "{method} {path} unmounted with AUTH_ENABLED=true"
        );
    }
    for (path, method, _) in SIGN_IN_ROUTES {
        let description = document["paths"][path][method]["description"]
            .as_str()
            .expect("a description");
        for answer in [
            "When not mounted, the path is an unmatched admin path: ",
            "404 with AUTH_ENABLED=false",
            "with AUTH_MODE=required, the authentication layer answers a request without a valid credential with 401 `unauthorized`",
        ] {
            assert!(description.contains(answer), "{method} {path}: {answer}");
        }
        // A session mode requires AUTH_ENABLED=true, so only the routes
        // mounted without one can answer with AUTH_ENABLED=false.
        let session_only = [SESSION, LOGOUT, CONFIG].contains(&path);
        assert_eq!(
            description.contains("the answers are the same with AUTH_ENABLED=false"),
            !session_only,
            "{method} {path}"
        );
        assert_eq!(
            description.contains("ADMIN_SESSION_MODE requires AUTH_ENABLED=true"),
            session_only,
            "{method} {path}"
        );
        if method == "post" {
            for answer in [
                "a POST without an allowed Content-Type (an empty body without one included) is answered 415 by the pipeline first",
                "a POST with neither a bearer credential nor the CSRF pair is refused with 403 `csrf token missing or invalid`",
                "any other POST is answered 404 with AUTH_ENABLED=false",
            ] {
                assert!(description.contains(answer), "{method} {path}: {answer}");
            }
        }
    }

    // The handlers' fixed strings, as the shared responses quote them.
    for (component, strings) in [
        (
            "SignInFailed",
            [
                "redirect location was invalid",
                "login cookie could not be set",
            ],
        ),
        (
            "SignInUnavailable",
            [
                "admin session authority is unavailable",
                "login state store is unavailable",
            ],
        ),
    ] {
        let response = &document["components"]["responses"][component];
        let validator = schema_validator(
            &document,
            &response["content"]["application/json"]["schema"],
        );
        for text in strings {
            assert_matches(&validator, &json!({ "error": text }), component);
            assert!(
                response["description"]
                    .as_str()
                    .is_some_and(|description| description.contains(&format!("`{text}`"))),
                "{component} names {text}"
            );
        }
    }
}

#[tokio::test]
async fn the_admin_openapi_sign_in_cookies_and_redirects_match_the_document() {
    let document = admin_openapi_document();
    let login_cookies = set_cookie_description(&document, LOGIN, "get", "302");
    assert!(login_cookies.contains(SECURE_APPENDED));
    let login_location = documented_response(&document, LOGIN, "get", "302")["headers"]["Location"]
        ["description"]
        .as_str()
        .expect("the login Location is described")
        .to_owned();
    let query_names = [
        "client_id",
        "code_challenge",
        "code_challenge_method",
        "nonce",
        "redirect_uri",
        "response_type",
        "scope",
        "state",
    ];
    for name in query_names {
        assert!(
            login_location.contains(name),
            "the login Location names {name}"
        );
    }
    assert!(login_location.contains("response_type=code"));
    assert!(login_location.contains("`openid email profile`"));
    assert!(login_location.contains("code_challenge_method=S256"));
    let callback_location = documented_response(&document, CALLBACK, "get", "302")["headers"]
        ["Location"]["description"]
        .as_str()
        .expect("the callback Location is described")
        .to_owned();
    for shape in [
        "`{ADMIN_PREFIX}/#/auth/complete?code=<code>&state=<state>`",
        "`{ADMIN_PREFIX}/#/auth/error?error=<reason>`",
        "`provider_error`",
        "`missing_code`",
        "`invalid_state`",
    ] {
        assert!(
            callback_location.contains(shape),
            "the callback Location: {shape}"
        );
    }
    let completed = set_cookie_description(&document, CALLBACK, "post", "200");
    assert!(completed.contains(SECURE_APPENDED));
    let ended = set_cookie_description(&document, LOGOUT, "post", "204");
    let refused_query = set_cookie_description(&document, CALLBACK, "get", "400");

    for https in [false, true] {
        let app = if https {
            sign_in_app("/ops", true, false).await
        } else {
            sign_in_app("/admin", false, false).await
        };
        let which = if https { "https" } else { "http" };

        // The login sets the binding cookie and mints the CSRF cookie.
        let (login, answer) = app.log_in().await;
        let cookies = answer.set_cookies();
        assert_eq!(cookies.len(), 2, "{which} login cookies");
        let binding = cookie_named(&cookies, &app.binding_name()).expect("the binding cookie");
        assert!(
            is_base64url(cookie_value(binding), 43),
            "{which} binding value"
        );
        assert_cookie(
            &login_cookies,
            BINDING_SET,
            binding,
            &[(
                "<ADMIN_LOGIN_PENDING_TTL_SECS>",
                app.login_ttl_secs.to_string(),
            )],
            app.secure_suffix(),
            "the binding cookie",
        );
        let csrf = cookie_named(&cookies, CSRF_COOKIE).expect("the CSRF cookie");
        assert!(is_lower_hex(cookie_value(csrf), 64), "{which} CSRF value");
        assert_cookie(
            &login_cookies,
            CSRF_MINTED,
            csrf,
            &[],
            "",
            "the CSRF cookie",
        );

        // The provider redirect carries exactly the eight parameters.
        let location = answer.location();
        assert!(
            location.starts_with(&format!("{}?", app.authorization_endpoint)),
            "{which}: the login redirects to the authorization endpoint"
        );
        let url = Url::parse(&location).expect("an absolute URL");
        let names: Vec<String> = url
            .query_pairs()
            .map(|(name, _)| name.into_owned())
            .collect();
        let distinct: BTreeSet<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(names.len(), distinct.len(), "{which}: each parameter once");
        assert_eq!(distinct, BTreeSet::from(query_names), "{which}");
        let query = url_query_pairs(&url);
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["scope"], "openid email profile");
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["client_id"], "admin-ui");

        // A GET error answer to a browser without a CSRF cookie mints one.
        let repeated = format!("{}?code=a&code=b", app.uri("callback"));
        let answer = send(&app.router, get(&repeated, None)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        let cookies = answer.set_cookies();
        assert_eq!(cookies.len(), 1, "{which}: only the CSRF cookie");
        let csrf = cookie_named(&cookies, CSRF_COOKIE).expect("the CSRF cookie");
        assert!(is_lower_hex(cookie_value(csrf), 64), "{which} CSRF value");
        assert_cookie(
            &refused_query,
            CSRF_MINTED,
            csrf,
            &[],
            "",
            "the CSRF cookie",
        );

        // A successful completion clears the binding cookie; in cookie mode
        // it also sets the session cookie and the CSRF cookie again.
        let mode = if https { Some("cookie") } else { None };
        let answer = send(
            &app.router,
            app.complete(&login, &completion_body(&login, mode)),
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK, "{which} completion");
        let cookies = answer.set_cookies();
        assert_eq!(
            cookies.len(),
            if https { 3 } else { 1 },
            "{which} completion cookies"
        );
        let cleared = cookie_named(&cookies, &app.binding_name()).expect("the binding cookie");
        assert!(
            cookie_value(cleared).is_empty(),
            "{which}: the binding cookie is cleared"
        );
        assert_cookie(
            &completed,
            BINDING_CLEARED,
            cleared,
            &[],
            app.secure_suffix(),
            "the cleared binding cookie",
        );
        if !https {
            continue;
        }
        let ttl = [("<ADMIN_SESSION_TTL_SECS>", SESSION_TTL_SECS.to_string())];
        let session = cookie_named(&cookies, &app.session_name()).expect("the session cookie");
        assert!(is_lower_hex(cookie_value(session), 64), "the session value");
        assert_cookie(
            &completed,
            SESSION_SET,
            session,
            &ttl,
            "",
            "the session cookie",
        );
        let csrf = cookie_named(&cookies, CSRF_COOKIE).expect("the CSRF cookie");
        assert!(
            cookie_value(csrf) == login.csrf,
            "the CSRF cookie is set again with the request's token"
        );
        assert_cookie(
            &completed,
            CSRF_RESET,
            csrf,
            &ttl,
            "",
            "the re-set CSRF cookie",
        );

        // A login that carries an admin session cookie is answered the same:
        // the handler reads it only to stop tracking the attempt that issued
        // it, and the document says so.
        let description = document["paths"][LOGIN]["get"]["description"]
            .as_str()
            .expect("a description");
        assert!(
            description.contains(
                "in a session mode it reads an admin session cookie sent with the request only to stop tracking the earlier sign-in attempt that issued that session"
            ),
            "the login states its use of the session cookie"
        );
        let answer = send(
            &app.router,
            get(&app.uri("login"), Some(cookie_pair(session))),
        )
        .await;
        assert_eq!(
            answer.status,
            StatusCode::FOUND,
            "a login with a session cookie"
        );
        assert!(
            answer
                .location()
                .starts_with(&format!("{}?", app.authorization_endpoint)),
            "a login with a session cookie redirects to the provider"
        );
        assert!(
            cookie_named(&answer.set_cookies(), &app.binding_name()).is_some(),
            "a login with a session cookie sets the binding cookie"
        );

        // The logout expires the session cookie and clears the binding.
        let cookies = format!("{}; {}", login.cookies(), cookie_pair(session));
        let answer = send(&app.router, app.log_out(&cookies, &login.csrf)).await;
        assert_eq!(answer.status, StatusCode::NO_CONTENT);
        let cookies = answer.set_cookies();
        assert_eq!(cookies.len(), 2, "logout cookies");
        let expired = cookie_named(&cookies, &app.session_name()).expect("the session cookie");
        assert!(
            cookie_value(expired).is_empty(),
            "the session cookie is expired"
        );
        assert_cookie(
            &ended,
            SESSION_EXPIRED,
            expired,
            &[],
            "",
            "the expired session",
        );
        let cleared = cookie_named(&cookies, &app.binding_name()).expect("the binding cookie");
        assert!(
            cookie_value(cleared).is_empty(),
            "the logout clears the binding cookie"
        );
        assert_cookie(
            &ended,
            BINDING_CLEARED,
            cleared,
            &[],
            app.secure_suffix(),
            "the cleared binding cookie",
        );
    }

    // Every case: the Locations, the cache and referrer headers, and which
    // completions clear the binding cookie.
    for case in sign_in_cases(&document).await {
        let what = format!("{} ({} {})", case.label, case.method, case.path);
        let documented =
            documented_response(&document, case.path, case.method, case.status.as_str());
        if let Some(location) = &case.location {
            assert!(
                case.answer.location() == *location,
                "{what}: the Location has the documented shape"
            );
        }
        assert_eq!(
            case.answer.header("referrer-policy"),
            Some("no-referrer"),
            "{what}"
        );
        assert_eq!(
            documented["headers"]["Referrer-Policy"]["$ref"], "#/components/headers/NoReferrer",
            "{what}"
        );
        if !case.outside_handler {
            assert_eq!(
                case.answer.header("cache-control"),
                Some("no-store"),
                "{what}"
            );
            assert_eq!(case.answer.header("pragma"), Some("no-cache"), "{what}");
            assert_eq!(
                documented["headers"]["Cache-Control"]["$ref"], "#/components/headers/NoStore",
                "{what}"
            );
            assert_eq!(
                documented["headers"]["Pragma"]["$ref"], "#/components/headers/PragmaNoCache",
                "{what}"
            );
        }
        if case.method == "get" {
            // The CSRF layer mints its cookie on every GET answer to a
            // request without one, and on none other; the login's provider
            // redirect alone also sets the binding cookie.
            let cookies = case.answer.set_cookies();
            let (minted, others): (Vec<&String>, Vec<&String>) =
                cookies.iter().partition(|cookie| {
                    cookie_named(std::slice::from_ref(*cookie), CSRF_COOKIE).is_some()
                });
            if case.sent_csrf {
                assert!(minted.is_empty(), "{what}: no CSRF cookie is minted");
            } else {
                assert_eq!(minted.len(), 1, "{what}: the CSRF cookie is minted");
                assert!(
                    is_lower_hex(cookie_value(minted[0]), 64),
                    "{what}: the CSRF value"
                );
                let description =
                    set_cookie_description(&document, case.path, case.method, case.status.as_str());
                assert_cookie(&description, CSRF_MINTED, minted[0], &[], "", &what);
            }
            let binding_set = case.path == LOGIN && case.status == StatusCode::FOUND;
            assert_eq!(
                others.len(),
                usize::from(binding_set),
                "{what}: no other cookie"
            );
        }
        if let Some((binding, cleared, secure)) = &case.clears {
            let cookies = case.answer.set_cookies();
            match cookie_named(&cookies, binding) {
                Some(cookie) => {
                    assert!(*cleared, "{what} should not clear the binding cookie");
                    assert!(
                        cookie_value(cookie).is_empty(),
                        "{what}: the binding cookie is cleared"
                    );
                    let description = documented["headers"]["Set-Cookie"]["description"]
                        .as_str()
                        .unwrap_or_else(|| panic!("{what}: Set-Cookie is described"));
                    assert_cookie(description, BINDING_CLEARED, cookie, &[], secure, &what);
                }
                None => assert!(!*cleared, "{what} should clear the binding cookie"),
            }
        }
    }
}

#[tokio::test]
async fn the_admin_openapi_sign_in_schemas_accept_every_body_the_routes_send() {
    let document = admin_openapi_document();
    let schemas = &document["components"]["schemas"];
    for schema_name in SIGN_IN_FAMILY_SCHEMAS {
        assert!(schemas.get(schema_name).is_some(), "{schema_name} exists");
    }

    // The two 200 bodies of the completion, each against the whole
    // response schema and against its own member.
    let completed = schema_validator(
        &document,
        &document["paths"][CALLBACK]["post"]["responses"]["200"]["content"]["application/json"]
            ["schema"],
    );
    let bearer = admin_openapi_validator(&document, "AdminSignInBearerCompletion");
    let issued = admin_openapi_validator(&document, "AdminSessionIssued");
    let offered = admin_openapi_validator(&document, "AdminSignInConfig");

    let http = sign_in_app("/admin", false, false).await;
    let (login, _) = http.log_in().await;
    let answer = send(
        &http.router,
        http.complete(&login, &completion_body(&login, None)),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK);
    let body = answer.json();
    assert_matches(&completed, &body, "the bearer completion");
    assert_matches(&bearer, &body, "the bearer completion");
    assert!(
        !issued.is_valid(&body),
        "a bearer completion is not a session"
    );

    let session = sign_in_app("/ops", true, false).await;
    let answer = send(&session.router, get(&session.uri("config"), None)).await;
    assert_eq!(answer.status, StatusCode::OK);
    let config = answer.json();
    assert_matches(&offered, &config, "the config");
    let mut extra = config.clone();
    extra["unexpected"] = json!(1);
    assert!(!offered.is_valid(&extra), "a member at the top");
    let mut extra = config.clone();
    extra["admin_session"]["unexpected"] = json!(1);
    assert!(!offered.is_valid(&extra), "a member inside admin_session");

    let (login, _) = session.log_in().await;
    let answer = send(
        &session.router,
        session.complete(&login, &completion_body(&login, Some("cookie"))),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK);
    let body = answer.json();
    assert_matches(&completed, &body, "the cookie completion");
    assert_matches(&issued, &body, "the cookie completion");
    assert!(
        !bearer.is_valid(&body),
        "a session is not a bearer completion"
    );
    assert_eq!(body["expires_in"], json!(SESSION_TTL_SECS));
    let mut extra = body.clone();
    extra["unexpected"] = json!(1);
    assert!(!completed.is_valid(&extra), "a member in a completion");

    // The handlers' error bodies, and the guard's.
    let error = admin_openapi_validator(&document, "AdminError");
    for text in [
        "cookie_session_unavailable",
        "invalid_origin_or_csrf",
        "invalid_origin",
        "invalid_state",
        "token_exchange_failed",
        "unauthorized",
        "csrf token missing or invalid",
        "admin session authority is unavailable",
        "login state store is unavailable",
        "redirect location was invalid",
        "login cookie could not be set",
    ] {
        assert_matches(&error, &json!({ "error": text }), text);
    }
    let refused = schema_validator(
        &document,
        &document["components"]["responses"]["SignInCompletionBadRequest"]["content"]
            ["application/json"]["schema"],
    );
    for text in [
        "cookie_session_unavailable",
        "invalid_state",
        "token_exchange_failed",
    ] {
        assert_matches(&refused, &json!({ "error": text }), text);
    }
    let key_refusal = document
        .pointer(
            "/components/responses/SignInIdempotencyKeyUnsupported/content/application~1json/example",
        )
        .expect("the Idempotency-Key refusal shows its body");
    assert_matches(&refused, key_refusal, "the Idempotency-Key refusal");
    assert_matches(
        &admin_openapi_validator(&document, "AdminReasonedError"),
        key_refusal,
        "the Idempotency-Key refusal",
    );
    assert_eq!(key_refusal["reason"], IDEMPOTENCY_KEY_UNSUPPORTED_REASON);

    // The closed schemas name exactly what the DTOs carry.
    assert_eq!(
        schema_property_names(&document, "AdminSignInCompletionRequest"),
        completion_request_members()
    );
    assert_eq!(
        schema_property_names(&document, "AdminSessionOffer"),
        session_offer_members()
    );
    assert_eq!(
        schema_property_names(&document, "AdminSignInConfig"),
        config
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>()
    );
    let modes = [
        crate::api_contracts::AdminAuthCompletionMode::Bearer,
        crate::api_contracts::AdminAuthCompletionMode::Cookie,
    ]
    .map(|mode| completion_mode_name(&mode));
    let mode_schema = &schemas["AdminSignInCompletionRequest"]["properties"]["mode"];
    assert_eq!(mode_schema["enum"], json!(modes));
    for mode in modes {
        let parsed: crate::api_contracts::AdminAuthCompletionParams =
            serde_json::from_value(json!({"code": "c", "state": "s", "mode": mode}))
                .expect("a documented mode parses");
        assert_eq!(completion_mode_name(&parsed.mode), mode);
    }
    let defaulted: crate::api_contracts::AdminAuthCompletionParams =
        serde_json::from_value(json!({"code": "c", "state": "s"})).expect("mode is optional");
    assert_eq!(
        mode_schema["default"],
        json!(completion_mode_name(&defaulted.mode))
    );
    let storages = [
        auth::admin_session::AdminSessionStorage::StandaloneMemory,
        auth::admin_session::AdminSessionStorage::ClusterPostgres,
    ]
    .map(session_storage_name);
    assert_eq!(
        schemas["AdminSessionOffer"]["properties"]["storage"]["enum"],
        json!(storages)
    );

    // The request schema refuses what the extractor refuses with 422 and
    // accepts what it reads.
    let request = admin_openapi_validator(&document, "AdminSignInCompletionRequest");
    for refused in [
        json!({}),
        json!({"code": "c", "state": "s", "unexpected": 1}),
        json!({"code": "c", "state": "s", "mode": "x"}),
    ] {
        assert!(!request.is_valid(&refused), "{refused}");
    }
    for accepted in [
        json!({"code": "c", "state": "s"}),
        json!({"code": "c", "state": "s", "mode": "bearer"}),
        json!({"code": "c", "state": "s", "mode": "cookie"}),
    ] {
        assert_matches(&request, &accepted, &accepted.to_string());
    }

    // Numeric members, typed by the compiler.
    let numeric_fields: Vec<(&str, &str, NumericType)> = vec![
        (
            "AdminSessionOffer",
            "max_age_seconds",
            numeric(|offer: &crate::api_contracts::AdminSessionCapabilities| {
                &offer.max_age_seconds
            }),
        ),
        (
            "AdminSessionIssued",
            "expires_in",
            numeric(|issued: &auth::admin_session::IssuedSession| &issued.expires_in),
        ),
    ];
    let mut numeric_properties = BTreeSet::new();
    for schema_name in SIGN_IN_FAMILY_SCHEMAS {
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
