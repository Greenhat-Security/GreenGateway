//! The admin OpenAPI document's sign-in operations (issue #242, PR 12):
//! `GET /v1{ADMIN_PREFIX}/auth/login`, `GET`/`POST .../auth/callback`,
//! `POST .../auth/logout` and `GET .../auth/config`. The ledger and the
//! document's own shape are held in `admin_openapi_tests.rs`; the tests below
//! hold what the document claims about these routes.
use super::admin_openapi_tests::{admin_openapi_document, UNAUTHENTICATED_OPERATIONS};
use super::*;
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

/// The four paths this family documents, spelled with `ADMIN_PREFIX=/admin`.
const SIGN_IN_FAMILY_PATHS: [&str; 4] = [
    "/v1/admin/auth/login",
    "/v1/admin/auth/callback",
    "/v1/admin/auth/logout",
    "/v1/admin/auth/config",
];

/// The documents' spelling of the admin API prefix.
const DOCUMENTED_API_PREFIX: &str = "/v1/admin";

/// The five sign-in operations, as `(path, method, operation)`.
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

/// Checks the examples of the five sign-in operations and of the components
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
    let provider = r#"[{"name":"primary","type":"jwt","issuer":"https://issuer.example.test","client_id":"admin-ui","client_secret":"generated-fixture-placeholder","redirect_uri":"https://management.example.test/v1/operations/auth/callback"}]"#;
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
        "the sign-in operations are on exactly the four sign-in paths"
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
