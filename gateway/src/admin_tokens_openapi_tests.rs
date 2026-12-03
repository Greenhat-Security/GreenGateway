//! The admin OpenAPI document's service-token operations (issue #242,
//! PR 12): `GET`/`POST /v1{ADMIN_PREFIX}/tokens`, `GET`/`DELETE
//! /v1{ADMIN_PREFIX}/tokens/{id}`, `POST .../tokens/{id}/revoke` and
//! `POST .../tokens/{id}/rotate`. The ledger and the document's own shape
//! are held in `admin_openapi_tests.rs`; the tests below hold what the
//! document claims about these routes.
use super::admin_openapi_tests::admin_openapi_document;
use super::*;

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
