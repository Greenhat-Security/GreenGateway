use std::fs;

use serde_json::json;

use crate::{
    diagnostic::Exit,
    validate::tests::{codes, report, run, Fixture},
};

const V1ALPHA1: &str = "greengateway.dev/v1alpha1";

/// The files of a bundle directory, sorted by name, with their bytes.
fn contents(root: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<_> = fs::read_dir(root)
        .expect("the directory lists")
        .map(|entry| {
            let entry = entry.expect("an entry");
            (
                entry.file_name().into_string().expect("UTF-8"),
                fs::read(entry.path()).expect("the file reads"),
            )
        })
        .collect();
    files.sort();
    files
}

#[test]
fn converting_to_the_bundles_own_version_copies_it_unchanged_and_again_changes_nothing() {
    let source = Fixture::valid();
    let parent = Fixture::empty();
    let first = parent.root.join("first");
    let second = parent.root.join("second");
    let (exit, captured) = run(&[
        "convert",
        source.path(),
        "--to",
        V1ALPHA1,
        "--output",
        first.to_str().expect("UTF-8"),
    ]);
    assert_eq!(exit, Exit::Success, "{}", captured.stderr());
    assert_eq!(
        captured.stdout(),
        "bundle payments-production (greengateway.dev/v1alpha1): converted from \
         greengateway.dev/v1alpha1 to greengateway.dev/v1alpha1, written to the --output \
         directory with its files unchanged (it was already at greengateway.dev/v1alpha1)\n"
    );
    let mut expected = contents(&source.root);
    expected.push((".gitattributes".to_owned(), b"* text eol=lf\n".to_vec()));
    expected.sort();
    assert_eq!(contents(&first), expected);

    // Converting the converted bundle is converting once.
    let (exit, captured) = run(&[
        "convert",
        first.to_str().expect("UTF-8"),
        "--to",
        V1ALPHA1,
        "--output",
        second.to_str().expect("UTF-8"),
        "--format",
        "json",
    ]);
    assert_eq!(exit, Exit::Success);
    assert_eq!(contents(&second), contents(&first));
    let found = report(&captured);
    assert_eq!(found["command"], "convert");
    assert!(codes(&found).is_empty());
    let result = &found["result"];
    assert_eq!(result["valid"], true);
    assert_eq!(result["from"], V1ALPHA1);
    assert_eq!(result["to"], V1ALPHA1);
    assert_eq!(result["changed"], false);
    assert_eq!(result["written"], true);
    assert_eq!(
        result["converted"]["sourceDigest"],
        result["bundle"]["sourceDigest"]
    );
}

#[test]
fn in_place_conversion_to_the_bundles_own_version_writes_nothing() {
    let source = Fixture::valid();
    let before = contents(&source.root);
    let (exit, captured) = run(&["convert", source.path(), "--to", V1ALPHA1, "--in-place"]);
    assert_eq!(exit, Exit::Success);
    assert_eq!(
        captured.stdout(),
        "bundle payments-production (greengateway.dev/v1alpha1): already at \
         greengateway.dev/v1alpha1; nothing to convert\n"
    );
    assert_eq!(contents(&source.root), before);
    let (exit, captured) = run(&[
        "convert",
        source.path(),
        "--to",
        V1ALPHA1,
        "--in-place",
        "--format",
        "json",
    ]);
    assert_eq!(exit, Exit::Success);
    let found = report(&captured);
    assert_eq!(found["result"]["written"], false);
    assert_eq!(found["result"]["changed"], false);
}

#[test]
fn an_unknown_target_is_refused_without_echoing_it_and_nothing_is_written() {
    let source = Fixture::valid();
    let parent = Fixture::empty();
    let output = parent.root.join("out");
    for target in [
        "greengateway.dev/v1alpha2",
        "greengateway.dev/v1",
        "greengateway.dev/v1alpha0",
        "zqcanaryversion",
    ] {
        let (exit, captured) = run(&[
            "convert",
            source.path(),
            "--to",
            target,
            "--output",
            output.to_str().expect("UTF-8"),
            "--format",
            "json",
        ]);
        assert_eq!(exit, Exit::Invalid, "{target}");
        let found = report(&captured);
        assert_eq!(codes(&found), ["convert.unsupported_version"]);
        assert_eq!(found["diagnostics"][0]["location"], json!({"argument": 3}));
        assert!(found["result"].get("to").is_none());
        if !V1ALPHA1.contains(target) {
            assert!(!captured.stdout().contains(target), "{target}");
        }
        assert!(!output.exists());
    }
}

/// `docs/ggctl.md`, Going back to an earlier ggctl: a bundle whose
/// `apiVersion` this build does not implement is refused by `validate` and by
/// `convert`, which writes nothing.
#[test]
fn a_bundle_of_an_unknown_document_version_is_refused_and_not_converted() {
    let source = Fixture::valid();
    // Only the manifest names the unknown version; the deployment document
    // keeps its own apiVersion line.
    source.write(
        "bundle.yaml",
        &fs::read_to_string(source.root.join("bundle.yaml"))
            .expect("read")
            .replacen(V1ALPHA1, "greengateway.dev/v1alpha2", 1),
    );

    let (exit, captured) = run(&["validate", source.path(), "--format", "json"]);
    assert_eq!(exit, Exit::Invalid, "{}", captured.stderr());
    let found = report(&captured);
    assert!(
        codes(&found).contains(&"compat.unsupported_api_version".to_owned()),
        "{found}"
    );

    let parent = Fixture::empty();
    let output = parent.root.join("out");
    let (exit, captured) = run(&[
        "convert",
        source.path(),
        "--to",
        V1ALPHA1,
        "--output",
        output.to_str().expect("UTF-8"),
        "--format",
        "json",
    ]);
    assert_eq!(exit, Exit::Invalid, "{}", captured.stderr());
    let found = report(&captured);
    assert!(
        codes(&found).contains(&"compat.unsupported_api_version".to_owned()),
        "{found}"
    );
    assert_eq!(found["result"]["written"], false);
    assert!(!output.exists());
}

#[test]
fn an_invalid_bundle_is_not_converted() {
    let source = Fixture::with(
        "production",
        "{\"schema_version\": \"0.1.0\", \"default_action\": \"allow\"}\n",
    );
    let parent = Fixture::empty();
    let output = parent.root.join("out");
    let (exit, captured) = run(&[
        "convert",
        source.path(),
        "--to",
        V1ALPHA1,
        "--output",
        output.to_str().expect("UTF-8"),
    ]);
    assert_eq!(exit, Exit::Invalid);
    assert!(captured.stdout().ends_with(": not converted\n"));
    assert!(captured.stderr().contains("profile.policy_default_allow"));
    assert!(!output.exists());
}

#[test]
fn an_output_that_holds_anything_is_refused_and_options_are_checked() {
    let source = Fixture::valid();
    let (exit, captured) = run(&[
        "convert",
        source.path(),
        "--to",
        V1ALPHA1,
        "--output",
        source.path(),
    ]);
    assert_eq!(exit, Exit::Conflict);
    assert!(captured.stderr().contains("output.destination_exists"));
    for (words, code) in [
        (
            vec![
                "convert",
                source.path(),
                "--to",
                V1ALPHA1,
                "--output",
                "x",
                "--in-place",
            ],
            "usage.conflicting_options",
        ),
        (
            vec!["convert", source.path(), "--to", V1ALPHA1],
            "usage.missing_argument",
        ),
        (
            vec!["convert", source.path(), "--in-place"],
            "usage.missing_argument",
        ),
    ] {
        let (exit, captured) = run(&words);
        assert_eq!(exit, Exit::Usage, "{words:?}");
        assert!(captured.stderr().contains(code), "{}", captured.stderr());
        assert!(captured.stdout().is_empty());
    }
}

const POLICY: &str = r#"{"schema_version": "0.1.0", "id": "p", "default_action": "deny", "enforcement_mode": "enforce", "roles": {}, "routes": []}"#;

/// `ggctl convert --env` over `environment`, with a policy file beside it.
fn convert_environment(
    parent: &Fixture,
    environment: &str,
    more: &[&str],
) -> (Exit, crate::report::tests::Captured) {
    let file = |name: &str, text: &str| {
        let path = parent.root.join(name);
        fs::write(&path, text).expect("the file writes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("the mode sets");
        }
        path.to_str().expect("UTF-8").to_owned()
    };
    let env = file("gateway.env", environment);
    let policy = file("policy.json", POLICY);
    let output = parent.root.join("bundle");
    let mut arguments = vec!["convert", "--env", &env, "--to", V1ALPHA1];
    arguments.extend(["--output", output.to_str().expect("UTF-8")]);
    arguments.extend(
        more.iter()
            .map(|word| if *word == "POLICY" { &policy } else { *word }),
    );
    run(&arguments)
}

#[test]
fn an_environment_file_becomes_a_valid_bundle() {
    let parent = Fixture::empty();
    let environment =
        "JWT_ISSUER=https://idp.example.test\nJWT_JWKS_URL=https://idp.example.test/jwks\nJWT_AUDIENCE=orders\nMAX_BODY_SIZE=4096\nPOLICY_FILE=/etc/zqcanary/policy.json\nLISTEN_ADDR=127.0.0.1:9\n";
    let (exit, captured) = convert_environment(
        &parent,
        environment,
        &["--policy", "POLICY", "--format", "json"],
    );
    assert_eq!(exit, Exit::Success, "{}", captured.stdout());
    let found = report(&captured);
    let result = &found["result"];
    assert_eq!(result["written"], true);
    assert_eq!(result["unresolved"], json!([]));
    assert_eq!(result["converted"]["policy"]["source"], "bundle");
    assert!(!captured.stdout().contains("zqcanary"));
    let written = parent.root.join("bundle");
    assert_eq!(
        fs::read_to_string(written.join("policy.json")).expect("the policy"),
        POLICY
    );
    let (exit, captured) = run(&["validate", written.to_str().expect("UTF-8"), "--strict"]);
    assert_eq!(exit, Exit::Success, "{}", captured.stdout());
}

#[test]
fn a_secret_in_an_environment_file_is_left_to_fill_in() {
    let parent = Fixture::empty();
    let environment = r#"JWT_ISSUER=https://idp.example.test
JWT_JWKS_URL=https://idp.example.test/jwks
JWT_AUDIENCE=orders
UPSTREAM_ROUTES=[{"id":"a","path_prefix":"/a","upstream_url":"https://a.example.test","add_request_headers":{"x-key":"zqcanary"}}]
"#;
    let (exit, captured) = convert_environment(&parent, environment, &["--format", "json"]);
    assert_eq!(exit, Exit::Invalid);
    let found = report(&captured);
    assert_eq!(found["result"]["written"], true);
    assert!(found["result"]["unresolved"]
        .as_array()
        .expect("placeholders")
        .iter()
        .any(
            |value| value["pointer"] == "/spec/upstream/routes/0/add_request_headers"
                && value["reason"] == "legacy_inline_secret"
        ));
    assert!(codes(&found).contains(&"reference.unresolved".to_owned()));
    for (_, bytes) in contents(&parent.root.join("bundle")) {
        assert!(!String::from_utf8(bytes).expect("text").contains("zqcanary"));
    }
    assert!(!captured.stdout().contains("zqcanary") && !captured.stderr().contains("zqcanary"));
}

#[test]
fn an_environment_file_that_cannot_be_converted_writes_nothing() {
    for (environment, more, expected) in [
        // A path in the file is never opened, so the document has to be named.
        (
            "AUTH_ENABLED=false\nPOLICY_FILE=/p.json\n",
            &[][..],
            Exit::Usage,
        ),
        ("AUTH_ENABLED=false\n", &["--policy", "POLICY"], Exit::Usage),
        ("AUTH_ENABLED=false\n", &["--in-place"], Exit::Usage),
        ("MAX_BODY_SIZE=many\n", &[], Exit::Invalid),
        ("GATEWAY_CONFIG_SOURCE=ledger\n", &[], Exit::Invalid),
    ] {
        let parent = Fixture::empty();
        let (exit, captured) = convert_environment(&parent, environment, more);
        assert_eq!(exit, expected, "{environment}: {}", captured.stderr());
        assert!(!parent.root.join("bundle").exists(), "{environment}");
    }
}
