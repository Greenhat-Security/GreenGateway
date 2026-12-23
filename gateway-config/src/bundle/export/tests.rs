//! Environment fixtures export to documents the reader accepts, or refuses
//! exactly where something is missing; bundles export to themselves.

use std::collections::BTreeMap;

use super::{
    super::{
        read_bundle_files,
        tests::{deployment_with, production_bundle, REFERENCED_LOGIN, REFERENCED_ROUTE},
        BundleReport, ProductionValidators, ReadOptions,
    },
    *,
};
use crate::revisions::bundle_semantic_digest;

const CANARY: &str = "zqcanary";
const POLICY: &[u8] =
    br#"{"schema_version":"0.1.0","id":"p","default_action":"deny","enforcement_mode":"enforce","roles":{},"routes":[]}"#;

type Environment = Vec<(&'static str, String)>;

fn environment(settings: &[(&'static str, &str)]) -> Environment {
    settings
        .iter()
        .map(|(name, value)| (*name, (*value).to_owned()))
        .collect()
}

fn reader(environment: &Environment) -> impl Fn(&str) -> Result<String, VarError> + '_ {
    |name| {
        environment
            .iter()
            .find(|(set, _)| *set == name)
            .map(|(_, value)| value.clone())
            .ok_or(VarError::NotPresent)
    }
}

fn export_of(environment: &Environment, template: bool) -> Export {
    compiler::compile(reader(environment)).unwrap_or_else(|error| panic!("{error}"));
    let inputs = HostInputs::environment(reader(environment));
    assert!(!format!("{inputs:?}").contains(CANARY));
    let export = from_environment(
        &inputs,
        Resources {
            policy: Some(POLICY.to_vec()),
            tools: None,
        },
        template,
    )
    .expect("the environment exports");
    for file in &export.files {
        let text = String::from_utf8(file.bytes.clone()).expect("text");
        assert!(!text.contains(CANARY), "{text}");
    }
    export
}

type Report = BundleReport<crate::rbac::Policy, Vec<crate::tools::definitions::ToolDefinition>>;

fn read(files: &[SourceFile]) -> Report {
    let files: BTreeMap<_, _> = files
        .iter()
        .map(|file| (file.name.clone(), file.bytes.clone()))
        .collect();
    read_bundle_files(files, ReadOptions { strict: true }, &ProductionValidators)
}

fn text(export: &Export, role: FileRole) -> String {
    let file = export.files.iter().find(|file| file.role == role);
    String::from_utf8(file.expect("the file").bytes.clone()).expect("text")
}

fn pointers(export: &Export) -> Vec<(&str, &str)> {
    export
        .unresolved
        .iter()
        .map(|value| (value.pointer.as_str(), value.reason.as_str()))
        .collect()
}

/// Settings of every type, and the single JWT provider.
const PUBLIC: &[(&str, &str)] = &[
    ("LISTEN_ADDR", "127.0.0.1:8080"),
    ("GATEWAY_PUBLIC_URL", "https://gateway.example.test"),
    (
        "CORS_ALLOW_ORIGINS",
        " https://app.example.test , https://ops.example.test,",
    ),
    ("MAX_BODY_SIZE", "2048"),
    ("RATE_LIMIT_READ_RPS", "2.50"),
    ("AUTH_MODE", "required"),
    ("AUTH_EXEMPT_PATHS", ""),
    ("ADMIN_LISTEN_ADDR", ""),
    ("JWT_JWKS_URL", "https://issuer.example.test/jwks"),
    ("JWT_ISSUER", "https://issuer.example.test"),
    ("JWT_AUDIENCE", "greengateway"),
    ("JWT_JWKS_TIMEOUT_MS", "2500"),
    ("ROLES_CLAIM", "groups"),
];

#[test]
fn an_environment_exports_to_a_document_that_compiles_to_the_same_settings() {
    let environment = environment(PUBLIC);
    let export = export_of(&environment, false);
    assert!(export.unresolved.is_empty(), "{:?}", export.unresolved);
    assert!(export.bootstrap.is_empty() && export.omitted.is_empty());

    // Migration is the profile, so whatever the environment allows that a
    // production bundle does not is reported to the operator, never acknowledged
    // for them.
    let mut spec: Value = serde_json::to_value(
        super::super::yaml::parse(&text(&export, FileRole::Deployment), DOCUMENT_LIMITS)
            .expect("the document is in the subset")
            .to_json(),
    )
    .expect("json");
    assert_eq!(spec["spec"]["profile"], "migration");
    assert_eq!(spec["spec"]["authentication"]["exempt_paths"], json!([]));
    assert!(spec.pointer("/spec/listeners/admin").is_none());

    // The same settings, compiled from the document and from the environment.
    spec["spec"]["profile"] = json!("development");
    let mut document = String::new();
    yaml(&spec, 0, &mut document);
    let bundle = production_bundle(&document);
    let compiled = bundle.deployment.offline_plan().expect("a plan");
    let expected = compiler::compile(reader(&environment)).expect("compiles");
    let diff = compiler::semantic_diff::plans(&expected, compiled);
    // The single provider's settings became the provider they describe.
    assert_eq!(
        compiled.identity.auth_providers,
        expected.identity.auth_providers
    );
    for change in diff.changes() {
        assert!(
            SINGLE_PROVIDER
                .iter()
                .any(|(name, _)| *name == change.field()),
            "{}",
            change.field()
        );
    }
}

#[test]
fn what_a_document_cannot_hold_is_unresolved_and_refused() {
    let routes = format!(
        r#"[{{"id":"a","path_prefix":"/a","upstream_url":"https://{CANARY}.example.test","add_request_headers":{{"x-key":"{CANARY}"}}}}]"#
    );
    let providers = format!(
        r#"[{{"name":"corporate","type":"jwt","audience":"greengateway","issuer":"https://idp.example.test","jwks_url":null,"client_id":"admin","client_secret":"{CANARY}","redirect_uri":"https://gateway.example.test/v1/admin/auth/callback"}}]"#
    );
    let export = export_of(
        &vec![
            ("UPSTREAM_ROUTES", routes),
            ("AUTH_PROVIDERS", providers),
            ("ADMIN_LOGIN_PROVIDER", "corporate".to_owned()),
        ],
        false,
    );
    assert_eq!(
        pointers(&export),
        [
            ("/spec/admin_login/client_secret", "legacy_inline_secret"),
            (
                "/spec/upstream/routes/0/add_request_headers",
                "legacy_inline_secret"
            ),
            (
                "/spec/upstream/routes/0/upstream_url",
                "legacy_inline_secret"
            ),
        ]
    );
    let deployment = text(&export, FileRole::Deployment);
    assert!(deployment.contains("client_id: \"admin\""), "{deployment}");
    assert!(!deployment.contains("jwks_url"), "{deployment}");

    let report = read(&export.files);
    assert!(report.bundle.is_none());
    let mut refused: Vec<String> = report
        .diagnostics
        .iter()
        .filter(|issue| issue.code == super::super::Code::Unresolved)
        .map(|issue| issue.pointer.to_string())
        .collect();
    refused.sort_unstable();
    let expected: Vec<&str> = pointers(&export).into_iter().map(|(at, _)| at).collect();
    assert_eq!(refused, expected);
}

/// The compiler accepts these, and none is a setting it calls secret.
#[test]
fn a_url_that_can_hold_a_credential_is_unresolved_in_every_mode() {
    let provider = |members: String| format!(r#"[{{"name":"corporate",{members}}}]"#);
    let mut cases = Vec::new();
    for url in [
        format!("https://{CANARY}:{CANARY}@idp.example.test/x"),
        format!("https://{CANARY}@idp.example.test/x"),
        format!("https://idp.example.test/x?api_key={CANARY}"),
    ] {
        cases.push((
            "AUTH_PROVIDERS",
            provider(format!(
                r#""type":"jwt","audience":"greengateway","issuer":"https://idp.example.test","jwks_url":"{url}""#
            )),
            "/spec/authentication/providers/0/jwks_url",
        ));
        cases.push((
            "AUTH_PROVIDERS",
            provider(format!(
                r#""type":"jwt","audience":"greengateway","issuer":"{url}","jwks_url":"https://idp.example.test/jwks""#
            )),
            "/spec/authentication/providers/0/issuer",
        ));
        cases.push((
            "AUTH_PROVIDERS",
            provider(format!(
                r#""type":"cookie_session","introspection_url":"{url}","user_id_claim":"sub""#
            )),
            "/spec/authentication/providers/0/introspection_url",
        ));
        cases.push((
            "JWT_JWKS_URL",
            url,
            "/spec/authentication/providers/0/jwks_url",
        ));
    }
    cases.push((
        "CORS_ALLOW_ORIGINS",
        format!("https://app.example.test,https://{CANARY}:{CANARY}@app.example.test"),
        "/spec/cors/allowed_origins/1",
    ));
    for (name, value, pointer) in cases {
        let mut set = vec![(name, value)];
        if name == "JWT_JWKS_URL" {
            set.push(("JWT_AUDIENCE", "greengateway".to_owned()));
        }
        let export = export_of(&set, false);
        assert!(
            pointers(&export).contains(&(pointer, "legacy_inline_secret")),
            "{name}: {:?}",
            export.unresolved
        );
        assert!(read(&export.files).bundle.is_none(), "{name}");
    }

    // A bundle that was written with one does not hand it on either.
    let bundle = production_bundle(&deployment_with(
        "  cors:\n    allowed_origins: [\"https://zqcanary:zqcanary@app.example.test\"]\n",
    ));
    let export = from_bundle(&bundle, &HostInputs::default(), false).expect("exports");
    assert!(!text(&export, FileRole::Deployment).contains(CANARY));
    assert_eq!(
        pointers(&export),
        [("/spec/cors/allowed_origins/0", "legacy_inline_secret")]
    );
}

#[test]
fn host_inputs_are_named_and_never_shown() {
    let path = |file: &str| format!("/srv/{CANARY}/{file}");
    let export = export_of(
        &vec![
            ("TLS_CERT_FILE", path("tls.crt")),
            ("TLS_KEY_FILE", path("tls.key")),
            ("AUDIT_SQLITE_PATH", path("audit.sqlite3")),
            ("DISCOVERY_SQLITE_PATH", path("discovery.sqlite3")),
            ("POLICY_FILE", path("policy.json")),
            ("POLICY_HISTORY_SQLITE_PATH", path("history.sqlite3")),
            ("OPENAPI_SPEC_PATH", path("openapi.json")),
        ],
        false,
    );
    assert_eq!(export.bootstrap, ["TLS_CERT_FILE", "TLS_KEY_FILE"]);
    assert_eq!(
        export.omitted,
        ["OPENAPI_SPEC_PATH", "POLICY_HISTORY_SQLITE_PATH"]
    );
    let deployment = text(&export, FileRole::Deployment);
    assert!(deployment.contains("tls: \"required\""), "{deployment}");
    assert!(
        deployment.contains("stores:\n      - \"audit\"\n      - \"discovery\"\n"),
        "{deployment}"
    );
    assert!(text(&export, FileRole::Manifest).contains("source: \"bundle\""));
}

#[test]
fn a_cluster_leaves_policy_and_tools_to_its_server() {
    let export = from_environment(
        &HostInputs::environment(reader(&environment(&[
            ("STATE_BACKEND", "postgres"),
            ("DEPLOYMENT_ID", "payments"),
        ]))),
        Resources {
            policy: Some(POLICY.to_vec()),
            tools: None,
        },
        false,
    )
    .expect("exports");
    assert_eq!(export.files.len(), 2);
    let manifest = text(&export, FileRole::Manifest);
    assert_eq!(manifest.matches("source: \"server\"").count(), 3);
}

#[test]
fn a_bundle_exports_to_itself_and_exporting_twice_changes_nothing() {
    for extra in [
        "",
        REFERENCED_LOGIN,
        REFERENCED_ROUTE,
        "  # a comment\n  rate_limits:\n    read: { requests_per_second: \"2.50\" }\n  upstream:\n    mcp_servers: []\n",
    ] {
        let bundle = production_bundle(&deployment_with(extra));
        let export = from_bundle(&bundle, &HostInputs::default(), false).expect("exports");
        assert!(!text(&export, FileRole::Deployment).contains("a comment"));
        let report = read(&export.files);
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
        let again = report.bundle.expect("the export is valid");
        assert_eq!(
            bundle_semantic_digest(&again),
            bundle_semantic_digest(&bundle),
            "{extra}"
        );
        let second = from_bundle(&again, &HostInputs::default(), false).expect("exports");
        assert_eq!(second.files, export.files);
    }
}

#[test]
fn a_template_leaves_what_names_an_environment_and_keeps_references() {
    let bundle = production_bundle(&deployment_with(&format!(
        "{REFERENCED_LOGIN}  public_url: https://gateway.example.test\n"
    )));
    let export = from_bundle(&bundle, &HostInputs::default(), true).expect("exports");
    let found = pointers(&export);
    for pointer in [
        "/spec/admin_login/client_id",
        "/spec/admin_login/redirect_uri",
        "/spec/authentication/providers/0/audience",
        "/spec/authentication/providers/1/issuer",
        "/spec/public_url",
    ] {
        assert!(found.contains(&(pointer, "template_value")), "{pointer}");
    }
    let deployment = text(&export, FileRole::Deployment);
    assert!(!deployment.contains("example.test"), "{deployment}");
    assert!(deployment.contains("secret: \"zqcanary-login\""));
    assert!(read(&export.files).bundle.is_none());
}

#[test]
fn every_variable_named_here_is_a_catalogued_input() {
    let named = SINGLE_PROVIDER
        .iter()
        .chain(LISTENER_INTENTS)
        .map(|(name, _)| *name)
        .chain(RESOURCE_FILES.iter().copied());
    for name in named {
        assert!(catalog::field(name).is_some(), "{name}");
    }
    // Every environment-specific field can carry the placeholder.
    let specific = FIELDS.iter().filter(|field| field.environment_specific());
    assert_eq!(specific.clone().count(), 10);
    for field in specific {
        assert!(field.document_path().is_some(), "{}", field.environment);
    }
    for path in TEMPLATE_OWN_PATHS
        .iter()
        .chain([&PROVIDERS_PATH, &STATE_BACKEND_PATH])
    {
        assert!(
            settings::document_paths().any(|(known, _)| known == *path),
            "{path}"
        );
    }
    for (_, path) in LISTENER_INTENTS {
        assert!(settings::document_paths().any(|(known, _)| known == *path));
    }
}
