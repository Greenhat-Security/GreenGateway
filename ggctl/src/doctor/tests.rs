use serde_json::Value;

use super::*;
use crate::validate::tests::{assert_no_canary, codes, report, run, Fixture, CANARY, DENY_POLICY};

/// `(id, status, reason)` for every check of a doctor report.
fn statuses(report: &Value) -> Vec<(String, String, String)> {
    report["result"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .map(|check| {
            let field = |name: &str| check[name].as_str().expect(name).to_owned();
            (field("id"), field("status"), field("reason"))
        })
        .collect()
}

fn expected(rows: &[(&str, &str, &str)]) -> Vec<(String, String, String)> {
    rows.iter()
        .map(|(id, status, reason)| ((*id).to_owned(), (*status).to_owned(), (*reason).to_owned()))
        .collect()
}

#[test]
fn a_valid_production_bundle_passes_every_check() {
    let fixture = Fixture::valid();
    let (exit, captured) = run(&["doctor", fixture.path(), "--format", "json"]);
    assert_eq!(exit, Exit::Success);
    let report = report(&captured);
    assert_eq!(report["command"], "doctor");
    assert!(codes(&report).is_empty());
    assert_eq!(
        statuses(&report),
        expected(&[
            ("bundle.files", "pass", "doctor.passed"),
            ("bundle.syntax", "pass", "doctor.passed"),
            ("bundle.compatibility", "pass", "doctor.passed"),
            ("bundle.structure", "pass", "doctor.passed"),
            ("bundle.references", "pass", "doctor.passed"),
            ("bundle.resources", "pass", "doctor.passed"),
            ("bundle.profile", "pass", "doctor.passed"),
            ("bundle.unreferenced_entries", "pass", "doctor.passed"),
            ("resources.production_validators", "pass", "doctor.passed"),
            ("deployment.profile", "pass", "doctor.passed"),
            ("bundle.secret_references", "skipped", "doctor.not_declared"),
        ])
    );
    let checks = report["result"]["checks"].as_array().expect("checks");
    assert_eq!(checks[7]["severity"], "warning");
    assert_eq!(checks[8]["severity"], "error");
    assert_eq!(checks[9]["severity"], "warning");
    assert_eq!(checks[10]["severity"], "warning");
    assert!(checks.iter().all(
        |check| check["remediation"] == "docs/ggctl.md#doctor-checks"
            && check["durationMs"].is_u64()
    ));
    assert_eq!(report["result"]["bundle"]["name"], "payments-production");

    let (exit, captured) = run(&["doctor", fixture.path()]);
    assert_eq!(exit, Exit::Success);
    let stdout = captured.stdout();
    assert!(stdout
        .starts_with("bundle payments-production (greengateway.dev/v1alpha1): offline checks\n"));
    assert!(stdout.contains("\n  pass     resources.production_validators  doctor.passed\n"));
    assert!(stdout.ends_with("\nno required check failed\n"));
    assert!(captured.stderr().is_empty());
}

#[test]
fn a_failed_stage_fails_the_doctor_and_unproven_stages_are_skipped_not_passed() {
    let fixture = Fixture::valid();
    fixture.write(
        "policy.json",
        &format!("{{\"schema_version\": \"0.1.0\", \"{CANARY}\": true}}\n"),
    );
    let (exit, captured) = run(&["doctor", fixture.path(), "--format", "json"]);
    assert_eq!(exit, Exit::Invalid);
    let report = report(&captured);
    assert_eq!(
        codes(&report),
        ["bundle.digest_mismatch", "doctor.required_check_failed"]
    );
    assert_eq!(
        statuses(&report),
        expected(&[
            ("bundle.files", "skipped", "doctor.incomplete"),
            ("bundle.syntax", "skipped", "doctor.incomplete"),
            ("bundle.compatibility", "skipped", "doctor.incomplete"),
            ("bundle.structure", "skipped", "doctor.incomplete"),
            ("bundle.references", "fail", "bundle.digest_mismatch"),
            ("bundle.resources", "skipped", "doctor.incomplete"),
            ("bundle.profile", "skipped", "doctor.incomplete"),
            (
                "bundle.unreferenced_entries",
                "skipped",
                "doctor.incomplete"
            ),
            (
                "resources.production_validators",
                "skipped",
                "doctor.incomplete"
            ),
            ("deployment.profile", "skipped", "doctor.incomplete"),
            ("bundle.secret_references", "skipped", "doctor.incomplete"),
        ])
    );
    assert_eq!(
        report["result"]["checks"][4]["remediation"],
        "docs/configuration-bundles.md#diagnostics"
    );
    assert_no_canary(&captured);

    let (exit, captured) = run(&["doctor", fixture.path()]);
    assert_eq!(exit, Exit::Invalid);
    assert!(captured.stdout().ends_with("\na required check failed\n"));
    assert!(captured
        .stderr()
        .starts_with("ggctl: error: bundle.digest_mismatch: "));
    assert!(captured
        .stderr()
        .contains("ggctl: error: doctor.required_check_failed: a required doctor check failed\n"));
}

#[test]
fn advice_and_skips_never_fail_the_doctor() {
    // A development bundle: the policy invariants do not apply, and the
    // profile is reported as advice.
    let allow = "{\"schema_version\": \"0.1.0\", \"default_action\": \"allow\"}\n";
    let fixture = Fixture::with("development", allow);
    fixture.write("notes.txt", "unreferenced\n");
    let (exit, captured) = run(&["doctor", fixture.path(), "--format", "json"]);
    assert_eq!(exit, Exit::Success);
    assert_eq!(
        statuses(&report(&captured))[6..],
        expected(&[
            ("bundle.profile", "pass", "doctor.passed"),
            (
                "bundle.unreferenced_entries",
                "warning",
                "bundle.unreferenced_entry"
            ),
            ("resources.production_validators", "pass", "doctor.passed"),
            (
                "deployment.profile",
                "warning",
                "doctor.development_profile"
            ),
            ("bundle.secret_references", "skipped", "doctor.not_declared"),
        ])[..]
    );

    let fixture = Fixture::with("migration", DENY_POLICY);
    let (exit, captured) = run(&["doctor", fixture.path(), "--format", "json"]);
    assert_eq!(exit, Exit::Success);
    assert_eq!(
        statuses(&report(&captured))[9],
        (
            "deployment.profile".to_owned(),
            "warning".to_owned(),
            "doctor.migration_profile".to_owned()
        )
    );

    // A policy left to a cluster's control plane is not checked here.
    let fixture = Fixture::valid();
    fixture.write(
        "deployment.yaml",
        "apiVersion: greengateway.dev/v1alpha1\nkind: GatewayDeployment\nspec:\n  profile: production\n  state:\n    backend: postgres\n",
    );
    fixture.pin("      source: server\n");
    let manifest = std::fs::read_to_string(fixture.root.join("bundle.yaml")).expect("a manifest");
    let (head, tools) = manifest.split_once("    tools:\n").expect("tools");
    let (_, connections) = tools.split_once("    connections:\n").expect("connections");
    fixture.write(
        "bundle.yaml",
        &format!("{head}    tools:\n      source: server\n    connections:\n{connections}"),
    );
    let (exit, captured) = run(&["doctor", fixture.path(), "--format", "json"]);
    assert_eq!(exit, Exit::Success);
    let found = statuses(&report(&captured));
    assert_eq!(
        found[6],
        (
            "bundle.profile".to_owned(),
            "skipped".to_owned(),
            "doctor.server_managed".to_owned()
        )
    );
    // Nor is there a tools document for the validators to read.
    assert_eq!(
        found[8],
        (
            "resources.production_validators".to_owned(),
            "skipped".to_owned(),
            "doctor.not_declared".to_owned()
        )
    );
}

#[test]
fn a_document_only_the_production_validator_refuses_fails_its_check() {
    // Route hosts that differ only in case pass the published schema; the
    // production policy validator refuses them.
    let policy = format!(
        "{{\"schema_version\": \"0.1.0\", \"routes\": [{{\"path_prefix\": \"/a\", \"permission\": \"p\", \"hosts\": [\"{CANARY}.example\", \"{}.example\"]}}]}}\n",
        CANARY.to_ascii_uppercase()
    );
    let fixture = Fixture::with("production", &policy);
    let (exit, captured) = run(&["doctor", fixture.path(), "--format", "json"]);
    assert_eq!(exit, Exit::Invalid);
    let report = report(&captured);
    assert_eq!(
        codes(&report),
        ["resource.invalid", "doctor.required_check_failed"]
    );
    let found = statuses(&report);
    assert_eq!(
        found[5],
        (
            "bundle.resources".to_owned(),
            "fail".to_owned(),
            "resource.invalid".to_owned()
        )
    );
    assert_eq!(
        found[8],
        (
            "resources.production_validators".to_owned(),
            "fail".to_owned(),
            "resource.invalid".to_owned()
        )
    );
    assert_eq!(
        report["result"]["checks"][8]["remediation"],
        "docs/configuration-bundles.md#diagnostics"
    );
    assert_no_canary(&captured);
}

#[test]
fn a_bundle_that_cannot_be_read_fails_with_exit_1() {
    let fixture = Fixture::empty();
    let missing = fixture.root.join("missing");
    let (exit, captured) = run(&[
        "doctor",
        missing.to_str().expect("UTF-8"),
        "--format",
        "json",
    ]);
    assert_eq!(exit, Exit::Failure);
    let found = report(&captured);
    assert!(found["result"].get("bundle").is_none());
    let found = statuses(&found);
    assert_eq!(
        found[0],
        (
            "bundle.files".to_owned(),
            "fail".to_owned(),
            "bundle.root_unavailable".to_owned()
        )
    );
    assert_eq!(
        found[8],
        (
            "resources.production_validators".to_owned(),
            "skipped".to_owned(),
            "doctor.incomplete".to_owned()
        )
    );
}

/// Offline, a secret reference is reported as present but unchecked, never
/// as present and checked (ADR-0008), and its alias ID is never printed.
#[test]
fn secret_references_are_reported_unchecked_never_present() {
    let row = |found: &[(String, String, String)]| found.last().cloned().expect("a check");
    let fixture = Fixture::with(
        "production
  upstream:
    url: { secret: orders-a }",
        DENY_POLICY,
    );
    let (exit, captured) = run(&["doctor", fixture.path(), "--format", "json"]);
    assert_eq!(exit, Exit::Success);
    let found = report(&captured);
    assert!(codes(&found).is_empty());
    let checks = found["result"]["checks"].as_array().expect("checks");
    let last = checks.last().expect("a check");
    assert_eq!(last["severity"], "warning");
    assert_eq!(last["remediation"], "docs/ggctl.md#doctor-checks");
    assert_eq!(
        row(&statuses(&found)),
        (
            "bundle.secret_references".to_owned(),
            "skipped".to_owned(),
            "doctor.secret_presence_unchecked".to_owned()
        )
    );
    assert!(!captured.stdout().contains("orders-a"));
    assert!(!captured.stderr().contains("orders-a"));
    let (exit, captured) = run(&["doctor", fixture.path()]);
    assert_eq!(exit, Exit::Success);
    assert!(captured.stdout().contains(
        "
  skipped  bundle.secret_references         doctor.secret_presence_unchecked
"
    ));
    assert!(!captured.stdout().contains("orders-a"));
    assert!(!captured.stderr().contains("orders-a"));

    let fixture = Fixture::valid();
    let (_, captured) = run(&["doctor", fixture.path(), "--format", "json"]);
    assert_eq!(row(&statuses(&report(&captured))).2, "doctor.not_declared");

    let fixture = Fixture::empty();
    let missing = fixture.root.join("missing");
    let (exit, captured) = run(&[
        "doctor",
        missing.to_str().expect("UTF-8"),
        "--format",
        "json",
    ]);
    assert_eq!(exit, Exit::Failure);
    assert_eq!(
        row(&statuses(&report(&captured))),
        (
            "bundle.secret_references".to_owned(),
            "skipped".to_owned(),
            "doctor.incomplete".to_owned()
        )
    );
}

#[test]
fn every_check_and_reason_is_documented() {
    let reference =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/ggctl.md"))
            .expect("docs/ggctl.md should be readable")
            .replace("\r\n", "\n");
    let section = |heading: &str| -> String {
        let start = reference
            .find(&format!("\n### {heading}\n"))
            .unwrap_or_else(|| panic!("docs/ggctl.md has no `### {heading}` section"));
        let body = &reference[start + heading.len() + 6..];
        body.find("\n#").map_or(body, |end| &body[..end]).to_owned()
    };
    let rows = |section: &str| -> Vec<String> {
        section
            .lines()
            .filter_map(|line| line.strip_prefix("| `"))
            .filter_map(|line| line.split_once('`'))
            .map(|(name, _)| name.to_owned())
            .collect()
    };
    let checks: Vec<_> = Stage::ALL
        .iter()
        .map(|stage| stage.id())
        .chain(OTHER_CHECKS.iter().copied())
        .collect();
    assert_eq!(rows(&section("Doctor checks")), checks);
    assert_eq!(
        rows(&section("Environment doctor checks")),
        ENVIRONMENT_CHECKS
    );
    assert_eq!(
        rows(&section("State directory doctor checks")),
        STATE_DIR_CHECKS
    );
    let reasons: Vec<_> = Reason::ALL.iter().map(|reason| reason.as_str()).collect();
    assert_eq!(rows(&section("Doctor reasons")), reasons);
}

/// The published report schema names exactly the checks a doctor reports.
#[test]
fn the_report_schema_lists_every_check() {
    let schema = gateway_config::documents::published_schema(
        gateway_config::documents::API_VERSION_V1ALPHA1,
        gateway_config::documents::REPORT_KIND,
    )
    .expect("the report schema is published");
    let schema: Value = serde_json::from_str(schema.json).expect("JSON");
    let listed: Vec<_> = schema["$defs"]["check"]["properties"]["id"]["enum"]
        .as_array()
        .expect("an enum of check IDs")
        .iter()
        .map(|id| id.as_str().expect("a check ID").to_owned())
        .collect();
    let checks: Vec<_> = Stage::ALL
        .iter()
        .map(|stage| stage.id())
        .chain(OTHER_CHECKS.iter().copied())
        .chain(ENVIRONMENT_CHECKS.iter().copied())
        .chain(STATE_DIR_CHECKS.iter().copied())
        .collect();
    assert_eq!(listed, checks);
}
