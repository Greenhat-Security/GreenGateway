use std::{collections::BTreeMap, ffi::OsString, fs, path::Path};

use gateway_config::{bundle, env_file::EnvFile};
use serde_json::Value;

use super::{block, quoted, Image, TARGETS};
use crate::{
    cli,
    diagnostic::{Code, Exit},
    validate::tests::{assert_no_canary, codes, report, run, Fixture, CANARY},
};

const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn image() -> String {
    format!("ghcr.io/example/greengateway@{DIGEST}")
}

/// A valid bundle whose deployment document has `extra` in its `spec`.
fn bundle_with(extra: &str) -> Fixture {
    let fixture = Fixture::valid();
    fixture.write(
        "deployment.yaml",
        &format!("apiVersion: greengateway.dev/v1alpha1\nkind: GatewayDeployment\nspec:\n  profile: production\n{extra}"),
    );
    let (exit, captured) = run(&["pin", fixture.path()]);
    assert_eq!(exit, Exit::Success, "{}", captured.stderr());
    fixture
}

/// A cluster deployment, whose policy and tools PostgreSQL owns.
fn cluster_bundle() -> Fixture {
    let fixture = Fixture::empty();
    fixture.write(
        "deployment.yaml",
        "apiVersion: greengateway.dev/v1alpha1\nkind: GatewayDeployment\nspec:\n  profile: production\n  state:\n    backend: postgres\n  cluster:\n    deployment_id: payments\n",
    );
    let pin = bundle::sha256_pin(
        &fs::read(fixture.root.join("deployment.yaml")).expect("the deployment reads"),
    );
    fixture.write(
        "bundle.yaml",
        &format!("apiVersion: greengateway.dev/v1alpha1\nkind: GatewayBundle\nmetadata:\n  name: payments-production\nspec:\n  deployment:\n    path: deployment.yaml\n    sha256: \"{pin}\"\n"),
    );
    fixture
}

/// Everything beneath `root`, by path with `/`.
fn tree(root: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, prefix: &str, found: &mut BTreeMap<String, String>) {
        for entry in fs::read_dir(root).expect("the directory lists") {
            let entry = entry.expect("an entry");
            let name = format!(
                "{prefix}{}",
                entry.file_name().into_string().expect("UTF-8")
            );
            if entry.path().is_dir() {
                walk(&entry.path(), &format!("{name}/"), found);
            } else {
                found.insert(
                    name,
                    fs::read_to_string(entry.path()).expect("the file reads"),
                );
            }
        }
    }
    let mut found = BTreeMap::new();
    walk(root, "", &mut found);
    found
}

/// Renders `fixture`, which must succeed, and returns the files and report.
fn rendered(fixture: &Fixture, target: &str) -> (BTreeMap<String, String>, Value) {
    let parent = Fixture::empty();
    let output = parent.root.join("out");
    let image = image();
    let mut words = vec![
        "deploy",
        "render",
        fixture.path(),
        "--target",
        target,
        "--output",
        output.to_str().expect("UTF-8"),
        "--format",
        "json",
    ];
    if target != "cloudflare" {
        words.extend(["--image", image.as_str()]);
    }
    let (exit, captured) = run(&words);
    assert_eq!(exit, Exit::Success, "{}", captured.stdout());
    assert_no_canary(&captured);
    (tree(&output), report(&captured))
}

/// Renders `fixture`, which must be refused with `code` and leave nothing.
fn refused(fixture: &Fixture, target: &str, code: Code) -> Value {
    let parent = Fixture::empty();
    let output = parent.root.join("out");
    let image = image();
    let mut words = vec![
        "deploy",
        "render",
        fixture.path(),
        "--target",
        target,
        "--output",
        output.to_str().expect("UTF-8"),
        "--format",
        "json",
    ];
    if target != "cloudflare" {
        words.extend(["--image", image.as_str()]);
    }
    let (exit, captured) = run(&words);
    assert_eq!(exit, Exit::Invalid, "{}", captured.stdout());
    assert_no_canary(&captured);
    assert_eq!(
        fs::read_dir(&parent.root).expect("lists").count(),
        0,
        "nothing is left behind"
    );
    let found = report(&captured);
    assert_eq!(codes(&found), [code.as_str()]);
    assert_eq!(found["result"]["written"], false);
    found
}

#[test]
fn an_image_must_be_pinned_by_digest() {
    let reference = image();
    assert_eq!(Image::parse(&reference).expect("pinned").digest, DIGEST);
    let tagged = format!("localhost:5000/greengateway:2.0.0@{DIGEST}");
    assert!(Image::parse(&tagged).is_some());
    for refused in [
        "ghcr.io/example/greengateway:latest".to_owned(),
        format!("@{DIGEST}"),
        format!("name@{}", DIGEST.to_uppercase()),
        format!("name@{}", &DIGEST[..DIGEST.len() - 1]),
        format!("name@{DIGEST}0"),
        format!("na\"me@{DIGEST}"),
        format!("na me@{DIGEST}"),
        format!("na\nme@{DIGEST}"),
        format!("name:@{DIGEST}"),
        format!("$name@{DIGEST}"),
        format!("{}@{DIGEST}", "a".repeat(512)),
    ] {
        assert!(Image::parse(&refused).is_none(), "{refused:?}");
    }
}

#[test]
fn the_image_is_required_except_for_cloudflare_which_refuses_it() {
    let fixture = Fixture::valid();
    let parent = Fixture::empty();
    let output = parent.root.join("out");
    let output = output.to_str().expect("UTF-8");
    let pinned = image();
    for (target, given, code) in [
        ("compose", None, Code::MissingOption),
        ("kubernetes", None, Code::MissingOption),
        ("compose", Some("greengateway:latest"), Code::InvalidValue),
        (
            "cloudflare",
            Some(pinned.as_str()),
            Code::ConflictingOptions,
        ),
    ] {
        let mut words = vec![
            "deploy",
            "render",
            fixture.path(),
            "--target",
            target,
            "--output",
            output,
        ];
        words.extend(given.iter().flat_map(|image| ["--image", *image]));
        let (exit, captured) = run(&words);
        assert_eq!(exit, Exit::Usage, "{target} {given:?}");
        assert!(
            captured.stderr().contains(code.as_str()),
            "{target} {given:?}"
        );
        assert!(!Path::new(output).exists());
    }
}

#[test]
fn the_target_must_be_one_the_renderer_knows() {
    let words = [
        "deploy", "render", "b", "--target", "nomad", "--output", "o",
    ];
    let arguments: Vec<OsString> = words.iter().map(OsString::from).collect();
    assert!(cli::parse(&arguments).is_err());
}

#[test]
fn quoted_text_is_a_json_string_and_a_block_keeps_every_byte() {
    for text in [
        "",
        "plain",
        "a\"b\\c",
        "line\nnext\n",
        "é😀\t\u{7f}\u{85}",
        "$x: #",
    ] {
        let quoted = quoted(text);
        assert!(quoted.is_ascii());
        assert_eq!(
            serde_json::from_str::<String>(&quoted).expect("a JSON string"),
            text
        );
    }
    assert_eq!(block("a: 1\n\n  b\n", 4), "|\n    a: 1\n\n      b");
    // What a literal block would change or read differently is quoted.
    for text in [
        "no newline",
        "two\n\n",
        " leading\n",
        "tab\there\n",
        "é\n",
        "\n",
        "",
    ] {
        assert_eq!(block(text, 4), quoted(text), "{text:?}");
    }
}

#[test]
fn rendering_twice_gives_the_same_bytes_and_carries_the_bundle_unchanged() {
    let fixture = Fixture::valid();
    for target in TARGETS {
        let (first, found) = rendered(&fixture, target);
        let (second, _) = rendered(&fixture, target);
        assert_eq!(first, second, "{target}");
        let listed: Vec<_> = found["result"]["files"]
            .as_array()
            .expect("files")
            .iter()
            .map(|path| path.as_str().expect("a path").to_owned())
            .collect();
        let mut sorted = listed.clone();
        sorted.sort();
        assert_eq!(
            sorted,
            first.keys().cloned().collect::<Vec<_>>(),
            "{target}"
        );
        let digest = found["result"]["bundle"]["sourceDigest"]
            .as_str()
            .expect("a digest");
        assert!(first["README.md"].contains(digest), "{target}");
    }
    let (compose, _) = rendered(&fixture, "compose");
    for (name, bytes) in tree(&fixture.root) {
        assert_eq!(compose[&format!("bundle/{name}")], bytes, "{name}");
    }
    let (kubernetes, _) = rendered(&fixture, "kubernetes");
    for (name, bytes) in tree(&fixture.root) {
        assert!(
            kubernetes["configmap.yaml"].contains(&block(&bytes, 4)),
            "{name}"
        );
    }
}

#[test]
fn the_containers_are_locked_down_and_name_what_they_run() {
    let fixture = Fixture::valid();
    let (compose, found) = rendered(&fixture, "compose");
    let digest = found["result"]["bundle"]["sourceDigest"]
        .as_str()
        .expect("a digest")
        .to_owned();
    let compose = &compose["compose.yaml"];
    for expected in [
        "user: \"10001:10001\"",
        "read_only: true",
        "cap_drop: [ALL]",
        "no-new-privileges:true",
        &image(),
        DIGEST,
        &digest,
        "\"127.0.0.1:8080:8080\"",
    ] {
        assert!(compose.contains(expected), "{expected}");
    }
    let (kubernetes, _) = rendered(&fixture, "kubernetes");
    let deployment = &kubernetes["deployment.yaml"];
    for expected in [
        "runAsNonRoot: true",
        "runAsUser: 10001",
        "readOnlyRootFilesystem: true",
        "allowPrivilegeEscalation: false",
        "drop: [\"ALL\"]",
        "type: RuntimeDefault",
        "automountServiceAccountToken: false",
        "path: /startupz",
        "path: /livez",
        "path: /readyz",
        &image(),
        DIGEST,
        &digest,
    ] {
        assert!(deployment.contains(expected), "{expected}");
    }
    assert!(kubernetes["configmap.yaml"].contains("immutable: true"));
    // The gateway refuses a plain ConfigMap volume: its root is world-writable
    // and not sticky.
    assert!(deployment.contains(
        "        - name: bundle\n          projected:\n            sources:\n              - configMap:\n"
    ));
}

#[test]
fn a_standalone_pod_owns_its_state_and_a_cluster_pod_has_none() {
    let standalone = bundle_with("  state:\n    stores: [audit]\n");
    let (files, _) = rendered(&standalone, "kubernetes");
    assert!(files["deployment.yaml"].contains("replicas: 1\n"));
    assert!(files["deployment.yaml"].contains("type: Recreate"));
    assert!(files
        .values()
        .any(|text| text.contains("kind: PersistentVolumeClaim")));
    assert!(!files.contains_key("migrate.yaml"));

    let cluster = cluster_bundle();
    let (files, _) = rendered(&cluster, "kubernetes");
    assert!(!files
        .values()
        .any(|text| text.contains("kind: PersistentVolumeClaim")));
    assert!(!files["deployment.yaml"].contains("type: Recreate"));
    let migrate = &files["migrate.yaml"];
    assert!(migrate.contains("kind: Job"));
    assert!(migrate.contains("payments-production-migration"));
    // Only the job runs DDL, and applying the directory does not start it.
    assert!(!files["deployment.yaml"].contains("migrat"));
    assert!(!files["kustomization.yaml"].contains("migrate.yaml"));
    // Replicas with other static settings never become ready beside the old
    // ones, so the steps for a change stop those first.
    let steps = &files["README.md"];
    assert!(steps.contains("kubectl scale deployment/payments-production --replicas=0\n"));
    assert!(steps.contains("app.kubernetes.io/instance=payments-production,"));

    let (files, _) = rendered(&cluster, "compose");
    let compose = &files["compose.yaml"];
    assert!(compose.contains("profiles: [migrate]"));
    assert!(!compose.contains("prepare-state"));
}

#[test]
fn a_secret_is_a_file_named_by_its_alias_and_never_a_value() {
    let fixture = bundle_with(&format!("  upstream:\n    url: {{ secret: {CANARY} }}\n"));
    for (target, file) in [
        ("compose", "compose.yaml"),
        ("kubernetes", "deployment.yaml"),
    ] {
        // `rendered` checks that the report does not name the alias.
        let (files, _) = rendered(&fixture, target);
        let name = format!("alias-{CANARY}.secret");
        assert!(files[file].contains(&name), "{target}");
        assert!(files["README.md"].contains(&name), "{target}");
        assert!(!files.values().any(|text| text.contains("kind: Secret")));
    }
    // The Worker has no reference form for an upstream URL.
    let found = refused(&fixture, "cloudflare", Code::RenderNotProjectable);
    assert_eq!(
        found["result"]["notProjectable"],
        serde_json::json!(["/spec/upstream/url"])
    );
}

#[test]
fn a_listener_a_container_cannot_be_reached_on_is_refused() {
    for (extra, path) in [
        (
            "  listeners:\n    public:\n      address: \"127.0.0.1:8080\"\n",
            "/spec/listeners/public/address",
        ),
        (
            "  listeners:\n    admin:\n      address: \"192.0.2.10:9090\"\n",
            "/spec/listeners/admin/address",
        ),
    ] {
        let fixture = bundle_with(extra);
        for target in ["compose", "kubernetes"] {
            let found = refused(&fixture, target, Code::RenderListenerUnreachable);
            assert_eq!(
                found["result"]["notProjectable"],
                serde_json::json!([path]),
                "{target}"
            );
        }
    }
}

#[test]
fn an_admin_listener_is_never_published_beyond_the_host() {
    let open = bundle_with("  listeners:\n    admin:\n      address: \"0.0.0.0:9090\"\n");
    let (files, _) = rendered(&open, "compose");
    assert!(files["compose.yaml"].contains("\"127.0.0.1:9090:9090\""));
    assert!(!files["compose.yaml"].contains("\"9090:9090\""));
    let loopback = bundle_with("  listeners:\n    admin:\n      address: \"127.0.0.1:9090\"\n");
    let (files, _) = rendered(&loopback, "compose");
    assert!(!files["compose.yaml"].contains("9090"));
}

#[test]
fn kubernetes_refuses_what_its_probes_or_names_cannot_serve() {
    let mutual = bundle_with(
        "  listeners:\n    public:\n      tls: required\n      client_certificates: required\n    tls:\n      client_certificate_identity: spiffe\n",
    );
    refused(&mutual, "kubernetes", Code::RenderNotProjectable);

    let fixture = Fixture::valid();
    let manifest = fs::read_to_string(fixture.root.join("bundle.yaml")).expect("reads");
    fixture.write(
        "bundle.yaml",
        &manifest.replace("payments-production", &"a".repeat(45)),
    );
    refused(&fixture, "kubernetes", Code::RenderNameUnusable);
}

#[test]
fn cloudflare_variables_compile_as_the_gateway_would_read_them() {
    let fixture = bundle_with("  state:\n    stores: [audit]\n");
    let (files, found) = rendered(&fixture, "cloudflare");
    assert_eq!(
        codes(&found),
        [
            Code::RenderRedeployOnly.as_str(),
            Code::RenderEphemeralState.as_str()
        ]
    );
    let document: Value = serde_json::from_str(&files["vars.json"]).expect("JSON");
    let variables = document["vars"].as_object().expect("variables");
    let text: String = variables
        .iter()
        // The Worker's own input, which the entrypoint consumes.
        .filter(|(name, _)| *name != "GATEWAY_SECRET_FILES_DIR")
        .map(|(name, value)| format!("{name}={}\n", value.as_str().expect("a string")))
        .collect();
    EnvFile::parse(&text)
        .compile()
        .unwrap_or_else(|_| panic!("the variables should compile: {text}"));
    let carried: Value = serde_json::from_str(&files["secret-files.json"]).expect("JSON");
    let policy = carried["policy.json"]["text"].as_str().expect("the policy");
    assert_eq!(
        serde_json::from_str::<Value>(policy).expect("JSON"),
        serde_json::json!({"schema_version": "0.1.0", "default_action": "deny"})
    );
}

#[test]
fn cloudflare_refuses_a_bundle_its_variables_cannot_hold_or_serve() {
    // Each tool is within its own bounds; together they pass 5 KB.
    let tools: Vec<_> = (0..8)
        .map(|index| {
            serde_json::json!({
                "name": format!("tool_{index}"),
                "description": "x".repeat(900),
                "input_json_schema": {"type": "object", "properties": {}, "additionalProperties": false},
                "upstream": {"method": "GET", "path_template": "/orders"},
            })
        })
        .collect();
    let large = Fixture::valid();
    large.write(
        "tools.json",
        &serde_json::json!({"schema_version": "0.1.0", "tools": tools}).to_string(),
    );
    let (exit, captured) = run(&["pin", large.path()]);
    assert_eq!(exit, Exit::Success, "{}", captured.stderr());
    refused(&large, "cloudflare", Code::RenderTooLarge);

    let tls = bundle_with("  listeners:\n    public:\n      tls: required\n");
    let found = refused(&tls, "cloudflare", Code::RenderNotProjectable);
    assert_eq!(
        found["result"]["notProjectable"],
        serde_json::json!(["/spec/listeners/public/tls"])
    );
}

#[test]
fn an_invalid_bundle_or_a_used_output_directory_is_refused() {
    let fixture = Fixture::valid();
    fixture.write("policy.json", "{}\n");
    let parent = Fixture::empty();
    let output = parent.root.join("out");
    let image = image();
    let words = [
        "deploy",
        "render",
        fixture.path(),
        "--target",
        "compose",
        "--output",
        output.to_str().expect("UTF-8"),
        "--image",
        &image,
    ];
    let (exit, _) = run(&words);
    assert_eq!(exit, Exit::Invalid);
    assert!(!output.exists());

    let valid = Fixture::valid();
    parent.write("kept", "kept\n");
    let words = [
        "deploy",
        "render",
        valid.path(),
        "--target",
        "compose",
        "--output",
        parent.path(),
        "--image",
        &image,
    ];
    let (exit, captured) = run(&words);
    assert_eq!(exit, Exit::Conflict);
    assert!(captured.stderr().contains(Code::DestinationExists.as_str()));
    assert_eq!(tree(&parent.root).len(), 1);
}
