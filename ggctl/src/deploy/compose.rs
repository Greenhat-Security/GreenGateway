//! Docker Compose: a read-only bundle mount, a named volume for the state,
//! Compose file secrets under `/run/secrets`, and a locked-down container.

use super::{quoted, Release, Rendered, BUNDLE_MOUNT, BUSYBOX, DATABASE_URL, GATEWAY_UID};
use crate::output::NewFile;

const SECRETS_ROOT: &str = "/run/secrets";
const STATE_DIRECTORY: &str = super::STATE_MOUNT;
const MIGRATION_URL: &str = "database-url-migration";

pub(super) fn render(release: &Release<'_>) -> Rendered {
    let mut files = vec![NewFile::new("compose.yaml", compose_file(release))];
    files.extend(
        release
            .bundle
            .source_files()
            .iter()
            .map(|file| NewFile::new(format!("bundle/{}", file.name.as_str()), file.bytes.clone())),
    );
    files.push(NewFile::new("README.md", readme(release)));
    Rendered {
        files,
        notes: Vec::new(),
    }
}

/// Compose interpolates `$` in every value.
fn value(text: &str) -> String {
    quoted(text).replace('$', "$$")
}

fn compose_file(release: &Release<'_>) -> String {
    let needs = &release.needs;
    let secrets: Vec<String> = release
        .secret_files()
        .into_iter()
        .map(|file| file.name)
        .collect();
    let mut text = format!(
        "# Rendered by ggctl deploy render. See README.md.\nname: {}\nservices:\n  gateway:\n",
        value(release.name())
    );
    text.push_str(&service(release, &secrets));
    text.push_str(&format!(
        "    stop_signal: SIGTERM\n    stop_grace_period: {}s\n    restart: unless-stopped\n",
        release.stop_seconds()
    ));
    text.push_str("    ports:\n");
    for port in ports(release) {
        text.push_str(&format!("      - {}\n", value(&port)));
    }
    let public = needs.public;
    if public.tls {
        // The probe checks the certificate, which names no loopback address.
        text.push_str("    healthcheck:\n      disable: true\n");
    } else {
        text.push_str(&format!(
            "    healthcheck:\n      test:\n        - CMD\n        - /usr/local/bin/gateway\n        - healthcheck\n        - {}\n      interval: 5s\n      timeout: 3s\n      retries: 12\n      start_period: 15s\n",
            value(&format!("http://127.0.0.1:{}/readyz", public.address.port()))
        ));
    }
    if needs.state_directory {
        text.push_str(&format!(
            concat!(
                "    depends_on:\n",
                "      prepare-state:\n",
                "        condition: service_completed_successfully\n",
                "  # Gives a new state volume to the gateway's account, once.\n",
                "  prepare-state:\n",
                "    image: {image}\n",
                "    user: \"0:0\"\n",
                "    network_mode: none\n",
                "    read_only: true\n",
                "    cap_drop: [ALL]\n",
                "    cap_add: [CHOWN]\n",
                "    security_opt: [\"no-new-privileges:true\"]\n",
                "    command:\n",
                "      - /bin/sh\n",
                "      - -euc\n",
                "      - '[ \"$$(stat -c %u /state)\" = {uid} ] || {{ chmod 0700 /state; chown {uid}:{uid} /state; }}'\n",
                "    volumes:\n",
                "      - type: volume\n",
                "        source: state\n",
                "        target: /state\n",
            ),
            image = value(BUSYBOX),
            uid = GATEWAY_UID,
        ));
    }
    if needs.cluster {
        text.push_str(
            "  # Run by hand: docker compose run --rm migrate\n  migrate:\n    profiles: [migrate]\n    command: [migrate, up]\n",
        );
        text.push_str(&service(release, &migration_secrets()));
        text.push_str("    restart: \"no\"\n    healthcheck:\n      disable: true\n");
    }
    if needs.state_directory {
        text.push_str("volumes:\n  state:\n");
    }
    let mut declared = secrets;
    if needs.cluster {
        declared.push(MIGRATION_URL.to_owned());
        declared.sort();
    }
    if !declared.is_empty() {
        text.push_str("secrets:\n");
        for name in declared {
            text.push_str(&format!(
                "  {}:\n    file: {}\n",
                value(&name),
                value(&format!("./secrets/{name}"))
            ));
        }
    }
    text
}

/// The migration job reads the schema owner's connection string under the
/// serving role's name, and no other secret.
fn migration_secrets() -> Vec<String> {
    vec![MIGRATION_URL.to_owned()]
}

/// What the gateway and its migration job share.
fn service(release: &Release<'_>, secrets: &[String]) -> String {
    let mut text = format!(
        concat!(
            "    image: {image}\n",
            "    user: \"{uid}:{uid}\"\n",
            "    read_only: true\n",
            "    cap_drop: [ALL]\n",
            "    security_opt: [\"no-new-privileges:true\"]\n",
            "    tmpfs: [\"/tmp:size=16m,mode=1777\"]\n",
            "    labels:\n",
        ),
        image = value(release.image.reference),
        uid = GATEWAY_UID,
    );
    for (key, digest) in release.identity() {
        text.push_str(&format!("      {key}: {}\n", value(&digest)));
    }
    text.push_str("    environment:\n");
    for (name, setting) in release.environment(SECRETS_ROOT, STATE_DIRECTORY) {
        text.push_str(&format!("      {name}: {}\n", value(&setting)));
    }
    text.push_str(&format!(
        "    volumes:\n      - type: bind\n        source: ./bundle\n        target: {BUNDLE_MOUNT}\n        read_only: true\n"
    ));
    if release.needs.state_directory {
        text.push_str(&format!(
            "      - type: volume\n        source: state\n        target: {STATE_DIRECTORY}\n"
        ));
    }
    if !secrets.is_empty() {
        text.push_str("    secrets:\n");
        for name in secrets {
            let target = if name == MIGRATION_URL {
                DATABASE_URL
            } else {
                name
            };
            text.push_str(&format!(
                "      - source: {}\n        target: {}\n",
                value(name),
                value(target)
            ));
        }
    }
    text
}

/// A listener without TLS, and the admin listener always, is published to
/// this host only.
fn ports(release: &Release<'_>) -> Vec<String> {
    let needs = &release.needs;
    let public = needs.public.address.port();
    let mut ports = vec![if needs.public.tls {
        format!("{public}:{public}")
    } else {
        format!("127.0.0.1:{public}:{public}")
    }];
    let local = [
        release.published_admin_port(),
        needs.grpc.map(|grpc| grpc.port()),
    ];
    ports.extend(
        local
            .into_iter()
            .flatten()
            .map(|port| format!("127.0.0.1:{port}:{port}")),
    );
    ports
}

fn readme(release: &Release<'_>) -> String {
    let needs = &release.needs;
    let mut text = release.heading("Docker Compose");
    let mut step = 0;
    let mut next = |title: &str| {
        step += 1;
        format!("## {step}. {title}\n\n")
    };
    let mut table = release.secrets_table();
    if needs.cluster {
        table.push_str(&format!(
            "- `{MIGRATION_URL}`: the connection string of the role that owns the schema, for `migrate` only\n"
        ));
    }
    if !table.is_empty() {
        text.push_str(&next("Supply the secrets"));
        text.push_str(&format!(
            "Create `secrets/` beside `compose.yaml`, never in source control, with:\n\n{table}\nThen give the files to the container's account. The gateway refuses a file another account can read:\n\n```sh\nsudo chown -R {GATEWAY_UID}:{GATEWAY_UID} secrets\nsudo chmod 0700 secrets\nsudo sh -c 'chmod 0400 secrets/*'\n```\n\n"
        ));
    }
    if needs.cluster {
        text.push_str(&next("Create the schema"));
        text.push_str("Run this before the first start and before each upgrade, then load the first policy as the cutover runbook (docs/deployment/cutover.md) describes. The gateway does not serve without one.\n\n```sh\ndocker compose run --rm migrate\n```\n\n");
    }
    text.push_str(&next("Start"));
    text.push_str("```sh\ndocker compose up -d --wait\n```\n\n");
    if needs.public.tls {
        text.push_str("The container has no health check, because the certificate does not name its loopback address: check `/readyz` through the published port.\n\n");
    } else {
        text.push_str(&format!(
            "The gateway listens on `127.0.0.1:{}` of this host, without TLS. Put a proxy that terminates TLS in front of it.\n\n",
            needs.public.address.port()
        ));
    }
    text.push_str("## Change or roll back\n\nRender the changed bundle, or the earlier one, into a new directory, move `secrets/` there, and run `docker compose up -d --wait` in it. The project name is the bundle's, so the state volume is kept. A gateway that refuses the bundle never becomes healthy.\n");
    text
}
