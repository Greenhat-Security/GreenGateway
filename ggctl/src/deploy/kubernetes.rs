//! Kubernetes: an immutable ConfigMap named by the bundle's digest, one
//! Secret the operator creates, and a Deployment that meets the `restricted`
//! Pod Security Standard. A standalone deployment runs one replica over a
//! PersistentVolumeClaim; a cluster runs two over PostgreSQL, with a separate
//! migration Job.
//!
//! The init container copies each Secret file into memory: the gateway
//! refuses a credential that is a link or that its group can read, and a
//! Secret volume's files are both. It also keeps the state in a directory of
//! the gateway's own beneath the volume, which Kubernetes makes writable by
//! its group.

use std::fmt::Write as _;

use super::{
    block, quoted, short, Refusal, Release, Rendered, BUNDLE_MOUNT, BUSYBOX, DATABASE_URL,
    GATEWAY_UID, STATE_MOUNT,
};
use crate::{
    diagnostic::{Code, Diagnostic},
    output::NewFile,
};

/// Every object's name is the bundle's with at most this many bytes more,
/// within a label's 63.
const MAX_NAME_SUFFIX: usize = "-migrate-0123456789".len();
/// Kubernetes refuses a larger ConfigMap; the rest of the object counts too.
const MAX_CONFIG_MAP_BYTES: usize = 1_000_000;
const SECRETS_ROOT: &str = "/run/greengateway/secrets";
const HINT_NAME: &str =
    "for Kubernetes, metadata.name starts with a letter and has at most 44 characters";

pub(super) fn render(release: &Release<'_>) -> Result<Rendered, Refusal> {
    let name = release.name();
    // A Service name starts with a letter, though a bundle's need not.
    if name.len() + MAX_NAME_SUFFIX > 63
        || !name.starts_with(|first: char| first.is_ascii_lowercase())
    {
        return Err(Diagnostic::new(Code::RenderNameUnusable)
            .with_hint(HINT_NAME)
            .into());
    }
    let files = release.bundle.source_files();
    if files
        .iter()
        .map(|file| file.name.as_str().len() + file.bytes.len())
        .sum::<usize>()
        > MAX_CONFIG_MAP_BYTES
    {
        return Err(Code::RenderTooLarge.into());
    }
    if release.needs.public.client_certificate_required {
        // The kubelet presents no client certificate to a probe.
        return Err(Refusal {
            diagnostic: Diagnostic::new(Code::RenderNotProjectable),
            paths: vec!["/spec/listeners/public/client_certificates"],
        });
    }
    let mut resources = vec![NewFile::new("configmap.yaml", config_map(release))];
    if release.needs.state_directory {
        resources.push(NewFile::new("state.yaml", state(release)));
    }
    resources.push(NewFile::new("deployment.yaml", deployment(release)));
    resources.push(NewFile::new("service.yaml", service(release)));
    if release.needs.cluster {
        resources.push(NewFile::new("disruption.yaml", disruption(release)));
    }
    let mut kustomization = String::from(
        "# Rendered by ggctl deploy render. See README.md.\napiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n",
    );
    for resource in &resources {
        let _ = writeln!(kustomization, "  - {}", resource.path);
    }
    let mut files = resources;
    files.push(NewFile::new("kustomization.yaml", kustomization));
    if release.needs.cluster {
        files.push(NewFile::new("migrate.yaml", migrate(release)));
    }
    files.push(NewFile::new("README.md", readme(release)));
    Ok(Rendered {
        files,
        notes: Vec::new(),
    })
}

fn config_map_name(release: &Release<'_>) -> String {
    format!("{}-bundle-{}", release.name(), release.short_digest())
}

/// The object's head: its identity, and the labels it is found by.
fn head(release: &Release<'_>, api_version: &str, kind: &str, name: &str) -> String {
    let mut text = format!(
        "# Rendered by ggctl deploy render. See README.md.\napiVersion: {api_version}\nkind: {kind}\nmetadata:\n  name: {}\n  labels:\n{}  annotations:\n",
        quoted(name),
        labels(release, "gateway", 4)
    );
    text.push_str(&annotations(release, 4));
    text
}

fn labels(release: &Release<'_>, component: &str, indent: usize) -> String {
    let pad = " ".repeat(indent);
    format!(
        "{pad}app.kubernetes.io/name: greengateway\n{pad}app.kubernetes.io/instance: {}\n{pad}app.kubernetes.io/component: {component}\n",
        quoted(release.name())
    )
}

fn annotations(release: &Release<'_>, indent: usize) -> String {
    let pad = " ".repeat(indent);
    release
        .identity()
        .iter()
        .map(|(key, digest)| format!("{pad}{key}: {}\n", quoted(digest)))
        .collect()
}

fn config_map(release: &Release<'_>) -> String {
    let mut text = head(release, "v1", "ConfigMap", &config_map_name(release));
    text.push_str("immutable: true\ndata:\n");
    for file in release.bundle.source_files() {
        // The reader accepted only UTF-8.
        let contents = String::from_utf8_lossy(&file.bytes);
        let _ = writeln!(
            text,
            "  {}: {}",
            quoted(file.name.as_str()),
            block(&contents, 4)
        );
    }
    text
}

fn state(release: &Release<'_>) -> String {
    let mut text = head(
        release,
        "v1",
        "PersistentVolumeClaim",
        &format!("{}-state", release.name()),
    );
    text.push_str(
        "spec:\n  # A local or block volume: SQLite is unsupported on network filesystems.\n  accessModes: [ReadWriteOnce]\n  resources:\n    requests:\n      storage: 1Gi\n",
    );
    text
}

fn deployment(release: &Release<'_>) -> String {
    let needs = &release.needs;
    let mut text = head(release, "apps/v1", "Deployment", release.name());
    if needs.cluster {
        text.push_str("spec:\n  replicas: 2\n  strategy:\n    type: RollingUpdate\n    rollingUpdate:\n      maxUnavailable: 0\n      maxSurge: 1\n");
    } else {
        text.push_str("spec:\n  # One process owns the state. Never scale this deployment.\n  replicas: 1\n  strategy:\n    type: Recreate\n");
    }
    let _ = write!(
        text,
        "  selector:\n    matchLabels:\n{selector}  template:\n    metadata:\n      labels:\n{labels}      annotations:\n{annotations}    spec:\n",
        selector = labels(release, "gateway", 6),
        labels = labels(release, "gateway", 8),
        annotations = annotations(release, 8),
    );
    if needs.cluster {
        let _ = write!(
            text,
            "      topologySpreadConstraints:\n        - maxSkew: 1\n          topologyKey: kubernetes.io/hostname\n          whenUnsatisfiable: ScheduleAnyway\n          labelSelector:\n            matchLabels:\n{}",
            labels(release, "gateway", 14)
        );
    }
    let secrets: Vec<(String, String)> = release
        .secret_files()
        .into_iter()
        .map(|file| (file.name.clone(), file.name))
        .collect();
    let secret_name = format!("{}-secrets", release.name());
    text.push_str(&pod(release, &secrets));
    let _ = writeln!(
        text,
        "        - name: gateway\n          image: {}\n          imagePullPolicy: IfNotPresent",
        quoted(release.image.reference)
    );
    text.push_str(&environment(release));
    text.push_str("          ports:\n");
    for (port, number) in container_ports(release) {
        let _ = writeln!(
            text,
            "            - name: {port}\n              containerPort: {number}"
        );
    }
    let scheme = if needs.public.tls { "HTTPS" } else { "HTTP" };
    for (probe, path, period, failures) in [
        ("startupProbe", "/startupz", 2, 60),
        ("livenessProbe", "/livez", 10, 3),
        ("readinessProbe", "/readyz", 2, 2),
    ] {
        let _ = write!(
            text,
            "          {probe}:\n            httpGet:\n              path: {path}\n              port: http\n              scheme: {scheme}\n            periodSeconds: {period}\n            timeoutSeconds: 1\n            failureThreshold: {failures}\n",
        );
    }
    text.push_str(&container(512));
    text.push_str(&mounts(release, !secrets.is_empty()));
    text.push_str(&volumes(release, &secret_name, &secrets));
    text
}

/// The pod's own settings and its init container, up to the first container.
fn pod(release: &Release<'_>, secrets: &[(String, String)]) -> String {
    let mut text = format!(
        concat!(
            "      automountServiceAccountToken: false\n",
            "      enableServiceLinks: false\n",
            "      nodeSelector:\n",
            "        kubernetes.io/os: linux\n",
            "        kubernetes.io/arch: amd64\n",
            "      terminationGracePeriodSeconds: {grace}\n",
            "      securityContext:\n",
            "        runAsNonRoot: true\n",
            "        runAsUser: {uid}\n",
            "        runAsGroup: {uid}\n",
            "        fsGroup: {uid}\n",
            "        fsGroupChangePolicy: OnRootMismatch\n",
            "        seccompProfile:\n",
            "          type: RuntimeDefault\n",
        ),
        grace = release.stop_seconds(),
        uid = GATEWAY_UID,
    );
    let state = release.needs.state_directory;
    if state || !secrets.is_empty() {
        text.push_str(
            "      initContainers:\n        # Gives the gateway owner-only copies of its secrets, and a state\n        # directory no other account can write.\n        - name: prepare\n",
        );
        let _ = writeln!(text, "          image: {}", quoted(BUSYBOX));
        text.push_str("          imagePullPolicy: IfNotPresent\n          command:\n            - /bin/sh\n            - -euc\n            - |\n              umask 077\n");
        if !secrets.is_empty() {
            let _ = write!(
                text,
                "              mkdir -p {SECRETS_ROOT}\n              for file in /projected/*; do cp -f \"$file\" {SECRETS_ROOT}/; done\n              chmod 0400 {SECRETS_ROOT}/*\n              chmod 0700 {SECRETS_ROOT}\n",
            );
        }
        if state {
            let _ = write!(
                text,
                "              mkdir -p {STATE_MOUNT}/state\n              chmod -R go-rwx {STATE_MOUNT}/state\n",
            );
        }
        text.push_str(concat!(
            "          securityContext:\n",
            "            allowPrivilegeEscalation: false\n",
            "            capabilities:\n",
            "              drop: [\"ALL\"]\n",
            "            readOnlyRootFilesystem: true\n",
            "          resources:\n",
            "            requests:\n",
            "              cpu: 10m\n",
            "              memory: 8Mi\n",
            "            limits:\n",
            "              cpu: 100m\n",
            "              memory: 32Mi\n",
            "          volumeMounts:\n",
        ));
        if !secrets.is_empty() {
            text.push_str("            - name: projected-secrets\n              mountPath: /projected\n              readOnly: true\n            - name: secrets\n              mountPath: /run/greengateway\n");
        }
        if state {
            let _ = writeln!(
                text,
                "            - name: state\n              mountPath: {STATE_MOUNT}"
            );
        }
    }
    text.push_str("      containers:\n");
    text
}

fn environment(release: &Release<'_>) -> String {
    let mut text = String::from("          env:\n");
    for (name, value) in release.environment(SECRETS_ROOT, &format!("{STATE_MOUNT}/state")) {
        let _ = writeln!(
            text,
            "            - name: {name}\n              value: {}",
            // `$(NAME)` is a reference in a container's environment.
            quoted(&value.replace("$(", "$$("))
        );
    }
    text
}

/// A container's lockdown and resources.
fn container(memory: u32) -> String {
    format!(
        concat!(
            "          securityContext:\n",
            "            allowPrivilegeEscalation: false\n",
            "            capabilities:\n",
            "              drop: [\"ALL\"]\n",
            "            readOnlyRootFilesystem: true\n",
            "          resources:\n",
            "            requests:\n",
            "              cpu: 100m\n",
            "              memory: 128Mi\n",
            "            limits:\n",
            "              cpu: \"1\"\n",
            "              memory: {memory}Mi\n",
        ),
        memory = memory
    )
}

fn mounts(release: &Release<'_>, secrets: bool) -> String {
    let mut text = format!(
        "          volumeMounts:\n            - name: bundle\n              mountPath: {BUNDLE_MOUNT}\n              readOnly: true\n            - name: tmp\n              mountPath: /tmp\n"
    );
    if secrets {
        text.push_str("            - name: secrets\n              mountPath: /run/greengateway\n              readOnly: true\n");
    }
    if release.needs.state_directory {
        let _ = writeln!(
            text,
            "            - name: state\n              mountPath: {STATE_MOUNT}"
        );
    }
    text
}

/// `secrets` maps each key of the Secret `secret_name` to its file.
///
/// The bundle is a `projected` volume because the kubelet makes the root of a
/// plain `configMap` volume world-writable without the sticky bit, which the
/// bundle reader refuses. A projected volume is a tmpfs, whose root has it.
fn volumes(release: &Release<'_>, secret_name: &str, secrets: &[(String, String)]) -> String {
    let mut text = format!(
        "      volumes:\n        - name: bundle\n          projected:\n            sources:\n              - configMap:\n                  name: {}\n        - name: tmp\n          emptyDir:\n            sizeLimit: 16Mi\n",
        quoted(&config_map_name(release))
    );
    if !secrets.is_empty() {
        let _ = write!(
            text,
            "        - name: secrets\n          emptyDir:\n            medium: Memory\n            sizeLimit: 4Mi\n        - name: projected-secrets\n          secret:\n            secretName: {}\n            defaultMode: 0400\n            items:\n",
            quoted(secret_name)
        );
        for (key, path) in secrets {
            let _ = writeln!(
                text,
                "              - key: {}\n                path: {}",
                quoted(key),
                quoted(path)
            );
        }
    }
    if release.needs.state_directory {
        let _ = writeln!(
            text,
            "        - name: state\n          persistentVolumeClaim:\n            claimName: {}",
            quoted(&format!("{}-state", release.name()))
        );
    }
    text
}

fn container_ports(release: &Release<'_>) -> Vec<(&'static str, u16)> {
    let needs = &release.needs;
    let mut ports = vec![("http", needs.public.address.port())];
    ports.extend(release.published_admin_port().map(|port| ("admin", port)));
    ports.extend(needs.grpc.map(|grpc| ("grpc", grpc.port())));
    ports
}

/// The data listeners' Service and, for an admin listener of its own, a
/// second one, so that exposing the first never exposes the second.
fn service(release: &Release<'_>) -> String {
    let mut text = String::new();
    let (admin, data): (Vec<_>, Vec<_>) = container_ports(release)
        .into_iter()
        .partition(|(name, _)| *name == "admin");
    for (name, ports) in [
        (release.name().to_owned(), data),
        (format!("{}-admin", release.name()), admin),
    ] {
        if ports.is_empty() {
            continue;
        }
        if !text.is_empty() {
            text.push_str("---\n");
        }
        text.push_str(&head(release, "v1", "Service", &name));
        let _ = write!(
            text,
            "spec:\n  type: ClusterIP\n  selector:\n{}  ports:\n",
            labels(release, "gateway", 4)
        );
        for (port, number) in ports {
            let _ = writeln!(
                text,
                "    - name: {port}\n      port: {number}\n      targetPort: {port}"
            );
        }
    }
    text
}

fn disruption(release: &Release<'_>) -> String {
    let mut text = head(release, "policy/v1", "PodDisruptionBudget", release.name());
    let _ = write!(
        text,
        "spec:\n  maxUnavailable: 1\n  selector:\n    matchLabels:\n{}",
        labels(release, "gateway", 6)
    );
    text
}

/// A Job cannot be changed once created, so its name holds what it runs.
fn migrate_name(release: &Release<'_>) -> String {
    let runs = format!("{}\n{}", release.bundle.source_digest, release.image.digest);
    format!(
        "{}-migrate-{}",
        release.name(),
        short(&gateway_config::bundle::sha256_pin(runs.as_bytes()))
    )
}

/// `gateway migrate up` as the schema's owner, whose connection string is in
/// a Secret of its own that no gateway pod mounts.
fn migrate(release: &Release<'_>) -> String {
    let mut text = head(release, "batch/v1", "Job", &migrate_name(release));
    let _ = write!(
        text,
        "spec:\n  backoffLimit: 0\n  activeDeadlineSeconds: 600\n  template:\n    metadata:\n      labels:\n{labels}      annotations:\n{annotations}    spec:\n      restartPolicy: Never\n",
        labels = labels(release, "migrate", 8),
        annotations = annotations(release, 8),
    );
    let secrets = [(DATABASE_URL.to_owned(), DATABASE_URL.to_owned())];
    text.push_str(&pod(release, &secrets));
    let _ = writeln!(
        text,
        "        - name: migrate\n          image: {}\n          imagePullPolicy: IfNotPresent\n          args: [\"migrate\", \"up\"]",
        quoted(release.image.reference)
    );
    text.push_str(&environment(release));
    text.push_str(&container(256));
    text.push_str(&mounts(release, true));
    text.push_str(&volumes(
        release,
        &format!("{}-migration", release.name()),
        &secrets,
    ));
    text
}

fn readme(release: &Release<'_>) -> String {
    let needs = &release.needs;
    let name = release.name();
    let mut text = release.heading("Kubernetes");
    text.push_str("The objects name no namespace: add `-n NAMESPACE` to every command, or set one in an overlay.\n\n");
    let mut step = 0;
    let mut next = |title: &str| {
        step += 1;
        format!("## {step}. {title}\n\n")
    };
    let table = release.secrets_table();
    if !table.is_empty() {
        text.push_str(&next("Supply the secrets"));
        let _ = write!(
            text,
            "Create the Secret `{name}-secrets` with your secret manager, or from a directory outside source control, holding:\n\n{table}\n```sh\nkubectl create secret generic {name}-secrets --from-file=secrets/\n```\n\nThe pod copies them when it starts, so restart it after changing one: `kubectl rollout restart deployment/{name}`.\n\n"
        );
    }
    if needs.cluster {
        text.push_str(&next("Create the schema"));
        let job = migrate_name(release);
        let _ = write!(
            text,
            "Create the Secret `{name}-migration` with the connection string of the role that owns the schema as `{DATABASE_URL}`. Only this Job mounts it. Run the Job before the first start, then load the first policy as the cutover runbook (docs/deployment/cutover.md) describes. The gateway does not serve without one. For an upgrade that changes the schema, stop the pods before you run it: see \"Change or roll back\" below.\n\n```sh\nkubectl apply -f configmap.yaml -f migrate.yaml\nkubectl wait --for=condition=complete --timeout=600s job/{job}\n```\n\n"
        );
    }
    text.push_str(&next("Apply"));
    let _ = write!(
        text,
        "```sh\nkubectl apply -k .\nkubectl rollout status deployment/{name}\n```\n\n"
    );
    if !needs.public.tls {
        text.push_str("The Service carries plain HTTP inside the cluster. Terminate TLS at your ingress, and limit who can reach the pods with a NetworkPolicy (deploy/kubernetes/network-policy.example.yaml is a start).\n\n");
    }
    if needs.admin.is_some() {
        if release.published_admin_port().is_some() {
            let _ = write!(
                text,
                "The admin listener has the Service `{name}-admin`. Do not put it behind the public ingress.\n\n"
            );
        } else {
            let _ = write!(
                text,
                "The admin listener is on the pod's loopback address. Reach it with `kubectl port-forward deployment/{name} {port}`.\n\n",
                port = needs.admin.map_or(0, |admin| admin.address.port())
            );
        }
    }
    text.push_str("## Change or roll back\n\nRender the changed bundle, or the earlier one, and apply it the same way. Each bundle has a ConfigMap of its own, named by its digest, so the pods roll when the bundle changes and an earlier one is still there to return to. ");
    if needs.cluster {
        let _ = write!(
            text,
            "Pods that refuse the new bundle never become ready, and the old ones keep serving.\n\nReplicas serve only beside replicas with the same static settings. A new image without a schema change rolls on its own. **A change of the deployment document, or a new schema, does not**: the new pods wait at `config_fingerprint_mismatch`, or cannot use the schema, while an old one runs. Stop the old pods first, which is an outage until the new ones are ready:\n\n```sh\nkubectl scale deployment/{name} --replicas=0\nkubectl wait --for=delete pod -l app.kubernetes.io/instance={name},app.kubernetes.io/component=gateway --timeout=120s\n```\n\nThen run the migration Job if the schema changes, and apply. docs/deployment/upgrade-cluster.md has every step, how long each takes and what to do when one fails. Run `ggctl validate --strict` first.\n",
            name = release.name(),
        );
    } else {
        text.push_str("The old pod stops before the new one starts, because one process owns the state: a bundle the gateway refuses is an outage until you apply the earlier one, so run `ggctl validate --strict` first.\n");
    }
    text
}
