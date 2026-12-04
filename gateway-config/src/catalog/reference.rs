//! The configuration catalog reference committed as [`REFERENCE_DOCUMENT`]:
//! a Markdown page rendered from [`FIELDS`] that says, per field, when a new
//! value takes effect, what may supply it in bundle and ledger modes, whether
//! it may stay in the environment beside a bundle, and whether the Cloudflare
//! wrapper forwards it.
//!
//! The page states no field's value: it reads neither a field's type nor its
//! sensitivity nor what applies when it is unset, all of which
//! `docs/configuration.md` documents and `compiler::catalog_tests` hold to
//! the compiler.

use super::{BundleMapping, Cloudflare, CloudflareExclusion, Field, ReloadClass, FIELDS};
use crate::compiler::stage::Source;

/// Where the rendered reference is committed, relative to the repository
/// root.
pub const REFERENCE_DOCUMENT: &str = "docs/configuration-catalog.md";

/// Every reason the Cloudflare wrapper may not forward a field, in
/// declaration order.
const EXCLUSIONS: [CloudflareExclusion; 7] = [
    CloudflareExclusion::ContainerListener,
    CloudflareExclusion::SingleContainerPort,
    CloudflareExclusion::EdgeTerminatesTls,
    CloudflareExclusion::NoGrpc,
    CloudflareExclusion::NoClientCertificates,
    CloudflareExclusion::ClusterMode,
    CloudflareExclusion::NoClusterStatus,
];

/// Every provenance source kind the compiler records, in declaration order.
const SOURCE_KINDS: [Source; 5] = [
    Source::Default,
    Source::Environment,
    Source::Bundle,
    Source::Profile,
    Source::Bootstrap,
];

const BANNER: &str = "<!-- Generated from gateway-config/src/catalog.rs by \
gateway-config/src/catalog/reference.rs. Do not edit; regenerate with: \
cargo test -p gateway-config --lib catalog::tests::regenerate_the_committed_catalog -- --ignored -->";

const INTRO: &str = "This page lists, for every setting the configuration compiler reads, \
when a new value takes effect, what may supply it in bundle and ledger modes, whether it may \
stay in the environment beside a bundle, and whether the Cloudflare wrapper forwards it. Each \
field's meaning, type, range and unset behaviour are in [configuration.md](configuration.md), \
which every row links. The machine-readable form of the same catalog is \
[configuration-catalog.json](configuration-catalog.json). A native deployment, Compose and \
Kubernetes set the gateway's environment directly, so every field is available there.";

const SOURCES: [&str; 3] = [
    "In environment mode the gateway reads every field from the environment, and a field left \
unset takes the value [configuration.md](configuration.md) gives for it.",
    "In bundle and ledger modes a bootstrap input stays in the environment beside the bundle. Any \
other field whose variable is present in the environment, even with an empty value, refuses \
startup with `source.conflicting_environment`. There is no precedence rule: the environment \
never overrides the bundle, and the bundle never overrides the environment.",
    "Provenance is recorded per field as one of these source kinds, never as a value or a \
locator. No report shows it yet; see [the plan](architecture/configuration-compiler.md#the-plan).",
];

const SOURCE_KINDS_NOTE: &str = "[ADR-0008](adr/0008-setup-cli-and-configuration-bundles.md) \
also names `ledger` and `store` source kinds, which the compiler does not record yet; `Profile` \
is the compiler's own kind for a profile default and has no ADR counterpart.";

const SERVING: &str = "Bundle and ledger serving are not available yet: no release can start \
from a bundle, and [ADR-0008](adr/0008-setup-cli-and-configuration-bundles.md), which defines \
both modes, is still Proposed.";

const CLOUDFLARE: &str = "The [Cloudflare deployment guide](deployment/cloudflare.md) \
describes how the Worker wrapper forwards the fields marked `forwarded`; forwarding a path \
does not create storage or a mount. The wrapper never forwards a field marked excluded, for \
one of these reasons:";

const FIELD_HEADER: &str =
    "| Variable | Reload | Bundle or ledger source | Environment beside a bundle | Cloudflare |";

/// The reference page: one table row per field, in catalog order, with `\n`
/// line endings and one final `\n`. It does no I/O.
pub fn render_reference() -> String {
    let mut lines: Vec<String> = vec![
        "# Configuration catalog".into(),
        String::new(),
        BANNER.into(),
        String::new(),
        INTRO.into(),
        String::new(),
        "## Sources and conflicts".into(),
    ];
    for paragraph in SOURCES {
        lines.push(String::new());
        lines.push(paragraph.into());
    }
    lines.extend([
        String::new(),
        "| Source kind | Where the value came from |".into(),
        "| --- | --- |".into(),
    ]);
    for source in SOURCE_KINDS {
        lines.push(format!(
            "| `{}` | {} |",
            source_name(source),
            came_from(source)
        ));
    }
    lines.extend([
        String::new(),
        SOURCE_KINDS_NOTE.into(),
        String::new(),
        SERVING.into(),
        String::new(),
        "## Reload classes".into(),
        String::new(),
        "| Class | When a new value takes effect |".into(),
        "| --- | --- |".into(),
    ]);
    for class in [ReloadClass::Restart, ReloadClass::Bootstrap] {
        lines.push(format!("| `{}` | {} |", class.code(), takes_effect(class)));
    }
    lines.extend([
        String::new(),
        "No field has ADR-0008's `live` class today.".into(),
        String::new(),
        "## Cloudflare".into(),
        String::new(),
        CLOUDFLARE.into(),
        String::new(),
        "| Reason | Why the wrapper does not forward it |".into(),
        "| --- | --- |".into(),
    ]);
    for reason in EXCLUSIONS {
        lines.push(format!(
            "| `{}` | {} |",
            reason.code(),
            why_excluded(reason)
        ));
    }
    lines.extend([
        String::new(),
        "## Fields".into(),
        String::new(),
        "One row per field, in the order the compiler reads them.".into(),
        String::new(),
        FIELD_HEADER.into(),
        "| --- | --- | --- | --- | --- |".into(),
    ]);
    lines.extend(FIELDS.iter().map(field_row));
    let mut page = lines.join("\n");
    page.push('\n');
    page
}

fn field_row(field: &Field) -> String {
    let beside_bundle = match field.bundle {
        BundleMapping::Bootstrap(_) => "accepted",
        BundleMapping::Deployment { .. }
        | BundleMapping::Resource
        | BundleMapping::NotRepresentable
        | BundleMapping::Unplaced => "refused",
    };
    let cloudflare = match field.cloudflare {
        Cloudflare::Forwarded => "forwarded".to_owned(),
        Cloudflare::Excluded(reason) => format!("excluded: `{}`", reason.code()),
    };
    format!(
        "| [`{}`](configuration.md#{}) | {} | {} | {} | {} |",
        field.environment,
        field.id,
        field.reload().code(),
        bundle_source(field.bundle),
        beside_bundle,
        cloudflare
    )
}

/// What may supply the field in bundle and ledger modes.
fn bundle_source(bundle: BundleMapping) -> String {
    match bundle {
        BundleMapping::Deployment { path: Some(path) } => format!(
            "`spec.{}`",
            path.strip_prefix("/spec/")
                .unwrap_or(path)
                .replace('/', ".")
        ),
        BundleMapping::Deployment { path: None } => "no document path yet".into(),
        BundleMapping::Bootstrap(category) => {
            format!("bootstrap input (`{}`)", category.code())
        }
        BundleMapping::Resource => {
            "bundle resource or fixed file beneath `GATEWAY_STATE_DIR`".into()
        }
        BundleMapping::NotRepresentable => "not representable in `v1alpha1`".into(),
        BundleMapping::Unplaced => "refused until ADR-0008 places it".into(),
    }
}

/// The name of a provenance source kind: its [`Source`] variant's name.
fn source_name(source: Source) -> &'static str {
    match source {
        Source::Default => "Default",
        Source::Environment => "Environment",
        Source::Bundle => "Bundle",
        Source::Profile => "Profile",
        Source::Bootstrap => "Bootstrap",
    }
}

/// The first sentence of each [`Source`] variant's documentation.
fn came_from(source: Source) -> &'static str {
    match source {
        Source::Default => {
            "The setting is unset, or blank where blank means unset, so its documented \
             default applies."
        }
        Source::Environment => "The process environment set it.",
        Source::Bundle => "A field in the pinned deployment document set it.",
        Source::Profile => "The selected bundle profile supplied its default.",
        Source::Bootstrap => "A validated host bootstrap locator supplied this setting.",
    }
}

/// The meaning of a reload class, as [`ReloadClass`] documents it.
fn takes_effect(class: ReloadClass) -> &'static str {
    match class {
        ReloadClass::Restart => "At the next process start.",
        ReloadClass::Bootstrap => {
            "At the next process start, and only through the environment: no bundle or \
             ledger revision can change it."
        }
    }
}

/// The first sentence of each [`CloudflareExclusion`] variant's documentation.
fn why_excluded(reason: CloudflareExclusion) -> &'static str {
    match reason {
        CloudflareExclusion::ContainerListener => {
            "The wrapper sets `LISTEN_ADDR` itself: Cloudflare reaches the container on one \
             fixed port."
        }
        CloudflareExclusion::SingleContainerPort => {
            "The Worker exposes a single container port, so the admin surface stays on \
             `ADMIN_PREFIX` of the data listener."
        }
        CloudflareExclusion::EdgeTerminatesTls => {
            "Cloudflare terminates TLS at its edge and reaches the container over plain \
             HTTP/1.1, which a listener demanding a TLS ClientHello would refuse; there is \
             also nowhere to mount a certificate and key."
        }
        CloudflareExclusion::NoGrpc => {
            "No HTTP/2 connection preface can reach the container, so a gRPC listener would \
             sit on a port nothing speaks HTTP/2 to."
        }
        CloudflareExclusion::NoClientCertificates => {
            "The edge terminates the client's TLS connection, so no client certificate \
             reaches the container, and requiring one would refuse every request."
        }
        CloudflareExclusion::ClusterMode => {
            "Cluster mode takes its connection string only from a permission-checked file, \
             and the deployment has no volume to mount one on; without cluster mode these \
             settings are refused or unused."
        }
        CloudflareExclusion::NoClusterStatus => {
            "The wrapper serves no cluster status endpoint for the setting to affect."
        }
    }
}
