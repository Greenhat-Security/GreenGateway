//! The catalog's own rules, and the committed rendering of it.
//!
//! What the catalog says about the compiler is proved by
//! `compiler::catalog_tests`, which run the compiler. These tests hold what
//! needs no compiler: that each entry is internally consistent and follows the
//! rules ADR-0008 states for whole groups of fields, and that
//! `docs/configuration-catalog.json` is exactly what [`render_json`] produces
//! and `docs/configuration-catalog.md` exactly what [`render_reference`] does.

use std::collections::BTreeSet;

use serde_json::Value;

use super::*;

fn repository_path(relative: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(relative)
}

fn repository_text(relative: &str) -> String {
    let path = repository_path(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
        .replace("\r\n", "\n")
}

fn rendered() -> String {
    render_json().expect("the catalog renders")
}

/// ADR-0008's grammar for a decimal setting:
/// `^(0|[1-9][0-9]{0,15})(\.[0-9]{1,6})?$`.
fn is_bundle_decimal(value: &str) -> bool {
    let (whole, fraction) = match value.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (value, None),
    };
    let whole_ok = whole == "0"
        || (!whole.is_empty()
            && whole.len() <= 16
            && !whole.starts_with('0')
            && whole.bytes().all(|byte| byte.is_ascii_digit()));
    let fraction_ok = fraction.is_none_or(|fraction| {
        (1..=6).contains(&fraction.len()) && fraction.bytes().all(|byte| byte.is_ascii_digit())
    });
    whole_ok && fraction_ok
}

fn decimal(value: &str) -> f64 {
    value
        .parse()
        .unwrap_or_else(|error| panic!("{value} is a decimal: {error}"))
}

#[test]
fn identifiers_and_variables_are_unique_and_follow_one_spelling_rule() {
    let mut ids = BTreeSet::new();
    let mut variables = BTreeSet::new();
    for field in FIELDS {
        assert!(ids.insert(field.id), "{} is listed twice", field.id);
        assert!(
            variables.insert(field.environment),
            "{} is listed twice",
            field.environment
        );
        assert!(
            !field.environment.is_empty()
                && field
                    .environment
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'),
            "{} is an environment variable name",
            field.environment
        );
        assert_eq!(
            field.id,
            field.environment.to_ascii_lowercase(),
            "a field's identifier is its variable in lower case"
        );
        assert_eq!(
            field.documentation(),
            format!("docs/configuration.md#{}", field.id)
        );
        assert_eq!(super::field(field.environment), Some(field));
    }
    assert_eq!(super::field("listen_addr"), None);
    assert_eq!(super::field("HOSTNAME"), None);
}

#[test]
fn every_type_agrees_with_its_default_and_its_name() {
    for field in FIELDS {
        let name = field.environment;
        let literal = match field.default {
            DefaultValue::Literal(value) => Some(value),
            DefaultValue::Unset | DefaultValue::Derived(_) => None,
        };
        match field.field_type {
            FieldType::Integer(range) => {
                assert!(range.minimum <= range.maximum, "{name}");
                if let Some(value) = literal {
                    let value: u64 = value
                        .parse()
                        .unwrap_or_else(|error| panic!("{name}'s default is an integer: {error}"));
                    assert!(
                        (range.minimum..=range.maximum).contains(&value),
                        "{name}'s default is within its range"
                    );
                }
                let unit = if name.ends_with("_MS") {
                    Unit::Milliseconds
                } else if name.ends_with("_SECS") {
                    Unit::Seconds
                } else if name.ends_with("_HOURS") {
                    Unit::Hours
                } else if name.ends_with("_DAYS") {
                    Unit::Days
                } else if name.ends_with("_BYTES") || name == "MAX_BODY_SIZE" {
                    Unit::Bytes
                } else {
                    Unit::Count
                };
                assert_eq!(range.unit, unit, "{name}'s unit follows its name");
            }
            FieldType::Decimal(range) => {
                let bounds = std::iter::once(range.minimum).chain(range.maximum);
                for bound in bounds {
                    assert!(is_bundle_decimal(bound.value), "{name}: {}", bound.value);
                }
                let value = literal.unwrap_or_else(|| panic!("{name} has a literal default"));
                assert!(
                    is_bundle_decimal(value),
                    "{name}'s default {value} can be written in a bundle"
                );
                let value = decimal(value);
                let minimum = decimal(range.minimum.value);
                assert!(
                    value > minimum || (range.minimum.inclusive && value == minimum),
                    "{name}'s default is above its minimum"
                );
                if let Some(maximum) = range.maximum {
                    let bound = decimal(maximum.value);
                    assert!(
                        value < bound || (maximum.inclusive && value == bound),
                        "{name}'s default is below its maximum"
                    );
                }
            }
            FieldType::Choice(words) => {
                let unique: BTreeSet<_> = words.iter().collect();
                assert_eq!(unique.len(), words.len(), "{name} lists a word twice");
                if let Some(value) = literal {
                    assert!(
                        words.contains(&value),
                        "{name}'s default is one of its words"
                    );
                }
            }
            FieldType::Boolean => {
                let value = literal.unwrap_or_else(|| panic!("{name} has a literal default"));
                assert!(value == "true" || value == "false", "{name}: {value}");
            }
            FieldType::Path | FieldType::PathList => {
                assert_ne!(
                    field.sensitivity,
                    Sensitivity::Public,
                    "{name} is a host path, which reports never show"
                );
            }
            FieldType::SocketAddress
            | FieldType::Url
            | FieldType::Text
            | FieldType::List
            | FieldType::Json => {}
        }
        if field.blank == Blank::ClearsDefault {
            assert_eq!(field.field_type, FieldType::List, "{name}");
            assert_ne!(
                field.default,
                DefaultValue::Unset,
                "{name} has a default to clear"
            );
        }
        if let DefaultValue::Derived(from) = field.default {
            assert!(!from.is_empty(), "{name}");
            for other in from {
                assert_ne!(*other, name, "{name} is derived from itself");
                assert!(
                    super::field(other).is_some(),
                    "{name} is derived from {other}, which is not a field"
                );
            }
        }
    }
}

/// ADR-0008 decides some fields' bundle mapping by rule rather than one by
/// one; the catalog follows the rules exactly.
#[test]
fn bundle_mappings_follow_the_rules_adr_0008_states() {
    for field in FIELDS {
        let name = field.environment;
        let resource =
            name == "POLICY_FILE" || name == "TOOLS_FILE" || name.ends_with("_SQLITE_PATH");
        assert_eq!(
            field.bundle == BundleMapping::Resource,
            resource,
            "{name}: POLICY_FILE, TOOLS_FILE and every *_SQLITE_PATH are replaced by bundle resources"
        );
        let not_representable =
            name.starts_with("JWT_") || name == "ROLES_CLAIM" || name == "OPENAPI_SPEC_PATH";
        assert_eq!(
            field.bundle == BundleMapping::NotRepresentable,
            not_representable,
            "{name}: the single-provider JWT fallback and OPENAPI_SPEC_PATH are what a bundle cannot represent"
        );
        if let BundleMapping::Bootstrap(category) = field.bundle {
            assert_eq!(field.reload(), ReloadClass::Bootstrap, "{name}");
            if category == BootstrapCategory::SecretProviderWiring {
                assert_eq!(field.sensitivity, Sensitivity::SecretLocator, "{name}");
            }
        } else {
            assert_eq!(field.reload(), ReloadClass::Restart, "{name}");
        }
        if field.bundle == BundleMapping::Unplaced {
            assert!(
                matches!(field.field_type, FieldType::Path),
                "{name}: only a host path is left unplaced"
            );
        }
        if let BundleMapping::Deployment { path } = field.bundle {
            assert!(
                field.sensitivity != Sensitivity::HostPath,
                "{name}: host paths never enter a bundle"
            );
            assert!(
                path.is_some(),
                "{name}: every deployment field has a document path"
            );
            if let Some(path) = path {
                assert!(
                    path.starts_with("/spec/"),
                    "{name}: {path} is beneath /spec"
                );
                assert_eq!(field.document_path(), Some(path), "{name}");
            }
        } else {
            assert_eq!(
                field.document_path(),
                None,
                "{name}: only deployment fields have a path"
            );
        }
    }
}

#[test]
fn every_cluster_field_is_excluded_from_cloudflare_for_cluster_mode() {
    for field in FIELDS {
        let name = field.environment;
        let cluster_exclusion =
            field.cloudflare == Cloudflare::Excluded(CloudflareExclusion::ClusterMode);
        if field.state_backends == StateBackends::Cluster {
            assert!(cluster_exclusion, "{name} is read only in cluster mode");
        }
        if cluster_exclusion {
            assert!(
                field.state_backends == StateBackends::Cluster || name == "STATE_BACKEND",
                "{name} is excluded for cluster mode, so it is cluster mode's or selects it"
            );
        }
    }
}

#[test]
fn the_committed_catalog_is_the_rendered_catalog() {
    let committed = repository_text(CATALOG_DOCUMENT);
    assert!(
        committed == rendered(),
        "{CATALOG_DOCUMENT} is not the rendered catalog; regenerate it with \
         `cargo test -p gateway-config --lib catalog::tests::regenerate_the_committed_catalog -- --ignored` \
         and review the difference"
    );
}

#[test]
fn the_committed_reference_is_the_rendered_reference() {
    let committed = repository_text(REFERENCE_DOCUMENT);
    assert!(
        committed == render_reference(),
        "{REFERENCE_DOCUMENT} is not the rendered reference; regenerate it with \
         `cargo test -p gateway-config --lib catalog::tests::regenerate_the_committed_catalog -- --ignored` \
         and review the difference"
    );
}

/// The cells of one Markdown table row, without the outer pipes.
fn reference_cells(row: &str) -> Vec<&str> {
    let inner = row
        .strip_prefix('|')
        .and_then(|row| row.strip_suffix('|'))
        .unwrap_or_else(|| panic!("{row:?} is not a table row"));
    inner.split('|').map(str::trim).collect()
}

/// The rendered reference's field rows: the lines that start with a
/// variable link.
fn reference_rows(reference: &str) -> Vec<&str> {
    reference
        .lines()
        .filter(|line| line.starts_with("| [`"))
        .collect()
}

#[test]
fn the_reference_has_one_row_per_field_in_catalog_order() {
    let reference = render_reference();
    let reload_legend = reference
        .split_once("## Reload classes\n")
        .and_then(|(_, rest)| rest.split_once("## Cloudflare\n"))
        .map(|(legend, _)| legend)
        .expect("the reload classes precede the Cloudflare section");
    // The static sentence below the reload legend stays true only while no
    // field has ADR-0008's `live` class.
    if reload_legend.contains("No field has ADR-0008's `live` class today.") {
        for field in FIELDS {
            assert_ne!(
                field.reload().code(),
                "live",
                "{}: the reference says no field is `live`",
                field.environment
            );
        }
    }
    let legend = reference
        .split_once("## Cloudflare\n")
        .and_then(|(_, rest)| rest.split_once("## Fields\n"))
        .map(|(legend, _)| legend)
        .expect("the Cloudflare section precedes the field table");

    let rows = reference_rows(&reference);
    assert_eq!(rows.len(), FIELDS.len(), "one row per field");
    // The header, the separator and the field rows are consecutive and end
    // the page, so no row sits outside the table.
    let lines: Vec<&str> = reference.lines().collect();
    let header = lines
        .iter()
        .position(|line| {
            *line
                == "| Variable | Reload | Bundle or ledger source | Environment beside a bundle | Cloudflare |"
        })
        .expect("the field table header");
    assert_eq!(lines[header + 1], "| --- | --- | --- | --- | --- |");
    assert_eq!(&lines[header + 2..], rows.as_slice(), "the field rows");
    for (row, field) in rows.iter().zip(FIELDS) {
        let name = field.environment;
        assert_eq!(row.matches('|').count(), 6, "{name}: five cells in {row:?}");
        let cells = reference_cells(row);
        assert_eq!(
            cells[0],
            format!("[`{name}`](configuration.md#{})", field.id),
            "{name}: rows follow catalog order"
        );
        let reload = field.reload().code();
        assert_eq!(cells[1], reload, "{name}");
        assert!(
            reload_legend.contains(&format!("\n| `{reload}` | ")),
            "{name}: the reload legend explains `{reload}`"
        );
        let source = match field.bundle {
            BundleMapping::Deployment { path } => path.map_or_else(
                || "no document path yet".to_owned(),
                |path| {
                    let rest = path
                        .strip_prefix("/spec/")
                        .unwrap_or_else(|| panic!("{name}: {path} is beneath /spec/"));
                    format!("`spec.{}`", rest.replace('/', "."))
                },
            ),
            BundleMapping::Bootstrap(category) => {
                format!("bootstrap input (`{}`)", category.code())
            }
            BundleMapping::Resource => {
                "bundle resource or fixed file beneath `GATEWAY_STATE_DIR`".to_owned()
            }
            BundleMapping::NotRepresentable => "not representable in `v1alpha1`".to_owned(),
            BundleMapping::Unplaced => "refused until ADR-0008 places it".to_owned(),
        };
        assert_eq!(cells[2], source, "{name}");
        // The conflict rule compiler/source.rs applies: only a bootstrap
        // input may stay in the environment beside a bundle.
        let accepted = matches!(field.bundle, BundleMapping::Bootstrap(_));
        assert_eq!(
            cells[3],
            if accepted { "accepted" } else { "refused" },
            "{name}"
        );
        match field.cloudflare {
            Cloudflare::Forwarded => assert_eq!(cells[4], "forwarded", "{name}"),
            Cloudflare::Excluded(reason) => {
                let code = reason.code();
                assert_eq!(cells[4], format!("excluded: `{code}`"), "{name}");
                assert!(
                    legend.contains(&format!("\n| `{code}` | ")),
                    "{name}: the Cloudflare legend explains `{code}`"
                );
            }
        }
    }
}

#[test]
fn the_reference_states_no_field_value() {
    let reference = render_reference();
    let rows = reference_rows(&reference);
    assert_eq!(rows.len(), FIELDS.len(), "one row per field");
    for (row, field) in rows.iter().zip(FIELDS) {
        if field.sensitivity.disclosure() != Disclosure::Presence {
            continue;
        }
        let DefaultValue::Literal(value) = field.default else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        for cell in &reference_cells(row)[1..] {
            assert!(
                !cell.contains(value),
                "{}: the reference prints its default {value:?} in {cell:?}",
                field.environment
            );
        }
    }
    // The structural guarantee: the renderer never reads a field's default,
    // type or sensitivity, so it cannot print a value for any field.
    let renderer = repository_text("gateway-config/src/catalog/reference.rs");
    for access in [
        ".default",
        "DefaultValue",
        "Literal",
        ".field_type",
        ".sensitivity",
    ] {
        assert!(
            !renderer.contains(access),
            "catalog/reference.rs must not read `{access}`"
        );
    }
}

#[test]
fn the_reference_legends_repeat_the_catalog_documentation() {
    // Every legend sentence is the documentation of its ReloadClass or
    // CloudflareExclusion variant in catalog.rs, so editing one without the
    // other fails here rather than leaving the published legend stale.
    let documentation = repository_text("gateway-config/src/catalog.rs")
        .lines()
        .filter_map(|line| line.trim().strip_prefix("///"))
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ");
    let reference = render_reference();
    let legends = reference
        .split_once("## Reload classes\n")
        .and_then(|(_, rest)| rest.split_once("## Fields\n"))
        .map(|(legends, _)| legends)
        .expect("the legends precede the field table");
    let (reload, cloudflare) = legends
        .split_once("## Cloudflare\n")
        .expect("the reload legend precedes the Cloudflare legend");
    for (section, legend) in [("reload", reload), ("Cloudflare", cloudflare)] {
        let entries: Vec<&str> = legend
            .lines()
            .filter(|line| line.starts_with("| `"))
            .collect();
        assert!(!entries.is_empty(), "the {section} legend has entries");
        for entry in entries {
            let cells = reference_cells(entry);
            assert!(
                documentation.contains(cells[1]),
                "{}: {:?} is not the variant's documentation in catalog.rs",
                cells[0],
                cells[1]
            );
        }
    }
}

#[test]
fn the_provenance_legend_repeats_the_compiler_documentation() {
    // The provenance legend names every compiler::stage::Source variant, in
    // declaration order, and describes each with the start of that variant's
    // own documentation, so adding, reordering or redocumenting a variant, or
    // giving one variant another's description, fails here rather than
    // leaving the published legend stale.
    let stage = repository_text("gateway-config/src/compiler/stage.rs");
    let source_enum: Vec<&str> = stage
        .lines()
        .skip_while(|line| line.trim() != "pub enum Source {")
        .skip(1)
        .take_while(|line| line.trim() != "}")
        .map(str::trim)
        .collect();
    assert!(
        !source_enum.is_empty(),
        "stage.rs declares `pub enum Source`"
    );
    // Each variant with the `///` lines that precede it, joined with one space.
    let mut variants: Vec<(&str, String)> = Vec::new();
    let mut documentation: Vec<&str> = Vec::new();
    for line in &source_enum {
        if let Some(doc) = line.strip_prefix("///") {
            documentation.push(doc.trim());
        } else if let Some(variant) = line.strip_suffix(',') {
            variants.push((variant, documentation.join(" ")));
            documentation.clear();
        }
    }
    assert!(
        documentation.is_empty(),
        "no documentation follows the last Source variant"
    );

    let reference = render_reference();
    let sources = reference
        .split_once("## Sources and conflicts\n")
        .and_then(|(_, rest)| rest.split_once("## Reload classes\n"))
        .map(|(sources, _)| sources)
        .expect("the sources section precedes the reload legend");
    let entries: Vec<Vec<&str>> = sources
        .lines()
        .filter(|line| line.starts_with("| `"))
        .map(reference_cells)
        .collect();
    let names: Vec<&str> = entries
        .iter()
        .map(|cells| cells[0].trim_matches('`'))
        .collect();
    let variant_names: Vec<&str> = variants.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names, variant_names,
        "the provenance legend names every Source variant in declaration order"
    );
    for (cells, (variant, documentation)) in entries.iter().zip(&variants) {
        assert!(
            !cells[1].is_empty() && documentation.starts_with(cells[1]),
            "{variant}: {:?} does not begin the variant's own documentation in stage.rs",
            cells[1]
        );
    }
}

#[test]
fn the_rendered_catalog_matches_its_published_schema() {
    let schema_text = repository_text("docs/schemas/configuration-catalog.v1.schema.json");
    let schema: Value = serde_json::from_str(&schema_text).expect("the schema is JSON");
    assert_eq!(
        schema["$id"],
        "https://greengateway.dev/schemas/configuration-catalog.v1.schema.json"
    );
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(
        schema["properties"]["schema_version"]["const"],
        CATALOG_SCHEMA_VERSION
    );
    let validator = jsonschema::validator_for(&schema).expect("the schema compiles");
    let document: Value = serde_json::from_str(&rendered()).expect("the catalog is JSON");
    let errors: Vec<String> = validator
        .iter_errors(&document)
        .map(|error| format!("{} at {}", error, error.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{errors:#?}");

    let fields = document["fields"].as_array().expect("fields is an array");
    assert_eq!(fields.len(), FIELDS.len());
    for (record, field) in fields.iter().zip(FIELDS) {
        assert_eq!(record["environment"], field.environment);
    }

    // The schema refuses what the catalog cannot say.
    let mut wrong = document.clone();
    wrong["fields"][0]["blank"] = Value::from("sometimes");
    assert!(!validator.is_valid(&wrong));
    let mut wrong = document;
    wrong["fields"][0]["comment"] = Value::from("unknown members are refused");
    assert!(!validator.is_valid(&wrong));
}

/// Writes the rendered catalog and reference over the committed ones. Run it
/// deliberately, after changing the catalog, and review the difference it
/// makes.
#[test]
#[ignore = "rewrites docs/configuration-catalog.json and docs/configuration-catalog.md; run with --ignored after changing the catalog"]
fn regenerate_the_committed_catalog() {
    std::fs::write(repository_path(CATALOG_DOCUMENT), rendered())
        .expect("the committed catalog is writable");
    std::fs::write(repository_path(REFERENCE_DOCUMENT), render_reference())
        .expect("the committed reference is writable");
}
