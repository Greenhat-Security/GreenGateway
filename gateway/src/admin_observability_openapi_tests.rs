//! The admin OpenAPI document's observability operations (issue #242,
//! PR 12, spec s19g): the seven read routes `GET /v1{ADMIN_PREFIX}/schema/coverage`,
//! `.../schema/inferred`, `.../signals`, `.../traffic/endpoints`,
//! `.../traffic/endpoint`, `.../principals` and `.../principal` (19g-A). The
//! ledger and the document's own shape are held in `admin_openapi_tests.rs`;
//! the tests below hold what the document claims about these routes.
use super::admin_openapi_tests::admin_openapi_document;
use super::*;
use std::collections::BTreeSet;

/// Every component schema this family adds (spec s19g section 4.2).
pub(super) const OBSERVABILITY_FAMILY_SCHEMAS: [&str; 33] = [
    "SchemaCoverageReport",
    "SchemaObservedEndpoint",
    "SchemaOpenApiOperation",
    "SchemaNotConfigured",
    "DiscoveryNotConfigured",
    "PayloadCaptureNotConfigured",
    "InferredSchemaNoSamples",
    "InferredRequestSchema",
    "InferredQueryParam",
    "InferredValueTypeCount",
    "InferredJsonBodyKey",
    "Signal",
    "SignalTarget",
    "SignalPage",
    "TrafficEndpointPage",
    "TrafficEndpointSummary",
    "TrafficEndpointDetail",
    "TrafficRoutingContext",
    "TrafficLatencySummary",
    "TrafficLatencyDetail",
    "TrafficStatusCount",
    "TrafficOpenSignalSummary",
    "TrafficEndpointDetailResponse",
    "TrafficEndpointPrincipalPage",
    "TrafficEndpointPrincipal",
    "TrafficEndpointAuditAvailable",
    "TrafficEndpointAuditOmitted",
    "TrafficTimeSeriesPoint",
    "TrafficRecentEvent",
    "PrincipalListPage",
    "PrincipalRecord",
    "PrincipalDetail",
    "PrincipalEndpointTouch",
];

/// The seven read paths this family documents, spelled with
/// `ADMIN_PREFIX=/admin`.
pub(super) const OBSERVABILITY_READ_PATHS: [&str; 7] = [
    SCHEMA_COVERAGE_ADMIN_ROUTE,
    SCHEMA_INFERRED_ADMIN_ROUTE,
    SIGNALS_ADMIN_ROUTE,
    TRAFFIC_ENDPOINTS_ADMIN_ROUTE,
    TRAFFIC_ENDPOINT_DETAIL_ADMIN_ROUTE,
    PRINCIPALS_ADMIN_ROUTE,
    PRINCIPAL_ADMIN_ROUTE,
];

/// The component schemas other families own that an observability operation
/// may reach as well: the shared error body.
const SHARED_SCHEMAS: [&str; 1] = ["AdminError"];

/// Every component schema the observability read operations reach, through
/// their parameters, responses and the components those name, less the
/// `SHARED_SCHEMAS`.
fn observability_schemas_reached(document: &Value) -> BTreeSet<String> {
    let mut pending: Vec<&Value> = OBSERVABILITY_READ_PATHS
        .iter()
        .map(|path| &document["paths"][path]["get"])
        .collect();
    let mut seen_references = BTreeSet::new();
    let mut schemas = BTreeSet::new();
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(object) => {
                for (key, child) in object {
                    if key == "example" || key == "examples" {
                        continue;
                    }
                    if key == "$ref" {
                        let reference = child.as_str().expect("a $ref is a string");
                        if !seen_references.insert(reference.to_owned()) {
                            continue;
                        }
                        if let Some(name) = reference.strip_prefix("#/components/schemas/") {
                            if !SHARED_SCHEMAS.contains(&name) {
                                schemas.insert(name.to_owned());
                            }
                        }
                        let target = document
                            .pointer(reference.trim_start_matches('#'))
                            .unwrap_or_else(|| panic!("{reference} does not resolve"));
                        pending.push(target);
                    } else {
                        pending.push(child);
                    }
                }
            }
            Value::Array(array) => pending.extend(array),
            _ => {}
        }
    }
    schemas
}

/// The family's schema list is exactly what its operations reach, each
/// listed schema exists, and the read paths are documented as `GET` only,
/// tagged `Observability`, with that tag appended last to the document's
/// tags (spec s19g sections 4.1 and 4.3).
#[test]
fn the_admin_openapi_observability_family_schemas_are_the_ones_its_reads_reach() {
    let document = admin_openapi_document();
    let schemas = &document["components"]["schemas"];
    for schema_name in OBSERVABILITY_FAMILY_SCHEMAS {
        assert!(
            schemas.get(schema_name).is_some(),
            "{schema_name} is missing"
        );
    }
    assert_eq!(
        observability_schemas_reached(&document),
        OBSERVABILITY_FAMILY_SCHEMAS
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<BTreeSet<_>>(),
        "the observability schemas and what the read operations reach differ"
    );

    for path in OBSERVABILITY_READ_PATHS {
        let item = document["paths"][path]
            .as_object()
            .unwrap_or_else(|| panic!("{path} is not documented"));
        assert_eq!(
            item.keys().map(String::as_str).collect::<Vec<_>>(),
            ["get"],
            "{path} documents GET only"
        );
        assert_eq!(item["get"]["tags"], json!(["Observability"]), "GET {path}");
    }
    assert_eq!(
        document["tags"]
            .as_array()
            .and_then(|tags| tags.last())
            .cloned(),
        Some(json!({"name": "Observability"})),
        "Observability is the document's last tag"
    );

    // A schema an observability operation reaches but the list does not
    // name is refused, and so is a listed schema nothing reaches.
    let mut unlisted = document.clone();
    unlisted["components"]["schemas"]["ObsUnlisted"] =
        json!({"type": "object", "additionalProperties": false, "properties": {}});
    unlisted["components"]["schemas"]["SignalTarget"]["properties"]["kind"] =
        json!({"$ref": "#/components/schemas/ObsUnlisted"});
    assert!(observability_schemas_reached(&unlisted).contains("ObsUnlisted"));
    let mut unreached = document.clone();
    unreached["components"]["schemas"]["Signal"]["properties"]["target"] = json!({});
    assert!(
        !observability_schemas_reached(&unreached).contains("SignalTarget"),
        "a schema nothing reaches is not counted as reached"
    );
}
