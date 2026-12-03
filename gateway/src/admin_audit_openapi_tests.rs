//! The admin OpenAPI document's audit operations (issue #242, PR 12):
//! `GET /v1{ADMIN_PREFIX}/audit` and `GET /v1{ADMIN_PREFIX}/events/stream`.
//! The ledger and the document's own shape are held in
//! `admin_openapi_tests.rs`; the tests below hold the document to what the
//! router actually serves, with the helpers the cluster and status
//! families' tests use.

/// Every component schema this family adds. The audit events themselves
/// have no component schema: the document describes them in prose against
/// the published audit_event.v0 schema, which retained rows do not always
/// match. `AuditStreamClosed` has no numeric property.
pub(super) const AUDIT_FAMILY_SCHEMAS: [&str; 1] = ["AuditStreamClosed"];
