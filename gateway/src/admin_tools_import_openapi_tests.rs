//! The admin OpenAPI document's legacy tool-registration operations (issue
//! #242, PR 12): `POST /v1{ADMIN_PREFIX}/tools/openapi/preview` and
//! `POST /v1{ADMIN_PREFIX}/tools/openapi/register`, the legacy tools-file
//! import, which admin-connections.v1 does not cover. The ledger and the
//! document's own shape are held in `admin_openapi_tests.rs`; the tests below
//! hold what the document claims about these routes.

/// Every component schema this family adds.
pub(super) const TOOLS_IMPORT_FAMILY_SCHEMAS: [&str; 9] = [
    "OpenApiToolsPreview",
    "OpenApiToolNameFallback",
    "OpenApiSkippedOperation",
    "OpenApiApiKeyHeaderAuthRequirement",
    "OpenApiToolsRegisterRequest",
    "OpenApiToolsRegistration",
    "ToolsOperationReceipt",
    "ToolNameConflict",
    "UnsupportedToolAuthRequirements",
];
