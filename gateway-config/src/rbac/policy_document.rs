//! Policy schema versions, structured diagnostics and canonical digests
//! (issue #243, checklist item 3).
//!
//! ## Two schemas, dispatched exactly
//!
//! A policy document's `schema_version` selects the rules it is read under,
//! and nothing else does:
//!
//! - Exactly `"1.0.0"` is **policy v1**. Every object's members come from a
//!   closed vocabulary, so an unknown member is an error rather than something
//!   silently dropped. Every direct rule, route, rate override and identity
//!   mapping carries a required `id`, unique across all four. Member names are unique in every
//!   object, no value is `null`, and every number lies in the I-JSON safe
//!   range, so the document has one reading and one RFC 8785 canonical form.
//!   No other `1.x` string is accepted: a later revision of v1 gets an exact
//!   string of its own.
//! - Any other version that starts with `0.` is **policy v0**, read exactly as
//!   before v1 existed. Unknown top-level members warn and are dropped and rule
//!   ids are optional. Routes and rate overrides carry no id at all, and a 0.x
//!   document that sets one is refused, so that a 0.x document means one thing
//!   to every gateway that accepts it.
//! - Anything else is refused.
//!
//! The two schemas share their semantics: a v1 document authorizes exactly as
//! the 0.x document with the same members would. v1 adds identity and
//! strictness, not behaviour -- and three members a 0.x document cannot carry:
//! `identity_mappings`, rule `conditions` and an element's `metadata`
//! (`super::identity_mappings`, `super::conditions`,
//! `super::element_metadata`). Metadata is for the policy's maintainers and
//! is never evaluated. This build validates the other two and the kernel
//! evaluates both. The serving lanes enforce identity mappings and every condition
//! leaf; a `tool_argument` leaf is decided only once the call's arguments
//! have passed the tool's input schema.
//!
//! ## Diagnostics
//!
//! [`inspect_source`] reports the problems it finds in a document as
//! [`PolicyDiagnostic`]s: a stable code, a severity, an RFC 6901 JSON Pointer,
//! the stable id of the element concerned when it has one, a fixed message and
//! remediation, and which later uses the problem blocks. The message is static
//! text that never echoes a value from the document, so a diagnostic is safe
//! to record wherever its code is. The free-text detail the policy API has
//! always returned travels beside it, for the caller who sent the document.
//!
//! Structural v1 problems -- members, ids, numbers -- are reported together,
//! up to [`MAX_REPORTED_ISSUES`]. The semantic validation v1 shares with v0
//! stops at the first problem, as it always has.
//!
//! ## Digests
//!
//! A document that inspects clean gets an ADR-0004 source digest over the
//! exact bytes it was read from. A v1 document also gets a semantic digest:
//! the RFC 8785 canonical form of the gateway's own serialization of the
//! parsed policy. That serialization is v1's normalization: members the
//! gateway defaults are written or omitted the way it writes them, issuer
//! values are canonicalized and de-duplicated, and every array keeps its
//! document order. Two v1 documents with one semantic digest are one policy
//! to this gateway. v0 defines no normalization, so it has no semantic digest.

use std::{collections::HashSet, fmt};

use serde::{
    de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::{Map, Value};

use super::{
    conditions::{MAX_CONDITION_BRANCHES, MAX_CONDITION_DEPTH, MAX_CONDITION_NODES},
    identity_mappings::IdentityMapping,
    policy::{
        DefaultAction, EgressPolicy, EnforcementMode, Policy, PolicyError, RoleEntry,
        ToolPolicyEntry, V0Rejection, MAX_POLICY_FILE_BYTES, V1_TOP_LEVEL_KEYS,
    },
    RateLimitRule, RouteRule, Rule,
};
use crate::{canonical_json, request_bounds::MAX_TOOL_NAME_BYTES};

/// The exact `schema_version` of policy v1.
pub const POLICY_V1_SCHEMA_VERSION: &str = "1.0.0";

/// The media type every policy digest frames. It is the one the policy
/// kernel frames its source digests with, so one document has one source
/// digest wherever it is computed.
pub const POLICY_MEDIA_TYPE: &str = "application/json";

/// The ADR-0004 semantic digest of a policy this gateway accepted: for a v1
/// document, the digest `POST .../policy/validate` reports for it, over its
/// normalized form; for a 0.x document `None`, because that format has no
/// normative normalization and so no semantic digest. A policy with no
/// canonical form is refused; callers then name no digest rather than
/// invent one.
pub fn accepted_policy_semantic_digest(policy: &Policy) -> Result<Option<String>, NoCanonicalForm> {
    match PolicySchema::of_version(&policy.schema_version) {
        Some(PolicySchema::V1) => {
            let normalized = serde_json::to_value(policy).map_err(|_| NoCanonicalForm)?;
            canonical_json::semantic_digest(
                POLICY_MEDIA_TYPE,
                POLICY_V1_SCHEMA_VERSION,
                &normalized,
            )
            .map(Some)
            .map_err(|_| NoCanonicalForm)
        }
        _ => Ok(None),
    }
}

/// A v1 policy that does not serialize to a canonical form. Unreachable for
/// a validated document, whose numbers are all in the I-JSON range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoCanonicalForm;

/// The most structural problems one inspection reports. A document past it
/// is already refused; listing every element of a 1 MiB document would only
/// make the refusal larger than the document.
pub const MAX_REPORTED_ISSUES: usize = 100;

/// The schema a policy document is read under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicySchema {
    /// Any `0.x` version: the original format.
    V0,
    /// Exactly [`POLICY_V1_SCHEMA_VERSION`].
    V1,
}

impl PolicySchema {
    /// The schema `schema_version` dispatches to, or `None` when this build
    /// implements none that claims it.
    pub fn of_version(schema_version: &str) -> Option<Self> {
        if schema_version == POLICY_V1_SCHEMA_VERSION {
            Some(Self::V1)
        } else if schema_version.starts_with("0.") {
            Some(Self::V0)
        } else {
            None
        }
    }

    /// The schema a parsed document declares.
    pub fn of_document(document: &Value) -> Option<Self> {
        document
            .get("schema_version")
            .and_then(Value::as_str)
            .and_then(Self::of_version)
    }

    /// The document format major the cluster roster advertises a range of
    /// (`cluster_membership::DOCUMENT_VERSION_RANGE` in the gateway, `0..=1`
    /// in this build).
    pub const fn document_format_major(self) -> i32 {
        match self {
            Self::V0 => 0,
            Self::V1 => 1,
        }
    }
}

/// A stable diagnostic code. The string is part of the policy API contract;
/// the variant name is not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueCode {
    InvalidJson,
    DocumentTooLarge,
    DuplicateMember,
    InvalidType,
    InvalidValue,
    SchemaVersionUnsupported,
    UnknownMember,
    RequiredMemberMissing,
    NumberOutOfRange,
    ElementIdMissing,
    ElementIdInvalid,
    ElementIdDuplicate,
    MemberRequiresV1,
    TooManyProblems,
    PathNotAbsolute,
    PathCaptureMalformed,
    RuleTargetInvalid,
    ToolNameEmpty,
    ToolNameTooLong,
    ToolRuleMethodsPresent,
    ToolRuleDispatchPresent,
    DispatchMemberNotAllowed,
    DispatchMemberMissing,
    DispatchOriginInvalid,
    DispatchRouteIdInvalid,
    RouteHostInvalid,
    RouteHostDuplicate,
    RateLimitRateInvalid,
    RateLimitBurstInvalid,
    IssuerEmpty,
    AuthMethodUnknown,
    RoleDescriptionInvalid,
    ElementMetadataInvalid,
    ToolTimeoutInvalid,
    EgressHostInvalid,
    EgressCidrInvalid,
    EgressPortInvalid,
    UnknownTopLevelMember,
    StableIdsUnavailable,
    DispatchNotConfigured,
    DocumentFormatUnsupportedInCluster,
    PolicyFileTooLarge,
    ConversionRequiresV0,
    PolicyWriteUnreachable,
    PublisherPolicyWriteLost,
    EgressChangeRequiresRestart,
    ConditionPointerIneligible,
    RoleNotDefined,
    RoutePermissionUngranted,
    ToolRuleNeverDecides,
    ToolNotRegistered,
    ConnectionEndpointEgressDenied,
    NameCaseCollision,
    ResourceUnavailable,
    DefaultActionAllow,
    EnforcementModeShadow,
    WildcardPermission,
    IdentityMappingsTooMany,
    IdentityMappingGrantEmpty,
    IdentityMappingRoleUnknown,
    IdentityMappingValueInvalid,
    ConditionOperatorInvalid,
    ConditionTooComplex,
    ConditionNotApplicable,
    ConditionValueInvalid,
    ConditionNameForbidden,
    ConditionCidrInvalid,
    ConditionPointerInvalid,
    ConditionTimeInvalid,
    ClaimNotCaptured,
    IssuerNotConfigured,
    AdminPermissionUnknown,
}

impl IssueCode {
    /// Every code, so tests can check the vocabulary as a whole.
    pub const ALL: [Self; 72] = [
        Self::InvalidJson,
        Self::DocumentTooLarge,
        Self::DuplicateMember,
        Self::InvalidType,
        Self::InvalidValue,
        Self::SchemaVersionUnsupported,
        Self::UnknownMember,
        Self::RequiredMemberMissing,
        Self::NumberOutOfRange,
        Self::ElementIdMissing,
        Self::ElementIdInvalid,
        Self::ElementIdDuplicate,
        Self::MemberRequiresV1,
        Self::TooManyProblems,
        Self::PathNotAbsolute,
        Self::PathCaptureMalformed,
        Self::RuleTargetInvalid,
        Self::ToolNameEmpty,
        Self::ToolNameTooLong,
        Self::ToolRuleMethodsPresent,
        Self::ToolRuleDispatchPresent,
        Self::DispatchMemberNotAllowed,
        Self::DispatchMemberMissing,
        Self::DispatchOriginInvalid,
        Self::DispatchRouteIdInvalid,
        Self::RouteHostInvalid,
        Self::RouteHostDuplicate,
        Self::RateLimitRateInvalid,
        Self::RateLimitBurstInvalid,
        Self::IssuerEmpty,
        Self::AuthMethodUnknown,
        Self::RoleDescriptionInvalid,
        Self::ElementMetadataInvalid,
        Self::ToolTimeoutInvalid,
        Self::EgressHostInvalid,
        Self::EgressCidrInvalid,
        Self::EgressPortInvalid,
        Self::UnknownTopLevelMember,
        Self::StableIdsUnavailable,
        Self::DispatchNotConfigured,
        Self::DocumentFormatUnsupportedInCluster,
        Self::PolicyFileTooLarge,
        Self::ConversionRequiresV0,
        Self::PolicyWriteUnreachable,
        Self::PublisherPolicyWriteLost,
        Self::EgressChangeRequiresRestart,
        Self::ConditionPointerIneligible,
        Self::RoleNotDefined,
        Self::RoutePermissionUngranted,
        Self::ToolRuleNeverDecides,
        Self::ToolNotRegistered,
        Self::ConnectionEndpointEgressDenied,
        Self::NameCaseCollision,
        Self::ResourceUnavailable,
        Self::DefaultActionAllow,
        Self::EnforcementModeShadow,
        Self::WildcardPermission,
        Self::IdentityMappingsTooMany,
        Self::IdentityMappingGrantEmpty,
        Self::IdentityMappingRoleUnknown,
        Self::IdentityMappingValueInvalid,
        Self::ConditionOperatorInvalid,
        Self::ConditionTooComplex,
        Self::ConditionNotApplicable,
        Self::ConditionValueInvalid,
        Self::ConditionNameForbidden,
        Self::ConditionCidrInvalid,
        Self::ConditionPointerInvalid,
        Self::ConditionTimeInvalid,
        Self::ClaimNotCaptured,
        Self::IssuerNotConfigured,
        Self::AdminPermissionUnknown,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidJson => "invalid_json",
            Self::DocumentTooLarge => "document_too_large",
            Self::DuplicateMember => "duplicate_member",
            Self::InvalidType => "invalid_type",
            Self::InvalidValue => "invalid_value",
            Self::SchemaVersionUnsupported => "schema_version_unsupported",
            Self::UnknownMember => "unknown_member",
            Self::RequiredMemberMissing => "required_member_missing",
            Self::NumberOutOfRange => "number_out_of_range",
            Self::ElementIdMissing => "element_id_missing",
            Self::ElementIdInvalid => "element_id_invalid",
            Self::ElementIdDuplicate => "element_id_duplicate",
            Self::MemberRequiresV1 => "member_requires_v1",
            Self::TooManyProblems => "too_many_problems",
            Self::PathNotAbsolute => "path_not_absolute",
            Self::PathCaptureMalformed => "path_capture_malformed",
            Self::RuleTargetInvalid => "rule_target_invalid",
            Self::ToolNameEmpty => "tool_name_empty",
            Self::ToolNameTooLong => "tool_name_too_long",
            Self::ToolRuleMethodsPresent => "tool_rule_methods_present",
            Self::ToolRuleDispatchPresent => "tool_rule_dispatch_present",
            Self::DispatchMemberNotAllowed => "dispatch_member_not_allowed",
            Self::DispatchMemberMissing => "dispatch_member_missing",
            Self::DispatchOriginInvalid => "dispatch_origin_invalid",
            Self::DispatchRouteIdInvalid => "dispatch_route_id_invalid",
            Self::RouteHostInvalid => "route_host_invalid",
            Self::RouteHostDuplicate => "route_host_duplicate",
            Self::RateLimitRateInvalid => "rate_limit_rate_invalid",
            Self::RateLimitBurstInvalid => "rate_limit_burst_invalid",
            Self::IssuerEmpty => "issuer_empty",
            Self::AuthMethodUnknown => "auth_method_unknown",
            Self::RoleDescriptionInvalid => "role_description_invalid",
            Self::ElementMetadataInvalid => "element_metadata_invalid",
            Self::ToolTimeoutInvalid => "tool_timeout_invalid",
            Self::EgressHostInvalid => "egress_host_invalid",
            Self::EgressCidrInvalid => "egress_cidr_invalid",
            Self::EgressPortInvalid => "egress_port_invalid",
            Self::UnknownTopLevelMember => "unknown_top_level_member",
            Self::StableIdsUnavailable => "stable_ids_unavailable",
            Self::DispatchNotConfigured => "dispatch_not_configured",
            Self::DocumentFormatUnsupportedInCluster => "document_format_unsupported_in_cluster",
            Self::PolicyFileTooLarge => "policy_file_too_large",
            Self::ConversionRequiresV0 => "conversion_requires_v0",
            Self::PolicyWriteUnreachable => "policy_write_unreachable",
            Self::PublisherPolicyWriteLost => "publisher_policy_write_lost",
            Self::EgressChangeRequiresRestart => "egress_change_requires_restart",
            Self::ConditionPointerIneligible => "condition_pointer_ineligible",
            Self::RoleNotDefined => "role_not_defined",
            Self::RoutePermissionUngranted => "route_permission_ungranted",
            Self::ToolRuleNeverDecides => "tool_rule_never_decides",
            Self::ToolNotRegistered => "tool_not_registered",
            Self::ConnectionEndpointEgressDenied => "connection_endpoint_egress_denied",
            Self::NameCaseCollision => "name_case_collision",
            Self::ResourceUnavailable => "resource_unavailable",
            Self::DefaultActionAllow => "default_action_allow",
            Self::EnforcementModeShadow => "enforcement_mode_shadow",
            Self::WildcardPermission => "wildcard_permission",
            Self::IdentityMappingsTooMany => "identity_mappings_too_many",
            Self::IdentityMappingGrantEmpty => "identity_mapping_grant_empty",
            Self::IdentityMappingRoleUnknown => "identity_mapping_role_unknown",
            Self::IdentityMappingValueInvalid => "identity_mapping_value_invalid",
            Self::ConditionOperatorInvalid => "condition_operator_invalid",
            Self::ConditionTooComplex => "condition_too_complex",
            Self::ConditionNotApplicable => "condition_not_applicable",
            Self::ConditionValueInvalid => "condition_value_invalid",
            Self::ConditionNameForbidden => "condition_name_forbidden",
            Self::ConditionCidrInvalid => "condition_cidr_invalid",
            Self::ConditionPointerInvalid => "condition_pointer_invalid",
            Self::ConditionTimeInvalid => "condition_time_invalid",
            Self::ClaimNotCaptured => "claim_not_captured",
            Self::IssuerNotConfigured => "issuer_not_configured",
            Self::AdminPermissionUnknown => "admin_permission_unknown",
        }
    }

    /// What is wrong, in words that quote nothing from the document.
    pub const fn message(self) -> &'static str {
        match self {
            Self::InvalidJson => "the document is not well-formed JSON text",
            Self::DocumentTooLarge => "the document is larger than a policy may be",
            Self::DuplicateMember => "an object names the same member more than once",
            Self::InvalidType => "the value has the wrong JSON type for this location",
            Self::InvalidValue => "the value is not one this location accepts",
            Self::SchemaVersionUnsupported => {
                "schema_version names no policy schema this gateway implements"
            }
            Self::UnknownMember => "the member is not part of policy v1",
            Self::RequiredMemberMissing => "a member this element requires is absent",
            Self::NumberOutOfRange => "the number is outside the I-JSON safe range",
            Self::ElementIdMissing => "the element has no stable id",
            Self::ElementIdInvalid => "the id is not a valid stable id",
            Self::ElementIdDuplicate => {
                "the id is already used by an earlier rule, route, rate override, or identity \
                 mapping"
            }
            Self::MemberRequiresV1 => "the member exists only in policy v1",
            Self::TooManyProblems => "further problems in the document were not reported",
            Self::PathNotAbsolute => "the path does not start with '/'",
            Self::PathCaptureMalformed => {
                "a path segment looks like a capture but is not a valid one, so the pattern \
                 can never match"
            }
            Self::RuleTargetInvalid => "a rule must set exactly one of path and tool_name",
            Self::ToolNameEmpty => "the tool name is empty",
            Self::ToolNameTooLong => "a tool name is longer than 4096 bytes",
            Self::ToolRuleMethodsPresent => "a tool_name rule cannot constrain HTTP methods",
            Self::ToolRuleDispatchPresent => "dispatch applies only to HTTP path rules",
            Self::DispatchMemberNotAllowed => {
                "the dispatch binding sets a member its kind does not use"
            }
            Self::DispatchMemberMissing => {
                "the dispatch binding lacks the member its kind requires"
            }
            Self::DispatchOriginInvalid => "upstream_origin is not an HTTP(S) origin",
            Self::DispatchRouteIdInvalid => "route_id is not a valid stable route id",
            Self::RouteHostInvalid => "the route host is not a hostname without a port",
            Self::RouteHostDuplicate => {
                "the route lists the same host more than once; hosts compare case-insensitively"
            }
            Self::RateLimitRateInvalid => "requests_per_second is not finite and positive",
            Self::RateLimitBurstInvalid => "burst is not positive",
            Self::IssuerEmpty => "an issuer constraint is empty",
            Self::AuthMethodUnknown => "the authentication method is not one the gateway knows",
            Self::RoleDescriptionInvalid => {
                "a role description must be non-blank printable text of at most 512 bytes"
            }
            Self::ElementMetadataInvalid => {
                "element metadata must be non-blank printable text and distinct tags, within its \
                 length and count limits"
            }
            Self::ToolTimeoutInvalid => "timeout_ms is not positive",
            Self::EgressHostInvalid => {
                "the egress host pattern is not an ASCII hostname or a '*.' wildcard prefix"
            }
            Self::EgressCidrInvalid => "the egress CIDR does not parse",
            Self::EgressPortInvalid => "the egress port is outside 1 to 65535",
            Self::UnknownTopLevelMember => "a 0.x reader ignores this top-level member",
            Self::StableIdsUnavailable => {
                "a 0.x document gives routes and rate overrides no id, and rules only an \
                 optional one, so its elements cannot be named stably"
            }
            Self::DispatchNotConfigured => {
                "a rule's dispatch binding does not match this gateway's proxy routing \
                 configuration"
            }
            Self::DocumentFormatUnsupportedInCluster => {
                "not every live replica of this cluster can be shown to read documents of this \
                 schema_version, so cluster mode does not commit one yet"
            }
            Self::PolicyFileTooLarge => {
                "the policy as a policy file holds it would be larger than a policy file may be"
            }
            Self::ConversionRequiresV0 => "only a 0.x document is converted to policy v1",
            Self::PolicyWriteUnreachable => {
                "no role grants admin:policy:write, so after this change no principal could \
                 change the policy through the policy API"
            }
            Self::PublisherPolicyWriteLost => {
                "the principal making this change could not replace the policy through the \
                 policy API after it"
            }
            Self::EgressChangeRequiresRestart => {
                "the egress section differs from the live policy's, and egress changes apply \
                 only when the gateway starts"
            }
            Self::ConditionPointerIneligible => {
                "the tool argument pointer does not resolve through the tool's input schema to \
                 a scalar property that is not secret-marked, so no call could be decided by it"
            }
            Self::RoleNotDefined => {
                "the role is not defined under roles; it matches only principals that carry \
                 it, and grants them no permission"
            }
            Self::RoutePermissionUngranted => {
                "no role grants the permission this route requires, so the route refuses \
                 every principal"
            }
            Self::ToolRuleNeverDecides => {
                "the tool has no enabled tools entry, so the tool lane refuses every call to \
                 it before this rule is consulted"
            }
            Self::ToolNotRegistered => "no tool of this name is registered with this gateway",
            Self::ConnectionEndpointEgressDenied => {
                "the effective egress controls refuse the endpoint of at least one enabled \
                 Connection"
            }
            Self::NameCaseCollision => {
                "the name differs from another name in the same map only in ASCII case"
            }
            Self::ResourceUnavailable => {
                "a resource the cross-resource checks read was unavailable, so the checks \
                 that need it did not run"
            }
            Self::DefaultActionAllow => "requests that no rule or route matches are allowed",
            Self::EnforcementModeShadow => {
                "denials by routes and the default action are observed, not enforced"
            }
            Self::WildcardPermission => {
                "the role grants every permission, policy and token administration included"
            }
            Self::IdentityMappingsTooMany => {
                "the policy lists more identity mappings than a policy may"
            }
            Self::IdentityMappingGrantEmpty => "the identity mapping grants no role",
            Self::IdentityMappingRoleUnknown => {
                "the identity mapping grants a role the policy does not define"
            }
            Self::IdentityMappingValueInvalid => {
                "an identity mapping value is empty, too long, or contains control characters, \
                 or its list is too long"
            }
            Self::ConditionOperatorInvalid => "a condition node must name exactly one operator",
            Self::ConditionTooComplex => {
                "the conditions nest too deeply, hold too many nodes, or list too many operands"
            }
            Self::ConditionNotApplicable => {
                "the condition reads a fact this kind of rule does not have"
            }
            Self::ConditionValueInvalid => {
                "a condition value is empty, too long, or malformed, or its list is empty or too \
                 long"
            }
            Self::ConditionNameForbidden => {
                "the header, query parameter, or claim can carry credentials, identity, or \
                 hop-by-hop routing, or is read some other way, so no condition may read it"
            }
            Self::ConditionCidrInvalid => "the condition's network is not a CIDR network address",
            Self::ConditionPointerInvalid => {
                "the tool argument pointer is not a bounded RFC 6901 JSON Pointer"
            }
            Self::ConditionTimeInvalid => {
                "the time window is empty or unordered, or not written as RFC 3339 UTC instants"
            }
            Self::ClaimNotCaptured => {
                "the condition reads a claim no JWT provider for its issuer lists in \
                 verified_claims, so the claim is never captured and every request the \
                 condition decides is refused as undetermined"
            }
            Self::IssuerNotConfigured => {
                "no authentication provider of this gateway gives principals this issuer, so it \
                 matches none of them"
            }
            Self::AdminPermissionUnknown => {
                "the permission is in the admin: namespace, but no admin API route checks it and \
                 no route in this policy requires it, so it grants nothing"
            }
        }
    }

    /// What to do about it.
    pub const fn remediation(self) -> &'static str {
        match self {
            Self::InvalidJson => {
                "Send one UTF-8 JSON object, without a byte-order mark or trailing content."
            }
            Self::DocumentTooLarge => "Keep the document within 1048576 bytes.",
            Self::DuplicateMember => {
                "Remove the repeated member; JSON readers disagree about which copy wins."
            }
            Self::InvalidType | Self::InvalidValue => {
                "Compare the element with the published schema for its schema_version under \
                 docs/schemas."
            }
            Self::SchemaVersionUnsupported => {
                "Set schema_version to exactly \"1.0.0\" for policy v1, or to a \"0.\" version \
                 for the original format."
            }
            Self::UnknownMember => {
                "Remove the member or correct its spelling; policy v1 refuses members it does \
                 not define instead of ignoring them."
            }
            Self::RequiredMemberMissing => "Add the member the pointer names.",
            Self::NumberOutOfRange => {
                "Use a finite number whose magnitude is at most 9007199254740991."
            }
            Self::ElementIdMissing | Self::ElementIdInvalid => {
                "Give every rule, route, rate override, and identity mapping an id of 1 to 64 \
                 ASCII letters, digits, '.', '_', or '-', starting with a letter or digit."
            }
            Self::ElementIdDuplicate => {
                "Give each element its own id; ids are unique across rules, routes, \
                 rate_limits, and identity_mappings."
            }
            Self::MemberRequiresV1 => {
                "Remove the member, or set schema_version to \"1.0.0\" and give every rule, \
                 route, and rate override an id."
            }
            Self::TooManyProblems => "Fix the problems reported, then validate again.",
            Self::PathNotAbsolute => "Write the path as an absolute path beginning with '/'.",
            Self::PathCaptureMalformed => {
                "Name a capture with ASCII letters, digits, and '_', starting with a letter or \
                 '_', for example {id}."
            }
            Self::RuleTargetInvalid => {
                "Keep path for an HTTP rule or tool_name for an MCP tool rule, not both and \
                 not neither."
            }
            Self::ToolNameEmpty => "Name the tool exactly as MCP clients call it.",
            Self::ToolNameTooLong => {
                "Shorten the tool name; the tool lane never evaluates a longer one."
            }
            Self::ToolRuleMethodsPresent => "Remove methods from the tool_name rule.",
            Self::ToolRuleDispatchPresent => "Remove dispatch from the tool_name rule.",
            Self::DispatchMemberNotAllowed | Self::DispatchMemberMissing => {
                "A contextless dispatch takes no other member, a legacy dispatch takes \
                 upstream_origin, and a route dispatch takes route_id."
            }
            Self::DispatchOriginInvalid => {
                "Write the origin as http(s)://host[:port], with no credentials, path, query, \
                 or fragment."
            }
            Self::DispatchRouteIdInvalid => "Use the id of a configured UPSTREAM_ROUTES entry.",
            Self::RouteHostInvalid => {
                "List bare hostnames such as api.example.com; request ports are ignored when \
                 matching."
            }
            Self::RouteHostDuplicate => "Remove the repeated host.",
            Self::RateLimitRateInvalid => "Set requests_per_second to a positive number.",
            Self::RateLimitBurstInvalid => "Set burst to a positive integer.",
            Self::IssuerEmpty => {
                "Remove the empty value; an empty issuers list already means any issuer."
            }
            Self::AuthMethodUnknown => {
                "Use bearer_token, session_cookie, service_token, or client_certificate."
            }
            Self::RoleDescriptionInvalid => "Correct the description, or omit it.",
            Self::ElementMetadataInvalid => "Correct the metadata member, or omit it.",
            Self::ToolTimeoutInvalid => "Set timeout_ms to a positive number of milliseconds.",
            Self::EgressHostInvalid => {
                "Use a hostname such as api.example.com or a wildcard prefix such as \
                 *.example.com."
            }
            Self::EgressCidrInvalid => "Write the range as an IPv4 or IPv6 CIDR.",
            Self::EgressPortInvalid => "List ports from 1 to 65535.",
            Self::UnknownTopLevelMember => {
                "Remove the member, or move to policy v1, which refuses unknown members \
                 instead of ignoring them."
            }
            Self::StableIdsUnavailable => {
                "Move to policy v1 (schema_version \"1.0.0\") and give every rule, route, and \
                 rate override an id."
            }
            Self::DispatchNotConfigured => {
                "Bind the rule to a route id this gateway configures, or update it for the \
                 current UPSTREAM_ROUTES."
            }
            Self::DocumentFormatUnsupportedInCluster => {
                "Finish the rollout so every replica runs a release that serves this document \
                 format, or wait for departed replicas to go stale, then publish again."
            }
            Self::PolicyFileTooLarge => {
                "Keep the pretty-printed document, as the gateway writes a policy file, within \
                 1048576 bytes."
            }
            Self::ConversionRequiresV0 => {
                "The document already is policy v1; validate it instead of converting it."
            }
            Self::IdentityMappingsTooMany => "List at most 256 identity mappings.",
            Self::IdentityMappingGrantEmpty => {
                "Name at least one role from roles in grant_roles, or remove the mapping."
            }
            Self::IdentityMappingRoleUnknown => {
                "Define the role under roles, or correct the name in grant_roles."
            }
            Self::IdentityMappingValueInvalid => {
                "Keep each value non-empty printable text within its bound, and each list to at \
                 most 64 values."
            }
            Self::ConditionOperatorInvalid => {
                "Write each node as an object with one member: all, any, not, organization, \
                 scope, claim, source_network, header, query, tool_argument, or time_window."
            }
            Self::ConditionTooComplex => {
                "Keep a rule's conditions within 4 levels and 32 nodes, with at most 16 operands \
                 in each all or any."
            }
            Self::ConditionNotApplicable => {
                "Use header and query only in HTTP path rules, and tool_argument only in \
                 tool_name rules."
            }
            Self::ConditionValueInvalid => {
                "Compare the condition with the published schema for policy v1 under \
                 docs/schemas."
            }
            Self::ConditionNameForbidden => {
                "Match identity through the verified principal, an identity mapping, or an \
                 allowlisted claim; scopes through scope; and the client address through \
                 source_network."
            }
            Self::ConditionCidrInvalid => {
                "Write the network as an IPv4 or IPv6 CIDR with no host bits set, such as \
                 10.0.0.0/8."
            }
            Self::ConditionPointerInvalid => {
                "Write a pointer such as /region, of at most 8 reference tokens and 256 bytes, \
                 with ~ written ~0 and / written ~1 inside a token."
            }
            Self::ConditionTimeInvalid => {
                "Write from and until as YYYY-MM-DDTHH:MM:SSZ, with from earlier than until; the \
                 window includes from and excludes until."
            }
            Self::ClaimNotCaptured => {
                "List the claim in verified_claims of the AUTH_PROVIDERS entry for that issuer \
                 and restart the gateway, or correct the condition's issuer or claim name."
            }
            Self::IssuerNotConfigured => {
                "Correct the issuer, or configure its provider in AUTH_PROVIDERS and restart; a \
                 provider without an issuer is named provider:<name>."
            }
            Self::AdminPermissionUnknown => {
                "Correct the spelling; admin permissions compare exactly, case included."
            }
            Self::PolicyWriteUnreachable => {
                "Keep at least one role that grants admin:policy:write, or \"*\", to the \
                 principals who administer the policy."
            }
            Self::PublisherPolicyWriteLost => {
                "Keep the role, routes, and rules that let you replace the policy, or have \
                 another administrator make the change."
            }
            Self::EgressChangeRequiresRestart => {
                "Keep the live policy's egress section; edit POLICY_FILE and restart the \
                 gateway to change egress."
            }
            Self::ConditionPointerIneligible => {
                "Point at a property the tool's input schema declares under properties, with \
                 a string, integer, number or boolean type, not writeOnly, not format \
                 password, and no $ref or allOf, anyOf, oneOf, not or if on the way."
            }
            Self::RoleNotDefined => "Define the role under roles, or correct its spelling.",
            Self::RoutePermissionUngranted => {
                "Grant the permission to a role, or correct its spelling."
            }
            Self::ToolRuleNeverDecides => {
                "Add an enabled tools entry for the tool, or remove the rule."
            }
            Self::ToolNotRegistered => {
                "Register the tool, or correct the name; tool names are case-sensitive."
            }
            Self::ConnectionEndpointEgressDenied => {
                "Admit each enabled Connection's host and port in EGRESS_ALLOWED_HOSTS or the \
                 policy egress section, or disable the Connection."
            }
            Self::NameCaseCollision => {
                "Use one spelling; role and tool names compare exactly, case included."
            }
            Self::ResourceUnavailable => {
                "Validate again; resource_snapshot.unavailable names what could not be read."
            }
            Self::DefaultActionAllow => {
                "Set default_action to deny and add routes for what should be reachable, \
                 unless allowing unmatched requests is intended."
            }
            Self::EnforcementModeShadow => {
                "Set enforcement_mode to enforce once the shadow observations are reviewed."
            }
            Self::WildcardPermission => "Grant the role the permissions it needs instead of \"*\".",
        }
    }
}

impl IssueCode {
    /// The severity of a finding `policy_resources` reports. Every other code
    /// is an error when it is reported as a finding at all.
    const fn finding_severity(self) -> DiagnosticSeverity {
        match self {
            Self::RoleNotDefined
            | Self::RoutePermissionUngranted
            | Self::ToolRuleNeverDecides
            | Self::ToolNotRegistered
            | Self::ConnectionEndpointEgressDenied
            | Self::NameCaseCollision
            | Self::IssuerNotConfigured
            | Self::AdminPermissionUnknown
            | Self::ResourceUnavailable => DiagnosticSeverity::Warning,
            Self::DefaultActionAllow | Self::EnforcementModeShadow | Self::WildcardPermission => {
                DiagnosticSeverity::Risk
            }
            _ => DiagnosticSeverity::Error,
        }
    }
}

impl fmt::Display for IssueCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One reason a document is refused: a code, where it applies, and the
/// free-text detail the policy API reports to the caller who sent the
/// document. The detail may quote the document; the code and pointer never
/// carry more than its location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyIssue {
    pub code: IssueCode,
    pub pointer: String,
    pub detail: String,
}

impl PolicyIssue {
    pub fn new(code: IssueCode, pointer: String, detail: String) -> Self {
        Self {
            code,
            pointer,
            detail,
        }
    }

    /// An issue whose detail is its own fixed message and location, for a
    /// check that has no earlier wording to keep.
    pub fn located(code: IssueCode, pointer: String) -> Self {
        let detail = if pointer.is_empty() {
            code.message().to_owned()
        } else {
            format!("{pointer}: {}", code.message())
        };
        Self::new(code, pointer, detail)
    }
}

impl fmt::Display for PolicyIssue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

/// How serious a diagnostic is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    /// The document cannot be accepted.
    Error,
    /// The document is accepted, with a limitation stated.
    Warning,
    /// The document is accepted, and publishing it carries an exposure the
    /// publisher should review. Nothing in this release requires an
    /// acknowledgement of one; a publication records the risks it carried.
    Risk,
}

/// Which later uses a diagnostic stands in the way of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct DiagnosticBlocks {
    pub simulation: bool,
    pub tests: bool,
    pub publication: bool,
    pub evidence: bool,
}

impl DiagnosticBlocks {
    const NONE: Self = Self {
        simulation: false,
        tests: false,
        publication: false,
        evidence: false,
    };

    fn of(code: IssueCode, severity: DiagnosticSeverity) -> Self {
        match (severity, code) {
            // The document itself is sound; only this deployment cannot
            // commit it, or the policy file it would be written as is larger
            // than the gateway reads one.
            (
                DiagnosticSeverity::Error,
                IssueCode::DocumentFormatUnsupportedInCluster | IssueCode::PolicyFileTooLarge,
            ) => Self {
                simulation: false,
                tests: false,
                publication: true,
                evidence: false,
            },
            // The policy is sound and can be simulated and tested; publishing
            // it here would lock its administrators out, change what only a
            // restart applies, serve a claim condition this deployment never
            // captures a fact for, or read a tool argument the tool's schema
            // does not make eligible.
            (
                DiagnosticSeverity::Error,
                IssueCode::PolicyWriteUnreachable
                | IssueCode::PublisherPolicyWriteLost
                | IssueCode::EgressChangeRequiresRestart
                | IssueCode::ClaimNotCaptured
                | IssueCode::ConditionPointerIneligible,
            ) => Self {
                simulation: false,
                tests: false,
                publication: true,
                evidence: false,
            },
            (DiagnosticSeverity::Error, _) => Self {
                simulation: true,
                tests: true,
                publication: true,
                evidence: true,
            },
            // A snapshot that could not read every resource cannot back
            // complete evidence.
            (DiagnosticSeverity::Warning, IssueCode::ResourceUnavailable) => Self {
                simulation: false,
                tests: false,
                publication: false,
                evidence: true,
            },
            // What another resource says about a reference is a finding about
            // this deployment, not a limit on what the document proves.
            (
                DiagnosticSeverity::Warning,
                IssueCode::RoleNotDefined
                | IssueCode::RoutePermissionUngranted
                | IssueCode::ToolRuleNeverDecides
                | IssueCode::ToolNotRegistered
                | IssueCode::ConnectionEndpointEgressDenied
                | IssueCode::NameCaseCollision
                | IssueCode::IssuerNotConfigured
                | IssueCode::AdminPermissionUnknown,
            ) => Self::NONE,
            // A warning states a limitation of what the document can prove
            // about itself, never of what it enforces.
            (DiagnosticSeverity::Warning, _) => Self {
                simulation: false,
                tests: false,
                publication: false,
                evidence: true,
            },
            (DiagnosticSeverity::Risk, _) => Self::NONE,
        }
    }
}

/// One structured finding about a policy document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PolicyDiagnostic {
    pub code: &'static str,
    pub severity: DiagnosticSeverity,
    /// RFC 6901 JSON Pointer into the document; empty for the whole document.
    pub pointer: String,
    /// The stable id of the rule, route, rate override, or identity mapping
    /// the pointer is in, when that element has a valid one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element_id: Option<String>,
    pub message: &'static str,
    pub remediation: &'static str,
    pub blocks: DiagnosticBlocks,
}

impl PolicyDiagnostic {
    /// A finding a check outside the document made about it: the
    /// cross-resource, lockout and risk checks of `policy_resources`. The
    /// code decides the severity, so one code always means one thing.
    pub fn finding(code: IssueCode, pointer: String, element_id: Option<String>) -> Self {
        let severity = code.finding_severity();
        Self {
            code: code.as_str(),
            severity,
            pointer,
            element_id,
            message: code.message(),
            remediation: code.remediation(),
            blocks: DiagnosticBlocks::of(code, severity),
        }
    }

    fn new(
        code: IssueCode,
        severity: DiagnosticSeverity,
        pointer: String,
        document: Option<&Value>,
    ) -> Self {
        let element_id = document.and_then(|document| element_id_at(document, &pointer));
        Self {
            code: code.as_str(),
            severity,
            pointer,
            element_id,
            message: code.message(),
            remediation: code.remediation(),
            blocks: DiagnosticBlocks::of(code, severity),
        }
    }
}

/// Everything one inspection established about a policy document.
#[derive(Debug)]
pub struct PolicyInspection {
    schema_version: Option<String>,
    diagnostics: Vec<PolicyDiagnostic>,
    /// The detail of each error diagnostic, in the same order.
    details: Vec<String>,
    source_digest: Option<String>,
    semantic_digest: Option<String>,
    policy: Option<Policy>,
}

impl PolicyInspection {
    fn empty() -> Self {
        Self {
            schema_version: None,
            diagnostics: Vec::new(),
            details: Vec::new(),
            source_digest: None,
            semantic_digest: None,
            policy: None,
        }
    }

    /// The document's `schema_version`, when it names a schema this gateway
    /// implements.
    pub fn schema_version(&self) -> Option<&str> {
        self.schema_version.as_deref()
    }

    pub fn diagnostics(&self) -> &[PolicyDiagnostic] {
        &self.diagnostics
    }

    /// The free-text detail of every error, in diagnostic order.
    pub fn error_details(&self) -> &[String] {
        &self.details
    }

    pub fn source_digest(&self) -> Option<&str> {
        self.source_digest.as_deref()
    }

    pub fn semantic_digest(&self) -> Option<&str> {
        self.semantic_digest.as_deref()
    }

    /// The parsed policy, when the document itself is sound -- even if a
    /// deployment check later refused it.
    pub fn policy(&self) -> Option<&Policy> {
        self.policy.as_ref()
    }

    /// Whether the document may be published: it parsed, and nothing
    /// reported blocks publication.
    pub fn is_valid(&self) -> bool {
        self.policy.is_some()
            && !self
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.blocks.publication)
    }

    /// Records a refusal a deployment check made of an otherwise sound
    /// document.
    pub fn refuse(&mut self, code: IssueCode, pointer: &str, detail: String) {
        self.diagnostics.push(PolicyDiagnostic::new(
            code,
            DiagnosticSeverity::Error,
            pointer.to_owned(),
            None,
        ));
        self.details.push(detail);
    }

    /// Records a finding a check outside the document made. An error carries
    /// the detail the caller who sent the document is told, which keeps
    /// [`Self::error_details`] in diagnostic order; a warning or risk has
    /// none.
    pub fn record_finding(&mut self, diagnostic: PolicyDiagnostic, detail: Option<String>) {
        if diagnostic.severity == DiagnosticSeverity::Error {
            self.details
                .push(detail.unwrap_or_else(|| diagnostic.message.to_owned()));
        }
        self.diagnostics.push(diagnostic);
    }

    /// Records every error `derived` found as a refusal of this document. For
    /// a document produced from this one whose pointers locate the same
    /// members, such as its v1 conversion. The element ids are dropped: they
    /// name elements of the derived document, not of this one.
    pub fn refuse_with_errors_of(&mut self, derived: &PolicyInspection) {
        let errors = derived
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error);
        for (diagnostic, detail) in errors.zip(&derived.details) {
            self.diagnostics.push(PolicyDiagnostic {
                element_id: None,
                ..diagnostic.clone()
            });
            self.details.push(detail.clone());
        }
    }

    /// The policy if it may be published, or every error's detail.
    pub fn into_policy(self) -> Result<Policy, Vec<String>> {
        if self.is_valid() {
            if let Some(policy) = self.policy {
                return Ok(policy);
            }
        }
        Err(self.details)
    }

    fn error(&mut self, document: Option<&Value>, issue: PolicyIssue) {
        self.diagnostics.push(PolicyDiagnostic::new(
            issue.code,
            DiagnosticSeverity::Error,
            issue.pointer,
            document,
        ));
        self.details.push(issue.detail);
    }

    fn warning(&mut self, document: &Value, code: IssueCode, pointer: String) {
        self.diagnostics.push(PolicyDiagnostic::new(
            code,
            DiagnosticSeverity::Warning,
            pointer,
            Some(document),
        ));
    }
}

/// Inspects policy source bytes: every diagnostic, the digests a clean
/// document earns, and the parsed policy. Writes and logs nothing except the
/// unknown-top-level-member warning a 0.x document has always logged.
pub fn inspect_source(source: &[u8]) -> PolicyInspection {
    let mut inspection = PolicyInspection::empty();
    let document: Value = match serde_json::from_slice(source) {
        Ok(document) => document,
        Err(error) => {
            inspection.error(
                None,
                PolicyIssue::new(
                    IssueCode::InvalidJson,
                    String::new(),
                    format!("invalid JSON: {error}"),
                ),
            );
            return inspection;
        }
    };
    let schema = PolicySchema::of_document(&document);
    if schema.is_some() {
        inspection.schema_version = document
            .get("schema_version")
            .and_then(Value::as_str)
            .map(str::to_owned);
    }
    match schema {
        Some(PolicySchema::V1) => inspect_v1(source, &document, &mut inspection),
        _ => inspect_v0(source, &document, &mut inspection),
    }
    inspection
}

fn inspect_v1(source: &[u8], document: &Value, inspection: &mut PolicyInspection) {
    let policy = match parse_v1_source(source, document) {
        Ok(policy) => policy,
        Err(issues) => {
            for issue in issues {
                inspection.error(Some(document), issue);
            }
            return;
        }
    };
    let semantic_digest = serde_json::to_value(&policy).ok().and_then(|normalized| {
        canonical_json::semantic_digest(POLICY_MEDIA_TYPE, POLICY_V1_SCHEMA_VERSION, &normalized)
            .ok()
    });
    let Some(semantic_digest) = semantic_digest else {
        // Unreachable for a document whose numbers were all checked, and
        // refused rather than accepted without its digest if it is not.
        inspection.error(
            Some(document),
            PolicyIssue::located(IssueCode::NumberOutOfRange, String::new()),
        );
        return;
    };
    inspection.source_digest = Some(canonical_json::source_digest(
        POLICY_MEDIA_TYPE,
        POLICY_V1_SCHEMA_VERSION,
        source,
    ));
    inspection.semantic_digest = Some(semantic_digest);
    inspection.policy = Some(policy);
}

fn inspect_v0(source: &[u8], document: &Value, inspection: &mut PolicyInspection) {
    // A 0.x document keeps every reading it has always had; what v1 refuses
    // is reported here only as the limitation it is. A document that names
    // no implemented schema is read this way too, so that it is refused in
    // the words it always was, but it is not described as a 0.x document.
    if PolicySchema::of_document(document) == Some(PolicySchema::V0) {
        if let Err(issue) = check_unique_members(source) {
            if issue.code == IssueCode::DuplicateMember {
                inspection.warning(document, IssueCode::DuplicateMember, issue.pointer);
            }
        }
        let mut unknown = super::policy::unknown_top_level_keys(document);
        unknown.sort();
        for key in unknown {
            inspection.warning(
                document,
                IssueCode::UnknownTopLevelMember,
                format!("/{}", pointer_token(&key)),
            );
        }
    }
    super::policy::warn_unknown_top_level_keys(document);

    let policy = match Policy::parse_v0(document) {
        Ok(policy) => policy,
        Err(V0Rejection::Parse(error)) => {
            let detail = PolicyError::Parse {
                path: None,
                source: error,
            }
            .to_string();
            inspection.error(
                Some(document),
                PolicyIssue::new(
                    IssueCode::InvalidValue,
                    locate_typed_failure(document),
                    detail,
                ),
            );
            return;
        }
        Err(V0Rejection::Invalid(issue)) => {
            inspection.error(Some(document), issue);
            return;
        }
    };
    if !policy.routes.is_empty()
        || !policy.rate_limits.is_empty()
        || policy.rules.iter().any(|rule| rule.id.is_none())
    {
        inspection.warning(document, IssueCode::StableIdsUnavailable, String::new());
    }
    inspection.source_digest = Some(canonical_json::source_digest(
        POLICY_MEDIA_TYPE,
        &policy.schema_version,
        source,
    ));
    inspection.policy = Some(policy);
}

/// Parses a v1 document from its source bytes: the parsed `document` must be
/// those bytes. Adds to [`parse_v1`] what only the bytes can show -- the size
/// bound, repeated member names, and a member spelled in a form a typed
/// reading of the bytes would not accept.
pub fn parse_v1_source(source: &[u8], document: &Value) -> Result<Policy, Vec<PolicyIssue>> {
    if source.len() as u64 > MAX_POLICY_FILE_BYTES {
        return Err(vec![PolicyIssue::located(
            IssueCode::DocumentTooLarge,
            String::new(),
        )]);
    }
    check_unique_members(source).map_err(|issue| vec![issue])?;
    let policy = parse_v1(document)?;
    // With `arbitrary_precision`, a JSON object carrying serde_json's private
    // number tag reads as a number through `Value`, but not when the bytes
    // are read straight into the typed policy. Both readings must accept the
    // document, so that every JSON reader sees the same members.
    if serde_json::from_slice::<Policy>(source).is_err() {
        return Err(vec![PolicyIssue::located(
            IssueCode::InvalidValue,
            String::new(),
        )]);
    }
    Ok(policy)
}

/// Parses and validates a v1 document that has already been read as JSON.
/// Structural problems are all reported; semantic validation stops at the
/// first, as it does for v0.
///
/// Identity mappings and every condition leaf are served: each serving lane
/// captures the facts they read (the gateway's `middleware::policy_facts`), a
/// tool lane the arguments a `tool_argument` leaf reads only once the call's
/// arguments have passed the tool's input schema. Whether a `tool_argument`
/// pointer is one a tool's schema lets a condition read is a question for the
/// tool registry, so cross-resource validation asks it before publication
/// ([`IssueCode::ConditionPointerIneligible`]).
pub fn parse_v1(document: &Value) -> Result<Policy, Vec<PolicyIssue>> {
    parse_v1_document(document)
}

fn parse_v1_document(document: &Value) -> Result<Policy, Vec<PolicyIssue>> {
    let mut issues = IssueList::default();
    check_v1_structure(document, &mut issues);
    if !issues.is_empty() {
        return Err(issues.into_vec());
    }
    super::policy::validate_rule_target_properties(document).map_err(|issue| vec![issue])?;
    let mut policy = Policy::deserialize(document).map_err(|error| {
        vec![PolicyIssue::new(
            IssueCode::InvalidValue,
            locate_typed_failure(document),
            PolicyError::Parse {
                path: None,
                source: error,
            }
            .to_string(),
        )]
    })?;
    policy.canonicalize_issuers();
    policy.check_semantics().map_err(|issue| vec![issue])?;
    Ok(policy)
}

/// Structural problems, collected up to [`MAX_REPORTED_ISSUES`]. Past the
/// bound one [`IssueCode::TooManyProblems`] stands for the rest, so a large
/// broken document cannot make its refusal larger still.
#[derive(Default)]
struct IssueList {
    issues: Vec<PolicyIssue>,
    overflowed: bool,
}

impl IssueList {
    fn push(&mut self, issue: PolicyIssue) {
        if self.issues.len() < MAX_REPORTED_ISSUES {
            self.issues.push(issue);
        } else {
            self.overflowed = true;
        }
    }

    fn is_empty(&self) -> bool {
        self.issues.is_empty()
    }

    fn into_vec(mut self) -> Vec<PolicyIssue> {
        if self.overflowed {
            self.issues.push(PolicyIssue::located(
                IssueCode::TooManyProblems,
                String::new(),
            ));
        }
        self.issues
    }
}

/// One object's closed member vocabulary in policy v1, listed in the order
/// the gateway writes the members.
pub struct Members {
    pub allowed: &'static [&'static str],
    /// Required members other than `id`, which the id checks report.
    required: &'static [&'static str],
}

pub const ROLE_MEMBERS: Members = Members {
    allowed: &["permissions", "issuers", "auth_methods", "description"],
    required: &[],
};
pub const ROUTE_MEMBERS: Members = Members {
    allowed: &[
        "id",
        "metadata",
        "methods",
        "hosts",
        "path_prefix",
        "permission",
        "enforcement_mode",
    ],
    required: &["path_prefix", "permission"],
};
pub const RULE_MEMBERS: Members = Members {
    allowed: &[
        "id",
        "metadata",
        "enabled",
        "methods",
        "path",
        "case_insensitive",
        "tool_name",
        "dispatch",
        "principal",
        "conditions",
        "action",
    ],
    required: &["action"],
};
pub const ELEMENT_METADATA_MEMBERS: Members = Members {
    allowed: &["name", "description", "owner", "status", "tags"],
    required: &[],
};
pub const PRINCIPAL_MEMBERS: Members = Members {
    allowed: &["roles", "issuers", "auth_methods", "principal_ids"],
    required: &[],
};
pub const DISPATCH_MEMBERS: Members = Members {
    allowed: &["kind", "upstream_origin", "route_id"],
    required: &["kind"],
};
pub const EGRESS_MEMBERS: Members = Members {
    allowed: &["hosts", "cidrs", "ports"],
    required: &[],
};
pub const RATE_LIMIT_MEMBERS: Members = Members {
    allowed: &[
        "id",
        "metadata",
        "principal",
        "methods",
        "path",
        "requests_per_second",
        "burst",
    ],
    required: &["requests_per_second", "burst"],
};
pub const IDENTITY_MAPPING_MEMBERS: Members = Members {
    allowed: &[
        "id",
        "metadata",
        "issuer",
        "auth_methods",
        "subjects",
        "organizations",
        "claimed_roles",
        "scopes",
        "grant_roles",
    ],
    required: &["issuer", "grant_roles"],
};
/// The operators a condition node may name, one per node.
pub const CONDITION_OPERATORS: [&str; 11] = [
    "all",
    "any",
    "not",
    "organization",
    "scope",
    "claim",
    "source_network",
    "header",
    "query",
    "tool_argument",
    "time_window",
];
pub const ORGANIZATION_CONDITION_MEMBERS: Members = Members {
    allowed: &["issuer", "in"],
    required: &["issuer", "in"],
};
pub const SCOPE_CONDITION_MEMBERS: Members = Members {
    allowed: &["issuer", "in"],
    required: &["issuer", "in"],
};
pub const CLAIM_CONDITION_MEMBERS: Members = Members {
    allowed: &["issuer", "name", "in"],
    required: &["issuer", "name", "in"],
};
pub const SOURCE_NETWORK_CONDITION_MEMBERS: Members = Members {
    allowed: &["cidrs"],
    required: &["cidrs"],
};
pub const HEADER_CONDITION_MEMBERS: Members = Members {
    allowed: &["name", "in"],
    required: &["name", "in"],
};
pub const QUERY_CONDITION_MEMBERS: Members = Members {
    allowed: &["name", "in"],
    required: &["name", "in"],
};
pub const TOOL_ARGUMENT_CONDITION_MEMBERS: Members = Members {
    allowed: &["pointer", "in"],
    required: &["pointer", "in"],
};
pub const TIME_WINDOW_CONDITION_MEMBERS: Members = Members {
    allowed: &["from", "until"],
    required: &[],
};

/// The member vocabulary of a condition leaf operator; `None` for a
/// combinator or a name that is no operator.
pub(super) fn condition_leaf_members(operator: &str) -> Option<&'static Members> {
    match operator {
        "organization" => Some(&ORGANIZATION_CONDITION_MEMBERS),
        "scope" => Some(&SCOPE_CONDITION_MEMBERS),
        "claim" => Some(&CLAIM_CONDITION_MEMBERS),
        "source_network" => Some(&SOURCE_NETWORK_CONDITION_MEMBERS),
        "header" => Some(&HEADER_CONDITION_MEMBERS),
        "query" => Some(&QUERY_CONDITION_MEMBERS),
        "tool_argument" => Some(&TOOL_ARGUMENT_CONDITION_MEMBERS),
        "time_window" => Some(&TIME_WINDOW_CONDITION_MEMBERS),
        _ => None,
    }
}
pub const TOOL_MEMBERS: Members = Members {
    allowed: &[
        "enabled",
        "allowed_roles",
        "issuers",
        "auth_methods",
        "timeout_ms",
        "max_concurrent",
    ],
    required: &[],
};

/// The sections whose elements carry a stable id, in document order.
const IDENTIFIED_SECTIONS: [&str; 4] = ["identity_mappings", "routes", "rules", "rate_limits"];

fn check_v1_structure(document: &Value, issues: &mut IssueList) {
    let Some(object) = document.as_object() else {
        issues.push(PolicyIssue::located(IssueCode::InvalidType, String::new()));
        return;
    };
    for name in sorted_names(object) {
        if !V1_TOP_LEVEL_KEYS.contains(&name.as_str()) {
            issues.push(PolicyIssue::located(
                IssueCode::UnknownMember,
                format!("/{}", pointer_token(name)),
            ));
        }
    }
    if let Some(roles) = object.get("roles") {
        check_entries(roles, "/roles", &ROLE_MEMBERS, false, issues);
    }
    let mut ids = HashSet::new();
    for section in IDENTIFIED_SECTIONS {
        let Some(elements) = object.get(section) else {
            continue;
        };
        let pointer = format!("/{section}");
        let Some(elements) = elements.as_array() else {
            issues.push(PolicyIssue::located(IssueCode::InvalidType, pointer));
            continue;
        };
        for (index, element) in elements.iter().enumerate() {
            let pointer = format!("{pointer}/{index}");
            let Some(element) = element.as_object() else {
                issues.push(PolicyIssue::located(IssueCode::InvalidType, pointer));
                continue;
            };
            let members = match section {
                "identity_mappings" => &IDENTITY_MAPPING_MEMBERS,
                "routes" => &ROUTE_MEMBERS,
                "rules" => &RULE_MEMBERS,
                _ => &RATE_LIMIT_MEMBERS,
            };
            check_members(element, &pointer, members, issues);
            check_element_id(element, &pointer, &mut ids, issues);
            if let Some(metadata) = element.get("metadata") {
                check_object(
                    metadata,
                    &format!("{pointer}/metadata"),
                    &ELEMENT_METADATA_MEMBERS,
                    issues,
                );
            }
            if let Some(principal) = element.get("principal") {
                check_object(
                    principal,
                    &format!("{pointer}/principal"),
                    &PRINCIPAL_MEMBERS,
                    issues,
                );
            }
            if section == "rules" {
                if let Some(dispatch) = element.get("dispatch") {
                    check_object(
                        dispatch,
                        &format!("{pointer}/dispatch"),
                        &DISPATCH_MEMBERS,
                        issues,
                    );
                }
                if let Some(conditions) = element.get("conditions") {
                    check_conditions(conditions, &format!("{pointer}/conditions"), issues);
                }
            }
        }
    }
    if let Some(egress) = object.get("egress") {
        check_object(egress, "/egress", &EGRESS_MEMBERS, issues);
    }
    if let Some(tools) = object.get("tools") {
        check_entries(tools, "/tools", &TOOL_MEMBERS, true, issues);
    }
    for name in sorted_names(object) {
        let Some(member) = object.get(name) else {
            continue;
        };
        let pointer = format!("/{}", pointer_token(name));
        match (name.as_str(), member.as_object()) {
            // An entry whose name is too long is already refused, without its
            // name; nothing inside it is located by that name either.
            ("tools", Some(tools)) => {
                for tool_name in sorted_names(tools) {
                    if let Some(entry) = tools.get(tool_name) {
                        if tool_name.len() <= MAX_TOOL_NAME_BYTES {
                            check_values(
                                entry,
                                &format!("{pointer}/{}", pointer_token(tool_name)),
                                issues,
                            );
                        }
                    }
                }
            }
            _ => check_values(member, &pointer, issues),
        }
    }
}

/// A map of named entries (`roles`, `tools`), each an object of `members`.
/// For `tools`, a name longer than the tool lane evaluates is refused as
/// [`IssueCode::ToolNameTooLong`] at the map, without echoing it, and its
/// entry is not examined further: the name alone refuses the document.
fn check_entries(
    value: &Value,
    pointer: &str,
    members: &Members,
    tool_names: bool,
    issues: &mut IssueList,
) {
    let Some(entries) = value.as_object() else {
        issues.push(PolicyIssue::located(
            IssueCode::InvalidType,
            pointer.to_owned(),
        ));
        return;
    };
    let mut reported_long_name = false;
    for name in sorted_names(entries) {
        if tool_names && name.len() > MAX_TOOL_NAME_BYTES {
            if !reported_long_name {
                issues.push(PolicyIssue::new(
                    IssueCode::ToolNameTooLong,
                    pointer.to_owned(),
                    format!("tools entry names must not exceed {MAX_TOOL_NAME_BYTES} bytes"),
                ));
                reported_long_name = true;
            }
            continue;
        }
        if let Some(entry) = entries.get(name) {
            check_object(
                entry,
                &format!("{pointer}/{}", pointer_token(name)),
                members,
                issues,
            );
        }
    }
}

/// A rule's condition tree, read before any typed reading recurses into it:
/// every node an object naming exactly one known operator, the tree within
/// its depth and size bounds, and each leaf's members from its closed
/// vocabulary. A tree past a bound is reported once, where it first exceeds
/// it, and not examined further.
fn check_conditions(value: &Value, pointer: &str, issues: &mut IssueList) {
    let mut nodes = 0;
    if let Err(pointer) = check_condition_node(value, pointer, 1, &mut nodes, issues) {
        issues.push(PolicyIssue::located(
            IssueCode::ConditionTooComplex,
            pointer,
        ));
    }
}

/// One node; `Err` carries where the tree first exceeded a bound.
fn check_condition_node(
    value: &Value,
    pointer: &str,
    depth: usize,
    nodes: &mut usize,
    issues: &mut IssueList,
) -> Result<(), String> {
    *nodes += 1;
    if depth > MAX_CONDITION_DEPTH || *nodes > MAX_CONDITION_NODES {
        return Err(pointer.to_owned());
    }
    let Some(node) = value.as_object() else {
        issues.push(PolicyIssue::located(
            IssueCode::InvalidType,
            pointer.to_owned(),
        ));
        return Ok(());
    };
    let mut operators = node.iter();
    let (Some((operator, operand)), None) = (operators.next(), operators.next()) else {
        issues.push(PolicyIssue::located(
            IssueCode::ConditionOperatorInvalid,
            pointer.to_owned(),
        ));
        return Ok(());
    };
    let operand_pointer = format!("{pointer}/{}", pointer_token(operator));
    match operator.as_str() {
        "all" | "any" => {
            let Some(operands) = operand.as_array() else {
                issues.push(PolicyIssue::located(
                    IssueCode::InvalidType,
                    operand_pointer,
                ));
                return Ok(());
            };
            if operands.len() > MAX_CONDITION_BRANCHES {
                return Err(operand_pointer);
            }
            for (index, operand) in operands.iter().enumerate() {
                check_condition_node(
                    operand,
                    &format!("{operand_pointer}/{index}"),
                    depth + 1,
                    nodes,
                    issues,
                )?;
            }
            Ok(())
        }
        "not" => check_condition_node(operand, &operand_pointer, depth + 1, nodes, issues),
        leaf => {
            match condition_leaf_members(leaf) {
                Some(members) => check_object(operand, &operand_pointer, members, issues),
                None => issues.push(PolicyIssue::located(
                    IssueCode::UnknownMember,
                    operand_pointer,
                )),
            }
            Ok(())
        }
    }
}

fn check_object(value: &Value, pointer: &str, members: &Members, issues: &mut IssueList) {
    match value.as_object() {
        Some(object) => check_members(object, pointer, members, issues),
        None => issues.push(PolicyIssue::located(
            IssueCode::InvalidType,
            pointer.to_owned(),
        )),
    }
}

fn check_members(
    object: &Map<String, Value>,
    pointer: &str,
    members: &Members,
    issues: &mut IssueList,
) {
    for name in sorted_names(object) {
        if !members.allowed.contains(&name.as_str()) {
            issues.push(PolicyIssue::located(
                IssueCode::UnknownMember,
                format!("{pointer}/{}", pointer_token(name)),
            ));
        }
    }
    for required in members.required {
        if !object.contains_key(*required) {
            issues.push(PolicyIssue::located(
                IssueCode::RequiredMemberMissing,
                format!("{pointer}/{required}"),
            ));
        }
    }
}

fn check_element_id<'a>(
    element: &'a Map<String, Value>,
    pointer: &str,
    ids: &mut HashSet<&'a str>,
    issues: &mut IssueList,
) {
    let pointer = format!("{pointer}/id");
    match element.get("id") {
        None => issues.push(PolicyIssue::located(IssueCode::ElementIdMissing, pointer)),
        Some(Value::String(id)) if is_valid_element_id(id) => {
            if !ids.insert(id.as_str()) {
                issues.push(PolicyIssue::located(IssueCode::ElementIdDuplicate, pointer));
            }
        }
        Some(_) => issues.push(PolicyIssue::located(IssueCode::ElementIdInvalid, pointer)),
    }
}

/// Every number must have an RFC 8785 canonical form, or the document has
/// no semantic digest. And no value may be `null`: policy v1 defines no
/// member that takes one, and a 0.x reader takes `null` for "absent" in some
/// places and refuses it in others, so v1 gives it no reading at all. An
/// element's `null` id is left to the id checks, which report it as an
/// invalid id.
fn check_values(value: &Value, pointer: &str, issues: &mut IssueList) {
    match value {
        Value::Number(_) => {
            if canonical_json::canonical_json_bytes(value).is_err() {
                issues.push(PolicyIssue::located(
                    IssueCode::NumberOutOfRange,
                    pointer.to_owned(),
                ));
            }
        }
        Value::Null => {
            if !is_element_id_pointer(pointer) {
                issues.push(PolicyIssue::located(
                    IssueCode::InvalidType,
                    pointer.to_owned(),
                ));
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                check_values(item, &format!("{pointer}/{index}"), issues);
            }
        }
        Value::Object(object) => {
            for name in sorted_names(object) {
                if let Some(member) = object.get(name) {
                    check_values(
                        member,
                        &format!("{pointer}/{}", pointer_token(name)),
                        issues,
                    );
                }
            }
        }
        Value::Bool(_) | Value::String(_) => {}
    }
}

/// Whether `pointer` is `/{section}/{index}/id` for a section whose elements
/// carry a stable id.
fn is_element_id_pointer(pointer: &str) -> bool {
    let mut tokens = pointer.split('/');
    matches!(
        (tokens.next(), tokens.next(), tokens.next(), tokens.next(), tokens.next()),
        (Some(""), Some(section), Some(index), Some("id"), None)
            if IDENTIFIED_SECTIONS.contains(&section) && index.parse::<usize>().is_ok()
    )
}

fn sorted_names(object: &Map<String, Value>) -> Vec<&String> {
    let mut names: Vec<&String> = object.keys().collect();
    names.sort();
    names
}

/// The stable element id syntax: the one `UPSTREAM_ROUTES[].id` and a rule's
/// `dispatch.route_id` use -- 1 to 64 ASCII letters, digits, `.`, `_` and
/// `-`, starting with a letter or digit.
pub fn is_valid_element_id(id: &str) -> bool {
    crate::upstream_route::is_valid_stable_route_id(id)
}

/// One RFC 6901 reference token: `~` is written `~0` and `/` is written `~1`.
pub fn pointer_token(raw: &str) -> String {
    raw.replace('~', "~0").replace('/', "~1")
}

/// The valid stable id of the rule, route, rate override, or identity mapping
/// `pointer` is in.
fn element_id_at(document: &Value, pointer: &str) -> Option<String> {
    let mut tokens = pointer.strip_prefix('/')?.split('/');
    let section = tokens.next()?;
    if !IDENTIFIED_SECTIONS.contains(&section) {
        return None;
    }
    let index: usize = tokens.next()?.parse().ok()?;
    let id = document.get(section)?.get(index)?.get("id")?.as_str()?;
    is_valid_element_id(id).then(|| id.to_owned())
}

/// Where a typed reading of `document` fails: the first member, or element of
/// an ordered section, that does not read on its own. The whole document
/// when none can be singled out.
fn locate_typed_failure(document: &Value) -> String {
    let Some(object) = document.as_object() else {
        return String::new();
    };
    if !matches!(object.get("schema_version"), Some(Value::String(_))) {
        return "/schema_version".to_owned();
    }
    if fails::<Option<String>>(object.get("id")) {
        return "/id".to_owned();
    }
    if fails::<DefaultAction>(object.get("default_action")) {
        return "/default_action".to_owned();
    }
    if fails::<EnforcementMode>(object.get("enforcement_mode")) {
        return "/enforcement_mode".to_owned();
    }
    if let Some(pointer) = failing_entry::<RoleEntry>(object.get("roles"), "/roles") {
        return pointer;
    }
    if let Some(pointer) =
        failing_element::<IdentityMapping>(object.get("identity_mappings"), "/identity_mappings")
    {
        return pointer;
    }
    if let Some(pointer) = failing_element::<RouteRule>(object.get("routes"), "/routes") {
        return pointer;
    }
    if let Some(pointer) = failing_element::<Rule>(object.get("rules"), "/rules") {
        return pointer;
    }
    if fails::<EgressPolicy>(object.get("egress")) {
        return "/egress".to_owned();
    }
    if let Some(pointer) =
        failing_element::<RateLimitRule>(object.get("rate_limits"), "/rate_limits")
    {
        return pointer;
    }
    if let Some(pointer) = failing_entry::<ToolPolicyEntry>(object.get("tools"), "/tools") {
        return pointer;
    }
    String::new()
}

fn fails<T: DeserializeOwned>(value: Option<&Value>) -> bool {
    value.is_some_and(|value| T::deserialize(value).is_err())
}

fn failing_element<T: DeserializeOwned>(value: Option<&Value>, pointer: &str) -> Option<String> {
    let value = value?;
    let Some(elements) = value.as_array() else {
        return Some(pointer.to_owned());
    };
    elements
        .iter()
        .position(|element| T::deserialize(element).is_err())
        .map(|index| format!("{pointer}/{index}"))
}

fn failing_entry<T: DeserializeOwned>(value: Option<&Value>, pointer: &str) -> Option<String> {
    let value = value?;
    let Some(entries) = value.as_object() else {
        return Some(pointer.to_owned());
    };
    sorted_names(entries)
        .into_iter()
        .find(|name| {
            entries
                .get(*name)
                .is_some_and(|entry| T::deserialize(entry).is_err())
        })
        .map(|name| entry_pointer(pointer, name))
}

/// The pointer to a named entry. A tool name too long for the tool lane to
/// evaluate is refused without being echoed (`tools entry names must not
/// exceed ...`), so its location is the map, not the name; no other entry
/// name is that long in a policy the gateway accepts.
fn entry_pointer(pointer: &str, name: &str) -> String {
    if name.len() > MAX_TOOL_NAME_BYTES {
        pointer.to_owned()
    } else {
        format!("{pointer}/{}", pointer_token(name))
    }
}

/// Refuses a document in which any object names a member twice, reporting
/// the first repeat. `serde_json::Value` keeps the last copy silently, so
/// the check reads the bytes.
pub fn check_unique_members(source: &[u8]) -> Result<(), PolicyIssue> {
    let mut scan = MemberScan::default();
    let mut deserializer = serde_json::Deserializer::from_slice(source);
    let scanned = ScanSeed { scan: &mut scan }
        .deserialize(&mut deserializer)
        .and_then(|()| deserializer.end());
    match (scanned, scan.duplicate) {
        (_, Some(pointer)) => Err(PolicyIssue::located(IssueCode::DuplicateMember, pointer)),
        (Ok(()), None) => Ok(()),
        (Err(error), None) => Err(PolicyIssue::new(
            IssueCode::InvalidJson,
            String::new(),
            format!("invalid JSON: {error}"),
        )),
    }
}

/// Every repeated member name in well-formed JSON `source`, as the pointer
/// of each repeat after the first copy, in document order and up to
/// [`MAX_REPORTED_ISSUES`]; the flag says whether more were left out. Unlike
/// [`check_unique_members`], the scan reads on past a repeat. Malformed JSON
/// reports what was found before the error.
pub fn repeated_member_pointers(source: &[u8]) -> (Vec<String>, bool) {
    let mut scan = MemberScan {
        collect: true,
        ..MemberScan::default()
    };
    let mut deserializer = serde_json::Deserializer::from_slice(source);
    // A document that reaches the conversion has already parsed, so the scan
    // cannot fail; if it did, what it found so far is still accurate.
    let _ = ScanSeed { scan: &mut scan }.deserialize(&mut deserializer);
    (scan.repeats, scan.repeats_overflowed)
}

#[derive(Default)]
struct MemberScan {
    /// Reference tokens from the root to the value being read.
    path: Vec<String>,
    duplicate: Option<String>,
    /// Read past a repeat, recording it in `repeats`, instead of stopping at
    /// the first one.
    collect: bool,
    repeats: Vec<String>,
    repeats_overflowed: bool,
}

impl MemberScan {
    fn pointer(&self) -> String {
        self.path
            .iter()
            .map(|token| format!("/{}", pointer_token(token)))
            .collect()
    }
}

struct ScanSeed<'a> {
    scan: &'a mut MemberScan,
}

impl<'de> DeserializeSeed<'de> for ScanSeed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(ScanVisitor { scan: self.scan })
    }
}

struct ScanVisitor<'a> {
    scan: &'a mut MemberScan,
}

impl<'de> Visitor<'de> for ScanVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON with unique object members")
    }

    fn visit_bool<E: de::Error>(self, _value: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _value: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _value: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, _value: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: de::Error>(self, _value: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<(), A::Error> {
        let mut index = 0_usize;
        loop {
            self.scan.path.push(index.to_string());
            let element = sequence.next_element_seed(ScanSeed {
                scan: &mut *self.scan,
            })?;
            self.scan.path.pop();
            if element.is_none() {
                return Ok(());
            }
            index += 1;
        }
    }

    // With `arbitrary_precision`, serde_json presents a fraction or exponent
    // to a generic visitor as a one-member map under a private tag. That map
    // has one member, so it can never look like a repeat.
    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<(), A::Error> {
        let mut names = HashSet::new();
        while let Some(name) = object.next_key::<String>()? {
            let repeated = !names.insert(name.clone());
            self.scan.path.push(name);
            if repeated && self.scan.collect {
                if self.scan.repeats.len() < MAX_REPORTED_ISSUES {
                    let pointer = self.scan.pointer();
                    self.scan.repeats.push(pointer);
                } else {
                    self.scan.repeats_overflowed = true;
                }
            } else if repeated {
                self.scan.duplicate = Some(self.scan.pointer());
                return Err(de::Error::custom("duplicate object member"));
            }
            object.next_value_seed(ScanSeed {
                scan: &mut *self.scan,
            })?;
            self.scan.path.pop();
        }
        Ok(())
    }
}
