//! Human metadata on a policy v1 element (issue #243, checklist item 3): what
//! a direct rule, route, rate override or identity mapping is called, what it
//! is for, who owns it, where it is in its life, and the operator's own
//! evidence and control tags.
//!
//! It is written for the people who maintain and review a policy. Nothing in
//! it is evaluated: an element with metadata decides exactly what the same
//! element without it does, and a `deprecated` rule still applies until it is
//! disabled or removed. Policy v1 only: a 0.x document that sets it is
//! refused.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use super::policy_document::{IssueCode, PolicyIssue};

/// The longest element name, in bytes.
pub const MAX_ELEMENT_NAME_BYTES: usize = 128;
/// The longest element description, in bytes.
pub const MAX_ELEMENT_DESCRIPTION_BYTES: usize = 512;
/// The longest element owner, in bytes.
pub const MAX_ELEMENT_OWNER_BYTES: usize = 128;
/// The most tags one element may carry.
pub const MAX_ELEMENT_TAGS: usize = 16;
/// The longest tag, in bytes.
pub const MAX_ELEMENT_TAG_BYTES: usize = 64;

/// Where an element is in its life, as its maintainers see it. It never
/// changes what the element does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleStatus {
    /// Being tried out or waiting for review.
    Proposed,
    /// In regular use.
    Active,
    /// Kept for now, and expected to be removed.
    Deprecated,
}

/// The metadata of one element. Every member is optional.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ElementMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The team or role answerable for the element.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<LifecycleStatus>,
    /// Operator-defined evidence and control tags, such as `soc2:cc6.1`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Validates the metadata of the element at `pointer`, which `label` names in
/// the detail. The first problem is reported; no value is echoed.
pub(super) fn validate_element_metadata(
    metadata: Option<&ElementMetadata>,
    pointer: &str,
    label: &str,
) -> Result<(), PolicyIssue> {
    let Some(metadata) = metadata else {
        return Ok(());
    };
    let invalid = |member: &str, problem: &str| {
        PolicyIssue::new(
            IssueCode::ElementMetadataInvalid,
            format!("{pointer}/metadata/{member}"),
            format!("{label}.metadata.{member} {problem}"),
        )
    };
    for (member, value, limit) in [
        ("name", &metadata.name, MAX_ELEMENT_NAME_BYTES),
        (
            "description",
            &metadata.description,
            MAX_ELEMENT_DESCRIPTION_BYTES,
        ),
        ("owner", &metadata.owner, MAX_ELEMENT_OWNER_BYTES),
    ] {
        let Some(value) = value else {
            continue;
        };
        if value.trim().is_empty() {
            return Err(invalid(member, "must not be empty; omit it instead"));
        }
        if value.len() > limit {
            return Err(invalid(member, &format!("must not exceed {limit} bytes")));
        }
        if value.chars().any(char::is_control) {
            return Err(invalid(member, "must not contain control characters"));
        }
    }
    if metadata.tags.len() > MAX_ELEMENT_TAGS {
        return Err(invalid(
            "tags",
            &format!("must not list more than {MAX_ELEMENT_TAGS} tags"),
        ));
    }
    let mut seen = HashSet::new();
    for (index, tag) in metadata.tags.iter().enumerate() {
        let problem = if !is_valid_tag(tag) {
            "must be 1 to 64 ASCII letters, digits, '.', '_', ':', '/' or '-', starting with a \
             letter or digit"
        } else if !seen.insert(tag.as_str()) {
            "repeats an earlier tag"
        } else {
            continue;
        };
        return Err(PolicyIssue::new(
            IssueCode::ElementMetadataInvalid,
            format!("{pointer}/metadata/tags/{index}"),
            format!("{label}.metadata.tags[{index}] {problem}"),
        ));
    }
    Ok(())
}

fn is_valid_tag(tag: &str) -> bool {
    tag.len() <= MAX_ELEMENT_TAG_BYTES
        && tag.starts_with(|first: char| first.is_ascii_alphanumeric())
        && tag.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | ':' | '/' | '-')
        })
}
