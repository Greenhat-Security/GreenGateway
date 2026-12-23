//! A ledger's revisions as every report shows them (issue #242): the
//! gateway's configuration admin API and `ggctl` write and read these
//! records, so neither can approximate the other's.
//!
//! A record holds a revision's opaque ID, its place in the chain, its
//! operation, actor kind and codes, and its bundle's identity. It never
//! holds the actor's subject or issuer, and never document content.

use serde::{Deserialize, Serialize};

use super::{Applied, Plan};
use crate::{
    bundle::export::{Export, UnresolvedValue},
    capabilities::SourceMode,
    compiler::stage::{Provenance, Source},
    ledger::{ActorKind, LedgerState, Operation, RevisionId, RevisionSummary},
};
use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

/// One revision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevisionRecord {
    pub revision: String,
    pub sequence: u64,
    pub record_hash: String,
    /// `seed`, `apply` or `rollback`.
    pub operation: String,
    /// The revision a rollback restored; absent for any other operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_of: Option<String>,
    pub actor_kind: String,
    /// `live` or `restart`.
    pub activation: String,
    pub recorded_at_ms: u64,
    /// The revision was recorded through the admin API, not by an offline
    /// operator command.
    pub applied_online: bool,
    pub changed_sections: Vec<String>,
    pub risk_codes: Vec<String>,
    pub bundle: RecordedBundleRecord,
}

/// The bundle a revision recorded.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordedBundleRecord {
    pub api_version: String,
    pub name: String,
    pub profile: String,
    pub source_digest: String,
}

impl RevisionRecord {
    pub fn of(summary: &RevisionSummary) -> Self {
        Self {
            revision: summary.revision.as_str().to_owned(),
            sequence: summary.sequence,
            record_hash: summary.record_hash.clone(),
            operation: summary.operation.as_str().to_owned(),
            rollback_of: match &summary.operation {
                Operation::Rollback { target } => Some(target.as_str().to_owned()),
                Operation::Seed | Operation::Apply => None,
            },
            actor_kind: summary.actor.kind().as_str().to_owned(),
            activation: summary.activation.as_str().to_owned(),
            recorded_at_ms: summary.recorded_at_ms,
            applied_online: summary.actor.kind() != ActorKind::System,
            changed_sections: summary.codes.changed_sections().to_vec(),
            risk_codes: summary.codes.risk_codes().to_vec(),
            bundle: RecordedBundleRecord {
                api_version: summary.bundle.api_version.as_str().to_owned(),
                name: summary.bundle.name.clone(),
                profile: summary.bundle.profile.as_str().to_owned(),
                source_digest: summary.bundle.source_digest.clone(),
            },
        }
    }
}

/// A ledger's pointer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LedgerRecord {
    /// How many revisions the ledger holds.
    pub revisions: u64,
    pub desired: RevisionRecord,
    /// `null` until a gateway has activated a revision.
    pub active: Option<String>,
    /// The desired revision is not the active one: the next start activates
    /// it.
    pub restart_pending: bool,
}

impl LedgerRecord {
    pub fn of(state: &LedgerState) -> Self {
        Self {
            revisions: state.revisions,
            desired: RevisionRecord::of(&state.desired),
            active: state.active.as_ref().map(|id| id.as_str().to_owned()),
            restart_pending: state.restart_pending(),
        }
    }
}

/// `GET /config`: which configuration a gateway serves.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StateRecord {
    /// `environment`, `bundle` or `ledger`.
    pub source_mode: String,
    /// The bundle the process compiled and serves; `null` when the process
    /// environment is the configuration.
    pub bundle: Option<ServedBundleRecord>,
    /// How the mounted bundle compares with the served one: `none`,
    /// `changed` or `unreadable`. `null` outside bundle mode, and absent from
    /// a gateway that does not report it.
    #[serde(default)]
    pub drift: Option<String>,
    /// The ledger's pointer; `null` outside ledger mode.
    pub ledger: Option<LedgerRecord>,
    /// Every setting that does not have its default, and what supplied it.
    /// Absent from a gateway that does not report it.
    #[serde(default)]
    pub settings: Vec<SettingSourceRecord>,
}

/// What supplied one setting, never its value.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingSourceRecord {
    /// Its environment variable's name.
    pub setting: String,
    /// `environment`, `bundle`, `ledger`, `profile` or `bootstrap`.
    pub source: String,
}

impl SettingSourceRecord {
    /// `None` for a setting that has its default. A ledger's settings come
    /// from the bundle one of its revisions is.
    pub fn of(provenance: &Provenance, mode: SourceMode) -> Option<Self> {
        let source = match (provenance.source, mode) {
            (Source::Default, _) => return None,
            (Source::Bundle, SourceMode::Ledger) => "ledger",
            (Source::Bundle, _) => "bundle",
            (Source::Environment, _) => "environment",
            (Source::Profile, _) => "profile",
            (Source::Bootstrap, _) => "bootstrap",
        };
        Some(Self {
            setting: provenance.setting.to_owned(),
            source: source.to_owned(),
        })
    }
}

/// The identity of a bundle a gateway compiled.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServedBundleRecord {
    pub api_version: String,
    pub source_digest: String,
    pub semantic_digest: String,
}

/// `POST /config/comparisons`: how a submitted bundle differs from the one a
/// gateway is configured with. Nothing is kept.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ComparisonRecord {
    /// `bundle` or `ledger`.
    pub source_mode: String,
    /// The ledger revision compared with, the desired one; `null` for a
    /// mounted bundle.
    pub revision: Option<String>,
    /// The configured bundle, which the change is from.
    pub base: ServedBundleRecord,
    /// The submitted bundle.
    pub candidate: ServedBundleRecord,
    /// The redacted semantic diff, in the form `ggctl diff` reports.
    pub diff: serde_json::Value,
}

/// `POST /diagnostics`: what a gateway found when it reached for its configured
/// targets.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiagnosticsRecord {
    pub checks: Vec<DiagnosticRecord>,
}

/// One check of one target.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiagnosticRecord {
    pub id: String,
    /// The configured name of what was checked, never an address; `null` for a
    /// check with nothing to check.
    pub target: Option<String>,
    /// `pass`, `fail` or `skipped`, which never counts as `pass`.
    pub status: String,
    /// Why it did not pass; `passed` when it did.
    pub reason: String,
    /// Whether the target itself sees a request.
    pub sends_request: bool,
    pub duration_ms: u64,
}

/// `POST /config/exports`: the desired configuration as a new bundle of
/// references, and what it leaves out.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportRecord {
    /// `environment`, `bundle` or `ledger`.
    pub source_mode: String,
    /// The exported ledger revision, the desired one; `null` outside ledger
    /// mode.
    pub revision: Option<String>,
    /// Each file's text by its name in the flat bundle directory.
    pub files: BTreeMap<String, String>,
    /// Every placeholder in the deployment document. The bundle is refused
    /// until each is replaced.
    pub unresolved: Vec<UnresolvedRecord>,
    /// The host inputs that are set, which stay with the host.
    pub bootstrap_inputs: Vec<String>,
    /// The settings that are set and have no place in a bundle.
    pub omitted_settings: Vec<String>,
}

/// One placeholder: a pointer of schema member names and array indices.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnresolvedRecord {
    pub pointer: String,
    /// `legacy_inline_secret`, `template_value` or `not_representable`.
    pub reason: String,
}

impl ExportRecord {
    /// `None` when a file is not text, which no bundle file is.
    pub fn of(source_mode: &str, revision: Option<&RevisionId>, export: Export) -> Option<Self> {
        let names = |names: Vec<&str>| names.into_iter().map(str::to_owned).collect();
        Some(Self {
            source_mode: source_mode.to_owned(),
            revision: revision.map(|revision| revision.as_str().to_owned()),
            files: export
                .files
                .into_iter()
                .map(|file| {
                    let text = String::from_utf8(file.bytes).ok()?;
                    Some((file.name.as_str().to_owned(), text))
                })
                .collect::<Option<_>>()?,
            unresolved: Self::unresolved(&export.unresolved),
            bootstrap_inputs: names(export.bootstrap),
            omitted_settings: names(export.omitted),
        })
    }

    /// Every placeholder of an export, as a report names it.
    pub fn unresolved(values: &[UnresolvedValue]) -> Vec<UnresolvedRecord> {
        values
            .iter()
            .map(|value| UnresolvedRecord {
                pointer: value.pointer.clone(),
                reason: value.reason.as_str().to_owned(),
            })
            .collect()
    }
}

/// `GET /config/revisions`, newest first.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevisionPageRecord {
    pub revisions: Vec<RevisionRecord>,
    /// The `before` of the next page; `null` on the last one.
    pub next_before: Option<u64>,
}

/// A plan, as its creator sees it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlanRecord {
    pub id: String,
    /// `apply` or `rollback`.
    pub operation: String,
    /// The revision a rollback plan restores; absent for an apply plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_of: Option<String>,
    /// The revision the plan was made against, and the `If-Match` a change
    /// under it must send.
    pub base: String,
    pub base_etag: String,
    pub source_digest: String,
    pub semantic_digest: String,
    /// The redacted semantic diff, in the form `ggctl diff` reports.
    pub diff: serde_json::Value,
    pub risk_codes: Vec<String>,
    /// Whether the admin API can acknowledge every risk code; when not, the
    /// change goes through the deployment channel.
    pub acknowledgeable_online: bool,
    pub changed_sections: Vec<String>,
    pub required_permissions: Vec<String>,
    /// `live` or `restart`; `null` when the plan changes nothing.
    pub activation: Option<String>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub acknowledgement: Option<AcknowledgementRecord>,
}

/// An acknowledgement of a plan's risk codes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcknowledgementRecord {
    pub risk_codes: Vec<String>,
    pub expires_at_ms: u64,
}

impl PlanRecord {
    /// Fails only if the diff had no JSON form.
    pub fn of(plan: &Plan) -> serde_json::Result<Self> {
        let owned = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        Ok(Self {
            id: plan.id.as_str().to_owned(),
            operation: plan.operation.as_str().to_owned(),
            rollback_of: match &plan.operation {
                Operation::Rollback { target } => Some(target.as_str().to_owned()),
                Operation::Seed | Operation::Apply => None,
            },
            base: plan.base.as_str().to_owned(),
            base_etag: plan.base_etag.clone(),
            source_digest: plan.source_digest.clone(),
            semantic_digest: plan.semantic_digest.clone(),
            diff: serde_json::to_value(&plan.diff)?,
            risk_codes: plan.risk_codes.clone(),
            acknowledgeable_online: plan.acknowledgeable_online(),
            changed_sections: owned(&plan.changed_sections),
            required_permissions: owned(&plan.required_permissions),
            activation: plan.activation.map(|class| class.as_str().to_owned()),
            created_at_ms: epoch_ms(plan.created_at),
            expires_at_ms: epoch_ms(plan.expires_at),
            acknowledgement: plan.acknowledgement.as_ref().map(|acknowledgement| {
                AcknowledgementRecord {
                    risk_codes: acknowledgement.risk_codes.clone(),
                    expires_at_ms: epoch_ms(acknowledgement.expires_at),
                }
            }),
        })
    }
}

/// Milliseconds since the Unix epoch, 0 for a time before it.
fn epoch_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

/// What a change recorded, and where the ledger's pointer is now.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppliedRecord {
    pub revision: RevisionRecord,
    /// The answer repeats an earlier request's; nothing new was recorded.
    pub replayed: bool,
    pub desired: bool,
    pub active: bool,
    pub restart_pending: bool,
}

impl AppliedRecord {
    pub fn of(applied: &Applied) -> Self {
        Self {
            revision: RevisionRecord::of(&applied.revision),
            replayed: applied.replayed,
            desired: applied.desired,
            active: applied.active,
            restart_pending: applied.restart_pending,
        }
    }
}
