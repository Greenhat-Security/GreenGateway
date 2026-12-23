//! A ledger's revisions as every report shows them (issue #242): the
//! gateway's configuration admin API and `ggctl` write and read these
//! records, so neither can approximate the other's.
//!
//! A record holds a revision's opaque ID, its place in the chain, its
//! operation, actor kind and codes, and its bundle's identity. It never
//! holds the actor's subject or issuer, and never document content.

use serde::{Deserialize, Serialize};

use crate::ledger::{LedgerState, Operation, RevisionSummary};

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
    /// The revision was applied online, under a request it records.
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
            applied_online: summary.request.is_some(),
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
