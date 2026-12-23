//! What a mounted configuration bundle supplies to the gateway it starts
//! (issue #242; ADR-0008, "Source modes" and "Resource ownership").
//!
//! A gateway in bundle mode reads one pinned generation of its bundle, at
//! process start. The deployment document becomes the [`Config`] every other
//! module already reads. The policy and tools documents have no file and no
//! store the gateway could write, so they travel here, beside it, and the
//! admin API refuses every change to them
//! (`admin_responses::resource_managed_by`): the bundle is their only
//! writer, and a change written anywhere else would be discarded by the next
//! rollout.
//!
//! In ledger mode the same bundle is the desired revision of the state
//! directory's revision ledger, and the ledger is the only writer.
//!
//! [`BundleAuthority`] also owns the locked state directory the deployment's
//! standalone stores live in, so the lock is held for as long as anything
//! that serves the bundle is.
//!
//! [`Config`]: super::Config

use std::{
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use gateway_config::{
    bundle::{BundledResource, FileRole, ProductionBundle},
    capabilities::SourceMode,
    ledger::{RevisionId, RevisionLedger},
    revisions::{bundle_semantic_digest, ProductionCompiler, RevisionError, RevisionService},
    state_dir::StateDirectory,
};
use serde_json::{json, Value};

use crate::{audit, rbac::Policy, tools::definitions::ToolDefinition};

/// The bundle a gateway serves, and the resources it owns.
pub struct BundleAuthority {
    api_version: &'static str,
    source_digest: String,
    semantic_digest: String,
    policy: Option<Policy>,
    tools: Option<BundledTools>,
    state_directory: Option<StateDirectory>,
    owns_resources: bool,
    ledger: Option<ServedRevision>,
}

/// The plans and revisions of the ledger a gateway serves from.
pub(crate) type ConfigRevisions = RevisionService<ProductionCompiler>;

/// The ledger revision a gateway serves, with the ledger it came from.
struct ServedRevision {
    revision: RevisionId,
    ledger: Mutex<ConfigRevisions>,
}

impl ServedRevision {
    fn lock(&self) -> MutexGuard<'_, ConfigRevisions> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The bundle's tools document as written, and as its validator built it.
pub struct BundledTools {
    pub document: Value,
    pub definitions: Vec<ToolDefinition>,
}

impl BundleAuthority {
    /// Takes over the resources of a bundle the reader accepted. `None` when
    /// a document it validated has no normal form, which no accepted
    /// document should lack; the gateway does not start then.
    pub(crate) fn new(
        bundle: ProductionBundle,
        state_directory: Option<StateDirectory>,
    ) -> Option<Arc<Self>> {
        Self::build(bundle, state_directory, None)
    }

    /// The authority of a gateway serving `revision`, whose stored content
    /// `bundle` is, from `ledger` in the held `state_directory`.
    pub(crate) fn from_ledger(
        bundle: ProductionBundle,
        state_directory: StateDirectory,
        ledger: RevisionLedger,
        revision: RevisionId,
    ) -> Option<Arc<Self>> {
        let served = ServedRevision {
            revision,
            ledger: Mutex::new(RevisionService::new(ledger, ProductionCompiler)),
        };
        Self::build(bundle, Some(state_directory), Some(served))
    }

    fn build(
        bundle: ProductionBundle,
        state_directory: Option<StateDirectory>,
        ledger: Option<ServedRevision>,
    ) -> Option<Arc<Self>> {
        let semantic_digest = bundle_semantic_digest(&bundle)?;
        let tools_document = bundle
            .source_files()
            .iter()
            .find(|file| file.role == FileRole::Tools)
            .map(|file| serde_json::from_slice(&file.bytes))
            .transpose()
            .ok()?;
        let policy = match bundle.policy {
            Some(BundledResource::Bundle { document, .. }) => Some(document),
            Some(BundledResource::Server) | None => None,
        };
        let tools = match (bundle.tools, tools_document) {
            (
                Some(BundledResource::Bundle {
                    document: definitions,
                    ..
                }),
                Some(document),
            ) => Some(BundledTools {
                document,
                definitions,
            }),
            _ => None,
        };
        Some(Arc::new(Self {
            api_version: bundle.api_version.as_str(),
            source_digest: bundle.source_digest,
            semantic_digest,
            policy,
            tools,
            state_directory,
            owns_resources: !bundle.deployment.cluster,
            ledger,
        }))
    }

    pub(crate) fn policy(&self) -> Option<&Policy> {
        self.policy.as_ref()
    }

    pub(crate) fn tools(&self) -> Option<&BundledTools> {
        self.tools.as_ref()
    }

    /// Whether the bundle is the only writer of the policy and tools. A
    /// cluster's PostgreSQL control planes are theirs, and stay writable.
    pub(crate) fn owns_resources(&self) -> bool {
        self.owns_resources
    }

    pub(crate) fn state_directory(&self) -> Option<&StateDirectory> {
        self.state_directory.as_ref()
    }

    pub(crate) fn source_mode(&self) -> SourceMode {
        match self.ledger {
            Some(_) => SourceMode::Ledger,
            None => SourceMode::Bundle,
        }
    }

    /// Records in the ledger that this process compiled the revision and is
    /// about to serve it. Nothing to do for a mounted bundle.
    pub(crate) fn record_activation(&self) -> Result<(), RevisionError> {
        let Some(served) = &self.ledger else {
            return Ok(());
        };
        served.lock().activate(&served.revision).map(drop)
    }

    /// The ledger, held for as long as the guard lives; `None` for a mounted
    /// bundle. It reads SQLite and compiles bundles: take it off the async
    /// workers.
    pub(crate) fn revisions(&self) -> Option<MutexGuard<'_, ConfigRevisions>> {
        self.ledger.as_ref().map(ServedRevision::lock)
    }

    pub(crate) fn api_version(&self) -> &'static str {
        self.api_version
    }

    pub(crate) fn source_digest(&self) -> &str {
        &self.source_digest
    }

    pub(crate) fn semantic_digest(&self) -> &str {
        &self.semantic_digest
    }

    /// `config.activated`: this process compiled the bundle and is about to
    /// serve it. Digests and versions only, never a value or a path.
    pub(crate) fn activated_event(&self) -> audit::AuditEvent {
        let mut payload = json!({
            "source_mode": self.source_mode().as_str(),
            "api_version": self.api_version,
            "source_digest": self.source_digest,
            "semantic_digest": self.semantic_digest,
        });
        if let Some(served) = &self.ledger {
            payload["revision"] = served.revision.as_str().into();
        }
        audit::AuditEvent::new(
            audit::event::CONFIG_ACTIVATED,
            "startup",
            "internal",
            None::<audit::Actor>,
            payload,
        )
    }
}

/// The digests only: a policy or tools document holds the deployment's
/// values, and a state directory is a host path.
impl fmt::Debug for BundleAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BundleAuthority")
            .field("source_digest", &self.source_digest)
            .field("semantic_digest", &self.semantic_digest)
            .finish_non_exhaustive()
    }
}

/// Two authorities are the same when they came from the same bundle bytes.
impl PartialEq for BundleAuthority {
    fn eq(&self, other: &Self) -> bool {
        self.source_digest == other.source_digest
    }
}
