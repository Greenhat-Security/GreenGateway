//! What a mounted configuration bundle supplies to the gateway it starts
//! (issue #242; ADR-0008, "Source modes" and "Resource ownership").
//!
//! A gateway in bundle mode reads one pinned generation of its bundle, at
//! process start. The deployment document becomes the [`Config`] every other
//! module already reads. The policy and tools documents have no file and no
//! store the gateway could write, so they travel here, beside it, and the
//! admin API refuses every change to them
//! (`admin_responses::resource_managed_by_bundle`): the bundle is their only
//! writer, and a change written anywhere else would be discarded by the next
//! rollout.
//!
//! In ledger mode the same bundle is the desired revision of the state
//! directory's revision ledger, and the ledger is the only writer. A policy or
//! tools change made through its own admin API is recorded there as a new
//! revision and served from then on ([`BundleAuthority::edit`]).
//!
//! [`BundleAuthority`] also owns the locked state directory the deployment's
//! standalone stores live in, so the lock is held for as long as anything
//! that serves the bundle is.
//!
//! [`Config`]: super::Config

use std::{
    fmt,
    path::PathBuf,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    time::SystemTime,
};

use arc_swap::ArcSwap;
use gateway_config::{
    bundle::{
        compare_mounted, read_bundle_files, BundledResource, FileRole, MountState,
        ProductionBundle, ProductionValidators, ReadOptions, SourceFile,
    },
    capabilities::SourceMode,
    ledger::{LedgerActor, RevisionId, RevisionLedger, RevisionSummary},
    revisions::{
        bundle_semantic_digest, edits::EditedResource, Applied, ApplyRequest, ApplyStep,
        PreparedApply, ProductionCompiler, RevisionError, RevisionService,
    },
    state_dir::StateDirectory,
};
use serde_json::{json, Value};

use crate::{audit, rbac::Policy, tools::definitions::ToolDefinition};

/// The bundle a gateway serves, and the resources it owns.
pub struct BundleAuthority {
    /// Replaced only by [`Self::edit`] and [`Self::activate_apply`], under
    /// the ledger's lock.
    served: ArcSwap<ServedBundle>,
    state_directory: Option<StateDirectory>,
    owns_resources: bool,
    ledger: Option<Mutex<ConfigRevisions>>,
    mount: Option<Mount>,
}

/// The directory a bundle was read from, and how it compared with the served
/// bundle when it was last read.
struct Mount {
    directory: PathBuf,
    drift: AtomicU8,
}

/// Whether the mounted bundle still is the one this process serves. A
/// difference is reported and changes nothing: the next start serves, or
/// refuses, what is mounted then.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum MountDrift {
    None = 0,
    Changed = 1,
    Unreadable = 2,
}

impl MountDrift {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Changed => "changed",
            Self::Unreadable => "unreadable",
        }
    }
}

impl Mount {
    fn drift(&self) -> MountDrift {
        match self.drift.load(Ordering::Relaxed) {
            0 => MountDrift::None,
            1 => MountDrift::Changed,
            _ => MountDrift::Unreadable,
        }
    }
}

/// One generation of the bundle, as this process serves it.
pub(crate) struct ServedBundle {
    pub(crate) api_version: &'static str,
    pub(crate) source_digest: String,
    pub(crate) semantic_digest: String,
    pub(crate) policy: Option<Policy>,
    pub(crate) tools: Option<BundledTools>,
    /// The ledger revision it is; `None` for a mounted bundle.
    pub(crate) revision: Option<RevisionId>,
    /// Its files, exactly as read.
    files: Vec<SourceFile>,
}

/// A planned change every check of the ledger passed, not yet recorded.
pub(crate) type ProductionApply = PreparedApply<Policy, Vec<ToolDefinition>>;
pub(crate) type ProductionApplyStep = ApplyStep<Policy, Vec<ToolDefinition>>;

/// The plans and revisions of the ledger a gateway serves from.
pub(crate) type ConfigRevisions = RevisionService<ProductionCompiler>;

/// The bundle's tools document as written, and as its validator built it.
pub struct BundledTools {
    pub document: Value,
    pub definitions: Vec<ToolDefinition>,
}

impl BundleAuthority {
    /// Takes over the resources of a bundle the reader accepted. `None` when
    /// a document it validated has no normal form, which no accepted
    /// document should lack; the gateway does not start then. `mount` is the
    /// directory the bundle was read from.
    pub(crate) fn new(
        bundle: ProductionBundle,
        state_directory: Option<StateDirectory>,
        mount: Option<PathBuf>,
    ) -> Option<Arc<Self>> {
        Self::build(bundle, state_directory, None, mount)
    }

    /// The authority of a gateway serving `revision`, whose stored content
    /// `bundle` is, from `ledger` in the held `state_directory`.
    pub(crate) fn from_ledger(
        bundle: ProductionBundle,
        state_directory: StateDirectory,
        ledger: RevisionLedger,
        revision: RevisionId,
    ) -> Option<Arc<Self>> {
        let ledger = RevisionService::new(ledger, ProductionCompiler);
        Self::build(
            bundle,
            Some(state_directory),
            Some((ledger, revision)),
            None,
        )
    }

    fn build(
        bundle: ProductionBundle,
        state_directory: Option<StateDirectory>,
        ledger: Option<(ConfigRevisions, RevisionId)>,
        mount: Option<PathBuf>,
    ) -> Option<Arc<Self>> {
        let semantic_digest = bundle_semantic_digest(&bundle)?;
        let (ledger, revision) = ledger.unzip();
        Some(Arc::new(Self {
            served: ArcSwap::from_pointee(ServedBundle::of(&bundle, semantic_digest, revision)?),
            state_directory,
            owns_resources: !bundle.deployment.cluster,
            ledger: ledger.map(Mutex::new),
            mount: mount.map(|directory| Mount {
                directory,
                drift: AtomicU8::new(MountDrift::None as u8),
            }),
        }))
    }

    /// How the mounted bundle compared with the served one when it was last
    /// read; `None` in ledger mode, which mounts none.
    pub(crate) fn drift(&self) -> Option<MountDrift> {
        self.mount.as_ref().map(Mount::drift)
    }

    /// Reads the mounted bundle again, and answers with what
    /// [`Self::drift`] reports from now on and whether that is news. It
    /// changes nothing this process serves.
    ///
    /// Blocking: it reads the bundle's files.
    pub(crate) fn check_mount(&self) -> Option<(MountDrift, bool)> {
        let mount = self.mount.as_ref()?;
        let drift = match compare_mounted(&mount.directory, &self.served().files) {
            MountState::Unchanged => MountDrift::None,
            MountState::Changed => MountDrift::Changed,
            MountState::Unreadable => MountDrift::Unreadable,
        };
        let before = mount.drift.swap(drift as u8, Ordering::Relaxed);
        Some((drift, before != drift as u8))
    }

    /// What this process serves now. Read once for one answer: an edit may
    /// replace it between two calls.
    pub(crate) fn served(&self) -> Arc<ServedBundle> {
        self.served.load_full()
    }

    /// Whether the bundle is the only writer of the policy and tools. A
    /// cluster's PostgreSQL control planes are theirs, and stay writable.
    pub(crate) fn owns_resources(&self) -> bool {
        self.owns_resources
    }

    /// Whether an edit made through the policy or tools admin API has a place
    /// to be recorded: a ledger. A mounted bundle takes none.
    pub(crate) fn records_edits(&self) -> bool {
        self.ledger.is_some()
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
        let served = self.served();
        match (self.revisions(), &served.revision) {
            (Some(mut ledger), Some(revision)) => ledger.activate(revision).map(drop),
            _ => Ok(()),
        }
    }

    /// Records `document`, the policy or tools document this gateway is
    /// about to serve, as the active revision of its ledger, and answers with
    /// what is served from now on. `Ok(None)` when the document means what the
    /// served one does: nothing was written.
    ///
    /// The caller holds the resource's own write lock, has checked the change
    /// as its admin API does, and installs the returned document next, which
    /// cannot fail. Everything that can be refused is refused before the
    /// commit.
    ///
    /// Blocking: it compiles bundles and writes SQLite.
    pub(crate) fn edit(
        &self,
        resource: EditedResource,
        document: Vec<u8>,
        actor: LedgerActor,
        now: SystemTime,
    ) -> Result<Option<RecordedEdit>, RevisionError> {
        // The routes refuse an edit outside ledger mode before they get here.
        let mut ledger = self.revisions().ok_or(RevisionError::BaseInvalid)?;
        let current = self.served();
        let base = current
            .revision
            .as_ref()
            .ok_or(RevisionError::BaseInvalid)?;
        let Some(edit) = ledger.prepare_edit(base, resource, document)? else {
            return Ok(None);
        };
        let digest = edit.semantic_digest().to_owned();
        let mut served =
            ServedBundle::of(edit.bundle(), digest, None).ok_or(RevisionError::NotNormalizable)?;
        let revision = ledger.commit_edit(&edit, actor, now)?;
        served.revision = Some(revision.revision.clone());
        let served = Arc::new(served);
        self.served.store(Arc::clone(&served));
        Ok(Some(RecordedEdit { served, revision }))
    }

    /// Everything a planned change is checked for before it is recorded.
    /// Blocking, as [`Self::edit`] is.
    pub(crate) fn prepare_apply(
        &self,
        request: ApplyRequest,
        permitted: impl Fn(&str) -> bool,
        now: SystemTime,
    ) -> Result<ProductionApplyStep, RevisionError> {
        self.revisions()
            .ok_or(RevisionError::BaseInvalid)?
            .prepare_apply(request, permitted, now)
    }

    /// Records a prepared change as the active revision, and answers with
    /// what is served from now on; without it when another request recorded
    /// the same change in between. The caller holds what [`Self::edit`]'s
    /// caller holds, and installs the returned document next.
    ///
    /// Blocking, as [`Self::edit`] is.
    pub(crate) fn activate_apply(
        &self,
        prepared: ProductionApply,
        now: SystemTime,
    ) -> Result<(Applied, Option<Arc<ServedBundle>>), RevisionError> {
        let mut ledger = self.revisions().ok_or(RevisionError::BaseInvalid)?;
        let digest = prepared.semantic_digest().to_owned();
        let mut served = ServedBundle::of(prepared.bundle(), digest, None)
            .ok_or(RevisionError::NotNormalizable)?;
        let applied = ledger.commit_apply(prepared, now)?;
        if applied.replayed {
            return Ok((applied, None));
        }
        served.revision = Some(applied.revision.revision.clone());
        let served = Arc::new(served);
        self.served.store(Arc::clone(&served));
        Ok((applied, Some(served)))
    }

    /// The configured bundle: the desired revision of a ledger, with its ID,
    /// or the mounted bundle as it was read at the start. `Ok(None)` when its content no longer passes
    /// this build's validators.
    ///
    /// Blocking: it reads SQLite and compiles a bundle.
    pub(crate) fn configured(
        &self,
    ) -> Result<Option<(ProductionBundle, Option<RevisionId>)>, RevisionError> {
        let (files, revision) = match self.revisions() {
            Some(mut ledger) => {
                let desired = ledger.state()?.desired.revision;
                match ledger.content(&desired)? {
                    Some(files) => (files, Some(desired)),
                    None => return Ok(None),
                }
            }
            None => (self.served().files.clone(), None),
        };
        let files = files
            .into_iter()
            .map(|file| (file.name, file.bytes))
            .collect();
        let read = read_bundle_files(files, ReadOptions::default(), &ProductionValidators);
        Ok(read.bundle.map(|bundle| (bundle, revision)))
    }

    /// The ledger, held for as long as the guard lives; `None` for a mounted
    /// bundle. It reads SQLite and compiles bundles: take it off the async
    /// workers.
    pub(crate) fn revisions(&self) -> Option<MutexGuard<'_, ConfigRevisions>> {
        self.ledger
            .as_ref()
            .map(|ledger| ledger.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// `config.activated`: this process compiled the bundle and is about to
    /// serve it. Digests and versions only, never a value or a path.
    pub(crate) fn activated_event(&self) -> audit::AuditEvent {
        audit::AuditEvent::new(
            audit::event::CONFIG_ACTIVATED,
            "startup",
            "internal",
            None::<audit::Actor>,
            self.served().activated_payload(self.source_mode()),
        )
    }
}

impl ServedBundle {
    fn of(
        bundle: &ProductionBundle,
        semantic_digest: String,
        revision: Option<RevisionId>,
    ) -> Option<Self> {
        let policy = match &bundle.policy {
            Some(BundledResource::Bundle { document, .. }) => Some(document.clone()),
            Some(BundledResource::Server) | None => None,
        };
        let tools = match &bundle.tools {
            Some(BundledResource::Bundle { document, .. }) => {
                let source = bundle
                    .source_files()
                    .iter()
                    .find(|file| file.role == FileRole::Tools)?;
                Some(BundledTools {
                    document: serde_json::from_slice(&source.bytes).ok()?,
                    definitions: document.clone(),
                })
            }
            Some(BundledResource::Server) | None => None,
        };
        Some(Self {
            api_version: bundle.api_version.as_str(),
            source_digest: bundle.source_digest.clone(),
            semantic_digest,
            policy,
            tools,
            revision,
            files: bundle.source_files().to_vec(),
        })
    }

    /// The payload of `config.activated`: digests, versions and an opaque
    /// ID, never a value or a path.
    fn activated_payload(&self, mode: SourceMode) -> Value {
        let mut payload = json!({
            "source_mode": mode.as_str(),
            "api_version": self.api_version,
            "source_digest": self.source_digest,
            "semantic_digest": self.semantic_digest,
        });
        if let Some(revision) = &self.revision {
            payload["revision"] = revision.as_str().into();
        }
        payload
    }
}

/// An edit the ledger recorded, and what this process serves from now on.
pub(crate) struct RecordedEdit {
    pub(crate) served: Arc<ServedBundle>,
    pub(crate) revision: RevisionSummary,
}

impl RecordedEdit {
    /// The payload of `config.activated` for this edit: what
    /// [`BundleAuthority::activated_event`] says, and what changed, by codes.
    pub(crate) fn activated_payload(&self) -> Value {
        let mut payload = self.served.activated_payload(SourceMode::Ledger);
        payload["parent"] = json!(self
            .revision
            .parent
            .as_ref()
            .map(|parent| parent.revision.as_str()));
        payload["changed_sections"] = json!(self.revision.codes.changed_sections());
        payload["risk_codes"] = json!(self.revision.codes.risk_codes());
        payload
    }
}

/// The digests only: a policy or tools document holds the deployment's
/// values, and a state directory is a host path.
impl fmt::Debug for BundleAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let served = self.served();
        formatter
            .debug_struct("BundleAuthority")
            .field("source_digest", &served.source_digest)
            .field("semantic_digest", &served.semantic_digest)
            .finish_non_exhaustive()
    }
}

/// Two authorities are the same when they serve the same bundle bytes.
impl PartialEq for BundleAuthority {
    fn eq(&self, other: &Self) -> bool {
        self.served().source_digest == other.served().source_digest
    }
}
