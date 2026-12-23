//! Policy and tools edits made through their own admin APIs, recorded as
//! ledger revisions (ADR-0008, "Ledger mode").
//!
//! An edit replaces one document of the revision the gateway serves. It needs
//! no plan: the route has already held it to the resource's own `ETag`,
//! permission and checks. What this adds is that the whole bundle, with the
//! edit in it, still compiles, that the change takes effect without a restart,
//! and that the revision is durable before the gateway serves the document.
//!
//! The two steps are separate so that everything that can fail comes before
//! the commit: [`RevisionService::prepare_edit`] compiles the edited bundle and
//! writes nothing, the gateway builds what it is going to serve from it, and
//! [`RevisionService::commit_edit`] appends it, conditionally on the revision
//! it was prepared from.

use std::time::SystemTime;

use super::{
    compile, stored_files, Assessment, PlanCompiler, PolicyOf, RevisionError, RevisionService,
    ToolsOf, ADMIN_POLICY_WRITE, ADMIN_TOOLS_WRITE,
};
use crate::{
    bundle::{Bundle, BundleDiagnostic, Code, FileName, FileRole},
    ledger::{
        ActivationClass, LedgerActor, LedgerError, Operation, Proposal, RevisionCodes, RevisionId,
        RevisionSummary,
    },
};

/// The resource an edit replaces.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EditedResource {
    Policy,
    Tools,
}

impl EditedResource {
    fn role(self) -> FileRole {
        match self {
            Self::Policy => FileRole::Policy,
            Self::Tools => FileRole::Tools,
        }
    }

    /// The permission the resource's own admin API asks for.
    fn permission(self) -> &'static str {
        match self {
            Self::Policy => ADMIN_POLICY_WRITE,
            Self::Tools => ADMIN_TOOLS_WRITE,
        }
    }
}

/// An edit that compiled, not yet recorded.
pub struct PreparedEdit<P, T> {
    resource: EditedResource,
    base: RevisionId,
    assessment: Assessment<P, T>,
}

impl<P, T> PreparedEdit<P, T> {
    /// The whole bundle with the edit in it.
    pub fn bundle(&self) -> &Bundle<P, T> {
        &self.assessment.candidate.bundle
    }

    pub fn semantic_digest(&self) -> &str {
        &self.assessment.candidate.semantic_digest
    }
}

impl<C: PlanCompiler> RevisionService<C> {
    /// Compiles the revision `served` with `document` in place of its
    /// `resource`.
    ///
    /// `served` is the revision the gateway serves. When the ledger desires
    /// another, a restart is pending, and an edit of what is served now would
    /// be made on content the next start discards, so it is refused
    /// ([`RevisionError::RestartPending`]). So is a change only a restart can
    /// make ([`RevisionError::RestartRequired`]), and an edit of a resource
    /// this bundle does not bring ([`RevisionError::Invalid`]). `None` when the document
    /// means what the served one does: there is nothing to record.
    #[allow(clippy::type_complexity)]
    pub fn prepare_edit(
        &mut self,
        served: &RevisionId,
        resource: EditedResource,
        document: Vec<u8>,
    ) -> Result<Option<PreparedEdit<PolicyOf<C>, ToolsOf<C>>>, RevisionError> {
        let state = self.ledger.state()?;
        if state.restart_pending() || state.desired.revision != *served {
            return Err(RevisionError::RestartPending);
        }
        let stored = self
            .ledger
            .revision(served)?
            .ok_or(RevisionError::BaseInvalid)?;
        let base = compile(&self.compiler, stored_files(stored.files))
            .map_err(|_| RevisionError::BaseInvalid)?;
        let files = base
            .bundle
            .files_with_document(resource.role(), document)
            .ok_or_else(|| {
                RevisionError::Invalid(vec![BundleDiagnostic::file(
                    Code::PinNotRewritable,
                    &FileName::manifest(),
                )])
            })?;
        let candidate = compile(&self.compiler, files)?;
        // Formatting and member order alone are nothing to record.
        if candidate.semantic_digest == base.semantic_digest {
            return Ok(None);
        }
        let assessment = Self::compare(Operation::Apply, &base, candidate)?;
        match assessment.activation {
            None => Ok(None),
            Some(ActivationClass::Restart) => Err(RevisionError::RestartRequired),
            Some(ActivationClass::Live) => Ok(Some(PreparedEdit {
                resource,
                base: served.clone(),
                assessment,
            })),
        }
    }

    /// Records a prepared edit as the desired and active revision, in one
    /// transaction. The caller must then serve it, or stop serving.
    ///
    /// The revision records the permission the resource's own route asked for,
    /// and its risk codes. It records no online request: an edit has no plan,
    /// and the risk codes are not acknowledged one by one.
    pub fn commit_edit(
        &mut self,
        edit: &PreparedEdit<PolicyOf<C>, ToolsOf<C>>,
        actor: LedgerActor,
        now: SystemTime,
    ) -> Result<RevisionSummary, RevisionError> {
        let assessment = &edit.assessment;
        let codes = RevisionCodes::new(
            &assessment.changed_sections,
            &assessment
                .risk_codes
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            &[edit.resource.permission()],
        )?;
        let proposal = Proposal {
            bundle: &assessment.candidate.bundle,
            actor,
            operation: Operation::Apply,
            activation: ActivationClass::Live,
            codes,
            request: None,
            recorded_at: now,
        };
        match self.ledger.append(&edit.base, proposal) {
            Ok(revision) => Ok(revision),
            // Another writer staged a revision in between: nothing was
            // written, and a restart is now pending.
            Err(LedgerError::Stale { .. }) => Err(RevisionError::RestartPending),
            Err(error) => Err(error.into()),
        }
    }
}
