//! `ggctl doctor (BUNDLE | --env FILE | [BUNDLE] --state-dir DIR) [--format
//! human|json]`: the offline doctor (ADR-0008, "Doctor").
//!
//! An environment file and a standalone state directory have checks of their
//! own (`environment`, `state`); what follows describes a bundle's. A
//! bundle given beside `--state-dir` is read first, before the directory's
//! lock is taken, and the report lists its checks and then the directory's,
//! whose ledger it is compared with.
//!
//! The doctor runs the same shared bundle reader as `validate`, once, with
//! the production validators, and reports each of its stages as a check of
//! its own, then the checks that need more than the reader: whether the
//! bundled policy and tools documents passed the production validators, and
//! whether the deployment profile is one for production, and whether the
//! deployment holds secret references. Offline those are never shown
//! present: an alias is declared only by the secret providers in the
//! bootstrap environment, which the doctor does not read, so the check is
//! `skipped`, and only the number of references leaves the reader.
//! It makes no network request, reads no environment variable and writes
//! nothing; the network checks ADR-0008 describes run only inside a gateway.
//!
//! Every check has a stable ID, a severity (`error` for a required check,
//! whose failure fails the doctor, `warning` for advice), a status of `pass`,
//! `warning`, `fail` or `skipped`, a reason code and a duration. `skipped`
//! never counts as `pass`: when the reader stopped before it could show a
//! stage clean on every file, that stage is `skipped` with
//! `doctor.incomplete` rather than `pass`. A reason is either a bundle
//! reader code or one of [`Reason`]; neither carries a value.

use std::{
    io::{self, Write},
    path::Path,
    time::{Duration, Instant},
};

use gateway_config::bundle::{BundleDiagnostic, Code, Profile, ResourceDeclaration};
use serde::Serialize;

use crate::{
    cli::Invocation,
    diagnostic::{self, Diagnostic, Exit},
    env::{self, EnvRecord, Source},
    report::{self, Format, Io, ReportDiagnostic, BUNDLE_REMEDIATION},
    validate::{self, BundleRead, BundleRecord},
};

mod environment;
mod state;

#[cfg(test)]
pub(crate) use environment::CHECKS as ENVIRONMENT_CHECKS;
#[cfg(test)]
pub(crate) use state::CHECKS as STATE_DIR_CHECKS;

const HINT_ONE_SOURCE: &str =
    "give a bundle directory, an environment file with --env or a state directory with --state-dir; a bundle directory may accompany --state-dir";

/// Where `docs/ggctl.md` explains every check and reason.
const DOCTOR_REMEDIATION: &str = "docs/ggctl.md#doctor-checks";

/// A stage of the bundle reader, reported as one check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stage {
    Files,
    Syntax,
    Compatibility,
    Structure,
    References,
    Resources,
    Profile,
    UnreferencedEntries,
}

impl Stage {
    pub(crate) const ALL: [Self; 8] = [
        Self::Files,
        Self::Syntax,
        Self::Compatibility,
        Self::Structure,
        Self::References,
        Self::Resources,
        Self::Profile,
        Self::UnreferencedEntries,
    ];

    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Files => "bundle.files",
            Self::Syntax => "bundle.syntax",
            Self::Compatibility => "bundle.compatibility",
            Self::Structure => "bundle.structure",
            Self::References => "bundle.references",
            Self::Resources => "bundle.resources",
            Self::Profile => "bundle.profile",
            Self::UnreferencedEntries => "bundle.unreferenced_entries",
        }
    }

    fn required(self) -> bool {
        self != Self::UnreferencedEntries
    }

    /// The stage a reader code belongs to. Exhaustive on purpose: a new
    /// reader code cannot reach a report without being given a stage.
    pub(crate) fn of(code: Code) -> Self {
        match code {
            Code::RootUnavailable
            | Code::RootNotDirectory
            | Code::UnsafePermissions
            | Code::UntrustedOwner
            | Code::TooManyEntries
            | Code::ManifestMissing
            | Code::SymlinkForbidden
            | Code::NotRegularFile
            | Code::HardLinkForbidden
            | Code::FileTooLarge
            | Code::BundleTooLarge
            | Code::ReadFailed
            | Code::ChangedDuringRead
            | Code::AtomicWriterInvalid
            | Code::ByteOrderMark
            | Code::CarriageReturn
            | Code::NotUtf8 => Self::Files,
            Code::EmptyDocument
            | Code::TooDeep
            | Code::TooManyMembers
            | Code::TooManyElements
            | Code::TooManyNodes
            | Code::StringTooLong
            | Code::KeyTooLong
            | Code::NumberNotInteger
            | Code::IntegerOutOfRange
            | Code::ForbiddenCharacter
            | Code::JsonSyntax
            | Code::JsonDuplicateKey
            | Code::YamlSyntax
            | Code::YamlDuplicateKey
            | Code::AliasForbidden
            | Code::AnchorForbidden
            | Code::TagForbidden
            | Code::MergeKeyForbidden
            | Code::DirectiveForbidden
            | Code::MultipleDocuments
            | Code::ComplexKeyForbidden
            | Code::NonStringKey
            | Code::KeyMustBeQuoted
            | Code::AmbiguousScalar
            | Code::BlockScalarForbidden
            | Code::MultilineValueForbidden
            | Code::UnsupportedEscape
            | Code::TabForbidden
            | Code::BadIndentation
            | Code::EmptyValue => Self::Syntax,
            Code::UnsupportedApiVersion
            | Code::UnsupportedKind
            | Code::UnsupportedSchemaVersion
            | Code::SchemaVersionMismatch => Self::Compatibility,
            Code::UnknownMember
            | Code::MissingMember
            | Code::WrongType
            | Code::InvalidValue
            | Code::InvalidName
            | Code::InvalidDecimal
            | Code::NotApplicable
            | Code::NotRepresentable
            | Code::InvalidEgressSetting
            | Code::InvalidListenerSetting
            | Code::InvalidRuntimeSetting
            | Code::InvalidDeploymentSetting
            | Code::InvalidAuthProvider
            | Code::InvalidAdminLogin
            | Code::InlineSecretValue
            | Code::InvalidSecretReference
            | Code::TooManySecretReferences => Self::Structure,
            Code::FileMissing
            | Code::DigestMismatch
            | Code::InvalidPath
            | Code::ReservedPath
            | Code::DuplicatePath
            | Code::InvalidDigest
            | Code::PinNotRewritable
            | Code::SourceUnsupported
            | Code::Unresolved
            // Only a gateway start resolves references, so no offline report
            // holds these.
            | Code::SecretAliasUnknown
            | Code::SecretAliasReserved
            | Code::SecretUnavailable
            | Code::SecretInvalidMaterial => Self::References,
            Code::ResourceUnknownMember | Code::ResourceInvalid => Self::Resources,
            Code::AuthDisabled
            | Code::AuthObserveOnly
            | Code::PrivateEgressAllowed
            | Code::CsrfDisabled
            | Code::AuditBestEffort
            | Code::ProviderTransport
            | Code::AuthExemptionsBroadened
            | Code::RbacExemptionsBroadened
            | Code::CsrfExemptionsBroadened
            | Code::DevelopmentListenerNotLoopback
            | Code::PolicyDefaultAllow
            | Code::PolicyShadowMode
            | Code::PolicyWildcardRole => Self::Profile,
            Code::UnreferencedEntry => Self::UnreferencedEntries,
        }
    }
}

/// The checks that are not one stage of the reader.
pub(crate) const OTHER_CHECKS: &[&str] = &[
    "resources.production_validators",
    "deployment.profile",
    "bundle.secret_references",
];

/// A doctor reason that is not a bundle reader code. The string form is a
/// published contract, like a diagnostic code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reason {
    Passed,
    Incomplete,
    ServerManaged,
    NotDeclared,
    MigrationProfile,
    DevelopmentProfile,
    // An environment file against the production profile.
    AuthenticationNotRequired,
    PolicyNotConfigured,
    PolicyNotRead,
    CsrfDisabled,
    PrivateEgressAllowed,
    AuditBestEffort,
    InlineClientSecret,
    // A standalone state directory.
    FilesystemUnchecked,
    NoStore,
    NotPresent,
    JournalPending,
    WalPending,
    StoreIdentityMismatch,
    FreeSpaceLow,
    FreeSpaceUnchecked,
    LedgerDrift,
    BundleNotSupplied,
    // A bundle's secret references, offline.
    SecretPresenceUnchecked,
}

impl Reason {
    #[cfg(test)]
    pub(crate) const ALL: &'static [Self] = &[
        Self::Passed,
        Self::Incomplete,
        Self::ServerManaged,
        Self::NotDeclared,
        Self::MigrationProfile,
        Self::DevelopmentProfile,
        Self::AuthenticationNotRequired,
        Self::PolicyNotConfigured,
        Self::PolicyNotRead,
        Self::CsrfDisabled,
        Self::PrivateEgressAllowed,
        Self::AuditBestEffort,
        Self::InlineClientSecret,
        Self::FilesystemUnchecked,
        Self::NoStore,
        Self::NotPresent,
        Self::JournalPending,
        Self::WalPending,
        Self::StoreIdentityMismatch,
        Self::FreeSpaceLow,
        Self::FreeSpaceUnchecked,
        Self::LedgerDrift,
        Self::BundleNotSupplied,
        Self::SecretPresenceUnchecked,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "doctor.passed",
            Self::Incomplete => "doctor.incomplete",
            Self::ServerManaged => "doctor.server_managed",
            Self::NotDeclared => "doctor.not_declared",
            Self::MigrationProfile => "doctor.migration_profile",
            Self::DevelopmentProfile => "doctor.development_profile",
            Self::AuthenticationNotRequired => "doctor.authentication_not_required",
            Self::PolicyNotConfigured => "doctor.policy_not_configured",
            Self::PolicyNotRead => "doctor.policy_not_read",
            Self::CsrfDisabled => "doctor.csrf_disabled",
            Self::PrivateEgressAllowed => "doctor.private_egress_allowed",
            Self::AuditBestEffort => "doctor.audit_best_effort",
            Self::InlineClientSecret => "doctor.inline_client_secret",
            Self::FilesystemUnchecked => "doctor.filesystem_unchecked",
            Self::NoStore => "doctor.no_store",
            Self::NotPresent => "doctor.not_present",
            Self::JournalPending => "doctor.journal_pending",
            Self::WalPending => "doctor.wal_pending",
            Self::StoreIdentityMismatch => "doctor.store_identity_mismatch",
            Self::FreeSpaceLow => "doctor.free_space_low",
            Self::FreeSpaceUnchecked => "doctor.free_space_unchecked",
            Self::LedgerDrift => "doctor.ledger_drift",
            Self::BundleNotSupplied => "doctor.bundle_not_supplied",
            Self::SecretPresenceUnchecked => "doctor.secret_presence_unchecked",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Status {
    Pass,
    Warning,
    Fail,
    Skipped,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warning => "warning",
            Self::Fail => "fail",
            Self::Skipped => "skipped",
        }
    }
}

/// One check's result.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckRecord {
    pub(crate) id: &'static str,
    /// `error` for a required check, `warning` for advice.
    pub(crate) severity: &'static str,
    pub(crate) status: Status,
    /// A bundle reader code or a [`Reason`].
    pub(crate) reason: &'static str,
    pub(crate) remediation: &'static str,
    /// Checks drawn from the one reader run all report that run's duration.
    pub(crate) duration_ms: u64,
}

impl CheckRecord {
    fn new(
        id: &'static str,
        required: bool,
        status: Status,
        reason: Reason,
        took: Duration,
    ) -> Self {
        Self {
            id,
            severity: severity(required),
            status,
            reason: reason.as_str(),
            remediation: DOCTOR_REMEDIATION,
            duration_ms: milliseconds(took),
        }
    }

    /// A stage whose reason is the first reader diagnostic it found.
    fn found(stage: Stage, status: Status, diagnostic: &BundleDiagnostic, took: Duration) -> Self {
        Self {
            id: stage.id(),
            severity: severity(stage.required()),
            status,
            reason: diagnostic.code.as_str(),
            remediation: BUNDLE_REMEDIATION,
            duration_ms: milliseconds(took),
        }
    }

    /// A check whose reason is the first diagnostic it found, an
    /// environment file's or the compiler's.
    fn from_diagnostic(
        id: &'static str,
        required: bool,
        status: Status,
        diagnostic: &ReportDiagnostic,
        took: Duration,
    ) -> Self {
        Self {
            id,
            severity: severity(required),
            status,
            reason: diagnostic.code(),
            remediation: diagnostic.remediation(),
            duration_ms: milliseconds(took),
        }
    }

    fn failed_required(&self) -> bool {
        self.severity == "error" && self.status == Status::Fail
    }
}

fn severity(required: bool) -> &'static str {
    if required {
        "error"
    } else {
        "warning"
    }
}

fn milliseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Every check, in a fixed order: the reader's stages, then the others.
pub(crate) fn checks(read: &BundleRead, took: Duration) -> Vec<CheckRecord> {
    let mut checks: Vec<_> = Stage::ALL
        .iter()
        .map(|stage| stage_check(*stage, read, took))
        .collect();
    checks.push(production_validators_check(read, took));
    let started = Instant::now();
    let (status, reason) = match read.bundle.as_ref().map(|bundle| bundle.deployment.profile) {
        None => (Status::Skipped, Reason::Incomplete),
        Some(Profile::Production) => (Status::Pass, Reason::Passed),
        Some(Profile::Migration) => (Status::Warning, Reason::MigrationProfile),
        Some(Profile::Development) => (Status::Warning, Reason::DevelopmentProfile),
    };
    checks.push(CheckRecord::new(
        OTHER_CHECKS[1],
        false,
        status,
        reason,
        started.elapsed(),
    ));
    let started = Instant::now();
    let reason = secret_references(
        read.bundle
            .as_ref()
            .map(|bundle| bundle.deployment.secret_references),
    );
    checks.push(CheckRecord::new(
        OTHER_CHECKS[2],
        false,
        Status::Skipped,
        reason,
        started.elapsed(),
    ));
    checks
}

/// Offline, a secret reference is never shown present: aliases are declared
/// only by the secret providers in the bootstrap environment, which the
/// doctor does not read (ADR-0008 reports such references as not checked).
/// So the check is always `skipped`, and only its reason says whether the
/// deployment holds a reference. Each reference's form is
/// `bundle.structure`'s.
fn secret_references(count: Option<usize>) -> Reason {
    match count {
        None => Reason::Incomplete,
        Some(0) => Reason::NotDeclared,
        Some(_) => Reason::SecretPresenceUnchecked,
    }
}

/// Whether the bundled policy and tools documents passed the production
/// validators, which the reader ran on them: `pass` once the bundle was
/// read, `fail` with the first error of the resources stage (the reader
/// reports a published-schema and a production-validator refusal by one
/// code, `resource.invalid`), and otherwise `skipped` -- with nothing to
/// validate, or when the reader stopped before it could show them valid.
fn production_validators_check(read: &BundleRead, took: Duration) -> CheckRecord {
    let id = OTHER_CHECKS[0];
    let skipped = |reason| CheckRecord::new(id, true, Status::Skipped, reason, took);
    if read.manifest.is_none() {
        return skipped(Reason::Incomplete);
    }
    if !validate::supplies_a_resource(read) {
        return skipped(Reason::NotDeclared);
    }
    if read.bundle.is_some() {
        return CheckRecord::new(id, true, Status::Pass, Reason::Passed, took);
    }
    match read
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.is_error() && Stage::of(diagnostic.code) == Stage::Resources)
    {
        Some(diagnostic) => CheckRecord {
            id,
            severity: severity(true),
            status: Status::Fail,
            reason: diagnostic.code.as_str(),
            remediation: BUNDLE_REMEDIATION,
            duration_ms: milliseconds(took),
        },
        None => skipped(Reason::Incomplete),
    }
}

fn stage_check(stage: Stage, read: &BundleRead, took: Duration) -> CheckRecord {
    let found: Vec<_> = read
        .diagnostics
        .iter()
        .filter(|diagnostic| Stage::of(diagnostic.code) == stage)
        .collect();
    if let Some(diagnostic) = found.iter().find(|diagnostic| diagnostic.is_error()) {
        return CheckRecord::found(stage, Status::Fail, diagnostic, took);
    }
    if let Some(diagnostic) = found.first() {
        return CheckRecord::found(stage, Status::Warning, diagnostic, took);
    }
    let declared_policy = read.manifest.as_ref().map(|manifest| &manifest.policy);
    let (status, reason) = match (stage, declared_policy) {
        // The profile's invariants are checked on a policy the bundle
        // supplies; one in the server's store is checked where it is.
        (Stage::Profile, Some(Some(ResourceDeclaration::Server))) => {
            (Status::Skipped, Reason::ServerManaged)
        }
        (Stage::Profile, Some(None)) => (Status::Skipped, Reason::NotDeclared),
        _ if read.bundle.is_some() => (Status::Pass, Reason::Passed),
        _ => (Status::Skipped, Reason::Incomplete),
    };
    CheckRecord::new(stage.id(), stage.required(), status, reason, took)
}

/// The `doctor` result.
#[derive(Debug, Serialize)]
struct DoctorResult {
    /// Present once the manifest was read.
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle: Option<BundleRecord>,
    /// Present once an environment file was parsed.
    #[serde(skip_serializing_if = "Option::is_none")]
    environment: Option<EnvRecord>,
    checks: Vec<CheckRecord>,
}

pub(crate) fn run(invocation: &Invocation, io: &mut Io<'_>) -> Exit {
    if let Some((argument, path)) = invocation.value("--state-dir") {
        return run_state_dir(invocation, io, argument, Path::new(path));
    }
    let started = Instant::now();
    let (result, diagnostics, title) = match validate::source(invocation) {
        // The doctor's hint names all three sources, where `validate`'s
        // names two.
        Err(diagnostic) => return report::error(io, diagnostic.with_hint(HINT_ONE_SOURCE)),
        Ok(Source::Bundle(path)) => {
            let read = validate::read_path(path, false);
            let checks = checks(&read, started.elapsed());
            let result = DoctorResult {
                bundle: BundleRecord::of(&read),
                environment: None,
                checks,
            };
            let title = result
                .bundle
                .as_ref()
                .map_or_else(|| "bundle".to_owned(), BundleRecord::title);
            (result, validate::diagnostics(&read), title)
        }
        Ok(Source::Env { argument, path }) => {
            // The doctor has no --strict: a repeated key is advice.
            let read = env::read(argument, path, false);
            let checks = environment::checks(&read, started.elapsed());
            let result = DoctorResult {
                bundle: None,
                environment: read.record(),
                checks,
            };
            (result, read.diagnostics, "environment file".to_owned())
        }
    };
    finish(invocation, io, &result, diagnostics, &title)
}

/// `doctor [BUNDLE] --state-dir DIR`, whose `--state-dir` is at `argument`:
/// never beside `--env`. A `BUNDLE` beside it is read and checked as a
/// bundle run checks it, before the directory is locked, and the ledger is
/// compared with it; its checks come first.
fn run_state_dir(invocation: &Invocation, io: &mut Io<'_>, argument: usize, path: &Path) -> Exit {
    let conflict = |io: &mut Io<'_>| {
        report::error(
            io,
            Diagnostic::at(diagnostic::Code::ConflictingOptions, argument)
                .with_hint(HINT_ONE_SOURCE),
        )
    };
    if invocation.value("--env").is_some() {
        return conflict(io);
    }
    let started = Instant::now();
    let read = if invocation.has_positional(0) {
        match validate::source(invocation) {
            Ok(Source::Bundle(bundle)) => Some(validate::read_path(bundle, false)),
            // `--env` was refused above.
            Ok(Source::Env { .. }) => return conflict(io),
            Err(diagnostic) => return report::error(io, diagnostic.with_hint(HINT_ONE_SOURCE)),
        }
    } else {
        None
    };
    let compared = match &read {
        None => state::Compared::NotSupplied,
        Some(read) => read
            .bundle
            .as_ref()
            .map_or(state::Compared::NotAccepted, state::Compared::Accepted),
    };
    let mut bundle = read.as_ref().and_then(BundleRecord::of);
    let title = match (&read, &bundle) {
        (None, _) => "state directory".to_owned(),
        (Some(_), None) => "bundle and state directory".to_owned(),
        (Some(_), Some(bundle)) => format!("{} and state directory", bundle.title()),
    };
    let (mut checks, mut diagnostics) = read.as_ref().map_or_else(
        || (Vec::new(), Vec::new()),
        |read| (checks(read, started.elapsed()), validate::diagnostics(read)),
    );
    let (state_checks, state_diagnostics, compiled) = state::checks(path, argument, compared);
    if compiled {
        if let Some(bundle) = &mut bundle {
            bundle.mark_compiled();
        }
    }
    checks.extend(state_checks);
    diagnostics.extend(state_diagnostics);
    let result = DoctorResult {
        bundle,
        environment: None,
        checks,
    };
    finish(invocation, io, &result, diagnostics, &title)
}

/// Reports `result`, adding `doctor.required_check_failed` when a required
/// check failed.
fn finish(
    invocation: &Invocation,
    io: &mut Io<'_>,
    result: &DoctorResult,
    mut diagnostics: Vec<ReportDiagnostic>,
    title: &str,
) -> Exit {
    let failed = result.checks.iter().any(CheckRecord::failed_required);
    if failed {
        diagnostics.push(Diagnostic::new(diagnostic::Code::RequiredCheckFailed).into());
    }
    report::finish_report(
        io,
        Format::of(invocation),
        "doctor",
        result,
        &diagnostics,
        |result, out| human(result, title, failed, out),
    )
}

fn human(result: &DoctorResult, title: &str, failed: bool, out: &mut dyn Write) -> io::Result<()> {
    writeln!(out, "{title}: offline checks")?;
    let width = result
        .checks
        .iter()
        .map(|check| check.id.len())
        .max()
        .unwrap_or(0);
    for check in &result.checks {
        writeln!(
            out,
            "  {:<7}  {:<width$}  {}",
            check.status.as_str(),
            check.id,
            check.reason
        )?;
    }
    if failed {
        writeln!(out, "a required check failed")
    } else {
        writeln!(out, "no required check failed")
    }
}

#[cfg(test)]
mod tests;
