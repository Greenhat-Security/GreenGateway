//! The configuration this process runs with: the environment's, a mounted
//! bundle's, or a ledger revision's (issue #242; ADR-0008, "Source modes").
//! Serving and the one-shot commands read it the same way, so a command works
//! on the deployment the gateway serves.
use super::*;
use gateway_config::{
    bundle::{
        read_bundle, read_bundle_files, BundleReport, ProductionBundle, ProductionValidators,
        ReadOptions,
    },
    ledger::{Corruption, LedgerError, RevisionId, RevisionLedger},
    state_dir::StateDirectory,
};

/// Why serving startup stopped.
#[derive(Debug)]
pub(crate) enum StartupFailure {
    /// The configuration compiler refused the environment. No stage ran.
    Configuration(config::ConfigError),
    /// `AUTHORITY_EVIDENCE_DURABILITY=required` with nothing to record the
    /// configuration's activation (issue #425). No stage ran.
    AuthorityEvidence(crate::authority_events::required::StartupEvidenceRefusal),
    /// The pinned bundle failed the same reader as the offline tools.
    Bundle(Vec<gateway_config::bundle::BundleDiagnostic>),
    StateDirectory(gateway_config::state_dir::StateDirError),
    /// The revision ledger is missing, damaged or not this build's.
    Ledger(LedgerError),
    /// Preflight, activation or serving failed.
    Stage(Box<dyn std::error::Error>),
}

/// The refusal as startup prints it: every problem, one to a line, with the
/// place and stable code of each and never a value.
impl std::fmt::Display for StartupFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Configuration(error) => write!(formatter, "{error}"),
            Self::AuthorityEvidence(refusal) => write!(formatter, "{refusal}"),
            Self::Bundle(diagnostics) => {
                for (index, diagnostic) in diagnostics.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str("\n")?;
                    }
                    write!(formatter, "{diagnostic}")?;
                }
                Ok(())
            }
            Self::StateDirectory(error) => write!(formatter, "{}: {error}", error.code()),
            Self::Ledger(error) => write!(formatter, "{}: {error}", error.code()),
            Self::Stage(error) => write!(formatter, "{error}"),
        }
    }
}

/// What becomes of the secrets a bundle's deployment references.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SecretReferences {
    /// Each is read and must be usable.
    Read,
    /// None is read, and its setting is empty. Only for a command that uses
    /// none and serves nothing: a migration Job holds the schema owner's
    /// database credential and should hold no other.
    #[cfg(feature = "postgres")]
    LeaveUnread,
}

/// A one-shot command's configuration, from the source the gateway serves.
/// A standalone bundle's state directory is locked for as long as the
/// result lives, so a command never runs beside the gateway that uses it.
pub(crate) fn command_config() -> Result<config::Config, StartupFailure> {
    compile_source(config::process_environment, SecretReferences::Read)
}

/// [`command_config`] for `gateway migrate`.
#[cfg(feature = "postgres")]
pub(crate) fn migration_config() -> Result<config::Config, StartupFailure> {
    compile_source(config::process_environment, SecretReferences::LeaveUnread)
}

/// Selects the source and compiles it. Nothing but the bundle, its state
/// directory's lock and the referenced secrets is opened.
pub(crate) fn compile_source(
    mut get_var: impl FnMut(&str) -> Result<String, std::env::VarError>,
    references: SecretReferences,
) -> Result<config::Config, StartupFailure> {
    use gateway_config::bundle::{export::HostInputs, BindRefusal};

    // Every accepted deployment has a plan once the host's inputs are bound.
    // One that has none is refused, never served without what it lacks.
    let unavailable = || StartupFailure::Configuration(config::source::mode_unavailable());
    let source = config::source::select(&mut get_var).map_err(StartupFailure::Configuration)?;
    let mut mounted = None;
    let (bundle, directory, ledger) = match source {
        config::source::SelectedSource::Environment => {
            return config::compile(&mut get_var)
                .map(|plan| config::from_environment(plan, get_var))
                .map_err(StartupFailure::Configuration);
        }
        config::source::SelectedSource::Bundle(mount) => {
            let (bundle, directory) = mounted_bundle(&mount)?;
            mounted = Some(mount.directory);
            (bundle, directory, None)
        }
        config::source::SelectedSource::Ledger(path) => {
            let (bundle, directory, ledger, revision) = desired_revision(&path)?;
            // PostgreSQL is a cluster's authority, never beside a ledger.
            if bundle.deployment.cluster {
                return Err(unavailable());
            }
            let stores = !bundle.deployment.standalone_stores.is_empty();
            let bound = stores.then(|| directory.clone());
            (bundle, bound, Some((directory, ledger, revision)))
        }
    };
    let host_inputs = HostInputs::beside_bundle(&mut get_var);
    let refused = |refusal| match refusal {
        BindRefusal::Bundle(diagnostics) => StartupFailure::Bundle(diagnostics),
        BindRefusal::Bootstrap(error) => StartupFailure::Configuration(error),
    };
    let (plan, directory) = match references {
        SecretReferences::Read => {
            let mut provider = None;
            let bound = bundle.bind_mounted(directory, get_var, &mut |plan, aliases| {
                read_references(plan, aliases).unwrap_or_else(|error| {
                    provider = Some(error);
                    Vec::new()
                })
            });
            if let Some(error) = provider {
                return Err(StartupFailure::Stage(Box::new(error)));
            }
            bound
                .map_err(refused)?
                .ok_or_else(unavailable)?
                .into_parts()
        }
        #[cfg(feature = "postgres")]
        SecretReferences::LeaveUnread => (
            bundle
                .bind_without_secrets(directory.as_ref(), get_var)
                .map_err(refused)?
                .ok_or_else(unavailable)?,
            directory,
        ),
    };
    let mut config = config::into_config(plan);
    let authority = match ledger {
        None => config::bundle::BundleAuthority::new(bundle, directory, mounted),
        Some((directory, ledger, revision)) => {
            config::bundle::BundleAuthority::from_ledger(bundle, directory, ledger, revision)
        }
    };
    config.bundle = Some(authority.ok_or_else(unavailable)?);
    config.host_inputs = host_inputs.into();
    Ok(config)
}

/// Reads the mounted bundle, and locks the state directory it needs.
fn mounted_bundle(
    mount: &config::source::MountedBundle,
) -> Result<(ProductionBundle, Option<StateDirectory>), StartupFailure> {
    let bundle = accepted(read_bundle(
        &mount.directory,
        ReadOptions::default(),
        &ProductionValidators,
    ))?;
    let directory = mount
        .state_directory(!bundle.deployment.standalone_stores.is_empty())
        .map_err(StartupFailure::Configuration)?
        .map(|path| StateDirectory::acquire_for_bundle(path, &mount.directory))
        .transpose()
        .map_err(StartupFailure::StateDirectory)?;
    Ok((bundle, directory))
}

/// Locks the state directory at `path`, verifies its whole ledger, and
/// compiles the content of the desired revision again. There is no fallback
/// to the active revision: the desired one may be a tightening.
fn desired_revision(
    path: &std::path::Path,
) -> Result<(ProductionBundle, StateDirectory, RevisionLedger, RevisionId), StartupFailure> {
    let directory = StateDirectory::acquire(path).map_err(StartupFailure::StateDirectory)?;
    let mut ledger = RevisionLedger::open(&directory).map_err(StartupFailure::Ledger)?;
    let revision = ledger
        .state()
        .map_err(StartupFailure::Ledger)?
        .desired
        .revision;
    let stored = ledger
        .revision(&revision)
        .map_err(StartupFailure::Ledger)?
        .ok_or(StartupFailure::Ledger(LedgerError::Corrupt(
            Corruption::Pointer,
        )))?;
    let files = stored
        .files
        .into_iter()
        .map(|file| (file.name, file.bytes))
        .collect();
    let bundle = accepted(read_bundle_files(
        files,
        ReadOptions::default(),
        &ProductionValidators,
    ))?;
    Ok((bundle, directory, ledger, revision))
}

fn accepted(
    report: BundleReport<rbac::Policy, Vec<tools::definitions::ToolDefinition>>,
) -> Result<ProductionBundle, StartupFailure> {
    let Some(bundle) = report.bundle else {
        return Err(StartupFailure::Bundle(report.diagnostics));
    };
    for warning in report.diagnostics {
        tracing::warn!(code = warning.code.as_str(), "configuration bundle warning");
    }
    Ok(bundle)
}

/// Reads the secrets a bundle's deployment references, from the operator
/// aliases its plan declares, with the resolver Connections use.
///
/// Every reference is an OAuth client secret or an upstream URL. Both are
/// opaque text here under the client secret's bound (8 KiB, not empty, no
/// NUL); the compiler then holds a URL to its own rules.
fn read_references(
    plan: &config::ConfigPlan,
    aliases: &[&str],
) -> Result<
    Vec<Result<String, gateway_config::bundle::SecretRefusal>>,
    crate::connections::secret::SecretProviderConfigError,
> {
    use crate::connections::secret::{
        OperatorAliasResolver, SecretPurpose, SecretResolveErrorKind,
    };
    use gateway_config::bundle::SecretRefusal;

    let resolver = OperatorAliasResolver::from_config(
        &plan.connections.connection_secret_aliases,
        plan.connections.connection_secrets_root.as_ref(),
    )?;
    Ok(aliases
        .iter()
        .map(|alias| {
            let secret = resolver
                .resolve_blocking(alias, SecretPurpose::OAuthClientSecret)
                .map_err(|error| match error.kind() {
                    SecretResolveErrorKind::InvalidMaterial => SecretRefusal::InvalidMaterial,
                    _ => SecretRefusal::Unavailable,
                })?;
            std::str::from_utf8(secret.expose())
                .map(str::to_owned)
                .map_err(|_| SecretRefusal::InvalidMaterial)
        })
        .collect())
}
