//! The configuration this process runs with: the environment's, or a mounted
//! bundle's (issue #242; ADR-0008, "Source modes"). Serving and the one-shot
//! commands read it the same way, so a command works on the deployment the
//! gateway serves.
use super::*;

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
    use gateway_config::bundle::{read_bundle, BindRefusal, ProductionValidators, ReadOptions};

    let mount = match config::source::select(&mut get_var).map_err(StartupFailure::Configuration)? {
        config::source::SelectedSource::Environment => {
            return config::compile(get_var)
                .map(config::into_config)
                .map_err(StartupFailure::Configuration);
        }
        config::source::SelectedSource::Bundle(mount) => mount,
    };
    let report = read_bundle(
        &mount.directory,
        ReadOptions::default(),
        &ProductionValidators,
    );
    let Some(bundle) = report.bundle else {
        return Err(StartupFailure::Bundle(report.diagnostics));
    };
    for warning in report.diagnostics {
        tracing::warn!(code = warning.code.as_str(), "configuration bundle warning");
    }
    let directory = mount
        .state_directory(!bundle.deployment.standalone_stores.is_empty())
        .map_err(StartupFailure::Configuration)?
        .map(|path| {
            gateway_config::state_dir::StateDirectory::acquire_for_bundle(path, &mount.directory)
        })
        .transpose()
        .map_err(StartupFailure::StateDirectory)?;
    let refused = |refusal| match refusal {
        BindRefusal::Bundle(diagnostics) => StartupFailure::Bundle(diagnostics),
        BindRefusal::Bootstrap(error) => StartupFailure::Configuration(error),
    };
    // Every accepted deployment has a plan once the host's inputs are bound.
    // One that has none is refused, never served without what it lacks.
    let unavailable = || StartupFailure::Configuration(config::source::mode_unavailable());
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
    config.bundle =
        Some(config::bundle::BundleAuthority::new(bundle, directory).ok_or_else(unavailable)?);
    Ok(config)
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
