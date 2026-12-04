//! `ggctl validate (BUNDLE | --env FILE) [--strict] [--warnings-as-errors]
//! [--format human|json|sarif]`.
//!
//! The bundle is read by the shared reader in `gateway-config`, the code the
//! gateway reads bundles with (ADR-0008, "One compiler"), with the same
//! [`ProductionValidators`]: a bundled policy or tools document is held to
//! the validating parse the gateway's policy and tools loaders run, so the
//! two cannot disagree about anything the reader or those validators decide.
//! An environment file is read as data and compiled by the gateway's own
//! configuration compiler (`crate::env`). Nothing is written, no network
//! request is made and no environment variable is read.

use std::{
    ffi::OsStr,
    io::{self, Write},
    path::Path,
};

use gateway_config::{
    bundle::{
        self, BundleReport, BundledResource, ManifestSummary, ProductionBundle,
        ProductionValidators, Profile, ReadOptions, ResourceDeclaration,
    },
    rbac::Policy,
    tools::definitions::ToolDefinition,
};
use serde::Serialize;

use crate::{
    cli::Invocation,
    diagnostic::{Code, Diagnostic, Exit},
    env::{self, EnvRecord, Source},
    report::{self, Format, Io, ReportDiagnostic},
};

/// What the reader returns with the production validators.
pub(crate) type BundleRead = BundleReport<Policy, Vec<ToolDefinition>>;

/// Reads the bundle the command's `BUNDLE` argument names, or `None` when
/// there is no such argument (the parser requires one).
pub(crate) fn read(invocation: &Invocation, strict: bool) -> Option<BundleRead> {
    let (_, path) = invocation.positional(0)?;
    Some(read_path(OsStr::new(path), strict))
}

/// Reads the bundle in the directory `path`.
pub(crate) fn read_path(path: &OsStr, strict: bool) -> BundleRead {
    bundle::read_bundle(
        Path::new(path),
        ReadOptions { strict },
        &ProductionValidators,
    )
}

/// What a command that takes `(BUNDLE | --env FILE)` was given.
pub(crate) fn source(invocation: &Invocation) -> Result<Source<'_>, Diagnostic> {
    env::source(
        invocation,
        invocation.positional(0).map(|(_, path)| OsStr::new(path)),
        "--env",
    )
}

/// The bundle reader's diagnostics as a report carries them.
pub(crate) fn diagnostics(read: &BundleRead) -> Vec<ReportDiagnostic> {
    read.diagnostics
        .iter()
        .cloned()
        .map(ReportDiagnostic::from)
        .collect()
}

/// What a report says about a bundle: what its manifest declares and, once
/// every stage passed, its digests and profile. File names, versions and
/// digests only; never document content.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BundleRecord {
    api_version: &'static str,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_digest: Option<String>,
    deployment: DeploymentRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<ResourceRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<ResourceRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connections: Option<&'static str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DeploymentRecord {
    file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    offline_compiler: Option<&'static str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceRecord {
    /// `bundle` or `server`.
    source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    schema_version: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    /// For a document the bundle supplies, `passed` once the bundle was
    /// read with no error: the production validator built it. Absent
    /// otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    production_validator: Option<&'static str>,
}

impl BundleRecord {
    /// `None` when the manifest itself could not be read.
    pub(crate) fn of(read: &BundleRead) -> Option<Self> {
        let manifest = read.manifest.as_ref()?;
        Some(Self::from_parts(manifest, read.bundle.as_ref()))
    }

    /// Reports the deployment's plan `compiled`: `doctor BUNDLE --state-dir`
    /// compiled it with the deployment's standalone stores bound to the
    /// directory.
    pub(crate) fn mark_compiled(&mut self) {
        self.deployment.offline_compiler = Some("compiled");
    }

    /// What the manifest declares, without digests or the profile: for a
    /// bundle no reader has accepted as it is.
    pub(crate) fn declared(manifest: &ManifestSummary) -> Self {
        Self::from_parts(manifest, None)
    }

    fn from_parts(manifest: &ManifestSummary, bundle: Option<&ProductionBundle>) -> Self {
        Self {
            api_version: manifest.api_version.as_str(),
            name: manifest.name.clone(),
            source_digest: bundle.map(|bundle| bundle.source_digest.clone()),
            deployment: DeploymentRecord {
                file: manifest.deployment.as_str().to_owned(),
                sha256: bundle.map(|bundle| bundle.deployment.sha256.clone()),
                profile: bundle.map(|bundle| bundle.deployment.profile.as_str()),
                offline_compiler: bundle.map(|bundle| {
                    if bundle.deployment.offline_plan().is_some() {
                        "compiled"
                    } else {
                        "not_checked"
                    }
                }),
            },
            policy: manifest.policy.as_ref().map(|declaration| {
                ResourceRecord::of(
                    declaration,
                    bundle.and_then(|bundle| bundle.policy.as_ref()),
                )
            }),
            tools: manifest.tools.as_ref().map(|declaration| {
                ResourceRecord::of(declaration, bundle.and_then(|bundle| bundle.tools.as_ref()))
            }),
            connections: manifest.connections_from_server.then_some("server"),
        }
    }

    /// The bundle's source digest, once every stage passed.
    pub(crate) fn source_digest(&self) -> Option<&str> {
        self.source_digest.as_deref()
    }

    /// The headline: the bundle's name and document version.
    pub(crate) fn title(&self) -> String {
        format!("bundle {} ({})", self.name, self.api_version)
    }

    /// The indented detail lines of the human form.
    pub(crate) fn write_details(&self, out: &mut dyn Write) -> io::Result<()> {
        if let Some(digest) = &self.source_digest {
            writeln!(out, "  source digest  {digest}")?;
        }
        write!(out, "  deployment     {}", self.deployment.file)?;
        // ADR-0008: every report labels a development deployment
        // non-production.
        match self.deployment.profile {
            Some(profile) if profile == Profile::Development.as_str() => {
                writeln!(out, " (profile {profile}, non-production)")?;
            }
            Some(profile) => writeln!(out, " (profile {profile})")?,
            None => writeln!(out)?,
        }
        if let Some(status) = self.deployment.offline_compiler {
            writeln!(out, "  compiler       {status}")?;
        }
        for (label, resource) in [("policy", &self.policy), ("tools", &self.tools)] {
            let Some(resource) = resource else {
                continue;
            };
            match (&resource.file, resource.schema_version) {
                (Some(file), Some(version)) => {
                    writeln!(out, "  {label:<13}  {file} (schema_version {version})")?;
                }
                _ => writeln!(out, "  {label:<13}  {}", resource.source)?,
            }
        }
        if let Some(connections) = self.connections {
            writeln!(out, "  connections    {connections}")?;
        }
        Ok(())
    }
}

impl ResourceRecord {
    fn of<T>(declaration: &ResourceDeclaration, read: Option<&BundledResource<T>>) -> Self {
        match declaration {
            ResourceDeclaration::Server => Self {
                source: "server",
                file: None,
                schema_version: None,
                sha256: None,
                production_validator: None,
            },
            ResourceDeclaration::Bundle {
                file,
                schema_version,
            } => Self {
                source: "bundle",
                file: Some(file.as_str().to_owned()),
                schema_version: Some(schema_version),
                sha256: match read {
                    Some(BundledResource::Bundle { sha256, .. }) => Some(sha256.clone()),
                    _ => None,
                },
                production_validator: match read {
                    Some(BundledResource::Bundle { .. }) => Some("passed"),
                    _ => None,
                },
            },
        }
    }
}

/// Whether the manifest has the bundle supply a policy or tools document.
pub(crate) fn supplies_a_resource(read: &BundleRead) -> bool {
    read.manifest
        .as_ref()
        .is_some_and(declares_a_bundled_resource)
}

/// Whether `manifest` has the bundle supply a policy or tools document.
pub(crate) fn declares_a_bundled_resource(manifest: &ManifestSummary) -> bool {
    [&manifest.policy, &manifest.tools]
        .into_iter()
        .flatten()
        .any(|declaration| matches!(declaration, ResourceDeclaration::Bundle { .. }))
}

/// The `validate` result.
#[derive(Debug, Serialize)]
struct ValidateResult {
    /// No stage of the reader found an error, or, for an environment file,
    /// the file and the compiler found none.
    valid: bool,
    /// Present once the manifest was read.
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle: Option<BundleRecord>,
    /// Present once an environment file was parsed.
    #[serde(skip_serializing_if = "Option::is_none")]
    environment: Option<EnvRecord>,
}

pub(crate) fn run(invocation: &Invocation, io: &mut Io<'_>) -> Exit {
    let strict = invocation.flag("--strict").is_some();
    match source(invocation) {
        Err(diagnostic) => report::error(io, diagnostic),
        Ok(Source::Bundle(path)) => run_bundle(invocation, read_path(path, strict), io),
        Ok(Source::Env { argument, path }) => {
            run_env(invocation, &env::read(argument, path, strict), io)
        }
    }
}

/// `--warnings-as-errors`: exit 3 when any diagnostic is a warning.
fn warnings_as_errors(invocation: &Invocation, diagnostics: &mut Vec<ReportDiagnostic>) {
    if let Some(position) = invocation.flag("--warnings-as-errors") {
        if diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity() == "warning")
        {
            diagnostics.push(Diagnostic::at(Code::WarningsAsErrors, position).into());
        }
    }
}

/// Writes ", N errors, M warnings" for the non-zero counts.
fn write_counts(out: &mut dyn Write, errors: usize, warnings: usize) -> io::Result<()> {
    for (count, noun) in [(errors, "error"), (warnings, "warning")] {
        match count {
            0 => {}
            1 => write!(out, ", 1 {noun}")?,
            _ => write!(out, ", {count} {noun}s")?,
        }
    }
    writeln!(out)
}

fn run_env(invocation: &Invocation, read: &env::EnvRead, io: &mut Io<'_>) -> Exit {
    let mut diagnostics = read.diagnostics.clone();
    let warnings = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity() == "warning")
        .count();
    let errors = diagnostics.len() - warnings;
    warnings_as_errors(invocation, &mut diagnostics);
    let result = ValidateResult {
        valid: read.valid(),
        bundle: None,
        environment: read.record(),
    };
    report::finish_report(
        io,
        Format::of(invocation),
        "validate",
        &result,
        &diagnostics,
        |result, out| {
            let verdict = if result.valid { "valid" } else { "invalid" };
            write!(out, "environment file: {verdict}")?;
            write_counts(out, errors, warnings)?;
            match &result.environment {
                Some(environment) => environment.write_details(out),
                None => Ok(()),
            }
        },
    )
}

fn run_bundle(invocation: &Invocation, read: BundleRead, io: &mut Io<'_>) -> Exit {
    let mut diagnostics = diagnostics(&read);
    let errors = read
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.is_error())
        .count();
    let warnings = read.diagnostics.len() - errors;
    warnings_as_errors(invocation, &mut diagnostics);
    let result = ValidateResult {
        valid: read.bundle.is_some(),
        bundle: BundleRecord::of(&read),
        environment: None,
    };
    report::finish_report(
        io,
        Format::of(invocation),
        "validate",
        &result,
        &diagnostics,
        |result, out| {
            let title = result
                .bundle
                .as_ref()
                .map_or_else(|| "bundle".to_owned(), BundleRecord::title);
            let verdict = if result.valid { "valid" } else { "invalid" };
            write!(out, "{title}: {verdict}")?;
            write_counts(out, errors, warnings)?;
            match &result.bundle {
                Some(bundle) => bundle.write_details(out),
                None => Ok(()),
            }
        },
    )
}

#[cfg(test)]
pub(crate) mod tests;
