//! `ggctl convert (BUNDLE | --env FILE [--policy FILE] [--tools FILE])
//! --to VERSION (--output DIR | --in-place) [--strict]
//! [--format human|json]` (issue #242 PRs 6 and 14; ADR-0008,
//! "Compatibility and versions").
//!
//! The bundle is read as `ggctl validate` reads it, and only a bundle the
//! reader accepts is converted, by `gateway_config::bundle::convert`: step
//! by step from its own document version up to `--to`, never down, and not
//! at all when it is already there. `--output` writes the result as a new
//! bundle the way `ggctl init` does, read back before it is placed.
//! `--in-place` leaves `BUNDLE` where it is; it never needs to write today,
//! because `v1alpha1` is the only version, and a conversion that would
//! change the bundle is refused in place until an atomic in-place writer
//! exists. `--to` is never echoed unless it names a version this `ggctl`
//! implements.
//!
//! `--env` turns an environment file into a new bundle with the exporter a
//! gateway in environment mode answers `ggctl export` with, so both write the
//! same documents. The file must be one the gateway's compiler accepts. Where
//! it names a policy or tools file, `--policy` or `--tools` has to name the
//! copy to bundle: that path is the gateway host's, and `ggctl` reads only
//! the files its own arguments name. What a bundle cannot hold, a secret
//! above all, stays a placeholder and is reported, never echoed.

use std::{
    ffi::OsStr,
    io::{self, Write},
    path::Path,
};

use gateway_config::{
    bundle::{
        convert::{self, Refusal},
        export::{from_environment, HostInputs, Resources},
        ApiVersion, MAX_RESOURCE_BYTES,
    },
    compiler::StateBackend,
    revisions::report::ExportRecord,
};
use serde::Serialize;

use crate::{
    cli::Invocation,
    diagnostic::{Code, Diagnostic, Exit},
    env::{self, EnvRecord, Source},
    export::{self, LeftOut},
    input,
    output::{self, WriteError},
    report::{self, Format, Io},
    validate::{self, BundleRecord},
};

const HINT_POLICY: &str =
    "the file sets POLICY_FILE: name the policy document to bundle with --policy";
const HINT_TOOLS: &str = "the file sets TOOLS_FILE: name the tools document to bundle with --tools";
const HINT_UNUSED: &str =
    "the environment file takes no such document from a file, so a bundle of it has none";

/// The `convert` result.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConvertResult {
    /// The reader accepted `BUNDLE`, so it could be converted.
    valid: bool,
    /// `BUNDLE`, once its manifest was read.
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle: Option<BundleRecord>,
    /// The `--env` file, once it was parsed.
    #[serde(skip_serializing_if = "Option::is_none")]
    environment: Option<EnvRecord>,
    /// The bundle's document version, once it was read.
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<&'static str>,
    /// The version converted to, once the conversion was planned.
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<&'static str>,
    /// A conversion step ran, so the files differ from `BUNDLE`'s.
    changed: bool,
    /// The converted bundle is at the `--output` directory.
    written: bool,
    /// The written bundle as the reader read it back.
    #[serde(skip_serializing_if = "Option::is_none")]
    converted: Option<BundleRecord>,
    /// What the bundle of an environment file leaves out, once written.
    #[serde(skip_serializing_if = "Option::is_none", flatten)]
    left_out: Option<LeftOut>,
    /// `--in-place` was given. Only the human result uses it; a report says
    /// so through `written`.
    #[serde(skip)]
    in_place: bool,
}

pub(crate) fn run(invocation: &Invocation, io: &mut Io<'_>) -> Exit {
    let output = invocation.value("--output");
    let in_place = invocation.flag("--in-place");
    if let (Some(_), Some(position)) = (output, in_place) {
        return report::error(io, Diagnostic::at(Code::ConflictingOptions, position));
    }
    let (Some((to_position, target)), true) = (
        invocation.text("--to"),
        output.is_some() || in_place.is_some(),
    ) else {
        return report::error(io, Diagnostic::new(Code::MissingArgument));
    };
    let bundle = invocation.positional(0).map(|(_, path)| path);
    match env::source(invocation, bundle.map(OsStr::new), "--env") {
        Err(diagnostic) => return report::error(io, diagnostic),
        Ok(Source::Env { argument, path }) => {
            return match output {
                Some(output) => run_environment(
                    invocation,
                    io,
                    (argument, path),
                    (to_position, target),
                    output,
                ),
                // An environment file is not a bundle to convert in place.
                None => report::error(
                    io,
                    Diagnostic::at(Code::ConflictingOptions, in_place.unwrap_or(argument)),
                ),
            };
        }
        Ok(Source::Bundle(_)) => {}
    }
    for option in ["--policy", "--tools"] {
        if let Some((position, _)) = invocation.value(option) {
            return report::error(io, Diagnostic::at(Code::ConflictingOptions, position));
        }
    }
    let Some(read) = validate::read(invocation, invocation.flag("--strict").is_some()) else {
        return report::error(io, Diagnostic::new(Code::MissingArgument));
    };
    let mut diagnostics = validate::diagnostics(&read);
    let mut result = ConvertResult {
        valid: read.bundle.is_some(),
        bundle: BundleRecord::of(&read),
        from: read
            .bundle
            .as_ref()
            .map(|bundle| bundle.api_version.as_str()),
        in_place: in_place.is_some(),
        ..ConvertResult::default()
    };
    if let Some(bundle) = &read.bundle {
        match convert::convert(bundle, target) {
            Err(Refusal::UnsupportedVersion) => {
                diagnostics
                    .push(Diagnostic::at(Code::UnsupportedTargetVersion, to_position).into());
            }
            Err(Refusal::Downgrade) => {
                diagnostics.push(Diagnostic::at(Code::DowngradeRefused, to_position).into());
            }
            Ok(conversion) => {
                result.to = Some(conversion.to.as_str());
                result.changed = conversion.changed();
                match (output, in_place) {
                    (Some((position, directory)), _) => {
                        match output::write_new_bundle(Path::new(directory), &conversion.files) {
                            Ok(written) => {
                                result.written = true;
                                result.converted = BundleRecord::of(&written);
                            }
                            Err(error) => {
                                if let WriteError::Invalid(read) = &error {
                                    diagnostics.extend(validate::diagnostics(read));
                                }
                                diagnostics.push(Diagnostic::at(error.code(), position).into());
                            }
                        }
                    }
                    (None, Some(position)) if conversion.changed() => {
                        diagnostics.push(Diagnostic::at(Code::InPlaceUnavailable, position).into());
                    }
                    (None, _) => {}
                }
            }
        }
    }
    report::finish_report(
        io,
        Format::of(invocation),
        "convert",
        &result,
        &diagnostics,
        human,
    )
}

/// `--env FILE`: the bundle an environment file amounts to.
fn run_environment(
    invocation: &Invocation,
    io: &mut Io<'_>,
    (argument, path): (usize, &OsStr),
    (to_position, target): (usize, &str),
    output: (usize, &OsStr),
) -> Exit {
    let read = env::read(argument, path, invocation.flag("--strict").is_some());
    let mut result = ConvertResult {
        valid: read.valid(),
        environment: read.record(),
        ..ConvertResult::default()
    };
    let version = ApiVersion::parse(target);
    let resources = match read.plan() {
        Some(plan) => {
            let standalone = plan.storage.state_backend == StateBackend::Sqlite;
            let resource = |option, set: &Option<String>, hint| {
                resource(invocation, option, standalone && set.is_some(), hint)
            };
            resource("--policy", &plan.storage.policy_file, HINT_POLICY).and_then(|policy| {
                Ok(Resources {
                    policy,
                    tools: resource("--tools", &plan.storage.tools_file, HINT_TOOLS)?,
                })
            })
        }
        None => Ok(Resources::default()),
    };
    let mut diagnostics = Vec::new();
    match (read.valid(), &read.file, version, resources) {
        (_, _, _, Err(diagnostic)) if diagnostic.code.exit() == Exit::Usage => {
            return report::error(io, diagnostic)
        }
        (_, _, _, Err(diagnostic)) => diagnostics.push(diagnostic.into()),
        (_, _, None, _) => {
            diagnostics.push(Diagnostic::at(Code::UnsupportedTargetVersion, to_position).into());
        }
        (true, Some(file), Some(version), Ok(resources)) => {
            let inputs = HostInputs::environment(|name| file.var(name));
            let exported = from_environment(&inputs, resources, false);
            match exported {
                None => diagnostics.push(Diagnostic::at(Code::NotConvertible, argument).into()),
                Some(exported) => {
                    let files: Vec<_> = exported
                        .files
                        .iter()
                        .map(|file| (&file.name, file.bytes.as_slice()))
                        .collect();
                    let unresolved = ExportRecord::unresolved(&exported.unresolved);
                    let placed = export::place(output, &files, &unresolved, &mut diagnostics);
                    if let Some(read) = placed {
                        let names =
                            |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
                        result.to = Some(version.as_str());
                        result.written = true;
                        result.converted = BundleRecord::of(&read);
                        result.left_out = Some(LeftOut {
                            unresolved,
                            bootstrap_inputs: names(&exported.bootstrap),
                            omitted_settings: names(&exported.omitted),
                        });
                    }
                }
            }
        }
        _ => {}
    }
    let mut found = read.diagnostics;
    found.extend(diagnostics);
    report::finish_report(
        io,
        Format::of(invocation),
        "convert",
        &result,
        &found,
        human,
    )
}

/// The document `option` names, when the environment takes one from a file.
fn resource(
    invocation: &Invocation,
    option: &str,
    wanted: bool,
    hint: &'static str,
) -> Result<Option<Vec<u8>>, Diagnostic> {
    match (invocation.value(option), wanted) {
        (Some((position, path)), true) => input::read(
            Path::new(path),
            position,
            MAX_RESOURCE_BYTES,
            Code::InputTooLarge,
        )
        .map(Some),
        (Some((position, _)), false) => {
            Err(Diagnostic::at(Code::ConflictingOptions, position).with_hint(HINT_UNUSED))
        }
        (None, true) => Err(Diagnostic::new(Code::MissingOption).with_hint(hint)),
        (None, false) => Ok(None),
    }
}

fn human(result: &ConvertResult, out: &mut dyn Write) -> io::Result<()> {
    if let (Some(left_out), Some(to)) = (&result.left_out, result.to) {
        let title = result
            .converted
            .as_ref()
            .map_or_else(|| "bundle".to_owned(), BundleRecord::title);
        writeln!(
            out,
            "{title}: converted from an environment file to {to}, written to the --output directory"
        )?;
        return export::write_left_out(left_out, out);
    }
    if result.environment.is_some() {
        return writeln!(out, "environment file: not converted");
    }
    let title = result
        .bundle
        .as_ref()
        .map_or_else(|| "bundle".to_owned(), BundleRecord::title);
    match (result.from, result.to) {
        (Some(from), Some(to)) if result.written => {
            write!(
                out,
                "{title}: converted from {from} to {to}, written to the --output directory"
            )?;
            if result.changed {
                writeln!(out)
            } else {
                writeln!(out, " with its files unchanged (it was already at {to})")
            }
        }
        (Some(_), Some(to)) if result.in_place && !result.changed => {
            writeln!(out, "{title}: already at {to}; nothing to convert")
        }
        _ => writeln!(out, "{title}: not converted"),
    }
}

#[cfg(test)]
mod tests;
