//! `ggctl export --server URL --output DIR [--template]` (issue #242;
//! ADR-0008, "Export, backup, and restore"), and the bundle it shares with
//! `ggctl convert --env FILE`.
//!
//! The gateway decides what an export holds: references and never what they
//! refer to. A value it cannot name stays a placeholder the bundle reader
//! refuses, so `ggctl` writes the files as a new directory, reads them back
//! and reports each placeholder: the directory exists, and the command still
//! exits `3` until an operator has filled in what a deployment needs. Only
//! the placeholders `--template` asked for are not an error.
//!
//! File names are held to the bundle reader's own rule before anything is
//! written, so an answer cannot name a file outside the new directory. File
//! content is written and never shown.

use std::{
    ffi::OsStr,
    io::{self, Write},
    path::Path,
};

use gateway_config::{
    bundle::{self, FileName, UnresolvedReason, MANIFEST_FILE_NAME},
    capabilities::OPERATION_EXPORT,
    revisions::report::{ExportRecord, UnresolvedRecord},
};
use serde::Serialize;
use serde_json::{json, Value};

use crate::{
    change::{self, Refusal, Refused},
    cli::Invocation,
    diagnostic::{Code, Diagnostic, Exit},
    output,
    policy::is_safe_value,
    remote::{self, AdminClient, RemoteArguments},
    report::{self, Format, Io, ReportDiagnostic},
    validate::{self, BundleRecord},
};

const EXPORTS_PATH: &str = "/config/exports";

/// What an exported bundle leaves out, by name.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LeftOut {
    /// Every placeholder in the deployment document.
    pub(crate) unresolved: Vec<UnresolvedRecord>,
    /// Host inputs that are set, which stay with the host.
    pub(crate) bootstrap_inputs: Vec<String>,
    /// Settings that are set and have no place in a bundle.
    pub(crate) omitted_settings: Vec<String>,
}

/// The `export` result.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportResult {
    /// The exported bundle is at the `--output` directory.
    written: bool,
    /// The bundle reader accepts it as it is.
    valid: bool,
    /// `environment`, `bundle` or `ledger`.
    #[serde(skip_serializing_if = "Option::is_none")]
    source_mode: Option<String>,
    /// The ledger revision exported.
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<String>,
    /// The written bundle as the reader read it back.
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle: Option<BundleRecord>,
    #[serde(flatten)]
    left_out: LeftOut,
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal: Option<Refusal>,
}

pub(crate) fn run(invocation: &Invocation, io: &mut Io<'_>) -> Exit {
    let arguments = invocation
        .value("--output")
        .ok_or(Diagnostic::new(Code::MissingOption))
        .and_then(|output| Ok((output, RemoteArguments::required(invocation)?)));
    let (output, remote) = match arguments {
        Ok(arguments) => arguments,
        Err(diagnostic) => return report::error(io, diagnostic),
    };
    // Before the request: a gateway records every export it releases.
    if let Err(error) = output::check_destination(Path::new(output.1)) {
        return report::error(io, Diagnostic::at(error.code(), output.0));
    }
    let template = invocation.flag("--template").is_some();
    let mut result = ExportResult::default();
    let mut diagnostics = Vec::new();
    let exported = change::connect(remote, io)
        .and_then(|client| Ok(remote::block_on(request(&client, template))?))
        .and_then(|exported| exported);
    match exported {
        Ok((record, files)) => {
            result.source_mode = Some(record.source_mode);
            result.revision = record.revision;
            result.left_out = LeftOut {
                unresolved: record.unresolved,
                bootstrap_inputs: record.bootstrap_inputs,
                omitted_settings: record.omitted_settings,
            };
            let files: Vec<_> = files
                .iter()
                .map(|(name, text)| (name, text.as_bytes()))
                .collect();
            let placed = place(
                output,
                &files,
                &result.left_out.unresolved,
                &mut diagnostics,
            );
            if let Some(read) = placed {
                result.written = true;
                result.valid = read.bundle.is_some();
                result.bundle = BundleRecord::of(&read);
            }
        }
        Err(Refused {
            diagnostic,
            refusal,
        }) => {
            diagnostics.push(diagnostic.into());
            result.refusal = refusal;
        }
    }
    report::finish_report(
        io,
        Format::of(invocation),
        invocation.command.name,
        &result,
        &diagnostics,
        human,
    )
}

type NamedFiles = Vec<(FileName, String)>;

async fn request(
    client: &AdminClient,
    template: bool,
) -> Result<(ExportRecord, NamedFiles), Refused> {
    change::require_operation(client, OPERATION_EXPORT).await?;
    let body = json!({ "template": template });
    let reply = change::post(client, EXPORTS_PATH, &[], &body).await?;
    if reply.status != 200 {
        return Err(Refused::of(&reply));
    }
    Ok(
        read_answer(reply.body.as_deref().unwrap_or_default())
            .ok_or(Code::ChangeResponseInvalid)?,
    )
}

/// The export an answer is, with its files apart: everything else in it may
/// be shown, and has to be safe to show.
fn read_answer(body: &[u8]) -> Option<(ExportRecord, NamedFiles)> {
    let mut answer: Value = serde_json::from_slice(body).ok()?;
    let files = answer.get_mut("files")?.take();
    answer["files"] = json!({});
    if !is_safe_value(&answer) {
        return None;
    }
    let record: ExportRecord = serde_json::from_value(answer).ok()?;
    let files = files
        .as_object()?
        .iter()
        .map(|(name, text)| Some((FileName::parse(name)?, text.as_str()?.to_owned())))
        .collect::<Option<NamedFiles>>()?;
    let known = record
        .unresolved
        .iter()
        .all(|value| UnresolvedReason::parse(&value.reason).is_some());
    let has_manifest = files
        .iter()
        .any(|(name, _)| name.as_str() == MANIFEST_FILE_NAME);
    (known && has_manifest).then_some((record, files))
}

/// Writes an exported bundle and reports what the reader refuses in it, less
/// the values a template leaves out on purpose.
pub(crate) fn place(
    (position, directory): (usize, &OsStr),
    files: &[(&FileName, &[u8])],
    unresolved: &[UnresolvedRecord],
    diagnostics: &mut Vec<ReportDiagnostic>,
) -> Option<validate::BundleRead> {
    let read = match output::write_unfinished_bundle(Path::new(directory), files) {
        Ok(read) => read,
        Err(error) => {
            diagnostics.push(Diagnostic::at(error.code(), position).into());
            return None;
        }
    };
    let intended = |issue: &bundle::BundleDiagnostic| {
        issue.code == bundle::Code::Unresolved
            && unresolved.iter().any(|value| {
                value.reason == UnresolvedReason::TemplateValue.as_str()
                    && value.pointer == issue.pointer.to_string()
            })
    };
    diagnostics.extend(
        read.diagnostics
            .iter()
            .filter(|issue| !intended(issue))
            .cloned()
            .map(ReportDiagnostic::from),
    );
    Some(read)
}

fn human(result: &ExportResult, out: &mut dyn Write) -> io::Result<()> {
    change::write_refusal(result.refusal.as_ref(), out)?;
    if !result.written {
        return writeln!(out, "nothing exported");
    }
    let title = result
        .bundle
        .as_ref()
        .map_or_else(|| "bundle".to_owned(), BundleRecord::title);
    write!(
        out,
        "{title}: exported from {} mode",
        result.source_mode.as_deref().unwrap_or("an unknown")
    )?;
    if let Some(revision) = &result.revision {
        write!(out, ", revision {revision}")?;
    }
    writeln!(out, ", written to the --output directory")?;
    write_left_out(&result.left_out, out)
}

pub(crate) fn write_left_out(left_out: &LeftOut, out: &mut dyn Write) -> io::Result<()> {
    if !left_out.unresolved.is_empty() {
        writeln!(out, "to fill in before the bundle can be used:")?;
        for value in &left_out.unresolved {
            writeln!(out, "  {}  {}", value.pointer, value.reason)?;
        }
    }
    for (label, names) in [
        ("host inputs, to set beside it", &left_out.bootstrap_inputs),
        ("settings no bundle holds", &left_out.omitted_settings),
    ] {
        if !names.is_empty() {
            writeln!(out, "{label}: {}", names.join(", "))?;
        }
    }
    Ok(())
}
