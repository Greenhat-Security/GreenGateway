//! `ggctl init --profile PROFILE --output DIR [--answers FILE]
//! [--format human|json]`, and with `--web` in place of `--answers` the
//! first-run wizard (issue #242 PR 6; ADR-0008, "Initialization
//! profiles" and "Bootstrap model").
//!
//! The bundle comes from `gateway_config::bundle::init`, the generator
//! `gateway-config`'s tests hold to the production validators, and is
//! written by [`output::write_new_bundle`]: into a new staging directory,
//! read back with the bundle reader and those validators, and only then
//! renamed into place. Without `--answers`
//! the defaults are used; `ggctl` never prompts. The answers file is read
//! like a trust anchor (a regular file of at most 64 KiB that no other
//! account can change on Unix), because it decides which issuer the operator
//! role trusts. Nothing written holds a secret, nothing is started or
//! deployed, and no network request is made. The browser wizard
//! (`init --web`, [`web`]) only takes the answers another way: it listens on
//! loopback and makes no request either.

mod web;

use std::{
    io::{self, Write},
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

use gateway_config::bundle::{
    init::{self, Answers, AnswersSyntax},
    Profile,
};
use serde::Serialize;

use crate::{
    cli::Invocation,
    credential::{self, FilePermissions, FileProblem},
    diagnostic::{Code, Diagnostic, Exit},
    output::{self, WriteError},
    report::{self, Format, Io, ReportDiagnostic},
    validate::{self, BundleRecord},
};

const HINT_PROFILE: &str = "give --profile production, migration or development, or --web";
const HINT_CODE_FILE: &str = "--code-file is for the setup code of --web";

/// The `init` result.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct InitResult {
    /// The bundle is at the `--output` directory.
    created: bool,
    /// Absent when the wizard ended before a profile was chosen.
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<&'static str>,
    /// Present once the answers were read.
    #[serde(skip_serializing_if = "Option::is_none")]
    topology: Option<&'static str>,
    /// Whether the policy holds the generated operator role.
    #[serde(skip_serializing_if = "Option::is_none")]
    operator: Option<bool>,
    /// The bundle as the reader read it back, once it was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle: Option<BundleRecord>,
}

pub(crate) fn run(invocation: &Invocation, io: &mut Io<'_>) -> Exit {
    let Some((output_position, output)) = invocation.value("--output") else {
        return report::error(io, Diagnostic::new(Code::MissingArgument));
    };
    // The parser accepted only a profile name.
    let profile = invocation.text("--profile").and_then(|(_, given)| {
        Profile::ALL
            .iter()
            .copied()
            .find(|candidate| candidate.as_str() == given)
    });
    let (result, diagnostics) = if invocation.flag("--web").is_some() {
        if let Some((position, _)) = invocation.value("--answers") {
            return report::error(io, Diagnostic::at(Code::ConflictingOptions, position));
        }
        let code_file = invocation
            .value("--code-file")
            .map(|(position, path)| (position, Path::new(path)));
        match wizard(profile, Path::new(output), output_position, code_file, io) {
            Ok(created) => created,
            Err(diagnostic) => (InitResult::default(), vec![diagnostic.into()]),
        }
    } else {
        if let Some((position, _)) = invocation.value("--code-file") {
            return report::error(
                io,
                Diagnostic::at(Code::ConflictingOptions, position).with_hint(HINT_CODE_FILE),
            );
        }
        let Some(profile) = profile else {
            return report::error(
                io,
                Diagnostic::new(Code::MissingArgument).with_hint(HINT_PROFILE),
            );
        };
        let mut diagnostics = Vec::new();
        let answers = match invocation.value("--answers") {
            None => Some(Answers::default()),
            Some((position, path)) => read_answers(Path::new(path), position, &mut diagnostics),
        };
        match answers {
            Some(answers) => create(profile, &answers, Path::new(output), output_position),
            None => (
                InitResult {
                    profile: Some(profile.as_str()),
                    ..InitResult::default()
                },
                diagnostics,
            ),
        }
    };
    report::finish_report(
        io,
        Format::of(invocation),
        "init",
        &result,
        &diagnostics,
        human,
    )
}

/// Writes the bundle for `profile` and `answers`.
fn create(
    profile: Profile,
    answers: &Answers,
    output: &Path,
    output_position: usize,
) -> (InitResult, Vec<ReportDiagnostic>) {
    let mut result = InitResult {
        created: false,
        profile: Some(profile.as_str()),
        topology: Some(answers.topology().as_str()),
        operator: Some(answers.operator().is_some()),
        bundle: None,
    };
    let mut diagnostics = Vec::new();
    match output::write_new_bundle(output, &init::scaffold(profile, answers)) {
        Ok(read) => {
            result.created = true;
            result.bundle = BundleRecord::of(&read);
        }
        Err(error) => {
            if let WriteError::Invalid(read) = &error {
                diagnostics.extend(validate::diagnostics(read));
            }
            diagnostics.push(Diagnostic::at(error.code(), output_position).into());
        }
    }
    (result, diagnostics)
}

/// Runs the wizard until it wrote the bundle or ended without one.
fn wizard(
    profile: Option<Profile>,
    output: &Path,
    output_position: usize,
    code_file: Option<(usize, &Path)>,
    io: &mut Io<'_>,
) -> Result<(InitResult, Vec<ReportDiagnostic>), Diagnostic> {
    // Found out now, not after the form was filled in.
    output::check_destination(output)
        .map_err(|error| Diagnostic::at(error.code(), output_position))?;
    let created = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&created);
    let destination = output.to_owned();
    let write = Box::new(move |profile, answers: &Answers| {
        let made = create(profile, answers, &destination, output_position);
        let written = made.0.created;
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(made);
        written
    });
    let end = web::run(profile.unwrap_or(Profile::Production), code_file, write, io)?;
    let made = created
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    match (end, made) {
        (_, Some(made)) => Ok(made),
        (web::End::Refused(code), None) => Err(Diagnostic::new(code)),
        (web::End::Finished | web::End::NotWritten, None) => {
            Err(Diagnostic::new(Code::WizardUnavailable))
        }
    }
}

fn human(result: &InitResult, out: &mut dyn Write) -> io::Result<()> {
    let Some(bundle) = result.bundle.as_ref().filter(|_| result.created) else {
        return writeln!(out, "init: no bundle was written");
    };
    writeln!(
        out,
        "created {}, {} topology",
        bundle.title(),
        result.topology.unwrap_or_default()
    )?;
    bundle.write_details(out)?;
    if result.operator == Some(true) {
        writeln!(
            out,
            "  operator role  bound to the answers' issuer: admin:config:read, admin:status:read"
        )?;
    }
    writeln!(
        out,
        "next: review the files, then run `ggctl validate --strict` on the --output directory"
    )
}

/// Reads the answers file the argument at `argument` names; diagnostics are
/// located by that argument, because a path is never echoed.
fn read_answers(
    path: &Path,
    argument: usize,
    diagnostics: &mut Vec<ReportDiagnostic>,
) -> Option<Answers> {
    let bytes = match credential::read_regular_file(
        path,
        init::MAX_ANSWERS_BYTES,
        FilePermissions::TrustAnchor,
    ) {
        Ok(bytes) => bytes,
        Err(problem) => {
            let code = match problem {
                FileProblem::Unreadable => Code::AnswersUnreadable,
                FileProblem::NotRegularFile => Code::AnswersNotRegularFile,
                FileProblem::TooLarge => Code::AnswersTooLarge,
                FileProblem::UnsafePermissions => Code::AnswersUnsafePermissions,
            };
            diagnostics.push(Diagnostic::at(code, argument).into());
            return None;
        }
    };
    let syntax = if path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
    {
        AnswersSyntax::Json
    } else {
        AnswersSyntax::Yaml
    };
    match init::read_answers(&bytes, syntax) {
        Ok(answers) => Some(answers),
        Err(found) => {
            diagnostics.extend(
                found
                    .into_iter()
                    .map(|diagnostic| ReportDiagnostic::Document {
                        argument,
                        diagnostic,
                    }),
            );
            None
        }
    }
}

#[cfg(test)]
mod tests;
