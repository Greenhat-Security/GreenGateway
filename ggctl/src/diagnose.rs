//! `ggctl doctor --server URL --network` (issue #242; ADR-0008, "Doctor"):
//! whether a running gateway can reach what it is configured with.
//!
//! The gateway makes every request itself, to its own configured targets,
//! under its own egress policy. `ggctl` chooses nothing but the gateway, and
//! `--network` says that the operator means it. Without either the command is
//! `crate::doctor`, which makes no network request.

use std::io::{self, Write};

use gateway_config::{
    capabilities::OPERATION_DIAGNOSE,
    revisions::report::{DiagnosticRecord, DiagnosticsRecord},
};
use serde::Serialize;
use serde_json::json;

use crate::{
    change::{self, Refusal, Refused},
    cli::Invocation,
    diagnostic::{Code, Diagnostic, Exit},
    remote::{self, AdminClient, RemoteArguments},
    report::{self, Format, Io},
};

const HINT_NETWORK: &str =
    "name the gateway with --server and allow its network checks with --network";

/// The `doctor --server` result.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct NetworkResult {
    network_checks: Vec<DiagnosticRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal: Option<Refusal>,
}

/// `ggctl doctor`, with or without `--server`.
pub(crate) fn run(invocation: &Invocation, io: &mut Io<'_>) -> Exit {
    let network = invocation.flag("--network");
    let remote = match RemoteArguments::from_invocation(invocation) {
        Ok(remote) => remote,
        Err(diagnostic) => return report::error(io, diagnostic),
    };
    match (remote, network) {
        (None, None) => crate::doctor::run(invocation, io),
        (Some(remote), Some(_)) => on_server(invocation, remote, io),
        (None, Some(position)) => report::error(
            io,
            Diagnostic::at(Code::OptionRequiresServer, position).with_hint(HINT_NETWORK),
        ),
        (Some(_), None) => report::error(
            io,
            Diagnostic::new(Code::MissingOption).with_hint(HINT_NETWORK),
        ),
    }
}

fn on_server(invocation: &Invocation, remote: RemoteArguments, io: &mut Io<'_>) -> Exit {
    // Each of these is checked here, offline, in a run of its own.
    let offline = ["--env", "--state-dir"]
        .into_iter()
        .filter_map(|option| invocation.flag(option))
        .chain(invocation.positional(0).map(|(position, _)| position))
        .min();
    if let Some(position) = offline {
        return report::error(io, Diagnostic::at(Code::ConflictingOptions, position));
    }
    let mut result = NetworkResult::default();
    let mut diagnostics = Vec::new();
    let checked = change::connect(remote, io)
        .and_then(|client| Ok(remote::block_on(diagnose(&client))?))
        .and_then(|checked| checked);
    match checked {
        Ok(record) => {
            if record.checks.iter().any(|check| check.status == "fail") {
                diagnostics.push(Diagnostic::new(Code::RequiredCheckFailed));
            }
            result.network_checks = record.checks;
        }
        Err(Refused {
            diagnostic,
            refusal,
        }) => {
            diagnostics.push(diagnostic);
            result.refusal = refusal;
        }
    }
    report::finish(
        io,
        Format::of(invocation),
        "doctor",
        &result,
        &diagnostics,
        human,
    )
}

async fn diagnose(client: &AdminClient) -> Result<DiagnosticsRecord, Refused> {
    change::require_operation(client, OPERATION_DIAGNOSE).await?;
    let reply = change::post(client, "/diagnostics", &[], &json!({})).await?;
    if reply.status != 200 {
        return Err(Refused::of(&reply));
    }
    change::answer(&reply)
}

fn human(result: &NetworkResult, out: &mut dyn Write) -> io::Result<()> {
    change::write_refusal(result.refusal.as_ref(), out)?;
    if result.network_checks.is_empty() {
        return writeln!(out, "not checked");
    }
    writeln!(out, "gateway: network checks")?;
    let width = |text: fn(&DiagnosticRecord) -> usize| {
        result.network_checks.iter().map(text).max().unwrap_or(0)
    };
    let ids = width(|check| check.id.len());
    let targets = width(|check| check.target.as_ref().map_or(1, String::len));
    for check in &result.network_checks {
        writeln!(
            out,
            "  {:<7}  {:<ids$}  {:<targets$}  {}",
            check.status,
            check.id,
            check.target.as_deref().unwrap_or("-"),
            check.reason
        )?;
    }
    Ok(())
}
