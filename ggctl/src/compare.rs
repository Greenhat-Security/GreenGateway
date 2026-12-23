//! `ggctl diff BUNDLE --server URL [--check] [--format human|json]` (issue
//! #242; ADR-0008, "Command tree"): whether a running gateway is configured
//! with what BUNDLE says.
//!
//! The gateway compares BUNDLE with its ledger's desired revision, or the
//! bundle mounted at its start. It makes the diff `ggctl diff --against` makes
//! from the same documents and keeps nothing. Its answer is repeated only when
//! it is exactly the record `gateway-config` defines. Without `--server` the
//! command is `crate::diff`, which makes no network request.

use gateway_config::{
    capabilities::OPERATION_COMPARE,
    revisions::report::{ComparisonRecord, ServedBundleRecord},
};
use serde::Serialize;
use serde_json::{json, Value};

use crate::{
    change::{self, Refusal, Refused},
    cli::Invocation,
    diagnostic::{Code, Diagnostic, Exit},
    remote::{self, AdminClient, RemoteArguments},
    report::{self, Format, Io},
    validate::{self, BundleRecord},
};

/// The `diff --server` result.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerDiffResult {
    valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle: Option<BundleRecord>,
    /// What the gateway is configured with, the base.
    #[serde(skip_serializing_if = "Option::is_none")]
    server: Option<ServerRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diff: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal: Option<Refusal>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerRecord {
    source_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<String>,
    #[serde(flatten)]
    bundle: ServedBundleRecord,
}

/// `ggctl diff`, with or without `--server`.
pub(crate) fn run(invocation: &Invocation, io: &mut Io<'_>) -> Exit {
    match RemoteArguments::from_invocation(invocation) {
        Ok(Some(remote)) => against_server(invocation, remote, io),
        Ok(None) => crate::diff::run(invocation, io),
        Err(diagnostic) => report::error(io, diagnostic),
    }
}

fn against_server(invocation: &Invocation, remote: RemoteArguments, io: &mut Io<'_>) -> Exit {
    // An environment file has no bundle to send, another base excludes this
    // one, and SARIF is written from a diff made here.
    let sarif = (Format::of(invocation) == Format::Sarif)
        .then(|| invocation.flag("--format"))
        .flatten();
    let excluded = ["--env", "--against", "--against-env"]
        .into_iter()
        .filter_map(|option| invocation.flag(option))
        .chain(sarif)
        .min();
    if let Some(position) = excluded {
        return report::error(io, Diagnostic::at(Code::ConflictingOptions, position));
    }
    let Some((_, path)) = invocation.positional(0) else {
        return report::error(io, Diagnostic::new(Code::MissingArgument));
    };
    // Strictly, as the gateway will.
    let read = validate::read_path(path.as_ref(), true);
    let mut diagnostics = validate::diagnostics(&read);
    let mut result = ServerDiffResult {
        bundle: BundleRecord::of(&read),
        ..ServerDiffResult::default()
    };
    if let Some(files) = read.bundle.as_ref().and_then(change::files) {
        let compared = change::connect(remote, io)
            .and_then(|client| Ok(remote::block_on(compare(&client, &files))?))
            .and_then(|compared| compared);
        match compared {
            Ok(record) => {
                let changed = record.diff["changed"] != json!(false);
                if let (true, Some(position)) = (changed, invocation.flag("--check")) {
                    diagnostics.push(Diagnostic::at(Code::DriftFound, position).into());
                }
                result.valid = true;
                result.server = Some(ServerRecord {
                    source_mode: record.source_mode,
                    revision: record.revision,
                    bundle: record.base,
                });
                result.diff = Some(record.diff);
            }
            Err(Refused {
                diagnostic,
                refusal,
            }) => {
                diagnostics.push(diagnostic.into());
                result.refusal = refusal;
            }
        }
    }
    report::finish_report(
        io,
        Format::of(invocation),
        "diff",
        &result,
        &diagnostics,
        |result, out| {
            change::write_refusal(result.refusal.as_ref(), out)?;
            match &result.diff {
                Some(diff) => change::write_diff(diff, out),
                None => writeln!(out, "not compared"),
            }
        },
    )
}

async fn compare(client: &AdminClient, files: &Value) -> Result<ComparisonRecord, Refused> {
    change::require_operation(client, OPERATION_COMPARE).await?;
    let reply = change::post(
        client,
        "/config/comparisons",
        &[],
        &json!({ "files": files }),
    )
    .await?;
    if reply.status != 200 {
        return Err(Refused::of(&reply));
    }
    change::answer(&reply)
}
