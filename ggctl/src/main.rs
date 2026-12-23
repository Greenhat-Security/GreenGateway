//! `ggctl`, the GreenGateway operator CLI (issue #242, ADR-0008).
//!
//! A separate binary: the `gateway` server keeps its name, its no-argument
//! startup and its one-shot commands. It provides the command table, the
//! output contract (human, `--format json` reports, SARIF for `validate` and
//! `diff`), the stable exit codes, shell completion and manual pages, secure
//! bearer-token input, the version handshake with a running gateway, offline
//! bundle validation, pinning, diagnosis and semantic diff with the gateway's
//! own bundle reader and diff engine, the same offline validation, diagnosis
//! and diff of an environment file with the gateway's own configuration
//! compiler (`gateway-config`), the offline commands over a standalone
//! revision ledger (`ggctl ledger`), offline backups of a standalone state
//! directory and their restore (`ggctl backup`), the commands that plan, record,
//! read and export a running gateway's configuration (`ggctl plan`), the policy commands, which
//! ask a gateway's own validator and evaluator (`ggctl policy`), and offline
//! evidence package verification (`ggctl evidence verify`).
//!
//! `ggctl` reads no configuration file of its own and no environment
//! variable, reads only the files its arguments name, never accepts a secret
//! as an argument, and makes no network request unless a command is given
//! `--server`. `ggctl init --web` listens on loopback and connects to
//! nothing. The command reference is `docs/ggctl.md`.

mod backup;
mod change;
mod cli;
mod compare;
mod completion;
mod convert;
mod credential;
mod deploy;
mod diagnostic;
mod diff;
mod doctor;
mod env;
mod evidence;
mod export;
mod help;
mod init;
mod input;
mod ledger;
mod man;
mod mcp_config;
mod output;
mod pin;
mod policy;
mod remote;
mod report;
mod sarif;
mod schema;
mod validate;
mod version;

use std::{ffi::OsString, io::IsTerminal, process::ExitCode};

use cli::Parsed;
use diagnostic::Exit;
use report::Io;

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let stdin = std::io::stdin();
    let stdin_is_terminal = stdin.is_terminal();
    let mut stdin = stdin.lock();
    let mut stdout = std::io::stdout().lock();
    let stderr = std::io::stderr();
    let stderr_is_terminal = stderr.is_terminal();
    let mut stderr = stderr.lock();
    let mut io = Io {
        stdout: &mut stdout,
        stderr: &mut stderr,
        stdin: &mut stdin,
        stdin_is_terminal,
        stderr_is_terminal,
    };
    let exit = run(&arguments, &mut io);
    let _ = io.stdout.flush();
    ExitCode::from(exit.code())
}

/// Parses and runs one command line.
fn run(arguments: &[OsString], io: &mut Io<'_>) -> Exit {
    match cli::parse(arguments) {
        Err(diagnostic) => report::error(io, diagnostic),
        Ok(Parsed::Help(topic)) => report::artifact(io, &help::text(topic)),
        Ok(Parsed::Manual(topic)) => report::artifact(io, &man::page(topic)),
        Ok(Parsed::Version) => {
            report::artifact(io, concat!("ggctl ", env!("CARGO_PKG_VERSION"), "\n"))
        }
        Ok(Parsed::Run(invocation)) => (invocation.command.run)(&invocation, io),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::tests::Captured;

    fn run_words(words: &[&str]) -> (Exit, Captured) {
        let arguments: Vec<OsString> = words.iter().map(OsString::from).collect();
        let mut captured = Captured::default();
        let exit = captured.run(b"", false, |io| run(&arguments, io));
        (exit, captured)
    }

    #[test]
    fn usage_errors_exit_2_on_standard_error_with_no_report() {
        for words in [
            &[][..],
            &["frobnicate"],
            &["version", "--format", "json", "--bogus"],
            &["db"],
        ] {
            let (exit, captured) = run_words(words);
            assert_eq!(exit, Exit::Usage, "{words:?}");
            assert!(captured.stdout().is_empty(), "{words:?}");
            assert!(
                captured.stderr().starts_with("ggctl: error: usage."),
                "{words:?}"
            );
        }
    }

    #[test]
    fn help_and_the_version_flag_write_to_standard_output() {
        let (exit, captured) = run_words(&["--version"]);
        assert_eq!(exit, Exit::Success);
        assert_eq!(
            captured.stdout(),
            format!("ggctl {}\n", env!("CARGO_PKG_VERSION"))
        );
        for words in [
            &["help"][..],
            &["--help"],
            &["help", "schema"],
            &["schema", "-h"],
        ] {
            let (exit, captured) = run_words(words);
            assert_eq!(exit, Exit::Success, "{words:?}");
            assert!(captured.stdout().contains("Usage: ggctl"), "{words:?}");
            assert!(captured.stderr().is_empty());
        }
        for (words, title) in [
            (&["help", "--man"][..], "\n.TH GGCTL 1 "),
            (&["help", "--man", "schema"], "\n.TH GGCTL\\-SCHEMA 1 "),
        ] {
            let (exit, captured) = run_words(words);
            assert_eq!(exit, Exit::Success, "{words:?}");
            assert!(captured.stdout().contains(title), "{words:?}");
            assert!(captured.stderr().is_empty());
        }
    }

    #[test]
    fn schema_prints_the_published_document_or_lists_them() {
        let (exit, captured) = run_words(&["schema", "GatewayCapabilities"]);
        assert_eq!(exit, Exit::Success);
        let schema: serde_json::Value = serde_json::from_str(captured.stdout()).expect("JSON");
        assert_eq!(
            schema["$id"],
            "https://greengateway.dev/schemas/gateway-capabilities.v1alpha1.schema.json"
        );
        assert!(!captured.stdout().contains('\r'));

        let (exit, captured) = run_words(&["schema"]);
        assert_eq!(exit, Exit::Success);
        assert_eq!(
            captured.stdout(),
            "greengateway.dev/v1alpha1  GatewayBundle\n\
             greengateway.dev/v1alpha1  GatewayDeployment\n\
             greengateway.dev/v1alpha1  GatewayInitAnswers\n\
             greengateway.dev/v1alpha1  GatewayCapabilities\n\
             greengateway.dev/v1alpha1  GgctlReport\n\
             greengateway.dev/v1alpha1  GatewayBackup\n\
             greengateway.dev/v1alpha1  McpClientConfigs\n"
        );

        let (exit, captured) = run_words(&[
            "schema",
            "GatewayBundle",
            "--api-version",
            "greengateway.dev/v1",
        ]);
        assert_eq!(exit, Exit::Invalid);
        assert!(captured.stdout().is_empty());
        assert!(captured.stderr().contains("schema.unsupported_api_version"));

        let (exit, captured) = run_words(&["schema", "GatewayBundle", "--format", "json"]);
        assert_eq!(exit, Exit::Usage);
        assert!(captured.stderr().contains("usage.format_unsupported"));

        let (exit, captured) = run_words(&[
            "schema",
            "--api-version",
            "greengateway.dev/v9",
            "--format",
            "json",
        ]);
        assert_eq!(exit, Exit::Invalid);
        let report: serde_json::Value = serde_json::from_str(captured.stdout()).expect("JSON");
        assert_eq!(report["result"]["schemas"], serde_json::json!([]));
        assert_eq!(
            report["diagnostics"][0]["code"],
            "schema.unsupported_api_version"
        );
    }

    #[test]
    fn completion_writes_the_requested_script() {
        for (shell, marker) in [
            ("bash", "complete -F _ggctl ggctl"),
            ("zsh", "#compdef ggctl"),
            ("fish", "complete -c ggctl"),
            ("powershell", "Register-ArgumentCompleter"),
        ] {
            let (exit, captured) = run_words(&["completion", shell]);
            assert_eq!(exit, Exit::Success);
            assert!(captured.stdout().contains(marker), "{shell}");
        }
    }

    /// The source files of the commands that take no remote option, except
    /// `evidence verify`, which has its own scan. The shared helpers
    /// (`report.rs`, `diagnostic.rs`, `input.rs`, `output.rs`, `sarif.rs`,
    /// `cli.rs`) name the remote error codes and `std::process`
    /// legitimately and are not scanned; the scan is per file and does not
    /// follow calls. A new non-test submodule of an offline command must be
    /// added here, or it is not scanned.
    const OFFLINE_MODULES: &[(&str, &str)] = &[
        ("validate.rs", include_str!("validate.rs")),
        ("doctor.rs", include_str!("doctor.rs")),
        (
            "doctor/environment.rs",
            include_str!("doctor/environment.rs"),
        ),
        ("doctor/state.rs", include_str!("doctor/state.rs")),
        ("diff.rs", include_str!("diff.rs")),
        ("init.rs", include_str!("init.rs")),
        ("env.rs", include_str!("env.rs")),
        ("convert.rs", include_str!("convert.rs")),
        ("pin.rs", include_str!("pin.rs")),
        ("ledger.rs", include_str!("ledger.rs")),
        ("backup.rs", include_str!("backup.rs")),
        ("schema.rs", include_str!("schema.rs")),
        ("completion.rs", include_str!("completion.rs")),
        ("help.rs", include_str!("help.rs")),
        ("man.rs", include_str!("man.rs")),
    ];

    /// The commands those modules implement.
    const OFFLINE_COMMANDS: &[&str] = &[
        "init",
        "validate",
        "pin",
        "convert",
        "doctor",
        "ledger seed",
        "ledger verify",
        "ledger rollback",
        "backup create",
        "backup verify",
        "backup restore",
        "schema",
        "completion",
        "help",
    ];

    /// The first network capability or remote-client name `source` names,
    /// comments included. The client crate's name is assembled, so that no
    /// file but the remote client names it (scripts/check-egress-only.sh).
    /// The modules that reach the network (`policy` and `version` through
    /// `--server`, `credential`) are matched by path, since a bare `policy`
    /// names policy documents. This is a tripwire, not a proof: a grouped
    /// import such as `use crate::{cli, policy}` gets past it.
    fn network_capability(source: &str) -> Option<&'static str> {
        [
            "crate::change",
            "crate::compare",
            "crate::policy",
            "crate::version",
            "crate::credential",
            "super::change",
            "super::compare",
            "super::policy",
            "super::version",
            "super::credential",
            "remote",
            concat!("req", "west"),
            "tokio",
            "hyper",
            "std::net",
            "TcpStream",
            "TcpListener",
            "UdpSocket",
            "UnixStream",
            "to_socket_addrs",
            "lookup_host",
            "std::process",
            "Command::",
            "mcp_config",
            "AdminClient",
            "handshake",
            "block_on",
        ]
        .into_iter()
        .find(|name| source.contains(name))
    }

    #[test]
    fn the_offline_commands_name_no_network_capability() {
        assert_eq!(network_capability("use crate::remote;"), Some("remote"));
        assert_eq!(
            network_capability("crate::version::run(words)"),
            Some("crate::version")
        );
        for (file, source) in OFFLINE_MODULES {
            if let Some(name) = network_capability(source) {
                panic!("{file} names `{name}`; an offline command must make no network request");
            }
        }
        for name in OFFLINE_COMMANDS {
            let command = crate::cli::COMMANDS
                .iter()
                .find(|command| command.name == *name)
                .unwrap_or_else(|| panic!("{name} is a command"));
            for option in command.options {
                assert!(
                    option.name != "--server"
                        && !crate::remote::REMOTE_OPTIONS.contains(&option.name),
                    "{name} takes the remote option {}",
                    option.name
                );
            }
        }
    }
}
