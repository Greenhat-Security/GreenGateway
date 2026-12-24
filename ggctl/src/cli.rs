//! The command table and the argument parser.
//!
//! One static table defines every command, argument and option. Help text
//! (`help.rs`), manual pages (`man.rs`) and shell completion
//! (`completion.rs`) are generated from it, and the parser accepts exactly
//! what it lists, so the four cannot drift. A command family (`ggctl ledger`,
//! `ggctl backup`, `ggctl policy`) is a name whose commands are listed in the
//! table under their full names (`ledger seed`, `backup create`).
//!
//! Before anything else the parser refuses any argument that looks like a
//! secret-carrying or verification-disabling option, wherever it appears, so
//! a token typed as `--token=...` is refused rather than parsed, echoed or
//! reported back. Diagnostics name argument positions, never spellings.

use std::ffi::{OsStr, OsString};

use crate::{
    diagnostic::{Code, Diagnostic, Exit},
    report::Io,
};

/// What an argument or option value holds; completion uses it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ValueKind {
    /// A local path: a file for an option; for an argument, the bundle
    /// directory (`BUNDLE`) or a backup archive.
    Path,
    /// A local file read as one document.
    File,
    /// A URL.
    Url,
    /// A whole number of seconds.
    Seconds,
    /// A whole number.
    Number,
    /// A document version string, an identifier, an ETag or a server entry name.
    Text,
    /// One of a fixed set of words.
    Choice(&'static [&'static str]),
}

#[derive(Debug)]
pub(crate) struct OptionSpec {
    pub(crate) name: &'static str,
    /// The placeholder and kind of the option's value; `None` for a flag.
    pub(crate) value: Option<(&'static str, ValueKind)>,
    /// The option may be given more than once, and every value is kept in
    /// order. Any other option given twice is a usage error.
    pub(crate) repeatable: bool,
    pub(crate) help: &'static str,
}

#[derive(Debug)]
pub(crate) struct ArgumentSpec {
    pub(crate) name: &'static str,
    pub(crate) kind: ValueKind,
    pub(crate) required: bool,
    pub(crate) help: &'static str,
}

pub(crate) struct CommandSpec {
    pub(crate) name: &'static str,
    pub(crate) summary: &'static str,
    pub(crate) description: &'static [&'static str],
    pub(crate) arguments: &'static [ArgumentSpec],
    pub(crate) options: &'static [OptionSpec],
    pub(crate) run: fn(&Invocation, &mut Io<'_>) -> Exit,
}

impl std::fmt::Debug for CommandSpec {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CommandSpec")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl CommandSpec {
    /// How many words the command's name is: two for a family's command.
    pub(crate) fn words(&self) -> usize {
        self.name.split(' ').count()
    }

    /// The family the command belongs to, if any.
    pub(crate) fn family(&self) -> Option<&'static FamilySpec> {
        let (family, _) = self.name.split_once(' ')?;
        FAMILIES.iter().find(|spec| spec.name == family)
    }
}

/// A family of commands under one name.
#[derive(Debug)]
pub(crate) struct FamilySpec {
    pub(crate) name: &'static str,
    pub(crate) summary: &'static str,
    pub(crate) description: &'static [&'static str],
    /// The second word of each of its commands, in table order.
    pub(crate) commands: &'static [&'static str],
    /// Fixed guidance for a command line that names the family alone.
    pub(crate) hint: &'static str,
}

impl FamilySpec {
    /// The family's commands, in table order.
    pub(crate) fn members(&self) -> impl Iterator<Item = &'static CommandSpec> + '_ {
        COMMANDS.iter().filter(move |command| {
            command
                .family()
                .is_some_and(|family| family.name == self.name)
        })
    }
}

pub(crate) const FORMAT_HUMAN: &str = "human";
pub(crate) const FORMAT_JSON: &str = "json";
pub(crate) const FORMAT_SARIF: &str = "sarif";
pub(crate) const FORMAT_JUNIT: &str = "junit";

pub(crate) const SHELLS: &[&str] = &["bash", "zsh", "fish", "powershell"];
pub(crate) const SCHEMA_KINDS: &[&str] = &[
    gateway_config::documents::BUNDLE_KIND,
    gateway_config::documents::DEPLOYMENT_KIND,
    gateway_config::documents::INIT_ANSWERS_KIND,
    gateway_config::documents::CAPABILITIES_KIND,
    gateway_config::documents::REPORT_KIND,
    gateway_config::documents::BACKUP_KIND,
    gateway_config::documents::MCP_CLIENT_CONFIGS_KIND,
];
/// The deployment profiles, as `gateway_config::bundle::Profile` names them.
pub(crate) const PROFILES: &[&str] = &["production", "migration", "development"];
/// The MCP clients, as `gateway_config::mcp_client_configs::ClientKind` names them.
pub(crate) const MCP_CLIENTS: &[&str] = &["generic", "claude-desktop", "cursor", "vscode"];
/// How a template's client authenticates, as
/// `gateway_config::mcp_client_configs::Auth` names it.
pub(crate) const MCP_AUTHS: &[&str] = &["oauth", "token"];
/// Every risk code, as `gateway_config::semantic_diff::RiskCode` names them.
pub(crate) const RISK_CODES: &[&str] = &[
    "risk.admin_access_path_removed",
    "risk.audit_durability_reduced",
    "risk.auth_disabled",
    "risk.auth_observe_only",
    "risk.auth_trust_changed",
    "risk.cookie_or_csrf_weakened",
    "risk.cors_broadened",
    "risk.credential_binding_changed",
    "risk.data_exposure_increased",
    "risk.egress_broadened",
    "risk.evidence_not_required",
    "risk.exemptions_broadened",
    "risk.limits_loosened",
    "risk.listener_exposed",
    "risk.plaintext_transport",
    "risk.policy_approval_not_required",
    "risk.policy_broadened",
    "risk.policy_default_allow",
    "risk.policy_tests_not_required",
    "risk.private_egress_allowed",
    "risk.profile_changed",
    "risk.public_origin_changed",
    "risk.routing_changed",
    "risk.shadow_enabled",
    "risk.storage_changed",
    "risk.tls_weakened",
    "risk.tool_surface_broadened",
    "risk.trusted_proxies_changed",
    "risk.unknown_impact",
];
#[cfg(test)]
const COMMAND_NAMES: &[&str] = &[
    "version",
    "schema",
    "init",
    "validate",
    "pin",
    "convert",
    "doctor",
    "diff",
    "plan",
    "apply",
    "status",
    "history",
    "export",
    "rollback",
    "ledger seed",
    "ledger verify",
    "ledger rollback",
    "backup create",
    "backup verify",
    "backup restore",
    "deploy render",
    "policy lint",
    "policy test",
    "policy explain",
    "policy replay",
    "evidence verify",
    "mcp-config",
    "completion",
    "help",
];
/// What `ggctl help` describes: every command outside a family, and every
/// family.
pub(crate) const HELP_TOPICS: &[&str] = &[
    "version",
    "schema",
    "init",
    "validate",
    "pin",
    "convert",
    "doctor",
    "diff",
    "plan",
    "apply",
    "status",
    "history",
    "export",
    "rollback",
    "ledger",
    "backup",
    "deploy",
    "policy",
    "evidence",
    "mcp-config",
    "completion",
    "help",
];
const LEDGER_COMMANDS: &[&str] = &["seed", "verify", "rollback"];
const BACKUP_COMMANDS: &[&str] = &["create", "verify", "restore"];
const DEPLOY_COMMANDS: &[&str] = &["render"];
const POLICY_COMMANDS: &[&str] = &["lint", "test", "explain", "replay"];
const EVIDENCE_COMMANDS: &[&str] = &["verify"];
/// The second word of every family's commands, once each, which
/// `ggctl help FAMILY SUBCOMMAND` accepts; the family decides which of them
/// it has.
const SUBCOMMANDS: &[&str] = &[
    "seed", "verify", "rollback", "create", "restore", "render", "lint", "test", "explain",
    "replay",
];

const FORMAT: OptionSpec = OptionSpec {
    name: "--format",
    value: Some(("FORMAT", ValueKind::Choice(&[FORMAT_HUMAN, FORMAT_JSON]))),
    repeatable: false,
    help: "human (default) or json: one GgctlReport document on standard output",
};
/// `validate` and `diff` also offer SARIF (ADR-0008, "Output contract"; for
/// `diff`, an addition made with the semantic diff).
const VALIDATE_FORMAT: OptionSpec = OptionSpec {
    name: "--format",
    value: Some((
        "FORMAT",
        ValueKind::Choice(&[FORMAT_HUMAN, FORMAT_JSON, FORMAT_SARIF]),
    )),
    repeatable: false,
    help: "human (default), json (one GgctlReport document) or sarif (one SARIF 2.1.0 log) on standard output",
};
const STRICT: OptionSpec = OptionSpec {
    name: "--strict",
    value: None,
    repeatable: false,
    help:
        "refuse, rather than warn about, a bundle directory entry the manifest does not reference",
};
/// `--strict` for a command that also reads an environment file.
const STRICT_OR_ENV: OptionSpec = OptionSpec {
    name: "--strict",
    value: None,
    repeatable: false,
    help: "refuse, rather than warn about, a bundle directory entry the manifest does not \
           reference, or a key an environment file assigns twice",
};
const ENV: OptionSpec = OptionSpec {
    name: "--env",
    value: Some(("FILE", ValueKind::Path)),
    repeatable: false,
    help: "a KEY=VALUE environment file to read instead of BUNDLE: read as data, never sourced",
};
const WARNINGS_AS_ERRORS: OptionSpec = OptionSpec {
    name: "--warnings-as-errors",
    value: None,
    repeatable: false,
    help: "exit 3 when any warning is reported",
};
const AGAINST: OptionSpec = OptionSpec {
    name: "--against",
    value: Some(("BUNDLE", ValueKind::Path)),
    repeatable: false,
    help: "the bundle directory to compare with: the change is from it",
};
const AGAINST_ENV: OptionSpec = OptionSpec {
    name: "--against-env",
    value: Some(("FILE", ValueKind::Path)),
    repeatable: false,
    help: "the environment file to compare with instead of --against: the change is from it",
};
const NETWORK: OptionSpec = OptionSpec {
    name: "--network",
    value: None,
    repeatable: false,
    help: "let the gateway --server names send its network checks (required with --server)",
};
const CHECK: OptionSpec = OptionSpec {
    name: "--check",
    value: None,
    repeatable: false,
    help: "exit 4 when the two configurations differ at all",
};
const BUNDLE: ArgumentSpec = ArgumentSpec {
    name: "BUNDLE",
    kind: ValueKind::Path,
    required: true,
    help: "the bundle directory, which holds bundle.yaml",
};
/// `BUNDLE` for a command that reads an environment file with `--env`
/// instead; the command requires exactly one of the two.
const BUNDLE_OR_ENV: ArgumentSpec = ArgumentSpec {
    name: "BUNDLE",
    kind: ValueKind::Path,
    required: false,
    help: "the bundle directory, which holds bundle.yaml; give it or --env FILE",
};
/// `BUNDLE` for `doctor`, which reads an environment file with `--env` or a
/// state directory with `--state-dir` instead; it requires exactly one, or
/// `BUNDLE` beside `--state-dir`, which compares the ledger with it.
const DOCTOR_SOURCE: ArgumentSpec = ArgumentSpec {
    name: "BUNDLE",
    kind: ValueKind::Path,
    required: false,
    help: "the bundle directory, which holds bundle.yaml; give it, --env FILE or --state-dir DIR, or give it beside --state-dir to compare the ledger with it",
};
const PLAN_SOURCE: ArgumentSpec = ArgumentSpec {
    name: "BUNDLE",
    kind: ValueKind::Path,
    required: false,
    help: "the bundle directory, which holds bundle.yaml; give it or --rollback REVISION",
};
const REVISION: ArgumentSpec = ArgumentSpec {
    name: "REVISION",
    kind: ValueKind::Text,
    required: true,
    help: "the revision to roll back to: rev- and 32 lowercase hexadecimal digits, as ggctl history or ggctl ledger verify reports one",
};
const SERVER: OptionSpec = OptionSpec {
    name: "--server",
    value: Some(("URL", ValueKind::Url)),
    repeatable: false,
    help: "the admin API base, https://HOST[:PORT]/v1<ADMIN_PREFIX>; plain http only for a loopback IP literal",
};
const CA_FILE: OptionSpec = OptionSpec {
    name: "--ca-file",
    value: Some(("PATH", ValueKind::Path)),
    repeatable: false,
    help: "a PEM file of trust anchors added to the platform's for an https --server",
};
const TOKEN_STDIN: OptionSpec = OptionSpec {
    name: "--token-stdin",
    value: None,
    repeatable: false,
    help: "read the admin bearer token from standard input, which must be a pipe or file",
};
const TOKEN_FILE: OptionSpec = OptionSpec {
    name: "--token-file",
    value: Some(("PATH", ValueKind::Path)),
    repeatable: false,
    help: "read the admin bearer token from a regular file of at most 8 KiB, owner-only on Unix",
};
const TIMEOUT: OptionSpec = OptionSpec {
    name: "--timeout",
    value: Some(("SECONDS", ValueKind::Seconds)),
    repeatable: false,
    help: "the time allowed for each request, 1 to 300 seconds (default 30)",
};
const PROFILE: OptionSpec = OptionSpec {
    name: "--profile",
    value: Some(("PROFILE", ValueKind::Choice(PROFILES))),
    repeatable: false,
    help: "production, migration or development: the deployment profile the bundle declares (required without --web)",
};
const OUTPUT: OptionSpec = OptionSpec {
    name: "--output",
    value: Some(("DIR", ValueKind::Path)),
    repeatable: false,
    help: "the bundle directory to create: it must not exist, or must be an empty directory",
};
const REQUIRED_OUTPUT: OptionSpec = OptionSpec {
    name: "--output",
    value: Some(("DIR", ValueKind::Path)),
    repeatable: false,
    help: "the bundle directory to create (required): it must not exist, or must be an empty directory",
};
const TARGET: OptionSpec = OptionSpec {
    name: "--target",
    value: Some(("TARGET", ValueKind::Choice(crate::deploy::TARGETS))),
    repeatable: false,
    help: "the platform to render for (required)",
};
const RENDER_OUTPUT: OptionSpec = OptionSpec {
    name: "--output",
    value: Some(("DIR", ValueKind::Path)),
    repeatable: false,
    help: "the directory to create (required): it must not exist, or must be an empty directory",
};
const IMAGE: OptionSpec = OptionSpec {
    name: "--image",
    value: Some(("IMAGE", ValueKind::Text)),
    repeatable: false,
    help: "the gateway image to run, pinned as NAME@sha256:DIGEST; required for compose and kubernetes, refused for cloudflare, whose image is built from the repository",
};
const ANSWERS: OptionSpec = OptionSpec {
    name: "--answers",
    value: Some(("FILE", ValueKind::Path)),
    repeatable: false,
    help: "a GatewayInitAnswers document (YAML, or JSON when FILE ends in .json) to use instead of the defaults",
};
const WEB: OptionSpec = OptionSpec {
    name: "--web",
    value: None,
    repeatable: false,
    help: "answer in a browser on this machine instead of with --answers; --profile is then only what the form starts with",
};
const CODE_FILE: OptionSpec = OptionSpec {
    name: "--code-file",
    value: Some(("FILE", ValueKind::Path)),
    repeatable: false,
    help: "with --web, write the one-time setup code to this new owner-only file, not the terminal; it is removed when the wizard ends",
};
const TO: OptionSpec = OptionSpec {
    name: "--to",
    value: Some(("VERSION", ValueKind::Text)),
    repeatable: false,
    help: "the document version to convert to (required), such as greengateway.dev/v1alpha1",
};
const CONVERT_POLICY: OptionSpec = OptionSpec {
    name: "--policy",
    value: Some(("FILE", ValueKind::Path)),
    repeatable: false,
    help: "with --env, the policy document to bundle; required when the environment file sets POLICY_FILE",
};
const CONVERT_TOOLS: OptionSpec = OptionSpec {
    name: "--tools",
    value: Some(("FILE", ValueKind::Path)),
    repeatable: false,
    help: "with --env, the tools document to bundle; required when the environment file sets TOOLS_FILE",
};
const TEMPLATE: OptionSpec = OptionSpec {
    name: "--template",
    value: None,
    repeatable: false,
    help: "also leave every value that names one environment, such as an address or an issuer, to fill in",
};
const IN_PLACE: OptionSpec = OptionSpec {
    name: "--in-place",
    value: None,
    repeatable: false,
    help: "convert BUNDLE where it is instead of writing --output",
};
const CLIENT: OptionSpec = OptionSpec {
    name: "--client",
    value: Some(("CLIENT", ValueKind::Choice(MCP_CLIENTS))),
    repeatable: false,
    help:
        "generic, claude-desktop, cursor or vscode (required): the client whose template to write",
};
const AUTH: OptionSpec = OptionSpec {
    name: "--auth",
    value: Some(("AUTH", ValueKind::Choice(MCP_AUTHS))),
    repeatable: false,
    help: "oauth (default), which names only the URL, or token, which reads GREENGATEWAY_MCP_TOKEN from the client's environment",
};
const NAME: OptionSpec = OptionSpec {
    name: "--name",
    value: Some(("NAME", ValueKind::Text)),
    repeatable: false,
    help: "the server entry name: 1 to 64 ASCII letters, digits, - and _, starting with a letter or digit (default greengateway)",
};
const API_VERSION: OptionSpec = OptionSpec {
    name: "--api-version",
    value: Some(("VERSION", ValueKind::Text)),
    repeatable: false,
    help: "the document version to print (default: the newest this ggctl publishes)",
};
const MAN: OptionSpec = OptionSpec {
    name: "--man",
    value: None,
    repeatable: false,
    help: "print the same text as a manual page in man(7) roff",
};
const STATE_DIR: OptionSpec = OptionSpec {
    name: "--state-dir",
    value: Some(("DIR", ValueKind::Path)),
    repeatable: false,
    help: "the standalone state directory (required), which ggctl holds under its exclusive lock while it runs",
};
const DOCTOR_STATE_DIR: OptionSpec = OptionSpec {
    name: "--state-dir",
    value: Some(("DIR", ValueKind::Path)),
    repeatable: false,
    help: "a standalone state directory to check, with its free space, held under its exclusive lock while the doctor runs; a BUNDLE beside it is compared with its ledger",
};
const ACKNOWLEDGE: OptionSpec = OptionSpec {
    name: "--acknowledge",
    value: Some(("RISK_CODE", ValueKind::Choice(RISK_CODES))),
    repeatable: true,
    help: "acknowledge one risk code of the rollback; give it once for each code, since every code must be named",
};
const CHANGE_ACKNOWLEDGE: OptionSpec = OptionSpec {
    name: "--acknowledge",
    value: Some(("RISK_CODE", ValueKind::Choice(RISK_CODES))),
    repeatable: true,
    help: "acknowledge one risk code of the plan; give it once for each code, since every code must be named",
};
const PLAN_ID: OptionSpec = OptionSpec {
    name: "--plan",
    value: Some(("PLAN_ID", ValueKind::Text)),
    repeatable: false,
    help: "the plan to record (required), as ggctl plan reports it",
};
const IF_MATCH: OptionSpec = OptionSpec {
    name: "--if-match",
    value: Some(("ETAG", ValueKind::Text)),
    repeatable: false,
    help: "the plan's ETag (required), quotes included: the change is refused if the configuration changed since",
};
const PLAN_ROLLBACK: OptionSpec = OptionSpec {
    name: "--rollback",
    value: Some(("REVISION", ValueKind::Text)),
    repeatable: false,
    help:
        "plan restoring this revision instead of a BUNDLE: rev- and 32 lowercase hexadecimal digits",
};
const LIMIT: OptionSpec = OptionSpec {
    name: "--limit",
    value: Some(("N", ValueKind::Number)),
    repeatable: false,
    help: "the most revisions to list, 1 to 1000 (default 20)",
};
const STAGE_ONLY: OptionSpec = OptionSpec {
    name: "--stage-only",
    value: None,
    repeatable: false,
    help:
        "only record the change: the gateway serves it once it restarts, even when it could at once",
};
const CHANGE_WAIT: OptionSpec = OptionSpec {
    name: "--wait",
    value: None,
    repeatable: false,
    help: "poll until the gateway serves the recorded revision, for at most 10 minutes",
};
const BACKUP_OUTPUT: OptionSpec = OptionSpec {
    name: "--output",
    value: Some(("FILE", ValueKind::Path)),
    repeatable: false,
    help:
        "the backup archive to create (required): it must not exist, and is never standard output",
};
const ARCHIVE: ArgumentSpec = ArgumentSpec {
    name: "FILE",
    kind: ValueKind::Path,
    required: true,
    help: "the backup archive, as ggctl backup create wrote it",
};
const RESTORE_STATE_DIR: OptionSpec = OptionSpec {
    name: "--state-dir",
    value: Some(("DIR", ValueKind::Path)),
    repeatable: false,
    help: "the state directory to restore into (required): an existing empty directory, or with --replace-existing-state a stopped state directory, held under its exclusive lock",
};
const REPLACE_EXISTING_STATE: OptionSpec = OptionSpec {
    name: "--replace-existing-state",
    value: None,
    repeatable: false,
    help: "replace the stores a stopped state directory holds; it must hold nothing but the state-directory layout's entries",
};

/// `--server` for a command that has no offline form.
const REQUIRED_SERVER: OptionSpec = OptionSpec {
    name: "--server",
    value: Some(("URL", ValueKind::Url)),
    repeatable: false,
    help: "the admin API base (required), https://HOST[:PORT]/v1<ADMIN_PREFIX>; plain http only for a loopback IP literal",
};
const POLICY_TEST_FORMAT: OptionSpec = OptionSpec {
    name: "--format",
    value: Some((
        "FORMAT",
        ValueKind::Choice(&[FORMAT_HUMAN, FORMAT_JSON, FORMAT_JUNIT]),
    )),
    repeatable: false,
    help: "human (default), json (one GgctlReport document) or junit (the gateway's JUnit XML report) on standard output",
};
const ATTESTATION: OptionSpec = OptionSpec {
    name: "--attestation",
    value: Some(("FILE", ValueKind::File)),
    repeatable: false,
    help: "the package's signed attestation, as the gateway served it; needs --trust",
};
const TRUST: OptionSpec = OptionSpec {
    name: "--trust",
    value: Some(("FILE", ValueKind::File)),
    repeatable: false,
    help: "a policy-evidence-trust.v1 bundle of the public keys you trust, obtained apart from the package and its attestation",
};
const CANDIDATE: OptionSpec = OptionSpec {
    name: "--candidate",
    value: Some(("FILE", ValueKind::File)),
    repeatable: false,
    help: "a complete policy document to judge instead of the active policy, sent as its exact bytes and never stored",
};
const DRAFT: OptionSpec = OptionSpec {
    name: "--draft",
    value: Some(("ID", ValueKind::Text)),
    repeatable: false,
    help: "one of your server-side policy drafts to judge instead of the active policy, with --draft-etag",
};
const DRAFT_ETAG: OptionSpec = OptionSpec {
    name: "--draft-etag",
    value: Some(("ETAG", ValueKind::Text)),
    repeatable: false,
    help:
        "the draft's ETag, quotes included, as the drafts API returned it (required with --draft)",
};
const BASE_ETAG: OptionSpec = OptionSpec {
    name: "--base-etag",
    value: Some(("ETAG", ValueKind::Text)),
    repeatable: false,
    help: "the active policy's ETag, quotes included, that the replay was written against (required to start one)",
};
const WINDOW: OptionSpec = OptionSpec {
    name: "--window",
    value: Some(("FROM[/TO]", ValueKind::Text)),
    repeatable: false,
    help: "the audit window to replay: RFC 3339 date-times with an offset; TO defaults to when the job starts (required to start one)",
};
const ENFORCE_ALL_SHADOW: OptionSpec = OptionSpec {
    name: "--enforce-all-shadow",
    value: None,
    repeatable: false,
    help: "also compare with every shadow projected as enforced",
};
const MAX_RECORDS: OptionSpec = OptionSpec {
    name: "--max-records",
    value: Some(("N", ValueKind::Number)),
    repeatable: false,
    help: "the most audit records the job reads, 1 to 100000 (default 100000)",
};
const IDEMPOTENCY_KEY: OptionSpec = OptionSpec {
    name: "--idempotency-key",
    value: Some(("KEY", ValueKind::Text)),
    repeatable: false,
    help: "1 to 128 letters, digits, '.', '_', ':' or '-': the same request under the same key answers with the job it started",
};
const JOB: OptionSpec = OptionSpec {
    name: "--job",
    value: Some(("ID", ValueKind::Text)),
    repeatable: false,
    help: "read the replay job ID instead of starting one",
};
const CANCEL: OptionSpec = OptionSpec {
    name: "--cancel",
    value: Some(("ID", ValueKind::Text)),
    repeatable: false,
    help: "cancel the replay job ID, or discard it once it has finished",
};
const WAIT: OptionSpec = OptionSpec {
    name: "--wait",
    value: None,
    repeatable: false,
    help: "poll the job until it finishes, for at most 10 minutes",
};

pub(crate) const FAMILIES: &[FamilySpec] = &[
    FamilySpec {
        name: "ledger",
        summary: "Seed, verify or roll back a standalone configuration revision ledger, offline",
        description: &[
            "The offline commands over the configuration revision ledger beneath a standalone \
             state directory (docs/configuration-ledger.md). Each takes the state directory's \
             exclusive lock first, so it runs only while no gateway or other ggctl holds it, and \
             exits 5 when one does. None makes a network request or reads an environment \
             variable, and none writes gateway audit events: a revision's record is its \
             evidence.",
        ],
        commands: LEDGER_COMMANDS,
        hint: "run `ggctl help ledger` for the ledger commands",
    },
    FamilySpec {
        name: "backup",
        summary: "Back up a standalone state directory, verify a backup, or restore one, offline",
        description: &[
            "The offline commands over standalone backups (docs/standalone-backup.md): one \
             archive of the stores beneath a state directory, with a GatewayBackup manifest of \
             versions, inventory, counts and checksums. A backup is sensitive recovery material, \
             not configuration. It never holds a plaintext token, a secret value or a key: the \
             Connections store keeps its secrets as ciphertext, and the key files under \
             CONNECTION_SECRETS_ROOT are a separate artifact to back up separately. None of \
             these commands makes a network request or reads an environment variable, and none \
             writes gateway audit events; a restore leaves a marker for the next gateway start \
             to record.",
        ],
        commands: BACKUP_COMMANDS,
        hint: "run `ggctl help backup` for the backup commands",
    },
    FamilySpec {
        name: "deploy",
        summary: "Render the files a platform runs a configuration bundle with",
        description: &[
            "Writes files for Docker Compose, Kubernetes or a Cloudflare Worker from a bundle, \
             and the steps to apply them. ggctl deploys nothing: it calls no platform tool and \
             makes no network request.",
        ],
        commands: DEPLOY_COMMANDS,
        hint: "run `ggctl help deploy` for the deploy commands",
    },
    FamilySpec {
        name: "policy",
        summary: "Lint, test, explain and replay policy with a gateway's own evaluator",
        description: &[
            "The policy commands send a policy document, a test suite, simulation cases or a \
             replay request to the gateway --server names, and report what its own validator and \
             evaluator answer (docs/policy-tests.md, docs/policy-simulation.md, \
             docs/policy-replay.md). Nothing is judged in ggctl, so nothing can disagree with \
             the gateway. None of them stores, publishes or activates a policy: lint, test and \
             explain are side-effect free, and replay starts, reads or cancels a bounded job \
             that reads the gateway's audit log.",
            "Each needs an admin bearer token with admin:policy:read; test, explain and replay \
             also need admin:policy:simulate, and replay admin:audit:read.",
        ],
        commands: POLICY_COMMANDS,
        hint: "run `ggctl help policy` for the policy commands",
    },
    FamilySpec {
        name: "evidence",
        summary: "Verify a policy evidence package offline",
        description: &[
            "Checks a policy evidence package a gateway produced (docs/policy-evidence.md), \
             with no network request: its manifest, each artifact's ADR-0004 digest, size and \
             media type. Packages are unsigned, so a verified package is integrity_valid and \
             unsigned, never trusted.",
        ],
        commands: EVIDENCE_COMMANDS,
        hint: "run `ggctl help evidence` for the evidence commands",
    },
];

pub(crate) const COMMANDS: &[CommandSpec] = &[
    CommandSpec {
        name: "version",
        summary: "Print this ggctl's version and, with --server, check a gateway is compatible",
        description: &[
            "Prints the ggctl version and the document versions whose schemas it publishes.",
            "With --server it reads the gateway's configuration capability document \
             (GET <server>/config/capabilities, permission admin:config:read) and reports the \
             gateway version and whether this ggctl can work with it. It exits 3 when it \
             cannot. A configuration command refuses a server this check rejects; this \
             command still reports what it found.",
        ],
        arguments: &[],
        options: &[SERVER, CA_FILE, TOKEN_STDIN, TOKEN_FILE, TIMEOUT, FORMAT],
        run: crate::version::run,
    },
    CommandSpec {
        name: "schema",
        summary: "List the published document schemas or print one",
        description: &[
            "Without KIND, lists every document kind and version this ggctl publishes a \
             JSON Schema (Draft 2020-12) for. With KIND, writes that schema to standard \
             output exactly as published under docs/schemas.",
            "A schema is necessary but not sufficient: the gateway's reader is authoritative.",
        ],
        arguments: &[ArgumentSpec {
            name: "KIND",
            kind: ValueKind::Choice(SCHEMA_KINDS),
            required: false,
            help: "the document kind to print",
        }],
        options: &[API_VERSION, FORMAT],
        run: crate::schema::run,
    },
    CommandSpec {
        name: "init",
        summary: "Create a new configuration bundle for a deployment profile",
        description: &[
            "Writes a new greengateway.dev/v1alpha1 bundle into --output: bundle.yaml, a \
             deployment document declaring --profile and, for the standalone topology, a policy \
             that denies by default with no role and a tools document with no tools. An answers \
             document (--answers) names the bundle, chooses the cluster topology, whose policy \
             and tools stay with the server, or binds an operator role to one issuer; nothing \
             it can hold, and nothing ggctl writes, is a secret.",
            "The files are written into a new hidden directory beside --output, owner-only on \
             Unix, read back with the gateway's bundle reader, and only then renamed into \
             place, so nothing that looks like a bundle is left behind on failure. An existing \
             --output is refused unless it is an empty directory. ggctl prompts for nothing, \
             starts nothing and makes no network request. Exits 0 when the bundle was written, \
             3 for invalid answers, 5 when --output is not empty, and 1 when it could not be \
             written.",
            "With --web, the answers come from a form in a browser on this machine. ggctl listens \
             on loopback only, on a port the system chooses, writes the address and a one-time \
             setup code to standard error, and ends when the bundle is written, on cancel, or \
             when it is left unused. From another machine, use an SSH tunnel to that port. Exits \
             8 after five wrong codes, and 1 when it ended without a bundle.",
        ],
        arguments: &[],
        options: &[PROFILE, OUTPUT, ANSWERS, WEB, CODE_FILE, FORMAT],
        run: crate::init::run,
    },
    CommandSpec {
        name: "validate",
        summary: "Validate a configuration bundle or an environment file offline",
        description: &[
            "Reads the bundle in the directory BUNDLE with the gateway's own bundle reader and \
             reports every problem it finds: unsafe files and bounds, the YAML subset and strict \
             JSON, exact document versions, closed documents, the deployment settings' types and \
             their own bounds, the gateway compiler's egress checks, references and SHA-256 pins, \
             the published policy and tools schemas, and the deployment profile's policy invariants. \
             It makes no network request, reads no environment variable and writes nothing.",
            "With --env FILE instead, reads a KEY=VALUE environment file as data, in the grammar \
             gateway import-standalone reads, and runs the gateway's own configuration compiler \
             over the variables it sets and nothing else. Findings name a line and a setting, \
             never a value; a key assigned twice is a warning, and an error with --strict.",
            "A bundled policy or tools document is also held to the production validator the \
             gateway's loader runs. Exits 0 when valid, 3 when invalid (or any warning with \
             --warnings-as-errors), and 1 when the bundle or file could not be read.",
        ],
        arguments: &[BUNDLE_OR_ENV],
        options: &[ENV, STRICT_OR_ENV, WARNINGS_AS_ERRORS, VALIDATE_FORMAT],
        run: crate::validate::run,
    },
    CommandSpec {
        name: "pin",
        summary: "Rewrite a bundle's SHA-256 pins for files that validate",
        description: &[
            "The only command that rewrites manifest digests. Reads the bundle in the directory \
             BUNDLE as validate does, with every check except the comparison of each referenced \
             file with its pin, and pins nothing unless every file passes: then each pin that \
             differs from its file's SHA-256 is replaced digit for digit, so every other byte of \
             bundle.yaml, comments and order included, is kept. A pin to replace must be its 64 \
             digits between quotes, as init writes it.",
            "The new manifest is written to a new hidden file beside bundle.yaml, owner-only on \
             Unix, flushed and renamed over it, so an interrupted write never leaves a partial \
             manifest; bundle.yaml must be a regular file, not a link, and must not change while \
             ggctl runs. The bundle is then read back with every check and its new source digest \
             reported. It makes no network request and reads no environment variable. Exits 0 \
             when pinned (or already pinned), 3 when a file is invalid or bundle.yaml is a link, \
             5 when bundle.yaml changed meanwhile, and 1 when the bundle could not be read or \
             written.",
        ],
        arguments: &[BUNDLE],
        options: &[STRICT, FORMAT],
        run: crate::pin::run,
    },
    CommandSpec {
        name: "convert",
        summary: "Convert a bundle to another document version, or an environment file to a bundle",
        description: &[
            "Reads the bundle in the directory BUNDLE as validate does and converts it to the \
             document version --to names exactly: step by step from its own version, never \
             down, so converting the result again changes nothing. --output writes the \
             converted bundle as a new directory, the way init writes one; --in-place leaves \
             BUNDLE where it is.",
            "With --env FILE instead, writes the bundle an environment file amounts to, once the \
             gateway's own compiler accepts the file. --policy and --tools name the documents to \
             bundle where the file sets POLICY_FILE or TOOLS_FILE; the paths in the file are \
             never opened. A secret, or any other value a bundle cannot hold, is left as a \
             placeholder and named in the report: the bundle is written, and ggctl exits 3 until \
             each one is filled in.",
            "greengateway.dev/v1alpha1 is the only document version, so a bundle is already at \
             every version ggctl can convert to: --output copies its files unchanged and \
             --in-place changes nothing. Exits 0 when converted, 3 for an invalid bundle, an \
             unknown --to or a downgrade, 5 when --output is not empty, and 1 when the bundle \
             could not be read or written.",
        ],
        arguments: &[BUNDLE_OR_ENV],
        options: &[
            ENV,
            CONVERT_POLICY,
            CONVERT_TOOLS,
            TO,
            OUTPUT,
            IN_PLACE,
            STRICT_OR_ENV,
            FORMAT,
        ],
        run: crate::convert::run,
    },
    CommandSpec {
        name: "doctor",
        summary: "Diagnose a bundle, an environment file, a state directory or a running gateway",
        description: &[
            "Runs the offline checks on the bundle in the directory BUNDLE: each stage of the \
             gateway's bundle reader as its own check, the deployment profile, and the checks \
             ggctl cannot run here. Every check has a stable ID, a severity, a status (pass, \
             warning, fail or skipped), a reason code and a duration; skipped never counts as \
             pass. Without --server it makes no network request; it reads no environment variable \
             and writes nothing.",
            "With --env FILE instead, checks the environment file and runs the gateway's \
             configuration compiler over it as required checks, then evaluates what it \
             configures against the production profile as advice, which warns and never fails.",
            "With --state-dir DIR instead, takes the standalone state directory's exclusive lock \
             without waiting and checks each store beneath it where it is, read-only, with the \
             checks a backup applies to a store: admission, SQLite's integrity check, the store's \
             identity and, for the ledger, its full verification. A store the directory does not \
             hold is skipped, but a directory that holds no store fails, as does a store with an \
             interrupted transaction in its rollback journal, which cannot be checked. A \
             write-ahead log not yet checkpointed is a warning. Free space below the stores' \
             combined size is a warning, and is skipped where the platform cannot tell. A \
             BUNDLE given beside --state-dir is checked first and compared with the ledger's \
             desired revision: a difference is a warning, ledger drift. Nothing in a store is \
             written.",
            "With --server URL --network instead, the running gateway checks that it can reach its \
             own configured targets, under its own egress policy: each identity provider's keys, \
             each upstream's address and each MCP server. No target can be named. Needs \
             admin:diagnostics:run; the gateway records the run and allows one every ten seconds.",
            "Exits 0 when no required check failed, 3 when one did, 5 when the state directory \
             is locked, and 1 when the bundle, the file or a store could not be read.",
        ],
        arguments: &[DOCTOR_SOURCE],
        options: &[
            ENV,
            DOCTOR_STATE_DIR,
            SERVER,
            NETWORK,
            CA_FILE,
            TOKEN_STDIN,
            TOKEN_FILE,
            TIMEOUT,
            FORMAT,
        ],
        run: crate::diagnose::run,
    },
    CommandSpec {
        name: "diff",
        summary: "Compare two configurations semantically and classify each change's risk",
        description: &[
            "Reads BUNDLE and the --against bundle with the gateway's own bundle reader, as \
             validate does, and compares what they configure rather than their text: the \
             manifest, the deployment document and the policy and tools documents, member by \
             member. Each change is reported with its change class, whether it loosens or \
             tightens a control, and stable risk codes (docs/semantic-diff.md); no value is \
             ever shown, and a secret only as a changed reference. Without --server it makes no \
             network request; it reads no environment variable and writes nothing.",
            "With --env FILE and --against-env FILE instead, compiles both environment files with \
             the gateway's own configuration compiler and compares the two plans setting by \
             setting. An environment file and a bundle configure different things and are not \
             compared (diff.not_comparable).",
            "With --server URL instead, a running gateway compares BUNDLE with the bundle it is \
             configured with: its ledger's desired revision, or its mounted bundle. Needs \
             admin:config:validate and admin:config:read. A gateway configured by its environment \
             has no bundle to compare with, and --format sarif is not offered.",
            "Exits 0 when both were compared, 4 with --check when they differ, 3 when either is \
             invalid or they cannot be compared (they are then not compared), and 1 when one \
             could not be read. --format sarif reports each risk code of each change as a result.",
        ],
        arguments: &[BUNDLE_OR_ENV],
        options: &[
            ENV,
            AGAINST,
            AGAINST_ENV,
            SERVER,
            CHECK,
            STRICT_OR_ENV,
            CA_FILE,
            TOKEN_STDIN,
            TOKEN_FILE,
            TIMEOUT,
            VALIDATE_FORMAT,
        ],
        run: crate::compare::run,
    },
    CommandSpec {
        name: "plan",
        summary: "Plan a change to a running gateway's configuration",
        description: &[
            "Reads the bundle in the directory BUNDLE strictly, with the gateway's own bundle \
             reader, and sends it to the gateway --server names, which compares it with its \
             desired revision. With --rollback REVISION, plans restoring an earlier revision \
             instead. Reports each change with its risk codes and no value, the permissions the \
             change needs, and the plan ID and ETag that ggctl apply or ggctl rollback takes. \
             The plan lasts 15 minutes and only the same caller can use it. Nothing is changed.",
            "Works only with a gateway that serves from its configuration ledger. Needs \
             admin:config:validate and admin:config:read. Exits 0 when planned, 3 when the \
             bundle is invalid, REVISION is unknown or the gateway cannot plan, 6 when it holds \
             too many plans and 8 when the request is refused.",
        ],
        arguments: &[PLAN_SOURCE],
        options: &[
            REQUIRED_SERVER,
            PLAN_ROLLBACK,
            CA_FILE,
            TOKEN_STDIN,
            TOKEN_FILE,
            TIMEOUT,
            FORMAT,
        ],
        run: crate::change::plan,
    },
    CommandSpec {
        name: "apply",
        summary: "Record a planned bundle as a running gateway's desired configuration",
        description: &[
            "Records BUNDLE, which must be what --plan planned, as the gateway's desired \
             revision, if --if-match is still its current one. Every risk code of the plan must \
             be named with --acknowledge; when they are not, nothing is sent and the plan is \
             reported. The gateway serves a change of the policy alone, or of the tools alone, at \
             once, unless --stage-only is given. It serves any other once it restarts, and --wait \
             polls until then. ggctl restarts nothing.",
            "The change is sent once. Running the same command again answers with the revision \
             already recorded. Needs admin:config:read, admin:config:write and every permission \
             the plan names. Exits 0 when recorded, 3 for an invalid bundle or a risk that is \
             not acknowledged, 5 when the plan or ETag no longer holds, 8 when a permission is \
             missing and 1 when the outcome is unknown or --wait ran out.",
        ],
        arguments: &[BUNDLE],
        options: &[
            REQUIRED_SERVER,
            PLAN_ID,
            IF_MATCH,
            CHANGE_ACKNOWLEDGE,
            STAGE_ONLY,
            CHANGE_WAIT,
            CA_FILE,
            TOKEN_STDIN,
            TOKEN_FILE,
            TIMEOUT,
            FORMAT,
        ],
        run: crate::change::apply,
    },
    CommandSpec {
        name: "status",
        summary: "Show which configuration a running gateway serves",
        description: &[
            "Reports the gateway's configuration source mode, the digests of the bundle it \
             serves and, for a gateway that serves from its configuration ledger, the desired \
             and active revisions and whether a restart is pending. Reads only. Needs \
             admin:config:read. Exits 0 when read.",
        ],
        arguments: &[],
        options: &[
            REQUIRED_SERVER,
            CA_FILE,
            TOKEN_STDIN,
            TOKEN_FILE,
            TIMEOUT,
            FORMAT,
        ],
        run: crate::change::status,
    },
    CommandSpec {
        name: "history",
        summary: "List a running gateway's configuration revisions",
        description: &[
            "Lists the revisions of the gateway's configuration ledger, newest first: each \
             one's ID, operation, bundle name and changed sections. Lists nothing for a gateway \
             that does not serve from a ledger. Reads only. Needs admin:config:read. Exits 0 \
             when read.",
        ],
        arguments: &[],
        options: &[
            REQUIRED_SERVER,
            LIMIT,
            CA_FILE,
            TOKEN_STDIN,
            TOKEN_FILE,
            TIMEOUT,
            FORMAT,
        ],
        run: crate::change::history,
    },
    CommandSpec {
        name: "export",
        summary: "Write a running gateway's configuration as a new bundle",
        description: &[
            "Asks the gateway --server names for its configuration as a bundle and writes it to \
             --output, as init writes one: its ledger's desired revision, the bundle it was \
             started from, or the documents its environment amounts to. The export holds \
             references only. A secret, a host path or any other value a bundle cannot hold is \
             left as a placeholder, and host inputs are named and never shown. With --template, \
             every value that names one environment is left to fill in too.",
            "The gateway records each export in its audit log before it answers. Needs \
             admin:config:export, admin:policy:read and admin:tools:read. Exits 0 when the \
             bundle is written and only --template left anything to fill in, 3 when it is \
             written and something else is, 5 when --output is not empty, and 8 when a \
             permission is missing.",
        ],
        arguments: &[],
        options: &[
            REQUIRED_SERVER,
            REQUIRED_OUTPUT,
            TEMPLATE,
            CA_FILE,
            TOKEN_STDIN,
            TOKEN_FILE,
            TIMEOUT,
            FORMAT,
        ],
        run: crate::export::run,
    },
    CommandSpec {
        name: "rollback",
        summary: "Record an earlier revision's content as a running gateway's desired one",
        description: &[
            "Records the content of REVISION again as a new revision, under a plan made with \
             ggctl plan --rollback REVISION. History is never rewritten. Everything else is as \
             for ggctl apply: the risk codes, the ETag, --wait and the exit codes.",
            "To recover a gateway that no administrator can reach, stop it and use ggctl ledger \
             rollback instead.",
        ],
        arguments: &[REVISION],
        options: &[
            REQUIRED_SERVER,
            PLAN_ID,
            IF_MATCH,
            CHANGE_ACKNOWLEDGE,
            STAGE_ONLY,
            CHANGE_WAIT,
            CA_FILE,
            TOKEN_STDIN,
            TOKEN_FILE,
            TIMEOUT,
            FORMAT,
        ],
        run: crate::change::rollback,
    },
    CommandSpec {
        name: "ledger seed",
        summary: "Create a state directory's revision ledger from a bundle",
        description: &[
            "Reads the bundle in the directory BUNDLE with the gateway's own bundle reader, \
             strictly (an entry the manifest does not reference is an error), takes the \
             exclusive lock of the state directory --state-dir names, and creates its \
             configuration revision ledger with the bundle as the first revision: desired, and \
             not active until a gateway starts from it. The ledger is built under a temporary \
             name and linked into place only once complete, so an interrupted seed leaves no \
             ledger. A state directory that already holds a ledger, or a ledger's -wal, -shm \
             or -journal file, is refused and left as it is.",
            "The bundled policy and tools documents are held to the production validators, and \
             a gateway starting from the ledger compiles the revision again with them and \
             refuses to start if it does not compile. Exits 0 when \
             seeded, 3 for an invalid bundle or an unusable state directory, 5 when the state \
             directory is locked or already holds a ledger, and 1 when the bundle or the ledger \
             could not be read or written.",
        ],
        arguments: &[BUNDLE],
        options: &[STATE_DIR, FORMAT],
        run: crate::ledger::seed,
    },
    CommandSpec {
        name: "ledger verify",
        summary: "Verify a state directory's revision ledger, read-only",
        description: &[
            "Takes the exclusive lock of the state directory --state-dir names, opens its \
             configuration revision ledger read-only and verifies all of it, as a gateway does \
             at start: the file's location and permissions, the SQLite page structure, the \
             exact schema, every record and its hash, the whole chain, every document against \
             its pin and the pointer. It reports the desired and active revisions and how many \
             revisions the ledger holds, or the class of corruption it found. Nothing in the \
             ledger is written.",
            "Exits 0 when the ledger verifies, 3 when it is corrupt, missing, unsupported or \
             unsafely placed, 5 when the state directory is locked, and 1 when the ledger could \
             not be read.",
        ],
        arguments: &[],
        options: &[STATE_DIR, FORMAT],
        run: crate::ledger::verify,
    },
    CommandSpec {
        name: "ledger rollback",
        summary: "Roll a state directory's revision ledger back to a prior revision, offline",
        description: &[
            "The offline lockout recovery path: with the gateway stopped, takes the exclusive \
             lock of the state directory --state-dir names, verifies its ledger, and plans a \
             rollback to REVISION exactly as the gateway's revision service plans one: the \
             target's stored content is compiled again and diffed against the desired \
             revision, with its risk codes. Unless every one of those codes is named with \
             --acknowledge, nothing is written and the plan is reported. There is no option \
             that acknowledges them all.",
            "Every risk code can be acknowledged offline, risk.admin_access_path_removed \
             included, which no online request can acknowledge: filesystem access to the state \
             directory is already full control of a standalone deployment. The rollback is \
             appended as a new forward revision recording ggctl-ledger as its system actor, \
             history is never rewritten, and the revision is desired and not active until a \
             gateway starts from it. The gateway's production policy and tools validators do \
             not run in ggctl, and the report says so: the gateway compiles the revision again \
             with them at start. Exits 0 when rolled back, 2 for a REVISION that is not a \
             revision ID, 3 when the ledger or the target's content is invalid or a risk code \
             is not acknowledged, 5 when the state directory is locked, and 1 when the ledger \
             could not be read or written.",
        ],
        arguments: &[REVISION],
        options: &[STATE_DIR, ACKNOWLEDGE, FORMAT],
        run: crate::ledger::rollback,
    },
    CommandSpec {
        name: "backup create",
        summary: "Back up a stopped standalone state directory into a new archive",
        description: &[
            "Takes the exclusive lock of the state directory --state-dir names, so it runs only \
             while no gateway or other ggctl holds it, and writes one archive of every store of \
             the state-directory layout it holds to the new file --output names. Each store is \
             snapshotted with SQLite's VACUUM INTO from a read-only connection, never copied \
             file by file, so whatever its write-ahead log holds is included consistently and \
             neither the store nor its log is written; two names for one file are snapshotted \
             once. The \
             configuration revision ledger must pass its full verification and every snapshot \
             SQLite's integrity check. Nothing else in the directory is read: not its lock \
             file, not a store's -wal, -shm or -journal file, not any other file.",
            "The archive is written to a new hidden file beside --output, owner-only on Unix, \
             flushed and read back with every check of ggctl backup verify, then linked to \
             --output, which must not exist and is never replaced; a failure leaves nothing at \
             --output. A backup is never written to standard output. Exits 0 when the backup \
             was written, 3 for a store that is a link, not a regular file, writable by others \
             or corrupt, a ledger that does not verify, or a state directory with no store, 5 \
             when the state directory is locked or --output exists, 7 when what was written \
             did not verify, and 1 when a store or the archive could not be read or written.",
        ],
        arguments: &[],
        options: &[STATE_DIR, BACKUP_OUTPUT, FORMAT],
        run: crate::backup::create,
    },
    CommandSpec {
        name: "backup verify",
        summary: "Verify a backup archive completely, offline",
        description: &[
            "Reads the archive FILE completely through the shared archive admission rules, into \
             a new hidden staging directory beside it, owner-only on Unix and removed \
             afterwards: every entry name, kind and size before its data is read, the \
             GatewayBackup manifest as a closed document of a version this ggctl reads, \
             exactly the entries the manifest lists in its order with each one's SHA-256, the \
             archive's own digest, and then each database: rollback-journal mode, SQLite's \
             integrity check, its header versions, schema and table rows as the manifest \
             records them, and the ledger's full verification and revisions.",
            "Exits 0 when the backup verifies, 7 when anything about it does not (truncation, \
             tampering, traversal, links, duplicate or case-colliding entries, a bomb, an \
             unsupported version or a database that fails its checks), 3 when FILE is a link or \
             not a regular file, and 1 when it or the staging directory could not be read or \
             written. A digest is integrity evidence, not authenticity.",
        ],
        arguments: &[ARCHIVE],
        options: &[FORMAT],
        run: crate::backup::verify,
    },
    CommandSpec {
        name: "backup restore",
        summary: "Restore a backup into an empty or stopped state directory, offline",
        description: &[
            "Takes the exclusive lock of the state directory --state-dir names, so it runs only \
             while no gateway or other ggctl holds it. The directory must be empty, or with \
             --replace-existing-state hold nothing but the state-directory layout's entries (the \
             stores' files with their -wal, -shm and -journal files, the lock file and a restore \
             marker), and must not be a mount point. There is no option that overwrites anything \
             else.",
            "The archive FILE is extracted into a new hidden staging directory beside the state \
             directory, named at random and owner-only on Unix, and checked there with every \
             check of ggctl backup verify, then each store's SQLite application ID, owner-only \
             modes and a flush of every file. A restore marker, which the next gateway start \
             records as config.restore_detected and removes, is written beside the stores. Only \
             then is the state directory renamed aside, the staging directory renamed into its \
             place and their parent flushed; the replaced directory is then removed. Any failure \
             removes the staging directory and leaves the state directory as it was.",
            "Exits 0 when restored, 7 when the archive does not verify (truncation, tampering, \
             traversal, links, duplicate or case-colliding entries, a bomb, an unsupported \
             version, a database that fails its checks or claims another store's identity), 3 \
             for a state directory that is not admissible, holds what the layout does not name \
             or is a mount point, and for an archive that is a link, not a regular file or a \
             PostgreSQL dump, 5 when the state directory is locked, holds stores without \
             --replace-existing-state or changed meanwhile, and 1 when anything could not be \
             read, written or renamed.",
        ],
        arguments: &[ARCHIVE],
        options: &[RESTORE_STATE_DIR, REPLACE_EXISTING_STATE, FORMAT],
        run: crate::backup::restore,
    },
    CommandSpec {
        name: "deploy render",
        summary: "Render a bundle's Compose, Kubernetes or Cloudflare deployment files",
        description: &[
            "Reads the bundle in the directory BUNDLE as validate --strict does and writes a \
             new directory with the files the platform needs to run it and a README.md with the \
             steps, always the same bytes for the same bundle, target and image. No secret is \
             written: README.md names each file the operator supplies.",
            "compose and kubernetes mount the bundle read-only and pin --image by digest. \
             cloudflare has nowhere to mount a bundle, so its settings become Worker variables; \
             a setting that cannot be one, such as a secret reference or an admin listener of \
             its own, is refused and never dropped.",
            "It deploys nothing, makes no network request and reads no environment variable. \
             Exits 0 when written, 3 for an invalid bundle or one the target cannot serve, 5 \
             when --output is not empty, and 1 when the bundle could not be read or the files \
             could not be written.",
        ],
        arguments: &[BUNDLE],
        options: &[TARGET, IMAGE, RENDER_OUTPUT, FORMAT],
        run: crate::deploy::render,
    },
    CommandSpec {
        name: "policy lint",
        summary: "Validate a policy document with a gateway's own policy validator",
        description: &[
            "Sends the policy document in FILE, as its exact bytes, to the gateway's \
             POST <server>/policy/validate (permission admin:policy:read) and reports what its \
             validator found: every diagnostic with its stable code, severity, JSON Pointer, \
             element ID and the uses it blocks, the document's source and semantic digests, and \
             the resources its cross-resource checks read. The document is judged as the \
             replacement of the active policy, for this caller, and never stored.",
            "Exits 0 for a valid document, 3 for an invalid one (or a warning or risk with \
             --warnings-as-errors), 2 for a FILE that is not a regular file, 8 when the token \
             is refused, 6 when the gateway is unavailable and 1 when FILE could not be read \
             or the request failed. --format sarif reports each diagnostic as a result located \
             by its JSON Pointer.",
        ],
        arguments: &[ArgumentSpec {
            name: "FILE",
            kind: ValueKind::File,
            required: true,
            help: "the policy document to validate, at most 2 MiB",
        }],
        options: &[
            REQUIRED_SERVER,
            WARNINGS_AS_ERRORS,
            CA_FILE,
            TOKEN_STDIN,
            TOKEN_FILE,
            TIMEOUT,
            VALIDATE_FORMAT,
        ],
        run: crate::policy::lint,
    },
    CommandSpec {
        name: "policy test",
        summary: "Run a policy test suite on a gateway",
        description: &[
            "Sends the policy-tests.v1 suite in SUITE to the gateway's \
             POST <server>/policy/tests/runs (permissions admin:policy:read and \
             admin:policy:simulate), which decides every case with the evaluator live traffic \
             uses, against the active policy, a complete --candidate document sent as its exact \
             bytes, or one of your drafts (--draft and --draft-etag). Nothing is stored or \
             activated.",
            "Exits 0 when every case passed and 3 when any case failed, was left undecided or \
             was refused (policy.tests_not_passed), or when the gateway refused the suite. \
             --format junit writes the gateway's JUnit XML report as it was answered, and \
             diagnostics to standard error.",
        ],
        arguments: &[ArgumentSpec {
            name: "SUITE",
            kind: ValueKind::File,
            required: true,
            help: "the policy-tests.v1 suite, at most 2 MiB",
        }],
        options: &[
            REQUIRED_SERVER,
            CANDIDATE,
            DRAFT,
            DRAFT_ETAG,
            CA_FILE,
            TOKEN_STDIN,
            TOKEN_FILE,
            TIMEOUT,
            POLICY_TEST_FORMAT,
        ],
        run: crate::policy::test,
    },
    CommandSpec {
        name: "policy explain",
        summary: "Explain how a gateway's policy decides hypothetical cases",
        description: &[
            "Sends the policy-simulation.v1 request in CASES, as its exact bytes, to the \
             gateway's POST <server>/policy/simulations (permissions admin:policy:read and \
             admin:policy:simulate) and reports, for each case and projection, what the policy \
             decided, whether a denial is enforced or only shadowed, what the request would meet \
             and the stable reason, under the candidate and the pinned base the request names. \
             The request carries its own base_etag, candidate and trace level. Nothing is stored \
             or activated, and no live state is read or charged.",
            "Exits 0 when the simulation completed, 3 when the gateway refused the request and \
             5 when its base_etag or draft is stale.",
        ],
        arguments: &[ArgumentSpec {
            name: "CASES",
            kind: ValueKind::File,
            required: true,
            help: "the policy-simulation.v1 request, at most 2 MiB",
        }],
        options: &[
            REQUIRED_SERVER,
            CA_FILE,
            TOKEN_STDIN,
            TOKEN_FILE,
            TIMEOUT,
            FORMAT,
        ],
        run: crate::policy::explain,
    },
    CommandSpec {
        name: "policy replay",
        summary: "Start, read or cancel a historical policy replay job on a gateway",
        description: &[
            "Starts a replay job with POST <server>/policy/replays (permissions \
             admin:policy:read, admin:policy:simulate and admin:audit:read): the gateway decides \
             the audit records of --window again under a candidate (the active policy, a \
             complete --candidate document or one of your drafts) and under the active policy \
             --base-etag pins, and reports what changed as counts. --job reads a job and \
             --cancel cancels or discards one. --wait polls the job until it finishes. A start \
             is never resent: when its answer is lost the job may exist, and the same request \
             under the same --idempotency-key answers with it.",
            "Exits 0 when the job was started, read, cancelled or, with --wait, completed; 3 \
             when it completed incomplete, which satisfies no gate; 5 when --base-etag or the \
             draft is stale or the active policy changed under the finished job; and 1 when it \
             failed, was cancelled or expired, did not finish within the wait, or the answer to \
             a start was lost.",
        ],
        arguments: &[],
        options: &[
            REQUIRED_SERVER,
            BASE_ETAG,
            WINDOW,
            CANDIDATE,
            DRAFT,
            DRAFT_ETAG,
            ENFORCE_ALL_SHADOW,
            MAX_RECORDS,
            IDEMPOTENCY_KEY,
            JOB,
            CANCEL,
            WAIT,
            CA_FILE,
            TOKEN_STDIN,
            TOKEN_FILE,
            TIMEOUT,
            FORMAT,
        ],
        run: crate::policy::replay,
    },
    CommandSpec {
        name: "evidence verify",
        summary: "Verify a policy evidence package and its signature offline",
        description: &[
            "Reads the policy evidence package in PACKAGE, at most 4 MiB, and checks it with no \
             network request: that it is exactly the RFC 8785 bytes a gateway serves, that its \
             envelope is a policy-evidence.v1 envelope whose manifest names each artifact once, \
             in order, with the media type and schema version its name defines, that the \
             package holds every artifact the manifest names and nothing else, and that each \
             artifact's size and ADR-0004 digest are the ones its entry states.",
            "On its own, a package that passes is reported as integrity_valid and unsigned, \
             which shows it is unchanged since its manifest was computed but not who computed \
             it, and never as trusted.",
            "With --attestation and --trust it also checks the gateway's Ed25519 signature over \
             exactly this package. Only a key the trust bundle holds is trusted: the key an \
             attestation carries never vouches for itself. A trusted signature does not show \
             that the gateway's history or audit sources were complete or untampered.",
            "Exits 0 when everything asked for passes, 7 when the package or its signature \
             fails, 3 for a version, artifact, algorithm or trust bundle this ggctl does not \
             verify, 2 for a file that is not a regular file and 1 when one could not be read.",
        ],
        arguments: &[ArgumentSpec {
            name: "PACKAGE",
            kind: ValueKind::File,
            required: true,
            help: "the package file, as the gateway served it",
        }],
        options: &[ATTESTATION, TRUST, FORMAT],
        run: crate::evidence::verify,
    },
    CommandSpec {
        name: "mcp-config",
        summary: "Write a credential-free MCP client configuration template from a gateway",
        description: &[
            "Reads the gateway's MCP client configuration templates (GET \
             <server>/mcp/client-configs, permission admin:mcp:clients:read) and writes the one \
             for --client and --auth to standard output exactly as served: a JSON file for \
             generic, cursor and vscode, the URL line for claude-desktop. The URL is the gateway's \
             own MCP endpoint, which it computes from its GATEWAY_PUBLIC_URL; ggctl has no option \
             to supply or change it.",
            "No template holds a credential: an oauth template names only the URL, and a token \
             template reads the bearer token from the client's GREENGATEWAY_MCP_TOKEN environment \
             variable. ggctl never opens, creates or edits a client's configuration file; redirect \
             the output where it belongs. Exits 0 when written, 3 when the gateway has no usable \
             GATEWAY_PUBLIC_URL, offers no oauth template or serves a document this ggctl does \
             not render, 2 for claude-desktop with --auth token, and 8 when the read is refused.",
        ],
        arguments: &[],
        options: &[
            SERVER,
            CLIENT,
            AUTH,
            NAME,
            CA_FILE,
            TOKEN_STDIN,
            TOKEN_FILE,
            TIMEOUT,
        ],
        run: crate::mcp_config::run,
    },
    CommandSpec {
        name: "completion",
        summary: "Write a shell completion script",
        description: &[
            "Writes a completion script for SHELL to standard output, generated from the \
             same command table as ggctl help. For example: \
             ggctl completion bash > /etc/bash_completion.d/ggctl",
        ],
        arguments: &[ArgumentSpec {
            name: "SHELL",
            kind: ValueKind::Choice(SHELLS),
            required: true,
            help: "bash, zsh, fish or powershell",
        }],
        options: &[],
        run: crate::completion::run,
    },
    CommandSpec {
        name: "help",
        summary: "Print help for ggctl or one command",
        description: &[
            "Prints the help for COMMAND, or the overview without one. For a command family \
             such as ledger, backup or policy, prints the family's commands, or with \
             SUBCOMMAND that command's help.",
            "With --man, prints the same text as a manual page in man(7) roff: ggctl(1) for \
             the overview, ggctl-COMMAND(1) for a command or family and \
             ggctl-COMMAND-SUBCOMMAND(1) for a family's command. The release archives carry \
             these pages under man/man1. For example: ggctl help --man validate > \
             ggctl-validate.1",
        ],
        arguments: &[
            ArgumentSpec {
                name: "COMMAND",
                kind: ValueKind::Choice(HELP_TOPICS),
                required: false,
                help: "the command or command family to describe",
            },
            ArgumentSpec {
                name: "SUBCOMMAND",
                kind: ValueKind::Choice(SUBCOMMANDS),
                required: false,
                help: "a command of the COMMAND family",
            },
        ],
        options: &[MAN],
        run: crate::help::run,
    },
];

/// Names `ggctl` keeps for operations that stay on the `gateway` binary,
/// with the fixed hint naming what to run instead (ADR-0008).
const RESERVED: &[(&str, &str)] = &[
    (
        "db",
        "database migration stays on the gateway binary: run `gateway migrate check` or \
         `gateway migrate up` where the database role and network are",
    ),
    (
        "cluster",
        "cluster operations stay on the gateway binary: run `gateway cluster-members`, \
         `gateway maintenance-run` or `gateway import-standalone`",
    ),
];

/// Option names that would carry a secret. Matched exactly, case-insensitive,
/// after the leading dashes and before any `=`.
const SECRET_OPTIONS: &[&str] = &[
    "token",
    "bearer",
    "bearer-token",
    "access-token",
    "auth-token",
    "id-token",
    "authorization",
    "password",
    "passwd",
    "secret",
    "client-secret",
    "api-key",
    "apikey",
    "credential",
    "credentials",
];

/// Option names that would disable certificate or hostname verification.
const INSECURE_OPTIONS: &[&str] = &[
    "insecure",
    "insecure-skip-tls-verify",
    "skip-tls-verify",
    "tls-skip-verify",
    "no-verify",
    "no-tls-verify",
    "k",
];

const HINT_HELP: &str =
    "run `ggctl help` for the commands and `ggctl help COMMAND` for its options";
const HINT_TOKEN: &str =
    "pipe the token to --token-stdin or name an owner-only file with --token-file";
const HINT_INSECURE: &str = "add the server's CA with --ca-file instead";

/// A parsed command line.
#[derive(Debug)]
pub(crate) enum Parsed {
    Run(Invocation),
    /// `--help`, `-h` or `help`.
    Help(HelpTopic),
    /// `help --man`: the same as a manual page.
    Manual(HelpTopic),
    /// `--version`.
    Version,
}

/// What a help request asks about.
#[derive(Clone, Copy, Debug)]
pub(crate) enum HelpTopic {
    Overview,
    Family(&'static FamilySpec),
    /// One command, by its table entry.
    Spec(&'static CommandSpec),
}

/// A command and its arguments, each with its 1-based position.
#[derive(Debug)]
pub(crate) struct Invocation {
    pub(crate) command: &'static CommandSpec,
    positionals: Vec<(usize, OsString)>,
    options: Vec<(&'static str, usize, Option<OsString>)>,
}

impl Invocation {
    pub(crate) fn flag(&self, name: &str) -> Option<usize> {
        self.options
            .iter()
            .find(|(option, _, _)| *option == name)
            .map(|(_, position, _)| *position)
    }

    pub(crate) fn value(&self, name: &str) -> Option<(usize, &OsStr)> {
        self.options
            .iter()
            .find(|(option, _, _)| *option == name)
            .and_then(|(_, position, value)| value.as_deref().map(|value| (*position, value)))
    }

    /// A value the parser already checked is UTF-8 (every non-path kind).
    pub(crate) fn text(&self, name: &str) -> Option<(usize, &str)> {
        self.value(name)
            .and_then(|(position, value)| value.to_str().map(|value| (position, value)))
    }

    /// Every value of a repeatable option, in command-line order. Each is
    /// UTF-8, as [`Self::text`] is.
    pub(crate) fn texts(&self, name: &str) -> Vec<(usize, &str)> {
        self.options
            .iter()
            .filter(|(option, _, _)| *option == name)
            .filter_map(|(_, position, value)| {
                value
                    .as_deref()
                    .and_then(OsStr::to_str)
                    .map(|value| (*position, value))
            })
            .collect()
    }

    pub(crate) fn positional(&self, index: usize) -> Option<(usize, &str)> {
        self.positionals
            .get(index)
            .and_then(|(position, value)| value.to_str().map(|value| (*position, value)))
    }

    /// Whether a positional argument was given at `index`, UTF-8 or not.
    pub(crate) fn has_positional(&self, index: usize) -> bool {
        self.positionals.get(index).is_some()
    }
}

/// Parses the arguments after the program name.
pub(crate) fn parse(arguments: &[OsString]) -> Result<Parsed, Diagnostic> {
    refuse_dangerous_options(arguments)?;
    let Some(first) = arguments.first() else {
        return Err(Diagnostic::new(Code::MissingCommand).with_hint(HINT_HELP));
    };
    let word = match first.to_str() {
        Some("--help" | "-h") => return Ok(Parsed::Help(HelpTopic::Overview)),
        Some("--version") => return Ok(Parsed::Version),
        Some(word) if word.starts_with('-') => {
            return Err(Diagnostic::at(Code::UnknownOption, 1).with_hint(HINT_HELP))
        }
        Some(word) => {
            if let Some((_, hint)) = RESERVED.iter().find(|(name, _)| *name == word) {
                return Err(Diagnostic::at(Code::ReservedCommand, 1).with_hint(hint));
            }
            word
        }
        None => return Err(Diagnostic::at(Code::ArgumentNotUtf8, 1)),
    };
    let command = match FAMILIES.iter().find(|family| family.name == word) {
        Some(family) => match family_command(family, arguments)? {
            Some(command) => command,
            None => return Ok(Parsed::Help(HelpTopic::Family(family))),
        },
        // A family's command is named only by two arguments.
        None => COMMANDS
            .iter()
            .find(|command| command.family().is_none() && command.name == word)
            .ok_or(Diagnostic::at(Code::UnknownCommand, 1).with_hint(HINT_HELP))?,
    };
    let invocation = parse_command(command, arguments)?;
    if invocation.flag("--help").is_some() {
        return Ok(Parsed::Help(HelpTopic::Spec(command)));
    }
    if command.name == "help" {
        let topic = help_topic(&invocation)?;
        if invocation.flag("--man").is_some() {
            return Ok(Parsed::Manual(topic));
        }
        return Ok(Parsed::Help(topic));
    }
    Ok(Parsed::Run(invocation))
}

/// The command of `family` the second argument names, or `None` for a help
/// request about the family itself.
fn family_command(
    family: &'static FamilySpec,
    arguments: &[OsString],
) -> Result<Option<&'static CommandSpec>, Diagnostic> {
    let Some(second) = arguments.get(1) else {
        return Err(Diagnostic::new(Code::MissingCommand).with_hint(family.hint));
    };
    match second.to_str() {
        Some("--help" | "-h") => Ok(None),
        Some(word) => family
            .members()
            .find(|command| member_word(family, command) == Some(word))
            .map(Some)
            .ok_or(Diagnostic::at(Code::UnknownCommand, 2).with_hint(family.hint)),
        None => Err(Diagnostic::at(Code::ArgumentNotUtf8, 2)),
    }
}

/// The second word of `command`'s name when it is a command of `family`.
fn member_word(family: &FamilySpec, command: &CommandSpec) -> Option<&'static str> {
    command
        .name
        .strip_prefix(family.name)
        .and_then(|rest| rest.strip_prefix(' '))
}

/// What `ggctl help [COMMAND [SUBCOMMAND]]` asks about. A SUBCOMMAND is
/// accepted only after a family that has it.
pub(crate) fn help_topic(invocation: &Invocation) -> Result<HelpTopic, Diagnostic> {
    let Some((position, topic)) = invocation.positional(0) else {
        return Ok(HelpTopic::Overview);
    };
    let subcommand = invocation.positional(1);
    if let Some(family) = FAMILIES.iter().find(|family| family.name == topic) {
        let Some((position, word)) = subcommand else {
            return Ok(HelpTopic::Family(family));
        };
        return family
            .members()
            .find(|command| member_word(family, command) == Some(word))
            .map(HelpTopic::Spec)
            .ok_or(Diagnostic::at(Code::InvalidValue, position));
    }
    if let Some((position, _)) = subcommand {
        return Err(Diagnostic::at(Code::UnexpectedArgument, position).with_hint(HINT_HELP));
    }
    // The parser accepted only a topic `HELP_TOPICS` lists.
    COMMANDS
        .iter()
        .find(|command| command.name == topic)
        .map(HelpTopic::Spec)
        .ok_or(Diagnostic::at(Code::InvalidValue, position))
}

fn parse_command(
    command: &'static CommandSpec,
    arguments: &[OsString],
) -> Result<Invocation, Diagnostic> {
    let mut invocation = Invocation {
        command,
        positionals: Vec::new(),
        options: Vec::new(),
    };
    let mut only_positionals = false;
    let mut index = command.words();
    while index < arguments.len() {
        let position = index + 1;
        let argument = &arguments[index];
        index += 1;
        let Some(text) = argument.to_str() else {
            // A non-UTF-8 argument can only be a path option's value, which
            // is consumed below with its option; anywhere else it is refused.
            return Err(Diagnostic::at(Code::ArgumentNotUtf8, position));
        };
        if only_positionals || text == "-" || !text.starts_with('-') {
            if invocation.positionals.len() == command.arguments.len() {
                return Err(Diagnostic::at(Code::UnexpectedArgument, position).with_hint(HINT_HELP));
            }
            invocation.positionals.push((position, argument.clone()));
            continue;
        }
        if text == "--" {
            only_positionals = true;
            continue;
        }
        if text == "--help" || text == "-h" {
            invocation.options.push(("--help", position, None));
            return Ok(invocation);
        }
        let (name, inline) = match text.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (text, None),
        };
        let Some(option) = command.options.iter().find(|option| option.name == name) else {
            return Err(Diagnostic::at(Code::UnknownOption, position).with_hint(HINT_HELP));
        };
        if !option.repeatable && invocation.flag(option.name).is_some() {
            return Err(Diagnostic::at(Code::DuplicateOption, position));
        }
        let value = match (option.value, inline) {
            (None, None) => None,
            (None, Some(_)) => return Err(Diagnostic::at(Code::UnexpectedValue, position)),
            (Some((_, kind)), Some(value)) => {
                Some(checked_value(kind, OsStr::new(value), position)?)
            }
            (Some((_, kind)), None) => {
                let Some(value) = arguments.get(index) else {
                    return Err(Diagnostic::at(Code::MissingValue, position));
                };
                index += 1;
                Some(checked_value(kind, value, position + 1)?)
            }
        };
        invocation.options.push((option.name, position, value));
    }
    for (spec, index) in command.arguments.iter().zip(0..) {
        match invocation.positionals.get(index) {
            Some((position, value)) => {
                checked_value(spec.kind, value, *position)?;
            }
            None if spec.required => {
                return Err(Diagnostic::new(Code::MissingArgument).with_hint(HINT_HELP))
            }
            None => {}
        }
    }
    Ok(invocation)
}

/// Checks a value against its kind. Only a path may be non-UTF-8.
fn checked_value(kind: ValueKind, value: &OsStr, position: usize) -> Result<OsString, Diagnostic> {
    if value.is_empty() {
        return Err(Diagnostic::at(Code::InvalidValue, position));
    }
    if matches!(kind, ValueKind::Path | ValueKind::File) {
        return Ok(value.to_owned());
    }
    let Some(text) = value.to_str() else {
        return Err(Diagnostic::at(Code::ArgumentNotUtf8, position));
    };
    if let ValueKind::Choice(choices) = kind {
        if !choices.contains(&text) {
            return Err(Diagnostic::at(Code::InvalidValue, position));
        }
    }
    Ok(value.to_owned())
}

/// Refuses a secret-carrying or verification-disabling option anywhere on
/// the command line, before any other parsing.
fn refuse_dangerous_options(arguments: &[OsString]) -> Result<(), Diagnostic> {
    for (index, argument) in arguments.iter().enumerate() {
        let text = argument.to_string_lossy();
        if text == "--" {
            break;
        }
        let Some(name) = text.strip_prefix('-') else {
            continue;
        };
        let name = name.strip_prefix('-').unwrap_or(name);
        let name = name
            .split_once('=')
            .map_or(name, |(name, _)| name)
            .to_ascii_lowercase();
        if SECRET_OPTIONS.contains(&name.as_str()) {
            return Err(Diagnostic::at(Code::SecretOnCommandLine, index + 1).with_hint(HINT_TOKEN));
        }
        if INSECURE_OPTIONS.contains(&name.as_str()) {
            return Err(
                Diagnostic::at(Code::InsecureOptionRefused, index + 1).with_hint(HINT_INSECURE)
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
