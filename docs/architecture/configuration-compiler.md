# Configuration compiler contract

Issue #433 split the gateway's environment configuration into a compiler and
the startup stages that act on what it compiles
(`gateway/src/bootstrap/stages.rs`). Issue #242 then moved the compiler into the
shared `gateway-config` library (`gateway-config/src/compiler.rs` and
`gateway-config/src/compiler/`), which the gateway and `ggctl` both link. This
page is the compiler's contract: what it reads, what it returns, how secret
material travels through it, what it never does, and what the configuration
bundles, `ggctl` and doctor work of #242 can build on today. It describes the
code as it is. Where
[ADR-0008](../adr/0008-setup-cli-and-configuration-bundles.md#configuration-compiler-and-field-catalog)
describes the compiler #242 needs, the sections on [extension
points](#extension-points-for-242) say how far today's compiler goes and what
is still missing.

The per-variable reference stays in [configuration.md](../configuration.md).
Nothing here changes a variable, a default, or a message: the compiler was
extracted under golden parity with the parser it replaced, and moved under the
same goldens (`gateway-config/src/compiler/parity_tests.rs`).

## Scope

- **One source: the environment.** The compiler reads named string values
  from a reader and nothing else. No bundle, file, store, or command-line
  argument is a configuration source, and no released gateway can start from
  a bundle (see [configuration-bundles.md](../configuration-bundles.md)).
- **One semantic validator.** `gateway_config::compiler::compile` is the only
  code that parses and validates these settings. The gateway re-exports the
  compiler from its `config` module, at the paths it has always named the
  settings by, and `Config::from_env_vars` is `compile` followed by the
  gateway's conversion (`config::into_config`); it adds no rule of its own.
- **Shared with `ggctl`.** The compiler is a public module of the library both
  binaries link, so `ggctl` runs the gateway's own compiler rather than an
  approximation of it (see [The compiler in
  `gateway-config`](#the-compiler-in-gateway-config)). The gateway keeps
  `Config`, the process-environment reader, the conversion and every startup
  stage.

## Callers

| Caller | Reader | What it does with the result |
| --- | --- | --- |
| `gateway` with no arguments: `bootstrap::start_serving` | `config::process_environment`, the process environment, or the mounted bundle it selects (`bootstrap::compile_source`) | Converts the plan with `config::into_config` and runs the startup stages on it (see [Startup](#startup)). A refused configuration is printed and the process exits with status 1 before any stage runs. So is an accepted one under `AUTHORITY_EVIDENCE_DURABILITY=required` (`authority_evidence_activation_unevidenced`). |
| The one-shot commands: `migrate`, `connection-secret`, `revoke-jwt`, `jwt-revocations-cleanup`, `rate-limit-buckets-cleanup`, `cluster-members`, `maintenance-run`, and `import-standalone`'s own configuration | `bootstrap::command_config`, the same reader and the same sources; `migrate` uses `migration_config`, which reads no secret a bundle references | Uses the converted `Config`. A refusal is returned as the command's error, in the same operator-facing form. |
| `gateway import-standalone --from FILE`, for the source deployment | The variables `gateway_config::env_file` parses from `FILE`, as a map | Refuses the import with `ImportError::StandaloneConfigInvalid`, naming only the settings that failed, never their values. |
| `ggctl validate`, `ggctl doctor` and `ggctl diff` with `--env FILE` (and `--against-env FILE`) | `gateway_config::env_file::EnvFile::var`: the variables the file sets, parsed with the same grammar as the import's, every other input unset | Reports each diagnostic as a `config` code with the rule's stable name, located by the line of its setting ([docs/ggctl.md](../ggctl.md#environment-files)); the doctor evaluates an accepted plan against the production profile as advice, and the diff compares two plans with `semantic_diff::plans`. |
| Tests | Fixture maps and recording doubles | Parity goldens, stage and catalog tests in `gateway-config`; the gateway's `config_tests`, startup-stage tests and `config/env_file_tests.rs`, which holds what the environment file path decides to `Config::from_env_vars`. |

## Inputs

### The reader

```rust
// gateway_config::compiler
pub fn compile(
    get_var: impl FnMut(&str) -> Result<String, VarError>,
) -> Result<ConfigPlan, ConfigError>
```

The reader answers one variable name at a time, as `std::env::var` does:
`Ok(value)`, `Err(VarError::NotPresent)` for an unset variable, or
`Err(VarError::NotUnicode(_))` for a value that is not valid Unicode. A value
that is not Unicode counts as set, never as the default, and a problem about
it gets the diagnostic code `NotUnicode`. The compiler never reads the process
environment itself (the [zero-I/O scan](#the-zero-io-guarantee) refuses an
environment read anywhere in it); whatever the reader returns is the
configuration.

### The inventory

`source::SELECTORS` lists the three inputs that select the configuration authority.
Once environment mode is selected, `inventory::CONFIG_INPUTS`
(`gateway-config/src/compiler/inventory.rs`) lists every variable the environment
compiler asks for, in the order it asks. Its contract on
reads:

- Every inventoried variable is requested exactly once, and no other name is
  requested.
- The requests do not depend on the values: each block of inputs (see
  [Stages](#stages)) is requested in full before any of it is parsed, so a
  refused, unset, or unusual value never skips or adds a read.
- Requests follow inventory order.

`inventory::tests::the_inventory_is_exactly_what_the_compiler_requests` and
`stage_tests::each_block_requests_its_inputs_once_and_the_blocks_read_the_inventory_in_order`
hold the compiler to this. A variable added to a stage and not to the
inventory, or left in the inventory after its stage stops reading it, fails
them.

### Blank values

Unset and blank (empty or whitespace-only) are different inputs, and each
inventoried variable treats a blank value by exactly one of three rules. The
[field catalog](#the-field-catalog) records which, as each field's `blank`:

| Rule | Meaning | Catalog value |
| --- | --- | --- |
| Blank is unset | The default applies, exactly as if the variable were absent. | `Blank::Unset` |
| Blank is refused | The value is parsed as it stands and refused, with diagnostic code `Empty`. | `Blank::Refused` |
| Blank clears the default | The value is an empty list, which replaces a non-empty default. | `Blank::ClearsDefault` |

`parity_tests::every_input_treats_a_blank_value_by_one_of_three_legacy_rules`
reads the classification from the catalog and proves it against the
compiler, so a new variable has to say which rule it follows. These four lists
are the ones a blank value clears:

| Setting | Default it replaces |
| --- | --- |
| `RBAC_EXEMPT_PATHS` | [The probe and status routes and the effective `ADMIN_PREFIX`](../configuration.md#rbac_exempt_paths) |
| `VALIDATION_ALLOWED_CONTENT_TYPES` | [`application/json`](../configuration.md#validation_allowed_content_types) |
| `AUTH_EXEMPT_PATHS` | [The probe and status routes and the effective `ADMIN_PREFIX`](../configuration.md#auth_exempt_paths) |
| `CSRF_EXEMPT_PATHS` | [The probe and status routes](../configuration.md#csrf_exempt_paths) |

Each of the four splits on commas and ignores empty entries, so a lone `,`
also gives an empty list, without being blank
(`parity_tests::a_lone_comma_clears_a_list_as_a_blank_value_does`). That
matters to an adapter that drops blank values before they reach the gateway,
as the [Cloudflare wrapper](#platform-adapters) does.
`stage_tests::the_compiler_contract_lists_every_list_a_blank_value_clears`
holds this table to the catalog.

Whether a non-blank value is trimmed before parsing is decided per setting
(`ADMIN_PREFIX` and `STATE_BACKEND` are trimmed; `LISTEN_ADDR` and
`AUTH_ENABLED` are not), and
`parity_tests::some_settings_are_trimmed_and_others_are_parsed_exactly_as_given`
pins it.

### What is not an input

The compiler sees only what its reader returns. These are read elsewhere and
are not configuration inputs:

- **Other reads in the gateway's own source**, listed and source-scanned in
  `gateway/src/config/environment_reads.rs` (`ENVIRONMENT_READS`): `HOSTNAME`
  or `COMPUTERNAME`, read once at startup and only when
  `CLUSTER_STATUS_EXPOSE_HOSTNAMES=true`; the variable an environment-kind
  operator secret alias names, read when a Connection credential is resolved
  (the compiler checks only the alias's shape); and the test harness's
  `GATEWAY_TEST_POSTGRES_*` locators, which a deployment never sets.
- **Dependency reads**, recorded from the dependencies' sources but not
  scanned (`DEPENDENCY_READS`): `SSL_CERT_FILE` and `SSL_CERT_DIR` choose the
  platform trust anchors of the egress and PostgreSQL TLS verifiers on Linux;
  `TOKIO_WORKER_THREADS`, `NO_COLOR`, and `TMPDIR` are read by Tokio,
  `tracing-subscriber`, and the standard library. The record is not
  exhaustive: a dependency update can add a read, and the Rust runtime's own
  variables and code compiled from C are not listed.

## Stages

The compiler requests its inputs in blocks, in the order the legacy parser
requested them, and gives each block's values to a pure stage function. A
stage parses each input of its block on its own, then checks the rules that
relate inputs, and returns a value and its findings. A stage is given values,
never a reader.

| Order | Block | Domain | Also reads |
| --- | --- | --- | --- |
| 1 | `ListenerInputs` | listeners | |
| 2 | `AdminSurfaceInputs` | identity | |
| 3 | `AuditStoreInputs` | storage | |
| 4 | `ShutdownInputs` | runtime | |
| 5 | `DiscoveryStoreInputs` | storage | |
| 6 | `ConnectionInputs` | connections | |
| 7 | `SignalInputs` | runtime | |
| 8 | `DocumentInputs` | storage | |
| 9 | `RequestBoundInputs` | runtime | |
| 10 | `TrustedProxyInputs` | proxy | |
| 11 | `RbacExemptionInputs` | identity | The admin surface: the exemption defaults follow `ADMIN_PREFIX` and `ADMIN_LOGIN_PROVIDER` |
| 12 | `ContentTypeInputs` | runtime | |
| 13 | `AuthenticationInputs` | identity | The admin surface, as for block 11 |
| 14 | `ToolRuntimeInputs` | runtime | |
| 15 | `ClusterInputs` | storage | |
| 16 | `ToolTimeoutInputs` | runtime | Builds the runtime plan |
| 17 | `ProviderAndCsrfInputs` | identity | Builds the identity plan |
| 18 | `RoutingInputs` | proxy | The identity plan (cookie-session delegation) and whether `POLICY_FILE` is set (host-bound routes) |
| 19 | `EgressInputs` | egress | |
| 20 | `StateBackendInputs` | storage | |
| 21 | `AuthorityEventInputs` | storage | The identity, Connections and runtime plans: every store and every cluster-only setting is paired with the backend that reads it. Builds the storage plan. |

Three properties follow:

- **One pass reports everything.** A refused input still yields a placeholder
  value (its default), so every later block checks its own inputs. The plan is
  validated only when no stage found anything; otherwise no plan is returned.
- **Problems keep their legacy order.** A stage parses all of its inputs
  before it checks a rule, while the legacy parser checked some rules between
  two reads. Each finding records the inventoried input after which the legacy
  parser reported it, and the report is sorted on that, stably
  (`stage::Checked::report`).
- **Domains see only validated values.** A cross-domain rule receives another
  domain's plan, never its raw inputs.

## Outputs

### The plan

`ConfigPlan` (`gateway-config/src/compiler/plan.rs`) holds one validated plan
per domain: `listeners`, `identity`, `proxy`, `storage`, `connections`,
`egress`, and `runtime`. Each records the provenance of its inputs:

```rust
pub struct Provenance {
    pub setting: &'static str,
    pub source: Source, // Default | Environment | Bundle | Profile | Bootstrap
}
```

`setting` is an inventory name and `source` is one of five kinds
(`stage::Source`): `Default` when the documented default applied,
`Environment` when the process environment set the value, `Bundle` when a
field of the pinned deployment document set it, `Profile` when the selected
bundle profile supplied its default, and `Bootstrap` when a validated host
bootstrap locator supplied it. Environment mode records only `Default` and
`Environment`. When the bundle reader compiles a deployment,
`ConfigPlan::mark_bundle_sources` re-marks each `Environment` record as
`Bootstrap` for a bootstrap input, `Profile` for the development
`LISTEN_ADDR` default and `Bundle` otherwise. In environment mode a blank
value that means unset is `Default` and a blank value that clears a list is
`Environment`. Both fields are fixed text chosen by the gateway, so
provenance cannot carry a value or a locator however it is printed.
`ConfigPlan::provenance` returns every input's record in inventory order.
`GET /config` reports the ones that are not `Default`, and `ggctl status` and
the Setup Center show them.

The gateway's `config::into_config` consumes the plan and returns the legacy
`Config` that startup and the one-shot commands build from. It moves every
value across unchanged and hands the locators over as the plain paths
activation opens (`TlsMaterial::into_files`, `DatabasePlan::into_settings`).
It destructures every domain plan field by field, so a setting the compiler
adds does not build until the gateway carries it. There is no conversion
back.

### Refusals

A refusal is a `ConfigError` with two parallel lists, one entry per problem,
in the legacy order:

- **Problems** (`ConfigError::problems`, and its `Display`) are the
  operator-facing report the gateway has always printed. A problem names its
  setting and may quote the value it refuses. That is right for a gateway
  describing its own environment back to the operator who set it, and wrong
  for anything that must not echo values.
- **Diagnostics** (`ConfigError::diagnostics`) are the same problems without
  values. Each `ConfigDiagnostic` carries the inventoried variable the problem
  begins with, a code describing how that variable was set, the rule that
  refused it, and a message built from those and fixed text alone. Nothing in
  a diagnostic is copied from a value or from a problem's wording, so it is
  value-free by construction rather than by redaction. `ggctl --env` reports
  them; `import-standalone` keeps only the leading setting names of the
  problems instead.

Both are public on `gateway_config::compiler::ConfigError`, as `problems()`
and `diagnostics()`.

#### Codes

| Code | The variable the problem begins with |
| --- | --- |
| `Unset` | is not set |
| `Empty` | is set to an empty or whitespace-only value |
| `NotUnicode` | is not valid Unicode |
| `Refused` | is set to a value that was refused, on its own or with another setting |
| `Unattributed` | is not an inventoried variable; no problem the compiler reports today has this shape |

#### Rules

`Value` is the refusal of one input's own value. Every other rule relates
inputs. `stage_tests::every_rule_is_reported_by_name_in_the_diagnostics`
reaches each rule, and `stage_tests::the_compiler_contract_lists_every_rule`
holds this table to `diagnostic::ConfigRule`.

| Rule | Refuses |
| --- | --- |
| `Value` | An input's own value: it does not parse, is out of bounds, or is not an accepted word. |
| `AdminListenerCollision` | `ADMIN_LISTEN_ADDR` on the data listener's address. |
| `GrpcListenerCollision` | `GRPC_LISTEN_ADDR` on the data or admin listener's address. |
| `TlsMaterialUnpaired` | Certificate and key files not set together, or not one key per certificate chain. |
| `AdminTlsWithoutAdminListener` | Admin TLS material without a separate admin listener. |
| `ClientCertificateAuth` | Client-certificate authentication without TLS, a CA bundle, or an identity source, or a CA or CRL file while the mode is `off`. |
| `ClientCertIdentitySourceUnused` | An identity source while both listeners' client-certificate modes are `off`. |
| `AdminSessionSettingsWithoutMode` | Admin session settings without a session mode that reads them. |
| `AdminSessionIdleTimeoutBounds` | An idle timeout outside 1 and the session's absolute lifetime. |
| `JwtAudienceRequired` | `JWT_JWKS_URL` without `JWT_AUDIENCE`, while `AUTH_PROVIDERS` is unset. |
| `AdminLoginProviderUnusable` | An `ADMIN_LOGIN_PROVIDER` that cannot serve the admin login. |
| `AdminSessionRequirements` | An admin session store without the login, authentication, CSRF protection, or HTTPS redirect it relies on. |
| `AdminSessionCsrfExemption` | CSRF exemptions for admin API routes while an admin session store is on. |
| `TrustedProxyNetworksRequired` | `TRUST_PROXY_HEADERS` without a trusted proxy network. |
| `CookieSessionDelegation` | A route delegating the cookie session without the authentication and CSRF settings it relies on, or overlapping an exemption. |
| `UpstreamRoutingSourcesExclusive` | `UPSTREAM_URL` and `UPSTREAM_ROUTES` together. |
| `HostRoutesRequirePolicy` | A host-bound route without `POLICY_FILE`. |
| `SecretsRootRequired` | A file-backed secret alias or a keyring without `CONNECTION_SECRETS_ROOT`. |
| `LocalKeyringRequiresConnectionsStore` | `CONNECTION_LOCAL_SECRET_KEYRING` without `CONNECTIONS_SQLITE_PATH`. |
| `SecretAliasIdReserved` | A provider alias reusing an operator secret alias's ID. |
| `ClusterMemberStaleWindow` | A `CLUSTER_MEMBER_STALE_MS` shorter than the heartbeats a live replica may miss. |
| `ClusterModeRequirements` | `STATE_BACKEND=postgres` without the deployment ID, the database URL file, or a keyring it requires. |
| `LocalAuthorityInClusterMode` | A local file or SQLite store while PostgreSQL is the authority. |
| `AdminSessionStoreBackend` | An admin session store the state backend cannot host. |
| `ClusterSettingInStandaloneMode` | A cluster-only setting while `STATE_BACKEND` is `sqlite`. |
| `PayloadCaptureDestination` | Standalone payload capture without `DISCOVERY_SQLITE_PATH`. |
| `AuthorityEventSinkRequirements` | An authority-event sink without its pseudonym key alias or, for the file sink, its file. |
| `AuthorityEventMaterialUnused` | Authority-event material the configured sink never reads. |
| `AuthorityPseudonymKeysDistinct` | The current and previous pseudonym key aliases naming the same alias. |
| `AuthorityEvidenceDeliveryRequired` | `AUTHORITY_EVIDENCE_DURABILITY=required` with `AUTHORITY_EVENT_SINK=none`, in either mode: a cluster replica would journal evidence that is never delivered, and a standalone gateway's stores would record evidence that is never delivered. |
| `AuthorityEvidenceUnsupportedConfiguration` | `AUTHORITY_EVIDENCE_DURABILITY=required` with a setting that enables an authority change the evidence inventory marks unsupported in this mode: `ADMIN_SESSION_MODE=standalone_memory`. A configuration these two rules accept is still refused by serving startup, after the compiler and before preflight, until #242 evidences configuration activation (`authority_evidence_activation_unevidenced`). That refusal is an I/O question, not a rule: the compiler accepts the configuration, and so does `ggctl`. |
| `SourceSelection` | The selected source is unavailable, its selectors are invalid or missing, or an ordinary environment setting would create a competing authority. |

Codes and rules are Rust enums. `ConfigRule::as_str` gives every rule
(`ConfigRule::ALL`) a stable name, its variant name in snake case
(`admin_listener_collision`), and `ggctl`'s report format (`GgctlReport`)
publishes those names and one `config` code per code (`config.refused`,
`config.unset`, ...; see [docs/ggctl.md](../ggctl.md#config-diagnostics)).
From now on a rule's meaning is part of that format's contract: renaming or
removing one needs a new report version.

## Sensitivity wrappers

A configuration names secret material in two ways: by value, which only the
legacy `AUTH_PROVIDERS` format allows, and by locator, which says where the
material is kept. A locator is sensitive too, because it maps where a
deployment keeps its keys. The compiler resolves neither. It carries each in a
type whose `Debug` output does not show it:

| Material | Inputs | Carried as | Prints as |
| --- | --- | --- | --- |
| Any raw value | Every input, before parsing | `stage::RawInput` | Nothing: it implements neither `Debug` nor `Display` |
| Inbound TLS private keys | `TLS_KEY_FILE`, `ADMIN_TLS_KEY_FILE` | `SecretLocator` inside `TlsMaterial` | `SecretLocator(<redacted>)` |
| The database connection string's file | `DATABASE_URL_FILE` | `SecretLocator` inside `DatabasePlan` | `SecretLocator(<redacted>)` |
| The secrets root, operator secret aliases, the three keyrings, the five provider documents | `CONNECTION_SECRETS_ROOT`, `CONNECTION_SECRET_ALIASES`, `CONNECTION_LOCAL_SECRET_KEYRING`, `ADMIN_LOGIN_KEYRING`, `RATE_LIMIT_KEYRING`, `CONNECTION_*_PROVIDER` | The Connections configuration types | Redacted, or as counts, by each type's own `Debug` |
| An OIDC client secret | `AUTH_PROVIDERS[].client_secret` | `AuthProviderConfig`, by value | `<redacted>` |
| Static request header values, client identity locators, URL query parameters | `UPSTREAM_ROUTES`, `MCP_UPSTREAM_SERVERS`, `UPSTREAM_URL` | `ProxyPlan` | Counts and booleans: how many routes and servers, and whether an upstream URL is set |

The client secret is the one secret value in the plan. The legacy document
holds it inline; making it a reference is an input-format change for #242's
bundle format, not a change to this stage. The deployment document already
takes it only as a secret reference (`admin_login.client_secret`), and the
URLs and static headers above only as references or not at all
([structured settings](../configuration-bundles.md#structured-settings)).
The bundle front end passes each such reference to the compiler as a typed
slot (`SecretSlots`): the setting and the pointer into its value, holding no
value and never the alias. A slot counts as present and its value is never
read, so the rules that need the value (URL checks, the route's body-limit
destination, the HTTPS clause of `forward_cookie_session` and a pool
endpoint's `client_identity_pem_path` HTTPS clause) are skipped for that slot,
and every other rule runs. Serving must check those skipped rules with the
resolved value. A login client secret slot satisfies
the admin-login rule only on the provider entry whose trimmed name
`admin_login.provider` names. The compile returns the bundle's references
beside the plan, unchanged, and no plan built with a slot is retained or
bound.

What the contract covers, and what holds it:

- **No plan prints a secret or a locator**, whether a domain plan, the
  provenance, or the whole `ConfigPlan`
  (`stage_tests::no_plan_prints_a_secret_or_a_secret_locator`).
- **Diagnostics never carry a value**
  (`parity_tests::no_diagnostic_carries_a_value_even_when_every_input_holds_a_canary`,
  `parity_tests::no_diagnostic_carries_a_secret_or_locator_from_a_structured_input`).
- **A refusal does not carry the secrets or locators of settings it is not
  about**, in its problems, its `Debug`, or its diagnostics
  (`stage_tests::a_refusal_reports_no_secret_or_locator`). A problem may still
  quote the value it refuses.
- **A secret reference slot never receives a value, and no alias reaches the
  compiler or its outputs.** The compiler's inputs and slots hold pointers
  only; the plan's `Debug`, its problems and diagnostics, the deployment's
  `Debug`, and `ggctl validate`, `doctor` and `diff` output in every format
  carry no alias (`tests::a_slot_never_receives_a_value`,
  `bundle::tests::no_alias_reaches_the_compiler_or_its_outputs`, and ggctl's
  `validate::tests::no_validate_doctor_or_diff_output_carries_a_reference_alias`).
- **The static-configuration fingerprint does not depend on secrets or their
  locators.** Two configurations that differ only in them get the same
  fingerprint
  (`gateway/src/config/fingerprint_tests.rs`,
  `the_fingerprint_is_the_same_whatever_the_secrets_and_their_locators_are`;
  the fingerprint is computed from the gateway's `Config`).
  A route's upstream TLS material locators are deliberately part of it, because
  they decide which trust the route carries.
- **The compiler logs one thing**: a warning naming the setting when an audit
  retention of `0` days disables pruning. It carries no value.

What the contract does not cover:

- **`Config`, after `into_config`.** It is activation's input, holds the
  locators as plain strings, and derives an ordinary `Debug` that prints them
  and the route documents in full. Do not log, serialize, or report a
  `Config`.
- **Problems.** They are for the operator who set the values, as above.
  Anything that reports another deployment's configuration, or reports
  configuration anywhere but the gateway's own startup output, uses
  diagnostics.

## The zero-I/O guarantee

Compiling a configuration does no I/O except asking the reader for values and
logging the one warning above. In particular, `compile`:

- opens, reads, creates, inspects, or canonicalizes no file or directory;
- resolves no host name and opens no socket, so no DNS, TLS, HTTP, OIDC
  discovery, JWKS fetch, MCP, or upstream request;
- opens, creates, or migrates no SQLite or PostgreSQL store;
- calls no secret provider and reads no key file;
- starts no process, thread, or task.

So a configuration can name files that do not exist and hosts that do not
resolve and still compile. The checks that need the world (a key file that
cannot be read, a store that cannot be opened, an issuer that does not answer)
happen in the startup stages after the compiler, and fail startup there.

What holds it:

1. **Shape.** Every stage is a function of its block's values and other
   domains' plans. `compile` takes nothing but the reader, and no stage is
   given one.
2. **A source scan.**
   `stage_tests::the_compiler_modules_name_no_input_or_output_api` reads the
   whole compiler module, every file of `gateway-config/src/compiler.rs` and
   `gateway-config/src/compiler/` but its tests, found by walking the
   directory so a stage added later is covered without being listed, and the
   other `gateway-config` modules the stages call into (path matching, issuer
   and cookie-name canonicalization, the route and Connection ID shapes, the
   request bounds, the TLS, admin session and discovery settings, the
   Connections document validators, and the semantic diff engine the plan
   diff feeds). It refuses any line of code (outside comments and string
   literals) naming a file, socket, resolver, process, Tokio, Hyper, SQLite,
   or PostgreSQL API, or an environment variable read, and counts their
   logging. It sees only those files; header parsing, the one other call, is
   the `http` crate's. `scripts/check-egress-only.sh` separately refuses the
   outbound HTTP client anywhere outside `gateway/src/egress.rs`.
3. **Behavior.**
   `stage_tests::the_stages_carry_locators_and_destinations_without_touching_them`
   compiles a configuration of absent files and `.invalid` hosts and finds
   each carried unchanged and nothing created.
   `bootstrap_tests::compiling_touches_nothing_the_configuration_names` runs
   serving startup against a recording double, in standalone mode and in
   cluster mode with `DATABASE_AUTO_MIGRATE=true`, and its preflight, the first
   call after the compiler returns, finds the configured directory still
   absent.

Two limits. The reader is the caller's: the gateway's `process_environment`
reads the process environment, and the import reader is a map the import
parsed from its file before compiling. And the bundle reader
(`gateway_config::bundle`) does read files, beneath the bundle root it is
given. It is not part of the compiler, the scan does not cover it, and
nothing at startup calls it.

## Startup

`bootstrap::start_serving` runs the compiler first and alone, converts the
plan once with `config::into_config`, and then runs the stages of
`StartupStages` in order, each given that one `Config`:

1. **Preflight** proves the configured authority can be served: the backend
   this build carries and, in cluster mode, the database foundation, the
   control-plane seeds, the keyrings, and this boot's membership row.
2. **Activation** builds the gateway: metrics, the listeners' TLS material,
   the audit sinks, every store, client, and background task, and the
   routers. It binds nothing.
3. **Serving** binds the listeners and serves until shutdown.

A refused configuration reaches no stage. Under
`AUTHORITY_EVIDENCE_DURABILITY=required` startup also stops after the
conversion and before preflight, with
`authority_evidence_activation_unevidenced`, so no stage runs: nothing
records the activation of the configuration until #242
([required-durability mode](../authority-evidence.md#required-durability-mode)).
When a stage fails before any
listener served, what preflight published (the membership row) is withdrawn,
and background work activation started is stopped within
`SHUTDOWN_TIMEOUT_MS`, before the error is returned. The stages run the startup
work in the order it always ran, so effective values, configuration errors,
and their order are what `Config::from_env_vars` has always produced. The one-shot
commands use the compiler through `bootstrap::command_config` and run none of
these stages.

`bootstrap_tests.rs` runs the sequence against a recording double: a refused
configuration reaches no stage, each failure withdraws what was published, and
a failure after serving began is returned unchanged.

## Platform adapters

An adapter that sets the gateway's environment for a platform is part of the
contract only through the variables it passes. The Cloudflare wrapper
(`cloudflare/src/config.ts`) forwards an exact allowlist,
`GREEN_GATEWAY_ENV_KEYS`. The field catalog marks each field forwarded or
excluded, with the reason for every exclusion, and
`gateway/tests/env_example.rs`
(`cloudflare_forwarding_matches_supported_gateway_env_vars`) holds the
allowlist to the forwarded fields and the [Cloudflare
guide](../deployment/cloudflare.md) to the excluded ones, so a new setting
cannot be silently left out.

The wrapper forwards only non-empty, non-whitespace string bindings, so on
Cloudflare a blank value always arrives as unset. For a blank-is-unset
setting that changes nothing. For a blank-is-refused setting the default
applies instead of a startup refusal. For the four lists a blank value clears,
the default applies instead of an empty list; set the binding to `,` to clear
one. See [Deploy GreenGateway on
Cloudflare](../deployment/cloudflare.md#blank-values).

## Extension points for #242

ADR-0008 places the compiler under bundle mode, `ggctl validate`, offline
doctor, and the Setup Center. Today's compiler covers stages 2 to 5 of the
ADR's pipeline (document validation, normalization, typing of secret
locators, and cross-field validation) for the environment only, and with the
bundle reader beside it in `gateway-config`, `ggctl` can link stages 1 to 5.
What a #242 slice can build on, and what it must add:

### A second source

The stages consume values, not a reader, so another front end can feed them
without a second parser or validator. Today every input is a `RawInput`
holding the string a reader returned, and `Source` has two variants,
`Default` and `Environment`. A bundle front end must:

- produce the same block inputs and run the same stage functions, so that a
  setting means the same thing from either source and the parity goldens keep
  holding for the environment;
- record its own `Source` variant (the ADR names `bundle`, `ledger`,
  `bootstrap`, and `store`) instead of reporting bundle values as
  `Environment`;
- use the ADR's source-selection checks before the stages, because the stages
  assume one coherent source. `compiler::source::select` performs those
  checks for gateway startup, one-shot configuration and offline environment
  files. Native serving startup reads the selected mount, binds its standalone
  state directory and the host's bootstrap inputs, and serves the compiled
  plan. One-shot configuration and offline environment-file checks perform no
  mounted reads. It compiles a deployment with secret references
  twice: with slots, which yields the aliases the host declares, then with the
  resolved values, so every rule a slot skipped runs. A bundle that selects
  PostgreSQL, and ledger mode, are still unavailable.

The bundle reader in `gateway-config` (`bundle::read_bundle`) validates a
bundle's files, digests, documents, and profile today. Its deployment document
carries the profile and every catalog field with a document path, in the
closed sections those paths imply (`bundle::settings`), each held to its
catalog type and its own bounds; the parity tests below hold those bounds to
this compiler. The bundle reader maps public egress and runtime fields into
their existing stages for offline validation, including hostname grammar,
NAT64 prefix and overlap checks, and credentialed CORS restrictions. Decimal
runtime bounds and rates use their canonical spelling. The reader also runs the shared
authentication-provider and admin-login validation. It passes the presence of
the login client's typed secret reference to that rule without resolving it.
The listener adapter runs the compiler's address and client-authentication
rules over public bind addresses and declared TLS intent. Development binds
must be loopback. Files referenced by a host still need activation checks.
When a deployment supplies all inputs offline, the reader runs the shared
`ConfigPlan` compiler on the complete projection. Document and profile
values have their own provenance. A mounted policy satisfies the host-route
requirement by presence, and the plan carries no writable policy path for it.
The reader retains the plan with its pinned deployment. A deployment that
holds secret references is compiled with each reference as a typed slot that
holds no value, and the compile's refusals are reported, but its plan is
never retained. A deployment that needs other external bindings, such as
local store paths, required listener TLS files or PostgreSQL, can be
validated offline only for the stages whose inputs are available.

Native preflight binds the public and admin listener certificate, key, CA and
CRL locators to the pinned deployment's requested TLS and client-certificate
modes. Supplied locators carry `Bootstrap` provenance. The shared listener
parser checks certificate lists and their key pairs before any TLS file opens.

Native bundle preflight can supply the fixed SQLite filenames beneath a locked
standalone state directory. The compiler marks these settings as `Bootstrap`,
and the resulting standalone plan holds the directory lock. A second process
receives `state_dir.locked` while the plan exists. A compilation refusal or
pending host input releases the lock without opening a store.

Serving from a mounted bundle still requires profile enforcement, resource
ownership checks, secret resolution and activation. A compile with secret
references is never bound: standalone and mounted binding report its
refusals and return no plan for it.

### Reports

`ConfigDiagnostic` is the form a validate or doctor report carries for
environment configuration: it is value-free by construction and names the
setting, how it was set, and the rule. `ggctl --env` reports it with stable
codes and rule names (see [Rules](#rules)), located by the line of the
setting's effective assignment. Provenance is recorded per
input, and explains where a field came from in `GET /config`, `ggctl status`
and the Setup Center.

### The field catalog

`gateway_config::catalog` (`gateway-config/src/catalog.rs`, issue #242 PR 3)
describes every inventoried input, in inventory order: a stable identifier
(the variable in lower case), the domain whose plan holds it, its type with
integer bounds, decimal range or accepted words, its default (a literal, unset,
or derived from named fields), its blank-value rule, its sensitivity and what
a report may show of it, which state backend it is for, what it becomes in a
bundle (a deployment field, one of ADR-0008's bootstrap inputs with its
category, a bundle resource, part of the legacy JWT provider a bundle cannot
express, or a host path the ADR has not placed yet), its reload class, and
whether the Cloudflare wrapper forwards it and why not. It is rendered as
[`docs/configuration-catalog.json`](../configuration-catalog.json), which
`docs/schemas/configuration-catalog.v1.schema.json` describes, and as
[`docs/configuration-catalog.md`](../configuration-catalog.md), which states
each field's reload class, bundle or ledger source, conflict rule and
Cloudflare forwarding and no field's value.

The catalog describes the compiler and is never a second validator: nothing
reads it at startup. It is checked against the compiler rather than written
beside it:

| What | Held to | By |
| --- | --- | --- |
| The fields and their order | `CONFIG_INPUTS` | `catalog_tests::the_catalog_lists_exactly_the_compilers_inventory_in_its_order` |
| Domains | The block that reads each input | `stage_tests::the_field_catalog_places_every_input_in_the_domain_that_reads_it` |
| Literal defaults | Compiling with the default set explicitly gives the unset configuration | `catalog_tests::every_literal_default_compiles_to_what_leaving_the_field_unset_does` |
| Integer bounds, decimal ranges, accepted words | The values the compiler accepts and refuses on their own | `catalog_tests::every_integer_range_is_the_range_the_compiler_accepts`, `every_decimal_range_is_the_range_the_compiler_accepts`, `every_choice_and_boolean_accepts_exactly_its_words` |
| Blank-value rules | The compiler's answer to an empty value | `parity_tests::every_input_treats_a_blank_value_by_one_of_three_legacy_rules` |
| State backends | What each backend refuses | `catalog_tests::each_state_backend_refuses_only_the_other_backends_fields` |
| The configuration reference | One entry per field, a `Default:` line stating the catalog's default, any stated `Range:` | `catalog_tests::the_configuration_reference_states_every_fields_default` |
| `.env.example` | Every field assigned once, to its default or left blank where blank means unset, so copying the file configures exactly the defaults | `catalog_tests::the_env_example_assigns_every_field_its_default` |
| Bootstrap inputs | ADR-0008's bootstrap table | `catalog_tests::the_bootstrap_fields_are_adr_0008s_bootstrap_inputs` |
| Sensitivity | The [sensitivity wrappers](#sensitivity-wrappers) table | `catalog_tests::the_secret_fields_are_the_compiler_contracts_sensitive_inputs` |
| Document paths | The deployment schema's settings, and the schema rendered from the catalog | `catalog_tests::the_deployment_schema_defines_exactly_the_catalogs_document_paths`, `bundle::settings::tests::the_committed_schema_is_the_rendered_schema` |
| Deployment-document bounds | The values the compiler accepts on their own, at every bound and for generated values | `catalog_tests::the_deployment_document_accepts_exactly_what_the_compiler_accepts`, `generated_integer_settings_agree_with_the_compiler`, `generated_decimal_settings_agree_with_the_compiler_and_canonicalize_exactly` |
| Structured forms of the JSON documents | The compiler's own types (`RawAuthProviderConfig`, `UpstreamRouteConfig` and the route types, `McpUpstreamServerConfig`), and the environment form | `bundle::settings::structured_tests::every_form_lists_exactly_its_compiler_types_members`, `every_environment_fixture_converts_to_a_document_that_compiles_to_the_same_values` |
| Cloudflare | `GREEN_GATEWAY_ENV_KEYS` and the Cloudflare guide | `env_example::cloudflare_forwarding_matches_supported_gateway_env_vars` |
| The rendered catalog | `render_json` and its schema | `catalog::tests::the_committed_catalog_is_the_rendered_catalog`, `the_rendered_catalog_matches_its_published_schema` |
| The rendered reference | `render_reference` | `catalog::tests::the_committed_reference_is_the_rendered_reference`, `the_reference_has_one_row_per_field_in_catalog_order`, `the_reference_states_no_field_value`, `the_reference_legends_repeat_the_catalog_documentation` |

A bound or default the compiler gets from another setting is not a field's
own: `ADMIN_SESSION_IDLE_TIMEOUT_SECS` may not exceed the session's lifetime,
and `CLUSTER_MEMBER_STALE_MS` must cover the heartbeats a live replica may
miss. Those stay the compiler's cross-field rules (see [Rules](#rules)); the
catalog's range is what a value is accepted or refused for on its own.

What the catalog does not hold yet, because nothing decides or checks it
today:

- **A host path ADR-0008 does not place.** `AUTHORITY_EVENT_FILE` is
  neither a bootstrap input nor a bundle resource; the catalog marks it
  `unplaced`, and the bundle front end must refuse it until the ADR decides.
  (`OPENAPI_SPEC_PATH`, which the ADR makes not representable in `v1alpha1`,
  is catalogued `not_representable` with the legacy JWT provider.)
- **Membership of the static-configuration fingerprint, and doctor checks.** `ha.rs` stays the
  authority on the fingerprint.
- **Renderer coverage.** A native, Compose, or Kubernetes deployment sets
  the environment directly, so every field is available there; no renderer
  exists to check yet.

### The compiler in `gateway-config`

ADR-0008 does not allow `ggctl` to approximate the gateway, so the compiler
moved into `gateway-config` whole, with the validators it calls, in two
steps. First the I/O-free leaves: the Connections secret provider, alias and
keyring documents and the Connection ID grammar, the stable route ID grammar,
issuer canonicalization, the cookie-name grammar, the JWKS key age bounds,
the admin session settings, the inbound TLS and client-certificate modes, the
request bounds, path matching, and the discovery signal and suggestion
defaults. Then the compiler itself, as `gateway_config::compiler`: the
inventory, the stages and the plan they build, the diagnostics and
`ConfigError`, the settings with their defaults and bounds, the JSON setting
types the inputs parse into (`AuthProviderConfig`, `UpstreamRouteConfig`,
`McpUpstreamServerConfig`, `InboundClientAuthConfig` and the rest), and the
semantic diff of two plans (`compiler::semantic_diff::plans`). The gateway
re-exports all of it from the paths it moved out of
([the module map](application-modules.md#shared-configuration-contracts)), so
no call site changed.

The parity goldens, stage tests and catalog tests moved with the code and
hold the compiler's plans, rather than the gateway's `Config`, to the same
expected values. What stays in the gateway is what needs the gateway:
`Config` and its conversion from a plan, the process-environment reader and
its table of the gateway's other environment reads, the fingerprint test,
and the `config_tests` suite, which still holds `Config::from_env_vars` to
every setting. The bundle diff with the production policy and tools
validators followed them into `gateway-config` with those validators
(`semantic_diff::compare_production_bundles`).

`ggctl validate`, `ggctl doctor` and `ggctl diff` compile an environment file
(`--env`) with the gateway's own compiler, through the `KEY=VALUE` grammar in
`gateway_config::env_file` that `gateway import-standalone` reads too, and
report diagnostics, never problems, because problems may quote values.

### Local filesystem checks and preflight

The ADR's optional local filesystem stage (existence, type, permissions, and
containment of the files a configuration names) does not exist as a separate
step. Today those properties are discovered when preflight or activation opens
the files, and preflight is part of serving startup, not callable on its own.
An offline doctor needs a read-only filesystem stage that runs after the
compiler and before any preflight. It must not live in the compiler modules,
which the zero-I/O scan holds to no I/O.

## Changing the compiler

- **A new variable** gets a constant, an entry in `CONFIG_INPUTS` where its
  block reads it, a field in its block's inputs read in that block's `read`,
  its parse in the stage, a plan field, the gateway's `into_config` mapping,
  its comparison in the plan diff, an entry
  in the field catalog at the same position (its blank-value rule included,
  and the reason if the Cloudflare wrapper does not forward it), the
  regenerated `docs/configuration-catalog.json`, a `### NAME` entry in
  `configuration.md`, a line in `.env.example`, and, if it is forwarded, an
  entry in the Cloudflare allowlist.
- **Secret material** (a value or a locator) gets a wrapper that does not
  print it, and a canary in the stage tests' secret fixtures.
- **A new cross-field rule** gets a `ConfigRule` variant, a fixture in
  `stage_tests::rule_fixture`, and a row in [Rules](#rules).
- **No I/O in the compiler modules**, or in the `gateway-config` modules
  they call. Work that needs a file, a store, a provider, or the network
  belongs to a startup stage. A new file in the compiler module is scanned
  without being listed; a new `gateway-config` module outside it that the
  stages call gets an entry in the zero-I/O scan.
- **A changed golden is a behavior change.** The parity fixtures pin legacy
  semantics on purpose; a pull request that changes one says so in the
  CHANGELOG.
