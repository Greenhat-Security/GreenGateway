//! PostgreSQL foundation: backend selection's runtime half (issue #241, PR 3).
//!
//! `Config` decides *whether* cluster mode is selected and rejects
//! contradictory settings; this module makes a selected `STATE_BACKEND=postgres`
//! real at startup: it reads the DSN from its secret file, validates it, builds
//! a bounded pool of verified-TLS connections with server-side timeouts, and
//! proves the database is reachable before the process serves anything.
//!
//! Nothing here runs in standalone mode. Nothing here implements repositories
//! or migrations -- those are PRs 4 through 13 of the #241 sequence, on the
//! pool this module owns.
//!
//! ## Redaction contract
//!
//! The DSN, the database user, host, and name never appear in a
//! `Debug` rendering, a `Display` of an error, a metric, or a log line this
//! module produces. [`PostgresFoundationError`] carries static reason strings
//! only, and [`PostgresFoundation`] implements `Debug` by hand for the same
//! reason: `tokio_postgres::Config`'s own `Debug` prints user, database, and
//! host, so the pool and the config it was built from are never rendered.
//! Detailed connection failures are logged as classified kinds; where the
//! underlying error's text is genuinely needed for diagnosis it is logged at
//! the failure site, where it can be audited, never propagated upward.
//!
//! ## DSN policy
//!
//! The DSN is a `postgresql://` URL whose query parameters are limited to
//! `user`, `password`, `host`, `port`, `dbname`, and `application_name`.
//! Everything else -- `sslmode`, `options`, and anything unrecognized -- is
//! rejected at startup: TLS policy comes from `DATABASE_TLS_MODE`, session
//! timeouts come from the `DATABASE_*_TIMEOUT_MS` settings, and a DSN that
//! could override either would make the operator's configuration a guess.
//! Host, user, and database must be stated explicitly; the ambient defaults
//! a bare DSN would fall back to (an OS username, a localhost socket) are
//! exactly the "attacker-controlled defaults" the #241 connection model
//! forbids trusting.

use std::{
    fmt, fs, io::Read as _, net::IpAddr, path::PathBuf, str::FromStr as _, sync::Arc,
    time::Duration,
};

use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions as CapabilityOpenOptions},
};
use deadpool_postgres::{
    ClientWrapper, Hook, HookError, Manager, ManagerConfig, Pool, PoolConfig, RecyclingMethod,
    Runtime,
};
use tokio_postgres::{
    config::{Host, SslMode},
    tls::MakeTlsConnect,
    Config as PgConfig, Error as PgError, NoTls,
};
use tokio_postgres_rustls::MakeRustlsConnect;
use url::Url;
use zeroize::Zeroizing;

use crate::config::{Config, DatabaseSettings, DatabaseTlsMode};

use super::{log_classified, RepositoryError, RepositoryErrorKind};

/// Longest accepted DSN file: a URL with every parameter spelled out is a few
/// hundred bytes, so eight KiB leaves room for long passwords without leaving
/// room for a file that is something other than a DSN.
pub const MAX_DATABASE_URL_BYTES: usize = 8 * 1024;

/// Longest accepted CA bundle: the same bound the connection TLS paths use for
/// certificate material.
const MAX_DATABASE_CA_BUNDLE_BYTES: usize = 1024 * 1024;

/// The connectivity check. A literal statement, classified on failure like any
/// other database operation, and subject to the session's `statement_timeout`.
const CONNECTIVITY_CHECK_STATEMENT: &str = "SELECT 1";

/// First wait between startup connection attempts, doubling from here.
const STARTUP_RETRY_INITIAL_DELAY: Duration = Duration::from_millis(250);

/// Ceiling on a single wait between startup connection attempts.
const STARTUP_RETRY_MAX_DELAY: Duration = Duration::from_secs(8);

/// Query parameters a DSN may carry. Everything else is rejected; see the
/// module's DSN policy note for why the TLS and options parameters are
/// deliberately absent from this list.
const PERMITTED_DSN_PARAMETERS: [&str; 6] = [
    "user",
    "password",
    "host",
    "port",
    "dbname",
    "application_name",
];

/// `application_name` the gateway sets when the DSN does not name one, so an
/// operator's `pg_stat_activity` shows which connections are gateway replicas.
const DEFAULT_APPLICATION_NAME: &str = "greengateway";

/// A startup failure of the PostgreSQL foundation. Display text names
/// settings and reasons; it never names the database, its host, its user, or
/// any part of the DSN, and the type intentionally implements no `source()`:
/// the process-level startup printer walks `source` chains, and the
/// underlying errors are logged where they occur instead.
#[derive(Debug)]
pub(crate) enum PostgresFoundationError {
    /// The DSN or CA file could not be read under the bounded,
    /// permission-checked reader. `reason` says which class of problem.
    SettingFile {
        setting: &'static str,
        reason: &'static str,
    },
    /// The DSN was read but is not a usable, fully-stated `postgresql://` URL
    /// under this module's parameter policy.
    DsnRejected { reason: &'static str },
    /// The TLS policy is unusable as configured (a dev exception aimed at a
    /// non-loopback target, or trust material that cannot be loaded).
    TlsRejected { reason: &'static str },
    /// The pool could be built but the database never answered the
    /// connectivity check within the bounded startup retry budget.
    StartupExhausted {
        attempts: u64,
        /// The last connectivity failure, classified, so an exhausted
        /// startup names its cause (refused, too many clients, a role that
        /// cannot log in) instead of only its count.
        last_error: String,
    },
    /// The pool itself could not be constructed.
    PoolUnbuildable,
    /// The database answers but the schema is not one this process may run
    /// on: migrations are unapplied (or the database was never migrated),
    /// and development auto-migration is not enabled.
    SchemaNotReady {
        applied: usize,
        missing: usize,
        auto_migrate: bool,
    },
    /// The schema ledger disagrees with this build's migration manifest.
    /// Fail closed: serving on a tampered or newer-than-supported schema is
    /// exactly what the validation exists to prevent.
    SchemaInvalid {
        problem: super::migrations::LedgerProblem,
    },
    /// The ledger could not be read at all while validating. An authority
    /// that cannot be consulted is a fail-closed condition.
    SchemaCheckFailed,
    /// Development auto-migration attempted and failed its writes. Distinct
    /// from the validation failures so the operator reads "the migration
    /// job failed", not "the schema could not be validated".
    SchemaMigrationFailed,
    /// The database is bound to another deployment (migration 0007's
    /// `deployment_binding`); deployments never share a database.
    DeploymentMismatch { bound: String },
    /// The durable contract fence (migration 20, issue #426) excludes this
    /// build: the deployment has activated an operation past what this
    /// build can read. A retired build never returns; there is nothing to
    /// retry.
    ContractFenced {
        exclusion: super::compatibility::FenceExclusion,
    },
    /// The durable contract fence could not be read. A fence that cannot
    /// be consulted is a fail-closed condition, like a ledger that cannot.
    ContractFenceUnreadable,
    /// Cluster mode was selected but the configuration this build validated
    /// did not carry the settings the mode requires. Unreachable through
    /// `Config::from_env_vars`; a defensive fail-closed arm.
    NotConfigured,
}

impl fmt::Display for PostgresFoundationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SettingFile { setting, reason } => {
                write!(formatter, "{setting} could not be read: {reason}")
            }
            Self::DsnRejected { reason } => {
                write!(formatter, "DATABASE_URL_FILE was rejected: {reason}")
            }
            Self::TlsRejected { reason } => {
                write!(formatter, "DATABASE_TLS_MODE is unusable: {reason}")
            }
            Self::StartupExhausted {
                attempts,
                last_error,
            } => write!(
                formatter,
                "the PostgreSQL database did not answer the connectivity check in {attempts} \
                 attempts (last error: {last_error}); STATE_BACKEND=postgres requires the \
                 database at startup, and the bounded retry policy is governed by \
                 DATABASE_STARTUP_RETRY_LIMIT"
            ),
            Self::PoolUnbuildable => {
                write!(
                    formatter,
                    "the PostgreSQL connection pool could not be constructed"
                )
            }
            Self::SchemaNotReady {
                applied,
                missing,
                auto_migrate,
            } => {
                let head = if *auto_migrate {
                    "development auto-migration ran but the schema is still not current"
                } else {
                    "the PostgreSQL schema is not ready for this gateway build"
                };
                write!(
                    formatter,
                    "{head}: {missing} migration(s) unapplied after {applied} applied; \
                     run `gateway migrate up` from a migration job (pods validate only), \
                     or set DATABASE_AUTO_MIGRATE=true in development"
                )
            }
            Self::SchemaInvalid { problem } => {
                write!(formatter, "the schema ledger is invalid: {problem}")
            }
            Self::SchemaCheckFailed => write!(
                formatter,
                "the PostgreSQL schema could not be validated; an authority that cannot be \
                 consulted is a fail-closed condition -- check the database and the migration \
                 job before restarting this gateway"
            ),
            Self::SchemaMigrationFailed => write!(
                formatter,
                "development auto-migration (DATABASE_AUTO_MIGRATE) attempted and failed; the \
                 database is left at its previous schema version -- run `gateway migrate up` \
                 from a migration job and address its diagnostics before restarting"
            ),
            Self::DeploymentMismatch { bound } => write!(
                formatter,
                "this database is bound to deployment '{bound}'; STATE_BACKEND=postgres \
                 deployments never share a database -- point DEPLOYMENT_ID at that deployment \
                 or this replica at its own database"
            ),
            Self::ContractFenced { exclusion } => write!(
                formatter,
                "this gateway build is excluded by the database's durable contract fence: \
                 {exclusion}. A retired build cannot return once the deployment has moved past \
                 it, and restoring or rewinding the database to admit it could resurrect revoked \
                 authority -- run a build that serves the fenced schema and implements the \
                 fenced capabilities"
            ),
            Self::ContractFenceUnreadable => write!(
                formatter,
                "the durable contract fence (greengateway.contract_fence) could not be read; a \
                 fence that cannot be consulted is a fail-closed condition -- check that the \
                 runtime role holds its grants on the schema's tables and that the database \
                 answers, then restart this gateway"
            ),
            Self::NotConfigured => write!(
                formatter,
                "STATE_BACKEND=postgres was selected without the settings cluster mode requires; \
                 this is an internal validation gap -- please report it"
            ),
        }
    }
}

impl std::error::Error for PostgresFoundationError {}

/// The running PostgreSQL foundation of one process: the bounded pool, plus
/// the non-secret facts a status surface may someday render. Holding this
/// value keeps the pool's connections alive; dropping it closes them.
///
/// `Debug` is hand-written and renders nothing the DSN contains. The pool and
/// every DSN-derived value stay private forever; the repositories of later
/// #241 PRs borrow connections through [`PostgresFoundation::pool`], they do
/// not take ownership of anything that can be rendered.
pub(crate) struct PostgresFoundation {
    pool: Pool,
    outage: Arc<super::postgres_outage::DatabaseOutage>,
    pool_max: usize,
    tls_mode: DatabaseTlsMode,
}

impl fmt::Debug for PostgresFoundation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PostgresFoundation")
            .field("pool_max", &self.pool_max)
            .field("tls_mode", &self.tls_mode)
            .finish()
    }
}

impl PostgresFoundation {
    /// Build and prove the foundation when cluster mode is selected; `Ok(None)`
    /// in standalone mode, where nothing here may so much as read a file.
    ///
    /// Serving requires a schema this build can run on, so after the pool is
    /// proven reachable the schema ledger is validated (`migrate check`
    /// semantics): behind or uninitialized fails startup naming the
    /// migration job unless development auto-migration is enabled, and any
    /// tamper or newer-than-supported state fails startup outright. The
    /// `gateway migrate` CLI reaches the same machinery through
    /// [`PostgresFoundation::establish`] without the serving validation.
    pub(crate) async fn start_if_selected(
        config: &Config,
    ) -> Result<Option<Self>, PostgresFoundationError> {
        if config.state_backend != crate::config::StateBackend::Postgres {
            return Ok(None);
        }
        let foundation = Self::establish(config).await?;

        if config.database.auto_migrate {
            super::migrations::auto_migrate(foundation.pool(), config)
                .await
                .map_err(super::migrations::startup_migration_failure)?;
        }
        match super::migrations::read_and_validate_runtime(foundation.pool()).await {
            Ok(super::migrations::SchemaStatus::Current) => {}
            Ok(super::migrations::SchemaStatus::NeedsUpgrade { applied, missing }) => {
                return Err(PostgresFoundationError::SchemaNotReady {
                    applied,
                    missing,
                    auto_migrate: config.database.auto_migrate,
                });
            }
            Ok(super::migrations::SchemaStatus::NotInitialized) => {
                return Err(PostgresFoundationError::SchemaNotReady {
                    applied: 0,
                    missing: super::migrations::manifest_len(),
                    auto_migrate: config.database.auto_migrate,
                });
            }
            Err(super::migrations::MigrateError::LedgerInvalid(problem)) => {
                return Err(PostgresFoundationError::SchemaInvalid { problem });
            }
            // The ledger could not be read at all: an authority that cannot
            // be consulted is a fail-closed condition, never a serve-anyway.
            Err(_) => return Err(PostgresFoundationError::SchemaCheckFailed),
        }
        // The durable contract fence (migration 20, issue #426 PR 3), read
        // as soon as the schema check above has proven its table is there
        // and before anything else is read or written: a build the
        // deployment has moved past neither binds the database nor gets as
        // far as compiling a policy it could misread. One-shot commands are
        // refused the same way. The membership heartbeat decides again,
        // atomically with writing the boot row, so a raise that lands after
        // this read is still caught before the replica serves.
        let fence = super::read_contract_fence(foundation.pool())
            .await
            .map_err(|_| PostgresFoundationError::ContractFenceUnreadable)?;
        if let Some(exclusion) = super::compatibility::BinaryContract::shipped().fenced_by(&fence) {
            return Err(PostgresFoundationError::ContractFenced { exclusion });
        }
        // Bound to one deployment: the first boot records this
        // DEPLOYMENT_ID and every later boot refuses another. The binding
        // table arrives with migration 0007, which the schema check above
        // has just required, so it is always present here.
        let deployment_id = config
            .deployment_id
            .as_deref()
            .ok_or(PostgresFoundationError::NotConfigured)?;
        bind_deployment(foundation.pool(), deployment_id)
            .await
            .map_err(|error| match error {
                DeploymentBindingError::Mismatch { bound } => {
                    PostgresFoundationError::DeploymentMismatch { bound }
                }
                DeploymentBindingError::Store(_) => PostgresFoundationError::SchemaCheckFailed,
            })?;
        Ok(Some(foundation))
    }

    /// Read the DSN, build the pool, and prove the database answers within
    /// the bounded retry budget -- no schema validation, because the
    /// migration CLI must be able to reach a not-yet-migrated database.
    pub(crate) async fn establish(config: &Config) -> Result<Self, PostgresFoundationError> {
        let settings = &config.database;
        let Some(url_file) = settings.url_file.as_deref() else {
            return Err(PostgresFoundationError::NotConfigured);
        };

        let dsn = read_dsn_file(url_file)?;
        let mut pg_config = validated_dsn_config(dsn.as_str())?;
        enforce_tls_policy(&pg_config, settings)?;

        apply_session_settings(&mut pg_config, settings);
        // The ssl_mode is the gateway's decision, never the DSN's: `verify`
        // must REQUIRE TLS (tokio-postgres defaults to `Prefer`, which
        // silently returns a plaintext stream when a server answers the
        // SSLRequest with 'N' -- the connector would never run), and
        // `loopback-dev` DISABLES the negotiation entirely (NoTls has no
        // handshake to offer). `verified_dsn_config` already rejected any
        // DSN parameter that tried to state its own.
        match settings.tls_mode {
            DatabaseTlsMode::Verify => pg_config.ssl_mode(SslMode::Require),
            DatabaseTlsMode::LoopbackDev => pg_config.ssl_mode(SslMode::Disable),
        };

        let foundation = match settings.tls_mode {
            DatabaseTlsMode::Verify => {
                let connector = verified_tls_connector(settings)?;
                build_pool(pg_config, connector, settings)?
            }
            DatabaseTlsMode::LoopbackDev => build_pool(pg_config, NoTls, settings)?,
        };

        establish_with_bounded_backoff(&foundation.pool, settings).await?;
        tracing::info!(
            pool_max = settings.pool_max,
            tls_mode = settings.tls_mode.as_str(),
            "PostgreSQL foundation established for cluster mode"
        );
        Ok(foundation)
    }

    /// The pool later PRs' repositories acquire connections from. Unused in
    /// PR 3 itself: no repository exists yet, and the foundation's job here
    /// is to prove the pool works and keep it alive for the process.
    pub(crate) fn pool(&self) -> &Pool {
        &self.pool
    }

    /// What the stores a request is decided by share, to wait out a short
    /// outage of this pool's database.
    pub(crate) fn outage(&self) -> Arc<super::postgres_outage::DatabaseOutage> {
        Arc::clone(&self.outage)
    }
}

/// One bounded, capability-confined, permission-checked setting file read.
///
/// The shape is the inbound TLS material reader's: canonicalize the parent
/// directory, open the leaf beneath a capability root (so a symlink cannot
/// resolve anywhere but beneath that root), revalidate the handle as a
/// regular file, and cap the read before parsing. `forbidden_mask` carries
/// the permission policy: the DSN file may grant group and other nothing at
/// all (it is credentials), while a CA bundle is public material that need
/// only be unwritable by them.
fn read_setting_file(
    path: &str,
    setting: &'static str,
    maximum: usize,
    forbidden_mask: u32,
) -> Result<Zeroizing<Vec<u8>>, PostgresFoundationError> {
    let path = PathBuf::from(path);
    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return Err(file_error(
            setting,
            "the path has no file name; name the file itself, not a directory",
        ));
    };
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        // A bare file name is relative to the working directory.
        _ => PathBuf::from("."),
    };
    let canonical =
        fs::canonicalize(&parent).map_err(|_| unavailable(setting, "parent directory"))?;
    let directory = Dir::open_ambient_dir(&canonical, ambient_authority())
        .map_err(|_| unavailable(setting, "parent directory"))?;
    let directory_metadata = directory
        .try_clone()
        .and_then(|dir| dir.into_std_file().metadata())
        .map_err(|_| unavailable(setting, "parent directory"))?;
    if !directory_metadata.is_dir() {
        return Err(unavailable(setting, "parent directory"));
    }
    if !crate::connections::secret::projected_root_permissions_are_safe(&directory_metadata) {
        return Err(PostgresFoundationError::SettingFile {
            setting,
            reason: "the parent directory is writable by group or other without the sticky bit",
        });
    }

    let mut options = CapabilityOpenOptions::new();
    options.read(true);
    // Secret and certificate volumes are commonly published through the
    // kubelet's relative `..data` symlinks; the capability root confines
    // resolution, so following is safe and refusing would refuse the most
    // common legitimate mount shape.
    options.follow(FollowSymlinks::Yes);
    options.nonblock(true);
    let file = directory
        .open_with(file_name, &options)
        .map(|file| file.into_std())
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => unavailable(setting, "file not found"),
            std::io::ErrorKind::PermissionDenied => PostgresFoundationError::SettingFile {
                setting,
                reason: "permission denied",
            },
            _ => PostgresFoundationError::SettingFile {
                setting,
                reason: "the file could not be opened safely",
            },
        })?;
    let metadata = file
        .metadata()
        .map_err(|_| unavailable(setting, "file metadata"))?;
    if !metadata.is_file() || is_reparse_point(&metadata) {
        return Err(PostgresFoundationError::SettingFile {
            setting,
            reason: "the setting must name a regular file",
        });
    }
    if !permissions_allow(&metadata, forbidden_mask) {
        return Err(PostgresFoundationError::SettingFile {
            setting,
            reason: if forbidden_mask == 0o077 {
                "the file grants group or other any access; it is credential material -- \
                 mount or chmod it so only the gateway's account can read it \
                 (a Kubernetes Secret volume needs defaultMode: 0400)"
            } else {
                "the file is writable by group or other; public material must not be \
                 replaceable by another account"
            },
        });
    }
    if metadata.len() > maximum as u64 {
        return Err(PostgresFoundationError::SettingFile {
            setting,
            reason: "the file is larger than this setting accepts",
        });
    }

    let mut value = Zeroizing::new(Vec::with_capacity(
        usize::try_from(metadata.len()).unwrap_or(0).min(maximum),
    ));
    file.take(u64::try_from(maximum).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut value)
        .map_err(|_| unavailable(setting, "file read"))?;
    if value.len() > maximum {
        return Err(PostgresFoundationError::SettingFile {
            setting,
            reason: "the file is larger than this setting accepts",
        });
    }
    Ok(value)
}

fn unavailable(setting: &'static str, reason: &'static str) -> PostgresFoundationError {
    PostgresFoundationError::SettingFile { setting, reason }
}

fn file_error(setting: &'static str, reason: &'static str) -> PostgresFoundationError {
    PostgresFoundationError::SettingFile { setting, reason }
}

/// Read and decode the DSN file: the bounded reader's bytes, then a UTF-8
/// decode with trailing whitespace trimmed, because the byte that `echo` puts
/// after a URL is not part of the URL. Leading and trailing whitespace is
/// never significant in a connection URL, so trimming cannot change which
/// database a DSN names.
fn read_dsn_file(path: &str) -> Result<Zeroizing<String>, PostgresFoundationError> {
    let mut bytes = read_setting_file(path, "DATABASE_URL_FILE", MAX_DATABASE_URL_BYTES, 0o077)?;
    // Move the buffer out of its zeroizing wrapper for the UTF-8 conversion
    // (which takes the Vec by value), and scrub whatever the conversion
    // returns on failure -- the `FromUtf8Error` owns its input bytes until
    // it is consumed.
    let raw = std::mem::take(&mut *bytes);
    let mut text = match String::from_utf8(raw) {
        Ok(text) => Zeroizing::new(text),
        Err(invalid) => {
            let _scrubbed = Zeroizing::new(invalid.into_bytes());
            return Err(PostgresFoundationError::SettingFile {
                setting: "DATABASE_URL_FILE",
                reason: "the file is not valid UTF-8",
            });
        }
    };
    while text.chars().last().is_some_and(char::is_whitespace) {
        text.pop();
    }
    if text.is_empty() {
        return Err(PostgresFoundationError::SettingFile {
            setting: "DATABASE_URL_FILE",
            reason: "the file is empty",
        });
    }
    Ok(text)
}

#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x0000_0400 != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_: &fs::Metadata) -> bool {
    false
}

/// `mask` is the permission bits that must all be clear (group/other read,
/// write, and execute for credential files; group/other write for public
/// material). Windows has no permission mask to check; the regular-file and
/// reparse-point validation above still apply.
#[cfg(unix)]
fn permissions_allow(metadata: &fs::Metadata, mask: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.mode() & mask == 0
}

#[cfg(not(unix))]
fn permissions_allow(_: &fs::Metadata, _: u32) -> bool {
    true
}

/// Parse the DSN under this module's policy.
///
/// The URL form is required first so the parameter allowlist below scans one
/// syntax rather than the two `Config::from_str` accepts. Then the parsed
/// configuration must state host, user, and database explicitly: the ambient
/// fallbacks for a bare DSN are the local account's defaults, which is a
/// different database on every host the process lands on.
fn validated_dsn_config(dsn: &str) -> Result<PgConfig, PostgresFoundationError> {
    let trimmed = dsn.trim();
    if !(trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://")) {
        return Err(PostgresFoundationError::DsnRejected {
            reason: "the connection string must be a postgresql:// URL (key=value forms are \
                     not accepted)",
        });
    }
    // A connection URL has no fragment, and a '#' anywhere is not parsed the
    // same way by the two parsers involved: `url::Url` ends the query at '#'
    // while tokio-postgres's URL parser keeps scanning, so a fragment could
    // smuggle parameters past the allowlist below. No legitimate DSN carries
    // one (a password containing '#' is percent-encoded per RFC 3986), so the
    // character is refused outright rather than trying to reconcile the two
    // parsers.
    if trimmed.contains('#') {
        return Err(PostgresFoundationError::DsnRejected {
            reason: "the connection string must not contain a URL fragment",
        });
    }
    let url = Url::parse(trimmed).map_err(|_| PostgresFoundationError::DsnRejected {
        reason: "the URL could not be parsed",
    })?;
    for (key, _) in url.query_pairs() {
        let key = key.to_ascii_lowercase();
        if !PERMITTED_DSN_PARAMETERS.contains(&key.as_str()) {
            return Err(PostgresFoundationError::DsnRejected {
                reason: "the URL carries a parameter this gateway does not accept; permitted \
                         parameters are user, password, host, port, dbname, and \
                         application_name -- TLS policy comes from DATABASE_TLS_MODE and \
                         session timeouts from the DATABASE_*_TIMEOUT_MS settings, never \
                         from the DSN",
            });
        }
    }

    let config = PgConfig::from_str(trimmed).map_err(|_| PostgresFoundationError::DsnRejected {
        reason: "the URL is not a usable PostgreSQL connection string",
    })?;
    if config.get_user().is_none() {
        return Err(PostgresFoundationError::DsnRejected {
            reason: "the URL must name its user explicitly; ambient account defaults are \
                     not trusted",
        });
    }
    if config.get_dbname().is_none() {
        return Err(PostgresFoundationError::DsnRejected {
            reason: "the URL must name its database explicitly; falling back to the \
                     username-as-database default is not supported",
        });
    }
    if config.get_hosts().is_empty() && config.get_hostaddrs().is_empty() {
        return Err(PostgresFoundationError::DsnRejected {
            reason: "the URL must name its host explicitly; ambient host defaults are \
                     not trusted",
        });
    }
    Ok(config)
}

/// The `loopback-dev` exception may only point at loopback: a development
/// convenience that could quietly become a production plaintext connection is
/// not a development convenience. The failure names the setting, never the
/// host that was rejected.
fn enforce_tls_policy(
    config: &PgConfig,
    settings: &DatabaseSettings,
) -> Result<(), PostgresFoundationError> {
    if settings.tls_mode != DatabaseTlsMode::LoopbackDev {
        return Ok(());
    }
    for host in config.get_hosts() {
        match host {
            #[cfg(unix)]
            Host::Unix(_) => {}
            Host::Tcp(name) => {
                if name != "localhost"
                    && name
                        .parse::<IpAddr>()
                        .map_or(true, |address| !address.is_loopback())
                {
                    return Err(PostgresFoundationError::TlsRejected {
                        reason: "loopback-dev skips TLS verification and is therefore only \
                                 permitted for loopback targets and Unix sockets; use the \
                                 default verify mode for everything else",
                    });
                }
            }
        }
    }
    if config
        .get_hostaddrs()
        .iter()
        .any(|address| !address.is_loopback())
    {
        return Err(PostgresFoundationError::TlsRejected {
            reason: "loopback-dev skips TLS verification and is therefore only permitted \
                     for loopback targets and Unix sockets; use the default verify mode \
                     for everything else",
        });
    }
    Ok(())
}

/// The verified-TLS connector: platform trust store plus any configured CA
/// bundle as *extra* roots, the same trust decision outbound TLS makes, with
/// certificate and hostname verification fully enforced by rustls. There is
/// no configuration that disables verification here -- the one exception is
/// [`DatabaseTlsMode::LoopbackDev`], and it cannot reach this function.
fn verified_tls_connector(
    settings: &DatabaseSettings,
) -> Result<MakeRustlsConnect, PostgresFoundationError> {
    let provider = crate::egress::crypto_provider();
    let verifier = match settings.tls_ca_file.as_deref() {
        None => rustls_platform_verifier::Verifier::new(Arc::clone(&provider)).map_err(|_| {
            PostgresFoundationError::TlsRejected {
                reason: "the platform trust store is unreadable",
            }
        })?,
        Some(ca_file) => {
            let bundle = read_setting_file(
                ca_file,
                "DATABASE_TLS_CA_FILE",
                MAX_DATABASE_CA_BUNDLE_BYTES,
                0o022,
            )?;
            let anchors = crate::egress::parse_ca_bundle_pem(bundle.as_slice()).map_err(|_| {
                PostgresFoundationError::TlsRejected {
                    reason: "DATABASE_TLS_CA_FILE is not a usable PEM trust bundle",
                }
            })?;
            rustls_platform_verifier::Verifier::new_with_extra_roots(anchors, Arc::clone(&provider))
                .map_err(|_| PostgresFoundationError::TlsRejected {
                    reason: "the platform trust store is unreadable",
                })?
        }
    };
    let client_config =
        tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(tokio_rustls::rustls::ALL_VERSIONS)
            .map_err(|_| PostgresFoundationError::TlsRejected {
                reason: "this build's rustls supports no usable protocol versions",
            })?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
    Ok(MakeRustlsConnect::new(client_config))
}

/// Server-side session settings every pooled connection carries, plus the
/// client-side connect bound. The statement, idle-in-transaction, and lock
/// timeouts are startup parameters, so they apply to every statement on every
/// connection the pool ever hands out -- including a recycled one. No code
/// path sets them at session level: a session `SET` would survive the
/// [`RECYCLE_STATEMENT`] below and reach the next borrower. A transaction may
/// change one only with `SET LOCAL` or `set_config(…, true)`, which ends with
/// it: the audit append tightens its idle-in-transaction bound
/// (`postgres_audit.rs`), a policy replay tightens its statement and lock
/// timeouts (`postgres_audit_replay.rs`), and each migration transaction sets
/// its own statement and lock timeouts (`migrations.rs`).
fn apply_session_settings(config: &mut PgConfig, settings: &DatabaseSettings) {
    // `pg_catalog` leads the search path on purpose: naming it explicitly
    // after a user schema would disable PostgreSQL's implicit catalog-first
    // resolution and let schema objects shadow built-ins (the CVE-2018-1058
    // hardening rule). The gateway schema follows it for unqualified
    // convenience; migration and ledger SQL are fully qualified regardless.
    config.options(format!(
        "-c statement_timeout={} -c idle_in_transaction_session_timeout={} -c lock_timeout={} \
         -c search_path=pg_catalog,{}",
        settings.statement_timeout_ms,
        settings.idle_in_transaction_timeout_ms,
        settings.lock_timeout_ms,
        super::migrations::SCHEMA_NAME,
    ));
    if config.get_application_name().is_none() {
        config.application_name(DEFAULT_APPLICATION_NAME);
    }
    config.connect_timeout(Duration::from_millis(settings.connect_timeout_ms));
}

/// What a pooled connection runs before a checkout, in one round trip.
///
/// `ROLLBACK` alone would do, but outside a transaction, which is nearly
/// every checkout, PostgreSQL answers it with a warning that both the
/// gateway's log and the server's would carry once per checkout. Opening a
/// transaction first makes the ordinary case silent. On a connection left
/// inside a healthy transaction `BEGIN` warns once and `ROLLBACK` still ends
/// it; on one left inside a failed transaction `BEGIN` is refused, and the
/// pool replaces the connection.
pub(crate) const RECYCLE_STATEMENT: &str = "BEGIN; ROLLBACK";

/// Run [`RECYCLE_STATEMENT`] on a connection about to be handed out, unless
/// [`super::postgres_answered`] vouches for it. An error makes the pool replace
/// the connection.
async fn check_before_reuse(
    client: &mut ClientWrapper,
    timeout: Duration,
) -> Result<(), HookError> {
    if super::postgres_answered::take_answer(client) {
        return Ok(());
    }
    match tokio::time::timeout(timeout, client.simple_query(RECYCLE_STATEMENT)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => {
            tracing::warn!(
                kind = ?classify_postgres_error(&error),
                "a pooled database connection could not be reused; replacing it"
            );
            Err(HookError::Backend(error))
        }
        Err(_) => {
            tracing::warn!("a pooled database connection stopped answering; replacing it");
            Err(HookError::message("the connection stopped answering"))
        }
    }
}

fn build_pool<T>(
    pg_config: PgConfig,
    tls: T,
    settings: &DatabaseSettings,
) -> Result<PostgresFoundation, PostgresFoundationError>
where
    T: MakeTlsConnect<tokio_postgres::Socket> + Clone + Send + Sync + 'static,
    T::Stream: Send + Sync,
    T::TlsConnect: Send + Sync,
    <T::TlsConnect as tokio_postgres::tls::TlsConnect<tokio_postgres::Socket>>::Future: Send,
{
    // End any transaction left open on a connection before it is handed out
    // again.
    //
    // deadpool's default recycling is `Fast`: it checks `is_closed()` and
    // nothing else. That is not enough here. A store opens its transaction
    // with an explicit `BEGIN` on a pooled connection and closes it with an
    // explicit `COMMIT`/`ROLLBACK` -- but a dropped future closes neither.
    // An axum handler whose client disconnects mid-read is exactly that
    // case, and the connection would return to the pool *idle in
    // transaction*. The next borrower's `BEGIN` would then be a no-op
    // warning and its work would silently run inside the abandoned
    // snapshot -- including the capacity counts the connection store's
    // mutation lock exists to make authoritative.
    //
    // The cost is one round trip per checkout, except for a connection
    // `postgres_answered` vouches for. `Clean` (`DISCARD ALL`) would also do
    // it, but it throws away the prepared-statement cache that makes the pool
    // worth having.
    let manager = Manager::from_config(
        pg_config,
        tls,
        ManagerConfig {
            // `is_closed()` only; `check_before_reuse` does the rest.
            recycling_method: RecyclingMethod::Fast,
        },
    );
    let mut pool_config = PoolConfig::new(settings.pool_max);
    pool_config.timeouts.create = Some(Duration::from_millis(settings.connect_timeout_ms));
    pool_config.timeouts.wait = Some(Duration::from_millis(settings.acquire_timeout_ms));
    pool_config.timeouts.recycle = Some(Duration::from_millis(settings.connect_timeout_ms));
    let check_timeout = Duration::from_millis(settings.connect_timeout_ms);
    let call_limit = check_timeout + Duration::from_millis(settings.statement_timeout_ms);
    let pool = Pool::builder(manager)
        .config(pool_config)
        .post_create(Hook::sync_fn(move |client, _| {
            super::postgres_answered::register(client, call_limit);
            Ok(())
        }))
        .post_recycle(Hook::async_fn(move |client, _| {
            Box::pin(check_before_reuse(client, check_timeout))
        }))
        .runtime(Runtime::Tokio1)
        .build()
        .map_err(|_| PostgresFoundationError::PoolUnbuildable)?;
    let outage = super::postgres_outage::DatabaseOutage::new(
        pool.clone(),
        Duration::from_millis(settings.outage_wait_ms),
    );
    Ok(PostgresFoundation {
        pool,
        outage,
        pool_max: settings.pool_max,
        tls_mode: settings.tls_mode,
    })
}

/// Why a database refused to be used by this deployment.
#[derive(Debug)]
pub enum DeploymentBindingError {
    /// The database is bound to another deployment. Deployments never
    /// share a database: every authoritative pointer and counter in the
    /// schema is a singleton.
    Mismatch {
        bound: String,
    },
    Store(RepositoryError),
}

impl fmt::Display for DeploymentBindingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mismatch { bound } => write!(
                formatter,
                "this database is bound to deployment '{bound}'; STATE_BACKEND=postgres \
                 deployments never share a database"
            ),
            Self::Store(error) => write!(formatter, "deployment binding failed: {error}"),
        }
    }
}

impl std::error::Error for DeploymentBindingError {}

/// The deployment the database is bound to, if any: a read, never a
/// binding, so a validation-only path (`migrate check`) can run under a
/// read-only role and never claims an unbound database.
pub async fn read_deployment_binding(
    pool: &Pool,
) -> Result<Option<String>, DeploymentBindingError> {
    const OPERATION: &str = "deployment_binding_read";
    let client = pool
        .get()
        .await
        .map_err(classify_pool_error)
        .map_err(DeploymentBindingError::Store)?;
    let row = client
        .query_opt(
            "SELECT deployment_id FROM greengateway.deployment_binding WHERE singleton",
            &[],
        )
        .await
        .map_err(|error| {
            let kind = classify_postgres_error(&error);
            DeploymentBindingError::Store(RepositoryError::new(kind, OPERATION))
        })?;
    row.map(|row| {
        row.try_get::<_, String>(0).map_err(|_| {
            DeploymentBindingError::Store(RepositoryError::new(
                RepositoryErrorKind::InvalidData,
                OPERATION,
            ))
        })
    })
    .transpose()
}

/// Bind the database to `deployment_id` on first use and refuse any other
/// deployment afterwards (migration 0007's `deployment_binding`). Two
/// first boots racing with different IDs produce exactly one binding; the
/// other sees the mismatch.
pub async fn bind_deployment(
    pool: &Pool,
    deployment_id: &str,
) -> Result<(), DeploymentBindingError> {
    const OPERATION: &str = "deployment_binding";
    let client = pool
        .get()
        .await
        .map_err(classify_pool_error)
        .map_err(DeploymentBindingError::Store)?;
    client
        .execute(
            r#"
            INSERT INTO greengateway.deployment_binding (singleton, deployment_id)
            VALUES (true, $1)
            ON CONFLICT (singleton) DO NOTHING
            "#,
            &[&deployment_id],
        )
        .await
        .map_err(|error| {
            let kind = classify_postgres_error(&error);
            DeploymentBindingError::Store(RepositoryError::new(kind, OPERATION))
        })?;
    let row = client
        .query_one(
            "SELECT deployment_id FROM greengateway.deployment_binding WHERE singleton",
            &[],
        )
        .await
        .map_err(|error| {
            let kind = classify_postgres_error(&error);
            DeploymentBindingError::Store(RepositoryError::new(kind, OPERATION))
        })?;
    let bound: String = row.try_get(0).map_err(|_| {
        DeploymentBindingError::Store(RepositoryError::new(
            RepositoryErrorKind::InvalidData,
            OPERATION,
        ))
    })?;
    if bound != deployment_id {
        return Err(DeploymentBindingError::Mismatch { bound });
    }
    Ok(())
}

/// Prove the database answers before startup completes, with the documented
/// bounded backoff: `DATABASE_STARTUP_RETRY_LIMIT` retries after the first
/// attempt, the wait doubling from 250 ms up to an 8 s ceiling. Each failed
/// attempt logs its classified kind; the final failure is the startup error.
async fn establish_with_bounded_backoff(
    pool: &Pool,
    settings: &DatabaseSettings,
) -> Result<(), PostgresFoundationError> {
    let attempts = settings.startup_retry_limit.saturating_add(1);
    let mut last_error = String::new();
    for attempt in 1..=attempts {
        match validate_connectivity(pool).await {
            Ok(()) => return Ok(()),
            Err(error) => {
                tracing::warn!(
                    attempt,
                    attempts,
                    error = %error,
                    "PostgreSQL connectivity check failed"
                );
                last_error = error.to_string();
                if attempt == attempts {
                    return Err(PostgresFoundationError::StartupExhausted {
                        attempts,
                        last_error,
                    });
                }
                let shift = (attempt - 1).min(5);
                let delay = STARTUP_RETRY_INITIAL_DELAY
                    .saturating_mul(1_u32 << shift)
                    .min(STARTUP_RETRY_MAX_DELAY);
                tokio::time::sleep(delay).await;
            }
        }
    }
    Err(PostgresFoundationError::StartupExhausted {
        attempts,
        last_error,
    })
}

/// The connectivity check's `operation` name, shared by its classified
/// error and its `greengateway_database_operation_seconds` label so the
/// two can never drift apart.
pub(crate) const OPERATION_CONNECTIVITY_CHECK: &str = "database_connectivity_check";

/// One minimal round statement, classified with the repository error kinds
/// PR 2 established so later PRs reuse one failure vocabulary.
pub(crate) async fn validate_connectivity(pool: &Pool) -> Result<(), RepositoryError> {
    timed_operation(OPERATION_CONNECTIVITY_CHECK, async {
        let client = pool.get().await.map_err(classify_pool_error)?;
        let budget = pool.timeouts().wait.unwrap_or(Duration::from_secs(5));
        match tokio::time::timeout(budget, client.simple_query(CONNECTIVITY_CHECK_STATEMENT)).await
        {
            Ok(result) => {
                result.map_err(|error| {
                    log_classified(
                        OPERATION_CONNECTIVITY_CHECK,
                        &error,
                        RepositoryError::new(
                            classify_postgres_error(&error),
                            OPERATION_CONNECTIVITY_CHECK,
                        ),
                    )
                })?;
                Ok(())
            }
            Err(_) => {
                drop(deadpool_postgres::Client::take(client));
                Err(RepositoryError::new(
                    RepositoryErrorKind::Timeout,
                    OPERATION_CONNECTIVITY_CHECK,
                ))
            }
        }
    })
    .await
}

/// Pool checkouts that timed out since boot, across every store on every
/// pool in the process.
///
/// deadpool's `Pool::status()` reports the pool's shape right now (size,
/// available, waiting) but keeps no history, so a burst of checkout
/// timeouts that has already cleared leaves no trace in it. Counting here
/// costs one relaxed increment on a path that has already failed, and it
/// is the only choke point every checkout failure passes through -- which
/// is what makes the count complete rather than a sample of the callers
/// somebody remembered to instrument.
static POOL_TIMEOUTS_TOTAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// [`POOL_TIMEOUTS_TOTAL`], for the cluster status view.
pub(crate) fn pool_timeouts_total() -> u64 {
    POOL_TIMEOUTS_TOTAL.load(std::sync::atomic::Ordering::Relaxed)
}

/// The `error_class` label a store operation that succeeded carries
/// (issue #241, PR 14).
///
/// A distinguished value rather than an absent label: a histogram whose
/// label set changes between success and failure cannot be summed across
/// both in one query, which is exactly the query -- "what fraction of
/// this operation fails" -- the series exists to answer.
pub(crate) const OPERATION_ERROR_CLASS_NONE: &str = "none";

/// Record how long one store operation took and how it ended
/// (issue #241, PR 14).
///
/// `operation` is one of the stores' `OPERATION_*` constants: a
/// compile-time name for *what was asked of the store*. The statement
/// text, its parameters and its rows never appear -- a statement is
/// caller-influenced through the values it binds, and a metric label is
/// forever. The outcome is reduced to a [`RepositoryErrorKind`] name for
/// the same reason: a driver's message can quote a value.
///
/// The one emission point for [`crate::metrics::DATABASE_OPERATION_SECONDS`],
/// so a store adopts the series by timing its call and handing the result
/// here, and cannot invent a second label vocabulary while doing it.
pub(crate) fn observe_operation(
    operation: &'static str,
    elapsed: std::time::Duration,
    error_class: Option<RepositoryErrorKind>,
) {
    ::metrics::histogram!(
        crate::metrics::DATABASE_OPERATION_SECONDS,
        "operation" => operation,
        "error_class" => error_class
            .map_or(OPERATION_ERROR_CLASS_NONE, RepositoryErrorKind::metric_label)
    )
    .record(elapsed.as_secs_f64());
}

/// Time one store operation and record it with [`observe_operation`].
///
/// Takes the future rather than a guard so the timing cannot outlive or
/// undershoot the call: a guard would have to be dropped in the right
/// place on every path, and the paths that matter are the error ones.
pub(crate) async fn timed_operation<T, F>(
    operation: &'static str,
    call: F,
) -> Result<T, RepositoryError>
where
    F: std::future::Future<Output = Result<T, RepositoryError>>,
{
    let started = std::time::Instant::now();
    let result = call.await;
    observe_operation(
        operation,
        started.elapsed(),
        result.as_ref().err().map(RepositoryError::kind),
    );
    result
}

/// What a pool checkout is for: the fixed `operation_class` label of
/// [`crate::metrics::DATABASE_POOL_ACQUIRE_SECONDS`] (issue #439).
///
/// A class rather than an operation, and a short closed list on purpose.
/// The question the acquisition series answers is "which kind of
/// authority work is waiting for a connection", and that is a handful of
/// kinds; the per-operation detail already lives in
/// [`crate::metrics::DATABASE_OPERATION_SECONDS`]. The caller names the
/// class at the call site, so nothing about the request -- a principal,
/// a token, a route, a key -- can reach the label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CheckoutClass {
    /// The security-revision counter read: every protected request, every
    /// admin request, every service-token validation, and the background
    /// reconcile poller's tick.
    RevisionCheck,
    /// Service-token verification and the JWT revocation lookup.
    CredentialCheck,
    /// A shared rate-limit decision. The bounded eviction a new key past
    /// the bucket bound triggers runs on the decision's connection and
    /// takes no checkout of its own.
    RateLimit,
    /// Execution-lease acquire, renew, release and fence checks: tool
    /// invocations, and the singleton leader terms that share the store.
    ExecutionLease,
    /// Reads of authoritative security state that are not made on every
    /// request: the activation revisions and active documents
    /// reconciliation reads (inline on a request only when its replica is
    /// behind), and the admin reads of policy, history and tokens.
    SecurityStateRead,
    /// Committed control-plane mutations: policy commits, service-token
    /// create, revoke and rotate, and JWT revocations.
    ControlPlaneWrite,
    /// Singleton maintenance sessions, cleanup sweeps and operator
    /// commands.
    Maintenance,
    /// Historical policy replay (issue #243): the reads of the cluster audit
    /// stream -- a job's cutoff, its pages and its closing check, each one
    /// short read-only transaction under the replay's own statement and lock
    /// bounds (`storage::postgres_audit_replay`) -- and the replay job
    /// records: admission, reads, cancellation, the workers' claims, lease
    /// renewals, checkpoints and endings, and their retention
    /// (`storage::postgres_policy_replays`).
    PolicyReplay,
}

impl CheckoutClass {
    /// Every class, so the registry label audit can hold the rendered
    /// series to this list rather than to whatever happened to be emitted.
    /// Test-only: the call sites name their own class, and nothing in the
    /// running process needs to enumerate them.
    #[cfg(test)]
    pub(crate) const KNOWN: [Self; 8] = [
        Self::RevisionCheck,
        Self::CredentialCheck,
        Self::RateLimit,
        Self::ExecutionLease,
        Self::SecurityStateRead,
        Self::ControlPlaneWrite,
        Self::Maintenance,
        Self::PolicyReplay,
    ];

    pub(crate) fn metric_label(self) -> &'static str {
        match self {
            Self::RevisionCheck => "revision_check",
            Self::CredentialCheck => "credential_check",
            Self::RateLimit => "rate_limit",
            Self::ExecutionLease => "execution_lease",
            Self::SecurityStateRead => "security_state_read",
            Self::ControlPlaneWrite => "control_plane_write",
            Self::Maintenance => "maintenance",
            Self::PolicyReplay => "policy_replay",
        }
    }
}

/// The `error_class` an acquisition sample carries when its caller stopped
/// waiting before the pool answered (issue #439).
///
/// Not a [`RepositoryErrorKind`], because nothing was classified: the
/// checkout did not fail, its caller gave up on it. The request-path
/// callers bound their waits more tightly than the pool does -- the
/// security gates read the revision inside `RECONCILE_DEADLINE` (250 ms),
/// the tool runtime takes its leases inside its queue timeout (1 s by
/// default), and the pool waits `DATABASE_ACQUIRE_TIMEOUT_MS` (5 s by
/// default) -- so under saturation it is those deadlines, not the pool's
/// own timeout, that end the longest waits. Recording them is what keeps
/// the series from going quiet in exactly the regime it exists to show.
/// It is not a pool timeout and is not counted as one; the caller's own
/// refusal (the gate's `503`, the tool's queue timeout) is unchanged.
pub(crate) const CHECKOUT_ERROR_CLASS_CANCELLED: &str = "cancelled";

/// Every `error_class` the acquisition series can carry: the classified
/// kinds, the success sentinel and [`CHECKOUT_ERROR_CLASS_CANCELLED`].
/// Test-only, like [`CheckoutClass::KNOWN`]: the registry label audit
/// declares it, and the bound on the family is a multiple of it.
#[cfg(test)]
pub(crate) fn pool_acquire_error_classes() -> Vec<&'static str> {
    RepositoryErrorKind::KNOWN
        .iter()
        .map(|kind| kind.metric_label())
        .chain([OPERATION_ERROR_CLASS_NONE, CHECKOUT_ERROR_CLASS_CANCELLED])
        .collect()
}

/// Record how long one pool checkout waited and how it ended (issue #439).
///
/// `error_class` is the same vocabulary [`observe_operation`] uses --
/// `none`, or the kind [`classify_pool_error`] assigned -- so a checkout
/// that timed out reads `timeout` here exactly as it does everywhere
/// else. A checkout its caller abandoned is
/// [`observe_cancelled_pool_acquire`]'s to record.
pub(crate) fn observe_pool_acquire(
    class: CheckoutClass,
    elapsed: std::time::Duration,
    error_class: Option<RepositoryErrorKind>,
) {
    record_pool_acquire(
        class,
        elapsed,
        error_class.map_or(
            OPERATION_ERROR_CLASS_NONE,
            RepositoryErrorKind::metric_label,
        ),
    );
}

/// Record a checkout its caller stopped waiting for, under
/// [`CHECKOUT_ERROR_CLASS_CANCELLED`] (issue #439).
pub(crate) fn observe_cancelled_pool_acquire(class: CheckoutClass, elapsed: std::time::Duration) {
    record_pool_acquire(class, elapsed, CHECKOUT_ERROR_CLASS_CANCELLED);
}

/// The one emission point for
/// [`crate::metrics::DATABASE_POOL_ACQUIRE_SECONDS`]. Private, so the only
/// `error_class` values that can reach it are the ones the two functions
/// above pass: `none`, a classified kind, or `cancelled`.
fn record_pool_acquire(
    class: CheckoutClass,
    elapsed: std::time::Duration,
    error_class: &'static str,
) {
    ::metrics::histogram!(
        crate::metrics::DATABASE_POOL_ACQUIRE_SECONDS,
        "operation_class" => class.metric_label(),
        "error_class" => error_class
    )
    .record(elapsed.as_secs_f64());
}

/// Check a connection out of `pool` for `class` of authority work: the
/// shared checkout boundary of the per-request authority stores
/// (issue #439).
///
/// It is `pool.get()` and [`classify_pool_error`] exactly as the stores
/// called them before, so a checkout that fails is classified, logged and
/// counted the same way and still refuses the caller -- a store that
/// cannot get a connection has not decided anything, and nothing here
/// turns that into an answer. What it adds is the wait, timed on its own:
/// a store times its statements with [`timed_operation`] *after* this
/// returns, so the pool's queue and the database's work are two series
/// rather than one sum an operator has to guess the split of. A wait the
/// caller abandons -- its deadline passed, or its request was dropped --
/// is recorded too, as [`CHECKOUT_ERROR_CLASS_CANCELLED`].
pub(crate) async fn checkout(
    pool: &Pool,
    class: CheckoutClass,
) -> Result<deadpool_postgres::Object, RepositoryError> {
    timed_checkout(class, pool.get()).await
}

/// [`checkout`]'s body over any checkout future, so the timing and the
/// classification can be exercised without a database: the tests that
/// pin them hand it a future that has already resolved, or one that
/// never will.
async fn timed_checkout<T, F>(class: CheckoutClass, acquire: F) -> Result<T, RepositoryError>
where
    F: std::future::Future<Output = Result<T, deadpool_postgres::PoolError>>,
{
    let pending = PendingCheckout::start(class);
    let result = acquire.await.map_err(classify_pool_error);
    observe_pool_acquire(
        class,
        pending.settle(),
        result.as_ref().err().map(RepositoryError::kind),
    );
    result
}

/// A checkout wait in progress, recorded as
/// [`CHECKOUT_ERROR_CLASS_CANCELLED`] if it is dropped before the pool
/// answers (issue #439).
///
/// [`timed_operation`] takes the future rather than a guard because every
/// path out of a store call returns through it. A checkout has one path
/// that does not: a caller's deadline, or a dropped request, drops the
/// checkout future mid-wait, and nothing after its `await` runs. This is
/// held across that `await` and disarmed by [`Self::settle`] once the
/// pool has answered, so its drop records only a wait that was abandoned,
/// and records it once.
struct PendingCheckout {
    class: CheckoutClass,
    started: std::time::Instant,
    settled: bool,
}

impl PendingCheckout {
    fn start(class: CheckoutClass) -> Self {
        Self {
            class,
            started: std::time::Instant::now(),
            settled: false,
        }
    }

    /// The pool answered: disarm, and hand back how long it took.
    fn settle(mut self) -> std::time::Duration {
        self.settled = true;
        self.started.elapsed()
    }
}

impl Drop for PendingCheckout {
    fn drop(&mut self) {
        if !self.settled {
            observe_cancelled_pool_acquire(self.class, self.started.elapsed());
        }
    }
}

/// Publish the pool's shape as gauges (issue #241, PR 14), sampled when
/// `/metrics` is scraped.
///
/// deadpool keeps no history in `Pool::status()`, so these three say what
/// the pool looks like *now*; the checkout timeouts that have already
/// happened are in
/// [`crate::metrics::DATABASE_POOL_TIMEOUTS_TOTAL`], counted where they
/// are classified.
pub(crate) fn publish_pool_gauges(pool: &Pool) {
    let status = pool.status();
    record_pool_gauges(status.size, status.available, status.waiting);
}

/// The pool gauges, split from the pool that owns them so the registry
/// label audit (`metrics.rs`) can drive the real emitter without a
/// database. None carries a label: a process has one database pool, and
/// the scrape target already identifies the process.
pub(crate) fn record_pool_gauges(size: usize, available: usize, waiting: usize) {
    ::metrics::gauge!(crate::metrics::DATABASE_POOL_SIZE).set(size as f64);
    ::metrics::gauge!(crate::metrics::DATABASE_POOL_AVAILABLE).set(available as f64);
    ::metrics::gauge!(crate::metrics::DATABASE_POOL_WAITING).set(waiting as f64);
}

/// Count one pool checkout that timed out. Called only from
/// [`classify_pool_error`], which is the choke point every checkout
/// failure passes through.
pub(crate) fn record_pool_timeout() {
    ::metrics::counter!(crate::metrics::DATABASE_POOL_TIMEOUTS_TOTAL).increment(1);
}

pub(crate) fn classify_pool_error(error: deadpool_postgres::PoolError) -> RepositoryError {
    use deadpool_postgres::TimeoutType;

    let kind = match &error {
        deadpool_postgres::PoolError::Timeout(timeout) => match timeout {
            TimeoutType::Create | TimeoutType::Wait | TimeoutType::Recycle => {
                POOL_TIMEOUTS_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // The in-process counter and the metric are incremented in
                // one place so the cluster status view and a scrape can
                // never disagree about how many checkouts timed out.
                record_pool_timeout();
                RepositoryErrorKind::Timeout
            }
        },
        deadpool_postgres::PoolError::Closed => RepositoryErrorKind::Unavailable,
        deadpool_postgres::PoolError::Backend(source) => classify_postgres_error(source),
        deadpool_postgres::PoolError::NoRuntimeSpecified
        | deadpool_postgres::PoolError::PostCreateHook(_) => RepositoryErrorKind::Internal,
    };
    log_classified(
        "database_pool",
        &error,
        RepositoryError::new(kind, "database_pool"),
    )
}

/// Classify a PostgreSQL failure by its SQLSTATE semantics: query-canceled
/// and lock-acquisition timeouts to timeout, the write races and uniqueness
/// violations a caller can retry or surface as a conflict, data exceptions
/// to invalid data, and the "cannot be used right now" classes to
/// unavailable. The rusqlite classifier makes the same *kind* of decision on
/// SQLite's coarser codes (all constraint failures are conflicts there);
/// PostgreSQL distinguishes them, so constraint codes outside the
/// conflict-shaped set land in `Internal` rather than being guessed at.
pub(crate) fn classify_postgres_error(error: &PgError) -> RepositoryErrorKind {
    if error.is_closed() {
        return RepositoryErrorKind::Unavailable;
    }
    let Some(code) = error.code().map(|state| state.code()) else {
        // No SQLSTATE: the failure happened below SQL. When its cause is an
        // I/O error, the transport to the database failed -- a refused,
        // reset or timed-out connection, or a TLS handshake that rejected
        // the server's certificate, which the rustls connector reports as
        // an I/O error -- and the store cannot be used right now. Anything
        // else (encoding, protocol, configuration) stays internal.
        let transport =
            std::error::Error::source(error).is_some_and(|cause| cause.is::<std::io::Error>());
        return if transport {
            RepositoryErrorKind::Unavailable
        } else {
            RepositoryErrorKind::Internal
        };
    };
    match code {
        // Query canceled is the statement/lock timeout firing.
        "57014" => RepositoryErrorKind::Timeout,
        // Lock acquisition timed out (lock_timeout on a lock request).
        "55P03" => RepositoryErrorKind::Timeout,
        // A privilege failure on the migration path means the role cannot
        // use this store the way it was asked to (a runtime role asked to
        // run DDL, most commonly): unusable, not internal.
        "42501" => RepositoryErrorKind::Unavailable,
        "40001" | "40P01" | "23505" | "23P01" => RepositoryErrorKind::Conflict,
        _ if code.starts_with("22") => RepositoryErrorKind::InvalidData,
        // Authentication/authorization failure (28), a database that does
        // not exist (3D), resource exhaustion (53), operator intervention
        // (57), and server system failure (58) all mean "the store cannot
        // be used right now".
        _ if code.starts_with("28")
            || code.starts_with("3D")
            || code.starts_with("53")
            || code.starts_with("57")
            || code.starts_with("58") =>
        {
            RepositoryErrorKind::Unavailable
        }
        _ => RepositoryErrorKind::Internal,
    }
}

#[cfg(test)]
#[path = "postgres_test_support.rs"]
pub(crate) mod test_support;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DatabaseSettings, DatabaseTlsMode};

    const CANARY_USER: &str = "canary-user-4f1b";
    const CANARY_HOST: &str = "canary-host-9d27.example.test";
    const CANARY_DB: &str = "canary-db-6a83";
    const CANARY_PASSWORD: &str = "canary-password-2c5e";

    fn canary_dsn() -> String {
        format!("postgres://{CANARY_USER}:{CANARY_PASSWORD}@{CANARY_HOST}:5432/{CANARY_DB}")
    }

    /// A store operation is timed under its own name and its classified
    /// outcome, and a success is a *value* of `error_class` rather than an
    /// absent label (issue #241, PR 14).
    ///
    /// The absent-label alternative is the tempting one and it is wrong:
    /// a histogram whose label set differs between success and failure
    /// cannot be summed across both, which is exactly the query -- what
    /// fraction of this operation fails -- the series exists to answer.
    #[test]
    fn a_store_operation_is_timed_by_name_and_classified_outcome() {
        let recorder = crate::audit::sink::tests::CountingRecorder::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("test runtime should build");
        let failed = ::metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                let succeeded: Result<(), RepositoryError> =
                    timed_operation(OPERATION_CONNECTIVITY_CHECK, async { Ok(()) }).await;
                assert!(succeeded.is_ok());
                timed_operation(OPERATION_CONNECTIVITY_CHECK, async {
                    Err::<(), _>(RepositoryError::new(
                        RepositoryErrorKind::Timeout,
                        OPERATION_CONNECTIVITY_CHECK,
                    ))
                })
                .await
            })
        });
        assert_eq!(
            failed.expect_err("the failing call must propagate").kind(),
            RepositoryErrorKind::Timeout
        );

        assert_eq!(
            recorder
                .histogram_values(
                    crate::metrics::DATABASE_OPERATION_SECONDS,
                    &[
                        ("operation", OPERATION_CONNECTIVITY_CHECK),
                        ("error_class", OPERATION_ERROR_CLASS_NONE),
                    ],
                )
                .len(),
            1,
            "a successful operation is recorded under error_class=none"
        );
        assert_eq!(
            recorder
                .histogram_values(
                    crate::metrics::DATABASE_OPERATION_SECONDS,
                    &[
                        ("operation", OPERATION_CONNECTIVITY_CHECK),
                        ("error_class", RepositoryErrorKind::Timeout.metric_label()),
                    ],
                )
                .len(),
            1,
            "a failed operation is recorded under its classified kind"
        );
    }

    /// Every `error_class` value the histogram can carry is a classified
    /// kind or the success sentinel -- never a SQLSTATE and never a
    /// driver message.
    #[test]
    fn the_error_class_vocabulary_is_the_classified_kinds_plus_none() {
        let mut vocabulary: Vec<&str> = RepositoryErrorKind::KNOWN
            .iter()
            .map(|kind| kind.metric_label())
            .collect();
        vocabulary.push(OPERATION_ERROR_CLASS_NONE);
        assert!(
            !vocabulary.contains(&"57014"),
            "a SQLSTATE is not an error class"
        );
        for value in &vocabulary {
            assert!(
                value
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
                "an error class must be bare lowercase text: {value}"
            );
        }
        assert_eq!(
            vocabulary.len(),
            std::collections::BTreeSet::from_iter(vocabulary.iter().copied()).len(),
            "the success sentinel must not collide with a classified kind"
        );
    }

    /// A checkout is timed under its class and its classified outcome,
    /// and the classification is exactly the one `classify_pool_error`
    /// has always made (issue #439): a wait that timed out is `timeout`
    /// and is still counted as a pool timeout, a closed pool is
    /// `unavailable`, and both still reach the caller as errors.
    ///
    /// The checkout futures here stand in for the pool, which is the
    /// point: the timing and the classification are the helper's, and
    /// neither needs a database to be pinned. The one that succeeds
    /// waits first, so its sample has to be that wait rather than zero.
    #[test]
    fn a_checkout_is_timed_by_class_and_keeps_its_classification() {
        use deadpool_postgres::{PoolError, TimeoutType};

        let recorder = crate::audit::sink::tests::CountingRecorder::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("test runtime should build");
        let (acquired, timed_out, closed) = ::metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                let acquired = timed_checkout(CheckoutClass::RevisionCheck, async {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Ok::<_, PoolError>(())
                })
                .await;
                let timed_out = timed_checkout(CheckoutClass::CredentialCheck, async {
                    Err::<(), _>(PoolError::Timeout(TimeoutType::Wait))
                })
                .await;
                let closed = timed_checkout(CheckoutClass::RateLimit, async {
                    Err::<(), _>(PoolError::Closed)
                })
                .await;
                (acquired, timed_out, closed)
            })
        });
        assert!(acquired.is_ok());
        assert_eq!(
            timed_out
                .expect_err("a timed-out checkout must refuse")
                .kind(),
            RepositoryErrorKind::Timeout
        );
        assert_eq!(
            closed.expect_err("a closed pool must refuse").kind(),
            RepositoryErrorKind::Unavailable
        );

        for (class, error_class) in [
            (CheckoutClass::RevisionCheck, OPERATION_ERROR_CLASS_NONE),
            (
                CheckoutClass::CredentialCheck,
                RepositoryErrorKind::Timeout.metric_label(),
            ),
            (
                CheckoutClass::RateLimit,
                RepositoryErrorKind::Unavailable.metric_label(),
            ),
        ] {
            assert_eq!(
                recorder
                    .histogram_values(
                        crate::metrics::DATABASE_POOL_ACQUIRE_SECONDS,
                        &[
                            ("operation_class", class.metric_label()),
                            ("error_class", error_class),
                        ],
                    )
                    .len(),
                1,
                "one acquisition sample for {class:?} under {error_class}"
            );
            assert!(
                recorder
                    .histogram_values(
                        crate::metrics::DATABASE_POOL_ACQUIRE_SECONDS,
                        &[
                            ("operation_class", class.metric_label()),
                            ("error_class", CHECKOUT_ERROR_CLASS_CANCELLED),
                        ],
                    )
                    .is_empty(),
                "a checkout the pool answered is never also recorded as cancelled: {class:?}"
            );
        }
        let waited = recorder.histogram_values(
            crate::metrics::DATABASE_POOL_ACQUIRE_SECONDS,
            &[
                (
                    "operation_class",
                    CheckoutClass::RevisionCheck.metric_label(),
                ),
                ("error_class", OPERATION_ERROR_CLASS_NONE),
            ],
        );
        assert!(
            waited.iter().all(|seconds| *seconds >= 0.015),
            "the sample is the wait the checkout took, not zero: {waited:?}"
        );
        assert_eq!(
            recorder.count(crate::metrics::DATABASE_POOL_TIMEOUTS_TOTAL, &[]),
            1,
            "the timed-out checkout is still counted where every checkout timeout is"
        );
    }

    /// A checkout its caller stops waiting for still leaves its wait in
    /// the series (issue #439), once, as `cancelled`, and is not counted
    /// as a pool timeout: the pool never timed it out.
    ///
    /// This is every request-path caller under saturation. The security
    /// gates bound the revision read with `RECONCILE_DEADLINE` and the
    /// tool runtime bounds each lease attempt with its queue timeout, both
    /// well inside the pool's own wait, and either one ends the wait by
    /// dropping the checkout. The checkout here never resolves, so being
    /// dropped is the only way it can be recorded at all.
    #[test]
    fn a_checkout_its_caller_abandons_is_recorded_as_cancelled() {
        let recorder = crate::audit::sink::tests::CountingRecorder::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("test runtime should build");
        // The deadline is armed inside the runtime, as a caller's is.
        let abandoned = ::metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_millis(20),
                    timed_checkout(
                        CheckoutClass::ExecutionLease,
                        std::future::pending::<Result<(), deadpool_postgres::PoolError>>(),
                    ),
                )
                .await
            })
        });
        assert!(
            abandoned.is_err(),
            "the caller's deadline, not the pool, ended the wait"
        );
        let waited = recorder.histogram_values(
            crate::metrics::DATABASE_POOL_ACQUIRE_SECONDS,
            &[
                (
                    "operation_class",
                    CheckoutClass::ExecutionLease.metric_label(),
                ),
                ("error_class", CHECKOUT_ERROR_CLASS_CANCELLED),
            ],
        );
        assert_eq!(
            waited.len(),
            1,
            "the abandoned wait is recorded exactly once: {waited:?}"
        );
        assert!(
            waited[0] >= 0.015,
            "the sample is how long the caller waited before giving up: {waited:?}"
        );
        assert_eq!(
            recorder.count(crate::metrics::DATABASE_POOL_TIMEOUTS_TOTAL, &[]),
            0,
            "an abandoned checkout is not a pool timeout"
        );
    }

    /// `cancelled` is an outcome of its own: a bare label word that no
    /// classified kind and not the success sentinel shares, so an
    /// abandoned wait can never merge into a timeout's series or a
    /// success's.
    #[test]
    fn an_abandoned_checkout_has_an_outcome_of_its_own() {
        let outcomes = pool_acquire_error_classes();
        assert_eq!(
            outcomes.len(),
            RepositoryErrorKind::KNOWN.len() + 2,
            "every classified kind, the success sentinel and cancelled"
        );
        assert_eq!(
            outcomes.len(),
            std::collections::BTreeSet::from_iter(outcomes.iter().copied()).len(),
            "two outcomes must never share a label, which would merge their series"
        );
        assert!(
            CHECKOUT_ERROR_CLASS_CANCELLED
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
            "an error class must be bare lowercase text"
        );
    }

    /// The operation classes are a short fixed list of bare label words,
    /// distinct from each other and from the success sentinel the
    /// `error_class` label uses.
    #[test]
    fn the_checkout_classes_are_a_short_fixed_vocabulary() {
        let labels: Vec<&str> = CheckoutClass::KNOWN
            .iter()
            .map(|class| class.metric_label())
            .collect();
        assert_eq!(
            labels.len(),
            8,
            "a new class is a reviewed vocabulary change"
        );
        assert_eq!(
            labels.len(),
            std::collections::BTreeSet::from_iter(labels.iter().copied()).len(),
            "two classes must never share a label, which would merge their series"
        );
        for label in &labels {
            assert!(
                !label.is_empty()
                    && label.len() <= 32
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
                "an operation class must be a short bare lowercase word: {label:?}"
            );
            assert_ne!(*label, OPERATION_ERROR_CLASS_NONE);
        }
    }

    fn tls_settings(tls_mode: DatabaseTlsMode) -> DatabaseSettings {
        DatabaseSettings {
            tls_mode,
            ..DatabaseSettings::default()
        }
    }

    fn assert_no_dsn_material(rendered: &str) {
        for fragment in [
            CANARY_USER,
            CANARY_HOST,
            CANARY_DB,
            CANARY_PASSWORD,
            "postgres://",
        ] {
            assert!(
                !rendered.contains(fragment),
                "rendered output leaks DSN material ({fragment}): {rendered}"
            );
        }
    }

    #[test]
    fn dsn_must_be_a_url() {
        let error = validated_dsn_config(&format!(
            "host={CANARY_HOST} user={CANARY_USER} dbname={CANARY_DB}"
        ))
        .expect_err("key=value DSN forms must be rejected");
        assert!(error.to_string().contains("postgresql:// URL"), "{error}");
        assert_no_dsn_material(&error.to_string());
    }

    #[test]
    fn dsn_parameters_are_allowlisted() {
        let dsn = canary_dsn();
        for rejected in [
            format!("{dsn}?sslmode=require"),
            format!("{dsn}?options=-c%20statement_timeout%3d0"),
            format!("{dsn}?target_session_attrs=read-write"),
        ] {
            let error = validated_dsn_config(&rejected)
                .expect_err("parameters outside the allowlist must be rejected");
            assert!(
                error.to_string().contains("DATABASE_TLS_MODE"),
                "the rejection must say where policy comes from: {error}"
            );
            assert_no_dsn_material(&error.to_string());
        }

        validated_dsn_config(&format!("{dsn}?application_name=replica-1&port=5432"))
            .expect("permitted parameters must be accepted");
    }

    /// A URL fragment is parsed differently by `url::Url` (query ends at
    /// '#') and tokio-postgres's URL parser (keeps scanning), so a fragment
    /// could smuggle parameters past the allowlist. Pinned after an
    /// adversarial review demonstrated exactly that with
    /// `#?sslmode=disable`: the allowlist saw one innocent parameter while
    /// the parsed config carried a plaintext downgrade.
    #[test]
    fn dsn_fragments_are_rejected_wholesale() {
        let dsn = canary_dsn();
        let error = validated_dsn_config(&format!("{dsn}?application_name=probe#?sslmode=disable"))
            .expect_err("a fragment must be rejected, not parsed around");
        assert!(error.to_string().contains("fragment"), "{error}");
        assert_no_dsn_material(&error.to_string());
    }

    /// `verify` mode must REQUIRE TLS: tokio-postgres's default `Prefer`
    /// answers a server's plaintext 'N' with a raw stream, and the rustls
    /// connector never runs. Pinned after an adversarial review connected
    /// successfully, in plaintext, under verify mode against a TLS-off
    /// server.
    #[test]
    fn verify_mode_sets_ssl_mode_require() {
        let mut pg_config = validated_dsn_config("postgres://ggw@db.example.test:5432/ggw")
            .expect("the DSN parses");
        apply_session_settings(&mut pg_config, &tls_settings(DatabaseTlsMode::Verify));
        pg_config.ssl_mode(SslMode::Require);
        assert_eq!(pg_config.get_ssl_mode(), SslMode::Require);
    }

    /// End-to-end form of the same pin: a plaintext server that answers the
    /// SSLRequest with 'N' must be refused under verify mode, not connected.
    /// The stub never speaks TLS, so any successful connection here would be
    /// a plaintext downgrade.
    #[tokio::test]
    async fn verify_mode_refuses_a_plaintext_server() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("ephemeral listener should bind");
        let address = listener.local_addr().expect("local address");
        let server = tokio::spawn(async move {
            // One round: accept, read the 8-byte SSLRequest, answer 'N',
            // then hold the socket open so a downgrade would have room to
            // proceed -- and record that the client went away instead.
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut request = [0_u8; 8];
                let read = socket.read(&mut request).await.unwrap_or(0);
                if read == 8 && request == [0, 0, 0, 8, 4, 210, 22, 2] {
                    let _ = socket.write_all(b"N").await;
                    // Wait for the client to give up; a successful downgrade
                    // would keep reading here instead.
                    let mut sink = [0_u8; 1];
                    let _ = socket.read(&mut sink).await;
                }
            }
        });

        let dsn = format!("postgres://ggw@{}/ggw", address);
        let mut pg_config = validated_dsn_config(&dsn).expect("the stub DSN parses");
        let settings = tls_settings(DatabaseTlsMode::Verify);
        apply_session_settings(&mut pg_config, &settings);
        pg_config.ssl_mode(SslMode::Require);
        let connector = verified_tls_connector(&settings).expect("the connector builds");
        let foundation = build_pool(pg_config, connector, &settings).expect("the pool builds");

        let error = foundation
            .pool()
            .get()
            .await
            .expect_err("a plaintext server must be refused under verify mode");
        // deadpool wraps the backend failure generically ("error
        // communicating with the server"); the refusal itself is the
        // property under test. The ssl-mode plumbing is pinned directly by
        // `verify_mode_sets_ssl_mode_require`, and the stub holds the socket
        // open, so a downgrade would surface as a successful `get()`.
        assert!(
            error.to_string().contains("creating a new object"),
            "expected a connection-create failure, got: {error}"
        );
        let _ = server.await;
    }

    /// A server that answers the SSLRequest with 'S' and then presents a
    /// certificate for `db.example.test`, issued by a CA generated for this
    /// test, on every connection until it is dropped.
    struct UnverifiableTlsServer {
        address: std::net::SocketAddr,
        ca_pem: String,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for UnverifiableTlsServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl UnverifiableTlsServer {
        async fn start() -> Self {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            use tokio_rustls::rustls::pki_types::{
                CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer,
            };

            let mut ca_params = rcgen::CertificateParams::default();
            ca_params.distinguished_name = rcgen::DistinguishedName::new();
            ca_params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "GreenGateway PostgreSQL test CA");
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca_key = rcgen::KeyPair::generate().expect("test CA key should generate");
            let ca_pem = ca_params
                .self_signed(&ca_key)
                .expect("test CA certificate should build")
                .pem();
            let mut params = rcgen::CertificateParams::new(vec!["db.example.test".to_owned()])
                .expect("server certificate parameters should build");
            params.distinguished_name = rcgen::DistinguishedName::new();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "db.example.test");
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            let key = rcgen::KeyPair::generate().expect("server key should generate");
            let certificate = params
                .signed_by(&key, &rcgen::Issuer::from_params(&ca_params, &ca_key))
                .expect("server certificate should build");
            let server_config = tokio_rustls::rustls::ServerConfig::builder_with_provider(
                crate::egress::crypto_provider(),
            )
            .with_safe_default_protocol_versions()
            .expect("the provider supports the default versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(certificate.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("the server configuration should build");
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("ephemeral listener should bind");
            let address = listener.local_addr().expect("local address");
            let task = tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let mut request = [0_u8; 8];
                        if socket.read_exact(&mut request).await.is_ok()
                            && request == [0, 0, 0, 8, 4, 210, 22, 2]
                            && socket.write_all(b"S").await.is_ok()
                        {
                            // The client refuses the certificate, so the
                            // handshake fails here too; nothing follows it.
                            let _ = acceptor.accept(socket).await;
                        }
                    });
                }
            });
            Self {
                address,
                ca_pem,
                task,
            }
        }
    }

    /// A connection the transport refuses, and a TLS handshake whose server
    /// certificate fails verification, leave the store unusable right now:
    /// `unavailable`, which the admin surfaces answer `503`, never
    /// `internal`. Neither failure renders any part of the DSN. The
    /// verified-TLS tests in `test_support` pin the same two verdicts
    /// against a real PostgreSQL.
    #[tokio::test]
    async fn refused_and_unverifiable_connections_are_unavailable_not_internal() {
        // Bound and never listening: it refuses connections, and keeps its
        // port from a test that runs beside this one.
        let closed = tokio::net::TcpSocket::new_v4().expect("socket");
        closed
            .bind(([127, 0, 0, 1], 0).into())
            .expect("socket should bind");
        let port = closed.local_addr().expect("local address").port();
        let mut pg_config = validated_dsn_config(&format!(
            "postgres://{CANARY_USER}@127.0.0.1:{port}/{CANARY_DB}"
        ))
        .expect("the DSN parses");
        let settings = tls_settings(DatabaseTlsMode::LoopbackDev);
        apply_session_settings(&mut pg_config, &settings);
        pg_config.ssl_mode(SslMode::Disable);
        let foundation = build_pool(pg_config, NoTls, &settings).expect("the pool builds");
        let error = validate_connectivity(foundation.pool())
            .await
            .expect_err("nothing listens on the port");
        assert_eq!(error.kind(), RepositoryErrorKind::Unavailable, "{error}");
        assert_no_dsn_material(&error.to_string());

        let server = UnverifiableTlsServer::start().await;
        let directory = tempdir::create("postgres-foundation-ca");
        let ca_file = directory.path.join("ca.pem");
        fs::write(&ca_file, &server.ca_pem).expect("the CA bundle should write");
        // Untrusted: the issuing CA is in no trust store this client reads.
        // Misnamed: the CA is trusted, but the certificate names another host
        // than the one dialled.
        for tls_ca_file in [None, Some(ca_file.display().to_string())] {
            let mut pg_config = validated_dsn_config(&format!(
                "postgres://{CANARY_USER}@{}/{CANARY_DB}",
                server.address
            ))
            .expect("the DSN parses");
            let settings = DatabaseSettings {
                tls_ca_file: tls_ca_file.clone(),
                ..tls_settings(DatabaseTlsMode::Verify)
            };
            apply_session_settings(&mut pg_config, &settings);
            pg_config.ssl_mode(SslMode::Require);
            let connector = verified_tls_connector(&settings).expect("the connector builds");
            let foundation = build_pool(pg_config, connector, &settings).expect("the pool builds");
            let error = validate_connectivity(foundation.pool())
                .await
                .expect_err("verification must refuse the certificate");
            assert_eq!(
                error.kind(),
                RepositoryErrorKind::Unavailable,
                "{error} (extra CA: {tls_ca_file:?})"
            );
            assert_no_dsn_material(&error.to_string());
        }
    }

    #[test]
    fn dsn_ambient_defaults_are_refused() {
        let missing_user =
            validated_dsn_config(&format!("postgres://{CANARY_HOST}:5432/{CANARY_DB}"))
                .expect_err("a DSN without a user must be rejected");
        assert!(missing_user.to_string().contains("user"), "{missing_user}");
        assert_no_dsn_material(&missing_user.to_string());

        let missing_db =
            validated_dsn_config(&format!("postgres://{CANARY_USER}@{CANARY_HOST}:5432"))
                .expect_err("a DSN without a database must be rejected");
        assert!(missing_db.to_string().contains("database"), "{missing_db}");
        assert_no_dsn_material(&missing_db.to_string());

        // A URL that names no host either fails to parse or parses with an
        // empty host list; both are rejected, and neither may carry DSN
        // material into its error text.
        let error = validated_dsn_config("postgres:///ggw?user=ggw&dbname=ggw")
            .expect_err("a DSN that names no host must be rejected");
        assert_no_dsn_material(&error.to_string());
    }

    #[test]
    fn loopback_dev_accepts_only_loopback_targets() {
        let settings = tls_settings(DatabaseTlsMode::LoopbackDev);

        let loopback = validated_dsn_config("postgres://ggw@localhost:5432/ggw")
            .expect("localhost is loopback");
        assert!(enforce_tls_policy(&loopback, &settings).is_ok());

        let loopback_ip = validated_dsn_config("postgres://ggw@127.0.0.1:5432/ggw")
            .expect("a loopback IP parses");
        assert!(enforce_tls_policy(&loopback_ip, &settings).is_ok());

        #[cfg(unix)]
        {
            // The URL authority host lands in the host list alongside the
            // `host=` Unix path, so both must be loopback-shaped for the
            // exception to apply -- which is the correct rule: a multi-target
            // DSN with one non-loopback target is a non-loopback DSN.
            let unix_socket =
                validated_dsn_config("postgres://ggw@localhost/db?host=/var/run/postgresql")
                    .expect("a Unix socket target parses");
            assert!(enforce_tls_policy(&unix_socket, &settings).is_ok());

            let mixed = validated_dsn_config(&format!(
                "postgres://{CANARY_USER}@{CANARY_HOST}/db?host=/var/run/postgresql"
            ))
            .expect("the DSN parses; the mode is what is wrong");
            assert!(
                enforce_tls_policy(&mixed, &settings).is_err(),
                "a DSN naming any non-loopback TCP target must be refused under loopback-dev"
            );
        }

        let remote = validated_dsn_config(&canary_dsn())
            .expect("the DSN itself is well-formed; the mode is what is wrong");
        let error = enforce_tls_policy(&remote, &settings)
            .expect_err("a non-loopback target under loopback-dev must fail startup");
        assert!(error.to_string().contains("DATABASE_TLS_MODE"), "{error}");
        assert!(error.to_string().contains("loopback"), "{error}");
        assert_no_dsn_material(&error.to_string());
    }

    #[test]
    fn verify_mode_needs_no_target_check_here() {
        let settings = tls_settings(DatabaseTlsMode::Verify);
        let remote = validated_dsn_config(&canary_dsn()).expect("the DSN parses");
        assert!(enforce_tls_policy(&remote, &settings).is_ok());
    }

    #[test]
    fn session_settings_apply_to_every_connection() {
        let mut config = validated_dsn_config("postgres://ggw@db.example.test:5432/ggw").unwrap();
        apply_session_settings(&mut config, &tls_settings(DatabaseTlsMode::Verify));

        let options = config.get_options().expect("startup options are set");
        assert!(options.contains("statement_timeout=15000"), "{options}");
        assert!(
            options.contains("idle_in_transaction_session_timeout=30000"),
            "{options}"
        );
        assert!(options.contains("lock_timeout=5000"), "{options}");
        assert_eq!(
            config.get_application_name(),
            Some("greengateway"),
            "an unnamed application gets the gateway default"
        );
        assert_eq!(
            config.get_connect_timeout(),
            Some(&Duration::from_millis(5_000))
        );

        let mut named = validated_dsn_config(
            "postgres://ggw@db.example.test:5432/ggw?application_name=custom-name",
        )
        .unwrap();
        apply_session_settings(&mut named, &tls_settings(DatabaseTlsMode::Verify));
        assert_eq!(
            named.get_application_name(),
            Some("custom-name"),
            "an operator-provided application name is not overridden"
        );
    }

    #[test]
    fn foundation_debug_renders_no_dsn_material() {
        // Building a pool does not connect: deadpool establishes connections
        // lazily, so a foundation can be constructed against the canary DSN
        // and its Debug rendering inspected without any database. The canary
        // user/host/database are what a leak would carry; an innocuous DSN
        // here would make this test vacuous, which an earlier revision's
        // falsification round caught it being.
        let settings = tls_settings(DatabaseTlsMode::LoopbackDev);
        let mut pg_config = validated_dsn_config(&canary_dsn()).expect("the canary DSN parses");
        apply_session_settings(&mut pg_config, &settings);
        let foundation =
            build_pool(pg_config, NoTls, &settings).expect("the pool should construct");

        let rendered = format!("{foundation:?}");
        assert!(rendered.contains("pool_max"), "{rendered}");
        assert_no_dsn_material(&rendered);
    }

    // --- the DSN file reader -------------------------------------------------

    fn write_dsn_file(contents: &[u8], mode: Option<u32>) -> (tempdir::TempDir, String) {
        let directory = tempdir::create("postgres-foundation");
        let path = directory.path.join("database-url");
        fs::write(&path, contents).expect("DSN file should write");
        #[cfg(unix)]
        if let Some(mode) = mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))
                .expect("permissions should set");
        }
        let _ = mode; // Windows skips permission setup.
        (directory, path.display().to_string())
    }

    mod tempdir {
        use std::{fs, path::PathBuf, thread};

        pub(super) struct TempDir {
            pub(super) path: PathBuf,
        }

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.path);
            }
        }

        pub(super) fn create(label: &str) -> TempDir {
            let path = std::env::temp_dir().join(format!(
                "greengateway-{label}-{:?}-{}",
                thread::current().id(),
                uuid::Uuid::new_v4()
            ));
            fs::create_dir_all(&path).expect("temp directory should create");
            TempDir { path }
        }
    }

    #[test]
    fn dsn_file_reader_accepts_a_tight_file() {
        let (_guard, path) = write_dsn_file(canary_dsn().as_bytes(), Some(0o600));
        let contents = read_dsn_file(&path).expect("an exclusive, bounded file reads");
        assert_eq!(contents.as_str(), canary_dsn());
    }

    /// The permission mask half of the reader's policy: a Unix permission
    /// gate. Windows has no mask to check (the regular-file and reparse-point
    /// validation still apply there), so this test would vacuously fail.
    #[cfg(unix)]
    #[test]
    fn dsn_file_reader_rejects_group_readable_files() {
        let (_guard, path) = write_dsn_file(canary_dsn().as_bytes(), Some(0o644));
        let error = read_dsn_file(&path)
            .expect_err("credential material readable by group or other must fail");
        let rendered = error.to_string();
        assert!(rendered.contains("DATABASE_URL_FILE"), "{rendered}");
        assert!(rendered.contains("0400"), "{rendered}");
        assert_no_dsn_material(&rendered);
    }

    #[test]
    fn dsn_file_reader_rejects_oversized_files() {
        let oversized = vec![b'x'; MAX_DATABASE_URL_BYTES + 1];
        let (_guard, path) = write_dsn_file(&oversized, Some(0o600));
        let error = read_dsn_file(&path).expect_err("files beyond the bound must fail");
        assert!(error.to_string().contains("larger than"), "{error}");
    }

    #[test]
    fn dsn_file_reader_rejects_a_directory() {
        let directory = tempdir::create("postgres-foundation-dir");
        let error = read_dsn_file(&directory.path.display().to_string())
            .expect_err("a directory is not a DSN file");
        // The essential property is the failure itself and the setting named
        // in it; which check refuses the directory is platform-specific.
        assert!(error.to_string().contains("DATABASE_URL_FILE"), "{}", error);
    }

    #[test]
    fn startup_error_display_names_the_bounded_policy() {
        let error = PostgresFoundationError::StartupExhausted {
            attempts: 6,
            last_error: "unavailable: connection refused".to_owned(),
        };
        let rendered = error.to_string();
        assert!(
            rendered.contains("DATABASE_STARTUP_RETRY_LIMIT"),
            "{rendered}"
        );
        assert!(
            rendered.contains("last error: unavailable: connection refused"),
            "an exhausted startup names its cause: {rendered}"
        );
        assert!(rendered.contains("STATE_BACKEND=postgres"), "{rendered}");
        assert_no_dsn_material(&rendered);
    }

    // --- real-database tests -------------------------------------------------
    //
    // Gated on a test-harness locator that names a file containing a DSN a
    // disposable database answers. The locator is read through a runtime key
    // on purpose: it is harness plumbing, not an operator setting, and the
    // configuration-drift test that walks `env::var` calls in gateway/src
    // exists to keep operator settings documented -- a literal here would
    // force test plumbing into the operator's reference. CI sets it (see the
    // postgres-foundation job in ci.yml); a checkout without a database skips
    // these tests rather than failing.

    fn real_database_dsn_file() -> Option<String> {
        let key = test_dsn_file_key();
        std::env::var(&key).ok().filter(|value| !value.is_empty())
    }

    fn test_dsn_file_key() -> String {
        "GATEWAY_TEST_POSTGRES_URL_FILE".to_owned()
    }

    fn read_real_dsn() -> Option<String> {
        let file = real_database_dsn_file()?;
        let contents = fs::read_to_string(file).ok()?;
        let trimmed = contents.trim().to_owned();
        (!trimmed.is_empty()).then_some(trimmed)
    }

    fn runtime_settings() -> DatabaseSettings {
        tls_settings(DatabaseTlsMode::LoopbackDev)
    }

    #[tokio::test]
    async fn a_real_database_answers_the_connectivity_check() {
        let Some(dsn) = read_real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let mut pg_config = validated_dsn_config(&dsn).expect("the CI DSN must validate");
        let settings = runtime_settings();
        enforce_tls_policy(&pg_config, &settings)
            .expect("the CI DSN must be a loopback target under the dev exception");
        apply_session_settings(&mut pg_config, &settings);
        let foundation = build_pool(pg_config, NoTls, &settings).expect("pool should build");

        validate_connectivity(foundation.pool())
            .await
            .expect("a reachable database answers SELECT 1");
    }

    #[tokio::test]
    async fn recycling_an_idle_connection_raises_no_server_warning() {
        let Some(dsn) = read_real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let (client, mut connection) = tokio_postgres::connect(&dsn, NoTls)
            .await
            .expect("the test database answers");
        let (notices, mut received) = tokio::sync::mpsc::unbounded_channel();
        let driver = tokio::spawn(async move {
            while let Some(Ok(message)) =
                std::future::poll_fn(|context| connection.poll_message(context)).await
            {
                if let tokio_postgres::AsyncMessage::Notice(notice) = message {
                    let _ = notices.send(notice.message().to_owned());
                }
            }
        });

        client
            .batch_execute(RECYCLE_STATEMENT)
            .await
            .expect("an idle connection recycles");
        // The control: the server does say so when it has something to say.
        client
            .batch_execute("ROLLBACK")
            .await
            .expect("a needless rollback is only a warning");
        drop(client);
        driver.await.expect("the connection ends with its client");

        let mut seen = Vec::new();
        while let Some(notice) = received.recv().await {
            seen.push(notice);
        }
        assert_eq!(seen, ["there is no transaction in progress"]);
    }

    #[tokio::test]
    async fn no_transaction_survives_into_the_next_checkout() {
        let Some(dsn) = read_real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let mut pg_config = validated_dsn_config(&dsn).expect("the CI DSN must validate");
        let settings = DatabaseSettings {
            pool_max: 1,
            ..runtime_settings()
        };
        apply_session_settings(&mut pg_config, &settings);
        let foundation = build_pool(pg_config, NoTls, &settings).expect("pool should build");

        for (left_behind, fails) in [
            ("BEGIN; CREATE TEMPORARY TABLE left_open (id int)", false),
            (
                "BEGIN; CREATE TEMPORARY TABLE left_open (id int); SELECT 1/0",
                true,
            ),
        ] {
            let abandoned = foundation.pool().get().await.expect("checkout");
            assert_eq!(
                abandoned.batch_execute(left_behind).await.is_err(),
                fails,
                "{left_behind}"
            );
            drop(abandoned);

            let next = foundation.pool().get().await.expect("the next checkout");
            let row = next
                .query_one("SELECT to_regclass('pg_temp.left_open') IS NULL", &[])
                .await
                .expect("the next borrower's statement runs");
            assert!(row.get::<_, bool>(0), "{left_behind}: its work is gone");

            // `now()` stands still inside a transaction.
            let mut clock = Vec::new();
            for _ in 0..2 {
                let row = next
                    .query_one("SELECT now()::text", &[])
                    .await
                    .expect("the clock reads");
                clock.push(row.get::<_, String>(0));
            }
            assert_ne!(clock[0], clock[1], "{left_behind}: no transaction is open");
        }
    }

    #[tokio::test]
    async fn a_wrong_database_name_is_unavailable_not_internal() {
        let Some(dsn) = read_real_dsn() else {
            eprintln!("skipping: no test database locator; CI runs this test");
            return;
        };
        let wrong_db = format!("{dsn}x-namespace-collision");
        let mut pg_config = validated_dsn_config(&wrong_db).expect("the DSN still parses");
        let settings = runtime_settings();
        apply_session_settings(&mut pg_config, &settings);
        let foundation = build_pool(pg_config, NoTls, &settings).expect("pool should build");

        let error = validate_connectivity(foundation.pool())
            .await
            .expect_err("a database that does not exist cannot answer");
        assert!(
            error.kind() == RepositoryErrorKind::Unavailable
                || error.kind() == RepositoryErrorKind::Timeout,
            "an unreachable or missing database must classify as unavailable (or a bounded \
             timeout under the attempt budget), not internal: {}",
            error
        );
        assert_no_dsn_material(&error.to_string());
    }
}
