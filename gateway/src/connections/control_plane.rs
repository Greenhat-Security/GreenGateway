use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use tokio::sync::{
    Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard, OwnedSemaphorePermit, Semaphore,
};

use crate::{
    auth::change_actor::ChangeActor,
    authority_events::caller_operation::{
        CallerKeyState, CallerOperation, CallerOutcome, OperationReceipt,
    },
    config::Config,
};

use super::google_delegation::GoogleWorkloadIdentity;

use super::caller_assertion::{
    load_signing_key, CallerAssertionKeyProblem, JwksDocument, SigningKeyRejection,
    JWKS_MAX_AGE_SECONDS, KEY_PROBLEM_DUPLICATE_KID, KEY_PROBLEM_UNAVAILABLE,
    KEY_PROBLEM_UNRESOLVABLE,
};
#[cfg(test)]
use super::local_secret::committed_change;
use super::model::{
    CallerAssertionAlgorithm, CallerAssertionKeyRef, CALLER_ASSERTION_PUBLISHED_KEY_FIELD,
    CALLER_ASSERTION_SIGNING_KEY_FIELD,
};
use super::{
    aws_secret::{
        provider_generation as aws_provider_generation, AwsProviderConfig, AwsProviderConfigError,
        AwsSecretsManagerProvider, AwsTransport, EgressAwsTransport,
    },
    azure_secret::{
        provider_generation as azure_provider_generation, AzureKeyVaultSecretProvider,
        AzureProviderConfig, AzureProviderConfigError, AzureTransport, EgressAzureTransport,
    },
    gcp_secret::{
        provider_generation as gcp_provider_generation, EgressGcpTransport, GcpProviderConfig,
        GcpProviderConfigError, GcpSecretManagerProvider, GcpTransport,
    },
    kubernetes_secret::{
        EgressKubernetesTransport, KubernetesProviderConfig, KubernetesProviderConfigError,
        KubernetesSecretProvider, KubernetesTransport,
    },
    local_secret::{
        CollectionPrecondition, ItemPrecondition, LocalSecretError, LocalSecretKeyring,
        LocalSecretKeyringConfigError, LocalSecretManager, LocalSecretProvider,
        MasterKeyRotationProgress,
    },
    managed_store::ManagedConnectionStore,
    model::{
        ConnectionAuthentication, ConnectionId, ConnectionWrite, MAX_CONCURRENT_REFRESHES,
        MAX_CONNECTIONS,
    },
    projection::{project_legacy_connections, LegacyConnectionProjection, LegacyProjectionError},
    secret::{
        configured_secret_generation_digest, OperatorAliasResolver, ResolvedSecret,
        SecretAliasMetadata, SecretProviderConfigError, SecretProviderKind, SecretPurpose,
        SecretResolveError, SecretResolveErrorKind, SecretResolver,
    },
    status::SafeConnectionStatus,
    store::{
        CollectionCheck, ConnectionDependencyKind, ConnectionEtag, ConnectionStatusUpdate,
        ConnectionStore, ConnectionStoreError, SqliteConnectionStore, StoredConnection,
    },
    vault_secret::{
        provider_generation as vault_provider_generation, EgressVaultTransport,
        VaultKvV2SecretProvider, VaultProviderConfig, VaultProviderConfigError, VaultTransport,
    },
};

/// How long a caller-assertion JWKS holding every configured Connection's keys
/// is served before its keys are read again: the time a verifier may cache it,
/// so a change of key material behind an alias reaches verifiers within two
/// cache lifetimes at most.
const JWKS_REFRESH_INTERVAL: Duration = Duration::from_secs(JWKS_MAX_AGE_SECONDS);

/// How long a JWKS that left a Connection out is served before its keys are
/// read again. A key that could not be read is back in the set within this
/// once it can be, and the endpoint is unauthenticated, so a provider that is
/// down is asked at most once per interval however often the set is fetched.
const JWKS_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// Longest a JWKS fetch waits for a build another fetch started, when it has
/// no set built from the current configuration to serve meanwhile. A build
/// reads up to [`JWKS_CONCURRENT_KEY_READS`] aliases at a time, each read
/// bounded by its provider's own deadline; a fetch that would wait longer is
/// answered `503` instead of held open.
const JWKS_BUILD_WAIT: Duration = Duration::from_secs(10);

/// How many distinct aliases one JWKS build reads at once. Reading them side
/// by side keeps a build of many keys from taking the sum of every provider
/// round trip, and the bound keeps one unauthenticated fetch from putting a
/// whole configuration's worth of reads on the providers at the same moment.
const JWKS_CONCURRENT_KEY_READS: usize = 4;

/// How many builds one fetch runs before giving up when every one of them is
/// overtaken by a save. Two covers the race one save can cause; a fetch that
/// keeps losing to saves answers `503` rather than keep asking the provider.
const JWKS_BUILD_ATTEMPTS: usize = 2;

/// Dependency rows waiting to be written, keyed by the consumer kind whose
/// whole set they replace. One entry per kind: a later derivation for the
/// same kind supersedes the earlier one rather than adding to it, which is
/// what makes a flush idempotent and a missed flush harmless.
/// Dependency sets a synchronous caller queued for the flush task, each
/// stamped with the security revision of the document that derived it (0
/// when none did), so the store can refuse a stale replica's flush.
type PendingDependencies = BTreeMap<ConnectionDependencyKind, (i64, Vec<(ConnectionId, String)>)>;

#[cfg(test)]
type FlushHook = Arc<dyn Fn() + Send + Sync>;

#[derive(Clone)]
pub struct ConnectionControlPlane {
    managed: Option<ManagedConnectionStore>,
    legacy: Arc<[LegacyConnectionProjection]>,
    omitted_legacy_projection_count: usize,
    runtime: Arc<ArcSwap<ConnectionRuntimeSnapshot>>,
    /// Serializes control-plane mutations against each other and against
    /// local-secret mutations. A Tokio mutex, not a `std` one: a mutation
    /// now awaits its store (the PostgreSQL authority in cluster mode, the
    /// blocking pool in standalone mode) while holding this, and a `std`
    /// guard held across an await is neither `Send` nor safe on a
    /// multi-threaded executor.
    mutation_lock: Arc<AsyncMutex<()>>,
    /// Runtime dependency sets whose owner could not write them where it
    /// computed them. See `replace_runtime_dependencies`.
    pending_dependencies: Arc<Mutex<PendingDependencies>>,
    /// The security revision of the tools document whose manual-tool
    /// dependency set is being derived (cluster mode): stamped on the
    /// queued set so a stale replica's flush cannot replace a newer one.
    manual_tool_source_revision: Arc<std::sync::atomic::AtomicI64>,
    /// Test seam: runs inside a flush after the batch is taken and before
    /// it is written, while the mutation lock is held.
    #[cfg(test)]
    flush_hook: Arc<Mutex<Option<FlushHook>>>,
    catalog_lifecycle: Arc<CatalogLifecycleCoordinator>,
    secret_resolver: Arc<ConnectionSecretResolver>,
    local_secret_versions: Arc<ArcSwap<BTreeMap<String, u64>>>,
    local_secret_manager: Option<Arc<CoordinatedLocalSecretManager>>,
    vault_config: VaultProviderConfig,
    gcp_config: GcpProviderConfig,
    azure_config: AzureProviderConfig,
    aws_config: AwsProviderConfig,
    kubernetes_config: KubernetesProviderConfig,
    /// The caller-assertion JWKS, and why any Connection's keys are left out
    /// of it, shared by every clone.
    caller_assertion_keys: Arc<CallerAssertionKeys>,
    /// Secret aliases no Connection may bind: the authority pseudonym keys
    /// (issue #425). An operator or provider alias carries no purpose of its
    /// own, so a Connection bound to one would send the key upstream, and
    /// with it the ability to confirm any guessed identity against every
    /// delivered reference.
    reserved_secret_aliases: Arc<BTreeSet<String>>,
}

/// The published caller-assertion key set, and the reasons this replica
/// leaves any Connection's keys out of it.
struct CallerAssertionKeys {
    /// The last set built, and the save epoch it belongs to. Locked only to
    /// read or replace them, never across an await, so a fetch that finds a
    /// current set never waits on a build.
    last: Mutex<BuiltJwksSlot>,
    /// Serializes builds, so concurrent fetches after a change share one. It
    /// is held across secret resolution; a fetch that may serve the set it
    /// already has does not wait for it.
    build: AsyncMutex<()>,
    /// Why a Connection's keys are left out, from the last check of them: at
    /// startup, at a cluster reconcile, or in the last build.
    ///
    /// Lock order: a holder of `last` may take this, never the reverse.
    problems: Mutex<BTreeMap<ConnectionId, KeyProblemRecord>>,
    /// Test seam: runs once, at the start of the next reconcile's install,
    /// before it takes the lock a build commits under.
    #[cfg(test)]
    before_reconcile: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// The cached set and the epoch that decides whether a build may replace it.
struct BuiltJwksSlot {
    built: Option<Arc<CachedJwks>>,
    /// Moves on every local save and on every reconcile that changes an
    /// attested record. A build records the epoch before it reads any
    /// configuration or key, and its result is kept only if no save happened
    /// meanwhile.
    ///
    /// Without it, a build that read an alias before a save repaired the key
    /// behind it would finish after the save's [`CallerAssertionKeys::forget`]
    /// and cache what it read: the pre-save set, and the pre-save problem,
    /// under bindings that compare equal because the alias, `kid` and
    /// algorithm did not change. That set would then be served, and the
    /// Connection reported as broken, for a whole refresh interval.
    epoch: u64,
}

impl CallerAssertionKeys {
    fn new(problems: BTreeMap<ConnectionId, KeyProblemRecord>) -> Self {
        Self {
            last: Mutex::new(BuiltJwksSlot {
                built: None,
                epoch: 0,
            }),
            build: AsyncMutex::new(()),
            problems: Mutex::new(problems),
            #[cfg(test)]
            before_reconcile: Mutex::new(None),
        }
    }

    fn slot(&self) -> MutexGuard<'_, BuiltJwksSlot> {
        lock_recovering(&self.last, "caller-assertion JWKS cache")
    }

    fn last_built(&self) -> Option<Arc<CachedJwks>> {
        self.slot().built.clone()
    }

    /// The epoch a build must still see when it finishes for its result to be
    /// kept. Read before the build reads the configuration.
    fn epoch(&self) -> u64 {
        self.slot().epoch
    }

    #[cfg(test)]
    fn store_built(&self, built: Arc<CachedJwks>) {
        self.slot().built = Some(built);
    }

    #[cfg(test)]
    fn set_before_reconcile_for_test(&self, hook: Box<dyn FnOnce() + Send>) {
        *lock_recovering(&self.before_reconcile, "reconcile test hook") = Some(hook);
    }

    /// Keeps what a build found, unless a save forgot the earlier verdict
    /// after the build began: then the build may have read material the save
    /// replaced, so neither its set nor its problems are kept and the next
    /// fetch builds again. Returns whether the build was kept.
    fn commit_build(
        &self,
        started_epoch: u64,
        built: Arc<CachedJwks>,
        record_problems: impl FnOnce(&mut BTreeMap<ConnectionId, KeyProblemRecord>),
    ) -> bool {
        let mut slot = self.slot();
        if slot.epoch != started_epoch {
            return false;
        }
        record_problems(&mut self.problems());
        slot.built = Some(built);
        true
    }

    fn problems(&self) -> MutexGuard<'_, BTreeMap<ConnectionId, KeyProblemRecord>> {
        lock_recovering(&self.problems, "caller-assertion key diagnostics")
    }

    /// A save just loaded every key `id` configures: drop what an earlier
    /// check found, and the set built before the save, so the next fetch
    /// reads the keys again rather than serving the old verdict. Moving the
    /// epoch, under the same lock a build commits under, also stops a build
    /// already in flight from putting either back.
    fn forget(&self, id: &ConnectionId) {
        let mut slot = self.slot();
        Self::invalidate(&mut slot);
        self.problems().remove(id);
    }

    /// Installs what a cluster reconcile found. When the reconcile changed an
    /// attested record -- a save on another replica -- the set built before
    /// it is dropped and any build in flight is voided, exactly as for a
    /// local save.
    ///
    /// `found` is what the reconcile's own checks found. `deferred` names
    /// each Connection those checks passed without reading all of its keys,
    /// because one lives behind a network provider, with the keys it
    /// configures: for those, the problem the last build recorded for the
    /// same keys is kept. It is read here, under the lock a build commits
    /// under, not when the reconcile began: a build that committed while the
    /// reconcile ran recorded the problems that match the set it cached, and
    /// putting back an older verdict would refuse calls on keys that set
    /// publishes, or let calls sign with keys it leaves out.
    fn reconcile(
        &self,
        mut found: BTreeMap<ConnectionId, KeyProblemRecord>,
        deferred: Vec<(ConnectionId, Vec<ConfiguredAssertionKey>)>,
        attested_changed: bool,
    ) {
        #[cfg(test)]
        {
            let hook = lock_recovering(&self.before_reconcile, "reconcile test hook").take();
            if let Some(hook) = hook {
                hook();
            }
        }
        let mut slot = self.slot();
        if attested_changed {
            Self::invalidate(&mut slot);
        }
        let mut problems = self.problems();
        for (id, keys) in deferred {
            if let Some(kept) = problems.remove(&id).filter(|kept| kept.keys == keys) {
                found.insert(id, kept);
            }
        }
        *problems = found;
    }

    fn invalidate(slot: &mut BuiltJwksSlot) {
        slot.epoch = slot.epoch.wrapping_add(1);
        slot.built = None;
    }
}

/// Whether any Connection that carries a caller assertion, before or after,
/// was added, removed or saved between `before` and `after`.
fn attested_records_changed(
    before: &BTreeMap<ConnectionId, StoredConnection>,
    after: &BTreeMap<ConnectionId, StoredConnection>,
) -> bool {
    let attested = |record: &StoredConnection| record.write.caller_assertion.is_some();
    let changed = |id: &ConnectionId,
                   record: &StoredConnection,
                   other: &BTreeMap<ConnectionId, StoredConnection>| {
        attested(record)
            && other
                .get(id)
                .is_none_or(|other| other.etag() != record.etag() || other.write != record.write)
    };
    before.iter().any(|(id, record)| changed(id, record, after))
        || after.iter().any(|(id, record)| changed(id, record, before))
}

/// Locks a diagnostic or cache mutex, recovering it if a panic poisoned it:
/// what it holds is rebuilt from configuration, so a poisoned value is at
/// worst stale.
fn lock_recovering<'a, T>(mutex: &'a Mutex<T>, what: &'static str) -> MutexGuard<'a, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::error!(lock = what, "lock poisoned; recovering");
            poisoned.into_inner()
        }
    }
}

/// What one build found for one Connection it read.
struct BuildFinding {
    id: ConnectionId,
    keys: Vec<ConfiguredAssertionKey>,
    problem: Option<CallerAssertionKeyProblem>,
}

/// Keeps what a build found for each Connection it read, logging only a
/// change, and forgets every Connection it did not read: one disabled,
/// deleted, or no longer carrying a caller assertion publishes nothing.
fn record_build_problems(
    problems: &mut BTreeMap<ConnectionId, KeyProblemRecord>,
    findings: &[BuildFinding],
) {
    for finding in findings {
        match finding.problem {
            Some(problem) => {
                let found = KeyProblemRecord {
                    keys: finding.keys.clone(),
                    problem,
                };
                if problems.get(&finding.id) != Some(&found) {
                    log_assertion_key_problem(&finding.id, problem);
                }
                problems.insert(finding.id.clone(), found);
            }
            None => {
                if problems.remove(&finding.id).is_some() {
                    tracing::info!(
                        connection_id = %finding.id,
                        "a Connection's caller-assertion keys load again and are published"
                    );
                }
            }
        }
    }
    problems.retain(|id, _| findings.iter().any(|finding| &finding.id == id));
}

/// A caller-assertion key as configured: the alias holding it, the `kid` it
/// is published under and its algorithm.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ConfiguredAssertionKey {
    signing_key_id: String,
    kid: String,
    algorithm: CallerAssertionAlgorithm,
}

/// Every key `write`'s caller assertion configures, signing key first.
fn configured_assertion_keys(write: &ConnectionWrite) -> Vec<ConfiguredAssertionKey> {
    write
        .caller_assertion
        .as_ref()
        .map(|assertion| {
            assertion
                .keys()
                .map(|key| ConfiguredAssertionKey {
                    signing_key_id: key.signing_key_id.to_owned(),
                    kid: key.kid.to_owned(),
                    algorithm: key.algorithm,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Why a Connection's keys are left out, and the keys that was found for: it
/// describes the Connection only while it still configures exactly those.
#[derive(Clone, Debug, PartialEq, Eq)]
struct KeyProblemRecord {
    keys: Vec<ConfiguredAssertionKey>,
    problem: CallerAssertionKeyProblem,
}

/// A caller-assertion key an enabled managed Connection publishes, as
/// configured. The JWKS cache is keyed on the whole list, so any change to
/// which keys are published rebuilds it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PublishedKeyBinding {
    connection_id: ConnectionId,
    /// Where the key's alias is configured.
    field: &'static str,
    /// Where the key's `kid` is configured.
    kid_field: &'static str,
    key: ConfiguredAssertionKey,
}

struct CachedJwks {
    bindings: Vec<PublishedKeyBinding>,
    built_at: Instant,
    /// [`JWKS_REFRESH_INTERVAL`] for a set with every configured Connection's
    /// keys in it, [`JWKS_RETRY_INTERVAL`] for one that left a Connection out.
    serve_for: Duration,
    document: Arc<JwksDocument>,
}

impl CachedJwks {
    fn is_current_for(&self, bindings: &[PublishedKeyBinding]) -> bool {
        self.bindings == bindings && self.built_at.elapsed() < self.serve_for
    }
}

/// One Connection's keys as a build found them: the public JWK of each key
/// that loaded, in configured order, or the first reason one did not.
struct BuiltConnectionKeys {
    id: ConnectionId,
    keys: Vec<ConfiguredAssertionKey>,
    jwks: Vec<(&'static str, String, serde_json::Value)>,
    problem: Option<CallerAssertionKeyProblem>,
}

/// No caller-assertion JWKS could be served: none built from the current
/// configuration exists yet, and the build another fetch started did not
/// finish within [`JWKS_BUILD_WAIT`]. Nothing about it reaches the response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallerAssertionJwksUnavailable;

#[derive(Clone)]
pub struct ConnectionRuntimeSnapshot {
    managed: Arc<BTreeMap<ConnectionId, StoredConnection>>,
    legacy: Arc<[LegacyConnectionProjection]>,
    omitted_legacy_projection_count: usize,
    collection_etag: Arc<str>,
}

struct CatalogLifecycleCoordinator {
    active_connections: Mutex<BTreeSet<ConnectionId>>,
    refresh_permits: Arc<Semaphore>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CatalogLifecycleError {
    Busy,
}

impl CatalogLifecycleError {
    pub(crate) const fn safe_reason(self) -> &'static str {
        match self {
            Self::Busy => "catalog_operation_in_progress",
        }
    }
}

impl fmt::Display for CatalogLifecycleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Connection catalog operation failed: {}",
            self.safe_reason()
        )
    }
}

impl Error for CatalogLifecycleError {}

pub(crate) struct CatalogMutationGuard {
    lifecycle: Arc<CatalogLifecycleCoordinator>,
    connection_id: ConnectionId,
}

impl Drop for CatalogMutationGuard {
    fn drop(&mut self) {
        catalog_active_guard(&self.lifecycle.active_connections).remove(&self.connection_id);
    }
}

pub(crate) struct CatalogRefreshGuard {
    _mutation: CatalogMutationGuard,
    _permit: OwnedSemaphorePermit,
}

impl fmt::Debug for ConnectionRuntimeSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionRuntimeSnapshot")
            .field("managed_count", &self.managed.len())
            .field("legacy_count", &self.legacy.len())
            .field(
                "omitted_legacy_projection_count",
                &self.omitted_legacy_projection_count,
            )
            .finish()
    }
}

impl ConnectionRuntimeSnapshot {
    #[cfg(test)]
    pub(crate) fn empty_for_test() -> Self {
        Self::new(BTreeMap::new(), Arc::from(Vec::new()), 0)
    }

    fn new(
        managed: BTreeMap<ConnectionId, StoredConnection>,
        legacy: Arc<[LegacyConnectionProjection]>,
        omitted_legacy_projection_count: usize,
    ) -> Self {
        let collection_etag = collection_etag(&managed, &legacy, omitted_legacy_projection_count);
        Self {
            managed: Arc::new(managed),
            legacy,
            omitted_legacy_projection_count,
            collection_etag: Arc::from(collection_etag),
        }
    }

    pub fn managed(&self) -> &BTreeMap<ConnectionId, StoredConnection> {
        &self.managed
    }

    pub fn legacy(&self) -> &[LegacyConnectionProjection] {
        &self.legacy
    }

    pub fn omitted_legacy_projection_count(&self) -> usize {
        self.omitted_legacy_projection_count
    }

    pub fn collection_etag(&self) -> &str {
        &self.collection_etag
    }
}

/// Publish queued dependency rows in the background (issue #241, PR 8,
/// cluster mode only).
///
/// [`ConnectionControlPlane::replace_runtime_dependencies`] explains why
/// they are queued: both callers are synchronous by construction and have
/// no async context to write from. The Connections reconciler flushes on
/// every pass, but a reconcile only runs when the security revision moves,
/// and a registry write that queues a new set does not move it -- so a
/// deployment could sit with an incomplete delete guard indefinitely
/// waiting for an unrelated commit. This task is what closes that: it
/// flushes on the same interval the reconciler polls on, and does its first
/// flush immediately so a boot-time set lands before the first admin
/// request could act on it.
///
/// A flush failure is logged and retried on the next tick. It is not fatal
/// and must not be: these rows authorize nothing. They refuse an admin
/// delete that would orphan a live reference, and while they are missing
/// the store still refuses it referentially (PostgreSQL holds
/// `ON DELETE RESTRICT` on the dependency's owner).
#[cfg(feature = "postgres")]
pub fn spawn_dependency_flush_task(
    control_plane: ConnectionControlPlane,
    lifecycle: &crate::lifecycle::GatewayLifecycle,
) {
    let cancellation = lifecycle.background_cancellation();
    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(crate::security_cluster::RECONCILE_POLL_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                () = cancellation.cancelled() => return,
            }
            if let Err(error) = control_plane.flush_pending_dependencies().await {
                tracing::warn!(
                    error = %error,
                    "connection dependency rows could not be published; retrying on the next tick"
                );
            }
        }
    });
    lifecycle.register_background_task(handle);
}

/// How many legacy projections this replica's static configuration
/// contributes to the bounded collection. Cluster mode reserves them out
/// of the managed capacity it hands the PostgreSQL store, exactly as
/// `from_config` reserves them out of the SQLite store's: the collection
/// bound covers both, and a store given the full bound would accept a
/// create that the next reconcile then refuses to publish.
pub fn legacy_projection_count(config: &Config) -> Result<usize, ConnectionControlPlaneError> {
    Ok(project_legacy_connections(config)?.connections.len())
}

/// What the PostgreSQL authority held when this replica started: the
/// dispatch to serve every later read and write through, and the records
/// `run()` already fetched so the synchronous app builder does not have to
/// await. Cluster mode's replacement for opening a local SQLite file --
/// which cluster mode rejects outright (`CONNECTIONS_SQLITE_PATH` is a
/// writable local authority, see `docs/configuration.md`).
pub struct ClusterConnectionStoreSeed {
    pub store: ManagedConnectionStore,
    pub records: Vec<StoredConnection>,
}

impl ConnectionControlPlane {
    pub fn from_config(config: &Config) -> Result<Self, ConnectionControlPlaneError> {
        Self::from_config_with_cluster_seed(config, None)
    }

    /// Build the control plane over the cluster authority instead of a
    /// local SQLite file. Everything downstream of the store -- legacy
    /// projections, secret resolution, binding validation, the runtime
    /// snapshot, the capacity bounds -- is mode-independent and runs
    /// exactly as it does standalone.
    pub fn from_config_with_cluster_seed(
        config: &Config,
        cluster: Option<ClusterConnectionStoreSeed>,
    ) -> Result<Self, ConnectionControlPlaneError> {
        let secret_resolver = Arc::new(OperatorAliasResolver::from_config(
            &config.connection_secret_aliases,
            config.connection_secrets_root.as_ref(),
        )?);
        let local_secret_keyring = if config.connection_local_secret_keyring.is_empty() {
            None
        } else {
            let root = config
                .connection_secrets_root
                .as_ref()
                .ok_or(LocalSecretKeyringConfigError::SecretsRootRequired)?;
            Some(LocalSecretKeyring::load(
                &config.connection_local_secret_keyring,
                root,
            )?)
        };
        let projection = project_legacy_connections(config)?;
        if config.connections_sqlite_path.is_some() && projection.omitted_count > 0 {
            return Err(ConnectionControlPlaneError::LimitExceeded {
                count: projection.connections.len() + projection.omitted_count,
                maximum: MAX_CONNECTIONS,
            });
        }
        if projection.omitted_count > 0 {
            tracing::warn!(
                projected_count = projection.connections.len(),
                omitted_count = projection.omitted_count,
                maximum = MAX_CONNECTIONS,
                "legacy runtime configuration exceeds the bounded Connection projection; preserving legacy runtime and omitting excess read-only projections"
            );
        }
        let omitted_legacy_projection_count = projection.omitted_count;
        let legacy = projection.connections;
        // Standalone mode opens the local file; cluster mode was handed a
        // dispatch onto the authority and must not open one at all. The
        // SQLite handle stays in scope past this point because two things
        // are SQLite-only by design: the local-secret provider, and the
        // local-secret row count that decides whether a keyring is
        // required.
        let sqlite_store = if cluster.is_some() {
            None
        } else {
            config
                .connections_sqlite_path
                .as_deref()
                .map(|path| {
                    SqliteConnectionStore::open_with_maximum(
                        path,
                        MAX_CONNECTIONS.saturating_sub(legacy.len()),
                    )
                })
                .transpose()?
        };
        let managed_count = match cluster.as_ref() {
            Some(seed) => seed.records.len(),
            None => sqlite_store
                .as_ref()
                .map(ConnectionStore::count)
                .transpose()?
                .unwrap_or_default(),
        };
        let total = managed_count.checked_add(legacy.len()).ok_or(
            ConnectionControlPlaneError::LimitExceeded {
                count: usize::MAX,
                maximum: MAX_CONNECTIONS,
            },
        )?;
        if total > MAX_CONNECTIONS {
            return Err(ConnectionControlPlaneError::LimitExceeded {
                count: total,
                maximum: MAX_CONNECTIONS,
            });
        }

        let managed_records = match cluster.as_ref() {
            Some(seed) => seed.records.clone(),
            None => sqlite_store
                .as_ref()
                .map(ConnectionStore::list)
                .transpose()?
                .unwrap_or_default(),
        };
        let reserved_secret_aliases: BTreeSet<String> = config
            .authority_events
            .pseudonym_key_aliases()
            .chain(config.policy_evidence_signing_key_alias.as_deref())
            .map(str::to_owned)
            .collect();
        if let Some((id, field)) = managed_records.iter().find_map(|record| {
            reserved_binding(&record.write, &reserved_secret_aliases)
                .map(|field| (record.id.to_string(), field))
        }) {
            return Err(ConnectionControlPlaneError::ReservedSecretAlias { id, field });
        }
        if cluster.is_some() || sqlite_store.is_some() {
            let legacy_ids = legacy
                .iter()
                .map(|projection| projection.id().as_str())
                .collect::<BTreeSet<_>>();
            if let Some(collision) = managed_records
                .iter()
                .find(|record| legacy_ids.contains(record.id.as_str()))
            {
                return Err(ConnectionControlPlaneError::IdCollision {
                    id: collision.id.to_string(),
                });
            }
        }

        // Cluster mode has no `connection_local_secrets` table -- the
        // deliberate omission in migration 0006 -- so the count is zero and
        // a keyring is never required by stored state. A keyring that IS
        // configured in cluster mode is refused below, where the provider
        // asks for the SQLite handle it cannot have.
        let local_secret_count = sqlite_store
            .as_ref()
            .map(SqliteConnectionStore::local_secret_count)
            .transpose()?
            .unwrap_or_default();
        if local_secret_count > 0 && local_secret_keyring.is_none() {
            return Err(ConnectionControlPlaneError::LocalSecretKeyringRequired);
        }
        // Aliases owned by network secret providers, which are activated after
        // the egress client exists and are validated on first use. Additional
        // network providers extend both collections here; an id claimed by two
        // network providers is rejected so one provider cannot silently shadow
        // another during resolution.
        let mut network_alias_ids: BTreeSet<String> = BTreeSet::new();
        for alias in &config.connection_vault_provider.aliases {
            if !network_alias_ids.insert(alias.id.clone()) {
                return Err(ConnectionControlPlaneError::NetworkAliasIdCollision {
                    id: alias.id.clone(),
                });
            }
        }
        for alias in &config.connection_gcp_provider.aliases {
            if !network_alias_ids.insert(alias.id.clone()) {
                return Err(ConnectionControlPlaneError::NetworkAliasIdCollision {
                    id: alias.id.clone(),
                });
            }
        }
        for alias in &config.connection_azure_provider.aliases {
            if !network_alias_ids.insert(alias.id.clone()) {
                return Err(ConnectionControlPlaneError::NetworkAliasIdCollision {
                    id: alias.id.clone(),
                });
            }
        }
        for alias in &config.connection_aws_provider.aliases {
            if !network_alias_ids.insert(alias.id.clone()) {
                return Err(ConnectionControlPlaneError::NetworkAliasIdCollision {
                    id: alias.id.clone(),
                });
            }
        }
        for alias in &config.connection_kubernetes_provider.aliases {
            if !network_alias_ids.insert(alias.id.clone()) {
                return Err(ConnectionControlPlaneError::NetworkAliasIdCollision {
                    id: alias.id.clone(),
                });
            }
        }
        let mut network_alias_metadata: Vec<SecretAliasMetadata> = config
            .connection_vault_provider
            .aliases
            .iter()
            .map(|alias| SecretAliasMetadata {
                id: alias.id.clone(),
                label: alias.label.clone(),
                provider: SecretProviderKind::VaultKvV2,
                configured: true,
                purpose: None,
                pinned: alias.version.is_some(),
                version: alias.version,
                rotated_at: None,
            })
            .collect();
        network_alias_metadata.extend(config.connection_gcp_provider.aliases.iter().map(|alias| {
            SecretAliasMetadata {
                id: alias.id.clone(),
                label: alias.label.clone(),
                provider: SecretProviderKind::GcpSecretManager,
                configured: true,
                purpose: None,
                pinned: alias.version.is_some(),
                version: alias.version,
                rotated_at: None,
            }
        }));
        network_alias_metadata.extend(config.connection_azure_provider.aliases.iter().map(
            |alias| SecretAliasMetadata {
                id: alias.id.clone(),
                label: alias.label.clone(),
                provider: SecretProviderKind::AzureKeyVault,
                configured: true,
                purpose: None,
                pinned: alias.version.is_some(),
                // Key Vault versions are opaque fragments of the redacted read
                // URL, never surfaced through metadata; pinnedness is reported
                // as the dedicated boolean instead.
                version: None,
                rotated_at: None,
            },
        ));
        network_alias_metadata.extend(config.connection_aws_provider.aliases.iter().map(|alias| {
            SecretAliasMetadata {
                id: alias.id.clone(),
                label: alias.label.clone(),
                provider: SecretProviderKind::AwsSecretsManager,
                configured: true,
                purpose: None,
                pinned: alias.version_id.is_some(),
                version: None,
                rotated_at: None,
            }
        }));
        network_alias_metadata.extend(config.connection_kubernetes_provider.aliases.iter().map(
            |alias| SecretAliasMetadata {
                id: alias.id.clone(),
                label: alias.label.clone(),
                provider: SecretProviderKind::KubernetesSecrets,
                configured: true,
                purpose: None,
                pinned: false,
                version: None,
                rotated_at: None,
            },
        ));
        let mut network_alias_generations = BTreeMap::new();
        let vault_generation = vault_provider_generation(&config.connection_vault_provider);
        for alias in &config.connection_vault_provider.aliases {
            network_alias_generations.insert(
                alias.id.clone(),
                alias.version.map(|version| {
                    configured_secret_generation_digest(
                        SecretProviderKind::VaultKvV2,
                        &alias.id,
                        &vault_generation,
                        version.to_string().as_bytes(),
                    )
                }),
            );
        }
        let gcp_generation = gcp_provider_generation(&config.connection_gcp_provider);
        for alias in &config.connection_gcp_provider.aliases {
            network_alias_generations.insert(
                alias.id.clone(),
                alias.version.map(|version| {
                    configured_secret_generation_digest(
                        SecretProviderKind::GcpSecretManager,
                        &alias.id,
                        &gcp_generation,
                        version.to_string().as_bytes(),
                    )
                }),
            );
        }
        let azure_generation = azure_provider_generation(&config.connection_azure_provider);
        for alias in &config.connection_azure_provider.aliases {
            network_alias_generations.insert(
                alias.id.clone(),
                alias.version.as_deref().map(|version| {
                    configured_secret_generation_digest(
                        SecretProviderKind::AzureKeyVault,
                        &alias.id,
                        &azure_generation,
                        version.as_bytes(),
                    )
                }),
            );
        }
        let aws_generation = aws_provider_generation(&config.connection_aws_provider);
        for alias in &config.connection_aws_provider.aliases {
            network_alias_generations.insert(
                alias.id.clone(),
                alias.version_id.as_deref().map(|version| {
                    configured_secret_generation_digest(
                        SecretProviderKind::AwsSecretsManager,
                        &alias.id,
                        &aws_generation,
                        version.as_bytes(),
                    )
                }),
            );
        }
        for alias in &config.connection_kubernetes_provider.aliases {
            network_alias_generations.insert(alias.id.clone(), None);
        }
        let local_secret_provider = if let Some(keyring) = local_secret_keyring {
            let store = sqlite_store
                .as_ref()
                .ok_or(LocalSecretKeyringConfigError::ManagedStoreRequired)?;
            let reserved_ids = config
                .connection_secret_aliases
                .iter()
                .map(|alias| alias.id.clone())
                .chain(network_alias_ids.iter().cloned())
                .collect();
            Some(Arc::new(LocalSecretProvider::open(
                store,
                keyring,
                reserved_ids,
            )?))
        } else {
            None
        };
        let secret_resolver = Arc::new(ConnectionSecretResolver {
            operator: secret_resolver,
            local: local_secret_provider.clone(),
            network: OnceLock::new(),
            network_alias_ids,
            network_alias_metadata,
            network_alias_generations,
            workload_identity_profiles: config
                .connection_gcp_provider
                .profiles
                .iter()
                .map(|profile| profile.id.clone())
                .collect(),
            google_identity: OnceLock::new(),
        });
        let mut caller_assertion_problems = BTreeMap::new();
        for record in &managed_records {
            if let Err(error) = secret_resolver.validate_enabled_stored(&record.write) {
                // This aborts startup, so it is the operator's only diagnostic.
                // Carry the fields and the kind of failure rather than dropping
                // them: the connection id is a UUID, the admin API that could
                // identify it is not running yet, and the causes range from an
                // unset environment variable to material a header cannot carry.
                let (fields, reason) = error.diagnostic();
                tracing::error!(
                    connection_id = %record.id,
                    display_name = ?record.write.display_name,
                    fields = ?fields,
                    reason,
                    "enabled managed connection has an unusable binding; refusing to start"
                );
                return Err(ConnectionControlPlaneError::UnresolvableBindings {
                    id: record.id.to_string(),
                    fields,
                    reason,
                });
            }
            // A stored document's caller-assertion keys are checked apart from
            // its credentials: a key that cannot be used leaves that
            // Connection's keys out of the JWKS, rather than stopping the
            // gateway for every other Connection. The Connection's tool calls
            // are refused until its keys load again.
            if let Some(problem) = secret_resolver.stored_assertion_key_problem(&record.write) {
                log_assertion_key_problem(&record.id, problem);
                caller_assertion_problems.insert(
                    record.id.clone(),
                    KeyProblemRecord {
                        keys: configured_assertion_keys(&record.write),
                        problem,
                    },
                );
            }
        }
        let managed = match cluster {
            Some(seed) => Some(seed.store),
            None => sqlite_store.map(ManagedConnectionStore::Sqlite),
        };
        let legacy: Arc<[LegacyConnectionProjection]> = legacy.into();
        let managed_runtime = managed_records
            .into_iter()
            .map(|record| (record.id.clone(), record))
            .collect();
        let runtime = Arc::new(ArcSwap::from_pointee(ConnectionRuntimeSnapshot::new(
            managed_runtime,
            legacy.clone(),
            omitted_legacy_projection_count,
        )));
        let mutation_lock = Arc::new(AsyncMutex::new(()));
        let pending_dependencies = Arc::new(Mutex::new(BTreeMap::new()));
        let catalog_lifecycle = Arc::new(CatalogLifecycleCoordinator {
            active_connections: Mutex::new(BTreeSet::new()),
            refresh_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_REFRESHES)),
        });
        let local_secret_versions = Arc::new(ArcSwap::from_pointee(
            local_secret_provider
                .as_ref()
                .map(|provider| {
                    provider
                        .metadata()
                        .into_iter()
                        .filter_map(|metadata| {
                            metadata.version.map(|version| (metadata.id, version))
                        })
                        .collect()
                })
                .unwrap_or_default(),
        ));
        let local_secret_manager = local_secret_provider.map(|provider| {
            Arc::new(CoordinatedLocalSecretManager {
                provider,
                mutation_lock: Arc::clone(&mutation_lock),
                runtime: Arc::clone(&runtime),
                secret_resolver: Arc::clone(&secret_resolver),
                local_secret_versions: Arc::clone(&local_secret_versions),
            })
        });

        Ok(Self {
            managed,
            legacy,
            omitted_legacy_projection_count,
            runtime,
            mutation_lock,
            pending_dependencies,
            manual_tool_source_revision: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            #[cfg(test)]
            flush_hook: Arc::new(Mutex::new(None)),
            catalog_lifecycle,
            secret_resolver,
            local_secret_versions,
            local_secret_manager,
            vault_config: config.connection_vault_provider.clone(),
            gcp_config: config.connection_gcp_provider.clone(),
            azure_config: config.connection_azure_provider.clone(),
            aws_config: config.connection_aws_provider.clone(),
            kubernetes_config: config.connection_kubernetes_provider.clone(),
            caller_assertion_keys: Arc::new(CallerAssertionKeys::new(caller_assertion_problems)),
            reserved_secret_aliases: Arc::new(reserved_secret_aliases),
        })
    }

    pub fn managed_store(
        &self,
    ) -> Result<&ManagedConnectionStore, ManagedConnectionMutationUnavailable> {
        self.managed
            .as_ref()
            .ok_or(ManagedConnectionMutationUnavailable)
    }

    #[cfg(test)]
    pub fn legacy(&self) -> &[LegacyConnectionProjection] {
        &self.legacy
    }

    #[cfg(test)]
    pub fn omitted_legacy_projection_count(&self) -> usize {
        self.omitted_legacy_projection_count
    }

    pub fn is_managed_store_configured(&self) -> bool {
        self.managed.is_some()
    }

    pub fn secret_resolver(&self) -> &(dyn SecretResolver + Send + Sync) {
        self.secret_resolver.as_ref()
    }

    /// The same resolver as a shared handle, for a consumer that outlives
    /// this borrow: the authority-event startups, which resolve the
    /// pseudonym keyring after the network providers are activated.
    pub(crate) fn secret_resolver_handle(&self) -> Arc<dyn SecretResolver> {
        Arc::clone(&self.secret_resolver) as Arc<dyn SecretResolver>
    }

    pub(crate) fn local_secret_version(&self, id: &str) -> Option<u64> {
        self.local_secret_versions.load().get(id).copied()
    }

    /// Stable digest of every secret generation that can affect a request on
    /// `record`. `None` marks at least one volatile alias; callers must then
    /// refuse cross-boot adoption and stale-on-refresh-failure.
    pub(crate) fn credential_generation_digest(&self, record: &StoredConnection) -> Option<String> {
        let mut bindings: Vec<(&'static str, &str)> = Vec::new();
        match &record.write.authentication {
            ConnectionAuthentication::None => {}
            ConnectionAuthentication::HeaderApiKey {
                secret_id: Some(secret_id),
                ..
            }
            | ConnectionAuthentication::StaticBearer {
                secret_id: Some(secret_id),
            } => bindings.push(("authentication", secret_id)),
            ConnectionAuthentication::OAuth2ClientCredentials {
                client_secret_id: Some(secret_id),
                ..
            } => bindings.push(("oauth_client_secret", secret_id)),
            ConnectionAuthentication::DelegatedIssuerToken {
                client_secret_id: Some(secret_id),
                ..
            } => bindings.push(("token_exchange_client_secret", secret_id)),
            ConnectionAuthentication::HeaderApiKey {
                secret_id: None, ..
            }
            | ConnectionAuthentication::StaticBearer { secret_id: None }
            | ConnectionAuthentication::OAuth2ClientCredentials {
                client_secret_id: None,
                ..
            }
            | ConnectionAuthentication::DelegatedIssuerToken {
                client_secret_id: None,
                ..
            }
            // Every caller's token is minted afresh from a federated identity
            // whose generation no configuration pins, so the credential is
            // volatile by construction.
            | ConnectionAuthentication::GoogleDomainWideDelegation { .. } => return None,
        }
        for (purpose, alias) in [
            ("tls_ca_bundle", record.write.tls.ca_bundle_alias.as_deref()),
            (
                "tls_client_certificate",
                record.write.tls.client_certificate_id.as_deref(),
            ),
            (
                "tls_client_private_key",
                record.write.tls.client_private_key_id.as_deref(),
            ),
        ] {
            if let Some(alias) = alias {
                bindings.push((purpose, alias));
            }
        }
        let mut digest = Sha256::new();
        digest.update(b"greengateway-connection-credential-generation-v1\0");
        for (purpose, alias_id) in bindings {
            let generation = self.secret_resolver.generation_digest(alias_id)?;
            digest.update(purpose.as_bytes());
            digest.update([0]);
            digest.update(alias_id.as_bytes());
            digest.update([0]);
            digest.update(generation.as_bytes());
            digest.update([0]);
        }
        let mut additional_headers = record
            .write
            .additional_headers
            .iter()
            .map(|header| {
                (
                    header.header_name.to_ascii_lowercase(),
                    header.secret_id.as_deref(),
                )
            })
            .collect::<Vec<_>>();
        additional_headers.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        for (header_name, alias_id) in additional_headers {
            let alias_id = alias_id?;
            let generation = self.secret_resolver.generation_digest(alias_id)?;
            digest.update(b"additional_header");
            digest.update([0]);
            digest.update(header_name.as_bytes());
            digest.update([0]);
            digest.update(alias_id.as_bytes());
            digest.update([0]);
            digest.update(generation.as_bytes());
            digest.update([0]);
        }
        Some(hex::encode(digest.finalize()))
    }

    pub fn local_secret_manager(
        &self,
    ) -> Result<&(dyn LocalSecretManager + Send + Sync), LocalSecretMutationUnavailable> {
        self.local_secret_manager
            .as_deref()
            .map(|manager| manager as &(dyn LocalSecretManager + Send + Sync))
            .ok_or(LocalSecretMutationUnavailable)
    }

    pub fn secret_alias_metadata(&self) -> Vec<SecretAliasMetadata> {
        self.secret_resolver.aliases()
    }

    /// Build and install every configured network secret provider. Called once
    /// after the egress client exists; later calls are no-ops. Additional
    /// network providers add their construction block here and must extend
    /// `reserved_ids` with their own alias ids afterwards, so each successive
    /// provider rejects ids already claimed by an earlier one.
    pub fn activate_network_secret_providers(
        &self,
        egress: &Arc<crate::egress::EgressClient>,
    ) -> Result<(), ConnectionControlPlaneError> {
        if self.secret_resolver.network.get().is_some() {
            return Ok(());
        }
        let mut reserved_ids: BTreeSet<String> = self
            .secret_resolver
            .operator
            .aliases()
            .into_iter()
            .map(|a| a.id)
            .collect();
        let bootstrap: Option<Arc<dyn SecretResolver>> =
            Some(Arc::clone(&self.secret_resolver.operator) as Arc<dyn SecretResolver>);
        let mut providers: Vec<Arc<dyn SecretResolver>> = Vec::new();
        if !self.vault_config.is_empty() {
            let transport: Arc<dyn VaultTransport> =
                Arc::new(EgressVaultTransport::new(Arc::clone(egress)));
            let provider = VaultKvV2SecretProvider::from_config(
                &self.vault_config,
                &reserved_ids,
                transport,
                bootstrap.clone(),
            )?;
            providers.push(Arc::new(provider));
            reserved_ids.extend(
                self.vault_config
                    .aliases
                    .iter()
                    .map(|alias| alias.id.clone()),
            );
        }
        if !self.gcp_config.is_empty() {
            let transport: Arc<dyn GcpTransport> =
                Arc::new(EgressGcpTransport::new(Arc::clone(egress)));
            let provider = Arc::new(GcpSecretManagerProvider::from_config(
                &self.gcp_config,
                &reserved_ids,
                transport,
            )?);
            // The same provider, and so the same per-profile token cache, is
            // the identity a domain-wide delegation signs through.
            let identity: Arc<dyn GoogleWorkloadIdentity> = provider.clone();
            let _ = self.secret_resolver.google_identity.set(identity);
            providers.push(provider);
            reserved_ids.extend(self.gcp_config.aliases.iter().map(|alias| alias.id.clone()));
        }
        if !self.azure_config.is_empty() {
            let transport: Arc<dyn AzureTransport> =
                Arc::new(EgressAzureTransport::new(Arc::clone(egress)));
            let provider = AzureKeyVaultSecretProvider::from_config(
                &self.azure_config,
                &reserved_ids,
                transport,
                bootstrap.clone(),
            )?;
            providers.push(Arc::new(provider));
            reserved_ids.extend(
                self.azure_config
                    .aliases
                    .iter()
                    .map(|alias| alias.id.clone()),
            );
        }
        if !self.aws_config.is_empty() {
            let transport: Arc<dyn AwsTransport> =
                Arc::new(EgressAwsTransport::new(Arc::clone(egress)));
            let provider = AwsSecretsManagerProvider::from_config(
                &self.aws_config,
                &reserved_ids,
                transport,
                bootstrap.clone(),
            )?;
            providers.push(Arc::new(provider));
            reserved_ids.extend(self.aws_config.aliases.iter().map(|alias| alias.id.clone()));
        }
        if !self.kubernetes_config.is_empty() {
            let transport: Arc<dyn KubernetesTransport> = Arc::new(
                EgressKubernetesTransport::bounded(egress)
                    .map_err(|_| KubernetesProviderConfigError::TransportBounds)?,
            );
            let provider = KubernetesSecretProvider::from_config(
                &self.kubernetes_config,
                &reserved_ids,
                transport,
                bootstrap.clone(),
            )?;
            providers.push(Arc::new(provider));
            reserved_ids.extend(
                self.kubernetes_config
                    .aliases
                    .iter()
                    .map(|alias| alias.id.clone()),
            );
        }
        self.install_network_secret_providers(providers);
        Ok(())
    }

    /// The federated identity a `google_domain_wide_delegation` Connection
    /// signs its callers' assertions through: the GCP provider, once the
    /// network providers are activated with a GCP configuration. `None`
    /// before then and without one, which refuses every such mint.
    pub(crate) fn google_workload_identity(&self) -> Option<Arc<dyn GoogleWorkloadIdentity>> {
        self.secret_resolver.google_identity.get().cloned()
    }

    /// Installs a federated identity directly, for tests that substitute the
    /// GCP provider; see [`Self::install_network_secret_providers`].
    #[cfg(test)]
    pub(crate) fn install_google_workload_identity(
        &self,
        identity: Arc<dyn GoogleWorkloadIdentity>,
    ) {
        let _ = self.secret_resolver.google_identity.set(identity);
    }

    /// Install pre-built network providers directly. Production activation goes
    /// through [`Self::activate_network_secret_providers`]; this seam lets
    /// integration tests substitute fake providers without real transports.
    pub(crate) fn install_network_secret_providers(&self, providers: Vec<Arc<dyn SecretResolver>>) {
        let _ = self.secret_resolver.network.set(providers);
    }

    pub fn is_local_secret_manager_configured(&self) -> bool {
        self.local_secret_manager.is_some()
    }

    /// The live runtime lane, for the security runtime to capture bundles
    /// from.
    #[cfg(feature = "postgres")]
    pub(crate) fn runtime_handle(&self) -> Arc<ArcSwap<ConnectionRuntimeSnapshot>> {
        Arc::clone(&self.runtime)
    }

    pub fn runtime_snapshot(&self) -> Arc<ConnectionRuntimeSnapshot> {
        self.runtime.load_full()
    }

    pub(crate) fn begin_catalog_mutation(
        &self,
        connection_id: &ConnectionId,
    ) -> Result<CatalogMutationGuard, CatalogLifecycleError> {
        let inserted = catalog_active_guard(&self.catalog_lifecycle.active_connections)
            .insert(connection_id.clone());
        if !inserted {
            return Err(CatalogLifecycleError::Busy);
        }
        Ok(CatalogMutationGuard {
            lifecycle: Arc::clone(&self.catalog_lifecycle),
            connection_id: connection_id.clone(),
        })
    }

    pub(crate) fn begin_catalog_refresh(
        &self,
        connection_id: &ConnectionId,
    ) -> Result<CatalogRefreshGuard, CatalogLifecycleError> {
        let mutation = self.begin_catalog_mutation(connection_id)?;
        let permit = Arc::clone(&self.catalog_lifecycle.refresh_permits)
            .try_acquire_owned()
            .map_err(|_| CatalogLifecycleError::Busy)?;
        Ok(CatalogRefreshGuard {
            _mutation: mutation,
            _permit: permit,
        })
    }

    /// Reconcile the dependency rows for one consumer kind against the
    /// set the runtime currently derives.
    ///
    /// Both callers are synchronous by construction and must stay that
    /// way: the proxy state is built by the synchronous app builder, and
    /// manual-tool dependencies are derived inside the tool registry's
    /// definition validator, which runs under the registry's `std` write
    /// lock. Neither can await.
    ///
    /// Standalone mode therefore writes here and now, exactly as it always
    /// did -- SQLite is local and the call is a single transaction. Cluster
    /// mode records the set instead and
    /// [`ConnectionControlPlane::flush_pending_dependencies`] writes it
    /// from an async context: `run()` awaits a flush before any listener
    /// binds, and a background task flushes anything a later registry write
    /// queues.
    ///
    /// These rows are derived state. They exist to refuse a delete that
    /// would orphan a live reference, and the store enforces that
    /// referentially on its own (SQLite checks the owner exists;
    /// PostgreSQL has `ON DELETE RESTRICT`). A bounded delay in publishing
    /// them cannot authorize a request -- it can only let a delete through
    /// that a moment later would have been refused, and that delete is
    /// itself an authorized admin mutation.
    ///
    /// This is also the one control-plane write that does not take the
    /// mutation lock: it cannot (the synchronous callers have no async
    /// context to await it in), and it does not need it. It never touches
    /// the runtime snapshot -- the invariant the lock exists to protect --
    /// and the store serializes it against every other writer on its own.
    /// Cluster mode: the tools lane records the security revision of the
    /// document it is about to install, so the manual-tool dependency set
    /// that install derives is stamped with it and a stale replica's flush
    /// can be refused by the store.
    pub(crate) fn note_manual_tool_revision(&self, security_revision: i64) {
        self.manual_tool_source_revision
            .fetch_max(security_revision, std::sync::atomic::Ordering::AcqRel);
    }

    pub fn replace_runtime_dependencies(
        &self,
        kind: ConnectionDependencyKind,
        desired: &[(ConnectionId, String)],
    ) -> Result<(), ConnectionMutationError> {
        let Some(store) = self.managed.as_ref() else {
            if desired.is_empty() {
                return Ok(());
            }
            return Err(ConnectionMutationError::Unavailable(
                ManagedConnectionMutationUnavailable,
            ));
        };
        match store.sqlite() {
            Some(sqlite) => {
                sqlite.replace_dependencies_for_kind(kind, desired)?;
                Ok(())
            }
            None => {
                let source_revision = match kind {
                    ConnectionDependencyKind::ManualTool => self
                        .manual_tool_source_revision
                        .load(std::sync::atomic::Ordering::Acquire),
                    _ => 0,
                };
                self.pending_dependencies_guard()
                    .insert(kind, (source_revision, desired.to_vec()));
                Ok(())
            }
        }
    }

    /// Write every dependency set `replace_runtime_dependencies` could not
    /// write itself. Idempotent, and safe to call when nothing is pending.
    ///
    /// A set that fails to apply is put back so the next flush retries it,
    /// unless a newer set for that kind was queued in the meantime -- the
    /// newer set is the one the runtime actually derives, and replaying a
    /// superseded one would undo it.
    pub async fn flush_pending_dependencies(&self) -> Result<(), ConnectionMutationError> {
        // Under the mutation lock: a delete that runs between a flush
        // taking its batch and writing it would find nothing to refuse it,
        // and the batch would then be requeued for an owner that no longer
        // exists. Serializing flushes with mutations closes that window.
        let _guard = self.mutation_guard().await;
        self.flush_pending_dependencies_locked().await
    }

    #[cfg(test)]
    pub(crate) fn set_flush_hook_for_test(&self, hook: FlushHook) {
        *self
            .flush_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// The flush body; the caller holds the mutation lock.
    async fn flush_pending_dependencies_locked(&self) -> Result<(), ConnectionMutationError> {
        let pending = {
            let mut guard = self.pending_dependencies_guard();
            if guard.is_empty() {
                return Ok(());
            }
            std::mem::take(&mut *guard)
        };
        #[cfg(test)]
        {
            let hook = self
                .flush_hook
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        let store = match self.managed_store() {
            Ok(store) => store,
            Err(error) => {
                self.requeue_dependencies(pending);
                return Err(ConnectionMutationError::Unavailable(error));
            }
        };
        let mut outcome = Ok(());
        let mut unapplied = BTreeMap::new();
        for (kind, (source_revision, desired)) in pending {
            if outcome.is_err() {
                unapplied.insert(kind, (source_revision, desired));
                continue;
            }
            if let Err(error) = store
                .replace_dependencies_for_kind(kind, &desired, source_revision)
                .await
            {
                unapplied.insert(kind, (source_revision, desired));
                outcome = Err(ConnectionMutationError::Store(error));
            }
        }
        if !unapplied.is_empty() {
            self.requeue_dependencies(unapplied);
        }
        outcome
    }

    fn requeue_dependencies(&self, unapplied: PendingDependencies) {
        let mut guard = self.pending_dependencies_guard();
        for (kind, desired) in unapplied {
            guard.entry(kind).or_insert(desired);
        }
    }

    fn pending_dependencies_guard(&self) -> MutexGuard<'_, PendingDependencies> {
        match self.pending_dependencies.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::error!(
                    "Connection dependency queue lock poisoned; recovering bounded fail-closed state"
                );
                poisoned.into_inner()
            }
        }
    }

    pub async fn append_status(
        &self,
        id: &ConnectionId,
        expected: &ConnectionEtag,
        update: ConnectionStatusUpdate,
    ) -> Result<SafeConnectionStatus, ConnectionMutationError> {
        let _guard = self.mutation_guard().await;
        let store = self.managed_store()?;
        let status = store.append_status(id, expected, update).await?;
        let updated = store
            .get(id)
            .await?
            .ok_or_else(|| ConnectionStoreError::NotFound { id: id.to_string() })?;
        let current = self.runtime.load_full();
        let mut managed = current.managed().clone();
        managed.insert(id.clone(), updated);
        self.publish_runtime(managed);
        Ok(status)
    }

    pub async fn append_status_before(
        &self,
        id: &ConnectionId,
        expected: &ConnectionEtag,
        update: ConnectionStatusUpdate,
        deadline: Instant,
    ) -> Result<SafeConnectionStatus, ConnectionMutationError> {
        let _guard = self.try_mutation_guard_before(deadline)?;
        let store = self.managed_store()?;
        let (status, updated) = store
            .append_status_before(id, expected, update, deadline)
            .await?;
        let current = self.runtime.load_full();
        let mut managed = current.managed().clone();
        managed.insert(id.clone(), updated);
        self.publish_runtime(managed);
        Ok(status)
    }

    #[cfg(test)]
    pub async fn create_managed(
        &self,
        expected_collection_etag: &str,
        candidate: ConnectionWrite,
        actor: &ChangeActor,
    ) -> Result<StoredConnection, ConnectionMutationError> {
        committed_mutation(
            self.create_managed_with_operation(expected_collection_etag, candidate, actor, None)
                .await,
        )
    }

    /// The caller-key read a keyed handler asks before any external work
    /// (issue #425): what the store's reservation table says about the key.
    pub(crate) async fn caller_operation_state(
        &self,
        caller: &CallerOperation,
    ) -> Result<CallerKeyState, crate::storage::RepositoryError> {
        match self.managed_store() {
            Ok(store) => store.caller_operation_state(caller).await,
            Err(_) => Err(crate::storage::RepositoryError::new(
                crate::storage::RepositoryErrorKind::Unavailable,
                "connection_caller_operation",
            )),
        }
    }

    /// The receipt of the Connection change a caller key committed.
    pub(crate) async fn caller_operation_receipt(
        &self,
        caller: &CallerOperation,
    ) -> Result<Option<OperationReceipt>, crate::storage::RepositoryError> {
        match self.managed_store() {
            Ok(store) => store.caller_operation_receipt(caller).await,
            Err(_) => Err(crate::storage::RepositoryError::new(
                crate::storage::RepositoryErrorKind::Unavailable,
                "connection_caller_operation",
            )),
        }
    }

    /// Under the mutation lock and before this control plane's own checks
    /// against its runtime snapshot, which an exact retry of a committed
    /// change no longer passes (the collection moved, the record is gone):
    /// the receipt of the change `caller`'s key committed, a conflict for a
    /// key bound to anything else, or `None` to go on. The store's own
    /// transaction decides again.
    async fn committed_by_key(
        store: &ManagedConnectionStore,
        caller: Option<&CallerOperation>,
    ) -> Result<Option<OperationReceipt>, ConnectionMutationError> {
        let Some(caller) = caller else {
            return Ok(None);
        };
        let unavailable = |error: crate::storage::RepositoryError| {
            tracing::error!(error = %error, "a Connection change's caller key could not be read");
            ConnectionMutationError::Store(ConnectionStoreError::Unavailable {
                operation: "connection caller operation read",
            })
        };
        match store
            .caller_operation_state(caller)
            .await
            .map_err(unavailable)?
        {
            CallerKeyState::Unused => Ok(None),
            CallerKeyState::OtherBinding => Err(ConnectionMutationError::Store(
                ConnectionStoreError::CallerOperationConflict,
            )),
            CallerKeyState::SameBinding => match store
                .caller_operation_receipt(caller)
                .await
                .map_err(unavailable)?
            {
                Some(receipt) => Ok(Some(receipt)),
                None => Err(ConnectionMutationError::Store(
                    ConnectionStoreError::Unavailable {
                        operation: "connection caller operation read",
                    },
                )),
            },
        }
    }

    /// [`Self::create_managed`] under a caller key (issue #425): an exact
    /// retry of a committed create is answered with its receipt and changes
    /// nothing here either, and the runtime snapshot is published only for
    /// a change this call committed.
    pub async fn create_managed_with_operation(
        &self,
        expected_collection_etag: &str,
        candidate: ConnectionWrite,
        actor: &ChangeActor,
        caller: Option<&CallerOperation>,
    ) -> Result<CallerOutcome<StoredConnection>, ConnectionMutationError> {
        let _guard = self.mutation_guard().await;
        if let Some(receipt) = Self::committed_by_key(self.managed_store()?, caller).await? {
            return Ok(CallerOutcome::Replayed(receipt));
        }
        let current = self.runtime.load_full();
        if current.collection_etag() != expected_collection_etag {
            return Err(ConnectionMutationError::CollectionConflict {
                current: current.collection_etag().to_owned(),
            });
        }
        self.ensure_no_reserved_alias(&candidate)?;
        self.ensure_activatable(&candidate)?;
        self.ensure_assertion_kids_unambiguous(None, &candidate, &current)?;
        // The local check above is authoritative in standalone mode. In
        // cluster mode the store re-derives the collection ETag from the
        // authority's records under its own lock and refuses the create if
        // another replica moved the collection after this one read it; the
        // derivation is this control plane's, so the two checks agree.
        let legacy = Arc::clone(&self.legacy);
        let omitted = self.omitted_legacy_projection_count;
        let compute = move |managed: &BTreeMap<ConnectionId, StoredConnection>| {
            collection_etag(managed, &legacy, omitted)
        };
        let created = match self
            .managed_store()?
            .create_with_operation(
                candidate,
                actor,
                Some(CollectionCheck {
                    expected_etag: expected_collection_etag,
                    compute: &compute,
                }),
                caller,
            )
            .await
            .map_err(|error| match error {
                ConnectionStoreError::CollectionConflict { current } => {
                    ConnectionMutationError::CollectionConflict { current }
                }
                other => ConnectionMutationError::Store(other),
            })? {
            CallerOutcome::Committed(created) => created,
            CallerOutcome::Replayed(receipt) => return Ok(CallerOutcome::Replayed(receipt)),
        };
        let mut managed = current.managed().clone();
        managed.insert(created.id.clone(), created.clone());
        self.publish_runtime(managed);
        self.caller_assertion_keys.forget(&created.id);
        Ok(CallerOutcome::Committed(created))
    }

    #[cfg(test)]
    pub async fn replace_managed(
        &self,
        id: &ConnectionId,
        expected: &ConnectionEtag,
        candidate: ConnectionWrite,
        actor: &ChangeActor,
    ) -> Result<StoredConnection, ConnectionMutationError> {
        committed_mutation(
            self.replace_managed_with_operation(id, expected, candidate, actor, None)
                .await,
        )
    }

    /// [`Self::replace_managed`] under a caller key, as
    /// [`Self::create_managed_with_operation`] describes.
    pub async fn replace_managed_with_operation(
        &self,
        id: &ConnectionId,
        expected: &ConnectionEtag,
        candidate: ConnectionWrite,
        actor: &ChangeActor,
        caller: Option<&CallerOperation>,
    ) -> Result<CallerOutcome<StoredConnection>, ConnectionMutationError> {
        let _guard = self.mutation_guard().await;
        if let Some(receipt) = Self::committed_by_key(self.managed_store()?, caller).await? {
            return Ok(CallerOutcome::Replayed(receipt));
        }
        self.ensure_no_reserved_alias(&candidate)?;
        self.ensure_activatable(&candidate)?;
        self.ensure_assertion_kids_unambiguous(Some(id), &candidate, &self.runtime.load_full())?;
        let replaced = match self
            .managed_store()?
            .replace_with_operation(id, expected, candidate, actor, caller)
            .await?
        {
            CallerOutcome::Committed(replaced) => replaced,
            CallerOutcome::Replayed(receipt) => return Ok(CallerOutcome::Replayed(receipt)),
        };
        let current = self.runtime.load_full();
        let mut managed = current.managed().clone();
        managed.insert(id.clone(), replaced.clone());
        self.publish_runtime(managed);
        self.caller_assertion_keys.forget(id);
        Ok(CallerOutcome::Committed(replaced))
    }

    #[cfg(test)]
    pub async fn delete_managed(
        &self,
        id: &ConnectionId,
        expected: &ConnectionEtag,
        actor: &ChangeActor,
    ) -> Result<(), ConnectionMutationError> {
        committed_mutation(
            self.delete_managed_with_operation(id, expected, actor, None)
                .await,
        )
    }

    /// [`Self::delete_managed`] under a caller key, as
    /// [`Self::create_managed_with_operation`] describes.
    pub async fn delete_managed_with_operation(
        &self,
        id: &ConnectionId,
        expected: &ConnectionEtag,
        actor: &ChangeActor,
        caller: Option<&CallerOperation>,
    ) -> Result<CallerOutcome<()>, ConnectionMutationError> {
        let _guard = self.mutation_guard().await;
        if let Some(receipt) = Self::committed_by_key(self.managed_store()?, caller).await? {
            return Ok(CallerOutcome::Replayed(receipt));
        }
        // Cluster mode queues dependency guard rows for a background flush;
        // a delete must not outrun them, or ON DELETE RESTRICT has no child
        // row to protect and a live route or tool is orphaned. Flush first,
        // under the same lock every flush takes, so a batch the background
        // flusher has already taken is written before this delete is
        // judged; a flush that fails refuses the delete rather than risk
        // that.
        self.flush_pending_dependencies_locked().await?;
        if let CallerOutcome::Replayed(receipt) = self
            .managed_store()?
            .delete_with_operation(id, expected, actor, caller)
            .await?
        {
            return Ok(CallerOutcome::Replayed(receipt));
        }
        let current = self.runtime.load_full();
        let mut managed = current.managed().clone();
        managed.remove(id);
        self.publish_runtime(managed);
        self.caller_assertion_keys.forget(id);
        Ok(CallerOutcome::Committed(()))
    }

    /// Replace the whole managed map with what the authority currently
    /// holds (issue #241, PR 8, cluster mode only).
    ///
    /// This is the install half of the Connections reconciler. It applies
    /// the two admission checks `from_config` applies at startup, for the
    /// same reason: a record whose credential binding this replica cannot
    /// resolve is not enforceable here, and a managed record that collides
    /// with a legacy projection is ambiguous. Either one fails the
    /// reconcile, which fails the gate closed -- a replica that cannot
    /// enforce the current revision stops serving rather than serving the
    /// previous one.
    ///
    /// A caller-assertion key this replica cannot use is the exception, as
    /// it is at startup: it leaves only that Connection's keys out of the
    /// JWKS, and its tool calls are refused with
    /// `caller_assertion_key_not_published` until its keys load again.
    /// Failing the whole reconcile for it would stop this replica serving
    /// every other Connection.
    ///
    /// It takes the mutation lock so a concurrent local mutation cannot
    /// publish a snapshot derived from the map this call is replacing. The
    /// gate bounds the wait and turns a lock it cannot get into a `503`.
    pub async fn publish_authoritative_records(
        &self,
        records: Vec<StoredConnection>,
    ) -> Result<(), ConnectionMutationError> {
        let _guard = self.mutation_guard().await;
        let previous_problems = self.caller_assertion_keys.problems().clone();
        let mut caller_assertion_problems = BTreeMap::new();
        let mut deferred_assertion_keys = Vec::new();
        let total = records.len().saturating_add(self.legacy.len());
        if total > MAX_CONNECTIONS {
            tracing::error!(
                count = total,
                maximum = MAX_CONNECTIONS,
                "the authority holds more Connections than this binary bounds"
            );
            return Err(ConnectionMutationError::Store(
                ConnectionStoreError::LimitExceeded {
                    resource: "managed connections",
                    maximum: MAX_CONNECTIONS,
                },
            ));
        }
        let legacy_ids = self
            .legacy
            .iter()
            .map(|projection| projection.id().as_str())
            .collect::<BTreeSet<_>>();
        for record in &records {
            if legacy_ids.contains(record.id.as_str()) {
                tracing::error!(
                    connection_id = %record.id,
                    "an authoritative Connection collides with a legacy projection on this replica"
                );
                return Err(ConnectionMutationError::Store(
                    ConnectionStoreError::Validation {
                        problems: vec![
                            "authoritative Connection collides with a legacy projection".to_owned(),
                        ],
                    },
                ));
            }
            if let Err(error) = self.secret_resolver.validate_enabled_stored(&record.write) {
                let (fields, reason) = error.diagnostic();
                tracing::error!(
                    connection_id = %record.id,
                    fields = ?fields,
                    reason,
                    "an enabled authoritative Connection has a binding this replica cannot resolve"
                );
                return Err(ConnectionMutationError::UnresolvableBindings { fields });
            }
            let keys = configured_assertion_keys(&record.write);
            let previous = previous_problems.get(&record.id);
            if let Some(problem) = self
                .secret_resolver
                .stored_assertion_key_problem(&record.write)
            {
                let found = KeyProblemRecord { keys, problem };
                if previous != Some(&found) {
                    log_assertion_key_problem(&record.id, problem);
                }
                caller_assertion_problems.insert(record.id.clone(), found);
            } else if record.write.enabled
                && self
                    .secret_resolver
                    .has_deferred_assertion_key(&record.write)
            {
                // Only a JWKS build reads a network provider, so this check
                // cannot clear what the last build found behind one. Keep it
                // until the next build reads the keys again.
                deferred_assertion_keys.push((record.id.clone(), keys));
            }
        }
        let managed: BTreeMap<ConnectionId, StoredConnection> = records
            .into_iter()
            .map(|record| (record.id.clone(), record))
            .collect();
        // A save on another replica arrives here, so treat a changed attested
        // record the way a local save is treated: what an earlier build read
        // for it, or a build still reading, may predate the save.
        let attested_changed =
            attested_records_changed(self.runtime.load_full().managed(), &managed);
        self.publish_runtime(managed);
        self.caller_assertion_keys.reconcile(
            caller_assertion_problems,
            deferred_assertion_keys,
            attested_changed,
        );
        Ok(())
    }

    fn publish_runtime(&self, managed: BTreeMap<ConnectionId, StoredConnection>) {
        self.runtime.store(Arc::new(ConnectionRuntimeSnapshot::new(
            managed,
            self.legacy.clone(),
            self.omitted_legacy_projection_count,
        )));
    }

    /// Cross-validates a rotated TLS client-identity half against a counterpart
    /// that lives behind a network secret provider.
    ///
    /// [`LocalSecretManager::rotate`] is synchronous and runs under the secret
    /// mutation lock, so when the counterpart half is a deferred alias it can
    /// only check that the replacement is the right *kind* of PEM — it cannot
    /// fetch the other half to confirm the two actually match. This runs on the
    /// async path before the rotation is attempted, where the counterpart can be
    /// resolved, so a rotation that would break every request through a
    /// connection is refused at the API instead of committed.
    ///
    /// Deliberately performs its network I/O before the caller takes the secret
    /// mutation guard. Pairs whose counterpart is not deferred are left alone:
    /// the synchronous preflight already matches those, and repeating the work
    /// here would only widen the window between check and commit.
    pub async fn ensure_rotated_identity_pairs_resolvable(
        &self,
        rotated_id: &str,
        replacement: &ResolvedSecret,
    ) -> Result<(), ConnectionMutationError> {
        let resolver = Arc::clone(&self.secret_resolver);
        let snapshot = self.runtime.load_full();
        for record in snapshot.managed().values() {
            let candidate = &record.write;
            if !candidate.enabled {
                continue;
            }
            let certificate_id = candidate.tls.client_certificate_id.as_deref();
            let private_key_id = candidate.tls.client_private_key_id.as_deref();

            if certificate_id == Some(rotated_id)
                && replacement.purpose() == SecretPurpose::TlsCertificate
            {
                if let Some(partner) = private_key_id.filter(|id| resolver.is_deferred_alias(id)) {
                    let private_key = resolve_deferred(
                        &resolver,
                        "tls.client_private_key_id",
                        partner,
                        SecretPurpose::TlsPrivateKey,
                    )
                    .await?;
                    validate_client_identity_material(replacement.expose(), private_key.expose())
                        .map_err(binding_activation_to_mutation_error)?;
                }
            }

            if private_key_id == Some(rotated_id)
                && replacement.purpose() == SecretPurpose::TlsPrivateKey
            {
                if let Some(partner) = certificate_id.filter(|id| resolver.is_deferred_alias(id)) {
                    let certificate = resolve_deferred(
                        &resolver,
                        "tls.client_certificate_id",
                        partner,
                        SecretPurpose::TlsCertificate,
                    )
                    .await?;
                    validate_client_identity_material(certificate.expose(), replacement.expose())
                        .map_err(binding_activation_to_mutation_error)?;
                }
            }
        }
        Ok(())
    }

    /// Resolves every binding a candidate references that the synchronous path
    /// had to defer, and parses the TLS material it yields.
    ///
    /// [`ConnectionSecretResolver::validate_enabled_candidate`] runs on a
    /// synchronous path that cannot reach a network provider, so for aliases
    /// owned by one it verifies only that the ID is configured. That is the
    /// right answer at startup, before the egress client exists. It is the wrong
    /// answer for an admin mutation: those happen long after activation, they
    /// are already async, and `docs/configuration.md` promises that every
    /// enabled binding is resolved for its exact purpose — and every CA bundle
    /// and client-identity pair parsed — before persistence or runtime
    /// publication. Without this pass a Connection whose TLS material comes from
    /// a network provider is persisted and published unvalidated, and the
    /// breakage first appears as a per-request data-path failure.
    ///
    /// Deliberately runs before the mutation lock is taken: it performs network
    /// I/O, and the lock must not be held across it.
    pub async fn ensure_deferred_bindings_resolvable(
        &self,
        candidate: &ConnectionWrite,
    ) -> Result<(), ConnectionMutationError> {
        if !candidate.enabled {
            return Ok(());
        }
        let resolver = Arc::clone(&self.secret_resolver);

        let deferred_auth = match &candidate.authentication {
            ConnectionAuthentication::HeaderApiKey {
                secret_id: Some(secret_id),
                ..
            } => Some((
                "authentication.secret_id",
                secret_id.clone(),
                SecretPurpose::HeaderApiKey,
            )),
            ConnectionAuthentication::StaticBearer {
                secret_id: Some(secret_id),
            } => Some((
                "authentication.secret_id",
                secret_id.clone(),
                SecretPurpose::StaticBearer,
            )),
            ConnectionAuthentication::OAuth2ClientCredentials {
                client_secret_id: Some(secret_id),
                ..
            } => Some((
                "authentication.client_secret_id",
                secret_id.clone(),
                SecretPurpose::OAuthClientSecret,
            )),
            ConnectionAuthentication::DelegatedIssuerToken {
                client_secret_id: Some(secret_id),
                ..
            } => Some((
                "authentication.client_secret_id",
                secret_id.clone(),
                SecretPurpose::TokenExchangeClientSecret,
            )),
            ConnectionAuthentication::None
            | ConnectionAuthentication::HeaderApiKey { .. }
            | ConnectionAuthentication::StaticBearer { .. }
            | ConnectionAuthentication::OAuth2ClientCredentials { .. }
            | ConnectionAuthentication::DelegatedIssuerToken { .. }
            | ConnectionAuthentication::GoogleDomainWideDelegation { .. } => None,
        };
        if let Some((field, secret_id, purpose)) = deferred_auth {
            if resolver.is_deferred_alias(&secret_id) {
                resolve_deferred(&resolver, field, &secret_id, purpose).await?;
            }
        }

        for header in &candidate.additional_headers {
            if let Some(secret_id) = header
                .secret_id
                .as_deref()
                .filter(|id| resolver.is_deferred_alias(id))
            {
                resolve_deferred(
                    &resolver,
                    "additional_headers.secret_id",
                    secret_id,
                    SecretPurpose::HeaderApiKey,
                )
                .await?;
            }
        }

        if let Some(assertion) = candidate.caller_assertion.as_ref() {
            for key in assertion
                .keys()
                .filter(|key| resolver.is_deferred_alias(key.signing_key_id))
            {
                let material = resolve_deferred(
                    &resolver,
                    key.field,
                    key.signing_key_id,
                    SecretPurpose::AssertionSigningKey,
                )
                .await?;
                load_assertion_key(key, material.expose())
                    .map_err(binding_activation_to_mutation_error)?;
            }
        }

        if let Some(alias) = candidate
            .tls
            .ca_bundle_alias
            .as_deref()
            .filter(|id| resolver.is_deferred_alias(id))
        {
            let material = resolve_deferred(
                &resolver,
                "tls.ca_bundle_alias",
                alias,
                SecretPurpose::TlsCaBundle,
            )
            .await?;
            if !crate::egress::tls_ca_bundle_pem_is_valid(material.expose()) {
                return Err(ConnectionMutationError::UnresolvableBindings {
                    fields: vec!["tls.ca_bundle_alias"],
                });
            }
        }

        // A client identity is only meaningful as a pair, so if *either* half is
        // deferred this pass owns the whole pair and resolves both halves —
        // `resolve` reaches operator, encrypted-local, and network aliases
        // alike. Splitting the work by which half is deferred would leave a
        // mixed pair validated by nobody: the synchronous path applies the
        // mirror-image filter, so its own cross-check is skipped for exactly the
        // pairs this one would skip.
        let certificate_id = candidate.tls.client_certificate_id.as_deref();
        let private_key_id = candidate.tls.client_private_key_id.as_deref();
        let pair_is_deferred = certificate_id.is_some_and(|id| resolver.is_deferred_alias(id))
            || private_key_id.is_some_and(|id| resolver.is_deferred_alias(id));
        let certificate = match certificate_id.filter(|_| pair_is_deferred) {
            Some(alias) => Some(
                resolve_deferred(
                    &resolver,
                    "tls.client_certificate_id",
                    alias,
                    SecretPurpose::TlsCertificate,
                )
                .await?,
            ),
            None => None,
        };
        let private_key = match private_key_id.filter(|_| pair_is_deferred) {
            Some(alias) => Some(
                resolve_deferred(
                    &resolver,
                    "tls.client_private_key_id",
                    alias,
                    SecretPurpose::TlsPrivateKey,
                )
                .await?,
            ),
            None => None,
        };
        if let (Some(certificate), Some(private_key)) = (certificate, private_key) {
            validate_client_identity_material(certificate.expose(), private_key.expose())
                .map_err(binding_activation_to_mutation_error)?;
        }

        Ok(())
    }

    /// Refuses a candidate that binds a reserved secret alias under any
    /// field, before anything is resolved or written. Answered as the same
    /// `secret_purpose_conflict` a token-exchange client secret bound under
    /// another field is, naming the candidate's field and not the alias.
    fn ensure_no_reserved_alias(
        &self,
        candidate: &ConnectionWrite,
    ) -> Result<(), ConnectionMutationError> {
        match reserved_binding(candidate, &self.reserved_secret_aliases) {
            Some(field) => Err(ConnectionMutationError::Store(
                ConnectionStoreError::SecretPurposeConflict { field },
            )),
            None => Ok(()),
        }
    }

    fn ensure_activatable(
        &self,
        candidate: &ConnectionWrite,
    ) -> Result<(), ConnectionMutationError> {
        self.secret_resolver
            .validate_enabled_candidate(candidate)
            .map_err(binding_activation_to_mutation_error)
    }

    /// Refuses a candidate that would publish a `kid` another enabled
    /// Connection already publishes for a different key.
    ///
    /// The JWKS is one set for the whole gateway, and a verifier selects a key
    /// from it by `kid` alone. Two Connections may share a key -- the same
    /// alias, algorithm and `kid` -- and it is published once; a `kid` naming
    /// two different keys would leave a verifier picking one of them.
    ///
    /// Runs under the mutation lock against this replica's snapshot, so two
    /// concurrent writes on one replica cannot both pass it. It is not an
    /// authority-side check: in cluster mode two replicas can each pass a
    /// write against the snapshot they hold, and a document stored before
    /// this check existed was never held to it. The JWKS build is the
    /// backstop for both, leaving out every Connection that publishes a
    /// `kid` another publishes for a different key.
    fn ensure_assertion_kids_unambiguous(
        &self,
        id: Option<&ConnectionId>,
        candidate: &ConnectionWrite,
        current: &ConnectionRuntimeSnapshot,
    ) -> Result<(), ConnectionMutationError> {
        if !candidate.enabled {
            return Ok(());
        }
        let Some(assertion) = candidate.caller_assertion.as_ref() else {
            return Ok(());
        };
        for (other_id, record) in current.managed() {
            if Some(other_id) == id || !record.write.enabled {
                continue;
            }
            let Some(other) = record.write.caller_assertion.as_ref() else {
                continue;
            };
            for key in assertion.keys() {
                if other
                    .keys()
                    .any(|published| assertion_keys_conflict(&key, &published))
                {
                    return Err(ConnectionMutationError::CallerAssertionKeyRejected {
                        field: key.kid_field,
                        code: KEY_PROBLEM_DUPLICATE_KID,
                    });
                }
            }
        }
        Ok(())
    }

    /// The JWKS published at
    /// [`JWKS_PATH`](super::caller_assertion::JWKS_PATH): the public half of
    /// every key an enabled managed Connection's caller assertion signs with or
    /// publishes.
    ///
    /// Each key is read through the same secret resolution, and loaded by the
    /// same loader, that admits its Connection on a save, so the published set
    /// and save-time validation cannot disagree about which keys are usable.
    /// The endpoint serving this is unauthenticated by design, so a fetch
    /// reads the cache unless the configured keys changed or the set is older
    /// than its refresh interval: [`JWKS_REFRESH_INTERVAL`], or
    /// [`JWKS_RETRY_INTERVAL`] for a set that left a Connection out.
    ///
    /// A Connection publishes all of its keys or none of them. One whose keys
    /// cannot all be read and loaded, or that publishes a `kid` another
    /// Connection publishes for a different key, is left out, with the reason
    /// logged and kept for the admin API, and every other Connection's keys
    /// are still published. That is the rule startup and reconcile follow for
    /// a stored Connection: its keys going bad degrades that Connection, not
    /// the gateway. Leaving a Connection out fails closed for its verifiers:
    /// one that has not fetched the key yet rejects what it signs.
    ///
    /// A set built for other keys than the configured ones is never served,
    /// so a key withdrawn from configuration leaves the set at the next fetch.
    /// Nor is an earlier set served after a refresh failed to read a key: the
    /// material behind an alias that is not pinned to a version may have
    /// changed, and the gateway does not keep using what such an alias held
    /// once it can no longer read it. The one stale answer is the previous set
    /// for the same keys, served while another fetch is rebuilding it rather
    /// than holding this fetch on that build.
    pub async fn caller_assertion_jwks(
        &self,
    ) -> Result<Arc<JwksDocument>, CallerAssertionJwksUnavailable> {
        let keys = &self.caller_assertion_keys;
        let bindings = published_key_bindings(&self.runtime.load_full());
        if let Some(current) = keys
            .last_built()
            .filter(|built| built.is_current_for(&bindings))
        {
            return Ok(Arc::clone(&current.document));
        }
        let _build = match keys.build.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                // Read the slot now, after the lock was found taken, rather
                // than reuse what was read above: a save that landed in
                // between dropped that set, and a set a save dropped is never
                // served, not even once.
                if let Some(previous) = keys
                    .last_built()
                    .filter(|previous| previous.bindings == bindings)
                {
                    return Ok(Arc::clone(&previous.document));
                }
                tokio::time::timeout(JWKS_BUILD_WAIT, keys.build.lock())
                    .await
                    .map_err(|_| CallerAssertionJwksUnavailable)?
            }
        };
        for _ in 0..JWKS_BUILD_ATTEMPTS {
            // The epoch comes first: a save that lands after this point, even
            // one that changes nothing the bindings compare, voids the build.
            let started_epoch = keys.epoch();
            // Read the configuration again now that this is the only build. A
            // fetch that waited for another build must neither repeat it nor
            // publish from a snapshot older than the one that build used.
            let bindings = published_key_bindings(&self.runtime.load_full());
            if let Some(current) = keys
                .last_built()
                .filter(|built| built.is_current_for(&bindings))
            {
                return Ok(Arc::clone(&current.document));
            }
            let (built, findings) = self.build_caller_assertion_jwks(bindings).await;
            let built = Arc::new(built);
            if keys.commit_build(started_epoch, Arc::clone(&built), |problems| {
                record_build_problems(problems, &findings)
            }) {
                return Ok(Arc::clone(&built.document));
            }
            // A save forgot the earlier verdict while this build was reading
            // keys, so what it read may be what the save replaced. Serving it
            // would hand a verifier that set for a whole cache lifetime.
            tracing::debug!(
                "a Connection was saved during a caller-assertion JWKS build; building again"
            );
        }
        // Saves kept overtaking the build. Answer `503`, which a verifier
        // treats as "keep the set you have", rather than serve a set the
        // latest save may already have made wrong.
        Err(CallerAssertionJwksUnavailable)
    }

    /// Reads and loads every key in `bindings` and builds the set from the
    /// Connections whose keys all load, with why any other was left out. What
    /// it found is recorded only when the caller commits the build.
    async fn build_caller_assertion_jwks(
        &self,
        bindings: Vec<PublishedKeyBinding>,
    ) -> (CachedJwks, Vec<BuildFinding>) {
        // One read per alias, however many keys or Connections name it, and
        // at most `JWKS_CONCURRENT_KEY_READS` of them in flight at once. The
        // outcomes are keyed by alias, so the order the reads finish in
        // changes nothing below, and a read that fails leaves out only the
        // Connections that name its alias. Each read owns its alias and a
        // resolver handle: a read that borrowed its alias would keep the
        // fetch from meeting its handler's `Send` bound.
        let aliases = bindings
            .iter()
            .map(|binding| binding.key.signing_key_id.clone())
            .collect::<BTreeSet<_>>();
        let materials = futures_util::stream::iter(aliases)
            .map(|alias| {
                let resolver = Arc::clone(&self.secret_resolver);
                async move {
                    let material = resolver
                        .resolve(&alias, SecretPurpose::AssertionSigningKey)
                        .await
                        .map_err(|error| error.kind());
                    (alias, material)
                }
            })
            .buffer_unordered(JWKS_CONCURRENT_KEY_READS)
            .collect::<BTreeMap<_, _>>()
            .await;

        let mut connections: Vec<BuiltConnectionKeys> = Vec::new();
        for binding in &bindings {
            if connections
                .last()
                .is_none_or(|connection| connection.id != binding.connection_id)
            {
                connections.push(BuiltConnectionKeys {
                    id: binding.connection_id.clone(),
                    keys: Vec::new(),
                    jwks: Vec::new(),
                    problem: None,
                });
            }
            let Some(connection) = connections.last_mut() else {
                continue;
            };
            connection.keys.push(binding.key.clone());
            if connection.problem.is_some() {
                continue;
            }
            let loaded = match materials.get(&binding.key.signing_key_id) {
                Some(Ok(material)) => load_signing_key(
                    &binding.key.kid,
                    binding.key.algorithm.into(),
                    material.expose(),
                )
                .map_err(SigningKeyRejection::code),
                Some(Err(kind)) => Err(resolution_problem_code(*kind)),
                None => Err(KEY_PROBLEM_UNAVAILABLE),
            };
            match loaded {
                Ok(key) => connection.jwks.push((
                    binding.kid_field,
                    binding.key.kid.clone(),
                    key.public_jwk().clone(),
                )),
                Err(code) => {
                    connection.problem = Some(CallerAssertionKeyProblem {
                        field: binding.field,
                        code,
                    });
                }
            }
        }
        drop(materials);

        // A verifier selects a key by `kid` alone, so a `kid` two Connections
        // publish for different keys leaves both of them out.
        let mut publishers: BTreeMap<&str, Vec<(usize, &'static str, &serde_json::Value)>> =
            BTreeMap::new();
        for (index, connection) in connections.iter().enumerate() {
            if connection.problem.is_some() {
                continue;
            }
            for (kid_field, kid, jwk) in &connection.jwks {
                publishers
                    .entry(kid.as_str())
                    .or_default()
                    .push((index, *kid_field, jwk));
            }
        }
        let mut clashing = Vec::new();
        for keys in publishers.values() {
            if keys.iter().any(|(_, _, jwk)| *jwk != keys[0].2) {
                clashing.extend(
                    keys.iter()
                        .map(|(index, kid_field, _)| (*index, *kid_field)),
                );
            }
        }
        drop(publishers);
        for (index, kid_field) in clashing {
            if let Some(connection) = connections
                .get_mut(index)
                .filter(|connection| connection.problem.is_none())
            {
                connection.problem = Some(CallerAssertionKeyProblem {
                    field: kid_field,
                    code: KEY_PROBLEM_DUPLICATE_KID,
                });
            }
        }

        let findings = connections
            .iter()
            .map(|connection| BuildFinding {
                id: connection.id.clone(),
                keys: connection.keys.clone(),
                problem: connection.problem,
            })
            .collect::<Vec<_>>();
        let complete = connections
            .iter()
            .all(|connection| connection.problem.is_none());
        let build = JwksDocument::from_public_jwks(
            connections
                .into_iter()
                .filter(|connection| connection.problem.is_none())
                .flat_map(|connection| connection.jwks.into_iter().map(|(_, _, jwk)| jwk)),
        );
        // Every clash was left out above, so nothing should be withheld here.
        for kid in &build.withheld_kids {
            tracing::error!(
                kid = %kid,
                "enabled Connections publish different caller-assertion keys under one kid; neither is published"
            );
        }
        (
            CachedJwks {
                bindings,
                built_at: Instant::now(),
                serve_for: if complete {
                    JWKS_REFRESH_INTERVAL
                } else {
                    JWKS_RETRY_INTERVAL
                },
                document: Arc::new(build.document),
            },
            findings,
        )
    }

    /// Why this replica leaves `record`'s caller-assertion keys out of the
    /// published JWKS, if it does, from the last check of exactly the keys it
    /// configures now.
    pub fn caller_assertion_key_problem(
        &self,
        record: &StoredConnection,
    ) -> Option<CallerAssertionKeyProblem> {
        if !record.write.enabled {
            return None;
        }
        let keys = configured_assertion_keys(&record.write);
        self.caller_assertion_keys
            .problems()
            .get(&record.id)
            .filter(|found| found.keys == keys)
            .map(|found| found.problem)
    }

    /// Ends the current caller-assertion JWKS's refresh interval, so the
    /// next fetch rebuilds it exactly as it would once the interval had
    /// passed.
    #[cfg(test)]
    pub(crate) fn expire_caller_assertion_jwks(&self) {
        let keys = &self.caller_assertion_keys;
        if let Some(built) = keys.last_built() {
            keys.store_built(Arc::new(CachedJwks {
                bindings: built.bindings.clone(),
                built_at: built.built_at,
                serve_for: Duration::ZERO,
                document: Arc::clone(&built.document),
            }));
        }
    }

    /// Serialize this mutation against every other control-plane and
    /// local-secret mutation. A Tokio guard: the caller awaits its store
    /// while holding it.
    ///
    /// Unlike the `std` mutex this replaced, a Tokio mutex does not poison.
    /// That is a behavioral improvement here rather than a loss: poisoning
    /// only ever told us a mutation panicked mid-flight, and the recovery
    /// in both former arms was to carry on with the guard anyway, because
    /// the state this lock protects is an `ArcSwap` (swapped, never mutated
    /// in place) plus a store that is transactional on its own.
    async fn mutation_guard(&self) -> AsyncMutexGuard<'_, ()> {
        self.mutation_lock.lock().await
    }

    /// The bounded-wait variant: never blocks. A caller that has already
    /// run out of budget gets `DeadlineExceeded`; one that finds the lock
    /// held gets `Busy`. Both are the fail-closed answers -- neither ever
    /// dispatches under an unserialized mutation.
    fn try_mutation_guard_before(
        &self,
        deadline: Instant,
    ) -> Result<AsyncMutexGuard<'_, ()>, ConnectionMutationError> {
        if Instant::now() >= deadline {
            return Err(ConnectionMutationError::DeadlineExceeded);
        }
        match self.mutation_lock.try_lock() {
            Ok(guard) => Ok(guard),
            Err(_contended) => Err(ConnectionMutationError::Busy),
        }
    }
}

fn catalog_active_guard(
    active_connections: &Mutex<BTreeSet<ConnectionId>>,
) -> MutexGuard<'_, BTreeSet<ConnectionId>> {
    match active_connections.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::error!(
                "Connection catalog lifecycle lock poisoned; recovering bounded fail-closed state"
            );
            poisoned.into_inner()
        }
    }
}

fn collection_etag(
    managed: &BTreeMap<ConnectionId, StoredConnection>,
    legacy: &[LegacyConnectionProjection],
    omitted_legacy_projection_count: usize,
) -> String {
    let mut digest = Sha256::new();
    digest.update(b"greengateway.connections.collection.v1");
    digest.update(
        u64::try_from(omitted_legacy_projection_count)
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    for projection in legacy {
        digest.update(b"legacy");
        update_digest_field(&mut digest, projection.id().as_str());
    }
    for (id, record) in managed {
        digest.update(b"managed");
        update_digest_field(&mut digest, id.as_str());
        update_digest_field(&mut digest, record.etag().as_str());
    }
    format!("\"connections:sha256:{}\"", hex::encode(digest.finalize()))
}

fn update_digest_field(digest: &mut Sha256, value: &str) {
    digest.update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
    digest.update(value.as_bytes());
}

#[derive(Debug)]
pub enum ConnectionMutationError {
    Unavailable(ManagedConnectionMutationUnavailable),
    CollectionConflict {
        current: String,
    },
    UnresolvableBindings {
        fields: Vec<&'static str>,
    },
    /// A caller-assertion key the candidate binds cannot be used as configured:
    /// `code` says why (`algorithm_mismatch`, `invalid_signing_key`,
    /// `unusable_signing_key`, `duplicate_kid`) without saying anything about
    /// the material.
    CallerAssertionKeyRejected {
        field: &'static str,
        code: &'static str,
    },
    BindingUnavailable,
    Busy,
    DeadlineExceeded,
    Store(ConnectionStoreError),
}

/// The change an unkeyed control-plane call committed: only a keyed call is
/// answered from a receipt, so a receipt here is refused as a defect.
#[cfg(test)]
fn committed_mutation<T>(
    outcome: Result<CallerOutcome<T>, ConnectionMutationError>,
) -> Result<T, ConnectionMutationError> {
    match outcome? {
        CallerOutcome::Committed(value) => Ok(value),
        CallerOutcome::Replayed(_) => Err(ConnectionMutationError::Store(
            ConnectionStoreError::CallerOperationConflict,
        )),
    }
}

impl fmt::Display for ConnectionMutationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(error) => error.fmt(formatter),
            Self::CollectionConflict { current } => write!(
                formatter,
                "connection collection changed; current ETag is {current}"
            ),
            Self::UnresolvableBindings { fields } => write!(
                formatter,
                "enabled connection has unresolvable bindings in {} field(s)",
                fields.len()
            ),
            Self::CallerAssertionKeyRejected { field, code } => write!(
                formatter,
                "enabled connection has an unusable caller-assertion key in {field}: {code}"
            ),
            Self::BindingUnavailable => {
                formatter.write_str("enabled connection binding validation is unavailable")
            }
            Self::Busy => formatter.write_str("connection control-plane mutation is busy"),
            Self::DeadlineExceeded => {
                formatter.write_str("connection control-plane mutation deadline exceeded")
            }
            Self::Store(error) => error.fmt(formatter),
        }
    }
}

impl Error for ConnectionMutationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Unavailable(error) => Some(error),
            Self::Store(error) => Some(error),
            Self::CollectionConflict { .. }
            | Self::UnresolvableBindings { .. }
            | Self::CallerAssertionKeyRejected { .. }
            | Self::BindingUnavailable
            | Self::Busy
            | Self::DeadlineExceeded => None,
        }
    }
}

impl From<ManagedConnectionMutationUnavailable> for ConnectionMutationError {
    fn from(error: ManagedConnectionMutationUnavailable) -> Self {
        Self::Unavailable(error)
    }
}

impl From<ConnectionStoreError> for ConnectionMutationError {
    fn from(error: ConnectionStoreError) -> Self {
        Self::Store(error)
    }
}

struct ConnectionSecretResolver {
    operator: Arc<OperatorAliasResolver>,
    local: Option<Arc<LocalSecretProvider>>,
    /// Network-backed providers activated once the egress client
    /// exists. Their aliases are deferred: known from configuration at startup
    /// but resolvable only after activation, and validated on first use.
    network: OnceLock<Vec<Arc<dyn SecretResolver>>>,
    network_alias_ids: BTreeSet<String>,
    network_alias_metadata: Vec<SecretAliasMetadata>,
    /// Stable generations derived from trusted startup configuration. Values
    /// are `None` for movable/volatile aliases.
    network_alias_generations: BTreeMap<String, Option<String>>,
    /// The IDs of the GCP provider's workload identity profiles, known from
    /// startup configuration before the provider is activated.
    workload_identity_profiles: BTreeSet<String>,
    /// The GCP provider, as the federated identity a
    /// `google_domain_wide_delegation` Connection signs through. Set once,
    /// with the network providers.
    google_identity: OnceLock<Arc<dyn GoogleWorkloadIdentity>>,
}

#[derive(Debug)]
enum BindingActivationError {
    Invalid {
        fields: Vec<&'static str>,
    },
    Unavailable,
    /// A caller-assertion key resolved but cannot sign, or be published, for
    /// its configured algorithm.
    SigningKey {
        field: &'static str,
        rejection: SigningKeyRejection,
    },
}

impl BindingActivationError {
    /// The fields and safe reason a startup or reconcile refusal reports.
    /// Never the material, and never the alias it came from.
    fn diagnostic(&self) -> (Vec<&'static str>, &'static str) {
        match self {
            Self::Invalid { fields } => (fields.clone(), "invalid material"),
            Self::Unavailable => (Vec::new(), "source unavailable"),
            Self::SigningKey { field, rejection } => (vec![*field], rejection.code()),
        }
    }
}

impl fmt::Debug for ConnectionSecretResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionSecretResolver")
            .field("operator_alias_count", &self.operator.aliases().len())
            .field("local_provider_enabled", &self.local.is_some())
            .field("network_alias_count", &self.network_alias_ids.len())
            .field("network_providers_activated", &self.network.get().is_some())
            .finish()
    }
}

impl ConnectionSecretResolver {
    fn is_deferred_alias(&self, alias_id: &str) -> bool {
        self.network_alias_ids.contains(alias_id)
    }

    fn configured_alias_ids(&self) -> BTreeSet<String> {
        self.aliases()
            .into_iter()
            .filter(|alias| alias.configured)
            .map(|alias| alias.id)
            .collect()
    }

    /// Whether any key `candidate`'s caller assertion configures lives behind
    /// a network provider, which only the asynchronous JWKS build can read.
    fn has_deferred_assertion_key(&self, candidate: &ConnectionWrite) -> bool {
        candidate
            .caller_assertion
            .as_ref()
            .is_some_and(|assertion| {
                assertion
                    .keys()
                    .any(|key| self.is_deferred_alias(key.signing_key_id))
            })
    }

    /// The first reason a stored, enabled Connection's caller-assertion keys
    /// cannot be used, as far as this synchronous path can tell: an alias
    /// that is not configured, or one this path can read whose material does
    /// not load for its algorithm. A key behind a network provider is only
    /// checked for being configured here; the JWKS build reads it.
    ///
    /// This is the startup and reconcile check. It never refuses the load: a
    /// Connection it finds a problem in keeps its keys out of the JWKS, and
    /// its tool calls are refused with `caller_assertion_key_not_published`
    /// until its keys load again; every other Connection is unaffected.
    fn stored_assertion_key_problem(
        &self,
        candidate: &ConnectionWrite,
    ) -> Option<CallerAssertionKeyProblem> {
        if !candidate.enabled {
            return None;
        }
        let assertion = candidate.caller_assertion.as_ref()?;
        let configured_alias_ids = self.configured_alias_ids();
        for key in assertion.keys() {
            if !configured_alias_ids.contains(key.signing_key_id) {
                return Some(CallerAssertionKeyProblem {
                    field: key.field,
                    code: KEY_PROBLEM_UNRESOLVABLE,
                });
            }
            if self.is_deferred_alias(key.signing_key_id) {
                continue;
            }
            let material = match self
                .resolve_blocking(key.signing_key_id, SecretPurpose::AssertionSigningKey)
            {
                Ok(material) => material,
                Err(error) => {
                    return Some(CallerAssertionKeyProblem {
                        field: key.field,
                        code: resolution_problem_code(error.kind()),
                    });
                }
            };
            if let Err(rejection) =
                load_signing_key(key.kid, key.algorithm.into(), material.expose())
            {
                return Some(CallerAssertionKeyProblem {
                    field: key.field,
                    code: rejection.code(),
                });
            }
        }
        None
    }

    fn resolve_blocking(
        &self,
        alias_id: &str,
        purpose: SecretPurpose,
    ) -> Result<ResolvedSecret, SecretResolveError> {
        if self.operator.contains_alias(alias_id) {
            return self.operator.resolve_blocking(alias_id, purpose);
        }
        if self.is_deferred_alias(alias_id) {
            return Err(SecretResolveError::new(
                alias_id,
                SecretResolveErrorKind::SourceUnavailable,
            ));
        }
        if let Some(local) = self.local.as_ref() {
            return local.resolve_blocking(alias_id, purpose);
        }
        self.operator.resolve_blocking(alias_id, purpose)
    }

    /// Every binding of an enabled candidate a write would admit: each alias
    /// configured, each synchronously resolvable one resolved for its purpose,
    /// and each caller-assertion key loaded for its algorithm.
    fn validate_enabled_candidate(
        &self,
        candidate: &ConnectionWrite,
    ) -> Result<(), BindingActivationError> {
        self.validate_enabled_bindings(candidate, AssertionKeyCheck::Enforce)
    }

    /// The same checks for a stored document at startup or reconcile, except
    /// its caller-assertion keys: [`Self::stored_assertion_key_problem`]
    /// checks those, and a key that cannot be used leaves only that
    /// Connection's keys out of the JWKS rather than failing the load.
    fn validate_enabled_stored(
        &self,
        candidate: &ConnectionWrite,
    ) -> Result<(), BindingActivationError> {
        self.validate_enabled_bindings(candidate, AssertionKeyCheck::Separately)
    }

    fn validate_enabled_bindings(
        &self,
        candidate: &ConnectionWrite,
        assertion_keys: AssertionKeyCheck,
    ) -> Result<(), BindingActivationError> {
        if !candidate.enabled {
            return Ok(());
        }
        let configured_alias_ids = self.configured_alias_ids();
        let mut unresolved =
            candidate.unresolved_enabled_binding_fields(|id| configured_alias_ids.contains(id));
        if assertion_keys == AssertionKeyCheck::Separately {
            unresolved.retain(|field| !is_assertion_key_field(field));
        }
        if !unresolved.is_empty() {
            return Err(BindingActivationError::Invalid { fields: unresolved });
        }

        match &candidate.authentication {
            ConnectionAuthentication::None => {}
            ConnectionAuthentication::HeaderApiKey {
                secret_id: Some(secret_id),
                ..
            } if !self.is_deferred_alias(secret_id) => {
                self.resolve_required(
                    "authentication.secret_id",
                    secret_id,
                    SecretPurpose::HeaderApiKey,
                )?;
            }
            ConnectionAuthentication::StaticBearer {
                secret_id: Some(secret_id),
            } if !self.is_deferred_alias(secret_id) => {
                self.resolve_required(
                    "authentication.secret_id",
                    secret_id,
                    SecretPurpose::StaticBearer,
                )?;
            }
            ConnectionAuthentication::OAuth2ClientCredentials {
                client_secret_id: Some(secret_id),
                ..
            } if !self.is_deferred_alias(secret_id) => {
                self.resolve_required(
                    "authentication.client_secret_id",
                    secret_id,
                    SecretPurpose::OAuthClientSecret,
                )?;
            }
            ConnectionAuthentication::DelegatedIssuerToken {
                client_secret_id: Some(secret_id),
                ..
            } if !self.is_deferred_alias(secret_id) => {
                self.resolve_required(
                    "authentication.client_secret_id",
                    secret_id,
                    SecretPurpose::TokenExchangeClientSecret,
                )?;
            }
            // The profile is the identity every caller's assertion is signed
            // through. It is trusted startup configuration rather than a
            // secret, so this checks it is configured; whether Google lets it
            // sign as the service account is only known on the first mint.
            ConnectionAuthentication::GoogleDomainWideDelegation {
                workload_identity_profile,
                ..
            } if !self
                .workload_identity_profiles
                .contains(workload_identity_profile) =>
            {
                return Err(BindingActivationError::Invalid {
                    fields: vec!["authentication.workload_identity_profile"],
                });
            }
            ConnectionAuthentication::HeaderApiKey { .. }
            | ConnectionAuthentication::StaticBearer { .. }
            | ConnectionAuthentication::OAuth2ClientCredentials { .. }
            | ConnectionAuthentication::DelegatedIssuerToken { .. }
            | ConnectionAuthentication::GoogleDomainWideDelegation { .. } => {}
        }

        for header in &candidate.additional_headers {
            if let Some(secret_id) = header
                .secret_id
                .as_deref()
                .filter(|id| !self.is_deferred_alias(id))
            {
                self.resolve_required(
                    "additional_headers.secret_id",
                    secret_id,
                    SecretPurpose::HeaderApiKey,
                )?;
            }
        }

        // Every key a caller assertion publishes is loaded now, for its own
        // algorithm: a key of the wrong algorithm or shape would otherwise be
        // accepted here and then fail every call and every JWKS fetch.
        if let Some(assertion) = candidate
            .caller_assertion
            .as_ref()
            .filter(|_| assertion_keys == AssertionKeyCheck::Enforce)
        {
            for key in assertion
                .keys()
                .filter(|key| !self.is_deferred_alias(key.signing_key_id))
            {
                let material = self.resolve_required(
                    key.field,
                    key.signing_key_id,
                    SecretPurpose::AssertionSigningKey,
                )?;
                load_assertion_key(key, material.expose())?;
            }
        }

        let ca_bundle = candidate
            .tls
            .ca_bundle_alias
            .as_deref()
            .filter(|id| !self.is_deferred_alias(id))
            .map(|id| self.resolve_required("tls.ca_bundle_alias", id, SecretPurpose::TlsCaBundle))
            .transpose()?;
        if ca_bundle
            .as_ref()
            .is_some_and(|material| !crate::egress::tls_ca_bundle_pem_is_valid(material.expose()))
        {
            return Err(BindingActivationError::Invalid {
                fields: vec!["tls.ca_bundle_alias"],
            });
        }

        let client_certificate = candidate
            .tls
            .client_certificate_id
            .as_deref()
            .filter(|id| !self.is_deferred_alias(id))
            .map(|id| {
                self.resolve_required(
                    "tls.client_certificate_id",
                    id,
                    SecretPurpose::TlsCertificate,
                )
            })
            .transpose()?;
        let client_private_key = candidate
            .tls
            .client_private_key_id
            .as_deref()
            .filter(|id| !self.is_deferred_alias(id))
            .map(|id| {
                self.resolve_required(
                    "tls.client_private_key_id",
                    id,
                    SecretPurpose::TlsPrivateKey,
                )
            })
            .transpose()?;
        if let (Some(certificate), Some(private_key)) =
            (client_certificate.as_ref(), client_private_key.as_ref())
        {
            validate_client_identity_material(certificate.expose(), private_key.expose())?;
        }

        Ok(())
    }

    fn validate_enabled_candidate_with_rotated_secret(
        &self,
        candidate: &ConnectionWrite,
        rotated_id: &str,
        replacement: &ResolvedSecret,
    ) -> Result<(), BindingActivationError> {
        if !candidate.enabled {
            return Ok(());
        }

        let authentication_purpose = match &candidate.authentication {
            ConnectionAuthentication::HeaderApiKey {
                secret_id: Some(secret_id),
                ..
            } if secret_id == rotated_id => Some(SecretPurpose::HeaderApiKey),
            ConnectionAuthentication::StaticBearer {
                secret_id: Some(secret_id),
            } if secret_id == rotated_id => Some(SecretPurpose::StaticBearer),
            ConnectionAuthentication::OAuth2ClientCredentials {
                client_secret_id: Some(secret_id),
                ..
            } if secret_id == rotated_id => Some(SecretPurpose::OAuthClientSecret),
            ConnectionAuthentication::DelegatedIssuerToken {
                client_secret_id: Some(secret_id),
                ..
            } if secret_id == rotated_id => Some(SecretPurpose::TokenExchangeClientSecret),
            _ => None,
        };
        if authentication_purpose.is_some_and(|purpose| replacement.purpose() != purpose) {
            return Err(BindingActivationError::Invalid {
                fields: vec!["authentication"],
            });
        }

        if candidate.additional_headers.iter().any(|header| {
            header.secret_id.as_deref() == Some(rotated_id)
                && replacement.purpose() != SecretPurpose::HeaderApiKey
        }) {
            return Err(BindingActivationError::Invalid {
                fields: vec!["additional_headers.secret_id"],
            });
        }

        // A published `kid` names one key, and verifiers cache keys by it, so
        // the material behind a caller-assertion key is never replaced in
        // place: the next key is published under its own alias and `kid`.
        if let Some(key) = candidate.caller_assertion.as_ref().and_then(|assertion| {
            assertion
                .keys()
                .find(|key| key.signing_key_id == rotated_id)
        }) {
            return Err(BindingActivationError::Invalid {
                fields: vec![key.field],
            });
        }

        if candidate.tls.ca_bundle_alias.as_deref() == Some(rotated_id)
            && (replacement.purpose() != SecretPurpose::TlsCaBundle
                || !crate::egress::tls_ca_bundle_pem_is_valid(replacement.expose()))
        {
            return Err(BindingActivationError::Invalid {
                fields: vec!["tls.ca_bundle_alias"],
            });
        }

        if candidate.tls.client_certificate_id.as_deref() == Some(rotated_id) {
            if replacement.purpose() != SecretPurpose::TlsCertificate {
                return Err(BindingActivationError::Invalid {
                    fields: vec!["tls.client_certificate_id"],
                });
            }
            let private_key_id =
                candidate
                    .tls
                    .client_private_key_id
                    .as_deref()
                    .ok_or_else(|| BindingActivationError::Invalid {
                        fields: vec!["tls.client_certificate_id", "tls.client_private_key_id"],
                    })?;
            if self.is_deferred_alias(private_key_id) {
                // The counterpart lives behind a network provider and this path
                // is synchronous, so the pair cannot be matched here. Admin
                // rotations are matched beforehand by
                // ensure_rotated_identity_pairs_resolvable; this remains the
                // last line of defence for any caller that reaches the manager
                // without that pass, and it still rejects material that is not
                // a certificate at all.
                if !crate::egress::tls_client_identity_half_is_valid(replacement.expose(), true) {
                    return Err(BindingActivationError::Invalid {
                        fields: vec!["tls.client_certificate_id"],
                    });
                }
            } else {
                let private_key = self.resolve_required(
                    "tls.client_private_key_id",
                    private_key_id,
                    SecretPurpose::TlsPrivateKey,
                )?;
                validate_client_identity_material(replacement.expose(), private_key.expose())?;
            }
        }

        if candidate.tls.client_private_key_id.as_deref() == Some(rotated_id) {
            if replacement.purpose() != SecretPurpose::TlsPrivateKey {
                return Err(BindingActivationError::Invalid {
                    fields: vec!["tls.client_private_key_id"],
                });
            }
            let certificate_id =
                candidate
                    .tls
                    .client_certificate_id
                    .as_deref()
                    .ok_or_else(|| BindingActivationError::Invalid {
                        fields: vec!["tls.client_certificate_id", "tls.client_private_key_id"],
                    })?;
            if self.is_deferred_alias(certificate_id) {
                // See the certificate branch: pair matching needs the network
                // half and happens on the async path, so this checks the
                // replacement is at least a key.
                if !crate::egress::tls_client_identity_half_is_valid(replacement.expose(), false) {
                    return Err(BindingActivationError::Invalid {
                        fields: vec!["tls.client_private_key_id"],
                    });
                }
            } else {
                let certificate = self.resolve_required(
                    "tls.client_certificate_id",
                    certificate_id,
                    SecretPurpose::TlsCertificate,
                )?;
                validate_client_identity_material(certificate.expose(), replacement.expose())?;
            }
        }

        Ok(())
    }

    fn resolve_required(
        &self,
        field: &'static str,
        alias_id: &str,
        purpose: SecretPurpose,
    ) -> Result<ResolvedSecret, BindingActivationError> {
        self.resolve_blocking(alias_id, purpose)
            .map_err(|error| match error.kind() {
                SecretResolveErrorKind::UnknownAlias
                | SecretResolveErrorKind::SourceDenied
                | SecretResolveErrorKind::InvalidMaterial => BindingActivationError::Invalid {
                    fields: vec![field],
                },
                SecretResolveErrorKind::ProviderBusy
                | SecretResolveErrorKind::SourceUnavailable
                | SecretResolveErrorKind::UnsafeSource
                | SecretResolveErrorKind::ProviderFailure => BindingActivationError::Unavailable,
            })
    }
}

fn validate_client_identity_material(
    certificate: &[u8],
    private_key: &[u8],
) -> Result<(), BindingActivationError> {
    let Some(identity) = crate::egress::join_tls_client_identity_pem(certificate, private_key)
    else {
        return Err(BindingActivationError::Invalid {
            fields: vec!["tls.client_certificate_id", "tls.client_private_key_id"],
        });
    };
    if crate::egress::tls_client_identity_pem_is_valid(identity.as_slice()) {
        Ok(())
    } else {
        Err(BindingActivationError::Invalid {
            fields: vec!["tls.client_certificate_id", "tls.client_private_key_id"],
        })
    }
}

/// Maps a binding-activation outcome onto the admin mutation vocabulary.
fn binding_activation_to_mutation_error(error: BindingActivationError) -> ConnectionMutationError {
    match error {
        BindingActivationError::Invalid { fields } => {
            ConnectionMutationError::UnresolvableBindings { fields }
        }
        BindingActivationError::Unavailable => ConnectionMutationError::BindingUnavailable,
        BindingActivationError::SigningKey { field, rejection } => {
            ConnectionMutationError::CallerAssertionKeyRejected {
                field,
                code: rejection.code(),
            }
        }
    }
}

/// Loads resolved material as the caller-assertion key `key` configures,
/// which is what checks it against the configured algorithm.
fn load_assertion_key(
    key: CallerAssertionKeyRef<'_>,
    material: &[u8],
) -> Result<(), BindingActivationError> {
    load_signing_key(key.kid, key.algorithm.into(), material)
        .map(|_| ())
        .map_err(|rejection| BindingActivationError::SigningKey {
            field: key.field,
            rejection,
        })
}

/// Whether binding validation also resolves and loads a candidate's
/// caller-assertion keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AssertionKeyCheck {
    /// A write: a key that cannot be used refuses it.
    Enforce,
    /// A stored document at startup or reconcile: the keys are checked by
    /// [`ConnectionSecretResolver::stored_assertion_key_problem`] instead.
    Separately,
}

/// Whether `field` is one a caller-assertion key's alias is reported under.
fn is_assertion_key_field(field: &str) -> bool {
    field == CALLER_ASSERTION_SIGNING_KEY_FIELD || field == CALLER_ASSERTION_PUBLISHED_KEY_FIELD
}

/// The key-problem code for a key whose alias could not be read, split the
/// way every other binding check splits it: an alias that does not resolve,
/// or material that is wrong, is the configuration's fault; a source that
/// cannot be read right now is not.
fn resolution_problem_code(kind: SecretResolveErrorKind) -> &'static str {
    match kind {
        SecretResolveErrorKind::UnknownAlias
        | SecretResolveErrorKind::SourceDenied
        | SecretResolveErrorKind::InvalidMaterial => KEY_PROBLEM_UNRESOLVABLE,
        SecretResolveErrorKind::ProviderBusy
        | SecretResolveErrorKind::SourceUnavailable
        | SecretResolveErrorKind::UnsafeSource
        | SecretResolveErrorKind::ProviderFailure => KEY_PROBLEM_UNAVAILABLE,
    }
}

/// The operator's diagnostic for a Connection whose caller-assertion keys
/// are left out of the JWKS: the Connection, the field and the code, never
/// the alias or anything about the material.
fn log_assertion_key_problem(id: &ConnectionId, problem: CallerAssertionKeyProblem) {
    tracing::warn!(
        connection_id = %id,
        field = problem.field,
        code = problem.code,
        "an enabled Connection's caller-assertion keys cannot all be used; its keys are left out of the published JWKS and its tool calls are refused until they load"
    );
}

/// Whether two published keys share a `kid` without being the same key.
fn assertion_keys_conflict(
    left: &CallerAssertionKeyRef<'_>,
    right: &CallerAssertionKeyRef<'_>,
) -> bool {
    left.kid == right.kid
        && (left.signing_key_id != right.signing_key_id || left.algorithm != right.algorithm)
}

/// Whether `record`, if enabled, publishes a `kid` that another enabled
/// Connection in `snapshot` publishes for a different key: the clash the save
/// check refuses and the JWKS build leaves both Connections out for.
pub(crate) fn publishes_an_ambiguous_kid(
    snapshot: &ConnectionRuntimeSnapshot,
    record: &StoredConnection,
) -> bool {
    let Some(assertion) = record
        .write
        .caller_assertion
        .as_ref()
        .filter(|_| record.write.enabled)
    else {
        return false;
    };
    snapshot
        .managed()
        .iter()
        .filter(|(other_id, other)| **other_id != record.id && other.write.enabled)
        .filter_map(|(_, other)| other.write.caller_assertion.as_ref())
        .any(|other| {
            assertion.keys().any(|key| {
                other
                    .keys()
                    .any(|published| assertion_keys_conflict(&key, &published))
            })
        })
}

/// Every key the enabled managed Connections of `snapshot` publish, in
/// Connection order and then configured order.
fn published_key_bindings(snapshot: &ConnectionRuntimeSnapshot) -> Vec<PublishedKeyBinding> {
    let mut bindings = Vec::new();
    for (connection_id, record) in snapshot.managed() {
        if !record.write.enabled {
            continue;
        }
        let Some(assertion) = record.write.caller_assertion.as_ref() else {
            continue;
        };
        for key in assertion.keys() {
            bindings.push(PublishedKeyBinding {
                connection_id: connection_id.clone(),
                field: key.field,
                kid_field: key.kid_field,
                key: ConfiguredAssertionKey {
                    signing_key_id: key.signing_key_id.to_owned(),
                    kid: key.kid.to_owned(),
                    algorithm: key.algorithm,
                },
            });
        }
    }
    bindings
}

/// Resolves one deferred binding, mapping the outcome onto the mutation-error
/// vocabulary the admin API already speaks.
///
/// Material that is genuinely wrong for the field — missing, malformed, or
/// oversized — is an invalid binding the caller can fix by editing the request.
/// A provider that is merely unreachable is not the caller's fault, so it maps
/// to the retryable variant instead of rejecting a correct configuration.
async fn resolve_deferred(
    resolver: &Arc<ConnectionSecretResolver>,
    field: &'static str,
    alias_id: &str,
    purpose: SecretPurpose,
) -> Result<ResolvedSecret, ConnectionMutationError> {
    match resolver.resolve(alias_id, purpose).await {
        Ok(material) => Ok(material),
        Err(error) => Err(match error.kind() {
            SecretResolveErrorKind::UnknownAlias
            | SecretResolveErrorKind::InvalidMaterial
            | SecretResolveErrorKind::SourceDenied => {
                ConnectionMutationError::UnresolvableBindings {
                    fields: vec![field],
                }
            }
            // UnsafeSource sits with the availability failures to match
            // resolve_required and both connection HTTP mappers. This pass now
            // resolves non-deferred halves too, so an operator file alias whose
            // permissions are wrong must not report a different status here than
            // it does on every other path.
            SecretResolveErrorKind::UnsafeSource
            | SecretResolveErrorKind::SourceUnavailable
            | SecretResolveErrorKind::ProviderBusy
            | SecretResolveErrorKind::ProviderFailure => {
                ConnectionMutationError::BindingUnavailable
            }
        }),
    }
}

#[async_trait]
impl SecretResolver for ConnectionSecretResolver {
    async fn resolve(
        &self,
        alias_id: &str,
        purpose: SecretPurpose,
    ) -> Result<ResolvedSecret, SecretResolveError> {
        if self.operator.contains_alias(alias_id) {
            return self.operator.resolve(alias_id, purpose).await;
        }
        if let Some(providers) = self.network.get() {
            for provider in providers {
                if provider.contains_alias(alias_id) {
                    return provider.resolve(alias_id, purpose).await;
                }
            }
        }
        if let Some(local) = self.local.as_ref() {
            return local.resolve(alias_id, purpose).await;
        }
        self.operator.resolve(alias_id, purpose).await
    }

    fn aliases(&self) -> Vec<SecretAliasMetadata> {
        let mut aliases = self.operator.aliases();
        if let Some(providers) = self.network.get() {
            for provider in providers {
                aliases.extend(provider.aliases());
            }
        } else {
            aliases.extend(self.network_alias_metadata.iter().cloned());
        }
        if let Some(local) = self.local.as_ref() {
            aliases.extend(local.aliases());
        }
        aliases.sort_by(|left, right| left.id.cmp(&right.id));
        aliases
    }

    fn generation_digest(&self, alias_id: &str) -> Option<String> {
        if self.operator.contains_alias(alias_id) {
            return self.operator.generation_digest(alias_id);
        }
        if let Some(providers) = self.network.get() {
            for provider in providers {
                if provider.contains_alias(alias_id) {
                    return provider.generation_digest(alias_id);
                }
            }
        }
        if let Some(generation) = self.network_alias_generations.get(alias_id) {
            return generation.clone();
        }
        self.local
            .as_ref()
            .and_then(|local| local.generation_digest(alias_id))
    }
}

#[derive(Clone)]
struct CoordinatedLocalSecretManager {
    provider: Arc<LocalSecretProvider>,
    mutation_lock: Arc<AsyncMutex<()>>,
    runtime: Arc<ArcSwap<ConnectionRuntimeSnapshot>>,
    secret_resolver: Arc<ConnectionSecretResolver>,
    local_secret_versions: Arc<ArcSwap<BTreeMap<String, u64>>>,
}

impl CoordinatedLocalSecretManager {
    /// The same lock the control plane's mutations take, acquired from a
    /// synchronous context.
    ///
    /// `LocalSecretManager` is a synchronous trait and stays one: local
    /// secrets are a standalone-mode facility (cluster mode requires an
    /// external secret provider, so `local_secret_manager()` is `None`
    /// there), and every caller already runs off the request executor --
    /// the admin handlers wrap these calls in `spawn_blocking`, and the
    /// `connection-secret-maintenance` subcommand has no runtime at all.
    /// `blocking_lock` is exactly the tool for that shape; it panics only
    /// if called from inside an async context, which none of those are.
    fn mutation_guard(&self) -> AsyncMutexGuard<'_, ()> {
        self.mutation_lock.blocking_lock()
    }

    fn publish_version(&self, metadata: &SecretAliasMetadata) {
        let Some(version) = metadata.version else {
            return;
        };
        let mut versions = self.local_secret_versions.load_full().as_ref().clone();
        versions.insert(metadata.id.clone(), version);
        self.local_secret_versions.store(Arc::new(versions));
    }

    fn remove_version(&self, id: &str) {
        let mut versions = self.local_secret_versions.load_full().as_ref().clone();
        versions.remove(id);
        self.local_secret_versions.store(Arc::new(versions));
    }
}

impl LocalSecretManager for CoordinatedLocalSecretManager {
    #[cfg(test)]
    fn create(
        &self,
        label: &str,
        secret: ResolvedSecret,
        actor: &ChangeActor,
    ) -> Result<SecretAliasMetadata, LocalSecretError> {
        committed_change(self.create_with_operation(label, secret, actor, None, &|| true))
    }

    #[cfg(test)]
    fn rotate(
        &self,
        id: &str,
        replacement: ResolvedSecret,
        actor: &ChangeActor,
    ) -> Result<SecretAliasMetadata, LocalSecretError> {
        committed_change(self.rotate_with_operation(id, replacement, actor, None, &|_| true))
    }

    #[cfg(test)]
    fn delete(&self, id: &str, actor: &ChangeActor) -> Result<(), LocalSecretError> {
        committed_change(self.delete_with_operation(id, actor, None, &|_| true))
    }

    fn create_with_operation(
        &self,
        label: &str,
        secret: ResolvedSecret,
        actor: &ChangeActor,
        caller: Option<&CallerOperation>,
        collection_unchanged: CollectionPrecondition<'_>,
    ) -> Result<CallerOutcome<SecretAliasMetadata>, LocalSecretError> {
        let _guard = self.mutation_guard();
        let outcome = self.provider.create_with_operation(
            label,
            secret,
            actor,
            caller,
            collection_unchanged,
        )?;
        if let CallerOutcome::Committed(metadata) = &outcome {
            self.publish_version(metadata);
        }
        Ok(outcome)
    }

    fn rotate_with_operation(
        &self,
        id: &str,
        replacement: ResolvedSecret,
        actor: &ChangeActor,
        caller: Option<&CallerOperation>,
        expected: ItemPrecondition<'_>,
    ) -> Result<CallerOutcome<SecretAliasMetadata>, LocalSecretError> {
        let _guard = self.mutation_guard();
        // A key a committed change already holds is answered by the provider
        // (a receipt or a conflict) without validating the replacement
        // against today's Connections: that rotation was validated when it
        // committed, and a retry changes nothing. The guard keeps the answer
        // current until the provider judges the key again.
        let key_unused = match caller {
            None => true,
            Some(caller) => self.provider.caller_operation_state(caller)? == CallerKeyState::Unused,
        };
        if key_unused {
            let snapshot = self.runtime.load_full();
            for record in snapshot.managed().values() {
                self.secret_resolver
                    .validate_enabled_candidate_with_rotated_secret(&record.write, id, &replacement)
                    .map_err(|error| match error {
                        BindingActivationError::Invalid { .. }
                        | BindingActivationError::SigningKey { .. } => {
                            LocalSecretError::InvalidSecret
                        }
                        BindingActivationError::Unavailable => LocalSecretError::StorageFailure,
                    })?;
            }
        }
        let outcome =
            self.provider
                .rotate_with_operation(id, replacement, actor, caller, expected)?;
        if let CallerOutcome::Committed(metadata) = &outcome {
            self.publish_version(metadata);
        }
        Ok(outcome)
    }

    fn delete_with_operation(
        &self,
        id: &str,
        actor: &ChangeActor,
        caller: Option<&CallerOperation>,
        expected: ItemPrecondition<'_>,
    ) -> Result<CallerOutcome<()>, LocalSecretError> {
        let _guard = self.mutation_guard();
        let outcome = self
            .provider
            .delete_with_operation(id, actor, caller, expected)?;
        if let CallerOutcome::Committed(()) = outcome {
            self.remove_version(id);
        }
        Ok(outcome)
    }

    fn caller_operation_state(
        &self,
        caller: &CallerOperation,
    ) -> Result<CallerKeyState, LocalSecretError> {
        self.provider.caller_operation_state(caller)
    }

    fn reencrypt_master_key_batch(
        &self,
        maximum_records: usize,
        actor: &ChangeActor,
    ) -> Result<MasterKeyRotationProgress, LocalSecretError> {
        let _guard = self.mutation_guard();
        self.provider
            .reencrypt_master_key_batch(maximum_records, actor)
    }

    fn ensure_key_unused(&self, key_id: &str) -> Result<(), LocalSecretError> {
        let _guard = self.mutation_guard();
        self.provider.ensure_key_unused(key_id)
    }
}

#[derive(Debug)]
pub enum ConnectionControlPlaneError {
    Store(ConnectionStoreError),
    Projection(LegacyProjectionError),
    SecretProvider(SecretProviderConfigError),
    VaultProvider(VaultProviderConfigError),
    GcpProvider(GcpProviderConfigError),
    AzureProvider(AzureProviderConfigError),
    AwsProvider(AwsProviderConfigError),
    KubernetesProvider(KubernetesProviderConfigError),
    LocalSecretKeyring(LocalSecretKeyringConfigError),
    LocalSecret(LocalSecretError),
    LocalSecretKeyringRequired,
    LimitExceeded {
        count: usize,
        maximum: usize,
    },
    IdCollision {
        id: String,
    },
    NetworkAliasIdCollision {
        id: String,
    },
    UnresolvableBindings {
        id: String,
        fields: Vec<&'static str>,
        reason: &'static str,
    },
    /// A stored Connection binds a reserved secret alias (an authority
    /// pseudonym key's) under `field`.
    ReservedSecretAlias {
        id: String,
        field: &'static str,
    },
}

/// The field of `candidate` that binds one of `reserved`, if any.
fn reserved_binding(
    candidate: &ConnectionWrite,
    reserved: &BTreeSet<String>,
) -> Option<&'static str> {
    if reserved.is_empty() {
        return None;
    }
    candidate
        .bound_secret_aliases()
        .into_iter()
        .find(|bound| reserved.contains(bound.alias))
        .map(|bound| bound.field)
}

impl fmt::Display for ConnectionControlPlaneError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => error.fmt(formatter),
            Self::Projection(error) => error.fmt(formatter),
            Self::SecretProvider(error) => error.fmt(formatter),
            Self::VaultProvider(error) => error.fmt(formatter),
            Self::GcpProvider(error) => error.fmt(formatter),
            Self::AzureProvider(error) => error.fmt(formatter),
            Self::AwsProvider(error) => error.fmt(formatter),
            Self::KubernetesProvider(error) => error.fmt(formatter),
            Self::LocalSecretKeyring(error) => error.fmt(formatter),
            Self::LocalSecret(error) => error.fmt(formatter),
            Self::LocalSecretKeyringRequired => formatter.write_str(
                "encrypted local secrets exist but CONNECTION_LOCAL_SECRET_KEYRING is not configured",
            ),
            Self::LimitExceeded { count, maximum } => write!(
                formatter,
                "managed and projected connections total {count}, exceeding the maximum of {maximum}"
            ),
            Self::IdCollision { id } => write!(
                formatter,
                "managed connection ID '{id}' collides with a reserved legacy projection"
            ),
            Self::NetworkAliasIdCollision { id } => write!(
                formatter,
                "secret alias '{id}' is claimed by more than one network secret provider"
            ),
            Self::ReservedSecretAlias { id, field } => write!(
                formatter,
                "managed connection '{id}' binds an authority pseudonym key alias under {field}; no Connection may bind it, so unbind it before configuring the key"
            ),
            Self::UnresolvableBindings { id, fields, reason } => {
                if fields.is_empty() {
                    write!(
                        formatter,
                        "enabled managed connection '{id}' references a secret or TLS binding that is not usable ({reason})"
                    )
                } else {
                    write!(
                        formatter,
                        "enabled managed connection '{id}' has unusable bindings [{}] ({reason})",
                        fields.join(", ")
                    )
                }
            }
        }
    }
}

impl Error for ConnectionControlPlaneError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Projection(error) => Some(error),
            Self::SecretProvider(error) => Some(error),
            Self::VaultProvider(error) => Some(error),
            Self::GcpProvider(error) => Some(error),
            Self::AzureProvider(error) => Some(error),
            Self::AwsProvider(error) => Some(error),
            Self::KubernetesProvider(error) => Some(error),
            Self::LocalSecretKeyring(error) => Some(error),
            Self::LocalSecret(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ConnectionStoreError> for ConnectionControlPlaneError {
    fn from(error: ConnectionStoreError) -> Self {
        Self::Store(error)
    }
}

impl From<LegacyProjectionError> for ConnectionControlPlaneError {
    fn from(error: LegacyProjectionError) -> Self {
        Self::Projection(error)
    }
}

impl From<SecretProviderConfigError> for ConnectionControlPlaneError {
    fn from(error: SecretProviderConfigError) -> Self {
        Self::SecretProvider(error)
    }
}

impl From<VaultProviderConfigError> for ConnectionControlPlaneError {
    fn from(error: VaultProviderConfigError) -> Self {
        Self::VaultProvider(error)
    }
}

impl From<GcpProviderConfigError> for ConnectionControlPlaneError {
    fn from(error: GcpProviderConfigError) -> Self {
        Self::GcpProvider(error)
    }
}

impl From<AzureProviderConfigError> for ConnectionControlPlaneError {
    fn from(error: AzureProviderConfigError) -> Self {
        Self::AzureProvider(error)
    }
}

impl From<AwsProviderConfigError> for ConnectionControlPlaneError {
    fn from(error: AwsProviderConfigError) -> Self {
        Self::AwsProvider(error)
    }
}

impl From<KubernetesProviderConfigError> for ConnectionControlPlaneError {
    fn from(error: KubernetesProviderConfigError) -> Self {
        Self::KubernetesProvider(error)
    }
}

impl From<LocalSecretKeyringConfigError> for ConnectionControlPlaneError {
    fn from(error: LocalSecretKeyringConfigError) -> Self {
        Self::LocalSecretKeyring(error)
    }
}

impl From<LocalSecretError> for ConnectionControlPlaneError {
    fn from(error: LocalSecretError) -> Self {
        Self::LocalSecret(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagedConnectionMutationUnavailable;

impl fmt::Display for ManagedConnectionMutationUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "managed connection storage is unavailable; set CONNECTIONS_SQLITE_PATH to enable managed mutations, or use the read-only legacy projections",
        )
    }
}

impl Error for ManagedConnectionMutationUnavailable {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalSecretMutationUnavailable;

impl fmt::Display for LocalSecretMutationUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "encrypted local secret mutations are unavailable; configure CONNECTIONS_SQLITE_PATH, CONNECTION_SECRETS_ROOT, and CONNECTION_LOCAL_SECRET_KEYRING",
        )
    }
}

impl Error for LocalSecretMutationUnavailable {}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf, sync::Barrier};

    use crate::{
        config::McpUpstreamServerConfig,
        connections::local_secret::{LocalSecretKeyConfig, LocalSecretKeyRole},
    };

    use super::*;

    fn config() -> Config {
        Config::test_defaults()
    }

    /// Runs one synchronous `LocalSecretManager` mutation from a test that is
    /// itself async.
    ///
    /// `LocalSecretManager` stays a synchronous trait, and its mutations take
    /// the shared control-plane lock with `blocking_lock`, which panics if it
    /// is called on a thread that is driving the runtime. Production reaches
    /// these methods from `spawn_blocking`; a test that must also `.await` a
    /// control-plane mutation uses the in-place equivalent instead, so the
    /// borrowed manager reference stays usable. Tests calling this need the
    /// multi-threaded runtime flavor -- `block_in_place` has no meaning on a
    /// current-thread runtime.
    fn blocking_secret_mutation<T>(operation: impl FnOnce() -> T) -> T {
        tokio::task::block_in_place(operation)
    }

    /// Network provider whose material is produced at runtime, for fixtures
    /// that need real PEM rather than a literal.
    struct OwnedNetworkProvider {
        alias_id: String,
        value: Vec<u8>,
    }

    #[async_trait]
    impl SecretResolver for OwnedNetworkProvider {
        async fn resolve(
            &self,
            alias_id: &str,
            purpose: SecretPurpose,
        ) -> Result<ResolvedSecret, SecretResolveError> {
            if alias_id != self.alias_id {
                return Err(SecretResolveError::new(
                    alias_id,
                    SecretResolveErrorKind::UnknownAlias,
                ));
            }
            ResolvedSecret::new(purpose, self.value.clone()).map_err(|_| {
                SecretResolveError::new(alias_id, SecretResolveErrorKind::InvalidMaterial)
            })
        }

        fn contains_alias(&self, alias_id: &str) -> bool {
            alias_id == self.alias_id
        }

        fn aliases(&self) -> Vec<SecretAliasMetadata> {
            vec![SecretAliasMetadata {
                id: self.alias_id.clone(),
                label: format!("{} live", self.alias_id),
                provider: SecretProviderKind::VaultKvV2,
                configured: true,
                purpose: None,
                pinned: false,
                version: None,
                rotated_at: None,
            }]
        }
    }

    /// Minimal well-formed Vault provider config declaring one alias, so the
    /// control plane treats that alias as deferred without any provider being
    /// activated against a real cluster.
    fn vault_config_declaring(
        alias_id: &str,
    ) -> crate::connections::vault_secret::VaultProviderConfig {
        vault_config_declaring_each(&[alias_id])
    }

    /// [`vault_config_declaring`] for several aliases at once.
    fn vault_config_declaring_each(
        alias_ids: &[&str],
    ) -> crate::connections::vault_secret::VaultProviderConfig {
        let aliases = alias_ids
            .iter()
            .map(|alias_id| {
                serde_json::json!({
                    "id": alias_id,
                    "label": "Deferred client certificate",
                    "profile": "test-profile",
                    "mount": "secret",
                    "path": "clients/gateway",
                    "key": "certificate"
                })
            })
            .collect::<Vec<_>>();
        serde_json::from_value(serde_json::json!({
            "profiles": [{
                "id": "test-profile",
                "address": "https://vault.example.test:8200",
                "auth": {
                    "type": "workload_jwt",
                    "mount": "kubernetes",
                    "role": "gateway",
                    "token_root": "/var/run/secrets/tokens",
                    "token_file": "vault-token"
                }
            }],
            "aliases": aliases
        }))
        .expect("test vault provider config should deserialize")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rotating_one_half_matches_it_against_a_counterpart_behind_a_network_provider() {
        let temporary = TemporaryLocalControlPlane::new("tls-rotation-network-pair");
        let mut config = temporary.config();
        config.connection_vault_provider = vault_config_declaring("vault-client-cert");
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");

        let key = rcgen::KeyPair::generate().expect("test identity key should generate");
        let certificate = rcgen::CertificateParams::new(vec!["client.example.test".to_owned()])
            .expect("test identity parameters should build")
            .self_signed(&key)
            .expect("test identity certificate should build");
        // The certificate half is served by the network provider; only the
        // private key is a local secret, so this is the split pair the
        // synchronous preflight cannot match on its own.
        control_plane.install_network_secret_providers(vec![Arc::new(OwnedNetworkProvider {
            alias_id: "vault-client-cert".to_owned(),
            value: certificate.pem().into_bytes(),
        })]);

        let manager = control_plane
            .local_secret_manager()
            .expect("local manager should exist");
        let private_key_secret = blocking_secret_mutation(|| {
            manager.create(
                "Client private key",
                ResolvedSecret::new(
                    SecretPurpose::TlsPrivateKey,
                    key.serialize_pem().into_bytes(),
                )
                .expect("private-key secret should validate"),
                &ChangeActor::for_test("test-admin"),
            )
        })
        .expect("private-key secret should create");

        let before = control_plane.runtime_snapshot();
        let mut candidate = managed_candidate();
        candidate.tls.client_certificate_id = Some("vault-client-cert".to_owned());
        candidate.tls.client_private_key_id = Some(private_key_secret.id.clone());
        control_plane
            .create_managed(
                before.collection_etag(),
                candidate,
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("a split mTLS pair should activate");

        // A key that does not belong to the network-held certificate is refused
        // before the rotation is attempted. Without this pass the rotation
        // commits and every request through the connection then fails.
        let mismatched = rcgen::KeyPair::generate().expect("mismatched key should generate");
        let error = control_plane
            .ensure_rotated_identity_pairs_resolvable(
                &private_key_secret.id,
                &ResolvedSecret::new(
                    SecretPurpose::TlsPrivateKey,
                    mismatched.serialize_pem().into_bytes(),
                )
                .expect("mismatched key fixture should construct"),
            )
            .await
            .expect_err("a key that does not match the network certificate must be refused");
        assert!(matches!(
            error,
            ConnectionMutationError::UnresolvableBindings { .. }
        ));

        // The matching key still rotates.
        control_plane
            .ensure_rotated_identity_pairs_resolvable(
                &private_key_secret.id,
                &ResolvedSecret::new(
                    SecretPurpose::TlsPrivateKey,
                    key.serialize_pem().into_bytes(),
                )
                .expect("matching key fixture should construct"),
            )
            .await
            .expect("the matching key should pass the pair check");
    }

    struct StaticNetworkProvider {
        alias_id: &'static str,
        value: &'static [u8],
    }

    #[async_trait]
    impl SecretResolver for StaticNetworkProvider {
        async fn resolve(
            &self,
            alias_id: &str,
            purpose: SecretPurpose,
        ) -> Result<ResolvedSecret, SecretResolveError> {
            if alias_id != self.alias_id {
                return Err(SecretResolveError::new(
                    alias_id,
                    SecretResolveErrorKind::UnknownAlias,
                ));
            }
            ResolvedSecret::new(purpose, self.value.to_vec()).map_err(|_| {
                SecretResolveError::new(alias_id, SecretResolveErrorKind::InvalidMaterial)
            })
        }

        fn contains_alias(&self, alias_id: &str) -> bool {
            alias_id == self.alias_id
        }

        fn aliases(&self) -> Vec<SecretAliasMetadata> {
            vec![SecretAliasMetadata {
                id: self.alias_id.to_owned(),
                label: format!("{} live", self.alias_id),
                provider: SecretProviderKind::VaultKvV2,
                configured: true,
                purpose: None,
                pinned: false,
                version: None,
                rotated_at: None,
            }]
        }
    }

    struct HeaderOnlyNetworkProvider {
        alias_id: &'static str,
    }

    #[async_trait]
    impl SecretResolver for HeaderOnlyNetworkProvider {
        async fn resolve(
            &self,
            alias_id: &str,
            purpose: SecretPurpose,
        ) -> Result<ResolvedSecret, SecretResolveError> {
            if alias_id != self.alias_id {
                return Err(SecretResolveError::new(
                    alias_id,
                    SecretResolveErrorKind::UnknownAlias,
                ));
            }
            if purpose != SecretPurpose::HeaderApiKey {
                return Err(SecretResolveError::new(
                    alias_id,
                    SecretResolveErrorKind::InvalidMaterial,
                ));
            }
            ResolvedSecret::new(purpose, b"deferred-header-value".to_vec()).map_err(|_| {
                SecretResolveError::new(alias_id, SecretResolveErrorKind::InvalidMaterial)
            })
        }

        fn contains_alias(&self, alias_id: &str) -> bool {
            alias_id == self.alias_id
        }

        fn aliases(&self) -> Vec<SecretAliasMetadata> {
            vec![network_alias_metadata(self.alias_id)]
        }
    }

    #[tokio::test]
    async fn deferred_additional_header_is_resolved_as_a_header_api_key_before_mutation() {
        const ALIAS: &str = "vault-access-client-id";
        let temporary = TemporaryLocalControlPlane::new("deferred-additional-header");
        let mut config = temporary.config();
        config.connection_vault_provider = vault_config_declaring(ALIAS);
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        control_plane.install_network_secret_providers(vec![Arc::new(HeaderOnlyNetworkProvider {
            alias_id: ALIAS,
        })]);
        let mut candidate = managed_candidate();
        candidate
            .additional_headers
            .push(crate::connections::model::AdditionalHeader {
                header_name: "cf-access-client-id".to_owned(),
                secret_id: Some(ALIAS.to_owned()),
            });

        control_plane
            .ensure_deferred_bindings_resolvable(&candidate)
            .await
            .expect("the deferred header must resolve with HeaderApiKey purpose");
        let before = control_plane.runtime_snapshot();
        let created = control_plane
            .create_managed(
                before.collection_etag(),
                candidate,
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("preflighted deferred header should persist and publish");
        assert_eq!(
            created.write.additional_headers[0].secret_id.as_deref(),
            Some(ALIAS)
        );
    }

    fn network_alias_metadata(alias_id: &str) -> SecretAliasMetadata {
        SecretAliasMetadata {
            id: alias_id.to_owned(),
            label: format!("{alias_id} configured"),
            provider: SecretProviderKind::VaultKvV2,
            configured: true,
            purpose: None,
            pinned: false,
            version: None,
            rotated_at: None,
        }
    }

    #[tokio::test]
    async fn network_alias_defers_before_activation_and_routes_to_owning_provider_after() {
        let operator = Arc::new(
            OperatorAliasResolver::from_config(&[], None)
                .expect("empty operator resolver should build"),
        );
        let resolver = ConnectionSecretResolver {
            operator,
            local: None,
            network: OnceLock::new(),
            network_alias_ids: ["alpha", "beta"]
                .iter()
                .map(|id| (*id).to_owned())
                .collect(),
            network_alias_metadata: vec![
                network_alias_metadata("alpha"),
                network_alias_metadata("beta"),
            ],
            network_alias_generations: BTreeMap::from([
                ("alpha".to_owned(), None),
                ("beta".to_owned(), None),
            ]),
            workload_identity_profiles: BTreeSet::new(),
            google_identity: OnceLock::new(),
        };

        let blocked = resolver
            .resolve_blocking("alpha", SecretPurpose::HeaderApiKey)
            .expect_err("deferred alias must not resolve before activation");
        assert_eq!(blocked.kind(), SecretResolveErrorKind::SourceUnavailable);
        let configured = resolver.aliases();
        assert_eq!(configured.len(), 2);
        assert!(configured
            .iter()
            .all(|alias| alias.label.ends_with("configured")));

        let providers: Vec<Arc<dyn SecretResolver>> = vec![
            Arc::new(StaticNetworkProvider {
                alias_id: "alpha",
                value: b"alpha-value",
            }),
            Arc::new(StaticNetworkProvider {
                alias_id: "beta",
                value: b"beta-value",
            }),
        ];
        resolver
            .network
            .set(providers)
            .ok()
            .expect("network providers should activate once");

        let beta = resolver
            .resolve("beta", SecretPurpose::HeaderApiKey)
            .await
            .expect("activated alias should route to its owning provider");
        assert_eq!(beta.expose(), b"beta-value");
        let live = resolver.aliases();
        assert_eq!(live.len(), 2);
        assert!(live.iter().all(|alias| alias.label.ends_with("live")));

        // The synchronous validation path must keep deferring network aliases
        // even after activation: deferral keys off the configured alias set,
        // never the activated providers, so startup binding validation can
        // never fetch network secret material.
        let still_blocked = resolver
            .resolve_blocking("alpha", SecretPurpose::HeaderApiKey)
            .expect_err("network alias must stay deferred on the blocking path after activation");
        assert_eq!(
            still_blocked.kind(),
            SecretResolveErrorKind::SourceUnavailable
        );

        let unknown = resolver
            .resolve("gamma", SecretPurpose::HeaderApiKey)
            .await
            .expect_err("alias owned by no provider must fail");
        assert_eq!(unknown.kind(), SecretResolveErrorKind::UnknownAlias);
    }

    #[test]
    fn an_alias_id_claimed_by_two_network_providers_fails_closed_at_startup() {
        use crate::connections::{
            azure_secret::{AzureAuthConfig, AzureProfileConfig, AzureSecretAliasConfig},
            vault_secret::{VaultAuthConfig, VaultProfileConfig, VaultSecretAliasConfig},
        };

        let mut config = config();
        config.connection_vault_provider = VaultProviderConfig {
            profiles: vec![VaultProfileConfig {
                id: "vault-primary".to_owned(),
                address: "https://vault.internal.example".to_owned(),
                namespace: None,
                auth: VaultAuthConfig::Token {
                    secret_alias: "bootstrap-token".to_owned(),
                },
            }],
            aliases: vec![VaultSecretAliasConfig {
                id: "shared-alias".to_owned(),
                label: "Vault shared alias".to_owned(),
                profile: "vault-primary".to_owned(),
                mount: "secret".to_owned(),
                path: "billing".to_owned(),
                key: "api-key".to_owned(),
                version: None,
            }],
        };
        config.connection_azure_provider = AzureProviderConfig {
            profiles: vec![AzureProfileConfig {
                id: "azure-primary".to_owned(),
                authority_host: None,
                tenant_id: "11111111-2222-3333-4444-555566667777".to_owned(),
                client_id: "88888888-9999-aaaa-bbbb-ccccddddeeee".to_owned(),
                scope: None,
                auth: AzureAuthConfig::ClientSecret {
                    secret_alias: "bootstrap-client-secret".to_owned(),
                },
            }],
            aliases: vec![AzureSecretAliasConfig {
                id: "shared-alias".to_owned(),
                label: "Azure shared alias".to_owned(),
                profile: "azure-primary".to_owned(),
                vault: "https://myvault.vault.azure.net".to_owned(),
                name: "billing-api-key".to_owned(),
                version: None,
            }],
        };

        let error = match ConnectionControlPlane::from_config(&config) {
            Ok(_) => panic!("an alias id claimed by two network providers must fail closed"),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            ConnectionControlPlaneError::NetworkAliasIdCollision { ref id } if id == "shared-alias"
        ));
    }

    struct TemporaryLocalControlPlane {
        root: PathBuf,
        database: PathBuf,
    }

    impl TemporaryLocalControlPlane {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "greengateway-control-plane-local-{name}-{}",
                uuid::Uuid::new_v4()
            ));
            fs::create_dir(&root).expect("temporary secret root should create");
            set_directory_permissions(&root, 0o700);
            let key = root.join("primary.key");
            fs::write(&key, [73u8; 32]).expect("temporary primary key should write");
            set_file_permissions(&key, 0o600);
            let database = root.join("connections.sqlite");
            Self { root, database }
        }

        fn config(&self) -> Config {
            let mut config = config();
            config.connections_sqlite_path = Some(self.database.display().to_string());
            config.connection_secrets_root = Some(
                crate::connections::secret::SecretRootConfig::new(self.root.clone()),
            );
            config.connection_local_secret_keyring = vec![LocalSecretKeyConfig {
                id: "primary-key-canary".to_owned(),
                file: "primary.key".to_owned(),
                role: LocalSecretKeyRole::Primary,
            }];
            config
        }
    }

    impl Drop for TemporaryLocalControlPlane {
        fn drop(&mut self) {
            if self
                .root
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("greengateway-control-plane-local-"))
                && self.root.starts_with(std::env::temp_dir())
            {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    fn catalog_connection_id(suffix: usize) -> ConnectionId {
        ConnectionId::parse(format!("{suffix:08}-1111-4111-8111-111111111111"))
            .expect("test catalog Connection ID should validate")
    }

    #[test]
    fn catalog_lifecycle_is_shared_by_control_plane_clones_and_recovers_after_panic() {
        let control_plane =
            ConnectionControlPlane::from_config(&config()).expect("control plane should build");
        let clone = control_plane.clone();
        let connection_id = catalog_connection_id(1);
        let mutation = control_plane
            .begin_catalog_mutation(&connection_id)
            .expect("first catalog mutation should acquire");
        assert_eq!(
            clone.begin_catalog_mutation(&connection_id).err(),
            Some(CatalogLifecycleError::Busy),
            "a clone must observe the same active Connection set"
        );
        drop(mutation);

        let panic_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe({
            let clone = clone.clone();
            let connection_id = connection_id.clone();
            move || {
                let _guard = clone
                    .begin_catalog_mutation(&connection_id)
                    .expect("catalog mutation should acquire before panic");
                panic!("exercise catalog lifecycle RAII");
            }
        }));
        assert!(panic_result.is_err());
        let recovered = control_plane
            .begin_catalog_mutation(&connection_id)
            .expect("panic unwinding must release the active Connection ID");
        drop(recovered);
    }

    #[test]
    fn catalog_lifecycle_rejects_same_connection_refresh_and_mutation() {
        let control_plane =
            ConnectionControlPlane::from_config(&config()).expect("control plane should build");
        let connection_id = catalog_connection_id(1);
        let refresh = control_plane
            .begin_catalog_refresh(&connection_id)
            .expect("first catalog refresh should acquire");
        assert_eq!(
            control_plane.begin_catalog_refresh(&connection_id).err(),
            Some(CatalogLifecycleError::Busy)
        );
        assert_eq!(
            control_plane.begin_catalog_mutation(&connection_id).err(),
            Some(CatalogLifecycleError::Busy)
        );
        drop(refresh);

        let mutation = control_plane
            .begin_catalog_mutation(&connection_id)
            .expect("catalog mutation should acquire after refresh completion");
        assert_eq!(
            control_plane.begin_catalog_refresh(&connection_id).err(),
            Some(CatalogLifecycleError::Busy)
        );
        drop(mutation);
    }

    #[test]
    fn catalog_refreshes_share_four_permit_bound_and_release_permits() {
        let control_plane =
            ConnectionControlPlane::from_config(&config()).expect("control plane should build");
        let mut refreshes = (1..=MAX_CONCURRENT_REFRESHES)
            .map(|suffix| {
                control_plane
                    .begin_catalog_refresh(&catalog_connection_id(suffix))
                    .expect("each of the four distinct refreshes should acquire")
            })
            .collect::<Vec<_>>();
        let overflow_id = catalog_connection_id(MAX_CONCURRENT_REFRESHES + 1);
        assert_eq!(
            control_plane.begin_catalog_refresh(&overflow_id).err(),
            Some(CatalogLifecycleError::Busy),
            "the fifth global catalog refresh must fail safely"
        );

        refreshes.pop();
        let replacement = control_plane
            .begin_catalog_refresh(&overflow_id)
            .expect("dropping a refresh guard must release its global permit");
        drop(replacement);
        drop(refreshes);
    }

    #[test]
    fn catalog_mutations_for_different_connections_can_proceed() {
        let control_plane =
            ConnectionControlPlane::from_config(&config()).expect("control plane should build");
        let first = control_plane
            .begin_catalog_mutation(&catalog_connection_id(1))
            .expect("first Connection mutation should acquire");
        let second = control_plane
            .begin_catalog_mutation(&catalog_connection_id(2))
            .expect("different Connection mutation should proceed independently");
        drop((first, second));
    }

    #[test]
    fn unset_store_is_explicitly_read_only_and_creates_no_database() {
        let config = config();
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        assert!(!control_plane.is_managed_store_configured());
        assert!(control_plane.legacy().is_empty());
        assert_eq!(control_plane.omitted_legacy_projection_count(), 0);
        let error = match control_plane.managed_store() {
            Ok(_) => panic!("managed mutations must be unavailable"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "managed connection storage is unavailable; set CONNECTIONS_SQLITE_PATH to enable managed mutations, or use the read-only legacy projections"
        );
        assert!(matches!(
            control_plane.local_secret_manager(),
            Err(LocalSecretMutationUnavailable)
        ));
    }

    #[test]
    fn oversized_legacy_only_config_preserves_runtime_and_bounds_projection() {
        let mut config = config();
        config.mcp_upstream_servers = (0..=MAX_CONNECTIONS)
            .map(|index| McpUpstreamServerConfig {
                name: format!("server-{index}"),
                url: format!("https://mcp-{index}.example.test"),
                timeout_ms: None,
                response_idle_timeout_ms: None,
                connect_timeout_ms: None,
            })
            .collect();

        let control_plane = ConnectionControlPlane::from_config(&config)
            .expect("unset managed storage must preserve legacy startup");
        assert_eq!(control_plane.legacy().len(), MAX_CONNECTIONS);
        assert_eq!(control_plane.omitted_legacy_projection_count(), 1);
        assert!(!control_plane.is_managed_store_configured());
    }

    #[test]
    fn oversized_legacy_config_with_managed_store_fails_before_creating_database() {
        let path = std::env::temp_dir().join(format!(
            "greengateway-control-plane-overflow-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        let mut config = config();
        config.connections_sqlite_path = Some(path.display().to_string());
        config.mcp_upstream_servers = (0..=MAX_CONNECTIONS)
            .map(|index| McpUpstreamServerConfig {
                name: format!("server-{index}"),
                url: format!("https://mcp-{index}.example.test"),
                timeout_ms: None,
                response_idle_timeout_ms: None,
                connect_timeout_ms: None,
            })
            .collect();

        assert!(matches!(
            ConnectionControlPlane::from_config(&config),
            Err(ConnectionControlPlaneError::LimitExceeded {
                count,
                maximum: MAX_CONNECTIONS,
            }) if count == MAX_CONNECTIONS + 1
        ));
        assert!(
            !path.exists(),
            "capacity failure must happen before store open"
        );
    }

    #[test]
    fn operator_alias_metadata_is_held_without_exposing_locators() {
        let locator_canary = "CONTROL_PLANE_SECRET_LOCATOR_CANARY";
        let mut config = config();
        config.connection_secret_aliases =
            vec![crate::connections::secret::OperatorSecretAliasConfig {
                id: "billing-token".to_owned(),
                label: "Billing token".to_owned(),
                source: crate::connections::secret::OperatorSecretAliasSource::Environment {
                    key: locator_canary.to_owned(),
                },
            }];

        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let metadata = control_plane.secret_resolver().aliases();
        assert_eq!(metadata.len(), 1);
        assert_eq!(metadata[0].id, "billing-token");
        let serialized = serde_json::to_string(&metadata).expect("metadata should serialize");
        assert!(!serialized.contains(locator_canary));
    }

    #[test]
    fn unsafe_secret_provider_startup_fails_before_database_creation() {
        let database_path = std::env::temp_dir().join(format!(
            "greengateway-control-plane-secret-order-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        let missing_root = std::env::temp_dir().join(format!(
            "greengateway-control-plane-missing-root-{}",
            uuid::Uuid::new_v4()
        ));
        let mut config = config();
        config.connections_sqlite_path = Some(database_path.display().to_string());
        config.connection_secrets_root = Some(crate::connections::secret::SecretRootConfig::new(
            missing_root,
        ));
        config.connection_secret_aliases =
            vec![crate::connections::secret::OperatorSecretAliasConfig {
                id: "billing-token".to_owned(),
                label: "Billing token".to_owned(),
                source: crate::connections::secret::OperatorSecretAliasSource::File {
                    key: "billing-token".to_owned(),
                },
            }];

        assert!(matches!(
            ConnectionControlPlane::from_config(&config),
            Err(ConnectionControlPlaneError::SecretProvider(
                SecretProviderConfigError::SecretsRootUnavailable
            ))
        ));
        assert!(
            !database_path.exists(),
            "secret-provider validation must precede store creation"
        );
    }

    #[test]
    fn unavailable_local_master_key_fails_before_database_creation() {
        let temporary = TemporaryLocalControlPlane::new("missing-master-key");
        let config = temporary.config();
        fs::remove_file(temporary.root.join("primary.key"))
            .expect("test primary key should remove");

        assert!(matches!(
            ConnectionControlPlane::from_config(&config),
            Err(ConnectionControlPlaneError::LocalSecretKeyring(
                LocalSecretKeyringConfigError::KeyFileUnavailable { index: 0 }
            ))
        ));
        assert!(
            !temporary.database.exists(),
            "master-key validation must precede store creation"
        );
    }

    #[tokio::test]
    async fn configured_store_is_migrated_during_control_plane_construction() {
        let path = std::env::temp_dir().join(format!(
            "greengateway-control-plane-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        let mut config = config();
        config.connections_sqlite_path = Some(path.display().to_string());
        config.upstream_url = Some("https://legacy.example.test".to_owned());

        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        assert!(control_plane.is_managed_store_configured());
        assert_eq!(control_plane.legacy().len(), 1);
        assert!(path.is_file());
        assert_eq!(
            control_plane
                .managed_store()
                .expect("store should exist")
                .count()
                .await
                .expect("count should work"),
            0
        );
        assert_eq!(
            control_plane
                .managed_store()
                .expect("store should exist")
                .maximum_connections(),
            MAX_CONNECTIONS - 1
        );
        drop(control_plane);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn configured_local_provider_exposes_mutation_only_manager_and_combined_resolution() {
        let temporary = TemporaryLocalControlPlane::new("combined");
        let mut config = temporary.config();
        config.connection_secret_aliases =
            vec![crate::connections::secret::OperatorSecretAliasConfig {
                id: "operator-token".to_owned(),
                label: "Operator token".to_owned(),
                source: crate::connections::secret::OperatorSecretAliasSource::Environment {
                    key: "CONTROL_PLANE_OPERATOR_TOKEN".to_owned(),
                },
            }];
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let manager = control_plane
            .local_secret_manager()
            .expect("local secret manager should be enabled");
        let canary = b"control-plane-local-secret-canary";
        let created = blocking_secret_mutation(|| {
            manager.create(
                "Local token",
                ResolvedSecret::new(SecretPurpose::StaticBearer, canary.to_vec())
                    .expect("test secret should validate"),
                &ChangeActor::for_test("test-admin"),
            )
        })
        .expect("local secret should create");

        let aliases = control_plane.secret_resolver().aliases();
        assert_eq!(aliases.len(), 2);
        assert!(aliases
            .iter()
            .any(|metadata| metadata.id == "operator-token"));
        assert!(aliases.iter().any(|metadata| metadata.id == created.id));
        assert_eq!(
            control_plane
                .secret_resolver()
                .resolve(&created.id, SecretPurpose::StaticBearer)
                .await
                .expect("local secret should resolve through combined resolver")
                .expose(),
            canary
        );
        let metadata_json = serde_json::to_string(&aliases).expect("metadata should serialize");
        assert!(!metadata_json.contains("primary-key-canary"));
        assert!(!metadata_json.contains("primary.key"));
        assert!(!metadata_json
            .contains(std::str::from_utf8(canary).expect("control-plane canary should be utf8")));
    }

    #[test]
    fn local_secret_version_snapshot_tracks_restart_rotation_and_deletion() {
        let temporary = TemporaryLocalControlPlane::new("version-snapshot");
        let config = temporary.config();
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let created = control_plane
            .local_secret_manager()
            .expect("local secret manager should be enabled")
            .create(
                "OAuth client secret",
                ResolvedSecret::new(
                    SecretPurpose::OAuthClientSecret,
                    b"oauth-client-secret-v1".to_vec(),
                )
                .expect("test secret should validate"),
                &ChangeActor::for_test("test-admin"),
            )
            .expect("local secret should create");
        assert_eq!(
            control_plane.local_secret_version(&created.id),
            created.version
        );

        drop(control_plane);
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should restart");
        assert_eq!(
            control_plane.local_secret_version(&created.id),
            created.version,
            "the lock-free snapshot must initialize from persisted local metadata"
        );

        let rotated = control_plane
            .local_secret_manager()
            .expect("local secret manager should be enabled")
            .rotate(
                &created.id,
                ResolvedSecret::new(
                    SecretPurpose::OAuthClientSecret,
                    b"oauth-client-secret-v2".to_vec(),
                )
                .expect("replacement secret should validate"),
                &ChangeActor::for_test("test-admin"),
            )
            .expect("local secret should rotate");
        assert_eq!(
            control_plane.local_secret_version(&created.id),
            rotated.version
        );

        control_plane
            .local_secret_manager()
            .expect("local secret manager should be enabled")
            .delete(&created.id, &ChangeActor::for_test("test-admin"))
            .expect("unused local secret should delete");
        assert_eq!(control_plane.local_secret_version(&created.id), None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn additional_header_generations_are_order_independent_rotate_and_survive_restart() {
        let temporary = TemporaryLocalControlPlane::new("additional-header-generations");
        let mut config = temporary.config();
        config.connection_secret_aliases =
            vec![crate::connections::secret::OperatorSecretAliasConfig {
                id: "volatile-proxy-token".to_owned(),
                label: "Volatile proxy token".to_owned(),
                source: crate::connections::secret::OperatorSecretAliasSource::Environment {
                    key: "GGW_TEST_VOLATILE_PROXY_TOKEN".to_owned(),
                },
            }];
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let (alpha_id, zeta_id) = {
            let manager = control_plane
                .local_secret_manager()
                .expect("local secret manager should be enabled");
            let alpha = blocking_secret_mutation(|| {
                manager.create(
                    "Alpha proxy token",
                    ResolvedSecret::new(
                        SecretPurpose::HeaderApiKey,
                        b"alpha-proxy-token-v1".to_vec(),
                    )
                    .expect("alpha header secret should validate"),
                    &ChangeActor::for_test("test-admin"),
                )
            })
            .expect("alpha header secret should create");
            let zeta = blocking_secret_mutation(|| {
                manager.create(
                    "Zeta proxy token",
                    ResolvedSecret::new(
                        SecretPurpose::HeaderApiKey,
                        b"zeta-proxy-token-v1".to_vec(),
                    )
                    .expect("zeta header secret should validate"),
                    &ChangeActor::for_test("test-admin"),
                )
            })
            .expect("zeta header secret should create");
            (alpha.id, zeta.id)
        };

        let mut candidate = managed_candidate();
        candidate.additional_headers = vec![
            crate::connections::model::AdditionalHeader {
                header_name: "X-Zeta-Proxy-Token".to_owned(),
                secret_id: Some(zeta_id),
            },
            crate::connections::model::AdditionalHeader {
                header_name: "X-Alpha-Proxy-Token".to_owned(),
                secret_id: Some(alpha_id.clone()),
            },
        ];
        let before = control_plane.runtime_snapshot();
        let created = control_plane
            .create_managed(
                before.collection_etag(),
                candidate,
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("additional-header Connection should activate");
        let initial_generation = control_plane
            .credential_generation_digest(&created)
            .expect("local aliases have stable generations");

        let mut reordered = created.clone();
        reordered.write.additional_headers.reverse();
        assert_eq!(
            control_plane.credential_generation_digest(&reordered),
            Some(initial_generation.clone()),
            "persisted header order must not affect cache provenance"
        );
        let mut rebound = created.clone();
        let first_alias = rebound.write.additional_headers[0].secret_id.clone();
        rebound.write.additional_headers[0].secret_id =
            rebound.write.additional_headers[1].secret_id.clone();
        rebound.write.additional_headers[1].secret_id = first_alias;
        assert_ne!(
            control_plane.credential_generation_digest(&rebound),
            Some(initial_generation.clone()),
            "header names and alias IDs must remain bound in the provenance digest"
        );
        let mut volatile = created.clone();
        volatile.write.additional_headers[0].secret_id = Some("volatile-proxy-token".to_owned());
        assert_eq!(
            control_plane.credential_generation_digest(&volatile),
            None,
            "one volatile additional-header alias makes the aggregate provenance volatile"
        );

        blocking_secret_mutation(|| {
            control_plane
                .local_secret_manager()
                .expect("local secret manager should be enabled")
                .rotate(
                    &alpha_id,
                    ResolvedSecret::new(
                        SecretPurpose::HeaderApiKey,
                        b"alpha-proxy-token-v2".to_vec(),
                    )
                    .expect("rotated header secret should validate"),
                    &ChangeActor::for_test("test-admin"),
                )
        })
        .expect("additional header secret should rotate");
        let current = control_plane
            .runtime_snapshot()
            .managed()
            .get(&created.id)
            .cloned()
            .expect("rotated Connection should remain published");
        let rotated_generation = control_plane
            .credential_generation_digest(&current)
            .expect("rotated local aliases remain stable");
        assert_ne!(initial_generation, rotated_generation);

        drop(control_plane);
        let restarted =
            ConnectionControlPlane::from_config(&config).expect("control plane should restart");
        let restarted_record = restarted
            .runtime_snapshot()
            .managed()
            .get(&created.id)
            .cloned()
            .expect("additional-header Connection should reload");
        assert_eq!(
            restarted.credential_generation_digest(&restarted_record),
            Some(rotated_generation),
            "restart must recover the same stable alias generations"
        );
    }

    #[test]
    fn encrypted_rows_without_a_keyring_fail_restart_closed() {
        let temporary = TemporaryLocalControlPlane::new("missing-keyring");
        let mut config = temporary.config();
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        control_plane
            .local_secret_manager()
            .expect("manager should exist")
            .create(
                "Restart token",
                ResolvedSecret::new(
                    SecretPurpose::StaticBearer,
                    b"restart-local-secret-canary".to_vec(),
                )
                .expect("test secret should validate"),
                &ChangeActor::for_test("test-admin"),
            )
            .expect("local secret should create");
        drop(control_plane);

        config.connection_local_secret_keyring.clear();
        let error = match ConnectionControlPlane::from_config(&config) {
            Ok(_) => panic!("encrypted rows without a keyring must fail startup"),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            ConnectionControlPlaneError::LocalSecretKeyringRequired
        ));
        let message = error.to_string();
        assert!(!message.contains("primary-key-canary"));
        assert!(!message.contains("primary.key"));
        assert!(!message.contains("restart-local-secret-canary"));
    }

    #[test]
    fn local_and_operator_alias_identifier_collision_fails_restart_closed() {
        let temporary = TemporaryLocalControlPlane::new("alias-collision");
        let mut config = temporary.config();
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let created = control_plane
            .local_secret_manager()
            .expect("manager should exist")
            .create(
                "Collision token",
                ResolvedSecret::new(
                    SecretPurpose::StaticBearer,
                    b"collision-local-secret-canary".to_vec(),
                )
                .expect("test secret should validate"),
                &ChangeActor::for_test("test-admin"),
            )
            .expect("local secret should create");
        drop(control_plane);

        config.connection_secret_aliases =
            vec![crate::connections::secret::OperatorSecretAliasConfig {
                id: created.id,
                label: "Colliding operator alias".to_owned(),
                source: crate::connections::secret::OperatorSecretAliasSource::Environment {
                    key: "COLLISION_OPERATOR_SECRET".to_owned(),
                },
            }];
        assert!(matches!(
            ConnectionControlPlane::from_config(&config),
            Err(ConnectionControlPlaneError::LocalSecret(
                LocalSecretError::IdentifierCollision
            ))
        ));
    }

    #[test]
    fn enabled_persisted_connection_with_unknown_binding_fails_restart_closed() {
        let temporary = TemporaryLocalControlPlane::new("unknown-persisted-binding");
        let config = temporary.config();
        let store = SqliteConnectionStore::open(
            config
                .connections_sqlite_path
                .as_deref()
                .expect("managed store path should be configured"),
        )
        .expect("store should open");
        let candidate = serde_json::from_value(serde_json::json!({
            "display_name": "Billing API",
            "enabled": true,
            "kind": "http_api",
            "endpoint": {
                "base_url": "https://billing.example.test",
                "base_path": "/v1"
            },
            "authentication": {
                "type": "static_bearer",
                "secret_id": "unknown-token"
            }
        }))
        .expect("candidate should deserialize");
        let created = store
            .create(candidate, &ChangeActor::for_test("test-admin"))
            .expect("fixture should persist directly");
        drop(store);

        assert!(matches!(
            ConnectionControlPlane::from_config(&config),
            Err(ConnectionControlPlaneError::UnresolvableBindings { id, .. })
                if id == created.id.as_str()
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn enabled_mutation_resolves_material_and_rejects_wrong_local_purpose() {
        let temporary = TemporaryLocalControlPlane::new("binding-purpose");
        let control_plane = ConnectionControlPlane::from_config(&temporary.config())
            .expect("control plane should build");
        let secret = blocking_secret_mutation(|| {
            control_plane
                .local_secret_manager()
                .expect("local manager should exist")
                .create(
                    "Header-only secret",
                    ResolvedSecret::new(SecretPurpose::HeaderApiKey, b"header-canary".to_vec())
                        .expect("fixture secret should validate"),
                    &ChangeActor::for_test("test-admin"),
                )
        })
        .expect("fixture secret should create");
        let before = control_plane.runtime_snapshot();
        let mut candidate = managed_candidate();
        candidate.authentication = ConnectionAuthentication::StaticBearer {
            secret_id: Some(secret.id),
        };

        assert!(matches!(
            control_plane
                .create_managed(before.collection_etag(), candidate, &ChangeActor::for_test("test-admin"))
                .await,
            Err(ConnectionMutationError::UnresolvableBindings { fields })
                if fields == vec!["authentication.secret_id"]
        ));
        assert!(control_plane.runtime_snapshot().managed().is_empty());
        assert_eq!(
            control_plane
                .managed_store()
                .expect("store should exist")
                .count()
                .await
                .expect("count should load"),
            0
        );

        let bearer_secret = blocking_secret_mutation(|| {
            control_plane
                .local_secret_manager()
                .expect("local manager should exist")
                .create(
                    "Bearer-only secret",
                    ResolvedSecret::new(SecretPurpose::StaticBearer, b"bearer-canary".to_vec())
                        .expect("fixture secret should validate"),
                    &ChangeActor::for_test("test-admin"),
                )
        })
        .expect("fixture secret should create");
        let before = control_plane.runtime_snapshot();
        let mut candidate = managed_candidate();
        candidate
            .additional_headers
            .push(crate::connections::model::AdditionalHeader {
                header_name: "x-proxy-token".to_owned(),
                secret_id: Some(bearer_secret.id),
            });
        assert!(matches!(
            control_plane
                .create_managed(before.collection_etag(), candidate, &ChangeActor::for_test("test-admin"))
                .await,
            Err(ConnectionMutationError::UnresolvableBindings { fields })
                if fields == vec!["additional_headers.secret_id"]
        ));
        assert!(control_plane.runtime_snapshot().managed().is_empty());
    }

    #[tokio::test]
    async fn unavailable_additional_header_binding_preserves_persisted_and_runtime_state() {
        let temporary = TemporaryLocalControlPlane::new("additional-binding-unavailable");
        let mut config = temporary.config();
        let alias_id = format!("missing-additional-alias-{}", uuid::Uuid::new_v4());
        config.connection_secret_aliases =
            vec![crate::connections::secret::OperatorSecretAliasConfig {
                id: alias_id.clone(),
                label: "Unavailable proxy token".to_owned(),
                source: crate::connections::secret::OperatorSecretAliasSource::Environment {
                    key: format!("GGW_MISSING_{}", uuid::Uuid::new_v4().simple()),
                },
            }];
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let initial = control_plane.runtime_snapshot();
        let mut candidate = managed_candidate();
        candidate
            .additional_headers
            .push(crate::connections::model::AdditionalHeader {
                header_name: "x-proxy-token".to_owned(),
                secret_id: Some(alias_id),
            });

        assert!(matches!(
            control_plane
                .create_managed(
                    initial.collection_etag(),
                    candidate,
                    &ChangeActor::for_test("test-admin")
                )
                .await,
            Err(ConnectionMutationError::BindingUnavailable)
        ));
        assert!(control_plane.runtime_snapshot().managed().is_empty());
        assert_eq!(
            control_plane
                .managed_store()
                .expect("store should exist")
                .count()
                .await
                .expect("count should load"),
            0
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn in_use_additional_header_rejects_rotation_to_a_different_secret_purpose() {
        let temporary = TemporaryLocalControlPlane::new("additional-header-rotation-purpose");
        let config = temporary.config();
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let manager = control_plane
            .local_secret_manager()
            .expect("local manager should exist");
        let original = b"original-additional-header-value".to_vec();
        let secret = blocking_secret_mutation(|| {
            manager.create(
                "Access client ID",
                ResolvedSecret::new(SecretPurpose::HeaderApiKey, original.clone())
                    .expect("header secret should validate"),
                &ChangeActor::for_test("test-admin"),
            )
        })
        .expect("header secret should create");
        let before = control_plane.runtime_snapshot();
        let mut candidate = managed_candidate();
        candidate
            .additional_headers
            .push(crate::connections::model::AdditionalHeader {
                header_name: "cf-access-client-id".to_owned(),
                secret_id: Some(secret.id.clone()),
            });
        let created = control_plane
            .create_managed(
                before.collection_etag(),
                candidate,
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("additional-header Connection should activate");

        assert_eq!(
            blocking_secret_mutation(|| manager.rotate(
                &secret.id,
                ResolvedSecret::new(
                    SecretPurpose::StaticBearer,
                    b"wrong-purpose-replacement".to_vec(),
                )
                .expect("bounded replacement should construct"),
                &ChangeActor::for_test("test-admin"),
            )),
            Err(LocalSecretError::InvalidSecret)
        );
        assert_eq!(
            control_plane
                .secret_resolver()
                .resolve(&secret.id, SecretPurpose::HeaderApiKey)
                .await
                .expect("the previous header material should remain resolvable")
                .expose(),
            original
        );
        assert_eq!(
            control_plane.runtime_snapshot().managed().get(&created.id),
            Some(&created)
        );
        drop(control_plane);
        ConnectionControlPlane::from_config(&config)
            .expect("rejected rotation must leave restartable state");
    }

    #[tokio::test]
    async fn unavailable_operator_material_preserves_previous_persisted_and_runtime_state() {
        let temporary = TemporaryLocalControlPlane::new("binding-unavailable");
        let mut config = temporary.config();
        let alias_id = format!("missing-alias-{}", uuid::Uuid::new_v4());
        config.connection_secret_aliases =
            vec![crate::connections::secret::OperatorSecretAliasConfig {
                id: alias_id.clone(),
                label: "Unavailable token".to_owned(),
                source: crate::connections::secret::OperatorSecretAliasSource::Environment {
                    key: format!("GGW_MISSING_{}", uuid::Uuid::new_v4().simple()),
                },
            }];
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let initial = control_plane.runtime_snapshot();
        let mut unavailable_create = managed_candidate();
        unavailable_create.authentication = ConnectionAuthentication::StaticBearer {
            secret_id: Some(alias_id.clone()),
        };
        assert!(matches!(
            control_plane
                .create_managed(
                    initial.collection_etag(),
                    unavailable_create,
                    &ChangeActor::for_test("test-admin")
                )
                .await,
            Err(ConnectionMutationError::BindingUnavailable)
        ));
        assert!(control_plane.runtime_snapshot().managed().is_empty());
        assert_eq!(
            control_plane
                .managed_store()
                .expect("store should exist")
                .count()
                .await
                .expect("count should load"),
            0
        );
        let created = control_plane
            .create_managed(
                initial.collection_etag(),
                managed_candidate(),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("plain connection should create");
        let before = control_plane.runtime_snapshot();
        let mut replacement = created.write.clone();
        replacement.authentication = ConnectionAuthentication::StaticBearer {
            secret_id: Some(alias_id),
        };

        assert!(matches!(
            control_plane
                .replace_managed(
                    &created.id,
                    &created.etag(),
                    replacement,
                    &ChangeActor::for_test("test-admin")
                )
                .await,
            Err(ConnectionMutationError::BindingUnavailable)
        ));
        let after = control_plane.runtime_snapshot();
        assert_eq!(before.collection_etag(), after.collection_etag());
        assert_eq!(after.managed().get(&created.id), Some(&created));
        assert_eq!(
            control_plane
                .managed_store()
                .expect("store should exist")
                .get(&created.id)
                .await
                .expect("stored connection should load")
                .expect("stored connection should remain"),
            created
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn invalid_der_ca_is_rejected_before_persistence_and_publication() {
        let temporary = TemporaryLocalControlPlane::new("invalid-der-ca");
        let control_plane = ConnectionControlPlane::from_config(&temporary.config())
            .expect("control plane should build");
        let secret = blocking_secret_mutation(|| {
            control_plane
                .local_secret_manager()
                .expect("local manager should exist")
                .create(
                    "Invalid DER CA",
                    ResolvedSecret::new(
                        SecretPurpose::TlsCaBundle,
                        b"-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n"
                            .to_vec(),
                    )
                    .expect("bounded invalid-DER PEM fixture should validate"),
                    &ChangeActor::for_test("test-admin"),
                )
        })
        .expect("fixture secret should create");
        let before = control_plane.runtime_snapshot();
        let mut candidate = managed_candidate();
        candidate.tls.ca_bundle_alias = Some(secret.id);

        let result = control_plane
            .create_managed(
                before.collection_etag(),
                candidate,
                &ChangeActor::for_test("test-admin"),
            )
            .await;
        match result {
            Err(ConnectionMutationError::UnresolvableBindings { fields }) => {
                assert_eq!(fields, vec!["tls.ca_bundle_alias"]);
            }
            result => panic!("unexpected malformed TLS activation result: {result:?}"),
        }
        assert!(control_plane.runtime_snapshot().managed().is_empty());
        assert_eq!(
            control_plane
                .managed_store()
                .expect("store should exist")
                .count()
                .await
                .expect("count should load"),
            0
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn mixed_valid_and_invalid_ca_rotation_preserves_previous_material() {
        let temporary = TemporaryLocalControlPlane::new("mixed-ca-rotation");
        let config = temporary.config();
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let key = rcgen::KeyPair::generate().expect("test CA key should generate");
        let certificate = rcgen::CertificateParams::new(vec!["ca.example.test".to_owned()])
            .expect("test CA parameters should build")
            .self_signed(&key)
            .expect("test CA certificate should build");
        let valid_ca_pem = certificate.pem().into_bytes();
        let manager = control_plane
            .local_secret_manager()
            .expect("local manager should exist");
        let ca_secret = blocking_secret_mutation(|| {
            manager.create(
                "CA bundle",
                ResolvedSecret::new(SecretPurpose::TlsCaBundle, valid_ca_pem.clone())
                    .expect("valid CA secret should construct"),
                &ChangeActor::for_test("test-admin"),
            )
        })
        .expect("valid CA secret should create");
        let before = control_plane.runtime_snapshot();
        let mut candidate = managed_candidate();
        candidate.tls.ca_bundle_alias = Some(ca_secret.id.clone());
        let created = control_plane
            .create_managed(
                before.collection_etag(),
                candidate,
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("valid CA connection should activate");

        let mut mixed_bundle = valid_ca_pem.clone();
        mixed_bundle.extend_from_slice(
            b"\n-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n",
        );
        assert_eq!(
            blocking_secret_mutation(|| manager.rotate(
                &ca_secret.id,
                ResolvedSecret::new(SecretPurpose::TlsCaBundle, mixed_bundle)
                    .expect("bounded mixed CA fixture should construct"),
                &ChangeActor::for_test("test-admin"),
            )),
            Err(LocalSecretError::InvalidSecret)
        );
        assert_eq!(
            control_plane
                .secret_resolver()
                .resolve(&ca_secret.id, SecretPurpose::TlsCaBundle)
                .await
                .expect("previous CA bundle should remain resolvable")
                .expose(),
            valid_ca_pem
        );
        assert_eq!(
            control_plane.runtime_snapshot().managed().get(&created.id),
            Some(&created)
        );
        drop(control_plane);
        ConnectionControlPlane::from_config(&config)
            .expect("rejected CA rotation must leave restartable state");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn in_use_local_tls_rotation_is_preflighted_and_preserves_previous_material() {
        let temporary = TemporaryLocalControlPlane::new("tls-rotation-preflight");
        let config = temporary.config();
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let key = rcgen::KeyPair::generate().expect("test identity key should generate");
        let certificate = rcgen::CertificateParams::new(vec!["client.example.test".to_owned()])
            .expect("test identity parameters should build")
            .self_signed(&key)
            .expect("test identity certificate should build");
        let certificate_pem = certificate.pem().into_bytes();
        let private_key_pem = key.serialize_pem().into_bytes();
        let manager = control_plane
            .local_secret_manager()
            .expect("local manager should exist");
        let certificate_secret = blocking_secret_mutation(|| {
            manager.create(
                "Client certificate",
                ResolvedSecret::new(SecretPurpose::TlsCertificate, certificate_pem.clone())
                    .expect("certificate secret should validate"),
                &ChangeActor::for_test("test-admin"),
            )
        })
        .expect("certificate secret should create");
        let private_key_secret = blocking_secret_mutation(|| {
            manager.create(
                "Client private key",
                ResolvedSecret::new(SecretPurpose::TlsPrivateKey, private_key_pem.clone())
                    .expect("private-key secret should validate"),
                &ChangeActor::for_test("test-admin"),
            )
        })
        .expect("private-key secret should create");
        let before = control_plane.runtime_snapshot();
        let mut candidate = managed_candidate();
        candidate.tls.client_certificate_id = Some(certificate_secret.id.clone());
        candidate.tls.client_private_key_id = Some(private_key_secret.id.clone());
        let created = control_plane
            .create_managed(
                before.collection_etag(),
                candidate,
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("valid mTLS connection should activate");

        assert_eq!(
            blocking_secret_mutation(|| manager.rotate(
                &certificate_secret.id,
                ResolvedSecret::new(
                    SecretPurpose::TlsCertificate,
                    b"malformed-certificate-canary".to_vec(),
                )
                .expect("bounded malformed fixture should construct"),
                &ChangeActor::for_test("test-admin"),
            )),
            Err(LocalSecretError::InvalidSecret)
        );
        let mismatched_key =
            rcgen::KeyPair::generate().expect("mismatched identity key should generate");
        assert_eq!(
            blocking_secret_mutation(|| manager.rotate(
                &private_key_secret.id,
                ResolvedSecret::new(
                    SecretPurpose::TlsPrivateKey,
                    mismatched_key.serialize_pem().into_bytes(),
                )
                .expect("mismatched key fixture should construct"),
                &ChangeActor::for_test("test-admin"),
            )),
            Err(LocalSecretError::InvalidSecret)
        );

        assert_eq!(
            control_plane
                .secret_resolver()
                .resolve(&certificate_secret.id, SecretPurpose::TlsCertificate,)
                .await
                .expect("previous certificate should remain resolvable")
                .expose(),
            certificate_pem
        );
        assert_eq!(
            control_plane
                .secret_resolver()
                .resolve(&private_key_secret.id, SecretPurpose::TlsPrivateKey,)
                .await
                .expect("previous private key should remain resolvable")
                .expose(),
            private_key_pem
        );
        assert_eq!(
            control_plane.runtime_snapshot().managed().get(&created.id),
            Some(&created)
        );
        drop(control_plane);
        ConnectionControlPlane::from_config(&config)
            .expect("rejected rotations must leave restartable state");
    }

    #[test]
    fn configured_but_unavailable_persisted_binding_fails_restart_closed() {
        let temporary = TemporaryLocalControlPlane::new("unavailable-persisted-binding");
        let mut config = temporary.config();
        let alias_id = format!("missing-alias-{}", uuid::Uuid::new_v4());
        config.connection_secret_aliases =
            vec![crate::connections::secret::OperatorSecretAliasConfig {
                id: alias_id.clone(),
                label: "Unavailable token".to_owned(),
                source: crate::connections::secret::OperatorSecretAliasSource::Environment {
                    key: format!("GGW_MISSING_{}", uuid::Uuid::new_v4().simple()),
                },
            }];
        let store = SqliteConnectionStore::open(
            config
                .connections_sqlite_path
                .as_deref()
                .expect("managed store path should be configured"),
        )
        .expect("store should open");
        let mut candidate = managed_candidate();
        candidate.authentication = ConnectionAuthentication::StaticBearer {
            secret_id: Some(alias_id),
        };
        let created = store
            .create(candidate, &ChangeActor::for_test("test-admin"))
            .expect("fixture should persist directly");
        drop(store);

        assert!(matches!(
            ConnectionControlPlane::from_config(&config),
            Err(ConnectionControlPlaneError::UnresolvableBindings { id, .. })
                if id == created.id.as_str()
        ));
    }

    // Multi-threaded on purpose: the delete half has to run on a thread that
    // is not driving the runtime (`LocalSecretManager` is synchronous and
    // takes the shared lock with `blocking_lock`) while the create half is
    // awaited here, so the two really do contend for the same lock.
    #[tokio::test(flavor = "multi_thread")]
    async fn local_secret_delete_and_connection_activation_are_serialized() {
        let temporary = TemporaryLocalControlPlane::new("delete-activation-race");
        let control_plane = ConnectionControlPlane::from_config(&temporary.config())
            .expect("control plane should build");

        for iteration in 0..16 {
            let secret = blocking_secret_mutation(|| {
                control_plane
                    .local_secret_manager()
                    .expect("local manager should exist")
                    .create(
                        &format!("Race token {iteration}"),
                        ResolvedSecret::new(
                            SecretPurpose::StaticBearer,
                            format!("race-token-{iteration}").into_bytes(),
                        )
                        .expect("fixture secret should validate"),
                        &ChangeActor::for_test("test-admin"),
                    )
            })
            .expect("fixture secret should create");
            let mut candidate = managed_candidate();
            candidate.display_name = format!("Race connection {iteration}");
            candidate.authentication = ConnectionAuthentication::StaticBearer {
                secret_id: Some(secret.id.clone()),
            };
            let expected_collection_etag = control_plane
                .runtime_snapshot()
                .collection_etag()
                .to_owned();
            let barrier = Arc::new(Barrier::new(2));
            let create_control_plane = control_plane.clone();
            let delete_control_plane = control_plane.clone();
            let create_barrier = Arc::clone(&barrier);
            let delete_barrier = Arc::clone(&barrier);
            let secret_id = secret.id.clone();

            let delete = std::thread::spawn(move || {
                delete_barrier.wait();
                delete_control_plane
                    .local_secret_manager()
                    .expect("local manager should exist")
                    .delete(&secret_id, &ChangeActor::for_test("test-admin"))
            });
            create_barrier.wait();
            let create_result = create_control_plane
                .create_managed(
                    &expected_collection_etag,
                    candidate,
                    &ChangeActor::for_test("test-admin"),
                )
                .await;
            let delete_result = delete.join().expect("delete thread should not panic");

            match (create_result, delete_result) {
                (Ok(created), Err(LocalSecretError::DependencyConflict { connection_ids, .. })) => {
                    assert_eq!(connection_ids, vec![created.id.to_string()]);
                    control_plane
                        .delete_managed(
                            &created.id,
                            &created.etag(),
                            &ChangeActor::for_test("test-admin"),
                        )
                        .await
                        .expect("fixture connection should delete");
                    blocking_secret_mutation(|| {
                        control_plane
                            .local_secret_manager()
                            .expect("local manager should exist")
                            .delete(&secret.id, &ChangeActor::for_test("test-admin"))
                    })
                    .expect("fixture secret should delete after dependency removal");
                }
                (Err(ConnectionMutationError::UnresolvableBindings { .. }), Ok(())) => {
                    assert!(control_plane
                        .runtime_snapshot()
                        .managed()
                        .values()
                        .all(|record| {
                            record.write.authentication
                                != (ConnectionAuthentication::StaticBearer {
                                    secret_id: Some(secret.id.clone()),
                                })
                        }));
                }
                (create, delete) => {
                    panic!(
                        "unexpected serialized race outcome: create={create:?}, delete={delete:?}"
                    )
                }
            }
        }
    }

    fn managed_candidate() -> ConnectionWrite {
        serde_json::from_value(serde_json::json!({
            "display_name": "Billing API",
            "enabled": true,
            "kind": "http_api",
            "endpoint": {
                "base_url": "https://billing.example.test",
                "base_path": "/v1"
            },
            "authentication": {
                "type": "none"
            }
        }))
        .expect("managed candidate should deserialize")
    }

    /// The alias of an authority pseudonym key or of the evidence signing key
    /// is reserved: no Connection may bind
    /// it under any field, on create or replace, and a stored Connection that
    /// already binds it refuses startup rather than keep the key one request
    /// away from an upstream (issue #425).
    #[tokio::test]
    async fn a_connection_may_never_bind_an_authority_pseudonym_key_alias() {
        let temporary = TemporaryLocalControlPlane::new("reserved-alias");
        let bound_to = |alias: &str| {
            let mut candidate = managed_candidate();
            // Disabled, so nothing needs to resolve: the refusal must not
            // depend on whether the alias exists.
            candidate.enabled = false;
            candidate.authentication = ConnectionAuthentication::StaticBearer {
                secret_id: Some(alias.to_owned()),
            };
            candidate
        };

        // Bound before the key was configured: allowed then.
        let unreserved = ConnectionControlPlane::from_config(&temporary.config())
            .expect("control plane should build");
        let before = unreserved.runtime_snapshot();
        let stored = unreserved
            .create_managed(
                before.collection_etag(),
                bound_to("pseudonym-later"),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("an unreserved alias binds");
        drop(unreserved);

        let mut config = temporary.config();
        config.authority_events.pseudonym_key_alias = Some("pseudonym-later".to_owned());
        assert!(matches!(
            ConnectionControlPlane::from_config(&config),
            Err(ConnectionControlPlaneError::ReservedSecretAlias { ref id, field })
                if *id == stored.id.to_string() && field == "authentication.secret_id"
        ));

        // With the stored binding gone, the reserved aliases are refused on
        // every write.
        let plain = ConnectionControlPlane::from_config(&temporary.config())
            .expect("control plane should build");
        plain
            .delete_managed(
                &stored.id,
                &stored.etag(),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("the stored binding is removed");
        drop(plain);
        config.authority_events.pseudonym_key_alias = Some("pseudonym-current".to_owned());
        config.authority_events.previous_pseudonym_key_alias =
            Some("pseudonym-previous".to_owned());
        config.policy_evidence_signing_key_alias = Some("evidence-signer".to_owned());
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let initial = control_plane.runtime_snapshot();
        for alias in ["pseudonym-current", "pseudonym-previous", "evidence-signer"] {
            assert!(matches!(
                control_plane
                    .create_managed(
                        initial.collection_etag(),
                        bound_to(alias),
                        &ChangeActor::for_test("test-admin")
                    )
                    .await,
                Err(ConnectionMutationError::Store(
                    ConnectionStoreError::SecretPurposeConflict {
                        field: "authentication.secret_id"
                    }
                ))
            ));
        }
        assert!(control_plane.runtime_snapshot().managed().is_empty());

        let created = control_plane
            .create_managed(
                initial.collection_etag(),
                managed_candidate(),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("a Connection that binds nothing reserved creates");
        let mut replacement = created.write.clone();
        replacement.enabled = false;
        replacement.authentication = ConnectionAuthentication::StaticBearer {
            secret_id: Some("pseudonym-current".to_owned()),
        };
        assert!(matches!(
            control_plane
                .replace_managed(
                    &created.id,
                    &created.etag(),
                    replacement,
                    &ChangeActor::for_test("test-admin")
                )
                .await,
            Err(ConnectionMutationError::Store(
                ConnectionStoreError::SecretPurposeConflict { .. }
            ))
        ));
        assert_eq!(
            control_plane.runtime_snapshot().managed().get(&created.id),
            Some(&created)
        );
    }

    #[tokio::test]
    async fn successful_mutations_publish_one_atomic_runtime_snapshot() {
        let temporary = TemporaryLocalControlPlane::new("runtime-mutations");
        let control_plane = ConnectionControlPlane::from_config(&temporary.config())
            .expect("control plane should build");
        let initial = control_plane.runtime_snapshot();
        assert!(initial.managed().is_empty());

        let created = control_plane
            .create_managed(
                initial.collection_etag(),
                managed_candidate(),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("create should succeed");
        let after_create = control_plane.runtime_snapshot();
        assert!(
            initial.managed().is_empty(),
            "old snapshot must remain immutable"
        );
        assert_eq!(after_create.managed().get(&created.id), Some(&created));
        assert_ne!(initial.collection_etag(), after_create.collection_etag());

        assert!(matches!(
            control_plane
                .create_managed(
                    initial.collection_etag(),
                    managed_candidate(),
                    &ChangeActor::for_test("test-admin")
                )
                .await,
            Err(ConnectionMutationError::CollectionConflict { .. })
        ));
        assert_eq!(
            control_plane
                .managed_store()
                .expect("store should exist")
                .count()
                .await
                .expect("count should load"),
            1,
            "stale collection mutation must not reach storage"
        );

        let mut replacement = created.write.clone();
        replacement.display_name = "Billing API v2".to_owned();
        let replaced = control_plane
            .replace_managed(
                &created.id,
                &created.etag(),
                replacement,
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("replace should succeed");
        let after_replace = control_plane.runtime_snapshot();
        assert_eq!(after_create.managed().get(&created.id), Some(&created));
        assert_eq!(after_replace.managed().get(&created.id), Some(&replaced));

        control_plane
            .delete_managed(
                &created.id,
                &replaced.etag(),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("delete should succeed");
        let after_delete = control_plane.runtime_snapshot();
        assert!(!after_delete.managed().contains_key(&created.id));
        assert_eq!(
            control_plane
                .managed_store()
                .expect("store should exist")
                .count()
                .await
                .expect("count should load"),
            0
        );
    }

    #[tokio::test]
    async fn failed_mutation_preserves_runtime_and_persisted_state() {
        let temporary = TemporaryLocalControlPlane::new("runtime-failure");
        let control_plane = ConnectionControlPlane::from_config(&temporary.config())
            .expect("control plane should build");
        let before = control_plane.runtime_snapshot();
        let mut invalid = managed_candidate();
        invalid.endpoint.base_url = "https://billing.example.test?secret=forbidden".to_owned();

        assert!(matches!(
            control_plane
                .create_managed(
                    before.collection_etag(),
                    invalid,
                    &ChangeActor::for_test("test-admin")
                )
                .await,
            Err(ConnectionMutationError::Store(
                ConnectionStoreError::Validation { .. }
            ))
        ));
        let after = control_plane.runtime_snapshot();
        assert!(after.managed().is_empty());
        assert_eq!(before.collection_etag(), after.collection_etag());
        assert_eq!(
            control_plane
                .managed_store()
                .expect("store should exist")
                .count()
                .await
                .expect("count should load"),
            0
        );
    }

    // Multi-threaded on purpose: the two creates have to contend for the
    // mutation lock at the same instant, not merely interleave at await
    // points on one thread.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_creates_with_one_collection_etag_have_exactly_one_winner() {
        let temporary = TemporaryLocalControlPlane::new("runtime-one-winner");
        let control_plane = Arc::new(
            ConnectionControlPlane::from_config(&temporary.config())
                .expect("control plane should build"),
        );
        let expected = control_plane
            .runtime_snapshot()
            .collection_etag()
            .to_owned();
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let mut workers = Vec::new();
        for index in 0..2 {
            let control_plane = Arc::clone(&control_plane);
            let barrier = Arc::clone(&barrier);
            let expected = expected.clone();
            workers.push(tokio::spawn(async move {
                let mut candidate = managed_candidate();
                candidate.display_name = format!("Concurrent API {index}");
                barrier.wait().await;
                control_plane
                    .create_managed(&expected, candidate, &ChangeActor::for_test("test-admin"))
                    .await
            }));
        }
        barrier.wait().await;
        let mut results = Vec::new();
        for worker in workers {
            results.push(worker.await.expect("worker should join"));
        }
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| {
                    matches!(
                        result,
                        Err(ConnectionMutationError::CollectionConflict { .. })
                    )
                })
                .count(),
            1
        );
        assert_eq!(control_plane.runtime_snapshot().managed().len(), 1);
        assert_eq!(
            control_plane
                .managed_store()
                .expect("store should exist")
                .count()
                .await
                .expect("count should load"),
            1
        );
    }

    /// A configuration whose operator aliases name caller-assertion key files
    /// written into the temporary root, as an operator would mount them.
    fn with_assertion_keys(
        temporary: &TemporaryLocalControlPlane,
        keys: &[(&str, &str)],
    ) -> Config {
        let mut config = temporary.config();
        for (alias, pem) in keys {
            write_assertion_key(temporary, alias, pem);
            config.connection_secret_aliases.push(
                crate::connections::secret::OperatorSecretAliasConfig {
                    id: (*alias).to_owned(),
                    label: format!("Assertion key {alias}"),
                    source: crate::connections::secret::OperatorSecretAliasSource::File {
                        key: (*alias).to_owned(),
                    },
                },
            );
        }
        config
    }

    fn write_assertion_key(temporary: &TemporaryLocalControlPlane, alias: &str, pem: &str) {
        let path = temporary.root.join(alias);
        fs::write(&path, pem).expect("assertion key should write");
        set_file_permissions(&path, 0o600);
    }

    /// Generated per test: no private key material belongs in this tree.
    fn es256_pem() -> String {
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("P-256 key generates")
            .serialize_pem()
    }

    fn attested_candidate(
        signing_key_id: &str,
        kid: &str,
        algorithm: &str,
        published_keys: serde_json::Value,
    ) -> ConnectionWrite {
        serde_json::from_value(serde_json::json!({
            "display_name": "Attested API",
            "enabled": true,
            "kind": "http_api",
            "endpoint": {
                "base_url": "https://billing.example.test",
                "base_path": "/v1"
            },
            "authentication": { "type": "none" },
            "caller_assertion": {
                "signing_key_id": signing_key_id,
                "kid": kid,
                "algorithm": algorithm,
                "issuer": "https://gateway.example.test",
                "audience": "https://billing.example.test",
                "token_type": "at+jwt",
                "header_name": "x-caller-assertion",
                "lifetime_seconds": 60,
                "published_keys": published_keys
            }
        }))
        .expect("attested candidate should deserialize")
    }

    fn published_kids(document: &JwksDocument) -> Vec<String> {
        let body: serde_json::Value =
            serde_json::from_str(document.body()).expect("the JWKS is JSON");
        body["keys"]
            .as_array()
            .expect("the JWKS has a key array")
            .iter()
            .map(|key| key["kid"].as_str().expect("every key has a kid").to_owned())
            .collect()
    }

    #[tokio::test]
    async fn an_assertion_key_of_the_wrong_algorithm_is_refused_at_create_with_a_safe_code() {
        let temporary = TemporaryLocalControlPlane::new("assertion-mismatch");
        let signing = es256_pem();
        let next = es256_pem();
        let control_plane = ConnectionControlPlane::from_config(&with_assertion_keys(
            &temporary,
            &[("assertion-key", &signing), ("assertion-key-next", &next)],
        ))
        .expect("control plane should build");
        let before = control_plane.runtime_snapshot();

        // A P-256 key configured as RS256 is the operator's mistake, and the
        // diagnostic names it as one, against the field, and nothing else.
        let Err(error) = control_plane
            .create_managed(
                before.collection_etag(),
                attested_candidate("assertion-key", "gw-1", "rs256", serde_json::json!([])),
                &ChangeActor::for_test("test-admin"),
            )
            .await
        else {
            panic!("an ES256 key configured as RS256 must be refused");
        };
        assert!(
            matches!(
                error,
                ConnectionMutationError::CallerAssertionKeyRejected {
                    field: "caller_assertion.signing_key_id",
                    code: "algorithm_mismatch",
                }
            ),
            "{error:?}"
        );
        let rendered = format!("{error} {error:?}");
        for line in signing.lines().filter(|line| !line.starts_with("-----")) {
            assert!(!rendered.contains(line), "the refusal leaked key material");
        }

        // A published-only key is held to the same rule as the signing key.
        let Err(error) = control_plane
            .create_managed(
                before.collection_etag(),
                attested_candidate(
                    "assertion-key",
                    "gw-1",
                    "es256",
                    serde_json::json!([
                        { "signing_key_id": "assertion-key-next", "kid": "gw-2", "algorithm": "rs256" }
                    ]),
                ),
                &ChangeActor::for_test("test-admin"),
            )
            .await
        else {
            panic!("a published key of the wrong algorithm must be refused");
        };
        assert!(
            matches!(
                error,
                ConnectionMutationError::CallerAssertionKeyRejected {
                    field: "caller_assertion.published_keys.signing_key_id",
                    code: "algorithm_mismatch",
                }
            ),
            "{error:?}"
        );
        assert!(control_plane.runtime_snapshot().managed().is_empty());

        // The same keys under their own algorithm are accepted.
        control_plane
            .create_managed(
                before.collection_etag(),
                attested_candidate(
                    "assertion-key",
                    "gw-1",
                    "es256",
                    serde_json::json!([
                        { "signing_key_id": "assertion-key-next", "kid": "gw-2", "algorithm": "es256" }
                    ]),
                ),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("keys matching their algorithm should be accepted");
    }

    #[tokio::test]
    async fn the_jwks_publishes_every_enabled_connection_s_keys_and_follows_changes() {
        let temporary = TemporaryLocalControlPlane::new("assertion-jwks");
        let config = with_assertion_keys(
            &temporary,
            &[
                ("key-a", &es256_pem()),
                ("key-a-next", &es256_pem()),
                ("key-b", &es256_pem()),
            ],
        );
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let empty = control_plane
            .caller_assertion_jwks()
            .await
            .expect("an empty set is still a set");
        assert_eq!(empty.body(), r#"{"keys":[]}"#);

        let snapshot = control_plane.runtime_snapshot();
        let attested = control_plane
            .create_managed(
                snapshot.collection_etag(),
                attested_candidate(
                    "key-a",
                    "gw-a",
                    "es256",
                    serde_json::json!([
                        { "signing_key_id": "key-a-next", "kid": "gw-a-next", "algorithm": "es256" }
                    ]),
                ),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("attested Connection should create");
        let snapshot = control_plane.runtime_snapshot();
        let mut disabled = attested_candidate("key-b", "gw-b", "es256", serde_json::json!([]));
        disabled.enabled = false;
        control_plane
            .create_managed(
                snapshot.collection_etag(),
                disabled,
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("disabled attested Connection should create");

        // The signing key and the next key of the enabled Connection, and
        // nothing of the disabled one.
        let published = control_plane
            .caller_assertion_jwks()
            .await
            .expect("keys should publish");
        assert_eq!(published_kids(&published), vec!["gw-a", "gw-a-next"]);
        assert!(!published.body().contains("\"d\""));
        // Served from the cache while nothing changed.
        let again = control_plane
            .caller_assertion_jwks()
            .await
            .expect("keys should publish");
        assert!(Arc::ptr_eq(&published, &again));

        // Disabling the Connection withdraws its keys at the next fetch.
        let mut withdrawn = attested.write.clone();
        withdrawn.enabled = false;
        control_plane
            .replace_managed(
                &attested.id,
                &attested.etag(),
                withdrawn,
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("disabling should save");
        let after = control_plane
            .caller_assertion_jwks()
            .await
            .expect("an empty set is still a set");
        assert_eq!(after.key_count(), 0);
        assert_ne!(after.etag(), published.etag());
    }

    fn key_problem(field: &'static str, code: &'static str) -> Option<CallerAssertionKeyProblem> {
        Some(CallerAssertionKeyProblem { field, code })
    }

    /// Ends the current set's refresh interval, so the next fetch rebuilds it
    /// exactly as it would once the interval had passed.
    fn expire_built_jwks(control_plane: &ConnectionControlPlane) {
        assert!(
            control_plane.caller_assertion_keys.last_built().is_some(),
            "a set should have been built"
        );
        control_plane.expire_caller_assertion_jwks();
    }

    /// The verdict a manual tool call on `id` gets from caller-assertion
    /// admission, which runs before any egress or credential read. Every
    /// other lane refuses an attested Connection outright, which this checks
    /// first.
    async fn tool_call_admission(
        control_plane: &ConnectionControlPlane,
        id: &ConnectionId,
    ) -> Result<(), crate::connections::caller_assertion::CallerAssertionError> {
        let egress = crate::egress::EgressConfig::default();
        let client = Arc::new(
            crate::egress::EgressClient::new(egress.clone()).expect("egress client should build"),
        );
        let runtime = crate::connections::http::ConnectionHttpRuntime::new(
            control_plane.clone(),
            egress,
            client,
        );
        assert_eq!(
            runtime.target(id.as_str(), "/charges").err(),
            Some(crate::connections::http::ConnectionHttpError::CallerAssertionNotEnforced)
        );
        let target = runtime
            .tool_call_target(id.as_str(), "/charges")
            .expect("a valid attested Connection serves tool calls");
        let caller = crate::connections::caller_assertion::AttestedCaller::from_principal(
            &crate::auth::Principal {
                user_id: "alice".to_owned(),
                issuer: Some("https://idp.example.test".to_owned()),
                email: None,
                org_id: None,
                roles: Vec::new(),
                session_id: "session-alice".to_owned(),
                auth_method: crate::auth::AuthMethod::Bearer,
                scopes: None,
                verified_claims: Vec::new(),
            },
        )
        .expect("a provider-vouched principal is attestable");
        runtime.admit_caller_assertion(&target, Some(&caller)).await
    }

    #[tokio::test]
    async fn a_stored_assertion_key_that_cannot_be_used_degrades_only_its_connection() {
        // #556 stored an enabled Connection's caller assertion whatever its
        // alias held. A gateway upgraded over such a document, or one whose
        // key went bad after it was saved, must keep starting: only that
        // Connection's keys leave the JWKS, and its tool calls are refused.
        let temporary = TemporaryLocalControlPlane::new("assertion-stored-degraded");
        let config = with_assertion_keys(
            &temporary,
            &[
                ("key-a", &es256_pem()),
                ("key-b", &es256_pem()),
                ("key-c", &es256_pem()),
            ],
        );
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let mut created = Vec::new();
        for (alias, kid) in [("key-a", "gw-a"), ("key-b", "gw-b"), ("key-c", "gw-c")] {
            let snapshot = control_plane.runtime_snapshot();
            created.push(
                control_plane
                    .create_managed(
                        snapshot.collection_etag(),
                        attested_candidate(alias, kid, "es256", serde_json::json!([])),
                        &ChangeActor::for_test("test-admin"),
                    )
                    .await
                    .expect("attested Connection should create"),
            );
        }
        drop(control_plane);

        // Something that is not a key now sits behind key-b, and key-c is not
        // configured at all, as an upgrade finds a placeholder alias.
        write_assertion_key(&temporary, "key-b", "not a key");
        let mut upgraded = config.clone();
        upgraded
            .connection_secret_aliases
            .retain(|alias| alias.id != "key-c");
        let restarted = ConnectionControlPlane::from_config(&upgraded)
            .expect("an unusable caller-assertion key must not stop the gateway starting");
        let snapshot = restarted.runtime_snapshot();
        let stored = |index: usize| {
            snapshot
                .managed()
                .get(&created[index].id)
                .expect("every stored Connection should load")
                .clone()
        };
        assert_eq!(restarted.caller_assertion_key_problem(&stored(0)), None);
        assert_eq!(
            restarted.caller_assertion_key_problem(&stored(1)),
            key_problem("caller_assertion.signing_key_id", "invalid_signing_key")
        );
        assert_eq!(
            restarted.caller_assertion_key_problem(&stored(2)),
            key_problem("caller_assertion.signing_key_id", "unresolvable_binding")
        );

        // Only the healthy Connection's key is published, and only its tool
        // calls are admitted: the others would be signed with keys no
        // verifier that fetched this set holds.
        let published = restarted
            .caller_assertion_jwks()
            .await
            .expect("the healthy key should publish");
        assert_eq!(published_kids(&published), vec!["gw-a"]);
        assert_eq!(
            tool_call_admission(&restarted, &created[0].id).await,
            Ok(())
        );
        for record in &created[1..] {
            assert_eq!(
                tool_call_admission(&restarted, &record.id).await,
                Err(crate::connections::caller_assertion::CallerAssertionError::KeyNotPublished)
            );
        }

        // A save is still held to the write-time rule, with the same safe code.
        let degraded = stored(1);
        let Err(error) = restarted
            .replace_managed(
                &degraded.id,
                &degraded.etag(),
                degraded.write.clone(),
                &ChangeActor::for_test("test-admin"),
            )
            .await
        else {
            panic!("a save must not admit a key that cannot be used");
        };
        assert!(
            matches!(
                error,
                ConnectionMutationError::CallerAssertionKeyRejected {
                    field: "caller_assertion.signing_key_id",
                    code: "invalid_signing_key",
                }
            ),
            "{error:?}"
        );

        // Putting a key back and saving publishes it at the next fetch.
        write_assertion_key(&temporary, "key-b", &es256_pem());
        let fixed = restarted
            .replace_managed(
                &degraded.id,
                &degraded.etag(),
                degraded.write.clone(),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("a save with a usable key should succeed");
        assert_eq!(restarted.caller_assertion_key_problem(&fixed), None);
        let published = restarted
            .caller_assertion_jwks()
            .await
            .expect("the repaired key should publish");
        assert_eq!(published_kids(&published), vec!["gw-a", "gw-b"]);
        assert_eq!(tool_call_admission(&restarted, &fixed.id).await, Ok(()));

        // Disabling a degraded Connection needs no key, and withdraws its
        // diagnostic with its keys.
        let placeholder = stored(2);
        let mut disabled = placeholder.write.clone();
        disabled.enabled = false;
        let disabled = restarted
            .replace_managed(
                &placeholder.id,
                &placeholder.etag(),
                disabled,
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("disabling a degraded Connection should save");
        assert_eq!(restarted.caller_assertion_key_problem(&disabled), None);
    }

    #[tokio::test]
    async fn a_key_that_stops_loading_leaves_only_its_connection_out_until_it_loads_again() {
        let temporary = TemporaryLocalControlPlane::new("assertion-jwks-key-lost");
        let key_b = es256_pem();
        let config = with_assertion_keys(&temporary, &[("key-a", &es256_pem()), ("key-b", &key_b)]);
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let mut created = Vec::new();
        for (alias, kid) in [("key-a", "gw-a"), ("key-b", "gw-b")] {
            let snapshot = control_plane.runtime_snapshot();
            created.push(
                control_plane
                    .create_managed(
                        snapshot.collection_etag(),
                        attested_candidate(alias, kid, "es256", serde_json::json!([])),
                        &ChangeActor::for_test("test-admin"),
                    )
                    .await
                    .expect("attested Connection should create"),
            );
        }
        let complete = control_plane
            .caller_assertion_jwks()
            .await
            .expect("both keys should publish");
        assert_eq!(published_kids(&complete), vec!["gw-a", "gw-b"]);

        // key-b's file disappears. The next refresh publishes key-a alone and
        // says why key-b is missing, rather than withholding every key.
        fs::remove_file(temporary.root.join("key-b")).expect("the key file should disappear");
        expire_built_jwks(&control_plane);
        let partial = control_plane
            .caller_assertion_jwks()
            .await
            .expect("the readable key should still publish");
        assert_eq!(published_kids(&partial), vec!["gw-a"]);
        assert_eq!(
            control_plane.caller_assertion_key_problem(&created[1]),
            key_problem("caller_assertion.signing_key_id", "binding_unavailable")
        );
        assert_eq!(
            control_plane.caller_assertion_key_problem(&created[0]),
            None
        );
        // A set that left a Connection out is read again sooner, so the key
        // returns soon after it can be read; until then the set is cached,
        // so a fetch cannot make the gateway ask its provider on every call.
        let built = control_plane
            .caller_assertion_keys
            .last_built()
            .expect("the partial set should be cached");
        assert_eq!(built.serve_for, JWKS_RETRY_INTERVAL);
        let again = control_plane
            .caller_assertion_jwks()
            .await
            .expect("the cached set should serve");
        assert!(Arc::ptr_eq(&again, &partial));
        // Tool calls follow the published set: key-b's would be signed with a
        // key no verifier that fetched it holds.
        assert_eq!(
            tool_call_admission(&control_plane, &created[0].id).await,
            Ok(())
        );
        assert_eq!(
            tool_call_admission(&control_plane, &created[1].id).await,
            Err(crate::connections::caller_assertion::CallerAssertionError::KeyNotPublished)
        );

        // The key comes back. Within the retry interval a call reads nothing
        // and is still refused, so calls cannot make the gateway ask its
        // provider more often than fetches can.
        write_assertion_key(&temporary, "key-b", &key_b);
        assert_eq!(
            tool_call_admission(&control_plane, &created[1].id).await,
            Err(crate::connections::caller_assertion::CallerAssertionError::KeyNotPublished)
        );
        assert!(Arc::ptr_eq(
            &control_plane
                .caller_assertion_jwks()
                .await
                .expect("the cached set should serve"),
            &partial
        ));
        // Once it has passed, the call itself reads the keys again, publishes
        // key-b and is admitted, without waiting for a verifier to fetch.
        expire_built_jwks(&control_plane);
        assert_eq!(
            tool_call_admission(&control_plane, &created[1].id).await,
            Ok(())
        );
        let restored = control_plane
            .caller_assertion_jwks()
            .await
            .expect("both keys should publish again");
        assert_eq!(published_kids(&restored), vec!["gw-a", "gw-b"]);
        assert_eq!(restored.etag(), complete.etag());
        assert_eq!(
            control_plane.caller_assertion_key_problem(&created[1]),
            None
        );
        assert_eq!(
            control_plane
                .caller_assertion_keys
                .last_built()
                .expect("the complete set should be cached")
                .serve_for,
            JWKS_REFRESH_INTERVAL
        );
    }

    #[tokio::test]
    async fn a_reconcile_degrades_a_record_whose_assertion_key_cannot_be_used() {
        let temporary = TemporaryLocalControlPlane::new("assertion-reconcile");
        let config = with_assertion_keys(&temporary, &[("key-a", &es256_pem())]);
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let snapshot = control_plane.runtime_snapshot();
        let created = control_plane
            .create_managed(
                snapshot.collection_etag(),
                attested_candidate("key-a", "gw-a", "es256", serde_json::json!([])),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("attested Connection should create");

        // The authority now holds a revision another replica wrote, naming an
        // alias this replica does not configure.
        let mut foreign = created.clone();
        if let Some(assertion) = foreign.write.caller_assertion.as_mut() {
            assertion.signing_key_id = "key-elsewhere".to_owned();
        }
        control_plane
            .publish_authoritative_records(vec![foreign.clone()])
            .await
            .expect("a caller-assertion key this replica cannot use must not fail the reconcile");
        assert_eq!(
            control_plane.caller_assertion_key_problem(&foreign),
            key_problem("caller_assertion.signing_key_id", "unresolvable_binding")
        );
        assert_eq!(
            control_plane
                .caller_assertion_jwks()
                .await
                .expect("the set should build")
                .key_count(),
            0
        );
        assert_eq!(
            tool_call_admission(&control_plane, &foreign.id).await,
            Err(crate::connections::caller_assertion::CallerAssertionError::KeyNotPublished)
        );

        // A credential this replica cannot resolve still fails the reconcile
        // closed, exactly as before.
        let mut unresolvable = created.clone();
        unresolvable.write.caller_assertion = None;
        unresolvable.write.authentication = ConnectionAuthentication::StaticBearer {
            secret_id: Some("bearer-elsewhere".to_owned()),
        };
        assert!(matches!(
            control_plane
                .publish_authoritative_records(vec![unresolvable])
                .await,
            Err(ConnectionMutationError::UnresolvableBindings { .. })
        ));

        // Once the record names a key this replica holds again, the next
        // reconcile clears the diagnostic and the key is published.
        control_plane
            .publish_authoritative_records(vec![created.clone()])
            .await
            .expect("the original record should reconcile");
        assert_eq!(control_plane.caller_assertion_key_problem(&created), None);
        let published = control_plane
            .caller_assertion_jwks()
            .await
            .expect("the key should publish");
        assert_eq!(published_kids(&published), vec!["gw-a"]);
    }

    #[tokio::test]
    async fn connections_that_publish_one_kid_for_different_keys_are_both_left_out() {
        // The write path refuses this, but two replicas can each admit one
        // side of it, and a document stored before that check was never held
        // to it.
        let temporary = TemporaryLocalControlPlane::new("assertion-kid-clash");
        let config = with_assertion_keys(
            &temporary,
            &[
                ("key-a", &es256_pem()),
                ("key-a-next", &es256_pem()),
                ("key-b", &es256_pem()),
                ("key-c", &es256_pem()),
            ],
        );
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let mut created = Vec::new();
        for (candidate, enabled) in [
            (
                attested_candidate(
                    "key-a",
                    "gw-shared",
                    "es256",
                    serde_json::json!([
                        { "signing_key_id": "key-a-next", "kid": "gw-a-next", "algorithm": "es256" }
                    ]),
                ),
                true,
            ),
            (
                attested_candidate("key-b", "gw-shared", "es256", serde_json::json!([])),
                false,
            ),
            (
                attested_candidate("key-c", "gw-c", "es256", serde_json::json!([])),
                true,
            ),
        ] {
            let mut candidate = candidate;
            candidate.enabled = enabled;
            let snapshot = control_plane.runtime_snapshot();
            created.push(
                control_plane
                    .create_managed(
                        snapshot.collection_etag(),
                        candidate,
                        &ChangeActor::for_test("test-admin"),
                    )
                    .await
                    .expect("each Connection should create"),
            );
        }
        let mut clashing = created[1].clone();
        clashing.write.enabled = true;
        control_plane
            .publish_authoritative_records(vec![
                created[0].clone(),
                clashing.clone(),
                created[2].clone(),
            ])
            .await
            .expect("the clash should reconcile");

        // Neither Connection publishes anything, not even the first one's
        // unambiguous next key: a Connection publishes all its keys or none.
        let published = control_plane
            .caller_assertion_jwks()
            .await
            .expect("the unambiguous Connection should publish");
        assert_eq!(published_kids(&published), vec!["gw-c"]);
        for record in [&created[0], &clashing] {
            assert_eq!(
                control_plane.caller_assertion_key_problem(record),
                key_problem("caller_assertion.kid", "duplicate_kid")
            );
        }
        assert_eq!(
            control_plane.caller_assertion_key_problem(&created[2]),
            None
        );
    }

    /// Network provider serving one key, or the same key under several
    /// aliases, that counts every read and holds each read until the test
    /// releases it.
    ///
    /// The material is taken when a read starts, not when it is released, so
    /// a read held across a change of material answers with what the alias
    /// held before -- a provider read that was in flight while the key was
    /// replaced.
    struct GatedKeyProvider {
        alias_ids: Vec<String>,
        pem: Mutex<String>,
        /// Aliases whose reads, once released, fail as an unreachable
        /// provider would.
        unavailable: Mutex<BTreeSet<String>>,
        reads: std::sync::atomic::AtomicUsize,
        gate: Semaphore,
    }

    impl GatedKeyProvider {
        fn new(alias_id: &str, pem: String) -> Self {
            Self::serving(&[alias_id], pem)
        }

        /// One provider for every alias in `alias_ids`, each holding `pem`
        /// and each read held at the same gate.
        fn serving(alias_ids: &[&str], pem: String) -> Self {
            Self {
                alias_ids: alias_ids.iter().map(|alias| (*alias).to_owned()).collect(),
                pem: Mutex::new(pem),
                unavailable: Mutex::new(BTreeSet::new()),
                reads: std::sync::atomic::AtomicUsize::new(0),
                gate: Semaphore::new(0),
            }
        }

        fn reads(&self) -> usize {
            self.reads.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn release_one(&self) {
            self.gate.add_permits(1);
        }

        fn replace_material(&self, pem: String) {
            *self.pem.lock().expect("gated material lock") = pem;
        }

        fn make_unavailable(&self, alias_id: &str) {
            self.unavailable
                .lock()
                .expect("gated unavailable lock")
                .insert(alias_id.to_owned());
        }

        async fn wait_for_reads(&self, reads: usize) {
            let deadline = Instant::now() + Duration::from_secs(5);
            while self.reads() < reads {
                assert!(
                    Instant::now() < deadline,
                    "the build should reach the provider"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }

    #[async_trait]
    impl SecretResolver for GatedKeyProvider {
        async fn resolve(
            &self,
            alias_id: &str,
            purpose: SecretPurpose,
        ) -> Result<ResolvedSecret, SecretResolveError> {
            let material = self.pem.lock().expect("gated material lock").clone();
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.gate
                .acquire()
                .await
                .map_err(|_| {
                    SecretResolveError::new(alias_id, SecretResolveErrorKind::ProviderFailure)
                })?
                .forget();
            if !self.contains_alias(alias_id) {
                return Err(SecretResolveError::new(
                    alias_id,
                    SecretResolveErrorKind::UnknownAlias,
                ));
            }
            if self
                .unavailable
                .lock()
                .expect("gated unavailable lock")
                .contains(alias_id)
            {
                return Err(SecretResolveError::new(
                    alias_id,
                    SecretResolveErrorKind::ProviderFailure,
                ));
            }
            ResolvedSecret::new(purpose, material.into_bytes()).map_err(|_| {
                SecretResolveError::new(alias_id, SecretResolveErrorKind::InvalidMaterial)
            })
        }

        fn contains_alias(&self, alias_id: &str) -> bool {
            self.alias_ids.iter().any(|served| served == alias_id)
        }

        fn aliases(&self) -> Vec<SecretAliasMetadata> {
            self.alias_ids
                .iter()
                .map(|alias_id| network_alias_metadata(alias_id))
                .collect()
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_fetch_during_a_rebuild_serves_the_set_it_has_and_each_alias_is_read_once() {
        let temporary = TemporaryLocalControlPlane::new("assertion-jwks-rebuild");
        let mut config = temporary.config();
        config.connection_vault_provider = vault_config_declaring("gated-key");
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let provider = Arc::new(GatedKeyProvider::new("gated-key", es256_pem()));
        control_plane.install_network_secret_providers(vec![
            Arc::clone(&provider) as Arc<dyn SecretResolver>
        ]);
        // Two Connections share one key: it is published once and read once.
        for _ in 0..2 {
            let snapshot = control_plane.runtime_snapshot();
            control_plane
                .create_managed(
                    snapshot.collection_etag(),
                    attested_candidate("gated-key", "gw-shared", "es256", serde_json::json!([])),
                    &ChangeActor::for_test("test-admin"),
                )
                .await
                .expect("attested Connection should create");
        }
        assert_eq!(provider.reads(), 0, "saving must not read a deferred key");
        provider.release_one();
        let first = control_plane
            .caller_assertion_jwks()
            .await
            .expect("the shared key should publish");
        assert_eq!(published_kids(&first), vec!["gw-shared"]);
        assert_eq!(provider.reads(), 1);

        // The refresh interval ends, and the next read is held.
        expire_built_jwks(&control_plane);
        let rebuilding = {
            let control_plane = control_plane.clone();
            tokio::spawn(async move { control_plane.caller_assertion_jwks().await })
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while provider.reads() < 2 {
            assert!(
                Instant::now() < deadline,
                "the rebuild should reach the provider"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // A fetch meanwhile is answered from the set this replica has for
        // the same keys, not held on the provider.
        let meanwhile = tokio::time::timeout(
            Duration::from_secs(1),
            control_plane.caller_assertion_jwks(),
        )
        .await
        .expect("a fetch during a rebuild must not wait for it")
        .expect("the previous set should serve");
        assert!(Arc::ptr_eq(&meanwhile, &first));

        provider.release_one();
        let rebuilt = rebuilding
            .await
            .expect("the rebuild task should finish")
            .expect("the rebuild should publish");
        assert!(!Arc::ptr_eq(&rebuilt, &first));
        assert_eq!(rebuilt.etag(), first.etag());
        assert_eq!(provider.reads(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_build_that_read_a_key_before_a_save_repaired_it_is_not_cached() {
        let temporary = TemporaryLocalControlPlane::new("assertion-jwks-repair-race");
        let mut config = temporary.config();
        config.connection_vault_provider = vault_config_declaring("gated-key");
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        // The alias starts out holding something that is not a key at all.
        let provider = Arc::new(GatedKeyProvider::new(
            "gated-key",
            "not a private key".to_owned(),
        ));
        control_plane.install_network_secret_providers(vec![
            Arc::clone(&provider) as Arc<dyn SecretResolver>
        ]);
        let snapshot = control_plane.runtime_snapshot();
        let created = control_plane
            .create_managed(
                snapshot.collection_etag(),
                attested_candidate("gated-key", "gw-repaired", "es256", serde_json::json!([])),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("a deferred key is not read on save");
        provider.release_one();
        let broken = control_plane
            .caller_assertion_jwks()
            .await
            .expect("the set builds without the broken key");
        assert_eq!(broken.key_count(), 0);
        assert_eq!(
            control_plane.caller_assertion_key_problem(&created),
            key_problem("caller_assertion.signing_key_id", "invalid_signing_key")
        );

        // A rebuild reads the alias while it still holds the broken material,
        // and its answer is held.
        expire_built_jwks(&control_plane);
        let rebuilding = {
            let control_plane = control_plane.clone();
            tokio::spawn(async move { control_plane.caller_assertion_jwks().await })
        };
        provider.wait_for_reads(2).await;

        // Meanwhile the operator repairs the key and saves the Connection,
        // which loads the key and forgets the old verdict. The alias, `kid`
        // and algorithm are unchanged, so only the save itself can tell the
        // in-flight build that what it read is out of date.
        provider.replace_material(es256_pem());
        let saved = control_plane
            .replace_managed(
                &created.id,
                &created.etag(),
                created.write.clone(),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("the repaired Connection should save");
        assert_eq!(control_plane.caller_assertion_key_problem(&saved), None);

        // The held read now answers with the broken material. The fetch that
        // started before the save must not cache that, nor put the problem
        // back: it builds again and serves the repaired key.
        provider.release_one();
        provider.release_one();
        let rebuilt = rebuilding
            .await
            .expect("the rebuild task should finish")
            .expect("the repaired key should publish");
        assert_eq!(published_kids(&rebuilt), vec!["gw-repaired"]);
        assert_eq!(provider.reads(), 3, "the stale build is repeated once");
        assert_eq!(control_plane.caller_assertion_key_problem(&saved), None);
        let cached = control_plane
            .caller_assertion_jwks()
            .await
            .expect("the repaired set should be cached");
        assert!(Arc::ptr_eq(&cached, &rebuilt));
        assert_eq!(provider.reads(), 3);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_save_another_replica_made_voids_a_build_in_flight_like_a_local_one() {
        let temporary = TemporaryLocalControlPlane::new("assertion-jwks-reconcile-race");
        let mut config = temporary.config();
        config.connection_vault_provider = vault_config_declaring("gated-key");
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let provider = Arc::new(GatedKeyProvider::new(
            "gated-key",
            "not a private key".to_owned(),
        ));
        control_plane.install_network_secret_providers(vec![
            Arc::clone(&provider) as Arc<dyn SecretResolver>
        ]);
        let snapshot = control_plane.runtime_snapshot();
        let created = control_plane
            .create_managed(
                snapshot.collection_etag(),
                attested_candidate("gated-key", "gw-remote", "es256", serde_json::json!([])),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("a deferred key is not read on save");
        provider.release_one();
        assert_eq!(
            control_plane
                .caller_assertion_jwks()
                .await
                .expect("the set builds without the broken key")
                .key_count(),
            0
        );

        expire_built_jwks(&control_plane);
        let rebuilding = {
            let control_plane = control_plane.clone();
            tokio::spawn(async move { control_plane.caller_assertion_jwks().await })
        };
        provider.wait_for_reads(2).await;

        // The repair is saved on another replica; this one learns of it from
        // the authority, as a new revision of the same record.
        provider.replace_material(es256_pem());
        let mut repaired = created.clone();
        repaired.revisions.connection += 1;
        control_plane
            .publish_authoritative_records(vec![repaired])
            .await
            .expect("the repaired record should reconcile");

        provider.release_one();
        provider.release_one();
        let rebuilt = rebuilding
            .await
            .expect("the rebuild task should finish")
            .expect("the repaired key should publish");
        assert_eq!(published_kids(&rebuilt), vec!["gw-remote"]);
        assert_eq!(provider.reads(), 3, "the stale build is repeated once");

        // A reconcile that changes no attested record leaves the cache alone.
        let current = control_plane
            .runtime_snapshot()
            .managed()
            .values()
            .cloned()
            .collect::<Vec<_>>();
        control_plane
            .publish_authoritative_records(current)
            .await
            .expect("an unchanged reconcile should succeed");
        let cached = control_plane
            .caller_assertion_jwks()
            .await
            .expect("the repaired set is still cached");
        assert!(Arc::ptr_eq(&cached, &rebuilt));
        assert_eq!(provider.reads(), 3);
    }

    /// One attested Connection whose key sits behind a network provider,
    /// with a first set built from what the alias holds, `pem`.
    async fn overlap_fixture(
        name: &str,
        pem: String,
    ) -> (
        TemporaryLocalControlPlane,
        ConnectionControlPlane,
        Arc<GatedKeyProvider>,
        StoredConnection,
    ) {
        let temporary = TemporaryLocalControlPlane::new(name);
        let mut config = temporary.config();
        config.connection_vault_provider = vault_config_declaring("gated-key");
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let provider = Arc::new(GatedKeyProvider::new("gated-key", pem));
        control_plane.install_network_secret_providers(vec![
            Arc::clone(&provider) as Arc<dyn SecretResolver>
        ]);
        let snapshot = control_plane.runtime_snapshot();
        let created = control_plane
            .create_managed(
                snapshot.collection_etag(),
                attested_candidate("gated-key", "gw-overlap", "es256", serde_json::json!([])),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("a deferred key is not read on save");
        provider.release_one();
        control_plane
            .caller_assertion_jwks()
            .await
            .expect("the first set should build");
        (temporary, control_plane, provider, created)
    }

    /// Runs a JWKS build to completion at the start of the next reconcile's
    /// install, after its checks: a fetch that rebuilt the set while the
    /// reconcile was running them.
    fn build_during_next_reconcile(
        control_plane: &ConnectionControlPlane,
        provider: &Arc<GatedKeyProvider>,
    ) {
        let handle = tokio::runtime::Handle::current();
        let building = control_plane.clone();
        let provider = Arc::clone(provider);
        control_plane
            .caller_assertion_keys
            .set_before_reconcile_for_test(Box::new(move || {
                provider.release_one();
                tokio::task::block_in_place(|| handle.block_on(building.caller_assertion_jwks()))
                    .expect("the build should finish");
            }));
    }

    /// A reconcile that changes nothing, as another replica's save of a
    /// different Connection arrives.
    async fn reconcile_unchanged(control_plane: &ConnectionControlPlane) {
        let current = control_plane
            .runtime_snapshot()
            .managed()
            .values()
            .cloned()
            .collect::<Vec<_>>();
        control_plane
            .publish_authoritative_records(current)
            .await
            .expect("an unchanged reconcile should succeed");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_reconcile_keeps_a_key_problem_a_build_found_while_it_ran() {
        let (_temporary, control_plane, provider, created) =
            overlap_fixture("assertion-jwks-reconcile-found", es256_pem()).await;
        assert_eq!(control_plane.caller_assertion_key_problem(&created), None);

        // The key goes bad, and a build finds that while a reconcile is
        // running checks that cannot read a key behind a network provider.
        provider.replace_material("not a private key".to_owned());
        expire_built_jwks(&control_plane);
        build_during_next_reconcile(&control_plane, &provider);
        reconcile_unchanged(&control_plane).await;

        // The set the build cached leaves the Connection out, and so must
        // admission: the reconcile may not drop what the build found and let
        // calls be signed with a key no verifier that fetched the set holds.
        let cached = control_plane
            .caller_assertion_jwks()
            .await
            .expect("the set without the broken key is cached");
        assert_eq!(cached.key_count(), 0);
        assert_eq!(
            control_plane.caller_assertion_key_problem(&created),
            key_problem("caller_assertion.signing_key_id", "invalid_signing_key")
        );
        assert_eq!(
            tool_call_admission(&control_plane, &created.id).await,
            Err(crate::connections::caller_assertion::CallerAssertionError::KeyNotPublished)
        );
        assert_eq!(provider.reads(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_reconcile_does_not_restore_a_key_problem_a_build_cleared_while_it_ran() {
        let (_temporary, control_plane, provider, created) = overlap_fixture(
            "assertion-jwks-reconcile-cleared",
            "not a private key".to_owned(),
        )
        .await;
        assert_eq!(
            control_plane.caller_assertion_key_problem(&created),
            key_problem("caller_assertion.signing_key_id", "invalid_signing_key")
        );

        // The key is repaired, and a build finds it loads while a reconcile
        // is running its checks.
        provider.replace_material(es256_pem());
        expire_built_jwks(&control_plane);
        build_during_next_reconcile(&control_plane, &provider);
        reconcile_unchanged(&control_plane).await;

        // The set the build cached publishes the key for a whole refresh
        // interval, and admission must follow it rather than refuse every
        // call on the problem the reconcile saw before the build cleared it.
        let cached = control_plane
            .caller_assertion_jwks()
            .await
            .expect("the repaired set is cached");
        assert_eq!(published_kids(&cached), vec!["gw-overlap"]);
        assert_eq!(control_plane.caller_assertion_key_problem(&created), None);
        assert_eq!(
            tool_call_admission(&control_plane, &created.id).await,
            Ok(())
        );
        assert_eq!(provider.reads(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_fetch_that_keeps_losing_to_saves_is_answered_unavailable() {
        let temporary = TemporaryLocalControlPlane::new("assertion-jwks-save-storm");
        let mut config = temporary.config();
        config.connection_vault_provider = vault_config_declaring("gated-key");
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let provider = Arc::new(GatedKeyProvider::new("gated-key", es256_pem()));
        control_plane.install_network_secret_providers(vec![
            Arc::clone(&provider) as Arc<dyn SecretResolver>
        ]);
        let snapshot = control_plane.runtime_snapshot();
        let mut current = control_plane
            .create_managed(
                snapshot.collection_etag(),
                attested_candidate("gated-key", "gw-busy", "es256", serde_json::json!([])),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("attested Connection should create");
        let fetch = {
            let control_plane = control_plane.clone();
            tokio::spawn(async move { control_plane.caller_assertion_jwks().await })
        };
        // Every build the fetch starts is overtaken by a save before its read
        // returns.
        for attempt in 1..=JWKS_BUILD_ATTEMPTS {
            provider.wait_for_reads(attempt).await;
            current = control_plane
                .replace_managed(
                    &current.id,
                    &current.etag(),
                    current.write.clone(),
                    &ChangeActor::for_test("test-admin"),
                )
                .await
                .expect("the Connection should save");
            provider.release_one();
        }
        assert_eq!(
            fetch.await.expect("the fetch task should finish"),
            Err(CallerAssertionJwksUnavailable)
        );
        assert!(
            control_plane.caller_assertion_keys.last_built().is_none(),
            "no overtaken build may be cached"
        );
        provider.release_one();
        let settled = control_plane
            .caller_assertion_jwks()
            .await
            .expect("a fetch with no save in its way publishes");
        assert_eq!(published_kids(&settled), vec!["gw-busy"]);
    }

    /// A control plane whose `alias_ids` are deferred aliases served by one
    /// gated provider, with nothing built yet.
    fn gated_control_plane(
        name: &str,
        alias_ids: &[&str],
    ) -> (
        TemporaryLocalControlPlane,
        ConnectionControlPlane,
        Arc<GatedKeyProvider>,
    ) {
        let temporary = TemporaryLocalControlPlane::new(name);
        let mut config = temporary.config();
        config.connection_vault_provider = vault_config_declaring_each(alias_ids);
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let provider = Arc::new(GatedKeyProvider::serving(alias_ids, es256_pem()));
        control_plane.install_network_secret_providers(vec![
            Arc::clone(&provider) as Arc<dyn SecretResolver>
        ]);
        (temporary, control_plane, provider)
    }

    #[tokio::test(start_paused = true)]
    async fn a_fetch_with_no_set_to_serve_waits_out_the_build_wait_then_is_answered_unavailable() {
        let (_temporary, control_plane, provider) =
            gated_control_plane("assertion-jwks-build-wait", &["gated-key"]);
        let snapshot = control_plane.runtime_snapshot();
        control_plane
            .create_managed(
                snapshot.collection_etag(),
                attested_candidate("gated-key", "gw-held", "es256", serde_json::json!([])),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("attested Connection should create");

        // The first fetch takes the build lock, and its read is held. No set
        // has been built yet, so there is nothing to serve meanwhile.
        let building = {
            let control_plane = control_plane.clone();
            tokio::spawn(async move { control_plane.caller_assertion_jwks().await })
        };
        provider.wait_for_reads(1).await;
        assert!(control_plane.caller_assertion_keys.last_built().is_none());

        // A second fetch waits for that build, and no longer than the build
        // wait: then it is answered unavailable rather than held open.
        let started = tokio::time::Instant::now();
        assert_eq!(
            tokio::time::timeout(JWKS_BUILD_WAIT * 2, control_plane.caller_assertion_jwks())
                .await
                .expect("a fetch must not wait on a build past the build wait"),
            Err(CallerAssertionJwksUnavailable)
        );
        let waited = started.elapsed();
        assert!(
            waited >= JWKS_BUILD_WAIT && waited < JWKS_BUILD_WAIT + Duration::from_secs(1),
            "the fetch should give up after the build wait, not after {waited:?}"
        );
        // Giving up read no key, cached nothing and recorded nothing.
        assert_eq!(provider.reads(), 1);
        assert!(
            control_plane.caller_assertion_keys.last_built().is_none(),
            "a fetch that gave up must cache nothing"
        );
        assert!(control_plane.caller_assertion_keys.problems().is_empty());
        assert!(!building.is_finished());

        // The build it gave up on is unaffected: once its read is released it
        // commits, and later fetches are served what it built.
        provider.release_one();
        let built = building
            .await
            .expect("the build task should finish")
            .expect("the held build should publish");
        assert_eq!(published_kids(&built), vec!["gw-held"]);
        let cached = control_plane
            .caller_assertion_keys
            .last_built()
            .expect("the held build should be cached");
        assert!(Arc::ptr_eq(&cached.document, &built));
        let again = control_plane
            .caller_assertion_jwks()
            .await
            .expect("the cached set should serve");
        assert!(Arc::ptr_eq(&again, &built));
        assert_eq!(provider.reads(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_fetch_that_waited_for_a_build_publishes_from_the_configuration_saved_meanwhile() {
        let (_temporary, control_plane, provider) =
            gated_control_plane("assertion-jwks-waited-reread", &["gated-key"]);
        let snapshot = control_plane.runtime_snapshot();
        let created = control_plane
            .create_managed(
                snapshot.collection_etag(),
                attested_candidate("gated-key", "gw-before", "es256", serde_json::json!([])),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("attested Connection should create");

        // The first fetch takes the build lock, and its read is held.
        let building = {
            let control_plane = control_plane.clone();
            tokio::spawn(async move { control_plane.caller_assertion_jwks().await })
        };
        provider.wait_for_reads(1).await;
        // A second fetch reads the configuration, finds no set for it and
        // waits for the build. Sleeping lets it run until it does.
        let waiting = {
            let control_plane = control_plane.clone();
            tokio::spawn(async move { control_plane.caller_assertion_jwks().await })
        };
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(!waiting.is_finished());

        // While both wait, the Connection is saved with another `kid`, so the
        // bindings the waiting fetch read are no longer the configuration.
        let saved = control_plane
            .replace_managed(
                &created.id,
                &created.etag(),
                attested_candidate("gated-key", "gw-after", "es256", serde_json::json!([])),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("the new kid should save");
        assert_eq!(provider.reads(), 1, "saving must not read a deferred key");

        // The held read returns into a build the save voided, and the first
        // fetch builds again from the saved configuration.
        provider.release_one();
        provider.release_one();
        let rebuilt = building
            .await
            .expect("the build task should finish")
            .expect("the saved kid should publish");
        assert_eq!(published_kids(&rebuilt), vec!["gw-after"]);

        // The fetch that waited reads the configuration again once it holds
        // the lock: it neither publishes the bindings it read before the save
        // nor repeats the build it waited for.
        let waited = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("the waiting fetch must not read the keys again")
            .expect("the waiting task should finish")
            .expect("the waiting fetch should be served");
        assert!(Arc::ptr_eq(&waited, &rebuilt));
        assert_eq!(provider.reads(), 2);
        let cached = control_plane
            .caller_assertion_keys
            .last_built()
            .expect("the rebuilt set should be cached");
        assert!(Arc::ptr_eq(&cached.document, &rebuilt));
        assert_eq!(
            cached.bindings,
            published_key_bindings(&control_plane.runtime_snapshot())
        );
        assert_eq!(control_plane.caller_assertion_key_problem(&saved), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_build_reads_distinct_aliases_side_by_side_up_to_its_bound() {
        // One more alias than a build reads at once, each the signing key of
        // its own Connection. The provider fails reads of the last one.
        let names = (0..=JWKS_CONCURRENT_KEY_READS)
            .map(|index| (format!("gated-key-{index}"), format!("gw-{index}")))
            .collect::<Vec<_>>();
        let aliases = names
            .iter()
            .map(|(alias, _)| alias.as_str())
            .collect::<Vec<_>>();
        let (_temporary, control_plane, provider) =
            gated_control_plane("assertion-jwks-concurrent-reads", &aliases);
        let (unavailable_alias, unavailable_kid) = names.last().expect("there are aliases");
        provider.make_unavailable(unavailable_alias);
        // A further Connection shares the first one's key.
        let connections = names
            .iter()
            .map(|(alias, kid)| (alias.as_str(), kid.as_str()))
            .chain([("gated-key-0", "gw-0")]);
        let mut created = Vec::new();
        for (alias, kid) in connections {
            let snapshot = control_plane.runtime_snapshot();
            let record = control_plane
                .create_managed(
                    snapshot.collection_etag(),
                    attested_candidate(alias, kid, "es256", serde_json::json!([])),
                    &ChangeActor::for_test("test-admin"),
                )
                .await
                .expect("each Connection should create");
            created.push((kid.to_owned(), record));
        }

        let fetch = {
            let control_plane = control_plane.clone();
            tokio::spawn(async move { control_plane.caller_assertion_jwks().await })
        };
        // As many reads as a build may have in flight start before any of
        // them returns, and no more: given every chance to run, the build
        // starts no further read until one returns.
        provider.wait_for_reads(JWKS_CONCURRENT_KEY_READS).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(provider.reads(), JWKS_CONCURRENT_KEY_READS);
        assert!(!fetch.is_finished());

        // One read returns, and the next alias is read in its place.
        provider.release_one();
        provider.wait_for_reads(JWKS_CONCURRENT_KEY_READS + 1).await;
        for _ in 0..JWKS_CONCURRENT_KEY_READS {
            provider.release_one();
        }
        let published = fetch
            .await
            .expect("the build task should finish")
            .expect("the readable keys should publish");

        // Each alias was read once, though two Connections name the first.
        assert_eq!(provider.reads(), JWKS_CONCURRENT_KEY_READS + 1);
        let readable = names
            .iter()
            .map(|(_, kid)| kid.clone())
            .filter(|kid| kid != unavailable_kid)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            published_kids(&published),
            readable.into_iter().collect::<Vec<_>>()
        );
        // The read that failed leaves out its own Connection and nothing else.
        for (kid, record) in &created {
            let expected = if kid == unavailable_kid {
                key_problem("caller_assertion.signing_key_id", KEY_PROBLEM_UNAVAILABLE)
            } else {
                None
            };
            assert_eq!(
                control_plane.caller_assertion_key_problem(record),
                expected,
                "{kid}"
            );
        }
    }

    #[tokio::test]
    async fn a_kid_another_connection_publishes_for_a_different_key_is_refused() {
        let temporary = TemporaryLocalControlPlane::new("assertion-kid");
        let config = with_assertion_keys(
            &temporary,
            &[
                ("key-a", &es256_pem()),
                ("key-b", &es256_pem()),
                ("key-c", &es256_pem()),
            ],
        );
        let control_plane =
            ConnectionControlPlane::from_config(&config).expect("control plane should build");
        let snapshot = control_plane.runtime_snapshot();
        control_plane
            .create_managed(
                snapshot.collection_etag(),
                attested_candidate("key-a", "gw-shared", "es256", serde_json::json!([])),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("the first Connection should create");

        let snapshot = control_plane.runtime_snapshot();
        let Err(error) = control_plane
            .create_managed(
                snapshot.collection_etag(),
                attested_candidate("key-b", "gw-shared", "es256", serde_json::json!([])),
                &ChangeActor::for_test("test-admin"),
            )
            .await
        else {
            panic!("a kid naming a second key must be refused");
        };
        assert!(
            matches!(
                error,
                ConnectionMutationError::CallerAssertionKeyRejected {
                    field: "caller_assertion.kid",
                    code: "duplicate_kid",
                }
            ),
            "{error:?}"
        );
        let Err(error) = control_plane
            .create_managed(
                snapshot.collection_etag(),
                attested_candidate(
                    "key-c",
                    "gw-c",
                    "es256",
                    serde_json::json!([
                        { "signing_key_id": "key-b", "kid": "gw-shared", "algorithm": "es256" }
                    ]),
                ),
                &ChangeActor::for_test("test-admin"),
            )
            .await
        else {
            panic!("a published kid naming a second key must be refused");
        };
        assert!(
            matches!(
                error,
                ConnectionMutationError::CallerAssertionKeyRejected {
                    field: "caller_assertion.published_keys.kid",
                    code: "duplicate_kid",
                }
            ),
            "{error:?}"
        );

        // Sharing the key itself is the common deployment, and it is published
        // once.
        control_plane
            .create_managed(
                snapshot.collection_etag(),
                attested_candidate("key-a", "gw-shared", "es256", serde_json::json!([])),
                &ChangeActor::for_test("test-admin"),
            )
            .await
            .expect("a second Connection may share the same key");
        let published = control_plane
            .caller_assertion_jwks()
            .await
            .expect("the shared key should publish");
        assert_eq!(published_kids(&published), vec!["gw-shared"]);
    }

    #[cfg(unix)]
    fn set_directory_permissions(path: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .expect("directory permissions should set");
    }

    #[cfg(not(unix))]
    fn set_directory_permissions(_: &std::path::Path, _: u32) {}

    #[cfg(unix)]
    fn set_file_permissions(path: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .expect("file permissions should set");
    }

    #[cfg(not(unix))]
    fn set_file_permissions(_: &std::path::Path, _: u32) {}
}
