//! Serving startup (issue #433, PR 3): the configuration compiler, then
//! preflight, activation and serving, run in order by [`start_serving`],
//! and the gateway process's implementation of those stages.
use super::*;

/// Why serving startup stopped.
#[derive(Debug)]
pub(crate) enum StartupFailure {
    /// The configuration compiler refused the environment. No stage ran.
    Configuration(config::ConfigError),
    /// `AUTHORITY_EVIDENCE_DURABILITY=required` with nothing to record the
    /// configuration's activation (issue #425). No stage ran.
    AuthorityEvidence(crate::authority_events::required::StartupEvidenceRefusal),
    /// The pinned bundle failed the same reader as the offline tools.
    Bundle(Vec<gateway_config::bundle::BundleDiagnostic>),
    StateDirectory(gateway_config::state_dir::StateDirError),
    /// Preflight, activation or serving failed.
    Stage(Box<dyn std::error::Error>),
}

/// The stages of serving startup that do I/O (issue #433, PR 3), run in
/// order by [`start_serving`] once the configuration compiler has accepted
/// the environment. Each receives the compiled configuration; none reads
/// the environment again.
///
/// * **Preflight** proves that the authority the configuration names can
///   be served from: that this build carries its backend, and in cluster
///   mode the database foundation (connected, migrated when the operator
///   allows it, schema, contract fence and deployment binding checked), the
///   control-plane documents and stores read and checked, the keyrings
///   loaded and this boot's row written to the membership roster -- the one
///   thing it publishes about this boot, and so the one thing withdrawn.
///   Its other writes are deployment-wide and the same from every replica
///   that makes them (migrations the operator allows, the empty tool
///   document a first boot seeds, the journal capacity an admitted replica
///   applies), so none says this boot might serve. It builds nothing that
///   serves.
/// * **Activation** builds the gateway from the configuration and the
///   seeds: the metrics recorder, the listeners' TLS material, the audit
///   sinks, every store, client and background task, and the routers. It
///   binds nothing.
/// * **Serving** binds the listeners and serves until shutdown. Once a
///   listener has served, shutdown is serving's own; until then, a failure
///   to bind or to announce readiness is a startup failure like the stages'
///   before it.
///
/// [`ProcessStartup`] is the gateway's; the bootstrap tests run the same
/// sequence against a recording double.
pub(crate) trait StartupStages {
    type Seeds;
    type Published;
    type Activated;

    /// Returns the seeds activation builds from. What preflight publishes
    /// outside this process goes into `published` before the step that
    /// publishes it, so it is withdrawn whichever later step fails,
    /// preflight's own included.
    async fn preflight(
        &mut self,
        config: &config::Config,
        published: &mut Option<Self::Published>,
    ) -> Result<Self::Seeds, Box<dyn std::error::Error>>;

    async fn activate(
        &mut self,
        config: config::Config,
        seeds: Self::Seeds,
    ) -> Result<Self::Activated, Box<dyn std::error::Error>>;

    /// Withdraw what preflight published, after preflight, activation or
    /// serving failed before the gateway served.
    async fn withdraw(&mut self, published: Self::Published);

    async fn serve(&mut self, activated: Self::Activated) -> Result<(), ServingFailure>;
}

/// How serving ended when it did not end in an orderly shutdown.
#[derive(Debug)]
pub(crate) enum ServingFailure {
    /// No listener served: a listener could not be bound or readiness could
    /// not be announced. Startup failed, so what preflight published is
    /// withdrawn.
    NeverServed(Box<dyn std::error::Error>),
    /// Serving ended on an error after the gateway became ready. Serving's
    /// own shutdown has already run.
    AfterServing(Box<dyn std::error::Error>),
}

impl ServingFailure {
    /// Classify an error `serve_gateway` returned by the phase it left the
    /// lifecycle in: still starting means no listener ever served.
    pub(super) fn from_lifecycle(
        error: Box<dyn std::error::Error>,
        lifecycle: &GatewayLifecycle,
    ) -> Self {
        if lifecycle.startup_complete() {
            Self::AfterServing(error)
        } else {
            Self::NeverServed(error)
        }
    }
}

/// Reads the secrets a bundle's deployment references, from the operator
/// aliases its plan declares, with the resolver Connections use.
///
/// Every reference is an OAuth client secret or an upstream URL. Both are
/// opaque text here under the client secret's bound (8 KiB, not empty, no
/// NUL); the compiler then holds a URL to its own rules.
fn resolve_references(
    plan: &config::ConfigPlan,
    aliases: &[&str],
) -> Result<
    Vec<Result<String, gateway_config::bundle::SecretRefusal>>,
    crate::connections::secret::SecretProviderConfigError,
> {
    use crate::connections::secret::{
        OperatorAliasResolver, SecretPurpose, SecretResolveErrorKind,
    };
    use gateway_config::bundle::SecretRefusal;

    let resolver = OperatorAliasResolver::from_config(
        &plan.connections.connection_secret_aliases,
        plan.connections.connection_secrets_root.as_ref(),
    )?;
    Ok(aliases
        .iter()
        .map(|alias| {
            let secret = resolver
                .resolve_blocking(alias, SecretPurpose::OAuthClientSecret)
                .map_err(|error| match error.kind() {
                    SecretResolveErrorKind::InvalidMaterial => SecretRefusal::InvalidMaterial,
                    _ => SecretRefusal::Unavailable,
                })?;
            std::str::from_utf8(secret.expose())
                .map(str::to_owned)
                .map_err(|_| SecretRefusal::InvalidMaterial)
        })
        .collect())
}

/// Serving startup: the configuration compiler, then the stages.
///
/// Source selection checks for competing environment settings before any I/O.
/// Environment mode hands the shared compiler only the environment reader and
/// passes its result to every stage. Bundle mode reads one pinned generation,
/// locks the state directory its standalone stores need, compiles it with the
/// host's bootstrap inputs and passes that result, with the policy and tools
/// documents only the bundle may change, to the same stages.
///
/// Under `AUTHORITY_EVIDENCE_DURABILITY=required` startup stops after the
/// compiler and before preflight: nothing evidences the activation of the
/// configuration it would serve (issue #425).
///
/// Serving starts only with a gateway activation built in full. When
/// preflight or activation fails, or serving fails before any listener
/// served, what preflight published is withdrawn before the error is
/// returned, so a gateway that will not serve leaves nothing behind that
/// says it might.
pub(crate) async fn start_serving<S: StartupStages>(
    stages: &mut S,
    mut get_var: impl FnMut(&str) -> Result<String, std::env::VarError>,
) -> Result<(), StartupFailure> {
    let selected = config::source::select(&mut get_var).map_err(StartupFailure::Configuration)?;
    let config = match selected {
        config::source::SelectedSource::Environment => {
            config::into_config(config::compile(get_var).map_err(StartupFailure::Configuration)?)
        }
        config::source::SelectedSource::Bundle(mount) => {
            use gateway_config::bundle::{
                read_bundle, BindRefusal, ProductionValidators, ReadOptions,
            };
            let report = read_bundle(
                &mount.directory,
                ReadOptions::default(),
                &ProductionValidators,
            );
            let Some(bundle) = report.bundle else {
                return Err(StartupFailure::Bundle(report.diagnostics));
            };
            for warning in report.diagnostics {
                tracing::warn!(code = warning.code.as_str(), "configuration bundle warning");
            }
            let state_path = mount
                .state_directory(!bundle.deployment.standalone_stores.is_empty())
                .map_err(StartupFailure::Configuration)?;
            let directory = state_path
                .map(|path| {
                    gateway_config::state_dir::StateDirectory::acquire_for_bundle(
                        path,
                        &mount.directory,
                    )
                })
                .transpose()
                .map_err(StartupFailure::StateDirectory)?;
            // A deployment whose plan needs what this build does not bind yet,
            // PostgreSQL, is refused, never served without it.
            let unavailable = || StartupFailure::Configuration(config::source::mode_unavailable());
            let mut provider = None;
            let bound = bundle.bind_mounted(directory, get_var, &mut |plan, aliases| {
                resolve_references(plan, aliases).unwrap_or_else(|error| {
                    provider = Some(error);
                    Vec::new()
                })
            });
            if let Some(error) = provider {
                return Err(StartupFailure::Stage(Box::new(error)));
            }
            let (plan, directory) = bound
                .map_err(|refusal| match refusal {
                    BindRefusal::Bundle(diagnostics) => StartupFailure::Bundle(diagnostics),
                    BindRefusal::Bootstrap(error) => StartupFailure::Configuration(error),
                })?
                .ok_or_else(unavailable)?
                .into_parts();
            let mut config = config::into_config(plan);
            config.bundle = Some(
                config::bundle::BundleAuthority::new(bundle, directory).ok_or_else(unavailable)?,
            );
            config
        }
    };
    // Held until serving has ended, and with it the lock on the state
    // directory every standalone store of a bundle lives in.
    let _bundle = config.bundle.clone();
    // Required authority evidence refuses to start until the activation of
    // this configuration can be proven durably recorded (issue #425, owner
    // decision 2 of 2026-11-19; the proof is issue #242's). The check comes
    // after the compiler, so its refusals are reported first, and before
    // preflight, so nothing is connected, migrated, published or seeded.
    // It covers a mounted bundle's configuration the same way.
    if let Some(refusal) = crate::authority_events::required::startup_refusal(&config) {
        return Err(StartupFailure::AuthorityEvidence(refusal));
    }
    // Each stage's future is boxed: an unoptimized build would otherwise
    // hold all of them inline, and the main thread's stack on Windows is
    // 1 MiB.
    let mut published = None;
    let seeds = match Box::pin(stages.preflight(&config, &mut published)).await {
        Ok(seeds) => seeds,
        Err(error) => {
            if let Some(published) = published {
                Box::pin(stages.withdraw(published)).await;
            }
            return Err(StartupFailure::Stage(error));
        }
    };
    let activated = match Box::pin(stages.activate(config, seeds)).await {
        Ok(activated) => activated,
        Err(error) => {
            if let Some(published) = published {
                Box::pin(stages.withdraw(published)).await;
            }
            return Err(StartupFailure::Stage(error));
        }
    };
    match Box::pin(stages.serve(activated)).await {
        Ok(()) => Ok(()),
        Err(ServingFailure::NeverServed(error)) => {
            if let Some(published) = published {
                Box::pin(stages.withdraw(published)).await;
            }
            Err(StartupFailure::Stage(error))
        }
        Err(ServingFailure::AfterServing(error)) => Err(StartupFailure::Stage(error)),
    }
}

/// The gateway process's startup stages.
pub(crate) struct ProcessStartup {
    pub(super) process_started_at: Instant,
}

/// What preflight proved and loaded, for activation to build from.
pub(crate) struct ProcessSeeds {
    ha_foundation: Option<ha::HaFoundation>,
    #[cfg(feature = "postgres")]
    database_foundation: Option<storage::postgres::PostgresFoundation>,
    #[cfg(feature = "postgres")]
    cluster: ClusterBootSeeds,
}

/// What preflight publishes outside the process: in cluster mode, this
/// boot's membership row. Standalone mode publishes nothing, and a build
/// without the PostgreSQL client has nothing it could publish.
#[cfg(feature = "postgres")]
pub(crate) type ProcessPublication = Arc<cluster_membership::ClusterMembership>;
#[cfg(not(feature = "postgres"))]
pub(crate) type ProcessPublication = std::convert::Infallible;

/// A gateway activation built in full: everything serving needs, and the
/// foundations it serves from, held until serving ends.
pub(crate) struct ActivatedGateway {
    apps: GatewayApps,
    listen: ListenAddresses,
    inbound_tls: inbound_tls::InboundTlsBindings,
    audit_log: audit::AuditLog,
    lifecycle: GatewayLifecycle,
    shutdown_config: ShutdownConfig,
    shutdown_budget: Duration,
    ha_foundation: Option<ha::HaFoundation>,
    #[cfg(feature = "postgres")]
    database_foundation: Option<storage::postgres::PostgresFoundation>,
}

impl StartupStages for ProcessStartup {
    type Seeds = ProcessSeeds;
    type Published = ProcessPublication;
    type Activated = ActivatedGateway;

    async fn preflight(
        &mut self,
        config: &config::Config,
        published: &mut Option<ProcessPublication>,
    ) -> Result<ProcessSeeds, Box<dyn std::error::Error>> {
        // Cluster mode's startup prerequisites, before anything binds: this
        // build must carry the PostgreSQL client at all, and a selected
        // STATE_BACKEND=postgres must prove the database answers within its
        // bounded retry budget. Standalone mode runs none of this.
        ha::ensure_backend_compiled_in(config)?;
        let ha_foundation = match config.state_backend {
            config::StateBackend::Postgres => {
                let foundation = ha::HaFoundation::generate(config);
                tracing::info!(
                    deployment_id = config.deployment_id.as_deref().unwrap_or_default(),
                    instance_id = %foundation.identity().instance_id(),
                    boot_id = %foundation.identity().boot_id(),
                    fingerprint = %foundation.fingerprint(),
                    "cluster mode: identity established; every replica of this deployment \
                     must agree on the static-configuration fingerprint to become ready"
                );
                Some(foundation)
            }
            config::StateBackend::Sqlite => None,
        };
        #[cfg(feature = "postgres")]
        let database_foundation =
            storage::postgres::PostgresFoundation::start_if_selected(config).await?;
        #[cfg(feature = "postgres")]
        let cluster = preflight_cluster_authority(
            config,
            database_foundation.as_ref(),
            ha_foundation.as_ref(),
            published,
        )
        .await?;
        #[cfg(not(feature = "postgres"))]
        let _ = published;
        Ok(ProcessSeeds {
            ha_foundation,
            #[cfg(feature = "postgres")]
            database_foundation,
            #[cfg(feature = "postgres")]
            cluster,
        })
    }

    async fn activate(
        &mut self,
        config: config::Config,
        seeds: ProcessSeeds,
    ) -> Result<ActivatedGateway, Box<dyn std::error::Error>> {
        let ProcessSeeds {
            ha_foundation,
            #[cfg(feature = "postgres")]
            database_foundation,
            #[cfg(feature = "postgres")]
            cluster,
        } = seeds;
        // Seeds every counter a single-event alert reads at zero (the
        // cluster-only ones in cluster mode), so the first event moves 0 -> 1.
        let metrics_handle =
            install_metrics_recorder(config.state_backend == config::StateBackend::Postgres)?;
        let listen = ListenAddresses::from_config(&config);
        // Loaded before any listener binds. Certificate and key problems must abort
        // startup rather than leave a listener serving plaintext that an operator
        // configured for TLS.
        let inbound_tls = inbound_tls::InboundTlsBindings::load(&config)?;
        let shutdown_config = ShutdownConfig::from_config(&config);
        let shutdown_budget = Duration::from_millis(config.shutdown_timeout_ms);
        let lifecycle = GatewayLifecycle::new();
        let bundle = config.bundle.clone();
        let overrides = GatewayAppBuildOverrides {
            lifecycle: Some(lifecycle.clone()),
            ha_identity: ha_foundation
                .as_ref()
                .map(|foundation| *foundation.identity()),
            #[cfg(feature = "postgres")]
            pg_audit: cluster.audit,
            #[cfg(feature = "postgres")]
            pg_policy: cluster.policy,
            #[cfg(feature = "postgres")]
            pg_tools: cluster.tools,
            #[cfg(feature = "postgres")]
            pg_connections: cluster.connections,
            #[cfg(feature = "postgres")]
            pg_service_tokens: cluster.service_tokens,
            #[cfg(feature = "postgres")]
            pg_delegated_token_purges: cluster.delegated_token_purges,
            #[cfg(feature = "postgres")]
            pg_pending_logins: cluster.pending_logins,
            #[cfg(feature = "postgres")]
            pg_limits: cluster.limits,
            #[cfg(feature = "postgres")]
            pg_discovery: cluster.discovery,
            #[cfg(feature = "postgres")]
            pg_membership: cluster.membership,
            #[cfg(feature = "postgres")]
            pg_authority_events: cluster.authority_events,
            #[cfg(test)]
            cluster_readiness: None,
            #[cfg(test)]
            readiness_probe: None,
            #[cfg(test)]
            cluster_status_source: None,
            #[cfg(test)]
            egress_resolver: None,
            #[cfg(test)]
            egress_tls_ca_bundle_path: None,
            #[cfg(test)]
            pending_login_backend: None,
            #[cfg(test)]
            request_selection_count: None,
            #[cfg(test)]
            disable_proxy_health_checks: false,
            #[cfg(test)]
            disable_enum_source_refresher: false,
            #[cfg(test)]
            stream_proxy_request_bodies: false,
            #[cfg(test)]
            gate_converted_openapi_catalogs: false,
        };
        let built = build_activated_gateway(
            config,
            metrics_handle,
            &inbound_tls,
            &lifecycle,
            overrides,
            self.process_started_at,
        );
        let (apps, audit_log) = match built {
            Ok(built) => built,
            Err(error) => {
                // Building may already have started background work on the
                // lifecycle -- reload watchers, the membership heartbeat,
                // the projector and maintenance leaders, the reconciler.
                // None of it may outlive an activation that will not serve.
                stop_unserved_gateway(&lifecycle, shutdown_budget).await;
                return Err(error);
            }
        };
        // Authority-event delivery needs the pseudonym keyring, which may
        // sit behind a network secret provider the builder only just
        // activated, so it starts here, after the build and before any
        // listener binds. Any failure refuses startup like a build failure.
        // This runs on a replica held at the fingerprint door too, but the
        // dispatcher it spawns contends for the lease only once the
        // membership gate admits this replica.
        #[cfg(feature = "postgres")]
        let apps = {
            let mut apps = apps;
            if let Some(startup) = apps.authority_events.take() {
                if let Err(error) = Box::pin(startup.start(&lifecycle, &audit_log)).await {
                    stop_unserved_gateway(&lifecycle, shutdown_budget).await;
                    return Err(Box::new(error));
                }
            }
            apps
        };
        // Standalone delivery starts the same way, for the same reason: its
        // keyring may sit behind a network secret provider, and a gateway
        // configured to deliver evidence never serves without it.
        let apps = {
            let mut apps = apps;
            if let Some(startup) = apps.standalone_authority_events.take() {
                if let Err(error) = Box::pin(startup.start(&lifecycle, &audit_log)).await {
                    stop_unserved_gateway(&lifecycle, shutdown_budget).await;
                    return Err(Box::new(error));
                }
            }
            apps
        };
        if let Some(bundle) = bundle {
            // The first start from a restored state directory records the
            // restore before anything is served from it.
            if let Some(directory) = bundle.state_directory() {
                if let Err(error) = config::restore::record_restore(directory, &audit_log).await {
                    stop_unserved_gateway(&lifecycle, shutdown_budget).await;
                    return Err(Box::new(error));
                }
            }
            lifecycle.announce_configuration(bundle.activated_event());
        }
        Ok(ActivatedGateway {
            apps,
            listen,
            inbound_tls,
            audit_log,
            lifecycle,
            shutdown_config,
            shutdown_budget,
            ha_foundation,
            #[cfg(feature = "postgres")]
            database_foundation,
        })
    }

    async fn withdraw(&mut self, published: ProcessPublication) {
        #[cfg(feature = "postgres")]
        published.withdraw_unserved_boot().await;
        #[cfg(not(feature = "postgres"))]
        let _ = published;
    }

    async fn serve(&mut self, activated: ActivatedGateway) -> Result<(), ServingFailure> {
        let ActivatedGateway {
            apps,
            listen,
            inbound_tls,
            audit_log,
            lifecycle,
            shutdown_config,
            shutdown_budget,
            // Held, not used: the foundations live as long as serving does.
            ha_foundation: _ha_foundation,
            #[cfg(feature = "postgres")]
                database_foundation: _database_foundation,
        } = activated;
        let background_lifecycle = lifecycle.clone();
        let phase = lifecycle.clone();
        let served = serve_gateway(
            apps.http,
            apps.grpc,
            listen.data,
            listen.admin,
            inbound_tls,
            audit_log,
            lifecycle,
            shutdown_config,
            Box::pin(async move {
                background_lifecycle.shutdown_background_tasks().await;
            }),
        )
        .await;
        match served {
            Ok(()) => Ok(()),
            Err(error) => match ServingFailure::from_lifecycle(Box::new(error), &phase) {
                // A listener that could not be bound leaves the background
                // work activation started running, with no shutdown of
                // serving's to stop it.
                ServingFailure::NeverServed(error) => {
                    stop_unserved_gateway(&phase, shutdown_budget).await;
                    Err(ServingFailure::NeverServed(error))
                }
                after_serving => Err(after_serving),
            },
        }
    }
}

/// Stop the background work activation started for a gateway that will
/// never serve, within the shutdown budget: a task that will not stop must
/// not hold the process that is about to report the failure.
async fn stop_unserved_gateway(lifecycle: &GatewayLifecycle, budget: Duration) {
    if tokio::time::timeout(budget, lifecycle.shutdown_background_tasks())
        .await
        .is_err()
    {
        tracing::warn!(
            "background tasks started for a gateway that never served did not stop within SHUTDOWN_TIMEOUT_MS"
        );
    }
}

/// Activation's synchronous part: the audit sinks, the TLS reload watchers
/// and the gateway itself, built from the configuration and preflight's
/// seeds (in `overrides`). Everything it starts is registered with
/// `lifecycle`.
fn build_activated_gateway(
    config: config::Config,
    metrics_handle: PrometheusHandle,
    inbound_tls: &inbound_tls::InboundTlsBindings,
    lifecycle: &GatewayLifecycle,
    overrides: GatewayAppBuildOverrides,
    process_started_at: Instant,
) -> Result<(GatewayApps, audit::AuditLog), Box<dyn std::error::Error>> {
    // Cluster mode's audit of record is the shared store (issue #11, PR 3):
    // the durable sink writes through the same store instance the SSE and
    // discovery readers were just handed, with this replica's identity on
    // every row, and its drain gets the audit drain's own budget. Standalone
    // builds the sinks exactly as before -- `from_config` is this call with
    // no store.
    #[cfg(feature = "postgres")]
    let (audit_log, audit_event_sender) = audit::AuditLog::from_config_with_durable_store(
        &config,
        overrides
            .pg_audit
            .as_ref()
            .map(|store| audit::postgres_sink::PostgresSinkConfig {
                store: Arc::clone(store),
                flush_deadline: Duration::from_millis(config.audit_drain_timeout_ms),
            }),
    )?;
    #[cfg(not(feature = "postgres"))]
    let (audit_log, audit_event_sender) = audit::AuditLog::from_config(&config)?;
    // Started once the audit log exists, so every reload outcome -- accepted
    // or rejected -- is observable from the first moment a listener serves.
    // A watcher that cannot be installed aborts startup for the same reason
    // unreadable material does: a listener whose certificate files cannot be
    // watched is a listener whose certificates quietly stop being renewable.
    inbound_tls.spawn_material_reload_tasks_with_lifecycle(audit_log.clone(), lifecycle)?;
    let apps = gateway_app_with_process_started_at_and_overrides(
        config,
        metrics_handle,
        audit_log.clone(),
        audit_event_sender,
        process_started_at,
        overrides,
    )?;
    Ok((apps, audit_log))
}
