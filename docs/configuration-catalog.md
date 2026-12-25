# Configuration catalog

<!-- Generated from gateway-config/src/catalog.rs by gateway-config/src/catalog/reference.rs. Do not edit; regenerate with: cargo test -p gateway-config --lib catalog::tests::regenerate_the_committed_catalog -- --ignored -->

This page lists, for every setting the configuration compiler reads, when a new value takes effect, what may supply it in bundle and ledger modes, whether it may stay in the environment beside a bundle, and whether the Cloudflare wrapper forwards it. Each field's meaning, type, range and unset behaviour are in [configuration.md](configuration.md), which every row links. The machine-readable form of the same catalog is [configuration-catalog.json](configuration-catalog.json). A native deployment, Compose and Kubernetes set the gateway's environment directly, so every field is available there.

## Sources and conflicts

In environment mode the gateway reads every field from the environment, and a field left unset takes the value [configuration.md](configuration.md) gives for it.

In bundle and ledger modes a bootstrap input stays in the environment beside the bundle. Any other field whose variable is present in the environment, even with an empty value, refuses startup with `source.conflicting_environment`. There is no precedence rule: the environment never overrides the bundle, and the bundle never overrides the environment.

Provenance is recorded per field as one of these source kinds, never as a value or a locator. `GET /v1{ADMIN_PREFIX}/config`, `ggctl status` and the Setup Center show it for every field that does not have its default ([configuration state](configuration.md#configuration-state)).

| Source kind | Where the value came from |
| --- | --- |
| `Default` | The setting is unset, or blank where blank means unset, so its documented default applies. |
| `Environment` | The process environment set it. |
| `Bundle` | A field in the pinned deployment document set it. |
| `Profile` | The selected bundle profile supplied its default. |
| `Bootstrap` | A validated host bootstrap locator supplied this setting. |

[ADR-0008](adr/0008-setup-cli-and-configuration-bundles.md) also names `ledger`, which those reports show in place of `Bundle` in ledger mode, and `store`, which no field has. `Profile` is the compiler's own kind for a profile default and has no ADR counterpart.

A gateway starts [from a mounted bundle](configuration-bundles.md) or [from its ledger](configuration-ledger.md#starting-from-the-ledger) when `GATEWAY_CONFIG_SOURCE` says so; [ADR-0008](adr/0008-setup-cli-and-configuration-bundles.md) defines both modes.

## Reload classes

| Class | When a new value takes effect |
| --- | --- |
| `restart` | At the next process start. |
| `bootstrap` | At the next process start, and only through the environment: no bundle or ledger revision can change it. |

No field has ADR-0008's `live` class today.

## Cloudflare

The [Cloudflare deployment guide](deployment/cloudflare.md) describes how the Worker wrapper forwards the fields marked `forwarded`; forwarding a path does not create storage or a mount. The wrapper never forwards a field marked excluded, for one of these reasons:

| Reason | Why the wrapper does not forward it |
| --- | --- |
| `container_listener` | The wrapper sets `LISTEN_ADDR` itself: Cloudflare reaches the container on one fixed port. |
| `single_container_port` | The Worker exposes a single container port, so the admin surface stays on `ADMIN_PREFIX` of the data listener. |
| `edge_terminates_tls` | Cloudflare terminates TLS at its edge and reaches the container over plain HTTP/1.1, which a listener demanding a TLS ClientHello would refuse; there is also nowhere to mount a certificate and key. |
| `no_grpc` | No HTTP/2 connection preface can reach the container, so a gRPC listener would sit on a port nothing speaks HTTP/2 to. |
| `no_client_certificates` | The edge terminates the client's TLS connection, so no client certificate reaches the container, and requiring one would refuse every request. |

## Fields

One row per field, in the order the compiler reads them.

| Variable | Reload | Bundle or ledger source | Environment beside a bundle | Cloudflare |
| --- | --- | --- | --- | --- |
| [`LISTEN_ADDR`](configuration.md#listen_addr) | restart | `spec.listeners.public.address` | refused | excluded: `container_listener` |
| [`ADMIN_LISTEN_ADDR`](configuration.md#admin_listen_addr) | restart | `spec.listeners.admin.address` | refused | excluded: `single_container_port` |
| [`GRPC_LISTEN_ADDR`](configuration.md#grpc_listen_addr) | restart | `spec.listeners.grpc.address` | refused | excluded: `no_grpc` |
| [`GRPC_MAX_CONCURRENT_STREAMS`](configuration.md#grpc_max_concurrent_streams) | restart | `spec.listeners.grpc.max_concurrent_streams` | refused | excluded: `no_grpc` |
| [`GRPC_MAX_METADATA_BYTES`](configuration.md#grpc_max_metadata_bytes) | restart | `spec.listeners.grpc.max_metadata_bytes` | refused | excluded: `no_grpc` |
| [`TLS_CERT_FILE`](configuration.md#tls_cert_file) | bootstrap | bootstrap input (`host_locator`) | accepted | excluded: `edge_terminates_tls` |
| [`TLS_KEY_FILE`](configuration.md#tls_key_file) | bootstrap | bootstrap input (`host_locator`) | accepted | excluded: `edge_terminates_tls` |
| [`ADMIN_TLS_CERT_FILE`](configuration.md#admin_tls_cert_file) | bootstrap | bootstrap input (`host_locator`) | accepted | excluded: `edge_terminates_tls` |
| [`ADMIN_TLS_KEY_FILE`](configuration.md#admin_tls_key_file) | bootstrap | bootstrap input (`host_locator`) | accepted | excluded: `edge_terminates_tls` |
| [`TLS_MIN_VERSION`](configuration.md#tls_min_version) | restart | `spec.listeners.tls.min_version` | refused | excluded: `edge_terminates_tls` |
| [`TLS_HANDSHAKE_TIMEOUT_MS`](configuration.md#tls_handshake_timeout_ms) | restart | `spec.listeners.tls.handshake_timeout_ms` | refused | excluded: `edge_terminates_tls` |
| [`TLS_MAX_CONCURRENT_HANDSHAKES`](configuration.md#tls_max_concurrent_handshakes) | restart | `spec.listeners.tls.max_concurrent_handshakes` | refused | excluded: `edge_terminates_tls` |
| [`CLIENT_CERT_IDENTITY_SOURCE`](configuration.md#client_cert_identity_source) | restart | `spec.listeners.tls.client_certificate_identity` | refused | excluded: `no_client_certificates` |
| [`CLIENT_CERT_MODE`](configuration.md#client_cert_mode) | restart | `spec.listeners.public.client_certificates` | refused | excluded: `no_client_certificates` |
| [`ADMIN_CLIENT_CERT_MODE`](configuration.md#admin_client_cert_mode) | restart | `spec.listeners.admin.client_certificates` | refused | excluded: `no_client_certificates` |
| [`CLIENT_CERT_CA_FILE`](configuration.md#client_cert_ca_file) | bootstrap | bootstrap input (`host_locator`) | accepted | excluded: `no_client_certificates` |
| [`CLIENT_CERT_CRL_FILE`](configuration.md#client_cert_crl_file) | bootstrap | bootstrap input (`host_locator`) | accepted | excluded: `no_client_certificates` |
| [`ADMIN_CLIENT_CERT_CA_FILE`](configuration.md#admin_client_cert_ca_file) | bootstrap | bootstrap input (`host_locator`) | accepted | excluded: `no_client_certificates` |
| [`ADMIN_CLIENT_CERT_CRL_FILE`](configuration.md#admin_client_cert_crl_file) | bootstrap | bootstrap input (`host_locator`) | accepted | excluded: `no_client_certificates` |
| [`ADMIN_PREFIX`](configuration.md#admin_prefix) | restart | `spec.listeners.admin.prefix` | refused | forwarded |
| [`ADMIN_LOGIN_PROVIDER`](configuration.md#admin_login_provider) | restart | `spec.admin_login.provider` | refused | forwarded |
| [`ADMIN_SESSION_MODE`](configuration.md#admin_session_mode) | restart | `spec.admin_sessions.mode` | refused | forwarded |
| [`ADMIN_SESSION_TTL_SECS`](configuration.md#admin_session_ttl_secs) | restart | `spec.admin_sessions.ttl_secs` | refused | forwarded |
| [`ADMIN_SESSION_IDLE_TIMEOUT_SECS`](configuration.md#admin_session_idle_timeout_secs) | restart | `spec.admin_sessions.idle_timeout_secs` | refused | forwarded |
| [`ADMIN_SESSION_MAX_ENTRIES`](configuration.md#admin_session_max_entries) | restart | `spec.admin_sessions.max_entries` | refused | forwarded |
| [`ADMIN_LOGIN_PENDING_TTL_SECS`](configuration.md#admin_login_pending_ttl_secs) | restart | `spec.admin_login.pending_ttl_secs` | refused | forwarded |
| [`ADMIN_LOGIN_PENDING_MAX_ENTRIES`](configuration.md#admin_login_pending_max_entries) | restart | `spec.admin_login.pending_max_entries` | refused | forwarded |
| [`ADMIN_LOGIN_PENDING_MAX_PER_IP`](configuration.md#admin_login_pending_max_per_ip) | restart | `spec.admin_login.pending_max_per_ip` | refused | forwarded |
| [`GATEWAY_PUBLIC_URL`](configuration.md#gateway_public_url) | restart | `spec.public_url` | refused | forwarded |
| [`AUDIT_LOG_FILE`](configuration.md#audit_log_file) | bootstrap | bootstrap input (`host_locator`) | accepted | forwarded |
| [`AUDIT_SQLITE_PATH`](configuration.md#audit_sqlite_path) | restart | bundle resource or fixed file beneath `GATEWAY_STATE_DIR` | refused | forwarded |
| [`AUDIT_SUCCESSFUL_PROBES_METRICS_ONLY`](configuration.md#audit_successful_probes_metrics_only) | restart | `spec.audit.successful_probes_metrics_only` | refused | forwarded |
| [`AUDIT_SQLITE_RETENTION_DAYS`](configuration.md#audit_sqlite_retention_days) | restart | `spec.audit.sqlite_retention_days` | refused | forwarded |
| [`AUDIT_CHAIN_KEY_FILE`](configuration.md#audit_chain_key_file) | restart | refused until ADR-0008 places it | refused | forwarded |
| [`SHUTDOWN_DRAIN_DELAY_MS`](configuration.md#shutdown_drain_delay_ms) | restart | `spec.shutdown.drain_delay_ms` | refused | forwarded |
| [`SHUTDOWN_TIMEOUT_MS`](configuration.md#shutdown_timeout_ms) | restart | `spec.shutdown.timeout_ms` | refused | forwarded |
| [`AUDIT_DRAIN_TIMEOUT_MS`](configuration.md#audit_drain_timeout_ms) | restart | `spec.audit.drain_timeout_ms` | refused | forwarded |
| [`AUDIT_DURABILITY`](configuration.md#audit_durability) | restart | `spec.audit.durability` | refused | forwarded |
| [`AUDIT_DURABILITY_TIMEOUT_MS`](configuration.md#audit_durability_timeout_ms) | restart | `spec.audit.durability_timeout_ms` | refused | forwarded |
| [`DISCOVERY_SQLITE_PATH`](configuration.md#discovery_sqlite_path) | restart | bundle resource or fixed file beneath `GATEWAY_STATE_DIR` | refused | forwarded |
| [`DISCOVERY_ENDPOINT_LIMIT`](configuration.md#discovery_endpoint_limit) | restart | `spec.discovery.endpoint_limit` | refused | forwarded |
| [`DISCOVERY_PROJECTOR_LEASE_TTL_MS`](configuration.md#discovery_projector_lease_ttl_ms) | restart | `spec.discovery.projector.lease_ttl_ms` | refused | forwarded |
| [`DISCOVERY_PROJECTOR_POLL_MS`](configuration.md#discovery_projector_poll_ms) | restart | `spec.discovery.projector.poll_ms` | refused | forwarded |
| [`DISCOVERY_PROJECTOR_BATCH`](configuration.md#discovery_projector_batch) | restart | `spec.discovery.projector.batch` | refused | forwarded |
| [`PRINCIPAL_SQLITE_PATH`](configuration.md#principal_sqlite_path) | restart | bundle resource or fixed file beneath `GATEWAY_STATE_DIR` | refused | forwarded |
| [`CONNECTIONS_SQLITE_PATH`](configuration.md#connections_sqlite_path) | restart | bundle resource or fixed file beneath `GATEWAY_STATE_DIR` | refused | forwarded |
| [`CONNECTION_SECRETS_ROOT`](configuration.md#connection_secrets_root) | bootstrap | bootstrap input (`host_locator`) | accepted | forwarded |
| [`CONNECTION_SECRET_ALIASES`](configuration.md#connection_secret_aliases) | bootstrap | bootstrap input (`secret_provider_wiring`) | accepted | forwarded |
| [`CONNECTION_LOCAL_SECRET_KEYRING`](configuration.md#connection_local_secret_keyring) | bootstrap | bootstrap input (`secret_provider_wiring`) | accepted | forwarded |
| [`ADMIN_LOGIN_KEYRING`](configuration.md#admin_login_keyring) | bootstrap | bootstrap input (`secret_provider_wiring`) | accepted | forwarded |
| [`RATE_LIMIT_KEYRING`](configuration.md#rate_limit_keyring) | bootstrap | bootstrap input (`secret_provider_wiring`) | accepted | forwarded |
| [`CONNECTION_VAULT_PROVIDER`](configuration.md#connection_vault_provider) | bootstrap | bootstrap input (`secret_provider_wiring`) | accepted | forwarded |
| [`CONNECTION_GCP_PROVIDER`](configuration.md#connection_gcp_provider) | bootstrap | bootstrap input (`secret_provider_wiring`) | accepted | forwarded |
| [`CONNECTION_AZURE_PROVIDER`](configuration.md#connection_azure_provider) | bootstrap | bootstrap input (`secret_provider_wiring`) | accepted | forwarded |
| [`CONNECTION_AWS_PROVIDER`](configuration.md#connection_aws_provider) | bootstrap | bootstrap input (`secret_provider_wiring`) | accepted | forwarded |
| [`CONNECTION_KUBERNETES_PROVIDER`](configuration.md#connection_kubernetes_provider) | bootstrap | bootstrap input (`secret_provider_wiring`) | accepted | forwarded |
| [`PAYLOAD_CAPTURE_ENABLED`](configuration.md#payload_capture_enabled) | restart | `spec.discovery.payload_capture.enabled` | refused | forwarded |
| [`PAYLOAD_CAPTURE_SAMPLE_RATE`](configuration.md#payload_capture_sample_rate) | restart | `spec.discovery.payload_capture.sample_rate` | refused | forwarded |
| [`SCHEMA_MISMATCH_SIGNAL_THRESHOLD`](configuration.md#schema_mismatch_signal_threshold) | restart | `spec.discovery.signals.schema_mismatch_threshold` | refused | forwarded |
| [`ERROR_RATE_SPIKE_SIGNAL_THRESHOLD`](configuration.md#error_rate_spike_signal_threshold) | restart | `spec.discovery.signals.error_rate_spike_threshold` | refused | forwarded |
| [`PRINCIPAL_NEW_TO_ENDPOINT_SIGNAL_THRESHOLD`](configuration.md#principal_new_to_endpoint_signal_threshold) | restart | `spec.discovery.signals.principal_new_to_endpoint_threshold` | refused | forwarded |
| [`VOLUME_OUTLIER_SIGNAL_THRESHOLD`](configuration.md#volume_outlier_signal_threshold) | restart | `spec.discovery.signals.volume_outlier_threshold` | refused | forwarded |
| [`RULE_SUGGESTION_BASELINE_WINDOW_HOURS`](configuration.md#rule_suggestion_baseline_window_hours) | restart | `spec.discovery.rule_suggestion_baseline_window_hours` | refused | forwarded |
| [`OPENAPI_SPEC_PATH`](configuration.md#openapi_spec_path) | restart | not representable in `v1alpha1` | refused | forwarded |
| [`POLICY_FILE`](configuration.md#policy_file) | restart | bundle resource or fixed file beneath `GATEWAY_STATE_DIR` | refused | forwarded |
| [`TOOLS_FILE`](configuration.md#tools_file) | restart | bundle resource or fixed file beneath `GATEWAY_STATE_DIR` | refused | forwarded |
| [`POLICY_HISTORY_SQLITE_PATH`](configuration.md#policy_history_sqlite_path) | restart | bundle resource or fixed file beneath `GATEWAY_STATE_DIR` | refused | forwarded |
| [`POLICY_TESTS_REQUIRED`](configuration.md#policy_tests_required) | restart | `spec.policy_tests.required` | refused | forwarded |
| [`POLICY_APPROVAL_REQUIRED`](configuration.md#policy_approval_required) | restart | `spec.policy_approval.required` | refused | forwarded |
| [`POLICY_EVIDENCE_SIGNING_KEY_ALIAS`](configuration.md#policy_evidence_signing_key_alias) | restart | `spec.policy_evidence.signing_key_alias` | refused | forwarded |
| [`CORS_ALLOW_ORIGINS`](configuration.md#cors_allow_origins) | restart | `spec.cors.allowed_origins` | refused | forwarded |
| [`MAX_BODY_SIZE`](configuration.md#max_body_size) | restart | `spec.limits.max_body_bytes` | refused | forwarded |
| [`MAX_REQUEST_PATH_BYTES`](configuration.md#max_request_path_bytes) | restart | `spec.limits.max_request_path_bytes` | refused | forwarded |
| [`RATE_LIMIT_READ_RPS`](configuration.md#rate_limit_read_rps) | restart | `spec.rate_limits.read.requests_per_second` | refused | forwarded |
| [`RATE_LIMIT_READ_BURST`](configuration.md#rate_limit_read_burst) | restart | `spec.rate_limits.read.burst` | refused | forwarded |
| [`RATE_LIMIT_WRITE_RPS`](configuration.md#rate_limit_write_rps) | restart | `spec.rate_limits.write.requests_per_second` | refused | forwarded |
| [`RATE_LIMIT_WRITE_BURST`](configuration.md#rate_limit_write_burst) | restart | `spec.rate_limits.write.burst` | refused | forwarded |
| [`RATE_LIMIT_MAX_BUCKETS`](configuration.md#rate_limit_max_buckets) | restart | `spec.rate_limits.max_buckets` | refused | forwarded |
| [`RATE_LIMIT_BUCKET_TTL_MS`](configuration.md#rate_limit_bucket_ttl_ms) | restart | `spec.rate_limits.bucket_ttl_ms` | refused | forwarded |
| [`TRUST_PROXY_HEADERS`](configuration.md#trust_proxy_headers) | restart | `spec.trusted_proxies.trust_headers` | refused | forwarded |
| [`TRUSTED_PROXY_CIDRS`](configuration.md#trusted_proxy_cidrs) | restart | `spec.trusted_proxies.cidrs` | refused | forwarded |
| [`RBAC_EXEMPT_PATHS`](configuration.md#rbac_exempt_paths) | restart | `spec.authorization.exempt_paths` | refused | forwarded |
| [`VALIDATION_ALLOWED_CONTENT_TYPES`](configuration.md#validation_allowed_content_types) | restart | `spec.limits.allowed_content_types` | refused | forwarded |
| [`AUTH_ENABLED`](configuration.md#auth_enabled) | restart | `spec.authentication.enabled` | refused | forwarded |
| [`AUTH_MODE`](configuration.md#auth_mode) | restart | `spec.authentication.mode` | refused | forwarded |
| [`AUTH_COOKIE_NAME`](configuration.md#auth_cookie_name) | restart | `spec.authentication.cookie_name` | refused | forwarded |
| [`AUTH_EXEMPT_PATHS`](configuration.md#auth_exempt_paths) | restart | `spec.authentication.exempt_paths` | refused | forwarded |
| [`JWT_JWKS_URL`](configuration.md#jwt_jwks_url) | restart | not representable in `v1alpha1` | refused | forwarded |
| [`JWT_ISSUER`](configuration.md#jwt_issuer) | restart | not representable in `v1alpha1` | refused | forwarded |
| [`JWT_AUDIENCE`](configuration.md#jwt_audience) | restart | not representable in `v1alpha1` | refused | forwarded |
| [`JWT_JWKS_TIMEOUT_MS`](configuration.md#jwt_jwks_timeout_ms) | restart | not representable in `v1alpha1` | refused | forwarded |
| [`JWT_JWKS_MAX_KEY_AGE_SECS`](configuration.md#jwt_jwks_max_key_age_secs) | restart | not representable in `v1alpha1` | refused | forwarded |
| [`JWT_REQUIRE_JTI`](configuration.md#jwt_require_jti) | restart | not representable in `v1alpha1` | refused | forwarded |
| [`ROLES_CLAIM`](configuration.md#roles_claim) | restart | not representable in `v1alpha1` | refused | forwarded |
| [`SERVICE_TOKEN_SQLITE_PATH`](configuration.md#service_token_sqlite_path) | restart | bundle resource or fixed file beneath `GATEWAY_STATE_DIR` | refused | forwarded |
| [`SERVICE_TOKEN_CACHE_TTL_MS`](configuration.md#service_token_cache_ttl_ms) | restart | `spec.authentication.service_token_cache_ttl_ms` | refused | forwarded |
| [`TOOL_RUNTIME_QUEUE_DEPTH`](configuration.md#tool_runtime_queue_depth) | restart | `spec.tool_runtime.queue_depth` | refused | forwarded |
| [`TOOL_RUNTIME_GLOBAL_CONCURRENCY`](configuration.md#tool_runtime_global_concurrency) | restart | `spec.tool_runtime.global_concurrency` | refused | forwarded |
| [`TOOL_RUNTIME_QUEUE_TIMEOUT_MS`](configuration.md#tool_runtime_queue_timeout_ms) | restart | `spec.tool_runtime.queue_timeout_ms` | refused | forwarded |
| [`TOOL_LEASE_TTL_MS`](configuration.md#tool_lease_ttl_ms) | restart | `spec.tool_runtime.lease_ttl_ms` | refused | forwarded |
| [`CLUSTER_HEARTBEAT_MS`](configuration.md#cluster_heartbeat_ms) | restart | `spec.cluster.heartbeat_ms` | refused | forwarded |
| [`CLUSTER_MEMBER_STALE_MS`](configuration.md#cluster_member_stale_ms) | restart | `spec.cluster.member_stale_ms` | refused | forwarded |
| [`CLUSTER_MAINTENANCE_INTERVAL_MS`](configuration.md#cluster_maintenance_interval_ms) | restart | `spec.cluster.maintenance_interval_ms` | refused | forwarded |
| [`CLUSTER_MAINTENANCE_LEASE_TTL_MS`](configuration.md#cluster_maintenance_lease_ttl_ms) | restart | `spec.cluster.maintenance_lease_ttl_ms` | refused | forwarded |
| [`READINESS_PROBE_CACHE_MS`](configuration.md#readiness_probe_cache_ms) | restart | `spec.cluster.readiness_probe_cache_ms` | refused | forwarded |
| [`CLUSTER_STATUS_EXPOSE_HOSTNAMES`](configuration.md#cluster_status_expose_hostnames) | restart | `spec.cluster.status_expose_hostnames` | refused | forwarded |
| [`AUDIT_POSTGRES_RETENTION_DAYS`](configuration.md#audit_postgres_retention_days) | restart | `spec.audit.postgres_retention_days` | refused | forwarded |
| [`TOOL_RUNTIME_DEFAULT_TIMEOUT_MS`](configuration.md#tool_runtime_default_timeout_ms) | restart | `spec.tool_runtime.default_timeout_ms` | refused | forwarded |
| [`AUTH_PROVIDERS`](configuration.md#auth_providers) | restart | `spec.authentication.providers` | refused | forwarded |
| [`CSRF_ENABLED`](configuration.md#csrf_enabled) | restart | `spec.csrf.enabled` | refused | forwarded |
| [`CSRF_COOKIE_NAME`](configuration.md#csrf_cookie_name) | restart | `spec.csrf.cookie_name` | refused | forwarded |
| [`CSRF_HEADER_NAME`](configuration.md#csrf_header_name) | restart | `spec.csrf.header_name` | refused | forwarded |
| [`CSRF_COOKIE_DOMAIN`](configuration.md#csrf_cookie_domain) | restart | `spec.csrf.cookie_domain` | refused | forwarded |
| [`CSRF_EXEMPT_PATHS`](configuration.md#csrf_exempt_paths) | restart | `spec.csrf.exempt_paths` | refused | forwarded |
| [`UPSTREAM_URL`](configuration.md#upstream_url) | restart | `spec.upstream.url` | refused | forwarded |
| [`UPSTREAM_ROUTES`](configuration.md#upstream_routes) | restart | `spec.upstream.routes` | refused | forwarded |
| [`MCP_UPSTREAM_SERVERS`](configuration.md#mcp_upstream_servers) | restart | `spec.upstream.mcp_servers` | refused | forwarded |
| [`UPSTREAM_TIMEOUT_MS`](configuration.md#upstream_timeout_ms) | restart | `spec.upstream.timeout_ms` | refused | forwarded |
| [`UPSTREAM_RESPONSE_IDLE_TIMEOUT_MS`](configuration.md#upstream_response_idle_timeout_ms) | restart | `spec.upstream.response_idle_timeout_ms` | refused | forwarded |
| [`UPSTREAM_CONNECT_TIMEOUT_MS`](configuration.md#upstream_connect_timeout_ms) | restart | `spec.upstream.connect_timeout_ms` | refused | forwarded |
| [`EGRESS_ALLOWED_HOSTS`](configuration.md#egress_allowed_hosts) | restart | `spec.egress.allowed_hosts` | refused | forwarded |
| [`EGRESS_TIMEOUT_MS`](configuration.md#egress_timeout_ms) | restart | `spec.egress.timeout_ms` | refused | forwarded |
| [`EGRESS_RESPONSE_IDLE_TIMEOUT_MS`](configuration.md#egress_response_idle_timeout_ms) | restart | `spec.egress.response_idle_timeout_ms` | refused | forwarded |
| [`EGRESS_CONNECT_TIMEOUT_MS`](configuration.md#egress_connect_timeout_ms) | restart | `spec.egress.connect_timeout_ms` | refused | forwarded |
| [`EGRESS_MAX_RESPONSE_BYTES`](configuration.md#egress_max_response_bytes) | restart | `spec.egress.max_response_bytes` | refused | forwarded |
| [`EGRESS_MAX_REQUEST_BODY_BYTES`](configuration.md#egress_max_request_body_bytes) | restart | `spec.egress.max_request_body_bytes` | refused | forwarded |
| [`EGRESS_NAT64_PREFIXES`](configuration.md#egress_nat64_prefixes) | restart | `spec.egress.nat64_prefixes` | refused | forwarded |
| [`EGRESS_DENY_PRIVATE_IPS`](configuration.md#egress_deny_private_ips) | restart | `spec.egress.deny_private_addresses` | refused | forwarded |
| [`STATE_BACKEND`](configuration.md#state_backend) | restart | `spec.state.backend` | refused | forwarded |
| [`DEPLOYMENT_ID`](configuration.md#deployment_id) | restart | `spec.cluster.deployment_id` | refused | forwarded |
| [`DATABASE_URL_FILE`](configuration.md#database_url_file) | bootstrap | bootstrap input (`host_locator`) | accepted | forwarded |
| [`DATABASE_TLS_MODE`](configuration.md#database_tls_mode) | restart | `spec.state.postgres.tls_mode` | refused | forwarded |
| [`DATABASE_TLS_CA_FILE`](configuration.md#database_tls_ca_file) | bootstrap | bootstrap input (`host_locator`) | accepted | forwarded |
| [`DATABASE_POOL_MAX`](configuration.md#database_pool_max) | restart | `spec.state.postgres.pool_max` | refused | forwarded |
| [`DATABASE_CONNECT_TIMEOUT_MS`](configuration.md#database_connect_timeout_ms) | restart | `spec.state.postgres.connect_timeout_ms` | refused | forwarded |
| [`DATABASE_ACQUIRE_TIMEOUT_MS`](configuration.md#database_acquire_timeout_ms) | restart | `spec.state.postgres.acquire_timeout_ms` | refused | forwarded |
| [`DATABASE_STATEMENT_TIMEOUT_MS`](configuration.md#database_statement_timeout_ms) | restart | `spec.state.postgres.statement_timeout_ms` | refused | forwarded |
| [`DATABASE_IDLE_IN_TRANSACTION_TIMEOUT_MS`](configuration.md#database_idle_in_transaction_timeout_ms) | restart | `spec.state.postgres.idle_in_transaction_timeout_ms` | refused | forwarded |
| [`DATABASE_LOCK_TIMEOUT_MS`](configuration.md#database_lock_timeout_ms) | restart | `spec.state.postgres.lock_timeout_ms` | refused | forwarded |
| [`DATABASE_OUTAGE_WAIT_MS`](configuration.md#database_outage_wait_ms) | restart | `spec.state.postgres.outage_wait_ms` | refused | forwarded |
| [`DATABASE_STARTUP_RETRY_LIMIT`](configuration.md#database_startup_retry_limit) | restart | `spec.state.postgres.startup_retry_limit` | refused | forwarded |
| [`DATABASE_AUTO_MIGRATE`](configuration.md#database_auto_migrate) | restart | `spec.state.postgres.auto_migrate` | refused | forwarded |
| [`DATABASE_MIGRATION_STATEMENT_TIMEOUT_MS`](configuration.md#database_migration_statement_timeout_ms) | restart | `spec.state.postgres.migration_statement_timeout_ms` | refused | forwarded |
| [`AUTHORITY_EVIDENCE_DURABILITY`](configuration.md#authority_evidence_durability) | restart | `spec.authority_evidence.durability` | refused | forwarded |
| [`AUTHORITY_EVENT_SINK`](configuration.md#authority_event_sink) | restart | `spec.authority_evidence.event_sink` | refused | forwarded |
| [`AUTHORITY_EVENT_FORMAT`](configuration.md#authority_event_format) | restart | `spec.authority_evidence.event_format` | refused | forwarded |
| [`AUTHORITY_EVENT_FILE`](configuration.md#authority_event_file) | restart | refused until ADR-0008 places it | refused | forwarded |
| [`AUTHORITY_PSEUDONYM_KEY_ALIAS`](configuration.md#authority_pseudonym_key_alias) | restart | `spec.authority_evidence.pseudonym_key_alias` | refused | forwarded |
| [`AUTHORITY_PSEUDONYM_PREVIOUS_KEY_ALIAS`](configuration.md#authority_pseudonym_previous_key_alias) | restart | `spec.authority_evidence.previous_pseudonym_key_alias` | refused | forwarded |
| [`AUTHORITY_EVENT_JOURNAL_CAPACITY`](configuration.md#authority_event_journal_capacity) | restart | `spec.authority_evidence.event_journal_capacity` | refused | forwarded |
| [`AUTHORITY_EVENT_RETENTION_HOURS`](configuration.md#authority_event_retention_hours) | restart | `spec.authority_evidence.event_retention_hours` | refused | forwarded |
