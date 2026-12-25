export const CONTAINER_PORT = 8080;
export const CONTAINER_PING_ENDPOINT = "localhost/livez";

// This is an exact allowlist. In particular, forwarding
// CONNECTION_SECRET_ALIASES does not dynamically forward the environment
// variable names referenced by those aliases.
//
// gateway/tests/env_example.rs holds this list to the settings the
// configuration field catalog (gateway-config/src/catalog.rs) marks forwarded.
// The catalog names every excluded setting with the reason it is excluded.
//
// A blank binding is never forwarded, so the container sees it as unset. For
// most settings that is what blank means to the gateway too; for the four
// lists whose blank value clears the default (AUTH_EXEMPT_PATHS,
// RBAC_EXEMPT_PATHS, CSRF_EXEMPT_PATHS, VALIDATION_ALLOWED_CONTENT_TYPES) it
// is not, and "," is the forwardable way to clear one. See
// docs/architecture/configuration-compiler.md#blank-values.
export const GREEN_GATEWAY_ENV_KEYS = [
  // Read before configuration (ADR-0010). The first is itself a secret: set
  // it as a Worker secret, never in wrangler.jsonc.
  "GATEWAY_SECRET_FILES",
  "GATEWAY_SECRET_FILES_DIR",
  "ADMIN_PREFIX",
  "ADMIN_LOGIN_PROVIDER",
  "ADMIN_LOGIN_PENDING_TTL_SECS",
  "ADMIN_LOGIN_PENDING_MAX_ENTRIES",
  "ADMIN_LOGIN_PENDING_MAX_PER_IP",
  "ADMIN_SESSION_MODE",
  "ADMIN_SESSION_TTL_SECS",
  "ADMIN_SESSION_IDLE_TIMEOUT_SECS",
  "ADMIN_SESSION_MAX_ENTRIES",
  "GATEWAY_PUBLIC_URL",
  "AUDIT_CHAIN_KEY_FILE",
  "AUDIT_LOG_FILE",
  "AUDIT_SQLITE_PATH",
  "AUDIT_SUCCESSFUL_PROBES_METRICS_ONLY",
  "AUDIT_SQLITE_RETENTION_DAYS",
  "DISCOVERY_SQLITE_PATH",
  "DISCOVERY_ENDPOINT_LIMIT",
  "PRINCIPAL_SQLITE_PATH",
  "CONNECTIONS_SQLITE_PATH",
  "CONNECTION_LOCAL_SECRET_KEYRING",
  "CONNECTION_SECRET_ALIASES",
  "CONNECTION_SECRETS_ROOT",
  "CONNECTION_VAULT_PROVIDER",
  "CONNECTION_GCP_PROVIDER",
  "CONNECTION_AZURE_PROVIDER",
  "CONNECTION_AWS_PROVIDER",
  "CONNECTION_KUBERNETES_PROVIDER",
  "PAYLOAD_CAPTURE_ENABLED",
  "PAYLOAD_CAPTURE_SAMPLE_RATE",
  "SCHEMA_MISMATCH_SIGNAL_THRESHOLD",
  "ERROR_RATE_SPIKE_SIGNAL_THRESHOLD",
  "PRINCIPAL_NEW_TO_ENDPOINT_SIGNAL_THRESHOLD",
  "VOLUME_OUTLIER_SIGNAL_THRESHOLD",
  "RULE_SUGGESTION_BASELINE_WINDOW_HOURS",
  "OPENAPI_SPEC_PATH",
  "POLICY_FILE",
  "TOOLS_FILE",
  "MCP_UPSTREAM_SERVERS",
  "POLICY_HISTORY_SQLITE_PATH",
  "POLICY_TESTS_REQUIRED",
  "POLICY_APPROVAL_REQUIRED",
  "POLICY_EVIDENCE_SIGNING_KEY_ALIAS",
  "RBAC_EXEMPT_PATHS",
  "CORS_ALLOW_ORIGINS",
  "MAX_BODY_SIZE",
  "MAX_REQUEST_PATH_BYTES",
  "RATE_LIMIT_READ_RPS",
  "RATE_LIMIT_READ_BURST",
  "RATE_LIMIT_WRITE_RPS",
  "RATE_LIMIT_WRITE_BURST",
  // Per-container bucket ceiling and idle TTL: the container rate-limits on
  // its own, so these shape its memory and eviction like any deployment's.
  "RATE_LIMIT_MAX_BUCKETS",
  "RATE_LIMIT_BUCKET_TTL_MS",
  "TRUST_PROXY_HEADERS",
  "TRUSTED_PROXY_CIDRS",
  "VALIDATION_ALLOWED_CONTENT_TYPES",
  "AUTH_ENABLED",
  "AUTH_MODE",
  "AUTH_COOKIE_NAME",
  "AUTH_EXEMPT_PATHS",
  "AUTH_PROVIDERS",
  "JWT_JWKS_URL",
  "JWT_ISSUER",
  "JWT_AUDIENCE",
  "JWT_JWKS_TIMEOUT_MS",
  "JWT_JWKS_MAX_KEY_AGE_SECS",
  "JWT_REQUIRE_JTI",
  "ROLES_CLAIM",
  "SERVICE_TOKEN_SQLITE_PATH",
  "SERVICE_TOKEN_CACHE_TTL_MS",
  "TOOL_RUNTIME_QUEUE_DEPTH",
  "TOOL_RUNTIME_GLOBAL_CONCURRENCY",
  "TOOL_RUNTIME_QUEUE_TIMEOUT_MS",
  "TOOL_LEASE_TTL_MS",
  "TOOL_RUNTIME_DEFAULT_TIMEOUT_MS",
  "CSRF_ENABLED",
  "CSRF_COOKIE_NAME",
  "CSRF_HEADER_NAME",
  "CSRF_COOKIE_DOMAIN",
  "CSRF_EXEMPT_PATHS",
  "UPSTREAM_URL",
  "UPSTREAM_ROUTES",
  "UPSTREAM_TIMEOUT_MS",
  "UPSTREAM_RESPONSE_IDLE_TIMEOUT_MS",
  "UPSTREAM_CONNECT_TIMEOUT_MS",
  "SHUTDOWN_DRAIN_DELAY_MS",
  "SHUTDOWN_TIMEOUT_MS",
  "AUDIT_DRAIN_TIMEOUT_MS",
  "AUDIT_DURABILITY",
  "AUDIT_DURABILITY_TIMEOUT_MS",
  "AUTHORITY_EVIDENCE_DURABILITY",
  // Standalone delivery of the SQLite stores' authority evidence: required
  // durability refuses to start without a sink.
  "AUTHORITY_EVENT_SINK",
  "AUTHORITY_EVENT_FORMAT",
  "AUTHORITY_EVENT_FILE",
  "AUTHORITY_PSEUDONYM_KEY_ALIAS",
  "AUTHORITY_PSEUDONYM_PREVIOUS_KEY_ALIAS",
  "EGRESS_ALLOWED_HOSTS",
  "EGRESS_TIMEOUT_MS",
  "EGRESS_RESPONSE_IDLE_TIMEOUT_MS",
  "EGRESS_CONNECT_TIMEOUT_MS",
  "EGRESS_MAX_RESPONSE_BYTES",
  "EGRESS_MAX_REQUEST_BODY_BYTES",
  "EGRESS_NAT64_PREFIXES",
  "EGRESS_DENY_PRIVATE_IPS",
  // Cluster mode: PostgreSQL holds the state a container loses when it is
  // replaced. DATABASE_URL_FILE names a file GATEWAY_SECRET_FILES provides.
  "STATE_BACKEND",
  "DEPLOYMENT_ID",
  "DATABASE_URL_FILE",
  "DATABASE_TLS_MODE",
  "DATABASE_TLS_CA_FILE",
  "DATABASE_POOL_MAX",
  "DATABASE_CONNECT_TIMEOUT_MS",
  "DATABASE_ACQUIRE_TIMEOUT_MS",
  "DATABASE_STATEMENT_TIMEOUT_MS",
  "DATABASE_IDLE_IN_TRANSACTION_TIMEOUT_MS",
  "DATABASE_LOCK_TIMEOUT_MS",
  "DATABASE_OUTAGE_WAIT_MS",
  "DATABASE_STARTUP_RETRY_LIMIT",
  "DATABASE_AUTO_MIGRATE",
  "DATABASE_MIGRATION_STATEMENT_TIMEOUT_MS",
  "DISCOVERY_PROJECTOR_LEASE_TTL_MS",
  "DISCOVERY_PROJECTOR_POLL_MS",
  "DISCOVERY_PROJECTOR_BATCH",
  "ADMIN_LOGIN_KEYRING",
  "RATE_LIMIT_KEYRING",
  "CLUSTER_HEARTBEAT_MS",
  "CLUSTER_MEMBER_STALE_MS",
  "CLUSTER_MAINTENANCE_INTERVAL_MS",
  "CLUSTER_MAINTENANCE_LEASE_TTL_MS",
  "READINESS_PROBE_CACHE_MS",
  "CLUSTER_STATUS_EXPOSE_HOSTNAMES",
  "AUDIT_POSTGRES_RETENTION_DAYS",
  "AUTHORITY_EVENT_JOURNAL_CAPACITY",
  "AUTHORITY_EVENT_RETENTION_HOURS",
] as const;

export type GreenGatewayEnvKey = (typeof GREEN_GATEWAY_ENV_KEYS)[number];
export type GreenGatewayWorkerEnv = Partial<Record<GreenGatewayEnvKey, string>>;

export function buildGreenGatewayContainerEnv(
  env: object,
): Record<string, string> {
  const containerEnv: Record<string, string> = {};
  const bindings = env as Record<string, unknown>;

  // The Worker has no bundle mount or durable ledger. Check selectors before
  // the forwarding filter drops blank values and bindings outside its list.
  if ("GATEWAY_CONFIG_SOURCE" in bindings) {
    const source = bindings.GATEWAY_CONFIG_SOURCE;
    if (source === "bundle" || source === "ledger") {
      throw new Error("source.mode_unavailable: GATEWAY_CONFIG_SOURCE");
    }
    if (source !== "environment") {
      throw new Error("source.invalid_selector: GATEWAY_CONFIG_SOURCE");
    }
  }
  for (const locator of ["GATEWAY_CONFIG_BUNDLE", "GATEWAY_STATE_DIR"]) {
    if (locator in bindings) {
      throw new Error(`source.selector_without_mode: ${locator}`);
    }
  }
  // The gateway refuses to start under required authority evidence until a
  // configuration activation can be evidenced (issue #1007). Refuse it here,
  // where the operator sees it, rather than start a container that exits.
  if (bindings.AUTHORITY_EVIDENCE_DURABILITY === "required") {
    throw new Error(
      "authority_evidence.activation_unevidenced: AUTHORITY_EVIDENCE_DURABILITY",
    );
  }

  for (const key of GREEN_GATEWAY_ENV_KEYS) {
    const value = bindings[key];
    if (typeof value === "string" && value.trim().length > 0) {
      containerEnv[key] = value;
    }
  }

  containerEnv.LISTEN_ADDR = `0.0.0.0:${CONTAINER_PORT}`;
  return containerEnv;
}
