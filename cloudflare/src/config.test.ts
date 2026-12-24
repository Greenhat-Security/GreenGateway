import { describe, expect, it } from "vitest";

import {
  buildGreenGatewayContainerEnv,
  CONTAINER_PING_ENDPOINT,
  CONTAINER_PORT,
  GREEN_GATEWAY_ENV_KEYS,
} from "./config";

const CONNECTION_ENV_KEYS = [
  "CONNECTIONS_SQLITE_PATH",
  "CONNECTION_SECRETS_ROOT",
  "CONNECTION_SECRET_ALIASES",
  "CONNECTION_LOCAL_SECRET_KEYRING",
] as const;

describe("buildGreenGatewayContainerEnv", () => {
  it("uses the process-only liveness probe for container supervision", () => {
    expect(CONTAINER_PING_ENDPOINT).toBe("localhost/livez");
  });

  it("forces the container to listen on the Cloudflare-routed port", () => {
    const env = buildGreenGatewayContainerEnv({
      LISTEN_ADDR: "127.0.0.1:9999",
      UPSTREAM_URL: "https://api.example.com",
    });

    expect(env.LISTEN_ADDR).toBe(`0.0.0.0:${CONTAINER_PORT}`);
    expect(env.UPSTREAM_URL).toBe("https://api.example.com");
  });

  it("passes only supported non-empty string settings into the container", () => {
    const env = buildGreenGatewayContainerEnv({
      AUTH_MODE: "observe",
      JWT_JWKS_URL: "   ",
      CLOUDFLARE_API_TOKEN: "secret",
      GREENGATEWAY_CONTAINER: {},
      RATE_LIMIT_READ_RPS: 1,
    });

    expect(env).toMatchObject({
      LISTEN_ADDR: "0.0.0.0:8080",
      AUTH_MODE: "observe",
    });
    expect(env).not.toHaveProperty("JWT_JWKS_URL");
    expect(env).not.toHaveProperty("CLOUDFLARE_API_TOKEN");
    expect(env).not.toHaveProperty("RATE_LIMIT_READ_RPS");
  });

  it("projects explicit environment mode the same way as the default", () => {
    const settings = { ADMIN_PREFIX: "/control" };
    expect(buildGreenGatewayContainerEnv({
      ...settings,
      GATEWAY_CONFIG_SOURCE: "environment",
    })).toEqual(buildGreenGatewayContainerEnv(settings));
  });

  it.each(["bundle", "ledger"])("refuses %s mode before container startup", (source) => {
    expect(() => buildGreenGatewayContainerEnv({
      GATEWAY_CONFIG_SOURCE: source,
      GATEWAY_CONFIG_BUNDLE: "/private/bundle",
      GATEWAY_STATE_DIR: "/private/state",
    })).toThrow(new Error("source.mode_unavailable: GATEWAY_CONFIG_SOURCE"));
  });

  it.each(["", " ", "environment ", "Environment", "private-value", 42])(
    "refuses malformed source bindings without echoing the value",
    (source) => {
      expect(() => buildGreenGatewayContainerEnv({ GATEWAY_CONFIG_SOURCE: source }))
        .toThrow(new Error("source.invalid_selector: GATEWAY_CONFIG_SOURCE"));
    },
  );

  it.each(["GATEWAY_CONFIG_BUNDLE", "GATEWAY_STATE_DIR"])(
    "refuses a present %s binding in implicit and explicit environment mode",
    (locator) => {
      for (const value of ["", "/private/locator"]) {
        const bindings = { [locator]: value };
        const error = new Error(`source.selector_without_mode: ${locator}`);
        expect(() => buildGreenGatewayContainerEnv(bindings)).toThrow(error);
        expect(() => buildGreenGatewayContainerEnv({
          ...bindings,
          GATEWAY_CONFIG_SOURCE: "environment",
        })).toThrow(error);
      }
    },
  );

  it("does not allow a split admin listener because the Worker exposes one container port", () => {
    expect(GREEN_GATEWAY_ENV_KEYS).not.toContain("ADMIN_LISTEN_ADDR");
  });

  it("passes the complete trusted proxy boundary into the container", () => {
    const env = buildGreenGatewayContainerEnv({
      TRUST_PROXY_HEADERS: "true",
      TRUSTED_PROXY_CIDRS: "10.0.0.0/8,2001:db8:1234::/48",
    });

    expect(env).toMatchObject({
      TRUST_PROXY_HEADERS: "true",
      TRUSTED_PROXY_CIDRS: "10.0.0.0/8,2001:db8:1234::/48",
    });
  });

  it("forwards the complete graceful-shutdown budget", () => {
    const env = buildGreenGatewayContainerEnv({
      SHUTDOWN_DRAIN_DELAY_MS: "5000",
      SHUTDOWN_TIMEOUT_MS: "30000",
      AUDIT_DRAIN_TIMEOUT_MS: "5000",
    });

    expect(env).toMatchObject({
      SHUTDOWN_DRAIN_DELAY_MS: "5000",
      SHUTDOWN_TIMEOUT_MS: "30000",
      AUDIT_DRAIN_TIMEOUT_MS: "5000",
    });
  });

  it("forwards the audit durability mode, its bound, and its store of record", () => {
    const env = buildGreenGatewayContainerEnv({
      AUDIT_DURABILITY: "required",
      AUDIT_DURABILITY_TIMEOUT_MS: "5000",
      AUDIT_SQLITE_PATH: "/tmp/greengateway-audit.sqlite",
    });

    expect(env).toMatchObject({
      AUDIT_DURABILITY: "required",
      AUDIT_DURABILITY_TIMEOUT_MS: "5000",
      AUDIT_SQLITE_PATH: "/tmp/greengateway-audit.sqlite",
    });
  });

  it("forwards the authority evidence durability mode and its delivery settings", () => {
    const env = buildGreenGatewayContainerEnv({
      AUTHORITY_EVIDENCE_DURABILITY: "best_effort",
      AUTHORITY_EVENT_SINK: "file",
      AUTHORITY_EVENT_FORMAT: "qualified_v1",
      AUTHORITY_EVENT_FILE: "/tmp/greengateway-authority-events.jsonl",
      AUTHORITY_PSEUDONYM_KEY_ALIAS: "pseudonym-current",
      AUTHORITY_PSEUDONYM_PREVIOUS_KEY_ALIAS: "pseudonym-previous",
    });

    expect(env).toMatchObject({
      AUTHORITY_EVIDENCE_DURABILITY: "best_effort",
      AUTHORITY_EVENT_SINK: "file",
      AUTHORITY_EVENT_FORMAT: "qualified_v1",
      AUTHORITY_EVENT_FILE: "/tmp/greengateway-authority-events.jsonl",
      AUTHORITY_PSEUDONYM_KEY_ALIAS: "pseudonym-current",
      AUTHORITY_PSEUDONYM_PREVIOUS_KEY_ALIAS: "pseudonym-previous",
    });
  });

  it("refuses required authority evidence durability", () => {
    // The gateway refuses to start under required authority evidence until
    // configuration activation is evidenced (issue #1007), so the Worker
    // refuses it up front instead of starting a container that exits.
    expect(() => buildGreenGatewayContainerEnv({
      AUTHORITY_EVIDENCE_DURABILITY: "required",
      AUTHORITY_EVENT_SINK: "log",
      AUTHORITY_PSEUDONYM_KEY_ALIAS: "pseudonym-current",
    })).toThrow(new Error("authority_evidence.activation_unevidenced: AUTHORITY_EVIDENCE_DURABILITY"));
    // A value the gateway would refuse as malformed is still forwarded, so
    // the container reports it as the configuration compiler does.
    expect(buildGreenGatewayContainerEnv({ AUTHORITY_EVIDENCE_DURABILITY: "Required" }))
      .toMatchObject({ AUTHORITY_EVIDENCE_DURABILITY: "Required" });
  });

  it("forwards bounded login, session, discovery, and NAT64 settings", () => {
    const env = buildGreenGatewayContainerEnv({
      ADMIN_LOGIN_PENDING_TTL_SECS: "600",
      ADMIN_LOGIN_PENDING_MAX_ENTRIES: "1024",
      ADMIN_LOGIN_PENDING_MAX_PER_IP: "8",
      ADMIN_SESSION_MODE: "standalone_memory",
      ADMIN_SESSION_TTL_SECS: "3600",
      ADMIN_SESSION_IDLE_TIMEOUT_SECS: "900",
      ADMIN_SESSION_MAX_ENTRIES: "1024",
      DISCOVERY_ENDPOINT_LIMIT: "10000",
      EGRESS_NAT64_PREFIXES: "64:ff9b::/96",
    });

    expect(env).toMatchObject({
      ADMIN_LOGIN_PENDING_TTL_SECS: "600",
      ADMIN_LOGIN_PENDING_MAX_ENTRIES: "1024",
      ADMIN_LOGIN_PENDING_MAX_PER_IP: "8",
      ADMIN_SESSION_MODE: "standalone_memory",
      ADMIN_SESSION_TTL_SECS: "3600",
      ADMIN_SESSION_IDLE_TIMEOUT_SECS: "900",
      ADMIN_SESSION_MAX_ENTRIES: "1024",
      DISCOVERY_ENDPOINT_LIMIT: "10000",
      EGRESS_NAT64_PREFIXES: "64:ff9b::/96",
    });
  });

  it("explicitly supports every Connections storage and secret setting", () => {
    for (const key of CONNECTION_ENV_KEYS) {
      expect(GREEN_GATEWAY_ENV_KEYS).toContain(key);
    }

    const env = buildGreenGatewayContainerEnv({
      CONNECTIONS_SQLITE_PATH: "/data/connections.sqlite",
      CONNECTION_SECRETS_ROOT: "/run/secrets/greengateway",
      CONNECTION_SECRET_ALIASES:
        '[{"id":"billing-token","label":"Billing token","source":{"type":"environment","key":"GGW_BILLING_TOKEN"}}]',
      CONNECTION_LOCAL_SECRET_KEYRING:
        '[{"id":"primary","file":"primary.key","role":"primary"}]',
    });

    expect(env).toMatchObject({
      CONNECTIONS_SQLITE_PATH: "/data/connections.sqlite",
      CONNECTION_SECRETS_ROOT: "/run/secrets/greengateway",
      CONNECTION_SECRET_ALIASES:
        '[{"id":"billing-token","label":"Billing token","source":{"type":"environment","key":"GGW_BILLING_TOKEN"}}]',
      CONNECTION_LOCAL_SECRET_KEYRING:
        '[{"id":"primary","file":"primary.key","role":"primary"}]',
    });
  });

  it("omits unset, empty, non-string, and whitespace-only Connections settings", () => {
    const env = buildGreenGatewayContainerEnv({
      CONNECTIONS_SQLITE_PATH: "",
      CONNECTION_SECRETS_ROOT: " \t ",
      CONNECTION_SECRET_ALIASES: undefined,
      CONNECTION_LOCAL_SECRET_KEYRING: [],
    });

    for (const key of CONNECTION_ENV_KEYS) {
      expect(env).not.toHaveProperty(key);
    }
  });

  it("forwards a lone comma, which the gateway reads as an explicit empty list", () => {
    const lists = [
      "AUTH_EXEMPT_PATHS",
      "RBAC_EXEMPT_PATHS",
      "CSRF_EXEMPT_PATHS",
      "VALIDATION_ALLOWED_CONTENT_TYPES",
    ] as const;

    const blank = buildGreenGatewayContainerEnv(
      Object.fromEntries(lists.map((key) => [key, " "])),
    );
    const cleared = buildGreenGatewayContainerEnv(
      Object.fromEntries(lists.map((key) => [key, ","])),
    );

    for (const key of lists) {
      expect(GREEN_GATEWAY_ENV_KEYS).toContain(key);
      expect(blank).not.toHaveProperty(key);
      expect(cleared[key]).toBe(",");
    }
  });

  it("forwards cluster mode with the secret files it reads its database from", () => {
    const settings = {
      GATEWAY_SECRET_FILES: '{"database-url":{"text":"placeholder"}}',
      GATEWAY_SECRET_FILES_DIR: "/tmp/greengateway-secrets",
      STATE_BACKEND: "postgres",
      DEPLOYMENT_ID: "example",
      DATABASE_URL_FILE: "/tmp/greengateway-secrets/database-url",
      DATABASE_TLS_CA_FILE: "/tmp/greengateway-secrets/database-ca",
      CONNECTION_SECRETS_ROOT: "/tmp/greengateway-secrets",
      RATE_LIMIT_KEYRING:
        '[{"id":"rate-v1","file":"rate-limit.primary","role":"primary"}]',
      ADMIN_LOGIN_KEYRING:
        '[{"id":"login-v1","file":"admin-login.primary","role":"primary"}]',
    };

    // The blank AUDIT_SQLITE_PATH is how a deployment clears the wrapper's
    // default, which cluster mode refuses.
    const env = buildGreenGatewayContainerEnv({ ...settings, AUDIT_SQLITE_PATH: "" });

    expect(env).toEqual({ ...settings, LISTEN_ADDR: `0.0.0.0:${CONTAINER_PORT}` });
  });

  it("does not expand environment aliases outside the exact forwarding allowlist", () => {
    const aliases =
      '[{"id":"billing-token","label":"Billing token","source":{"type":"environment","key":"GGW_BILLING_TOKEN"}}]';
    const env = buildGreenGatewayContainerEnv({
      CONNECTION_SECRET_ALIASES: aliases,
      GGW_BILLING_TOKEN: "must-not-cross-the-worker-boundary",
      CLOUDFLARE_API_TOKEN: "must-not-cross-the-worker-boundary",
    });

    expect(env.CONNECTION_SECRET_ALIASES).toBe(aliases);
    expect(env).not.toHaveProperty("GGW_BILLING_TOKEN");
    expect(env).not.toHaveProperty("CLOUDFLARE_API_TOKEN");
  });
});

