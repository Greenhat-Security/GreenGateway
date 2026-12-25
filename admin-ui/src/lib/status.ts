import { adminFetchJson } from './api';
import { adminApiUrl } from './config';

export type GatewayStatus = {
  version: string;
  uptime_seconds: number;
  listen_addr: string;
  auth_enabled: boolean;
  rbac: {
    policy_loaded: boolean;
    policy_id: string | null;
  };
  audit_sinks: {
    stdout: boolean;
    file: boolean;
    sqlite: boolean;
    broadcast: boolean;
  };
  rate_limits: {
    read: RateLimitStatus;
    write: RateLimitStatus;
  };
  cors_allow_origins: string[];
  trust_proxy_headers: boolean;
  csrf_enabled: boolean;
  egress: {
    allowed_hosts_count: number;
    nat64_prefixes_count: number;
    deny_private_ips: boolean;
  };
  /** Absent on gateways that predate it. */
  lifecycle?: { phase: string; accepting_work: boolean };
  /** Change-control and audit settings in force; absent on gateways that predate it. */
  governance?: {
    policy_approval_required: boolean;
    /** null when audit events are never deleted. */
    audit_retention_days: number | null;
    audit_tamper_evident: boolean;
  };
  /** The proxy's upstream pools; absent when the gateway proxies nothing. */
  upstream?: { ready: boolean; pools: UpstreamPoolStatus[] };
};

export type UpstreamPoolStatus = {
  pool_id: string;
  required_for_readiness: boolean;
  minimum_healthy: number;
  eligible_endpoints: number;
  total_endpoints: number;
  ready: boolean;
  /** false when the pool has no health check; absent on gateways that predate it. */
  health_checked?: boolean;
  endpoints: {
    endpoint_id: string;
    state: string;
    last_checked: string | null;
    last_failure_category: string | null;
  }[];
};

export type RateLimitStatus = {
  requests_per_second: number;
  burst: number;
};

export function fetchGatewayStatus(): Promise<GatewayStatus> {
  return adminFetchJson<GatewayStatus>(adminApiUrl('/status'));
}
