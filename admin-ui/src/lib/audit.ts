import { adminFetchJson } from './api';
import { adminApiUrl } from './config';

export type JsonObject = Record<string, unknown>;

export type AuditActor = {
  user_id: string;
  issuer?: string | null;
  roles: string[] | null;
  auth_mode: string;
};

export type AuditEvent = {
  event_id: string;
  event_type: string;
  timestamp: string;
  schema_version: number | string;
  request_id: string;
  source_ip: string;
  user_agent?: string | null;
  actor?: AuditActor | null;
  payload: JsonObject;
};

export type AuditQueryResponse = {
  events: AuditEvent[];
  next_cursor: number | null;
};

export type AuditFilters = {
  from: string;
  to: string;
  eventType: string;
  actor: string;
  path: string;
  status: string;
  requestId: string;
  /** The X-Request-Id a caller sent, which the gateway keeps beside its own. */
  clientRequestId: string;
  /** The client address an event records, matched whole. */
  sourceIp: string;
  /** An HTTP method, sent in upper case. */
  method: string;
  /** A reason code such as missing_permission. */
  reason: string;
};

export function emptyAuditFilters(): AuditFilters {
  return {
    from: '',
    to: '',
    eventType: '',
    actor: '',
    path: '',
    status: '',
    requestId: '',
    clientRequestId: '',
    sourceIp: '',
    method: '',
    reason: '',
  };
}

export function buildAuditQueryParams(
  filters: AuditFilters,
  beforeId?: number | null,
): URLSearchParams {
  const params = new URLSearchParams();

  appendDatetimeLocal(params, 'from', filters.from);
  appendDatetimeLocal(params, 'to', filters.to);
  appendTrimmed(params, 'event_type', filters.eventType);
  appendTrimmed(params, 'actor', filters.actor);
  appendTrimmed(params, 'path', filters.path);
  appendTrimmed(params, 'status', filters.status);
  appendTrimmed(params, 'request_id', filters.requestId);
  appendTrimmed(params, 'client_request_id', filters.clientRequestId);
  appendTrimmed(params, 'source_ip', filters.sourceIp);
  appendTrimmed(params, 'method', filters.method.toUpperCase());
  appendTrimmed(params, 'reason', filters.reason);

  if (beforeId !== undefined && beforeId !== null) {
    params.set('before_id', String(beforeId));
  }

  return params;
}

export function datetimeLocalToRfc3339(value: string): string {
  const trimmed = value.trim();
  const date = new Date(trimmed);
  return Number.isNaN(date.valueOf()) ? trimmed : date.toISOString();
}

export function fetchAuditEvents(
  filters: AuditFilters,
  beforeId?: number | null,
  options: { limit?: number; signal?: AbortSignal } = {},
): Promise<AuditQueryResponse> {
  const params = buildAuditQueryParams(filters, beforeId);
  if (options.limit !== undefined) {
    params.set('limit', String(options.limit));
  }
  const query = params.toString();
  const path = query.length > 0 ? `/audit?${query}` : '/audit';

  return adminFetchJson<AuditQueryResponse>(adminApiUrl(path), { signal: options.signal });
}

function appendTrimmed(
  params: URLSearchParams,
  name: string,
  value: string,
) {
  const trimmed = value.trim();
  if (trimmed.length > 0) {
    params.set(name, trimmed);
  }
}

function appendDatetimeLocal(
  params: URLSearchParams,
  name: string,
  value: string,
) {
  const trimmed = value.trim();
  if (trimmed.length > 0) {
    params.set(name, datetimeLocalToRfc3339(trimmed));
  }
}
