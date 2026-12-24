import { adminFetchJson } from './api';
import { JsonObject } from './audit';
import { adminApiUrl } from './config';

export const SIGNAL_PAGE_LIMIT = 50;

export type SignalState = 'open' | 'acknowledged' | 'dismissed';

export type SignalTarget = {
  kind: string;
  identity: JsonObject;
};

export type DiscoverySignal = {
  id: string;
  signal_type: string;
  target: SignalTarget;
  explanation: string;
  evidence: JsonObject;
  state: SignalState;
  created_at: string;
  updated_at: string;
  transitioned_at: string | null;
  transitioned_by: string | null;
};

export type EndpointSignalTarget = {
  method: string;
  endpoint_template: string;
};

export type SignalListResponse = {
  signals: DiscoverySignal[];
  next_cursor: string | null;
};

export type SignalFilters = {
  state: SignalState | '';
  signalType: string;
  targetKind: string;
  targetKey: string;
};

export function emptySignalFilters(): SignalFilters {
  return {
    state: 'open',
    signalType: '',
    targetKind: '',
    targetKey: '',
  };
}

export function endpointSignalTargetKey(
  method: string,
  endpointTemplate: string,
): string {
  return `${method} ${endpointTemplate}`;
}

export function signalsPathForEndpoint(
  method: string,
  endpointTemplate: string,
): string {
  const params = new URLSearchParams();
  params.set('state', 'open');
  params.set('target_kind', 'endpoint');
  params.set('target_key', endpointSignalTargetKey(method, endpointTemplate));

  return `/signals?${params.toString()}`;
}

export function buildSignalQueryParams(
  filters: SignalFilters,
  cursor?: string | null,
): URLSearchParams {
  const params = new URLSearchParams();

  if (filters.state) {
    params.set('state', filters.state);
  }
  appendTrimmed(params, 'signal_type', filters.signalType);
  appendTrimmed(params, 'target_kind', filters.targetKind);
  appendTrimmed(params, 'target_key', filters.targetKey);
  params.set('limit', String(SIGNAL_PAGE_LIMIT));

  if (cursor) {
    params.set('cursor', cursor);
  }

  return params;
}

export function fetchSignals(
  filters: SignalFilters,
  cursor?: string | null,
): Promise<SignalListResponse> {
  const params = buildSignalQueryParams(filters, cursor);

  return adminFetchJson<SignalListResponse>(
    adminApiUrl(`/signals?${params.toString()}`),
  );
}

export function acknowledgeSignal(id: string): Promise<DiscoverySignal> {
  return transitionSignal(id, 'acknowledge');
}

export function dismissSignal(id: string): Promise<DiscoverySignal> {
  return transitionSignal(id, 'dismiss');
}

export function signalMatchesFilters(
  signal: DiscoverySignal,
  filters: SignalFilters,
): boolean {
  if (filters.state && signal.state !== filters.state) {
    return false;
  }
  if (
    filters.signalType.trim().length > 0 &&
    signal.signal_type !== filters.signalType.trim()
  ) {
    return false;
  }
  if (filters.targetKind.trim().length > 0) {
    if (signal.target.kind !== filters.targetKind.trim()) {
      return false;
    }
  }
  if (filters.targetKey.trim().length > 0) {
    if (targetKeyForSignal(signal) !== filters.targetKey.trim()) {
      return false;
    }
  }

  return true;
}

export function targetKeyForSignal(signal: DiscoverySignal): string | null {
  const endpointTarget = endpointTargetForSignal(signal);
  if (endpointTarget) {
    return endpointSignalTargetKey(
      endpointTarget.method,
      endpointTarget.endpoint_template,
    );
  }

  return null;
}

/** The gateway writes nanosecond timestamps into the sentence; nobody reads those. */
export function readableExplanation(explanation: string): string {
  return explanation.replace(
    /(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?Z/g,
    '$1 $2 UTC',
  );
}

export function displaySignalTarget(signal: DiscoverySignal): string {
  const endpointTarget = endpointTargetForSignal(signal);
  if (endpointTarget) {
    return `${endpointTarget.method} ${endpointTarget.endpoint_template}`;
  }

  // The issuer and auth method that complete this identity are in the evidence.
  const { method, endpoint_template: endpoint, principal } = signal.target.identity;
  if (
    signal.target.kind === 'principal_endpoint' &&
    typeof method === 'string' &&
    typeof endpoint === 'string' &&
    typeof principal === 'string'
  ) {
    return `${method} ${endpoint} by ${principal}`;
  }

  return `${signal.target.kind} ${JSON.stringify(signal.target.identity)}`;
}

export function endpointTargetForSignal(
  signal: DiscoverySignal,
): EndpointSignalTarget | null {
  if (signal.target.kind !== 'endpoint') {
    return null;
  }

  const method = signal.target.identity.method;
  const endpointTemplate = signal.target.identity.endpoint_template;
  if (typeof method === 'string' && typeof endpointTemplate === 'string') {
    return { method, endpoint_template: endpointTemplate };
  }

  return null;
}

function transitionSignal(
  id: string,
  transition: 'acknowledge' | 'dismiss',
): Promise<DiscoverySignal> {
  return adminFetchJson<DiscoverySignal>(
    adminApiUrl(`/signals/${encodeURIComponent(id)}/${transition}`),
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
    },
  );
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
