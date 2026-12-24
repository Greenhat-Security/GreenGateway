/**
 * The gateway's own requests (this console, the admin API and the gateway's
 * probes) are left out of the observation screens by default, so they do not
 * bury the traffic it protects. Nothing is removed from the records, and every
 * screen that hides something says how much and offers to show it.
 */
import { adminApiUrl, adminBasePath } from './config';

const GATEWAY_PATHS = ['/version', '/health', '/livez', '/readyz', '/startupz', '/metrics'];
const ROUTINE_EVENTS = new Set(['auth.success', 'authz.allowed', 'http.request_observed']);

export function isGatewayPath(path: string): boolean {
  const prefixes = [adminBasePath(), adminApiUrl('').replace(/\/+$/, '')];
  return GATEWAY_PATHS.includes(path)
    || prefixes.some((prefix) => path === prefix || path.startsWith(`${prefix}/`));
}

/** An endpoint the gateway answered itself: a proxied one is never its own. */
export function isGatewayEndpoint(endpoint: {
  endpoint_template: string;
  routing_contexts?: ReadonlyArray<{ upstream_origin: string | null }>;
}): boolean {
  return isGatewayPath(endpoint.endpoint_template)
    && !(endpoint.routing_contexts ?? []).some((context) => context.upstream_origin !== null);
}

type ObservedEvent = { event_type: string; request_id: string; payload: Record<string, unknown> };

/**
 * Drops the events of successful reads of the gateway itself. A refused or
 * failed request, a write, and any event that is not one of the three routine
 * ones stay, as does anything whose request outcome is not loaded.
 */
export function withoutRoutineGatewayEvents<T extends ObservedEvent>(events: readonly T[]): T[] {
  const routine = new Set<string>();
  for (const { event_type, request_id, payload } of events) {
    const { method, path, status } = payload;
    if (event_type === 'http.request_observed'
      && (method === 'GET' || method === 'HEAD')
      && typeof path === 'string' && isGatewayPath(path)
      && typeof status === 'number' && status < 400) {
      routine.add(request_id);
    }
  }
  return events.filter((event) => !(ROUTINE_EVENTS.has(event.event_type) && routine.has(event.request_id)));
}
