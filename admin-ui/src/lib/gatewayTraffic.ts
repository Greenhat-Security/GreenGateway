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
 * ones stay, as does anything whose request outcome is not loaded. Callers may
 * send their own request IDs, so an ID that any other request also used hides
 * nothing.
 */
export function withoutRoutineGatewayEvents<T extends ObservedEvent>(events: readonly T[]): T[] {
  const reads = new Set<string>();
  const others = new Set<string>();
  for (const { event_type, request_id, payload } of events) {
    const { method, path, status } = payload;
    const read = (method === undefined || method === 'GET' || method === 'HEAD')
      && (path === undefined || (typeof path === 'string' && isGatewayPath(path)));
    if (event_type === 'http.request_observed') {
      const routine = read && method !== undefined && path !== undefined
        && typeof status === 'number' && status < 400;
      (routine ? reads : others).add(request_id);
    } else if (ROUTINE_EVENTS.has(event_type) && !read) {
      others.add(request_id);
    }
  }
  return events.filter((event) =>
    !(ROUTINE_EVENTS.has(event.event_type) && reads.has(event.request_id) && !others.has(event.request_id)));
}
