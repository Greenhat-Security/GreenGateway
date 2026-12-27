import type { TrafficEndpoint } from './traffic';

export type Coverage = 'covered' | 'uncovered' | 'unknown';
export type Flow = { source: string; destination: string; count: number; coverage: Coverage; endpoint: TrafficEndpoint };
export const UNKNOWN_DESTINATION = 'Destination not recorded';
export const NO_PROXY_DISPATCH = 'No proxy dispatch';
export function destinationLabel(value: string | null): string {
  if (value === null) return NO_PROXY_DISPATCH;
  if (!value) return UNKNOWN_DESTINATION;
  try { const url = new URL(value); return ['http:', 'https:'].includes(url.protocol) ? url.origin : UNKNOWN_DESTINATION; }
  catch { return UNKNOWN_DESTINATION; }
}
const count = (value: number) => Number.isSafeInteger(value) && value > 0 ? value : 0;
export const endpointKey = (endpoint: TrafficEndpoint) => `${endpoint.method} ${endpoint.endpoint_template}`;

/** Keep legacy observations visible, without inventing a destination or decision. */
export function trafficFlows(endpoints: TrafficEndpoint[]): Flow[] {
  return endpoints.flatMap(endpoint => {
    let remaining = count(endpoint.call_count);
    const flows: Flow[] = [];
    for (const context of endpoint.routing_contexts ?? []) {
      const amount = Math.min(remaining, count(context.call_count));
      if (!amount) continue;
      remaining -= amount;
      // Principal-scoped rules cover only some callers; do not label them as
      // either endpoint-wide coverage or the absence of a matching rule.
      const coverage: Coverage = !endpoint.routing_context_known ? 'unknown' : context.coverage_scope === 'endpoint' && context.covered_by_rule
        ? 'covered' : context.coverage_scope === 'none' ? 'uncovered' : 'unknown';
      flows.push({ source: endpoint.method, destination: destinationLabel(context.upstream_origin), count: amount, coverage, endpoint });
    }
    if (remaining) flows.push({ source: endpoint.method, destination: UNKNOWN_DESTINATION, count: remaining, coverage: 'unknown', endpoint });
    return flows;
  });
}

export function summarizeDestinations(flows: Flow[]) {
  const groups = new Map<string, { name: string; total: number; covered: number; uncovered: number; unknown: number; methods: Map<string, number>; endpoints: Map<string, TrafficEndpoint> }>();
  for (const flow of flows) {
    const group = groups.get(flow.destination) ?? { name: flow.destination, total: 0, covered: 0, uncovered: 0, unknown: 0, methods: new Map(), endpoints: new Map() };
    group.total += flow.count; group[flow.coverage] += flow.count;
    group.methods.set(flow.source, (group.methods.get(flow.source) ?? 0) + flow.count);
    group.endpoints.set(endpointKey(flow.endpoint), flow.endpoint);
    groups.set(group.name, group);
  }
  return [...groups.values()].sort((a, b) => b.total - a.total || a.name.localeCompare(b.name));
}
