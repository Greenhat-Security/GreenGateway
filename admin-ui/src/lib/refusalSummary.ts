import type { AuditEvent } from './audit';
import { auditReasonText } from './auditSummary';

export type RefusalGroup = {
  /** What happened, in words. */
  label: string;
  count: number;
  /** Distinct callers; an unidentified caller counts once. */
  callers: string[];
  /** The path refused most often in this group, when the events carry one. */
  topPath: string | null;
};

function text(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function labelFor(event: AuditEvent): string | null {
  const p = event.payload;
  const reason = text(p.reason) ?? text(p.policy_reason) ?? text(p.failure_reason) ?? text(p.auth_reason);
  switch (event.event_type) {
    case 'authz.denied':
      return `Refused by policy: ${reason ? auditReasonText(reason) : 'no reason recorded'}`;
    case 'auth.failure':
      return `Credential refused: ${reason ? auditReasonText(reason) : 'no reason recorded'}`;
    case 'tool.invoke_rejected':
      return `Tool call refused: ${reason ? auditReasonText(reason) : 'no reason recorded'}`;
    case 'http.request_observed':
      return p.status === 429 ? 'Rate limited' : null;
    default:
      return null;
  }
}

/**
 * The refusals among some events, grouped by why, most frequent first. It
 * counts only the events it is given: a page of the log, not the whole log.
 */
export function summarizeRefusals(events: readonly AuditEvent[]): RefusalGroup[] {
  const groups = new Map<string, { count: number; callers: Set<string>; paths: Map<string, number> }>();
  for (const event of events) {
    const label = labelFor(event);
    if (label === null) continue;
    const group = groups.get(label) ?? { count: 0, callers: new Set(), paths: new Map() };
    group.count += 1;
    group.callers.add(event.actor?.user_id ?? 'unidentified caller');
    const path = text(event.payload.path);
    if (path) group.paths.set(path, (group.paths.get(path) ?? 0) + 1);
    groups.set(label, group);
  }
  return [...groups.entries()]
    .map(([label, group]) => ({
      label,
      count: group.count,
      callers: [...group.callers].sort(),
      topPath: [...group.paths.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null,
    }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
}

export type RefusalRanking = {
  /** Who was refused most; a request refused before sign-in has no caller. */
  callers: Array<[string, number]>;
  addresses: Array<[string, number]>;
  paths: Array<[string, number]>;
};

function top(counts: Map<string, number>, limit: number): Array<[string, number]> {
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit);
}

/** The callers, addresses and paths refused most among some events. */
export function rankRefusals(events: readonly AuditEvent[], limit = 3): RefusalRanking {
  const callers = new Map<string, number>();
  const addresses = new Map<string, number>();
  const paths = new Map<string, number>();
  const bump = (counts: Map<string, number>, key: string | null) => {
    if (key) counts.set(key, (counts.get(key) ?? 0) + 1);
  };
  for (const event of events) {
    if (labelFor(event) === null) continue;
    bump(callers, event.actor?.user_id ?? 'not signed in');
    bump(addresses, text(event.source_ip));
    bump(paths, text(event.payload.path));
  }
  return { callers: top(callers, limit), addresses: top(addresses, limit), paths: top(paths, limit) };
}
