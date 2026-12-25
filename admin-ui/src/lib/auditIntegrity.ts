import { adminFetchJson } from './api';
import { adminApiUrl } from './config';

/** What `GET /audit/integrity` answers, reduced to what the page shows. */
export type AuditIntegrity =
  | { kind: 'off' }
  | { kind: 'verified'; eventsChecked: number; eventsBeforeChain: number; prunedThrough: number | null }
  | { kind: 'failed'; failure: string; sequence: number | null; eventId: string | null };

const FAILURES: Record<string, string> = {
  anchor_invalid: 'the record of what retention removed does not match the key',
  sequence_gap: 'an entry is missing from the chain',
  event_missing: 'an event the chain names is gone from the log',
  event_altered: 'an event was changed after it was written',
  link_broken: 'the chain does not match the key from this entry on',
  event_outside_chain: 'an event was added to the log outside the gateway',
};

export function auditIntegrityFailureText(failure: string): string {
  return FAILURES[failure] ?? 'the chain could not be confirmed';
}

function count(value: unknown): number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

export function projectAuditIntegrity(body: unknown): AuditIntegrity | null {
  if (typeof body !== 'object' || body === null) return null;
  const value = body as Record<string, unknown>;
  if (value.enabled !== true) return value.enabled === false ? { kind: 'off' } : null;
  if (value.verified === true) {
    return {
      kind: 'verified',
      eventsChecked: count(value.events_checked),
      eventsBeforeChain: count(value.events_before_chain),
      prunedThrough: typeof value.pruned_through === 'number' ? count(value.pruned_through) : null,
    };
  }
  const failure =
    typeof value.first_failure === 'object' && value.first_failure !== null
      ? (value.first_failure as Record<string, unknown>)
      : {};
  return {
    kind: 'failed',
    failure: typeof failure.kind === 'string' ? failure.kind : 'unknown',
    sequence: typeof failure.sequence === 'number' ? count(failure.sequence) : null,
    eventId: typeof failure.event_id === 'string' ? failure.event_id.slice(0, 128) : null,
  };
}

export async function checkAuditIntegrity(signal?: AbortSignal): Promise<AuditIntegrity | null> {
  return projectAuditIntegrity(
    await adminFetchJson<unknown>(adminApiUrl('/audit/integrity'), { signal }),
  );
}
