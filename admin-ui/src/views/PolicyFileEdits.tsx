import { policyChangeSentence } from '../lib/policyChangeDetail';
import { useEffect, useState } from 'react';

import { type AuditEvent, emptyAuditFilters, fetchAuditEvents } from '../lib/audit';
import { EventTime } from './EventTime';

const SHOWN = 10;

function count(value: unknown): number | null {
  return typeof value === 'number' ? value : null;
}

function change(noun: string, before: unknown, after: unknown): string | null {
  const now = count(after);
  if (now === null) return null;
  const was = count(before);
  return was === null || was === now ? `${now} ${noun}` : `${noun} ${was} to ${now}`;
}

/** What one reload of the policy file did, in words. */
export function fileEditSentence(event: AuditEvent): string {
  const p = event.payload;
  if (event.event_type === 'policy.file_reload_failed') {
    const reason = typeof p.reason === 'string' ? p.reason : 'no reason recorded';
    return `The file could not be read, so the policy in force did not change: ${reason}`;
  }
  const parts = [
    change('roles', p.previous_roles, p.roles),
    change('routes', p.previous_routes, p.routes),
    change('rules', p.previous_rules, p.rules),
  ].filter((part): part is string => part !== null);
  if (
    typeof p.default_action === 'string' &&
    typeof p.previous_default_action === 'string' &&
    p.default_action !== p.previous_default_action
  ) {
    parts.push(`default ${p.previous_default_action} to ${p.default_action}`);
  }
  return `The policy in force was replaced from the file${parts.length > 0 ? `: ${parts.join(', ')}` : ''}.${policyChangeSentence(p.changes)}`;
}

/**
 * Edits made to the policy file on the host. They change what the gateway
 * enforces without an admin, an approval or a version, so History lists them
 * apart, from the audit log. Shown only to someone who may read that log.
 */
export function PolicyFileEdits({ canReadAudit }: { canReadAudit: boolean }) {
  const [events, setEvents] = useState<AuditEvent[] | null>(null);

  useEffect(() => {
    if (!canReadAudit) return;
    const controller = new AbortController();
    const load = (eventType: string) =>
      fetchAuditEvents({ ...emptyAuditFilters(), eventType }, undefined, {
        limit: SHOWN,
        signal: controller.signal,
      }).then((page) => page.events);
    Promise.all([load('policy.file_reloaded'), load('policy.file_reload_failed')])
      .then(([reloaded, failed]) => {
        setEvents(
          [...reloaded, ...failed]
            .sort((a, b) => b.timestamp.localeCompare(a.timestamp))
            .slice(0, SHOWN),
        );
      })
      .catch(() => {
        if (!controller.signal.aborted) setEvents([]);
      });
    return () => controller.abort();
  }, [canReadAudit]);

  if (!canReadAudit || events === null || events.length === 0) return null;
  return (
    <section className="panel policy-file-edits" aria-labelledby="policy-file-edits-heading">
      <h3 id="policy-file-edits-heading">Edits made directly to the policy file</h3>
      <p className="rule-order-note">
        Someone with access to the host changed the policy file. Such an edit names nobody, needs
        no approval and makes no version above, so it cannot be rolled back from this page.
      </p>
      <ul>
        {events.map((event) => (
          <li key={event.event_id}>
            <EventTime value={event.timestamp} />{' '}
            <span
              className={`badge ${event.event_type === 'policy.file_reload_failed' ? 'danger' : 'warning'}`}
            >
              {event.event_type === 'policy.file_reload_failed' ? 'Failed' : 'File edit'}
            </span>{' '}
            {fileEditSentence(event)}
          </li>
        ))}
      </ul>
    </section>
  );
}
