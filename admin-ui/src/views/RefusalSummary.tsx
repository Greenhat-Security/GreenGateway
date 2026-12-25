import { useMemo } from 'react';

import type { AuditEvent } from '../lib/audit';
import { rankRefusals, summarizeRefusals } from '../lib/refusalSummary';

const SHOWN = 5;

/** What was refused among the events on the page, and why, before the rows. */
export function RefusalSummary({ events }: { events: readonly AuditEvent[] }) {
  const groups = useMemo(() => summarizeRefusals(events), [events]);
  const ranking = useMemo(() => rankRefusals(events), [events]);
  if (groups.length === 0) return null;
  const total = groups.reduce((sum, group) => sum + group.count, 0);
  return (
    <section className="panel refusal-summary" aria-labelledby="refusal-summary-heading">
      <h3 id="refusal-summary-heading">
        {total} {total === 1 ? 'refusal' : 'refusals'} in the {events.length} events loaded
      </h3>
      <ul>
        {groups.slice(0, SHOWN).map((group) => (
          <li key={group.label}>
            <strong>{group.count}×</strong> {group.label}
            <span className="refusal-summary-detail">
              {' '}
              {group.callers.length === 1
                ? `from ${group.callers[0]}`
                : `from ${group.callers.length} callers`}
              {group.topPath ? `, most often on ${group.topPath}` : ''}
            </span>
          </li>
        ))}
      </ul>
      {groups.length > SHOWN ? (
        <p className="rule-hint">And {groups.length - SHOWN} more kinds. Narrow the filters to see them.</p>
      ) : null}
      <dl className="refusal-ranking">
        <Ranked title="Refused most, by caller" rows={ranking.callers} />
        <Ranked title="By address" rows={ranking.addresses} />
        <Ranked title="By path" rows={ranking.paths} />
      </dl>
      <p className="rule-hint">
        This counts the rows loaded below, not the whole log. Load more or widen the time range
        for a fuller count.
      </p>
    </section>
  );
}

function Ranked({ title, rows }: { title: string; rows: Array<[string, number]> }) {
  if (rows.length === 0) return null;
  return (
    <div>
      <dt>{title}</dt>
      <dd>
        {rows.map(([name, count]) => (
          <span key={name} className="refusal-ranking-row">
            <code>{name}</code> {count}×
          </span>
        ))}
      </dd>
    </div>
  );
}
