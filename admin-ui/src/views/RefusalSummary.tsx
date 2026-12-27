import { useEffect, useMemo, useRef, useState } from 'react';

import type { AuditEvent, AuditFilters } from '../lib/audit';
import { collectAuditEvents, type AuditCollection } from '../lib/auditExport';
import { withoutRoutineGatewayEvents } from '../lib/gatewayTraffic';
import { rankRefusals, summarizeRefusals } from '../lib/refusalSummary';

const SHOWN = 5;

type Count =
  | { kind: 'idle' }
  | { kind: 'counting'; read: number }
  | { kind: 'failed' }
  | ({ kind: 'done' } & AuditCollection);

/**
 * What was refused, and why, before the rows. It starts from the rows on the
 * page; when the log holds more that match, `more` lets the reader have every
 * matching record counted instead.
 */
export function RefusalSummary({
  events,
  more,
}: {
  events: readonly AuditEvent[];
  /**
   * Present when the search matched more records than the page holds: the
   * filters of that search, and whether the page shows the gateway's own
   * routine events.
   */
  more?: { filters: AuditFilters; withRoutineGatewayEvents: boolean };
}) {
  const [count, setCount] = useState<Count>({ kind: 'idle' });
  const running = useRef<AbortController | null>(null);
  const filtersKey = more ? JSON.stringify(more.filters) : null;
  // A count belongs to one search. Another search starts from its own page.
  useEffect(() => {
    setCount({ kind: 'idle' });
    return () => running.current?.abort();
  }, [filtersKey]);

  const withRoutine = more?.withRoutineGatewayEvents ?? true;
  const source = useMemo(() => {
    if (count.kind !== 'done') return events;
    return withRoutine ? count.events : withoutRoutineGatewayEvents(count.events);
  }, [count, events, withRoutine]);
  const groups = useMemo(() => summarizeRefusals(source), [source]);
  const ranking = useMemo(() => rankRefusals(source), [source]);
  if (groups.length === 0 && !more) return null;
  const total = groups.reduce((sum, group) => sum + group.count, 0);

  async function countAll() {
    if (!more) return;
    running.current?.abort();
    const controller = new AbortController();
    running.current = controller;
    setCount({ kind: 'counting', read: 0 });
    try {
      const all = await collectAuditEvents(more.filters, {
        signal: controller.signal,
        onProgress: (read) => setCount({ kind: 'counting', read }),
      });
      setCount({ kind: 'done', ...all });
    } catch {
      if (!controller.signal.aborted) setCount({ kind: 'failed' });
    }
  }

  const refusals = `${total} ${total === 1 ? 'refusal' : 'refusals'}`;
  let heading = `${refusals} in the ${events.length} events loaded`;
  if (count.kind === 'done') {
    heading = count.truncated
      ? `${refusals} in the newest ${count.events.length} matching events`
      : `${refusals} in all ${count.events.length} matching events`;
  } else if (!more) {
    heading = `${refusals} in all ${events.length} matching events`;
  }

  return (
    <section className="panel refusal-summary" aria-labelledby="refusal-summary-heading">
      <h3 id="refusal-summary-heading">{heading}</h3>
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
      <p className="rule-hint" role="status">
        {summaryNote(count, more !== undefined)}
      </p>
      {more && count.kind !== 'done' ? (
        <button
          type="button"
          className="secondary-button"
          disabled={count.kind === 'counting'}
          onClick={countAll}
        >
          {count.kind === 'counting' ? `Counting, ${count.read} read` : 'Count every matching record'}
        </button>
      ) : null}
    </section>
  );
}

function summaryNote(count: Count, hasMore: boolean): string {
  if (count.kind === 'done') {
    return count.truncated
      ? `The log holds more matching records than one count reads. These are the newest ${count.events.length}. Narrow the time range for an exact count.`
      : 'This counts every record that matches the filters, as of when it was counted.';
  }
  if (count.kind === 'failed') {
    return 'The full count could not be read, so this still counts only the rows loaded below.';
  }
  return hasMore
    ? 'This counts the rows loaded below, not the whole log. More records match these filters.'
    : 'This counts every record that matches the filters.';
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
