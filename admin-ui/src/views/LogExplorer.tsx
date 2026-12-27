import { FormEvent, Fragment, useEffect, useMemo, useState } from 'react';
import { RefusalSummary } from './RefusalSummary';
import { PrincipalLabel } from './PrincipalLabel';
import { hasServiceToken, principalFilterFor, NO_TOKEN_NAMES, TokenNamesSource, type TokenNames } from '../lib/tokenNames';
import { Link, useSearchParams } from 'react-router-dom';

import { AdminApiError } from '../lib/api';
import {
  AuditEvent,
  AuditFilters,
  emptyAuditFilters,
  fetchAuditEvents,
} from '../lib/audit';
import { LogExport } from './LogExport';
import { LogIntegrity } from './LogIntegrity';
import {
  AUDIT_REASON_CODES,
  COMMON_AUDIT_EVENT_TYPES,
  auditReasonText,
  summarizeAuditEvent,
} from '../lib/auditSummary';
import { FilterBar } from './FilterBar';
import { Icon } from '../navigation';
import { EventTime } from './EventTime';
import { GatewayTrafficToggle } from './GatewayTrafficToggle';
import { withoutRoutineGatewayEvents } from '../lib/gatewayTraffic';

type AuditLoadError = {
  kind:
    | 'unauthorized'
    | 'forbidden'
    | 'unavailable'
    | 'bad-request'
    | 'network'
    | 'generic';
  message: string;
};

export function LogExplorer() {
  // The applied filters live in the address, so a link opens the same search:
  // `?request_id=` names one request, `?event_type=authz.denied&path=/orders/*` a view.
  const [searchParams, setSearchParams] = useSearchParams();
  const linked = filtersFromParams(searchParams);
  const linkedKey = JSON.stringify(linked);
  const [filters, setFilters] = useState<AuditFilters>(linked);
  const [appliedFilters, setAppliedFilters] = useState<AuditFilters>(filters);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  // Names are asked for once a service token shows up, or someone types a caller.
  const [tokenNames, setTokenNames] = useState<TokenNames>(NO_TOKEN_NAMES);
  const wantsTokenNames =
    filters.actor.trim() !== '' || hasServiceToken(events.map((event) => event.actor?.user_id));
  const [nextCursor, setNextCursor] = useState<number | null>(null);
  const [expandedEventIds, setExpandedEventIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [isLoading, setIsLoading] = useState(true);
  const [isLoadingMore, setIsLoadingMore] = useState(false);
  const [error, setError] = useState<AuditLoadError | null>(null);
  const [showGateway, setShowGateway] = useState(false);
  // A search is never narrowed: only the unfiltered log leaves anything out.
  const unfiltered = Object.values(appliedFilters).every((value) => value.trim() === '');
  const quiet = unfiltered ? withoutRoutineGatewayEvents(events) : events;
  const visible = showGateway ? events : quiet;
  // One request writes several events (sign-in, decision, the request itself).
  const [byRequest, setByRequest] = useState(false);
  const rows = useMemo(
    () => (byRequest ? groupByRequest(visible) : visible.map((event) => ({ event, others: [] }))),
    [byRequest, visible],
  );

  useEffect(() => {
    if (linkedKey === JSON.stringify(appliedFilters)) return;
    setFilters(linked);
    setAppliedFilters(linked);
    // Only a new address changes the filters, not the filters changing.
  }, [linkedKey]);

  useEffect(() => {
    let isCurrent = true;

    async function loadFirstPage() {
      setIsLoading(true);
      setError(null);
      setExpandedEventIds(new Set());

      try {
        const response = await fetchAuditEvents(appliedFilters);
        if (!isCurrent) {
          return;
        }

        setEvents(response.events);
        setNextCursor(response.next_cursor);
      } catch (loadError) {
        if (!isCurrent) {
          return;
        }

        setEvents([]);
        setNextCursor(null);
        setError(toAuditLoadError(loadError));
      } finally {
        if (isCurrent) {
          setIsLoading(false);
        }
      }
    }

    void loadFirstPage();

    return () => {
      isCurrent = false;
    };
  }, [appliedFilters]);

  function updateFilter(name: keyof AuditFilters, value: string) {
    setFilters((current) => ({ ...current, [name]: value }));
  }

  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    // A token's name is what people remember; the log stores its ID.
    const applied = { ...filters, actor: principalFilterFor(filters.actor, tokenNames) };
    setFilters(applied);
    setAppliedFilters(applied);
    setSearchParams(paramsFromFilters(applied), { replace: true });
  }

  function clearFilters() {
    const empty = emptyAuditFilters();
    setFilters(empty);
    setAppliedFilters(empty);
    setSearchParams({}, { replace: true });
  }

  async function loadMore() {
    if (nextCursor === null || isLoadingMore) {
      return;
    }

    setIsLoadingMore(true);
    setError(null);

    try {
      const response = await fetchAuditEvents(appliedFilters, nextCursor);
      setEvents((current) => [...current, ...response.events]);
      setNextCursor(response.next_cursor);
    } catch (loadError) {
      setError(toAuditLoadError(loadError));
    } finally {
      setIsLoadingMore(false);
    }
  }

  function toggleExpanded(eventId: string) {
    setExpandedEventIds((current) => {
      const next = new Set(current);
      if (next.has(eventId)) {
        next.delete(eventId);
      } else {
        next.add(eventId);
      }
      return next;
    });
  }

  return (
    <main className="logs-page">
      {wantsTokenNames ? <TokenNamesSource onNames={setTokenNames} /> : null}
      <section className="panel logs-panel" aria-labelledby="logs-heading">
        <div className="section-heading logs-heading">
          <div>
            <h2 id="logs-heading">Logs</h2>
          </div>
          <span className="result-count">{visible.length} {visible.length === 1 ? 'event' : 'events'}</span>
        </div>

        <FilterBar applied={appliedFilters} onSubmit={applyFilters}>
          <div className="filter-grid">
            <label>
              From
              <input
                type="datetime-local"
                value={filters.from}
                onChange={(event) => updateFilter('from', event.target.value)}
              />
            </label>
            <label>
              To
              <input
                type="datetime-local"
                value={filters.to}
                onChange={(event) => updateFilter('to', event.target.value)}
              />
            </label>
            <label>
              Event type
              <input
                type="text"
                value={filters.eventType}
                placeholder="Choose or type, such as authz.denied"
                list="log-event-types"
                autoComplete="off"
                spellCheck={false}
                onChange={(event) =>
                  updateFilter('eventType', event.target.value)
                }
              />
              <datalist id="log-event-types">
                {COMMON_AUDIT_EVENT_TYPES.map((type) => (
                  <option key={type} value={type} />
                ))}
              </datalist>
            </label>
            <label>
              Principal
              <input
                type="text"
                value={filters.actor}
                placeholder="user id or token name"
                onChange={(event) => updateFilter('actor', event.target.value)}
              />
            </label>
            <label>
              Path
              <input
                type="text"
                value={filters.path}
                placeholder="/orders/42 or /orders/*"
                autoComplete="off"
                spellCheck={false}
                onChange={(event) => updateFilter('path', event.target.value)}
              />
            </label>
            <label>
              Status
              <input
                type="number"
                value={filters.status}
                placeholder="200"
                onChange={(event) => updateFilter('status', event.target.value)}
              />
            </label>
            <label>
              Method
              <select value={filters.method} onChange={(event) => updateFilter('method', event.target.value)}>
                <option value="">Any</option>
                {['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((method) => (
                  <option key={method} value={method}>{method}</option>
                ))}
              </select>
            </label>
            <label>
              Reason
              <input
                type="text"
                list="audit-reasons"
                value={filters.reason}
                placeholder="Choose or type, such as missing_permission"
                autoComplete="off"
                spellCheck={false}
                onChange={(event) => updateFilter('reason', event.target.value)}
              />
            </label>
            <datalist id="audit-reasons">
              {AUDIT_REASON_CODES.map((reason) => (
                <option key={reason} value={reason}>{auditReasonText(reason)}</option>
              ))}
            </datalist>
            <label>
              Request ID
              <input
                type="text"
                value={filters.requestId}
                placeholder="X-Request-Id of a response"
                autoComplete="off"
                spellCheck={false}
                onChange={(event) => updateFilter('requestId', event.target.value)}
              />
            </label>
            <label>
              Caller&rsquo;s request ID
              <input
                type="text"
                value={filters.clientRequestId}
                placeholder="X-Request-Id the caller sent"
                autoComplete="off"
                spellCheck={false}
                title="The gateway gives every request its own ID. It keeps the X-Request-Id a caller sent on the request's record, and a caller can send any value."
                onChange={(event) => updateFilter('clientRequestId', event.target.value)}
              />
            </label>
            <label>
              Client address
              <input
                type="text"
                value={filters.sourceIp}
                placeholder="203.0.113.7"
                autoComplete="off"
                spellCheck={false}
                title="The whole IP address an event was recorded from. A part of an address or a range finds nothing."
                onChange={(event) => updateFilter('sourceIp', event.target.value)}
              />
            </label>
          </div>
          <div className="form-actions">
            <button
              type="submit"
              className="secondary-button"
              disabled={isLoading}
            >
              Apply filters
            </button>
            <button
              type="button"
              className="secondary-button"
              onClick={clearFilters}
              disabled={isLoading}
            >
              Clear
            </button>
          </div>
        </FilterBar>

        <LogExport
          filters={appliedFilters}
          disabled={isLoading || error !== null}
          hidesGateway={unfiltered && !showGateway && events.length > quiet.length}
        />
        <LogIntegrity />
        {unfiltered ? (
          <GatewayTrafficToggle hidden={events.length - quiet.length} shown={showGateway} noun="requests" onChange={setShowGateway} />
        ) : null}
        {error ? <AuditErrorMessage error={error} /> : null}

        {isLoading ? (
          <div className="loading-state" role="status">
            Loading audit events
          </div>
        ) : null}

        {!isLoading && events.length === 0 && !error ? (
          <div className="empty-state">No audit events matched these filters.</div>
        ) : null}

        {events.length > 0 ? (
          <>
            <RefusalSummary
              events={visible}
              more={
                nextCursor === null
                  ? undefined
                  : {
                      filters: appliedFilters,
                      withRoutineGatewayEvents: showGateway || !unfiltered,
                    }
              }
            />
            <label className="gateway-traffic-toggle">
              <input
                type="checkbox"
                checked={byRequest}
                onChange={(event) => setByRequest(event.target.checked)}
              />
              <span>One row per request (show the deciding event, fold the rest)</span>
            </label>
            <div className="table-scroll">
              <table className="logs-table stack-table">
                <thead>
                  <tr>
                    <th>
                      <span className="sr-only">Expand</span>
                    </th>
                    <th>Time (UTC)</th>
                    <th>Event type</th>
                    <th>Principal</th>
                    <th>Path</th>
                    <th>Status</th>
                    <th>Request ID</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map(({ event, others }, index) => {
                    const isExpanded = expandedEventIds.has(event.event_id);
                    return (
                      <Fragment key={event.event_id}>
                        <tr
                          className={`event-row expandable-row ${index % 2 === 1 ? 'is-even' : ''}`}
                        >
                          <td className="expand-cell">
                            <button
                              type="button"
                              className="expand-button"
                              aria-expanded={isExpanded}
                              aria-label={`${isExpanded ? 'Collapse' : 'Expand'} event ${event.event_id}`}
                              onClick={() => toggleExpanded(event.event_id)}
                            >
                              <Icon name="chevron" />
                            </button>
                          </td>
                          <td data-label="Time (UTC)">
                          <EventTime value={event.timestamp} precise />
                        </td>
                          <td data-label="Event type">
                            {event.event_type}
                            {others.length > 0 ? (
                              <small className="principal-kind">
                                {' '}
                                +{others.length} more of this request
                              </small>
                            ) : null}
                          </td>
                          <td data-label="Principal">
                          <PrincipalLabel principal={event.actor?.user_id} names={tokenNames} />
                        </td>
                          <td data-label="Path">{displayPayloadField(event, 'path')}</td>
                          <td data-label="Status">{displayPayloadField(event, 'status')}</td>
                          <td data-label="Request ID">
                          <Link
                            className="request-id"
                            title="Show every event of this request"
                            to={`/logs?request_id=${encodeURIComponent(event.request_id)}`}
                          >
                            {event.request_id}
                          </Link>
                        </td>
                        </tr>
                        {isExpanded ? (
                          <tr className="event-json-row">
                            <td colSpan={7}>
                              <EventSummary event={event} />
                              {others.map((other) => (
                                <EventSummary key={other.event_id} event={other} />
                              ))}
                              {others.length > 0 ? (
                                <p className="rule-hint">
                                  The record below is the deciding event. Select the request ID
                                  to see all {others.length + 1} records of this request.
                                </p>
                              ) : null}
                              <pre data-testid={`event-json-${event.event_id}`}>
                                {JSON.stringify(event, null, 2)}
                              </pre>
                            </td>
                          </tr>
                        ) : null}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="pagination-row">
              {nextCursor !== null ? (
                <button
                  type="button"
                  className="secondary-button"
                  onClick={loadMore}
                  disabled={isLoadingMore}
                >
                  {isLoadingMore ? 'Loading more' : 'Load more'}
                </button>
              ) : (
                <span>No more events</span>
              )}
            </div>
          </>
        ) : null}
      </section>
    </main>
  );
}

const FILTER_PARAMS: ReadonlyArray<[keyof AuditFilters, string]> = [
  ['from', 'from'],
  ['to', 'to'],
  ['eventType', 'event_type'],
  ['actor', 'actor'],
  ['path', 'path'],
  ['status', 'status'],
  ['requestId', 'request_id'],
  ['clientRequestId', 'client_request_id'],
  ['sourceIp', 'source_ip'],
  ['method', 'method'],
  ['reason', 'reason'],
];

function filtersFromParams(params: URLSearchParams): AuditFilters {
  const filters = emptyAuditFilters();
  for (const [name, param] of FILTER_PARAMS) {
    const value = params.get(param)?.trim() ?? '';
    filters[name] = name === 'from' || name === 'to' ? localInputFromInstant(value) : value;
  }
  return filters;
}

function paramsFromFilters(filters: AuditFilters): Record<string, string> {
  const params: Record<string, string> = {};
  for (const [name, param] of FILTER_PARAMS) {
    const value = filters[name].trim();
    if (value === '') continue;
    params[param] = name === 'from' || name === 'to' ? instantFromLocalInput(value) : value;
  }
  return params;
}

// The address carries an absolute time, so a shared search covers the same
// events in every time zone; the form shows it in the reader's own.
function instantFromLocalInput(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toISOString();
}

function localInputFromInstant(value: string): string {
  if (value === '') return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const pad = (part: number) => String(part).padStart(2, '0');
  const day = `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
  const time = `${pad(date.getHours())}:${pad(date.getMinutes())}`;
  const seconds = date.getSeconds();
  return `${day}T${time}${seconds === 0 ? '' : `:${pad(seconds)}`}`;
}

function EventSummary({ event }: { event: AuditEvent }) {
  const summary = summarizeAuditEvent(event);
  return summary === null ? null : <p className="event-summary">{summary}</p>;
}

function AuditErrorMessage({ error }: { error: AuditLoadError }) {
  if (error.kind === 'unauthorized') {
    return (
      <div className="error-panel alert warning" role="alert">
        <h3>Bearer token required</h3>
        <p>
          Paste a bearer token before querying audit logs. Open the{' '}
          <Link to="/">token panel</Link>.
        </p>
      </div>
    );
  }

  if (error.kind === 'forbidden') {
    return (
      <div className="error-panel alert error" role="alert">
        <h3>Admin role required</h3>
        <p>This token is valid but does not include the admin role.</p>
      </div>
    );
  }

  if (error.kind === 'unavailable') {
    return (
      <div className="error-panel alert error" role="alert">
        <h3>Audit store unavailable</h3>
        <p>The SQLite audit store is not configured on this gateway.</p>
      </div>
    );
  }

  return (
    <div
      className={`error-panel alert ${error.kind === 'bad-request' ? 'warning' : 'error'}`}
      role="alert"
    >
      <h3>{error.kind === 'bad-request' ? 'Invalid query' : 'Request failed'}</h3>
      <p>{error.message}</p>
    </div>
  );
}

function toAuditLoadError(error: unknown): AuditLoadError {
  if (error instanceof AdminApiError) {
    if (error.status === 401) {
      return { kind: 'unauthorized', message: error.message };
    }
    if (error.status === 403) {
      return { kind: 'forbidden', message: error.message };
    }
    if (error.status === 503) {
      return { kind: 'unavailable', message: error.message };
    }
    if (error.status === 400) {
      return { kind: 'bad-request', message: error.message };
    }

    return { kind: 'generic', message: error.message };
  }

  if (error instanceof Error) {
    return {
      kind: 'network',
      message: `Network request failed: ${error.message}`,
    };
  }

  return { kind: 'network', message: 'Network request failed.' };
}

function displayPayloadField(event: AuditEvent, field: string): string {
  const value = event.payload[field];
  if (
    typeof value === 'string' ||
    typeof value === 'number' ||
    typeof value === 'boolean'
  ) {
    return String(value);
  }

  return '-';
}

// Which event of a request says the most about its outcome.
const DECISIVE = ['authz.denied', 'auth.failure', 'tool.invoke_rejected', 'authz.allowed', 'http.request_observed'];

function decisiveness(event: AuditEvent): number {
  const rank = DECISIVE.indexOf(event.event_type);
  return rank === -1 ? DECISIVE.length : rank;
}

/** Folds the events of one request into a row led by its deciding event, order kept. */
export function groupByRequest(events: readonly AuditEvent[]): Array<{ event: AuditEvent; others: AuditEvent[] }> {
  const groups = new Map<string, AuditEvent[]>();
  for (const event of events) {
    // An event without a request ID stands alone.
    const key = event.request_id ? `r:${event.request_id}` : `e:${event.event_id}`;
    groups.set(key, [...(groups.get(key) ?? []), event]);
  }
  return [...groups.values()].map((group) => {
    const lead = group.reduce((best, event) => (decisiveness(event) < decisiveness(best) ? event : best));
    return { event: lead, others: group.filter((event) => event !== lead) };
  });
}
