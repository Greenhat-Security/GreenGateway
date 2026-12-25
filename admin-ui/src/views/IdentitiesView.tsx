import { FormEvent, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';

import { AdminApiError } from '../lib/api';
import { hasAdminPermission, useAdminCapabilities } from '../lib/adminCapabilities';
import { AdminCapabilitiesNotice } from '../lib/AdminCapabilitiesNotice';
import {
  type PrincipalFilters,
  type PrincipalRecord,
  type PrincipalTypeFilter,
  fetchPrincipals,
  principalDetailPath,
} from '../lib/principals';
import { saveFile } from '../lib/auditExport';
import { toCsv, withExportTime } from '../lib/csv';
import { type LastSeenRoles, useLastSeenRoles } from '../lib/lastSeenRoles';
import { AdminSessionsPanel } from './AdminSessionsPanel';
import { FilterBar } from './FilterBar';

type PrincipalLoadError = {
  kind:
    | 'unauthorized'
    | 'forbidden'
    | 'unavailable'
    | 'bad-request'
    | 'network'
    | 'generic';
  message: string;
};

type PrincipalFilterDraft = {
  issuer: string;
  principalType: PrincipalTypeFilter | '';
};

const PRINCIPAL_PAGE_LIMIT = 50;
const PRINCIPAL_READ_PERMISSION = 'admin:principals:read';
const PRINCIPAL_WRITE_PERMISSION = 'admin:principals:write';
const EMPTY_FILTERS: PrincipalFilterDraft = {
  issuer: '',
  principalType: '',
};

export function IdentitiesView() {
  const [filters, setFilters] = useState<PrincipalFilterDraft>(EMPTY_FILTERS);
  const [appliedFilters, setAppliedFilters] =
    useState<PrincipalFilters>(() => ({}));
  const [principals, setPrincipals] = useState<PrincipalRecord[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [anonymousRequestCount, setAnonymousRequestCount] = useState(0);
  const [isLoading, setIsLoading] = useState(true);
  const [isLoadingMore, setIsLoadingMore] = useState(false);
  const [loadError, setLoadError] = useState<PrincipalLoadError | null>(null);
  const capabilities = useAdminCapabilities();
  const canReadPrincipals = hasAdminPermission(capabilities, PRINCIPAL_READ_PERMISSION);
  // Roles come from the audit log, so only for someone who may read it.
  const canReadAudit = hasAdminPermission(capabilities, 'admin:audit:read');
  const lastSeenRoles = useLastSeenRoles(principals, canReadAudit);

  function downloadCsv() {
    const rows = [[
      'subject', 'issuer', 'auth_method', 'email', 'org_id', 'first_seen', 'last_seen',
      'request_count', 'roles_last_seen', 'roles_seen_at',
    ]];
    for (const principal of principals) {
      const seen = lastSeenRoles(principal.subject, principal.issuer);
      rows.push([
        principal.subject,
        principal.issuer,
        principal.auth_method,
        principal.email ?? '',
        principal.org_id ?? '',
        principal.first_seen,
        principal.last_seen,
        String(principal.request_count),
        seen?.roles ? seen.roles.join(' ') : '',
        seen?.at ?? '',
      ]);
    }
    saveFile(`greengateway-identities-${new Date().toISOString().slice(0, 10)}.csv`, toCsv(withExportTime(rows)), 'text/csv;charset=utf-8');
  }

  // Fetch once after the first grant. A resource 403 must not trigger a retry loop.
  const [readRequested, setReadRequested] = useState(false);
  useEffect(() => { if (canReadPrincipals) setReadRequested(true); }, [canReadPrincipals]);

  useEffect(() => {
    let isCurrent = true;

    async function loadFirstPage() {
      setIsLoading(true);
      setLoadError(null);

      try {
        const page = await fetchPrincipals(
          appliedFilters,
          undefined,
          PRINCIPAL_PAGE_LIMIT,
        );
        if (!isCurrent) {
          return;
        }

        setPrincipals(page.principals);
        setNextCursor(page.next_cursor);
        setAnonymousRequestCount(page.anonymous_request_count);
      } catch (error) {
        if (!isCurrent) {
          return;
        }

        setPrincipals([]);
        setNextCursor(null);
        setAnonymousRequestCount(0);
        setLoadError(toPrincipalLoadError(error));
      } finally {
        if (isCurrent) {
          setIsLoading(false);
        }
      }
    }

    if (readRequested) void loadFirstPage();

    return () => {
      isCurrent = false;
    };
  }, [appliedFilters, readRequested]);

  const resultCount = useMemo(
    () =>
      `${principals.length} ${
        principals.length === 1 ? 'principal' : 'principals'
      }, plus ${formatCount(anonymousRequestCount)} anonymous/failed requests`,
    [anonymousRequestCount, principals.length],
  );
  const showReadPermissionNotice =
    capabilities.status === 'ready' && !loadError && !canReadPrincipals;

  function updateIssuerFilter(value: string) {
    setFilters((current) => ({ ...current, issuer: value }));
  }

  function updatePrincipalTypeFilter(value: string) {
    if (value === '' || value === 'human' || value === 'service') {
      setFilters((current) => ({ ...current, principalType: value }));
    }
  }

  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setAppliedFilters(normalizeFilters(filters));
  }

  function clearFilters() {
    setFilters(EMPTY_FILTERS);
    setAppliedFilters({});
  }

  async function loadMorePrincipals() {
    if (!canReadPrincipals || !nextCursor || isLoadingMore) {
      return;
    }

    setIsLoadingMore(true);
    setLoadError(null);

    try {
      const page = await fetchPrincipals(
        appliedFilters,
        nextCursor,
        PRINCIPAL_PAGE_LIMIT,
      );
      setPrincipals((current) => [...current, ...page.principals]);
      setNextCursor(page.next_cursor);
      setAnonymousRequestCount(page.anonymous_request_count);
    } catch (error) {
      setLoadError(toPrincipalLoadError(error));
    } finally {
      setIsLoadingMore(false);
    }
  }

  return (
    <main className="logs-page identities-page">
      <section
        className="panel logs-panel identities-panel"
        aria-labelledby="identities-heading"
      >
        <div className="section-heading logs-heading">
          <div>
            <h2 id="identities-heading">Identity directory</h2>
          </div>
          <span className="result-count">{resultCount}</span>
        </div>
        <p className="rule-order-note">
          Everyone and everything the gateway has seen sign in. The gateway does not store who
          holds a role: your identity provider does. <strong>Roles (last seen)</strong> shows the
          roles each one carried on its most recent logged request.{' '}
          <Link to="/access-review">See what each role can do</Link>.
        </p>
        <div className="form-actions">
          <button
            type="button"
            className="secondary-button"
            onClick={downloadCsv}
            disabled={principals.length === 0}
          >
            Download as CSV
          </button>
          {nextCursor ? <span className="rule-hint">The file holds the rows loaded so far. Load more first for the rest.</span> : null}
        </div>

        <FilterBar applied={appliedFilters} onSubmit={applyFilters}>
          <div className="filter-grid">
            <label>
              Issuer search
              <input
                type="text"
                value={filters.issuer}
                placeholder="https://idp.example"
                onChange={(event) => updateIssuerFilter(event.target.value)}
              />
            </label>
            <label>
              Principal type
              <select
                value={filters.principalType}
                onChange={(event) =>
                  updatePrincipalTypeFilter(event.target.value)
                }
              >
                <option value="">All principals</option>
                <option value="human">Humans</option>
                <option value="service">Service principals</option>
              </select>
            </label>
          </div>

          <div className="form-actions">
            <button type="submit" className="primary-button" disabled={isLoading}>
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

        <AdminCapabilitiesNotice state={capabilities} />
        {loadError ? <PrincipalLoadErrorMessage error={loadError} /> : null}
        {showReadPermissionNotice ? <PrincipalReadPermissionNotice /> : null}

        {canReadPrincipals && isLoading ? (
          <div className="loading-state" role="status">
            Loading identity directory
          </div>
        ) : null}

        {canReadPrincipals && !isLoading && principals.length === 0 && !loadError ? (
          <div className="empty-state">
            No principals matched these filters.
          </div>
        ) : null}

        {canReadPrincipals && principals.length > 0 ? (
          <>
            <div className="table-scroll">
              <table className="logs-table stack-table">
                <thead>
                  <tr>
                    <th>Identity</th>
                    <th>IdP</th>
                    <th>Auth Method</th>
                    <th>Email</th>
                    <th>Org ID</th>
                    <th>Activity</th>
                    <th>Roles (last seen)</th>
                  </tr>
                </thead>
                <tbody>
                  {principals.map((principal, index) => (
                    <tr
                      className={`event-row ${index % 2 === 1 ? 'is-even' : ''}`}
                      key={principalKey(principal)}
                    >
                      <td data-label="Identity">
                        <div className="traffic-endpoint-cell">
                          <Link
                            className="endpoint-template endpoint-detail-link"
                            to={principalDetailPath(principal)}
                            aria-label={`View detail for principal ${principal.subject}`}
                          >
                            {principal.subject}
                          </Link>
                          <time
                            className="timestamp-cell"
                            dateTime={principal.first_seen}
                            title={principal.first_seen}
                          >
                            First seen {formatRelativeTimestamp(principal.first_seen)}
                          </time>
                        </div>
                      </td>
                      <td data-label="IdP">
                        <span className="badge neutral">
                          {principal.issuer || 'Unknown issuer'}
                        </span>
                      </td>
                      <td data-label="Auth Method">
                        <PrincipalAuthMethodBadge
                          authMethod={principal.auth_method}
                        />
                      </td>
                      <td data-label="Email">{principal.email || 'Not set'}</td>
                      <td data-label="Org ID">{principal.org_id || 'Not set'}</td>
                      <td data-label="Activity">
                        <div className="rule-method-list">
                          <time
                            className="timestamp-cell"
                            dateTime={principal.last_seen}
                            title={principal.last_seen}
                          >
                            Last active{' '}
                            {formatRelativeTimestamp(principal.last_seen)}
                          </time>
                          <span className="badge neutral">
                            {formatRequestCount(principal.request_count)}
                          </span>
                        </div>
                      </td>
                      <td data-label="Roles (last seen)">
                        <LastSeenRolesCell
                          canRead={canReadAudit}
                          seen={lastSeenRoles(principal.subject, principal.issuer)}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="pagination-row">
              {nextCursor ? (
                <button
                  type="button"
                  className="secondary-button"
                  disabled={isLoadingMore}
                  onClick={() => {
                    void loadMorePrincipals();
                  }}
                >
                  {isLoadingMore ? 'Loading more' : 'Load more'}
                </button>
              ) : (
                <span>No more principals</span>
              )}
            </div>
          </>
        ) : null}
      </section>
      {readRequested ? (
        <AdminSessionsPanel
          canEnd={hasAdminPermission(capabilities, PRINCIPAL_WRITE_PERMISSION)}
        />
      ) : null}
    </main>
  );
}

export function PrincipalAuthMethodBadge({
  authMethod,
}: {
  authMethod: string;
}) {
  const badge = authMethodBadge(authMethod);
  return <span className={`badge ${badge.className}`}>{badge.label}</span>;
}

function PrincipalLoadErrorMessage({
  error,
}: {
  error: PrincipalLoadError;
}) {
  if (error.kind === 'unauthorized') {
    return (
      <div className="error-panel alert warning" role="alert">
        <h3>Bearer token required</h3>
        <p>
          Paste a bearer token before viewing identities. Open the{' '}
          <Link to="/">token panel</Link>.
        </p>
      </div>
    );
  }

  if (error.kind === 'forbidden') {
    return (
      <div className="error-panel alert error" role="alert">
        <h3>Principal directory permission required</h3>
        <p>Your session does not include admin:principals:read.</p>
      </div>
    );
  }

  if (error.kind === 'unavailable') {
    return (
      <div className="error-panel alert error" role="alert">
        <h3>Principal directory unavailable</h3>
        <p>{error.message}</p>
      </div>
    );
  }

  return (
    <div
      className={`error-panel alert ${error.kind === 'bad-request' ? 'warning' : 'error'}`}
      role="alert"
    >
      <h3>
        {error.kind === 'bad-request' ? 'Invalid principal query' : 'Request failed'}
      </h3>
      <p>{error.message}</p>
    </div>
  );
}

function PrincipalReadPermissionNotice() {
  return (
    <div className="error-panel alert warning" role="alert">
      <h3>Principal directory permission required</h3>
      <p>Your session does not include admin:principals:read.</p>
    </div>
  );
}

function normalizeFilters(filters: PrincipalFilterDraft): PrincipalFilters {
  const normalized: PrincipalFilters = {};
  const issuer = filters.issuer.trim();
  if (issuer.length > 0) {
    normalized.issuer = issuer;
  }
  if (filters.principalType) {
    normalized.principalType = filters.principalType;
  }

  return normalized;
}

function principalKey(principal: PrincipalRecord): string {
  return `${principal.subject}\n${principal.issuer}\n${principal.auth_method}`;
}

function authMethodBadge(authMethod: string): {
  label: string;
  className: 'success' | 'warning' | 'neutral';
} {
  if (authMethod === 'service_token') {
    return { label: 'Service token', className: 'warning' };
  }
  if (authMethod === 'bearer') {
    return { label: 'Bearer', className: 'success' };
  }
  if (authMethod === 'cookie') {
    return { label: 'Cookie', className: 'success' };
  }

  return { label: authMethod || 'Unknown', className: 'neutral' };
}

function formatRequestCount(value: number): string {
  return `${formatCount(value)} ${value === 1 ? 'request' : 'requests'}`;
}

function formatRelativeTimestamp(timestamp: string): string {
  const value = new Date(timestamp).valueOf();
  if (Number.isNaN(value)) {
    return timestamp;
  }

  const seconds = Math.max(0, Math.floor((Date.now() - value) / 1000));
  if (seconds < 60) {
    return 'just now';
  }

  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) {
    return `${minutes}m ago`;
  }

  const hours = Math.floor(minutes / 60);
  if (hours < 24) {
    return `${hours}h ago`;
  }

  const days = Math.floor(hours / 24);
  if (days < 30) {
    return `${days}d ago`;
  }

  const months = Math.floor(days / 30);
  if (months < 12) {
    return `${months}mo ago`;
  }

  return `${Math.floor(months / 12)}y ago`;
}

function formatCount(value: number): string {
  return value.toLocaleString();
}

function toPrincipalLoadError(error: unknown): PrincipalLoadError {
  if (error instanceof AdminApiError) {
    if (error.status === 401) {
      return { kind: 'unauthorized', message: error.message };
    }
    if (error.status === 403) {
      return { kind: 'forbidden', message: error.message };
    }
    if (error.status === 404) {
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

function LastSeenRolesCell({ canRead, seen }: { canRead: boolean; seen: LastSeenRoles | undefined }) {
  if (!canRead) {
    return <span className="rule-hint" title="Needs admin:audit:read">Not shown</span>;
  }
  if (seen === undefined) return <span className="rule-hint">Looking…</span>;
  if (seen.roles === null) return <span className="rule-hint">None recorded</span>;
  if (seen.roles.length === 0) return <span className="rule-hint">No roles</span>;
  return (
    <span className="rule-method-list" title={seen.at ? `On the request logged at ${seen.at}` : undefined}>
      {seen.roles.map((role) => (
        <code className="rule-chip" key={role}>{role}</code>
      ))}
    </span>
  );
}
