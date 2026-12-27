import { Fragment, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { AdminApiError } from '../lib/api';
import { hasAdminPermission, useAdminCapabilities, useAdminIdentityVersion } from '../lib/adminCapabilities';
import { emptyTrafficFilters, fetchTrafficEndpoints, type TrafficEndpoint } from '../lib/traffic';
import { endpointKey, summarizeDestinations, trafficFlows } from '../lib/trafficFlow';
import './TrafficOverview.css';
import { GatewayTrafficToggle } from './GatewayTrafficToggle';
import { isGatewayEndpoint } from '../lib/gatewayTraffic';
import { utcTime } from './EventTime';
import { Icon } from '../navigation';

const number = (value: number) => value.toLocaleString();
const plural = (value: number, noun: string) => `${number(value)} ${noun}${value === 1 ? '' : 's'}`;
const MAX_ENDPOINTS = 500;

export function TrafficOverview() {
  const capabilities = useAdminCapabilities();
  const identity = useAdminIdentityVersion();
  const granted = hasAdminPermission(capabilities, 'admin:traffic:read');
  const [grantedIdentity, setGrantedIdentity] = useState<number | null>(null);
  useEffect(() => {
    if (granted) setGrantedIdentity(identity);
    else if (capabilities.status !== 'loading') setGrantedIdentity(null);
  }, [granted, identity, capabilities.status]);
  // Preserve filters/pages during a background check, but conceal observations
  // until the grant is confirmed. Identity changes and denials drop the data.
  const retain = granted || (capabilities.status === 'loading' && grantedIdentity === identity);
  return <section className="panel traffic-overview" aria-label="Traffic overview">
    <div className="flow-heading"><h2 id="traffic-overview-heading">Traffic overview</h2><Link to="/traffic">All endpoints</Link></div>
    {retain && <div hidden={!granted}><TrafficOverviewData key={identity} /></div>}
    {!granted &&
      <p role="status" className="flow-notice">{capabilities.status === 'loading' ? 'Checking traffic permissions' : capabilities.status === 'unavailable'
        ? 'Traffic permissions are temporarily unavailable.' : 'Sign in to see traffic. It needs the admin:traffic:read permission.'}</p>}
  </section>;
}

export function TrafficOverviewData() {
  const [endpoints, setEndpoints] = useState<TrafficEndpoint[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [request, setRequest] = useState<{ cursor?: string; revision: number }>({ revision: 0 });
  const [updated, setUpdated] = useState<Date | null>(null);
  const [method, setMethod] = useState('');
  const [destination, setDestination] = useState('');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState('');
  useEffect(() => {
    let current = true;
    setLoading(true); setError('');
    if (!request.cursor) { setEndpoints([]); setCursor(null); setUpdated(null); }
    void fetchTrafficEndpoints({ ...emptyTrafficFilters(), sort: 'call_count' }, request.cursor).then(response => {
      if (!current) return;
      setEndpoints(previous => [...new Map([...(request.cursor ? previous : []), ...response.endpoints].map(e => [endpointKey(e), e])).values()].slice(0, MAX_ENDPOINTS));
      setCursor(response.next_cursor); setUpdated(new Date());
    }).catch(cause => {
      if (!current) return;
      // A denied request must never leave a previous data set on screen.
      if (cause instanceof AdminApiError && [401, 403].includes(cause.status)) { setEndpoints([]); setCursor(null); setUpdated(null); }
      setError(cause instanceof AdminApiError && cause.status === 503 ? 'Traffic discovery is unavailable. Enable discovery storage to collect observations.'
        : cause instanceof AdminApiError && [401, 403].includes(cause.status) ? 'Traffic access is unavailable. Sign in with traffic read permission.'
          : 'Could not load traffic observations. Try again.');
    }).finally(() => { if (current) setLoading(false); });
    return () => { current = false; };
  }, [request]);
  const [showGateway, setShowGateway] = useState(false);
  const protectedEndpoints = useMemo(() => endpoints.filter(e => !isGatewayEndpoint(e)), [endpoints]);
  const visible = showGateway ? endpoints : protectedEndpoints;
  const allFlows = useMemo(() => trafficFlows(visible), [visible]);
  const destinations = useMemo(() => summarizeDestinations(allFlows), [allFlows]);
  const flows = useMemo(() => allFlows.filter(f => (!method || f.source === method) && (!destination || f.destination === destination)
    && (!search.trim() || endpointKey(f.endpoint).toLowerCase().includes(search.trim().toLowerCase()))), [allFlows, method, destination, search]);
  const groups = summarizeDestinations(flows);
  const total = flows.reduce((sum, f) => sum + f.count, 0);
  return <>
    <div className="flow-controls">
      <label>Method<select value={method} onChange={e => { setMethod(e.target.value); setSelected(''); }}><option value="">All methods</option>
        {[...new Set(allFlows.map(f => f.source))].sort().map(m => <option key={m}>{m}</option>)}</select></label>
      <label>Destination<select value={destination} onChange={e => { setDestination(e.target.value); setSelected(''); }}><option value="">All destinations</option>
        {destinations.map(d => <option key={d.name}>{d.name}</option>)}</select></label>
      <label>Endpoint<input type="search" placeholder="Search an endpoint" value={search} onChange={e => { setSearch(e.target.value); setSelected(''); }} /></label>
      <button type="button" className="secondary-button" disabled={loading} onClick={() => setRequest({ revision: request.revision + 1 })}>Refresh</button>
    </div>
    {error && <div className="flow-notice alert error" role="alert">{error} <button type="button" disabled={loading} onClick={() => setRequest({ ...request, revision: request.revision + 1 })}>Retry</button></div>}
    <GatewayTrafficToggle hidden={endpoints.length - protectedEndpoints.length} shown={showGateway} noun="endpoints" onChange={value => { setShowGateway(value); setSelected(''); }} />
    {loading && <p role="status">Loading traffic</p>}
    {!loading && !error && !endpoints.length && <div className="flow-empty"><h3>No traffic observed yet</h3><p>Requests appear here once they pass through the gateway with discovery turned on.</p><Link to="/status">Gateway status</Link></div>}
    {!loading && !error && endpoints.length > 0 && !visible.length && !cursor && <div className="flow-empty"><h3>No traffic observed yet</h3><p>Only the gateway’s own requests have been seen so far.</p></div>}
    {(visible.length > 0 || (endpoints.length > 0 && cursor)) && <>
      {flows.length ? <>
        <p className="flow-total">{plural(total, 'request')} to {plural(new Set(flows.map(f => endpointKey(f.endpoint))).size, 'endpoint')}, by destination:</p>
        <div className="table-scroll"><table className="logs-table stack-table flow-table"><caption className="sr-only">Requests by destination</caption>
          <thead><tr><th scope="col">Destination</th><th scope="col">Methods</th><th scope="col">Requests</th><th scope="col">With a rule</th><th scope="col">Routes decide</th><th scope="col">Unknown</th></tr></thead>
          <tbody>{groups.map(group => <Fragment key={group.name}>
            <tr><td data-label="Destination"><button type="button" className="flow-destination" aria-expanded={selected === group.name}
              onClick={() => setSelected(selected === group.name ? '' : group.name)}><Icon name="chevron" />{group.name}</button></td>
              <td data-label="Methods">{[...group.methods].sort((a, b) => b[1] - a[1]).map(([name, count]) => `${name} ${number(count)}`).join(', ')}</td>
              <td data-label="Requests">{number(group.total)}</td><td data-label="With a rule">{number(group.covered)}</td>
              <td data-label="Routes decide">{number(group.uncovered)}</td><td data-label="Unknown">{number(group.unknown)}</td></tr>
            {selected === group.name && <tr className="flow-endpoints"><td colSpan={6}><ul aria-label={`Endpoints for ${group.name}`}>{[...group.endpoints.values()].map(e => <li key={endpointKey(e)}><Link to={`/traffic/detail?${new URLSearchParams({ method: e.method, endpoint_template: e.endpoint_template })}`}>{endpointKey(e)}</Link></li>)}</ul></td></tr>}
          </Fragment>)}</tbody></table></div>
        <p className="rule-hint">A request that no rule names is still decided, by the policy’s routes or its default. These are not counts of allowed or refused requests.</p>
      </> : <div className="flow-empty"><h3>No matching traffic</h3><button type="button" className="secondary-button" onClick={() => { setMethod(''); setDestination(''); setSearch(''); }}>Clear filters</button></div>}
      <div className="flow-footer"><p>Counted since discovery was turned on, for {visible.length} loaded endpoints{cursor ? '; there are more' : ''}. {updated && <>Updated {utcTime(updated.toISOString())}.</>}</p>
        {cursor && endpoints.length < MAX_ENDPOINTS && <button type="button" disabled={loading} className="secondary-button" onClick={() => setRequest({ cursor, revision: request.revision + 1 })}>Load more endpoints</button>}
        {cursor && endpoints.length >= MAX_ENDPOINTS && <Link to="/traffic">This page stops at 500 endpoints. See all of them</Link>}
      </div>
    </>}
  </>;
}
