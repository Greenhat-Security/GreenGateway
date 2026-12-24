import { useState } from 'react';
import { Link } from 'react-router-dom';

import { isGatewayPath } from '../lib/gatewayTraffic';
import { PolicyDocument, PolicyRoute, policyRoutes, rolesGranting } from '../lib/policy';
import { GatewayTrafficToggle } from './GatewayTrafficToggle';
import { MethodList } from './trafficBadges';

/**
 * The policy's routes, which decide every request no rule matched. Without
 * them a policy that has only routes reads as one that has nothing.
 */
export function PolicyRoutesPanel({ policy }: { policy: PolicyDocument }) {
  const [showGateway, setShowGateway] = useState(false);
  const routes = policyRoutes(policy);
  const traffic = routes.filter((route) => !isGatewayPath(route.path_prefix));
  const visible = showGateway ? routes : traffic;

  return (
    <section className="policy-routes" aria-labelledby="policy-routes-heading">
      <div className="section-heading">
        <h3 id="policy-routes-heading">Routes</h3>
        <span className="result-count">{countLabel(visible.length, 'route')}</span>
      </div>
      <p className="rule-order-note">
        A request that no rule above matches is checked against these routes, top to bottom. The
        first match decides: a caller whose role has its permission is allowed. Change routes in{' '}
        <Link to="/policy/studio">Policy Studio</Link>.
      </p>
      <GatewayTrafficToggle
        hidden={routes.length - traffic.length}
        shown={showGateway}
        noun="routes"
        onChange={setShowGateway}
      />
      {visible.length === 0 ? (
        <div className="empty-state">
          {routes.length === 0
            ? 'This policy has no routes.'
            : 'No route covers your own APIs. The routes in this policy are all for the gateway itself.'}
        </div>
      ) : (
        <div className="table-scroll">
          <table className="logs-table policy-routes-table stack-table">
            <thead>
              <tr>
                <th>Order</th>
                <th>Path</th>
                <th>Methods</th>
                <th>Permission</th>
                <th>Roles</th>
                <th>Mode</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((route) => (
                <RouteRow key={route.index} policy={policy} route={route} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function RouteRow({ policy, route }: { policy: PolicyDocument; route: PolicyRoute }) {
  const roles = rolesGranting(policy, route.permission);
  const shadow = (route.enforcement_mode ?? policy.enforcement_mode) === 'shadow';
  return (
    <tr className="event-row" data-testid={`route-row-${route.index}`}>
      <td data-label="Order">{route.index + 1}</td>
      <td data-label="Path">
        <span className="policy-route-path">
          <code className="endpoint-template">{route.path_prefix}</code>
          <span className="policy-route-note">
            {route.path_prefix === '/' ? 'every path' : 'and everything below it'}
            {route.hosts.length > 0 ? `, on ${route.hosts.join(', ')}` : ''}
          </span>
        </span>
      </td>
      <td data-label="Methods"><MethodList methods={route.methods} /></td>
      <td data-label="Permission"><code className="endpoint-template">{route.permission}</code></td>
      <td data-label="Roles">
        {roles.length > 0 ? roles.join(', ') : <span className="badge warning">No role</span>}
      </td>
      <td data-label="Mode">
        <span className={`badge ${shadow ? 'warning' : 'success'}`}>{shadow ? 'Log only' : 'Enforcing'}</span>
      </td>
    </tr>
  );
}

export function countLabel(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? '' : 's'}`;
}
