import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';

import { type RoleAccess, roleAccess, roleAccessCsv } from '../lib/accessReview';
import { AdminApiError } from '../lib/api';
import { saveFile } from '../lib/auditExport';
import { fetchPolicy, type PolicyDocument } from '../lib/policy';
import { GatewayTrafficToggle } from './GatewayTrafficToggle';
import { MethodList } from './trafficBadges';

type LoadState =
  | { kind: 'loading' }
  | { kind: 'ready'; policy: PolicyDocument }
  | { kind: 'failed'; message: string };

/**
 * Who can do what, for a reviewer: every role of the live policy with its
 * permissions and the routes they open. Read-only, and a file to keep.
 */
export function AccessReviewView() {
  const [state, setState] = useState<LoadState>({ kind: 'loading' });
  const [showGateway, setShowGateway] = useState(false);

  useEffect(() => {
    let isCurrent = true;
    fetchPolicy()
      .then((result) => {
        if (isCurrent) setState({ kind: 'ready', policy: result.policy });
      })
      .catch((error: unknown) => {
        if (!isCurrent) return;
        const status = error instanceof AdminApiError ? error.status : null;
        setState({
          kind: 'failed',
          message:
            status === 403
              ? 'Your role cannot read the policy. This page needs admin:policy:read.'
              : status === 401
                ? 'Sign in to read the policy.'
                : 'Could not load the policy.',
        });
      });
    return () => {
      isCurrent = false;
    };
  }, []);

  const access = useMemo(
    () => (state.kind === 'ready' ? roleAccess(state.policy) : []),
    [state],
  );

  if (state.kind === 'loading') {
    return <div className="empty-state" role="status">Loading the policy…</div>;
  }
  if (state.kind === 'failed') {
    return <div className="alert danger" role="alert">{state.message}</div>;
  }

  const policy = state.policy;
  // The gateway's own routes, each counted once however many roles reach it.
  const hiddenRoutes = new Set(
    access.flatMap((entry) =>
      entry.reach
        .filter((reach) => reach.gateway)
        .map((reach) => `${reach.methods.join(' ')} ${reach.path_prefix}`)),
  ).size;

  function download() {
    const stamp = new Date().toISOString().slice(0, 10);
    saveFile(`greengateway-access-review-${stamp}.csv`, roleAccessCsv(access, new Date()), 'text/csv;charset=utf-8');
  }

  return (
    <main className="logs-page">
    <section className="panel access-review" aria-labelledby="access-review-heading">
      <div className="section-heading">
        <h2 id="access-review-heading">Who can do what</h2>
        <span className="result-count">
          {access.length} {access.length === 1 ? 'role' : 'roles'}
        </span>
      </div>
      <p className="rule-order-note">
        Each role of the live policy, the permissions it holds, the routes those permissions
        open and the allow rules that let it through without one. A caller gets a role from its
        sign-in token or, for a service token, from its scopes. A request no route or rule allows is{' '}
        <strong>{policy.default_action === 'deny' ? 'refused' : 'allowed'}</strong> (the policy’s
        default). A deny rule on the <Link to="/rules">Rules</Link> page can still refuse a request
        listed here, so this is the widest each role reaches.
      </p>
      <div className="form-actions">
        <button type="button" className="secondary-button" onClick={download} disabled={access.length === 0}>
          Download as CSV
        </button>
        <Link to="/policy/history">See who changed the policy and when</Link>
      </div>
      <GatewayTrafficToggle
        hidden={hiddenRoutes}
        shown={showGateway}
        noun="routes"
        onChange={setShowGateway}
      />
      {access.length === 0 ? (
        <div className="empty-state">This policy defines no roles.</div>
      ) : (
        access.map((entry) => (
          <RoleCard key={entry.role} entry={entry} showGateway={showGateway} />
        ))
      )}
    </section>
    </main>
  );
}

function RoleCard({ entry, showGateway }: { entry: RoleAccess; showGateway: boolean }) {
  const gatewayCount = entry.reach.filter((reach) => reach.gateway).length;
  const visible = showGateway ? entry.reach : entry.reach.filter((reach) => !reach.gateway);
  const headingId = `role-${entry.role.replace(/[^A-Za-z0-9_-]/g, '_')}`;
  return (
    <section className="access-role" aria-labelledby={headingId}>
      <h3 id={headingId}>
        <code>{entry.role}</code>{' '}
        {entry.everything ? <span className="badge warning">EVERY PERMISSION</span> : null}
        {entry.undeclared ? <span className="badge warning">NOT UNDER ROLES</span> : null}
      </h3>
      {entry.undeclared ? (
        <p className="rule-hint">
          A rule or a tool names this role, but the policy’s roles do not define it. A caller whose
          token carries it still gets what is listed here.
        </p>
      ) : null}
      {entry.tools.length > 0 ? (
        <p className="rule-hint">
          May call {entry.tools.length === 1 ? 'the MCP tool' : 'the MCP tools'}:{' '}
          {entry.tools.join(', ')}. A deny rule can still refuse a call.
        </p>
      ) : null}
      <p className="rule-hint">
        {entry.everything
          ? 'Holds *, so it passes every route, including ones added later.'
          : entry.permissions.length === 0
            ? 'Holds no permission, so no route lets it through.'
            : `Permissions: ${entry.permissions.join(', ')}`}
      </p>
      {visible.length === 0 ? (
        <p className="rule-hint">
          {entry.reach.length === 0
            ? 'No route asks for a permission this role holds.'
            : `Reaches no protected API. It opens ${gatewayCount} of the gateway’s own admin ${gatewayCount === 1 ? 'route' : 'routes'}.`}
        </p>
      ) : (
        <div className="table-scroll">
          <table className="logs-table stack-table">
            <thead>
              <tr>
                <th>Path</th>
                <th>Methods</th>
                <th>Through permission</th>
                <th>Enforced</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((reach, index) => (
                <tr key={`${reach.path_prefix}-${index}`}>
                  <td data-label="Path">
                    <code className="endpoint-template">{reach.path_prefix}</code>{' '}
                    <span className="policy-route-note">
                      {reach.path_prefix === '/' ? 'every path' : 'and everything below it'}
                      {reach.hosts.length > 0 ? `, on ${reach.hosts.join(', ')} only` : ''}
                    </span>
                  </td>
                  <td data-label="Methods">
                    {reach.methods.length === 0 ? 'All' : <MethodList methods={reach.methods} />}
                  </td>
                  <td data-label="Through permission"><code>{reach.permission}</code></td>
                  <td data-label="Enforced">{reach.shadow ? 'No (shadow)' : 'Yes'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {entry.rules.length > 0 ? (
        <>
          <p className="rule-hint">
            Also let through by {entry.rules.length === 1 ? 'this allow rule' : 'these allow rules'},
            which are asked before the routes:
          </p>
          <ul className="access-rule-grants">
            {entry.rules.map((grant) => (
              <li key={grant.rule}>
                <code>{grant.methods.length === 0 ? '' : `${grant.methods.join(', ')} `}{grant.target}</code>{' '}
                <span className="policy-route-note">
                  rule {grant.rule}
                  {grant.anyRole ? ', which allows every role' : ''}
                  {grant.narrowed ? ', with further conditions on the caller or request' : ''}
                </span>
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </section>
  );
}
