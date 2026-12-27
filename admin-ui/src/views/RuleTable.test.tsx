import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { Buffer } from 'node:buffer';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router-dom';

import { clearMemoryToken, setMemoryToken } from '../lib/auth';
import type { PolicyDocument, PolicyRule } from '../lib/policy';
import { RuleTable } from './RuleTable';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  clearMemoryToken();
});

describe('RuleTable', () => {
  it.each(['service-token-placeholder', `header.${Buffer.from(JSON.stringify({groups: ['operators']})).toString('base64url')}.signature`])(
    'enables server-authorized controls without decoding roles from %s', async (token) => {
      const fetcher = policyFetchMock({canWrite: true, policy: policyDocument({roles: {},
        rules: [rule({id: 'server-authorized', path: '/orders', action: 'deny'})]})});
      vi.stubGlobal('fetch', fetcher.fetch);
      renderRuleTable({token});
      const toggle = await screen.findByRole('switch', {name: 'Disable rule server-authorized'});
      expect((toggle as HTMLButtonElement).disabled).toBe(false);
    },
  );

  it('describes global shadow default-deny as forwarded would-deny traffic', async () => {
    const fetcher = policyFetchMock({policy: policyDocument({default_action: 'deny', enforcement_mode: 'shadow'})});
    vi.stubGlobal('fetch', fetcher.fetch);
    renderRuleTable();
    expect(await screen.findByText('Requests that miss every enabled rule are forwarded and recorded as would-deny while global enforcement is in shadow mode.')).toBeTruthy();
    expect(screen.queryByText('Requests that miss every enabled rule are denied.')).toBeNull();
  });

  it('renders policy rules with action badges, hit counts, enabled state, and the default action', async () => {
    const fetcher = policyFetchMock({
      policy: policyDocument({
        default_action: 'deny',
        rules: [
          rule({
            id: 'allow-billing',
            methods: ['GET', 'HEAD'],
            path: '/billing/{id}',
            principal: {
              roles: ['billing-reader'],
              issuers: ['https://idp.example/'],
            },
            action: 'allow',
          }),
          rule({
            id: 'shadow-admin',
            conditions: { time_window: { until: '2026-12-01T00:00:00Z' } },
            methods: ['POST'],
            path: '/admin/**',
            principal: {},
            action: 'shadow',
            enabled: false,
          }),
          rule({
            id: 'deny-public',
            methods: [],
            path: '/public/**',
            principal: {},
            action: 'deny',
          }),
        ],
      }),
      hits: {
        'allow-billing': 12,
        'shadow-admin': 0,
        'deny-public': 4,
      },
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable();

    expect(await screen.findByText('Default action: Deny')).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Rules' })).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Rule editor' })).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Shadow review' })).toBeTruthy();
    const workspaceNav = screen.getByRole('navigation', { name: 'Rules workspace' });
    expect(within(workspaceNav).queryByText('Optimize')).toBeNull();
    expect(within(workspaceNav).queryByText('Test')).toBeNull();
    expect(within(workspaceNav).queryByText('Evidence')).toBeNull();
    expect(within(workspaceNav).queryByText('Export')).toBeNull();
    expect(screen.getByText('Rules are evaluated top to bottom. First match wins.')).toBeTruthy();
    expect(screen.getByRole('columnheader', { name: 'Priority' })).toBeTruthy();
    expect(screen.getByRole('columnheader', { name: 'Rule' })).toBeTruthy();
    expect(screen.getByRole('columnheader', { name: 'Scope' })).toBeTruthy();
    expect(screen.getByRole('columnheader', { name: 'Source' })).toBeTruthy();
    expect(screen.getByRole('columnheader', { name: 'Destination' })).toBeTruthy();
    expect(screen.getByRole('columnheader', { name: 'Condition' })).toBeTruthy();
    expect(screen.getByRole('columnheader', { name: 'Mode' })).toBeTruthy();
    expect(screen.getByRole('columnheader', { name: 'Evidence' })).toBeTruthy();
    expect(screen.getByRole('columnheader', { name: 'Operations' })).toBeTruthy();
    expect(screen.getByText('#1')).toBeTruthy();
    expect(
      screen.getByRole('link', { name: 'Edit rule allow-billing' }),
    ).toBeTruthy();
    expect(screen.getAllByText('API')).toHaveLength(2);
    expect(screen.getByText('Admin')).toBeTruthy();
    expect(screen.getByText('GET, HEAD requests to /billing/{id}')).toBeTruthy();
    expect(screen.getByText('POST requests to /admin/** · Additional policy condition')).toBeTruthy();
    expect(screen.getAllByText('Enforcing')).toHaveLength(2);
    expect(screen.getByText('Draft')).toBeTruthy();
    expect(
      screen.getByText(
        'role: billing-reader + issuer: https://idp.example/',
      ),
    ).toBeTruthy();
    expect(screen.getAllByText('any principal')).toHaveLength(2);
    expect(screen.getByText('/billing/{id}')).toBeTruthy();
    expect(screen.getByText('12 hits')).toBeTruthy();
    expect(screen.getByText('No recorded hits')).toBeTruthy();
    expect(screen.queryByText('Evidence unavailable')).toBeNull();
    expect(screen.queryByText('Hit evidence unavailable')).toBeNull();
    expect(screen.queryByText('First match wins')).toBeNull();
    expect(screen.queryByText('Last matched unavailable')).toBeNull();
    expect(screen.getByRole('switch', { name: 'Disable rule allow-billing' })).toBeTruthy();
    expect(
      screen.getByRole('switch', { name: 'Enable rule shadow-admin' }).getAttribute('aria-checked'),
    ).toBe('false');

    expect(screen.getByText('Allow').className).toContain('success');
    expect(screen.getByText('Shadow').className).toContain('warning');
    expect(screen.getByText('Deny').className).toContain('danger');
  });

  it('shows a named rule by its name, with its id, owner and reason beneath', async () => {
    vi.stubGlobal(
      'fetch',
      policyFetchMock({
        policy: policyDocument({
          schema_version: '1.0.0',
          rules: [
            rule({
              id: 'rule-0',
              metadata: { name: 'Block exports', owner: 'platform', description: 'March review' },
            }),
            rule({ id: 'plain-rule' }),
          ],
        }),
      }).fetch,
    );
    renderRuleTable();
    const named = await screen.findByRole('link', { name: 'Edit rule rule-0' });
    expect(named.textContent).toBe('Block exports');
    expect(named.parentElement?.textContent).toContain('rule-0, owned by platform');
    expect(named.parentElement?.textContent).toContain('March review');
    expect(screen.getByRole('link', { name: 'Edit rule plain-rule' }).textContent).toBe('plain-rule');
  });

  it('lists the routes that let traffic through when the policy has no rules', async () => {
    vi.stubGlobal('fetch', policyFetchMock({policy: policyDocument({
      enforcement_mode: 'enforce',
      roles: { admin: { permissions: ['*'] }, reader: { permissions: ['orders:read'] }, other: { permissions: ['x'] } },
      routes: [
        { path_prefix: '/v1/admin/audit', methods: ['GET'], permission: 'admin:audit:read' },
        { path_prefix: '/orders', methods: ['GET'], hosts: ['shop.example'], permission: 'orders:read' },
        { path_prefix: '/', permission: 'root', enforcement_mode: 'shadow' },
      ],
    })}).fetch);
    renderRuleTable();

    expect(await screen.findByText('0 rules, 3 routes')).toBeTruthy();
    expect(screen.getByText('Requests that miss every enabled rule and every route are denied.')).toBeTruthy();
    expect(screen.getByText(/The routes below decide who gets through/)).toBeTruthy();
    const orders = within(screen.getByTestId('route-row-1'));
    expect(orders.getByText('2')).toBeTruthy();
    expect(orders.getByText('/orders')).toBeTruthy();
    expect(orders.getByText('and everything below it, on shop.example')).toBeTruthy();
    expect(orders.getByText('admin, reader')).toBeTruthy();
    expect(orders.getByText('Enforcing')).toBeTruthy();
    const everything = within(screen.getByTestId('route-row-2'));
    expect(everything.getByText('every path')).toBeTruthy();
    expect(everything.getByText('Any method')).toBeTruthy();
    expect(everything.getByText('Log only')).toBeTruthy();

    // The gateway's own routes are folded away until asked for.
    expect(screen.queryByTestId('route-row-0')).toBeNull();
    fireEvent.click(screen.getByRole('checkbox', { name: /Show the gateway’s own routes/ }));
    expect(within(screen.getByTestId('route-row-0')).getByText('admin:audit:read')).toBeTruthy();
  });

  it('says so when no route covers the user’s own APIs', async () => {
    vi.stubGlobal('fetch', policyFetchMock({policy: policyDocument({
      routes: [{ path_prefix: '/v1/admin', permission: 'admin' }],
    })}).fetch);
    renderRuleTable();
    expect(await screen.findByText(/No route covers your own APIs/)).toBeTruthy();
  });

  it('warns about a deny rule that another spelling of the path gets past', async () => {
    vi.stubGlobal('fetch', policyFetchMock({policy: policyDocument({
      default_action: 'allow',
      rules: [rule({ id: 'deny-admin', path: '/internal/**', action: 'deny' }), rule({ id: 'open', path: '/open' })],
    })}).fetch);
    renderRuleTable();
    const note = within(await screen.findByRole('note'));
    expect(note.getByText('Changing upper or lower case can get past a deny rule.')).toBeTruthy();
    expect(note.getByText('/Internal/…')).toBeTruthy();
    expect(note.getByRole('link', { name: 'deny-admin' }).getAttribute('href'))
      .toContain('rule_id=deny-admin');
  });

  it('shows unavailable hit evidence as unavailable rather than as zero hits', async () => {
    const fetcher = policyFetchMock({
      policy: policyDocument({
        rules: [
          rule({ id: 'allow-billing', path: '/billing/**', action: 'allow' }),
          rule({ id: 'deny-public', path: '/public/**', action: 'deny' }),
        ],
      }),
      hitsStatus: 503,
      hitsBody: {
        error: 'policy rule hit counts require an audit query store',
        reason: 'audit_evidence_unavailable',
      },
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable();

    const row = await screen.findByTestId('rule-row-allow-billing');
    expect(within(row).getByText('Evidence unavailable')).toBeTruthy();
    expect(
      within(screen.getByTestId('rule-row-deny-public')).getByText(
        'Evidence unavailable',
      ),
    ).toBeTruthy();
    expect(
      screen.getByText('Hit evidence unavailable').closest('[role="status"]'),
    ).toBeTruthy();
    expect(
      screen.getByText('policy rule hit counts require an audit query store'),
    ).toBeTruthy();
    expect(screen.queryByText('No recorded hits')).toBeNull();
    expect(screen.queryByText('Request failed')).toBeNull();
    expect(
      (screen.getByRole('switch', { name: 'Disable rule allow-billing' }) as HTMLButtonElement)
        .disabled,
    ).toBe(false);
  });

  it('distinguishes a rule missing from the hit counts from a counted zero', async () => {
    const fetcher = policyFetchMock({
      policy: policyDocument({
        rules: [
          rule({ id: 'counted-zero', path: '/zero', action: 'allow' }),
          rule({ id: 'added-later', path: '/later', action: 'deny' }),
        ],
      }),
      hits: { 'counted-zero': 0 },
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable();

    expect(
      within(await screen.findByTestId('rule-row-counted-zero')).getByText(
        'No recorded hits',
      ),
    ).toBeTruthy();
    expect(
      within(screen.getByTestId('rule-row-added-later')).getByText('Not reported'),
    ).toBeTruthy();
  });

  it('still fails the load for a hit-count error that is not an evidence state', async () => {
    const fetcher = policyFetchMock({
      policy: policyDocument({
        rules: [rule({ id: 'allow-billing', path: '/billing/**', action: 'allow' })],
      }),
      hitsStatus: 503,
      hitsBody: { error: 'policy control plane unavailable' },
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable();

    expect(await screen.findByText('Request failed')).toBeTruthy();
    expect(screen.getByText('policy control plane unavailable')).toBeTruthy();
    expect(screen.queryByText('Evidence unavailable')).toBeNull();
    expect(screen.queryByTestId('rule-row-allow-billing')).toBeNull();
  });

  it('disables write controls after a policy write permission denial', async () => {
    const fetcher = policyFetchMock({
      policy: policyDocument({
        rules: [rule({ id: 'deny-admin', path: '/admin/**', action: 'deny' })],
      }),
      patchStatus: 403,
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable();

    const toggle = await screen.findByRole('switch', {
      name: 'Disable rule deny-admin',
    });
    expect((toggle as HTMLButtonElement).disabled).toBe(false);

    fireEvent.click(toggle);

    expect(await screen.findByText('Policy write permission required')).toBeTruthy();
    expect((toggle as HTMLButtonElement).disabled).toBe(true);
    expect(
      (
        screen.getByRole('button', {
          name: 'Delete rule deny-admin',
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
  });

  it('renders read-only policy rules with disabled mutation controls and an explanation from the initial load', async () => {
    const fetcher = policyFetchMock({
      canWrite: false,
      policy: policyDocument({
        roles: {
          reader: { permissions: ['admin:policy:read'] },
        },
        rules: [rule({ id: 'read-only-rule', path: '/reports/**', action: 'allow' })],
      }),
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable({ token: jwtWithRoles(['reader']) });

    expect(await screen.findByText('Policy write permission required')).toBeTruthy();
    expect(
      screen.getByText(
        'This token can read policy rules but does not include admin:policy:write.',
      ),
    ).toBeTruthy();

    const toggle = screen.getByRole('switch', {
      name: 'Disable rule read-only-rule',
    }) as HTMLButtonElement;
    const deleteButton = screen.getByRole('button', {
      name: 'Delete rule read-only-rule',
    }) as HTMLButtonElement;
    const row = screen.getByTestId('rule-row-read-only-rule');

    expect(toggle.disabled).toBe(true);
    expect(deleteButton.disabled).toBe(true);
    expect(row.draggable).toBe(false);
  });

  it.each([
    ['admin:policy:write permission', ['admin:policy:read', 'admin:policy:write']],
    ['wildcard permission', ['*']],
  ])(
    'renders write-capable policy rules with interactive mutation controls when the role grants %s',
    async (_label, permissions) => {
      const fetcher = policyFetchMock({
        policy: policyDocument({
          roles: {
            writer: { permissions },
          },
          rules: [rule({ id: 'write-rule', path: '/reports/**', action: 'allow' })],
        }),
      });
      vi.stubGlobal('fetch', fetcher.fetch);

      renderRuleTable({ token: jwtWithRoles(['writer']) });

      const toggle = await screen.findByRole('switch', {
        name: 'Disable rule write-rule',
      });
      const deleteButton = screen.getByRole('button', {
        name: 'Delete rule write-rule',
      }) as HTMLButtonElement;
      const row = screen.getByTestId('rule-row-write-rule');

      expect(screen.queryByText('Policy write permission required')).toBeNull();
      expect((toggle as HTMLButtonElement).disabled).toBe(false);
      expect(deleteButton.disabled).toBe(false);
      expect(row.draggable).toBe(true);
    },
  );

  it('honors a read-only server response for an opaque token', async () => {
    const fetcher = policyFetchMock({
      canWrite: false,
      policy: policyDocument({
        roles: {
          admin: { permissions: ['*'] },
        },
        rules: [rule({ id: 'malformed-token-rule', path: '/admin/**', action: 'deny' })],
      }),
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable({ token: 'not-a-jwt' });

    expect(await screen.findByText('Policy write permission required')).toBeTruthy();
    expect(
      (
        screen.getByRole('switch', {
          name: 'Disable rule malformed-token-rule',
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
  });

  it('honors a read-only server response regardless of JWT role claims', async () => {
    const fetcher = policyFetchMock({
      canWrite: false,
      policy: policyDocument({
        roles: {
          admin: { permissions: ['*'] },
        },
        rules: [rule({ id: 'unknown-role-rule', path: '/admin/**', action: 'deny' })],
      }),
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable({ token: jwtWithRoles(['deleted-role']) });

    expect(await screen.findByText('Policy write permission required')).toBeTruthy();
    expect(
      (
        screen.getByRole('button', {
          name: 'Delete rule unknown-role-rule',
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
  });

  it('sends a full rule-id permutation when a row is dropped before another row', async () => {
    const fetcher = policyFetchMock({
      policy: policyDocument({
        rules: [
          rule({ id: 'first', path: '/first', action: 'allow' }),
          rule({ id: 'second', path: '/second', action: 'deny' }),
          rule({ id: 'third', path: '/third', action: 'shadow' }),
        ],
      }),
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable();

    const dragged = await screen.findByTestId('rule-row-third');
    const target = screen.getByTestId('rule-row-first');
    fireEvent.dragStart(dragged);
    fireEvent.dragOver(target);
    fireEvent.drop(target);

    await waitFor(() => {
      expect(fetcher.reorderBodies).toEqual([['third', 'first', 'second']]);
    });
    expect(fetcher.reorderHeaders[0]).toBe('"etag-initial"');
  });

  it('moves rules with accessible order buttons', async () => {
    const fetcher = policyFetchMock({
      policy: policyDocument({
        rules: [
          rule({ id: 'first', path: '/first', action: 'allow' }),
          rule({ id: 'second', path: '/second', action: 'deny' }),
          rule({ id: 'third', path: '/third', action: 'shadow' }),
        ],
      }),
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable();

    expect(await screen.findByText('first')).toBeTruthy();
    expect(
      (screen.getByRole('button', { name: 'Move rule first up' }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    expect(
      (
        screen.getByRole('button', {
          name: 'Move rule third down',
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: 'Move rule first down' }));

    await waitFor(() => {
      expect(fetcher.reorderBodies).toEqual([['second', 'first', 'third']]);
    });
    expect(fetcher.reorderHeaders[0]).toBe('"etag-initial"');
  });

  it('re-reads hit counts after a delete and never shows a deleted rule count on the row that moved up', async () => {
    const reread = createDeferred<Response>();
    const fetcher = policyFetchMock({
      policy: policyDocument({
        rules: [
          rule({ id: null, path: '/deleted', action: 'deny' }),
          rule({ id: null, path: '/moved-up', action: 'allow' }),
          rule({ id: 'named-rule', path: '/named', action: 'allow' }),
        ],
      }),
      hits: { '0': 50, '1': 7, 'named-rule': 3 },
      hitsRereads: [() => reread.promise],
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable();

    expect(
      within(await screen.findByTestId('rule-row-0')).getByText('50 hits'),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Delete rule 0' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm delete rule 0' }));

    await waitFor(() => {
      expect(fetcher.deleteRuleIds).toEqual(['0']);
    });
    await waitFor(() => {
      expect(fetcher.hitsRequestCount()).toBe(2);
    });
    // Position 0 now holds the rule that moved up; the count read for the
    // deleted rule must not appear beside it.
    const movedRow = screen.getByTestId('rule-row-0');
    expect(within(movedRow).getByText('/moved-up')).toBeTruthy();
    expect(within(movedRow).getByText('Recount pending')).toBeTruthy();
    expect(screen.queryByText('50 hits')).toBeNull();
    expect(screen.queryByText('7 hits')).toBeNull();
    expect(
      within(screen.getByTestId('rule-row-named-rule')).getByText('3 hits'),
    ).toBeTruthy();

    reread.resolve(jsonResponse(200, hitsResponseBody({ '0': 7, 'named-rule': 4 })));

    expect(
      await within(screen.getByTestId('rule-row-0')).findByText('7 hits'),
    ).toBeTruthy();
    expect(
      within(screen.getByTestId('rule-row-named-rule')).getByText('4 hits'),
    ).toBeTruthy();
    expect(screen.queryByText('Recount pending')).toBeNull();
  });

  it('re-reads hit counts after a reorder and hides position-keyed counts until it lands', async () => {
    const reread = createDeferred<Response>();
    const fetcher = policyFetchMock({
      policy: policyDocument({
        rules: [
          rule({ id: null, path: '/first', action: 'allow' }),
          rule({ id: null, path: '/second', action: 'deny' }),
        ],
      }),
      hits: { '0': 50, '1': 7 },
      hitsRereads: [() => reread.promise],
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable();

    expect(
      within(await screen.findByTestId('rule-row-0')).getByText('50 hits'),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Move rule 0 down' }));

    await waitFor(() => {
      expect(fetcher.reorderBodies).toEqual([['1', '0']]);
    });
    await waitFor(() => {
      expect(fetcher.hitsRequestCount()).toBe(2);
    });
    expect(within(screen.getByTestId('rule-row-0')).getByText('/second')).toBeTruthy();
    expect(screen.getAllByText('Recount pending')).toHaveLength(2);
    expect(screen.queryByText('50 hits')).toBeNull();
    expect(screen.queryByText('7 hits')).toBeNull();

    reread.resolve(jsonResponse(200, hitsResponseBody({ '0': 9, '1': 4 })));

    expect(
      await within(screen.getByTestId('rule-row-0')).findByText('9 hits'),
    ).toBeTruthy();
    expect(within(screen.getByTestId('rule-row-1')).getByText('4 hits')).toBeTruthy();
  });

  it('re-reads hit counts after a toggle without hiding counts that did not move', async () => {
    const reread = createDeferred<Response>();
    const fetcher = policyFetchMock({
      policy: policyDocument({
        rules: [rule({ id: null, path: '/toggled', action: 'deny' })],
      }),
      hits: { '0': 5 },
      hitsRereads: [() => reread.promise],
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable();

    fireEvent.click(await screen.findByRole('switch', { name: 'Disable rule 0' }));

    await waitFor(() => {
      expect(fetcher.hitsRequestCount()).toBe(2);
    });
    expect(within(screen.getByTestId('rule-row-0')).getByText('5 hits')).toBeTruthy();

    reread.resolve(jsonResponse(200, hitsResponseBody({ '0': 6 })));

    expect(
      await within(screen.getByTestId('rule-row-0')).findByText('6 hits'),
    ).toBeTruthy();
  });

  it('keeps position-keyed counts hidden after a failed re-read and says so', async () => {
    const fetcher = policyFetchMock({
      policy: policyDocument({
        rules: [
          rule({ id: null, path: '/deleted', action: 'deny' }),
          rule({ id: null, path: '/moved-up', action: 'allow' }),
        ],
      }),
      hits: { '0': 50, '1': 7 },
      hitsRereads: [
        () =>
          Promise.resolve(
            jsonResponse(500, { error: 'policy rule hit count query failed' }),
          ),
      ],
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable();

    fireEvent.click(await screen.findByRole('button', { name: 'Delete rule 0' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm delete rule 0' }));

    expect(await screen.findByText('Hit counts not re-read')).toBeTruthy();
    expect(screen.getByText('policy rule hit count query failed')).toBeTruthy();
    expect(
      within(screen.getByTestId('rule-row-0')).getByText('Recount pending'),
    ).toBeTruthy();
    expect(screen.queryByText('50 hits')).toBeNull();
  });

  it('hides position-keyed counts for good after a 412 shows the policy moved on', async () => {
    const fetcher = policyFetchMock({
      policy: policyDocument({
        rules: [
          rule({ id: null, path: '/unnamed', action: 'deny' }),
          rule({ id: 'named-rule', path: '/named', action: 'allow' }),
        ],
      }),
      hits: { '0': 50, 'named-rule': 3 },
      patchStatus: 412,
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable();

    fireEvent.click(await screen.findByRole('switch', { name: 'Disable rule 0' }));

    expect(await screen.findByText('Policy changed')).toBeTruthy();
    expect(
      screen.getByText('Policy changed since this page loaded; refresh and retry.'),
    ).toBeTruthy();
    await waitFor(() => {
      expect(fetcher.hitsRequestCount()).toBe(2);
    });
    // Even freshly read counts describe the server's newer rule order, not
    // the rows shown here.
    await waitFor(() => {
      expect(
        within(screen.getByTestId('rule-row-0')).getByText('Reload to recount'),
      ).toBeTruthy();
    });
    expect(screen.queryByText('50 hits')).toBeNull();
    expect(
      within(screen.getByTestId('rule-row-named-rule')).getByText('3 hits'),
    ).toBeTruthy();
  });

  it('marks rule cells with responsive data labels', async () => {
    const fetcher = policyFetchMock({
      policy: policyDocument({
        rules: [rule({ id: 'responsive-rule', path: '/responsive', action: 'allow' })],
      }),
      hits: { 'responsive-rule': 3 },
    });
    vi.stubGlobal('fetch', fetcher.fetch);

    renderRuleTable();

    const row = await screen.findByTestId('rule-row-responsive-rule');
    expect(within(row).getByText('#1').closest('td')?.getAttribute('data-label')).toBe(
      'Priority',
    );
    expect(
      within(row)
        .getByRole('link', { name: 'Edit rule responsive-rule' })
        .closest('td')
        ?.getAttribute('data-label'),
    ).toBe('Rule');
    expect(within(row).getByText('/responsive').closest('td')?.getAttribute('data-label')).toBe(
      'Destination',
    );
    expect(within(row).getByText('3 hits').closest('td')?.getAttribute('data-label')).toBe(
      'Evidence',
    );
  });
});

function renderRuleTable({
  token = jwtWithRoles(['admin']),
}: {
  token?: string | null;
} = {}) {
  clearMemoryToken();
  if (token !== null) {
    setMemoryToken(token);
  }

  render(
    <MemoryRouter>
      <RuleTable />
    </MemoryRouter>,
  );
}

function policyFetchMock({
  canWrite = true,
  policy,
  hits = {},
  hitsStatus = 200,
  hitsBody,
  hitsRereads = [],
  patchStatus = 200,
}: {
  canWrite?: boolean;
  policy: PolicyDocument;
  hits?: Record<string, number>;
  hitsStatus?: number;
  hitsBody?: unknown;
  // Answers for the hit-count reads after the first, in order; once used up,
  // later reads repeat the first answer.
  hitsRereads?: Array<() => Promise<Response>>;
  patchStatus?: number;
}) {
  let currentPolicy = policy;
  let currentEtag = '"etag-initial"';
  let hitsRequestCount = 0;
  const reorderBodies: string[][] = [];
  const reorderHeaders: Array<string | null> = [];
  const deleteRuleIds: string[] = [];
  const fetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), 'http://localhost');

    if (url.pathname === '/v1/admin/policy' && !init?.method) {
      return Promise.resolve(jsonResponse(200, currentPolicy, { ETag: currentEtag, 'x-greengateway-policy-write': String(canWrite) }));
    }

    if (url.pathname === '/v1/admin/policy/rules/hits') {
      hitsRequestCount += 1;
      const reread = hitsRequestCount > 1 ? hitsRereads[hitsRequestCount - 2] : undefined;
      if (reread) {
        return reread();
      }
      return Promise.resolve(
        jsonResponse(
          hitsStatus,
          hitsBody ?? hitsResponseBody(hits),
        ),
      );
    }

    if (
      url.pathname.startsWith('/v1/admin/policy/rules/') &&
      init?.method === 'PATCH'
    ) {
      if (patchStatus !== 200) {
        return Promise.resolve(jsonResponse(patchStatus, { error: 'forbidden' }));
      }
      const ruleId = decodeURIComponent(url.pathname.split('/').at(-1) ?? '');
      const patch = JSON.parse(String(init.body)) as Partial<PolicyRule>;
      const updatedRule = currentPolicy.rules.find(
        (item, index) => (item.id ?? String(index)) === ruleId,
      );
      if (!updatedRule) {
        return Promise.resolve(jsonResponse(404, { error: 'missing' }));
      }
      Object.assign(updatedRule, patch);
      currentEtag = '"etag-patch"';
      return Promise.resolve(jsonResponse(200, updatedRule, { ETag: currentEtag, 'x-greengateway-policy-write': String(canWrite) }));
    }

    if (
      url.pathname.startsWith('/v1/admin/policy/rules/') &&
      init?.method === 'DELETE'
    ) {
      const ruleId = decodeURIComponent(url.pathname.split('/').at(-1) ?? '');
      deleteRuleIds.push(ruleId);
      currentPolicy = {
        ...currentPolicy,
        rules: currentPolicy.rules.filter(
          (item, index) => (item.id ?? String(index)) !== ruleId,
        ),
      };
      currentEtag = '"etag-delete"';
      return Promise.resolve(
        jsonResponse(200, { deleted_rule_id: ruleId }, { ETag: currentEtag }),
      );
    }

    if (url.pathname === '/v1/admin/policy/rules/order' && init?.method === 'PUT') {
      reorderBodies.push(JSON.parse(String(init.body)) as string[]);
      reorderHeaders.push(requestHeader(init.headers, 'If-Match'));
      const order = reorderBodies[reorderBodies.length - 1];
      currentPolicy = {
        ...currentPolicy,
        rules: order
          .map((id) => currentPolicy.rules.find((item, index) => (item.id ?? String(index)) === id))
          .filter((item): item is PolicyRule => Boolean(item)),
      };
      currentEtag = '"etag-reorder"';
      return Promise.resolve(jsonResponse(200, { order }, { ETag: currentEtag, 'x-greengateway-policy-write': String(canWrite) }));
    }

    return Promise.reject(new Error(`unexpected fetch: ${url.pathname}`));
  });

  return {
    fetch,
    reorderBodies,
    reorderHeaders,
    deleteRuleIds,
    hitsRequestCount: () => hitsRequestCount,
  };
}

function hitsResponseBody(hits: Record<string, number>) {
  return {
    rules: Object.entries(hits).map(([rule_id, ruleHits]) => ({
      rule_id,
      hits: ruleHits,
    })),
  };
}

type Deferred<T> = {
  promise: Promise<T>;
  resolve: (value: T) => void;
};

function createDeferred<T>(): Deferred<T> {
  let resolve: ((value: T) => void) | undefined;
  const promise = new Promise<T>((innerResolve) => {
    resolve = innerResolve;
  });
  if (!resolve) {
    throw new Error('Failed to create deferred promise');
  }

  return { promise, resolve };
}

function requestHeader(headers: HeadersInit | undefined, name: string): string | null {
  if (!headers) {
    return null;
  }
  if (headers instanceof Headers) {
    return headers.get(name);
  }
  if (Array.isArray(headers)) {
    return headers.find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1] ?? null;
  }

  return headers[name] ?? null;
}

function policyDocument(
  overrides: Partial<PolicyDocument> = {},
): PolicyDocument {
  return {
    schema_version: '0.1.0',
    id: 'test-policy',
    default_action: 'deny',
    enforcement_mode: 'enforce',
    roles: {
      admin: { permissions: ['*'] },
    },
    routes: [],
    rules: [],
    ...overrides,
  };
}

function rule(overrides: Partial<PolicyRule> = {}): PolicyRule {
  return {
    id: 'rule-id',
    enabled: true,
    methods: ['GET'],
    path: '/example',
    principal: {},
    action: 'allow',
    ...overrides,
  };
}

function jsonResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...headers,
    },
  });
}

function jwtWithRoles(roles: string[]): string {
  return [
    base64UrlJson({ alg: 'none', typ: 'JWT' }),
    base64UrlJson({ sub: 'test-user', roles }),
    'signature',
  ].join('.');
}

function base64UrlJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
}
