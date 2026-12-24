import { describe, expect, it } from 'vitest';

import { comparePolicies, comparisonSummary } from './policyComparison';

const rule = (id: string, extra: Record<string, unknown> = {}) => ({
  id,
  methods: ['GET'],
  path: `/${id}`,
  action: 'allow',
  ...extra,
});
const rules = (...list: unknown[]) => ({ schema_version: '0.1.0', rules: list });

describe('comparePolicies', () => {
  it('finds nothing between equal policies, whatever the order of their keys', () => {
    expect(
      comparePolicies(
        { schema_version: '0.1.0', default_action: 'deny', roles: { a: { permissions: ['x'] } } },
        { roles: { a: { permissions: ['x'] } }, rules: [], schema_version: '0.1.0' },
      ),
    ).toEqual([]);
  });

  it('says what a rule does now and after', () => {
    const [section] = comparePolicies(
      rules(rule('orders')),
      rules(rule('orders', { action: 'deny', principal: { roles: ['guest'] } })),
    );
    expect(section.label).toBe('Rules');
    expect(section.changes).toEqual([
      {
        kind: 'changed',
        name: 'Rule orders',
        before: 'Allow GET on /orders, for anyone',
        after: 'Deny GET on /orders, for role guest',
        details: [],
      },
    ]);
  });

  it('names the added, the removed and only the one rule that moved', () => {
    const sections = comparePolicies(
      rules(rule('a'), rule('b'), rule('c'), rule('gone')),
      rules(rule('c'), rule('a'), rule('b'), rule('new')),
    );
    expect(comparisonSummary(sections)).toBe('1 added, 1 removed, 1 moved');
    const moved = sections[0].changes.find((change) => change.kind === 'moved');
    expect(moved).toMatchObject({
      name: 'Rule c',
      details: ['Moved from number 3 to number 1'],
    });
  });

  it('shows members its sentences do not mention', () => {
    const [section] = comparePolicies(
      rules(rule('a', { conditions: { ip: '10.0.0.0/8' } })),
      rules(rule('a', { conditions: { ip: '0.0.0.0/0' } })),
    );
    expect(section.changes[0].details).toEqual([
      'Conditions: was {"ip":"10.0.0.0/8"}, now {"ip":"0.0.0.0/0"}',
    ]);
  });

  it('reads a new permission on a route without an id as one change', () => {
    const route = { methods: ['GET'], path_prefix: '/reports', permission: 'reports:read' };
    const [section] = comparePolicies(
      { routes: [route] },
      { routes: [{ ...route, permission: 'public' }] },
    );
    expect(section.changes).toHaveLength(1);
    expect(section.changes[0]).toMatchObject({
      kind: 'changed',
      before: 'GET under /reports needs reports:read',
      after: 'GET under /reports needs public',
    });
  });

  it('lists what a role gained and lost', () => {
    const [section] = comparePolicies(
      { roles: { ops: { permissions: ['a', 'b'] } } },
      { roles: { ops: { permissions: ['b', '*'] }, extra: { permissions: [] } } },
    );
    expect(section.changes).toEqual([
      { kind: 'added', name: 'Role extra', before: null, after: 'Grants nothing', details: [] },
      {
        kind: 'changed',
        name: 'Role ops',
        before: null,
        after: null,
        details: ['Permissions added: *', 'Permissions removed: a'],
      },
    ]);
  });

  it('says that a tool with an empty role list is open to anyone', () => {
    const tool = { allowed_roles: ['ops'], issuers: [], max_calls: 1 };
    const [section] = comparePolicies(
      { tools: { deploy: tool } },
      { tools: { deploy: { ...tool, allowed_roles: [], max_calls: 2 }, extra: { enabled: false } } },
    );
    expect(section.changes).toEqual([
      {
        kind: 'changed',
        name: 'Tool deploy',
        before: 'May be called by role ops',
        after: 'May be called by anyone',
        details: ['Max calls: was 1, now 2'],
      },
      {
        kind: 'added',
        name: 'Tool extra',
        before: null,
        after: 'May be called by anyone, but is turned off',
        details: [],
      },
    ]);
  });

  it('says where roles come from when identity mappings appear', () => {
    const mapping = { id: 'staff', issuer: 'https://idp.example', grant_roles: ['admin'] };
    const [section] = comparePolicies({}, { identity_mappings: [mapping] });
    expect(section.changes.map((change) => change.after)).toEqual([
      'Roles come only from the mappings below',
      'Grants admin to sign-ins from https://idp.example',
    ]);
  });

  it('compares a member it does not know, and spells out invisible characters', () => {
    const sections = comparePolicies(
      { ...rules(rule('a')), future: 1 },
      { ...rules(rule('a', { path: '/a\u202e' })), future: 2 },
    );
    expect(sections.map((section) => section.member)).toEqual(['rules', 'future']);
    expect(sections[0].changes[0].after).toContain('/a\\u{202e}');
    expect(sections[1].changes[0]).toMatchObject({ before: '1', after: '2' });
  });
});
