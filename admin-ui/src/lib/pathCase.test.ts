import { describe, expect, it } from 'vitest';

import { pathCaseGap } from './pathCase';
import type { PolicyDocument, PolicyRule } from './policy';

const deny = (path: string, extra: Partial<PolicyRule> = {}): PolicyRule =>
  ({ id: 'deny', path, action: 'deny', ...extra });
const allow = (path: string, extra: Partial<PolicyRule> = {}): PolicyRule =>
  ({ id: 'allow', path, action: 'allow', ...extra });
const policy = (rules: PolicyRule[], extra: Partial<PolicyDocument> = {}): PolicyDocument =>
  ({ schema_version: '0.1.0', default_action: 'deny', roles: {}, routes: [], rules, ...extra });

describe('pathCaseGap', () => {
  it('finds none when everything else is denied', () => {
    expect(pathCaseGap(policy([deny('/api/admin/**')]), 0)).toBeNull();
    expect(pathCaseGap(policy([deny('/api/admin'), allow('/api/orders')]), 0)).toBeNull();
    expect(pathCaseGap(policy([deny('/api/admin'), allow('/api/admin')]), 0)).toBeNull();
  });

  it('names the default action, with an example of each spelling', () => {
    expect(pathCaseGap(policy([deny('/api/admin/**')], { default_action: 'allow' }), 0)).toEqual({
      denied: '/api/admin/…', passes: '/api/Admin/…', through: { kind: 'default' },
    });
    expect(pathCaseGap(policy([deny('/admin')], { enforcement_mode: 'shadow' }), 0)?.through)
      .toEqual({ kind: 'default' });
  });

  it.each(['/api/**', '/**', '/api/*', '/api/{section}', '/api/ADMIN'])(
    'names an allow rule for %s, whichever comes first', (path) => {
      const through = { kind: 'rule', id: 'allow' };
      expect(pathCaseGap(policy([deny('/api/admin'), allow(path)]), 0)?.through).toEqual(through);
      expect(pathCaseGap(policy([allow(path), deny('/api/admin')]), 1)?.through).toEqual(through);
    });

  it('changes a part of the path the allow rule leaves open', () => {
    expect(pathCaseGap(policy([deny('/api/admin/users'), allow('/api/*/users')]), 0)?.passes)
      .toBe('/api/Admin/users');
  });

  it.each([
    ['/admin', '/ADMIN', '/admin', '/ADMIN'],
    ['/admin/**', '/ADMIN/keys', '/admin/keys', '/ADMIN/keys'],
    ['/admin/*', '/**/keys', '/admin/keys', '/Admin/keys'],
    ['/admin/**', '/*/{id}/keys', '/admin/example/keys', '/Admin/example/keys'],
  ])('gives a path that the allow rule does match: %s and %s', (path, allowed, denied, passes) => {
    expect(pathCaseGap(policy([deny(path), allow(allowed)]), 0))
      .toEqual({ denied, passes, through: { kind: 'rule', id: 'allow' } });
  });

  it('names a route above the denied path, and not one beside it', () => {
    const routes = [{ path_prefix: '/orders', permission: 'o' }, { path_prefix: '/api/', permission: 'api:read' }];
    expect(pathCaseGap(policy([deny('/api/admin/**')], { routes }), 0)).toEqual({
      denied: '/api/admin/…', passes: '/api/Admin/…',
      through: { kind: 'route', pathPrefix: '/api/', permission: 'api:read' },
    });
    expect(pathCaseGap(policy([deny('/api/admin/**')], { routes: routes.slice(0, 1) }), 0)).toBeNull();
    expect(pathCaseGap(policy([deny('/api')], { routes: [{ path_prefix: '/api', permission: 'p' }] }), 0))
      .toBeNull();
  });

  it('compares methods', () => {
    const rules = (denied: string[], allowed: string[]) =>
      policy([deny('/api/admin', { methods: denied }), allow('/api/**', { methods: allowed })]);
    expect(pathCaseGap(rules(['GET'], ['POST']), 0)).toBeNull();
    expect(pathCaseGap(rules(['GET', 'POST'], ['post']), 0)).not.toBeNull();
    expect(pathCaseGap(rules([], ['GET']), 0)).not.toBeNull();
  });

  it('stops at a rule that denies every spelling to every caller', () => {
    const open = { default_action: 'allow' as const };
    expect(pathCaseGap(policy([deny('/api/admin'), deny('/**')], open), 0)).toBeNull();
    expect(pathCaseGap(policy([deny('/api/admin'), deny('/*/**')], open), 0)).toBeNull();
    // Each of these leaves some request through.
    for (const partial of [
      deny('/api/**'), deny('/*/*/*/**'), deny('/**', { methods: ['GET'] }), deny('/**', { enabled: false }),
      deny('/**', { principal: { roles: ['guest'] } }), deny('/**', { conditions: {} }),
    ]) {
      expect(pathCaseGap(policy([deny('/api/admin'), partial], open), 0)).not.toBeNull();
    }
  });

  it('says nothing about rules that letter case cannot affect', () => {
    const open = { default_action: 'allow' as const };
    for (const rule of [
      deny('/**'), deny('/1/{id}'), deny('/admin', { enabled: false }), deny('/admin', { action: 'allow' }),
      deny('/admin', { action: 'shadow' }), { id: 'tool', tool_name: 'Admin', action: 'deny' as const },
      deny('/v1/admin/policy'), deny('/admin/{bad'), deny('/admin', { case_insensitive: true }),
    ]) {
      expect(pathCaseGap(policy([rule], open), 0)).toBeNull();
    }
  });
});
