import { describe, expect, it } from 'vitest';

import { roleAccess, roleAccessCsv } from './accessReview';
import type { PolicyDocument } from './policy';

const policy: PolicyDocument = {
  schema_version: '0.1.0',
  default_action: 'deny',
  roles: {
    reader: { permissions: ['orders:read'] },
    admin: { permissions: ['*'] },
    idle: { permissions: [] },
  },
  routes: [
    { path_prefix: '/orders', methods: ['GET'], hosts: ['orders.example.test'], permission: 'orders:read' },
    { path_prefix: '/orders', methods: ['POST'], permission: 'orders:write', enforcement_mode: 'shadow' },
    { path_prefix: '/v1/admin', permission: 'admin:console' },
  ],
  rules: [
    { id: 'idle-reports', action: 'allow', methods: ['GET'], path: '/reports/*', principal: { roles: ['idle'] } },
    { id: 'open-status', action: 'allow', path: '/status', principal: { issuers: ['https://issuer.test'] } },
    { id: 'off', action: 'allow', enabled: false, path: '/never', principal: { roles: ['idle'] } },
    { id: 'no', action: 'deny', path: '/blocked' },
  ],
};

describe('roleAccess', () => {
  it('lists each role with only the routes its permissions open', () => {
    const access = roleAccess(policy);
    expect(access.map((entry) => entry.role)).toEqual(['admin', 'idle', 'reader']);
    const reader = access[2];
    expect(reader.everything).toBe(false);
    expect(reader.reach).toEqual([
      { path_prefix: '/orders', methods: ['GET'], hosts: ['orders.example.test'], permission: 'orders:read', gateway: false, shadow: false },
    ]);
    expect(access[1].reach).toEqual([]);
    // An allow rule lets a role through without a permission; a disabled or deny rule does not.
    expect(access[1].rules).toEqual([
      { rule: 'idle-reports', target: '/reports/*', methods: ['GET'], anyRole: false, narrowed: false },
      { rule: 'open-status', target: '/status', methods: [], anyRole: true, narrowed: true },
    ]);
    expect(reader.rules.map((grant) => grant.rule)).toEqual(['open-status']);
  });

  it('gives a role that holds * every route and marks the gateway’s own', () => {
    const admin = roleAccess(policy)[0];
    expect(admin.everything).toBe(true);
    expect(admin.reach).toHaveLength(3);
    expect(admin.reach[1].shadow).toBe(true);
    expect(admin.reach[2].gateway).toBe(true);
  });
});

describe('roles the policy does not define', () => {
  it('lists a role that only a rule or a tool names, with the tools each role may call', () => {
    const access = roleAccess({
      ...policy,
      rules: [
        ...(policy.rules ?? []),
        { id: 'ops-deploy', action: 'allow', path: '/deploy', principal: { roles: ['ops'] } },
      ],
      tools: {
        'reports.export': { enabled: true, allowed_roles: ['reader', 'auditor'] },
        'reports.purge': { enabled: false, allowed_roles: ['reader'] },
      },
    } as PolicyDocument);
    expect(access.map((entry) => entry.role)).toEqual(['admin', 'auditor', 'idle', 'ops', 'reader']);
    const ops = access[3];
    expect(ops.undeclared).toBe(true);
    expect(ops.permissions).toEqual([]);
    expect(ops.rules.map((grant) => grant.rule)).toContain('ops-deploy');
    expect(access[1]).toMatchObject({ undeclared: true, tools: ['reports.export'] });
    expect(access[4]).toMatchObject({ undeclared: false, tools: ['reports.export'] });
    expect(roleAccessCsv(access)).toContain(
      'auditor,tool allowed_roles,tool reports.export,ALL,ALL,MCP tool,yes',
    );
  });
});

describe('roleAccessCsv', () => {
  it('writes one row per role and route, and a row for a role that reaches nothing', () => {
    const lines = roleAccessCsv(roleAccess(policy)).trimEnd().split('\r\n');
    expect(lines[0]).toBe('role,granted_by,path_or_tool,methods,hosts,area,enforced');
    expect(lines).toContain('reader,orders:read,/orders,GET,orders.example.test,protected API,yes');
    expect(lines).toContain('admin,*,/orders,POST,ALL,protected API,no (shadow)');
    expect(lines).toContain('admin,*,/v1/admin,ALL,ALL,gateway admin,yes');
    expect(lines).toContain('idle,allow rule idle-reports,/reports/*,GET,ALL,protected API,yes');
    expect(lines).toContain('idle,allow rule open-status (any role) (with further conditions),/status,ALL,ALL,protected API,yes');
  });

  it('keeps a spreadsheet from running a role name as a formula', () => {
    const csv = roleAccessCsv([{ role: '=cmd()', permissions: [], everything: false, reach: [], rules: [], tools: [], undeclared: false }]);
    expect(csv).toContain("'=cmd()");
  });
});
