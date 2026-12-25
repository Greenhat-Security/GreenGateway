import { isGatewayPath } from './gatewayTraffic';
import { type PolicyDocument, policyRoutes } from './policy';

/** One thing a role may reach: a route of the policy whose permission the role holds. */
export type RoleReach = {
  path_prefix: string;
  /** Empty means every method. */
  methods: string[];
  permission: string;
  /** A route of the gateway's own admin API, not of a protected API. */
  gateway: boolean;
  /** A shadow route is recorded but not enforced. */
  shadow: boolean;
};

export type RoleAccess = {
  role: string;
  permissions: string[];
  /** Holds `*`: every permission, present and future. */
  everything: boolean;
  reach: RoleReach[];
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Who can do what, read from the policy alone: each role, its permissions and
 * the routes those permissions open. Rules can still refuse a request a route
 * would allow, so this is the widest a role reaches, never less.
 */
export function roleAccess(policy: PolicyDocument): RoleAccess[] {
  const routes = policyRoutes(policy);
  return Object.entries(policy.roles ?? {})
    .map(([role, value]) => {
      const permissions = isRecord(value) && Array.isArray(value.permissions)
        ? value.permissions.filter((item): item is string => typeof item === 'string')
        : [];
      const everything = permissions.includes('*');
      const reach = routes
        .filter((route) => everything || permissions.includes(route.permission))
        .map((route) => ({
          path_prefix: route.path_prefix,
          methods: route.methods,
          permission: route.permission,
          gateway: isGatewayPath(route.path_prefix),
          shadow: (route.enforcement_mode ?? policy.enforcement_mode) === 'shadow',
        }));
      return { role, permissions, everything, reach };
    })
    .sort((a, b) => a.role.localeCompare(b.role));
}

function csvCell(value: string): string {
  // A leading =, +, - or @ would run as a formula in a spreadsheet.
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return /[",\n\r]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}

/** The review as a spreadsheet: one row per role and route it reaches. */
export function roleAccessCsv(access: RoleAccess[]): string {
  const rows = [['role', 'permission', 'path_prefix', 'methods', 'area', 'enforced']];
  for (const entry of access) {
    if (entry.reach.length === 0) {
      rows.push([entry.role, entry.permissions.join(' '), '', '', '', '']);
    }
    for (const reach of entry.reach) {
      rows.push([
        entry.role,
        entry.everything ? '*' : reach.permission,
        reach.path_prefix,
        reach.methods.length === 0 ? 'ALL' : reach.methods.join(' '),
        reach.gateway ? 'gateway admin' : 'protected API',
        reach.shadow ? 'no (shadow)' : 'yes',
      ]);
    }
  }
  return `${rows.map((row) => row.map(csvCell).join(',')).join('\r\n')}\r\n`;
}
