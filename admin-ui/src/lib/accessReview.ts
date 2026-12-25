import { isGatewayPath } from './gatewayTraffic';
import { isPolicyRuleEnabled, type PolicyDocument, policyRoutes } from './policy';

/** One thing a role may reach: a route of the policy whose permission the role holds. */
export type RoleReach = {
  path_prefix: string;
  /** Empty means every method. */
  methods: string[];
  /** Empty means every host. */
  hosts: string[];
  permission: string;
  /** A route of the gateway's own admin API, not of a protected API. */
  gateway: boolean;
  /** A shadow route is recorded but not enforced. */
  shadow: boolean;
};

/** An enabled allow rule that lets this role through whatever its permissions. */
export type RuleGrant = {
  /** The rule's ID, or its place in the list when it has none. */
  rule: string;
  /** A path, or `tool <name>` for an MCP tool rule. */
  target: string;
  /** Empty means every method. */
  methods: string[];
  /** The rule names no role, so it allows this role as it does every caller. */
  anyRole: boolean;
  /** The rule also asks for an issuer, sign-in method, caller ID or condition. */
  narrowed: boolean;
};

export type RoleAccess = {
  role: string;
  permissions: string[];
  /** Holds `*`: every permission, present and future. */
  everything: boolean;
  reach: RoleReach[];
  /** Allow rules are asked before routes, so they add to what routes open. */
  rules: RuleGrant[];
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Who can do what, read from the policy alone: each role, its permissions and
 * the routes those permissions open, plus the allow rules that let it through
 * without a permission. A deny rule can still refuse a request listed here.
 */
export function roleAccess(policy: PolicyDocument): RoleAccess[] {
  const routes = policyRoutes(policy);
  const allowRules = (policy.rules ?? []).flatMap((rule, index) => {
    if (rule.action !== 'allow' || !isPolicyRuleEnabled(rule)) return [];
    const principal = rule.principal ?? {};
    const roles = principal.roles ?? [];
    const grant: RuleGrant = {
      rule: rule.id ?? `#${index + 1}`,
      target: rule.tool_name ? `tool ${rule.tool_name}` : rule.path ?? '(any path)',
      methods: rule.tool_name ? [] : rule.methods ?? [],
      anyRole: roles.length === 0,
      narrowed:
        (principal.issuers ?? []).length > 0
        || (principal.auth_methods ?? []).length > 0
        || (principal.principal_ids ?? []).length > 0
        || (rule.conditions !== undefined && rule.conditions !== null),
    };
    return [{ roles, grant }];
  });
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
          hosts: route.hosts,
          permission: route.permission,
          gateway: isGatewayPath(route.path_prefix),
          shadow: (route.enforcement_mode ?? policy.enforcement_mode) === 'shadow',
        }));
      const rules = allowRules
        .filter(({ roles }) => roles.length === 0 || roles.includes(role))
        .map(({ grant }) => grant);
      return { role, permissions, everything, reach, rules };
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
  const rows = [['role', 'granted_by', 'path_or_tool', 'methods', 'hosts', 'area', 'enforced']];
  for (const entry of access) {
    if (entry.reach.length === 0 && entry.rules.length === 0) {
      rows.push([entry.role, entry.permissions.join(' '), '', '', '', '', '']);
    }
    for (const grant of entry.rules) {
      rows.push([
        entry.role,
        `allow rule ${grant.rule}${grant.anyRole ? ' (any role)' : ''}${grant.narrowed ? ' (with further conditions)' : ''}`,
        grant.target,
        grant.methods.length === 0 ? 'ALL' : grant.methods.join(' '),
        'ALL',
        grant.target.startsWith('tool ') ? 'MCP tool' : isGatewayPath(grant.target) ? 'gateway admin' : 'protected API',
        'yes',
      ]);
    }
    for (const reach of entry.reach) {
      rows.push([
        entry.role,
        entry.everything ? '*' : reach.permission,
        reach.path_prefix,
        reach.methods.length === 0 ? 'ALL' : reach.methods.join(' '),
        reach.hosts.length === 0 ? 'ALL' : reach.hosts.join(' '),
        reach.gateway ? 'gateway admin' : 'protected API',
        reach.shadow ? 'no (shadow)' : 'yes',
      ]);
    }
  }
  return `${rows.map((row) => row.map(csvCell).join(',')).join('\r\n')}\r\n`;
}
