/**
 * The `changes` member of a `policy.changed` or `policy.file_reloaded` audit
 * event, in words. The gateway records how much changed and what kind of
 * change it was, never the policy's own contents, so this names no role,
 * path or permission.
 */
type Count = { code: string; count: number };

const plural = (count: number, one: string, many = `${one}s`) =>
  `${count} ${count === 1 ? one : many}`;

/** What each access-change code means, as "N things did X". */
const ACCESS: Record<string, (count: number) => string> = {
  default_action_allows: () => 'the policy now allows whatever no rule or route matches',
  enforcement_only_reports: () => 'the policy now only reports and refuses nothing',
  role_added: (n) => `${plural(n, 'role')} added`,
  role_gained_permissions: (n) => `${plural(n, 'role')} gained permissions`,
  role_granted_every_permission: (n) =>
    `${plural(n, 'role')} ${n === 1 ? 'was' : 'were'} granted every permission (*)`,
  role_open_to_more_callers: (n) => `${plural(n, 'role')} opened to more issuers or sign-in methods`,
  deny_rule_no_longer_denies: (n) =>
    `${plural(n, 'deny rule')} removed, disabled or changed to another action`,
  deny_rule_matches_differently: (n) => `${plural(n, 'deny rule')} now ${n === 1 ? 'matches' : 'match'} different requests`,
  allow_or_shadow_rule_added_or_widened: (n) =>
    `${plural(n, 'allow or shadow rule')} added or changed`,
  rules_reordered: () => 'the rules were reordered',
  route_added: (n) => `${plural(n, 'route')} added`,
  route_permission_changed: (n) => `${plural(n, 'route')} now ${n === 1 ? 'asks' : 'ask'} for a different permission`,
  route_matches_differently: (n) => `${plural(n, 'route')} now ${n === 1 ? 'takes' : 'take'} different requests`,
  route_only_reports: (n) => `${plural(n, 'route')} now only ${n === 1 ? 'reports' : 'report'}`,
  routes_reordered: () => 'the routes were reordered',
  tool_made_callable: (n) => `${plural(n, 'tool')} made callable`,
  tool_callable_by_more_roles: (n) => `${plural(n, 'tool')} opened to more roles`,
  tool_open_to_any_role: (n) => `${plural(n, 'tool')} opened to any role`,
  identity_mappings_changed: () => 'the identity mappings, which give callers their roles, changed',
  egress_changed: () => 'the egress list, which says where the gateway may connect, changed',
};

/** The codes that deserve a second look before anything else. */
const SERIOUS = new Set([
  'default_action_allows',
  'enforcement_only_reports',
  'role_granted_every_permission',
  'deny_rule_no_longer_denies',
  'tool_open_to_any_role',
]);

const number = (value: unknown) => (typeof value === 'number' && Number.isFinite(value) ? value : 0);
const record = (value: unknown): Record<string, unknown> | null =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;

export type PolicyChangeDescription = {
  /** "1 role changed (1 permission added), 2 rules added", or '' when nothing is counted. */
  counts: string;
  /** Ways the change can let more through, most serious first. */
  access: string[];
  /** Whether any of them is one a reviewer should look at first. */
  serious: boolean;
};

/** Null when the event carries no detail (an older gateway wrote it). */
export function describePolicyChanges(changes: unknown): PolicyChangeDescription | null {
  const detail = record(changes);
  if (!detail) return null;
  const parts: string[] = [];
  const section = (name: string, noun: string, extra: (s: Record<string, unknown>) => string[]) => {
    const s = record(detail[name]);
    if (!s) return;
    const moved = [
      number(s.added) ? `${number(s.added)} added` : '',
      number(s.removed) ? `${number(s.removed)} removed` : '',
      number(s.changed) ? `${number(s.changed)} changed` : '',
      ...extra(s),
    ].filter(Boolean);
    if (moved.length > 0) parts.push(`${noun}: ${moved.join(', ')}`);
  };
  section('roles', 'roles', (s) => [
    number(s.permissions_added) ? `${plural(number(s.permissions_added), 'permission')} added` : '',
    number(s.permissions_removed) ? `${plural(number(s.permissions_removed), 'permission')} removed` : '',
  ]);
  section('rules', 'rules', (s) => (s.reordered === true ? ['reordered'] : []));
  section('routes', 'routes', (s) => (s.reordered === true ? ['reordered'] : []));
  section('tools', 'tools', () => []);
  const action = record(detail.default_action);
  if (action) parts.push(`default action: ${String(action.before)} to ${String(action.after)}`);
  const mode = record(detail.enforcement_mode);
  if (mode) parts.push(`enforcement: ${String(mode.before)} to ${String(mode.after)}`);
  if (Array.isArray(detail.sections_without_detail) && detail.sections_without_detail.length > 0) {
    parts.push(`also changed: ${detail.sections_without_detail.map(String).join(', ').replace(/_/g, ' ')}`);
  }

  const codes: Count[] = Array.isArray(detail.access_changes)
    ? detail.access_changes.flatMap((entry) => {
        const e = record(entry);
        return e && typeof e.code === 'string' ? [{ code: e.code, count: number(e.count) || 1 }] : [];
      })
    : [];
  codes.sort((a, b) => Number(SERIOUS.has(b.code)) - Number(SERIOUS.has(a.code)));
  return {
    counts: parts.join('; '),
    access: codes.map(({ code, count }) => ACCESS[code]?.(count) ?? code.replace(/_/g, ' ')),
    serious: codes.some(({ code }) => SERIOUS.has(code)),
  };
}

/** One sentence for a log line: "Roles: 1 changed. Can let more through: 1 role was granted every permission (*)." */
export function policyChangeSentence(changes: unknown): string {
  const described = describePolicyChanges(changes);
  if (!described) return '';
  const counts = described.counts ? ` Changed: ${described.counts}.` : '';
  const access = described.access.length > 0
    ? ` Can let more through: ${described.access.join('; ')}.`
    : described.counts ? ' Nothing in it lets more through.' : '';
  return `${counts}${access}`;
}
