/**
 * Whether changing the letter case of a request path gets past a deny rule.
 *
 * The gateway matches paths exactly, so a rule for `/admin` does not match
 * `/Admin`. That is a gap only when something else in the policy lets the
 * other spelling through and the server behind the gateway ignores case. The
 * gateway cannot see the second part, so this is advice: nothing here changes
 * how a path is matched, and no answer means "none found", not "none exists".
 */
import { adminApiUrl } from './config';
import { PolicyDocument, PolicyRule, policyRuleId, policyRoutes } from './policy';

/** What lets the other spelling through. */
export type PathCaseGap = {
  /** A path the rule denies, and the same path spelled so that it does not. */
  denied: string;
  passes: string;
  through:
    | { kind: 'rule'; id: string }
    | { kind: 'route'; pathPrefix: string; permission: string }
    | { kind: 'default' };
};

type Segment = { kind: 'literal'; text: string } | { kind: 'one' } | { kind: 'any' } | { kind: 'never' };

/** The segments of a rule path, read as the gateway reads them. */
function patternSegments(pattern: string): Segment[] | null {
  if (!pattern.startsWith('/')) return null;
  const tail = pattern.slice(1);
  if (tail === '') return [];
  return tail.split('/').map((text): Segment => {
    if (text === '**') return { kind: 'any' };
    if (text === '*' || /^\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(text)) return { kind: 'one' };
    return /[{}]/.test(text) ? { kind: 'never' } : { kind: 'literal', text };
  });
}

function prefixSegments(prefix: string): Segment[] | null {
  const segments = patternLiterals(prefix);
  return segments && [...segments, { kind: 'any' }];
}

function patternLiterals(prefix: string): Segment[] | null {
  if (!prefix.startsWith('/')) return null;
  const tail = prefix.replace(/\/$/, '').slice(1);
  return tail === '' ? [] : tail.split('/').map((text) => ({ kind: 'literal', text }));
}

const foldCase = (text: string) => text.replace(/[A-Z]/g, (letter) => letter.toLowerCase());

/**
 * Whether some path matches `admitting` and matches `denied` only once letter
 * case is ignored. Walks both patterns together; `differs` records that a
 * literal of `denied` was spelled another way.
 */
function admitsAnotherSpelling(denied: Segment[], admitting: Segment[]): boolean {
  const seen = new Set<string>();
  const pending: Array<[number, number, boolean]> = [[0, 0, false]];
  while (pending.length > 0) {
    const [d, a, differs] = pending.pop()!;
    const key = `${d}/${a}/${differs}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const from = denied[d];
    const to = admitting[a];
    if (from === undefined && to === undefined) {
      if (differs) return true;
      continue;
    }
    // `**` may match no further segment.
    if (from?.kind === 'any') pending.push([d + 1, a, differs]);
    if (to?.kind === 'any') pending.push([d, a + 1, differs]);
    if (!from || !to || from.kind === 'never' || to.kind === 'never') continue;
    // Both take one path segment; `**` stays where it is.
    const next = [d + (from.kind === 'any' ? 0 : 1), a + (to.kind === 'any' ? 0 : 1)] as const;
    if (from.kind !== 'literal') {
      if (from.kind !== 'any' || to.kind !== 'any') pending.push([...next, differs]);
    } else if (to.kind === 'literal') {
      if (foldCase(from.text) === foldCase(to.text)) pending.push([...next, differs || from.text !== to.text]);
    } else {
      pending.push([...next, differs || /[A-Za-z]/.test(from.text)]);
    }
  }
  return false;
}

/** A rule that applies to every caller and every path `denied` can match. */
function stopsEverySpelling(rule: PolicyRule, segments: Segment[], denied: Segment[]): boolean {
  const { roles, issuers, auth_methods, principal_ids } = rule.principal ?? {};
  if (rule.dispatch || rule.conditions != null
    || [roles, issuers, auth_methods, principal_ids].some((list) => (list?.length ?? 0) > 0)
    || segments.at(-1)?.kind !== 'any'
    || segments.slice(0, -1).some((segment) => segment.kind !== 'one')) return false;
  // Every path of `denied` has at least this many segments.
  return denied.filter((segment) => segment.kind !== 'any').length >= segments.length - 1;
}

const anyMethod = (methods: string[]) =>
  methods.length === 0 || methods.some((method) => method.trim() === '*');

function methodsOverlap(left: string[], right: string[]): boolean {
  if (anyMethod(left) || anyMethod(right)) return true;
  const names = new Set(left.map((method) => method.trim().toUpperCase()));
  return right.some((method) => names.has(method.trim().toUpperCase()));
}

/** An example path, and the same path with one letter's case changed. */
function exampleSpellings(denied: Segment[], keep: Segment[]): [string, string] {
  const words = denied.map((segment) =>
    segment.kind === 'literal' ? segment.text : segment.kind === 'any' ? '…' : 'example');
  // Change the last literal the admitting pattern does not itself spell out.
  const spelled = new Set(keep.flatMap((segment) => segment.kind === 'literal' ? [segment.text] : []));
  const literals = denied.flatMap((segment, index) =>
    segment.kind === 'literal' && /[A-Za-z]/.test(segment.text) ? [index] : []);
  const target = literals.filter((index) => !spelled.has(words[index])).at(-1) ?? literals.at(-1)!;
  const changed = words.map((word, index) => index !== target ? word
    : word.replace(/[A-Za-z]/, (letter) =>
      letter === letter.toLowerCase() ? letter.toUpperCase() : letter.toLowerCase()));
  return [`/${words.join('/')}`, `/${changed.join('/')}`];
}

/**
 * The first thing in `policy` that lets another spelling of a path past the
 * deny rule at `index`, in the order the gateway asks: rules, routes, default.
 */
export function pathCaseGap(policy: PolicyDocument, index: number): PathCaseGap | null {
  const rule = policy.rules[index];
  if (!rule || rule.action !== 'deny' || rule.enabled === false || rule.tool_name || !rule.path) return null;
  const denied = patternSegments(rule.path);
  if (!denied || denied.some((segment) => segment.kind === 'never')
    || !denied.some((segment) => segment.kind === 'literal' && /[A-Za-z]/.test(segment.text))) return null;
  // The gateway serves its own API, and it does not ignore case.
  const adminApi = adminApiUrl('').replace(/\/+$/, '');
  if (rule.path === adminApi || rule.path.startsWith(`${adminApi}/`)) return null;
  const methods = rule.methods ?? [];

  const gap = (keep: Segment[], through: PathCaseGap['through']): PathCaseGap => {
    const [example, passes] = exampleSpellings(denied, keep);
    return { denied: example, passes, through };
  };

  for (const [position, other] of policy.rules.entries()) {
    if (position === index || other.enabled === false || other.tool_name || !other.path) continue;
    const segments = patternSegments(other.path);
    if (!segments) continue;
    if (other.action === 'deny') {
      if (stopsEverySpelling(other, segments, denied)
        && (anyMethod(other.methods ?? [])
          || (!anyMethod(methods) && methods.every((method) => methodsOverlap([method], other.methods ?? []))))) {
        return null;
      }
      continue;
    }
    if (methodsOverlap(methods, other.methods ?? []) && admitsAnotherSpelling(denied, segments)) {
      return gap(segments, { kind: 'rule', id: policyRuleId(other, position) });
    }
  }
  for (const route of policyRoutes(policy)) {
    const segments = prefixSegments(route.path_prefix);
    if (segments && methodsOverlap(methods, route.methods) && admitsAnotherSpelling(denied, segments)) {
      return gap(segments, { kind: 'route', pathPrefix: route.path_prefix, permission: route.permission });
    }
  }
  return policy.default_action === 'allow' || policy.enforcement_mode === 'shadow'
    ? gap([], { kind: 'default' })
    : null;
}
