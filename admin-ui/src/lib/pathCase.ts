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

/** The first letter of `text` in the other case. */
const respelled = (text: string) => text.replace(/[A-Za-z]/, (letter) =>
  letter === letter.toLowerCase() ? letter.toUpperCase() : letter.toLowerCase());

/** One segment of the example: as `denied` has it, and as `admitting` takes it. */
type Step = { denied: string; passes: string; respell: boolean };

/**
 * An example of a path that matches `admitting`, and matches `denied` only
 * once letter case is ignored; null when there is none. Walks both patterns
 * together, shortest first; `differs` records that a literal of `denied` is or
 * can be spelled another way.
 */
function anotherSpelling(denied: Segment[], admitting: Segment[]): { denied: string; passes: string } | null {
  const seen = new Set<string>();
  const pending: Array<{ d: number; a: number; differs: boolean; steps: Step[] }> =
    [{ d: 0, a: 0, differs: false, steps: [] }];
  for (const { d, a, differs, steps } of pending) {
    const key = `${d}/${a}/${differs}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const from = denied[d];
    const to = admitting[a];
    if (from === undefined && to === undefined) {
      if (differs) return spell(steps);
      continue;
    }
    // Both take anything from here on.
    if (differs && from?.kind === 'any' && to?.kind === 'any'
      && d === denied.length - 1 && a === admitting.length - 1) {
      return spell([...steps, { denied: '…', passes: '…', respell: false }]);
    }
    // `**` may match no further segment.
    if (from?.kind === 'any') pending.push({ d: d + 1, a, differs, steps });
    if (to?.kind === 'any') pending.push({ d, a: a + 1, differs, steps });
    if (!from || !to || from.kind === 'never' || to.kind === 'never') continue;
    // Both take one path segment; `**` stays where it is.
    const take = (step: Step, changes: boolean) => pending.push({
      d: d + (from.kind === 'any' ? 0 : 1),
      a: a + (to.kind === 'any' ? 0 : 1),
      differs: differs || changes,
      steps: [...steps, step],
    });
    if (from.kind !== 'literal') {
      const word = to.kind === 'literal' ? to.text : 'example';
      if (from.kind !== 'any' || to.kind !== 'any') take({ denied: word, passes: word, respell: false }, false);
    } else if (to.kind === 'literal') {
      if (foldCase(from.text) === foldCase(to.text)) {
        take({ denied: from.text, passes: to.text, respell: false }, from.text !== to.text);
      }
    } else {
      const respell = /[A-Za-z]/.test(from.text);
      take({ denied: from.text, passes: from.text, respell }, respell);
    }
  }
  return null;
}

/** Both spellings, changing one letter unless a literal already differs. */
function spell(steps: Step[]): { denied: string; passes: string } {
  const target = steps.some((step) => step.denied !== step.passes)
    ? -1
    : steps.map((step) => step.respell).lastIndexOf(true);
  return {
    denied: `/${steps.map((step) => step.denied).join('/')}`,
    passes: `/${steps.map((step, index) => index === target ? respelled(step.passes) : step.passes).join('/')}`,
  };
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

/**
 * The first thing in `policy` that lets another spelling of a path past the
 * deny rule at `index`, in the order the gateway asks: rules, routes, default.
 */
export function pathCaseGap(policy: PolicyDocument, index: number): PathCaseGap | null {
  const rule = policy.rules[index];
  if (!rule || rule.action !== 'deny' || rule.enabled === false || rule.tool_name || !rule.path) return null;
  // The rule already matches every spelling.
  if (rule.case_insensitive === true) return null;
  const denied = patternSegments(rule.path);
  if (!denied || denied.some((segment) => segment.kind === 'never')
    || !denied.some((segment) => segment.kind === 'literal' && /[A-Za-z]/.test(segment.text))) return null;
  // The gateway serves its own API, and it does not ignore case.
  const adminApi = adminApiUrl('').replace(/\/+$/, '');
  if (rule.path === adminApi || rule.path.startsWith(`${adminApi}/`)) return null;
  const methods = rule.methods ?? [];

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
    const example = methodsOverlap(methods, other.methods ?? []) && anotherSpelling(denied, segments);
    if (example) return { ...example, through: { kind: 'rule', id: policyRuleId(other, position) } };
  }
  for (const route of policyRoutes(policy)) {
    const segments = prefixSegments(route.path_prefix);
    const example = segments && methodsOverlap(methods, route.methods) && anotherSpelling(denied, segments);
    if (example) {
      return { ...example, through: { kind: 'route', pathPrefix: route.path_prefix, permission: route.permission } };
    }
  }
  const example = (policy.default_action === 'allow' || policy.enforcement_mode === 'shadow')
    && anotherSpelling(denied, [{ kind: 'any' }]);
  return example ? { ...example, through: { kind: 'default' } } : null;
}
