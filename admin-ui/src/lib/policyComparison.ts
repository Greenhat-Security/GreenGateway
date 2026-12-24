import type { PolicyDocument } from './policy';

type JsonObject = Record<string, unknown>;

export type PolicyChangeKind = 'added' | 'removed' | 'changed' | 'moved';

// One difference between two policies, in words. `before` and `after` say
// what the element does on each side; `details` name each member those
// sentences leave out, with its value on each side.
export type PolicyChange = Readonly<{
  kind: PolicyChangeKind;
  name: string;
  before: string | null;
  after: string | null;
  details: readonly string[];
}>;

export type PolicyComparisonSection = Readonly<{
  member: string;
  label: string;
  changes: readonly PolicyChange[];
}>;

// The longest value a detail repeats. A cut one says that it is cut, so
// nobody takes the part for the whole.
const MAX_VALUE_CHARACTERS = 400;

// The differences between two policies, section by section in the order the
// document has them, and only the sections that differ. Every difference in
// the documents appears: a member this console does not know is compared as
// JSON. An omitted member counts as the value the gateway gives it.
export function comparePolicies(
  before: PolicyDocument | JsonObject,
  after: PolicyDocument | JsonObject,
): PolicyComparisonSection[] {
  const known = new Set(SECTIONS.map((section) => section.member));
  const sections = SECTIONS.map(({ member, label, absent, compare }) => ({
    member,
    label,
    changes: compare(before[member] ?? absent, after[member] ?? absent),
  }));
  const unknown = [...new Set([...Object.keys(before), ...Object.keys(after)])]
    .filter((member) => !known.has(member))
    .sort()
    .map((member) => ({
      member,
      label: visible(member),
      changes: compareValue(visible(member), jsonText)(before[member], after[member]),
    }));
  return [...sections, ...unknown].filter((section) => section.changes.length > 0);
}

// "3 added, 1 removed": the kinds that occur, for a sentence.
export function comparisonSummary(sections: readonly PolicyComparisonSection[]): string {
  const kinds: readonly PolicyChangeKind[] = ['added', 'removed', 'changed', 'moved'];
  return kinds
    .map((kind) => {
      const count = sections
        .flatMap((section) => section.changes)
        .filter((change) => change.kind === kind).length;
      return count === 0 ? null : `${count} ${kind}`;
    })
    .filter((part) => part !== null)
    .join(', ');
}

type Compare = (before: unknown, after: unknown) => PolicyChange[];

// Who a rule or limit is for: every member of a principal matcher.
const PRINCIPAL_WORDS: ReadonlyArray<readonly [string, string]> = [
  ['roles', 'role'],
  ['issuers', 'issuer'],
  ['auth_methods', 'sign-in method'],
  ['principal_ids', 'principal'],
];

const SECTIONS: ReadonlyArray<{
  member: string;
  label: string;
  absent: unknown;
  compare: Compare;
}> = [
  {
    member: 'default_action',
    label: 'Default action',
    absent: 'deny',
    compare: compareValue('Requests no rule or route decides', (value) =>
      value === 'allow' ? 'Allowed' : value === 'deny' ? 'Denied' : jsonText(value),
    ),
  },
  {
    member: 'enforcement_mode',
    label: 'Enforcement mode',
    absent: 'enforce',
    compare: compareValue('The whole policy', (value) =>
      value === 'shadow'
        ? 'Watched only (shadow): what it would deny is let through and recorded'
        : value === 'enforce'
          ? 'Enforced'
          : jsonText(value),
    ),
  },
  {
    member: 'rules',
    label: 'Rules',
    absent: [],
    compare: compareList({
      noun: 'Rule',
      identity: elementId,
      describe: describeRule,
      described: ['id', 'enabled', 'methods', 'path', 'tool_name', 'principal', 'action'],
    }),
  },
  {
    member: 'routes',
    label: 'Routes',
    absent: [],
    compare: compareList({
      noun: 'Route',
      // Most routes have no id. What a route matches names it then, so that
      // a new permission on it reads as a change and not as two routes.
      identity: (route) =>
        elementId(route) ??
        stableJson([route.methods ?? null, route.hosts ?? null, route.path_prefix ?? null]),
      describe: describeRoute,
      described: ['id', 'methods', 'hosts', 'path_prefix', 'permission', 'enforcement_mode'],
    }),
  },
  {
    member: 'roles',
    label: 'Roles',
    absent: {},
    compare: compareMap(
      'Role',
      (role) => `Grants ${listText(role.permissions, 'nothing')}`,
      ['permissions'],
    ),
  },
  {
    member: 'identity_mappings',
    label: 'Identity mappings',
    absent: undefined,
    compare: compareIdentityMappings,
  },
  {
    member: 'tools',
    label: 'Tools',
    absent: {},
    compare: compareMap(
      'Tool',
      (tool) =>
        `May be called${principalText({
          roles: tool.allowed_roles,
          issuers: tool.issuers,
          auth_methods: tool.auth_methods,
        }).replace(', for', ' by')}${tool.enabled === false ? ', but is turned off' : ''}`,
      // An empty list lets anyone call the tool, so only the whole sentence
      // says what emptying one does.
      ['enabled', 'allowed_roles', 'issuers', 'auth_methods'],
      true,
    ),
  },
  {
    member: 'rate_limits',
    label: 'Rate limits',
    absent: [],
    compare: compareList({
      noun: 'Rate limit',
      identity: (limit) =>
        elementId(limit) ??
        stableJson([limit.principal ?? null, limit.methods ?? null, limit.path ?? null]),
      describe: (limit) =>
        `${jsonText(limit.requests_per_second)} requests a second, in bursts of ${jsonText(
          limit.burst,
        )}, for ${methodsText(limit.methods)} on ${pathText(limit.path)}${principalText(
          limit.principal,
        )}`,
      described: ['id', 'principal', 'methods', 'path', 'requests_per_second', 'burst'],
    }),
  },
  {
    member: 'egress',
    label: 'Egress',
    absent: {},
    compare: (before, after) =>
      sameJson(before, after)
        ? []
        : [
            {
              kind: 'changed',
              name: 'Addresses the gateway may connect to',
              before: null,
              after: null,
              details: memberDetails(asObject(before), asObject(after), new Set()),
            },
          ],
  },
  { member: 'id', label: 'Policy name', absent: null, compare: compareValue('Name', nameText) },
  {
    member: 'schema_version',
    label: 'Schema version',
    absent: null,
    compare: compareValue('Version', nameText),
  },
];

function compareValue(name: string, describe: (value: unknown) => string): Compare {
  return (before, after) =>
    sameJson(before, after)
      ? []
      : [{ kind: 'changed', name, before: describe(before), after: describe(after), details: [] }];
}

type ListKind = {
  noun: string;
  identity: (element: JsonObject) => string | null;
  describe: (element: JsonObject) => string;
  // The members `describe` speaks of. Any other that differs is a detail.
  described: readonly string[];
};

// Arrays, whose order is part of what they mean: an element is found again
// by its identity, and one that kept its content but not its place has moved.
function compareList(kind: ListKind): Compare {
  return (beforeValue, afterValue) => {
    if (sameJson(beforeValue, afterValue)) {
      return [];
    }
    if (!Array.isArray(beforeValue) || !Array.isArray(afterValue)) {
      return compareValue(`${kind.noun}s`, jsonText)(beforeValue, afterValue);
    }
    const before = keyed(beforeValue, kind);
    const after = keyed(afterValue, kind);
    const wasAt = new Map(before.map((entry, index) => [entry.key, index]));
    const isAt = new Map(after.map((entry, index) => [entry.key, index]));
    const changes: PolicyChange[] = [];
    before.forEach((entry, index) => {
      if (!isAt.has(entry.key)) {
        changes.push({
          kind: 'removed',
          name: `${entry.name}, was number ${index + 1}`,
          before: kind.describe(entry.element),
          after: null,
          details: undescribed(entry.element, kind),
        });
      }
    });
    const kept = after.flatMap((entry) => {
      const position = wasAt.get(entry.key);
      return position === undefined ? [] : [position];
    });
    const inOrder = longestIncreasing(kept);
    after.forEach((entry, index) => {
      const position = wasAt.get(entry.key);
      if (position === undefined) {
        changes.push({
          kind: 'added',
          name: `${entry.name}, number ${index + 1}`,
          before: null,
          after: kind.describe(entry.element),
          details: undescribed(entry.element, kind),
        });
        return;
      }
      const old = before[position].element;
      const moved = inOrder.has(position)
        ? []
        : [`Moved from number ${position + 1} to number ${index + 1}`];
      if (sameJson(old, entry.element)) {
        if (moved.length > 0) {
          changes.push({
            kind: 'moved',
            name: entry.name,
            before: null,
            after: kind.describe(entry.element),
            details: moved,
          });
        }
        return;
      }
      const was = kind.describe(old);
      const now = kind.describe(entry.element);
      // Two spellings of one meaning, such as an empty list and no list,
      // read the same: then only the details show what differs.
      const skipped = new Set(was === now ? [] : kind.described);
      changes.push({
        kind: 'changed',
        name: entry.name,
        before: was === now ? null : was,
        after: now,
        details: [...moved, ...memberDetails(old, entry.element, skipped)],
      });
    });
    return changes;
  };
}

function keyed(
  elements: readonly unknown[],
  kind: ListKind,
): Array<{ key: string; name: string; element: JsonObject }> {
  const seen = new Map<string, number>();
  return elements.map((value) => {
    const element = asObject(value);
    const id = elementId(element);
    const identity = kind.identity(element) ?? stableJson(value);
    const count = seen.get(identity) ?? 0;
    seen.set(identity, count + 1);
    return {
      key: `${count}:${identity}`,
      name: id === null ? `${kind.noun} without an ID` : `${kind.noun} ${visible(id)}`,
      element,
    };
  });
}

// The members of an added or removed element its sentence does not mention.
function undescribed(element: JsonObject, kind: ListKind): string[] {
  const described = new Set(kind.described);
  return Object.keys(element)
    .filter((member) => !described.has(member))
    .map((member) => `${memberLabel(member)}: ${jsonText(element[member])}`);
}

// Objects keyed by a name, whose order means nothing.
function compareMap(
  noun: string,
  describe: (element: JsonObject) => string,
  // The members `describe` speaks of.
  described: readonly string[],
  // Whether a change is told by its two sentences, not member by member.
  inFull = false,
): Compare {
  return (beforeValue, afterValue) => {
    if (sameJson(beforeValue, afterValue)) {
      return [];
    }
    const before = asObject(beforeValue);
    const after = asObject(afterValue);
    return [...new Set([...Object.keys(before), ...Object.keys(after)])]
      .sort()
      .flatMap((key): PolicyChange[] => {
        const name = `${noun} ${visible(key)}`;
        const [had, has] = [Object.hasOwn(before, key), Object.hasOwn(after, key)];
        if (had && has) {
          if (sameJson(before[key], after[key])) {
            return [];
          }
          const [old, next] = [asObject(before[key]), asObject(after[key])];
          const [was, now] = [describe(old), describe(next)];
          const told = inFull && was !== now;
          return [
            {
              kind: 'changed',
              name,
              before: told ? was : null,
              after: told ? now : null,
              details: memberDetails(old, next, new Set(told ? described : [])),
            },
          ];
        }
        const element = asObject(had ? before[key] : after[key]);
        const details = Object.keys(element)
          .filter((member) => !described.includes(member))
          .map((member) => `${memberLabel(member)}: ${jsonText(element[member])}`);
        return [
          {
            kind: had ? 'removed' : 'added',
            name,
            before: had ? describe(element) : null,
            after: had ? null : describe(element),
            details,
          },
        ];
      });
  };
}

function compareIdentityMappings(before: unknown, after: unknown): PolicyChange[] {
  if (Array.isArray(before) !== Array.isArray(after)) {
    const source = (value: unknown) =>
      Array.isArray(value)
        ? 'Roles come only from the mappings below'
        : 'Roles come from what each sign-in claims';
    const changes = compareMappings(before ?? [], after ?? []);
    return [
      {
        kind: 'changed',
        name: 'Where roles come from',
        before: source(before),
        after: source(after),
        details: [],
      },
      ...changes,
    ];
  }
  return compareMappings(before, after);
}

const compareMappings = compareList({
  noun: 'Mapping',
  identity: elementId,
  describe: (mapping) =>
    `Grants ${listText(mapping.grant_roles, 'no role')} to sign-ins from ${nameText(
      mapping.issuer,
    )}`,
  described: ['id', 'issuer', 'grant_roles'],
});

const RULE_ACTIONS: Readonly<Record<string, string>> = {
  allow: 'Allow',
  deny: 'Deny',
  shadow: 'Only watch (shadow)',
};

function describeRule(rule: JsonObject): string {
  const targets: string[] = [];
  if (rule.path !== undefined && rule.path !== null) {
    targets.push(`${methodsText(rule.methods)} on ${pathText(rule.path)}`);
  } else if (rule.tool_name === undefined || rule.tool_name === null) {
    targets.push(`${methodsText(rule.methods)} on any path`);
  } else if (Array.isArray(rule.methods) && rule.methods.length > 0) {
    targets.push(methodsText(rule.methods));
  }
  if (rule.tool_name !== undefined && rule.tool_name !== null) {
    targets.push(`calls to tool ${nameText(rule.tool_name)}`);
  }
  const action =
    typeof rule.action === 'string' && Object.hasOwn(RULE_ACTIONS, rule.action)
      ? RULE_ACTIONS[rule.action]
      : jsonText(rule.action);
  const conditions =
    rule.conditions === undefined || rule.conditions === null ? '' : ', when its conditions hold';
  const off = rule.enabled === false ? 'Turned off: ' : '';
  return `${off}${action} ${targets.join(', ')}${principalText(rule.principal)}${conditions}`;
}

function describeRoute(route: JsonObject): string {
  const hosts =
    Array.isArray(route.hosts) && route.hosts.length > 0
      ? ` at ${listText(route.hosts, 'no host')}`
      : '';
  const watched = route.enforcement_mode === 'shadow' ? ', only watched (shadow)' : '';
  const mode =
    route.enforcement_mode === undefined ||
    route.enforcement_mode === null ||
    route.enforcement_mode === 'shadow'
      ? watched
      : `, ${jsonText(route.enforcement_mode)}`;
  return `${methodsText(route.methods)} under ${pathText(route.path_prefix)}${hosts} needs ${nameText(
    route.permission,
  )}${mode}`;
}

function principalText(value: unknown): string {
  const principal = asObject(value);
  const parts = PRINCIPAL_WORDS.flatMap(([member, word]) => {
    const list = principal[member];
    return Array.isArray(list) && list.length > 0 ? [`${word} ${listText(list, '', ' or ')}`] : [];
  });
  const known = new Set(PRINCIPAL_WORDS.map(([member]) => member));
  for (const member of Object.keys(principal)) {
    if (!known.has(member)) parts.push(`${visible(member)} ${jsonText(principal[member])}`);
  }
  return parts.length === 0 ? ', for anyone' : `, for ${parts.join(' and ')}`;
}

function methodsText(value: unknown): string {
  return Array.isArray(value) && value.length > 0 ? listText(value, '') : 'any method';
}

function pathText(value: unknown): string {
  return value === undefined || value === null ? 'any path' : nameText(value);
}

function nameText(value: unknown): string {
  return typeof value === 'string' ? visible(value) : value == null ? 'none' : jsonText(value);
}

function listText(value: unknown, empty: string, separator = ', '): string {
  if (!Array.isArray(value)) {
    return value === undefined ? empty : jsonText(value);
  }
  return value.length === 0 ? empty : value.map(nameText).join(separator);
}

// Each member that differs, except `skipped`: what a list of names gained
// and lost, and any other value as it was and is.
function memberDetails(
  before: JsonObject,
  after: JsonObject,
  skipped: ReadonlySet<string>,
): string[] {
  return [...new Set([...Object.keys(before), ...Object.keys(after)])]
    .filter((member) => !skipped.has(member) && !sameJson(before[member], after[member]))
    .flatMap((member) => {
      const label = memberLabel(member);
      const [was, is] = [before[member], after[member]];
      // Leaving a list out can mean something else than an empty one, so
      // only two lists are compared name by name.
      if (isNameList(was) && isNameList(is)) {
        const gained = is.filter((name) => !was.includes(name));
        const lost = was.filter((name) => !is.includes(name));
        if (gained.length + lost.length > 0) {
          return [
            ...(gained.length > 0 ? [`${label} added: ${listText(gained, '')}`] : []),
            ...(lost.length > 0 ? [`${label} removed: ${listText(lost, '')}`] : []),
          ];
        }
      }
      return [
        `${label}: was ${was === undefined ? 'not set' : jsonText(was)}, now ${
          is === undefined ? 'not set' : jsonText(is)
        }`,
      ];
    });
}

function memberLabel(member: string): string {
  const text = visible(member).replaceAll('_', ' ');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function isNameList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === 'string');
}

function elementId(element: JsonObject): string | null {
  return typeof element.id === 'string' && element.id.length > 0 ? element.id : null;
}

function asObject(value: unknown): JsonObject {
  return isJsonObject(value) ? value : value === undefined || value === null ? {} : { value };
}

function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function jsonText(value: unknown): string {
  const text = visible(value === undefined ? 'nothing' : stableJson(value));
  return text.length <= MAX_VALUE_CHARACTERS
    ? text
    : `${text.slice(0, MAX_VALUE_CHARACTERS)}… (cut; the whole value is in the JSON)`;
}

// JSON with object keys in one order, so equal values read the same.
function stableJson(value: unknown): string {
  return JSON.stringify(value, (_key, member: unknown) =>
    isJsonObject(member)
      ? Object.fromEntries(Object.entries(member).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : member,
  );
}

function sameJson(left: unknown, right: unknown): boolean {
  return (
    left === right ||
    (left !== undefined && right !== undefined && stableJson(left) === stableJson(right))
  );
}

// Characters that show nothing, or reorder what is around them, spelled out:
// someone approving a change must see that a path is not the one it looks
// like.
function visible(text: string): string {
  return text.replace(
    /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}\u00a0\u2000-\u200a\u202f\u205f\u3000\u115f\u1160\u3164\uffa0]/gu,
    (character) => `\\u{${character.codePointAt(0)?.toString(16) ?? ''}}`,
  );
}

// The positions of one longest increasing run: the elements that kept their
// order, so that as few as possible are called moved.
function longestIncreasing(positions: readonly number[]): Set<number> {
  const tails: number[] = [];
  const previous = new Map<number, number | undefined>();
  for (const position of positions) {
    let low = 0;
    let high = tails.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (tails[middle] < position) low = middle + 1;
      else high = middle;
    }
    previous.set(position, low === 0 ? undefined : tails[low - 1]);
    tails[low] = position;
  }
  const kept = new Set<number>();
  for (
    let position: number | undefined = tails[tails.length - 1];
    position !== undefined;
    position = previous.get(position)
  ) {
    kept.add(position);
  }
  return kept;
}
