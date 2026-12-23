const MAX_FRESHNESS_REASONS = 16;
const REASON_CODE_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;
// The text an unrecognised reason code is kept as when it is not even a
// well-formed code.
export const UNRECOGNISED_FRESHNESS_REASON = 'unrecognised';

export type FreshnessStatus = 'current' | 'stale' | 'superseded' | 'unbound' | 'unknown';

// The reason codes this view describes in words. Any other code is kept and
// shown as unrecognised, never dropped.
export const KNOWN_FRESHNESS_REASONS = [
  'policy_changed',
  'generator_changed',
  'evidence_schema_changed',
  'configuration_changed',
  'tools_changed',
  'connections_changed',
  'egress_changed',
  'evaluator_changed',
  'gateway_build_changed',
  'resource_snapshot_incomplete',
  'rule_already_live',
  'binding_not_recorded',
  'policy_unavailable',
  'resource_snapshot_schema_changed',
] as const;

// Whether a suggestion, or a policy draft, is still bound to the live
// resources (and, for a suggestion, the live policy), computed by the
// gateway on every read. `status` is null for a suggestion that is not open.
export type SuggestionFreshness = Readonly<{
  status: FreshnessStatus | null;
  reasons: readonly string[];
}>;

// The freshness a response reports: null when the route reports none, undefined (an
// invalid response) when what it sent is malformed. A reason code this view
// does not know is kept, and one that is not even a code is kept as
// `unrecognised`.
export function projectFreshness(value: unknown): SuggestionFreshness | null | undefined {
  if (value === undefined) {
    return null;
  }
  if (
    !isJsonObject(value) ||
    !(
      value.status === null ||
      value.status === 'current' ||
      value.status === 'stale' ||
      value.status === 'superseded' ||
      value.status === 'unbound' ||
      value.status === 'unknown'
    ) ||
    !Array.isArray(value.reasons) ||
    value.reasons.length > MAX_FRESHNESS_REASONS
  ) {
    return undefined;
  }
  return {
    status: value.status,
    reasons: value.reasons.map((reason) =>
      typeof reason === 'string' && REASON_CODE_PATTERN.test(reason)
        ? reason
        : UNRECOGNISED_FRESHNESS_REASON,
    ),
  };
}

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
