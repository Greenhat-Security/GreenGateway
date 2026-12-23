import type { Page } from '@playwright/test';

// Route mocks shared by the Policy Studio screenshot and accessibility specs.
// Moved unchanged from policy-workbench.screenshot.spec.ts and
// policy-studio.screenshot.spec.ts (Playwright refuses a test file that imports
// another test file); only the constants gained a WORKBENCH_ or STUDIO_ prefix.

// --- routeWorkbench (simulator, replay and findings) ---
export const WORKBENCH_DRAFT_ID = `pd_${'d'.repeat(32)}`;
export const WORKBENCH_JOB_ID = `rpl_${'e'.repeat(32)}`;
export const WORKBENCH_LIVE_ETAG = '"sha256:workbench-live"';
export const WORKBENCH_PRIVATE_REPLAY_VALUE = 'workbench-private-request-canary';
export type ReplayFixture = 'observed' | 'incomplete' | 'incomplete-observed' | 'legacy';

const workbenchPolicy = {
  schema_version: '1.0.0',
  id: 'workbench-policy',
  default_action: 'allow',
  enforcement_mode: 'enforce',
  roles: { support: { permissions: ['billing:read'] } },
  routes: [
    { id: 'billing', methods: ['GET'], path_prefix: '/billing/', permission: 'billing:read' },
  ],
  rules: [
    {
      id: 'watch-billing-exports',
      methods: ['GET'],
      path: '/billing/exports/**',
      principal: { roles: [], issuers: [], auth_methods: [], principal_ids: [] },
      action: 'shadow',
    },
  ],
};

function decision(overrides: Record<string, unknown>) {
  return { lane: 'http', complete: true, reason: 'matched_rule', observation: null, ...overrides };
}

export async function routeWorkbench(page: Page, replay: ReplayFixture = 'observed') {
  await page.route('**/v1/admin/capabilities', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        permissions: ['admin:policy:read', 'admin:policy:write', 'admin:policy:simulate', 'admin:audit:read'],
      }),
    });
  });
  await page.route('**/v1/admin/policy', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      headers: { ETag: WORKBENCH_LIVE_ETAG, 'X-GreenGateway-Policy-Write': 'true' },
      body: JSON.stringify(workbenchPolicy),
    });
  });
  const draft = {
    draft_id: WORKBENCH_DRAFT_ID,
    revision: 2,
    state: 'open',
    base_etag: WORKBENCH_LIVE_ETAG,
    candidate_etag: '"sha256:workbench-candidate"',
    published_etag: null,
    created_at: '2026-10-28T09:00:00Z',
    updated_at: '2026-10-28T09:30:00Z',
    expires_at: '2026-10-29T09:30:00Z',
  };
  await page.route('**/v1/admin/policy/drafts', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        drafts: [draft],
        limits: { ttl_seconds: 86400, max_drafts_per_owner: 8, max_drafts: 128, max_candidate_bytes: 1048576 },
      }),
    });
  });
  await page.route(`**/v1/admin/policy/drafts/${WORKBENCH_DRAFT_ID}`, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      headers: { ETag: '"sha256:workbench-draft-r2"' },
      body: JSON.stringify({ ...draft, policy: workbenchPolicy }),
    });
  });
  await page.route('**/v1/admin/policy/validate', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        valid: true,
        schema_version: '1.0.0',
        diagnostics: [
          {
            code: 'default_action_allow',
            severity: 'risk',
            pointer: '/default_action',
            message: 'Requests that no rule or route matches are allowed.',
            remediation: 'Set default_action to deny and add routes for what should be reachable.',
            blocks: { simulation: false, tests: false, publication: false, evidence: false },
          },
        ],
        source_digest: 'sha256:workbench-source',
        semantic_digest: 'sha256:workbench-semantic',
        resource_snapshot: { schema_version: '1', digest: `sha256:${'0'.repeat(64)}`, complete: true },
      }),
    });
  });
  await page.route('**/v1/admin/policy/simulations', async (route) => {
    const request = JSON.parse(route.request().postData() ?? '{}') as {
      cases: Array<{ id: string; kind: string }>;
    };
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        schema_version: 'policy-simulation-results.v1',
        mode: 'synthetic',
        request_digest: 'sha256:workbench-request',
        evaluator: { http_semantics_version: 'gg-http-alias-v1', gateway_version: '1.0.1' },
        base: { source: 'active', etag: WORKBENCH_LIVE_ETAG },
        candidate: { source: 'inline', etag: '"sha256:workbench-inline"' },
        trace: { level: 'full', max_stages: 4096, stages_truncated: false },
        projections: ['as_authored', 'enforce_all_shadow'],
        not_evaluated: ['authentication', 'csrf', 'request_admission', 'rate_capacity', 'egress', 'upstream'],
        summary: {
          cases: request.cases.length,
          projections: {
            as_authored: { would_forward: 1, would_block: 0, unknown: 0, shadowed: 1, rate_override: 0, no_rate_override: 0, rate_unknown: 0, changed_from_base: 1 },
            enforce_all_shadow: { would_forward: 0, would_block: 1, unknown: 0, shadowed: 0, rate_override: 0, no_rate_override: 0, rate_unknown: 0, changed_from_base: 1 },
          },
          projection_changed: 1,
        },
        cases: request.cases.map((entry, index) => ({
          id: entry.id,
          pointer: `/cases/${index}`,
          kind: entry.kind,
          results: [
            {
              projection: 'as_authored',
              base: decision({
                logical: 'allow',
                enforcement: 'not_applicable',
                effective_action: 'would_forward',
                matched: { kind: 'route', position: 0, id: 'billing', permission: 'billing:read', permission_granted: true },
                stages: [
                  { stage: 'facts', status: 'matched' },
                  { stage: 'request_host', status: 'not_applicable' },
                  { stage: 'direct_rules', status: 'no_match' },
                  { stage: 'upstream_host_binding', status: 'not_applicable' },
                  { stage: 'routes', status: 'matched', element: { kind: 'route', position: 0, id: 'billing', permission: 'billing:read' }, permission: 'granted', enforcement_mode: 'enforce', mode_inherited: true },
                  { stage: 'default', status: 'skipped' },
                ],
              }),
              changed: true,
              candidate: decision({
                logical: 'deny',
                enforcement: 'shadowed',
                effective_action: 'would_forward',
                matched: { kind: 'rule', position: 0, id: 'watch-billing-exports', action: 'shadow' },
              }),
            },
            {
              projection: 'enforce_all_shadow',
              base: decision({ logical: 'allow', enforcement: 'not_applicable', effective_action: 'would_forward' }),
              changed: true,
              candidate: decision({ logical: 'deny', enforcement: 'enforced', effective_action: 'would_block' }),
            },
          ],
          projection_changed: true,
        })),
      }),
    });
  });
  await page.route('**/v1/admin/policy/replays', async (route) => {
    await route.fulfill({ status: 202, contentType: 'application/json', body: JSON.stringify(replayJob(false, replay)) });
  });
  await page.route(`**/v1/admin/policy/replays/${WORKBENCH_JOB_ID}`, async (route) => {
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(replayJob(true, replay)) });
  });
}

function replayJob(finished: boolean, fixture: ReplayFixture) {
  const complete = fixture === 'observed' || fixture === 'legacy';
  const selected = complete ? 412 : 413;
  const bound = complete ? 100000 : 412;
  const observed = fixture === 'observed' || fixture === 'incomplete-observed';
  const lane = (replayable: number, outcomes: unknown[]) => ({
    replayable,
    decided: replayable,
    indeterminate: 0,
    refused: 0,
    outcomes,
    limitations: {},
    refusals: {},
    egress_not_replayed: 0,
  });
  return {
    schema_version: 'policy-replay-job.v1',
    job_id: WORKBENCH_JOB_ID,
    state: finished ? (complete ? 'completed' : 'completed_incomplete') : 'queued',
    cancel_requested: false,
    created_at: '2026-10-28T10:00:00Z',
    started_at: null,
    finished_at: finished ? '2026-10-28T10:00:03Z' : null,
    result_expires_at: null,
    request_digest: 'sha256:workbench-replay',
    base: { source: 'active', etag: WORKBENCH_LIVE_ETAG, current: true },
    candidate: { source: 'inline', etag: '"sha256:workbench-inline"' },
    window: { from: '2026-10-27T10:00:00Z', to: '2026-10-28T10:00:00Z' },
    cutoff: { high_water: 1840, selected_records: selected },
    limits: { max_records: bound, deadline_ms: 60000 },
    progress: { scanned_records: finished ? 412 : 0, selected_records: selected },
    ...(finished
      ? {
          result_digest: 'sha256:workbench-result',
          result: {
            schema_version: 'policy-replay-results.v1',
            mode: 'historical_replay',
            complete,
            limitations: complete ? [] : ['scan_truncated'],
            source: {
              kind: 'standalone_audit_log',
              window: { from: '2026-10-27T10:00:00Z', to: '2026-10-28T10:00:00Z' },
              high_water: 1840,
              max_records: bound,
            },
            records: {
              selected, scanned: 412, replayable: 380, duplicate: 20, not_policy_evaluated: 12,
              unsupported: 0, malformed: 0, not_request_record: 0, unreadable: 0, oversized: 0,
              by_code: { duplicate_http_decision: 20, not_policy_evaluated: 12, replayable: 380 },
            },
            replayed: {
              total: 380,
              http: lane(372, [
                { logical: 'allow', enforcement: 'not_applicable', effective_action: 'would_forward', reason: 'matched_rule', count: 340 },
                { logical: 'deny', enforcement: 'shadowed', effective_action: 'would_forward', reason: 'matched_rule', count: 22 },
                { logical: 'deny', enforcement: 'enforced', effective_action: 'would_block', reason: 'missing_principal', count: 10 },
              ]),
              rate: { no_override: 372, override: 0, indeterminate: 0, refused: 0, limitations: {}, refusals: {} },
              tool: lane(8, [
                { logical: 'allow', enforcement: 'not_applicable', effective_action: 'would_forward', reason: 'allowed', count: 8 },
              ]),
            },
            ...(fixture === 'legacy' ? {} : { impact: retainedImpact(observed) }),
            not_replayed: ['authentication', 'request_admission', 'rate_capacity', 'tool_leases', 'egress', 'transport', 'upstream'],
          },
        }
      : {}),
  };
}

function retainedImpact(observed: boolean) {
  // Five HTTP denials change from enforced to shadowed, so forwarding and
  // logical-allow counts differ even though the policy still denies them.
  const http = {
    records: 372, compared: 372,
    transitions: {
      newly_allowed: observed ? 2 : 0, newly_denied: observed ? 4 : 0,
      enforcement_only_change: observed ? 5 : 0, attribution_only_change: 0,
      unchanged_allow: observed ? 338 : 340, unchanged_deny: observed ? 23 : 32,
      indeterminate: 0, unsupported_context: 0,
    },
    forwarding: { newly_forwarded: observed ? 7 : 0, newly_blocked: observed ? 4 : 0 },
  };
  const tool = {
    records: 8, compared: 8,
    transitions: {
      newly_allowed: observed ? 1 : 0, newly_denied: 0, enforcement_only_change: 0,
      attribution_only_change: 0, unchanged_allow: observed ? 7 : 8, unchanged_deny: 0,
      indeterminate: 0, unsupported_context: 0,
    },
    forwarding: { newly_forwarded: observed ? 1 : 0, newly_blocked: 0 },
  };
  return {
    candidate_is_base: false,
    projections: {
      as_authored: {
        http, tool,
        statement: observed
          ? { code: 'newly_allowed_observed', newly_allowed: 3, newly_forwarded: 8, replayable_events: 380 }
          : { code: 'not_established', reason: 'incomplete' },
        raw_record: { path: `/private/${WORKBENCH_PRIVATE_REPLAY_VALUE}`, subject: WORKBENCH_PRIVATE_REPLAY_VALUE },
      },
    },
  };
}

// --- routeStudio (rule editor and live diagnostics) ---
export const STUDIO_DRAFT_ID = `pd_${'c'.repeat(32)}`;
export const STUDIO_LIVE_ETAG = '"sha256:screenshot-live"';

const studioPolicy = {
  schema_version: '1.0.0',
  id: 'screenshot-policy',
  default_action: 'deny',
  enforcement_mode: 'enforce',
  roles: {
    support: { permissions: ['billing:read'], description: 'Support staff' },
  },
  routes: [
    {
      id: 'billing',
      methods: ['GET'],
      path_prefix: '/billing/',
      permission: 'billing:read',
    },
  ],
  rules: [
    {
      id: 'allow-billing-read',
      methods: ['GET'],
      path: '/billing/{id}',
      principal: { roles: ['support'], issuers: [], auth_methods: [], principal_ids: [] },
      action: 'allow',
    },
    {
      id: 'deny-exports',
      methods: [],
      tool_name: 'reports.export',
      principal: { roles: [], issuers: [], auth_methods: [], principal_ids: [] },
      action: 'deny',
    },
  ],
  egress: { hosts: ['api.example.com'] },
};

export async function routeStudio(page: Page) {
  await page.route('**/v1/admin/capabilities', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ permissions: ['admin:policy:read', 'admin:policy:write'] }),
    });
  });
  await page.route('**/v1/admin/policy', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      headers: { ETag: STUDIO_LIVE_ETAG, 'X-GreenGateway-Policy-Write': 'true' },
      body: JSON.stringify(studioPolicy),
    });
  });
  const draft = {
    draft_id: STUDIO_DRAFT_ID,
    revision: 3,
    state: 'open',
    base_etag: STUDIO_LIVE_ETAG,
    candidate_etag: '"sha256:screenshot-candidate"',
    published_etag: null,
    created_at: '2026-10-28T09:00:00Z',
    updated_at: '2026-10-28T09:30:00Z',
    expires_at: '2026-10-29T09:30:00Z',
  };
  await page.route('**/v1/admin/policy/drafts', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        drafts: [draft],
        limits: {
          ttl_seconds: 86400,
          max_drafts_per_owner: 8,
          max_drafts: 128,
          max_candidate_bytes: 1048576,
        },
      }),
    });
  });
  await page.route(`**/v1/admin/policy/drafts/${STUDIO_DRAFT_ID}`, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      headers: { ETag: '"sha256:screenshot-draft-r3"' },
      body: JSON.stringify({ ...draft, policy: studioPolicy }),
    });
  });
  await page.route('**/v1/admin/policy/validate', async (route) => {
    const source = route.request().postData() ?? '';
    const invalid = source.includes('"path": "billing');
    await route.fulfill({
      status: invalid ? 400 : 200,
      contentType: 'application/json',
      body: JSON.stringify({
        valid: !invalid,
        schema_version: '1.0.0',
        diagnostics: invalid
          ? [
              {
                code: 'rule_path_invalid',
                severity: 'error',
                pointer: '/rules/0/path',
                element_id: 'allow-billing-read',
                message: 'The rule path is not an absolute path pattern.',
                remediation: 'Start the path with / and use *, ** or {name} segments.',
                blocks: { simulation: true, tests: true, publication: true, evidence: true },
              },
            ]
          : [],
        source_digest: 'sha256:screenshot-source',
        semantic_digest: 'sha256:screenshot-semantic',
        resource_snapshot: {
          schema_version: '1',
          digest: `sha256:${'0'.repeat(64)}`,
          complete: true,
        },
      }),
    });
  });
}
