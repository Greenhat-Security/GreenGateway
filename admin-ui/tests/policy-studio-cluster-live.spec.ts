import {
  expect,
  test,
  type APIRequestContext,
  type Browser,
  type Locator,
  type Page,
} from '@playwright/test';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';

// The Policy Studio against two real cluster-mode gateways sharing one
// PostgreSQL database (tests/fixtures/policy-studio-cluster-live-server.mjs).
// The browser always drives the Studio replica `a` embeds and serves; replica
// `b` is read and written through the API with bearer tokens, so every
// assertion about shared state is made on the replica that did not write it.
//
// The suite is single-pass by design: its tests commit suites and policies to
// the shared database, and each run gets a fresh one from the fixture's
// throwaway container. Never run it with --repeat-each. The last test widens
// the reader's role, so it must stay last.
const FIXTURE_ORIGIN = 'http://127.0.0.1:43231';
const REPLICA_ORIGINS = { a: 'http://127.0.0.1:43232', b: 'http://127.0.0.1:43233' } as const;
const A = REPLICA_ORIGINS.a;
const B = REPLICA_ORIGINS.b;
// How long one replica may take to show what the other wrote.
const CONVERGENCE = { timeout: 20_000, intervals: [250, 500, 1_000] };
// The permission blockers the Studio shows (SimulatorPanel.tsx, TestsPanel.tsx).
const SIMULATE_PERMISSION_BLOCKER = 'Simulating needs admin:policy:read and admin:policy:simulate.';
const TESTS_PERMISSION_BLOCKER = 'Running policy tests needs admin:policy:read and admin:policy:simulate.';
// What the Impact view says when there is nothing it can replay from, or no
// cluster job store (src/views/policy-studio/workbench/common.tsx).
const REPLAY_UNAVAILABLE_TEXTS = [
  'This gateway has no standalone audit log it can read',
  'Historical replay is not available in cluster mode on this gateway version.',
  'The cluster replay job store could not be reached, so there is no result.',
];

type Origin = string;
type Tokens = { operator: string; reader: string };
type Stored = { etag: string; version: number };
type Draft = { id: string; etag: string };

let tokens: Tokens;
let fixtureStartedAt: number;
// Test 1's simulation request and the security revision it was answered at.
let firstSimulation: { body: Record<string, unknown>; securityRevision: number };

test.describe.serial('Policy Studio against a two-replica cluster gateway (#243 item 22)', () => {
  test.beforeAll(async ({ request }) => {
    expect((await request.get(`${FIXTURE_ORIGIN}/__fixture/ready`)).status()).toBe(200);
    const answer = await request.get(`${FIXTURE_ORIGIN}/__fixture/tokens`);
    expect(answer.ok()).toBe(true);
    tokens = (await answer.json()) as Tokens;
    const state = await (await request.get(`${FIXTURE_ORIGIN}/__fixture/state`)).json();
    fixtureStartedAt = Date.parse(state.startedAt);
    expect(Number.isFinite(fixtureStartedAt)).toBe(true);
  });

  test('simulates on one replica and reports the cluster security revision', async ({ browser }) => {
    const { page, close } = await studio(browser, A, tokens.operator);
    try {
      await openView(page, 'Simulate');
      const panel = viewPanel(page, 'Simulate');
      await panel.getByRole('button', { name: 'Add case' }).click();
      await panel.getByLabel('Request path').fill('/upstream/watched');
      const [simulated] = await Promise.all([
        page.waitForResponse((response) => new URL(response.url()).pathname === '/v1/admin/policy/simulations'),
        panel.getByRole('button', { name: 'Run simulation' }).click(),
      ]);
      expect(simulated.status()).toBe(200);
      const authored = panel.getByRole('region', { name: 'As authored, case case-1' });
      const decision = authored.getByRole('list', { name: 'Live policy: decision' });
      await expect(decision.getByText('Deny', { exact: true })).toBeVisible();
      await expect(decision.getByText('Shadow: a would-deny that is only observed')).toBeVisible();
      await expect(decision.getByText('Would forward')).toBeVisible();
      await expect(decision.getByText('Allow', { exact: true })).toHaveCount(0);
      await expect(authored.getByText(/id upstream-watched, action shadow/)).toBeVisible();
      const enforced = panel.getByRole('region', { name: 'Every shadow enforced, case case-1' });
      await expect(enforced.getByText('■ Would block')).toBeVisible();

      // Only a cluster binding puts the security revision in the answer.
      const result = (await simulated.json()) as { base: { security_revision?: unknown }; resource_snapshot?: unknown };
      const revision = result.base.security_revision;
      expect(Number.isInteger(revision) && (revision as number) > 0, `security_revision ${String(revision)}`).toBe(true);
      expect(result).toHaveProperty('resource_snapshot');
      firstSimulation = {
        body: JSON.parse(simulated.request().postData() ?? 'null') as Record<string, unknown>,
        securityRevision: revision as number,
      };
    } finally {
      await close();
    }
  });

  test('stores the suite through one replica, reads it through the other, and refuses a stale save with 412', async ({ browser, request }) => {
    // The import carries no suite, so this run starts without one.
    expect(await readSuite(request, B)).toBeNull();
    const { page, close } = await studio(browser, A, tokens.operator);
    try {
      await openView(page, 'Test');
      const tests = viewPanel(page, 'Test');
      await tests.getByRole('button', { name: 'Add case' }).click();
      await tests.getByLabel('Expected decision').selectOption('deny');
      await tests.getByRole('button', { name: 'Save as the stored suite' }).click();
      const confirm = tests.getByRole('group', { name: 'Store these cases as the suite?' });
      await expect(confirm.getByText('No suite is stored: these cases become the first version.')).toBeVisible();
      const [saved] = await Promise.all([
        page.waitForResponse((response) =>
          new URL(response.url()).pathname === '/v1/admin/policy/tests' && response.request().method() === 'PUT'),
        confirm.getByRole('button', { name: 'Store the suite' }).click(),
      ]);
      expect([200, 201], await saved.text()).toContain(saved.status());
      expect(await saved.request().headerValue('if-none-match')).toBe('*');
      const first: Stored = {
        etag: saved.headers().etag,
        version: Number(saved.headers()['x-greengateway-policy-tests-version']),
      };
      await expect(tests.getByText(`Stored suite: version ${first.version}`, { exact: false })).toBeVisible();

      // Replica b reads the version a stored.
      await expect.poll(async () => (await readSuite(request, B))?.etag, CONVERGENCE).toBe(first.etag);
      expect((await readSuite(request, B))?.cases).toBe(1);

      // Another writer replaces the suite through b.
      const theirs = await storeSuite(request, B, suite(['theirs-1', 'theirs-2']), first.etag);

      await tests.getByRole('button', { name: 'Add case' }).click();
      await tests.getByLabel('Expected decision').selectOption('deny');
      await tests.getByRole('button', { name: 'Save as the stored suite' }).click();
      const [refused] = await Promise.all([
        page.waitForResponse((response) =>
          new URL(response.url()).pathname === '/v1/admin/policy/tests' && response.request().method() === 'PUT'),
        tests
          .getByRole('group', { name: 'Store these cases as the suite?' })
          .getByRole('button', { name: 'Store the suite' })
          .click(),
      ]);
      expect(refused.status()).toBe(412);
      expect(await refused.request().headerValue('if-match')).toBe(first.etag);
      await expect(tests.getByRole('heading', { name: 'Stored suite changed' })).toBeVisible();
      await expect(tests.getByRole('button', { name: /Edit case case-1/ })).toBeVisible();
      await expect(tests.getByRole('button', { name: /Edit case case-2/ })).toBeVisible();
      await expect(tests.getByRole('button', { name: /Edit case theirs-1/ })).toHaveCount(0);
      // Nothing was stored over the other writer's version.
      const after = await readSuite(request, B);
      expect(after?.etag).toBe(theirs.etag);
      expect(after?.cases).toBe(2);
    } finally {
      await close();
    }
  });

  test('blocks a failing publication, then publishes a passing draft the other replica serves', async ({ browser, request }) => {
    // The live policy lets /upstream/secret through (the deny is shadowed by
    // the allow before it), so this suite fails against an unchanged copy.
    const stored = await storeSuite(request, B, {
      schema_version: 'policy-tests.v1',
      cases: [httpCase('secret-blocked', '/upstream/secret', { logical: 'deny', effect: 'block' })],
    });
    const live = await readLive(request, B);
    const failing = await createDraft(request, B, live.etag, { ...live.policy, id: 'policy-studio-cluster-live-next' });
    const rules = live.policy.rules as Array<{ id: string }>;
    const passing = await createDraft(request, B, live.etag, {
      ...live.policy,
      rules: [
        rules.find((rule) => rule.id === 'upstream-watched'),
        rules.find((rule) => rule.id === 'upstream-secret-blocked'),
        rules.find((rule) => rule.id === 'upstream-open'),
      ],
    });
    const { page, close } = await studio(browser, A, tokens.operator);
    try {
      const refused = await publishInStudio(page, failing);
      expect(refused.status()).toBe(422);
      const problem = page.locator('.policy-studio-problem');
      await expect(problem.getByText('Not published: the required test suite did not pass')).toBeVisible();
      await expect(problem.getByText(`Judged by stored suite version ${stored.version}`, { exact: false })).toBeVisible();
      expect((await readLive(request, A)).etag).toBe(live.etag);
      expect((await readLive(request, B)).etag).toBe(live.etag);

      const published = await publishInStudio(page, passing);
      expect(published.status(), await published.text()).toBe(200);
      await expect(page.getByText('Draft published')).toBeVisible();
      const publishedEtag = published.headers().etag;
      expect(publishedEtag).toBeTruthy();
      expect(publishedEtag).not.toBe(live.etag);
      await expect.poll(async () => (await readLive(request, B)).etag, CONVERGENCE).toBe(publishedEtag);

      // Replica b evaluates at the newer security revision.
      const simulation = await request.post(`${B}/v1/admin/policy/simulations`, {
        headers: { ...bearer(tokens.operator), 'Content-Type': 'application/json' },
        data: JSON.stringify({ ...firstSimulation.body, base_etag: publishedEtag }),
      });
      expect(simulation.status(), await simulation.text()).toBe(200);
      const revision = ((await simulation.json()) as { base: { security_revision?: unknown } }).base.security_revision;
      expect(Number.isInteger(revision), `security_revision ${String(revision)}`).toBe(true);
      expect(revision as number).toBeGreaterThan(firstSimulation.securityRevision);
    } finally {
      await close();
      await deleteDraft(request, B, failing);
    }
  });

  test('replays traffic from the cluster audit stream as a job both replicas answer for', async ({ browser, request }) => {
    for (const origin of [A, B]) {
      const answer = await request.get(`${origin}/upstream/watched`, { headers: bearer(tokens.operator) });
      expect(answer.status()).toBe(200);
    }
    await waitForReplayableRecords(request, A);

    const { page, close } = await studio(browser, A, tokens.operator);
    try {
      await openView(page, 'Impact');
      const impact = viewPanel(page, 'Impact');
      // A window that ends before the fixture sent anything.
      await impact.getByLabel('Records from').selectOption('custom');
      await impact.getByLabel('Window start').fill(localMinute(fixtureStartedAt - 2 * 60 * 60 * 1000));
      await impact.getByLabel('Window end').fill(localMinute(fixtureStartedAt - 60 * 60 * 1000));
      const emptyJob = await startReplay(page);
      await expect(impact.getByText('◐ Completed, incomplete').first()).toBeVisible({ timeout: 30_000 });
      await expect(impact.getByText(/No decisions: nothing in this window could be replayed/)).toBeVisible();
      await expect(impact.getByRole('region', { name: 'HTTP decisions' })).toHaveCount(0);
      await expect.poll(async () => (await readJob(request, B, emptyJob)).state, CONVERGENCE).toBe('completed_incomplete');
      expect((await readJob(request, B, emptyJob)).result?.limitations).toContain('no_data');
      await discardJob(page);

      // The last hour holds the requests sent through both replicas above.
      await impact.getByLabel('Records from').selectOption('1h');
      const trafficJob = await startReplay(page);
      await expect(impact.getByText('Completed').first()).toBeVisible({ timeout: 30_000 });
      await expect(impact.getByRole('region', { name: 'HTTP decisions' })).toBeVisible();
      await expect(impact.getByText(/No decisions: nothing in this window could be replayed/)).toHaveCount(0);
      await expect.poll(async () => (await readJob(request, B, trafficJob)).state, CONVERGENCE).toBe('completed');
      const decided = (await readJob(request, B, trafficJob)).result?.replayed?.http?.decided;
      expect(decided).toBeGreaterThanOrEqual(2);
      for (const text of REPLAY_UNAVAILABLE_TEXTS) {
        await expect(page.getByText(text, { exact: false })).toHaveCount(0);
      }
      await discardJob(page);
    } finally {
      await close();
    }
  });

  test('fetches an evidence package stored on one replica from the other with the same bytes', async ({ browser, request }) => {
    // The run is left to expire, as in the standalone suite.
    const live = await readLive(request, B);
    const draft = await createDraft(request, B, live.etag, { ...live.policy, id: 'policy-studio-cluster-live-evidence' });
    const { page, close } = await studio(browser, A, tokens.operator);
    try {
      await page.getByRole('button', { name: `Open draft ${draft.id}` }).click();
      await openView(page, 'Evidence');
      const panel = viewPanel(page, 'Evidence');
      const generate = panel.getByRole('button', { name: 'Generate evidence package' });
      await expect(generate).toBeEnabled({ timeout: 20_000 });
      const [generated] = await Promise.all([
        page.waitForResponse((response) =>
          new URL(response.url()).pathname === '/v1/admin/policy/evidence' && response.request().method() === 'POST'),
        generate.click(),
      ]);
      expect(generated.ok(), `evidence answered ${generated.status()}`).toBe(true);
      const runId = generated.headers()['x-greengateway-policy-evidence-run-id'];
      expect(runId).toMatch(/^evr_[0-9a-f]{32}$/);
      const result = panel.getByRole('region', { name: 'Evidence package' });
      const link = result.getByRole('link', { name: 'Download canonical JSON' });
      await expect(link).toBeVisible({ timeout: 20_000 });
      await expect(result.getByText(/^Stored on the gateway as/).locator('code')).toHaveText(runId);
      const file = await downloaded(page, link);

      const fetchOnB = () =>
        request.get(`${B}/v1/admin/policy/evidence/${runId}`, { headers: bearer(tokens.operator) });
      await expect.poll(async () => (await fetchOnB()).status(), CONVERGENCE).toBe(200);
      const bytes = await (await fetchOnB()).body();
      expect(createHash('sha256').update(bytes).digest('hex')).toBe(file.sha256);
    } finally {
      await close();
      await deleteDraft(request, B, draft);
    }
  });

  test('publishes a policy v1 draft the cluster document-format gate admits and the other replica serves', async ({ browser, request }) => {
    const live = await readLive(request, B);
    expect(live.policy.schema_version).toBe('0.1.0');
    const converted = await request.post(`${B}/v1/admin/policy/convert`, {
      headers: { ...bearer(tokens.operator), 'Content-Type': 'application/json' },
      data: JSON.stringify(live.policy),
    });
    expect(converted.status(), await converted.text()).toBe(200);
    const v1 = ((await converted.json()) as { policy: Record<string, unknown> }).policy;
    expect(v1.schema_version).toBe('1.0.0');
    const draft = await createDraft(request, B, live.etag, v1);

    // Both replicas run one binary, so the roster admits format 1.
    const validated = await request.post(`${A}/v1/admin/policy/validate`, {
      headers: { ...bearer(tokens.operator), 'Content-Type': 'application/json' },
      data: JSON.stringify(v1),
    });
    expect(validated.status(), await validated.text()).toBe(200);
    // The answer must carry its diagnostics array, so a renamed or missing
    // member cannot make the check below pass on nothing.
    const { diagnostics } = (await validated.json()) as { diagnostics?: unknown };
    expect(Array.isArray(diagnostics), `diagnostics ${JSON.stringify(diagnostics)}`).toBe(true);
    const codes = (diagnostics as Array<{ code: string }>).map((diagnostic) => diagnostic.code);
    expect(codes).not.toContain('document_format_unsupported_in_cluster');

    const { page, close } = await studio(browser, A, tokens.operator);
    try {
      // Test 3's ordering passes the stored secret-blocked suite.
      const published = await publishInStudio(page, draft);
      expect(published.status(), await published.text()).toBe(200);
      await expect(page.getByText('Draft published')).toBeVisible();
      const publishedEtag = published.headers().etag;
      expect(publishedEtag).toBeTruthy();
      await expect.poll(async () => (await readLive(request, B)).etag, CONVERGENCE).toBe(publishedEtag);
      expect((await readLive(request, B)).policy.schema_version).toBe('1.0.0');
    } finally {
      await close();
    }
  });

  test('a reader gains runs after a policy published through the other replica grants admin:policy:simulate', async ({ browser, request }) => {
    {
      const { page, close } = await studio(browser, A, tokens.reader);
      try {
        await openView(page, 'Test');
        const tests = viewPanel(page, 'Test');
        await expect(tests.getByRole('button', { name: 'Run tests' })).toBeDisabled();
        await expect(tests.getByText(TESTS_PERMISSION_BLOCKER)).toBeVisible();
        // With a case on screen, the missing permission is what holds the
        // simulation back, not the empty suite.
        await openView(page, 'Simulate');
        const panel = viewPanel(page, 'Simulate');
        await panel.getByRole('button', { name: 'Add case' }).click();
        await panel.getByLabel('Request path').fill('/upstream/watched');
        await expect(panel.getByRole('button', { name: 'Run simulation' })).toBeDisabled();
        await expect(panel.getByText(SIMULATE_PERMISSION_BLOCKER)).toBeVisible();
      } finally {
        await close();
      }
    }
    expect((await request.get(`${B}/v1/admin/policy/tests`, { headers: bearer(tokens.reader) })).status()).toBe(403);
    expect((await runStoredSuite(request, B, tokens.reader)).status()).toBe(403);

    // The operator widens the reader through b, under the stored suite.
    const live = await readLive(request, B);
    expect(live.policy.schema_version).toBe('1.0.0');
    const policy = structuredClone(live.policy) as { roles: Record<string, { permissions: string[] }> };
    policy.roles['studio-reader'].permissions.push('admin:policy:simulate');
    const put = await request.put(`${B}/v1/admin/policy`, {
      headers: { ...bearer(tokens.operator), 'Content-Type': 'application/json', 'If-Match': live.etag },
      data: JSON.stringify(policy),
    });
    expect(put.status(), await put.text()).toBe(200);
    const widened = put.headers().etag;
    expect(widened).toBeTruthy();
    await expect.poll(async () => (await readLive(request, A)).etag, CONVERGENCE).toBe(widened);
    await expect
      .poll(async () => {
        const answer = await request.get(`${A}/v1/admin/capabilities`, { headers: bearer(tokens.reader) });
        return answer.ok() ? ((await answer.json()) as { permissions: string[] }).permissions : [];
      }, CONVERGENCE)
      .toContain('admin:policy:simulate');

    const { page, close } = await studio(browser, A, tokens.reader);
    try {
      await openView(page, 'Simulate');
      const panel = viewPanel(page, 'Simulate');
      await panel.getByRole('button', { name: 'Add case' }).click();
      await panel.getByLabel('Request path').fill('/upstream/watched');
      await expect(panel.getByRole('button', { name: 'Run simulation' })).toBeEnabled();
      await expect(panel.getByText(SIMULATE_PERMISSION_BLOCKER)).toHaveCount(0);
      // The tests' permission blocker shown above is gone too.
      await openView(page, 'Test');
      await expect(viewPanel(page, 'Test').getByText(TESTS_PERMISSION_BLOCKER)).toHaveCount(0);
    } finally {
      await close();
    }
    const run = await runStoredSuite(request, A, tokens.reader);
    expect(run.status(), await run.text()).toBe(200);
  });
});

async function studio(browser: Browser, origin: Origin, token: string): Promise<{ page: Page; close: () => Promise<void> }> {
  // UTC, so a window typed into a local date-time field means what it says.
  const context = await browser.newContext({ timezoneId: 'UTC' });
  // These specs cover every view and section, which the simple view hides.
  // They open their own context, so the preference is set on it and not on
  // the test's page.
  await context.addInitScript(() => localStorage.setItem('greengateway_policy_studio_show_all', '1'));
  const page = await context.newPage();
  await page.goto(`${origin}/admin/`);
  await expect(page.getByRole('status').filter({ hasText: 'Not signed in.' })).toBeVisible();
  await page.getByLabel('Token', { exact: true }).fill(token);
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(
    page.getByRole('status').filter({ hasText: 'Token active in this tab until reload or session expiry.' }),
  ).toBeVisible();
  await page.getByRole('link', { name: 'Policy Studio', exact: true }).click();
  await expect(page.getByRole('heading', { level: 2, name: 'Policy Studio' })).toBeVisible();
  await expect(page.getByText('Loading the live policy and your drafts')).toHaveCount(0, { timeout: 20_000 });
  return { page, close: () => context.close() };
}

async function downloaded(page: Page, link: Locator): Promise<{ name: string; sha256: string }> {
  const [download] = await Promise.all([page.waitForEvent('download'), link.click()]);
  const path = await download.path();
  return {
    name: download.suggestedFilename(),
    sha256: createHash('sha256').update(await readFile(path)).digest('hex'),
  };
}

async function openView(page: Page, name: string) {
  await page.getByRole('tablist', { name: 'Policy Studio views' }).getByRole('tab', { name, exact: true }).click();
}

function viewPanel(page: Page, name: string) {
  return page.getByRole('tabpanel', { name, exact: true });
}

// Opens the draft and publishes it through the Studio, answering with the
// gateway's response to the publication.
async function publishInStudio(page: Page, draft: Draft) {
  await page.getByRole('button', { name: `Open draft ${draft.id}` }).click();
  const publish = page.getByRole('button', { name: 'Publish draft' });
  await expect(publish).toBeEnabled({ timeout: 20_000 });
  await publish.click();
  const [answer] = await Promise.all([
    page.waitForResponse((response) => new URL(response.url()).pathname.endsWith('/publish')),
    page.getByRole('group', { name: 'Publish this draft?' }).getByRole('button', { name: 'Confirm publish' }).click(),
  ]);
  return answer;
}

// Starts a replay from the Impact view and answers with the job's id.
async function startReplay(page: Page): Promise<string> {
  const [started] = await Promise.all([
    page.waitForResponse((response) =>
      new URL(response.url()).pathname === '/v1/admin/policy/replays' && response.request().method() === 'POST'),
    viewPanel(page, 'Impact').getByRole('button', { name: 'Start replay' }).click(),
  ]);
  expect(started.status()).toBe(202);
  return (await started.json()).job_id as string;
}

async function discardJob(page: Page) {
  const impact = viewPanel(page, 'Impact');
  await impact.getByRole('button', { name: 'Discard replay' }).click();
  await impact.getByRole('group', { name: 'Discard this replay?' }).getByRole('button', { name: 'Confirm discard' }).click();
  await expect(impact.getByText('No replay started in this page yet.')).toBeVisible();
}

type ReplayJob = {
  state?: string;
  result?: { limitations?: string[]; replayed?: { http?: { decided?: number } } };
};

async function readJob(request: APIRequestContext, origin: Origin, id: string): Promise<ReplayJob> {
  const answer = await request.get(`${origin}/v1/admin/policy/replays/${id}`, { headers: bearer(tokens.operator) });
  return answer.ok() ? ((await answer.json()) as ReplayJob) : {};
}

function bearer(token: string): Record<string, string> {
  return { Authorization: `Bearer ${token}` };
}

function httpCase(id: string, path: string, expectation: Record<string, unknown>) {
  return {
    id,
    kind: 'http',
    request: { method: 'GET', path },
    principal: { subject: 'synthetic-caller', auth_method: 'bearer_token' },
    expect: expectation,
  };
}

function suite(ids: string[]) {
  return {
    schema_version: 'policy-tests.v1',
    cases: ids.map((id) => httpCase(id, '/upstream/watched', { logical: 'deny', effect: 'observe' })),
  };
}

async function readSuite(request: APIRequestContext, origin: Origin): Promise<(Stored & { cases: number }) | null> {
  const answer = await request.get(`${origin}/v1/admin/policy/tests`, { headers: bearer(tokens.operator) });
  if (answer.status() === 404) return null;
  expect(answer.status(), await answer.text()).toBe(200);
  const document = (await answer.json()) as { cases?: unknown[] };
  return {
    etag: answer.headers().etag,
    version: Number(answer.headers()['x-greengateway-policy-tests-version']),
    cases: document.cases?.length ?? -1,
  };
}

// Store `document` under the exact precondition: If-None-Match: * when none
// is stored, otherwise If-Match with the ETag given or read now.
async function storeSuite(request: APIRequestContext, origin: Origin, document: unknown, etag?: string): Promise<Stored> {
  const current = etag ?? (await readSuite(request, origin))?.etag ?? null;
  const answer = await request.put(`${origin}/v1/admin/policy/tests`, {
    headers: {
      ...bearer(tokens.operator),
      'Content-Type': 'application/json',
      ...(current === null ? { 'If-None-Match': '*' } : { 'If-Match': current }),
    },
    data: JSON.stringify(document),
  });
  expect([200, 201], await answer.text()).toContain(answer.status());
  return {
    etag: answer.headers().etag,
    version: Number(answer.headers()['x-greengateway-policy-tests-version']),
  };
}

async function runStoredSuite(request: APIRequestContext, origin: Origin, token: string) {
  return request.post(`${origin}/v1/admin/policy/tests/runs`, {
    headers: { ...bearer(token), 'Content-Type': 'application/json' },
    data: '{"suite":{"source":"stored"},"format":"json"}',
  });
}

async function readLive(request: APIRequestContext, origin: Origin): Promise<{ etag: string; policy: Record<string, unknown> }> {
  const answer = await request.get(`${origin}/v1/admin/policy`, { headers: bearer(tokens.operator) });
  expect(answer.status(), await answer.text()).toBe(200);
  return { etag: answer.headers().etag, policy: await answer.json() };
}

async function createDraft(request: APIRequestContext, origin: Origin, liveEtag: string, policy: unknown): Promise<Draft> {
  const answer = await request.post(`${origin}/v1/admin/policy/drafts`, {
    headers: { ...bearer(tokens.operator), 'Content-Type': 'application/json', 'If-Match': liveEtag },
    data: JSON.stringify({ policy }),
  });
  expect(answer.status(), await answer.text()).toBe(201);
  return { id: (await answer.json()).draft_id, etag: answer.headers().etag };
}

// Cleanup in `finally` blocks, best effort: it never asserts or throws, so a
// failed delete (say a draft a product bug already published) cannot replace
// the test body's own failure in the report. Each run gets a fresh database.
async function deleteDraft(request: APIRequestContext, origin: Origin, draft: Draft) {
  try {
    const answer = await request.delete(`${origin}/v1/admin/policy/drafts/${draft.id}`, {
      headers: { ...bearer(tokens.operator), 'If-Match': draft.etag },
    });
    if (!answer.ok()) console.warn(`draft ${draft.id} cleanup answered ${answer.status()}`);
  } catch (error) {
    console.warn(`draft ${draft.id} cleanup failed: ${error instanceof Error ? error.message : String(error)}`);
  }
}

// The requests above are audited before they are answered under the default
// AUDIT_DURABILITY=required; replay them through the API until a job over
// the last hour completes with replayed records, so the UI run is not racing
// the audit writer.
async function waitForReplayableRecords(request: APIRequestContext, origin: Origin) {
  const live = await readLive(request, origin);
  await expect
    .poll(
      async () => {
        const started = await request.post(`${origin}/v1/admin/policy/replays`, {
          headers: { ...bearer(tokens.operator), 'Content-Type': 'application/json' },
          data: JSON.stringify({
            schema_version: 'policy-replay.v1',
            base_etag: live.etag,
            candidate: { source: 'active' },
            window: { from: new Date(Date.now() - 60 * 60 * 1000).toISOString() },
            max_records: 1000,
          }),
        });
        expect(started.status(), await started.text()).toBe(202);
        const id = (await started.json()).job_id as string;
        let state = 'queued';
        for (let attempt = 0; attempt < 40 && (state === 'queued' || state === 'running'); attempt += 1) {
          await new Promise((resolve) => setTimeout(resolve, 250));
          const job = await request.get(`${origin}/v1/admin/policy/replays/${id}`, { headers: bearer(tokens.operator) });
          state = (await job.json()).state;
        }
        await request.delete(`${origin}/v1/admin/policy/replays/${id}`, { headers: bearer(tokens.operator) });
        return state;
      },
      { timeout: 30_000, intervals: [500, 1_000, 2_000] },
    )
    .toBe('completed');
}

// A moment as a datetime-local value, in UTC (the context's time zone).
function localMinute(epochMs: number): string {
  return new Date(epochMs).toISOString().slice(0, 16);
}
