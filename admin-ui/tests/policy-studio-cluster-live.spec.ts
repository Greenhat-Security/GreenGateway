import { expect, test } from '@playwright/test';

// The Policy Studio against two real cluster-mode gateways sharing one
// PostgreSQL database (tests/fixtures/policy-studio-cluster-live-server.mjs).
// Replica `a` serves the Studio the browser drives; replica `b` is read and
// written through the API with bearer tokens.
//
// The suite is single-pass by design: its tests commit suites and policies to
// the shared database, and each run gets a fresh one from the fixture's
// throwaway container. Never run it with --repeat-each.
const FIXTURE_ORIGIN = 'http://127.0.0.1:43231';
const REPLICA_ORIGINS = { a: 'http://127.0.0.1:43232', b: 'http://127.0.0.1:43233' } as const;

type Tokens = { operator: string; reader: string };

let tokens: Tokens;

test.describe.serial('Policy Studio against a two-replica cluster gateway (#243 item 22)', () => {
  test.beforeAll(async ({ request }) => {
    const answer = await request.get(`${FIXTURE_ORIGIN}/__fixture/tokens`);
    expect(answer.ok()).toBe(true);
    tokens = (await answer.json()) as Tokens;
  });

  // Placeholder for the fixture (build plan part 1): both replicas are ready
  // and serve the one imported policy. The Studio tests replace it.
  test('both replicas serve the policy the import stored', async ({ request }) => {
    expect((await request.get(`${FIXTURE_ORIGIN}/__fixture/ready`)).status()).toBe(200);
    const served = [];
    for (const origin of Object.values(REPLICA_ORIGINS)) {
      const answer = await request.get(`${origin}/v1/admin/policy`, {
        headers: { Authorization: `Bearer ${tokens.operator}` },
      });
      expect(answer.status(), await answer.text()).toBe(200);
      const policy = (await answer.json()) as { id?: unknown; schema_version?: unknown };
      expect(policy.id).toBe('policy-studio-cluster-live');
      expect(policy.schema_version).toBe('0.1.0');
      served.push(answer.headers().etag);
    }
    expect(served[0]).toBeTruthy();
    expect(served[1]).toBe(served[0]);
  });
});
