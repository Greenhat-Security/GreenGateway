import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import path from 'node:path';

const screenshotDir = path.join(process.cwd(), '.screenshots');
const ID = `pa_${'a'.repeat(32)}`;

const live = {
  schema_version: '0.1.0',
  id: 'screenshot-policy',
  default_action: 'deny',
  enforcement_mode: 'enforce',
  roles: { support: { permissions: ['tickets:read'] } },
  routes: [{ methods: ['GET'], path_prefix: '/tickets', permission: 'tickets:read' }],
  rules: [
    { id: 'support-read', methods: ['GET'], path: '/support/**', principal: { roles: ['support'] }, action: 'allow' },
    { id: 'block-exports', methods: ['GET'], path: '/exports/**', action: 'deny' },
  ],
};
const candidate = {
  ...live,
  roles: { support: { permissions: ['tickets:read', 'tickets:write'] } },
  rules: [
    { ...live.rules[0], methods: ['GET', 'POST'] },
    { id: 'partners', path: '/partners/**', principal: { issuers: ['https://partners.example'] }, action: 'shadow' },
  ],
};
const approval = {
  approval_id: ID,
  state: 'pending',
  action: 'policy_draft_published',
  requested_by: { issuer: 'https://idp.example', subject: 'ops-admin' },
  decided_by: null,
  base_etag: '"screenshot-policy-etag"',
  candidate_etag: '"screenshot-candidate-etag"',
  created_at: '2026-07-04T12:00:00Z',
  decided_at: null,
  published_at: null,
  expires_at: '2026-07-07T12:00:00Z',
  stale: false,
  requested_by_caller: false,
  caller_may_decide: true,
};

async function mock(page: Page) {
  const answers: Record<string, unknown> = {
    '/v1/admin/capabilities': {
      permissions: ['admin:policy:read', 'admin:policy:write', 'admin:policy:approve'],
    },
    '/v1/admin/policy': live,
    '/v1/admin/policy/approvals': {
      required: true,
      approvals: [approval, { ...approval, approval_id: `pa_${'b'.repeat(32)}`, state: 'published', action: 'policy_rolled_back' }],
    },
    [`/v1/admin/policy/approvals/${ID}`]: { ...approval, policy: candidate },
  };
  await page.route('**/v1/admin/**', async (route) => {
    const body = answers[new URL(route.request().url()).pathname];
    await route.fulfill({
      status: body === undefined ? 404 : 200,
      contentType: 'application/json',
      headers: { ETag: '"screenshot-policy-etag"', 'X-GreenGateway-Policy-Write': 'true' },
      body: JSON.stringify(body ?? { error: 'not found' }),
    });
  });
}

for (const [name, size] of [
  ['wide', { width: 1440, height: 1000 }],
  ['narrow', { width: 390, height: 844 }],
] as const) {
  test(`shows what a requested change does, ${name}`, async ({ page }) => {
    await page.setViewportSize(size);
    await mock(page);
    await page.goto('/admin/policy/approvals');
    await page.getByRole('button', { name: /^Review the change ops-admin/ }).first().click();
    await expect(page.getByRole('group', { name: 'What changes' })).toContainText('Rule partners');
    await expect(page.getByRole('button', { name: 'Approve', exact: true })).toBeVisible();
    // Nothing is wider than the screen.
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
    ).toBeLessThanOrEqual(0);
    const { violations } = await new AxeBuilder({ page }).include('#content').analyze();
    expect(violations.map((violation) => violation.id)).toEqual([]);
    await page.screenshot({
      path: path.join(screenshotDir, `policy-approvals-${name}.png`),
      fullPage: true,
    });
  });
}
