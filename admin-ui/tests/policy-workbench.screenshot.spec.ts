import { expect, test, type Page } from '@playwright/test';
import path from 'node:path';

import {
  routeWorkbench,
  type ReplayFixture,
  WORKBENCH_DRAFT_ID as DRAFT_ID,
  WORKBENCH_LIVE_ETAG as LIVE_ETAG,
  WORKBENCH_PRIVATE_REPLAY_VALUE as PRIVATE_REPLAY_VALUE,
} from './fixtures/policy-studio-mocks';

// These specs cover every view and section, which the simple view hides.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('greengateway_policy_studio_show_all', '1'));
});

const screenshotDir = path.join(process.cwd(), '.screenshots');

async function openImpact(page: Page, fixture: ReplayFixture) {
  await routeWorkbench(page, fixture);
  await page.goto('/admin/policy/studio');
  await page.getByRole('button', { name: `Open draft ${DRAFT_ID}` }).click();
  await expect(page.getByText('Valid, with 1 risk.')).toBeVisible();
  await page.getByRole('tab', { name: 'Impact' }).click();
  const panel = page.getByRole('tabpanel', { name: 'Impact' });
  await panel.getByRole('button', { name: 'Start replay' }).click();
  const comparison = panel.getByRole('region', { name: 'Pinned policy comparison' });
  await expect(comparison).toBeVisible({ timeout: 10_000 });
  await expect(panel.getByTitle(LIVE_ETAG, { exact: true })).toBeVisible();
  await expect(panel.getByTitle('"sha256:workbench-inline"', { exact: true })).toBeVisible();
  return comparison;
}

for (const fixture of ['observed', 'incomplete-observed'] as const) {
  test(`Impact separates logical decisions from forwarding (${fixture})`, async ({ page }) => {
    const comparison = await openImpact(page, fixture);
    const table = comparison.getByRole('table', { name: 'Changes from the pinned base to the candidate' });
    await expect(table.getByRole('columnheader', { name: 'HTTP', exact: true })).toBeVisible();
    await expect(table.getByRole('columnheader', { name: 'Tools', exact: true })).toBeVisible();
    for (const [label, http, tools] of [
      ['Compared', '372', '8'], ['Newly allowed', '2', '1'], ['Newly denied', '4', '0'],
      ['Newly forwarded', '7', '1'], ['Newly blocked', '4', '0'],
    ]) {
      const row = table.getByRole('row').filter({ has: page.getByRole('rowheader', { name: label, exact: true }) });
      await expect(row.getByRole('cell')).toHaveText([http, tools]);
    }
    await expect(comparison).not.toContainText('This replay does not establish whether any requests would be newly allowed.');
    await expect(page.locator('body')).not.toContainText(PRIVATE_REPLAY_VALUE);
    expect(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage]))).not.toContain(PRIVATE_REPLAY_VALUE);
  });
}

for (const fixture of ['incomplete', 'legacy'] as const) {
  test(`Impact qualifies retained replay evidence (${fixture})`, async ({ page }) => {
    const comparison = await openImpact(page, fixture);
    if (fixture === 'legacy') {
      await expect(comparison.getByText('This result has no as-authored comparison.')).toBeVisible();
      await expect(comparison.getByRole('table')).toHaveCount(0);
    } else {
      await expect(comparison.getByText('This replay does not establish whether any requests would be newly allowed.')).toBeVisible();
    }
    await expect(comparison).not.toContainText(/No newly allowed decisions were observed|safe to publish|policy is safe/i);
  });
}

test('captures the Policy Studio simulator, replay and findings views', async ({ page }) => {
  await routeWorkbench(page);
  await page.goto('/admin/policy/studio');
  await expect(page.getByRole('heading', { level: 2, name: 'Policy Studio' })).toBeVisible();
  await page.getByRole('button', { name: `Open draft ${DRAFT_ID}` }).click();
  await expect(page.getByText('Valid, with 1 risk.')).toBeVisible();

  await page.getByRole('tab', { name: 'Simulate' }).click();
  const simulate = page.getByRole('tabpanel', { name: 'Simulate' });
  await simulate.getByRole('button', { name: 'Add case' }).click();
  await simulate.getByLabel('Request path').fill('/billing/exports/2026');
  await simulate.getByLabel('Caller roles').fill('support');
  await simulate.getByLabel('Trace level').selectOption('full');
  await simulate.getByRole('button', { name: 'Run simulation' }).click();
  await expect(simulate.getByRole('heading', { name: 'Simulation result' })).toBeVisible();
  await simulate.getByText('Evaluation stages').first().click();

  // Cases, candidates and results never reach browser storage.
  expect(
    await page.evaluate(() => ({
      local: Object.keys(localStorage),
      session: Object.keys(sessionStorage),
    })),
  ).toEqual({ local: ['greengateway_policy_studio_show_all'], session: [] });

  await page.screenshot({ path: path.join(screenshotDir, 'policy-workbench-simulate-light.png'), fullPage: true });

  await page.getByRole('tab', { name: 'Impact' }).click();
  const impact = page.getByRole('tabpanel', { name: 'Impact' });
  await impact.getByRole('button', { name: 'Start replay' }).click();
  await expect(impact.getByText('✓ Completed').first()).toBeVisible({ timeout: 10_000 });
  await page.screenshot({ path: path.join(screenshotDir, 'policy-workbench-impact-light.png'), fullPage: true });

  await page.getByRole('tab', { name: 'Optimize' }).click();
  await expect(page.getByRole('tabpanel', { name: 'Optimize' }).getByText('Risks to review (1)')).toBeVisible();
  await page.getByRole('button', { name: 'Switch to dark theme' }).click();
  await page.screenshot({ path: path.join(screenshotDir, 'policy-workbench-optimize-dark.png'), fullPage: true });
  await page.getByRole('button', { name: 'Switch to light theme' }).click();

  await page.getByRole('tab', { name: 'Simulate' }).click();
  await page.setViewportSize({ width: 390, height: 900 });
  await expect(simulate.getByRole('heading', { name: 'Simulation result' })).toBeVisible();
  await page.screenshot({ path: path.join(screenshotDir, 'policy-workbench-simulate-mobile.png'), fullPage: true });
});
