import { expect, test, type Page } from '@playwright/test';
import path from 'node:path';

import { expectStudioAccessible } from './fixtures/accessibility';
import { routeStudio, STUDIO_DRAFT_ID as DRAFT_ID } from './fixtures/policy-studio-mocks';

// These specs cover every view and section, which the simple view hides.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('greengateway_policy_studio_show_all', '1'));
});

const screenshotDir = path.join(process.cwd(), '.screenshots');

test('opens the selected rule condition and edits a CIDR by keyboard on a narrow screen', async ({ page }) => {
  await routeStudio(page);
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('/admin/policy/studio?rule_id=deny-exports');
  await page.getByRole('button', { name: `Open draft ${DRAFT_ID}` }).click();
  const rule = page.getByRole('article', { name: '#2 deny-exports' });
  const condition = rule.getByRole('group', { name: 'Additional policy condition' });
  await expect(condition).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(condition.getByRole('button', { name: 'Add source network condition' })).toBeFocused();
  await page.keyboard.press('Enter');
  const networks = condition.getByLabel('Source networks', { exact: true });
  await page.keyboard.press('Tab');
  await expect(networks).toBeFocused();
  await page.keyboard.type('192.0.2.0/24');
  await networks.press('Enter');
  await expect(condition.getByRole('button', { name: 'Remove 192.0.2.0/24 from Source networks' })).toBeVisible();
  await rule.getByText('Change condition structure').press('Enter');
  await rule.getByRole('button', { name: 'Wrap in All' }).press('Enter');
  await expect(condition).toBeFocused();
  const groupActions = rule.locator('[data-condition-pointer="/rules/1/conditions"] > details');
  await groupActions.locator('summary').press('Enter');
  await groupActions.getByRole('button', { name: 'Add time window operand' }).press('Enter');
  await expect(rule.getByRole('group', { name: 'Matcher' }).last()).toBeFocused();
  await rule.getByLabel('Until (exclusive)').fill('2027-01-01T00:00:00Z');
  await expect(page.getByRole('button', { name: 'Save draft' })).toBeEnabled();
  await page.getByRole('tab', { name: 'Source' }).click();
  const candidate = JSON.parse(await page.getByLabel('Policy document (JSON)').inputValue());
  expect(candidate.rules[1].conditions).toEqual({ all: [
    { source_network: { cidrs: ['192.0.2.0/24'] } }, { time_window: { until: '2027-01-01T00:00:00Z' } },
  ] });
});

test('captures the Policy Studio rule editor with live diagnostics', async ({ page }) => {
  await routeStudio(page);
  await page.goto('/admin/policy/studio');
  await expect(page.getByRole('heading', { level: 2, name: 'Policy Studio' })).toBeVisible();
  await page.getByRole('button', { name: `Open draft ${DRAFT_ID}` }).click();
  await expect(page.getByText('Valid: the gateway reports no diagnostics.')).toBeVisible();

  await page.getByRole('tab', { name: 'HTTP and MCP rules' }).click();
  await page.getByLabel('Path pattern').fill('billing/{id}');
  await expect(page.getByText('Invalid: 1 error.')).toBeVisible();
  // The state scanned: the edit can be saved but not published.
  await expect(page.getByRole('button', { name: 'Save draft', exact: true })).toBeEnabled();
  await expect(page.getByRole('button', { name: 'Publish draft' })).toBeDisabled();
  await expectStudioAccessible(page, 'edit-invalid-diagnostics');

  // Drafts and candidates never reach browser storage.
  expect(
    await page.evaluate(() => ({
      local: Object.keys(localStorage),
      session: Object.keys(sessionStorage),
    })),
  ).toEqual({ local: ['greengateway_policy_studio_show_all'], session: [] });

  await page.screenshot({
    path: path.join(screenshotDir, 'policy-studio-light.png'),
    fullPage: true,
  });

  await page.getByRole('button', { name: 'Switch to dark theme' }).click();
  await page.screenshot({
    path: path.join(screenshotDir, 'policy-studio-dark.png'),
    fullPage: true,
  });
  await page.getByRole('button', { name: 'Switch to light theme' }).click();

  await page.setViewportSize({ width: 390, height: 900 });
  await expect(page.getByLabel('Path pattern')).toBeVisible();
  await page.screenshot({
    path: path.join(screenshotDir, 'policy-studio-mobile.png'),
    fullPage: true,
  });
});

test('edits identity mappings by keyboard on a narrow screen', async ({ page }) => {
  await routeStudio(page);
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('/admin/policy/studio');
  await page.getByRole('button', { name: `Open draft ${DRAFT_ID}` }).click();
  // The menu lists the same pages, so a phone does not repeat them as tabs.
  await expect(page.locator('.rule-workspace-nav')).toBeHidden();
  await page.getByRole('tab', { name: 'Roles', exact: true }).focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.getByRole('tab', { name: 'Identity mappings' })).toBeFocused();
  await page.getByRole('button', { name: 'Use identity mappings' }).click();
  await page.getByRole('button', { name: 'Add mapping' }).click();
  await page.getByLabel('Issuer', { exact: true }).fill('https://idp.example/');
  const roles = page.getByLabel('Granted roles', { exact: true });
  await roles.fill('support');
  await roles.press('Enter');
  await expect(page.getByRole('button', { name: 'Remove support from Granted roles' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Save draft', exact: true })).toBeEnabled();
  await expectStudioAccessible(page, 'identity-mappings-narrow');
  await page.screenshot({ path: path.join(screenshotDir, 'policy-identity-mappings-mobile.png'), fullPage: true });
});
