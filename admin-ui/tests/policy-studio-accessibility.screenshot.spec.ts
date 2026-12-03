import { expect, test, type Page } from '@playwright/test';

import { STUDIO_SECTIONS } from '../src/views/policy-studio/model';
import {
  expectStudioAccessible,
  expectVisibleFocus,
  STUDIO_ACCESSIBILITY_ALLOWLIST,
  STUDIO_ACCESSIBILITY_SCANS,
} from './fixtures/accessibility';
import { routeWorkbench, WORKBENCH_DRAFT_ID } from './fixtures/policy-studio-mocks';

// Accessibility gates for the Policy Studio (#243 item 22). Every scan runs
// after a visibility assertion on the state it names; known violations live in
// STUDIO_ACCESSIBILITY_ALLOWLIST (tests/fixtures/accessibility.ts).

async function openWorkbenchDraft(page: Page, theme: 'light' | 'dark' = 'light') {
  if (theme === 'dark') {
    await page.addInitScript(() => localStorage.setItem('greengateway_admin_theme', 'dark'));
  }
  await routeWorkbench(page);
  await page.goto('/admin/policy/studio');
  await expect(page.getByRole('heading', { level: 2, name: 'Policy Studio' })).toBeVisible();
  await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
  await page.getByRole('button', { name: `Open draft ${WORKBENCH_DRAFT_ID}` }).click();
  await expect(page.getByText('Valid, with 1 risk.')).toBeVisible();
}

async function openSection(page: Page, id: string, label: string) {
  // A section tab's name gains ", N problems" when the section has diagnostics.
  const tab = page.getByRole('tab', { name: new RegExp(`^${label}(,|$)`) });
  await tab.click();
  await expect(tab).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator(`#policy-studio-panel-${id}`)).toBeVisible();
}

async function runSimulation(page: Page) {
  await page.getByRole('tab', { name: 'Simulate' }).click();
  const simulate = page.getByRole('tabpanel', { name: 'Simulate' });
  await simulate.getByRole('button', { name: 'Add case' }).click();
  await simulate.getByLabel('Request path').fill('/billing/exports/2026');
  await simulate.getByLabel('Caller roles').fill('support');
  await simulate.getByRole('button', { name: 'Run simulation' }).click();
  await expect(simulate.getByRole('heading', { name: 'Simulation result' })).toBeVisible();
}

async function openOptimize(page: Page) {
  await page.getByRole('tab', { name: 'Optimize' }).click();
  await expect(page.getByRole('tabpanel', { name: 'Optimize' }).getByText('Risks to review (1)')).toBeVisible();
}

test.describe('Policy Studio accessibility gates (#243 item 22)', () => {
  test('has no unlisted axe violations in the editor sections', async ({ page }) => {
    await openWorkbenchDraft(page);
    for (const section of STUDIO_SECTIONS) {
      await openSection(page, section.id, section.label);
      await expectStudioAccessible(page, `edit-${section.id}`);
    }
  });

  test('has no unlisted axe violations in Simulate, Impact and Optimize', async ({ page }) => {
    await openWorkbenchDraft(page);
    await runSimulation(page);
    await expectStudioAccessible(page, 'simulate-result');

    await page.getByRole('tab', { name: 'Impact' }).click();
    const impact = page.getByRole('tabpanel', { name: 'Impact' });
    await impact.getByRole('button', { name: 'Start replay' }).click();
    await expect(impact.getByText('✓ Completed').first()).toBeVisible({ timeout: 10_000 });
    await expectStudioAccessible(page, 'impact-replay');

    await openOptimize(page);
    await expectStudioAccessible(page, 'optimize');
  });

  test('has no unlisted axe violations in dark theme', async ({ page }) => {
    await openWorkbenchDraft(page, 'dark');
    await openSection(page, 'rules', 'HTTP and MCP rules');
    await expectStudioAccessible(page, 'dark-edit-rules');

    await runSimulation(page);
    await expectStudioAccessible(page, 'dark-simulate-result');

    await openOptimize(page);
    await expectStudioAccessible(page, 'dark-optimize');
  });

  test('every accessibility allowlist entry names a known scan and a reason', () => {
    const scans: readonly string[] = STUDIO_ACCESSIBILITY_SCANS;
    const seen = new Set<string>();
    for (const entry of STUDIO_ACCESSIBILITY_ALLOWLIST) {
      const key = JSON.stringify([entry.scan, entry.check, entry.rule, entry.target]);
      for (const [field, value] of Object.entries(entry)) {
        expect(String(value).trim(), `${field} of allowlist entry ${key}`).not.toBe('');
      }
      expect(['axe', 'axe-incomplete', 'reflow', 'clip'], `check of ${key}`).toContain(entry.check);
      expect(scans, `scan of allowlist entry ${key}`).toContain(entry.scan);
      expect(seen.has(key), `duplicate allowlist entry ${key}`).toBe(false);
      seen.add(key);
    }
    expect(new Set(scans).size, 'scan names are unique').toBe(scans.length);
  });

  test('focus-visible self-test', async ({ page }) => {
    await page.setContent(`
      <style>
        #hidden:focus { outline: 2px solid transparent; box-shadow: none; }
        #shown:focus { outline: 2px solid #000; }
      </style>
      <label>Hidden focus <input id="hidden"></label>
      <label>Shown focus <input id="shown"></label>
    `);
    await page.keyboard.press('Tab');
    await expect(page.locator('#hidden')).toBeFocused();
    await expect(expectVisibleFocus(page, { forcedColors: false })).rejects.toThrow(/no visible focus indicator/);
    await expect(page.locator('#hidden')).toBeFocused();
    // Under forced colours a transparent outline is painted in a system colour.
    await expectVisibleFocus(page, { forcedColors: true });

    await page.keyboard.press('Tab');
    await expect(page.locator('#shown')).toBeFocused();
    await expectVisibleFocus(page, { forcedColors: false });
  });
});
