import path from 'node:path';

import { expect, test, type Locator, type Page } from '@playwright/test';

import { routeStudio, routeWorkbench, STUDIO_DRAFT_ID, WORKBENCH_DRAFT_ID } from './fixtures/policy-studio-mocks';

// Visual and accessibility-tree regression gates for the Policy Studio (#243
// item 22). Each state is compared with a committed baseline: its pixels
// (__screenshots__/*.png) and what a screen reader is given, the roles, names,
// states and reading order (__screenshots__/*.yml).
//
// After an intended change, run on Linux
//   npm run screenshots -- policy-studio-visual --update-snapshots
// and review the changed baselines like any other part of the diff.

const stylePath = path.join(process.cwd(), 'tests/fixtures/visual.css');

test.use({ locale: 'en-GB', timezoneId: 'UTC' });
test.skip(process.platform !== 'linux', 'the baselines are rendered with the fonts Playwright installs on Linux');

async function openDraft(page: Page, draftId: string, theme: 'light' | 'dark' = 'light') {
  await page.clock.setFixedTime(new Date('2026-07-01T12:00:00Z'));
  await page.emulateMedia({ reducedMotion: 'reduce' });
  if (theme === 'dark') {
    await page.addInitScript(() => localStorage.setItem('greengateway_admin_theme', 'dark'));
  }
  await page.goto('/admin/policy/studio');
  await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
  await page.getByRole('button', { name: `Open draft ${draftId}` }).click();
}

async function openWorkbench(page: Page, theme: 'light' | 'dark' = 'light') {
  await routeWorkbench(page);
  await openDraft(page, WORKBENCH_DRAFT_ID, theme);
  await expect(page.getByText('Valid, with 1 risk.')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Publish draft', exact: true })).toBeEnabled();
}

async function openView(page: Page, name: string): Promise<Locator> {
  await page.getByRole('tab', { name, exact: true }).click();
  const panel = page.getByRole('tabpanel', { name, exact: true });
  await expect(panel).toBeVisible();
  return panel;
}

async function runSimulation(page: Page) {
  const simulate = await openView(page, 'Simulate');
  await simulate.getByRole('button', { name: 'Add case' }).click();
  await simulate.getByLabel('Request path').fill('/billing/exports/2026');
  await simulate.getByLabel('Caller roles').fill('support');
  await simulate.getByLabel('Trace level').selectOption('full');
  const run = simulate.getByRole('button', { name: 'Run simulation' });
  await run.click();
  await expect(simulate.getByRole('heading', { name: 'Simulation result' })).toBeVisible();
  await expect(run).toBeEnabled();
}

// The whole page, so that a change in the shell around the Studio counts too.
async function expectLooksLikeBaseline(page: Page, name: string) {
  // Neither a hover nor a focus ring left by the last step belongs to a state.
  await page.mouse.move(0, 0);
  // Scrolled to the top, or the sticky header is painted across the content.
  await page.evaluate(() => {
    (document.activeElement as HTMLElement | null)?.blur();
    window.scrollTo(0, 0);
  });
  await expect(page).toHaveScreenshot(`${name}.png`, { fullPage: true, stylePath, maxDiffPixels: 200 });
}

async function expectReadsLikeBaseline(page: Page, name: string) {
  // Compared as text: toMatchAriaSnapshot passes over names it does not list.
  expect(await page.locator('main').ariaSnapshot()).toMatchSnapshot(`${name}.yml`);
}

test.describe('Policy Studio baselines (#243 item 22)', () => {
  test('rule editor', async ({ page }) => {
    await openWorkbench(page);
    await page.getByRole('tab', { name: /^HTTP and MCP rules/ }).click();
    await expect(page.getByLabel('Path pattern')).toBeVisible();
    await expectLooksLikeBaseline(page, 'edit-rules');
    await expectReadsLikeBaseline(page, 'edit-rules');
  });

  test('rule editor with a gateway diagnostic', async ({ page }) => {
    await routeStudio(page);
    await openDraft(page, STUDIO_DRAFT_ID);
    await expect(page.getByText('Valid: the gateway reports no diagnostics.')).toBeVisible();
    await page.getByRole('tab', { name: 'HTTP and MCP rules' }).click();
    await page.getByLabel('Path pattern').fill('billing/{id}');
    await expect(page.getByText('Invalid: 1 error.')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Publish draft' })).toBeDisabled();
    await expectLooksLikeBaseline(page, 'edit-invalid');
    await expectReadsLikeBaseline(page, 'edit-invalid');
  });

  test('simulation result', async ({ page }) => {
    await openWorkbench(page);
    await runSimulation(page);
    await expectLooksLikeBaseline(page, 'simulate-result');
    await expectReadsLikeBaseline(page, 'simulate-result');
    await page.setViewportSize({ width: 390, height: 900 });
    await expectLooksLikeBaseline(page, 'simulate-result-narrow');
  });

  test('replay impact', async ({ page }) => {
    await openWorkbench(page);
    const impact = await openView(page, 'Impact');
    const start = impact.getByRole('button', { name: 'Start replay' });
    await start.click();
    await expect(impact.getByText('✓ Completed').first()).toBeVisible({ timeout: 10_000 });
    await expect(start).toBeEnabled();
    await expectLooksLikeBaseline(page, 'impact-replay');
    await expectReadsLikeBaseline(page, 'impact-replay');
  });

  test('findings', async ({ page }) => {
    await openWorkbench(page, 'dark');
    const optimize = await openView(page, 'Optimize');
    await expect(optimize.getByText('Risks to review (1)')).toBeVisible();
    await expectLooksLikeBaseline(page, 'optimize-dark');
    await expectReadsLikeBaseline(page, 'optimize');
  });
});

// TEMPORARY: say where a CI render differs.
test.afterEach(async ({ page }, info) => {
  const file = (suffix: string) => info.attachments.find((a) => a.name.endsWith(suffix) && a.path)?.path;
  const [expected, actual] = [file('-expected.png'), file('-actual.png')];
  if (!expected || !actual) return;
  const { readFileSync } = await import('node:fs');
  const url = (p: string) => `data:image/png;base64,${readFileSync(p).toString('base64')}`;
  await page.goto('about:blank');
  const report = await page.evaluate(async ([a, b]) => {
    const load = async (src: string) => {
      const image = new Image();
      image.src = src;
      await image.decode();
      const canvas = document.createElement('canvas');
      canvas.width = image.width;
      canvas.height = image.height;
      const context = canvas.getContext('2d')!;
      context.drawImage(image, 0, 0);
      return context.getImageData(0, 0, image.width, image.height);
    };
    const [x, y] = [await load(a), await load(b)];
    const cells: Record<string, number> = {};
    const levels: Record<string, number> = {};
    for (let i = 0; i < x.data.length; i += 4) {
      const d = Math.max(...[0, 1, 2].map((c) => Math.abs(x.data[i + c] - y.data[i + c])));
      if (d === 0) continue;
      levels[Math.floor(d / 32)] = (levels[Math.floor(d / 32)] ?? 0) + 1;
      if (d < 48) continue;
      const p = i / 4;
      const key = `${Math.floor((p % x.width) / 40) * 40},${Math.floor(Math.floor(p / x.width) / 20) * 20}`;
      cells[key] = (cells[key] ?? 0) + 1;
    }
    const top = Object.entries(cells).sort((l, r) => r[1] - l[1]).slice(0, 60);
    const [cx, cy] = top[0]?.[0].split(',').map(Number) ?? [0, 0];
    const rows = (image: ImageData) =>
      Array.from({ length: 20 }, (_, r) =>
        Array.from({ length: 40 }, (_, c) => ' .:-=+*#%@'[9 - Math.floor(image.data[((cy + r) * image.width + cx + c) * 4] / 25.6)] ?? ' ').join(''),
      );
    return { levels, top, expected: rows(x), actual: rows(y) };
  }, [url(expected), url(actual)] as const);
  console.log(`VISUAL ${info.title} ${JSON.stringify(report.levels)} ${report.top.map(([k, n]) => `${k}:${n}`).join(' ')}`);
  report.expected.forEach((row, i) => console.log(`VISUAL |${row}|${report.actual[i]}|`));
});
