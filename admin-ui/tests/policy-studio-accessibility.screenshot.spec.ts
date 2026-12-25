import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Locator, type Page } from '@playwright/test';

import { STUDIO_SECTIONS } from '../src/views/policy-studio/model';
import {
  collectOverflowTargets,
  collectStudioAxeFindings,
  expectNoClippedContent,
  expectNoPageHorizontalScroll,
  expectStudioAccessible,
  expectVisibleFocus,
  matchAllowlist,
  runStudioAxe,
  type StudioAccessibilityAllowlistEntry,
  STUDIO_ACCESSIBILITY_ALLOWLIST,
  STUDIO_ACCESSIBILITY_SCANS,
  tabTo,
} from './fixtures/accessibility';
import { routeStudio, routeWorkbench, STUDIO_DRAFT_ID, WORKBENCH_DRAFT_ID } from './fixtures/policy-studio-mocks';

// These specs cover every view and section, which the simple view hides.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('greengateway_policy_studio_show_all', '1'));
});

// Accessibility gates for the Policy Studio (#243 item 22). Every scan runs
// after explicit assertions on the state it names, including the enabled state
// of the controls that state enables (axe skips disabled controls), never
// after a fixed wait; known violations live in STUDIO_ACCESSIBILITY_ALLOWLIST
// (tests/fixtures/accessibility.ts).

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

// The opened workbench draft is valid, so Publish draft is enabled once the
// gateway's validation has arrived; the editor scans wait for that.
async function expectPublishReady(page: Page) {
  await expect(page.getByRole('button', { name: 'Publish draft', exact: true })).toBeEnabled();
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
  const run = simulate.getByRole('button', { name: 'Run simulation' });
  await run.click();
  await expect(simulate.getByRole('heading', { name: 'Simulation result' })).toBeVisible();
  // The button reads "Simulating" and is disabled until the run has ended.
  await expect(run).toBeEnabled();
}

async function openOptimize(page: Page) {
  await page.getByRole('tab', { name: 'Optimize' }).click();
  await expect(page.getByRole('tabpanel', { name: 'Optimize' }).getByText('Risks to review (1)')).toBeVisible();
}

type KeyboardOptions = { forcedColors: boolean };

function viewTab(page: Page, name: string): Locator {
  return page.getByRole('tablist', { name: 'Policy Studio views' }).getByRole('tab', { name, exact: true });
}

function sectionTab(page: Page, label: string): Locator {
  return page.getByRole('tablist', { name: 'Policy sections' }).getByRole('tab', { name: new RegExp(`^${label}(,|$)`) });
}

async function expectSelectedAndFocused(tab: Locator) {
  await expect(tab).toHaveAttribute('aria-selected', 'true');
  await expect(tab).toBeFocused();
}

async function primaryActionInViewport(action: Locator) {
  await action.scrollIntoViewIfNeeded();
  await expect(action).toBeInViewport();
}

// Opens a draft, edits a rule path into an invalid and then a new valid
// value, and saves, using the keyboard only (routeStudio).
async function editAndSaveWithKeyboard(page: Page, options: KeyboardOptions) {
  await routeStudio(page);
  await page.goto('/admin/policy/studio');
  await expect(page.getByRole('heading', { level: 2, name: 'Policy Studio' })).toBeVisible();
  await tabTo(page, page.getByRole('button', { name: `Open draft ${STUDIO_DRAFT_ID}` }), options);
  await page.keyboard.press('Enter');
  await expect(page.getByText('Valid: the gateway reports no diagnostics.')).toBeVisible();

  await tabTo(page, sectionTab(page, 'Overview'), options);
  for (let step = 0; step < 4; step += 1) await page.keyboard.press('ArrowRight');
  await expectSelectedAndFocused(sectionTab(page, 'HTTP and MCP rules'));

  await tabTo(page, page.getByLabel('Path pattern'), options);
  await page.keyboard.press('ControlOrMeta+A');
  await page.keyboard.type('billing/{id}');
  const invalid = page.getByText('Invalid: 1 error.');
  await expect(invalid).toBeVisible();
  await page.keyboard.press('ControlOrMeta+A');
  await page.keyboard.type('/billing/invoices/{id}');
  await expect(invalid).toBeHidden();

  await tabTo(page, page.getByRole('button', { name: 'Save draft' }), { ...options, backward: true });
  const saved = page.waitForRequest(
    (request) =>
      request.method() === 'PATCH' && new URL(request.url()).pathname === `/v1/admin/policy/drafts/${STUDIO_DRAFT_ID}`,
  );
  await page.keyboard.press('Enter');
  await saved;
}

// Opens a draft, adds a simulation case and runs it, using the keyboard only
// (routeWorkbench).
async function simulateWithKeyboard(page: Page, options: KeyboardOptions) {
  await routeWorkbench(page);
  await page.goto('/admin/policy/studio');
  await expect(page.getByRole('heading', { level: 2, name: 'Policy Studio' })).toBeVisible();
  await tabTo(page, page.getByRole('button', { name: `Open draft ${WORKBENCH_DRAFT_ID}` }), options);
  await page.keyboard.press('Enter');
  await expect(page.getByText('Valid, with 1 risk.')).toBeVisible();

  await tabTo(page, viewTab(page, 'Edit'), options);
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('ArrowRight');
  await expectSelectedAndFocused(viewTab(page, 'Simulate'));

  const simulate = page.getByRole('tabpanel', { name: 'Simulate' });
  await tabTo(page, simulate.getByRole('button', { name: 'Add case' }), options);
  await page.keyboard.press('Enter');
  await tabTo(page, simulate.getByLabel('Request path'), options);
  await page.keyboard.type('/billing/exports/2026');
  await tabTo(page, simulate.getByRole('button', { name: 'Run simulation' }), options);
  await page.keyboard.press('Enter');
  await expect(simulate.getByRole('heading', { name: 'Simulation result' })).toBeVisible();
}

// The selected tab must differ from an unselected one in something forced
// colours keep: text decoration, border style or width, outline or weight.
async function expectSelectedTabCue(tablist: Locator) {
  const read = (tab: Locator) =>
    tab.evaluate((node) => {
      const style = getComputedStyle(node);
      return {
        textDecorationLine: style.textDecorationLine,
        borderStyle: style.borderStyle,
        borderWidth: style.borderWidth,
        outlineStyle: style.outlineStyle,
        fontWeight: style.fontWeight,
      };
    });
  const selected = await read(tablist.locator('[role="tab"][aria-selected="true"]'));
  const unselected = await read(tablist.locator('[role="tab"][aria-selected="false"]').first());
  expect(selected, 'the selected tab has a cue that forced colours keep').not.toEqual(unselected);
}

test.describe('Policy Studio accessibility gates (#243 item 22)', () => {
  test('has no unlisted axe violations in the editor sections', async ({ page }) => {
    await openWorkbenchDraft(page);
    for (const section of STUDIO_SECTIONS) {
      await openSection(page, section.id, section.label);
      await expectPublishReady(page);
      // A closed disclosure hides its fields from the scan.
      while (await page.locator('.studio-metadata:not([open])').count() > 0) {
        await page.locator('.studio-metadata:not([open]) > summary').first().click();
      }
      if (section.id === 'rules') {
        await expect(page.getByLabel('Owner', { exact: true }).first()).toBeVisible();
      }
      await expectStudioAccessible(page, `edit-${section.id}`);
    }
  });

  test('has no unlisted axe violations in Simulate, Impact and Optimize', async ({ page }) => {
    await openWorkbenchDraft(page);
    await runSimulation(page);
    await expectStudioAccessible(page, 'simulate-result');

    await page.getByRole('tab', { name: 'Impact' }).click();
    const impact = page.getByRole('tabpanel', { name: 'Impact' });
    const replay = impact.getByRole('button', { name: 'Start replay' });
    await replay.click();
    await expect(impact.getByText('✓ Completed').first()).toBeVisible({ timeout: 10_000 });
    await expect(replay).toBeEnabled();
    await expectStudioAccessible(page, 'impact-replay');

    await openOptimize(page);
    await expectStudioAccessible(page, 'optimize');
  });

  test('has no unlisted axe violations in dark theme', async ({ page }) => {
    await openWorkbenchDraft(page, 'dark');
    await openSection(page, 'rules', 'HTTP and MCP rules');
    await expectPublishReady(page);
    await expectStudioAccessible(page, 'dark-edit-rules');

    await runSimulation(page);
    await expectStudioAccessible(page, 'dark-simulate-result');

    await openOptimize(page);
    await expectStudioAccessible(page, 'dark-optimize');
  });

  test('switches Studio views with arrow, Home and End keys only', async ({ page }) => {
    await routeWorkbench(page);
    await page.goto('/admin/policy/studio');
    await expect(page.getByRole('heading', { level: 2, name: 'Policy Studio' })).toBeVisible();
    await tabTo(page, viewTab(page, 'Edit'), { forcedColors: false });
    await expectSelectedAndFocused(viewTab(page, 'Edit'));
    for (const [key, name] of [
      ['ArrowRight', 'Suggestions'],
      ['End', 'Evidence'],
      ['Home', 'Edit'],
      ['ArrowLeft', 'Evidence'],
    ] as const) {
      await page.keyboard.press(key);
      await expectSelectedAndFocused(viewTab(page, name));
    }
  });

  test('edits a rule path and saves the draft with the keyboard only', async ({ page }) => {
    await editAndSaveWithKeyboard(page, { forcedColors: false });
  });

  test('adds and runs a simulation case with the keyboard only', async ({ page }) => {
    await simulateWithKeyboard(page, { forcedColors: false });
  });

  test('keeps a visible outline and selected-tab cue under forced colours', async ({ context, page }) => {
    await page.emulateMedia({ forcedColors: 'active' });
    await editAndSaveWithKeyboard(page, { forcedColors: true });
    await expectSelectedTabCue(page.getByRole('tablist', { name: 'Policy Studio views' }));
    await expectSelectedTabCue(page.getByRole('tablist', { name: 'Policy sections' }));

    const simulation = await context.newPage();
    await simulation.emulateMedia({ forcedColors: 'active' });
    await simulateWithKeyboard(simulation, { forcedColors: true });
  });

  test('animates nothing when the operator asks for reduced motion', async ({ page }) => {
    // The longest transition or animation of any element, in milliseconds.
    const longest = () =>
      page.evaluate(() => {
        const times = (list: string) =>
          list.split(',').map((time) => parseFloat(time) * (time.trim().endsWith('ms') ? 1 : 1000));
        return Math.max(
          ...[...document.querySelectorAll('*')].flatMap((element) => {
            const style = getComputedStyle(element);
            return [...times(style.transitionDuration), ...times(style.animationDuration)];
          }),
        );
      });
    await openWorkbenchDraft(page);
    for (const view of ['Edit', 'Simulate', 'Impact', 'Optimize']) {
      await page.getByRole('tab', { name: view, exact: true }).click();
      await page.emulateMedia({ reducedMotion: 'no-preference' });
      // Without the preference something does move, so 0 below is not vacuous.
      expect(await longest(), `${view} without the preference`).toBeGreaterThan(0);
      await page.emulateMedia({ reducedMotion: 'reduce' });
      expect(await longest(), `${view} with reduced motion`).toBe(0);
    }
  });

  test.describe('at 200% zoom', () => {
    // 640x360 CSS px is 200% of the suite's effective 1280x720 viewport.
    test.use({ viewport: { width: 640, height: 360 } });

    test('reflows at 200% zoom without loss of content or function', async ({ page }) => {
      await openWorkbenchDraft(page);
      await openSection(page, 'rules', 'HTTP and MCP rules');
      await expectPublishReady(page);
      await expectNoPageHorizontalScroll(page, 'zoom-edit-rules');
      await expectNoClippedContent(page, 'zoom-edit-rules');
      await expectStudioAccessible(page, 'zoom-edit-rules');
      await primaryActionInViewport(page.getByRole('button', { name: 'Save draft' }));
      await primaryActionInViewport(page.getByRole('button', { name: 'Publish draft' }));

      await page.getByRole('tab', { name: 'Simulate' }).click();
      const simulate = page.getByRole('tabpanel', { name: 'Simulate' });
      await simulate.getByRole('button', { name: 'Add case' }).click();
      await simulate.getByLabel('Request path').fill('/billing/exports/2026');
      await simulate.getByLabel('Caller roles').fill('support');
      const run = simulate.getByRole('button', { name: 'Run simulation' });
      await primaryActionInViewport(run);
      await run.click();
      await expect(simulate.getByRole('heading', { name: 'Simulation result' })).toBeVisible();
      await expect(run).toBeEnabled();
      await expectNoPageHorizontalScroll(page, 'zoom-simulate-result');
      await expectNoClippedContent(page, 'zoom-simulate-result');
      await expectStudioAccessible(page, 'zoom-simulate-result');

      await page.getByRole('tab', { name: 'Impact' }).click();
      const impact = page.getByRole('tabpanel', { name: 'Impact' });
      const replay = impact.getByRole('button', { name: 'Start replay' });
      await primaryActionInViewport(replay);
      await replay.click();
      await expect(impact.getByText('✓ Completed').first()).toBeVisible({ timeout: 10_000 });
      await expect(replay).toBeEnabled();
      await expectNoPageHorizontalScroll(page, 'zoom-impact-replay');
      await expectNoClippedContent(page, 'zoom-impact-replay');
      await expectStudioAccessible(page, 'zoom-impact-replay');

      await openOptimize(page);
      await expectNoPageHorizontalScroll(page, 'zoom-optimize');
      await expectNoClippedContent(page, 'zoom-optimize');
      await expectStudioAccessible(page, 'zoom-optimize');
    });

    test('runs a simulation with the keyboard only at 200% zoom', async ({ page }) => {
      await simulateWithKeyboard(page, { forcedColors: false });
    });
  });

  test('every accessibility allowlist entry names a known scan and a reason', () => {
    const scans: readonly string[] = STUDIO_ACCESSIBILITY_SCANS;
    const seen = new Set<string>();
    for (const entry of STUDIO_ACCESSIBILITY_ALLOWLIST) {
      const key = JSON.stringify([entry.scan, entry.check, entry.rule, entry.element]);
      for (const [field, value] of Object.entries(entry)) {
        expect(String(value).trim(), `${field} of allowlist entry ${key}`).not.toBe('');
      }
      expect(['axe', 'axe-incomplete', 'reflow', 'clip'], `check of ${key}`).toContain(entry.check);
      expect(scans, `scan of allowlist entry ${key}`).toContain(entry.scan);
      // Stable keys: no React useId value and no position, so that unrelated
      // UI cannot renumber or move an entry out of date.
      expect(entry.element, `element of allowlist entry ${key} has no React useId value`).not.toMatch(/_r_[0-9a-z]+_|«r|:r[0-9a-z]+:/);
      expect(entry.element, `element of allowlist entry ${key} has no positional selector`).not.toMatch(
        /:(nth-child|nth-of-type|nth-last-child|nth-last-of-type|first-child|last-child|first-of-type|last-of-type|only-child|only-of-type)\b/,
      );
      expect(entry.element, `element of allowlist entry ${key} has no ordinal label such as "#1 "`).not.toMatch(/"#\d+ /);
      if (entry.check === 'axe-incomplete') {
        expect(entry.element, `element of allowlist entry ${key} names the cause axe gave`).toMatch(/ \([A-Za-z]+\)$/);
        expect(entry.element, `element of allowlist entry ${key} is not undecided because of overlap`).not.toMatch(
          /\((bgOverlap|elmPartiallyObscured|elmPartiallyObscuring|outsideViewport|no cause)\)$/,
        );
      }
      expect(Number.isInteger(entry.count) && entry.count >= 1, `count of allowlist entry ${key} is a whole number of elements`).toBe(true);
      expect(seen.has(key), `duplicate allowlist entry ${key}`).toBe(false);
      seen.add(key);
    }
    expect(new Set(scans).size, 'scan names are unique').toBe(scans.length);
  });

  // A stale entry is reported only when its scan runs, so each known scan must
  // still be called by a spec: by the check its entries use, with the scan
  // name as a literal (the editor sections are scanned in a loop over
  // STUDIO_SECTIONS).
  test('every accessibility scan and allowlist entry is still checked by a spec', async () => {
    const testDir = path.dirname(test.info().file);
    const files = (await readdir(testDir)).filter((file) => /\.spec\.ts$/.test(file));
    const sources = (await Promise.all(files.map((file) => readFile(path.join(testDir, file), 'utf8')))).join('\n');
    const helper = {
      axe: 'expectStudioAccessible',
      'axe-incomplete': 'expectStudioAccessible',
      reflow: 'expectNoPageHorizontalScroll',
      clip: 'expectNoClippedContent',
    } as const;
    const sectionIds: readonly string[] = STUDIO_SECTIONS.map((section) => section.id);
    // Built from parts so that this test's own source does not match them.
    const sectionLoop = ['for (const section of ', 'STUDIO_SECTIONS)'].join('');
    const sectionScan = ['expectStudioAccessible(page, `edit-', '${section.id}`)'].join('');
    const called = (fn: string, scan: string) =>
      sources.includes(`${fn}(page, '${scan}')`) ||
      (fn === 'expectStudioAccessible' &&
        scan.startsWith('edit-') &&
        sectionIds.includes(scan.slice('edit-'.length)) &&
        sources.includes(sectionLoop) &&
        sources.includes(sectionScan));
    for (const scan of STUDIO_ACCESSIBILITY_SCANS) {
      expect(called('expectStudioAccessible', scan), `scan "${scan}" is run by expectStudioAccessible in a spec`).toBe(true);
    }
    for (const entry of STUDIO_ACCESSIBILITY_ALLOWLIST) {
      expect(called(helper[entry.check], entry.scan), `${entry.check} entry for scan "${entry.scan}" is checked by ${helper[entry.check]} in a spec`).toBe(true);
    }
  });

  test('focus-visible self-test', async ({ page }) => {
    await page.setContent(`
      <style>
        #hidden:focus { outline: 2px solid transparent; box-shadow: none; }
        #shown:focus { outline: 2px solid #000; }
        #none:focus { outline: none; box-shadow: 0 0 0 2px blue; }
      </style>
      <label>Hidden focus <input id="hidden"></label>
      <label>Shown focus <input id="shown"></label>
      <label>Shadow focus <input id="none"></label>
    `);
    await page.keyboard.press('Tab');
    await expect(page.locator('#hidden')).toBeFocused();
    await expect(expectVisibleFocus(page, { forcedColors: false })).rejects.toThrow(/no visible focus indicator/);
    await expect(page.locator('#hidden')).toBeFocused();
    // The forced-colours check refuses to run without forced colours emulated.
    await expect(expectVisibleFocus(page, { forcedColors: true })).rejects.toThrow(/forced colours are emulated/);
    // Under forced colours a transparent outline is painted in a system colour.
    await page.emulateMedia({ forcedColors: 'active' });
    await expectVisibleFocus(page, { forcedColors: true });
    await page.emulateMedia({ forcedColors: 'none' });

    await page.keyboard.press('Tab');
    await expect(page.locator('#shown')).toBeFocused();
    await expectVisibleFocus(page, { forcedColors: false });

    // `outline: none` with a box-shadow ring is visible in normal colours but
    // not under forced colours, which do not paint box-shadow (item 8).
    await page.keyboard.press('Tab');
    await expect(page.locator('#none')).toBeFocused();
    await expectVisibleFocus(page, { forcedColors: false });
    await page.emulateMedia({ forcedColors: 'active' });
    await expect(expectVisibleFocus(page, { forcedColors: true })).rejects.toThrow(/no visible focus indicator under forced colours/);
  });

  // An outline painted whether or not the control has focus does not show
  // where focus is: the check compares the focused style with the unfocused
  // style of the same element, without moving focus.
  test('focus-visible self-test rejects an outline that is always painted', async ({ page }) => {
    await page.setContent(`
      <style>
        input { outline: 2px solid #000; outline-offset: 0; border: 2px solid #333; }
        input:invalid { border-color: #c00; }
        #changed:focus { outline-offset: 2px; }
      </style>
      <label>Always outlined <input id="always" required></label>
      <label>Outline moves on focus <input id="changed"></label>
    `);
    await page.keyboard.press('Tab');
    await expect(page.locator('#always')).toBeFocused();
    await page.keyboard.type('typed');
    await expect(expectVisibleFocus(page, { forcedColors: false })).rejects.toThrow(/#always|Always outlined/);
    await expect(expectVisibleFocus(page, { forcedColors: false })).rejects.toThrow(/no visible focus indicator/);
    // (Not under forced colours: Chromium then paints a focused control's
    // outline in a different system colour, which is a visible change.)
    // The check left focus, the value and the document as they were.
    await expect(page.locator('#always')).toBeFocused();
    await expect(page.locator('#always')).toHaveValue('typed');
    await expect(page.locator('input')).toHaveCount(2);

    await page.keyboard.press('Tab');
    await expect(page.locator('#changed')).toBeFocused();
    await expectVisibleFocus(page, { forcedColors: false });
    await page.emulateMedia({ forcedColors: 'active' });
    await expectVisibleFocus(page, { forcedColors: true });
  });

  // A hover style is not a focus indicator: the clone the check compares with
  // is never hovered, so the check parks the pointer before reading.
  test('focus-visible self-test is not fooled by a hover style under the pointer', async ({ page }) => {
    await page.setContent(`
      <style>
        input { outline: none; border: 2px solid #333; box-shadow: none; }
        input:hover { border-color: #c00; }
      </style>
      <label>Hover style only <input id="hover-only"></label>
    `);
    await page.keyboard.press('Tab');
    await expect(page.locator('#hover-only')).toBeFocused();
    await page.locator('#hover-only').hover();
    await expect(page.locator('#hover-only')).toHaveCSS('border-top-color', 'rgb(204, 0, 0)');
    await expect(expectVisibleFocus(page, { forcedColors: false })).rejects.toThrow(/no visible focus indicator/);
    await expect(page.locator('#hover-only')).toBeFocused();
  });

  // Overflow findings are keyed like axe findings (a labelled context and the
  // element), and a key shared by several elements is counted, so a new
  // overflowing element fails even when it looks like an allowlisted one.
  test('overflow self-test keys overflowing elements and counts repeats', async ({ page }) => {
    await page.setViewportSize({ width: 640, height: 360 });
    await page.setContent(`
      <style>body { margin: 0; } .wide { width: 900px; } .clip { overflow-x: hidden; width: 100px; }</style>
      <main class="policy-studio-page">
        <section aria-label="One"><p class="wide">One</p></section>
        <section aria-labelledby="_r_7_"><h2 id="_r_7_">Two</h2><p class="wide">Two</p><p class="wide">Two</p></section>
        <div class="clip"><p class="wide">Clipped</p></div>
        <div class="clip"><p class="wide">Clipped too</p></div>
      </main>
    `);
    const reflow = await collectOverflowTargets(page, 'reflow');
    expect(reflow.targets).toEqual(['section "One" > p.wide "One"', 'section "Two" > p.wide "Two"', 'section "Two" > p.wide "Two"']);
    const clip = await collectOverflowTargets(page, 'clip');
    expect(clip.targets).toEqual(['div.clip', 'div.clip']);

    const entry = (element: string, count: number): StudioAccessibilityAllowlistEntry => ({
      scan: 'zoom-edit-rules',
      check: 'reflow',
      rule: 'page-horizontal-scroll',
      element,
      count,
      reason: 'self-test',
    });
    const findings = (targets: string[]) => targets.map((element) => ({ rule: 'page-horizontal-scroll', element, detail: 'past the viewport' }));
    const entries = [entry('section "One" > p.wide "One"', 1), entry('section "Two" > p.wide "Two"', 2)];
    expect(matchAllowlist(entries, 'reflow', findings(reflow.targets))).toEqual([]);

    // One more element with the same key: the count no longer matches.
    await page.locator('section[aria-labelledby]').evaluate((node) => node.insertAdjacentHTML('beforeend', '<p class="wide">Two</p>'));
    const grown = await collectOverflowTargets(page, 'reflow');
    expect(matchAllowlist(entries, 'reflow', findings(grown.targets))).toEqual([
      'reflow page-horizontal-scroll at section "Two" > p.wide "Two": the allowlist entry covers 2 elements, the scan found 3',
    ]);
    // An unlisted key fails, and an entry nothing matches is stale.
    expect(matchAllowlist([entry('section "Gone" > p.wide', 1)], 'reflow', findings(['section "One" > p.wide "One"']))).toEqual([
      'reflow page-horizontal-scroll at section "One" > p.wide "One": past the viewport',
      'stale accessibility allowlist entry: reflow page-horizontal-scroll at section "Gone" > p.wide (1 element)',
    ]);
  });

  // axe names elements by React useId values and positions; the gate keys
  // them by a labelled context and the element instead, and counts elements
  // that share a key.
  test('axe findings are keyed without generated ids or positions', async ({ page }) => {
    await page.setContent(`
      <style>body { background: #fff; } .faint { color: #aaa; background: #fff; }</style>
      <main class="policy-studio-page">
        <section aria-labelledby="_r_3_">
          <h2 id="_r_3_">Results</h2>
          <ul><li><button class="faint is-selected">Run</button></li><li><button class="faint">Run</button></li></ul>
        </section>
      </main>
    `);
    const { results } = await runStudioAxe(page);
    const raw = (results.violations.find((violation) => violation.id === 'color-contrast')?.nodes ?? []).map((node) => node.target.join(' '));
    expect(raw.length, 'axe reports both buttons').toBe(2);
    const findings = await collectStudioAxeFindings(page, results);
    expect(findings.axe.map(({ rule, element }) => ({ rule, element }))).toEqual([
      { rule: 'color-contrast', element: 'section "Results" > button.faint "Run"' },
      { rule: 'color-contrast', element: 'section "Results" > button.faint "Run"' },
    ]);
    expect(findings.incomplete).toEqual([]);
  });

  // A rule card's label starts with its position (`#1 `), which the key
  // writes as `#<n> `; an undecided result's key ends with axe's cause, so an
  // entry for one cause does not cover the same element undecided for another.
  test('axe findings are keyed without ordinals and with the cause of an undecided result', async ({ page }) => {
    await page.setContent(`
      <style>body { background: #fff; } .faint { color: #aaa; background: #fff; }</style>
      <main class="policy-studio-page">
        <article aria-labelledby="_r_5_">
          <h3 id="_r_5_">#2 watch-billing-exports</h3>
          <button class="faint" aria-label="Remove GET">X</button>
        </article>
      </main>
    `);
    const { results } = await runStudioAxe(page);
    const findings = await collectStudioAxeFindings(page, results);
    expect(findings.axe).toEqual([]);
    expect(findings.incomplete.map(({ rule, element }) => ({ rule, element }))).toEqual([
      { rule: 'color-contrast', element: 'article "#<n> watch-billing-exports" > button.faint "Remove GET" (shortTextContent)' },
    ]);

    const entry = (element: string): StudioAccessibilityAllowlistEntry => ({
      scan: 'dark-edit-rules',
      check: 'axe-incomplete',
      rule: 'color-contrast',
      element,
      count: 1,
      reason: 'self-test',
    });
    const at = 'article "#<n> watch-billing-exports" > button.faint "Remove GET"';
    expect(matchAllowlist([entry(`${at} (shortTextContent)`)], 'axe-incomplete', findings.incomplete)).toEqual([]);
    // The same element undecided because something overlaps it is unlisted,
    // and the entry for the other cause is stale.
    const overlapped = [{ rule: 'color-contrast', element: `${at} (bgOverlap)`, detail: 'overlap' }];
    expect(matchAllowlist([entry(`${at} (shortTextContent)`)], 'axe-incomplete', overlapped)).toEqual([
      `axe-incomplete color-contrast at ${at} (bgOverlap): overlap`,
      `stale accessibility allowlist entry: axe-incomplete color-contrast at ${at} (shortTextContent) (1 element)`,
    ]);
  });

  // The Studio scan must not depend on where it scrolled: text a sticky bar
  // covers at the scan's scroll position is judged against its own
  // background, here inside an inner scroller that scrolling the page to the
  // top does not reset.
  test('axe scan self-test judges text a sticky bar covers', async ({ page }) => {
    await page.setContent(`
      <style>
        body { margin: 0; font: 16px sans-serif; color: #000; background: #fff; }
        .scroller { height: 200px; overflow: auto; }
        .bar { position: sticky; top: 0; height: 40px; background: #222; color: #fff; z-index: 1; }
        .gap { height: 100px; }
        #covered { margin: 0; }
        .tall { height: 800px; }
      </style>
      <main class="policy-studio-page">
        <section class="scroller" tabindex="0" aria-label="Scrolled region">
          <div class="bar">Sticky bar</div>
          <div class="gap"></div>
          <p id="covered">Covered text</p>
          <div class="tall"></div>
        </section>
      </main>
    `);
    const scroller = page.locator('.scroller');
    await scroller.evaluate((node) => {
      node.scrollTop = 130;
    });
    const contrastTargets = (nodes: ReadonlyArray<{ target: ReadonlyArray<unknown> }>) =>
      nodes.map((node) => node.target.join(' '));
    const contrast = (results: { id: string; nodes: ReadonlyArray<{ target: ReadonlyArray<unknown> }> }[]) =>
      contrastTargets(results.find((result) => result.id === 'color-contrast')?.nodes ?? []);

    // Scrolling the page to the top, as the scan did before, leaves the text
    // under the bar undecided.
    await page.evaluate(() => window.scrollTo(0, 0));
    const plain = await new AxeBuilder({ page }).include('main.policy-studio-page').withRules(['color-contrast']).analyze();
    expect(contrast(plain.incomplete), 'the bar covers the text without neutralising').toContain('#covered');

    const { results, unstuck } = await runStudioAxe(page);
    expect(unstuck, 'sticky elements neutralised for the scan').toBe(1);
    expect(contrast(results.incomplete)).not.toContain('#covered');
    expect(contrast(results.passes)).toContain('#covered');
    // The bar is sticky again and nothing was scrolled.
    await expect(page.locator('.bar')).toHaveCSS('position', 'sticky');
    expect((await page.locator('.bar').getAttribute('style')) ?? '').toBe('');
    expect(await scroller.evaluate((node) => node.scrollTop)).toBe(130);
  });
});
