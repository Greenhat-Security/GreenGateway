import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Locator, type Page } from '@playwright/test';

// Accessibility gates for the Policy Studio (#243 item 22): axe WCAG 2.0/2.1
// A and AA rules (incomplete colour-contrast results included), 200% zoom
// reflow and clipping, visible keyboard focus and keyboard-only reachability.

/** Every scan name the Policy Studio accessibility gates use. */
export const STUDIO_ACCESSIBILITY_SCANS = [
  'edit-overview',
  'edit-roles',
  'edit-identity_mappings',
  'edit-routes',
  'edit-rules',
  'edit-tools',
  'edit-rate_limits',
  'edit-egress',
  'edit-source',
  'simulate-result',
  'impact-replay',
  'optimize',
  'dark-edit-rules',
  'dark-simulate-result',
  'dark-optimize',
  'zoom-edit-rules',
  'zoom-simulate-result',
  'zoom-impact-replay',
  'zoom-optimize',
  'edit-invalid-diagnostics',
  'identity-mappings-narrow',
  'suggestions-list',
  'suggestions-review',
  'live-test-view',
  'live-evidence-package',
] as const;

export type StudioAccessibilityScan = (typeof STUDIO_ACCESSIBILITY_SCANS)[number];

export type StudioAccessibilityAllowlistEntry = {
  readonly scan: StudioAccessibilityScan;
  readonly check: 'axe' | 'axe-incomplete' | 'reflow' | 'clip';
  /** The axe rule id, or `page-horizontal-scroll` (reflow) / `clipped-overflow` (clip). */
  readonly rule: string;
  /** The axe node target joined with a space, or the stable selector the reflow and clip checks report. */
  readonly target: string;
  /** One sentence: why this cannot be fixed small. */
  readonly reason: string;
};

// Known Policy Studio violations. Each entry must be fixed or removed, never
// widened: entries match exactly (scan, check, rule and target), an entry that
// no longer occurs fails as stale, and Studio UI added later must pass the
// gates rather than extend this list. Triage it from the Linux CI run only
// (the axe-<scan>.json files in the admin-ui-test-diagnostics artifact): the
// system font stack gives other text metrics on other platforms.
export const STUDIO_ACCESSIBILITY_ALLOWLIST: ReadonlyArray<StudioAccessibilityAllowlistEntry> = [
  // Live gateway: Test view after a refused stale save (CI run 47075478291).
  {
    scan: 'live-test-view',
    check: 'axe',
    rule: 'color-contrast',
    target: 'section[aria-labelledby="_r_u_"] > .form-actions > .primary-button',
    reason:
      'White on --gh-ref-green-600 (#0f8a3d) is 4.44:1, just under 4.5:1, and fixing it changes a design token every page uses.',
  },
  {
    scan: 'live-test-view',
    check: 'axe',
    rule: 'label-content-name-mismatch',
    target:
      'section[aria-labelledby="_r_14_"] > .workbench-case-layout > .workbench-case-index > ol > li:nth-child(1) > .workbench-case-button[aria-label="Edit case watched-observed"]',
    reason:
      'The case button is named "Edit case <name>" while it also shows its request kind, and fixing it changes an accessible name the Studio tests rely on.',
  },
  {
    scan: 'live-test-view',
    check: 'axe',
    rule: 'label-content-name-mismatch',
    target: '.is-selected[aria-current="true"][aria-label="Edit case case-2"]',
    reason:
      'The case button is named "Edit case <name>" while it also shows its request kind, and fixing it changes an accessible name the Studio tests rely on.',
  },
  {
    scan: 'live-test-view',
    check: 'axe-incomplete',
    rule: 'color-contrast',
    target: '#_r_u_',
    reason:
      'axe cannot read the background of the Test heading because another element overlaps it at the scroll position the scan runs in; its colours are design tokens.',
  },
  // Live gateway: Evidence view after a package was generated. The same two
  // defects as above, found by a local run; the stale-entry check confirms
  // them on Linux CI.
  {
    scan: 'live-evidence-package',
    check: 'axe',
    rule: 'color-contrast',
    target: 'button[type="submit"]',
    reason:
      'White on --gh-ref-green-600 (#0f8a3d) is 4.44:1, just under 4.5:1, and fixing it changes a design token every page uses.',
  },
  {
    scan: 'live-evidence-package',
    check: 'axe',
    rule: 'label-content-name-mismatch',
    target: '.is-open > .secondary-button[type="button"]',
    reason:
      'The disabled "Open now" button is named "Open draft <id>", and fixing it changes an accessible name the Studio tests rely on.',
  },
  // Live gateway: Evidence view, incomplete contrast results (CI run
  // 47078278828, axe messageKey bgOverlap).
  {
    scan: 'live-evidence-package',
    check: 'axe-incomplete',
    rule: 'color-contrast',
    target: '.workbench-options:nth-child(1) > legend',
    reason:
      'axe cannot read the background of the Evidence source legend because the sticky top bar overlaps it at the scroll position the scan runs in; its colours are design tokens.',
  },
  {
    scan: 'live-evidence-package',
    check: 'axe-incomplete',
    rule: 'color-contrast',
    target: '.workbench-options:nth-child(1) > .rule-field > .field-label',
    reason:
      'axe cannot read the background of the Candidate field label because the sticky top bar overlaps it at the scroll position the scan runs in; its colours are design tokens.',
  },
];

const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];
const STUDIO_ROOT = 'main.policy-studio-page';
const NO_MOTION_CSS = '*,*::before,*::after{transition:none!important;animation:none!important}';

function assertKnownScan(scan: string): void {
  expect(STUDIO_ACCESSIBILITY_SCANS as readonly string[], `unknown accessibility scan "${scan}"`).toContain(scan);
}

function allowlisted(
  scan: string,
  check: StudioAccessibilityAllowlistEntry['check'],
): ReadonlyArray<StudioAccessibilityAllowlistEntry> {
  return STUDIO_ACCESSIBILITY_ALLOWLIST.filter((entry) => entry.scan === scan && entry.check === check);
}

function staleEntries(
  entries: ReadonlyArray<StudioAccessibilityAllowlistEntry>,
  used: ReadonlySet<StudioAccessibilityAllowlistEntry>,
): string[] {
  return entries
    .filter((entry) => !used.has(entry))
    .map((entry) => `stale accessibility allowlist entry: ${entry.check} ${entry.rule} at ${entry.target}`);
}

// Turns off transitions and animations. The Studio's colour transitions would
// otherwise leave computed styles mid-way when a scan or focus check reads
// them. A constructed style sheet, not a <style> element, so that the live
// gateway's `style-src 'self'` policy does not refuse it.
async function disableMotion(page: Page): Promise<void> {
  const applied = await page.evaluate((css) => {
    const marked = window as unknown as { __ggNoMotion?: CSSStyleSheet };
    if (!marked.__ggNoMotion) {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(css);
      document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
      marked.__ggNoMotion = sheet;
    }
    return getComputedStyle(document.body).transitionProperty;
  }, NO_MOTION_CSS);
  expect(applied, 'transitions are disabled before an accessibility check').toBe('none');
}

async function settle(page: Page): Promise<void> {
  await disableMotion(page);
  await page.mouse.move(0, 0);
  await page.waitForFunction(() => document.getAnimations().length === 0);
}

type AxeNode = { target: ReadonlyArray<string | ReadonlyArray<string>> };

function axeTarget(node: AxeNode): string {
  return node.target.map((part) => (typeof part === 'string' ? part : part.join(' '))).join(' ');
}

/**
 * Runs axe (WCAG 2.0/2.1 A and AA) over the Policy Studio and fails for every
 * violation, and every incomplete colour-contrast result, without an exact
 * allowlist entry for `scan`. Call it after a visibility assertion on the
 * state `scan` names. The results are written to `axe-<scan>.json` in the
 * test's output directory (uploaded with the admin-ui diagnostics).
 */
export async function expectStudioAccessible(page: Page, scan: string): Promise<void> {
  assertKnownScan(scan);
  await settle(page);
  const results = await new AxeBuilder({ page }).include(STUDIO_ROOT).withTags(AXE_TAGS).analyze();

  const testInfo = test.info();
  const file = testInfo.outputPath(`axe-${scan}.json`);
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(
    file,
    `${JSON.stringify({ scan, url: results.url, violations: results.violations, incomplete: results.incomplete }, null, 2)}\n`,
  );
  await testInfo.attach(`axe-${scan}.json`, { path: file, contentType: 'application/json' });

  const problems: string[] = [];
  const used = new Set<StudioAccessibilityAllowlistEntry>();
  const check = (kind: 'axe' | 'axe-incomplete', rule: string, help: string, nodes: ReadonlyArray<AxeNode>) => {
    for (const node of nodes) {
      const target = axeTarget(node);
      const entry = allowlisted(scan, kind).find((candidate) => candidate.rule === rule && candidate.target === target);
      if (entry) used.add(entry);
      else problems.push(`${kind === 'axe' ? 'violation' : 'incomplete'} ${rule} at ${target}: ${help}`);
    }
  };
  for (const violation of results.violations) check('axe', violation.id, violation.help, violation.nodes);
  for (const result of results.incomplete) {
    if (result.id === 'color-contrast') check('axe-incomplete', result.id, result.help, result.nodes);
  }
  problems.push(...staleEntries([...allowlisted(scan, 'axe'), ...allowlisted(scan, 'axe-incomplete')], used));
  // Soft: the test still fails, but its later scans run and write their JSON,
  // so one CI run gives the whole triage picture.
  expect.soft(problems, `accessibility scan "${scan}" (details in axe-${scan}.json)`).toEqual([]);
}

type FocusStyle = {
  description: string;
  outlineStyle: string;
  outlineWidth: number;
  outlineAlpha: number;
  boxShadow: string;
  borderColor: string;
};

async function activeElementStyle(page: Page): Promise<FocusStyle | null> {
  return page.evaluate(() => {
    const element = document.activeElement;
    if (!(element instanceof HTMLElement) || element === document.body) return null;
    const style = getComputedStyle(element);
    const alpha = (color: string): number => {
      if (color === 'transparent') return 0;
      const slash = /\/\s*([\d.]+)(%?)\s*\)$/.exec(color);
      if (slash) return Number(slash[1]) / (slash[2] ? 100 : 1);
      const rgba = /^rgba\(\s*[^,]+,[^,]+,[^,]+,\s*([\d.]+)\s*\)$/.exec(color);
      return rgba ? Number(rgba[1]) : 1;
    };
    const name = (
      element.getAttribute('aria-label') ??
      (element instanceof HTMLInputElement || element instanceof HTMLSelectElement || element instanceof HTMLTextAreaElement
        ? element.labels?.[0]?.textContent
        : element.textContent) ??
      ''
    )
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 80);
    const role = element.getAttribute('role') ?? '';
    return {
      description: `<${element.tagName.toLowerCase()}${role ? ` role="${role}"` : ''}> "${name}"`,
      outlineStyle: style.outlineStyle,
      outlineWidth: Number.parseFloat(style.outlineWidth) || 0,
      outlineAlpha: alpha(style.outlineColor),
      boxShadow: style.boxShadow,
      borderColor: [style.borderTopColor, style.borderRightColor, style.borderBottomColor, style.borderLeftColor].join(' '),
    };
  });
}

/**
 * Fails unless the focused element shows a visible focus indicator. Under
 * forced colours only a painted outline counts (box-shadow is not painted and
 * border colours are forced). Otherwise an outline counts when it is not
 * transparent; failing that, the element's box-shadow or border colour must
 * differ from its unfocused style, read by moving focus away with Shift+Tab
 * and back with Tab. A transparent outline is not a visible change, even
 * though its colour and style differ from the unfocused element's.
 */
export async function expectVisibleFocus(page: Page, { forcedColors }: { forcedColors: boolean }): Promise<void> {
  await disableMotion(page);
  const focused = await activeElementStyle(page);
  expect(focused, 'an element other than <body> has focus').not.toBeNull();
  if (!focused) return;
  const outlinePainted = focused.outlineStyle !== 'none' && focused.outlineWidth >= 1;
  if (forcedColors) {
    expect(outlinePainted, `${focused.description} has no visible focus indicator under forced colours (outline ${focused.outlineStyle} ${focused.outlineWidth}px)`).toBe(true);
    return;
  }
  if (outlinePainted && focused.outlineAlpha > 0) return;

  const element = await page.evaluateHandle(() => document.activeElement);
  try {
    await page.keyboard.press('Shift+Tab');
    const unfocused = await element.evaluate((node) => {
      const style = getComputedStyle(node as Element);
      return {
        boxShadow: style.boxShadow,
        borderColor: [style.borderTopColor, style.borderRightColor, style.borderBottomColor, style.borderLeftColor].join(' '),
      };
    });
    await page.keyboard.press('Tab');
    expect(await element.evaluate((node) => node === document.activeElement), `Tab returns focus to ${focused.description}`).toBe(true);
    const changed = unfocused.boxShadow !== focused.boxShadow || unfocused.borderColor !== focused.borderColor;
    expect(changed, `${focused.description} has no visible focus indicator (transparent or no outline, and no box-shadow or border change)`).toBe(true);
  } finally {
    await element.dispose();
  }
}

/**
 * Presses Tab (Shift+Tab when `backward`) at most `max` times until `target`
 * has focus, checking a visible focus indicator at every stop that is not
 * <body>. `target` must be in the tab order: a roving-tabindex tablist is
 * entered on its selected tab and moved with the arrow keys.
 */
export async function tabTo(
  page: Page,
  target: Locator,
  { forcedColors, backward = false, max = 40 }: { forcedColors: boolean; backward?: boolean; max?: number },
): Promise<void> {
  await expect(target).toBeVisible();
  expect(await target.evaluate((node) => (node as HTMLElement).tabIndex), 'tabTo target is in the tab order').toBeGreaterThanOrEqual(0);
  let last = '<body>';
  for (let step = 0; step < max; step += 1) {
    await page.keyboard.press(backward ? 'Shift+Tab' : 'Tab');
    const style = await activeElementStyle(page);
    if (style) {
      last = style.description;
      await expectVisibleFocus(page, { forcedColors });
    } else {
      last = '<body>';
    }
    if (await target.evaluate((node) => node === document.activeElement)) return;
  }
  throw new Error(`not reachable by Tab within ${max} ${backward ? 'Shift+Tab' : 'Tab'} presses; last focused ${last}`);
}

type OverflowFinding = { rule: string; target: string };

function checkFindings(
  scan: string,
  check: 'reflow' | 'clip',
  findings: ReadonlyArray<OverflowFinding>,
  label: string,
): string[] {
  const entries = allowlisted(scan, check);
  const used = new Set<StudioAccessibilityAllowlistEntry>();
  const problems: string[] = [];
  for (const finding of findings) {
    const entry = entries.find((candidate) => candidate.rule === finding.rule && candidate.target === finding.target);
    if (entry) used.add(entry);
    else problems.push(`${label}: ${finding.target}`);
  }
  return [...problems, ...staleEntries(entries, used)];
}

/**
 * Fails for each outermost element under <body> that extends past the
 * viewport's right edge without an exact `reflow` allowlist entry for `scan`,
 * and when the page scrolls horizontally with no such element. Content that
 * scrolls inside its own container (a data table's wrapper) is allowed.
 */
export async function expectNoPageHorizontalScroll(page: Page, scan: string): Promise<void> {
  assertKnownScan(scan);
  await settle(page);
  const { targets, scrollWidth, clientWidth } = await page.evaluate(() => {
    // A stable selector: the element's id, or its tag and classes.
    const describe = (element: Element): string =>
      element.tagName.toLowerCase() +
      (element.id ? `#${element.id}` : [...element.classList].map((name) => `.${name}`).join(''));
    const root = document.documentElement;
    const limit = root.clientWidth;
    const found = new Set<string>();
    const walk = (parent: Element) => {
      for (const child of parent.children) {
        const style = getComputedStyle(child);
        if (style.display === 'none' || style.position === 'fixed') continue;
        const rect = child.getBoundingClientRect();
        if (rect.width > 0 && rect.right + window.scrollX > limit + 0.5) {
          found.add(describe(child));
          continue;
        }
        if (['auto', 'scroll', 'hidden', 'clip'].includes(style.overflowX)) continue;
        walk(child);
      }
    };
    walk(document.body);
    return { targets: [...found], scrollWidth: root.scrollWidth, clientWidth: limit };
  });
  const problems = checkFindings(
    scan,
    'reflow',
    targets.map((target) => ({ rule: 'page-horizontal-scroll', target })),
    'page-horizontal-scroll: extends past the viewport',
  );
  if (targets.length === 0 && scrollWidth > clientWidth) {
    problems.push(`page-horizontal-scroll: the page scrolls horizontally (${scrollWidth} > ${clientWidth}) but no element was found`);
  }
  expect.soft(problems, `reflow check "${scan}"`).toEqual([]);
}

/**
 * Fails for each element inside the Policy Studio whose overflow-x is hidden
 * or clip and whose content is wider than its box, unless an exact `clip`
 * allowlist entry exists for `scan`. Visually-hidden helpers are skipped.
 */
export async function expectNoClippedContent(page: Page, scan: string): Promise<void> {
  assertKnownScan(scan);
  await settle(page);
  const targets = await page.evaluate(
    (root) => {
      // A stable selector: the element's id, or its tag and classes.
      const describe = (element: Element): string =>
        element.tagName.toLowerCase() +
        (element.id ? `#${element.id}` : [...element.classList].map((name) => `.${name}`).join(''));
      const found = new Set<string>();
      for (const element of document.querySelectorAll(`${root}, ${root} *`)) {
        if (!(element instanceof HTMLElement)) continue;
        if (element.clientWidth <= 1 || element.clientHeight <= 1) continue;
        const overflow = getComputedStyle(element).overflowX;
        if ((overflow === 'hidden' || overflow === 'clip') && element.scrollWidth > element.clientWidth + 1) {
          found.add(describe(element));
        }
      }
      return [...found];
    },
    STUDIO_ROOT,
  );
  const problems = checkFindings(
    scan,
    'clip',
    targets.map((target) => ({ rule: 'clipped-overflow', target })),
    'clipped-overflow: content wider than its clipping box',
  );
  expect.soft(problems, `clipping check "${scan}"`).toEqual([]);
}
