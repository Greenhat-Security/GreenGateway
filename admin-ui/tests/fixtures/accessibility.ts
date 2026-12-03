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
//
// Some axe targets carry a React useId value (`_r_u_`) or a position
// (`:nth-child(4)`), because axe names the element that way. When unrelated
// UI renumbers or moves such an element, its entry goes stale and an unlisted
// finding appears for the same element and defect: re-keying the entry to the
// new target is allowed and is not widening. A new defect is never re-keyed.

// Reasons shared by the mocked-suite entries below.
const R_PRIMARY_LIGHT =
  'White on --gh-ref-green-600 (#0f8a3d) is 4.44:1, just under 4.5:1, and fixing it changes a design token every page uses.';
const R_PRIMARY_DARK =
  "White on the dark theme's primary --gh-ref-green-500 (#2e9a4e) is 3.59:1, and fixing it changes a design token every page uses.";
const R_GREEN_TEXT_DARK =
  'Dark-theme green text --gh-ref-green-400 (#62ac4a) on its tinted success background is 4.16-4.44:1 at 12px, and fixing it changes a design token every page uses.';
const R_DANGER_DARK =
  'Dark-theme danger text --gh-ref-red-600 (#dc2626) on --gh-ref-neutral-900 is 3.48:1 at 12px, and fixing it changes a design token every page uses.';
const R_OPEN_DRAFT_NAME =
  'The disabled "Open now" button is named "Open draft <id>", and fixing it changes an accessible name the Studio tests rely on.';
const R_SECTION_TAB_NAME =
  'The section tab shows its name and an aria-hidden problem count ("Overview1") but is named "Overview, 1 problem", and fixing it changes the visible text or the accessible name the Studio tests rely on.';
const R_CASE_BUTTON_NAME =
  'The case button is named "Edit case <name>" while it also shows its request kind, and fixing it changes an accessible name the Studio tests rely on.';
const R_EXPECT_NAME =
  'The "Expect this answer in tests" button is named "Expect the answer for case <name> in tests", and fixing it changes an accessible name the Studio tests rely on.';
const R_TABLE_SCROLL =
  'At 640 px the results table scrolls inside its .table-scroll wrapper, which is not focusable, and making the shared wrapper a focusable named region changes the tab order and adds an accessible name.';
const R_INCOMPLETE_SHORT =
  'axe does not decide contrast for a one-character label (shortTextContent), here the remove button of a token, so there is no defect for the Studio to fix.';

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
  // Live gateway: Evidence view after a package was generated. The same two
  // defects as above (CI run 47078278828).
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
  // Mocked Policy Studio suite on Linux CI (run 47081376249): the first run
  // whose screenshot step reached these scans. One entry per finding. Since
  // then axe scans from the top of the page, which removed the incomplete
  // contrast results the sticky top bar caused and turned two of them into
  // decided failures (dark-edit-rules' Current badge, zoom-edit-rules' Publish
  // draft button); and the Impact replay result's column no longer outgrows
  // the viewport at 640 px, so its three tables scroll in .table-scroll
  // wrappers (zoom-impact-replay) instead.
  // edit-overview (CI run 47081376249)
  { scan: 'edit-overview', check: 'axe', rule: 'color-contrast', target: '.primary-button:nth-child(4)', reason: R_PRIMARY_LIGHT },
  { scan: 'edit-overview', check: 'axe', rule: 'label-content-name-mismatch', target: '#policy-studio-tab-overview', reason: R_SECTION_TAB_NAME },
  { scan: 'edit-overview', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // edit-roles (CI run 47081376249)
  { scan: 'edit-roles', check: 'axe', rule: 'color-contrast', target: '.primary-button:nth-child(4)', reason: R_PRIMARY_LIGHT },
  { scan: 'edit-roles', check: 'axe', rule: 'label-content-name-mismatch', target: '#policy-studio-tab-overview', reason: R_SECTION_TAB_NAME },
  { scan: 'edit-roles', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // edit-identity_mappings (CI run 47081376249)
  { scan: 'edit-identity_mappings', check: 'axe', rule: 'color-contrast', target: '.primary-button:nth-child(4)', reason: R_PRIMARY_LIGHT },
  { scan: 'edit-identity_mappings', check: 'axe', rule: 'label-content-name-mismatch', target: '#policy-studio-tab-overview', reason: R_SECTION_TAB_NAME },
  { scan: 'edit-identity_mappings', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // edit-routes (CI run 47081376249)
  { scan: 'edit-routes', check: 'axe', rule: 'color-contrast', target: '.primary-button:nth-child(4)', reason: R_PRIMARY_LIGHT },
  { scan: 'edit-routes', check: 'axe', rule: 'label-content-name-mismatch', target: '#policy-studio-tab-overview', reason: R_SECTION_TAB_NAME },
  { scan: 'edit-routes', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // edit-rules (CI run 47081376249)
  { scan: 'edit-rules', check: 'axe', rule: 'color-contrast', target: '.primary-button:nth-child(4)', reason: R_PRIMARY_LIGHT },
  { scan: 'edit-rules', check: 'axe', rule: 'label-content-name-mismatch', target: '#policy-studio-tab-overview', reason: R_SECTION_TAB_NAME },
  { scan: 'edit-rules', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // edit-tools (CI run 47081376249)
  { scan: 'edit-tools', check: 'axe', rule: 'color-contrast', target: '.primary-button:nth-child(4)', reason: R_PRIMARY_LIGHT },
  { scan: 'edit-tools', check: 'axe', rule: 'label-content-name-mismatch', target: '#policy-studio-tab-overview', reason: R_SECTION_TAB_NAME },
  { scan: 'edit-tools', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // edit-rate_limits (CI run 47081376249)
  { scan: 'edit-rate_limits', check: 'axe', rule: 'color-contrast', target: '.primary-button:nth-child(4)', reason: R_PRIMARY_LIGHT },
  { scan: 'edit-rate_limits', check: 'axe', rule: 'label-content-name-mismatch', target: '#policy-studio-tab-overview', reason: R_SECTION_TAB_NAME },
  { scan: 'edit-rate_limits', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // edit-egress (CI run 47081376249)
  { scan: 'edit-egress', check: 'axe', rule: 'color-contrast', target: '.primary-button:nth-child(4)', reason: R_PRIMARY_LIGHT },
  { scan: 'edit-egress', check: 'axe', rule: 'label-content-name-mismatch', target: '#policy-studio-tab-overview', reason: R_SECTION_TAB_NAME },
  { scan: 'edit-egress', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // edit-source (CI run 47081376249)
  { scan: 'edit-source', check: 'axe', rule: 'color-contrast', target: '.primary-button:nth-child(4)', reason: R_PRIMARY_LIGHT },
  { scan: 'edit-source', check: 'axe', rule: 'label-content-name-mismatch', target: '#policy-studio-tab-overview', reason: R_SECTION_TAB_NAME },
  { scan: 'edit-source', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // simulate-result (CI run 47081376249)
  { scan: 'simulate-result', check: 'axe', rule: 'color-contrast', target: 'section[aria-labelledby="_r_2_"] > .form-actions > .primary-button', reason: R_PRIMARY_LIGHT },
  { scan: 'simulate-result', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  { scan: 'simulate-result', check: 'axe', rule: 'label-content-name-mismatch', target: '.workbench-case-result > .form-actions > .secondary-button', reason: R_EXPECT_NAME },
  { scan: 'simulate-result', check: 'axe', rule: 'label-content-name-mismatch', target: 'section[aria-labelledby="_r_4_"] > .workbench-case-layout > .workbench-case-index > .workbench-case-list[aria-label="Cases"] > li > .workbench-case-button[aria-current="true"][aria-label="Edit case case-1"]', reason: R_CASE_BUTTON_NAME },
  // impact-replay (CI run 47081376249)
  { scan: 'impact-replay', check: 'axe', rule: 'color-contrast', target: 'section[aria-labelledby="_r_h_"] > .form-actions > .primary-button', reason: R_PRIMARY_LIGHT },
  { scan: 'impact-replay', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // optimize (CI run 47081376249)
  { scan: 'optimize', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // dark-edit-rules (CI run 47081376249)
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', target: '.is-open > .success.badge', reason: R_GREEN_TEXT_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', target: '.policy-studio-actions > .rule-danger-button', reason: R_DANGER_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', target: '.primary-button:nth-child(4)', reason: R_PRIMARY_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', target: '.rule-chip', reason: R_GREEN_TEXT_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', target: '.studio-element-head > .success.badge', reason: R_GREEN_TEXT_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', target: '.studio-element-tools > .rule-danger-button', reason: R_DANGER_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', target: 'div:nth-child(2) > dd > .success.badge', reason: R_GREEN_TEXT_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'label-content-name-mismatch', target: '#policy-studio-tab-overview', reason: R_SECTION_TAB_NAME },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  { scan: 'dark-edit-rules', check: 'axe-incomplete', rule: 'color-contrast', target: 'button[aria-label="Remove GET from Methods"]', reason: R_INCOMPLETE_SHORT },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', target: 'div:nth-child(4) > dd > .success.badge', reason: R_GREEN_TEXT_DARK },
  // dark-simulate-result (CI run 47081376249)
  { scan: 'dark-simulate-result', check: 'axe', rule: 'color-contrast', target: '.is-open > .success.badge', reason: R_GREEN_TEXT_DARK },
  { scan: 'dark-simulate-result', check: 'axe', rule: 'color-contrast', target: 'article[aria-labelledby="_r_15_"] > .studio-element-head > .studio-element-tools > .rule-danger-button', reason: R_DANGER_DARK },
  { scan: 'dark-simulate-result', check: 'axe', rule: 'color-contrast', target: 'section[aria-labelledby="_r_2_"] > .form-actions > .primary-button', reason: R_PRIMARY_DARK },
  { scan: 'dark-simulate-result', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  { scan: 'dark-simulate-result', check: 'axe', rule: 'label-content-name-mismatch', target: '.workbench-case-result > .form-actions > .secondary-button', reason: R_EXPECT_NAME },
  { scan: 'dark-simulate-result', check: 'axe', rule: 'label-content-name-mismatch', target: 'section[aria-labelledby="_r_4_"] > .workbench-case-layout > .workbench-case-index > .workbench-case-list[aria-label="Cases"] > li > .workbench-case-button[aria-current="true"][aria-label="Edit case case-1"]', reason: R_CASE_BUTTON_NAME },
  // dark-optimize (CI run 47081376249)
  { scan: 'dark-optimize', check: 'axe', rule: 'color-contrast', target: '.is-open > .success.badge', reason: R_GREEN_TEXT_DARK },
  { scan: 'dark-optimize', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // zoom-edit-rules (CI run 47081376249)
  { scan: 'zoom-edit-rules', check: 'axe', rule: 'label-content-name-mismatch', target: '#policy-studio-tab-overview', reason: R_SECTION_TAB_NAME },
  { scan: 'zoom-edit-rules', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  { scan: 'zoom-edit-rules', check: 'axe', rule: 'color-contrast', target: '.primary-button:nth-child(4)', reason: R_PRIMARY_LIGHT },
  // zoom-simulate-result (CI run 47081376249)
  { scan: 'zoom-simulate-result', check: 'axe', rule: 'color-contrast', target: 'section[aria-labelledby="_r_2_"] > .form-actions > .primary-button', reason: R_PRIMARY_LIGHT },
  { scan: 'zoom-simulate-result', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  { scan: 'zoom-simulate-result', check: 'axe', rule: 'label-content-name-mismatch', target: '.workbench-case-result > .form-actions > .secondary-button', reason: R_EXPECT_NAME },
  { scan: 'zoom-simulate-result', check: 'axe', rule: 'label-content-name-mismatch', target: 'section[aria-labelledby="_r_4_"] > .workbench-case-layout > .workbench-case-index > .workbench-case-list[aria-label="Cases"] > li > .workbench-case-button[aria-current="true"][aria-label="Edit case case-1"]', reason: R_CASE_BUTTON_NAME },
  { scan: 'zoom-simulate-result', check: 'axe', rule: 'scrollable-region-focusable', target: '.table-scroll', reason: R_TABLE_SCROLL },
  // zoom-impact-replay (CI run 47081376249)
  { scan: 'zoom-impact-replay', check: 'axe', rule: 'color-contrast', target: 'section[aria-labelledby="_r_h_"] > .form-actions > .primary-button', reason: R_PRIMARY_LIGHT },
  { scan: 'zoom-impact-replay', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  { scan: 'zoom-impact-replay', check: 'axe', rule: 'scrollable-region-focusable', target: 'section[aria-label="Pinned policy comparison"] > .table-scroll', reason: R_TABLE_SCROLL },
  { scan: 'zoom-impact-replay', check: 'axe', rule: 'scrollable-region-focusable', target: 'section[aria-label="HTTP decisions"] > .table-scroll', reason: R_TABLE_SCROLL },
  { scan: 'zoom-impact-replay', check: 'axe', rule: 'scrollable-region-focusable', target: 'section[aria-label="Tool decisions"] > .table-scroll', reason: R_TABLE_SCROLL },
  // zoom-optimize (CI run 47081376249)
  { scan: 'zoom-optimize', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // edit-invalid-diagnostics (CI run 47081376249)
  { scan: 'edit-invalid-diagnostics', check: 'axe', rule: 'color-contrast', target: '.policy-studio-actions > .primary-button:nth-child(1)', reason: R_PRIMARY_LIGHT },
  { scan: 'edit-invalid-diagnostics', check: 'axe', rule: 'label-content-name-mismatch', target: '#policy-studio-tab-rules', reason: R_SECTION_TAB_NAME },
  { scan: 'edit-invalid-diagnostics', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // identity-mappings-narrow (CI run 47081376249)
  { scan: 'identity-mappings-narrow', check: 'axe', rule: 'color-contrast', target: '.policy-studio-actions > .primary-button:nth-child(1)', reason: R_PRIMARY_LIGHT },
  { scan: 'identity-mappings-narrow', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
  // suggestions-list (CI run 47081376249)
  { scan: 'suggestions-list', check: 'axe', rule: 'color-contrast', target: 'li[aria-labelledby="_r_l_-title"] > .form-actions > .primary-button', reason: R_PRIMARY_LIGHT },
  { scan: 'suggestions-list', check: 'axe', rule: 'color-contrast', target: 'li[aria-labelledby="_r_m_-title"] > .form-actions > .primary-button', reason: R_PRIMARY_LIGHT },
  // suggestions-review (CI runs 47081376249 and 47088730185; scanned from the
  // top, the Publish draft button is decided rather than overlapped)
  { scan: 'suggestions-review', check: 'axe', rule: 'color-contrast', target: '.primary-button:nth-child(4)', reason: R_PRIMARY_LIGHT },
  { scan: 'suggestions-review', check: 'axe', rule: 'label-content-name-mismatch', target: '.is-open > .secondary-button', reason: R_OPEN_DRAFT_NAME },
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

// Waits for the conditions every check shares: no motion, no hover, no
// running animation and every font loaded (text metrics decide reflow, clipping
// and which contrast threshold applies). The state a scan names is the
// caller's to wait for, with an explicit assertion before the call.
async function settle(page: Page): Promise<void> {
  await disableMotion(page);
  await page.mouse.move(0, 0);
  await page.waitForFunction(() => document.getAnimations().length === 0 && document.fonts.status === 'loaded');
}

// The inline properties the axe scan overrides on a sticky element.
const UNSTICK_PROPERTIES = ['position', 'top', 'right', 'bottom', 'left'] as const;

// Gives every sticky element `position: relative` with no offset, through
// its inline style (CSSOM, which the live gateway's style policy allows, and
// an attribute axe never puts in a target), and returns how many it changed.
// The saved inline values go on the window for unstickAfterScan to restore.
async function unstickForScan(page: Page): Promise<number> {
  return page.evaluate((properties) => {
    const saved: Array<[HTMLElement, Array<[string, string, string]>]> = [];
    for (const element of document.querySelectorAll<HTMLElement>('*')) {
      if (getComputedStyle(element).position !== 'sticky') continue;
      saved.push([
        element,
        properties.map((name) => [name, element.style.getPropertyValue(name), element.style.getPropertyPriority(name)]),
      ]);
      element.style.setProperty('position', 'relative', 'important');
      element.style.setProperty('inset', 'auto', 'important');
    }
    (window as unknown as { __ggUnstuck?: typeof saved }).__ggUnstuck = saved;
    const left = [...document.querySelectorAll('*')].filter((element) => getComputedStyle(element).position === 'sticky');
    if (left.length > 0) throw new Error(`${left.length} element(s) still sticky before the axe scan`);
    return saved.length;
  }, UNSTICK_PROPERTIES);
}

async function restickAfterScan(page: Page): Promise<void> {
  await page.evaluate(() => {
    const marked = window as unknown as { __ggUnstuck?: Array<[HTMLElement, Array<[string, string, string]>]> };
    for (const [element, properties] of marked.__ggUnstuck ?? []) {
      element.style.removeProperty('inset');
      for (const [name, value, priority] of properties) {
        if (value === '') element.style.removeProperty(name);
        else element.style.setProperty(name, value, priority);
      }
    }
    delete marked.__ggUnstuck;
  });
}

/**
 * Runs axe (WCAG 2.0/2.1 A and AA) over the Policy Studio as it is now, with
 * sticky positioning neutralised for the length of the scan, and returns the
 * results and how many sticky elements it neutralised. Exported for the
 * self-test; the gate is expectStudioAccessible.
 *
 * Why: axe reads the page at one scroll position. Wherever that is, a sticky
 * element (the app's top bar, the Studio's aside) is painted over whatever
 * content scrolled under it, and axe then leaves that content's contrast
 * undecided (bgOverlap) or judges it against the bar. The result would depend
 * on where the test happened to scroll, not on the product. So the scan first
 * scrolls the page to the top and then turns every sticky element into
 * `position: relative` with no offset, which is exactly how a sticky element
 * lays out while it is not stuck: nothing moves, but nothing can cover other
 * content at any scroll position (the page's or an inner scroller's). A user
 * scrolls every piece of text clear of the bars to read it, so text against
 * its own background, which is what axe now judges, is what a user sees. The
 * sticky elements are themselves still scanned, at their own place. Inline
 * styles are restored after the scan.
 */
export async function runStudioAxe(page: Page): Promise<{ results: AxeResults; unstuck: number }> {
  await settle(page);
  await page.evaluate(() => window.scrollTo(0, 0));
  expect(await page.evaluate(() => window.scrollY), 'the page is scrolled to the top before an axe scan').toBe(0);
  const unstuck = await unstickForScan(page);
  try {
    const results = await new AxeBuilder({ page }).include(STUDIO_ROOT).withTags(AXE_TAGS).analyze();
    return { results, unstuck };
  } finally {
    await restickAfterScan(page);
  }
}

type AxeNode = {
  target: ReadonlyArray<string | ReadonlyArray<string>>;
  any?: ReadonlyArray<{ data?: unknown }>;
};
type AxeResults = Awaited<ReturnType<AxeBuilder['analyze']>>;

// Why axe left a result undecided (for example `shortTextContent` or
// `bgOverlap`), for the failure message; empty for a decided violation.
function axeCause(node: AxeNode): string {
  for (const check of node.any ?? []) {
    const key = (check.data as { messageKey?: unknown } | null | undefined)?.messageKey;
    if (typeof key === 'string') return ` (${key})`;
  }
  return '';
}

function axeTarget(node: AxeNode): string {
  return node.target.map((part) => (typeof part === 'string' ? part : part.join(' '))).join(' ');
}

/**
 * Runs axe (WCAG 2.0/2.1 A and AA) over the Policy Studio and fails for every
 * violation, and every incomplete colour-contrast result, without an exact
 * allowlist entry for `scan`. Call it after explicit assertions on the state
 * `scan` names, including the enabled state of every control that state
 * enables (axe does not judge the contrast of a disabled control). The
 * results are written to `axe-<scan>.json` in the test's output directory
 * (uploaded with the admin-ui diagnostics).
 */
export async function expectStudioAccessible(page: Page, scan: string): Promise<void> {
  assertKnownScan(scan);
  const { results, unstuck } = await runStudioAxe(page);

  const testInfo = test.info();
  const file = testInfo.outputPath(`axe-${scan}.json`);
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(
    file,
    `${JSON.stringify({ scan, url: results.url, unstuck, violations: results.violations, incomplete: results.incomplete }, null, 2)}\n`,
  );
  await testInfo.attach(`axe-${scan}.json`, { path: file, contentType: 'application/json' });

  const problems: string[] = [];
  const used = new Set<StudioAccessibilityAllowlistEntry>();
  const check = (kind: 'axe' | 'axe-incomplete', rule: string, help: string, nodes: ReadonlyArray<AxeNode>) => {
    for (const node of nodes) {
      const target = axeTarget(node);
      const entry = allowlisted(scan, kind).find((candidate) => candidate.rule === rule && candidate.target === target);
      if (entry && used.has(entry)) problems.push(`allowlist entry ${kind} ${rule} at ${target} matches more than one element`);
      else if (entry) used.add(entry);
      else if (kind === 'axe') problems.push(`violation ${rule} at ${target}: ${help}`);
      else problems.push(`incomplete${axeCause(node)} ${rule} at ${target}: ${help}`);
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
    expect(
      await page.evaluate(() => window.matchMedia('(forced-colors: active)').matches),
      'forced colours are emulated (page.emulateMedia({ forcedColors: "active" })) before a forced-colours focus check',
    ).toBe(true);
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
    if (entry && used.has(entry)) problems.push(`allowlist entry ${check} ${entry.rule} at ${entry.target} matches more than one element`);
    else if (entry) used.add(entry);
    else problems.push(`${label}: ${finding.target}`);
  }
  return [...problems, ...staleEntries(entries, used)];
}

/**
 * Finds overflowing elements and names each one by a path unique to it: the
 * nearest ancestor with a stable id (not a React useId value), the Policy
 * Studio's <main> or <body>, then one `tag.classes:nth-of-type(n)` step per
 * level. `reflow` reports the outermost elements under <body> whose right edge
 * is past the viewport (not descending into elements that scroll or clip their
 * own overflow); `clip` reports elements inside the Studio whose overflow-x is
 * hidden or clip and whose content is wider than their box (visually-hidden
 * 1x1 px helpers are skipped). Exported for the self-test.
 */
export async function collectOverflowTargets(
  page: Page,
  kind: 'reflow' | 'clip',
): Promise<{ targets: string[]; scrollWidth: number; clientWidth: number }> {
  return page.evaluate(
    ({ kind, root }) => {
      const reactId = /^_r_|:/;
      const stableId = (element: Element) => element.id !== '' && !reactId.test(element.id);
      const step = (element: Element): string => {
        const tag = element.tagName.toLowerCase();
        const classes = [...element.classList].map((name) => `.${CSS.escape(name)}`).join('');
        const parent = element.parentElement;
        const sameTag = parent ? [...parent.children].filter((sibling) => sibling.tagName === element.tagName) : [element];
        return `${tag}${classes}${sameTag.length > 1 ? `:nth-of-type(${sameTag.indexOf(element) + 1})` : ''}`;
      };
      const describe = (element: Element): string => {
        const steps: string[] = [];
        let current: Element | null = element;
        while (current && current !== document.body) {
          if (stableId(current)) {
            steps.unshift(`#${CSS.escape(current.id)}`);
            return steps.join(' > ');
          }
          if (current.matches(root)) {
            steps.unshift(root);
            return steps.join(' > ');
          }
          steps.unshift(step(current));
          current = current.parentElement;
        }
        steps.unshift('body');
        return steps.join(' > ');
      };
      const html = document.documentElement;
      const targets: string[] = [];
      if (kind === 'reflow') {
        const limit = html.clientWidth;
        const walk = (parent: Element) => {
          for (const child of parent.children) {
            const style = getComputedStyle(child);
            if (style.display === 'none' || style.position === 'fixed') continue;
            const rect = child.getBoundingClientRect();
            if (rect.width > 0 && rect.right + window.scrollX > limit + 0.5) {
              targets.push(describe(child));
              continue;
            }
            if (['auto', 'scroll', 'hidden', 'clip'].includes(style.overflowX)) continue;
            walk(child);
          }
        };
        walk(document.body);
      } else {
        for (const element of document.querySelectorAll(`${root}, ${root} *`)) {
          if (!(element instanceof HTMLElement)) continue;
          if (element.clientWidth <= 1 || element.clientHeight <= 1) continue;
          const overflow = getComputedStyle(element).overflowX;
          if ((overflow === 'hidden' || overflow === 'clip') && element.scrollWidth > element.clientWidth + 1) {
            targets.push(describe(element));
          }
        }
      }
      return { targets, scrollWidth: html.scrollWidth, clientWidth: html.clientWidth };
    },
    { kind, root: STUDIO_ROOT },
  );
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
  const { targets, scrollWidth, clientWidth } = await collectOverflowTargets(page, 'reflow');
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
  const { targets } = await collectOverflowTargets(page, 'clip');
  const problems = checkFindings(
    scan,
    'clip',
    targets.map((target) => ({ rule: 'clipped-overflow', target })),
    'clipped-overflow: content wider than its clipping box',
  );
  expect.soft(problems, `clipping check "${scan}"`).toEqual([]);
}
