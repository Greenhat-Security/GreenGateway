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
  /**
   * The element key every check reports (see studioElementsInPage): the
   * nearest labelled ancestor, then the element's tag, stable id, role,
   * data-testid and component classes, then its name, for example
   * `ol "Cases" > button.workbench-case-button "Edit case case-1"`. For
   * `axe-incomplete` it ends with axe's cause in parentheses, for example
   * ` (shortTextContent)`, so the entry allows that cause only.
   */
  readonly element: string;
  /** How many elements in the scan share this rule and key. Any other number fails. */
  readonly count: number;
  /** One sentence: why this cannot be fixed small. */
  readonly reason: string;
};

// Known Policy Studio violations. Each entry must be fixed or removed, never
// widened: an entry matches one rule and element key in one scan and says how
// many elements it covers, a different number of elements fails, an entry that
// no longer occurs fails as stale, and Studio UI added later must pass the
// gates rather than extend this list. Triage it from the Linux CI run only
// (the `findings` in the axe-<scan>.json files of the admin-ui-test-diagnostics
// artifact, which are already keyed and counted): the system font stack gives
// other text metrics on other platforms.
//
// Keys hold no React useId value and no position (a self-test enforces it):
// the element is named by what a person can recognise, its labelled context
// (a useId in aria-labelledby is resolved to the label's text), its component
// classes (state classes such as is-open are left out) and its accessible
// name, with a leading ordinal in a label (a rule card's `#1 `) written as
// `#<n> `, so renumbering or reordering unrelated UI leaves the entries valid.

// Reasons shared by the entries below.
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
  "Undecided because the token's remove button shows a user only a one-character label, and axe does not decide contrast for one-character text (shortTextContent); axe reads 4.44:1 for it, the same dark-theme --gh-ref-green-400 pair as the green text entries.";

export const STUDIO_ACCESSIBILITY_ALLOWLIST: ReadonlyArray<StudioAccessibilityAllowlistEntry> = [
  // Live gateway: Test view after a refused stale save (first seen in CI run
  // 47075478291, re-keyed by element).
  { scan: 'live-test-view', check: 'axe', rule: 'color-contrast', element: 'section "Test" > button.primary-button "Run tests"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'live-test-view', check: 'axe', rule: 'label-content-name-mismatch', element: 'ol "Cases" > button.workbench-case-button "Edit case watched-observed"', count: 1, reason: R_CASE_BUTTON_NAME },
  { scan: 'live-test-view', check: 'axe', rule: 'label-content-name-mismatch', element: 'ol "Cases" > button.workbench-case-button "Edit case case-2"', count: 1, reason: R_CASE_BUTTON_NAME },
  // Live gateway: Evidence view after a package was generated (first seen in
  // CI run 47078278828, re-keyed by element). The draft id the gateway
  // generates is `<id>` in the key.
  { scan: 'live-evidence-package', check: 'axe', rule: 'color-contrast', element: 'div "Evidence" > button.primary-button "Generate evidence package"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'live-evidence-package', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  // Mocked Policy Studio suite: the findings of Linux CI run 47081376249, one
  // entry per element, re-keyed by element and counted. No entry exists for a
  // scanning artefact: the scan neutralises sticky positioning (see
  // runStudioAxe) and runs only after the state it names, so every entry is a
  // property of the product. The one undecided result (dark-edit-rules) is a
  // one-character label axe cannot judge (shortTextContent).
  // edit-overview
  { scan: 'edit-overview', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Publish draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'edit-overview', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'edit-overview', check: 'axe', rule: 'label-content-name-mismatch', element: 'div "Policy sections" > button#policy-studio-tab-overview[role="tab"].rule-workspace-tab "Overview, 1 problem"', count: 1, reason: R_SECTION_TAB_NAME },
  // edit-roles
  { scan: 'edit-roles', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Publish draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'edit-roles', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'edit-roles', check: 'axe', rule: 'label-content-name-mismatch', element: 'div "Policy sections" > button#policy-studio-tab-overview[role="tab"].rule-workspace-tab "Overview, 1 problem"', count: 1, reason: R_SECTION_TAB_NAME },
  // edit-identity_mappings
  { scan: 'edit-identity_mappings', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Publish draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'edit-identity_mappings', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'edit-identity_mappings', check: 'axe', rule: 'label-content-name-mismatch', element: 'div "Policy sections" > button#policy-studio-tab-overview[role="tab"].rule-workspace-tab "Overview, 1 problem"', count: 1, reason: R_SECTION_TAB_NAME },
  // edit-routes
  { scan: 'edit-routes', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Publish draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'edit-routes', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'edit-routes', check: 'axe', rule: 'label-content-name-mismatch', element: 'div "Policy sections" > button#policy-studio-tab-overview[role="tab"].rule-workspace-tab "Overview, 1 problem"', count: 1, reason: R_SECTION_TAB_NAME },
  // edit-rules
  { scan: 'edit-rules', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Publish draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'edit-rules', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'edit-rules', check: 'axe', rule: 'label-content-name-mismatch', element: 'div "Policy sections" > button#policy-studio-tab-overview[role="tab"].rule-workspace-tab "Overview, 1 problem"', count: 1, reason: R_SECTION_TAB_NAME },
  // edit-tools
  { scan: 'edit-tools', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Publish draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'edit-tools', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'edit-tools', check: 'axe', rule: 'label-content-name-mismatch', element: 'div "Policy sections" > button#policy-studio-tab-overview[role="tab"].rule-workspace-tab "Overview, 1 problem"', count: 1, reason: R_SECTION_TAB_NAME },
  // edit-rate_limits
  { scan: 'edit-rate_limits', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Publish draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'edit-rate_limits', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'edit-rate_limits', check: 'axe', rule: 'label-content-name-mismatch', element: 'div "Policy sections" > button#policy-studio-tab-overview[role="tab"].rule-workspace-tab "Overview, 1 problem"', count: 1, reason: R_SECTION_TAB_NAME },
  // edit-egress
  { scan: 'edit-egress', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Publish draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'edit-egress', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'edit-egress', check: 'axe', rule: 'label-content-name-mismatch', element: 'div "Policy sections" > button#policy-studio-tab-overview[role="tab"].rule-workspace-tab "Overview, 1 problem"', count: 1, reason: R_SECTION_TAB_NAME },
  // edit-source
  { scan: 'edit-source', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Publish draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'edit-source', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'edit-source', check: 'axe', rule: 'label-content-name-mismatch', element: 'div "Policy sections" > button#policy-studio-tab-overview[role="tab"].rule-workspace-tab "Overview, 1 problem"', count: 1, reason: R_SECTION_TAB_NAME },
  // simulate-result
  { scan: 'simulate-result', check: 'axe', rule: 'color-contrast', element: 'section "Simulator" > button.primary-button "Run simulation"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'simulate-result', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'simulate-result', check: 'axe', rule: 'label-content-name-mismatch', element: 'ol "Cases" > button.workbench-case-button "Edit case case-1"', count: 1, reason: R_CASE_BUTTON_NAME },
  { scan: 'simulate-result', check: 'axe', rule: 'label-content-name-mismatch', element: 'article "Case case-1" > button.secondary-button "Expect the answer for case case-1 in tests"', count: 1, reason: R_EXPECT_NAME },
  // impact-replay
  { scan: 'impact-replay', check: 'axe', rule: 'color-contrast', element: 'section "Impact" > button.primary-button "Start replay"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'impact-replay', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  // optimize
  { scan: 'optimize', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  // dark-edit-rules
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', element: 'ul "Your policy drafts" > span.badge.success "Open"', count: 1, reason: R_GREEN_TEXT_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', element: 'dl "Draft revisions" > span.badge.success "Open"', count: 1, reason: R_GREEN_TEXT_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', element: 'dl "Draft revisions" > span.badge.success "Current"', count: 1, reason: R_GREEN_TEXT_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Publish draft"', count: 1, reason: R_PRIMARY_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.rule-danger-button "Delete draft"', count: 1, reason: R_DANGER_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', element: 'article "#<n> watch-billing-exports" > span.badge.success "Enabled"', count: 1, reason: R_GREEN_TEXT_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', element: 'article "#<n> watch-billing-exports" > button.rule-danger-button "Remove rule watch-billing-exports"', count: 1, reason: R_DANGER_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'color-contrast', element: 'div "Methods values" > span.rule-chip', count: 1, reason: R_GREEN_TEXT_DARK },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'dark-edit-rules', check: 'axe', rule: 'label-content-name-mismatch', element: 'div "Policy sections" > button#policy-studio-tab-overview[role="tab"].rule-workspace-tab "Overview, 1 problem"', count: 1, reason: R_SECTION_TAB_NAME },
  { scan: 'dark-edit-rules', check: 'axe-incomplete', rule: 'color-contrast', element: 'div "Methods values" > button "Remove GET from Methods" (shortTextContent)', count: 1, reason: R_INCOMPLETE_SHORT },
  // dark-simulate-result
  { scan: 'dark-simulate-result', check: 'axe', rule: 'color-contrast', element: 'ul "Your policy drafts" > span.badge.success "Open"', count: 1, reason: R_GREEN_TEXT_DARK },
  { scan: 'dark-simulate-result', check: 'axe', rule: 'color-contrast', element: 'article "Case case-1" > button.rule-danger-button "Remove case"', count: 1, reason: R_DANGER_DARK },
  { scan: 'dark-simulate-result', check: 'axe', rule: 'color-contrast', element: 'section "Simulator" > button.primary-button "Run simulation"', count: 1, reason: R_PRIMARY_DARK },
  { scan: 'dark-simulate-result', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'dark-simulate-result', check: 'axe', rule: 'label-content-name-mismatch', element: 'ol "Cases" > button.workbench-case-button "Edit case case-1"', count: 1, reason: R_CASE_BUTTON_NAME },
  { scan: 'dark-simulate-result', check: 'axe', rule: 'label-content-name-mismatch', element: 'article "Case case-1" > button.secondary-button "Expect the answer for case case-1 in tests"', count: 1, reason: R_EXPECT_NAME },
  // dark-optimize
  { scan: 'dark-optimize', check: 'axe', rule: 'color-contrast', element: 'ul "Your policy drafts" > span.badge.success "Open"', count: 1, reason: R_GREEN_TEXT_DARK },
  { scan: 'dark-optimize', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  // zoom-edit-rules
  { scan: 'zoom-edit-rules', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Publish draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'zoom-edit-rules', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'zoom-edit-rules', check: 'axe', rule: 'label-content-name-mismatch', element: 'div "Policy sections" > button#policy-studio-tab-overview[role="tab"].rule-workspace-tab "Overview, 1 problem"', count: 1, reason: R_SECTION_TAB_NAME },
  // zoom-simulate-result
  { scan: 'zoom-simulate-result', check: 'axe', rule: 'color-contrast', element: 'section "Simulator" > button.primary-button "Run simulation"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'zoom-simulate-result', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'zoom-simulate-result', check: 'axe', rule: 'label-content-name-mismatch', element: 'ol "Cases" > button.workbench-case-button "Edit case case-1"', count: 1, reason: R_CASE_BUTTON_NAME },
  { scan: 'zoom-simulate-result', check: 'axe', rule: 'label-content-name-mismatch', element: 'article "Case case-1" > button.secondary-button "Expect the answer for case case-1 in tests"', count: 1, reason: R_EXPECT_NAME },
  { scan: 'zoom-simulate-result', check: 'axe', rule: 'scrollable-region-focusable', element: 'section "Simulation result" > div.table-scroll', count: 1, reason: R_TABLE_SCROLL },
  // zoom-impact-replay
  { scan: 'zoom-impact-replay', check: 'axe', rule: 'color-contrast', element: 'section "Impact" > button.primary-button "Start replay"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'zoom-impact-replay', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'zoom-impact-replay', check: 'axe', rule: 'scrollable-region-focusable', element: 'section "Pinned policy comparison" > div.table-scroll', count: 1, reason: R_TABLE_SCROLL },
  { scan: 'zoom-impact-replay', check: 'axe', rule: 'scrollable-region-focusable', element: 'section "HTTP decisions" > div.table-scroll', count: 1, reason: R_TABLE_SCROLL },
  { scan: 'zoom-impact-replay', check: 'axe', rule: 'scrollable-region-focusable', element: 'section "Tool decisions" > div.table-scroll', count: 1, reason: R_TABLE_SCROLL },
  // zoom-optimize
  { scan: 'zoom-optimize', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  // edit-invalid-diagnostics
  { scan: 'edit-invalid-diagnostics', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Save draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'edit-invalid-diagnostics', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  { scan: 'edit-invalid-diagnostics', check: 'axe', rule: 'label-content-name-mismatch', element: 'div "Policy sections" > button#policy-studio-tab-rules[role="tab"].rule-workspace-tab "HTTP and MCP rules, 1 problem"', count: 1, reason: R_SECTION_TAB_NAME },
  // identity-mappings-narrow
  { scan: 'identity-mappings-narrow', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Save draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'identity-mappings-narrow', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
  // suggestions-list
  { scan: 'suggestions-list', check: 'axe', rule: 'color-contrast', element: 'li "GET /billing/{id}" > button.primary-button "Review in draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'suggestions-list', check: 'axe', rule: 'color-contrast', element: 'li "GET /exports/{id}" > button.primary-button "Review in draft"', count: 1, reason: R_PRIMARY_LIGHT },
  // suggestions-review
  { scan: 'suggestions-review', check: 'axe', rule: 'color-contrast', element: 'div "Edit" > button.primary-button "Publish draft"', count: 1, reason: R_PRIMARY_LIGHT },
  { scan: 'suggestions-review', check: 'axe', rule: 'label-content-name-mismatch', element: 'ul "Your policy drafts" > button.secondary-button "Open draft pd_<id>"', count: 1, reason: R_OPEN_DRAFT_NAME },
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

/** One element a check reports: its rule, its element key and what is wrong. */
export type StudioFinding = { rule: string; element: string; detail: string };

/** Findings grouped by rule and element key, in first-seen order, with how many elements share each key. */
export function countFindings(findings: ReadonlyArray<StudioFinding>): Array<StudioFinding & { count: number }> {
  const groups = new Map<string, StudioFinding & { count: number }>();
  for (const finding of findings) {
    const key = JSON.stringify([finding.rule, finding.element]);
    const group = groups.get(key);
    if (group) group.count += 1;
    else groups.set(key, { ...finding, count: 1 });
  }
  return [...groups.values()];
}

const elementCount = (count: number) => `${count} element${count === 1 ? '' : 's'}`;

/**
 * Compares one check's findings in one scan with that scan's allowlist
 * entries for the check and returns every problem: a rule and key no entry
 * lists, an entry whose count differs from the number of elements found, and
 * an entry nothing matched (stale). Exported for the self-test.
 */
export function matchAllowlist(
  entries: ReadonlyArray<StudioAccessibilityAllowlistEntry>,
  check: StudioAccessibilityAllowlistEntry['check'],
  findings: ReadonlyArray<StudioFinding>,
): string[] {
  const candidates = entries.filter((entry) => entry.check === check);
  const used = new Set<StudioAccessibilityAllowlistEntry>();
  const problems: string[] = [];
  for (const group of countFindings(findings)) {
    const at = `${check} ${group.rule} at ${group.element}`;
    const entry = candidates.find((candidate) => candidate.rule === group.rule && candidate.element === group.element);
    if (!entry) {
      problems.push(`${at}${group.count > 1 ? ` (${elementCount(group.count)})` : ''}: ${group.detail}`);
      continue;
    }
    used.add(entry);
    if (entry.count !== group.count) {
      problems.push(`${at}: the allowlist entry covers ${elementCount(entry.count)}, the scan found ${group.count}`);
    }
  }
  for (const entry of candidates) {
    if (!used.has(entry)) {
      problems.push(`stale accessibility allowlist entry: ${check} ${entry.rule} at ${entry.element} (${elementCount(entry.count)})`);
    }
  }
  return problems;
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

// Why axe left a result undecided (its messageKey, for example
// `shortTextContent` or `bgOverlap`), or `no cause` when axe gives none. It
// is part of an incomplete result's element key, so an entry allows one cause
// only: the same element undecided for another reason (a scanning artefact
// such as overlap) is unlisted, and the entry goes stale.
function axeCause(node: AxeNode): string {
  for (const check of node.any ?? []) {
    const key = (check.data as { messageKey?: unknown } | null | undefined)?.messageKey;
    if (typeof key === 'string' && key !== '') return key;
  }
  return 'no cause';
}

type ElementQuery =
  | { kind: 'reflow' | 'clip'; root: string }
  | { kind: 'axe'; root: string; targets: ReadonlyArray<AxeNode['target']> };

/**
 * Runs in the page (self-contained: Playwright sends its source). Gives the
 * element key of each element a check reports: the nearest ancestor with an
 * accessible label (aria-label, or the text aria-labelledby points to) or a
 * stable id, as `tag "label"` or `tag#id`, then ` > `, then the element as
 * tag, stable id, role, data-testid and component classes (state classes
 * `is-*` and `has-*` left out), then its name in quotes: its accessible label,
 * a form control's <label>, or its text when the text is what names it (a
 * button, link, tab, heading, cell or an element with no child elements).
 * Names are cut at 60 characters. React useId values (`_r_…_`, `«r…»`, `:r…:`)
 * are never used as ids; in text, useId values become `_r_*_` and UUIDs and
 * runs of 16 or more hex digits become `<id>`, so a draft the live gateway
 * creates has the same key in every run, and a leading ordinal `#<number> `
 * becomes `#<n> `. No part is positional. For `axe` it resolves each axe target (a selector, or a path
 * through shadow roots) and keys that element; a target in a frame or one
 * that no longer resolves gets an `unresolved` key, which no entry lists.
 * For `reflow` and `clip` it finds the elements (see collectOverflowTargets).
 */
function studioElementsInPage(query: ElementQuery): { elements: string[]; scrollWidth: number; clientWidth: number } {
  const generatedId = /^_r_|^«r|^:r/;
  // Collapses white space and replaces generated identifiers in text: React
  // useId values, UUIDs and runs of 16 or more hex digits (a gateway draft id),
  // and a leading ordinal such as the `#1 ` of a rule card's label, which is
  // its position in the policy.
  const clean = (text: string | null | undefined) =>
    (text ?? '')
      .replace(/\s+/g, ' ')
      .trim()
      .replace(/^#\d+ /, '#<n> ')
      .replace(/_r_[0-9a-z]*_/g, '_r_*_')
      .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<id>')
      .replace(/[0-9a-f]{16,}/gi, '<id>');
  const short = (text: string) => (text.length > 60 ? `${text.slice(0, 59)}…` : text);
  const stableId = (element: Element) => element.id !== '' && !generatedId.test(element.id);
  const labelOf = (element: Element): string => {
    const label = clean(element.getAttribute('aria-label'));
    if (label) return label;
    const ids = (element.getAttribute('aria-labelledby') ?? '').split(/\s+/).filter((id) => id !== '');
    return clean(ids.map((id) => document.getElementById(id)?.textContent ?? '').join(' '));
  };
  const namedByText = ['a', 'button', 'summary', 'label', 'legend', 'caption', 'th', 'td', 'option', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6'];
  const rolesNamedByText = ['button', 'link', 'tab', 'menuitem', 'option', 'checkbox', 'radio', 'switch'];
  const nameOf = (element: Element): string => {
    const label = labelOf(element);
    if (label) return label;
    if (element instanceof HTMLInputElement || element instanceof HTMLSelectElement || element instanceof HTMLTextAreaElement) {
      return clean(element.labels?.[0]?.textContent);
    }
    const byText =
      element.children.length === 0 ||
      namedByText.includes(element.tagName.toLowerCase()) ||
      rolesNamedByText.includes(element.getAttribute('role') ?? '');
    return byText ? clean(element.textContent) : '';
  };
  const own = (element: Element): string => {
    const tag = element.tagName.toLowerCase();
    const id = stableId(element) ? `#${CSS.escape(element.id)}` : '';
    const role = element.hasAttribute('role') ? `[role="${element.getAttribute('role')}"]` : '';
    const testId = element.hasAttribute('data-testid') ? `[data-testid="${element.getAttribute('data-testid')}"]` : '';
    const classes = [...element.classList]
      .filter((name) => !/^(is|has)-/.test(name))
      .map((name) => `.${CSS.escape(name)}`)
      .join('');
    const name = short(nameOf(element));
    return `${tag}${id}${role}${testId}${classes}${name ? ` "${name}"` : ''}`;
  };
  const context = (element: Element): string => {
    for (let ancestor = element.parentElement; ancestor && ancestor !== document.body; ancestor = ancestor.parentElement) {
      const label = labelOf(ancestor);
      if (label) return `${ancestor.tagName.toLowerCase()} "${short(label)}"`;
      if (stableId(ancestor)) return `${ancestor.tagName.toLowerCase()}#${CSS.escape(ancestor.id)}`;
    }
    return '';
  };
  const describe = (element: Element): string => {
    const where = context(element);
    return `${where ? `${where} > ` : ''}${own(element)}`.replace(/_r_[0-9a-z]*_/g, '_r_*_');
  };

  const html = document.documentElement;
  const elements: string[] = [];
  if (query.kind === 'axe') {
    for (const target of query.targets) {
      let found: Element | null = null;
      if (target.length === 1) {
        const path = typeof target[0] === 'string' ? [target[0]] : target[0];
        let scope: Document | ShadowRoot | null = document;
        for (const selector of path) {
          found = scope?.querySelector(selector) ?? null;
          scope = found?.shadowRoot ?? null;
        }
      }
      elements.push(found ? describe(found) : `unresolved ${JSON.stringify(target)}`);
    }
  } else if (query.kind === 'reflow') {
    const limit = html.clientWidth;
    const walk = (parent: Element) => {
      for (const child of parent.children) {
        const style = getComputedStyle(child);
        if (style.display === 'none' || style.position === 'fixed') continue;
        const rect = child.getBoundingClientRect();
        if (rect.width > 0 && rect.right + window.scrollX > limit + 0.5) {
          elements.push(describe(child));
          continue;
        }
        if (['auto', 'scroll', 'hidden', 'clip'].includes(style.overflowX)) continue;
        walk(child);
      }
    };
    walk(document.body);
  } else {
    for (const element of document.querySelectorAll(`${query.root}, ${query.root} *`)) {
      if (!(element instanceof HTMLElement)) continue;
      if (element.clientWidth <= 1 || element.clientHeight <= 1) continue;
      const overflow = getComputedStyle(element).overflowX;
      if ((overflow === 'hidden' || overflow === 'clip') && element.scrollWidth > element.clientWidth + 1) {
        elements.push(describe(element));
      }
    }
  }
  return { elements, scrollWidth: html.scrollWidth, clientWidth: html.clientWidth };
}

/**
 * The axe findings of `results` as element keys (see studioElementsInPage):
 * every violation, and every incomplete colour-contrast result. Call it with
 * the page still in the scanned state. Exported for the self-test.
 */
export async function collectStudioAxeFindings(
  page: Page,
  results: AxeResults,
): Promise<{ axe: StudioFinding[]; incomplete: StudioFinding[] }> {
  const reported = [
    ...results.violations.flatMap((result) => result.nodes.map((node) => ({ kind: 'axe' as const, rule: result.id, detail: result.help, node }))),
    ...results.incomplete
      .filter((result) => result.id === 'color-contrast')
      .flatMap((result) =>
        result.nodes.map((node) => ({ kind: 'incomplete' as const, rule: result.id, detail: result.help, cause: axeCause(node), node })),
      ),
  ];
  const { elements } = await page.evaluate(studioElementsInPage, {
    kind: 'axe',
    root: STUDIO_ROOT,
    targets: reported.map(({ node }) => node.target as AxeNode['target']),
  } satisfies ElementQuery);
  const findings = { axe: [] as StudioFinding[], incomplete: [] as StudioFinding[] };
  reported.forEach((found, index) => {
    // An undecided result's key ends with its cause in parentheses.
    const element = found.kind === 'incomplete' ? `${elements[index]} (${found.cause})` : elements[index];
    findings[found.kind].push({ rule: found.rule, element, detail: found.detail });
  });
  return findings;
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
  const findings = await collectStudioAxeFindings(page, results);

  // `findings` is what the allowlist is compared with, keyed and counted:
  // the entries to write (or remove) when triaging a CI run.
  const testInfo = test.info();
  const file = testInfo.outputPath(`axe-${scan}.json`);
  await mkdir(path.dirname(file), { recursive: true });
  const counted = {
    axe: countFindings(findings.axe).map(({ rule, element, count }) => ({ check: 'axe', rule, element, count })),
    'axe-incomplete': countFindings(findings.incomplete).map(({ rule, element, count, detail }) => ({ check: 'axe-incomplete', rule, element, count, detail })),
  };
  await writeFile(
    file,
    `${JSON.stringify(
      { scan, url: results.url, unstuck, findings: counted, violations: results.violations, incomplete: results.incomplete },
      null,
      2,
    )}\n`,
  );
  await testInfo.attach(`axe-${scan}.json`, { path: file, contentType: 'application/json' });

  const problems = [
    ...matchAllowlist(allowlisted(scan, 'axe'), 'axe', findings.axe),
    ...matchAllowlist(allowlisted(scan, 'axe-incomplete'), 'axe-incomplete', findings.incomplete),
  ];
  // Soft: the test still fails, but its later scans run and write their JSON,
  // so one CI run gives the whole triage picture.
  expect.soft(problems, `accessibility scan "${scan}" (details in axe-${scan}.json)`).toEqual([]);
}

type FocusRing = {
  /** outline-style, -width, -color and -offset, for comparing two states. */
  outline: string;
  outlinePainted: boolean;
  outlineAlpha: number;
  boxShadow: string;
  borderColor: string;
};

type FocusStop = { description: string; focused: FocusRing; unfocused: FocusRing; pointer: boolean };

// Reads the focused element's style and, in the same evaluation, the style
// the same element has without focus. A deep clone (form values and
// checked state copied, `name` dropped so that a radio clone cannot uncheck
// its group, `autofocus` dropped) is inserted just before the element, read
// and removed again before the page's scripts can run: the clone matches the
// same rules (same classes, attributes and parent, and the element's
// position among its siblings) except the focus pseudo-classes. Focus does
// not move and no key is pressed. `pointer` says whether the element matches
// :hover or :active, which the clone never does. Returns null when <body> has
// focus.
async function focusStop(page: Page): Promise<FocusStop | null> {
  return page.evaluate(() => {
    const element = document.activeElement;
    if (!(element instanceof HTMLElement) || element === document.body) return null;
    const alpha = (color: string): number => {
      if (color === 'transparent') return 0;
      const slash = /\/\s*([\d.]+)(%?)\s*\)$/.exec(color);
      if (slash) return Number(slash[1]) / (slash[2] ? 100 : 1);
      const rgba = /^rgba\(\s*[^,]+,[^,]+,[^,]+,\s*([\d.]+)\s*\)$/.exec(color);
      return rgba ? Number(rgba[1]) : 1;
    };
    const ring = (node: Element): FocusRing => {
      const style = getComputedStyle(node);
      return {
        outline: [style.outlineStyle, style.outlineWidth, style.outlineColor, style.outlineOffset].join(' '),
        outlinePainted: style.outlineStyle !== 'none' && (Number.parseFloat(style.outlineWidth) || 0) >= 1,
        outlineAlpha: alpha(style.outlineColor),
        boxShadow: style.boxShadow,
        borderColor: [style.borderTopColor, style.borderRightColor, style.borderBottomColor, style.borderLeftColor].join(' '),
      };
    };
    const focused = ring(element);
    const clone = element.cloneNode(true) as HTMLElement;
    clone.removeAttribute('name');
    clone.removeAttribute('autofocus');
    if (element instanceof HTMLInputElement && clone instanceof HTMLInputElement) {
      if (element.type !== 'file') clone.value = element.value;
      clone.checked = element.checked;
      clone.indeterminate = element.indeterminate;
    } else if (
      (element instanceof HTMLSelectElement && clone instanceof HTMLSelectElement) ||
      (element instanceof HTMLTextAreaElement && clone instanceof HTMLTextAreaElement)
    ) {
      clone.value = element.value;
    }
    element.before(clone);
    let unfocused: FocusRing;
    try {
      unfocused = ring(clone);
    } finally {
      clone.remove();
    }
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
      description: `<${element.tagName.toLowerCase()}${element.id ? ` id="${element.id}"` : ''}${role ? ` role="${role}"` : ''}> "${name}"`,
      focused,
      unfocused,
      pointer: element.matches(':hover, :active'),
    };
  });
}

/**
 * Fails unless the focused element shows a visible focus indicator: a
 * difference between its focused style and the unfocused style of the same
 * element (read by focusStop without moving focus), so an outline painted all
 * the time does not count. Under forced colours only the outline counts
 * (box-shadow is not painted and border colours are forced): it must be
 * painted and differ from the unfocused outline. Otherwise a painted outline
 * that is not transparent and differs from the unfocused outline counts, as
 * does a box-shadow or border colour that differs. A transparent outline is
 * not a visible change, even though it differs from the unfocused element's.
 * The pointer is parked first, as before a scan, and the check fails if the
 * element is still hovered or active: a hover style (a border colour, say)
 * would otherwise pass for a focus indicator, since the clone is not hovered.
 */
export async function expectVisibleFocus(page: Page, { forcedColors }: { forcedColors: boolean }): Promise<void> {
  await disableMotion(page);
  await page.mouse.move(0, 0);
  const stop = await focusStop(page);
  expect(stop, 'an element other than <body> has focus').not.toBeNull();
  if (!stop) return;
  const { description, focused, unfocused, pointer } = stop;
  expect(pointer, `${description} is not hovered or active when its focus style is read`).toBe(false);
  const outlineChanged = focused.outline !== unfocused.outline;
  const states = `focused outline ${focused.outline}, unfocused outline ${unfocused.outline}`;
  if (forcedColors) {
    expect(
      await page.evaluate(() => window.matchMedia('(forced-colors: active)').matches),
      'forced colours are emulated (page.emulateMedia({ forcedColors: "active" })) before a forced-colours focus check',
    ).toBe(true);
    expect(focused.outlinePainted && outlineChanged, `${description} has no visible focus indicator under forced colours (${states})`).toBe(true);
    return;
  }
  const visible =
    (focused.outlinePainted && focused.outlineAlpha > 0 && outlineChanged) ||
    focused.boxShadow !== unfocused.boxShadow ||
    focused.borderColor !== unfocused.borderColor;
  expect(
    visible,
    `${description} has no visible focus indicator (no visible outline, box-shadow or border colour that differs from its unfocused style; ${states})`,
  ).toBe(true);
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
    const stop = await focusStop(page);
    if (stop) {
      last = stop.description;
      await expectVisibleFocus(page, { forcedColors });
    } else {
      last = '<body>';
    }
    if (await target.evaluate((node) => node === document.activeElement)) return;
  }
  throw new Error(`not reachable by Tab within ${max} ${backward ? 'Shift+Tab' : 'Tab'} presses; last focused ${last}`);
}

/**
 * Finds overflowing elements and gives each one's element key (see
 * studioElementsInPage); elements that share a key are listed once each, so
 * the checks count them. `reflow` reports the outermost elements under <body>
 * whose right edge is past the viewport (not descending into elements that
 * scroll or clip their own overflow); `clip` reports elements inside the
 * Studio whose overflow-x is hidden or clip and whose content is wider than
 * their box (visually-hidden 1x1 px helpers are skipped). Exported for the
 * self-test.
 */
export async function collectOverflowTargets(
  page: Page,
  kind: 'reflow' | 'clip',
): Promise<{ targets: string[]; scrollWidth: number; clientWidth: number }> {
  const { elements: targets, scrollWidth, clientWidth } = await page.evaluate(studioElementsInPage, {
    kind,
    root: STUDIO_ROOT,
  } satisfies ElementQuery);
  return { targets, scrollWidth, clientWidth };
}

/**
 * Fails for each outermost element under <body> that extends past the
 * viewport's right edge unless a `reflow` allowlist entry for `scan` lists its
 * key with the number of elements that have it, and when the page scrolls
 * horizontally with no such element. Content that scrolls inside its own
 * container (a data table's wrapper) is allowed.
 */
export async function expectNoPageHorizontalScroll(page: Page, scan: string): Promise<void> {
  assertKnownScan(scan);
  await settle(page);
  const { targets, scrollWidth, clientWidth } = await collectOverflowTargets(page, 'reflow');
  const problems = matchAllowlist(
    allowlisted(scan, 'reflow'),
    'reflow',
    targets.map((element) => ({ rule: 'page-horizontal-scroll', element, detail: 'extends past the viewport' })),
  );
  if (targets.length === 0 && scrollWidth > clientWidth) {
    problems.push(`page-horizontal-scroll: the page scrolls horizontally (${scrollWidth} > ${clientWidth}) but no element was found`);
  }
  expect.soft(problems, `reflow check "${scan}"`).toEqual([]);
}

/**
 * Fails for each element inside the Policy Studio whose overflow-x is hidden
 * or clip and whose content is wider than its box, unless a `clip` allowlist
 * entry for `scan` lists its key with the number of elements that have it.
 * Visually-hidden helpers are skipped.
 */
export async function expectNoClippedContent(page: Page, scan: string): Promise<void> {
  assertKnownScan(scan);
  await settle(page);
  const { targets } = await collectOverflowTargets(page, 'clip');
  const problems = matchAllowlist(
    allowlisted(scan, 'clip'),
    'clip',
    targets.map((element) => ({ rule: 'clipped-overflow', element, detail: 'content wider than its clipping box' })),
  );
  expect.soft(problems, `clipping check "${scan}"`).toEqual([]);
}
