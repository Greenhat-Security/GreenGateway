# GreenGateway Admin UI

This is the Vite + React + TypeScript admin UI scaffold. It is built as a separate npm project and embedded into the Rust gateway binary for production serving at the configured admin prefix, which defaults to `/admin`.

## Development

Run the Rust backend and Vite dev server side by side:

```sh
AUDIT_SQLITE_PATH=target/dev-audit.sqlite cargo run
```

```sh
cd admin-ui
node ../scripts/npm-script-policy.mjs install admin-ui
npm run dev
```

Open the Vite URL at `http://127.0.0.1:5173/admin/`. The Vite dev server proxies the default `/v1/admin` API calls to `http://127.0.0.1:8080`.

To point the dev proxy at another backend:

```sh
GREENGATEWAY_BACKEND_URL=http://127.0.0.1:9090 npm run dev
```

Production builds are produced by:

```sh
npm run build
```

The gateway Cargo build script also runs the reviewed npm installer (`scripts/npm-script-policy.mjs`) and `npm run build` so `cargo build --workspace` can produce a binary with embedded admin assets from a fresh checkout.

## Policy Studio

The Policy Studio (`/admin/policy/studio`) edits a whole policy in one of the operator's server-side drafts. Every edit is validated by the gateway as it is typed, the draft is saved and published under its strong ETags, and the candidate stays in page memory only. Its behavior, permissions and conflict handling are described under [Server-side policy drafts](../docs/configuration.md#policy_file) in the configuration reference.

Its Simulate, Test, Impact and Optimize views judge the open draft's candidate, unsaved edits included, or the live policy, through the gateway's simulation, policy test, replay job and validation endpoints. They change nothing, keep their cases, results and jobs in page memory only, and show missing, incomplete and undecided answers as their own states rather than as zero or a pass.

## Accessibility checks

The Policy Studio's Playwright tests gate its accessibility. They run in the required `admin-ui` CI job: the mocked tests in `tests/policy-studio-accessibility.screenshot.spec.ts`, plus scans added to the Studio, suggestions and live Studio specs, through `npm run screenshots` and the live config `playwright.issue240.config.ts`. The job fails when the Studio:

- has an axe violation of WCAG 2.0 or 2.1 level A or AA inside `main.policy-studio-page`, in light or dark theme, or an incomplete axe text-contrast result;
- scrolls the page horizontally or clips content at 200% zoom (a 640x360 viewport, half the suite's 1280x720);
- shows no visible focus indicator at a Tab stop of the keyboard flows, in normal colours and under forced colours (the focused style must differ from the same control's unfocused style, read with the pointer parked), or loses the cue of the selected view or section tab under forced colours;
- still has a transition or an animation when the operator asks for reduced motion;
- can no longer be driven by keyboard alone through editing and saving a draft, switching views, running a simulation, publishing with confirmation and cancel, running the stored suite, and generating an evidence package and reaching its download link.

Not gated: non-text contrast (WCAG 1.4.11) and focus-appearance contrast (2.4.11 and 2.4.13), which axe does not test; the speech of an actual screen reader (the names, roles, states and reading order it is given are compared below). Each scan writes `axe-<scan>.json` under `test-results/`, which CI uploads as the `admin-ui-test-diagnostics` artifact.

Known violations that cannot be fixed small are listed, each with a reason, in `STUDIO_ACCESSIBILITY_ALLOWLIST` in `tests/fixtures/accessibility.ts`. An entry names one rule and one element key in one scan, with how many elements it covers: an unlisted finding fails, a different number of elements fails, and an entry whose violation no longer occurs fails the test as stale. An entry is fixed or removed, never widened. Every check (axe, reflow and clipping) keys an element the same way, by its nearest labelled ancestor, its tag, stable id, role and component classes, and its accessible name, never by a React `useId` value or a position, so unrelated changes to the Studio do not make entries stale; the `findings` in each `axe-<scan>.json` are already keyed and counted. Axe scans run from the top of the page with every sticky element (the top bar, the Studio's aside) laid out as it is when not stuck, so no result depends on where the test scrolled; and each scan runs after explicit assertions on the state it names, never a fixed wait. The focus check compares each focus stop's style with the unfocused style of the same element, so an outline that is painted all the time does not count as a focus indicator, and it parks the pointer first and fails if the control is still hovered, so a hover style does not count either. An incomplete contrast result's key ends with the cause axe gives (for example `(shortTextContent)`), so an entry allows that cause only, and a leading ordinal in a label (a rule card's `#1`) is keyed as `#<n>`. The allowlist is triaged from the Linux CI output only: the system font stack gives different text metrics on other platforms, so a local Windows or macOS run may disagree with it.

## Visual baselines

`tests/policy-studio-visual.screenshot.spec.ts` compares Policy Studio with committed baselines in `tests/__screenshots__/`: a `.png` of the whole page, and a `.yml` of the accessibility tree inside `main`, which is what a screen reader reads from. It covers the rule editor, the rule editor with a gateway diagnostic, a simulation result (wide and narrow), a replay's impact, and the findings in dark theme. It runs in `admin-ui` through `npm run screenshots`. More than 200 differing pixels, any difference in the tree, or a missing baseline fails the job; the expected, actual and diff images are in the `admin-ui-test-diagnostics` artifact.

After an intended change, update the baselines on Linux and review them with the rest of the diff:

```sh
npm run screenshots -- policy-studio-visual --update-snapshots=changed
```

The spec replaces the app's system font stack with Liberation and FreeFont, which `playwright install --with-deps` provides on Linux, and `tests/fixtures/fonts.conf` fixes how the browser draws them; the spec is skipped elsewhere. The other `*.screenshot.spec.ts` files capture images for review and compare none of them.

## Connections, Inventory, and Playground

The embedded UI includes the managed Connections inventory/editor, unified
capability inventory, and constrained tool playground. These surfaces are
redacted clients of the same authenticated, permission-checked admin APIs used
in production; they do not reveal stored secret values or provide arbitrary
upstream request controls.

For operator workflows and security boundaries, see:

- [Connections admin guide](../docs/connections/admin-guide.md)
- [Connections operator guide](../docs/connections/operator-guide.md)
- [Connections migration and rollback](../docs/connections/migration.md)
- [Configuration reference](../docs/configuration.md)

Local UI development still needs a running gateway with a configured
`POLICY_FILE` and the relevant `admin:connections:*` / `admin:tools:*`
permissions. Leaving `CONNECTIONS_SQLITE_PATH` unset is a valid read-only test
state: legacy projections may be visible, while managed Connection and local
secret mutations remain unavailable.
