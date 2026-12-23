# Required CI test evidence

A successful producer must leave its required evidence before its job can pass.
Validation and required uploads use `always()` with that producer's explicit
`outcome == 'success'`. Earlier failures, cancellation, and skipped producers do
not require success-only files. No producer or validator uses
`continue-on-error`. Available failure diagnostics are preserved separately with
best-effort uploads, without changing the original test result.

| Producer | Required successful output and validation | Optional diagnostics / boundary |
| --- | --- | --- |
| Security coverage | `target/security-coverage.json`: the existing coverage-floor checker parses JSON and requires, for every configured source, nonzero line/branch instrumentation and at least the line and branch counts recorded in `.github/security-coverage.json`. Upload absence is an error. | Partial coverage from a failed producer is retained when available. |
| Live admin UI Playwright suite | Distinct JSON report in runner temporary storage; validated nonzero executed attempts agree with each test outcome and aggregate counts, with no interrupted attempts, unexpected tests or global errors. Only `admin-ui/playwright-report/live-summary.json`, containing counts, is uploaded. | Live auth traces remain disabled. Raw reporter JSON may include fixture values and stays outside artifact paths. The Policy Studio fixture keeps everything its gateway writes to stdout and stderr (the info-and-above log and the audit events, which carry no token or key material) in `admin-ui/test-results/policy-studio-live-gateway.log`; `admin-ui-test-diagnostics` retains it when the live step fails, because the screenshot step is then skipped. After a passing live step the screenshot run empties `test-results/` before it starts, so the file is normally absent. |
| Screenshot Playwright suite | A separate temporary JSON report with the same count checks, plus a nonempty `admin-ui/.screenshots/**/*.png` group. Every PNG must pass chunk ordering/length/CRC checks, valid IHDR dimensions and format, palette presence where required, complete IDAT decompression, and scanline length/filter checks. `screenshots-summary.json` records counts and screenshot count. The validator checks both groups independently. | Existing `test-results/` failure diagnostics are optional; absence is normal on success. Hidden-file upload is enabled only for the explicitly selected PNG paths, so `.screenshots` is actually retained. Pixel/layout assertions remain in Playwright. |
| Dev traffic smoke / streamed upload | `artifacts/proxy-load/ci-stream.json` must parse, complete all requested requests, record successful response counts and positive duration, and have no errors or failed assertions. The uploaded `ci-stream-summary.json` retains only bounded counts and timing. | Validation is eligible only when the complete smoke step succeeds; a failure before the streaming scenario does not require this output. Raw configuration, URLs, run IDs and errors are not uploaded. |
| PostgreSQL verified-TLS shard | `postgres-foundation-tls` writes no report: its evidence is the run itself, and the `postgres-foundation` aggregator requires its `success`. Earlier steps generate a throwaway CA and server certificate in runner temporary storage, delete the CA key once it has signed, and start the pinned PostgreSQL 16 with `ssl=on` and a `pg_hba` that rejects `hostnossl`. The test step requires both locator files to be nonempty, fails when any of its suite filters selects no test, and runs the authority-evidence suites with `GATEWAY_TEST_POSTGRES_TLS_CA_FILE` set, under which the harness panics instead of skipping when the DSN locator is missing. `a_verified_tls_run_reaches_its_database_only_over_tls` requires the harness's sessions to be TLS and the server to refuse plaintext. What the shard proves is in [Verified-TLS storage tests](../authority-evidence.md#verified-tls-storage-tests). | On failure the server's last 100 log lines go to the job log. Nothing is uploaded: the certificates, the server key and the DSN file stay in runner temporary storage and are discarded with the runner. |
| HA release matrix | Each of the eight suites emits `gate.log` and runner logs. Existing checks require a completed nonempty suite and elapsed time above the silent-skip boundary. After its suite succeeds, the `ha_rolling_upgrade` leg also requires `scripts/upgrade_pair_evidence.py` to find every pair row's evidence, recorded by the pinned binaries, as `docs/deployment/upgrade-support-matrix.json` publishes it; the check then writes `summary.json`. | The `ha_rolling_upgrade` leg retains the pair manifest, the rows' evidence and the summary as `ha-rolling-upgrade-pair-evidence` on every outcome, as best-effort diagnostics (`if-no-files-found: warn`): the check above, not the upload, is the requirement. The other seven legs declare no separate downloadable report. No leg uploads temporary database or secret files. |
| Nightly HA performance | Existing `${runner.temp}/ha/ha-performance.json` upload remains strict, including on failure; the producer updates its JSON after every measurement. Nonempty test counts, a valid locator and minimum elapsed time are already enforced. | This existing always-on strict upload is unchanged. A previous-night baseline is optional. |
| Nightly HA capacity matrix | The `capacity` step (`id: capacity`) must run exactly one test for more than 60 s. `check-test-evidence.py capacity` then requires every declared cell to be complete. It checks status vocabulary, label vocabularies, count consistency and the matrix shape. Nearest-rank latencies must be ordered up to their maximum; the exporter's sketch quantiles for pool acquisition are ordered among themselves only, because a sketch p99 can sit just above the exact maximum. It then writes `${runner.temp}/ha/ha-capacity.json` from an allowlist of bounded fields. That file is uploaded as `ha-capacity` with `if-no-files-found: error`. Validation and upload use `always() && steps.capacity.outcome == 'success'`. Latency, refusal rates and pool waits are recorded and never compared with a threshold. | When the producer did not succeed, or the validator (`id: capacity_evidence`) rejected its report, the producer's own report, rewritten after every cell with fixed reason codes, is retained best-effort as `ha-capacity-diagnostics`. That file is the producer's sanitized output as written, not the allowlisted rebuild. Neither file carries URLs, ports, DSNs, role or database names, tokens, request IDs, statement text or error messages. |
| Nightly policy load | `scripts/policy-load-budget.mjs` writes `${runner.temp}/policy-load.json` before its [budgets](../performance/policy-load.md) decide the exit code, and fails when a request was not served or the replay and analysis bounds were not reached. The upload is strict, including on failure. | Latencies, counts and memory only; no request, token or policy content. |
| Production qualification kit | [The qualification procedure](qualification.md) writes JSON records under `artifacts/qualification/<run-id>/`; `scripts/qualification.py` scans each record it writes for secret-shaped content first, and its evidence check scans every listed record again. The required `dev-traffic-smoke` job runs the kit's offline tests and validates its example profile, probe plan and evidence template. | No required CI job runs a drill against a cluster. The manual `qualification-reference` workflow ([reference run](qualification.md#reference-run)) runs the Part 1 drills, Part 2's database failover, point-in-time restore and, given a promoted predecessor release, upgrade drills, and Part 3's load, alert and audit-outage drills on a throwaway kind cluster and uploads only `evidence.json`, labelled `reference`, and the load drill's `slo-summary.json`, for 7 days and only after the evidence check accepts them; its raw records stay on the runner. That evidence qualifies no platform. Target-environment results are #389 evidence and stay in the operator's restricted evidence store. |
| Manual proxy load / resilience | Commands in [the performance guide](../performance/proxy-baseline.md) emit JSON in `artifacts/proxy-load/<timestamp>/`; preserve the selected run with its release evidence. | These commands are not run by the ordinary PR job. Target-environment capacity and recovery approval remain #389. |
| Release image checks | Candidate scanning, provenance/SBOM verification and preview runtime checks retain their existing strict artifacts and independent validators. | No release/promotion contract is relaxed by test-evidence handling. |

The CI commands explicitly enable Playwright's built-in JSON reporter. Neither
Playwright configuration previously enabled an HTML reporter; merely naming
`playwright-report/` in an upload did not produce a report. The new files in that
directory are counts-only JSON summaries, not HTML or raw test output. No new
assertion requires credentials, sensitive traces or local secret files.

Offline validation requires the Python and PyYAML versions pinned in
`build-tools.json` (Python 3.13.15 and PyYAML 6.0.3). Install the dependency before
running the existing suite; CI uses the same pin:

```sh
python -m pip install PyYAML==6.0.3
python scripts/test_security_gates.py
```

The fixtures cover complete evidence, missing groups, empty/invalid files,
truncated PNGs, empty/skipped/failed test runs, optional diagnostic absence,
counts-only redaction and producer eligibility. A real admin UI and coverage CI
run is required when changing producer paths, reporters or upload behavior.

## Evidence content checks

Playwright test outcomes are recomputed from `expectedStatus` and each
`results[].status` using the pinned reporter's outcome rules. A claimed
`expected` result with only a skipped or unexpectedly failed attempt cannot pass.
The total must include at least one executed attempt (`passed`, `failed`, or
`timedOut`); empty or entirely skipped reports fail. An interrupted attempt fails
evidence validation even when Playwright reports it as a skipped test and the
report also contains completed tests. Producer eligibility remains unchanged,
so this does not require success artifacts from an interrupted CI producer.

Expected failures and retries remain supported. CI currently permits Playwright
`flaky` outcomes, including a failed attempt followed by an expected skip; this
validator verifies that classification without introducing a new flaky-test
policy. When Playwright changes, compare these rules with the pinned reporter's
`computeTestCaseOutcome` and rerun the outcome fixtures.

PNG validation checks structural and compressed scanline integrity. It accepts
legal grayscale, RGB, palette, grayscale-alpha and RGBA bit depths, including
Adam7 interlacing and consecutive IDAT chunks. It rejects missing image data,
broken checksums, malformed ordering, invalid compressed streams, truncated or
extra scanlines, invalid row filters and bytes after IEND. Each screenshot is
limited to 32 MiB of input and 128 MiB of decompressed scanline data; reads and
decompression are bounded before accepting the image. Oversized output fails
with a safe error and must be deliberately reviewed if future screenshots need
larger bounds.

This is not a pixel/layout assertion or a full semantic validator of ancillary
PNG metadata; those checks remain in the browser tests. Reports still retain
only counts. Raw test messages, fixture values, URL locators and PNG metadata
are not copied into summaries or validation errors. These content checks
change no producer path, upload eligibility, retention setting or optional
diagnostic requirement. The nightly capacity matrix's own controls are in the
table above.
