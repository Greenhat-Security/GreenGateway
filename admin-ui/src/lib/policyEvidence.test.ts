import { afterEach, expect, it, vi } from 'vitest';

import { AdminApiError } from './api';
import {
  fetchPolicyEvidence,
  fetchStoredPolicyEvidence,
  fetchStoredPolicyEvidenceRuns,
  storedFailure,
  storedListFailure,
  type StoredEvidenceRun,
} from './policyEvidence';

const MEDIA_TYPE = 'application/vnd.greengateway.policy-evidence+json';
const RUN_ID = `evr_${'e'.repeat(32)}`;
const DIGEST = `sha256:${'a'.repeat(64)}`;
const DRAFT_ID = `pd_${'d'.repeat(32)}`;
const EXPIRES = '2026-12-01T11:00:00Z';

afterEach(() => vi.unstubAllGlobals());

it('cancels an oversized chunked package before reading or parsing the remainder', async () => {
  const cancel = vi.fn();
  const response = new Response(new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(4 * 1024 * 1024));
      controller.enqueue(new Uint8Array(1));
    },
    cancel,
  }), { headers: { 'content-type': MEDIA_TYPE } });
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response));
  await expect(fetchPolicyEvidence({ publication: { version: 1 } }, {}, new AbortController().signal))
    .rejects.toThrow('invalid or mismatched evidence package');
  expect(cancel).toHaveBeenCalledOnce();
});

it('reads the run headers only when both are well formed', async () => {
  const cases: Array<[Record<string, string>, { id: string; expiresAt: string } | null]> = [
    [{ 'run-id': RUN_ID, 'run-expires-at': EXPIRES }, { id: RUN_ID, expiresAt: EXPIRES }],
    [{ 'run-id': RUN_ID, 'run-expires-at': '2026-12-01T11:00:00.123456789Z' },
      { id: RUN_ID, expiresAt: '2026-12-01T11:00:00.123456789Z' }],
    [{}, null],
    [{ 'run-id': RUN_ID }, null],
    [{ 'run-expires-at': EXPIRES }, null],
    [{ 'run-id': `evr_${'e'.repeat(31)}`, 'run-expires-at': EXPIRES }, null],
    [{ 'run-id': `evr_${'E'.repeat(32)}`, 'run-expires-at': EXPIRES }, null],
    [{ 'run-id': RUN_ID, 'run-expires-at': '2026-12-01 11:00:00Z' }, null],
    [{ 'run-id': RUN_ID, 'run-expires-at': '2026-12-01T11:00:00+01:00' }, null],
    [{ 'run-id': RUN_ID, 'run-expires-at': 'javascript:alert(1)' }, null],
  ];
  for (const [headers, run] of cases) {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(packageResponse(publicationPackage(), headers)));
    const evidence = await fetchPolicyEvidence({ publication: { version: 7 } }, {}, new AbortController().signal);
    expect(evidence.run).toEqual(run);
    expect(evidence.digest).toBe(DIGEST);
  }
});

it('accepts a stored run list only whole and well formed', async () => {
  const draft = storedRun({
    candidate_kind: 'draft', publication_version: undefined, draft_id: DRAFT_ID, draft_revision: 3,
    run_id: `evr_${'f'.repeat(32)}`,
  });
  const good = { runs: [storedRun(), draft], limits: LIMITS };
  stubJson(good);
  const list = await fetchStoredPolicyEvidenceRuns(new AbortController().signal);
  expect(list.limits).toEqual(LIMITS);
  expect(list.runs.map(run => run.run_id)).toEqual([RUN_ID, `evr_${'f'.repeat(32)}`]);
  expect(list.runs[1]).toMatchObject({ candidate_kind: 'draft', draft_id: DRAFT_ID, draft_revision: 3 });
  const [input, init] = vi.mocked(fetch).mock.calls[0];
  expect(String(input)).toBe('/v1/admin/policy/evidence');
  expect(init).toMatchObject({ cache: 'no-store' });
  expect(init?.method ?? 'GET').toBe('GET');

  const invalid: unknown[] = [
    null,
    { runs: [] },
    { runs: {}, limits: LIMITS },
    { runs: Array.from({ length: 257 }, () => storedRun()), limits: LIMITS },
    { runs: [], limits: { ...LIMITS, ttl_seconds: -1 } },
    { runs: [], limits: { ...LIMITS, max_evidence_runs: 1.5 } },
    { runs: [], limits: { ttl_seconds: 3600, max_evidence_runs_per_owner: 8 } },
    { runs: [storedRun(), storedRun({ run_id: `evr_${'e'.repeat(31)}` })], limits: LIMITS },
    { runs: [storedRun({ run_id: `evr_${'e'.repeat(33)}` })], limits: LIMITS },
    { runs: [storedRun({ candidate_kind: 'inline' })], limits: LIMITS },
    { runs: [storedRun({ publication_version: 0 })], limits: LIMITS },
    { runs: [storedRun({ publication_version: '7' })], limits: LIMITS },
    { runs: [storedRun({ draft_id: DRAFT_ID, draft_revision: 1 })], limits: LIMITS },
    { runs: [{ ...draft, draft_id: 'pd_short' }], limits: LIMITS },
    { runs: [{ ...draft, draft_revision: 0 }], limits: LIMITS },
    { runs: [{ ...draft, publication_version: 7 }], limits: LIMITS },
    { runs: [storedRun({ policy_etag: `"sha256:${'b'.repeat(65)}"` })], limits: LIMITS },
    { runs: [storedRun({ policy_etag: `sha256:${'b'.repeat(64)}` })], limits: LIMITS },
    { runs: [storedRun({ report_digest: `sha256:${'A'.repeat(64)}` })], limits: LIMITS },
    { runs: [storedRun({ completeness: 'partial' })], limits: LIMITS },
    { runs: [storedRun({ sections: { tests: false, simulation: false, analysis: false } })], limits: LIMITS },
    { runs: [storedRun({ sections: { tests: 1, simulation: false, analysis: false, replay: false } })], limits: LIMITS },
    { runs: [storedRun({ package_bytes: -1 })], limits: LIMITS },
    { runs: [storedRun({ created_at: 'javascript:alert(1)' })], limits: LIMITS },
    { runs: [storedRun({ expires_at: '2026-12-01T11:00:00' })], limits: LIMITS },
    { runs: [storedRun(), storedRun()], limits: LIMITS },
  ];
  for (const body of invalid) {
    stubJson(body);
    await expect(fetchStoredPolicyEvidenceRuns(new AbortController().signal))
      .rejects.toThrow('Invalid policy evidence run list response.');
  }
});

it('fetches a stored package by its listed run id and keeps the bytes', async () => {
  const source = publicationPackage();
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(packageResponse(source, runHeaders())));
  const evidence = await fetchStoredPolicyEvidence(storedRun() as StoredEvidenceRun, new AbortController().signal);
  expect(await evidence.packageBlob.text()).toBe(source);
  expect(evidence.filename).toBe('policy-evidence.json');
  expect(evidence.run).toEqual({ id: RUN_ID, expiresAt: EXPIRES });
  const [input, init] = vi.mocked(fetch).mock.calls[0];
  expect(String(input)).toBe(`/v1/admin/policy/evidence/${RUN_ID}`);
  expect(init).toMatchObject({ cache: 'no-store' });
  expect(new Headers(init?.headers).get('Accept')).toBe(MEDIA_TYPE);
});

it('refuses a fetched package that does not match its listed run', async () => {
  const draftRun = storedRun({
    candidate_kind: 'draft', publication_version: undefined, draft_id: DRAFT_ID, draft_revision: 3,
  }) as StoredEvidenceRun;
  const draftSource = draftPackage(3);
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(packageResponse(draftSource, runHeaders({ 'candidate-kind': 'draft' }))));
  expect((await fetchStoredPolicyEvidence(draftRun, new AbortController().signal)).filename)
    .toBe('policy-draft-evidence.json');

  const publication = storedRun() as StoredEvidenceRun;
  const mismatches: Array<[StoredEvidenceRun, string, Record<string, string>]> = [
    // The digest header differs from the listed report digest.
    [{ ...publication, report_digest: `sha256:${'c'.repeat(64)}` }, publicationPackage(), runHeaders()],
    // The kind differs.
    [draftRun, publicationPackage(), runHeaders()],
    [publication, draftPackage(3), runHeaders({ 'candidate-kind': 'draft' })],
    // The version or revision differs.
    [{ ...publication, publication_version: 8 } as StoredEvidenceRun, publicationPackage(), runHeaders()],
    [{ ...draftRun, draft_revision: 4 } as StoredEvidenceRun, draftSource, runHeaders({ 'candidate-kind': 'draft' })],
    // The run-id header differs or is missing.
    [publication, publicationPackage(), runHeaders({ 'run-id': `evr_${'0'.repeat(32)}` })],
    [publication, publicationPackage(), { ...runHeaders(), 'run-id': '' }],
    // The completeness differs.
    [{ ...publication, completeness: 'incomplete' }, publicationPackage(), runHeaders()],
  ];
  for (const [run, source, headers] of mismatches) {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(packageResponse(source, headers)));
    await expect(fetchStoredPolicyEvidence(run, new AbortController().signal))
      .rejects.toThrow('invalid or mismatched evidence package');
  }
});

it('maps every list and fetch status to its fixed text', () => {
  const rows: Array<[number | null, string, string]> = [
    [401, 'Sign in again to see your stored evidence packages.',
      'Sign in again to download a stored evidence package.'],
    [403, 'This session cannot list stored evidence packages.',
      'This session lacks a permission this stored package requires.'],
    [404, 'The gateway could not list stored evidence packages (HTTP 404).',
      'This stored package was not found. It may have expired.'],
    [410, 'The gateway could not list stored evidence packages (HTTP 410).', 'This stored package has expired.'],
    [429, 'The gateway is busy. Try again later.', 'The gateway is busy. Try again later.'],
    [503, 'Stored evidence packages are unavailable right now. Try again later.',
      'The gateway could not release the stored package. Try again later.'],
    [500, 'The gateway could not list stored evidence packages (HTTP 500).',
      'The gateway could not release the stored package (HTTP 500).'],
    [null, 'The list of stored evidence packages could not be read.', 'The stored package could not be read.'],
  ];
  for (const [status, list, fetched] of rows) {
    const errors = status === null
      ? [new TypeError('private upstream text'), new Error('private upstream text')]
      : [new AdminApiError(status, 'private upstream text', {
        validationErrors: ['private upstream text'],
        details: { reason: 'private upstream text' } as never,
      })];
    for (const error of errors) {
      expect(storedListFailure(error)).toBe(list);
      expect(storedFailure(error)).toBe(fetched);
      expect(storedListFailure(error) + storedFailure(error)).not.toContain('private upstream text');
    }
  }
});

const LIMITS = { ttl_seconds: 3600, max_evidence_runs_per_owner: 8, max_evidence_runs: 32 };

function storedRun(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const run: Record<string, unknown> = {
    run_id: RUN_ID,
    candidate_kind: 'publication',
    publication_version: 7,
    policy_etag: `"sha256:${'b'.repeat(64)}"`,
    report_digest: DIGEST,
    completeness: 'complete',
    sections: { tests: false, simulation: false, analysis: false, replay: false },
    package_bytes: 1234,
    created_at: '2026-12-01T10:00:00Z',
    expires_at: EXPIRES,
    ...overrides,
  };
  for (const key of Object.keys(run)) if (run[key] === undefined) delete run[key];
  return run;
}

function stubJson(body: unknown) {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify(body), {
    headers: { 'content-type': 'application/json' },
  })));
}

function report(candidate: Record<string, unknown>) {
  return JSON.stringify({
    schema_version: 'policy-evidence.v1',
    manifest: [{ name: 'report', digest: DIGEST }],
    report: {
      schema_version: 'policy-evidence-report.v1', ...candidate,
      completeness: 'complete', limitations: [],
      trust: { signed: false, statement: 'This package is unsigned.' },
    },
    report_markdown: '# Evidence',
  });
}

function publicationPackage(): string {
  return report({ candidate_kind: 'publication', publication: { version: 7 } });
}

function draftPackage(revision: number): string {
  return report({
    candidate_kind: 'draft', draft: { draft_id: DRAFT_ID, draft_etag: '"sha256:draft-r3"', revision },
  });
}

function runHeaders(overrides: Record<string, string> = {}): Record<string, string> {
  return { 'run-id': RUN_ID, 'run-expires-at': EXPIRES, ...overrides };
}

function packageResponse(source: string, headers: Record<string, string>): Response {
  const all: Record<string, string> = {
    'content-type': MEDIA_TYPE,
    'x-greengateway-policy-evidence-completeness': 'complete',
    'x-greengateway-policy-evidence-candidate-kind': 'publication',
    'x-greengateway-policy-evidence-digest': DIGEST,
  };
  for (const [name, value] of Object.entries(headers)) all[`x-greengateway-policy-evidence-${name}`] = value;
  return new Response(source, { headers: all });
}
