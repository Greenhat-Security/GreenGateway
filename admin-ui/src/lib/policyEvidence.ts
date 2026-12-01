import { AdminApiError, adminFetchJsonResponse, adminFetchResponse } from './api';
import { adminApiUrl } from './config';
import { isPolicyDraftId } from './policyDrafts';
import { isBoundedText, isCode, isCount, isJsonObject } from './policyRuns';

export const POLICY_EVIDENCE_READ = 'admin:policy:evidence:read';
const MEDIA_TYPE = 'application/vnd.greengateway.policy-evidence+json';
const HEADER = 'x-greengateway-policy-evidence-';
const MAX_PACKAGE_BYTES = 4 * 1024 * 1024;
const MAX_LISTED_RUNS = 256;
const RUN_ID_PATTERN = /^evr_[0-9a-f]{32}$/;
const TIME_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const POLICY_ETAG_PATTERN = /^"sha256:[0-9a-f]{64}"$/;
const DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;

export type EvidenceCandidate =
  | { publication: { version: number } }
  | { draft: { draft_id: string; draft_etag: string } };

export type EvidenceSections = {
  analysis?: true;
  suite?: Record<string, unknown>;
  simulation?: { cases: readonly Record<string, unknown>[] };
  replay_job_id?: string;
};

export type EvidencePackage = {
  packageBlob: Blob;
  filename: string;
  subject: string;
  completeness: 'complete' | 'incomplete';
  limitations: string[];
  digest: string;
  trustStatement: string;
  markdown: string;
  // The stored run the gateway reported for these bytes, or null when the
  // response did not name one in well-formed headers.
  run: { id: string; expiresAt: string } | null;
};

// One stored run as `GET .../policy/evidence` lists it: metadata only,
// never the package.
export type StoredEvidenceRun = (
  | { candidate_kind: 'publication'; publication_version: number }
  | { candidate_kind: 'draft'; draft_id: string; draft_revision: number }
) & {
  run_id: string;
  policy_etag: string;
  report_digest: string;
  completeness: 'complete' | 'incomplete';
  sections: { tests: boolean; simulation: boolean; analysis: boolean; replay: boolean };
  package_bytes: number;
  created_at: string;
  expires_at: string;
};

export type StoredEvidenceRunList = {
  runs: StoredEvidenceRun[];
  limits: { ttl_seconds: number; max_evidence_runs_per_owner: number; max_evidence_runs: number };
};

// What a package response must match. A new package is checked against the
// request; a stored one against the run it was listed as.
type ExpectedPackage = (
  | { kind: 'publication'; publicationVersion: number }
  | { kind: 'draft'; draftId: string; draftEtag?: string; draftRevision?: number }
) & {
  reportDigest?: string;
  runId?: string;
  completeness?: 'complete' | 'incomplete';
};

export async function fetchPolicyEvidence(
  candidate: EvidenceCandidate,
  sections: EvidenceSections,
  signal: AbortSignal,
): Promise<EvidencePackage> {
  const expected: ExpectedPackage = 'draft' in candidate
    ? { kind: 'draft', draftId: candidate.draft.draft_id, draftEtag: candidate.draft.draft_etag }
    : { kind: 'publication', publicationVersion: candidate.publication.version };
  const { body } = await adminFetchResponse(adminApiUrl('/policy/evidence'), {
    method: 'POST',
    cache: 'no-store',
    headers: { Accept: MEDIA_TYPE, 'Content-Type': 'application/json' },
    body: JSON.stringify({ schema_version: 'policy-evidence-request.v1', ...candidate, ...sections }),
    signal,
  }, response => readPackage(response, expected));
  return body;
}

export async function fetchStoredPolicyEvidenceRuns(signal: AbortSignal): Promise<StoredEvidenceRunList> {
  const response = await adminFetchJsonResponse<unknown>(
    adminApiUrl('/policy/evidence'),
    { signal, cache: 'no-store' },
  );
  return projectRunList(response.body);
}

export async function fetchStoredPolicyEvidence(
  run: StoredEvidenceRun,
  signal: AbortSignal,
): Promise<EvidencePackage> {
  if (!RUN_ID_PATTERN.test(run.run_id)) throw invalidPackage();
  const identity: ExpectedPackage = run.candidate_kind === 'draft'
    ? { kind: 'draft', draftId: run.draft_id, draftRevision: run.draft_revision }
    : { kind: 'publication', publicationVersion: run.publication_version };
  const { body } = await adminFetchResponse(adminApiUrl(`/policy/evidence/${run.run_id}`), {
    cache: 'no-store',
    headers: { Accept: MEDIA_TYPE },
    signal,
  }, response => readPackage(response, {
    ...identity, reportDigest: run.report_digest, runId: run.run_id, completeness: run.completeness,
  }));
  return body;
}

export const STORED_LIST_REFUSED = 'This session cannot list stored evidence packages.';
export const STORED_FETCH_REFUSED = 'This session lacks a permission this stored package requires.';

// The response can contain unreviewed diagnostic text, including values
// from an intermediate proxy. Only fixed UI text and HTTP status are shown.
export function storedListFailure(error: unknown): string {
  if (!(error instanceof AdminApiError)) return 'The list of stored evidence packages could not be read.';
  switch (error.status) {
    case 401: return 'Sign in again to see your stored evidence packages.';
    case 403: return STORED_LIST_REFUSED;
    case 429: return 'The gateway is busy. Try again later.';
    case 503: return 'Stored evidence packages are unavailable right now. Try again later.';
    default: return `The gateway could not list stored evidence packages (HTTP ${error.status}).`;
  }
}

export function storedFailure(error: unknown): string {
  if (!(error instanceof AdminApiError)) return 'The stored package could not be read.';
  switch (error.status) {
    case 401: return 'Sign in again to download a stored evidence package.';
    case 403: return STORED_FETCH_REFUSED;
    case 404: return 'This stored package was not found. It may have expired.';
    case 410: return 'This stored package has expired.';
    case 429: return 'The gateway is busy. Try again later.';
    case 503: return 'The gateway could not release the stored package. Try again later.';
    default: return `The gateway could not release the stored package (HTTP ${error.status}).`;
  }
}

function invalidPackage(): Error {
  return new Error('The gateway returned an invalid or mismatched evidence package.');
}

async function readPackage(response: Response, expected: ExpectedPackage): Promise<EvidencePackage> {
  const { headers } = response;
  const invalid = invalidPackage;
  if (!response.body || headers.get('content-type')?.split(';')[0] !== MEDIA_TYPE) {
    throw invalid();
  }
  // Stop even a chunked response at the gateway's documented limit. Save
  // the bytes received, so downloading never reserializes the report.
  const reader = response.body.getReader();
  const chunks: BlobPart[] = [];
  let bytes = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      if (bytes > MAX_PACKAGE_BYTES) {
        await reader.cancel();
        throw invalid();
      }
      chunks.push(chunk.value.slice());
    }
  } finally {
    reader.releaseLock();
  }
  const packageBlob = new Blob(chunks, { type: MEDIA_TYPE });
  let value: unknown;
  try {
    value = JSON.parse(await packageBlob.text()) as unknown;
  } catch {
    throw invalid();
  }
  if (!isJsonObject(value) || value.schema_version !== 'policy-evidence.v1' ||
      !isJsonObject(value.report) || value.report.schema_version !== 'policy-evidence-report.v1' ||
      !Array.isArray(value.manifest) || !isBoundedText(value.report_markdown, MAX_PACKAGE_BYTES)) {
    throw invalid();
  }
  const { report } = value;
  const { kind } = expected;
  const completeness = report.completeness;
  const digest = headers.get(HEADER + 'digest');
  if (report.candidate_kind !== kind || headers.get(HEADER + 'candidate-kind') !== kind ||
      (completeness !== 'complete' && completeness !== 'incomplete') ||
      headers.get(HEADER + 'completeness') !== completeness ||
      (expected.completeness !== undefined && completeness !== expected.completeness) ||
      !Array.isArray(report.limitations) || !report.limitations.every(isCode) ||
      (report.limitations.length === 0) !== (completeness === 'complete') ||
      !isJsonObject(report.trust) || report.trust.signed !== false ||
      !isBoundedText(report.trust.statement, 4096) ||
      !digest || !DIGEST_PATTERN.test(digest) ||
      (expected.reportDigest !== undefined && digest !== expected.reportDigest) ||
      !isJsonObject(value.manifest[0]) || value.manifest[0].name !== 'report' ||
      value.manifest[0].digest !== digest) {
    throw invalid();
  }
  const runId = headers.get(HEADER + 'run-id');
  const runExpiresAt = headers.get(HEADER + 'run-expires-at');
  if (expected.runId !== undefined && runId !== expected.runId) throw invalid();
  const run = runId !== null && RUN_ID_PATTERN.test(runId) &&
    runExpiresAt !== null && TIME_PATTERN.test(runExpiresAt)
    ? { id: runId, expiresAt: runExpiresAt } : null;
  let subject: string;
  if (expected.kind === 'draft') {
    // A listed run does not hold the draft ETag, so only a new package
    // compares it; a stored one compares the revision instead.
    if (!isJsonObject(report.draft) || report.draft.draft_id !== expected.draftId ||
        (expected.draftEtag !== undefined && report.draft.draft_etag !== expected.draftEtag) ||
        typeof report.draft.revision !== 'number' || !Number.isSafeInteger(report.draft.revision) ||
        report.draft.revision < 1 ||
        (expected.draftRevision !== undefined && report.draft.revision !== expected.draftRevision)) {
      throw invalid();
    }
    subject = `Draft ${expected.draftId}, revision ${report.draft.revision}`;
  } else {
    if (!isJsonObject(report.publication) || report.publication.version !== expected.publicationVersion) {
      throw invalid();
    }
    subject = `Publication ${expected.publicationVersion}`;
  }
  return {
    packageBlob, filename: kind === 'draft' ? 'policy-draft-evidence.json' : 'policy-evidence.json',
    subject, digest, completeness, limitations: report.limitations, trustStatement: report.trust.statement,
    markdown: value.report_markdown, run,
  };
}

// All or nothing, as the draft list is: one malformed entry refuses the
// whole response, so nothing unchecked reaches the page.
function projectRunList(body: unknown): StoredEvidenceRunList {
  const invalid = () => new Error('Invalid policy evidence run list response.');
  if (!isJsonObject(body) || !Array.isArray(body.runs) || body.runs.length > MAX_LISTED_RUNS ||
      !isJsonObject(body.limits)) {
    throw invalid();
  }
  const { limits } = body;
  if (!isCount(limits.ttl_seconds) || !isCount(limits.max_evidence_runs_per_owner) ||
      !isCount(limits.max_evidence_runs)) {
    throw invalid();
  }
  const runs: StoredEvidenceRun[] = [];
  const seen = new Set<string>();
  for (const entry of body.runs) {
    const run = projectRun(entry);
    if (run === null || seen.has(run.run_id)) throw invalid();
    seen.add(run.run_id);
    runs.push(run);
  }
  return {
    runs,
    limits: {
      ttl_seconds: limits.ttl_seconds,
      max_evidence_runs_per_owner: limits.max_evidence_runs_per_owner,
      max_evidence_runs: limits.max_evidence_runs,
    },
  };
}

function projectRun(entry: unknown): StoredEvidenceRun | null {
  if (!isJsonObject(entry) || !isJsonObject(entry.sections)) return null;
  const { sections } = entry;
  if (typeof entry.run_id !== 'string' || !RUN_ID_PATTERN.test(entry.run_id) ||
      typeof entry.policy_etag !== 'string' || !POLICY_ETAG_PATTERN.test(entry.policy_etag) ||
      typeof entry.report_digest !== 'string' || !DIGEST_PATTERN.test(entry.report_digest) ||
      (entry.completeness !== 'complete' && entry.completeness !== 'incomplete') ||
      typeof sections.tests !== 'boolean' || typeof sections.simulation !== 'boolean' ||
      typeof sections.analysis !== 'boolean' || typeof sections.replay !== 'boolean' ||
      !isCount(entry.package_bytes) ||
      typeof entry.created_at !== 'string' || !TIME_PATTERN.test(entry.created_at) ||
      typeof entry.expires_at !== 'string' || !TIME_PATTERN.test(entry.expires_at)) {
    return null;
  }
  const common = {
    run_id: entry.run_id,
    policy_etag: entry.policy_etag,
    report_digest: entry.report_digest,
    completeness: entry.completeness === 'complete' ? 'complete' as const : 'incomplete' as const,
    sections: {
      tests: sections.tests, simulation: sections.simulation,
      analysis: sections.analysis, replay: sections.replay,
    },
    package_bytes: entry.package_bytes,
    created_at: entry.created_at,
    expires_at: entry.expires_at,
  };
  if (entry.candidate_kind === 'publication') {
    if (!isPositive(entry.publication_version) || 'draft_id' in entry || 'draft_revision' in entry) return null;
    return { ...common, candidate_kind: 'publication', publication_version: entry.publication_version };
  }
  if (entry.candidate_kind === 'draft') {
    if (!isPolicyDraftId(entry.draft_id) || !isPositive(entry.draft_revision) ||
        'publication_version' in entry) {
      return null;
    }
    return { ...common, candidate_kind: 'draft', draft_id: entry.draft_id, draft_revision: entry.draft_revision };
  }
  return null;
}

function isPositive(value: unknown): value is number {
  return isCount(value) && value >= 1;
}
