import { useEffect, useId, useRef, useState, type FormEvent } from 'react';

import { AdminApiError } from '../../../lib/api';
import type { PolicyDraft } from '../../../lib/policyDrafts';
import {
  fetchPolicyEvidence, fetchStoredPolicyEvidence, fetchStoredPolicyEvidenceRuns, POLICY_EVIDENCE_EXPORT,
  SIGN_REFUSED, SIGNATURE_LIMITATION, signFailure, signPolicyEvidence, STORED_FETCH_REFUSED, STORED_LIST_REFUSED,
  storedFailure, storedListFailure, type EvidenceAttestation, type EvidenceCandidate, type EvidencePackage,
  type StoredEvidenceRun, type StoredEvidenceRunList,
} from '../../../lib/policyEvidence';
import { CheckboxOption, formatDuration } from './common';
import {
  casesWithoutExpectation,
  MAX_SIMULATION_CASES,
  MAX_SUITE_CASES,
  simulationCases,
  type SuiteParse,
} from './suite';

type EvidenceRejection = 'list' | 'fetch' | 'sign' | null;

export function EvidencePanel({
  draft, draftBlocked, suite, canSimulate, canAnalyze, canReplay, canSign, evidenceRejected, onEvidenceRejected,
}: {
  draft: PolicyDraft | null;
  draftBlocked: boolean;
  suite: SuiteParse;
  canSimulate: boolean;
  canAnalyze: boolean;
  canReplay: boolean;
  canSign: boolean;
  // A stored-evidence 403 the view keeps across the remount that the
  // capability reload causes, so the refused request is not repeated.
  evidenceRejected: EvidenceRejection;
  onEvidenceRejected: (rejection: EvidenceRejection) => void;
}) {
  const [kind, setKind] = useState<'draft' | 'publication'>(draft ? 'draft' : 'publication');
  const [version, setVersion] = useState('');
  const [tests, setTests] = useState(false);
  const [simulate, setSimulate] = useState(false);
  const [analysis, setAnalysis] = useState(false);
  const [replay, setReplay] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<EvidencePackage | null>(null);
  const [error, setError] = useState(() => evidenceRejected === 'fetch' ? STORED_FETCH_REFUSED
    : evidenceRejected === 'sign' ? SIGN_REFUSED : '');
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);
  const [stored, setStored] = useState<StoredEvidenceRunList | null>(null);
  const [listLoading, setListLoading] = useState(false);
  const [listError, setListError] = useState('');
  const listRequest = useRef<AbortController | null>(null);
  // The run whose fetch just settled: its button, or the section heading
  // when the run is no longer listed, takes focus once the panel is idle.
  const [focusRun, setFocusRun] = useState<string | null>(null);
  const fetchButtons = useRef(new Map<string, HTMLButtonElement>());
  const storedHeading = useRef<HTMLHeadingElement | null>(null);

  async function loadStored() {
    listRequest.current?.abort();
    const request = new AbortController();
    listRequest.current = request;
    setListLoading(true);
    try {
      const list = await fetchStoredPolicyEvidenceRuns(request.signal);
      if (!request.signal.aborted) {
        setStored(list);
        setListError('');
        // A list that loads, here after a generated package, ends a refusal.
        if (evidenceRejected === 'list') onEvidenceRejected(null);
      }
    } catch (failure) {
      // Before the abort check: the capability reload a 403 starts may
      // already have unmounted this panel.
      if (failure instanceof AdminApiError && failure.status === 403) onEvidenceRejected('list');
      if (!request.signal.aborted) setListError(storedListFailure(failure));
    } finally {
      if (listRequest.current === request) {
        listRequest.current = null;
        if (!request.signal.aborted) setListLoading(false);
      }
    }
  }

  useEffect(() => {
    // The rejection is read once, on mount: a refused list waits for the
    // operator (Try again, or a generated package, which reloads it), and a
    // refused fetch or signature is shown once and then forgotten.
    if (evidenceRejected === 'fetch' || evidenceRejected === 'sign') onEvidenceRejected(null);
    if (evidenceRejected !== 'list') void loadStored();
    return () => listRequest.current?.abort();
  }, []);

  useEffect(() => {
    if (focusRun === null || busy) return;
    const button = fetchButtons.current.get(focusRun);
    if (button && !button.disabled) button.focus();
    else storedHeading.current?.focus();
    setFocusRun(null);
  }, [focusRun, busy]);

  function retryStored() {
    onEvidenceRejected(null);
    void loadStored();
  }

  async function fetchStored(run: StoredEvidenceRun) {
    if (pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    setResult(null);
    setError('');
    let gone = false;
    try {
      const evidence = await fetchStoredPolicyEvidence(run, request.signal);
      if (!request.signal.aborted) setResult(evidence);
    } catch (failure) {
      if (failure instanceof AdminApiError && failure.status === 403) onEvidenceRejected('fetch');
      if (!request.signal.aborted) {
        setError(storedFailure(failure));
        gone = failure instanceof AdminApiError && (failure.status === 404 || failure.status === 410);
      }
    } finally {
      if (pending.current === request) {
        pending.current = null;
        if (!request.signal.aborted) setBusy(false);
      }
    }
    if (request.signal.aborted) return;
    // A run that is gone frees its row: reload, then focus what remains.
    if (gone) await loadStored();
    if (!request.signal.aborted) setFocusRun(run.run_id);
  }

  function discard() {
    pending.current?.abort();
    pending.current = null;
    setBusy(false);
    setResult(null);
    setError('');
  }

  const candidate: EvidenceCandidate | null = kind === 'draft'
    ? draft && !draftBlocked ? { draft: { draft_id: draft.summary.draft_id, draft_etag: draft.etag } } : null
    : /^[1-9]\d*$/.test(version) && Number.isSafeInteger(Number(version))
      ? { publication: { version: Number(version) } } : null;
  const hasCases = suite.ok && suite.cases.length > 0;
  const testsAvailable = canSimulate && hasCases && suite.cases.length <= MAX_SUITE_CASES &&
    casesWithoutExpectation(suite.cases).length === 0;
  const simulationAvailable = canSimulate && hasCases && suite.cases.length <= MAX_SIMULATION_CASES;

  async function generate(event: FormEvent) {
    event.preventDefault();
    if (!candidate || pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    setResult(null);
    setError('');
    try {
      const evidence = await fetchPolicyEvidence(candidate, {
        ...(tests && testsAvailable && suite.ok ? { suite: suite.suite } : {}),
        ...(simulate && simulationAvailable && suite.ok ? { simulation: { cases: simulationCases(suite.cases) } } : {}),
        ...(analysis && canAnalyze ? { analysis: true } : {}),
        ...(canReplay && replay.trim() ? { replay_job_id: replay.trim() } : {}),
      }, request.signal);
      if (!request.signal.aborted) {
        setResult(evidence);
        void loadStored();
      }
    } catch (failure) {
      if (!request.signal.aborted) {
        setError(evidenceFailure(failure));
      }
    } finally {
      if (pending.current === request) {
        pending.current = null;
        if (!request.signal.aborted) setBusy(false);
      }
    }
  }

  return (
    <section className="workbench-panel">
      <h2>Policy evidence</h2>
      <form className="workbench-options" onSubmit={(event) => void generate(event)} onChange={discard}>
        <fieldset className="rule-fieldset workbench-options" disabled={busy}>
          <legend>Evidence source</legend>
          <label className="rule-field"><span className="field-label">Candidate</span>
            <select className="rule-input" value={kind}
              onChange={(event) => setKind(event.target.value === 'draft' ? 'draft' : 'publication')}>
              <option value="publication">Published policy version</option>
              <option value="draft" disabled={!draft}>Open saved draft</option>
            </select>
          </label>
          {kind === 'publication' ? (
            <label className="rule-field"><span className="field-label">Version from policy history</span>
              <input className="rule-input" type="text" inputMode="numeric" value={version}
                onChange={(event) => setVersion(event.target.value)} />
            </label>
          ) : draft && (
            <p>{draft.summary.draft_id}, revision {draft.summary.revision}. {draftBlocked ?
              'Open a current, saved draft to package its evidence.' : 'The gateway will check the saved draft ETag.'}</p>
          )}
        </fieldset>
        <fieldset className="rule-fieldset workbench-options" disabled={busy}>
          <legend>Optional evidence</legend>
          <CheckboxOption label="Test suite from the Test tab" checked={tests && testsAvailable}
            disabled={!testsAvailable} onChange={setTests}
            hint={!canSimulate ? 'Requires admin:policy:simulate.' : 'Each case needs an expectation.'} />
          <CheckboxOption label="Synthetic cases from the Simulate tab" checked={simulate && simulationAvailable}
            disabled={!simulationAvailable} onChange={setSimulate}
            hint={!canSimulate ? 'Requires admin:policy:simulate.' : 'Includes 1 to 256 cases, evaluated as authored.'} />
          <CheckboxOption label="Structural analysis" checked={analysis && canAnalyze} disabled={!canAnalyze}
            onChange={setAnalysis} hint={!canAnalyze ? 'Requires admin:policy:analyze.' : undefined} />
          <label className="rule-field"><span className="field-label">Completed replay job ID</span>
            <input className="rule-input" value={replay} maxLength={64}
              disabled={!canReplay} onChange={(event) => setReplay(event.target.value)} />
          </label>
          {!canReplay && <p className="rule-hint">Requires admin:policy:simulate and admin:audit:read.</p>}
        </fieldset>
        <button type="submit" className="primary-button" disabled={!candidate || busy}>
          {busy ? 'Generating package…' : 'Generate evidence package'}
        </button>
      </form>
      {error && <p className="error-panel alert" role="alert">{error}</p>}
      {result && (
        <EvidenceResult key={result.run?.id ?? result.digest} result={result} canSign={canSign}
          onRefused={() => onEvidenceRejected('sign')} />
      )}
      <StoredEvidenceRuns
        list={stored}
        loading={listLoading}
        error={evidenceRejected === 'list' ? STORED_LIST_REFUSED : listError}
        refused={evidenceRejected === 'list'}
        busy={busy}
        canSimulate={canSimulate}
        canAnalyze={canAnalyze}
        canReplay={canReplay}
        heading={storedHeading}
        buttons={fetchButtons.current}
        onRetry={retryStored}
        onFetch={(run) => void fetchStored(run)}
      />
    </section>
  );
}

// The permissions a stored run's sections need before the gateway releases
// it, as its fetch checks them (gateway/src/admin_policy_evidence_runs.rs).
function missingPermissions(
  sections: StoredEvidenceRun['sections'], canSimulate: boolean, canAnalyze: boolean, canReplay: boolean,
): string[] {
  const missing: string[] = [];
  if ((sections.tests || sections.simulation) && !canSimulate) missing.push('Requires admin:policy:simulate.');
  if (sections.replay && !canReplay) missing.push('Requires admin:policy:simulate and admin:audit:read.');
  if (sections.analysis && !canAnalyze) missing.push('Requires admin:policy:analyze.');
  return missing;
}

function includedSections(sections: StoredEvidenceRun['sections']): string {
  const names = (['tests', 'simulation', 'analysis', 'replay'] as const).filter((name) => sections[name]);
  return names.length > 0 ? `Includes ${names.join(', ')}` : 'No optional sections';
}

function StoredEvidenceRuns({
  list, loading, error, refused, busy, canSimulate, canAnalyze, canReplay, heading, buttons, onRetry, onFetch,
}: {
  list: StoredEvidenceRunList | null;
  loading: boolean;
  error: string;
  refused: boolean;
  busy: boolean;
  canSimulate: boolean;
  canAnalyze: boolean;
  canReplay: boolean;
  heading: { current: HTMLHeadingElement | null };
  buttons: Map<string, HTMLButtonElement>;
  onRetry: () => void;
  onFetch: (run: StoredEvidenceRun) => void;
}) {
  const headingId = useId();
  return (
    <section className="workbench-results" aria-labelledby={headingId}>
      <div className="section-heading logs-heading">
        <h3 id={headingId} ref={heading} tabIndex={-1}>Stored packages</h3>
        {list && (
          <span className="result-count">{list.runs.length} of {list.limits.max_evidence_runs_per_owner}</span>
        )}
      </div>
      {list && (
        <p className="rule-hint">
          Each package you generate is kept on the gateway for {formatDuration(list.limits.ttl_seconds)},
          visible only to you, and can be downloaded again until it expires.
        </p>
      )}
      {list === null && loading && !error && <p role="status">Loading stored packages…</p>}
      {error && <p className="error-panel alert" role="alert">{error}</p>}
      {refused && <button type="button" className="secondary-button" onClick={onRetry}>Try again</button>}
      {list && (list.runs.length > 0 ? (
        <ul className="policy-studio-draft-list" aria-label="Your stored evidence packages">
          {list.runs.map((run) => {
            const missing = missingPermissions(run.sections, canSimulate, canAnalyze, canReplay);
            return (
              <li key={run.run_id}>
                <code>{run.run_id}</code>
                <span>{run.candidate_kind === 'draft'
                  ? `Draft ${run.draft_id}, revision ${run.draft_revision}`
                  : `Publication ${run.publication_version}`}</span>
                <span className={`badge ${run.completeness === 'complete' ? 'success' : 'warning'}`}>
                  {run.completeness === 'complete' ? 'Complete' : 'Incomplete'}
                </span>
                <span className="rule-hint">{includedSections(run.sections)}</span>
                <span className="rule-hint">
                  {run.package_bytes} bytes, created{' '}
                  <time dateTime={run.created_at}>{run.created_at}</time>, expires{' '}
                  <time dateTime={run.expires_at}>{run.expires_at}</time>
                </span>
                <span className="rule-hint">
                  Report digest <code>{run.report_digest}</code>, policy ETag <code>{run.policy_etag}</code>
                </span>
                <button
                  type="button"
                  className="secondary-button"
                  aria-label={`Fetch package ${run.run_id}`}
                  disabled={busy || missing.length > 0}
                  ref={(element) => {
                    if (element) buttons.set(run.run_id, element);
                    else buttons.delete(run.run_id);
                  }}
                  onClick={() => onFetch(run)}
                >
                  Fetch package
                </button>
                {missing.map((hint) => <p key={hint} className="rule-hint">{hint}</p>)}
              </li>
            );
          })}
        </ul>
      ) : <p>No stored packages.</p>)}
    </section>
  );
}

function evidenceFailure(error: unknown): string {
  // The response can contain unreviewed diagnostic text, including values
  // from an intermediate proxy. Only fixed UI text and HTTP status are shown.
  if (!(error instanceof AdminApiError)) return 'The package could not be read for this candidate.';
  switch (error.status) {
    case 401: return 'Sign in again to generate evidence.';
    case 403: return 'This session cannot generate evidence with the selected sections.';
    case 404: case 410: return 'The selected candidate or replay job is unavailable.';
    case 409: case 412: return 'The candidate or replay binding changed. Review your selection and try again.';
    case 422: return 'The gateway could not generate a package from these inputs. Review the candidate and optional evidence.';
    case 429: return 'The gateway is busy generating evidence, or the limit of stored evidence packages (kept for one hour) is reached. Try again later.';
    default: return `The gateway could not release the evidence package (HTTP ${error.status}).`;
  }
}

function EvidenceResult({ result, canSign, onRefused }: {
  result: EvidencePackage;
  canSign: boolean;
  onRefused: () => void;
}) {
  const [download, setDownload] = useState('');
  useEffect(() => {
    const url = URL.createObjectURL(result.packageBlob);
    setDownload(url);
    return () => URL.revokeObjectURL(url);
  }, [result]);
  return (
    <section className="workbench-results" aria-label="Evidence package">
      <h3>{result.subject}</h3>
      <p role="status">Evidence {result.completeness} · Unsigned</p>
      {result.run ? (
        <p>
          Stored on the gateway as <code>{result.run.id}</code> until{' '}
          <time dateTime={result.run.expiresAt}>{result.run.expiresAt}</time>.
        </p>
      ) : <p>This package was not reported as stored.</p>}
      <p>{result.trustStatement}</p>
      {result.limitations.length > 0 && (
        <ul aria-label="Evidence limitations">
          {result.limitations.map((code) => <li key={code}><code>{code}</code></li>)}
        </ul>
      )}
      <p>Report digest <code>{result.digest}</code></p>
      <details className="workbench-stages rule-expression-box">
        <summary>Read the report</summary>
        <pre>{result.markdown}</pre>
      </details>
      {download && <a href={download} download={result.filename}>Download canonical JSON</a>}
      {result.run && <EvidenceSignature evidence={result} canSign={canSign} onRefused={onRefused} />}
      <p className="rule-hint">Check artifact integrity offline with <code>ggctl evidence verify {result.filename}</code>.</p>
    </section>
  );
}

// Asks the gateway to sign the stored package. The signature is a separate
// file: the package itself still says that it is unsigned.
function EvidenceSignature({ evidence, canSign, onRefused }: {
  evidence: EvidencePackage;
  canSign: boolean;
  onRefused: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [attestation, setAttestation] = useState<EvidenceAttestation | null>(null);
  const [download, setDownload] = useState('');
  const pending = useRef<AbortController | null>(null);
  const button = useRef<HTMLButtonElement | null>(null);
  const settled = useRef(false);
  useEffect(() => () => pending.current?.abort(), []);
  useEffect(() => {
    if (!attestation) return;
    const url = URL.createObjectURL(attestation.blob);
    setDownload(url);
    return () => URL.revokeObjectURL(url);
  }, [attestation]);
  // The button is disabled while it signs, which drops its focus.
  useEffect(() => {
    if (busy || !settled.current) return;
    settled.current = false;
    if (document.activeElement === document.body) button.current?.focus();
  }, [busy]);

  async function sign() {
    if (pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    setError('');
    setAttestation(null);
    setDownload('');
    try {
      const signed = await signPolicyEvidence(evidence, request.signal);
      if (!request.signal.aborted) setAttestation(signed);
    } catch (failure) {
      if (failure instanceof AdminApiError && failure.status === 403) onRefused();
      if (!request.signal.aborted) setError(signFailure(failure));
    } finally {
      pending.current = null;
      if (!request.signal.aborted) {
        settled.current = true;
        setBusy(false);
      }
    }
  }

  return (
    <>
      <div className="form-actions">
        <button ref={button} type="button" className="secondary-button" disabled={!canSign || busy}
          onClick={() => void sign()}>
          {busy ? 'Signing package…' : 'Sign package'}
        </button>
      </div>
      {!canSign && <p className="rule-hint">Signing requires {POLICY_EVIDENCE_EXPORT}.</p>}
      {error && <p className="error-panel alert" role="alert">{error}</p>}
      {attestation && (
        <div role="group" aria-label="Package signature">
          <p role="status">
            Signed at <time dateTime={attestation.signedAt}>{attestation.signedAt}</time> with key{' '}
            <code>{attestation.keyId}</code>. This page does not check the signature.
          </p>
          <p>{SIGNATURE_LIMITATION}</p>
          {download && <a href={download} download="policy-evidence.attestation.json">Download signature</a>}
          <p className="rule-hint">
            Check it offline with <code>ggctl evidence verify {evidence.filename} --attestation
            {' '}policy-evidence.attestation.json --trust TRUST_BUNDLE</code>.
          </p>
        </div>
      )}
    </>
  );
}
