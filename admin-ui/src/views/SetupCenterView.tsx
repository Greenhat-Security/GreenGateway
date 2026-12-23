import { useEffect, useRef, useState, type ChangeEvent, type ReactNode } from 'react';

import { AdminCapabilitiesNotice } from '../lib/AdminCapabilitiesNotice';
import { hasAdminPermission, useAdminCapabilities } from '../lib/adminCapabilities';
import { AdminApiError, CallerOperationIntent } from '../lib/api';
import {
  acknowledgePlan,
  BundleFilesRefused,
  exportConfiguration,
  fetchConfigState,
  fetchRevision,
  fetchRevisions,
  fetchSetupStatus,
  planBundle,
  planRollback,
  readBundleFiles,
  recordPlan,
  SetupAnswerUnreadable,
  validateBundle,
  type BundleFiles,
  type ConfigChange,
  type ConfigChangeResult,
  type ConfigDiagnostic,
  type ConfigDiff,
  type ConfigExport,
  type ConfigPlan,
  type ConfigState,
  type RevisionDetail,
  type RevisionRecord,
  type SetupCheck,
  type SetupStatus,
  type ShownValue,
  type SourceMode,
} from '../lib/setup';

const CONFIG_READ_PERMISSION = 'admin:config:read';

const SOURCE_MODES: Record<SourceMode, { label: string; change: string }> = {
  environment: {
    label: 'Process environment',
    change:
      'This gateway reads its settings from its process environment. Change them there and restart it. To manage configuration here, move it to a bundle and start the gateway in ledger mode.',
  },
  bundle: {
    label: 'Mounted bundle',
    change:
      'This gateway serves a mounted, read-only bundle. Change it by deploying a new bundle and restarting. You can check a new bundle here first.',
  },
  ledger: {
    label: 'Configuration ledger',
    change:
      'Choose a bundle’s files to check them, review what would change, and record a new revision. A change of the policy alone, or of the tools alone, can take effect at once; any other does when you restart the gateway.',
  },
};

// What each check of `GET /setup/status` means, and what to do when it does
// not pass. A check this console does not know shows its identifiers.
const CHECKS: Record<string, { label: string; fix: string }> = {
  authentication: {
    label: 'Sign-in is required',
    fix: 'Set AUTH_ENABLED=true and AUTH_MODE=required.',
  },
  identity_provider: {
    label: 'An identity provider is configured',
    fix: 'Add your identity provider to AUTH_PROVIDERS.',
  },
  admin_login: {
    label: 'Administrators can sign in with single sign-on',
    fix: 'Set ADMIN_LOGIN_PROVIDER to one of your identity providers.',
  },
  public_url: {
    label: 'The public address uses HTTPS',
    fix: 'Set GATEWAY_PUBLIC_URL to the https address callers use.',
  },
  policy_default_deny: {
    label: 'The policy denies what no rule allows',
    fix: 'Set the policy’s default action to deny.',
  },
  policy_enforced: {
    label: 'The policy is enforced',
    fix: 'The policy only records what it would deny. Switch its enforcement mode to enforce.',
  },
  policy_roles: {
    label: 'No role holds every permission',
    fix: 'Replace the * permission in the policy’s roles with the permissions they need.',
  },
  csrf: {
    label: 'Cross-site request protection is on',
    fix: 'Set CSRF_ENABLED=true.',
  },
  private_egress: {
    label: 'Private network addresses are blocked',
    fix: 'Set EGRESS_DENY_PRIVATE_IPS=true, unless your upstreams are on a private network.',
  },
  audit_durability: {
    label: 'Requests wait for their audit record',
    fix: 'Set AUDIT_DURABILITY=required.',
  },
  audit_storage: {
    label: 'Audit records are stored',
    fix: 'Set AUDIT_SQLITE_PATH, or use PostgreSQL shared state.',
  },
  upstream: {
    label: 'An upstream is configured',
    fix: 'Set UPSTREAM_URL, UPSTREAM_ROUTES or MCP_UPSTREAM_SERVERS, or add a connection.',
  },
  configuration_active: {
    label: 'The newest configuration is active',
    fix: 'Restart the gateway to serve the newest configuration.',
  },
};

// Where one check fails in ways with different fixes.
const FIXES: Record<string, string> = {
  mounted_bundle_unreadable:
    'The mounted bundle cannot be read, so the gateway would not start again. Mount a complete bundle.',
};

const SKIPPED: Record<string, string> = {
  connections_not_checked: 'This gateway can take its upstreams from connections, which are not counted here.',
  environment_mode: 'A gateway configured by its environment cannot tell whether its settings have changed.',
};

const UNRESOLVED: Record<string, string> = {
  legacy_inline_secret: 'may hold a secret; give a secret reference',
  template_value: 'differs between environments; fill it in',
  not_representable: 'a bundle cannot hold this value',
};

type Step = 'choose' | 'review' | 'record' | 'restart';

const STEPS: { id: Step; label: string }[] = [
  { id: 'choose', label: 'Choose a bundle' },
  { id: 'review', label: 'Review the changes' },
  { id: 'record', label: 'Record the revision' },
  { id: 'restart', label: 'Restart the gateway' },
];

/**
 * The Setup Center (issue #242, ADR-0008): what is left to do before this
 * gateway is ready for production, where its configuration comes from, and, in
 * ledger mode, recording and rolling back revisions. Readiness and every
 * offered action come from the gateway's own answer. Nothing is prefilled or
 * stored in the browser, server text renders as text, and nothing here can
 * restart a gateway, so it says when the operator must.
 */
export function SetupCenterView() {
  const capabilities = useAdminCapabilities();
  const canRead = hasAdminPermission(capabilities, CONFIG_READ_PERMISSION);
  const [readRequested, setReadRequested] = useState(false);
  useEffect(() => {
    if (canRead) setReadRequested(true);
  }, [canRead]);

  const [generation, setGeneration] = useState(0);
  const [status, setStatus] = useState<SetupStatus | null>(null);
  const [state, setState] = useState<ConfigState | null>(null);
  const [revisions, setRevisions] = useState<RevisionRecord[]>([]);
  const [nextBefore, setNextBefore] = useState<number | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [names, setNames] = useState<string[]>([]);
  const [files, setFiles] = useState<BundleFiles | null>(null);
  const [diagnostics, setDiagnostics] = useState<ConfigDiagnostic[]>([]);
  const [validity, setValidity] = useState<boolean | null>(null);
  const [plan, setPlan] = useState<ConfigPlan | null>(null);
  const [accepted, setAccepted] = useState<string[]>([]);
  const [result, setResult] = useState<ConfigChangeResult | null>(null);
  const [detail, setDetail] = useState<RevisionDetail | null>(null);
  const [exported, setExported] = useState<ConfigExport | null>(null);
  const [template, setTemplate] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const intent = useRef(new CallerOperationIntent());
  const planHeading = useRef<HTMLHeadingElement | null>(null);
  const resultHeading = useRef<HTMLHeadingElement | null>(null);
  const errorPanel = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!readRequested) return undefined;
    const controller = new AbortController();
    async function load() {
      setLoadError(null);
      try {
        const [nextStatus, nextState, page] = await Promise.all([
          fetchSetupStatus(controller.signal),
          fetchConfigState(controller.signal),
          fetchRevisions(null, controller.signal),
        ]);
        if (controller.signal.aborted) return;
        setStatus(nextStatus);
        setState(nextState);
        setRevisions(page.revisions);
        setNextBefore(page.nextBefore);
      } catch (error) {
        if (controller.signal.aborted) return;
        setStatus(null);
        setState(null);
        setLoadError(failure(error));
      }
    }
    void load();
    return () => controller.abort();
  }, [readRequested, generation]);

  const planId = plan?.id;
  useEffect(() => {
    if (planId !== undefined) planHeading.current?.focus();
  }, [planId]);
  useEffect(() => {
    if (result) resultHeading.current?.focus();
  }, [result]);
  useEffect(() => {
    if (actionError) errorPanel.current?.focus();
  }, [actionError]);

  const permissionRequired = capabilities.status === 'ready' && !canRead;
  const actions = status?.actions;

  async function act(label: string, work: () => Promise<void>) {
    if (busy !== null) return;
    setBusy(label);
    setActionError(null);
    try {
      await work();
    } catch (error) {
      setActionError(failure(error));
      // The desired revision moved, or the plan is gone: only a new plan helps.
      if (plan && endsPlan(error)) {
        setPlan(null);
        setAccepted([]);
        setGeneration((value) => value + 1);
      } else if (error instanceof AdminApiError && error.code === 'apply.acknowledgement_required') {
        // An acceptance ends before its plan does: ask for it again.
        setPlan((current) => current && { ...current, acknowledgement: null });
        setAccepted([]);
      }
    } finally {
      setBusy(null);
    }
  }

  function clearChange() {
    setPlan(null);
    setAccepted([]);
    setResult(null);
    setDiagnostics([]);
    setValidity(null);
  }

  function chooseFiles(event: ChangeEvent<HTMLInputElement>) {
    const chosen = [...(event.target.files ?? [])];
    // Choosing the same files again after an edit must fire another change.
    event.target.value = '';
    clearChange();
    setFiles(null);
    setNames([]);
    void act('Reading the files', async () => {
      const read = await readBundleFiles(chosen);
      setFiles(read);
      setNames(Object.keys(read).sort());
    });
  }

  function check() {
    if (!files) return;
    clearChange();
    void act('Checking the bundle', async () => {
      const validation = await validateBundle(files);
      setValidity(validation.valid);
      setDiagnostics(validation.diagnostics);
      if (validation.valid && actions?.plan) setPlan(await planBundle(files));
    });
  }

  function startRollback(revision: string) {
    clearChange();
    setFiles(null);
    setNames([]);
    void act('Planning the rollback', async () => setPlan(await planRollback(revision)));
  }

  function record(stageOnly: boolean) {
    if (!plan) return;
    void act(stageOnly ? 'Recording the revision' : 'Applying the change', async () => {
      const ready =
        plan.riskCodes.length > 0 && plan.acknowledgement === null ? await acknowledgePlan(plan) : plan;
      setPlan(ready);
      const key = intent.current.keyFor(`${ready.id} ${stageOnly}`);
      try {
        const recorded = await recordPlan(ready, files, key, stageOnly);
        intent.current.settle();
        setResult(recorded);
      } catch (error) {
        intent.current.settle(error);
        throw error;
      }
      setPlan(null);
      setAccepted([]);
      setFiles(null);
      setNames([]);
      setValidity(null);
      setDiagnostics([]);
      setGeneration((value) => value + 1);
    });
  }

  const allAccepted = plan !== null && plan.riskCodes.every((code) => accepted.includes(code));
  const mayRecord = plan?.operation === 'rollback' ? actions?.rollback : actions?.stage;
  const step: Step = result?.restartPending
    ? 'restart'
    : plan === null
      ? 'choose'
      : allAccepted && plan.diff.changed
        ? 'record'
        : 'review';

  return (
    <main className="logs-page setup-center-page">
      <section className="panel logs-panel setup-center-panel" aria-labelledby="setup-heading">
        <div className="section-heading logs-heading">
          <div>
            <h2 id="setup-heading">Setup Center</h2>
          </div>
          {canRead ? (
            <button
              type="button"
              className="secondary-button"
              disabled={busy !== null}
              onClick={() => setGeneration((value) => value + 1)}
            >
              Refresh
            </button>
          ) : null}
        </div>
        <AdminCapabilitiesNotice state={capabilities} />
        {permissionRequired ? (
          <div className="error-panel alert warning" role="alert">
            <h3>Configuration permission required</h3>
            <p>Your session does not include {CONFIG_READ_PERMISSION}.</p>
          </div>
        ) : null}
        {loadError ? (
          <div className="error-panel alert warning" role="alert">
            <h3>Setup status is unavailable</h3>
            <p>{loadError}</p>
          </div>
        ) : null}
        {canRead && !status && !loadError ? (
          <div className="loading-state" role="status" aria-live="polite">
            Loading setup status…
          </div>
        ) : null}
        {canRead && status && state ? <SourceFacts state={state} /> : null}
      </section>

      {canRead && status && state ? (
        <>
          <Readiness checks={status.checks} />

          <section className="panel logs-panel setup-center-panel" aria-labelledby="setup-change-heading">
            <h2 id="setup-change-heading">Change the configuration</h2>
            <p>{SOURCE_MODES[state.sourceMode].change}</p>
            {state.sourceMode === 'ledger' ? (
              <ol className="setup-steps" aria-label="Steps">
                {STEPS.map(({ id, label }) => (
                  <li key={id} aria-current={id === step ? 'step' : undefined}>
                    {label}
                  </li>
                ))}
              </ol>
            ) : null}

            <p role="status" aria-live="polite" className="setup-progress">
              {busy ? `${busy}…` : ''}
            </p>
            {actionError ? (
              <div className="error-panel alert warning" role="alert" tabIndex={-1} ref={errorPanel}>
                <h3>That did not work</h3>
                <p>{actionError}</p>
              </div>
            ) : null}

            {actions?.validate ? (
              <div className="setup-choose">
                <label htmlFor="setup-files" className="mcp-template-label">
                  Bundle files (bundle.yaml and every file it names)
                </label>
                <input
                  id="setup-files"
                  type="file"
                  multiple
                  disabled={busy !== null}
                  onChange={chooseFiles}
                />
                {names.length > 0 ? (
                  <p>
                    Chosen: <span className="endpoint-template">{names.join(', ')}</span>
                  </p>
                ) : null}
                <div className="token-row">
                  <button
                    type="button"
                    className="primary-button"
                    disabled={busy !== null || files === null}
                    onClick={check}
                  >
                    {actions.plan ? 'Check and compare' : 'Check bundle'}
                  </button>
                </div>
              </div>
            ) : (
              <p>Your session cannot check bundles (admin:config:validate).</p>
            )}

            {validity !== null ? <Validation valid={validity} diagnostics={diagnostics} /> : null}

            {plan ? (
              <div className="setup-plan">
                <h3 ref={planHeading} tabIndex={-1}>
                  {plan.operation === 'rollback' ? 'What the rollback would change' : 'What would change'}
                </h3>
                <DiffTable diff={plan.diff} label="Planned changes" />
                {plan.diff.changed ? (
                  <>
                    <p>
                      This plan is good until <Time ms={plan.expiresAtMs} />. Recording it needs:{' '}
                      <span className="endpoint-template">{plan.requiredPermissions.join(', ')}</span>.
                    </p>
                    <p>
                      {plan.activation === 'live'
                        ? 'The gateway can apply this change while it runs, or record it for its next restart.'
                        : 'This change takes effect when you restart the gateway.'}
                    </p>
                    {!mayRecord ? (
                      <p>Your session cannot record changes (admin:config:write).</p>
                    ) : !plan.acknowledgeableOnline ? (
                      <div className="error-panel alert warning" role="status">
                        <p>
                          This change could lock every administrator out, so it cannot be accepted here.
                          Keep a way for administrators to sign in and compare the bundle again.
                        </p>
                      </div>
                    ) : (
                      <>
                        {plan.riskCodes.length > 0 ? (
                          <fieldset className="rule-fieldset">
                            <legend>Accept each risk</legend>
                            <div className="rule-check-grid">
                              {plan.riskCodes.map((code) => (
                                <label className="rule-check-row" key={code}>
                                  <input
                                    type="checkbox"
                                    checked={accepted.includes(code)}
                                    disabled={busy !== null}
                                    onChange={(event) =>
                                      setAccepted(
                                        event.target.checked
                                          ? [...accepted, code]
                                          : accepted.filter((other) => other !== code),
                                      )
                                    }
                                  />
                                  {code}
                                </label>
                              ))}
                            </div>
                          </fieldset>
                        ) : null}
                        <div className="token-row">
                          {plan.activation === 'live' ? (
                            <button
                              type="button"
                              className="primary-button"
                              disabled={busy !== null || !allAccepted}
                              onClick={() => record(false)}
                            >
                              {plan.operation === 'rollback' ? 'Roll back now' : 'Apply now'}
                            </button>
                          ) : null}
                          <button
                            type="button"
                            className={plan.activation === 'live' ? 'secondary-button' : 'primary-button'}
                            disabled={busy !== null || !allAccepted}
                            onClick={() => record(true)}
                          >
                            {plan.operation === 'rollback' ? 'Record rollback' : 'Record revision'}
                          </button>
                        </div>
                      </>
                    )}
                  </>
                ) : null}
                <div className="token-row">
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={busy !== null}
                    onClick={clearChange}
                  >
                    Discard plan
                  </button>
                </div>
              </div>
            ) : null}

            {result ? (
              <div className="alert success setup-result">
                <h3 ref={resultHeading} tabIndex={-1}>
                  Revision {result.revision.sequence} is recorded
                </h3>
                {result.restartPending ? <RestartNeeded /> : <p>It is active now.</p>}
              </div>
            ) : null}
          </section>

          {state.ledger ? (
            <section className="panel logs-panel setup-center-panel" aria-labelledby="setup-revisions-heading">
              <h2 id="setup-revisions-heading">Revisions</h2>
              <RevisionTable
                revisions={revisions}
                ledger={state.ledger}
                busy={busy !== null}
                canRollBack={Boolean(actions?.plan && actions.rollback)}
                onShow={(id) => void act('Loading the revision', async () => setDetail(await fetchRevision(id)))}
                onRollBack={startRollback}
              />
              {nextBefore !== null ? (
                <div className="token-row">
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={busy !== null}
                    onClick={() =>
                      void act('Loading older revisions', async () => {
                        const page = await fetchRevisions(nextBefore);
                        setRevisions([...revisions, ...page.revisions]);
                        setNextBefore(page.nextBefore);
                      })
                    }
                  >
                    Show older revisions
                  </button>
                </div>
              ) : null}
              {detail ? (
                <div className="setup-plan">
                  <h3>What revision {detail.revision.sequence} changed</h3>
                  {detail.diff ? (
                    <DiffTable diff={detail.diff} label={`Changes in revision ${detail.revision.sequence}`} />
                  ) : (
                    <p>
                      {detail.comparison === 'first_revision'
                        ? 'This is the first revision, so there is nothing to compare it with.'
                        : 'This version of the gateway can no longer compare it with the revision before it.'}
                    </p>
                  )}
                </div>
              ) : null}
            </section>
          ) : null}

          <section className="panel logs-panel setup-center-panel" aria-labelledby="setup-export-heading">
            <h2 id="setup-export-heading">Export the configuration</h2>
            <p>
              Get this gateway’s configuration as a bundle’s files. It never holds a secret value: each one
              is a placeholder you replace with a secret reference.
            </p>
            {actions?.export ? (
              <>
                <label className="rule-check-row">
                  <input
                    type="checkbox"
                    checked={template}
                    disabled={busy !== null}
                    onChange={(event) => setTemplate(event.target.checked)}
                  />
                  Also leave out addresses and issuers, for use in another environment
                </label>
                <div className="token-row">
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={busy !== null}
                    onClick={() => {
                      setExported(null);
                      void act('Exporting', async () => setExported(await exportConfiguration(template)));
                    }}
                  >
                    Export
                  </button>
                </div>
              </>
            ) : (
              <p>
                Your session cannot export. It needs admin:config:export, admin:policy:read and
                admin:tools:read.
              </p>
            )}
            {exported ? <Exported exported={exported} /> : null}
          </section>
        </>
      ) : null}
    </main>
  );
}

const SETTING_SOURCES: Record<string, string> = {
  environment: 'The process environment',
  bundle: 'The mounted bundle',
  ledger: 'The active revision',
  profile: 'The bundle’s deployment profile',
  bootstrap: 'A host input beside the bundle',
};

function SourceFacts({ state }: { state: ConfigState }) {
  const { bundle, drift, ledger, settings } = state;
  return (
    <>
      <dl className="mcp-clients-facts">
        <Fact term="Configuration source">{SOURCE_MODES[state.sourceMode].label}</Fact>
        {ledger ? (
          <>
            <Fact term="Newest revision">
              {ledger.desired.sequence} ({ledger.desired.bundle.name}, {ledger.desired.bundle.profile})
            </Fact>
            <Fact term="Active revision">
              {ledger.active === null
                ? 'None yet'
                : ledger.active === ledger.desired.revision
                  ? 'The newest one'
                  : 'An earlier one'}
            </Fact>
          </>
        ) : null}
        {bundle ? (
          <Fact term="Digest of the served configuration">
            <span className="endpoint-template">{bundle.semanticDigest}</span>
          </Fact>
        ) : null}
      </dl>
      {drift === 'changed' ? (
        <div className="alert warning" role="status">
          <p>
            The mounted bundle has changed since this gateway started, and it still serves the earlier one. Restart
            it to serve the new bundle.
          </p>
        </div>
      ) : null}
      {ledger?.restartPending ? (
        <div className="alert warning" role="status">
          <RestartNeeded />
        </div>
      ) : null}
      {settings.length > 0 ? (
        <details>
          <summary>Settings that differ from their defaults ({settings.length})</summary>
          <table className="logs-table stack-table">
            <caption className="sr-only">Where each setting came from</caption>
            <thead>
              <tr>
                <th scope="col">Setting</th>
                <th scope="col">Set by</th>
              </tr>
            </thead>
            <tbody>
              {settings.map(({ setting, source }) => (
                <tr key={setting}>
                  <th data-label="Setting" scope="row" className="endpoint-template">
                    {setting}
                  </th>
                  <td data-label="Set by">{SETTING_SOURCES[source] ?? source}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      ) : null}
    </>
  );
}

function RestartNeeded() {
  return (
    <p>
      The running gateway still serves the earlier configuration. Restart it the way you deployed it, for
      example by restarting its container or service. If it does not start, run ggctl ledger rollback on its
      host while it is stopped.
    </p>
  );
}

function Fact({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div>
      <dt>{term}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function Readiness({ checks }: { checks: SetupCheck[] }) {
  const open = checks.filter((check) => check.status === 'warning').length;
  return (
    <section className="panel logs-panel setup-center-panel" aria-labelledby="setup-readiness-heading">
      <h2 id="setup-readiness-heading">Production readiness</h2>
      <p>
        {open === 0
          ? 'Every check that applies passes.'
          : `${open} ${open === 1 ? 'check needs' : 'checks need'} attention before production.`}
      </p>
      <ul className="setup-checks" aria-label="Readiness checks">
        {checks.map((check) => (
          <li key={check.id}>
            <span
              className={`badge ${check.status === 'pass' ? 'success' : check.status === 'warning' ? 'warning' : 'neutral'}`}
            >
              {check.status === 'pass' ? 'Ready' : check.status === 'warning' ? 'To do' : 'Not checked'}
            </span>
            <div>
              <strong>{CHECKS[check.id]?.label ?? check.id}</strong>
              {check.status === 'warning' ? <p>{FIXES[check.reason] ?? CHECKS[check.id]?.fix ?? check.reason}</p> : null}
              {check.status === 'skipped' ? <p>{SKIPPED[check.reason] ?? check.reason}</p> : null}
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Validation({ valid, diagnostics }: { valid: boolean; diagnostics: ConfigDiagnostic[] }) {
  return (
    <div className={`alert ${valid ? 'success' : 'error'}`} role="status">
      <p>{valid ? 'The bundle is valid.' : 'The bundle is not valid. Fix these problems and choose it again.'}</p>
      {diagnostics.length > 0 ? (
        <ul aria-label="Bundle problems">
          {diagnostics.map((one, index) => (
            <li key={index}>
              {one.severity}: {one.message} <span className="endpoint-template">{place(one)}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function place({ file, pointer, line, column, code }: ConfigDiagnostic): string {
  const position = line === null ? '' : column === null ? `:${line}` : `:${line}:${column}`;
  return [file === null ? '' : `${file}${position}`, pointer, `(${code})`].filter(Boolean).join(' ');
}

function DiffTable({ diff, label }: { diff: ConfigDiff; label: string }) {
  if (!diff.changed) return <p>Nothing would change.</p>;
  return (
    <div className="table-scroll" tabIndex={0} role="region" aria-label={label}>
      <table className="logs-table stack-table">
        <thead>
          <tr>
            <th scope="col">Setting</th>
            <th scope="col">Change</th>
            <th scope="col">Effect</th>
            <th scope="col">Risks</th>
          </tr>
        </thead>
        <tbody>
          {diff.changes.map((change) => (
            <tr key={`${change.section}/${change.field}`}>
              <th data-label="Setting" scope="row">{change.field}</th>
              <td data-label="Change">{described(change)}</td>
              <td data-label="Effect">
                {change.effect}, {change.class}
              </td>
              <td data-label="Risks">{change.riskCodes.length > 0 ? change.riskCodes.join(', ') : 'none'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function described({ kind, value, entries }: ConfigChange): string {
  const counts = entries
    ? `: ${entries.added} added, ${entries.removed} removed, ${entries.changed} changed`
    : '';
  switch (value.display) {
    case 'shown':
      return `${kind}: ${shown(value.before)} to ${shown(value.after)}`;
    case 'reference':
      return `${kind}: secret reference`;
    case 'withheld':
      return `${kind}${counts || ' (value not shown)'}`;
  }
}

function shown(value: ShownValue): string {
  return value === null ? 'unset' : String(value);
}

function RevisionTable({
  revisions,
  ledger,
  busy,
  canRollBack,
  onShow,
  onRollBack,
}: {
  revisions: RevisionRecord[];
  ledger: NonNullable<ConfigState['ledger']>;
  busy: boolean;
  canRollBack: boolean;
  onShow: (revision: string) => void;
  onRollBack: (revision: string) => void;
}) {
  return (
    <div className="table-scroll" tabIndex={0} role="region" aria-label="Configuration revisions">
      <table className="logs-table stack-table">
        <thead>
          <tr>
            <th scope="col">Revision</th>
            <th scope="col">Recorded</th>
            <th scope="col">How</th>
            <th scope="col">Sections</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          {revisions.map((one) => (
            <tr key={one.revision}>
              <th data-label="Revision" scope="row">
                {one.sequence}{' '}
                {one.revision === ledger.active ? <span className="badge success">Active</span> : null}{' '}
                {one.revision === ledger.desired.revision ? <span className="badge neutral">Newest</span> : null}
              </th>
              <td data-label="Recorded">
                <Time ms={one.recordedAtMs} />
              </td>
              <td data-label="How">
                {one.operation}, {one.appliedOnline ? 'admin API' : 'on the host'}
              </td>
              <td data-label="Sections">{one.changedSections.join(', ') || 'none'}</td>
              <td data-label="Actions">
                <div className="setup-row-actions">
                  <button
                    type="button"
                    className="secondary-button"
                    aria-label={`Changes in revision ${one.sequence}`}
                    disabled={busy}
                    onClick={() => onShow(one.revision)}
                  >
                    Changes
                  </button>
                  {canRollBack && one.revision !== ledger.desired.revision ? (
                    <button
                      type="button"
                      className="secondary-button"
                      aria-label={`Roll back to revision ${one.sequence}`}
                      disabled={busy}
                      onClick={() => onRollBack(one.revision)}
                    >
                      Roll back
                    </button>
                  ) : null}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Exported({ exported }: { exported: ConfigExport }) {
  const [links, setLinks] = useState<{ name: string; url: string }[]>([]);
  useEffect(() => {
    const made = Object.keys(exported.files)
      .sort()
      .map((name) => ({
        name,
        url: URL.createObjectURL(new Blob([exported.files[name]], { type: 'application/octet-stream' })),
      }));
    setLinks(made);
    return () => made.forEach(({ url }) => URL.revokeObjectURL(url));
  }, [exported]);
  return (
    <div className="setup-plan" role="status">
      <h3>The bundle’s files</h3>
      <p>Save them in one directory.</p>
      <ul aria-label="Exported files">
        {links.map(({ name, url }) => (
          <li key={name}>
            <a href={url} download={name}>
              {name}
            </a>
          </li>
        ))}
      </ul>
      {exported.unresolved.length > 0 ? (
        <>
          <p>Replace each of these placeholders, then run ggctl pin. The bundle is refused until you do.</p>
          <ul aria-label="Placeholders">
            {exported.unresolved.map(({ pointer, reason }) => (
              <li key={pointer}>
                <span className="endpoint-template">{pointer}</span>: {UNRESOLVED[reason] ?? reason}
              </li>
            ))}
          </ul>
        </>
      ) : null}
      <Names label="Variables that stay with the host" names={exported.bootstrapInputs} />
      <Names label="Settings a bundle cannot hold, which are left out" names={exported.omittedSettings} />
    </div>
  );
}

function Names({ label, names }: { label: string; names: string[] }) {
  if (names.length === 0) return null;
  return (
    <p>
      {label}: <span className="endpoint-template">{names.join(', ')}</span>
    </p>
  );
}

function Time({ ms }: { ms: number }) {
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return <>unknown</>;
  return <time dateTime={date.toISOString()}>{date.toLocaleString()}</time>;
}

function endsPlan(error: unknown): boolean {
  return (
    error instanceof AdminApiError &&
    (error.status === 412 || error.code === 'plan.stale' || error.code === 'plan.unknown')
  );
}

// An answer can come from a proxy in between, so only fixed text, the status
// and a well-formed reason code are shown.
function failure(error: unknown): string {
  if (error instanceof SetupAnswerUnreadable || error instanceof BundleFilesRefused) return error.message;
  if (!(error instanceof AdminApiError)) return 'The gateway did not answer. Check the connection and try again.';
  const reason = /^[a-z][a-z_]*(\.[a-z][a-z_]*)*$/.test(error.code) ? ` (${error.code})` : '';
  switch (error.status) {
    case 401:
      return 'Your session ended. Sign in again.';
    case 403:
      return `Your session does not have the permissions this needs${reason}.`;
    case 404:
      return `The gateway does not have that any more${reason}.`;
    case 409:
      return `This conflicts with the gateway’s current state${reason}. Refresh and try again.`;
    case 412:
      return 'Someone recorded another revision first. Compare your bundle again.';
    case 413:
      return 'The bundle is too large for this gateway.';
    case 422:
      return `The gateway refused this change${reason}.`;
    case 428:
      return `The gateway needs a condition this console did not send${reason}.`;
    case 429:
      return 'You have too many open plans. Wait for them to expire and try again.';
    case 503:
      return `The gateway’s configuration store is unavailable${reason}. Try again later.`;
    default:
      return `The gateway answered with an error (HTTP ${error.status}).`;
  }
}
