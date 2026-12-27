import {
  FormEvent,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { Link, useSearchParams } from 'react-router-dom';

import { AdminApiError } from '../lib/api';
import {
  AuthMethodName,
  PolicyDocument,
  PolicyRule,
  PolicyRuleAction,
  PolicyRuleDispatchMatcher,
  PolicyRulePreviewResponse,
  PolicyRulePreviewSample,
  PrincipalMatcher,
  createPolicyRule,
  fetchPolicy,
  isAuthMethodName,
  isPolicyRuleAction,
  patchPolicyRule,
  previewPolicyRule,
} from '../lib/policy';
import {
  TrafficEndpoint,
  emptyTrafficFilters,
  fetchTrafficEndpoints,
} from '../lib/traffic';
import { useUnsavedChanges } from '../lib/unsavedChanges';
import { pathCaseGap } from '../lib/pathCase';
import { POLICY_V1_SCHEMA_VERSION } from './policy-studio/model';
import { PathCaseWarning } from './PathCaseWarning';
import { pathSpelling } from '../lib/pathSpelling';
import { RuleWorkspaceNav } from './RuleWorkspaceNav';
import { EventTime } from './EventTime';

export const RULE_PREVIEW_DEBOUNCE_MS = 450;

const RULE_PREVIEW_SAMPLE_LIMIT = 5;
const DEFAULT_PREVIEW_WINDOW_HOURS = 24;
const METHOD_OPTIONS = [
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
];
const AUTH_METHOD_OPTIONS: Array<{
  value: AuthMethodName;
  label: string;
}> = [
  { value: 'bearer_token', label: 'Bearer token' },
  { value: 'session_cookie', label: 'Session cookie' },
  { value: 'service_token', label: 'Service token' },
  { value: 'client_certificate', label: 'Client certificate' },
];
const ACTION_OPTIONS: Array<{
  value: PolicyRuleAction;
  label: string;
  description: string;
}> = [
  {
    value: 'allow',
    label: 'Allow',
    description: 'Forward matching requests.',
  },
  {
    value: 'deny',
    label: 'Deny',
    description: 'Reject matching requests.',
  },
  {
    value: 'shadow',
    label: 'Shadow',
    description:
      'Record that a deny rule would have refused matching requests. It changes no answer: what the policy refuses stays refused.',
  },
];

type RuleFormState = {
  matcherType: 'path' | 'tool';
  methods: string[];
  path: string;
  toolName: string;
  /** Kept while the action changes, sent only for a deny rule on a path. */
  caseInsensitive: boolean;
  /** What people call the rule, why it exists and who answers for it. Policy v1 only. */
  name: string;
  description: string;
  owner: string;
  /** The rule's metadata as loaded, so a save keeps its status and tags. */
  metadata?: unknown;
  roles: string[];
  roleDraft: string;
  issuers: string[];
  issuerDraft: string;
  authMethods: AuthMethodName[];
  principalIds: string[];
  principalIdDraft: string;
  action: PolicyRuleAction;
  dispatch?: PolicyRuleDispatchMatcher;
  conditions?: unknown;
};

type FormErrors = {
  path?: string;
  toolName?: string;
};

type LoadState =
  | { kind: 'loading' }
  | { kind: 'ready' }
  | { kind: 'error'; title: string; message: string; tone: 'warning' | 'error' };

type SaveState =
  | { kind: 'idle' }
  | { kind: 'saving' }
  | { kind: 'saved'; message: string }
  | { kind: 'held' }
  | { kind: 'error'; title: string; message: string; tone: 'warning' | 'error' };

type PreviewState =
  | { kind: 'idle'; message: string }
  | { kind: 'invalid'; message: string }
  | { kind: 'loading' }
  | { kind: 'ready'; response: PolicyRulePreviewResponse }
  | {
      kind: 'unsupported' | 'unavailable' | 'forbidden' | 'unauthorized' | 'error';
      title: string;
      message: string;
      tone: 'warning' | 'error';
    };

export function RuleEditor() {
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedRuleId = searchParams.get('rule_id')?.trim() || null;
  const [form, setForm] = useState<RuleFormState>(() => ({
    ...emptyRuleForm(),
    ...(requestedRuleId === null ? formFromPrefillParams(searchParams) : {}),
  }));
  const [policyEtag, setPolicyEtag] = useState<string | null>(null);
  const [policy, setPolicy] = useState<PolicyDocument | null>(null);
  const [roleOptions, setRoleOptions] = useState<string[]>([]);
  const [endpointTemplates, setEndpointTemplates] = useState<string[]>([]);
  const [loadState, setLoadState] = useState<LoadState>({ kind: 'loading' });
  const [saveState, setSaveState] = useState<SaveState>({ kind: 'idle' });
  // Saving goes live at once, so the first press of Save asks and the second publishes.
  const [confirming, setConfirming] = useState(false);
  const [previewState, setPreviewState] = useState<PreviewState>({
    kind: 'idle',
    message: 'Enter a path pattern to preview matched traffic.',
  });
  const [errors, setErrors] = useState<FormErrors>({});
  const [canWrite, setCanWrite] = useState(true);
  const { markChanged, markSaved, revision } = useUnsavedChanges();
  const [previewWindowHours, setPreviewWindowHours] = useState(
    DEFAULT_PREVIEW_WINDOW_HOURS,
  );
  const previewGenerationRef = useRef(0);
  const createdRuleIdRef = useRef<string | null>(null);
  const persistedRuleIdRef = useRef(requestedRuleId);
  const savingRef = useRef(false);

  useEffect(() => {
    // Creation already returned the rule and new ETag. Keep edits made while
    // the save was in flight when moving to its persistent edit URL.
    if (requestedRuleId !== null && requestedRuleId === createdRuleIdRef.current) {
      createdRuleIdRef.current = null;
      return;
    }
    if (requestedRuleId === null && persistedRuleIdRef.current !== null) {
      setForm({ ...emptyRuleForm(), ...formFromPrefillParams(searchParams) });
    }
    persistedRuleIdRef.current = requestedRuleId;
    let isCurrent = true;

    async function loadPolicy() {
      setLoadState({ kind: 'loading' });
      try {
        const response = await fetchPolicy();
        if (!isCurrent) {
          return;
        }

        setPolicyEtag(response.etag);
        setPolicy(response.policy);
        setCanWrite(response.canWrite);
        setRoleOptions(policyRoleNames(response.policy));
        markSaved();

        if (requestedRuleId !== null) {
          const existingRule = response.policy.rules.find(
            (rule) => rule.id === requestedRuleId,
          );
          if (!existingRule) {
            setLoadState({
              kind: 'error',
              title: 'Rule not found',
              message: `No active policy rule has id ${requestedRuleId}.`,
              tone: 'warning',
            });
            return;
          }
          setForm(formFromRule(existingRule));
        }

        setLoadState({ kind: 'ready' });
      } catch (error) {
        if (!isCurrent) {
          return;
        }
        setPolicyEtag(null);
        setLoadState(toPolicyLoadError(error));
      }
    }

    void loadPolicy();

    return () => {
      isCurrent = false;
    };
  }, [requestedRuleId]);

  useEffect(() => {
    let isCurrent = true;

    async function loadEndpointHints() {
      try {
        const response = await fetchTrafficEndpoints(emptyTrafficFilters());
        if (!isCurrent) {
          return;
        }
        setEndpointTemplates(uniqueEndpointTemplates(response.endpoints));
      } catch {
        if (isCurrent) {
          setEndpointTemplates([]);
        }
      }
    }

    void loadEndpointHints();

    return () => {
      isCurrent = false;
    };
  }, []);

  const namesRules = policy?.schema_version === POLICY_V1_SCHEMA_VERSION;
  const candidateRule = useMemo(
    () => ruleFromForm(form),
    [
      form.action,
      form.authMethods,
      form.issuers,
      form.matcherType,
      form.methods,
      form.path,
      form.caseInsensitive,
      form.principalIds,
      form.roles,
      form.toolName,
      form.dispatch,
      form.conditions,
    ],
  );
  // Judged where the rule stands in the policy, or last for a new rule.
  const caseGap = useMemo(() => {
    if (!policy) return null;
    const position = policy.rules.findIndex((rule) => rule.id === requestedRuleId);
    const rules = [...policy.rules];
    const index = position === -1 ? rules.length : position;
    rules[index] = { enabled: rules[index]?.enabled, ...candidateRule };
    return pathCaseGap({ ...policy, rules }, index);
  }, [candidateRule, policy, requestedRuleId]);
  const spelling = useMemo(
    () => (form.matcherType === 'tool' ? null : pathSpelling(form.path.trim())),
    [form.matcherType, form.path],
  );
  const candidateKey = useMemo(
    () => JSON.stringify(candidateRule),
    [candidateRule],
  );
  // An allow rule cannot add a tool: only the policy's `tools` member makes one callable.
  const shadowRefused =
    previewState.kind === 'ready' ? refusedSamples(previewState.response.samples) : 0;
  const unnamedTool = useMemo(() => {
    const tool = candidateRule.tool_name?.trim();
    if (!policy || !tool || candidateRule.action !== 'allow') return null;
    const named = policy.tools;
    const known = typeof named === 'object' && named !== null && !Array.isArray(named) && tool in named;
    return known ? null : tool;
  }, [candidateRule, policy]);

  // A tool's own `allowed_roles` decide first: a rule cannot let in a role the tool leaves out.
  const toolRoles = useMemo(() => {
    const tool = candidateRule.tool_name?.trim();
    const named = policy?.tools;
    if (!tool || typeof named !== 'object' || named === null || Array.isArray(named)) return null;
    const entry = (named as Record<string, unknown>)[tool];
    if (typeof entry !== 'object' || entry === null) return null;
    const allowed = (entry as { allowed_roles?: unknown }).allowed_roles;
    const roles = Array.isArray(allowed)
      ? allowed.filter((role): role is string => typeof role === 'string')
      : [];
    const asked = candidateRule.action === 'allow' ? (candidateRule.principal?.roles ?? []) : [];
    return {
      tool,
      roles,
      leftOut: roles.length === 0 ? [] : asked.filter((role) => !roles.includes(role)),
    };
  }, [candidateRule, policy]);

  const matcherError = validateMatcher(form);
  const matcherValue =
    form.matcherType === 'tool' ? form.toolName.trim() : form.path.trim();
  const previewLimitation = candidateRule.conditions != null
    ? 'Retained observations lack the facts needed to evaluate this rule’s policy condition.'
    : form.matcherType === 'tool'
      ? 'Historical preview supports HTTP path rules. Use Policy Studio to simulate an MCP tool call.'
      : null;

  // Invalidate stale preview promises before passive effect cleanup runs.
  useLayoutEffect(() => {
    previewGenerationRef.current += 1;
    return () => {
      previewGenerationRef.current += 1;
    };
  }, [candidateKey, candidateRule, matcherError, matcherValue, previewWindowHours, previewLimitation]);

  useEffect(() => {
    const previewGeneration = previewGenerationRef.current;
    const isCurrentPreview = () =>
      previewGenerationRef.current === previewGeneration;
    if (previewLimitation !== null) {
      setPreviewState({ kind: 'idle', message: previewLimitation });
      return;
    }
    if (matcherValue.length === 0) {
      setPreviewState({
        kind: 'idle',
        message: 'Enter a matcher to preview matched traffic.',
      });
      return;
    }
    if (matcherError) {
      setPreviewState({
        kind: 'invalid',
        message: matcherError,
      });
      return;
    }

    const controller = new AbortController();
    setPreviewState({ kind: 'loading' });
    const timer = window.setTimeout(() => {
      void loadPreview(controller.signal);
    }, RULE_PREVIEW_DEBOUNCE_MS);

    async function loadPreview(signal: AbortSignal) {
      const windowEnd = new Date();
      const windowStart = new Date(
        windowEnd.valueOf() - previewWindowHours * 60 * 60 * 1000,
      );

      try {
        const response = await previewPolicyRule(
          {
            rule: candidateRule,
            from: windowStart.toISOString(),
            to: windowEnd.toISOString(),
            sample_limit: RULE_PREVIEW_SAMPLE_LIMIT,
          },
          signal,
        );
        if (!isCurrentPreview()) {
          return;
        }
        setPreviewState({ kind: 'ready', response });
      } catch (error) {
        if (signal.aborted || isAbortError(error)) {
          return;
        }
        if (!isCurrentPreview()) {
          return;
        }
        setPreviewState(toPreviewError(error));
      }
    }

    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [candidateKey, candidateRule, matcherError, matcherValue, previewWindowHours, previewLimitation]);

  function updatePath(value: string) {
    setForm((current) => ({ ...current, path: value }));
    setErrors((current) => ({ ...current, path: undefined }));
    setSaveState({ kind: 'idle' });
  }

  function updateToolName(value: string) {
    setForm((current) => ({ ...current, toolName: value }));
    setErrors((current) => ({ ...current, toolName: undefined }));
    setSaveState({ kind: 'idle' });
  }

  function updateMatcherType(matcherType: RuleFormState['matcherType']) {
    setForm((current) =>
      matcherType === 'tool' && current.dispatch
        ? current
        : { ...current, matcherType },
    );
    setErrors({});
    setSaveState({ kind: 'idle' });
  }

  function toggleMethod(method: string) {
    setForm((current) => {
      const hasMethod = current.methods.includes(method);
      const methods = hasMethod
        ? current.methods.filter((item) => item !== method)
        : [...current.methods, method];
      return { ...current, methods };
    });
    setSaveState({ kind: 'idle' });
  }

  function setAnyMethod() {
    setForm((current) => ({ ...current, methods: [] }));
    setSaveState({ kind: 'idle' });
  }

  function toggleAuthMethod(authMethod: AuthMethodName) {
    setForm((current) => {
      const hasAuthMethod = current.authMethods.includes(authMethod);
      const authMethods = hasAuthMethod
        ? current.authMethods.filter((item) => item !== authMethod)
        : [...current.authMethods, authMethod];
      return { ...current, authMethods };
    });
    setSaveState({ kind: 'idle' });
  }

  function updateAction(action: PolicyRuleAction) {
    setForm((current) => ({ ...current, action }));
    setSaveState({ kind: 'idle' });
  }

  function addRole() {
    const value = form.roleDraft.trim();
    if (value.length === 0) {
      return;
    }
    setForm((current) => ({
      ...current,
      roles: addUnique(current.roles, value),
      roleDraft: '',
    }));
    markChanged();
    setSaveState({ kind: 'idle' });
  }

  function removeRole(role: string) {
    markChanged();
    setForm((current) => ({
      ...current,
      roles: current.roles.filter((item) => item !== role),
    }));
    setSaveState({ kind: 'idle' });
  }

  function addIssuer() {
    const value = form.issuerDraft.trim();
    if (value.length === 0) {
      return;
    }
    setForm((current) => ({
      ...current,
      issuers: addUnique(current.issuers, value),
      issuerDraft: '',
    }));
    markChanged();
    setSaveState({ kind: 'idle' });
  }

  function removeIssuer(issuer: string) {
    markChanged();
    setForm((current) => ({
      ...current,
      issuers: current.issuers.filter((item) => item !== issuer),
    }));
    setSaveState({ kind: 'idle' });
  }

  function addPrincipalId() {
    const value = form.principalIdDraft.trim();
    if (value.length === 0) {
      return;
    }
    setForm((current) => ({
      ...current,
      principalIds: addUnique(current.principalIds, value),
      principalIdDraft: '',
    }));
    markChanged();
    setSaveState({ kind: 'idle' });
  }

  function removePrincipalId(principalId: string) {
    markChanged();
    setForm((current) => ({
      ...current,
      principalIds: current.principalIds.filter((item) => item !== principalId),
    }));
    setSaveState({ kind: 'idle' });
  }

  async function saveRule(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (savingRef.current) {
      return;
    }

    const nextErrors = validateForm(form);
    setErrors(nextErrors);
    setSaveState({ kind: 'idle' });
    if (Object.keys(nextErrors).length > 0) {
      // The field with the error is usually off screen from the Save button.
      document.getElementById(nextErrors.path ? 'rule-path' : 'rule-tool-name')?.focus();
      return;
    }

    if (policyEtag === null) {
      setSaveState({
        kind: 'error',
        title: 'Policy ETag unavailable',
        message: 'Refresh the rule editor before saving this rule.',
        tone: 'warning',
      });
      return;
    }

    if (!confirming) {
      setConfirming(true);
      return;
    }
    setConfirming(false);

    savingRef.current = true;
    setSaveState({ kind: 'saving' });
    const rule = { ...ruleFromForm(form), metadata: namesRules ? metadataFromForm(form) : undefined };
    const sentRevision = revision();
    const persistedRuleId = persistedRuleIdRef.current;

    try {
      const response =
        persistedRuleId === null
          ? await createPolicyRule(rule, policyEtag)
          : await patchPolicyRule(persistedRuleId, policyEtag, {
              ...rulePatchFromRule(rule),
              // Stated on policy v1 only, where an empty value clears it.
              ...(namesRules ? { metadata: rule.metadata ?? {} } : {}),
            });
      setPolicyEtag(response.etag);
      if (persistedRuleId === null) {
        const createdId = response.value.id?.trim();
        if (!createdId) {
          setPolicyEtag(null);
          setSaveState({
            kind: 'error',
            title: 'Rule created without an ID',
            message: 'Open the saved rule from the rulebase before saving again.',
            tone: 'warning',
          });
          return;
        }
        createdRuleIdRef.current = createdId;
        persistedRuleIdRef.current = createdId;
        setSearchParams({ rule_id: createdId }, { replace: true });
      }
      markSaved(sentRevision);
      setSaveState({ kind: 'saved', message: 'Rule saved.' });
    } catch (error) {
      setSaveState(toSaveError(error));
    } finally {
      savingRef.current = false;
    }
  }

  const isEditing = requestedRuleId !== null;
  const heading = isEditing ? 'Edit policy rule' : 'Create policy rule';
  const canRenderForm = loadState.kind === 'ready';

  return (
    <main className="logs-page rule-editor-page">
      <section
        className="panel logs-panel rule-editor-panel"
        aria-labelledby="rule-editor-heading"
      >
        <div className="section-heading logs-heading">
          <div>
            <h2 id="rule-editor-heading">{heading}</h2>
          </div>
          <span className="result-count">
            {isEditing ? requestedRuleId : 'New rule'}
          </span>
        </div>

        <RuleWorkspaceNav />

        {loadState.kind === 'loading' ? (
          <div className="loading-state" role="status">
            Loading policy
          </div>
        ) : null}

        {loadState.kind === 'error' ? (
          <EditorAlert
            title={loadState.title}
            message={loadState.message}
            tone={loadState.tone}
          />
        ) : null}

        {canRenderForm && !canWrite ? (
          <EditorAlert
            title="Policy write permission required"
            message="You can read the policy but not change it: this session does not include admin:policy:write."
            tone="warning"
          />
        ) : null}

        {canRenderForm ? (
          <div className="rule-editor-layout">
            <form
              onChange={() => {
                markChanged();
                setConfirming(false);
              }}
              className="rule-form"
              onSubmit={saveRule}
              noValidate
            >
              <section className="rule-form-section" aria-labelledby="rule-about-heading">
                <div className="section-heading">
                  <h3 id="rule-about-heading">About this rule</h3>
                </div>
                {namesRules ? (
                  <>
                    <label className="rule-field" htmlFor="rule-name">
                      <span className="field-label">Name</span>
                      <input
                        id="rule-name"
                        className="rule-input"
                        type="text"
                        maxLength={128}
                        value={form.name}
                        placeholder="Block exports for contractors"
                        onChange={(event) =>
                          setForm((current) => ({ ...current, name: event.target.value }))
                        }
                      />
                    </label>
                    <label className="rule-field" htmlFor="rule-description">
                      <span className="field-label">Why it exists</span>
                      <textarea
                        id="rule-description"
                        className="rule-input"
                        rows={2}
                        maxLength={512}
                        value={form.description}
                        placeholder="The reason, a ticket or the review that asked for it"
                        onChange={(event) =>
                          setForm((current) => ({ ...current, description: event.target.value }))
                        }
                      />
                    </label>
                    <label className="rule-field" htmlFor="rule-owner">
                      <span className="field-label">Owner</span>
                      <input
                        id="rule-owner"
                        className="rule-input"
                        type="text"
                        maxLength={128}
                        value={form.owner}
                        placeholder="The team or person to ask about it"
                        onChange={(event) =>
                          setForm((current) => ({ ...current, owner: event.target.value }))
                        }
                      />
                    </label>
                    <p className="rule-hint">
                      All three are optional and never change what the rule does. They show on
                      Rules, in History and in the policy file.
                    </p>
                  </>
                ) : (
                  <p className="rule-hint">
                    A rule can carry a name, a reason and an owner once the policy is in the
                    newer format. <Link to="/policy/studio">Convert it in Policy Studio</Link>:
                    the conversion changes no decision.
                  </p>
                )}
              </section>

              <section
                className="rule-form-section"
                aria-labelledby="rule-match-heading"
              >
                <div className="section-heading">
                  <h3 id="rule-match-heading">Request shape</h3>
                </div>

                <fieldset className="rule-fieldset">
                  <legend>Rule target</legend>
                  <div className="rule-check-grid two-column">
                    <label className="rule-check-row">
                      <input
                        type="radio"
                        className="rule-radio"
                        name="rule-matcher-type"
                        checked={form.matcherType === 'path'}
                        onChange={() => updateMatcherType('path')}
                      />
                      HTTP path
                    </label>
                    <label className="rule-check-row">
                      <input
                        type="radio"
                        className="rule-radio"
                        name="rule-matcher-type"
                        checked={form.matcherType === 'tool'}
                        disabled={Boolean(form.dispatch)}
                        onChange={() => updateMatcherType('tool')}
                      />
                      MCP tool
                    </label>
                  </div>
                </fieldset>

                {form.matcherType === 'path' ? (
                  <>
                    <fieldset className="rule-fieldset">
                      <legend>HTTP methods</legend>
                      <div className="rule-check-grid">
                        <label className="rule-check-row">
                          <input
                            type="checkbox"
                            className="rule-checkbox"
                            checked={form.methods.length === 0}
                            onChange={setAnyMethod}
                          />
                          Any method
                        </label>
                        {METHOD_OPTIONS.map((method) => (
                          <label className="rule-check-row" key={method}>
                            <input
                              type="checkbox"
                              className="rule-checkbox"
                              checked={form.methods.includes(method)}
                              onChange={() => toggleMethod(method)}
                            />
                            {method}
                          </label>
                        ))}
                      </div>
                    </fieldset>

                    <label className="rule-field" htmlFor="rule-path">
                      <span className="field-label">Path pattern</span>
                      <input
                        id="rule-path"
                        className={`rule-input ${errors.path ? 'is-error' : ''}`}
                        type="text"
                        value={form.path}
                        list="rule-path-suggestions"
                        placeholder="/api/users/{id}"
                        spellCheck={false}
                        onChange={(event) => updatePath(event.target.value)}
                      />
                    </label>
                    <datalist id="rule-path-suggestions">
                      {endpointTemplates.map((template) => (
                        <option key={template} value={template} />
                      ))}
                    </datalist>
                    {errors.path ? (
                      <p className="rule-hint is-error">{errors.path}</p>
                    ) : (
                      <p className="rule-hint">
                        Use literal segments, <code>*</code> for one segment,{' '}
                        <code>**</code> for zero or more segments, and{' '}
                        <code>{'{name}'}</code> for a named segment.
                      </p>
                    )}
                    {form.action === 'deny' || form.action === 'shadow' ? (
                      <p className="rule-hint" id="rule-final-slash-hint">
                        A {form.action === 'deny' ? 'deny' : 'shadow'} rule covers its path with
                        or without a final slash: <code>/orders</code> also matches{' '}
                        <code>/orders/</code>. An allow rule matches only what is written.
                      </p>
                    ) : null}
                    <label className="rule-check-row with-hint" htmlFor="rule-case-insensitive">
                      <input
                        id="rule-case-insensitive"
                        type="checkbox"
                        className="rule-checkbox"
                        checked={form.action === 'deny' && form.caseInsensitive}
                        disabled={form.action !== 'deny'}
                        onChange={(event) =>
                          setForm((current) => ({ ...current, caseInsensitive: event.target.checked }))
                        }
                      />
                      <span>
                        Ignore upper and lower case
                        <small className="rule-hint">
                          {form.action === 'deny'
                            ? 'The rule then also denies /Admin and /ADMIN for /admin. Use it when your API server treats them as the same path.'
                            : 'Only a deny rule can ignore case, so that it can only ever refuse more.'}
                        </small>
                      </span>
                    </label>
                  </>
                ) : (
                  <>
                    <label className="rule-field" htmlFor="rule-tool-name">
                      <span className="field-label">Tool name</span>
                      <input
                        id="rule-tool-name"
                        className={`rule-input ${errors.toolName ? 'is-error' : ''}`}
                        type="text"
                        value={form.toolName}
                        placeholder="reports.export"
                        spellCheck={false}
                        onChange={(event) => updateToolName(event.target.value)}
                      />
                    </label>
                    {errors.toolName ? (
                      <p className="rule-hint is-error">{errors.toolName}</p>
                    ) : (
                      <p className="rule-hint">
                        Match one exact MCP tool name.
                      </p>
                    )}
                  </>
                )}
              </section>

              <section
                className="rule-form-section"
                aria-labelledby="rule-principal-heading"
              >
                <div className="section-heading">
                  <h3 id="rule-principal-heading">Caller constraints</h3>
                </div>

                <TokenListField
                  label="Role constraints"
                  inputId="rule-role"
                  value={form.roleDraft}
                  values={form.roles}
                  placeholder="support"
                  suggestions={roleOptions}
                  suggestionListId="rule-role-suggestions"
                  addButtonLabel="Add role"
                  emptyText="Any role"
                  onChange={(value) =>
                    setForm((current) => ({ ...current, roleDraft: value }))
                  }
                  onAdd={addRole}
                  onRemove={removeRole}
                />

                <TokenListField
                  label="Issuers"
                  inputId="rule-issuer"
                  value={form.issuerDraft}
                  values={form.issuers}
                  placeholder="https://idp.example/"
                  addButtonLabel="Add issuer"
                  emptyText="Any issuer"
                  onChange={(value) =>
                    setForm((current) => ({ ...current, issuerDraft: value }))
                  }
                  onAdd={addIssuer}
                  onRemove={removeIssuer}
                />

                <fieldset className="rule-fieldset">
                  <legend>Auth methods</legend>
                  <div className="rule-check-grid two-column">
                    {AUTH_METHOD_OPTIONS.map((option) => (
                      <label className="rule-check-row" key={option.value}>
                        <input
                          type="checkbox"
                          className="rule-checkbox"
                          checked={form.authMethods.includes(option.value)}
                          onChange={() => toggleAuthMethod(option.value)}
                        />
                        {option.label}
                      </label>
                    ))}
                  </div>
                  <p className="rule-hint">Leave all unchecked for any auth method.</p>
                </fieldset>

                <TokenListField
                  label="Principal IDs"
                  inputId="rule-principal-id"
                  value={form.principalIdDraft}
                  values={form.principalIds}
                  placeholder="user-123"
                  addButtonLabel="Add principal ID"
                  emptyText="Any principal ID"
                  onChange={(value) =>
                    setForm((current) => ({
                      ...current,
                      principalIdDraft: value,
                    }))
                  }
                  onAdd={addPrincipalId}
                  onRemove={removePrincipalId}
                />
              </section>

              <section
                className="rule-form-section"
                aria-labelledby="rule-action-heading"
              >
                <div className="section-heading">
                  <h3 id="rule-action-heading">Action</h3>
                </div>
                <fieldset className="action-fieldset">
                  <legend className="sr-only">Rule action</legend>
                  <div className="action-choice-grid">
                    {ACTION_OPTIONS.map((option) => (
                      <label
                        className={`action-choice-card ${option.value} ${
                          form.action === option.value ? 'is-selected' : ''
                        }`}
                        key={option.value}
                      >
                        <input
                          type="radio"
                          className="rule-radio"
                          name="rule-action"
                          value={option.value}
                          checked={form.action === option.value}
                          onChange={() => updateAction(option.value)}
                        />
                        <span className={`badge ${actionBadgeClass(option.value)}`}>
                          {option.label}
                        </span>
                        <span>{option.description}</span>
                      </label>
                    ))}
                  </div>
                </fieldset>
              </section>

              {caseGap ? <PathCaseWarning gap={caseGap} /> : null}
              {spelling?.kind === 'respell' ? (
                <div className="alert warning" role="note">
                  <strong>This path is not in the spelling the gateway matches.</strong>
                  <span>
                    Written this way the rule is saved but never matches. On a route that allows
                    encoded paths, the gateway compares rules with{' '}
                    <code>{spelling.canonical}</code>: a space and letters outside ASCII are
                    escaped in upper case, and <code>@ : + , =</code> are written as themselves.
                  </span>
                  <span>
                    <button
                      type="button"
                      className="button secondary"
                      onClick={() => updatePath(spelling.canonical)}
                    >
                      Use {spelling.canonical}
                    </button>
                  </span>
                </div>
              ) : null}
              {spelling?.kind === 'never' ? (
                <div className="alert warning" role="note">
                  <strong>No request can match this path.</strong>
                  <span>
                    The gateway refuses every request whose path carries{' '}
                    <code>{spelling.escape}</code>, so this rule is saved but never matches. Only
                    an escaped space, an escaped <code>@ : + , =</code> and escaped letters outside
                    ASCII reach a rule, and only on a route that allows encoded paths.
                  </span>
                </div>
              ) : null}
              {candidateRule.action === 'shadow' ? (
                <ShadowOnlyRecordsNote refused={shadowRefused} />
              ) : null}
              {unnamedTool ? (
                <div className="alert warning" role="status">
                  <strong>This rule will not let anyone call {unnamedTool} yet.</strong> The
                  policy does not name that tool, and a tool the policy does not name is refused
                  for everyone as “not defined”. Add it under <strong>Tools</strong> in{' '}
                  <Link to="/policy/studio">Policy Studio</Link> with the roles that may call it;
                  a rule can then narrow who gets through.
                </div>
              ) : null}
              {toolRoles && toolRoles.leftOut.length > 0 ? (
                <div className="alert warning" role="status">
                  <strong>
                    This rule will not let {toolRoles.leftOut.join(', ')} call {toolRoles.tool}.
                  </strong>{' '}
                  The tool itself lists who may call it ({toolRoles.roles.join(', ')}), and a rule
                  cannot add to that list. Add the role to the tool under <strong>Tools</strong> in{' '}
                  <Link to="/policy/studio">Policy Studio</Link>.
                </div>
              ) : toolRoles ? (
                <p className="rule-hint">
                  {toolRoles.roles.length > 0
                    ? `The tool ${toolRoles.tool} can be called by: ${toolRoles.roles.join(', ')}. A rule can narrow that, not widen it.`
                    : `The tool ${toolRoles.tool} lists no roles of its own, so rules like this one and the policy’s default decide who may call it.`}
                </p>
              ) : null}

              <RuleLogicSummary rule={candidateRule} />
              {candidateRule.conditions != null && requestedRuleId !== null ? (
                <Link to={`/policy/studio?rule_id=${encodeURIComponent(requestedRuleId)}`}>
                  Review this condition in Policy Studio
                </Link>
              ) : null}

              {saveState.kind === 'error' ? (
                <EditorAlert
                  title={saveState.title}
                  message={saveState.message}
                  tone={saveState.tone}
                />
              ) : null}

              {saveState.kind === 'held' ? (
                <div className="alert info" role="status">
                  Not live yet: this rule was sent for approval, and a second person has to approve
                  it before it takes effect. <Link to="/policy/approvals">Open approvals</Link>
                </div>
              ) : null}

              {saveState.kind === 'saved' ? (
                <div className="alert info" role="status">
                  {saveState.message}
                </div>
              ) : null}

              {confirming ? (
                <div className="alert warning rule-confirm" role="alertdialog" aria-labelledby="rule-confirm-heading">
                  <h3 id="rule-confirm-heading">
                    {isEditing ? 'Publish this change?' : 'Publish this rule?'}
                  </h3>
                  <p>{plainEnglishRuleSummary(candidateRule)}</p>
                  {candidateRule.action === 'shadow' ? (
                    <ShadowOnlyRecordsNote refused={shadowRefused} inline />
                  ) : null}
                  <p>
                    It takes effect on the next request. If this gateway requires a second
                    approver, it is sent for approval instead. You can undo it from History.
                  </p>
                  <div className="form-actions">
                    <button type="submit" className="primary-button">
                      Confirm and publish
                    </button>
                    <button
                      type="button"
                      className="secondary-button"
                      onClick={() => setConfirming(false)}
                    >
                      Keep editing
                    </button>
                  </div>
                </div>
              ) : null}

              <div className="form-actions">
                <button
                  type="submit"
                  className="primary-button"
                  disabled={saveState.kind === 'saving' || !canWrite || confirming}
                >
                  {saveState.kind === 'saving' ? 'Saving rule' : 'Save rule'}
                </button>
                <Link className="secondary-button" to="/traffic">
                  View traffic inventory
                </Link>
              </div>
            </form>

            <RulePreviewPanel
              state={previewLimitation === null ? previewState : {
                kind: 'unsupported', title: 'Historical preview unavailable',
                message: previewLimitation, tone: 'warning',
              }}
              windowHours={previewWindowHours}
              onWindowHoursChange={setPreviewWindowHours}
            />
          </div>
        ) : null}
      </section>
    </main>
  );
}

function TokenListField({
  label,
  inputId,
  value,
  values,
  placeholder,
  suggestions = [],
  suggestionListId,
  addButtonLabel,
  emptyText,
  onChange,
  onAdd,
  onRemove,
}: {
  label: string;
  inputId: string;
  value: string;
  values: string[];
  placeholder: string;
  suggestions?: string[];
  suggestionListId?: string;
  addButtonLabel: string;
  emptyText: string;
  onChange: (value: string) => void;
  onAdd: () => void;
  onRemove: (value: string) => void;
}) {
  return (
    <div className="rule-field">
      <label className="field-label" htmlFor={inputId}>
        {label}
      </label>
      <div className="rule-token-row">
        <input
          id={inputId}
          className="rule-input"
          type="text"
          value={value}
          list={suggestionListId}
          placeholder={placeholder}
          onChange={(event) => onChange(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === 'Enter') {
              event.preventDefault();
              onAdd();
            }
          }}
        />
        <button
          type="button"
          className="secondary-button"
          onClick={onAdd}
          disabled={value.trim().length === 0}
        >
          {addButtonLabel}
        </button>
      </div>
      {suggestionListId ? (
        <datalist id={suggestionListId}>
          {suggestions.map((suggestion) => (
            <option key={suggestion} value={suggestion} />
          ))}
        </datalist>
      ) : null}
      <div className="rule-chip-list" role="group" aria-label={`${label} selected values`}>
        {values.length === 0 ? (
          <span className="badge neutral">{emptyText}</span>
        ) : (
          values.map((item) => (
            <span className="rule-chip" key={item}>
              {item}
              <button
                type="button"
                aria-label={`Remove ${item}`}
                onClick={() => onRemove(item)}
              >
                x
              </button>
            </span>
          ))
        )}
      </div>
    </div>
  );
}

function RulePreviewPanel({
  state,
  windowHours,
  onWindowHoursChange,
}: {
  state: PreviewState;
  windowHours: number;
  onWindowHoursChange: (value: number) => void;
}) {
  return (
    <aside className="rule-preview-panel" aria-labelledby="rule-preview-heading">
      <div className="section-heading logs-heading">
        <div>
          <h3 id="rule-preview-heading">Historical matches</h3>
        </div>
        <label className="rule-preview-window">
          Window
          <select
            disabled={state.kind === 'unsupported'}
            value={String(windowHours)}
            onChange={(event) =>
              onWindowHoursChange(Number(event.target.value))
            }
          >
            <option value="1">1 hour</option>
            <option value="24">24 hours</option>
            <option value="168">7 days</option>
          </select>
        </label>
      </div>

      {state.kind === 'idle' || state.kind === 'invalid' ? (
        <div className="empty-state">{state.message}</div>
      ) : null}

      {state.kind === 'loading' ? (
        <div className="loading-state" role="status">
          Refreshing preview
        </div>
      ) : null}

      {state.kind === 'ready' ? (
        <PreviewResult response={state.response} windowHours={windowHours} />
      ) : null}

      {state.kind === 'unsupported' ||
      state.kind === 'unavailable' ||
      state.kind === 'forbidden' ||
      state.kind === 'unauthorized' ||
      state.kind === 'error' ? (
        <EditorAlert
          title={state.title}
          message={state.message}
          tone={state.tone}
        />
      ) : null}
    </aside>
  );
}

function PreviewResult({
  response,
  windowHours,
}: {
  response: PolicyRulePreviewResponse;
  windowHours: number;
}) {
  // A truncated scan counted only the newest observations, and an
  // unevaluated observation was counted neither way, so either makes the
  // match count a lower bound for the window, never the window's count.
  const truncated = response.scan_truncated === true;
  const unevaluated = response.unevaluated_event_count ?? 0;
  const lowerBound = truncated || unevaluated > 0 || response.complete === false;

  // Nothing in the window reached the matcher, so there was nothing to
  // count: "would have matched 0 requests" would read as evidence that the
  // rule matches nothing.
  if (response.scanned_event_count === 0 && !lowerBound) {
    return (
      <div className="rule-preview-result">
        <div className="error-panel alert info" role="status">
          <h3>No observations in window</h3>
          <p>
            No requests recorded in the last {formatWindowHours(windowHours)}{' '}
            passed this rule&apos;s method and path pre-filter, so the preview had
            nothing to evaluate. That is not evidence the rule would match
            nothing.
          </p>
        </div>
        <div className="rule-preview-meta">
          <span className="badge neutral">0 scanned</span>
          <span className="badge neutral">{sampleStrategyLabel(response.sample_strategy)}</span>
        </div>
      </div>
    );
  }

  return (
    <div className="rule-preview-result">
      <div className="rule-preview-stat">
        <span className="stat-label">Matched requests</span>
        <span className="stat-value">{formatCount(response.match_count)}</span>
        <span className="body-copy">
          {truncated ? (
            <>
              This rule would have matched at least{' '}
              {formatCount(response.match_count)} requests in the last{' '}
              {formatWindowHours(windowHours)}; the scan stopped after the newest{' '}
              {formatCount(response.scanned_event_count)} observations that passed
              the rule&apos;s method and path pre-filter.
            </>
          ) : lowerBound ? (
            <>
              This rule would have matched at least{' '}
              {formatCount(response.match_count)} requests in the last{' '}
              {formatWindowHours(windowHours)}.
            </>
          ) : (
            <>
              This rule would have matched {formatCount(response.match_count)}{' '}
              requests in the last {formatWindowHours(windowHours)}.
            </>
          )}
          {unevaluated > 0 ? (
            <>
              {' '}
              {formatCount(unevaluated)} of the{' '}
              {formatCount(response.scanned_event_count)} scanned observations
              could not be evaluated against it:{' '}
              {unevaluatedReasonsLabel(response.unevaluated_reasons)}.
            </>
          ) : null}
        </span>
      </div>
      <div className="rule-preview-meta">
        <span className="badge neutral">
          {formatCount(response.scanned_event_count)} scanned
        </span>
        {truncated ? <span className="badge warning">Scan truncated</span> : null}
        {unevaluated > 0 ? (
          <span className="badge warning">
            {formatCount(unevaluated)} not evaluated
          </span>
        ) : null}
        <span className="badge neutral">{sampleStrategyLabel(response.sample_strategy)}</span>
      </div>
      {response.samples.length === 0 ? (
        <div className="empty-state">No matched request samples returned.</div>
      ) : (
        <div
          className="rule-preview-sample-list"
          role="list"
          aria-label="Matched request samples"
        >
          {response.samples.map((sample) => (
            <article
              className="rule-preview-sample"
              role="listitem"
              key={sample.event_id}
            >
              <div className="rule-preview-request">
                <span className="badge neutral">{sample.method}</span>
                <span className="endpoint-template">{sample.path}</span>
              </div>
              <dl className="rule-preview-sample-meta">
                <div>
                  <dt>Status</dt>
                  <dd>{sample.status ?? '-'}</dd>
                </div>
                <div>
                  <dt>Actor</dt>
                  <dd>{actorLabel(sample)}</dd>
                </div>
                <div>
                  <dt>Current rule</dt>
                  <dd>{activeRuleLabel(sample)}</dd>
                </div>
              </dl>
              <EventTime value={sample.timestamp} />
            </article>
          ))}
        </div>
      )}
    </div>
  );
}

function EditorAlert({
  title,
  message,
  tone,
}: {
  title: string;
  message: string;
  tone: 'warning' | 'error';
}) {
  return (
    <div className={`error-panel alert ${tone}`} role="alert">
      <h3>{title}</h3>
      <p>{message}</p>
    </div>
  );
}

function emptyRuleForm(): RuleFormState {
  return {
    matcherType: 'path',
    caseInsensitive: false,
    name: '',
    description: '',
    owner: '',
    methods: [],
    path: '',
    toolName: '',
    roles: [],
    roleDraft: '',
    issuers: [],
    issuerDraft: '',
    authMethods: [],
    principalIds: [],
    principalIdDraft: '',
    action: 'deny',
  };
}

const MCP_OBSERVATION_METHOD = 'MCP';
const MCP_OBSERVATION_PATH_PREFIX = '/mcp/tools/';

function toolNameFromMcpObservation(
  method: string | null,
  path: string | null,
): string | null {
  if (
    method === null ||
    path === null ||
    method.toUpperCase() !== MCP_OBSERVATION_METHOD ||
    !path.startsWith(MCP_OBSERVATION_PATH_PREFIX)
  ) {
    return null;
  }
  const toolName = path.slice(MCP_OBSERVATION_PATH_PREFIX.length);
  return toolName.length === 0 || toolName.includes('/') ? null : toolName;
}

function formFromPrefillParams(
  searchParams: URLSearchParams,
): Partial<RuleFormState> {
  const form: Partial<RuleFormState> = {};

  const method = trimmedSearchParam(searchParams, 'prefill_method');
  if (method !== null && method !== '*') {
    form.methods = [method.toUpperCase()];
  }

  const path = trimmedSearchParam(searchParams, 'prefill_path');
  if (path !== null) {
    form.matcherType = 'path';
    form.path = path;
  }

  // The gateway records a tool call as the observation `MCP /mcp/tools/<name>`.
  // That is a label, not a request: no HTTP path rule ever sees a tool call,
  // so a rule made from one has to match the tool by name to enforce.
  const toolName =
    trimmedSearchParam(searchParams, 'prefill_tool_name') ??
    toolNameFromMcpObservation(method, path);
  if (toolName !== null) {
    form.matcherType = 'tool';
    form.methods = [];
    delete form.path;
    form.toolName = toolName;
  }

  if (toolName === null) {
    const dispatchKind = trimmedSearchParam(
      searchParams,
      'prefill_dispatch_kind',
    );
    const upstreamOrigin = trimmedSearchParam(
      searchParams,
      'prefill_upstream_origin',
    );
    if (dispatchKind === 'contextless') {
      form.dispatch = { kind: 'contextless' };
    } else if (dispatchKind === 'legacy' && upstreamOrigin !== null) {
      form.dispatch = { kind: 'legacy', upstream_origin: upstreamOrigin };
    }
  }

  const role = trimmedSearchParam(searchParams, 'prefill_role');
  if (role !== null) {
    form.roles = [role];
  }

  const issuer = trimmedSearchParam(searchParams, 'prefill_issuer');
  if (issuer !== null) {
    form.issuers = [issuer];
  }

  const authMethod = trimmedSearchParam(searchParams, 'prefill_auth_method');
  if (authMethod !== null && isAuthMethodName(authMethod)) {
    form.authMethods = [authMethod];
  }

  const principalId = trimmedSearchParam(searchParams, 'prefill_principal_id');
  if (principalId !== null) {
    form.principalIds = [principalId];
  }

  const action = trimmedSearchParam(searchParams, 'prefill_action');
  if (action !== null && isPolicyRuleAction(action)) {
    form.action = action;
  }

  return form;
}

function RuleLogicSummary({ rule }: { rule: PolicyRule }) {
  return (
    <section
      className="rule-form-section rule-logic-summary"
      aria-labelledby="rule-logic-summary-heading"
    >
      <div className="section-heading">
        <h3 id="rule-logic-summary-heading">Rule logic</h3>
      </div>
      <div className="rule-summary-box">
        <span className="stat-label">Rule summary</span>
        <p role="group" aria-label="Rule summary">
          {plainEnglishRuleSummary(rule)}
        </p>
      </div>
      <div className="rule-expression-box">
        <span className="stat-label">Rule JSON</span>
        <pre role="group" aria-label="Rule JSON">
          <code>{canonicalRuleJson(rule)}</code>
        </pre>
        <p className="rule-hint">
          This rule's matcher, dispatch binding, principal, action and
          condition as policy JSON, with members sorted by name. Its ID and
          enabled state are not shown.
        </p>
      </div>
      <details className="rule-expression-box">
        <summary>Deprecated policy expression</summary>
        <pre role="group" aria-label="Deprecated policy expression">
          <code>{generatedExpression(rule)}</code>
        </pre>
        <p className="rule-hint">
          Deprecated. The browser generates this pseudo-syntax for display
          only; the gateway never parses it. Use the rule JSON above.
        </p>
      </details>
    </section>
  );
}

// Policy JSON for the rule as this editor holds it. Members are sorted by
// UTF-16 code unit, as RFC 8785 orders them, so equal rules read the same
// whatever order the form or the server produced them in. Undefined members
// are omitted, as they are from the request body.
function canonicalRuleJson(rule: PolicyRule): string {
  return JSON.stringify(sortedJsonMembers(rule), null, 2);
}

function sortedJsonMembers(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortedJsonMembers);
  }
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
        .map(([key, item]) => [key, sortedJsonMembers(item)]),
    );
  }
  return value;
}

function plainEnglishRuleSummary(rule: PolicyRule): string {
  const target =
    rule.tool_name && rule.tool_name.trim().length > 0
      ? `MCP tool calls to ${rule.tool_name.trim()}`
      : `${formatMethodsForSummary(rule.methods ?? [])} requests to ${
          rule.path?.trim() || '(path not set)'
        }${rule.case_insensitive === true ? ', in any upper or lower case' : ''}`;
  const principal = principalSummary(rule.principal);
  const dispatch = dispatchSummary(rule.dispatch);

  const condition = rule.conditions != null ? ' when its additional policy condition matches' : '';
  return `${actionSummaryVerb(rule.action)} ${target}${principal}${dispatch}${condition}.`;
}

// Marked deprecated in the UI as advance notice (issue #243): display-only
// pseudo-syntax that the gateway never parses. ADR-0004 rollout step 8
// deprecates it only after a compatible server-backed replacement ships and a
// documented migration window passes. The rule JSON is built in the browser,
// so that condition is not met yet; keep this until it is.
function generatedExpression(rule: PolicyRule): string {
  if (rule.conditions != null) {
    return 'The additional policy condition is defined in the policy document. Review the complete rule in Policy Studio.';
  }
  const lines: string[] = [];

  if (rule.tool_name && rule.tool_name.trim().length > 0) {
    lines.push(`mcp.tool == ${JSON.stringify(rule.tool_name.trim())}`);
  } else {
    const methods = normalizeMethods(rule.methods ?? []);
    if (methods.length > 0) {
      lines.push(`request.method in ${JSON.stringify(methods)}`);
    } else {
      lines.push('request.method matches "*"');
    }
    lines.push(
      `request.path matches ${JSON.stringify(rule.path?.trim() || '(path not set)')}`,
    );
    if (rule.dispatch) {
      lines.push(`proxy.dispatch_kind == ${JSON.stringify(rule.dispatch.kind)}`);
      if (rule.dispatch.kind === 'legacy' && rule.dispatch.upstream_origin) {
        lines.push(
          `proxy.upstream_origin == ${JSON.stringify(rule.dispatch.upstream_origin)}`,
        );
      }
    }
  }

  const roles = normalizeStrings(rule.principal?.roles ?? []);
  if (roles.length > 0) {
    lines.push(
      `(${roles.map((role) => `principal.roles contains ${JSON.stringify(role)}`).join(' OR ')})`,
    );
  }
  const issuers = normalizeStrings(rule.principal?.issuers ?? []);
  if (issuers.length > 0) {
    lines.push(`principal.issuer in ${JSON.stringify(issuers)}`);
  }
  const authMethods = normalizeAuthMethods(rule.principal?.auth_methods ?? []);
  if (authMethods.length > 0) {
    lines.push(`principal.auth_method in ${JSON.stringify(authMethods)}`);
  }
  const principalIds = normalizeStrings(rule.principal?.principal_ids ?? []);
  if (principalIds.length > 0) {
    lines.push(`principal.id in ${JSON.stringify(principalIds)}`);
  }
  lines.push(`decision = ${JSON.stringify(rule.action)}`);

  return lines.join('\nAND ');
}

/**
 * How many of the loaded past matches were refused. A shadow rule leaves each
 * of them refused: it records and never opens access.
 */
export function refusedSamples(samples: PolicyRulePreviewSample[]): number {
  return samples.filter(
    (sample) => sample.status === 403 || sample.policy_decision === 'deny',
  ).length;
}

function ShadowOnlyRecordsNote({ refused, inline = false }: { refused: number; inline?: boolean }) {
  const body = (
    <>
      <strong>A shadow rule only records.</strong> A request it matches gets the answer it would
      get without the rule: forwarded where the policy allows it, and marked as one a deny rule
      would have refused. It never lets through a request the policy refuses, and a deny rule
      below it still denies.
      {refused > 0 ? (
        <>
          {' '}
          <strong>
            {refused === 1
              ? '1 past request shown under Historical matches was refused'
              : `${refused} past requests shown under Historical matches were refused`}
          </strong>{' '}
          and would stay refused.
        </>
      ) : null}
    </>
  );
  return inline ? (
    <p>{body}</p>
  ) : (
    <div className="alert info" role="status">
      {body}
    </div>
  );
}

function actionSummaryVerb(action: PolicyRuleAction): string {
  switch (action) {
    case 'allow':
      return 'Allow';
    case 'deny':
      return 'Deny';
    case 'shadow':
      return 'Log-only';
  }
}

function dispatchSummary(dispatch: PolicyRuleDispatchMatcher | undefined): string {
  if (!dispatch) {
    return '';
  }
  return dispatch.kind === 'legacy' && dispatch.upstream_origin
    ? ` via legacy upstream ${dispatch.upstream_origin}`
    : ' without proxy dispatch';
}

function formatMethodsForSummary(methods: string[]): string {
  const normalized = normalizeMethods(methods);
  return normalized.length > 0 ? normalized.join(', ') : 'any method';
}

function principalSummary(principal: PrincipalMatcher | undefined): string {
  const parts: string[] = [];
  const roles = normalizeStrings(principal?.roles ?? []);
  const issuers = normalizeStrings(principal?.issuers ?? []);
  const authMethods = normalizeAuthMethods(principal?.auth_methods ?? []);
  const principalIds = normalizeStrings(principal?.principal_ids ?? []);

  if (roles.length > 0) {
    parts.push(`${roles.length === 1 ? 'role' : 'roles'} ${joinHumanList(roles)}`);
  }
  if (issuers.length > 0) {
    parts.push(
      `${issuers.length === 1 ? 'issuer' : 'issuers'} ${joinHumanList(issuers)}`,
    );
  }
  if (authMethods.length > 0) {
    parts.push(
      `${authMethods.length === 1 ? 'auth method' : 'auth methods'} ${joinHumanList(
        authMethods.map(formatAuthMethod),
      )}`,
    );
  }
  if (principalIds.length > 0) {
    parts.push(
      `${principalIds.length === 1 ? 'principal' : 'principals'} ${joinHumanList(
        principalIds,
      )}`,
    );
  }

  return parts.length > 0 ? ` for ${joinHumanList(parts)}` : ' for any principal';
}

function joinHumanList(values: string[]): string {
  if (values.length === 0) {
    return '';
  }
  if (values.length === 1) {
    return values[0];
  }
  if (values.length === 2) {
    return `${values[0]} and ${values[1]}`;
  }

  return `${values.slice(0, -1).join(', ')}, and ${values[values.length - 1]}`;
}

function formatAuthMethod(value: string): string {
  switch (value) {
    case 'bearer_token':
      return 'bearer token';
    case 'session_cookie':
      return 'session cookie';
    case 'service_token':
      return 'service token';
    case 'client_certificate':
      return 'client certificate';
    default:
      return value;
  }
}

function formFromRule(rule: PolicyRule): RuleFormState {
  const toolName = rule.tool_name?.trim() ?? '';
  return {
    matcherType: toolName.length > 0 ? 'tool' : 'path',
    methods: normalizeMethods(rule.methods ?? []),
    path: rule.path ?? '',
    caseInsensitive: rule.case_insensitive === true,
    name: metadataText(rule.metadata, 'name'),
    description: metadataText(rule.metadata, 'description'),
    owner: metadataText(rule.metadata, 'owner'),
    metadata: rule.metadata,
    toolName,
    roles: normalizeStrings(rule.principal?.roles ?? []),
    roleDraft: '',
    issuers: normalizeStrings(rule.principal?.issuers ?? []),
    issuerDraft: '',
    authMethods: normalizeAuthMethods(rule.principal?.auth_methods ?? []),
    principalIds: normalizeStrings(rule.principal?.principal_ids ?? []),
    principalIdDraft: '',
    action: rule.action,
    dispatch: rule.dispatch,
    conditions: rule.conditions,
  };
}

function ruleFromForm(form: RuleFormState): PolicyRule {
  if (form.matcherType === 'tool') {
    return {
      methods: [],
      tool_name: form.toolName.trim(),
      principal: principalFromForm(form),
      action: form.action,
      dispatch: undefined,
      conditions: form.conditions,
    };
  }

  return {
    methods: normalizeMethods(form.methods),
    path: form.path.trim(),
    ...(form.action === 'deny' && form.caseInsensitive ? { case_insensitive: true } : {}),
    principal: principalFromForm(form),
    action: form.action,
    dispatch: form.dispatch,
    conditions: form.conditions,
  };
}

function metadataText(metadata: unknown, member: 'name' | 'description' | 'owner'): string {
  if (typeof metadata !== 'object' || metadata === null) return '';
  const value = (metadata as Record<string, unknown>)[member];
  return typeof value === 'string' ? value : '';
}

/** The rule's metadata with the form's three fields, or undefined when nothing is left. */
function metadataFromForm(form: RuleFormState): Record<string, unknown> | undefined {
  const kept =
    typeof form.metadata === 'object' && form.metadata !== null && !Array.isArray(form.metadata)
      ? { ...(form.metadata as Record<string, unknown>) }
      : {};
  for (const member of ['name', 'description', 'owner'] as const) {
    // The policy refuses control characters, so a line break typed into the
    // reason becomes a space instead of a save that can never succeed.
    const value = form[member].replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/ {2,}/g, ' ').trim();
    if (value.length > 0) kept[member] = value;
    else delete kept[member];
  }
  return Object.keys(kept).length > 0 ? kept : undefined;
}

function rulePatchFromRule(rule: PolicyRule) {
  const patch = {
    methods: rule.methods,
    principal: rule.principal,
    action: rule.action,
  };

  // Always stated, so that changing a deny rule to another action also clears it.
  return rule.tool_name
    ? { ...patch, path: null, tool_name: rule.tool_name, case_insensitive: false }
    : { ...patch, path: rule.path, tool_name: null, case_insensitive: rule.case_insensitive === true };
}

function principalFromForm(form: RuleFormState): PrincipalMatcher {
  return {
    roles: normalizeStrings(form.roles),
    issuers: normalizeStrings(form.issuers),
    auth_methods: normalizeAuthMethods(form.authMethods),
    principal_ids: normalizeStrings(form.principalIds),
  };
}

function validateForm(form: RuleFormState): FormErrors {
  if (form.matcherType === 'tool') {
    const toolName = validateToolName(form.toolName);
    return toolName ? { toolName } : {};
  }

  const path =
    validatePathPattern(form.path) ??
    (form.methods.some((method) => method.toUpperCase() === MCP_OBSERVATION_METHOD)
      ? 'MCP is not an HTTP method, so this rule would never match a tool call. Choose "MCP tool" and enter the tool name.'
      : undefined);
  return path ? { path } : {};
}

function validateMatcher(form: RuleFormState): string | undefined {
  if (form.matcherType === 'tool') {
    return validateToolName(form.toolName);
  }

  return validatePathPattern(form.path);
}

function validatePathPattern(value: string): string | undefined {
  const path = value.trim();
  if (path.length === 0) {
    return 'Path pattern is required.';
  }
  if (!path.startsWith('/')) {
    return "Path pattern must start with '/'.";
  }
  if (path.includes('?') || path.includes('#')) {
    return 'Path pattern must not include a query string or fragment.';
  }

  const tail = path.slice(1);
  if (tail.length === 0) {
    return undefined;
  }

  for (const segment of tail.split('/')) {
    if (segment === '*' || segment === '**') {
      continue;
    }
    if (segment.includes('{') || segment.includes('}')) {
      if (!/^\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(segment)) {
        return 'Capture names must start with a letter or underscore and contain only ASCII letters, digits, and underscores.';
      }
    }
  }

  return undefined;
}

function validateToolName(value: string): string | undefined {
  if (value.trim().length === 0) {
    return 'Tool name is required.';
  }

  return undefined;
}

function normalizeStrings(values: string[]): string[] {
  return Array.from(
    new Set(values.map((value) => value.trim()).filter(Boolean)),
  );
}

function normalizeMethods(values: string[]): string[] {
  if (values.length === 0 || values.includes('*')) {
    return [];
  }
  return normalizeStrings(values).map((method) => method.toUpperCase());
}

function normalizeAuthMethods(values: string[]): AuthMethodName[] {
  return values.filter(isAuthMethodName);
}

function addUnique(values: string[], value: string): string[] {
  return normalizeStrings([...values, value]);
}

function trimmedSearchParam(
  searchParams: URLSearchParams,
  name: string,
): string | null {
  const value = searchParams.get(name)?.trim();
  return value && value.length > 0 ? value : null;
}

function policyRoleNames(policy: PolicyDocument): string[] {
  return Object.keys(policy.roles ?? {}).sort((left, right) =>
    left.localeCompare(right),
  );
}

function uniqueEndpointTemplates(endpoints: TrafficEndpoint[]): string[] {
  return Array.from(
    new Set(
      endpoints
        .filter((endpoint) => endpoint.method.trim().toUpperCase() !== 'MCP')
        .map((endpoint) => endpoint.endpoint_template.trim())
        .filter(Boolean),
    ),
  ).sort((left, right) => left.localeCompare(right));
}

function toPolicyLoadError(error: unknown): LoadState {
  if (error instanceof AdminApiError) {
    if (error.status === 401) {
      return {
        kind: 'error',
        title: 'Bearer token required',
        message: 'Paste a bearer token before editing policy rules.',
        tone: 'warning',
      };
    }
    if (error.status === 403) {
      return {
        kind: 'error',
        title: 'Policy read permission required',
        message: 'This token is valid but does not include admin:policy:read.',
        tone: 'error',
      };
    }
    return {
      kind: 'error',
      title: 'Policy load failed',
      message: error.message,
      tone: error.status === 400 ? 'warning' : 'error',
    };
  }

  if (error instanceof Error) {
    return {
      kind: 'error',
      title: 'Policy load failed',
      message: `Network request failed: ${error.message}`,
      tone: 'error',
    };
  }

  return {
    kind: 'error',
    title: 'Policy load failed',
    message: 'Network request failed.',
    tone: 'error',
  };
}

function toPreviewError(error: unknown): PreviewState {
  if (error instanceof AdminApiError) {
    if (error.status === 401) {
      return {
        kind: 'unauthorized',
        title: 'Bearer token required',
        message: 'Paste a bearer token before previewing policy rules.',
        tone: 'warning',
      };
    }
    if (error.status === 403) {
      return {
        kind: 'forbidden',
        title: 'Preview permission required',
        message: 'This token is valid but does not include admin:policy:read.',
        tone: 'error',
      };
    }
    if (error.status === 503) {
      return {
        kind: 'unavailable',
        title: 'Live preview unavailable',
        message:
          'Preview requires AUDIT_SQLITE_PATH to be configured. You can still save the rule.',
        tone: 'warning',
      };
    }
    return {
      kind: 'error',
      title: error.status === 400 ? 'Invalid preview rule' : 'Preview failed',
      message: error.message,
      tone: error.status === 400 ? 'warning' : 'error',
    };
  }

  if (error instanceof Error) {
    return {
      kind: 'error',
      title: 'Preview failed',
      message: `Network request failed: ${error.message}`,
      tone: 'error',
    };
  }

  return {
    kind: 'error',
    title: 'Preview failed',
    message: 'Network request failed.',
    tone: 'error',
  };
}

/** What the gateway said was wrong, in its own words where it gave any. */
function refusalReason(error: AdminApiError): string {
  if (error.validationErrors.length > 0) return error.validationErrors.join(' ');
  if (error.problems.length > 0) {
    return error.problems.map((problem) => `${problem.field}: ${problem.code}`).join('; ');
  }
  return error.message;
}

function toSaveError(error: unknown): SaveState {
  if (error instanceof AdminApiError) {
    // The gateway took the change and holds it for a second person: nothing
    // failed, and the notice at the top of the page links to the request.
    if (error.details.policy_approval) return { kind: 'held' };
    if (error.status === 412) {
      return {
        kind: 'error',
        title: 'Policy changed',
        message:
          'Policy changed while you were editing. Refresh the rule editor and retry with the latest policy.',
        tone: 'warning',
      };
    }
    if (error.status === 428) {
      return {
        kind: 'error',
        title: 'Policy ETag required',
        message: 'Refresh the rule editor before saving this rule.',
        tone: 'warning',
      };
    }
    if (error.status === 403) {
      return {
        kind: 'error',
        title: 'Policy write permission required',
        message: 'This token is valid but does not include admin:policy:write.',
        tone: 'error',
      };
    }
    if (error.status === 401) {
      return {
        kind: 'error',
        title: 'Bearer token required',
        message: 'Paste a bearer token before saving policy rules.',
        tone: 'warning',
      };
    }
    return {
      kind: 'error',
      title: error.status === 400 ? 'The gateway refused this rule' : 'Rule save failed',
      message: refusalReason(error),
      tone: error.status === 400 ? 'warning' : 'error',
    };
  }

  if (error instanceof Error) {
    return {
      kind: 'error',
      title: 'Rule save failed',
      message: `Network request failed: ${error.message}`,
      tone: 'error',
    };
  }

  return {
    kind: 'error',
    title: 'Rule save failed',
    message: 'Network request failed.',
    tone: 'error',
  };
}

function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === 'AbortError';
}

function actionBadgeClass(action: PolicyRuleAction): string {
  switch (action) {
    case 'allow':
      return 'success';
    case 'deny':
      return 'danger';
    case 'shadow':
      return 'warning';
  }
}

function actorLabel(sample: PolicyRulePreviewSample): string {
  return sample.actor?.user_id ?? '-';
}

function activeRuleLabel(sample: PolicyRulePreviewSample): string {
  return sample.matched_rule_id ?? sample.policy_decision ?? 'No active rule';
}

function formatWindowHours(hours: number): string {
  if (hours === 1) {
    return '1 hour';
  }
  if (hours === 24) {
    return '24 hours';
  }
  if (hours % 24 === 0) {
    return `${hours / 24} days`;
  }
  return `${hours} hours`;
}

function formatCount(value: number): string {
  return value.toLocaleString();
}

// Why the gateway could not judge a rule against some observations, in the
// order the response lists them. An unknown reason is shown as sent.
function unevaluatedReasonsLabel(
  reasons: Record<string, number> | undefined,
): string {
  const labels: Record<string, string> = {
    missing_dispatch_fact: 'recorded without routing classification',
    missing_principal_fact: 'caller recorded in an unsupported authentication mode',
    malformed_observation: 'request the gateway refuses before policy',
  };
  const entries = Object.entries(reasons ?? {}).filter(([, count]) => count > 0);
  if (entries.length === 0) {
    return 'reason not reported';
  }
  return entries
    .map(([reason, count]) => `${formatCount(count)} ${labels[reason] ?? reason}`)
    .join(', ');
}

/** The preview's sampling rule in words; an unknown one as the API names it. */
function sampleStrategyLabel(strategy: string): string {
  return strategy === 'newest_matches' ? 'Newest matching requests first' : strategy.replaceAll('_', ' ');
}
