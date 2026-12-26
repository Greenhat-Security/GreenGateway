import { FormEvent, type RefObject, useEffect, useMemo, useRef, useState } from 'react';
import { roleAccess } from '../lib/accessReview';
import { saveFile } from '../lib/auditExport';
import { toCsv, withExportTime } from '../lib/csv';
import { Link } from 'react-router-dom';

import { AdminApiError, CallerOperationIntent } from '../lib/api';
import { hasAdminPermission, useAdminCapabilities } from '../lib/adminCapabilities';
import { AdminCapabilitiesNotice } from '../lib/AdminCapabilitiesNotice';
import { fetchPolicy } from '../lib/policy';
import {
  type CreatedToken,
  type TokenRecord,
  createToken,
  fetchTokens,
  revokeToken,
  rotateToken,
} from '../lib/tokens';

type TokensViewError = {
  kind:
    | 'unauthorized'
    | 'forbidden'
    | 'conflict'
    | 'bad-request'
    | 'network'
    | 'generic';
  message: string;
};

const TOKEN_PAGE_LIMIT = 50;
const TOKEN_NAME_MAX_LENGTH = 100;
const TOKEN_WRITE_PERMISSION = 'admin:tokens:write';

const MCP_SCOPE = 'mcp:tools';

export function TokensView() {
  const [tokens, setTokens] = useState<TokenRecord[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isLoadingMore, setIsLoadingMore] = useState(false);
  const [loadError, setLoadError] = useState<TokensViewError | null>(null);
  const [mutationError, setMutationError] =
    useState<TokensViewError | null>(null);
  const [oneTimeToken, setOneTimeToken] = useState<CreatedToken | null>(null);
  const [selectionStatus, setSelectionStatus] = useState<string | null>(null);
  const plaintextTokenRef = useRef<HTMLInputElement | null>(null);
  const createIntent = useRef(new CallerOperationIntent());
  const rotateIntent = useRef(new CallerOperationIntent());
  const capabilities = useAdminCapabilities();
  const [writeRejected, setWriteRejected] = useState(false);
  const canWriteTokens = !writeRejected && hasAdminPermission(capabilities, TOKEN_WRITE_PERMISSION);
  const [nameDraft, setNameDraft] = useState('');
  const [scopeDraft, setScopeDraft] = useState('');
  const [expiresDate, setExpiresDate] = useState(defaultExpiryDate);
  const [isCreating, setIsCreating] = useState(false);
  const [mutatingTokenId, setMutatingTokenId] = useState<string | null>(null);
  const [confirmingRevokeId, setConfirmingRevokeId] = useState<string | null>(
    null,
  );
  const [confirmingRotateId, setConfirmingRotateId] = useState<string | null>(
    null,
  );

  useEffect(() => {
    let isCurrent = true;

    async function loadFirstPage() {
      setIsLoading(true);
      setLoadError(null);
      setMutationError(null);

      try {
        const page = await fetchTokens(undefined, TOKEN_PAGE_LIMIT);
        if (!isCurrent) {
          return;
        }

        setTokens(page.tokens);
        setNextCursor(page.next_cursor);
      } catch (error) {
        if (!isCurrent) {
          return;
        }

        setTokens([]);
        setNextCursor(null);
        setLoadError(toTokensViewError(error));
      } finally {
        if (isCurrent) {
          setIsLoading(false);
        }
      }
    }

    void loadFirstPage();

    return () => {
      isCurrent = false;
    };
  }, []);

  const normalizedScopes = useMemo(
    () => normalizeScopes(scopeDraft),
    [scopeDraft],
  );
  // Role names the live policy uses, for the hint; empty when it cannot be read.
  const [policyRoles, setPolicyRoles] = useState<string[]>([]);
  // Asked for only by someone who may read the policy: token administration
  // must never depend on, or probe, a permission of another area.
  const canReadPolicy = hasAdminPermission(capabilities, 'admin:policy:read');
  useEffect(() => {
    if (!canReadPolicy) {
      setPolicyRoles([]);
      return;
    }
    let isCurrent = true;
    fetchPolicy()
      .then(({ policy }) => {
        // Every role the policy names: a role that only an allow rule or a
        // tool names still decides what a token with that scope may do.
        if (isCurrent) setPolicyRoles(roleAccess(policy).map(({ role }) => role).sort());
      })
      .catch(() => {
        // The form works without the hint, and this page needs no policy permission.
      });
    return () => {
      isCurrent = false;
    };
  }, [canReadPolicy]);
  const unknownScopes =
    policyRoles.length === 0
      ? []
      : normalizedScopes.filter((scope) => scope !== MCP_SCOPE && !policyRoles.includes(scope));
  const resultCount = useMemo(
    () => `${tokens.length} ${tokens.length === 1 ? 'token' : 'tokens'}`,
    [tokens.length],
  );
  const isMutationBusy =
    isCreating || mutatingTokenId !== null || oneTimeToken !== null;
  const canSubmitCreate =
    canWriteTokens &&
    !isCreating &&
    oneTimeToken === null &&
    normalizedScopes.length > 0;
  const showWritePermissionNotice =
    capabilities.status === 'ready' &&
    !isLoading &&
    !loadError &&
    !canWriteTokens &&
    mutationError?.kind !== 'forbidden';

  async function loadMoreTokens() {
    if (!nextCursor || isLoadingMore) {
      return;
    }

    setIsLoadingMore(true);
    setLoadError(null);

    try {
      const page = await fetchTokens(nextCursor, TOKEN_PAGE_LIMIT);
      setTokens((current) => [...current, ...page.tokens]);
      setNextCursor(page.next_cursor);
    } catch (error) {
      setLoadError(toTokensViewError(error));
    } finally {
      setIsLoadingMore(false);
    }
  }

  async function submitCreateToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canWriteTokens || isCreating || oneTimeToken !== null) {
      return;
    }

    const scopes = normalizeScopes(scopeDraft);
    if (scopes.length === 0) {
      setMutationError({
        kind: 'bad-request',
        message: 'Enter at least one scope.',
      });
      return;
    }

    const expiresAt = expiresDateToRfc3339(expiresDate);
    if (expiresAt === null) {
      setMutationError({
        kind: 'bad-request',
        message: 'Expires at must be a valid date.',
      });
      return;
    }

    setIsCreating(true);
    setMutationError(null);
    setSelectionStatus(null);

    try {
      const created = await createToken(
        nameDraft,
        scopes,
        expiresAt,
        createIntent.current,
      );
      setOneTimeToken(created);
      setNameDraft('');
      setScopeDraft('');
      setExpiresDate(defaultExpiryDate());
    } catch (error) {
      handleMutationError(error);
    } finally {
      setIsCreating(false);
    }
  }

  async function revokeExistingToken(token: TokenRecord) {
    if (!canWriteTokens || mutatingTokenId !== null || oneTimeToken !== null) {
      return;
    }

    setMutatingTokenId(token.id);
    setMutationError(null);

    try {
      const revoked = await revokeToken(token.id);
      upsertToken(revoked);
      setConfirmingRevokeId(null);
    } catch (error) {
      handleMutationError(error);
    } finally {
      setMutatingTokenId(null);
    }
  }

  async function rotateExistingToken(token: TokenRecord) {
    if (!canWriteTokens || mutatingTokenId !== null || oneTimeToken !== null) {
      return;
    }

    setMutatingTokenId(token.id);
    setMutationError(null);
    setSelectionStatus(null);

    try {
      const rotated = await rotateToken(token.id, rotateIntent.current);
      setOneTimeToken(rotated);
      setConfirmingRotateId(null);
    } catch (error) {
      handleMutationError(error);
    } finally {
      setMutatingTokenId(null);
    }
  }

  function dismissOneTimeToken() {
    if (oneTimeToken) {
      upsertToken(oneTimeToken.token);
    }
    setOneTimeToken(null);
    setSelectionStatus(null);
  }

  // The console never writes to the clipboard: the admin UI's
  // Permissions-Policy denies the asynchronous clipboard API (issue #242).
  // Selecting the token lets the operator copy it with the keyboard or the
  // context menu, so the plaintext leaves the page only by their own action.
  function selectPlaintextToken() {
    const input = plaintextTokenRef.current;
    if (!oneTimeToken || !input) {
      return;
    }
    input.focus();
    input.select();
    setSelectionStatus('Token selected. Press Ctrl+C (or Cmd+C) to copy it.');
  }

  function upsertToken(nextToken: TokenRecord) {
    setTokens((current) => {
      const existingIndex = current.findIndex(
        (token) => token.id === nextToken.id,
      );
      if (existingIndex === -1) {
        return [nextToken, ...current];
      }

      const next = [...current];
      next[existingIndex] = nextToken;
      return next;
    });
  }

  function handleMutationError(error: unknown) {
    const tokenError = toTokensViewError(error);
    if (tokenError.kind === 'forbidden') {
      setWriteRejected(true);
    }
    setMutationError(tokenError);
  }

  return (
    <main className="logs-page tokens-page">
      <section
        className="panel logs-panel tokens-panel"
        aria-labelledby="tokens-heading"
      >
        <div className="section-heading logs-heading">
          <div>
            <h2 id="tokens-heading">Service tokens</h2>
          </div>
          <span className="result-count">{resultCount}</span>
        </div>
        <div className="form-actions">
          <button
            type="button"
            className="secondary-button"
            onClick={() => downloadTokensCsv(tokens)}
            disabled={tokens.length === 0}
          >
            Download as CSV
          </button>
          {nextCursor ? <span className="rule-hint">The file holds the rows loaded so far. Load more first for the rest.</span> : null}
        </div>

        {oneTimeToken ? (
          <OneTimeTokenPanel
            created={oneTimeToken}
            inputRef={plaintextTokenRef}
            selectionStatus={selectionStatus}
            onSelect={selectPlaintextToken}
            onDismiss={dismissOneTimeToken}
          />
        ) : null}

        <form
          className="filter-form"
          aria-labelledby="token-create-heading"
          onSubmit={submitCreateToken}
        >
          <div className="section-heading">
            <h3 id="token-create-heading">Create token</h3>
          </div>
          <div className="filter-grid signal-filter-grid">
            <label htmlFor="token-name">
              Name
              <input
                id="token-name"
                type="text"
                value={nameDraft}
                maxLength={TOKEN_NAME_MAX_LENGTH}
                placeholder="What will use this token"
                onChange={(event) => setNameDraft(event.target.value)}
              />
            </label>
            <label htmlFor="token-scopes">
              Scopes
              <input
                id="token-scopes"
                type="text"
                value={scopeDraft}
                placeholder="Policy roles, such as auditor mcp:tools"
                aria-describedby="token-scopes-hint"
                spellCheck={false}
                onChange={(event) => setScopeDraft(event.target.value)}
              />
            </label>
            <label htmlFor="token-expires-at">
              Expires on
              <input
                id="token-expires-at"
                type="date"
                value={expiresDate}
                onChange={(event) => setExpiresDate(event.target.value)}
              />
            </label>
          </div>
          <p className="rule-hint" id="token-scopes-hint">
            A scope is the name of a role in the policy: the token can do what those roles allow,
            and nothing else. Separate several with spaces. Add <code>mcp:tools</code> for a
            token that calls tools on the MCP endpoint.
            {policyRoles.length > 0 ? ` Roles in the live policy: ${policyRoles.join(', ')}.` : ''}
          </p>
          {unknownScopes.length > 0 ? (
            <div className="alert warning" role="status">
              <strong>
                {unknownScopes.length === 1 ? 'This scope is' : 'These scopes are'} not a role in
                the live policy: {unknownScopes.join(', ')}.
              </strong>{' '}
              No role, rule or tool in the policy names {unknownScopes.length === 1 ? 'it' : 'them'},
              so a token gets nothing from {unknownScopes.length === 1 ? 'it' : 'them'}. Check the
              spelling before you create it.
            </div>
          ) : null}
          {expiresDate === '' && normalizedScopes.length > 0 ? (
            <p className="rule-hint" role="status">
              No expiry date is set, so this token works until someone revokes it. Set a date
              for anything that is not meant to be permanent.
            </p>
          ) : expiresDate === defaultExpiryDate() ? (
            <p className="rule-hint">
              The date starts at {DEFAULT_TOKEN_DAYS} days from today. Change it, or clear it for a
              token that never expires.
            </p>
          ) : null}
          <div className="form-actions">
            <button
              type="submit"
              className="primary-button"
              title={canWriteTokens ? undefined : 'Requires admin:tokens:write'}
              disabled={!canSubmitCreate}
            >
              {isCreating
                ? 'Creating'
                : unknownScopes.length > 0
                  ? 'Create token anyway'
                  : 'Create token'}
            </button>
          </div>
        </form>

        {loadError ? <TokensLoadErrorMessage error={loadError} /> : null}
        <AdminCapabilitiesNotice state={capabilities} />
        {showWritePermissionNotice ? <TokensWritePermissionNotice /> : null}
        {mutationError ? (
          <TokensMutationErrorMessage error={mutationError} />
        ) : null}

        {isLoading ? (
          <div className="loading-state" role="status">
            Loading service tokens
          </div>
        ) : null}

        {!isLoading && tokens.length === 0 && !loadError ? (
          <div className="empty-state">No service tokens have been created.</div>
        ) : null}

        {tokens.length > 0 ? (
          <>
            <div className="table-scroll">
              <table className="logs-table stack-table">
                <thead>
                  <tr>
                    <th>Token</th>
                    <th>Scopes</th>
                    <th>Created by</th>
                    <th>Created</th>
                    <th>Expires</th>
                    <th>Last used</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {tokens.map((token, index) => (
                    <tr
                      className={`event-row ${index % 2 === 1 ? 'is-even' : ''}`}
                      key={token.id}
                    >
                      <td data-label="Token">
                        <div className="traffic-endpoint-cell">
                          {token.name ? <strong>{token.name}</strong> : null}
                          <span>{token.id}</span>
                          <code className="endpoint-template">
                            {token.token_prefix}
                          </code>
                        </div>
                      </td>
                      <td data-label="Scopes">
                        <ScopeList token={token} policyRoles={policyRoles} />
                      </td>
                      <td data-label="Created by">{token.created_by}</td>
                      <td data-label="Created">{formatUtcTimestamp(token.created_at)}</td>
                      <td data-label="Expires">{formatOptionalTimestamp(token.expires_at, 'Never')}</td>
                      <td data-label="Last used">
                        {formatOptionalTimestamp(
                          token.last_used_at,
                          'Never used',
                        )}
                      </td>
                      <td data-label="Status">
                        <TokenStatusBadge token={token} />
                      </td>
                      <td data-label="Actions">
                        <div className="signal-actions">
                          <TokenRevokeControl
                            token={token}
                            canWriteTokens={canWriteTokens}
                            confirmingRevokeId={confirmingRevokeId}
                            isMutating={mutatingTokenId === token.id}
                            isMutationBusy={isMutationBusy}
                            onConfirmingChange={(id) => {
                              setConfirmingRevokeId(id);
                              if (id !== null) setConfirmingRotateId(null);
                            }}
                            onRevoke={() => {
                              void revokeExistingToken(token);
                            }}
                          />
                          <TokenRotateControl
                            token={token}
                            canWriteTokens={canWriteTokens}
                            confirmingRotateId={confirmingRotateId}
                            isMutating={mutatingTokenId === token.id}
                            isMutationBusy={isMutationBusy}
                            onConfirmingChange={(id) => {
                              setConfirmingRotateId(id);
                              if (id !== null) setConfirmingRevokeId(null);
                            }}
                            onRotate={() => {
                              void rotateExistingToken(token);
                            }}
                          />
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="pagination-row">
              {nextCursor ? (
                <button
                  type="button"
                  className="secondary-button"
                  disabled={isLoadingMore}
                  onClick={() => {
                    void loadMoreTokens();
                  }}
                >
                  {isLoadingMore ? 'Loading more' : 'Load more'}
                </button>
              ) : (
                <span>No more tokens</span>
              )}
            </div>
          </>
        ) : null}
      </section>
    </main>
  );
}

function OneTimeTokenPanel({
  created,
  inputRef,
  selectionStatus,
  onSelect,
  onDismiss,
}: {
  created: CreatedToken;
  inputRef: RefObject<HTMLInputElement | null>;
  selectionStatus: string | null;
  onSelect: () => void;
  onDismiss: () => void;
}) {
  return (
    <div className="error-panel alert warning" role="status">
      <h3>
        {created.token.name
          ? `Save the token ${created.token.name} now`
          : 'Save this token now'}
      </h3>
      <p>{created.plaintext_token_notice}</p>
      <div className="token-row">
        <input
          aria-label="Plaintext token"
          className="endpoint-template"
          readOnly
          spellCheck={false}
          ref={inputRef}
          value={created.plaintext_token}
          onFocus={(event) => event.currentTarget.select()}
        />
        <button type="button" className="secondary-button" onClick={onSelect}>
          Select token
        </button>
        <button type="button" className="primary-button" onClick={onDismiss}>
          I've saved this
        </button>
      </div>
      <p>
        {selectionStatus ??
          'Select the token and copy it with the keyboard or the context menu.'}
      </p>
    </div>
  );
}

function ScopeList({ token, policyRoles }: { token: TokenRecord; policyRoles: string[] }) {
  if (token.scopes.length === 0) {
    return <span className="badge neutral">No scopes</span>;
  }

  return (
    <div className="rule-method-list" role="group" aria-label={`Scopes for ${tokenLabel(token)}`}>
      {token.scopes.map((scope) =>
        // Known only when the policy could be read; a scope that is no role grants nothing.
        policyRoles.length > 0 && scope !== MCP_SCOPE && !policyRoles.includes(scope) ? (
          <span
            className="badge warning"
            key={scope}
            title="No role, rule or tool in the live policy names this, so this scope grants nothing"
          >
            {scope} (not a role)
          </span>
        ) : (
          <span className="badge neutral" key={scope}>
            {scope}
          </span>
        ),
      )}
    </div>
  );
}

function TokenStatusBadge({ token }: { token: TokenRecord }) {
  const status = tokenStatus(token);
  return <span className={`badge ${status.className}`}>{status.label}</span>;
}

function TokenRevokeControl({
  token,
  canWriteTokens,
  confirmingRevokeId,
  isMutating,
  isMutationBusy,
  onConfirmingChange,
  onRevoke,
}: {
  token: TokenRecord;
  canWriteTokens: boolean;
  confirmingRevokeId: string | null;
  isMutating: boolean;
  isMutationBusy: boolean;
  onConfirmingChange: (tokenId: string | null) => void;
  onRevoke: () => void;
}) {
  if (confirmingRevokeId === token.id) {
    return (
      <div className="rule-delete-confirmation">
        <button
          type="button"
          className="rule-danger-button row-action-button"
          aria-label={`Confirm revoke token ${tokenLabel(token)}`}
          disabled={!canWriteTokens || isMutationBusy}
          onClick={onRevoke}
        >
          {isMutating ? 'Revoking' : 'Confirm revoke'}
        </button>
        <button
          type="button"
          className="secondary-button row-action-button"
          disabled={isMutationBusy}
          onClick={() => onConfirmingChange(null)}
        >
          Cancel
        </button>
      </div>
    );
  }

  return (
    <button
      type="button"
      className="secondary-button row-action-button"
      aria-label={`Revoke token ${tokenLabel(token)}`}
      title={canWriteTokens ? undefined : 'Requires admin:tokens:write'}
      disabled={!canWriteTokens || isMutationBusy}
      onClick={() => onConfirmingChange(token.id)}
    >
      Revoke
    </button>
  );
}

function TokenRotateControl({
  token,
  canWriteTokens,
  confirmingRotateId,
  isMutating,
  isMutationBusy,
  onConfirmingChange,
  onRotate,
}: {
  token: TokenRecord;
  canWriteTokens: boolean;
  confirmingRotateId: string | null;
  isMutating: boolean;
  isMutationBusy: boolean;
  onConfirmingChange: (tokenId: string | null) => void;
  onRotate: () => void;
}) {
  if (confirmingRotateId === token.id) {
    return (
      <div className="rule-delete-confirmation">
        <button
          type="button"
          className="primary-button row-action-button"
          aria-label={`Confirm rotate token ${tokenLabel(token)}`}
          disabled={!canWriteTokens || isMutationBusy}
          onClick={onRotate}
        >
          {isMutating ? 'Rotating' : 'Confirm rotate'}
        </button>
        <button
          type="button"
          className="secondary-button row-action-button"
          disabled={isMutationBusy}
          onClick={() => onConfirmingChange(null)}
        >
          Cancel
        </button>
      </div>
    );
  }

  return (
    <button
      type="button"
      className="secondary-button row-action-button"
      aria-label={`Rotate token ${tokenLabel(token)}`}
      title={canWriteTokens ? undefined : 'Requires admin:tokens:write'}
      disabled={!canWriteTokens || isMutationBusy}
      onClick={() => onConfirmingChange(token.id)}
    >
      Rotate
    </button>
  );
}

function TokensLoadErrorMessage({ error }: { error: TokensViewError }) {
  if (error.kind === 'unauthorized') {
    return (
      <div className="error-panel alert warning" role="alert">
        <h3>Bearer token required</h3>
        <p>
          Paste a bearer token before managing service tokens. Open the{' '}
          <Link to="/">token panel</Link>.
        </p>
      </div>
    );
  }

  if (error.kind === 'forbidden') {
    return (
      <div className="error-panel alert error" role="alert">
        <h3>Token permission required</h3>
        <p>This token is valid but does not include admin:tokens:read.</p>
      </div>
    );
  }

  return (
    <div
      className={`error-panel alert ${error.kind === 'bad-request' ? 'warning' : 'error'}`}
      role="alert"
    >
      <h3>{error.kind === 'bad-request' ? 'Invalid token query' : 'Request failed'}</h3>
      <p>{error.message}</p>
    </div>
  );
}

function TokensWritePermissionNotice() {
  return (
    <div className="error-panel alert warning" role="alert">
      <h3>Token write permission required</h3>
      <p>This token can read service tokens but does not include admin:tokens:write.</p>
    </div>
  );
}

function TokensMutationErrorMessage({ error }: { error: TokensViewError }) {
  if (error.kind === 'forbidden') {
    return (
      <div className="error-panel alert warning" role="alert">
        <h3>Token write permission required</h3>
        <p>This token can read service tokens but does not include admin:tokens:write.</p>
      </div>
    );
  }

  return (
    <div
      className={`error-panel alert ${
        error.kind === 'bad-request' || error.kind === 'conflict'
          ? 'warning'
          : 'error'
      }`}
      role="alert"
    >
      <h3>{error.kind === 'bad-request' ? 'Invalid token request' : 'Token update failed'}</h3>
      <p>{error.message}</p>
    </div>
  );
}

// Names need not be unique, so a label a control is found by has the ID too.
function tokenLabel(token: TokenRecord): string {
  return token.name ? `${token.name} (${token.id})` : token.id;
}

function normalizeScopes(value: string): string[] {
  return Array.from(
    new Set(
      value
        .split(/[,\s]+/)
        .map((scope) => scope.trim())
        .filter(Boolean),
    ),
  );
}

const DEFAULT_TOKEN_DAYS = 90;

/** The date a new token expires on unless its maker says otherwise. */
function defaultExpiryDate(): string {
  return new Date(Date.now() + DEFAULT_TOKEN_DAYS * 86_400_000).toISOString().slice(0, 10);
}

function expiresDateToRfc3339(value: string): string | undefined | null {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return undefined;
  }

  const date = new Date(`${trimmed}T00:00:00.000Z`);
  if (Number.isNaN(date.getTime())) {
    return null;
  }

  return date.toISOString();
}

function tokenStatus(token: TokenRecord): {
  label: 'Active' | 'Expired' | 'Revoked';
  className: 'success' | 'warning' | 'danger';
} {
  if (token.revoked_at) {
    return { label: 'Revoked', className: 'danger' };
  }
  if (token.expires_at && new Date(token.expires_at).getTime() <= Date.now()) {
    return { label: 'Expired', className: 'warning' };
  }

  return { label: 'Active', className: 'success' };
}

function formatOptionalTimestamp(
  value: string | null | undefined,
  fallback: string,
): string {
  return value ? formatUtcTimestamp(value) : fallback;
}

function formatUtcTimestamp(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }

  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    timeZone: 'UTC',
    timeZoneName: 'short',
  }).format(date);
}

function toTokensViewError(error: unknown): TokensViewError {
  if (error instanceof AdminApiError) {
    if (error.status === 401) {
      return { kind: 'unauthorized', message: error.message };
    }
    if (error.status === 403) {
      return { kind: 'forbidden', message: error.message };
    }
    if (error.status === 409) {
      return { kind: 'conflict', message: error.message };
    }
    if (error.status === 400) {
      return { kind: 'bad-request', message: error.message };
    }

    return { kind: 'generic', message: error.message };
  }

  if (error instanceof Error) {
    return {
      kind: 'network',
      message: `Network request failed: ${error.message}`,
    };
  }

  return { kind: 'network', message: 'Network request failed.' };
}

/** The loaded tokens for an access review. It never holds a token's secret. */
function downloadTokensCsv(tokens: readonly TokenRecord[]) {
  const rows = [[
    'name', 'id', 'token_prefix', 'scopes', 'created_by', 'created_at', 'expires_at',
    'last_used_at', 'revoked_at', 'status',
  ]];
  const now = Date.now();
  for (const token of tokens) {
    const status = token.revoked_at
      ? 'revoked'
      : token.expires_at && Date.parse(token.expires_at) <= now
        ? 'expired'
        : 'active';
    rows.push([
      token.name ?? '',
      token.id,
      token.token_prefix,
      token.scopes.join(' '),
      token.created_by,
      token.created_at,
      token.expires_at ?? 'never',
      token.last_used_at ?? 'never',
      token.revoked_at ?? '',
      status,
    ]);
  }
  saveFile(`greengateway-service-tokens-${new Date().toISOString().slice(0, 10)}.csv`, toCsv(withExportTime(rows)), 'text/csv;charset=utf-8');
}
