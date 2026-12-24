import { useCallback, useEffect, useRef, useState } from 'react';

import { AdminApiError } from '../lib/api';
import { useKeepFocus } from '../lib/keepFocus';
import {
  type SignedInPeople,
  type SignedInPerson,
  endPersonSessions,
  fetchSignedInPeople,
} from '../lib/signedInPeople';
import { EventTime } from './EventTime';

/**
 * Who is signed in to this console, and ending one person's sessions. Shows
 * nothing where the gateway issues no sessions (no ADMIN_SESSION_MODE).
 */
export function AdminSessionsPanel({ canEnd }: { canEnd: boolean }) {
  const [signedIn, setSignedIn] = useState<SignedInPeople | null>(null);
  const [notConfigured, setNotConfigured] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [ended, setEnded] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [isEnding, setIsEnding] = useState(false);
  const panel = useRef<HTMLElement>(null);
  useKeepFocus(panel);

  const load = useCallback(async () => {
    try {
      setSignedIn(await fetchSignedInPeople());
    } catch (loadError) {
      if (loadError instanceof AdminApiError && loadError.status === 404) {
        setNotConfigured(true);
        return;
      }
      setSignedIn(null);
      setError(`The signed-in people could not be loaded. ${message(loadError)}`);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function endSessions(person: SignedInPerson) {
    setIsEnding(true);
    setError(null);
    setEnded(null);
    try {
      const result = await endPersonSessions(person);
      setEnded(`Ended ${sessionCount(result.ended)} of ${person.subject}.`);
    } catch (endError) {
      setError(`The sessions of ${person.subject}: ${message(endError)}`);
    }
    setConfirming(null);
    // Also after a failure: the sessions can have ended all the same. After
    // ending one's own, this request is refused and the console signs out.
    await load();
    setIsEnding(false);
  }

  if (notConfigured) return null;

  return (
    <section
      ref={panel}
      className="panel logs-panel"
      aria-labelledby="admin-sessions-heading"
    >
      <div className="section-heading logs-heading">
        <div>
          <h2 id="admin-sessions-heading">Signed in to this console</h2>
        </div>
        {signedIn ? (
          <span className="result-count">
            {signedIn.people.length}
            {signedIn.truncated ? ' or more' : ''}{' '}
            {signedIn.people.length === 1 ? 'person' : 'people'}
          </span>
        ) : null}
      </div>
      <p>
        Ending a person&apos;s sessions signs them out of this console on every
        device. They can sign in again unless you also disable them at your
        sign-in provider.
      </p>

      {error ? (
        <div className="error-panel alert error" role="alert">
          <p>{error}</p>
        </div>
      ) : null}
      <div role="status">{ended ? <p>{ended}</p> : null}</div>

      {!signedIn && !error ? (
        <div className="loading-state" role="status">
          Loading signed-in people
        </div>
      ) : null}
      {signedIn && signedIn.people.length === 0 ? (
        <div className="empty-state">Nobody has a console session.</div>
      ) : null}

      {signedIn && signedIn.people.length > 0 ? (
        <div className="table-scroll">
          <table className="logs-table stack-table">
            <thead>
              <tr>
                <th>Person</th>
                <th>IdP</th>
                <th>Sessions</th>
                <th>Signed in</th>
                <th>Last active</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {signedIn.people.map((person) => {
                const key = JSON.stringify([person.issuer, person.subject]);
                return (
                  <tr key={key}>
                    <td data-label="Person">
                      {person.subject}
                      {person.current ? (
                        <>
                          {' '}
                          <span className="badge success">You</span>
                        </>
                      ) : null}
                    </td>
                    <td data-label="IdP">
                      <span className="badge neutral">
                        {person.issuer ?? 'Unknown issuer'}
                      </span>
                    </td>
                    <td data-label="Sessions">{person.sessions}</td>
                    <td data-label="Signed in">
                      <EventTime value={person.signed_in_at} />
                    </td>
                    <td data-label="Last active">
                      <EventTime value={person.last_active_at} />
                    </td>
                    <td data-label="Actions">
                      {confirming === key ? (
                        <div className="rule-delete-confirmation">
                          {person.current ? <p>This signs you out too.</p> : null}
                          <button
                            type="button"
                            className="rule-danger-button row-action-button"
                            aria-label={`Confirm ending the sessions of ${person.subject}`}
                            disabled={!canEnd || isEnding}
                            onClick={() => {
                              void endSessions(person);
                            }}
                          >
                            {isEnding ? 'Ending' : 'Confirm'}
                          </button>
                          <button
                            type="button"
                            className="secondary-button row-action-button"
                            disabled={isEnding}
                            onClick={() => setConfirming(null)}
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className="secondary-button row-action-button"
                          aria-label={`End the sessions of ${person.subject}`}
                          title={canEnd ? undefined : 'Requires admin:principals:write'}
                          disabled={!canEnd || isEnding}
                          onClick={() => setConfirming(key)}
                        >
                          End sessions
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : null}
    </section>
  );
}

function sessionCount(count: number): string {
  return `${count} ${count === 1 ? 'session' : 'sessions'}`;
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : 'The request failed.';
}
