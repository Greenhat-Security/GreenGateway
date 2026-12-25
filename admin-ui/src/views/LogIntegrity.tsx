import { useEffect, useRef, useState } from 'react';

import {
  AuditIntegrity,
  auditIntegrityFailureText,
  checkAuditIntegrity,
} from '../lib/auditIntegrity';

type State =
  | { kind: 'idle' }
  | { kind: 'checking' }
  | { kind: 'done'; result: AuditIntegrity }
  | { kind: 'error' };

/** Asks the gateway to check its audit log against the tamper-evident chain. */
export function LogIntegrity() {
  const [state, setState] = useState<State>({ kind: 'idle' });
  const running = useRef<AbortController | null>(null);

  useEffect(() => () => running.current?.abort(), []);

  async function check() {
    running.current?.abort();
    const controller = new AbortController();
    running.current = controller;
    setState({ kind: 'checking' });
    try {
      const result = await checkAuditIntegrity(controller.signal);
      if (controller.signal.aborted) return;
      setState(result === null ? { kind: 'error' } : { kind: 'done', result });
    } catch {
      if (!controller.signal.aborted) setState({ kind: 'error' });
    }
  }

  return (
    <div className="log-integrity">
      <button
        type="button"
        className="secondary-button"
        onClick={() => void check()}
        disabled={state.kind === 'checking'}
      >
        {state.kind === 'checking' ? 'Checking…' : 'Check the log for tampering'}
      </button>
      <span role="status" className="log-integrity-result">
        <IntegrityText state={state} />
      </span>
    </div>
  );
}

function IntegrityText({ state }: { state: State }) {
  if (state.kind === 'error') {
    return <span className="field-error">The check could not run. Try again.</span>;
  }
  if (state.kind !== 'done') return null;
  const result = state.result;
  if (result.kind === 'off') {
    return (
      <>
        Tamper evidence is off. Set <code>AUDIT_CHAIN_KEY_FILE</code> on a single gateway to turn
        it on.
      </>
    );
  }
  if (result.kind === 'failed') {
    return (
      <span className="field-error">
        The log does not match its chain: {auditIntegrityFailureText(result.failure)}
        {result.sequence !== null ? `, at entry ${result.sequence}` : ''}
        {result.eventId !== null ? ` (event ${result.eventId})` : ''}. Treat events from that
        point on as unreliable.
      </span>
    );
  }
  // Nothing checked proves nothing. Events outside the chain are what a
  // deleted chain leaves behind, so that count is never read as a clean bill.
  if (result.eventsChecked === 0) {
    return (
      <span className="field-error">
        Nothing could be checked: the chain covers no events
        {result.eventsBeforeChain > 0
          ? `, and ${result.eventsBeforeChain.toLocaleString()} events are outside it`
          : ''}
        . That is expected only right after the log was first turned on. If the chain covered
        events before, it has been removed.
      </span>
    );
  }
  return (
    <>
      No sign of tampering: {result.eventsChecked.toLocaleString()} events match the chain
      {result.eventsBeforeChain > 0
        ? `. ${result.eventsBeforeChain.toLocaleString()} events are outside the chain and not covered; that number should only ever be the events written before the chain was turned on, so compare it with your last check`
        : ''}
      {result.prunedThrough !== null
        ? `. Retention has removed the entries up to ${result.prunedThrough.toLocaleString()}`
        : ''}
      .
    </>
  );
}
