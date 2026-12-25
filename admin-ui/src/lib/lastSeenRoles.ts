import { useEffect, useRef, useState } from 'react';

import { emptyAuditFilters, fetchAuditEvents } from './audit';

/** What the audit log last recorded for a caller; `null` roles means nothing was found. */
export type LastSeenRoles = { roles: string[] | null; at: string | null };

const CONCURRENCY = 3;

function keyOf(subject: string, issuer: string): string {
  return `${issuer}\u0000${subject}`;
}

/**
 * The roles each caller carried on its most recent logged request. The
 * gateway does not store who holds a role (the identity provider does), so
 * this reads the audit log: it shows what was last seen, not what is granted.
 * It asks only while `enabled`, a few callers at a time.
 */
export function useLastSeenRoles(
  callers: ReadonlyArray<{ subject: string; issuer: string }>,
  enabled: boolean,
): (subject: string, issuer: string) => LastSeenRoles | undefined {
  const [found, setFound] = useState<ReadonlyMap<string, LastSeenRoles>>(new Map());
  const asked = useRef(new Set<string>());

  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    const waiting = callers.filter((caller) => !asked.current.has(keyOf(caller.subject, caller.issuer)));
    for (const caller of waiting) asked.current.add(keyOf(caller.subject, caller.issuer));

    async function worker() {
      for (;;) {
        const caller = waiting.shift();
        if (!caller) return;
        const key = keyOf(caller.subject, caller.issuer);
        let result: LastSeenRoles = { roles: null, at: null };
        try {
          const page = await fetchAuditEvents(
            { ...emptyAuditFilters(), actor: caller.subject },
            undefined,
            { limit: 10, signal: controller.signal },
          );
          const event = page.events.find(
            (candidate) =>
              Array.isArray(candidate.actor?.roles) &&
              (!candidate.actor?.issuer || candidate.actor.issuer === caller.issuer),
          );
          if (event?.actor?.roles) result = { roles: [...event.actor.roles].sort(), at: event.timestamp };
        } catch {
          if (controller.signal.aborted) {
            asked.current.delete(key);
            return;
          }
        }
        setFound((current) => new Map(current).set(key, result));
      }
    }
    for (let index = 0; index < CONCURRENCY; index += 1) void worker();
    return () => {
      controller.abort();
      // Callers still queued were never asked about; let the next run ask.
      for (const caller of waiting) asked.current.delete(keyOf(caller.subject, caller.issuer));
    };
  }, [callers, enabled]);

  return (subject, issuer) => found.get(keyOf(subject, issuer));
}
