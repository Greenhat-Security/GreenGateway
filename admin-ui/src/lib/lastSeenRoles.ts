import { useEffect, useRef, useState } from 'react';

import { emptyAuditFilters, fetchAuditEvents } from './audit';

/** What the audit log last recorded for a caller; `null` roles means nothing was found. */
export type LastSeenRoles = { roles: string[] | null; at: string | null };

const CONCURRENCY = 3;
// Two issuers can share a subject, so one page may hold only the other's
// events; look this many pages back before saying nothing was recorded.
const MAX_PAGES = 3;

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
    // Every caller this run took on and has not yet answered for.
    const unfinished = new Set(waiting.map((caller) => keyOf(caller.subject, caller.issuer)));
    for (const key of unfinished) asked.current.add(key);

    async function worker() {
      for (;;) {
        const caller = waiting.shift();
        if (!caller) return;
        const key = keyOf(caller.subject, caller.issuer);
        let result: LastSeenRoles = { roles: null, at: null };
        try {
          let cursor: number | undefined;
          for (let pageIndex = 0; pageIndex < MAX_PAGES; pageIndex += 1) {
            const page = await fetchAuditEvents(
              { ...emptyAuditFilters(), actor: caller.subject },
              cursor,
              { limit: 10, signal: controller.signal },
            );
            // The newest request of this identity is what was last seen. The
            // gateway omits the roles of a caller that carried none.
            const event = page.events.find(
              (candidate) =>
                candidate.actor?.user_id === caller.subject &&
                (!candidate.actor.issuer || candidate.actor.issuer === caller.issuer),
            );
            if (event) {
              result = { roles: [...(event.actor?.roles ?? [])].sort(), at: event.timestamp };
              break;
            }
            if (!page.next_cursor) break;
            cursor = page.next_cursor;
          }
        } catch {
          if (controller.signal.aborted) return;
        }
        if (controller.signal.aborted) return;
        unfinished.delete(key);
        setFound((current) => new Map(current).set(key, result));
      }
    }
    for (let index = 0; index < CONCURRENCY; index += 1) void worker();
    return () => {
      controller.abort();
      // Queued or in flight, none of these was answered: forget them now,
      // before the next run decides whom to ask.
      for (const key of unfinished) asked.current.delete(key);
    };
  }, [callers, enabled]);

  return (subject, issuer) => found.get(keyOf(subject, issuer));
}
