import { useEffect } from 'react';
import { hasAdminPermission, useAdminCapabilities } from './adminCapabilities';
import { fetchTokens } from './tokens';

const PRINCIPAL_PREFIX = 'service-token:';

/** Token ID to the name its creator gave it; empty for someone who may not list tokens. */
export type TokenNames = ReadonlyMap<string, string>;

// 200 tokens a page: enough for 5,000 before the rest fall back to their IDs.
const MAX_TOKEN_PAGES = 25;

export const NO_TOKEN_NAMES: TokenNames = new Map();

/**
 * Reads the names of this gateway's service tokens, so a log can show the name
 * a person chose in place of `service-token:token_…`. Render it only once a
 * log needs a name: it asks for nothing until then. It asks only for someone
 * who holds `admin:tokens:read`, because a log view must not probe another area.
 */
export function TokenNamesSource({ onNames }: { onNames: (names: TokenNames) => void }) {
  const capabilities = useAdminCapabilities();
  const canRead = hasAdminPermission(capabilities, 'admin:tokens:read');

  useEffect(() => {
    if (!canRead) return;
    let isCurrent = true;
    // Every page, or a name on a later one could not be shown or filtered by.
    (async () => {
      const next = new Map<string, string>();
      let cursor: string | undefined;
      for (let page = 0; page < MAX_TOKEN_PAGES; page += 1) {
        const result = await fetchTokens(cursor, 200);
        if (!isCurrent) return;
        for (const token of result.tokens) {
          const name = token.name?.trim();
          if (name) next.set(token.id, name);
        }
        if (!result.next_cursor) break;
        cursor = result.next_cursor;
      }
      onNames(next);
    })()
      // The names are a convenience: without them the log shows the IDs.
      .catch(() => undefined);
    return () => {
      isCurrent = false;
    };
  }, [canRead, onNames]);

  return null;
}

/** The token's name for a `service-token:<id>` principal, when it has one. */
export function tokenNameOf(principal: string | null | undefined, names: TokenNames): string | null {
  if (!principal?.startsWith(PRINCIPAL_PREFIX)) return null;
  return names.get(principal.slice(PRINCIPAL_PREFIX.length)) ?? null;
}

/** What to send as the principal filter: a token's name becomes its principal ID. */
export function principalFilterFor(typed: string, names: TokenNames): string {
  const wanted = typed.trim().toLowerCase();
  if (wanted === '') return typed;
  for (const [id, name] of names) {
    if (name.toLowerCase() === wanted) return `${PRINCIPAL_PREFIX}${id}`;
  }
  return typed;
}

/** Whether any of these callers is a service token, so its name is worth asking for. */
export function hasServiceToken(principals: ReadonlyArray<string | null | undefined>): boolean {
  return principals.some((principal) => principal?.startsWith(PRINCIPAL_PREFIX));
}
