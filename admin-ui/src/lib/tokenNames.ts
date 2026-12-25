import { useEffect } from 'react';
import { hasAdminPermission, useAdminCapabilities } from './adminCapabilities';
import { fetchTokens } from './tokens';

const PRINCIPAL_PREFIX = 'service-token:';

/** Token ID to the name its creator gave it; empty for someone who may not list tokens. */
export type TokenNames = ReadonlyMap<string, string>;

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
    fetchTokens(undefined, 200)
      .then((page) => {
        if (!isCurrent) return;
        const next = new Map<string, string>();
        for (const token of page.tokens) {
          const name = token.name?.trim();
          if (name) next.set(token.id, name);
        }
        onNames(next);
      })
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
