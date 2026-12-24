/** Signals contain no tokens, claims or policy contents. */
export type AdminSessionEvent =
  | { kind: 'identity' | 'authenticated' | 'unauthenticated' | 'policy' | 'navigation' }
  | { kind: 'forbidden'; capabilitiesRequest: boolean };

let identityVersion = 0;
let unauthenticated = false;
// Whether the gateway accepted a request: since the identity last changed, and
// at any time in this page. They tell a session that ended from one that never
// started.
let accepted = false;
let everAccepted = false;
const listeners = new Set<(event: AdminSessionEvent) => void>();
export const getAdminIdentityVersion = () => identityVersion;
export const isAdminUnauthenticated = () => unauthenticated;
export const adminRequestAccepted = () => accepted;
export const adminRequestEverAccepted = () => everAccepted;

export function subscribeAdminSession(listener: (event: AdminSessionEvent) => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

function emit(event: AdminSessionEvent) {
  for (const listener of listeners) listener(event);
}

/** Any admin request the gateway answered for this identity. */
export function adminRequestSucceeded(requestVersion: number) {
  if (requestVersion !== identityVersion) return;
  accepted = true;
  everAccepted = true;
}

export function adminAuthenticationSucceeded(requestVersion: number) {
  if (requestVersion !== identityVersion) return;
  adminRequestSucceeded(requestVersion);
  if (unauthenticated) {
    unauthenticated = false;
    emit({ kind: 'authenticated' });
  }
}

export function adminIdentityChanged() {
  identityVersion += 1;
  unauthenticated = false;
  accepted = false;
  emit({ kind: 'identity' });
}

/** Invalidate pending work even if the session was already unauthenticated. */
export function adminSessionEnded() {
  unauthenticated = true;
  identityVersion += 1;
  emit({ kind: 'unauthenticated' });
}

export function adminAuthorizationFailed(status: number, requestVersion: number, capabilitiesRequest: boolean) {
  if (requestVersion !== identityVersion) return;
  if (status === 401 && !unauthenticated) {
    unauthenticated = true;
    identityVersion += 1;
    emit({ kind: 'unauthenticated' });
  } else if (status === 403) {
    emit({ kind: 'forbidden', capabilitiesRequest });
  }
}

export const adminPolicyChanged = () => emit({ kind: 'policy' });
export const adminNavigationChanged = () => emit({ kind: 'navigation' });
