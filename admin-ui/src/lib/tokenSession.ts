import { isJsonRecord, type AdminSessionOffer } from './adminAuthDiscovery';
import { addCsrfHeader } from './api';
import { assertAdminRequestOrigin } from './auth';
import { adminApiUrl } from './config';

/**
 * How swapping a pasted token for a session ended.
 *
 * - `kept`: the browser holds a session cookie that signs requests in.
 * - `refused`: the gateway starts no session for this token.
 * - `origin`: this page is not at the address the gateway issues sessions to.
 * - `no-cookie`: the browser did not keep the cookie, as some do not on HTTP.
 * - `unavailable`: no usable answer, and no session left behind.
 * - `unconfirmed`: a session was issued, but neither its use nor its end is confirmed.
 */
export type TokenSessionOutcome = 'kept' | 'refused' | 'origin' | 'no-cookie' | 'unavailable' | 'unconfirmed';

/**
 * Sends the token once, as a header, and never stores it: the gateway keeps
 * it and answers with an HttpOnly cookie. This bypasses the shared client,
 * because a refusal here must not end or change the tab's own credentials.
 */
export async function beginTokenSession(
  token: string,
  tokenUrl: string,
  logoutUrl: AdminSessionOffer['logoutUrl'],
): Promise<TokenSessionOutcome> {
  let issued = false;
  try {
    assertAdminRequestOrigin(tokenUrl);
    const headers = new Headers({ Accept: 'application/json', 'Content-Type': 'application/json' });
    // Before the token: a bearer request is otherwise sent without the CSRF
    // header, which the gateway requires here all the same.
    addCsrfHeader(headers, 'POST');
    headers.set('Authorization', `Bearer ${token}`);
    const response = await fetch(tokenUrl, {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      headers,
      body: '{}',
    });
    if (response.status === 401) return 'refused';
    if (response.status === 403) return 'origin';
    if (!response.ok || !isSessionIssued(await response.json())) return 'unavailable';
    issued = true;
    // Page scripts cannot see the cookie, so ask whether it signs a request in.
    const check = await fetch(adminApiUrl('/capabilities'), {
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      headers: { Accept: 'application/json' },
    });
    if (check.status === 401) return 'no-cookie';
    // A policy may refuse a caller it has recognised. Any other answer, such
    // as a rate limit, comes before the cookie was looked at.
    if (check.ok || check.status === 403) return 'kept';
  } catch {
    // Handled as no usable answer.
  }
  // The tab falls back to the token until reload, so leave no session behind.
  return issued && !(await revokeAdminSession(logoutUrl)) ? 'unconfirmed' : 'unavailable';
}

/** The body of an issued session, from either the SSO or the token exchange. */
export function isSessionIssued(value: unknown): boolean {
  return (
    isJsonRecord(value) &&
    value.authenticated === true &&
    typeof value.expires_in === 'number' &&
    Number.isSafeInteger(value.expires_in) &&
    value.expires_in > 0
  );
}

/**
 * Ends the gateway session this browser holds whatever the tab's credential
 * mode: same-origin cookies and the CSRF header, never an Authorization
 * header, and no change to the tab's memory credentials.
 */
export async function revokeAdminSession(logoutUrl: AdminSessionOffer['logoutUrl']): Promise<boolean> {
  try {
    assertAdminRequestOrigin(logoutUrl);
    const headers = new Headers({ Accept: 'application/json' });
    addCsrfHeader(headers, 'POST');
    const response = await fetch(logoutUrl, {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      headers,
    });
    return response.ok;
  } catch {
    return false;
  }
}
