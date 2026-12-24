import { adminFetchJson } from './api';
import { adminApiUrl } from './config';

/** Someone who holds at least one live admin console session. */
export type SignedInPerson = {
  subject: string;
  issuer: string | null;
  sessions: number;
  signed_in_at: string;
  last_active_at: string;
  expires_at: string;
  /** The session this browser uses is one of theirs. */
  current: boolean;
};

export type SignedInPeople = {
  people: SignedInPerson[];
  truncated: boolean;
};

export function fetchSignedInPeople(): Promise<SignedInPeople> {
  return adminFetchJson<SignedInPeople>(adminApiUrl('/principals/sessions'));
}

export function endPersonSessions(
  person: Pick<SignedInPerson, 'subject' | 'issuer'>,
): Promise<{ ended: number }> {
  return adminFetchJson<{ ended: number }>(adminApiUrl('/principals/sessions/end'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ subject: person.subject, issuer: person.issuer }),
  });
}
