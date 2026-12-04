import { describe, expect, it } from 'vitest';

import { AdminApiError } from '../../../lib/api';
import type { StudioAlert } from '../StudioAlert';
import { runAlert } from './common';

// The server's own text. Only a 409 shows it, as plain text; every other
// status has fixed text of the UI's own (issue #243).
const UPSTREAM = 'private upstream text';

function apiError(status: number, code?: string): AdminApiError {
  return new AdminApiError(status, UPSTREAM, code === undefined ? {} : { code });
}

// Each row is the alert `runAlert` gives today, copied from `common.tsx`.
const ROWS: ReadonlyArray<readonly [string, unknown, StudioAlert]> = [
  [
    '401',
    apiError(401),
    {
      title: 'Sign in required',
      message: 'Your admin session ended. Sign in again; your cases are kept until you leave the page.',
      tone: 'warning',
    },
  ],
  [
    '403',
    apiError(403),
    {
      title: 'Permission required',
      message: 'This session does not hold admin:policy:simulate.',
      tone: 'error',
    },
  ],
  ['409', apiError(409, 'conflict'), { title: 'Run failed', message: UPSTREAM, tone: 'warning' }],
  [
    '412',
    apiError(412, 'precondition_failed'),
    {
      title: 'Live policy changed',
      message:
        'The live policy is no longer the revision this run was pinned to, so nothing ran. Read the live policy again, review it, and run again.',
      tone: 'warning',
    },
  ],
  [
    '413',
    apiError(413),
    {
      title: 'Run failed',
      message:
        'The request is larger than the gateway accepts, so nothing ran and nothing was stored. Use fewer cases or a smaller candidate.',
      tone: 'error',
    },
  ],
  [
    '422',
    apiError(422, 'request_failed'),
    {
      title: 'Run failed',
      message: 'The gateway could not complete the request (422). There is no partial result.',
      tone: 'error',
    },
  ],
  [
    '428',
    apiError(428, 'precondition_required'),
    {
      title: 'Run failed',
      message: 'The gateway asked for the revision this run is bound to. Reload the Policy Studio.',
      tone: 'error',
    },
  ],
  [
    '429',
    apiError(429, 'request_failed'),
    {
      title: 'Gateway busy',
      message:
        'Another run of yours, or too many runs on this replica, are in progress. Nothing was queued; try again when they finish.',
      tone: 'warning',
    },
  ],
  [
    '503',
    apiError(503, 'request_failed'),
    {
      title: 'Run failed',
      message: 'The gateway could not read what this run needs. There is no result.',
      tone: 'error',
    },
  ],
  [
    'network',
    new TypeError('Failed to fetch'),
    {
      title: 'Run failed',
      message:
        'The gateway did not answer, so nothing is known about this run. It changes nothing; run it again when the connection is back.',
      tone: 'error',
    },
  ],
];

describe('runAlert', () => {
  it('runAlert names each status as its code is written to', () => {
    for (const [name, error, expected] of ROWS) {
      const alert = runAlert(error, 'Run failed', 'admin:policy:simulate');
      expect(alert, name).toEqual(expected);
      if (name !== '409') {
        expect(JSON.stringify(alert), name).not.toContain(UPSTREAM);
      }
    }
  });
});
