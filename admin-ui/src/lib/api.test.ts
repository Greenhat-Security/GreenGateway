import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  ADMIN_IDENTITY_CHANGED_MESSAGE,
  AdminApiError,
  AdminOperationReplayedError,
  CALLER_KEYED_ROUTES,
  CallerOperationIntent,
  adminFetchJson,
  adminFetchJsonResponse,
  adminFetchResource,
  newCallerOperationKey,
} from './api';
import { adminIdentityChanged, subscribeAdminSession, type AdminSessionEvent } from './adminSession';
import { clearMemoryToken, setMemoryToken } from './auth';

const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  clearMemoryToken();
  document.cookie = 'csrf_token=; Max-Age=0; Path=/';
  document.cookie = 'custom_csrf=; Max-Age=0; Path=/';
  document
    .querySelectorAll(
      'meta[name="greengateway-csrf-cookie-name"], meta[name="greengateway-csrf-header-name"], meta[name="greengateway-admin-api-base"]',
    )
    .forEach((element) => element.remove());
});

describe('admin API transport', () => {
  it('captures resource and collection ETags without exposing response bodies', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(
            200,
            { id: 'connection-1' },
            {
              ETag: '"connection:v2"',
              'x-greengateway-connections-etag': '"connections:v4"',
            },
          ),
        ),
      ),
    );

    await expect(adminFetchResource<{ id: string }>('/resource')).resolves.toEqual({
      value: { id: 'connection-1' },
      etag: '"connection:v2"',
      collectionEtag: '"connections:v4"',
    });
  });

  it('storing the policy test suite does not re-read the live policy', async () => {
    const events: AdminSessionEvent[] = [];
    const unsubscribe = subscribeAdminSession((event) => events.push(event));
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(jsonResponse(200, {}))));
    await adminFetchJson('/v1/admin/policy/tests', { method: 'PUT', body: '{}' });
    expect(events.filter((event) => event.kind === 'policy')).toEqual([]);
    await adminFetchJson('/v1/admin/policy', { method: 'PUT', body: '{}' });
    unsubscribe();
    expect(events.filter((event) => event.kind === 'policy')).toHaveLength(1);
  });

  it('projects a required-suite publication refusal’s status, suite version and counts, and nothing unbounded', async () => {
    const answers = [
      jsonResponse(422, {
        error: 'the stored policy test suite this deployment requires did not pass against this policy; nothing was written',
        reason: 'policy_tests_required_failed',
        required_tests: {
          status: 'failed',
          suite_version: 3,
          suite_etag: '"sha256:suite-3"',
          summary: { total: 4, passed: 3, failed: 1, incomplete: 0, errors: 0 },
          cases: [{ id: 'private-case' }],
        },
      }),
      jsonResponse(503, {
        error: 'unavailable',
        reason: 'policy_tests_unavailable',
        required_tests: { status: 'suite_unavailable', suite_version: null, suite_etag: null, summary: null },
      }),
      jsonResponse(422, {
        error: 'refused',
        reason: 'policy_tests_required_failed',
        required_tests: {
          status: 'failed',
          suite_version: -1,
          suite_etag: 'x'.repeat(2000),
          summary: { total: 'four' },
        },
      }),
      jsonResponse(422, {
        error: 'refused',
        reason: 'policy_tests_required_failed',
        required_tests: { status: 'Not A Code' },
      }),
    ];
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(answers.shift() as Response)));
    const details = async () => {
      try {
        await adminFetchJson('/v1/admin/policy/drafts/pd_x/publish', { method: 'POST', body: '{}' });
      } catch (error) {
        return (error as AdminApiError).details;
      }
      throw new Error('expected a refusal');
    };

    await expect(details()).resolves.toEqual({
      required_tests: {
        status: 'failed',
        suite_version: 3,
        suite_etag: '"sha256:suite-3"',
        summary: { total: 4, passed: 3, failed: 1, incomplete: 0, errors: 0 },
      },
    });
    await expect(details()).resolves.toEqual({
      required_tests: { status: 'suite_unavailable', suite_version: null, suite_etag: null, summary: null },
    });
    await expect(details()).resolves.toEqual({
      required_tests: { status: 'failed', suite_version: null, suite_etag: null, summary: null },
    });
    await expect(details()).resolves.toEqual({});
  });

  it('uses the secret collection ETag header for conditional secret workflows', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(
            201,
            { id: 'secret-1' },
            {
              ETag: '"connection-secret:secret-1:v1"',
              'x-greengateway-connection-secrets-etag':
                '"connection-secrets:v2"',
            },
          ),
        ),
      ),
    );

    const resource = await adminFetchResource<{ id: string }>('/secret', {
      method: 'POST',
    });
    expect(resource.etag).toBe('"connection-secret:secret-1:v1"');
    expect(resource.collectionEtag).toBe('"connection-secrets:v2"');
  });

  it.each([
    [409, 'conflict'],
    [412, 'precondition_failed'],
    [428, 'precondition_required'],
  ])('preserves the distinct %i concurrency response', async (status, code) => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(
            status,
            {
              error: `safe ${code} message`,
              problems: [
                { field: 'endpoint.base_url', code: 'invalid_scheme' },
                { malformed: true },
              ],
              details: {
                dependency_count: 2,
                value: 'UNEXPECTED_ERROR_PLAINTEXT_CANARY',
                ciphertext: 'UNEXPECTED_ERROR_CIPHERTEXT_CANARY',
                locator: 'UNEXPECTED_ERROR_LOCATOR_CANARY',
              },
            },
            { ETag: '"current"' },
          ),
        ),
      ),
    );

    const error = await adminFetchJson('/mutation').catch(
      (caught: unknown) => caught,
    );
    expect(error).toBeInstanceOf(AdminApiError);
    expect(error).toMatchObject({
      status,
      code,
      message: `safe ${code} message`,
      problems: [{ field: 'endpoint.base_url', code: 'invalid_scheme' }],
      details: { dependency_count: 2 },
      etag: '"current"',
    });
    expect((error as AdminApiError).details).toEqual({
      dependency_count: 2,
    });
  });

  it('preserves bounded transform problems without confusing legacy validation fields', async () => {
    const canary = 'UNEXPECTED_TRANSFORM_PROBLEM_CANARY';
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(422, {
            error: 'tool arguments were rejected',
            reason: 'invalid_params',
            problems: [
              {
                path: '/amount',
                keyword: 'codec',
                reason: 'value has 7 fraction digits, codec allows 6',
                wire_value: canary,
              },
              { malformed: canary },
            ],
          }),
        ),
      ),
    );

    const error = await adminFetchJson('/transform').catch(
      (caught: unknown) => caught,
    );

    expect(error).toBeInstanceOf(AdminApiError);
    expect((error as AdminApiError).problems).toEqual([]);
    expect((error as AdminApiError).transformProblems).toEqual([
      {
        path: '/amount',
        keyword: 'codec',
        reason: 'value has 7 fraction digits, codec allows 6',
      },
    ]);
    expect(
      JSON.stringify((error as AdminApiError).transformProblems),
    ).not.toContain(canary);
  });

  it('projects only bounded composite failure details and safe orphan fields', async () => {
    const canary = 'UNEXPECTED_COMPOSITE_ERROR_CANARY';
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(502, {
            error: 'tool execution failed',
            tool_name: 'create_note_for_records',
            request_id: 'request-composite-1',
            reason: 'composite_failed_compensation_incomplete',
            failed_step: 'attach',
            failed_iteration: 2,
            failure_reason: canary,
            compensation: 'incomplete',
            orphans_truncated: true,
            orphans: [
              {
                step: 'attach',
                iteration: 1,
                tool: 'attach_note',
                certainty: 'possible',
                reason: 'ambiguous_status:502',
                upstream_status: 502,
                response_body: canary,
              },
              {
                step: 'note',
                tool: 'create_note',
                certainty: 'confirmed',
                reason: 'compensation_timeout',
                credential: canary,
              },
            ],
            body: canary,
          }),
        ),
      ),
    );

    const error = await adminFetchJson('/composite').catch(
      (caught: unknown) => caught,
    );

    expect(error).toBeInstanceOf(AdminApiError);
    expect((error as AdminApiError).details).toEqual({
      request_id: 'request-composite-1',
      reason: 'composite_failed_compensation_incomplete',
      failed_step: 'attach',
      failed_iteration: 2,
      compensation: 'incomplete',
      orphans_truncated: true,
      orphans: [
        {
          step: 'attach',
          iteration: 1,
          tool: 'attach_note',
          certainty: 'possible',
          reason: 'ambiguous_status:502',
          upstream_status: 502,
        },
        {
          step: 'note',
          tool: 'create_note',
          certainty: 'confirmed',
          reason: 'compensation_timeout',
        },
      ],
    });
    expect(JSON.stringify((error as AdminApiError).details)).not.toContain(
      canary,
    );
  });

  it('keeps the caller-assertion reason of a compensation the gateway could not sign', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(502, {
            error: 'tool execution failed',
            request_id: 'request-composite-key',
            reason: 'composite_failed_compensation_incomplete',
            failed_step: 'attach',
            failed_iteration: null,
            compensation: 'incomplete',
            orphans: [
              'caller_assertion_key_unusable',
              'caller_assertion_key_unavailable',
              'caller_assertion_not_enforced',
            ].map((reason) => ({
              step: 'note',
              tool: 'create_note',
              certainty: 'confirmed',
              reason,
            })),
          }),
        ),
      ),
    );

    const error = await adminFetchJson('/composite').catch(
      (caught: unknown) => caught,
    );

    expect(error).toBeInstanceOf(AdminApiError);
    expect(
      (error as AdminApiError).details.orphans?.map((orphan) => orphan.reason),
    ).toEqual([
      'caller_assertion_key_unusable',
      'caller_assertion_key_unavailable',
      'caller_assertion_not_enforced',
    ]);
  });

  it('projects the bounded pending-compensation marker for interrupted composites', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(504, {
            error: 'tool execution timed out',
            reason: 'timeout',
            request_id: 'request-composite-timeout',
            composite: 'pending_compensation',
            untrusted: 'UNEXPECTED_PENDING_COMPOSITE_CANARY',
          }),
        ),
      ),
    );

    const error = await adminFetchJson('/composite').catch(
      (caught: unknown) => caught,
    );

    expect(error).toBeInstanceOf(AdminApiError);
    expect((error as AdminApiError).details).toEqual({
      request_id: 'request-composite-timeout',
      reason: 'timeout',
      composite: 'pending_compensation',
    });
  });

  it.each([
    {
      label: 'too many orphans',
      override: {
        orphans: Array.from({ length: 81 }, () => ({
          step: 'note',
          tool: 'create_note',
          certainty: 'confirmed',
          reason: 'no_compensation',
        })),
      },
    },
    {
      label: 'unbounded orphan reason',
      override: {
        orphans: [
          {
            step: 'note',
            tool: 'create_note',
            certainty: 'confirmed',
            reason: 'upstream said credential=UNEXPECTED_ORPHAN_CANARY',
          },
        ],
      },
    },
    {
      label: 'caller-assertion lookalike orphan reason',
      override: {
        orphans: [
          {
            step: 'note',
            tool: 'create_note',
            certainty: 'confirmed',
            reason: 'caller_assertion_UNEXPECTED_ORPHAN_CANARY',
          },
        ],
      },
    },
  ])('drops all composite details for $label', async ({ override }) => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(502, {
            error: 'tool execution failed',
            request_id: 'request-composite-invalid',
            reason: 'composite_failed_compensation_incomplete',
            failed_step: 'note',
            failed_iteration: null,
            compensation: 'incomplete',
            ...override,
          }),
        ),
      ),
    );

    const error = await adminFetchJson('/composite').catch(
      (caught: unknown) => caught,
    );

    expect(error).toBeInstanceOf(AdminApiError);
    expect((error as AdminApiError).details).toEqual({});
  });

  it('returns an answer status the caller named, and still fails every other one', async () => {
    const answers = [
      jsonResponse(400, { valid: false, diagnostics: [] }),
      jsonResponse(401, { error: 'sign in' }),
      jsonResponse(403, { error: 'forbidden' }),
      jsonResponse(422, { error: 'unprocessable' }),
    ];
    const fetch = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
      expect(init).not.toHaveProperty('answerStatuses');
      return Promise.resolve(answers.shift() as Response);
    });
    vi.stubGlobal('fetch', fetch);
    const options = {
      method: 'POST',
      body: '{}',
      answerStatuses: [400, 401, 403],
    } as const;

    await expect(adminFetchJsonResponse('/validate', options)).resolves.toMatchObject({
      status: 400,
      body: { valid: false, diagnostics: [] },
    });
    for (const status of [401, 403, 422]) {
      const error = await adminFetchJsonResponse('/validate', options).catch(
        (caught: unknown) => caught,
      );
      expect(error).toBeInstanceOf(AdminApiError);
      expect((error as AdminApiError).status).toBe(status);
    }
  });

  it('keeps bounded validation error strings from a refused document write', async () => {
    const errors = Array.from({ length: 80 }, (_, index) => `problem ${index}`);
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(400, {
            valid: false,
            errors: [{ nested: true }, 'x'.repeat(5_000), ...errors],
          }),
        ),
      ),
    );

    const error = await adminFetchJson('/policy', { method: 'PUT' }).catch(
      (caught: unknown) => caught,
    );

    expect((error as AdminApiError).validationErrors).toEqual(errors.slice(0, 64));
  });

  it('reads dynamic CSRF names and sends the matching cookie on session mutations', async () => {
    appendMeta('greengateway-csrf-cookie-name', 'custom_csrf');
    appendMeta('greengateway-csrf-header-name', 'x-custom-csrf');
    document.cookie = 'custom_csrf=token-123; Path=/';

    const fetch = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
      expect(new Headers(init?.headers).get('x-custom-csrf')).toBe('token-123');
      expect(init?.credentials).toBe('same-origin');
      return Promise.resolve(jsonResponse(200, { ok: true }));
    });
    vi.stubGlobal('fetch', fetch);

    await adminFetchJson('/mutation', { method: 'POST' });
    expect(fetch).toHaveBeenCalledOnce();
  });

  it('does not copy a CSRF cookie into safe or bearer-authenticated requests', async () => {
    document.cookie = 'csrf_token=token-123; Path=/';
    setMemoryToken('admin-token');
    const observed: Headers[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
        observed.push(new Headers(init?.headers));
        return Promise.resolve(jsonResponse(200, { ok: true }));
      }),
    );

    await adminFetchJson('/read');
    await adminFetchJson('/mutation', { method: 'POST' });

    expect(observed[0].has('x-csrf-token')).toBe(false);
    expect(observed[1].get('Authorization')).toBe('Bearer admin-token');
    expect(observed[1].has('x-csrf-token')).toBe(false);
  });

  it('names application/json on a bodiless POST, PUT or PATCH and leaves every other request alone', async () => {
    const observed: Headers[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
        observed.push(new Headers(init?.headers));
        return Promise.resolve(jsonResponse(200, { ok: true }));
      }),
    );

    await adminFetchJson('/rotate', { method: 'POST' });
    await adminFetchJson('/replace', { method: 'put' });
    await adminFetchJson('/change', { method: 'PATCH' });
    await adminFetchJson('/read');
    await adminFetchJson('/remove', { method: 'DELETE' });
    await adminFetchJson('/preview', {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
      body: 'openapi: 3.1.0',
    });
    await adminFetchJson('/typed', {
      method: 'POST',
      headers: { 'content-type': 'application/merge-patch+json' },
    });

    expect(observed[0].get('Content-Type')).toBe('application/json');
    expect(observed[1].get('Content-Type')).toBe('application/json');
    expect(observed[2].get('Content-Type')).toBe('application/json');
    expect(observed[3].has('Content-Type')).toBe(false);
    expect(observed[4].has('Content-Type')).toBe(false);
    expect(observed[5].get('Content-Type')).toBe('text/plain; charset=utf-8');
    expect(observed[6].get('Content-Type')).toBe('application/merge-patch+json');
  });
});

describe('admin API caller operation keys', () => {
  it('makes canonical lowercase RFC UUIDv7 caller keys from the clock and crypto.getRandomValues', () => {
    const random = vi.spyOn(crypto, 'getRandomValues');
    const before = Date.now();
    const keys = Array.from({ length: 1_000 }, () => newCallerOperationKey());
    const after = Date.now();

    expect(random).toHaveBeenCalledTimes(1_000);
    expect(new Set(keys).size).toBe(1_000);
    for (const key of keys) {
      expect(key).toMatch(UUID_V7);
      const millis = Number.parseInt(key.replace(/-/g, '').slice(0, 12), 16);
      expect(millis).toBeGreaterThanOrEqual(before);
      expect(millis).toBeLessThanOrEqual(after);
    }

    // The version and variant bits are forced whatever the random bytes are.
    random.mockImplementation(<T extends ArrayBufferView | null>(array: T): T => {
      new Uint8Array((array as ArrayBufferView).buffer).fill(0xff);
      return array;
    });
    const allOnes = newCallerOperationKey();
    expect(allOnes).toMatch(UUID_V7);
    expect(allOnes.slice(14)).toBe('7fff-bfff-ffffffffffff');
    random.mockImplementation(<T extends ArrayBufferView | null>(array: T): T => {
      new Uint8Array((array as ArrayBufferView).buffer).fill(0);
      return array;
    });
    expect(newCallerOperationKey().slice(14)).toBe('7000-8000-000000000000');
  });

  it('sends one Idempotency-Key on a keyed route only when the option is set', async () => {
    const observed: { url: string; headers: Headers }[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        observed.push({ url: String(input), headers: new Headers(init?.headers) });
        return Promise.resolve(jsonResponse(201, { id: 'created' }));
      }),
    );
    const key = newCallerOperationKey();

    await adminFetchJson('/v1/admin/tokens', { method: 'POST', body: '{}', idempotencyKey: key });
    await adminFetchJson('/v1/admin/connections/github', { method: 'PUT', body: '{}', idempotencyKey: key });
    await adminFetchJson('/v1/admin/connections/github/openapi/register', {
      method: 'POST',
      body: '{}',
      idempotencyKey: key,
    });
    await adminFetchJson('/v1/admin/tokens', { method: 'POST', body: '{}' });
    appendMeta('greengateway-admin-api-base', '/v1/ops-console');
    await adminFetchJson('/v1/ops-console/tokens', { method: 'POST', body: '{}', idempotencyKey: key });

    expect(observed.map(({ url, headers }) => [url, headers.get('Idempotency-Key')])).toEqual([
      ['/v1/admin/tokens', key],
      ['/v1/admin/connections/github', key],
      ['/v1/admin/connections/github/openapi/register', key],
      ['/v1/admin/tokens', null],
      ['/v1/ops-console/tokens', key],
    ]);
    // Set once, after the CSRF header and the caller's own headers.
    const names: string[] = [];
    observed[0].headers.forEach((_value, name) => names.push(name));
    expect(names.filter((name) => name === 'idempotency-key')).toHaveLength(1);
  });

  it('refuses a caller key on an unkeyed route, a malformed key and a raw header, before any request', async () => {
    const fetchMock = vi.fn(() => Promise.resolve(jsonResponse(200, {})));
    vi.stubGlobal('fetch', fetchMock);
    const key = newCallerOperationKey();

    const unkeyed: [string, string][] = [
      ['DELETE', '/v1/admin/tokens/x'],
      ['POST', '/v1/admin/tools/openapi/register'],
      ['PUT', '/v1/admin/policy'],
      ['POST', '/v1/admin/connections/x/test'],
      ['POST', '/v1/admin/tokens/x/revoke'],
      // Withdrawals stay unkeyed in the admin UI.
      ['DELETE', '/v1/admin/connections/x'],
      ['DELETE', '/v1/admin/connection-secrets/x'],
      // `{id}` is one non-empty path segment.
      ['PUT', '/v1/admin/connections/'],
      ['PUT', '/v1/admin/connections/x/y'],
      ['POST', '/v1/admin/connections/x/refresh/extra'],
      ['POST', '/v1/admin/tokens/'],
    ];
    for (const [method, path] of unkeyed) {
      await expect(adminFetchJson(path, { method, idempotencyKey: key })).rejects.toThrow(
        new Error(`Idempotency-Key is not sent on ${method} ${path}`),
      );
    }

    for (const malformed of [
      key.toUpperCase(),
      key.replace(/-/g, ''),
      `${key.slice(0, 14)}4${key.slice(15)}`,
      `${key.slice(0, 19)}c${key.slice(20)}`,
      '',
      ` ${key}`,
    ]) {
      await expect(
        adminFetchJson('/v1/admin/tokens', { method: 'POST', idempotencyKey: malformed }),
      ).rejects.toThrow('Idempotency-Key is not sent on POST /v1/admin/tokens');
    }

    for (const headers of [{ 'Idempotency-Key': key }, { 'idempotency-key': key }, [['IDEMPOTENCY-KEY', key]]]) {
      await expect(
        adminFetchJson('/v1/admin/tokens', { method: 'POST', headers: headers as HeadersInit }),
      ).rejects.toThrow('Idempotency-Key is not sent on POST /v1/admin/tokens');
      await expect(
        adminFetchJson('/v1/admin/tokens', {
          method: 'POST',
          headers: headers as HeadersInit,
          idempotencyKey: key,
        }),
      ).rejects.toThrow('Idempotency-Key is not sent on POST /v1/admin/tokens');
    }

    appendMeta('greengateway-admin-api-base', '/v1/ops-console');
    await expect(
      adminFetchJson('/v1/admin/tokens', { method: 'POST', idempotencyKey: key }),
    ).rejects.toThrow('Idempotency-Key is not sent on POST /v1/admin/tokens');

    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('turns only a matching 200 receipt into AdminOperationReplayedError', async () => {
    const key = newCallerOperationKey();
    const receipt = {
      operation_id: key,
      operation: 'service_token.issue',
      resource_id: 'token-1',
      revision: 4,
      committed_at: '2026-12-03T10:00:00Z',
      secret_returned: false,
    };
    const answers = [
      jsonResponse(200, receipt, { 'Cache-Control': 'no-store' }),
      jsonResponse(200, { ...receipt, revision: null, secret_returned: undefined }),
      jsonResponse(200, { ...receipt, operation_id: newCallerOperationKey() }),
      jsonResponse(200, { ...receipt, committed_at: 7 }),
      jsonResponse(200, receipt),
      jsonResponse(201, receipt),
    ];
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(answers.shift())));
    const send = (idempotencyKey?: string) =>
      adminFetchJson('/v1/admin/tokens', { method: 'POST', body: '{}', idempotencyKey });

    const replay = await send(key).catch((error: unknown) => error);
    expect(replay).toBeInstanceOf(AdminOperationReplayedError);
    expect(replay).toBeInstanceOf(AdminApiError);
    expect(replay).toMatchObject({
      status: 200,
      code: 'caller_operation_replayed',
      receipt: {
        operationId: key,
        operation: 'service_token.issue',
        resourceId: 'token-1',
        revision: 4,
        committedAt: '2026-12-03T10:00:00Z',
        secretReturned: false,
      },
      message:
        'The gateway had already applied this request (service_token.issue, committed 2026-12-03T10:00:00Z); nothing was changed again. Reload to see the current state.',
    });
    await expect(send(key)).rejects.toMatchObject({
      receipt: { revision: null, secretReturned: null },
    });
    // A different operation, a malformed receipt, no key sent and a first commit are ordinary answers.
    await expect(send(key)).resolves.toMatchObject({ resource_id: 'token-1' });
    await expect(send(key)).resolves.toMatchObject({ committed_at: 7 });
    await expect(send()).resolves.toMatchObject({ operation_id: key });
    await expect(send(key)).resolves.toMatchObject({ operation_id: key });
  });

  it('keeps the key after a network error, an abort or a 5xx and drops it after any other answer', () => {
    const fingerprint = JSON.stringify(['POST', '/v1/admin/tokens', '', '{}']);
    const kept: unknown[] = [
      new TypeError('Failed to fetch'),
      new DOMException('Admin request aborted.', 'AbortError'),
      new Error('The gateway answered with a Connection this console cannot read.'),
      new AdminApiError(500, 'internal'),
      new AdminApiError(503, 'unavailable', { code: 'caller_operation_gate_unavailable' }),
    ];
    for (const error of kept) {
      const intent = new CallerOperationIntent();
      const key = intent.keyFor(fingerprint);
      expect(key).toMatch(UUID_V7);
      intent.settle(error);
      expect(intent.keyFor(fingerprint)).toBe(key);
    }

    const replay = new AdminOperationReplayedError({
      operationId: 'x',
      operation: 'service_token.issue',
      resourceId: 'token-1',
      revision: null,
      committedAt: '2026-12-03T10:00:00Z',
      secretReturned: false,
    });
    const dropped: unknown[] = [
      undefined,
      replay,
      new Error(ADMIN_IDENTITY_CHANGED_MESSAGE),
      new AdminApiError(400, 'unsupported', { code: 'idempotency_key_unsupported' }),
      new AdminApiError(409, 'refused', { code: 'capability_not_advertised' }),
      new AdminApiError(409, 'refused', { code: 'roster_missing_this_replica' }),
      new AdminApiError(409, 'conflict', { code: 'caller_operation_conflict' }),
      new AdminApiError(412, 'stale'),
    ];
    for (const error of dropped) {
      const intent = new CallerOperationIntent();
      const key = intent.keyFor(fingerprint);
      intent.settle(error);
      expect(intent.keyFor(fingerprint)).not.toBe(key);
    }

    // A changed request gets a new key, and so does the same request by another identity.
    const intent = new CallerOperationIntent();
    const key = intent.keyFor(fingerprint);
    intent.settle(new TypeError('Failed to fetch'));
    const changed = intent.keyFor(JSON.stringify(['POST', '/v1/admin/tokens', '', '{"a":1}']));
    expect(changed).not.toBe(key);
    intent.settle(new TypeError('Failed to fetch'));
    expect(intent.keyFor(fingerprint)).not.toBe(key);
    const again = intent.keyFor(fingerprint);
    intent.settle(new AdminApiError(503, 'unavailable'));
    adminIdentityChanged();
    expect(intent.keyFor(fingerprint)).not.toBe(again);
  });

  it('keys only routes the gateway honours in both modes', () => {
    // Resolved from the vitest root (`admin-ui`), as ClusterView.test.tsx does.
    const routing = readFileSync(resolve(process.cwd(), '../gateway/src/routing.rs'), 'utf8');
    const table = routing.slice(routing.indexOf('pub(super) const KEYED_ROUTES'));
    const body = table.slice(0, table.indexOf('\n];'));
    const literals = (text: string) =>
      [...text.matchAll(/KeyedRoute\s*\{\s*method:\s*"([A-Z]+)",\s*route:\s*"([^"]+)",?\s*\}/g)].map(
        ([, method, route]) => `${method} ${route}`,
      );
    const keyed = literals(body);
    const refusalComment = body.indexOf('standalone mode refuses it');
    expect(refusalComment).toBeGreaterThan(0);
    const policyFamily = literals(body.slice(refusalComment));
    expect(keyed.length).toBeGreaterThan(policyFamily.length);
    expect(policyFamily).toContain('PUT /v1{ADMIN_PREFIX}/policy');
    expect(keyed).toContain('POST /v1{ADMIN_PREFIX}/tokens/{id}/revoke');

    expect(Object.isFrozen(CALLER_KEYED_ROUTES)).toBe(true);
    const callerKeyed = CALLER_KEYED_ROUTES.map(({ method, route }) => `${method} /v1{ADMIN_PREFIX}${route}`);
    expect(callerKeyed).toEqual([
      'POST /v1{ADMIN_PREFIX}/config/revisions',
      'POST /v1{ADMIN_PREFIX}/config/rollback/{id}',
      'POST /v1{ADMIN_PREFIX}/tokens',
      'POST /v1{ADMIN_PREFIX}/tokens/{id}/rotate',
      'POST /v1{ADMIN_PREFIX}/connections',
      'PUT /v1{ADMIN_PREFIX}/connections/{id}',
      'POST /v1{ADMIN_PREFIX}/connections/{id}/refresh',
      'POST /v1{ADMIN_PREFIX}/connections/{id}/openapi/register',
      'POST /v1{ADMIN_PREFIX}/connection-secrets',
      'PUT /v1{ADMIN_PREFIX}/connection-secrets/{id}',
    ]);
    for (const route of callerKeyed) {
      expect(keyed).toContain(route);
      expect(policyFamily).not.toContain(route);
    }
  });
});

function appendMeta(name: string, content: string): void {
  const meta = document.createElement('meta');
  meta.name = name;
  meta.content = content;
  document.head.append(meta);
}

function jsonResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}
