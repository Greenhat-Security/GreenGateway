import { afterEach, describe, expect, it, vi } from 'vitest';

import { CallerOperationIntent } from './api';
import {
  ConnectionContractError,
  createConnection,
  deleteConnection,
  getConnection,
  listConnections,
  refreshConnection,
  testConnection,
  updateConnection,
  type ConnectionWrite,
} from './connections';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('connections API client', () => {
  it('lists connections with server filters, actions, cursor, and collection ETag', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = new URL(String(input), 'http://localhost');
        expect(url.pathname).toBe('/v1/admin/connections');
        expect(Object.fromEntries(url.searchParams)).toEqual({
          enabled: 'true',
          kind: 'mcp_streamable_http',
          source: 'managed',
          state: 'healthy',
          limit: '25',
          cursor: 'opaque cursor',
        });
        return Promise.resolve(
          jsonResponse(
            200,
            {
              connections: [],
              actions: {
                can_create: true,
                can_bind_secret: true,
                can_manage_secrets: true,
              },
              omitted_legacy_projection_count: 0,
            },
            {
              ETag: '"connections:current"',
              'x-greengateway-connections-etag': '"connections:current"',
            },
          ),
        );
      }),
    );

    const result = await listConnections({
      enabled: true,
      kind: 'mcp_streamable_http',
      source: 'managed',
      state: 'healthy',
      limit: 25,
      cursor: 'opaque cursor',
    });

    expect(result.value.actions.can_create).toBe(true);
    expect(result.value.actions.can_manage_secrets).toBe(true);
    expect(result.collectionEtag).toBe('"connections:current"');
  });

  it('gets a connection by an encoded opaque ID and captures its exact ETag', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        expect(new URL(String(input), 'http://localhost').pathname).toBe(
          '/v1/admin/connections/connection%2Fone',
        );
        return Promise.resolve(
          jsonResponse(200, connectionDetail(), {
            ETag: '"connection:v3"',
          }),
        );
      }),
    );

    const result = await getConnection('connection/one');
    expect(result.value.id).toBe('connection/one');
    expect(result.etag).toBe('"connection:v3"');

    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(200, {
            ...connectionDetail(),
            id: 'different-connection',
          }),
        ),
      ),
    );
    await expect(getConnection('connection/one')).rejects.toMatchObject({
      name: ConnectionContractError.name,
      requiresReload: false,
    });
  });

  it('projects list responses onto fresh safe summaries', async () => {
    const canary = 'UNEXPECTED_CONNECTION_LIST_SECRET_CANARY';
    const tainted = connectionDetailWithCanary(canary);
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(200, {
            connections: [
              {
                ...tainted,
                sanitized_origin: 'https://billing.example.test',
                capability_count: 3,
                last_test_at: '2026-07-29T12:00:00Z',
                last_refresh_at: null,
              },
            ],
            next_cursor: 'opaque-next-cursor',
            omitted_legacy_projection_count: 2,
            actions: {
              can_create: true,
              can_bind_secret: true,
              can_manage_secrets: true,
              value: canary,
              ciphertext: canary,
            },
            locator: canary,
          }),
        ),
      ),
    );

    const result = await listConnections();

    expect(result.value.connections[0]).toMatchObject({
      id: 'connection/one',
      sanitized_origin: 'https://billing.example.test',
      capability_count: 3,
      actions: { can_manage_secrets: false },
    });
    expect(result.value.connections[0]).not.toHaveProperty('configuration');
    expect(result.value.actions).not.toHaveProperty('value');
    expect(JSON.stringify(result.value)).not.toContain(canary);
  });

  it('projects get, create, and update responses onto fresh safe details', async () => {
    const canary = 'UNEXPECTED_CONNECTION_DETAIL_SECRET_CANARY';
    vi.stubGlobal(
      'fetch',
      vi.fn((_input: RequestInfo | URL, init?: RequestInit) =>
        Promise.resolve(
          jsonResponse(
            init?.method === 'POST' ? 201 : 200,
            connectionDetailWithCanary(canary),
            init?.method === 'POST'
              ? {
                  ETag: '"connection:created"',
                  'x-greengateway-connections-etag':
                    '"collection:v2"',
                }
              : init?.method === 'PUT'
                ? { ETag: '"connection:updated"' }
                : {},
          ),
        ),
      ),
    );

    const write = connectionWrite();
    const resources = [
      await getConnection('connection/one'),
      await createConnection(write, '\"collection:v1\"', new CallerOperationIntent()),
      await updateConnection(
        'connection/one',
        write,
        '"connection:v1"',
        new CallerOperationIntent(),
      ),
    ];

    for (const { value } of resources) {
      expect(value.configuration?.authentication).toEqual({
        type: 'oauth2_client_credentials',
        client_id: 'billing-client',
        token_url: 'https://identity.example.test/token',
        scopes: ['billing.read'],
        audience: 'billing-api',
        resource: 'billing',
        client_auth_method: 'client_secret_basic',
        client_secret_configured: true,
      });
      expect(value.configuration?.additional_headers).toEqual([
        {
          header_name: 'cf-access-client-id',
          secret_configured: true,
        },
        {
          header_name: 'cf-access-client-secret',
          secret_configured: false,
        },
      ]);
      expect(value.configuration?.tls).toEqual({
        ca_bundle_configured: true,
        client_certificate_configured: true,
        client_private_key_configured: true,
      });
      expect(value.configuration?.endpoint).toEqual({
        base_url: 'https://billing.example.test',
        base_path: '/v1',
      });
      expect(value.dependencies).toEqual([
        { kind: 'proxy_route', consumer_id: 'billing-route' },
      ]);
      expect(value.actions.can_manage_secrets).toBe(false);
      expect(JSON.stringify(value)).not.toContain(canary);
    }
  });

  it('rejects malformed or oversized safe additional-header projections', async () => {
    const invalidLists: unknown[] = [
      {},
      Array.from({ length: 5 }, (_value, index) => ({
        header_name: `x-extra-${index}`,
        secret_configured: false,
      })),
      [{ header_name: '', secret_configured: false }],
      [{ header_name: 'x-extra', secret_configured: 'yes' }],
    ];

    for (const additionalHeaders of invalidLists) {
      const detail = connectionDetail();
      vi.stubGlobal(
        'fetch',
        vi.fn(() =>
          Promise.resolve(
            jsonResponse(200, {
              ...detail,
              configuration: {
                ...detail.configuration,
                additional_headers: additionalHeaders,
              },
            }),
          ),
        ),
      );
      await expect(getConnection('connection/one')).rejects.toMatchObject({
        name: ConnectionContractError.name,
        requiresReload: false,
      });
    }
  });

  it('projects a delegated issuer token without its secret alias, and refuses a malformed one', async () => {
    const canary = 'UNEXPECTED_DELEGATED_TOKEN_SECRET_CANARY';
    const stored = {
      type: 'delegated_issuer_token',
      token_exchange_url: 'https://issuer.example.test/oauth2/token-exchange',
      client_id: 'greengateway',
      requested_scopes: ['mail.read'],
      audience: 'https://mail.example.test',
      revocation_url: 'https://issuer.example.test/oauth2/revoke',
      subject_token_source: 'caller_assertion',
      client_secret_configured: true,
    };
    const detail = connectionDetail();
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(200, {
            ...detail,
            authentication: 'delegated_issuer_token',
            configuration: {
              ...detail.configuration,
              authentication: {
                ...stored,
                client_secret_id: canary,
                access_token: canary,
              },
            },
          }),
        ),
      ),
    );

    const { value } = await getConnection('connection/one');
    expect(value.authentication).toBe('delegated_issuer_token');
    expect(value.configuration?.authentication).toEqual(stored);
    expect(JSON.stringify(value)).not.toContain(canary);

    for (const malformed of [
      { ...stored, token_exchange_url: 'http://issuer.example.test/token' },
      { ...stored, revocation_url: 'http://issuer.example.test/revoke' },
      { ...stored, revocation_url: 42 },
      { ...stored, subject_token_source: 'caller_bearer' },
      { ...stored, requested_scopes: 'mail.read' },
      { ...stored, client_secret_configured: 'yes' },
    ]) {
      vi.stubGlobal(
        'fetch',
        vi.fn(() =>
          Promise.resolve(
            jsonResponse(200, {
              ...detail,
              configuration: {
                ...detail.configuration,
                authentication: malformed,
              },
            }),
          ),
        ),
      );
      await expect(getConnection('connection/one')).rejects.toMatchObject({
        name: ConnectionContractError.name,
      });
    }
  });

  it('projects a Google domain-wide delegation exactly as stored, and refuses a malformed one', async () => {
    const canary = 'UNEXPECTED_GOOGLE_DELEGATION_TOKEN_CANARY';
    const stored = {
      type: 'google_domain_wide_delegation',
      service_account_email:
        'gateway-delegate@example-project.iam.gserviceaccount.com',
      workload_identity_profile: 'gateway-wif',
      scopes: ['https://www.googleapis.com/auth/gmail.readonly'],
      subject_claim: 'email',
      subject_issuers: ['https://idp.example.test'],
    };
    const detail = connectionDetail();
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(200, {
            ...detail,
            authentication: 'google_domain_wide_delegation',
            configuration: {
              ...detail.configuration,
              authentication: { ...stored, access_token: canary },
            },
          }),
        ),
      ),
    );

    const { value } = await getConnection('connection/one');
    expect(value.authentication).toBe('google_domain_wide_delegation');
    expect(value.configuration?.authentication).toEqual(stored);
    expect(JSON.stringify(value)).not.toContain(canary);

    for (const malformed of [
      { ...stored, subject_claim: 'sub' },
      { ...stored, scopes: 'https://www.googleapis.com/auth/gmail.readonly' },
      { ...stored, subject_issuers: [42] },
      { ...stored, workload_identity_profile: undefined },
    ]) {
      vi.stubGlobal(
        'fetch',
        vi.fn(() =>
          Promise.resolve(
            jsonResponse(200, {
              ...detail,
              configuration: {
                ...detail.configuration,
                authentication: malformed,
              },
            }),
          ),
        ),
      );
      await expect(getConnection('connection/one')).rejects.toMatchObject({
        name: ConnectionContractError.name,
      });
    }
  });

  it('projects a caller assertion exactly as stored and drops anything else', async () => {
    const canary = 'UNEXPECTED_CALLER_ASSERTION_SECRET_CANARY';
    const withClaims = callerAssertion();
    const { claims: _claims, ...withoutClaims } = withClaims;
    // A rotation in progress, on a Connection whose keys the gateway leaves
    // out of its JWKS.
    const rotating = {
      ...withClaims,
      published_keys: [
        { signing_key_configured: true, kid: 'gw-test-2', algorithm: 'es256' },
        { signing_key_configured: false, kid: 'gw-test-0', algorithm: 'rs256' },
      ],
      key_problem: {
        field: 'caller_assertion.signing_key_id',
        code: 'invalid_signing_key',
      },
    };
    for (const stored of [withClaims, withoutClaims, rotating]) {
      const detail = connectionDetail();
      vi.stubGlobal(
        'fetch',
        vi.fn(() =>
          Promise.resolve(
            jsonResponse(200, {
              ...detail,
              configuration: {
                ...detail.configuration,
                caller_assertion: {
                  ...stored,
                  signing_key_id: canary,
                  private_key_value: canary,
                },
              },
            }),
          ),
        ),
      );

      const { value } = await getConnection('connection/one');

      // The same bytes the gateway serialized, minus fields the safe read
      // contract does not define.
      expect(JSON.stringify(value.configuration?.caller_assertion)).toBe(
        JSON.stringify(stored),
      );
      expect(JSON.stringify(value)).not.toContain(canary);
    }
  });

  it('rejects malformed caller assertion projections', async () => {
    const invalid: Array<Record<string, unknown>> = [
      { signing_key_configured: 'yes' },
      { kid: '' },
      { algorithm: 'hs256' },
      { issuer: 7 },
      { audience: null },
      { token_type: '' },
      { header_name: '' },
      { lifetime_seconds: 0 },
      { lifetime_seconds: 1.5 },
      { claims: ['sub'] },
      { claims: ['email', 'email'] },
      { claims: 'email' },
      { bind_request: 'false' },
      { bind_approval: undefined },
      { published_keys: 'gw-test-2' },
      { published_keys: [{ signing_key_configured: true, kid: '', algorithm: 'es256' }] },
      { published_keys: [{ signing_key_configured: 'yes', kid: 'gw-test-2', algorithm: 'es256' }] },
      { published_keys: [{ signing_key_configured: true, kid: 'gw-test-2', algorithm: 'hs256' }] },
      {
        published_keys: Array.from({ length: 5 }, (_, index) => ({
          signing_key_configured: true,
          kid: `gw-test-${index + 2}`,
          algorithm: 'es256',
        })),
      },
      { key_problem: 'invalid_signing_key' },
      { key_problem: { field: 'caller_assertion.issuer', code: 'invalid_signing_key' } },
      { key_problem: { field: 'caller_assertion.kid', code: 'key_material_leaked' } },
      { key_problem: { field: 'caller_assertion.kid' } },
    ];

    for (const override of invalid) {
      const detail = connectionDetail();
      vi.stubGlobal(
        'fetch',
        vi.fn(() =>
          Promise.resolve(
            jsonResponse(200, {
              ...detail,
              configuration: {
                ...detail.configuration,
                caller_assertion: { ...callerAssertion(), ...override },
              },
            }),
          ),
        ),
      );
      await expect(getConnection('connection/one')).rejects.toMatchObject({
        name: ConnectionContractError.name,
        requiresReload: false,
      });
    }
  });

  it('projects delete, test, and refresh responses onto safe DTOs', async () => {
    const canary = 'UNEXPECTED_CONNECTION_OPERATION_SECRET_CANARY';
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const path = new URL(String(input), 'http://localhost').pathname;
        if (init?.method === 'DELETE') {
          return Promise.resolve(
            jsonResponse(200, {
              deleted_connection_id: 'connection-1',
              value: canary,
              ciphertext: canary,
            }),
          );
        }
        if (path.endsWith('/test')) {
          return Promise.resolve(
            jsonResponse(
              200,
              {
                ok: false,
                state: 'unavailable',
                tested_at: '2026-07-29T12:00:00Z',
                latency_ms: 17,
                stages: [
                  {
                    name: 'authenticated',
                    outcome: 'failure',
                    reason: 'credential_unavailable',
                    locator: canary,
                  },
                ],
                private_key_value: canary,
              },
              { ETag: '"connection:v1"' },
            ),
          );
        }
        return Promise.resolve(
          jsonResponse(
            200,
            {
              connection_id: 'connection-1',
              catalog_revision: 4,
              status: {
                state: 'healthy',
                reason: 'catalog_refreshed',
                observed_at: '2026-07-29T12:00:00Z',
                catalog_entry_count: 2,
                ciphertext: canary,
              },
              total_count: 2,
              added_count: 1,
              changed_count: 1,
              removed_count: 0,
              spec_digest: 'a'.repeat(64),
              spec_revision: 3,
              registered_tool_names: [
                'billing_get',
                'billing_list',
              ],
              value: canary,
            },
            { ETag: '"connection:v1"' },
          ),
        );
      }),
    );

    const resources = [
      await deleteConnection('connection-1', '"connection:v1"'),
      await testConnection('connection-1', '"connection:v1"'),
      await refreshConnection('connection-1', '"connection:v1"', new CallerOperationIntent()),
    ];

    expect(resources[0].value).toEqual({
      deleted_connection_id: 'connection-1',
    });
    expect(resources[1].value).toMatchObject({
      ok: false,
      stages: [
        {
          name: 'authenticated',
          outcome: 'failure',
          reason: 'credential_unavailable',
        },
      ],
    });
    expect(resources[2].value).toMatchObject({
      catalog_revision: 4,
      status: {
        state: 'healthy',
        reason: 'catalog_refreshed',
        catalog_entry_count: 2,
      },
      registered_tool_names: ['billing_get', 'billing_list'],
    });
    for (const resource of resources) {
      expect(JSON.stringify(resource.value)).not.toContain(canary);
    }

    for (const [body, request] of [
      [
        { deleted_connection_id: 'forged-connection' },
        () => deleteConnection('connection-1', '"connection:v1"'),
      ],
      [
        {
          connection_id: 'forged-connection',
          catalog_revision: 4,
          status: connectionStatus(),
          total_count: 0,
          added_count: 0,
          changed_count: 0,
          removed_count: 0,
        },
        () => refreshConnection('connection-1', '"connection:v1"', new CallerOperationIntent()),
      ],
    ] as const) {
      vi.stubGlobal(
        'fetch',
        vi.fn(() => Promise.resolve(jsonResponse(200, body))),
      );
      await expect(request()).rejects.toMatchObject({
        name: ConnectionContractError.name,
        requiresReload: true,
      });
    }
  });

  it('accepts a test refused because the caller assertion is not enforced', async () => {
    // The gateway refuses every stored test on a Connection carrying a caller
    // assertion, since a test has no caller to attest; the operator must see
    // that reason rather than a contract error.
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(
            200,
            {
              ok: false,
              state: 'unavailable',
              tested_at: '2026-07-29T12:00:00Z',
              latency_ms: 0,
              stages: [
                {
                  name: 'authenticated',
                  outcome: 'failure',
                  reason: 'caller_assertion_not_enforced',
                },
              ],
            },
            { ETag: '"connection:v1"' },
          ),
        ),
      ),
    );

    const tested = await testConnection('connection-1', '"connection:v1"');

    expect(tested.value).toMatchObject({
      ok: false,
      stages: [
        {
          name: 'authenticated',
          outcome: 'failure',
          reason: 'caller_assertion_not_enforced',
        },
      ],
    });
  });

  it('accepts every reason a delegated issuer token test reports for its tester', async () => {
    // A delegated Connection is tested as the administrator who asks, so its
    // refusals are the tool-call reasons; an unknown one would reject the
    // whole result and hide why the test failed.
    for (const reason of [
      'delegated_token_no_principal',
      'delegated_token_egress_denied',
      'delegated_token_denied',
      'delegated_token_exchange_failed',
      'delegated_token_unavailable',
      'caller_assertion_key_not_published',
    ] as const) {
      vi.stubGlobal(
        'fetch',
        vi.fn(() =>
          Promise.resolve(
            jsonResponse(
              200,
              {
                ok: false,
                state: 'unavailable',
                tested_at: '2026-10-21T12:00:00Z',
                latency_ms: 3,
                stages: [
                  {
                    name: 'secret_available',
                    outcome: 'failure',
                    reason,
                  },
                ],
              },
              { ETag: '"connection:v1"' },
            ),
          ),
        ),
      );

      const tested = await testConnection('connection-1', '"connection:v1"');

      expect(tested.value.stages).toEqual([
        { name: 'secret_available', outcome: 'failure', reason },
      ]);
    }
  });

  it('requires unambiguous identities and versions after mutations', async () => {
    const detail = {
      ...connectionDetail(),
      id: 'connection-1',
    };
    const testResult = {
      ok: true,
      state: 'healthy',
      tested_at: '2026-07-29T12:00:00Z',
      latency_ms: 12,
      stages: [],
    };
    const refreshResult = {
      connection_id: 'connection-1',
      catalog_revision: 2,
      status: connectionStatus(),
      total_count: 0,
      added_count: 0,
      changed_count: 0,
      removed_count: 0,
    };
    const cases: Array<{
      body: unknown;
      headers: Record<string, string>;
      request: () => Promise<unknown>;
    }> = [
      {
        body: detail,
        headers: {
          'x-greengateway-connections-etag': '"collection:v2"',
        },
        request: () =>
          createConnection(connectionWrite(), '\"collection:v1\"', new CallerOperationIntent()),
      },
      {
        body: detail,
        headers: {
          ETag: '"connection:created"',
          'x-greengateway-connections-etag': '"collection:v1"',
        },
        request: () =>
          createConnection(connectionWrite(), '\"collection:v1\"', new CallerOperationIntent()),
      },
      {
        body: detail,
        headers: {},
        request: () =>
          updateConnection(
            'connection-1',
            connectionWrite(),
            '"connection:v1"',
            new CallerOperationIntent(),
          ),
      },
      {
        body: { ...detail, id: 'forged-connection' },
        headers: { ETag: '"connection:updated"' },
        request: () =>
          updateConnection(
            'connection-1',
            connectionWrite(),
            '"connection:v1"',
            new CallerOperationIntent(),
          ),
      },
      {
        body: testResult,
        headers: { ETag: '"different-connection-version"' },
        request: () =>
          testConnection('connection-1', '"connection:v1"'),
      },
      {
        body: refreshResult,
        headers: { ETag: '"different-connection-version"' },
        request: () =>
          refreshConnection('connection-1', '"connection:v1"', new CallerOperationIntent()),
      },
    ];

    for (const contractCase of cases) {
      vi.stubGlobal(
        'fetch',
        vi.fn(() =>
          Promise.resolve(
            jsonResponse(
              200,
              contractCase.body,
              contractCase.headers,
            ),
          ),
        ),
      );
      await expect(contractCase.request()).rejects.toMatchObject({
        name: ConnectionContractError.name,
        requiresReload: true,
      });
    }
  });

  it('rejects unsafe response origins, token URLs, and paths', async () => {
    const canary = 'UNSAFE_CONNECTION_URL_CANARY';
    const safeDetail = {
      ...connectionDetailWithCanary('UNEXPECTED_FIELD_CANARY'),
      id: 'connection-1',
    };
    const listSummary = {
      ...safeDetail,
      sanitized_origin: `https://operator:${canary}@billing.example.test`,
      capability_count: 1,
      last_test_at: null,
      last_refresh_at: null,
    };
    const unsafeCases: Array<{
      body: unknown;
      request: () => Promise<unknown>;
    }> = [
      {
        body: {
          connections: [listSummary],
          omitted_legacy_projection_count: 0,
          actions: {
            can_create: true,
            can_bind_secret: true,
            can_manage_secrets: true,
          },
        },
        request: () => listConnections(),
      },
      {
        body: {
          ...safeDetail,
          configuration: {
            ...safeDetail.configuration,
            endpoint: {
              ...safeDetail.configuration.endpoint,
              base_url: `https://billing.example.test?token=${canary}`,
            },
          },
        },
        request: () => getConnection('connection-1'),
      },
      {
        body: {
          ...safeDetail,
          configuration: {
            ...safeDetail.configuration,
            authentication: {
              ...safeDetail.configuration.authentication,
              token_url:
                `https://client:${canary}@identity.example.test/token`,
            },
          },
        },
        request: () => getConnection('connection-1'),
      },
      {
        body: {
          ...safeDetail,
          configuration: {
            ...safeDetail.configuration,
            endpoint: {
              ...safeDetail.configuration.endpoint,
              base_path: `/v1/%2e%2e/${canary}`,
            },
          },
        },
        request: () => getConnection('connection-1'),
      },
      {
        body: {
          ...safeDetail,
          configuration: {
            ...safeDetail.configuration,
            test_profile: {
              ...safeDetail.configuration.test_profile,
              method: 'POST',
            },
          },
        },
        request: () => getConnection('connection-1'),
      },
      {
        body: {
          ...safeDetail,
          configuration: {
            ...safeDetail.configuration,
            test_profile: {
              ...safeDetail.configuration.test_profile,
              expected_statuses: [600],
            },
          },
        },
        request: () => getConnection('connection-1'),
      },
    ];

    for (const unsafeCase of unsafeCases) {
      vi.stubGlobal(
        'fetch',
        vi.fn(() => Promise.resolve(jsonResponse(200, unsafeCase.body))),
      );
      await expect(unsafeCase.request()).rejects.toThrow(
        'invalid',
      );
    }
  });

  it('opens a connection whose persisted test profile uses the legacy OPTIONS method', async () => {
    // The managed store validates persisted records with `allow_legacy_options`,
    // so a connection created under an early release keeps serving
    // `test_profile.method: "OPTIONS"` on read even though writes refuse it.
    // Rejecting it here rejected the entire connection response, which left the
    // detail page and the editor permanently unopenable for that connection.
    const detail = {
      ...connectionDetailWithCanary('UNEXPECTED_FIELD_CANARY'),
      id: 'connection-1',
    };
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          jsonResponse(200, {
            ...detail,
            configuration: {
              ...detail.configuration,
              test_profile: {
                ...detail.configuration.test_profile,
                method: 'OPTIONS',
              },
            },
          }),
        ),
      ),
    );

    const result = await getConnection('connection-1');

    expect(result.value.configuration?.test_profile?.method).toBe(
      'OPTIONS',
    );
  });

  it('uses exact ETags and valid media types for every mutation', async () => {
    const calls: Array<{
      path: string;
      method: string | undefined;
      contentType: string | null;
      ifMatch: string | null;
      body: string | null;
    }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(String(input), 'http://localhost');
        calls.push({
          path: url.pathname,
          method: init?.method,
          contentType: new Headers(init?.headers).get('Content-Type'),
          ifMatch: new Headers(init?.headers).get('If-Match'),
          body: typeof init?.body === 'string' ? init.body : null,
        });

        if (init?.method === 'DELETE') {
          return Promise.resolve(
            jsonResponse(200, { deleted_connection_id: 'connection-1' }),
          );
        }
        if (url.pathname.endsWith('/test')) {
          return Promise.resolve(
            jsonResponse(
              200,
              {
                ok: true,
                state: 'healthy',
                tested_at: '2026-07-29T12:00:00Z',
                latency_ms: 12,
                stages: [],
              },
              { ETag: '"connection:v2"' },
            ),
          );
        }
        if (url.pathname.endsWith('/refresh')) {
          return Promise.resolve(
            jsonResponse(
              200,
              {
                connection_id: 'connection-1',
                catalog_revision: 2,
                status: connectionStatus(),
                total_count: 3,
                added_count: 1,
                changed_count: 0,
                removed_count: 0,
              },
              { ETag: '"connection:v2"' },
            ),
          );
        }
        return Promise.resolve(
          jsonResponse(
            init?.method === 'POST' ? 201 : 200,
            { ...connectionDetail(), id: 'connection-1' },
            init?.method === 'POST'
              ? {
                  ETag: '"connection:created"',
                  'x-greengateway-connections-etag':
                    '"collection:v2"',
                }
              : { ETag: '"connection:updated"' },
          ),
        );
      }),
    );

    const write = connectionWrite();
    await createConnection(write, '\"collection:v1\"', new CallerOperationIntent());
    await updateConnection('connection-1', write, '"connection:v1"', new CallerOperationIntent());
    await deleteConnection('connection-1', '"connection:v2"');
    await testConnection('connection-1', '"connection:v2"');
    await refreshConnection('connection-1', '"connection:v2"', new CallerOperationIntent());

    expect(calls.map(({ path, method, ifMatch }) => ({ path, method, ifMatch }))).toEqual([
      {
        path: '/v1/admin/connections',
        method: 'POST',
        ifMatch: '"collection:v1"',
      },
      {
        path: '/v1/admin/connections/connection-1',
        method: 'PUT',
        ifMatch: '"connection:v1"',
      },
      {
        path: '/v1/admin/connections/connection-1',
        method: 'DELETE',
        ifMatch: '"connection:v2"',
      },
      {
        path: '/v1/admin/connections/connection-1/test',
        method: 'POST',
        ifMatch: '"connection:v2"',
      },
      {
        path: '/v1/admin/connections/connection-1/refresh',
        method: 'POST',
        ifMatch: '"connection:v2"',
      },
    ]);
    expect(calls.map((call) => call.contentType)).toEqual([
      'application/json',
      'application/json',
      null,
      'application/json',
      'application/json',
    ]);
    expect(JSON.parse(calls[0].body ?? '')).toEqual(write);
    expect(JSON.parse(calls[1].body ?? '')).toEqual(write);
    expect(calls.slice(2).every((call) => call.body === null)).toBe(true);
  });

  it('sends a caller key on Connection create, replace and catalog refresh, and none on a delete or a connection test', async () => {
    const calls: Array<{ path: string; method: string | undefined; key: string | null }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(String(input), 'http://localhost');
        calls.push({
          path: url.pathname,
          method: init?.method,
          key: new Headers(init?.headers).get('Idempotency-Key'),
        });

        if (init?.method === 'DELETE') {
          return Promise.resolve(
            jsonResponse(200, { deleted_connection_id: 'connection-1' }),
          );
        }
        if (url.pathname.endsWith('/test')) {
          return Promise.resolve(
            jsonResponse(
              200,
              {
                ok: true,
                state: 'healthy',
                tested_at: '2026-07-29T12:00:00Z',
                latency_ms: 12,
                stages: [],
              },
              { ETag: '"connection:v2"' },
            ),
          );
        }
        if (url.pathname.endsWith('/refresh')) {
          return Promise.resolve(
            jsonResponse(
              200,
              {
                connection_id: 'connection-1',
                catalog_revision: 2,
                status: connectionStatus(),
                total_count: 3,
                added_count: 1,
                changed_count: 0,
                removed_count: 0,
              },
              { ETag: '"connection:v2"' },
            ),
          );
        }
        return Promise.resolve(
          jsonResponse(
            init?.method === 'POST' ? 201 : 200,
            { ...connectionDetail(), id: 'connection-1' },
            init?.method === 'POST'
              ? {
                  ETag: '"connection:created"',
                  'x-greengateway-connections-etag':
                    '"collection:v2"',
                }
              : { ETag: '"connection:updated"' },
          ),
        );
      }),
    );

    const write = connectionWrite();
    const create = new CallerOperationIntent();
    const update = new CallerOperationIntent();
    const refresh = new CallerOperationIntent();
    await createConnection(write, '"collection:v1"', create);
    await updateConnection('connection-1', write, '"connection:v1"', update);
    await deleteConnection('connection-1', '"connection:v2"');
    await testConnection('connection-1', '"connection:v2"');
    await refreshConnection('connection-1', '"connection:v2"', refresh);
    // A success drops the key: the same request again gets a new one.
    await refreshConnection('connection-1', '"connection:v2"', refresh);

    const pattern = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
    expect(calls.map(({ path, method }) => `${method} ${path}`)).toEqual([
      'POST /v1/admin/connections',
      'PUT /v1/admin/connections/connection-1',
      'DELETE /v1/admin/connections/connection-1',
      'POST /v1/admin/connections/connection-1/test',
      'POST /v1/admin/connections/connection-1/refresh',
      'POST /v1/admin/connections/connection-1/refresh',
    ]);
    for (const index of [0, 1, 4, 5]) {
      expect(calls[index].key).toMatch(pattern);
    }
    expect(calls[2].key).toBeNull();
    expect(calls[3].key).toBeNull();
    expect(new Set(calls.map((call) => call.key)).size).toBe(5);
  });

  it('keeps a refresh key after a response it cannot project and drops it after a conflict', async () => {
    const keys: Array<string | null> = [];
    const answers = [
      jsonResponse(200, { unexpected: true }, { ETag: '"connection:v1"' }),
      jsonResponse(409, { error: { code: 'caller_operation_conflict', message: 'Different request.' } }),
      jsonResponse(503, { error: { code: 'unavailable', message: 'Try again.' } }),
    ];
    vi.stubGlobal(
      'fetch',
      vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
        keys.push(new Headers(init?.headers).get('Idempotency-Key'));
        return Promise.resolve(answers[keys.length - 1]);
      }),
    );

    const refresh = new CallerOperationIntent();
    for (let attempt = 0; attempt < 3; attempt += 1) {
      await expect(
        refreshConnection('connection-1', '"connection:v1"', refresh),
      ).rejects.toThrow();
    }
    expect(keys[1]).toBe(keys[0]);
    expect(keys[2]).not.toBe(keys[1]);
  });
});

// Without a caller assertion, so it is both a valid create and a valid
// replacement.
function connectionWrite(): Omit<ConnectionWrite, 'caller_assertion'> {
  return {
    display_name: 'Billing API',
    enabled: false,
    kind: 'http_api',
    endpoint: {
      base_url: 'https://billing.example.test',
      base_path: '/v1',
    },
    authentication: { type: 'none' },
    tls: {},
    test_profile: {
      method: 'HEAD',
      path: '/ready',
      expected_statuses: [200],
    },
  };
}

function connectionStatus() {
  return {
    state: 'configured',
    reason: 'not_tested',
  };
}

// In the gateway's serialization order, so a projection can be compared byte
// for byte.
function callerAssertion() {
  return {
    signing_key_configured: true,
    kid: 'gw-test-1',
    algorithm: 'rs256',
    issuer: 'https://gateway.example.test',
    audience: 'https://billing.example.test',
    token_type: 'at+jwt',
    header_name: 'x-caller-assertion',
    lifetime_seconds: 60,
    claims: ['roles'],
    bind_request: false,
    bind_approval: false,
  };
}

function connectionDetail() {
  return {
    id: 'connection/one',
    display_name: 'Billing API',
    enabled: false,
    kind: 'http_api',
    source: 'managed',
    read_only: false,
    authentication: 'none',
    endpoint_count: 1,
    sanitized_origin: 'https://billing.example.test',
    capability_count: 0,
    last_test_at: null,
    last_refresh_at: null,
    revisions: {
      connection: 1,
      credential: 1,
      tls: 1,
      discovery: 1,
      status: 1,
    },
    status: connectionStatus(),
    configuration: {
      endpoint: {
        base_url: 'https://billing.example.test',
        base_path: '/v1',
      },
      authentication: { type: 'none' },
      tls: {
        ca_bundle_configured: false,
        client_certificate_configured: false,
        client_private_key_configured: false,
      },
    },
    dependencies: [],
    actions: {
      can_update: true,
      can_bind_secret: false,
      can_manage_secrets: false,
      can_test: true,
      can_refresh: false,
      can_delete: true,
    },
  };
}

function connectionDetailWithCanary(canary: string) {
  const detail = connectionDetail();
  return {
    ...detail,
    authentication: 'oauth2_client_credentials',
    value: canary,
    ciphertext: canary,
    locator: canary,
    private_key_value: canary,
    revisions: {
      ...detail.revisions,
      value: canary,
    },
    status: {
      ...detail.status,
      observed_at: '2026-07-29T12:00:00Z',
      latency_ms: 12,
      catalog_age_secs: 30,
      catalog_entry_count: 3,
      ciphertext: canary,
    },
    configuration: {
      description: 'Billing service',
      endpoint: {
        base_url: 'https://billing.example.test',
        base_path: '/v1',
        value: canary,
      },
      authentication: {
        type: 'oauth2_client_credentials',
        client_id: 'billing-client',
        token_url: 'https://identity.example.test/token',
        scopes: ['billing.read'],
        audience: 'billing-api',
        resource: 'billing',
        client_auth_method: 'client_secret_basic',
        client_secret_configured: true,
        client_secret_id: canary,
        value: canary,
        ciphertext: canary,
        locator: canary,
      },
      additional_headers: [
        {
          header_name: 'cf-access-client-id',
          secret_configured: true,
          secret_id: canary,
          value: canary,
        },
        {
          header_name: 'cf-access-client-secret',
          secret_configured: false,
          secret_id: canary,
          ciphertext: canary,
        },
      ],
      tls: {
        ca_bundle_configured: true,
        client_certificate_configured: true,
        client_private_key_configured: true,
        private_key_value: canary,
        locator: canary,
      },
      timeouts: {
        connect_timeout_ms: 1_000,
        request_timeout_ms: 5_000,
        response_idle_timeout_ms: 2_000,
        value: canary,
      },
      discovery: {
        type: 'managed_openapi',
        path: '/openapi.json',
        use_connection_authentication: true,
        ciphertext: canary,
      },
      test_profile: {
        method: 'HEAD',
        path: '/ready',
        expected_statuses: [200, 204],
        locator: canary,
      },
      private_key_value: canary,
    },
    dependencies: [
      {
        kind: 'proxy_route',
        consumer_id: 'billing-route',
        value: canary,
      },
    ],
    actions: {
      ...detail.actions,
      ciphertext: canary,
    },
    created_at: '2026-07-28T12:00:00Z',
    updated_at: '2026-07-29T12:00:00Z',
  };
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
