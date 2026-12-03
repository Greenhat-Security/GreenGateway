import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import {
  Link,
  MemoryRouter,
  Route,
  Routes,
  useLocation,
} from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ConnectionDetail } from './ConnectionDetail';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('ConnectionDetail', () => {
  it('tests a disabled draft with its exact ETag and renders sanitized stages', async () => {
    const fetchMock = vi.fn(
      (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(String(input), 'http://localhost');
        if (
          url.pathname === '/v1/admin/connections/draft-api' &&
          !init?.method
        ) {
          return Promise.resolve(
            jsonResponse(
              200,
              connectionDetail({
                id: 'draft-api',
                display_name: 'Draft API',
                enabled: false,
                status: { state: 'disabled', reason: 'disabled' },
                actions: {
                  can_update: true,
                  can_bind_secret: false,
                  can_manage_secrets: false,
                  can_test: true,
                  can_refresh: false,
                  can_delete: true,
                },
              }),
              { ETag: '"connection-v7"' },
            ),
          );
        }
        if (
          url.pathname === '/v1/admin/connections/draft-api/test' &&
          init?.method === 'POST'
        ) {
          return Promise.resolve(
            jsonResponse(
              200,
              {
                ok: false,
                state: 'degraded',
                tested_at: '2026-07-29T12:30:00Z',
                latency_ms: 41,
                stages: [
                  { name: 'egress_policy', outcome: 'success' },
                  { name: 'secret_available', outcome: 'not_applicable' },
                  {
                    name: 'authenticated',
                    outcome: 'failure',
                    reason: 'authentication_failed',
                  },
                ],
              },
              { ETag: '"connection-v7"' },
            ),
          );
        }
        return Promise.reject(
          new Error(`unexpected fetch ${init?.method ?? 'GET'} ${url.pathname}`),
        );
      },
    );
    vi.stubGlobal('fetch', fetchMock);

    renderDetail('/connections/draft-api');

    expect(await screen.findByText('Disabled draft')).toBeTruthy();
    expect(
      screen.getByText(/Testing this disabled draft uses its saved settings/),
    ).toBeTruthy();
    fireEvent.click(
      screen.getByRole('button', { name: 'Test connection' }),
    );

    expect(await screen.findByText('Connection test failed')).toBeTruthy();
    expect(screen.getByText('Egress policy')).toBeTruthy();
    expect(screen.getByText('Authentication failed')).toBeTruthy();
    expect(screen.getByText('41 ms')).toBeTruthy();

    const testRequest = fetchMock.mock.calls.find(([input, init]) => {
      const url = new URL(String(input), 'http://localhost');
      return url.pathname.endsWith('/test') && init?.method === 'POST';
    });
    expect(testRequest).toBeTruthy();
    const testInit = testRequest?.[1];
    expect(new Headers(testInit?.headers).get('If-Match')).toBe(
      '"connection-v7"',
    );
    expect(testInit?.body).toBeUndefined();
  });

  it('refreshes inventory and reports bounded added, changed, and removed counts', async () => {
    const fetchMock = detailFetchMock({
      detail: connectionDetail({
        id: 'mcp-tools',
        display_name: 'MCP tools',
        kind: 'mcp_streamable_http',
        actions: {
          can_update: true,
          can_bind_secret: false,
          can_manage_secrets: false,
          can_test: true,
          can_refresh: true,
          can_delete: true,
        },
      }),
      refresh: {
        connection_id: 'mcp-tools',
        catalog_revision: 9,
        status: {
          state: 'healthy',
          reason: 'catalog_refreshed',
        },
        total_count: 20,
        added_count: 4,
        changed_count: 2,
        removed_count: 1,
      },
    });
    vi.stubGlobal('fetch', fetchMock);

    renderDetail('/connections/mcp-tools');
    expect(await screen.findByText('MCP tools')).toBeTruthy();
    fireEvent.click(
      screen.getByRole('button', { name: 'Refresh inventory' }),
    );

    expect(
      await screen.findByText('Capability inventory refreshed'),
    ).toBeTruthy();
    expect(screen.getByText('20 total')).toBeTruthy();
    expect(specValue('Added')).toBe('4');
    expect(specValue('Changed')).toBe('2');
    expect(specValue('Removed')).toBe('1');
    expect(specValue('Catalog revision')).toBe('9');

    const request = fetchMock.mock.calls.find(([input, init]) => {
      const url = new URL(String(input), 'http://localhost');
      return url.pathname.endsWith('/refresh') && init?.method === 'POST';
    });
    expect(new Headers(request?.[1]?.headers).get('If-Match')).toBe(
      '"connection-v1"',
    );
    expect(request?.[1]?.body).toBeUndefined();
  });

  it('a catalog refresh resubmitted after a network error sends the same key', async () => {
    const detailMock = detailFetchMock({
      detail: connectionDetail({
        id: 'mcp-tools',
        display_name: 'MCP tools',
        kind: 'mcp_streamable_http',
        actions: {
          can_update: true,
          can_bind_secret: false,
          can_manage_secrets: false,
          can_test: true,
          can_refresh: true,
          can_delete: true,
        },
      }),
      refresh: {
        connection_id: 'mcp-tools',
        catalog_revision: 9,
        status: { state: 'healthy', reason: 'catalog_refreshed' },
        total_count: 20,
        added_count: 0,
        changed_count: 0,
        removed_count: 0,
      },
    });
    const refreshKeys: Array<string | null> = [];
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      if (url.pathname.endsWith('/refresh') && init?.method === 'POST') {
        refreshKeys.push(new Headers(init.headers).get('Idempotency-Key'));
        if (refreshKeys.length === 1) {
          return Promise.reject(new TypeError('Failed to fetch'));
        }
      }
      return detailMock(input, init);
    });
    vi.stubGlobal('fetch', fetchMock);

    renderDetail('/connections/mcp-tools');
    expect(await screen.findByText('MCP tools')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh inventory' }));
    await waitFor(() => expect(refreshKeys).toHaveLength(1));
    const refresh = screen.getByRole('button', { name: 'Refresh inventory' }) as HTMLButtonElement;
    await waitFor(() => expect(refresh.disabled).toBe(false));
    fireEvent.click(refresh);

    expect(await screen.findByText('Capability inventory refreshed')).toBeTruthy();
    expect(refreshKeys).toHaveLength(2);
    expect(refreshKeys[0]).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(refreshKeys[1]).toBe(refreshKeys[0]);
  });

  it('renders legacy connections as read-only and trusts every server action boolean', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          200,
          connectionDetail({
            id: 'legacy-default-http',
            display_name: 'Legacy default HTTP',
            source: 'legacy_default_http',
            read_only: true,
            configuration: undefined,
            created_at: undefined,
            updated_at: undefined,
            actions: {
              can_update: false,
              can_bind_secret: false,
              can_manage_secrets: false,
              can_test: false,
              can_refresh: false,
              can_delete: false,
            },
          }),
          { ETag: '"collection-etag"' },
        ),
      ),
    );

    renderDetail('/connections/legacy-default-http');

    expect(
      await screen.findByText('Legacy connection - read only'),
    ).toBeTruthy();
    expect(
      screen.getByText(
        'Legacy topology and secret settings are intentionally not exposed.',
      ),
    ).toBeTruthy();
    for (const [buttonName, description] of [
      ['Edit', 'Edit unavailable: Legacy connections are read only'],
      [
        'Test connection',
        'Test connection unavailable: Legacy connections are read only',
      ],
      [
        'Refresh inventory',
        'Refresh inventory unavailable: Legacy connections are read only',
      ],
      ['Delete', 'Delete unavailable: Legacy connections are read only'],
    ]) {
      const button = screen.getByRole('button', {
        name: buttonName,
      }) as HTMLButtonElement;
      expect(button.disabled).toBe(true);
      const blockedReasonId = button.getAttribute('aria-describedby');
      expect(blockedReasonId).toBeTruthy();
      expect(document.getElementById(blockedReasonId!)?.textContent).toBe(
        description,
      );
      expect(button.getAttribute('title')).toBeNull();
    }
  });

  it('does not expose secret locators from safe configuration', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          200,
          connectionDetail({
            authentication: 'header_api_key',
            configuration: {
              description: 'Protected API',
              endpoint: {
                base_url: 'https://api.example',
                base_path: '/v1',
              },
              authentication: {
                type: 'header_api_key',
                header_name: 'x-api-key',
                secret_configured: true,
              },
              additional_headers: [
                {
                  header_name: 'cf-access-client-id',
                  secret_configured: true,
                  secret_id: 'ADDITIONAL_HEADER_SECRET_CANARY',
                },
                {
                  header_name: 'cf-access-client-secret',
                  secret_configured: false,
                },
              ],
              tls: {
                ca_bundle_configured: true,
                client_certificate_configured: false,
                client_private_key_configured: false,
              },
              test_profile: {
                method: 'GET',
                path: '/health',
                expected_statuses: [200],
              },
            },
          }),
          { ETag: '"connection-v1"' },
        ),
      ),
    );

    renderDetail();

    expect(await screen.findByText('x-api-key API key - configured')).toBeTruthy();
    expect(
      screen.getByText(
        'cf-access-client-id - configured; cf-access-client-secret - not configured',
      ),
    ).toBeTruthy();
    expect(screen.getByText('Custom CA').parentElement?.textContent).toContain(
      'Configured',
    );
    expect(
      screen.getByText(
        /Gateway egress host and port allowlists must still permit/,
      ),
    ).toBeTruthy();
    expect(document.body.textContent).not.toContain('secret_id');
    expect(document.body.textContent).not.toContain('ca_bundle_alias');
    expect(document.body.textContent).not.toContain('private_key_id');
    expect(document.body.textContent).not.toContain(
      'ADDITIONAL_HEADER_SECRET_CANARY',
    );
  });

  it('shows a stored caller assertion as configured but not enforced', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          200,
          connectionDetail({
            configuration: {
              endpoint: {
                base_url: 'https://api.example',
                base_path: '/',
              },
              authentication: { type: 'none' },
              caller_assertion: {
                signing_key_configured: true,
                signing_key_id: 'SIGNING_KEY_ALIAS_CANARY',
                kid: 'gw-2026-09',
                algorithm: 'rs256',
                issuer: 'https://gateway.example.test',
                audience: 'https://api.example',
                token_type: 'at+jwt',
                header_name: 'x-caller-assertion',
                lifetime_seconds: 120,
                claims: ['email', 'roles'],
                bind_request: false,
                bind_approval: false,
              },
              tls: {
                ca_bundle_configured: false,
                client_certificate_configured: false,
                client_private_key_configured: false,
              },
            },
          }),
          { ETag: '"connection-v1"' },
        ),
      ),
    );

    renderDetail();

    expect(
      await screen.findByText('Configured - see Caller assertion'),
    ).toBeTruthy();
    const section = screen
      .getByRole('heading', { name: 'Caller assertion' })
      .closest('section');
    expect(section?.textContent).toContain('Caller assertion configured.');
    expect(section?.textContent).toContain('caller_assertion_no_principal');
    expect(section?.textContent).toContain('caller_assertion_not_enforced');
    expect(section?.textContent).toContain(
      'Editing or removing it in the connection editor needs the secrets-write permission',
    );
    expect(specValue('Key ID')).toBe('gw-2026-09');
    expect(specValue('Algorithm')).toBe('RS256');
    expect(specValue('Assertion header')).toBe('x-caller-assertion');
    expect(specValue('Lifetime')).toBe('120 seconds');
    expect(specValue('Claims')).toBe('sub, email, roles');
    expect(specValue('Signing key')).toBe('Configured');
    expect(document.body.textContent).not.toContain(
      'SIGNING_KEY_ALIAS_CANARY',
    );
    // Nothing says the keys are unpublished when the gateway did not.
    expect(screen.queryByText('Keys not published.')).toBeNull();
  });

  it('says why a caller assertion\'s keys are left out of the published key set', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          200,
          connectionDetail({
            configuration: {
              endpoint: {
                base_url: 'https://api.example',
                base_path: '/',
              },
              authentication: { type: 'none' },
              caller_assertion: {
                signing_key_configured: true,
                kid: 'gw-2026-09',
                algorithm: 'es256',
                issuer: 'https://gateway.example.test',
                audience: 'https://api.example',
                token_type: 'at+jwt',
                header_name: 'x-caller-assertion',
                lifetime_seconds: 60,
                bind_request: false,
                bind_approval: false,
                published_keys: [
                  {
                    signing_key_configured: true,
                    kid: 'gw-2026-10',
                    algorithm: 'rs256',
                  },
                ],
                key_problem: {
                  field: 'caller_assertion.signing_key_id',
                  code: 'algorithm_mismatch',
                },
              },
              tls: {
                ca_bundle_configured: false,
                client_certificate_configured: false,
                client_private_key_configured: false,
              },
            },
          }),
          { ETag: '"connection-v1"' },
        ),
      ),
    );

    renderDetail();

    const alert = (await screen.findByText('Keys not published.')).closest(
      '[role="alert"]',
    );
    expect(alert?.textContent).toContain('caller_assertion.signing_key_id');
    expect(alert?.textContent).toContain('algorithm_mismatch');
    expect(alert?.textContent).toContain('other algorithm');
    expect(specValue('Also published')).toBe('gw-2026-10 (RS256, configured)');
  });

  it('shows a delegated issuer token, with its assertion as the subject token', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          200,
          connectionDetail({
            authentication: 'delegated_issuer_token',
            configuration: {
              endpoint: {
                base_url: 'https://mail.example.test',
                base_path: '/v1',
              },
              authentication: {
                type: 'delegated_issuer_token',
                token_exchange_url:
                  'https://issuer.example.test/oauth2/token-exchange',
                client_id: 'greengateway',
                client_secret_id: 'CLIENT_SECRET_ALIAS_CANARY',
                requested_scopes: ['mail.read'],
                audience: 'https://mail.example.test',
                subject_token_source: 'caller_assertion',
                client_secret_configured: true,
              },
              caller_assertion: {
                signing_key_configured: true,
                kid: 'gw-2026-09',
                algorithm: 'es256',
                issuer: 'https://gateway.example.test',
                audience: 'https://issuer.example.test',
                token_type: 'caller-assertion+jwt',
                header_name: 'x-caller-assertion',
                lifetime_seconds: 60,
                bind_request: false,
                bind_approval: false,
              },
              tls: {
                ca_bundle_configured: false,
                client_certificate_configured: false,
                client_private_key_configured: false,
              },
            },
          }),
          { ETag: '"connection-v1"' },
        ),
      ),
    );

    renderDetail();

    expect(
      await screen.findByText('Delegated issuer token - secret configured'),
    ).toBeTruthy();
    const section = screen
      .getByRole('heading', { name: 'Delegated issuer token' })
      .closest('section');
    expect(section?.textContent).toContain('delegated_token_no_principal');
    expect(section?.textContent).toContain('delegated_token_denied');
    expect(section?.textContent).toContain('delegated_token_exchange_failed');
    // A test runs as whoever presses the button, and says so.
    expect(section?.textContent).toContain('Test connection runs as you.');
    expect(section?.textContent).toContain(
      'caller_assertion_key_not_published',
    );
    expect(
      screen.getByText(/exchanges a token for your own account at\s+its issuer/),
    ).toBeTruthy();
    expect(specValue('Token exchange URL')).toBe(
      'https://issuer.example.test/oauth2/token-exchange',
    );
    expect(specValue('Client ID')).toBe('greengateway');
    expect(specValue('Client secret')).toBe('Configured');
    expect(specValue('Requested scopes')).toBe('mail.read');
    expect(specValue('Resource')).toBe('Not set');
    expect(specValue('Revocation URL')).toBe(
      'Not set: a purged token is only dropped',
    );
    expect(specValue('Subject token')).toBe(
      'Caller assertion signed by the gateway',
    );
    const assertion = screen
      .getByRole('heading', { name: 'Caller assertion' })
      .closest('section');
    expect(assertion?.textContent).toContain(
      'Caller assertion configured as the subject token.',
    );
    expect(assertion?.textContent).toContain('never sent to the upstream');
    // The gateway refuses to remove the block from a delegated connection,
    // so the page must not offer that as the way to stop it.
    expect(assertion?.textContent).not.toContain('"caller_assertion": null');
    expect(assertion?.textContent).toContain(
      'cannot be removed while this connection authenticates with a delegated issuer token',
    );
    expect(assertion?.textContent).toContain(
      'To stop this connection, disable it.',
    );
    expect(assertion?.textContent).toContain(
      'change it, or rotate its key, through the admin API',
    );
    expect(document.body.textContent).not.toContain(
      'CLIENT_SECRET_ALIAS_CANARY',
    );
  });

  it('tests a delegated issuer token connection as the administrator and says why it was refused', async () => {
    const delegated = connectionDetail({
      id: 'mail-api',
      authentication: 'delegated_issuer_token',
      configuration: {
        endpoint: { base_url: 'https://mail.example.test', base_path: '/v1' },
        authentication: {
          type: 'delegated_issuer_token',
          token_exchange_url: 'https://issuer.example.test/oauth2/token-exchange',
          client_id: 'greengateway',
          requested_scopes: ['mail.read'],
          subject_token_source: 'caller_assertion',
          client_secret_configured: true,
        },
        caller_assertion: {
          signing_key_configured: true,
          kid: 'gw-2026-09',
          algorithm: 'es256',
          issuer: 'https://gateway.example.test',
          audience: 'https://issuer.example.test',
          token_type: 'caller-assertion+jwt',
          header_name: 'x-caller-assertion',
          lifetime_seconds: 60,
          bind_request: false,
          bind_approval: false,
        },
        tls: {
          ca_bundle_configured: false,
          client_certificate_configured: false,
          client_private_key_configured: false,
        },
        test_profile: {
          method: 'GET',
          path: '/messages',
          expected_statuses: [200],
        },
      },
    });
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      if (url.pathname === '/v1/admin/connections/mail-api' && !init?.method) {
        return Promise.resolve(
          jsonResponse(200, delegated, { ETag: '"connection-v3"' }),
        );
      }
      if (
        url.pathname === '/v1/admin/connections/mail-api/test' &&
        init?.method === 'POST'
      ) {
        return Promise.resolve(
          jsonResponse(
            200,
            {
              ok: false,
              state: 'unavailable',
              tested_at: '2026-10-21T12:30:00Z',
              latency_ms: 18,
              stages: [
                { name: 'egress_policy', outcome: 'success' },
                {
                  name: 'secret_available',
                  outcome: 'failure',
                  reason: 'delegated_token_denied',
                },
              ],
            },
            { ETag: '"connection-v3"' },
          ),
        );
      }
      return Promise.reject(
        new Error(`unexpected fetch ${init?.method ?? 'GET'} ${url.pathname}`),
      );
    });
    vi.stubGlobal('fetch', fetchMock);

    renderDetail('/connections/mail-api');

    expect(
      await screen.findByText(/Testing this connection exchanges a token/),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));

    expect(await screen.findByText('Connection test failed')).toBeTruthy();
    expect(screen.getByText('Delegated token denied')).toBeTruthy();
    expect(screen.getByText(/The issuer refused your account/)).toBeTruthy();
    // The request carries no tester identity: the gateway takes it from the
    // authenticated session, never from the page.
    const testRequest = fetchMock.mock.calls.find(([input, init]) => {
      const url = new URL(String(input), 'http://localhost');
      return url.pathname.endsWith('/test') && init?.method === 'POST';
    });
    expect(testRequest?.[1]?.body).toBeUndefined();
  });

  it('tests a Google domain-wide delegation as the administrator and explains a refusal in Google terms', async () => {
    const delegation = connectionDetail({
      id: 'gmail-api',
      authentication: 'google_domain_wide_delegation',
      configuration: {
        endpoint: {
          base_url: 'https://gmail.googleapis.com',
          base_path: '/gmail/v1',
        },
        authentication: {
          type: 'google_domain_wide_delegation',
          service_account_email:
            'gateway-delegate@example-project.iam.gserviceaccount.com',
          workload_identity_profile: 'gateway-wif',
          scopes: ['https://www.googleapis.com/auth/gmail.readonly'],
          subject_claim: 'email',
          subject_issuers: ['https://idp.example.test'],
        },
        tls: {
          ca_bundle_configured: false,
          client_certificate_configured: false,
          client_private_key_configured: false,
        },
        test_profile: {
          method: 'GET',
          path: '/users/me/profile',
          expected_statuses: [200],
        },
      },
    });
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      if (url.pathname === '/v1/admin/connections/gmail-api' && !init?.method) {
        return Promise.resolve(
          jsonResponse(200, delegation, { ETag: '"connection-v2"' }),
        );
      }
      if (
        url.pathname === '/v1/admin/connections/gmail-api/test' &&
        init?.method === 'POST'
      ) {
        return Promise.resolve(
          jsonResponse(
            200,
            {
              ok: false,
              state: 'unavailable',
              tested_at: '2026-10-22T09:00:00Z',
              latency_ms: 31,
              stages: [
                { name: 'egress_policy', outcome: 'success' },
                {
                  name: 'secret_available',
                  outcome: 'failure',
                  reason: 'delegated_token_denied',
                },
              ],
            },
            { ETag: '"connection-v2"' },
          ),
        );
      }
      return Promise.reject(
        new Error(`unexpected fetch ${init?.method ?? 'GET'} ${url.pathname}`),
      );
    });
    vi.stubGlobal('fetch', fetchMock);

    renderDetail('/connections/gmail-api');

    expect(
      await screen.findByText(/has Google mint a token for your own/),
    ).toBeTruthy();
    expect(screen.queryByText(/exchanges a token for your own account/)).toBeNull();
    // Every setting is shown, since none is a secret.
    const settings = screen
      .getByRole('heading', { name: 'Google domain-wide delegation' })
      .closest('section');
    expect(settings?.textContent).toContain(
      'gateway-delegate@example-project.iam.gserviceaccount.com',
    );
    expect(settings?.textContent).toContain('Workload identity profilegateway-wif');
    expect(settings?.textContent).toContain(
      'Scopeshttps://www.googleapis.com/auth/gmail.readonly',
    );
    expect(settings?.textContent).toContain('Subject claimemail');
    expect(settings?.textContent).toContain(
      'Subject issuershttps://idp.example.test',
    );
    expect(settings?.textContent).toContain(
      'Each caller reaches Google as themselves.',
    );
    expect(settings?.textContent).toContain('connection.google_delegation_token');
    fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));

    expect(await screen.findByText('Connection test failed')).toBeTruthy();
    expect(screen.getByText('Delegated token denied')).toBeTruthy();
    expect(
      screen.getByText(/Google refused a token for your account/),
    ).toBeTruthy();
    expect(screen.queryByText(/The issuer refused your account/)).toBeNull();
    const testRequest = fetchMock.mock.calls.find(([input, init]) => {
      const url = new URL(String(input), 'http://localhost');
      return url.pathname.endsWith('/test') && init?.method === 'POST';
    });
    expect(testRequest?.[1]?.body).toBeUndefined();
  });

  it('says a disabled delegated issuer token connection is tested only once enabled', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          200,
          connectionDetail({
            enabled: false,
            authentication: 'delegated_issuer_token',
            status: { state: 'disabled', reason: 'disabled' },
            configuration: {
              endpoint: { base_url: 'https://mail.example.test', base_path: '/v1' },
              authentication: {
                type: 'delegated_issuer_token',
                token_exchange_url:
                  'https://issuer.example.test/oauth2/token-exchange',
                client_id: 'greengateway',
                requested_scopes: [],
                subject_token_source: 'caller_assertion',
                client_secret_configured: false,
              },
              tls: {
                ca_bundle_configured: false,
                client_certificate_configured: false,
                client_private_key_configured: false,
              },
            },
          }),
          { ETag: '"connection-v1"' },
        ),
      ),
    );

    renderDetail();

    expect(await screen.findByText('Disabled draft')).toBeTruthy();
    expect(
      screen.getByText(/can be tested only once it is enabled/),
    ).toBeTruthy();
    expect(
      screen.queryByText(/You can safely test the saved settings/),
    ).toBeNull();
  });

  it('stops on an ETag conflict and reloads before allowing another operation', async () => {
    let getCount = 0;
    const fetchMock = vi.fn(
      (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(String(input), 'http://localhost');
        if (
          url.pathname === '/v1/admin/connections/example-api' &&
          !init?.method
        ) {
          getCount += 1;
          return Promise.resolve(
            jsonResponse(200, connectionDetail(), {
              ETag: getCount === 1 ? '"connection-v1"' : '"connection-v2"',
            }),
          );
        }
        if (
          url.pathname.endsWith('/test') &&
          init?.method === 'POST'
        ) {
          return Promise.resolve(
            jsonResponse(
              412,
              {
                error: 'connection changed',
                code: 'precondition_failed',
              },
              { ETag: '"connection-v2"' },
            ),
          );
        }
        return Promise.reject(new Error(`unexpected fetch ${url.pathname}`));
      },
    );
    vi.stubGlobal('fetch', fetchMock);

    renderDetail();
    expect(await screen.findByText('Example API')).toBeTruthy();
    fireEvent.click(
      screen.getByRole('button', { name: 'Test connection' }),
    );

    expect(await screen.findByText('Connection changed')).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    fireEvent.click(
      screen.getByRole('button', { name: 'Reload current version' }),
    );
    await waitFor(() => expect(getCount).toBe(2));

    const testRequest = fetchMock.mock.calls.find(
      ([, init]) => init?.method === 'POST',
    );
    expect(new Headers(testRequest?.[1]?.headers).get('If-Match')).toBe(
      '"connection-v1"',
    );
  });

  it('locks every mutation after an ambiguous successful response until an explicit reload', async () => {
    let getCount = 0;
    const fetchMock = vi.fn(
      (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(String(input), 'http://localhost');
        if (
          url.pathname === '/v1/admin/connections/example-api' &&
          !init?.method
        ) {
          getCount += 1;
          return Promise.resolve(
            jsonResponse(200, connectionDetail(), {
              ETag:
                getCount === 1
                  ? '"connection-v1"'
                  : '"connection-v2"',
            }),
          );
        }
        if (url.pathname.endsWith('/test') && init?.method === 'POST') {
          return Promise.resolve(
            jsonResponse(200, {
              ok: true,
              state: 'healthy',
              tested_at: '2026-07-29T13:00:00Z',
              latency_ms: 5,
              stages: [
                { name: 'egress_policy', outcome: 'success' },
              ],
            }),
          );
        }
        if (
          url.pathname === '/v1/admin/connections/example-api' &&
          init?.method === 'DELETE'
        ) {
          return Promise.resolve(
            jsonResponse(200, {
              deleted_connection_id: 'different-connection',
            }),
          );
        }
        return Promise.reject(new Error(`unexpected fetch ${url.pathname}`));
      },
    );
    vi.stubGlobal('fetch', fetchMock);

    renderDetail();
    expect(await screen.findByText('Example API')).toBeTruthy();
    fireEvent.click(
      screen.getByRole('button', { name: 'Test connection' }),
    );

    expect(
      await screen.findByText('Connection version unknown'),
    ).toBeTruthy();
    expect(
      (
        screen.getByRole('button', {
          name: 'Test connection',
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    fireEvent.click(
      screen.getByRole('button', { name: 'Reload current version' }),
    );
    await waitFor(() => expect(getCount).toBe(2));
    expect(
      (
        screen.getByRole('button', {
          name: 'Test connection',
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(false);

    fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    fireEvent.click(
      screen.getByRole('button', {
        name: 'Confirm delete Example API',
      }),
    );
    expect(
      await screen.findByText('Connection version unknown'),
    ).toBeTruthy();
    expect(screen.getByTestId('location').textContent).toBe(
      '/connections/example-api',
    );
    expect(
      (
        screen.getByRole('button', {
          name: 'Delete',
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
    expect(
      screen.queryByRole('button', {
        name: 'Confirm delete Example API',
      }),
    ).toBeNull();
  });

  it.each([
    {
      status: 409,
      error: 'connection has active dependencies',
      heading: 'Connection operation blocked',
    },
    {
      status: 428,
      error: 'if-match is required',
      heading: 'Connection version required',
    },
  ])(
    'distinguishes a $status mutation response from a stale ETag',
    async ({ status, error, heading }) => {
      const fetchMock = vi.fn(
        (input: RequestInfo | URL, init?: RequestInit) => {
          const url = new URL(String(input), 'http://localhost');
          if (
            url.pathname === '/v1/admin/connections/example-api' &&
            !init?.method
          ) {
            return Promise.resolve(
              jsonResponse(200, connectionDetail(), {
                ETag: '"connection-v1"',
              }),
            );
          }
          if (url.pathname.endsWith('/test') && init?.method === 'POST') {
            return Promise.resolve(
              jsonResponse(status, { error }, { ETag: '"connection-v1"' }),
            );
          }
          return Promise.reject(new Error(`unexpected fetch ${url.pathname}`));
        },
      );
      vi.stubGlobal('fetch', fetchMock);

      renderDetail();
      expect(await screen.findByText('Example API')).toBeTruthy();
      fireEvent.click(
        screen.getByRole('button', { name: 'Test connection' }),
      );

      expect(await screen.findByText(heading)).toBeTruthy();
      if (status === 409) {
        expect(screen.getByText(error)).toBeTruthy();
      }
      expect(screen.queryByText('Connection changed')).toBeNull();
    },
  );

  it('aborts an in-flight mutation and clears its result when the route ID changes', async () => {
    let resolveOldTest!: (response: Response | PromiseLike<Response>) => void;
    const oldTest = new Promise<Response>((resolve) => {
      resolveOldTest = resolve;
    });
    const fetchMock = vi.fn(
      (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(String(input), 'http://localhost');
        if (
          url.pathname === '/v1/admin/connections/first-api' &&
          !init?.method
        ) {
          return Promise.resolve(
            jsonResponse(
              200,
              connectionDetail({
                id: 'first-api',
                display_name: 'First API',
              }),
              { ETag: '"first-v1"' },
            ),
          );
        }
        if (
          url.pathname === '/v1/admin/connections/second-api' &&
          !init?.method
        ) {
          return Promise.resolve(
            jsonResponse(
              200,
              connectionDetail({
                id: 'second-api',
                display_name: 'Second API',
              }),
              { ETag: '"second-v1"' },
            ),
          );
        }
        if (
          url.pathname === '/v1/admin/connections/first-api/test' &&
          init?.method === 'POST'
        ) {
          return oldTest;
        }
        return Promise.reject(new Error(`unexpected fetch ${url.pathname}`));
      },
    );
    vi.stubGlobal('fetch', fetchMock);

    render(
      <MemoryRouter initialEntries={['/connections/first-api']}>
        <Routes>
          <Route path="/connections/:id" element={<ConnectionDetail />} />
        </Routes>
        <LinkToSecondConnection />
      </MemoryRouter>,
    );

    expect(await screen.findByText('First API')).toBeTruthy();
    fireEvent.click(
      screen.getByRole('button', { name: 'Test connection' }),
    );
    fireEvent.click(screen.getByRole('link', { name: 'Open second API' }));
    expect(await screen.findByText('Second API')).toBeTruthy();

    resolveOldTest(
      jsonResponse(
        200,
        {
          ok: true,
          state: 'healthy',
          tested_at: '2026-07-29T13:00:00Z',
          latency_ms: 5,
          stages: [{ name: 'egress_policy', outcome: 'success' }],
        },
        { ETag: '"first-v2"' },
      ),
    );

    await waitFor(() => {
      expect(screen.queryByText('Connection test passed')).toBeNull();
      expect(screen.getByText('Second API')).toBeTruthy();
    });
  });

  it('clears a prior test result when a refresh starts', async () => {
    const fetchMock = vi.fn(
      (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(String(input), 'http://localhost');
        if (
          url.pathname === '/v1/admin/connections/example-api' &&
          !init?.method
        ) {
          return Promise.resolve(
            jsonResponse(
              200,
              connectionDetail({
                actions: {
                  can_update: true,
                  can_bind_secret: false,
                  can_manage_secrets: false,
                  can_test: true,
                  can_refresh: true,
                  can_delete: true,
                },
              }),
              { ETag: '"connection-v1"' },
            ),
          );
        }
        if (url.pathname.endsWith('/test') && init?.method === 'POST') {
          return Promise.resolve(
            jsonResponse(
              200,
              {
                ok: true,
                state: 'healthy',
                tested_at: '2026-07-29T13:00:00Z',
                latency_ms: 5,
                stages: [{ name: 'egress_policy', outcome: 'success' }],
              },
              { ETag: '"connection-v1"' },
            ),
          );
        }
        if (url.pathname.endsWith('/refresh') && init?.method === 'POST') {
          return Promise.resolve(
            jsonResponse(
              200,
              {
                connection_id: 'example-api',
                catalog_revision: 2,
                status: {
                  state: 'healthy',
                  reason: 'catalog_refreshed',
                },
                total_count: 3,
                added_count: 1,
                changed_count: 0,
                removed_count: 0,
              },
              { ETag: '"connection-v1"' },
            ),
          );
        }
        return Promise.reject(new Error(`unexpected fetch ${url.pathname}`));
      },
    );
    vi.stubGlobal('fetch', fetchMock);

    renderDetail();
    expect(await screen.findByText('Example API')).toBeTruthy();
    fireEvent.click(
      screen.getByRole('button', { name: 'Test connection' }),
    );
    expect(await screen.findByText('Connection test passed')).toBeTruthy();

    fireEvent.click(
      screen.getByRole('button', { name: 'Refresh inventory' }),
    );
    expect(
      await screen.findByText('Capability inventory refreshed'),
    ).toBeTruthy();
    expect(screen.queryByText('Connection test passed')).toBeNull();
  });

  it('confirms deletion and returns to the list only after success', async () => {
    const fetchMock = detailFetchMock({
      detail: connectionDetail({
        actions: {
          can_update: true,
          can_bind_secret: false,
          can_manage_secrets: false,
          can_test: true,
          can_refresh: false,
          can_delete: true,
        },
      }),
      deleted: true,
    });
    vi.stubGlobal('fetch', fetchMock);

    renderDetail();
    expect(await screen.findByText('Example API')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    fireEvent.click(
      screen.getByRole('button', { name: 'Confirm delete Example API' }),
    );

    await waitFor(() =>
      expect(screen.getByTestId('location').textContent).toBe('/connections'),
    );
    const request = fetchMock.mock.calls.find(
      ([, init]) => init?.method === 'DELETE',
    );
    expect(new Headers(request?.[1]?.headers).get('If-Match')).toBe(
      '"connection-v1"',
    );
    // A withdrawal stays unkeyed.
    expect(new Headers(request?.[1]?.headers).get('Idempotency-Key')).toBeNull();
  });

  it('moves focus into delete confirmation and restores it on Escape or Cancel', async () => {
    vi.stubGlobal(
      'fetch',
      detailFetchMock({
        detail: connectionDetail(),
      }),
    );

    renderDetail();
    expect(await screen.findByText('Example API')).toBeTruthy();

    const deleteButton = screen.getByRole('button', { name: 'Delete' });
    deleteButton.focus();
    fireEvent.click(deleteButton);

    const confirmButton = screen.getByRole('button', {
      name: 'Confirm delete Example API',
    });
    await waitFor(() => expect(document.activeElement).toBe(confirmButton));

    fireEvent.keyDown(confirmButton, { key: 'Escape' });
    const restoredAfterEscape = screen.getByRole('button', {
      name: 'Delete',
    });
    await waitFor(() =>
      expect(document.activeElement).toBe(restoredAfterEscape),
    );

    fireEvent.click(restoredAfterEscape);
    const cancelButton = screen.getByRole('button', { name: 'Cancel' });
    await waitFor(() =>
      expect(document.activeElement).toBe(
        screen.getByRole('button', {
          name: 'Confirm delete Example API',
        }),
      ),
    );

    fireEvent.click(cancelButton);
    await waitFor(() =>
      expect(document.activeElement).toBe(
        screen.getByRole('button', { name: 'Delete' }),
      ),
    );
  });

  it.each([
    { status: 401, heading: 'Bearer token required' },
    { status: 403, heading: 'Connection permission required' },
    { status: 404, heading: 'Connection not found' },
    { status: 503, heading: 'Connection service unavailable' },
  ])(
    'renders a distinct $status detail error',
    async ({ status, heading }) => {
      vi.stubGlobal(
        'fetch',
        vi.fn().mockResolvedValue(
          jsonResponse(status, { error: `request failed with ${status}` }),
        ),
      );

      renderDetail();
      expect(await screen.findByText(heading)).toBeTruthy();
    },
  );
});

function renderDetail(path = '/connections/example-api') {
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/connections/:id" element={<ConnectionDetail />} />
      </Routes>
      <LocationProbe />
    </MemoryRouter>,
  );
}

function LocationProbe() {
  const location = useLocation();
  return (
    <div data-testid="location">
      {location.pathname}
      {location.search}
    </div>
  );
}

function LinkToSecondConnection() {
  return <Link to="/connections/second-api">Open second API</Link>;
}

function detailFetchMock({
  detail,
  refresh,
  deleted = false,
}: {
  detail: Record<string, unknown>;
  refresh?: Record<string, unknown>;
  deleted?: boolean;
}) {
  return vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), 'http://localhost');
    if (
      url.pathname === `/v1/admin/connections/${String(detail.id)}` &&
      !init?.method
    ) {
      return Promise.resolve(
        jsonResponse(200, detail, { ETag: '"connection-v1"' }),
      );
    }
    if (url.pathname.endsWith('/refresh') && init?.method === 'POST') {
      return Promise.resolve(
        jsonResponse(200, refresh ?? {}, { ETag: '"connection-v1"' }),
      );
    }
    if (
      url.pathname === `/v1/admin/connections/${String(detail.id)}` &&
      init?.method === 'DELETE' &&
      deleted
    ) {
      return Promise.resolve(
        jsonResponse(200, { deleted_connection_id: detail.id }),
      );
    }
    return Promise.reject(
      new Error(`unexpected fetch ${init?.method ?? 'GET'} ${url.pathname}`),
    );
  });
}

function jsonResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...headers,
    },
  });
}

function connectionDetail(overrides: Record<string, unknown> = {}) {
  return {
    id: 'example-api',
    display_name: 'Example API',
    enabled: true,
    kind: 'http_api',
    source: 'managed',
    read_only: false,
    sanitized_origin: 'https://api.example',
    authentication: 'none',
    endpoint_count: 1,
    capability_count: 0,
    last_test_at: undefined,
    last_refresh_at: undefined,
    revisions: {
      connection: 1,
      credential: 0,
      tls: 0,
      discovery: 0,
      status: 0,
    },
    status: {
      state: 'configured',
      reason: 'not_tested',
    },
    configuration: {
      endpoint: {
        base_url: 'https://api.example',
        base_path: '/',
      },
      authentication: { type: 'none' },
      tls: {
        ca_bundle_configured: false,
        client_certificate_configured: false,
        client_private_key_configured: false,
      },
      test_profile: {
        method: 'GET',
        path: '/health',
        expected_statuses: [200],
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
    created_at: '2026-07-29T10:00:00Z',
    updated_at: '2026-07-29T11:00:00Z',
    ...overrides,
  };
}

function specValue(label: string): string | null | undefined {
  return screen.getByText(label).parentElement?.querySelector('dd')?.textContent;
}
