import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router-dom';

import type { GatewayStatus } from '../lib/status';
import { StatusPage } from './StatusPage';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('StatusPage', () => {
  it('renders gateway status and active config summary fields', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(200, gatewayStatus()));
    vi.stubGlobal('fetch', fetchMock);

    renderStatusPage();

    expect(await screen.findByText('0.1.0')).toBeTruthy();
    expect(screen.getByText('2h 3m')).toBeTruthy();
    expect(screen.getByText('127.0.0.1:8080')).toBeTruthy();
    expect(screen.getByText('status-policy')).toBeTruthy();
    expect(screen.getByText('17.5 req/s, burst 31')).toBeTruthy();
    expect(screen.getByText('4.25 req/s, burst 9')).toBeTruthy();
    expect(screen.getByText('2 configured')).toBeTruthy();
    expect(screen.getByText('https://example.test')).toBeTruthy();
    expect(screen.getByText('https://ops.example.test')).toBeTruthy();
    expect(screen.getByText('3')).toBeTruthy();
    expect(screen.getByText('NAT64 prefixes')).toBeTruthy();
    expect(screen.getByText('Deny non-global IPs')).toBeTruthy();

    expect(fetchMock.mock.calls[0]?.[0]).toBe('/v1/admin/status');
    expect(new Headers(fetchMock.mock.calls[0]?.[1]?.headers).get('Accept')).toBe(
      'application/json',
    );
  });

  it.each([
    {
      status: 401,
      body: { error: 'unauthorized' },
      text: 'Bearer token required',
    },
    {
      status: 403,
      body: { error: 'forbidden' },
      text: 'Admin role required',
    },
  ])('renders a distinct $status error state', async ({ status, body, text }) => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(status, body)));

    renderStatusPage();

    expect(await screen.findByText(text)).toBeTruthy();
  });

  it('shows who must approve a policy change and how long audit events are kept', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          200,
          gatewayStatus({
            governance: {
              policy_approval_required: true,
              audit_retention_days: 90,
              audit_tamper_evident: false,
            },
          }),
        ),
      ),
    );

    renderStatusPage();

    expect(await screen.findByText('Need a second person’s approval')).toBeTruthy();
    expect(screen.getByText('90 days')).toBeTruthy();
    expect(screen.getByText('Tamper-evident audit log')).toBeTruthy();
  });

  it('says a pool with no health check is not checked, without counts', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          200,
          gatewayStatus({
            upstream: {
              ready: true,
              pools: [
                {
                  pool_id: 'legacy',
                  required_for_readiness: false,
                  minimum_healthy: 0,
                  eligible_endpoints: 1,
                  total_endpoints: 1,
                  ready: true,
                  health_checked: false,
                  endpoints: [
                    { endpoint_id: 'legacy-a', state: 'healthy', last_checked: null, last_failure_category: null },
                  ],
                },
              ],
            },
          }),
        ),
      ),
    );

    renderStatusPage();

    expect(await screen.findByText('Upstream pool legacy')).toBeTruthy();
    expect(screen.getByText('Not checked')).toBeTruthy();
    expect(screen.queryByText(/1 of 1/)).toBeNull();
  });

  it('shows each upstream pool and how many of its endpoints take traffic', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse(
          200,
          gatewayStatus({
            upstream: {
              ready: true,
              pools: [
                {
                  pool_id: 'orders',
                  required_for_readiness: false,
                  minimum_healthy: 0,
                  eligible_endpoints: 1,
                  total_endpoints: 2,
                  ready: true,
                  endpoints: [
                    { endpoint_id: 'orders-a', state: 'healthy', last_checked: null, last_failure_category: null },
                    { endpoint_id: 'orders-b', state: 'unhealthy', last_checked: null, last_failure_category: 'connect' },
                  ],
                },
              ],
            },
          }),
        ),
      ),
    );

    renderStatusPage();

    expect(await screen.findByText('Upstream pool orders')).toBeTruthy();
    expect(screen.getByText('1 of 2 (1 down)')).toBeTruthy();
    expect(screen.getByText('Unhealthy, last failure: connect')).toBeTruthy();
    expect(screen.getByText('No: the gateway reports ready whatever this pool does')).toBeTruthy();
  });
});

function renderStatusPage() {
  render(
    <MemoryRouter>
      <StatusPage />
    </MemoryRouter>,
  );
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
    },
  });
}

function gatewayStatus(overrides: Partial<GatewayStatus> = {}): GatewayStatus {
  return {
    version: '0.1.0',
    uptime_seconds: 7384,
    listen_addr: '127.0.0.1:8080',
    auth_enabled: true,
    rbac: {
      policy_loaded: true,
      policy_id: 'status-policy',
    },
    audit_sinks: {
      stdout: true,
      file: false,
      sqlite: true,
      broadcast: true,
    },
    rate_limits: {
      read: {
        requests_per_second: 17.5,
        burst: 31,
      },
      write: {
        requests_per_second: 4.25,
        burst: 9,
      },
    },
    cors_allow_origins: [
      'https://example.test',
      'https://ops.example.test',
    ],
    trust_proxy_headers: false,
    csrf_enabled: true,
    egress: {
      allowed_hosts_count: 3,
      nat64_prefixes_count: 2,
      deny_private_ips: true,
    },
    ...overrides,
  };
}
