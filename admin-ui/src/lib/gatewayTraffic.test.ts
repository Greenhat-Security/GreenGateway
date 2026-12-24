import { describe, expect, it } from 'vitest';

import { isGatewayEndpoint, isGatewayPath, withoutRoutineGatewayEvents } from './gatewayTraffic';

const event = (event_type: string, request_id: string, payload: Record<string, unknown> = {}) =>
  ({ event_type, request_id, payload });
const observed = (request_id: string, method: string, path: string, status: number) =>
  event('http.request_observed', request_id, { method, path, status });

describe('the gateway’s own traffic', () => {
  it('knows its own paths and not look-alikes', () => {
    for (const path of ['/admin', '/admin/', '/v1/admin/policy', '/v1/admin/{param}', '/version']) {
      expect(isGatewayPath(path)).toBe(true);
    }
    for (const path of ['/administrators', '/v1/administer', '/api/admin/export', '/favicon.ico']) {
      expect(isGatewayPath(path)).toBe(false);
    }
  });

  it('never calls a proxied endpoint its own', () => {
    expect(isGatewayEndpoint({ endpoint_template: '/version', routing_contexts: [{ upstream_origin: null }] })).toBe(true);
    expect(isGatewayEndpoint({ endpoint_template: '/version', routing_contexts: [{ upstream_origin: 'https://api.test' }] })).toBe(false);
  });

  it('drops only the routine events of successful reads', () => {
    const events = [
      event('auth.success', 'read'), event('authz.allowed', 'read'), observed('read', 'GET', '/v1/admin/status', 200),
      event('auth.failure', 'refused'), observed('refused', 'GET', '/v1/admin/status', 401),
      event('auth.success', 'write'), observed('write', 'PUT', '/v1/admin/policy', 200),
      event('policy.updated', 'read'),
      event('auth.success', 'no-outcome'),
      observed('proxied', 'GET', '/api/orders', 200),
    ];
    expect(withoutRoutineGatewayEvents(events).map((kept) => `${kept.request_id} ${kept.event_type}`)).toEqual([
      'refused auth.failure', 'refused http.request_observed',
      'write auth.success', 'write http.request_observed',
      'read policy.updated',
      'no-outcome auth.success',
      'proxied http.request_observed',
    ]);
  });

  it('hides nothing under a request ID that another request reused', () => {
    const events = [
      observed('reused', 'GET', '/v1/admin/status', 200),
      observed('reused', 'DELETE', '/api/orders/1', 500),
      event('authz.allowed', 'also', { method: 'DELETE', path: '/api/orders/1' }),
      observed('also', 'GET', '/version', 200),
    ];
    expect(withoutRoutineGatewayEvents(events)).toEqual(events);
  });
});
