import { describe, expect, it } from 'vitest';

import { hasServiceToken, principalFilterFor, tokenNameOf } from './tokenNames';

const names = new Map([['token_abc', 'Billing export']]);

describe('token names in logs', () => {
  it('names a service token principal and leaves every other caller alone', () => {
    expect(tokenNameOf('service-token:token_abc', names)).toBe('Billing export');
    expect(tokenNameOf('service-token:token_other', names)).toBeNull();
    expect(tokenNameOf('alice', names)).toBeNull();
    expect(tokenNameOf(null, names)).toBeNull();
  });

  it('turns a typed token name into the principal the log stores', () => {
    expect(principalFilterFor(' billing EXPORT ', names)).toBe('service-token:token_abc');
    expect(principalFilterFor('alice', names)).toBe('alice');
    expect(principalFilterFor('', names)).toBe('');
  });

  it('knows when a list of callers holds a service token', () => {
    expect(hasServiceToken(['alice', null, 'service-token:token_abc'])).toBe(true);
    expect(hasServiceToken(['alice', undefined])).toBe(false);
  });
});
