import { describe, expect, it } from 'vitest';

import { pathSpelling } from './pathSpelling';

describe('pathSpelling', () => {
  it('says nothing about a path in the spelling the gateway matches', () => {
    for (const path of ['/files/**', '/users/{id}', '/files/My%20Report', '/files/caf%C3%A9', '/users/ada@example.com']) {
      expect(pathSpelling(path)).toBeNull();
    }
  });

  it('gives the matching spelling of a path written another way', () => {
    expect(pathSpelling('/files/th%c3%a9')).toEqual({ kind: 'respell', canonical: '/files/th%C3%A9' });
    expect(pathSpelling('/files/ada%40example.com')).toEqual({ kind: 'respell', canonical: '/files/ada@example.com' });
    expect(pathSpelling('/files/menü')).toEqual({ kind: 'respell', canonical: '/files/men%C3%BC' });
    expect(pathSpelling('/files/raw space')).toEqual({ kind: 'respell', canonical: '/files/raw%20space' });
    expect(pathSpelling('/files/😀')).toEqual({ kind: 'respell', canonical: '/files/%F0%9F%98%80' });
  });

  it('names an escape no request path can carry', () => {
    expect(pathSpelling('/files/a%2Fb')).toEqual({ kind: 'never', escape: '%2F' });
    expect(pathSpelling('/files/a%2520b')).toEqual({ kind: 'never', escape: '%25' });
    expect(pathSpelling('/files/50%')).toEqual({ kind: 'never', escape: '%' });
  });
});
