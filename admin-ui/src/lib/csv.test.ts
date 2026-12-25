import { describe, expect, it } from 'vitest';

import { toCsv, withExportTime } from './csv';

describe('csv', () => {
  it('quotes what needs it and disarms a formula', () => {
    expect(toCsv([['a', 'b,c'], ['=cmd()', 'say "hi"']])).toBe(
      'a,"b,c"\r\n\'=cmd(),"say ""hi"""\r\n',
    );
  });

  it('adds when the file was made as a last column', () => {
    const rows = withExportTime([['name'], ['x']], new Date('2026-12-25T10:00:00Z'));
    expect(rows).toEqual([['name', 'exported_at'], ['x', '2026-12-25T10:00:00.000Z']]);
  });
});
