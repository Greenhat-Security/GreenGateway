/**
 * The spelling of a rule path the gateway matches request paths against.
 *
 * On a route that allows encoded paths the gateway reduces a request path to
 * one spelling before any rule sees it: a space and every non-ASCII character
 * stay escaped as upper-case `%XX`, and an escaped `@ : + , =` is decoded. A
 * rule path is compared with that spelling as written, so a rule written any
 * other way is accepted and never matches. This mirrors
 * `gateway_config::encoded_path::canonical_encoded_path` for the text of a rule.
 */
export type PathSpelling =
  /** Written another way: `canonical` is the spelling that matches. */
  | { kind: 'respell'; canonical: string }
  /** Holds an escape no request path can carry, so nothing matches it. */
  | { kind: 'never'; escape: string };

const DECODED = new Set(['@', ':', '+', ',', '=']);
const encoder = new TextEncoder();
const hex = (byte: number) => `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;

/** Null when `pattern` is already in the spelling the gateway matches. */
export function pathSpelling(pattern: string): PathSpelling | null {
  if (!/[% ]|[^\x00-\x7f]/.test(pattern)) return null;
  let canonical = '';
  let index = 0;
  while (index < pattern.length) {
    const character = pattern[index];
    if (character === '%') {
      const escape = pattern.slice(index, index + 3);
      if (!/^%[0-9A-Fa-f]{2}$/.test(escape)) return { kind: 'never', escape };
      const byte = Number.parseInt(escape.slice(1), 16);
      const decoded = String.fromCharCode(byte);
      if (DECODED.has(decoded)) canonical += decoded;
      else if (byte === 0x20 || byte >= 0x80) canonical += hex(byte);
      else return { kind: 'never', escape };
      index += 3;
      continue;
    }
    const point = pattern.codePointAt(index) ?? 0;
    const text = String.fromCodePoint(point);
    if (character === ' ' || point > 0x7f) {
      for (const byte of encoder.encode(text)) canonical += hex(byte);
    } else {
      canonical += text;
    }
    index += text.length;
  }
  return canonical === pattern ? null : { kind: 'respell', canonical };
}
