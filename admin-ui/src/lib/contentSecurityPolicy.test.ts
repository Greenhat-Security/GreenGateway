import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * The gateway serves the admin UI under a strict Content-Security-Policy
 * (`gateway/src/app_state.rs`, `ADMIN_UI_CONTENT_SECURITY_POLICY`): scripts
 * only from the gateway itself, no inline script and no string evaluation
 * (issue #243). The UI renders server strings as text. This keeps the source
 * free of the sinks that would need a looser policy or render raw HTML. The
 * gateway tests in `routing_app_tests.rs` pin the exact policy and scan the
 * built HTML; this file checks the source and the HTML entry point.
 */
const FORBIDDEN = [
  /dangerouslySetInnerHTML/,
  /\.innerHTML\b/,
  /\.outerHTML\b/,
  /insertAdjacentHTML/,
  /document\s*\.\s*write/,
  /\beval\s*\(/,
  /new\s+Function\s*\(/,
  /javascript:/,
  /srcdoc/,
];

function sourceFiles(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) return sourceFiles(path);
    if (!/\.(ts|tsx)$/.test(entry.name) || /\.test\.(ts|tsx)$/.test(entry.name)) return [];
    return [path];
  });
}

describe('content security policy', () => {
  it('no admin UI source writes raw HTML or evaluates strings', () => {
    // Resolved from the vitest root (`admin-ui`), as other source checks do.
    const files = sourceFiles(resolve(process.cwd(), 'src'));
    expect(files.length).toBeGreaterThan(20);
    const offenders = files.filter((file) => {
      const text = readFileSync(file, 'utf8');
      return FORBIDDEN.some((pattern) => pattern.test(text));
    });
    expect(offenders).toEqual([]);
  });

  it('the gateway sends the admin UI a strict script policy', () => {
    const index = readFileSync(resolve(process.cwd(), 'index.html'), 'utf8');
    const scripts = index.match(/<script\b[^>]*>[\s\S]*?<\/script>/gi) ?? [];
    expect(index.match(/<script\b/gi)?.length).toBe(1);
    expect(scripts).toEqual(['<script type="module" src="/src/main.tsx"></script>']);

    const appState = readFileSync(resolve(process.cwd(), '../gateway/src/app_state.rs'), 'utf8');
    const declaration = appState.match(
      /pub\(super\) const ADMIN_UI_CONTENT_SECURITY_POLICY: &str = "([^"]+)";/,
    );
    expect(declaration).not.toBeNull();
    const policy = declaration?.[1] ?? '';
    const directives = policy.split('; ');
    expect(directives).toContain("script-src 'self'");
    expect(policy).not.toContain('unsafe-');
    expect(policy).not.toContain('*');
  });
});
