import { afterEach, expect, it, vi } from 'vitest';
// We must use the deprecated `url.parse` to accurately simulate the legacy FastBoot environment
// where the global `URL` is often shadowed by Node's `url` module.
// eslint-disable-next-line n/no-deprecated-api
import { parse } from 'node:url';

const originalURL = globalThis.URL;

afterEach(() => {
  globalThis.URL = originalURL;
});

function element(tagName) {
  return { tagName };
}

async function importSanitizer() {
  vi.resetModules();
  return import('../../packages/@glimmer/runtime/lib/dom/sanitized-values.ts');
}

it('sanitizes dangerous URL protocols containing embedded TAB, LF, or CR', async () => {
  let { sanitizeAttributeValue } = await importSanitizer();

  // Test with embedded newline (LF)
  expect(sanitizeAttributeValue(element('a'), 'href', 'java\nscript:alert(1)')).toBe(
    'unsafe:java\nscript:alert(1)'
  );

  // Test with embedded tab (TAB)
  expect(sanitizeAttributeValue(element('a'), 'href', 'java\tscript:alert(1)')).toBe(
    'unsafe:java\tscript:alert(1)'
  );

  // Test with embedded carriage return (CR)
  expect(sanitizeAttributeValue(element('a'), 'href', 'java\rscript:alert(1)')).toBe(
    'unsafe:java\rscript:alert(1)'
  );
});

it('sanitizes dangerous protocols in legacy FastBoot environments (url.parse)', async () => {
  let { sanitizeAttributeValue } = await importSanitizer();

  // Simulate FastBoot shadowing global URL with Node's url.parse
  globalThis.URL = { parse };

  expect(sanitizeAttributeValue(element('a'), 'href', 'java\nscript:alert(1)')).toBe(
    'unsafe:java\nscript:alert(1)'
  );
  expect(sanitizeAttributeValue(element('a'), 'href', 'java\tscript:alert(1)')).toBe(
    'unsafe:java\tscript:alert(1)'
  );
  expect(sanitizeAttributeValue(element('a'), 'href', 'java\rscript:alert(1)')).toBe(
    'unsafe:java\rscript:alert(1)'
  );
});
