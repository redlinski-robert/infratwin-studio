import { describe, expect, it } from 'vitest';
import { sanitizeHttpUrl } from '../../src/utils/safeUrl';

describe('sanitizeHttpUrl', () => {
  it('accepts valid http and https URLs', () => {
    expect(sanitizeHttpUrl('https://docs.postgresql.org/17/')).toBe('https://docs.postgresql.org/17/');
    expect(sanitizeHttpUrl('http://127.0.0.1:8080/health')).toBe('http://127.0.0.1:8080/health');
  });

  it('rejects XSS and non-HTTP schemes', () => {
    expect(sanitizeHttpUrl('javascript:alert(1)')).toBeNull();
    expect(sanitizeHttpUrl('JAVASCRIPT:alert(document.cookie)')).toBeNull();
    expect(sanitizeHttpUrl('data:text/html,<script>alert(1)</script>')).toBeNull();
    expect(sanitizeHttpUrl('vbscript:msgbox(1)')).toBeNull();
    expect(sanitizeHttpUrl('file:///etc/passwd')).toBeNull();
  });

  it('rejects control characters, whitespace, empty strings, and oversized URLs', () => {
    expect(sanitizeHttpUrl('')).toBeNull();
    expect(sanitizeHttpUrl('   ')).toBeNull();
    expect(sanitizeHttpUrl('https://example.com/a\r\nX-Injected: 1')).toBeNull();
    expect(sanitizeHttpUrl('https://example.com/with space')).toBeNull();
    expect(sanitizeHttpUrl('https://example.com/' + 'a'.repeat(1001))).toBeNull();
  });
});
