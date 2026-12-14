import { describe, expect, it, vi } from 'vitest';
import { generateUuid } from '../../src/utils/uuid';

const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

describe('generateUuid', () => {
  it('returns valid RFC 4122 v4 UUIDs', () => {
    const a = generateUuid();
    const b = generateUuid();
    expect(a).toMatch(UUID_V4_RE);
    expect(b).toMatch(UUID_V4_RE);
    expect(a).not.toBe(b);
  });

  it('falls back to getRandomValues when randomUUID is unavailable on non-TLS HTTP origins', () => {
    const origCrypto = globalThis.crypto;
    const stubCrypto = {
      getRandomValues: (arr: Uint8Array) => origCrypto.getRandomValues(arr),
    };
    vi.stubGlobal('crypto', stubCrypto);
    try {
      const id = generateUuid();
      expect(id).toMatch(UUID_V4_RE);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('fails closed when Web Crypto API is unavailable instead of falling back to Math.random', () => {
    vi.stubGlobal('crypto', undefined);
    try {
      expect(() => generateUuid()).toThrow(/Web Crypto API/i);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
