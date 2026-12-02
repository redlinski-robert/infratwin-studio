/**
 * Strict URL sanitizer for all user-supplied, DB-loaded, or LLM-generated external links.
 * Allows ONLY http:// and https:// with a valid hostname and no control characters,
 * preventing Stored/DOM XSS via `javascript:`, `data:`, `vbscript:`, or `file:` schemes.
 */
export function sanitizeHttpUrl(raw?: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 1000) return null;
  // Reject ASCII control characters (CR, LF, NUL, TAB) or embedded whitespace
  if (/[\x00-\x1f\x7f\s]/.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    if (!parsed.hostname) return null;
    return parsed.href;
  } catch {
    return null;
  }
}
