export const manualSourceLabels: Readonly<Record<string, string>> = {
  product_docs: 'Dokumentacja produktu',
  duckduckgo: 'DuckDuckGo',
  google: 'Google',
  bing: 'Bing',
  owasp: 'OWASP',
  nist: 'NIST',
  cis: 'CIS Benchmarks',
  wikipedia: 'Wikipedia',
};

const storageKey = 'infratwin.manualSourceOrder';
export const primaryManualSource = 'product_docs';
export const maxManualSupplementarySources = 20;
const defaultOrder = [primaryManualSource, 'duckduckgo', 'google'];

export function customManualSource(input: string): string | null {
  const domain = input.trim().toLowerCase().replace(/\.$/, '');
  const domainPattern = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;
  return domain.length <= 253 && domainPattern.test(domain) ? `site:${domain}` : null;
}

export function loadManualSourceOrder(): string[] {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(storageKey) ?? 'null');
    if (Array.isArray(saved)) {
      const order = [...new Set(saved.filter((key): key is string =>
        typeof key === 'string' && (
          Object.hasOwn(manualSourceLabels, key) ||
          (key.startsWith('site:') && customManualSource(key.slice(5)) === key)
        )
      ))];
      if (order.length) {
        return [primaryManualSource, ...order.filter((key) => key !== primaryManualSource).slice(0, maxManualSupplementarySources)];
      }
    }
  } catch {
    // Use defaults if storage is unavailable or malformed.
  }
  return [...defaultOrder];
}

export function saveManualSourceOrder(order: string[]): void {
  const supplementary = order.filter((key) => key !== primaryManualSource).slice(0, maxManualSupplementarySources);
  localStorage.setItem(storageKey, JSON.stringify([primaryManualSource, ...supplementary]));
}
