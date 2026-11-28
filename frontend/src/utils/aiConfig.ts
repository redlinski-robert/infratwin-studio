import type { AiProvider } from '../types/infratwin';

export interface AiEngineConfig {
  provider: AiProvider;
  apiKey: string;
  baseUrl: string;
  llmModel: string;
}

const SESSION_KEY_PREFIX = 'infratwin_ai_cfg_v1_';

function loadKey(key: string, fallback: string): string {
  try {
    return sessionStorage.getItem(SESSION_KEY_PREFIX + key) ?? fallback;
  } catch {
    return fallback;
  }
}

function saveKey(key: string, value: string): void {
  try {
    sessionStorage.setItem(SESSION_KEY_PREFIX + key, value);
  } catch {
    // ignore storage errors
  }
}

export function loadAiConfig(): AiEngineConfig {
  const rawProv = loadKey('provider', 'local');
  const provider: AiProvider =
    rawProv === 'gemini' || rawProv === 'openai_compatible' ? rawProv : 'local';
  return {
    provider,
    apiKey: loadKey('apiKey', ''),
    baseUrl: loadKey('baseUrl', 'https://api.openai.com/v1'),
    llmModel: loadKey('llmModel', ''),
  };
}

export function saveAiConfig(cfg: AiEngineConfig): void {
  saveKey('provider', cfg.provider);
  saveKey('apiKey', cfg.apiKey);
  saveKey('baseUrl', cfg.baseUrl);
  saveKey('llmModel', cfg.llmModel);
}

export function describeAiProvider(cfg: AiEngineConfig): string {
  if (cfg.provider === 'local') return 'Wbudowany AI';
  if (cfg.provider === 'gemini') return `Gemini (${cfg.llmModel || 'gemini-2.5-flash'})`;
  return `LLM (${cfg.llmModel || 'gpt-4o-mini'})`;
}
