import { useState } from 'react';
import {
  BookOpen,
  Bot,
  Check,
  Edit3,
  ExternalLink,
  HelpCircle,
  RotateCcw,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import { describeAiProvider, loadAiConfig } from '../utils/aiConfig';
import { sanitizeHttpUrl } from '../utils/safeUrl';

interface ManualLinkControlProps {
  targetKind: 'component' | 'misconfig';
  typeKey: string;
  label: string;
  category?: string;
  version?: string;
  misconfigCode?: string;
  misconfigTitle?: string;
  sourceRef?: string;
  defaultUrl?: string;
  customUrl?: string;
  compact?: boolean;
  onChangeUrl: (nextUrl: string | undefined) => void;
}

function shortDomain(url: string): string {
  try {
    const u = new URL(url);
    return u.hostname.replace(/^www\./, '');
  } catch {
    return url.slice(0, 32);
  }
}

export function ManualLinkControl({
  targetKind,
  typeKey,
  label,
  category,
  version,
  misconfigCode,
  misconfigTitle,
  sourceRef,
  defaultUrl,
  customUrl,
  compact = false,
  onChangeUrl,
}: ManualLinkControlProps) {
  const rawEffectiveUrl = (customUrl && customUrl.trim()) || defaultUrl || '';
  const effectiveUrl = sanitizeHttpUrl(rawEffectiveUrl) || '';
  const isCustom = Boolean(customUrl && customUrl.trim() && customUrl.trim() !== (defaultUrl || '').trim());

  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(effectiveUrl);
  const [aiBusy, setAiBusy] = useState(false);
  const [note, setNote] = useState('');
  const [err, setErr] = useState('');

  const handleSaveManual = () => {
    const trimmed = draft.trim();
    setErr('');
    if (!trimmed) {
      onChangeUrl(undefined);
      setEditing(false);
      setNote('Przywrócono domyślny link dokumentacji.');
      return;
    }
    const safe = sanitizeHttpUrl(trimmed);
    if (!safe) {
      setErr('Nieprawidłowy lub niebezpieczny adres — wymagany poprawny link https:// lub http://');
      return;
    }
    onChangeUrl(safe);
    setEditing(false);
    setNote('Zapisano własny link dokumentacji.');
  };

  const handleResolveAi = async () => {
    setAiBusy(true);
    setErr('');
    setNote('');
    try {
      const cfg = loadAiConfig();
      const res = await api.resolveManualWithAi({
        target_kind: targetKind,
        type_key: typeKey,
        label,
        category: category ?? null,
        version: version ?? null,
        misconfig_code: misconfigCode ?? null,
        misconfig_title: misconfigTitle ?? null,
        source_ref: sourceRef ?? null,
        broken_url: effectiveUrl || null,
        provider: cfg.provider,
        api_key: cfg.provider === 'local' ? null : cfg.apiKey.trim() || null,
        base_url: cfg.provider === 'openai_compatible' ? cfg.baseUrl.trim() || null : null,
        llm_model: cfg.provider === 'local' ? null : cfg.llmModel.trim() || null,
      });
      onChangeUrl(res.url);
      setDraft(res.url);
      setEditing(false);
      setNote(`${res.note} (${describeAiProvider(cfg)})`);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setAiBusy(false);
    }
  };

  return (
    <div
      className={compact ? 'manual-link-inline' : 'manual-link-box'}
      onClick={(e) => e.stopPropagation()}
    >
      {/* Row 1: Full-width clear documentation link + custom badge + help tooltip */}
      <div className="manual-link-top">
        <div className="manual-link-main">
          <BookOpen size={compact ? 12 : 14} className="text-info manual-link-icon" />
          {effectiveUrl ? (
            <a
              href={effectiveUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="manual-link-anchor"
              title={`Otwórz dokumentację w nowej karcie:\n${effectiveUrl}`}
            >
              <span>{compact ? 'Manual' : 'Dokumentacja'}</span>
              <small>({shortDomain(effectiveUrl)})</small>
              <ExternalLink size={11} className="manual-link-ext" />
            </a>
          ) : (
            <span className="muted-text">Brak linku dokumentacji</span>
          )}
        </div>
        <div className="manual-link-meta">
          {isCustom && <span className="manual-custom-pill">Własny</span>}
          <span
            className="manual-help-icon"
            title="InfraTwin w pierwszej kolejności szuka bezpośredniej oficjalnej dokumentacji producenta/OWASP/CIS (również przez AI). Możesz tu nadpisać link lokalnie lub zarządzać masowo wszystkimi linkami w zakładce „Baza manuali”."
          >
            <HelpCircle size={12} />
          </span>
        </div>
      </div>

      {/* Row 2: Dedicated action buttons — never occlude the documentation link */}
      <div className="manual-link-actions-bar">
        {effectiveUrl && (
          <a
            href={effectiveUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="btn-xs manual-open-btn"
            title={`Otwórz: ${effectiveUrl}`}
          >
            <ExternalLink size={11} /> Otwórz
          </a>
        )}
        <button
          type="button"
          className="btn-xs"
          onClick={() => {
            setDraft(effectiveUrl);
            setErr('');
            setEditing((v) => !v);
          }}
          title="Jeśli link nie działa lub chcesz użyć firmowego wiki — zmień go ręcznie"
        >
          <Edit3 size={11} /> Zmień
        </button>
        <button
          type="button"
          className="btn-xs btn-ai-accent"
          disabled={aiBusy}
          onClick={() => void handleResolveAi()}
          title="Wyszukaj aktualny link do oficjalnej dokumentacji z pomocą Asystenta AI"
        >
          <Bot size={11} /> {aiBusy ? 'Szukam...' : 'Znajdź z AI'}
        </button>
      </div>

      {editing && (
        <div className="manual-link-edit-row">
          <input
            type="url"
            value={draft}
            placeholder="https://docs.example.com/..."
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                handleSaveManual();
              }
              if (e.key === 'Escape') setEditing(false);
            }}
          />
          <button type="button" className="btn-xs btn-primary" onClick={handleSaveManual} title="Zapisz URL">
            <Check size={11} />
          </button>
          {isCustom && defaultUrl && (
            <button
              type="button"
              className="btn-xs"
              onClick={() => {
                onChangeUrl(undefined);
                setDraft(defaultUrl);
                setEditing(false);
                setNote('Przywrócono domyślny link.');
              }}
              title="Przywróć domyślny link z katalogu"
            >
              <RotateCcw size={11} />
            </button>
          )}
          <button type="button" className="btn-xs" onClick={() => setEditing(false)} title="Anuluj">
            <X size={11} />
          </button>
        </div>
      )}

      {err && <div className="manual-link-err">{err}</div>}
      {note && <div className="manual-link-note">{note}</div>}
    </div>
  );
}
