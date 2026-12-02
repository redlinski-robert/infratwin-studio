import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Bot,
  Check,
  ChevronDown,
  ChevronUp,
  Cpu,
  Edit3,
  GitBranch,
  HelpCircle,
  Link2,
  Maximize2,
  Minimize2,
  Plus,
  RotateCcw,
  Send,
  Settings2,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  AiActionItem,
  AiProvider,
  AiUiContextKey,
  ComponentNode,
  InfraModel,
} from '../types/infratwin';
import { getAiContextGuide } from '../utils/aiGuides';
import { describeAiProvider, loadAiConfig, saveAiConfig } from '../utils/aiConfig';

interface AiAssistantPanelProps {
  open: boolean;
  hasTwin: boolean;
  model: InfraModel;
  uiContext: AiUiContextKey;
  selectedComponent: ComponentNode | null;
  selectedComponentCategory?: string;
  activeBlueprintGroup?: string;
  onClose: () => void;
  onApplyModel: (nextModel: InfraModel, summary: string) => void;
}

interface ChatMessage {
  id: string;
  role: 'user' | 'assistant' | 'error';
  text: string;
  provider?: AiProvider;
  actions?: AiActionItem[];
  beforeModel?: InfraModel;
  afterModel?: InfraModel;
  applied?: boolean;
  timestamp: string;
}

function cloneModel(m: InfraModel): InfraModel {
  return JSON.parse(JSON.stringify(m)) as InfraModel;
}

function ActionBadge({ kind }: { kind: AiActionItem['kind'] }) {
  switch (kind) {
    case 'add_component':
      return (
        <span className="ai-act-badge ai-act-add" title="Dodano element">
          <Plus size={11} />
        </span>
      );
    case 'update_component':
      return (
        <span className="ai-act-badge ai-act-edit" title="Zmodyfikowano element">
          <Edit3 size={11} />
        </span>
      );
    case 'add_relationship':
      return (
        <span className="ai-act-badge ai-act-rel" title="Dodano połączenie">
          <Link2 size={11} />
        </span>
      );
    case 'remove_component':
    case 'delete_component':
      return (
        <span className="ai-act-badge ai-act-del" title="Usunięto element">
          <Trash2 size={11} />
        </span>
      );
    case 'harden':
      return (
        <span className="ai-act-badge ai-act-harden" title="Utwardzenie">
          <ShieldCheck size={11} />
        </span>
      );
    default:
      return (
        <span className="ai-act-badge ai-act-edit">
          <Sparkles size={11} />
        </span>
      );
  }
}

export function AiAssistantPanel({
  open,
  hasTwin,
  model,
  uiContext,
  selectedComponent,
  selectedComponentCategory,
  activeBlueprintGroup,
  onClose,
  onApplyModel,
}: AiAssistantPanelProps) {
  const [prompt, setPrompt] = useState('');
  const [loading, setLoading] = useState(false);
  const [minimized, setMinimized] = useState(false);
  const [autoGuide, setAutoGuide] = useState(true);
  const [guideCollapsed, setGuideCollapsed] = useState(false);
  const [guidePulse, setGuidePulse] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);

  const initialCfg = useMemo(() => loadAiConfig(), []);
  const [provider, setProvider] = useState<AiProvider>(initialCfg.provider);
  const [apiKey, setApiKey] = useState(initialCfg.apiKey);
  const [baseUrl, setBaseUrl] = useState(initialCfg.baseUrl);
  const [llmModel, setLlmModel] = useState(initialCfg.llmModel);

  const [messages, setMessages] = useState<ChatMessage[]>([]);

  const listEndRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  const guide = useMemo(
    () => getAiContextGuide(uiContext, selectedComponent, selectedComponentCategory, activeBlueprintGroup),
    [uiContext, selectedComponent, selectedComponentCategory, activeBlueprintGroup]
  );

  useEffect(() => {
    saveAiConfig({ provider, apiKey, baseUrl, llmModel });
  }, [provider, apiKey, baseUrl, llmModel]);

  // Subtle pulse + auto-expand contextual guide whenever the user clicks a different option/tab
  useEffect(() => {
    if (!open || !autoGuide) return;
    setGuideCollapsed(false);
    setGuidePulse(true);
    const t = setTimeout(() => setGuidePulse(false), 950);
    return () => clearTimeout(t);
  }, [uiContext, selectedComponent?.id, open, autoGuide]);

  // If user explicitly opens Asystent AI from menu while minimized, un-minimize it
  useEffect(() => {
    if (open) {
      setMinimized(false);
      setTimeout(() => inputRef.current?.focus(), 80);
    }
  }, [open]);

  useEffect(() => {
    listEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, loading]);

  if (!open) return null;

  const isLogicalMode = uiContext === 'bp_logical' && !!selectedComponent;

  const nowStr = () =>
    new Date().toLocaleTimeString('pl-PL', { hour: '2-digit', minute: '2-digit' });

  const handleSend = async (customText?: string) => {
    const text = (customText ?? prompt).trim();
    if (!text || loading || !hasTwin) return;

    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      text,
      timestamp: nowStr(),
    };
    setMessages((prev) => [...prev, userMsg]);
    if (!customText) setPrompt('');
    setLoading(true);

    const snapshotBefore = cloneModel(model);

    try {
      const res = await api.runAiAssist({
        model,
        prompt: text,
        selected_component_id: selectedComponent?.id ?? null,
        active_context: isLogicalMode ? 'logical_objects' : uiContext,
        active_group: isLogicalMode ? activeBlueprintGroup ?? null : null,
        provider,
        api_key: provider === 'local' ? null : apiKey.trim() || null,
        base_url: provider === 'openai_compatible' ? baseUrl.trim() || null : null,
        llm_model: provider === 'local' ? null : llmModel.trim() || null,
      });

      const botMsg: ChatMessage = {
        id: `a-${Date.now()}`,
        role: 'assistant',
        text: res.reply,
        provider: res.provider,
        actions: res.actions,
        beforeModel: snapshotBefore,
        afterModel: res.model,
        applied: false,
        timestamp: nowStr(),
      };
      setMessages((prev) => [...prev, botMsg]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setMessages((prev) => [
        ...prev,
        {
          id: `e-${Date.now()}`,
          role: 'error',
          text: msg,
          timestamp: nowStr(),
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  const matchesCurrentModel = (snapshot?: InfraModel) => JSON.stringify(snapshot) === JSON.stringify(model);

  const handleManualApply = (msgId: string) => {
    const target = messages.find((m) => m.id === msgId);
    if (!target?.afterModel || target.applied || !target.actions?.length || !matchesCurrentModel(target.beforeModel)) return;
    onApplyModel(
      cloneModel(target.afterModel),
      `Asystent AI: zastosowano ${target.actions?.length ?? 1} zmian(y).`
    );
    setMessages((prev) => prev.map((m) => (m.id === msgId ? { ...m, applied: true } : m)));
  };

  const handleUndo = (msgId: string) => {
    const target = messages.find((m) => m.id === msgId);
    if (!target?.beforeModel || !target.applied || !matchesCurrentModel(target.afterModel)) return;
    onApplyModel(
      cloneModel(target.beforeModel),
      'Asystent AI: cofnięto zmianę do stanu sprzed polecenia.'
    );
    setMessages((prev) => prev.map((m) => (m.id === msgId ? { ...m, applied: false } : m)));
  };

  const providerLabel = describeAiProvider({ provider, apiKey, baseUrl, llmModel });

  if (minimized) {
    return (
      <div className={`ai-fab-pill${guidePulse ? ' ai-pulse' : ''}`}>
        <button
          className="ai-fab-main"
          onClick={() => setMinimized(false)}
          title="Rozwiń Asystenta AI"
        >
          <Bot size={17} className="ai-icon-accent" />
          <div className="ai-fab-text">
            <strong>Asystent AI</strong>
            <span>{guide.title}</span>
          </div>
          <Maximize2 size={13} />
        </button>
        <button className="ai-fab-close" onClick={onClose} title="Zamknij Asystenta AI">
          <X size={13} />
        </button>
      </div>
    );
  }

  return (
    <aside className="ai-floating-widget" aria-label="Asystent AI Architektury">
      <div className="ai-header">
        <div className="ai-header-title">
          <div className="ai-avatar-ring">
            <Bot size={16} className="ai-icon-accent" />
          </div>
          <div>
            <h3>Asystent AI</h3>
            <span className="ai-provider-pill">{providerLabel}</span>
          </div>
        </div>
        <div className="ai-header-actions">
          <button
            className={`icon-btn${autoGuide ? ' btn-active' : ''}`}
            onClick={() => setAutoGuide((v) => !v)}
            title={
              autoGuide
                ? 'Automatyczne wyjaśnianie klikniętych opcji: WŁ'
                : 'Automatyczne wyjaśnianie klikniętych opcji: WYŁ'
            }
          >
            <HelpCircle size={14} />
          </button>
          <button
            className={`icon-btn${settingsOpen ? ' btn-active' : ''}`}
            onClick={() => setSettingsOpen((v) => !v)}
            title="Ustawienia silnika AI (lokalny / Gemini / OpenAI / Ollama)"
          >
            <Settings2 size={14} />
          </button>
          <button
            className="icon-btn"
            onClick={() => setMinimized(true)}
            title="Zwiń do rogu ekranu"
          >
            <Minimize2 size={14} />
          </button>
          <button className="icon-btn" onClick={onClose} title="Zamknij Asystenta AI">
            <X size={15} />
          </button>
        </div>
      </div>

      {settingsOpen && (
        <div className="ai-settings-box">
          <div className="ai-settings-head">
            <span>Konfiguracja silnika AI</span>
            <button className="ai-link-btn" onClick={() => setSettingsOpen(false)}>
              Zwiń <ChevronUp size={12} />
            </button>
          </div>
          <label className="ai-field">
            <span>Silnik / dostawca</span>
            <select
              value={provider}
              onChange={(e) => setProvider(e.target.value as AiProvider)}
            >
              <option value="local">Wbudowany Lokalny Architekt (bez klucza API)</option>
              <option value="gemini">Google Gemini API</option>
              <option value="openai_compatible">OpenAI / Ollama / vLLM / OpenRouter</option>
            </select>
          </label>

          {provider !== 'local' && (
            <>
              <label className="ai-field">
                <span>Model LLM</span>
                <input
                  type="text"
                  value={llmModel}
                  onChange={(e) => setLlmModel(e.target.value)}
                  placeholder={provider === 'gemini' ? 'gemini-2.5-flash' : 'gpt-4o-mini / llama3.1'}
                />
              </label>

              {provider === 'openai_compatible' && (
                <label className="ai-field">
                  <span>Base URL (OpenAI / Ollama)</span>
                  <input
                    type="text"
                    value={baseUrl}
                    onChange={(e) => setBaseUrl(e.target.value)}
                    placeholder="https://api.openai.com/v1 lub http://host.docker.internal:11434/v1"
                  />
                </label>
              )}

              <label className="ai-field">
                <span>Klucz API (tylko w tej sesji przeglądarki)</span>
                <input
                  type="password"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="sk-... lub AIza... (dla lokalnej Ollamy może być pusty)"
                  autoComplete="off"
                />
              </label>
              <p className="ai-settings-note">
                Klucz API nigdy nie jest zapisywany w bazie ani w pliku modelu.
              </p>
            </>
          )}
        </div>
      )}

      {/* Auto-updating Contextual Guide Card */}
      {autoGuide && (
        <div
          className={`ai-guide-card${isLogicalMode ? ' ai-guide-logical' : ''}${guidePulse ? ' ai-pulse' : ''}`}
        >
          <div
            className="ai-guide-head"
            onClick={() => setGuideCollapsed((v) => !v)}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') setGuideCollapsed((v) => !v);
            }}
          >
            <div className="ai-guide-title-wrap">
              <span className={`ai-guide-badge${isLogicalMode ? ' is-logical' : ''}`}>
                {isLogicalMode ? <GitBranch size={11} /> : <Sparkles size={11} />}
                {guide.badge}
              </span>
              <strong>{guide.title}</strong>
            </div>
            <span className="ai-guide-chevron">
              {guideCollapsed ? <ChevronDown size={14} /> : <ChevronUp size={14} />}
            </span>
          </div>

          {!guideCollapsed && (
            <div className="ai-guide-body">
              <p className="ai-guide-summary">{guide.summary}</p>
              <p className="ai-guide-tip">
                <strong>Podpowiedź:</strong> {guide.tip}
              </p>
            </div>
          )}
        </div>
      )}

      <div className="ai-context-bar">
        <div className="ai-context-info">
          {isLogicalMode ? <GitBranch size={13} className="text-info" /> : <Cpu size={13} />}
          {!hasTwin ? (
            <span className="text-warn">Wybierz lub utwórz wariant modelu.</span>
          ) : isLogicalMode ? (
            <span>
              Obiekty logiczne: <strong>{selectedComponent?.name}</strong>
              {activeBlueprintGroup ? ` · ${activeBlueprintGroup}` : ''}
            </span>
          ) : selectedComponent ? (
            <span>
              Zaznaczony: <strong>{selectedComponent.name}</strong> ({selectedComponent.type_key})
            </span>
          ) : (
            <span>
              Model: <strong>{model.components.length}</strong> komp. ·{' '}
              <strong>{model.relationships.length}</strong> relacji
            </span>
          )}
        </div>

      </div>

      <div className="ai-messages">
        {messages.length === 0 && (
          <div className="ai-empty-hint">
            {isLogicalMode ? (
              <>
                Wpisz poniżej polecenie, aby utworzyć <strong>obiekty logiczne i połączenia</strong>{' '}
                w komponencie <strong>{selectedComponent?.name}</strong>, albo wybierz szybki
                przycisk poniżej.
              </>
            ) : (
              <>
                Napisz co dodać lub zmienić na grafie - albo klikaj dowolne zakładki i opcje w
                aplikacji, a ja automatycznie wyjaśnię ich działanie.
              </>
            )}
          </div>
        )}

        {messages.map((m) => (
          <div key={m.id} className={`ai-msg ai-msg-${m.role}`}>
            <div className="ai-msg-meta">
              <span>
                {m.role === 'user' ? 'Ty' : m.role === 'error' ? 'Uwaga' : 'Asystent AI'}
              </span>
              <span>{m.timestamp}</span>
            </div>
            <div className="ai-msg-body">{m.text}</div>

            {m.actions && m.actions.length > 0 && (
              <ul className="ai-actions-list">
                {m.actions.map((act, i) => (
                  <li key={`${m.id}-act-${i}`}>
                    <ActionBadge kind={act.kind} />
                    <span>{act.summary}</span>
                  </li>
                ))}
              </ul>
            )}

            {m.afterModel && !!m.actions?.length && (
              <div className="ai-msg-controls">
                {!matchesCurrentModel(m.applied ? m.afterModel : m.beforeModel) && (
                  <small>Model się zmienił. Wyślij polecenie ponownie, aby przygotować aktualną propozycję.</small>
                )}
                {m.applied ? (
                  <>
                    <span className="ai-applied-pill">
                      <Check size={12} /> Zastosowano
                    </span>
                    <button
                      className="btn-xs"
                      disabled={!matchesCurrentModel(m.afterModel)}
                      onClick={() => handleUndo(m.id)}
                      title="Przywróć stan sprzed tego polecenia"
                    >
                      <RotateCcw size={12} /> Cofnij
                    </button>
                  </>
                ) : (
                  <button
                    className="btn-xs btn-primary"
                    disabled={!matchesCurrentModel(m.beforeModel)}
                    onClick={() => handleManualApply(m.id)}
                  >
                    <Check size={12} /> Zastosuj
                  </button>
                )}
              </div>
            )}
          </div>
        ))}

        {loading && (
          <div className="ai-msg ai-msg-assistant ai-loading">
            <span>
              {isLogicalMode
                ? 'Tworzę obiekty logiczne i połączenia…'
                : 'Analizuję architekturę i przygotowuję zmiany…'}
            </span>
          </div>
        )}
        <div ref={listEndRef} />
      </div>

      <div className="ai-quick-section">
        <div className="ai-quick-chips">
          {guide.quickPrompts.map((q) => (
            <button
              key={q.label}
              className={`ai-chip${isLogicalMode ? ' ai-chip-logical' : ''}`}
              disabled={!hasTwin || loading}
              onClick={() => void handleSend(q.prompt)}
              title={q.prompt}
            >
              {q.label}
            </button>
          ))}
        </div>
      </div>

      <div className="ai-input-bar">
        <textarea
          ref={inputRef}
          rows={2}
          disabled={!hasTwin || loading}
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
              e.preventDefault();
              void handleSend();
            }
          }}
          placeholder={
            !hasTwin
              ? 'Najpierw wybierz lub utwórz wariant modelu...'
              : isLogicalMode
                ? `Dodaj obiekty logiczne w ${selectedComponent?.name} (np. „Dodaj exchange + kolejkę + DLQ” lub „Dodaj schemat i rolę”)...`
                : selectedComponent
                  ? `Edytuj ${selectedComponent.name} lub dodaj komponent (np. „Zmień RAM na 32 GB”)...`
                  : 'Np. „Dodaj WAF + Nginx + FastAPI + PostgreSQL 17.4”...'
          }
        />
        <button
          className="btn-primary ai-send-btn"
          disabled={!hasTwin || loading || !prompt.trim()}
          onClick={() => void handleSend()}
          title="Wyślij polecenie (Enter)"
        >
          <Send size={15} />
        </button>
      </div>
    </aside>
  );
}
