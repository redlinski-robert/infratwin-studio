import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BookOpen,
  Bot,
  Check,
  CheckCircle2,
  Edit3,
  ExternalLink,
  Eye,
  RefreshCw,
  RotateCcw,
  Search,
  Settings2,
  X,
} from 'lucide-react';
import { ManualSourcesSettings } from './ManualSourcesSettings';
import { api } from '../api/client';
import type {
  BulkManualAiResolveResponse,
  ManualHealthStatus,
  ManualListResponse,
  ManualRecordItem,
} from '../types/infratwin';
import { describeAiProvider, loadAiConfig } from '../utils/aiConfig';
import { sanitizeHttpUrl } from '../utils/safeUrl';

interface ManualsTabProps {
  onManualsChanged: () => void;
}

function shortDomain(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return url.slice(0, 36);
  }
}

function healthMeta(status: ManualHealthStatus, httpCode: number | null): { label: string; cls: string } {
  switch (status) {
    case 'ok':
      return { label: httpCode ? `OK (${httpCode})` : 'OK', cls: 'sec-chip-ok' };
    case 'broken':
      return { label: httpCode ? `BŁĄD (${httpCode})` : 'BŁĄD', cls: 'sec-chip-crit' };
    case 'warning':
      return { label: httpCode ? `UWAGA (${httpCode})` : 'UWAGA', cls: 'sec-chip-warn' };
    case 'search_fallback':
      return { label: 'Uzupełniające', cls: 'sec-chip-warn' };
    default:
      return { label: 'Niesprawdzony', cls: 'sec-chip-muted' };
  }
}

export function ManualsTab({ onManualsChanged }: ManualsTabProps) {
  const [data, setData] = useState<ManualListResponse | null>(null);
  const [showSources, setShowSources] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // Filters
  const [query, setQuery] = useState('');
  const [kindFilter, setKindFilter] = useState<'all' | 'component' | 'misconfig'>('all');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [healthFilter, setHealthFilter] = useState('all');
  const [onlyCustom, setOnlyCustom] = useState(false);

  // Selection for batch actions
  const [selectedIds, setSelectedIds] = useState<string[]>([]);

  // Inline row editor
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editUrl, setEditUrl] = useState('');
  const [editNotes, setEditNotes] = useState('');

  // Bulk AI result preview / summary
  const [bulkResult, setBulkResult] = useState<BulkManualAiResolveResponse | null>(null);
  const [approvedIds, setApprovedIds] = useState<Set<string>>(new Set());
  const [singleSourceUrl, setSingleSourceUrl] = useState('');

  const loadManuals = useCallback(async () => {
    setBusy(true);
    setError('');
    try {
      const res = await api.listManuals({
        target_kind: kindFilter,
        category: categoryFilter,
        health_status: healthFilter,
        only_custom: onlyCustom,
        q: query.trim() || undefined,
      });
      setData(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, [kindFilter, categoryFilter, healthFilter, onlyCustom, query]);

  useEffect(() => {
    const t = setTimeout(() => {
      void loadManuals();
    }, 150);
    return () => clearTimeout(t);
  }, [loadManuals]);

  const items = useMemo(() => data?.items ?? [], [data]);
  const stats = data?.stats;
  const aiCfg = loadAiConfig();
  const singleResult = bulkResult?.dry_run && !bulkResult.higher_priority_only && bulkResult.results.length === 1
    ? bulkResult.results[0]
    : undefined;
  const singleChoices = [...new Map(
    (singleResult?.supplementary_sources ?? [])
      .filter(({ url }) => url !== singleResult?.after_url && sanitizeHttpUrl(url))
      .map((source) => [source.url, source])
  ).values()];
  const singleChoice = singleChoices.find(({ url }) => url === singleSourceUrl);
  const previewRows = bulkResult?.results.map((item) => singleChoice && item.id === singleResult?.id ? {
    ...item,
    after_url: singleChoice.url,
    changed: singleChoice.url.replace(/\/$/, '') !== item.before_url.replace(/\/$/, ''),
    note: `Źródło uzupełniające · ${singleChoice.label}.`,
  } : item) ?? [];
  const proposedChanges = bulkResult?.dry_run
    ? previewRows.flatMap((item) => item.changed && !item.error && item.expected_updated_at ? [{
        id: item.id,
        expected_updated_at: item.expected_updated_at,
        before_url: item.before_url,
        after_url: item.after_url,
        note: item.note,
      }] : [])
    : [];
  const approvedChanges = proposedChanges.filter((item) => approvedIds.has(item.id));

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const selectAllVisible = () => {
    setSelectedIds(items.slice(0, 50).map((i) => i.id));
  };

  const startEdit = (item: ManualRecordItem) => {
    setEditingId(item.id);
    setEditUrl(item.doc_url);
    setEditNotes(item.notes || '');
    setError('');
  };

  const handleSaveEdit = async (manualId: string) => {
    const trimmed = editUrl.trim();
    if (trimmed && !sanitizeHttpUrl(trimmed)) {
      setError('Wymagany bezpieczny adres URL zaczynający się od https:// lub http://');
      return;
    }
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api.updateManual(manualId, trimmed, editNotes);
      setEditingId(null);
      await loadManuals();
      onManualsChanged();
      setNotice('Zapisano globalny link dokumentacji (widoczny we wszystkich modelach).');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleReset = async (manualId: string) => {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api.resetManual(manualId);
      await loadManuals();
      onManualsChanged();
      setNotice('Przywrócono domyślny link oficjalnej dokumentacji.');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleCheckHealth = async () => {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const targetIds = selectedIds.length > 0 ? selectedIds : items.slice(0, 30).map((i) => i.id);
      const res = await api.checkManualsHealth({ manual_ids: targetIds, limit: 30 });
      await loadManuals();
      setNotice(
        `Sprawdzono ${res.summary.checked} linków · OK ${res.summary.ok} · błędy ${res.summary.broken} · uwagi ${res.summary.warning} · uzupełniające ${res.summary.search_fallback}.`
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const prepareManualUpdates = async (manualId?: string) => {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const cfg = loadAiConfig();
      const ids = manualId ? [manualId] : selectedIds.length > 0 ? selectedIds : null;
      const res = await api.bulkResolveManualsWithAi({
        manual_ids: ids,
        higher_priority_only: !manualId,
        provider: cfg.provider,
        api_key: cfg.provider === 'local' ? null : cfg.apiKey.trim() || null,
        base_url: cfg.provider === 'openai_compatible' ? cfg.baseUrl.trim() || null : null,
        llm_model: cfg.provider === 'local' ? null : cfg.llmModel.trim() || null,
        dry_run: true,
        limit: 25,
      });
      setApprovedIds(new Set());
      setSingleSourceUrl('');
      setBulkResult(res.processed > 0 ? res : null);
      if (!manualId && res.updated === 0 && res.failed === 0) {
        setNotice('W tym zakresie nie znaleziono źródeł o wyższym priorytecie.');
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const applyManualUpdates = async () => {
    if (!bulkResult?.dry_run || !approvedChanges.length) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await api.applyManualAiUpdates({
        provider: bulkResult.provider,
        higher_priority_only: bulkResult.higher_priority_only,
        source_order: bulkResult.source_order,
        changes: approvedChanges,
      });
      setBulkResult(result);
      setApprovedIds(new Set());
      await loadManuals();
      onManualsChanged();
      setNotice(`Zapisano adresy dokumentacji · ${result.updated}.`);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleSyncCatalog = async () => {
    setBusy(true);
    setError('');
    try {
      const res = await api.syncManualsCatalog();
      await loadManuals();
      onManualsChanged();
      setNotice(`Zsynchronizowano bazę manuali: dodano ${res.inserted}, zaktualizowano domyślnych ${res.updated_defaults}.`);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="sec-workspace">
      <div className="sec-topbar">
        <div className="sec-topbar-left">
          <div className="sec-title-group">
            <BookOpen size={18} className="sec-accent-icon" />
            <div>
              <h2>Baza manuali i dokumentacji</h2>
              <small>
                Globalny katalog dokumentacji komponentów i błędów konfiguracyjnych · Silnik AI: <b>{describeAiProvider(aiCfg)}</b>
              </small>
            </div>
          </div>
        </div>

        <div className="sec-topbar-actions">
          <button
            type="button"
            className="btn-xs"
            aria-expanded={showSources}
            aria-controls={showSources ? 'manual-source-settings' : undefined}
            onClick={() => setShowSources((open) => !open)}
          >
            <Settings2 size={12} /> Źródła dokumentacji
          </button>
          <button
            type="button"
            className="btn-xs"
            disabled={busy}
            onClick={() => void handleSyncCatalog()}
            title="Uzupełnij bazę manuali o nowe typy komponentów i błędy konfiguracyjne"
          >
            <RefreshCw size={12} /> Synchronizuj katalog
          </button>
          <button
            type="button"
            className="btn-xs"
            disabled={busy || items.length === 0}
            onClick={() => void handleCheckHealth()}
            title="Sprawdź dostępność adresów i potwierdź błędy HTTP 404 lub 410"
          >
            <Activity size={12} /> Sprawdź HTTP {selectedIds.length > 0 ? `(${selectedIds.length})` : '(partia 30)'}
          </button>
          <button
            type="button"
            className="btn-primary btn-xs"
            disabled={busy || items.length === 0}
            onClick={() => void prepareManualUpdates()}
            title="Znajdź źródła o wyższym priorytecie i pokaż propozycje do zatwierdzenia"
          >
            <Bot size={12} /> Zmień masowo przez AI{selectedIds.length > 0 ? ` (${selectedIds.length} zazn.)` : ''}
          </button>
        </div>
      </div>

      {showSources && <ManualSourcesSettings onClose={() => setShowSources(false)} />}

      {(error || notice) && (
        <div className={error ? 'toast toast-error' : 'toast toast-ok'}>
          <span>{error || notice}</span>
          <button type="button" onClick={() => { setError(''); setNotice(''); }}>✕</button>
        </div>
      )}

      {stats && (
        <div className="sec-kpi-strip manuals-kpi-strip">
          <div className="sec-kpi"><span>Wszystkie manuale</span><strong>{stats.total}</strong></div>
          <div className="sec-kpi"><span>Komponenty</span><strong>{stats.components}</strong></div>
          <div className="sec-kpi"><span>Błędy konfig.</span><strong>{stats.misconfigs}</strong></div>
          <div className="sec-kpi sec-kpi-info"><span>Własne / AI</span><strong>{stats.custom}</strong></div>
          <div className="sec-kpi sec-kpi-ok"><span>Dostępne HTTP OK</span><strong>{stats.ok}</strong></div>
          <div className="sec-kpi sec-kpi-crit"><span>Błędne adresy</span><strong>{stats.broken}</strong></div>
          <div className="sec-kpi sec-kpi-warn" title="Wpisy odsyłające do wyników wyszukiwania"><span>Źródła uzupełniające</span><strong>{stats.search_fallback}</strong></div>
        </div>
      )}

      <div className="sec-content">
        {/* Filter Bar */}
        <div className="manuals-toolbar">
          <div className="manuals-search">
            <Search size={13} />
            <input
              type="text"
              placeholder="Szukaj po nazwie, kluczu, domenie lub notatce..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            {query && (
              <button type="button" className="clear-search" onClick={() => setQuery('')}>
                <X size={12} />
              </button>
            )}
          </div>

          <select value={kindFilter} onChange={(e) => setKindFilter(e.target.value as 'all' | 'component' | 'misconfig')}>
            <option value="all">Typ: Wszystkie</option>
            <option value="component">Komponenty infrastruktury</option>
            <option value="misconfig">Błędy konfiguracyjne</option>
          </select>

          <select value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)}>
            <option value="all">Kategoria: Wszystkie</option>
            {(stats?.categories ?? []).map((cat) => (
              <option key={cat} value={cat}>{cat}</option>
            ))}
          </select>

          <select value={healthFilter} onChange={(e) => setHealthFilter(e.target.value)}>
            <option value="all">Status: Wszystkie</option>
            <option value="ok">OK (HTTP 200)</option>
            <option value="broken">Błędne adresy</option>
            <option value="warning">Uwaga / Timeout</option>
            <option value="search_fallback">Źródła uzupełniające</option>
            <option value="unchecked">Niesprawdzone</option>
          </select>

          <label className="sec-toggle">
            <input type="checkbox" checked={onlyCustom} onChange={(e) => setOnlyCustom(e.target.checked)} />
            Tylko własne
          </label>

          <div className="manuals-select-actions">
            <button type="button" className="btn-xs" onClick={selectAllVisible} disabled={items.length === 0}>
              Zaznacz widoczne (maks. 50)
            </button>
            {selectedIds.length > 0 && (
              <button type="button" className="btn-xs" onClick={() => setSelectedIds([])}>
                Odznacz ({selectedIds.length})
              </button>
            )}
          </div>
        </div>

        {/* Dry-run / Bulk AI Results Panel */}
        {bulkResult && (
          <div className="sec-panel-card" style={{ marginBottom: 12 }}>
            <div className="sec-preview-head">
              <h4>
                {bulkResult.dry_run ? <Eye size={14} /> : <CheckCircle2 size={14} className="sec-ok-text" />}{' '}
                {bulkResult.dry_run ? 'Propozycje aktualizacji' : 'Zapisane zmiany'}
                {' · '}{bulkResult.updated} z {bulkResult.processed}
              </h4>
              <div className="sec-inline-btns">
                {proposedChanges.length > 0 && (
                  <label className="sec-toggle">
                    <input type="checkbox" disabled={busy}
                      ref={(input) => { if (input) input.indeterminate = approvedChanges.length > 0 && approvedChanges.length < proposedChanges.length; }}
                      checked={approvedChanges.length === proposedChanges.length}
                      onChange={(event) => setApprovedIds(new Set(event.target.checked ? proposedChanges.map((change) => change.id) : []))} />
                    Zaznacz wszystkie zmiany
                  </label>
                )}
                {!bulkResult.dry_run && <button type="button" className="btn-xs" onClick={() => setBulkResult(null)}>Zamknij</button>}
              </div>
            </div>
            <div className="manuals-bulk-list">
              {previewRows.map((r) => (
                <div key={r.id} className="manuals-bulk-row">
                  {bulkResult.dry_run && r.changed && !r.error && r.expected_updated_at && (
                    <input className="manuals-approve-change" type="checkbox" aria-label={`Wybierz zmianę dla ${r.label}`}
                      disabled={busy} checked={approvedIds.has(r.id)} onChange={(event) => {
                        const checked = event.target.checked;
                        setApprovedIds((current) => {
                          const next = new Set(current);
                          if (checked) next.add(r.id);
                          else next.delete(r.id);
                          return next;
                        });
                      }} />
                  )}
                  <div className="manuals-bulk-info">
                    <strong>{r.label}</strong>
                    {r.error ? (
                      <div className="sec-crit-text"><AlertTriangle size={11} /> {r.error}</div>
                    ) : r.changed ? (
                      <div className="manuals-diff-urls">
                        <span className="sec-muted">{r.before_url}</span>
                        <span> → </span>
                        <a href={sanitizeHttpUrl(r.after_url) || '#'} target="_blank" rel="noopener noreferrer">
                          {r.after_url}
                        </a>
                      </div>
                    ) : (
                      <small className="sec-muted">Bez zmian ({r.after_url})</small>
                    )}
                    {r.note && <small className="sec-muted" style={{ display: 'block' }}>{r.note}</small>}
                    {singleResult?.id === r.id && singleChoices.length > 0 && (
                      <label className="sec-toggle">
                        Źródło do zapisania
                        <select value={singleSourceUrl} disabled={busy} onChange={(event) => {
                          setSingleSourceUrl(event.target.value);
                          setApprovedIds(new Set());
                        }}>
                          <option value="">
                            {singleResult.changed ? 'Propozycja AI' : 'Obecny adres'} · {shortDomain(singleResult.after_url)}
                          </option>
                          {singleChoices.map(({ label, url }) => <option key={url} value={url}>{label}</option>)}
                        </select>
                      </label>
                    )}
                    {r.supplementary_sources?.some((source) => source.url !== r.after_url) && (
                      <details className="manual-supplementary-links">
                        <summary>Źródła uzupełniające</summary>
                        <ol>
                          {r.supplementary_sources.map((source) => {
                            const safeUrl = sanitizeHttpUrl(source.url);
                            if (!safeUrl || source.url === r.after_url) return null;
                            return (
                              <li key={`${source.label}:${safeUrl}`}>
                                <a href={safeUrl} target="_blank" rel="noopener noreferrer">{source.label}</a>
                              </li>
                            );
                          })}
                        </ol>
                      </details>
                    )}
                  </div>
                  <span className={`sec-chip ${r.error ? 'sec-chip-crit' : r.changed ? 'sec-chip-ok' : 'sec-chip-muted'}`}>
                    {r.error ? 'Błąd' : r.changed ? 'Nowy link' : 'OK'}
                  </span>
                </div>
              ))}
            </div>
            {bulkResult.dry_run && (
              <div className="manuals-approve-actions">
                <button type="button" className="btn-xs" disabled={busy} onClick={() => setBulkResult(null)}>Anuluj</button>
                <button type="button" className="btn-primary btn-xs" disabled={busy || approvedChanges.length === 0}
                  onClick={() => void applyManualUpdates()}>
                  <Check size={12} /> Zatwierdź wybrane ({approvedChanges.length})
                </button>
              </div>
            )}
          </div>
        )}

        {/* Manuals Table */}
        <div className="sec-table-wrap" style={{ maxHeight: 'calc(100vh - 330px)' }}>
          <table className="sec-table">
            <thead>
              <tr>
                <th style={{ width: 32 }}>
                  <input
                    type="checkbox"
                    aria-label="Zaznacz wszystkie widoczne"
                    checked={items.length > 0 && selectedIds.length >= Math.min(items.length, 50)}
                    onChange={(e) => (e.target.checked ? selectAllVisible() : setSelectedIds([]))}
                  />
                </th>
                <th>Typ</th>
                <th>Komponent / Reguła</th>
                <th>Kategoria</th>
                <th>Adres dokumentacji</th>
                <th>Status</th>
                <th>Akcje</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="sec-muted" style={{ textAlign: 'center', padding: 24 }}>
                    Brak manuali pasujących do wybranych filtrów.
                  </td>
                </tr>
              ) : (
                items.map((item) => {
                  const hm = healthMeta(item.health_status, item.http_status);
                  const isEditing = editingId === item.id;
                  const safeUrl = sanitizeHttpUrl(item.doc_url);
                  return (
                    <tr key={item.id} className={selectedIds.includes(item.id) ? 'is-selected' : ''}>
                      <td>
                        <input
                          type="checkbox"
                          checked={selectedIds.includes(item.id)}
                          onChange={() => toggleSelect(item.id)}
                        />
                      </td>
                      <td>
                        <span className={`sec-chip ${item.target_kind === 'component' ? 'sec-chip-info' : 'sec-chip-warn'}`}>
                          {item.target_kind === 'component' ? 'Komponent' : 'Błąd konfig.'}
                        </span>
                      </td>
                      <td>
                        <div className="sec-finding-title">{item.label}</div>
                        <small className="sec-muted"><code>{item.target_key}</code></small>
                      </td>
                      <td><small>{item.category}</small></td>
                      <td style={{ minWidth: 280 }}>
                        {isEditing ? (
                          <div className="manuals-inline-editor">
                            <input
                              type="url"
                              value={editUrl}
                              onChange={(e) => setEditUrl(e.target.value)}
                              placeholder="https://docs.example.com/..."
                            />
                            <input
                              type="text"
                              value={editNotes}
                              onChange={(e) => setEditNotes(e.target.value)}
                              placeholder="Opcjonalna notatka (np. firmowe wiki)..."
                            />
                            <div className="sec-inline-btns">
                              <button
                                type="button"
                                className="btn-xs btn-primary"
                                disabled={busy}
                                onClick={() => void handleSaveEdit(item.id)}
                              >
                                <Check size={11} /> Zapisz
                              </button>
                              <button type="button" className="btn-xs" onClick={() => setEditingId(null)}>
                                Anuluj
                              </button>
                            </div>
                          </div>
                        ) : (
                          <div className="manuals-url-cell">
                            {safeUrl ? (
                              <a
                                href={safeUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="manual-link-anchor"
                                title={safeUrl}
                              >
                                <span>{shortDomain(safeUrl)}</span>
                                <ExternalLink size={11} />
                              </a>
                            ) : (
                              <span className="sec-muted">Brak adresu</span>
                            )}
                            <small className="manuals-full-url" title={item.doc_url}>{item.doc_url}</small>
                            <div className="manuals-badges-row">
                              {item.is_custom && <span className="manual-custom-pill">Własny ({item.source})</span>}
                              {item.notes && <small className="sec-muted">{item.notes.slice(0, 90)}</small>}
                            </div>
                          </div>
                        )}
                      </td>
                      <td>
                        <span className={`sec-chip ${hm.cls}`}>{hm.label}</span>
                      </td>
                      <td>
                        <div className="sec-inline-btns">
                          <button
                            type="button"
                            className="btn-xs"
                            disabled={busy}
                            onClick={() => startEdit(item)}
                            title="Podłącz własny link dokumentacji"
                          >
                            <Edit3 size={11} /> Zmień
                          </button>
                          <button
                            type="button"
                            className="btn-xs btn-ai-accent"
                            disabled={busy}
                            onClick={() => void prepareManualUpdates(item.id)}
                            title="Wyszukaj oficjalną dokumentację przez AI dla tej pozycji"
                          >
                            <Bot size={11} /> AI
                          </button>
                          {item.is_custom && (
                            <button
                              type="button"
                              className="btn-xs"
                              disabled={busy}
                              onClick={() => void handleReset(item.id)}
                              title="Przywróć domyślny link katalogowy"
                            >
                              <RotateCcw size={11} />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
