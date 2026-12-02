import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Database,
  Edit3,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Swords,
  Trash2,
  Wrench,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  ComponentTypeDef,
  InfraModel,
  MisconfigurationCreatePayload,
  MisconfigurationListResponse,
  MisconfigurationRecord,
  ModelVulnerabilityMatchResponse,
  SeverityLevel,
} from '../types/infratwin';
import { loadAiConfig } from '../utils/aiConfig';
import { sanitizeHttpUrl } from '../utils/safeUrl';
import { ManualLinkControl } from './ManualLinkControl';

interface MisconfigurationsTabProps {
  hasTwin: boolean;
  model: InfraModel;
  types: ComponentTypeDef[];
  modelMatch: ModelVulnerabilityMatchResponse | null;
  onRefreshModelMatch: () => Promise<void>;
  onFocusComponent: (componentId: string) => void;
  onOpenComponentMisconfigs: (componentId: string) => void;
  onToggleMisconfigOnComponents: (componentIds: string[], code: string, enable: boolean) => void;
  onLaunchAttackOnComponent: (componentId: string) => void;
}

const SEVERITY_BADGE: Record<string, string> = {
  CRITICAL: 'sev-pill sev-critical',
  HIGH: 'sev-pill sev-high',
  MEDIUM: 'sev-pill sev-medium',
  LOW: 'sev-pill sev-low',
};

const IMPACT_OPTIONS: { key: string; label: string }[] = [
  { key: 'auth_bypass', label: 'Ominięcie uwierzytelniania' },
  { key: 'data_exfiltration', label: 'Wyciek danych' },
  { key: 'rce', label: 'Zdalne wykonanie kodu (RCE)' },
  { key: 'privilege_escalation', label: 'Eskalacja uprawnień' },
  { key: 'dos', label: 'Odmowa usługi (DoS)' },
  { key: 'ransomware', label: 'Ransomware / zniszczenie danych' },
];

const DEFAULT_AREAS = [
  'Uwierzytelnianie',
  'Sieć / Ekspozycja',
  'Kryptografia / TLS',
  'Uprawnienia / RBAC',
  'Odporność / Dane',
  'Logowanie / Audyt',
  'Konfiguracja',
  'Kontenery / Runtime',
];

const emptyForm = (): MisconfigurationCreatePayload => ({
  code: 'CUSTOM_MISCONFIG_01',
  product_key: 'postgresql',
  title: '',
  severity: 'HIGH',
  area: 'Uwierzytelnianie',
  source_ref: 'Własny standard bezpieczeństwa',
  detail: '',
  remediation: '',
  exploit_bonus: 0.28,
  impact_types: ['auth_bypass'],
  auto_hint: null,
  doc_url: '',
});

export function MisconfigurationsTab({
  hasTwin,
  model,
  types,
  modelMatch,
  onRefreshModelMatch,
  onFocusComponent,
  onOpenComponentMisconfigs,
  onToggleMisconfigOnComponents,
  onLaunchAttackOnComponent,
}: MisconfigurationsTabProps) {
  const [subView, setSubView] = useState<'catalog' | 'model'>(
    hasTwin && (modelMatch?.summary.misconfiguration_count ?? 0) > 0 ? 'model' : 'catalog'
  );
  const [data, setData] = useState<MisconfigurationListResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState('');
  const [notice, setNotice] = useState('');

  // Filters
  const [q, setQ] = useState('');
  const [sevFilter, setSevFilter] = useState('');
  const [prodFilter, setProdFilter] = useState('');
  const [areaFilter, setAreaFilter] = useState('');
  const [onlyCustom, setOnlyCustom] = useState(false);
  const [onlyModelTypes, setOnlyModelTypes] = useState(false);

  // Add / Edit modal
  const [modalOpen, setModalOpen] = useState(false);
  const [editingCode, setEditingCode] = useState<string | null>(null);
  const [form, setForm] = useState<MisconfigurationCreatePayload>(emptyForm);
  const [aiUrlBusy, setAiUrlBusy] = useState(false);

  const loadCatalog = async () => {
    setLoading(true);
    setErr('');
    try {
      const res = await api.listMisconfigurations({
        q: q.trim() || undefined,
        severity: sevFilter || undefined,
        product_key: prodFilter || undefined,
        area: areaFilter || undefined,
        only_custom: onlyCustom ? true : undefined,
        limit: 1000,
      });
      setData(res);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadCatalog();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sevFilter, prodFilter, areaFilter, onlyCustom]);

  const typeLabelMap = useMemo(() => {
    const m = new Map<string, string>();
    for (const t of types) {
      if (!m.has(t.key)) m.set(t.key, t.label);
    }
    return m;
  }, [types]);

  const modelTypeKeys = useMemo(() => {
    return new Set(model.components.map((c) => c.type_key));
  }, [model.components]);

  const activeInModelByCode = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const comp of model.components) {
      const raw = comp.properties.active_misconfigs;
      if (Array.isArray(raw)) {
        for (const code of raw) {
          if (typeof code === 'string') {
            const list = map.get(code) ?? [];
            list.push(comp.id);
            map.set(code, list);
          }
        }
      }
    }
    return map;
  }, [model.components]);

  const matchingComponentsFor = (productKey: string) => {
    if (productKey === '*') return model.components;
    return model.components.filter((c) => c.type_key === productKey);
  };

  const visibleItems = useMemo(() => {
    const list = data?.items ?? [];
    if (!onlyModelTypes || modelTypeKeys.size === 0) return list;
    return list.filter((it) => it.product_key === '*' || modelTypeKeys.has(it.product_key));
  }, [data?.items, onlyModelTypes, modelTypeKeys]);

  const allProductOptions = useMemo(() => {
    const keys = new Set<string>(['*']);
    for (const p of data?.stats.products ?? []) keys.add(p);
    for (const t of types) keys.add(t.key);
    return Array.from(keys).sort((a, b) => (a === '*' ? -1 : b === '*' ? 1 : a.localeCompare(b)));
  }, [data?.stats.products, types]);

  const openCreateModal = () => {
    setEditingCode(null);
    setForm({
      ...emptyForm(),
      product_key: prodFilter || (model.components[0]?.type_key ?? 'postgresql'),
    });
    setModalOpen(true);
  };

  const openEditModal = (item: MisconfigurationRecord) => {
    setEditingCode(item.code);
    setForm({
      code: item.code,
      product_key: item.product_key,
      title: item.title,
      severity: item.severity,
      area: item.area,
      source_ref: item.source_ref,
      detail: item.detail,
      remediation: item.remediation,
      exploit_bonus: item.exploit_bonus,
      impact_types: [...item.impact_types],
      auto_hint: item.auto_hint ?? null,
      doc_url: item.doc_url,
    });
    setModalOpen(true);
  };

  const handleSaveModal = async () => {
    if (!form.title.trim()) {
      setErr('Podaj tytuł błędu konfiguracyjnego.');
      return;
    }
    if (form.doc_url.trim() && !sanitizeHttpUrl(form.doc_url)) {
      setErr('Link dokumentacji musi być poprawnym adresem https:// lub http:// (bez niebezpiecznych schematów).');
      return;
    }
    setLoading(true);
    setErr('');
    setNotice('');
    try {
      if (editingCode) {
        const { code: _ignored, ...updatePayload } = form;
        await api.updateMisconfiguration(editingCode, updatePayload);
        setNotice(`Zaktualizowano błąd konfiguracyjny ${editingCode}.`);
      } else {
        if (!form.code.trim()) {
          setErr('Podaj unikalny kod błędu (np. CUSTOM_PG_PUBLIC).');
          setLoading(false);
          return;
        }
        const created = await api.createMisconfiguration(form);
        setNotice(`Dodano własny błąd konfiguracyjny ${created.code} do bazy.`);
      }
      setModalOpen(false);
      await loadCatalog();
      if (hasTwin) await onRefreshModelMatch();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  const handleUpdateRowManualUrl = async (item: MisconfigurationRecord, nextUrl: string | undefined) => {
    setErr('');
    try {
      const updated = await api.updateMisconfiguration(item.code, {
        doc_url: nextUrl ?? item.default_doc_url,
      });
      setData((prev) =>
        prev
          ? {
              ...prev,
              items: prev.items.map((x) => (x.code === item.code ? updated : x)),
            }
          : prev
      );
      setNotice(`Zapisano link dokumentacji dla ${item.code} w bazie błędów.`);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  const handleResetBuiltin = async (code: string) => {
    setErr('');
    try {
      await api.resetMisconfiguration(code);
      setNotice(`Przywrócono domyślne parametry błędu ${code}.`);
      await loadCatalog();
      if (hasTwin) await onRefreshModelMatch();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  const handleDelete = async (item: MisconfigurationRecord) => {
    setErr('');
    try {
      await api.deleteMisconfiguration(item.code);
      setNotice(`Usunięto błąd ${item.code} z bazy.`);
      await loadCatalog();
      if (hasTwin) await onRefreshModelMatch();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  const handleResolveFormUrlWithAi = async () => {
    setAiUrlBusy(true);
    setErr('');
    try {
      const cfg = loadAiConfig();
      const res = await api.resolveManualWithAi({
        target_kind: 'misconfig',
        type_key: form.product_key === '*' ? 'universal' : form.product_key,
        label: typeLabelMap.get(form.product_key) ?? form.product_key,
        misconfig_code: form.code,
        misconfig_title: form.title || form.code,
        source_ref: form.source_ref || null,
        broken_url: form.doc_url || null,
        provider: cfg.provider,
        api_key: cfg.provider !== 'local' ? cfg.apiKey.trim() || null : null,
        base_url: cfg.provider === 'openai_compatible' ? cfg.baseUrl.trim() || null : null,
        llm_model: cfg.provider !== 'local' ? cfg.llmModel.trim() || null : null,
      });
      setForm((prev) => ({ ...prev, doc_url: res.url }));
      setNotice(`AI zaproponowało manual: ${res.url}`);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setAiUrlBusy(false);
    }
  };

  const toggleImpact = (key: string) => {
    setForm((prev) => {
      const has = prev.impact_types.includes(key);
      const next = has ? prev.impact_types.filter((x) => x !== key) : [...prev.impact_types, key];
      return { ...prev, impact_types: next.length > 0 ? next : ['auth_bypass'] };
    });
  };

  const modelMisconfigs = modelMatch?.misconfigurations ?? [];

  return (
    <div className="tab-page">
      <div className="tab-page-inner">
        <div className="tab-header-row">
          <div>
            <h2>
              <SlidersHorizontal size={18} /> Baza błędów konfiguracyjnych (CIS · OWASP · Vendor Docs)
            </h2>
            <p className="muted-text">
              Centralny katalog błędów konfiguracyjnych dla wszystkich komponentów z linkami do dokumentacji, wpływem
              na prawdopodobieństwo przełamania i bezpośrednią integracją ze skanerem oraz symulatorem ataków.
            </p>
          </div>
          <div className="tab-header-actions">
            <button onClick={() => void loadCatalog()} disabled={loading}>
              <RefreshCw size={14} className={loading ? 'spin' : ''} /> Odśwież
            </button>
            <button className="btn-primary" onClick={openCreateModal}>
              <Plus size={14} /> Dodaj własny błąd
            </button>
          </div>
        </div>

        {err && <div className="inline-error">{err}</div>}
        {notice && (
          <div className="misconfig-notice-bar">
            <span>{notice}</span>
            <button className="icon-btn" style={{ width: 24, height: 24, minWidth: 24, minHeight: 24 }} onClick={() => setNotice('')} title="Zamknij">
              <X size={13} />
            </button>
          </div>
        )}

        {/* KPI Bar - aligned 4-card layout matching Baza podatności */}
        <div className="kpi-grid">
          <div className="kpi-card">
            <span>Błędy w bazie</span>
            <strong>{data?.stats.total ?? '-'}</strong>
            <small>
              Krytyczne: {data?.stats.critical ?? 0} · Wysokie: {data?.stats.high ?? 0} · Pozostałe:{' '}
              {(data?.stats.medium ?? 0) + (data?.stats.low ?? 0)}
            </small>
          </div>
          <div className="kpi-card">
            <span>Krytyczne (CRITICAL)</span>
            <strong className="text-crit">{data?.stats.critical ?? 0}</strong>
            <small>Najwyższe ryzyko przełamania i eskalacji</small>
          </div>
          <div className="kpi-card">
            <span>Własne reguły i pokrycie</span>
            <strong>{data?.stats.custom_count ?? 0}</strong>
            <small>Pokrywa {data?.stats.products.length ?? 0} produktów / klas komponentów</small>
          </div>
          <div className="kpi-card">
            <span>Wykryte / aktywne w modelu</span>
            <strong className={!hasTwin ? '' : modelMisconfigs.length > 0 ? 'text-warn' : 'text-ok'}>
              {hasTwin ? modelMisconfigs.length : 'Brak modelu'}
            </strong>
            <small>
              {hasTwin
                ? 'Aktywne luki w otwartym wariancie modelu'
                : 'Otwórz model, aby skanować i przełączać błędy'}
            </small>
          </div>
        </div>

        {/* Sub-view switcher */}
        <div className="subtab-bar">
          <button
            className={subView === 'model' ? 'btn-active' : ''}
            onClick={() => setSubView('model')}
          >
            <ShieldAlert size={14} /> Aktywne w bieżącym modelu ({modelMisconfigs.length})
          </button>
          <button
            className={subView === 'catalog' ? 'btn-active' : ''}
            onClick={() => setSubView('catalog')}
          >
            <Database size={14} /> Cały katalog błędów ({visibleItems.length})
          </button>
        </div>

        {subView === 'model' ? (
          !hasTwin ? (
            <div className="empty-card">
              Wybierz projekt, środowisko i wariant modelu w pasku powyżej (lub utwórz projekt z gotowego szablonu w
              zakładce Edytor modelu), aby zobaczyć wykryte i włączone błędy konfiguracyjne.
            </div>
          ) : (
            <section className="panel-card">
              <div className="dock-title-row">
                <h3>Błędy konfiguracyjne wykryte i aktywne w bieżącym modelu</h3>
                <button className="btn-xs" onClick={() => void onRefreshModelMatch()}>
                  <RefreshCw size={12} /> Przeskanuj ponownie
                </button>
              </div>
              {modelMisconfigs.length > 0 ? (
                <div className="misconfig-db-list">
                  {modelMisconfigs.map((m) => {
                    const isExplicit = (activeInModelByCode.get(m.code) ?? []).includes(m.component_id);
                    const catalogMatch = data?.items.find((it) => it.code === m.code);
                    return (
                      <div key={m.id} className="misconfig-db-card">
                        <div className="misconfig-db-head">
                          <div className="misconfig-db-head-left">
                            <span className={SEVERITY_BADGE[m.severity] || 'sev-pill'}>{m.severity}</span>
                            <code className="misconfig-code-pill">{m.code}</code>
                            <strong>{m.title}</strong>
                          </div>
                          <span className="chip chip-warn">
                            +{Math.round(m.exploit_bonus * 100)}% do przełamania
                          </span>
                        </div>
                        <p className="misconfig-db-detail">{m.detail}</p>
                        {catalogMatch && (
                          <ManualLinkControl
                            targetKind="misconfig"
                            typeKey={catalogMatch.product_key === '*' ? 'universal' : catalogMatch.product_key}
                            label={typeLabelMap.get(catalogMatch.product_key) ?? catalogMatch.product_key}
                            misconfigCode={catalogMatch.code}
                            misconfigTitle={catalogMatch.title}
                            sourceRef={catalogMatch.source_ref}
                            defaultUrl={catalogMatch.default_doc_url}
                            customUrl={
                              catalogMatch.doc_url !== catalogMatch.default_doc_url
                                ? catalogMatch.doc_url
                                : undefined
                            }
                            compact
                            onChangeUrl={(next) => void handleUpdateRowManualUrl(catalogMatch, next)}
                          />
                        )}
                        <div className="misconfig-db-foot">
                          <span className="muted-text" style={{ fontSize: 12 }}>
                            Komponent:{' '}
                            <button className="link-btn" onClick={() => onFocusComponent(m.component_id)}>
                              {m.component_name}
                            </button>
                          </span>
                          <div className="misconfig-db-actions">
                            <button
                              className="btn-xs"
                              onClick={() => onOpenComponentMisconfigs(m.component_id)}
                              title="Otwórz zakładkę Błędy konfig. tego komponentu"
                            >
                              <Wrench size={12} /> Konfiguracja
                            </button>
                            {isExplicit && (
                              <button
                                className="btn-xs"
                                onClick={() => onToggleMisconfigOnComponents([m.component_id], m.code, false)}
                                title="Wyłącz ten błąd na komponencie (Hardening)"
                              >
                                <CheckCircle2 size={12} /> Wyłącz błąd
                              </button>
                            )}
                            <button
                              className="btn-xs"
                              onClick={() => onLaunchAttackOnComponent(m.component_id)}
                              title="Uruchom symulację ataku z tego komponentu"
                            >
                              <Swords size={12} /> Atakuj
                            </button>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="ok-banner">
                  <ShieldCheck size={15} /> Brak wykrytych ani aktywnych błędów konfiguracyjnych w bieżącym modelu.
                  Przejdź do „Cały katalog błędów”, aby zasymulować konkretne luki na komponentach.
                </div>
              )}
            </section>
          )
        ) : (
          <section className="panel-card">
            {/* Clean horizontal filter bar matching Baza podatności */}
            <div className="catalog-filters">
              <div className="search-box" style={{ flex: 2, minWidth: 220 }}>
                <Search size={14} />
                <input
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && void loadCatalog()}
                  placeholder="Szukaj kodu, produktu, tytułu, CIS/OWASP..."
                />
                {q && (
                  <button className="clear-search" onClick={() => setQ('')}>
                    <X size={12} />
                  </button>
                )}
              </div>
              <select
                value={prodFilter}
                onChange={(e) => setProdFilter(e.target.value)}
                style={{ flex: 1, minWidth: 150 }}
              >
                <option value="">Wszystkie komponenty</option>
                {(data?.stats.products ?? []).map((p) => (
                  <option key={p} value={p}>
                    {p === '*' ? '* (Uniwersalne)' : `${typeLabelMap.get(p) ?? p}`}
                  </option>
                ))}
              </select>
              <select
                value={sevFilter}
                onChange={(e) => setSevFilter(e.target.value)}
                style={{ flex: 0.8, minWidth: 130 }}
              >
                <option value="">Wszystkie poziomy</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
              <select
                value={areaFilter}
                onChange={(e) => setAreaFilter(e.target.value)}
                style={{ flex: 0.9, minWidth: 145 }}
              >
                <option value="">Wszystkie obszary</option>
                {(data?.stats.areas ?? DEFAULT_AREAS).map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </select>
              <label className="check-pill">
                <input
                  type="checkbox"
                  checked={onlyCustom}
                  onChange={(e) => setOnlyCustom(e.target.checked)}
                />
                <span>Tylko własne</span>
              </label>
              {hasTwin && modelTypeKeys.size > 0 && (
                <label className="check-pill">
                  <input
                    type="checkbox"
                    checked={onlyModelTypes}
                    onChange={(e) => setOnlyModelTypes(e.target.checked)}
                  />
                  <span>Tylko z modelu</span>
                </label>
              )}
              <button onClick={() => void loadCatalog()} disabled={loading}>
                Szukaj
              </button>
            </div>

            <div className="table-scroll">
              <table className="data-table misconfig-table">
                <thead>
                  <tr>
                    <th style={{ width: '19%' }}>Kod / Komponent</th>
                    <th style={{ width: '13%' }}>Poziom / Wpływ</th>
                    <th style={{ width: '15%' }}>Obszar / Źródło</th>
                    <th>Opis, naprawa i dokumentacja</th>
                    <th style={{ width: '1%' }}>Akcje</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleItems.map((item) => {
                    const matchingComps = hasTwin ? matchingComponentsFor(item.product_key) : [];
                    const activeIds = activeInModelByCode.get(item.code) ?? [];
                    const isActiveInModel = activeIds.length > 0;
                    const prodLabel =
                      item.product_key === '*'
                        ? 'Uniwersalny (*)'
                        : typeLabelMap.get(item.product_key) ?? item.product_key;
                    const urlChanged =
                      item.doc_url.trim() !== item.default_doc_url.trim() && item.doc_url.trim().length > 0;

                    return (
                      <tr key={item.code}>
                        <td>
                          <strong className="misconfig-code-cell">{item.code}</strong>
                          <div className="misconfig-prod-sub">
                            {prodLabel}
                            {item.product_key !== '*' && (
                              <>
                                {' · '}
                                <code>{item.product_key}</code>
                              </>
                            )}
                          </div>
                          {(item.is_custom || isActiveInModel) && (
                            <div className="chip-row-mini" style={{ marginTop: 4 }}>
                              {item.is_custom && <span className="chip chip-accent">WŁASNY</span>}
                              {isActiveInModel && (
                                <span className="chip chip-warn">Aktywny ({activeIds.length})</span>
                              )}
                            </div>
                          )}
                        </td>
                        <td>
                          <span className={SEVERITY_BADGE[item.severity] || 'sev-pill'}>
                            {item.severity} · +{Math.round(item.exploit_bonus * 100)}%
                          </span>
                          {item.impact_types.length > 0 && (
                            <div className="chip-row-mini" style={{ marginTop: 5 }}>
                              {item.impact_types.map((imp) => (
                                <span key={imp} className="chip">
                                  {imp}
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                        <td>
                          <div style={{ fontWeight: 600, fontSize: 12 }}>{item.area}</div>
                          <small className="muted-text">{item.source_ref || '-'}</small>
                        </td>
                        <td>
                          <div style={{ fontWeight: 600, marginBottom: 2 }}>{item.title}</div>
                          {item.detail && (
                            <small className="muted-text" style={{ display: 'block', lineHeight: 1.4 }}>
                              {item.detail}
                            </small>
                          )}
                          {item.remediation && (
                            <div className="misconfig-remediation-line">
                              Naprawa: {item.remediation}
                            </div>
                          )}
                          <ManualLinkControl
                            targetKind="misconfig"
                            typeKey={item.product_key === '*' ? 'universal' : item.product_key}
                            label={prodLabel}
                            misconfigCode={item.code}
                            misconfigTitle={item.title}
                            sourceRef={item.source_ref}
                            defaultUrl={item.default_doc_url}
                            customUrl={urlChanged ? item.doc_url : undefined}
                            compact
                            onChangeUrl={(next) => void handleUpdateRowManualUrl(item, next)}
                          />
                        </td>
                        <td style={{ whiteSpace: 'nowrap' }}>
                          <div className="misconfig-row-actions">
                            {hasTwin && matchingComps.length > 0 && (
                              <button
                                className={isActiveInModel ? 'btn-xs btn-active' : 'btn-xs btn-primary'}
                                onClick={() =>
                                  onToggleMisconfigOnComponents(
                                    matchingComps.map((c) => c.id),
                                    item.code,
                                    !isActiveInModel
                                  )
                                }
                                title={
                                  isActiveInModel
                                    ? `Wyłącz błąd na: ${matchingComps.map((c) => c.name).join(', ')}`
                                    : `Włącz błąd na: ${matchingComps.map((c) => c.name).join(', ')}`
                                }
                              >
                                {isActiveInModel ? (
                                  <>
                                    <CheckCircle2 size={12} /> Wyłącz
                                  </>
                                ) : (
                                  <>
                                    <AlertTriangle size={12} /> Włącz ({matchingComps.length})
                                  </>
                                )}
                              </button>
                            )}
                            <div className="misconfig-row-icon-btns">
                              <button
                                className="btn-xs"
                                onClick={() => openEditModal(item)}
                                title="Edytuj błąd konfiguracyjny"
                              >
                                <Edit3 size={12} />
                              </button>
                              {item.is_builtin && (
                                <button
                                  className="btn-xs"
                                  onClick={() => void handleResetBuiltin(item.code)}
                                  title="Przywróć domyślne wartości z katalogu"
                                >
                                  <RotateCcw size={12} />
                                </button>
                              )}
                              <button
                                className="btn-xs icon-btn-danger"
                                onClick={() => void handleDelete(item)}
                                title="Usuń z lokalnej bazy"
                              >
                                <Trash2 size={12} />
                              </button>
                            </div>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                  {visibleItems.length === 0 && (
                    <tr>
                      <td colSpan={5} style={{ textAlign: 'center', padding: 24 }} className="muted-text">
                        Brak błędów konfiguracyjnych spełniających wybrane filtry.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </div>

      {/* Add / Edit Misconfiguration Modal */}
      {modalOpen && (
        <div className="modal-backdrop" onClick={() => setModalOpen(false)}>
          <div className="modal-card modal-md" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>
                {editingCode
                  ? `Edytuj błąd konfiguracyjny: ${editingCode}`
                  : 'Dodaj własny błąd konfiguracyjny do bazy'}
              </h3>
              <button className="icon-btn" onClick={() => setModalOpen(false)}>
                <X size={15} />
              </button>
            </div>
            <div className="modal-body">
              <div className="two-col-grid">
                <label className="prop-field">
                  <span>Kod błędu (unikalny) *</span>
                  <input
                    value={form.code}
                    disabled={!!editingCode}
                    placeholder="np. CUSTOM_RMQ_OPEN_MGMT"
                    onChange={(e) => setForm({ ...form, code: e.target.value.toUpperCase() })}
                  />
                </label>
                <label className="prop-field">
                  <span>Komponent / produkt (type_key) *</span>
                  <select
                    value={form.product_key}
                    onChange={(e) => setForm({ ...form, product_key: e.target.value })}
                  >
                    {allProductOptions.map((pk) => (
                      <option key={pk} value={pk}>
                        {pk === '*'
                          ? '* (Uniwersalny - wszystkie komponenty)'
                          : `${typeLabelMap.get(pk) ?? pk} (${pk})`}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <label className="prop-field">
                <span>Tytuł błędu *</span>
                <input
                  value={form.title}
                  placeholder="np. Pozostawione konto administratora bez MFA na panelu zarządzania"
                  onChange={(e) => setForm({ ...form, title: e.target.value })}
                />
              </label>

              <div className="three-col-grid">
                <label className="prop-field">
                  <span>Poziom ryzyka</span>
                  <select
                    value={form.severity}
                    onChange={(e) => setForm({ ...form, severity: e.target.value as SeverityLevel })}
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                </label>
                <label className="prop-field">
                  <span>Obszar</span>
                  <input
                    list="misconfig-area-list"
                    value={form.area}
                    onChange={(e) => setForm({ ...form, area: e.target.value })}
                  />
                  <datalist id="misconfig-area-list">
                    {DEFAULT_AREAS.map((a) => (
                      <option key={a} value={a} />
                    ))}
                  </datalist>
                </label>
                <label className="prop-field">
                  <span>Bonus przełamania (0.01-0.65)</span>
                  <input
                    type="number"
                    min={0.01}
                    max={0.65}
                    step={0.02}
                    value={form.exploit_bonus}
                    onChange={(e) => setForm({ ...form, exploit_bonus: Number(e.target.value) })}
                  />
                </label>
              </div>

              <label className="prop-field">
                <span>Źródło / Benchmark (CIS, OWASP, dokumentacja)</span>
                <input
                  value={form.source_ref}
                  placeholder="np. CIS PostgreSQL Benchmark 3.1 / Wewnętrzna polityka"
                  onChange={(e) => setForm({ ...form, source_ref: e.target.value })}
                />
              </label>

              <label className="prop-field">
                <span>Opis techniczny błędu i ryzyka</span>
                <textarea
                  rows={3}
                  value={form.detail}
                  placeholder="Dlaczego ta konfiguracja jest groźna i jak atakujący może ją wykorzystać?"
                  onChange={(e) => setForm({ ...form, detail: e.target.value })}
                />
              </label>

              <label className="prop-field">
                <span>Zalecana naprawa (Hardening)</span>
                <textarea
                  rows={2}
                  value={form.remediation}
                  placeholder="Konkretne kroki konfiguracyjne lub polecenie naprawcze"
                  onChange={(e) => setForm({ ...form, remediation: e.target.value })}
                />
              </label>

              <label className="prop-field">
                <span>Link do dokumentacji / manuala (URL)</span>
                <div style={{ display: 'flex', gap: 6 }}>
                  <input
                    style={{ flex: 1 }}
                    value={form.doc_url}
                    placeholder="https://... (pozostaw puste, aby użyć domyślnego manuala komponentu)"
                    onChange={(e) => setForm({ ...form, doc_url: e.target.value })}
                  />
                  <button
                    type="button"
                    className="btn-xs"
                    disabled={aiUrlBusy}
                    onClick={() => void handleResolveFormUrlWithAi()}
                    title="Wyszukaj oficjalny manual przy pomocy skonfigurowanego asystenta AI"
                  >
                    <Bot size={12} /> {aiUrlBusy ? 'Szukam...' : 'Znajdź z AI'}
                  </button>
                </div>
              </label>

              <div className="prop-field">
                <span>Typy skutków (wektor w symulacji ataku)</span>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 4 }}>
                  {IMPACT_OPTIONS.map((imp) => (
                    <label key={imp.key} className="check-pill">
                      <input
                        type="checkbox"
                        checked={form.impact_types.includes(imp.key)}
                        onChange={() => toggleImpact(imp.key)}
                      />
                      <span>{imp.label}</span>
                    </label>
                  ))}
                </div>
              </div>
            </div>
            <div className="modal-footer">
              <button onClick={() => setModalOpen(false)}>Anuluj</button>
              <button className="btn-primary" disabled={loading} onClick={() => void handleSaveModal()}>
                {editingCode ? 'Zapisz zmiany' : 'Dodaj do bazy'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
