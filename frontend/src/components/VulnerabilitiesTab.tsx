import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  ExternalLink,
  Flame,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Swords,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import { formatCvss } from '../utils/format';
import { sanitizeHttpUrl } from '../utils/safeUrl';
import type {
  InfraModel,
  ModelVulnerabilityMatchResponse,
  VulnerabilityCreatePayload,
  VulnerabilityListResponse,
  VulnerabilitySeverity,
  VulnerabilitySyncRun,
} from '../types/infratwin';

interface VulnerabilitiesTabProps {
  hasTwin: boolean;
  model: InfraModel;
  modelMatch: ModelVulnerabilityMatchResponse | null;
  onRefreshModelMatch: () => Promise<void>;
  onFocusComponent: (componentId: string) => void;
  onLaunchAttackWithCve: (cveId: string, componentId?: string) => void;
}

const SEVERITY_BADGE: Record<string, string> = {
  CRITICAL: 'sev-pill sev-critical',
  HIGH: 'sev-pill sev-high',
  MEDIUM: 'sev-pill sev-medium',
  LOW: 'sev-pill sev-low',
  UNKNOWN: 'sev-pill',
};

export function VulnerabilitiesTab({
  hasTwin,
  model,
  modelMatch,
  onRefreshModelMatch,
  onFocusComponent,
  onLaunchAttackWithCve,
}: VulnerabilitiesTabProps) {
  const [subView, setSubView] = useState<'model' | 'catalog'>(hasTwin ? 'model' : 'catalog');
  const [data, setData] = useState<VulnerabilityListResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [lastSync, setLastSync] = useState<VulnerabilitySyncRun | null>(null);
  const [err, setErr] = useState('');

  // Sync options
  const [srcKev, setSrcKev] = useState(true);
  const [srcNvd, setSrcNvd] = useState(true);
  const [srcOsv, setSrcOsv] = useState(true);
  const [onlyModelProducts, setOnlyModelProducts] = useState(true);

  // Filters
  const [q, setQ] = useState('');
  const [sevFilter, setSevFilter] = useState('');
  const [prodFilter, setProdFilter] = useState('');
  const [onlyKev, setOnlyKev] = useState(false);

  // Manual CVE modal
  const [addOpen, setAddOpen] = useState(false);
  const [form, setForm] = useState<VulnerabilityCreatePayload>({
    cve_id: 'CVE-2025-99999',
    title: '',
    description: '',
    product_key: 'postgresql',
    vendor: '',
    product_name: 'PostgreSQL',
    affected_versions: '*',
    cvss_score: 8.8,
    severity: 'HIGH',
    attack_vector: 'NETWORK',
    exploit_maturity: 'poc_public',
    cisa_kev: false,
    ransomware_use: false,
    cwe_id: 'CWE-89',
    impact_types: ['rce', 'data_exfiltration'],
    remediation: '',
    references: [],
  });

  const loadCatalog = async () => {
    setLoading(true);
    setErr('');
    try {
      const res = await api.listVulnerabilities({
        q: q || undefined,
        severity: sevFilter || undefined,
        product_key: prodFilter || undefined,
        cisa_kev: onlyKev ? true : undefined,
        limit: 300,
      });
      setData(res);
      if (res.recent_syncs.length > 0 && !lastSync) {
        setLastSync(res.recent_syncs[0]);
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadCatalog();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sevFilter, prodFilter, onlyKev]);

  const modelProductKeys = useMemo(() => {
    const keys = new Set<string>();
    for (const c of model.components) {
      keys.add(c.type_key);
      if (typeof c.properties.cve_product === 'string' && c.properties.cve_product.trim()) {
        keys.add(c.properties.cve_product.trim().toLowerCase());
      }
    }
    return Array.from(keys);
  }, [model.components]);

  const handleSync = async () => {
    const sources: ('CISA_KEV' | 'NVD' | 'OSV')[] = [];
    if (srcKev) sources.push('CISA_KEV');
    if (srcNvd) sources.push('NVD');
    if (srcOsv) sources.push('OSV');
    if (sources.length === 0) {
      setErr('Wybierz co najmniej jedno źródło danych (CISA KEV, NVD lub OSV).');
      return;
    }
    setSyncing(true);
    setErr('');
    try {
      const run = await api.syncVulnerabilities({
        sources,
        product_keys: onlyModelProducts && modelProductKeys.length > 0 ? modelProductKeys : [],
        max_per_product: 8,
      });
      setLastSync(run);
      await loadCatalog();
      if (hasTwin) {
        await onRefreshModelMatch();
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setSyncing(false);
    }
  };

  const handleCreateCve = async () => {
    if (!form.cve_id.trim() || !form.title.trim()) {
      setErr('Podaj identyfikator CVE oraz tytuł podatności.');
      return;
    }
    setLoading(true);
    setErr('');
    try {
      await api.addVulnerability(form);
      setAddOpen(false);
      await loadCatalog();
      if (hasTwin) await onRefreshModelMatch();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteCve = async (cveId: string) => {
    setErr('');
    try {
      await api.deleteVulnerability(cveId);
      await loadCatalog();
      if (hasTwin) await onRefreshModelMatch();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <div className="tab-page">
      <div className="tab-page-inner">
        <div className="tab-header-row">
          <div>
            <h2>
              <Database size={18} /> Baza podatności (Vulnerability Intelligence)
            </h2>
            <p className="muted-text">
              Agregacja podatności z oficjalnych źródeł: <strong>CISA KEV</strong>,{' '}
              <strong>NIST NVD API v2.0</strong> oraz <strong>OSV.dev</strong> (GitHub/PyPI/npm/Debian/Ubuntu/Go) + automatyczne skanowanie komponentów modelu.
            </p>
          </div>
          <div className="tab-header-actions">
            <button onClick={() => setAddOpen(true)}>
              <Plus size={14} /> Dodaj własne CVE
            </button>
            <button
              className="btn-primary"
              disabled={syncing}
              onClick={() => void handleSync()}
            >
              <RefreshCw size={14} className={syncing ? 'spin' : ''} />
              {syncing ? 'Pobieranie ze źródeł...' : 'Synchronizuj źródła online'}
            </button>
          </div>
        </div>

        {err && <div className="inline-error">{err}</div>}

        {/* KPI Bar */}
        <div className="kpi-grid">
          <div className="kpi-card">
            <span>Podatności w bazie</span>
            <strong>{data?.stats.total ?? '-'}</strong>
            <small>
              Krytyczne: {data?.stats.critical ?? 0} · Wysokie: {data?.stats.high ?? 0}
            </small>
          </div>
          <div className="kpi-card">
            <span>CISA KEV (aktywne eksploity)</span>
            <strong className="text-crit">{data?.stats.cisa_kev ?? 0}</strong>
            <small>Potwierdzone ataki w środowisku produkcyjnym</small>
          </div>
          <div className="kpi-card">
            <span>Dopasowania w bieżącym modelu</span>
            <strong className={(modelMatch?.summary.total_matched_cves ?? 0) > 0 ? 'text-warn' : 'text-ok'}>
              {hasTwin ? modelMatch?.summary.total_matched_cves ?? 0 : 'Brak modelu'}
            </strong>
            <small>
              {hasTwin
                ? `Podatne komponenty: ${modelMatch?.summary.vulnerable_components ?? 0} · Luki konfig.: ${modelMatch?.summary.misconfiguration_count ?? 0}`
                : 'Wybierz model, aby przeskanować komponenty'}
            </small>
          </div>
          <div className="kpi-card">
            <span>Security Posture Score</span>
            <strong
              className={
                !hasTwin
                  ? ''
                  : (modelMatch?.summary.security_posture_score ?? 100) >= 75
                  ? 'text-ok'
                  : (modelMatch?.summary.security_posture_score ?? 100) >= 45
                  ? 'text-warn'
                  : 'text-crit'
              }
            >
              {hasTwin ? `${modelMatch?.summary.security_posture_score ?? 100} / 100` : '-'}
            </strong>
            <small>Ocena odporności konfiguracji i wersji</small>
          </div>
        </div>

        {/* Multi-Source Sync Bar */}
        <div className="sync-panel">
          <div className="sync-sources-row">
            <span className="sync-label">Źródła synchronizacji:</span>
            <label className="check-pill">
              <input type="checkbox" checked={srcKev} onChange={(e) => setSrcKev(e.target.checked)} />
              <span>CISA KEV (US-CERT)</span>
            </label>
            <label className="check-pill">
              <input type="checkbox" checked={srcNvd} onChange={(e) => setSrcNvd(e.target.checked)} />
              <span>NIST NVD API v2.0</span>
            </label>
            <label className="check-pill">
              <input type="checkbox" checked={srcOsv} onChange={(e) => setSrcOsv(e.target.checked)} />
              <span>OSV.dev (Google / GHSA)</span>
            </label>
            {hasTwin && modelProductKeys.length > 0 && (
              <label className="check-pill">
                <input
                  type="checkbox"
                  checked={onlyModelProducts}
                  onChange={(e) => setOnlyModelProducts(e.target.checked)}
                />
                <span>Tylko technologie z modelu ({modelProductKeys.length})</span>
              </label>
            )}
          </div>

          {lastSync && (
            <div className="sync-status-strip">
              <span>
                Ostatnia synchronizacja: <strong>{lastSync.status.toUpperCase()}</strong> ·
                zaktualizowano <strong>{lastSync.total_upserted}</strong> wpisów
              </span>
              <div className="sync-stats-badges">
                {Object.entries(lastSync.source_stats).map(([src, st]) => (
                  <span
                    key={src}
                    className={`chip ${st.status === 'ok' ? 'chip-cost' : 'chip-crit'}`}
                    title={st.error || `Pobrano: ${st.fetched}, zapisano: ${st.upserted}`}
                  >
                    {src}: {st.status === 'ok' ? `+${st.upserted}` : 'błąd'}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Sub-view switcher */}
        <div className="subtab-bar">
          <button
            className={subView === 'model' ? 'btn-active' : ''}
            onClick={() => setSubView('model')}
          >
            <ShieldAlert size={14} /> Skan bieżącego modelu ({modelMatch?.summary.total_matched_cves ?? 0} CVE ·{' '}
            {modelMatch?.summary.misconfiguration_count ?? 0} luk)
          </button>
          <button
            className={subView === 'catalog' ? 'btn-active' : ''}
            onClick={() => setSubView('catalog')}
          >
            <Database size={14} /> Cały katalog podatności ({data?.items.length ?? 0})
          </button>
        </div>

        {subView === 'model' ? (
          !hasTwin ? (
            <div className="empty-card">
              Wybierz projekt, środowisko i wariant modelu w pasku powyżej (lub utwórz projekt z gotowego szablonu w zakładce Edytor modelu), aby automatycznie dopasować podatności CVE i wykryć niezabezpieczone fragmenty.
            </div>
          ) : (
            <div className="vuln-model-grid">
              {/* Matched CVEs per component */}
              <section className="panel-card">
                <div className="dock-title-row">
                  <h3>Podatności CVE dopasowane do komponentów modelu</h3>
                  <button className="btn-xs" onClick={() => void onRefreshModelMatch()}>
                    <RefreshCw size={12} /> Przeskanuj ponownie
                  </button>
                </div>
                {modelMatch && modelMatch.components.some((c) => c.vulnerability_count > 0) ? (
                  <div className="matched-comp-list">
                    {modelMatch.components
                      .filter((c) => c.vulnerability_count > 0)
                      .map((comp) => (
                        <div key={comp.component_id} className="matched-comp-card">
                          <div className="matched-comp-head">
                            <div>
                              <button
                                className="link-btn"
                                style={{ fontWeight: 650, fontSize: 13 }}
                                onClick={() => onFocusComponent(comp.component_id)}
                              >
                                {comp.component_name}
                              </button>
                              <span className="muted-text" style={{ marginLeft: 8 }}>
                                {comp.type_key}
                                {comp.version ? ` · v${comp.version}` : ''}
                                {comp.exposed_public ? ' · PUBLICZNY' : ''}
                              </span>
                            </div>
                            <span className="chip chip-crit">
                              {comp.vulnerability_count} CVE · max CVSS {formatCvss(comp.max_cvss)}
                            </span>
                          </div>
                          <div className="cve-mini-list">
                            {comp.vulnerabilities.map((v) => (
                              <div key={v.cve_id} className="cve-mini-row">
                                <div className="cve-mini-main">
                                  <span className={SEVERITY_BADGE[v.severity] || 'sev-pill'}>
                                    {v.severity} {formatCvss(v.cvss_score)}
                                  </span>
                                  <strong>{v.cve_id}</strong>
                                  {v.cisa_kev && (
                                    <span className="chip chip-crit" title="CISA Known Exploited Vulnerability">
                                      <Flame size={10} /> KEV
                                    </span>
                                  )}
                                  {v.ransomware_use && <span className="chip chip-warn">Ransomware</span>}
                                  <span className="cve-title-trunc">{v.title}</span>
                                </div>
                                <div className="cve-mini-actions">
                                  <button
                                    className="btn-xs"
                                    onClick={() => onLaunchAttackWithCve(v.cve_id, comp.component_id)}
                                    title="Symuluj atak z użyciem tej podatności"
                                  >
                                    <Swords size={11} /> Atakuj
                                  </button>
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      ))}
                  </div>
                ) : (
                  <div className="ok-banner">
                    <CheckCircle2 size={15} /> Brak dopasowanych podatności CVE dla obecnych wersji i poziomu aktualizacji komponentów.
                  </div>
                )}
              </section>

              {/* Security Misconfigurations */}
              <section className="panel-card">
                <div className="dock-title-row">
                  <h3>Niezabezpieczone fragmenty i luki konfiguracyjne</h3>
                  <span className="count-pill">{modelMatch?.misconfigurations.length ?? 0}</span>
                </div>
                {modelMatch && modelMatch.misconfigurations.length > 0 ? (
                  <div className="issues-list">
                    {modelMatch.misconfigurations.map((m) => (
                      <div
                        key={m.id}
                        className={`issue-item sev-${
                          m.severity === 'CRITICAL' ? 'error' : m.severity === 'HIGH' ? 'warning' : 'info'
                        }`}
                      >
                        <AlertTriangle size={15} />
                        <div>
                          <div className="issue-code">
                            {m.severity} · {m.code} · {m.component_name}
                          </div>
                          <strong>{m.title}</strong>
                          <p>{m.detail}</p>
                        </div>
                        <button
                          className="btn-xs"
                          onClick={() => onFocusComponent(m.component_id)}
                        >
                          Edytuj
                        </button>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="ok-banner">
                    <ShieldCheck size={15} /> Brak wykrytych luk konfiguracyjnych (TLS, WAF, auth, szyfrowanie, backup).
                  </div>
                )}
              </section>
            </div>
          )
        ) : (
          <section className="panel-card">
            <div className="catalog-filters">
              <div className="search-box" style={{ flex: 2, minWidth: 220 }}>
                <Search size={14} />
                <input
                  placeholder="Szukaj CVE, produktu, opisu..."
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && void loadCatalog()}
                />
                {q && (
                  <button className="clear-search" onClick={() => setQ('')}>
                    <X size={12} />
                  </button>
                )}
              </div>
              <select value={prodFilter} onChange={(e) => setProdFilter(e.target.value)} style={{ flex: 1 }}>
                <option value="">Wszystkie produkty</option>
                {(data?.stats.supported_products ?? []).map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
              <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} style={{ flex: 1 }}>
                <option value="">Wszystkie poziomy</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
                <option value="UNKNOWN">UNKNOWN</option>
              </select>
              <label className="check-pill">
                <input type="checkbox" checked={onlyKev} onChange={(e) => setOnlyKev(e.target.checked)} />
                <span>Tylko CISA KEV</span>
              </label>
              <button onClick={() => void loadCatalog()} disabled={loading}>
                Szukaj
              </button>
            </div>

            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>CVE / ID</th>
                    <th>Produkt / Wersje</th>
                    <th>CVSS / Poziom</th>
                    <th>Źródła</th>
                    <th>Opis i skutki</th>
                    <th>Akcje</th>
                  </tr>
                </thead>
                <tbody>
                  {(data?.items ?? []).map((v) => (
                    <tr key={v.cve_id}>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <strong>{v.cve_id}</strong>
                        <div className="chip-row-mini">
                          {v.cisa_kev && <span className="chip chip-crit">CISA KEV</span>}
                          {v.ransomware_use && <span className="chip chip-warn">Ransomware</span>}
                        </div>
                        {v.published_at && <small className="muted-text">{v.published_at}</small>}
                      </td>
                      <td>
                        <strong>{v.product_name || v.product_key}</strong>
                        <div>
                          <small className="muted-text">
                            key: <code>{v.product_key}</code> · {v.affected_versions}
                          </small>
                        </div>
                      </td>
                      <td>
                        <span className={SEVERITY_BADGE[v.severity] || 'sev-pill'}>
                          {v.severity} · {formatCvss(v.cvss_score)}
                        </span>
                        <div>
                          <small className="muted-text">{v.attack_vector}</small>
                        </div>
                      </td>
                      <td>
                        <div className="chip-row-mini">
                          {v.sources.map((s) => (
                            <span key={s} className="chip chip-accent">
                              {s}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td style={{ maxWidth: 420 }}>
                        <div style={{ fontWeight: 600 }}>{v.title}</div>
                        <small className="muted-text">{v.description.slice(0, 180)}{v.description.length > 180 ? '…' : ''}</small>
                        {v.remediation && (
                          <div style={{ marginTop: 4, fontSize: 11, color: 'var(--ok-text)' }}>
                            Naprawa: {v.remediation.slice(0, 140)}
                          </div>
                        )}
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <div style={{ display: 'flex', gap: 4 }}>
                          {hasTwin && (
                            <button
                              className="btn-xs"
                              onClick={() => onLaunchAttackWithCve(v.cve_id)}
                              title="Użyj w symulacji ataku"
                            >
                              <Swords size={12} />
                            </button>
                          )}
                          {(() => {
                            const safeRef = sanitizeHttpUrl(v.references[0]);
                            return safeRef ? (
                              <a
                                className="btn-xs link-chip"
                                href={safeRef}
                                target="_blank"
                                rel="noopener noreferrer"
                                title="Otwórz źródło"
                              >
                                <ExternalLink size={12} />
                              </a>
                            ) : null;
                          })()}
                          <button
                            className="btn-xs icon-btn-danger"
                            onClick={() => void handleDeleteCve(v.cve_id)}
                            title="Usuń z lokalnej bazy"
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </div>

      {/* Add Manual CVE Modal */}
      {addOpen && (
        <div className="modal-backdrop" onClick={() => setAddOpen(false)}>
          <div className="modal-card modal-md" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Dodaj własną podatność (CVE / Zero-Day)</h3>
              <button className="icon-btn" onClick={() => setAddOpen(false)}>
                <X size={15} />
              </button>
            </div>
            <div className="modal-body">
              <div className="two-col-grid">
                <label className="prop-field">
                  <span>Identyfikator CVE *</span>
                  <input
                    value={form.cve_id}
                    onChange={(e) => setForm({ ...form, cve_id: e.target.value })}
                  />
                </label>
                <label className="prop-field">
                  <span>Klucz produktu (type_key) *</span>
                  <select
                    value={form.product_key}
                    onChange={(e) => setForm({ ...form, product_key: e.target.value, product_name: e.target.value })}
                  >
                    {(data?.stats.supported_products ?? ['postgresql', 'nginx', 'fastapi', 'redis']).map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <label className="prop-field">
                <span>Tytuł podatności *</span>
                <input
                  value={form.title}
                  placeholder="np. Custom SQL Injection w module raportowania"
                  onChange={(e) => setForm({ ...form, title: e.target.value })}
                />
              </label>
              <label className="prop-field">
                <span>Opis</span>
                <textarea
                  rows={3}
                  value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })}
                />
              </label>
              <div className="three-col-grid">
                <label className="prop-field">
                  <span>CVSS (0-10)</span>
                  <input
                    type="number"
                    min={0}
                    max={10}
                    step={0.1}
                    value={form.cvss_score ?? ''}
                    onChange={(e) => {
                      const raw = e.target.value;
                      const parsed = raw === '' ? null : Number(raw);
                      setForm({
                        ...form,
                        cvss_score: parsed !== null && Number.isFinite(parsed) ? parsed : null,
                      });
                    }}
                  />
                </label>
                <label className="prop-field">
                  <span>Poziom</span>
                  <select
                    value={form.severity}
                    onChange={(e) => setForm({ ...form, severity: e.target.value as VulnerabilitySeverity })}
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                    <option value="UNKNOWN">UNKNOWN</option>
                  </select>
                </label>
                <label className="prop-field">
                  <span>Podatne wersje</span>
                  <input
                    value={form.affected_versions}
                    placeholder="np. <17.3 lub *"
                    onChange={(e) => setForm({ ...form, affected_versions: e.target.value })}
                  />
                </label>
              </div>
              <label className="prop-field">
                <span>Rekomendacja naprawy</span>
                <input
                  value={form.remediation}
                  placeholder="np. Zaktualizuj komponent i włącz WAF"
                  onChange={(e) => setForm({ ...form, remediation: e.target.value })}
                />
              </label>
              <div style={{ display: 'flex', gap: 14 }}>
                <label className="check-pill">
                  <input
                    type="checkbox"
                    checked={form.cisa_kev}
                    onChange={(e) => setForm({ ...form, cisa_kev: e.target.checked })}
                  />
                  <span>Aktywnie wykorzystywana (CISA KEV)</span>
                </label>
                <label className="check-pill">
                  <input
                    type="checkbox"
                    checked={form.ransomware_use}
                    onChange={(e) => setForm({ ...form, ransomware_use: e.target.checked })}
                  />
                  <span>Używana w ransomware</span>
                </label>
              </div>
            </div>
            <div className="modal-footer">
              <button onClick={() => setAddOpen(false)}>Anuluj</button>
              <button className="btn-primary" onClick={() => void handleCreateCve()}>
                Zapisz podatność
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
