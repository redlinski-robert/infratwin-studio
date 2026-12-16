import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Calculator,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Flame,
  GitCompare,
  Info,
  RefreshCw,
  Route,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  X,
} from 'lucide-react';
import { useI18n } from '../i18n';
import type {
  AttackPathAnalysisResult,
  AttackPathCriterionCategory,
  AttackPathItem,
  AttackPathSearchOptions,
  AttackSimulationResult,
  CriterionAvailabilityReport,
  CustomWeightConfigInput,
  MissingDataPolicy,
  RankedAttackPathEntry,
} from '../types/infratwin';
import {
  buildScenarioComparisonMatrix,
  extractPathNodeClassification,
  formatEvaluationMethodDescription,
  formatEvaluationMethodLabel,
  formatMetricStateDescription,
  formatMetricStateLabel,
  formatValidationStatusDescription,
  hasUnevaluatedConsequenceStages,
  resolveMetricDisplayState,
} from '../utils/attackResultScope';
import { formatInt, formatPln } from '../utils/format';
import { MetricStatusLegendSection } from './MetricStatusLegend';
import { ModelHelpPopover } from './ModelHelpPopover';

export interface AttackPathQueryParams {
  criteria: string[];
  top_k: number;
  custom_weights: CustomWeightConfigInput | null;
  search_options: AttackPathSearchOptions;
}

interface AttackPathExplorerProps {
  analysis: AttackPathAnalysisResult | null;
  loading?: boolean;
  compact?: boolean;
  selectedPathId: string;
  onSelectPath: (pathId: string, userInitiated?: boolean) => void;
  onRunQuery?: (params: AttackPathQueryParams) => void | Promise<void>;
  onFocusComponent?: (componentId: string) => void;
  heatmapEnabled?: boolean;
  onToggleHeatmap?: (enabled: boolean) => void;
  globalResult?: AttackSimulationResult | null;
  evaluatingPathId?: string | null;
  onEvaluatePath?: (path: AttackPathItem) => void;
}

const CATEGORY_ORDER: AttackPathCriterionCategory[] = [
  'security',
  'topological',
  'consequence',
  'economic',
  'composite',
];

function formatMetricVal(value: number | null | undefined, unit: string, isEn = false): string {
  if (value === null || value === undefined || Number.isNaN(value)) return '—';
  if (unit === 'PLN') return formatPln(value);
  if (unit === 'records') return `${formatInt(value)} ${isEn ? 'rec.' : 'rek.'}`;
  if (unit === 'hops') return `${value} ${isEn ? 'hops' : 'skok.'}`;
  if (unit === 'components') return `${value} ${isEn ? 'comp.' : 'komp.'}`;
  if (unit === 'hours') return `${value.toFixed(1)} h`;
  if (unit === 'percent') return `${value.toFixed(1)}%`;
  if (unit === 'score_0_1') return `${value.toFixed(3)} / 1.0`;
  if (unit === 'score_0_25') return `${value.toFixed(2)} / 25`;
  if (unit === 'cvss_0_10') return `CVSS ${value.toFixed(1)}`;
  if (unit === 'score_0_100') return `${value.toFixed(1)} / 100`;
  return `${value.toFixed(2)} ${unit}`;
}

function statusPillClass(status: string): string {
  if (status === 'model_allowed' || status === 'allowed') return 'sec-chip sec-chip-crit';
  if (status === 'conditional') return 'sec-chip sec-chip-warn';
  if (status === 'blocked') return 'sec-chip sec-chip-ok';
  return 'sec-chip sec-chip-muted';
}

export function computePathHeatmapWeights(analysis: AttackPathAnalysisResult | null): Map<string, number> {
  const counts = new Map<string, number>();
  if (!analysis) return counts;
  const seenPaths = new Set<string>();
  for (const ranking of Object.values(analysis.rankings)) {
    for (const entry of ranking.items) {
      if (seenPaths.has(entry.path_id)) continue;
      seenPaths.add(entry.path_id);
      const path = analysis.paths[entry.path_id];
      if (!path) continue;
      for (const nid of path.node_ids) {
        counts.set(nid, (counts.get(nid) ?? 0) + 1);
      }
    }
  }
  const maxVal = Math.max(1, ...counts.values());
  const normalized = new Map<string, number>();
  for (const [nid, cnt] of counts.entries()) {
    normalized.set(nid, Number((cnt / maxVal).toFixed(3)));
  }
  return normalized;
}

export function AttackPathExplorer({
  analysis,
  loading = false,
  compact = false,
  selectedPathId,
  onSelectPath,
  onRunQuery,
  onFocusComponent,
  heatmapEnabled = false,
  onToggleHeatmap,
  globalResult = null,
  evaluatingPathId = null,
  onEvaluatePath,
}: AttackPathExplorerProps) {
  const { locale, t } = useI18n();
  const isEn = locale === 'en';
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [compareWithGlobal, setCompareWithGlobal] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopyPathId = (pathId: string) => {
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        void navigator.clipboard.writeText(pathId);
      }
    } catch {
      // ignore clipboard restrictions in headless/test environments
    }
    setCopiedId(pathId);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      copyTimerRef.current = null;
      setCopiedId((cur) => (cur === pathId ? null : cur));
    }, 1800);
  };

  const rankingKeys = useMemo(
    () => (analysis ? Object.keys(analysis.rankings) : []),
    [analysis]
  );

  const [activeCriterion, setActiveCriterion] = useState<string>('');
  const [selectedCriteria, setSelectedCriteria] = useState<string[]>([
    'residual_risk',
    'modelled_success_score',
    'shortest_path',
    'blast_radius',
    'worst_case_financial_loss',
  ]);
  const [topK, setTopK] = useState<number>(5);
  const [diversityEnabled, setDiversityEnabled] = useState<boolean>(false);
  const [diversityMaxSim, setDiversityMaxSim] = useState<number>(0.7);
  const [includeBlocked, setIncludeBlocked] = useState<boolean>(false);
  const [maxDepth, setMaxDepth] = useState<number>(6);
  const [maxExpansions, setMaxExpansions] = useState<number>(2000);

  // Progressive disclosure panels (all closed by default so initial UI stays clean)
  const [showCriteriaPicker, setShowCriteriaPicker] = useState<boolean>(false);
  const [showAdvanced, setShowAdvanced] = useState<boolean>(false);
  const [showCustomWeights, setShowCustomWeights] = useState<boolean>(false);
  const [showUnavailable, setShowUnavailable] = useState<boolean>(false);
  const [showMetricStatusGuide, setShowMetricStatusGuide] = useState<boolean>(false);
  const [compareIds, setCompareIds] = useState<string[]>([]);

  // Custom weighted score editor state
  const [customEnabled, setCustomEnabled] = useState<boolean>(false);
  const [customName, setCustomName] = useState<string>('Business Security Risk');
  const [customPolicy, setCustomPolicy] = useState<MissingDataPolicy>('renormalize_available');
  const [customWeights, setCustomWeights] = useState<Record<string, number>>({
    modelled_success_score: 0.35,
    blast_radius: 0.30,
    shortest_path: 0.20,
    control_coverage_gap: 0.15,
  });

  // Prune stale comparison IDs when analysis paths change, and reset global comparison on a new global simulation run
  const globalSummaryRef = globalResult?.summary ?? null;
  useEffect(() => {
    setCompareWithGlobal(false);
  }, [globalSummaryRef]);

  useEffect(() => {
    if (!analysis) {
      setCompareIds([]);
      return;
    }
    setCompareIds((prev) => {
      const next = prev.filter((pid) => Boolean(analysis.paths[pid]));
      return next.length === prev.length ? prev : next;
    });
  }, [analysis]);

  // Sync active tab when rankings arrive or change
  useEffect(() => {
    if (rankingKeys.length === 0) return;
    if (!activeCriterion || !rankingKeys.includes(activeCriterion)) {
      const firstAvail =
        rankingKeys.find((k) => analysis?.rankings[k]?.availability !== 'unavailable') ?? rankingKeys[0];
      setActiveCriterion(firstAvail);
    }
  }, [analysis, rankingKeys, activeCriterion]);

  useEffect(() => {
    if (rankingKeys.length > 0) {
      setSelectedCriteria(rankingKeys.filter((k) => k !== 'custom_weighted_score'));
    }
  }, [rankingKeys]);

  const activeRanking = analysis && activeCriterion ? analysis.rankings[activeCriterion] ?? null : null;

  // Ensure a valid path is selected inside active ranking when none selected (non-user-initiated)
  useEffect(() => {
    if (!analysis || !activeRanking) return;
    if (selectedPathId && analysis.paths[selectedPathId]) return;
    const firstId = activeRanking.items[0]?.path_id;
    if (firstId) {
      onSelectPath(firstId, false);
    }
  }, [analysis, activeRanking, selectedPathId, onSelectPath]);

  const selectedPath: AttackPathItem | null =
    analysis && selectedPathId ? analysis.paths[selectedPathId] ?? null : null;

  const selectedEntry: RankedAttackPathEntry | null =
    activeRanking?.items.find((it) => it.path_id === selectedPathId) ?? null;

  const catalogByCategory = useMemo(() => {
    const grouped = new Map<AttackPathCriterionCategory, CriterionAvailabilityReport[]>();
    for (const cat of CATEGORY_ORDER) grouped.set(cat, []);
    for (const item of analysis?.criteria_catalog ?? []) {
      const list = grouped.get(item.category) ?? [];
      list.push(item);
      grouped.set(item.category, list);
    }
    return grouped;
  }, [analysis]);

  const catalogById = useMemo(() => {
    const map = new Map<string, CriterionAvailabilityReport>();
    for (const item of analysis?.criteria_catalog ?? []) {
      map.set(item.criterion_id, item);
    }
    return map;
  }, [analysis]);

  const unavailableItems = useMemo(
    () => (analysis?.criteria_catalog ?? []).filter((c) => c.status === 'unavailable'),
    [analysis]
  );

  const nonCompositeCatalog = useMemo(
    () => (analysis?.criteria_catalog ?? []).filter((c) => !c.is_composite && c.criterion_id !== 'expected_financial_loss'),
    [analysis]
  );

  const normalizedCustomPreview = useMemo(() => {
    const entries = Object.entries(customWeights).filter(([, w]) => Number.isFinite(w) && w > 0);
    const total = entries.reduce((acc, [, w]) => acc + w, 0);
    const map: Record<string, number> = {};
    if (total > 0) {
      for (const [k, w] of entries) {
        map[k] = Math.round((w / total) * 100);
      }
    }
    return { map, total };
  }, [customWeights]);

  const triggerQuery = (overrides?: Partial<AttackPathQueryParams>) => {
    if (!onRunQuery) return;
    const effCriteria = overrides?.criteria ?? selectedCriteria;
    const effCustom =
      overrides && 'custom_weights' in overrides
        ? overrides.custom_weights ?? null
        : customEnabled && normalizedCustomPreview.total > 0
          ? {
              name: customName.trim() || 'Custom Weighted Score',
              weights: Object.fromEntries(
                Object.entries(customWeights).filter(([, v]) => Number.isFinite(v) && v > 0)
              ),
              missing_data_policy: customPolicy,
              min_weight_coverage: 0.5,
            }
          : null;

    const finalCriteria = effCriteria.length > 0 ? [...effCriteria] : ['shortest_path'];
    if (effCustom && !finalCriteria.includes('custom_weighted_score')) {
      finalCriteria.push('custom_weighted_score');
    }

    void onRunQuery({
      criteria: finalCriteria,
      top_k: overrides?.top_k ?? topK,
      custom_weights: effCustom,
      search_options: {
        max_depth: maxDepth,
        max_expansions: maxExpansions,
        max_candidates: 200,
        max_slack_hops: 2,
        include_blocked: includeBlocked,
        include_conditional: true,
        diversity_enabled: diversityEnabled,
        diversity_max_similarity: diversityMaxSim,
        ...(overrides?.search_options ?? {}),
      },
    });
  };

  const toggleCriterion = (cid: string) => {
    setSelectedCriteria((prev) =>
      prev.includes(cid) ? (prev.length > 1 ? prev.filter((x) => x !== cid) : prev) : [...prev, cid]
    );
  };

  const toggleCompare = (pid: string) => {
    setCompareIds((prev) => {
      if (prev.includes(pid)) return prev.filter((x) => x !== pid);
      if (prev.length >= 4) return [...prev.slice(1), pid];
      return [...prev, pid];
    });
  };

  const categoryLabel = (cat: AttackPathCriterionCategory): string => {
    const map: Record<string, string> = {
      topological: t('attackPaths.cat.topological'),
      security: t('attackPaths.cat.security'),
      consequence: t('attackPaths.cat.consequence'),
      economic: t('attackPaths.cat.economic'),
      composite: t('attackPaths.cat.composite'),
    };
    return map[cat] ?? cat;
  };

  const validationStatusLabel = (status: string): string => {
    if (status === 'model_allowed') return t('attackPaths.status.model_allowed');
    if (status === 'conditional') return t('attackPaths.status.conditional');
    if (status === 'blocked') return t('attackPaths.status.blocked');
    return t('attackPaths.status.topological_only');
  };

  if (!analysis) {
    return (
      <div className="panel-card ap-explorer">
        <div className="ap-header-row">
          <h3>
            <Route size={15} /> {t('attackPaths.title')}
          </h3>
        </div>
        <p className="muted-text">{t('attackPaths.noPaths')}</p>
      </div>
    );
  }

  const meta = analysis.metadata;
  const comparePaths = compareIds
    .map((pid) => analysis.paths[pid])
    .filter((p): p is AttackPathItem => Boolean(p));

  return (
    <div className={`panel-card ap-explorer${compact ? ' is-compact' : ''}`} data-testid="attack-path-explorer">
      {/* Header & Completeness Summary */}
      <div className="ap-header-row">
        <div className="ap-title-group">
          <h3>
            <Route size={15} /> {t('attackPaths.title')}
          </h3>
          <span
            className={`sec-chip ${meta.search_complete ? 'sec-chip-ok' : 'sec-chip-warn'}`}
            title={`scope=${meta.ranking_scope} | termination=${meta.termination_reason} | expansions=${meta.expansions} | methodology=v${meta.methodology_version}`}
          >
            {meta.search_complete ? <CheckCircle2 size={11} /> : <AlertTriangle size={11} />}{' '}
            {meta.search_complete ? t('attackPaths.searchComplete') : t('attackPaths.searchBounded')}
          </span>
          <span className="sec-chip sec-chip-muted">
            {meta.evaluated_count} / {meta.candidate_count} cand. · {meta.expansions} exp. · {meta.wall_time_ms.toFixed(1)} ms
          </span>
          {activeRanking?.ranking_mode === 'diverse' && (
            <span className="sec-chip sec-chip-info">{t('attackPaths.rankingModeDiverse')}</span>
          )}
        </div>

        <div className="ap-controls-bar">
          {onToggleHeatmap && (
            <button
              type="button"
              className={`btn-xs${heatmapEnabled ? ' btn-active' : ''}`}
              onClick={() => onToggleHeatmap(!heatmapEnabled)}
              title={
                isEn
                  ? 'Highlights components on the graph by how frequently they appear across the found Top-N scenarios (ranking frequency, not probability). Other nodes are dimmed for clarity.'
                  : 'Podświetla na grafie komponenty według tego, w ilu znalezionych scenariuszach występują (częstość w rankingu, nie prawdopodobieństwo). Pozostałe komponenty są przygaszone dla czytelności.'
              }
            >
              <Flame size={12} /> {t('attackPaths.heatmapLayer')}
            </button>
          )}
          {onRunQuery && (
            <>
              <button
                type="button"
                className={`btn-xs${showCriteriaPicker ? ' btn-active' : ''}`}
                onClick={() => setShowCriteriaPicker((v) => !v)}
              >
                <Sliders size={12} /> {t('attackPaths.criteriaPicker')} ({selectedCriteria.length})
              </button>
              <button
                type="button"
                className={`btn-xs${showCustomWeights ? ' btn-active' : ''}`}
                onClick={() => setShowCustomWeights((v) => !v)}
              >
                <Sparkles size={12} /> {t('attackPaths.customWeights')}
              </button>
              <button
                type="button"
                className={`btn-xs${showAdvanced ? ' btn-active' : ''}`}
                data-testid="ap-options-toggle-btn"
                title={
                  isEn
                    ? 'Search & ranking options: number of top scenarios per criterion (Top N), max hop depth, search budget, diversity (Jaccard), and blocked paths.'
                    : 'Opcje wyszukiwania i rankingu: liczba najlepszych ścieżek na kryterium (Top N), maksymalna głębokość, budżet przeszukiwania, różnorodność (Jaccard) oraz zablokowane ścieżki.'
                }
                onClick={() => setShowAdvanced((v) => !v)}
              >
                {showAdvanced ? <ChevronUp size={12} /> : <ChevronDown size={12} />}{' '}
                {t('attackPaths.topKButton')} {topK}
              </button>
              <button
                type="button"
                className="btn-xs btn-primary"
                disabled={loading}
                onClick={() => triggerQuery()}
              >
                <RefreshCw size={12} /> {loading ? '…' : t('attackPaths.recalculate')}
              </button>
            </>
          )}
        </div>
      </div>

      {/* Progressive Disclosure 1: Multi-Criteria Picker Grouped by Category */}
      {showCriteriaPicker && onRunQuery && (
        <div className="ap-drawer-box" data-testid="ap-criteria-picker">
          <div className="ap-criteria-groups">
            {CATEGORY_ORDER.map((cat) => {
              const items = catalogByCategory.get(cat) ?? [];
              if (items.length === 0) return null;
              return (
                <div key={cat} className="ap-criteria-group">
                  <div className="ap-criteria-group-title">{categoryLabel(cat)}</div>
                  <div className="ap-criteria-list">
                    {items.map((item) => {
                      const checked = selectedCriteria.includes(item.criterion_id);
                      const isUnavail = item.status === 'unavailable' && item.criterion_id !== 'custom_weighted_score';
                      const isNotEval = item.status === 'not_evaluated';
                      const label = isEn ? item.name_en : item.name;
                      return (
                        <label
                          key={item.criterion_id}
                          className={`ap-crit-option${isUnavail ? ' is-unavailable' : ''}`}
                          title={isUnavail || isNotEval ? (item.reason ?? item.methodology) : item.methodology}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={isUnavail}
                            onChange={() => toggleCriterion(item.criterion_id)}
                          />
                          <span className="ap-crit-option-label">{label}</span>
                          <span className="ap-crit-option-tags">
                            <span
                              className="ap-dir-tag"
                              title={
                                item.direction === 'minimize'
                                  ? isEn
                                    ? 'Lower value ranks higher'
                                    : 'Niższa wartość = wyższa pozycja'
                                  : isEn
                                    ? 'Higher value ranks higher'
                                    : 'Wyższa wartość = wyższa pozycja'
                              }
                            >
                              {item.direction === 'minimize' ? 'MIN' : 'MAX'}
                            </span>
                            {isUnavail && <span className="sec-chip sec-chip-muted">N/A</span>}
                            {isNotEval && (
                              <span className="sec-chip sec-chip-info">{t('attackPaths.notEvaluatedBadge')}</span>
                            )}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>
          <div className="ap-drawer-actions">
            <button type="button" className="btn-xs btn-primary" disabled={loading} onClick={() => triggerQuery()}>
              {t('attackPaths.recalculate')}
            </button>
          </div>
        </div>
      )}

      {/* Progressive Disclosure 2: Search Options, Top-K & Diversity */}
      {showAdvanced && onRunQuery && (
        <div className="ap-drawer-box ap-advanced-grid" data-testid="ap-advanced-options">
          <label className="ap-field">
            <span>{t('attackPaths.topKField')}</span>
            <input
              type="number"
              min={1}
              max={20}
              value={topK}
              onChange={(e) => setTopK(Math.max(1, Math.min(20, Number(e.target.value) || 5)))}
            />
            <small className="field-hint">{t('attackPaths.topKHint')}</small>
          </label>
          <label className="ap-field">
            <span>{t('attackPaths.maxDepth')}</span>
            <input
              type="number"
              min={1}
              max={15}
              value={maxDepth}
              onChange={(e) => setMaxDepth(Math.max(1, Math.min(15, Number(e.target.value) || 6)))}
            />
            <small className="field-hint">
              {isEn
                ? 'Maximum hops from entry point to target.'
                : 'Maksymalna liczba przejść (kroków) od wejścia do celu.'}
            </small>
          </label>
          <label className="ap-field">
            <span>{t('attackPaths.maxExpansions')}</span>
            <input
              type="number"
              min={50}
              max={50000}
              step={250}
              value={maxExpansions}
              onChange={(e) => setMaxExpansions(Math.max(50, Math.min(50000, Number(e.target.value) || 2000)))}
            />
            <small className="field-hint">
              {isEn
                ? 'Search budget limiting explored graph states.'
                : 'Budżet kroków przeszukiwania grafu (chroni przed eksplozją kombinatoryczną).'}
            </small>
          </label>
          <label
            className="ap-check-inline"
            title={
              isEn
                ? 'Avoids near-duplicate scenarios in the Top-N list by filtering paths with high Jaccard overlap.'
                : 'Ogranicza niemal identyczne ścieżki w rankingu Top N na podstawie podobieństwa zbiorów węzłów/relacji (Jaccard).'
            }
          >
            <input
              type="checkbox"
              checked={diversityEnabled}
              onChange={(e) => setDiversityEnabled(e.target.checked)}
            />
            <span>{t('attackPaths.rankingModeDiverse')}</span>
          </label>
          {diversityEnabled && (
            <label className="ap-field">
              <span>Max Jaccard ({diversityMaxSim.toFixed(2)})</span>
              <input
                type="range"
                min={0.1}
                max={0.95}
                step={0.05}
                value={diversityMaxSim}
                onChange={(e) => setDiversityMaxSim(Number(e.target.value))}
              />
            </label>
          )}
          <label
            className="ap-check-inline"
            title={
              isEn
                ? 'Also display scenarios stopped by configured controls so you can verify where defenses intervened.'
                : 'Dołącza do listy scenariusze zatrzymane przez zabezpieczenia, aby zweryfikować skuteczność obrony.'
            }
          >
            <input
              type="checkbox"
              checked={includeBlocked}
              onChange={(e) => setIncludeBlocked(e.target.checked)}
            />
            <span>{t('attackPaths.includeBlocked')} ({meta.blocked_count})</span>
          </label>
        </div>
      )}

      {/* Progressive Disclosure 3: Custom Weighted Ranking Configurator */}
      {showCustomWeights && onRunQuery && (
        <div className="ap-drawer-box" data-testid="ap-custom-weights">
          <div className="ap-cw-head">
            <label className="ap-field" style={{ flex: 1 }}>
              <span>{t('attackPaths.customWeightsName')}</span>
              <input
                type="text"
                value={customName}
                onChange={(e) => setCustomName(e.target.value)}
                maxLength={120}
              />
            </label>
            <label className="ap-field">
              <span>{t('attackPaths.missingDataPolicy')}</span>
              <select
                value={customPolicy}
                onChange={(e) => setCustomPolicy(e.target.value as MissingDataPolicy)}
              >
                <option value="renormalize_available">{t('attackPaths.policyRenormalize')}</option>
                <option value="penalize_missing">{t('attackPaths.policyPenalize')}</option>
                <option value="exclude_incomplete">{t('attackPaths.policyExclude')}</option>
              </select>
            </label>
          </div>

          <div className="ap-cw-rows">
            {nonCompositeCatalog.map((item) => {
              const curW = customWeights[item.criterion_id] ?? 0;
              const pct = normalizedCustomPreview.map[item.criterion_id] ?? 0;
              const label = isEn ? item.name_en : item.name;
              const disabled = item.status === 'unavailable';
              return (
                <div key={item.criterion_id} className={`ap-cw-row${disabled ? ' is-unavailable' : ''}`}>
                  <span className="ap-cw-label" title={item.reason ?? item.methodology}>
                    {label} <code>({item.direction === 'minimize' ? 'MIN' : 'MAX'})</code>
                  </span>
                  <input
                    type="number"
                    min={0}
                    max={100}
                    step={0.05}
                    disabled={disabled}
                    value={curW}
                    onChange={(e) => {
                      const val = Math.max(0, Number(e.target.value) || 0);
                      setCustomWeights((prev) => ({ ...prev, [item.criterion_id]: val }));
                    }}
                    className="ap-cw-input"
                  />
                  <span className="ap-cw-pct">{pct}%</span>
                </div>
              );
            })}
          </div>

          <div className="ap-drawer-actions">
            <button
              type="button"
              className="btn-xs btn-primary"
              disabled={loading || normalizedCustomPreview.total <= 0}
              onClick={() => {
                setCustomEnabled(true);
                triggerQuery({
                  custom_weights: {
                    name: customName.trim() || 'Custom Weighted Score',
                    weights: Object.fromEntries(
                      Object.entries(customWeights).filter(([, v]) => Number.isFinite(v) && v > 0)
                    ),
                    missing_data_policy: customPolicy,
                    min_weight_coverage: 0.5,
                  },
                });
              }}
            >
              <Sparkles size={12} /> {t('attackPaths.customWeightsApply')}
            </button>
            {customEnabled && (
              <button
                type="button"
                className="btn-xs"
                onClick={() => {
                  setCustomEnabled(false);
                  triggerQuery({
                    criteria: selectedCriteria.filter((k) => k !== 'custom_weighted_score'),
                    custom_weights: null,
                  });
                }}
              >
                {t('attackPaths.customWeightsClear')}
              </button>
            )}
          </div>
        </div>
      )}

      {/* Separate Result Tabs per Criterion */}
      <div className="ap-criterion-tabs" role="tablist" aria-label={t('attackPaths.criteria')}>
        {rankingKeys.map((cid) => {
          const r = analysis.rankings[cid];
          const isUnavail = r.availability === 'unavailable';
          const isActive = cid === activeCriterion;
          const label = isEn ? r.criterion_name_en : r.criterion_name;
          return (
            <button
              key={cid}
              type="button"
              role="tab"
              aria-selected={isActive}
              className={`ap-tab-btn${isActive ? ' active' : ''}${isUnavail ? ' is-unavailable' : ''}`}
              onClick={() => setActiveCriterion(cid)}
              title={isUnavail ? (r.unavailable_reason ?? r.methodology) : r.methodology}
            >
              <span>{label}</span>
              <span className="ap-dir-tag">{r.direction === 'minimize' ? 'MIN' : 'MAX'}</span>
              <span className="ap-tab-count">{isUnavail ? 'N/A' : r.items.length}</span>
            </button>
          );
        })}
      </div>

      {/* Active Criterion Ranking Results + Path Detail Inspector */}
      {activeRanking && (
        <div className={`ap-workspace-grid${compact ? ' is-stacked' : ''}`}>
          {/* Left: Top-K Ranking List */}
          <div className="ap-ranking-pane">
            <div className="ap-ranking-meta">
              <span>
                <strong>{isEn ? activeRanking.criterion_name_en : activeRanking.criterion_name}</strong>
                {' · '}
                {activeRanking.ranking_mode === 'diverse'
                  ? t('attackPaths.rankingModeDiverse')
                  : t('attackPaths.rankingModeStrict')}
                {' · '}Top {activeRanking.top_k_requested} ({activeRanking.total_eligible} elig.)
              </span>
              {activeRanking.excluded_missing_count > 0 && (
                <span className="sec-chip sec-chip-warn">
                  -{activeRanking.excluded_missing_count} missing
                </span>
              )}
            </div>

            {activeRanking.availability === 'unavailable' ? (
              <div className="ap-unavail-notice">
                <Info size={14} />
                <div>
                  <strong>{t('attackPaths.unavailableCriteria')}</strong>
                  <p>{activeRanking.unavailable_reason}</p>
                </div>
              </div>
            ) : activeRanking.items.length === 0 ? (
              <p className="muted-text">{t('attackPaths.noPaths')}</p>
            ) : (
              <div className="ap-path-list">
                {activeRanking.items.map((entry) => {
                  const path = analysis.paths[entry.path_id];
                  if (!path) return null;
                  const isSel = selectedPathId === entry.path_id;
                  const inCompare = compareIds.includes(entry.path_id);
                  return (
                    <div
                      key={`${activeRanking.criterion_id}-${entry.path_id}`}
                      role="button"
                      tabIndex={0}
                      aria-pressed={isSel}
                      className={`ap-path-card${isSel ? ' active' : ''}`}
                      onClick={() => onSelectPath(entry.path_id, true)}
                      onKeyDown={(e) => {
                        if (e.target !== e.currentTarget) return;
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          onSelectPath(entry.path_id, true);
                        }
                      }}
                    >
                      <div className="ap-path-card-head">
                        <span className="ap-rank-badge">#{entry.rank}</span>
                        <strong className="ap-metric-val">
                          {formatMetricVal(entry.value, entry.unit, isEn)}
                        </strong>
                        <span className={statusPillClass(path.validation_status)}>
                          {validationStatusLabel(path.validation_status)}
                        </span>
                        <button
                          type="button"
                          className={`btn-xs ap-cmp-btn${inCompare ? ' btn-active' : ''}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            toggleCompare(entry.path_id);
                          }}
                          title={t('attackPaths.compare')}
                        >
                          <GitCompare size={11} />
                        </button>
                      </div>
                      <div className="ap-path-chain">
                        {(path.node_names.length > 0 ? path.node_names : path.node_ids).join(' → ')}
                      </div>
                      <div className="ap-path-sub">
                        <code>{path.id}</code>
                        <span>{path.hop_count} hops</span>
                        {entry.diversity_similarity_to_higher !== null &&
                          entry.diversity_similarity_to_higher !== undefined && (
                            <span>Jaccard {entry.diversity_similarity_to_higher.toFixed(2)}</span>
                          )}
                        {entry.tie_breaker_used && <span>tie-break</span>}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {activeRanking.warnings.length > 0 && (
              <div className="ap-warnings-box">
                {activeRanking.warnings.map((w) => (
                  <div key={w} className="ap-warn-line">
                    <AlertTriangle size={12} /> <span>{w}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Right: Selected Path Detail Inspector */}
          {selectedPath && (() => {
            const pathCls = extractPathNodeClassification(selectedPath);
            const needsAdditionalEval = hasUnevaluatedConsequenceStages(selectedPath);
            const isEvaluatingThis = evaluatingPathId === selectedPath.id;
            return (
              <div className="ap-detail-pane" data-testid="ap-detail-pane">
                <div className="ap-detail-head">
                  <div>
                    <h4>{t('attackPaths.details')}</h4>
                    <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      <code className="ap-path-id" data-testid="selected-path-technical-id">
                        {selectedPath.id}
                      </code>
                      <button
                        type="button"
                        className="btn-xs"
                        data-testid="copy-path-id-btn"
                        onClick={() => handleCopyPathId(selectedPath.id)}
                      >
                        {copiedId === selectedPath.id ? (
                          <>
                            <Check size={11} /> {t('attackPaths.copiedPathId')}
                          </>
                        ) : (
                          <>
                            <Copy size={11} /> {t('attackPaths.copyPathId')}
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                  <div className="ap-detail-badges">
                    <span
                      className={statusPillClass(selectedPath.validation_status)}
                      data-testid="path-validation-status-badge"
                      title={formatValidationStatusDescription(selectedPath.validation_status, locale)}
                    >
                      {validationStatusLabel(selectedPath.validation_status)}
                    </span>
                    <span
                      className="sec-chip sec-chip-muted"
                      data-testid="path-eval-method-badge"
                      title={formatEvaluationMethodDescription(selectedPath.evaluation_method, locale)}
                    >
                      {formatEvaluationMethodLabel(selectedPath.evaluation_method, locale)}
                    </span>
                    <ModelHelpPopover
                      title={isEn ? 'Path Validation & Evaluation Method' : 'Status walidacji i metoda oceny ścieżki'}
                      summary={
                        isEn
                          ? 'Explains whether this scenario is permitted by the model rules and how its score was derived.'
                          : 'Wyjaśnia, czy ten scenariusz jest dopuszczony przez reguły modelu oraz w jaki sposób wyznaczono jego ocenę.'
                      }
                      modelMechanics={[
                        `${validationStatusLabel(selectedPath.validation_status)}: ${formatValidationStatusDescription(selectedPath.validation_status, locale)}`,
                        `${formatEvaluationMethodLabel(selectedPath.evaluation_method, locale)}: ${formatEvaluationMethodDescription(selectedPath.evaluation_method, locale)}`,
                      ]}
                    />
                    {globalResult && (
                      <button
                        type="button"
                        className={`btn-xs${compareWithGlobal ? ' btn-active' : ''}`}
                        data-testid="compare-with-global-btn"
                        onClick={() => setCompareWithGlobal((prev) => !prev)}
                      >
                        <GitCompare size={11} /> {t('attackPaths.compareWithGlobal')}
                      </button>
                    )}
                    {onEvaluatePath && needsAdditionalEval && (
                      <button
                        type="button"
                        className="btn-xs btn-primary"
                        data-testid="evaluate-additional-path-btn"
                        disabled={isEvaluatingThis}
                        onClick={() => onEvaluatePath(selectedPath)}
                      >
                        <Calculator size={11} />{' '}
                        {isEvaluatingThis
                          ? t('attackPaths.evaluatingAdditional')
                          : t('attackPaths.evaluateAdditional')}
                      </button>
                    )}
                  </div>
                </div>

                {selectedEntry && (
                  <p className="ap-rationale">{selectedEntry.rationale}</p>
                )}

                {/* Composite / Custom Weight Contributions Breakdown */}
                {selectedEntry && selectedEntry.contributions.length > 0 && (
                  <div className="ap-section">
                    <h5>{t('attackPaths.contributions')}</h5>
                    <div className="ap-contrib-list">
                      {selectedEntry.contributions.map((c) => {
                        const catItem = catalogById.get(c.criterion_id);
                        const contribLabel = catItem
                          ? isEn ? catItem.name_en : catItem.name
                          : c.criterion_id.replace(/_/g, ' ');
                        return (
                        <div key={c.criterion_id} className="ap-contrib-row">
                          <span className="ap-contrib-name" title={c.criterion_id}>{contribLabel}</span>
                          <span className="ap-contrib-w">{Math.round(c.effective_weight * 100)}%</span>
                          {c.missing ? (
                            <span className="sec-chip sec-chip-muted" title={c.missing_reason ?? ''}>
                              missing
                            </span>
                          ) : (
                            <>
                              <div className="ap-contrib-bar-wrap">
                                <div
                                  className="ap-contrib-bar"
                                  style={{ width: `${Math.min(100, Math.max(2, (c.normalized_value ?? 0) * 100))}%` }}
                                />
                              </div>
                              <strong>+{(c.weighted_contribution ?? 0).toFixed(1)}</strong>
                            </>
                          )}
                        </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* Step-by-Step Path Chain */}
                <div className="ap-section">
                  <h5>{t('attackPaths.steps')} ({pathCls.annotatedSteps.length})</h5>
                  <div className="ap-steps-list">
                    {pathCls.annotatedSteps.map((st) => (
                      <div
                        key={`${st.step_index}-${st.target_id}`}
                        className={`ap-step-item${st.isAfterBlock ? ' is-after-block' : ''}`}
                      >
                        <span
                          className={
                            st.isAfterBlock
                              ? 'sec-chip sec-chip-muted'
                              : statusPillClass(st.step_status)
                          }
                        >
                          #{st.step_index}
                        </span>
                        <div className="ap-step-body">
                          <div>
                            <strong>{st.stage}</strong> · <code>{st.edge_type}</code> →{' '}
                            {onFocusComponent ? (
                              <button
                                type="button"
                                className="link-btn"
                                onClick={() => onFocusComponent(st.target_id)}
                              >
                                {st.target_id}
                              </button>
                            ) : (
                              <span>{st.target_id}</span>
                            )}
                            {st.isAfterBlock ? (
                              <span className="sec-chip sec-chip-muted" style={{ marginLeft: 6 }}>
                                {isEn ? 'unreached after block' : 'nieosiągnięty po blokadzie'}
                              </span>
                            ) : st.step_score !== null && st.step_score !== undefined ? (
                              <span className="muted-text"> ({st.step_score.toFixed(3)})</span>
                            ) : null}
                          </div>
                          {(st.via_cves.length > 0 ||
                            st.via_misconfigs.length > 0 ||
                            st.blocking_reasons.length > 0 ||
                            st.missing_inputs.length > 0) && (
                            <div className="chip-row-mini">
                              {st.via_cves.map((c) => (
                                <span key={c} className="sec-chip sec-chip-crit">{c}</span>
                              ))}
                              {st.via_misconfigs.map((m) => (
                                <span key={m} className="sec-chip sec-chip-warn">{m}</span>
                              ))}
                              {st.blocking_reasons.slice(0, 2).map((b) => (
                                <span key={b} className="sec-chip sec-chip-ok">
                                  <ShieldCheck size={10} /> {b}
                                </span>
                              ))}
                              {st.missing_inputs.slice(0, 2).map((mi) => (
                                <span key={mi} className="sec-chip sec-chip-muted">
                                  {isEn ? 'missing' : 'brak'}: {mi}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Separate Path Nodes vs Compromised Nodes vs Consequence Area */}
                <div className="ap-section">
                  <h5>{t('attackPaths.consequences')}</h5>
                  <div className="ap-consequence-split">
                    <div>
                      <small className="muted-text">
                        {t('attackPaths.pathNodes')} ({pathCls.pathNodeIds.length}) ·{' '}
                        {pathCls.isTopologicalOnly ? (
                          <span>
                            {isEn
                              ? 'Topological only (compromise not evaluated)'
                              : 'Tylko topologia (kompromitacja nieoceniona)'}
                          </span>
                        ) : (
                          <>
                            {isEn ? 'Model-compromised' : 'Skompromitowane wg modelu'}:{' '}
                            <strong>{pathCls.compromisedNodeIds.length}</strong>
                          </>
                        )}
                        {pathCls.conditionalNodeIds.length > 0
                          ? ` · ${isEn ? 'conditional' : 'warunkowe'}: ${pathCls.conditionalNodeIds.length}`
                          : ''}
                        {pathCls.blockedNodeIds.length > 0
                          ? ` · ${isEn ? 'blocked/unreached' : 'zablokowane/nieosiągnięte'}: ${pathCls.blockedNodeIds.length}`
                          : ''}
                      </small>
                      <div className="chip-row-mini">
                        {pathCls.pathNodeIds.map((nid) => {
                          const isBlk = pathCls.blockedNodeIds.includes(nid);
                          const isCond = pathCls.conditionalNodeIds.includes(nid);
                          const chipCls = isBlk
                            ? 'sec-chip sec-chip-ok'
                            : isCond
                              ? 'sec-chip sec-chip-warn'
                              : pathCls.isTopologicalOnly
                                ? 'sec-chip sec-chip-info'
                                : 'sec-chip sec-chip-crit';
                          return (
                            <button
                              key={nid}
                              type="button"
                              className={chipCls}
                              onClick={() => onFocusComponent?.(nid)}
                            >
                              {nid}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                    {selectedPath.consequences ? (
                      <>
                        <div>
                          <small className="muted-text">
                            {t('attackPaths.consequenceNodes')} ({pathCls.consequenceNodeIds.length}):
                          </small>
                          <div className="chip-row-mini">
                            {pathCls.consequenceNodeIds.length === 0 ? (
                              <span className="sec-chip sec-chip-muted">0</span>
                            ) : (
                              pathCls.consequenceNodeIds.slice(0, 12).map((nid) => (
                                <button
                                  key={nid}
                                  type="button"
                                  className="sec-chip sec-chip-warn"
                                  onClick={() => onFocusComponent?.(nid)}
                                >
                                  {nid}
                                </button>
                              ))
                            )}
                          </div>
                        </div>
                        {pathCls.dosOnlyNodeIds.length > 0 && (
                          <div>
                            <small className="muted-text">
                              {isEn ? 'DoS-only unavailable' : 'Tylko DoS (bez kompromitacji)'}:
                            </small>
                            <div className="chip-row-mini">
                              {pathCls.dosOnlyNodeIds.map((nid) => (
                                <span key={nid} className="sec-chip sec-chip-warn">{nid}</span>
                              ))}
                            </div>
                          </div>
                        )}
                        {pathCls.protectedByResilienceIds.length > 0 && (
                          <div>
                            <small className="muted-text">{t('attackPaths.resilienceProtected')}:</small>
                            <div className="chip-row-mini">
                              {pathCls.protectedByResilienceIds.map((nid) => (
                                <span key={nid} className="sec-chip sec-chip-ok">
                                  {nid}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                      </>
                    ) : (
                      <div className="muted-text" style={{ fontSize: 11 }}>
                        {isEn
                          ? 'Consequences were not evaluated for the selected criteria yet.'
                          : 'Konsekwencje nie zostały jeszcze obliczone dla wybranych kryteriów.'}
                      </div>
                    )}
                  </div>
                </div>

                {/* Evaluated Metrics Table */}
                <div className="ap-section">
                  <MetricStatusLegendSection
                    open={showMetricStatusGuide}
                    onToggle={() => setShowMetricStatusGuide((prev) => !prev)}
                    toggleTestId="metric-status-guide-toggle"
                    legendTestId="metric-status-legend"
                    headerLeft={<h5>{t('attackPaths.metrics')}</h5>}
                  />
                  <div className="ap-metrics-grid">
                    {Object.values(selectedPath.metrics).map((mv) => {
                      const state = resolveMetricDisplayState(mv, selectedPath.validation_status);
                      const stateLabel = formatMetricStateLabel(state, locale);
                      const stateDescription = formatMetricStateDescription(state, locale);
                      const catItem = catalogById.get(mv.criterion_id);
                      const displayName = catItem
                        ? isEn ? catItem.name_en : catItem.name
                        : mv.criterion_id.replace(/_/g, ' ');
                      const methodLabel = formatEvaluationMethodLabel(mv.evaluation_method, locale);
                      return (
                        <div
                          key={mv.criterion_id}
                          className={`ap-metric-tile${mv.presence !== 'available' ? ' is-unavailable' : ''}`}
                          title={
                            mv.presence === 'available'
                              ? `${displayName} (${mv.criterion_id}) — ${stateDescription} | ${mv.provider_module}: ${mv.provenance.join('; ')}`
                              : `${displayName} (${mv.criterion_id}) — ${mv.unavailable_reason ?? stateDescription}`
                          }
                        >
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 6 }}>
                            <span className="ap-metric-key" title={mv.criterion_id}>{displayName}</span>
                            <span
                              className={`metric-state-badge is-${state}`}
                              title={stateDescription}
                            >
                              {stateLabel}
                            </span>
                          </div>
                          <strong>
                            {mv.presence === 'available' && mv.value !== null
                              ? formatMetricVal(mv.value, mv.unit, isEn)
                              : stateLabel}
                          </strong>
                          <small className="muted-text">{methodLabel}</small>
                          {mv.presence !== 'available' && mv.unavailable_reason && (
                            <small className="ap-metric-reason">{mv.unavailable_reason}</small>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            );
          })()}
        </div>
      )}

      {/* Scenario Comparison Panel (2+ Individual Scenarios OR Individual vs Global Attack Propagation) */}
      {(comparePaths.length >= 2 || (compareWithGlobal && globalResult && (comparePaths.length >= 1 || selectedPath))) && (() => {
        const scenariosForCompare =
          comparePaths.length > 0
            ? comparePaths
            : selectedPath
              ? [selectedPath]
              : [];
        const matrix = buildScenarioComparisonMatrix(
          scenariosForCompare,
          globalResult,
          compareWithGlobal && Boolean(globalResult),
          locale
        );
        return (
          <div className="ap-compare-box" data-testid="ap-compare-panel">
            <div className="ap-header-row">
              <h4>
                <GitCompare size={14} /> {t('attackPaths.compareTitle')} ({matrix.columns.length})
              </h4>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                {globalResult && (
                  <button
                    type="button"
                    className={`btn-xs${compareWithGlobal ? ' btn-active' : ''}`}
                    onClick={() => setCompareWithGlobal((v) => !v)}
                  >
                    {t('attackPaths.compareWithGlobal')}
                  </button>
                )}
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => {
                    setCompareIds([]);
                    setCompareWithGlobal(false);
                  }}
                >
                  <X size={12} /> {t('attackPaths.compareClear')}
                </button>
              </div>
            </div>

            <div className="scope-info-banner" style={{ marginBottom: 8 }}>
              <Info size={13} />
              <span>{matrix.generalMethodologyCaveat}</span>
            </div>

            <div className="ap-compare-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{t('attackPaths.compareMetric')}</th>
                    {matrix.columns.map((col) => (
                      <th key={col.id}>
                        <span
                          className={
                            col.kind === 'global_propagation' ? 'chip chip-warn' : 'chip chip-accent'
                          }
                        >
                          {col.kind === 'global_propagation'
                            ? t('attackPaths.viewAggregate')
                            : t('attackPaths.viewSelectedPath')}
                        </span>
                        <div style={{ marginTop: 3 }}>
                          <strong>{col.label}</strong>
                        </div>
                        <div>
                          <small className="muted-text">{col.sublabel}</small>
                        </div>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {matrix.comparableRows.map((row) => (
                    <tr key={row.metricId}>
                      <td>
                        <strong>{row.label}</strong>
                        {row.methodologyNote && (
                          <div className="muted-text" style={{ fontSize: 10 }}>
                            {row.methodologyNote}
                          </div>
                        )}
                      </td>
                      {matrix.columns.map((col) => {
                        const cell = row.cells[col.id];
                        return (
                          <td key={col.id} title={cell?.note ?? ''}>
                            <div>
                              <strong>{cell?.formattedValue ?? '—'}</strong>
                            </div>
                            {cell && (
                              <div style={{ display: 'flex', gap: 4, alignItems: 'center', flexWrap: 'wrap', marginTop: 2 }}>
                                <span
                                  className={`metric-state-badge is-${cell.state}`}
                                  title={formatMetricStateDescription(cell.state, locale)}
                                >
                                  {cell.stateLabel}
                                </span>
                                {cell.note && (
                                  <small className="muted-text" style={{ fontSize: 10 }}>
                                    {cell.note}
                                  </small>
                                )}
                              </div>
                            )}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {matrix.nonComparableMetrics.length > 0 && (
              <div className="ap-noncomparable-box" data-testid="ap-noncomparable-metrics">
                <strong>
                  <ShieldAlert size={12} />{' '}
                  {isEn
                    ? 'Non-comparable metrics (excluded from side-by-side comparison):'
                    : 'Metryki nieporównywalne metodologicznie (wykluczone z bezpośredniego zestawienia):'}
                </strong>
                <ul>
                  {matrix.nonComparableMetrics.map((nc) => (
                    <li key={nc.metricId}>
                      <strong>{nc.label}:</strong> {nc.reason}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        );
      })()}

      {/* Unavailable Criteria Transparency Drawer */}
      {unavailableItems.length > 0 && (
        <div className="ap-footer-bar">
          <button
            type="button"
            className="link-btn"
            onClick={() => setShowUnavailable((v) => !v)}
          >
            <ShieldAlert size={12} /> {t('attackPaths.unavailableCriteria')} ({unavailableItems.length})
          </button>
          {showUnavailable && (
            <div className="ap-unavail-list">
              {unavailableItems.map((u) => (
                <div key={u.criterion_id} className="ap-unavail-row">
                  <strong>{isEn ? u.name_en : u.name}</strong> (<code>{u.criterion_id}</code>):{' '}
                  <span className="muted-text">{u.reason}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
