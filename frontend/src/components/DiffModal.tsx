import { useEffect, useMemo, useState } from 'react';
import { ArrowLeftRight, ChevronDown, ChevronRight, GitCompare, Layers, Server, X } from 'lucide-react';
import { api } from '../api/client';
import type {
  DiffResult,
  EnvironmentDiffResult,
  HierarchyProjectTree,
  InfraModel,
  SnapshotSummary,
  TwinEntity,
} from '../types/infratwin';
import { formatPln } from '../utils/format';

interface DiffModalProps {
  open: boolean;
  currentProjectId: string;
  currentEnvId?: string;
  currentTwinId: string;
  currentModel: InfraModel;
  twins: TwinEntity[];
  snapshots: SnapshotSummary[];
  onClose: () => void;
}

type DiffMode = 'variant' | 'environment';

const formatDelta = (n: number, suffix: string) => `${n > 0 ? '+' : ''}${n} ${suffix}`;

const formatPropVal = (v: unknown): string => {
  if (v === undefined || v === null) return '-';
  if (typeof v === 'object') {
    const s = JSON.stringify(v);
    return s.length > 90 ? `${s.slice(0, 87)}…` : s;
  }
  return String(v);
};

function DiffResultDetails({ result }: { result: DiffResult }) {
  const hasAnyChange =
    result.components.added.length > 0 ||
    result.components.removed.length > 0 ||
    result.components.modified.length > 0 ||
    result.relationships.added.length > 0 ||
    result.relationships.removed.length > 0 ||
    result.relationships.modified.length > 0;

  return (
    <div className="diff-results">
      <div className="kpi-grid">
        <div className="kpi-card">
          <span>Komponenty</span>
          <strong>
            +{result.summary.components_added} / -{result.summary.components_removed} / ~
            {result.summary.components_modified}
          </strong>
        </div>
        <div className="kpi-card">
          <span>Relacje</span>
          <strong>
            +{result.summary.relationships_added} / -{result.summary.relationships_removed} / ~
            {result.summary.relationships_modified}
          </strong>
        </div>
        <div className="kpi-card">
          <span>Różnica OPEX / mies.</span>
          <strong
            className={
              result.deltas.monthly_cost_pln > 0
                ? 'text-warn'
                : result.deltas.monthly_cost_pln < 0
                ? 'text-ok'
                : ''
            }
          >
            {result.deltas.monthly_cost_pln > 0 ? '+' : ''}
            {formatPln(result.deltas.monthly_cost_pln)}
          </strong>
        </div>
        <div className="kpi-card">
          <span>Różnica zasobów</span>
          <strong>
            {formatDelta(result.deltas.cpu_cores, 'vCPU')} ·{' '}
            {formatDelta(result.deltas.memory_gb, 'GB RAM')} ·{' '}
            {formatDelta(result.deltas.storage_gb, 'GB dysku')}
          </strong>
        </div>
      </div>

      {result.components.added.length > 0 && (
        <div className="diff-group">
          <h4 className="text-ok">Dodane komponenty ({result.components.added.length})</h4>
          {result.components.added.map((c) => (
            <div key={c.id} className="diff-line diff-add">
              + {c.parent_name ? <span className="muted-text">[{c.parent_name}] ↳ </span> : null}
              {c.name} <small>({c.type_key})</small>
            </div>
          ))}
        </div>
      )}

      {result.components.removed.length > 0 && (
        <div className="diff-group">
          <h4 className="text-crit">Usunięte komponenty ({result.components.removed.length})</h4>
          {result.components.removed.map((c) => (
            <div key={c.id} className="diff-line diff-rem">
              - {c.parent_name ? <span className="muted-text">[{c.parent_name}] ↳ </span> : null}
              {c.name} <small>({c.type_key})</small>
            </div>
          ))}
        </div>
      )}

      {result.components.modified.length > 0 && (
        <div className="diff-group">
          <h4 className="text-warn">Zmodyfikowane komponenty ({result.components.modified.length})</h4>
          {result.components.modified.map((c) => (
            <div key={c.id} className="diff-mod-card">
              <strong>
                {c.parent_name ? <span className="muted-text">[{c.parent_name}] ↳ </span> : null}
                {c.name} <small className="muted-text">({c.type_key})</small>
              </strong>
              {c.changes.map((ch, idx) => (
                <div key={idx} className="diff-change-row">
                  <code>{ch.field}</code>:{' '}
                  <span className="text-crit">{formatPropVal(ch.before)}</span> →{' '}
                  <span className="text-ok">{formatPropVal(ch.after)}</span>
                </div>
              ))}
            </div>
          ))}
        </div>
      )}

      {result.relationships.added.length > 0 && (
        <div className="diff-group">
          <h4 className="text-ok">Dodane relacje ({result.relationships.added.length})</h4>
          {result.relationships.added.map((r) => (
            <div key={r.id} className="diff-line diff-add">
              + {r.source_parent_name ? `[${r.source_parent_name}] ` : ''}
              {r.source_name ?? r.source} -[{r.type_key}]→{' '}
              {r.target_parent_name ? `[${r.target_parent_name}] ` : ''}
              {r.target_name ?? r.target}
              {r.is_cross_blueprint ? <small className="muted-text"> (cross-blueprint)</small> : null}
            </div>
          ))}
        </div>
      )}

      {result.relationships.removed.length > 0 && (
        <div className="diff-group">
          <h4 className="text-crit">Usunięte relacje ({result.relationships.removed.length})</h4>
          {result.relationships.removed.map((r) => (
            <div key={r.id} className="diff-line diff-rem">
              - {r.source_parent_name ? `[${r.source_parent_name}] ` : ''}
              {r.source_name ?? r.source} -[{r.type_key}]→{' '}
              {r.target_parent_name ? `[${r.target_parent_name}] ` : ''}
              {r.target_name ?? r.target}
              {r.is_cross_blueprint ? <small className="muted-text"> (cross-blueprint)</small> : null}
            </div>
          ))}
        </div>
      )}

      {result.relationships.modified.length > 0 && (
        <div className="diff-group">
          <h4 className="text-warn">Zmodyfikowane relacje ({result.relationships.modified.length})</h4>
          {result.relationships.modified.map((r) => (
            <div key={r.id} className="diff-mod-card">
              <strong>
                {r.source_name ?? r.source} -[{r.type_key}]→ {r.target_name ?? r.target}
              </strong>
              {r.changes.map((ch, idx) => (
                <div key={idx} className="diff-change-row">
                  <code>{ch.field}</code>:{' '}
                  <span className="text-crit">{formatPropVal(ch.before)}</span> →{' '}
                  <span className="text-ok">{formatPropVal(ch.after)}</span>
                </div>
              ))}
            </div>
          ))}
        </div>
      )}

      {!hasAnyChange && (
        <p className="muted-text">Oba modele są identyczne pod względem encji, relacji i parametrów.</p>
      )}
    </div>
  );
}

export function DiffModal({
  open,
  currentProjectId,
  currentEnvId,
  currentTwinId,
  currentModel,
  twins,
  snapshots,
  onClose,
}: DiffModalProps) {
  const [mode, setMode] = useState<DiffMode>('variant');
  const [tree, setTree] = useState<HierarchyProjectTree[]>([]);
  const [treeLoading, setTreeLoading] = useState(false);

  // Variant compare state (supports cross-env and cross-project!)
  const [baseRef, setBaseRef] = useState('');
  const [targetRef, setTargetRef] = useState('');
  const [variantResult, setVariantResult] = useState<DiffResult | null>(null);

  // Environment compare state (whole DEV vs PROD etc.)
  const [baseEnvId, setBaseEnvId] = useState('');
  const [targetEnvId, setTargetEnvId] = useState('');
  const [envResult, setEnvResult] = useState<EnvironmentDiffResult | null>(null);
  const [expandedPairs, setExpandedPairs] = useState<Record<string, boolean>>({});

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!open) return;
    setError('');
    setTreeLoading(true);
    void api
      .getHierarchyTree()
      .then((loadedTree) => {
        setTree(loadedTree);

        // Initialize variant mode defaults
        setTargetRef((prev) => prev || (currentTwinId ? 'current:' : ''));

        // Smart default for environment comparison: current env vs another env (preferring DEV -> PROD)
        const curProj =
          loadedTree.find((p) => p.id === currentProjectId) ?? loadedTree[0];
        if (curProj && curProj.environments.length >= 2) {
          const devEnv = curProj.environments.find((e) => e.name.toUpperCase() === 'DEV');
          const prodEnv = curProj.environments.find((e) => e.name.toUpperCase() === 'PROD');
          if (devEnv && prodEnv) {
            setBaseEnvId((prev) => prev || devEnv.id);
            setTargetEnvId((prev) => prev || prodEnv.id);
          } else {
            const first = curProj.environments.find((e) => e.id === currentEnvId) ?? curProj.environments[0];
            const second = curProj.environments.find((e) => e.id !== first.id) ?? curProj.environments[1];
            setBaseEnvId((prev) => prev || first.id);
            setTargetEnvId((prev) => prev || second.id);
          }
        } else {
          const allEnvs = loadedTree.flatMap((p) => p.environments);
          if (allEnvs.length >= 2) {
            setBaseEnvId((prev) => prev || allEnvs[0].id);
            setTargetEnvId((prev) => prev || allEnvs[1].id);
          } else if (allEnvs.length === 1) {
            setBaseEnvId((prev) => prev || allEnvs[0].id);
          }
        }

        // If no twin is currently open, switch straight to whole-environment compare when envs exist
        if (!currentTwinId && loadedTree.some((p) => p.environments.length >= 2)) {
          setMode('environment');
        }
      })
      .catch((e) => setError(e instanceof Error ? e.message : String(e)))
      .finally(() => setTreeLoading(false));
  }, [open, currentProjectId, currentEnvId, currentTwinId]);

  const sortedProjects = useMemo(() => {
    return [...tree].sort((a, b) => {
      if (a.id === currentProjectId) return -1;
      if (b.id === currentProjectId) return 1;
      return a.name.localeCompare(b.name);
    });
  }, [tree, currentProjectId]);

  if (!open) return null;

  const resolveModelRef = async (ref: string): Promise<InfraModel> => {
    if (ref === 'current:') {
      return currentModel;
    }
    if (ref.startsWith('snap:')) {
      const sid = ref.slice(5);
      return api.getSnapshot(currentTwinId, sid);
    }
    if (ref.startsWith('twin:')) {
      const twinId = ref.slice(5);
      const loaded = await api.getModel(twinId);
      return loaded.model;
    }
    throw new Error('Wybierz poprawny wariant lub snapshot.');
  };

  const runVariantCompare = async () => {
    if (!baseRef || !targetRef) return;
    setLoading(true);
    setError('');
    try {
      const [baseModel, targetModel] = await Promise.all([
        resolveModelRef(baseRef),
        resolveModelRef(targetRef),
      ]);
      const diff = await api.diffModels(baseModel, targetModel);
      setVariantResult(diff);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  const runEnvironmentCompare = async () => {
    if (!baseEnvId || !targetEnvId) return;
    setLoading(true);
    setError('');
    try {
      const diff = await api.diffEnvironments(baseEnvId, targetEnvId);
      setEnvResult(diff);
      const initialExpand: Record<string, boolean> = {};
      diff.paired_variants.forEach((pv, idx) => {
        initialExpand[`${pv.base_twin.id}:${pv.target_twin.id}`] = idx < 2;
      });
      setExpandedPairs(initialExpand);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  const renderVariantOptions = () => (
    <>
      <option value="">Wybierz wariant lub snapshot...</option>
      {currentTwinId && (
        <optgroup label="Edytor (otwarty model)">
          <option value="current:">Bieżący model w edytorze (roboczy)</option>
        </optgroup>
      )}
      {currentTwinId && snapshots.length > 0 && (
        <optgroup label="Snapshoty bieżącego wariantu">
          {snapshots.map((s) => (
            <option key={s.id} value={`snap:${s.id}`}>
              Snapshot: {s.name} (rew. {s.revision})
            </option>
          ))}
        </optgroup>
      )}
      {sortedProjects.map((proj) => {
        const directTwins =
          proj.twins && proj.twins.length > 0
            ? proj.twins
            : proj.environments.flatMap((env) => env.twins);
        if (directTwins.length === 0) return null;
        const isCurProj = proj.id === currentProjectId;
        const groupLabel = isCurProj
          ? `Projekt „${proj.name}” (bieżący)`
          : `Projekt „${proj.name}”`;
        return (
          <optgroup key={proj.id} label={groupLabel}>
            {directTwins.map((t) => {
              const legacySuffix = t.legacy_environment_name ? ` [${t.legacy_environment_name}]` : '';
              return (
                <option key={t.id} value={`twin:${t.id}`}>
                  {t.name}
                  {legacySuffix} (rew. {t.revision})
                  {t.id === currentTwinId ? ' · zapisany' : ''}
                </option>
              );
            })}
          </optgroup>
        );
      })}
      {tree.length === 0 && twins.length > 0 && (
        <optgroup label="Warianty w bieżącym projekcie">
          {twins.map((t) => (
            <option key={t.id} value={`twin:${t.id}`}>
              {t.name} (rew. {t.revision})
            </option>
          ))}
        </optgroup>
      )}
    </>
  );

  const hasLegacyEnvironments =
    sortedProjects.reduce((acc, p) => acc + p.environments.length, 0) >= 2;

  const renderEnvOptions = () => (
    <>
      <option value="">Wybierz środowisko...</option>
      {sortedProjects.map((proj) => {
        if (proj.environments.length === 0) return null;
        return (
          <optgroup
            key={proj.id}
            label={`${proj.name}${proj.id === currentProjectId ? ' (bieżący projekt)' : ''}`}
          >
            {proj.environments.map((env) => (
              <option key={env.id} value={env.id}>
                {proj.name} / {env.name} ({env.twins.length}{' '}
                {env.twins.length === 1 ? 'wariant' : 'war.'})
              </option>
            ))}
          </optgroup>
        );
      })}
    </>
  );

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card modal-lg" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>
            <GitCompare size={16} /> Porównywarka wariantów i snapshotów
          </h3>
          <button className="icon-btn" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          <div className="subtab-bar" style={{ marginBottom: 12 }}>
            <button
              className={mode === 'variant' ? 'btn-active' : ''}
              onClick={() => {
                setMode('variant');
                setError('');
              }}
            >
              <Layers size={14} /> Warianty i snapshoty
            </button>
            {hasLegacyEnvironments && (
              <button
                className={mode === 'environment' ? 'btn-active' : ''}
                onClick={() => {
                  setMode('environment');
                  setError('');
                }}
              >
                <Server size={14} /> Środowiska legacy
              </button>
            )}
          </div>

          {mode === 'variant' ? (
            <>
              <div className="diff-picker">
                <label>
                  <span>Baza (A - stan przed):</span>
                  <select
                    value={baseRef}
                    disabled={treeLoading}
                    onChange={(e) => setBaseRef(e.target.value)}
                  >
                    {renderVariantOptions()}
                  </select>
                </label>

                <button
                  type="button"
                  className="icon-btn"
                  style={{ marginBottom: 4 }}
                  title="Zamień strony A ↔ B"
                  onClick={() => {
                    const prevBase = baseRef;
                    setBaseRef(targetRef);
                    setTargetRef(prevBase);
                  }}
                >
                  <ArrowLeftRight size={15} />
                </button>

                <label>
                  <span>Cel (B - stan po):</span>
                  <select
                    value={targetRef}
                    disabled={treeLoading}
                    onChange={(e) => setTargetRef(e.target.value)}
                  >
                    {renderVariantOptions()}
                  </select>
                </label>

                <button
                  className="btn-primary"
                  disabled={!baseRef || !targetRef || loading}
                  onClick={() => void runVariantCompare()}
                >
                  {loading ? 'Porównuję...' : 'Porównaj'}
                </button>
              </div>
              <small className="muted-text" style={{ display: 'block', marginTop: 6 }}>
                Komponenty z różnych środowisk o tej samej nazwie (np. <code>db-01</code> w DEV i PROD) są
                automatycznie parowane, aby pokazać różnice parametrów i kosztów.
              </small>
            </>
          ) : (
            <>
              <div className="diff-picker">
                <label>
                  <span>Środowisko bazowe (A - np. DEV):</span>
                  <select
                    value={baseEnvId}
                    disabled={treeLoading}
                    onChange={(e) => setBaseEnvId(e.target.value)}
                  >
                    {renderEnvOptions()}
                  </select>
                </label>

                <button
                  type="button"
                  className="icon-btn"
                  style={{ marginBottom: 4 }}
                  title="Zamień środowiska A ↔ B"
                  onClick={() => {
                    const prevBase = baseEnvId;
                    setBaseEnvId(targetEnvId);
                    setTargetEnvId(prevBase);
                  }}
                >
                  <ArrowLeftRight size={15} />
                </button>

                <label>
                  <span>Środowisko docelowe (B - np. PROD):</span>
                  <select
                    value={targetEnvId}
                    disabled={treeLoading}
                    onChange={(e) => setTargetEnvId(e.target.value)}
                  >
                    {renderEnvOptions()}
                  </select>
                </label>

                <button
                  className="btn-primary"
                  disabled={!baseEnvId || !targetEnvId || loading}
                  onClick={() => void runEnvironmentCompare()}
                >
                  {loading ? 'Porównuję...' : 'Porównaj środowiska'}
                </button>
              </div>
              <small className="muted-text" style={{ display: 'block', marginTop: 6 }}>
                Porównuje wszystkie warianty między wybranymi środowiskami (np. DEV vs PROD), parując warianty o
                zgodnych nazwach (np. <code>Baseline</code>) i sumując koszty oraz zasoby całych środowisk.
              </small>
            </>
          )}

          {error && <div className="inline-error">{error}</div>}

          {mode === 'variant' && variantResult && <DiffResultDetails result={variantResult} />}

          {mode === 'environment' && envResult && (
            <div className="diff-results" style={{ marginTop: 14 }}>
              <div className="diff-env-banner">
                <strong>
                  {envResult.base_environment.project_name} / {envResult.base_environment.name}
                </strong>
                <span className="muted-text">→</span>
                <strong>
                  {envResult.target_environment.project_name} / {envResult.target_environment.name}
                </strong>
                <span className="chip chip-muted" style={{ marginLeft: 'auto' }}>
                  Sparowane warianty: {envResult.summary.variants_paired} · Tylko w A:{' '}
                  {envResult.summary.variants_only_in_base} · Tylko w B:{' '}
                  {envResult.summary.variants_only_in_target}
                </span>
              </div>

              <div className="kpi-grid">
                <div className="kpi-card">
                  <span>Warianty (A → B)</span>
                  <strong>
                    {envResult.base_totals.variants ?? 0} → {envResult.target_totals.variants ?? 0}
                  </strong>
                  <small>sparowane: {envResult.summary.variants_paired}</small>
                </div>
                <div className="kpi-card">
                  <span>Komponenty (łącznie)</span>
                  <strong>
                    +{envResult.summary.components_added} / -{envResult.summary.components_removed} / ~
                    {envResult.summary.components_modified}
                  </strong>
                  <small>
                    {envResult.base_totals.components} → {envResult.target_totals.components} szt.
                  </small>
                </div>
                <div className="kpi-card">
                  <span>Różnica OPEX / mies.</span>
                  <strong
                    className={
                      envResult.deltas.monthly_cost_pln > 0
                        ? 'text-warn'
                        : envResult.deltas.monthly_cost_pln < 0
                        ? 'text-ok'
                        : ''
                    }
                  >
                    {envResult.deltas.monthly_cost_pln > 0 ? '+' : ''}
                    {formatPln(envResult.deltas.monthly_cost_pln)}
                  </strong>
                  <small>
                    {formatPln(envResult.base_totals.monthly_cost_pln)} →{' '}
                    {formatPln(envResult.target_totals.monthly_cost_pln)}
                  </small>
                </div>
                <div className="kpi-card">
                  <span>Różnica zasobów (całe środowisko)</span>
                  <strong>
                    {formatDelta(envResult.deltas.cpu_cores, 'vCPU')} ·{' '}
                    {formatDelta(envResult.deltas.memory_gb, 'GB RAM')}
                  </strong>
                  <small>Dysk: {formatDelta(envResult.deltas.storage_gb, 'GB')}</small>
                </div>
              </div>

              {envResult.only_in_target.length > 0 && (
                <div className="diff-group">
                  <h4 className="text-ok">
                    Warianty obecne tylko w {envResult.target_environment.name} (
                    {envResult.only_in_target.length})
                  </h4>
                  {envResult.only_in_target.map((v) => (
                    <div key={v.id} className="diff-line diff-add">
                      + <strong>{v.name}</strong> (rew. {v.revision}) · {v.totals.components} komp. ·{' '}
                      {v.totals.relationships} rel. · OPEX {formatPln(v.totals.monthly_cost_pln)}
                    </div>
                  ))}
                </div>
              )}

              {envResult.only_in_base.length > 0 && (
                <div className="diff-group">
                  <h4 className="text-crit">
                    Warianty obecne tylko w {envResult.base_environment.name} (
                    {envResult.only_in_base.length})
                  </h4>
                  {envResult.only_in_base.map((v) => (
                    <div key={v.id} className="diff-line diff-rem">
                      - <strong>{v.name}</strong> (rew. {v.revision}) · {v.totals.components} komp. ·{' '}
                      {v.totals.relationships} rel. · OPEX {formatPln(v.totals.monthly_cost_pln)}
                    </div>
                  ))}
                </div>
              )}

              {envResult.paired_variants.length > 0 && (
                <div className="diff-group">
                  <h4>Porównanie sparowanych wariantów ({envResult.paired_variants.length})</h4>
                  {envResult.paired_variants.map((pv) => {
                    const pairKey = `${pv.base_twin.id}:${pv.target_twin.id}`;
                    const isOpen = !!expandedPairs[pairKey];
                    const s = pv.diff.summary;
                    return (
                      <div key={pairKey} className="diff-env-pair-card">
                        <button
                          type="button"
                          className="diff-env-pair-head"
                          onClick={() =>
                            setExpandedPairs((prev) => ({ ...prev, [pairKey]: !prev[pairKey] }))
                          }
                        >
                          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                            {isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                            <strong>{pv.name}</strong>
                            <small className="muted-text">
                              ({envResult.base_environment.name} rew.{pv.base_twin.revision} →{' '}
                              {envResult.target_environment.name} rew.{pv.target_twin.revision})
                            </small>
                          </span>
                          <span className="diff-env-pair-badges">
                            <span className="chip chip-muted">
                              +{s.components_added} / -{s.components_removed} / ~{s.components_modified} komp.
                            </span>
                            <span
                              className="chip"
                              style={{
                                color:
                                  pv.diff.deltas.monthly_cost_pln > 0
                                    ? 'var(--warn-text)'
                                    : pv.diff.deltas.monthly_cost_pln < 0
                                    ? 'var(--ok-text)'
                                    : 'var(--text-muted)',
                              }}
                            >
                              {pv.diff.deltas.monthly_cost_pln > 0 ? '+' : ''}
                              {formatPln(pv.diff.deltas.monthly_cost_pln)}
                            </span>
                          </span>
                        </button>
                        {isOpen && (
                          <div className="diff-env-pair-body">
                            <DiffResultDetails result={pv.diff} />
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}

              {envResult.paired_variants.length === 0 &&
                envResult.only_in_base.length === 0 &&
                envResult.only_in_target.length === 0 && (
                  <p className="muted-text">Oba wybrane środowiska nie zawierają jeszcze żadnych wariantów.</p>
                )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
