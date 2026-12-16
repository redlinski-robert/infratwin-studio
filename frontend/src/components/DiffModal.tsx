import { useEffect, useMemo, useState } from 'react';
import { ArrowLeftRight, GitCompare, X } from 'lucide-react';
import { api } from '../api/client';
import type {
  DiffResult,
  HierarchyProjectTree,
  InfraModel,
  SnapshotSummary,
  TwinEntity,
} from '../types/infratwin';
import { formatPln } from '../utils/format';

interface DiffModalProps {
  open: boolean;
  currentProjectId: string;
  currentTwinId: string;
  currentModel: InfraModel;
  twins: TwinEntity[];
  snapshots: SnapshotSummary[];
  onClose: () => void;
}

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
  currentTwinId,
  currentModel,
  twins,
  snapshots,
  onClose,
}: DiffModalProps) {
  const [tree, setTree] = useState<HierarchyProjectTree[]>([]);
  const [treeLoading, setTreeLoading] = useState(false);

  // Variant compare state (supports cross-project variant and snapshot comparison)
  const [baseRef, setBaseRef] = useState('');
  const [targetRef, setTargetRef] = useState('');
  const [variantResult, setVariantResult] = useState<DiffResult | null>(null);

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
        setTargetRef((prev) => prev || (currentTwinId ? 'current:' : ''));
      })
      .catch((e) => setError(e instanceof Error ? e.message : String(e)))
      .finally(() => setTreeLoading(false));
  }, [open, currentProjectId, currentTwinId]);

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
        const directTwins = proj.twins ?? [];
        if (directTwins.length === 0) return null;
        const isCurProj = proj.id === currentProjectId;
        const groupLabel = isCurProj
          ? `Projekt „${proj.name}” (bieżący)`
          : `Projekt „${proj.name}”`;
        return (
          <optgroup key={proj.id} label={groupLabel}>
            {directTwins.map((t) => (
              <option key={t.id} value={`twin:${t.id}`}>
                {t.name} (rew. {t.revision})
                {t.id === currentTwinId ? ' · zapisany' : ''}
              </option>
            ))}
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
            Komponenty z różnych wariantów o tej samej tożsamości lub nazwie (np. <code>db-01</code>) są
            automatycznie parowane, aby pokazać różnice parametrów i kosztów.
          </small>

          {error && <div className="inline-error">{error}</div>}

          {variantResult && <DiffResultDetails result={variantResult} />}
        </div>
      </div>
    </div>
  );
}
