import { useEffect, useRef, useState } from 'react';
import { Crosshair, Network, RefreshCw, X } from 'lucide-react';
import { api } from '../api/client';
import type { ComponentNode, ImpactResult, ProjectedGraph } from '../types/infratwin';
import { describeGraphStatus } from '../utils/graphStatus';

interface GraphExplorerModalProps {
  open: boolean;
  twinId: string;
  scopeLabel: string;
  savedRevision: number;
  dirty: boolean;
  onClose: () => void;
  onApplyImpactToCanvas: (impact: ImpactResult) => void;
}

export function GraphExplorerModal({
  open,
  twinId,
  scopeLabel,
  savedRevision,
  dirty,
  onClose,
  onApplyImpactToCanvas,
}: GraphExplorerModalProps) {
  const [graph, setGraph] = useState<ProjectedGraph | null>(null);
  const [graphErr, setGraphErr] = useState('');
  const [loading, setLoading] = useState(false);
  const [saved, setSaved] = useState<{ revision: number; components: ComponentNode[] } | null>(null);
  const [selectedCid, setSelectedCid] = useState('');
  const [impact, setImpact] = useState<ImpactResult | null>(null);
  const [impactError, setImpactError] = useState('');
  const graphRequest = useRef(0);
  const impactRequest = useRef(0);

  const loadGraph = async () => {
    if (!twinId) return;
    const requestId = ++graphRequest.current;
    impactRequest.current += 1;
    setLoading(true);
    setGraphErr('');
    setImpact(null);
    setImpactError('');
    const [modelResult, graphResult] = await Promise.allSettled([api.getModel(twinId), api.getProjectedGraph(twinId)]);
    if (requestId !== graphRequest.current) return;
    if (modelResult.status === 'fulfilled') {
      const { revision, model } = modelResult.value;
      setSaved({ revision, components: model.components });
      setSelectedCid((id) => model.components.some((component) => component.id === id) ? id : model.components[0]?.id ?? '');
    } else {
      setSaved(null);
      setSelectedCid('');
    }
    if (graphResult.status === 'fulfilled') setGraph(graphResult.value);
    else {
      setGraph(null);
      setGraphErr(graphResult.reason instanceof Error ? graphResult.reason.message : 'Graf zależności jest chwilowo niedostępny.');
    }
    setLoading(false);
  };

  useEffect(() => {
    if (open && twinId) void loadGraph();
    return () => { graphRequest.current += 1; impactRequest.current += 1; };
  }, [open, twinId]);

  if (!open) return null;

  const inspectImpact = async (cid: string) => {
    const requestId = ++impactRequest.current;
    setSelectedCid(cid);
    setImpact(null);
    setImpactError('');
    if (!cid || !twinId) return;
    try {
      const res = await api.getComponentImpact(twinId, cid);
      if (requestId === impactRequest.current) setImpact(res);
    } catch {
      if (requestId === impactRequest.current) setImpactError('Nie udało się policzyć zależności dla tego zasobu.');
    }
  };

  const revision = saved?.revision ?? savedRevision;
  const graphStatus = graph ? describeGraphStatus(graph.revision, revision) : graphErr;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card modal-xl" role="dialog" aria-modal="true" aria-labelledby="graph-explorer-title" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h3 id="graph-explorer-title"><Network size={16} /> Zależności modelu</h3>
            <small className="muted-text">{scopeLabel} · Zapisana rewizja {revision}</small>
          </div>
          <button type="button" className="icon-btn" aria-label="Zamknij zależności" onClick={onClose}>
            <X size={16} />
          </button>
        </div>
        <div className="modal-body">
          {dirty && (
            <div className="inline-warn">
              Analiza zależności korzysta z ostatniej zapisanej rewizji. Zapisz szkic, aby uwzględnić aktualne edycje.
            </div>
          )}

          <div className="graph-sync-bar">
            <span className={!loading && graph?.revision === revision ? 'text-ok' : 'text-warn'} role="status">
              {loading ? 'Sprawdzam aktualność grafu…' : graphStatus}
              {!loading && graph && ` · węzły ${graph.nodes.length} · relacje ${graph.edges.length}`}
            </span>
            <button type="button" disabled={loading} onClick={loadGraph}>
              <RefreshCw size={13} /> Sprawdź aktualność grafu
            </button>
          </div>

          <section className="report-section">
            <h4>Zasięg awarii (Blast Radius)</h4>
            {!loading && !saved && <p className="inline-warn">Nie udało się odczytać zapisanych zasobów modelu.</p>}
            <div className="diff-picker">
              <label>
                <span>Wybierz komponent do analizy ścieżek:</span>
                <select value={selectedCid} disabled={loading || !saved} onChange={(e) => void inspectImpact(e.target.value)}>
                  <option value="">Wybierz komponent...</option>
                  {saved?.components.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name} ({c.type_key})
                    </option>
                  ))}
                </select>
              </label>
              <button
                className="btn-primary"
                disabled={loading || !selectedCid}
                onClick={() => void inspectImpact(selectedCid)}
              >
                Analizuj ścieżki
              </button>
              {impact && (
                <button
                  onClick={() => {
                    onApplyImpactToCanvas(impact);
                    onClose();
                  }}
                >
                  <Crosshair size={13} /> Podświetl na grafie
                </button>
              )}
            </div>
            {impactError && <p className="inline-warn" role="alert">{impactError}</p>}

            {impact && (
              <div className="two-col-grid" style={{ marginTop: 12 }}>
                <div className="impact-panel">
                  <h5 className="text-crit">
                    Zależne komponenty / Blast Radius ({impact.affected_components.length})
                  </h5>
                  <small className="muted-text">
                    Źródło · {impact.source === 'neo4j' ? 'Graf zależności (Neo4j legacy)' : 'Silnik grafowy (PostgreSQL)'}
                  </small>
                  {impact.affected_components.length === 0 ? (
                    <p className="muted-text">Żaden komponent nie zależy bezpośrednio ani pośrednio.</p>
                  ) : (
                    <ul className="impact-list">
                      {impact.affected_components.map((item) => (
                        <li key={item.id}>
                          <strong>{item.name}</strong> ({item.type_key}) · skok: {item.distance}
                          <small>{item.paths.map((p) => p.join(' → ')).join(' | ')}</small>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="impact-panel">
                  <h5 className="text-info">
                    Zależności wychodzące ({impact.dependencies.length})
                  </h5>
                  {impact.dependencies.length === 0 ? (
                    <p className="muted-text">Brak zależności wychodzących.</p>
                  ) : (
                    <ul className="impact-list">
                      {impact.dependencies.map((item) => (
                        <li key={item.id}>
                          <strong>{item.name}</strong> ({item.type_key}) · skok: {item.distance}
                          <small>{item.paths.map((p) => p.join(' → ')).join(' | ')}</small>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}
          </section>

          {graph && (
            <section className="report-section">
              <h4>Relacje w grafie zależności ({graph.edges.length})</h4>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Źródło</th>
                    <th>Relacja</th>
                    <th>Cel</th>
                  </tr>
                </thead>
                <tbody>
                  {graph.edges.map((e) => {
                    const src = graph.nodes.find((n) => n.id === e.source)?.name ?? e.source;
                    const tgt = graph.nodes.find((n) => n.id === e.target)?.name ?? e.target;
                    return (
                      <tr key={e.id}>
                        <td>{src}</td>
                        <td>
                          <code>{e.type_key}</code>
                        </td>
                        <td>{tgt}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
