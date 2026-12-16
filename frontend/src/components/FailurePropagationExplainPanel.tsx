import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ExternalLink,
  GitCompare,
  Info,
  RefreshCw,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { useI18n } from '../i18n';
import type {
  ComponentTypeDef,
  FailureComponentExplainability,
  FailureNodeStatus,
  FailureSimulationCompareResult,
  InfraModel,
} from '../types/infratwin';
import { formatPln } from '../utils/format';
import { SimulationGraphPreview, type SimNodeOverlay } from './SimulationGraphPreview';

export const FAILURE_STATUS_META: Record<FailureNodeStatus, { label: string; short: string; cls: string }> = {
  failed_direct: { label: 'Uszkodzony (źródło)', short: 'FAILED (źródło)', cls: 'sev-pill sev-critical' },
  failed_cascade: { label: 'Awaria kaskadowa', short: 'FAILED', cls: 'sev-pill sev-high' },
  degraded: { label: 'Zdegradowany', short: 'DEGRADED', cls: 'sev-pill sev-medium' },
  protected_failover: { label: 'Ochroniony (HA/Failover)', short: 'PROTECTED', cls: 'sev-pill sev-ok' },
  healthy: { label: 'Sprawny', short: 'OPERATIONAL', cls: 'sev-pill sev-low' },
  indeterminate: { label: 'Nieustalony (brak zbieżności)', short: 'INDETERMINATE', cls: 'sev-pill sev-medium' },
};

const ORIGIN_LABELS: Record<string, string> = {
  explicit_property: 'konfiguracja modelu',
  scenario_override: 'nadpisanie scenariusza',
  type_default: 'domyślne typu',
  relation_type_default: 'domyślne relacji',
  global_default: 'domyślne globalne',
};

function fmtOrigin(origin?: string | null): string {
  if (!origin) return 'domyślne';
  return ORIGIN_LABELS[origin] ?? origin;
}

interface ExplainPanelProps {
  detail: FailureComponentExplainability;
  modelName: string;
  modelId: string;
  onClose: () => void;
  onFocusComponent: (componentId: string, fieldKey?: string, profile?: string) => void;
}

export function FailureComponentExplainabilityPanel({
  detail,
  modelName,
  modelId,
  onClose,
  onFocusComponent,
}: ExplainPanelProps) {
  const { t } = useI18n();
  const statusInfo = FAILURE_STATUS_META[detail.status] ?? FAILURE_STATUS_META.healthy;
  const degPct = Math.round(detail.degradation * 100);
  const thr = detail.threshold_evaluation;
  const res = detail.resilience_evaluation;

  return (
    <div className="fp-explain-panel" data-testid="failure-explainability-panel">
      <div className="fp-explain-head">
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <strong>Wyjaśnienie stanu: {detail.component_name}</strong>
            <span className={statusInfo.cls}>{statusInfo.label}</span>
            {detail.in_cycle && (
              <span className="sev-pill sev-medium" title="Komponent należy do cyklu zależności w grafie">
                <RefreshCw size={10} /> W cyklu
              </span>
            )}
          </div>
          <small className="muted-text">
            Model: {modelName} ({modelId}) · Iteracja zmiany:{' '}
            {detail.state_changed_iteration !== null ? detail.state_changed_iteration : 'brak zmian'}
          </small>
        </div>
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="btn-xs"
            data-testid="explain-configure-propagation-btn"
            onClick={() => onFocusComponent(detail.component_id, 'dependency_groups', 'propagation')}
          >
            <SlidersHorizontal size={11} /> {t('inspector.relPropagation.openInInspector')}
          </button>
          <button
            type="button"
            className="btn-xs"
            onClick={() => onFocusComponent(detail.component_id)}
          >
            <ExternalLink size={11} /> Otwórz w Edytorze
          </button>
          <button type="button" className="btn-xs" onClick={onClose} aria-label="Zamknij wyjaśnienie">
            <X size={12} />
          </button>
        </div>
      </div>

      {/* Summary key-value cards */}
      <div className="fp-explain-kv">
        <div className="fp-kv-card">
          <span className="muted-text">Stopień degradacji</span>
          <strong>{degPct}% ({detail.degradation.toFixed(2)})</strong>
        </div>
        <div className="fp-kv-card">
          <span className="muted-text">Iteracja (krok propagacji)</span>
          <strong>{detail.state_changed_iteration !== null ? `Iteracja ${detail.state_changed_iteration}` : '—'}</strong>
        </div>
        {thr && (
          <>
            <div className="fp-kv-card">
              <span className="muted-text">Łączny wpływ zależności</span>
              <strong>{thr.total_dependency_impact.toFixed(3)}</strong>
              <small className="muted-text">
                {thr.aggregation_method ? `agregacja: ${thr.aggregation_method}` : `wariant: ${thr.variant}`}
              </small>
            </div>
            <div className="fp-kv-card">
              <span className="muted-text">Próg degradacji / awarii</span>
              <strong>
                {thr.degradation_threshold.toFixed(2)} / {thr.failure_threshold.toFixed(2)}
              </strong>
              <small className="muted-text">
                przekroczono: <strong>{thr.threshold_crossed ?? 'none'}</strong> ({fmtOrigin(thr.failure_threshold_origin)})
              </small>
            </div>
          </>
        )}
      </div>

      {/* Primary reason & multiple causes */}
      <div>
        <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>Przyczyny zmiany stanu</div>
        <p style={{ margin: '0 0 4px', fontSize: 12 }}>{detail.primary_reason || 'Brak zmian — komponent pozostał sprawny.'}</p>
        {detail.causes.length > 1 && (
          <ul style={{ margin: '4px 0 0', paddingLeft: 18, fontSize: 11.5 }} className="muted-text">
            {detail.causes.map((c, idx) => (
              <li key={idx}>{c}</li>
            ))}
          </ul>
        )}
      </div>

      {/* Contributing dependencies */}
      {detail.contributing_dependencies.length > 0 && (
        <div>
          <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>
            Zależności wpływające na komponent ({detail.contributing_dependencies.length})
          </div>
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Zależność</th>
                  <th>Relacja</th>
                  <th>Stan źródła</th>
                  <th>Waga (źródło)</th>
                  <th>Wpływ</th>
                  <th>Charakter</th>
                </tr>
              </thead>
              <tbody>
                {detail.contributing_dependencies.map((dep, idx) => (
                  <tr key={`${dep.component_id}-${dep.edge_id ?? idx}`}>
                    <td>
                      <button
                        type="button"
                        className="link-btn"
                        onClick={() => onFocusComponent(dep.component_id)}
                      >
                        {dep.component_name}
                      </button>
                    </td>
                    <td><code>{dep.relation_type}</code></td>
                    <td>
                      {FAILURE_STATUS_META[dep.source_status]?.short ?? dep.source_status} (
                      {Math.round(dep.source_degradation * 100)}%)
                    </td>
                    <td>
                      {dep.raw_weight.toFixed(2)}
                      {Math.abs(dep.effective_weight - dep.raw_weight) > 1e-4 && (
                        <> → norm. {dep.effective_weight.toFixed(2)}</>
                      )}{' '}
                      <small className="muted-text">({fmtOrigin(dep.weight_origin)})</small>
                    </td>
                    <td><strong>{dep.contribution.toFixed(3)}</strong></td>
                    <td>
                      {dep.role === 'structural_hard' || dep.role === 'hard_dependency' ? (
                        <span className="sev-pill sev-critical">Twarda</span>
                      ) : dep.role.includes('group') ? (
                        <span className="sev-pill sev-low">{dep.role}</span>
                      ) : (
                        <span className="muted-text">{dep.role}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Boolean Dependency Groups */}
      {detail.dependency_groups.length > 0 && (
        <div>
          <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>
            Ocenione grupy zależności (AND / OR / K-of-N / Active-Standby)
          </div>
          <div className="issues-list">
            {detail.dependency_groups.map((grp) => (
              <div
                key={grp.group_id}
                className={`issue-item sev-${grp.satisfied ? 'info' : 'error'}`}
              >
                {grp.satisfied ? <ShieldCheck size={14} /> : <AlertTriangle size={14} />}
                <div>
                  <div className="issue-code">
                    {grp.operator} · {grp.group_id} ({grp.usable_count}/{grp.total_count}, min {grp.required_count})
                  </div>
                  <strong>{grp.satisfied ? 'Warunek spełniony' : 'Warunek niespełniony'}</strong>
                  <p>{grp.reason}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Resilience evaluation */}
      {res && (
        <div>
          <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>
            Ocena mechanizmów odporności (HA / Failover / Replikacja / Backup)
          </div>
          <div className="fp-model-meta-box">
            <div>
              <strong>Wynik:</strong>{' '}
              {res.protected
                ? `Ochrona skuteczna (${res.mechanism})`
                : 'Ochrona nieskuteczna lub niedostępna'}
            </div>
            {res.summary && <div>{res.summary}</div>}
            {res.required_quorum !== null && (
              <div>
                Quorum: dostępne {res.available_replica_count} / wymagane {res.required_quorum} (
                {res.quorum_satisfied ? 'spełnione' : 'niespełnione'})
              </div>
            )}
            {res.standby_or_replica_ids.length > 0 && (
              <div>
                Węzły zapasowe / repliki: <code>{res.standby_or_replica_ids.join(', ')}</code>
              </div>
            )}
            {res.shared_failure_domains.length > 0 && (
              <div className="text-warn">
                Współdzielone domeny awarii: {res.shared_failure_domains.join(', ')}
              </div>
            )}
            {res.blocking_reasons.length > 0 && (
              <div className="text-crit">
                Powody nieskuteczności: {res.blocking_reasons.join('; ')}
              </div>
            )}
            {res.assumptions.length > 0 && (
              <ul>
                {res.assumptions.map((a, idx) => (
                  <li key={idx}>{a}</li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}

      {/* 9-Dimensional ComponentState */}
      <div>
        <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 4 }}>
          Wielowymiarowy stan komponentu (ComponentState)
        </div>
        <div className="fp-dim-chips">
          {Object.entries(detail.final_dimensions).map(([dimKey, dimVal]) => {
            const initVal = detail.initial_dimensions[dimKey];
            const changed = initVal !== undefined && initVal !== dimVal;
            return (
              <span key={dimKey} className={`fp-dim-chip${changed ? ' is-changed' : ''}`}>
                {dimKey}: {changed ? `${initVal} → ${dimVal}` : dimVal}
              </span>
            );
          })}
        </div>
      </div>
    </div>
  );
}

interface ComparisonPanelProps {
  model: InfraModel;
  types: ComponentTypeDef[];
  compareResult: FailureSimulationCompareResult;
  onFocusComponent: (componentId: string) => void;
}

export function FailureModelComparisonPanel({
  model,
  types,
  compareResult,
  onFocusComponent,
}: ComparisonPanelProps) {
  const [onlyDivergent, setOnlyDivergent] = useState(true);
  const [selectedDiffId, setSelectedDiffId] = useState<string | null>(
    compareResult.component_diffs[0]?.component_id ?? null
  );

  const compOverlays = useMemo(() => {
    const map: Record<string, SimNodeOverlay> = {};
    const ov = compareResult.comparison_graph_overlay;
    const divSet = new Set(ov.divergent_ids);
    const failSet = new Set(ov.unanimous_failed_ids);
    const degSet = new Set(ov.unanimous_degraded_ids);
    const protSet = new Set(ov.unanimous_protected_ids);

    for (const c of model.components) {
      if (divSet.has(c.id)) {
        const entry = ov.per_component_summary[c.id];
        const summaryParts = entry
          ? Object.values(entry.states_by_model)
              .map((s) => `${s.label.split(' ')[0]}:${FAILURE_STATUS_META[s.status]?.short ?? s.status}`)
              .slice(0, 2)
              .join(' | ')
          : 'Rozbieżny stan';
        map[c.id] = { tone: 'info', badge: 'RÓŻNICA', subtitle: summaryParts };
      } else if (failSet.has(c.id)) {
        map[c.id] = { tone: 'crit', badge: 'ZGODNY FAIL', subtitle: 'Wszystkie modele: FAILED' };
      } else if (degSet.has(c.id)) {
        map[c.id] = { tone: 'warn', badge: 'ZGODNA DEG', subtitle: 'Wszystkie modele: DEGRADED' };
      } else if (protSet.has(c.id)) {
        map[c.id] = { tone: 'ok', badge: 'ZGODNE HA', subtitle: 'Wszystkie modele: PROTECTED' };
      } else {
        map[c.id] = { tone: 'dim', subtitle: 'Zgodnie sprawny' };
      }
    }
    return map;
  }, [compareResult, model.components]);

  const highlightEdges = useMemo(() => {
    const edgeSet = new Set<string>();
    for (const res of Object.values(compareResult.results_by_model)) {
      for (const eid of res.graph_overlay.cascade_edge_ids) {
        edgeSet.add(eid);
      }
    }
    return edgeSet;
  }, [compareResult]);

  const displayedComponents = useMemo(() => {
    if (onlyDivergent) return compareResult.component_diffs;
    return model.components.map((c) => {
      const existing = compareResult.component_diffs.find((d) => d.component_id === c.id);
      if (existing) return existing;
      const summary = compareResult.comparison_graph_overlay.per_component_summary[c.id];
      return {
        component_id: c.id,
        component_name: c.name,
        category: types.find((t) => t.key === c.type_key && t.version === c.type_version)?.category ?? c.type_key,
        divergence_kind: 'status_divergence' as const,
        max_degradation_spread: 0,
        states_by_model: summary?.states_by_model ?? {},
        explanation: summary?.explanation ?? 'Wszystkie modele zwróciły identyczny stan.',
      };
    });
  }, [onlyDivergent, compareResult, model.components, types]);

  const selectedSummary = selectedDiffId
    ? compareResult.comparison_graph_overlay.per_component_summary[selectedDiffId]
    : null;
  const selectedNode = selectedDiffId ? model.components.find((c) => c.id === selectedDiffId) : null;
  const modelColumns = compareResult.comparison_table;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }} data-testid="failure-comparison-panel">
      <div className="active-model-banner">
        <span>
          <GitCompare size={14} style={{ verticalAlign: 'middle', marginRight: 6 }} />
          Porównanie <strong>{compareResult.models_compared}</strong> modeli propagacji na identycznym stanie początkowym (
          <code>{compareResult.initial_state_id}</code>)
        </span>
        <span className="muted-text">
          Przygotowanie współdzielonej topologii: {compareResult.topology_prep_time_ms.toFixed(2)} ms · Rozbieżne komponenty:{' '}
          <strong>
            {compareResult.divergent_components_count}/{compareResult.total_components_count}
          </strong>
        </span>
      </div>

      {/* Neutral framing banner (Section 14) */}
      <div className="fp-neutral-note">
        <Info size={13} style={{ verticalAlign: 'middle', marginRight: 6 }} />
        {compareResult.interpretation_note}
      </div>

      {/* Side-by-side metrics matrix */}
      <div className="panel-card">
        <h3>Porównanie metryk modeli propagacji</h3>
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Metryka</th>
                {modelColumns.map((m) => (
                  <th key={m.model_key}>
                    {m.label}
                    {m.variant && (
                      <div>
                        <small className="muted-text">{m.variant}</small>
                      </div>
                    )}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Bezpośrednie awarie</td>
                {modelColumns.map((m) => <td key={m.model_key}><strong>{m.direct_failed_count}</strong></td>)}
              </tr>
              <tr>
                <td>Awarie kaskadowe</td>
                {modelColumns.map((m) => <td key={m.model_key}><strong className={m.cascade_failed_count > 0 ? 'text-crit' : ''}>{m.cascade_failed_count}</strong></td>)}
              </tr>
              <tr>
                <td>Zdegradowane komponenty</td>
                {modelColumns.map((m) => <td key={m.model_key}><strong className={m.degraded_count > 0 ? 'text-warn' : ''}>{m.degraded_count}</strong></td>)}
              </tr>
              <tr>
                <td>Średni / maks. stopień degradacji</td>
                {modelColumns.map((m) => (
                  <td key={m.model_key}>
                    {Math.round(m.avg_degradation * 100)}% / {Math.round(m.max_degradation * 100)}%
                  </td>
                ))}
              </tr>
              <tr>
                <td>Ochronione (HA / Failover / Repliki)</td>
                {modelColumns.map((m) => <td key={m.model_key}><span className="text-ok">{m.protected_failover_count}</span></td>)}
              </tr>
              <tr>
                <td>Dotknięte usługi biznesowe</td>
                {modelColumns.map((m) => <td key={m.model_key}>{m.affected_business_services_count}</td>)}
              </tr>
              <tr>
                <td>Blast radius (liczba / %)</td>
                {modelColumns.map((m) => <td key={m.model_key}>{m.blast_radius_count} ({m.blast_radius_pct}%)</td>)}
              </tr>
              <tr>
                <td>Szacowana strata (łącznie / przestój+SLA)</td>
                {modelColumns.map((m) => (
                  <td key={m.model_key}>
                    <strong>{formatPln(m.total_expected_loss_pln)}</strong>
                    <div><small className="muted-text">{formatPln(m.downtime_and_sla_pln)}</small></div>
                  </td>
                ))}
              </tr>
              <tr>
                <td>Iteracje propagacji / zbieżność</td>
                {modelColumns.map((m) => (
                  <td key={m.model_key}>
                    {m.iterations_count} ·{' '}
                    <span className={m.converged ? 'text-ok' : 'text-warn'}>
                      {m.converged ? 'Zbieżny' : m.termination_status}
                    </span>
                  </td>
                ))}
              </tr>
              <tr>
                <td>Czas obliczeń / ocenione krawędzie</td>
                {modelColumns.map((m) => (
                  <td key={m.model_key}>
                    {m.computation_time_ms.toFixed(2)} ms · {m.evaluated_edges_count} rel.
                  </td>
                ))}
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      {/* Graph Diff Visualization */}
      <SimulationGraphPreview
        model={model}
        types={types}
        overlays={compOverlays}
        highlightEdgeIds={highlightEdges}
        selectedNodeId={selectedDiffId}
        highlightEdgeColor="var(--accent)"
        onNodeClick={(cid) => setSelectedDiffId(cid)}
        nodeClickHint="Kliknij węzeł na grafie, aby porównać jego stany i przyczyny między modelami"
        legend={[
          { tone: 'info', label: 'Różnica między modelami' },
          { tone: 'crit', label: 'Zgodnie uszkodzony (FAILED)' },
          { tone: 'warn', label: 'Zgodnie zdegradowany' },
          { tone: 'ok', label: 'Zgodnie ochroniony (HA)' },
          { tone: 'dim', label: 'Zgodnie sprawny' },
        ]}
      />

      {/* Selected Component Comparison Breakdown */}
      {selectedNode && selectedSummary && (
        <div className="fp-explain-panel" data-testid="comparison-node-detail">
          <div className="fp-explain-head">
            <div>
              <strong>Porównanie komponentu: {selectedNode.name}</strong>{' '}
              <span className={`sev-pill ${selectedSummary.classification === 'divergent' ? 'sev-medium' : 'sev-low'}`}>
                {selectedSummary.classification === 'divergent' ? 'Rozbieżny między modelami' : 'Zgodny we wszystkich modelach'}
              </span>
            </div>
            <button type="button" className="btn-xs" onClick={() => onFocusComponent(selectedNode.id)}>
              <ExternalLink size={11} /> Edytor
            </button>
          </div>
          <div className="fp-explain-kv">
            {Object.entries(selectedSummary.states_by_model).map(([mKey, st]) => {
              const meta = FAILURE_STATUS_META[st.status] ?? FAILURE_STATUS_META.healthy;
              return (
                <div key={mKey} className="fp-kv-card">
                  <span className="muted-text">{st.label}</span>
                  <div>
                    <span className={meta.cls}>{meta.short}</span>{' '}
                    <strong>{Math.round(st.degradation * 100)}%</strong>
                  </div>
                  <small className="muted-text">{st.primary_reason || 'Sprawny'}</small>
                </div>
              );
            })}
          </div>
          <small className="muted-text">{selectedSummary.explanation}</small>
        </div>
      )}

      {/* Per-component differences table */}
      <div className="panel-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
          <h3 style={{ margin: 0 }}>
            Różnice w stanach komponentów ({compareResult.divergent_components_count} rozbieżnych)
          </h3>
          <label className="sec-toggle">
            <input
              type="checkbox"
              checked={onlyDivergent}
              onChange={(e) => setOnlyDivergent(e.target.checked)}
            />
            Pokaż tylko komponenty z różnicami
          </label>
        </div>
        {displayedComponents.length === 0 ? (
          <p className="muted-text">
            Wszystkie wybrane modele propagacji dały identyczne stany końcowe dla tego scenariusza.
          </p>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Komponent</th>
                  {modelColumns.map((m) => (
                    <th key={m.model_key}>{m.label}</th>
                  ))}
                  <th>Wyjaśnienie różnic</th>
                </tr>
              </thead>
              <tbody>
                {displayedComponents.map((diff) => (
                  <tr
                    key={diff.component_id}
                    onClick={() => setSelectedDiffId(diff.component_id)}
                    style={{ cursor: 'pointer' }}
                  >
                    <td>
                      <button
                        type="button"
                        className="link-btn"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedDiffId(diff.component_id);
                        }}
                      >
                        {diff.component_name}
                      </button>
                      <div>
                        <small className="muted-text">{diff.category}</small>
                      </div>
                    </td>
                    {modelColumns.map((m) => {
                      const entry = diff.states_by_model[m.model_key];
                      const meta = entry ? FAILURE_STATUS_META[entry.status] : FAILURE_STATUS_META.healthy;
                      return (
                        <td key={m.model_key}>
                          <span className={meta.cls}>{meta.short}</span>
                          {entry && entry.degradation > 0 && (
                            <div>
                              <small className="muted-text">{Math.round(entry.degradation * 100)}%</small>
                            </div>
                          )}
                        </td>
                      );
                    })}
                    <td>
                      <small>{diff.explanation}</small>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
