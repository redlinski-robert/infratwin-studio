import { useCallback, useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, Play, ShieldCheck, Sparkles } from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import type {
  ActorDefinitionItem,
  BehavioralExecuteResponse,
  BehaviorFlowItem,
  ExperimentCAiSwarmResponse,
  InfraModel,
} from '../types/infratwin';

interface Props {
  projectId: string;
  twinId?: string;
  model: InfraModel;
  onProjectTo3d?: (res: BehavioralExecuteResponse, label: string, modelOverride?: InfraModel) => void;
}

export function BehavioralSimulationRunnerBar({ projectId, twinId, model, onProjectTo3d }: Props) {
  const { locale, t } = useI18n();
  const [expanded, setExpanded] = useState(false);
  const [actors, setActors] = useState<ActorDefinitionItem[]>([]);
  const [businessFlows, setBusinessFlows] = useState<BehaviorFlowItem[]>([]);
  const [selectedActorIds, setSelectedActorIds] = useState<string[]>([
    'builtin_standard_web_user',
    'builtin_retry_api_bot',
    'builtin_ai_worker',
  ]);
  const [selectedBizFlowId, setSelectedBizFlowId] = useState<string>('builtin_checkout_order_process');
  const [injectFault, setInjectFault] = useState<boolean>(true);
  const [running, setRunning] = useState(false);
  const [runningExpC, setRunningExpC] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<BehavioralExecuteResponse | null>(null);
  const [expC, setExpC] = useState<ExperimentCAiSwarmResponse | null>(null);
  const [active3dVariant, setActive3dVariant] = useState<'bas' | 'c1' | 'c2' | null>(null);

  const loadLibraries = useCallback(async () => {
    if (!projectId) return;
    try {
      const [actList, flowList] = await Promise.all([
        api.listActors(projectId),
        api.listBehaviorFlows(projectId, { flow_kind: 'business_process' }),
      ]);
      setActors(actList);
      setBusinessFlows(flowList);
    } catch {
      // Non-fatal in offline/fallback tests
    }
  }, [projectId]);

  useEffect(() => {
    if (expanded) {
      void loadLibraries();
    }
  }, [expanded, loadLibraries]);

  const toggleActor = (id: string) => {
    setSelectedActorIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleRun = async () => {
    if (!projectId || selectedActorIds.length === 0 || running) return;
    setRunning(true);
    setError('');
    try {
      const primaryCompId = model.components[0]?.id;
      const fallbackCompId = model.components[1]?.id;
      const faultWindows =
        injectFault && primaryCompId
          ? [
              {
                component_id: primaryCompId,
                start_sec: 15,
                end_sec: 35,
                capacity_scale: 0.15,
                added_latency_ms: 500,
                forced_error_rate_pct: 85,
              },
            ]
          : [];
      const targetIds = [primaryCompId, fallbackCompId].filter((v): v is string => Boolean(v));
      const res = await api.executeBehavioralSimulation(projectId, {
        twin_id: twinId || null,
        model: model.components.length > 0 ? model : null,
        duration_sec: 60,
        dt_sec: 1.0,
        seed: 42,
        actor_bindings: selectedActorIds.map((aid, idx) => ({
          actor_id: aid,
          target_component_ids: targetIds,
          business_flow_id: idx === 0 && selectedBizFlowId ? selectedBizFlowId : null,
          enabled: true,
        })),
        fault_windows: faultWindows,
        persist_execution: true,
      });
      setResult(res);
      setActive3dVariant('bas');
      onProjectTo3d?.(res, 'BAS Library Run');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  };

  const handleRunExpC = async () => {
    if (!projectId || runningExpC) return;
    setRunningExpC(true);
    setError('');
    try {
      const res = await api.runExperimentCAiSwarm(projectId, 42, 120);
      setExpC(res);
      setActive3dVariant('c2');
      onProjectTo3d?.(res.c2_guarded, 'Experiment C2: Stigmergic Guardrails', res.model);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunningExpC(false);
    }
  };

  return (
    <section className="behavioral-runner-bar" data-testid="bas-library-runner">
      <div className="behavioral-runner-head">
        <button
          type="button"
          className="behavioral-runner-toggle"
          data-testid="bas-runner-toggle"
          aria-expanded={expanded}
          onClick={() => setExpanded((v) => !v)}
        >
          {expanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
          <strong>{t('behavioral.runner.title')}</strong>
        </button>

        {result && (
          <span className="behavioral-runner-badge" data-testid="bas-runner-conservation">
            <ShieldCheck size={12} />
            {t('behavioral.runner.conservationOk')} · {result.wall_time_ms} ms
          </span>
        )}
      </div>

      {expanded && (
        <div className="behavioral-runner-body">
          <div className="behavioral-runner-controls">
            <div className="behavioral-runner-actors">
              <span className="behavioral-runner-label">{t('behavioral.runner.selectActors')}</span>
              <div className="behavioral-dock-chips">
                {actors.map((a) => {
                  const active = selectedActorIds.includes(a.id);
                  return (
                    <button
                      key={a.id}
                      type="button"
                      className={`behavioral-dock-chip${active ? ' is-active' : ''}`}
                      data-testid={`bas-runner-actor-${a.key}`}
                      onClick={() => toggleActor(a.id)}
                    >
                      {locale === 'pl' ? a.name_pl || a.name : a.name} ({t(`behavioral.archetype.${a.archetype}`)})
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="behavioral-runner-options">
              <label>
                <span>{t('behavioral.runner.businessProcess')}</span>
                <select
                  value={selectedBizFlowId}
                  onChange={(e) => setSelectedBizFlowId(e.target.value)}
                  data-testid="bas-runner-biz-flow"
                >
                  <option value="">{t('behavioral.editor.noFlow')}</option>
                  {businessFlows.map((f) => (
                    <option key={f.id} value={f.id}>
                      {locale === 'pl' ? f.name_pl || f.name : f.name}
                    </option>
                  ))}
                </select>
              </label>

              <label className="behavioral-checkbox-inline">
                <input
                  type="checkbox"
                  checked={injectFault}
                  onChange={(e) => setInjectFault(e.target.checked)}
                  data-testid="bas-runner-fault-toggle"
                />
                <span>{t('behavioral.runner.faultToggle')}</span>
              </label>

              <button
                type="button"
                className="btn-xs primary"
                disabled={running || selectedActorIds.length === 0}
                data-testid="bas-runner-execute-btn"
                onClick={() => void handleRun()}
              >
                <Play size={12} />
                {running ? t('behavioral.runner.running') : t('behavioral.runner.runBtn')}
              </button>

              <button
                type="button"
                className="btn-xs"
                disabled={runningExpC}
                data-testid="bas-runner-expc-btn"
                onClick={() => void handleRunExpC()}
              >
                <Sparkles size={12} />
                {runningExpC ? t('behavioral.expC.running') : t('behavioral.expC.runBtn')}
              </button>
            </div>
          </div>

          {error && (
            <div className="behavioral-dock-error" role="alert">
              {error}
            </div>
          )}

          {result && (
            <div className="behavioral-runner-results" data-testid="bas-runner-results">
              {result.actor_summaries.map((as) => (
                <div key={as.actor_id} className="behavioral-runner-card" data-testid={`bas-result-actor-${as.actor_key}`}>
                  <div className="behavioral-dock-card-head">
                    <strong>{as.name}</strong>
                    <span className="behavioral-dock-type-pill">
                      {t(`behavioral.archetype.${as.archetype}`)}
                    </span>
                  </div>
                  <div className="behavioral-dock-card-meta">
                    <span>
                      Req: {as.total_emitted} (OK {as.total_succeeded} / Err {as.total_failed})
                    </span>
                    {as.archetype === 'bot' && (
                      <>
                        <span>{t('behavioral.runner.zeroFrustration')}</span>
                        <span>
                          {t('behavioral.runner.cbTrips')}: {as.circuit_breaker_trips} ·{' '}
                          {t('behavioral.runner.cbBlocked')}: {as.total_circuit_blocked}
                        </span>
                      </>
                    )}
                    {as.archetype === 'human' && (
                      <span>
                        Frust. max: {as.max_frustration != null ? as.max_frustration.toFixed(2) : '—'} · Aband: {as.total_abandoned}
                      </span>
                    )}
                    {as.archetype === 'ai_agent' && (
                      <span>
                        LLM: {as.llm_calls} · Tools: {as.tool_calls} · Tokens: {as.tokens_consumed}
                      </span>
                    )}
                  </div>
                </div>
              ))}
              {result.business_process_summaries.map((bp) => (
                <div key={bp.flow_id} className="behavioral-runner-card" data-testid={`bas-result-flow-${bp.flow_key}`}>
                  <div className="behavioral-dock-card-head">
                    <strong>{bp.name}</strong>
                    <span className="behavioral-dock-type-pill">
                      {t('behavioral.flowKind.business_process')}
                    </span>
                  </div>
                  <div className="behavioral-dock-card-meta">
                    <span>
                      Exec: {bp.executions} (OK {bp.completed} / Comp {bp.compensated})
                    </span>
                    <span>
                      {t('behavioral.runner.slaMet')}: {bp.sla_met_pct != null ? `${bp.sla_met_pct}%` : '—'} ·{' '}
                      {bp.avg_duration_ms != null ? `${bp.avg_duration_ms} ms` : '—'}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
          {expC && (
            <div className="behavioral-expc-panel" data-testid="bas-expc-comparison">
              <div className="behavioral-runner-head">
                <strong>{t('behavioral.expC.title')}</strong>
                <div className="behavioral-dock-card-actions">
                  {onProjectTo3d && (
                    <>
                      <button
                        type="button"
                        className={`btn-xs${active3dVariant === 'c1' ? ' primary' : ''}`}
                        data-testid="bas-expc-view-c1-3d"
                        onClick={() => {
                          setActive3dVariant('c1');
                          onProjectTo3d(expC.c1_naive, 'Experiment C1: Naive AI Swarm', expC.model);
                        }}
                      >
                        {t('behavioral.expC.viewC1In3d')}
                      </button>
                      <button
                        type="button"
                        className={`btn-xs${active3dVariant === 'c2' ? ' primary' : ''}`}
                        data-testid="bas-expc-view-c2-3d"
                        onClick={() => {
                          setActive3dVariant('c2');
                          onProjectTo3d(expC.c2_guarded, 'Experiment C2: Stigmergic Guardrails', expC.model);
                        }}
                      >
                        {t('behavioral.expC.viewC2In3d')}
                      </button>
                    </>
                  )}
                  <span className="behavioral-runner-badge" data-testid="bas-expc-invariants">
                    <ShieldCheck size={12} />
                    {t('behavioral.expC.invariantsOk')} · {expC.comparison.wall_time_total_ms} ms
                  </span>
                </div>
              </div>
              <table className="behavioral-expc-table">
                <thead>
                  <tr>
                    <th>{t('behavioral.expC.metric')}</th>
                    <th>{t('behavioral.expC.c1Col')}</th>
                    <th>{t('behavioral.expC.c2Col')}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>{t('behavioral.expC.callAmp')}</td>
                    <td>{expC.comparison.call_amplification_c1}x</td>
                    <td><strong>{expC.comparison.call_amplification_c2}x</strong></td>
                  </tr>
                  <tr>
                    <td>{t('behavioral.expC.llm429')}</td>
                    <td>{expC.comparison.llm_429_rate_pct_c1}%</td>
                    <td><strong>{expC.comparison.llm_429_rate_pct_c2}%</strong></td>
                  </tr>
                  <tr>
                    <td>{t('behavioral.expC.pollingRps')}</td>
                    <td>{expC.comparison.polling_overhead_rps_c1} rps</td>
                    <td><strong>{expC.comparison.polling_overhead_rps_c2} rps</strong></td>
                  </tr>
                  <tr>
                    <td>{t('behavioral.expC.lockContention')}</td>
                    <td>{expC.comparison.lock_contention_pct_c1}%</td>
                    <td><strong>{expC.comparison.lock_contention_pct_c2}%</strong></td>
                  </tr>
                  <tr>
                    <td>{t('behavioral.expC.toolBDiversion')}</td>
                    <td>{expC.comparison.tool_b_share_during_fault_pct_c1}%</td>
                    <td><strong>{expC.comparison.tool_b_share_during_fault_pct_c2}%</strong></td>
                  </tr>
                  <tr>
                    <td>{t('behavioral.expC.poisonedEnd')}</td>
                    <td>{(expC.comparison.final_poisoned_ratio_c1 * 100).toFixed(1)}%</td>
                    <td><strong>{(expC.comparison.final_poisoned_ratio_c2 * 100).toFixed(1)}%</strong></td>
                  </tr>
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
