/**
 * VIEW-MS-C2 (INFRA-169, INFRA-170): Simulation Context Bar on Main Canvas.
 *
 * Provides:
 * 1. Stale Result Banner (VIEW-SIM-19) when simulation revision/domainSignature != active model
 * 2. Multidimensional State Switcher (VIEW-SIM-01..08) with 0-recompute switching across 7 dimensions
 * 3. Off-View Impact Banner & Temporary Causal Path Reveal + 1-click "Wroc do widoku" (VIEW-SIM-09, 10)
 * 4. Explicit View Scope Opt-In modal (VIEW-SIM-20) requiring user confirmation + boundary policy
 */
import { useState } from 'react';
import { AlertTriangle, Eye, Layers, Play, RotateCcw, ShieldAlert, SlidersHorizontal, X } from 'lucide-react';
import type {
  ComponentNode,
  OffViewImpactSummary,
  SimulationBoundaryPolicy,
  SimulationDimension,
  SimulationFreshnessResult,
  SimulationVisualizationOutput,
} from '../types/infratwin';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import {
  SIMULATION_DIMENSION_META,
  SIMULATION_DIMENSIONS_ORDER,
} from '../utils/simulationContract';

interface SimulationContextBarProps {
  simOutput: SimulationVisualizationOutput | null;
  freshness: SimulationFreshnessResult | null;
  offViewImpact: OffViewImpactSummary | null;
  visibleComponentIds: string[];
  allComponents: ComponentNode[];
  hiddenCauseLayerKeys: string[];
  dirty?: boolean;
  onRerunSimulation?: (kind: 'attack' | 'failure') => void;
  onRunScopedSimulation?: (params: {
    simulationKind: 'attack' | 'failure';
    boundaryPolicy: SimulationBoundaryPolicy;
    failedComponentIds?: string[];
  }) => Promise<void> | void;
  busy?: boolean;
}

export function SimulationContextBar({
  simOutput,
  freshness,
  offViewImpact,
  visibleComponentIds,
  allComponents,
  hiddenCauseLayerKeys,
  dirty = false,
  onRerunSimulation,
  onRunScopedSimulation,
  busy = false,
}: SimulationContextBarProps) {
  const viewState = useWorkspaceStore((s) => s.view);
  const [scopeModalOpen, setScopeModalOpen] = useState(false);
  const [scopeSimKind, setScopeSimKind] = useState<'attack' | 'failure'>(
    simOutput?.simulation_kind === 'failure' ? 'failure' : 'attack'
  );
  const [boundaryPolicy, setBoundaryPolicy] = useState<SimulationBoundaryPolicy>(
    'include_external_dependencies'
  );
  const [confirmed, setConfirmed] = useState(false);
  const [selectedFailedId, setSelectedFailedId] = useState<string>('');
  const [lockNotice, setLockNotice] = useState<string | null>(null);

  const causalReveal = viewState.causalReveal;
  const activeDim = viewState.activeSimDimension;

  const hasStale = Boolean(freshness?.stale_result);
  const hasOffView = Boolean(offViewImpact && offViewImpact.off_view_affected_count > 0);
  const hasScopeWarnings = Boolean(simOutput && simOutput.scope_warnings.length > 0);

  if (!simOutput && !causalReveal?.active) {
    return null;
  }

  const handleRevealAllHiddenCausal = () => {
    if (!offViewImpact) return;
    const nodeIds = new Set<string>([
      ...offViewImpact.hidden_root_cause_ids,
      ...offViewImpact.hidden_affected_ids,
    ]);
    const edgeIds = new Set<string>();
    for (const p of Object.values(offViewImpact.causal_paths_by_component_id)) {
      for (const cid of p.component_ids) nodeIds.add(cid);
      for (const eid of p.edge_ids) edgeIds.add(eid);
    }
    workspaceStore.revealCausalPath(
      Array.from(nodeIds),
      Array.from(edgeIds),
      offViewImpact.banner_message || 'Ujawniona sciezka przyczynowa symulacji',
      true
    );
  };

  const handleSwitchCauseLayers = () => {
    const locked: string[] = [];
    for (const lk of hiddenCauseLayerKeys) {
      if (viewState.layerLocks[lk]?.config) {
        locked.push(lk);
        continue;
      }
      workspaceStore.setLayerVisibility(lk, 'visible');
    }
    if (locked.length > 0) {
      setLockNotice(
        `Warstwy zablokowane przez Lock Config (${locked.join(', ')}) nie zostaly zmienione - uzyj "Ujawnij sciezke przyczynowa".`
      );
    } else {
      setLockNotice(null);
    }
  };

  const handleConfirmScopedRun = async () => {
    if (!confirmed || dirty || !onRunScopedSimulation) return;
    const targetFail =
      scopeSimKind === 'failure'
        ? [selectedFailedId || visibleComponentIds[0] || allComponents[0]?.id].filter(Boolean)
        : undefined;
    setScopeModalOpen(false);
    setConfirmed(false);
    await onRunScopedSimulation({
      simulationKind: scopeSimKind,
      boundaryPolicy,
      failedComponentIds: targetFail,
    });
  };

  return (
    <div className="sim-context-bar" data-testid="sim-context-bar">
      {hasStale && freshness && (
        <div className="sim-banner sim-banner-stale" data-testid="sim-stale-banner" role="alert">
          <AlertTriangle size={14} />
          <div className="sim-banner-text">
            <strong>Nieaktualny wynik symulacji (stale_result)</strong>
            <span>{freshness.reason}</span>
          </div>
          {onRerunSimulation && simOutput && (
            <button
              type="button"
              className="btn-xs"
              data-testid="sim-stale-rerun-btn"
              onClick={() =>
                onRerunSimulation(simOutput.simulation_kind === 'failure' ? 'failure' : 'attack')
              }
            >
              <Play size={11} /> Przelicz na biezacej rewizji
            </button>
          )}
        </div>
      )}

      {hasScopeWarnings && simOutput && (
        <div className="sim-banner sim-banner-scope" data-testid="sim-scope-warning-banner">
          <SlidersHorizontal size={13} />
          <div className="sim-banner-text">
            <strong>Zakres widoku ({simOutput.boundary_policy})</strong>
            <span>{simOutput.scope_warnings.join(' ')}</span>
          </div>
        </div>
      )}

      {(hasOffView || causalReveal?.active) && (
        <div
          className="sim-banner sim-banner-offview"
          data-testid="off-view-impact-banner"
          role="status"
        >
          <ShieldAlert size={14} />
          <div className="sim-banner-text">
            <strong>
              {offViewImpact?.banner_message ||
                causalReveal?.reason ||
                'Tymczasowo ujawniona sciezka przyczynowa'}
            </strong>
            {offViewImpact && offViewImpact.ghost_affected_count > 0 && (
              <span>
                Dodatkowo {offViewImpact.ghost_affected_count} dotknietych w trybie Ghost (lacznie{' '}
                {offViewImpact.total_affected_count} w pelnym modelu).
              </span>
            )}
          </div>
          <div className="sim-banner-actions">
            {hasOffView && !causalReveal?.active && (
              <button
                type="button"
                className="btn-xs"
                data-testid="reveal-causal-path-btn"
                onClick={handleRevealAllHiddenCausal}
              >
                <Eye size={11} /> Ujawnij sciezke przyczynowa
              </button>
            )}
            {hiddenCauseLayerKeys.length > 0 && !causalReveal?.active && (
              <button
                type="button"
                className="btn-xs"
                data-testid="switch-cause-layer-btn"
                onClick={handleSwitchCauseLayers}
                title={`Wlacz ukryte warstwy przyczyn: ${hiddenCauseLayerKeys.join(', ')}`}
              >
                <Layers size={11} /> Przelacz na warstwe przyczyny
              </button>
            )}
            {causalReveal?.active && (
              <button
                type="button"
                className="btn-xs btn-active"
                data-testid="restore-view-btn"
                onClick={() => {
                  setLockNotice(null);
                  workspaceStore.restoreViewFromCausalReveal();
                }}
              >
                <RotateCcw size={11} /> Wroc do widoku
              </button>
            )}
          </div>
          {lockNotice && (
            <div className="sim-lock-notice" data-testid="cause-layer-lock-notice">
              {lockNotice}
            </div>
          )}
        </div>
      )}

      {simOutput && (
        <div className="sim-dimension-bar" data-testid="sim-dimension-switcher">
          <span className="sim-dim-label">Wymiar stanu:</span>
          <button
            type="button"
            className={`btn-xs${activeDim === null ? ' btn-active' : ''}`}
            data-testid="sim-dim-default"
            onClick={() => workspaceStore.setActiveSimDimension(null)}
          >
            Domyslny
          </button>
          {SIMULATION_DIMENSIONS_ORDER.map((dim: SimulationDimension) => {
            const meta = SIMULATION_DIMENSION_META[dim];
            return (
              <button
                key={dim}
                type="button"
                className={`btn-xs${activeDim === dim ? ' btn-active' : ''}`}
                data-testid={`sim-dim-${dim}`}
                title={meta.description}
                onClick={() => workspaceStore.setActiveSimDimension(dim)}
              >
                {meta.label}
              </button>
            );
          })}
          {onRunScopedSimulation && (
            <button
              type="button"
              className="btn-xs sim-scope-optin-btn"
              disabled={busy || visibleComponentIds.length === 0}
              data-testid="open-view-scope-sim-btn"
              onClick={() => {
                setScopeSimKind(simOutput.simulation_kind === 'failure' ? 'failure' : 'attack');
                setSelectedFailedId(visibleComponentIds[0] ?? allComponents[0]?.id ?? '');
                setConfirmed(false);
                setScopeModalOpen(true);
              }}
              title="Opcjonalny tryb VIEW-SIM-20: uruchom symulacje wylacznie dla widocznych komponentow"
            >
              <SlidersHorizontal size={11} /> Zakres z widoku...
            </button>
          )}
        </div>
      )}

      {scopeModalOpen && (
        <div className="sim-scope-modal-backdrop" role="dialog" aria-modal="true" data-testid="sim-view-scope-modal">
          <div className="sim-scope-modal">
            <div className="sim-scope-modal-head">
              <strong>Uruchom symulacje dla zakresu biezacego widoku (VIEW-SIM-20)</strong>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setScopeModalOpen(false)}
                aria-label="Zamknij okno zakresu"
              >
                <X size={14} />
              </button>
            </div>
            <p className="sim-scope-note">
              Domyslna symulacja zawsze liczy caly model ({allComponents.length} komponentow) niezaleznie
              od ukrytych warstw. Ten tryb ogranicza obliczenia do {visibleComponentIds.length} aktualnie
              widocznych komponentow i wymaga swiadomego potwierdzenia.
            </p>
            {dirty && (
              <p className="sim-scope-dirty-warning" data-testid="view-scope-dirty-warning" role="alert">
                Model zawiera niezapisane zmiany (dirty). Zapisz model przed uruchomieniem serwerowej
                symulacji dla zakresu widoku, aby uniknac rozbieznosci ze stanem w bazie danych.
              </p>
            )}
            <div className="sim-scope-field">
              <label>Typ symulacji:</label>
              <div className="sim-scope-radios">
                <label>
                  <input
                    type="radio"
                    checked={scopeSimKind === 'attack'}
                    onChange={() => setScopeSimKind('attack')}
                  />
                  Symulacja ataku
                </label>
                <label>
                  <input
                    type="radio"
                    checked={scopeSimKind === 'failure'}
                    onChange={() => setScopeSimKind('failure')}
                  />
                  Symulacja awarii
                </label>
              </div>
            </div>
            {scopeSimKind === 'failure' && (
              <div className="sim-scope-field">
                <label htmlFor="scope-fail-comp">Komponent zrodlowy awarii:</label>
                <select
                  id="scope-fail-comp"
                  value={selectedFailedId}
                  onChange={(e) => setSelectedFailedId(e.target.value)}
                >
                  {allComponents
                    .filter((c) => visibleComponentIds.includes(c.id))
                    .map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name} ({c.type_key})
                      </option>
                    ))}
                </select>
              </div>
            )}
            <div className="sim-scope-field">
              <label>Polityka zaleznosci wychodzacych poza widok:</label>
              <label className="sim-scope-option">
                <input
                  type="radio"
                  checked={boundaryPolicy === 'include_external_dependencies'}
                  onChange={() => setBoundaryPolicy('include_external_dependencies')}
                />
                <span>
                  <strong>Uwzglednij zaleznosci zewnetrzne</strong> - automatycznie dolacza hosty i
                  zaleznosci potrzebne do ciaglosci przyczynowej.
                </span>
              </label>
              <label className="sim-scope-option">
                <input
                  type="radio"
                  checked={boundaryPolicy === 'closed_boundary_with_warning'}
                  onChange={() => setBoundaryPolicy('closed_boundary_with_warning')}
                />
                <span>
                  <strong>Zamknij granice z ostrzezeniem</strong> - odcina relacje poza widokiem i
                  wyswietla jawne ostrzezenie o utracie kontekstu zewnetrznego.
                </span>
              </label>
            </div>
            <label className="sim-scope-confirm">
              <input
                type="checkbox"
                data-testid="view-scope-confirm-checkbox"
                checked={confirmed}
                onChange={(e) => setConfirmed(e.target.checked)}
              />
              <span>
                Potwierdzam, ze swiadomie ograniczam zakres symulacji do widocznych komponentow zamiast
                pelnego modelu.
              </span>
            </label>
            <div className="sim-scope-modal-foot">
              <button type="button" className="btn-xs" onClick={() => setScopeModalOpen(false)}>
                Anuluj
              </button>
              <button
                type="button"
                className="btn-xs btn-active"
                disabled={!confirmed || dirty || busy}
                data-testid="view-scope-run-btn"
                onClick={() => void handleConfirmScopedRun()}
              >
                <Play size={11} /> Uruchom dla zakresu widoku
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
