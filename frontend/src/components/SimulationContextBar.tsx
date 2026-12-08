/**
 * Streamlined Simulation Context Bar on Main Canvas:
 * 1. Stale Result Banner when simulation revision/domainSignature != active model
 * 2. Off-View Impact Banner with 1-click reveal of hidden cause layers
 */
import { AlertTriangle, Layers, Play, ShieldAlert } from 'lucide-react';
import type {
  OffViewImpactSummary,
  SimulationFreshnessResult,
  SimulationVisualizationOutput,
} from '../types/infratwin';
import { workspaceStore } from '../state/workspaceStore';

interface SimulationContextBarProps {
  simOutput: SimulationVisualizationOutput | null;
  freshness: SimulationFreshnessResult | null;
  offViewImpact: OffViewImpactSummary | null;
  hiddenCauseLayerKeys: string[];
  onRerunSimulation?: (kind: 'attack' | 'failure') => void;
}

export function SimulationContextBar({
  simOutput,
  freshness,
  offViewImpact,
  hiddenCauseLayerKeys,
  onRerunSimulation,
}: SimulationContextBarProps) {
  const hasStale = Boolean(freshness?.stale_result);
  const hasOffView = Boolean(offViewImpact && offViewImpact.off_view_affected_count > 0);

  if (!simOutput || (!hasStale && !hasOffView)) {
    return null;
  }

  const handleShowCauseLayers = () => {
    for (const lk of hiddenCauseLayerKeys) {
      workspaceStore.setLayerVisibility(lk, 'visible');
    }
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
          {onRerunSimulation && (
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

      {hasOffView && offViewImpact && (
        <div
          className="sim-banner sim-banner-offview"
          data-testid="off-view-impact-banner"
          role="status"
        >
          <ShieldAlert size={14} />
          <div className="sim-banner-text">
            <strong>{offViewImpact.banner_message}</strong>
            {offViewImpact.ghost_affected_count > 0 && (
              <span>
                Dodatkowo {offViewImpact.ghost_affected_count} dotknietych w trybie Ghost (lacznie{' '}
                {offViewImpact.total_affected_count} w pelnym modelu).
              </span>
            )}
          </div>
          {hiddenCauseLayerKeys.length > 0 && (
            <div className="sim-banner-actions">
              <button
                type="button"
                className="btn-xs"
                data-testid="switch-cause-layer-btn"
                onClick={handleShowCauseLayers}
                title={`Wlacz ukryte warstwy przyczyn: ${hiddenCauseLayerKeys.join(', ')}`}
              >
                <Layers size={11} /> Pokaz ukryte warstwy
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
