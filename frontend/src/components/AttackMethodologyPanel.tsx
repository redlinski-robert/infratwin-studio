import { useState } from 'react';
import { AlertTriangle, BookOpen, ChevronDown, ChevronRight, Info, ShieldAlert } from 'lucide-react';
import { useI18n } from '../i18n';
import type { MethodologyPanelData } from '../utils/attackResultScope';

interface AttackMethodologyPanelProps {
  data: MethodologyPanelData;
  defaultExpanded?: boolean;
}

export function AttackMethodologyPanel({
  data,
  defaultExpanded = false,
}: AttackMethodologyPanelProps) {
  const { locale } = useI18n();
  const isEn = locale === 'en';
  const [expanded, setExpanded] = useState(defaultExpanded);

  return (
    <div
      className="methodology-panel"
      data-testid="analysis-methodology-panel"
      data-scope-type={data.scopeType}
    >
      <button
        type="button"
        className="methodology-panel-toggle"
        aria-expanded={expanded}
        onClick={() => setExpanded((prev) => !prev)}
      >
        <span className="methodology-panel-title">
          {expanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
          <BookOpen size={14} />
          <strong>{isEn ? 'Analysis Methodology' : 'Metodologia analizy'}</strong>
          <span className="chip">{data.modeTitle}</span>
          <span
            className={
              data.completenessStatus.tone === 'ok'
                ? 'chip chip-ok'
                : data.completenessStatus.tone === 'warn'
                  ? 'chip chip-warn'
                  : 'chip chip-accent'
            }
          >
            {data.completenessStatus.label}
          </span>
          {data.isHeuristicMode && (
            <span className="chip chip-crit">HEURISTIC / UNVALIDATED</span>
          )}
        </span>
        <span className="muted-text" style={{ fontSize: 11 }}>
          {data.algorithmName} · v{data.methodologyVersion}
        </span>
      </button>

      {expanded && (
        <div className="methodology-panel-body" data-testid="analysis-methodology-body">
          <div className="methodology-summary-block">
            <div className="methodology-kv">
              <span className="methodology-k">{isEn ? 'Algorithm' : 'Algorytm'}:</span>
              <strong>{data.algorithmName}</strong>
            </div>
            <div className="methodology-kv">
              <span className="methodology-k">{isEn ? 'Scope' : 'Zakres analizy'}:</span>
              <span>{data.scopeDescription}</span>
            </div>
            <div className="methodology-kv">
              <span className="methodology-k">{isEn ? 'Simulation Mode' : 'Tryb symulacji'}:</span>
              <span>
                {data.simulationModeLabel} · v{data.methodologyVersion}
              </span>
            </div>
            <p className="methodology-desc">{data.description}</p>
          </div>

          <div className="methodology-grid">
            <div className="methodology-col">
              <h4>
                <Info size={13} /> {isEn ? 'Input Parameters' : 'Parametry wejściowe'}
              </h4>
              <dl className="methodology-dl">
                {data.inputParameters.map((item) => (
                  <div key={item.label} className="methodology-dl-row">
                    <dt>{item.label}</dt>
                    <dd>{item.value}</dd>
                  </div>
                ))}
              </dl>
            </div>

            <div className="methodology-col">
              <h4>
                <AlertTriangle size={13} />{' '}
                {isEn ? 'Limits, Bounds & Completeness' : 'Zastosowane ograniczenia i kompletność'}
              </h4>
              <dl className="methodology-dl">
                {data.limitsAndTelemetry.map((item) => (
                  <div key={item.label} className="methodology-dl-row">
                    <dt>{item.label}</dt>
                    <dd>{item.value}</dd>
                  </div>
                ))}
              </dl>
              <div className="methodology-completeness-note">{data.completenessStatus.detail}</div>
            </div>
          </div>

          {data.assumptions.length > 0 && (
            <div className="methodology-section">
              <h4>{isEn ? 'Active Assumptions' : 'Przyjęte założenia'}</h4>
              <ul className="methodology-list">
                {data.assumptions.map((a, idx) => (
                  <li key={`${idx}-${a}`}>{a}</li>
                ))}
              </ul>
            </div>
          )}

          <div className="methodology-grid">
            <div className="methodology-col">
              <h4>{isEn ? 'Result Interpretation' : 'Interpretacja wyników'}</h4>
              <ul className="methodology-list">
                {data.interpretationPoints.map((pt, idx) => (
                  <li key={`interp-${idx}`}>{pt}</li>
                ))}
              </ul>
            </div>
            <div className="methodology-col">
              <h4>
                <ShieldAlert size={13} />{' '}
                {isEn ? 'Limitations & What This Result Is NOT' : 'Ograniczenia interpretacyjne (czego wynik NIE oznacza)'}
              </h4>
              <ul className="methodology-list is-limitations">
                {data.limitationsAndNonClaims.map((lim, idx) => (
                  <li key={`lim-${idx}`}>{lim}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
