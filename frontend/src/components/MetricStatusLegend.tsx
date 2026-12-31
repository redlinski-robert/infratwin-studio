import { useId, useMemo } from 'react';
import { Info } from 'lucide-react';
import { useI18n } from '../i18n';
import { getMetricStateLegend } from '../utils/attackResultScope';

interface MetricStatusLegendControlProps {
  open: boolean;
  onToggle: () => void;
  toggleTestId?: string;
  legendTestId?: string;
  headerLeft?: React.ReactNode;
  marginBottom?: number;
}

export function MetricStatusLegendSection({
  open,
  onToggle,
  toggleTestId,
  legendTestId,
  headerLeft,
  marginBottom,
}: MetricStatusLegendControlProps) {
  const { locale } = useI18n();
  const isEn = locale === 'en';
  const legendId = useId();
  const entries = useMemo(() => getMetricStateLegend(locale), [locale]);

  return (
    <>
      <div className="ap-section-head-row" style={marginBottom !== undefined ? { marginBottom } : undefined}>
        {headerLeft}
        <button
          type="button"
          className={`btn-xs${open ? ' btn-active' : ''}`}
          data-testid={toggleTestId}
          aria-expanded={open}
          aria-controls={legendId}
          onClick={onToggle}
        >
          <Info size={11} />{' '}
          {isEn ? 'What do statuses mean?' : 'Co oznaczają statusy?'}
        </button>
      </div>
      {open && (
        <div
          id={legendId}
          className="metric-status-legend"
          data-testid={legendTestId}
          style={marginBottom !== undefined ? { marginBottom: Math.max(marginBottom, 8) } : undefined}
        >
          {entries.map((entry) => (
            <div key={entry.state} className="metric-status-legend-row">
              <span className={`metric-state-badge is-${entry.state}`}>{entry.label}</span>
              <span>{entry.description}</span>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
