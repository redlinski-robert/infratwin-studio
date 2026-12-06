import { useEffect, useState } from 'react';
import { useStoreApi } from '@xyflow/react';
import { useI18n } from '../i18n';
import { GRAPH_DETAIL_MODES, resolveGraphDetail, type GraphDetail, type GraphDetailMode } from '../utils/semanticZoom';
import '../styles/semanticZoom.css';

const LABELS = {
  pl: { title: 'Szczegóły grafu', auto: 'Automatyczne', overview: 'Ogólne', standard: 'Standardowe', detailed: 'Szczegółowe' },
  en: { title: 'Graph detail', auto: 'Automatic', overview: 'Overview', standard: 'Standard', detailed: 'Detailed' },
};

export function useGraphDetail(mode: GraphDetailMode, active: boolean): GraphDetail {
  const flowStore = useStoreApi();
  const [detail, setDetail] = useState<GraphDetail>(() => resolveGraphDetail(flowStore.getState().transform[2]));

  useEffect(() => {
    if (!active || mode !== 'auto') return;

    let current = resolveGraphDetail(flowStore.getState().transform[2]);
    setDetail(current);

    return flowStore.subscribe((next, prev) => {
      if (next.transform[2] === prev.transform[2]) return;
      const nextDetail = resolveGraphDetail(next.transform[2], current);
      if (nextDetail !== current) {
        current = nextDetail;
        setDetail(nextDetail);
      }
    });
  }, [active, flowStore, mode]);

  return mode === 'auto' ? detail : mode;
}

export function GraphDetailSelect({ mode, disabled, onChange }: {
  mode: GraphDetailMode;
  disabled?: boolean;
  onChange: (mode: GraphDetailMode) => void;
}) {
  const { locale } = useI18n();
  const labels = LABELS[locale];

  return (
    <label className="rel-picker graph-detail-select">
      <span>{labels.title}</span>
      <select
        data-testid="graph-detail-select"
        value={mode}
        disabled={disabled}
        onChange={(event) => onChange(event.currentTarget.value as GraphDetailMode)}
      >
        {GRAPH_DETAIL_MODES.map((value) => <option key={value} value={value}>{labels[value]}</option>)}
      </select>
    </label>
  );
}
