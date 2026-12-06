import { useEffect, useState } from 'react';
import { useStoreApi } from '@xyflow/react';
import { type I18nKey, useI18n } from '../i18n';
import { GRAPH_DETAIL_MODES, resolveGraphDetail, type GraphDetail, type GraphDetailMode } from '../utils/semanticZoom';
import '../styles/semanticZoom.css';

const MODE_LABEL_KEYS: Record<GraphDetailMode, I18nKey> = {
  auto: 'docks.detailAuto',
  overview: 'docks.detailOverview',
  standard: 'docks.detailStandard',
  detailed: 'docks.detailDetailed',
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
  const { t } = useI18n();

  return (
    <label className="rel-picker graph-detail-select">
      <span>{t('docks.graphDetail')}</span>
      <select
        data-testid="graph-detail-select"
        value={mode}
        disabled={disabled}
        onChange={(event) => onChange(event.currentTarget.value as GraphDetailMode)}
      >
        {GRAPH_DETAIL_MODES.map((value) => <option key={value} value={value}>{t(MODE_LABEL_KEYS[value])}</option>)}
      </select>
    </label>
  );
}
