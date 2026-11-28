import { useMemo } from 'react';
import {
  DURATION_UNITS,
  formatDurationHours,
  getDurationConfidence,
  getDurationUnitSpec,
  type DurationUnit,
} from '../utils/format';
import { ModelHelpPopover } from './ModelHelpPopover';

interface DurationControlProps {
  label: string;
  context: 'failure_outage' | 'attack_outage' | 'attack_detection';
  /** Current value expressed in the active `unit` */
  value: number;
  unit: DurationUnit;
  onChangeValue: (nextVal: number) => void;
  onChangeUnit: (nextUnit: DurationUnit, convertedVal: number) => void;
  /** Optional Auto mode checkbox (e.g. Auto MTTR/RTO or Auto SIEM) */
  autoEnabled?: boolean;
  autoLabel?: string;
  onToggleAuto?: (nextAuto: boolean) => void;
}

export function DurationControl({
  label,
  context,
  value,
  unit,
  onChangeValue,
  onChangeUnit,
  autoEnabled = false,
  autoLabel,
  onToggleAuto,
}: DurationControlProps) {
  const spec = getDurationUnitSpec(unit);
  const hours = useMemo(
    () => (autoEnabled ? null : Math.max(0.01, Math.min(8760, value * spec.hoursPerUnit))),
    [autoEnabled, value, spec.hoursPerUnit]
  );

  const confidence = useMemo(
    () => getDurationConfidence(hours, context),
    [hours, context]
  );

  const handleUnitSwitch = (nextUnit: DurationUnit) => {
    if (nextUnit === unit) return;
    const nextSpec = getDurationUnitSpec(nextUnit);
    const currentHours = value * spec.hoursPerUnit;
    const rawConverted = currentHours / nextSpec.hoursPerUnit;
    // If conversion yields a clean reasonable number inside the new unit's range, keep equivalent duration;
    // otherwise snap to the new unit's intuitive default so jumping e.g. from minutes to months feels smooth.
    let nextVal: number;
    if (rawConverted >= nextSpec.numberMin && rawConverted <= nextSpec.sliderMax * 2) {
      nextVal =
        nextUnit === 'minutes'
          ? Math.max(1, Math.round(rawConverted))
          : Math.max(nextSpec.numberMin, Math.round(rawConverted * 2) / 2);
    } else {
      nextVal = nextSpec.defaultVal;
    }
    // Enforce global 1 year (8760h) backend cap
    const maxInUnit = Math.floor((8760 / nextSpec.hoursPerUnit) * 10) / 10;
    nextVal = Math.min(nextVal, maxInUnit);
    onChangeUnit(nextUnit, nextVal);
  };

  const sliderVal = Math.min(spec.sliderMax, Math.max(spec.sliderMin, value));

  return (
    <div className="duration-control">
      <div className="prop-field-label">
        <span className="label-with-help">
          <span>{label}</span>
          <ModelHelpPopover
            title={`${label} – wpływ na estymację`}
            confidence={{ level: confidence.level, badgeText: confidence.badgeText }}
            summary={confidence.summary}
            modelMechanics={confidence.modelMechanics}
            accuracyFactors={confidence.accuracyFactors}
          />
        </span>
        <span className="unit-tag">
          {autoEnabled
            ? 'Auto'
            : `${value} ${spec.shortLabel}${
                unit !== 'hours' && hours !== null ? ` (${formatDurationHours(hours)} · ${hours < 1 ? hours.toFixed(2) : Math.round(hours)}h)` : ''
              }`}
        </span>
      </div>

      {onToggleAuto && autoLabel && (
        <label className="check-box-row" style={{ marginTop: 2 }}>
          <input
            type="checkbox"
            checked={autoEnabled}
            onChange={(e) => onToggleAuto(e.target.checked)}
          />
          <span>{autoLabel}</span>
        </label>
      )}

      {!autoEnabled && (
        <>
          <div className="unit-pills" role="group" aria-label={`Jednostka czasu dla ${label}`}>
            {DURATION_UNITS.map((u) => (
              <button
                key={u.unit}
                type="button"
                className={`unit-pill${u.unit === unit ? ' unit-pill-active' : ''}`}
                onClick={() => handleUnitSwitch(u.unit)}
                title={`${u.label} (${u.sliderMin}–${u.sliderMax} ${u.shortLabel})`}
              >
                {u.shortLabel}
              </button>
            ))}
          </div>

          <div className="duration-slider-row">
            <input
              type="range"
              min={spec.sliderMin}
              max={spec.sliderMax}
              step={spec.sliderStep}
              value={sliderVal}
              onChange={(e) => onChangeValue(Number(e.target.value))}
            />
            <input
              type="number"
              className="duration-num-input"
              min={spec.numberMin}
              max={spec.numberMax}
              step={spec.numberStep}
              value={value}
              onChange={(e) => {
                const parsed = Number(e.target.value);
                if (Number.isFinite(parsed) && parsed > 0) {
                  onChangeValue(parsed);
                }
              }}
            />
          </div>
        </>
      )}

      <div className={`confidence-inline confidence-${confidence.level}`}>
        <span className="confidence-dot" />
        <span>Trafność estymacji: {confidence.scoreRange}</span>
      </div>
    </div>
  );
}
