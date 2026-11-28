import { useState } from 'react';
import { Calculator, ChevronDown, ChevronUp } from 'lucide-react';
import type { CostModelKey } from '../types/infratwin';
import { COST_MODEL_CATALOG, getCostModelDescriptor } from '../utils/costModels';
import { ModelHelpPopover } from './ModelHelpPopover';

interface CostModelSelectorProps {
  value: CostModelKey;
  onChange: (next: CostModelKey) => void;
}

export function CostModelSelector({ value, onChange }: CostModelSelectorProps) {
  const [detailsOpen, setDetailsOpen] = useState(true);
  const current = getCostModelDescriptor(value);

  return (
    <div className="cost-model-box">
      <div className="prop-field-label">
        <span className="label-with-help">
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <Calculator size={12} /> Model wyceny strat i ryzyka
          </span>
          <ModelHelpPopover
            title="Porównanie modeli obliczania strat i ryzyka"
            summary="Pozwala przeliczyć ten sam incydent według 4 różnych metodyk finansowych – od ostrożnego rachunku księgowego po stress-test DORA/KNF. Wybrany model wpływa na wszystkie pozycje w Wyciągu kalkulacji strat."
            modelMechanics={[
              'Ponemon / IBM (SLE): pełny rynkowy koszt jednego incydentu (100% wszystkich kategorii + kary oczekiwane).',
              'FAIR (Expected Loss): rozdziela straty pierwotne i wtórne, ważąc straty prawdopodobieństwem przełamania P oraz częstością strat wtórnych (55–85%).',
              'Konserwatywny / Księgowy: tylko twarde koszty bezpośrednie (przestój, SLA, sprzęt, 90% DFIR, 40% obsługa wycieku, 35% kary; 0% reputacja i okup).',
              'Stress-Test (Worst-Case): szczytowy przestój (+25%), pilny DFIR (+35%), szok wizerunkowy (+50%) i maksymalne ustawowe kary regulacyjne.',
            ]}
            accuracyFactors={[
              'Dla porównania ROI zabezpieczeń najlepiej użyć modelu FAIR lub Ponemon.',
              'Model Konserwatywny pomaga oszacować rezerwę budżetową. Stress-Test pokazuje wyższe straty na potrzeby testu skrajnego i doboru polisy.',
            ]}
          />
        </span>
      </div>

      <select
        value={value}
        onChange={(e) => onChange(e.target.value as CostModelKey)}
      >
        {COST_MODEL_CATALOG.map((m) => (
          <option key={m.key} value={m.key}>
            {m.shortName} – {m.badge}
          </option>
        ))}
      </select>

      <div className="cost-model-card">
        <div
          className="cost-model-card-head"
          role="button"
          tabIndex={0}
          onClick={() => setDetailsOpen((v) => !v)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') setDetailsOpen((v) => !v);
          }}
        >
          <span className="cost-model-badge">{current.badge}</span>
          <span className="cost-model-toggle-lbl">
            {detailsOpen ? 'Ukryj opis' : 'Opis modelu'}{' '}
            {detailsOpen ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
          </span>
        </div>

        {detailsOpen && (
          <div className="cost-model-card-body">
            <p className="cost-model-summary">{current.summary}</p>
            <div className="cost-model-formula">{current.formula}</div>
            <div className="cost-model-weights">
              {current.weights.map((w) => (
                <span key={w.label} className={`cost-model-pill tone-${w.tone ?? 'muted'}`}>
                  {w.label}
                </span>
              ))}
            </div>
            <div className="cost-model-meta">
              <div>
                <strong>Dla kogo:</strong> {current.audience}
              </div>
              <div>
                <strong>Kiedy stosować:</strong> {current.whenToUse}
              </div>
              <div>
                <strong>Ograniczenie:</strong> {current.limitations}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
