import { useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowUpRight,
  Briefcase,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Info,
  SlidersHorizontal,
  TrendingUp,
  X,
} from 'lucide-react';
import type { AnalysisReport, ComponentTypeDef, InfraModel } from '../types/infratwin';
import { formatPln } from '../utils/format';
import { ModelHelpPopover, type HelpActionLink } from './ModelHelpPopover';

interface AnalysisModalProps {
  report: AnalysisReport | null;
  model: InfraModel;
  scopeLabel: string;
  types: ComponentTypeDef[];
  onClose: () => void;
  onFocusComponent: (componentId: string, fieldKey?: string, profile?: string) => void;
}

function issueTargetField(code: string): { fieldKey?: string; profile?: string; cta: string } {
  if (code === 'OVERALLOCATION' || code === 'HIGH_UTILIZATION') {
    return { fieldKey: 'cpu_cores', profile: 'resource', cta: 'Edytuj zasoby' };
  }
  if (code === 'DATA_EXCEEDS_STORAGE') {
    return { fieldKey: 'storage_gb', profile: 'resource', cta: 'Edytuj dysk' };
  }
  if (code === 'STORAGE_EXHAUSTION_SOON') {
    return { fieldKey: 'monthly_growth_gb', profile: 'workload', cta: 'Edytuj przyrost' };
  }
  if (code === 'MISSING_BACKUP') {
    return { fieldKey: 'backup_enabled', profile: 'availability', cta: 'Ustaw backup' };
  }
  if (code === 'BP_CLASSIC_QUEUE_NO_DLX') {
    return { fieldKey: 'dead_letter_exchange', cta: 'Ustaw DLX' };
  }
  if (code === 'SPOF_CANDIDATE' || code === 'BUSINESS_SLA_SPOF') {
    return { fieldKey: 'replica_count', profile: 'availability', cta: 'Dodaj repliki' };
  }
  if (code === 'BUSINESS_RTO_GAP') {
    return { fieldKey: 'rto_minutes', profile: 'availability', cta: 'Popraw RTO' };
  }
  if (code === 'BUSINESS_RPO_GAP') {
    return { fieldKey: 'rpo_minutes', profile: 'availability', cta: 'Popraw RPO' };
  }
  if (code === 'BUSINESS_COMPLIANCE_EXPOSURE') {
    return { fieldKey: 'tls_enabled', profile: 'security', cta: 'Włącz szyfrowanie' };
  }
  if (code === 'BUSINESS_LOAD_EXCEEDS_CAPACITY' || code === 'BUSINESS_AGGREGATE_LOAD_EXCEEDS_CAPACITY') {
    return { fieldKey: 'requests_per_second', profile: 'workload', cta: 'Zwiększ wydajność' };
  }
  if (code === 'VERSION_EOL' || code.startsWith('BELOW_VERSION_MIN_')) {
    return { fieldKey: 'version', profile: 'identity', cta: 'Zmień wersję' };
  }
  return { cta: 'Pokaż' };
}

export function AnalysisModal({
  report,
  model,
  scopeLabel,
  types,
  onClose,
  onFocusComponent,
}: AnalysisModalProps) {
  const [expandedUnknown, setExpandedUnknown] = useState<'opex' | 'capex' | 'root_cap' | null>(null);

  if (!report) return null;

  const jumpTo = (componentId: string, fieldKey?: string, profile?: string) => {
    onFocusComponent(componentId, fieldKey, profile);
    onClose();
  };

  const typeByKey = new Map(types.map((t) => [`${t.key}@${t.version}`, t]));
  const errorsCount = report.compatibility_issues.filter((i) => i.severity === 'error').length;
  const warningsCount = report.compatibility_issues.filter((i) => i.severity === 'warning').length;

  // Identify components eligible for storage growth settings (have monthly_growth_gb in schema)
  const growthCapableNodes = model.components.filter((c) => {
    const t = typeByKey.get(`${c.type_key}@${c.type_version}`);
    return Boolean(t?.schema?.properties?.monthly_growth_gb);
  });

  // Identify components missing monthly_cost_pln, setup_cost_pln or root provider capacity
  const missingCostNodes = model.components.filter(
    (c) => c.properties.monthly_cost_pln === undefined
  );
  const missingCapexNodes = model.components.filter(
    (c) => c.properties.setup_cost_pln === undefined
  );
  const topCostNodes = [...model.components]
    .sort(
      (a, b) =>
        Number(b.properties.monthly_cost_pln ?? 0) - Number(a.properties.monthly_cost_pln ?? 0)
    )
    .slice(0, 6);

  // Root providers (providers not hosted on another provider)
  const hostedIds = new Set(
    model.relationships.filter((r) => r.type_key === 'HOSTED_ON').map((r) => r.source)
  );
  const rootProviders = model.components.filter((c) => {
    const t = typeByKey.get(`${c.type_key}@${c.type_version}`);
    return t?.resource_role === 'provider' && !hostedIds.has(c.id);
  });
  const missingRootCapNodes = rootProviders.filter(
    (p) =>
      p.properties.cpu_cores === undefined ||
      p.properties.memory_gb === undefined ||
      p.properties.storage_gb === undefined
  );

  const growthActions: HelpActionLink[] = (
    report.storage_growth_12m.length > 0
      ? report.storage_growth_12m.map((s) => ({
          label: `${s.name} - edytuj przyrost i rozmiar danych`,
          detail: `${s.current_gb} GB · +${s.monthly_growth_gb} GB/mies. · limit ${s.storage_gb ?? '-'} GB`,
          onClick: () => jumpTo(s.id, 'monthly_growth_gb', 'workload'),
        }))
      : growthCapableNodes.slice(0, 6).map((c) => ({
          label: `${c.name} - ustaw przyrost danych (GB/mies.)`,
          detail: `Obecnie: ${c.properties.data_size_gb ?? 'brak'} GB · przyrost: ${c.properties.monthly_growth_gb ?? 'brak'}`,
          onClick: () => jumpTo(c.id, 'monthly_growth_gb', 'workload'),
        }))
  );

  const rootCapActions: HelpActionLink[] = (
    rootProviders.length > 0 ? rootProviders : model.components.filter((c) => typeByKey.get(`${c.type_key}@${c.type_version}`)?.resource_role === 'provider')
  )
    .slice(0, 6)
    .map((p) => ({
      label: `${p.name} - edytuj vCPU / RAM / Dysk`,
      detail: `${p.properties.cpu_cores ?? '-'} vCPU · ${p.properties.memory_gb ?? '-'} GB RAM · ${p.properties.storage_gb ?? '-'} GB`,
      onClick: () => jumpTo(p.id, 'cpu_cores', 'resource'),
    }));

  const opexActions: HelpActionLink[] = (
    missingCostNodes.length > 0 ? missingCostNodes : topCostNodes
  ).map((c) => ({
    label: `${c.name} - ustaw koszt miesięczny (OPEX)`,
    detail:
      c.properties.monthly_cost_pln !== undefined
        ? `Obecnie: ${formatPln(Number(c.properties.monthly_cost_pln))}`
        : `Brak monthly_cost_pln (${typeByKey.get(`${c.type_key}@${c.type_version}`)?.category ?? c.type_key})`,
    onClick: () => jumpTo(c.id, 'monthly_cost_pln', 'economic'),
  }));

  const capexActions: HelpActionLink[] = topCostNodes.map((c) => ({
    label: `${c.name} - ustaw koszt jednorazowy (CAPEX)`,
    detail:
      c.properties.setup_cost_pln !== undefined
        ? `CAPEX: ${formatPln(Number(c.properties.setup_cost_pln))}`
        : 'Brak zadeklarowanego CAPEX',
    onClick: () => jumpTo(c.id, 'setup_cost_pln', 'economic'),
  }));

  const spofActions: HelpActionLink[] = report.spof_candidates.slice(0, 6).map((s) => ({
    label: `${s.name} - ustaw liczbę replik HA`,
    detail: `${s.dependent_count} zależnych usług bez redundancji`,
    onClick: () => jumpTo(s.id, 'replica_count', 'availability'),
  }));

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card modal-xl" role="dialog" aria-modal="true" aria-labelledby="analysis-model-title" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h3 id="analysis-model-title">Analiza modelu</h3>
            <div className="muted-text">{scopeLabel}</div>
            <small className="muted-text">
              Komponenty {report.graph_metrics.component_count} ·{' '}
              relacje {report.graph_metrics.relationship_count} · głębokość hostingu{' '}
              {report.graph_metrics.max_hosting_depth}
            </small>
          </div>
          <button type="button" className="icon-btn" aria-label="Zamknij analizę" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        <div className="modal-body analysis-body">
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label-row">
                <span>Pojemność korzeniowa</span>
                <ModelHelpPopover
                  title="Pojemność korzeniowa (Hosty nadrzędne)"
                  summary="Suma zasobów fizycznych lub chmurowych (vCPU, RAM, Dysk) dostarczanych przez hosty najwyższego poziomu, które same nie są hostowane na innym serwerze."
                  modelMechanics={[
                    'Sumowane są wyłącznie pola cpu_cores, memory_gb i storage_gb komponentów o roli „Dostawca zasobów” (np. serwer fizyczny, instancja chmurowa), które nie mają wychodzącej relacji HOSTED_ON.',
                    'Dzięki temu VM uruchomiona na serwerze fizycznym nie dubluje jego pojemności w podsumowaniu.',
                  ]}
                  whereToSet="Inspektor komponentu (prawy panel) → sekcja „Zasoby” (vCPU, RAM, Przestrzeń dyskowa) na serwerach/hostach."
                  actions={rootCapActions}
                />
              </div>
              <strong>
                {report.root_provider_capacity.cpu_cores.known_sum} vCPU ·{' '}
                {report.root_provider_capacity.memory_gb.known_sum} GB RAM
              </strong>
              <small>
                Dysk: {report.root_provider_capacity.storage_gb.known_sum} GB
                {missingRootCapNodes.length > 0 && (
                  <>
                    {' · '}
                    <button
                      type="button"
                      className="unknown-fields-trigger"
                      onClick={() =>
                        setExpandedUnknown((v) => (v === 'root_cap' ? null : 'root_cap'))
                      }
                    >
                      Braki na hostach: {missingRootCapNodes.length}
                      {expandedUnknown === 'root_cap' ? <ChevronUp size={11} /> : <ChevronDown size={11} />}
                    </button>
                  </>
                )}
              </small>
            </div>

            <div className="kpi-card">
              <div className="kpi-label-row">
                <span>Koszt miesięczny (OPEX)</span>
                <ModelHelpPopover
                  title="Koszt miesięczny (OPEX)"
                  summary="Suma bezpośrednio zadeklarowanych miesięcznych kosztów utrzymania (licencje, chmura, kolokacja, wsparcie) ze wszystkich komponentów modelu."
                  modelMechanics={[
                    'Wzór: OPEX = Σ monthly_cost_pln dla komponentów z uzupełnionym polem.',
                    'Puste pola nie są zgadywane ani zastępowane zerem - ich liczba jest raportowana jako „Nieznane pola”, aby nie zaniżać budżetu po cichu.',
                  ]}
                  accuracyFactors={[
                    report.monthly_cost_pln.unknown_count > 0
                      ? `Obecnie ${report.monthly_cost_pln.unknown_count} komponentów nie ma wpisanego kosztu miesięcznego - wynik jest dolnym oszacowaniem.`
                      : 'Wszystkie komponenty mają zadeklarowany koszt miesięczny (wysoka wiarygodność sumy).',
                  ]}
                  whereToSet="Inspektor komponentu → sekcja „Ekonomia” → pole „Bezpośredni koszt miesięczny (PLN)”."
                  actions={opexActions}
                />
              </div>
              <strong>{formatPln(report.monthly_cost_pln.known_sum)}</strong>
              <small>
                {missingCostNodes.length > 0 ? (
                  <button
                    type="button"
                    className="unknown-fields-trigger"
                    onClick={() => setExpandedUnknown((v) => (v === 'opex' ? null : 'opex'))}
                    title="Kliknij, aby zobaczyć pełną listę komponentów z pustym polem kosztu miesięcznego"
                  >
                    Nieznane pola: {report.monthly_cost_pln.unknown_count} (pokaż listę)
                    {expandedUnknown === 'opex' ? <ChevronUp size={11} /> : <ChevronDown size={11} />}
                  </button>
                ) : (
                  <span className="text-ok">Wszystkie koszty uzupełnione</span>
                )}
              </small>
            </div>

            <div className="kpi-card">
              <div className="kpi-label-row">
                <span>Szacowany TCO (12 mies. + CAPEX)</span>
                <ModelHelpPopover
                  title="Roczny całkowity koszt posiadania (TCO 12m)"
                  summary="Łączny koszt pierwszego roku funkcjonowania środowiska: 12 miesięcy kosztów operacyjnych plus jednorazowe wydatki inwestycyjne."
                  modelMechanics={[
                    'Wzór: TCO(12m) = (OPEX miesięczny × 12) + Σ setup_cost_pln (CAPEX).',
                    'Nie uwzględnia zmiennego przyrostu kosztów chmurowych wynikającego z rozbudowy dysków w trakcie roku.',
                  ]}
                  whereToSet="Inspektor komponentu → sekcja „Ekonomia” → pola „Bezpośredni koszt miesięczny” oraz „Koszt jednorazowy (CAPEX)”."
                  actions={capexActions}
                />
              </div>
              <strong>{formatPln(report.annual_tco_pln)}</strong>
              <small>
                CAPEX: {formatPln(report.setup_cost_pln.known_sum)}
                {missingCapexNodes.length > 0 && (
                  <>
                    {' · '}
                    <button
                      type="button"
                      className="unknown-fields-trigger"
                      onClick={() => setExpandedUnknown((v) => (v === 'capex' ? null : 'capex'))}
                      title="Pokaż komponenty bez wpisanego kosztu jednorazowego CAPEX"
                    >
                      Brak CAPEX: {missingCapexNodes.length}
                      {expandedUnknown === 'capex' ? <ChevronUp size={11} /> : <ChevronDown size={11} />}
                    </button>
                  </>
                )}
              </small>
            </div>

            <div className="kpi-card">
              <div className="kpi-label-row">
                <span>Integralność i ryzyka</span>
                <ModelHelpPopover
                  title="Integralność, przeciążenia i kandydaci SPOF"
                  summary="Automatyczny audyt spójności zasobów, wersji EOL, braków kopii zapasowych, konfliktów portów oraz pojedynczych punktów awarii (SPOF)."
                  modelMechanics={[
                    'Kandydat SPOF: komponent, od którego krytyczną relacją (REQUIRES, ROUTES_TO, READS_WRITES, HOSTED_ON itd.) zależą co najmniej 2 inne komponenty, a jednocześnie ma replica_count < 2 oraz brak relacji FAILOVER_TO / REPLICATES_TO.',
                    'Sprawdzane są również: przeciążenia hostów (>100% błąd, ≥85% ostrzeżenie), przestarzałe wersje EOL, minimalne wymagania wersji oraz wewnętrzne obiekty logiczne (np. Mnesia split-brain, exchange bez bindingu).',
                  ]}
                  whereToSet="Inspektor komponentu → sekcja „Dostępność i odtwarzanie” (Liczba replik, Backup aktywny) lub dodanie relacji FAILOVER_TO / REPLICATES_TO na grafie."
                  actions={spofActions}
                />
              </div>
              <strong className={errorsCount > 0 ? 'text-crit' : warningsCount > 0 ? 'text-warn' : 'text-ok'}>
                {errorsCount} błędów · {warningsCount} ostrzeżeń
              </strong>
              <small>Kandydaci SPOF: {report.spof_candidates.length}</small>
            </div>
          </div>

          {expandedUnknown && (
            <div className="unknown-fields-panel">
              <div className="unknown-fields-head">
                <div>
                  <strong>
                    {expandedUnknown === 'opex'
                      ? `Komponenty bez wpisanego kosztu miesięcznego OPEX (${missingCostNodes.length})`
                      : expandedUnknown === 'capex'
                        ? `Komponenty bez wpisanego kosztu jednorazowego CAPEX (${missingCapexNodes.length})`
                        : `Hosty korzeniowe z niepełnymi zasobami vCPU / RAM / Dysk (${missingRootCapNodes.length})`}
                  </strong>
                  <small className="muted-text" style={{ display: 'block', marginTop: 2 }}>
                    {expandedUnknown === 'opex'
                      ? 'Puste pole „Bezpośredni koszt miesięczny” (monthly_cost_pln) w sekcji Ekonomia. Kliknij „Uzupełnij”, aby przejść prosto do tego pola.'
                      : expandedUnknown === 'capex'
                        ? 'Puste pole „Koszt jednorazowy CAPEX” (setup_cost_pln) w sekcji Ekonomia.'
                        : 'Uzupełnij brakujące pola vCPU, RAM lub Dysk w sekcji Zasoby na wskazanych hostach.'}
                  </small>
                </div>
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setExpandedUnknown(null)}
                  title="Zwiń listę"
                >
                  <X size={14} />
                </button>
              </div>
              <div className="unknown-fields-list">
                {(expandedUnknown === 'opex'
                  ? missingCostNodes
                  : expandedUnknown === 'capex'
                    ? missingCapexNodes
                    : missingRootCapNodes
                ).map((c) => {
                  const t = typeByKey.get(`${c.type_key}@${c.type_version}`);
                  const missingLabels =
                    expandedUnknown === 'opex'
                      ? ['monthly_cost_pln (OPEX)']
                      : expandedUnknown === 'capex'
                        ? ['setup_cost_pln (CAPEX)']
                        : [
                            ...(c.properties.cpu_cores === undefined ? ['vCPU'] : []),
                            ...(c.properties.memory_gb === undefined ? ['RAM GB'] : []),
                            ...(c.properties.storage_gb === undefined ? ['Dysk GB'] : []),
                          ];
                  const targetField =
                    expandedUnknown === 'opex'
                      ? { key: 'monthly_cost_pln', profile: 'economic' }
                      : expandedUnknown === 'capex'
                        ? { key: 'setup_cost_pln', profile: 'economic' }
                        : {
                            key:
                              c.properties.cpu_cores === undefined
                                ? 'cpu_cores'
                                : c.properties.memory_gb === undefined
                                  ? 'memory_gb'
                                  : 'storage_gb',
                            profile: 'resource',
                          };
                  return (
                    <div key={c.id} className="unknown-field-row">
                      <div className="unknown-field-info">
                        <strong>{c.name}</strong>
                        <span className="template-badge">{t?.category ?? c.type_key}</span>
                        <small className="muted-text">Brak: {missingLabels.join(', ')}</small>
                      </div>
                      <button
                        type="button"
                        className="btn-xs"
                        onClick={() => jumpTo(c.id, targetField.key, targetField.profile)}
                      >
                        Uzupełnij <ArrowUpRight size={11} />
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {report.providers.length > 0 && (
            <section className="report-section">
              <div className="report-section-head">
                <h4>Wykorzystanie zasobów dostawców (Hosty)</h4>
                <ModelHelpPopover
                  title="Jak liczone jest wykorzystanie zasobów hostów?"
                  summary="Porównuje sumę zasobów wymaganych przez wszystkie usługi przypięte do danego hosta (relacją HOSTED_ON) z jego zadeklarowaną pojemnością."
                  modelMechanics={[
                    'Alokacja = suma vCPU / RAM / Dysk wszystkich komponentów bezpośrednio połączonych z hostem relacją HOSTED_ON (z pominięciem warstwy logicznej).',
                    'Wykorzystanie (%) = (Alokacja / Pojemność hosta) × 100%.',
                    'Próg ostrzeżenia (żółty): ≥ 85%. Próg błędu przeciążenia (czerwony): > 100%.',
                  ]}
                  whereToSet="Inspektor komponentu → sekcja „Zasoby” (vCPU, RAM, Przestrzeń dyskowa) na hoście oraz na usługach do niego podpiętych."
                  actions={report.providers.slice(0, 6).map((p) => ({
                    label: `${p.name} - edytuj pojemność hosta`,
                    detail: `${p.hosted_count} usług · vCPU ${p.utilization_pct.cpu_cores ?? '-'}% · RAM ${p.utilization_pct.memory_gb ?? '-'}%`,
                    onClick: () => jumpTo(p.id, 'cpu_cores', 'resource'),
                  }))}
                />
              </div>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>Usługi / Biznes</th>
                    <th>vCPU (alokacja / pojemność)</th>
                    <th>RAM GB</th>
                    <th>Dysk GB</th>
                  </tr>
                </thead>
                <tbody>
                  {report.providers.map((p) => {
                    const cell = (metric: 'cpu_cores' | 'memory_gb' | 'storage_gb') => {
                      const alloc = p.direct_allocations[metric].known_sum;
                      const cap = p.capacity[metric];
                      const pct = p.utilization_pct[metric];
                      const cls =
                        pct !== null && pct > 100
                          ? 'text-crit'
                          : pct !== null && pct >= 85
                          ? 'text-warn'
                          : '';
                      return (
                        <td className={cls}>
                          {alloc} / {cap ?? '-'}
                          {pct !== null && (
                            <div className="table-bar-wrap">
                              <div className="node-util-track">
                                <div
                                  className={`node-util-fill ${
                                    pct > 100 ? 'bar-crit' : pct >= 85 ? 'bar-warn' : 'bar-ok'
                                  }`}
                                  style={{ width: `${Math.min(100, pct)}%` }}
                                />
                              </div>
                              <span>{pct}%</span>
                            </div>
                          )}
                        </td>
                      );
                    };
                    return (
                      <tr key={p.id}>
                        <td>
                          <button
                            className="link-btn"
                            onClick={() => jumpTo(p.id, 'cpu_cores', 'resource')}
                          >
                            {p.name}
                          </button>
                        </td>
                        <td>
                          {p.hosted_count} usł.
                          {(p.business_process_count ?? 0) > 0 && (
                            <small
                              className="muted-text"
                              style={{ display: 'block' }}
                              title={(p.business_process_names ?? []).join(', ')}
                            >
                              {p.business_process_count} proc. bizn.
                              {(p.aggregate_peak_tps ?? 0) > 0 ? ` · ${p.aggregate_peak_tps} TPS` : ''}
                            </small>
                          )}
                        </td>
                        {cell('cpu_cores')}
                        {cell('memory_gb')}
                        {cell('storage_gb')}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </section>
          )}

          <section className="report-section">
            <div className="report-section-head">
              <h4>
                <TrendingUp size={14} /> Prognoza przyrostu danych (6 i 12 miesięcy)
              </h4>
              <ModelHelpPopover
                title="Na jakiej podstawie liczony jest przyrost danych?"
                summary="Prognoza łączy dwa źródła przyrostu: zadeklarowany przyrost techniczny na bazie/storage (monthly_growth_gb) ORAZ przyrost generowany automatycznie przez podpięte procesy biznesowe (transakcje/h × rozmiar rekordu × okno pracy)."
                modelMechanics={[
                  'Przyrost łączny/mies. = monthly_growth_gb (baza) + Σ udziałów podpiętych procesów biznesowych (transactions_per_hour × godziny_mies. × avg_record_kb).',
                  'Rozmiar za 6 mies. = Rozmiar danych + Przyrost łączny × 6; Za 12 mies. = Rozmiar danych + Przyrost łączny × 12 (pokazujemy też wariant sezonowy z uwzględnieniem peak_multiplier).',
                  'Zapas (mies. do zapełnienia) = (Przestrzeń dyskowa - Rozmiar danych) / Przyrost łączny. Gdy zapas ≤ 12 mies., wyliczamy deficyt dyskowy (GB) i orientacyjny koszt rozbudowy (~2,40 PLN/GB/rok).',
                ]}
                accuracyFactors={[
                  'Jeśli do jednej bazy podepniesz kilka procesów biznesowych (np. E-Commerce i Fakturowanie), ich przyrosty sumują się na tej bazie - a jeśli proces korzysta z kilku baz, przyrost dzielony jest proporcjonalnie.',
                  'Warto doliczyć ok. 20-30% zapasu w storage_gb na indeksy, logi WAL oraz kopie tymczasowe.',
                ]}
                whereToSet="Techniczny przyrost: Inspektor bazy → Obciążenie (Rozmiar danych, Przyrost/mies.) i Zasoby (Przestrzeń dyskowa). Przyrost biznesowy: Inspektor procesu biznesowego → Obciążenie (Transakcje/h, Rozmiar rekordu KB, Mnożnik szczytu)."
                actions={[
                  ...growthActions,
                  ...(report.business_processes ?? []).slice(0, 4).map((bp) => ({
                    label: `${bp.name} - zmień wolumen transakcji/h`,
                    detail: `Generuje ~+${bp.estimated_monthly_data_gb} GB/mies. (${bp.peak_tps} TPS szczyt)`,
                    onClick: () => jumpTo(bp.id, 'transactions_per_hour', 'workload'),
                  })),
                ]}
              />
            </div>

            {report.storage_growth_12m.length > 0 ? (
              <>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Komponent</th>
                      <th>Obecnie</th>
                      <th>Przyrost/mies. (baza + biznes)</th>
                      <th>Za 6 mies.</th>
                      <th>Za 12 mies. (szczyt)</th>
                      <th>Limit dysku</th>
                      <th>Zapas / Deficyt 12m</th>
                      <th>Ustawienia</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.storage_growth_12m.map((s) => {
                      const baseG = s.base_monthly_growth_gb ?? s.monthly_growth_gb;
                      const bizG = s.business_monthly_growth_gb ?? 0;
                      const drivers = s.driving_processes ?? [];
                      return (
                        <tr key={s.id}>
                          <td>
                            <button
                              className="link-btn"
                              onClick={() => jumpTo(s.id, 'data_size_gb', 'workload')}
                            >
                              {s.name}
                            </button>
                          </td>
                          <td>{s.current_gb} GB</td>
                          <td>
                            <strong>+{s.monthly_growth_gb} GB</strong>
                            {bizG > 0 && (
                              <small className="muted-text" style={{ display: 'block' }}>
                                baza: +{baseG} · biznes: +{bizG} GB
                                {drivers.length > 0 && (
                                  <>
                                    {' ('}
                                    {drivers.map((d, di) => (
                                      <span key={d.id}>
                                        {di > 0 ? ', ' : ''}
                                        <button
                                          type="button"
                                          className="link-btn"
                                          style={{ fontSize: 10.5 }}
                                          onClick={() => jumpTo(d.id, 'transactions_per_hour', 'workload')}
                                        >
                                          {d.name}
                                        </button>
                                      </span>
                                    ))}
                                    {')'}
                                  </>
                                )}
                              </small>
                            )}
                          </td>
                          <td>{s.projected_6m_gb} GB</td>
                          <td>
                            <strong>{s.projected_12m_gb} GB</strong>
                            {s.projected_12m_peak_gb && s.projected_12m_peak_gb > s.projected_12m_gb && (
                              <small className="muted-text" style={{ display: 'block' }}>
                                sezonowo: {s.projected_12m_peak_gb} GB
                              </small>
                            )}
                          </td>
                          <td>
                            <button
                              className="link-btn"
                              title="Przejdź do ustawienia limitu przestrzeni dyskowej (storage_gb)"
                              onClick={() => jumpTo(s.id, 'storage_gb', 'resource')}
                            >
                              {s.storage_gb ?? '-'} GB
                            </button>
                          </td>
                          <td
                            className={
                              s.months_until_full !== null && s.months_until_full <= 12
                                ? 'text-warn'
                                : 'text-ok'
                            }
                          >
                            {s.months_until_full !== null ? `${s.months_until_full} mies.` : '-'}
                            {(s.deficit_12m_gb ?? 0) > 0 && (
                              <small className="text-warn" style={{ display: 'block' }}>
                                braknie {s.deficit_12m_gb} GB (~{formatPln(s.estimated_expansion_cost_12m_pln ?? 0)}/rok)
                              </small>
                            )}
                          </td>
                          <td>
                            <button
                              className="btn-xs"
                              onClick={() => jumpTo(s.id, 'monthly_growth_gb', 'workload')}
                              title="Przejdź bezpośrednio do pola Przyrost danych/miesiąc w tym komponencie"
                            >
                              <SlidersHorizontal size={11} /> Zmień przyrost
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
                {(report.business_summary?.total_storage_deficit_12m_gb ?? 0) > 0 && (
                  <div className="inline-warn" style={{ marginTop: 8 }}>
                    Łączny prognozowany deficyt przestrzeni w ciągu 12 mies.:{' '}
                    <strong>{report.business_summary?.total_storage_deficit_12m_gb} GB</strong> (szacowany koszt rozbudowy dysków:{' '}
                    <strong>{formatPln(report.business_summary?.estimated_storage_expansion_cost_12m_pln ?? 0)}/rok</strong>).
                  </div>
                )}
              </>
            ) : (
              <div className="analysis-empty-growth">
                <div>
                  <strong>Brak komponentów z uzupełnionym przyrostem danych.</strong>
                  <p className="muted-text">
                    Aby zobaczyć prognozę 6/12 mies. i czas do zapełnienia dysku, ustaw w bazie danych pola{' '}
                    <code>Rozmiar danych (GB)</code> oraz <code>Przyrost danych/miesiąc (GB/mies.)</code> w sekcji{' '}
                    <strong>Obciążenie</strong>.
                  </p>
                </div>
                {growthCapableNodes.length > 0 && (
                  <div className="analysis-quick-links">
                    {growthCapableNodes.slice(0, 4).map((c) => (
                      <button
                        key={c.id}
                        className="btn-xs"
                        onClick={() => jumpTo(c.id, 'monthly_growth_gb', 'workload')}
                      >
                        Ustaw w {c.name} <ArrowUpRight size={11} />
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
          </section>

          {(report.business_processes?.length ?? 0) > 0 && (
            <section className="report-section">
              <div className="report-section-head">
                <h4>
                  <Briefcase size={14} /> Procesy biznesowe - wpływ na koszty IT (Showback), obciążenie i luki SLA/RTO
                </h4>
                <ModelHelpPopover
                  title="Jak procesy biznesowe wpływają na koszty i architekturę IT?"
                  summary="Każdy proces biznesowy propaguje w dół (po relacjach REQUIRES / ROUTES_TO / READS_WRITES) wymagania ciągłości (SLA, RTO, RPO), obciążenia i zgodności, a jednocześnie przejmuje proporcjonalny udział kosztów utrzymania wspierających komponentów IT."
                  modelMechanics={[
                    'Alokacja kosztów IT (Showback): koszt miesięczny każdego komponentu IT dzielony jest równo między wszystkie procesy biznesowe, które z niego korzystają + bezpośredni koszt procesu.',
                    'Koszt 1h przestoju = zadeklarowany koszt przestoju (lub utracony przychód/h) + bezczynność zależnego zespołu (liczba osób × stawka godzinowa). W szczycie mnożone przez peak_multiplier.',
                    'Obciążenie i dane: z transactions_per_hour, peak_multiplier i avg_record_kb wyliczamy szczytowy ruch (TPS) i generowany przyrost danych (GB/mies.).',
                    'Audyt luk na komponentach IT: automatycznie wykrywamy brak HA dla SLA ≥ 99.9%, przekroczenie celów RTO/RPO, brak szyfrowania pod regulowany proces (RODO/DORA/PCI) oraz zbyt niską wydajność aplikacji/bazy.',
                  ]}
                  whereToSet="Kliknij proces biznesowy na grafie → prawy panel → sekcje „Biznes”, „Obciążenie” oraz „Ekonomia”."
                  actions={(report.business_processes ?? []).map((bp) => ({
                    label: `${bp.name} - edytuj parametry biznesowe`,
                    detail: `Koszt TCO procesu: ${formatPln(bp.total_process_monthly_cost_pln)}/mies. · Przestój: ${formatPln(bp.effective_downtime_per_hour_pln)}/h`,
                    onClick: () => jumpTo(bp.id, 'revenue_per_hour_pln', 'business'),
                  }))}
                />
              </div>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Proces biznesowy</th>
                    <th>Wspierane IT</th>
                    <th>Koszt IT + procesu / mies.</th>
                    <th>Przestój / 1h (Szczyt)</th>
                    <th>SLA / RTO / RPO</th>
                    <th>Ruch i dane</th>
                    <th>Luki IT</th>
                  </tr>
                </thead>
                <tbody>
                  {(report.business_processes ?? []).map((bp) => (
                    <tr key={bp.id}>
                      <td>
                        <button
                          className="link-btn"
                          onClick={() => jumpTo(bp.id, 'revenue_per_hour_pln', 'business')}
                        >
                          {bp.name}
                        </button>
                        <small className="muted-text" style={{ display: 'block' }}>
                          {bp.type_label}
                          {bp.business_owner ? ` · ${bp.business_owner}` : ''}
                        </small>
                      </td>
                      <td title={bp.supporting_it_names.join(', ')}>
                        <strong>{bp.supporting_it_count}</strong> komp.
                      </td>
                      <td>
                        <strong>{formatPln(bp.total_process_monthly_cost_pln)}</strong>
                        <small className="muted-text" style={{ display: 'block' }}>
                          IT: {formatPln(bp.allocated_it_monthly_cost_pln)} · własny: {formatPln(bp.direct_monthly_cost_pln)}
                        </small>
                      </td>
                      <td>
                        <strong>{formatPln(bp.effective_downtime_per_hour_pln)}</strong>/h
                        <small className="muted-text" style={{ display: 'block' }}>
                          {bp.team_idle_cost_per_hour_pln > 0
                            ? `w tym zespół: ${formatPln(bp.team_idle_cost_per_hour_pln)}/h`
                            : 'bez kosztu zespołu'}
                          {bp.peak_multiplier > 1
                            ? ` · szczyt ×${bp.peak_multiplier}: ${formatPln(bp.peak_downtime_per_hour_pln)}/h`
                            : ''}
                        </small>
                      </td>
                      <td>
                        {bp.sla_target_pct ? `${bp.sla_target_pct}%` : '-'}
                        {bp.monthly_sla_budget_min !== null && (
                          <small className="muted-text" style={{ display: 'block' }}>
                            budżet: {bp.monthly_sla_budget_min} min/m
                          </small>
                        )}
                        <small className="muted-text" style={{ display: 'block' }}>
                          RTO: {bp.rto_target_minutes ?? '-'}m · RPO: {bp.rpo_target_minutes ?? '-'}m
                        </small>
                      </td>
                      <td>
                        {bp.peak_tps > 0 ? `${bp.avg_tps} / ${bp.peak_tps} TPS` : '-'}
                        {bp.estimated_monthly_data_gb > 0 && (
                          <small className="muted-text" style={{ display: 'block' }}>
                            ~+{bp.estimated_monthly_data_gb} GB/mies.
                          </small>
                        )}
                      </td>
                      <td className={bp.gaps_count > 0 ? 'text-warn' : 'text-ok'}>
                        {bp.gaps_count > 0 ? `${bp.gaps_count} uwag` : 'Zgodny'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          <div className="two-col-grid">
            <section className="report-section">
              <div className="report-section-head">
                <h4>Wykryte problemy, ostrzeżenia i SPOF ({report.compatibility_issues.length})</h4>
                <ModelHelpPopover
                  title="Jak interpretować wykryte problemy i jak je usunąć?"
                  summary="Każdy wpis wskazuje konkretne naruszenie (przeciążenie hosta, zapełnienie dysku, brak backupu, wersja EOL, SPOF, konflikt portów lub błąd obiektów logicznych)."
                  modelMechanics={[
                    'Błąd (czerwony): wymaga natychmiastowej korekty (np. dane większe niż dysk, alokacja > 100% pojemności hosta).',
                    'Ostrzeżenie (żółty): wysokie ryzyko (np. zapełnienie dysku ≤ 12 mies., wersja EOL, brak backupu bazy, konflikt portów).',
                    'Info (niebieski): rekomendacja architektoniczna (np. kandydat SPOF, kolejka classic bez DLX, ryzyko split-brain Mnesia).',
                  ]}
                  whereToSet="Kliknij przycisk przy problemie, aby otworzyć zasób w architekturze lub w topologii komponentu. Wskazane pole zostanie zaznaczone."
                />
              </div>
              {report.compatibility_issues.length === 0 ? (
                <div className="ok-banner">
                  <CheckCircle2 size={15} /> Brak wykrytych naruszeń integralności i przeciążeń.
                </div>
              ) : (
                <div className="issues-list">
                  {report.compatibility_issues.map((issue, idx) => {
                    const target = issueTargetField(issue.code);
                    return (
                      <div key={idx} className={`issue-item sev-${issue.severity}`}>
                        {issue.severity === 'error' ? (
                          <AlertCircle size={15} />
                        ) : issue.severity === 'warning' ? (
                          <AlertTriangle size={15} />
                        ) : (
                          <Info size={15} />
                        )}
                        <div>
                          <span className="issue-code">{issue.code}</span>
                          <p>{issue.message}</p>
                        </div>
                        {issue.component_id && (
                          <button
                            className="btn-xs"
                            onClick={() =>
                              jumpTo(issue.component_id!, target.fieldKey, target.profile)
                            }
                          >
                            {target.cta}
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            <section className="report-section">
              <div className="report-section-head">
                <h4>Struktura kosztów według kategorii</h4>
                <ModelHelpPopover
                  title="Struktura kosztów według kategorii"
                  summary="Agreguje miesięczne koszty utrzymania (OPEX) oraz jednorazowe koszty wdrożenia (CAPEX) z podziałem na kategorie komponentów (np. Compute, Database, Network, Security)."
                  modelMechanics={[
                    'Dla każdej kategorii sumowane są pola monthly_cost_pln oraz setup_cost_pln wszystkich przypisanych do niej komponentów.',
                    'Kategorie sortowane są malejąco według najwyższego kosztu miesięcznego.',
                  ]}
                  whereToSet="Inspektor komponentu → sekcja „Ekonomia” (Bezpośredni koszt miesięczny, Koszt jednorazowy CAPEX)."
                  actions={opexActions}
                />
              </div>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Kategoria</th>
                    <th>Szt.</th>
                    <th>OPEX / mies.</th>
                    <th>CAPEX</th>
                  </tr>
                </thead>
                <tbody>
                  {report.cost_by_category.map((c) => (
                    <tr key={c.category}>
                      <td>{c.category}</td>
                      <td>{c.component_count}</td>
                      <td>{formatPln(c.monthly_cost_pln)}</td>
                      <td>{formatPln(c.setup_cost_pln)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          </div>

          <p className="muted-text note-footer">{report.note}</p>
        </div>
      </div>
    </div>
  );
}
