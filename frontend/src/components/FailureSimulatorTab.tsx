import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  Flame,
  HardDrive,
  Play,
  Receipt,
  Scale,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  ComponentTypeDef,
  CostModelKey,
  FailureMode,
  FailureSimulationResult,
  InfraModel,
} from '../types/infratwin';
import {
  formatDurationHours,
  formatInt,
  formatPln,
  getDurationUnitSpec,
  type ConfidenceLevel,
  type DurationUnit,
} from '../utils/format';
import { CostLedgerModal, type LedgerFilterKey } from './CostLedgerModal';
import { CostModelSelector } from './CostModelSelector';
import { DurationControl } from './DurationControl';
import { ModelHelpPopover } from './ModelHelpPopover';
import { SimulationGraphPreview, type SimNodeOverlay } from './SimulationGraphPreview';

interface FailureSimulatorTabProps {
  hasTwin: boolean;
  twinId?: string;
  revision?: number;
  model: InfraModel;
  types: ComponentTypeDef[];
  onFocusComponent: (componentId: string) => void;
  onResultReady?: (
    result: FailureSimulationResult,
    meta: { model: InfraModel; twinId: string; revision: number }
  ) => void;
}

const FAILURE_MODES: { value: FailureMode; label: string; desc: string }[] = [
  {
    value: 'crash_outage',
    label: 'Awaria / Crash (nagła niedostępność)',
    desc: 'Zatrzymanie hosta, bazy lub usługi bez zniszczenia danych na dysku.',
  },
  {
    value: 'hardware_destruction',
    label: 'Fizyczne zniszczenie sprzętu / pożar DC',
    desc: 'Utrata sprzętu i lokalnych dysków - wymaga wymiany CAPEX i odtworzenia z backupu.',
  },
  {
    value: 'data_corruption',
    label: 'Korupcja danych (błąd migracji / macierzy)',
    desc: 'Uszkodzenie spójności danych wymagające cofnięcia do punktu RPO.',
  },
  {
    value: 'network_partition',
    label: 'Partycja sieciowa / izolacja',
    desc: 'Utrata łączności sieciowej pomiędzy warstwami architektury.',
  },
  {
    value: 'degradation_50pct',
    label: 'Degradacja wydajności (-50%)',
    desc: 'Przeciążenie lub częściowa niesprawność powodująca spadek SLA i opóźnienia.',
  },
];

const STATUS_LABELS: Record<string, { label: string; cls: string }> = {
  failed_direct: { label: 'Uszkodzony (źródło)', cls: 'sev-pill sev-critical' },
  failed_cascade: { label: 'Awaria kaskadowa', cls: 'sev-pill sev-high' },
  degraded: { label: 'Zdegradowany', cls: 'sev-pill sev-medium' },
  protected_failover: { label: 'Uratowany (HA/Failover)', cls: 'sev-pill sev-ok' },
  healthy: { label: 'Sprawny', cls: 'sev-pill sev-low' },
};

export function FailureSimulatorTab({
  hasTwin,
  twinId = '',
  revision = 0,
  model,
  types,
  onFocusComponent,
  onResultReady,
}: FailureSimulatorTabProps) {
  const [failedIds, setFailedIds] = useState<string[]>([]);
  const [mode, setMode] = useState<FailureMode>('crash_outage');
  const [costModel, setCostModel] = useState<CostModelKey>('ponemon_ibm');
  const [durationValue, setDurationValue] = useState<number>(8);
  const [durationUnit, setDurationUnit] = useState<DurationUnit>('hours');
  const [autoMttr, setAutoMttr] = useState(false);
  const [degradedImpactPct, setDegradedImpactPct] = useState<number>(35);
  const [haWorks, setHaWorks] = useState(true);
  const [failoverWorks, setFailoverWorks] = useState(true);
  const [replicationWorks, setReplicationWorks] = useState(true);
  const [running, setRunning] = useState(false);
  const [err, setErr] = useState('');
  const [result, setResult] = useState<FailureSimulationResult | null>(null);
  const [ledgerModal, setLedgerModal] = useState<{ open: boolean; filter: LedgerFilterKey; title: string }>({
    open: false,
    filter: 'all',
    title: 'Wyciąg strat uszkodzenia infrastruktury',
  });

  useEffect(() => {
    setResult(null);
    setFailedIds([]);
  }, [model]);

  const typeMap = useMemo(
    () => new Map(types.map((t) => [`${t.key}@${t.version}`, t])),
    [types]
  );

  // Quick disaster presets based on current model
  const presets = useMemo(() => {
    const list: { label: string; ids: string[]; mode: FailureMode }[] = [];
    // Providers / hosts
    const hosts = model.components.filter(
      (c) => typeMap.get(`${c.type_key}@${c.type_version}`)?.resource_role === 'provider'
    );
    if (hosts.length > 0) {
      list.push({
        label: `Awaria hosta ${hosts[0].name}`,
        ids: [hosts[0].id],
        mode: 'crash_outage',
      });
      list.push({
        label: `Pożar / zniszczenie ${hosts[0].name}`,
        ids: [hosts[0].id],
        mode: 'hardware_destruction',
      });
    }
    // By location (DC failure)
    const byLoc = new Map<string, string[]>();
    for (const c of model.components) {
      if (typeof c.properties.location === 'string' && c.properties.location.trim()) {
        const loc = c.properties.location.trim();
        byLoc.set(loc, [...(byLoc.get(loc) ?? []), c.id]);
      }
    }
    for (const [loc, ids] of byLoc.entries()) {
      list.push({ label: `Awaria DC: ${loc} (${ids.length})`, ids, mode: 'hardware_destruction' });
    }
    // Primary database corruption
    const dbs = model.components.filter(
      (c) => typeMap.get(`${c.type_key}@${c.type_version}`)?.category === 'Database'
    );
    if (dbs.length > 0) {
      list.push({
        label: `Korupcja bazy ${dbs[0].name}`,
        ids: [dbs[0].id],
        mode: 'data_corruption',
      });
    }
    // Edge / Network layer
    const net = model.components.filter(
      (c) => typeMap.get(`${c.type_key}@${c.type_version}`)?.category === 'Network'
    );
    if (net.length > 0) {
      list.push({
        label: `Awaria sieci (${net[0].name})`,
        ids: [net[0].id],
        mode: 'network_partition',
      });
    }
    return list.slice(0, 6);
  }, [model.components, typeMap]);

  const toggleId = (id: string) => {
    setFailedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const quickDefaultScenario = useMemo<{ label: string; ids: string[]; mode: FailureMode } | null>(() => {
    if (presets.length > 0) return presets[0];
    if (model.components.length > 0) {
      return {
        label: `Awaria ${model.components[0].name}`,
        ids: [model.components[0].id],
        mode: 'crash_outage',
      };
    }
    return null;
  }, [presets, model.components]);

  const runQuickDefaultSim = () => {
    if (!quickDefaultScenario) return;
    setFailedIds(quickDefaultScenario.ids);
    setMode(quickDefaultScenario.mode);
    void runSim(quickDefaultScenario.ids, quickDefaultScenario.mode);
  };

  const runSim = async (overrideIds?: string[], overrideMode?: FailureMode) => {
    const targetIds = overrideIds ?? failedIds;
    const targetMode = overrideMode ?? mode;
    if (targetIds.length === 0) {
      setErr('Zaznacz co najmniej jeden komponent do uszkodzenia lub wybierz szybki scenariusz.');
      return;
    }
    setRunning(true);
    setErr('');
    try {
      const unitSpec = getDurationUnitSpec(durationUnit);
      const computedHours = Math.max(
        0.01,
        Math.min(8760, Number((durationValue * unitSpec.hoursPerUnit).toFixed(4)))
      );
      const startModel = model;
      const startTwinId = twinId;
      const startRevision = revision;
      const res = await api.runFailureSimulation({
        model: startModel,
        failed_component_ids: targetIds,
        failure_mode: targetMode,
        duration_hours: autoMttr ? null : computedHours,
        ha_works: haWorks,
        failover_works: failoverWorks,
        replication_works: replicationWorks,
        degraded_impact_pct: degradedImpactPct,
        cost_model: costModel,
      });
      setResult(res);
      onResultReady?.(res, { model: startModel, twinId: startTwinId, revision: startRevision });
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  };

  const graphOverlays = useMemo(() => {
    const map: Record<string, SimNodeOverlay> = {};
    if (!result) return map;
    const directSet = new Set(result.graph_overlay.failed_direct_ids);
    const cascadeSet = new Set(result.graph_overlay.failed_cascade_ids);
    const degSet = new Set(result.graph_overlay.degraded_ids);
    const protSet = new Set(result.graph_overlay.protected_ids);

    for (const c of model.components) {
      if (directSet.has(c.id)) {
        map[c.id] = { tone: 'crit', badge: 'USZKODZONY', subtitle: 'Źródłowa awaria' };
      } else if (cascadeSet.has(c.id)) {
        map[c.id] = { tone: 'breach', badge: 'KASKADA', subtitle: 'Niedostępny' };
      } else if (degSet.has(c.id)) {
        map[c.id] = { tone: 'warn', badge: 'DEGRADACJA', subtitle: 'Ograniczona praca' };
      } else if (protSet.has(c.id)) {
        map[c.id] = { tone: 'ok', badge: 'HA / FAILOVER', subtitle: 'Przełączono' };
      } else {
        map[c.id] = { tone: 'dim' };
      }
    }
    return map;
  }, [result, model.components]);

  const highlightEdges = useMemo(
    () => new Set(result?.graph_overlay.cascade_edge_ids ?? []),
    [result]
  );

  if (!hasTwin) {
    return (
      <div className="tab-page">
        <div className="empty-card">
          Wybierz lub utwórz model w Edytorze, aby przeprowadzić symulację uszkodzeń infrastruktury.
        </div>
      </div>
    );
  }

  const maxTimelineLoss = Math.max(...(result?.timeline.map((t) => t.total_loss_pln) ?? [1]), 1);

  return (
    <div className="sim-layout">
      {/* Left Config Sidebar */}
      <aside className="sim-sidebar">
        <div className="dock-title-row">
          <h2>
            <Zap size={15} /> Symulacja uszkodzeń
          </h2>
        </div>

        {quickDefaultScenario && (
          <button
            type="button"
            className="btn-primary"
            style={{ width: '100%' }}
            data-testid="failure-quick-sim-sidebar-btn"
            disabled={running}
            title={`Uruchamia od razu pierwszy gotowy scenariusz katastrofy: ${quickDefaultScenario.label}`}
            onClick={runQuickDefaultSim}
          >
            <Play size={14} /> {running ? 'Symulowanie...' : `Szybka symulacja: ${quickDefaultScenario.label}`}
          </button>
        )}

        {presets.length > 0 && (
          <div className="sim-group">
            <div className="sim-group-head">
              <span>Szybkie scenariusze katastrof</span>
            </div>
            <div className="preset-chips">
              {presets.map((p) => (
                <button
                  key={p.label}
                  className="btn-xs"
                  onClick={() => {
                    setFailedIds(p.ids);
                    setMode(p.mode);
                    void runSim(p.ids, p.mode);
                  }}
                >
                  <Flame size={11} /> {p.label}
                </button>
              ))}
            </div>
          </div>
        )}

        <label className="prop-field">
          <div className="prop-field-label">
            <span className="label-with-help">
              <span>Rodzaj uszkodzenia</span>
              <ModelHelpPopover
                title="Rodzaj uszkodzenia - wpływ na estymację"
                confidence={{ level: 'high', badgeText: 'Kalibracja deterministyczna · ~75-85%' }}
                summary="Tryb uszkodzenia decyduje o tym, czy awaria generuje wyłącznie koszt przestoju/SLA, czy również CAPEX wymiany sprzętu i ryzyko utraty danych (RPO)."
                modelMechanics={[
                  'Awaria / Crash oraz Partycja sieciowa: 100% niedostępności, 0% kosztów wymiany sprzętu i brak trwałej utraty danych.',
                  'Fizyczne zniszczenie sprzętu: 100% kosztu wymiany (replacement_cost / setup_cost) + utrata danych wg backupów/RPO.',
                  'Korupcja danych: 15% kosztu odbudowy + utrata danych z okna RPO (lub trwała utrata bez backupu).',
                  'Degradacja (-50%): węzły przechodzą w stan zdegradowany z mnożnikiem ustawionym suwakiem degradacji.',
                ]}
                accuracyFactors={[
                  'Najwyższa trafność dla scenariuszy Crash i Zniszczenie sprzętu (jasne reguły propagacji).',
                  'Przy Korupcji danych i Degradacji realna strata silnie zależy od specyfiki aplikacji (np. czy błąd wykryto przed replikacją).',
                ]}
              />
            </span>
          </div>
          <select value={mode} onChange={(e) => setMode(e.target.value as FailureMode)}>
            {FAILURE_MODES.map((m) => (
              <option key={m.value} value={m.value}>
                {m.label}
              </option>
            ))}
          </select>
          <small className="field-hint">
            {FAILURE_MODES.find((m) => m.value === mode)?.desc}
          </small>
        </label>

        <div className="sim-group">
          <div className="sim-group-head">
            <span className="label-with-help">
              <span>Uszkodzone komponenty ({failedIds.length})</span>
              <ModelHelpPopover
                title="Liczba i wybór uszkodzonych komponentów"
                confidence={{
                  level: failedIds.length <= 2 ? 'high' : failedIds.length <= 5 ? 'medium' : 'low',
                  badgeText:
                    failedIds.length <= 2
                      ? 'Pojedyncza awaria · trafność ~80-90%'
                      : failedIds.length <= 5
                      ? 'Awaria skorelowana · trafność ~65-78%'
                      : 'Masowa katastrofa · trafność ~45-65%',
                }}
                summary="Wskazane komponenty stają się źródłem awarii, z którego model propaguje niedostępność w górę po relacjach HOSTED_ON oraz zależnościach krytycznych (REQUIRES, READS_WRITES, ROUTES_TO)."
                modelMechanics={[
                  'Awaria hosta automatycznie unieruchamia wszystkie hostowane usługi (HOSTED_ON).',
                  'Każdy niedziałający komponent dolicza własną stawkę przestoju i kar SLA - uważaj na podwójne zliczanie stawek między usługą a procesem biznesowym.',
                ]}
                accuracyFactors={[
                  'Dla 1-2 komponentów propagacja kaskadowa jest wysoce przewidywalna.',
                  'Przy jednoczesnej awarii wielu węzłów (np. całe DC) model zakłada pełną synchronizację czasową awarii, co daje pesymistyczną (górną) wycenę.',
                ]}
              />
            </span>
            {failedIds.length > 0 && (
              <button className="link-btn" onClick={() => setFailedIds([])}>
                Wyczyść
              </button>
            )}
          </div>
          <div className="sim-checklist">
            {model.components.map((c) => {
              const t = typeMap.get(`${c.type_key}@${c.type_version}`);
              return (
                <label key={c.id} className="sim-check-item">
                  <input
                    type="checkbox"
                    checked={failedIds.includes(c.id)}
                    onChange={() => toggleId(c.id)}
                  />
                  <span>
                    {c.parent_id ? (
                      <small className="muted-text">
                        ↳ [{model.components.find((p) => p.id === c.parent_id)?.name ?? c.parent_id}]{' '}
                      </small>
                    ) : null}
                    {c.name}
                  </span>
                  <span className="role-tag">{t?.category ?? c.type_key}</span>
                </label>
              );
            })}
          </div>
        </div>

        <DurationControl
          label="Czas trwania awarii"
          context="failure_outage"
          value={durationValue}
          unit={durationUnit}
          onChangeValue={setDurationValue}
          onChangeUnit={(nextUnit, nextVal) => {
            setDurationUnit(nextUnit);
            setDurationValue(nextVal);
          }}
          autoEnabled={autoMttr}
          autoLabel="Użyj automatycznego czasu naprawy (MTTR / RTO z komponentów)"
          onToggleAuto={setAutoMttr}
        />

        {(() => {
          const degConf: { level: ConfidenceLevel; range: string; badge: string } =
            degradedImpactPct >= 20 && degradedImpactPct <= 55
              ? { level: 'high', range: '~75-85%', badge: 'Zakres typowy (20-55%) · trafność ~75-85%' }
              : { level: 'medium', range: '~55-70%', badge: 'Wartość skrajna · trafność ~55-70%' };
          return (
            <div className="slider-control-box">
              <div className="prop-field-label">
                <span className="label-with-help">
                  <span>Wpływ zdegradowanych komponentów</span>
                  <ModelHelpPopover
                    title="Wpływ zdegradowanych / częściowo niesprawnych komponentów"
                    confidence={{ level: degConf.level, badgeText: degConf.badge }}
                    summary="Określa, jaki procent pełnej godzinowej straty przestoju generują komponenty działające w trybie degradacji (zależność OPTIONAL, failure_impact=degraded lub tryb Degradacja -50%)."
                    modelMechanics={[
                      `Komponenty całkowicie niedziałające (źródłowe i kaskadowe) liczone są jako 100% stawki godzinowej + 100% kar SLA.`,
                      `Komponenty zdegradowane liczone są jako ${degradedImpactPct}% stawki downtime_cost_per_hour_pln i 0% kar SLA za pełną niedostępność.`,
                      'Komponenty uratowane przez HA/Failover naliczają jedynie 5% (krótka przerwa przełączenia).',
                    ]}
                    accuracyFactors={[
                      'Wartości 20-55% (domyślnie 35%) najlepiej odpowiadają realnemu spadkowi konwersji i przepustowości przy przeciążeniu.',
                      'Ustawienie skrajnych wartości (<20% lub >55%) ma sens głównie wtedy, gdy znasz wrażliwość biznesu na opóźnienia (np. e-commerce / trading).',
                    ]}
                  />
                </span>
                <span className="unit-tag">{degradedImpactPct}%</span>
              </div>
              <input
                type="range"
                min={5}
                max={95}
                step={5}
                value={degradedImpactPct}
                onChange={(e) => setDegradedImpactPct(Number(e.target.value))}
              />
              <div className={`confidence-inline confidence-${degConf.level}`}>
                <span className="confidence-dot" />
                <span>Trafność estymacji degradacji: {degConf.range}</span>
              </div>
            </div>
          );
        })()}

        <div className="resilience-box">
          <div className="prop-field-label">
            <span className="label-with-help">
              <span>Sprawne mechanizmy odporności (HA / DR)</span>
              <ModelHelpPopover
                title="Sprawne mechanizmy odporności (HA / DR)"
                confidence={{
                  level: haWorks && failoverWorks && replicationWorks ? 'medium' : 'high',
                  badgeText:
                    haWorks && failoverWorks && replicationWorks
                      ? 'Pełna sprawność DR · trafność ~65-80%'
                      : 'Scenariusz stresu DR · trafność ~78-88%',
                }}
                summary="Każdy mechanizm ciągłości działania można niezależnie wyłączyć, aby sprawdzić scenariusz częściowego lub całkowitego zawiedzenia planu DR (np. klaster HA działa, ale promocja repliki bazy zawiodła)."
                modelMechanics={[
                  'HA (Active-Active): wieloreplikowe instancje na sprawnym hoście (narzut przełączenia 2%).',
                  'Failover (FAILOVER_TO): przełączenie ruchu na dedykowany węzeł zapasowy (narzut 5%).',
                  'Repliki (REPLICATES_TO): promocja zdrowej repliki danych (narzut 8% + ochrona przed trwałą utratą danych przy zniszczeniu sprzętu).',
                ]}
                accuracyFactors={[
                  'Rozdzielenie tych 3 pól pozwala realistycznie testować pojedyncze punkty zawodności (np. nieprzetestowane przełączanie baz danych przy sprawnym Load Balancerze).',
                ]}
              />
            </span>
          </div>
          <small className="field-hint">
            Odznacz mechanizm, aby zasymulować jego awarię lub brak testów DR.
          </small>

          <div className="check-row-with-help">
            <label className="check-box-row" style={{ flex: 1 }}>
              <input
                type="checkbox"
                checked={haWorks}
                onChange={(e) => setHaWorks(e.target.checked)}
              />
              <span>Wysoka dostępność - HA (klastry Active-Active, repliki aplikacji)</span>
            </label>
            <ModelHelpPopover
              title="Wysoka dostępność (HA / Active-Active)"
              confidence={{
                level: haWorks ? 'high' : 'high',
                badgeText: haWorks
                  ? 'Aktywne HA · narzut rebalansu 2%'
                  : 'Wyłączone HA · 100% propagacja crashy',
              }}
              summary="Dotyczy komponentów uruchomionych w wielu instancjach (replica_count ≥ 2) na sprawnym hoście podczas awarii programowej (Crash) lub degradacji."
              modelMechanics={[
                'Gdy włączone: usługi zależne od komponentu z replica_count ≥ 2 nie ulegają awarii kaskadowej, naliczając jedynie 2% straty przestoju na rebalans ruchu.',
                'HA nie chroni, jeśli padł sam host fizyczny/VM (HOSTED_ON) - do tego potrzebny jest węzeł zapasowy (Failover) na innym hoście.',
              ]}
              accuracyFactors={[
                'Wysoka trafność dla bezstanowych aplikacji (API, proxy) - dla usług stanowych realny rebalans sesji może być dłuższy niż 2%.',
              ]}
            />
          </div>

          <div className="check-row-with-help">
            <label className="check-box-row" style={{ flex: 1 }}>
              <input
                type="checkbox"
                checked={failoverWorks}
                onChange={(e) => setFailoverWorks(e.target.checked)}
              />
              <span>Przełączanie awaryjne - Failover (węzły zapasowe FAILOVER_TO)</span>
            </label>
            <ModelHelpPopover
              title="Failover (relacje FAILOVER_TO)"
              confidence={{
                level: failoverWorks ? 'medium' : 'high',
                badgeText: failoverWorks
                  ? 'Założenie optymistyczne · trafność ~65-80%'
                  : 'Symulacja błędu DR · trafność ~80-90%',
              }}
              summary="Włącza przełączanie ruchu na dedykowany, zdrowy węzeł zapasowy połączony relacją FAILOVER_TO (np. zapasowy firewall, LB, serwer w drugim DC)."
              modelMechanics={[
                'Chroni także przy fizycznym zniszczeniu hosta lub partycji sieciowej, o ile węzeł docelowy FAILOVER_TO pozostał sprawny.',
                'Uratowane usługi naliczają 5% stawki przestoju (krótka przerwa na przełączenie VIP / DNS / BGP).',
              ]}
              accuracyFactors={[
                '~20-30% niećwiczonych procedur failover zawodzi w realnej awarii (błędy DNS, TTL, brak uprawnień) - odznacz tę opcję, aby wycenić scenariusz pesymistyczny.',
              ]}
            />
          </div>

          <div className="check-row-with-help">
            <label className="check-box-row" style={{ flex: 1 }}>
              <input
                type="checkbox"
                checked={replicationWorks}
                onChange={(e) => setReplicationWorks(e.target.checked)}
              />
              <span>Replikacja danych - promocja replik (REPLICATES_TO)</span>
            </label>
            <ModelHelpPopover
              title="Replikacja i promocja replik (REPLICATES_TO)"
              confidence={{
                level: replicationWorks ? 'medium' : 'high',
                badgeText: replicationWorks
                  ? 'Promocja repliki · narzut 8% + ochrona RPO'
                  : 'Brak promocji replik · pełne ryzyko RPO',
              }}
              summary="Decyduje, czy w razie awarii bazy danych lub storage'u uda się wypromować zdrową replikę (relacja REPLICATES_TO) do roli Primary."
              modelMechanics={[
                'Przy awarii Crash / zniszczeniu sprzętu / partycji sieciowej zdrowa replika przejmuje obsługę (narzut 8% na promocję i przepięcie połączeń) oraz chroni przed trwałą utratą danych (lag ≤5 min).',
                'Uwaga: przy Korupcji danych replikacja może przenieść uszkodzenie na replikę - model wymaga wtedy odtworzenia z niezależnego backupu (BACKED_UP_BY).',
              ]}
              accuracyFactors={[
                'Promocja replik bazodanowych w stresie często ujawnia opóźnienia replikacji (replication lag) lub split-brain - wyłączenie tej opcji pozwala sprawdzić odporność samego backupu.',
              ]}
            />
          </div>
        </div>

        <CostModelSelector value={costModel} onChange={setCostModel} />

        <button
          className="btn-primary"
          style={{ width: '100%' }}
          disabled={running || failedIds.length === 0}
          onClick={() => void runSim()}
        >
          <Play size={14} /> {running ? 'Symulowanie...' : 'Symuluj uszkodzenie'}
        </button>
      </aside>

      {/* Right Results Area */}
      <section className="sim-results">
        {err && <div className="inline-error">{err}</div>}

        {!result ? (
          <div className="sim-placeholder">
            <HardDrive size={36} className="text-warn" />
            <h3>Symulator uszkodzeń infrastruktury i ciągłości działania (DR)</h3>
            <p className="muted-text">
              Wybierz jeden lub więcej komponentów po lewej (albo użyj szybkiego scenariusza katastrofy), ustaw rodzaj uszkodzenia oraz czas trwania awarii.
              Silnik uruchomi deterministyczną propagację kaskadową na grafie zależności (host → usługi → procesy biznesowe), zweryfikuje skuteczność HA/Failover oraz backupów (RPO), i wyliczy straty finansowe, kary SLA oraz orientacyjne ryzyko regulacyjne.
            </p>
            {quickDefaultScenario && (
              <button
                type="button"
                className="btn-primary"
                data-testid="failure-quick-sim-btn"
                disabled={running}
                onClick={runQuickDefaultSim}
              >
                <Play size={14} />{' '}
                {running
                  ? 'Symulowanie...'
                  : `Uruchom szybką symulację (${quickDefaultScenario.label})`}
              </button>
            )}
            <details className="panel-card methodology-panel" style={{ textAlign: 'left', width: '100%', maxWidth: 680 }}>
              <summary className="methodology-summary">
                <span className="methodology-summary-title">
                  <BookOpen size={14} />
                  <strong>Jak działa algorytm propagacji awarii na grafie?</strong>
                </span>
              </summary>
              <div className="methodology-body">
                <ul className="methodology-list">
                  <li>
                    <strong>Źródło awarii (USZKODZONY):</strong> Wskazane komponenty (lub cały preset katastrofy) przechodzą w stan bezpośredniej awarii zgodnie z wybranym trybem (Crash, Zniszczenie sprzętu, Korupcja danych, Partycja sieciowa lub Degradacja -50%).
                  </li>
                  <li>
                    <strong>Propagacja po grafie (kaskadowe przeszukiwanie BFS):</strong> Silnik przechodzi wzdłuż skierowanych relacji: awaria hosta zatrzymuje hostowane usługi (<code>HOSTED_ON</code>), a utrata zależności krytycznych (<code>REQUIRES</code>, <code>READS_WRITES</code>, <code>ROUTES_TO</code>, <code>CALLS_API</code>, <code>CONNECTS_TO</code>, <code>AUTHENTICATES_VIA</code>) powoduje awarię kaskadową (<code>KASKADA</code>).
                  </li>
                  <li>
                    <strong>Degradacja i mechanizmy odporności:</strong> Zależności <code>OPTIONAL</code> lub tryb degradacji obniżają wydajność zamiast pełnego zatrzymania (<code>DEGRADACJA</code>). Sprawne klastry HA (<code>replica_count ≥ 2</code>), węzły zapasowe (<code>FAILOVER_TO</code>) oraz repliki (<code>REPLICATES_TO</code>) mogą przerwać kaskadę (<code>HA / FAILOVER</code>) z niewielkim narzutem przełączenia (2–8%).
                  </li>
                  <li>
                    <strong>Wycena strat i RPO:</strong> Dla każdego dotkniętego węzła silnik sumuje straty przestoju, kary SLA, ewentualną wymianę sprzętu (CAPEX), utratę danych wg backupów/RPO (<code>BACKED_UP_BY</code>) oraz orientacyjną ekspozycję regulacyjną (NIS2, DORA, RODO, KSC).
                  </li>
                </ul>
              </div>
            </details>
          </div>
        ) : (
          <>
            {result.cost_model && (
              <div className="active-model-banner">
                <span>
                  Aktywny model wyceny strat: <strong>{result.cost_model.name}</strong>
                </span>
                <code>{result.cost_model.formula_summary}</code>
              </div>
            )}

            {/* Collapsible Failure Graph Propagation Methodology Panel (collapsed by default) */}
            <details className="panel-card methodology-panel" data-testid="failure-methodology-panel">
              <summary className="methodology-summary">
                <span className="methodology-summary-title">
                  <BookOpen size={14} />
                  <strong>Metodologia i algorytm propagacji awarii na grafie</strong>
                  <span className="sec-chip sec-chip-muted">
                    {result.failure_mode_label} · {formatDurationHours(result.duration_hours)}
                  </span>
                </span>
              </summary>
              <div className="methodology-body">
                <p className="methodology-desc">
                  Symulacja wykonuje deterministyczne przeszukiwanie kaskadowe (BFS) na skierowanym grafie zależności Digital Twin. Zaczyna od wybranych komponentów źródłowych i propaguje skutki w górę łańcucha dostaw usług, uwzględniając skonfigurowane mechanizmy odporności (HA, Failover, Replikacja, Backup).
                </p>
                <div className="methodology-grid">
                  <div>
                    <h5>Reguły przejść grafu</h5>
                    <ul className="methodology-list">
                      <li><code>HOSTED_ON</code> — awaria hosta/VM automatycznie zatrzymuje wszystkie komponenty na nim hostowane (HA na tym samym hoście nie chroni).</li>
                      <li><code>REQUIRES</code>, <code>READS_WRITES</code>, <code>ROUTES_TO</code>, <code>CALLS_API</code>, <code>CONNECTS_TO</code>, <code>AUTHENTICATES_VIA</code> — utrata zależności krytycznej propaguje <strong>Awarię kaskadową</strong>.</li>
                      <li><code>OPTIONAL</code> — utrata zależności opcjonalnej obniża stan do <strong>Degradacji</strong> ({degradedImpactPct}% stawki przestoju, bez kar SLA).</li>
                      <li><code>HA (replica_count ≥ 2)</code>, <code>FAILOVER_TO</code>, <code>REPLICATES_TO</code> — przerywają kaskadę (status <strong>HA / Failover</strong>, narzut przełączenia 2–8%), o ile dany mechanizm jest włączony i węzeł zapasowy pozostaje sprawny.</li>
                    </ul>
                  </div>
                  <div>
                    <h5>Co oznaczają sekcje i ograniczenia</h5>
                    <ul className="methodology-list">
                      <li><strong>Karty KPI (klikalne):</strong> otwierają pełny wyciąg pozycji kosztowych (przestój, SLA, CAPEX/odtworzenie, utrata danych RPO, orientacyjne kary regulacyjne).</li>
                      <li><strong>Wykres eskalacji (1h → 72h):</strong> pokazuje jak kumulują się straty wraz z wydłużaniem czasu niedostępności przy tych samych komponentach dotkniętych awarią.</li>
                      <li><strong>Ograniczenia:</strong> to deterministyczny model scenariuszowy (nie symulacja Monte Carlo ani pomiar SLA w czasie rzeczywistym); kary regulacyjne mają charakter orientacyjny, nie są pewnym zobowiązaniem.</li>
                    </ul>
                  </div>
                </div>
              </div>
            </details>
            {/* KPIs (clickable -> bank-statement modal) */}
            <div className="kpi-grid">
              <button
                type="button"
                className="kpi-card kpi-crit kpi-clickable"
                onClick={() =>
                  setLedgerModal({
                    open: true,
                    filter: 'all',
                    title: 'Wyciąg strat finansowych - symulacja uszkodzenia',
                  })
                }
                title="Kliknij, aby zobaczyć pełny wyciąg pozycji kosztowych"
              >
                <span className="kpi-head-row">
                  Łączna strata finansowa ({formatDurationHours(result.duration_hours)}) <Receipt size={12} />
                </span>
                <strong className="text-crit">{formatPln(result.financial_impact.total_expected_loss_pln)}</strong>
                <small>
                  Kliknij po wyciąg ({result.cost_ledger.length} poz.) · Max:{' '}
                  {formatPln(result.financial_impact.total_worst_case_loss_pln)}
                </small>
              </button>
              <button
                type="button"
                className="kpi-card kpi-clickable"
                onClick={() =>
                  setLedgerModal({
                    open: true,
                    filter: 'downtime_sla',
                    title: 'Wyciąg kosztów przestoju i kar umownych SLA',
                  })
                }
                title="Kliknij, aby zobaczyć szczegółowe naliczenia za przestój i SLA"
              >
                <span className="kpi-head-row">
                  Przestój i kary umowne SLA <Receipt size={12} />
                </span>
                <strong className="text-warn">
                  {formatPln(result.financial_impact.downtime_loss_pln + result.financial_impact.sla_penalty_pln)}
                </strong>
                <small>
                  Odtworzenie/CAPEX: {formatPln(result.financial_impact.replacement_cost_pln)} · kliknij po szczegóły
                </small>
              </button>
              <div className="kpi-card">
                <span className="label-with-help">
                  <span>Zasięg awarii</span>
                  <ModelHelpPopover
                    title="Zasięg awarii (Blast Radius)"
                    summary="Łączna liczba komponentów dotkniętych awarią w grafie zależności: suma bezpośrednich źródeł awarii oraz usług zatrzymanych kaskadowo."
                    modelMechanics={[
                      'Niedostępni = Uszkodzone źródłowo + Awaria kaskadowa (100% przestoju).',
                      'Degradacja = komponenty działające z ograniczoną wydajnością (np. zależność OPTIONAL).',
                      'HA uratowało = komponenty, dla których zadziałał klaster HA, Failover (FAILOVER_TO) lub promocja repliki (REPLICATES_TO).',
                    ]}
                  />
                </span>
                <strong>
                  {result.summary.direct_failed_count + result.summary.cascade_failed_count} niedostępnych
                </strong>
                <small>
                  Kaskada: {result.summary.cascade_failed_count} · Degradacja: {result.summary.degraded_count} ·{' '}
                  <span className="text-ok">HA uratowało: {result.summary.protected_failover_count}</span>
                </small>
              </div>
              <button
                type="button"
                className="kpi-card kpi-clickable"
                onClick={() =>
                  setLedgerModal({
                    open: true,
                    filter: result.financial_impact.legal_penalty_expected_pln > 0 ? 'legal' : 'data_loss',
                    title: 'Wyciąg utraty danych (RPO) i potencjalnych kar prawnych',
                  })
                }
                title="Kliknij, aby zobaczyć wyliczenie utraty danych i kar regulacyjnych"
              >
                <span className="kpi-head-row">
                  Utrata danych i kary prawne <Receipt size={12} />
                </span>
                <strong className={result.summary.permanent_data_loss ? 'text-crit' : 'text-warn'}>
                  {formatPln(result.financial_impact.data_loss_cost_pln + result.financial_impact.legal_penalty_expected_pln)}
                </strong>
                <small>
                  {result.summary.permanent_data_loss
                    ? `TRWAŁA UTRATA (${formatInt(result.summary.lost_records_total)} rek.) · kliknij`
                    : `RPO: ${formatInt(result.summary.lost_records_total)} rek. · Kary: ${formatPln(
                        result.financial_impact.legal_penalty_expected_pln
                      )} · kliknij`}
                </small>
              </button>
            </div>

            {/* Graph Visualization */}
            <SimulationGraphPreview
              model={model}
              types={types}
              overlays={graphOverlays}
              highlightEdgeIds={highlightEdges}
              highlightEdgeColor="var(--orange)"
              onNodeClick={onFocusComponent}
              legend={[
                { tone: 'crit', label: 'Bezpośrednie uszkodzenie' },
                { tone: 'breach', label: 'Awaria kaskadowa' },
                { tone: 'warn', label: 'Degradacja' },
                { tone: 'ok', label: 'Uratowane przez HA/Failover' },
                { tone: 'dim', label: 'Sprawne' },
              ]}
            />

            {/* Timeline Escalation & Legal Penalties */}
            <div className="two-col-grid">
              <div className="panel-card">
                <h3 className="label-with-help">
                  <span>
                    Eskalacja strat w czasie przestoju (
                    {result.timeline.length > 0
                      ? `${formatDurationHours(result.timeline[0].hours)} → ${formatDurationHours(
                          result.timeline[result.timeline.length - 1].hours
                        )}`
                      : '1 h → 72 h'}
                    )
                  </span>
                  <ModelHelpPopover
                    title="Eskalacja strat w czasie przestoju"
                    summary="Pokazuje, jak rośnie łączna szacowana strata finansowa w zależności od czasu trwania awarii — wyróżniony pasek odpowiada wybranemu czasowi trwania po lewej."
                    modelMechanics={[
                      'Koszty przestoju i kar SLA rosną proporcjonalnie do liczby godzin niedostępności.',
                      'Koszty jednorazowe (CAPEX wymiany sprzętu, utrata danych RPO) pojawiają się już od pierwszej godziny.',
                    ]}
                  />
                </h3>
                <div className="timeline-bars">
                  {result.timeline.map((pt) => {
                    const pct = Math.max(4, Math.round((pt.total_loss_pln / maxTimelineLoss) * 100));
                    const isSelected = Math.abs(pt.hours - result.duration_hours) < 0.05;
                    return (
                      <div key={pt.hours} className={`timeline-row${isSelected ? ' timeline-row-active' : ''}`}>
                        <span className="timeline-hr">{formatDurationHours(pt.hours)}</span>
                        <div className="timeline-track">
                          <div className="timeline-fill" style={{ width: `${pct}%` }} />
                        </div>
                        <strong className="timeline-val">{formatPln(pt.total_loss_pln)}</strong>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="panel-card">
                <h3 className="label-with-help">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <Scale size={14} /> Ryzyko kar regulacyjnych (ciągłość działania / Art. 32 RODO)
                  </span>
                  <ModelHelpPopover
                    title="Orientacyjne ryzyko kar regulacyjnych"
                    summary="Szacuje potencjalną ekspozycję regulacyjną (NIS2, DORA, RODO, KSC) wyłącznie na podstawie reżimów przypisanych do dotkniętych komponentów."
                    modelMechanics={[
                      'Wartości mają charakter orientacyjny i NIE stanowią automatycznego ani pewnego zobowiązania finansowego.',
                      'Pułap maks. odzwierciedla ustawowe limity kar dla danego reżimu prawnego.',
                    ]}
                  />
                </h3>
                {result.legal_penalties.regimes.length === 0 ? (
                  <p className="muted-text">
                    Brak dotkniętych komponentów z aktywnym reżimem regulacyjnym (NIS2, DORA, RODO, KSC).
                  </p>
                ) : (
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Reżim</th>
                        <th>Szac. kara</th>
                        <th>Pułap maks.</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.legal_penalties.regimes.map((r) => (
                        <tr key={r.regime}>
                          <td>
                            <strong>{r.name}</strong>
                            <div>
                              <small className="muted-text">{r.rationale}</small>
                            </div>
                          </td>
                          <td className="text-warn">
                            <strong>{formatPln(r.expected_penalty_pln)}</strong>
                          </td>
                          <td className="text-crit">{formatPln(r.max_penalty_pln)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>

            {/* Affected Components Table */}
            <div className="panel-card">
              <h3 className="label-with-help">
                <span>Dotknięte komponenty i procesy biznesowe ({result.affected_components.length})</span>
                <ModelHelpPopover
                  title="Tabela dotkniętych komponentów"
                  summary="Szczegółowa lista wszystkich węzłów objętych propagacją awarii wraz z jej przyczyną w grafie, stanem backupu/RPO oraz rozbiciem kosztów."
                  modelMechanics={[
                    'Kliknięcie nazwy komponentu przenosi bezpośrednio do niego w Edytorze architektury.',
                    'Kolumna „Przyczyna / Kaskada” wyjaśnia, która relacja grafu (np. HOSTED_ON, REQUIRES) przeniosła awarię lub który mechanizm HA/Failover ją zatrzymał.',
                  ]}
                />
              </h3>
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Komponent</th>
                      <th>Status</th>
                      <th>Przyczyna / Kaskada</th>
                      <th>Stan backupu / RPO</th>
                      <th>Przestój + SLA</th>
                      <th>Odtworzenie + Dane</th>
                      <th>Strata łącznie</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.affected_components.map((c) => {
                      const st = STATUS_LABELS[c.status] ?? STATUS_LABELS.healthy;
                      return (
                        <tr key={c.component_id}>
                          <td>
                            <button className="link-btn" onClick={() => onFocusComponent(c.component_id)}>
                              {c.component_name}
                            </button>
                            <div>
                              <small className="muted-text">{c.category}</small>
                            </div>
                          </td>
                          <td>
                            <span className={st.cls}>{st.label}</span>
                          </td>
                          <td>
                            <small>{c.reason}</small>
                          </td>
                          <td>
                            <small className={c.backup_status.includes('BRAK') ? 'text-crit' : 'muted-text'}>
                              {c.backup_status}
                            </small>
                          </td>
                          <td>{formatPln(c.downtime_loss_pln + c.sla_penalty_pln)}</td>
                          <td>{formatPln(c.replacement_cost_pln + c.data_loss_cost_pln)}</td>
                          <td>
                            <strong className={c.total_loss_pln > 0 ? 'text-crit' : ''}>
                              {formatPln(c.total_loss_pln)}
                            </strong>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Recommendations */}
            {result.recommendations.length > 0 && (
              <div className="panel-card">
                <h3>Rekomendacje poprawy odporności (HA / DR / Backup)</h3>
                <div className="issues-list">
                  {result.recommendations.map((rec, i) => (
                    <div
                      key={i}
                      className={`issue-item sev-${rec.priority === 'CRITICAL' ? 'error' : 'warning'}`}
                    >
                      {rec.priority === 'CRITICAL' ? <AlertTriangle size={15} /> : <ShieldCheck size={15} />}
                      <div>
                        <div className="issue-code">
                          {rec.priority} · {rec.component_name}
                        </div>
                        <strong>{rec.title}</strong>
                        <p>{rec.detail}</p>
                      </div>
                      <button className="btn-xs" onClick={() => onFocusComponent(rec.component_id)}>
                        Edytuj w modelu
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </>
        )}
      </section>

      {result && (
        <CostLedgerModal
          open={ledgerModal.open}
          title={ledgerModal.title}
          scopeKind="failure"
          subtitle={`${result.failure_mode_label} · czas trwania ${formatDurationHours(result.duration_hours)} · HA: ${(result.ha_works ?? result.failover_works) ? 'tak' : 'nie'} · Failover: ${result.failover_works ? 'tak' : 'nie'} · Repliki: ${(result.replication_works ?? result.failover_works) ? 'tak' : 'nie'}`}
          initialFilter={ledgerModal.filter}
          entries={result.cost_ledger ?? []}
          totalExpectedPln={result.financial_impact.total_expected_loss_pln}
          totalWorstCasePln={result.financial_impact.total_worst_case_loss_pln}
          legalPenalties={result.legal_penalties}
          onClose={() => setLedgerModal((prev) => ({ ...prev, open: false }))}
          onFocusComponent={onFocusComponent}
        />
      )}
    </div>
  );
}
