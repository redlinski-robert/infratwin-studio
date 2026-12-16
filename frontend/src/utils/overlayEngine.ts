/**
 * VIEW-MS-C1 (INFRA-163, INFRA-164, INFRA-165, INFRA-166):
 * Pure, deterministic, side-effect-free Built-in Analytical Overlay Evaluators for the main canvas.
 *
 * Strict Invariants:
 * - ZERO domain mutation (never modifies InfraModel or twin.revision)
 * - ZERO simulation/propagation logic in frontend (purely presents cached backend results)
 * - Missing / unmeasured values ALWAYS render explicit `Unknown` (NEVER coerced to 0 or green OK)
 * - Planned models (INFRA-113, INFRA-115) render explicit `planned_unavailable` status with zero fake metrics
 * - FinOps Cost Overlay deduplicates components by durable `component_uid` (no double counting) and distinguishes 0 PLN vs Unknown
 * - Every critical/warning state carries an explicit text/icon tag in addition to color (WCAG)
 * - Edge animations respect `reducedMotion` and auto-disable on large graphs (> 250 components)
 */
import type {
  AnalysisReport,
  AttackSimulationResult,
  BuiltinOverlaysRegistryResponse,
  ComponentNode,
  ComponentTypeDef,
  EdgeOverlayEvaluation,
  FailureSimulationResult,
  ImpactResult,
  ModelVulnerabilityMatchResponse,
  NodeOverlayEvaluation,
  OverlayDataOrigin,
  OverlayEvaluationResult,
  OverlaySeverity,
  OverlaySummaryMetric,
  RelationshipEdge,
  ThreatAssessmentDetail,
} from '../types/infratwin';
import { getBuiltinOverlayDef } from './builtinOverlays';
import { formatCvss } from './format';

export interface OverlayEvalContext {
  components: ComponentNode[];
  /** Optional full-model components (including internal child resources) for FinOps parity with backend. */
  allComponents?: ComponentNode[];
  relationships: RelationshipEdge[];
  typeMap: Map<string, ComponentTypeDef>;
  registry?: BuiltinOverlaysRegistryResponse | null;
  analysisReport?: AnalysisReport | null;
  vulnMatch?: ModelVulnerabilityMatchResponse | null;
  securityAssessment?: ThreatAssessmentDetail | null;
  attackResult?: AttackSimulationResult | null;
  selectedAttackPathId?: string | null;
  failureResult?: FailureSimulationResult | null;
  baselineAttackResult?: AttackSimulationResult | null;
  baselineFailureResult?: FailureSimulationResult | null;
  activeImpact?: ImpactResult | null;
  providerUtil?: Map<string, { cpu?: number | null; ram?: number | null }>;
  reducedMotion?: boolean;
}

const LARGE_GRAPH_ANIMATION_CUTOFF = 250;

const SENSITIVE_CATEGORIES = new Set(['Database', 'Storage', 'Cache', 'Security', 'Identity & IAM', 'Business']);
const NETWORK_OR_APP_CATEGORIES = new Set(['Network', 'Application', 'Platform', 'Messaging', 'Security']);

const SEVERITY_COLORS: Record<OverlaySeverity, { border: string; tint: string }> = {
  ok: { border: '#22c55e', tint: 'rgba(34, 197, 94, 0.08)' },
  info: { border: '#38bdf8', tint: 'rgba(56, 189, 248, 0.09)' },
  warn: { border: '#f59e0b', tint: 'rgba(245, 158, 11, 0.10)' },
  high: { border: '#f97316', tint: 'rgba(249, 115, 22, 0.12)' },
  crit: { border: '#ef4444', tint: 'rgba(239, 68, 68, 0.14)' },
  unknown: { border: '#64748b', tint: 'rgba(100, 116, 139, 0.10)' },
  planned: { border: '#64748b', tint: 'rgba(100, 116, 139, 0.08)' },
  improved: { border: '#10b981', tint: 'rgba(16, 185, 129, 0.13)' },
  regressed: { border: '#ef4444', tint: 'rgba(239, 68, 68, 0.14)' },
};

function makeNodeEval(
  severity: OverlaySeverity,
  badgeIconTag: string,
  badgeText: string,
  dataOrigin: OverlayDataOrigin,
  tooltip: string,
  extra?: { secondaryLabel?: string; missingFields?: string[]; isUnknown?: boolean }
): NodeOverlayEvaluation {
  const palette = SEVERITY_COLORS[severity];
  return {
    severity,
    borderColor: palette.border,
    bgTint: palette.tint,
    badgeIconTag,
    badgeText,
    secondaryLabel: extra?.secondaryLabel,
    dataOrigin,
    tooltip,
    missingFields: extra?.missingFields,
    isUnknown: extra?.isUnknown ?? (severity === 'unknown' || severity === 'planned'),
  };
}

function asFiniteNumber(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

function asNonEmptyString(v: unknown): string | null {
  return typeof v === 'string' && v.trim().length > 0 ? v.trim() : null;
}

function formatPlnCompact(amount: number): string {
  return `${Math.round(amount).toLocaleString('pl-PL')} zl`;
}

export function getMissingDataQualityFields(comp: ComponentNode, category: string | undefined): string[] {
  const props = comp.properties || {};
  const missing: string[] = [];
  if (asFiniteNumber(props.monthly_cost_pln) === null) {
    missing.push('monthly_cost_pln');
  }
  if (!asNonEmptyString(props.network_zone) && category && (SENSITIVE_CATEGORIES.has(category) || NETWORK_OR_APP_CATEGORIES.has(category))) {
    missing.push('network_zone');
  }
  if (!asNonEmptyString(props.version) && category && category !== 'Business' && category !== 'Basic') {
    missing.push('version');
  }
  if ((category === 'Database' || category === 'Storage') && typeof props.backup_enabled !== 'boolean') {
    missing.push('backup_enabled');
  }
  if ((category === 'Database' || category === 'Storage') && typeof props.encryption_at_rest !== 'boolean') {
    missing.push('encryption_at_rest');
  }
  if ((category === 'Network' || category === 'Application' || category === 'Database') && typeof props.tls_enabled !== 'boolean') {
    missing.push('tls_enabled');
  }
  return missing;
}

function severityRankForAttack(compId: string, res: AttackSimulationResult): number {
  const ov = res.graph_overlay;
  if (ov.data_breach_ids.includes(compId)) return 4;
  if (ov.compromised_ids.includes(compId) || ov.breached_entry_ids.includes(compId)) return 3;
  if (ov.disrupted_ids?.includes(compId)) return 2;
  if (ov.blocked_entry_ids.includes(compId) || ov.defended_ids.includes(compId)) return 1;
  return 0;
}

function severityRankForFailure(compId: string, res: FailureSimulationResult): number {
  const ov = res.graph_overlay;
  if (ov.failed_direct_ids.includes(compId)) return 4;
  if (ov.failed_cascade_ids.includes(compId)) return 3;
  if (ov.degraded_ids.includes(compId)) return 2;
  if (ov.protected_ids.includes(compId)) return 1;
  return 0;
}

export function evaluateBuiltinOverlay(
  overlayKey: string,
  ctx: OverlayEvalContext
): OverlayEvaluationResult | null {
  const overlay = getBuiltinOverlayDef(overlayKey, ctx.registry);
  if (!overlay) return null;

  const nodes = new Map<string, NodeOverlayEvaluation>();
  const edges = new Map<string, EdgeOverlayEvaluation>();
  const allowAnimation = !ctx.reducedMotion && ctx.components.length <= LARGE_GRAPH_ANIMATION_CUTOFF;
  let unknownCount = 0;

  // Planned future-model overlays (INFRA-113, INFRA-115): NEVER fabricate values or zeros
  if (overlay.availability_status === 'planned_model') {
    for (const c of ctx.components) {
      unknownCount += 1;
      nodes.set(
        c.id,
        makeNodeEval(
          'planned',
          'PLAN',
          'Planowane',
          'unknown',
          overlay.planned_requirement ?? 'Wymaga planowanego modelu obliczeniowego.',
          { isUnknown: true }
        )
      );
    }
    return {
      overlay,
      status: 'planned_unavailable',
      statusMessage: overlay.planned_requirement ?? 'Wymaga planowanego modelu (niedostepne).',
      summaryMetrics: [
        { label: 'Status', value: 'Planowane', tone: 'muted' },
        { label: 'Komponentow', value: String(ctx.components.length), tone: 'muted' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  // ================= 1. SECURITY OVERLAYS (INFRA-163) =================
  if (overlayKey === 'sec_vulnerabilities') {
    if (!ctx.vulnMatch) {
      for (const c of ctx.components) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Brak skanu', 'unknown', 'Brak dopasowania CVE z backendu.'));
      }
      return {
        overlay,
        status: 'missing_data',
        statusMessage: 'Brak wynikow dopasowania podatnosci CVE dla tego wariantu.',
        summaryMetrics: [{ label: 'Nieznane', value: String(unknownCount), tone: 'muted' }],
        nodes,
        edges,
        unknownCount,
      };
    }
    const byId = new Map(ctx.vulnMatch.components.map((c) => [c.component_id, c]));
    let vulnComps = 0;
    let totalCves = 0;
    for (const c of ctx.components) {
      const m = byId.get(c.id);
      if (!m) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Nieznane', 'unknown', 'Komponent nie byl objety skanem CVE.'));
        continue;
      }
      const propCves = m.propagated_from_children?.cve_count ?? 0;
      const total = m.vulnerability_count + propCves;
      totalCves += total;
      const sevs = new Set(m.vulnerabilities.map((v) => v.severity));
      if (m.propagated_from_children?.cve_max_severity) sevs.add(m.propagated_from_children.cve_max_severity);
      const hasKev = m.vulnerabilities.some((v) => v.cisa_kev);
      if (total > 0) vulnComps += 1;
      const sev: OverlaySeverity =
        sevs.has('CRITICAL') || hasKev ? 'crit' : sevs.has('HIGH') ? 'high' : total > 0 ? 'warn' : 'ok';
      const tag =
        sev === 'crit'
          ? hasKev
            ? 'KEV'
            : 'CRIT'
          : sev === 'high'
            ? 'HIGH'
            : sev === 'warn'
              ? sevs.size > 0 && sevs.has('UNKNOWN') && !sevs.has('MEDIUM') && !sevs.has('LOW')
                ? 'UNK'
                : 'MED'
              : 'OK';
      const label = total > 0 ? `${total} CVE` : '0 CVE';
      const hasCvss = typeof m.max_cvss === 'number' && Number.isFinite(m.max_cvss);
      const maxCvssText = hasCvss ? `max CVSS ${formatCvss(m.max_cvss)}` : 'brak oceny CVSS';
      const secondaryLabel =
        total > 0 ? (hasCvss ? `CVSS ${formatCvss(m.max_cvss)}` : 'CVSS N/A') : undefined;
      nodes.set(
        c.id,
        makeNodeEval(
          sev,
          tag,
          label,
          'calculated',
          `${c.name}: ${m.vulnerability_count} bezposrednich CVE, ${propCves} propagowanych, ${maxCvssText}.`,
          { secondaryLabel, isUnknown: false }
        )
      );
    }
    return {
      overlay,
      status: 'active',
      statusMessage: 'Realne dopasowania CVE z bazy podatnosci (NVD/OSV/KEV).',
      summaryMetrics: [
        { label: 'Podatne komp.', value: String(vulnComps), tone: vulnComps > 0 ? 'crit' : 'ok' },
        { label: 'Lacznie CVE', value: String(totalCves), tone: totalCves > 0 ? 'warn' : 'ok' },
        { label: 'Unknown', value: String(unknownCount), tone: 'muted' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  if (overlayKey === 'sec_misconfigurations') {
    if (!ctx.vulnMatch) {
      for (const c of ctx.components) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Brak skanu', 'unknown', 'Brak wynikow skanera bledow konfiguracji.'));
      }
      return {
        overlay,
        status: 'missing_data',
        statusMessage: 'Brak danych ze skanera bledow konfiguracji.',
        summaryMetrics: [{ label: 'Nieznane', value: String(unknownCount), tone: 'muted' }],
        nodes,
        edges,
        unknownCount,
      };
    }
    const misByCid = new Map<string, typeof ctx.vulnMatch.misconfigurations>();
    for (const m of ctx.vulnMatch.misconfigurations) {
      const list = misByCid.get(m.component_id) ?? [];
      list.push(m);
      misByCid.set(m.component_id, list);
    }
    let affected = 0;
    for (const c of ctx.components) {
      const list = misByCid.get(c.id) ?? [];
      const count = list.length;
      if (count > 0) affected += 1;
      const sevs = new Set(list.map((x) => x.severity));
      const sev: OverlaySeverity = sevs.has('CRITICAL') ? 'crit' : sevs.has('HIGH') || count >= 2 ? 'high' : count > 0 ? 'warn' : 'ok';
      const tag = sev === 'crit' ? 'CRIT' : sev === 'high' ? 'HIGH' : sev === 'warn' ? 'WARN' : 'OK';
      nodes.set(
        c.id,
        makeNodeEval(
          sev,
          tag,
          count > 0 ? `${count} misconf` : 'Brak bledow',
          'calculated',
          count > 0 ? `${c.name}: ${list.map((x) => x.code).join(', ')}` : `${c.name}: brak wykrytych bledow konfiguracji.`,
          { isUnknown: false }
        )
      );
    }
    return {
      overlay,
      status: 'active',
      statusMessage: 'Aktywne bledy konfiguracji CIS/OWASP z backendu.',
      summaryMetrics: [
        { label: 'Komp. z bledami', value: String(affected), tone: affected > 0 ? 'crit' : 'ok' },
        { label: 'Lacznie bledow', value: String(ctx.vulnMatch.misconfigurations.length), tone: affected > 0 ? 'warn' : 'ok' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  if (overlayKey === 'sec_threats') {
    if (!ctx.securityAssessment) {
      for (const c of ctx.components) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Brak oceny', 'unknown', 'Uruchom ocene Threat Modeling w Security Center.'));
      }
      return {
        overlay,
        status: 'missing_data',
        statusMessage: 'Brak oceny Threat Modeling dla tej rewizji. Otworz zakladke Security Center i uruchom ocene.',
        summaryMetrics: [{ label: 'Status', value: 'Brak oceny', tone: 'muted' }],
        nodes,
        edges,
        unknownCount,
      };
    }
    const findingsByCid = new Map<string, typeof ctx.securityAssessment.findings>();
    for (const f of ctx.securityAssessment.findings) {
      const targets = new Set<string>(f.affected_component_ids);
      if (f.target_component_id) targets.add(f.target_component_id);
      for (const cid of targets) {
        const list = findingsByCid.get(cid) ?? [];
        list.push(f);
        findingsByCid.set(cid, list);
      }
    }
    let confirmedTotal = 0;
    let verifyTotal = 0;
    for (const c of ctx.components) {
      const fs = (findingsByCid.get(c.id) ?? []).filter((f) => f.status !== 'mitigated' && f.status !== 'accepted_risk');
      const confirmed = fs.filter((f) => f.status === 'confirmed');
      const verify = fs.filter((f) => f.status === 'needs_verification');
      confirmedTotal += confirmed.length;
      verifyTotal += verify.length;
      const sev: OverlaySeverity =
        confirmed.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH')
          ? 'crit'
          : verify.length > 0 || confirmed.length > 0
            ? 'warn'
            : fs.length > 0
              ? 'info'
              : 'ok';
      const tag = sev === 'crit' ? 'CRIT' : sev === 'warn' ? 'VERIFY' : sev === 'info' ? 'INFO' : 'OK';
      nodes.set(
        c.id,
        makeNodeEval(
          sev,
          tag,
          fs.length > 0 ? `${fs.length} zagroz.` : 'Brak aktywnych',
          'calculated',
          `${c.name}: potwierdzone=${confirmed.length}, do weryfikacji=${verify.length}, lacznie aktywnych=${fs.length}.`,
          { isUnknown: false }
        )
      );
    }
    return {
      overlay,
      status: 'active',
      statusMessage: `Ocena Security Center (rev. ${ctx.securityAssessment.assessment.model_revision}).`,
      summaryMetrics: [
        { label: 'Potwierdzone', value: String(confirmedTotal), tone: confirmedTotal > 0 ? 'crit' : 'ok' },
        { label: 'Do weryfikacji', value: String(verifyTotal), tone: verifyTotal > 0 ? 'warn' : 'ok' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  if (overlayKey === 'sec_controls') {
    if (!ctx.securityAssessment) {
      for (const c of ctx.components) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Brak oceny', 'unknown', 'Uruchom ocene w Security Center, aby zobaczyc kontrole.'));
      }
      return {
        overlay,
        status: 'missing_data',
        statusMessage: 'Wymaga zaladowanej oceny z Security Center (rejestr kontroli K001).',
        summaryMetrics: [{ label: 'Status', value: 'Brak oceny', tone: 'muted' }],
        nodes,
        edges,
        unknownCount,
      };
    }
    const ctrlByCid = new Map<string, typeof ctx.securityAssessment.controls>();
    for (const ctrl of ctx.securityAssessment.controls) {
      if (!ctrl.target_id) continue;
      const list = ctrlByCid.get(ctrl.target_id) ?? [];
      list.push(ctrl);
      ctrlByCid.set(ctrl.target_id, list);
    }
    let implementedComps = 0;
    let gapComps = 0;
    for (const c of ctx.components) {
      const list = ctrlByCid.get(c.id) ?? [];
      if (list.length === 0) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Brak kontroli', 'unknown', `${c.name}: brak powiazanych kontroli w ocenie.`));
        continue;
      }
      const impl = list.filter((x) => x.status === 'implemented');
      const partial = list.filter((x) => x.status === 'partial' || x.status === 'planned');
      const avgEff = impl.length > 0 ? Math.round((impl.reduce((s, x) => s + (x.effectiveness || 0), 0) / impl.length) * 100) : 0;
      const sev: OverlaySeverity = impl.length === list.length ? 'ok' : impl.length > 0 || partial.length > 0 ? 'warn' : 'crit';
      if (sev === 'ok') implementedComps += 1;
      if (sev === 'crit') gapComps += 1;
      const tag = sev === 'ok' ? 'CTRL' : sev === 'warn' ? 'PART' : 'GAP';
      nodes.set(
        c.id,
        makeNodeEval(
          sev,
          tag,
          `${impl.length}/${list.length} (${avgEff}%)`,
          'calculated',
          `${c.name}: wdrozone ${impl.length}/${list.length}, srednia skutecznosc ${avgEff}%.`,
          { isUnknown: false }
        )
      );
    }
    return {
      overlay,
      status: 'active',
      statusMessage: 'Pokrycie kontrolami bezpieczenstwa z Security Center.',
      summaryMetrics: [
        { label: 'Pelne pokrycie', value: String(implementedComps), tone: 'ok' },
        { label: 'Luki kontroli', value: String(gapComps), tone: gapComps > 0 ? 'crit' : 'ok' },
        { label: 'Unknown', value: String(unknownCount), tone: 'muted' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  if (overlayKey === 'sec_trust_boundaries') {
    const boundaryByCid = new Map<string, string>();
    if (ctx.securityAssessment) {
      for (const b of ctx.securityAssessment.boundaries) {
        for (const cid of b.member_component_ids) {
          boundaryByCid.set(cid, b.zone_key || b.name);
        }
      }
    }
    const zoneByCid = new Map<string, string>();
    let dmzCount = 0;
    let crossBoundaryEdges = 0;
    for (const c of ctx.components) {
      const explicitZone = asNonEmptyString(c.properties?.network_zone) ?? boundaryByCid.get(c.id) ?? null;
      const exposed = c.properties?.exposed_public === true;
      const zone = explicitZone ?? (exposed ? 'public_dmz' : null);
      if (!zone) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Strefa nieznana', 'unknown', `${c.name}: brak pola network_zone.`));
        continue;
      }
      zoneByCid.set(c.id, zone);
      const zLow = zone.toLowerCase();
      const isPublic = exposed || zLow.includes('public') || zLow.includes('dmz') || zLow.includes('internet');
      const isRestricted = zLow.includes('restricted') || zLow.includes('pci') || zLow.includes('vault') || zLow.includes('mgmt');
      if (isPublic) dmzCount += 1;
      const sev: OverlaySeverity = isPublic ? 'crit' : isRestricted ? 'high' : 'info';
      const tag = isPublic ? 'DMZ' : isRestricted ? 'RESTR' : 'INT';
      nodes.set(
        c.id,
        makeNodeEval(sev, tag, zone, explicitZone ? 'declared' : 'calculated', `${c.name}: strefa bezpieczenstwa '${zone}'.`, {
          isUnknown: false,
        })
      );
    }
    for (const e of ctx.relationships) {
      const zs = zoneByCid.get(e.source);
      const zt = zoneByCid.get(e.target);
      if (zs && zt && zs !== zt) {
        crossBoundaryEdges += 1;
        edges.set(e.id, {
          stroke: '#f59e0b',
          strokeWidth: 2.6,
          strokeDasharray: '6 3',
          label: `XBOUND (${zs} -> ${zt})`,
          animated: false,
        });
      }
    }
    return {
      overlay,
      status: 'active',
      statusMessage: 'Strefy sieciowe i relacje przekraczajace granice zaufania.',
      summaryMetrics: [
        { label: 'Public/DMZ', value: String(dmzCount), tone: dmzCount > 0 ? 'crit' : 'ok' },
        { label: 'Przekroczenia granic', value: String(crossBoundaryEdges), tone: crossBoundaryEdges > 0 ? 'warn' : 'ok' },
        { label: 'Unknown', value: String(unknownCount), tone: 'muted' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  if (overlayKey === 'sec_sensitive_data') {
    let exposedSensitive = 0;
    let protectedSensitive = 0;
    for (const c of ctx.components) {
      const p = c.properties || {};
      const cls = asNonEmptyString(p.data_classification);
      const piiCount = asFiniteNumber(p.pii_records) ?? asFiniteNumber(p.estimated_records);
      if (!cls && piiCount === null) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Klasyf. nieznana', 'unknown', `${c.name}: brak pola data_classification.`));
        continue;
      }
      const clsLow = (cls ?? '').toLowerCase();
      const isSensitive =
        (piiCount !== null && piiCount > 0) ||
        clsLow.includes('pii') ||
        clsLow.includes('pci') ||
        clsLow.includes('restricted') ||
        clsLow.includes('confidential') ||
        clsLow.includes('secret') ||
        clsLow.includes('health');
      const unencrypted = p.encryption_at_rest === false || p.tls_enabled === false;
      const exposed = p.exposed_public === true;
      if (isSensitive && (unencrypted || exposed)) {
        exposedSensitive += 1;
        nodes.set(
          c.id,
          makeNodeEval(
            'crit',
            'EXP',
            cls ?? 'PII/Wrazliwe',
            'declared',
            `${c.name}: dane wrazliwe (${cls ?? 'PII'}) przy ${exposed ? 'publicznej ekspozycji' : 'braku szyfrowania'}.`,
            { isUnknown: false }
          )
        );
      } else if (isSensitive) {
        protectedSensitive += 1;
        nodes.set(
          c.id,
          makeNodeEval('warn', 'SENS', cls ?? 'Poufne', 'declared', `${c.name}: dane wrazliwe (${cls ?? 'PII'}), chronione.`, {
            isUnknown: false,
          })
        );
      } else {
        nodes.set(
          c.id,
          makeNodeEval('ok', 'LOW', cls ?? 'Publiczne', 'declared', `${c.name}: klasyfikacja danych '${cls ?? 'low'}'.`, {
            isUnknown: false,
          })
        );
      }
    }
    return {
      overlay,
      status: 'active',
      statusMessage: 'Klasyfikacja danych wrazliwych i ryzyko niezaszyfrowanej ekspozycji.',
      summaryMetrics: [
        { label: 'Narazone', value: String(exposedSensitive), tone: exposedSensitive > 0 ? 'crit' : 'ok' },
        { label: 'Chronione wrazliwe', value: String(protectedSensitive), tone: 'warn' },
        { label: 'Unknown', value: String(unknownCount), tone: 'muted' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  // ================= 2. AVAILABILITY, RESILIENCE & PERFORMANCE (INFRA-164) =================
  if (overlayKey === 'avail_service') {
    const failByCid = new Map((ctx.failureResult?.affected_components ?? []).map((a) => [a.component_id, a]));
    let downCount = 0;
    for (const c of ctx.components) {
      const f = failByCid.get(c.id);
      const sla = asFiniteNumber(c.properties?.sla_target_pct);
      const ha = c.properties?.ha_enabled === true || (asFiniteNumber(c.properties?.replicas) ?? 0) >= 2;
      if (f && (f.status === 'failed_direct' || f.status === 'failed_cascade')) {
        downCount += 1;
        nodes.set(c.id, makeNodeEval('crit', 'DOWN', 'Niedostepny', 'simulated', `${c.name}: ${f.reason}`, { isUnknown: false }));
      } else if (f && f.status === 'degraded') {
        nodes.set(c.id, makeNodeEval('warn', 'DEG', 'Zdegradowany', 'simulated', `${c.name}: ${f.reason}`, { isUnknown: false }));
      } else if (sla !== null) {
        const sev: OverlaySeverity = sla >= 99.9 ? 'ok' : sla >= 99.0 ? 'warn' : 'crit';
        nodes.set(
          c.id,
          makeNodeEval(sev, sev === 'ok' ? 'HA' : sev === 'warn' ? 'SLA' : 'LOW', `SLA ${sla}%`, 'declared', `${c.name}: deklarowane SLA ${sla}%.`, {
            isUnknown: false,
          })
        );
      } else if (ha) {
        nodes.set(c.id, makeNodeEval('ok', 'HA', 'HA aktywne', 'declared', `${c.name}: zadeklarowana redundancja HA.`, { isUnknown: false }));
      } else {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'SLA nieznane', 'unknown', `${c.name}: brak sla_target_pct ani wyniku symulacji.`));
      }
    }
    return {
      overlay,
      status: 'active',
      statusMessage: 'Dostepnosc uslug na podstawie deklarowanego SLA, HA oraz wynikow symulacji awarii.',
      summaryMetrics: [
        { label: 'Niedostepne', value: String(downCount), tone: downCount > 0 ? 'crit' : 'ok' },
        { label: 'Unknown', value: String(unknownCount), tone: 'muted' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  if (overlayKey === 'avail_redundancy_spof') {
    const spofSet = new Set((ctx.analysisReport?.spof_candidates ?? []).map((s) => s.id));
    let singleCount = 0;
    let haCount = 0;
    for (const c of ctx.components) {
      const replicas = asFiniteNumber(c.properties?.replicas);
      const ha = c.properties?.ha_enabled === true || Boolean(asNonEmptyString(c.properties?.cluster_mode));
      if (spofSet.has(c.id)) {
        nodes.set(
          c.id,
          makeNodeEval('crit', 'SPOF', 'SPOF', 'calculated', `${c.name}: wykryty pojedynczy punkt awarii (SPOF) z analizy modelu.`, {
            isUnknown: false,
          })
        );
      } else if (ha || (replicas !== null && replicas >= 2)) {
        haCount += 1;
        nodes.set(
          c.id,
          makeNodeEval('ok', 'HA', replicas !== null ? `HA (${replicas}x)` : 'HA', 'declared', `${c.name}: komponent redundantny.`, {
            isUnknown: false,
          })
        );
      } else if (replicas === 1) {
        singleCount += 1;
        nodes.set(
          c.id,
          makeNodeEval('warn', '1X', '1 replika', 'declared', `${c.name}: pojedyncza instancja bez deklaracji HA.`, {
            isUnknown: false,
          })
        );
      } else {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Nieznane', 'unknown', `${c.name}: brak pola replicas / ha_enabled oraz raportu SPOF.`));
      }
    }
    return {
      overlay,
      status: 'active',
      statusMessage: ctx.analysisReport
        ? 'Redundancja i kandydaci SPOF z analizy modelu.'
        : 'Redundancja z wlasciwosci (uruchom Analize modelu, aby wykryc wszystkie SPOF).',
      summaryMetrics: [
        { label: 'SPOF', value: String(spofSet.size), tone: spofSet.size > 0 ? 'crit' : 'ok' },
        { label: '1x (bez HA)', value: String(singleCount), tone: singleCount > 0 ? 'warn' : 'ok' },
        { label: 'HA', value: String(haCount), tone: 'ok' },
        { label: 'Unknown', value: String(unknownCount), tone: 'muted' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  if (overlayKey === 'avail_failure_domains') {
    const hostByChild = new Map<string, string>();
    const childrenPerHost = new Map<string, number>();
    for (const r of ctx.relationships) {
      if (r.type_key === 'HOSTED_ON') {
        hostByChild.set(r.source, r.target);
        childrenPerHost.set(r.target, (childrenPerHost.get(r.target) ?? 0) + 1);
      }
    }
    const compNameById = new Map(ctx.components.map((c) => [c.id, c.name]));
    let multiAz = 0;
    let explicitFdCount = 0;
    for (const c of ctx.components) {
      const p = c.properties || {};
      const explicitPrimary = asNonEmptyString(p.failure_domain);
      const explicitExtra = Array.isArray(p.failure_domains)
        ? p.failure_domains
            .filter((x): x is string => typeof x === 'string' && x.trim().length > 0)
            .map((x) => x.trim())
        : [];
      const allExplicitFds = Array.from(
        new Set([...(explicitPrimary ? [explicitPrimary] : []), ...explicitExtra])
      );
      const az =
        allExplicitFds[0] ??
        asNonEmptyString(p.availability_zone) ??
        asNonEmptyString(p.region) ??
        asNonEmptyString(p.rack);
      const isMulti =
        p.multi_az === true ||
        Boolean(asFiniteNumber(p.quorum_size)) ||
        allExplicitFds.length >= 2;
      const hostId = hostByChild.get(c.id);
      if (allExplicitFds.length > 0) {
        explicitFdCount += 1;
      }
      if (isMulti) {
        multiAz += 1;
        const fdSummary =
          allExplicitFds.length > 0
            ? allExplicitFds.join(', ')
            : az
              ? `Multi-AZ (${az})`
              : 'Multi-AZ';
        nodes.set(
          c.id,
          makeNodeEval(
            'ok',
            allExplicitFds.length >= 2 ? `${allExplicitFds.length}FD` : 'MAZ',
            fdSummary,
            'declared',
            `${c.name}: wielodomenowa / wielostrefowa konfiguracja odporności (${fdSummary}).`,
            { isUnknown: false }
          )
        );
      } else if (az) {
        nodes.set(
          c.id,
          makeNodeEval(
            'info',
            'FD',
            az,
            'declared',
            `${c.name}: przypisana domena awarii '${az}'.`,
            { isUnknown: false }
          )
        );
      } else if (hostId) {
        const hostName = compNameById.get(hostId) ?? hostId;
        const shared = (childrenPerHost.get(hostId) ?? 0) > 1;
        nodes.set(
          c.id,
          makeNodeEval(
            shared ? 'warn' : 'info',
            shared ? '1FD' : 'FD',
            `Host: ${hostName}`,
            'calculated',
            `${c.name}: wspoldzieli domene awarii z hostem '${hostName}'.`,
            { isUnknown: false }
          )
        );
      } else {
        unknownCount += 1;
        nodes.set(
          c.id,
          makeNodeEval(
            'unknown',
            'UNK',
            'Domena nieznana',
            'unknown',
            `${c.name}: brak failure_domain / availability_zone / region / rack ani HOSTED_ON.`
          )
        );
      }
    }
    return {
      overlay,
      status: 'active',
      statusMessage: 'Domeny awarii (failure_domain / AZ / Region / Host) i konfiguracja Multi-AZ / Quorum.',
      summaryMetrics: [
        { label: 'Multi-AZ/FD', value: String(multiAz), tone: 'ok' },
        { label: 'Jawne FD', value: String(explicitFdCount), tone: 'info' },
        { label: 'Unknown', value: String(unknownCount), tone: 'muted' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  if (overlayKey === 'avail_recovery_rpo_rto') {
    let noBackup = 0;
    let readyDr = 0;
    for (const c of ctx.components) {
      const p = c.properties || {};
      const bk = typeof p.backup_enabled === 'boolean' ? p.backup_enabled : null;
      const rpo = asFiniteNumber(p.rpo_target_minutes);
      const rto = asFiniteNumber(p.rto_target_minutes);
      if (bk === null && rpo === null && rto === null) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'DR nieznane', 'unknown', `${c.name}: brak backup_enabled, rpo_target_minutes i rto_target_minutes.`));
      } else if (bk === false) {
        noBackup += 1;
        nodes.set(c.id, makeNodeEval('crit', 'NOBK', 'Brak backupu', 'declared', `${c.name}: jawnie wylaczony backup (backup_enabled=false).`, { isUnknown: false }));
      } else if (bk === true && (rpo !== null || rto !== null)) {
        readyDr += 1;
        const lbl = `RPO ${rpo ?? '?'}m / RTO ${rto ?? '?'}m`;
        nodes.set(c.id, makeNodeEval('ok', 'DR-OK', lbl, 'declared', `${c.name}: backup aktywny, ${lbl}.`, { isUnknown: false }));
      } else {
        const lbl = bk === true ? 'Backup OK (brak RPO/RTO)' : `RPO ${rpo ?? '?'}m / RTO ${rto ?? '?'}m`;
        nodes.set(c.id, makeNodeEval('warn', 'PART', lbl, 'declared', `${c.name}: czesciowa deklaracja DR (${lbl}).`, { isUnknown: false }));
      }
    }
    return {
      overlay,
      status: 'active',
      statusMessage: 'Gotowosc odzyskiwania na podstawie deklaracji backup_enabled, RPO i RTO.',
      summaryMetrics: [
        { label: 'DR gotowe', value: String(readyDr), tone: 'ok' },
        { label: 'Brak backupu', value: String(noBackup), tone: noBackup > 0 ? 'crit' : 'ok' },
        { label: 'Unknown', value: String(unknownCount), tone: 'muted' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  if (overlayKey === 'perf_utilization') {
    const provById = new Map((ctx.analysisReport?.providers ?? []).map((p) => [p.id, p]));
    let overloaded = 0;
    let highLoad = 0;
    for (const c of ctx.components) {
      const rep = provById.get(c.id);
      const local = ctx.providerUtil?.get(c.id);
      const vals: number[] = [];
      if (rep) {
        for (const v of Object.values(rep.utilization_pct)) {
          if (typeof v === 'number' && Number.isFinite(v)) vals.push(v);
        }
      } else if (local) {
        if (typeof local.cpu === 'number' && Number.isFinite(local.cpu)) vals.push(local.cpu);
        if (typeof local.ram === 'number' && Number.isFinite(local.ram)) vals.push(local.ram);
      }
      if (vals.length === 0) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Brak metryk', 'unknown', `${c.name}: brak metryk utylizacji pojemnosci.`));
        continue;
      }
      const peak = Math.round(Math.max(...vals) * 10) / 10;
      const sev: OverlaySeverity = peak >= 100 ? 'crit' : peak >= 80 ? 'warn' : 'ok';
      if (peak >= 100) overloaded += 1;
      else if (peak >= 80) highLoad += 1;
      nodes.set(
        c.id,
        makeNodeEval(
          sev,
          sev === 'crit' ? '>100%' : sev === 'warn' ? 'HIGH' : 'OK',
          `${peak}% szczyt`,
          'calculated',
          `${c.name}: maksymalna utylizacja zasobow ${peak}%.`,
          { isUnknown: false }
        )
      );
    }
    return {
      overlay,
      status: 'active',
      statusMessage: 'Utylizacja CPU / RAM / Storage providerow (obliczona bez modyfikacji modelu).',
      summaryMetrics: [
        { label: 'Przeciążone', value: String(overloaded), tone: overloaded > 0 ? 'crit' : 'ok' },
        { label: 'Wysokie (≥80%)', value: String(highLoad), tone: highLoad > 0 ? 'warn' : 'ok' },
        { label: 'Brak danych', value: String(unknownCount), tone: 'muted' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  // ================= 3. SIMULATION OVERLAYS ON MAIN CANVAS (INFRA-165) =================
  if (overlayKey === 'sim_attack_paths') {
    const atk = ctx.attackResult;
    if (!atk) {
      for (const c of ctx.components) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Brak symulacji', 'unknown', 'Uruchom symulacje ataku, aby zobaczyc sciezki na glownym grafie.'));
      }
      return {
        overlay,
        status: 'missing_data',
        statusMessage: 'Brak zbuforowanego wyniku symulacji ataku. Uruchom symulacje w zakladce Symulacja atakow.',
        summaryMetrics: [{ label: 'Status', value: 'Brak wyniku', tone: 'muted' }],
        nodes,
        edges,
        unknownCount,
      };
    }
    const selectedPath =
      ctx.selectedAttackPathId && atk.attack_path_analysis?.paths
        ? atk.attack_path_analysis.paths[ctx.selectedAttackPathId] ?? null
        : null;

    if (selectedPath) {
      const pathNodeSet = new Set(selectedPath.node_ids);
      const pathEdgeSet = new Set(selectedPath.edge_ids);
      const consSet = new Set(selectedPath.consequences?.consequence_node_ids ?? []);
      const breachSet = new Set(selectedPath.consequences?.data_breach_node_ids ?? []);
      const resilSet = new Set(selectedPath.consequences?.protected_by_resilience_ids ?? []);
      for (const c of ctx.components) {
        if (c.id === selectedPath.entry_component_id) {
          nodes.set(c.id, makeNodeEval('crit', 'ENTRY', 'Start ścieżki', 'simulated', `${c.name}: punkt wejścia ścieżki ${selectedPath.id}.`, { isUnknown: false }));
        } else if (breachSet.has(c.id)) {
          nodes.set(c.id, makeNodeEval('crit', 'BREACH', 'Cel / Wyciek', 'simulated', `${c.name}: komponent na ścieżce ${selectedPath.id} z ekspozycją danych.`, { isUnknown: false }));
        } else if (pathNodeSet.has(c.id)) {
          nodes.set(c.id, makeNodeEval('high', 'PATH', 'Ścieżka ataku', 'simulated', `${c.name}: węzeł na wybranej ścieżce ${selectedPath.id}.`, { isUnknown: false }));
        } else if (consSet.has(c.id)) {
          nodes.set(c.id, makeNodeEval('warn', 'CONS', 'Konsekwencje', 'simulated', `${c.name}: komponent w obszarze konsekwencji (Blast Radius) ścieżki ${selectedPath.id}.`, { isUnknown: false }));
        } else if (resilSet.has(c.id)) {
          nodes.set(c.id, makeNodeEval('ok', 'HA-OK', 'Ochroniony HA', 'simulated', `${c.name}: ochroniony przez HA/Failover w scenariuszu ${selectedPath.id}.`, { isUnknown: false }));
        } else {
          nodes.set(c.id, makeNodeEval('unknown', 'OUT', 'Poza ścieżką', 'simulated', `${c.name}: poza wybraną ścieżką ataku.`, { isUnknown: false }));
        }
      }
      for (const e of ctx.relationships) {
        if (pathEdgeSet.has(e.id)) {
          edges.set(e.id, {
            stroke: SEVERITY_COLORS.crit.border,
            strokeWidth: 3.2,
            strokeDasharray: allowAnimation ? undefined : '6 3',
            label: 'ŚCIEŻKA ->',
            animated: allowAnimation,
          });
        }
      }
      return {
        overlay,
        status: 'active',
        statusMessage: `Wybrana ścieżka ${selectedPath.id} (${selectedPath.hop_count} skoków · status: ${selectedPath.validation_status}).`,
        summaryMetrics: [
          { label: 'Ścieżka', value: String(selectedPath.node_ids.length), tone: 'crit' },
          { label: 'Konsekwencje', value: String(consSet.size), tone: consSet.size > 0 ? 'warn' : 'ok' },
          { label: 'Przejścia', value: String(selectedPath.hop_count), tone: 'info' },
        ],
        nodes,
        edges,
        unknownCount: 0,
      };
    }

    const ov = atk.graph_overlay;
    const entrySet = new Set(ov.breached_entry_ids);
    const compSet = new Set(ov.compromised_ids);
    const breachSet = new Set(ov.data_breach_ids);
    const defendedSet = new Set([...ov.blocked_entry_ids, ...ov.defended_ids]);
    const atkEdgeSet = new Set(ov.attack_edge_ids);
    const blkEdgeSet = new Set(ov.blocked_edge_ids);

    for (const c of ctx.components) {
      if (breachSet.has(c.id)) {
        nodes.set(c.id, makeNodeEval('crit', 'BREACH', 'Wyciek danych', 'simulated', `${c.name}: kompromitacja i wyciek danych w symulacji ataku.`, { isUnknown: false }));
      } else if (entrySet.has(c.id)) {
        nodes.set(c.id, makeNodeEval('crit', 'ENTRY', 'Punkt wejscia', 'simulated', `${c.name}: zlamany punkt wejscia ataku.`, { isUnknown: false }));
      } else if (compSet.has(c.id)) {
        nodes.set(c.id, makeNodeEval('high', 'COMP', 'Przejety', 'simulated', `${c.name}: przejety w ruchu bocznym.`, { isUnknown: false }));
      } else if (defendedSet.has(c.id)) {
        nodes.set(c.id, makeNodeEval('ok', 'SAFE', 'Zatrzymany', 'simulated', `${c.name}: atak zatrzymany przez kontrole bezpieczenstwa.`, { isUnknown: false }));
      } else {
        nodes.set(c.id, makeNodeEval('unknown', 'OUT', 'Poza sciezka', 'simulated', `${c.name}: poza sciezka ataku.`, { isUnknown: false }));
      }
    }
    for (const e of ctx.relationships) {
      if (atkEdgeSet.has(e.id)) {
        edges.set(e.id, {
          stroke: '#ef4444',
          strokeWidth: 3,
          strokeDasharray: allowAnimation ? undefined : '6 3',
          label: 'ATAK ->',
          animated: allowAnimation,
        });
      } else if (blkEdgeSet.has(e.id)) {
        edges.set(e.id, {
          stroke: '#22c55e',
          strokeWidth: 2.2,
          strokeDasharray: '4 4',
          label: 'ZABLOKOWANY',
          animated: false,
        });
      }
    }
    return {
      overlay,
      status: 'active',
      statusMessage: `Wynik z cache: ${atk.attack_profile_label} (${atk.outcome_label}).`,
      summaryMetrics: [
        { label: 'Przejete', value: String(atk.summary.compromised_count), tone: atk.summary.compromised_count > 0 ? 'crit' : 'ok' },
        { label: 'Zablokowane', value: String(atk.summary.blocked_attempts_count), tone: 'ok' },
        { label: 'Krokow', value: String(atk.kill_chain.length), tone: 'info' },
      ],
      nodes,
      edges,
      unknownCount: 0,
    };
  }

  if (overlayKey === 'sim_failure_propagation') {
    const fail = ctx.failureResult;
    if (!fail) {
      for (const c of ctx.components) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Brak symulacji', 'unknown', 'Uruchom symulacje uszkodzen, aby zobaczyc propagacje awarii.'));
      }
      return {
        overlay,
        status: 'missing_data',
        statusMessage: 'Brak zbuforowanego wyniku symulacji uszkodzen. Uruchom symulacje w zakladce Symulacja uszkodzen.',
        summaryMetrics: [{ label: 'Status', value: 'Brak wyniku', tone: 'muted' }],
        nodes,
        edges,
        unknownCount,
      };
    }
    const ov = fail.graph_overlay;
    const directSet = new Set(ov.failed_direct_ids);
    const cascadeSet = new Set(ov.failed_cascade_ids);
    const degradedSet = new Set(ov.degraded_ids);
    const protectedSet = new Set(ov.protected_ids);
    const indetSet = new Set(ov.indeterminate_ids ?? []);
    const degById = ov.degradation_by_id ?? {};
    const weightById = ov.edge_weights_by_id ?? {};
    const protKindById = ov.protection_kind_by_id ?? {};
    const cascEdgeSet = new Set(ov.cascade_edge_ids);
    const detailByCid = new Map(fail.affected_components.map((a) => [a.component_id, a]));
    const propModelName = fail.propagation_model?.name ?? 'Deterministic Cascade (BFS)';

    for (const c of ctx.components) {
      const det = detailByCid.get(c.id);
      const degVal = typeof degById[c.id] === 'number' ? degById[c.id] : det?.degradation;
      const degPct = typeof degVal === 'number' && degVal > 0 ? Math.round(degVal * 100) : null;
      if (directSet.has(c.id)) {
        nodes.set(c.id, makeNodeEval('crit', 'FAIL', degPct !== null && degPct < 100 ? `Źródło (${degPct}%)` : 'Zrodlo awarii', 'simulated', det?.reason ?? 'Bezposrednie uszkodzenie.', { isUnknown: false }));
      } else if (cascadeSet.has(c.id)) {
        nodes.set(c.id, makeNodeEval('high', 'CASC', degPct !== null ? `Kaskada (${degPct}%)` : 'Kaskada', 'simulated', det?.reason ?? 'Awaria kaskadowa.', { isUnknown: false }));
      } else if (indetSet.has(c.id)) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'INDET', 'Nieustalony', 'unknown', det?.reason ?? 'Brak zbieżności modelu propagacji — wynik niepełny.', { isUnknown: true }));
      } else if (degradedSet.has(c.id)) {
        nodes.set(c.id, makeNodeEval('warn', degPct !== null ? `${degPct}%` : 'DEG', degPct !== null ? `Degradacja ${degPct}%` : 'Zdegradowany', 'simulated', det?.reason ?? 'Degradacja uslugi.', { isUnknown: false }));
      } else if (protectedSet.has(c.id)) {
        const pk = protKindById[c.id] ?? det?.protection_kind;
        const tag = pk === 'failover' ? 'FAILOVER' : pk === 'replication' ? 'REPLICA' : 'HA-OK';
        const lbl = pk === 'failover' ? 'Skuteczny Failover' : pk === 'replication' ? 'Promocja repliki' : 'Ochroniony (HA)';
        nodes.set(c.id, makeNodeEval('ok', tag, lbl, 'simulated', det?.reason ?? 'Ochroniony przez HA/Failover.', { isUnknown: false }));
      } else {
        nodes.set(c.id, makeNodeEval('ok', 'OK', 'Sprawny', 'simulated', `${c.name}: brak wplywu awarii.`, { isUnknown: false }));
      }
    }
    for (const e of ctx.relationships) {
      if (cascEdgeSet.has(e.id)) {
        const w = weightById[e.id];
        const wLabel = typeof w === 'number' ? `KASKADA (w=${w.toFixed(2)})` : 'KASKADA ->';
        edges.set(e.id, {
          stroke: SEVERITY_COLORS.high.border,
          strokeWidth: 3,
          strokeDasharray: allowAnimation ? undefined : '6 3',
          label: wLabel,
          animated: allowAnimation,
        });
      }
    }
    return {
      overlay,
      status: 'active',
      statusMessage: `Wynik z cache [${propModelName}]: ${fail.failure_mode_label} (${fail.duration_hours}h).`,
      summaryMetrics: [
        { label: 'Bezposrednie', value: String(fail.summary.direct_failed_count), tone: 'crit' },
        { label: 'Kaskadowe', value: String(fail.summary.cascade_failed_count), tone: fail.summary.cascade_failed_count > 0 ? 'warn' : 'ok' },
        { label: 'Degradacja', value: String(fail.summary.degraded_count), tone: fail.summary.degraded_count > 0 ? 'warn' : 'ok' },
        { label: 'Uratowane HA', value: String(fail.summary.protected_failover_count), tone: 'ok' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  if (overlayKey === 'sim_blast_radius') {
    const roots = new Set<string>();
    const blast = new Set<string>();
    const deps = new Set<string>();
    const edgeSet = new Set<string>();
    const sources: string[] = [];

    if (ctx.attackResult) {
      sources.push('Atak');
      ctx.attackResult.graph_overlay.breached_entry_ids.forEach((id) => roots.add(id));
      ctx.attackResult.graph_overlay.compromised_ids.forEach((id) => blast.add(id));
      ctx.attackResult.graph_overlay.data_breach_ids.forEach((id) => blast.add(id));
      ctx.attackResult.graph_overlay.attack_edge_ids.forEach((id) => edgeSet.add(id));
    }
    if (ctx.failureResult) {
      sources.push('Awaria');
      ctx.failureResult.graph_overlay.failed_direct_ids.forEach((id) => roots.add(id));
      ctx.failureResult.graph_overlay.failed_cascade_ids.forEach((id) => blast.add(id));
      ctx.failureResult.graph_overlay.degraded_ids.forEach((id) => blast.add(id));
      ctx.failureResult.graph_overlay.cascade_edge_ids.forEach((id) => edgeSet.add(id));
    }
    if (ctx.activeImpact) {
      sources.push('Impact');
      roots.add(ctx.activeImpact.component_id);
      ctx.activeImpact.affected_components.forEach((a) => blast.add(a.id));
      ctx.activeImpact.dependencies.forEach((d) => deps.add(d.id));
    }

    if (sources.length === 0) {
      for (const c of ctx.components) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Brak wyniku', 'unknown', 'Uruchom symulacje ataku, awarii lub analize wplywu.'));
      }
      return {
        overlay,
        status: 'missing_data',
        statusMessage: 'Brak aktywnego wyniku symulacji lub analizy Impact.',
        summaryMetrics: [{ label: 'Status', value: 'Brak wyniku', tone: 'muted' }],
        nodes,
        edges,
        unknownCount,
      };
    }

    for (const c of ctx.components) {
      if (roots.has(c.id)) {
        nodes.set(c.id, makeNodeEval('crit', 'ROOT', 'Zrodlo', 'simulated', `${c.name}: punkt zrodlowy zasiegu razenia.`, { isUnknown: false }));
      } else if (blast.has(c.id)) {
        nodes.set(c.id, makeNodeEval('high', 'BLAST', 'W zasiegu', 'simulated', `${c.name}: w zasiegu razenia (${sources.join(' + ')}).`, { isUnknown: false }));
      } else if (deps.has(c.id)) {
        nodes.set(c.id, makeNodeEval('info', 'DEP', 'Zaleznosc', 'simulated', `${c.name}: zaleznosc kontekstowa.`, { isUnknown: false }));
      } else {
        nodes.set(c.id, makeNodeEval('ok', 'OUT', 'Poza zasiegiem', 'simulated', `${c.name}: poza zasiegiem razenia.`, { isUnknown: false }));
      }
    }
    for (const e of ctx.relationships) {
      if (edgeSet.has(e.id)) {
        edges.set(e.id, { stroke: '#be123c', strokeWidth: 2.8, animated: false });
      }
    }
    return {
      overlay,
      status: 'active',
      statusMessage: `Zbiorczy Blast Radius ze zrodel: ${sources.join(', ')}.`,
      summaryMetrics: [
        { label: 'Zrodla', value: String(roots.size), tone: 'crit' },
        { label: 'Dotkniete', value: String(blast.size), tone: blast.size > 0 ? 'warn' : 'ok' },
      ],
      nodes,
      edges,
      unknownCount: 0,
    };
  }

  if (overlayKey === 'sim_scenario_comparison') {
    const compareAttack = Boolean(ctx.baselineAttackResult && ctx.attackResult);
    const compareFailure = !compareAttack && Boolean(ctx.baselineFailureResult && ctx.failureResult);
    if (!compareAttack && !compareFailure) {
      for (const c of ctx.components) {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Brak A vs B', 'unknown', 'Przypnij scenariusz bazowy A i uruchom drugi przebieg B.'));
      }
      return {
        overlay,
        status: 'missing_data',
        statusMessage: 'Wymaga dwoch przebiegow symulacji (przypiety scenariusz bazowy A oraz biezacy przebieg B).',
        summaryMetrics: [{ label: 'Status', value: 'Brak pary A/B', tone: 'muted' }],
        nodes,
        edges,
        unknownCount,
      };
    }

    let improved = 0;
    let regressed = 0;
    let unchangedAffected = 0;
    for (const c of ctx.components) {
      const rankA = compareAttack
        ? severityRankForAttack(c.id, ctx.baselineAttackResult!)
        : severityRankForFailure(c.id, ctx.baselineFailureResult!);
      const rankB = compareAttack
        ? severityRankForAttack(c.id, ctx.attackResult!)
        : severityRankForFailure(c.id, ctx.failureResult!);
      if (rankB < rankA) {
        improved += 1;
        nodes.set(c.id, makeNodeEval('improved', '+IMP', 'Poprawiony', 'simulated', `${c.name}: poprawa ryzyka (${rankA} -> ${rankB}) miedzy A i B.`, { isUnknown: false }));
      } else if (rankB > rankA) {
        regressed += 1;
        nodes.set(c.id, makeNodeEval('regressed', '-REG', 'Pogorszony', 'simulated', `${c.name}: pogorszenie (${rankA} -> ${rankB}) miedzy A i B.`, { isUnknown: false }));
      } else if (rankB >= 2) {
        unchangedAffected += 1;
        nodes.set(c.id, makeNodeEval('info', 'SAME', 'Bez zmian (dotkn.)', 'simulated', `${c.name}: dotkniety w obu scenariuszach A i B.`, { isUnknown: false }));
      } else {
        nodes.set(c.id, makeNodeEval('ok', 'OK', 'Bez zmian', 'simulated', `${c.name}: bezpieczny w obu scenariuszach A i B.`, { isUnknown: false }));
      }
    }
    return {
      overlay,
      status: 'active',
      statusMessage: compareAttack
        ? 'Porownanie scenariuszy ataku: przypieta Baza A vs biezacy wynik B.'
        : 'Porownanie scenariuszy awarii: przypieta Baza A vs biezacy wynik B.',
      summaryMetrics: [
        { label: 'Poprawione', value: `+${improved}`, tone: 'ok' },
        { label: 'Pogorszone', value: `-${regressed}`, tone: regressed > 0 ? 'crit' : 'ok' },
        { label: 'Bez zmian (dotkn.)', value: String(unchangedAffected), tone: 'info' },
      ],
      nodes,
      edges,
      unknownCount: 0,
    };
  }

  // ================= 4. ARCHITECTURE, FINOPS, DATA QUALITY & VALIDATION (INFRA-166) =================
  if (overlayKey === 'arch_dataflow_ownership') {
    let owned = 0;
    let encryptedEdges = 0;
    for (const c of ctx.components) {
      const owner =
        asNonEmptyString(c.properties?.business_owner) ??
        asNonEmptyString(c.properties?.owner) ??
        asNonEmptyString(c.properties?.team);
      if (owner) {
        owned += 1;
        nodes.set(c.id, makeNodeEval('ok', 'OWN', owner, 'declared', `${c.name}: wlasciciel '${owner}'.`, { isUnknown: false }));
      } else {
        unknownCount += 1;
        nodes.set(c.id, makeNodeEval('unknown', 'UNK', 'Brak wlasciciela', 'unknown', `${c.name}: brak pola owner / team / business_owner.`));
      }
    }
    for (const e of ctx.relationships) {
      const proto = asNonEmptyString(e.properties?.protocol);
      const encrypted =
        e.properties?.encrypted === true ||
        e.properties?.tls_enabled === true ||
        Boolean(proto && /https|tls|ssh|mtls|ldaps|ftps|wireguard/i.test(proto));
      if (encrypted) encryptedEdges += 1;
      edges.set(e.id, {
        stroke: encrypted ? '#0ea5e9' : '#f59e0b',
        strokeWidth: encrypted ? 2.4 : 2.0,
        strokeDasharray: encrypted ? undefined : '5 3',
        label: proto ? `${proto}${encrypted ? ' [TLS]' : ''}` : e.type_key,
        animated: false,
      });
    }
    return {
      overlay,
      status: 'active',
      statusMessage: 'Wlasciciele komponentow oraz protokoly i szyfrowanie krawedzi.',
      summaryMetrics: [
        { label: 'Z wlascicielem', value: `${owned}/${ctx.components.length}`, tone: owned > 0 ? 'ok' : 'muted' },
        { label: 'Szyfrowane relacje', value: `${encryptedEdges}/${ctx.relationships.length}`, tone: 'info' },
        { label: 'Unknown', value: String(unknownCount), tone: 'muted' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  if (overlayKey === 'finops_cost') {
    // Unified full-model FinOps scope matching backend evaluate_builtin_overlay_server (single-counting by component_uid)
    const scopeComponents = ctx.allComponents && ctx.allComponents.length > 0 ? ctx.allComponents : ctx.components;
    const mainIds = new Set(ctx.components.map((c) => c.id));
    const seenUids = new Set<string>();
    let totalMonthlyPln = 0;
    let internalMonthlyPln = 0;
    let zeroExplicitCount = 0;
    let knownCount = 0;

    for (const c of scopeComponents) {
      const dedupKey = c.component_uid || c.id;
      const isMain = mainIds.has(c.id);
      const cost = asFiniteNumber(c.properties?.monthly_cost_pln);
      if (cost === null) {
        unknownCount += 1;
        if (isMain) {
          nodes.set(
            c.id,
            makeNodeEval(
              'unknown',
              'UNK',
              'Koszt nieznany',
              'unknown',
              `${c.name}: brak wartosci monthly_cost_pln (Unknown - nie zliczany jako 0 PLN).`,
              { isUnknown: true }
            )
          );
        }
        continue;
      }
      if (!seenUids.has(dedupKey)) {
        seenUids.add(dedupKey);
        totalMonthlyPln += cost;
        if (!isMain) internalMonthlyPln += cost;
        knownCount += 1;
        if (cost === 0) zeroExplicitCount += 1;
      }
      if (isMain) {
        const sev: OverlaySeverity = cost === 0 ? 'info' : cost >= 5000 ? 'crit' : cost >= 1000 ? 'warn' : 'ok';
        const tag = cost === 0 ? '0 PLN' : cost >= 5000 ? '$$$' : cost >= 1000 ? '$$' : '$';
        const label = cost === 0 ? '0 zl (OSS)' : `${formatPlnCompact(cost)}/m`;
        nodes.set(
          c.id,
          makeNodeEval(sev, tag, label, 'declared', `${c.name}: deklarowany koszt miesieczny ${cost} PLN.`, {
            isUnknown: false,
          })
        );
      }
    }
    return {
      overlay,
      status: 'active',
      statusMessage: 'Koszty FinOps dla calego modelu z pojedynczym zliczaniem po component_uid (brak kosztu = Unknown).',
      summaryMetrics: [
        { label: 'Suma/mies.', value: `${formatPlnCompact(totalMonthlyPln)}`, tone: 'info' },
        ...(internalMonthlyPln > 0
          ? [{ label: 'Zasoby wewn.', value: `${formatPlnCompact(internalMonthlyPln)}`, tone: 'muted' as const }]
          : []),
        { label: 'Z kosztem', value: String(knownCount), tone: 'ok' },
        { label: '0 PLN (OSS)', value: String(zeroExplicitCount), tone: 'info' },
        { label: 'Unknown', value: String(unknownCount), tone: unknownCount > 0 ? 'warn' : 'ok' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  if (overlayKey === 'dq_missing_unknown_drift') {
    let compsWithMissing = 0;
    let driftCount = 0;
    for (const c of ctx.components) {
      const t = ctx.typeMap.get(`${c.type_key}@${c.type_version}`);
      const missing = getMissingDataQualityFields(c, t?.category);
      const hasDrift = Boolean(c.properties?.config_drift_detected || c.properties?.observation_stale);
      if (hasDrift) driftCount += 1;
      if (missing.length > 0 || hasDrift) compsWithMissing += 1;
      if (missing.length > 0) unknownCount += 1;
      const sev: OverlaySeverity = hasDrift || missing.length >= 3 ? 'crit' : missing.length > 0 ? 'warn' : 'ok';
      const tag = hasDrift ? 'DRIFT' : missing.length > 0 ? 'MISS' : 'FULL';
      const label = hasDrift
        ? 'Dryf/Stare dane'
        : missing.length > 0
          ? `Brak: ${missing.slice(0, 2).join(', ')}${missing.length > 2 ? ` +${missing.length - 2}` : ''}`
          : 'Kompletne';
      nodes.set(
        c.id,
        makeNodeEval(
          sev,
          tag,
          label,
          'declared',
          missing.length > 0
            ? `${c.name}: brakujace pola -> ${missing.join(', ')}${hasDrift ? ' + wykryty dryf' : ''}.`
            : `${c.name}: podstawowe pola bezpieczenstwa/FinOps sa uzupelnione.`,
          { missingFields: missing, isUnknown: missing.length > 0 }
        )
      );
    }
    return {
      overlay,
      status: 'active',
      statusMessage: 'Audyt kompletności pol bezpieczenstwa, kosztow, DR oraz dryfu konfiguracji.',
      summaryMetrics: [
        { label: 'Komp. z brakami', value: String(compsWithMissing), tone: compsWithMissing > 0 ? 'warn' : 'ok' },
        { label: 'Dryf / Stare', value: String(driftCount), tone: driftCount > 0 ? 'crit' : 'ok' },
      ],
      nodes,
      edges,
      unknownCount,
    };
  }

  if (overlayKey === 'model_validation') {
    const isDetectionOnly = (props: Record<string, unknown> | undefined): boolean => {
      if (!props) return false;
      if (props.semantic_mode === 'DETECTION_ONLY') return true;
      const activeMis = props.active_misconfigs;
      return (
        Array.isArray(activeMis) &&
        activeMis.some((code) => typeof code === 'string' && code.toUpperCase().includes('DETECTION_ONLY'))
      );
    };
    if (!ctx.analysisReport) {
      for (const c of ctx.components) {
        const detOnly = isDetectionOnly(c.properties);
        if (detOnly) {
          nodes.set(
            c.id,
            makeNodeEval('warn', 'DET', 'DETECTION_ONLY', 'declared', `${c.name}: semantyka DETECTION_ONLY (nie blokuje edycji).`, {
              isUnknown: false,
            })
          );
        } else {
          unknownCount += 1;
          nodes.set(
            c.id,
            makeNodeEval('unknown', 'UNVAL', 'Niezwalidowany', 'unknown', `${c.name}: uruchom Analize modelu, aby zweryfikowac.`)
          );
        }
      }
      return {
        overlay,
        status: 'missing_data',
        statusMessage: 'Uruchom Analize modelu, aby uzyskac pelny status walidacji (valid / warning / error).',
        summaryMetrics: [{ label: 'Niezwalidowane', value: String(unknownCount), tone: 'muted' }],
        nodes,
        edges,
        unknownCount,
      };
    }

    const issuesByCid = new Map<string, typeof ctx.analysisReport.compatibility_issues>();
    for (const issue of ctx.analysisReport.compatibility_issues) {
      if (!issue.component_id) continue;
      const list = issuesByCid.get(issue.component_id) ?? [];
      list.push(issue);
      issuesByCid.set(issue.component_id, list);
    }
    let errCount = 0;
    let detCount = 0;
    let warnCount = 0;
    for (const c of ctx.components) {
      const list = issuesByCid.get(c.id) ?? [];
      const hasErr = list.some((i) => i.severity === 'error');
      const hasWarn = list.some((i) => i.severity === 'warning');
      const detOnly = isDetectionOnly(c.properties);
      if (hasErr) {
        errCount += 1;
        nodes.set(c.id, makeNodeEval('crit', 'ERR', `${list.length} blad`, 'calculated', list.map((i) => i.message).join(' | '), { isUnknown: false }));
      } else if (detOnly) {
        detCount += 1;
        nodes.set(c.id, makeNodeEval('warn', 'DET', 'DETECTION_ONLY', 'declared', `${c.name}: tryb DETECTION_ONLY (nie blokuje edycji).`, { isUnknown: false }));
      } else if (hasWarn) {
        warnCount += 1;
        nodes.set(c.id, makeNodeEval('warn', 'WARN', `${list.length} uwag`, 'calculated', list.map((i) => i.message).join(' | '), { isUnknown: false }));
      } else {
        nodes.set(c.id, makeNodeEval('ok', 'VALID', 'Valid', 'calculated', `${c.name}: brak bledow walidacji modelu.`, { isUnknown: false }));
      }
    }
    return {
      overlay,
      status: 'active',
      statusMessage: 'Status walidacji kompatybilnosci i semantyki modelu (tryb nieblokujacy edycji).',
      summaryMetrics: [
        { label: 'Bledy', value: String(errCount), tone: errCount > 0 ? 'crit' : 'ok' },
        { label: 'Ostrzezenia', value: String(warnCount), tone: warnCount > 0 ? 'warn' : 'ok' },
        { label: 'DETECTION_ONLY', value: String(detCount), tone: detCount > 0 ? 'warn' : 'ok' },
        { label: 'Valid', value: String(Math.max(0, ctx.components.length - errCount - detCount - warnCount)), tone: 'ok' },
      ],
      nodes,
      edges,
      unknownCount: 0,
    };
  }

  return {
    overlay,
    status: 'active',
    statusMessage: overlay.description,
    summaryMetrics: [],
    nodes,
    edges,
    unknownCount,
  };
}
