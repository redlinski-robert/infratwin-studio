import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import type {
  AnalysisReport,
  AttackSimulationResult,
  ComponentTypeDef,
  FailureSimulationResult,
  InfraModel,
  ModelVulnerabilityMatchResponse,
  ThreatAssessmentDetail,
} from '../../src/types/infratwin';
import { OverlayPanel } from '../../src/components/OverlayPanel';
import {
  buildSimulationCacheKey,
  computeDomainSignature,
  workspaceStore,
} from '../../src/state/workspaceStore';
import { BUILTIN_OVERLAYS_FALLBACK, getEffectiveBuiltinOverlays } from '../../src/utils/builtinOverlays';
import { formatCvss } from '../../src/utils/format';
import { evaluateBuiltinOverlay } from '../../src/utils/overlayEngine';

const TYPES: ComponentTypeDef[] = [
  { key: 'physical_server', version: 1, label: 'Server', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
  { key: 'nginx', version: 1, label: 'Nginx', category: 'Network', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'fastapi', version: 1, label: 'FastAPI', category: 'Application', resource_role: 'consumer', schema: { properties: {} } },
  { key: 'postgresql', version: 1, label: 'PostgreSQL', category: 'Database', resource_role: 'consumer', schema: { properties: {} } },
];

const TYPE_MAP = new Map(TYPES.map((t) => [`${t.key}@${t.version}`, t]));

function sampleModel(): InfraModel {
  return {
    schema_version: '0.1',
    components: [
      {
        id: 'host-1',
        component_uid: 'uid-host-1',
        name: 'Host-1',
        type_key: 'physical_server',
        type_version: 1,
        properties: { cpu_cores: 4, memory_gb: 16, monthly_cost_pln: 3200, availability_zone: 'eu-central-1a' },
        layout: { x: 0, y: 0 },
      },
      {
        id: 'edge-1',
        component_uid: 'uid-edge-1',
        name: 'Edge Nginx',
        type_key: 'nginx',
        type_version: 1,
        properties: {
          version: '1.18.0',
          exposed_public: true,
          network_zone: 'public_dmz',
          monthly_cost_pln: 0,
          tls_enabled: true,
          owner: 'SecOps',
        },
        layout: { x: 200, y: 0 },
      },
      {
        id: 'api-1',
        component_uid: 'uid-api-1',
        name: 'Billing API',
        type_key: 'fastapi',
        type_version: 1,
        properties: {
          version: '0.110',
          network_zone: 'internal',
          replicas: 2,
          ha_enabled: true,
          sla_target_pct: 99.95,
          semantic_mode: 'DETECTION_ONLY',
        },
        layout: { x: 400, y: 0 },
      },
      {
        id: 'db-1',
        component_uid: 'uid-db-1',
        name: 'Payments DB',
        type_key: 'postgresql',
        type_version: 1,
        properties: {
          network_zone: 'restricted',
          data_classification: 'PCI_PII',
          encryption_at_rest: false,
          backup_enabled: false,
        },
        layout: { x: 600, y: 0 },
      },
    ],
    relationships: [
      { id: 'r1', source: 'edge-1', target: 'api-1', type_key: 'ROUTES_TO', properties: { protocol: 'https', encrypted: true } },
      { id: 'r2', source: 'api-1', target: 'db-1', type_key: 'READS_WRITES', properties: { protocol: 'tcp' } },
      { id: 'r3', source: 'api-1', target: 'host-1', type_key: 'HOSTED_ON', properties: {} },
    ],
  };
}

describe('VIEW-MS-C1: Built-in 21 Analytical Overlays Library, Pure Mappers & OverlayPanel', () => {
  beforeEach(() => {
    workspaceStore.reset();
  });

  it('INFRA-163: renders OverlayPanel separated from LayerPanel, switches overlays without mutating domain, and flags planned INFRA-113 cleanly', () => {
    expect(BUILTIN_OVERLAYS_FALLBACK).toHaveLength(21);
    const model = sampleModel();
    const sigBefore = computeDomainSignature(model);
    workspaceStore.syncDomain('twin-1', 2, model, false);

    const vulnMatch: ModelVulnerabilityMatchResponse = {
      summary: {
        total_matched_cves: 2,
        critical_cves: 1,
        high_cves: 1,
        cisa_kev_cves: 1,
        misconfiguration_count: 1,
        vulnerable_components: 1,
        security_posture_score: 65,
      },
      components: [
        {
          component_id: 'edge-1',
          component_name: 'Edge Nginx',
          type_key: 'nginx',
          version: '1.18.0',
          patch_level: 'outdated',
          exposed_public: true,
          vulnerability_count: 2,
          max_cvss: 9.8,
          vulnerabilities: [
            {
              cve_id: 'CVE-2099-0001',
              sources: ['NVD'],
              title: 'Critical RCE',
              description: '',
              product_key: 'nginx',
              vendor: 'F5',
              product_name: 'NGINX',
              affected_versions: '*',
              cvss_score: 9.8,
              severity: 'CRITICAL',
              attack_vector: 'NETWORK',
              exploit_maturity: 'kev_active',
              cisa_kev: true,
              ransomware_use: false,
              cwe_id: 'CWE-787',
              impact_types: ['rce'],
              remediation: '',
              references: [],
              published_at: null,
              updated_at: null,
            },
          ],
        },
      ],
      misconfigurations: [
        {
          id: 'm1',
          component_id: 'db-1',
          component_name: 'Payments DB',
          code: 'DB_NO_ENC',
          severity: 'CRITICAL',
          title: 'Missing encryption at rest',
          detail: '',
          exploit_bonus: 0.2,
          impact_types: ['data_breach'],
        },
      ],
    };

    const vulnEval = evaluateBuiltinOverlay('sec_vulnerabilities', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      vulnMatch,
    })!;
    expect(vulnEval.status).toBe('active');
    expect(vulnEval.nodes.get('edge-1')?.severity).toBe('crit');
    expect(vulnEval.nodes.get('edge-1')?.badgeIconTag).toBe('KEV');
    // Unscanned components explicitly render Unknown (never green OK!)
    expect(vulnEval.nodes.get('db-1')?.isUnknown).toBe(true);
    expect(vulnEval.nodes.get('db-1')?.badgeIconTag).toBe('UNK');

    // Misconfigurations & Trust Boundaries & Sensitive Data Exposure
    const misEval = evaluateBuiltinOverlay('sec_misconfigurations', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      vulnMatch,
    })!;
    expect(misEval.nodes.get('db-1')?.severity).toBe('crit');

    const tbEval = evaluateBuiltinOverlay('sec_trust_boundaries', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
    })!;
    expect(tbEval.nodes.get('edge-1')?.badgeIconTag).toBe('DMZ');
    expect(tbEval.edges.get('r1')?.label).toContain('XBOUND');

    const sensEval = evaluateBuiltinOverlay('sec_sensitive_data', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
    })!;
    expect(sensEval.nodes.get('db-1')?.severity).toBe('crit'); // PCI_PII + encryption_at_rest=false
    expect(sensEval.nodes.get('api-1')?.isUnknown).toBe(true);

    // Planned model INFRA-113 -> explicit planned_unavailable, zero fake metrics
    const plannedEval = evaluateBuiltinOverlay('sec_reachability_access', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
    })!;
    expect(plannedEval.status).toBe('planned_unavailable');
    expect(plannedEval.statusMessage).toContain('INFRA-113');
    expect(plannedEval.nodes.get('edge-1')?.badgeIconTag).toBe('PLAN');

    // Threats & Controls with real ThreatAssessmentDetail
    const threatDetail = {
      assessment: { id: 'a1', name: 'Q4 Audit' },
      component_codes: {},
      boundaries: [],
      findings: [
        {
          id: 'f1',
          target_component_id: 'edge-1',
          affected_component_ids: ['edge-1'],
          status: 'confirmed',
          severity: 'CRITICAL',
        },
      ],
      recommendations: [],
      controls: [
        { id: 'ctrl1', target_id: 'api-1', status: 'implemented', effectiveness: 0.85 },
      ],
      evidences: [],
      verification_tests: [],
    } as unknown as ThreatAssessmentDetail;

    const threatEval = evaluateBuiltinOverlay('sec_threats', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      securityAssessment: threatDetail,
    })!;
    expect(threatEval.nodes.get('edge-1')?.severity).toBe('crit');

    const ctrlEval = evaluateBuiltinOverlay('sec_controls', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      securityAssessment: threatDetail,
    })!;
    expect(ctrlEval.nodes.get('api-1')?.severity).toBe('ok');
    expect(ctrlEval.nodes.get('db-1')?.isUnknown).toBe(true);

    // Curated OverlayPanel exposes 10 core overlays (excluding planned_model placeholders) and never mutates domain
    expect(getEffectiveBuiltinOverlays()).toHaveLength(10);
    render(
      <OverlayPanel
        activeOverlayEval={vulnEval}
        onClose={vi.fn()}
      />
    );
    expect(screen.getByTestId('overlay-panel')).toBeTruthy();
    expect(screen.getByTestId('overlay-active-legend')).toBeTruthy();
    expect(screen.queryByTestId('overlay-item-sec_reachability_access')).toBeNull();
    expect(screen.queryByTestId('overlay-item-perf_latency_queue')).toBeNull();
    fireEvent.click(screen.getByTestId('overlay-item-finops_cost'));
    expect(workspaceStore.getState().view.activeOverlayKey).toBe('finops_cost');
    expect(workspaceStore.getState().domain.dirty).toBe(false);
    expect(computeDomainSignature(model)).toBe(sigBefore);
  });

  it('INFRA-164: evaluates Availability, SPOF, Failure Domains, Recovery RPO/RTO, Utilization, and Planned Latency with explicit Unknown & WCAG tags', () => {
    const model = sampleModel();
    const analysisReport = {
      spof_candidates: [{ id: 'db-1', name: 'Payments DB', type_key: 'postgresql', dependent_count: 2, reason: 'Single DB' }],
      providers: [
        {
          id: 'host-1',
          name: 'Host-1',
          type_key: 'physical_server',
          capacity: { cpu_cores: 4 },
          direct_allocations: {},
          utilization_pct: { cpu_cores: 112.5, memory_gb: 65 },
          hosted_count: 1,
          hosted_names: ['Billing API'],
        },
      ],
      compatibility_issues: [],
    } as unknown as AnalysisReport;

    const spofEval = evaluateBuiltinOverlay('avail_redundancy_spof', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      analysisReport,
    })!;
    expect(spofEval.nodes.get('db-1')?.severity).toBe('crit');
    expect(spofEval.nodes.get('db-1')?.badgeIconTag).toBe('SPOF');
    expect(spofEval.nodes.get('api-1')?.severity).toBe('ok'); // replicas: 2, ha_enabled: true
    expect(spofEval.nodes.get('edge-1')?.isUnknown).toBe(true);

    const utilEval = evaluateBuiltinOverlay('perf_utilization', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      analysisReport,
    })!;
    expect(utilEval.nodes.get('host-1')?.severity).toBe('crit');
    expect(utilEval.nodes.get('host-1')?.badgeIconTag).toBe('>100%');
    expect(utilEval.nodes.get('api-1')?.isUnknown).toBe(true);

    const recEval = evaluateBuiltinOverlay('avail_recovery_rpo_rto', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
    })!;
    expect(recEval.nodes.get('db-1')?.severity).toBe('crit');
    expect(recEval.nodes.get('db-1')?.badgeIconTag).toBe('NOBK');
    expect(recEval.nodes.get('api-1')?.isUnknown).toBe(true);

    const latEval = evaluateBuiltinOverlay('perf_latency_queue', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
    })!;
    expect(latEval.status).toBe('planned_unavailable');
    expect(latEval.statusMessage).toContain('INFRA-115');
  });

  it('INFRA-165: evaluates Attack Paths, Failure Propagation, Blast Radius & Scenario Comparison A vs B from cache and respects reducedMotion', () => {
    const model = sampleModel();
    const attackA = {
      outcome: 'compromised',
      outcome_label: 'Przejety',
      attack_profile: 'ransomware',
      attack_profile_label: 'Ransomware',
      attacker_skill: 'high',
      summary: { compromised_count: 2, blocked_attempts_count: 0 },
      kill_chain: [{ step: 1 }],
      graph_overlay: {
        entry_ids: ['edge-1'],
        breached_entry_ids: ['edge-1'],
        blocked_entry_ids: [],
        compromised_ids: ['edge-1', 'api-1'],
        defended_ids: [],
        data_breach_ids: ['db-1'],
        attack_edge_ids: ['r1', 'r2'],
        blocked_edge_ids: [],
      },
    } as unknown as AttackSimulationResult;

    const attackB = {
      ...attackA,
      summary: { compromised_count: 1, blocked_attempts_count: 1 },
      graph_overlay: {
        entry_ids: ['edge-1'],
        breached_entry_ids: ['edge-1'],
        blocked_entry_ids: [],
        compromised_ids: ['edge-1'],
        defended_ids: ['api-1'],
        data_breach_ids: [],
        attack_edge_ids: ['r1'],
        blocked_edge_ids: ['r2'],
      },
    } as unknown as AttackSimulationResult;

    const failureRes = {
      failure_mode: 'crash_outage',
      failure_mode_label: 'Crash',
      duration_hours: 4,
      summary: { direct_failed_count: 1, cascade_failed_count: 1, protected_failover_count: 1 },
      affected_components: [
        { component_id: 'host-1', status: 'failed_direct', reason: 'Host crash' },
        { component_id: 'api-1', status: 'failed_cascade', reason: 'Hosted on host-1' },
      ],
      graph_overlay: {
        failed_direct_ids: ['host-1'],
        failed_cascade_ids: ['api-1'],
        degraded_ids: [],
        protected_ids: ['edge-1'],
        cascade_edge_ids: ['r3'],
      },
    } as unknown as FailureSimulationResult;

    // Cache persistence + baseline pinning in workspaceStore
    const key = buildSimulationCacheKey('twin-1', 1, computeDomainSignature(model));
    workspaceStore.putSimulationCache(key, { attackResult: attackA, failureResult: failureRes });
    workspaceStore.pinAttackBaseline(key);
    workspaceStore.putSimulationCache(key, { attackResult: attackB });
    const bucket = workspaceStore.getSimulationCache(key)!;

    // Attack paths respects reducedMotion (true -> animated: false; false -> animated: true)
    const atkMotion = evaluateBuiltinOverlay('sim_attack_paths', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      attackResult: bucket.attackResult,
      reducedMotion: false,
    })!;
    expect(atkMotion.edges.get('r1')?.animated).toBe(true);

    const atkReduced = evaluateBuiltinOverlay('sim_attack_paths', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      attackResult: bucket.attackResult,
      reducedMotion: true,
    })!;
    expect(atkReduced.edges.get('r1')?.animated).toBe(false);
    expect(atkReduced.edges.get('r1')?.label).toContain('->');

    // Failure propagation
    const failEval = evaluateBuiltinOverlay('sim_failure_propagation', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      failureResult: bucket.failureResult,
      reducedMotion: true,
    })!;
    expect(failEval.nodes.get('host-1')?.badgeIconTag).toBe('FAIL');
    expect(failEval.nodes.get('api-1')?.badgeIconTag).toBe('CASC');
    expect(failEval.edges.get('r3')?.animated).toBe(false);

    // Scenario Comparison A vs B: db-1 (breach -> safe) and api-1 (comp -> defended) improved!
    const cmpEval = evaluateBuiltinOverlay('sim_scenario_comparison', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      baselineAttackResult: bucket.baselineAttackResult,
      attackResult: bucket.attackResult,
    })!;
    expect(cmpEval.status).toBe('active');
    expect(cmpEval.nodes.get('db-1')?.severity).toBe('improved');
    expect(cmpEval.nodes.get('db-1')?.badgeIconTag).toBe('+IMP');
    expect(cmpEval.nodes.get('api-1')?.severity).toBe('improved');
    expect(cmpEval.nodes.get('edge-1')?.severity).toBe('info'); // compromised in both A and B
  });

  it('INFRA-166: evaluates FinOps (0 PLN vs Unknown + component_uid deduplication), Data Quality (exact missing fields), Architecture & Model Validation', () => {
    const model = sampleModel();
    // Add a duplicate component sharing uid-host-1 to assert ZERO double counting in FinOps total
    const compsWithSharedUid = [
      ...model.components,
      {
        id: 'host-1-mirror',
        component_uid: 'uid-host-1',
        name: 'Host-1 Mirror',
        type_key: 'physical_server',
        type_version: 1,
        properties: { monthly_cost_pln: 3200 },
        layout: { x: 800, y: 0 },
      },
    ];

    const finEval = evaluateBuiltinOverlay('finops_cost', {
      components: compsWithSharedUid,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
    })!;
    // Total must be 3 200 (NOT 6 400!), edge-1 is explicit 0 PLN ('0 PLN'), db-1 is Unknown ('UNK')
    expect(finEval.summaryMetrics.find((m) => m.label === 'Suma/mies.')?.value).toMatch(/3[\s\u00a0]?200/);
    expect(finEval.nodes.get('edge-1')?.severity).toBe('info');
    expect(finEval.nodes.get('edge-1')?.badgeIconTag).toBe('0 PLN');
    expect(finEval.nodes.get('edge-1')?.isUnknown).toBe(false);
    expect(finEval.nodes.get('db-1')?.severity).toBe('unknown');
    expect(finEval.nodes.get('db-1')?.badgeIconTag).toBe('UNK');
    expect(finEval.nodes.get('db-1')?.isUnknown).toBe(true);

    // Data Quality lists exact missing property names
    const dqEval = evaluateBuiltinOverlay('dq_missing_unknown_drift', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
    })!;
    const dbMissing = dqEval.nodes.get('db-1')?.missingFields ?? [];
    expect(dbMissing).toContain('monthly_cost_pln');
    expect(dbMissing).toContain('version');
    expect(dbMissing).toContain('tls_enabled');
    expect(dqEval.nodes.get('db-1')?.severity).toBe('crit');

    // Model Validation distinguishes valid, DETECTION_ONLY, and unvalidated
    const valUnval = evaluateBuiltinOverlay('model_validation', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      analysisReport: null,
    })!;
    expect(valUnval.status).toBe('missing_data');
    expect(valUnval.nodes.get('api-1')?.badgeIconTag).toBe('DET');
    expect(valUnval.nodes.get('db-1')?.badgeIconTag).toBe('UNVAL');

    const valDone = evaluateBuiltinOverlay('model_validation', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      analysisReport: {
        compatibility_issues: [
          { component_id: 'db-1', component_name: 'Payments DB', severity: 'error', message: 'Incompatible engine' },
        ],
      } as unknown as AnalysisReport,
    })!;
    expect(valDone.status).toBe('active');
    expect(valDone.nodes.get('db-1')?.badgeIconTag).toBe('ERR');
    expect(valDone.nodes.get('api-1')?.badgeIconTag).toBe('DET');
    expect(valDone.nodes.get('edge-1')?.badgeIconTag).toBe('VALID');
  });

  it('INFRA-375: handles nullable cvss_score/max_cvss and UNKNOWN severity without rendering "null"', () => {
    expect(formatCvss(null)).toBe('N/A');
    expect(formatCvss(undefined)).toBe('N/A');
    expect(formatCvss(Number.NaN)).toBe('N/A');
    expect(formatCvss(9.84)).toBe('9.8');
    expect(formatCvss(0)).toBe('0.0');

    const model = sampleModel();
    const vulnMatch: ModelVulnerabilityMatchResponse = {
      summary: {
        total_matched_cves: 1,
        critical_cves: 0,
        high_cves: 0,
        cisa_kev_cves: 0,
        misconfiguration_count: 0,
        vulnerable_components: 1,
        security_posture_score: 75,
      },
      components: [
        {
          component_id: 'edge-1',
          component_name: 'Edge Nginx',
          type_key: 'nginx',
          version: '1.25.0',
          patch_level: 'minor_lag',
          exposed_public: true,
          vulnerability_count: 1,
          max_cvss: null,
          vulnerabilities: [
            {
              cve_id: 'CVE-2026-99999',
              sources: ['OSV'],
              title: 'Upstream advisory without CVSS',
              description: '',
              product_key: 'nginx',
              vendor: 'F5',
              product_name: 'NGINX',
              affected_versions: '*',
              cvss_score: null,
              severity: 'UNKNOWN',
              attack_vector: 'NETWORK',
              exploit_maturity: 'theoretical',
              cisa_kev: false,
              ransomware_use: false,
              cwe_id: null,
              impact_types: [],
              remediation: '',
              references: [],
              published_at: null,
              updated_at: null,
            },
          ],
        },
        {
          component_id: 'api-1',
          component_name: 'Core API',
          type_key: 'fastapi',
          version: '0.115.0',
          patch_level: 'up_to_date',
          exposed_public: false,
          vulnerability_count: 0,
          max_cvss: null,
          vulnerabilities: [],
        },
      ],
      misconfigurations: [],
    };

    const vulnEval = evaluateBuiltinOverlay('sec_vulnerabilities', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      vulnMatch,
    })!;
    const edgeNode = vulnEval.nodes.get('edge-1')!;
    expect(edgeNode.badgeText).toBe('1 CVE');
    expect(edgeNode.badgeIconTag).toBe('UNK');
    expect(edgeNode.secondaryLabel).toBe('CVSS N/A');
    expect(edgeNode.tooltip).toContain('brak oceny CVSS');
    expect(edgeNode.tooltip).not.toContain('null');
    expect(edgeNode.secondaryLabel).not.toContain('null');

    const cleanNode = vulnEval.nodes.get('api-1')!;
    expect(cleanNode.badgeText).toBe('0 CVE');
    expect(cleanNode.secondaryLabel).toBeUndefined();
    expect(cleanNode.tooltip).not.toContain('null');

    // Explicit CVSS 0.0 on a matched CVE renders "CVSS 0.0" rather than "CVSS N/A"
    const zeroCvssEval = evaluateBuiltinOverlay('sec_vulnerabilities', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
      vulnMatch: {
        ...vulnMatch,
        components: [
          {
            ...vulnMatch.components[0],
            max_cvss: 0,
            vulnerabilities: [
              {
                ...vulnMatch.components[0].vulnerabilities[0],
                cvss_score: 0,
                severity: 'LOW',
              },
            ],
          },
          vulnMatch.components[1],
        ],
      },
    })!;
    const zeroNode = zeroCvssEval.nodes.get('edge-1')!;
    expect(zeroNode.secondaryLabel).toBe('CVSS 0.0');
    expect(zeroNode.tooltip).toContain('max CVSS 0.0');
  });
});
