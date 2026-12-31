import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  ClipboardCheck,
  Download,
  FileText,
  Filter,
  GitCompare,
  Lock,
  Map as MapIcon,
  Play,
  Plus,
  RefreshCw,
  Shield,
  ShieldCheck,
  Sliders,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  ControlScopeKind,
  ControlStatus,
  EvidenceType,
  FindingStatus,
  InfraModel,
  RecommendationStatus,
  ReportExportFormat,
  SecurityCatalogResponse,
  SecurityDiffResponse,
  SecurityReportItem,
  SnapshotSummary,
  StrideCategory,
  ThreatAssessmentDetail,
  ThreatAssessmentHeader,
  ThreatDiagramPayload,
  ThreatFindingItem,
  ThreatScopeKind,
  TrustBoundaryType,
  VerificationTestMethod,
  VerificationTestStatus,
  WhatIfSimulationResponse,
} from '../types/infratwin';
import { downloadTextFile } from '../utils/format';
import { ThreatDiagramCanvas } from './ThreatDiagramCanvas';

interface SecurityCenterTabProps {
  hasTwin: boolean;
  twinId: string;
  twinName: string;
  revision: number;
  dirty: boolean;
  model: InfraModel;
  snapshots: SnapshotSummary[];
  onSaveModel: () => Promise<void>;
  onFocusComponent: (componentId: string) => void;
  onAssessmentLoaded?: (detail: ThreatAssessmentDetail | null) => void;
}

type SecuritySubTab =
  | 'findings'
  | 'diagrams'
  | 'recommendations'
  | 'controls'
  | 'diff'
  | 'reports'
  | 'catalog';

const STRIDE_META: Record<StrideCategory, { short: string; name: string }> = {
  S: { short: 'S', name: 'Spoofing' },
  T: { short: 'T', name: 'Tampering' },
  R: { short: 'R', name: 'Repudiation' },
  I: { short: 'I', name: 'Info Disclosure' },
  D: { short: 'D', name: 'Denial of Service' },
  E: { short: 'E', name: 'Elevation of Priv.' },
};

const STATUS_META: Record<FindingStatus, { label: string; cls: string }> = {
  confirmed: { label: 'Potwierdzone', cls: 'sec-badge-crit' },
  needs_verification: { label: 'Do weryfikacji', cls: 'sec-badge-warn' },
  potential: { label: 'Potencjalne', cls: 'sec-badge-info' },
  mitigated: { label: 'Ograniczone', cls: 'sec-badge-ok' },
  accepted_risk: { label: 'Zaakceptowane', cls: 'sec-badge-muted' },
};

const REPORT_SECTIONS: { key: string; label: string }[] = [
  { key: 'executive_summary', label: 'Podsumowanie wykonawcze i KPI' },
  { key: 'scope_and_architecture', label: 'Zakres architektury i kody C001' },
  { key: 'threat_diagram', label: 'Numerowany diagram Threat Modeling (Mermaid)' },
  { key: 'findings_register', label: 'Pełny rejestr zagrożeń T001' },
  { key: 'needs_verification', label: 'Lista brakujących danych do weryfikacji' },
  { key: 'recommendations', label: 'Zalecenia naprawcze R001 i kryteria odbioru' },
  { key: 'controls_coverage', label: 'Rejestr zabezpieczeń K001' },
  { key: 'evidences_and_tests', label: 'Dowody audytowe i testy weryfikacyjne' },
  { key: 'audit_metadata', label: 'Załącznik audytowy (wersja katalogu, SHA-256)' },
];

export function SecurityCenterTab({
  hasTwin,
  twinId,
  twinName,
  revision,
  dirty,
  model,
  snapshots,
  onSaveModel,
  onFocusComponent,
  onAssessmentLoaded,
}: SecurityCenterTabProps) {
  const [subTab, setSubTab] = useState<SecuritySubTab>('findings');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [catalog, setCatalog] = useState<SecurityCatalogResponse | null>(null);
  const [assessments, setAssessments] = useState<ThreatAssessmentHeader[]>([]);
  const [activeAssessmentId, setActiveAssessmentId] = useState('');
  const [detail, setDetail] = useState<ThreatAssessmentDetail | null>(null);
  const [diagram, setDiagram] = useState<ThreatDiagramPayload | null>(null);

  // Assessment run options
  const [runIncludeInternal, setRunIncludeInternal] = useState(true);
  const [runSnapshotId, setRunSnapshotId] = useState('');
  const [diagramIncludeInternal, setDiagramIncludeInternal] = useState(true);

  // Findings filters & selection
  const [query, setQuery] = useState('');
  const [strideFilter, setStrideFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [scopeFilter, setScopeFilter] = useState<string>('ALL');
  const [hierarchyFilter, setHierarchyFilter] = useState<'all' | 'main' | 'internal'>('all');
  const [selectedFindingId, setSelectedFindingId] = useState('');

  // Triage drawer state
  const [triageStatus, setTriageStatus] = useState<FindingStatus>('confirmed');
  const [triageLikelihood, setTriageLikelihood] = useState(3);
  const [triageImpact, setTriageImpact] = useState(4);
  const [triageNote, setTriageNote] = useState('');

  // Manual finding form
  const [showManualForm, setShowManualForm] = useState(false);
  const [mfThreatId, setMfThreatId] = useState('THR-S-001');
  const [mfScope, setMfScope] = useState<ThreatScopeKind>('component');
  const [mfCompId, setMfCompId] = useState('');
  const [mfRelId, setMfRelId] = useState('');
  const [mfBoundaryId, setMfBoundaryId] = useState('');
  const [mfStatus, setMfStatus] = useState<FindingStatus>('confirmed');
  const [mfLikelihood, setMfLikelihood] = useState(3);
  const [mfImpact, setMfImpact] = useState(4);
  const [mfTitle, setMfTitle] = useState('');
  const [mfRationale, setMfRationale] = useState('');

  // Evidence & Verification test inline forms
  const [evTitle, setEvTitle] = useState('');
  const [evType, setEvType] = useState<EvidenceType>('manual_note');
  const [evSource, setEvSource] = useState('manual');
  const [evExcerpt, setEvExcerpt] = useState('');

  const [tstTitle, setTstTitle] = useState('');
  const [tstMethod, setTstMethod] = useState<VerificationTestMethod>('config_audit');
  const [tstExpected, setTstExpected] = useState('');

  // Controls & Trust Boundaries forms
  const [newCtrlId, setNewCtrlId] = useState('CTL-WAF-EDGE');
  const [newCtrlScope, setNewCtrlScope] = useState<ControlScopeKind>('component');
  const [newCtrlTarget, setNewCtrlTarget] = useState('');
  const [newCtrlStatus, setNewCtrlStatus] = useState<ControlStatus>('implemented');
  const [newCtrlEff, setNewCtrlEff] = useState(0.9);
  const [newCtrlNotes, setNewCtrlNotes] = useState('');

  const [newBndName, setNewBndName] = useState('');
  const [newBndType, setNewBndType] = useState<TrustBoundaryType>('custom');
  const [newBndMembers, setNewBndMembers] = useState<string[]>([]);
  const [newBndDesc, setNewBndDesc] = useState('');

  // What-If Control Simulation
  const [whatIfControlIds, setWhatIfControlIds] = useState<string[]>(['CTL-WAF-EDGE', 'CTL-TLS-TRANSIT']);
  const [whatIfResult, setWhatIfResult] = useState<WhatIfSimulationResponse | null>(null);

  // Security Diff
  const [diffBaseId, setDiffBaseId] = useState('');
  const [diffTargetId, setDiffTargetId] = useState('');
  const [diffResult, setDiffResult] = useState<SecurityDiffResponse | null>(null);

  // Reports
  const [reports, setReports] = useState<SecurityReportItem[]>([]);
  const [activeReport, setActiveReport] = useState<SecurityReportItem | null>(null);
  const [repFormat, setRepFormat] = useState<ReportExportFormat>('markdown');
  const [repTitle, setRepTitle] = useState('');
  const [repSections, setRepSections] = useState<string[]>(REPORT_SECTIONS.map((s) => s.key));
  const [repIncludeInternal, setRepIncludeInternal] = useState(true);
  const [repBoundaryId, setRepBoundaryId] = useState('');
  const [repIncludeAiSummary, setRepIncludeAiSummary] = useState(false);

  // Custom catalog threat
  const [showCustomThreat, setShowCustomThreat] = useState(false);
  const [ctId, setCtId] = useState('THR-CUSTOM-001');
  const [ctStride, setCtStride] = useState<StrideCategory>('I');
  const [ctTitle, setCtTitle] = useState('');
  const [ctDesc, setCtDesc] = useState('');

  const loadCatalog = useCallback(async () => {
    try {
      const cat = await api.getSecurityCatalog();
      setCatalog(cat);
      if (cat.threats.length > 0 && !cat.threats.some((t) => t.id === mfThreatId)) {
        setMfThreatId(cat.threats[0].id);
      }
      if (cat.controls.length > 0 && !cat.controls.some((c) => c.id === newCtrlId)) {
        setNewCtrlId(cat.controls[0].id);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, [mfThreatId, newCtrlId]);

  const loadAssessmentFull = useCallback(
    async (tid: string, aid: string, incInternal: boolean) => {
      if (!tid || !aid) return;
      const [det, diag] = await Promise.all([
        api.getThreatAssessment(tid, aid),
        api.getThreatDiagram(tid, aid, incInternal),
      ]);
      setDetail(det);
      onAssessmentLoaded?.(det);
      setDiagram(diag);
    },
    [onAssessmentLoaded]
  );

  const loadTwinSecurity = useCallback(async () => {
    if (!hasTwin || !twinId) {
      setAssessments([]);
      setDetail(null);
      setDiagram(null);
      setReports([]);
      return;
    }
    setBusy(true);
    setError('');
    try {
      const [list, repList] = await Promise.all([
        api.listThreatAssessments(twinId),
        api.listSecurityReports(twinId),
      ]);
      setAssessments(list);
      setReports(repList);
      if (list.length > 0) {
        const nextId = list.some((a) => a.id === activeAssessmentId) ? activeAssessmentId : list[0].id;
        setActiveAssessmentId(nextId);
        await loadAssessmentFull(twinId, nextId, diagramIncludeInternal);
        if (list.length >= 2) {
          setDiffBaseId((prev) => prev || list[1].id);
          setDiffTargetId((prev) => prev || list[0].id);
        } else {
          setDiffBaseId(list[0].id);
          setDiffTargetId(list[0].id);
        }
      } else {
        setActiveAssessmentId('');
        setDetail(null);
        setDiagram(null);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, [hasTwin, twinId, activeAssessmentId, diagramIncludeInternal, loadAssessmentFull]);

  useEffect(() => {
    void loadCatalog();
  }, [loadCatalog]);

  useEffect(() => {
    setActiveAssessmentId('');
    setSelectedFindingId('');
    setDiffResult(null);
    setWhatIfResult(null);
    setActiveReport(null);
    void loadTwinSecurity();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [twinId, hasTwin]);

  const selectedFinding: ThreatFindingItem | null = useMemo(() => {
    if (!detail) return null;
    return detail.findings.find((f) => f.id === selectedFindingId) ?? null;
  }, [detail, selectedFindingId]);

  useEffect(() => {
    if (selectedFinding) {
      setTriageStatus(selectedFinding.status);
      setTriageLikelihood(selectedFinding.likelihood);
      setTriageImpact(selectedFinding.impact);
      setTriageNote(selectedFinding.triage_note || '');
    }
  }, [selectedFinding]);

  const filteredFindings = useMemo(() => {
    if (!detail) return [];
    const q = query.trim().toLowerCase();
    return detail.findings.filter((f) => {
      if (strideFilter !== 'ALL' && f.stride_category !== strideFilter) return false;
      if (statusFilter !== 'ALL' && f.status !== statusFilter) return false;
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
      if (scopeFilter !== 'ALL' && f.scope_kind !== scopeFilter) return false;
      if (hierarchyFilter === 'main' && f.is_internal_resource) return false;
      if (hierarchyFilter === 'internal' && !f.is_internal_resource) return false;
      if (q) {
        const hay = `${f.code} ${f.title} ${f.threat_id} ${f.rule_id || ''} ${f.target_component_name || ''} ${f.target_component_code || ''} ${f.rationale}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [detail, query, strideFilter, statusFilter, severityFilter, scopeFilter, hierarchyFilter]);

  const selectedFindingEvidences = useMemo(
    () => (detail && selectedFinding ? detail.evidences.filter((e) => e.finding_id === selectedFinding.id) : []),
    [detail, selectedFinding]
  );

  const selectedFindingTests = useMemo(
    () => (detail && selectedFinding ? detail.verification_tests.filter((t) => t.finding_id === selectedFinding.id) : []),
    [detail, selectedFinding]
  );

  const runAction = async (fn: () => Promise<void>, okMsg?: string) => {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await fn();
      if (okMsg) setNotice(okMsg);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleRunAssessment = async (saveFirst = false) => {
    await runAction(async () => {
      if (saveFirst && dirty) {
        await onSaveModel();
      }
      const res = await api.runThreatAssessment(twinId, {
        snapshot_id: runSnapshotId || null,
        include_internal_resources: runIncludeInternal,
        created_by: 'analyst',
      });
      const list = await api.listThreatAssessments(twinId);
      setAssessments(list);
      setActiveAssessmentId(res.assessment.id);
      setDetail(res);
      onAssessmentLoaded?.(res);
      const diag = await api.getThreatDiagram(twinId, res.assessment.id, diagramIncludeInternal);
      setDiagram(diag);
      if (list.length >= 2) {
        setDiffBaseId(list[1].id);
        setDiffTargetId(list[0].id);
      }
    }, 'Zakończono deterministyczną analizę Threat Modeling (STRIDE).');
  };

  const handleSwitchAssessment = async (aid: string) => {
    setActiveAssessmentId(aid);
    await runAction(async () => {
      await loadAssessmentFull(twinId, aid, diagramIncludeInternal);
    });
  };

  const handleToggleDiagramInternal = async (inc: boolean) => {
    setDiagramIncludeInternal(inc);
    if (activeAssessmentId) {
      await runAction(async () => {
        const diag = await api.getThreatDiagram(twinId, activeAssessmentId, inc);
        setDiagram(diag);
      });
    }
  };

  const handleSaveTriage = async () => {
    if (!selectedFinding || !activeAssessmentId) return;
    await runAction(async () => {
      await api.triageThreatFinding(twinId, selectedFinding.id, {
        status: triageStatus,
        likelihood: triageLikelihood,
        impact: triageImpact,
        triage_note: triageNote,
        updated_by: 'analyst',
      });
      await loadAssessmentFull(twinId, activeAssessmentId, diagramIncludeInternal);
    }, `Zaktualizowano klasyfikację ustalenia ${selectedFinding.code}.`);
  };

  const handleAiExplain = async () => {
    if (!selectedFinding || !activeAssessmentId) return;
    await runAction(async () => {
      await api.aiExplainFinding(twinId, selectedFinding.id, { provider: 'local' });
      await loadAssessmentFull(twinId, activeAssessmentId, diagramIncludeInternal);
    }, `Wygenerowano pomocniczą interpretację dla ${selectedFinding.code} (tryb lokalny bez LLM).`);
  };

  const handleCreateManualFinding = async () => {
    await runAction(async () => {
      const created = await api.createManualThreatFinding(twinId, {
        assessment_id: activeAssessmentId || null,
        threat_id: mfThreatId,
        scope_kind: mfScope,
        target_component_id: mfScope === 'component' ? mfCompId || null : null,
        target_relationship_id: mfScope === 'relationship' || mfScope === 'data_flow' ? mfRelId || null : null,
        target_boundary_id: mfScope === 'trust_boundary' ? mfBoundaryId || null : null,
        status: mfStatus,
        likelihood: mfLikelihood,
        impact: mfImpact,
        title: mfTitle.trim() || null,
        rationale: mfRationale.trim(),
        created_by: 'analyst',
      });
      setShowManualForm(false);
      setMfTitle('');
      setMfRationale('');
      setActiveAssessmentId(created.assessment_id);
      const list = await api.listThreatAssessments(twinId);
      setAssessments(list);
      await loadAssessmentFull(twinId, created.assessment_id, diagramIncludeInternal);
      setSelectedFindingId(created.id);
    }, 'Przypisano ręczne zagrożenie do modelu.');
  };

  const handleAddEvidence = async () => {
    if (!selectedFinding || !evTitle.trim() || !activeAssessmentId) return;
    await runAction(async () => {
      await api.createSecurityEvidence(twinId, {
        finding_id: selectedFinding.id,
        component_id: selectedFinding.target_component_id,
        evidence_type: evType,
        title: evTitle.trim(),
        source: evSource.trim() || 'manual',
        content_excerpt: evExcerpt.trim(),
        collected_by: 'analyst',
      });
      setEvTitle('');
      setEvExcerpt('');
      await loadAssessmentFull(twinId, activeAssessmentId, diagramIncludeInternal);
    }, 'Dodano dowód audytowy.');
  };

  const handleAddVerificationTest = async (recId?: string, findingId?: string, customTitle?: string, customExpected?: string) => {
    const titleVal = (customTitle ?? tstTitle).trim();
    if (!titleVal || !activeAssessmentId) return;
    await runAction(async () => {
      await api.createVerificationTest(twinId, {
        recommendation_id: recId || null,
        finding_id: findingId || null,
        title: titleVal,
        test_method: tstMethod,
        expected_result: (customExpected ?? tstExpected).trim() || 'Potwierdzenie wdrożenia zabezpieczenia zgodnie z kryteriami.',
      });
      if (!customTitle) {
        setTstTitle('');
        setTstExpected('');
      }
      await loadAssessmentFull(twinId, activeAssessmentId, diagramIncludeInternal);
    }, 'Utworzono test weryfikacyjny w stanie początkowym „not_run”.');
  };

  const handleUpdateTestStatus = async (testId: string, status: VerificationTestStatus) => {
    if (!activeAssessmentId) return;
    await runAction(async () => {
      await api.updateVerificationTest(twinId, testId, {
        status,
        result_notes: `Zaktualizowano status testu na ${status}.`,
        executed_by: 'analyst',
      });
      await loadAssessmentFull(twinId, activeAssessmentId, diagramIncludeInternal);
    });
  };

  const handleCreateControl = async () => {
    await runAction(async () => {
      await api.createSecurityControl(twinId, {
        control_id: newCtrlId,
        scope_kind: newCtrlScope,
        target_id: newCtrlScope === 'twin' ? null : newCtrlTarget || null,
        status: newCtrlStatus,
        source: 'manual',
        source_detail: 'Zadeklarowano ręcznie w Security Center',
        effectiveness: newCtrlEff,
        notes: newCtrlNotes.trim(),
      });
      setNewCtrlNotes('');
      if (activeAssessmentId) {
        await loadAssessmentFull(twinId, activeAssessmentId, diagramIncludeInternal);
      }
    }, 'Zapisano zabezpieczenie w rejestrze (uruchom ponownie analizę, aby przeliczyć ryzyko).');
  };

  const handleCreateBoundary = async () => {
    if (!newBndName.trim()) return;
    await runAction(async () => {
      await api.createTrustBoundary(twinId, {
        name: newBndName.trim(),
        boundary_type: newBndType,
        member_component_ids: newBndMembers,
        description: newBndDesc.trim(),
      });
      setNewBndName('');
      setNewBndMembers([]);
      setNewBndDesc('');
      if (activeAssessmentId) {
        await loadAssessmentFull(twinId, activeAssessmentId, diagramIncludeInternal);
      }
    }, 'Utworzono granicę zaufania.');
  };

  const handleRunWhatIf = async () => {
    if (!activeAssessmentId || whatIfControlIds.length === 0) return;
    await runAction(async () => {
      const res = await api.simulateSecurityControls(
        twinId,
        activeAssessmentId,
        whatIfControlIds.map((cid) => ({
          control_id: cid,
          scope_kind: 'twin',
          target_id: null,
          status: 'implemented',
          effectiveness: 0.9,
        }))
      );
      setWhatIfResult(res);
    }, 'Przeliczono symulację wdrożenia zabezpieczeń (what-if, bez modyfikacji modelu).');
  };

  const handleRunDiff = async () => {
    if (!diffBaseId || !diffTargetId) return;
    await runAction(async () => {
      const res = await api.diffThreatAssessments(twinId, diffBaseId, diffTargetId);
      setDiffResult(res);
    });
  };

  const handleGenerateReport = async () => {
    if (!activeAssessmentId) return;
    await runAction(async () => {
      const rep = await api.generateSecurityReport(twinId, {
        assessment_id: activeAssessmentId,
        title: repTitle.trim() || null,
        export_format: repFormat,
        sections: repSections,
        include_internal_resources: repIncludeInternal,
        boundary_id: repBoundaryId || null,
        include_ai_summary: repIncludeAiSummary,
        ai_provider: 'local',
      });
      setActiveReport(rep);
      setReports(await api.listSecurityReports(twinId));
    }, `Wygenerowano raport bezpieczeństwa (${repFormat.toUpperCase()}).`);
  };

  const handleDownloadReport = (rep: SecurityReportItem) => {
    if (!rep.content) return;
    const extMap: Record<ReportExportFormat, { ext: string; mime: string }> = {
      markdown: { ext: 'md', mime: 'text/markdown' },
      html: { ext: 'html', mime: 'text/html' },
      json: { ext: 'json', mime: 'application/json' },
      csv: { ext: 'csv', mime: 'text/csv' },
    };
    const meta = extMap[rep.export_format] || extMap.markdown;
    const safeName = `${twinName || 'infratwin'}-security-rev${rep.model_revision}.${meta.ext}`;
    downloadTextFile(safeName, rep.content, meta.mime);
  };

  const handleCreateCustomThreat = async () => {
    if (!ctId.trim() || !ctTitle.trim()) return;
    await runAction(async () => {
      await api.createCustomThreat({
        id: ctId.trim(),
        stride_category: ctStride,
        title: ctTitle.trim(),
        description: ctDesc.trim(),
        scope_kinds: ['component', 'relationship', 'data_flow', 'trust_boundary', 'architecture_fragment'],
      });
      setShowCustomThreat(false);
      setCtTitle('');
      setCtDesc('');
      await loadCatalog();
    }, `Dodano niestandardowe zagrożenie ${ctId.trim()} do katalogu.`);
  };

  if (!hasTwin || !twinId) {
    return (
      <div className="sec-empty-workspace">
        <Shield size={36} />
        <h2>Security Center - Threat Modeling (STRIDE)</h2>
        <p>Wybierz lub utwórz projekt, środowisko i wariant modelu w pasku nawigacji, aby uruchomić analizę zagrożeń.</p>
      </div>
    );
  }

  const summary = detail?.assessment.summary;

  return (
    <div className="sec-workspace">
      {/* Top Toolbar */}
      <div className="sec-topbar">
        <div className="sec-topbar-left">
          <div className="sec-title-group">
            <ShieldCheck size={18} className="sec-accent-icon" />
            <div>
              <h2>Security Center - Threat Modeling</h2>
              <small>
                Model: <b>{twinName}</b> (rew. {revision})
                {catalog && ` · Katalog YAML v${catalog.catalog.version} (${catalog.threats.length} zagrożeń, ${catalog.controls.length} zabezpieczeń, ${catalog.rules.length} reguł)`}
              </small>
            </div>
          </div>

          {assessments.length > 0 && (
            <label className="sec-inline-field">
              <span>Analiza / Rewizja</span>
              <select
                value={activeAssessmentId}
                onChange={(e) => void handleSwitchAssessment(e.target.value)}
                disabled={busy}
              >
                {assessments.map((a) => (
                  <option key={a.id} value={a.id}>
                    rew. {a.model_revision} · {a.summary.total_findings} ustaleń · kat. v{a.catalog_version} ({a.created_at?.slice(0, 16).replace('T', ' ')})
                  </option>
                ))}
              </select>
            </label>
          )}
        </div>

        <div className="sec-topbar-actions">
          <label className="sec-toggle">
            <input
              type="checkbox"
              checked={runIncludeInternal}
              onChange={(e) => setRunIncludeInternal(e.target.checked)}
            />
            Zasoby blueprintów
          </label>
          {snapshots.length > 0 && (
            <select
              className="sec-compact-select"
              value={runSnapshotId}
              onChange={(e) => setRunSnapshotId(e.target.value)}
              title="Opcjonalnie uruchom analizę dla zapisanego snapshotu"
            >
              <option value="">Bieżąca rewizja ({revision})</option>
              {snapshots.map((s) => (
                <option key={s.id} value={s.id}>
                  Snapshot: {s.name} (rew. {s.revision})
                </option>
              ))}
            </select>
          )}
          {dirty ? (
            <button
              type="button"
              className="btn-primary"
              disabled={busy}
              onClick={() => void handleRunAssessment(true)}
            >
              <Play size={14} /> Zapisz model i uruchom analizę
            </button>
          ) : (
            <button
              type="button"
              className="btn-primary"
              disabled={busy}
              onClick={() => void handleRunAssessment(false)}
            >
              <Play size={14} /> Uruchom analizę STRIDE
            </button>
          )}
        </div>
      </div>

      {(error || notice) && (
        <div className={error ? 'toast toast-error' : 'toast toast-ok'}>
          <span>{error || notice}</span>
          <button type="button" onClick={() => { setError(''); setNotice(''); }}>✕</button>
        </div>
      )}

      {/* KPI Summary Bar */}
      {summary && (
        <div className="sec-kpi-strip">
          <div className="sec-kpi sec-kpi-crit">
            <span>Potwierdzone</span>
            <strong>{summary.by_status.confirmed ?? 0}</strong>
          </div>
          <div className="sec-kpi sec-kpi-warn">
            <span>Do weryfikacji</span>
            <strong>{summary.by_status.needs_verification ?? 0}</strong>
          </div>
          <div className="sec-kpi sec-kpi-info">
            <span>Potencjalne</span>
            <strong>{summary.by_status.potential ?? 0}</strong>
          </div>
          <div className="sec-kpi sec-kpi-ok">
            <span>Ograniczone</span>
            <strong>{summary.by_status.mitigated ?? 0}</strong>
          </div>
          <div className="sec-kpi">
            <span>Zaakceptowane</span>
            <strong>{summary.by_status.accepted_risk ?? 0}</strong>
          </div>
          <div className="sec-kpi">
            <span>Ryzyko (W → R)</span>
            <strong>{summary.total_inherent_risk} → {summary.total_residual_risk}</strong>
            <small>-{summary.risk_reduction_pct}%</small>
          </div>
          <div className="sec-kpi">
            <span>Pokrycie zabezp.</span>
            <strong>{summary.control_coverage_pct}%</strong>
            <small>{summary.trust_boundary_count} granic zaufania</small>
          </div>
        </div>
      )}

      {/* Sub-tabs */}
      <div className="sec-subtabs" role="tablist">
        <button
          type="button"
          className={`sec-subtab${subTab === 'findings' ? ' active' : ''}`}
          onClick={() => setSubTab('findings')}
        >
          <AlertTriangle size={14} /> Rejestr zagrożeń {detail ? `(${detail.findings.length})` : ''}
        </button>
        <button
          type="button"
          className={`sec-subtab${subTab === 'diagrams' ? ' active' : ''}`}
          onClick={() => setSubTab('diagrams')}
        >
          <MapIcon size={14} /> Diagramy Threat Modeling (5 widoków)
        </button>
        <button
          type="button"
          className={`sec-subtab${subTab === 'recommendations' ? ' active' : ''}`}
          onClick={() => setSubTab('recommendations')}
        >
          <ClipboardCheck size={14} /> Zalecenia {detail ? `(${detail.recommendations.length})` : ''}
        </button>
        <button
          type="button"
          className={`sec-subtab${subTab === 'controls' ? ' active' : ''}`}
          onClick={() => setSubTab('controls')}
        >
          <Lock size={14} /> Zabezpieczenia i Granice {detail ? `(${detail.controls.length})` : ''}
        </button>
        <button
          type="button"
          className={`sec-subtab${subTab === 'diff' ? ' active' : ''}`}
          onClick={() => setSubTab('diff')}
        >
          <GitCompare size={14} /> Porównanie rewizji
        </button>
        <button
          type="button"
          className={`sec-subtab${subTab === 'reports' ? ' active' : ''}`}
          onClick={() => setSubTab('reports')}
        >
          <FileText size={14} /> Raporty ({reports.length})
        </button>
        <button
          type="button"
          className={`sec-subtab${subTab === 'catalog' ? ' active' : ''}`}
          onClick={() => setSubTab('catalog')}
        >
          <BookOpen size={14} /> Katalog YAML
        </button>
      </div>

      {/* Main Content */}
      <div className="sec-content">
        {!detail && subTab !== 'catalog' ? (
          <div className="sec-empty-card">
            <Shield size={32} />
            <h3>Brak uruchomionej analizy dla tego modelu</h3>
            <p>
              Kliknij <strong>„Uruchom analizę STRIDE”</strong>, aby deterministycznie ocenić komponenty,
              zasoby wewnętrzne blueprintów, relacje, przepływy danych oraz granice zaufania (bez wymagania LLM).
            </p>
            <button
              type="button"
              className="btn-primary"
              disabled={busy}
              onClick={() => void handleRunAssessment(dirty)}
            >
              <Play size={14} /> {dirty ? 'Zapisz model i uruchom pierwszą analizę' : 'Uruchom pierwszą analizę'}
            </button>
          </div>
        ) : null}

        {/* ==================== SUBTAB 1: FINDINGS REGISTRY ==================== */}
        {subTab === 'findings' && detail && (
          <div className="sec-split-layout">
            <div className="sec-main-col">
              <div className="sec-filter-bar">
                <input
                  type="text"
                  placeholder="Szukaj po kodzie T001, nazwie komponentu, regule..."
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
                <select value={strideFilter} onChange={(e) => setStrideFilter(e.target.value)}>
                  <option value="ALL">STRIDE: Wszystkie</option>
                  {Object.entries(STRIDE_META).map(([k, v]) => (
                    <option key={k} value={k}>{k} - {v.name}</option>
                  ))}
                </select>
                <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                  <option value="ALL">Status: Wszystkie</option>
                  {Object.entries(STATUS_META).map(([k, v]) => (
                    <option key={k} value={k}>{v.label}</option>
                  ))}
                </select>
                <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
                  <option value="ALL">Krytyczność: Wszystkie</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
                <select value={scopeFilter} onChange={(e) => setScopeFilter(e.target.value)}>
                  <option value="ALL">Zakres: Wszystkie</option>
                  <option value="component">Komponent</option>
                  <option value="relationship">Relacja</option>
                  <option value="data_flow">Przepływ danych</option>
                  <option value="trust_boundary">Granica zaufania</option>
                  <option value="architecture_fragment">Fragment architektury</option>
                </select>
                <select
                  value={hierarchyFilter}
                  onChange={(e) => setHierarchyFilter(e.target.value as 'all' | 'main' | 'internal')}
                >
                  <option value="all">Poziom: Wszystkie</option>
                  <option value="main">Komponenty główne (C001)</option>
                  <option value="internal">Zasoby blueprintów (C001.1)</option>
                </select>
                <button
                  type="button"
                  className="btn-primary btn-xs"
                  onClick={() => setShowManualForm((v) => !v)}
                >
                  <Plus size={13} /> Przypisz zagrożenie
                </button>
              </div>

              {showManualForm && catalog && (
                <div className="sec-inline-form">
                  <h4>Ręczne przypisanie zagrożenia do komponentu / relacji / granicy / architektury</h4>
                  <div className="sec-form-grid">
                    <label>
                      Zagrożenie z katalogu
                      <select value={mfThreatId} onChange={(e) => setMfThreatId(e.target.value)}>
                        {catalog.threats.map((t) => (
                          <option key={t.id} value={t.id}>
                            [{t.stride_category}] {t.id} - {t.title}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Zakres przypisania
                      <select value={mfScope} onChange={(e) => setMfScope(e.target.value as ThreatScopeKind)}>
                        <option value="component">Komponent / zasób blueprintu</option>
                        <option value="relationship">Relacja</option>
                        <option value="data_flow">Przepływ danych</option>
                        <option value="trust_boundary">Granica zaufania</option>
                        <option value="architecture_fragment">Fragment architektury</option>
                      </select>
                    </label>
                    {mfScope === 'component' && (
                      <label>
                        Komponent docelowy
                        <select value={mfCompId} onChange={(e) => setMfCompId(e.target.value)}>
                          <option value="">-- wybierz --</option>
                          {model.components.map((c) => (
                            <option key={c.id} value={c.id}>
                              {detail.component_codes[c.id] || ''} {c.name} ({c.type_key})
                            </option>
                          ))}
                        </select>
                      </label>
                    )}
                    {(mfScope === 'relationship' || mfScope === 'data_flow') && (
                      <label>
                        Relacja / Przepływ
                        <select value={mfRelId} onChange={(e) => setMfRelId(e.target.value)}>
                          <option value="">-- wybierz --</option>
                          {model.relationships.map((r) => (
                            <option key={r.id} value={r.id}>
                              {r.source} -[{r.type_key}]-&gt; {r.target}
                            </option>
                          ))}
                        </select>
                      </label>
                    )}
                    {mfScope === 'trust_boundary' && (
                      <label>
                        Granica zaufania
                        <select value={mfBoundaryId} onChange={(e) => setMfBoundaryId(e.target.value)}>
                          <option value="">-- wybierz --</option>
                          {detail.boundaries.map((b) => (
                            <option key={b.id} value={b.id}>
                              {b.code}: {b.name}
                            </option>
                          ))}
                        </select>
                      </label>
                    )}
                    <label>
                      Status
                      <select value={mfStatus} onChange={(e) => setMfStatus(e.target.value as FindingStatus)}>
                        {Object.entries(STATUS_META).map(([k, v]) => (
                          <option key={k} value={k}>{v.label}</option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Prawdopodobieństwo (1-5)
                      <input type="number" min={1} max={5} value={mfLikelihood} onChange={(e) => setMfLikelihood(Number(e.target.value))} />
                    </label>
                    <label>
                      Wpływ (1-5)
                      <input type="number" min={1} max={5} value={mfImpact} onChange={(e) => setMfImpact(Number(e.target.value))} />
                    </label>
                    <label className="sec-span-2">
                      Tytuł (opcjonalny)
                      <input type="text" value={mfTitle} onChange={(e) => setMfTitle(e.target.value)} placeholder="Domyślnie tytuł zagrożenia z katalogu" />
                    </label>
                    <label className="sec-span-2">
                      Uzasadnienie
                      <textarea rows={2} value={mfRationale} onChange={(e) => setMfRationale(e.target.value)} placeholder="Opisz kontekst i warunek wystąpienia zagrożenia..." />
                    </label>
                  </div>
                  <div className="sec-form-actions">
                    <button type="button" className="btn-primary btn-xs" disabled={busy} onClick={() => void handleCreateManualFinding()}>
                      Zapisz ustalenie
                    </button>
                    <button type="button" className="btn-xs" onClick={() => setShowManualForm(false)}>Anuluj</button>
                  </div>
                </div>
              )}

              <div className="sec-table-wrap">
                <table className="sec-table">
                  <thead>
                    <tr>
                      <th>Kod</th>
                      <th>STRIDE</th>
                      <th>Status</th>
                      <th>Kryt.</th>
                      <th>Cel (C001)</th>
                      <th>Tytuł ustalenia</th>
                      <th>Ryzyko W→R</th>
                      <th>Reguła</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredFindings.length === 0 ? (
                      <tr>
                        <td colSpan={8} className="sec-muted" style={{ textAlign: 'center', padding: 20 }}>
                          Brak ustaleń pasujących do wybranych filtrów.
                        </td>
                      </tr>
                    ) : (
                      filteredFindings.map((f) => (
                        <tr
                          key={f.id}
                          className={selectedFindingId === f.id ? 'is-selected' : ''}
                          onClick={() => setSelectedFindingId(f.id)}
                        >
                          <td><span className="sec-code-pill">{f.code}</span></td>
                          <td><span className="sec-stride-pill" title={f.stride_label}>{f.stride_category}</span></td>
                          <td>
                            <span className={`sec-badge ${STATUS_META[f.status]?.cls || ''}`}>
                              {STATUS_META[f.status]?.label || f.status}
                            </span>
                          </td>
                          <td>
                            <span className={`sec-sev sec-sev-${f.severity}`}>{f.severity}</span>
                          </td>
                          <td>
                            <div className="sec-target-cell">
                              {f.target_component_code ? (
                                <span className={`sec-code-pill${f.is_internal_resource ? ' is-internal' : ''}`}>
                                  {f.target_component_code}
                                </span>
                              ) : f.target_boundary_code ? (
                                <span className="sec-code-pill">{f.target_boundary_code}</span>
                              ) : (
                                <span className="sec-chip sec-chip-muted">ARCH</span>
                              )}
                              <span>{f.target_component_name || f.target_boundary_name || f.scope_kind}</span>
                            </div>
                          </td>
                          <td>
                            <div className="sec-finding-title">{f.title}</div>
                            {f.missing_inputs.length > 0 && (
                              <small className="sec-missing-hint">
                                Braki: {f.missing_inputs.map((m) => m.field).join(', ')}
                              </small>
                            )}
                          </td>
                          <td>
                            <b>{f.inherent_risk_score}</b> → <b className="sec-res-num">{f.residual_risk_score}</b>
                          </td>
                          <td>
                            <code>{f.rule_id || 'MANUAL'}</code>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Right Detail Drawer */}
            <aside className="sec-detail-drawer">
              {!selectedFinding ? (
                <div className="sec-empty-drawer">
                  <Filter size={26} />
                  <p>Wybierz ustalenie z tabeli po lewej, aby zobaczyć ślad audytowy, brakujące dane, mapowania CWE/MITRE, triage, dowody i testy weryfikacyjne.</p>
                </div>
              ) : (
                <div className="sec-drawer-body">
                  <div className="sec-drawer-head">
                    <div className="sec-drawer-codes">
                      <span className="sec-code-pill">{selectedFinding.code}</span>
                      <span className="sec-stride-pill">{selectedFinding.stride_category}</span>
                      <span className={`sec-sev sec-sev-${selectedFinding.severity}`}>{selectedFinding.severity}</span>
                      <span className={`sec-badge ${STATUS_META[selectedFinding.status]?.cls || ''}`}>
                        {selectedFinding.status_label}
                      </span>
                    </div>
                    {selectedFinding.rule_id === null && (
                      <button
                        type="button"
                        className="icon-btn icon-btn-danger"
                        title="Usuń ręczne ustalenie"
                        onClick={() =>
                          void runAction(async () => {
                            await api.deleteThreatFinding(twinId, selectedFinding.id);
                            setSelectedFindingId('');
                            await loadAssessmentFull(twinId, activeAssessmentId, diagramIncludeInternal);
                          }, 'Usunięto ręczne ustalenie.')
                        }
                      >
                        <Trash2 size={13} />
                      </button>
                    )}
                  </div>

                  <h3>{selectedFinding.title}</h3>
                  <p className="sec-rationale">{selectedFinding.rationale}</p>

                  {selectedFinding.target_component_id && (
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() => onFocusComponent(selectedFinding.target_component_id!)}
                    >
                      Pokaż {selectedFinding.target_component_code} ({selectedFinding.target_component_name}) w edytorze
                    </button>
                  )}

                  {/* Missing Inputs Warning Box */}
                  {selectedFinding.missing_inputs.length > 0 && (
                    <div className="sec-callout-warn">
                      <strong>Wymagana weryfikacja - brakujące dane wejściowe</strong>
                      <p>Brak pola w modelu nie oznacza automatycznie braku zabezpieczenia. Zweryfikuj:</p>
                      <ul>
                        {selectedFinding.missing_inputs.map((m, idx) => (
                          <li key={idx}>
                            <code>{m.field}</code> - {m.label || m.reason}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Audit Trail */}
                  <div className="sec-section-box">
                    <h4>Ślad audytowy i źródło</h4>
                    <div className="sec-kv"><span>Reguła</span><code>{selectedFinding.rule_id || 'Ręczne'} (v{selectedFinding.rule_version})</code></div>
                    <div className="sec-kv"><span>Katalog</span><code>v{selectedFinding.catalog_version}</code></div>
                    <div className="sec-kv"><span>Zakres</span><b>{selectedFinding.scope_kind}{selectedFinding.is_internal_resource ? ` (blueprint ${selectedFinding.parent_component_code})` : ''}</b></div>
                    <div className="sec-kv"><span>Źródła danych</span><span>{selectedFinding.data_sources.join(', ')}</span></div>
                    <details className="sec-details-json">
                      <summary>Dane wejściowe ocenione przez silnik</summary>
                      <pre>{JSON.stringify(selectedFinding.evaluated_inputs, null, 2)}</pre>
                    </details>
                  </div>

                  {/* Standards Mappings */}
                  {Object.keys(selectedFinding.mappings || {}).length > 0 && (
                    <div className="sec-section-box">
                      <h4>Mapowania standardów (CWE / CAPEC / MITRE / OWASP / CIS)</h4>
                      <div className="sec-mappings-grid">
                        {Object.entries(selectedFinding.mappings).map(([k, vals]) => (
                          vals && vals.length > 0 ? (
                            <div key={k} className="sec-map-row">
                              <span className="sec-map-key">{k.toUpperCase()}</span>
                              <div className="sec-map-vals">
                                {vals.map((v) => <span key={v} className="sec-chip sec-chip-muted">{v}</span>)}
                              </div>
                            </div>
                          ) : null
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Matched Controls */}
                  <div className="sec-section-box">
                    <h4>Powiązane zabezpieczenia ({selectedFinding.matched_controls.length})</h4>
                    {selectedFinding.matched_controls.length === 0 ? (
                      <p className="sec-muted">Brak wykrytych zabezpieczeń przypisanych do tej reguły.</p>
                    ) : (
                      selectedFinding.matched_controls.map((c, idx) => (
                        <div key={idx} className="sec-ctrl-mini">
                          <span className="sec-code-pill">{c.code}</span>
                          <span>{c.title}</span>
                          <span className={`sec-chip ${c.status === 'implemented' ? 'sec-chip-ok' : c.status === 'missing' ? 'sec-chip-crit' : 'sec-chip-warn'}`}>
                            {c.status}
                          </span>
                        </div>
                      ))
                    )}
                  </div>

                  {/* Triage Form */}
                  <div className="sec-section-box">
                    <h4>Klasyfikacja i Triage (przenoszone między rewizjami)</h4>
                    <div className="sec-form-grid">
                      <label className="sec-span-2">
                        Status ustalenia
                        <select value={triageStatus} onChange={(e) => setTriageStatus(e.target.value as FindingStatus)}>
                          {Object.entries(STATUS_META).map(([k, v]) => (
                            <option key={k} value={k}>{v.label}</option>
                          ))}
                        </select>
                      </label>
                      <label>
                        Prawdop. (1-5)
                        <input type="number" min={1} max={5} value={triageLikelihood} onChange={(e) => setTriageLikelihood(Number(e.target.value))} />
                      </label>
                      <label>
                        Wpływ (1-5)
                        <input type="number" min={1} max={5} value={triageImpact} onChange={(e) => setTriageImpact(Number(e.target.value))} />
                      </label>
                      <label className="sec-span-2">
                        Notatka / uzasadnienie decyzji (np. akceptacji ryzyka)
                        <textarea rows={2} value={triageNote} onChange={(e) => setTriageNote(e.target.value)} />
                      </label>
                    </div>
                    <div className="sec-form-actions">
                      <button type="button" className="btn-primary btn-xs" disabled={busy} onClick={() => void handleSaveTriage()}>
                        Zapisz klasyfikację
                      </button>
                      <button type="button" className="btn-xs" disabled={busy} onClick={() => void handleAiExplain()}>
                        <Sparkles size={12} /> Interpretuj (pomocniczo)
                      </button>
                    </div>
                    {selectedFinding.ai_interpretation && (
                      <div className="sec-ai-note">
                        <small>Komentarz pomocniczy (nie modyfikuje ustaleń deterministycznych):</small>
                        <pre>{selectedFinding.ai_interpretation}</pre>
                      </div>
                    )}
                  </div>

                  {/* Evidences */}
                  <div className="sec-section-box">
                    <h4>Dowody audytowe ({selectedFindingEvidences.length})</h4>
                    {selectedFindingEvidences.map((ev) => (
                      <div key={ev.id} className="sec-item-row">
                        <div>
                          <strong>{ev.title}</strong>
                          <small> [{ev.evidence_type}] · {ev.source}</small>
                          {ev.content_excerpt && <p>{ev.content_excerpt}</p>}
                        </div>
                        <button
                          type="button"
                          className="icon-btn icon-btn-danger"
                          onClick={() =>
                            void runAction(async () => {
                              await api.deleteSecurityEvidence(twinId, ev.id);
                              await loadAssessmentFull(twinId, activeAssessmentId, diagramIncludeInternal);
                            })
                          }
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    ))}
                    <div className="sec-mini-form">
                      <input type="text" placeholder="Tytuł dowodu (np. Zrzut konfiguracji TLS)" value={evTitle} onChange={(e) => setEvTitle(e.target.value)} />
                      <div className="sec-mini-row">
                        <select value={evType} onChange={(e) => setEvType(e.target.value as EvidenceType)}>
                          <option value="manual_note">Notatka</option>
                          <option value="config_extract">Fragment konfiguracji</option>
                          <option value="discovery_output">Wynik discovery</option>
                          <option value="ticket_ref">Zgłoszenie / Ticket</option>
                          <option value="audit_artifact">Artefakt audytowy</option>
                        </select>
                        <input type="text" placeholder="Źródło" value={evSource} onChange={(e) => setEvSource(e.target.value)} />
                      </div>
                      <textarea rows={2} placeholder="Treść / wycinek konfiguracji..." value={evExcerpt} onChange={(e) => setEvExcerpt(e.target.value)} />
                      <button type="button" className="btn-xs" disabled={busy || !evTitle.trim()} onClick={() => void handleAddEvidence()}>
                        <Plus size={12} /> Dodaj dowód
                      </button>
                    </div>
                  </div>

                  {/* Verification Tests */}
                  <div className="sec-section-box">
                    <h4>Testy weryfikacyjne ({selectedFindingTests.length})</h4>
                    {selectedFindingTests.map((t) => (
                      <div key={t.id} className="sec-item-row">
                        <div>
                          <strong>{t.title}</strong> <small>({t.test_method})</small>
                          <div className="sec-test-status-row">
                            <select
                              value={t.status}
                              onChange={(e) => void handleUpdateTestStatus(t.id, e.target.value as VerificationTestStatus)}
                            >
                              <option value="not_run">not_run (niewykonany)</option>
                              <option value="passed">passed (zaliczony)</option>
                              <option value="failed">failed (niezaliczony)</option>
                              <option value="blocked">blocked (zablokowany)</option>
                            </select>
                          </div>
                        </div>
                        <button
                          type="button"
                          className="icon-btn icon-btn-danger"
                          onClick={() =>
                            void runAction(async () => {
                              await api.deleteVerificationTest(twinId, t.id);
                              await loadAssessmentFull(twinId, activeAssessmentId, diagramIncludeInternal);
                            })
                          }
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    ))}
                    <div className="sec-mini-form">
                      <input type="text" placeholder="Nazwa testu weryfikacyjnego..." value={tstTitle} onChange={(e) => setTstTitle(e.target.value)} />
                      <select value={tstMethod} onChange={(e) => setTstMethod(e.target.value as VerificationTestMethod)}>
                        <option value="config_audit">Audyt konfiguracji</option>
                        <option value="automated_scan">Skan automatyczny</option>
                        <option value="pentest">Test penetracyjny</option>
                        <option value="architecture_review">Przegląd architektury</option>
                        <option value="gameday">GameDay / Ćwiczenie</option>
                      </select>
                      <input type="text" placeholder="Oczekiwany wynik..." value={tstExpected} onChange={(e) => setTstExpected(e.target.value)} />
                      <button
                        type="button"
                        className="btn-xs"
                        disabled={busy || !tstTitle.trim()}
                        onClick={() => void handleAddVerificationTest(undefined, selectedFinding.id)}
                      >
                        <Plus size={12} /> Dodaj test (not_run)
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </aside>
          </div>
        )}

        {/* ==================== SUBTAB 2: 5 THREAT MODELING DIAGRAMS ==================== */}
        {subTab === 'diagrams' && detail && diagram && (
          <ThreatDiagramCanvas
            diagram={diagram}
            findings={detail.findings}
            includeInternal={diagramIncludeInternal}
            onToggleIncludeInternal={(v) => void handleToggleDiagramInternal(v)}
            onSelectFinding={(fid) => {
              setSelectedFindingId(fid);
              setSubTab('findings');
            }}
            onFocusComponentInEditor={onFocusComponent}
            onReanalyzeAttackPaths={async (params) => {
              if (!twinId || !activeAssessmentId) return null;
              return api.analyzeThreatAssessmentAttackPaths(twinId, activeAssessmentId, {
                include_internal_resources: diagramIncludeInternal,
                criteria: params.criteria,
                top_k: params.top_k,
                custom_weights: params.custom_weights,
                search_options: params.search_options,
              });
            }}
          />
        )}

        {/* ==================== SUBTAB 3: RECOMMENDATIONS ==================== */}
        {subTab === 'recommendations' && detail && (
          <div className="sec-recs-grid">
            {detail.recommendations.length === 0 ? (
              <div className="sec-empty-card">
                <CheckCircle2 size={30} />
                <h3>Brak otwartych zaleceń naprawczych</h3>
              </div>
            ) : (
              detail.recommendations.map((rec) => (
                <div key={rec.id} className="sec-rec-card">
                  <div className="sec-rec-head">
                    <div className="sec-drawer-codes">
                      <span className="sec-code-pill">{rec.code}</span>
                      <span className={`sec-sev sec-sev-${rec.priority}`}>{rec.priority}</span>
                      {rec.recommended_control_id && (
                        <span className="sec-chip sec-chip-info">{rec.recommended_control_id}</span>
                      )}
                    </div>
                    <select
                      className="sec-compact-select"
                      value={rec.status}
                      onChange={(e) =>
                        void runAction(async () => {
                          await api.updateSecurityRecommendation(twinId, rec.id, {
                            status: e.target.value as RecommendationStatus,
                          });
                          await loadAssessmentFull(twinId, activeAssessmentId, diagramIncludeInternal);
                        })
                      }
                    >
                      <option value="open">Otwarte</option>
                      <option value="in_progress">W trakcie</option>
                      <option value="verified">Zweryfikowane</option>
                      <option value="dismissed">Odrzucone</option>
                    </select>
                  </div>

                  <h4>{rec.title}</h4>
                  <p className="sec-rationale">{rec.rationale}</p>

                  <div className="sec-rec-meta">
                    <span>Powiązane zagrożenia: <b>{rec.related_finding_codes.join(', ')}</b></span>
                    <span>Redukcja ryzyka: <b>~{rec.risk_reduction_pct}%</b></span>
                    <span>Wysiłek: <b>{rec.effort_level}</b></span>
                    <span>Szac. koszt: <b>{rec.estimated_cost_pln.toLocaleString('pl-PL')} PLN</b></span>
                  </div>

                  <div className="sec-rec-cols">
                    <div>
                      <h5>Działania naprawcze</h5>
                      <ol>
                        {rec.remediation_steps.map((s, i) => <li key={i}>{s}</li>)}
                      </ol>
                    </div>
                    <div>
                      <h5>Oczekiwany efekt i kryteria weryfikacji</h5>
                      <p className="sec-muted">{rec.expected_effect}</p>
                      <ul>
                        {rec.verification_criteria.map((c, i) => <li key={i}>{c}</li>)}
                      </ul>
                      <button
                        type="button"
                        className="btn-xs"
                        onClick={() =>
                          void handleAddVerificationTest(
                            rec.id,
                            rec.related_finding_ids[0],
                            `Weryfikacja ${rec.code}: ${rec.title.slice(0, 60)}`,
                            rec.verification_criteria[0] || rec.expected_effect
                          )
                        }
                      >
                        <Plus size={12} /> Utwórz test weryfikacyjny (not_run)
                      </button>
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {/* ==================== SUBTAB 4: CONTROLS, BOUNDARIES & WHAT-IF ==================== */}
        {subTab === 'controls' && detail && catalog && (
          <div className="sec-controls-grid">
            <div className="sec-panel-card">
              <h3>Rejestr zabezpieczeń (K001)</h3>
              <div className="sec-inline-form">
                <div className="sec-form-grid">
                  <label className="sec-span-2">
                    Zabezpieczenie z katalogu
                    <select value={newCtrlId} onChange={(e) => setNewCtrlId(e.target.value)}>
                      {catalog.controls.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.id} - {c.title} ({c.layer})
                        </option>
                      ))}
                    </select>
                  </label>
                  <label>
                    Zakres
                    <select value={newCtrlScope} onChange={(e) => setNewCtrlScope(e.target.value as ControlScopeKind)}>
                      <option value="component">Komponent</option>
                      <option value="trust_boundary">Granica zaufania</option>
                      <option value="twin">Cały model</option>
                    </select>
                  </label>
                  {newCtrlScope !== 'twin' && (
                    <label>
                      Cel
                      <select value={newCtrlTarget} onChange={(e) => setNewCtrlTarget(e.target.value)}>
                        <option value="">-- wybierz --</option>
                        {newCtrlScope === 'component'
                          ? model.components.map((c) => (
                              <option key={c.id} value={c.id}>{detail.component_codes[c.id]} {c.name}</option>
                            ))
                          : detail.boundaries.map((b) => (
                              <option key={b.id} value={b.id}>{b.code} {b.name}</option>
                            ))}
                      </select>
                    </label>
                  )}
                  <label>
                    Status
                    <select value={newCtrlStatus} onChange={(e) => setNewCtrlStatus(e.target.value as ControlStatus)}>
                      <option value="implemented">Wdrożone (implemented)</option>
                      <option value="partial">Częściowe (partial)</option>
                      <option value="planned">Planowane (planned)</option>
                      <option value="missing">Brak (missing)</option>
                      <option value="unknown">Nieznane (unknown)</option>
                      <option value="not_applicable">Nie dotyczy</option>
                    </select>
                  </label>
                  <label>
                    Skuteczność (0-1)
                    <input type="number" step={0.05} min={0} max={1} value={newCtrlEff} onChange={(e) => setNewCtrlEff(Number(e.target.value))} />
                  </label>
                  <label className="sec-span-2">
                    Uwagi
                    <input type="text" value={newCtrlNotes} onChange={(e) => setNewCtrlNotes(e.target.value)} placeholder="Np. zweryfikowano w konfiguracji NGINX / WAF" />
                  </label>
                </div>
                <button type="button" className="btn-primary btn-xs" disabled={busy} onClick={() => void handleCreateControl()}>
                  <Plus size={12} /> Zapisz zabezpieczenie
                </button>
              </div>

              <div className="sec-table-wrap">
                <table className="sec-table">
                  <thead>
                    <tr>
                      <th>Kod</th>
                      <th>Zabezpieczenie</th>
                      <th>Cel</th>
                      <th>Status</th>
                      <th>Źródło</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {detail.controls.map((ci) => (
                      <tr key={ci.id}>
                        <td><span className="sec-code-pill">{ci.code}</span></td>
                        <td>
                          <b>{ci.control_title}</b>
                          <br />
                          <small className="sec-muted">{ci.control_id} · {ci.source_detail}</small>
                        </td>
                        <td>{ci.target_code ? `${ci.target_code} ${ci.target_name || ''}` : 'Cały model'}</td>
                        <td>
                          <span className={`sec-chip ${ci.status === 'implemented' ? 'sec-chip-ok' : ci.status === 'missing' ? 'sec-chip-crit' : 'sec-chip-warn'}`}>
                            {ci.status}
                          </span>
                        </td>
                        <td><code>{ci.source}</code></td>
                        <td>
                          <button
                            type="button"
                            className="icon-btn icon-btn-danger"
                            onClick={() =>
                              void runAction(async () => {
                                await api.deleteSecurityControl(twinId, ci.id);
                                await loadAssessmentFull(twinId, activeAssessmentId, diagramIncludeInternal);
                              })
                            }
                          >
                            <Trash2 size={12} />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="sec-right-stack">
              {/* What-If Control Implementation Simulator */}
              <div className="sec-panel-card">
                <h3><Sliders size={15} /> Symulator wdrożenia zabezpieczeń (What-If)</h3>
                <p className="sec-muted">
                  Wybierz hipotetyczne zabezpieczenia do przetestowania wpływu na ryzyko rezydualne i koszt wdrożenia (fundament optymalizacji cyberodporności - nie modyfikuje modelu).
                </p>
                <div className="sec-whatif-list">
                  {catalog.controls.slice(0, 12).map((c) => {
                    const checked = whatIfControlIds.includes(c.id);
                    return (
                      <label key={c.id} className="sec-toggle">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) =>
                            setWhatIfControlIds((prev) =>
                              e.target.checked ? [...prev, c.id] : prev.filter((x) => x !== c.id)
                            )
                          }
                        />
                        <span>{c.id} - {c.title} ({c.estimated_cost_pln} PLN)</span>
                      </label>
                    );
                  })}
                </div>
                <button
                  type="button"
                  className="btn-primary btn-xs"
                  style={{ marginTop: 8 }}
                  disabled={busy || whatIfControlIds.length === 0}
                  onClick={() => void handleRunWhatIf()}
                >
                  <Play size={12} /> Symuluj redukcję ryzyka
                </button>

                {whatIfResult && (
                  <div className="sec-whatif-result">
                    <div className="sec-kv"><span>Ryzyko rezydualne przed → po</span><b>{whatIfResult.before_summary.total_residual_risk} → {whatIfResult.after_summary.total_residual_risk}</b></div>
                    <div className="sec-kv"><span>Oszczędzone ryzyko</span><b className="sec-ok-text">-{whatIfResult.risk_saved_total} pkt (-{whatIfResult.risk_saved_pct}%)</b></div>
                    <div className="sec-kv"><span>Szacowany koszt wdrożenia</span><b>{whatIfResult.estimated_cost_pln.toLocaleString('pl-PL')} PLN</b></div>
                    <div className="sec-kv"><span>Efektywność (pkt ryzyka / 1000 PLN)</span><b>{whatIfResult.risk_reduction_per_1000_pln}</b></div>
                    {whatIfResult.impacted_findings.length > 0 && (
                      <div className="sec-impacted-list">
                        <small>Ustalenia objęte redukcją ({whatIfResult.impacted_findings.length}):</small>
                        {whatIfResult.impacted_findings.slice(0, 8).map((im) => (
                          <div key={im.code} className="sec-impact-row">
                            <span className="sec-code-pill">{im.code}</span>
                            <span>{im.before_status} → <b>{im.after_status}</b></span>
                            <span className="sec-ok-text">-{im.risk_saved}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Trust Boundaries */}
              <div className="sec-panel-card">
                <h3>Granice zaufania (TB01)</h3>
                <div className="sec-mini-form">
                  <input type="text" placeholder="Nazwa nowej granicy (np. Strefa PCI)" value={newBndName} onChange={(e) => setNewBndName(e.target.value)} />
                  <select value={newBndType} onChange={(e) => setNewBndType(e.target.value as TrustBoundaryType)}>
                    <option value="custom">Niestandardowa</option>
                    <option value="internet_dmz">Internet / DMZ</option>
                    <option value="app_internal">Aplikacyjna wewnętrzna</option>
                    <option value="data_restricted">Dane wrażliwe</option>
                    <option value="management">Zarządzanie</option>
                    <option value="blueprint_isolation">Izolacja blueprintu</option>
                  </select>
                  <select
                    multiple
                    size={4}
                    value={newBndMembers}
                    onChange={(e) =>
                      setNewBndMembers(Array.from(e.target.selectedOptions).map((o) => o.value))
                    }
                  >
                    {model.components.map((c) => (
                      <option key={c.id} value={c.id}>
                        {detail.component_codes[c.id]} {c.name}
                      </option>
                    ))}
                  </select>
                  <button type="button" className="btn-xs btn-primary" disabled={busy || !newBndName.trim()} onClick={() => void handleCreateBoundary()}>
                    <Plus size={12} /> Dodaj granicę zaufania
                  </button>
                </div>

                <div className="sec-boundary-list">
                  {detail.boundaries.map((b) => (
                    <div key={b.id} className="sec-item-row">
                      <div>
                        <span className="sec-code-pill">{b.code}</span> <strong>{b.name}</strong>{' '}
                        <small>({b.boundary_type}{b.auto_derived ? ' · auto' : ' · ręczna'})</small>
                        <div className="sec-muted">Komponenty: {(b.member_component_codes || []).join(', ') || 'brak'}</div>
                      </div>
                      {!b.auto_derived && (
                        <button
                          type="button"
                          className="icon-btn icon-btn-danger"
                          onClick={() =>
                            void runAction(async () => {
                              await api.deleteTrustBoundary(twinId, b.id);
                              await loadAssessmentFull(twinId, activeAssessmentId, diagramIncludeInternal);
                            })
                          }
                        >
                          <Trash2 size={12} />
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ==================== SUBTAB 5: CROSS-REVISION SECURITY DIFF ==================== */}
        {subTab === 'diff' && detail && (
          <div className="sec-panel-card">
            <h3>Porównanie wyników analiz bezpieczeństwa pomiędzy rewizjami</h3>
            <div className="sec-diff-controls">
              <label>
                Analiza bazowa (przed)
                <select value={diffBaseId} onChange={(e) => setDiffBaseId(e.target.value)}>
                  {assessments.map((a) => (
                    <option key={a.id} value={a.id}>
                      rew. {a.model_revision} · {a.summary.total_findings} ustaleń · {a.created_at?.slice(0, 16).replace('T', ' ')}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Analiza docelowa (po)
                <select value={diffTargetId} onChange={(e) => setDiffTargetId(e.target.value)}>
                  {assessments.map((a) => (
                    <option key={a.id} value={a.id}>
                      rew. {a.model_revision} · {a.summary.total_findings} ustaleń · {a.created_at?.slice(0, 16).replace('T', ' ')}
                    </option>
                  ))}
                </select>
              </label>
              <button type="button" className="btn-primary" disabled={busy || !diffBaseId || !diffTargetId} onClick={() => void handleRunDiff()}>
                <GitCompare size={14} /> Porównaj analizy
              </button>
            </div>

            {diffResult && (
              <div className="sec-diff-body">
                <div className="sec-kpi-strip">
                  <div className="sec-kpi">
                    <span>Zmiana ustaleń</span>
                    <strong>{diffResult.deltas.total_findings_delta >= 0 ? `+${diffResult.deltas.total_findings_delta}` : diffResult.deltas.total_findings_delta}</strong>
                  </div>
                  <div className="sec-kpi">
                    <span>Zmiana aktywnych</span>
                    <strong>{diffResult.deltas.active_findings_delta >= 0 ? `+${diffResult.deltas.active_findings_delta}` : diffResult.deltas.active_findings_delta}</strong>
                  </div>
                  <div className="sec-kpi">
                    <span>Delta ryzyka rezydualnego</span>
                    <strong className={diffResult.deltas.residual_risk_delta <= 0 ? 'sec-ok-text' : 'sec-crit-text'}>
                      {diffResult.deltas.residual_risk_delta > 0 ? `+${diffResult.deltas.residual_risk_delta}` : diffResult.deltas.residual_risk_delta}
                    </strong>
                  </div>
                  <div className="sec-kpi">
                    <span>Pokrycie zabezp.</span>
                    <strong>{diffResult.deltas.control_coverage_delta >= 0 ? `+${diffResult.deltas.control_coverage_delta}%` : `${diffResult.deltas.control_coverage_delta}%`}</strong>
                  </div>
                </div>

                <div className="sec-diff-cols">
                  <div>
                    <h4>Nowe zagrożenia ({diffResult.added_findings.length})</h4>
                    {diffResult.added_findings.map((f) => (
                      <div key={f.code} className="sec-diff-row sec-diff-added">
                        <span className="sec-code-pill">{f.code}</span> [{f.stride_category}] {f.title} ({f.status})
                      </div>
                    ))}
                  </div>
                  <div>
                    <h4>Rozwiązane / usunięte ({diffResult.removed_findings.length})</h4>
                    {diffResult.removed_findings.map((f) => (
                      <div key={f.code} className="sec-diff-row sec-diff-removed">
                        <span className="sec-code-pill">{f.code}</span> [{f.stride_category}] {f.title} (było: {f.previous_status})
                      </div>
                    ))}
                  </div>
                  <div>
                    <h4>Zmiany statusu / ryzyka ({diffResult.changed_findings.length})</h4>
                    {diffResult.changed_findings.map((f) => (
                      <div key={f.code} className="sec-diff-row">
                        <span className="sec-code-pill">{f.code}</span> {f.title}: <b>{f.before_status} → {f.after_status}</b> ({f.before_residual_risk} → {f.after_residual_risk})
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* ==================== SUBTAB 6: SECURITY REPORT GENERATOR ==================== */}
        {subTab === 'reports' && detail && (
          <div className="sec-controls-grid">
            <div className="sec-panel-card">
              <h3>Generator raportów bezpieczeństwa</h3>
              <div className="sec-form-grid">
                <label className="sec-span-2">
                  Tytuł raportu (opcjonalny)
                  <input type="text" value={repTitle} onChange={(e) => setRepTitle(e.target.value)} placeholder={`Raport Threat Modeling - ${twinName}`} />
                </label>
                <label>
                  Format eksportu
                  <select value={repFormat} onChange={(e) => setRepFormat(e.target.value as ReportExportFormat)}>
                    <option value="markdown">Markdown (.md)</option>
                    <option value="html">HTML gotowy do druku / PDF (.html)</option>
                    <option value="json">JSON audytowy (.json)</option>
                    <option value="csv">CSV rejestru zagrożeń (.csv)</option>
                  </select>
                </label>
                <label>
                  Ogranicz do granicy zaufania
                  <select value={repBoundaryId} onChange={(e) => setRepBoundaryId(e.target.value)}>
                    <option value="">Cały model</option>
                    {detail.boundaries.map((b) => (
                      <option key={b.id} value={b.id}>{b.code}: {b.name}</option>
                    ))}
                  </select>
                </label>
              </div>

              <div className="sec-check-group">
                <label className="sec-toggle">
                  <input type="checkbox" checked={repIncludeInternal} onChange={(e) => setRepIncludeInternal(e.target.checked)} />
                  Uwzględnij zasoby wewnętrzne blueprintów (C001.1)
                </label>
                <label className="sec-toggle">
                  <input type="checkbox" checked={repIncludeAiSummary} onChange={(e) => setRepIncludeAiSummary(e.target.checked)} />
                  Dołącz pomocnicze podsumowanie zarządcze
                </label>
              </div>

              <h5>Sekcje raportu</h5>
              <div className="sec-sections-grid">
                {REPORT_SECTIONS.map((sec) => {
                  const checked = repSections.includes(sec.key);
                  return (
                    <label key={sec.key} className="sec-toggle">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(e) =>
                          setRepSections((prev) =>
                            e.target.checked ? [...prev, sec.key] : prev.filter((x) => x !== sec.key)
                          )
                        }
                      />
                      {sec.label}
                    </label>
                  );
                })}
              </div>

              <button
                type="button"
                className="btn-primary"
                style={{ marginTop: 12 }}
                disabled={busy || repSections.length === 0}
                onClick={() => void handleGenerateReport()}
              >
                <FileText size={14} /> Generuj raport ({repFormat.toUpperCase()})
              </button>

              <h4 style={{ marginTop: 18 }}>Historia wygenerowanych raportów ({reports.length})</h4>
              <div className="sec-boundary-list">
                {reports.map((r) => (
                  <div key={r.id} className="sec-item-row">
                    <div>
                      <strong>{r.title}</strong>
                      <small> · {r.export_format.toUpperCase()} · rew. {r.model_revision} · {r.created_at?.slice(0, 16).replace('T', ' ')}</small>
                    </div>
                    <div className="sec-inline-btns">
                      <button
                        type="button"
                        className="btn-xs"
                        onClick={() =>
                          void runAction(async () => {
                            setActiveReport(await api.getSecurityReport(twinId, r.id));
                          })
                        }
                      >
                        Podgląd
                      </button>
                      <button
                        type="button"
                        className="icon-btn icon-btn-danger"
                        onClick={() =>
                          void runAction(async () => {
                            await api.deleteSecurityReport(twinId, r.id);
                            if (activeReport?.id === r.id) setActiveReport(null);
                            setReports(await api.listSecurityReports(twinId));
                          })
                        }
                      >
                        <Trash2 size={12} />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="sec-panel-card">
              <div className="sec-preview-head">
                <h3>Podgląd raportu</h3>
                {activeReport && (
                  <button type="button" className="btn-primary btn-xs" onClick={() => handleDownloadReport(activeReport)}>
                    <Download size={12} /> Pobierz ({activeReport.export_format.toUpperCase()})
                  </button>
                )}
              </div>
              {!activeReport ? (
                <p className="sec-muted">Wygeneruj raport lub wybierz pozycję z historii, aby zobaczyć podgląd i pobrać plik.</p>
              ) : activeReport.export_format === 'html' ? (
                <iframe
                  title={activeReport.title}
                  sandbox=""
                  srcDoc={activeReport.content || ''}
                  className="sec-html-preview"
                />
              ) : (
                <pre className="sec-report-pre">{activeReport.content}</pre>
              )}
            </div>
          </div>
        )}

        {/* ==================== SUBTAB 7: VERSIONED YAML CATALOG ==================== */}
        {subTab === 'catalog' && catalog && (
          <div className="sec-panel-card">
            <div className="sec-preview-head">
              <div>
                <h3>Wersjonowany katalog YAML (v{catalog.catalog.version})</h3>
                <small className="sec-muted">
                  SHA-256: <code>{catalog.catalog.checksum_sha256.slice(0, 24)}…</code> · {catalog.threats.length} zagrożeń · {catalog.controls.length} zabezpieczeń · {catalog.rules.length} reguł
                </small>
              </div>
              <div className="sec-inline-btns">
                <button type="button" className="btn-xs" onClick={() => setShowCustomThreat((v) => !v)}>
                  <Plus size={12} /> Nowe zagrożenie
                </button>
                <button
                  type="button"
                  className="btn-xs"
                  disabled={busy}
                  onClick={() =>
                    void runAction(async () => {
                      await api.reloadSecurityCatalog();
                      await loadCatalog();
                    }, 'Przeładowano katalog bezpieczeństwa z plików YAML.')
                  }
                >
                  <RefreshCw size={12} /> Przeładuj YAML
                </button>
              </div>
            </div>

            {showCustomThreat && (
              <div className="sec-inline-form">
                <div className="sec-form-grid">
                  <label>ID zagrożenia<input value={ctId} onChange={(e) => setCtId(e.target.value)} /></label>
                  <label>
                    STRIDE
                    <select value={ctStride} onChange={(e) => setCtStride(e.target.value as StrideCategory)}>
                      {Object.entries(STRIDE_META).map(([k, v]) => <option key={k} value={k}>{k} - {v.name}</option>)}
                    </select>
                  </label>
                  <label className="sec-span-2">Tytuł<input value={ctTitle} onChange={(e) => setCtTitle(e.target.value)} /></label>
                  <label className="sec-span-2">Opis<textarea rows={2} value={ctDesc} onChange={(e) => setCtDesc(e.target.value)} /></label>
                </div>
                <button type="button" className="btn-primary btn-xs" disabled={busy} onClick={() => void handleCreateCustomThreat()}>
                  Zapisz w katalogu
                </button>
              </div>
            )}

            <div className="sec-table-wrap">
              <table className="sec-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>STRIDE</th>
                    <th>Zagrożenie</th>
                    <th>Zakresy</th>
                    <th>CWE / MITRE ATT&amp;CK / OWASP ASVS / CIS</th>
                  </tr>
                </thead>
                <tbody>
                  {catalog.threats.map((t) => (
                    <tr key={t.id}>
                      <td><code>{t.id}</code></td>
                      <td><span className="sec-stride-pill">{t.stride_category}</span></td>
                      <td>
                        <b>{t.title}</b>
                        <br />
                        <small className="sec-muted">{t.description}</small>
                      </td>
                      <td><small>{t.scope_kinds.join(', ')}</small></td>
                      <td>
                        <div className="sec-map-vals">
                          {[...(t.mappings.cwe || []), ...(t.mappings.mitre_attack || []), ...(t.mappings.owasp_asvs || []), ...(t.mappings.cis || [])].map((m) => (
                            <span key={m} className="sec-chip sec-chip-muted">{m}</span>
                          ))}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
