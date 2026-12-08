import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  Download,
  FileJson,
  FileUp,
  Info,
  Play,
  ShieldAlert,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import type {
  IacEvaluateResult,
  IacExportFormat,
  IacExportResult,
  IacExportScopeType,
  IacGenerationMode,
  IacImportFormat,
  IacImportResult,
  InfraModel,
} from '../types/infratwin';
import { downloadTextFile } from '../utils/format';

interface IacModalProps {
  open: boolean;
  hasTwin: boolean;
  projectId?: string;
  model: InfraModel;
  onClose: () => void;
  onApplyImportedModel: (imported: InfraModel, mode: 'replace' | 'merge', summaryText: string) => void;
}

const SAMPLE_COMPOSE = `services:
  nginx:
    image: nginx:1.27-alpine
    ports:
      - "443:443"
    depends_on:
      - api
    networks:
      - dmz
      - app_net

  api:
    image: python:3.12-slim
    environment:
      - DATABASE_URL=postgresql://app:secret@postgres:5432/orders_db
      - RABBITMQ_URL=amqp://app:secret@rabbitmq:5672/prod
      - REDIS_URL=redis://redis:6379/0
    depends_on:
      - postgres
      - rabbitmq
      - redis
    deploy:
      replicas: 2
      resources:
        limits:
          cpus: "2"
          memory: 2G
    networks:
      - app_net
      - data_net

  rabbitmq:
    image: rabbitmq:3.13.7-management
    ports:
      - "127.0.0.1:15672:15672"
    environment:
      - RABBITMQ_DEFAULT_VHOST=/prod
      - RABBITMQ_DEFAULT_USER=app_admin
    networks:
      - data_net

  redis:
    image: redis:7.4-alpine
    networks:
      - data_net

  postgres:
    image: postgres:17.2-alpine
    environment:
      - POSTGRES_DB=orders_db
      - POSTGRES_USER=app_rw
      - POSTGRES_PASSWORD=secret
    volumes:
      - pg_data:/var/lib/postgresql/data
    networks:
      - data_net

networks:
  dmz:
    driver: bridge
  app_net:
    driver: bridge
  data_net:
    driver: bridge
    internal: true
    ipam:
      config:
        - subnet: 10.40.0.0/24

volumes:
  pg_data:
`;

const SAMPLE_K8S = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: public-gw
spec:
  tls:
    - hosts: ["api.example.com"]
  rules:
    - http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: order-api
                port:
                  number: 8000
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: order-api
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: api
          image: python:3.12-slim
          resources:
            limits:
              cpu: "2"
              memory: "2Gi"
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: orders-db
spec:
  replicas: 2
  template:
    spec:
      containers:
        - name: postgres
          image: postgres:17.2
          resources:
            limits:
              cpu: "4"
              memory: "8Gi"
`;

const SAMPLE_TF = `resource "aws_subnet" "private_data" {
  cidr_block = "10.30.1.0/24"
}

resource "aws_lb" "edge_alb" {
  publicly_accessible = true
}

resource "aws_db_instance" "orders_pg" {
  engine            = "postgres"
  engine_version    = "17.2"
  storage_encrypted = true
  subnet_id         = aws_subnet.private_data.id
}

resource "aws_mq_broker" "events_rmq" {
  engine_version = "3.13"
  subnet_ids     = [aws_subnet.private_data.id]
}
`;

const HOST_LIKE_TYPES = new Set([
  'docker',
  'podman',
  'virtual_machine',
  'cloud_instance',
  'proxmox',
  'vmware_esxi',
  'physical_server',
  'bare_metal',
  'kubernetes',
  'managed_k8s',
]);

export function IacModal({
  open,
  hasTwin,
  projectId,
  model,
  onClose,
  onApplyImportedModel,
}: IacModalProps) {
  const { t } = useI18n();
  const [tab, setTab] = useState<'import' | 'export'>('import');
  const [importFormat, setImportFormat] = useState<IacImportFormat>('auto');
  const [includeNetworks, setIncludeNetworks] = useState(true);
  const [importMode, setImportMode] = useState<'replace' | 'merge'>('replace');
  const [importText, setImportText] = useState('');
  const [importPreview, setImportPreview] = useState<IacImportResult | null>(null);
  const [importErr, setImportErr] = useState('');
  const [busy, setBusy] = useState(false);

  const [exportFormat, setExportFormat] = useState<IacExportFormat>('docker_compose');
  const [exportMode, setExportMode] = useState<IacGenerationMode>('compatible_only');
  const [scopeChoice, setScopeChoice] = useState<string>('project');
  const [evalRes, setEvalRes] = useState<IacEvaluateResult | null>(null);
  const [evalBusy, setEvalBusy] = useState(false);
  const [evalErr, setEvalErr] = useState('');
  const [exportRes, setExportRes] = useState<IacExportResult | null>(null);
  const [activeArtifactIdx, setActiveArtifactIdx] = useState(0);
  const [showCompatDetails, setShowCompatDetails] = useState(false);
  const [exportBusy, setExportBusy] = useState(false);
  const [exportErr, setExportErr] = useState('');
  const [copied, setCopied] = useState(false);
  const exportReqIdRef = useRef(0);

  // Derive available scope options strictly from the current model without duplicating compatibility rules
  const scopeOptions = useMemo(() => {
    const opts: { value: string; scopeType: IacExportScopeType; scopeId?: string; label: string }[] = [
      { value: 'project', scopeType: 'project', label: t('iac.scopeProject') },
    ];
    const hostedTargets = new Set(
      model.relationships.filter((r) => r.type_key === 'HOSTED_ON' || r.type_key === 'DEPLOYED_ON').map((r) => r.target)
    );
    const hosts = model.components.filter(
      (c) => !c.parent_id && (HOST_LIKE_TYPES.has(c.type_key) || hostedTargets.has(c.id))
    );
    for (const h of hosts) {
      const st: IacExportScopeType = h.type_key === 'virtual_machine' ? 'vm' : 'host';
      opts.push({
        value: `${st}:${h.id}`,
        scopeType: st,
        scopeId: h.id,
        label: `${t('iac.scopeHost')}: ${h.name}`,
      });
    }
    const composeProjects = new Set<string>();
    for (const c of model.components) {
      const ds = c.properties?.deployment_spec;
      if (ds && typeof ds === 'object' && !Array.isArray(ds)) {
        const cp = (ds as Record<string, unknown>).compose_project;
        if (typeof cp === 'string' && cp.trim()) composeProjects.add(cp.trim());
      }
    }
    for (const cp of Array.from(composeProjects).sort()) {
      opts.push({
        value: `compose_project:${cp}`,
        scopeType: 'compose_project',
        scopeId: cp,
        label: `${t('iac.scopeComposeProject')}: ${cp}`,
      });
    }
    for (const c of model.components.filter((n) => !n.parent_id)) {
      opts.push({
        value: `component:${c.id}`,
        scopeType: 'component',
        scopeId: c.id,
        label: `${t('iac.scopeComponent')}: ${c.name}`,
      });
    }
    return opts;
  }, [model, t]);

  const activeScope = useMemo(
    () => scopeOptions.find((o) => o.value === scopeChoice) ?? scopeOptions[0],
    [scopeOptions, scopeChoice]
  );

  useEffect(() => {
    if (!scopeOptions.some((o) => o.value === scopeChoice)) {
      setScopeChoice('project');
    }
  }, [scopeOptions, scopeChoice]);

  const scopePayload = useMemo(
    () => ({
      model,
      format: exportFormat,
      scope_type: activeScope.scopeType,
      scope_id: activeScope.scopeId ?? null,
      component_id: activeScope.scopeType === 'component' ? activeScope.scopeId ?? null : null,
      project_id: projectId ?? null,
    }),
    [model, exportFormat, activeScope, projectId]
  );

  // Automatic, read-only compatibility evaluation (never writes AuditLog or requires model:export)
  useEffect(() => {
    if (!open || tab !== 'export') return;
    if (model.components.length === 0) {
      setEvalRes(null);
      setEvalErr('');
      return;
    }
    let cancelled = false;
    setEvalBusy(true);
    setEvalErr('');

    api
      .evaluateIac(scopePayload)
      .then((ev) => {
        if (cancelled) return;
        setEvalRes(ev);
      })
      .catch((e) => {
        if (!cancelled) {
          setEvalRes(null);
          setEvalErr(e instanceof Error ? e.message : String(e));
        }
      })
      .finally(() => {
        if (!cancelled) setEvalBusy(false);
      });

    return () => {
      cancelled = true;
    };
  }, [open, tab, scopePayload, model.components.length]);

  // Invalidate previously generated artifacts whenever target parameters change or modal closes
  useEffect(() => {
    exportReqIdRef.current += 1;
    setExportRes(null);
    setExportErr('');
    setExportBusy(false);
    setActiveArtifactIdx(0);
  }, [open, tab, exportFormat, exportMode, activeScope, projectId, model]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const artifacts = exportRes?.artifacts ?? [];
  const activeArtifact = artifacts[activeArtifactIdx] ?? artifacts[0] ?? null;
  const activeCode = activeArtifact?.content ?? exportRes?.code ?? '';
  const activeFilename = activeArtifact?.filename ?? exportRes?.filename ?? 'iac-artifact.txt';
  const report = exportRes?.report ?? null;

  const compatibleCount =
    (evalRes?.counts.SUPPORTED ?? 0) + (evalRes?.counts.CONDITIONALLY_SUPPORTED ?? 0);
  const needsCfgCount = evalRes?.counts.INSUFFICIENT_CONFIGURATION ?? 0;
  const unsupportedCount = evalRes?.counts.UNSUPPORTED ?? 0;
  const externalCount = Math.max(
    evalRes?.external_dependencies.length ?? 0,
    evalRes?.counts.EXTERNAL_DEPENDENCY ?? 0
  );

  const runGenerateExport = async () => {
    if (model.components.length === 0) return;
    const reqId = ++exportReqIdRef.current;
    setExportBusy(true);
    setExportErr('');
    setExportRes(null);
    try {
      const ex = await api.exportIac({ ...scopePayload, mode: exportMode });
      if (exportReqIdRef.current !== reqId) return;
      setExportRes(ex);
      setActiveArtifactIdx(0);
    } catch (e) {
      if (exportReqIdRef.current !== reqId) return;
      setExportRes(null);
      setExportErr(e instanceof Error ? e.message : String(e));
    } finally {
      if (exportReqIdRef.current === reqId) setExportBusy(false);
    }
  };

  const runParsePreview = async (overrideText?: string, overrideFormat?: IacImportFormat) => {
    const content = (overrideText ?? importText).trim();
    const effectiveFormat = overrideFormat ?? importFormat;
    if (!content) {
      setImportErr(t('iac.importEmptyErr'));
      return;
    }
    setBusy(true);
    setImportErr('');
    try {
      const res = await api.importIac({
        format: effectiveFormat,
        content,
        include_networks: includeNetworks,
        project_id: projectId ?? null,
      });
      setImportPreview(res);
    } catch (e) {
      setImportPreview(null);
      setImportErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleFileUpload = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      const txt = String(reader.result || '');
      setImportText(txt);
      void runParsePreview(txt);
    };
    reader.readAsText(file);
  };

  const handleCopy = async () => {
    if (!activeCode) return;
    try {
      await navigator.clipboard.writeText(activeCode);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card iac-modal" onClick={(e) => e.stopPropagation()}>
        <div className="bp-topbar">
          <div className="bp-topbar-title">
            <Code2 size={16} className="text-info" />
            <h3>{t('iac.title')}</h3>
          </div>

          <div className="bp-mode-tabs">
            <button
              type="button"
              className={`bp-mode-btn${tab === 'import' ? ' bp-mode-active' : ''}`}
              onClick={() => setTab('import')}
            >
              <Upload size={13} /> {t('iac.tabImport')}
            </button>
            <button
              type="button"
              className={`bp-mode-btn${tab === 'export' ? ' bp-mode-active' : ''}`}
              onClick={() => setTab('export')}
            >
              <Download size={13} /> {t('iac.tabExport')}
            </button>
          </div>

          <button type="button" className="icon-btn" onClick={onClose} title={t('common.close')}>
            <X size={15} />
          </button>
        </div>

        {tab === 'import' ? (
          <div className="iac-body">
            <div className="iac-controls-row">
              <label className="prop-field" style={{ minWidth: 200 }}>
                <span>{t('iac.importFormat')}</span>
                <select
                  value={importFormat}
                  onChange={(e) => setImportFormat(e.target.value as IacImportFormat)}
                >
                  <option value="auto">{t('iac.formatAuto')}</option>
                  <option value="docker_compose">Docker Compose (.yml)</option>
                  <option value="kubernetes">Kubernetes Manifests (.yaml)</option>
                  <option value="terraform">Terraform HCL (.tf)</option>
                  <option value="rabbitmq_definitions">RabbitMQ definitions.json</option>
                </select>
              </label>

              <label className="prop-field" style={{ minWidth: 190 }}>
                <span>{t('iac.importMode')}</span>
                <select
                  value={importMode}
                  onChange={(e) => setImportMode(e.target.value as 'replace' | 'merge')}
                >
                  <option value="replace">{t('iac.importModeReplace')}</option>
                  <option value="merge">{t('iac.importModeMerge')}</option>
                </select>
              </label>

              <label className="check-box-row" style={{ alignSelf: 'flex-end', paddingBottom: 6 }}>
                <input
                  type="checkbox"
                  checked={includeNetworks}
                  onChange={(e) => setIncludeNetworks(e.target.checked)}
                />
                <span>{t('iac.includeNetworks')}</span>
              </label>

              <label className="btn-xs iac-file-btn" style={{ alignSelf: 'flex-end' }}>
                <FileUp size={12} /> {t('iac.loadFile')}
                <input
                  type="file"
                  accept=".yml,.yaml,.tf,.json,.txt"
                  style={{ display: 'none' }}
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) handleFileUpload(f);
                  }}
                />
              </label>
            </div>

            <div className="preset-chips">
              <span className="muted-text" style={{ fontSize: 11 }}>
                {t('iac.examples')}
              </span>
              <button
                type="button"
                className="btn-xs"
                onClick={() => {
                  setImportFormat('docker_compose');
                  setImportText(SAMPLE_COMPOSE);
                  void runParsePreview(SAMPLE_COMPOSE, 'docker_compose');
                }}
              >
                {t('iac.sampleCompose')}
              </button>
              <button
                type="button"
                className="btn-xs"
                onClick={() => {
                  setImportFormat('kubernetes');
                  setImportText(SAMPLE_K8S);
                  void runParsePreview(SAMPLE_K8S, 'kubernetes');
                }}
              >
                {t('iac.sampleK8s')}
              </button>
              <button
                type="button"
                className="btn-xs"
                onClick={() => {
                  setImportFormat('terraform');
                  setImportText(SAMPLE_TF);
                  void runParsePreview(SAMPLE_TF, 'terraform');
                }}
              >
                {t('iac.sampleTf')}
              </button>
            </div>

            <textarea
              className="iac-code-area"
              placeholder={t('iac.importPlaceholder')}
              value={importText}
              onChange={(e) => {
                setImportText(e.target.value);
                setImportPreview(null);
              }}
            />

            {importErr && <div className="inline-error">{importErr}</div>}

            {importPreview && (
              <div className="iac-preview-bar">
                <div>
                  <strong>
                    {t('iac.detected')} {importPreview.format} · {importPreview.model.components.length}{' '}
                    {t('iac.componentsLabel')} · {importPreview.model.relationships.length}{' '}
                    {t('iac.relationsLabel')}
                  </strong>
                  <div className="muted-text" style={{ fontSize: 11.5 }}>
                    {importPreview.model.components.map((c) => `${c.name} (${c.type_key})`).join(', ')}
                  </div>
                  {importPreview.warnings.length > 0 && (
                    <div className="muted-text" style={{ fontSize: 11, marginTop: 4 }}>
                      ⚠ {importPreview.warnings.join(' · ')}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  className="btn-primary"
                  disabled={!hasTwin}
                  onClick={() => {
                    const summaryText = t('iac.importedSummary')
                      .replace('{components}', String(importPreview.model.components.length))
                      .replace('{relationships}', String(importPreview.model.relationships.length))
                      .replace('{format}', importPreview.format);
                    onApplyImportedModel(importPreview.model, importMode, summaryText);
                    onClose();
                  }}
                >
                  <Play size={13} />{' '}
                  {importMode === 'replace' ? t('iac.applyReplace') : t('iac.applyMerge')}
                </button>
              </div>
            )}

            <div className="iac-footer-actions">
              <button
                type="button"
                className="btn-primary"
                disabled={busy || !importText.trim()}
                onClick={() => void runParsePreview()}
              >
                <Code2 size={13} /> {busy ? t('iac.parsing') : t('iac.parseAction')}
              </button>
            </div>
          </div>
        ) : (
          <div className="iac-body">
            <div className="iac-controls-row">
              <div className="bp-mode-tabs">
                {(
                  [
                    ['docker_compose', 'Docker Compose'],
                    ['kubernetes', 'Kubernetes YAML'],
                    ['terraform', 'Terraform HCL'],
                  ] as [IacExportFormat, string][]
                ).map(([fmt, lbl]) => (
                  <button
                    key={fmt}
                    type="button"
                    className={`bp-mode-btn${exportFormat === fmt ? ' bp-mode-active' : ''}`}
                    onClick={() => setExportFormat(fmt)}
                  >
                    {lbl}
                  </button>
                ))}
              </div>
              <div className="bp-topbar-actions">
                <button
                  type="button"
                  className="btn-xs btn-primary"
                  data-testid="iac-generate-btn"
                  disabled={exportBusy || model.components.length === 0}
                  onClick={() => void runGenerateExport()}
                >
                  <Play size={12} /> {exportBusy ? t('iac.generating') : t('iac.generate')}
                </button>
                <button
                  type="button"
                  className="btn-xs"
                  disabled={exportBusy || !activeCode}
                  onClick={() => void handleCopy()}
                >
                  {copied ? <Check size={12} /> : <Copy size={12} />}{' '}
                  {copied ? t('iac.copied') : t('iac.copy')}
                </button>
                <button
                  type="button"
                  className="btn-xs"
                  disabled={exportBusy || !activeCode}
                  onClick={() => {
                    if (activeCode) downloadTextFile(activeFilename, activeCode, 'text/plain');
                  }}
                >
                  <Download size={12} /> {t('iac.download')} {activeCode ? activeFilename : ''}
                </button>
                {report && (
                  <button
                    type="button"
                    className="btn-xs"
                    data-testid="iac-download-report"
                    disabled={exportBusy}
                    onClick={() =>
                      downloadTextFile(
                        `iac-generation-report-${exportFormat}.json`,
                        JSON.stringify(report, null, 2),
                        'application/json'
                      )
                    }
                  >
                    <FileJson size={12} /> {t('iac.downloadReport')}
                  </button>
                )}
              </div>
            </div>

            {model.components.length > 0 && (
              <div className="iac-controls-row">
                <label className="prop-field" style={{ minWidth: 230, flex: 1 }}>
                  <span>{t('iac.scope')}</span>
                  <select
                    data-testid="iac-scope-select"
                    value={scopeChoice}
                    onChange={(e) => setScopeChoice(e.target.value)}
                  >
                    {scopeOptions.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="prop-field" style={{ minWidth: 260, flex: 1 }}>
                  <span>{t('iac.mode')}</span>
                  <select
                    data-testid="iac-mode-select"
                    value={exportMode}
                    onChange={(e) => setExportMode(e.target.value as IacGenerationMode)}
                  >
                    <option value="compatible_only">{t('iac.modeCompatibleOnly')}</option>
                    <option value="strict">{t('iac.modeStrict')}</option>
                  </select>
                </label>
              </div>
            )}

            {evalErr && <div className="inline-error">{evalErr}</div>}
            {exportErr && <div className="inline-error">{exportErr}</div>}

            {model.components.length === 0 ? (
              <div className="empty-card">{t('iac.emptyModel')}</div>
            ) : (
              <>
                {evalBusy && !evalRes && (
                  <div className="empty-card" data-testid="iac-eval-loading">
                    {t('iac.evaluating')}
                  </div>
                )}
                {evalRes && (
                  <div className="iac-eval-card" data-testid="iac-eval-summary">
                    <div className="iac-eval-header">
                      <strong>
                        <Info size={13} /> {t('iac.compatibilitySummary')} ({evalRes.scope.scope_label})
                      </strong>
                      <button
                        type="button"
                        className="btn-xs"
                        onClick={() => setShowCompatDetails((v) => !v)}
                      >
                        {showCompatDetails ? <ChevronDown size={12} /> : <ChevronRight size={12} />}{' '}
                        {showCompatDetails ? t('iac.hideDetails') : t('iac.showDetails')}
                      </button>
                    </div>
                    <div className="iac-pill-row">
                      <span className="iac-status-pill iac-status-supported">
                        <CheckCircle2 size={11} /> {t('iac.compatible')}: {compatibleCount}
                      </span>
                      <span className="iac-status-pill iac-status-insufficient_configuration">
                        <AlertTriangle size={11} /> {t('iac.needsConfig')}: {needsCfgCount}
                      </span>
                      <span className="iac-status-pill iac-status-unsupported">
                        <XCircle size={11} /> {t('iac.unsupported')}: {unsupportedCount}
                      </span>
                      <span className="iac-status-pill iac-status-external_dependency">
                        {t('iac.externalDeps')}: {externalCount}
                      </span>
                      {evalRes.startup_cycles.length > 0 && (
                        <span className="iac-status-pill iac-status-err">
                          <ShieldAlert size={11} /> {t('iac.startupCycles')}: {evalRes.startup_cycles.length}
                        </span>
                      )}
                    </div>
                    <div className="muted-text" style={{ fontSize: 11 }}>
                      {evalRes.format_notes?.ansible ?? t('iac.ansibleNote')}
                    </div>

                    {showCompatDetails && (
                      <div className="iac-compat-list" data-testid="iac-compat-details">
                        {evalRes.components.map((comp) => (
                          <div key={comp.id} className="iac-compat-row">
                            <div className="iac-compat-row-head">
                              <strong>
                                {comp.name}{' '}
                                <span className="muted-text">
                                  ({comp.type_key} · {comp.component_class} · {comp.deployment_mode})
                                </span>
                              </strong>
                              <span
                                className={`iac-status-pill iac-status-${comp.status.toLowerCase()}`}
                              >
                                {comp.status}
                              </span>
                            </div>
                            {comp.resolved_image && (
                              <div className="muted-text">
                                {t('iac.imageLabel')}: <code>{comp.resolved_image}</code>
                                {comp.image_source ? ` (${comp.image_source})` : ''}
                              </div>
                            )}
                            {comp.reasons.length > 0 && <div>{comp.reasons.join(' ')}</div>}
                            {comp.missing_requirements.length > 0 && (
                              <div className="muted-text">
                                {t('iac.missing')}: {comp.missing_requirements.join(', ')}
                              </div>
                            )}
                            {comp.recommended_formats.length > 0 && !comp.included_in_compatible_only && (
                              <div className="muted-text">
                                {t('iac.recommended')}: {comp.recommended_formats.join(', ')}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {artifacts.length > 1 && (
                  <div className="iac-artifact-tabs" data-testid="iac-artifact-tabs">
                    {artifacts.map((art, idx) => (
                      <button
                        key={art.path}
                        type="button"
                        className={`bp-mode-btn${idx === activeArtifactIdx ? ' bp-mode-active' : ''}`}
                        onClick={() => setActiveArtifactIdx(idx)}
                      >
                        {art.path} ({art.service_count})
                      </button>
                    ))}
                  </div>
                )}

                {exportRes?.status === 'blocked' ? (
                  <div className="iac-compat-notice iac-compat-notice-warn" data-testid="iac-blocked-banner">
                    <strong>
                      <ShieldAlert size={13} /> {t('iac.blockedTitle')}
                    </strong>
                    {report?.errors.map((err, i) => (
                      <div key={i} className="iac-compat-notice-row">
                        • {err.message}
                      </div>
                    ))}
                  </div>
                ) : exportRes?.status === 'no_compatible_components' ? (
                  <div className="iac-compat-notice iac-compat-notice-warn" data-testid="iac-empty-banner">
                    <strong>
                      <AlertTriangle size={13} /> {t('iac.emptyCompatibleTitle')}
                    </strong>
                    <div className="muted-text">{report?.validation.readiness_note}</div>
                  </div>
                ) : exportBusy ? (
                  <pre className="iac-code-preview">{t('iac.generating')}</pre>
                ) : exportRes ? (
                  <pre className="iac-code-preview">{activeCode}</pre>
                ) : (
                  <div className="empty-card" data-testid="iac-generate-prompt">
                    <div className="muted-text" style={{ marginBottom: 8 }}>
                      {t('iac.generateHint')}
                    </div>
                  </div>
                )}

                {report && (
                  <div className="iac-report-card" data-testid="iac-report-card">
                    <div className="iac-report-header">
                      <strong>{t('iac.reportTitle')}</strong>
                      <div className="iac-pill-row">
                        <span
                          className={`iac-status-pill ${
                            report.validation.syntax_valid ? 'iac-status-ok' : 'iac-status-err'
                          }`}
                        >
                          {t('iac.syntaxValid')}: {report.validation.syntax_valid ? t('iac.yes') : t('iac.no')}
                        </span>
                        <span
                          className={`iac-status-pill ${
                            report.validation.semantic_valid ? 'iac-status-ok' : 'iac-status-err'
                          }`}
                        >
                          {t('iac.semanticValid')}:{' '}
                          {report.validation.semantic_valid ? t('iac.yes') : t('iac.no')}
                        </span>
                        <span className="iac-status-pill iac-status-warn">
                          {t('iac.productionReady')}:{' '}
                          {report.validation.production_ready ? t('iac.yes') : t('iac.notVerified')}
                        </span>
                      </div>
                    </div>

                    <div className="muted-text" style={{ fontSize: 11.5 }}>
                      {report.validation.readiness_note}
                    </div>

                    <div className="iac-report-grid">
                      <div className="iac-report-section">
                        <strong>
                          {t('iac.included')} ({report.included_components.length})
                        </strong>
                        {report.included_components.length === 0 ? (
                          <span className="muted-text">—</span>
                        ) : (
                          <ul>
                            {report.included_components.map((c) => (
                              <li key={c.id}>
                                {c.name} ({c.type_key})
                                {c.image ? ` · ${c.image}` : c.resource_kind ? ` · ${c.resource_kind}` : ''}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>

                      <div className="iac-report-section">
                        <strong>
                          {t('iac.skipped')} ({report.skipped_components.length})
                        </strong>
                        {report.skipped_components.length === 0 ? (
                          <span className="muted-text">—</span>
                        ) : (
                          <ul>
                            {report.skipped_components.map((c) => (
                              <li key={c.id}>
                                <strong>{c.name}</strong> [{c.compatibility_status}]: {c.reasons[0]}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>

                      {report.external_dependencies.length > 0 && (
                        <div className="iac-report-section">
                          <strong>
                            {t('iac.externalDeps')} ({report.external_dependencies.length})
                          </strong>
                          <ul>
                            {report.external_dependencies.map((d) => (
                              <li key={d.edge_id}>
                                {d.source_name} → {d.target_name} ({d.dependency_category})
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {(report.warnings.length > 0 || report.errors.length > 0 || report.assumptions.length > 0) && (
                        <div className="iac-report-section">
                          <strong>
                            {t('iac.warnings')} ({report.warnings.length}) · {t('iac.errors')} (
                            {report.errors.length}) · {t('iac.assumptions')} ({report.assumptions.length})
                          </strong>
                          <ul>
                            {report.errors.slice(0, 5).map((e, i) => (
                              <li key={`e-${i}`}>✖ {e.message}</li>
                            ))}
                            {report.warnings.slice(0, 5).map((w, i) => (
                              <li key={`w-${i}`}>⚠ {w.message}</li>
                            ))}
                            {report.assumptions.slice(0, 4).map((a, i) => (
                              <li key={`a-${i}`}>ℹ {a.message}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
