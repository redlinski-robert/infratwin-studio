import { useEffect, useState } from 'react';
import { Check, Code2, Copy, Download, FileUp, Play, Upload, X } from 'lucide-react';
import { api } from '../api/client';
import type {
  IacExportFormat,
  IacExportResult,
  IacImportFormat,
  IacImportResult,
  InfraModel,
} from '../types/infratwin';
import { downloadTextFile } from '../utils/format';

interface IacModalProps {
  open: boolean;
  hasTwin: boolean;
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

export function IacModal({
  open,
  hasTwin,
  model,
  onClose,
  onApplyImportedModel,
}: IacModalProps) {
  const [tab, setTab] = useState<'import' | 'export'>('import');
  const [importFormat, setImportFormat] = useState<IacImportFormat>('auto');
  const [includeNetworks, setIncludeNetworks] = useState(true);
  const [importMode, setImportMode] = useState<'replace' | 'merge'>('replace');
  const [importText, setImportText] = useState('');
  const [importPreview, setImportPreview] = useState<IacImportResult | null>(null);
  const [importErr, setImportErr] = useState('');
  const [busy, setBusy] = useState(false);

  const [exportFormat, setExportFormat] = useState<IacExportFormat>('docker_compose');
  const [exportRes, setExportRes] = useState<IacExportResult | null>(null);
  const [exportErr, setExportErr] = useState('');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open || tab !== 'export') return;
    if (model.components.length === 0) {
      setExportRes(null);
      return;
    }
    let cancelled = false;
    setExportErr('');
    api
      .exportIac({ model, format: exportFormat })
      .then((res) => {
        if (!cancelled) setExportRes(res);
      })
      .catch((e) => {
        if (!cancelled) setExportErr(e instanceof Error ? e.message : String(e));
      });
    return () => {
      cancelled = true;
    };
  }, [open, tab, exportFormat, model]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const runParsePreview = async (overrideText?: string) => {
    const content = (overrideText ?? importText).trim();
    if (!content) {
      setImportErr('Wklej kod IaC lub wczytaj plik (docker-compose.yml, k8s.yaml, main.tf).');
      return;
    }
    setBusy(true);
    setImportErr('');
    try {
      const res = await api.importIac({
        format: importFormat,
        content,
        include_networks: includeNetworks,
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
    if (!exportRes) return;
    try {
      await navigator.clipboard.writeText(exportRes.code);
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
            <h3>Import i Eksport IaC (Docker Compose, Kubernetes, Terraform)</h3>
          </div>

          <div className="bp-mode-tabs">
            <button
              type="button"
              className={`bp-mode-btn${tab === 'import' ? ' bp-mode-active' : ''}`}
              onClick={() => setTab('import')}
            >
              <Upload size={13} /> Importuj IaC do modelu
            </button>
            <button
              type="button"
              className={`bp-mode-btn${tab === 'export' ? ' bp-mode-active' : ''}`}
              onClick={() => setTab('export')}
            >
              <Download size={13} /> Eksportuj model jako IaC
            </button>
          </div>

          <button type="button" className="icon-btn" onClick={onClose} title="Zamknij">
            <X size={15} />
          </button>
        </div>

        {tab === 'import' ? (
          <div className="iac-body">
            <div className="iac-controls-row">
              <label className="prop-field" style={{ minWidth: 200 }}>
                <span>Format wejściowy</span>
                <select
                  value={importFormat}
                  onChange={(e) => setImportFormat(e.target.value as IacImportFormat)}
                >
                  <option value="auto">Auto-detekcja</option>
                  <option value="docker_compose">Docker Compose (.yml)</option>
                  <option value="kubernetes">Kubernetes Manifests (.yaml)</option>
                  <option value="terraform">Terraform HCL (.tf)</option>
                  <option value="rabbitmq_definitions">RabbitMQ definitions.json</option>
                </select>
              </label>

              <label className="prop-field" style={{ minWidth: 190 }}>
                <span>Sposób załadowania</span>
                <select
                  value={importMode}
                  onChange={(e) => setImportMode(e.target.value as 'replace' | 'merge')}
                >
                  <option value="replace">Zastąp bieżący model</option>
                  <option value="merge">Dołącz do bieżącego modelu</option>
                </select>
              </label>

              <label className="check-box-row" style={{ alignSelf: 'flex-end', paddingBottom: 6 }}>
                <input
                  type="checkbox"
                  checked={includeNetworks}
                  onChange={(e) => setIncludeNetworks(e.target.checked)}
                />
                <span>Importuj sieci Docker jako podsieci</span>
              </label>

              <label className="btn-xs iac-file-btn" style={{ alignSelf: 'flex-end' }}>
                <FileUp size={12} /> Wczytaj plik...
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
                Przykłady:
              </span>
              <button
                type="button"
                className="btn-xs"
                onClick={() => {
                  setImportFormat('docker_compose');
                  setImportText(SAMPLE_COMPOSE);
                  void runParsePreview(SAMPLE_COMPOSE);
                }}
              >
                Docker Compose (sieci + RMQ + DB + Redis)
              </button>
              <button
                type="button"
                className="btn-xs"
                onClick={() => {
                  setImportFormat('kubernetes');
                  setImportText(SAMPLE_K8S);
                  void runParsePreview(SAMPLE_K8S);
                }}
              >
                Kubernetes (Ingress + Deployment + StatefulSet)
              </button>
              <button
                type="button"
                className="btn-xs"
                onClick={() => {
                  setImportFormat('terraform');
                  setImportText(SAMPLE_TF);
                  void runParsePreview(SAMPLE_TF);
                }}
              >
                Terraform HCL (Subnet + ALB + RDS + MQ)
              </button>
            </div>

            <textarea
              className="iac-code-area"
              placeholder="Wklej tutaj docker-compose.yml (z sekcjami services, networks, volumes, ports, depends_on), manifesty Kubernetes YAML lub zasoby Terraform .tf..."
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
                    Rozpoznano: {importPreview.format} · {importPreview.model.components.length} komponentów ·{' '}
                    {importPreview.model.relationships.length} relacji
                  </strong>
                  <div className="muted-text" style={{ fontSize: 11.5 }}>
                    {importPreview.model.components.map((c) => `${c.name} (${c.type_key})`).join(', ')}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn-primary"
                  disabled={!hasTwin}
                  onClick={() => {
                    const summaryText = `Zaimportowano ${importPreview.model.components.length} komponentów i ${importPreview.model.relationships.length} relacji z ${importPreview.format}.`;
                    onApplyImportedModel(importPreview.model, importMode, summaryText);
                    onClose();
                  }}
                >
                  <Play size={13} />{' '}
                  {importMode === 'replace' ? 'Wczytaj jako model' : 'Dołącz do modelu'}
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
                <Code2 size={13} /> {busy ? 'Parsowanie...' : 'Przeanalizuj kod IaC'}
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
                <button type="button" className="btn-xs" disabled={!exportRes} onClick={() => void handleCopy()}>
                  {copied ? <Check size={12} /> : <Copy size={12} />} {copied ? 'Skopiowano' : 'Kopiuj'}
                </button>
                <button
                  type="button"
                  className="btn-xs btn-primary"
                  disabled={!exportRes}
                  onClick={() => {
                    if (exportRes) downloadTextFile(exportRes.filename, exportRes.code, 'text/plain');
                  }}
                >
                  <Download size={12} /> Pobierz {exportRes?.filename ?? ''}
                </button>
              </div>
            </div>

            {exportErr && <div className="inline-error">{exportErr}</div>}

            {model.components.length === 0 ? (
              <div className="empty-card">Dodaj najpierw komponenty na graf, aby wygenerować kod IaC.</div>
            ) : (
              <pre className="iac-code-preview">{exportRes?.code ?? 'Generowanie IaC...'}</pre>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
