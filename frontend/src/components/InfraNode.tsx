import { memo, useEffect } from 'react';
import { Handle, useUpdateNodeInternals, type NodeProps } from '@xyflow/react';
import { AlertTriangle, Cpu, Eye, GitBranch, Link2, Lock, ShieldAlert, Workflow } from 'lucide-react';
import { useI18n } from '../i18n';
import type { BlueprintEditorTab, CustomPortConfig, LayerVisMode, NodeOverlayEvaluation } from '../types/infratwin';
import { getComponentLayerColor } from '../utils/builtinLayers';
import { getComponentPorts, getPortHandlePositionStyle } from '../utils/ports';
import { CategoryIcon } from './CategoryIcon';
import { LayerIcon } from './LayerIcon';

export interface NodeLayerIndicator {
  key: string;
  layerKey: string;
  label: string;
  icon: string;
  color: string;
  mode: LayerVisMode;
  opacity: number;
}

export interface InfraNodeData {
  [key: string]: unknown;
  nodeId?: string;
  name: string;
  typeKey?: string;
  typeLabel: string;
  category: string;
  layerColor?: string;
  role: 'provider' | 'consumer' | 'logical';
  version?: string;
  cpu?: number;
  ram?: number;
  storage?: number;
  costPln?: number;
  replicas?: number;
  cpuUtilPct?: number | null;
  ramUtilPct?: number | null;
  hasWarning?: boolean;
  cveCount?: number;
  propagatedCveCount?: number;
  securityFindingCount?: number;
  criticalSecurity?: boolean;
  propagatedWarningCount?: number;
  stackCount?: number;
  logicalCount?: number;
  childCount?: number;
  crossEdgeCount?: number;
  blueprintDomain?: string | null;
  customPorts?: CustomPortConfig[];
  onOpenBlueprint?: (componentId: string, tab: BlueprintEditorTab) => void;
  impactState?: 'root' | 'affected' | 'dependency' | 'dimmed' | null;
  // VIEW-MS-B presentation fields (strictly non-domain)
  visibilityMode?: 'visible' | 'ghost';
  nodeOpacity?: number;
  labelOpacity?: number;
  layoutLocked?: boolean;
  editLocked?: boolean;
  tempRevealed?: boolean;
  neighborhoodState?: 'root' | 'neighbor' | 'dimmed' | null;
  hiddenDepCount?: number;
  hiddenDepInCount?: number;
  hiddenDepOutCount?: number;
  onOpenHiddenDeps?: (componentId: string) => void;
  // VIEW-MS-C1 analytical overlay channel payload (strictly visualization-only)
  overlay?: NodeOverlayEvaluation | null;
  // Always-visible understated fixed-slot layer membership icons (never shift layout on hide)
  layerIndicators?: NodeLayerIndicator[];
}

export function NodeLayerStrip({
  indicators,
  nodeId,
}: {
  indicators?: NodeLayerIndicator[];
  nodeId: string;
}) {
  const { t } = useI18n();
  if (!indicators || indicators.length === 0) return null;

  return (
    <div
      className="node-layer-strip"
      data-testid={`node-layer-strip-${nodeId}`}
      aria-label={t('layers.title')}
    >
      {indicators.map((ind) => {
        const clampedOp = Math.max(0.05, Math.min(1, Number.isFinite(ind.opacity) ? ind.opacity : 1));
        const modeLabel =
          ind.mode === 'hidden'
            ? t('layers.nodeIndicatorHidden')
            : ind.mode === 'ghost'
              ? t('layers.nodeIndicatorGhost')
              : t('layers.nodeIndicatorVisible');
        const effectiveSlotOpacity =
          ind.mode === 'hidden'
            ? 0
            : ind.mode === 'ghost'
              ? Math.max(0.16, Math.min(0.42, clampedOp * 0.34))
              : Math.max(0.22, Math.min(0.84, clampedOp * 0.80));
        const tooltip =
          ind.mode === 'hidden'
            ? undefined
            : `${ind.label} (${modeLabel}${clampedOp < 0.99 ? ` · ${Math.round(clampedOp * 100)}%` : ''})`;

        return (
          <span
            key={ind.key}
            className={`node-layer-slot is-${ind.mode}`}
            data-testid={`node-layer-slot-${nodeId}-${ind.layerKey}`}
            data-layer-key={ind.layerKey}
            data-layer-mode={ind.mode}
            data-layer-opacity={clampedOp.toFixed(2)}
            aria-hidden={ind.mode === 'hidden'}
            title={tooltip}
            style={
              {
                color: ind.color,
                opacity: effectiveSlotOpacity,
                '--slot-accent': ind.color,
              } as React.CSSProperties
            }
          >
            <LayerIcon name={ind.icon} size={11} />
          </span>
        );
      })}
    </div>
  );
}

export function NodeSecurityBadge({ count, critical }: { count: number; critical?: boolean }) {
  const { locale } = useI18n();
  const label = locale === 'pl'
    ? `${critical ? 'Wykryto krytyczne problemy z bezpieczeństwem' : 'Problemy z bezpieczeństwem'} (${count})`
    : `${critical ? 'Critical security issues detected' : 'Security issues'} (${count})`;

  return (
    <span className={`node-security-badge${critical ? ' is-critical' : ''}`} role="img" title={label} aria-label={label}>
      <ShieldAlert size={13} aria-hidden="true" />
      <span aria-hidden="true">{count}</span>
    </span>
  );
}

export function NodeOverlayBadge({ overlay, nodeId }: { overlay: NodeOverlayEvaluation; nodeId: string }) {
  const tagTextColor =
    overlay.severity === 'warn' ? 'var(--text-on-warn)' : 'var(--text-on-accent)';
  return (
    <div
      className={`node-overlay-pill severity-${overlay.severity}`}
      data-testid={`node-overlay-pill-${nodeId}`}
      style={{ borderColor: overlay.borderColor }}
      title={overlay.tooltip}
    >
      <span
        className="node-overlay-tag"
        style={{ background: overlay.borderColor, color: tagTextColor }}
      >
        {overlay.badgeIconTag}
      </span>
      <span className="node-overlay-text">{overlay.badgeText}</span>
      {overlay.secondaryLabel && <span className="node-overlay-secondary node-detail-only">{overlay.secondaryLabel}</span>}
    </div>
  );
}

export const InfraNode = memo(function InfraNode({ id, data, selected }: NodeProps) {
  const { t } = useI18n();
  const d = data as InfraNodeData;
  const securityFindingCount = d.securityFindingCount ?? 0;
  const updateNodeInternals = useUpdateNodeInternals();
  const accent = d.layerColor ?? getComponentLayerColor(d.typeKey, d.category);
  const impactClass = d.impactState ? ` impact-${d.impactState}` : '';
  const ghostClass = d.visibilityMode === 'ghost' ? ' node-ghost-mode' : '';
  const neighborClass = d.neighborhoodState ? ` node-neighbor-${d.neighborhoodState}` : '';
  const revealClass = d.tempRevealed ? ' node-temp-revealed' : '';
  const effectiveOpacity =
    d.neighborhoodState === 'dimmed'
      ? Math.min(d.nodeOpacity ?? 1, 0.22)
      : d.nodeOpacity;
  const nodeStyle: React.CSSProperties = {
    '--node-accent': d.overlay?.borderColor ?? accent,
    ...(d.overlay
      ? {
          borderColor: d.overlay.borderColor,
          backgroundImage: `linear-gradient(180deg, ${d.overlay.bgTint}, transparent 62%)`,
        }
      : {}),
    ...(effectiveOpacity !== undefined && effectiveOpacity < 1 ? { opacity: effectiveOpacity } : {}),
  } as React.CSSProperties;

  const ports = getComponentPorts(d.role, d.category, d.typeKey, d.customPorts);
  const portsSig = ports.map((p) => `${p.id}:${p.type}:${p.position}`).join('|');

  useEffect(() => {
    updateNodeInternals(id);
  }, [id, portsSig, updateNodeInternals]);

  const utilBar = (label: string, pct: number | null | undefined) => {
    if (pct === null || pct === undefined) return null;
    const clamped = Math.min(100, Math.max(0, pct));
    const cls = pct > 100 ? 'bar-crit' : pct >= 85 ? 'bar-warn' : 'bar-ok';
    return (
      <div className="node-util-row" key={label}>
        <span>{label}</span>
        <div className="node-util-track">
          <div className={`node-util-fill ${cls}`} style={{ width: `${clamped}%` }} />
        </div>
        <span className={pct > 100 ? 'text-crit' : ''}>{pct}%</span>
      </div>
    );
  };

  return (
    <div
      className={`studio-node role-${d.role}${selected ? ' is-selected' : ''}${impactClass}${ghostClass}${neighborClass}${revealClass}`}
      style={nodeStyle}
      title={d.name}
    >
      {ports.map((port) => {
        const posStyle = getPortHandlePositionStyle(ports, port);
        const dirTag = port.type === 'target' ? 'WE' : 'WY';
        return (
          <Handle
            key={port.id}
            id={port.id}
            type={port.type}
            position={port.position}
            className={`studio-handle studio-handle-${port.type}${port.isCustom ? ' studio-handle-custom' : ''}`}
            style={{ background: port.color, ...posStyle }}
            title={`${port.label} (${dirTag}) - ${port.hint}`}
          />
        );
      })}

      <div className="studio-node-stripe" />
      <div className="studio-node-head">
        <span className="studio-node-icon" style={{ '--layer-accent': accent } as React.CSSProperties}>
          <CategoryIcon category={d.category} size={15} />
        </span>
        <div
          className="studio-node-titles"
          style={
            d.labelOpacity !== undefined && d.labelOpacity < 1
              ? { opacity: d.labelOpacity }
              : undefined
          }
        >
          <div className="studio-node-name" title={d.name}>
            {d.name}
          </div>
          <div className="studio-node-type">
            {d.typeLabel}
            {d.version && <span className="node-detail-only"> · {d.version}</span>}
          </div>
        </div>
        {d.tempRevealed && (
          <span className="node-reveal-badge" title="Tymczasowo ujawniony z ukrytej warstwy">
            <Eye size={11} />
          </span>
        )}
        {(d.layoutLocked || d.editLocked) && (
          <span
            className="node-lock-badge"
            title={
              d.editLocked
                ? 'Zablokowany w tym widoku (Lock Layout / Edit - nie zastepuje RBAC)'
                : 'Zablokowana pozycja w tym widoku (Lock Layout)'
            }
          >
            <Lock size={11} />
          </span>
        )}
        {(d.hasWarning || (d.propagatedWarningCount ?? 0) > 0) && (
          <span
            className="node-warn-badge"
            title={
              (d.propagatedWarningCount ?? 0) > 0
                ? `Wykryto ostrzeżenie (w tym ${d.propagatedWarningCount} z zasobów wewnętrznych)`
                : 'Wykryto ostrzeżenie analizy'
            }
          >
            <AlertTriangle size={13} />
          </span>
        )}
        {securityFindingCount > 0 && (
          <NodeSecurityBadge count={securityFindingCount} critical={d.criticalSecurity} />
        )}
      </div>

      {d.layerIndicators && d.layerIndicators.length > 0 && (
        <NodeLayerStrip indicators={d.layerIndicators} nodeId={d.nodeId ?? id} />
      )}

      {(d.cpu !== undefined ||
        d.ram !== undefined ||
        d.storage !== undefined ||
        d.costPln !== undefined ||
        (d.replicas && d.replicas > 1) ||
        (d.cveCount && d.cveCount > 0) ||
        (d.propagatedCveCount && d.propagatedCveCount > 0) ||
        (d.crossEdgeCount && d.crossEdgeCount > 0)) && (
        <div className="studio-node-chips node-detail-only">
          {d.cpu !== undefined && <span className="chip">{d.cpu} vCPU</span>}
          {d.ram !== undefined && <span className="chip">{d.ram} GB</span>}
          {d.storage !== undefined && <span className="chip">{d.storage} GB dysk</span>}
          {d.replicas !== undefined && d.replicas > 1 && <span className="chip chip-accent">×{d.replicas}</span>}
          {d.costPln !== undefined && <span className="chip chip-cost">{d.costPln} zł</span>}
          {d.cveCount !== undefined && d.cveCount > 0 && (
            <span className="chip chip-crit" title="Dopasowane podatności CVE">
              {d.cveCount} CVE
            </span>
          )}
          {d.propagatedCveCount !== undefined && d.propagatedCveCount > 0 && (
            <span className="chip chip-crit" title="Podatności propagowane z zasobów wewnętrznych blueprintu">
              +{d.propagatedCveCount} CVE wew.
            </span>
          )}
          {d.crossEdgeCount !== undefined && d.crossEdgeCount > 0 && (
            <span className="chip chip-accent" title="Powiązania zasobów wewnętrznych z innymi komponentami / blueprintami">
              ⇢ {d.crossEdgeCount} pow.
            </span>
          )}
        </div>
      )}

      {d.overlay && <NodeOverlayBadge overlay={d.overlay} nodeId={d.nodeId ?? id} />}

      {d.role === 'provider' && (d.cpuUtilPct !== undefined || d.ramUtilPct !== undefined) && (
        <div className="node-util-block node-detail-only">
          {utilBar('CPU', d.cpuUtilPct)}
          {utilBar('RAM', d.ramUtilPct)}
        </div>
      )}

      {d.nodeId && d.hiddenDepCount !== undefined && d.hiddenDepCount > 0 && d.onOpenHiddenDeps && (
        <div className="node-hidden-deps-row nodrag nopan">
          <button
            type="button"
            className="node-hidden-deps-pill"
            data-testid={`hidden-deps-pill-${d.nodeId}`}
            title={`Ukryte zaleznosci: ${d.hiddenDepCount} (WE: ${d.hiddenDepInCount ?? 0}, WY: ${d.hiddenDepOutCount ?? 0}) - kliknij, aby zobaczyc lub tymczasowo ujawnic`}
            onClick={(e) => {
              e.stopPropagation();
              d.onOpenHiddenDeps?.(d.nodeId!);
            }}
          >
            <Link2 size={10} /> +{d.hiddenDepCount} ukrytych zal.
          </button>
        </div>
      )}

      {d.nodeId && d.onOpenBlueprint && d.category === 'Business' && (
        <div className="node-bp-actions node-bp-detail nodrag nopan">
          <button
            type="button"
            className="node-bp-btn node-bp-logical"
            title={t('behavioral.flowEditor.openBusinessFlowHint')}
            data-testid={`node-open-business-flow-${d.nodeId}`}
            onClick={(e) => {
              e.stopPropagation();
              d.onOpenBlueprint?.(d.nodeId!, 'business_flow');
            }}
          >
            <Workflow size={10} /> {t('behavioral.flowEditor.businessFlowTab')}
          </button>
        </div>
      )}

      {d.nodeId && d.onOpenBlueprint && d.category !== 'Business' && (
        <div className="node-bp-actions node-bp-detail nodrag nopan">
          <button
            type="button"
            className="node-bp-btn node-bp-stack"
            title="Otwórz Stos technologiczny (technologie osadzone, referencje, wersje i CVE)"
            onClick={(e) => {
              e.stopPropagation();
              d.onOpenBlueprint?.(d.nodeId!, 'stack');
            }}
          >
            <Cpu size={10} /> Stos{d.stackCount ? ` (${d.stackCount})` : ''}
          </button>
          <button
            type="button"
            className="node-bp-btn node-bp-logical"
            title={
              d.blueprintDomain
                ? 'Otwórz topologię i powiązania zasobów'
                : 'Otwórz Obiekty logiczne / zasoby wewnętrzne'
            }
            onClick={(e) => {
              e.stopPropagation();
              d.onOpenBlueprint?.(d.nodeId!, 'logical');
            }}
          >
            <GitBranch size={10} /> {d.blueprintDomain ? 'Topologia' : 'Obiekty'}
            {(d.childCount ?? d.logicalCount) ? ` (${d.childCount ?? d.logicalCount})` : ''}
          </button>
        </div>
      )}
    </div>
  );
});
