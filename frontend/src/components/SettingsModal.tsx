/**
 * INFRA-73 (UX-01) + INFRA-390 (SETTINGS-ARCH-01) + INFRA-182 + INFRA-391:
 * Unified Central Settings Modal & Integration / License NOTICE Hub.
 *
 * - Backed by `/api/v1/settings/effective`, `PUT /api/v1/settings/entries`, `DELETE /api/v1/settings/entries`
 * - Shows 7-scope effective value provenance (`default`, `installation`, `user`, `workspace`, `project`, `simulation`, `snapshot`, `system`)
 * - Respects system/security locks (read-only), Offline-First indicators, Basic/Advanced progressive disclosure
 * - Zero secret value exposure (Vault secrets remain managed via ID references in PlatformSecurityModal)
 * - Full keyboard navigation & Escape close
 */
import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Cpu,
  Database,
  DollarSign,
  Eye,
  FileText,
  Globe,
  HardDrive,
  KeyRound,
  LayoutGrid,
  Lock,
  Palette,
  Plug,
  RotateCcw,
  Search,
  Settings,
  Shield,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  AppLocale,
  BuiltinWorkspaceDef,
  ColorblindPalette,
  EffectiveSettingItem,
  SettingScope,
  ThemeMode,
  UiDensity,
} from '../types/infratwin';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import { getEffectiveBuiltinWorkspaces } from '../utils/builtinWorkspaces';
import { type I18nKey, useI18n } from '../i18n';

export interface SettingsModalProps {
  open: boolean;
  projectId: string;
  isAdmin?: boolean;
  onClose: () => void;
  onOpenSecurityModal?: () => void;
}

type SettingsSectionId =
  | 'general'
  | 'appearance'
  | 'compute_performance'
  | 'visualization'
  | 'economics_currency'
  | 'integrations'
  | 'security_privacy'
  | 'storage_cache'
  | 'notice';

const SECTIONS: { id: SettingsSectionId; icon: ReactNode }[] = [
  { id: 'general', icon: <Globe size={14} /> },
  { id: 'appearance', icon: <Palette size={14} /> },
  { id: 'compute_performance', icon: <Cpu size={14} /> },
  { id: 'visualization', icon: <Eye size={14} /> },
  { id: 'economics_currency', icon: <DollarSign size={14} /> },
  { id: 'integrations', icon: <Plug size={14} /> },
  { id: 'security_privacy', icon: <Shield size={14} /> },
  { id: 'storage_cache', icon: <HardDrive size={14} /> },
  { id: 'notice', icon: <FileText size={14} /> },
];

const HIDDEN_SETTING_KEYS = new Set(['general.ui_mode', 'workspaces.default_workspace']);

const APP_VERSION = typeof __APP_VERSION__ === 'string' ? __APP_VERSION__ : '0.3.0-rc.1';

const THIRD_PARTY_NOTICES = [
  { name: `InfraTwin Studio v${APP_VERSION}`, license: 'Apache-2.0 · Copyright 2026 Robert Redliński', scope: 'Core platform' },
  { name: 'React & React DOM', license: 'MIT License', scope: 'Frontend UI runtime' },
  { name: '@xyflow/react', license: 'MIT License', scope: 'Graph canvas renderer' },
  { name: 'lucide-react', license: 'ISC License', scope: 'Icon set' },
  { name: 'FastAPI / Pydantic / SQLAlchemy', license: 'MIT License', scope: 'Backend API & ORM' },
  { name: 'PostgreSQL 17 + Python Native Graph Engine', license: 'PostgreSQL / Apache-2.0', scope: 'Local-first storage & synchronous in-process graph queries (ADR-012)' },
];

function applySettingLocally(key: string, value: unknown, explicit = true): void {
  switch (key) {
    case 'general.language':
      if (value === 'pl' || value === 'en') workspaceStore.setLocale(value as AppLocale);
      break;
    case 'general.ui_mode':
      if (value === 'basic' || value === 'advanced') workspaceStore.setUiMode(value);
      break;
    case 'appearance.theme':
      if (value === 'dark' || value === 'light' || value === 'high_contrast') {
        workspaceStore.setTheme(value as ThemeMode);
      }
      break;
    case 'appearance.colorblind_palette':
      if (value === 'default' || value === 'okabe_ito' || value === 'high_contrast') {
        workspaceStore.setColorblindPalette(value as ColorblindPalette);
      }
      break;
    case 'appearance.reduced_motion':
      if (typeof value === 'boolean') workspaceStore.setOverlayReducedMotion(value);
      break;
    case 'appearance.density':
      if (value === 'comfortable' || value === 'compact') {
        workspaceStore.setDensity(value as UiDensity);
      }
      break;
    case 'visualization.show_minimap':
      if (typeof value === 'boolean') workspaceStore.hydrateShowMiniMap(value, explicit);
      break;
    case 'visualization.experimental_3d_layer_view':
      if (typeof value === 'boolean') workspaceStore.setLayer3DEnabled(value);
      break;
    case 'visualization.experimental_simulation_playground':
      if (typeof value === 'boolean') workspaceStore.setExperimentalPlaygroundEnabled(value);
      break;
    case 'compute.resource_profile':
      if (value === 'eco' || value === 'balanced' || value === 'performance' || value === 'custom') {
        workspaceStore.setResourceProfile(value);
      }
      break;
    case 'compute.performance_profiler_enabled':
      if (typeof value === 'boolean') workspaceStore.setPerformanceProfilerEnabled(value);
      break;
    case 'economics.display_currency':
      if (value === 'PLN' || value === 'EUR' || value === 'USD' || value === 'GBP') {
        workspaceStore.setDisplayCurrency(value);
      }
      break;
    case 'workspaces.default_workspace':
      if (typeof value === 'string') workspaceStore.setActiveWorkspaceKey(value);
      break;
    default:
      break;
  }
}

function buildFallbackItems(): EffectiveSettingItem[] {
  const v = workspaceStore.getState().view;
  return [
    {
      key: 'general.language',
      section: 'general',
      label: 'Interface Language',
      label_pl: 'Język interfejsu',
      description: 'UI display language (EN/PL). Never alters canonical technical keys or simulation results.',
      description_pl: 'Język wyświetlania interfejsu (EN/PL). Nigdy nie zmienia kluczy technicznych ani wyników symulacji.',
      value_type: 'enum',
      allowed_values: ['pl', 'en'],
      min_value: null,
      max_value: null,
      default_value: 'pl',
      effective_value: v.locale,
      effective_scope: 'user',
      effective_scope_id: 'local',
      editable_scopes: ['installation', 'user', 'workspace', 'project'],
      locked_system: false,
      requires_restart: false,
      requires_internet: false,
      advanced_only: false,
      overrides: {},
    },
    {
      key: 'general.ui_mode',
      section: 'general',
      label: 'Interface Complexity Mode',
      label_pl: 'Tryb złożoności interfejsu',
      description: 'Basic Mode shows everyday essentials; Advanced Mode exposes sliders, rules, and diagnostics.',
      description_pl: 'Tryb podstawowy pokazuje najważniejsze kontrolki; tryb zaawansowany odsłania suwaki, reguły i diagnostykę.',
      value_type: 'enum',
      allowed_values: ['basic', 'advanced'],
      min_value: null,
      max_value: null,
      default_value: 'basic',
      effective_value: v.uiMode,
      effective_scope: 'user',
      effective_scope_id: 'local',
      editable_scopes: ['user', 'workspace', 'project'],
      locked_system: false,
      requires_restart: false,
      requires_internet: false,
      advanced_only: false,
      overrides: {},
    },
    {
      key: 'appearance.theme',
      section: 'appearance',
      label: 'Color Theme',
      label_pl: 'Motyw kolorystyczny',
      description: 'Choose Dark, Light, or High-Contrast WCAG theme.',
      description_pl: 'Wybierz motyw ciemny (Dark), jasny (Light) lub wysoki kontrast (WCAG).',
      value_type: 'enum',
      allowed_values: ['dark', 'light', 'high_contrast'],
      min_value: null,
      max_value: null,
      default_value: 'dark',
      effective_value: v.theme,
      effective_scope: 'user',
      effective_scope_id: 'local',
      editable_scopes: ['user', 'workspace'],
      locked_system: false,
      requires_restart: false,
      requires_internet: false,
      advanced_only: false,
      overrides: {},
    },
    {
      key: 'appearance.colorblind_palette',
      section: 'appearance',
      label: 'Overlay Color Palette',
      label_pl: 'Paleta kolorów nakładek',
      description: 'Select Default, Okabe-Ito colorblind-safe, or High-Contrast palettes.',
      description_pl: 'Wybierz paletę domyślną, bezpieczną dla daltonistów (Okabe-Ito) lub wysoki kontrast.',
      value_type: 'enum',
      allowed_values: ['default', 'okabe_ito', 'high_contrast'],
      min_value: null,
      max_value: null,
      default_value: 'default',
      effective_value: v.colorblindPalette,
      effective_scope: 'user',
      effective_scope_id: 'local',
      editable_scopes: ['user', 'workspace'],
      locked_system: false,
      requires_restart: false,
      requires_internet: false,
      advanced_only: false,
      overrides: {},
    },
    {
      key: 'appearance.reduced_motion',
      section: 'appearance',
      label: 'Reduce Motion & Animations',
      label_pl: 'Ogranicz ruch i animacje',
      description: 'Disable CSS/SVG animations and simulation autoplay.',
      description_pl: 'Wyłącza animacje CSS/SVG i autoodtwarzanie symulacji.',
      value_type: 'bool',
      allowed_values: [],
      min_value: null,
      max_value: null,
      default_value: false,
      effective_value: v.overlayReducedMotion,
      effective_scope: 'user',
      effective_scope_id: 'local',
      editable_scopes: ['user', 'workspace'],
      locked_system: false,
      requires_restart: false,
      requires_internet: false,
      advanced_only: false,
      overrides: {},
    },
    {
      key: 'appearance.density',
      section: 'appearance',
      label: 'UI Density',
      label_pl: 'Gęstość interfejsu',
      description: 'Controls spacing of sidebars, rows, and inspector panels.',
      description_pl: 'Reguluje odstępy w panelach bocznych, tabelach i inspektorze.',
      value_type: 'enum',
      allowed_values: ['comfortable', 'compact'],
      min_value: null,
      max_value: null,
      default_value: 'comfortable',
      effective_value: v.density,
      effective_scope: 'user',
      effective_scope_id: 'local',
      editable_scopes: ['user', 'workspace'],
      locked_system: false,
      requires_restart: false,
      requires_internet: false,
      advanced_only: false,
      overrides: {},
    },
    {
      key: 'workspaces.default_workspace',
      section: 'workspaces',
      label: 'Default Workspace',
      label_pl: 'Domyślna przestrzeń robocza',
      description: 'Fallback Role-Based Workspace when no project-specific override is active.',
      description_pl: 'Domyślna przestrzeń robocza (Role-Based Workspace), gdy brak wyboru dla projektu.',
      value_type: 'enum',
      allowed_values: [
        'general',
        'infrastructure',
        'engineering',
        'security',
        'reliability',
        'performance',
        'architecture',
        'economics',
        'model_studio',
        'overview',
      ],
      min_value: null,
      max_value: null,
      default_value: 'general',
      effective_value: v.activeWorkspaceKey,
      effective_scope: 'user',
      effective_scope_id: 'local',
      editable_scopes: ['installation', 'user', 'project'],
      locked_system: false,
      requires_restart: false,
      requires_internet: false,
      advanced_only: false,
      overrides: {},
    },
    {
      key: 'visualization.show_minimap',
      section: 'visualization',
      label: 'Show Canvas MiniMap',
      label_pl: 'Pokaż minimapę grafu',
      description: 'Display the interactive minimap overlay on the graph canvas.',
      description_pl: 'Wyświetla interaktywną minimapę w narożniku edytora grafu.',
      value_type: 'bool',
      allowed_values: [],
      min_value: null,
      max_value: null,
      default_value: false,
      effective_value: v.showMiniMap,
      effective_scope: 'user',
      effective_scope_id: 'local',
      editable_scopes: ['user', 'workspace', 'project'],
      locked_system: false,
      requires_restart: false,
      requires_internet: false,
      advanced_only: false,
      overrides: {},
    },
    {
      key: 'visualization.experimental_3d_layer_view',
      section: 'visualization',
      label: 'Experimental 3D Layer View (WebGL)',
      label_pl: 'Eksperymentalny widok warstw 3D (WebGL)',
      description: 'Enable the 2D | 3D switcher in the graph editor. Disabling returns immediately to 2D view.',
      description_pl: 'Włącza przełącznik 2D | 3D w edytorze grafu. Wyłączenie natychmiast przywraca widok 2D.',
      value_type: 'bool',
      allowed_values: [],
      min_value: null,
      max_value: null,
      default_value: true,
      effective_value: v.layer3d.enabled,
      effective_scope: 'user',
      effective_scope_id: 'local',
      editable_scopes: ['installation', 'user', 'workspace', 'project'],
      locked_system: false,
      requires_restart: false,
      requires_internet: false,
      advanced_only: false,
      overrides: {},
    },
    {
      key: 'visualization.experimental_simulation_playground',
      section: 'visualization',
      label: 'Experimental Simulation Playground (Do Not Merge)',
      label_pl: 'Eksperymentalny Simulation Playground (Do Not Merge)',
      description: 'Enable the procedural Simulation Playground workspace (3D particles, heatmaps & highlighting, Blueprints, custom functions/curves, shared noise, multi-dimensional actors, multi-track timeline).',
      description_pl: 'Włącza eksperymentalne środowisko proceduralnej symulacji (cząsteczki 3D, heatmapy i podświetlanie, Blueprinty, własne funkcje i krzywe, współdzielony szum, wielowymiarowi aktorzy, wielościeżkowa oś czasu).',
      value_type: 'bool',
      allowed_values: [],
      min_value: null,
      max_value: null,
      default_value: true,
      effective_value: v.experimentalPlaygroundEnabled,
      effective_scope: 'user',
      effective_scope_id: 'local',
      editable_scopes: ['installation', 'user', 'workspace', 'project'],
      locked_system: false,
      requires_restart: false,
      requires_internet: false,
      advanced_only: false,
      overrides: {},
    },
    {
      key: 'economics.display_currency',
      section: 'economics_currency',
      label: 'Display Currency',
      label_pl: 'Waluta prezentacji',
      description: 'Presentation currency preference for UI displays.',
      description_pl: 'Preferowana waluta prezentacji w UI.',
      value_type: 'enum',
      allowed_values: ['PLN', 'EUR', 'USD', 'GBP'],
      min_value: null,
      max_value: null,
      default_value: 'PLN',
      effective_value: v.displayCurrency,
      effective_scope: 'user',
      effective_scope_id: 'local',
      editable_scopes: ['user', 'workspace', 'project'],
      locked_system: false,
      requires_restart: false,
      requires_internet: false,
      advanced_only: false,
      overrides: {},
    },
    {
      key: 'compute.resource_profile',
      section: 'compute_performance',
      label: 'Local Resource Profile',
      label_pl: 'Lokalny profil zasobowy',
      description: 'Eco, Balanced, Performance, or Custom local compute envelope.',
      description_pl: 'Lokalny profil wykorzystania zasobów: Eco, Balanced, Performance lub Custom.',
      value_type: 'enum',
      allowed_values: ['eco', 'balanced', 'performance', 'custom'],
      min_value: null,
      max_value: null,
      default_value: 'balanced',
      effective_value: v.resourceProfile,
      effective_scope: 'user',
      effective_scope_id: 'local',
      editable_scopes: ['installation', 'user', 'project', 'simulation'],
      locked_system: false,
      requires_restart: false,
      requires_internet: false,
      advanced_only: false,
      overrides: {},
    },
    {
      key: 'security.allow_arbitrary_code_execution',
      section: 'security_privacy',
      label: 'Arbitrary Code Execution',
      label_pl: 'Wykonywanie dowolnego kodu',
      description: 'Permanently disabled by security policy.',
      description_pl: 'Trwale zablokowane przez politykę bezpieczeństwa.',
      value_type: 'bool',
      allowed_values: [],
      min_value: null,
      max_value: null,
      default_value: false,
      effective_value: false,
      effective_scope: 'system',
      effective_scope_id: 'system',
      editable_scopes: [],
      locked_system: true,
      requires_restart: false,
      requires_internet: false,
      advanced_only: false,
      overrides: {},
    },
  ];
}

function formatScopeLabel(scope: string, t: (k: I18nKey) => string): string {
  switch (scope) {
    case 'default':
      return t('settings.scope.default');
    case 'system':
      return t('settings.scope.system');
    case 'installation':
      return t('settings.scope.installation');
    case 'user':
      return t('settings.scope.user');
    case 'workspace':
      return t('settings.scope.workspace');
    case 'project':
      return t('settings.scope.project');
    case 'simulation':
      return t('settings.scope.simulation');
    case 'snapshot':
      return t('settings.scope.snapshot');
    default:
      return scope;
  }
}

function formatEnumOptionLabel(
  itemKey: string,
  val: string,
  locale: AppLocale,
  t: (k: I18nKey) => string,
  workspaces: BuiltinWorkspaceDef[]
): string {
  if (itemKey === 'appearance.theme') {
    if (val === 'dark') return t('a11y.themeDark');
    if (val === 'light') return t('a11y.themeLight');
    if (val === 'high_contrast') return t('a11y.themeHighContrast');
  }
  if (itemKey === 'appearance.colorblind_palette') {
    if (val === 'default') return t('a11y.paletteDefault');
    if (val === 'okabe_ito') return t('a11y.paletteOkabeIto');
    if (val === 'high_contrast') return t('a11y.paletteHighContrast');
  }
  if (itemKey === 'workspaces.default_workspace') {
    const ws = workspaces.find((w) => w.key === val);
    if (ws) return locale === 'pl' ? ws.name_pl : ws.name;
  }
  const enumKey = `settings.enum.${val}` as I18nKey;
  const translated = t(enumKey);
  if (translated !== enumKey) return translated;
  return val;
}

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])';

export function SettingsModal({
  open,
  projectId,
  isAdmin = true,
  onClose,
  onOpenSecurityModal,
}: SettingsModalProps) {
  const { locale, t } = useI18n();
  const activeWorkspaceKey = useWorkspaceStore((s) => s.view.activeWorkspaceKey);
  const builtinWorkspacesRegistry = useWorkspaceStore((s) => s.view.builtinWorkspacesRegistry);

  const workspaces = useMemo(
    () => getEffectiveBuiltinWorkspaces(builtinWorkspacesRegistry),
    [builtinWorkspacesRegistry]
  );

  const [activeSection, setActiveSection] = useState<SettingsSectionId>('general');
  const [targetScope, setTargetScope] = useState<SettingScope>('user');
  const [search, setSearch] = useState('');
  const [items, setItems] = useState<EffectiveSettingItem[]>([]);
  const [draftValues, setDraftValues] = useState<Record<string, string>>({});
  const [statusMsg, setStatusMsg] = useState('');
  const [errorMsg, setErrorMsg] = useState('');
  const [loading, setLoading] = useState(false);

  const dialogRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  const loadSettings = useCallback(async () => {
    setLoading(true);
    setErrorMsg('');
    try {
      const resp = await api.getEffectiveSettings({
        project_id: projectId || undefined,
        workspace_key: activeWorkspaceKey || undefined,
      });
      if (resp && Array.isArray(resp.items) && resp.items.length > 0) {
        setItems(resp.items);
      } else {
        setItems(buildFallbackItems());
      }
    } catch {
      setItems(buildFallbackItems());
    } finally {
      setDraftValues({});
      setLoading(false);
    }
  }, [projectId, activeWorkspaceKey]);

  useEffect(() => {
    if (!open) return;
    void loadSettings();
  }, [open, loadSettings]);

  // Keep targetScope valid if projectId or admin role changes while modal is open
  useEffect(() => {
    if (targetScope === 'project' && !projectId) {
      setTargetScope('user');
    } else if (targetScope === 'installation' && !isAdmin) {
      setTargetScope('user');
    }
  }, [targetScope, projectId, isAdmin]);

  // Focus management & focus trap (WCAG dialog pattern)
  useEffect(() => {
    if (!open) return;
    previousFocusRef.current = document.activeElement as HTMLElement | null;
    const focusTimer = window.setTimeout(() => {
      searchInputRef.current?.focus();
    }, 0);

    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === 'Tab' && dialogRef.current) {
        const focusables = Array.from(
          dialogRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)
        );
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.clearTimeout(focusTimer);
      window.removeEventListener('keydown', onKey);
      previousFocusRef.current?.focus?.();
    };
  }, [open, onClose]);

  const resolveScopeIdForTarget = (sc: SettingScope): string => {
    if (sc === 'project') return projectId || 'global';
    if (sc === 'workspace') return activeWorkspaceKey || 'general';
    return 'global';
  };

  const canEditInTargetScope = (item: EffectiveSettingItem): boolean => {
    if (item.locked_system || item.editable_scopes.length === 0) return false;
    if (targetScope === 'project' && !projectId) return false;
    if (targetScope === 'installation' && !isAdmin) return false;
    return item.editable_scopes.includes(targetScope);
  };

  const handleSaveValue = async (item: EffectiveSettingItem, nextValue: unknown) => {
    setErrorMsg('');
    setStatusMsg('');
    if (!canEditInTargetScope(item)) {
      setErrorMsg(
        `${t('settings.scopeUnavailable')} ${item.editable_scopes.map((sc) => formatScopeLabel(sc, t)).join(', ')}`
      );
      return;
    }

    const chosenScope: SettingScope = targetScope;
    const prevItems = items;
    const prevValue = item.effective_value;

    // Optimistic update for crisp UX - strictly rolled back on API failure
    applySettingLocally(item.key, nextValue);
    setItems((prev) =>
      prev.map((it) =>
        it.key === item.key
          ? {
              ...it,
              effective_value: nextValue,
              effective_scope: chosenScope,
              effective_scope_id: resolveScopeIdForTarget(chosenScope),
              overrides: { ...it.overrides, [chosenScope]: nextValue },
            }
          : it
      )
    );

    try {
      await api.upsertSettingEntry({
        scope: chosenScope,
        scope_id: resolveScopeIdForTarget(chosenScope),
        key: item.key,
        value: nextValue,
      });
      setStatusMsg(`${t('settings.saved')} (${item.key})`);
      void loadSettings();
    } catch (err) {
      applySettingLocally(item.key, prevValue, item.effective_scope !== 'default');
      setItems(prevItems);
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const commitIntDraft = (item: EffectiveSettingItem, raw: string) => {
    setDraftValues((prev) => {
      const next = { ...prev };
      delete next[item.key];
      return next;
    });
    const trimmed = raw.trim();
    if (!trimmed) return;
    const n = Number(trimmed);
    if (!Number.isInteger(n)) return;
    if (item.min_value !== null && n < item.min_value) return;
    if (item.max_value !== null && n > item.max_value) return;
    if (n === Number(item.effective_value ?? item.default_value)) return;
    void handleSaveValue(item, n);
  };

  const commitStringDraft = (item: EffectiveSettingItem, raw: string) => {
    setDraftValues((prev) => {
      const next = { ...prev };
      delete next[item.key];
      return next;
    });
    if (raw === String(item.effective_value ?? '')) return;
    void handleSaveValue(item, raw);
  };

  const handleReset = async (item: EffectiveSettingItem) => {
    setErrorMsg('');
    setStatusMsg('');
    const activeScope = item.effective_scope;
    if (
      activeScope === 'default' ||
      activeScope === 'system' ||
      activeScope === 'snapshot' ||
      (activeScope === 'installation' && !isAdmin)
    ) {
      setErrorMsg(t('settings.resetUnavailable'));
      return;
    }

    const prevItems = items;
    const prevValue = item.effective_value;
    const scopeId = item.effective_scope_id || resolveScopeIdForTarget(activeScope);

    try {
      await api.deleteSettingEntry({
        scope: activeScope,
        scope_id: scopeId,
        key: item.key,
      });
      applySettingLocally(item.key, item.default_value, false);
      setItems((prev) =>
        prev.map((it) =>
          it.key === item.key
            ? { ...it, effective_value: it.default_value, effective_scope: 'default', effective_scope_id: 'default' }
            : it
        )
      );
      setStatusMsg(`${t('settings.resetDone')} (${item.key})`);
      await loadSettings();
    } catch (err) {
      applySettingLocally(item.key, prevValue, item.effective_scope !== 'default');
      setItems(prevItems);
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((item) => {
      if (HIDDEN_SETTING_KEYS.has(item.key) || item.section === 'workspaces') return false;
      if (q) {
        return (
          item.key.toLowerCase().includes(q) ||
          item.label.toLowerCase().includes(q) ||
          item.label_pl.toLowerCase().includes(q) ||
          item.description.toLowerCase().includes(q) ||
          item.description_pl.toLowerCase().includes(q)
        );
      }
      return item.section === activeSection;
    });
  }, [items, search, activeSection]);

  if (!open) return null;

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        className="modal-card settings-modal-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby="settings-modal-title"
        data-testid="settings-modal"
      >
        <div className="modal-header settings-modal-header">
          <div className="settings-title-wrap">
            <Settings size={18} aria-hidden="true" />
            <div>
              <h2 id="settings-modal-title">{t('settings.title')}</h2>
              <small>{t('settings.subtitle')}</small>
            </div>
          </div>

          <div className="settings-header-controls">
            <span className="settings-offline-pill">
              <WifiOff size={12} aria-hidden="true" /> {t('settings.offlineBadge')}
            </span>
            <button
              type="button"
              className="icon-btn"
              onClick={onClose}
              aria-label={t('settings.close')}
              data-testid="settings-close-btn"
            >
              <X size={16} />
            </button>
          </div>
        </div>

        <div className="settings-toolbar">
          <label className="settings-search-box">
            <Search size={14} aria-hidden="true" />
            <input
              ref={searchInputRef}
              type="search"
              value={search}
              placeholder={t('settings.searchPlaceholder')}
              aria-label={t('settings.searchPlaceholder')}
              data-testid="settings-search-input"
              onChange={(e) => setSearch(e.target.value)}
            />
          </label>

          <label className="settings-scope-select">
            <span>{t('settings.scopeSelector')}:</span>
            <select
              aria-label={t('settings.scopeSelector')}
              value={targetScope}
              data-testid="settings-scope-select"
              onChange={(e) => setTargetScope(e.target.value as SettingScope)}
            >
              <option value="user">{t('settings.scope.user')}</option>
              <option value="workspace">{t('settings.scope.workspace')} ({activeWorkspaceKey})</option>
              {projectId && <option value="project">{t('settings.scope.project')}</option>}
              {isAdmin && <option value="installation">{t('settings.scope.installation')}</option>}
            </select>
          </label>
        </div>

        {(statusMsg || errorMsg) && (
          <div
            className={`settings-feedback ${errorMsg ? 'is-error' : 'is-ok'}`}
            role="status"
            aria-live="polite"
          >
            {errorMsg || statusMsg}
          </div>
        )}

        <div className="settings-body">
          <nav className="settings-sidebar" aria-label={t('a11y.settingsSectionsAria')}>
            {SECTIONS.map((sec) => (
              <button
                key={sec.id}
                type="button"
                className={`settings-nav-btn${activeSection === sec.id && !search ? ' is-active' : ''}`}
                data-testid={`settings-sec-${sec.id}`}
                onClick={() => {
                  setSearch('');
                  setActiveSection(sec.id);
                }}
              >
                {sec.icon}
                <span>{t(`settings.section.${sec.id}`)}</span>
              </button>
            ))}
          </nav>

          <div className="settings-content">
            {activeSection === 'notice' && !search ? (
              <div className="settings-notice-panel" data-testid="settings-notice-panel">
                <h3>{t('settings.section.notice')}</h3>
                <p className="muted-text">{t('settings.noticeIntro')}</p>
                <div className="settings-notice-list">
                  {THIRD_PARTY_NOTICES.map((n) => (
                    <div key={n.name} className="settings-notice-row">
                      <strong>{n.name}</strong>
                      <span>{n.scope}</span>
                      <code>{n.license}</code>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <>
                {loading && items.length === 0 ? (
                  <div className="settings-loading">{t('common.loading')}</div>
                ) : (
                  <div className="settings-items-list">
                    {filteredItems.map((item) => {
                      const label = locale === 'pl' ? item.label_pl : item.label;
                      const desc = locale === 'pl' ? item.description_pl : item.description;
                      const scopeAllowed = canEditInTargetScope(item);
                      const isDisabled = !scopeAllowed;
                      const canReset =
                        !item.locked_system &&
                        item.effective_scope !== 'default' &&
                        item.effective_scope !== 'system' &&
                        item.effective_scope !== 'snapshot' &&
                        (item.effective_scope !== 'installation' || isAdmin);

                      return (
                        <div
                          key={item.key}
                          className={`settings-item-row${item.locked_system ? ' is-locked' : ''}${
                            !item.locked_system && !scopeAllowed ? ' is-scope-unavailable' : ''
                          }`}
                          data-testid={`setting-row-${item.key}`}
                        >
                          <div className="settings-item-info">
                            <div className="settings-item-title-line">
                              <strong>{label}</strong>
                              <code className="settings-key-code">{item.key}</code>
                              <span className="settings-scope-badge" data-testid={`setting-scope-${item.key}`}>
                                {t('settings.effectiveFrom')}: {formatScopeLabel(item.effective_scope, t)}
                              </span>
                              {item.locked_system && (
                                <span className="settings-flag-pill is-locked">
                                  <Lock size={11} /> {t('settings.lockedSystem')}
                                </span>
                              )}
                              {item.requires_restart && (
                                <span className="settings-flag-pill is-warn">
                                  {t('settings.requiresRestart')}
                                </span>
                              )}
                              {item.requires_internet && (
                                <span className="settings-flag-pill is-net">
                                  <Wifi size={11} /> {t('settings.requiresInternet')}
                                </span>
                              )}
                            </div>
                            <p className="settings-item-desc">{desc}</p>
                            {!item.locked_system && !scopeAllowed && item.editable_scopes.length > 0 && (
                              <p
                                className="settings-scope-hint"
                                data-testid={`setting-scope-hint-${item.key}`}
                              >
                                {t('settings.scopeUnavailable')}{' '}
                                {item.editable_scopes
                                  .map((sc) => formatScopeLabel(sc, t))
                                  .join(', ')}
                              </p>
                            )}
                          </div>

                          <div className="settings-item-control">
                            {item.value_type === 'bool' ? (
                              <label className="settings-toggle-label">
                                <input
                                  type="checkbox"
                                  disabled={isDisabled}
                                  checked={Boolean(item.effective_value)}
                                  aria-label={label}
                                  data-testid={`setting-input-${item.key}`}
                                  onChange={(e) => void handleSaveValue(item, e.target.checked)}
                                />
                                <span>{item.effective_value ? 'ON' : 'OFF'}</span>
                              </label>
                            ) : item.value_type === 'enum' ? (
                              <select
                                disabled={isDisabled}
                                value={String(item.effective_value ?? item.default_value)}
                                aria-label={label}
                                data-testid={`setting-input-${item.key}`}
                                onChange={(e) => void handleSaveValue(item, e.target.value)}
                              >
                                {item.allowed_values.map((val) => (
                                  <option key={val} value={val}>
                                    {formatEnumOptionLabel(item.key, val, locale, t, workspaces)}
                                  </option>
                                ))}
                              </select>
                            ) : item.value_type === 'int' ? (
                              <input
                                type="number"
                                disabled={isDisabled}
                                min={item.min_value ?? undefined}
                                max={item.max_value ?? undefined}
                                value={
                                  draftValues[item.key] ??
                                  String(item.effective_value ?? item.default_value)
                                }
                                aria-label={label}
                                data-testid={`setting-input-${item.key}`}
                                onChange={(e) =>
                                  setDraftValues((prev) => ({ ...prev, [item.key]: e.target.value }))
                                }
                                onBlur={(e) => commitIntDraft(item, e.target.value)}
                                onKeyDown={(e) => {
                                  if (e.key === 'Enter') {
                                    e.preventDefault();
                                    commitIntDraft(item, e.currentTarget.value);
                                  }
                                }}
                              />
                            ) : (
                              <input
                                type="text"
                                readOnly={isDisabled}
                                disabled={isDisabled}
                                value={draftValues[item.key] ?? String(item.effective_value ?? '')}
                                aria-label={label}
                                data-testid={`setting-input-${item.key}`}
                                onChange={(e) =>
                                  setDraftValues((prev) => ({ ...prev, [item.key]: e.target.value }))
                                }
                                onBlur={(e) => commitStringDraft(item, e.target.value)}
                                onKeyDown={(e) => {
                                  if (e.key === 'Enter') {
                                    e.preventDefault();
                                    commitStringDraft(item, e.currentTarget.value);
                                  }
                                }}
                              />
                            )}

                            {canReset && (
                              <button
                                type="button"
                                className="btn-xs"
                                title={t('settings.resetToDefault')}
                                aria-label={`${t('settings.resetToDefault')}: ${label}`}
                                data-testid={`setting-reset-${item.key}`}
                                onClick={() => void handleReset(item)}
                              >
                                <RotateCcw size={12} />
                              </button>
                            )}
                          </div>
                        </div>
                      );
                    })}

                    {activeSection === 'visualization' && !search && (
                      <div className="settings-shortcut-card">
                        <LayoutGrid size={15} />
                        <div>
                          <strong>{t('docks.reset')}</strong>
                          <p className="muted-text">{t('settings.resetPanelsDesc')}</p>
                        </div>
                        <button
                          type="button"
                          className="btn-xs"
                          data-testid="settings-reset-panels-btn"
                          onClick={() => {
                            workspaceStore.resetWorkspaceDocks();
                            setStatusMsg(t('settings.resetPanelsDone'));
                          }}
                        >
                          <RotateCcw size={12} /> {t('docks.reset')}
                        </button>
                      </div>
                    )}

                    {activeSection === 'security_privacy' && onOpenSecurityModal && (
                      <div className="settings-shortcut-card">
                        <KeyRound size={15} />
                        <div>
                          <strong>{t('settings.securityCardTitle')}</strong>
                          <p className="muted-text">{t('settings.securityCardDesc')}</p>
                        </div>
                        <button
                          type="button"
                          className="btn-xs"
                          onClick={() => {
                            onClose();
                            onOpenSecurityModal();
                          }}
                        >
                          {t('header.secretsAudit')}
                        </button>
                      </div>
                    )}

                    {activeSection === 'integrations' && (
                      <div className="settings-shortcut-card">
                        <Database size={15} />
                        <div>
                          <strong>{t('settings.integrationsCardTitle')}</strong>
                          <p className="muted-text">{t('settings.integrationsCardDesc')}</p>
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
