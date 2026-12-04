/**
 * INFRA-391 (I18N-01): Unified offline-first Internationalization (EN/PL) & Locale Formatting.
 *
 * Hard invariants:
 * - Never translates canonical technical keys (type_key, component_uid, relationship_uid, enum states, AST/DSL).
 * - Simulation calculations, ordinal UTF-8 sorting, and SimulationCache keys are 100% independent of locale.
 * - 100% key parity between `pl` and `en` enforced at compile time (`Record<I18nKey, string>`) and in Vitest CI.
 */
import { useCallback } from 'react';
import type { AppLocale } from '../types/infratwin';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';

export const PL_MESSAGES = {
  // Header & Navigation
  'header.save': 'Zapisz',
  'header.saveTooltip': 'Zapisz model i odśwież graf zależności (Ctrl+S)',
  'header.unsaved': '● Niezapisane',
  'header.revision': '✓ Rewizja',
  'header.aiAssistant': 'Asystent AI',
  'header.aiAssistantTooltip': 'Otwórz Asystenta AI do dodawania i edycji komponentów językiem naturalnym',
  'header.file': 'Plik',
  'header.fileTooltip': 'Szablony architektur, Import/Eksport IaC, JSON i YAML',
  'header.templates': 'Szablony architektur',
  'header.iac': 'Import / Eksport IaC (Compose, K8s, Terraform)',
  'header.importFile': 'Importuj z pliku (JSON / YAML)',
  'header.exportJson': 'Eksportuj model (JSON)',
  'header.exportYaml': 'Eksportuj model (YAML)',
  'header.compare': 'Porównaj',
  'header.compareTooltip': 'Porównaj warianty, snapshoty lub całe środowiska (np. DEV vs PROD)',
  'header.secretsAudit': 'Sekrety i audyt',
  'header.secretsAuditTooltip': 'Magazyn sekretów, Dziennik audytu i tryb dostępu RBAC (SEC-01)',
  'header.settings': 'Ustawienia',
  'header.settingsTooltip': 'Centralny panel ustawień, motywy, język i dostępność (Ctrl+,)',
  'header.modeBasic': 'Podstawowy',
  'header.modeAdvanced': 'Zaawansowany',
  'header.modeToggleTooltip': 'Przełącz tryb Basic / Advanced (Ctrl+Shift+M)',

  // Workspace tabs
  'tabs.groupModelAnalysis': 'Model i analizy',
  'tabs.groupKnowledge': 'Bazy wiedzy',
  'tabs.editor': 'Architektura',
  'tabs.inventory': 'Inwentarz',
  'tabs.analysis': 'Analiza modelu',
  'tabs.dependencies': 'Zależności modelu',
  'tabs.securityCenter': 'Security Center',
  'tabs.attack': 'Symulacja ataków',
  'tabs.failure': 'Symulacja uszkodzeń',
  'tabs.events': 'Zdarzenia i logi',
  'tabs.vulnerabilities': 'Podatności',
  'tabs.misconfigurations': 'Błędy konfig.',
  'tabs.manuals': 'Baza manuali',
  'tabs.showAll': 'Wszystkie moduły',
  'tabs.showWorkspaceOnly': 'Tylko moduły przestrzeni',

  // Role-Based Workspaces (INFRA-329)
  'workspace.switcherLabel': 'Przestrzeń robocza',
  'workspace.switcherTitle': 'Role-Based Workspaces (10 szablonów)',
  'workspace.rbacNotice': 'Ergonomia UI — uprawnienia dostępu kontroluje wyłącznie RBAC backendu.',
  'workspace.activeBadge': 'Aktywna',
  'workspace.roleLabel': 'Rola zawodowa',
  'workspace.applyPreset': 'Zastosuj powiązany preset widoku',
  'workspace.populationImpactBadge': 'Wpływ populacji',

  // Context Bar & Explorer (INFRA-17)
  'context.fullProject': 'Cały projekt',
  'context.back': 'Wstecz',
  'context.scope': 'Zakres',
  'context.searchPlaceholder': 'Szukaj komponentu na grafie (Ctrl+K)...',
  'context.fitView': 'Dopasuj widok',
  'context.contextualDeps': 'Zależności kontekstowe',
  'context.sidebarCatalog': 'Katalog',
  'context.sidebarExplorer': 'Eksplorator',
  'explorer.title': 'Eksplorator projektu',
  'explorer.perspective': 'Perspektywa',
  'explorer.perspective.infrastructure': 'Infrastruktura (hierarchia)',
  'explorer.perspective.types': 'Typy komponentów',
  'explorer.perspective.layers': 'Warstwy infrastruktury',
  'explorer.perspective.locations_zones': 'Lokalizacje i strefy',
  'explorer.perspective.systems_apps': 'Systemy i aplikacje',
  'explorer.searchPlaceholder': 'Filtruj zasoby...',
  'explorer.empty': 'Brak komponentów w bieżącym modelu.',
  'explorer.focus': 'Skup widok (Focus)',
  'explorer.isolate': 'Izoluj sąsiedztwo',
  'explorer.dependencies': 'Pokaż zależności',
  'explorer.dependents': 'Pokaż zależne',
  'explorer.openBlueprint': 'Otwórz strukturę wewnętrzną',

  // Context Menu (INFRA-181)
  'ctx.focus': 'Skup widok na komponencie (Focus)',
  'ctx.isolate': 'Izoluj sąsiedztwo (1 hop)',
  'ctx.showDependencies': 'Pokaż zależności wychodzące',
  'ctx.showDependents': 'Pokaż komponenty zależne',
  'ctx.openBlueprint': 'Otwórz strukturę wewnętrzną (Blueprint)',
  'ctx.revealInExplorer': 'Pokaż w Eksploratorze projektu',
  'ctx.hideTemporarily': 'Tymczasowo ukryj w tym widoku',
  'ctx.togglePin': 'Zablokuj / odblokuj pozycję (Pin)',
  'ctx.explainVisibility': 'Wyjaśnij widoczność',
  'ctx.soloPrimaryLayer': 'Tryb Solo dla warstwy komponentu',
  'ctx.resetView': 'Przywróć pełny widok (Reset)',
  'ctx.previousView': 'Cofnij zmianę widoku (Undo)',
  'ctx.fitView': 'Dopasuj cały graf do ekranu',
  'ctx.openSavedViews': 'Zapisz widok jako preset...',
  'ctx.nonMutatingNote': 'Akcje widoku nie modyfikują modelu infrastruktury.',

  // Analysis Drawer (INFRA-17)
  'drawer.toggleLabel': 'Panel analiz i problemów',
  'drawer.problems': 'Problemy',
  'drawer.analysis': 'Analiza',
  'drawer.simulation': 'Symulacja',
  'drawer.events': 'Zdarzenia',
  'drawer.noProblems': 'Brak wykrytych problemów walidacji lub ostrzeżeń.',
  'drawer.runAnalysisHint': 'Uruchom „Analiza modelu”, aby zaktualizować pojemność, TCO i SPOF.',
  'drawer.openFullEvents': 'Otwórz pełny Event Explorer',

  // Central Settings & Accessibility (INFRA-390 / INFRA-73 / INFRA-182)
  'settings.title': 'Centralne ustawienia InfraTwin Studio',
  'settings.subtitle': '7 zakresów (System -> Snapshot) · Local-First · Dostępność WCAG AA',
  'settings.searchPlaceholder': 'Szukaj ustawienia...',
  'settings.scopeSelector': 'Zakres zapisu',
  'settings.scope.user': 'Użytkownik (lokalne)',
  'settings.scope.workspace': 'Przestrzeń robocza',
  'settings.scope.project': 'Bieżący projekt',
  'settings.scope.installation': 'Instalacja (Admin)',
  'settings.effectiveFrom': 'Źródło efektywne',
  'settings.resetToDefault': 'Przywróć domyślne',
  'settings.lockedSystem': 'Zablokowane systemowo (read-only)',
  'settings.requiresRestart': 'Wymaga restartu',
  'settings.requiresInternet': 'Wymaga Internetu (opcjonalne)',
  'settings.offlineBadge': 'Tryb Local-First / Offline',
  'settings.section.general': 'Ogólne i język',
  'settings.section.appearance': 'Wygląd i dostępność',
  'settings.section.workspaces': 'Przestrzenie robocze',
  'settings.section.compute_performance': 'Obliczenia i wydajność',
  'settings.section.visualization': 'Wizualizacja grafu',
  'settings.section.economics_currency': 'Ekonomia i waluty',
  'settings.section.integrations': 'Integracje i źródła',
  'settings.section.security_privacy': 'Bezpieczeństwo i prywatność',
  'settings.section.storage_cache': 'Pamięć i cache',
  'settings.section.notice': 'Licencje i NOTICE',
  'settings.close': 'Zamknij',
  'settings.saved': 'Zapisano ustawienie.',
  'settings.resetDone': 'Przywrócono wartość domyślną.',
  'a11y.themeDark': 'Ciemny (Dark)',
  'a11y.themeLight': 'Jasny (Light)',
  'a11y.themeHighContrast': 'Wysoki kontrast (WCAG AAA)',
  'a11y.paletteDefault': 'Domyślna',
  'a11y.paletteOkabeIto': 'Przyjazna dla daltonistów (Okabe-Ito)',
  'a11y.paletteHighContrast': 'Wysoki kontrast',
  'a11y.reducedMotion': 'Ogranicz animacje i ruch',
  'a11y.skipToCanvas': 'Przejdź do obszaru roboczego',

  // Common
  'common.loading': 'Ładowanie widoku...',
  'common.close': 'Zamknij',
  'common.basicModeHint': 'Tryb podstawowy ukrywa suwaki przezroczystości, blokady i reguły. Przełącz na Zaawansowany, aby je zobaczyć.',
} as const;

export type I18nKey = keyof typeof PL_MESSAGES;

export const EN_MESSAGES: Record<I18nKey, string> = {
  // Header & Navigation
  'header.save': 'Save',
  'header.saveTooltip': 'Save model and refresh dependency graph (Ctrl+S)',
  'header.unsaved': '● Unsaved',
  'header.revision': '✓ Revision',
  'header.aiAssistant': 'AI Assistant',
  'header.aiAssistantTooltip': 'Open AI Assistant to add and edit components with natural language',
  'header.file': 'File',
  'header.fileTooltip': 'Architecture templates, IaC Import/Export, JSON and YAML',
  'header.templates': 'Architecture templates',
  'header.iac': 'Import / Export IaC (Compose, K8s, Terraform)',
  'header.importFile': 'Import from file (JSON / YAML)',
  'header.exportJson': 'Export model (JSON)',
  'header.exportYaml': 'Export model (YAML)',
  'header.compare': 'Compare',
  'header.compareTooltip': 'Compare variants, snapshots, or environments (e.g. DEV vs PROD)',
  'header.secretsAudit': 'Secrets & Audit',
  'header.secretsAuditTooltip': 'Secrets vault, Audit trail, and RBAC access mode (SEC-01)',
  'header.settings': 'Settings',
  'header.settingsTooltip': 'Central settings panel, themes, language, and accessibility (Ctrl+,)',
  'header.modeBasic': 'Basic',
  'header.modeAdvanced': 'Advanced',
  'header.modeToggleTooltip': 'Toggle Basic / Advanced Mode (Ctrl+Shift+M)',

  // Workspace tabs
  'tabs.groupModelAnalysis': 'Model & Analysis',
  'tabs.groupKnowledge': 'Knowledge Bases',
  'tabs.editor': 'Architecture',
  'tabs.inventory': 'Inventory',
  'tabs.analysis': 'Model Analysis',
  'tabs.dependencies': 'Model Dependencies',
  'tabs.securityCenter': 'Security Center',
  'tabs.attack': 'Attack Simulation',
  'tabs.failure': 'Failure Simulation',
  'tabs.events': 'Events & Logs',
  'tabs.vulnerabilities': 'Vulnerabilities',
  'tabs.misconfigurations': 'Misconfigs',
  'tabs.manuals': 'Manuals DB',
  'tabs.showAll': 'All modules',
  'tabs.showWorkspaceOnly': 'Workspace modules only',

  // Role-Based Workspaces (INFRA-329)
  'workspace.switcherLabel': 'Workspace',
  'workspace.switcherTitle': 'Role-Based Workspaces (10 templates)',
  'workspace.rbacNotice': 'UI ergonomics only — backend RBAC strictly enforces all permissions.',
  'workspace.activeBadge': 'Active',
  'workspace.roleLabel': 'Professional Role',
  'workspace.applyPreset': 'Apply linked view preset',
  'workspace.populationImpactBadge': 'Population Impact',

  // Context Bar & Explorer (INFRA-17)
  'context.fullProject': 'Full project',
  'context.back': 'Back',
  'context.scope': 'Scope',
  'context.searchPlaceholder': 'Search component on graph (Ctrl+K)...',
  'context.fitView': 'Fit view',
  'context.contextualDeps': 'Contextual dependencies',
  'context.sidebarCatalog': 'Catalog',
  'context.sidebarExplorer': 'Explorer',
  'explorer.title': 'Project Explorer',
  'explorer.perspective': 'Perspective',
  'explorer.perspective.infrastructure': 'Infrastructure (hierarchy)',
  'explorer.perspective.types': 'Component Types',
  'explorer.perspective.layers': 'Infrastructure Layers',
  'explorer.perspective.locations_zones': 'Locations & Zones',
  'explorer.perspective.systems_apps': 'Systems & Applications',
  'explorer.searchPlaceholder': 'Filter resources...',
  'explorer.empty': 'No components in the current model.',
  'explorer.focus': 'Focus view',
  'explorer.isolate': 'Isolate neighborhood',
  'explorer.dependencies': 'Show dependencies',
  'explorer.dependents': 'Show dependents',
  'explorer.openBlueprint': 'Open internal structure',

  // Context Menu (INFRA-181)
  'ctx.focus': 'Focus on component',
  'ctx.isolate': 'Isolate neighborhood (1 hop)',
  'ctx.showDependencies': 'Show outgoing dependencies',
  'ctx.showDependents': 'Show dependent components',
  'ctx.openBlueprint': 'Open internal structure (Blueprint)',
  'ctx.revealInExplorer': 'Reveal in Project Explorer',
  'ctx.hideTemporarily': 'Temporarily hide in this view',
  'ctx.togglePin': 'Pin / unpin position',
  'ctx.explainVisibility': 'Explain visibility',
  'ctx.soloPrimaryLayer': 'Solo component layer',
  'ctx.resetView': 'Restore full view (Reset)',
  'ctx.previousView': 'Undo view change',
  'ctx.fitView': 'Fit full graph to screen',
  'ctx.openSavedViews': 'Save view as preset...',
  'ctx.nonMutatingNote': 'View actions never mutate the infrastructure model.',

  // Analysis Drawer (INFRA-17)
  'drawer.toggleLabel': 'Analysis & Problems Panel',
  'drawer.problems': 'Problems',
  'drawer.analysis': 'Analysis',
  'drawer.simulation': 'Simulation',
  'drawer.events': 'Events',
  'drawer.noProblems': 'No validation issues or warnings detected.',
  'drawer.runAnalysisHint': 'Run "Model Analysis" to refresh capacity, TCO, and SPOF metrics.',
  'drawer.openFullEvents': 'Open full Event Explorer',

  // Central Settings & Accessibility (INFRA-390 / INFRA-73 / INFRA-182)
  'settings.title': 'InfraTwin Studio Central Settings',
  'settings.subtitle': '7 Scopes (System -> Snapshot) · Local-First · WCAG AA Accessibility',
  'settings.searchPlaceholder': 'Search settings...',
  'settings.scopeSelector': 'Save scope',
  'settings.scope.user': 'User (local)',
  'settings.scope.workspace': 'Workspace',
  'settings.scope.project': 'Current project',
  'settings.scope.installation': 'Installation (Admin)',
  'settings.effectiveFrom': 'Effective source',
  'settings.resetToDefault': 'Reset to default',
  'settings.lockedSystem': 'System locked (read-only)',
  'settings.requiresRestart': 'Requires restart',
  'settings.requiresInternet': 'Requires Internet (optional)',
  'settings.offlineBadge': 'Local-First / Offline Mode',
  'settings.section.general': 'General & Language',
  'settings.section.appearance': 'Appearance & Accessibility',
  'settings.section.workspaces': 'Workspaces',
  'settings.section.compute_performance': 'Compute & Performance',
  'settings.section.visualization': 'Graph Visualization',
  'settings.section.economics_currency': 'Economics & Currency',
  'settings.section.integrations': 'Integrations & Sources',
  'settings.section.security_privacy': 'Security & Privacy',
  'settings.section.storage_cache': 'Storage & Cache',
  'settings.section.notice': 'Licenses & NOTICE',
  'settings.close': 'Close',
  'settings.saved': 'Setting saved.',
  'settings.resetDone': 'Reset to default value.',
  'a11y.themeDark': 'Dark',
  'a11y.themeLight': 'Light',
  'a11y.themeHighContrast': 'High Contrast (WCAG AAA)',
  'a11y.paletteDefault': 'Default',
  'a11y.paletteOkabeIto': 'Colorblind-Safe (Okabe-Ito)',
  'a11y.paletteHighContrast': 'High Contrast',
  'a11y.reducedMotion': 'Reduce motion and animations',
  'a11y.skipToCanvas': 'Skip to workspace',

  // Common
  'common.loading': 'Loading view...',
  'common.close': 'Close',
  'common.basicModeHint': 'Basic Mode hides opacity sliders, locks, and rules. Switch to Advanced Mode to view them.',
};

export const I18N_DICTIONARIES: Record<AppLocale, Record<I18nKey, string>> = {
  pl: PL_MESSAGES,
  en: EN_MESSAGES,
};

export function translate(locale: AppLocale, key: I18nKey): string {
  return I18N_DICTIONARIES[locale]?.[key] ?? EN_MESSAGES[key] ?? key;
}

export function formatNumberLocale(
  value: number,
  locale: AppLocale,
  options?: Intl.NumberFormatOptions
): string {
  const bcp47 = locale === 'pl' ? 'pl-PL' : 'en-US';
  return new Intl.NumberFormat(bcp47, options).format(value);
}

export function formatDateLocale(
  value: string | number | Date,
  locale: AppLocale,
  options?: Intl.DateTimeFormatOptions
): string {
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  const bcp47 = locale === 'pl' ? 'pl-PL' : 'en-US';
  return new Intl.DateTimeFormat(
    bcp47,
    options ?? { dateStyle: 'medium', timeStyle: 'short' }
  ).format(d);
}

export function formatCurrencyLocale(
  value: number,
  currency: 'PLN' | 'EUR' | 'USD' | 'GBP',
  locale: AppLocale
): string {
  const bcp47 = locale === 'pl' ? 'pl-PL' : 'en-US';
  return new Intl.NumberFormat(bcp47, {
    style: 'currency',
    currency,
    maximumFractionDigits: 0,
  }).format(value);
}

export function formatUnitLocale(value: number, unit: string, locale: AppLocale): string {
  return `${formatNumberLocale(value, locale, { maximumFractionDigits: 2 })} ${unit}`;
}

export function useI18n() {
  const locale = useWorkspaceStore((s) => s.view.locale);
  const t = useCallback((key: I18nKey) => translate(locale, key), [locale]);
  const setLocale = useCallback((next: AppLocale) => {
    workspaceStore.setLocale(next);
  }, []);
  return { locale, t, setLocale };
}
