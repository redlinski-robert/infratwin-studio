/**
 * VIEW-LAYER-05..16 (INFRA-155, INFRA-156, INFRA-196, INFRA-198):
 * Pure deterministic, permutation-invariant Visibility, Opacity, Solo Mode, Lock Layer & ExplainVisibility engine.
 *
 * Exact semantic mirror of backend/app/domain/visibility.py:
 * - Separate namespaces for built-in layers (`builtin:<key>`) and custom layers (`custom:<layer_id>`)
 * - Within a single custom layer_id, `exclude` deterministically overrides `include`
 * - Canonical sort `(layer_key, layer_id)` guarantees 100% permutation invariance
 */
import type {
  BuiltinLayersRegistryResponse,
  ComponentNode,
  ComponentTypeDef,
  CustomLayerMembershipInput,
  LayerLockState,
  LayerVisMode,
  MemberLayerExplanation,
  MultiLayerLockPolicy,
  MultiLayerPolicy,
  ResolvedComponentVisibility,
  SoloOthersMode,
} from '../types/infratwin';
import { BUILTIN_LAYERS_FALLBACK, resolveComponentBuiltinLayers } from './builtinLayers';

const BUILTIN_LAYER_KEYS = new Set(BUILTIN_LAYERS_FALLBACK.map((l) => l.key));

function compareCodepoint(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export interface VisibilityMasterFilter {
  searchQuery: string;
  categories: string[];
  typeKeys?: string[];
  onlyWarnings: boolean;
  onlyWithCves: boolean;
}

export interface VisibilityEngineInput {
  layerVisibility: Record<string, LayerVisMode>;
  layerOpacity: Record<string, number>;
  strictExcludeLayers: Record<string, boolean>;
  layerLocks: Record<string, LayerLockState>;
  soloLayerKeys: string[];
  soloOthersMode: SoloOthersMode;
  multiLayerPolicy: MultiLayerPolicy;
  multiLayerLockPolicy: MultiLayerLockPolicy;
  globalGhostOpacity: number;
  elementOpacity: { components: number; edges: number; labels: number };
  dimUnselected: boolean;
  unselectedOpacity?: number;
  selectedComponentIds: Set<string>;
  causalHighlightIds?: Set<string>;
  causalDimUnrelated?: boolean;
  overrideHiddenComponentIds: Set<string>;
  tempRevealedComponentIds: Set<string>;
  tempRevealedLayerKeys: Set<string>;
  masterFilter: VisibilityMasterFilter;
  warningNodeIds: Set<string>;
  cveNodeIds: Set<string>;
  registry?: BuiltinLayersRegistryResponse | null;
  customMembershipsByUid?: Record<string, CustomLayerMembershipInput[]>;
  primaryLayerOnly?: boolean;
}

const UNION_RANK: Record<LayerVisMode, number> = { visible: 3, ghost: 2, hidden: 1 };
const INTERSECTION_RANK: Record<LayerVisMode, number> = { hidden: 3, ghost: 2, visible: 1 };

function clampOpacity(val: number): number {
  return Math.round(Math.max(0, Math.min(1, val)) * 10000) / 10000;
}

export function lookupLayerSetting<T>(
  mapping: Record<string, T>,
  layerId: string | null | undefined,
  layerKey: string,
  fallback: T
): T {
  if (layerId && layerId in mapping) return mapping[layerId];
  // Defense-in-depth for legacy custom layers: never inherit settings from a reserved built-in key
  if (layerId && BUILTIN_LAYER_KEYS.has(layerKey)) return fallback;
  if (layerKey in mapping) return mapping[layerKey];
  return fallback;
}

export function matchesLayerSet(
  set: ReadonlySet<string>,
  layerId: string | null | undefined,
  layerKey: string
): boolean {
  if (layerId && set.has(layerId)) return true;
  if (layerId && BUILTIN_LAYER_KEYS.has(layerKey)) return false;
  return set.has(layerKey);
}

function matchesMasterFilter(
  comp: ComponentNode,
  category: string | undefined,
  input: VisibilityEngineInput
): { ok: boolean; reason?: string } {
  const mf = input.masterFilter;
  const q = mf.searchQuery.trim().toLowerCase();
  if (q) {
    const hit =
      comp.name.toLowerCase().includes(q) ||
      comp.type_key.toLowerCase().includes(q) ||
      (category ?? '').toLowerCase().includes(q);
    if (!hit) {
      return { ok: false, reason: `Nadrzedny filtr wyszukiwania '${mf.searchQuery.trim()}' wykluczyl komponent.` };
    }
  }
  if (mf.categories.length > 0 && !mf.categories.includes(category ?? '')) {
    return {
      ok: false,
      reason: `Nadrzedny filtr kategorii (${[...mf.categories].sort().join(', ')}) wykluczyl komponent.`,
    };
  }
  if (mf.typeKeys && mf.typeKeys.length > 0 && !mf.typeKeys.includes(comp.type_key)) {
    return { ok: false, reason: `Nadrzedny filtr typu wykluczyl komponent (${comp.type_key}).` };
  }
  if (mf.onlyWarnings && !input.warningNodeIds.has(comp.id)) {
    return { ok: false, reason: "Nadrzedny filtr 'Tylko z ostrzezeniami' wykluczyl komponent." };
  }
  if (mf.onlyWithCves && !input.cveNodeIds.has(comp.id)) {
    return { ok: false, reason: "Nadrzedny filtr 'Tylko z podatnosciami CVE' wykluczyl komponent." };
  }
  return { ok: true };
}

// INFRA-183: Cache built-in layer classification by component properties object reference + type/registry version
const _builtinAssignmentCache = new WeakMap<
  object,
  { key: string; assigned: ReturnType<typeof resolveComponentBuiltinLayers> }
>();

function resolveComponentBuiltinLayersCached(
  comp: ComponentNode,
  compType: ComponentTypeDef | undefined,
  registry: BuiltinLayersRegistryResponse | null | undefined
): ReturnType<typeof resolveComponentBuiltinLayers> {
  const propsObj = comp.properties;
  const regVersion = registry ? `${registry.version}:${registry.layers.length}` : 'fallback';
  const cacheKey = `${comp.type_key}|${compType?.category ?? ''}|${regVersion}`;
  if (propsObj && typeof propsObj === 'object') {
    const cached = _builtinAssignmentCache.get(propsObj);
    if (cached && cached.key === cacheKey) {
      return cached.assigned;
    }
    const assigned = resolveComponentBuiltinLayers(
      comp.type_key,
      compType?.category,
      propsObj,
      registry
    );
    _builtinAssignmentCache.set(propsObj, { key: cacheKey, assigned });
    return assigned;
  }
  return resolveComponentBuiltinLayers(comp.type_key, compType?.category, comp.properties, registry);
}

export function resolveComponentVisibility(
  comp: ComponentNode,
  compType: ComponentTypeDef | undefined,
  input: VisibilityEngineInput,
  extraLayerMemberships: CustomLayerMembershipInput[] = []
): ResolvedComponentVisibility {
  const assigned = resolveComponentBuiltinLayersCached(comp, compType, input.registry);

  // Separate namespace: built-in layers keyed by builtin:<key>, custom layers keyed by custom:<layer_id>
  const byRef = new Map<
    string,
    {
      layer_id: string | null;
      layer_ref: string;
      layer_key: string;
      layer_name: string;
      layer_name_pl: string;
      role: 'primary' | 'secondary' | 'custom';
      match_source: string;
    }
  >();

  const primaryOnly = Boolean(input.primaryLayerOnly);
  const builtinEntries = primaryOnly
    ? (() => {
        const primary = assigned.find((a) => a.role === 'primary') ?? assigned[0];
        return primary ? [primary] : [];
      })()
    : assigned;

  for (const item of builtinEntries) {
    byRef.set(`builtin:${item.layer_key}`, {
      layer_id: null,
      layer_ref: `builtin:${item.layer_key}`,
      ...item,
    });
  }

  if (!primaryOnly) {
    const uidExtras =
      comp.component_uid && input.customMembershipsByUid
        ? input.customMembershipsByUid[comp.component_uid] ?? []
        : [];
    const allExtras = uidExtras.length > 0 ? [...uidExtras, ...extraLayerMemberships] : extraLayerMemberships;

    // Deterministic custom resolution: exclude ALWAYS wins over include for the same layer_id
    const excludedCustomIds = new Set<string>();
    const includedCustom = new Map<
      string,
      {
        layer_id: string;
        layer_ref: string;
        layer_key: string;
        layer_name: string;
        layer_name_pl: string;
        role: 'custom';
        match_source: string;
      }
    >();

    for (const extra of allExtras) {
      const lid = extra.layer_id || extra.layer_key;
      if (extra.mode === 'exclude') {
        excludedCustomIds.add(lid);
      } else {
        includedCustom.set(lid, {
          layer_id: lid,
          layer_ref: `custom:${lid}`,
          layer_key: extra.layer_key,
          layer_name: extra.layer_name || extra.layer_key,
          layer_name_pl: extra.layer_name || extra.layer_key,
          role: 'custom',
          match_source: extra.match_source ?? `project_membership:${extra.layer_key}`,
        });
      }
    }

    for (const [lid, entry] of includedCustom.entries()) {
      if (!excludedCustomIds.has(lid)) {
        byRef.set(`custom:${lid}`, entry);
      }
    }
  }

  // Canonical deterministic codepoint sort guarantees strict permutation invariance & Python parity
  const orderedEntries = Array.from(byRef.values()).sort(
    (a, b) => compareCodepoint(a.layer_key, b.layer_key) || compareCodepoint(a.layer_id ?? '', b.layer_id ?? '')
  );

  const memberDetails: MemberLayerExplanation[] = orderedEntries.map((meta) => {
    const configuredMode = lookupLayerSetting<LayerVisMode>(
      input.layerVisibility,
      meta.layer_id,
      meta.layer_key,
      'visible'
    );
    const lock = lookupLayerSetting<LayerLockState>(
      input.layerLocks,
      meta.layer_id,
      meta.layer_key,
      { layout: false, config: false, edit: false }
    );
    const strictFlag = lookupLayerSetting<boolean>(
      input.strictExcludeLayers,
      meta.layer_id,
      meta.layer_key,
      false
    );
    return {
      layer_id: meta.layer_id,
      layer_ref: meta.layer_ref,
      layer_key: meta.layer_key,
      layer_name: meta.layer_name,
      layer_name_pl: meta.layer_name_pl,
      role: meta.role,
      match_source: meta.match_source,
      configured_mode: configuredMode,
      strict_exclude: strictFlag,
      lock_layout: lock.layout,
      lock_config: lock.config,
      lock_edit: lock.edit,
    };
  });

  // View-level Lock Layer resolution (never replaces backend RBAC)
  const layoutLockLayers = memberDetails.filter((m) => m.lock_layout).map((m) => m.layer_key);
  const editLockLayers = memberDetails.filter((m) => m.lock_edit).map((m) => m.layer_key);
  let layoutLocked = false;
  let editLocked = false;
  if (memberDetails.length > 0) {
    if (input.multiLayerLockPolicy === 'all_locked') {
      layoutLocked = layoutLockLayers.length === memberDetails.length;
      editLocked = editLockLayers.length === memberDetails.length;
    } else {
      layoutLocked = layoutLockLayers.length > 0;
      editLocked = editLockLayers.length > 0;
    }
  }

  let effectiveVis: LayerVisMode = 'visible';
  let winningRule = 'default_visible';
  let reasonCode = 'default_visible';
  let reasonText = 'Komponent jest widoczny domyslnie.';
  let tempRevealed = false;
  let soloReadonly = false;

  const revealedLayers = memberDetails
    .filter((m) => matchesLayerSet(input.tempRevealedLayerKeys, m.layer_id, m.layer_key))
    .map((m) => m.layer_key);

  // 1. Temporary Reveal
  if (input.tempRevealedComponentIds.has(comp.id)) {
    effectiveVis = 'visible';
    tempRevealed = true;
    winningRule = 'temporary_reveal_component';
    reasonCode = 'temporary_reveal';
    reasonText = 'Komponent zostal tymczasowo ujawniony przez uzytkownika.';
  } else if (revealedLayers.length > 0) {
    effectiveVis = 'visible';
    tempRevealed = true;
    winningRule = 'temporary_reveal_layer';
    reasonCode = 'temporary_reveal';
    reasonText = `Warstwa ${revealedLayers.join(', ')} zostala tymczasowo ujawniona.`;
  } else {
    // 2. Override Hide / Master View Filter / Strict Layer Exclusion
    const filterCheck = matchesMasterFilter(comp, compType?.category, input);
    const strictHidden = memberDetails
      .filter((m) => m.strict_exclude && m.configured_mode === 'hidden')
      .map((m) => m.layer_key);

    if (input.overrideHiddenComponentIds.has(comp.id)) {
      effectiveVis = 'hidden';
      winningRule = 'component_override_hidden';
      reasonCode = 'component_override_hidden';
      reasonText = 'Komponent zostal recznie ukryty nadrzednym wyjatkiem widoku.';
    } else if (!filterCheck.ok) {
      effectiveVis = 'hidden';
      winningRule = 'master_view_filter';
      reasonCode = 'master_view_filter';
      reasonText = filterCheck.reason ?? 'Nadrzedny filtr widoku wykluczyl komponent.';
    } else if (strictHidden.length > 0) {
      effectiveVis = 'hidden';
      winningRule = 'strict_layer_exclusion';
      reasonCode = 'strict_layer_exclusion';
      reasonText = `Tryb scislego wykluczenia na ukrytej warstwie (${strictHidden.join(', ')}) ukryl komponent.`;
    } else if (input.soloLayerKeys.length > 0) {
      // 3. Solo / Focus Mode
      const soloSet = new Set(input.soloLayerKeys);
      const matchedSolo = memberDetails
        .filter((m) => matchesLayerSet(soloSet, m.layer_id, m.layer_key))
        .map((m) => m.layer_key);
      if (matchedSolo.length > 0) {
        effectiveVis = 'visible';
        winningRule = 'solo_focus_match';
        reasonCode = 'solo_focus_match';
        reasonText = `Tryb Solo aktywny dla warstw: ${matchedSolo.join(', ')}.`;
      } else {
        if (input.soloOthersMode === 'hidden') {
          effectiveVis = 'hidden';
          reasonText = 'Tryb Solo ukrywa komponenty spoza wybranych warstw.';
        } else if (input.soloOthersMode === 'ghost_readonly') {
          effectiveVis = 'ghost';
          soloReadonly = true;
          layoutLocked = true;
          editLocked = true;
          reasonText = 'Tryb Solo przygasza komponenty spoza wybranych warstw w trybie tylko do odczytu.';
        } else {
          effectiveVis = 'ghost';
          reasonText = 'Tryb Solo przygasza (Ghost) komponenty spoza wybranych warstw.';
        }
        winningRule = 'solo_non_focused';
        reasonCode = 'solo_non_focused';
      }
    } else if (memberDetails.length === 0) {
      // 4. Multi-Layer Set Policy
      effectiveVis = 'visible';
      winningRule = 'unassigned_default_visible';
      reasonCode = 'unassigned_default_visible';
      reasonText = 'Komponent nie nalezy do zadnej ograniczonej warstwy i pozostaje widoczny.';
    } else {
      const rankTable = input.multiLayerPolicy === 'intersection' ? INTERSECTION_RANK : UNION_RANK;
      let best: LayerVisMode = memberDetails[0].configured_mode;
      for (const m of memberDetails) {
        if (rankTable[m.configured_mode] > rankTable[best]) {
          best = m.configured_mode;
        }
      }
      effectiveVis = best;
      const deciding = memberDetails.filter((m) => m.configured_mode === effectiveVis).map((m) => m.layer_key);
      if (input.multiLayerPolicy === 'intersection') {
        winningRule = 'multi_layer_intersection';
        reasonCode = `intersection_${effectiveVis}`;
        reasonText = `Polityka przeciecia warstw (Hidden > Ghost > Visible) wybrala stan '${effectiveVis}' na podstawie warstw: ${deciding.join(', ')}.`;
      } else {
        winningRule = 'multi_layer_union';
        reasonCode = `union_${effectiveVis}`;
        reasonText = `Polityka sumy warstw (Visible > Ghost > Hidden) wybrala stan '${effectiveVis}' na podstawie warstw: ${deciding.join(', ')}.`;
      }
    }
  }

  // Opacity resolution
  let nodeOpacity = 1;
  let labelOpacity = 1;
  if (effectiveVis === 'hidden') {
    nodeOpacity = 0;
    labelOpacity = 0;
  } else if (effectiveVis === 'ghost') {
    const ghostOverrides: number[] = [];
    for (const m of memberDetails) {
      if (m.configured_mode === 'ghost') {
        const ov = lookupLayerSetting(input.layerOpacity, m.layer_id, m.layer_key, undefined);
        if (ov !== undefined) ghostOverrides.push(ov);
      }
    }
    const baseGhost = ghostOverrides.length > 0 ? Math.max(...ghostOverrides) : input.globalGhostOpacity;
    nodeOpacity = clampOpacity(baseGhost * input.elementOpacity.components);
    labelOpacity = clampOpacity(Math.max(baseGhost, 0.45) * input.elementOpacity.labels);
  } else {
    const visOverrides: number[] = [];
    for (const m of memberDetails) {
      const ov = lookupLayerSetting(input.layerOpacity, m.layer_id, m.layer_key, undefined);
      if (ov !== undefined) visOverrides.push(ov);
    }
    let baseVis = visOverrides.length > 0 ? Math.max(...visOverrides) : 1;
    if (
      input.causalDimUnrelated &&
      input.causalHighlightIds &&
      input.causalHighlightIds.size > 0
    ) {
      if (!input.causalHighlightIds.has(comp.id)) {
        baseVis = Math.min(baseVis, input.unselectedOpacity ?? 0.25);
      }
    } else if (
      input.dimUnselected &&
      input.selectedComponentIds.size > 0 &&
      !input.selectedComponentIds.has(comp.id)
    ) {
      baseVis = Math.min(baseVis, input.unselectedOpacity ?? 0.35);
    }
    nodeOpacity = clampOpacity(baseVis * input.elementOpacity.components);
    labelOpacity = clampOpacity(baseVis * input.elementOpacity.labels);
  }

  return {
    component_id: comp.id,
    component_uid: comp.component_uid ?? null,
    effective_visibility: effectiveVis,
    node_opacity: nodeOpacity,
    label_opacity: labelOpacity,
    temp_revealed: tempRevealed,
    solo_readonly: soloReadonly,
    winning_rule: winningRule,
    reason_code: reasonCode,
    reason_text: reasonText,
    member_layers: memberDetails,
    locks: {
      layout_locked: layoutLocked,
      edit_locked: editLocked,
      locked_layout_by_layers: layoutLockLayers,
      locked_edit_by_layers: editLockLayers,
      lock_note: 'Lock Layer chroni przed przypadkowa edycja w tym widoku; nie zastepuje RBAC backendu.',
    },
  };
}

export function resolveGraphVisibility(
  components: ComponentNode[],
  typeMap: Map<string, ComponentTypeDef>,
  input: VisibilityEngineInput
): Map<string, ResolvedComponentVisibility> {
  const result = new Map<string, ResolvedComponentVisibility>();
  for (const comp of components) {
    const ct = typeMap.get(`${comp.type_key}@${comp.type_version}`);
    result.set(comp.id, resolveComponentVisibility(comp, ct, input));
  }
  return result;
}
