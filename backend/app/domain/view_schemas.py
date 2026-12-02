"""Strict Pydantic v2 contracts and security/AST/XSS guards for View, Layer, Overlay, and Layout APIs (INFRA-152, INFRA-185)."""
from __future__ import annotations

import json
import math
import re
from typing import Annotated, Any, Literal
from pydantic import AfterValidator, Field, StringConstraints

try:
    from re import _parser as _re_parser
except ImportError:  # pragma: no cover
    import sre_parse as _re_parser  # type: ignore[no-redef]

from app.core.secrets import _SECRET_KEY_SUBSTRINGS, _SECRET_VALUE_PATTERNS
from app.core.security import validate_safe_multiline_text, validate_safe_single_line_text
from app.domain.schemas import Name, SafeText2000, SafeText4000, Strict

ViewKey = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[a-z0-9][a-z0-9_.:-]{0,79}$")]
LayoutComponentKey = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,79}$")]
UuidRef = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=36)]

MAX_AST_DEPTH = 6
MAX_RULE_NODES = 50
MAX_LAYER_GROUP_DEPTH = 6
MAX_IMPORT_ITEMS = 200
MAX_LAYOUT_ITEMS = 2000
MAX_JSON_NODES = 1000
MAX_JSON_BYTES = 128_000
MAX_REGEX_LENGTH = 128
MAX_REGEX_QUANTIFIERS = 6
MAX_REGEX_BOUND = 64

_UNARY_RULE_OPERATORS = frozenset({"exists", "is_null", "is_unknown"})
_NUMERIC_RULE_OPERATORS = frozenset({"gt", "gte", "lt", "lte"})
_SET_RULE_OPERATORS = frozenset({"in", "not_in"})
_STRING_RULE_OPERATORS = frozenset({"contains", "not_contains", "starts_with", "ends_with", "has_tag"})
_EQ_RULE_OPERATORS = frozenset({"eq", "neq"})

_FORBIDDEN_CODE_OR_XSS_PATTERNS = (
    re.compile(r"(?i)<\s*script\b"),
    re.compile(r"(?i)\bjavascript\s*:"),
    re.compile(r"(?i)\bon(?:error|load|click|mouseover|focus)\s*="),
    re.compile(r"(?i)\b(?:eval|exec|__import__|__subclasses__|__globals__|subprocess|os\.system)\s*\("),
    re.compile(r"(?i)\b(?:DROP\s+TABLE|DELETE\s+FROM|UNION\s+SELECT|DETACH\s+DELETE|MATCH\s*\()"),
)

ALLOWED_RULE_OPERATORS = frozenset(
    {
        "eq",
        "neq",
        "gt",
        "gte",
        "lt",
        "lte",
        "in",
        "not_in",
        "contains",
        "not_contains",
        "starts_with",
        "ends_with",
        "exists",
        "is_null",
        "is_unknown",
        "regex_safe",
        "has_tag",
    }
)


def _assert_safe_text_and_no_xss(text: str, path: str) -> None:
    validate_safe_multiline_text(text, field_name=path)
    for pat in _FORBIDDEN_CODE_OR_XSS_PATTERNS:
        if pat.search(text):
            raise ValueError(f"Pole {path} zawiera niedozwolony wzorzec XSS lub wstrzykiwania kodu/zapytan.")
    for pat in _SECRET_VALUE_PATTERNS:
        if pat.search(text):
            raise ValueError(f"Pole {path} zawiera wzorzec sekretu lub tokenu.")


def _validate_safe_regex_pattern(pattern: Any, path: str) -> str:
    """Validate regex_safe pattern against syntax errors, excessive length, and catastrophic backtracking (ReDoS)."""
    if not isinstance(pattern, str) or not pattern:
        raise ValueError(f"Operator 'regex_safe' w {path} wymaga niepustego wzorca tekstowego.")
    if len(pattern) > MAX_REGEX_LENGTH:
        raise ValueError(f"Wzorzec 'regex_safe' w {path} przekracza limit {MAX_REGEX_LENGTH} znakow.")
    _assert_safe_text_and_no_xss(pattern, path)
    try:
        parsed = _re_parser.parse(pattern)
    except re.error as exc:
        raise ValueError(f"Nieprawidlowa skladnia wyrazenia 'regex_safe' w {path}: {exc}") from exc

    quantifiers = 0
    forbidden_ops = {
        getattr(_re_parser, "GROUPREF", None),
        getattr(_re_parser, "GROUPREF_EXISTS", None),
        getattr(_re_parser, "ASSERT", None),
        getattr(_re_parser, "ASSERT_NOT", None),
    }
    repeat_ops = {
        getattr(_re_parser, "MAX_REPEAT", None),
        getattr(_re_parser, "MIN_REPEAT", None),
        getattr(_re_parser, "POSSESSIVE_REPEAT", None),
    }
    branch_op = getattr(_re_parser, "BRANCH", None)
    subpattern_op = getattr(_re_parser, "SUBPATTERN", None)
    maxrepeat_sentinel = getattr(_re_parser, "MAXREPEAT", None)

    def walk_regex(seq: Any, in_repeat: bool) -> None:
        nonlocal quantifiers
        for op, av in seq:
            if op in forbidden_ops:
                raise ValueError(
                    f"Wzorzec 'regex_safe' w {path} uzywa niedozwolonej konstrukcji (backreference lub lookaround)."
                )
            if op in repeat_ops:
                min_rep, max_rep, sub = av
                if in_repeat:
                    raise ValueError(
                        f"Wzorzec 'regex_safe' w {path} zawiera zagniezdzone kwantyfikatory (ryzyko ReDoS)."
                    )
                quantifiers += 1
                if quantifiers > MAX_REGEX_QUANTIFIERS:
                    raise ValueError(
                        f"Wzorzec 'regex_safe' w {path} przekracza limit {MAX_REGEX_QUANTIFIERS} kwantyfikatorow."
                    )
                if min_rep > MAX_REGEX_BOUND or (max_rep != maxrepeat_sentinel and max_rep > MAX_REGEX_BOUND):
                    raise ValueError(
                        f"Wzorzec 'regex_safe' w {path} przekracza maksymalna krotnosc powtorzen ({MAX_REGEX_BOUND})."
                    )
                walk_regex(sub, True)
            elif op == branch_op:
                _, branches = av
                if in_repeat and len(branches) > 1:
                    raise ValueError(
                        f"Wzorzec 'regex_safe' w {path} zawiera alternatywe wewnatrz kwantyfikatora (ryzyko ReDoS)."
                    )
                for branch in branches:
                    walk_regex(branch, in_repeat)
            elif op == subpattern_op:
                walk_regex(av[3], in_repeat)

    walk_regex(parsed, False)
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Nieprawidlowe wyrazenie 'regex_safe' w {path}: {exc}") from exc
    return pattern


def _validate_rule_leaf_value(op: str, node: dict[str, Any], path: str) -> None:
    has_value = "value" in node
    value = node.get("value")

    if op in _UNARY_RULE_OPERATORS:
        if has_value and value is not None and not (op == "exists" and isinstance(value, bool)):
            raise ValueError(f"Operator '{op}' w {path} nie akceptuje zlozonej wartosci.")
        return

    if not has_value:
        raise ValueError(f"Operator '{op}' w {path} wymaga pola 'value'.")

    if op == "regex_safe":
        _validate_safe_regex_pattern(value, f"{path}.value")
        return

    if op in _NUMERIC_RULE_OPERATORS:
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
            raise ValueError(f"Operator '{op}' w {path} wymaga skonczonej wartosci liczbowej.")
        return

    if op in _SET_RULE_OPERATORS:
        if not isinstance(value, list) or len(value) > 100:
            raise ValueError(f"Operator '{op}' w {path} wymaga listy od 0 do 100 wartosci skalarnych.")
        for idx, item in enumerate(value):
            if item is not None and not isinstance(item, (str, int, float, bool)):
                raise ValueError(f"Element {path}.value[{idx}] musi byc wartoscia skalarna.")
            if isinstance(item, float) and not math.isfinite(item):
                raise ValueError(f"Element {path}.value[{idx}] musi byc skonczona liczba.")
            if isinstance(item, str) and len(item) > 256:
                raise ValueError(f"Element {path}.value[{idx}] przekracza limit 256 znakow.")
        return

    if op in _STRING_RULE_OPERATORS:
        if not isinstance(value, str) or len(value) > 256:
            raise ValueError(f"Operator '{op}' w {path} wymaga tekstu o dlugosci do 256 znakow.")
        return

    if op in _EQ_RULE_OPERATORS:
        if value is not None and not isinstance(value, (str, int, float, bool)):
            raise ValueError(f"Operator '{op}' w {path} wymaga wartosci skalarnej.")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError(f"Wartosc liczbowa w {path}.value musi byc skonczona.")
        if isinstance(value, str) and len(value) > 512:
            raise ValueError(f"Wartosc tekstowa w {path}.value przekracza limit 512 znakow.")


def validate_safe_json_structure(
    obj: Any,
    path: str = "payload",
    *,
    depth: int = 0,
    max_depth: int = MAX_AST_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
    max_bytes: int = MAX_JSON_BYTES,
    _budget: list[int] | None = None,
) -> Any:
    """Recursively enforce depth, total node budget, byte size, Unicode safety, no secrets, and no XSS/injection."""
    if depth == 0:
        try:
            encoded_len = len(json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Pole {path} zawiera nieserializowalna lub nieskonczona wartosc JSON.") from exc
        if encoded_len > max_bytes:
            raise ValueError(f"Pole {path} przekracza maksymalny rozmiar JSON ({max_bytes} bajtow).")
        _budget = [0]

    if _budget is None:
        _budget = [0]
    _budget[0] += 1
    if _budget[0] > max_nodes:
        raise ValueError(f"Pole {path} przekracza maksymalna laczna liczbe wezlow JSON ({max_nodes}).")

    if depth > max_depth:
        raise ValueError(f"Pole {path} przekracza maksymalna glebokosc zagniezdzenia ({max_depth}).")
    if isinstance(obj, dict):
        if len(obj) > 100:
            raise ValueError(f"Pole {path} przekracza limit 100 kluczy.")
        for k, v in obj.items():
            ks = str(k)
            validate_safe_single_line_text(ks, field_name=f"{path}.{ks}")
            if any(sub in ks.lower() for sub in _SECRET_KEY_SUBSTRINGS):
                raise ValueError(f"Klucz '{ks}' w polu {path} przypomina sekret.")
            validate_safe_json_structure(
                v,
                f"{path}.{ks}",
                depth=depth + 1,
                max_depth=max_depth,
                max_nodes=max_nodes,
                max_bytes=max_bytes,
                _budget=_budget,
            )
        return obj
    if isinstance(obj, list):
        if len(obj) > 250:
            raise ValueError(f"Pole {path} przekracza limit 250 elementow.")
        for idx, item in enumerate(obj):
            validate_safe_json_structure(
                item,
                f"{path}[{idx}]",
                depth=depth + 1,
                max_depth=max_depth,
                max_nodes=max_nodes,
                max_bytes=max_bytes,
                _budget=_budget,
            )
        return obj
    if isinstance(obj, float) and not math.isfinite(obj):
        raise ValueError(f"Wartosc liczbowa w polu {path} musi byc skonczona.")
    if isinstance(obj, str):
        if len(obj) > 4000:
            raise ValueError(f"Wartosc tekstowa w polu {path} przekracza limit 4000 znakow.")
        _assert_safe_text_and_no_xss(obj, path)
    return obj


def validate_layer_rules_ast(rules: dict[str, Any]) -> dict[str, Any]:
    """Validate declarative layer rule AST with strict depth, node count, operator allowlist, and XSS/ReDoS guards."""
    if not rules:
        return {}
    validate_safe_json_structure(rules, "rules", max_depth=MAX_AST_DEPTH)

    node_counter = 0

    def walk(node: Any, depth: int, path: str) -> None:
        nonlocal node_counter
        if depth > MAX_AST_DEPTH:
            raise ValueError(f"AST reguly warstwy przekracza maksymalna glebokosc ({MAX_AST_DEPTH}).")
        if not isinstance(node, dict):
            raise ValueError("Kazdy wezel AST reguly musi byc obiektem JSON.")
        node_counter += 1
        if node_counter > MAX_RULE_NODES:
            raise ValueError(f"AST reguly warstwy przekracza maksymalna liczbe wezlow ({MAX_RULE_NODES}).")

        if "all" in node or "any" in node:
            key = "all" if "all" in node else "any"
            extra_keys = set(node.keys()) - {key}
            if extra_keys:
                raise ValueError(f"Wezel logiczny '{key}' w {path} zawiera niedozwolone pola: {sorted(extra_keys)}.")
            children = node.get(key)
            if not isinstance(children, list) or not children:
                raise ValueError("Operator logiczny 'all'/'any' wymaga niepustej listy warunkow.")
            for idx, ch in enumerate(children):
                walk(ch, depth + 1, f"{path}.{key}[{idx}]")
            return
        if "not" in node:
            extra_keys = set(node.keys()) - {"not"}
            if extra_keys:
                raise ValueError(f"Wezel logiczny 'not' w {path} zawiera niedozwolone pola: {sorted(extra_keys)}.")
            walk(node["not"], depth + 1, f"{path}.not")
            return

        extra_leaf_keys = set(node.keys()) - {"field", "op", "value"}
        if extra_leaf_keys:
            raise ValueError(f"Lisc reguly w {path} zawiera niedozwolone pola: {sorted(extra_leaf_keys)}.")
        op = node.get("op")
        field = node.get("field")
        if op not in ALLOWED_RULE_OPERATORS:
            raise ValueError(f"Nieobslugiwany operator reguly warstwy: '{op}'.")
        if not isinstance(field, str) or not re.match(r"^[a-zA-Z0-9_.:-]{1,120}$", field):
            raise ValueError(f"Nieprawidlowa sciezka pola w regule: '{field}'.")
        _validate_rule_leaf_value(op, node, path)

    walk(rules, 1, "rules")
    return rules


def _safe_name_no_xss(value: str) -> str:
    _assert_safe_text_and_no_xss(value, "name")
    return value


SafeViewName = Annotated[Name, AfterValidator(_safe_name_no_xss)]
SafeViewDesc = Annotated[SafeText2000, AfterValidator(lambda s: (_assert_safe_text_and_no_xss(s, "description"), s)[1])]
SafeRulesDict = Annotated[dict[str, Any], AfterValidator(validate_layer_rules_ast)]
SafeConfigDict = Annotated[dict[str, Any], AfterValidator(lambda d: validate_safe_json_structure(d, "config"))]
SafeChannelsList = Annotated[list[dict[str, Any]], AfterValidator(lambda xs: validate_safe_json_structure(xs, "channels"))]


# ================= Layer Schemas =================


class LayerCreate(Strict):
    key: ViewKey
    name: SafeViewName
    layer_kind: Literal["static", "dynamic", "hybrid", "group"] = "static"
    scope: Literal["private", "project", "org"] = "private"
    parent_group_id: UuidRef | None = None
    description: SafeViewDesc = ""
    rules: SafeRulesDict = Field(default_factory=dict)


class LayerUpdate(Strict):
    name: SafeViewName
    layer_kind: Literal["static", "dynamic", "hybrid", "group"] = "static"
    scope: Literal["private", "project", "org"] | None = None
    parent_group_id: UuidRef | None = None
    description: SafeViewDesc = ""
    rules: SafeRulesDict = Field(default_factory=dict)


class LayerMembershipUpsert(Strict):
    component_uid: UuidRef
    mode: Literal["include", "exclude"] = "include"


# ================= Overlay Schemas =================


class OverlayCreate(Strict):
    key: ViewKey
    name: SafeViewName
    source_kind: Literal[
        "domain_property",
        "security_context",
        "simulation_result",
        "analysis_metric",
        "custom",
    ] = "domain_property"
    scope: Literal["private", "project", "org"] = "private"
    description: SafeViewDesc = ""
    data_binding: SafeConfigDict = Field(default_factory=dict)
    visual_mapping: SafeConfigDict = Field(default_factory=dict)
    channels: SafeChannelsList = Field(default_factory=list, max_length=12)
    legend: SafeConfigDict = Field(default_factory=dict)


class OverlayUpdate(Strict):
    name: SafeViewName
    source_kind: Literal[
        "domain_property",
        "security_context",
        "simulation_result",
        "analysis_metric",
        "custom",
    ] = "domain_property"
    scope: Literal["private", "project", "org"] | None = None
    description: SafeViewDesc = ""
    data_binding: SafeConfigDict = Field(default_factory=dict)
    visual_mapping: SafeConfigDict = Field(default_factory=dict)
    channels: SafeChannelsList = Field(default_factory=list, max_length=12)
    legend: SafeConfigDict = Field(default_factory=dict)
    validation_status: Literal["draft", "valid", "deprecated"] = "valid"


# ================= View & Layout Schemas =================


class ViewCreate(Strict):
    key: ViewKey
    name: SafeViewName
    twin_id: UuidRef | None = None
    view_mode: Literal["live", "snapshot", "simulation", "comparison"] = "live"
    perspective: Literal[
        "architecture",
        "environment",
        "location",
        "security",
        "cloud",
        "business",
        "ownership",
        "custom",
    ] = "architecture"
    scope: Literal["private", "project", "org"] = "private"
    snapshot_id: UuidRef | None = None
    simulation_run_id: UuidRef | None = None
    description: SafeViewDesc = ""
    config: SafeConfigDict = Field(default_factory=dict)
    is_default: bool = False


class ViewUpdate(Strict):
    expected_view_version: int = Field(ge=1)
    name: SafeViewName
    view_mode: Literal["live", "snapshot", "simulation", "comparison"] = "live"
    perspective: Literal[
        "architecture",
        "environment",
        "location",
        "security",
        "cloud",
        "business",
        "ownership",
        "custom",
    ] = "architecture"
    scope: Literal["private", "project", "org"] | None = None
    snapshot_id: UuidRef | None = None
    simulation_run_id: UuidRef | None = None
    description: SafeViewDesc = ""
    config: SafeConfigDict = Field(default_factory=dict)
    is_default: bool = False


class ViewLayoutEntry(Strict):
    component_uid: UuidRef
    x: float = Field(allow_inf_nan=False, ge=-1_000_000, le=1_000_000)
    y: float = Field(allow_inf_nan=False, ge=-1_000_000, le=1_000_000)
    width: float | None = Field(default=None, allow_inf_nan=False, ge=20, le=20000)
    height: float | None = Field(default=None, allow_inf_nan=False, ge=20, le=20000)
    collapsed: bool = False
    locked: bool = False


class ViewLayoutUpdateRequest(Strict):
    entries: list[ViewLayoutEntry] = Field(default_factory=list, max_length=MAX_LAYOUT_ITEMS)


LayoutAlgorithm = Literal[
    "manual",
    "layered",
    "hierarchical",
    "grid",
    "zone",
    "stage",
    "location",
    "business",
]


class ViewLayoutCamera(Strict):
    x: float = Field(allow_inf_nan=False, ge=-1_000_000, le=1_000_000)
    y: float = Field(allow_inf_nan=False, ge=-1_000_000, le=1_000_000)
    zoom: float = Field(allow_inf_nan=False, gt=0.05, le=10.0)


class ViewLayoutPatchEntry(Strict):
    component_uid: UuidRef
    x: float | None = Field(default=None, allow_inf_nan=False, ge=-1_000_000, le=1_000_000)
    y: float | None = Field(default=None, allow_inf_nan=False, ge=-1_000_000, le=1_000_000)
    width: float | None = Field(default=None, allow_inf_nan=False, ge=20, le=20000)
    height: float | None = Field(default=None, allow_inf_nan=False, ge=20, le=20000)
    collapsed: bool | None = None
    locked: bool | None = None
    expected_layout_version: int | None = Field(default=None, ge=1)


class ViewLayoutPatchRequest(Strict):
    entries: list[ViewLayoutPatchEntry] = Field(default_factory=list, max_length=MAX_LAYOUT_ITEMS)
    remove_component_uids: list[UuidRef] = Field(default_factory=list, max_length=MAX_LAYOUT_ITEMS)
    camera: ViewLayoutCamera | None = None
    layout_algorithm: LayoutAlgorithm | None = None


class TwinLayoutPosition(Strict):
    x: float = Field(allow_inf_nan=False, ge=-1_000_000, le=1_000_000)
    y: float = Field(allow_inf_nan=False, ge=-1_000_000, le=1_000_000)


class TwinLayoutUpdateRequest(Strict):
    positions: dict[LayoutComponentKey, TwinLayoutPosition] = Field(
        default_factory=dict,
        max_length=MAX_LAYOUT_ITEMS,
    )


class ViewImportRequest(Strict):
    schema_version: Literal["1.0"] = "1.0"
    views: list[ViewCreate] = Field(default_factory=list, max_length=MAX_IMPORT_ITEMS)
    layers: list[LayerCreate] = Field(default_factory=list, max_length=MAX_IMPORT_ITEMS)
    overlays: list[OverlayCreate] = Field(default_factory=list, max_length=MAX_IMPORT_ITEMS)


class UserViewPreferenceUpdate(Strict):
    default_view_id: UuidRef | None = None
    ui_mode: Literal["basic", "advanced"] = "basic"
    theme: Literal["dark", "light", "high_contrast"] = "dark"
    reduced_motion: bool = False
    preferences: SafeConfigDict = Field(default_factory=dict)


class BuiltinLayerCloneRequest(Strict):
    key: ViewKey | None = None
    name: SafeViewName | None = None
    scope: Literal["private", "project", "org"] = "private"


class BuiltinOverlayCloneRequest(Strict):
    key: ViewKey | None = None
    name: SafeViewName | None = None
    scope: Literal["private", "project", "org"] = "private"


class OverlayEvaluateRequest(Strict):
    overlay_key: ViewKey


class BuiltinPresetCloneRequest(Strict):
    key: ViewKey | None = None
    name: SafeViewName | None = None
    twin_id: UuidRef | None = None
    scope: Literal["private", "project", "org"] = "private"


class ViewDuplicateRequest(Strict):
    key: ViewKey | None = None
    name: SafeViewName | None = None
    scope: Literal["private", "project", "org"] = "private"


class ViewShareRequest(Strict):
    expected_view_version: int = Field(ge=1)
    scope: Literal["private", "project", "org"]


RefId = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
OpacityFloat = Annotated[float, Field(ge=0.0, le=1.0)]


class SimulationVisualizeRequest(Strict):
    simulation_kind: Literal["attack", "failure"] = "attack"
    scope_mode: Literal["full_model", "view_subset"] = "full_model"
    confirmed_view_scope: bool = False
    boundary_policy: Literal[
        "include_external_dependencies",
        "closed_boundary_with_warning",
    ] = "include_external_dependencies"
    visible_component_ids: list[RefId] = Field(default_factory=list, max_length=10_000)
    visibility_by_component_id: dict[RefId, Literal["visible", "ghost", "hidden"]] = Field(
        default_factory=dict, max_length=10_000
    )
    snapshot_id: UuidRef | None = None
    expected_revision: int | None = Field(default=None, ge=0)
    expected_snapshot_id: UuidRef | None = None
    include_raw_result: bool = True
    # Attack parameters (used when simulation_kind == "attack")
    entry_component_ids: list[RefId] = Field(default_factory=list, max_length=500)
    attack_profile: Literal[
        "opportunistic", "ransomware", "apt_data_exfiltration", "supply_chain_insider"
    ] = "apt_data_exfiltration"
    attacker_skill: Literal["low", "medium", "high", "nation_state"] = "high"
    # Failure parameters (used when simulation_kind == "failure")
    failed_component_ids: list[RefId] = Field(default_factory=list, max_length=500)
    failure_mode: Literal[
        "crash_outage",
        "hardware_destruction",
        "degradation_50pct",
        "network_partition",
        "data_corruption",
    ] = "crash_outage"
    duration_hours: float | None = Field(default=None, ge=0.01, le=8760)
    ha_works: bool | None = None
    failover_works: bool = True
    replication_works: bool | None = None


class LayerLockInput(Strict):
    layout: bool = False
    config: bool = False
    edit: bool = False


class MasterFilterInput(Strict):
    search_query: SafeViewDesc = ""
    categories: list[SafeViewName] = Field(default_factory=list, max_length=50)
    type_keys: list[ViewKey] = Field(default_factory=list, max_length=200)
    only_warnings: bool = False
    only_with_cves: bool = False


class VisibilityResolveRequest(Strict):
    layer_visibility: dict[ViewKey, Literal["visible", "ghost", "hidden"]] = Field(default_factory=dict, max_length=100)
    layer_opacity: dict[ViewKey, OpacityFloat] = Field(default_factory=dict, max_length=100)
    strict_exclude_layers: list[ViewKey] = Field(default_factory=list, max_length=100)
    layer_locks: dict[ViewKey, LayerLockInput] = Field(default_factory=dict, max_length=100)
    solo_layer_keys: list[ViewKey] = Field(default_factory=list, max_length=50)
    solo_others_mode: Literal["ghost", "hidden", "ghost_readonly"] = "ghost"
    multi_layer_policy: Literal["union", "intersection"] = "union"
    multi_layer_lock_policy: Literal["any_locked", "all_locked"] = "any_locked"
    global_ghost_opacity: float = Field(default=0.28, ge=0.0, le=1.0)
    component_opacity: float = Field(default=1.0, ge=0.0, le=1.0)
    edge_opacity: float = Field(default=1.0, ge=0.0, le=1.0)
    label_opacity: float = Field(default=1.0, ge=0.0, le=1.0)
    dim_unselected: bool = False
    unselected_opacity: float = Field(default=0.35, ge=0.0, le=1.0)
    selected_component_ids: list[RefId] = Field(default_factory=list, max_length=200)
    override_hidden_component_ids: list[RefId] = Field(default_factory=list, max_length=500)
    temp_revealed_component_ids: list[RefId] = Field(default_factory=list, max_length=500)
    temp_revealed_layer_keys: list[ViewKey] = Field(default_factory=list, max_length=50)
    master_filter: MasterFilterInput = Field(default_factory=MasterFilterInput)
    edge_mode: Literal[
        "all",
        "internal",
        "cross_layer",
        "selected_types",
        "selected_components",
        "none",
    ] = "all"
    selected_edge_types: list[RefId] = Field(default_factory=list, max_length=50)
    explain_component_id: RefId | None = None


# Unused import safeguard for SafeText4000 if extended later
_ = SafeText4000
