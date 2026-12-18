"""Model integrity validation, custom schema validation, and graph traversal helpers."""
from collections import defaultdict, deque
import copy
from functools import lru_cache
import json
from math import isfinite
import re
import threading
from typing import Any
from jsonschema import Draft202012Validator, SchemaError
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.security import has_null_byte, validate_safe_http_url, validate_safe_multiline_text, validate_safe_single_line_text
from app.domain.hierarchy import resolve_stack_reference_node
from app.domain.schemas import (
    ALLOWED_STACK_ORIGINS,
    ALLOWED_STACK_PATCH_LEVELS,
    ALLOWED_STACK_RELATION_KINDS,
    ALLOWED_STACK_REPRESENTATIONS,
    ALLOWED_STACK_ROLES,
    DiscoverySource,
    Model,
    TypeInput,
)
from app.persistence.models import ComponentType, RelationshipType

ALLOWED_SCHEMA_ROOT_KEYS = {
    "type",
    "properties",
    "required",
    "additionalProperties",
    "title",
    "description",
}
ALLOWED_SCHEMA_FIELD_KEYS = {
    "type",
    "title",
    "description",
    "default",
    "enum",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "x-unit",
    "x-profile",
}
ALLOWED_SCALAR_TYPES = {"string", "integer", "number", "boolean"}
NON_NEGATIVE_METRICS = {
    "cpu_cores",
    "memory_gb",
    "storage_gb",
    "monthly_cost_pln",
    "setup_cost_pln",
    "data_size_gb",
    "monthly_growth_gb",
}


class InvalidModel(ValueError):
    pass


def _all_finite(value) -> bool:
    if isinstance(value, float) and not isfinite(value):
        return False
    if isinstance(value, dict):
        return all(_all_finite(v) for v in value.values())
    if isinstance(value, list):
        return all(_all_finite(v) for v in value)
    return True


_STACK_ID_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,80}$")
_STACK_PRODUCT_KEY_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,99}$")
_ROLE_EXT_KEY_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_ALLOWED_STACK_ROLES_SET = frozenset(ALLOWED_STACK_ROLES)
_ALLOWED_STACK_REPRS_SET = frozenset(ALLOWED_STACK_REPRESENTATIONS)
_ALLOWED_STACK_RELS_SET = frozenset(ALLOWED_STACK_RELATION_KINDS)
_ALLOWED_STACK_ORIGINS_SET = frozenset(ALLOWED_STACK_ORIGINS)
_ALLOWED_STACK_PATCHES_SET = frozenset(ALLOWED_STACK_PATCH_LEVELS)
_ALLOWED_RUNTIME_STACK_ITEM_KEYS = frozenset(
    {
        "id",
        "key",
        "product_key",
        "name",
        "role",
        "version",
        "product_version",
        "catalog_version",
        "representation",
        "component_ref",
        "component_ref_uid",
        "relation_kind",
        "origin",
        "required",
        "enabled",
        "patch_level",
        "version_constraint",
        "capabilities",
        "cve_product",
        "port",
        "failure_note",
        "notes",
    }
)
_MAX_RUNTIME_STACK_JSON_BYTES = 65_536


def _validate_runtime_stack(rs: Any, where: str) -> None:
    if not isinstance(rs, list) or len(rs) > 50:
        raise InvalidModel(f"{where}: runtime_stack must be a list of at most 50 items")
    try:
        serialized_size = len(json.dumps(rs, ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise InvalidModel(f"{where}: runtime_stack must be JSON-serializable") from exc
    if serialized_size > _MAX_RUNTIME_STACK_JSON_BYTES:
        raise InvalidModel(
            f"{where}: runtime_stack payload exceeds maximum allowed size ({_MAX_RUNTIME_STACK_JSON_BYTES} bytes)"
        )

    seen_ids: set[str] = set()
    for idx, item in enumerate(rs):
        loc = f"{where}: runtime_stack[{idx}]"
        if not isinstance(item, dict):
            raise InvalidModel(f"{loc} must be an object")
        unknown_keys = set(item.keys()) - _ALLOWED_RUNTIME_STACK_ITEM_KEYS
        if unknown_keys:
            raise InvalidModel(f"{loc} has unsupported keys: {', '.join(sorted(unknown_keys))}")

        raw_key = item.get("key")
        raw_product_key = item.get("product_key")
        if raw_key is None and raw_product_key is None:
            raise InvalidModel(f"{loc} requires string key or product_key")
        for field_name, field_val in (("key", raw_key), ("product_key", raw_product_key)):
            if field_val is not None:
                if not isinstance(field_val, str) or not _STACK_PRODUCT_KEY_RE.fullmatch(field_val.strip()):
                    raise InvalidModel(f"{loc}.{field_name} must be a valid technology identifier")

        name_val = item.get("name")
        if not isinstance(name_val, str) or not name_val.strip() or len(name_val.strip()) > 160:
            raise InvalidModel(f"{loc} requires string key and name (1-160 chars)")
        if _CTRL_OR_NEWLINE_RE.search(name_val):
            raise InvalidModel(f"{loc}.name must not contain newlines or control characters")
        try:
            validate_safe_single_line_text(name_val)
        except ValueError as exc:
            raise InvalidModel(f"{loc}.name: {exc}") from exc

        item_id = item.get("id")
        if item_id is not None:
            if not isinstance(item_id, str) or not _STACK_ID_RE.fullmatch(item_id):
                raise InvalidModel(f"{loc}.id must match ^[a-zA-Z0-9_.:-]{{1,80}}$")
            if item_id in seen_ids:
                raise InvalidModel(f"{loc}.id '{item_id}' is duplicated in runtime_stack")
            seen_ids.add(item_id)

        role = item.get("role")
        if role is not None and (not isinstance(role, str) or role not in _ALLOWED_STACK_ROLES_SET):
            raise InvalidModel(f"{loc}.role '{role}' is not an allowed technology stack role")

        representation = item.get("representation", "embedded")
        if not isinstance(representation, str) or representation not in _ALLOWED_STACK_REPRS_SET:
            raise InvalidModel(f"{loc}.representation must be 'embedded' or 'reference'")

        comp_ref = item.get("component_ref")
        if representation == "reference":
            if not isinstance(comp_ref, str) or not _STACK_ID_RE.fullmatch(comp_ref):
                raise InvalidModel(f"{loc}.component_ref is required and must be a valid component ID for reference items")
        elif comp_ref is not None:
            raise InvalidModel(f"{loc}.component_ref must be omitted/null when representation is 'embedded'")

        comp_ref_uid = item.get("component_ref_uid")
        if comp_ref_uid is not None and (
            not isinstance(comp_ref_uid, str) or not (1 <= len(comp_ref_uid.strip()) <= 36)
        ):
            raise InvalidModel(f"{loc}.component_ref_uid must be a valid component UID (1-36 chars)")

        rel_kind = item.get("relation_kind")
        if rel_kind is not None:
            if not isinstance(rel_kind, str) or rel_kind not in _ALLOWED_STACK_RELS_SET:
                raise InvalidModel(f"{loc}.relation_kind '{rel_kind}' is not allowed")
            if role == "protocol" and rel_kind == "installed":
                raise InvalidModel(
                    f"{loc}: protocol entries without an implementation product cannot use relation_kind='installed'"
                )

        origin = item.get("origin")
        if origin is not None and (not isinstance(origin, str) or origin not in _ALLOWED_STACK_ORIGINS_SET):
            raise InvalidModel(f"{loc}.origin '{origin}' is not allowed")

        patch_level = item.get("patch_level")
        if patch_level is not None and (
            not isinstance(patch_level, str) or patch_level not in _ALLOWED_STACK_PATCHES_SET
        ):
            raise InvalidModel(f"{loc}.patch_level '{patch_level}' is not allowed")

        for ver_key in ("version", "product_version"):
            ver_val = item.get(ver_key)
            if ver_val is not None:
                if not isinstance(ver_val, str) or len(ver_val) > 80 or _CTRL_OR_NEWLINE_RE.search(ver_val):
                    raise InvalidModel(f"{loc}.{ver_key} must be a safe string (max 80 chars)")
                if ver_val.strip():
                    try:
                        validate_safe_single_line_text(ver_val)
                    except ValueError as exc:
                        raise InvalidModel(f"{loc}.{ver_key}: {exc}") from exc

        cat_ver = item.get("catalog_version")
        if cat_ver is not None and (isinstance(cat_ver, bool) or not isinstance(cat_ver, int) or cat_ver < 1):
            raise InvalidModel(f"{loc}.catalog_version must be a positive integer")

        vc = item.get("version_constraint")
        if vc is not None:
            if not isinstance(vc, str) or len(vc) > 120 or _CTRL_OR_NEWLINE_RE.search(vc):
                raise InvalidModel(f"{loc}.version_constraint must be a safe string (max 120 chars)")

        for bool_k in ("enabled", "required"):
            bv = item.get(bool_k)
            if bv is not None and not isinstance(bv, bool):
                raise InvalidModel(f"{loc}.{bool_k} must be a boolean")

        port_val = item.get("port")
        if port_val is not None:
            if isinstance(port_val, bool) or not isinstance(port_val, int) or not (1 <= port_val <= 65535):
                raise InvalidModel(f"{loc}.port must be an integer between 1 and 65535")

        cve_prod = item.get("cve_product")
        if cve_prod is not None:
            if not isinstance(cve_prod, str) or (cve_prod.strip() and not _STACK_PRODUCT_KEY_RE.fullmatch(cve_prod.strip())):
                raise InvalidModel(f"{loc}.cve_product must be a valid product identifier")

        caps = item.get("capabilities")
        if caps is not None:
            if not isinstance(caps, list) or len(caps) > 20:
                raise InvalidModel(f"{loc}.capabilities must be a list of at most 20 strings")
            for cap_idx, cap in enumerate(caps):
                if not isinstance(cap, str) or not _ROLE_EXT_KEY_RE.fullmatch(cap.strip()):
                    raise InvalidModel(f"{loc}.capabilities[{cap_idx}] must be a valid capability identifier")

        for text_key in ("failure_note", "notes"):
            tv = item.get(text_key)
            if tv is not None:
                if not isinstance(tv, str) or len(tv) > 500:
                    raise InvalidModel(f"{loc}.{text_key} must be a string (max 500 chars)")
                try:
                    validate_safe_multiline_text(tv)
                except ValueError as exc:
                    raise InvalidModel(f"{loc}.{text_key}: {exc}") from exc


def _validate_component_internals(properties: dict, where: str) -> None:
    """Validate optional Technology Stack (`runtime_stack`), `enabled_roles`, and `logical_blueprint` payloads."""
    rs = properties.get("runtime_stack")
    if rs is not None:
        _validate_runtime_stack(rs, where)

    enabled_roles = properties.get("enabled_roles")
    if enabled_roles is not None:
        if not isinstance(enabled_roles, list) or len(enabled_roles) > 30:
            raise InvalidModel(f"{where}: enabled_roles must be a list of at most 30 role identifiers")
        seen_roles: set[str] = set()
        for r_idx, role_key in enumerate(enabled_roles):
            if not isinstance(role_key, str) or not _ROLE_EXT_KEY_RE.fullmatch(role_key):
                raise InvalidModel(f"{where}: enabled_roles[{r_idx}] must be a valid role identifier")
            if role_key in seen_roles:
                raise InvalidModel(f"{where}: duplicate enabled_roles entry '{role_key}'")
            seen_roles.add(role_key)

    if "discovery_source" in properties:
        try:
            DiscoverySource.model_validate(properties["discovery_source"])
        except ValidationError as exc:
            raise InvalidModel(f"{where}: nieprawidłowe źródło discovery") from exc

    bp = properties.get("logical_blueprint")
    if bp is not None:
        if not isinstance(bp, dict):
            raise InvalidModel(f"{where}: logical_blueprint must be an object")
        for list_key, max_len in (("groups", 50), ("nodes", 200), ("wires", 500), ("variables", 100)):
            val = bp.get(list_key)
            if val is not None and (not isinstance(val, list) or len(val) > max_len):
                raise InvalidModel(f"{where}: logical_blueprint.{list_key} must be a list (max {max_len})")

    am = properties.get("active_misconfigs")
    if am is not None:
        if not isinstance(am, list) or len(am) > 100 or not all(isinstance(x, str) for x in am):
            raise InvalidModel(f"{where}: active_misconfigs must be a list of strings (max 100)")

    fns = properties.get("functions")
    if fns is not None:
        if not isinstance(fns, list) or len(fns) > 25:
            raise InvalidModel(f"{where}: functions must be a list of at most 25 items")
        for idx, fn in enumerate(fns):
            if not isinstance(fn, dict) or not isinstance(fn.get("key"), str) or not isinstance(fn.get("name"), str):
                raise InvalidModel(f"{where}: functions[{idx}] requires string key and name")
            if "params" in fn and fn["params"] is not None and not isinstance(fn["params"], dict):
                raise InvalidModel(f"{where}: functions[{idx}].params must be an object")

    man_url = properties.get("manual_url")
    if man_url is not None:
        if not isinstance(man_url, str):
            raise InvalidModel(f"{where}: manual_url must be a string URL")
        try:
            validate_safe_http_url(man_url, field_name="manual_url", allow_empty=True, max_length=1000)
        except ValueError as exc:
            raise InvalidModel(f"{where}: {exc}") from exc

    mis_urls = properties.get("misconfig_doc_urls")
    if mis_urls is not None:
        if not isinstance(mis_urls, dict) or len(mis_urls) > 100:
            raise InvalidModel(f"{where}: misconfig_doc_urls must be an object (max 100 entries)")
        for mk, mv in mis_urls.items():
            if not isinstance(mk, str) or not isinstance(mv, str):
                raise InvalidModel(f"{where}: misconfig_doc_urls[{mk}] must be a string URL")
            try:
                validate_safe_http_url(mv, field_name=f"misconfig_doc_urls[{mk}]", allow_empty=True, max_length=1000)
            except ValueError as exc:
                raise InvalidModel(f"{where}: {exc}") from exc

    custom_ports = properties.get("custom_ports")
    if custom_ports is not None:
        if not isinstance(custom_ports, list) or len(custom_ports) > 16:
            raise InvalidModel(f"{where}: custom_ports must be a list of at most 16 ports")
        for idx, cp in enumerate(custom_ports):
            if (
                not isinstance(cp, dict)
                or not isinstance(cp.get("id"), str)
                or cp.get("type") not in ("source", "target")
                or cp.get("position") not in ("top", "bottom", "left", "right")
                or not isinstance(cp.get("label"), str)
            ):
                raise InvalidModel(
                    f"{where}: custom_ports[{idx}] requires id, type (source|target), position (top|bottom|left|right), label"
                )

    for handle_key in ("source_handle", "target_handle"):
        hv = properties.get(handle_key)
        if hv is not None and (not isinstance(hv, str) or len(hv) > 80):
            raise InvalidModel(f"{where}: {handle_key} must be a string (max 80 chars)")

    dep_spec = properties.get("deployment_spec")
    if dep_spec is not None:
        _validate_deployment_spec(dep_spec, where)

    failure_domains = properties.get("failure_domains")
    if failure_domains is not None:
        if not isinstance(failure_domains, list) or len(failure_domains) > 32:
            raise InvalidModel(f"{where}: failure_domains must be a list of at most 32 strings")
        for idx, fd in enumerate(failure_domains):
            if not isinstance(fd, str) or not fd.strip() or len(fd) > 80 or _CTRL_OR_NEWLINE_RE.search(fd):
                raise InvalidModel(f"{where}: failure_domains[{idx}] must be a non-empty safe string (max 80 chars)")

    dep_groups = properties.get("dependency_groups")
    if dep_groups is not None:
        _validate_dependency_groups_prop(dep_groups, where)


_ALLOWED_DEPENDENCY_GROUP_OPERATORS = frozenset({"AND", "OR", "K_OF_N", "QUORUM", "ACTIVE_STANDBY"})
_ALLOWED_DEPENDENCY_GROUP_KEYS = frozenset(
    {
        "group_id",
        "operator",
        "member_ids",
        "minimum_required",
        "quorum_size",
        "standby_ids",
        "required",
        "allow_degraded_member",
        "weight",
    }
)


def _validate_dependency_groups_prop(dep_groups: Any, where: str) -> None:
    if not isinstance(dep_groups, list) or len(dep_groups) > 50:
        raise InvalidModel(f"{where}: dependency_groups must be a list of at most 50 rules")
    seen_group_ids: set[str] = set()
    for idx, grp in enumerate(dep_groups):
        loc = f"{where}: dependency_groups[{idx}]"
        if not isinstance(grp, dict):
            raise InvalidModel(f"{loc} must be an object")
        extra = set(grp.keys()) - _ALLOWED_DEPENDENCY_GROUP_KEYS
        if extra:
            raise InvalidModel(f"{loc} contains unsupported keys: {', '.join(sorted(extra))}")
        gid = grp.get("group_id")
        if not isinstance(gid, str) or not gid.strip() or len(gid) > 80 or _CTRL_OR_NEWLINE_RE.search(gid):
            raise InvalidModel(f"{loc}.group_id must be a non-empty safe string (max 80 chars)")
        if gid in seen_group_ids:
            raise InvalidModel(f"{loc}.group_id '{gid}' is duplicated")
        seen_group_ids.add(gid)
        op = grp.get("operator", "AND")
        if not isinstance(op, str) or op.upper() not in _ALLOWED_DEPENDENCY_GROUP_OPERATORS:
            raise InvalidModel(f"{loc}.operator '{op}' is not an allowed dependency operator")
        op_upper = op.upper()
        members = grp.get("member_ids")
        if not isinstance(members, list) or not members or len(members) > 100:
            raise InvalidModel(f"{loc}.member_ids must be a non-empty list of at most 100 component IDs")
        for m_idx, mid in enumerate(members):
            if not isinstance(mid, str) or not mid.strip() or len(mid) > 120 or _CTRL_OR_NEWLINE_RE.search(mid):
                raise InvalidModel(f"{loc}.member_ids[{m_idx}] must be a non-empty safe string")
        standby_ids = grp.get("standby_ids")
        if standby_ids is not None:
            if not isinstance(standby_ids, list) or len(standby_ids) > 100:
                raise InvalidModel(f"{loc}.standby_ids must be a list of at most 100 component IDs")
            for s_idx, sid in enumerate(standby_ids):
                if not isinstance(sid, str) or not sid.strip() or len(sid) > 120 or _CTRL_OR_NEWLINE_RE.search(sid):
                    raise InvalidModel(f"{loc}.standby_ids[{s_idx}] must be a non-empty safe string")
        min_req = grp.get("minimum_required")
        if min_req is not None:
            if isinstance(min_req, bool) or not isinstance(min_req, int) or min_req < 1:
                raise InvalidModel(f"{loc}.minimum_required must be an integer >= 1")
            if min_req > len(members):
                raise InvalidModel(f"{loc}.minimum_required ({min_req}) cannot exceed member_ids count ({len(members)})")
        elif op_upper == "K_OF_N":
            raise InvalidModel(f"{loc}.minimum_required is required when operator is K_OF_N")
        q_size = grp.get("quorum_size")
        if q_size is not None:
            if isinstance(q_size, bool) or not isinstance(q_size, int) or q_size < 1:
                raise InvalidModel(f"{loc}.quorum_size must be an integer >= 1")
            if q_size > len(members):
                raise InvalidModel(f"{loc}.quorum_size ({q_size}) cannot exceed member_ids count ({len(members)})")
        for bk in ("required", "allow_degraded_member"):
            bv = grp.get(bk)
            if bv is not None and not isinstance(bv, bool):
                raise InvalidModel(f"{loc}.{bk} must be a boolean")
        wt = grp.get("weight")
        if wt is not None:
            if isinstance(wt, bool) or not isinstance(wt, (int, float)) or not isfinite(float(wt)) or not (0.0 <= float(wt) <= 1.0):
                raise InvalidModel(f"{loc}.weight must be a finite number in [0.0, 1.0]")


ALLOWED_DEPLOYMENT_MODES: tuple[str, ...] = (
    "container",
    "kubernetes_workload",
    "os_service",
    "vm_workload",
    "virtual_machine",
    "bare_metal",
    "hypervisor",
    "hypervisor_cluster",
    "appliance",
    "virtual_appliance",
    "managed_cloud",
    "external_service",
    "network_segment",
    "storage_volume",
    "logical_only",
)
_ALLOWED_DEPLOYMENT_MODES: frozenset[str] = frozenset(ALLOWED_DEPLOYMENT_MODES)

ALLOWED_NETWORK_KINDS: tuple[str, ...] = (
    "internal",
    "vlan",
    "physical",
    "hypervisor",
    "cloud_vpc",
    "dmz",
    "docker_bridge",
    "docker_external",
    "docker_overlay",
)
_ALLOWED_NETWORK_KINDS: frozenset[str] = frozenset(ALLOWED_NETWORK_KINDS)
_ALLOWED_DEPLOYMENT_SPEC_KEYS: frozenset[str] = frozenset(
    {
        "deployment_mode",
        "runtime_environment",
        "compose_project",
        "container_image",
        "image_source",
        "build_context",
        "ports",
        "environment",
        "env_file",
        "secrets",
        "configs",
        "volumes",
        "healthcheck",
        "restart_policy",
        "user",
        "read_only",
        "resource_limits",
        "resource_reservations",
        "network_kind",
        "external_network",
        "network_name",
        "volume_name",
        "terraform_provider",
        "terraform_resource_type",
        "terraform_mode",
        "terraform_module_source",
        "terraform_vars",
        "kubernetes_kind",
        "kubernetes_namespace",
        "pvc_size",
        "external_host",
        "external_endpoint",
        "application_name",
        "environment_name",
        "group_name",
        "command",
        "entrypoint",
    }
)


_TF_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,127}$")
_TF_PROVIDER_RE = re.compile(r"^[a-z0-9][a-z0-9_/-]{0,127}$")
_CTRL_OR_NEWLINE_RE = re.compile(r"[\r\n\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _validate_deployment_spec(dep_spec: Any, where: str) -> None:
    """Validate optional structured `deployment_spec` IaC deployment metadata."""
    if not isinstance(dep_spec, dict) or len(dep_spec) > 40:
        raise InvalidModel(f"{where}: deployment_spec must be an object with at most 40 keys")
    unknown = set(dep_spec.keys()) - _ALLOWED_DEPLOYMENT_SPEC_KEYS
    if unknown:
        raise InvalidModel(f"{where}: unsupported deployment_spec keys: {', '.join(sorted(unknown))}")

    mode = dep_spec.get("deployment_mode")
    if mode is not None and (not isinstance(mode, str) or mode not in _ALLOWED_DEPLOYMENT_MODES):
        raise InvalidModel(f"{where}: invalid deployment_spec.deployment_mode '{mode}'")

    net_kind = dep_spec.get("network_kind")
    if net_kind is not None and (not isinstance(net_kind, str) or net_kind not in _ALLOWED_NETWORK_KINDS):
        raise InvalidModel(f"{where}: invalid deployment_spec.network_kind '{net_kind}'")

    img_src = dep_spec.get("image_source")
    if img_src is not None and img_src not in ("official", "verified_third_party", "custom"):
        raise InvalidModel(f"{where}: invalid deployment_spec.image_source '{img_src}'")

    restart = dep_spec.get("restart_policy")
    if restart is not None and restart not in ("no", "always", "on-failure", "unless-stopped"):
        raise InvalidModel(f"{where}: invalid deployment_spec.restart_policy '{restart}'")

    tf_mode = dep_spec.get("terraform_mode")
    if tf_mode is not None and tf_mode not in ("resource", "data", "module", "external"):
        raise InvalidModel(f"{where}: invalid deployment_spec.terraform_mode '{tf_mode}'")

    k8s_kind = dep_spec.get("kubernetes_kind")
    if k8s_kind is not None and k8s_kind not in (
        "Deployment",
        "StatefulSet",
        "DaemonSet",
        "Job",
        "CronJob",
        "ExternalName",
    ):
        raise InvalidModel(f"{where}: invalid deployment_spec.kubernetes_kind '{k8s_kind}'")

    for str_key in (
        "runtime_environment",
        "compose_project",
        "container_image",
        "build_context",
        "user",
        "network_name",
        "volume_name",
        "terraform_provider",
        "terraform_resource_type",
        "terraform_module_source",
        "kubernetes_namespace",
        "pvc_size",
        "external_host",
        "external_endpoint",
        "application_name",
        "environment_name",
        "group_name",
    ):
        val = dep_spec.get(str_key)
        if val is not None:
            if not isinstance(val, str) or len(val) > 300:
                raise InvalidModel(f"{where}: deployment_spec.{str_key} must be a string (max 300 chars)")
            if _CTRL_OR_NEWLINE_RE.search(val):
                raise InvalidModel(
                    f"{where}: deployment_spec.{str_key} must not contain newlines or control characters"
                )

    tf_res_type = dep_spec.get("terraform_resource_type")
    if tf_res_type is not None and not _TF_IDENT_RE.fullmatch(tf_res_type):
        raise InvalidModel(
            f"{where}: deployment_spec.terraform_resource_type must be a valid Terraform identifier (^[a-z][a-z0-9_]*$)"
        )

    tf_provider = dep_spec.get("terraform_provider")
    if tf_provider is not None and not _TF_PROVIDER_RE.fullmatch(tf_provider):
        raise InvalidModel(
            f"{where}: deployment_spec.terraform_provider must be a valid provider name or source"
        )

    for bool_key in ("read_only", "external_network"):
        val = dep_spec.get(bool_key)
        if val is not None and not isinstance(val, bool):
            raise InvalidModel(f"{where}: deployment_spec.{bool_key} must be a boolean")

    for list_key in ("ports", "volumes", "env_file", "secrets", "configs"):
        val = dep_spec.get(list_key)
        if val is not None and (not isinstance(val, list) or len(val) > 64):
            raise InvalidModel(f"{where}: deployment_spec.{list_key} must be a list (max 64 items)")

    def _validate_port_num(raw_port: Any, field: str) -> None:
        if isinstance(raw_port, bool):
            raise InvalidModel(f"{where}: {field} must be an integer port (1-65535)")
        if isinstance(raw_port, int):
            pnum = raw_port
        elif isinstance(raw_port, str) and raw_port.strip().isdigit():
            pnum = int(raw_port.strip())
        else:
            raise InvalidModel(f"{where}: {field} must be an integer port (1-65535)")
        if not (1 <= pnum <= 65535):
            raise InvalidModel(f"{where}: {field} must be between 1 and 65535")

    if isinstance(dep_spec.get("ports"), list):
        _PORT_OBJ_KEYS = {"container_port", "host_port", "protocol", "publish", "host_ip"}
        for idx, item in enumerate(dep_spec["ports"]):
            if isinstance(item, bool):
                raise InvalidModel(f"{where}: deployment_spec.ports[{idx}] invalid boolean port")
            if isinstance(item, int):
                _validate_port_num(item, f"deployment_spec.ports[{idx}]")
            elif isinstance(item, str):
                if not item.strip() or len(item) > 64 or _CTRL_OR_NEWLINE_RE.search(item):
                    raise InvalidModel(f"{where}: deployment_spec.ports[{idx}] invalid port specification string")
            elif isinstance(item, dict):
                extra_p = set(item.keys()) - _PORT_OBJ_KEYS
                if extra_p:
                    raise InvalidModel(
                        f"{where}: deployment_spec.ports[{idx}] unsupported keys: {', '.join(sorted(extra_p))}"
                    )
                if "container_port" not in item:
                    raise InvalidModel(f"{where}: deployment_spec.ports[{idx}] missing required 'container_port'")
                _validate_port_num(item["container_port"], f"deployment_spec.ports[{idx}].container_port")
                if item.get("host_port") is not None:
                    _validate_port_num(item["host_port"], f"deployment_spec.ports[{idx}].host_port")
                if item.get("protocol") is not None:
                    proto = item["protocol"]
                    if not isinstance(proto, str) or proto.lower() not in ("tcp", "udp", "sctp"):
                        raise InvalidModel(f"{where}: deployment_spec.ports[{idx}].protocol must be tcp, udp, or sctp")
                if item.get("publish") is not None and not isinstance(item["publish"], bool):
                    raise InvalidModel(f"{where}: deployment_spec.ports[{idx}].publish must be a boolean")
                if item.get("host_ip") is not None:
                    hip = item["host_ip"]
                    if not isinstance(hip, str) or len(hip) > 64 or _CTRL_OR_NEWLINE_RE.search(hip):
                        raise InvalidModel(f"{where}: deployment_spec.ports[{idx}].host_ip must be a valid string")
            else:
                raise InvalidModel(f"{where}: deployment_spec.ports[{idx}] must be an int, string, or object")

    if isinstance(dep_spec.get("volumes"), list):
        _VOL_OBJ_KEYS = {"source", "target", "type", "read_only", "name", "mount_path"}
        for idx, item in enumerate(dep_spec["volumes"]):
            if isinstance(item, str):
                if not item.strip() or len(item) > 300 or _CTRL_OR_NEWLINE_RE.search(item):
                    raise InvalidModel(f"{where}: deployment_spec.volumes[{idx}] invalid volume string")
            elif isinstance(item, dict):
                extra_v = set(item.keys()) - _VOL_OBJ_KEYS
                if extra_v:
                    raise InvalidModel(
                        f"{where}: deployment_spec.volumes[{idx}] unsupported keys: {', '.join(sorted(extra_v))}"
                    )
                for vk, vv in item.items():
                    if vk == "read_only":
                        if not isinstance(vv, bool):
                            raise InvalidModel(f"{where}: deployment_spec.volumes[{idx}].read_only must be boolean")
                    elif vv is not None and (not isinstance(vv, str) or len(vv) > 300 or _CTRL_OR_NEWLINE_RE.search(vv)):
                        raise InvalidModel(f"{where}: deployment_spec.volumes[{idx}].{vk} must be a safe string")
            else:
                raise InvalidModel(f"{where}: deployment_spec.volumes[{idx}] must be a string or object")

    if isinstance(dep_spec.get("env_file"), list):
        for idx, item in enumerate(dep_spec["env_file"]):
            if not isinstance(item, str) or not item.strip() or len(item) > 300 or _CTRL_OR_NEWLINE_RE.search(item):
                raise InvalidModel(f"{where}: deployment_spec.env_file[{idx}] must be a valid file path string")

    for ref_list_key in ("secrets", "configs"):
        if isinstance(dep_spec.get(ref_list_key), list):
            _REF_OBJ_KEYS = {"source", "target", "uid", "gid", "mode"}
            for idx, item in enumerate(dep_spec[ref_list_key]):
                if isinstance(item, str):
                    if not item.strip() or len(item) > 128 or _CTRL_OR_NEWLINE_RE.search(item):
                        raise InvalidModel(f"{where}: deployment_spec.{ref_list_key}[{idx}] must be a valid name")
                elif isinstance(item, dict):
                    extra_r = set(item.keys()) - _REF_OBJ_KEYS
                    if extra_r:
                        raise InvalidModel(
                            f"{where}: deployment_spec.{ref_list_key}[{idx}] unsupported keys: {', '.join(sorted(extra_r))}"
                        )
                    src = item.get("source")
                    if not isinstance(src, str) or not src.strip() or len(src) > 128 or _CTRL_OR_NEWLINE_RE.search(src):
                        raise InvalidModel(
                            f"{where}: deployment_spec.{ref_list_key}[{idx}].source must be a non-empty string"
                        )
                    for opt_k in ("target", "uid", "gid"):
                        ov = item.get(opt_k)
                        if ov is not None and (not isinstance(ov, str) or len(ov) > 256 or _CTRL_OR_NEWLINE_RE.search(ov)):
                            raise InvalidModel(
                                f"{where}: deployment_spec.{ref_list_key}[{idx}].{opt_k} must be a safe string"
                            )
                    mv = item.get("mode")
                    if mv is not None and (
                        isinstance(mv, bool)
                        or not (isinstance(mv, int) or (isinstance(mv, str) and len(mv) <= 16 and not _CTRL_OR_NEWLINE_RE.search(mv)))
                    ):
                        raise InvalidModel(
                            f"{where}: deployment_spec.{ref_list_key}[{idx}].mode must be an integer or mode string"
                        )
                else:
                    raise InvalidModel(f"{where}: deployment_spec.{ref_list_key}[{idx}] must be a string or object")

    for dict_key in ("environment", "healthcheck", "resource_limits", "resource_reservations", "terraform_vars"):
        val = dep_spec.get(dict_key)
        if val is not None and (not isinstance(val, dict) or len(val) > 100):
            raise InvalidModel(f"{where}: deployment_spec.{dict_key} must be an object (max 100 keys)")

    if isinstance(dep_spec.get("environment"), dict):
        for ek, ev in dep_spec["environment"].items():
            if not isinstance(ek, str) or not ek.strip() or len(ek) > 128 or _CTRL_OR_NEWLINE_RE.search(ek):
                raise InvalidModel(f"{where}: deployment_spec.environment key '{ek}' is invalid")
            if ev is not None and not isinstance(ev, (str, int, float, bool)):
                raise InvalidModel(f"{where}: deployment_spec.environment['{ek}'] must be a scalar value")
            if isinstance(ev, str) and has_null_byte(ev):
                raise InvalidModel(f"{where}: deployment_spec.environment['{ek}'] contains null byte")

    for cmd_key in ("command", "entrypoint"):
        val = dep_spec.get(cmd_key)
        if val is not None and not (
            (isinstance(val, str) and len(val) <= 500)
            or (isinstance(val, list) and len(val) <= 64 and all(isinstance(x, str) for x in val))
        ):
            raise InvalidModel(f"{where}: deployment_spec.{cmd_key} must be a string or list of strings")


_INTERNAL_PROPERTY_KEYS: frozenset[str] = frozenset(
    {
        "runtime_stack",
        "enabled_roles",
        "discovery_source",
        "logical_blueprint",
        "active_misconfigs",
        "functions",
        "manual_url",
        "misconfig_doc_urls",
        "custom_ports",
        "source_handle",
        "target_handle",
        "deployment_spec",
        "failure_domains",
        "dependency_groups",
    }
)


@lru_cache(maxsize=512)
def _build_cached_validator(canonical_schema_json: str) -> Draft202012Validator:
    return Draft202012Validator(json.loads(canonical_schema_json))


@lru_cache(maxsize=256)
def _build_cached_field_validator(canonical_field_json: str) -> Draft202012Validator:
    return Draft202012Validator(json.loads(canonical_field_json))


_TAGGED_VALIDATOR_LOCK = threading.Lock()
_TAGGED_VALIDATOR_CACHE: dict[tuple[Any, ...], tuple[dict, Draft202012Validator]] = {}
_MAX_TAGGED_VALIDATOR_CACHE = 512


def json_values_strictly_equal(a: Any, b: Any) -> bool:
    """Compare JSON-like Python structures with strict bool/int/float type distinction (1 != True, 0 != False) (NEW-10)."""
    if a is b:
        return True
    ta = type(a)
    if ta is not type(b):
        return False
    if ta is dict:
        if len(a) != len(b):
            return False
        for k, va in a.items():
            if k not in b:
                return False
            vb = b[k]
            if va is not vb and not json_values_strictly_equal(va, vb):
                return False
        return True
    if ta is list or ta is tuple:
        if len(a) != len(b):
            return False
        for xa, xb in zip(a, b, strict=True):
            if xa is not xb and not json_values_strictly_equal(xa, xb):
                return False
        return True
    if isinstance(a, dict):
        if len(a) != len(b):
            return False
        for k, va in a.items():
            if k not in b:
                return False
            vb = b[k]
            if va is not vb and not json_values_strictly_equal(va, vb):
                return False
        return True
    return a == b


def get_cached_schema_validator(
    schema: dict,
    *,
    cache_tag: tuple[Any, ...] | None = None,
) -> Draft202012Validator:
    """Return a bounded LRU-cached Draft202012Validator for component/relationship schemas (INFRA-378 / REV-20).

    When `cache_tag` (e.g., ('comp', type_key, type_version)) is supplied, verifies type-strict dict equality before
    avoiding repeated json.dumps(schema, sort_keys=True) calls while still catching in-place edits immediately.
    """
    if cache_tag is not None:
        with _TAGGED_VALIDATOR_LOCK:
            tagged = _TAGGED_VALIDATOR_CACHE.get(cache_tag)
            if tagged is not None and json_values_strictly_equal(tagged[0], schema):
                return tagged[1]
    canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"))
    validator = _build_cached_validator(canonical)
    if cache_tag is not None:
        with _TAGGED_VALIDATOR_LOCK:
            if len(_TAGGED_VALIDATOR_CACHE) >= _MAX_TAGGED_VALIDATOR_CACHE:
                _TAGGED_VALIDATOR_CACHE.clear()
            _TAGGED_VALIDATOR_CACHE[cache_tag] = (copy.deepcopy(schema), validator)
    return validator


def _get_cached_field_validator(field_def: dict) -> Draft202012Validator:
    """Separate bounded LRU cache for per-field sub-schemas in validate_custom_type() (REV-20)."""
    canonical = json.dumps(field_def, sort_keys=True, separators=(",", ":"))
    return _build_cached_field_validator(canonical)


def validate_properties(
    schema: dict,
    properties: dict,
    where: str,
    *,
    validator: Draft202012Validator | None = None,
) -> None:
    if not _all_finite(properties):
        raise InvalidModel(f"{where}: non-finite number")
    if has_null_byte(properties):
        raise InvalidModel(f"{where}: NUL byte is not allowed in properties")
    _validate_component_internals(properties, where)
    # Validate standard flat schema fields excluding structured internals
    if any(k in _INTERNAL_PROPERTY_KEYS for k in properties):
        flat_props = {k: v for k, v in properties.items() if k not in _INTERNAL_PROPERTY_KEYS}
    else:
        flat_props = properties
    active_validator = validator if validator is not None else get_cached_schema_validator(schema)
    errors = sorted(
        active_validator.iter_errors(flat_props),
        key=lambda e: str(e.path),
    )
    if errors:
        raise InvalidModel(f"{where}: {errors[0].message}")
    deg_thr = flat_props.get("degradation_threshold")
    fail_thr = flat_props.get("failure_threshold")
    if (
        deg_thr is not None
        and fail_thr is not None
        and not isinstance(deg_thr, bool)
        and not isinstance(fail_thr, bool)
        and isinstance(deg_thr, (int, float))
        and isinstance(fail_thr, (int, float))
        and float(deg_thr) > float(fail_thr)
    ):
        raise InvalidModel(
            f"{where}: degradation_threshold ({deg_thr}) cannot exceed failure_threshold ({fail_thr})"
        )


def validate_custom_type(body: TypeInput) -> None:
    """Validate declarative JSON Schema and hierarchy rules for user-registered component types."""
    s = body.schema_
    if (
        s.get("type") != "object"
        or s.get("additionalProperties") is not False
        or not isinstance(s.get("properties"), dict)
        or len(s["properties"]) > 100
        or set(s) - ALLOWED_SCHEMA_ROOT_KEYS
    ):
        raise InvalidModel(
            "Use a flat object schema, additionalProperties:false, at most 100 fields"
        )

    for key, field_def in s["properties"].items():
        if (
            not isinstance(field_def, dict)
            or not isinstance(field_def.get("type"), str)
            or field_def["type"] not in ALLOWED_SCALAR_TYPES
            or set(field_def) - ALLOWED_SCHEMA_FIELD_KEYS
        ):
            raise InvalidModel(f"Unsupported schema field: {key}")

    try:
        Draft202012Validator.check_schema(s)
    except SchemaError as exc:
        raise InvalidModel(exc.message) from exc

    if any(k not in s["properties"] for k in s.get("required", [])):
        raise InvalidModel("Required field missing from properties")

    for key, field_def in s["properties"].items():
        if key in NON_NEGATIVE_METRICS and (
            field_def["type"] not in ("number", "integer")
            or field_def.get("minimum", -1) < 0
        ):
            raise InvalidModel(f"{key} must be non-negative numeric")
        if "default" in field_def and not _get_cached_field_validator(field_def).is_valid(
            field_def["default"]
        ):
            raise InvalidModel(f"Invalid default: {key}")
        if "x-unit" in field_def:
            from app.domain.semantics.units import is_known_unit

            unit_val = field_def["x-unit"]
            if not isinstance(unit_val, str) or not is_known_unit(unit_val):
                raise InvalidModel(f"Unsupported x-unit '{unit_val}' on field: {key}")

    # Validate optional declarative hierarchy_rules
    rules = body.hierarchy_rules or {}
    if not isinstance(rules, dict):
        raise InvalidModel("hierarchy_rules must be an object")
    for list_key in ("allowed_parent_types", "allowed_child_types"):
        if list_key in rules:
            val = rules[list_key]
            if not isinstance(val, list) or not all(isinstance(x, str) and x for x in val):
                raise InvalidModel(f"hierarchy_rules.{list_key} must be a list of type keys")
    prop_fail = rules.get("propagate_failure_to_parent")
    if prop_fail is not None and prop_fail not in ("none", "degraded", "failed"):
        raise InvalidModel("hierarchy_rules.propagate_failure_to_parent must be none, degraded, or failed")


def validate_model(db: Session, model: Model) -> dict[tuple[str, int], ComponentType]:
    nodes = {n.id: n for n in model.components}
    if len(nodes) != len(model.components):
        raise InvalidModel("Duplicate component ID")
    # Name uniqueness is scoped per parent_id (top-level components have unique names;
    # internal resources have unique names within the same parent component).
    seen_scoped_names: set[tuple[str | None, str]] = set()
    for n in model.components:
        scoped_name = (n.parent_id, n.name)
        if scoped_name in seen_scoped_names:
            raise InvalidModel(f"Duplicate component name: {n.name}")
        seen_scoped_names.add(scoped_name)

    types = {(t.key, t.version): t for t in db.scalars(select(ComponentType))}
    rel_types = {t.key: t for t in db.scalars(select(RelationshipType))}
    comp_validators: dict[tuple[str, int], Draft202012Validator] = {}
    rel_validators: dict[str, Draft202012Validator] = {}

    containment: dict[str, set[str]] = defaultdict(set)
    nodes_by_uid = {n.component_uid: n for n in model.components if n.component_uid}

    from app.registry.technology_stacks import get_technology_profile_for_type

    # Pass 1: Validate every component's type, properties, runtime_stack structure, and declared enabled_roles
    # BEFORE any cross-component or parent_id hierarchy checks (prevents ordering bugs / 500s on invalid parent props).
    for node in model.components:
        type_pair = (node.type_key, node.type_version)
        ctype = types.get(type_pair)
        if not ctype:
            raise InvalidModel(f"Unknown type: {node.type_key}@{node.type_version}")
        c_val = comp_validators.get(type_pair)
        if c_val is None:
            c_val = get_cached_schema_validator(
                ctype.schema, cache_tag=("comp", ctype.key, ctype.version)
            )
            comp_validators[type_pair] = c_val
        validate_properties(ctype.schema, node.properties, node.name, validator=c_val)

        enabled_roles = node.properties.get("enabled_roles")
        if enabled_roles:
            rules = getattr(ctype, "hierarchy_rules", None) or {}
            role_exts = rules.get("role_extensions") if isinstance(rules, dict) else None
            tprofile = get_technology_profile_for_type(ctype)
            declared_roles: set[str] = set()
            if isinstance(role_exts, dict):
                declared_roles.update(str(rk) for rk in role_exts.keys())
            for rspec in tprofile.get("optional_roles") or []:
                if isinstance(rspec, dict) and rspec.get("key"):
                    declared_roles.add(str(rspec["key"]))
            for rk in enabled_roles:
                if rk not in declared_roles:
                    raise InvalidModel(
                        f"{node.name}: enabled_roles contains undeclared role '{rk}' for type '{node.type_key}'"
                    )

    # Pass 2: Validate cross-component Technology Stack references and parent_id hierarchy constraints
    for node in model.components:
        ctype = types[(node.type_key, node.type_version)]

        rstack = node.properties.get("runtime_stack")
        if isinstance(rstack, list):
            for idx, item in enumerate(rstack):
                if not isinstance(item, dict) or item.get("representation") != "reference":
                    continue
                ref_key = str(item.get("component_ref") or "").strip()
                target_node = resolve_stack_reference_node(ref_key, nodes, nodes_by_uid)
                if target_node is None:
                    raise InvalidModel(
                        f"{node.name}: runtime_stack[{idx}].component_ref references missing component '{ref_key}'"
                    )
                if target_node.id == node.id:
                    raise InvalidModel(
                        f"{node.name}: runtime_stack[{idx}].component_ref cannot reference the component itself"
                    )
                ref_uid = item.get("component_ref_uid")
                if ref_uid and target_node.component_uid and ref_uid != target_node.component_uid:
                    raise InvalidModel(
                        f"{node.name}: runtime_stack[{idx}].component_ref_uid does not match target component '{target_node.id}'"
                    )

        dep_groups = node.properties.get("dependency_groups")
        if isinstance(dep_groups, list):
            for grp_idx, grp in enumerate(dep_groups):
                if not isinstance(grp, dict):
                    continue
                gid = grp.get("group_id", grp_idx)
                for list_field in ("member_ids", "standby_ids"):
                    refs = grp.get(list_field)
                    if not isinstance(refs, list):
                        continue
                    for ref_id in refs:
                        if ref_id not in nodes:
                            raise InvalidModel(
                                f"{node.name}: dependency_groups['{gid}'].{list_field} references missing component '{ref_id}'"
                            )
                        if ref_id == node.id:
                            raise InvalidModel(
                                f"{node.name}: dependency_groups['{gid}'].{list_field} cannot reference the component itself"
                            )

        if node.parent_id is not None:
            if node.parent_id == node.id:
                raise InvalidModel(f"{node.name}: component cannot be its own parent")
            parent_node = nodes.get(node.parent_id)
            if not parent_node:
                raise InvalidModel(f"{node.name}: parent_id references missing component '{node.parent_id}'")
            rules = getattr(ctype, "hierarchy_rules", None) or {}
            parent_ctype = types.get((parent_node.type_key, parent_node.type_version))
            parent_rules = getattr(parent_ctype, "hierarchy_rules", None) or {}
            raw_parent_roles = parent_node.properties.get("enabled_roles")
            parent_enabled_roles = (
                {r for r in raw_parent_roles if isinstance(r, str)}
                if isinstance(raw_parent_roles, list)
                else set()
            )
            role_extensions = parent_rules.get("role_extensions") or {}
            role_allowed_children: set[str] = set()
            if isinstance(role_extensions, dict):
                for r_key in parent_enabled_roles:
                    r_ext = role_extensions.get(r_key)
                    if isinstance(r_ext, dict):
                        role_allowed_children.update(r_ext.get("allowed_child_types") or [])

            allowed_parents = rules.get("allowed_parent_types") or []
            required_parent_roles = rules.get("required_parent_roles") or {}
            if isinstance(required_parent_roles, dict) and parent_node.type_key in required_parent_roles:
                req_role = required_parent_roles[parent_node.type_key]
                if req_role and req_role not in parent_enabled_roles:
                    raise InvalidModel(
                        f"{node.name}: type '{node.type_key}' inside '{parent_node.type_key}' requires role '{req_role}' to be enabled"
                    )
            if (
                allowed_parents
                and parent_node.type_key not in allowed_parents
                and node.type_key not in role_allowed_children
            ):
                raise InvalidModel(
                    f"{node.name}: type '{node.type_key}' cannot be nested inside '{parent_node.type_key}' "
                    f"(allowed parents: {', '.join(allowed_parents)})"
                )
            containment[node.id].add(node.parent_id)

    seen_triples: set[tuple[str, str, str]] = set()
    seen_ids: set[str] = set()
    hosts: dict[str, str] = {}

    for edge in model.relationships:
        if edge.id in seen_ids:
            raise InvalidModel("Duplicate relationship ID")
        seen_ids.add(edge.id)

        triple = (edge.source, edge.target, edge.type_key)
        if triple in seen_triples:
            raise InvalidModel("Duplicate relationship")
        seen_triples.add(triple)

        if edge.source not in nodes or edge.target not in nodes:
            raise InvalidModel("Relationship references missing component")
        if edge.source == edge.target:
            raise InvalidModel("Self relationship not supported")
        if edge.type_key not in rel_types:
            raise InvalidModel(f"Unknown relationship type: {edge.type_key}")

        r_val = rel_validators.get(edge.type_key)
        if r_val is None:
            r_val = get_cached_schema_validator(
                rel_types[edge.type_key].schema, cache_tag=("rel", edge.type_key)
            )
            rel_validators[edge.type_key] = r_val
        validate_properties(rel_types[edge.type_key].schema, edge.properties, edge.id, validator=r_val)

        if edge.type_key == "HOSTED_ON":
            if edge.source in hosts:
                raise InvalidModel("Only one direct resource host per component in MVP")
            target_node = nodes[edge.target]
            target_type = types[(target_node.type_key, target_node.type_version)]
            if target_type.resource_role != "provider":
                raise InvalidModel("HOSTED_ON target must provide resources")
            hosts[edge.source] = edge.target
            containment[edge.source].add(edge.target)
        elif edge.type_key == "PART_OF":
            containment[edge.source].add(edge.target)
        elif edge.type_key == "CONTAINS":
            containment[edge.target].add(edge.source)

    # Iterative DFS cycle detection for structural relationships & parent_id hierarchy
    visiting: set[str] = set()
    visited: set[str] = set()
    for root in nodes:
        if root in visited:
            continue
        stack: list[tuple[str, bool]] = [(root, False)]
        while stack:
            current, is_exit = stack.pop()
            if is_exit:
                visiting.discard(current)
                visited.add(current)
                continue
            if current in visiting:
                raise InvalidModel("Structural relationship cycle")
            if current in visited:
                continue
            visiting.add(current)
            stack.append((current, True))
            stack.extend((parent, False) for parent in containment.get(current, ()))

    return types


def compute_impact_from_model(model: Model, component_id: str, max_depth: int = 6) -> dict:
    """Compute upstream blast radius & downstream dependencies directly from PostgreSQL model.

    Traverses explicit relationships (including cross-blueprint & main↔internal) as well as
    hierarchical ownership (`parent_id`):
    - Parent failure cascades downward to all internal children (CONTAINS) and their dependents.
    - Child failure propagates upward to its parent (INTERNAL_RESOURCE) and parent's dependents,
      without falsely cascading downward into unrelated sibling resources.
    """
    nodes = {n.id: n for n in model.components}
    if component_id not in nodes:
        raise InvalidModel(f"Component not found: {component_id}")

    outgoing: dict[str, list[tuple[str, str]]] = defaultdict(list)
    incoming_rel: dict[str, list[tuple[str, str]]] = defaultdict(list)
    children_of: dict[str, list[str]] = defaultdict(list)

    from app.domain.semantics.relationship_contracts import (
        propagates_availability_failure_for_edge,
    )

    for e in model.relationships:
        outgoing[e.source].append((e.target, e.type_key))
        # Blast radius traverses only relationships whose contract propagates availability failure
        if propagates_availability_failure_for_edge(e.type_key, e.properties):
            incoming_rel[e.target].append((e.source, e.type_key))

    for n in model.components:
        if n.parent_id and n.parent_id in nodes:
            children_of[n.parent_id].append(n.id)
            # Every child depends on its parent component to operate
            outgoing[n.id].append((n.parent_id, "PART_OF_PARENT"))

    # Blast radius (affected_components) with sibling-bounce guard
    aff_best_dist: dict[str, int] = {}
    aff_paths: dict[str, list[list[str]]] = defaultdict(list)
    # Queue tuple: (node_id, dist, path, arrived_upward_only)
    q_aff: deque[tuple[str, int, list[str], bool]] = deque([(component_id, 0, [], False)])
    seen_aff_state: set[tuple[str, bool]] = {(component_id, False)}

    while q_aff:
        cur, dist, path, up_only = q_aff.popleft()
        if dist >= max_depth:
            continue
        transitions: list[tuple[str, str, bool]] = []
        # 1. Explicit incoming dependents (someone depends on `cur`)
        for nxt, kind in incoming_rel.get(cur, ()):
            transitions.append((nxt, kind, False))
        # 2. Downward collapse into children (only if `cur` itself collapsed, not merely degraded by a sibling)
        if not up_only:
            for ch_id in children_of.get(cur, ()):
                transitions.append((ch_id, "CONTAINS", False))
        # 3. Upward propagation from child to parent
        cur_parent = nodes[cur].parent_id
        if cur_parent and cur_parent in nodes:
            transitions.append((cur_parent, "INTERNAL_RESOURCE", True))

        for nxt, kind, nxt_up_only in transitions:
            if nxt == component_id:
                continue
            new_dist = dist + 1
            new_path = path + [kind]
            if nxt not in aff_best_dist or new_dist <= aff_best_dist[nxt]:
                if nxt not in aff_best_dist:
                    aff_best_dist[nxt] = new_dist
                if len(aff_paths[nxt]) < 5 and new_path not in aff_paths[nxt]:
                    aff_paths[nxt].append(new_path)
            if (nxt, nxt_up_only) not in seen_aff_state and new_dist <= aff_best_dist.get(nxt, new_dist):
                seen_aff_state.add((nxt, nxt_up_only))
                q_aff.append((nxt, new_dist, new_path, nxt_up_only))

    def _item_view(cid: str, dist: int, paths: list[list[str]]) -> dict:
        n = nodes[cid]
        parent = nodes.get(n.parent_id) if n.parent_id else None
        return {
            "id": cid,
            "name": n.name,
            "type_key": n.type_key,
            "parent_id": n.parent_id,
            "parent_name": parent.name if parent else None,
            "is_internal": bool(n.parent_id),
            "distance": dist,
            "paths": paths,
        }

    affected_items = sorted(
        [_item_view(cid, d, aff_paths[cid]) for cid, d in aff_best_dist.items()],
        key=lambda item: (item["distance"], item["name"]),
    )

    # Downstream dependencies BFS
    dep_best_dist: dict[str, int] = {}
    dep_paths: dict[str, list[list[str]]] = defaultdict(list)
    q_dep: deque[tuple[str, int, list[str]]] = deque([(component_id, 0, [])])
    while q_dep:
        cur, dist, path = q_dep.popleft()
        if dist >= max_depth:
            continue
        for nxt, kind in outgoing.get(cur, ()):
            if nxt == component_id:
                continue
            new_dist = dist + 1
            new_path = path + [kind]
            if nxt not in dep_best_dist or new_dist <= dep_best_dist[nxt]:
                if nxt not in dep_best_dist:
                    dep_best_dist[nxt] = new_dist
                    q_dep.append((nxt, new_dist, new_path))
                if len(dep_paths[nxt]) < 5 and new_path not in dep_paths[nxt]:
                    dep_paths[nxt].append(new_path)

    dep_items = sorted(
        [_item_view(cid, d, dep_paths[cid]) for cid, d in dep_best_dist.items()],
        key=lambda item: (item["distance"], item["name"]),
    )

    return {
        "source": "postgresql",
        "component_id": component_id,
        "affected_components": affected_items,
        "dependencies": dep_items,
    }


def resolve_contract_for_component_type(ctype: ComponentType):
    """Resolve the formal ComponentContract for a persisted ComponentType (INFRA-95 / VAL-01)."""
    from app.domain.semantics.component_contracts import resolve_component_contract

    role = ctype.resource_role if ctype.resource_role in ("provider", "consumer", "logical") else "consumer"
    return resolve_component_contract(
        ctype.key,
        ctype.category,
        resource_role=role,
        presentation_scope=getattr(ctype, "presentation_scope", "main_graph") or "main_graph",
        schema=ctype.schema if isinstance(ctype.schema, dict) else None,
    )


def validate_component_state_for_type(state, ctype: ComponentType) -> None:
    """Validate a ComponentState against its ComponentType contract, raising InvalidModel on violation."""
    from app.domain.semantics.component_contracts import assert_valid_component_state
    from app.domain.semantics.component_state import ComponentStateValidationError

    contract = resolve_contract_for_component_type(ctype)
    try:
        assert_valid_component_state(state, contract)
    except ComponentStateValidationError as exc:
        raise InvalidModel(str(exc)) from exc


def validate_relationship_contract(
    type_key: str,
    source_type: ComponentType,
    target_type: ComponentType,
    *,
    outgoing_count_for_type: int = 1,
    incoming_count_for_type: int = 1,
) -> None:
    """Validate relationship endpoints, profile constraints, and cardinality against REL-01 contract."""
    from app.domain.semantics.component_contracts import resolve_profile_name
    from app.domain.semantics.relationship_contracts import (
        RelationshipContractError,
        validate_relationship_endpoints_and_cardinality,
    )

    target_profile = resolve_profile_name(
        target_type.key,
        target_type.category,
        target_type.resource_role,
        getattr(target_type, "presentation_scope", "main_graph") or "main_graph",
    )
    try:
        errors = validate_relationship_endpoints_and_cardinality(
            type_key=type_key,
            source_role=source_type.resource_role,
            target_role=target_type.resource_role,
            target_profile=target_profile,
            outgoing_count_for_type=outgoing_count_for_type,
            incoming_count_for_type=incoming_count_for_type,
        )
    except RelationshipContractError as exc:
        raise InvalidModel(str(exc)) from exc
    if errors:
        raise InvalidModel("; ".join(errors))


def run_pre_run_semantic_validation(spec):
    """Run SIM-QA-02/03 pre-run semantic validation via the unified validation facade."""
    from app.domain.semantics.pre_run_validator import (
        PreRunValidationError,
        assert_simulation_pre_run_valid,
    )

    try:
        return assert_simulation_pre_run_valid(spec)
    except PreRunValidationError as exc:
        raise InvalidModel(str(exc)) from exc
