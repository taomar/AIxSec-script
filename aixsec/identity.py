from __future__ import annotations

import re
from typing import Any, Iterable


_PRINCIPAL_TYPES = {
    "user": "User",
    "group": "Group",
    "foreigngroup": "ForeignGroup",
    "foreign group": "ForeignGroup",
    "serviceprincipal": "ServicePrincipal",
    "service principal": "ServicePrincipal",
    "managedidentity": "ManagedIdentity",
    "managed identity": "ManagedIdentity",
    "msi": "ManagedIdentity",
    "device": "Device",
}

_SERVICE_PRINCIPAL_FIELDS = (
    "id", "displayName", "servicePrincipalType", "appId", "appOwnerOrganizationId",
)
_GRAPH_LOOKUPS: dict[str, tuple[str, tuple[str, ...]]] = {
    "User": ("users", ("id", "displayName", "userPrincipalName")),
    "Group": ("groups", ("id", "displayName", "groupTypes")),
    "ForeignGroup": ("groups", ("id", "displayName", "groupTypes")),
    "ServicePrincipal": ("servicePrincipals", _SERVICE_PRINCIPAL_FIELDS),
    "ManagedIdentity": ("servicePrincipals", _SERVICE_PRINCIPAL_FIELDS),
    "Device": ("devices", ("id", "displayName")),
}


def normalize_principal_id(value: Any) -> str:
    return str(value or "").strip().lower()


def directory_id(value: Any) -> str:
    key = normalize_principal_id(value)
    return key if re.fullmatch(
        r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", key
    ) else ""


def canonical_principal_type(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return "Unknown"
    return _PRINCIPAL_TYPES.get(raw.lower(), raw)


def principal_category(principal_type: Any) -> str:
    normalized = canonical_principal_type(principal_type)
    if normalized == "User":
        return "human"
    if normalized in {"Group", "ForeignGroup"}:
        return "group"
    if normalized in {"ServicePrincipal", "ManagedIdentity"}:
        return "workload"
    if normalized == "Device":
        return "device"
    return "unknown"


def principal_type_label(
    principal_type: Any,
    principal_subtype: Any = None,
) -> str:
    normalized = canonical_principal_type(principal_type)
    labels = {
        "User": "User",
        "Group": "Group",
        "ForeignGroup": "Foreign group",
        "ServicePrincipal": "Service principal",
        "ManagedIdentity": "Managed identity",
        "Device": "Device",
        "Unknown": "Type unavailable",
        "Multiple": "Conflicting principal types",
    }
    label = labels.get(normalized, normalized)
    subtype = str(principal_subtype or "").strip()
    if (
        normalized == "ServicePrincipal"
        and subtype
        and subtype.lower() == "managedidentity"
    ):
        return "Service principal (managed identity)"
    return label


def graph_principal_lookup(
    principal_type: Any,
) -> tuple[str, tuple[str, ...]] | None:
    return _GRAPH_LOOKUPS.get(canonical_principal_type(principal_type))


def meaningful_principal_name(
    value: Any,
    principal_id: Any,
) -> str | None:
    name = str(value or "").strip()
    if not name:
        return None
    if name.lower() == normalize_principal_id(principal_id):
        return None
    return name


def graph_principal_name(
    value: dict[str, Any],
    principal_id: Any,
) -> str | None:
    return meaningful_principal_name(
        value.get("displayName") or value.get("userPrincipalName"),
        principal_id,
    )


def user_assigned_identity_name(resource_id: Any) -> str | None:
    parts = [
        part
        for part in str(resource_id or "").strip().strip("/").split("/")
        if part
    ]
    if (
        len(parts) != 8
        or parts[0].lower() != "subscriptions"
        or parts[2].lower() != "resourcegroups"
        or parts[4].lower() != "providers"
        or parts[5].lower() != "microsoft.managedidentity"
        or parts[6].lower() != "userassignedidentities"
    ):
        return None
    return parts[7] or None


def managed_identity_links(
    resources: Iterable[dict[str, Any]],
    tenant: str,
    subscriptions: set[str],
    principals: set[str],
    *,
    observed: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Join a consumer to a user-assigned identity by its full ARM ID, never by name."""
    tenant = normalize_principal_id(tenant)
    identities: dict[str, set[str]] = {}
    consumers: dict[str, dict[str, str]] = {}
    resource_ids: dict[str, str] = {}
    systems: dict[str, dict[str, str]] = {}

    def in_scope(resource_id: str) -> bool:
        parts = resource_id.lower().split("/")
        return (
            len(parts) >= 9 and parts[:2] == ["", "subscriptions"]
            and parts[2] in subscriptions and parts[3] == "resourcegroups"
            and parts[5] == "providers" and all(parts[1:])
            and not any(value in resource_id for value in ("?", "#", "\\"))
        )

    def same_tenant(value: Any) -> bool:
        return not value or normalize_principal_id(value) == tenant

    for pid, links in (observed or {}).items():
        if pid not in principals:
            continue
        for link in links:
            rid = link["resource_id"]
            if not in_scope(rid):
                continue
            key = rid.lower()
            if link["kind"] == "UserAssigned" and user_assigned_identity_name(rid):
                identities.setdefault(key, set()).add(pid)
                resource_ids[key] = rid
                consumers.setdefault(key, {}).update({
                    item.lower(): item for item in link["attachments"] if in_scope(item)
                })
            elif link["kind"] == "SystemAssigned" and not user_assigned_identity_name(rid):
                systems.setdefault(pid, {})[key] = rid

    for resource in resources:
        rid = str(resource.get("id") or "").strip().rstrip("/")
        if not in_scope(rid) or not same_tenant(resource.get("tenantId")):
            continue
        key = rid.lower()
        if user_assigned_identity_name(rid):
            props = resource.get("properties") or {}
            if not isinstance(props, dict) or not same_tenant(props.get("tenantId")):
                continue
            pid = directory_id(props.get("principalId"))
            if pid:
                resource_ids[key] = rid
                identities.setdefault(key, set()).add(pid)
            continue
        identity = resource.get("identity") or {}
        if not isinstance(identity, dict) or not same_tenant(identity.get("tenantId")):
            continue
        pid = directory_id(identity.get("principalId"))
        if pid and pid in principals and (
            not identity.get("type") or "systemassigned" in {
                part.strip().lower() for part in str(identity["type"]).split(",")
            }
        ):
            systems.setdefault(pid, {})[key] = rid
        assigned = identity.get("userAssignedIdentities")
        if not isinstance(assigned, dict):
            continue
        for uid, value in assigned.items():
            if not isinstance(uid, str) or not in_scope(uid) or not user_assigned_identity_name(uid):
                continue
            if not isinstance(value, dict) or not same_tenant(value.get("tenantId")):
                continue
            ukey = uid.lower()
            resource_ids.setdefault(ukey, uid)
            consumers.setdefault(ukey, {})[key] = rid
            pid = directory_id(value.get("principalId"))
            if pid:
                identities.setdefault(ukey, set()).add(pid)
    links: dict[str, list[dict[str, Any]]] = {}
    for pid, ids in systems.items():
        for rid in sorted(ids.values(), key=str.casefold):
            links.setdefault(pid, []).append(
                {"kind": "SystemAssigned", "resource_id": rid, "attachments": []}
            )
    for key, ids in sorted(identities.items()):
        if len(ids) != 1:
            continue
        pid = next(iter(ids))
        if pid in principals:
            links.setdefault(pid, []).append({
                "kind": "UserAssigned",
                "resource_id": resource_ids[key],
                "attachments": sorted(consumers.get(key, {}).values(), key=str.casefold),
            })
    # Conflicting principal-to-resource links are not a safe attribution.
    return {pid: values for pid, values in links.items() if len(values) == 1}
