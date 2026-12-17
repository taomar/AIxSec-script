from __future__ import annotations

from typing import Any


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

_GRAPH_LOOKUPS: dict[str, tuple[str, tuple[str, ...]]] = {
    "User": ("users", ("id", "displayName", "userPrincipalName")),
    "Group": ("groups", ("id", "displayName", "groupTypes")),
    "ForeignGroup": ("groups", ("id", "displayName", "groupTypes")),
    "ServicePrincipal": (
        "servicePrincipals",
        ("id", "displayName", "servicePrincipalType"),
    ),
    "ManagedIdentity": (
        "servicePrincipals",
        ("id", "displayName", "servicePrincipalType"),
    ),
    "Device": ("devices", ("id", "displayName")),
}


def normalize_principal_id(value: Any) -> str:
    return str(value or "").strip().lower()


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
