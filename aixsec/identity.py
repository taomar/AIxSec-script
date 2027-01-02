from __future__ import annotations

import re
from typing import Any, Iterable


def graph_interaction_required(status: int | None, message: str) -> bool:
    """Accept only a challenge on this read, never infer it from a sibling 401."""
    return status == 401 and bool(re.search(
        r"\b(?:InteractionRequired|TokenCreatedWithOutdatedPolicies)\b", message, re.IGNORECASE,
    ))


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
    "appDisplayName", "alternativeNames",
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
    owners: dict[str, set[str]] = {}
    for pid, ids in systems.items():
        for key in ids:
            owners.setdefault(key, set()).add(pid)
    for pid, ids in systems.items():
        # One resource recorded with two different system-assigned principals is attributed to neither.
        for rid in sorted((rid for key, rid in ids.items() if len(owners[key]) == 1), key=str.casefold):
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

_SEGMENT = r"[^/\s?#\\]+"
_SCOPE_PREFIX = (
    rf"/providers/microsoft\.management/managementgroups/{_SEGMENT}"
    rf"|/subscriptions/[0-9a-f]{{8}}-(?:[0-9a-f]{{4}}-){{3}}[0-9a-f]{{12}}(?:/resourcegroups/{_SEGMENT})?"
)
_ARM_RESOURCE = re.compile(
    rf"(?:{_SCOPE_PREFIX})(?:/providers/[a-z0-9]+(?:\.[a-z0-9]+)+/{_SEGMENT}/{_SEGMENT}(?:/{_SEGMENT}/{_SEGMENT})*)",
    re.IGNORECASE,
)
_POLICY_ASSIGNMENT = re.compile(
    rf"(?P<scope>{_SCOPE_PREFIX}(?:/providers/[a-z0-9]+(?:\.[a-z0-9]+)+/{_SEGMENT}/{_SEGMENT}(?:/{_SEGMENT}/{_SEGMENT})*)?)"
    rf"/providers/microsoft\.authorization/policyassignments/{_SEGMENT}",
    re.IGNORECASE,
)


def arm_resource_reference(value: Any) -> str | None:
    """A full ARM resource ID, else None.

    Microsoft Graph alternativeNames on a managed identity also carries flags such as isExplicit=False; only an exact
    resource ID is retained, never other alias strings.
    """
    text = value.strip().rstrip("/") if isinstance(value, str) else ""
    return text if _ARM_RESOURCE.fullmatch(text) else None


def policy_assignment_scope(value: Any) -> str | None:
    text = value.strip().rstrip("/") if isinstance(value, str) else ""
    match = _POLICY_ASSIGNMENT.fullmatch(text)
    return match.group("scope") if match else None


def in_assessed_scope(resource_id: Any, subscriptions: set[str], management_groups: set[str]) -> bool:
    """An exact ID within an assessed subscription, or at a management group the scan itself read."""
    text = str(resource_id or "").strip().rstrip("/").lower()
    match = re.match(r"/subscriptions/([^/]+)(?:/|$)", text)
    if match:
        return match.group(1) in subscriptions
    group = re.match(r"(/providers/microsoft\.management/managementgroups/[^/]+)(?:/|$)", text)
    return bool(group) and group.group(1) in management_groups


def identity_binding(identity: Any) -> tuple:
    """A comparable ARM identity block: type, principal, tenant and user-assigned IDs; () when absent."""
    if not isinstance(identity, dict):
        return ()
    assigned = identity.get("userAssignedIdentities")
    binding = (
        ",".join(sorted(part.strip().lower() for part in str(identity.get("type") or "").split(",") if part.strip())),
        normalize_principal_id(identity.get("principalId")),
        normalize_principal_id(identity.get("tenantId")),
        tuple(sorted(str(key).strip().rstrip("/").lower() for key in assigned)) if isinstance(assigned, dict) else (),
    )
    return binding if any(binding) else ()


def _scope_compatible(
    observed: Any, scope: str, subscriptions: set[str], management_groups: set[str],
    ancestors: dict[str, set[str]],
) -> bool:
    """Whether the read at `observed` can legitimately return an assignment made at `scope`.

    A subscription or resource-group list returns assignments on its own path (inherited from above it or made
    below it); a management-group atScope() read returns that group's and its ancestors' assignments.
    """
    seen = str(observed or "").strip().rstrip("/").lower()
    own = scope.strip().rstrip("/").lower()
    if not in_assessed_scope(seen, subscriptions, management_groups):
        return False
    if own.startswith("/subscriptions/"):
        return seen.startswith("/subscriptions/") and (
            seen == own or seen.startswith(own + "/") or own.startswith(seen + "/")
        )
    if own not in management_groups:
        return False
    if seen.startswith("/subscriptions/"):
        chain = ancestors.get(seen.split("/")[2])
        return chain is None or own in chain
    return True


def policy_identity_links(
    assignments: Iterable[dict[str, Any]],
    tenant: str,
    subscriptions: set[str],
    management_groups: set[str],
    principals: set[str],
    ancestors: dict[str, set[str]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Join a principal to the Azure Policy assignment whose system-assigned identity it is, for display only.

    Only an exact tenant and principalId on a full assignment counts, read at an assessed subscription or
    management group whose path is compatible with the assignment's own scope (including inheritance from a
    management group in the subscription's recorded ancestry). Contradictory or mixed identity records, or an
    identity held by two assignments, are not shown. Display names and assignment names are never matched.
    `ancestors` maps a subscription ID to its recorded management-group paths when the chain is known.
    """
    tenant = directory_id(tenant)
    if not tenant:
        return {}
    ancestors = ancestors or {}
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in assignments:
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            grouped.setdefault(item["id"].strip().rstrip("/").lower(), []).append(item)
    found: dict[str, dict[str, dict[str, Any]]] = {}
    for key, items in grouped.items():
        aid = items[0]["id"].strip().rstrip("/")
        scope = policy_assignment_scope(aid)
        bindings = {identity_binding(item.get("identity")) for item in items}
        if not scope or len(bindings) != 1 or any(item.get("identityConflict") for item in items):
            continue
        kind, pid, identity_tenant, assigned = next(iter(bindings)) or ("", "", "", ())
        pid = directory_id(pid)
        if kind != "systemassigned" or assigned or not pid or pid not in principals or identity_tenant != tenant:
            continue
        props = [item.get("properties") for item in items]
        if not all(isinstance(value, dict) for value in props) or any(
            value.get("scope") and str(value["scope"]).strip().rstrip("/").lower() != scope.lower()
            for value in props
        ):
            continue
        observed = [value for item in items if isinstance(item.get("observedAtScopes"), list)
                    for value in item["observedAtScopes"]]
        if not any(_scope_compatible(value, scope, subscriptions, management_groups, ancestors) for value in observed):
            continue
        names = {value["displayName"].strip() for value in props
                 if isinstance(value.get("displayName"), str) and value["displayName"].strip()}
        found.setdefault(pid, {})[key] = {
            "assignment_id": aid, "scope": scope, "display_name": next(iter(names)) if len(names) == 1 else None,
        }
    # One identity held by two assignments is contradictory evidence, not a safe attribution.
    return {pid: next(iter(rows.values())) for pid, rows in found.items() if len(rows) == 1}
