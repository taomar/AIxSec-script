from __future__ import annotations

import re
from typing import Any, Iterable
from urllib.parse import unquote_plus

from .identity import canonical_principal_type, directory_id, meaningful_principal_name


_GUID = re.compile(
    (
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
        r"[0-9a-f]{4}-[0-9a-f]{12}$"
    ),
    flags=re.IGNORECASE,
)
_DEFINITION_KINDS = {
    "roledefinitions": "Role definition",
    "policydefinitions": "Policy definition",
    "policysetdefinitions": "Policy set definition",
}
# Definitions live at the tenant root, a management group or a subscription; never below.
_DEFINITION_PARENT = re.compile(
    r"^(?:/subscriptions/[^/]+|/providers/microsoft\.management/managementgroups/[^/]+)?$"
)
_ID_LABELS = {
    "Tenant": "Tenant ID", "Management group": "Management group ID", "Subscription": "Subscription ID",
    "Subscriptions": "Subscription IDs", "Azure root scope": "Scope",
}
# Microsoft Graph directory objects by type family. A service principal and a managed identity are one family.
_FAMILIES = {
    "User": "user", "Group": "group", "ForeignGroup": "group", "ServicePrincipal": "serviceprincipal",
    "ManagedIdentity": "serviceprincipal", "Device": "device",
}
_FAMILY_LABELS = {
    "user": "User", "group": "Group", "serviceprincipal": "Service principal", "device": "Device",
    "application": "Application",
}
_GRAPH_PATH = re.compile(
    r"/(?:v1\.0|beta)/(users|groups|serviceprincipals|devices)/([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?=[/?(]|$)",
    re.IGNORECASE,
)
_GRAPH_APPLICATION = re.compile(r"/applications\(appid='([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})'\)", re.IGNORECASE)
_GRAPH_USER_FILTER = re.compile(r"\buserid eq '([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})'", re.IGNORECASE)
# The collector's Microsoft Graph reads whose scope is one directory object, and that object's type family.
# Application owners are read by the application (client) ID, which is not an object ID and never takes a name.
_GRAPH_OBJECT_COMPONENTS = (
    ("graph application owners", "application"),
    ("graph service principal owners", "serviceprincipal"),
    ("graph service principal resolution", "serviceprincipal"),
    ("graph group owners", "group"),
    ("graph group resolution", "group"),
    ("graph privileged group membership", "group"),
    ("graph user resolution", "user"),
    ("graph privileged sign-ins", "user"),
    ("graph conditional access group membership", "user"),
    ("graph device resolution", "device"),
)


def is_microsoft_graph(component: Any) -> bool:
    """Microsoft Graph checks are named "Graph ..." or "Microsoft Graph ..."; Azure Resource Graph reads never are."""
    lowered = str(component or "").lower()
    return lowered.startswith("graph ") or lowered.startswith("microsoft graph")


def subscription_list(text: Any) -> list[str]:
    """A bare subscription ID or comma-separated list, as recorded for queries across the selected subscriptions."""
    value = str(text or "").strip()
    parts = [p.strip() for p in value.split(",")]
    return parts if value and all(_GUID.match(p) for p in parts) else []


def definition_kind(path: Any) -> str:
    """Role, policy or policy set definition at the tenant root, a management group or a subscription."""
    key = str(path or "").strip().rstrip("/").lower()
    head, sep, tail = key.rpartition("/providers/microsoft.authorization/")
    collection, _, name = tail.partition("/")
    if not sep or not name or "/" in name or not _DEFINITION_PARENT.match(head):
        return ""
    return _DEFINITION_KINDS.get(collection, "")


def _same_definition(path: str, returned: Any) -> bool:
    """The definition read returned this exact definition: the same path, or the same role definition GUID where
    one side is its tenant-root form. Two different subscription or management group paths are never the same."""
    other = str(returned or "").strip().rstrip("/").lower()
    if other == path:
        return True
    root = "/providers/microsoft.authorization/roledefinitions/"
    return (
        definition_kind(path) == definition_kind(other) == "Role definition"
        and bool(_GUID.match(path.rsplit("/", 1)[-1])) and other.rsplit("/", 1)[-1] == path.rsplit("/", 1)[-1]
        and (path.startswith(root) or other.startswith(root))
    )


_TENANT_FIELDS = ("tenant_id", "tenantId", "principal_tenant_id")


def outside_tenant(row: dict[str, Any], tenant: Any) -> bool:
    """A record that names its own directory tenant, and that tenant isn't the scan's (or the scan's isn't known)."""
    return any(row.get(field) and directory_id(row[field]) != directory_id(tenant) for field in _TENANT_FIELDS)


def principal_family(value: Any) -> str:
    """Directory type family of a principal type or its display label ("Service principal (managed identity)")."""
    text = str(value or "").split(" (", 1)[0].replace(" ", "")
    return _FAMILIES.get(canonical_principal_type(text), "")


def scope_names(snapshot: dict[str, Any]) -> dict[str, str]:
    """Keep names keyed by typed ARM paths: a tenant and root group can share a GUID."""
    metadata = snapshot.get("metadata") or {}
    tenant = str(metadata.get("tenant_id") or "").lower()
    candidates: dict[str, set[str]] = {}

    def record(path: str, name: Any) -> None:
        if isinstance(name, str) and name.strip() and name.strip().lower() != path.lower().rsplit("/", 1)[-1]:
            candidates.setdefault(path.lower(), set()).add(name.strip())

    def in_tenant(row: dict) -> bool:
        return not row.get("tenantId") or str(row["tenantId"]).lower() == tenant

    if tenant:
        record(f"/tenants/{tenant}", metadata.get("tenant_name"))
    prefix = "/providers/microsoft.management/managementgroups/"
    for group in snapshot.get("management_groups") or []:
        props = group.get("properties") or {}
        path = str(group.get("id") or "").lower().rstrip("/")
        if (
            path.startswith(prefix) and path[len(prefix):]
            and "/" not in path[len(prefix):] and in_tenant(group) and in_tenant(props)
            and (not group.get("name") or str(group["name"]).lower() == path[len(prefix):])
        ):
            record(path, props.get("displayName") or group.get("displayName"))
    subscriptions = set()
    for sub in snapshot.get("subscriptions") or []:
        sid = str(sub.get("subscriptionId") or "").lower()
        if not sid or not in_tenant(sub):
            continue
        subscriptions.add(sid)
        record(f"/subscriptions/{sid}", sub.get("displayName"))
        for parent in sub.get("managementGroupAncestorsChain") or []:
            if isinstance(parent, dict) and parent.get("name") and in_tenant(parent):
                record(prefix + str(parent["name"]), parent.get("displayName"))
    for collection in ("resources", "dependencies"):
        for resource in snapshot.get(collection) or []:
            path = str(resource.get("id") or "").lower().rstrip("/")
            parts = path.split("/")
            if len(parts) >= 9 and parts[:2] == ["", "subscriptions"] and parts[2] in subscriptions and in_tenant(resource):
                record(path, (resource.get("properties") or {}).get("displayName") or resource.get("name"))
    for definitions, field in (
        (snapshot.get("role_definitions"), "roleName"),
        ((snapshot.get("policy") or {}).get("definitions"), "displayName"),
    ):
        for key, payload in definitions.items() if isinstance(definitions, dict) else ():
            path = str(key or "").strip().rstrip("/").lower()
            if isinstance(payload, dict) and definition_kind(path) and _same_definition(path, payload.get("id")):
                record(path, (payload.get("properties") or {}).get(field))
    return {path: next(iter(names)) for path, names in sorted(candidates.items()) if len(names) == 1}


def describe_scope(scope: Any, names: dict[str, str]) -> dict[str, str]:
    path = str(scope or "").strip().rstrip("/")
    key = path.lower()
    parts = key.split("/")
    identifier = path.rsplit("/", 1)[-1]
    definition = definition_kind(key)
    if key.startswith("/providers/microsoft.management/managementgroups/") and len(parts) == 5:
        kind = "Management group"
    elif key.startswith("/subscriptions/") and len(parts) == 3:
        kind = "Subscription"
    elif key.startswith("/tenants/") and len(parts) == 3:
        kind = "Tenant"
    elif scope == "/":
        return {"type": "Azure root scope", "id": "/"}
    elif definition:
        kind = definition
    elif len(parts) == 5 and parts[3] == "resourcegroups":
        kind = "Resource group"
    else:
        kind = "Resource"
    full_path = kind in {"Resource", "Resource group"} or bool(definition)
    name = names.get(key)
    if not name and full_path and not _GUID.fullmatch(identifier):
        name = identifier
    return {
        "type": kind,
        "id": path if full_path else identifier,
        **({"name": name} if name else {}),
    }


def report_scope_names(payload: dict[str, Any]) -> dict[str, str]:
    """Typed-path names saved with a report, then names its own records pair with that exact path.

    Names saved at scan time always win. Older reports kept role and policy definition names only beside their
    assignments and policy traces, and some subscription and inventory names only in those rows: those fill a
    path with no saved name, from the scan's tenant only. A path they name two different ways has no name.
    """
    metadata = payload.get("metadata") or {}
    tenant = directory_id(metadata.get("tenant_id"))
    saved: dict[str, str] = {}
    for path, name in (metadata.get("scope_names") or {}).items():
        key = str(path or "").strip().rstrip("/").lower()
        if key and isinstance(name, str) and name.strip():
            saved[key] = name.strip()
    candidates: dict[str, set[str]] = {}

    def add(path: Any, name: Any, *, kinds: tuple[str, ...] = ()) -> None:
        key = str(path or "").strip().rstrip("/").lower()
        text = name.strip() if isinstance(name, str) else ""
        if not key or key in saved or not text or text.lower() == key.rsplit("/", 1)[-1] or (
            kinds and definition_kind(key) not in kinds
        ):
            return
        candidates.setdefault(key, set()).add(text)

    subscriptions = set()
    for sub in payload.get("subscriptions") or []:
        sid = str(sub.get("subscriptionId") or "").strip().lower() if isinstance(sub, dict) else ""
        if sid and _GUID.match(sid) and tenant and not (
            sub.get("tenantId") and directory_id(sub["tenantId"]) != tenant
        ):
            subscriptions.add(sid)
            add(f"/subscriptions/{sid}", sub.get("displayName"))
    for row in payload.get("inventory") or []:
        path = str(row.get("id") or "").strip().rstrip("/").lower() if isinstance(row, dict) else ""
        parts = path.split("/")
        if len(parts) >= 9 and parts[:2] == ["", "subscriptions"] and parts[2] in subscriptions:
            add(path, row.get("name"))
    for review in payload.get("access_reviews") or []:
        for assignment in (review.get("assignments") or []) if isinstance(review, dict) else []:
            if isinstance(assignment, dict) and assignment.get("role_definition_state", "READABLE") == "READABLE":
                add(assignment.get("role_definition_id"), assignment.get("role_name"), kinds=("Role definition",))
    for decision in payload.get("policy_decisions") or []:
        for trace in (decision.get("traces") or []) if isinstance(decision, dict) else []:
            if isinstance(trace, dict):
                add(trace.get("definition_id"), trace.get("definition_display_name"),
                    kinds=("Policy definition", "Policy set definition"))
    found = {path: next(iter(names)) for path, names in candidates.items() if len(names) == 1}
    return dict(sorted({**found, **saved}.items()))


def report_principals(payload: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Directory objects a report names, by object ID: one name and one type family, or no name at all.

    Names come only from the report's resolved principal records (access reviews and the principal fields on
    finding evidence) in the scan's tenant; a record naming another tenant is ignored. Different names, or
    different type families, for one object ID are a contradiction, so that object keeps only its ID.
    """
    tenant = (payload.get("metadata") or {}).get("tenant_id")
    seen: dict[str, dict[str, set[str]]] = {}

    def add(row: dict) -> None:
        key = directory_id(row.get("principal_id"))
        if not key or row.get("name_resolution") not in (None, "resolved") or outside_tenant(row, tenant):
            return
        entry = seen.setdefault(key, {"names": set(), "families": set()})
        name = meaningful_principal_name(row.get("principal_name"), key)
        if name:
            entry["names"].add(name)
        family = _FAMILIES.get(canonical_principal_type(row.get("principal_type")))
        if family:
            entry["families"].add(family)

    for review in payload.get("access_reviews") or []:
        if isinstance(review, dict):
            add(review)
    for finding in payload.get("findings") or []:
        for evidence in (finding.get("evidence") or []) if isinstance(finding, dict) else []:
            data = evidence.get("data") if isinstance(evidence, dict) else None
            if isinstance(data, dict) and "principal_name" in data:
                add(data)
    result: dict[str, dict[str, str]] = {}
    for key, entry in sorted(seen.items()):
        names = {name.casefold() for name in entry["names"]}
        family = next(iter(entry["families"])) if len(entry["families"]) == 1 else ""
        result[key] = {
            "name": min(entry["names"]) if len(names) == 1 and len(entry["families"]) <= 1 else "",
            "family": family,
        }
    return result


def principal_name(principals: dict[str, dict[str, str]] | None, object_id: Any, principal_type: Any = None) -> str:
    """The report's name for this exact object ID, only when its recorded type family matches (or isn't known)."""
    entry = (principals or {}).get(directory_id(object_id)) or {}
    family = _FAMILIES.get(canonical_principal_type(principal_type), "")
    known = entry.get("family", "")
    return entry.get("name", "") if entry.get("name") and known and (not family or family == known) else ""


def graph_object_family(component: Any, scope: Any, urls: Iterable[Any] = ()) -> tuple[str, bool]:
    """(family, contradicted) of a Microsoft Graph read whose scope is one directory object or application.

    The request URL decides when it names this exact ID; the collector's component name otherwise. Evidence that
    disagrees about the type, or a request URL that names a different object, is a contradiction, not a choice.
    """
    target = directory_id(scope)
    families: set[str] = set()
    contradicted = False
    for url in urls:
        text = unquote_plus(str(url or ""))
        typed = [
            ({"serviceprincipals": "serviceprincipal"}.get(collection.lower(), collection.lower()[:-1]), value)
            for collection, value in _GRAPH_PATH.findall(text)
        ]
        typed += [("application", value) for value in _GRAPH_APPLICATION.findall(text)]
        typed += [("user", value) for value in _GRAPH_USER_FILTER.findall(text)]
        for family, value in typed:
            if directory_id(value) == target:
                families.add(family)
            else:
                contradicted = True
    lowered = str(component or "").lower()
    by_name = next((family for key, family in _GRAPH_OBJECT_COMPONENTS if lowered.startswith(key)), "")
    if by_name:
        families.add(by_name)
    if contradicted or len(families) > 1:
        return "", True
    return (next(iter(families)) if families else ""), False


def describe_reference(
    component: Any,
    scope: Any,
    urls: Iterable[Any] = (),
    names: dict[str, str] | None = None,
    principals: dict[str, dict[str, str]] | None = None,
) -> dict[str, str]:
    """Type, ID, ID label and name of the scope a read or event recorded, from saved evidence only.

    A Microsoft Graph read of one directory object is named only from a principal record of the same type family
    (or of the only family the report knows when the read's own type isn't recorded); an application (client) ID
    is never named from object records. Other scopes use their typed ARM path, so a tenant and a root management
    group that share a GUID stay distinct, and a subscription outside the scan's tenant has no name.
    """
    names = names or {}
    text = str(scope or "").strip()
    if is_microsoft_graph(component) and _GUID.match(text):
        family, contradicted = graph_object_family(component, text, urls)
        if family == "application":
            return {"type": "Application", "id": text, "id_label": "Application (client) ID", "name": ""}
        entry = {} if contradicted else (principals or {}).get(text.lower()) or {}
        known = entry.get("family", "")
        named = bool(entry.get("name")) and bool(known) and (family or known) == known
        shown = family or (known if named else "")
        return {
            "type": _FAMILY_LABELS.get(shown, "Directory object"), "id": text, "id_label": "Object ID",
            "name": entry["name"] if named else "",
        }
    subscriptions = [] if is_microsoft_graph(component) else subscription_list(text)
    if subscriptions:
        labels = [names.get(f"/subscriptions/{s}".lower(), "") for s in subscriptions]
        many = len(subscriptions) > 1
        return {
            "type": "Subscriptions" if many else "Subscription", "id": ", ".join(subscriptions),
            "id_label": _ID_LABELS["Subscriptions" if many else "Subscription"],
            "name": ", ".join(labels) if all(labels) else "",
        }
    shown = describe_scope(text, names)
    kind = shown.get("type", "")
    return {
        "type": kind, "id": shown.get("id", text), "id_label": _ID_LABELS.get(kind, f"{kind} ID" if kind else "Resource ID"),
        "name": shown.get("name", ""),
    }


def evidence_subscription_scope(
    item: dict[str, Any],
    known_subscription_ids: Iterable[str],
) -> tuple[list[str], bool]:
    known = {
        str(subscription_id).strip().lower(): str(
            subscription_id
        ).strip()
        for subscription_id in known_subscription_ids
        if str(subscription_id).strip()
    }
    matches: set[str] = set()
    scope = str(item.get("scope") or "").strip()
    component = str(item.get("component") or "").lower()
    has_subscription_scope = "/subscriptions/" in scope.lower()

    def add_exact(
        value: Any,
        *,
        allow_bare: bool,
    ) -> None:
        nonlocal has_subscription_scope
        if isinstance(value, (list, tuple, set)):
            for entry in value:
                add_exact(
                    entry,
                    allow_bare=allow_bare,
                )
            return
        text = str(value or "").strip()
        if not text:
            return
        for token in text.split(","):
            candidate = token.strip().strip("/")
            normalized = candidate.lower()
            if allow_bare and normalized in known:
                matches.add(known[normalized])
                has_subscription_scope = True
            elif (
                allow_bare
                and _GUID.fullmatch(candidate)
                and "subscription" in component
            ):
                has_subscription_scope = True

    add_exact(
        item.get("subscription_id"),
        allow_bare=True,
    )
    add_exact(
        item.get("subscription_ids"),
        allow_bare=True,
    )
    add_exact(
        scope,
        allow_bare=(
            "," in scope
            or any(
                marker in component
                for marker in (
                    "subscription",
                    "inventory",
                    "resource graph",
                )
            )
        ),
    )

    parts = [part for part in scope.strip("/").split("/") if part]
    lowered = [part.lower() for part in parts]
    for index, part in enumerate(lowered):
        if part != "subscriptions" or index + 1 >= len(parts):
            continue
        has_subscription_scope = True
        normalized = parts[index + 1].lower()
        if normalized in known:
            matches.add(known[normalized])

    return sorted(matches, key=str.lower), has_subscription_scope


def evidence_applies_to_subscription(
    item: dict[str, Any],
    subscription_id: str | None,
    known_subscription_ids: Iterable[str],
) -> bool:
    matches, has_subscription_scope = evidence_subscription_scope(
        item,
        known_subscription_ids,
    )
    if subscription_id is None:
        return not matches and not has_subscription_scope
    target = str(subscription_id).strip().lower()
    return any(
        target == match.lower()
        for match in matches
    )
