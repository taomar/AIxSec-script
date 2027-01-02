from __future__ import annotations

import re
from typing import Any, Iterable
from urllib.parse import unquote_plus

from .identity import canonical_principal_type, directory_id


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


def safe_error_code(code: Any) -> str:
    text = str(code or "").strip()
    return text if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,79}", text) else ""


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
    return any(row.get(field) and str(row[field]).strip().lower() != str(tenant or "").strip().lower()
               for field in _TENANT_FIELDS)


def principal_family(value: Any) -> str:
    """Directory type family of a principal type or its display label ("Service principal (managed identity)")."""
    text = str(value or "").split(" (", 1)[0].replace(" ", "")
    return _FAMILIES.get(canonical_principal_type(text), "")


def display_name(value: Any, identifier: str) -> str:
    """A display name, not a repeated ID, ARM path or legacy fallback label."""
    text = value.strip() if isinstance(value, str) else ""
    if _GUID.fullmatch(text) or text.startswith("/") or text.casefold() in {
        identifier.casefold(), "name unavailable", "display name unavailable", "scope not reported",
    }:
        return ""
    return text


def subscription_label(subscription_id: Any, name: Any) -> str:
    sid = str(subscription_id or "").strip()
    label = display_name(name, sid)
    if not sid:
        return label or "Subscription"
    return f"{label} ({sid})" if label else f"Subscription {sid}"


def name_note(kind: str, *, code: Any = None, status: Any = None) -> str:
    """Presentation only: a name lookup is not evidence of a failed security check."""
    if code == "InvalidAuthenticationTokenTenant":
        http = f" (HTTP {status})" if status in (401, 403) else ""
        return f"The subscription read was rejected for this sign-in tenant{http}."
    if code in {"CONFLICT", "TYPE_CONFLICT"}:
        return "Conflicting names or types were recorded for this ID."
    if code == "SKIPPED":
        return "Directory lookup was skipped."
    if code == "PARTIAL":
        return "The name lookup was incomplete."
    if status == 401:
        return "The name lookup was not authenticated (HTTP 401)."
    if code == "DENIED" or status == 403:
        return "The name could not be read with this sign-in."
    if code in {"UNREADABLE", "UNAVAILABLE"}:
        return "The display name could not be read."
    if code == "INVALID_RESPONSE":
        return "The name lookup did not verify this ID."
    if code == "NOT_FOUND":
        return "The object was not found in the signed-in tenant."
    if kind == "Application":
        return "This is a client ID, not a directory object ID."
    return f"No {kind.lower()} display name was recorded in this scan."


def reference_note(
    shown: dict, metadata: dict, *, code: Any = None, status: Any = None, principals: dict | None = None,
) -> str:
    if shown.get("name") or not shown.get("id") or shown["type"] == "Azure root scope":
        return ""
    if shown["type"] == "Tenant":
        # An unrelated failure at tenant scope does not explain a missing directory name.
        state = "INVALID_RESPONSE"
        if str(metadata.get("tenant_id") or "").lower() == shown["id"].lower():
            state = metadata.get("tenant_name_state")
            if display_name(metadata.get("tenant_name"), shown["id"]):
                state = "CONFLICT"
        return name_note("Tenant", code=state)
    if shown["type"] == "Subscription" and code == "InvalidAuthenticationTokenTenant":
        return name_note("Subscription", code=code, status=status)
    if shown["type"] == "Subscriptions":
        return "Not every subscription ID has a verified display name in this scan."
    if shown.get("id_label") == "Object ID" and directory_id(shown["id"]) in (principals or {}):
        return name_note(shown["type"], code="CONFLICT")
    return name_note(shown["type"])


def scope_names(snapshot: dict[str, Any]) -> dict[str, str]:
    """Keep names keyed by typed ARM paths: a tenant and root group can share a GUID."""
    metadata = snapshot.get("metadata") or {}
    tenant = str(metadata.get("tenant_id") or "").lower()
    candidates: dict[str, set[str]] = {}

    def record(path: str, name: Any) -> None:
        text = display_name(name, path.rsplit("/", 1)[-1])
        if text:
            candidates.setdefault(path.lower(), set()).add(text)

    def in_tenant(row: dict) -> bool:
        return not outside_tenant(row, tenant)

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
            if isinstance(parent, dict) and parent.get("name") and "/" not in str(parent["name"]) and in_tenant(parent):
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
            if isinstance(payload, dict) and in_tenant(payload) and definition_kind(path) and _same_definition(path, payload.get("id")):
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
    if not name and full_path:
        name = display_name(identifier, path) if path.startswith("/") else ""
    return {
        "type": kind,
        "id": path if full_path else identifier,
        **({"name": name} if name else {}),
    }


def report_scope_names(payload: dict[str, Any], *, conflicts: set[str] | None = None) -> dict[str, str]:
    """Typed-path names saved with a report, then names its own records pair with that exact path.

    Names saved at scan time always win. Older reports kept role and policy definition names only beside their
    assignments and policy traces, and some subscription and inventory names only in those rows: those fill a
    path with no saved name, from the scan's tenant only. A path they name two different ways has no name.
    """
    metadata = payload.get("metadata") or {}
    tenant = directory_id(metadata.get("tenant_id"))
    tenant_key = str(metadata.get("tenant_id") or "").strip().lower()
    tenant_path = f"/tenants/{tenant_key}"
    saved_names: dict[str, set[str]] = {}
    for path, name in (metadata.get("scope_names") or {}).items():
        key = str(path or "").strip().rstrip("/").lower()
        if not key.startswith("/") or (key.startswith("/tenants/") and key != tenant_path):
            continue
        text = display_name(name, key.rsplit("/", 1)[-1])
        if key and text:
            saved_names.setdefault(key, set()).add(text)
    tenant_name = display_name(metadata.get("tenant_name"), tenant_key)
    if tenant_key and "/" not in tenant_key and tenant_name:
        saved_names.setdefault(tenant_path, set()).add(tenant_name)
    saved = {path: next(iter(values)) for path, values in saved_names.items() if len(values) == 1}
    candidates: dict[str, set[str]] = {}

    def add(path: Any, name: Any, *, kinds: tuple[str, ...] = ()) -> None:
        key = str(path or "").strip().rstrip("/").lower()
        text = display_name(name, key.rsplit("/", 1)[-1])
        if not key or key in saved_names or not text or (
            kinds and definition_kind(key) not in kinds
        ):
            return
        candidates.setdefault(key, set()).add(text)

    subscriptions = set()
    for sub in payload.get("subscriptions") or []:
        sid = str(sub.get("subscriptionId") or "").strip().lower() if isinstance(sub, dict) else ""
        if sid and _GUID.match(sid) and tenant and not outside_tenant(sub, tenant):
            subscriptions.add(sid)
            add(f"/subscriptions/{sid}", sub.get("displayName"))
            for parent in sub.get("managementGroupAncestorsChain") or []:
                if isinstance(parent, dict) and not outside_tenant(parent, tenant):
                    group = str(parent.get("name") or "").strip()
                    if group and "/" not in group:
                        add(f"/providers/microsoft.management/managementgroups/{group}", parent.get("displayName"))
    for row in payload.get("inventory") or []:
        path = str(row.get("id") or "").strip().rstrip("/").lower() if isinstance(row, dict) else ""
        parts = path.split("/")
        if len(parts) >= 9 and parts[:2] == ["", "subscriptions"] and parts[2] in subscriptions and not outside_tenant(row, tenant):
            add(path, row.get("name"))
    for review in payload.get("access_reviews") or []:
        if not isinstance(review, dict) or outside_tenant(review, tenant):
            continue
        for assignment in review.get("assignments") or []:
            if (isinstance(assignment, dict) and not outside_tenant(assignment, tenant)
                    and assignment.get("role_definition_state", "READABLE") == "READABLE"):
                add(assignment.get("role_definition_id"), assignment.get("role_name"), kinds=("Role definition",))
    for decision in payload.get("policy_decisions") or []:
        if not isinstance(decision, dict) or outside_tenant(decision, tenant):
            continue
        for trace in decision.get("traces") or []:
            if isinstance(trace, dict) and not outside_tenant(trace, tenant):
                add(trace.get("definition_id"), trace.get("definition_display_name"),
                    kinds=("Policy definition", "Policy set definition"))
    if conflicts is not None:
        for index in (saved_names, candidates):
            conflicts.update(path for path, values in index.items() if len(values) > 1)
    found = {path: next(iter(names)) for path, names in candidates.items() if len(names) == 1}
    return dict(sorted({**found, **saved}.items()))


def directory_names(snapshot: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Retain typed Graph names for recorded reads, including objects with no access review."""
    tenant = directory_id((snapshot.get("metadata") or {}).get("tenant_id"))
    if not tenant:
        return {}
    graph = snapshot.get("graph") or {}
    objects = graph.get("objects") or {}
    lookups = graph.get("object_lookups") or {}
    result = {}
    for source in snapshot.get("sources") or []:
        key = directory_id(source.get("scope"))
        if not key or key in result or not is_microsoft_graph(source.get("component")) or outside_tenant(source, tenant):
            continue
        obj = objects.get(key) or {}
        lookup = lookups.get(key) or {}
        if (lookup.get("state") != "RESOLVED" or directory_id(obj.get("id")) != key
                or outside_tenant(obj, tenant) or outside_tenant(lookup, tenant)):
            continue
        kind = canonical_principal_type(obj.get("principalType"))
        family = principal_family(kind)
        name = display_name(obj.get("displayName"), key)
        read_family, mismatch = graph_object_family(source.get("component"), key, [source.get("url")])
        if (name and not mismatch and family and family == read_family
                and family == principal_family(lookup.get("principal_type"))):
            result[key] = {"tenant_id": tenant, "principal_id": key, "principal_type": kind, "principal_name": name}
    return result


def report_principals(payload: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Directory objects a report names, by object ID: one name and one type family, or no name at all.

    Names come only from the report's resolved principal records (typed directory reads, owner relationships,
    access reviews and finding evidence) in the scan's tenant. Different names, or
    different type families, for one object ID are a contradiction, so that object keeps only its ID.
    """
    tenant = (payload.get("metadata") or {}).get("tenant_id")
    seen: dict[str, dict[str, set[str]]] = {}

    def add(row: dict) -> None:
        key = directory_id(row.get("principal_id"))
        if not key or row.get("name_resolution") not in (None, "resolved") or outside_tenant(row, tenant):
            return
        entry = seen.setdefault(key, {"names": set(), "families": set()})
        name = display_name(row.get("principal_name") or row.get("principal_label"), key)
        if name:
            entry["names"].add(name)
        family = principal_family(row.get("principal_type") or row.get("principal_type_label"))
        if family:
            entry["families"].add(family)

    for key, row in ((payload.get("metadata") or {}).get("directory_names") or {}).items():
        if (isinstance(row, dict) and directory_id(key) and directory_id(key) == directory_id(row.get("principal_id"))
                and directory_id(row.get("tenant_id")) and principal_family(row.get("principal_type"))):
            add(row)

    def add_with_owners(review: dict) -> None:
        if outside_tenant(review, tenant):
            return
        add(review)
        for kind, record in (review.get("owner_lookups") or {}).items():
            if (not isinstance(record, dict) or not directory_id(tenant)
                    or directory_id(record.get("tenant_id")) != directory_id(tenant)
                    or record.get("state") not in {"COMPLETE", "PARTIAL"}):
                continue
            family = principal_family(review.get("principal_type"))
            expected = directory_id(review.get("principal_id"))
            if (kind == "application" and family == "serviceprincipal"
                    and directory_id(review.get("application_home_tenant_id")) == directory_id(tenant)):
                expected = directory_id(review.get("application_client_id"))
            elif (kind, family) not in {("group", "group"), ("service_principal", "serviceprincipal")}:
                continue
            if not expected or directory_id(record.get("subject_id")) != expected:
                continue
            for owner in record.get("owners") or []:
                if (isinstance(owner, dict) and not outside_tenant(owner, tenant)
                        and principal_family(owner.get("type")) and owner.get("display_name")):
                    add({"principal_id": owner.get("id"), "principal_type": owner["type"],
                         "principal_name": owner["display_name"]})

    for review in payload.get("access_reviews") or []:
        if isinstance(review, dict):
            add_with_owners(review)
    for finding in payload.get("findings") or []:
        for evidence in (finding.get("evidence") or []) if isinstance(finding, dict) else []:
            data = evidence.get("data") if isinstance(evidence, dict) else None
            if isinstance(data, dict) and ("principal_name" in data or data.get("owner_lookups")):
                add_with_owners(data)
    result: dict[str, dict[str, str]] = {}
    for key, entry in sorted(seen.items()):
        if not entry["names"] and len(entry["families"]) < 2:
            continue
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
    family = principal_family(principal_type)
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
                    "hosted application",
                    "managed identity resource links",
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
