from __future__ import annotations

import re
from typing import Any, Iterable


_GUID = re.compile(
    (
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
        r"[0-9a-f]{4}-[0-9a-f]{12}$"
    ),
    flags=re.IGNORECASE,
)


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
    return {path: next(iter(names)) for path, names in sorted(candidates.items()) if len(names) == 1}


def describe_scope(scope: Any, names: dict[str, str]) -> dict[str, str]:
    path = str(scope or "").strip().rstrip("/")
    key = path.lower()
    parts = key.split("/")
    identifier = path.rsplit("/", 1)[-1]
    if key.startswith("/providers/microsoft.management/managementgroups/") and len(parts) == 5:
        kind = "Management group"
    elif key.startswith("/subscriptions/") and len(parts) == 3:
        kind = "Subscription"
    elif key.startswith("/tenants/") and len(parts) == 3:
        kind = "Tenant"
    elif scope == "/":
        return {"type": "Azure root scope", "id": "/"}
    elif len(parts) == 5 and parts[3] == "resourcegroups":
        kind = "Resource group"
    else:
        kind = "Resource"
    name = names.get(key)
    if not name and kind in {"Resource", "Resource group"} and not _GUID.fullmatch(identifier):
        name = identifier
    return {
        "type": kind,
        "id": path if kind in {"Resource", "Resource group"} else identifier,
        **({"name": name} if name else {}),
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
