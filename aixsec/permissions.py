from __future__ import annotations

from datetime import datetime, timezone
from fnmatch import fnmatchcase
from typing import Any, Iterable


def parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def pim_instance_is_current(item: dict[str, Any], snapshot: dict[str, Any]) -> bool:
    properties = item.get("properties") or {}
    status = str(properties.get("status") or "").lower()
    if status and status not in {"accepted", "granted", "provisioned", "schedulecreated"}:
        return False
    now = parse_datetime(snapshot.get("metadata", {}).get("generated_at")) or datetime.now(timezone.utc)
    start = parse_datetime(properties.get("startDateTime"))
    end = parse_datetime(
        properties.get("endDateTime")
        or (properties.get("scheduleInfo") or {}).get("expiration", {}).get("endDateTime")
    )
    return not (start is not None and start > now or end is not None and end < now)


def identity_access_records(snapshot: dict[str, Any]) -> Iterable[dict[str, Any]]:
    """Identity targets only: current eligibility is not evidence of an active grant."""
    yield from snapshot.get("role_assignments") or []
    pim = snapshot.get("pim") or {}
    for bucket in ("eligibility_instances", "assignment_instances"):
        for item in pim.get(bucket) or []:
            if pim_instance_is_current(item, snapshot):
                yield item


PRIVILEGED_ROLE_NAMES = {
    "owner",
    "contributor",
    "user access administrator",
    "role based access control administrator",
}

PRIVILEGED_MANAGEMENT_ACTIONS = (
    "microsoft.authorization/roleassignments/write",
    "microsoft.authorization/roledefinitions/write",
    "microsoft.authorization/policyassignments/write",
)

AI_DATA_PREFIXES = (
    "microsoft.cognitiveservices/",
    "microsoft.machinelearningservices/",
    "microsoft.search/",
)

SERVICE_KEY_MANAGEMENT_ACTIONS = (
    "microsoft.cognitiveservices/accounts/listkeys/action",
    "microsoft.cognitiveservices/accounts/regeneratekey/action",
    "microsoft.search/searchservices/listadminkeys/action",
    "microsoft.search/searchservices/regenerateadminkey/action",
    "microsoft.search/searchservices/listquerykeys/action",
    "microsoft.search/searchservices/createquerykey/action",
)

PIM_ACTIVATION_RULE_TYPES = {
    "approval_enduser_assignment": (
        "rolemanagementpolicyapprovalrule"
    ),
    "enablement_enduser_assignment": (
        "rolemanagementpolicyenablementrule"
    ),
    "expiration_enduser_assignment": (
        "rolemanagementpolicyexpirationrule"
    ),
}


def pim_activation_rule_kind(
    rule: dict[str, Any],
) -> str | None:
    rule_id = str(rule.get("id") or "").strip().lower()
    rule_type = (
        str(rule.get("ruleType") or "").strip().lower()
    )
    if PIM_ACTIVATION_RULE_TYPES.get(rule_id) != rule_type:
        return None
    return rule_id.split("_", 1)[0]


def _valid_permissions(value: Any) -> list[dict[str, Any]] | None:
    if not isinstance(value, list):
        return None
    for permission in value:
        if not isinstance(permission, dict):
            return None
        for key in (
            "actions",
            "notActions",
            "dataActions",
            "notDataActions",
        ):
            items = permission.get(key, [])
            if not isinstance(items, list) or any(
                not isinstance(item, str) or not item.strip()
                for item in items
            ):
                return None
    return value


def _effective_declared_patterns(
    allowed_patterns: Iterable[str],
    denied_patterns: Iterable[str],
) -> list[str]:
    denied = [str(item).lower() for item in denied_patterns]
    return sorted(
        {
            str(pattern).lower()
            for pattern in allowed_patterns
            if not any(
                fnmatchcase(str(pattern).lower(), excluded)
                for excluded in denied
            )
        }
    )


def permission_allows(
    candidate: str,
    allowed_patterns: Iterable[str],
    denied_patterns: Iterable[str],
) -> bool:
    normalized = candidate.lower()
    allowed = any(
        fnmatchcase(normalized, str(pattern).lower())
        for pattern in allowed_patterns
    )
    denied = any(
        fnmatchcase(normalized, str(pattern).lower())
        for pattern in denied_patterns
    )
    return allowed and not denied


def allowed_role_actions(
    definition: dict[str, Any],
    candidates: Iterable[str],
    *,
    plane: str,
) -> list[str]:
    properties = definition.get("properties", {}) or {}
    matches: set[str] = set()
    permissions = _valid_permissions(
        properties.get("permissions")
    )
    if permissions is None:
        return []
    for permission in permissions:
        if plane == "data":
            allowed = permission.get("dataActions", []) or []
            denied = permission.get("notDataActions", []) or []
        else:
            allowed = permission.get("actions", []) or []
            denied = permission.get("notActions", []) or []
        for candidate in candidates:
            if permission_allows(candidate, allowed, denied):
                matches.add(candidate.lower())
    return sorted(matches)


def declares_resource_data_access(definition: dict[str, Any], resource_type: str) -> bool:
    """Intersect each data grant with this resource type before applying that block's exclusions."""
    prefix = resource_type.lower() + "/"
    permissions = _valid_permissions((definition.get("properties") or {}).get("permissions"))
    for permission in permissions or []:
        allowed = permission.get("dataActions") or []
        denied = permission.get("notDataActions") or []
        if permission_allows(prefix + "*", allowed, denied):
            return True
        if any(action.startswith(prefix) for action in _effective_declared_patterns(allowed, denied)):
            return True
    return False


def role_definition_decision(
    definition: dict[str, Any],
) -> dict[str, Any]:
    properties = definition.get("properties", {}) or {}
    name = str(properties.get("roleName", ""))
    lowered_name = name.lower()
    permissions = _valid_permissions(
        properties.get("permissions")
    )
    readable = permissions is not None
    sensitive_writes = allowed_role_actions(
        definition,
        PRIVILEGED_MANAGEMENT_ACTIONS,
        plane="management",
    )
    data_patterns = sorted(
        {
            str(action).lower()
            for permission in permissions or []
            for action in _effective_declared_patterns(
                permission.get("dataActions", []) or [],
                permission.get("notDataActions", []) or [],
            )
        }
    )
    ai_data_actions = [
        action
        for action in data_patterns
        if action == "*"
        or action.startswith(AI_DATA_PREFIXES)
    ]
    if not readable:
        privileged: bool | None = None
        reason = "the role definition was not readable"
    elif lowered_name in PRIVILEGED_ROLE_NAMES:
        privileged: bool | None = True
        reason = f"the built-in role name is {name}"
    elif sensitive_writes:
        privileged = True
        reason = (
            "its effective management actions include "
            + ", ".join(sensitive_writes)
        )
    else:
        privileged = False
        reason = "no recognized privileged management action remained after exclusions"
    return {
        "name": name,
        "definition_readable": readable,
        "privileged": privileged,
        "reason": reason,
        "sensitive_management_actions": sensitive_writes,
        "ai_data_role": bool(ai_data_actions),
        "ai_data_actions": ai_data_actions,
    }


def role_permission_impacts(
    definition: dict[str, Any],
) -> list[str]:
    properties = definition.get("properties", {}) or {}
    impacts: set[str] = set()
    permissions = _valid_permissions(
        properties.get("permissions")
    )
    if permissions is None:
        return ["Role definition unreadable"]
    for permission in permissions:
        actions = {
            str(item).lower()
            for item in permission.get("actions", []) or []
        }
        data_actions = {
            str(item).lower()
            for item in permission.get("dataActions", []) or []
        }
        if "*" in actions:
            impacts.add("Wildcard management actions")
        if any(
            permission_allows(
                candidate,
                actions,
                permission.get("notActions", []) or [],
            )
            for candidate in PRIVILEGED_MANAGEMENT_ACTIONS[:2]
        ):
            impacts.add("Can grant or define Azure roles")
        if allowed_role_actions(
            {"properties": {"permissions": [permission]}},
            SERVICE_KEY_MANAGEMENT_ACTIONS,
            plane="management",
        ):
            impacts.add("May read or rotate service keys")
        effective_data_actions = _effective_declared_patterns(
            data_actions,
            permission.get("notDataActions", []) or [],
        )
        if any(
            item == "*" or item.startswith(AI_DATA_PREFIXES)
            for item in effective_data_actions
        ):
            impacts.add("Azure AI/Search/ML data actions")
        if any(
            item == "*" or item.startswith("microsoft.keyvault/")
            for item in effective_data_actions
        ):
            impacts.add("Key Vault data actions")
    return sorted(impacts)
