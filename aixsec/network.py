from __future__ import annotations

from typing import Any


def resource_network_posture(
    resource: dict[str, Any],
) -> dict[str, Any]:
    resource_type = str(resource.get("type", "")).lower()
    properties = resource.get("properties", {}) or {}
    public = properties.get("publicNetworkAccess")
    network_acls = properties.get("networkAcls") or {}
    default_action = network_acls.get("defaultAction")
    search_ip_rules = (properties.get("networkRuleSet") or {}).get(
        "ipRules"
    )
    ml_ip_rules = network_acls.get("ipRules")
    ml_ip_allowlist = properties.get("ipAllowlist")

    if str(public).lower() == "disabled":
        posture = "public-disabled"
    elif resource_type == "microsoft.search/searchservices":
        if str(public).lower() != "enabled":
            posture = "unresolved"
        elif isinstance(search_ip_rules, list):
            posture = (
                "selected-networks"
                if search_ip_rules
                else "unrestricted-public"
            )
        else:
            posture = "unresolved"
    elif (
        resource_type
        == "microsoft.machinelearningservices/workspaces"
    ):
        if str(public).lower() != "enabled":
            posture = "unresolved"
        elif str(default_action).lower() == "deny" or (
            isinstance(ml_ip_rules, list) and bool(ml_ip_rules)
        ) or (
            isinstance(ml_ip_allowlist, list)
            and bool(ml_ip_allowlist)
        ):
            posture = "selected-networks"
        elif str(default_action).lower() == "allow":
            posture = "unrestricted-public"
        else:
            posture = "unresolved"
    elif str(public).lower() == "enabled":
        if str(default_action).lower() == "deny":
            posture = "selected-networks"
        elif str(default_action).lower() == "allow":
            posture = "unrestricted-public"
        else:
            posture = "unresolved"
    else:
        posture = "unresolved"

    return {
        "posture": posture,
        "public_network_access": public,
        "network_acl_default_action": default_action,
        "search_ip_rule_count": (
            len(search_ip_rules)
            if isinstance(search_ip_rules, list)
            else None
        ),
        "ml_ip_rule_count": (
            len(ml_ip_rules)
            if isinstance(ml_ip_rules, list)
            else None
        ),
        "ml_ip_allowlist_count": (
            len(ml_ip_allowlist)
            if isinstance(ml_ip_allowlist, list)
            else None
        ),
    }
