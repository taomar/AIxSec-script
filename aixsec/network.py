from __future__ import annotations

from typing import Any


def resource_network_posture(
    resource: dict[str, Any],
) -> dict[str, Any]:
    resource_type = str(resource.get("type", "")).lower()
    properties_value = resource.get("properties")
    properties = (
        properties_value
        if isinstance(properties_value, dict)
        else {}
    )
    evidence_value = resource.get(
        "networkConfigurationEvidence"
    )
    evidence = (
        evidence_value
        if isinstance(evidence_value, dict)
        else {}
    )
    evidence_state = str(
        evidence.get("state") or "PROJECTED"
    ).upper()
    public = properties.get("publicNetworkAccess")
    network_acls_value = properties.get("networkAcls")
    network_acls = (
        network_acls_value
        if isinstance(network_acls_value, dict)
        else {}
    )
    default_action = network_acls.get("defaultAction")
    search_rules_value = properties.get("networkRuleSet")
    search_rules = (
        search_rules_value
        if isinstance(search_rules_value, dict)
        else {}
    )
    search_ip_rules = search_rules.get("ipRules")
    ml_ip_rules = network_acls.get("ipRules")
    ml_ip_allowlist = properties.get("ipAllowlist")
    exact_complete = evidence_state == "COMPLETE"

    if not isinstance(properties_value, dict):
        posture = "malformed"
    elif evidence_state == "CONFLICTING":
        posture = "contradictory"
    elif evidence_state == "MALFORMED":
        posture = "malformed"
    elif str(public).lower() == "disabled":
        posture = "public-disabled"
    elif resource_type == "microsoft.search/searchservices":
        if str(public).lower() != "enabled":
            posture = "unresolved"
        elif search_rules_value is None:
            posture = (
                "unrestricted-public"
                if exact_complete
                else "public-enabled-firewall-unresolved"
            )
        elif not isinstance(search_rules_value, dict):
            posture = "malformed"
        elif isinstance(search_ip_rules, list):
            posture = (
                "selected-networks"
                if search_ip_rules
                else "unrestricted-public"
            )
        elif search_ip_rules is None and exact_complete:
            posture = "unrestricted-public"
        elif exact_complete:
            posture = "malformed"
        else:
            posture = "public-enabled-firewall-unresolved"
    elif (
        resource_type
        == "microsoft.machinelearningservices/workspaces"
    ):
        if str(public).lower() != "enabled":
            posture = "unresolved"
        elif network_acls_value is None:
            posture = (
                "unrestricted-public"
                if exact_complete
                else "public-enabled-firewall-unresolved"
            )
        elif not isinstance(network_acls_value, dict):
            posture = "malformed"
        elif str(default_action).lower() == "deny":
            posture = "selected-networks"
        elif str(default_action).lower() == "allow":
            posture = "unrestricted-public"
        elif exact_complete:
            posture = "malformed"
        else:
            posture = "public-enabled-firewall-unresolved"
    elif str(public).lower() == "enabled":
        if network_acls_value is None:
            posture = (
                "unrestricted-public"
                if exact_complete
                else "public-enabled-firewall-unresolved"
            )
        elif not isinstance(network_acls_value, dict):
            posture = "malformed"
        elif str(default_action).lower() == "deny":
            posture = "selected-networks"
        elif str(default_action).lower() == "allow":
            posture = "unrestricted-public"
        elif exact_complete:
            posture = "malformed"
        else:
            posture = "public-enabled-firewall-unresolved"
    else:
        posture = "unresolved"

    return {
        "posture": posture,
        "evidence_state": evidence_state,
        "evidence_source": evidence.get("source")
        or "Azure Resource Graph",
        "authentication_evidence_state": (
            evidence.get("authentication_evidence_state")
            or "PROJECTED"
        ),
        "authentication_conflicting_fields": (
            evidence.get("authentication_conflicting_fields")
            or []
        ),
        "properties_well_formed": isinstance(
            properties_value,
            dict,
        ),
        "service_firewall_contract": (
            "search-ip-rules"
            if resource_type
            == "microsoft.search/searchservices"
            else "network-acls"
        ),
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
