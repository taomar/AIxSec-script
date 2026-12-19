from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

# Resource-specific service host suffixes per AI resource type. A regional or
# shared host (for example <region>.api.cognitive.microsoft.com) never matches.
_SERVICE_HOST_SUFFIXES: dict[str, tuple[str, ...]] = {
    "microsoft.cognitiveservices/accounts": (
        ".openai.azure.com",
        ".openai.azure.us",
        ".openai.azure.cn",
        ".cognitiveservices.azure.com",
        ".cognitiveservices.azure.us",
        ".cognitiveservices.azure.cn",
        ".services.ai.azure.com",
        ".services.ai.azure.us",
        ".services.ai.azure.cn",
    ),
    "microsoft.search/searchservices": (
        ".search.windows.net",
        ".search.azure.us",
        ".search.azure.cn",
    ),
}
# Management properties that Azure documents as service endpoint URLs for these types.
_ENDPOINT_PROPERTIES = ("endpoint", "endpointUrl", "endpoints")


def safe_https_host(value: Any) -> str | None:
    """Hostname of an HTTPS URL without credentials; path, query and fragment are dropped."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None
    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    return parsed.hostname.rstrip(".").lower()


def resource_specific_ai_endpoint_host(resource_type: str, host: str) -> bool:
    lowered = host.lower().rstrip(".")
    return any(
        lowered.endswith(suffix)
        and len(lowered) > len(suffix)
        and lowered[: -len(suffix)].rstrip(".")
        for suffix in _SERVICE_HOST_SUFFIXES.get(resource_type.lower(), ())
    )


def endpoint_property_values(properties: Any) -> list[Any]:
    """Raw endpoint URL values Azure supplied in the resource's management properties."""
    if not isinstance(properties, dict):
        return []
    values: list[Any] = [properties.get("endpoint"), properties.get("endpointUrl")]
    endpoints = properties.get("endpoints")
    if isinstance(endpoints, dict):
        values.extend(endpoints.values())
    resolved = []
    for value in values:
        if isinstance(value, dict):
            value = value.get("endpoint") or value.get("url")
        if value:
            resolved.append(value)
    return resolved


def ai_service_endpoint_hosts(resource: dict[str, Any]) -> list[str]:
    """Resource-specific HTTPS service hostnames Azure supplied for one AI resource."""
    resource_type = str(resource.get("type") or "").lower()
    hosts = []
    for value in endpoint_property_values(resource.get("properties")):
        host = safe_https_host(value)
        if host and resource_specific_ai_endpoint_host(resource_type, host) and host not in hosts:
            hosts.append(host)
    return sorted(hosts)


def service_endpoint_claims(resources: list[dict[str, Any]]) -> dict[str, set[str]]:
    """Host -> resource IDs that supplied it, so a host claimed twice is never attributed to one."""
    claims: dict[str, set[str]] = {}
    for resource in resources:
        for host in ai_service_endpoint_hosts(resource):
            claims.setdefault(host, set()).add(str(resource.get("id") or "").lower())
    return claims


def service_endpoint_evidence(
    resource: dict[str, Any],
    claims: dict[str, set[str]],
) -> dict[str, Any]:
    """Which service hostname(s) the saved management properties establish for this resource.

    Only values Azure supplied are used; a hostname is never constructed from
    the resource name. A hostname identifies the service; it is not evidence
    of reachability or exposure.
    """
    resource_type = str(resource.get("type") or "").lower()
    resource_id = str(resource.get("id") or "").lower()
    properties = resource.get("properties")
    endpoint_evidence = resource.get("serviceEndpointEvidence")
    source = (
        endpoint_evidence.get("source")
        if isinstance(endpoint_evidence, dict) and endpoint_evidence.get("source")
        else "Azure Resource Graph"
    )
    if resource_type not in _SERVICE_HOST_SUFFIXES:
        return {
            "service_endpoint_state": "NOT_SUPPORTED",
            "service_endpoint_hosts": [],
            "service_endpoint_reason": (
                "This resource type publishes regional or feature-specific URLs, not one "
                "resource-specific service hostname, in the management properties AIxSec reads."
            ),
        }
    if not isinstance(properties, dict):
        return {
            "service_endpoint_state": "PROPERTIES_UNAVAILABLE",
            "service_endpoint_hosts": [],
            "service_endpoint_reason": "The resource's management properties were not available.",
        }
    if isinstance(endpoint_evidence, dict) and endpoint_evidence.get("state") in {"DENIED", "UNAVAILABLE", "PARTIAL"}:
        unread = {
            "service_endpoint_state": "NOT_READ",
            "service_endpoint_hosts": [],
            "service_endpoint_source": source,
            "service_endpoint_reason": (
                "The exact resource read that supplies the service endpoint did not complete."
            ),
        }
    else:
        unread = None
    values = endpoint_property_values(properties)
    hosts = ai_service_endpoint_hosts(resource)
    unique = [host for host in hosts if claims.get(host, {resource_id}) == {resource_id}]
    if unique:
        result = {
            "service_endpoint_state": "OBSERVED",
            "service_endpoint_hosts": unique,
            "service_endpoint_source": source,
        }
        if len(unique) < len(hosts):
            result["service_endpoint_reason"] = (
                "Another scanned resource reported the same hostname, so it is not attributed here."
            )
        return result
    if unread:
        return unread
    if hosts:
        return {
            "service_endpoint_state": "SHARED",
            "service_endpoint_hosts": [],
            "service_endpoint_source": source,
            "service_endpoint_reason": (
                "Another scanned resource reported the same hostname, so it is not attributed to this resource."
            ),
        }
    if any(safe_https_host(value) for value in values):
        return {
            "service_endpoint_state": "NOT_RESOURCE_SPECIFIC",
            "service_endpoint_hosts": [],
            "service_endpoint_source": source,
            "service_endpoint_reason": (
                "Azure supplied only a regional or shared endpoint, which does not identify this resource."
            ),
        }
    if values:
        return {
            "service_endpoint_state": "UNTRUSTED",
            "service_endpoint_hosts": [],
            "service_endpoint_source": source,
            "service_endpoint_reason": "The supplied endpoint value is not a valid HTTPS service URL.",
        }
    if isinstance(endpoint_evidence, dict) and endpoint_evidence.get("state") == "COMPLETE":
        return {
            "service_endpoint_state": "NOT_SUPPLIED",
            "service_endpoint_hosts": [],
            "service_endpoint_source": source,
            "service_endpoint_reason": "Azure's exact resource read returned no service endpoint.",
        }
    return {
        "service_endpoint_state": "NOT_RETAINED",
        "service_endpoint_hosts": [],
        "service_endpoint_source": source,
        "service_endpoint_reason": (
            "Not in this scan's inventory row, and not read from the exact resource. "
            "A rescan with the current AIxSec version reads it."
        ),
    }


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
