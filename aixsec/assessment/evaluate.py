from __future__ import annotations

import hashlib
import json
import math
import re
from fnmatch import fnmatchcase
from datetime import datetime, timezone
from typing import Any, Iterable

from ..collection.azure import (
    AI_GATEWAY_TYPES,
    AI_PRIMARY_TYPES,
    MONITORED_SECURITY_TABLES,
)
from .access import build_access_events
from .guidance import least_privilege_read
from .models import (
    ControlStatus,
    CoverageGap,
    Evidence,
    EvidenceKind,
    Finding,
    ScanReport,
    Severity,
    SourceRecord,
    utc_now,
)
from .policy import build_policy_decisions

DIAGNOSTIC_CATEGORY_TABLES = {
    "developerportalauditlogs": "apimdevportalauditdiagnosticlog",
    "gatewayllmlogs": "apimanagementgatewayllmlog",
    "gatewaylogs": "apimanagementgatewaylogs",
    "gatewaymcplogs": "apimanagementgatewaymcplog",
    "websocketconnectionlogs": "apimanagementwebsocketconnectionlogs",
    "amlonlineendpointconsolelog": "amlonlineendpointconsolelog",
    "amlonlineendpointeventlog": "amlonlineendpointeventlog",
    "amlonlineendpointtrafficlog": "amlonlineendpointtrafficlog",
}

REFERENCES = [
    {
        "title": "Azure Resource Graph paging",
        "url": "https://learn.microsoft.com/azure/governance/resource-graph/concepts/paging-results",
    },
    {
        "title": "Azure RBAC role assignments REST API",
        "url": "https://learn.microsoft.com/rest/api/authorization/role-assignments/list-for-scope",
    },
    {
        "title": "Azure resource PIM schedule instances",
        "url": "https://learn.microsoft.com/rest/api/authorization/role-eligibility-schedule-instances/list-for-scope",
    },
    {
        "title": "Microsoft Graph Conditional Access policies",
        "url": "https://learn.microsoft.com/graph/api/conditionalaccessroot-list-policies",
    },
    {
        "title": "Microsoft Graph sign-ins",
        "url": "https://learn.microsoft.com/graph/api/signin-list",
    },
    {
        "title": "Microsoft Graph risky users",
        "url": "https://learn.microsoft.com/graph/api/riskyuser-list",
    },
    {
        "title": "Azure Policy assignments",
        "url": "https://learn.microsoft.com/rest/api/policy/policy-assignments/list",
    },
    {
        "title": "Cost Management budgets",
        "url": "https://learn.microsoft.com/rest/api/cost-management/budgets/list",
    },
    {
        "title": "Cost Management scheduled actions",
        "url": "https://learn.microsoft.com/rest/api/cost-management/scheduled-actions/list-by-scope",
    },
    {
        "title": "Azure Monitor diagnostic settings",
        "url": "https://learn.microsoft.com/rest/api/monitor/diagnostic-settings/list",
    },
    {
        "title": "Defender for Cloud assessments",
        "url": "https://learn.microsoft.com/rest/api/defenderforcloud/assessments/list",
    },
    {
        "title": "Azure AI Services deployments",
        "url": "https://learn.microsoft.com/rest/api/aiservices/accountmanagement/deployments/list",
    },
    {
        "title": "Azure AI Search management REST API",
        "url": "https://learn.microsoft.com/azure/search/search-manage-rest",
    },
    {
        "title": "Disable local authentication for Azure AI services",
        "url": "https://learn.microsoft.com/azure/ai-services/disable-local-auth",
    },
    {
        "title": "Defender for Cloud AI security posture",
        "url": "https://learn.microsoft.com/azure/defender-for-cloud/ai-security-posture",
    },
    {
        "title": "Microsoft Sentinel analytics rule health",
        "url": "https://learn.microsoft.com/azure/sentinel/monitor-analytics-rule-integrity",
    },
    {
        "title": "Microsoft Sentinel data connector health",
        "url": "https://learn.microsoft.com/azure/sentinel/monitor-data-connector-health",
    },
    {
        "title": "Handle ingestion delay in Microsoft Sentinel",
        "url": "https://learn.microsoft.com/azure/sentinel/ingestion-delay",
    },
    {
        "title": "Azure AI Services built-in policies",
        "url": "https://learn.microsoft.com/azure/ai-services/policy-reference",
    },
    {
        "title": "Secure an AI platform",
        "url": "https://learn.microsoft.com/azure/cloud-adoption-framework/ai/platform/security",
    },
    {
        "title": "Azure Key Vault security",
        "url": "https://learn.microsoft.com/azure/key-vault/general/security-features",
    },
    {
        "title": "Defender for Cloud AI threat protection",
        "url": "https://learn.microsoft.com/azure/defender-for-cloud/ai-threat-protection",
    },
]

APIM_NETWORK_REFERENCE = (
    "https://learn.microsoft.com/azure/api-management/virtual-network-concepts"
)
APIM_API_REFERENCE = (
    "https://learn.microsoft.com/rest/api/apimanagement/api/list-by-service"
)


def evaluate_snapshot(snapshot: dict[str, Any]) -> ScanReport:
    metadata = dict(snapshot.get("metadata", {}))
    metadata.setdefault("generated_at", utc_now())
    metadata.setdefault("scan_state", "PARTIAL" if snapshot.get("coverage_gaps") else "COMPLETE")
    inventory = _build_inventory(snapshot)
    budget_assessments = _build_budget_assessments(snapshot)
    access_reviews = _build_access_reviews(snapshot)
    access_events = build_access_events(snapshot)
    policy_decisions = build_policy_decisions(snapshot)

    findings: list[Finding] = []
    findings.extend(_evaluate_scan_coverage(snapshot))
    findings.extend(_evaluate_rbac_and_pim(snapshot))
    findings.extend(_evaluate_identity(snapshot))
    findings.extend(_evaluate_policy_decisions(snapshot, policy_decisions))
    findings.extend(_evaluate_cost(snapshot, budget_assessments))
    findings.extend(_evaluate_network_auth_and_models(snapshot))
    findings.extend(_evaluate_apim_gateways(snapshot))
    findings.extend(_evaluate_monitoring(snapshot))
    findings.extend(_evaluate_sentinel(snapshot))
    findings.extend(_evaluate_defender(snapshot))
    findings.extend(_evaluate_key_and_vault_posture(snapshot))
    findings.extend(_evaluate_correlated_risks(snapshot))
    findings.extend(_manual_security_checklists(snapshot))
    findings.sort(key=_finding_sort_key)
    _attach_inventory_findings(inventory, findings)

    coverage_gaps = [_coverage_gap(item) for item in snapshot.get("coverage_gaps", [])]
    sources = [_source_record(item) for item in snapshot.get("sources", [])]
    landing_zone_alignment = _build_landing_zone_alignment(snapshot, findings)
    coverage_matrix = _build_coverage_matrix(snapshot)
    return ScanReport(
        metadata=metadata,
        subscriptions=list(snapshot.get("subscriptions", []) or []),
        inventory=inventory,
        findings=findings,
        coverage_gaps=coverage_gaps,
        sources=sources,
        budget_assessments=budget_assessments,
        access_reviews=access_reviews,
        access_events=access_events,
        policy_decisions=policy_decisions,
        landing_zone_alignment=landing_zone_alignment,
        coverage_matrix=coverage_matrix,
        references=REFERENCES,
    )


def _evaluate_policy_decisions(
    snapshot: dict[str, Any],
    decisions: list[dict[str, Any]],
) -> list[Finding]:
    findings = []
    for decision in decisions:
        status = ControlStatus(str(decision.get("status", "REVIEW")))
        severity = Severity(str(decision.get("severity", "MEDIUM")))
        traces = decision.get("traces", []) or []
        findings.append(
            Finding(
                finding_id=str(decision["decision_id"]),
                control="AI policy guardrails",
                title=str(decision["title"]),
                status=status,
                severity=severity,
                scope=f"/subscriptions/{decision['subscription_id']}",
                subscription_id=decision.get("subscription_id"),
                recommendation=str(decision.get("action") or "Review the policy decision trace."),
                evidence=[
                    _obs(
                        snapshot,
                        "Assignment, initiative member, effective parameter, effect, exemption, selector, and policy-state evidence was evaluated.",
                        "Microsoft.Authorization policy metadata and PolicyResources",
                        {
                            "decision_state": decision.get("decision_state"),
                            "would_deny": decision.get("would_deny"),
                            "current_posture": decision.get("current_posture"),
                            "traces": traces,
                            "policy_state_evidence": decision.get(
                                "policy_state_evidence"
                            ),
                            "policy_state_complete": decision.get(
                                "policy_state_complete"
                            ),
                        },
                    ),
                    _inf(
                        snapshot,
                        str(decision.get("conclusion")),
                        "AIxSec conservative policy scenario analysis",
                        {"limits": decision.get("limits", [])},
                    ),
                ],
                references=list(decision.get("references", [])),
                tags=[
                    "policy",
                    "guardrail",
                    str(decision.get("category", "scenario")),
                    str(decision.get("decision_state", "")).lower(),
                ],
            )
        )
    return findings


def _build_inventory(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    resources = snapshot.get("resources", []) or []
    dependencies = snapshot.get("dependencies", []) or []
    primary_ids = {
        _normalized_resource_id(item.get("id"))
        for item in resources
        if str(item.get("type", "")).lower() in AI_PRIMARY_TYPES
    }
    private_links = _private_link_map(resources)
    apim_relationships = (
        snapshot.get("apim", {}).get("relationships", {}) or {}
    )
    inventory: list[dict[str, Any]] = []

    for resource in resources:
        resource_type = str(resource.get("type", "")).lower()
        classification: str | None = None
        usage_claim = EvidenceKind.OBSERVED.value
        boundary = None
        apim_relationship = None
        apim_network = None
        identity_ai_resource_ids: list[str] = []
        if resource_type in AI_PRIMARY_TYPES:
            classification = "Azure AI service"
        elif resource_type in AI_GATEWAY_TYPES:
            classification = "API Management gateway"
            boundary = (
                "API Management is in the AI line of sight, but an AI gateway role is "
                "confirmed only by retained direct endpoint evidence. Missing or indirect "
                "routing remains unresolved."
            )
            normalized_id = _normalized_resource_id(resource.get("id"))
            apim_relationship = _validated_apim_relationship(
                apim_relationships.get(normalized_id),
                primary_ids,
            )
            apim_network = _apim_network_evidence(resource, resources)
            identity_ai_resource_ids = _apim_identity_links(
                snapshot,
                resource,
                primary_ids,
            )
        elif resource_type in {
            "microsoft.compute/virtualmachines",
            "microsoft.compute/virtualmachinescalesets",
        }:
            classification = "GPU-capable compute"
            usage_claim = EvidenceKind.INFERRED.value
            boundary = "GPU metadata does not prove that the resource runs an AI workload."
        elif resource_type == "microsoft.containerservice/managedclusters":
            classification = "AKS discovery boundary"
            usage_claim = ControlStatus.UNKNOWN.value
            boundary = "Management-plane metadata cannot establish whether AKS hosts AI inference."
        elif resource_type == "microsoft.network/privateendpoints":
            linked_targets = [
                target
                for target in private_links.get(
                    _normalized_resource_id(resource.get("id")),
                    [],
                )
                if _normalized_resource_id(target) in primary_ids
            ]
            if linked_targets:
                classification = "Private endpoint linked to an AI resource"
                resource = {**resource, "linkedAiResources": linked_targets}
        if not classification:
            continue

        inventory.append(
            {
                "id": resource.get("id"),
                "name": resource.get("name"),
                "type": resource.get("type"),
                "kind": resource.get("kind"),
                "location": resource.get("location"),
                "subscription_id": resource.get("subscriptionId"),
                "resource_group": resource.get("resourceGroup"),
                "resource_family": _resource_family(resource),
                "classification": classification,
                "classification_claim": usage_claim,
                "boundary": boundary,
                "sku": resource.get("sku"),
                "identity": resource.get("identity"),
                "linked_resources": _linked_resources(resource),
                "apim_network": apim_network,
                "ai_gateway_relationship": apim_relationship,
                "identity_ai_resource_ids": identity_ai_resource_ids,
            }
        )
    linked_dependency_ids = {
        str(entry.get("resource_id", "")).lower()
        for resource in inventory
        for entry in resource.get("linked_resources", []) or []
        if entry.get("resource_id")
    }
    linked_dependency_ids.update(
        str(route.get("workspace_id", "")).lower()
        for route in snapshot.get("sentinel", {}).get("routes", []) or []
        if route.get("workspace_id")
    )
    for dependency in dependencies:
        dependency_id = str(dependency.get("id", ""))
        if dependency_id.lower() not in linked_dependency_ids:
            continue
        inventory.append(
            {
                "id": dependency_id,
                "name": dependency.get("name"),
                "type": dependency.get("type"),
                "kind": dependency.get("kind"),
                "location": dependency.get("location"),
                "subscription_id": dependency.get("subscriptionId"),
                "resource_group": dependency.get("resourceGroup"),
                "resource_family": _resource_family(dependency),
                "classification": "Linked AI security or monitoring dependency",
                "classification_claim": EvidenceKind.OBSERVED.value,
                "boundary": (
                    "The resource ID is referenced by an AI resource or diagnostic route; "
                    "the scanner does not infer exclusive ownership."
                ),
                "sku": dependency.get("sku"),
                "identity": dependency.get("identity"),
                "linked_resources": [],
                "apim_network": None,
                "ai_gateway_relationship": None,
                "identity_ai_resource_ids": [],
            }
        )
    deduplicated: dict[str, dict[str, Any]] = {}
    for item in inventory:
        key = _normalized_resource_id(item.get("id"))
        if not key:
            continue
        existing = deduplicated.get(key)
        if existing is None:
            deduplicated[key] = item
            continue
        relationships = {
            (
                str(entry.get("relationship", "")).lower(),
                _normalized_resource_id(entry.get("resource_id")),
            ): entry
            for entry in (
                (existing.get("linked_resources") or [])
                + (item.get("linked_resources") or [])
            )
        }
        existing["linked_resources"] = list(relationships.values())
    return sorted(
        deduplicated.values(),
        key=lambda item: (
            str(item["subscription_id"]),
            str(item["id"]).lower(),
        ),
    )


def _resource_family(resource: dict[str, Any]) -> str:
    resource_type = str(resource.get("type", "")).lower()
    kind = str(resource.get("kind", "")).lower()
    if resource_type == "microsoft.cognitiveservices/accounts/projects":
        return "Foundry projects"
    if resource_type == "microsoft.cognitiveservices/accounts":
        if kind == "openai":
            return "Azure OpenAI"
        if kind == "aiservices":
            return "Microsoft Foundry / AI Services"
        return "Azure AI Services accounts"
    if resource_type == "microsoft.search/searchservices":
        return "Azure AI Search"
    if resource_type.startswith("microsoft.machinelearningservices/"):
        return "Azure Machine Learning"
    if resource_type == "microsoft.apimanagement/service":
        return "API Management"
    if resource_type in {
        "microsoft.compute/virtualmachines",
        "microsoft.compute/virtualmachinescalesets",
    }:
        return "GPU-capable compute"
    if resource_type == "microsoft.containerservice/managedclusters":
        return "AKS discovery boundary"
    if resource_type == "microsoft.network/privateendpoints":
        return "Private endpoints"
    if resource_type in {
        "microsoft.keyvault/vaults",
        "microsoft.storage/storageaccounts",
        "microsoft.containerregistry/registries",
        "microsoft.operationalinsights/workspaces",
    }:
        return "Related infrastructure"
    return "Other in-scope resources"


def _normalized_resource_id(value: Any) -> str:
    return str(value or "").strip().rstrip("/").lower()


def _apim_identity_links(
    snapshot: dict[str, Any],
    resource: dict[str, Any],
    primary_ids: set[str],
) -> list[str]:
    identity = resource.get("identity", {}) or {}
    principal_ids = {
        str(identity.get("principalId", "")).lower()
        if identity.get("principalId")
        else ""
    }
    for details in (identity.get("userAssignedIdentities", {}) or {}).values():
        if isinstance(details, dict) and details.get("principalId"):
            principal_ids.add(str(details["principalId"]).lower())
    principal_ids.discard("")
    if not principal_ids:
        return []
    linked: set[str] = set()
    for assignment in snapshot.get("role_assignments", []) or []:
        properties = assignment.get("properties", {}) or {}
        if str(properties.get("principalId", "")).lower() not in principal_ids:
            continue
        scope = str(properties.get("scope") or "")
        normalized_scope = _normalized_resource_id(scope)
        if normalized_scope in primary_ids:
            linked.add(scope)
    return sorted(linked, key=str.lower)


def _validated_apim_relationship(
    relationship: dict[str, Any] | None,
    primary_ids: set[str],
) -> dict[str, Any]:
    result = dict(
        relationship
        or {
            "relationship_state": "UNRESOLVED",
            "matched_resource_ids": [],
            "api_count_examined": 0,
            "service_url_host_count": 0,
            "complete": False,
            "evidence_source": "Unavailable in this report",
        }
    )
    matched_resource_ids = [
        resource_id
        for resource_id in result.get("matched_resource_ids", []) or []
        if _normalized_resource_id(resource_id) in primary_ids
    ]
    result["matched_resource_ids"] = matched_resource_ids
    if (
        str(result.get("relationship_state", "")).startswith(
            "DIRECT_AI_BACKEND"
        )
        and not matched_resource_ids
    ):
        result["relationship_state"] = (
            "UNRESOLVED_MATCHED_RESOURCE_MISSING"
        )
    return result


def _apim_network_evidence(
    resource: dict[str, Any],
    resources: list[dict[str, Any]],
) -> dict[str, Any]:
    resource_id = _normalized_resource_id(resource.get("id"))
    properties = resource.get("properties", {}) or {}
    connection_states: dict[str, int] = {}
    nested_states: dict[str, int] = {}
    resource_states: dict[str, int] = {}
    effective_connections: dict[str, set[str]] = {}
    nested_approved = 0
    for index, connection in enumerate(
        properties.get("privateEndpointConnections", []) or []
    ):
        state = _apim_gateway_connection_state(connection)
        if state:
            connection_states[state] = connection_states.get(state, 0) + 1
            nested_states[state] = nested_states.get(state, 0) + 1
            connection_properties = connection.get("properties", {}) or {}
            private_endpoint_id = _normalized_resource_id(
                (connection_properties.get("privateEndpoint", {}) or {}).get(
                    "id"
                )
            )
            observation_key = (
                private_endpoint_id
                or _normalized_resource_id(connection.get("id"))
                or f"nested:{index}"
            )
            effective_connections.setdefault(observation_key, set()).add(
                state
            )
        if state == "approved":
            nested_approved += 1
    resource_approved = 0
    for candidate in resources:
        if str(candidate.get("type", "")).lower() != (
            "microsoft.network/privateendpoints"
        ):
            continue
        candidate_properties = candidate.get("properties", {}) or {}
        connections = (
            candidate_properties.get("privateLinkServiceConnections", [])
            or candidate_properties.get(
                "manualPrivateLinkServiceConnections",
                [],
            )
            or []
        )
        matching_states = [
            _apim_gateway_connection_state(connection)
            for connection in connections
            if _normalized_resource_id(
                (connection.get("properties", {}) or {}).get(
                    "privateLinkServiceId"
                )
            )
            == resource_id
        ]
        for state in matching_states:
            if state:
                connection_states[state] = (
                    connection_states.get(state, 0) + 1
                )
                resource_states[state] = resource_states.get(state, 0) + 1
                observation_key = (
                    _normalized_resource_id(candidate.get("id"))
                    or f"resource:{len(effective_connections)}"
                )
                effective_connections.setdefault(
                    observation_key,
                    set(),
                ).add(state)
        if "approved" in matching_states:
            resource_approved += 1
    public_network_access = properties.get("publicNetworkAccess")
    virtual_network_type = properties.get("virtualNetworkType")
    sku_name = (resource.get("sku") or {}).get("name")
    tier = str(sku_name or "").replace("_", "").replace(" ", "").lower()
    normalized_vnet_type = (
        str(virtual_network_type).strip().lower()
        if virtual_network_type not in (None, "")
        else None
    )
    normalized_public_access = (
        str(public_network_access).strip().lower()
        if public_network_access not in (None, "")
        else None
    )
    internal_supported = (
        normalized_vnet_type == "internal"
        and tier in {"developer", "premium", "premiumv2"}
    )
    supported_private_endpoint_tier = tier in {
        "developer",
        "basic",
        "standard",
        "standardv2",
        "premium",
        "premiumv2",
    }
    effective_state_counts: dict[str, int] = {}
    for states in effective_connections.values():
        effective_state = (
            next(iter(states)) if len(states) == 1 else "conflicting"
        )
        effective_state_counts[effective_state] = (
            effective_state_counts.get(effective_state, 0) + 1
        )
    effective_approved_count = effective_state_counts.get("approved", 0)
    approved_private = effective_approved_count > 0
    classic_injection_conflict = (
        approved_private
        and tier in {"developer", "premium"}
        and normalized_vnet_type in {"internal", "external"}
    )
    v2_outbound_integration_supported = (
        approved_private
        and tier in {"standardv2", "premiumv2"}
        and normalized_vnet_type == "external"
    )
    if classic_injection_conflict:
        effective_posture = (
            "CONFLICTING_CLASSIC_VNET_AND_PRIVATE_ENDPOINT"
        )
    elif approved_private and normalized_public_access == "enabled":
        effective_posture = "PRIVATE_ENDPOINT_WITH_PUBLIC_INGRESS_ENABLED"
    elif approved_private and normalized_public_access != "disabled":
        effective_posture = "PRIVATE_ENDPOINT_PUBLIC_SETTING_UNRESOLVED"
    elif approved_private:
        if not supported_private_endpoint_tier:
            effective_posture = "PRIVATE_ENDPOINT_TIER_UNVERIFIED"
        elif normalized_vnet_type == "none":
            effective_posture = "PRIVATE_ENDPOINT_ONLY_INGRESS"
        elif v2_outbound_integration_supported:
            effective_posture = (
                "PRIVATE_ENDPOINT_WITH_V2_OUTBOUND_INTEGRATION"
            )
        else:
            effective_posture = "PRIVATE_ENDPOINT_MODE_UNVERIFIED"
    elif normalized_public_access == "disabled":
        if internal_supported:
            effective_posture = "INTERNAL_VNET_INGRESS"
        else:
            effective_posture = "PUBLIC_DISABLED_PRIVATE_PATH_UNVERIFIED"
    elif (
        internal_supported
        and normalized_public_access == "enabled"
    ):
        effective_posture = "INTERNAL_VNET_WITH_PUBLIC_SETTING_ENABLED"
    elif internal_supported:
        effective_posture = "INTERNAL_VNET_PUBLIC_SETTING_UNRESOLVED"
    elif normalized_vnet_type == "external":
        effective_posture = "EXTERNAL_VNET_INTERNET_FACING"
    elif normalized_public_access == "enabled":
        effective_posture = "PUBLIC_ENDPOINT_CONFIGURED"
    else:
        effective_posture = "INGRESS_UNRESOLVED"
    return {
        "public_network_access": public_network_access,
        "virtual_network_type": virtual_network_type,
        "sku_name": sku_name,
        "approved_private_endpoint_observed": approved_private,
        "nested_approved_gateway_connection_count": nested_approved,
        "approved_private_endpoint_resource_count": resource_approved,
        "gateway_connection_state_counts": connection_states,
        "nested_gateway_connection_state_counts": nested_states,
        "private_endpoint_resource_state_counts": resource_states,
        "effective_gateway_connection_state_counts": (
            effective_state_counts
        ),
        "effective_approved_private_endpoint_count": (
            effective_approved_count
        ),
        "gateway_connection_conflict_count": effective_state_counts.get(
            "conflicting",
            0,
        ),
        "private_endpoint_tier_supported": (
            supported_private_endpoint_tier
        ),
        "internal_vnet_tier_supported": internal_supported,
        "classic_injection_private_endpoint_conflict": (
            classic_injection_conflict
        ),
        "v2_outbound_integration_supported": (
            v2_outbound_integration_supported
        ),
        "effective_gateway_posture": effective_posture,
    }


def _apim_gateway_connection_state(
    connection: dict[str, Any],
) -> str | None:
    properties = connection.get("properties", {}) or {}
    state = (
        properties.get("privateLinkServiceConnectionState", {}) or {}
    ).get("status")
    group_ids = properties.get("groupIds") or connection.get("groupIds") or []
    if not any(str(group).lower() == "gateway" for group in group_ids):
        return None
    return str(state or "unverified").lower()


def _attach_inventory_findings(
    inventory: list[dict[str, Any]],
    findings: list[Finding],
) -> None:
    findings_by_exact_resource: dict[str, dict[str, Finding]] = {}
    for finding in findings:
        for value in (finding.resource_id, finding.scope):
            key = _normalized_resource_id(value)
            if not key:
                continue
            findings_by_exact_resource.setdefault(key, {})[
                finding.finding_id
            ] = finding
    for resource in inventory:
        related = list(
            findings_by_exact_resource.get(
                _normalized_resource_id(resource.get("id")),
                {},
            ).values()
        )
        related.sort(key=_finding_sort_key)
        resource["related_finding_ids"] = [
            finding.finding_id for finding in related
        ]
        resource["related_finding_count"] = len(related)
        resource["related_status_counts"] = {
            status.value: sum(finding.status == status for finding in related)
            for status in ControlStatus
        }


def _evaluate_scan_coverage(snapshot: dict[str, Any]) -> list[Finding]:
    gaps = snapshot.get("coverage_gaps", []) or []
    if not gaps:
        return [
            Finding(
                finding_id="coverage-complete",
                control="Coverage",
                title="All requested collectors completed without a recorded API gap",
                status=ControlStatus.PASS,
                severity=Severity.INFO,
                scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                recommendation=(
                    "Retain the source manifest with the report. API success does not prove "
                    "that every service, license, or external AI workload is visible."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "No collector reported an API, permission, licensing, or pagination gap.",
                        "AIxSec collector state",
                        {"source_count": len(snapshot.get("sources", []) or [])},
                    )
                ],
                tags=["coverage"],
            )
        ]
    return [
        Finding(
            finding_id="coverage-partial",
            control="Coverage",
            title=f"Scan is partial because {len(gaps)} coverage gap(s) were recorded",
            status=ControlStatus.UNKNOWN,
            severity=Severity.HIGH,
            scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
            recommendation=(
                "Review every coverage gap before treating an absent finding as safe. "
                "Grant only the documented read permissions or enable the required license, "
                "then rerun the scanner."
            ),
            evidence=[
                _obs(
                    snapshot,
                    "One or more collectors could not establish complete evidence.",
                    "AIxSec coverage gaps",
                    {
                        "components": sorted(
                            {str(item.get("component")) for item in gaps}
                        ),
                        "gap_count": len(gaps),
                    },
                )
            ],
            tags=["coverage", "partial"],
        )
    ]


def _evaluate_rbac_and_pim(snapshot: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    assignments = snapshot.get("role_assignments", []) or []
    definitions = snapshot.get("role_definitions", {}) or {}
    pim = snapshot.get("pim", {}) or {}
    privileged_count = 0

    for assignment in assignments:
        properties = assignment.get("properties", {}) or {}
        role_id = str(properties.get("roleDefinitionId", "")).lower()
        definition = definitions.get(role_id, {})
        role = _classify_role(definition)
        if not role["privileged"] and not role["ai_data_role"]:
            continue

        principal_id = str(properties.get("principalId", "unknown"))
        principal_type = str(properties.get("principalType", "unknown"))
        scope = str(properties.get("scope", "unknown"))
        observed_scopes = assignment.get("observedAtScopes", []) or []
        inherited = sorted({item for item in observed_scopes if item.lower() != scope.lower()})
        role_name = role["name"] or role_id.rsplit("/", 1)[-1]

        if role["privileged"]:
            privileged_count += 1
            pim_state, pim_evidence = _pim_state(
                principal_id,
                role_id,
                scope,
                pim,
                snapshot,
            )
            if pim_state in {"standing-active", "permanent-active"}:
                status = ControlStatus.FAIL
                severity = (
                    Severity.CRITICAL
                    if role_name.lower() in {"owner", "user access administrator"}
                    else Severity.HIGH
                )
            elif pim_state in {"eligible", "active-time-bound"}:
                status = ControlStatus.REVIEW
                severity = Severity.MEDIUM
            else:
                status = ControlStatus.UNKNOWN
                severity = Severity.HIGH

            evidence = [
                _obs(
                    snapshot,
                    f"{role_name} is assigned to {principal_type} {principal_id}.",
                    "Microsoft.Authorization/roleAssignments",
                    {
                        "assignment_id": assignment.get("id"),
                        "principal_id": principal_id,
                        "principal_type": principal_type,
                        "role_definition_id": role_id,
                        "assignment_scope": scope,
                        "observed_at_scopes": observed_scopes,
                    },
                ),
                _inf(
                    snapshot,
                    f"The role is privileged because {role['reason']}.",
                    "AIxSec role permission classification",
                    {
                        "role_name": role_name,
                        "pim_state": pim_state,
                        "inherited_into": inherited,
                    },
                ),
                *pim_evidence,
            ]
            findings.append(
                Finding(
                    finding_id=_id("rbac", assignment.get("id"), role_name),
                    control="RBAC and PIM",
                    title=f"{role_name}: {pim_state.replace('-', ' ')} access",
                    status=status,
                    severity=severity,
                    scope=scope,
                    subscription_id=_subscription_id(scope),
                    resource_id=assignment.get("id"),
                    recommendation=(
                        "Confirm business need and effective inheritance. Remove unnecessary "
                        "assignments. Prefer eligible PIM access with approval, MFA, justification, "
                        "and a bounded activation duration. Do not treat group ownership or a role "
                        "name alone as proof of acceptable access."
                    ),
                    evidence=evidence,
                    references=[REFERENCES[1]["url"], REFERENCES[2]["url"]],
                    tags=["rbac", "pim", "privileged"],
                )
            )

        if role["ai_data_role"] and _is_broad_scope(scope):
            findings.append(
                Finding(
                    finding_id=_id("ai-data-role", assignment.get("id"), role_name),
                    control="AI data-plane access",
                    title=f"{role_name} has AI data actions at a broad scope",
                    status=ControlStatus.REVIEW,
                    severity=Severity.HIGH,
                    scope=scope,
                    subscription_id=_subscription_id(scope),
                    resource_id=assignment.get("id"),
                    recommendation=(
                        "Confirm that the principal needs data-plane access to every inherited AI "
                        "resource. Scope the assignment to the smallest required project or resource "
                        "and prefer managed identity for workloads."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "The role definition contains Azure AI, Machine Learning, or Search data actions.",
                            "Microsoft.Authorization/roleDefinitions",
                            {
                                "role_name": role_name,
                                "data_actions": role["ai_data_actions"],
                                "scope": scope,
                            },
                        ),
                        _inf(
                            snapshot,
                            "Assignment at this scope can inherit to multiple AI resources.",
                            "AIxSec scope analysis",
                            {"observed_at_scopes": observed_scopes},
                        ),
                    ],
                    references=[
                        "https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/ai-machine-learning"
                    ],
                    tags=["rbac", "ai-data-role", "least-privilege"],
                )
            )

    if privileged_count == 0:
        status = (
            ControlStatus.UNKNOWN
            if _has_gap(snapshot, "RBAC")
            else ControlStatus.PASS
        )
        findings.append(
            Finding(
                finding_id="rbac-privileged-summary",
                control="RBAC and PIM",
                title="No privileged Owner, Contributor, access-admin, wildcard, or equivalent custom assignment was observed",
                status=status,
                severity=Severity.INFO if status == ControlStatus.PASS else Severity.HIGH,
                scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                recommendation=(
                    "If RBAC collection was complete, retain this evidence and continue periodic "
                    "review. Otherwise resolve the coverage gap before accepting the result."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Privilege classification found no matching assignment in the readable RBAC set.",
                        "AIxSec RBAC evaluation",
                        {"assignment_count": len(assignments)},
                    )
                ],
                tags=["rbac"],
            )
        )
    return findings


def _build_access_reviews(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    definitions = snapshot.get("role_definitions", {}) or {}
    pim = snapshot.get("pim", {}) or {}
    name_index: dict[str, dict[str, str]] = {}
    for principal_id, value in (snapshot.get("graph", {}).get("objects", {}) or {}).items():
        if isinstance(value, dict):
            name_index[str(principal_id)] = {
                "name": str(
                    value.get("displayName")
                    or value.get("userPrincipalName")
                    or principal_id
                ),
                "source": "Microsoft Graph",
            }
    for members in (snapshot.get("graph", {}).get("group_members", {}) or {}).values():
        for value in members or []:
            if value.get("id"):
                name_index[str(value["id"])] = {
                    "name": str(
                        value.get("displayName")
                        or value.get("userPrincipalName")
                        or value["id"]
                    ),
                    "source": "Microsoft Graph group membership",
                }
    for resource in [
        *(snapshot.get("resources", []) or []),
        *(snapshot.get("dependencies", []) or []),
    ]:
        identity = resource.get("identity", {}) or {}
        principal_id = identity.get("principalId")
        if principal_id:
            name_index[str(principal_id)] = {
                "name": str(resource.get("name") or principal_id),
                "source": "Azure resource managed identity",
            }
        for value in (identity.get("userAssignedIdentities", {}) or {}).values():
            if isinstance(value, dict) and value.get("principalId"):
                name_index[str(value["principalId"])] = {
                    "name": str(resource.get("name") or value["principalId"]),
                    "source": "Azure resource user-assigned identity",
                }

    grouped: dict[str, dict[str, Any]] = {}
    seen_assignment_ids: set[str] = set()
    for assignment in snapshot.get("role_assignments", []) or []:
        assignment_id = str(assignment.get("id", ""))
        if assignment_id.lower() in seen_assignment_ids:
            continue
        seen_assignment_ids.add(assignment_id.lower())
        properties = assignment.get("properties", {}) or {}
        principal_id = str(properties.get("principalId") or "unknown")
        principal_type = str(properties.get("principalType") or "Unknown")
        role_definition_id = str(properties.get("roleDefinitionId", "")).lower()
        definition = definitions.get(role_definition_id, {})
        role = _classify_role(definition)
        role_name = role["name"] or role_definition_id.rsplit("/", 1)[-1]
        scope = str(properties.get("scope") or "unknown")
        observed_scopes = sorted(
            {str(item) for item in assignment.get("observedAtScopes", []) or []}
        )
        pim_state, _ = _pim_state(
            principal_id,
            role_definition_id,
            scope,
            pim,
            snapshot,
        )
        impacts = _role_permission_impacts(definition)
        if role["privileged"]:
            impacts.append("Broad privileged management access")
        if role["ai_data_role"]:
            impacts.append("Azure AI/Search/ML data-plane access")
        impacts = sorted(set(impacts))
        subscription_ids = sorted(
            {
                value
                for value in [
                    _subscription_id(scope),
                    *[_subscription_id(item) for item in observed_scopes],
                ]
                if value
            }
        )
        principal_name = (
            properties.get("principalName")
            or properties.get("displayName")
            or name_index.get(principal_id, {}).get("name")
        )
        name_source = (
            "Role assignment"
            if properties.get("principalName") or properties.get("displayName")
            else name_index.get(principal_id, {}).get("source")
        )
        entry = grouped.setdefault(
            principal_id,
            {
                "principal_id": principal_id,
                "principal_name": principal_name,
                "principal_type": principal_type,
                "principal_category": (
                    "human"
                    if principal_type.lower() == "user"
                    else "group"
                    if principal_type.lower() == "group"
                    else "workload"
                    if principal_type.lower()
                    in {"serviceprincipal", "managedidentity", "foreigngroup"}
                    else "unknown"
                ),
                "name_resolution": (
                    "resolved" if principal_name else "unknown-or-unreadable"
                ),
                "name_source": name_source,
                "assignments": [],
                "subscription_ids": set(),
                "high_impact_permissions": set(),
            },
        )
        entry["assignments"].append(
            {
                "assignment_id": assignment_id,
                "role_name": role_name,
                "role_definition_id": role_definition_id,
                "scope": scope,
                "observed_at_scopes": observed_scopes,
                "inherited_scope_count": sum(
                    item.lower() != scope.lower() for item in observed_scopes
                ),
                "pim_state": pim_state,
                "condition": properties.get("condition"),
                "condition_version": properties.get("conditionVersion"),
                "high_impact_permissions": impacts,
                "permission_potential_not_use": True,
            }
        )
        entry["subscription_ids"].update(subscription_ids)
        entry["high_impact_permissions"].update(impacts)

    result: list[dict[str, Any]] = []
    for entry in grouped.values():
        assignments = entry["assignments"]
        for assignment in assignments:
            assignment["potentially_redundant"] = any(
                other is not assignment
                and other["role_definition_id"] == assignment["role_definition_id"]
                and (
                    _scope_applies(other["scope"], assignment["scope"])
                    or _scope_applies(assignment["scope"], other["scope"])
                )
                for other in assignments
            )
        permanent_high_impact = any(
            assignment["pim_state"] in {"standing-active", "permanent-active"}
            and assignment["high_impact_permissions"]
            for assignment in assignments
        )
        unknown = any(
            assignment["pim_state"] == "unknown" for assignment in assignments
        )
        if permanent_high_impact:
            status = ControlStatus.FAIL
        elif unknown:
            status = ControlStatus.UNKNOWN
        else:
            status = ControlStatus.REVIEW
        subscription_ids = sorted(entry["subscription_ids"])
        entry["subscription_ids"] = subscription_ids
        entry["subscription_id"] = (
            subscription_ids[0] if len(subscription_ids) == 1 else None
        )
        entry["high_impact_permissions"] = sorted(entry["high_impact_permissions"])
        entry["status"] = status.value
        entry["severity"] = (
            Severity.CRITICAL.value
            if status == ControlStatus.FAIL
            and any(
                assignment["role_name"].lower()
                in {"owner", "user access administrator"}
                for assignment in assignments
            )
            else Severity.HIGH.value
            if entry["high_impact_permissions"]
            else Severity.MEDIUM.value
        )
        entry["assignment_count"] = len(assignments)
        entry["broad_assignment_count"] = sum(
            _is_broad_scope(assignment["scope"]) for assignment in assignments
        )
        entry["eligible_assignment_count"] = sum(
            assignment["pim_state"] == "eligible" for assignment in assignments
        )
        entry["active_assignment_count"] = sum(
            assignment["pim_state"]
            in {"standing-active", "permanent-active", "active-time-bound"}
            for assignment in assignments
        )
        entry["narrowing_suggestion"] = (
            "Remove duplicate or unnecessary grants; prefer the smallest resource/project scope, "
            "eligible PIM for human privilege, managed identity for workloads, conditions where "
            "supported, and separate management from AI data-plane roles."
        )
        entry["actual_permission_use_verified"] = False
        result.append(entry)
    return sorted(
        result,
        key=lambda item: (
            {"FAIL": 0, "UNKNOWN": 1, "REVIEW": 2}.get(item["status"], 9),
            {"human": 0, "group": 1, "workload": 2, "unknown": 3}.get(
                item["principal_category"], 9
            ),
            str(item.get("principal_name") or item["principal_id"]).lower(),
        ),
    )


def _evaluate_identity(snapshot: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    graph = snapshot.get("graph", {}) or {}
    risky_users = graph.get("risky_users")
    risky_users_partial = _has_gap(snapshot, "Graph Risky Users")
    direct_privileged_users = _privileged_user_ids(snapshot)

    if risky_users is None:
        findings.append(
            Finding(
                finding_id="identity-risk-unavailable",
                control="Compromised identities",
                title="Risky-user evidence is unavailable",
                status=ControlStatus.UNKNOWN,
                severity=Severity.CRITICAL,
                scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                recommendation=(
                    "Use a licensed and authorized identity with IdentityRiskyUser.Read.All to "
                    "review risky users. Absence of readable evidence is not a clean result."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "The riskyUsers collector did not return a readable result.",
                        "Microsoft Graph collection state",
                    )
                ],
                references=[REFERENCES[5]["url"]],
                tags=["identity", "risk", "coverage"],
            )
        )
    else:
        active_risk = [
            item
            for item in risky_users
            if str(item.get("riskState", "")).lower()
            not in {"remediated", "dismissed", "none"}
            or str(item.get("riskLevel", "")).lower() in {"high", "medium"}
        ]
        if not active_risk:
            no_risk_status = (
                ControlStatus.UNKNOWN
                if risky_users_partial
                else ControlStatus.PASS
            )
            findings.append(
                Finding(
                    finding_id="identity-risk-none-observed",
                    control="Compromised identities",
                    title="No active risky user was observed in the readable Graph result",
                    status=no_risk_status,
                    severity=(
                        Severity.HIGH
                        if no_risk_status == ControlStatus.UNKNOWN
                        else Severity.INFO
                    ),
                    scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                    recommendation=(
                        "Continue monitoring. This result is limited to the collected time and "
                        "licensed Graph visibility."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            (
                                "The retained riskyUsers pages contained no active medium/high-risk user, "
                                "but collection was incomplete."
                                if risky_users_partial
                                else "The complete readable riskyUsers collection contained no active medium/high-risk user."
                            ),
                            "Microsoft Graph riskyUsers",
                            {"readable_user_count": len(risky_users)},
                        )
                    ],
                    references=[REFERENCES[5]["url"]],
                    tags=["identity", "risk"],
                )
            )
        for user in active_risk:
            user_id = str(user.get("id", "unknown"))
            privileged = user_id in direct_privileged_users
            findings.append(
                Finding(
                    finding_id=_id("risky-user", user_id),
                    control="Compromised identities",
                    title=(
                        "Privileged identity is risky"
                        if privileged
                        else "Identity is reported as risky"
                    ),
                    status=ControlStatus.FAIL,
                    severity=Severity.CRITICAL if privileged else Severity.HIGH,
                    scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                    recommendation=(
                        "INCIDENT-RESPONSE ADVICE ONLY: validate the signal, then have an authorized "
                        "identity administrator disable the account if appropriate, revoke sessions, "
                        "reset credentials, and rotate potentially exposed application secrets or API "
                        "keys. AIxSec does not perform these actions."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "Microsoft Graph reported identity risk.",
                            "Microsoft Graph riskyUsers",
                            {
                                "user_id": user_id,
                                "risk_level": user.get("riskLevel"),
                                "risk_state": user.get("riskState"),
                                "risk_detail": user.get("riskDetail"),
                                "privileged_direct_assignment": privileged,
                            },
                        )
                    ],
                    references=[REFERENCES[5]["url"]],
                    tags=["identity", "risk", "incident-response"],
                )
            )

    policies = graph.get("conditional_access")
    policies_partial = _has_gap(snapshot, "Graph Conditional Access")
    registrations = {
        str(item.get("id")): item for item in graph.get("registrations", []) or []
    }
    sign_ins_by_user = _group_by(graph.get("sign_ins", []) or [], "userId")
    objects = graph.get("objects", {}) or {}
    for principal_id in sorted(direct_privileged_users):
        display = objects.get(principal_id, {}).get("displayName") or principal_id
        registration = registrations.get(principal_id)
        if policies is None:
            status = ControlStatus.UNKNOWN
            matched: list[dict[str, Any]] = []
        else:
            matched = [
                item
                for item in policies
                if _policy_targets_user(item, principal_id)
            ]
            status = (
                ControlStatus.REVIEW
                if any(_policy_requires_mfa(item) for item in matched)
                else ControlStatus.UNKNOWN
                if policies_partial
                else ControlStatus.FAIL
            )
        evidence = [
            _obs(
                snapshot,
                (
                    "Conditional Access policies readable for the identity."
                    if policies is not None
                    else "Conditional Access policies were not readable."
                ),
                "Microsoft Graph Conditional Access",
                {
                    "principal_id": principal_id,
                    "matching_enabled_policy_ids": [item.get("id") for item in matched],
                    "matching_mfa_policy_ids": [
                        item.get("id") for item in matched if _policy_requires_mfa(item)
                    ],
                },
            )
        ]
        if registration is not None:
            evidence.append(
                _obs(
                    snapshot,
                    "Authentication-method registration was observed; registration is not enforcement.",
                    "Microsoft Graph authenticationMethods userRegistrationDetails",
                    {
                        "is_mfa_registered": registration.get("isMfaRegistered"),
                        "is_mfa_capable": registration.get("isMfaCapable"),
                        "methods_registered": registration.get("methodsRegistered"),
                    },
                )
            )
        evidence.append(
            _inf(
                snapshot,
                (
                    "Policy presence requires review of exclusions, target resources, device, risk, "
                    "authentication strength, and actual sign-in evaluation. It is not treated as "
                    "proof of universal MFA enforcement."
                ),
                "AIxSec Conditional Access analysis",
                {
                    "sign_in_count": len(sign_ins_by_user.get(principal_id, [])),
                    "conditional_access_results": sorted(
                        {
                            str(item.get("conditionalAccessStatus"))
                            for item in sign_ins_by_user.get(principal_id, [])
                        }
                    ),
                },
            )
        )
        findings.append(
            Finding(
                finding_id=_id("ca-mfa", principal_id),
                control="MFA and Conditional Access",
                title=f"Review effective MFA, device, and risk coverage for {display}",
                status=status,
                severity=Severity.HIGH,
                scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                recommendation=(
                    "Require phishing-resistant MFA or an appropriate authentication strength for "
                    "privileged users, review exclusions, require trusted/compliant devices where "
                    "appropriate, apply user and sign-in risk controls, and validate actual sign-in "
                    "results. Do not use MFA registration as an enforcement proxy."
                ),
                evidence=evidence,
                references=[REFERENCES[3]["url"], REFERENCES[4]["url"]],
                tags=["identity", "conditional-access", "mfa"],
            )
        )
    return findings


def _build_budget_assessments(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    cost = snapshot.get("cost", {}) or {}
    budgets_by_subscription = cost.get("budgets", {}) or {}
    actions_by_subscription = cost.get("scheduled_actions", {}) or {}
    alerts_by_subscription = cost.get("alerts", {}) or {}
    action_groups_by_subscription = (
        snapshot.get("monitor", {}).get("action_groups", {}) or {}
    )
    generated_at = _parse_datetime(snapshot.get("metadata", {}).get("generated_at"))
    now = generated_at or datetime.now(timezone.utc)

    for subscription in snapshot.get("subscriptions", []) or []:
        subscription_id = str(subscription.get("subscriptionId"))
        scope = f"/subscriptions/{subscription_id}"
        budgets = budgets_by_subscription.get(subscription_id)
        cost_alerts = alerts_by_subscription.get(subscription_id)
        action_groups = action_groups_by_subscription.get(subscription_id)
        action_groups_partial = _has_gap(
            snapshot,
            "Monitor Action Groups",
            scope,
        )
        action_group_index = {
            str(item.get("id", "")).lower(): item for item in action_groups or []
        }
        if budgets is None:
            result.append(
                {
                    "kind": "budget-coverage",
                    "subscription_id": subscription_id,
                    "scope": scope,
                    "name": "Budget evidence unavailable",
                    "status": ControlStatus.UNKNOWN.value,
                    "severity": Severity.HIGH.value,
                    "reasons": ["Budget API was unreadable."],
                    "expected_state": "Readable budget configuration for the selected scope.",
                    "action": "Grant only Cost Management budget read access and rerun.",
                    "verify": "The budget list returns successfully and appears in the source manifest.",
                }
            )
        elif not budgets:
            budget_partial = _has_gap(snapshot, "Cost Budgets", scope)
            result.append(
                {
                    "kind": "budget-coverage",
                    "subscription_id": subscription_id,
                    "scope": scope,
                    "name": "No budget observed",
                    "status": (
                        ControlStatus.UNKNOWN.value
                        if budget_partial
                        else ControlStatus.FAIL.value
                    ),
                    "severity": Severity.HIGH.value,
                    "reasons": [
                        (
                            "Budget pagination was incomplete; no retained row cannot prove absence."
                            if budget_partial
                            else "The complete readable subscription budget collection was empty."
                        )
                    ],
                    "expected_state": "At least one current budget with owned actual and forecast notifications.",
                    "action": "Create an organization-approved budget and notification thresholds.",
                    "verify": "Rerun AIxSec and confirm the budget and notification rows are readable.",
                }
            )
        else:
            for budget in budgets:
                properties = budget.get("properties", {}) or {}
                budget_id = str(budget.get("id", ""))
                name = str(budget.get("name") or properties.get("displayName") or budget_id)
                amount = _number(properties.get("amount"))
                current_spend = properties.get("currentSpend", {}) or {}
                spend_amount = _number(current_spend.get("amount"))
                currency = current_spend.get("unit")
                utilization = (
                    (spend_amount / amount) * 100
                    if amount not in (None, 0) and spend_amount is not None
                    else None
                )
                time_period = properties.get("timePeriod", {}) or {}
                start = _parse_datetime(time_period.get("startDate"))
                end = _parse_datetime(time_period.get("endDate"))
                if end and end < now:
                    time_state = "expired"
                elif start and start > now:
                    time_state = "future"
                else:
                    time_state = "active"
                filters = properties.get("filter") or {}
                notifications = []
                notification_reasons: list[str] = []
                threshold_types: set[str] = set()
                for notification_name, notification in (
                    properties.get("notifications", {}) or {}
                ).items():
                    if not isinstance(notification, dict):
                        continue
                    enabled = bool(notification.get("enabled"))
                    threshold_type = str(
                        notification.get("thresholdType") or "Actual"
                    )
                    threshold_types.add(threshold_type.lower())
                    contact_emails = [
                        str(item) for item in notification.get("contactEmails", []) or []
                    ]
                    contact_roles = [
                        str(item) for item in notification.get("contactRoles", []) or []
                    ]
                    contact_groups = [
                        str(item) for item in notification.get("contactGroups", []) or []
                    ]
                    group_details = []
                    for group_id in contact_groups:
                        group = action_group_index.get(group_id.lower())
                        if group is None:
                            group_details.append(
                                {
                                    "id": group_id,
                                    "readable": (
                                        action_groups is not None
                                        and not action_groups_partial
                                    ),
                                    "enabled": None,
                                    "receiver_count": None,
                                    "enabled_receiver_count": None,
                                }
                            )
                            notification_reasons.append(
                                f"Referenced action group is unreadable or missing: {group_id}"
                            )
                            continue
                        group_properties = group.get("properties", {}) or {}
                        receivers = _action_group_receivers(group_properties)
                        group_enabled = group_properties.get("enabled", True)
                        enabled_receivers = [
                            item for item in receivers if item.get("enabled") is not False
                        ]
                        group_details.append(
                            {
                                "id": group_id,
                                "readable": True,
                                "enabled": group_enabled,
                                "receiver_count": len(receivers),
                                "enabled_receiver_count": len(enabled_receivers),
                                "receivers": enabled_receivers,
                            }
                        )
                        if group_enabled is False or not enabled_receivers:
                            notification_reasons.append(
                                f"Referenced action group has no enabled receiver: {group_id}"
                            )
                    recipients_present = bool(
                        contact_emails or contact_roles or contact_groups
                    )
                    if not enabled:
                        notification_reasons.append(
                            f"Notification {notification_name} is disabled."
                        )
                    if not recipients_present:
                        notification_reasons.append(
                            f"Notification {notification_name} has no recipient."
                        )
                    notifications.append(
                        {
                            "name": notification_name,
                            "enabled": enabled,
                            "threshold": notification.get("threshold"),
                            "threshold_type": threshold_type,
                            "operator": notification.get("operator"),
                            "frequency": notification.get("frequency"),
                            "contact_emails": contact_emails,
                            "contact_roles": contact_roles,
                            "contact_groups": group_details,
                            "recipient_delivery_verified": False,
                        }
                    )
                matching_alerts = _matching_cost_alerts(cost_alerts, budget_id, name)
                reasons = list(dict.fromkeys(notification_reasons))
                if time_state != "active":
                    reasons.append(f"Budget time period is {time_state}.")
                if not notifications:
                    reasons.append("Budget has no notification configuration.")
                if "actual" not in threshold_types:
                    reasons.append("No actual-cost threshold is configured.")
                if "forecasted" not in threshold_types and "forecast" not in threshold_types:
                    reasons.append("No forecast threshold is configured.")
                if filters:
                    reasons.append(
                        "Budget is filtered and does not establish full subscription coverage."
                    )
                if amount is None:
                    reasons.append("Budget amount is missing or unreadable.")
                if spend_amount is None:
                    reasons.append(
                        "Current spend is missing; missing spend is not treated as zero."
                    )
                cost_alerts_partial = _has_gap(
                    snapshot,
                    "Cost Management Alerts",
                    scope,
                )
                if cost_alerts is None or (
                    cost_alerts_partial and not matching_alerts
                ):
                    fired_state = "unknown"
                    reasons.append(
                        "Cost alert history/status is unreadable or incomplete."
                    )
                elif matching_alerts:
                    fired_state = "observed"
                else:
                    fired_state = "none-observed"

                hard_failure = any(
                    token in reason.lower()
                    for reason in reasons
                    for token in (
                        "disabled",
                        "no recipient",
                        "expired",
                        "no notification",
                        "no enabled receiver",
                    )
                )
                if hard_failure:
                    status = ControlStatus.FAIL
                    severity = Severity.HIGH
                elif reasons:
                    status = ControlStatus.REVIEW
                    severity = Severity.MEDIUM
                else:
                    status = ControlStatus.PASS
                    severity = Severity.INFO
                action = (
                    "Retain the current budget configuration, periodically review ownership, "
                    "and validate notification delivery outside AIxSec."
                    if status == ControlStatus.PASS
                    else (
                        "Correct time range, scope, thresholds, recipients, and referenced "
                        "action groups; verify delivery through the owning operational process."
                    )
                )
                result.append(
                    {
                        "kind": "budget",
                        "budget_id": budget_id,
                        "subscription_id": subscription_id,
                        "scope": str(
                            properties.get("scope")
                            or _parent_scope(budget_id)
                            or scope
                        ),
                        "name": name,
                        "status": status.value,
                        "severity": severity.value,
                        "amount": amount,
                        "currency": currency,
                        "current_spend": spend_amount,
                        "utilization_percent": utilization,
                        "time_grain": properties.get("timeGrain"),
                        "start_date": time_period.get("startDate"),
                        "end_date": time_period.get("endDate"),
                        "time_state": time_state,
                        "filters": filters,
                        "notifications": notifications,
                        "actual_threshold_present": "actual" in threshold_types,
                        "forecast_threshold_present": (
                            "forecasted" in threshold_types
                            or "forecast" in threshold_types
                        ),
                        "configured": True,
                        "threshold_crossed_or_fired": bool(matching_alerts),
                        "fired_evidence_state": fired_state,
                        "matching_alerts": [
                            _cost_alert_summary(item) for item in matching_alerts
                        ],
                        "delivery_verified": False,
                        "hard_spending_cap": False,
                        "reasons": reasons,
                        "expected_state": (
                            "Current, appropriately scoped budget with enabled actual and forecast "
                            "notifications, owned recipients, and readable alert evidence."
                        ),
                        "action": action,
                        "verify": (
                            "Rerun AIxSec, confirm current spend/currency and both threshold types, "
                            "then validate a known-safe notification test outside AIxSec."
                        ),
                    }
                )

        scheduled_actions = actions_by_subscription.get(subscription_id)
        if scheduled_actions is None:
            result.append(
                {
                    "kind": "cost-anomaly",
                    "subscription_id": subscription_id,
                    "scope": scope,
                    "name": "Cost anomaly configuration unavailable",
                    "status": ControlStatus.UNKNOWN.value,
                    "severity": Severity.MEDIUM.value,
                    "reasons": ["Scheduled action API was unreadable."],
                    "expected_state": "Readable enabled daily InsightAlert with owned recipients.",
                    "action": "Grant only scheduled-action read access and rerun.",
                    "verify": "The scheduled action appears in the source manifest.",
                }
            )
        elif not scheduled_actions:
            actions_partial = _has_gap(
                snapshot,
                "Cost Anomaly Scheduled Actions",
                scope,
            )
            result.append(
                {
                    "kind": "cost-anomaly",
                    "subscription_id": subscription_id,
                    "scope": scope,
                    "name": "No cost anomaly scheduled action observed",
                    "status": (
                        ControlStatus.UNKNOWN.value
                        if actions_partial
                        else ControlStatus.REVIEW.value
                    ),
                    "severity": Severity.MEDIUM.value,
                    "reasons": [
                        (
                            "Scheduled-action pagination was incomplete; absence is unresolved."
                            if actions_partial
                            else "The complete readable scheduled action collection was empty."
                        )
                    ],
                    "expected_state": "Enabled daily subscription-scope InsightAlert with owned recipients.",
                    "action": "Configure a Cost Management anomaly notification if required by the operating model.",
                    "verify": "Rerun AIxSec and validate notification delivery separately.",
                }
            )
        else:
            for action in scheduled_actions:
                properties = action.get("properties", {}) or {}
                recipients = [
                    str(item)
                    for item in properties.get("notification", {}).get("to", []) or []
                ]
                enabled = str(properties.get("status", "")).lower() == "enabled"
                kind = str(action.get("kind", ""))
                frequency = properties.get("schedule", {}).get("frequency")
                reasons = []
                if kind.lower() != "insightalert":
                    reasons.append("Scheduled action is not an InsightAlert.")
                if not enabled:
                    reasons.append("Scheduled action is disabled.")
                if str(frequency).lower() != "daily":
                    reasons.append("Anomaly InsightAlert frequency is not daily.")
                if not recipients:
                    reasons.append("Scheduled action has no configured recipient.")
                status = (
                    ControlStatus.PASS
                    if not reasons
                    else ControlStatus.FAIL
                    if any("disabled" in item.lower() or "no configured" in item.lower() for item in reasons)
                    else ControlStatus.REVIEW
                )
                result.append(
                    {
                        "kind": "cost-anomaly",
                        "action_id": action.get("id"),
                        "subscription_id": subscription_id,
                        "scope": scope,
                        "name": action.get("name") or "Cost anomaly scheduled action",
                        "status": status.value,
                        "severity": (
                            Severity.INFO.value
                            if status == ControlStatus.PASS
                            else Severity.MEDIUM.value
                        ),
                        "enabled": enabled,
                        "action_kind": kind,
                        "frequency": frequency,
                        "start_date": properties.get("schedule", {}).get("startDate"),
                        "end_date": properties.get("schedule", {}).get("endDate"),
                        "recipients": recipients,
                        "delivery_verified": False,
                        "reasons": reasons,
                        "expected_state": "Enabled daily InsightAlert with owned recipients.",
                        "action": "Correct status, frequency, schedule, and recipient ownership.",
                        "verify": "Rerun AIxSec and validate a known-safe notification separately.",
                    }
                )
    return result


def _evaluate_cost(
    snapshot: dict[str, Any],
    assessments: list[dict[str, Any]],
) -> list[Finding]:
    findings: list[Finding] = []
    for item in assessments:
        status = ControlStatus(str(item.get("status", ControlStatus.UNKNOWN.value)))
        severity = Severity(str(item.get("severity", Severity.MEDIUM.value)))
        kind = str(item.get("kind", "budget"))
        findings.append(
            Finding(
                finding_id=_id(kind, item.get("budget_id") or item.get("action_id") or item.get("scope"), item.get("name")),
                control="Cost Management",
                title=str(item.get("name") or "Cost Management assessment"),
                status=status,
                severity=severity,
                scope=str(item.get("scope") or "unknown"),
                subscription_id=item.get("subscription_id"),
                resource_id=item.get("budget_id") or item.get("action_id"),
                recommendation=str(item.get("action") or "Review Cost Management configuration."),
                evidence=[
                    _obs(
                        snapshot,
                        (
                            "Budget configuration, notification values, referenced action groups, "
                            "and readable alert evidence were evaluated."
                            if kind.startswith("budget")
                            else "Cost anomaly scheduled-action configuration was evaluated."
                        ),
                        (
                            "Microsoft.Consumption/budgets and Microsoft.CostManagement/alerts"
                            if kind.startswith("budget")
                            else "Microsoft.CostManagement/scheduledActions"
                        ),
                        item,
                    )
                ],
                references=[
                    REFERENCES[7]["url"]
                    if kind.startswith("budget")
                    else REFERENCES[8]["url"]
                ],
                tags=["cost", kind],
            )
        )
    return findings


def _evaluate_network_auth_and_models(snapshot: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    resources = snapshot.get("resources", []) or []
    private_targets = {
        target.lower()
        for targets in _private_link_map(resources).values()
        for target in targets
    }
    deployments = snapshot.get("ai_details", {}).get("deployments", {}) or {}
    rai_policies = snapshot.get("ai_details", {}).get("rai_policies", {}) or {}

    for resource in resources:
        resource_type = str(resource.get("type", "")).lower()
        if resource_type not in {
            "microsoft.cognitiveservices/accounts",
            "microsoft.search/searchservices",
            "microsoft.machinelearningservices/workspaces",
        }:
            continue
        resource_id = str(resource.get("id"))
        properties = resource.get("properties", {}) or {}
        pna = str(properties.get("publicNetworkAccess", "Unknown"))
        default_action = str(
            (properties.get("networkAcls") or {}).get("defaultAction", "Unknown")
        )
        has_private_endpoint = resource_id.lower() in private_targets
        if pna.lower() == "disabled":
            network_status = ControlStatus.PASS
            network_severity = Severity.INFO
        elif default_action.lower() == "deny":
            network_status = ControlStatus.REVIEW
            network_severity = Severity.MEDIUM
        elif pna.lower() == "enabled":
            network_status = ControlStatus.FAIL
            network_severity = Severity.HIGH
        else:
            network_status = ControlStatus.UNKNOWN
            network_severity = Severity.HIGH
        findings.append(
            Finding(
                finding_id=_id("network", resource_id),
                control="AI network exposure",
                title=f"Network exposure: {resource.get('name')}",
                status=network_status,
                severity=network_severity,
                scope=resource_id,
                subscription_id=resource.get("subscriptionId"),
                resource_id=resource_id,
                recommendation=(
                    "Disable public network access where supported, use approved private endpoints "
                    "and DNS, and verify firewall/default-action rules. A private endpoint alone does "
                    "not establish isolation while public access remains enabled."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Management-plane network properties were inspected.",
                        "Azure Resource Graph resource properties",
                        {
                            "public_network_access": pna,
                            "network_acl_default_action": default_action,
                            "private_endpoint_observed": has_private_endpoint,
                        },
                    ),
                    _inf(
                        snapshot,
                        "A private endpoint is not considered proof of isolation unless public access and firewall behavior support it.",
                        "AIxSec network invariant",
                    ),
                ],
                references=[REFERENCES[12]["url"]],
                tags=["network", "private-endpoint"],
            )
        )

        if resource_type in {
            "microsoft.cognitiveservices/accounts",
            "microsoft.search/searchservices",
        }:
            disable_local = properties.get("disableLocalAuth")
            if disable_local is True:
                auth_status = ControlStatus.PASS
                auth_severity = Severity.INFO
            elif disable_local is False:
                auth_status = ControlStatus.FAIL
                auth_severity = Severity.HIGH
            else:
                auth_status = ControlStatus.UNKNOWN
                auth_severity = Severity.HIGH
            findings.append(
                Finding(
                    finding_id=_id("local-auth", resource_id),
                    control="Keyless authentication",
                    title=f"Local/key authentication: {resource.get('name')}",
                    status=auth_status,
                    severity=auth_severity,
                    scope=resource_id,
                    subscription_id=resource.get("subscriptionId"),
                    resource_id=resource_id,
                    recommendation=(
                        "Use Microsoft Entra authentication and managed identity, then disable local "
                        "key authentication after validating client compatibility. Rotate existing "
                        "keys through an authorized operational process; AIxSec never retrieves them."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "The disableLocalAuth management property was inspected.",
                            "Azure Resource Graph resource properties",
                            {
                                "disable_local_auth": disable_local,
                                "managed_identity": resource.get("identity"),
                            },
                        )
                    ],
                    references=[REFERENCES[13]["url"]],
                    tags=["authentication", "managed-identity", "keys"],
                )
            )

        encryption = properties.get("encryption") or properties.get("encryptionWithCmk")
        findings.append(
            Finding(
                finding_id=_id("cmk", resource_id),
                control="Encryption",
                title=f"Customer-managed key baseline: {resource.get('name')}",
                status=ControlStatus.REVIEW,
                severity=Severity.LOW,
                scope=resource_id,
                subscription_id=resource.get("subscriptionId"),
                resource_id=resource_id,
                recommendation=(
                    "Apply an organization-approved CMK requirement only where business, regulatory, "
                    "or threat-model needs justify it. AIxSec reports configuration but does not "
                    "invent a CMK baseline."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Encryption metadata was inspected.",
                        "Azure Resource Graph resource properties",
                        {"customer_managed_key_metadata": encryption},
                    ),
                    _inf(
                        snapshot,
                        "CMK compliance cannot be determined without an approved baseline.",
                        "AIxSec encryption boundary",
                    ),
                ],
                tags=["encryption", "cmk", "baseline"],
            )
        )

        if resource_type == "microsoft.cognitiveservices/accounts":
            account_deployments = deployments.get(resource_id)
            account_policies = rai_policies.get(resource_id)
            findings.extend(
                _evaluate_model_account(
                    snapshot,
                    resource,
                    account_deployments,
                    account_policies,
                )
            )
    return findings


def _evaluate_apim_gateways(snapshot: dict[str, Any]) -> list[Finding]:
    resources = snapshot.get("resources", []) or []
    apim_resources = [
        resource
        for resource in resources
        if str(resource.get("type", "")).lower()
        == "microsoft.apimanagement/service"
    ]
    relationships = (
        snapshot.get("apim", {}).get("relationships", {}) or {}
    )
    primary_by_id = {
        _normalized_resource_id(resource.get("id")): resource
        for resource in resources
        if str(resource.get("type", "")).lower() in AI_PRIMARY_TYPES
    }
    primary_ids = set(primary_by_id)
    findings: list[Finding] = []
    for resource in apim_resources:
        resource_id = str(resource.get("id", ""))
        network = _apim_network_evidence(resource, resources)
        effective_posture = str(
            network.get("effective_gateway_posture")
            or "INGRESS_UNRESOLVED"
        )
        if effective_posture in {
            "PRIVATE_ENDPOINT_ONLY_INGRESS",
            "PRIVATE_ENDPOINT_WITH_V2_OUTBOUND_INTEGRATION",
        }:
            ingress_status = ControlStatus.PASS
            ingress_severity = Severity.INFO
            ingress_conclusion = (
                "Public ingress is explicitly disabled with an approved Gateway "
                "private endpoint on a supported tier. The observed v2 External mode "
                "is treated as supported outbound VNet integration, not classic "
                "internet-facing injection."
                if effective_posture
                == "PRIVATE_ENDPOINT_WITH_V2_OUTBOUND_INTEGRATION"
                else (
                    "Public ingress is explicitly disabled with an approved Gateway "
                    "private endpoint on a supported tier. Availability, DNS, and "
                    "routing are not verified."
                )
            )
        elif effective_posture == "INTERNAL_VNET_INGRESS":
            ingress_status = ControlStatus.REVIEW
            ingress_severity = Severity.MEDIUM
            ingress_conclusion = (
                "Supported internal virtual-network injection and disabled public access "
                "are observed without an approved Gateway private endpoint. Verify the "
                "effective classic injection path rather than treating the disablement "
                "setting alone as private-endpoint proof."
            )
        elif effective_posture in {
            "PRIVATE_ENDPOINT_TIER_UNVERIFIED",
            "PRIVATE_ENDPOINT_MODE_UNVERIFIED",
            "PRIVATE_ENDPOINT_PUBLIC_SETTING_UNRESOLVED",
        }:
            ingress_status = ControlStatus.UNKNOWN
            ingress_severity = Severity.HIGH
            ingress_conclusion = (
                "Approved Gateway private-endpoint evidence exists, but the public "
                "setting, tier, or virtual-network mode is missing or unsupported for "
                "a private-only ingress conclusion."
            )
        elif (
            effective_posture
            == "CONFLICTING_CLASSIC_VNET_AND_PRIVATE_ENDPOINT"
        ):
            ingress_status = ControlStatus.REVIEW
            ingress_severity = Severity.HIGH
            ingress_conclusion = (
                "Classic Developer/Premium Internal/External injection and an approved "
                "Gateway private endpoint are both reported, an unsupported combination. "
                "Treat the configuration as conflicting until the effective deployment "
                "is verified."
            )
        elif effective_posture == "PUBLIC_DISABLED_PRIVATE_PATH_UNVERIFIED":
            ingress_status = ControlStatus.REVIEW
            ingress_severity = Severity.MEDIUM
            ingress_conclusion = (
                "Public network access is disabled, but an approved Gateway private "
                "endpoint or supported internal injection path was not established from "
                "the retained evidence. Pending or unverified connections are not approved."
            )
        elif effective_posture == "INTERNAL_VNET_WITH_PUBLIC_SETTING_ENABLED":
            ingress_status = ControlStatus.REVIEW
            ingress_severity = Severity.MEDIUM
            ingress_conclusion = (
                "Supported internal virtual-network injection is observed while the "
                "public-network setting is enabled. The effective ingress path requires "
                "verification; public IP metadata alone is not public reachability proof."
            )
        elif effective_posture == "INTERNAL_VNET_PUBLIC_SETTING_UNRESOLVED":
            ingress_status = ControlStatus.REVIEW
            ingress_severity = Severity.MEDIUM
            ingress_conclusion = (
                "Supported internal virtual-network injection is observed, but "
                "publicNetworkAccess is absent or unresolved and is not relabeled as enabled."
            )
        elif effective_posture in {
            "EXTERNAL_VNET_INTERNET_FACING",
            "PUBLIC_ENDPOINT_CONFIGURED",
            "PRIVATE_ENDPOINT_WITH_PUBLIC_INGRESS_ENABLED",
        }:
            ingress_status = ControlStatus.REVIEW
            ingress_severity = Severity.HIGH
            ingress_conclusion = (
                "The gateway is configured for public or external ingress. This is not "
                "proof of unauthenticated reachability; review WAF, authentication, "
                "authorization, IP restrictions, and the intended client path."
            )
        else:
            ingress_status = ControlStatus.UNKNOWN
            ingress_severity = Severity.HIGH
            ingress_conclusion = (
                "API Management ingress configuration is incomplete or unreadable."
            )
        findings.append(
            Finding(
                finding_id=_id("apim-ingress", resource_id),
                control="AI gateway ingress",
                title=f"API Management ingress: {resource.get('name')}",
                status=ingress_status,
                severity=ingress_severity,
                scope=resource_id,
                subscription_id=resource.get("subscriptionId"),
                resource_id=resource_id,
                recommendation=(
                    "Verify the intended client path. Establish and validate a supported "
                    "inbound private path before disabling public access. When public entry "
                    "is intentional, verify WAF and access controls. Outbound VNet integration, "
                    "public IP metadata, and a private AI backend do not determine gateway ingress."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "API Management service networking properties were inspected.",
                        "Azure Resource Graph Microsoft.ApiManagement/service",
                        network,
                    ),
                    _inf(
                        snapshot,
                        ingress_conclusion,
                        "Microsoft API Management networking semantics",
                    ),
                ],
                references=[APIM_NETWORK_REFERENCE],
                tags=["apim", "ai-gateway", "network", "ingress"],
            )
        )

        relationship = _validated_apim_relationship(
            relationships.get(_normalized_resource_id(resource_id)),
            primary_ids,
        )
        matched_ids = [
            resource_id_value
            for resource_id_value in relationship.get(
                "matched_resource_ids",
                [],
            )
            if _normalized_resource_id(resource_id_value) in primary_by_id
        ]
        identity_links = _apim_identity_links(
            snapshot,
            resource,
            primary_ids,
        )
        relationship_state = str(
            relationship.get("relationship_state") or "UNRESOLVED"
        )
        if relationship_state.startswith("DIRECT_AI_BACKEND"):
            relation_status = ControlStatus.REVIEW
            relation_severity = Severity.LOW
            relation_conclusion = (
                "At least one APIM API serviceUrl host exactly matches trusted endpoint "
                "metadata for an inventoried AI resource. This confirms a direct "
                "management-plane relationship, not policy effectiveness or traffic."
            )
        elif relationship_state in {"UNREADABLE", "PARTIAL_UNRESOLVED"}:
            relation_status = ControlStatus.UNKNOWN
            relation_severity = Severity.MEDIUM
            relation_conclusion = (
                "The APIM API relationship read was unavailable or partial, so an AI "
                "gateway role cannot be established or excluded."
            )
        elif identity_links:
            relation_status = ControlStatus.REVIEW
            relation_severity = Severity.LOW
            relation_conclusion = (
                "The APIM managed identity has an exact role-assignment scope on an AI "
                "resource. This supports a possible relationship but does not prove "
                "backend routing or use."
            )
        else:
            relation_status = ControlStatus.REVIEW
            relation_severity = Severity.LOW
            relation_conclusion = (
                "No exact direct endpoint match was retained. Indirect routing, policy "
                "rewrites, pools, or unreadable APIs mean this is unresolved rather than "
                "evidence that APIM is not an AI gateway."
            )
        backend_posture = [
            {
                "resource_id": matched_id,
                "public_network_access": (
                    (
                        primary_by_id[
                            _normalized_resource_id(matched_id)
                        ].get("properties", {})
                        or {}
                    ).get("publicNetworkAccess")
                ),
            }
            for matched_id in matched_ids
        ]
        findings.append(
            Finding(
                finding_id=_id("apim-ai-relationship", resource_id),
                control="AI gateway relationship",
                title=f"API Management AI relationship: {resource.get('name')}",
                status=relation_status,
                severity=relation_severity,
                scope=resource_id,
                subscription_id=resource.get("subscriptionId"),
                resource_id=resource_id,
                recommendation=(
                    "Review the retained relationship evidence and the APIM API/backend "
                    "configuration in the portal. Confirm authentication, authorization, "
                    "rate/token limits, content safety, observability, and backend network "
                    "privacy without exporting APIM policy bodies, credentials, or request data."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Only sanitized relationship counts and exact matched AI resource IDs were retained.",
                        str(
                            relationship.get("evidence_source")
                            or "API Management relationship evidence"
                        ),
                        {
                            "relationship_state": relationship_state,
                            "matched_resource_ids": matched_ids,
                            "api_count_examined": relationship.get(
                                "api_count_examined",
                                0,
                            ),
                            "service_url_host_count": relationship.get(
                                "service_url_host_count",
                                0,
                            ),
                            "complete": relationship.get("complete"),
                            "identity_ai_resource_ids": identity_links,
                            "matched_backend_network_posture": backend_posture,
                        },
                    ),
                    _inf(
                        snapshot,
                        relation_conclusion,
                        "AIxSec APIM relationship boundary",
                    ),
                ],
                references=[APIM_API_REFERENCE, APIM_NETWORK_REFERENCE],
                tags=["apim", "ai-gateway", "relationship"],
            )
        )
    return findings


def _evaluate_model_account(
    snapshot: dict[str, Any],
    resource: dict[str, Any],
    deployments: list[dict[str, Any]] | None,
    policies: list[dict[str, Any]] | None,
) -> list[Finding]:
    resource_id = str(resource.get("id"))
    findings: list[Finding] = []
    deployments_partial = _has_gap(
        snapshot,
        "AI Model Deployments",
        resource_id,
    )
    if deployments is None or (not deployments and deployments_partial):
        return [
            Finding(
                finding_id=_id("models-unavailable", resource_id),
                control="AI model lifecycle",
                title=f"Model deployment evidence unavailable: {resource.get('name')}",
                status=ControlStatus.UNKNOWN,
                severity=Severity.MEDIUM,
                scope=resource_id,
                subscription_id=resource.get("subscriptionId"),
                resource_id=resource_id,
                recommendation=(
                    "Grant the minimum deployment-read permission and rerun. Do not infer that an "
                    "account has no deployed models from an unavailable API."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        (
                            "The deployment collector was unavailable or incomplete and retained no rows."
                        ),
                        "Microsoft.CognitiveServices/accounts/deployments",
                    )
                ],
                references=[REFERENCES[11]["url"]],
                tags=["models", "coverage"],
            )
        ]
    if not deployments:
        findings.append(
            Finding(
                finding_id=_id("models-none", resource_id),
                control="AI model lifecycle",
                title=f"No model deployment was observed: {resource.get('name')}",
                status=ControlStatus.NOT_APPLICABLE,
                severity=Severity.INFO,
                scope=resource_id,
                subscription_id=resource.get("subscriptionId"),
                resource_id=resource_id,
                recommendation="Retain this evidence and continue periodic inventory.",
                evidence=[
                    _obs(
                        snapshot,
                        "The readable deployment collection was empty.",
                        "Microsoft.CognitiveServices/accounts/deployments",
                    )
                ],
                references=[REFERENCES[11]["url"]],
                tags=["models"],
            )
        )
        return findings

    policy_by_name = {
        str(item.get("name")): item for item in policies or [] if item.get("name")
    }
    for deployment in deployments:
        properties = deployment.get("properties", {}) or {}
        model = properties.get("model", {}) or {}
        policy_name = properties.get("raiPolicyName")
        policy = policy_by_name.get(str(policy_name))
        findings.append(
            Finding(
                finding_id=_id("model", deployment.get("id")),
                control="AI model lifecycle",
                title=f"Review model lifecycle: {deployment.get('name')}",
                status=ControlStatus.REVIEW,
                severity=Severity.MEDIUM,
                scope=resource_id,
                subscription_id=resource.get("subscriptionId"),
                resource_id=deployment.get("id"),
                recommendation=(
                    "Confirm the model/version remains supported, has an owner and retirement plan, "
                    "and uses the approved RAI/content-filter policy. Validate prompt shields and "
                    "content filters with service-specific tests; metadata does not prove runtime "
                    "effectiveness."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "A model deployment and its configured RAI policy reference were observed.",
                        "Microsoft.CognitiveServices/accounts/deployments",
                        {
                            "model_format": model.get("format"),
                            "model_name": model.get("name"),
                            "model_version": model.get("version"),
                            "provisioning_state": properties.get("provisioningState"),
                            "rai_policy_name": policy_name,
                            "rai_policy_readable": policy is not None,
                            "content_filters": (
                                policy.get("properties", {}).get("contentFilters")
                                if policy
                                else None
                            ),
                        },
                    ),
                    _inf(
                        snapshot,
                        "Lifecycle support and runtime safety behavior require catalog and functional validation.",
                        "AIxSec model metadata boundary",
                    ),
                ],
                references=[REFERENCES[11]["url"]],
                tags=["models", "rai", "content-filter"],
            )
        )
    policies_partial = _has_gap(snapshot, "AI RAI Policies", resource_id)
    if policies is None or (not policies and policies_partial):
        findings.append(
            Finding(
                finding_id=_id("rai-unavailable", resource_id),
                control="Responsible AI configuration",
                title=f"RAI policy evidence unavailable: {resource.get('name')}",
                status=ControlStatus.UNKNOWN,
                severity=Severity.HIGH,
                scope=resource_id,
                subscription_id=resource.get("subscriptionId"),
                resource_id=resource_id,
                recommendation="Grant read access to RAI policy metadata and rerun.",
                evidence=[
                    _obs(
                        snapshot,
                        "The RAI policy collector did not return a readable result.",
                        "Microsoft.CognitiveServices/accounts/raiPolicies",
                    )
                ],
                tags=["rai", "coverage"],
            )
        )
    return findings


def _evaluate_monitoring(snapshot: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    monitor = snapshot.get("monitor", {}) or {}
    diagnostics = monitor.get("diagnostic_settings", {}) or {}
    diagnostic_categories = monitor.get("diagnostic_categories", {}) or {}
    primary_resources = [
        item
        for item in snapshot.get("resources", []) or []
        if str(item.get("type", "")).lower() in AI_PRIMARY_TYPES
    ]
    for resource in primary_resources:
        resource_id = str(resource.get("id"))
        settings = diagnostics.get(resource_id)
        enabled = _enabled_log_destinations(settings or [])
        categories = diagnostic_categories.get(resource_id)
        comparison = _diagnostic_category_comparison(categories, settings)
        settings_partial = _has_gap(
            snapshot,
            "AI Resource Diagnostic Settings",
            resource_id,
        )
        if settings is None or (not settings and settings_partial):
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
        elif (
            enabled
            and not comparison["missing_security_categories"]
            and not (
                comparison["blanket_all_logs_enabled"]
                and comparison["sensitive_payload_categories"]
            )
        ):
            status = ControlStatus.PASS
            severity = Severity.INFO
        elif enabled:
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
        else:
            status = ControlStatus.FAIL
            severity = Severity.HIGH
        findings.append(
            Finding(
                finding_id=_id("diagnostics", resource_id),
                control="Security logging",
                title=f"Diagnostic logging: {resource.get('name')}",
                status=status,
                severity=severity,
                scope=resource_id,
                subscription_id=resource.get("subscriptionId"),
                resource_id=resource_id,
                recommendation=(
                    "Route supported audit, usage, managed-network, and other security-relevant "
                    "categories to an approved destination. Prefer targeted categories or an audit "
                    "category group; do not enable sensitive request/response payload logging by "
                    "default. Confirm retention, access controls, ingestion, and alert queries. "
                    "AIxSec never collects prompt, document, or response content."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Diagnostic settings and enabled log destinations were inspected.",
                        "Microsoft.Insights/diagnosticSettings",
                        {
                            "readable": settings is not None,
                            "setting_count": len(settings or []),
                            "enabled_log_destinations": enabled,
                            "supported_security_categories": comparison[
                                "supported_security_categories"
                            ],
                            "enabled_categories": comparison["enabled_categories"],
                            "missing_security_categories": comparison[
                                "missing_security_categories"
                            ],
                            "blanket_all_logs_enabled": comparison[
                                "blanket_all_logs_enabled"
                            ],
                            "sensitive_payload_categories_not_required": comparison[
                                "sensitive_payload_categories"
                            ],
                        },
                    )
                ],
                references=[REFERENCES[9]["url"]],
                tags=["monitoring", "diagnostics"],
            )
        )

    for subscription in snapshot.get("subscriptions", []) or []:
        subscription_id = str(subscription.get("subscriptionId"))
        scope = f"/subscriptions/{subscription_id}"
        subscription_settings = diagnostics.get(scope)
        enabled = _enabled_log_destinations(subscription_settings or [])
        subscription_comparison = _diagnostic_category_comparison(
            diagnostic_categories.get(scope),
            subscription_settings,
        )
        subscription_partial = _has_gap(
            snapshot,
            "Subscription Activity Log Diagnostic Settings",
            scope,
        )
        status = (
            ControlStatus.UNKNOWN
            if subscription_settings is None
            or (not subscription_settings and subscription_partial)
            else ControlStatus.PASS
            if enabled
            else ControlStatus.FAIL
        )
        findings.append(
            Finding(
                finding_id=_id("activity-export", subscription_id),
                control="Security logging",
                title=f"Activity Log export: {subscription.get('displayName') or subscription_id}",
                status=status,
                severity=Severity.INFO if status == ControlStatus.PASS else Severity.HIGH,
                scope=scope,
                subscription_id=subscription_id,
                recommendation=(
                    "Export Activity Log categories to an approved destination when retention beyond "
                    "the native 90-day window or centralized detection is required."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Subscription diagnostic settings were inspected.",
                        "Microsoft.Insights/diagnosticSettings",
                        {
                            "readable": subscription_settings is not None,
                            "enabled_log_destinations": enabled,
                            "supported_security_categories": subscription_comparison[
                                "supported_security_categories"
                            ],
                            "missing_security_categories": subscription_comparison[
                                "missing_security_categories"
                            ],
                        },
                    )
                ],
                references=[
                    "https://learn.microsoft.com/azure/azure-monitor/fundamentals/activity-log"
                ],
                tags=["monitoring", "activity-log", "retention"],
            )
        )

        alert_items = (
            (monitor.get("activity_log_alerts", {}) or {}).get(subscription_id) or []
        )
        query_items = (
            (monitor.get("scheduled_query_rules", {}) or {}).get(subscription_id) or []
        )
        alert_text = json.dumps([alert_items, query_items]).lower()
        detected_categories = [
            category
            for category, terms in {
                "privilege changes": (
                    "microsoft.authorization/roleassignments/write",
                    "role assignment",
                ),
                "policy changes": (
                    "microsoft.authorization/policyassignments/write",
                    "policy assignment",
                ),
                "AI resource or deployment creation": (
                    "microsoft.cognitiveservices/accounts",
                    "deployments/write",
                    "machinelearningservices",
                ),
            }.items()
            if any(term in alert_text for term in terms)
        ]
        alert_configuration_partial = _has_gap(
            snapshot,
            "Activity Log Alerts",
            scope,
        ) or _has_gap(
            snapshot,
            "Scheduled Query Rules",
            scope,
        )
        findings.append(
            Finding(
                finding_id=_id("security-alerts", subscription_id),
                control="Security monitoring",
                title=f"Privilege, policy, and AI resource alerts: {subscription.get('displayName') or subscription_id}",
                status=(
                    ControlStatus.REVIEW
                    if detected_categories
                    else ControlStatus.UNKNOWN
                    if alert_configuration_partial
                    else ControlStatus.FAIL
                ),
                severity=(
                    Severity.MEDIUM
                    if detected_categories
                    else Severity.HIGH
                ),
                scope=scope,
                subscription_id=subscription_id,
                recommendation=(
                    "Create enabled alerts for privileged role changes, policy changes, unexpected "
                    "AI/GPU resource creation, risky sign-ins, and abnormal AI consumption. Verify "
                    "action-group ownership and delivery separately."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Activity Log and scheduled-query rule configuration was inspected.",
                        "Microsoft.Insights alert resources",
                        {
                            "activity_log_alert_count": len(alert_items),
                            "scheduled_query_rule_count": len(query_items),
                            "matched_categories": detected_categories,
                        },
                    ),
                    _inf(
                        snapshot,
                        "String-level configuration matching cannot prove query correctness or delivery.",
                        "AIxSec monitoring boundary",
                    ),
                ],
                tags=["monitoring", "alerts"],
            )
        )

        events = (monitor.get("activity_events", {}) or {}).get(subscription_id)
        interesting = [
            event for event in events or [] if _interesting_activity_event(event)
        ]
        if interesting:
            findings.append(
                Finding(
                    finding_id=_id("activity-review", subscription_id),
                    control="Security monitoring",
                    title=f"Review {len(interesting)} privileged or AI-related Activity Log event(s)",
                    status=ControlStatus.REVIEW,
                    severity=Severity.MEDIUM,
                    scope=scope,
                    subscription_id=subscription_id,
                    recommendation=(
                        "Correlate the observed operations with approved change records and identity "
                        "risk. An operation match is not itself proof of compromise."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "Privileged, policy, or AI-related management operations occurred in the lookback window.",
                            "Azure Activity Log",
                            {
                                "event_count": len(interesting),
                                "events": [
                                    {
                                        "timestamp": item.get("eventTimestamp"),
                                        "operation": _nested_display(item.get("operationName")),
                                        "status": _nested_display(item.get("status")),
                                        "resource_id": item.get("resourceId"),
                                        "correlation_id": item.get("correlationId"),
                                    }
                                    for item in interesting
                                ],
                            },
                        )
                    ],
                    tags=["monitoring", "activity-log", "change-review"],
                )
            )
    return findings


def _evaluate_sentinel(snapshot: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    sentinel = snapshot.get("sentinel", {}) or {}
    workspaces = sentinel.get("workspaces", {}) or {}
    routes = sentinel.get("routes", []) or []
    if not workspaces:
        findings.append(
            Finding(
                finding_id="sentinel-workspaces-none",
                control="Microsoft Sentinel",
                title="No readable Log Analytics workspace was available for Sentinel assessment",
                status=ControlStatus.UNKNOWN,
                severity=Severity.HIGH,
                scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                recommendation=(
                    "Confirm whether AI and identity telemetry is intentionally routed to Microsoft "
                    "Sentinel, another SIEM, or neither. Grant read/query access only to the approved "
                    "workspace and rerun."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "No workspace configuration was readable in the Sentinel collection.",
                        "Microsoft.OperationalInsights/workspaces",
                    )
                ],
                references=[REFERENCES[15]["url"], REFERENCES[16]["url"]],
                tags=["sentinel", "coverage"],
            )
        )

    known_workspace_ids = {item.lower() for item in workspaces}
    for route in routes:
        workspace_id = str(route.get("workspace_id", ""))
        if not workspace_id or workspace_id.lower() in known_workspace_ids:
            continue
        source_id = str(route.get("source_id", "unknown"))
        findings.append(
            Finding(
                finding_id=_id(
                    "sentinel-route-workspace-unavailable",
                    source_id,
                    workspace_id,
                    str(route.get("setting_id") or ""),
                    ",".join(route.get("enabled_categories", []) or []),
                    ",".join(route.get("enabled_category_groups", []) or []),
                ),
                control="Sentinel ingestion",
                title=f"Configured diagnostic workspace was not assessed: {_resource_name(workspace_id)}",
                status=ControlStatus.UNKNOWN,
                severity=Severity.HIGH,
                scope=source_id,
                subscription_id=_subscription_id(source_id),
                resource_id=source_id,
                recommendation=(
                    "Review the recorded destination decision, then confirm the exact workspace "
                    "ID, subscription state, active tenant, access, Sentinel onboarding, table "
                    "plan, and ingestion. A configured destination that cannot be assessed is not "
                    "credited as working."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "A diagnostic setting references a workspace absent from the readable workspace inventory.",
                        "Microsoft.Insights/diagnosticSettings and workspace inventory",
                        {
                            "workspace_id": workspace_id,
                            "setting_id": route.get("setting_id"),
                            "destination_status": route.get(
                                "destination_status"
                            ),
                            "destination_reason": route.get(
                                "destination_reason"
                            ),
                            "external_destination": route.get(
                                "external_destination"
                            ),
                            "enabled_categories": route.get(
                                "enabled_categories",
                                [],
                            ),
                            "enabled_category_groups": route.get(
                                "enabled_category_groups",
                                [],
                            ),
                        },
                    )
                ],
                tags=["sentinel", "ingestion", "cross-subscription", "coverage"],
            )
        )

    for workspace_id, workspace in sorted(workspaces.items()):
        onboarding = (sentinel.get("onboarding", {}) or {}).get(workspace_id)
        workspace_routes = [
            item
            for item in routes
            if str(item.get("workspace_id", "")).lower() == workspace_id.lower()
        ]
        tables = _mapping_value(sentinel.get("tables", {}) or {}, workspace_id)
        ingestion = _mapping_value(
            sentinel.get("ingestion", {}) or {},
            workspace_id,
        )
        skipped_tables = _mapping_value(
            sentinel.get("ingestion_skipped_tables", {}) or {},
            workspace_id,
        )
        health = _mapping_value(sentinel.get("health", {}) or {}, workspace_id)
        connectors = _mapping_value(
            sentinel.get("data_connectors", {}) or {},
            workspace_id,
        )
        rules = _mapping_value(
            sentinel.get("alert_rules", {}) or {},
            workspace_id,
        )
        onboarded = bool(onboarding)
        if onboarding is None:
            findings.append(
                Finding(
                    finding_id=_id("sentinel-onboarding-unknown", workspace_id),
                    control="Microsoft Sentinel",
                    title=f"Sentinel onboarding is unreadable: {workspace.get('name') or workspace_id}",
                    status=ControlStatus.UNKNOWN,
                    severity=Severity.HIGH,
                    scope=workspace_id,
                    subscription_id=_subscription_id(workspace_id),
                    resource_id=workspace_id,
                    recommendation=(
                        "Verify Microsoft.SecurityInsights onboarding read access. Do not infer that "
                        "a Log Analytics workspace is Sentinel-enabled from diagnostic routing alone."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "The onboardingStates API did not return a readable result.",
                            "Microsoft.SecurityInsights/onboardingStates",
                        )
                    ],
                    references=[REFERENCES[15]["url"]],
                    tags=["sentinel", "onboarding", "coverage"],
                )
            )
        elif not onboarded:
            onboarding_partial = _has_gap(
                snapshot,
                "Microsoft Sentinel Onboarding",
                workspace_id,
            )
            findings.append(
                Finding(
                    finding_id=_id("sentinel-not-onboarded", workspace_id),
                    control="Microsoft Sentinel",
                    title=f"Workspace is not onboarded to Microsoft Sentinel: {workspace.get('name') or workspace_id}",
                    status=(
                        ControlStatus.UNKNOWN
                        if onboarding_partial
                        else ControlStatus.REVIEW
                        if workspace_routes
                        else ControlStatus.NOT_APPLICABLE
                    ),
                    severity=(
                        Severity.HIGH
                        if onboarding_partial
                        else Severity.MEDIUM
                        if workspace_routes
                        else Severity.INFO
                    ),
                    scope=workspace_id,
                    subscription_id=_subscription_id(workspace_id),
                    resource_id=workspace_id,
                    recommendation=(
                        "If this workspace is the approved SIEM destination, onboard Sentinel and "
                        "configure connectors/rules. If another SIEM is authoritative, document and "
                        "verify that route instead."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "No Sentinel onboarding state was returned for the workspace.",
                            "Microsoft.SecurityInsights/onboardingStates",
                            {
                                "diagnostic_route_count": len(workspace_routes),
                            },
                        )
                    ],
                    tags=["sentinel", "onboarding"],
                )
            )

        findings.extend(
            _evaluate_sentinel_routes(
                snapshot,
                workspace_id,
                workspace_routes,
                ingestion,
                skipped_tables,
            )
        )
        findings.extend(
            _evaluate_workspace_retention(
                snapshot,
                workspace_id,
                tables,
            )
        )
        findings.extend(_evaluate_workspace_data_exports(snapshot, workspace_id))
        if onboarded:
            findings.extend(
                _evaluate_sentinel_connectors(
                    snapshot,
                    workspace_id,
                    workspace,
                    connectors,
                    health,
                )
            )
            findings.extend(
                _evaluate_sentinel_rules(
                    snapshot,
                    workspace_id,
                    workspace,
                    rules,
                    health,
                    ingestion,
                )
            )
    return findings


def _evaluate_sentinel_connectors(
    snapshot: dict[str, Any],
    workspace_id: str,
    workspace: dict[str, Any],
    connectors: list[dict[str, Any]] | None,
    health: list[dict[str, Any]] | None,
) -> list[Finding]:
    connector_partial = _has_gap(
        snapshot,
        "Microsoft Sentinel Data Connectors",
        workspace_id,
    )
    health_partial = _has_gap(
        snapshot,
        "Microsoft Sentinel Health",
        workspace_id,
    )
    if connectors is None:
        status = ControlStatus.UNKNOWN
        severity = Severity.HIGH
        kinds: list[str] = []
        health_rows: list[dict[str, Any]] = []
    else:
        kinds = sorted({str(item.get("kind") or item.get("name")) for item in connectors})
        health_rows = [
            row
            for row in health or []
            if "connector" in (
                str(row.get("ResourceType", "")) + str(row.get("ResourceKind", ""))
            ).lower()
        ]
        failure_count = sum(_as_int(row.get("FailureCount")) for row in health_rows)
        if failure_count:
            status = ControlStatus.FAIL
            severity = Severity.HIGH
        elif connector_partial or health_partial:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
        elif health is None:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
        elif health_rows:
            status = ControlStatus.PASS
            severity = Severity.INFO
        else:
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
    return [
        Finding(
            finding_id=_id("sentinel-connectors", workspace_id),
            control="Microsoft Sentinel",
            title=f"Sentinel connector configuration and health: {workspace.get('name') or workspace_id}",
            status=status,
            severity=severity,
            scope=workspace_id,
            subscription_id=_subscription_id(workspace_id),
            resource_id=workspace_id,
            recommendation=(
                "Confirm Azure Activity, Microsoft Entra, Defender, and applicable AI telemetry "
                "connectors are configured for the approved workspace. Use SentinelHealth to verify "
                "operation; configured connectors without health telemetry remain unverified."
            ),
            evidence=[
                _obs(
                    snapshot,
                    "Connector configuration and aggregate SentinelHealth rows were correlated.",
                    "Microsoft.SecurityInsights/dataConnectors and SentinelHealth",
                    {
                        "connector_count": len(connectors or []),
                        "connector_kinds": kinds,
                        "health_readable": health is not None,
                        "health_row_count": len(health_rows),
                        "health_failure_count": sum(
                            _as_int(row.get("FailureCount")) for row in health_rows
                        ),
                        "connector_collection_partial": connector_partial,
                        "health_query_partial": health_partial,
                        "connector_secrets_collected": False,
                    },
                )
            ],
            references=[REFERENCES[16]["url"]],
            tags=["sentinel", "connectors", "health"],
        )
    ]


def _evaluate_sentinel_routes(
    snapshot: dict[str, Any],
    workspace_id: str,
    routes: list[dict[str, Any]],
    ingestion: list[dict[str, Any]] | None,
    skipped_tables: list[dict[str, Any]] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    for route in routes:
        source_id = str(route.get("source_id"))
        matched = _matching_ingestion_rows(
            source_id,
            ingestion or [],
            route=route,
        )
        enabled_categories = [
            str(value)
            for value in route.get("enabled_categories", []) or []
            if value
        ]
        enabled_category_groups = [
            str(value)
            for value in route.get("enabled_category_groups", []) or []
            if value
        ]
        matched_categories = sorted(
            category
            for category in enabled_categories
            if any(_row_matches_category(row, category) for row in matched)
        )
        unverified_categories = sorted(
            set(enabled_categories) - set(matched_categories)
        )
        source_route_count = sum(
            str(item.get("source_id") or "").strip().rstrip("/").lower()
            == source_id.strip().rstrip("/").lower()
            for item in routes
        )
        exact_category_evidence = bool(enabled_categories) and not (
            unverified_categories or enabled_category_groups
        )
        route_attribution_ambiguous = (
            source_route_count > 1 or not exact_category_evidence
        )
        workspace_has_data = bool(ingestion)
        lag_seconds = None
        latest_timestamp_difference_seconds = None
        skipped_table_names = {
            str(item.get("name") or "").lower()
            for item in skipped_tables or []
            if item.get("name")
        }
        route_expected_tables = {
            DIAGNOSTIC_CATEGORY_TABLES[category]
            for category in (
                value.lower() for value in enabled_categories
            )
            if category in DIAGNOSTIC_CATEGORY_TABLES
        }
        source_subscription_id = _subscription_id(source_id)
        if (
            source_subscription_id
            and source_id.strip().rstrip("/").lower()
            == f"/subscriptions/{source_subscription_id}".lower()
        ):
            route_expected_tables.add("azureactivity")
        elif (
            enabled_category_groups
            or any(
                category.lower() not in DIAGNOSTIC_CATEGORY_TABLES
                for category in enabled_categories
            )
        ):
            route_expected_tables.add("azurediagnostics")
        unqueried_route_tables = sorted(
            route_expected_tables.intersection(skipped_table_names)
        )
        latest_event, event_age_seconds = _latest_observed_time(
            snapshot,
            matched,
            "LastEvent",
        )
        latest_arrival, arrival_age_seconds = _latest_observed_time(
            snapshot,
            matched,
            "LastArrival",
        )
        query_partial = _has_gap(
            snapshot,
            "Log Analytics Aggregate Ingestion",
            workspace_id,
        )
        diagnostic_component = (
            "Subscription Activity Log Diagnostic Settings"
            if source_subscription_id
            and source_id.strip().rstrip("/").lower()
            == f"/subscriptions/{source_subscription_id}".lower()
            else "AI Resource Diagnostic Settings"
        )
        diagnostic_partial = _has_gap(
            snapshot,
            diagnostic_component,
            source_id,
        )
        if ingestion is None:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
            interpretation = "The workspace query was unavailable."
        elif diagnostic_partial:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
            interpretation = (
                "Diagnostic-setting collection for this exact source was partial; "
                "the retained route cannot establish a unique complete setting."
            )
        elif query_partial:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
            interpretation = (
                "The source-restricted workspace query was partial or failed; retained "
                "aggregate rows are disclosed but do not establish complete route evidence."
            )
        elif unqueried_route_tables:
            status = ControlStatus.UNKNOWN
            severity = Severity.MEDIUM
            interpretation = (
                "The route includes a Basic, Auxiliary, or unreported-plan table that "
                "AIxSec did not query through the billed /search endpoint. Other Analytics "
                "table evidence is retained without claiming complete route verification."
            )
        elif matched:
            lag_seconds = max(
                (
                    _ingestion_lag_seconds(row)
                    for row in matched
                    if _ingestion_lag_seconds(row) is not None
                ),
                default=None,
            )
            latest_timestamp_difference_seconds = max(
                (
                    _latest_timestamp_difference_seconds(row)
                    for row in matched
                    if _latest_timestamp_difference_seconds(row) is not None
                ),
                default=None,
            )
            if route_attribution_ambiguous:
                status = ControlStatus.REVIEW
                severity = Severity.MEDIUM
                interpretation = (
                    "Aggregate telemetry matched the exact source, but setting/category "
                    "attribution is not unique. It is not credited as proof that this "
                    "specific diagnostic route delivered the row."
                )
            else:
                status = ControlStatus.PASS
                severity = Severity.INFO
                interpretation = (
                    "Aggregate telemetry was attributed to the exact configured source and "
                    "enabled category within the requested lookback. Event freshness and "
                    "ingestion delay are reported separately without an invented threshold."
                )
        elif workspace_has_data:
            status = ControlStatus.REVIEW
            severity = Severity.HIGH
            interpretation = (
                "The shared workspace has recent data, but no aggregate row matched this source ID; "
                "other-source data is not credited to the configured route."
            )
        else:
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
            interpretation = (
                "The diagnostic route is enabled but no recent aggregate data was observed. "
                "This can be a quiet workload, ingestion gap, wrong workspace, or retention issue."
            )
        matching_rows_evidence = (
            None
            if ingestion is None or unqueried_route_tables
            else matched
        )
        findings.append(
            Finding(
                finding_id=_id(
                    "sentinel-route",
                    source_id,
                    workspace_id,
                    str(route.get("setting_id") or ""),
                    ",".join(route.get("enabled_categories", []) or []),
                    ",".join(route.get("enabled_category_groups", []) or []),
                ),
                control="Sentinel ingestion",
                title=f"Diagnostic route ingestion: {_resource_name(source_id)}",
                status=status,
                severity=severity,
                scope=source_id,
                subscription_id=_subscription_id(source_id),
                resource_id=source_id,
                recommendation=(
                    "Generate a safe, expected management-plane event or wait for normal workload "
                    "activity, then verify the source-specific aggregate count, last event, arrival "
                    "time, workspace route, table plan, and retention. Do not enable sensitive "
                    "request/response logging solely to make this check pass."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        interpretation,
                        "Aggregate-only Log Analytics query",
                        {
                            "workspace_id": workspace_id,
                            "diagnostic_setting_id": route.get("setting_id"),
                            "matching_rows": matching_rows_evidence,
                            "workspace_has_any_relevant_data": workspace_has_data,
                            "source_route_count": source_route_count,
                            "exact_category_evidence": exact_category_evidence,
                            "route_attribution_ambiguous": route_attribution_ambiguous,
                            "matched_enabled_categories": matched_categories,
                            "unverified_enabled_categories": unverified_categories,
                            "unverified_category_groups": enabled_category_groups,
                            "maximum_event_ingestion_lag_seconds": lag_seconds,
                            "latest_arrival_minus_latest_event_seconds": (
                                latest_timestamp_difference_seconds
                            ),
                            "latest_event_timestamp": latest_event,
                            "latest_event_age_seconds": event_age_seconds,
                            "latest_arrival_timestamp": latest_arrival,
                            "latest_arrival_age_seconds": arrival_age_seconds,
                            "query_partial": query_partial,
                            "diagnostic_settings_partial": diagnostic_partial,
                            "workspace_tables_not_queried": skipped_tables or [],
                            "route_tables_not_queried": unqueried_route_tables,
                            "billed_search_query_executed": False,
                            "destination_status": route.get(
                                "destination_status"
                            ),
                            "destination_reason": route.get(
                                "destination_reason"
                            ),
                            "external_destination": route.get(
                                "external_destination"
                            ),
                            "enabled_categories": route.get(
                                "enabled_categories",
                                [],
                            ),
                            "enabled_category_groups": route.get(
                                "enabled_category_groups",
                                [],
                            ),
                            "telemetry_payload_collected": False,
                        },
                    )
                ],
                references=[REFERENCES[17]["url"]],
                tags=["sentinel", "ingestion", "diagnostics"],
            )
        )
    return findings


def _evaluate_sentinel_rules(
    snapshot: dict[str, Any],
    workspace_id: str,
    workspace: dict[str, Any],
    rules: list[dict[str, Any]] | None,
    health: list[dict[str, Any]] | None,
    ingestion: list[dict[str, Any]] | None,
) -> list[Finding]:
    if rules is None:
        return [
            Finding(
                finding_id=_id("sentinel-rules-unavailable", workspace_id),
                control="Sentinel analytics",
                title=f"Analytics rule inventory is unavailable: {workspace.get('name') or workspace_id}",
                status=ControlStatus.UNKNOWN,
                severity=Severity.HIGH,
                scope=workspace_id,
                subscription_id=_subscription_id(workspace_id),
                resource_id=workspace_id,
                recommendation="Grant read access to Microsoft.SecurityInsights/alertRules and rerun.",
                evidence=[
                    _obs(
                        snapshot,
                        "The alertRules API did not return a readable result.",
                        "Microsoft.SecurityInsights/alertRules",
                    )
                ],
                references=[REFERENCES[15]["url"]],
                tags=["sentinel", "rules", "coverage"],
            )
        ]
    if not rules:
        rules_partial = _has_gap(
            snapshot,
            "Microsoft Sentinel Analytics Rules",
            workspace_id,
        )
        return [
            Finding(
                finding_id=_id("sentinel-rules-none", workspace_id),
                control="Sentinel analytics",
                title=f"No Sentinel analytics rule was observed: {workspace.get('name') or workspace_id}",
                status=(
                    ControlStatus.UNKNOWN
                    if rules_partial
                    else ControlStatus.REVIEW
                ),
                severity=Severity.HIGH,
                scope=workspace_id,
                subscription_id=_subscription_id(workspace_id),
                resource_id=workspace_id,
                recommendation=(
                    "Define detections for privileged changes, risky identities, unexpected AI/GPU "
                    "creation, abnormal AI consumption, and relevant AI service threats."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        (
                            "The alertRules collection was partial and retained no rows."
                            if rules_partial
                            else "The complete readable alertRules collection was empty."
                        ),
                        "Microsoft.SecurityInsights/alertRules",
                    )
                ],
                tags=["sentinel", "rules"],
            )
        ]

    findings: list[Finding] = []
    ingestion_partial = _has_gap(
        snapshot,
        "Log Analytics Aggregate Ingestion",
        workspace_id,
    )
    rules_partial = _has_gap(
        snapshot,
        "Microsoft Sentinel Analytics Rules",
        workspace_id,
    )
    health_partial = _has_gap(
        snapshot,
        "Microsoft Sentinel Health",
        workspace_id,
    )
    for rule in rules:
        properties = rule.get("properties", {}) or {}
        rule_id = str(rule.get("id", ""))
        rule_name = str(rule.get("name") or properties.get("displayName") or rule_id)
        kind = str(rule.get("kind", "Unknown"))
        enabled = bool(properties.get("enabled", True))
        matching_health = _matching_sentinel_health(rule, health or [])
        health_failures = sum(
            _as_int(row.get("FailureCount")) for row in matching_health
        )
        workspace_has_data = bool(ingestion)
        reasons: list[str] = []
        status = ControlStatus.REVIEW
        severity = Severity.MEDIUM
        schedule_data: dict[str, Any] = {}

        if not enabled:
            status = ControlStatus.FAIL
            severity = Severity.HIGH
            reasons.append("Rule is disabled.")
        if kind.lower() == "scheduled":
            frequency_seconds = _duration_seconds(properties.get("queryFrequency"))
            period_seconds = _duration_seconds(properties.get("queryPeriod"))
            schedule_data = {
                "query_frequency": properties.get("queryFrequency"),
                "query_period": properties.get("queryPeriod"),
                "five_minute_ingestion_buffer_seconds": 300,
                "suppression_enabled": properties.get("suppressionEnabled"),
                "suppression_duration": properties.get("suppressionDuration"),
                "create_incident": (
                    properties.get("incidentConfiguration", {}).get("createIncident")
                ),
            }
            if (
                frequency_seconds is not None
                and period_seconds is not None
                and period_seconds < frequency_seconds
            ):
                status = ControlStatus.FAIL
                severity = Severity.HIGH
                reasons.append("Query period is shorter than query frequency and creates a schedule gap.")
            elif (
                frequency_seconds is not None
                and period_seconds is not None
                and period_seconds < frequency_seconds + 300
            ):
                if status != ControlStatus.FAIL:
                    status = ControlStatus.REVIEW
                    severity = Severity.MEDIUM
                reasons.append(
                    "Query period does not include a five-minute ingestion-delay buffer; source-specific delay may create blind spots."
                )
            if properties.get("incidentConfiguration", {}).get("createIncident") is False:
                if status != ControlStatus.FAIL:
                    status = ControlStatus.REVIEW
                reasons.append("Incident creation is disabled.")
        elif kind.lower() == "nrt":
            schedule_data = {"mode": "Near-real-time; scheduled period checks do not apply."}
        else:
            schedule_data = {
                "mode": (
                    "Non-scheduled rule kind; frequency, lookback, and schedule-gap checks "
                    "do not apply."
                )
            }

        if health is None:
            if status != ControlStatus.FAIL:
                status = ControlStatus.UNKNOWN
                severity = Severity.HIGH
            reasons.append("SentinelHealth is unavailable; execution success is unverified.")
        elif health_failures:
            status = ControlStatus.FAIL
            severity = Severity.HIGH
            reasons.append("SentinelHealth reported one or more failures.")
        elif not matching_health:
            if status != ControlStatus.FAIL:
                status = ControlStatus.REVIEW
            reasons.append("No matching SentinelHealth row was observed in the lookback window.")
        elif status == ControlStatus.REVIEW and enabled and workspace_has_data and not reasons:
            status = ControlStatus.PASS
            severity = Severity.INFO
        elif enabled and matching_health and workspace_has_data and not any(
            "gap" in reason.lower() or "disabled" in reason.lower()
            for reason in reasons
        ):
            status = ControlStatus.PASS
            severity = Severity.INFO
        if ingestion_partial or rules_partial or health_partial:
            if status != ControlStatus.FAIL:
                status = ControlStatus.UNKNOWN
                severity = Severity.HIGH
            reasons.append(
                "One or more rule, ingestion, or SentinelHealth sources were partial; "
                "retained rows cannot establish complete execution evidence."
            )
        if not workspace_has_data and status == ControlStatus.PASS:
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
            reasons.append(
                "No recent relevant workspace ingestion was observed; a healthy rule can still be starved of data."
            )

        findings.append(
            Finding(
                finding_id=_id("sentinel-rule", rule_id or rule_name),
                control="Sentinel analytics",
                title=f"{kind} rule: {properties.get('displayName') or rule_name}",
                status=status,
                severity=severity,
                scope=workspace_id,
                subscription_id=_subscription_id(workspace_id),
                resource_id=rule_id or workspace_id,
                recommendation=(
                    "Enable the rule, eliminate schedule gaps, include source-specific ingestion "
                    "delay in lookback, review suppression and incident grouping, confirm recent "
                    "source data, and verify execution in SentinelHealth. Saved rule KQL and event "
                    "payloads are intentionally excluded from this report."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Rule configuration was correlated with aggregate ingestion and SentinelHealth.",
                        "Microsoft.SecurityInsights/alertRules and SentinelHealth",
                        {
                            "kind": kind,
                            "enabled": enabled,
                            "schedule": schedule_data,
                            "health_readable": health is not None,
                            "matching_health_rows": matching_health,
                            "health_failure_count": health_failures,
                            "workspace_has_recent_relevant_ingestion": workspace_has_data,
                            "ingestion_query_partial": ingestion_partial,
                            "rule_collection_partial": rules_partial,
                            "health_query_partial": health_partial,
                            "evaluation_reasons": reasons,
                            "saved_rule_query_collected": False,
                        },
                    )
                ],
                references=[REFERENCES[15]["url"], REFERENCES[17]["url"]],
                tags=["sentinel", "analytics-rule", kind.lower()],
            )
        )
    return findings


def _evaluate_workspace_retention(
    snapshot: dict[str, Any],
    workspace_id: str,
    tables: list[dict[str, Any]] | None,
) -> list[Finding]:
    lookback = int(snapshot.get("metadata", {}).get("lookback_days", 30) or 30)
    workspaces = snapshot.get("sentinel", {}).get("workspaces", {}) or {}
    workspace = _mapping_value(workspaces, workspace_id) or {}
    workspace_properties = workspace.get("properties", {}) or {}
    workspace_default = _positive_days(workspace_properties.get("retentionInDays"))
    workspace_default_state = (
        "configured"
        if workspace_default is not None
        else "not_reported"
        if "retentionInDays" not in workspace_properties
        else "invalid"
    )
    immediate_purge = (workspace_properties.get("features", {}) or {}).get(
        "immediatePurgeDataOn30Days"
    )
    relevant_names = MONITORED_SECURITY_TABLES
    table_collection_partial = _has_gap(
        snapshot,
        "Log Analytics Tables",
        workspace_id,
    )
    workspace_rules = _mapping_value(
        snapshot.get("sentinel", {}).get("alert_rules", {}) or {},
        workspace_id,
    )
    alert_lookback_seconds = max(
        (
            seconds
            for rule in workspace_rules or []
            if (
                seconds := _duration_seconds(
                    (rule.get("properties", {}) or {}).get("queryPeriod")
                )
            )
            is not None
        ),
        default=None,
    )
    table_retention: list[dict[str, Any]] = []
    if tables is not None:
        for table in tables:
            table_name = str(table.get("name") or "")
            if table_name not in relevant_names:
                continue
            properties = table.get("properties", {}) or {}
            plan = str(properties.get("plan") or "Unreported")
            analytics_state, configured_analytics = _retention_setting(
                properties,
                "retentionInDays",
            )
            total_state, configured_total = _retention_setting(
                properties,
                "totalRetentionInDays",
            )
            analytics_as_default = properties.get(
                "retentionInDaysAsDefault"
            )
            total_as_default = properties.get(
                "totalRetentionInDaysAsDefault"
            )
            if analytics_as_default is True and analytics_state == "configured":
                analytics_state = "workspace_default_effective"
            if total_as_default is True and total_state == "configured":
                total_state = "analytics_default_effective"
            archive_days = _nonnegative_days(
                properties.get("archiveRetentionInDays")
            )
            plan_lower = plan.lower()
            if plan_lower == "basic":
                query_days = 30
                query_source = "documented Basic plan fixed query window"
                if total_state in {"configured", "analytics_default_effective"}:
                    total_days = configured_total
                    total_source = (
                        "API effective total with totalRetentionInDaysAsDefault=true"
                        if total_state == "analytics_default_effective"
                        else "table totalRetentionInDays"
                    )
                elif total_state == "inherit":
                    total_days = query_days
                    total_source = "explicit -1: use retentionInDays"
                else:
                    total_days = None
                    total_source = total_state
            elif plan_lower == "auxiliary":
                if total_state in {"configured", "analytics_default_effective"}:
                    total_days = configured_total
                    total_source = (
                        "API effective total with totalRetentionInDaysAsDefault=true"
                        if total_state == "analytics_default_effective"
                        else "table totalRetentionInDays"
                    )
                elif (
                    total_state == "inherit"
                    and analytics_state
                    in {"configured", "workspace_default_effective"}
                ):
                    total_days = configured_analytics
                    total_source = "explicit -1: use retentionInDays"
                else:
                    total_days = None
                    total_source = (
                        "explicit -1 without readable retentionInDays"
                        if total_state == "inherit"
                        else total_state
                    )
                query_days = total_days
                query_source = "Auxiliary plan total retention"
            elif plan_lower == "analytics":
                if analytics_state in {
                    "configured",
                    "workspace_default_effective",
                }:
                    query_days = configured_analytics
                    query_source = (
                        "API effective value with retentionInDaysAsDefault=true"
                        if analytics_state == "workspace_default_effective"
                        else "table retentionInDays"
                    )
                elif analytics_state == "inherit" and workspace_default is not None:
                    query_days = workspace_default
                    query_source = "explicit -1: workspace default retentionInDays"
                else:
                    query_days = None
                    query_source = (
                        "explicit -1 with unreadable workspace default"
                        if analytics_state == "inherit"
                        else analytics_state
                    )
                if total_state in {"configured", "analytics_default_effective"}:
                    total_days = configured_total
                    total_source = (
                        "API effective total with totalRetentionInDaysAsDefault=true"
                        if total_state == "analytics_default_effective"
                        else "table totalRetentionInDays"
                    )
                elif total_state == "inherit" and query_days is not None:
                    total_days = query_days
                    total_source = "explicit -1: no separate long-term retention"
                else:
                    total_days = None
                    total_source = (
                        "explicit -1 with unresolved analytics retention"
                        if total_state == "inherit"
                        else total_state
                    )
            else:
                query_days = None
                query_source = "table plan was not reported or recognized"
                total_days = None
                total_source = "table plan was not reported or recognized"
            retention_conflicts: list[str] = []
            if (
                analytics_state == "workspace_default_effective"
                and workspace_default is not None
                and configured_analytics != workspace_default
            ):
                retention_conflicts.append(
                    "retentionInDaysAsDefault conflicts with the readable workspace default"
                )
            if (
                total_state == "analytics_default_effective"
                and query_days is not None
                and configured_total != query_days
            ):
                retention_conflicts.append(
                    "totalRetentionInDaysAsDefault conflicts with effective query retention"
                )
            if (
                query_days is not None
                and total_days is not None
                and total_days < query_days
            ):
                retention_conflicts.append(
                    "total retention is shorter than query retention"
                )
            expected_archive_basis = (
                configured_analytics
                if plan_lower == "auxiliary"
                and configured_analytics is not None
                else query_days
            )
            expected_archive = (
                max(total_days - expected_archive_basis, 0)
                if total_days is not None
                and expected_archive_basis is not None
                else None
            )
            if (
                archive_days is not None
                and expected_archive is not None
                and archive_days != expected_archive
            ):
                retention_conflicts.append(
                    "archiveRetentionInDays conflicts with total minus query retention"
                )
            table_retention.append(
                {
                    "name": table_name,
                    "plan": plan,
                    "analytics_retention_setting_state": analytics_state,
                    "retention_in_days_as_default": analytics_as_default,
                    "configured_analytics_retention_days": configured_analytics,
                    "total_retention_setting_state": total_state,
                    "total_retention_in_days_as_default": total_as_default,
                    "configured_total_retention_days": configured_total,
                    "configured_archive_retention_days": archive_days,
                    "effective_query_retention_days": query_days,
                    "query_retention_source": query_source,
                    "effective_total_retention_days": total_days,
                    "total_retention_source": total_source,
                    "long_term_retention_days": expected_archive,
                    "retention_conflicts": retention_conflicts,
                    "scan_lookback_queryable": (
                        query_days >= lookback if query_days is not None else None
                    ),
                    "scan_lookback_retrievable": (
                        total_days >= lookback if total_days is not None else None
                    ),
                    "meets_cis_8_10_advisory_90_days": (
                        total_days >= 90 if total_days is not None else None
                    ),
                    "supports_maximum_alert_lookback": (
                        query_days * 86400 >= alert_lookback_seconds
                        if query_days is not None
                        and alert_lookback_seconds is not None
                        else None
                    ),
                }
            )

    unknown_retention = (
        tables is None
        or table_collection_partial
        or not table_retention
        or any(
            item["effective_query_retention_days"] is None
            or item["effective_total_retention_days"] is None
            or bool(item["retention_conflicts"])
            for item in table_retention
        )
    )
    lookback_gaps = [
        item["name"]
        for item in table_retention
        if item["scan_lookback_queryable"] is False
    ]
    advisory_gaps = [
        item["name"]
        for item in table_retention
        if item["meets_cis_8_10_advisory_90_days"] is False
    ]
    alert_lookback_gaps = [
        item["name"]
        for item in table_retention
        if item["supports_maximum_alert_lookback"] is False
    ]
    if unknown_retention:
        status = ControlStatus.UNKNOWN
    elif lookback_gaps or alert_lookback_gaps or advisory_gaps:
        status = ControlStatus.REVIEW
    else:
        status = ControlStatus.PASS
    return [
        Finding(
            finding_id=_id("workspace-retention", workspace_id),
            control="Sentinel retention",
            title=f"Security table plan and retention: {_resource_name(workspace_id)}",
            status=status,
            severity=(
                Severity.MEDIUM
                if lookback_gaps or alert_lookback_gaps
                else Severity.LOW
                if status != ControlStatus.PASS
                else Severity.INFO
            ),
            scope=workspace_id,
            subscription_id=_subscription_id(workspace_id),
            resource_id=workspace_id,
            recommendation=(
                "Set each security table's analytics/query and total retention from the approved "
                "investigation, regulatory, cost, and data-minimization policy. The scanner "
                "lookback must be queryable for this run to investigate it directly. CIS "
                "Safeguard 8.10's 90-day audit-log retention is shown as an advisory benchmark, "
                "not as a universal customer requirement; Microsoft Cloud Security Benchmark "
                "LT-6 remains risk-based. Long-term retained data can require search jobs and is "
                "not equivalent to immediately queryable analytics data."
            ),
            evidence=[
                _obs(
                    snapshot,
                    "Workspace default and table-specific retention metadata was inspected.",
                    "Microsoft.OperationalInsights/workspaces/tables",
                    {
                        "readable": tables is not None,
                        "workspace_default_analytics_retention_days": workspace_default,
                        "workspace_default_retention_state": workspace_default_state,
                        "table_collection_partial": table_collection_partial,
                        "immediate_purge_data_on_30_days": immediate_purge,
                        "requested_query_lookback_days": lookback,
                        "maximum_alert_lookback_seconds": alert_lookback_seconds,
                        "advisory_audit_log_retention_days": 90,
                        "table_retention": table_retention,
                        "tables_not_queryable_for_scan_lookback": lookback_gaps,
                        "tables_not_queryable_for_alert_lookback": alert_lookback_gaps,
                        "tables_below_advisory_total_retention": advisory_gaps,
                    },
                )
            ],
            tags=["sentinel", "retention", "table-plan"],
            references=[
                "https://learn.microsoft.com/azure/azure-monitor/logs/data-retention-configure",
                "https://learn.microsoft.com/security/benchmark/azure/mcsb-logging-threat-detection#lt-6-configure-log-storage-retention",
                "https://cas.docs.cisecurity.org/en/latest/source/Controls8/",
            ],
        )
    ]


def _evaluate_workspace_data_exports(
    snapshot: dict[str, Any],
    workspace_id: str,
) -> list[Finding]:
    sentinel = snapshot.get("sentinel", {}) or {}
    exports = _mapping_value(sentinel.get("data_exports", {}) or {}, workspace_id)
    workspace_metrics = _mapping_value(
        sentinel.get("export_metrics", {}) or {},
        workspace_id,
    )
    list_partial = _has_gap(snapshot, "Log Analytics Data Exports", workspace_id)
    references = [
        "https://learn.microsoft.com/azure/azure-monitor/logs/logs-data-export",
        "https://learn.microsoft.com/rest/api/loganalytics/data-exports/list-by-workspace?view=rest-loganalytics-2025-07-01",
        "https://learn.microsoft.com/azure/azure-monitor/reference/supported-metrics/microsoft-operationalinsights-workspaces-metrics",
    ]
    if exports is None:
        return [
            Finding(
                finding_id=_id("workspace-data-export-unreadable", workspace_id),
                control="Log Analytics data export",
                title=f"Downstream log export unreadable: {_resource_name(workspace_id)}",
                status=ControlStatus.UNKNOWN,
                severity=Severity.MEDIUM,
                scope=workspace_id,
                subscription_id=_subscription_id(workspace_id),
                resource_id=workspace_id,
                recommendation=(
                    "Grant the scanner read access to Log Analytics data export rule metadata and "
                    "Azure Monitor workspace metrics, then rerun. Do not treat unreadable rules or "
                    "metrics as absent, disabled, successful, or failed."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Log Analytics data export rule collection was unavailable.",
                        "Microsoft.OperationalInsights/workspaces/dataExports",
                        {
                            "rules_readable": False,
                            "collection_partial": list_partial,
                        },
                    )
                ],
                references=references,
                tags=["monitoring", "retention", "data-export", "coverage"],
            )
        ]
    if not exports:
        status = ControlStatus.UNKNOWN if list_partial else ControlStatus.REVIEW
        return [
            Finding(
                finding_id=_id("workspace-data-export-empty", workspace_id),
                control="Log Analytics data export",
                title=f"No downstream data export rule observed: {_resource_name(workspace_id)}",
                status=status,
                severity=Severity.LOW,
                scope=workspace_id,
                subscription_id=_subscription_id(workspace_id),
                resource_id=workspace_id,
                recommendation=(
                    "Decide from the approved retention, tamper-protection, continuity, and "
                    "integration policy whether continuous export is required. AIxSec does not "
                    "assume every workspace needs an export rule."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "No data export rule was retained from the readable collection.",
                        "Microsoft.OperationalInsights/workspaces/dataExports",
                        {
                            "rules_readable": True,
                            "collection_partial": list_partial,
                            "rule_count": 0,
                            "export_requirement_assumed": False,
                        },
                    )
                ],
                references=references,
                tags=["monitoring", "retention", "data-export"],
            )
        ]

    findings: list[Finding] = []
    relevant_tables = MONITORED_SECURITY_TABLES
    workspace_tables = _mapping_value(
        sentinel.get("tables", {}) or {},
        workspace_id,
    )
    table_plans = {
        str(table.get("name") or ""): str(
            (table.get("properties", {}) or {}).get("plan") or "Unreported"
        )
        for table in workspace_tables or []
        if table.get("name")
    }
    for rule in exports:
        properties = rule.get("properties", {}) or {}
        rule_id = str(rule.get("id") or "")
        rule_name = str(rule.get("name") or _resource_name(rule_id))
        enabled = properties.get("enable")
        table_names = [
            str(name)
            for name in properties.get("tableNames", []) or []
            if name
        ]
        covered_tables = sorted(set(table_names).intersection(relevant_tables))
        unsupported_export_tables = sorted(
            name
            for name in covered_tables
            if table_plans.get(name, "").lower() == "auxiliary"
        )
        unknown_plan_tables = sorted(
            name
            for name in covered_tables
            if table_plans.get(name, "").lower()
            not in {"analytics", "basic", "auxiliary"}
        )
        destination = properties.get("destination", {}) or {}
        metrics = (
            _mapping_value(workspace_metrics or {}, rule_id)
            if isinstance(workspace_metrics, dict)
            else None
        )
        metric_values = metrics.get("metrics", {}) if isinstance(metrics, dict) else {}
        records = _metric_total(metric_values, "RecordsExported")
        bytes_exported = _metric_total(metric_values, "BytesExported")
        failures = _metric_total(metric_values, "ExportFailed")
        failure_summary = _metric_summary(metric_values, "ExportFailed")
        failure_metric_present = bool(
            failure_summary
            and failure_summary.get("data_present")
            and isinstance(failures, (int, float))
        )
        metric_data_present = (
            bool(metrics.get("metric_data_present"))
            if isinstance(metrics, dict)
            else False
        )
        required_metric_names = {
            "RecordsExported",
            "BytesExported",
            "ExportFailed",
        }
        missing_metric_names = sorted(
            name
            for name in required_metric_names
            if _metric_summary(metric_values, name) is None
        )
        metric_summary_errors = sorted(
            {
                str(summary.get("error_code") or "METRIC_ERROR_MESSAGE")
                for summary in metric_values.values()
                if isinstance(summary, dict)
                and (
                    (
                        summary.get("error_code")
                        and str(summary.get("error_code")).lower()
                        != "success"
                    )
                    or summary.get("error_message")
                )
            }
        )
        missing_sample_metrics = sorted(
            name
            for name in required_metric_names
            if (
                (summary := _metric_summary(metric_values, name)) is None
                or not summary.get("data_present")
                or not _is_finite_metric_number(summary.get("total"))
            )
        )
        derived_metrics_complete = isinstance(metrics, dict) and not (
            metrics.get("error_code")
            or metrics.get("error_message")
            or metrics.get("metric_errors")
            or metrics.get("malformed")
            or missing_metric_names
            or metric_summary_errors
            or missing_sample_metrics
        )
        if not isinstance(metrics, dict):
            metrics_complete = False
        elif "complete" in metrics:
            metrics_complete = bool(
                metrics.get("complete")
            ) and derived_metrics_complete
        else:
            metrics_complete = not (
                metrics.get("error_code")
                or metrics.get("error_message")
                or metrics.get("metric_errors")
                or metrics.get("malformed")
                or missing_metric_names
                or metric_summary_errors
                or missing_sample_metrics
            )
        if list_partial:
            status = ControlStatus.UNKNOWN
        elif enabled is not True:
            status = ControlStatus.REVIEW
        elif not covered_tables:
            status = ControlStatus.REVIEW
        elif unknown_plan_tables:
            status = ControlStatus.UNKNOWN
        elif unsupported_export_tables:
            status = ControlStatus.REVIEW
        elif metrics is None:
            status = ControlStatus.UNKNOWN
        elif isinstance(failures, (int, float)) and failures > 0:
            status = ControlStatus.FAIL
        elif not metrics_complete:
            status = ControlStatus.UNKNOWN
        elif not failure_metric_present:
            status = ControlStatus.UNKNOWN
        elif missing_sample_metrics:
            status = ControlStatus.REVIEW
        elif (
            isinstance(records, (int, float))
            and records > 0
            or isinstance(bytes_exported, (int, float))
            and bytes_exported > 0
        ):
            status = ControlStatus.PASS
        else:
            status = ControlStatus.REVIEW
        findings.append(
            Finding(
                finding_id=_id("workspace-data-export", rule_id or rule_name),
                control="Log Analytics data export",
                title=f"Downstream log export rule: {rule_name}",
                status=status,
                severity=(
                    Severity.HIGH
                    if status == ControlStatus.FAIL
                    else Severity.MEDIUM
                    if status == ControlStatus.UNKNOWN
                    else Severity.LOW
                    if status == ControlStatus.REVIEW
                    else Severity.INFO
                ),
                scope=workspace_id,
                subscription_id=_subscription_id(workspace_id),
                resource_id=rule_id or workspace_id,
                recommendation=(
                    "Keep only policy-required tables and destinations enabled, monitor each rule's "
                    "RecordsExported, BytesExported, and ExportFailed metrics, and alert on failures. "
                    "A configured rule does not prove recent delivery; absent metric samples are "
                    "not zero, and ExportFailed counts failed attempts rather than proving "
                    "permanent loss. Workspace-wide export metrics are aggregate evidence and cannot "
                    "prove delivery for a specific diagnostic source, downstream retention, "
                    "immutability, or permanent recovery."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Data export configuration and rule-specific Azure Monitor metric summaries were inspected.",
                        "Microsoft.OperationalInsights/workspaces/dataExports",
                        {
                            "rule_id": rule_id,
                            "rule_name": rule_name,
                            "enabled": enabled,
                            "configured_tables": table_names,
                            "security_tables_in_rule": covered_tables,
                            "unsupported_auxiliary_tables_in_rule": (
                                unsupported_export_tables
                            ),
                            "tables_with_unreported_export_plan": unknown_plan_tables,
                            "destination_type": destination.get("type"),
                            "destination_resource_id": destination.get("resourceId"),
                            "destination_event_hub_name": destination.get(
                                "eventHubName"
                            ),
                            "created_date": properties.get("createdDate"),
                            "last_modified_date": properties.get(
                                "lastModifiedDate"
                            ),
                            "metrics_readable": metrics is not None,
                            "metric_data_present": metric_data_present,
                            "metrics_complete": metrics_complete,
                            "metrics_error_code": (
                                metrics.get("error_code")
                                if isinstance(metrics, dict)
                                else None
                            ),
                            "metric_errors": (
                                metrics.get("metric_errors", [])
                                if isinstance(metrics, dict)
                                else []
                            ),
                            "missing_metrics": (
                                metrics.get("missing_metrics", [])
                                if isinstance(metrics, dict)
                                else []
                            ),
                            "metrics_malformed": (
                                metrics.get("malformed")
                                if isinstance(metrics, dict)
                                else None
                            ),
                            "derived_missing_metric_names": missing_metric_names,
                            "derived_metric_summary_errors": metric_summary_errors,
                            "derived_missing_sample_metrics": (
                                missing_sample_metrics
                            ),
                            "records_exported": records,
                            "bytes_exported": bytes_exported,
                            "export_failed": failures,
                            "export_failure_metric_present": failure_metric_present,
                            "metric_lookback_days": snapshot.get(
                                "metadata", {}
                            ).get("lookback_days"),
                            "collection_partial": list_partial,
                            "source_specific_delivery_proven": False,
                            "downstream_retention_proven": False,
                        },
                    )
                ],
                references=references,
                tags=["monitoring", "retention", "data-export"],
            )
        )
    return findings


def _evaluate_defender(snapshot: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    defender = snapshot.get("defender", {}) or {}
    assessments_by_subscription = defender.get("assessments", {}) or {}
    pricings_by_subscription = defender.get("pricings", {}) or {}
    resource_pricings = defender.get("resource_pricings", {}) or {}
    ai_ids = {
        str(item.get("id", "")).lower()
        for item in snapshot.get("resources", []) or []
        if str(item.get("type", "")).lower() in AI_PRIMARY_TYPES
    }
    for subscription in snapshot.get("subscriptions", []) or []:
        subscription_id = str(subscription.get("subscriptionId"))
        pricings = pricings_by_subscription.get(subscription_id)
        cspm_plan = _defender_plan(pricings, "cspm")
        ai_plan = _defender_plan(pricings, "ai")
        overrides = {
            resource_id: items
            for resource_id, items in resource_pricings.items()
            if _subscription_id(resource_id) == subscription_id and items
        }
        if pricings is None:
            plan_status = ControlStatus.UNKNOWN
            plan_severity = Severity.HIGH
        elif (
            _plan_is_standard(cspm_plan)
            and _plan_is_standard(ai_plan)
            and not _has_free_override(overrides)
        ):
            plan_status = ControlStatus.PASS
            plan_severity = Severity.INFO
        elif _plan_is_free(cspm_plan) or _plan_is_free(ai_plan) or _has_free_override(overrides):
            plan_status = ControlStatus.FAIL
            plan_severity = Severity.HIGH
        else:
            plan_status = ControlStatus.REVIEW
            plan_severity = Severity.MEDIUM
        findings.append(
            Finding(
                finding_id=_id("defender-plans", subscription_id),
                control="Defender for Cloud",
                title=f"Defender CSPM and AI threat-protection plans: {subscription.get('displayName') or subscription_id}",
                status=plan_status,
                severity=plan_severity,
                scope=f"/subscriptions/{subscription_id}",
                subscription_id=subscription_id,
                recommendation=(
                    "Confirm the organization-approved Defender CSPM and Defender for AI Services "
                    "plans, extensions, and resource-level overrides. Standard pricing indicates a "
                    "paid plan configuration, not that every resource is covered or that detections "
                    "are healthy. Free, absent, unsupported, or unreadable plans must remain explicit."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Subscription and readable resource-level Defender pricing metadata was inspected.",
                        "Microsoft.Security/pricings",
                        {
                            "pricing_api_readable": pricings is not None,
                            "cloud_posture_plan": _plan_summary(cspm_plan),
                            "ai_threat_protection_plan": _plan_summary(ai_plan),
                            "resource_overrides": {
                                resource_id: [
                                    _plan_summary(item) for item in items or []
                                ]
                                for resource_id, items in overrides.items()
                            },
                            "protection_or_alert_delivery_proven": False,
                        },
                    ),
                    _inf(
                        snapshot,
                        "Plan registration alone does not establish effective resource coverage, alert health, or incident response.",
                        "AIxSec Defender coverage boundary",
                    ),
                ],
                references=[
                    REFERENCES[14]["url"],
                    REFERENCES[21]["url"],
                ],
                tags=["defender", "cspm", "ai-threat-protection", "pricing"],
            )
        )
        assessments = assessments_by_subscription.get(subscription_id)
        assessments_partial = _has_gap(
            snapshot,
            "Defender for Cloud Assessments",
            f"/subscriptions/{subscription_id}",
        )
        if assessments is None:
            findings.append(
                Finding(
                    finding_id=_id("defender-unavailable", subscription_id),
                    control="Defender for Cloud",
                    title=f"Defender assessment evidence unavailable: {subscription.get('displayName') or subscription_id}",
                    status=ControlStatus.UNKNOWN,
                    severity=Severity.HIGH,
                    scope=f"/subscriptions/{subscription_id}",
                    subscription_id=subscription_id,
                    recommendation=(
                        "Confirm Defender CSPM licensing and Microsoft.Security/assessments read "
                        "access. Empty or unreadable evidence must not be interpreted as healthy."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "The Defender assessments collector did not return a readable result.",
                            "Microsoft.Security/assessments",
                        )
                    ],
                    references=[REFERENCES[10]["url"], REFERENCES[14]["url"]],
                    tags=["defender", "coverage"],
                )
            )
            continue
        linked = [
            item
            for item in assessments
            if _assessment_resource_id(item).lower() in ai_ids
            or _assessment_looks_ai_related(item)
        ]
        unhealthy = [
            item
            for item in linked
            if str(item.get("properties", {}).get("status", {}).get("code", "")).lower()
            == "unhealthy"
        ]
        if unhealthy:
            findings.append(
                Finding(
                    finding_id=_id("defender-ai-unhealthy", subscription_id),
                    control="Defender for Cloud",
                    title=f"{len(unhealthy)} AI-related Defender assessment(s) are unhealthy",
                    status=ControlStatus.FAIL,
                    severity=Severity.HIGH,
                    scope=f"/subscriptions/{subscription_id}",
                    subscription_id=subscription_id,
                    recommendation=(
                        "Review the Defender recommendation, affected resource, attack-path context, "
                        "and compensating controls. Remediate through the owning team; AIxSec is "
                        "advice-only."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "Defender returned unhealthy AI-linked assessments.",
                            "Microsoft.Security/assessments",
                            {
                                "assessment_ids": [item.get("id") for item in unhealthy],
                                "display_names": [
                                    item.get("properties", {}).get("displayName")
                                    for item in unhealthy
                                ],
                            },
                        )
                    ],
                    references=[REFERENCES[10]["url"], REFERENCES[14]["url"]],
                    tags=["defender", "ai-posture"],
                )
            )
        elif linked:
            findings.append(
                Finding(
                    finding_id=_id("defender-ai-readable", subscription_id),
                    control="Defender for Cloud",
                    title=f"AI-linked Defender assessments were readable for {subscription.get('displayName') or subscription_id}",
                    status=(
                        ControlStatus.UNKNOWN
                        if assessments_partial
                        else ControlStatus.PASS
                    ),
                    severity=(
                        Severity.HIGH
                        if assessments_partial
                        else Severity.INFO
                    ),
                    scope=f"/subscriptions/{subscription_id}",
                    subscription_id=subscription_id,
                    recommendation=(
                        "Continue reviewing recommendation freshness and attack paths. Healthy "
                        "assessments do not cover workloads that Defender cannot discover."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            (
                                "No unhealthy status was present in the retained AI-linked assessment subset, "
                                "but collection was incomplete."
                                if assessments_partial
                                else "No unhealthy status was present in the complete AI-linked assessment subset."
                            ),
                            "Microsoft.Security/assessments",
                            {"linked_assessment_count": len(linked)},
                        )
                    ],
                    references=[REFERENCES[14]["url"]],
                    tags=["defender", "ai-posture"],
                )
            )
        else:
            findings.append(
                Finding(
                    finding_id=_id("defender-ai-none", subscription_id),
                    control="Defender for Cloud",
                    title=f"No AI-linked Defender assessment was identifiable for {subscription.get('displayName') or subscription_id}",
                    status=ControlStatus.UNKNOWN,
                    severity=Severity.MEDIUM,
                    scope=f"/subscriptions/{subscription_id}",
                    subscription_id=subscription_id,
                    recommendation=(
                        "Confirm Defender CSPM coverage, AI posture support, licensing, and discovery. "
                        "No matching assessment is not a passing control."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "The assessment API was readable but no item could be linked to the AI inventory.",
                            "Microsoft.Security/assessments",
                            {"assessment_count": len(assessments)},
                        )
                    ],
                    references=[REFERENCES[14]["url"]],
                    tags=["defender", "coverage"],
                )
            )
    return findings


def _evaluate_key_and_vault_posture(snapshot: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    resources = snapshot.get("resources", []) or []
    diagnostics = snapshot.get("monitor", {}).get("diagnostic_settings", {}) or {}
    activity_events = [
        item
        for events in (
            snapshot.get("monitor", {}).get("activity_events", {}) or {}
        ).values()
        for item in events or []
    ]
    key_resource_ids = {
        str(resource.get("id", "")).lower()
        for resource in resources
        if str(resource.get("type", "")).lower()
        in {
            "microsoft.cognitiveservices/accounts",
            "microsoft.search/searchservices",
        }
        and resource.get("id")
    }
    activity_by_resource = _index_activity_events_by_resource(
        activity_events,
        key_resource_ids,
    )

    for resource in resources:
        resource_type = str(resource.get("type", "")).lower()
        if resource_type not in {
            "microsoft.cognitiveservices/accounts",
            "microsoft.search/searchservices",
        }:
            continue
        resource_id = str(resource.get("id"))
        properties = resource.get("properties", {}) or {}
        disable_local = properties.get("disableLocalAuth")
        key_assignments = _key_permission_assignments(
            snapshot,
            resource_id,
            resource_type,
        )
        observed_use = [
            item
            for item in activity_by_resource.get(resource_id.lower(), [])
            if any(
                token in _nested_display(item.get("operationName")).lower()
                for token in ("listkeys", "regenerate", "admin key", "query key")
            )
        ]
        if disable_local is False and key_assignments:
            status = ControlStatus.FAIL
            severity = Severity.CRITICAL
        elif disable_local is False:
            status = ControlStatus.REVIEW
            severity = Severity.HIGH
        elif disable_local is True and key_assignments:
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
        elif disable_local is True:
            status = ControlStatus.PASS
            severity = Severity.INFO
        else:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
        findings.append(
            Finding(
                finding_id=_id("key-access", resource_id),
                control="AI key access",
                title=f"Key-access posture: {resource.get('name')}",
                status=status,
                severity=severity,
                scope=resource_id,
                subscription_id=resource.get("subscriptionId"),
                resource_id=resource_id,
                recommendation=(
                    "Prefer Microsoft Entra authentication and managed identity. Disable local key "
                    "authentication after compatibility validation. Remove inherited list/regenerate "
                    "key permissions unless required, and monitor key operations. AIxSec does not "
                    "call listKeys, retrieve key values, or rotate credentials."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Resource authentication configuration and inherited role permissions were correlated.",
                        "Azure resource properties and Microsoft.Authorization role definitions",
                        {
                            "key_access_allowed_by_resource_setting": disable_local is False,
                            "local_auth_disabled": disable_local,
                            "permission_may_permit_key_access": bool(key_assignments),
                            "matching_assignments": key_assignments,
                            "observed_key_operation_use": [
                                {
                                    "timestamp": item.get("eventTimestamp"),
                                    "operation": _nested_display(item.get("operationName")),
                                    "correlation_id": item.get("correlationId"),
                                }
                                for item in observed_use
                            ],
                            "key_values_accessed_by_scanner": False,
                        },
                    ),
                    _inf(
                        snapshot,
                        "A role permission may permit key access but does not prove that the principal successfully used it.",
                        "AIxSec effective-permission boundary",
                    ),
                ],
                references=[REFERENCES[13]["url"], REFERENCES[19]["url"]],
                tags=["keys", "authentication", "rbac"],
            )
        )
    dependencies = {
        str(item.get("id", "")).lower(): item
        for item in snapshot.get("dependencies", []) or []
    }
    linked_vault_ids = {
        str(resource.get("properties", {}).get("keyVault"))
        for resource in resources
        if str(resource.get("properties", {}).get("keyVault", "")).startswith("/")
    }
    for vault_id in sorted(linked_vault_ids):
        vault = dependencies.get(vault_id.lower())
        if vault is None:
            findings.append(
                Finding(
                    finding_id=_id("vault-unavailable", vault_id),
                    control="Linked Key Vault",
                    title=f"Linked Key Vault configuration is unavailable: {_resource_name(vault_id)}",
                    status=ControlStatus.UNKNOWN,
                    severity=Severity.HIGH,
                    scope=vault_id,
                    subscription_id=_subscription_id(vault_id),
                    resource_id=vault_id,
                    recommendation=(
                        "Grant management-plane read access to the linked vault and rerun. Do not "
                        "substitute secret/key listing access."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "An AI workspace referenced the vault ID, but vault configuration was not readable.",
                            "AI resource linked-service metadata",
                        )
                    ],
                    references=[REFERENCES[20]["url"]],
                    tags=["key-vault", "coverage"],
                )
            )
            continue
        properties = vault.get("properties", {}) or {}
        public_network = str(properties.get("publicNetworkAccess", "Unknown"))
        default_action = str(
            properties.get("networkAcls", {}).get("defaultAction", "Unknown")
        )
        purge = properties.get("enablePurgeProtection")
        soft_delete = properties.get("enableSoftDelete", True)
        rbac = properties.get("enableRbacAuthorization")
        access_policies = _vault_access_policy_summary(properties.get("accessPolicies", []))
        vault_permissions = _key_permission_assignments(
            snapshot,
            vault_id,
            "microsoft.keyvault/vaults",
        )
        log_destinations = _enabled_log_destinations(diagnostics.get(vault_id) or [])
        severe = (
            purge is False
            or public_network.lower() == "enabled"
            and default_action.lower() != "deny"
            or soft_delete is False
        )
        findings.append(
            Finding(
                finding_id=_id("vault-posture", vault_id),
                control="Linked Key Vault",
                title=f"Linked vault posture: {vault.get('name') or _resource_name(vault_id)}",
                status=ControlStatus.FAIL if severe else ControlStatus.REVIEW,
                severity=Severity.HIGH if severe else Severity.MEDIUM,
                scope=vault_id,
                subscription_id=_subscription_id(vault_id),
                resource_id=vault_id,
                recommendation=(
                    "Enable purge protection and soft delete, restrict public network access, use "
                    "RBAC or tightly scoped access policies, remove unnecessary secret/key read or "
                    "rotation permissions, and enable audit diagnostics. Validate the AI workload "
                    "identity path without reading secret values."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Linked Key Vault management-plane configuration was inspected.",
                        "Microsoft.KeyVault/vaults resource properties",
                        {
                            "enable_rbac_authorization": rbac,
                            "enable_purge_protection": purge,
                            "enable_soft_delete": soft_delete,
                            "public_network_access": public_network,
                            "network_acl_default_action": default_action,
                            "access_policy_permission_summary": access_policies,
                            "rbac_permissions_may_allow_key_or_secret_access": vault_permissions,
                            "audit_log_destinations": log_destinations,
                            "secret_or_key_values_collected": False,
                        },
                    )
                ],
                references=[REFERENCES[20]["url"]],
                tags=["key-vault", "linked-resource", "keys", "diagnostics"],
            )
        )
    return findings


def _index_activity_events_by_resource(
    events: list[dict[str, Any]],
    target_resource_ids: set[str],
) -> dict[str, list[dict[str, Any]]]:
    indexed = {resource_id: [] for resource_id in target_resource_ids}
    for event in events:
        event_resource_id = str(event.get("resourceId", "")).lower().rstrip("/")
        if not event_resource_id:
            continue
        parts = event_resource_id.strip("/").split("/")
        for end in range(len(parts), 0, -1):
            candidate = "/" + "/".join(parts[:end])
            if candidate in target_resource_ids:
                indexed[candidate].append(event)
                break
    return indexed


def _evaluate_correlated_risks(snapshot: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    diagnostics = snapshot.get("monitor", {}).get("diagnostic_settings", {}) or {}
    assessments = [
        item
        for values in (
            snapshot.get("defender", {}).get("assessments", {}) or {}
        ).values()
        for item in values or []
    ]
    routes = snapshot.get("sentinel", {}).get("routes", []) or []
    ingestion = snapshot.get("sentinel", {}).get("ingestion", {}) or {}
    for resource in snapshot.get("resources", []) or []:
        resource_type = str(resource.get("type", "")).lower()
        if resource_type not in {
            "microsoft.cognitiveservices/accounts",
            "microsoft.search/searchservices",
            "microsoft.machinelearningservices/workspaces",
        }:
            continue
        resource_id = str(resource.get("id"))
        normalized_resource_id = resource_id.strip().rstrip("/").lower()
        properties = resource.get("properties", {}) or {}
        signals: list[str] = []
        unscored_logging_context: list[str] = []
        if (
            str(properties.get("publicNetworkAccess", "")).lower() == "enabled"
            and str(
                properties.get("networkAcls", {}).get("defaultAction", "Allow")
            ).lower()
            != "deny"
        ):
            signals.append("public network access is enabled without a deny default")
        if properties.get("disableLocalAuth") is False:
            signals.append("local/key authentication is allowed")
        diagnostic_settings = _mapping_value(diagnostics, resource_id)
        diagnostic_partial = _has_gap(
            snapshot,
            "AI Resource Diagnostic Settings",
            resource_id,
        )
        enabled_destinations = (
            _enabled_log_destinations(diagnostic_settings)
            if isinstance(diagnostic_settings, list)
            else []
        )
        if diagnostic_settings is None or diagnostic_partial:
            unscored_logging_context.append(
                "diagnostic settings were unreadable or partial"
            )
        elif not enabled_destinations:
            signals.append("no enabled diagnostic log destination was observed")
        if any(
            _assessment_resource_id(item).lower() == resource_id.lower()
            and str(
                item.get("properties", {}).get("status", {}).get("code", "")
            ).lower()
            == "unhealthy"
            for item in assessments
        ):
            signals.append("Defender reported an unhealthy assessment")
        resource_routes = [
            item
            for item in routes
            if str(item.get("source_id", "")).strip().rstrip("/").lower()
            == normalized_resource_id
        ]
        if enabled_destinations and not resource_routes:
            unscored_logging_context.append(
                "an enabled alternate sink exists without a Log Analytics route"
            )
        for route in resource_routes:
            workspace_id = str(route.get("workspace_id") or "")
            if route.get("destination_status") != "INCLUDED":
                unscored_logging_context.append(
                    "a configured workspace route was excluded or unreadable"
                )
                continue
            workspace_rows = _mapping_value(ingestion, workspace_id)
            if workspace_rows is None or _has_gap(
                snapshot,
                "Log Analytics Aggregate Ingestion",
                workspace_id,
            ):
                unscored_logging_context.append(
                    "workspace ingestion evidence was unavailable or partial"
                )
                continue
            if not _matching_ingestion_rows(
                resource_id,
                workspace_rows,
                route=route,
            ):
                unscored_logging_context.append(
                    "no recent exact source/category row was observed; quiet workload remains possible"
                )
        key_assignments = _key_permission_assignments(snapshot, resource_id, resource_type)
        if key_assignments and properties.get("disableLocalAuth") is not True:
            signals.append("an inherited role may permit key read or regeneration")
        if len(signals) < 2:
            continue
        severity = Severity.CRITICAL if len(signals) >= 4 else Severity.HIGH
        findings.append(
            Finding(
                finding_id=_id("correlated-risk", resource_id),
                control="Correlated AI risk",
                title=f"Multiple control weaknesses converge on {resource.get('name')}",
                status=ControlStatus.FAIL,
                severity=severity,
                scope=resource_id,
                subscription_id=resource.get("subscriptionId"),
                resource_id=resource_id,
                recommendation=(
                    "Prioritize this resource as a combined exposure: restrict network access, "
                    "disable local authentication, remove unnecessary key permissions, enable "
                    "targeted diagnostics, verify source-specific Sentinel ingestion/rules, and "
                    "address Defender recommendations. Validate each change independently."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Multiple independently collected signals apply to the same AI resource.",
                        "AIxSec cross-control correlation",
                        {
                            "signals": signals,
                            "unscored_logging_context": list(
                                dict.fromkeys(unscored_logging_context)
                            ),
                            "unknown_logging_evidence_scored": False,
                        },
                    ),
                    _inf(
                        snapshot,
                        "Combined weaknesses increase investigation priority; they do not prove exploitation.",
                        "AIxSec risk correlation",
                    ),
                ],
                references=[REFERENCES[19]["url"]],
                tags=["correlation", "priority", "ai-security"],
            )
        )
    return findings


def _build_coverage_matrix(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    component_map = {
        "Inventory": (
            "Resource Inventory",
            "Resource Group Inventory",
            "Dependency Inventory",
            "Subscription Container Inventory",
            "API Management API Relationships",
        ),
        "RBAC and PIM": ("RBAC", "PIM"),
        "Azure Policy": ("Azure Policy",),
        "Cost Management": ("Cost Budgets", "Cost Management", "Cost Anomaly"),
        "Monitoring": (
            "Diagnostic",
            "Activity Log",
            "Action Groups",
            "Scheduled Query",
        ),
        "Defender for Cloud": ("Defender",),
        "Microsoft Sentinel": ("Sentinel", "Log Analytics", "Cross-subscription"),
        "Microsoft Graph": ("Graph",),
    }
    least_privilege = {
        "Inventory": "Azure Resource Graph and resource read access for the selected subscriptions.",
        "RBAC and PIM": "Role assignment/definition and PIM schedule/policy read operations.",
        "Azure Policy": "Policy assignment, definition, initiative, and exemption read operations.",
        "Cost Management": "Budget, scheduled action, cost alert, and referenced action-group read operations.",
        "Monitoring": "Diagnostic settings/categories, Activity Log, alert rule, and action-group reads.",
        "Defender for Cloud": "Microsoft.Security/pricings and assessments read operations.",
        "Microsoft Sentinel": (
            "Workspace/table/query reads for independent Log Analytics checks; "
            "separate Microsoft.SecurityInsights read only for Sentinel configuration."
        ),
        "Microsoft Graph": "Only the documented Graph scopes for the requested identity checks.",
    }
    sources = snapshot.get("sources", []) or []
    gaps = snapshot.get("coverage_gaps", []) or []
    rows = []
    scopes: list[tuple[str | None, str]] = [
        (
            str(subscription.get("subscriptionId")),
            str(subscription.get("displayLabel") or subscription.get("displayName")),
        )
        for subscription in snapshot.get("subscriptions", []) or []
    ]
    scopes.append((None, "Tenant or shared scope"))
    for subscription_id, label in scopes:
        for control, prefixes in component_map.items():
            relevant_sources = [
                item
                for item in sources
                if any(
                    prefix.lower() in str(item.get("component", "")).lower()
                    for prefix in prefixes
                )
                and _evidence_applies_to_subscription(item, subscription_id)
            ]
            relevant_gaps = [
                item
                for item in gaps
                if any(
                    prefix.lower() in str(item.get("component", "")).lower()
                    for prefix in prefixes
                )
                and _evidence_applies_to_subscription(item, subscription_id)
            ]
            successes = [item for item in relevant_sources if item.get("complete")]
            incomplete = [item for item in relevant_sources if not item.get("complete")]
            excluded = [
                item
                for item in relevant_gaps
                if str(item.get("error_code")) in {"SCOPE_RESTRICTED", "GRAPH_SKIPPED"}
            ]
            if successes and (incomplete or relevant_gaps):
                state = "PARTIAL"
            elif successes:
                state = "ASSESSED"
            elif excluded and len(excluded) == len(relevant_gaps):
                state = "EXCLUDED"
            elif incomplete or relevant_gaps:
                state = "UNREADABLE"
            else:
                state = "UNASSESSED"
            rows.append(
                {
                    "subscription_id": subscription_id,
                    "scope_label": label,
                    "control": control,
                    "state": state,
                    "successful_source_count": len(successes),
                    "incomplete_source_count": len(incomplete),
                    "coverage_gap_count": len(relevant_gaps),
                    "reasons": list(
                        dict.fromkeys(
                            str(item.get("reason") or item.get("error"))
                            for item in [*relevant_gaps, *incomplete]
                            if item.get("reason") or item.get("error")
                        )
                    ),
                    "least_privilege_read": least_privilege[control],
                }
            )
    return rows


def _build_landing_zone_alignment(
    snapshot: dict[str, Any],
    findings: list[Finding],
) -> list[dict[str, Any]]:
    areas = [
        {
            "area": "Azure billing and Microsoft Entra tenant",
            "plane": "platform",
            "controls": {"Cost Management", "MFA and Conditional Access", "Compromised identities"},
            "gap_terms": ("Cost", "Graph", "Subscription"),
            "automated": "Subscription visibility, budgets, cost alerts, and permitted Entra evidence.",
            "not_verified": (
                "Billing agreements, invoice ownership, tenant strategy, and Graph checks that were "
                "not consented/readable."
            ),
        },
        {
            "area": "Identity and access management",
            "plane": "platform and workload",
            "controls": {"RBAC and PIM", "AI data-plane access", "AI key access", "Linked Key Vault"},
            "gap_terms": ("RBAC", "PIM", "Graph", "Role"),
            "automated": "Role assignments, inheritance, PIM metadata, role potential, and principal aggregation.",
            "not_verified": "Business justification, ownership, access reviews, and unreadable Graph identities.",
        },
        {
            "area": "Resource organization",
            "plane": "platform",
            "controls": {"Coverage"},
            "gap_terms": ("Management Groups", "Subscription", "Resource Group", "Inventory"),
            "automated": "Subscriptions, resource groups, resource IDs, and management-group ancestry where readable.",
            "not_verified": "Organizational intent, naming standards, subscription vending, and excluded management-group scope.",
        },
        {
            "area": "Network topology and connectivity",
            "plane": "platform and workload",
            "controls": {"AI network exposure"},
            "gap_terms": ("Network", "Private", "Inventory"),
            "automated": "Public access, firewall defaults, private endpoints, and selected linked-resource metadata.",
            "not_verified": "DNS resolution, routing, hub/spoke intent, firewall path, hybrid connectivity, and packet reachability.",
        },
        {
            "area": "Security",
            "plane": "platform and workload",
            "controls": {
                "Defender for Cloud",
                "Keyless authentication",
                "Encryption",
                "Responsible AI configuration",
                "Correlated AI risk",
            },
            "gap_terms": ("Defender", "RAI", "AI Model", "Key Vault"),
            "automated": "Defender plans/assessments and AI resource security configuration.",
            "not_verified": "Application threats, runtime content behavior, incident response effectiveness, and custom threat models.",
        },
        {
            "area": "Management",
            "plane": "platform and workload",
            "controls": {
                "Security logging",
                "Security monitoring",
                "Microsoft Sentinel",
                "Sentinel ingestion",
                "Sentinel analytics",
                "Sentinel retention",
            },
            "gap_terms": ("Diagnostic", "Monitor", "Sentinel", "Log Analytics", "Activity"),
            "automated": "Diagnostics, workspace routing, aggregate ingestion, Sentinel rules/health, alerts, and retention.",
            "not_verified": "Recovery, SLOs, alert delivery, operator response, backup restoration, and payload-level detection quality.",
        },
        {
            "area": "Governance",
            "plane": "platform",
            "controls": {"Azure Policy", "Azure AI built-in policy"},
            "gap_terms": ("Policy", "Management Groups"),
            "automated": "Assignments, effects, enforcement mode, exemptions, and selected actual-resource correlation.",
            "not_verified": "Organization-specific compliance baseline and excluded or unreadable parent scopes.",
        },
        {
            "area": "Platform automation and DevOps",
            "plane": "platform",
            "controls": set(),
            "gap_terms": (),
            "automated": "No deployment-pipeline or platform automation assessment.",
            "not_verified": "Infrastructure as code, CI/CD identities, policy-as-code, drift control, release governance, and rollback automation.",
        },
    ]
    gaps = snapshot.get("coverage_gaps", []) or []
    result = []
    for area in areas:
        related = [
            finding for finding in findings if finding.control in area["controls"]
        ]
        related_gaps = [
            gap
            for gap in gaps
            if any(
                term.lower() in str(gap.get("component", "")).lower()
                for term in area["gap_terms"]
            )
        ]
        if not area["controls"]:
            state = "UNASSESSED"
        elif not related:
            state = "UNASSESSED"
        elif related_gaps or any(
            finding.status == ControlStatus.UNKNOWN for finding in related
        ):
            state = "PARTIAL"
        else:
            state = "ASSESSED"
        result.append(
            {
                "area": area["area"],
                "plane": area["plane"],
                "state": state,
                "automated_evidence": area["automated"],
                "not_verified": area["not_verified"],
                "finding_count": len(related),
                "status_counts": {
                    status.value: sum(finding.status == status for finding in related)
                    for status in ControlStatus
                },
                "certification": False,
                "interpretation": (
                    "Evidence alignment only. AIxSec does not certify Azure Landing Zone "
                    "compliance and does not fail custom topology by naming convention."
                ),
                "reference": "https://learn.microsoft.com/azure/cloud-adoption-framework/ready/landing-zone/design-areas",
            }
        )
    return result


def _manual_security_checklists(snapshot: dict[str, Any]) -> list[Finding]:
    scope = f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}"
    checks = [
        (
            "prompt-injection",
            "Prompt injection and indirect prompt injection require functional testing",
            Severity.HIGH,
            (
                "Test untrusted instructions in user input, retrieved documents, tool output, and "
                "multimodal content. Verify instruction hierarchy, tool confirmation, output "
                "validation, content filtering, and prompt-shield behavior."
            ),
        ),
        (
            "agent-tool-permissions",
            "Agent and tool permissions require workflow-level least-privilege review",
            Severity.CRITICAL,
            (
                "Inventory every agent, connection, identity, tool, action, and data source. Verify "
                "least privilege, human approval for high-impact actions, transaction boundaries, "
                "idempotency, rate controls, and revocation paths."
            ),
        ),
        (
            "rag-data-leakage",
            "RAG data leakage, authorization trimming, and provenance require content-path testing",
            Severity.HIGH,
            (
                "Verify document-level authorization, tenant isolation, index ACL propagation, "
                "citation/provenance, stale-content handling, data residency, and exfiltration "
                "resistance using synthetic test data."
            ),
        ),
        (
            "ai-supply-chain",
            "AI supply-chain integrity requires dependency and artifact verification",
            Severity.HIGH,
            (
                "Review model sources, packages, containers, prompt templates, evaluation datasets, "
                "extensions, MCP servers, CI/CD identities, signing, vulnerability scanning, and "
                "provenance attestations."
            ),
        ),
        (
            "shadow-ai-boundary",
            "AKS, app-hosted, external, and shadow AI are outside metadata-only proof",
            Severity.MEDIUM,
            (
                "Use application inventory, network/DNS/proxy telemetry, code and image scanning, "
                "procurement records, and workload-owner attestations. A GPU VM or AKS cluster is "
                "not classified as AI solely from management metadata."
            ),
        ),
    ]
    return [
        Finding(
            finding_id=f"manual-{key}",
            control="Manual AI security assessment",
            title=title,
            status=ControlStatus.REVIEW,
            severity=severity,
            scope=scope,
            recommendation=recommendation,
            evidence=[
                _inf(
                    snapshot,
                    "This control cannot be verified by Azure management-plane metadata alone.",
                    "AIxSec documented scanner boundary",
                )
            ],
            tags=["manual", "ai-security", key],
        )
        for key, title, severity, recommendation in checks
    ]


def _role_permission_impacts(definition: dict[str, Any]) -> list[str]:
    properties = definition.get("properties", {}) or {}
    impacts: set[str] = set()
    for permission in properties.get("permissions", []) or []:
        actions = {
            str(item).lower() for item in permission.get("actions", []) or []
        }
        data_actions = {
            str(item).lower() for item in permission.get("dataActions", []) or []
        }
        if "*" in actions:
            impacts.add("Wildcard management actions")
        if any(
            _permission_allows(
                candidate,
                list(actions),
                [
                    str(item).lower()
                    for item in permission.get("notActions", []) or []
                ],
            )
            for candidate in (
                "microsoft.authorization/roleassignments/write",
                "microsoft.authorization/roledefinitions/write",
            )
        ):
            impacts.add("Can grant or define Azure roles")
        if any("listkeys/action" in item or "regenerate" in item for item in actions):
            impacts.add("May read or rotate service keys")
        if any(
            item.startswith(
                (
                    "microsoft.cognitiveservices/",
                    "microsoft.machinelearningservices/",
                    "microsoft.search/",
                )
            )
            for item in data_actions
        ):
            impacts.add("Azure AI/Search/ML data actions")
        if any(item.startswith("microsoft.keyvault/") for item in data_actions):
            impacts.add("Key Vault data actions")
    return sorted(impacts)


def _action_group_receivers(properties: dict[str, Any]) -> list[dict[str, Any]]:
    receivers: list[dict[str, Any]] = []
    receiver_fields = {
        "emailReceivers": "email",
        "smsReceivers": "sms",
        "voiceReceivers": "voice",
        "azureAppPushReceivers": "push",
        "armRoleReceivers": "arm-role",
        "webhookReceivers": "webhook",
        "eventHubReceivers": "event-hub",
        "logicAppReceivers": "logic-app",
        "azureFunctionReceivers": "azure-function",
        "automationRunbookReceivers": "automation-runbook",
        "itsmReceivers": "itsm",
    }
    for field, kind in receiver_fields.items():
        for value in properties.get(field, []) or []:
            if not isinstance(value, dict):
                continue
            receiver = {
                "kind": kind,
                "name": value.get("name"),
                "enabled": (
                    str(value.get("status", "Enabled")).lower() != "disabled"
                ),
                "use_common_alert_schema": value.get("useCommonAlertSchema"),
            }
            if kind == "email":
                receiver["address"] = value.get("emailAddress")
            elif kind in {"sms", "voice"}:
                receiver["country_code"] = value.get("countryCode")
                receiver["number"] = value.get("phoneNumber")
            elif kind == "arm-role":
                receiver["role_id"] = value.get("roleId")
            receivers.append(receiver)
    return receivers


def _matching_cost_alerts(
    alerts: list[dict[str, Any]] | None,
    budget_id: str,
    budget_name: str,
) -> list[dict[str, Any]]:
    if not alerts:
        return []
    budget_id_lower = budget_id.lower()
    budget_name_lower = budget_name.lower()
    matches = []
    for alert in alerts:
        text = json.dumps(alert, ensure_ascii=False).lower()
        if (
            budget_id_lower and budget_id_lower in text
        ) or (
            budget_name_lower and budget_name_lower in text
        ):
            matches.append(alert)
    return matches


def _cost_alert_summary(alert: dict[str, Any]) -> dict[str, Any]:
    properties = alert.get("properties", {}) or {}
    return {
        "id": alert.get("id"),
        "name": alert.get("name"),
        "alert_type": properties.get("alertType"),
        "status": properties.get("status"),
        "scope": properties.get("scope"),
        "cost_entity_id": properties.get("costEntityId"),
        "creation_time": properties.get("creationTime"),
        "close_time": properties.get("closeTime"),
        "definition": properties.get("definition"),
    }


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _positive_days(value: Any) -> int | None:
    number = _number(value)
    if number is None or number <= 0:
        return None
    return int(number)


def _retention_setting(
    properties: dict[str, Any],
    key: str,
) -> tuple[str, int | None]:
    if key not in properties:
        return "not_reported", None
    number = _number(properties.get(key))
    if number is None:
        return "invalid", None
    if number == -1:
        return "inherit", None
    if number > 0 and number.is_integer():
        return "configured", int(number)
    return "invalid", None


def _nonnegative_days(value: Any) -> int | None:
    number = _number(value)
    if number is None or number < 0:
        return None
    return int(number)


def _mapping_value(mapping: dict[str, Any], key: str) -> Any:
    normalized_key = str(key).strip().rstrip("/").lower()
    for candidate, value in mapping.items():
        if str(candidate).strip().rstrip("/").lower() == normalized_key:
            return value
    return None


def _metric_total(metrics: dict[str, Any], metric_name: str) -> int | float | None:
    summary = _metric_summary(metrics, metric_name)
    if summary is not None:
        value = summary.get("total")
        return value if _is_finite_metric_number(value) else None
    return None


def _is_finite_metric_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _metric_summary(
    metrics: dict[str, Any],
    metric_name: str,
) -> dict[str, Any] | None:
    for name, summary in metrics.items():
        if str(name).lower() == metric_name.lower() and isinstance(summary, dict):
            return summary
    return None


def _integer(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _evidence_applies_to_subscription(
    item: dict[str, Any],
    subscription_id: str | None,
) -> bool:
    scope = str(item.get("scope", ""))
    if subscription_id is None:
        return _subscription_id(scope) is None and "/subscriptions/" not in scope.lower()
    lowered = subscription_id.lower()
    return (
        _subscription_id(scope) == subscription_id
        or lowered in scope.lower()
    )


def _diagnostic_category_comparison(
    categories: list[dict[str, Any]] | None,
    settings: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    supported_logs = []
    category_groups: dict[str, set[str]] = {}
    for category in categories or []:
        properties = category.get("properties", {}) or {}
        if str(properties.get("categoryType", "")).lower() != "logs":
            continue
        name = str(category.get("name", ""))
        supported_logs.append(name)
        for group in properties.get("categoryGroups", []) or []:
            category_groups.setdefault(str(group).lower(), set()).add(name)
    security_keywords = ("audit", "usage", "managednetwork", "security", "operational")
    sensitive_keywords = ("requestresponse", "trace", "prompt", "content")
    supported_security = sorted(
        name
        for name in supported_logs
        if any(keyword in name.replace(" ", "").lower() for keyword in security_keywords)
    )
    sensitive = sorted(
        name
        for name in supported_logs
        if any(keyword in name.replace(" ", "").lower() for keyword in sensitive_keywords)
    )
    enabled_categories: set[str] = set()
    enabled_groups: set[str] = set()
    for setting in settings or []:
        for log in setting.get("properties", {}).get("logs", []) or []:
            if log.get("enabled") is not True:
                continue
            if log.get("category"):
                enabled_categories.add(str(log["category"]))
            if log.get("categoryGroup"):
                enabled_groups.add(str(log["categoryGroup"]).lower())
    covered = set(enabled_categories)
    for group in enabled_groups:
        covered.update(category_groups.get(group, set()))
    if "alllogs" in enabled_groups:
        covered.update(supported_logs)
    missing = sorted(set(supported_security) - covered)
    return {
        "supported_security_categories": supported_security,
        "enabled_categories": sorted(enabled_categories),
        "enabled_category_groups": sorted(enabled_groups),
        "missing_security_categories": missing,
        "blanket_all_logs_enabled": "alllogs" in enabled_groups,
        "sensitive_payload_categories": sensitive,
    }


def _matching_ingestion_rows(
    source_id: str,
    rows: list[dict[str, Any]],
    *,
    route: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    source_lower = source_id.lower().rstrip("/")
    subscription_id = _subscription_id(source_id)
    is_subscription_scope = (
        subscription_id is not None
        and source_lower == f"/subscriptions/{subscription_id}".lower()
    )
    matches = []
    for row in rows:
        row_source = str(row.get("SourceResourceId", "")).lower().rstrip("/")
        row_subscription_id = str(
            row.get("SourceSubscriptionId")
            or row.get("SubscriptionId")
            or ""
        ).lower()
        table = str(row.get("SourceTable", "")).lower()
        if (
            row_source
            and row_source == source_lower
            and table != "azureactivity"
            and _row_matches_route_category(row, route)
        ):
            matches.append(row)
        elif (
            is_subscription_scope
            and table == "azureactivity"
            and row_subscription_id
            and row_subscription_id == subscription_id.lower()
            and _row_matches_route_category(row, route)
        ):
            matches.append(row)
    return matches


def _row_matches_route_category(
    row: dict[str, Any],
    route: dict[str, Any] | None,
) -> bool:
    if not route:
        return True
    categories = {
        str(value).lower()
        for value in route.get("enabled_categories", []) or []
        if value
    }
    if not categories:
        return True
    return any(_row_matches_category(row, category) for category in categories)


def _row_matches_category(row: dict[str, Any], category: str) -> bool:
    normalized_category = str(category).lower()
    event_category = str(row.get("EventCategory") or "").lower()
    source_table = str(row.get("SourceTable") or "").lower()
    if event_category and event_category == normalized_category:
        return True
    return (
        DIAGNOSTIC_CATEGORY_TABLES.get(normalized_category)
        == source_table
    )


def _ingestion_lag_seconds(row: dict[str, Any]) -> float | None:
    raw_value = row.get("MaximumEventIngestionLagSeconds")
    if raw_value is None:
        raw_value = row.get("MaxEventIngestionLagSeconds")
    value = _number(raw_value)
    if value is not None:
        return max(0.0, value)
    return None


def _latest_timestamp_difference_seconds(row: dict[str, Any]) -> float | None:
    event_time = _parse_datetime(row.get("LastEvent"))
    arrival_time = _parse_datetime(row.get("LastArrival"))
    if event_time is None or arrival_time is None:
        return None
    return max(0.0, (arrival_time - event_time).total_seconds())


def _latest_observed_time(
    snapshot: dict[str, Any],
    rows: list[dict[str, Any]],
    field: str,
) -> tuple[str | None, float | None]:
    candidates = [
        (parsed, str(row.get(field)))
        for row in rows
        if (parsed := _parse_datetime(row.get(field))) is not None
    ]
    if not candidates:
        return None, None
    latest, value = max(candidates, key=lambda item: item[0])
    generated_at = _parse_datetime(
        snapshot.get("metadata", {}).get("generated_at")
    )
    age_seconds = (
        max(0.0, (generated_at - latest).total_seconds())
        if generated_at is not None
        else None
    )
    return value, age_seconds


def _matching_sentinel_health(
    rule: dict[str, Any],
    rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    identifiers = {
        str(rule.get("id", "")).lower(),
        str(rule.get("name", "")).lower(),
        str(rule.get("properties", {}).get("displayName", "")).lower(),
    }
    identifiers.discard("")
    matches = []
    for row in rows:
        haystack = " ".join(
            str(row.get(key, "")).lower()
            for key in ("ResourceId", "ResourceName", "ResourceKind", "ResourceType")
        )
        if any(identifier in haystack for identifier in identifiers):
            matches.append(row)
    return matches


def _duration_seconds(value: Any) -> int | None:
    if not isinstance(value, str):
        return None
    match = re.fullmatch(
        r"P(?:(?P<days>\d+)D)?(?:T(?:(?P<hours>\d+)H)?(?:(?P<minutes>\d+)M)?(?:(?P<seconds>\d+)S)?)?",
        value,
        flags=re.IGNORECASE,
    )
    if not match:
        return None
    return (
        int(match.group("days") or 0) * 86400
        + int(match.group("hours") or 0) * 3600
        + int(match.group("minutes") or 0) * 60
        + int(match.group("seconds") or 0)
    )


def _parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _as_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _resource_name(resource_id: str) -> str:
    return resource_id.rstrip("/").rsplit("/", 1)[-1] or resource_id


def _defender_plan(
    pricings: list[dict[str, Any]] | None,
    category: str,
) -> dict[str, Any] | None:
    if not pricings:
        return None
    for item in pricings:
        name = str(item.get("name", ""))
        display = str(item.get("properties", {}).get("displayName", ""))
        normalized = f"{name} {display}".lower()
        if category == "cspm" and (
            name.lower() == "cloudposture" or "cloud security posture" in normalized
        ):
            return item
        if category == "ai" and (
            name.lower() in {"ai", "aiservices", "cognitiveservices"}
            or "defender for ai" in normalized
            or "ai services" in normalized
        ):
            return item
    return None


def _plan_is_standard(plan: dict[str, Any] | None) -> bool:
    return (
        plan is not None
        and str(plan.get("properties", {}).get("pricingTier", "")).lower()
        == "standard"
    )


def _plan_is_free(plan: dict[str, Any] | None) -> bool:
    return (
        plan is not None
        and str(plan.get("properties", {}).get("pricingTier", "")).lower()
        == "free"
    )


def _plan_summary(plan: dict[str, Any] | None) -> dict[str, Any] | None:
    if plan is None:
        return None
    properties = plan.get("properties", {}) or {}
    return {
        "name": plan.get("name"),
        "pricing_tier": properties.get("pricingTier"),
        "sub_plan": properties.get("subPlan"),
        "inherited": properties.get("inherited"),
        "enforce": properties.get("enforce"),
        "extensions": [
            {
                "name": item.get("name"),
                "is_enabled": item.get("isEnabled"),
            }
            for item in properties.get("extensions", []) or []
        ],
    }


def _has_free_override(overrides: dict[str, list[dict[str, Any]]]) -> bool:
    return any(
        _plan_is_free(item)
        for items in overrides.values()
        for item in items or []
    )


def _key_permission_assignments(
    snapshot: dict[str, Any],
    resource_id: str,
    resource_type: str,
) -> list[dict[str, Any]]:
    definitions = snapshot.get("role_definitions", {}) or {}
    matches = []
    for assignment in snapshot.get("role_assignments", []) or []:
        properties = assignment.get("properties", {}) or {}
        assignment_scope = str(properties.get("scope", ""))
        observed_scopes = [
            str(item) for item in assignment.get("observedAtScopes", []) or []
        ]
        if not (
            _scope_applies(assignment_scope, resource_id)
            or any(_scope_applies(item, resource_id) for item in observed_scopes)
        ):
            continue
        definition = definitions.get(
            str(properties.get("roleDefinitionId", "")).lower(),
            {},
        )
        role_properties = definition.get("properties", {}) or {}
        candidates: tuple[str, ...]
        if resource_type == "microsoft.cognitiveservices/accounts":
            candidates = (
                "microsoft.cognitiveservices/accounts/listkeys/action",
                "microsoft.cognitiveservices/accounts/regeneratekey/action",
            )
        elif resource_type == "microsoft.search/searchservices":
            candidates = (
                "microsoft.search/searchservices/listadminkeys/action",
                "microsoft.search/searchservices/regenerateadminkey/action",
                "microsoft.search/searchservices/listquerykeys/action",
                "microsoft.search/searchservices/createquerykey/action",
            )
        elif resource_type == "microsoft.keyvault/vaults":
            candidates = (
                "microsoft.keyvault/vaults/secrets/read",
                "microsoft.keyvault/vaults/secrets/write",
                "microsoft.keyvault/vaults/secrets/getsecret/action",
                "microsoft.keyvault/vaults/secrets/readmetadata/action",
                "microsoft.keyvault/vaults/keys/read",
                "microsoft.keyvault/vaults/keys/write",
                "microsoft.keyvault/vaults/keys/readmetadata/action",
                "microsoft.keyvault/vaults/keys/unwrap/action",
                "microsoft.keyvault/vaults/keys/wrap/action",
                "microsoft.keyvault/vaults/keys/sign/action",
                "microsoft.keyvault/vaults/keys/decrypt/action",
                "microsoft.keyvault/vaults/keys/backup/action",
                "microsoft.keyvault/vaults/keys/restore/action",
            )
        else:
            candidates = ()
        matching: set[str] = set()
        for permission in role_properties.get("permissions", []) or []:
            action_patterns = [
                str(item).lower() for item in permission.get("actions", []) or []
            ]
            not_action_patterns = [
                str(item).lower() for item in permission.get("notActions", []) or []
            ]
            data_action_patterns = [
                str(item).lower()
                for item in permission.get("dataActions", []) or []
            ]
            not_data_action_patterns = [
                str(item).lower()
                for item in permission.get("notDataActions", []) or []
            ]
            for candidate in candidates:
                if _permission_allows(
                    candidate,
                    action_patterns,
                    not_action_patterns,
                ) or _permission_allows(
                    candidate,
                    data_action_patterns,
                    not_data_action_patterns,
                ):
                    matching.add(candidate)
        matching_list = sorted(matching)
        if matching_list:
            matches.append(
                {
                    "assignment_id": assignment.get("id"),
                    "principal_id": properties.get("principalId"),
                    "principal_type": properties.get("principalType"),
                    "role_name": role_properties.get("roleName"),
                    "assignment_scope": assignment_scope,
                    "matching_actions": matching_list,
                }
            )
    return matches


def _vault_access_policy_summary(policies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    summaries = []
    for policy in policies or []:
        permissions = policy.get("permissions", {}) or {}
        relevant = {
            kind: sorted(
                {
                    str(permission)
                    for permission in permissions.get(kind, []) or []
                    if str(permission).lower()
                    in {
                        "get",
                        "list",
                        "backup",
                        "restore",
                        "recover",
                        "purge",
                        "unwrapkey",
                        "wrapkey",
                        "sign",
                        "decrypt",
                    }
                }
            )
            for kind in ("keys", "secrets", "certificates")
        }
        if any(relevant.values()):
            summaries.append(
                {
                    "object_id": policy.get("objectId"),
                    "application_id": policy.get("applicationId"),
                    "permissions": relevant,
                }
            )
    return summaries


def _permission_allows(
    candidate: str,
    allowed_patterns: list[str],
    denied_patterns: list[str],
) -> bool:
    allowed = any(
        fnmatchcase(candidate.lower(), pattern.lower())
        for pattern in allowed_patterns
    )
    denied = any(
        fnmatchcase(candidate.lower(), pattern.lower())
        for pattern in denied_patterns
    )
    return allowed and not denied


def _scope_applies(scope: str, resource_id: str) -> bool:
    scope_lower = scope.lower().rstrip("/")
    resource_lower = resource_id.lower().rstrip("/")
    if not scope_lower:
        return False
    if scope_lower.startswith("/providers/microsoft.management/managementgroups/"):
        return resource_lower == scope_lower
    return resource_lower == scope_lower or resource_lower.startswith(scope_lower + "/")


def _classify_role(definition: dict[str, Any]) -> dict[str, Any]:
    properties = definition.get("properties", {}) or {}
    name = str(properties.get("roleName", ""))
    lowered_name = name.lower()
    privileged_names = {
        "owner",
        "contributor",
        "user access administrator",
        "role based access control administrator",
    }
    permissions = properties.get("permissions", []) or []
    actions = {
        str(action).lower()
        for permission in permissions
        for action in permission.get("actions", []) or []
    }
    data_actions = {
        str(action).lower()
        for permission in permissions
        for action in permission.get("dataActions", []) or []
    }
    privileged = lowered_name in privileged_names or "*" in actions
    reason = (
        f"the built-in role name is {name}"
        if lowered_name in privileged_names
        else "its management actions include wildcard access"
        if "*" in actions
        else "its actions can write role, role-definition, or policy assignments"
    )
    sensitive_writes = {
        "microsoft.authorization/roleassignments/write",
        "microsoft.authorization/roledefinitions/write",
        "microsoft.authorization/policyassignments/write",
    }
    if actions.intersection(sensitive_writes):
        privileged = True
    ai_data_actions = sorted(
        action
        for action in data_actions
        if action.startswith(
            (
                "microsoft.cognitiveservices/",
                "microsoft.machinelearningservices/",
                "microsoft.search/",
            )
        )
    )
    return {
        "name": name,
        "privileged": privileged,
        "reason": reason,
        "ai_data_role": bool(ai_data_actions),
        "ai_data_actions": ai_data_actions,
    }


def _pim_state(
    principal_id: str,
    role_definition_id: str,
    scope: str,
    pim: dict[str, Any],
    snapshot: dict[str, Any],
) -> tuple[str, list[Evidence]]:
    eligibility = _matching_pim_items(
        pim.get("eligibility_instances", []) or [],
        principal_id,
        role_definition_id,
        scope,
    )
    active = _matching_pim_items(
        pim.get("assignment_instances", []) or [],
        principal_id,
        role_definition_id,
        scope,
    )
    evidence: list[Evidence] = []
    if active:
        end_values = [
            item.get("properties", {}).get("endDateTime")
            or item.get("properties", {}).get("scheduleInfo", {}).get("expiration", {}).get("endDateTime")
            for item in active
        ]
        state = "active-time-bound" if any(end_values) else "permanent-active"
        evidence.append(
            _obs(
                snapshot,
                f"PIM assignment schedule evidence classified the access as {state}.",
                "Microsoft.Authorization/roleAssignmentScheduleInstances",
                {"instance_ids": [item.get("id") for item in active], "end_dates": end_values},
            )
        )
        return state, evidence
    if eligibility:
        evidence.append(
            _obs(
                snapshot,
                "A PIM eligibility schedule instance was observed.",
                "Microsoft.Authorization/roleEligibilityScheduleInstances",
                {"instance_ids": [item.get("id") for item in eligibility]},
            )
        )
        return "eligible", evidence
    if _has_gap(snapshot, "PIM", scope):
        evidence.append(
            _obs(
                snapshot,
                "PIM schedule evidence was incomplete for this scope.",
                "AIxSec coverage gaps",
            )
        )
        return "unknown", evidence
    evidence.append(
        _inf(
            snapshot,
            "The active RBAC assignment had no matching readable PIM schedule instance and is classified as standing access.",
            "AIxSec RBAC/PIM correlation",
        )
    )
    return "standing-active", evidence


def _matching_pim_items(
    items: Iterable[dict[str, Any]],
    principal_id: str,
    role_definition_id: str,
    scope: str,
) -> list[dict[str, Any]]:
    return [
        item
        for item in items
        if str(item.get("properties", {}).get("principalId", "")).lower()
        == principal_id.lower()
        and _role_id_matches(
            str(item.get("properties", {}).get("roleDefinitionId", "")),
            role_definition_id,
        )
        and str(item.get("properties", {}).get("scope", scope)).lower()
        == scope.lower()
    ]


def _role_id_matches(left: str, right: str) -> bool:
    return left.lower() == right.lower() or left.rsplit("/", 1)[-1].lower() == right.rsplit("/", 1)[-1].lower()


def _resolve_policy_effects(
    assignment: dict[str, Any],
    definition: dict[str, Any],
    definitions: dict[str, dict[str, Any]],
) -> list[str]:
    assignment_parameters = assignment.get("properties", {}).get("parameters", {}) or {}
    effects: list[str] = []
    members = definition.get("properties", {}).get("policyDefinitions", []) or []
    if members:
        for member in members:
            member_id = str(member.get("policyDefinitionId", "")).lower()
            member_definition = definitions.get(member_id, {})
            effects.extend(
                _definition_effects(
                    member_definition,
                    assignment_parameters,
                    member.get("parameters", {}) or {},
                )
            )
    else:
        effects.extend(_definition_effects(definition, assignment_parameters, {}))
    return sorted({effect for effect in effects if effect})


def _definition_effects(
    definition: dict[str, Any],
    assignment_parameters: dict[str, Any],
    member_parameters: dict[str, Any],
) -> list[str]:
    properties = definition.get("properties", {}) or {}
    effect = (
        properties.get("policyRule", {}).get("then", {}).get("effect")
        if isinstance(properties.get("policyRule"), dict)
        else None
    )
    if not isinstance(effect, str):
        return []
    match = re.fullmatch(r"\[parameters\('([^']+)'\)\]", effect, flags=re.IGNORECASE)
    if not match:
        return [effect]
    name = match.group(1)
    value = (
        member_parameters.get(name, {}).get("value")
        or assignment_parameters.get(name, {}).get("value")
        or properties.get("parameters", {}).get(name, {}).get("defaultValue")
    )
    return [str(value)] if value is not None else ["parameterized"]


def _enabled_budget_notifications(budget: dict[str, Any]) -> bool:
    notifications = budget.get("properties", {}).get("notifications", {}) or {}
    return any(
        bool(item.get("enabled")) and bool(_notification_recipients(item))
        for item in notifications.values()
        if isinstance(item, dict)
    )


def _budget_recipients(budget: dict[str, Any]) -> list[str]:
    notifications = budget.get("properties", {}).get("notifications", {}) or {}
    recipients: set[str] = set()
    for item in notifications.values():
        if isinstance(item, dict) and item.get("enabled"):
            recipients.update(_notification_recipients(item))
    return sorted(recipients)


def _notification_recipients(notification: dict[str, Any]) -> list[str]:
    recipients: list[str] = []
    for key in ("contactEmails", "contactGroups", "contactRoles"):
        recipients.extend(str(value) for value in notification.get(key, []) or [])
    return recipients


def _enabled_log_destinations(settings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    enabled: list[dict[str, Any]] = []
    for setting in settings:
        properties = setting.get("properties", {}) or {}
        logs_enabled = any(
            log.get("enabled") is True
            for log in properties.get("logs", []) or []
        )
        if not logs_enabled:
            continue
        categories = [
            log.get("category") or log.get("categoryGroup")
            for log in properties.get("logs", []) or []
            if log.get("enabled") is True
        ]
        destinations = (
            ("Log Analytics workspace", properties.get("workspaceId")),
            ("Storage account", properties.get("storageAccountId")),
            (
                "Event Hub authorization rule",
                properties.get("eventHubAuthorizationRuleId"),
            ),
            ("Marketplace partner", properties.get("marketplacePartnerId")),
        )
        for destination_type, destination in destinations:
            if not destination:
                continue
            enabled.append(
                {
                    "setting_id": setting.get("id"),
                    "destination": destination,
                    "destination_type": destination_type,
                    "categories": categories,
                }
            )
    return enabled


def _interesting_activity_event(event: dict[str, Any]) -> bool:
    operation = _nested_display(event.get("operationName")).lower()
    resource_id = str(event.get("resourceId", "")).lower()
    return any(
        token in operation or token in resource_id
        for token in (
            "microsoft.authorization/roleassignments",
            "microsoft.authorization/policyassignments",
            "microsoft.cognitiveservices/accounts",
            "microsoft.machinelearningservices/workspaces",
            "microsoft.search/searchservices",
            "microsoft.compute/virtualmachines",
        )
    ) and any(token in operation for token in ("write", "delete", "create", "update"))


def _private_link_map(resources: list[dict[str, Any]]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for resource in resources:
        if str(resource.get("type", "")).lower() != "microsoft.network/privateendpoints":
            continue
        targets = []
        properties = resource.get("properties", {}) or {}
        connections = (
            properties.get("privateLinkServiceConnections", [])
            or properties.get("manualPrivateLinkServiceConnections", [])
            or []
        )
        for connection in connections:
            target = connection.get("properties", {}).get("privateLinkServiceId")
            if target:
                targets.append(str(target))
        result[str(resource.get("id", "")).lower()] = targets
    return result


def _linked_resources(resource: dict[str, Any]) -> list[dict[str, str]]:
    properties = resource.get("properties", {}) or {}
    relationships = []
    for key in (
        "storageAccount",
        "keyVault",
        "containerRegistry",
        "applicationInsights",
        "workspaceHubConfig",
    ):
        value = properties.get(key)
        if isinstance(value, str) and value.startswith("/"):
            relationships.append(
                {
                    "relationship": key,
                    "resource_id": value,
                    "claim": EvidenceKind.OBSERVED.value,
                }
            )
    return relationships


def _policy_targets_user(policy: dict[str, Any], principal_id: str) -> bool:
    if str(policy.get("state", "")).lower() != "enabled":
        return False
    users = policy.get("conditions", {}).get("users", {}) or {}
    includes = {str(item).lower() for item in users.get("includeUsers", []) or []}
    excludes = {str(item).lower() for item in users.get("excludeUsers", []) or []}
    principal = principal_id.lower()
    if "all" in excludes or principal in excludes:
        return False
    return "all" in includes or principal in includes


def _policy_requires_mfa(policy: dict[str, Any]) -> bool:
    grant = policy.get("grantControls", {}) or {}
    controls = {str(item).lower() for item in grant.get("builtInControls", []) or []}
    return "mfa" in controls or bool(grant.get("authenticationStrength"))


def _privileged_user_ids(snapshot: dict[str, Any]) -> set[str]:
    definitions = snapshot.get("role_definitions", {}) or {}
    users = set()
    for assignment in snapshot.get("role_assignments", []) or []:
        properties = assignment.get("properties", {}) or {}
        role = definitions.get(
            str(properties.get("roleDefinitionId", "")).lower(),
            {},
        )
        if (
            str(properties.get("principalType", "")).lower() == "user"
            and _classify_role(role)["privileged"]
            and properties.get("principalId")
        ):
            users.add(str(properties["principalId"]))
    for members in (
        snapshot.get("graph", {}).get("group_members", {}) or {}
    ).values():
        for member in members or []:
            if member.get("id"):
                users.add(str(member["id"]))
    return users


def _has_gap(snapshot: dict[str, Any], component: str, scope: str | None = None) -> bool:
    normalized_scope = (
        str(scope).strip().rstrip("/").lower()
        if scope is not None
        else None
    )
    for gap in snapshot.get("coverage_gaps", []) or []:
        if component.lower() not in str(gap.get("component", "")).lower():
            continue
        gap_scope = str(gap.get("scope", "")).strip().rstrip("/").lower()
        if normalized_scope is None or normalized_scope == gap_scope:
            return True
    return False


def _assessment_resource_id(item: dict[str, Any]) -> str:
    details = item.get("properties", {}).get("resourceDetails", {}) or {}
    return str(details.get("id") or details.get("resourceId") or "")


def _assessment_looks_ai_related(item: dict[str, Any]) -> bool:
    text = json.dumps(item).lower()
    return any(
        token in text
        for token in ("artificial intelligence", "openai", "foundry", "cognitive", "machine learning")
    )


def _nested_display(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("localizedValue") or value.get("value") or "")
    return str(value or "")


def _group_by(items: Iterable[dict[str, Any]], key: str) -> dict[str, list[dict[str, Any]]]:
    result: dict[str, list[dict[str, Any]]] = {}
    for item in items:
        result.setdefault(str(item.get(key)), []).append(item)
    return result


def _is_broad_scope(scope: str) -> bool:
    lowered = scope.lower().strip("/")
    return (
        lowered.startswith("providers/microsoft.management/managementgroups/")
        or re.fullmatch(r"subscriptions/[^/]+", lowered) is not None
        or re.fullmatch(r"subscriptions/[^/]+/resourcegroups/[^/]+", lowered) is not None
    )


def _subscription_id(resource_id: str) -> str | None:
    parts = resource_id.strip("/").split("/")
    lowered = [part.lower() for part in parts]
    if "subscriptions" not in lowered:
        return None
    index = lowered.index("subscriptions")
    return parts[index + 1] if index + 1 < len(parts) else None


def _parent_scope(resource_id: str) -> str:
    lowered = resource_id.lower()
    marker = "/providers/microsoft.authorization/"
    index = lowered.find(marker)
    return resource_id[:index] if index >= 0 else resource_id


def _obs(
    snapshot: dict[str, Any],
    summary: str,
    source: str,
    data: dict[str, Any] | None = None,
) -> Evidence:
    return Evidence(
        kind=EvidenceKind.OBSERVED,
        summary=summary,
        source=source,
        collected_at=str(snapshot.get("metadata", {}).get("generated_at") or utc_now()),
        data=data or {},
    )


def _inf(
    snapshot: dict[str, Any],
    summary: str,
    source: str,
    data: dict[str, Any] | None = None,
) -> Evidence:
    return Evidence(
        kind=EvidenceKind.INFERRED,
        summary=summary,
        source=source,
        collected_at=str(snapshot.get("metadata", {}).get("generated_at") or utc_now()),
        data=data or {},
    )


def _coverage_gap(item: dict[str, Any]) -> CoverageGap:
    status_text = str(item.get("status", ControlStatus.UNKNOWN.value))
    try:
        status = ControlStatus(status_text)
    except ValueError:
        status = ControlStatus.UNKNOWN
    return CoverageGap(
        component=str(item.get("component", "Unknown")),
        scope=str(item.get("scope", "Unknown")),
        reason=str(item.get("reason", "Unspecified coverage gap")),
        error_code=(
            str(item["error_code"]) if item.get("error_code") is not None else None
        ),
        http_status=_integer(item.get("http_status")),
        status=status,
        collected_at=str(item.get("collected_at") or utc_now()),
        least_privilege_read=least_privilege_read(str(item.get("component", ""))),
    )


def _source_record(item: dict[str, Any]) -> SourceRecord:
    return SourceRecord(
        component=str(item.get("component", "Unknown")),
        scope=str(item.get("scope", "Unknown")),
        method=str(item.get("method", "GET")),
        url=str(item.get("url", "")),
        collected_at=str(item.get("collected_at") or utc_now()),
        complete=bool(item.get("complete")),
        item_count=int(item.get("item_count", 0) or 0),
        page_count=int(item.get("page_count", 1) or 1),
        error=str(item["error"]) if item.get("error") else None,
    )


def _id(prefix: str, *parts: Any) -> str:
    digest = hashlib.sha256(
        "|".join(str(part) for part in parts).encode("utf-8")
    ).hexdigest()[:12]
    return f"{prefix}-{digest}"


def _finding_sort_key(finding: Finding) -> tuple[int, int, str]:
    severity_order = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    status_order = {
        ControlStatus.FAIL: 0,
        ControlStatus.UNKNOWN: 1,
        ControlStatus.REVIEW: 2,
        ControlStatus.PASS: 3,
        ControlStatus.NOT_APPLICABLE: 4,
    }
    return (
        severity_order[finding.severity],
        status_order[finding.status],
        finding.title.lower(),
    )
