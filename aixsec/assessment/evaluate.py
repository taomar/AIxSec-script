from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from ..collection.applications import (
    APP_TYPES, default_host, primary_targets, project_applications, resource_type as hosted_resource_type, scoped_id,
)
from ..collection.azure import (
    APPLICATION_INSIGHTS_TABLES,
    AI_GATEWAY_TYPES,
    AI_PRIMARY_TYPES,
    DIAGNOSTIC_CATEGORY_DEDICATED_TABLES,
    DIAGNOSTIC_SOURCE_CATEGORY_DEDICATED_TABLES,
    DIAGNOSTIC_TABLE_CATEGORIES,
    DIAGNOSTIC_TABLE_SOURCE_ID_STATES,
    ENTRA_DIAGNOSTIC_CATEGORY_TABLES,
    MONITORED_SECURITY_TABLES,
    _diagnostic_route_table_candidates,
    normalize_diagnostic_category,
)
from ..identity import (
    arm_resource_reference,
    canonical_principal_type,
    directory_id,
    graph_principal_name,
    in_assessed_scope,
    managed_identity_links,
    meaningful_principal_name,
    normalize_principal_id,
    policy_assignment_scope,
    policy_identity_links,
    principal_category,
    principal_type_label,
    user_assigned_identity_name,
)
from ..inventory import apply_inventory_limits, incomplete_inventory, is_model_account
from ..network import resource_network_posture, service_endpoint_claims, service_endpoint_evidence
from ..scope import (
    describe_scope,
    directory_names,
    evidence_applies_to_subscription as _scope_evidence_applies_to_subscription,
    evidence_subscription_scope,
    scope_names,
    subscription_label,
)
from ..permissions import (
    allowed_role_actions,
    identity_access_records,
    parse_datetime as _parse_datetime,
    permission_allows,
    pim_activation_rule_kind,
    pim_instance_is_current as _pim_instance_is_current,
    role_definition_decision,
    role_permission_impacts,
)
from .access import build_access_events
from .guidance import (
    QUIET_ACTION,
    QUIET_EXPLANATION,
    customer_action_band,
    customer_action_family,
    least_privilege_read,
)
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
from .defender import DEFENDER_PLANS, _defender_plan_evidence, _defender_plan_tier
from .policy import build_policy_decisions, build_policy_evidence

DIAGNOSTIC_CATEGORY_TABLES = {
    category: table.lower()
    for category, table in (
        DIAGNOSTIC_CATEGORY_DEDICATED_TABLES.items()
    )
}

ACTIVITY_LOG_CATEGORY_CONTRACT = (
    "Administrative",
    "Security",
    "ServiceHealth",
    "ResourceHealth",
    "Alert",
    "Autoscale",
    "Recommendation",
    "Policy",
)

SERVICE_INCLUDED_90_DAY_TABLES = {
    "azureactivity",
    "usage",
    *(name.lower() for name in APPLICATION_INSIGHTS_TABLES),
    "appavailabilityresults",
    "appbrowsertimings",
    "appgenaicontent",
    "appmetrics",
    "apppageviews",
    "appperformancecounters",
    "appsystemevents",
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
        "url": "https://learn.microsoft.com/graph/api/riskyusers-list?view=graph-rest-1.0",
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
    {
        "title": "Microsoft Foundry logging overview",
        "url": "https://cyphora.io/blog/microsoft-foundry/microsoft-foundry-logging-overview/",
    },
    {
        "title": "Azure AI Services account supported logs",
        "url": "https://learn.microsoft.com/azure/azure-monitor/reference/supported-logs/microsoft-cognitiveservices-accounts-logs",
    },
    {
        "title": "Foundry project supported logs",
        "url": "https://learn.microsoft.com/azure/azure-monitor/reference/supported-logs/microsoft-cognitiveservices-accounts-projects-logs",
    },
    {
        "title": "Foundry diagnostic logging",
        "url": "https://learn.microsoft.com/azure/foundry/how-to/diagnostic-logging",
    },
    {
        "title": "Foundry agent tracing setup",
        "url": "https://learn.microsoft.com/azure/foundry/observability/how-to/trace-agent-setup",
    },
    {
        "title": "Protect generative AI content",
        "url": "https://learn.microsoft.com/azure/azure-monitor/app/protect-sensitive-content",
    },
    {
        "title": "Microsoft Entra diagnostic log options",
        "url": "https://learn.microsoft.com/entra/identity/monitoring-health/concept-diagnostic-settings-logs-options",
    },
    {
        "title": "Sentinel cross-workspace queries",
        "url": "https://learn.microsoft.com/azure/sentinel/extend-sentinel-across-workspaces-tenants",
    },
]

APIM_NETWORK_REFERENCE = (
    "https://learn.microsoft.com/azure/api-management/virtual-network-concepts"
)
APIM_API_REFERENCE = (
    "https://learn.microsoft.com/rest/api/apimanagement/api/list-by-service"
)
APIM_BACKEND_REFERENCE = (
    "https://learn.microsoft.com/azure/api-management/backends"
)
APIM_POLICY_REFERENCE = (
    "https://learn.microsoft.com/azure/api-management/set-backend-service-policy"
)
AI_APPLICATION_REFERENCE = "https://learn.microsoft.com/azure/well-architected/ai/application-design"


def _scoped_hosted_apps(snapshot: dict[str, Any]) -> list[dict]:
    """A saved projection cannot outlive its selected AI targets or subscription boundary."""
    tenant = directory_id((snapshot.get("metadata") or {}).get("tenant_id"))
    subscriptions = {str(s["subscriptionId"]).lower() for s in snapshot.get("subscriptions") or []
                     if s.get("subscriptionId") and (not s.get("tenantId") or directory_id(s["tenantId"]) == tenant)}
    primary = primary_targets(snapshot, tenant, subscriptions)
    apps = []
    for app in snapshot.get("hosted_apps") or []:
        rid = scoped_id(app.get("id"), subscriptions)
        kind = hosted_resource_type(rid)
        if (not rid or kind not in APP_TYPES or kind != str(app.get("type")).lower()
                or rid.lower().split("/")[2] != str(app.get("subscription_id")).lower()):
            continue
        links = [link for link in app.get("linked_resources") or []
                 if _normalized_resource_id(link.get("resource_id")) in primary]
        if not links:
            continue
        config = app.get("hosted_application") or {}
        if config.get("configuration_returned") is not True:
            # Retain the independent link but not a stale hostname or ingress setting.
            apps.extend(project_applications({rid: {"id": rid, "links": links}}, {}, {}, subscriptions))
            continue
        host = default_host(config.get("default_host"), kind == "microsoft.app/containerapps")
        apps.append({**app, "linked_resources": links, "hosted_application": {
            **config, "default_host": host, "runtime_traffic_observed": False,
        }})
    return apps


def _hosted_backend_ids(snapshot: dict[str, Any]) -> set[str]:
    return {_normalized_resource_id(app["id"]) for app in snapshot.get("hosted_apps") or []
            if app["hosted_application"].get("default_host")}


def evaluate_snapshot(snapshot: dict[str, Any]) -> ScanReport:
    if snapshot.get("hosted_apps"):
        snapshot = {**snapshot, "hosted_apps": _scoped_hosted_apps(snapshot)}
    metadata = dict(snapshot.get("metadata", {}))
    metadata.setdefault("generated_at", utc_now())
    metadata.setdefault("scan_state", "PARTIAL" if snapshot.get("coverage_gaps") else "COMPLETE")
    failed = incomplete_inventory(snapshot)
    if failed:
        metadata["scan_state"] = "PARTIAL"
        metadata["incomplete_inventory"] = failed
        snapshot = {**snapshot, "metadata": metadata}
    inventory = _build_inventory(snapshot)
    access_events = build_access_events(snapshot)
    coverage_only = _coverage_only_scan(snapshot)
    if coverage_only:
        metadata["scan_state"] = "PARTIAL"
    budget_assessments = (
        [] if coverage_only else _build_budget_assessments(snapshot)
    )
    metadata["scope_names"] = scope_names(snapshot)
    named_objects = directory_names(snapshot)
    if named_objects:
        metadata["directory_names"] = named_objects
    identities = {} if coverage_only else _principal_identity_index(snapshot)
    access_reviews = [] if coverage_only else _build_access_reviews(
        snapshot, identities, metadata["scope_names"]
    )
    principal_presentations = (
        {}
        if coverage_only
        else _principal_presentation_index(
            identities,
            access_reviews,
        )
    )
    policy_decisions = (
        [] if coverage_only else build_policy_decisions(snapshot)
    )
    policy_evidence = (
        {} if coverage_only else build_policy_evidence(snapshot)
    )

    findings: list[Finding] = []
    findings.extend(_evaluate_scan_coverage(snapshot))
    if not coverage_only:
        findings.extend(_evaluate_rbac_and_pim(snapshot))
        findings.extend(
            _evaluate_identity(
                snapshot,
                principal_presentations,
            )
        )
        findings.extend(
            _evaluate_policy_decisions(snapshot, policy_decisions)
        )
        findings.extend(_evaluate_cost(snapshot, budget_assessments))
        findings.extend(_evaluate_network_auth_and_models(snapshot))
        findings.extend(_evaluate_apim_gateways(snapshot))
        findings.extend(_evaluate_hosted_applications(snapshot))
        findings.extend(_evaluate_monitoring(snapshot))
        findings.extend(_evaluate_entra_logging(snapshot))
        findings.extend(
            _evaluate_foundry_application_observability(snapshot)
        )
        findings.extend(_evaluate_sentinel(snapshot))
        findings.extend(_evaluate_defender(snapshot))
        findings.extend(_evaluate_key_and_vault_posture(snapshot))
        findings.extend(_evaluate_correlated_risks(snapshot))
        findings.extend(_manual_security_checklists(snapshot))
    _attach_principal_presentations(
        findings,
        principal_presentations,
    )
    _attach_finding_guidance(findings)
    _attach_finding_presentation(findings, snapshot)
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
        policy_evidence=policy_evidence,
        landing_zone_alignment=landing_zone_alignment,
        coverage_matrix=coverage_matrix,
        references=REFERENCES,
    )


def _coverage_only_scan(snapshot: dict[str, Any]) -> bool:
    scope = snapshot.get("metadata", {}).get("scope", {}) or {}
    if scope.get("coverage_only") is True:
        return True
    if snapshot.get("subscriptions"):
        return False
    if snapshot.get("metadata", {}).get("live_scan") is True:
        return True
    return any(
        str(gap.get("error_code", "")).upper()
        == "NO_ASSESSABLE_SUBSCRIPTIONS"
        for gap in snapshot.get("coverage_gaps", []) or []
    )


def _attach_finding_guidance(findings: list[Finding]) -> None:
    profiles: dict[str, dict[str, Any]] = {
        "Coverage": {
            "owner": "AIxSec scan operator or cloud platform reader",
            "where": "Governance & evidence > Coverage gaps and source manifest",
            "why": "Unreadable or partial sources can hide both healthy and unhealthy configuration.",
            "steps": [
                "Open the named coverage gap and confirm the exact source, scope, status code, and collection time.",
                "Retry with the intended current tenant/session or document the source as an approved exclusion; do not grant tenant-wide admin automatically.",
                "Rerun AIxSec and compare the same source manifest row.",
            ],
            "closure": "The source is complete, or an approved exclusion names the owner, reason, and review date.",
        },
        "RBAC and PIM": {
            "owner": "Identity and Azure RBAC owner",
            "where": "Access investigation and the named scope in Access control (IAM) / PIM",
            "why": "Standing or unresolved privilege can affect every inherited AI resource.",
            "steps": [
                "Confirm the principal owner, business purpose, role permissions, scope, and inheritance.",
                "Compare active and eligible PIM evidence, approval/MFA requirements, and activation duration.",
                "Remove or narrow only access that the owner confirms is unnecessary.",
            ],
            "closure": "Approved access is scoped, owned, and supported by current PIM/access-review evidence.",
        },
        "AI data-plane access": {
            "owner": "AI application owner and identity owner",
            "where": "Access investigation > principal assignments",
            "why": "Broad AI/Search/ML data actions can reach multiple projects or data planes.",
            "steps": [
                "Identify the workload or person using the data action and the exact resources required.",
                "Compare the assigned scope with the approved project/resource boundary.",
                "Record justification or narrow the assignment through the normal access process.",
            ],
            "closure": "The assignment scope and principal ownership match an approved workload need.",
        },
        "Compromised identities": {
            "owner": "Identity protection or incident-response owner",
            "where": "Microsoft Entra admin center > ID Protection > Risky users and Risky sign-ins",
            "why": "A retained identity-risk signal can affect privileged Azure operations, but is not proof of compromise.",
            "steps": [
                "Validate the current risk state, sign-ins, principal ownership, and privileged assignments.",
                "Follow the approved identity incident process for session revocation, disablement, credential reset, or dismissal.",
                "Rerun after the identity state and access path are reviewed.",
            ],
            "closure": "The risk is remediated/dismissed with incident evidence, or the identity is contained and access is reviewed.",
        },
        "MFA and Conditional Access": {
            "owner": "Conditional Access and authentication-methods owner",
            "where": "Microsoft Entra admin center > Protection and Authentication methods > Activity",
            "why": "Registration, policy targeting, and actual enforcement are separate facts.",
            "steps": [
                "Review the targeted user/group, exclusions, applications, grant operator, authentication strength, device, and risk conditions.",
                "Treat missing registration/report evidence as UNKNOWN; retry the tenant report without assuming missing privilege or missing MFA.",
                "Validate a permitted recent sign-in result or existing policy sign-off separately.",
            ],
            "closure": "Policy targeting/enforcement and registration evidence are both current, scoped, and independently recorded.",
        },
        "Keyless authentication": {
            "owner": "AI service owner",
            "where": "Named AI resource > Keys and Endpoint / Identity",
            "why": "Local keys can bypass managed-identity governance when still enabled.",
            "steps": [
                "Inventory clients that still depend on local keys.",
                "Validate Microsoft Entra authentication for each client before changing local authentication.",
                "Use the approved change process to disable local auth and rotate remaining keys when applicable.",
            ],
            "closure": "Clients use approved Entra identities and the resource reports the intended local-auth state.",
        },
        "AI key access": {
            "owner": "AI service owner and RBAC owner",
            "where": "Named resource > Access control (IAM) and Activity log",
            "why": "Resource settings and role permissions jointly determine whether keys may be used.",
            "steps": [
                "Confirm whether local authentication is enabled and whether any retained assignment can list or regenerate keys.",
                "Resolve RBAC coverage gaps before concluding that no permission exists.",
                "Investigate retained key-operation metadata through the approved operations process.",
            ],
            "closure": "Local-auth and key-permission evidence are complete and match the approved client design.",
        },
        "Linked Key Vault": {
            "owner": "Key Vault owner and AI workload owner",
            "where": "Named vault > Networking, Access control, and Diagnostic settings",
            "why": "A linked vault can expose workload secrets or keys if lifecycle, network, or access controls are weak.",
            "steps": [
                "Confirm the exact vault link and workload identity.",
                "Review purge protection, soft delete, network access, RBAC/access policies, and audit routing.",
                "Track secret/certificate lifecycle in the vault process; AIxSec does not read values.",
            ],
            "closure": "The linked vault is owned, protected, monitored, and accessible only through the approved identity path.",
        },
        "AI policy guardrails": {
            "owner": "Azure Policy or landing-zone owner",
            "where": "Policies / guardrails > exact decision trace",
            "why": "Assignment presence alone does not prove an effective deny at the intended scope.",
            "steps": [
                "Open every applicable trace and review scope, effect, enforcement mode, parameters, exclusions, exemptions, and version.",
                "Compare the inferred create-time decision with current PolicyResources evidence.",
                "Record an approved exception or update the policy through policy-as-code/change control.",
            ],
            "closure": "The effective trace and approved scope baseline support the intended outcome without unresolved exemption or parameter ambiguity.",
        },
        "Cost Management": {
            "owner": "FinOps or subscription cost owner",
            "where": "Budgets and anomaly alerts",
            "why": "Budgets and notifications provide visibility, not a hard spending cap or proven delivery.",
            "steps": [
                "Confirm scope, amount, current period, actual/forecast thresholds, and recipient ownership.",
                "Review referenced action groups and fired-alert attribution.",
                "Validate a safe notification through the owning process and record the result.",
            ],
            "closure": "Current budget/anomaly configuration has owned recipients and independently verified delivery.",
        },
        "Defender for Cloud": {
            "owner": "Cloud security posture owner",
            "where": "Defender for Cloud > Environment settings and Recommendations",
            "why": "Plan state and recommendation health determine the available posture evidence.",
            "steps": [
                "Confirm the intended subscription CloudPosture and AI plans, reported coverage status, and licensing.",
                "Review each retained unhealthy or unreadable AI recommendation with its owner.",
                "Rerun after plan or recommendation state changes.",
            ],
            "closure": "Intended plans are effective and applicable recommendations have an owner and disposition.",
        },
        "AI network exposure": {
            "owner": "Network and AI service owner",
            "where": "Named resource > Networking",
            "why": "Public settings, firewall defaults, and private endpoints jointly shape exposure.",
            "steps": [
                "Compare publicNetworkAccess and firewall/default action with the approved design.",
                "Verify private endpoint approval, DNS, routing, and intended client/egress paths separately.",
                "Use change control for any network restriction.",
            ],
            "closure": "Management metadata and independent DNS/routing evidence match the approved network path.",
        },
        "Encryption": {
            "owner": "Data protection or service owner",
            "where": "Named resource > Encryption",
            "why": "CMK requirements depend on the organization's data classification and recovery baseline.",
            "steps": [
                "Identify the applicable encryption baseline and data classification.",
                "Compare key source, vault ownership, rotation, availability, and recovery requirements.",
                "Record why service-managed or customer-managed keys are approved.",
            ],
            "closure": "The resource encryption design is approved against a named organizational baseline.",
        },
        "AI model lifecycle": {
            "owner": "Model or AI platform owner",
            "where": "Named Foundry/AI account > Model deployments",
            "why": "Unsupported or unowned deployments can create operational and safety risk.",
            "steps": [
                "Confirm model/version support, owner, purpose, provisioning state, and retirement date.",
                "Review the linked RAI/content-filter policy and existing functional validation.",
                "Record the lifecycle decision for every retained deployment.",
            ],
            "closure": "Every deployment has an owner, supported version decision, retirement plan, and approved safety-policy evidence.",
        },
        "Responsible AI configuration": {
            "owner": "AI safety or model owner",
            "where": "Named AI account > RAI policies / content filters",
            "why": "Unreadable policy metadata prevents a configuration conclusion; metadata alone does not prove runtime behavior.",
            "steps": [
                "Restore or independently verify policy metadata read visibility.",
                "Compare configured filters and prompt-shield settings with the approved safety baseline.",
                "Use existing approved functional test evidence; do not submit sensitive prompts merely to clear the finding.",
            ],
            "closure": "Policy metadata is readable and the owner has current approved runtime-validation evidence.",
        },
        "AI gateway ingress": {
            "owner": "API Management and network owner",
            "where": "Named API Management service > Network",
            "why": "Gateway ingress is independent from backend AI network privacy.",
            "steps": [
                "Confirm the intended client ingress mode, tier, public setting, VNet mode, and Gateway private endpoint state.",
                "Review WAF, authentication, authorization, and IP restrictions for intentional public ingress.",
                "Validate DNS/routing before changing public access.",
            ],
            "closure": "The effective client path and gateway controls match the approved ingress architecture.",
        },
        "Hosted AI application": {
            "owner": "Application and AI service owners",
            "where": "Named app or slot > Networking, Identity and Service Connector; target > Access control",
            "why": "A hosted client can have different ingress and authorization controls from its AI target.",
            "steps": [
                "Confirm caller authentication, authorization and the intended ingress separately from the AI endpoint.",
                "Prefer keyless Microsoft Entra managed identity where supported. Verify the identity actually used and limit each assignment to the necessary actions and scope.",
                "Use approved telemetry to confirm actual calls and audit coverage without collecting prompts.",
            ],
            "closure": "The owner verifies the client path, identity, least-privilege role, intended destination and audit evidence or records the exception.",
        },
        "AI gateway relationship": {
            "owner": "API Management and AI backend owner",
            "where": "Named API Management service > APIs / Backends / Policies",
            "why": "Endpoint or identity correlation suggests a relationship but does not prove routing or policy effectiveness.",
            "steps": [
                "Confirm the exact API/default, policy, referenced backend, or pool relationship and owning application.",
                "Use --include-apim-policy-routing only when receiving policy XML is approved; static candidates remain configuration evidence, not effective routing.",
                "Review authentication, authorization, token/rate limits, content safety, observability, and backend privacy.",
                "Document product/workspace/fragment, dynamic-expression, conditional, and runtime blind spots that management metadata cannot resolve.",
            ],
            "closure": "The gateway-to-backend relationship and control ownership are documented and independently verified.",
        },
        "Azure Activity Log": {
            "owner": "Subscription operations owner",
            "where": "Azure Monitor > Activity log",
            "why": "Automatic recording is separate from centralized export, retention, and detection.",
            "steps": [
                "No change is required for native recording when this finding passes.",
                "Use the Security logging finding to review Administrative export and retention.",
                "Retain the subscription/time evidence for audit.",
            ],
            "closure": "Native recording is documented and any required export is independently verified.",
        },
        "Security logging": {
            "owner": "Service owner and SOC logging owner",
            "where": "Named resource/subscription > Diagnostic settings",
            "why": "Each resource, project, and subscription needs its own supported routed categories.",
            "steps": [
                "Compare required, advertised, enabled, and routed categories/groups on the same setting.",
                "Confirm the approved destination, retention, and source-specific ingestion.",
                "Resolve unreadable/partial category evidence before treating absence as misconfiguration.",
            ],
            "closure": "Required categories are routed at every applicable scope and source-specific delivery is evidenced or documented.",
        },
        "Identity logging": {
            "owner": "Microsoft Entra monitoring owner",
            "where": "Microsoft Entra admin center > Monitoring & health > Diagnostic settings",
            "why": "Audit and workload sign-in categories are independent from Microsoft Graph API checks.",
            "steps": [
                "Confirm every required category and destination at tenant scope.",
                "Review each destination-specific query/table state and exact AADTenantId evidence.",
                "Document approved split-workspace correlation or restore unreadable routes.",
            ],
            "closure": "Required Entra categories have owned routes and exact-tenant delivery evidence or an approved documented exception.",
        },
        "Foundry application observability": {
            "owner": "Foundry project owner and observability owner",
            "where": "Foundry project/account connections and linked Application Insights",
            "why": "A shared link or component traffic does not by itself prove project/agent trace use.",
            "steps": [
                "Confirm the direct project connection and exact component/workspace ownership.",
                "Review eligible App tables, aggregate source match, split-workspace correlation, and content-retention policy.",
                "Confirm SDK trace/content-capture settings without exporting prompts or custom dimensions.",
            ],
            "closure": "Connection, component, workspace, privacy, and project-use evidence are owned and documented.",
        },
        "Security monitoring": {
            "owner": "SOC detection owner",
            "where": "Azure Monitor alerts, scheduled query rules, and Activity log",
            "why": "String-level configuration hints do not prove enabled rules, query correctness, delivery, or response.",
            "steps": [
                "Review retained hints/events for privilege, policy, and AI resource changes.",
                "Open the actual rule, validate enabled state/KQL/action group, and confirm owner/delivery.",
                "Record approved change or incident correlation for retained historical events.",
            ],
            "closure": "Required detections are enabled, tested through the approved process, delivered, and owned.",
        },
        "Microsoft Sentinel": {
            "owner": "Microsoft Sentinel workspace owner",
            "where": "Named workspace > Microsoft Sentinel",
            "why": "Onboarding, connector configuration, and health are separate from Log Analytics routing.",
            "steps": [
                "Confirm whether Sentinel or another SIEM is authoritative for this workspace.",
                "Review onboarding, connector inventory, and SentinelHealth evidence.",
                "Document the alternate SIEM path or repair the named unreadable/failed component.",
            ],
            "closure": "The authoritative SIEM path, connectors, and health are readable and owned.",
        },
        "Sentinel ingestion": {
            "owner": "Logging pipeline or SOC data owner",
            "where": "Logging paths > exact source/workspace route",
            "why": "Shared-workspace traffic cannot prove delivery for a specific source/category.",
            "steps": [
                "Verify the exact source ID, setting, category/group, destination, and table plan.",
                "Compare source-filtered aggregate rows and query completeness.",
                "Use normal safe activity or existing traffic evidence; do not enable sensitive payload logging just to pass.",
            ],
            "closure": "A unique source/category route has recent evidence or an approved quiet-workload explanation.",
        },
        "Sentinel analytics": {
            "owner": "SOC analytics-rule owner",
            "where": "Named Sentinel workspace > Analytics and Health",
            "why": "Enabled configuration, source data, schedule, incident creation, and execution health all affect detection.",
            "steps": [
                "Confirm rule owner, enabled state, query frequency/period, incident creation, and suppression.",
                "Review matching SentinelHealth and recent relevant source ingestion.",
                "Inspect saved KQL/entity mapping through the authorized SOC process.",
            ],
            "closure": "The rule is enabled, healthy, fed by relevant data, and supported by approved query/incident evidence.",
        },
        "Sentinel retention": {
            "owner": "Log Analytics data owner",
            "where": "Named workspace > Tables and Usage/estimated costs",
            "why": "Queryable retention and total retention support different investigation workflows.",
            "steps": [
                "Compare scan/alert lookback with effective query retention for each relevant table.",
                "Compare total retention with the approved investigation/regulatory/minimization baseline.",
                "Resolve conflicting or unreadable default/table metadata before changing retention.",
            ],
            "closure": "Queryable and total retention meet a named approved policy with no unresolved metadata conflict.",
        },
        "Log Analytics data export": {
            "owner": "Log Analytics and downstream archive owner",
            "where": "Named workspace > Data export",
            "why": "Export configuration and aggregate metrics do not prove source-specific delivery or downstream retention.",
            "steps": [
                "Confirm the rule is enabled for intended supported tables and the exact destination.",
                "Review RecordsExported, BytesExported, and ExportFailed as separate usable metrics.",
                "Verify downstream ownership, retention, immutability, and delivery independently.",
            ],
            "closure": "Required export rules and all three metrics are readable, and downstream evidence is owned.",
        },
        "Correlated AI risk": {
            "owner": "AI security risk owner and resource owner",
            "where": "Findings > each underlying control on the named resource",
            "why": "Multiple independent weaknesses raise priority but do not prove exploitation.",
            "steps": [
                "Open every contributing finding and validate it independently.",
                "Sequence containment/remediation through the owning network, identity, logging, and service teams.",
                "Rerun and close only when each contributing signal has evidence.",
            ],
            "closure": "Each contributing weakness has been remediated, accepted, or disproven with retained evidence.",
        },
    }

    for finding in findings:
        if finding.control == "Manual AI security assessment":
            finding.guidance = _manual_finding_guidance(finding)
        elif finding.finding_id.startswith(
            "authentication-registration-"
        ):
            finding.guidance = _registration_unknown_guidance(
                finding
            )
        elif finding.control == "Cost Management":
            finding.guidance = _cost_finding_guidance(finding)
        else:
            profile = profiles.get(
                finding.control,
                {
                    "owner": "Named resource or control owner",
                    "where": "Finding details and the named Azure scope",
                    "why": "The retained evidence requires an owner decision.",
                    "steps": [
                        "Confirm the evidence source, affected scope, and owner.",
                        "Compare the observed state with the approved baseline.",
                        "Record the decision and rerun when evidence changes.",
                    ],
                    "closure": "The owner records an approved outcome with current evidence.",
                },
            )
            finding.guidance = _stateful_guidance(
                finding,
                profile,
            )
        finding.recommendation = finding.guidance["next_steps"][0]


_LOGGING_PRESENTATION_CONTROLS = {
    "Azure Activity Log",
    "Security logging",
    "Identity logging",
    "Foundry application observability",
    "Security monitoring",
    "Microsoft Sentinel",
    "Sentinel ingestion",
    "Sentinel analytics",
    "Sentinel retention",
    "Log Analytics data export",
}

_LOGGING_CONTEXT_FIELDS = {
    "source_id": "Source",
    "resource_id": "Source resource",
    "setting_id": "Diagnostic setting",
    "diagnostic_setting_id": "Diagnostic setting",
    "workspace_id": "Destination workspace",
    "destination_id": "Destination",
    "destination_resource_id": "Destination",
    "table": "Table",
    "table_name": "Table",
    "tables": "Tables",
    "eligible_analytics_tables": "Eligible tables",
    "required_categories": "Required categories",
    "advertised_categories": "Advertised categories",
    "enabled_categories": "Configured categories",
    "routed_categories": "Routed categories",
    "missing_categories": "Missing categories",
    "lookback_days": "Time window (days)",
    "window_days": "Time window (days)",
    "query_window_days": "Query window (days)",
    "query_state": "Query state",
    "aggregate_query_state": "Aggregate query state",
    "route_state": "Route state",
    "destination_status": "Destination state",
    "destination_reason": "Destination reason",
    "query_attempted": "Query attempted",
    "query_completed": "Query completed",
    "matching_count": "Matching rows",
    "matched_row_count": "Matching rows",
    "last_event_time": "Last event time",
    "last_arrival_time": "Last arrival time",
    "latest_event_timestamp": "Last event time",
    "latest_arrival_timestamp": "Last arrival time",
    "last_ingestion_time": "Last ingestion time",
}


def _finding_logging_context(
    finding: Finding,
    snapshot: dict[str, Any],
) -> dict[str, Any]:
    values: dict[str, list[Any]] = {}
    matched_rows: list[str] = []
    matched_row_keys = set()
    event_counts_by_provenance: dict[
        tuple[str, str, str, str, str],
        int,
    ] = {}
    zero_row_count = 0
    source_tables = set()
    matched_categories = set()

    def add(label: str, item: Any) -> None:
        if item in (None, "", [], {}):
            return
        bucket = values.setdefault(label, [])
        if item not in bucket:
            bucket.append(item)

    def collect_matching_rows(
        rows: Any,
        workspace_id: str,
        diagnostic_setting_id: str,
        *,
        include_summary: bool = True,
    ) -> None:
        nonlocal zero_row_count
        if not isinstance(rows, list):
            return
        for row in rows:
            if not isinstance(row, dict):
                continue
            source_table = str(
                row.get("SourceTable") or ""
            ).strip()
            category = str(
                row.get("EventCategory") or ""
            ).strip()
            source = str(
                row.get("SourceResourceId")
                or row.get("SourceSubscriptionId")
                or ""
            ).strip()
            if source_table:
                source_tables.add(source_table)
            if category:
                matched_categories.add(category)
            event_count = _validated_event_count(
                row.get("EventCount")
            )
            last_event = row.get("LastEvent")
            last_arrival = row.get("LastArrival")
            key = (
                source_table.lower(),
                category.lower(),
                source.lower(),
                str(event_count),
                str(last_event),
                str(last_arrival),
                workspace_id.lower(),
                diagnostic_setting_id.lower(),
            )
            if key in matched_row_keys:
                continue
            matched_row_keys.add(key)
            if event_count is not None:
                provenance = (
                    workspace_id,
                    diagnostic_setting_id,
                    source,
                    source_table,
                    category,
                )
                event_counts_by_provenance[provenance] = (
                    event_counts_by_provenance.get(
                        provenance,
                        0,
                    )
                    + event_count
                )
                if event_count == 0:
                    zero_row_count += 1
            summary_parts = [
                value
                for value in (
                    source_table,
                    category,
                    source,
                )
                if value
            ]
            summary = " / ".join(summary_parts) or "Matched row"
            if event_count is not None:
                summary += f": {_log_records(event_count)}"
            if workspace_id:
                summary += f"; destination {workspace_id}"
            if last_event:
                summary += f"; last event {last_event}"
            if last_arrival:
                summary += f"; last arrival {last_arrival}"
            if include_summary:
                matched_rows.append(summary)

    def collect(
        value: Any,
        workspace_id: str = "",
        diagnostic_setting_id: str = "",
    ) -> None:
        if isinstance(value, list):
            for item in value:
                collect(
                    item,
                    workspace_id,
                    diagnostic_setting_id,
                )
            return
        if not isinstance(value, dict):
            return
        current_workspace = str(
            value.get("workspace_id")
            or workspace_id
            or ""
        )
        current_setting = str(
            value.get("diagnostic_setting_id")
            or value.get("setting_id")
            or diagnostic_setting_id
            or ""
        )
        for key, item in value.items():
            if key in {"matching_rows", "zero_count_rows"}:
                if current_workspace or current_setting:
                    collect_matching_rows(
                        item,
                        current_workspace,
                        current_setting,
                        include_summary=(
                            key == "matching_rows"
                        ),
                    )
                continue
            if (
                key == "malformed_count_rows"
                and isinstance(item, list)
                and item
            ):
                add("Malformed count row count", len(item))
                continue
            label = _LOGGING_CONTEXT_FIELDS.get(key)
            if label:
                add(label, item)
            collect(
                item,
                current_workspace,
                current_setting,
            )

    for evidence in finding.evidence:
        collect(evidence.data)
    if matched_rows:
        for matched_row in matched_rows:
            add("Matched events", matched_row)
        add("Matching row count", len(matched_rows))
    positive_counts = {
        key: count
        for key, count in event_counts_by_provenance.items()
        if count > 0
    }
    if len(positive_counts) == 1:
        add(
            "Matching event count",
            next(iter(positive_counts.values())),
        )
    elif positive_counts:
        for (
            workspace_id,
            _,
            source,
            source_table,
            category,
        ), count in sorted(positive_counts.items()):
            label = " / ".join(
                value
                for value in (
                    source_table,
                    category,
                    source,
                    workspace_id,
                )
                if value
            )
            add(
                "Matched event counts",
                f"{label}: {count}",
            )
    if zero_row_count and not positive_counts:
        add("Successful zero row count", zero_row_count)
    elif zero_row_count:
        add(
            "Zero-count rows alongside positive data",
            zero_row_count,
        )
    if source_tables:
        for source_table in sorted(
            source_tables,
            key=str.lower,
        ):
            add("Source tables", source_table)
    if matched_categories:
        for category in sorted(
            matched_categories,
            key=str.lower,
        ):
            add("Matched categories", category)
    lookback_days = snapshot.get("metadata", {}).get(
        "lookback_days"
    )
    if lookback_days is not None:
        add("Scan lookback (days)", lookback_days)
    return {
        label: entries[0] if len(entries) == 1 else entries
        for label, entries in values.items()
    }


def _finding_evidence_limit(
    finding: Finding,
    context: dict[str, Any],
    default_limit: str,
) -> str:
    data = _finding_primary_data(finding)
    if finding.control == "Sentinel ingestion":
        outcome = data.get("route_outcome")
        if isinstance(outcome, dict) and outcome.get(
            "evidence_limit"
        ):
            return str(outcome["evidence_limit"])
    if (
        finding.control == "Security monitoring"
        and "event_count" in data
    ):
        return (
            "Retained management operations support change review only; "
            "they are not an alert count and do not by themselves prove "
            "an incident or detection coverage."
        )
    if finding.control == "Security monitoring":
        if "consumption_rules" in data:
            return "Alert configuration is not measured usage, an incident, or proof of notification delivery."
        if finding.status == ControlStatus.UNKNOWN:
            return (
                "At least one alert/rule inventory was missing, partial, or "
                "malformed. Retained valid entries remain usable, but absence "
                "and complete-zero conclusions are not established."
            )
        if data.get("known_empty_inventory") is True:
            return (
                "A complete empty configuration does not prove that no other "
                "SIEM or detection path exists; it establishes only that these "
                "two scoped Azure rule inventories were empty."
            )
        return (
            "Rule names and serialized conditions are configuration hints "
            "only; enabled state, query correctness, action delivery, and "
            "response effectiveness require rule-level review."
        )
    if finding.control == "Microsoft Sentinel":
        if data.get("inventory_incomplete"):
            return "AI Resource Inventory was incomplete. Workspace discovery and Sentinel checks for missing resources could not run."
        if "connector_count" not in data:
            return (
                "Sentinel onboarding is separate from Log Analytics "
                "routing, connector health, and analytics-rule coverage."
            )
        if data.get("connector_count") is None:
            return (
                "The connector inventory was unavailable or partial, so no "
                "connector count or successful health conclusion was made."
            )
        if (
            isinstance(data.get("health_failure_count"), int)
            and data.get("health_failure_count") > 0
        ):
            return (
                "Retained connector-health failures require disposition, but "
                "they do not by themselves prove data loss or an incident."
            )
        if data.get("health_query_completed") is not True:
            return (
                "Connector configuration was retained, but the health "
                "query did not complete; no healthy or zero-failure "
                "conclusion is made."
            )
    if finding.control == "Sentinel analytics":
        if finding.finding_id.startswith(
            "sentinel-rules-unavailable-"
        ):
            return (
                "The analytics-rule inventory was unavailable; rule presence, "
                "count, enabled state, and execution were not assessed."
            )
        if finding.finding_id.startswith("sentinel-rules-none-"):
            if data.get("rule_inventory_state") == "PARTIAL_EMPTY":
                return (
                    "The partial analytics-rule inventory retained no rows; "
                    "this is not a measured zero-rule conclusion."
                )
            return (
                "The complete readable analytics-rule inventory contained "
                "zero rule instances."
            )
        if data.get("health_query_completed") is not True:
            return (
                "The rule configuration is separate from execution health; "
                "an incomplete or unattempted health query does not establish "
                "zero runs or healthy execution."
            )
    if finding.control == "AI gateway relationship":
        return (
            "Management metadata can establish configured resource matches "
            "or named read gaps, but not effective policy selection or "
            "runtime traffic."
        )
    if finding.finding_id.startswith(
        "authentication-registration-"
    ):
        return (
            "Missing or unreadable registration-report evidence is not "
            "proof that the user is unregistered and does not change the "
            "separate Conditional Access targeting result."
        )
    if finding.control == "Log Analytics data export":
        if "rules_readable" in data:
            if data.get("rules_readable") is False:
                return (
                    "The rule collection must be readable before individual "
                    "configuration or metric evidence can be assessed."
                )
            if data.get("collection_partial") is True:
                return (
                    "A partial zero-row collection cannot establish that the "
                    "workspace has no export rules."
                )
            return (
                "A complete empty export inventory does not establish that "
                "continuous export is required; that depends on the approved "
                "retention, continuity, and integration policy."
            )
        return (
            "Export-rule configuration and aggregate metrics do not prove "
            "source-specific delivery, downstream retention, or human "
            "ownership of the destination."
        )
    if finding.control == "Sentinel retention":
        if (
            data.get("readable") is not True
            or data.get("table_collection_partial") is True
            or not data.get("table_retention")
        ):
            return (
                "Retention metadata was unavailable, partial, or contained no "
                "assessed security table; no zero-gap or change conclusion was "
                "made."
            )
        return (
            "Scan lookback, known alert lookback, and the 90-day advisory are "
            "separate comparisons; long-term retention is not the same as "
            "immediately queryable retention."
        )
    if finding.control == "Identity logging":
        if "missing_categories" in data:
            if (
                data.get("routing_evidence_complete") is not True
                or data.get("settings_partial") is True
            ):
                return (
                    "Incomplete settings evidence cannot establish that a "
                    "category is present or missing."
                )
            return (
                "Configured destination metadata does not prove ingestion, "
                "retention, detection, or delivery."
            )
        query_state = str(
            data.get("aggregate_query_state")
            or "NOT_REPORTED"
        ).upper()
        if data.get("routing_partial") is True:
            return (
                "Incomplete settings/routes prevent a complete destination or "
                "query-applicability decision; retained category evidence is "
                "partial only."
            )
        if query_state == "PARTIAL":
            if (
                data.get("completed_query_destination_count")
                or 0
            ) > 0:
                return (
                    "Completed destination/category rows remain valid partial "
                    "successes, but they do not make the entire split query "
                    "complete."
                )
            return (
                "No applicable destination query completed; no successful or "
                "zero-ingestion conclusion was made."
            )
        if query_state in {
            "FAILED",
            "NOT_ATTEMPTED",
        }:
            return (
                "No zero-event or missing-delivery conclusion is made from a "
                "failed or unattempted aggregate query."
            )
        if query_state == "NOT_APPLICABLE":
            return (
                "No Log Analytics aggregate query was applicable; alternate "
                "sink configuration is not delivery proof."
            )
    if finding.control == "Defender for Cloud":
        if finding.finding_id.startswith(
            "defender-applicability-unknown-"
        ):
            return (
                "AI inventory coverage is incomplete, so Defender "
                "applicability cannot be decided from absent resources."
            )
        if finding.finding_id.startswith("defender-ai-none-"):
            return (
                "No exact linked assessment was retained; this does not prove "
                "healthy posture, failed posture, or missing Defender support."
            )
        if finding.finding_id.startswith("defender-ai-readable-"):
            return (
                "Assessment status/applicability metadata is separate from "
                "pricing, plan coverage, alert delivery, and runtime protection."
            )
        if finding.finding_id.startswith(
            "defender-unavailable-"
        ):
            return (
                "The Defender assessment read was unavailable for this "
                "subscription, so no healthy, unhealthy, or empty-assessment "
                "conclusion was made."
            )
        if finding.finding_id.startswith("defender-plans-"):
            if data.get("pricing_api_readable") is False:
                return (
                    "The subscription Defender pricing API read was "
                    "unavailable, so plan presence, tier, and coverage were "
                    "not evaluated."
                )
            plan_states = {
                "CloudPosture": str(
                    (
                        data.get("cloud_posture_plan")
                        or {}
                    ).get("state")
                    or "UNREPORTED"
                ),
                "AI": str(
                    (
                        data.get(
                            "ai_threat_protection_plan"
                        )
                        or {}
                    ).get("state")
                    or "UNREPORTED"
                ),
            }
            readable = [
                name
                for name, state in plan_states.items()
                if state == "READABLE"
            ]
            missing = [
                name
                for name, state in plan_states.items()
                if state == "MISSING"
            ]
            invalid = [
                f"{name} ({state.lower()})"
                for name, state in plan_states.items()
                if state in {"MALFORMED", "CONFLICTING"}
            ]
            runtime_limit = (
                " Pricing metadata does not prove runtime protection, alert "
                "delivery, or incident response."
            )
            if data.get("pricing_collection_partial") is True:
                return (
                    "The pricing collection was partial; exact readable rows "
                    f"remain valid ({', '.join(readable) or 'none'}), but "
                    "unreturned plan rows cannot be inferred."
                    + runtime_limit
                )
            if len(readable) == 2:
                return (
                    "Both exact subscription pricing rows were readable; "
                    "their configured tiers/coverage are retained facts."
                    + runtime_limit
                )
            if invalid:
                return (
                    "Exact plan evidence was malformed or conflicting: "
                    + ", ".join(invalid)
                    + "."
                    + runtime_limit
                )
            if missing:
                return (
                    "The complete readable pricing inventory did not contain "
                    "exact row(s) for "
                    + ", ".join(missing)
                    + "."
                    + runtime_limit
                )
            return (
                "Exact plan state was not fully reported; no absent or healthy "
                "plan conclusion was inferred."
                + runtime_limit
            )
    if finding.control == "Coverage":
        return (
            "Only the named sources/scopes are incomplete; independently "
            "readable evidence remains usable but cannot close the listed "
            "coverage gaps."
        )
    if finding.control not in _LOGGING_PRESENTATION_CONTROLS:
        return default_limit
    query_states = " ".join(
        str(value)
        for label, value in context.items()
        if "query" in label.lower()
    ).lower()
    if any(
        token in query_states
        for token in ("skipped", "not_run", "not run", "unattempted")
    ):
        return (
            "The aggregate query was not run, so this check does not "
            "claim delivery, zero events, or missing events."
        )
    if any(
        token in query_states
        for token in ("partial", "failed", "error", "unreadable")
    ):
        return (
            "The aggregate read failed or was partial, so absence and "
            "zero-event conclusions were not evaluated."
        )
    if context.get("Successful zero row count"):
        return (
            "The completed exact query returned zero matches; this does "
            "not distinguish a quiet workload from a delivery problem."
        )
    if (
        context.get("Matching event count") is not None
        or context.get("Matched event counts")
    ):
        return (
            "Matched aggregate events establish recent source/category "
            "delivery only; they do not prove payload quality, alert "
            "delivery, detection effectiveness, or incident response."
        )
    return default_limit


def _short_action(value: Any) -> str:
    text = " ".join(str(value or "").split())
    if not text:
        return ""
    sentence = re.split(r"(?<=[.!?])\s+", text, maxsplit=1)[0]
    return sentence


def _display_fact(
    value: Any,
    *,
    true_text: str = "enabled",
    false_text: str = "disabled",
    missing_text: str = "not reported",
) -> str:
    if value is True:
        return true_text
    if value is False:
        return false_text
    if value is None:
        return missing_text
    text = str(value).strip()
    if not text:
        return missing_text
    return text.replace("_", " ").lower()


def _duration_display(seconds: int | float) -> str:
    numeric = float(seconds)
    for divisor, unit in (
        (86400, "day"),
        (3600, "hour"),
        (60, "minute"),
    ):
        value = numeric / divisor
        if value.is_integer():
            return f"{int(value)} {unit}(s)"
    return f"{numeric:g} second(s)"


def _finding_primary_data(finding: Finding) -> dict[str, Any]:
    return next(
        (
            evidence.data
            for evidence in finding.evidence
            if evidence.kind == EvidenceKind.OBSERVED
            and isinstance(evidence.data, dict)
        ),
        {},
    )


_APIM_RELATIONSHIP_LIMIT_LABELS = {
    "BACKEND_METADATA_INDEX_NOT_DOCUMENTED": (
        "backend metadata uses a best-effort projection because the child "
        "resource index is not documented"
    ),
    "EFFECTIVE_POLICY_EXECUTION_NOT_EVALUATED": (
        "effective policy execution was not evaluated"
    ),
    "PRODUCT_POLICY_SCOPE_UNASSESSED": (
        "product policy scope was not assessed"
    ),
    "RUNTIME_TRAFFIC_NOT_OBSERVED": (
        "runtime traffic was not observed"
    ),
}


def _apim_relationship_boundaries(
    data: dict[str, Any],
) -> tuple[list[str], list[str]]:
    backend_state = str(
        data.get("backend_metadata_source_state") or ""
    ).upper()
    read_gaps = []
    if data.get("complete") is not True:
        read_gaps.append(
            "one or more explicitly requested APIM relationship reads were "
            "incomplete"
        )
    if backend_state in {
        "UNAVAILABLE",
        "FAILED",
        "PARTIAL",
        "MALFORMED",
        "DENIED",
    }:
        read_gaps.append(
            f"backend metadata source was {backend_state.lower()}"
        )
    limits = []
    for value in data.get("blind_spots", []) or []:
        key = str(value).upper()
        if key == "POLICY_ROUTING_NOT_REQUESTED":
            continue
        if key in _APIM_RELATIONSHIP_LIMIT_LABELS:
            limits.append(
                _APIM_RELATIONSHIP_LIMIT_LABELS[key]
            )
        elif any(
            marker in key
            for marker in (
                "FAILED",
                "PARTIAL",
                "MALFORMED",
                "DENIED",
                "UNAVAILABLE",
            )
        ):
            read_gaps.append(
                str(value).replace("_", " ").lower()
            )
        else:
            limits.append(
                str(value).replace("_", " ").lower()
            )
    return (
        list(dict.fromkeys(read_gaps)),
        list(dict.fromkeys(limits)),
    )


def _finding_specific_result(
    finding: Finding,
    context: dict[str, Any],
    fallback: str,
) -> str:
    data = _finding_primary_data(finding)
    if finding.control == "Security logging":
        missing = data.get("missing_security_categories") or []
        unresolved = data.get("unresolved_required_categories") or []
        setting_count = data.get("setting_count")
        destinations = data.get("enabled_log_destinations") or []
        enabled_categories = data.get("enabled_categories") or []
        enabled_groups = data.get("enabled_category_groups") or []
        required = data.get("required_security_categories") or []
        destination_types = sorted(
            {
                str(item.get("destination_type"))
                for item in destinations
                if isinstance(item, dict)
                and item.get("destination_type")
            },
            key=str.casefold,
        )
        destination_text = (
            f"{len(destinations)} destination(s)"
            + (
                f" ({', '.join(destination_types)})"
                if destination_types
                else ""
            )
        )
        configured_text = ", ".join(
            [
                *map(str, enabled_categories),
                *(
                    f"{value} category group"
                    for value in enabled_groups
                ),
            ]
        )
        if data.get("settings_partial") is True:
            return (
                "Diagnostic-setting collection was partial"
                + (
                    f"; retained configuration includes {configured_text} "
                    f"to {destination_text}"
                    if configured_text or destinations
                    else ""
                )
                + ". Missing or zero-setting conclusions were not made."
            )
        if missing:
            return (
                f"Required logging categories are missing: {', '.join(map(str, missing))}. "
                f"{destination_text} were retained."
            )
        if unresolved:
            return (
                f"Configured logging includes {configured_text or 'an unreported category/group'} "
                f"to {destination_text}, but required category mapping remains unresolved: "
                f"{', '.join(map(str, unresolved))}."
            )
        if setting_count == 0 and data.get(
            "settings_partial"
        ) is False:
            return (
                "The complete readable result contained no diagnostic "
                "setting at this scope."
            )
        if finding.status == ControlStatus.PASS:
            routed = data.get("routed_categories") or []
            if required and data.get(
                "administrative_export_destinations"
            ):
                return (
                    "Administrative Activity Log export is configured "
                    f"through {', '.join(map(str, enabled_groups)) or 'an explicit category'} "
                    f"to {destination_text}; delivery is assessed separately."
                )
            if not required:
                return (
                    f"Configured logging includes {configured_text or 'an unreported category/group'} "
                    f"to {destination_text}; no required-category baseline "
                    "was applied to this resource type."
                )
            return (
                f"Required logging categories are routed: {', '.join(map(str, routed)) or 'documented route present'}; "
                f"{destination_text} were retained."
            )
    if finding.control == "Sentinel ingestion":
        outcome = data.get("route_outcome")
        if isinstance(outcome, dict) and outcome.get("summary"):
            return str(outcome["summary"])
        query_state = str(data.get("query_state") or "UNREPORTED")
        workspace = str(data.get("workspace_id") or "destination unavailable")
        enabled = data.get("enabled_categories") or []
        matched = data.get("matched_enabled_categories") or []
        unverified = data.get("unverified_enabled_categories") or []
        if not data.get("query_attempted"):
            return (
                f"The route is configured for {', '.join(map(str, enabled)) or 'unreported categories'}, "
                "but the aggregate query was not run."
            )
        if not data.get("query_completed") or data.get("query_partial"):
            return (
                f"The aggregate query for {workspace} was {query_state.lower()} or partial; "
                "retained rows were not treated as complete delivery evidence."
            )
        event_count = context.get("Matching event count")
        if event_count is not None:
            table = context.get("Source tables") or "queried table"
            result = (
                f"The completed exact source/category query matched {_log_records(event_count)} "
                f"in {table} at {workspace}"
            )
            if matched:
                result += f" for {', '.join(map(str, matched))}"
            if unverified:
                result += (
                    f"; {', '.join(map(str, unverified))} remains unverified"
                )
            return result + "."
        if context.get("Successful zero row count"):
            return (
                f"The completed exact query returned zero matching events at {workspace}; "
                "quiet workload and delivery failure remain distinct possibilities."
            )
        return (
            f"The completed query found no exact source/category row at {workspace}; "
            "other workspace traffic was not credited."
        )
    if finding.control == "Sentinel analytics":
        if finding.finding_id.startswith(
            "sentinel-rules-unavailable-"
        ):
            return (
                "The analytics-rule inventory was unavailable; no rule "
                "count, enabled state, or execution result was inferred."
            )
        if finding.finding_id.startswith("sentinel-rules-none-"):
            if data.get("rule_inventory_state") == "PARTIAL_EMPTY":
                return (
                    "The partial analytics-rule inventory retained no rows; "
                    "no zero-rule conclusion or rule-level action was inferred."
                )
            return (
                "The complete readable analytics-rule inventory contained "
                "no rule instances."
            )
        enabled = data.get("enabled")
        failures = data.get("health_failure_count")
        successes = data.get("matching_health_success_count")
        reasons = data.get("evaluation_reasons") or []
        result = (
            f"The rule is {'enabled' if enabled is True else 'disabled' if enabled is False else 'not reported as enabled'}"
        )
        health_completed = (
            data.get("health_query_completed") is True
        )
        if failures and failures > 0:
            result += (
                f"; SentinelHealth retained {failures} failure(s)"
                + (
                    f" and {successes} successful run(s)"
                    if health_completed and successes is not None
                    else ""
                )
            )
        elif data.get("health_readable") is not True:
            result += (
                "; SentinelHealth evidence was unavailable, so no successful "
                "or zero-run count was attributed"
            )
        elif (
            data.get("malformed_health_record_count")
            or data.get("invalid_health_rows")
        ):
            result += (
                "; SentinelHealth rows were malformed or contradictory, so "
                "no successful or zero-run count was attributed"
            )
        elif health_completed:
            result += (
                "; the completed SentinelHealth query retained "
                f"{successes if successes is not None else 0} successful "
                "run(s) and no attributed failure"
            )
        else:
            result += (
                "; the SentinelHealth query did not complete, so no "
                "successful-run or zero-run count is asserted"
            )
        if reasons:
            result += f". {' '.join(map(str, reasons))}"
        return result.rstrip(".") + "."
    if finding.control == "Microsoft Sentinel":
        if data.get("inventory_incomplete"):
            return finding.title + "."
        if "connector_count" not in data:
            route_count = data.get("diagnostic_route_count")
            return (
                "Sentinel onboarding was not established for this workspace"
                + (
                    f"; {route_count} diagnostic route(s) were retained "
                    "and remain independently assessed."
                    if route_count is not None
                    else "; connector and health results were not inferred."
                )
            )
        connector_count = data.get("connector_count")
        if connector_count is None:
            state = _display_fact(
                data.get("connector_inventory_state"),
                missing_text="unavailable",
            )
            return (
                f"The connector inventory was {state}; no connector count "
                "or successful SentinelHealth result was attributed."
            )
        attributed = data.get(
            "connector_health_attribution"
        ) or []
        without_health = sum(
            not (item.get("health_rows") or [])
            for item in attributed
            if isinstance(item, dict)
        )
        if data.get("health_query_completed") is not True:
            state = _display_fact(
                data.get("health_query_state"),
                missing_text="not reported",
            )
            failures = data.get("health_failure_count")
            failure_text = (
                f" {failures} retained failure operation(s) remain actionable."
                if isinstance(failures, int) and failures > 0
                else " No healthy or zero-failure result was inferred."
            )
            return (
                f"Retained {connector_count if connector_count is not None else 'an unreported number of'} "
                f"connector(s); the SentinelHealth query was {state}."
                + failure_text
            )
        return (
            f"Retained {connector_count if connector_count is not None else 'unreported'} connector(s); "
            f"the completed health query recorded {data.get('health_success_count', 0)} successful "
            f"and {data.get('health_failure_count', 0)} failed operation(s), with "
            f"{without_health} connector(s) lacking exact health attribution."
        )
    if finding.control == "Keyless authentication":
        value = data.get("disable_local_auth")
        return (
            "Local/key authentication is disabled."
            if value is True
            else "Local/key authentication is enabled."
            if value is False
            else "The local-authentication setting was not established."
        )
    if finding.control == "AI key access":
        local_disabled = data.get("local_auth_disabled")
        permission = data.get(
            "permission_may_permit_key_access"
        )
        assignments = data.get("matching_assignments") or []
        return (
            "Local authentication is "
            + (
                "disabled"
                if local_disabled is True
                else "enabled"
                if local_disabled is False
                else "unresolved"
            )
            + "; key-list/regenerate permission is "
            + (
                f"present on {len(assignments)} assignment(s)"
                if permission is True
                else "not observed in the complete readable role set"
                if permission is False
                and data.get("permission_evidence_complete")
                else "unresolved"
            )
            + "."
        )
    if finding.control == "AI network exposure":
        posture = str(data.get("posture") or "unresolved")
        public = data.get("public_network_access")
        default = data.get("network_acl_default_action")
        return (
            f"Network posture is {posture}; publicNetworkAccess={public if public is not None else 'unreported'}"
            + (
                f", defaultAction={default}"
                if default is not None
                else ""
            )
            + "."
        )
    if finding.control == "Cost Management":
        reasons = data.get("reasons") or []
        amount = data.get("amount")
        spend = data.get("current_spend")
        currency = data.get("currency") or ""
        result = (
            f"{finding.title}: {data.get('time_state') or data.get('status') or finding.status.value}."
        )
        if amount is not None or spend is not None:
            result += (
                f" Current spend {spend if spend is not None else 'unreported'} / "
                f"{amount if amount is not None else 'unreported'} {currency}."
            )
        if reasons:
            result += f" {' '.join(map(str, reasons[:3]))}"
        return result
    if finding.control == "AI policy guardrails":
        decision = str(data.get("decision_state") or "UNREPORTED")
        decision_text = {
            "CONFIGURED_NOT_ENFORCED": (
                "a matching policy is configured but not enforced"
            ),
            "CONFIGURED_RESTRICTIVE_DENY": (
                "a deny effect applies under restrictive conditions"
            ),
            "CONFIGURED_TARGETED_DENY": (
                "a deny effect targets the assessed scope"
            ),
            "CONFIGURED_UNIVERSAL_DENY": (
                "a deny effect applies universally at the assessed scope"
            ),
            "DENY_EFFECT_WITH_NO_RESTRICTION": (
                "a deny effect is present but does not restrict this scenario"
            ),
            "NO_DENY_EVIDENCE": (
                "no applicable deny effect was established"
            ),
            "NO_EVIDENCE_OPTIONAL_CONTROL": (
                "no deny evidence was expected for this optional control"
            ),
            "NO_RESTRICTIVE_DENY_EVIDENCE": (
                "no restrictive deny effect was established"
            ),
            "UNKNOWN_EFFECT_OVERRIDE": (
                "an effect override could not be resolved"
            ),
            "CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT": (
                "the configured effect is scoped or conditional rather "
                "than universal"
            ),
        }.get(
            decision,
            decision.replace("_", " ").lower(),
        )
        posture = data.get("current_posture")
        completeness = _display_fact(
            data.get("policy_state_complete"),
            true_text="complete for the retained scope",
            false_text="incomplete for the retained scope",
            missing_text="not reported",
        )
        result = f"Policy decision: {decision_text}."
        if isinstance(posture, dict) and posture.get("inventory_incomplete"):
            result += " Current resource totals are unknown because AI Resource Inventory was incomplete."
        elif isinstance(posture, dict) and any(
            key in posture
            for key in (
                "resource_count",
                "unrestricted_public",
                "selected_networks",
            )
        ):
            result += (
                f" Current posture includes {posture.get('unrestricted_public', 0)} unrestricted-public "
                f"and {posture.get('selected_networks', 0)} selected-network resource(s)."
            )
        result += f" Policy evidence is {completeness}."
        return result
    if finding.control == "MFA and Conditional Access":
        if finding.finding_id.startswith(
            "authentication-registration-"
        ):
            state = _display_fact(
                data.get("registration_evidence_state"),
                missing_text="not returned",
            )
            report_state = _display_fact(
                data.get("report_state"),
                missing_text="not reported",
            )
            return (
                "No valid authentication-registration row was retained for "
                f"this privileged user; identity row state was {state} and "
                f"the report state was {report_state}. Conditional Access "
                "targeting remains a separate decision."
            )
        if data.get("policy_read_state") == "UNAVAILABLE":
            return "Conditional Access policies were not readable. Targeting and exclusions are unknown."
        if data.get("policy_read_state") == "PARTIAL":
            return "Only part of the Conditional Access policy list was read. Effective targeting is unknown."
        required = data.get("matching_required_mfa_policy_ids") or []
        optional = data.get("matching_optional_mfa_policy_ids") or []
        unresolved = data.get("unresolved_policy_ids") or []
        excluded = sum(
            item.get("excluded") is True
            for item in data.get("policy_targeting", []) or []
            if isinstance(item, dict)
        )
        return (
            f"{len(required)} required-MFA policy match(es), {len(optional)} optional-MFA match(es), "
            f"{len(unresolved)} unresolved policy match(es), and {excluded} explicit exclusion(s) "
            "were retained for this privileged user."
        )
    if finding.control == "AI gateway relationship":
        state = str(data.get("relationship_state") or "UNREPORTED")
        matched_resources = [
            str(value)
            for value in data.get("matched_resource_ids", []) or []
            if str(value).strip()
        ]
        if matched_resources:
            result = (
                "Configured APIM metadata matched "
                f"{len(matched_resources)} exact inventoried AI resource(s)."
            )
        elif (
            state
            in {
            "PARTIAL_UNRESOLVED",
            "UNRESOLVED_MATCHED_RESOURCE_MISSING",
            }
            or data.get("complete") is not True
        ):
            result = (
                "No exact inventoried AI resource match was established; "
                "one or more explicitly reported relationship sources were "
                "incomplete or unavailable."
            )
        else:
            result = (
                "No exact inventoried AI resource match was established from "
                "the retained APIM API/backend metadata."
            )
        read_gaps, inspection_limits = (
            _apim_relationship_boundaries(data)
        )
        if read_gaps:
            result += " Read gap: " + "; ".join(read_gaps) + "."
        if inspection_limits:
            result += (
                " Inspection limits: "
                + "; ".join(inspection_limits)
                + "."
            )
        if data.get("policy_routing_opt_in") is False:
            result += (
                " Policy XML routing inspection was not requested; this "
                "optional boundary does not indicate a failed read."
            )
        elif data.get("policy_routing_opt_in") is not True:
            result += (
                " Policy-routing inspection state was not reported."
            )
        return result
    if finding.control == "AI gateway ingress":
        vnet_value = data.get("virtual_network_type")
        vnet_text = {
            "none": "no VNet integration",
            "internal": "internal VNet",
            "external": "external VNet",
        }.get(
            str(vnet_value or "").strip().lower(),
            _display_fact(
                vnet_value,
                missing_text="not reported",
            ),
        )
        return (
            f"APIM ingress posture is {str(data.get('effective_gateway_posture') or 'unresolved').replace('_', ' ').lower()}; "
            f"public network access is {_display_fact(data.get('public_network_access'))}, "
            f"VNet mode is {vnet_text}, and "
            f"tier is {data.get('sku_name') or 'not reported'}."
        )
    if finding.control == "Linked Key Vault":
        return (
            f"Linked vault network posture is {str(data.get('network_posture') or 'unresolved').replace('_', ' ').lower()}; "
            f"public network access is {_display_fact(data.get('public_network_access'))}, "
            f"firewall default is {_display_fact(data.get('network_acl_default_action'))}, "
            f"soft delete is {_display_fact(data.get('enable_soft_delete'))}, "
            f"and purge protection is {_display_fact(data.get('enable_purge_protection'))}."
        )
    if finding.control == "Security monitoring":
        if "consumption_rules" in data:
            return finding.title
        if "event_count" in data:
            count = data.get("event_count")
            return (
                f"Retained {'at least ' if data.get('partial') else ''}{count if isinstance(count, int) else 'an unreported number of'} "
                "privileged, policy, or AI management operation(s) for "
                "change review; this is not an alert or incident count."
            )
        alert_count = data.get("activity_log_alert_count")
        query_count = data.get("scheduled_query_rule_count")
        matched_categories = data.get("matched_categories") or []
        unrecognized = data.get(
            "unrecognized_configuration_count"
        )
        state_labels = {
            "COMPLETE_EMPTY": "complete and empty",
            "READABLE_NONEMPTY": "complete with retained entries",
            "PARTIAL": "partial",
            "PARTIAL_WITH_VALID_ROWS": (
                "partial with retained valid entries"
            ),
            "MALFORMED": "malformed",
            "MALFORMED_WITH_VALID_ROWS": (
                "malformed with retained valid entries"
            ),
            "UNAVAILABLE": "unavailable",
        }
        alert_state = state_labels.get(
            str(
                data.get(
                    "activity_log_alert_inventory_state"
                )
                or ""
            ),
            "not reported",
        )
        query_state = state_labels.get(
            str(
                data.get(
                    "scheduled_query_rule_inventory_state"
                )
                or ""
            ),
            "not reported",
        )
        if data.get("known_empty_inventory"):
            return (
                "The complete readable alert inventories were empty: "
                "0 Activity Log alerts and 0 scheduled-query rules."
            )
        if finding.status == ControlStatus.UNKNOWN:
            return (
                f"Retained {alert_count if alert_count is not None else 'an unreported number of'} "
                f"valid Activity Log alert(s) from a source that is {alert_state}, "
                f"and {query_count if query_count is not None else 'an unreported number of'} "
                f"valid scheduled-query rule(s) from a source that is {query_state}. "
                "No complete-empty conclusion was made."
            )
        return (
            f"Retained {alert_count if alert_count is not None else 'an unreported number of'} "
            f"Activity Log alert(s) and {query_count if query_count is not None else 'an unreported number of'} "
            f"scheduled-query rule(s). Recognized configuration hints: "
            f"{', '.join(map(str, matched_categories)) or 'none'}"
            + (
                f"; {unrecognized} retained entr{'y' if unrecognized == 1 else 'ies'} "
                "had no recognized hint"
                if isinstance(unrecognized, int)
                and unrecognized > 0
                else ""
            )
            + "."
        )
    if finding.control == "Encryption":
        cmk = data.get("customer_managed_key_metadata")
        return (
            "Customer-managed key metadata is "
            f"{'present' if cmk else 'not reported'}; no organization-specific CMK requirement was assumed."
        )
    if finding.control == "Log Analytics data export":
        if "rules_readable" in data:
            if data.get("rules_readable") is False:
                return (
                    "The data-export rule inventory was unreadable; rule "
                    "presence, count, enabled state, and metrics were not "
                    "assessed."
                )
            if data.get("collection_partial") is True:
                return (
                    "The partial data-export rule inventory retained zero "
                    "rules; this is not a complete empty-inventory conclusion."
                )
            return (
                "The complete readable data-export inventory contained zero "
                "rules; whether continuous export is required remains a "
                "policy/applicability decision."
            )
        enabled = data.get("enabled")
        tables = data.get("configured_tables") or []
        destination = (
            data.get("destination_resource_id")
            or data.get("destination_event_hub_name")
            or "unreported destination"
        )
        result = (
            (
                "Export rule is enabled"
                if enabled is True
                else "Export rule is disabled"
                if enabled is False
                else "Export rule enabled state was not reported"
            )
            + f" for {', '.join(map(str, tables)) or 'no retained tables'} "
            f"to {destination}."
        )
        records_exported = data.get("records_exported")
        export_failed = data.get("export_failed")
        valid_records = (
            records_exported
            if _is_valid_metric_total(records_exported)
            else None
        )
        valid_failures = (
            export_failed
            if _is_valid_metric_total(export_failed)
            else None
        )
        if valid_records is not None and valid_failures is not None:
            result += (
                f" Aggregate metrics retained "
                f"{valid_records:g} exported record(s) "
                f"and {valid_failures:g} failed export attempt(s)."
            )
        else:
            missing_metrics = (
                data.get("derived_missing_sample_metrics")
                or data.get("missing_metrics")
                or []
            )
            result += (
                " No usable RecordsExported and ExportFailed metric pair "
                "was retained"
                + (
                    f"; missing samples: {', '.join(map(str, missing_metrics))}"
                    if missing_metrics
                    else ""
                )
                + "."
            )
        return result
    if finding.control == "Sentinel retention":
        table_retention = data.get("table_retention") or []
        if (
            data.get("readable") is not True
            or data.get("table_collection_partial") is True
            or not table_retention
        ):
            return (
                "Retention evidence was unavailable or partial for the "
                f"{data.get('requested_query_lookback_days') or 'requested'}-day "
                "scan lookback; no retention-gap count was inferred."
            )
        below = data.get(
            "tables_below_advisory_total_retention"
        ) or []
        scan_gaps = data.get(
            "tables_not_queryable_for_scan_lookback"
        ) or []
        unqueryable = data.get(
            "tables_not_queryable_for_alert_lookback"
        ) or []
        result = (
            f"For the exact {data.get('requested_query_lookback_days')}-day "
            f"scan lookback, {len(scan_gaps)} assessed table(s) are not "
            "immediately queryable. "
            f"{len(below)} assessed table(s) are below the separate 90-day "
            "advisory."
        )
        alert_seconds = data.get(
            "maximum_alert_lookback_seconds"
        )
        if _is_finite_metric_number(alert_seconds):
            result += (
                f" For the known maximum alert lookback of "
                f"{_duration_display(alert_seconds)}, "
                f"{len(unqueryable)} assessed table(s) are not queryable."
            )
        else:
            result += (
                " No assessed rule lookback was available for a separate "
                "alert-lookback comparison."
            )
        workspace_default = data.get(
            "workspace_default_analytics_retention_days"
        )
        if workspace_default is not None:
            result += (
                f" The workspace default is {workspace_default} day(s)."
            )
        return result
    if finding.control == "Foundry application observability":
        if data.get("configuration_check_only"):
            return (
                f"Foundry account connection metadata retained {len(data.get('component_ids') or [])} "
                f"component candidate(s) and {len(data.get('workspace_ids') or [])} workspace candidate(s); "
                "project trace use was not evaluated by this account-level check."
            )
        direct_connections = (
            data.get("direct_project_connections") or []
        )
        query_state_value = str(
            data.get("aggregate_query_state") or ""
        )
        if (
            not direct_connections
            or data.get("selected_link_in_scope") is False
            or not data.get("workspace_id")
        ):
            return (
                "No direct in-scope Foundry project observability connection "
                "was established. Project trace use was not assessed; account "
                "or shared candidates do not prove project tracing."
            )
        if query_state_value == "NO_RECENT_EXACT_ROWS":
            return (
                "A direct project connection"
                + (
                    " to a separate observability workspace"
                    if data.get("split_workspace") is True
                    else ""
                )
                + " was retained, but no recent exact project trace row "
                "matched. Quiet activity and unconfigured project tracing "
                "remain separate possibilities."
            )
        if query_state_value in {
            "TABLE_METADATA_UNREADABLE_OR_PARTIAL",
            "QUERY_FAILED",
            "QUERY_PARTIAL",
        }:
            return (
                "A direct project observability connection was retained, but "
                "the linked table/query evidence was incomplete; project trace "
                "use was not established."
            )
        query_state = {
            "POSITIVE_EXACT_ROWS": "positive exact aggregate rows",
            "QUIET_QUERY": "a completed quiet aggregate query",
            "QUERY_NOT_ATTEMPTED": "no aggregate query attempt",
            "QUERY_FAILED": "a failed aggregate query",
            "QUERY_PARTIAL": "a partial aggregate query",
        }.get(
            str(data.get("aggregate_query_state") or ""),
            _display_fact(
                data.get("aggregate_query_state"),
                missing_text="an unreported aggregate-query state",
            ),
        )
        trace_state = _display_fact(
            data.get("project_trace_use_proven"),
            true_text="proven by the retained exact project evidence",
            false_text="not proven by this metadata check",
            missing_text="not established",
        )
        return (
            f"Project observability retained {query_state} in the linked workspace; "
            f"project trace use was {trace_state}. Eligible tables: "
            f"{', '.join(map(str, data.get('eligible_analytics_tables') or [])) or 'none'}."
        )
    if finding.control == "Identity logging":
        missing = data.get("missing_categories")
        if isinstance(missing, list):
            if (
                data.get("routing_evidence_complete") is not True
                or data.get("settings_partial") is True
                or data.get("settings_readable") is False
            ):
                retained_destination_count = sum(
                    len(destinations)
                    for destinations in (
                        data.get("category_destinations")
                        or {}
                    ).values()
                    if isinstance(destinations, list)
                )
                return (
                    "Microsoft Entra diagnostic-setting evidence was "
                    "unavailable, partial, or malformed; no complete "
                    "missing-category conclusion was made. "
                    f"{retained_destination_count} retained category "
                    "destination record(s) remain visible."
                )
            completeness = _display_fact(
                data.get("routing_evidence_complete"),
                true_text="complete",
                false_text="incomplete",
                missing_text="not reported",
            )
            return (
                f"Required Entra categories missing: {', '.join(map(str, missing)) or 'none'}; "
                f"routing evidence is {completeness}."
            )
        verified = data.get("verified_categories") or []
        configured = (
            data.get("configured_supported_categories")
            or []
        )
        query_state = str(
            data.get("aggregate_query_state")
            or "NOT_REPORTED"
        ).upper()
        completed_count = data.get(
            "completed_query_destination_count"
        )
        applicable_count = data.get(
            "applicable_query_destination_count"
        )
        routing_state = _display_fact(
            data.get("routing_partial"),
            true_text="partial",
            false_text="complete for retained destinations",
            missing_text="not reported",
        )
        if data.get("routing_partial") is True:
            return (
                f"Microsoft Entra routing/settings evidence is incomplete; "
                f"{len(verified)} verified category success(es) remain "
                "visible, but destination and aggregate-query applicability "
                "were not completely established."
            )
        if not configured:
            return (
                "No supported Microsoft Entra category had a configured "
                "destination eligible for this ingestion check; no aggregate "
                "query result was inferred."
            )
        if query_state == "NOT_APPLICABLE":
            return (
                f"{len(configured)} configured Entra category(s) used "
                "alternate or ineligible destinations; no applicable Log "
                "Analytics aggregate query was run."
            )
        if query_state == "NOT_ATTEMPTED":
            return (
                f"An applicable Log Analytics route exists for "
                f"{len(configured)} configured Entra category(s), but no "
                "aggregate query was attempted."
            )
        if query_state == "FAILED":
            return (
                f"The exact-tenant Entra aggregate query failed; "
                f"{len(verified)} independently retained category success(es) "
                "remain visible without a whole-query completion claim."
            )
        if query_state == "PARTIAL":
            if (completed_count or 0) > 0:
                return (
                    f"Source-specific Entra ingestion verified {len(verified)} "
                    f"category(s), while {completed_count} of "
                    f"{applicable_count or 0} applicable destination query "
                    "route(s) completed. The split query remains partial."
                )
            return (
                f"No applicable destination query completed across "
                f"{applicable_count or 0} route(s); {len(verified)} retained "
                "category success(es) remain visible without a completion "
                "claim."
            )
        return (
            f"Source-specific Entra ingestion verified {len(verified)} "
            f"category(s); all {applicable_count or 0} applicable destination "
            f"query route(s) completed, and routing evidence is {routing_state}."
        )
    if finding.control == "Defender for Cloud" and (
        "cloud_posture_plan" in data
        or "ai_threat_protection_plan" in data
    ):
        if data.get("pricing_api_readable") is False:
            return (
                "The subscription Defender pricing API was unreadable; no "
                "CloudPosture or AI plan presence, tier, or coverage "
                "conclusion was made."
            )
        posture = data.get("cloud_posture_plan") or {}
        ai = data.get("ai_threat_protection_plan") or {}
        def plan_text(
            name: str,
            plan: dict[str, Any],
        ) -> str:
            state = str(plan.get("state") or "")
            summary = plan.get("summary") or {}
            tier = summary.get("pricing_tier")
            if state == "MISSING":
                return (
                    f"the readable pricing inventory did not contain an "
                    f"exact {name} row"
                )
            if state == "READABLE":
                return (
                    f"{name} tier is {str(tier).title()}"
                    if tier
                    else f"{name} row is readable but its tier was not reported"
                )
            return (
                f"{name} evidence is "
                f"{state.replace('_', ' ').lower() or 'not reported'}"
            )
        return (
            f"Defender pricing result: {plan_text('CloudPosture', posture)}; "
            f"{plan_text('AI', ai)}. "
            "This is configuration evidence, not protection or alert-delivery proof."
        )
    if finding.control == "Correlated AI risk":
        signals = [
            str(value)
            for value in data.get("signals", []) or []
            if str(value).strip()
        ]
        return (
            f"{len(signals)} independently collected weakness signal(s) "
            f"converge on this resource: {', '.join(signals)}."
            if signals
            else fallback
        )
    reasons = data.get("reasons")
    if isinstance(reasons, list) and reasons:
        return f"{finding.title}: {' '.join(map(str, reasons[:3]))}"
    return fallback


def _finding_specific_first_action(
    finding: Finding,
    context: dict[str, Any],
    fallback: str,
) -> str:
    data = _finding_primary_data(finding)
    if finding.control == "Manual AI security assessment":
        return fallback
    if finding.control == "Cost Management":
        return str(data.get("action") or fallback)
    if finding.finding_id.startswith(
        "authentication-registration-"
    ):
        return fallback
    if finding.control == "Sentinel ingestion":
        outcome = data.get("route_outcome")
        if isinstance(outcome, dict) and outcome.get(
            "first_action"
        ):
            return str(outcome["first_action"])
    if finding.status == ControlStatus.PASS:
        return (
            "Retain this evidence and recheck the same condition after "
            "material configuration or scope changes."
        )
    if finding.status == ControlStatus.NOT_APPLICABLE:
        return (
            "Record why this check is not applicable and rerun if the "
            "capability or dependency is introduced."
        )
    if finding.control == "Security logging":
        if finding.status == ControlStatus.UNKNOWN:
            return (
                "Restore the exact diagnostic-setting and category reads, "
                "then rerun before changing any logging route."
            )
        missing = data.get("missing_security_categories") or []
        unresolved = data.get("unresolved_required_categories") or []
        if missing:
            return (
                f"Configure an approved destination for {', '.join(map(str, missing))} "
                "at this exact scope, then verify source-specific ingestion."
            )
        if unresolved:
            return (
                "Resolve the named category-group mapping on the retained "
                "diagnostic setting before changing the route."
            )
    if finding.control == "Sentinel ingestion":
        if finding.status == ControlStatus.UNKNOWN:
            return (
                "Restore the exact destination/query read and rerun before "
                "treating absence as zero or changing the route."
            )
        if context.get("Matching event count") is not None:
            return (
                "Confirm the unverified configured categories and retain "
                "the exact source/workspace/table evidence for closure."
            )
        return (
            "Verify the exact source/category at the configured destination "
            "and document a quiet workload or repair the route."
        )
    if finding.control == "Sentinel analytics":
        if finding.finding_id.startswith(
            "sentinel-rules-unavailable-"
        ):
            return (
                "Restore the analytics-rule inventory read and rerun before "
                "creating, enabling, or changing any rule."
            )
        if finding.finding_id.startswith("sentinel-rules-none-"):
            if data.get("rule_inventory_state") == "PARTIAL_EMPTY":
                return (
                    "Restore the complete analytics-rule inventory read before "
                    "concluding that no rules exist."
                )
            return (
                "Compare the complete empty inventory with the approved "
                "detection baseline and create only confirmed required rules."
            )
        failures = data.get("health_failure_count")
        if failures:
            return (
                f"Investigate the {failures} failed rule run(s), then verify "
                "the rule's required input data and next healthy execution."
            )
        if data.get("enabled") is False:
            return (
                "Confirm whether this rule is required; enable it only "
                "through the approved detection change process."
            )
        if "enabled" in data and data.get("enabled") is None:
            return (
                "Restore the rule's exact boolean enabled state and rerun "
                "before enabling, disabling, or otherwise changing the rule."
            )
        if data.get("enabled") is True:
            reasons = data.get("evaluation_reasons") or []
            reasons_text = " ".join(
                map(str, reasons)
            ).lower()
            if (
                "query period is shorter than query frequency"
                in reasons_text
            ):
                return (
                    "Correct the retained query period/frequency gap through "
                    "the approved rule change process, then verify the next "
                    "execution."
                )
            if (
                "did not establish required input tables"
                in reasons_text
                or "template-only connector metadata"
                in reasons_text
            ):
                return (
                    "Have the authorized rule owner inspect the saved query "
                    "to identify required tables, then verify those tables' "
                    "data and the next rule execution."
                )
            if reasons:
                reason = _short_action(
                    reasons[0]
                ).rstrip(".")
                return (
                    "Correct the retained schedule, input, or health "
                    f"limitation: {reason}. Then verify "
                    "the next healthy execution."
                )
            return (
                "Retain the enabled rule evidence and verify the next "
                "healthy execution with its required input data."
            )
    if finding.control == "Microsoft Sentinel":
        if data.get("inventory_incomplete"):
            return finding.recommendation
        if "connector_count" not in data:
            return (
                "Confirm whether this workspace should be onboarded to "
                "Microsoft Sentinel or document the approved alternate "
                "SIEM path."
            )
        failures = data.get("health_failure_count")
        if isinstance(failures, int) and failures > 0:
            return (
                f"Investigate and disposition the {failures} retained "
                "connector-health failure operation(s), then verify a later "
                "healthy attributed execution."
            )
        if data.get("connector_count") is None:
            return (
                "Restore the connector inventory read and rerun before "
                "concluding that connectors are absent or healthy."
            )
        if finding.status == ControlStatus.UNKNOWN:
            return (
                "Restore the connector inventory or SentinelHealth query "
                "and rerun before changing connector configuration."
            )
        return (
            "Inspect each connector without exact health attribution and "
            "verify its next successful operation in SentinelHealth."
        )
    if finding.control == "Keyless authentication":
        if finding.status == ControlStatus.UNKNOWN:
            return (
                "Restore the exact local-authentication configuration read "
                "before changing keys or client authentication."
            )
        return (
            "Confirm client compatibility, then disable local "
            "authentication through the approved change process."
        )
    if finding.control == "AI key access":
        if finding.status == ControlStatus.UNKNOWN:
            return (
                "Resolve the exact local-auth and applicable RBAC evidence "
                "before changing keys, roles, or client authentication."
            )
        return (
            "Confirm client ownership and actual key need, then remove only "
            "the unnecessary local-auth setting or key permission through "
            "change control."
        )
    if finding.control == "AI network exposure":
        if finding.status in {
            ControlStatus.UNKNOWN,
            ControlStatus.REVIEW,
        }:
            return (
                "Resolve the exact public-access, firewall, private-endpoint, "
                "DNS, and routing evidence before changing the network."
            )
        return (
            "Confirm the approved client path, then restrict the observed "
            "public/default-allow configuration through change control."
        )
    if finding.control == "AI policy guardrails":
        return (
            "Inspect the exact assignment scope, effect/version overrides, "
            "selectors, exemptions, and PolicyResources state for this scenario."
        )
    if finding.control == "MFA and Conditional Access":
        return (
            "Review the retained inclusion/exclusion result for this user, "
            "then correct only the confirmed policy gap through change control."
        )
    if finding.control == "AI gateway relationship":
        if data.get("matched_resource_ids"):
            return (
                "Confirm the retained API/default/backend relationship and "
                "owning application, then verify the runtime path separately."
            )
        actual_read_gaps, _ = (
            _apim_relationship_boundaries(data)
        )
        if not actual_read_gaps:
            return (
                "Document that the complete retained APIM API/default and "
                "best-effort backend evidence contained no exact inventoried "
                "AI match. Verify policy or runtime routing only when an "
                "application owner expects a relationship; no access fix is "
                "implied by the inspection limits."
            )
        return (
            "Resolve the named APIM API/backend read gap and inspect the exact "
            "retained metadata before asserting an AI route."
        )
    if finding.control == "Linked Key Vault":
        if finding.status in {
            ControlStatus.UNKNOWN,
            ControlStatus.REVIEW,
        }:
            return (
                "Resolve the exact linked-vault network, recovery, and "
                "authorization evidence before changing the vault."
            )
        return (
            "Confirm the linked workload owner, then correct the observed "
            "vault network/recovery weakness through change control."
        )
    if finding.control == "Defender for Cloud":
        if finding.finding_id.startswith(
            "defender-applicability-unknown-"
        ):
            return (
                "Restore the scoped AI Resource Inventory read before "
                "deciding whether Defender AI posture applies."
            )
        if finding.finding_id.startswith("defender-ai-none-"):
            if finding.status == ControlStatus.UNKNOWN:
                return (
                    "Restore the complete Defender assessment collection and "
                    "rerun before concluding that no AI-linked assessment exists."
                )
            return (
                "Confirm Defender discovery/support and assessment "
                "applicability for the inventoried AI resources; no exact "
                "linked assessment was retained to remediate."
            )
        if finding.finding_id.startswith(
            "defender-ai-readable-"
        ):
            if data.get("unresolved_status_count"):
                return (
                    "Restore the exact linked assessment statuses and rerun "
                    "before treating the assessment set as healthy."
                )
            if data.get("not_applicable_assessment_count"):
                return (
                    "Review why the exact linked assessment is NotApplicable "
                    "and document support/applicability; do not treat it as "
                    "healthy or as an actionable recommendation."
                )
        if finding.finding_id.startswith(
            "defender-ai-unhealthy-"
        ):
            return (
                "Review unhealthy Defender assessments with the resource owner. "
                "Reuse matching fixes and verify each recommendation separately."
            )
        if finding.finding_id.startswith(
            "defender-unavailable-"
        ):
            return (
                "Restore the exact Defender assessment read and rerun; do "
                "not treat unreadable assessment evidence as healthy."
            )
        if (
            "cloud_posture_plan" in data
            or "ai_threat_protection_plan" in data
        ):
            if data.get("pricing_api_readable") is False:
                return (
                    "Restore the exact subscription Defender pricing read and "
                    "rerun; make no plan change from unreadable pricing "
                    "evidence."
                )
            plans = (
                data.get("cloud_posture_plan") or {},
                data.get("ai_threat_protection_plan") or {},
            )
            if any(
                _defender_plan_tier(plan) == "free"
                for plan in plans
            ):
                return (
                    "Compare the confirmed Free plan row with the approved "
                    "subscription baseline, then change pricing only through "
                    "the owning security process if required."
                )
            if data.get("pricing_collection_partial"):
                return (
                    "Retry the unresolved subscription pricing reads. Retain verified tiers "
                    "and make no plan change from unreadable evidence."
                )
            return (
                "Review the exact subscription CloudPosture and AI plan "
                "rows against the approved baseline and resolve only the "
                "confirmed discrepancy."
            )
        return _short_action(fallback) or fallback
    if (
        finding.control == "Security monitoring"
        and "event_count" in data
    ):
        return (
            "Correlate the retained management operations with approved "
            "change records and identity context; do not treat them as alerts."
        )
    if finding.control == "Security monitoring":
        if "consumption_rules" in data:
            return finding.recommendation
        if finding.status == ControlStatus.UNKNOWN:
            return (
                "Restore the incomplete alert/rule inventory reads and "
                "inspect any retained valid entries before changing detection "
                "configuration."
            )
        if data.get("known_empty_inventory") is True:
            return (
                "Confirm the approved detection baseline, then create only "
                "the required alerts and verify their enabled state and "
                "delivery."
            )
        return (
            "Inspect the retained alert and scheduled-query rules for enabled "
            "state, conditions, query logic, action-group ownership, and "
            "delivery before adding or changing detections."
        )
    if finding.control == "Sentinel retention":
        if finding.status == ControlStatus.UNKNOWN:
            return (
                "Restore the exact workspace/table retention evidence and "
                "rerun before changing retention."
            )
        scan_gaps = data.get(
            "tables_not_queryable_for_scan_lookback"
        ) or []
        alert_gaps = data.get(
            "tables_not_queryable_for_alert_lookback"
        ) or []
        advisory_gaps = data.get(
            "tables_below_advisory_total_retention"
        ) or []
        if scan_gaps or alert_gaps:
            return (
                "Review the named table(s) that cannot satisfy the exact scan "
                "or known alert lookback, then compare them with the approved "
                "investigation policy before changing retention."
            )
        if advisory_gaps:
            return (
                "Compare the named table(s) below the 90-day advisory with "
                "the approved risk-based retention policy before changing "
                "retention."
            )
        return (
            "Retain the exact table/query/total-retention evidence and recheck "
            "after retention or rule-lookback changes."
        )
    if finding.control == "Identity logging":
        if "missing_categories" in data:
            if (
                data.get("routing_evidence_complete") is not True
                or data.get("settings_partial") is True
            ):
                return (
                    "Restore the complete Microsoft Entra diagnostic-setting "
                    "read before adding or changing category routes."
                )
            missing = data.get("missing_categories") or []
            if missing:
                return (
                    "Confirm the approved tenant logging baseline, then route "
                    f"only the confirmed missing categories: {', '.join(map(str, missing))}."
                )
            return (
                "Retain the complete category/destination evidence and review "
                "ingestion separately."
            )
        query_state = str(
            data.get("aggregate_query_state")
            or "NOT_REPORTED"
        ).upper()
        if data.get("routing_partial") is True:
            return (
                "Restore the incomplete Microsoft Entra settings/routes and "
                "rerun before deciding destination or aggregate-query "
                "applicability."
            )
        if query_state in {
            "FAILED",
            "NOT_ATTEMPTED",
            "PARTIAL",
        }:
            return (
                "Restore the incomplete exact-tenant aggregate query routes "
                "and rerun while preserving any verified category successes."
            )
        if query_state == "NOT_APPLICABLE":
            return (
                "Review whether the approved destinations intentionally avoid "
                "Log Analytics; do not create a query path solely for this "
                "check."
            )
    if finding.control == "Log Analytics data export":
        if "rules_readable" in data:
            if data.get("rules_readable") is False:
                return (
                    "Restore the data-export rule inventory read and rerun "
                    "before evaluating rules or metrics."
                )
            if data.get("collection_partial") is True:
                return (
                    "Complete the data-export rule inventory read before "
                    "concluding that no rules exist."
                )
            return (
                "Compare the complete empty inventory with the approved "
                "retention, continuity, and integration policy; create a rule "
                "only if that policy requires one."
            )
        failures = data.get("export_failed")
        if _is_valid_metric_total(failures) and float(failures) > 0:
            return (
                f"Investigate the {failures:g} retained failed export "
                "attempt(s), record the cause and disposition, and verify a "
                "later healthy export metric; this is not proof of data loss."
            )
        if data.get("enabled") is False:
            return (
                "Confirm the disabled rule is intentional and record the "
                "approved downstream retention path; enable it only if the "
                "baseline requires this export."
            )
        if "enabled" in data and data.get("enabled") is None:
            return (
                "Restore the rule's exact boolean enabled state before "
                "changing the rule or interpreting its metrics."
            )
        if data.get("metrics_complete") is not True:
            return (
                "Restore the missing export metric samples before concluding "
                "that configured export delivered records without failures."
            )
        return (
            "Retain the rule and metric evidence, then verify downstream "
            "ownership and retention separately."
        )
    if finding.control == "Correlated AI risk":
        signals = [
            str(value)
            for value in data.get("signals", []) or []
            if str(value).strip()
        ]
        if signals:
            return (
                "Validate and assign the retained contributing signals only: "
                + "; ".join(signals)
                + "."
            )
    if (
        finding.control == "Compromised identities"
        and finding.status == ControlStatus.UNKNOWN
    ):
        return fallback.replace(
            "Verify the cited evidence limitation before any access or configuration change:",
            "",
        ).strip()
    if finding.status == ControlStatus.UNKNOWN:
        specific = fallback.replace(
            "Verify the cited evidence limitation before any access or configuration change:",
            "",
        ).strip()
        specific_action = _short_action(specific)
        if specific_action.lower().startswith(
            (
                "configure ",
                "enable ",
                "disable ",
                "remove ",
                "create ",
                "change ",
            )
        ):
            specific_action = ""
        return (
            specific_action
            or "Resolve the named evidence gap and rerun before changing configuration."
        )
    return _short_action(fallback) or fallback


def _finding_action_sequence(
    finding: Finding,
    first_action: str,
    existing_steps: list[str],
) -> list[str]:
    data = _finding_primary_data(finding)
    if (
        finding.control == "Manual AI security assessment"
        or finding.control == "Cost Management"
        or finding.finding_id.startswith(
            "authentication-registration-"
        )
    ):
        return _deduplicated_guidance_steps(
            existing_steps or [first_action]
        )
    if finding.status == ControlStatus.PASS:
        return _deduplicated_guidance_steps(
            [
                first_action,
                (
                    "Retain the cited source, scope, collection time, and "
                    "owner; do not change configuration from this narrow PASS."
                ),
                (
                    "Recheck this same subcheck after material configuration, "
                    "identity, policy, or service changes."
                ),
            ]
        )
    if finding.status == ControlStatus.NOT_APPLICABLE:
        return _deduplicated_guidance_steps(
            [
                first_action,
                (
                    "Retain the current not-applicable rationale and rerun "
                    "if the resource, feature, or dependency is introduced."
                ),
            ]
        )
    if finding.control == "Security monitoring":
        if "consumption_rules" in data:
            return [first_action, "Confirm alert scope, threshold and notification delivery with the owner."]
        if "event_count" in data:
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Confirm the actor, operation, scope, and timestamp "
                        "against an approved change record."
                    ),
                    (
                        "Investigate or escalate any unmatched operation "
                        "through the normal security/operations process."
                    ),
                ]
            )
        if finding.status == ControlStatus.UNKNOWN:
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Preserve any independently valid rule rows and "
                        "recognized hints while resolving the named source "
                        "gap."
                    ),
                    (
                        "Rerun the same inventories before concluding that "
                        "rules are absent or creating new detections."
                    ),
                ]
            )
        if data.get("known_empty_inventory") is True:
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Validate each new rule's enabled state, conditions "
                        "or KQL, suppression, and action-group ownership."
                    ),
                    (
                        "Verify notification delivery through the approved "
                        "detection validation process."
                    ),
                ]
            )
        return _deduplicated_guidance_steps(
            [
                first_action,
                (
                    "Record which existing rules cover privilege, policy, "
                    "and AI resource changes and which requirements remain "
                    "uncovered."
                ),
                (
                    "Add or modify a rule only after the owner confirms a "
                    "specific coverage or delivery gap."
                ),
            ]
        )
    if finding.control == "Sentinel analytics":
        if finding.finding_id.startswith(
            "sentinel-rules-unavailable-"
        ) or finding.finding_id.startswith(
            "sentinel-rules-none-"
        ):
            if finding.status == ControlStatus.UNKNOWN:
                return _deduplicated_guidance_steps(
                    [
                        first_action,
                        (
                            "Preserve the workspace/onboarding evidence while "
                            "resolving the exact analytics-rule inventory source."
                        ),
                        (
                            "Rerun the inventory before evaluating individual "
                            "rule configuration or health."
                        ),
                    ]
                )
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Document whether Microsoft Sentinel or another SIEM "
                        "owns the required detections for this workspace."
                    ),
                    (
                        "If rules are required, validate their data, execution, "
                        "incident creation, ownership, and delivery after creation."
                    ),
                ]
            )
        reasons_text = " ".join(
            map(str, data.get("evaluation_reasons") or [])
        ).lower()
        steps = [first_action]
        if (
            "did not establish required input tables"
            in reasons_text
            or "template-only connector metadata"
            in reasons_text
        ):
            steps.append(
                "Use the saved query only through the authorized rule owner "
                "to document its required tables; AIxSec does not collect "
                "the saved KQL."
            )
        if data.get("health_failure_count"):
            steps.append(
                "Review the attributed SentinelHealth failure rows and "
                "record the disposition for each failed execution."
            )
        steps.append(
            "Verify the required source data and the next attributed rule "
            "execution before closing the finding."
        )
        return _deduplicated_guidance_steps(steps)
    if (
        finding.control == "Microsoft Sentinel"
        and "connector_count" in data
    ):
        failures = data.get("health_failure_count")
        if isinstance(failures, int) and failures > 0:
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Review the attributed SentinelHealth failure rows "
                        "and record the owner/disposition for each failure."
                    ),
                    (
                        "Retain a later successful attributed connector-health "
                        "operation before closing the finding."
                    ),
                ]
            )
        if data.get("connector_count") is None:
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Preserve the workspace and health-query evidence "
                        "while restoring the connector inventory source."
                    ),
                    (
                        "Rerun before evaluating connector presence or health."
                    ),
                ]
            )
        return _deduplicated_guidance_steps(
            [
                first_action,
                (
                    "Inspect every configured connector without exact positive "
                    "health attribution."
                ),
                (
                    "Verify the next successful attributed health operation "
                    "and document the connector owner."
                ),
            ]
        )
    if finding.control == "Sentinel ingestion":
        closure_step = (
            "Close only when the named destination, submitted tables, and "
            "query evidence are complete and valid."
            if finding.status == ControlStatus.UNKNOWN
            else (
                "Close only when the same route outcome is supported by "
                "complete evidence or an approved quiet-workload rationale."
            )
        )
        return _deduplicated_guidance_steps(
            [
                first_action,
                (
                    "Retain the exact source, setting, category or group, "
                    "destination, submitted table set, and query state."
                ),
                closure_step,
            ]
        )
    if finding.control == "AI gateway relationship":
        steps = [first_action]
        if (
            not data.get("matched_resource_ids")
            and data.get("complete") is not True
        ):
            steps.append(
                "Reconcile the named API/backend inventory gap before "
                "concluding that no AI relationship exists."
            )
        if data.get("policy_routing_opt_in") is not True:
            steps.append(
                "If policy-route evidence is needed and policy XML inspection "
                "is approved, rerun with --include-apim-policy-routing."
            )
        steps.append(
            "Verify effective runtime routing, authentication, authorization, "
            "rate/token controls, content safety, and observability separately."
        )
        return _deduplicated_guidance_steps(steps)
    if (
        finding.control == "Defender for Cloud"
        and (
            "cloud_posture_plan" in data
            or "ai_threat_protection_plan" in data
        )
    ):
        if data.get("pricing_api_readable") is False:
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Preserve assessment evidence separately; it cannot "
                        "substitute for the unreadable subscription pricing "
                        "rows."
                    ),
                    (
                        "Rerun the exact pricing read before evaluating plan "
                        "presence, tier, or coverage."
                    ),
                ]
            )
        return _deduplicated_guidance_steps(
            [
                first_action,
                (
                    "Retain the exact subscription pricing row identities, "
                    "tiers, and provider coverage status."
                ),
                (
                    "Verify protection and alert health separately from "
                    "pricing metadata."
                ),
            ]
        )
    if finding.control == "Defender for Cloud":
        if finding.finding_id.startswith(
            "defender-applicability-unknown-"
        ):
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Preserve the subscription scope and linked-destination "
                        "context while restoring AI inventory coverage."
                    ),
                    (
                        "Evaluate Defender plans and assessments only after "
                        "applicability is established."
                    ),
                ]
            )
        if finding.finding_id.startswith(
            "defender-ai-none-"
        ):
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Verify discovery/support/licensing and exact resource "
                        "linkage without treating absence as healthy."
                    ),
                    (
                        "Rerun the assessment collection after any approved "
                        "coverage or discovery correction."
                    ),
                ]
            )
        if finding.finding_id.startswith(
            "defender-ai-readable-"
        ):
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Record the exact linked resource, assessment status, "
                        "and applicability reason."
                    ),
                    (
                        "Verify plan coverage and alert/runtime evidence in "
                        "their separate subchecks."
                    ),
                ]
            )
        if finding.finding_id.startswith(
            "defender-ai-unhealthy-"
        ):
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Review the affected resource, recommendation context, "
                        "and compensating controls."
                    ),
                    (
                        "Retain the later assessment status and owner "
                        "disposition after approved remediation or acceptance."
                    ),
                ]
            )
        if finding.finding_id.startswith(
            "defender-unavailable-"
        ):
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Preserve pricing/inventory evidence separately while "
                        "restoring the assessment source."
                    ),
                    (
                        "Rerun before any healthy, unhealthy, or empty-set "
                        "assessment conclusion."
                    ),
                ]
            )
    if finding.control == "Sentinel retention":
        if finding.status == ControlStatus.UNKNOWN:
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Preserve any independently readable table values "
                        "while restoring the missing workspace/table source."
                    ),
                    (
                        "Rerun the exact scan-lookback, alert-lookback, and "
                        "advisory comparisons before a retention change."
                    ),
                ]
            )
        return _deduplicated_guidance_steps(
            [
                first_action,
                (
                    "Document the approved investigation/regulatory/cost/"
                    "minimization basis for each named table."
                ),
                (
                    "Verify immediately queryable and total retention "
                    "separately after any approved change."
                ),
            ]
        )
    if finding.control == "Identity logging":
        return _deduplicated_guidance_steps(
            [
                first_action,
                (
                    "Keep each category, destination, route, table plan, query "
                    "state, and exact AADTenantId result separate."
                ),
                (
                    "Close only when incomplete destinations are resolved or "
                    "an approved alternate-sink/cross-workspace design is "
                    "documented."
                ),
            ]
        )
    if finding.control == "Log Analytics data export":
        if "rules_readable" in data:
            if (
                data.get("rules_readable") is False
                or data.get("collection_partial") is True
            ):
                return _deduplicated_guidance_steps(
                    [
                        first_action,
                        (
                            "Preserve workspace/table policy context while "
                            "restoring the exact export-rule inventory source."
                        ),
                        (
                            "Rerun the inventory before evaluating any "
                            "individual rule or metric."
                        ),
                    ]
                )
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Document whether downstream export is required for "
                        "retention, continuity, tamper protection, or an "
                        "integration."
                    ),
                    (
                        "If required, validate the new rule and all three "
                        "metrics after approved creation."
                    ),
                ]
            )
        failures = data.get("export_failed")
        if _is_valid_metric_total(failures) and float(failures) > 0:
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Review the rule, destination, and metric window to "
                        "separate transient failed attempts from persistent "
                        "delivery problems."
                    ),
                    (
                        "Retain a later successful export metric and verify "
                        "downstream ownership/retention separately."
                    ),
                ]
            )
        if data.get("enabled") is False:
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Do not interpret missing metric samples as export "
                        "failure while the rule is intentionally disabled."
                    ),
                    (
                        "If policy requires this export, enable it only through "
                        "the approved change process and then verify all metrics."
                    ),
                ]
            )
        if finding.status == ControlStatus.UNKNOWN:
            return _deduplicated_guidance_steps(
                [
                    first_action,
                    (
                        "Preserve the readable rule, destination, and table "
                        "facts while restoring the exact missing field or "
                        "metric sample."
                    ),
                    (
                        "Rerun before concluding that export succeeded, failed, "
                        "or delivered a specific source."
                    ),
                ]
            )
        return _deduplicated_guidance_steps(
            [
                first_action,
                (
                    "Verify downstream ownership, retention, immutability, "
                    "and source-specific delivery separately."
                ),
            ]
        )
    if finding.status == ControlStatus.UNKNOWN:
        return _deduplicated_guidance_steps(
            [
                first_action,
                (
                    "Preserve independently readable facts while resolving "
                    "the named evidence source or scope."
                ),
                (
                    "Rerun this same subcheck before making an access or "
                    "configuration change."
                ),
            ]
        )
    return _deduplicated_guidance_steps(
        [
            first_action,
            *existing_steps[1:],
        ]
    )


def _finding_specific_closure(
    finding: Finding,
    fallback: str,
) -> str:
    data = _finding_primary_data(finding)
    if (
        finding.control == "Manual AI security assessment"
        or finding.control == "Cost Management"
        or finding.finding_id.startswith(
            "authentication-registration-"
        )
    ):
        return fallback
    if finding.control == "Security monitoring":
        if "consumption_rules" in data:
            return "The owner verifies consumption monitoring and delivery for the intended AI accounts."
        if "event_count" in data:
            return (
                "Every retained operation is matched to an approved change "
                "record or has an owned investigation/disposition."
            )
        if finding.status == ControlStatus.UNKNOWN:
            return (
                "Both alert inventories are complete and well formed, with "
                "retained valid rules and source gaps explicitly reconciled."
            )
        if data.get("known_empty_inventory") is True:
            return (
                "The approved required detections exist, are enabled, have "
                "owned delivery actions, and have approved validation evidence."
            )
        return (
            "Existing rules have documented enabled state, conditions or "
            "query logic, ownership, delivery, and any confirmed coverage gap."
        )
    if finding.control == "Sentinel analytics":
        if finding.finding_id.startswith(
            "sentinel-rules-unavailable-"
        ) or (
            finding.finding_id.startswith("sentinel-rules-none-")
            and finding.status == ControlStatus.UNKNOWN
        ):
            return (
                "The analytics-rule inventory is complete and well formed "
                "before any individual rule or zero-inventory conclusion."
            )
        if finding.finding_id.startswith("sentinel-rules-none-"):
            return (
                "The complete empty inventory is reconciled with the approved "
                "detection owner/baseline and any required rules are validated."
            )
        if data.get("enabled") is False:
            return (
                "The owner records whether the rule is required; any enabled "
                "rule then has required input data and a healthy attributed "
                "execution."
            )
        reasons_text = " ".join(
            map(str, data.get("evaluation_reasons") or [])
        ).lower()
        if "query period is shorter" in reasons_text:
            return (
                "The query period covers the frequency, required source data "
                "is documented, and the next attributed execution is healthy."
            )
        if data.get("health_failure_count"):
            return (
                "Attributed failures have an owner/disposition and a later "
                "healthy execution is retained, with required input evidence "
                "documented separately."
            )
        if "enabled" in data and data.get("enabled") is None:
            return (
                "The rule's enabled state is a readable boolean before any "
                "configuration action, while independent failures remain "
                "separately dispositioned."
            )
        if (
            "did not establish required input tables"
            in reasons_text
            or "template-only connector metadata"
            in reasons_text
        ):
            return (
                "The authorized owner documents the saved query's required "
                "tables, verifies their data, and retains the next attributed "
                "execution result."
            )
    if (
        finding.control == "Microsoft Sentinel"
        and "connector_count" in data
    ):
        failures = data.get("health_failure_count")
        if isinstance(failures, int) and failures > 0:
            return (
                "Every retained connector-health failure has an owner/"
                "disposition and a later healthy attributed execution."
            )
        if data.get("connector_count") is None:
            return (
                "The connector inventory is readable and complete before "
                "connector count or health is assessed."
            )
        return (
            "Each configured connector has an owner and exact healthy "
            "attribution or a documented unresolved health gap."
        )
    if finding.control == "Sentinel ingestion":
        outcome = data.get("route_outcome")
        if isinstance(outcome, dict):
            decision = str(outcome.get("decision") or "")
            if decision == "POSITIVE_EXACT":
                return (
                    "The exact source/category/destination evidence remains "
                    "current and the route owner is recorded."
                )
            if finding.status == ControlStatus.UNKNOWN:
                return (
                    "The named route/query evidence becomes complete and valid "
                    "before any positive, zero, or missing-delivery conclusion."
                )
    if (
        finding.control == "Defender for Cloud"
        and (
            "cloud_posture_plan" in data
            or "ai_threat_protection_plan" in data
        )
    ):
        if data.get("pricing_api_readable") is False:
            return (
                "The exact subscription pricing read is readable and valid, "
                "or an approved coverage gap records the owner without a "
                "plan change."
            )
        return (
            "The exact subscription plan rows are reconciled with the "
            "approved baseline, while protection and alert health remain "
            "separately verified."
        )
    if finding.control == "Defender for Cloud":
        if finding.finding_id.startswith(
            "defender-applicability-unknown-"
        ):
            return (
                "The AI Resource Inventory is complete enough to decide "
                "Defender applicability before plan/assessment review."
            )
        if finding.finding_id.startswith(
            "defender-ai-none-"
        ):
            return (
                "Assessment collection/linkage is complete and the lack of an "
                "exact linked assessment has an owned support/applicability "
                "disposition."
            )
        if finding.finding_id.startswith(
            "defender-ai-readable-"
        ):
            return (
                "Every exact linked assessment has a recognized status and "
                "documented applicability; pricing remains separate."
            )
        if finding.finding_id.startswith(
            "defender-ai-unhealthy-"
        ):
            return (
                "Each unhealthy assessment has an owner/disposition and a "
                "later assessment state or approved acceptance."
            )
        if finding.finding_id.startswith(
            "defender-unavailable-"
        ):
            return (
                "The assessment collection is readable and valid before any "
                "assessment-health conclusion."
            )
    if finding.control == "Log Analytics data export":
        if "rules_readable" in data:
            if (
                data.get("rules_readable") is False
                or data.get("collection_partial") is True
            ):
                return (
                    "The export-rule inventory is complete and well formed "
                    "before any individual rule or metric conclusion."
                )
            return (
                "The complete empty inventory is reconciled with the approved "
                "export applicability policy and owner."
            )
        failures = data.get("export_failed")
        if _is_valid_metric_total(failures) and float(failures) > 0:
            return (
                "Failed export attempts have an owner/cause/disposition and a "
                "later healthy export metric; downstream loss is assessed "
                "separately."
            )
        if data.get("enabled") is False:
            return (
                "The disabled state is approved, or a required rule is enabled "
                "and all three export metrics are subsequently verified."
            )
        if finding.status == ControlStatus.UNKNOWN:
            return (
                "The exact rule state and required metric samples become "
                "readable and valid before any delivery conclusion."
            )
    if finding.control == "Sentinel retention":
        if finding.status == ControlStatus.UNKNOWN:
            return (
                "The exact table retention evidence is complete before any "
                "scan, alert-lookback, advisory, or change conclusion."
            )
        return (
            "Each named gap is reconciled with the approved policy and any "
            "approved change is verified against queryable and total retention."
        )
    if finding.control == "Identity logging":
        if finding.status == ControlStatus.UNKNOWN:
            return (
                "The exact settings/routes/query evidence is complete while "
                "retained successful category rows remain preserved."
            )
        return (
            "Each required category has an owned destination and its separate "
            "delivery/query state is documented without broadening partial "
            "success."
        )
    if finding.status == ControlStatus.PASS:
        return (
            "The same narrow passing evidence remains current, owned, and "
            "separate from dependent controls."
        )
    return fallback


def _attach_finding_presentation(
    findings: list[Finding],
    snapshot: dict[str, Any],
) -> None:
    status_limits = {
        ControlStatus.INFO: QUIET_EXPLANATION,
        ControlStatus.FAIL: (
            "This readable discrepancy does not by itself prove "
            "exploitation or an incident."
        ),
        ControlStatus.UNKNOWN: (
            "The named evidence was unreadable, incomplete, skipped, "
            "invalid, or unreturned; no configuration conclusion was "
            "made beyond retained facts."
        ),
        ControlStatus.REVIEW: (
            "Management metadata did not prove effectiveness, intent, "
            "ownership, delivery, or runtime behavior."
        ),
        ControlStatus.PASS: (
            "This is a narrow observed condition, not proof that every "
            "dependent control or runtime path is effective."
        ),
        ControlStatus.NOT_APPLICABLE: (
            "The readable evidence applies only to this exact check and "
            "scope."
        ),
    }
    for finding in findings:
        guidance = finding.guidance
        checked_sources = list(
            dict.fromkeys(
                evidence.source
                for evidence in finding.evidence
                if evidence.source
            )
        )
        next_steps = guidance.get("next_steps", []) or []
        evidence_context = (
            _finding_logging_context(
                finding,
                snapshot,
            )
            if finding.control
            in _LOGGING_PRESENTATION_CONTROLS
            else {}
        )
        fallback_result = (
            guidance.get("what_was_observed")
            or (
                finding.evidence[0].summary
                if finding.evidence
                else finding.title
            )
        )
        fallback_action = (
            next_steps[0]
            if next_steps
            else finding.recommendation
        )
        first_action = _finding_specific_first_action(
            finding,
            evidence_context,
            fallback_action,
        )
        action_sequence = _finding_action_sequence(
            finding,
            first_action,
            next_steps,
        )
        closure_evidence = _finding_specific_closure(
            finding,
            str(guidance.get("expected_outcome") or ""),
        )
        guidance.update(
            {
                "what_was_checked": (
                    "; ".join(checked_sources)
                    if checked_sources
                    else f"{finding.control} evidence at the affected scope"
                ),
                "concrete_result": _finding_specific_result(
                    finding,
                    evidence_context,
                    fallback_result,
                ),
                "what_was_not_checked": _finding_evidence_limit(
                    finding,
                    evidence_context,
                    status_limits[finding.status],
                ),
                "consequence": guidance.get("why_it_matters"),
                "suggested_owner": guidance.get(
                    "responsible_role"
                ),
                "inspect_destination": guidance.get(
                    "where_to_go"
                ),
                "first_action": first_action,
                "closure_evidence": closure_evidence,
                "evidence_state": {
                    ControlStatus.INFO: "COMPLETED_NO_MATCH",
                    ControlStatus.FAIL: (
                        "READABLE_CONTRADICTION"
                    ),
                    ControlStatus.UNKNOWN: (
                        "INCOMPLETE_OR_UNREADABLE"
                    ),
                    ControlStatus.REVIEW: (
                        "OWNER_OR_EFFECTIVENESS_REVIEW"
                    ),
                    ControlStatus.PASS: (
                        "NARROW_CONDITION_OBSERVED"
                    ),
                    ControlStatus.NOT_APPLICABLE: (
                        "NOT_APPLICABLE_AT_SCOPE"
                    ),
                }[finding.status],
                "evidence_context": evidence_context,
                "next_steps": action_sequence,
                "expected_outcome": closure_evidence,
                "customer_action_band": (
                    customer_action_band(finding.status)
                ),
                "customer_action_family": (
                    customer_action_family(finding.control)
                ),
            }
        )
        finding.recommendation = action_sequence[0]


def _cost_finding_guidance(
    finding: Finding,
) -> dict[str, Any]:
    assessment = (
        finding.evidence[0].data
        if finding.evidence
        else {}
    )
    action = str(
        assessment.get("action")
        or finding.recommendation
    )
    verify = str(
        assessment.get("verify")
        or "Rerun the same assessment and compare the exact scope."
    )
    return {
        "disposition": {
            ControlStatus.PASS: "No immediate change",
            ControlStatus.FAIL: "Action required",
            ControlStatus.UNKNOWN: "Evidence required",
            ControlStatus.REVIEW: "Owner review",
            ControlStatus.NOT_APPLICABLE: "Document not applicable",
        }[finding.status],
        "what_was_observed": finding.evidence[0].summary,
        "why_it_matters": (
            "Budget and anomaly configuration provides visibility; "
            "it is not a spending cap or proof of notification delivery."
        ),
        "affected_scope": finding.scope,
        "responsible_role": "FinOps or subscription cost owner",
        "where_to_go": "Budgets and anomaly alerts",
        "next_steps": [action, verify],
        "expected_outcome": str(
            assessment.get("expected_state")
            or "The exact scoped cost evidence is current and owned."
        ),
        "if_unmet": (
            "Keep the item open and assign it to the scoped FinOps owner."
        ),
        "manual_checklist": False,
        "detected_incident": False,
        "severity_note": (
            f"{finding.severity.value} describes potential impact, not "
            "proof of notification delivery or abnormal spend."
        ),
        "status_explanation": (
            "The action and verification are derived from the same "
            "status-aware assessment shown in the cost evidence."
        ),
    }


def _registration_unknown_guidance(
    finding: Finding,
) -> dict[str, Any]:
    return {
        "disposition": "Verify registration evidence",
        "what_was_observed": finding.evidence[0].summary,
        "why_it_matters": (
            "Authentication registration helps an owner assess readiness, but "
            "it is separate from Conditional Access enforcement. Missing, "
            "invalid, disabled-user, or lagging report rows cannot be treated "
            "as explicit false."
        ),
        "affected_scope": finding.scope,
        "responsible_role": (
            "Authentication methods or identity reporting owner"
        ),
        "where_to_go": (
            "Microsoft Entra admin center > Protection > "
            "Authentication methods > Activity"
        ),
        "next_steps": [
            "Keep the current intended Azure CLI tenant/session and retry the tenant authentication registration report; do not grant admin roles or start another consent flow solely to clear UNKNOWN.",
            "Confirm whether the targeted user is missing, disabled, ineligible for the report, or represented by a lagging/invalid row.",
            "Compare registration evidence with Conditional Access policy and permitted sign-in results separately; registration is not enforcement.",
            "If the report remains unavailable, use an independently authorized verification path or document the evidence gap and owner.",
        ],
        "expected_outcome": (
            "A valid targeted registration record is retained, or an approved "
            "coverage record explains why registration remains unknown."
        ),
        "if_unmet": (
            "Keep registration UNKNOWN without changing Conditional Access or "
            "claiming that MFA is absent."
        ),
        "manual_checklist": False,
        "detected_incident": False,
        "severity_note": (
            f"{finding.severity.value} reflects the importance of missing "
            "identity evidence, not confidence that authentication is weak."
        ),
        "status_explanation": (
            "No valid targeted registration record was available. This is an "
            "evidence gap, not a failed MFA control or proof of insufficient "
            "operator privilege."
        ),
    }


def _stateful_guidance(
    finding: Finding,
    profile: dict[str, Any],
) -> dict[str, Any]:
    status = finding.status
    specific_recommendation = str(
        finding.recommendation or ""
    ).strip()
    if status == ControlStatus.FAIL:
        disposition = "Action required"
        lead = (
            "Readable evidence conflicts with the expected condition. "
            "Validate the evidence, then track correction through the named owner."
        )
        if_unmet = (
            "Escalate the confirmed discrepancy through the owning security/"
            "platform process and keep the finding open."
        )
    elif status == ControlStatus.UNKNOWN:
        disposition = "Evidence required"
        lead = (
            "AIxSec could not establish the condition. UNKNOWN is not a failure "
            "and must not trigger automatic role grants or configuration changes."
        )
        if_unmet = (
            "Use an independently authorized verification path or document the "
            "coverage gap; do not mark the control as passed."
        )
    elif status == ControlStatus.INFO:
        disposition = "Information only"
        lead = QUIET_EXPLANATION
        if_unmet = QUIET_ACTION
    elif status == ControlStatus.REVIEW:
        disposition = "Owner review"
        lead = (
            "This is a decision/checklist item, not proof of an incident or "
            "effective failure."
        )
        if_unmet = (
            "Record risk acceptance or create owned follow-up work with a due "
            "date; escalate only confirmed discrepancies."
        )
    elif status == ControlStatus.PASS:
        disposition = "No immediate change"
        lead = (
            "The narrow expected condition was observed. Retain the evidence; "
            "this does not prove every dependent control is effective."
        )
        if_unmet = (
            "If later verification differs, treat it as new evidence and reopen "
            "the relevant control."
        )
    else:
        disposition = "Document not applicable"
        lead = (
            "Readable evidence indicates this exact check does not currently "
            "apply."
        )
        if_unmet = (
            "If the capability or dependency is introduced, rerun AIxSec and "
            "assign an owner."
        )
    observed = next(
        (
            item.summary
            for item in finding.evidence
            if item.kind == EvidenceKind.OBSERVED
        ),
        finding.evidence[0].summary,
    )
    if status == ControlStatus.INFO:
        steps = [QUIET_ACTION]
        expected_outcome = "No remediation is required solely because a completed query found no matching records."
    elif status == ControlStatus.PASS:
        steps = _deduplicated_guidance_steps(
            [
                specific_recommendation,
                "Make no configuration change from this PASS; retain the cited evidence, owner, and review date.",
                "Recheck the same condition after material configuration, identity, policy, or service changes.",
            ]
        )
        expected_outcome = (
            "The narrow passing evidence remains current and has an owner/"
            "review date; dependent controls are evaluated separately."
        )
    elif status == ControlStatus.UNKNOWN:
        specific_step = (
            "Verify the cited evidence limitation before any access or "
            f"configuration change: {specific_recommendation}"
            if specific_recommendation
            else (
                "Verify the cited evidence limitation before any access or "
                f"configuration change: {observed}"
            )
        )
        steps = _deduplicated_guidance_steps(
            [
                specific_step,
                *profile["steps"],
                "Retry with the intended current tenant/session or use an independently authorized verification path; do not grant admin roles automatically.",
                "If evidence remains unavailable, document the gap, owner, and next review date without changing the assessed configuration.",
            ]
        )
        expected_outcome = (
            "The required evidence becomes readable and valid, or an approved "
            "coverage gap records the owner and review date."
        )
    elif status == ControlStatus.NOT_APPLICABLE:
        steps = [
            "Record why this check is not applicable at the named scope.",
            "Rerun if the resource, feature, or dependency is introduced.",
        ]
        expected_outcome = (
            "A current not-applicable rationale is recorded and will be "
            "revisited if the capability appears."
        )
    else:
        steps = _deduplicated_guidance_steps(
            [
                specific_recommendation,
                *profile["steps"],
            ]
        )
        expected_outcome = profile["closure"]
    return {
        "disposition": disposition,
        "what_was_observed": observed,
        "why_it_matters": profile["why"],
        "affected_scope": finding.scope,
        "responsible_role": profile["owner"],
        "where_to_go": profile["where"],
        "next_steps": steps,
        "expected_outcome": expected_outcome,
        "if_unmet": if_unmet,
        "manual_checklist": False,
        "detected_incident": False,
        "severity_note": (
            f"{finding.severity.value} describes potential impact and investigation priority, "
            "not confidence that harm occurred."
        ),
        "status_explanation": lead,
    }


def _deduplicated_guidance_steps(
    values: Iterable[Any],
) -> list[str]:
    steps = []
    seen = set()
    for value in values:
        step = str(value or "").strip()
        key = " ".join(step.lower().split())
        if not step or key in seen:
            continue
        seen.add(key)
        steps.append(step)
    return steps


def _manual_finding_guidance(finding: Finding) -> dict[str, Any]:
    check_key = next(
        (
            tag
            for tag in finding.tags
            if tag not in {"manual", "ai-security"}
        ),
        "unknown",
    )
    if check_key == "rag-data-leakage":
        owner = "Application owner and data/search owner"
        where = "Application architecture, search/index access mapping, and existing assurance records"
        steps = [
            "Ask the application and data owners whether the application answers from private documents or another retrieval source; if not, document not applicable and stop.",
            "Compare approved source access with the search/index permission mapping used for retrieval.",
            "Obtain existing sign-off or evidence that answers and citations respect source authorization and that permission changes are reflected.",
            "Record the evidence and escalate any discrepancy through the app/data security process.",
        ]
        closure = (
            "The owner records not-applicable status or current authorization/"
            "citation evidence and resolves any discrepancy."
        )
        why = (
            "Incorrect retrieval authorization can expose private content or "
            "citations; this checklist is not evidence that leakage occurred."
        )
    elif check_key == "prompt-injection":
        owner = "Application owner and AI safety owner"
        where = "Existing application threat model, input-handling design, and approved test records"
        steps = [
            "Identify whether the application accepts untrusted user, document, tool, or multimodal instructions; if not, document not applicable and stop.",
            "Review documented instruction hierarchy, tool confirmation, output validation, and prompt-shield/content-filter configuration.",
            "Obtain existing approved defensive test results and record owner/sign-off.",
        ]
        closure = "The owner records applicable defensive controls and approved validation evidence, or documents not applicable."
        why = "Untrusted instructions can influence model or tool behavior; this checklist is not a detected attack."
    elif check_key == "agent-tool-permissions":
        owner = "Agent/application owner and identity owner"
        where = "Agent/tool inventory, managed identities, connection permissions, and approval workflow"
        steps = [
            "Confirm whether an agent/tool workflow exists; if not, document not applicable and stop.",
            "List deployed agents, tools, actions, connections, identities, and data sources with an owner.",
            "Compare each permission with the minimum approved business action and identify high-impact actions requiring human approval.",
            "Confirm revocation, rate control, idempotency, and transaction/rollback ownership from existing design evidence.",
        ]
        closure = "Every applicable agent/tool path has an owner, least-privilege decision, approval boundary, and revocation evidence."
        why = "Excessive tool permissions can amplify mistakes; this checklist does not prove an agent or unsafe action exists."
    elif check_key == "ai-supply-chain":
        owner = "Application engineering and software supply-chain owner"
        where = "SBOM/dependency inventory, model/artifact registry, CI/CD provenance, and release approvals"
        steps = [
            "Confirm whether application/model artifacts are in scope; if not, document not applicable and stop.",
            "Identify the application/model artifacts, dependencies, images, extensions, and data packages used in production.",
            "Review existing provenance, signature, vulnerability, and approved-source evidence.",
            "Confirm update/rollback ownership and record unresolved dependency risk.",
        ]
        closure = "Applicable artifacts have approved provenance, dependency review, and owned update/rollback evidence."
        why = "Untrusted dependencies or artifacts can affect AI workloads; this checklist is not a detected compromise."
    else:
        owner = "Cloud platform owner and application inventory owner"
        where = "Workload inventory, AKS/app hosting records, network discovery, and approved AI service register"
        steps = [
            "Ask platform and application owners whether AI runs on AKS, application hosts, external services, or unregistered platforms; if not, document not applicable and stop.",
            "Compare the answer with the approved workload/service inventory and ownership records.",
            "Record the assessment boundary and create owned inventory work for any discrepancy.",
        ]
        closure = "The owner records the applicable hosting boundary and resolves or accepts inventory gaps."
        why = "Management metadata cannot prove inference use on unmanaged or external hosts; this is not evidence that shadow AI exists."
    return {
        "disposition": "Owner task",
        "what_was_observed": (
            "AIxSec cannot verify this application-level question from Azure "
            "management metadata."
        ),
        "why_it_matters": why,
        "affected_scope": finding.scope,
        "responsible_role": owner,
        "where_to_go": where,
        "next_steps": steps,
        "expected_outcome": closure,
        "if_unmet": (
            "Record the missing owner/evidence and escalate confirmed "
            "discrepancies through the normal application security process."
        ),
        "manual_checklist": True,
        "detected_incident": False,
        "severity_note": (
            f"{finding.severity.value} indicates potential impact if the "
            "checklist applies; it is not confidence that an incident or "
            "application exists."
        ),
        "status_explanation": (
            "This REVIEW is a standard defensive checklist. It is not a "
            "detected incident, failed control, or proof that an application "
            "uses this capability."
        ),
    }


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
    endpoint_claims = service_endpoint_claims(resources)
    apim_relationships = (
        snapshot.get("apim", {}).get("relationships", {}) or {}
    )
    app_ids = _hosted_backend_ids(snapshot)
    inventory: list[dict[str, Any]] = []

    for resource in resources:
        resource_type = str(resource.get("type", "")).lower()
        classification: str | None = None
        usage_claim = EvidenceKind.OBSERVED.value
        boundary = None
        apim_relationship = None
        apim_network = None
        linked_targets = {}
        identity_ai_resource_ids: list[str] = []
        if resource_type in AI_PRIMARY_TYPES:
            classification = "Azure AI service"
        elif resource_type in AI_GATEWAY_TYPES:
            classification = "API Management gateway"
            boundary = (
                "API Management is in the AI line of sight, but an AI gateway role is "
                "supported only by retained configured route candidates from API defaults "
                "or approved static policy inspection. Hosted app references remain "
                "separate from direct AI matches. Effective policy execution and "
                "runtime traffic are never inferred."
            )
            normalized_id = _normalized_resource_id(resource.get("id"))
            apim_relationship = _validated_apim_relationship(
                apim_relationships.get(normalized_id),
                primary_ids,
                app_ids,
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
            linked_targets = private_links.get(_normalized_resource_id(resource.get("id")), {})
            if linked_targets:
                classification = (
                    "Private endpoint linked to an AI resource"
                    if any(_normalized_resource_id(t) in primary_ids for t in linked_targets)
                    else "Private endpoint linked to API Management"
                )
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
                "linked_resources": _linked_resources(resource, linked_targets),
                "service_endpoint_hosts": (
                    service_endpoint_evidence(resource, endpoint_claims)["service_endpoint_hosts"]
                    if resource_type in AI_PRIMARY_TYPES
                    else []
                ),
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
    for app in snapshot.get("hosted_apps") or []:
        if not app["hosted_application"]["configuration_returned"]:
            continue
        configured = any(link["relationship"] == "Service Connector target" for link in app["linked_resources"])
        inventory.append({
            **{key: app[key] for key in (
                "id", "type", "name", "location", "resource_family", "subscription_id",
                "resource_group", "linked_resources", "hosted_application",
            )},
            "classification": "Configured AI connection" if configured else "AI permission context only",
            "classification_claim": EvidenceKind.OBSERVED.value,
            "boundary": "A connection is not traffic. An attached identity's role does not prove a configured connection, effective access or use.",
        })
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


def _is_workspace_resource_id(value: Any) -> bool:
    parts = _normalized_resource_id(value).split("/")
    return (
        len(parts) == 9
        and parts[0] == ""
        and parts[1] == "subscriptions"
        and bool(parts[2])
        and parts[3] == "resourcegroups"
        and bool(parts[4])
        and parts[5] == "providers"
        and parts[6] == "microsoft.operationalinsights"
        and parts[7] == "workspaces"
        and bool(parts[8])
    )


def _arm_resource_id_parts(value: Any) -> list[str] | None:
    parts = _normalized_resource_id(value).split("/")
    if (
        len(parts) < 9
        or parts[0] != ""
        or parts[1] != "subscriptions"
        or not parts[2]
        or parts[3] != "resourcegroups"
        or not parts[4]
        or parts[5] != "providers"
        or not parts[6]
        or (len(parts) - 7) % 2 != 0
        or any(not part for part in parts[7:])
    ):
        return None
    return parts


def _is_storage_account_resource_id(value: Any) -> bool:
    parts = _arm_resource_id_parts(value)
    return bool(
        parts
        and len(parts) == 9
        and parts[6] == "microsoft.storage"
        and parts[7] == "storageaccounts"
    )


def _is_event_hub_authorization_rule_resource_id(value: Any) -> bool:
    parts = _arm_resource_id_parts(value)
    return bool(
        parts
        and parts[6] == "microsoft.eventhub"
        and parts[7] == "namespaces"
        and parts[-2] == "authorizationrules"
    )


def _is_marketplace_partner_resource_id(value: Any) -> bool:
    return _arm_resource_id_parts(value) is not None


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
    app_ids: set[str],
) -> dict[str, Any]:
    defaults = {
        "relationship_state": "UNRESOLVED",
        "matched_resource_ids": [],
        "route_exclusion_complete": False,
        "effective_routing_observed": False,
        "runtime_traffic_observed": False,
        "complete": False,
        "evidence_source": "Unavailable in this report",
    }
    result = {**defaults, **dict(relationship or {})}
    if result.get("policy_routing_opt_in") is not True:
        result.pop("policy_indicators", None)
    if "hosted_app_references" in result:
        result["hosted_app_references"] = [
            ref for ref in result["hosted_app_references"] or []
            if _normalized_resource_id(ref.get("resource_id")) in app_ids
            and (ref.get("relationship") != "Static policy candidate" or result.get("policy_routing_opt_in") is True)
        ]
    matched_resource_ids = [
        resource_id
        for resource_id in result.get("matched_resource_ids", []) or []
        if _normalized_resource_id(resource_id) in primary_ids
    ]
    result["matched_resource_ids"] = matched_resource_ids
    relationship_state = str(result.get("relationship_state", ""))
    if (
        relationship_state.startswith("DIRECT_AI_BACKEND")
        or relationship_state.startswith("CONFIGURED_AI_ROUTE")
    ) and not matched_resource_ids:
        result["relationship_state"] = (
            "UNRESOLVED_MATCHED_RESOURCE_MISSING"
        )
    result["effective_routing_observed"] = False
    result["runtime_traffic_observed"] = False
    result["route_exclusion_complete"] = False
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
        connections = _private_endpoint_connections(candidate_properties)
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
        effective_state = _connection_consensus(states)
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


def _connection_consensus(states: set[str]) -> str:
    return next(iter(states)) if len(states) == 1 else "conflicting"


def _connection_state(properties: dict[str, Any]) -> str:
    state = properties.get("privateLinkServiceConnectionState")
    status = state.get("status") if isinstance(state, dict) else None
    return str(status or "unverified").strip().lower()


def _apim_gateway_connection_state(
    connection: dict[str, Any],
) -> str | None:
    properties = connection.get("properties", {}) or {}
    group_ids = properties.get("groupIds") or connection.get("groupIds") or []
    if not any(str(group).lower() == "gateway" for group in group_ids):
        return None
    return _connection_state(properties)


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
    if not gaps and snapshot.get("metadata", {}).get("incomplete_inventory"):
        return [
            Finding(
                finding_id="coverage-partial",
                control="Coverage",
                title="Inventory is incomplete; resource-level checks could not cover the full scope",
                status=ControlStatus.UNKNOWN,
                severity=Severity.HIGH,
                scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                recommendation="Retry the incomplete inventory reads before interpreting missing findings.",
                evidence=[_obs(snapshot, "Incomplete inventory sources", "AIxSec source manifest",
                               snapshot["metadata"]["incomplete_inventory"])],
                tags=["coverage", "partial"],
            )
        ]
    if _coverage_only_scan(snapshot) and not gaps:
        return [
            Finding(
                finding_id="coverage-unassessed",
                control="Coverage",
                title="No assessable scope or completed source read was available",
                status=ControlStatus.UNKNOWN,
                severity=Severity.HIGH,
                scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                recommendation=(
                    "Confirm the intended tenant and subscription scope, "
                    "then rerun without treating default empty collections "
                    "as evidence of absence."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "The live snapshot contained no assessed subscription; retained discovery source records cannot support resource or identity absence conclusions.",
                        "AIxSec collector state",
                        {
                            "source_count": len(
                                snapshot.get("sources", []) or []
                            ),
                            "completed_source_count": sum(
                                source.get("complete") is True
                                for source in snapshot.get(
                                    "sources", []
                                )
                                or []
                            ),
                        },
                    )
                ],
                tags=["coverage", "unassessed"],
            )
        ]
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
                "Correct scanner requests, provider failures, scope exclusions, licensing, "
                "or documented read permissions according to each gap's classified cause, "
                "then rerun the scanner. Do not broaden Azure RBAC for Graph consent, "
                "provider-management errors, excluded destinations, or unclassified requests."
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
    unresolved_role_count = 0
    active_keys: set[tuple[str, str, str]] = set()

    for assignment in assignments:
        properties = assignment.get("properties", {}) or {}
        role_id = str(properties.get("roleDefinitionId", "")).lower()
        definition = definitions.get(role_id, {})
        role = _classify_role(definition)
        principal_id = str(properties.get("principalId", "unknown"))
        scope = str(properties.get("scope", "unknown"))
        active_keys.add(
            (principal_id.lower(), role_id.lower(), scope.lower())
        )
        if (
            role["privileged"] is False
            and not role["ai_data_role"]
        ):
            continue

        principal_type = str(properties.get("principalType", "unknown"))
        observed_scopes = assignment.get("observedAtScopes", []) or []
        inherited = sorted({item for item in observed_scopes if item.lower() != scope.lower()})
        role_name = role["name"] or role_id.rsplit("/", 1)[-1]

        if role["privileged"] is None:
            unresolved_role_count += 1
            findings.append(
                Finding(
                    finding_id=_id(
                        "rbac-role-unreadable",
                        assignment.get("id"),
                        role_id,
                    ),
                    control="RBAC and PIM",
                    title=(
                        "Role privilege classification is unavailable "
                        f"for {principal_id}"
                    ),
                    status=ControlStatus.UNKNOWN,
                    severity=Severity.HIGH,
                    scope=scope,
                    subscription_id=_subscription_id(scope),
                    resource_id=assignment.get("id"),
                    recommendation=(
                        "Resolve the exact role-definition read before "
                        "concluding that this active assignment is or is "
                        "not privileged."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "An active role assignment was retained, but its role definition was unreadable.",
                            "Microsoft.Authorization role assignment and definition collection",
                            {
                                "assignment_id": assignment.get("id"),
                                "principal_id": principal_id,
                                "role_definition_id": role_id,
                                "assignment_scope": scope,
                            },
                        )
                    ],
                    references=[REFERENCES[1]["url"]],
                    tags=["rbac", "coverage", "role-definition"],
                )
            )
        elif role["privileged"]:
            privileged_count += 1
            pim_assessment, pim_evidence = _pim_assessment(
                principal_id,
                role_id,
                scope,
                pim,
                snapshot,
                assignment_id=str(assignment.get("id") or ""),
            )
            pim_state = str(pim_assessment["state"])
            if pim_state in {"standing-active", "permanent-active"}:
                status = ControlStatus.FAIL
                severity = (
                    Severity.CRITICAL
                    if role_name.lower() in {"owner", "user access administrator"}
                    else Severity.HIGH
                )
            elif pim_state == "active-time-bound":
                status = ControlStatus.REVIEW
                severity = Severity.MEDIUM
            else:
                status = ControlStatus.UNKNOWN
                severity = Severity.HIGH
            condition_unresolved = bool(properties.get("condition"))
            if condition_unresolved:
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
                        "condition": properties.get("condition"),
                        "condition_version": properties.get(
                            "conditionVersion"
                        ),
                        "condition_evaluated": False,
                    },
                ),
                _inf(
                    snapshot,
                    f"The role is privileged because {role['reason']}.",
                    "AIxSec role permission classification",
                    {
                        "role_name": role_name,
                        "pim_state": pim_state,
                        "pim_eligibility_observed": (
                            pim_assessment[
                                "eligibility_observed"
                            ]
                        ),
                        "pim_active_schedule_observed": (
                            pim_assessment[
                                "active_schedule_observed"
                            ]
                        ),
                        "pim_duration_state": pim_assessment[
                            "duration_state"
                        ],
                        "pim_policy_indicators": pim_assessment[
                            "policy_indicators"
                        ],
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
                                "principal_id": principal_id,
                                "assignment_id": assignment.get("id"),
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

    seen_eligibility: set[str] = set()
    for eligibility in pim.get("eligibility_instances", []) or []:
        if not _pim_instance_is_current(
            eligibility,
            snapshot,
        ):
            continue
        properties = eligibility.get("properties", {}) or {}
        principal_id = str(properties.get("principalId") or "unknown")
        role_id = str(properties.get("roleDefinitionId") or "").lower()
        scope = str(properties.get("scope") or "unknown")
        key = (principal_id.lower(), role_id, scope.lower())
        if key in active_keys:
            continue
        eligibility_key = (
            str(eligibility.get("id") or "").lower()
            or "|".join(key)
        )
        if eligibility_key in seen_eligibility:
            continue
        seen_eligibility.add(eligibility_key)
        role = _classify_role(definitions.get(role_id, {}))
        if role["privileged"] is False:
            continue
        privileged_count += 1
        role_name = role["name"] or role_id.rsplit("/", 1)[-1]
        policy_indicators = _pim_policy_indicators(
            pim,
            role_id,
            scope,
        )
        status = (
            ControlStatus.REVIEW
            if role["privileged"] is True
            else ControlStatus.UNKNOWN
        )
        findings.append(
            Finding(
                finding_id=_id(
                    "pim-eligible-only",
                    eligibility.get("id"),
                    principal_id,
                    role_id,
                    scope,
                ),
                control="RBAC and PIM",
                title=f"{role_name}: eligible-only PIM access",
                status=status,
                severity=Severity.MEDIUM if status == ControlStatus.REVIEW else Severity.HIGH,
                scope=scope,
                subscription_id=_subscription_id(scope),
                resource_id=eligibility.get("id"),
                recommendation=(
                    "Review activation approval, MFA, justification, "
                    "maximum duration, and business ownership. Eligibility "
                    "is not an active assignment."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "A PIM eligibility schedule instance was observed without a matching active role assignment.",
                        "Microsoft.Authorization/roleEligibilityScheduleInstances",
                        {
                            "eligibility_instance_id": eligibility.get(
                                "id"
                            ),
                            "principal_id": principal_id,
                            "role_definition_id": role_id,
                            "role_name": role_name if role["privileged"] is not None else None,
                            "scope": scope,
                            "active_assignment_observed": False,
                            "pim_policy_indicators": (
                                policy_indicators
                            ),
                        },
                    )
                ],
                references=[REFERENCES[2]["url"]],
                tags=["rbac", "pim", "eligible-only"],
            )
        )

    if privileged_count == 0:
        status = (
            ControlStatus.UNKNOWN
            if (
                _has_gap(snapshot, "RBAC")
                or _has_gap(snapshot, "PIM")
                or snapshot.get("metadata", {}).get("incomplete_inventory")
                or unresolved_role_count
            )
            else ControlStatus.PASS
        )
        findings.append(
            Finding(
                finding_id="rbac-privileged-summary",
                control="RBAC and PIM",
                title="No privileged Owner, Contributor, access-admin, wildcard, or equivalent custom assignment was observed",
                status=status,
                severity=(
                    Severity.INFO
                    if status == ControlStatus.PASS
                    else Severity.MEDIUM
                    if status == ControlStatus.REVIEW
                    else Severity.HIGH
                ),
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


def _graph_object_principal_type(value: dict[str, Any]) -> str:
    explicit = canonical_principal_type(value.get("principalType"))
    if explicit != "Unknown":
        return explicit
    odata_type = str(value.get("@odata.type") or "").rsplit(".", 1)[-1]
    return canonical_principal_type(odata_type)


def _principal_identity_index(
    snapshot: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    evidence: dict[str, dict[str, Any]] = {}
    tenant = directory_id((snapshot.get("metadata") or {}).get("tenant_id"))

    def add(
        principal_id: Any,
        *,
        name: Any = None,
        source: str,
        priority: int,
        principal_type: Any = None,
        principal_subtype: Any = None,
    ) -> None:
        key = normalize_principal_id(principal_id)
        if not key:
            return
        entry = evidence.setdefault(
            key,
            {
                "names": set(),
                "types": set(),
                "subtypes": set(),
            },
        )
        resolved_name = meaningful_principal_name(name, key)
        if resolved_name:
            entry["names"].add(
                (priority, resolved_name, source)
            )
        normalized_type = canonical_principal_type(
            principal_type
        )
        if normalized_type != "Unknown":
            entry["types"].add(normalized_type)
        subtype = str(principal_subtype or "").strip()
        if subtype:
            entry["subtypes"].add(subtype)

    for assignment in snapshot.get("role_assignments", []) or []:
        properties = assignment.get("properties", {}) or {}
        add(
            properties.get("principalId"),
            name=(
                properties.get("principalName")
                or properties.get("displayName")
            ),
            source="Azure role assignment",
            priority=10,
            principal_type=properties.get("principalType"),
        )

    for item in (snapshot.get("pim") or {}).get("eligibility_instances") or []:
        props = item.get("properties") or {}
        add(props.get("principalId"), source="PIM eligibility", priority=10,
            principal_type=props.get("principalType"))

    graph = snapshot.get("graph", {}) or {}
    objects = {}
    for mapped_id, value in sorted(
        (graph.get("objects", {}) or {}).items(),
        key=lambda item: normalize_principal_id(item[0]),
    ):
        if not isinstance(value, dict):
            continue
        principal_id = normalize_principal_id(mapped_id)
        returned_id = normalize_principal_id(
            value.get("id") or principal_id
        )
        if (
            not principal_id or returned_id != principal_id
            or (value.get("tenantId") and directory_id(value["tenantId"]) != tenant)
        ):
            continue
        objects[principal_id] = value
        add(
            principal_id,
            name=graph_principal_name(value, principal_id),
            source="Microsoft Graph typed principal lookup",
            priority=5,
            principal_type=_graph_object_principal_type(value),
            principal_subtype=value.get(
                "servicePrincipalType"
            ),
        )

    for members in (
        graph.get("group_members", {}) or {}
    ).values():
        for value in members or []:
            if not isinstance(value, dict):
                continue
            add(
                value.get("id"),
                name=(
                    value.get("displayName")
                    or value.get("userPrincipalName")
                ),
                source="Microsoft Graph group membership",
                priority=40,
                principal_type="User",
            )

    subscriptions = {
        str(item["subscriptionId"]).lower() for item in snapshot.get("subscriptions") or []
        if item.get("subscriptionId") and (not item.get("tenantId") or directory_id(item["tenantId"]) == tenant)
    }
    targets = {
        pid for pid, facts in evidence.items() if directory_id(pid)
        and facts["types"] <= {"ServicePrincipal", "ManagedIdentity"}
        and not facts["subtypes"] - {"ManagedIdentity"}
    }
    supplemental = snapshot.get("managed_identity_evidence") or {}
    if not tenant or directory_id(supplemental.get("tenant_id")) != tenant:
        supplemental = {}
    resources = [*(snapshot.get("resources") or []), *(snapshot.get("dependencies") or [])]
    links = managed_identity_links(
        resources, tenant, subscriptions, targets, observed=supplemental.get("links"),
    )
    for pid, rows in links.items():
        link = rows[0]
        add(
            pid, name=_resource_name(link["resource_id"]),
            source=("Azure user-assigned managed identity resource reference"
                    if link["kind"] == "UserAssigned" else "Azure system-assigned managed identity"),
            priority=30, principal_type="ManagedIdentity", principal_subtype="ManagedIdentity",
        )
    groups = {
        str(item.get("id") or "").strip().rstrip("/").lower()
        for item in snapshot.get("management_groups") or [] if isinstance(item, dict)
    }
    ancestors: dict[str, set[str]] = {}
    for item in snapshot.get("subscriptions") or []:
        sid = str(item.get("subscriptionId") or "").lower()
        chain = item.get("managementGroupAncestorsChain")
        if sid in subscriptions and isinstance(chain, list) and chain:
            ancestors[sid] = {
                f"/providers/microsoft.management/managementgroups/{str(ancestor['name']).strip().lower()}"
                for ancestor in chain if isinstance(ancestor, dict) and str(ancestor.get("name") or "").strip()
            }
            groups |= ancestors[sid]
    groups.discard("")
    assignments = (snapshot.get("policy") or {}).get("assignments") or []
    policy_links = policy_identity_links(assignments, tenant, subscriptions, groups, targets, ancestors)
    # Every principal ARM recorded for an exact assignment, resource or user-assigned identity ID, so context is
    # shown only for an ID that holds this one identity. Consumers of a user-assigned identity are recorded
    # separately: they are not that identity's own resource.
    holders: dict[str, set[str]] = {}
    consumers: dict[str, set[str]] = {}

    def hold(resource_id: Any, principal: Any) -> None:
        key = str(resource_id or "").strip().rstrip("/").lower()
        if key and principal:
            holders.setdefault(key, set()).add(principal)

    for item in [*assignments, *resources]:
        if not isinstance(item, dict):
            continue
        rid = item.get("id")
        identity = item.get("identity")
        if isinstance(identity, dict):
            hold(rid, normalize_principal_id(identity.get("principalId")))
            types = {part.strip().lower() for part in str(identity.get("type") or "").split(",") if part.strip()}
            if types and "systemassigned" not in types:
                # ARM records no system-assigned identity here, so no principal is this resource's own identity.
                hold(rid, "no-system-identity")
            assigned = identity.get("userAssignedIdentities")
            for uid, value in (assigned.items() if isinstance(assigned, dict) else ()):
                principal = normalize_principal_id(value.get("principalId")) if isinstance(value, dict) else ""
                hold(uid, principal)
                if principal:
                    consumers.setdefault(str(rid or "").strip().rstrip("/").lower(), set()).add(principal)
        if user_assigned_identity_name(rid) and isinstance(item.get("properties"), dict):
            hold(rid, normalize_principal_id(item["properties"].get("principalId")))
        if item.get("identityConflict"):
            hold(rid, "conflict")
    for pid, rows in (supplemental.get("links") or {}).items():
        for link in rows if isinstance(rows, list) else []:
            if isinstance(link, dict) and link.get("kind") in {"SystemAssigned", "UserAssigned"}:
                hold(link.get("resource_id"), normalize_principal_id(pid))
                for attachment in (link.get("attachments") if link.get("kind") == "UserAssigned" else None) or []:
                    consumers.setdefault(str(attachment).strip().rstrip("/").lower(), set()).add(
                        normalize_principal_id(pid))

    index: dict[str, dict[str, Any]] = {}
    for principal_id, entry in sorted(evidence.items()):
        names = sorted(
            entry["names"],
            key=lambda item: (
                item[0],
                item[1].lower(),
                item[1],
                item[2].lower(),
                item[2],
            ),
        )
        # Different names from equally authoritative evidence are a contradiction: keep the ID, not the first name.
        top = [item for item in names if item[0] == names[0][0]] if names else []
        chosen = top[0] if top and len({item[1].casefold() for item in top}) == 1 else None
        index[principal_id] = {
            "name": chosen[1] if chosen else None,
            "source": chosen[2] if chosen else None,
            "types": sorted(entry["types"]),
            "subtypes": sorted(
                entry["subtypes"],
                key=str.lower,
            ),
        }
        obj = objects.get(principal_id) or {}
        client_id = directory_id(obj.get("appId"))
        home = directory_id(obj.get("appOwnerOrganizationId"))
        owner_evidence = {}
        for kind, record in ((graph.get("owner_lookups") or {}).get(principal_id) or {}).items():
            if not tenant or directory_id(record.get("tenant_id")) != tenant:
                continue
            if kind == "application":
                if not client_id or home != tenant:
                    continue
                expected = client_id
            elif kind == "service_principal" and entry["types"] <= {"ServicePrincipal", "ManagedIdentity"}:
                expected = principal_id
            elif kind == "group" and entry["types"] == {"Group"}:
                expected = principal_id
            else:
                continue
            if directory_id(record.get("subject_id")) == expected:
                owner_evidence[kind] = record
        if entry["types"] & {"ServicePrincipal", "ManagedIdentity"}:
            if home and home != tenant and "ManagedIdentity" not in entry["subtypes"]:
                owner_evidence["application"] = {
                    "state": "OTHER_TENANT", "subject_id": client_id,
                    "tenant_id": home, "owners": [],
                }
            index[principal_id].update({
                "application_client_id": client_id or None,
                "application_home_tenant_id": home or None,
                "managed_identities": links.get(principal_id, []),
                "managed_identity_lookup_state": supplemental.get("state", "NOT_RECORDED"),
                "identity_context": _identity_context(
                    principal_id, obj, links.get(principal_id, []), policy_links.get(principal_id),
                    holders, consumers, subscriptions, groups,
                    managed=principal_id in targets,
                    application=entry["types"] == {"ServicePrincipal"} and entry["subtypes"] == {"Application"},
                ),
            })
        index[principal_id]["owner_lookups"] = owner_evidence
        lookup = (graph.get("object_lookups") or {}).get(principal_id) or {}
        index[principal_id].update({
            "identity_lookup_state": lookup.get("state"),
            "identity_lookup_note": lookup.get("reason"),
            "identity_http_status": lookup.get("http_status"),
        })
    return index


def _resolved_principal_type(
    assignment_types: set[str],
    identity_types: Iterable[str],
) -> tuple[str, list[str]]:
    assignments = {
        canonical_principal_type(value)
        for value in assignment_types
        if canonical_principal_type(value) != "Unknown"
    }
    identities = {
        canonical_principal_type(value)
        for value in identity_types
        if canonical_principal_type(value) != "Unknown"
    }
    values = assignments | identities
    authoritative = assignments or identities
    if authoritative <= {
        "ServicePrincipal",
        "ManagedIdentity",
    } and authoritative:
        return (
            (
                "ServicePrincipal"
                if "ServicePrincipal" in authoritative
                else "ManagedIdentity"
            ),
            sorted(values),
        )
    if len(authoritative) == 1:
        return next(iter(authoritative)), sorted(values)
    if not authoritative:
        return "Unknown", []
    return "Multiple", sorted(values)


def _assignment_activity(snapshot: dict[str, Any]) -> dict[str, list[dict[str, str]]]:
    """Only credit a successful operation when authorization identifies this exact grant."""
    metadata = snapshot.get("metadata") or {}
    window = metadata.get("activity_window") or {}
    end = _parse_datetime(window.get("end") or metadata.get("generated_at"))
    start = _parse_datetime(window.get("start"))
    days = metadata.get("lookback_days")
    if not window and end and isinstance(days, int) and days > 0:
        start = end - timedelta(days=days)
    tenant = directory_id(metadata.get("tenant_id"))
    if not tenant or not start or not end:
        return {}
    grants = {}
    for assignment in snapshot.get("role_assignments") or []:
        key = str(assignment.get("id") or "").lower().rstrip("/")
        props = assignment.get("properties") or {}
        scope = str(props.get("scope") or "").lower().rstrip("/")
        name = directory_id(key.rsplit("/", 1)[-1])
        if name and key == f"{scope}/providers/microsoft.authorization/roleassignments/{name}":
            grants[key] = props
    matches: dict[str, dict[str, dict[str, str]]] = {}
    subscriptions = {
        str(sub.get("subscriptionId")).lower() for sub in snapshot.get("subscriptions") or []
        if not sub.get("tenantId") or directory_id(sub.get("tenantId")) == tenant
    }
    for sid, events in ((snapshot.get("monitor") or {}).get("activity_events") or {}).items():
        if sid.lower() not in subscriptions:
            continue
        for event in events or []:
            auth = event.get("authorization")
            proof = auth.get("evidence") if isinstance(auth, dict) else None
            if not isinstance(proof, dict):
                continue
            key = str(proof.get("roleAssignmentId") or "").lower().rstrip("/")
            scope = str(proof.get("roleAssignmentScope") or "").lower().rstrip("/")
            if directory_id(key) and scope:
                key = f"{scope}/providers/microsoft.authorization/roleassignments/{key}"
            props = grants.get(key)
            if not props or (scope and str(props.get("scope") or "").lower().rstrip("/") != scope):
                continue
            pid = directory_id(proof.get("principalId"))
            role = str(proof.get("roleDefinitionId") or "").lower()
            definition = str(props.get("roleDefinitionId") or "").lower()
            resource = str(event.get("resourceId") or "")
            status = event.get("status")
            operation = event.get("operationName")
            timestamp = _parse_datetime(event.get("eventTimestamp"))
            if (
                not pid or pid != directory_id(props.get("principalId"))
                or (proof.get("tenantId") and directory_id(proof["tenantId"]) != tenant)
                or (role and role != definition and not (directory_id(role) and definition.endswith("/" + role)))
                or not resource.lower().startswith(f"/subscriptions/{sid.lower()}/")
                or not timestamp or not start <= timestamp <= end
                or not isinstance(status, dict) or str(status.get("value")).lower() != "succeeded"
                or not isinstance(operation, dict) or not operation.get("value")
            ):
                continue
            grant_scope = str(props.get("scope") or "").lower()
            if grant_scope.startswith("/subscriptions/") and not _scope_applies(grant_scope, resource):
                continue
            event_id = str(event.get("eventDataId") or "")
            action = str(operation["value"])
            matches.setdefault(key, {})[event_id or f"{timestamp}:{resource}:{action}"] = {
                "operation": action, "resource_id": resource, "timestamp": timestamp.isoformat(),
                "event_id": event_id,
            }
    return {key: sorted(rows.values(), key=lambda event: (event["timestamp"], event["event_id"]))
            for key, rows in matches.items()}


_IDENTITY_FIELDS = (
    "owner_lookups", "identity_lookup_state", "identity_lookup_note", "identity_http_status",
    "application_client_id", "application_home_tenant_id", "managed_identities",
    "managed_identity_lookup_state", "identity_context",
)


def _identity_context(
    principal_id: str, obj: dict[str, Any], links: list[dict[str, Any]], policy: dict[str, Any] | None,
    holders: dict[str, set[str]], consumers: dict[str, set[str]], subscriptions: set[str], groups: set[str],
    *, managed: bool, application: bool,
) -> list[dict[str, Any]]:
    """Verified context shown beside a service principal's own name; never a name source or a decision input.

    ARM-confirmed links come from an exact principal ID on the resource or Azure Policy assignment that holds the
    system-assigned identity, or on the user-assigned identity resource itself (never its consumers). A managed
    identity's Graph alternativeNames resource ID stays Graph-reported unless the same exact ID is ARM-confirmed, and
    is dropped when ARM records that ID holding a different identity or consuming this one. Managed-identity context
    is only for a managed-identity candidate, application context only for an Application service principal.
    """
    rows: list[dict[str, Any]] = []
    if managed:
        for link in links:
            rid = link["resource_id"]
            if holders.get(rid.lower(), {principal_id}) != {principal_id}:
                continue
            if link.get("kind") == "SystemAssigned":
                rows.append({"kind": "RESOURCE", "evidence": "ARM_CONFIRMED", "id": rid,
                             "name": _resource_name(rid), "source": "Azure system-assigned managed identity"})
            elif link.get("kind") == "UserAssigned" and user_assigned_identity_name(rid):
                rows.append({"kind": "USER_ASSIGNED_IDENTITY", "evidence": "ARM_CONFIRMED", "id": rid,
                             "name": user_assigned_identity_name(rid),
                             "source": "Azure user-assigned managed identity resource"})
        if policy and holders.get(policy["assignment_id"].lower(), {principal_id}) == {principal_id}:
            rows.append({"kind": "POLICY_ASSIGNMENT", "evidence": "ARM_CONFIRMED", "id": policy["assignment_id"],
                         "name": policy["display_name"], "scope": policy["scope"],
                         "source": "Azure Policy assignment identity"})
    subtype = str(obj.get("servicePrincipalType") or "").casefold()
    if managed and subtype == "managedidentity":
        confirmed = {row["id"].lower(): row for row in rows}
        for ref in obj.get("armResourceIds") or []:
            ref = arm_resource_reference(ref)
            if not ref or not in_assessed_scope(ref, subscriptions, groups):
                continue
            key = ref.lower()
            if key in confirmed:
                confirmed[key]["graph_reported"] = True
            elif holders.get(key, {principal_id}) == {principal_id} and principal_id not in consumers.get(key, ()):
                kind = ("POLICY_ASSIGNMENT" if policy_assignment_scope(ref)
                        else "USER_ASSIGNED_IDENTITY" if user_assigned_identity_name(ref) else "RESOURCE")
                rows.append({"kind": kind, "evidence": "GRAPH_REPORTED", "id": ref,
                             "name": None if kind == "POLICY_ASSIGNMENT" else _resource_name(ref),
                             "source": "Microsoft Graph alternativeNames"})
                confirmed[key] = rows[-1]
    elif application and subtype == "application":
        app = meaningful_principal_name(obj.get("appDisplayName"), principal_id)
        if app and app.casefold() != str(obj.get("displayName") or "").strip().casefold():
            rows.append({"kind": "APPLICATION", "evidence": "GRAPH_REPORTED", "id": directory_id(obj.get("appId")) or None,
                         "name": app, "source": "Microsoft Graph appDisplayName"})
    return rows


def _build_access_reviews(
    snapshot: dict[str, Any], identity_index: dict[str, dict], names: dict[str, str],
) -> list[dict[str, Any]]:
    definitions = snapshot.get("role_definitions", {}) or {}
    pim = snapshot.get("pim", {}) or {}
    activity = _assignment_activity(snapshot)
    activity_scope = ((snapshot.get("metadata") or {}).get("activity_window") or {}).get("scope")
    object_lookups = {
        normalize_principal_id(principal_id): value
        for principal_id, value in (
            snapshot.get("graph", {}).get(
                "object_lookups",
                {},
            )
            or {}
        ).items()
        if normalize_principal_id(principal_id)
        and isinstance(value, dict)
    }

    grouped: dict[str, dict[str, Any]] = {}
    seen_assignment_ids: set[str] = set()
    for assignment in snapshot.get("role_assignments", []) or []:
        assignment_id = str(assignment.get("id", ""))
        if assignment_id.lower() in seen_assignment_ids:
            continue
        seen_assignment_ids.add(assignment_id.lower())
        properties = assignment.get("properties", {}) or {}
        principal_id = normalize_principal_id(
            properties.get("principalId")
        )
        principal_key = (
            principal_id
            or f"missing:{assignment_id.lower()}"
        )
        assignment_type = canonical_principal_type(
            properties.get("principalType")
        )
        role_definition_id = str(properties.get("roleDefinitionId", "")).lower()
        definition = definitions.get(role_definition_id, {})
        role = _classify_role(definition)
        role_name = role["name"] or role_definition_id.rsplit("/", 1)[-1]
        scope = str(properties.get("scope") or "unknown")
        observed_scopes = sorted(
            {str(item) for item in assignment.get("observedAtScopes", []) or []}
        )
        pim_assessment, _ = _pim_assessment(
            principal_id or "unknown",
            role_definition_id,
            scope,
            pim,
            snapshot,
            assignment_id=assignment_id,
        )
        pim_state = str(pim_assessment["state"])
        impacts = _role_permission_impacts(definition)
        if role["privileged"] is True:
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
        entry = grouped.setdefault(
            principal_key,
            {
                "principal_id": principal_id,
                "_assignment_types": set(),
                "assignments": [],
                "subscription_ids": set(),
                "high_impact_permissions": set(),
            },
        )
        if assignment_type != "Unknown":
            entry["_assignment_types"].add(assignment_type)
        entry["assignments"].append(
            {
                "assignment_id": assignment_id,
                "role_name": role_name,
                "role_definition_id": role_definition_id,
                "scope": scope,
                "assignment_scope_display": describe_scope(scope, names),
                "authorization_events": activity.get(assignment_id.lower().rstrip("/"), []),
                **({"authorization_scope": activity_scope} if activity_scope else {}),
                "observed_at_scopes": observed_scopes,
                "inherited_scope_count": sum(
                    item.lower() != scope.lower() for item in observed_scopes
                ),
                "pim_state": pim_state,
                "active_assignment_observed": True,
                "pim_eligibility_observed": pim_assessment[
                    "eligibility_observed"
                ],
                "pim_active_schedule_observed": pim_assessment[
                    "active_schedule_observed"
                ],
                "pim_duration_state": pim_assessment[
                    "duration_state"
                ],
                "pim_evidence_complete": pim_assessment[
                    "evidence_complete"
                ],
                "pim_policy_indicators": pim_assessment[
                    "policy_indicators"
                ],
                "role_definition_state": (
                    "READABLE"
                    if role["definition_readable"]
                    else "UNREADABLE"
                ),
                "condition": properties.get("condition"),
                "condition_version": properties.get("conditionVersion"),
                "condition_evaluated": False,
                "high_impact_permissions": impacts,
                "permission_potential_not_use": True,
            }
        )
        entry["subscription_ids"].update(subscription_ids)
        entry["high_impact_permissions"].update(impacts)

    result: list[dict[str, Any]] = []
    for entry in grouped.values():
        assignments = entry["assignments"]
        principal_id = normalize_principal_id(
            entry.get("principal_id")
        )
        identity = identity_index.get(principal_id, {})
        resolved_type, type_values = _resolved_principal_type(
            entry.pop("_assignment_types", set()),
            identity.get("types", []),
        )
        subtypes = list(identity.get("subtypes", []))
        principal_subtype = (
            subtypes[0]
            if subtypes
            else (
                "ManagedIdentity"
                if resolved_type == "ManagedIdentity"
                else None
            )
        )
        principal_name = meaningful_principal_name(
            identity.get("name"),
            principal_id,
        )
        lookup = object_lookups.get(principal_id, {})
        lookup_state = str(
            lookup.get("state")
            or (
                "RESOLVED"
                if (
                    principal_name
                    and str(identity.get("source") or "").startswith(
                        "Microsoft Graph"
                    )
                )
                else "NOT_RECORDED"
            )
        )
        lookup_note = (
            str(lookup.get("reason") or "").strip()
            or (
                "No display name was retained; the full object ID "
                "remains the identity label."
                if not principal_name and principal_id
                else None
            )
        )
        entry["principal_id"] = principal_id
        entry["principal_name"] = principal_name
        entry["principal_label"] = (
            principal_name
            or principal_id
            or "Object ID unavailable"
        )
        entry["principal_type"] = resolved_type
        entry["principal_type_values"] = type_values
        entry["principal_type_label"] = principal_type_label(
            resolved_type,
            principal_subtype,
        )
        entry["principal_subtype"] = principal_subtype
        entry["principal_category"] = principal_category(
            resolved_type
        )
        entry["name_resolution"] = (
            "resolved"
            if principal_name
            else (
                "object-id-fallback"
                if principal_id
                else "unavailable"
            )
        )
        entry["name_source"] = identity.get("source")
        entry["identity_source"] = identity.get("source")
        entry.update({key: identity[key] for key in _IDENTITY_FIELDS if key in identity})
        entry["identity_lookup_state"] = lookup_state
        entry["identity_lookup_note"] = lookup_note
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
            and assignment["role_definition_state"] == "READABLE"
            and not assignment["condition"]
            and assignment["high_impact_permissions"]
            for assignment in assignments
        )
        unknown = any(
            assignment["pim_state"] == "active-duration-unknown"
            or assignment["role_definition_state"] == "UNREADABLE"
            or bool(assignment["condition"])
            for assignment in assignments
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
            assignment["pim_eligibility_observed"]
            for assignment in assignments
        )
        entry["active_assignment_count"] = sum(
            assignment["active_assignment_observed"]
            for assignment in assignments
        )
        entry["narrowing_suggestion"] = (
            "Confirm business need and test before narrowing a grant; prefer the smallest resource/project scope, "
            "eligible PIM for human privilege, managed identity for workloads, conditions where "
            "supported, and separate management from AI data-plane roles."
        )
        entry["actual_permission_use_verified"] = False
        result.append(entry)
    return sorted(
        result,
        key=lambda item: (
            {"FAIL": 0, "UNKNOWN": 1, "REVIEW": 2}.get(item["status"], 9),
            {
                "human": 0,
                "group": 1,
                "workload": 2,
                "device": 3,
                "unknown": 4,
            }.get(item["principal_category"], 9),
            str(item.get("principal_label") or "").lower(),
        ),
    )


def _principal_presentation_index(
    identities: dict[str, dict],
    access_reviews: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    presentations: dict[str, dict[str, Any]] = {}
    for principal_id, identity in identities.items():
        resolved_type, _ = _resolved_principal_type(
            set(),
            identity.get("types", []),
        )
        subtypes = list(identity.get("subtypes", []))
        subtype = subtypes[0] if subtypes else None
        name = meaningful_principal_name(
            identity.get("name"),
            principal_id,
        )
        presentations[principal_id] = {
            "principal_id": principal_id,
            "principal_name": name,
            "principal_label": name or principal_id,
            "principal_type": resolved_type,
            "principal_type_label": principal_type_label(
                resolved_type,
                subtype,
            ),
            "principal_subtype": subtype,
            "principal_category": principal_category(
                resolved_type
            ),
            "name_resolution": (
                "resolved"
                if name
                else "object-id-fallback"
            ),
            "identity_source": identity.get("source"),
            **{key: identity[key] for key in _IDENTITY_FIELDS if key in identity},
        }
    for item in access_reviews:
        principal_id = normalize_principal_id(
            item.get("principal_id")
        )
        if not principal_id:
            continue
        presentations[principal_id] = {
            key: item.get(key)
            for key in (
                "principal_id",
                "principal_name",
                "principal_label",
                "principal_type",
                "principal_type_label",
                "principal_subtype",
                "principal_category",
                "name_resolution",
                "identity_source",
                "identity_lookup_state",
                "identity_lookup_note",
                "identity_http_status",
            )
        }
    return presentations


def _attach_principal_presentations(
    findings: list[Finding],
    presentations: dict[str, dict[str, Any]],
) -> None:
    def enrich(value: Any) -> None:
        if isinstance(value, list):
            for item in value:
                enrich(item)
            return
        if not isinstance(value, dict):
            return
        principal_id = normalize_principal_id(
            value.get("principal_id")
            or value.get("user_id")
        )
        presentation = presentations.get(principal_id)
        if presentation:
            for key, item in presentation.items():
                if item is not None:
                    value.setdefault(key, item)
        for item in value.values():
            enrich(item)

    for finding in findings:
        for evidence in finding.evidence:
            enrich(evidence.data)
        if finding.control != "RBAC and PIM":
            continue
        primary = _finding_primary_data(finding)
        principal_id = normalize_principal_id(
            primary.get("principal_id")
        )
        if not principal_id:
            continue
        label = str(
            primary.get("principal_label") or principal_id
        )
        type_label = str(
            primary.get("principal_type_label")
            or primary.get("principal_type")
            or "Principal"
        )
        role_name = finding.title.split(":", 1)[0].strip()
        if primary.get("active_assignment_observed") is False:
            continue
        if "role-definition" in finding.tags:
            finding.title = "Role privilege classification is unavailable"
            continue
        for index, evidence in enumerate(finding.evidence):
            if evidence.kind == EvidenceKind.OBSERVED:
                finding.evidence[index] = Evidence(
                    kind=evidence.kind,
                    summary=(
                        f"{role_name} is assigned to {type_label} {label}."
                    ),
                    source=evidence.source,
                    collected_at=evidence.collected_at,
                    data=evidence.data,
                )
                break


def _risky_user_classification(
    user: dict[str, Any],
) -> tuple[str, str]:
    risk_state = str(user.get("riskState") or "").strip().lower()
    risk_level = str(user.get("riskLevel") or "").strip().lower()
    if risk_state in {"atrisk", "confirmedcompromised"}:
        return "ACTIVE", f"riskState={risk_state}"
    if risk_state in {
        "confirmedsafe",
        "remediated",
        "dismissed",
        "none",
    }:
        if risk_level in {"medium", "high"}:
            return (
                "AMBIGUOUS",
                (
                    f"riskState={risk_state} conflicts with "
                    f"riskLevel={risk_level}"
                ),
            )
        if risk_level in {"hidden", "unknownfuturevalue"}:
            return (
                "AMBIGUOUS",
                (
                    f"riskState={risk_state} has unreadable or future "
                    f"riskLevel={risk_level}"
                ),
            )
        return "SAFE", f"riskState={risk_state}"
    return (
        "AMBIGUOUS",
        (
            "riskState is missing, unrecognized, or a future value"
            + (
                f"; riskLevel={risk_level}"
                if risk_level
                else ""
            )
        ),
    )


def _evaluate_identity(
    snapshot: dict[str, Any],
    principal_presentations: dict[str, dict[str, Any]],
) -> list[Finding]:
    findings: list[Finding] = []
    graph = snapshot.get("graph", {}) or {}
    risky_users = graph.get("risky_users")
    risky_users_partial = _has_gap(snapshot, "Graph Risky Users")
    risky_user_gaps = [
        gap
        for gap in snapshot.get("coverage_gaps", []) or []
        if (
            "graph risky users"
            in str(gap.get("component") or "").lower()
            or str(gap.get("component") or "").lower()
            == "microsoft graph"
        )
    ]
    privileged_user_ids = _privileged_user_ids(snapshot)

    if risky_users is None:
        risky_user_codes = {
            str(gap.get("error_code") or "").upper()
            for gap in risky_user_gaps
        }
        if "GRAPH_SKIPPED" in risky_user_codes:
            risk_recommendation = (
                "Microsoft Graph was intentionally skipped. If risky-user "
                "evidence is required, rerun without --skip-graph in the "
                "same intended tenant; no access change is implied."
            )
        else:
            risk_recommendation = (
                "Open the Graph Risky Users item under Missing permissions: "
                "it names a permission only when Microsoft Graph's error "
                "establishes one. A supported role and Microsoft Entra ID P2 "
                "are prerequisites this error alone doesn't show missing; "
                "don't inspect tokens or request an administrator role for "
                "this. Rerun in the same tenant after any approved change."
            )
        findings.append(
            Finding(
                finding_id="identity-risk-unavailable",
                control="Compromised identities",
                title="Risky-user evidence is unavailable",
                status=ControlStatus.UNKNOWN,
                severity=Severity.CRITICAL,
                scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                recommendation=risk_recommendation,
                evidence=[
                    _obs(
                        snapshot,
                        "The riskyUsers collector did not return a readable result.",
                        "Microsoft Graph collection state",
                        {
                            "gap_count": len(risky_user_gaps),
                            "error_codes": sorted(
                                risky_user_codes
                            ),
                            "http_statuses": sorted(
                                {
                                    gap.get("http_status")
                                    for gap in risky_user_gaps
                                    if gap.get("http_status")
                                    is not None
                                }
                            ),
                        },
                    )
                ],
                references=[REFERENCES[5]["url"]],
                tags=["identity", "risk", "coverage"],
            )
        )
    else:
        normalized_risky_users = [
            (
                user
                if isinstance(user, dict)
                else {
                    "_aixsec_malformed_row_index": index,
                }
            )
            for index, user in enumerate(risky_users)
        ]
        classified = [
            (
                user,
                *_risky_user_classification(user),
            )
            for user in normalized_risky_users
        ]
        active_risk = [
            (user, reason)
            for user, state, reason in classified
            if state == "ACTIVE"
        ]
        ambiguous_risk = [
            (user, reason)
            for user, state, reason in classified
            if state == "AMBIGUOUS"
        ]
        safe_count = sum(
            state == "SAFE"
            for _, state, _ in classified
        )
        if risky_users_partial:
            findings.append(
                Finding(
                    finding_id="identity-risk-partial",
                    control="Compromised identities",
                    title="Risky-user collection is partial",
                    status=ControlStatus.UNKNOWN,
                    severity=Severity.HIGH,
                    scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                    recommendation=(
                        "Resolve the named riskyUsers pagination or access "
                        "gap and rerun. Retained active-risk rows remain "
                        "valid, but missing pages cannot be counted as safe."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "Readable riskyUsers rows were retained, but the collection did not complete.",
                            "Microsoft Graph riskyUsers",
                            {
                                "readable_user_count": len(
                                    risky_users
                                ),
                                "confirmed_active_count": len(
                                    active_risk
                                ),
                                "ambiguous_count": len(
                                    ambiguous_risk
                                ),
                                "known_safe_count": safe_count,
                            },
                        )
                    ],
                    references=[REFERENCES[5]["url"]],
                    tags=["identity", "risk", "coverage"],
                )
            )
        if ambiguous_risk:
            ambiguous_rows = []
            for user, reason in ambiguous_risk:
                user_id = (
                    normalize_principal_id(user.get("id"))
                    or "unknown"
                )
                presentation = principal_presentations.get(
                    user_id,
                    {},
                )
                name = meaningful_principal_name(
                    user.get("userDisplayName")
                    or user.get("userPrincipalName"),
                    user_id,
                )
                ambiguous_rows.append(
                    {
                        "user_id": user_id,
                        "principal_id": user_id,
                        "principal_name": (
                            name
                            or presentation.get(
                                "principal_name"
                            )
                        ),
                        "principal_label": (
                            name
                            or presentation.get(
                                "principal_label"
                            )
                            or user_id
                        ),
                        "principal_type": "User",
                        "principal_type_label": "User",
                        "risk_level": user.get("riskLevel"),
                        "risk_state": user.get("riskState"),
                        "malformed_row_index": user.get(
                            "_aixsec_malformed_row_index"
                        ),
                        "classification_reason": reason,
                    }
                )
            findings.append(
                Finding(
                    finding_id="identity-risk-ambiguous",
                    control="Compromised identities",
                    title=(
                        f"{len(ambiguous_rows)} risky-user "
                        f"{'row requires' if len(ambiguous_rows) == 1 else 'rows require'} review"
                    ),
                    status=ControlStatus.UNKNOWN,
                    severity=Severity.HIGH,
                    scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                    recommendation=(
                        "Review the named riskyUsers rows in Microsoft "
                        "Entra. Missing, future, or conflicting risk state "
                        "is not an active compromise signal and cannot "
                        "support a clean-tenant conclusion."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "Microsoft Graph returned risky-user rows whose state was missing, future, or inconsistent with the risk level.",
                            "Microsoft Graph riskyUsers",
                            {
                                "ambiguous_users": ambiguous_rows,
                            },
                        )
                    ],
                    references=[REFERENCES[5]["url"]],
                    tags=["identity", "risk", "coverage"],
                )
            )
        if (
            not active_risk
            and not ambiguous_risk
            and not risky_users_partial
        ):
            findings.append(
                Finding(
                    finding_id="identity-risk-none-observed",
                    control="Compromised identities",
                    title="No confirmed active risky user was observed in the complete readable Graph result",
                    status=ControlStatus.PASS,
                    severity=Severity.INFO,
                    scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                    recommendation=(
                        "Retain the complete readable result and continue "
                        "monitoring. Safe/dismissed/remediated states are "
                        "not active compromise signals."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "The complete readable riskyUsers collection contained no atRisk or confirmedCompromised row and no ambiguous state.",
                            "Microsoft Graph riskyUsers",
                            {
                                "readable_user_count": len(
                                    risky_users
                                ),
                                "known_safe_count": safe_count,
                            },
                        )
                    ],
                    references=[REFERENCES[5]["url"]],
                    tags=["identity", "risk"],
                )
            )
        for user, classification_reason in active_risk:
            user_id = (
                normalize_principal_id(user.get("id"))
                or "unknown"
            )
            privileged = user_id in privileged_user_ids
            presentation = principal_presentations.get(
                user_id,
                {},
            )
            name = meaningful_principal_name(
                user.get("userDisplayName")
                or user.get("userPrincipalName"),
                user_id,
            )
            principal_label = (
                name
                or presentation.get("principal_label")
                or user_id
            )
            findings.append(
                Finding(
                    finding_id=_id("risky-user", user_id),
                    control="Compromised identities",
                    title=(
                        f"Privileged identity is risky: {principal_label}"
                        if privileged
                        else (
                            "Identity is reported as risky: "
                            f"{principal_label}"
                        )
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
                                **{
                                    name: user[field] for field, name in (
                                        ("riskLastUpdatedDateTime", "risk_last_updated"),
                                        ("isProcessing", "risk_processing"),
                                    ) if field in user
                                },
                                "classification_reason": (
                                    classification_reason
                                ),
                                "principal_id": user_id,
                                "principal_name": (
                                    name
                                    or presentation.get(
                                        "principal_name"
                                    )
                                ),
                                "principal_label": principal_label,
                                "principal_type": "User",
                                "principal_type_label": "User",
                                "privileged_or_resolved_group_member": (
                                    privileged
                                ),
                            },
                        )
                    ],
                    references=[REFERENCES[5]["url"]],
                    tags=["identity", "risk", "incident-response"],
                )
            )

    policies = graph.get("conditional_access")
    policies_partial = _has_exact_gap(
        snapshot,
        "Graph Conditional Access",
    )
    registration_items = graph.get("registrations")
    registrations = {
        str(item.get("id")).lower(): item
        for item in registration_items or []
        if isinstance(item, dict) and item.get("id")
    }
    registration_report = graph.get("registration_report")
    sign_in_items = graph.get("sign_ins")
    sign_ins_readable = isinstance(sign_in_items, list)
    graph_session_partial = _has_gap(
        snapshot,
        "Microsoft Graph Session",
    )
    sign_ins_by_user: dict[str, list[dict[str, Any]]] = {}
    for sign_in in sign_in_items or []:
        user_id = normalize_principal_id(
            sign_in.get("userId")
        )
        if user_id:
            sign_ins_by_user.setdefault(user_id, []).append(
                sign_in
            )
    objects = {
        normalize_principal_id(principal_id): value
        for principal_id, value in (
            graph.get("objects", {}) or {}
        ).items()
        if normalize_principal_id(principal_id)
        and isinstance(value, dict)
    }
    for principal_id in sorted(privileged_user_ids):
        presentation = principal_presentations.get(
            principal_id,
            {},
        )
        display = (
            presentation.get("principal_label")
            or graph_principal_name(
                objects.get(principal_id, {}),
                principal_id,
            )
            or principal_id
        )
        principal_sign_ins_partial = _has_gap(
            snapshot,
            "Graph Privileged Sign-ins",
            principal_id,
        ) or graph_session_partial
        registration = registrations.get(principal_id.lower())
        registration_evidence_valid = bool(
            registration is not None
            and (
                registration.get("evidenceValid") is True
                or (
                    "evidenceValid" not in registration
                    and isinstance(
                        registration.get("isMfaRegistered"),
                        bool,
                    )
                    and isinstance(
                        registration.get("isMfaCapable"),
                        bool,
                    )
                    and isinstance(
                        registration.get("methodsRegistered"),
                        list,
                    )
                )
            )
        )
        if registration is not None and not registration_evidence_valid:
            registration_state = "INVALID_TARGET_RECORD"
        elif registration is not None:
            registration_state = "OBSERVED_VALID"
        elif registration_items is None:
            registration_state = "COLLECTION_UNREADABLE_OR_SKIPPED"
        elif isinstance(registration_report, dict):
            report_state = str(
                registration_report.get("state") or "UNKNOWN"
            ).upper()
            registration_state = (
                "NOT_RETURNED_BY_COMPLETE_REPORT"
                if report_state == "COMPLETE"
                else f"{report_state}_REPORT_UNRETURNED"
            )
        else:
            registration_state = "UNRETURNED_COLLECTION_STATE_UNKNOWN"
        if policies is None:
            status = ControlStatus.UNKNOWN
            matched: list[dict[str, Any]] = []
            targeting_results: list[dict[str, Any]] = []
            required_mfa_ids: list[Any] = []
            optional_mfa_ids: list[Any] = []
            unresolved_policy_ids: list[Any] = []
        else:
            targeting_results = [
                {
                    "policy": item,
                    "targeting": _policy_targeting(
                        item,
                        principal_id,
                        snapshot,
                    ),
                    "mfa": _policy_mfa_requirement(item),
                }
                for item in policies
            ]
            matched = [
                item["policy"]
                for item in targeting_results
                if item["targeting"]["matched"]
            ]
            required_mfa_ids = [
                item["policy"].get("id")
                for item in targeting_results
                if item["targeting"]["matched"]
                and not item["targeting"]["unresolved"]
                and item["mfa"]["state"] == "REQUIRED"
            ]
            optional_mfa_ids = [
                item["policy"].get("id")
                for item in targeting_results
                if item["targeting"]["matched"]
                and not item["targeting"]["unresolved"]
                and item["mfa"]["state"] == "OPTIONAL"
            ]
            unresolved_policy_ids = [
                item["policy"].get("id")
                for item in targeting_results
                if item["targeting"]["unresolved"]
                or (
                    item["targeting"]["matched"]
                    and item["mfa"]["state"] == "UNKNOWN"
                )
            ]
            status = (
                ControlStatus.REVIEW
                if required_mfa_ids
                else ControlStatus.UNKNOWN
                if policies_partial or unresolved_policy_ids
                else ControlStatus.FAIL
            )
        if policies is None:
            ca_recommendation = (
                "Complete the Conditional Access policy read in the intended "
                "tenant before proposing a change to targeting or exclusions."
            )
        elif status == ControlStatus.UNKNOWN:
            ca_recommendation = (
                "Resolve the named partial policy, group-membership, or "
                "targeting evidence and rerun before changing Conditional "
                "Access. Preserve the observed policy evidence while the "
                "unresolved dependency remains UNKNOWN."
            )
        elif status == ControlStatus.FAIL:
            ca_recommendation = (
                "Review exclusions and target resources, then require "
                "phishing-resistant MFA or an appropriate authentication "
                "strength for this privileged user through the approved "
                "Conditional Access change process."
            )
        else:
            ca_recommendation = (
                "Review exclusions, target resources, authentication "
                "strength, device and risk conditions, and permitted "
                "sign-in results. Policy presence is not proof of universal "
                "MFA enforcement."
            )
        evidence = [
            _obs(
                snapshot,
                (
                    "Only part of the Conditional Access policy list was read."
                    if policies is not None and policies_partial
                    else "Conditional Access policies readable for the identity."
                    if policies is not None
                    else "Conditional Access policies were not readable."
                ),
                "Microsoft Graph Conditional Access",
                {
                    "principal_id": principal_id,
                    "policy_read_state": "UNAVAILABLE" if policies is None else "PARTIAL" if policies_partial else "READABLE",
                    "matching_enabled_policy_ids": [item.get("id") for item in matched] if policies is not None else None,
                    "matching_mfa_policy_ids": required_mfa_ids if policies is not None else None,
                    "matching_required_mfa_policy_ids": required_mfa_ids if policies is not None else None,
                    "matching_optional_mfa_policy_ids": optional_mfa_ids if policies is not None else None,
                    "unresolved_policy_ids": unresolved_policy_ids if policies is not None else None,
                    "policy_targeting": [
                        {
                            "policy_id": item["policy"].get("id"),
                            **item["targeting"],
                            "mfa_requirement": item["mfa"],
                            **_risk_response_conditions(item["policy"]),
                        }
                        for item in targeting_results
                    ] if policies is not None else None,
                },
            )
        ]
        if registration_state == "OBSERVED_VALID":
            evidence.append(
                _obs(
                    snapshot,
                    "Authentication-method registration was observed; registration is not enforcement.",
                    "Microsoft Graph authenticationMethods userRegistrationDetails",
                    {
                        "is_mfa_registered": registration.get("isMfaRegistered"),
                        "is_mfa_capable": registration.get("isMfaCapable"),
                        "methods_registered": registration.get("methodsRegistered"),
                        "registration_evidence_state": registration_state,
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
                    + (
                        " Privileged sign-in evidence was unavailable or partial and is not counted as zero."
                        if not sign_ins_readable
                        or principal_sign_ins_partial
                        else ""
                    )
                ),
                "AIxSec Conditional Access analysis",
                {
                    "sign_in_count": (
                        len(sign_ins_by_user.get(principal_id, []))
                        if sign_ins_readable
                        and not principal_sign_ins_partial
                        else None
                    ),
                    "sign_in_evidence_state": (
                        "UNAVAILABLE"
                        if not sign_ins_readable
                        else "PARTIAL"
                        if principal_sign_ins_partial
                        else "READABLE"
                    ),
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
                recommendation=ca_recommendation,
                evidence=evidence,
                references=[REFERENCES[3]["url"], REFERENCES[4]["url"]],
                tags=["identity", "conditional-access", "mfa"],
            )
        )
        if registration_state != "OBSERVED_VALID":
            findings.append(
                Finding(
                    finding_id=_id(
                        "authentication-registration",
                        principal_id,
                    ),
                    control="MFA and Conditional Access",
                    title=(
                        "Authentication registration evidence is unknown "
                        f"for {display}"
                    ),
                    status=ControlStatus.UNKNOWN,
                    severity=Severity.MEDIUM,
                    scope=(
                        f"/tenants/"
                        f"{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}"
                    ),
                    recommendation=(
                        "Rerun the tenant registration report in the current "
                        "Azure CLI tenant. A Graph UnknownError or an unreturned "
                        "user does not prove missing privilege or missing MFA "
                        "registration. Verify the report endpoint, licensing, "
                        "access policy, and user state independently."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            (
                                "No valid authentication registration record "
                                "was retained for this targeted privileged identity."
                            ),
                            (
                                "Microsoft Graph authenticationMethods "
                                "userRegistrationDetails collection state"
                            ),
                            {
                                "principal_id": principal_id,
                                "registration_evidence_state": (
                                    registration_state
                                ),
                                "report_state": (
                                    registration_report.get("state")
                                    if isinstance(
                                        registration_report,
                                        dict,
                                    )
                                    else None
                                ),
                                "report_complete": (
                                    registration_report.get("complete")
                                    if isinstance(
                                        registration_report,
                                        dict,
                                    )
                                    else None
                                ),
                                "explicit_false_observed": False,
                            },
                        )
                    ],
                    references=[
                        (
                            "https://learn.microsoft.com/graph/api/"
                            "authenticationmethodsroot-list-userregistrationdetails"
                            "?view=graph-rest-1.0"
                        ),
                        (
                            "https://learn.microsoft.com/graph/api/resources/"
                            "userregistrationdetails?view=graph-rest-1.0"
                        ),
                    ],
                    tags=[
                        "identity",
                        "authentication-registration",
                        "coverage",
                    ],
                )
            )
    return findings


def _assessment_id(
    kind: str,
    scope: str,
    *,
    entity_id: str | None = None,
    condition: str | None = None,
    entity: dict[str, Any] | None = None,
) -> str:
    canonical_scope = (
        _normalized_resource_id(scope)
        or scope.strip().rstrip("/").lower()
        or "unknown-scope"
    )
    canonical_entity = (
        _normalized_resource_id(entity_id)
        if entity_id
        else None
    )
    if not canonical_entity:
        canonical_entity = condition
    if not canonical_entity:
        canonical_entity = hashlib.sha256(
            json.dumps(
                entity or {},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()
    return _id(
        "assessment",
        kind,
        canonical_scope,
        canonical_entity,
    )


def _build_budget_assessments(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    cost = snapshot.get("cost", {}) or {}
    budgets_by_subscription = cost.get("budgets", {}) or {}
    actions_by_subscription = cost.get("scheduled_actions", {}) or {}
    alerts_by_subscription = cost.get("alerts", {}) or {}
    action_groups_by_subscription = (
        snapshot.get("monitor", {}).get("action_groups", {}) or {}
    )
    group_reads = {
        _normalized_resource_id(item.get("scope")): item.get("complete")
        for item in snapshot.get("sources", []) or []
        if item.get("component") == "Monitor Action Groups"
    }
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
        cost_alerts_partial = _has_gap(
            snapshot,
            "Cost Management Alerts",
            scope,
        )
        anomaly_event_state = (
            "not-assessed-by-cost-management-alerts"
        )
        action_group_index = {
            _normalized_resource_id(item.get("id")): item for item in action_groups or []
        }
        if budgets is None:
            result.append(
                {
                    "assessment_id": _assessment_id(
                        "budget-coverage",
                        scope,
                        condition="unreadable",
                    ),
                    "kind": "budget-coverage",
                    "subscription_id": subscription_id,
                    "scope": scope,
                    "name": "Budget evidence unavailable",
                    "status": ControlStatus.UNKNOWN.value,
                    "severity": Severity.HIGH.value,
                    "reasons": ["Budget API was unreadable."],
                    "expected_state": "Readable budget configuration for the selected scope.",
                    "action": "Resolve the unreadable budget evidence through the existing approved access path; do not change grants or configuration solely from UNKNOWN.",
                    "verify": "Rerun until the exact scoped budget list is readable and appears complete in the source manifest.",
                }
            )
        elif not budgets:
            budget_partial = _has_gap(snapshot, "Cost Budgets", scope)
            status = (
                ControlStatus.UNKNOWN
                if budget_partial
                else ControlStatus.FAIL
            )
            result.append(
                {
                    "assessment_id": _assessment_id(
                        "budget-coverage",
                        scope,
                        condition=(
                            "partial-empty"
                            if budget_partial
                            else "complete-empty"
                        ),
                    ),
                    "kind": "budget-coverage",
                    "subscription_id": subscription_id,
                    "scope": scope,
                    "name": "No budget observed",
                    "status": status.value,
                    "severity": Severity.HIGH.value,
                    "reasons": [
                        (
                            "Budget pagination was incomplete; no retained row cannot prove absence."
                            if budget_partial
                            else "The complete readable subscription budget collection was empty."
                        )
                    ],
                    "expected_state": "At least one current budget with owned actual and forecast notifications.",
                    "action": (
                        "Resolve the incomplete budget read before creating or changing configuration."
                        if status == ControlStatus.UNKNOWN
                        else "Create an organization-approved budget and notification thresholds."
                    ),
                    "verify": (
                        "Rerun until the complete budget list is readable for this exact subscription."
                        if status == ControlStatus.UNKNOWN
                        else "Rerun and confirm the new budget and notification rows are readable."
                    ),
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
                    contact_emails = _valid_notification_values(
                        notification.get("contactEmails")
                    )
                    contact_roles = _valid_notification_values(
                        notification.get("contactRoles")
                    )
                    contact_groups = _valid_notification_values(
                        notification.get("contactGroups")
                    )
                    group_details = []
                    for group_id in contact_groups:
                        group = action_group_index.get(_normalized_resource_id(group_id))
                        if group is None:
                            group_details.append(
                                {
                                    "id": group_id,
                                    "readable": (
                                        action_groups is not None
                                        and not action_groups_partial
                                        and (not group_reads or group_reads.get(
                                            _normalized_resource_id(group_id), group_reads.get(scope.lower(), False)
                                        ))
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

                def notification_state(
                    *threshold_names: str,
                ) -> tuple[str, list[str]]:
                    matching = [
                        item
                        for item in notifications
                        if str(
                            item.get("threshold_type") or ""
                        ).lower()
                        in threshold_names
                    ]
                    names = [
                        str(
                            item.get("name")
                            or "unnamed notification"
                        )
                        for item in matching
                    ]
                    if not matching:
                        return "absent", names
                    enabled_count = sum(
                        item.get("enabled") is True
                        for item in matching
                    )
                    if enabled_count == len(matching):
                        return "enabled", names
                    if enabled_count == 0:
                        return "disabled", names
                    return "mixed", names

                (
                    actual_notification_state,
                    actual_notification_names,
                ) = notification_state("actual")
                (
                    forecast_notification_state,
                    forecast_notification_names,
                ) = notification_state(
                    "forecast",
                    "forecasted",
                )
                budget_scope = str(
                    properties.get("scope")
                    or _budget_scope(budget_id)
                    or scope
                )
                matching_alerts, ambiguous_alerts = (
                    _matching_cost_alerts(
                        cost_alerts,
                        budget_name=name,
                        budget_scope=budget_scope,
                    )
                )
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
                if cost_alerts is None or (
                    cost_alerts_partial and not matching_alerts
                ):
                    fired_state = "unknown"
                    reasons.append(
                        "Cost alert history/status is unreadable or incomplete."
                    )
                elif ambiguous_alerts and not matching_alerts:
                    fired_state = "unknown"
                    reasons.append(
                        "Cost alert rows were readable but could not be attributed exactly by type, scope, and budget name."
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
                action_parts = []
                if time_state != "active":
                    action_parts.append(
                        "Set a current budget period."
                    )
                if actual_notification_state == "absent":
                    action_parts.append(
                        "Add an enabled actual-cost notification with an "
                        "approved recipient."
                    )
                elif actual_notification_state in {
                    "disabled",
                    "mixed",
                }:
                    action_parts.append(
                        "Enable the configured actual-cost notification"
                        + (
                            "s"
                            if len(actual_notification_names)
                            != 1
                            else ""
                        )
                        + " and add an approved recipient where missing."
                    )
                if forecast_notification_state == "absent":
                    action_parts.append(
                        "Add an enabled forecast notification with an "
                        "approved recipient."
                    )
                elif forecast_notification_state in {
                    "disabled",
                    "mixed",
                }:
                    action_parts.append(
                        "Enable the configured forecast notification"
                        + (
                            "s"
                            if len(forecast_notification_names)
                            != 1
                            else ""
                        )
                        + " and add an approved recipient where missing."
                    )
                if any(
                    reason.startswith(
                        "Referenced action group"
                    )
                    for reason in reasons
                ):
                    action_parts.append(
                        "Repair only the referenced action-group receiver "
                        "path reported in the evidence."
                    )
                if filters:
                    action_parts.append(
                        "Confirm that the filtered scope matches the approved "
                        "cost-control design."
                    )
                action = (
                    "Retain the current budget configuration and validate a "
                    "known-safe notification outside AIxSec."
                    if status == ControlStatus.PASS
                    else (
                        " ".join(action_parts)
                        or "Review the retained budget reasons with the "
                        "scoped FinOps owner and correct only the confirmed "
                        "gap."
                    )
                )
                result.append(
                    {
                        "assessment_id": _assessment_id(
                            "budget",
                            budget_scope,
                            entity_id=budget_id or None,
                            entity=budget,
                        ),
                        "kind": "budget",
                        "budget_id": budget_id,
                        "subscription_id": subscription_id,
                        "scope": budget_scope,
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
                        "actual_notification_state": (
                            actual_notification_state
                        ),
                        "forecast_notification_state": (
                            forecast_notification_state
                        ),
                        "actual_notification_names": (
                            actual_notification_names
                        ),
                        "forecast_notification_names": (
                            forecast_notification_names
                        ),
                        "configured": True,
                        "threshold_crossed_or_fired": bool(matching_alerts),
                        "fired_evidence_state": fired_state,
                        "matching_alerts": [
                            _cost_alert_summary(item) for item in matching_alerts
                        ],
                        "ambiguous_alerts": [
                            _cost_alert_summary(item)
                            for item in ambiguous_alerts
                        ],
                        "delivery_verified": False,
                        "hard_spending_cap": False,
                        "reasons": reasons,
                        "expected_state": (
                            "Current, appropriately scoped budget with enabled actual and forecast "
                            "notifications, owned recipients, and readable alert evidence."
                        ),
                        "action": (
                            "Make no configuration change from this PASS; retain the cited evidence, owner, and review date."
                            if status == ControlStatus.PASS
                            else action
                        ),
                        "verify": (
                            "Rerun AIxSec, confirm current spend/currency and both threshold types, "
                            "then validate a known-safe notification test outside AIxSec."
                        ),
                    }
                )

        if not budgets and (cost_alerts is not None or cost_alerts_partial):
            # Cost alerts are independent evidence. Without a budget, retain
            # observed alert metadata without asserting a match or an anomaly.
            coverage = result[-1]
            coverage["cost_alerts_complete"] = cost_alerts is not None and not cost_alerts_partial
            coverage["subscription_alerts"] = (
                [_cost_alert_summary(row) for row in cost_alerts] if cost_alerts is not None else None
            )
            if cost_alerts:
                coverage["reasons"].append(
                    f"{len(cost_alerts)} subscription cost alert(s) retained independently; no budget match established."
                )

        cloud_name = str(
            snapshot.get("metadata", {}).get(
                "cloud"
            )
            or ""
        )
        if cloud_name.lower() != "azurecloud":
            result.append(
                {
                    "assessment_id": _assessment_id(
                        "cost-anomaly",
                        scope,
                        condition="cloud-not-supported",
                    ),
                    "kind": "cost-anomaly",
                    "subscription_id": subscription_id,
                    "scope": scope,
                    "name": (
                        "Cost anomaly notification not assessed in this cloud"
                    ),
                    "status": ControlStatus.NOT_APPLICABLE.value,
                    "severity": Severity.INFO.value,
                    "anomaly_event_state": (
                        "not-assessed-by-cost-management-alerts"
                    ),
                    "anomaly_event_count": None,
                    "reasons": [
                        (
                            "The documented Cost Management anomaly "
                            "notification workflow applies to public Azure; "
                            f"this scan used {cloud_name or 'an unreported cloud'}."
                        )
                    ],
                    "expected_state": (
                        "Use the cloud-specific cost monitoring and anomaly "
                        "response process."
                    ),
                    "action": (
                        "Document the cloud-specific cost anomaly monitoring "
                        "process; do not create a public-Azure scheduled action "
                        "from this result."
                    ),
                    "verify": (
                        "Confirm the approved cost anomaly process for this "
                        "cloud."
                    ),
                }
            )
            continue

        scheduled_actions = actions_by_subscription.get(subscription_id)
        actions_partial = _has_gap(
            snapshot,
            "Cost Anomaly Scheduled Actions",
            scope,
        )
        if scheduled_actions is None:
            result.append(
                {
                    "assessment_id": _assessment_id(
                        "cost-anomaly",
                        scope,
                        condition="unreadable",
                    ),
                    "kind": "cost-anomaly",
                    "anomaly_event_state": (
                        anomaly_event_state
                    ),
                    "anomaly_event_count": None,
                    "scheduled_action_inventory_complete": False,
                    "scheduled_action_inventory_scope": scope,
                    "scheduled_action_item_count": None,
                    "subscription_id": subscription_id,
                    "scope": scope,
                    "name": "Cost anomaly configuration unavailable",
                    "status": ControlStatus.UNKNOWN.value,
                    "severity": Severity.MEDIUM.value,
                    "reasons": ["Scheduled action API was unreadable."],
                    "expected_state": "Readable enabled daily InsightAlert with owned recipients.",
                    "action": "Resolve the unreadable scheduled-action evidence through the existing approved access path; do not change grants or configuration solely from UNKNOWN.",
                    "verify": "Rerun until the exact scoped scheduled-action list is readable and complete in the source manifest.",
                }
            )
        elif not scheduled_actions:
            result.append(
                {
                    "assessment_id": _assessment_id(
                        "cost-anomaly",
                        scope,
                        condition=(
                            "partial-empty"
                            if actions_partial
                            else "complete-empty"
                        ),
                    ),
                    "kind": "cost-anomaly",
                    "anomaly_event_state": (
                        anomaly_event_state
                    ),
                    "anomaly_event_count": None,
                    "scheduled_action_inventory_complete": (
                        not actions_partial
                    ),
                    "scheduled_action_inventory_scope": scope,
                    "scheduled_action_item_count": 0,
                    "subscription_id": subscription_id,
                    "scope": scope,
                    "name": "No cost anomaly scheduled action observed",
                    "status": (
                        ControlStatus.UNKNOWN.value
                        if actions_partial
                        else ControlStatus.FAIL.value
                    ),
                    "severity": (
                        Severity.MEDIUM.value
                        if actions_partial
                        else Severity.HIGH.value
                    ),
                    "reasons": [
                        (
                            "Scheduled-action pagination was incomplete; absence is unresolved."
                            if actions_partial
                            else "The complete readable scheduled action collection was empty."
                        )
                    ],
                    "expected_state": "Enabled daily subscription-scope InsightAlert with owned recipients.",
                    "action": (
                        "Resolve the incomplete scheduled-action read before creating or changing configuration."
                        if actions_partial
                        else "Configure an enabled daily subscription-scope InsightAlert with an approved recipient."
                    ),
                    "verify": (
                        "Rerun until the complete scheduled-action list is readable for this exact subscription."
                        if actions_partial
                        else "Rerun AIxSec and validate notification delivery separately."
                    ),
                }
            )
        else:
            anomaly_candidates = [
                action
                for action in scheduled_actions
                if str(action.get("kind", "")).lower()
                == "insightalert"
            ]
            excluded_action_count = (
                len(scheduled_actions) - len(anomaly_candidates)
            )
            unrecognized_action_count = sum(
                str(action.get("kind") or "").lower()
                not in {
                    "email",
                    "insightalert",
                }
                for action in scheduled_actions
            )
            anomaly_actions = []
            invalid_scope_actions = []
            for action in anomaly_candidates:
                action_scope = _scheduled_action_scope(action)
                action_properties = action.get(
                    "properties"
                )
                properties = (
                    action_properties
                    if isinstance(
                        action_properties,
                        dict,
                    )
                    else {}
                )
                reported_scope = _canonical_arm_scope(
                    properties.get(
                        "scope"
                    )
                )
                if (
                    isinstance(
                        action_properties,
                        dict,
                    )
                    and
                    action_scope == _canonical_arm_scope(scope)
                    and (
                        not reported_scope
                        or reported_scope
                        == _canonical_arm_scope(scope)
                    )
                ):
                    anomaly_actions.append(action)
                else:
                    invalid_scope_actions.append(action)
            for action in invalid_scope_actions:
                malformed_properties = not isinstance(
                    action.get("properties"),
                    dict,
                )
                result.append(
                    {
                        "assessment_id": _assessment_id(
                            "cost-anomaly",
                            scope,
                            entity_id=str(action.get("id") or "")
                            or None,
                            entity=action,
                        ),
                        "kind": "cost-anomaly",
                        "anomaly_event_state": (
                            anomaly_event_state
                        ),
                        "anomaly_event_count": None,
                        "scheduled_action_inventory_complete": (
                            not actions_partial
                        ),
                        "scheduled_action_inventory_scope": scope,
                        "scheduled_action_item_count": len(
                            scheduled_actions
                        ),
                        "action_id": action.get("id"),
                        "subscription_id": subscription_id,
                        "scope": scope,
                        "name": action.get("name")
                        or "Cost anomaly InsightAlert",
                        "status": ControlStatus.UNKNOWN.value,
                        "severity": Severity.MEDIUM.value,
                        "reasons": [
                            (
                                "Scheduled action properties are malformed."
                                if malformed_properties
                                else "InsightAlert ID or reported scope did not "
                                "match the exact subscription assessment scope."
                            )
                        ],
                        "expected_state": "Subscription-scoped InsightAlert with consistent ARM ID and scope.",
                        "action": (
                            "Restore a readable scheduled-action properties "
                            "object before changing configuration."
                            if malformed_properties
                            else "Resolve the inconsistent InsightAlert "
                            "identity before changing configuration."
                        ),
                        "verify": "Rerun after the action ID and reported scope identify this exact subscription.",
                    }
                )
            if not anomaly_actions and not invalid_scope_actions:
                inventory_incomplete = (
                    actions_partial
                    or unrecognized_action_count > 0
                )
                status = (
                    ControlStatus.UNKNOWN
                    if inventory_incomplete
                    else ControlStatus.FAIL
                )
                result.append(
                    {
                        "assessment_id": _assessment_id(
                            "cost-anomaly",
                            scope,
                            condition=(
                                "partial-no-insight-alert"
                                if inventory_incomplete
                                else "complete-no-insight-alert"
                            ),
                        ),
                        "kind": "cost-anomaly",
                        "anomaly_event_state": (
                            anomaly_event_state
                        ),
                        "anomaly_event_count": None,
                        "scheduled_action_inventory_complete": (
                            not inventory_incomplete
                        ),
                        "scheduled_action_inventory_scope": scope,
                        "scheduled_action_item_count": len(
                            scheduled_actions
                        ),
                        "subscription_id": subscription_id,
                        "scope": scope,
                        "name": "No cost anomaly InsightAlert observed",
                        "status": status.value,
                        "severity": (
                            Severity.MEDIUM.value
                            if inventory_incomplete
                            else Severity.HIGH.value
                        ),
                        "excluded_non_anomaly_action_count": (
                            excluded_action_count
                        ),
                        "unrecognized_action_count": (
                            unrecognized_action_count
                        ),
                        "reasons": [
                            (
                                "Scheduled-action collection was incomplete; no retained InsightAlert cannot prove absence."
                                if actions_partial
                                else (
                                    "Scheduled-action kind evidence was missing "
                                    "or unrecognized; no retained InsightAlert "
                                    "cannot prove absence."
                                    if unrecognized_action_count
                                    else (
                                        "The complete scheduled-action "
                                        "collection contained no InsightAlert; "
                                        f"{excluded_action_count} unrelated "
                                        "scheduled action(s) were excluded."
                                    )
                                )
                            )
                        ],
                        "expected_state": "Enabled daily subscription-scope InsightAlert with owned recipients.",
                        "action": (
                            "Resolve the incomplete scheduled-action read before creating or changing configuration."
                            if status == ControlStatus.UNKNOWN
                            else "Configure an enabled daily subscription-scope InsightAlert with an approved recipient."
                        ),
                        "verify": (
                            "Rerun until the complete scheduled-action list is readable for this exact subscription."
                            if status == ControlStatus.UNKNOWN
                            else "Rerun AIxSec and validate notification delivery separately."
                        ),
                    }
                )
            def anomaly_action_details(
                action: dict[str, Any],
            ) -> dict[str, Any]:
                properties_value = action.get("properties")
                properties = (
                    properties_value
                    if isinstance(
                        properties_value,
                        dict,
                    )
                    else {}
                )
                reasons: list[str] = []
                evidence_indeterminate = not isinstance(
                    properties_value,
                    dict,
                )
                if evidence_indeterminate:
                    reasons.append(
                        "Scheduled action properties are malformed."
                    )
                notification_value = properties.get(
                    "notification"
                )
                notification = (
                    notification_value
                    if isinstance(
                        notification_value,
                        dict,
                    )
                    else {}
                )
                notification_malformed = (
                    notification_value is not None
                    and not isinstance(
                        notification_value,
                        dict,
                    )
                )
                if notification_malformed:
                    evidence_indeterminate = True
                    reasons.append(
                        "Scheduled action notification evidence is malformed."
                    )
                raw_recipients = notification.get("to")
                if notification_malformed:
                    recipient_state = "malformed"
                    recipients_well_formed = False
                    recipients = []
                elif (
                    notification_value is None
                    or "to" not in notification
                    or raw_recipients is None
                ):
                    recipient_state = "unreported"
                    recipients_well_formed = False
                    recipients = []
                    evidence_indeterminate = True
                    reasons.append(
                        "Scheduled action recipient evidence was not reported."
                    )
                elif (
                    isinstance(raw_recipients, list)
                    and all(
                        isinstance(item, str)
                        for item in raw_recipients
                    )
                ):
                    recipients_well_formed = True
                    recipients = [
                        item.strip()
                        for item in raw_recipients
                        if item.strip()
                    ]
                    invalid_recipients = [
                        item
                        for item in recipients
                        if re.fullmatch(
                            r"[^@\s]+@[^@\s]+\.[^@\s]+",
                            item,
                        )
                        is None
                    ]
                    if invalid_recipients:
                        recipient_state = "malformed"
                        recipients_well_formed = False
                        evidence_indeterminate = True
                        reasons.append(
                            "Scheduled action recipient email evidence is "
                            "malformed."
                        )
                    else:
                        recipient_state = (
                            "configured"
                            if recipients
                            else "absent"
                        )
                else:
                    recipient_state = "malformed"
                    recipients_well_formed = False
                    recipients = []
                    evidence_indeterminate = True
                    reasons.append(
                        "Scheduled action recipient evidence is malformed."
                    )
                raw_status = str(
                    properties.get("status") or ""
                ).lower()
                enabled = (
                    True
                    if raw_status == "enabled"
                    else False
                    if raw_status
                    in {"disabled", "expired"}
                    else None
                )
                kind = str(action.get("kind", ""))
                schedule_value = properties.get("schedule")
                schedule = (
                    schedule_value
                    if isinstance(
                        schedule_value,
                        dict,
                    )
                    else {}
                )
                if (
                    schedule_value is not None
                    and not isinstance(
                        schedule_value,
                        dict,
                    )
                ):
                    evidence_indeterminate = True
                    reasons.append(
                        "Scheduled action schedule evidence is malformed."
                    )
                frequency = schedule.get("frequency")
                frequency_state = (
                    "daily"
                    if isinstance(
                        frequency,
                        str,
                    )
                    and frequency.lower() == "daily"
                    else "unknown"
                )
                start_value = schedule.get("startDate")
                end_value = schedule.get("endDate")
                start = _parse_datetime(start_value)
                end = _parse_datetime(end_value)
                if enabled is False:
                    reasons.append(
                        (
                            "Scheduled action status is Expired."
                            if raw_status == "expired"
                            else "Scheduled action is disabled."
                        )
                    )
                elif enabled is None:
                    evidence_indeterminate = True
                    reasons.append(
                        "Scheduled action enabled state was not reported or "
                        "recognized."
                    )
                if frequency_state != "daily":
                    evidence_indeterminate = True
                    reasons.append(
                        "Scheduled action frequency was missing or unsupported."
                    )
                if recipient_state == "absent":
                    reasons.append("Scheduled action has no configured recipient.")
                schedule_state = "active"
                if not start_value or not end_value:
                    schedule_state = "unknown"
                    evidence_indeterminate = True
                    reasons.append(
                        "Scheduled action UTC start/end bounds are missing."
                    )
                elif start is None or end is None:
                    schedule_state = "unknown"
                    evidence_indeterminate = True
                    reasons.append(
                        "Scheduled action UTC start/end bounds are invalid."
                    )
                elif start >= end:
                    schedule_state = "unknown"
                    evidence_indeterminate = True
                    reasons.append(
                        "Scheduled action UTC start/end bounds are reversed or "
                        "empty."
                    )
                elif now < start:
                    schedule_state = "future"
                    reasons.append("Scheduled action start time is in the future.")
                elif now > end:
                    schedule_state = "expired"
                    reasons.append("Scheduled action end time has expired.")
                usable = bool(
                    recipients_well_formed
                    and enabled is True
                    and frequency_state == "daily"
                    and recipients
                    and schedule_state == "active"
                    and not evidence_indeterminate
                )
                return {
                    "properties": properties,
                    "recipients_well_formed": (
                        recipients_well_formed
                    ),
                    "recipients": recipients,
                    "recipient_state": (
                        recipient_state
                    ),
                    "enabled": enabled,
                    "status_state": (
                        raw_status
                        or "not-reported"
                    ),
                    "kind": kind,
                    "frequency": frequency,
                    "frequency_state": (
                        frequency_state
                    ),
                    "start_value": start_value,
                    "end_value": end_value,
                    "schedule_state": schedule_state,
                    "reasons": reasons,
                    "usable": usable,
                    "evidence_indeterminate": (
                        evidence_indeterminate
                    ),
                }

            prepared_anomaly_actions = [
                (
                    action,
                    anomaly_action_details(action),
                )
                for action in anomaly_actions
            ]
            has_usable_anomaly_action = any(
                details["usable"]
                for _, details in prepared_anomaly_actions
            )
            for action, details in prepared_anomaly_actions:
                properties = details["properties"]
                recipients_well_formed = details[
                    "recipients_well_formed"
                ]
                recipients = details["recipients"]
                enabled = details["enabled"]
                kind = details["kind"]
                frequency = details["frequency"]
                start_value = details["start_value"]
                end_value = details["end_value"]
                schedule_state = details[
                    "schedule_state"
                ]
                reasons = details["reasons"]
                usable = details["usable"]
                if details[
                    "evidence_indeterminate"
                ]:
                    status = ControlStatus.UNKNOWN
                elif usable:
                    status = ControlStatus.PASS
                elif has_usable_anomaly_action:
                    status = ControlStatus.REVIEW
                else:
                    status = ControlStatus.FAIL
                result.append(
                    {
                        "assessment_id": _assessment_id(
                            "cost-anomaly",
                            scope,
                            entity_id=str(action.get("id") or "")
                            or None,
                            entity=action,
                        ),
                        "kind": "cost-anomaly",
                        "anomaly_event_state": (
                            anomaly_event_state
                        ),
                        "anomaly_event_count": None,
                        "action_id": action.get("id"),
                        "subscription_id": subscription_id,
                        "scope": scope,
                        "name": action.get("name") or "Cost anomaly scheduled action",
                        "status": status.value,
                        "severity": (
                            Severity.INFO.value
                            if status == ControlStatus.PASS
                            else Severity.HIGH.value
                            if status == ControlStatus.FAIL
                            else Severity.MEDIUM.value
                        ),
                        "enabled": enabled,
                        "status_state": details[
                            "status_state"
                        ],
                        "action_kind": kind,
                        "frequency": frequency,
                        "frequency_state": details[
                            "frequency_state"
                        ],
                        "start_date": start_value,
                        "end_date": end_value,
                        "schedule_state": schedule_state,
                        "recipients": recipients,
                        "recipient_state": details[
                            "recipient_state"
                        ],
                        "configuration_evidence_indeterminate": (
                            details[
                                "evidence_indeterminate"
                            ]
                        ),
                        "usable_daily_notification": (
                            usable
                        ),
                        "other_usable_daily_notification": (
                            has_usable_anomaly_action
                            and not usable
                        ),
                        "scheduled_action_inventory_complete": (
                            not actions_partial
                        ),
                        "scheduled_action_inventory_scope": scope,
                        "scheduled_action_item_count": len(
                            scheduled_actions
                        ),
                        "excluded_non_anomaly_action_count": (
                            excluded_action_count
                        ),
                        "delivery_verified": False,
                        "reasons": reasons,
                        "expected_state": "Enabled daily InsightAlert with owned recipients.",
                        "action": (
                            "Keep this enabled daily InsightAlert and validate "
                            "a known-safe notification; this proves rule "
                            "configuration, not anomaly occurrence or receipt."
                            if status == ControlStatus.PASS
                            else (
                                "Resolve the unreadable or invalid schedule "
                                "evidence before changing configuration."
                                if status == ControlStatus.UNKNOWN
                                else (
                                    "Another usable daily InsightAlert exists; "
                                    "document or remove this unusable duplicate "
                                    "through the owning process."
                                    if status == ControlStatus.REVIEW
                                    else "Correct this rule or configure another "
                                    "enabled daily active InsightAlert with an "
                                    "approved recipient."
                                )
                            )
                        ),
                        "verify": (
                            "Rerun AIxSec and validate a known-safe notification separately."
                            if status != ControlStatus.UNKNOWN
                            else "Rerun until valid UTC schedule bounds are readable for this exact action."
                        ),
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
    private_link_map = _private_link_map(resources)
    private_endpoints_by_target: dict[str, list[str]] = {}
    endpoint_names = {
        _normalized_resource_id(item.get("id")): str(item.get("id") or "")
        for item in resources
    }
    for endpoint_id, targets in private_link_map.items():
        for target in targets:
            bucket = private_endpoints_by_target.setdefault(_normalized_resource_id(target), [])
            original = endpoint_names.get(endpoint_id, endpoint_id)
            if original not in bucket:
                bucket.append(original)
    endpoint_claims = service_endpoint_claims(resources)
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
        properties_value = resource.get("properties")
        properties = (
            properties_value
            if isinstance(properties_value, dict)
            else {}
        )
        network = resource_network_posture(resource)
        posture = str(network["posture"])
        has_private_endpoint = _normalized_resource_id(resource_id) in private_endpoints_by_target
        if posture == "public-disabled":
            network_status = ControlStatus.PASS
            network_severity = Severity.INFO
        elif posture == "selected-networks":
            network_status = ControlStatus.REVIEW
            network_severity = Severity.MEDIUM
        elif posture == "public-enabled-firewall-unresolved":
            network_status = ControlStatus.REVIEW
            network_severity = Severity.HIGH
        elif posture == "unrestricted-public":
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
                        str(network["evidence_source"]),
                        {
                            **network,
                            "private_endpoint_observed": has_private_endpoint,
                            **service_endpoint_evidence(resource, endpoint_claims),
                            "private_endpoint_ids": sorted(
                                private_endpoints_by_target.get(_normalized_resource_id(resource_id), []),
                                key=str.lower,
                            ),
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
                            str(network["evidence_source"]),
                            {
                                "disable_local_auth": disable_local,
                                "configuration_evidence_state": (
                                    network[
                                        "authentication_evidence_state"
                                    ]
                                ),
                                "conflicting_fields": network[
                                    "authentication_conflicting_fields"
                                ],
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

        if is_model_account(resource):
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


def _evaluate_hosted_applications(snapshot: dict[str, Any]) -> list[Finding]:
    findings = []
    for app in snapshot.get("hosted_apps") or []:
        rid = app["id"]
        config = app["hosted_application"]
        links = app["linked_resources"]
        container = app["type"].lower() == "microsoft.app/containerapps"
        access = ("Confirm environment access, HTTP routes and app ingress restrictions."
                  if container else "Confirm default and private endpoints, main-site and SCM rules, and any App Service Environment.")
        configured = any(link["relationship"] == "Service Connector target" for link in links)
        basis = ("Service Connector target configured" if configured else
                 "Attached identity has an AI-scoped data role; no app connection established by that role")
        action = ("Verify the reported connection and the identity actually used." if configured else
                  "Confirm whether this workload needs the assigned AI data role.")
        if not config["ingress_established"]:
            action = access
        if config.get("https_enforced") is False:
            action = ("Check client compatibility and disable insecure HTTP on this app's HTTP ingress."
                      if container else "Check client compatibility and enable HTTPS Only on this app or slot.")
        findings.append(Finding(
            finding_id=_id("hosted-app", rid.lower()), control="Hosted AI application",
            title=f"{app['resource_family']}: {app['name']}",
            status=ControlStatus.REVIEW if config["ingress_established"] else ControlStatus.UNKNOWN,
            severity=Severity.LOW, scope=rid, resource_id=rid, subscription_id=app["subscription_id"],
            recommendation=action,
            evidence=[
                _obs(snapshot, basis + ".", "Azure Resource Graph and scoped Azure RBAC",
                     {**config, "application_links": links, "relationship_basis": basis}),
                _inf(snapshot, config["ingress"] + " Neither reachability, cleartext traffic nor runtime AI use was tested.",
                     "Microsoft service ingress semantics"),
            ],
            references=[
                AI_APPLICATION_REFERENCE,
                "https://learn.microsoft.com/azure/architecture/ai-ml/architecture/baseline-microsoft-foundry-chat",
                "https://learn.microsoft.com/azure/developer/intro/passwordless-overview",
                *(["https://learn.microsoft.com/azure/container-apps/ingress-overview",
                   "https://learn.microsoft.com/azure/container-apps/ingress-how-to",
                   "https://learn.microsoft.com/azure/well-architected/service-guides/azure-container-apps",
                   "https://learn.microsoft.com/azure/container-apps/networking"] if container else
                  ["https://learn.microsoft.com/azure/app-service/overview-access-restrictions",
                   "https://learn.microsoft.com/azure/well-architected/service-guides/app-service-web-apps",
                   "https://learn.microsoft.com/azure/azure-functions/security-concepts#require-https",
                   "https://learn.microsoft.com/azure/service-connector/how-to-integrate-openai"]),
            ],
            tags=["hosted-app", "ai-relationship"],
        ))
    return findings


def _evaluate_apim_gateways(snapshot: dict[str, Any]) -> list[Finding]:
    resources = snapshot.get("resources", []) or []
    app_ids = _hosted_backend_ids(snapshot)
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
            app_ids,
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
        if matched_ids:
            relation_status = ControlStatus.REVIEW
            relation_severity = Severity.LOW
            relation_conclusion = (
                "At least one retained API default or static policy route candidate "
                "resolves to exact inventoried AI resource evidence. This is configured "
                "management-plane evidence only; policy execution, request-context "
                "selection, and runtime traffic were not observed."
            )
        elif not bool(relationship.get("complete")):
            relation_status = ControlStatus.UNKNOWN
            relation_severity = Severity.MEDIUM
            relation_conclusion = (
                "One or more independent APIM route evidence reads were unavailable or "
                "partial. Usable evidence from successful reads was retained, but an AI "
                "route cannot be established or excluded from the available metadata."
            )
        else:
            relation_status = ControlStatus.REVIEW
            relation_severity = Severity.LOW
            relation_conclusion = (
                "No exact configured AI route candidate was retained. An APIM identity "
                "role, an unreferenced backend, or an existing pool receives no routing "
                "credit. Dynamic expressions and unassessed product, workspace, or "
                "fragment scopes remain disclosed blind spots rather than negative proof."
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
        optional_relationship_fields = (
            "hosted_app_references",
            "policy_indicators",
            "api_count_examined",
            "invalid_api_metadata_count",
            "invalid_operation_metadata_count",
            "service_url_host_count",
            "api_default_route_match_count",
            "backend_metadata_count",
            "backend_metadata_source_state",
            "backend_ai_candidate_count",
            "backend_pool_count",
            "policy_routing_opt_in",
            "policy_route_read_state",
            "policy_route_candidate_count",
            "policy_route_match_count",
            "conditional_policy_route_count",
            "inherited_policy_route_count",
            "referenced_backend_route_count",
            "referenced_pool_route_count",
            "unresolved_backend_reference_count",
            "out_of_service_backend_reference_count",
            "policy_expression_route_count",
            "policy_fragment_reference_count",
            "policy_parse_failure_count",
            "policy_scope_route_counts",
            "product_count_examined",
            "workspace_count_examined",
            "configured_route_candidate_count",
            "matched_route_candidate_count",
            "blind_spots",
        )
        relationship_evidence = {
            "relationship_state": relationship_state,
            "matched_resource_ids": matched_ids,
            "route_exclusion_complete": False,
            "effective_routing_observed": False,
            "runtime_traffic_observed": False,
            "complete": relationship.get("complete"),
            "identity_ai_resource_ids": identity_links,
            "matched_backend_network_posture": backend_posture,
        }
        relationship_evidence.update(
            {
                key: relationship[key]
                for key in optional_relationship_fields
                if key in relationship
            }
        )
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
                    "Review the retained configured-candidate evidence and disclosed blind "
                    "spots in the named APIM service. Confirm the effective API/product/"
                    "workspace/operation policy chain, authentication, rate or token limits, "
                    "content safety, observability, and backend privacy. If policy inspection "
                    "is approved, rerun with --include-apim-policy-routing; AIxSec receives "
                    "service/API/operation policy XML only for in-memory static route and control parsing "
                    "and never retains the body, expressions, credentials, or request data."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Retained route metadata distinguishes direct AI matches, hosted application references and optional policy declarations.",
                        str(
                            relationship.get("evidence_source")
                            or "API Management relationship evidence"
                        ),
                        relationship_evidence,
                    ),
                    _inf(
                        snapshot,
                        relation_conclusion,
                        "AIxSec APIM relationship boundary",
                    ),
                ],
                references=[
                    APIM_API_REFERENCE,
                    APIM_BACKEND_REFERENCE,
                    APIM_POLICY_REFERENCE,
                    APIM_NETWORK_REFERENCE,
                    AI_APPLICATION_REFERENCE,
                    "https://learn.microsoft.com/azure/api-management/genai-gateway-capabilities",
                    "https://learn.microsoft.com/azure/api-management/api-management-authenticate-authorize-ai-apis",
                ],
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
        findings.append(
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
                    "Resolve the exact deployment metadata read through the approved access path "
                    "and rerun. Do not change grants automatically or infer that the account has "
                    "no deployed models from unavailable evidence."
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
        )
    elif not deployments:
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

    policy_by_name = {
        str(item.get("name")): item for item in policies or [] if item.get("name")
    }
    for deployment in deployments or []:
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
                recommendation=(
                    "Resolve the exact RAI policy metadata read through the approved access path "
                    "and rerun; do not broaden access solely from this UNKNOWN."
                ),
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


def _is_foundry_diagnostic_scope(resource: dict[str, Any]) -> bool:
    return is_model_account(resource) or (
        str(resource.get("type", "")).lower() == "microsoft.cognitiveservices/accounts/projects"
    )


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
    account_subscriptions = {
        str(item.get("subscriptionId") or _subscription_id(str(item.get("id")))).lower()
        for item in primary_resources
        if str(item.get("type")).lower() == "microsoft.cognitiveservices/accounts"
    }
    for resource in primary_resources:
        resource_id = str(resource.get("id"))
        resource_type = str(resource.get("type", "")).lower()
        settings = _mapping_value(diagnostics, resource_id)
        enabled = _enabled_log_destinations(settings or [])
        categories = _mapping_value(diagnostic_categories, resource_id)
        settings_partial = _has_gap(
            snapshot,
            "AI Resource Diagnostic Settings",
            resource_id,
        )
        categories_partial = _has_gap(
            snapshot,
            "Diagnostic Settings Categories",
            resource_id,
        )
        comparison = _diagnostic_category_comparison(
            categories,
            settings,
            resource_type,
            categories_complete=(
                categories is not None and not categories_partial
            ),
            settings_complete=(
                settings is not None and not settings_partial
            ),
        )
        if (
            settings is None
            or categories is None
            or settings_partial
            or categories_partial
            or not comparison["category_inventory_well_formed"]
            or not comparison["settings_inventory_well_formed"]
        ):
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
        elif comparison["required_categories_not_advertised"]:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
        elif not enabled:
            status = ControlStatus.FAIL
            severity = Severity.HIGH
        elif comparison["missing_security_categories"]:
            status = ControlStatus.FAIL
            severity = Severity.HIGH
        elif (
            comparison["missing_recommended_categories"]
            or comparison["enabled_unrouted_categories"]
            or comparison["configured_unsupported_categories"]
            or comparison["unresolved_category_groups"]
        ):
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
        else:
            status = ControlStatus.PASS
            severity = Severity.INFO
        is_foundry_scope = _is_foundry_diagnostic_scope(resource)
        references = [REFERENCES[9]["url"]]
        if resource_type == "microsoft.cognitiveservices/accounts":
            title_prefix = (
                "Foundry account diagnostic logging"
                if is_foundry_scope
                else "Azure AI Services account diagnostic logging"
            )
            references.append(
                "https://learn.microsoft.com/azure/azure-monitor/reference/"
                "supported-logs/microsoft-cognitiveservices-accounts-logs"
            )
        elif resource_type == "microsoft.cognitiveservices/accounts/projects":
            title_prefix = "Foundry project diagnostic logging"
            references.append(
                "https://learn.microsoft.com/azure/azure-monitor/reference/"
                "supported-logs/microsoft-cognitiveservices-accounts-projects-logs"
            )
        else:
            title_prefix = "Diagnostic logging"
        recommendation = (
            "Configure each Foundry account and every project independently. Route Audit "
            "at both scopes to an approved destination; on accounts, route "
            "RequestResponse metadata when supported for SecOps visibility. Keep "
            "AzureOpenAIRequestUsage and AllMetrics as operational context and Trace "
            "optional. Confirm retention, access, source-specific ingestion, and alerts. "
            "AIxSec never collects prompt, response, document, or custom-dimension content."
            if is_foundry_scope
            else (
                "Route each supported security-relevant log category to an approved "
                "destination on the same diagnostic setting. Confirm retention, access "
                "controls, source-specific ingestion, and alert queries."
            )
        )
        tags = ["monitoring", "diagnostics"]
        if is_foundry_scope:
            references.append("https://learn.microsoft.com/azure/foundry/how-to/diagnostic-logging")
            tags.append(
                "foundry-project"
                if resource_type.endswith("/projects")
                else "foundry-account"
            )
        findings.append(
            Finding(
                finding_id=_id("diagnostics", resource_id),
                control="Security logging",
                title=f"{title_prefix}: {resource.get('name')}",
                status=status,
                severity=severity,
                scope=resource_id,
                subscription_id=resource.get("subscriptionId"),
                resource_id=resource_id,
                recommendation=recommendation,
                evidence=[
                    _obs(
                        snapshot,
                        "Diagnostic settings and enabled log destinations were inspected.",
                        "Microsoft.Insights/diagnosticSettings",
                        {
                            "readable": settings is not None,
                            "categories_readable": categories is not None,
                            "settings_partial": settings_partial,
                            "categories_partial": categories_partial,
                            "setting_count": len(settings) if isinstance(settings, list) else None,
                            "setting_details": comparison["setting_details"],
                            "covered_categories": comparison["covered_categories"],
                            "verification_tables": comparison["verification_tables"],
                            "enabled_log_destinations": enabled,
                            "supported_security_categories": comparison[
                                "supported_security_categories"
                            ],
                            "required_security_categories": comparison[
                                "required_security_categories"
                            ],
                            "advertised_required_categories": comparison[
                                "advertised_required_categories"
                            ],
                            "supported_log_categories": comparison[
                                "supported_log_categories"
                            ],
                            "enabled_categories": comparison["enabled_categories"],
                            "enabled_category_groups": comparison[
                                "enabled_category_groups"
                            ],
                            "routed_categories": comparison[
                                "routed_categories"
                            ],
                            "routed_category_groups": comparison[
                                "routed_category_groups"
                            ],
                            "enabled_unrouted_categories": comparison[
                                "enabled_unrouted_categories"
                            ],
                            "recommended_security_categories": comparison[
                                "recommended_security_categories"
                            ],
                            "required_categories_not_advertised": comparison[
                                "required_categories_not_advertised"
                            ],
                            "recommended_categories_not_advertised": comparison[
                                "recommended_categories_not_advertised"
                            ],
                            "missing_recommended_categories": comparison[
                                "missing_recommended_categories"
                            ],
                            "operational_categories": comparison[
                                "operational_categories"
                            ],
                            "optional_categories": comparison[
                                "optional_categories"
                            ],
                            "configured_unsupported_categories": comparison[
                                "configured_unsupported_categories"
                            ],
                            "unresolved_category_groups": comparison[
                                "unresolved_category_groups"
                            ],
                            "enabled_metrics": comparison[
                                "enabled_metrics"
                            ],
                            "routed_metrics": comparison[
                                "routed_metrics"
                            ],
                            "missing_security_categories": comparison[
                                "missing_security_categories"
                            ],
                            "unresolved_required_categories": comparison[
                                "unresolved_required_categories"
                            ],
                            "source_evidence_complete": comparison[
                                "source_evidence_complete"
                            ],
                            "category_inventory_well_formed": comparison[
                                "category_inventory_well_formed"
                            ],
                            "settings_inventory_well_formed": comparison[
                                "settings_inventory_well_formed"
                            ],
                            "malformed_category_record_count": comparison[
                                "malformed_category_record_count"
                            ],
                            "malformed_setting_record_count": comparison[
                                "malformed_setting_record_count"
                            ],
                            "blanket_all_logs_enabled": comparison[
                                "blanket_all_logs_enabled"
                            ],
                            "diagnostic_settings_inherit_to_projects": False,
                            "request_response_content_collected": False,
                        },
                    )
                ],
                references=references,
                tags=tags,
            )
        )

    for subscription in snapshot.get("subscriptions", []) or []:
        subscription_id = str(subscription.get("subscriptionId"))
        scope = f"/subscriptions/{subscription_id}"
        findings.append(
            Finding(
                finding_id=_id("activity-recording", subscription_id),
                control="Azure Activity Log",
                title=(
                    "Automatic Activity Log recording: "
                    f"{subscription.get('displayName') or subscription_id}"
                ),
                status=ControlStatus.PASS,
                severity=Severity.INFO,
                scope=scope,
                subscription_id=subscription_id,
                recommendation=(
                    "Use the native Activity Log for management-plane review. Configure "
                    "a separate Administrative export when centralized detection or "
                    "retention beyond the native window is required."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "The subscription is in the assessed Azure Resource Manager scope.",
                        "Azure subscription inventory",
                        {
                            "subscription_id": subscription_id,
                            "automatic_recording": True,
                            "diagnostic_export_required_for_recording": False,
                        },
                    ),
                    _inf(
                        snapshot,
                        "Azure records subscription Activity Log management events automatically; export is a separate configuration.",
                        "Azure Activity Log service contract",
                    ),
                ],
                references=[
                    "https://learn.microsoft.com/azure/azure-monitor/fundamentals/activity-log"
                ],
                tags=["monitoring", "activity-log", "automatic-recording"],
            )
        )
        subscription_settings = _mapping_value(diagnostics, scope)
        enabled = _enabled_log_destinations(subscription_settings or [])
        subscription_categories = [
            {
                "name": category,
                "properties": {
                    "categoryType": "Logs",
                    "categoryGroups": ["allLogs"],
                },
            }
            for category in ACTIVITY_LOG_CATEGORY_CONTRACT
        ]
        subscription_partial = _has_gap(
            snapshot,
            "Subscription Activity Log Diagnostic Settings",
            scope,
        )
        subscription_comparison = _diagnostic_category_comparison(
            subscription_categories,
            subscription_settings,
            "microsoft.resources/subscriptions",
            categories_complete=True,
            settings_complete=(
                subscription_settings is not None
                and not subscription_partial
            ),
        )
        administrative_exports = (
            _routed_category_destinations(
                subscription_settings or [],
                "Administrative",
                subscription_categories,
            )
        )
        # Confirmed missing required routing comes only from complete, well-formed
        # settings without unresolved groups; it fails even when other categories export.
        status = (
            ControlStatus.UNKNOWN
            if subscription_settings is None
            or subscription_partial
            or not subscription_comparison[
                "settings_inventory_well_formed"
            ]
            else ControlStatus.PASS
            if administrative_exports
            else ControlStatus.FAIL
            if not enabled
            or subscription_comparison["missing_security_categories"]
            else ControlStatus.REVIEW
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
                    "the native 90-day window or centralized detection is required. Ensure "
                    "Administrative is enabled on the same setting as the destination."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Subscription diagnostic settings were inspected.",
                        "Microsoft.Insights/diagnosticSettings",
                        {
                            "readable": subscription_settings is not None,
                            "settings_partial": subscription_partial,
                            "categories_partial": False,
                            "category_contract_source": (
                                "Azure Activity Log event schema"
                            ),
                            "runtime_category_inventory_required": False,
                            "enabled_log_destinations": enabled,
                            "setting_count": len(subscription_settings) if isinstance(subscription_settings, list) else None,
                            "setting_details": subscription_comparison["setting_details"],
                            "covered_categories": subscription_comparison["covered_categories"],
                            "verification_tables": subscription_comparison["verification_tables"],
                            "enabled_unrouted_categories": subscription_comparison["enabled_unrouted_categories"],
                            "administrative_export_destinations": (
                                administrative_exports
                            ),
                            "automatic_recording_is_separate": True,
                            "supported_security_categories": subscription_comparison[
                                "supported_security_categories"
                            ],
                            "required_security_categories": subscription_comparison[
                                "required_security_categories"
                            ],
                            "advertised_required_categories": subscription_comparison[
                                "advertised_required_categories"
                            ],
                            "supported_log_categories": subscription_comparison[
                                "supported_log_categories"
                            ],
                            "enabled_categories": subscription_comparison[
                                "enabled_categories"
                            ],
                            "enabled_category_groups": subscription_comparison[
                                "enabled_category_groups"
                            ],
                            "missing_security_categories": subscription_comparison[
                                "missing_security_categories"
                            ],
                            "unresolved_required_categories": subscription_comparison[
                                "unresolved_required_categories"
                            ],
                            "required_categories_not_advertised": subscription_comparison[
                                "required_categories_not_advertised"
                            ],
                            "unresolved_category_groups": subscription_comparison[
                                "unresolved_category_groups"
                            ],
                            "source_evidence_complete": subscription_comparison[
                                "source_evidence_complete"
                            ],
                            "export_configuration_proven": bool(
                                administrative_exports
                            ),
                            "delivery_proven": False,
                        },
                    )
                ],
                references=[
                    "https://learn.microsoft.com/azure/azure-monitor/fundamentals/activity-log",
                    "https://learn.microsoft.com/azure/azure-monitor/fundamentals/activity-log-schema#categories",
                ],
                tags=["monitoring", "activity-log", "retention"],
            )
        )

        metric_rules = (monitor.get("metric_alerts") or {}).get(subscription_id)
        if subscription_id in (monitor.get("metric_alerts") or {}) and (
            subscription_id.lower() in account_subscriptions or metric_rules
        ):
            partial = metric_rules is None or _has_gap(snapshot, "Metric Alerts", scope)
            enabled = sum(rule["enabled"] is True for rule in metric_rules or [])
            label = (
                "AI consumption alert inventory incomplete"
                if partial else f"AI consumption metric alerts: {enabled} enabled of {len(metric_rules)} matching rules"
            )
            findings.append(Finding(
                finding_id=_id("consumption-alerts", subscription_id),
                control="Security monitoring", title=label,
                status=ControlStatus.UNKNOWN if partial else ControlStatus.REVIEW,
                severity=Severity.MEDIUM, scope=scope, subscription_id=subscription_id,
                recommendation=(
                    "Resolve the metric alert read and review retained rules before deciding coverage."
                    if partial else "Verify AI request, token and utilization alert coverage against the approved baseline."
                ),
                evidence=[_obs(
                    snapshot, label, "Microsoft.Insights/metricAlerts",
                    {"consumption_rules": metric_rules, "enabled_rule_count": enabled if metric_rules is not None else None,
                     "partial": partial},
                )],
                tags=["monitoring", "alerts", "consumption"],
            ))

        alert_value = (
            monitor.get("activity_log_alerts", {}) or {}
        ).get(subscription_id)
        query_value = (
            monitor.get("scheduled_query_rules", {}) or {}
        ).get(subscription_id)
        alert_gap = _has_gap(
            snapshot,
            "Activity Log Alerts",
            scope,
        )
        query_gap = _has_gap(
            snapshot,
            "Scheduled Query Rules",
            scope,
        )
        def monitoring_inventory(
            value: Any,
            has_gap: bool,
        ) -> dict[str, Any]:
            if not isinstance(value, list):
                return {
                    "valid_items": [],
                    "malformed_count": (
                        0 if value is None else 1
                    ),
                    "complete": False,
                    "state": (
                        "PARTIAL"
                        if has_gap
                        else "UNAVAILABLE"
                        if value is None
                        else "MALFORMED"
                    ),
                }
            valid_items = [
                item
                for item in value
                if isinstance(item, dict)
            ]
            malformed_count = len(value) - len(valid_items)
            complete = not has_gap and malformed_count == 0
            if has_gap:
                state = (
                    "PARTIAL_WITH_VALID_ROWS"
                    if valid_items
                    else "PARTIAL"
                )
            elif malformed_count:
                state = (
                    "MALFORMED_WITH_VALID_ROWS"
                    if valid_items
                    else "MALFORMED"
                )
            elif valid_items:
                state = "READABLE_NONEMPTY"
            else:
                state = "COMPLETE_EMPTY"
            return {
                "valid_items": valid_items,
                "malformed_count": malformed_count,
                "complete": complete,
                "state": state,
            }

        alert_inventory = monitoring_inventory(
            alert_value,
            alert_gap,
        )
        query_inventory = monitoring_inventory(
            query_value,
            query_gap,
        )
        alert_items = alert_inventory["valid_items"]
        query_items = query_inventory["valid_items"]
        hint_terms = {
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
        }
        entry_categories: list[list[str]] = []
        for item in [*alert_items, *query_items]:
            item_text = json.dumps(item).lower()
            entry_categories.append(
                [
                    category
                    for category, terms in hint_terms.items()
                    if any(
                        term in item_text
                        for term in terms
                    )
                ]
            )
        detected_categories = sorted(
            {
                category
                for categories_for_entry in entry_categories
                for category in categories_for_entry
            },
            key=str.casefold,
        )
        unrecognized_configuration_count = sum(
            not categories_for_entry
            for categories_for_entry in entry_categories
        )
        alert_configuration_unknown = not (
            alert_inventory["complete"]
            and query_inventory["complete"]
        )
        known_empty = bool(
            alert_inventory["complete"]
            and query_inventory["complete"]
            and not alert_items
            and not query_items
        )
        monitoring_recommendation = (
            (
                "Restore the incomplete or malformed alert/rule inventory "
                "reads and inspect any retained valid entries before changing "
                "detection configuration."
            )
            if alert_configuration_unknown
            else (
                "Confirm the approved detection baseline, then create only "
                "the required alerts and verify enabled state, conditions or "
                "KQL, action-group ownership, and delivery."
            )
            if known_empty
            else (
                "Inspect the retained alert and scheduled-query rules for "
                "enabled state, conditions or KQL, action-group ownership, "
                "and delivery. Add or change a rule only after confirming a "
                "specific coverage gap."
            )
        )
        findings.append(
            Finding(
                finding_id=_id("security-alerts", subscription_id),
                control="Security monitoring",
                title=f"Privilege, policy, and AI resource alerts: {subscription.get('displayName') or subscription_id}",
                status=(
                    ControlStatus.UNKNOWN
                    if alert_configuration_unknown
                    else ControlStatus.FAIL
                    if known_empty
                    else ControlStatus.REVIEW
                ),
                severity=(
                    Severity.HIGH
                    if alert_configuration_unknown
                    or known_empty
                    else Severity.MEDIUM
                ),
                scope=scope,
                subscription_id=subscription_id,
                recommendation=monitoring_recommendation,
                evidence=[
                    _obs(
                        snapshot,
                        "Activity Log and scheduled-query rule configuration was inspected.",
                        "Microsoft.Insights alert resources",
                        {
                            "activity_log_alert_count": (
                                len(alert_items)
                                if isinstance(
                                    alert_value,
                                    list,
                                )
                                else None
                            ),
                            "scheduled_query_rule_count": (
                                len(query_items)
                                if isinstance(
                                    query_value,
                                    list,
                                )
                                else None
                            ),
                            "matched_categories": detected_categories,
                            "activity_log_alert_inventory_state": alert_inventory[
                                "state"
                            ],
                            "scheduled_query_rule_inventory_state": query_inventory[
                                "state"
                            ],
                            "activity_log_alert_malformed_count": alert_inventory[
                                "malformed_count"
                            ],
                            "scheduled_query_rule_malformed_count": query_inventory[
                                "malformed_count"
                            ],
                            "activity_log_alert_collection_gap": alert_gap,
                            "scheduled_query_rule_collection_gap": query_gap,
                            "known_empty_inventory": known_empty,
                            "configuration_hint_only": bool(
                                alert_items or query_items
                            ),
                            "unrecognized_configuration_count": (
                                unrecognized_configuration_count
                            ),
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
            activity_scope = ((snapshot.get("metadata") or {}).get("activity_window") or {}).get("scope")
            partial = _has_gap(snapshot, "Azure Activity Log (", scope)
            count = f"at least {len(interesting)}" if partial else str(len(interesting))
            findings.append(
                Finding(
                    finding_id=_id("activity-review", subscription_id),
                    control="Security monitoring",
                    title=f"Review {count} privileged or AI-related Activity Log event(s)",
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
                                **({"activity_scope": activity_scope, "partial": partial} if activity_scope else {}),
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


def _evaluate_entra_logging(snapshot: dict[str, Any]) -> list[Finding]:
    monitor = snapshot.get("monitor", {}) or {}
    settings = monitor.get("entra_diagnostic_settings")
    routes_value = monitor.get("entra_routes", [])
    routes = routes_value if isinstance(routes_value, list) else []
    tenant_id = str(snapshot.get("metadata", {}).get("tenant_id") or "")
    tenant_scope = f"/tenants/{tenant_id or 'unknown'}"
    required_categories = list(ENTRA_DIAGNOSTIC_CATEGORY_TABLES)
    settings_partial = _has_gap(
        snapshot,
        "Microsoft Entra Diagnostic Settings",
        tenant_scope,
    )
    (
        valid_settings,
        settings_inventory_well_formed,
        malformed_setting_record_count,
    ) = _validated_diagnostic_settings(settings)
    category_destinations = {
        category: _routed_category_destinations(
            valid_settings,
            category,
        )
        for category in required_categories
    }
    supported_category_names = {
        category.lower() for category in required_categories
    }
    settings_inventory_valid = bool(
        isinstance(settings, list)
        and settings_inventory_well_formed
        and not settings_partial
    )
    routing_evidence_complete = settings_inventory_valid
    unsupported_categories: list[str] = []
    missing_categories = [
        category
        for category, destinations in category_destinations.items()
        if routing_evidence_complete
        and not destinations
    ]
    entra_workspace_ids = sorted(
        {
            parsed[0]
            for destinations in category_destinations.values()
            for destination in destinations
            if destination.get("destination_type")
            == "Log Analytics workspace"
            and (
                parsed := _parse_workspace_id_for_evaluation(
                    destination.get("destination")
                )
            )
        },
        key=str.lower,
    )
    category_workspace_ids = {
        category: sorted(
            {
                parsed[0]
                for destination in destinations
                if destination.get("destination_type")
                == "Log Analytics workspace"
                and (
                    parsed := _parse_workspace_id_for_evaluation(
                        destination.get("destination")
                    )
                )
            },
            key=str.lower,
        )
        for category, destinations in category_destinations.items()
    }
    category_included_workspace_ids = {
        category: sorted(
            {
                str(route.get("workspace_id"))
                for route in routes
                if isinstance(route, dict)
                if route.get("destination_status") == "INCLUDED"
                and category.lower()
                in {
                    str(item).lower()
                    for item in (
                        route.get("enabled_categories", []) or []
                    )
                    if item
                }
                and route.get("workspace_id")
            },
            key=str.lower,
        )
        for category in required_categories
    }
    category_unverified_routes = {
        category: [
            {
                "workspace_id": route.get("workspace_id"),
                "status": route.get("destination_status"),
                "reason": route.get("destination_reason"),
            }
            for route in routes
            if isinstance(route, dict)
            if route.get("destination_status") != "INCLUDED"
            and category.lower()
            in {
                str(item).lower()
                for item in (
                    route.get("enabled_categories", []) or []
                )
                if item
            }
        ]
        for category in required_categories
    }
    diagnostics = monitor.get("diagnostic_settings", {}) or {}
    diagnostic_categories = monitor.get(
        "diagnostic_categories",
        {},
    ) or {}
    foundry_audit_workspace_ids: set[str] = set()
    foundry_alignment_unresolved_scopes = [
        f"/subscriptions/{sid}"
        for sid, components in snapshot.get("metadata", {}).get("incomplete_inventory", {}).items()
        if "AI Resource Inventory" in components
    ]
    for resource in snapshot.get("resources", []) or []:
        if not _is_foundry_diagnostic_scope(resource):
            continue
        resource_settings = _mapping_value(
            diagnostics,
            str(resource.get("id") or ""),
        )
        resource_categories = _mapping_value(
            diagnostic_categories,
            str(resource.get("id") or ""),
        )
        resource_id = str(resource.get("id") or "")
        resource_comparison = _diagnostic_category_comparison(
            resource_categories,
            resource_settings,
            str(resource.get("type") or ""),
            categories_complete=(
                resource_categories is not None
                and not _has_gap(
                    snapshot,
                    "Diagnostic Settings Categories",
                    resource_id,
                )
            ),
            settings_complete=(
                resource_settings is not None
                and not _has_gap(
                    snapshot,
                    "AI Resource Diagnostic Settings",
                    resource_id,
                )
            ),
        )
        if (
            not resource_comparison["source_evidence_complete"]
            or "Audit"
            not in resource_comparison[
                "advertised_required_categories"
            ]
        ):
            foundry_alignment_unresolved_scopes.append(resource_id)
            continue
        for destination in _routed_category_destinations(
            resource_settings or [],
            "Audit",
            resource_categories,
        ):
            if destination.get("destination_type") != (
                "Log Analytics workspace"
            ):
                continue
            parsed = _parse_workspace_id_for_evaluation(
                destination.get("destination")
            )
            if parsed:
                foundry_audit_workspace_ids.add(parsed[0])
    aligned_workspace_ids = sorted(
        {
            workspace_id
            for workspace_id in entra_workspace_ids
            if _normalized_resource_id(workspace_id)
            in {
                _normalized_resource_id(item)
                for item in foundry_audit_workspace_ids
            }
        },
        key=str.lower,
    )
    if (
        settings is None
        or not routing_evidence_complete
        or settings_partial
    ):
        routing_status = ControlStatus.UNKNOWN
        routing_severity = Severity.HIGH
    elif missing_categories:
        routing_status = ControlStatus.FAIL
        routing_severity = Severity.HIGH
    elif unsupported_categories:
        routing_status = ControlStatus.REVIEW
        routing_severity = Severity.MEDIUM
    elif (
        entra_workspace_ids
        and foundry_audit_workspace_ids
        and not aligned_workspace_ids
    ):
        routing_status = ControlStatus.REVIEW
        routing_severity = Severity.MEDIUM
    else:
        routing_status = ControlStatus.PASS
        routing_severity = Severity.INFO
    findings = [
        Finding(
            finding_id=_id("entra-diagnostic-routing", tenant_id),
            control="Identity logging",
            title="Microsoft Entra audit and workload sign-in routing",
            status=routing_status,
            severity=routing_severity,
            scope=tenant_scope,
            recommendation=(
                "Route AuditLogs plus interactive, non-interactive, service-principal, "
                "and managed-identity sign-ins to approved destinations. Align an Entra "
                "workspace with Foundry Audit routing where that is the SOC design, or "
                "document cross-workspace correlation. This management-plane check is "
                "separate from Microsoft Graph evidence."
            ),
            evidence=[
                _obs(
                    snapshot,
                    "Tenant Microsoft Entra diagnostic settings and exact destinations were inspected.",
                    "microsoft.aadiam/diagnosticSettings",
                    {
                        "settings_readable": settings is not None,
                        "setting_count": len(settings) if isinstance(settings, list) else None,
                        "setting_details": _setting_details(valid_settings),
                        "enabled_unrouted_categories": sorted({
                            log["category"]
                            for setting in valid_settings
                            if not _setting_destination_records(setting["properties"])
                            for log in setting["properties"]["logs"]
                            if log["enabled"] and log.get("category")
                        }),
                        "verification_tables": {
                            key: [value] for key, value in ENTRA_DIAGNOSTIC_CATEGORY_TABLES.items()
                        },
                        "categories_readable": None,
                        "category_contract_source": (
                            "Microsoft Entra diagnostic log options"
                        ),
                        "runtime_category_inventory_required": False,
                        "runtime_category_inventory_read": False,
                        "category_contract_valid": True,
                        "settings_inventory_valid": (
                            settings_inventory_valid
                        ),
                        "routing_evidence_complete": (
                            routing_evidence_complete
                        ),
                        "settings_inventory_well_formed": (
                            settings_inventory_well_formed
                        ),
                        "malformed_setting_record_count": (
                            malformed_setting_record_count
                        ),
                        "settings_partial": settings_partial,
                        "categories_partial": False,
                        "required_categories": required_categories,
                        "supported_categories": sorted(
                            supported_category_names
                        ),
                        "unsupported_categories": unsupported_categories,
                        "category_destinations": category_destinations,
                        "category_workspace_ids": category_workspace_ids,
                        "category_included_workspace_ids": (
                            category_included_workspace_ids
                        ),
                        "category_unverified_routes": (
                            category_unverified_routes
                        ),
                        "missing_categories": missing_categories,
                        "entra_workspace_ids": entra_workspace_ids,
                        "foundry_audit_workspace_ids": sorted(
                            foundry_audit_workspace_ids,
                            key=str.lower,
                        ),
                        "foundry_alignment_unresolved_scopes": sorted(
                            foundry_alignment_unresolved_scopes,
                            key=str.lower,
                        ),
                        "aligned_workspace_ids": aligned_workspace_ids,
                        "split_workspace_supported": True,
                        "graph_evidence_separate": True,
                    },
                )
            ],
            references=[
                "https://learn.microsoft.com/entra/identity/monitoring-health/concept-diagnostic-settings-logs-options",
                "https://github.com/Azure/azure-rest-api-specs/blob/main/specification/azureactivedirectory/resource-manager/Microsoft.Aadiam/AzureActiveDirectory/stable/2017-04-01/azureactivedirectory.json",
                "https://learn.microsoft.com/azure/sentinel/extend-sentinel-across-workspaces-tenants",
            ],
            tags=["monitoring", "entra", "identity-logging"],
        )
    ]

    ingestion = snapshot.get("sentinel", {}).get(
        "entra_ingestion",
        {},
    ) or {}
    expected_tables = ENTRA_DIAGNOSTIC_CATEGORY_TABLES
    category_ingestion: dict[str, dict[str, Any]] = {}
    matched_rows: list[dict[str, Any]] = []
    any_configured_category = False
    any_unknown = (
        settings_partial
        or not routing_evidence_complete
        or not tenant_id
    )
    any_unverified = False
    verified_categories: list[str] = []
    tables_by_workspace = snapshot.get("sentinel", {}).get(
        "tables",
        {},
    ) or {}
    entra_routes = snapshot.get("monitor", {}).get(
        "entra_routes",
        [],
    ) or []

    for category in required_categories:
        table_name = expected_tables[category]
        destinations = category_destinations.get(category, [])
        workspace_ids = category_workspace_ids.get(category, [])
        included_ids = category_included_workspace_ids.get(
            category,
            [],
        )
        alternate_destinations = [
            destination
            for destination in destinations
            if destination.get("destination_type")
            != "Log Analytics workspace"
        ]
        if category in unsupported_categories:
            category_ingestion[category] = {
                "status": "UNSUPPORTED",
                "expected_table": table_name,
                "configured_workspace_ids": workspace_ids,
                "included_workspace_ids": included_ids,
                "destinations": [],
                "matching_rows": None,
            }
            any_unverified = True
            continue
        if not routing_evidence_complete:
            category_ingestion[category] = {
                "status": "ROUTING_EVIDENCE_UNAVAILABLE_OR_PARTIAL",
                "expected_table": table_name,
                "configured_workspace_ids": workspace_ids,
                "included_workspace_ids": included_ids,
                "destinations": [
                    {
                        "setting_id": destination.get("setting_id"),
                        "destination_type": destination.get(
                            "destination_type"
                        ),
                        "workspace_id": destination.get("destination"),
                        "status": (
                            "ROUTING_EVIDENCE_UNAVAILABLE_OR_PARTIAL"
                        ),
                        "matching_rows": None,
                    }
                    for destination in destinations
                ],
                "matching_rows": None,
            }
            any_unknown = True
            continue
        if not destinations:
            category_ingestion[category] = {
                "status": "NOT_CONFIGURED",
                "expected_table": table_name,
                "configured_workspace_ids": [],
                "included_workspace_ids": [],
                "destinations": [],
                "matching_rows": None,
            }
            any_unverified = True
            continue
        any_configured_category = True
        category_rows: list[dict[str, Any]] = []
        destination_evidence: list[dict[str, Any]] = []
        workspace_setting_ids: dict[str, set[str]] = {}
        for destination in destinations:
            if (
                destination.get("destination_type")
                != "Log Analytics workspace"
            ):
                continue
            workspace_id = str(destination.get("destination") or "")
            setting_id = str(destination.get("setting_id") or "")
            if workspace_id and setting_id:
                workspace_setting_ids.setdefault(
                    _normalized_resource_id(workspace_id),
                    set(),
                ).add(_normalized_resource_id(setting_id))
        for destination in destinations:
            destination_type = str(
                destination.get("destination_type") or ""
            )
            setting_id = str(destination.get("setting_id") or "")
            workspace_id = str(destination.get("destination") or "")
            destination_result: dict[str, Any] = {
                "setting_id": setting_id,
                "destination_type": destination_type,
                "workspace_id": workspace_id or None,
                "status": None,
                "matching_rows": None,
                "aggregate_query_state": "NOT_APPLICABLE",
                "aggregate_query_attempted": False,
                "aggregate_query_completed": False,
                "aggregate_query_executed": False,
                "aad_tenant_id_filter_used": False,
            }
            if destination_type != "Log Analytics workspace":
                destination_result["status"] = (
                    "ALTERNATE_SINK_CONFIGURED"
                )
                destination_evidence.append(destination_result)
                continue
            if not setting_id:
                destination_result["status"] = (
                    "SETTING_ID_UNREPORTED"
                )
                destination_evidence.append(destination_result)
                any_unknown = True
                continue
            if not _is_workspace_resource_id(workspace_id):
                destination_result["status"] = (
                    "MALFORMED_WORKSPACE_DESTINATION"
                )
                destination_evidence.append(destination_result)
                any_unknown = True
                continue
            if len(
                workspace_setting_ids.get(
                    _normalized_resource_id(workspace_id),
                    set(),
                )
            ) > 1:
                destination_result["status"] = (
                    "AMBIGUOUS_ROUTE_ATTRIBUTION"
                )
                destination_evidence.append(destination_result)
                any_unverified = True
                continue
            exact_routes = [
                route
                for route in entra_routes
                if isinstance(route, dict)
                if _normalized_resource_id(route.get("setting_id"))
                == _normalized_resource_id(setting_id)
                and _normalized_resource_id(route.get("workspace_id"))
                == _normalized_resource_id(workspace_id)
                and category.lower()
                in {
                    str(item).lower()
                    for item in route.get("enabled_categories", [])
                    if item
                }
            ]
            if len(exact_routes) != 1:
                destination_result["status"] = "ROUTE_UNRESOLVED"
                destination_evidence.append(destination_result)
                any_unknown = True
                continue
            route = exact_routes[0]
            route_status = str(
                route.get("destination_status") or "UNREPORTED"
            ).upper()
            destination_result["route_status"] = route_status
            destination_result["route_reason"] = route.get(
                "destination_reason"
            )
            if route_status != "INCLUDED":
                destination_result["status"] = route_status
                destination_evidence.append(destination_result)
                any_unknown = True
                continue
            if not tenant_id:
                destination_result["status"] = "TENANT_ID_UNAVAILABLE"
                destination_evidence.append(destination_result)
                any_unknown = True
                continue
            tables = _mapping_value(tables_by_workspace, workspace_id)
            (
                table_index,
                table_inventory_well_formed,
                malformed_table_record_count,
            ) = _validated_log_table_index(tables)
            destination_result["malformed_table_record_count"] = (
                malformed_table_record_count
            )
            if not table_inventory_well_formed or _has_gap(
                snapshot,
                "Log Analytics Tables",
                workspace_id,
            ):
                destination_result["status"] = (
                    "TABLE_INVENTORY_UNREADABLE_OR_PARTIAL"
                )
                destination_evidence.append(destination_result)
                any_unknown = True
                continue
            table = table_index.get(table_name.lower())
            if table is None:
                destination_result["status"] = "TABLE_NOT_AVAILABLE"
                destination_evidence.append(destination_result)
                any_unverified = True
                continue
            table_plan = str(
                (table.get("properties", {}) or {}).get("plan")
                or "Unreported"
            )
            destination_result["table_plan"] = table_plan
            if table_plan.lower() != "analytics":
                destination_result["status"] = (
                    "QUERY_NOT_ATTEMPTED_FOR_TABLE_PLAN"
                )
                destination_evidence.append(destination_result)
                any_unverified = True
                continue
            rows = _mapping_value(ingestion, workspace_id)
            query_execution = _query_execution_evidence(
                snapshot,
                "Microsoft Entra Aggregate Ingestion",
                workspace_id,
            )
            destination_result["aggregate_query_state"] = (
                query_execution["state"]
            )
            destination_result["aggregate_query_attempted"] = (
                query_execution["attempted"]
            )
            destination_result["aggregate_query_completed"] = (
                query_execution["completed"]
            )
            destination_result["aggregate_query_executed"] = (
                query_execution["attempted"]
            )
            destination_result["aad_tenant_id_filter_used"] = (
                query_execution["attempted"]
            )
            if query_execution["state"] != "COMPLETED":
                destination_result["status"] = (
                    "QUERY_NOT_ATTEMPTED"
                    if query_execution["state"] == "NOT_ATTEMPTED"
                    else "QUERY_UNAVAILABLE_OR_PARTIAL"
                )
                destination_evidence.append(destination_result)
                any_unknown = True
                continue
            if not _aggregate_rows_well_formed(
                rows,
                source_id_field="SourceTenantId",
            ):
                destination_result["status"] = (
                    "QUERY_UNAVAILABLE_OR_PARTIAL"
                )
                destination_evidence.append(destination_result)
                any_unknown = True
                continue
            exact_rows = [
                row
                for row in rows
                if isinstance(row, dict)
                and tenant_id
                and str(row.get("SourceTenantId") or "").strip()
                and str(row.get("SourceTenantId") or "").lower()
                == tenant_id.lower()
                and str(row.get("SourceTable") or "").lower()
                == table_name.lower()
            ]
            destination_rows = [row for row in exact_rows if _positive_event_count(row)]
            destination_result["matching_rows"] = destination_rows
            if destination_rows:
                destination_result["status"] = "VERIFIED"
                category_rows.extend(destination_rows)
            elif exact_rows:
                destination_result["zero_count_rows"] = exact_rows
                destination_result["status"] = "MEASURED_ZERO"
                any_unverified = True
            else:
                destination_result["status"] = (
                    "NO_RECENT_EXACT_ROWS"
                )
                any_unverified = True
            destination_evidence.append(destination_result)

        log_analytics_results = [
            item
            for item in destination_evidence
            if item.get("destination_type")
            == "Log Analytics workspace"
        ]
        measured_or_bounded_statuses = {
            "VERIFIED",
            "MEASURED_ZERO",
            "NO_RECENT_EXACT_ROWS",
            "TABLE_NOT_AVAILABLE",
            "QUERY_NOT_ATTEMPTED_FOR_TABLE_PLAN",
            "AMBIGUOUS_ROUTE_ATTRIBUTION",
        }
        category_unknown = any(
            str(item.get("status")) not in measured_or_bounded_statuses
            for item in log_analytics_results
        )
        if category_unknown:
            category_status = "UNKNOWN"
            any_unknown = True
        elif log_analytics_results and all(
            item.get("status") == "VERIFIED"
            for item in log_analytics_results
        ):
            category_status = "VERIFIED"
            verified_categories.append(category)
            matched_rows.extend(category_rows)
        elif not log_analytics_results:
            category_status = "ALTERNATE_SINK_NOT_QUERIED"
            any_unverified = True
        elif len(log_analytics_results) == 1:
            category_status = str(log_analytics_results[0].get("status"))
            any_unverified = True
        elif all(
            item.get("status") == "AMBIGUOUS_ROUTE_ATTRIBUTION"
            for item in log_analytics_results
        ):
            category_status = "AMBIGUOUS_ROUTE_ATTRIBUTION"
            any_unverified = True
        else:
            category_status = "PARTIALLY_VERIFIED"
            any_unverified = True
        category_ingestion[category] = {
            "status": category_status,
            "expected_table": table_name,
            "configured_workspace_ids": workspace_ids,
            "included_workspace_ids": included_ids,
            "alternate_destinations": alternate_destinations,
            "destinations": destination_evidence,
            "matching_rows": None if category_unknown else category_rows,
        }
    configured_supported_categories = [
        category
        for category in required_categories
        if category not in unsupported_categories
        and category_destinations.get(category)
    ]
    query_destinations_by_route: dict[
        tuple[str, str],
        dict[str, Any],
    ] = {}
    for category in category_ingestion.values():
        for destination in category.get(
            "destinations",
            [],
        ) or []:
            if (
                destination.get("destination_type")
                != "Log Analytics workspace"
                or destination.get("aggregate_query_state")
                == "NOT_APPLICABLE"
            ):
                continue
            key = (
                _normalized_resource_id(
                    destination.get("workspace_id")
                ),
                _normalized_resource_id(
                    destination.get("setting_id")
                ),
            )
            query_destinations_by_route.setdefault(
                key,
                destination,
            )
    applicable_query_destinations = list(
        query_destinations_by_route.values()
    )
    attempted_query_destinations = [
        destination
        for destination in applicable_query_destinations
        if destination.get("aggregate_query_attempted") is True
    ]
    completed_query_destinations = [
        destination
        for destination in applicable_query_destinations
        if destination.get("aggregate_query_completed") is True
    ]
    aggregate_query_attempted = bool(attempted_query_destinations)
    if not applicable_query_destinations:
        aggregate_query_state = "NOT_APPLICABLE" if routing_evidence_complete else "NOT_ATTEMPTED"
    elif len(completed_query_destinations) == len(
        applicable_query_destinations
    ):
        aggregate_query_state = "COMPLETED"
    elif completed_query_destinations:
        aggregate_query_state = "PARTIAL"
    elif attempted_query_destinations:
        aggregate_query_state = (
            "FAILED"
            if all(
                str(
                    destination.get(
                        "aggregate_query_state"
                    )
                    or ""
                ).upper()
                == "FAILED"
                for destination in attempted_query_destinations
            )
            else "PARTIAL"
        )
    else:
        aggregate_query_state = "NOT_ATTEMPTED"
    aggregate_query_completed = (
        aggregate_query_state == "COMPLETED"
    )
    aad_tenant_id_filter_planned = bool(
        tenant_id
        and any(category_workspace_ids.values())
    )
    if not any_configured_category:
        ingestion_status = (
            ControlStatus.NOT_APPLICABLE
            if routing_evidence_complete
            else ControlStatus.UNKNOWN
        )
        ingestion_severity = (
            Severity.INFO
            if ingestion_status == ControlStatus.NOT_APPLICABLE
            else Severity.MEDIUM
        )
    elif any_unknown:
        ingestion_status = ControlStatus.UNKNOWN
        ingestion_severity = Severity.HIGH
    elif (
        aggregate_query_completed and routing_evidence_complete
        and any(
            destination["status"] == "NO_RECENT_EXACT_ROWS"
            for category in category_ingestion.values()
            for destination in category["destinations"]
        ) and all(
            category["destinations"] and all(
                dest["status"] in {"VERIFIED", "NO_RECENT_EXACT_ROWS"}
                for dest in category["destinations"]
            ) for category in category_ingestion.values() if category["status"] != "NOT_CONFIGURED"
        )
    ):
        ingestion_status = ControlStatus.INFO
        ingestion_severity = Severity.INFO
    elif (
        routing_status != ControlStatus.PASS
        or any_unverified
        or len(verified_categories)
        != len(configured_supported_categories)
    ):
        ingestion_status = ControlStatus.REVIEW
        ingestion_severity = Severity.MEDIUM
    else:
        ingestion_status = ControlStatus.PASS
        ingestion_severity = Severity.INFO
    if aggregate_query_state == "COMPLETED":
        aggregate_summary = (
            "Aggregate Entra rows were restricted to the active tenant by "
            "AADTenantId, and every applicable destination query completed."
        )
    elif aggregate_query_state == "PARTIAL":
        aggregate_summary = (
            (
                "Some exact-tenant Entra aggregate destinations completed "
                "while others remained incomplete; retained positive rows "
                "are partial evidence."
            )
            if completed_query_destinations
            else (
                "Exact-tenant Entra aggregate routes were attempted, but no "
                "applicable destination query completed; no successful "
                "destination result was inferred."
            )
        )
    elif aggregate_query_state == "FAILED":
        aggregate_summary = (
            "The exact-tenant Entra aggregate query was attempted but did "
            "not complete because it failed."
        )
    elif not routing_evidence_complete:
        aggregate_summary = (
            "Microsoft Entra routing/settings evidence was incomplete, so "
            "aggregate-query applicability was not established."
        )
    elif aggregate_query_state == "NOT_ATTEMPTED":
        aggregate_summary = (
            "Applicable exact-tenant Entra aggregate routes were identified, "
            "but no query was attempted."
        )
    else:
        aggregate_summary = (
            "No applicable Entra aggregate query was attempted because no "
            "eligible Log Analytics destination existed; routing evidence "
            "was evaluated without claiming measured ingestion."
        )
    findings.append(
        Finding(
            finding_id=_id("entra-ingestion", tenant_id),
            control="Identity logging",
            title="Microsoft Entra source-specific aggregate ingestion",
            status=ingestion_status,
            severity=ingestion_severity,
            scope=tenant_scope,
            recommendation=(
                "Verify normal identity activity reaches each configured category. Quiet "
                "workloads can produce no recent rows; investigate with exact AADTenantId "
                "filters rather than crediting arbitrary workspace traffic."
            ),
            evidence=[
                _obs(
                    snapshot,
                    aggregate_summary,
                    "Aggregate-only Log Analytics query",
                    {
                        "category_ingestion": category_ingestion,
                        "verified_categories": sorted(
                            verified_categories
                        ),
                        "configured_supported_categories": (
                            configured_supported_categories
                        ),
                        "matching_rows": (
                            matched_rows
                            if matched_rows
                            else None
                        ),
                        "routing_partial": (
                            settings_partial
                            or not routing_evidence_complete
                        ),
                        "tenant_id_available": bool(tenant_id),
                        "aggregate_query_attempted": (
                            aggregate_query_attempted
                        ),
                        "aggregate_query_completed": (
                            aggregate_query_completed
                        ),
                        "aggregate_query_state": (
                            aggregate_query_state
                        ),
                        "aggregate_query_executed": (
                            aggregate_query_attempted
                        ),
                        "executed_query_destination_count": len(
                            attempted_query_destinations
                        ),
                        "completed_query_destination_count": len(
                            completed_query_destinations
                        ),
                        "applicable_query_destination_count": len(
                            applicable_query_destinations
                        ),
                        "aad_tenant_id_filter_planned": (
                            aad_tenant_id_filter_planned
                        ),
                        "aad_tenant_id_filter_used": (
                            aggregate_query_attempted
                        ),
                        "workspace_tenant_id_filter_used": False,
                        "event_payload_collected": False,
                    },
                )
            ],
            references=[
                "https://learn.microsoft.com/entra/identity/monitoring-health/concept-diagnostic-settings-logs-options"
            ],
            tags=["monitoring", "entra", "ingestion"],
        )
    )
    return findings


def _evaluate_foundry_application_observability(
    snapshot: dict[str, Any],
) -> list[Finding]:
    ai_details = snapshot.get("ai_details", {}) or {}
    links = ai_details.get("app_insights_links", []) or []
    connection_issues = ai_details.get(
        "app_insights_connection_issues",
        [],
    ) or []
    component_index = {
        _normalized_resource_id(key): value
        for key, value in (
            ai_details.get("app_insights_components", {}) or {}
        ).items()
    }
    sentinel = snapshot.get("sentinel", {}) or {}
    tables_by_workspace = sentinel.get("tables", {}) or {}
    ingestion_by_workspace = sentinel.get(
        "app_insights_ingestion",
        {},
    ) or {}
    diagnostics = snapshot.get("monitor", {}).get(
        "diagnostic_settings",
        {},
    ) or {}
    diagnostic_categories = snapshot.get("monitor", {}).get(
        "diagnostic_categories",
        {},
    ) or {}
    findings: list[Finding] = []
    accounts = {
        _normalized_resource_id(resource.get("id")): resource
        for resource in snapshot.get("resources", []) or []
        if str(resource.get("type", "")).lower()
        == "microsoft.cognitiveservices/accounts"
        and str(resource.get("kind", "")).lower() == "aiservices"
    }
    projects = [
        resource
        for resource in snapshot.get("resources", []) or []
        if str(resource.get("type", "")).lower()
        == "microsoft.cognitiveservices/accounts/projects"
    ]
    connections_partial = _has_gap(
        snapshot,
        "Foundry App Insights Connections",
    )
    components_partial = _has_gap(
        snapshot,
        "Application Insights Components",
    )

    for account_id, account in accounts.items():
        account_links = [
            link
            for link in links
            if _normalized_resource_id(link.get("account_id"))
            == account_id
            and link.get("connection_scope") == "account"
        ]
        account_target_keys = {
            (
                _normalized_resource_id(link.get("component_id")),
                _normalized_resource_id(link.get("workspace_id")),
            )
            for link in account_links
            if link.get("component_id")
        }
        account_connection_issues = [
            issue
            for issue in connection_issues
            if isinstance(issue, dict)
            and issue.get("connection_scope") == "account"
            and _normalized_resource_id(issue.get("scope_id"))
            == account_id
        ]
        account_links_ambiguous = (
            len(account_links) > 1
            or len(account_target_keys) > 1
            or bool(account_connection_issues)
        )
        if connections_partial or components_partial:
            status = ControlStatus.UNKNOWN
            severity = Severity.MEDIUM
        elif not account_links:
            status = ControlStatus.REVIEW
            severity = Severity.LOW
        elif account_links_ambiguous:
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
        elif any(
            link.get("component_readable")
            and link.get("workspace_status") == "INCLUDED"
            for link in account_links
        ):
            status = ControlStatus.PASS
            severity = Severity.INFO
        else:
            status = ControlStatus.UNKNOWN
            severity = Severity.MEDIUM
        findings.append(
            Finding(
                finding_id=_id("foundry-account-appinsights", account_id),
                control="Foundry application observability",
                title=(
                    "Foundry account Application Insights connection: "
                    f"{account.get('name')}"
                ),
                status=status,
                severity=severity,
                scope=str(account.get("id")),
                subscription_id=account.get("subscriptionId"),
                resource_id=str(account.get("id")),
                recommendation=(
                    "Keep only approved Application Insights connections. An account "
                    "connection with isSharedToAll is a candidate for projects, not proof "
                    "that any project or agent uses it."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Safe account connection metadata was inspected without target or credential values.",
                        "Azure Resource Graph Foundry connection projection",
                        {
                            "connections": account_links,
                            "connection_collection_partial": (
                                connections_partial
                            ),
                            "component_collection_partial": (
                                components_partial
                            ),
                            "shared_candidate_only": any(
                                link.get("is_shared_to_all") is True
                                for link in account_links
                            ),
                            "ambiguous_connection_targets": (
                                account_links_ambiguous
                            ),
                            "unresolved_connection_records": (
                                account_connection_issues
                            ),
                            "configuration_check_only": True,
                            "project_ingestion_evaluated": False,
                            "component_ids": sorted(
                                {
                                    str(link.get("component_id"))
                                    for link in account_links
                                    if link.get("component_id")
                                },
                                key=str.lower,
                            ),
                            "workspace_ids": sorted(
                                {
                                    str(link.get("workspace_id"))
                                    for link in account_links
                                    if link.get("workspace_id")
                                },
                                key=str.lower,
                            ),
                            "target_collected": False,
                            "credentials_collected": False,
                        },
                    )
                ],
                references=[
                    "https://github.com/microsoft-foundry/foundry-samples/tree/main/infrastructure/infrastructure-setup-bicep/41-standard-agent-setup"
                ],
                tags=["foundry", "application-insights", "connection"],
            )
        )

    for project in projects:
        project_id = str(project.get("id") or "")
        account_id = _account_scope_for_evaluation(project_id)
        direct_links = [
            link
            for link in links
            if _normalized_resource_id(link.get("project_id"))
            == _normalized_resource_id(project_id)
        ]
        shared_candidates = [
            link
            for link in links
            if _normalized_resource_id(link.get("account_id"))
            == _normalized_resource_id(account_id)
            and link.get("connection_scope") == "account"
            and link.get("is_shared_to_all") is True
        ]
        project_connection_issues = [
            issue
            for issue in connection_issues
            if isinstance(issue, dict)
            and issue.get("connection_scope") == "project"
            and _normalized_resource_id(issue.get("scope_id"))
            == _normalized_resource_id(project_id)
        ]
        candidate_links = direct_links or shared_candidates
        candidate_target_keys = {
            (
                _normalized_resource_id(link.get("component_id")),
                _normalized_resource_id(link.get("workspace_id")),
            )
            for link in candidate_links
            if link.get("component_id")
        }
        ambiguous_links = (
            len(candidate_links) > 1
            or len(candidate_target_keys) > 1
            or bool(project_connection_issues)
        )
        effective_links = (
            candidate_links if not ambiguous_links else []
        )
        selected_link = effective_links[0] if effective_links else {}
        component_id = str(selected_link.get("component_id") or "")
        workspace_id = str(selected_link.get("workspace_id") or "")
        component = component_index.get(
            _normalized_resource_id(component_id),
        )
        workspace_rows = _mapping_value(
            ingestion_by_workspace,
            workspace_id,
        )
        selected_link_in_scope = bool(
            selected_link
            and selected_link.get("component_readable")
            and selected_link.get("component_in_scope")
            and selected_link.get("workspace_status") == "INCLUDED"
        )
        query_execution = (
            _query_execution_evidence(
                snapshot,
                "Application Insights Aggregate Ingestion",
                workspace_id,
            )
            if workspace_id
            else {
                "state": "NOT_ATTEMPTED",
                "attempted": False,
                "completed": False,
                "request_record_count": 0,
                "retained_row_count": 0,
                "gap_count": 0,
            }
        )
        query_partial = query_execution["state"] == "PARTIAL"
        project_audit_workspaces = {
            parsed[0]
            for destination in _routed_category_destinations(
                _mapping_value(diagnostics, project_id) or [],
                "Audit",
                _mapping_value(diagnostic_categories, project_id),
            )
            if destination.get("destination_type")
            == "Log Analytics workspace"
            and (
                parsed := _parse_workspace_id_for_evaluation(
                    destination.get("destination")
                )
            )
        }
        account_audit_workspaces = {
            parsed[0]
            for destination in _routed_category_destinations(
                _mapping_value(diagnostics, account_id or "") or [],
                "Audit",
                _mapping_value(
                    diagnostic_categories,
                    account_id or "",
                ),
            )
            if destination.get("destination_type")
            == "Log Analytics workspace"
            and (
                parsed := _parse_workspace_id_for_evaluation(
                    destination.get("destination")
                )
            )
        }
        foundry_audit_workspaces = (
            project_audit_workspaces or account_audit_workspaces
        )
        split_workspace = bool(
            workspace_id
            and foundry_audit_workspaces
            and _normalized_resource_id(workspace_id)
            not in {
                _normalized_resource_id(item)
                for item in foundry_audit_workspaces
            }
        )
        workspace_tables = _mapping_value(
            tables_by_workspace,
            workspace_id,
        )
        (
            workspace_table_index,
            table_inventory_well_formed,
            malformed_table_record_count,
        ) = _validated_log_table_index(workspace_tables)
        table_metadata_partial = bool(
            workspace_id
            and _has_gap(
                snapshot,
                "Log Analytics Tables",
                workspace_id,
            )
        )
        table_metadata_readable = (
            table_inventory_well_formed
            and not table_metadata_partial
        )
        eligible_app_tables = {
            name
            for name, table in workspace_table_index.items()
            if name in {
                item.lower()
                for item in APPLICATION_INSIGHTS_TABLES
            }
            and str(
                (table.get("properties", {}) or {}).get("plan") or ""
            ).lower()
            == "analytics"
        }
        workspace_rows_readable = _aggregate_rows_well_formed(
            workspace_rows,
            source_id_field="SourceResourceId",
        )
        component_rows = [
            row
            for row in workspace_rows
            if isinstance(row, dict)
            and _normalized_resource_id(
                row.get("SourceResourceId")
            )
            == _normalized_resource_id(component_id)
            and str(row.get("SourceTable") or "").lower()
            in eligible_app_tables
        ] if workspace_rows_readable else []
        matching_rows = [row for row in component_rows if _positive_event_count(row)]
        aggregate_query_state = (
            "TABLE_METADATA_UNREADABLE_OR_PARTIAL"
            if not table_metadata_readable
            else (
                "NOT_ATTEMPTED_NO_ELIGIBLE_ANALYTICS_TABLES"
                if not eligible_app_tables
                else (
                    query_execution["state"]
                    if query_execution["state"] != "COMPLETED"
                    else "MALFORMED_COMPLETE_RESULT"
                    if not workspace_rows_readable
                    else (
                        "POSITIVE_EXACT_ROWS"
                        if matching_rows
                        else "MEASURED_ZERO"
                        if component_rows
                        else "NO_RECENT_EXACT_ROWS"
                    )
                )
            )
        )
        content_table = workspace_table_index.get("appgenaicontent")
        if connections_partial or components_partial:
            status = ControlStatus.UNKNOWN
            severity = Severity.MEDIUM
        elif not effective_links:
            status = (
                ControlStatus.REVIEW
                if ambiguous_links or candidate_links
                else ControlStatus.REVIEW
            )
            severity = Severity.MEDIUM
        elif not direct_links:
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
        elif not component or not workspace_id:
            status = ControlStatus.UNKNOWN
            severity = Severity.MEDIUM
        elif not selected_link_in_scope:
            status = ControlStatus.UNKNOWN
            severity = Severity.MEDIUM
        elif not table_metadata_readable:
            status = ControlStatus.UNKNOWN
            severity = Severity.MEDIUM
        elif not eligible_app_tables:
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
        elif (
            query_execution["state"] != "COMPLETED"
            or not workspace_rows_readable
        ):
            status = ControlStatus.UNKNOWN
            severity = Severity.MEDIUM
        elif split_workspace or aggregate_query_state == "MEASURED_ZERO":
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
        elif not matching_rows:
            status = ControlStatus.INFO
            severity = Severity.INFO
        else:
            status = ControlStatus.PASS
            severity = Severity.INFO
        findings.append(
            Finding(
                finding_id=_id("foundry-project-appinsights", project_id),
                control="Foundry application observability",
                title=(
                    "Foundry project Application Insights: "
                    f"{project.get('name')}"
                ),
                status=status,
                severity=severity,
                scope=project_id,
                subscription_id=project.get("subscriptionId"),
                resource_id=project_id,
                recommendation=(
                    "Connect an approved Application Insights component for project "
                    "tracing. Treat account-shared connections as candidates until project "
                    "use is confirmed. Review split-workspace correlation rather than "
                    "treating it as failure. Minimize trace content, protect AppGenAIContent "
                    "when present, and set approved access and retention before content capture."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Project/account connection metadata, exact component/workspace IDs, table metadata, and content-free aggregates were correlated.",
                        "Foundry connection metadata and aggregate-only Application Insights query",
                        {
                            "direct_project_connections": direct_links,
                            "shared_account_candidates": shared_candidates,
                            "ambiguous_or_conflicting_links": (
                                ambiguous_links
                            ),
                            "unresolved_connection_records": (
                                project_connection_issues
                            ),
                            "candidate_target_count": len(
                                candidate_target_keys
                            ),
                            "selected_component_id": component_id or None,
                            "component": component,
                            "workspace_id": workspace_id or None,
                            "foundry_audit_workspace_ids": sorted(
                                foundry_audit_workspaces,
                                key=str.lower,
                            ),
                            "split_workspace": split_workspace,
                            "split_workspace_supported": True,
                            "matching_component_rows": (
                                None
                                if not workspace_rows_readable
                                or not query_execution["completed"]
                                else matching_rows
                            ),
                            "zero_component_rows": [
                                row for row in component_rows if not _positive_event_count(row)
                            ] if query_execution["completed"] else [],
                            "eligible_analytics_tables": sorted(
                                eligible_app_tables
                            ),
                            "aggregate_query_state": (
                                aggregate_query_state
                            ),
                            "query_partial": query_partial,
                            "query_attempted": query_execution[
                                "attempted"
                            ],
                            "query_completed": query_execution[
                                "completed"
                            ],
                            "query_request_record_count": (
                                query_execution[
                                    "request_record_count"
                                ]
                            ),
                            "selected_link_in_scope": (
                                selected_link_in_scope
                            ),
                            "table_metadata_readable": (
                                table_metadata_readable
                            ),
                            "table_metadata_partial": (
                                table_metadata_partial
                            ),
                            "malformed_table_record_count": (
                                malformed_table_record_count
                            ),
                            "connection_collection_partial": (
                                connections_partial
                            ),
                            "component_collection_partial": (
                                components_partial
                            ),
                            "app_gen_ai_content_table_present": (
                                content_table is not None
                                if table_metadata_readable
                                else None
                            ),
                            "app_gen_ai_content_protection_level": (
                                (content_table or {}).get(
                                    "properties",
                                    {},
                                ).get("protectionLevel")
                            ),
                            "app_gen_ai_content_queried": False,
                            "app_gen_ai_content_protection_complete": False,
                            "legacy_or_opted_out_content_may_exist_elsewhere": True,
                            "sdk_content_capture_state": "UNVERIFIED",
                            "project_trace_use_proven": False,
                            "prompt_or_response_collected": False,
                            "custom_dimensions_collected": False,
                            "connection_target_collected": False,
                            "connection_credentials_collected": False,
                        },
                    ),
                    _inf(
                        snapshot,
                        "Component-level aggregate telemetry cannot prove which project, agent, or prompt produced the rows.",
                        "AIxSec Application Insights attribution boundary",
                    ),
                ],
                references=[
                    "https://learn.microsoft.com/azure/foundry/observability/how-to/trace-agent-setup",
                    "https://learn.microsoft.com/azure/azure-monitor/app/protect-sensitive-content",
                    "https://learn.microsoft.com/azure/sentinel/extend-sentinel-across-workspaces-tenants",
                ],
                tags=[
                    "foundry",
                    "application-insights",
                    "tracing",
                    "privacy",
                ],
            )
        )
    return findings


def _evaluate_sentinel(snapshot: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    sentinel = snapshot.get("sentinel", {}) or {}
    workspaces = sentinel.get("workspaces", {}) or {}
    routes = sentinel.get("routes", []) or []
    inventory_incomplete = any(
        "AI Resource Inventory" in components
        for components in snapshot.get("metadata", {}).get("incomplete_inventory", {}).values()
    )
    if not workspaces:
        findings.append(
            Finding(
                finding_id="sentinel-workspaces-none",
                control="Microsoft Sentinel",
                title=(
                    "AI resource discovery was incomplete; Log Analytics destinations are unknown"
                    if inventory_incomplete else
                    "No readable Log Analytics workspace was available for Sentinel assessment"
                ),
                status=ControlStatus.UNKNOWN,
                severity=Severity.HIGH,
                scope=f"/tenants/{snapshot.get('metadata', {}).get('tenant_id', 'unknown')}",
                recommendation=(
                    "Retry AI Resource Inventory, then recheck diagnostic routes and Sentinel destinations."
                    if inventory_incomplete else
                    "Confirm whether AI and identity telemetry is intentionally routed to Microsoft "
                    "Sentinel, another SIEM, or neither. Grant read/query access only to the approved "
                    "workspace and rerun."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Missing resource scopes prevented complete workspace discovery."
                        if inventory_incomplete else "No workspace configuration was readable in the Sentinel collection.",
                        "Microsoft.OperationalInsights/workspaces",
                        {"inventory_incomplete": True} if inventory_incomplete else {},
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
        route_data = {
            "workspace_id": workspace_id,
            "diagnostic_setting_id": route.get("setting_id"),
            "destination_status": route.get("destination_status"),
            "destination_reason": route.get("destination_reason"),
            "external_destination": route.get("external_destination"),
            "enabled_categories": route.get(
                "enabled_categories",
                [],
            ),
            "enabled_category_groups": route.get(
                "enabled_category_groups",
                [],
            ),
        }
        route_data["route_outcome"] = _sentinel_route_outcome(
            route_data,
            ControlStatus.UNKNOWN,
        )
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
                        route_data,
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
        onboarding_unverified = onboarding is None or _has_gap(snapshot, "Microsoft Sentinel Onboarding", workspace_id)
        if not onboarded and onboarding_unverified:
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
            onboarding_partial = inventory_incomplete and not workspace_routes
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
        if onboarded or (onboarding_unverified and connectors):
            findings.extend(
                _evaluate_sentinel_connectors(
                    snapshot,
                    workspace_id,
                    workspace,
                    connectors,
                    health,
                )
            )
        if onboarded or (onboarding_unverified and rules):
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
    health_query = _query_execution_evidence(
        snapshot,
        "Microsoft Sentinel Health",
        workspace_id,
    )
    malformed_health_record_count = sum(
        not isinstance(row, dict) for row in health or []
    )
    connector_health: list[dict[str, Any]] = []
    failure_count = 0
    invalid_health_rows: list[dict[str, Any]] = []
    if connectors is None:
        status = ControlStatus.UNKNOWN
        severity = Severity.HIGH
        kinds: list[str] = []
        health_rows: list[dict[str, Any]] = []
        connector_inventory_state = (
            "PARTIAL"
            if connector_partial
            else "UNAVAILABLE"
        )
    else:
        connector_inventory_state = (
            "PARTIAL_WITH_VALID_ROWS"
            if connector_partial and connectors
            else "PARTIAL_EMPTY"
            if connector_partial
            else "COMPLETE_NONEMPTY"
            if connectors
            else "COMPLETE_EMPTY"
        )
        kinds = sorted({str(item.get("kind") or item.get("name")) for item in connectors})
        connector_health = [
            {
                "connector_id": item.get("id"),
                "connector_name": item.get("name"),
                "connector_kind": item.get("kind"),
                "health_rows": _matching_sentinel_health_resource(
                    item,
                    health or [],
                    expected_resource_type="data connector",
                    expected_operations={
                        "data fetch status change",
                        "data fetch failure summary",
                    },
                ),
            }
            for item in connectors
        ]
        health_rows = [
            row
            for item in connector_health
            for row in item["health_rows"]
        ]
        invalid_health_rows = [
            row
            for row in health_rows
            if not _sentinel_health_row_is_well_formed(row)
            and not _sentinel_health_row_is_failure(row)
        ]
        failure_count = sum(
            _sentinel_health_failure_weight(row)
            for row in health_rows
        )
        if failure_count:
            status = ControlStatus.FAIL
            severity = Severity.HIGH
        elif (
            connector_partial
            or health_partial
            or health_query["state"] != "COMPLETED"
        ):
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
        elif health is None:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
        elif malformed_health_record_count:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
        elif invalid_health_rows:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
        elif connectors and all(
            any(
                _sentinel_health_row_is_positive(row)
                for row in item["health_rows"]
            )
            for item in connector_health
        ):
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
                        "connector_count": (
                            len(connectors)
                            if connectors is not None
                            else None
                        ),
                        "connector_inventory_state": (
                            connector_inventory_state
                        ),
                        "connector_kinds": kinds,
                        "health_readable": health is not None,
                        "health_row_count": (
                            len(health_rows)
                            if connectors is not None
                            else None
                        ),
                        "health_failure_count": (
                            sum(
                                _sentinel_health_failure_weight(row)
                                for row in health_rows
                            )
                            if connectors is not None
                            else None
                        ),
                        "health_success_count": (
                            _sum_validated_health_count(
                                health_rows,
                                "SuccessCount",
                            )
                            if connectors is not None
                            else None
                        ),
                        "invalid_health_rows": invalid_health_rows,
                        "malformed_health_record_count": (
                            malformed_health_record_count
                        ),
                        "connector_health_attribution": connector_health,
                        "health_attribution_evaluated": (
                            connectors is not None
                        ),
                        "connector_collection_partial": connector_partial,
                        "health_query_partial": health_partial,
                        "health_query_state": health_query["state"],
                        "health_query_attempted": health_query[
                            "attempted"
                        ],
                        "health_query_completed": health_query[
                            "completed"
                        ],
                        "retained_failure_without_completed_query": bool(
                            failure_count
                            and not health_query["completed"]
                        ),
                        "health_success_requires_completed_query": True,
                        "connector_secrets_collected": False,
                    },
                )
            ],
            references=[REFERENCES[16]["url"]],
            tags=["sentinel", "connectors", "health"],
        )
    ]


def _normalized_route_categories(
    route: dict[str, Any],
) -> set[str]:
    return {
        normalize_diagnostic_category(value)
        for value in (
            route.get("normalized_enabled_categories")
            or route.get("enabled_categories", [])
            or []
        )
        if normalize_diagnostic_category(value)
    }


def _normalized_route_category_groups(
    route: dict[str, Any],
) -> set[str]:
    return {
        normalize_diagnostic_category(value)
        for value in (
            route.get("normalized_enabled_category_groups")
            or route.get("enabled_category_groups", [])
            or []
        )
        if normalize_diagnostic_category(value)
    }


def _route_overlap_evidence(
    route: dict[str, Any],
    routes: list[dict[str, Any]],
    workspace_id: str,
) -> list[dict[str, Any]]:
    source_id = _normalized_resource_id(route.get("source_id"))
    workspace_key = _normalized_resource_id(workspace_id)
    categories = _normalized_route_categories(route)
    groups = _normalized_route_category_groups(route)
    overlaps: list[dict[str, Any]] = []
    for candidate in routes:
        if candidate is route:
            continue
        if (
            _normalized_resource_id(candidate.get("source_id"))
            != source_id
            or _normalized_resource_id(
                candidate.get("workspace_id")
            )
            != workspace_key
        ):
            continue
        candidate_categories = _normalized_route_categories(
            candidate
        )
        candidate_groups = _normalized_route_category_groups(
            candidate
        )
        shared_categories = sorted(
            categories.intersection(candidate_categories)
        )
        if not (
            shared_categories
            or groups
            or candidate_groups
        ):
            continue
        overlaps.append(
            {
                "setting_id": candidate.get("setting_id"),
                "overlapping_categories": shared_categories,
                "category_groups": sorted(candidate_groups),
                "reason": (
                    "CATEGORY_GROUP_MEMBERSHIP_UNRESOLVED"
                    if groups or candidate_groups
                    else "EXPLICIT_CATEGORY_OVERLAP"
                ),
            }
        )
    return overlaps


def _query_execution_evidence(
    snapshot: dict[str, Any],
    component: str,
    scope: str,
) -> dict[str, Any]:
    normalized_scope = _normalized_resource_id(scope)
    records = [
        item
        for item in snapshot.get("sources", []) or []
        if str(item.get("component") or "") == component
        and _normalized_resource_id(item.get("scope"))
        == normalized_scope
        and str(item.get("method") or "").upper() == "POST"
    ]
    gaps = [
        item
        for item in snapshot.get("coverage_gaps", []) or []
        if str(item.get("component") or "") == component
        and _normalized_resource_id(item.get("scope"))
        == normalized_scope
    ]
    attempted = bool(records)
    retained_row_count = sum(
        _validated_event_count(item.get("item_count")) or 0
        for item in records
    )
    partial_gap = any(
        "partial" in str(item.get("error_code") or "").lower()
        or "partial" in str(item.get("reason") or "").lower()
        for item in gaps
    )
    completed = bool(
        attempted
        and any(item.get("complete") is True for item in records)
        and not gaps
    )
    if not attempted:
        state = "NOT_ATTEMPTED"
    elif completed:
        state = "COMPLETED"
    elif partial_gap or retained_row_count > 0:
        state = "PARTIAL"
    else:
        state = "FAILED"
    return {
        "state": state,
        "attempted": attempted,
        "completed": completed,
        "request_record_count": len(records),
        "retained_row_count": retained_row_count,
        "gap_count": len(gaps),
    }


def _queried_resource_aggregate_tables(
    snapshot: dict[str, Any],
    workspace_id: str,
) -> set[str]:
    sentinel = snapshot.get("sentinel", {}) or {}
    explicit = _mapping_value(
        sentinel.get("ingestion_queried_tables", {}) or {},
        workspace_id,
    )
    if isinstance(explicit, list):
        return {
            str(name).strip().casefold()
            for name in explicit
            if isinstance(name, str) and name.strip()
        }
    return set()


def _route_source_category_tables(
    route: dict[str, Any] | None,
) -> dict[str, str]:
    if not route:
        return DIAGNOSTIC_CATEGORY_TABLES
    source_type = str(route.get("source_type") or "").casefold()
    if not source_type:
        return DIAGNOSTIC_CATEGORY_TABLES
    return {
        category: table.casefold()
        for category, table in (
            DIAGNOSTIC_SOURCE_CATEGORY_DEDICATED_TABLES.get(
                source_type,
                {},
            ).items()
        )
    }


def _route_attribution_categories(
    route: dict[str, Any] | None,
) -> set[str]:
    if not route:
        return set()
    return {
        normalize_diagnostic_category(value)
        for value in [
            *(
                route.get("normalized_enabled_categories")
                or route.get("enabled_categories", [])
                or []
            ),
            *(route.get("resolved_group_categories", []) or []),
        ]
        if normalize_diagnostic_category(value)
    }


def _route_destination_mode(route: dict[str, Any]) -> str:
    source_type = str(
        route.get("source_type") or ""
    ).casefold()
    raw_destination_type = route.get(
        "log_analytics_destination_type"
    )
    reported = str(
        route.get("log_analytics_destination_mode") or ""
    ).upper()
    if source_type == (
        "microsoft.machinelearningservices/workspaces"
    ) and raw_destination_type in {None, ""} and reported == (
        "DEFAULT_AZUREDIAGNOSTICS"
    ):
        return "DEFAULT_DEDICATED"
    if (
        isinstance(raw_destination_type, str)
        and raw_destination_type.strip().casefold()
        == "azurediagnostics"
    ):
        return "AZUREDIAGNOSTICS"
    if (
        isinstance(raw_destination_type, str)
        and raw_destination_type.strip().casefold()
        == "dedicated"
    ):
        return "DEDICATED"
    if reported:
        return reported
    if source_type == (
        "microsoft.machinelearningservices/workspaces"
    ):
        return "DEFAULT_DEDICATED"
    return "UNREPORTED"


def _route_table_categories(
    route: dict[str, Any] | None,
    source_table: str,
) -> frozenset[str]:
    normalized_table = str(source_table or "").strip().casefold()
    if not normalized_table:
        return frozenset()
    source_type = (
        str(route.get("source_type") or "").casefold()
        if route
        else ""
    )
    if not source_type:
        return DIAGNOSTIC_TABLE_CATEGORIES.get(
            normalized_table,
            frozenset(),
        )
    return frozenset(
        category
        for category, table in _route_source_category_tables(
            route
        ).items()
        if table == normalized_table
    )


def _route_category_table_candidates(
    route: dict[str, Any],
) -> tuple[
    dict[str, list[str]],
    dict[str, list[str]],
    dict[str, list[str]],
]:
    reported_value = route.get("category_table_candidates")
    reported = (
        {
            str(category): [
                str(table)
                for table in tables or []
                if str(table).strip()
            ]
            for category, tables in reported_value.items()
        }
        if isinstance(reported_value, dict)
        else {}
    )
    source_type = str(route.get("source_type") or "").casefold()
    if not source_type:
        if reported:
            return reported, reported, {}
        categories = [
            str(value)
            for value in [
                *(route.get("enabled_categories", []) or []),
                *(
                    route.get("resolved_group_categories", [])
                    or []
                ),
            ]
            if normalize_diagnostic_category(value)
        ]
        mode = _route_destination_mode(route)
        route_source_id = str(route.get("source_id") or "")
        route_subscription_id = _subscription_id(
            route_source_id
        )
        is_subscription_route = bool(
            route_subscription_id
            and route_source_id.strip().rstrip("/").casefold()
            == f"/subscriptions/{route_subscription_id}".casefold()
        )
        effective = {}
        for category in categories:
            dedicated = DIAGNOSTIC_CATEGORY_TABLES.get(
                normalize_diagnostic_category(category)
            )
            if mode == "DEDICATED":
                candidates = [dedicated] if dedicated else []
            elif mode in {
                "AZUREDIAGNOSTICS",
                "DEFAULT_AZUREDIAGNOSTICS",
            }:
                candidates = ["AzureDiagnostics"]
            else:
                candidates = [
                    *([dedicated] if dedicated else []),
                    "AzureDiagnostics",
                    *(
                        ["AzureActivity"]
                        if is_subscription_route
                        else []
                    ),
                ]
            effective[category] = list(
                dict.fromkeys(candidates)
            )
        return effective, reported, {}
    categories = [
        str(value)
        for value in (
            route.get("enabled_categories", [])
            or []
        )
        if normalize_diagnostic_category(value)
    ]
    resolved_categories = [
        str(value)
        for value in (
            route.get("resolved_group_categories", [])
            or []
        )
        if normalize_diagnostic_category(value)
    ]
    if not categories and not resolved_categories and reported:
        categories = list(reported)
    effective = _diagnostic_route_table_candidates(
        source_type,
        categories,
        [
            str(value)
            for value in (
                route.get("enabled_category_groups", [])
                or []
            )
            if normalize_diagnostic_category(value)
        ],
        _route_destination_mode(route),
        resolved_categories,
    )
    effective_by_category = {
        normalize_diagnostic_category(category): {
            str(table).casefold()
            for table in tables
        }
        for category, tables in effective.items()
    }
    invalid_reported = {
        category: [
            table
            for table in tables
            if table.casefold() not in effective_by_category.get(
                normalize_diagnostic_category(category),
                set(),
            )
        ]
        for category, tables in reported.items()
    }
    invalid_reported = {
        category: tables
        for category, tables in invalid_reported.items()
        if tables
    }
    return effective, reported, invalid_reported


def _route_category_candidate_tables(
    route: dict[str, Any] | None,
    category: str,
) -> set[str]:
    if not route:
        table = DIAGNOSTIC_CATEGORY_TABLES.get(
            normalize_diagnostic_category(category)
        )
        return {table} if table else set()
    effective, _, _ = _route_category_table_candidates(route)
    normalized_category = normalize_diagnostic_category(category)
    return {
        str(table).strip().casefold()
        for candidate, tables in effective.items()
        if normalize_diagnostic_category(candidate)
        == normalized_category
        for table in tables
        if str(table).strip()
    }


def _route_table_requirements(
    source_id: str,
    route: dict[str, Any],
) -> list[set[str]]:
    effective_candidates, _, _ = (
        _route_category_table_candidates(route)
    )
    if effective_candidates:
        return [
            {
                str(table).strip().lower()
                for table in tables or []
                if str(table).strip()
            }
            for tables in effective_candidates.values()
        ]
    categories = _route_attribution_categories(route)
    source_subscription_id = _subscription_id(source_id)
    if (
        source_subscription_id
        and source_id.strip().rstrip("/").lower()
        == f"/subscriptions/{source_subscription_id}".lower()
    ):
        return [{"azureactivity"}]
    requirements = [
        {
            *(
                {
                    _route_source_category_tables(route)[category]
                }
                if category
                in _route_source_category_tables(route)
                else set()
            ),
            "azurediagnostics",
        }
        for category in categories
    ]
    if _normalized_route_category_groups(route):
        requirements.append(
            {
                "azurediagnostics",
                *_route_source_category_tables(route).values(),
            }
        )
    return requirements


def _expected_route_tables(
    source_id: str,
    route: dict[str, Any],
) -> set[str]:
    return {
        table
        for requirement in _route_table_requirements(
            source_id,
            route,
        )
        for table in requirement
    }


def _valid_positive_workspace_ingestion_rows(
    rows: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    return [
        row
        for row in rows or []
        if isinstance(row, dict)
        and str(row.get("SourceTable") or "").strip()
        and (
            str(row.get("SourceResourceId") or "").strip()
            or str(
                row.get("SourceSubscriptionId")
                or row.get("SubscriptionId")
                or ""
            ).strip()
        )
        and _positive_event_count(row)
    ]


def _sentinel_route_outcome(
    data: dict[str, Any],
    status: ControlStatus,
) -> dict[str, Any]:
    workspace_id = str(
        data.get("workspace_id") or "the configured destination"
    )
    categories = [
        str(value)
        for value in data.get("enabled_categories", []) or []
        if str(value).strip()
    ]
    category_groups = [
        str(value)
        for value in data.get("enabled_category_groups", []) or []
        if str(value).strip()
    ]
    configured_parts = [
        *categories,
        *(f"{value} category group" for value in category_groups),
    ]
    configured_text = (
        ", ".join(configured_parts)
        if configured_parts
        else "categories not reported"
    )
    matched_categories = [
        str(value)
        for value in data.get("matched_enabled_categories", []) or []
        if str(value).strip()
    ]
    unverified_categories = [
        str(value)
        for value in data.get("unverified_enabled_categories", []) or []
        if str(value).strip()
    ]
    category_counts: dict[tuple[str, str], int] = {}
    seen_rows: set[tuple[str, ...]] = set()
    matching_rows = data.get("matching_rows")
    if isinstance(matching_rows, list):
        for row in matching_rows:
            if not isinstance(row, dict):
                continue
            event_count = _validated_event_count(
                row.get("EventCount")
            )
            if event_count is None or event_count <= 0:
                continue
            source_table = str(
                row.get("SourceTable") or ""
            ).strip()
            category = str(
                row.get("EventCategory") or ""
            ).strip()
            if not category and len(matched_categories) == 1:
                category = matched_categories[0]
            label = category or source_table or "Matched route"
            row_key = (
                source_table.casefold(),
                category.casefold(),
                str(
                    row.get("SourceResourceId")
                    or row.get("SourceSubscriptionId")
                    or ""
                ).casefold(),
                str(event_count),
                str(row.get("LastEvent") or ""),
                str(row.get("LastArrival") or ""),
            )
            if row_key in seen_rows:
                continue
            seen_rows.add(row_key)
            key = (label, source_table)
            category_counts[key] = (
                category_counts.get(key, 0) + event_count
            )
    count_rows = [
        {
            "category": label,
            "source_table": source_table or None,
            "event_count": count,
        }
        for (label, source_table), count in sorted(
            category_counts.items(),
            key=lambda item: (
                item[0][0].casefold(),
                item[0][1].casefold(),
            ),
        )
    ]
    counts_text = "; ".join(
        f"{item['category']}: {_log_records(item['event_count'])}"
        for item in count_rows
    )
    shared_table_counts: dict[str, int] = {}
    seen_shared_rows: set[tuple[str, ...]] = set()
    shared_table_rows = data.get("shared_table_positive_rows")
    if isinstance(shared_table_rows, list):
        for row in shared_table_rows:
            if not isinstance(row, dict):
                continue
            event_count = _validated_event_count(
                row.get("EventCount")
            )
            source_table = str(
                row.get("SourceTable") or ""
            ).strip()
            if (
                event_count is None
                or event_count <= 0
                or not source_table
            ):
                continue
            row_key = (
                source_table.casefold(),
                str(
                    row.get("SourceResourceId")
                    or row.get("SourceSubscriptionId")
                    or ""
                ).casefold(),
                str(event_count),
                str(row.get("LastEvent") or ""),
                str(row.get("LastArrival") or ""),
            )
            if row_key in seen_shared_rows:
                continue
            seen_shared_rows.add(row_key)
            shared_table_counts[source_table] = (
                shared_table_counts.get(source_table, 0)
                + event_count
            )
    shared_count_rows = [
        {
            "source_table": source_table,
            "event_count": count,
        }
        for source_table, count in sorted(
            shared_table_counts.items(),
            key=lambda item: item[0].casefold(),
        )
    ]
    shared_counts_text = "; ".join(
        f"{item['source_table']}: {_log_records(item['event_count'])}"
        for item in shared_count_rows
    )
    shared_unverified_categories = [
        str(value)
        for value in data.get(
            "shared_table_unverified_categories",
            [],
        )
        or []
        if str(value).strip()
    ]
    destination_status = str(
        data.get("destination_status") or ""
    ).upper()
    destination_reason = str(
        data.get("destination_reason") or ""
    ).strip()
    query_state = str(
        data.get("query_state") or ""
    ).upper()
    query_attempted = data.get("query_attempted") is True
    query_not_attempted_due_to_table_plan = (
        data.get("query_not_attempted_due_to_table_plan")
        is True
    )
    query_completed = (
        data.get("query_completed") is True
        and query_state == "COMPLETED"
        and data.get("query_partial") is not True
    )
    unqueried_tables = [
        str(value)
        for value in data.get("route_tables_not_queried", []) or []
        if str(value).strip()
    ]
    unqueried_category_plans = [
        value
        for value in data.get(
            "unqueried_category_plans",
            [],
        )
        or []
        if isinstance(value, dict)
    ]
    malformed_rows = data.get("malformed_count_rows")
    shared_malformed_rows = data.get(
        "shared_table_malformed_count_rows"
    )
    zero_rows = data.get("zero_count_rows")
    shared_zero_rows = data.get("shared_table_zero_rows")
    invalid_provenance_rows = data.get(
        "invalid_provenance_rows"
    )
    has_malformed_rows = (
        isinstance(malformed_rows, list)
        and bool(malformed_rows)
    ) or (
        isinstance(shared_malformed_rows, list)
        and bool(shared_malformed_rows)
    )
    has_zero_rows = (
        isinstance(zero_rows, list)
        and any(
            isinstance(row, dict)
            and _validated_event_count(
                row.get("EventCount")
            )
            == 0
            for row in zero_rows
        )
    )
    zero_categories = [
        str(value)
        for value in data.get("zero_enabled_categories", []) or []
        if str(value).strip()
    ]
    zero_unverified_categories = [
        str(value)
        for value in data.get(
            "zero_unverified_enabled_categories",
            [],
        )
        or []
        if str(value).strip()
    ]
    zero_measurements: list[str] = []
    seen_zero_measurements: set[tuple[str, str]] = set()
    if isinstance(zero_rows, list):
        for row in zero_rows:
            if not isinstance(row, dict):
                continue
            if _validated_event_count(
                row.get("EventCount")
            ) != 0:
                continue
            source_table = str(
                row.get("SourceTable") or ""
            ).strip()
            category = str(
                row.get("EventCategory") or ""
            ).strip()
            if not category and len(zero_categories) == 1:
                category = zero_categories[0]
            label = category or source_table or "measured route"
            key = (label.casefold(), source_table.casefold())
            if key in seen_zero_measurements:
                continue
            seen_zero_measurements.add(key)
            zero_measurements.append(
                label
                + (
                    f" in {source_table}"
                    if source_table
                    and source_table.casefold()
                    != label.casefold()
                    else ""
                )
            )
    zero_text = (
        ", ".join(zero_measurements)
        if zero_measurements
        else "the exact measured route"
    )
    shared_zero_tables = sorted(
        {
            str(row.get("SourceTable") or "").strip()
            for row in (
                shared_zero_rows
                if isinstance(shared_zero_rows, list)
                else []
            )
            if isinstance(row, dict)
            and str(row.get("SourceTable") or "").strip()
            and _validated_event_count(
                row.get("EventCount")
            )
            == 0
        },
        key=str.casefold,
    )
    has_shared_zero_rows = bool(shared_zero_tables)
    shared_zero_text = (
        ", ".join(shared_zero_tables)
        if shared_zero_tables
        else "the documented shared table"
    )

    if destination_status and destination_status != "INCLUDED":
        decision = "DESTINATION_UNREADABLE"
        result = (
            f"The route configures {configured_text}, but {workspace_id} "
            "was not assessed"
            + (
                f": {destination_reason}"
                if destination_reason
                else "."
            )
        ).rstrip(".") + "."
        limit = (
            "No aggregate query was credited because the configured "
            "destination was outside readable assessed evidence."
        )
        action = (
            "Restore read visibility to the configured destination or "
            "document the approved alternate sink, then rerun before "
            "changing the route."
        )
        display = f"destination unreadable · {configured_text}"
    elif data.get("diagnostic_settings_partial") is True:
        decision = "DIAGNOSTIC_SETTINGS_PARTIAL"
        result = (
            f"Diagnostic-setting collection was partial for {configured_text}; "
            "the retained route does not establish a complete setting."
        )
        limit = (
            "Partial diagnostic-setting evidence cannot establish route "
            "presence, absence, or delivery."
        )
        action = (
            "Restore the exact diagnostic-setting read and rerun before "
            "changing the route."
        )
        display = "diagnostic-setting read partial"
    elif query_state in {"PARTIAL", "FAILED"} or (
        query_attempted and not query_completed
    ):
        decision = "QUERY_INCOMPLETE"
        result = (
            f"The source-restricted aggregate query for {workspace_id} "
            f"was {query_state.lower() or 'incomplete'}; retained rows were "
            "not treated as complete delivery evidence."
        )
        limit = (
            "The query did not complete, so this check does not claim "
            "delivery, zero events, or missing events."
        )
        action = (
            "Restore the failed or partial aggregate query and rerun "
            "before changing the route."
        )
        display = f"aggregate query {query_state.lower() or 'incomplete'}"
    elif (
        not query_attempted
        and not query_not_attempted_due_to_table_plan
    ):
        decision = "QUERY_NOT_ATTEMPTED"
        result = (
            f"The route is configured for {configured_text}, but no "
            f"aggregate query was recorded for {workspace_id}."
        )
        limit = (
            "An unattempted query cannot establish delivery, zero events, "
            "or missing events."
        )
        action = (
            "Restore the exact destination/query read and rerun before "
            "changing the route."
        )
        display = "aggregate query not run"
    elif (
        isinstance(invalid_provenance_rows, list)
        and invalid_provenance_rows
    ):
        decision = "INVALID_TABLE_PROVENANCE"
        result = (
            f"An otherwise relevant source/category row at {workspace_id} "
            "had missing, incompatible, or unsubmitted table provenance and "
            "was not credited."
        )
        limit = (
            "A row must name a compatible SourceTable that was included in "
            "the recorded query before it can establish positive or zero "
            "delivery evidence."
        )
        action = (
            "Restore valid submitted-table provenance for the exact row and "
            "rerun before changing the diagnostic route."
        )
        display = "invalid or unsubmitted route table provenance"
    elif has_malformed_rows:
        decision = "MALFORMED_COUNTS"
        result = (
            f"The completed query for {workspace_id} returned an exact "
            "route row with an invalid event count."
        )
        limit = (
            "Malformed, boolean, fractional, negative, or non-finite "
            "counts are not treated as positive or zero delivery evidence."
        )
        action = (
            "Correct or re-read the malformed aggregate result, then rerun "
            "before changing the route."
        )
        display = "completed query · invalid event count"
    elif unqueried_tables or unqueried_category_plans:
        unresolved_states = {
            str(item.get("state") or "")
            for item in unqueried_category_plans
        }
        unresolved_categories = []
        for item in unqueried_category_plans:
            category = str(
                item.get("category")
                or "unreported category"
            )
            state = str(item.get("state") or "")
            if state == "SOURCE_ID_NOT_DOCUMENTED":
                category += " (table has no documented source ID)"
            elif state == "SOURCE_TYPE_CATEGORY_MISMATCH":
                category += " (reported table belongs to another source type)"
            elif state == "REPORTED_TABLE_MODE_MISMATCH":
                category += " (reported table conflicts with collection mode)"
            elif state == "UNSUPPORTED_OR_UNDOCUMENTED_CATEGORY":
                category += " (not in the published category contract)"
            unresolved_categories.append(category)
        unresolved_text = ", ".join(
            unresolved_categories
        ) or ", ".join(unqueried_tables)
        if "SOURCE_ID_NOT_DOCUMENTED" in unresolved_states:
            unresolved_limit = (
                "Microsoft publishes the resource-specific table but does "
                "not document _ResourceId or an equivalent reliable source "
                "key, so AIxSec did not run an unscoped query or guess from "
                "cluster names."
            )
            unresolved_action = (
                "Keep the category unverified until Microsoft documents a "
                "reliable source identifier for source-filtered checks."
            )
        elif (
            "SOURCE_TYPE_CATEGORY_MISMATCH"
            in unresolved_states
        ):
            unresolved_limit = (
                "A table documented for another resource type cannot "
                "establish delivery for this source, even when older saved "
                "evidence reported it as a candidate."
            )
            unresolved_action = (
                "Use only the category/table contract for the exact source "
                "resource type and rerun the scoped check."
            )
        elif (
            "REPORTED_TABLE_MODE_MISMATCH"
            in unresolved_states
        ):
            unresolved_limit = (
                "The saved table candidate conflicts with the effective "
                "collection mode for this source and was not credited."
            )
            unresolved_action = (
                "Use the table selected by the source's effective collection "
                "mode and rerun the source-filtered check."
            )
        elif "TABLE_PLAN_UNSUPPORTED" in unresolved_states:
            unresolved_limit = (
                "The configured table is Basic, Auxiliary, or has an "
                "unreported plan, so AIxSec did not issue a billed /search "
                "query or treat the skipped table as quiet."
            )
            unresolved_action = (
                "Retain the route as unverified in this scan and use an "
                "approved query path for that table plan if delivery must be "
                "validated."
            )
        elif "TABLE_NOT_FOUND" in unresolved_states:
            unresolved_limit = (
                "The candidate table was absent from the complete workspace "
                "table inventory, so no query was submitted and no quiet or "
                "missing-delivery conclusion was inferred."
            )
            unresolved_action = (
                "Confirm expected activity and table creation at the exact "
                "workspace, then rerun the inventory and scoped check."
            )
        elif (
            "UNSUPPORTED_OR_UNDOCUMENTED_CATEGORY"
            in unresolved_states
        ):
            unresolved_limit = (
                "An unsupported or undocumented category cannot be treated "
                "as missing configuration, confirmed delivery, or an access "
                "denial."
            )
            unresolved_action = (
                "Confirm the category name against the resource's advertised "
                "capabilities and Microsoft documentation before changing "
                "the setting."
            )
        else:
            unresolved_limit = (
                "Rows from other submitted tables cannot establish either "
                "delivery or zero events for an unqueried route table."
            )
            unresolved_action = (
                "Run or restore the exact eligible table query, then rerun "
                "before changing the route."
            )
        if count_rows:
            decision = (
                "POSITIVE_WITH_UNQUERIED_CATEGORIES"
            )
            result = (
                f"The completed query observed {counts_text} at "
                f"{workspace_id}; other configured category candidate(s) "
                f"were not measured: {unresolved_text}."
            )
            if shared_count_rows:
                result += (
                    " It also observed table-level evidence in "
                    f"{shared_counts_text} without a reliable category "
                    "discriminator."
                )
            limit = (
                "Observed source/category rows remain valid, but they do not "
                "establish the categories whose candidate tables were not "
                f"queried. {unresolved_limit}"
            )
            action = (
                "Retain the observed matches. "
                + unresolved_action
            )
            display = (
                f"partial source match · {counts_text}; unqueried "
                + unresolved_text
            )
        elif shared_count_rows:
            decision = "SHARED_TABLE_WITH_UNQUERIED_CATEGORIES"
            result = (
                f"The completed query observed exact-source table-level "
                f"evidence in {shared_counts_text} at {workspace_id}, but "
                "the rows had no reliable category discriminator and other "
                f"configured category candidate(s) were not measured: "
                f"{unresolved_text}."
            )
            limit = (
                "Shared-table traffic is not per-category proof, and it "
                "cannot establish categories whose candidate tables were "
                f"not queried. {unresolved_limit}"
            )
            action = (
                "Retain the shared-table evidence. "
                + unresolved_action
            )
            display = (
                "shared-table evidence with unqueried categories · "
                + shared_counts_text
            )
        else:
            decision = "ROUTE_TABLES_NOT_QUERIED"
            result = (
                f"The route has no completed eligible table check for "
                f"{unresolved_text}."
            )
            limit = unresolved_limit
            action = unresolved_action
            display = (
                "route table not queried · "
                + unresolved_text
            )
    elif matching_rows is None:
        decision = "ROWS_UNAVAILABLE"
        result = (
            f"The aggregate query for {workspace_id} is marked complete, "
            "but exact-route rows were not retained."
        )
        limit = (
            "Missing retained rows are inconsistent with a measured "
            "positive, zero, or quiet-route conclusion."
        )
        action = (
            "Restore the aggregate result contract and rerun before "
            "changing the route."
        )
        display = "completed query · route rows unavailable"
    elif count_rows:
        if data.get("route_attribution_ambiguous") is True:
            decision = "POSITIVE_AMBIGUOUS"
            result = (
                f"The completed query observed {counts_text} at "
                f"{workspace_id}, but overlapping settings or unresolved "
                "category-group membership prevent unique route attribution."
            )
            limit = (
                "Positive source rows do not prove which overlapping "
                "setting or category group delivered them."
            )
            action = (
                "Resolve the overlapping setting/category-group attribution "
                "before closing this route."
            )
            display = (
                f"positive rows not uniquely attributed · {counts_text}"
            )
        elif unverified_categories:
            decision = "POSITIVE_PARTIAL"
            result = (
                f"The completed exact query observed {counts_text} at "
                f"{workspace_id}; {', '.join(unverified_categories)} "
                "remains unverified."
            )
            if shared_count_rows:
                result += (
                    " Exact-source table-level evidence was also retained "
                    f"for {shared_counts_text}, but it was not promoted to "
                    "category proof."
                )
            limit = (
                "Positive rows for one category do not establish delivery "
                "for the other configured categories."
            )
            action = (
                "Verify the unconfirmed configured categories at the same "
                "destination and retain exact source/category evidence."
            )
            display = (
                f"partial exact match · {counts_text}; unverified "
                + ", ".join(unverified_categories)
            )
        else:
            decision = "POSITIVE_EXACT"
            result = (
                f"The completed exact source/category query observed "
                f"{counts_text} at {workspace_id}."
            )
            limit = (
                "Matched aggregate events establish recent source/category "
                "delivery only; they do not prove payload quality, alert "
                "delivery, detection effectiveness, or incident response."
            )
            action = (
                "Retain this exact source/category/destination evidence and "
                "recheck it after material route changes."
            )
            display = f"exact match · {counts_text}"
    elif shared_count_rows:
        decision = "SHARED_TABLE_ONLY"
        category_text = (
            ", ".join(shared_unverified_categories)
            or configured_text
        )
        result = (
            f"The completed query observed exact-source table-level "
            f"evidence in {shared_counts_text} at {workspace_id}, but the "
            "shared table exposed no reliable category discriminator; "
            f"{category_text} remains unverified."
        )
        if has_zero_rows:
            result += (
                f" The same query also returned an exact zero for "
                f"{zero_text}."
            )
        limit = (
            "A shared-table aggregate proves recent traffic only at the "
            "source/table/destination level and is not counted once for "
            "every category mapped to that table."
        )
        action = (
            "Retain the table-level evidence and verify category-specific "
            "delivery only when Azure emits a reliable discriminator."
        )
        display = f"shared-table evidence · {shared_counts_text}"
    elif has_zero_rows:
        if data.get("route_attribution_ambiguous") is True:
            decision = "ZERO_AMBIGUOUS"
            result = (
                f"The completed query returned zero events for {zero_text} "
                f"at {workspace_id}, but overlapping settings or unresolved "
                "category-group membership prevent unique route attribution."
            )
            limit = (
                "A zero row does not establish a zero result for another "
                "setting, category group, or configured category."
            )
            action = (
                "Resolve the overlapping setting/category-group attribution "
                "before interpreting the zero count."
            )
            display = (
                f"zero not uniquely attributed · {zero_text}"
            )
        elif zero_unverified_categories:
            decision = "ZERO_PARTIAL"
            result = (
                f"The completed exact query returned zero events for "
                f"{zero_text} at {workspace_id}; "
                f"{', '.join(zero_unverified_categories)} was not measured "
                "by that zero row."
            )
            limit = (
                "A zero count for one category does not establish a zero "
                "result for other configured categories."
            )
            action = (
                "Verify the unmeasured configured categories separately, "
                "then confirm expected activity for the measured zero."
            )
            display = (
                f"partial zero · {zero_text}; unmeasured "
                + ", ".join(zero_unverified_categories)
            )
        else:
            decision = "ZERO_EXACT"
            result = (
                f"The completed exact query returned zero events for "
                f"{zero_text} at {workspace_id}."
            )
            limit = (
                "A valid zero count does not distinguish a quiet workload "
                "from a delivery problem."
            )
            action = (
                "Confirm expected activity and the exact route before "
                "deciding whether a delivery problem exists."
            )
            display = f"completed exact zero · {zero_text}"
    elif has_shared_zero_rows:
        decision = "SHARED_TABLE_ZERO"
        result = (
            f"The completed query returned zero events for exact-source "
            f"shared table(s) {shared_zero_text} at {workspace_id}, but the "
            "rows exposed no reliable category discriminator."
        )
        limit = (
            "A shared-table zero is table-level only and does not establish "
            "a zero result for every mapped category."
        )
        action = (
            "Confirm expected activity and verify category-specific "
            "delivery only when Azure emits a reliable discriminator."
        )
        display = (
            f"completed shared-table zero · {shared_zero_text}"
        )
    elif data.get("workspace_has_any_relevant_data") is True:
        decision = "NO_EXACT_ROWS"
        result = (
            f"The completed query found no exact row for {configured_text} "
            f"at {workspace_id}; other source/category traffic was not credited."
        )
        limit = (
            "Traffic from another source or category cannot establish a "
            "positive or zero result for this route."
        )
        action = (
            "Verify the exact source/category at the configured destination "
            "and document a quiet workload or repair the route."
        )
        display = "completed query · no exact route row"
    else:
        decision = "QUIET_COMPLETE"
        result = (
            f"The completed query retained no aggregate rows for "
            f"{configured_text} at {workspace_id}."
        )
        limit = (
            "A completed quiet result does not distinguish normal inactivity "
            "from a route, retention, or workspace problem."
        )
        action = (
            "Confirm expected activity and the exact route before deciding "
            "whether a delivery problem exists."
        )
        display = "completed query · no aggregate rows"

    if status == ControlStatus.INFO:
        result += " " + QUIET_EXPLANATION
        action = QUIET_ACTION
    return {
        "decision": decision,
        "summary": result,
        "evidence_limit": limit,
        "first_action": action,
        "display_label": display,
        "category_counts": count_rows,
        "shared_table_counts": shared_count_rows,
        "status": status.value,
    }


def _evaluate_sentinel_routes(
    snapshot: dict[str, Any],
    workspace_id: str,
    routes: list[dict[str, Any]],
    ingestion: list[dict[str, Any]] | None,
    skipped_tables: list[dict[str, Any]] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    scope_names_for_routes = {
        f"/subscriptions/{item['subscriptionId']}".lower(): item["displayName"]
        for item in snapshot.get("subscriptions") or []
        if item.get("subscriptionId") and item.get("displayName")
    }
    for route in routes:
        source_id = str(route.get("source_id"))
        (
            effective_category_table_candidates,
            reported_category_table_candidates,
            invalid_reported_category_table_candidates,
        ) = _route_category_table_candidates(route)
        invalid_reported_candidates_by_category = {
            normalize_diagnostic_category(category): tables
            for category, tables in (
                invalid_reported_category_table_candidates.items()
            )
        }
        workspace_queried_tables = (
            _queried_resource_aggregate_tables(
                snapshot,
                workspace_id,
            )
        )
        reported_route_tables = route.get("queried_tables")
        queried_route_tables = (
            {
                str(value).strip().casefold()
                for value in reported_route_tables
                if isinstance(value, str) and value.strip()
            }
            if isinstance(reported_route_tables, list)
            else workspace_queried_tables
        )
        row_evidence = _route_ingestion_row_evidence(
            source_id,
            ingestion or [],
            route=route,
            queried_tables=queried_route_tables,
        )
        matched = row_evidence["positive_rows"]
        zero_count_rows = row_evidence["zero_rows"]
        malformed_count_rows = row_evidence[
            "malformed_count_rows"
        ]
        shared_table_positive_rows = row_evidence[
            "shared_table_positive_rows"
        ]
        shared_table_zero_rows = row_evidence[
            "shared_table_zero_rows"
        ]
        shared_table_malformed_count_rows = row_evidence[
            "shared_table_malformed_count_rows"
        ]
        invalid_provenance_rows = row_evidence[
            "invalid_provenance_rows"
        ]
        enabled_category_map = {
            normalize_diagnostic_category(value): str(value).strip()
            for value in [
                *(route.get("enabled_categories", []) or []),
                *(route.get("resolved_group_categories", []) or []),
            ]
            if normalize_diagnostic_category(value)
        }
        enabled_categories = sorted(
            enabled_category_map.values(),
            key=str.casefold,
        )
        enabled_category_groups = [
            str(value).strip()
            for value in route.get("enabled_category_groups", []) or []
            if normalize_diagnostic_category(value)
        ]
        matched_category_keys = {
            category
            for category in enabled_category_map
            if any(
                _row_matches_category(
                    row,
                    category,
                    route=route,
                )
                for row in matched
            )
        }
        matched_categories = sorted(
            (
                enabled_category_map[category]
                for category in matched_category_keys
            ),
            key=str.casefold,
        )
        zero_category_keys = {
            category
            for category in enabled_category_map
            if any(
                _row_matches_category(
                    row,
                    category,
                    route=route,
                )
                for row in zero_count_rows
            )
        }
        zero_categories = sorted(
            (
                enabled_category_map[category]
                for category in zero_category_keys
            ),
            key=str.casefold,
        )
        zero_unverified_categories = sorted(
            (
                enabled_category_map[category]
                for category in enabled_category_map
                if category not in zero_category_keys
            ),
            key=str.casefold,
        )
        shared_table_category_keys = {
            category
            for category in enabled_category_map
            if any(
                category
                in _route_table_categories(
                    route,
                    str(
                        row.get("SourceTable") or ""
                    ),
                )
                for row in [
                    *shared_table_positive_rows,
                    *shared_table_zero_rows,
                    *shared_table_malformed_count_rows,
                ]
            )
        }
        shared_table_unverified_categories = sorted(
            (
                enabled_category_map[category]
                for category in shared_table_category_keys
            ),
            key=str.casefold,
        )
        unverified_categories = sorted(
            (
                enabled_category_map[category]
                for category in enabled_category_map
                if category not in matched_category_keys
            ),
            key=str.casefold,
        )
        source_route_count = sum(
            _normalized_resource_id(item.get("source_id"))
            == _normalized_resource_id(source_id)
            and _normalized_resource_id(item.get("workspace_id"))
            == _normalized_resource_id(workspace_id)
            for item in routes
        )
        overlapping_routes = _route_overlap_evidence(
            route,
            routes,
            workspace_id,
        )
        normalized_groups = _normalized_route_category_groups(
            route
        )
        resolved_group_categories = {
            normalize_diagnostic_category(value)
            for value in route.get(
                "resolved_group_categories",
                [],
            )
            or []
            if normalize_diagnostic_category(value)
        }
        route_attribution_ambiguous = bool(
            (
                normalized_groups
                and not resolved_group_categories
            )
            or overlapping_routes
        )
        exact_category_evidence = bool(enabled_categories) and not (
            unverified_categories or route_attribution_ambiguous
        )
        workspace_positive_rows = (
            _valid_positive_workspace_ingestion_rows(ingestion)
        )
        workspace_has_data = bool(workspace_positive_rows)
        lag_seconds = None
        latest_timestamp_difference_seconds = None
        route_table_requirements = _route_table_requirements(
            source_id,
            route,
        )
        route_expected_tables = {
            table
            for requirement in route_table_requirements
            for table in requirement
        }
        source_subscription_id = _subscription_id(source_id)
        category_query_plans = route.get(
            "category_query_plans"
        )
        category_table_candidates = (
            effective_category_table_candidates
        )
        unqueried_category_plans: list[dict[str, Any]] = []
        if isinstance(category_table_candidates, dict):
            for category, candidates_value in (
                category_table_candidates.items()
            ):
                candidates = [
                    str(value)
                    for value in candidates_value or []
                    if str(value).strip()
                ]
                plan = (
                    category_query_plans.get(category)
                    if isinstance(category_query_plans, dict)
                    and isinstance(
                        category_query_plans.get(category),
                        dict,
                    )
                    else {}
                )
                planned_tables = {
                    str(value).strip().casefold()
                    for value in plan.get(
                        "queried_tables",
                        [],
                    )
                    or []
                    if str(value).strip()
                }
                candidate_table_names = {
                    str(value).strip().casefold()
                    for value in candidates
                    if str(value).strip()
                }
                source_unattributable_tables = sorted(
                    table
                    for table in candidate_table_names
                    if table in DIAGNOSTIC_TABLE_SOURCE_ID_STATES
                )
                attributable_candidate_table_names = (
                    candidate_table_names.difference(
                        source_unattributable_tables
                    )
                )
                planned_tables.intersection_update(
                    attributable_candidate_table_names
                )
                if not planned_tables and not plan:
                    planned_tables = {
                        str(value).strip().casefold()
                        for value in candidates
                        if str(value).strip().casefold()
                        in queried_route_tables
                        and str(value).strip().casefold()
                        in attributable_candidate_table_names
                    }
                if planned_tables:
                    continue
                normalized_category = (
                    normalize_diagnostic_category(category)
                )
                invalid_reported_tables = (
                    invalid_reported_candidates_by_category.get(
                        normalized_category,
                        [],
                    )
                )
                plan_state = str(plan.get("state") or "")
                if invalid_reported_tables and not candidates:
                    plan_state = (
                        "SOURCE_TYPE_CATEGORY_MISMATCH"
                    )
                elif invalid_reported_tables:
                    plan_state = (
                        "REPORTED_TABLE_MODE_MISMATCH"
                    )
                elif (
                    plan_state == "QUERY_PLANNED"
                    and not candidates
                ):
                    plan_state = (
                        "UNSUPPORTED_OR_UNDOCUMENTED_CATEGORY"
                    )
                elif (
                    source_unattributable_tables
                    and not attributable_candidate_table_names
                    and plan_state
                    in {
                        "",
                        "QUERY_PLANNED",
                        "SOURCE_ID_NOT_DOCUMENTED",
                    }
                ):
                    plan_state = "SOURCE_ID_NOT_DOCUMENTED"
                elif (
                    plan_state
                    == "NO_DOCUMENTED_RESOURCE_SPECIFIC_TABLE"
                    and candidates
                ):
                    plan_state = "NOT_QUERIED"
                unqueried_category_plans.append(
                    {
                        "category": str(category),
                        "state": str(
                            plan_state
                            or (
                                "UNMAPPED_CATEGORY"
                                if not candidates
                                else "NOT_QUERIED"
                            )
                        ),
                        "candidates": candidates,
                        "missing_tables": list(
                            plan.get(
                                "missing_tables",
                                [],
                            )
                            or []
                        ),
                        "skipped_tables": list(
                            plan.get(
                                "skipped_tables",
                                [],
                            )
                            or []
                        ),
                        "unattributable_tables": (
                            list(
                                plan.get(
                                    "unattributable_tables",
                                    [],
                                )
                                or []
                            )
                            or [
                                {
                                    "name": table,
                                    "state": (
                                        DIAGNOSTIC_TABLE_SOURCE_ID_STATES[
                                            table
                                        ]
                                    ),
                                }
                                for table in (
                                    source_unattributable_tables
                                )
                            ]
                        ),
                        "invalid_reported_tables": list(
                            invalid_reported_tables
                        ),
                    }
                )
        unqueried_route_requirements = [
            sorted(requirement)
            for requirement in route_table_requirements
            if not requirement.intersection(
                queried_route_tables
            )
        ]
        unqueried_route_tables = sorted(
            {
                table
                for requirement in unqueried_route_requirements
                for table in requirement
            }
            | (
                route_expected_tables.intersection(
                    {
                        str(item.get("name") or "")
                        .strip()
                        .casefold()
                        for item in skipped_tables or []
                        if str(item.get("name") or "").strip()
                    }
                )
                if not isinstance(
                    category_query_plans,
                    dict,
                )
                else set()
            )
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
        shared_latest_event, shared_event_age_seconds = (
            _latest_observed_time(
                snapshot,
                shared_table_positive_rows,
                "LastEvent",
            )
        )
        shared_latest_arrival, shared_arrival_age_seconds = (
            _latest_observed_time(
                snapshot,
                shared_table_positive_rows,
                "LastArrival",
            )
        )
        query_execution = _query_execution_evidence(
            snapshot,
            "Log Analytics Aggregate Ingestion",
            workspace_id,
        )
        no_eligible_table_gap = any(
            gap.get("component")
            == "Log Analytics Aggregate Ingestion"
            and _normalized_resource_id(gap.get("scope"))
            == _normalized_resource_id(workspace_id)
            and str(gap.get("error_code") or "").upper()
            == "NO_ELIGIBLE_ANALYTICS_TABLES"
            for gap in snapshot.get("coverage_gaps", []) or []
        )
        query_not_attempted_due_to_table_plan = bool(
            query_execution["state"] == "NOT_ATTEMPTED"
            and unqueried_category_plans
            and (
                str(
                    route.get("table_query_state") or ""
                ).upper()
                == "NO_SUPPORTED_TABLE"
                or no_eligible_table_gap
            )
        )
        query_partial = query_execution["state"] == "PARTIAL"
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
        if diagnostic_partial:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
            interpretation = (
                "Diagnostic-setting collection for this exact source was partial; "
                "the retained route cannot establish a unique complete setting."
            )
        elif query_execution["state"] in {"PARTIAL", "FAILED"}:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
            interpretation = (
                "The source-restricted workspace query was attempted but did not complete; "
                "retained aggregate rows are disclosed without establishing delivery."
            )
        elif (
            query_execution["state"] == "NOT_ATTEMPTED"
            and not query_not_attempted_due_to_table_plan
        ):
            status = ControlStatus.UNKNOWN
            severity = Severity.MEDIUM
            interpretation = (
                "No Log Analytics request record exists for this workspace route, so "
                "delivery was not measured."
            )
        elif invalid_provenance_rows:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
            interpretation = (
                "An otherwise relevant source/category row had missing, "
                "incompatible, or unsubmitted SourceTable provenance and "
                "was not credited."
            )
        elif (
            malformed_count_rows
            or shared_table_malformed_count_rows
        ):
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
            interpretation = (
                "The completed aggregate query returned an exact source/category "
                "or shared-table row with a missing, non-finite, negative, or "
                "otherwise invalid EventCount."
            )
        elif (
            unqueried_route_tables
            or unqueried_category_plans
        ):
            status = ControlStatus.UNKNOWN
            severity = Severity.MEDIUM
            unqueried_states = {
                str(plan.get("state") or "")
                for plan in unqueried_category_plans
            }
            if "SOURCE_ID_NOT_DOCUMENTED" in unqueried_states:
                interpretation = (
                    "Microsoft publishes the configured resource-specific "
                    "table but not a reliable source identifier. AIxSec did "
                    "not issue an unscoped query or infer source identity "
                    "from cluster names."
                )
            elif (
                "SOURCE_TYPE_CATEGORY_MISMATCH"
                in unqueried_states
            ):
                interpretation = (
                    "Saved route evidence reported a category table that "
                    "belongs to another resource type. The incompatible "
                    "candidate was excluded and cannot establish delivery."
                )
            elif (
                "REPORTED_TABLE_MODE_MISMATCH"
                in unqueried_states
            ):
                interpretation = (
                    "Saved route evidence reported a table that conflicts "
                    "with the effective collection mode for this source. "
                    "The incompatible candidate was excluded."
                )
            elif (
                "UNSUPPORTED_OR_UNDOCUMENTED_CATEGORY"
                in unqueried_states
            ):
                interpretation = (
                    "One or more configured category names is not in the "
                    "published resource contract. It remains unresolved "
                    "rather than being treated as missing configuration, "
                    "confirmed delivery, or access denial."
                )
            else:
                interpretation = (
                    "The route includes a Basic, Auxiliary, or unreported-plan "
                    "table that AIxSec did not query through the billed /search "
                    "endpoint. Other Analytics table evidence is retained "
                    "without claiming complete route verification."
                )
        elif ingestion is None:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
            interpretation = (
                "The workspace query completed state is inconsistent with unavailable "
                "aggregate rows."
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
            elif unverified_categories:
                status = ControlStatus.REVIEW
                severity = Severity.MEDIUM
                if shared_table_positive_rows:
                    interpretation = (
                        "Positive aggregate telemetry matched the exact source and "
                        "documented shared table, but that table exposed no reliable "
                        "category discriminator. The shared-table rows are retained "
                        "without crediting every mapped category."
                    )
                else:
                    interpretation = (
                        "Positive aggregate telemetry matched the exact source, but "
                        "one or more explicitly enabled categories had no positive "
                        "category-specific count."
                    )
            else:
                status = ControlStatus.PASS
                severity = Severity.INFO
                interpretation = (
                    "Aggregate telemetry was attributed to the exact configured source and "
                    "enabled category within the requested lookback. Event freshness and "
                    "ingestion delay are reported separately without an invented threshold."
                )
        elif shared_table_positive_rows:
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
            interpretation = (
                "Positive aggregate telemetry matched the exact source and a "
                "documented shared resource-specific table, but the retained row "
                "had no reliable category discriminator. Table-level delivery is "
                "reported separately and is not promoted to per-category proof."
            )
        elif zero_count_rows:
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
            if route_attribution_ambiguous:
                interpretation = (
                    "The completed query returned a valid zero count for a "
                    "source/category row, but overlapping settings or "
                    "category-group membership prevent unique route attribution."
                )
            elif zero_unverified_categories:
                interpretation = (
                    "The completed query returned a valid zero count for one "
                    "configured category; other configured categories were "
                    "not measured by that row."
                )
            else:
                interpretation = (
                    "The completed aggregate query returned an exact source/category row with "
                    "a valid zero EventCount; no recent delivery is claimed."
                )
        elif shared_table_zero_rows:
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
            interpretation = (
                "The completed aggregate query returned a valid zero count for "
                "the exact source and a documented shared table, but the row had "
                "no reliable category discriminator. The zero is table-level only."
            )
        elif workspace_has_data:
            status = ControlStatus.REVIEW
            severity = Severity.HIGH
            interpretation = (
                "The shared workspace has valid positive aggregate data, but no row matched "
                "this exact source and configured category; other-source or other-category "
                "data is not credited to the route."
            )
        else:
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
            interpretation = (
                "The diagnostic route is enabled but no recent aggregate data was observed. "
                "This can be a quiet workload, ingestion gap, wrong workspace, or retention issue."
            )
        # Only a complete, attributable query can support the quiet-window
        # observation. A returned zero, a blocked read or shared table is different.
        checked_categories = {
            normalize_diagnostic_category(category)
            for category, candidates in category_table_candidates.items()
            if any(str(table).casefold() in queried_route_tables for table in candidates)
        }
        if (
            status == ControlStatus.REVIEW and query_execution["completed"]
            and unverified_categories and not route_attribution_ambiguous
            and not (zero_count_rows or shared_table_positive_rows or shared_table_zero_rows)
            and not unqueried_route_requirements
            and enabled_category_map.keys() <= checked_categories
        ):
            status = ControlStatus.INFO
            severity = Severity.INFO
            interpretation = (
                "The completed query found no matching records for "
                f"{', '.join(unverified_categories)}. {QUIET_EXPLANATION}"
            )
        matching_rows_evidence = (
            None
            if ingestion is None
            else matched
        )
        query_gap_details = [
            {
                "error_code": gap.get("error_code"),
                "http_status": gap.get("http_status"),
                "reason": gap.get("reason"),
                "least_privilege_read": gap.get(
                    "least_privilege_read"
                ),
            }
            for gap in snapshot.get("coverage_gaps", []) or []
            if gap.get("component")
            == "Log Analytics Aggregate Ingestion"
            and _normalized_resource_id(gap.get("scope"))
            == _normalized_resource_id(workspace_id)
        ]
        route_data = {
            "source_type": route.get("source_type"),
            "workspace_id": workspace_id,
            "diagnostic_setting_id": route.get("setting_id"),
            "diagnostic_setting_name": route.get(
                "setting_name"
            ),
            "log_analytics_destination_type": route.get(
                "log_analytics_destination_type"
            ),
            "log_analytics_destination_mode": route.get(
                "log_analytics_destination_mode"
            ),
            "effective_log_analytics_destination_mode": (
                _route_destination_mode(route)
            ),
            "category_table_candidates": (
                effective_category_table_candidates
            ),
            "reported_category_table_candidates": (
                reported_category_table_candidates
            ),
            "invalid_reported_category_table_candidates": (
                invalid_reported_category_table_candidates
            ),
            "category_table_unavailable_reasons": route.get(
                "category_table_unavailable_reasons",
            ),
            "category_query_plans": route.get(
                "category_query_plans",
            ),
            "group_category_resolution": route.get(
                "group_category_resolution"
            ),
            "resolved_group_categories": sorted(
                {
                    str(value).strip()
                    for value in (
                        route.get(
                            "resolved_group_categories",
                            [],
                        )
                        or []
                    )
                    if str(value).strip()
                },
                key=str.casefold,
            ),
            "effective_attribution_categories": (
                enabled_categories
            ),
            "table_query_state": route.get(
                "table_query_state"
            ),
            "lookback_days": route.get(
                "lookback_days",
                snapshot.get("metadata", {}).get(
                    "lookback_days"
                ),
            ),
            "matching_rows": matching_rows_evidence,
            "shared_table_positive_rows": (
                None
                if ingestion is None
                else shared_table_positive_rows
            ),
            "shared_table_zero_rows": (
                None
                if ingestion is None
                else shared_table_zero_rows
            ),
            "shared_table_malformed_count_rows": (
                None
                if ingestion is None
                else shared_table_malformed_count_rows
            ),
            "workspace_has_any_relevant_data": workspace_has_data,
            "workspace_valid_positive_row_count": len(
                workspace_positive_rows
            ),
            "source_route_count": source_route_count,
            "overlapping_route_count": len(
                overlapping_routes
            ),
            "overlapping_routes": overlapping_routes,
            "exact_category_evidence": exact_category_evidence,
            "route_attribution_ambiguous": route_attribution_ambiguous,
            "matched_enabled_categories": matched_categories,
            "unverified_enabled_categories": unverified_categories,
            "shared_table_unverified_categories": (
                shared_table_unverified_categories
            ),
            "unverified_category_groups": enabled_category_groups,
            "zero_enabled_categories": zero_categories,
            "zero_unverified_enabled_categories": (
                zero_unverified_categories
            ),
            "zero_count_rows": zero_count_rows,
            "malformed_count_rows": malformed_count_rows,
            "invalid_provenance_rows": (
                invalid_provenance_rows
            ),
            "maximum_event_ingestion_lag_seconds": lag_seconds,
            "latest_arrival_minus_latest_event_seconds": (
                latest_timestamp_difference_seconds
            ),
            "latest_event_timestamp": latest_event,
            "latest_event_age_seconds": event_age_seconds,
            "latest_arrival_timestamp": latest_arrival,
            "latest_arrival_age_seconds": arrival_age_seconds,
            "shared_table_latest_event_timestamp": (
                shared_latest_event
            ),
            "shared_table_latest_event_age_seconds": (
                shared_event_age_seconds
            ),
            "shared_table_latest_arrival_timestamp": (
                shared_latest_arrival
            ),
            "shared_table_latest_arrival_age_seconds": (
                shared_arrival_age_seconds
            ),
            "query_partial": query_partial,
            "query_state": query_execution["state"],
            "query_attempted": query_execution["attempted"],
            "query_completed": query_execution["completed"],
            "query_not_attempted_due_to_table_plan": (
                query_not_attempted_due_to_table_plan
            ),
            "query_request_record_count": query_execution[
                "request_record_count"
            ],
            "query_retained_row_count": query_execution[
                "retained_row_count"
            ],
            "diagnostic_settings_partial": diagnostic_partial,
            "workspace_tables_not_queried": skipped_tables or [],
            "queried_route_tables": sorted(queried_route_tables),
            "workspace_queried_tables": sorted(
                workspace_queried_tables
            ),
            "route_tables_not_queried": unqueried_route_tables,
            "route_table_requirements_not_queried": (
                unqueried_route_requirements
            ),
            "unqueried_category_plans": (
                unqueried_category_plans
            ),
            "query_gap_details": query_gap_details,
            "billed_search_query_executed": False,
            "destination_status": route.get("destination_status"),
            "destination_reason": route.get("destination_reason"),
            "external_destination": route.get("external_destination"),
            "enabled_categories": route.get(
                "enabled_categories",
                [],
            ),
            "enabled_category_groups": route.get(
                "enabled_category_groups",
                [],
            ),
            "telemetry_payload_collected": False,
        }
        route_data["route_outcome"] = _sentinel_route_outcome(
            route_data,
            status,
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
                title=f"Diagnostic route ingestion: {scope_names_for_routes.get(_normalized_resource_id(source_id)) or _resource_name(source_id)}",
                status=status,
                severity=severity,
                scope=source_id,
                subscription_id=_subscription_id(source_id),
                resource_id=source_id,
                recommendation=QUIET_ACTION if status == ControlStatus.INFO else (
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
                        route_data,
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
                        {
                            "rule_inventory_state": "UNAVAILABLE",
                            "rule_count": None,
                            "rule_collection_partial": _has_gap(
                                snapshot,
                                "Microsoft Sentinel Analytics Rules",
                                workspace_id,
                            ),
                        },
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
                        {
                            "rule_inventory_state": (
                                "PARTIAL_EMPTY"
                                if rules_partial
                                else "COMPLETE_EMPTY"
                            ),
                            "rule_count": 0,
                            "rule_collection_partial": rules_partial,
                        },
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
    ingestion_query = _query_execution_evidence(
        snapshot,
        "Log Analytics Aggregate Ingestion",
        workspace_id,
    )
    queried_input_tables = _queried_resource_aggregate_tables(
        snapshot,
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
    health_query = _query_execution_evidence(
        snapshot,
        "Microsoft Sentinel Health",
        workspace_id,
    )
    malformed_health_record_count = sum(
        not isinstance(row, dict) for row in health or []
    )
    for rule in rules:
        properties = rule.get("properties", {}) or {}
        rule_id = str(rule.get("id", ""))
        rule_name = str(rule.get("name") or properties.get("displayName") or rule_id)
        kind = str(rule.get("kind", "Unknown"))
        enabled_value = properties.get("enabled")
        enabled = (
            enabled_value
            if isinstance(enabled_value, bool)
            else None
        )
        matching_health = _matching_sentinel_health(rule, health or [])
        invalid_health_rows = [
            row
            for row in matching_health
            if not _sentinel_health_row_is_well_formed(row)
            and not _sentinel_health_row_is_failure(row)
        ]
        health_failures = sum(
            _sentinel_health_failure_weight(row)
            for row in matching_health
        )
        health_successes = [
            row
            for row in matching_health
            if _sentinel_health_row_is_positive(row)
        ]
        matching_health_success_count = (
            _sum_validated_health_count(
                matching_health,
                "SuccessCount",
            )
        )
        if (
            matching_health_success_count == 0
            and (
                health is None
                or malformed_health_record_count
                or invalid_health_rows
            )
        ):
            matching_health_success_count = None
        input_attribution = _sentinel_rule_input_attribution(
            rule,
            ingestion,
            query_execution=ingestion_query,
            queried_tables=queried_input_tables,
        )
        reasons: list[str] = []
        status = ControlStatus.REVIEW
        severity = Severity.MEDIUM
        schedule_data: dict[str, Any] = {}

        if enabled is None:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
            reasons.append(
                "Rule enabled state is missing or not a boolean."
            )
        elif enabled is False:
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
                if status == ControlStatus.REVIEW:
                    status = ControlStatus.REVIEW
                    severity = Severity.MEDIUM
                reasons.append(
                    "Query period does not include a five-minute ingestion-delay buffer; source-specific delay may create blind spots."
                )
            if properties.get("incidentConfiguration", {}).get("createIncident") is False:
                if status == ControlStatus.REVIEW:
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
        elif malformed_health_record_count:
            if status != ControlStatus.FAIL:
                status = ControlStatus.UNKNOWN
                severity = Severity.HIGH
            reasons.append(
                "SentinelHealth contained malformed aggregate rows."
            )
        elif invalid_health_rows:
            if status != ControlStatus.FAIL:
                status = ControlStatus.UNKNOWN
                severity = Severity.HIGH
            reasons.append(
                "Exact SentinelHealth rows contained invalid or contradictory aggregate counts."
            )
        elif not health_successes:
            if status not in {
                ControlStatus.FAIL,
                ControlStatus.UNKNOWN,
            }:
                status = ControlStatus.REVIEW
            reasons.append(
                "No exact successful SentinelHealth run row was observed in the lookback window."
            )
        elif (
            status == ControlStatus.REVIEW
            and enabled is True
            and input_attribution["state"] == "MATCHED"
            and not reasons
        ):
            status = ControlStatus.PASS
            severity = Severity.INFO
        if (
            ingestion_query["state"] != "COMPLETED"
            or ingestion_partial
            or rules_partial
            or health_partial
            or health_query["state"] != "COMPLETED"
        ):
            if status != ControlStatus.FAIL:
                status = ControlStatus.UNKNOWN
                severity = Severity.HIGH
            reasons.append(
                "One or more rule, ingestion, or SentinelHealth sources were partial; "
                "retained rows cannot establish complete execution evidence."
            )
        if input_attribution["state"] in {
            "MALFORMED",
            "UNQUERIED",
        }:
            if status != ControlStatus.FAIL:
                status = ControlStatus.UNKNOWN
                severity = Severity.HIGH
            reasons.append(input_attribution["reason"])
        elif input_attribution["state"] != "MATCHED":
            if status == ControlStatus.PASS:
                status = ControlStatus.REVIEW
                severity = Severity.MEDIUM
            reasons.append(
                input_attribution["reason"]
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
                            "matching_health_success_count": (
                                matching_health_success_count
                            ),
                            "health_failure_count": health_failures,
                            "invalid_health_rows": (
                                invalid_health_rows
                            ),
                            "malformed_health_record_count": (
                                malformed_health_record_count
                            ),
                            "health_query_state": health_query[
                                "state"
                            ],
                            "health_query_attempted": health_query[
                                "attempted"
                            ],
                            "health_query_completed": health_query[
                                "completed"
                            ],
                            "retained_failure_without_completed_query": bool(
                                health_failures
                                and not health_query["completed"]
                            ),
                            "health_success_requires_completed_query": True,
                            "workspace_has_recent_relevant_ingestion": (
                                input_attribution["state"] == "MATCHED"
                            ),
                            "input_attribution_state": input_attribution[
                                "state"
                            ],
                            "required_data_types": input_attribution[
                                "required_data_types"
                            ],
                            "required_data_types_reported_by_alert_rule": (
                                properties.get(
                                    "requiredDataConnectorsReportedByAlertRule"
                                )
                                is True
                            ),
                            "unverified_declared_data_types": (
                                input_attribution.get(
                                    "unverified_declared_data_types",
                                    [],
                                )
                            ),
                            "queried_input_tables": sorted(
                                queried_input_tables
                            ),
                            "unqueried_required_data_types": (
                                input_attribution.get(
                                    "unqueried_required_data_types",
                                    [],
                                )
                            ),
                            "matching_input_rows": input_attribution[
                                "matching_rows"
                            ],
                            "missing_required_data_types": (
                                input_attribution.get(
                                    "missing_required_data_types",
                                    [],
                                )
                            ),
                            "missing_queried_data_types": (
                                input_attribution.get(
                                    "missing_queried_data_types",
                                    [],
                                )
                            ),
                            "malformed_input_rows": (
                                input_attribution.get(
                                    "malformed_rows",
                                    [],
                                )
                            ),
                            "ingestion_query_partial": ingestion_partial,
                            "ingestion_query_state": ingestion_query[
                                "state"
                            ],
                            "ingestion_query_attempted": (
                                ingestion_query["attempted"]
                            ),
                            "ingestion_query_completed": (
                                ingestion_query["completed"]
                            ),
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
    tables_readable = isinstance(tables, list)
    if tables_readable:
        for table in tables:
            if not isinstance(table, dict):
                continue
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
            documented_default_floor = (
                90
                if plan_lower == "analytics"
                and table_name.lower()
                in SERVICE_INCLUDED_90_DAY_TABLES
                else None
            )
            expected_inherited_query_days = (
                max(
                    workspace_default,
                    documented_default_floor or workspace_default,
                )
                if workspace_default is not None
                else None
            )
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
                        "API effective inherited value with retentionInDaysAsDefault=true"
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
                plan_lower == "analytics"
                and analytics_state == "workspace_default_effective"
                and expected_inherited_query_days is not None
                and configured_analytics
                != expected_inherited_query_days
            ):
                retention_conflicts.append(
                    "retentionInDaysAsDefault conflicts with the documented inherited effective retention"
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
                    "documented_service_default_floor_days": (
                        documented_default_floor
                    ),
                    "expected_inherited_query_retention_days": (
                        expected_inherited_query_days
                    ),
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
        not tables_readable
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
                        "readable": tables_readable,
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
        for table in (
            workspace_tables
            if isinstance(workspace_tables, list)
            else []
        )
        if isinstance(table, dict) and table.get("name")
    }
    for rule in exports:
        properties = rule.get("properties", {}) or {}
        rule_id = str(rule.get("id") or "")
        rule_name = str(rule.get("name") or _resource_name(rule_id))
        enabled_value = properties.get("enable")
        enabled = (
            enabled_value
            if isinstance(enabled_value, bool)
            else None
        )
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
                or not _is_valid_metric_total(summary.get("total"))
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
        elif enabled is None:
            status = ControlStatus.UNKNOWN
        elif enabled is False:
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
    assessment_scope = (snapshot.get("metadata") or {}).get("defender_assessment_scope")
    defender = snapshot.get("defender", {}) or {}
    assessments_by_subscription = defender.get("assessments", {}) or {}
    pricings_by_subscription = defender.get("pricings", {}) or {}
    ai_ids = {
        _normalized_resource_id(item.get("id"))
        for item in snapshot.get("resources", []) or []
        if str(item.get("type", "")).lower() in AI_PRIMARY_TYPES
    }
    for subscription in snapshot.get("subscriptions", []) or []:
        subscription_id = str(subscription.get("subscriptionId"))
        inventory_complete = _source_complete_for_subscription(
            snapshot,
            "AI Resource Inventory",
            subscription_id,
        )
        subscription_ai_ids = {
            resource_id
            for resource_id in ai_ids
            if _subscription_id(resource_id) == subscription_id.lower()
        }
        if not subscription_ai_ids:
            status = (
                ControlStatus.NOT_APPLICABLE
                if inventory_complete
                else ControlStatus.UNKNOWN
            )
            findings.append(
                Finding(
                    finding_id=_id(
                        (
                            "defender-not-applicable"
                            if inventory_complete
                            else "defender-applicability-unknown"
                        ),
                        subscription_id,
                    ),
                    control="Defender for Cloud",
                    title=(
                        (
                            "Defender AI posture is not applicable to "
                            if inventory_complete
                            else "Defender AI applicability is unresolved for "
                        )
                        + f"{subscription.get('displayName') or subscription_id}"
                    ),
                    status=status,
                    severity=(
                        Severity.INFO
                        if inventory_complete
                        else Severity.HIGH
                    ),
                    scope=f"/subscriptions/{subscription_id}",
                    subscription_id=subscription_id,
                    recommendation=(
                        (
                            "No AI resource was inventoried by the complete subscription query; "
                            "retain the scope evidence and assess linked destinations separately."
                            if inventory_complete
                            else "Resolve the AI Resource Inventory source before deciding whether Defender AI posture applies."
                        )
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            (
                                "The complete assessed subscription inventory contains no AI resource."
                                if inventory_complete
                                else "AI Resource Inventory was absent or incomplete. Resource presence and Defender AI applicability are unknown."
                            ),
                            "AIxSec scoped resource inventory",
                            {
                                "inventory_complete": (
                                    inventory_complete
                                )
                            },
                        )
                    ],
                    tags=[
                        "defender",
                        (
                            "not-applicable"
                            if inventory_complete
                            else "coverage"
                        ),
                    ],
                )
            )
            continue
        pricings = pricings_by_subscription.get(subscription_id)
        plans_partial = _has_gap(snapshot, DEFENDER_PLANS, f"/subscriptions/{subscription_id}")
        cspm_plan = _defender_plan_evidence(
            pricings,
            subscription_id,
            "CloudPosture",
            incomplete=plans_partial,
        )
        ai_plan = _defender_plan_evidence(
            pricings,
            subscription_id,
            "AI",
            incomplete=plans_partial,
        )
        explicit_free = (
            _defender_plan_tier(cspm_plan) == "free"
            or _defender_plan_tier(ai_plan) == "free"
        )
        invalid_or_unreadable = any(
            plan["state"] in {
                "CONFLICTING",
                "MALFORMED",
                "UNREADABLE",
            }
            for plan in (cspm_plan, ai_plan)
        )
        both_standard = all(
            _defender_plan_tier(plan) == "standard"
            for plan in (cspm_plan, ai_plan)
        )
        coverage_states = {
            str(
                (plan.get("summary") or {}).get(
                    "resources_coverage_status"
                )
                or ""
            ).lower()
            for plan in (cspm_plan, ai_plan)
        }
        if explicit_free:
            plan_status = ControlStatus.FAIL
            plan_severity = Severity.HIGH
        elif invalid_or_unreadable or plans_partial:
            plan_status = ControlStatus.UNKNOWN
            plan_severity = Severity.HIGH
        elif both_standard and coverage_states == {
            "fullycovered"
        }:
            plan_status = ControlStatus.PASS
            plan_severity = Severity.INFO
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
                    "plans and extensions at the subscription. Standard pricing and a reported "
                    "resourcesCoverageStatus remain configuration metadata; they do not prove "
                    "effective protection or alert health. Free, conflicting, absent, unsupported, "
                    "partial, or unreadable plan evidence must remain explicit."
                ),
                evidence=[
                    _obs(
                        snapshot,
                        "Subscription-scoped Defender pricing metadata was inspected.",
                        "Microsoft.Security/pricings",
                        {
                            "pricing_api_readable": pricings is not None,
                            "pricing_collection_partial": plans_partial,
                            "cloud_posture_plan": cspm_plan,
                            "ai_threat_protection_plan": ai_plan,
                            "resource_level_ai_pricing_supported": False,
                            "resources_coverage_status_inferred": False,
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
        assessments_partial = "AI Resource Inventory" in snapshot.get("metadata", {}).get(
            "incomplete_inventory", {}
        ).get(subscription_id.lower(), []) or _has_gap(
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
                        "Confirm Defender CSPM support, licensing, provider state, and the exact "
                        "assessment read through the approved access path. Do not broaden access "
                        "automatically or interpret unreadable evidence as healthy."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            "The Defender assessments collector did not return a readable result.",
                            "Microsoft.Security/assessments",
                            {"assessment_scope": assessment_scope} if assessment_scope else {},
                        )
                    ],
                    references=[REFERENCES[10]["url"], REFERENCES[14]["url"]],
                    tags=["defender", "coverage"],
                )
            )
            continue
        exact_linked = []
        unattributed_ai = []
        for item in assessments:
            if _assessment_resource_id(item) in subscription_ai_ids:
                exact_linked.append(item)
            elif _assessment_looks_ai_related(item):
                unattributed_ai.append(item)
        assessment_context = (
            {"assessment_scope": assessment_scope, "partial": assessments_partial} if assessment_scope else {}
        )
        unhealthy = [
            item
            for item in exact_linked
            if _defender_assessment_status(item) == "unhealthy"
        ]
        if unhealthy:
            findings.append(
                Finding(
                    finding_id=_id("defender-ai-unhealthy", subscription_id),
                    control="Defender for Cloud",
                    title=("At least " if assessments_partial else "") + f"{len(unhealthy)} AI-related Defender assessment(s) are unhealthy",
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
                                "assessment_resource_ids": [_assessment_resource_id(item) for item in unhealthy],
                                **assessment_context,
                                "display_names": [
                                    _defender_assessment_display_name(
                                        item
                                    )
                                    for item in unhealthy
                                ],
                            },
                        )
                    ],
                    references=[REFERENCES[10]["url"], REFERENCES[14]["url"]],
                    tags=["defender", "ai-posture"],
                )
            )
        elif exact_linked:
            status_codes = [
                _defender_assessment_status(item)
                for item in exact_linked
            ]
            unresolved_status_count = sum(
                code
                not in {
                    "healthy",
                    "unhealthy",
                    "notapplicable",
                }
                for code in status_codes
            )
            not_applicable_count = sum(
                code == "notapplicable"
                for code in status_codes
            )
            if unresolved_status_count:
                assessment_status = ControlStatus.UNKNOWN
                assessment_severity = Severity.HIGH
                assessment_summary = (
                    "One or more exact AI-linked assessments omitted "
                    "a recognized status."
                )
            elif not_applicable_count:
                assessment_status = ControlStatus.REVIEW
                assessment_severity = Severity.MEDIUM
                assessment_summary = (
                    "One or more exact AI-linked assessments were "
                    "NotApplicable, which is not healthy evidence."
                )
            elif assessments_partial:
                assessment_status = ControlStatus.UNKNOWN
                assessment_severity = Severity.HIGH
                assessment_summary = (
                    "No unhealthy status was present in the retained "
                    "exact AI-linked subset, but collection was incomplete."
                )
            else:
                assessment_status = ControlStatus.PASS
                assessment_severity = Severity.INFO
                assessment_summary = (
                    "Every exact AI-linked assessment in the complete "
                    "readable subset reported Healthy."
                )
            findings.append(
                Finding(
                    finding_id=_id("defender-ai-readable", subscription_id),
                    control="Defender for Cloud",
                    title=f"AI-linked Defender assessment status for {subscription.get('displayName') or subscription_id}",
                    status=assessment_status,
                    severity=assessment_severity,
                    scope=f"/subscriptions/{subscription_id}",
                    subscription_id=subscription_id,
                    recommendation=(
                        "Continue reviewing recommendation freshness, applicability, and attack "
                        "paths. Resolve missing statuses or NotApplicable results before treating "
                        "the resource as healthy; healthy assessments still do not cover workloads "
                        "that Defender cannot discover."
                    ),
                    evidence=[
                        _obs(
                            snapshot,
                            assessment_summary,
                            "Microsoft.Security/assessments",
                            {
                                "linked_assessment_count": len(
                                    exact_linked
                                ),
                                **assessment_context,
                                "healthy_assessment_count": sum(
                                    code == "healthy"
                                    for code in status_codes
                                ),
                                "not_applicable_assessment_count": (
                                    not_applicable_count
                                ),
                                "unresolved_status_count": (
                                    unresolved_status_count
                                ),
                                "unattributed_ai_assessment_count": len(
                                    unattributed_ai
                                ),
                            },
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
                    status=(
                        ControlStatus.UNKNOWN
                        if assessments_partial
                        else ControlStatus.REVIEW
                    ),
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
                            (
                                "The retained assessment subset was incomplete and no item could be linked to the AI inventory."
                                if assessments_partial
                                else "The complete readable assessment collection contained no item that could be linked to the AI inventory."
                            ),
                            "Microsoft.Security/assessments",
                            {
                                "assessment_count": len(assessments),
                                **assessment_context,
                                "unattributed_ai_assessment_count": len(
                                    unattributed_ai
                                ),
                            },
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
        properties_value = resource.get("properties")
        properties = (
            properties_value
            if isinstance(properties_value, dict)
            else {}
        )
        disable_local = properties.get("disableLocalAuth")
        key_assignments = _key_permission_assignments(
            snapshot,
            resource_id,
            resource_type,
        )
        permission_gaps = _coverage_gaps_for_scope(
            snapshot,
            (
                "RBAC Assignments",
                "RBAC Role Definitions",
            ),
            resource_id,
        )
        permission_gaps.extend(
            _missing_role_definition_gaps(
                snapshot,
                resource_id,
            )
        )
        permission_gaps.extend(
            _unattempted_rbac_scope_gaps(
                snapshot,
                resource_id,
            )
        )
        permission_evidence_complete = not permission_gaps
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
        elif disable_local is True and not permission_evidence_complete:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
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
                            "key_access_allowed_by_resource_setting": (
                                True
                                if disable_local is False
                                else False
                                if disable_local is True
                                else None
                            ),
                            "local_auth_disabled": disable_local,
                            "authentication_setting_status": (
                                "PASS"
                                if disable_local is True
                                else "FAIL"
                                if disable_local is False
                                else "UNKNOWN"
                            ),
                            "permission_may_permit_key_access": (
                                bool(key_assignments)
                                if permission_evidence_complete
                                or key_assignments
                                else None
                            ),
                            "permission_evidence_complete": (
                                permission_evidence_complete
                            ),
                            "permission_coverage_gaps": permission_gaps,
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
                        "Resolve the exact linked-vault management metadata read through the "
                        "approved access path and rerun. Do not broaden access or substitute "
                        "secret/key listing permission."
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
        properties_value = vault.get("properties")
        properties = (
            properties_value
            if isinstance(properties_value, dict)
            else {}
        )
        configuration_evidence = (
            vault.get("configurationEvidence", {}) or {}
        )
        configuration_state = str(
            configuration_evidence.get("state") or "PROJECTED"
        ).upper()
        public_network_value = properties.get(
            "publicNetworkAccess"
        )
        public_network = str(
            public_network_value
            if public_network_value is not None
            else "Unknown"
        )
        network_acls_value = properties.get("networkAcls")
        network_acls = (
            network_acls_value
            if isinstance(network_acls_value, dict)
            else {}
        )
        default_action_value = network_acls.get(
            "defaultAction"
        )
        default_action = str(
            default_action_value
            if default_action_value is not None
            else "Unknown"
        )
        if configuration_state in {
            "CONFLICTING",
            "MALFORMED",
        }:
            vault_network_state = "UNKNOWN"
        elif public_network.lower() == "disabled":
            vault_network_state = "RESTRICTED"
        elif public_network.lower() == "enabled":
            if str(default_action_value).lower() == "deny":
                vault_network_state = "RESTRICTED"
            elif str(default_action_value).lower() == "allow":
                vault_network_state = "UNRESTRICTED"
            elif (
                network_acls_value is None
                and configuration_state == "COMPLETE"
            ):
                vault_network_state = "UNRESTRICTED"
            else:
                vault_network_state = "UNKNOWN"
        else:
            vault_network_state = "UNKNOWN"
        purge = properties.get("enablePurgeProtection")
        soft_delete = properties.get("enableSoftDelete")
        rbac = properties.get("enableRbacAuthorization")
        linked_principal_ids = _linked_vault_principal_ids(
            resources,
            vault_id,
        )
        authorization_model = (
            "RBAC"
            if rbac is True
            else "ACCESS_POLICY"
            if rbac is False
            else "UNKNOWN"
        )
        access_policies = _vault_access_policy_summary(
            properties.get("accessPolicies", []),
            linked_principal_ids=linked_principal_ids,
            applicable=rbac is False,
        )
        vault_permissions = (
            _key_permission_assignments(
                snapshot,
                vault_id,
                "microsoft.keyvault/vaults",
                permission_plane="data",
                principal_ids=linked_principal_ids,
            )
            if rbac is True
            else []
        )
        management_assignments = _vault_management_access_assignments(
            snapshot,
            vault_id,
        )
        log_destinations = _enabled_log_destinations(diagnostics.get(vault_id) or [])
        severe = (
            purge is False
            or vault_network_state == "UNRESTRICTED"
            or soft_delete is False
        )
        vault_status = (
            ControlStatus.FAIL
            if severe
            else ControlStatus.UNKNOWN
            if (
                not isinstance(rbac, bool)
                or vault_network_state == "UNKNOWN"
                or not isinstance(purge, bool)
                or not isinstance(soft_delete, bool)
            )
            else ControlStatus.REVIEW
        )
        vault_severity = (
            Severity.HIGH
            if vault_status in {
                ControlStatus.FAIL,
                ControlStatus.UNKNOWN,
            }
            else Severity.MEDIUM
        )
        findings.append(
            Finding(
                finding_id=_id("vault-posture", vault_id),
                control="Linked Key Vault",
                title=f"Linked vault posture: {vault.get('name') or _resource_name(vault_id)}",
                status=vault_status,
                severity=vault_severity,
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
                            "authorization_model": authorization_model,
                            "linked_workload_principal_ids": sorted(
                                linked_principal_ids
                            ),
                            "enable_purge_protection": purge,
                            "enable_soft_delete": soft_delete,
                            "public_network_access": public_network,
                            "network_acl_default_action": default_action,
                            "network_evidence_state": (
                                configuration_state
                            ),
                            "network_posture": vault_network_state,
                            "access_policy_permission_summary": access_policies,
                            "rbac_permissions_may_allow_key_or_secret_access": vault_permissions,
                            "management_access_assignments": (
                                management_assignments
                            ),
                            "effective_data_access_verified": False,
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
    unhealthy_targets = {
        target
        for sid, values in (
            snapshot.get("defender", {}).get("assessments", {}) or {}
        ).items()
        for item in values or []
        if _defender_assessment_status(item) == "unhealthy" and (target := _assessment_resource_id(item))
        and _subscription_id(target) == str(sid).lower()
    }
    routes = snapshot.get("sentinel", {}).get("routes", []) or []
    ingestion = snapshot.get("sentinel", {}).get("ingestion", {}) or {}
    skipped_ingestion_tables = (
        snapshot.get("sentinel", {}).get(
            "ingestion_skipped_tables",
            {},
        )
        or {}
    )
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
        properties_value = resource.get("properties")
        properties = (
            properties_value
            if isinstance(properties_value, dict)
            else {}
        )
        network = resource_network_posture(resource)
        signals: list[str] = []
        unscored_logging_context: list[str] = []
        network_signal = None
        if network["posture"] == "unrestricted-public":
            if (
                resource_type
                == "microsoft.search/searchservices"
                and network.get("search_ip_rule_count") == 0
            ):
                network_signal = (
                    "public Search access is enabled with zero IP firewall rules"
                )
            elif str(
                network.get("network_acl_default_action")
                or ""
            ).lower() == "allow":
                network_signal = (
                    "public network access is enabled with firewall default Allow"
                )
            else:
                network_signal = (
                    "public network access is unrestricted by the observed "
                    "service firewall configuration"
                )
            signals.append(network_signal)
        elif network["posture"] == "public-enabled-firewall-unresolved":
            unscored_logging_context.append(
                "public network access is enabled but firewall breadth is unresolved"
            )
        elif network["posture"] in {"contradictory", "malformed", "unresolved"}:
            unscored_logging_context.append(
                "network configuration evidence is unresolved or contradictory"
            )
        if properties.get("disableLocalAuth") is False:
            signals.append("local/key authentication is allowed")
        diagnostic_settings = _mapping_value(diagnostics, resource_id)
        diagnostic_partial = _has_gap(
            snapshot,
            "AI Resource Diagnostic Settings",
            resource_id,
        )
        (
            valid_diagnostic_settings,
            diagnostic_settings_well_formed,
            _,
        ) = _validated_diagnostic_settings(
            diagnostic_settings
        )
        enabled_destinations = _enabled_log_destinations(
            valid_diagnostic_settings
        )
        if diagnostic_settings is None or diagnostic_partial:
            unscored_logging_context.append(
                "diagnostic settings were unreadable or partial"
            )
        elif not diagnostic_settings_well_formed:
            unscored_logging_context.append(
                "diagnostic settings contained malformed records and were not scored"
            )
        elif not enabled_destinations:
            signals.append("no enabled diagnostic log destination was observed")
        if normalized_resource_id in unhealthy_targets:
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
            query_execution = _query_execution_evidence(
                snapshot,
                "Log Analytics Aggregate Ingestion",
                workspace_id,
            )
            if query_execution["state"] != "COMPLETED":
                unscored_logging_context.append(
                    "the source-restricted workspace query did not complete"
                )
                continue
            if not isinstance(workspace_rows, list):
                unscored_logging_context.append(
                    "the completed query did not retain a usable row list"
                )
                continue
            expected_tables = _expected_route_tables(
                resource_id,
                route,
            )
            queried_tables = _queried_resource_aggregate_tables(
                snapshot,
                workspace_id,
            )
            source_subscription_id = _subscription_id(
                resource_id
            )
            subscription_route = bool(
                source_subscription_id
                and resource_id.strip().rstrip("/").lower()
                == f"/subscriptions/{source_subscription_id}".lower()
            )
            unqueried_tables = {
                table
                for table in expected_tables
                if (
                    table not in queried_tables
                    and not (
                        not subscription_route
                        and "azurediagnostics" in queried_tables
                    )
                )
            }
            skipped_tables = _mapping_value(
                skipped_ingestion_tables,
                workspace_id,
            )
            skipped_names = {
                str(item.get("name") or "").casefold()
                for item in skipped_tables or []
                if isinstance(item, dict)
                and item.get("name")
            }
            unqueried_tables.update(
                expected_tables.intersection(skipped_names)
            )
            if unqueried_tables:
                unscored_logging_context.append(
                    "the completed request did not query the route table(s): "
                    + ", ".join(sorted(unqueried_tables))
                )
                continue
            row_evidence = _route_ingestion_row_evidence(
                resource_id,
                workspace_rows,
                route=route,
                queried_tables=queried_tables,
            )
            if row_evidence["positive_rows"]:
                if (
                    _normalized_route_category_groups(route)
                    or _route_overlap_evidence(
                        route,
                        resource_routes,
                        workspace_id,
                    )
                ):
                    unscored_logging_context.append(
                        "positive source rows were retained, but overlapping "
                        "settings or category groups prevent unique route "
                        "attribution"
                    )
                continue
            if row_evidence["invalid_provenance_rows"]:
                unscored_logging_context.append(
                    "matching source/category rows had missing, incompatible, "
                    "or unsubmitted table provenance and were not scored"
                )
            elif row_evidence["malformed_count_rows"]:
                unscored_logging_context.append(
                    "matching ingestion rows had malformed counts and were not scored"
                )
            elif row_evidence["zero_rows"]:
                unscored_logging_context.append(
                    "the completed exact source/category query returned zero matches; quiet workload remains possible"
                )
            else:
                unscored_logging_context.append(
                    "no recent exact source/category row was observed; quiet workload remains possible"
                )
        key_assignments = _key_permission_assignments(snapshot, resource_id, resource_type)
        if key_assignments and properties.get("disableLocalAuth") is False:
            signals.append("an inherited role may permit key read or regeneration")
        elif (
            key_assignments
            and properties.get("disableLocalAuth") is None
        ):
            unscored_logging_context.append(
                "key permissions exist but the local-auth setting is unresolved"
            )
        if len(signals) < 2:
            continue
        severity = Severity.CRITICAL if len(signals) >= 4 else Severity.HIGH
        signal_actions: list[str] = []
        if network_signal and network_signal in signals:
            signal_actions.append(
                "confirm the approved client path and restrict the observed "
                "public network posture using the service-specific firewall "
                "contract"
            )
        if "local/key authentication is allowed" in signals:
            signal_actions.append(
                "migrate approved clients to Entra authentication before "
                "disabling local authentication"
            )
        if (
            "no enabled diagnostic log destination was observed"
            in signals
        ):
            signal_actions.append(
                "configure the required diagnostic destination at this "
                "exact resource scope"
            )
        if (
            "Defender reported an unhealthy assessment"
            in signals
        ):
            signal_actions.append(
                "review and disposition the retained unhealthy Defender "
                "assessment"
            )
        if (
            "an inherited role may permit key read or regeneration"
            in signals
        ):
            signal_actions.append(
                "confirm the inherited key permission is necessary and "
                "narrow it through access change control when it is not"
            )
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
                    "Prioritize this resource because multiple independently "
                    "collected weaknesses converge. Address only the retained "
                    "signals: "
                    + "; ".join(signal_actions)
                    + ". Validate each change independently."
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
            "API Management",
            "AI Resource Network Configuration",
            "AI Resource Service Endpoint",
            "AI Model Deployments",
            "AI RAI Policies",
            "Foundry Projects",
            "Linked Key Vault Configuration",
            "Linked Subscription Visibility",
        ),
        "RBAC and PIM": ("RBAC", "PIM", "Managed identity resource links"),
        "Azure Policy": ("Azure Policy",),
        "Cost Management": ("Cost Budgets", "Cost Management", "Cost Anomaly"),
        "Monitoring": (
            "Diagnostic",
            "Activity Log",
            "Action Groups",
            "Scheduled Query",
            "Metric Alerts",
            "Foundry Projects",
            "Foundry App Insights",
            "Application Insights",
            "Microsoft Entra",
        ),
        "Defender for Cloud": ("Defender",),
        "Microsoft Sentinel": ("Sentinel", "Log Analytics", "Cross-subscription"),
        "Microsoft Graph": (
            "Graph Conditional Access",
            "Graph Risky Users",
            "Graph Privileged Group Membership",
            "Graph Privileged Sign-ins",
            "Graph Authentication Registration",
            "Microsoft Graph Session",
            "Microsoft Graph",
        ),
    }
    least_privilege = {
        "Inventory": "Azure Resource Graph and resource read access for the selected subscriptions.",
        "RBAC and PIM": "Role assignment/definition and PIM schedule/policy read operations.",
        "Azure Policy": "Policy assignment, definition, initiative, and exemption read operations.",
        "Cost Management": "Budget, scheduled action, cost alert, and referenced action-group read operations.",
        "Monitoring": (
            "Diagnostic settings/categories, Activity Log, tenant Entra diagnostic "
            "reads, safe Foundry/App Insights metadata, aggregate table query, alert "
            "rule, and action-group reads as applicable."
        ),
        "Defender for Cloud": "Microsoft.Security/pricings and assessments read operations.",
        "Microsoft Sentinel": (
            "Workspace/table/query reads for independent Log Analytics checks; "
            "separate Microsoft.SecurityInsights read only for Sentinel configuration."
        ),
        "Microsoft Graph": "Only the documented Graph scopes for the requested identity checks.",
    }
    sources = snapshot.get("sources", []) or []
    gaps = snapshot.get("coverage_gaps", []) or []
    metadata = snapshot.get("metadata") or {}
    if metadata.get("defender_assessment_scope"):
        least_privilege["Defender for Cloud"] = (
            "Microsoft.Security/pricings/read, Microsoft.ResourceGraph/resources/read "
            "and read access to the queried Microsoft.Security/assessments."
        )
    known_subscription_ids = [
        str(subscription.get("subscriptionId"))
        for subscription in snapshot.get(
            "subscriptions",
            [],
        )
        if subscription.get("subscriptionId")
    ]
    app_prerequisites: dict[str, set[str]] = {}
    app_scopes = {app["subscription_id"].lower() for app in snapshot.get("hosted_apps") or []}
    if "hosted_apps" in snapshot:
        component_map["Hosted AI applications"] = ("Hosted application", "Managed identity resource links")
        least_privilege["Hosted AI applications"] = (
            "Read visible app, slot, environment and managed identity metadata through Azure Resource Graph."
        )
        primary = primary_targets(snapshot, directory_id(metadata.get("tenant_id")),
                                  {sid.lower() for sid in known_subscription_ids})
        for read in [*sources, *gaps]:
            scope = _normalized_resource_id(read.get("scope"))
            if read.get("component") == "RBAC Assignments" and scope in primary and not read.get("complete"):
                app_prerequisites.setdefault(scope.split("/")[2], set()).add("AI resource role assignments")
        for assignment in snapshot.get("role_assignments") or []:
            props = assignment.get("properties") or {}
            scope = _normalized_resource_id(props.get("scope"))
            if scope not in primary or str(props.get("principalType")).lower() not in {"serviceprincipal", "managedidentity"}:
                continue
            definition = (snapshot.get("role_definitions") or {}).get(str(props.get("roleDefinitionId")).lower())
            if not definition or not role_definition_decision(definition)["definition_readable"]:
                app_prerequisites.setdefault(scope.split("/")[2], set()).add("AI resource role definitions")
    # A linked subscription that failed validation is outside the assessment.
    # Retain its visibility read under shared inventory, not as another subscription.
    def external_visibility(item: dict[str, Any]) -> bool:
        if item.get("component") != "Linked Subscription Visibility":
            return False
        matches, scoped = evidence_subscription_scope(item, known_subscription_ids)
        return scoped and not matches

    rows = []
    scopes: list[tuple[str | None, str]] = [
        (
            str(subscription.get("subscriptionId")),
            subscription_label(subscription.get("subscriptionId"), subscription.get("displayName")),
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
                and _scope_evidence_applies_to_subscription(
                    item,
                    subscription_id,
                    known_subscription_ids,
                )
            ]
            relevant_gaps = [
                item
                for item in gaps
                if any(
                    prefix.lower() in str(item.get("component", "")).lower()
                    for prefix in prefixes
                )
                and _scope_evidence_applies_to_subscription(
                    item,
                    subscription_id,
                    known_subscription_ids,
                )
            ]
            external_scopes = []
            if subscription_id is None and control == "Inventory":
                relevant_sources.extend(item for item in sources if external_visibility(item) and not item.get("complete"))
                for gap in gaps:
                    if external_visibility(gap):
                        relevant_gaps.append(gap)
                        if gap.get("scope"):
                            external_scopes.append(gap["scope"])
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
            boundary = None
            if subscription_id and control == "Monitoring":
                boundary = (metadata.get("activity_window") or {}).get("scope")
            elif subscription_id and control == "Defender for Cloud":
                boundary = metadata.get("defender_assessment_scope")
            elif control == "Hosted AI applications" and relevant_sources:
                boundary = (
                    "Only visible exact AI role links and best-effort Service Connector references were checked. "
                    "Resource Graph does not guarantee linker indexing. Empty results cannot rule out other clients."
                )
                sid = str(subscription_id or "").lower()
                if app_prerequisites.get(sid):
                    boundary += " Incomplete prerequisites: " + ", ".join(sorted(app_prerequisites[sid])) + "."
                    if state == "ASSESSED":
                        state = "PARTIAL"
                elif sid not in app_scopes and state == "ASSESSED":
                    state = "UNASSESSED"
                    boundary += " No related hosted application was established for this subscription."
            rows.append(
                {
                    "subscription_id": subscription_id,
                    "scope_label": label,
                    "control": control,
                    "state": state,
                    "successful_source_count": len(successes),
                    "incomplete_source_count": len(incomplete),
                    "coverage_gap_count": len(relevant_gaps),
                    **({"external_subscription_scopes": sorted(set(external_scopes))} if external_scopes else {}),
                    "reasons": ([boundary] if boundary else []) + list(
                        dict.fromkeys(
                            str(item.get("reason") or item.get("error"))
                            for item in [*relevant_gaps, *incomplete]
                            if item.get("reason") or item.get("error")
                        )
                    ),
                    "least_privilege_read": least_privilege[control],
                }
            )
    apply_inventory_limits(rows, incomplete_inventory(snapshot))
    return rows


def _build_landing_zone_alignment(
    snapshot: dict[str, Any],
    findings: list[Finding],
) -> list[dict[str, Any]]:
    areas = [
        {
            "area_id": "billing-entra",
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
            "area_id": "identity-access",
            "area": "Identity and access management",
            "plane": "platform and workload",
            "controls": {
                "RBAC and PIM",
                "AI data-plane access",
                "AI key access",
                "Linked Key Vault",
                "Keyless authentication",
            },
            "gap_terms": ("RBAC", "PIM", "Graph", "Role", "AI Resource Inventory", "Resource Group Inventory", "AI Dependency Inventory"),
            "automated": "Role assignments, inheritance, PIM metadata, role potential, and principal aggregation.",
            "not_verified": "Business justification, ownership, access reviews, and unreadable Graph identities.",
        },
        {
            "area_id": "resource-organization",
            "area": "Resource organization",
            "plane": "platform",
            "controls": {"Coverage"},
            "gap_terms": ("Management Groups", "Subscription", "Resource Group", "Inventory"),
            "automated": "Subscriptions, resource groups, resource IDs, and management-group ancestry where readable.",
            "not_verified": "Organizational intent, naming standards, subscription vending, and excluded management-group scope.",
        },
        {
            "area_id": "network-connectivity",
            "area": "Network topology and connectivity",
            "plane": "platform and workload",
            "controls": {
                "AI network exposure",
                "AI gateway ingress",
                "AI gateway relationship",
                "Hosted AI application",
            },
            "gap_terms": ("Network", "Private", "Inventory", "Hosted application"),
            "automated": "Public access, firewall defaults, private endpoints, hosted app ingress and gateway configuration.",
            "not_verified": "DNS resolution, routing, hub/spoke intent, firewall path, hybrid connectivity, and packet reachability.",
        },
        {
            "area_id": "security",
            "area": "Security",
            "plane": "platform and workload",
            "controls": {
                "Defender for Cloud",
                "Encryption",
                "Responsible AI configuration",
                "Correlated AI risk",
            },
            "gap_terms": ("Defender", "RAI", "AI Model", "Key Vault", "AI Resource Inventory", "AI Dependency Inventory"),
            "automated": "Defender plans/assessments and AI resource security configuration.",
            "not_verified": "Application threats, runtime content behavior, incident response effectiveness, and custom threat models.",
        },
        {
            "area_id": "management-observability",
            "area": "Management",
            "plane": "platform and workload",
            "controls": {
                "Security logging",
                "Security monitoring",
                "Microsoft Sentinel",
                "Sentinel ingestion",
                "Sentinel analytics",
                "Sentinel retention",
                "Azure Activity Log",
                "Identity logging",
                "Foundry application observability",
                "Log Analytics data export",
            },
            "gap_terms": ("Diagnostic", "Monitor", "Sentinel", "Log Analytics", "Activity", "AI Resource Inventory", "AI Dependency Inventory"),
            "automated": "Diagnostics, workspace routing, aggregate ingestion, Sentinel rules/health, alerts, and retention.",
            "not_verified": "Recovery, SLOs, alert delivery, operator response, backup restoration, and payload-level detection quality.",
        },
        {
            "area_id": "governance",
            "area": "Governance",
            "plane": "platform",
            "controls": {
                "AI policy guardrails",
                "AI model lifecycle",
            },
            "gap_terms": ("Policy", "Management Groups", "AI Resource Inventory"),
            "automated": "Assignments, effects, enforcement mode, exemptions, and selected actual-resource correlation.",
            "not_verified": "Organization-specific compliance baseline and excluded or unreadable parent scopes.",
        },
        {
            "area_id": "platform-automation-devops",
            "area": "Platform automation and DevOps",
            "plane": "platform",
            "controls": set(),
            "gap_terms": (),
            "automated": "No deployment-pipeline or platform automation assessment.",
            "not_verified": "Infrastructure as code, CI/CD identities, policy-as-code, drift control, release governance, and rollback automation.",
        },
    ]
    gaps = snapshot.get("coverage_gaps", []) or []
    manual_controls = {"Manual AI security assessment"}
    mapped_controls = {
        control
        for area in areas
        for control in area["controls"]
    }
    observed_automated_controls = {
        finding.control
        for finding in findings
        if finding.control not in manual_controls
    }
    unmapped_automated_controls = sorted(
        observed_automated_controls - mapped_controls
    )
    result = []
    for area in areas:
        related_by_id = {
            finding.finding_id: finding
            for finding in findings
            if finding.control in area["controls"]
        }
        related = list(related_by_id.values())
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
                "area_id": area["area_id"],
                "area": area["area"],
                "plane": area["plane"],
                "classification": "EVIDENCE_ALIGNMENT",
                "state": state,
                "included_controls": sorted(area["controls"]),
                "explicitly_excluded_controls": sorted(
                    manual_controls
                ),
                "unmapped_automated_controls": (
                    unmapped_automated_controls
                ),
                "automated_evidence": area["automated"],
                "not_verified": area["not_verified"],
                "finding_count": len(related),
                "finding_ids": sorted(related_by_id),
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
            "Check how the AI application handles untrusted instructions",
            Severity.HIGH,
            (
                "Test untrusted instructions in user input, retrieved documents, tool output, and "
                "multimodal content. Verify instruction hierarchy, tool confirmation, output "
                "validation, content filtering, and prompt-shield behavior."
            ),
        ),
        (
            "agent-tool-permissions",
            "Review agent and tool permissions before high-impact actions",
            Severity.CRITICAL,
            (
                "Inventory every agent, connection, identity, tool, action, and data source. Verify "
                "least privilege, human approval for high-impact actions, transaction boundaries, "
                "idempotency, rate controls, and revocation paths."
            ),
        ),
        (
            "rag-data-leakage",
            "Check who can see private documents in AI answers",
            Severity.HIGH,
            (
                "Verify document-level authorization, tenant isolation, index ACL propagation, "
                "citation/provenance, stale-content handling, data residency, and exfiltration "
                "resistance using synthetic test data."
            ),
        ),
        (
            "ai-supply-chain",
            "Verify AI application and model artifact provenance",
            Severity.HIGH,
            (
                "Review model sources, packages, containers, prompt templates, evaluation datasets, "
                "extensions, MCP servers, CI/CD identities, signing, vulnerability scanning, and "
                "provenance attestations."
            ),
        ),
        (
            "shadow-ai-boundary",
            "Confirm whether AI runs outside inventoried Azure AI resources",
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
    return role_permission_impacts(definition)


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
    *,
    budget_name: str,
    budget_scope: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not alerts:
        return [], []
    budget_name_lower = budget_name.lower()
    budget_scope_lower = _canonical_arm_scope(budget_scope)
    matches: list[dict[str, Any]] = []
    ambiguous: list[dict[str, Any]] = []
    for alert in alerts:
        properties = alert.get("properties", {}) or {}
        definition = properties.get("definition", {}) or {}
        definition_type = str(definition.get("type") or "").lower()
        reported_scope = _canonical_arm_scope(
            properties.get("scope")
        )
        alert_scope = _resource_scope_before(
            alert.get("id"),
            "/providers/microsoft.costmanagement/alerts/",
        )
        cost_entity_id = str(
            properties.get("costEntityId") or ""
        ).lower()
        definition_budget_name = str(
            definition.get("budgetName") or ""
        ).lower()
        budget_type = definition_type in {
            "budget",
            "budgetforecast",
        }
        exact = (
            budget_type
            and alert_scope == budget_scope_lower
            and cost_entity_id == budget_name_lower
            and (
                not reported_scope
                or reported_scope == budget_scope_lower
            )
            and (
                not definition_budget_name
                or definition_budget_name == budget_name_lower
            )
        )
        if exact:
            matches.append(alert)
        elif (
            budget_type
            and alert_scope == budget_scope_lower
            and (
                not cost_entity_id
                or (
                    definition_budget_name
                    and definition_budget_name
                    != cost_entity_id
                )
                or (
                    reported_scope
                    and reported_scope != budget_scope_lower
                )
            )
        ):
            ambiguous.append(alert)
    return matches, ambiguous


def _canonical_arm_scope(value: Any) -> str:
    text = str(value or "").strip().rstrip("/")
    if not text:
        return ""
    return (
        text.lower()
        if text.startswith("/")
        else f"/{text.lower()}"
    )


def _resource_scope_before(
    resource_id: Any,
    marker: str,
) -> str:
    normalized = _canonical_arm_scope(resource_id)
    index = normalized.find(marker)
    return normalized[:index] if index >= 0 else ""


def _scheduled_action_scope(action: dict[str, Any]) -> str:
    return _resource_scope_before(
        action.get("id"),
        "/providers/microsoft.costmanagement/scheduledactions/",
    )


def _cost_alert_summary(alert: dict[str, Any]) -> dict[str, Any]:
    properties = alert.get("properties", {}) or {}
    definition = properties.get("definition", {}) or {}
    details = properties.get("details", {}) or {}
    threshold_fraction = _number(
        details.get("threshold")
    )
    threshold_percent = (
        threshold_fraction * 100
        if threshold_fraction is not None
        and math.isfinite(threshold_fraction)
        and threshold_fraction >= 0
        else None
    )
    return {
        "id": alert.get("id"),
        "name": alert.get("name"),
        "alert_type": properties.get("alertType"),
        "definition_type": definition.get("type"),
        "status": properties.get("status"),
        "scope": properties.get("scope"),
        "cost_entity_id": properties.get("costEntityId"),
        "creation_time": properties.get("creationTime"),
        "close_time": properties.get("closeTime"),
        "threshold_fraction": threshold_fraction,
        "threshold_percent": threshold_percent,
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


def _validated_diagnostic_categories(
    categories: Any,
) -> tuple[list[dict[str, Any]], bool, int]:
    if not isinstance(categories, list):
        return [], False, 0
    valid: list[dict[str, Any]] = []
    malformed_count = 0
    for item in categories:
        if not isinstance(item, dict):
            malformed_count += 1
            continue
        name = item.get("name")
        properties = item.get("properties")
        if (
            not isinstance(name, str)
            or not name.strip()
            or not isinstance(properties, dict)
            or str(properties.get("categoryType") or "").lower()
            not in {"logs", "metrics"}
        ):
            malformed_count += 1
            continue
        groups = properties.get("categoryGroups", [])
        if groups is None:
            groups = []
        if not isinstance(groups, list) or any(
            not isinstance(group, str) or not group.strip()
            for group in groups
        ):
            malformed_count += 1
            continue
        valid.append(item)
    return valid, malformed_count == 0, malformed_count


def _validated_diagnostic_settings(
    settings: Any,
) -> tuple[list[dict[str, Any]], bool, int]:
    if not isinstance(settings, list):
        return [], False, 0
    valid: list[dict[str, Any]] = []
    malformed_count = 0
    for setting in settings:
        if not isinstance(setting, dict):
            malformed_count += 1
            continue
        properties = setting.get("properties")
        if not isinstance(properties, dict):
            malformed_count += 1
            continue
        logs = properties.get("logs", [])
        metrics = properties.get("metrics", [])
        if logs is None:
            logs = []
        if metrics is None:
            metrics = []
        if not isinstance(logs, list) or not isinstance(metrics, list):
            malformed_count += 1
            continue
        valid_logs: list[dict[str, Any]] = []
        valid_metrics: list[dict[str, Any]] = []
        for records, target in (
            (logs, valid_logs),
            (metrics, valid_metrics),
        ):
            for record in records:
                if not isinstance(record, dict):
                    malformed_count += 1
                    continue
                if not isinstance(record.get("enabled"), bool):
                    malformed_count += 1
                    continue
                if not (
                    isinstance(record.get("category"), str)
                    and str(record.get("category")).strip()
                    or isinstance(
                        record.get("categoryGroup"),
                        str,
                    )
                    and str(record.get("categoryGroup")).strip()
                ):
                    malformed_count += 1
                    continue
                target.append(record)
        _, malformed_destinations = _setting_destination_validation(
            properties
        )
        malformed_count += len(malformed_destinations)
        valid.append(
            {
                **setting,
                "properties": {
                    **properties,
                    "logs": valid_logs,
                    "metrics": valid_metrics,
                },
            }
        )
    return valid, malformed_count == 0, malformed_count


def _validated_log_table_index(
    tables: Any,
) -> tuple[dict[str, dict[str, Any]], bool, int]:
    if not isinstance(tables, list):
        return {}, False, 0
    index: dict[str, dict[str, Any]] = {}
    duplicate_names: set[str] = set()
    malformed_count = 0
    for table in tables:
        if not isinstance(table, dict):
            malformed_count += 1
            continue
        name = table.get("name")
        properties = table.get("properties")
        normalized_name = str(name or "").strip().lower()
        if (
            not normalized_name
            or not isinstance(properties, dict)
        ):
            malformed_count += 1
            continue
        if normalized_name in duplicate_names:
            malformed_count += 1
            continue
        if normalized_name in index:
            malformed_count += 1
            duplicate_names.add(normalized_name)
            index.pop(normalized_name, None)
            continue
        index[normalized_name] = table
    return index, malformed_count == 0, malformed_count


def _aggregate_rows_well_formed(
    rows: Any,
    *,
    source_id_field: str,
) -> bool:
    if not isinstance(rows, list):
        return False
    for row in rows:
        if not isinstance(row, dict):
            return False
        source_id = row.get(source_id_field)
        source_table = row.get("SourceTable")
        if (
            not isinstance(source_id, str)
            or not source_id.strip()
            or not isinstance(source_table, str)
            or not source_table.strip()
            or _validated_event_count(
                row.get("EventCount")
            )
            is None
        ):
            return False
    return True


def _metric_total(metrics: dict[str, Any], metric_name: str) -> int | float | None:
    summary = _metric_summary(metrics, metric_name)
    if (
        summary is not None
        and summary.get("data_present") is True
    ):
        value = summary.get("total")
        return value if _is_valid_metric_total(value) else None
    return None


def _is_finite_metric_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _is_valid_metric_total(value: Any) -> bool:
    return bool(
        _is_finite_metric_number(value)
        and float(value) >= 0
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


def _source_complete_for_subscription(
    snapshot: dict[str, Any],
    component: str,
    subscription_id: str,
) -> bool:
    known_subscription_ids = [
        str(subscription.get("subscriptionId"))
        for subscription in snapshot.get(
            "subscriptions",
            [],
        )
        if subscription.get("subscriptionId")
    ]
    relevant_sources = [
        item
        for item in snapshot.get("sources", []) or []
        if str(item.get("component") or "").lower()
        == component.lower()
        and _scope_evidence_applies_to_subscription(
            item,
            subscription_id,
            known_subscription_ids,
        )
    ]
    relevant_gaps = [
        item
        for item in snapshot.get("coverage_gaps", []) or []
        if str(item.get("component") or "").lower()
        == component.lower()
        and _scope_evidence_applies_to_subscription(
            item,
            subscription_id,
            known_subscription_ids,
        )
    ]
    return bool(relevant_sources) and not relevant_gaps and all(
        item.get("complete") is True
        for item in relevant_sources
    )


def _setting_details(settings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "id": setting.get("id"),
            "name": setting.get("name") or str(setting.get("id") or "").rstrip("/").rsplit("/", 1)[-1],
            "destinations": _setting_destination_records(setting["properties"]),
            "enabled": [
                log["category"] for log in setting["properties"]["logs"]
                if log["enabled"] and log.get("category")
            ],
            "groups": [
                log["categoryGroup"] for log in setting["properties"]["logs"]
                if log["enabled"] and log.get("categoryGroup")
            ],
        }
        for setting in settings
    ]


def _diagnostic_category_comparison(
    categories: list[dict[str, Any]] | None,
    settings: list[dict[str, Any]] | None,
    resource_type: str = "",
    *,
    categories_complete: bool = True,
    settings_complete: bool = True,
) -> dict[str, Any]:
    (
        valid_categories,
        category_inventory_well_formed,
        malformed_category_record_count,
    ) = _validated_diagnostic_categories(categories)
    (
        valid_settings,
        settings_inventory_well_formed,
        malformed_setting_record_count,
    ) = _validated_diagnostic_settings(settings)
    source_evidence_complete = bool(
        categories_complete
        and settings_complete
        and category_inventory_well_formed
        and settings_inventory_well_formed
    )
    supported_logs: dict[str, str] = {}
    supported_metrics: dict[str, str] = {}
    category_groups: dict[str, set[str]] = {}
    for category in valid_categories:
        properties = category.get("properties", {}) or {}
        name = str(category.get("name", "")).strip()
        normalized_name = normalize_diagnostic_category(name)
        category_type = str(
            properties.get("categoryType", "")
        ).lower()
        if category_type == "metrics":
            supported_metrics.setdefault(normalized_name, name)
            continue
        if category_type != "logs":
            continue
        supported_logs.setdefault(normalized_name, name)
        for group in properties.get("categoryGroups", []) or []:
            normalized_group = normalize_diagnostic_category(group)
            if normalized_group:
                category_groups.setdefault(
                    normalized_group,
                    set(),
                ).add(normalized_name)
    normalized_type = str(resource_type).lower()
    normalized_supported = supported_logs
    required_not_advertised: list[str] = []
    recommended_not_advertised: list[str] = []
    if normalized_type == "microsoft.cognitiveservices/accounts":
        required_names = {"audit"}
        recommended_names = {"requestresponse"}
        operational_names = {
            "azureopenairequestusage",
            "managednetworkevent",
        }
        optional_names = {"trace"}
    elif (
        normalized_type
        == "microsoft.cognitiveservices/accounts/projects"
    ):
        required_names = {"audit"}
        recommended_names = set()
        operational_names = set()
        optional_names = {"trace"}
    elif normalized_type == "microsoft.resources/subscriptions":
        required_names = {"administrative"}
        recommended_names = set()
        operational_names = set()
        optional_names = set()
    else:
        required_names = {
            name
            for name in normalized_supported
            if name in {
                "audit",
                "operationlogs",
                "developerportalauditlogs",
                "gatewaylogs",
                "gatewayllmlogs",
                "gatewaymcplogs",
                "amlonlineendpointeventlog",
                "amlonlineendpointtrafficlog",
            }
        }
        recommended_names = set()
        operational_names = {
            name
            for name in normalized_supported
            if name in {"managednetworkevent"}
        }
        optional_names = {
            name
            for name in normalized_supported
            if name in {"trace"}
        }
    if normalized_type in {
        "microsoft.cognitiveservices/accounts",
        "microsoft.cognitiveservices/accounts/projects",
    }:
        required = ["Audit"]
        advertised_required = [
            normalized_supported["audit"]
        ] if "audit" in normalized_supported else []
        required_not_advertised = (
            ["Audit"]
            if source_evidence_complete
            and "audit" not in normalized_supported
            else []
        )
    else:
        required = sorted(
            normalized_supported[name]
            for name in required_names
            if name in normalized_supported
        )
        advertised_required = list(required)
    recommended = sorted(
        normalized_supported[name]
        for name in recommended_names
        if name in normalized_supported
    )
    if (
        normalized_type == "microsoft.cognitiveservices/accounts"
        and source_evidence_complete
        and "requestresponse" not in normalized_supported
    ):
        recommended_not_advertised = ["RequestResponse"]
    operational = sorted(
        normalized_supported[name]
        for name in operational_names
        if name in normalized_supported
    )
    optional = sorted(
        normalized_supported[name]
        for name in optional_names
        if name in normalized_supported
    )
    enabled_categories: dict[str, str] = {}
    routed_categories: dict[str, str] = {}
    unrouted_categories: dict[str, str] = {}
    enabled_groups: dict[str, str] = {}
    routed_groups: dict[str, str] = {}
    enabled_metrics: dict[str, str] = {}
    routed_metrics: dict[str, str] = {}
    for setting in valid_settings:
        properties = setting.get("properties", {}) or {}
        has_destination = bool(_setting_destination_records(properties))
        for log in properties.get("logs", []) or []:
            if log.get("enabled") is not True:
                continue
            if log.get("category"):
                category_name = str(log["category"]).strip()
                normalized_category = normalize_diagnostic_category(
                    category_name
                )
                enabled_categories.setdefault(
                    normalized_category,
                    category_name,
                )
                (
                    routed_categories
                    if has_destination
                    else unrouted_categories
                ).setdefault(normalized_category, category_name)
            if log.get("categoryGroup"):
                group_name = str(log["categoryGroup"]).strip()
                normalized_group = normalize_diagnostic_category(
                    group_name
                )
                enabled_groups.setdefault(normalized_group, group_name)
                if has_destination:
                    routed_groups.setdefault(
                        normalized_group,
                        group_name,
                    )
        for metric in properties.get("metrics", []) or []:
            if metric.get("enabled") is not True:
                continue
            category_name = str(metric.get("category") or "").strip()
            if not category_name:
                continue
            normalized_category = normalize_diagnostic_category(
                category_name
            )
            enabled_metrics.setdefault(
                normalized_category,
                category_name,
            )
            if has_destination:
                routed_metrics.setdefault(
                    normalized_category,
                    category_name,
                )
    covered = set(routed_categories)
    for group in routed_groups:
        covered.update(category_groups.get(group, set()))
    if "alllogs" in routed_groups:
        covered.update(supported_logs)
    setting_details = _setting_details(valid_settings)
    for detail in setting_details:
        expanded = {normalize_diagnostic_category(name): name for name in detail["enabled"]}
        for group in detail["groups"]:
            key = normalize_diagnostic_category(group)
            for name in supported_logs if key == "alllogs" else category_groups.get(key, ()):
                expanded.setdefault(name, supported_logs[name])
        detail["enabled"] = sorted(expanded.values(), key=str.casefold)
        if not detail["destinations"]:
            unrouted_categories.update(expanded)
    unresolved_groups = sorted(
        routed_groups[group]
        for group in routed_groups
        if group != "alllogs" and group not in category_groups
    )
    advertised_required_by_name = {
        normalize_diagnostic_category(name): name
        for name in advertised_required
    }
    required_by_name = {
        normalize_diagnostic_category(name): name
        for name in required
    }
    recommended_by_name = {
        normalize_diagnostic_category(name): name
        for name in recommended
    }
    missing_candidates = sorted(
        advertised_required_by_name[name]
        for name in advertised_required_by_name
        if name not in covered
    )
    missing = (
        missing_candidates
        if source_evidence_complete and not unresolved_groups
        else []
    )
    unresolved_required = (
        sorted(
            required_by_name[name]
            for name in required_by_name
            if name not in covered
        )
        if not source_evidence_complete or unresolved_groups
        else []
    )
    missing_recommended_candidates = sorted(
        recommended_by_name[name]
        for name in recommended_by_name
        if name not in covered
    )
    missing_recommended = (
        missing_recommended_candidates
        if source_evidence_complete and not unresolved_groups
        else []
    )
    configured_unsupported = sorted(
        enabled_categories[name]
        for name in enabled_categories
        if name not in supported_logs
    )
    return {
        "setting_details": setting_details,
        "covered_categories": sorted(
            (supported_logs[name] for name in covered if name in supported_logs), key=str.casefold,
        ),
        "verification_tables": _diagnostic_route_table_candidates(
            resource_type, advertised_required, [], "UNREPORTED", [],
        ),
        "supported_security_categories": advertised_required,
        "required_security_categories": required,
        "advertised_required_categories": advertised_required,
        "recommended_security_categories": recommended,
        "required_categories_not_advertised": (
            required_not_advertised
        ),
        "recommended_categories_not_advertised": (
            recommended_not_advertised
        ),
        "operational_categories": operational,
        "optional_categories": optional,
        "supported_log_categories": sorted(
            supported_logs.values(),
            key=str.casefold,
        ),
        "supported_metric_categories": sorted(
            supported_metrics.values(),
            key=str.casefold,
        ),
        "enabled_categories": sorted(
            enabled_categories.values(),
            key=str.casefold,
        ),
        "enabled_category_groups": sorted(
            enabled_groups.values(),
            key=str.casefold,
        ),
        "routed_categories": sorted(
            routed_categories.values(),
            key=str.casefold,
        ),
        "routed_category_groups": sorted(
            routed_groups.values(),
            key=str.casefold,
        ),
        "enabled_unrouted_categories": sorted(
            unrouted_categories.values(),
            key=str.casefold,
        ),
        "unresolved_category_groups": unresolved_groups,
        "configured_unsupported_categories": configured_unsupported,
        "enabled_metrics": sorted(
            enabled_metrics.values(),
            key=str.casefold,
        ),
        "routed_metrics": sorted(
            routed_metrics.values(),
            key=str.casefold,
        ),
        "missing_security_categories": missing,
        "unresolved_required_categories": unresolved_required,
        "missing_recommended_categories": missing_recommended,
        "source_evidence_complete": source_evidence_complete,
        "category_inventory_well_formed": (
            category_inventory_well_formed
        ),
        "settings_inventory_well_formed": (
            settings_inventory_well_formed
        ),
        "malformed_category_record_count": (
            malformed_category_record_count
        ),
        "malformed_setting_record_count": (
            malformed_setting_record_count
        ),
        "blanket_all_logs_enabled": "alllogs" in routed_groups,
        "sensitive_payload_categories": [],
    }


def _matching_ingestion_rows(
    source_id: str,
    rows: list[dict[str, Any]],
    *,
    route: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    return _route_ingestion_row_evidence(
        source_id,
        rows,
        route=route,
    )["positive_rows"]


def _route_ingestion_row_evidence(
    source_id: str,
    rows: list[dict[str, Any]],
    *,
    route: dict[str, Any] | None = None,
    queried_tables: set[str] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    normalized_queried_tables = (
        {
            str(value).strip().casefold()
            for value in queried_tables
            if str(value).strip()
        }
        if queried_tables is not None
        else None
    )
    possible_rows = [
        row
        for row in rows
        if isinstance(row, dict)
        and _ingestion_row_identity_matches(source_id, row)
        and _row_mentions_route_category(row, route)
    ]
    provenance_candidates = [
        row
        for row in possible_rows
        if _ingestion_row_matches_source(source_id, row)
        and (
            normalized_queried_tables is None
            or str(
                row.get("SourceTable") or ""
            ).strip().casefold()
            in normalized_queried_tables
        )
    ]
    candidates = [
        row
        for row in provenance_candidates
        if _row_matches_route_category(row, route)
    ]
    shared_table_candidates = [
        row
        for row in provenance_candidates
        if row not in candidates
        and _row_has_shared_table_route_evidence(row, route)
    ]
    invalid_provenance_rows = [
        row
        for row in possible_rows
        if row not in candidates
        and row not in shared_table_candidates
    ]
    positive_rows = [
        row for row in candidates if _positive_event_count(row)
    ]
    zero_rows = [
        row
        for row in candidates
        if _validated_event_count(row.get("EventCount")) == 0
    ]
    malformed_count_rows = [
        row
        for row in candidates
        if row not in positive_rows and row not in zero_rows
    ]
    shared_table_positive_rows = [
        row
        for row in shared_table_candidates
        if _positive_event_count(row)
    ]
    shared_table_zero_rows = [
        row
        for row in shared_table_candidates
        if _validated_event_count(row.get("EventCount")) == 0
    ]
    shared_table_malformed_count_rows = [
        row
        for row in shared_table_candidates
        if row not in shared_table_positive_rows
        and row not in shared_table_zero_rows
    ]
    return {
        "positive_rows": positive_rows,
        "zero_rows": zero_rows,
        "malformed_count_rows": malformed_count_rows,
        "shared_table_positive_rows": shared_table_positive_rows,
        "shared_table_zero_rows": shared_table_zero_rows,
        "shared_table_malformed_count_rows": (
            shared_table_malformed_count_rows
        ),
        "invalid_provenance_rows": invalid_provenance_rows,
    }


def _ingestion_row_identity_matches(
    source_id: str,
    row: dict[str, Any],
) -> bool:
    source_lower = source_id.lower().rstrip("/")
    subscription_id = _subscription_id(source_id)
    is_subscription_scope = (
        subscription_id is not None
        and source_lower == f"/subscriptions/{subscription_id}".lower()
    )
    row_source = _normalized_resource_id(
        row.get("SourceResourceId")
    )
    row_subscription_id = str(
        row.get("SourceSubscriptionId")
        or row.get("SubscriptionId")
        or ""
    ).strip().casefold()
    return bool(
        (
            not is_subscription_scope
            and row_source
            and row_source == source_lower
        )
        or (
            is_subscription_scope
            and row_subscription_id
            and row_subscription_id == subscription_id.lower()
        )
    )


def _ingestion_row_matches_source(
    source_id: str,
    row: dict[str, Any],
) -> bool:
    source_lower = source_id.lower().rstrip("/")
    subscription_id = _subscription_id(source_id)
    is_subscription_scope = (
        subscription_id is not None
        and source_lower == f"/subscriptions/{subscription_id}".lower()
    )
    row_source = _normalized_resource_id(
        row.get("SourceResourceId")
    )
    row_subscription_id = str(
        row.get("SourceSubscriptionId")
        or row.get("SubscriptionId")
        or ""
    ).strip().casefold()
    table = str(row.get("SourceTable", "")).strip().casefold()
    if is_subscription_scope:
        return bool(
            table == "azureactivity"
            and row_subscription_id
            and row_subscription_id == subscription_id.lower()
        )
    return bool(
        table
        and table != "azureactivity"
        and row_source
        and row_source == source_lower
    )


def _row_matches_route_category(
    row: dict[str, Any],
    route: dict[str, Any] | None,
) -> bool:
    if not route:
        return True
    categories = _route_attribution_categories(route)
    category_groups = {
        normalize_diagnostic_category(value)
        for value in (
            route.get("normalized_enabled_category_groups")
            or route.get("enabled_category_groups", [])
            or []
        )
        if normalize_diagnostic_category(value)
    }
    if any(
        _row_matches_category(row, category, route=route)
        for category in categories
    ):
        return True
    if category_groups and not (
        route.get("resolved_group_categories") or []
    ):
        source_table = str(
            row.get("SourceTable") or ""
        ).strip().casefold()
        return source_table in {
            "azureactivity",
            "azurediagnostics",
            *_route_source_category_tables(route).values(),
        }
    return False


def _row_matches_category(
    row: dict[str, Any],
    category: str,
    *,
    route: dict[str, Any] | None = None,
) -> bool:
    normalized_category = normalize_diagnostic_category(category)
    event_category = normalize_diagnostic_category(
        row.get("EventCategory")
    )
    source_table = str(row.get("SourceTable") or "").strip().casefold()
    if not source_table:
        return False
    if (
        source_table
        not in {"azureactivity", "azurediagnostics"}
        and source_table in DIAGNOSTIC_TABLE_SOURCE_ID_STATES
    ):
        return False
    if route and source_table not in (
        _route_category_candidate_tables(route, category)
    ):
        return False
    dedicated_table = _route_source_category_tables(route).get(
        normalized_category
    )
    if event_category:
        return bool(
            event_category == normalized_category
            and (
                source_table
                in {"azureactivity", "azurediagnostics"}
                or (
                    dedicated_table is not None
                    and source_table == dedicated_table
                )
            )
        )
    table_categories = _route_table_categories(
        route,
        source_table,
    )
    return bool(
        dedicated_table == source_table
        and table_categories == {normalized_category}
    )


def _row_has_shared_table_route_evidence(
    row: dict[str, Any],
    route: dict[str, Any] | None,
) -> bool:
    if not route or normalize_diagnostic_category(
        row.get("EventCategory")
    ):
        return False
    source_table = str(
        row.get("SourceTable") or ""
    ).strip().casefold()
    table_categories = _route_table_categories(
        route,
        source_table,
    )
    if len(table_categories) < 2:
        return False
    categories = _route_attribution_categories(route)
    matching_categories = categories.intersection(
        table_categories
    )
    return any(
        source_table
        in _route_category_candidate_tables(route, category)
        for category in matching_categories
    )


def _row_mentions_route_category(
    row: dict[str, Any],
    route: dict[str, Any] | None,
) -> bool:
    if not route:
        return True
    categories = _route_attribution_categories(route)
    category_groups = {
        normalize_diagnostic_category(value)
        for value in (
            route.get("normalized_enabled_category_groups")
            or route.get("enabled_category_groups", [])
            or []
        )
        if normalize_diagnostic_category(value)
    }
    event_category = normalize_diagnostic_category(
        row.get("EventCategory")
    )
    source_table = str(
        row.get("SourceTable") or ""
    ).strip().casefold()
    resolved_categories = {
        normalize_diagnostic_category(value)
        for value in (
            route.get("resolved_group_categories", [])
            or []
        )
        if normalize_diagnostic_category(value)
    }
    if event_category:
        if event_category in categories:
            return True
        if category_groups and not resolved_categories:
            return True
        return False
    if any(
        _route_source_category_tables(route).get(category)
        == source_table
        for category in categories
    ):
        return True
    if category_groups and not resolved_categories:
        return bool(event_category or source_table)
    return False


def _positive_event_count(row: dict[str, Any]) -> bool:
    value = _validated_event_count(row.get("EventCount"))
    return value is not None and value > 0


def _log_records(count: Any) -> str:
    """A KQL count() of log rows, labelled as matching log records rather than events or requests."""
    noun = "matching log record" if count == 1 else "matching log records"
    return f"{count:,} {noun}" if type(count) is int else f"{count} {noun}"


def _validated_event_count(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if not isinstance(value, float):
        return None
    numeric = value
    if (
        not math.isfinite(numeric)
        or numeric < 0
        or not numeric.is_integer()
    ):
        return None
    return int(numeric)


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
    kind = str(rule.get("kind") or "").lower()
    expected_operations = (
        {"scheduled analytics rule run"}
        if kind == "scheduled"
        else {"nrt analytics rule run"}
        if kind == "nrt"
        else set()
    )
    if not expected_operations:
        return []
    return _matching_sentinel_health_resource(
        rule,
        rows,
        expected_resource_type="analytics rule",
        expected_operations=expected_operations,
    )


def _matching_sentinel_health_resource(
    resource: dict[str, Any],
    rows: list[dict[str, Any]],
    *,
    expected_resource_type: str,
    expected_operations: set[str] | None = None,
) -> list[dict[str, Any]]:
    resource_id = _normalized_resource_id(resource.get("id"))
    workspace_id = _sentinel_workspace_id(resource.get("id"))
    candidates = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if not _sentinel_resource_type_matches(
            row.get("ResourceType"),
            expected_resource_type,
        ):
            continue
        operation = str(
            row.get("Operation")
            or row.get("OperationName")
            or ""
        ).strip().lower()
        if expected_operations and operation not in expected_operations:
            continue
        row_id = _normalized_resource_id(row.get("ResourceId"))
        row_workspace_id = _normalized_resource_id(
            row.get("WorkspaceResourceId")
        )
        if (
            workspace_id
            and row_workspace_id
            and workspace_id != row_workspace_id
        ):
            continue
        candidates.append((row, row_id))
    if not resource_id:
        return []
    return [
        row
        for row, row_id in candidates
        if row_id == resource_id
    ]


def _sentinel_resource_type_matches(
    value: Any,
    expected: str,
) -> bool:
    normalized = re.sub(
        r"\s+",
        "",
        str(value or ""),
    ).casefold()
    expected_normalized = re.sub(
        r"\s+",
        "",
        expected,
    ).casefold()
    variants = {
        "dataconnector": {"dataconnector"},
        "analyticsrule": {
            "analyticsrule",
            "alertrule",
        },
    }
    return normalized in variants.get(
        expected_normalized,
        {expected_normalized},
    )


def _sentinel_workspace_id(value: Any) -> str | None:
    normalized = _normalized_resource_id(value)
    if not normalized:
        return None
    marker = "/providers/microsoft.securityinsights/"
    index = normalized.find(marker)
    return normalized[:index] if index >= 0 else None


def _sentinel_health_row_is_failure(row: dict[str, Any]) -> bool:
    failure_count = _validated_event_count(
        row.get("FailureCount")
    )
    event_count = _validated_event_count(row.get("EventCount"))
    status = str(row.get("Status") or "").strip().casefold()
    operation = str(
        row.get("Operation")
        or row.get("OperationName")
        or ""
    ).strip().casefold()
    return (
        status == "failure"
        or (
            operation == "data fetch failure summary"
            and event_count is not None
            and event_count > 0
        )
        or (
            not status
            and failure_count is not None
            and failure_count > 0
        )
    )


def _sentinel_health_failure_weight(
    row: dict[str, Any],
) -> int:
    if not _sentinel_health_row_is_failure(row):
        return 0
    return max(
        _validated_event_count(row.get("FailureCount")) or 0,
        1,
    )


def _sentinel_health_counts(
    row: dict[str, Any],
) -> dict[str, int] | None:
    event = _validated_event_count(row.get("EventCount"))
    success = _validated_event_count(row.get("SuccessCount"))
    informational = _validated_event_count(
        row.get("InformationalCount")
    )
    failure = _validated_event_count(row.get("FailureCount"))
    if any(
        value is None
        for value in (event, success, informational, failure)
    ):
        return None
    known_total = success + informational + failure
    if "UnclassifiedCount" in row:
        unclassified = _validated_event_count(
            row.get("UnclassifiedCount")
        )
        if unclassified is None:
            return None
    else:
        unclassified = event - known_total
        if unclassified < 0:
            return None
    validated = {
        "event": event,
        "success": success,
        "informational": informational,
        "failure": failure,
        "unclassified": unclassified,
    }
    if (
        validated["success"]
        + validated["informational"]
        + validated["failure"]
        + validated["unclassified"]
        != validated["event"]
    ):
        return None
    status = str(row.get("Status") or "").strip().casefold()
    if (
        status == "success"
        and (
            validated["success"] == 0
            or validated["failure"] > 0
            or validated["unclassified"] > 0
        )
        or status == "informational"
        and (
            validated["informational"] == 0
            or validated["failure"] > 0
        )
        or status == "failure"
        and validated["failure"] == 0
        or status in {"warning", "partial success"}
        and (
            validated["unclassified"] == 0
            or validated["failure"] > 0
        )
    ):
        return None
    return validated


def _sentinel_health_row_is_well_formed(
    row: dict[str, Any],
) -> bool:
    return _sentinel_health_counts(row) is not None


def _sentinel_health_row_is_positive(
    row: dict[str, Any],
) -> bool:
    operation = str(
        row.get("Operation")
        or row.get("OperationName")
        or ""
    ).lower()
    counts = _sentinel_health_counts(row)
    return (
        counts is not None
        and not _sentinel_health_row_is_failure(row)
        and operation != "data fetch failure summary"
        and counts["event"] > 0
        and counts["success"] > 0
        and counts["failure"] == 0
        and counts["unclassified"] == 0
    )


def _sum_validated_health_count(
    rows: list[dict[str, Any]],
    field: str,
) -> int:
    total = 0
    for row in rows:
        value = _validated_event_count(row.get(field))
        if value is not None:
            total += value
    return total


def _sentinel_rule_input_attribution(
    rule: dict[str, Any],
    ingestion: list[dict[str, Any]] | None,
    *,
    query_execution: dict[str, Any],
    queried_tables: set[str],
) -> dict[str, Any]:
    properties = rule.get("properties", {}) or {}
    if not isinstance(properties, dict):
        properties = {}
    required = properties.get("requiredDataConnectors")
    malformed_requirements = False
    declared_data_types: set[str] = set()
    if required is None:
        required = []
    if not isinstance(required, list):
        malformed_requirements = True
        required = []
    for connector in required:
        if not isinstance(connector, dict):
            malformed_requirements = True
            continue
        data_types = connector.get("dataTypes", [])
        if not isinstance(data_types, list):
            malformed_requirements = True
            continue
        for data_type in data_types:
            if not isinstance(data_type, str) or not data_type.strip():
                malformed_requirements = True
                continue
            declared_data_types.add(
                data_type.strip().casefold()
            )
    reported_by_rule = (
        properties.get(
            "requiredDataConnectorsReportedByAlertRule"
        )
        is True
    )
    if not reported_by_rule:
        return {
            "state": "UNRESOLVED",
            "required_data_types": [],
            "unverified_declared_data_types": sorted(
                declared_data_types
            ),
            "matching_rows": [],
            "reason": (
                "The alert-rule payload did not establish required input tables; "
                "template-only connector metadata is not treated as rule-instance evidence."
            ),
        }
    required_data_types = sorted(declared_data_types)
    if malformed_requirements:
        return {
            "state": "MALFORMED",
            "required_data_types": required_data_types,
            "unverified_declared_data_types": [],
            "matching_rows": [],
            "malformed_rows": [],
            "missing_required_data_types": [],
            "reason": (
                "The alert-rule payload reported malformed required input metadata."
            ),
        }
    if not required_data_types:
        return {
            "state": "UNRESOLVED",
            "required_data_types": [],
            "unverified_declared_data_types": [],
            "matching_rows": [],
            "reason": "The rule exposes no safe required-data metadata, so arbitrary workspace activity is not credited as relevant input.",
        }
    if query_execution.get("state") != "COMPLETED":
        state = str(
            query_execution.get("state") or "UNAVAILABLE"
        )
        return {
            "state": f"QUERY_{state}",
            "required_data_types": required_data_types,
            "matching_rows": None,
            "missing_required_data_types": [],
            "reason": (
                "Workspace ingestion was not completely queried; required inputs are "
                "unverified rather than quiet or missing."
            ),
        }
    if ingestion is None:
        return {
            "state": "UNAVAILABLE",
            "required_data_types": required_data_types,
            "matching_rows": None,
            "missing_required_data_types": [],
            "reason": "Workspace ingestion evidence is unavailable despite a completed query record.",
        }
    unqueried_types = sorted(
        set(required_data_types) - queried_tables
    )
    queried_required_types = set(required_data_types).intersection(
        queried_tables
    )
    candidate_rows = [
        row
        for row in ingestion
        if isinstance(row, dict)
        if str(row.get("SourceTable") or "").strip().lower()
        in queried_required_types
    ]
    malformed_rows = [
        row
        for row in candidate_rows
        if _validated_event_count(row.get("EventCount"))
        is None
    ]
    matching_rows = [
        row for row in candidate_rows if _positive_event_count(row)
    ]
    matched_types = {
        str(row.get("SourceTable") or "").strip().lower()
        for row in matching_rows
    }
    missing_types = sorted(
        queried_required_types - matched_types
    )
    if malformed_rows:
        return {
            "state": "MALFORMED",
            "required_data_types": required_data_types,
            "matching_rows": matching_rows,
            "malformed_rows": malformed_rows,
            "missing_required_data_types": [],
            "missing_queried_data_types": missing_types,
            "unqueried_required_data_types": unqueried_types,
            "reason": (
                "One or more exact required rule input rows had an invalid aggregate count."
            ),
        }
    if unqueried_types:
        return {
            "state": "UNQUERIED",
            "required_data_types": required_data_types,
            "matching_rows": matching_rows,
            "missing_required_data_types": [],
            "missing_queried_data_types": missing_types,
            "unqueried_required_data_types": unqueried_types,
            "reason": (
                "One or more declared required data types were not included in the "
                "completed scoped aggregate query and remain unverified."
            ),
        }
    return {
        "state": "MATCHED" if not missing_types else "NOT_OBSERVED",
        "required_data_types": required_data_types,
        "matching_rows": matching_rows,
        "missing_required_data_types": missing_types,
        "unqueried_required_data_types": [],
        "reason": (
            "One or more exact required rule input data types had no recent ingestion row."
            if missing_types
            else ""
        ),
    }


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


def _resource_name(resource_id: str) -> str:
    return resource_id.rstrip("/").rsplit("/", 1)[-1] or resource_id


def _linked_vault_principal_ids(
    resources: list[dict[str, Any]],
    vault_id: str,
) -> set[str]:
    normalized_vault = vault_id.strip().rstrip("/").lower()
    principal_ids: set[str] = set()
    for resource in resources:
        linked_vault = str(
            (resource.get("properties", {}) or {}).get("keyVault")
            or ""
        ).strip().rstrip("/").lower()
        if linked_vault != normalized_vault:
            continue
        identity = resource.get("identity", {}) or {}
        principal_id = identity.get("principalId")
        if principal_id:
            principal_ids.add(str(principal_id).lower())
        for value in (
            identity.get("userAssignedIdentities", {}) or {}
        ).values():
            if isinstance(value, dict) and value.get("principalId"):
                principal_ids.add(
                    str(value["principalId"]).lower()
                )
    return principal_ids


def _missing_role_definition_gaps(
    snapshot: dict[str, Any],
    resource_id: str,
) -> list[dict[str, Any]]:
    definitions = snapshot.get("role_definitions", {}) or {}
    gaps = []
    for assignment in snapshot.get("role_assignments", []) or []:
        properties = assignment.get("properties", {}) or {}
        scope = str(properties.get("scope") or "")
        observed_scopes = [
            str(item)
            for item in assignment.get("observedAtScopes", []) or []
        ]
        if not (
            _scope_applies(scope, resource_id)
            or any(
                _scope_applies(item, resource_id)
                for item in observed_scopes
            )
        ):
            continue
        role_id = str(
            properties.get("roleDefinitionId") or ""
        ).lower()
        definition = definitions.get(role_id, {}) if role_id else {}
        decision = role_definition_decision(definition)
        if not role_id or not decision["definition_readable"]:
            gaps.append(
                {
                    "component": "RBAC Role Definitions",
                    "scope": role_id or scope,
                    "error_code": (
                        "ROLE_DEFINITION_ID_MISSING"
                        if not role_id
                        else "ROLE_DEFINITION_UNREADABLE"
                    ),
                }
            )
    return gaps


def _vault_management_access_assignments(
    snapshot: dict[str, Any],
    vault_id: str,
) -> list[dict[str, Any]]:
    definitions = snapshot.get("role_definitions", {}) or {}
    candidates = (
        "microsoft.keyvault/vaults/write",
        "microsoft.authorization/roleassignments/write",
    )
    matches = []
    for assignment in snapshot.get("role_assignments", []) or []:
        properties = assignment.get("properties", {}) or {}
        scope = str(properties.get("scope") or "")
        observed_scopes = [
            str(item)
            for item in assignment.get("observedAtScopes", []) or []
        ]
        if not (
            _scope_applies(scope, vault_id)
            or any(
                _scope_applies(item, vault_id)
                for item in observed_scopes
            )
        ):
            continue
        role_id = str(
            properties.get("roleDefinitionId") or ""
        ).lower()
        definition = definitions.get(role_id, {})
        matching_actions = allowed_role_actions(
            definition,
            candidates,
            plane="management",
        )
        if not matching_actions:
            continue
        matches.append(
            {
                "assignment_id": assignment.get("id"),
                "principal_id": properties.get("principalId"),
                "principal_type": properties.get("principalType"),
                "role_name": (
                    definition.get("properties", {}) or {}
                ).get("roleName"),
                "assignment_scope": scope,
                "permission_plane": "management",
                "matching_actions": matching_actions,
            }
        )
    return matches


def _key_permission_assignments(
    snapshot: dict[str, Any],
    resource_id: str,
    resource_type: str,
    *,
    permission_plane: str | None = None,
    principal_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    definitions = snapshot.get("role_definitions", {}) or {}
    matches = []
    for assignment in snapshot.get("role_assignments", []) or []:
        properties = assignment.get("properties", {}) or {}
        principal_id = str(properties.get("principalId") or "")
        if (
            principal_ids is not None
            and principal_id.lower() not in principal_ids
        ):
            continue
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
        plane = permission_plane or (
            "data"
            if resource_type == "microsoft.keyvault/vaults"
            else "management"
        )
        matching_list = allowed_role_actions(
            definition,
            candidates,
            plane=plane,
        )
        if matching_list:
            matches.append(
                {
                    "assignment_id": assignment.get("id"),
                    "principal_id": principal_id,
                    "principal_type": properties.get("principalType"),
                    "role_name": role_properties.get("roleName"),
                    "assignment_scope": assignment_scope,
                    "permission_plane": plane,
                    "matching_actions": matching_list,
                }
            )
    return matches


def _vault_access_policy_summary(
    policies: list[dict[str, Any]],
    *,
    linked_principal_ids: set[str],
    applicable: bool,
) -> list[dict[str, Any]]:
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
                    "authorization_model_applicable": applicable,
                    "matches_linked_workload_identity": (
                        str(policy.get("objectId") or "").lower()
                        in linked_principal_ids
                    ),
                    "permissions": relevant,
                }
            )
    return summaries


def _permission_allows(
    candidate: str,
    allowed_patterns: list[str],
    denied_patterns: list[str],
) -> bool:
    return permission_allows(
        candidate,
        allowed_patterns,
        denied_patterns,
    )


def _scope_applies(scope: str, resource_id: str) -> bool:
    scope_lower = scope.lower().rstrip("/")
    resource_lower = resource_id.lower().rstrip("/")
    if not scope_lower:
        return False
    if scope_lower.startswith("/providers/microsoft.management/managementgroups/"):
        return resource_lower == scope_lower
    return resource_lower == scope_lower or resource_lower.startswith(scope_lower + "/")


def _classify_role(definition: dict[str, Any]) -> dict[str, Any]:
    return role_definition_decision(definition)


def _role_assignment_origin_matches(
    origin_role_assignment_id: Any,
    assignment_id: str,
) -> bool:
    origin = str(origin_role_assignment_id or "").strip().rstrip("/")
    assignment = str(assignment_id or "").strip().rstrip("/")
    if not origin or not assignment:
        return False
    if origin.lower() == assignment.lower():
        return True
    guid_pattern = re.compile(
        (
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
            r"[0-9a-f]{4}-[0-9a-f]{12}$"
        ),
        flags=re.IGNORECASE,
    )
    origin_name = origin.rsplit("/", 1)[-1]
    assignment_name = assignment.rsplit("/", 1)[-1]
    return bool(
        guid_pattern.fullmatch(origin_name)
        and guid_pattern.fullmatch(assignment_name)
        and origin_name.lower() == assignment_name.lower()
    )


def _pim_active_schedule_gap(
    snapshot: dict[str, Any],
    scope: str,
) -> bool:
    return (
        _has_gap(
            snapshot,
            "PIM roleAssignmentScheduleInstances",
            scope,
        )
        or _has_gap(
            snapshot,
            "PIM Management Group Scope",
            scope,
        )
    )


def _pim_assessment(
    principal_id: str,
    role_definition_id: str,
    scope: str,
    pim: dict[str, Any],
    snapshot: dict[str, Any],
    *,
    assignment_id: str = "",
) -> tuple[dict[str, Any], list[Evidence]]:
    eligibility = _matching_pim_items(
        pim.get("eligibility_instances", []) or [],
        principal_id,
        role_definition_id,
        scope,
        snapshot,
    )
    active = _matching_pim_items(
        pim.get("assignment_instances", []) or [],
        principal_id,
        role_definition_id,
        scope,
        snapshot,
    )
    unscoped_active = _matching_unscoped_pim_items(
        pim.get("assignment_instances", []) or [],
        principal_id,
        role_definition_id,
        snapshot,
        assignment_id=assignment_id,
    )
    origin_linked = [
        item
        for item in active
        if (
            item.get("properties", {}) or {}
        ).get("originRoleAssignmentId")
    ]
    matching_origin = [
        item
        for item in origin_linked
        if _role_assignment_origin_matches(
            (item.get("properties", {}) or {}).get(
                "originRoleAssignmentId"
            ),
            assignment_id,
        )
    ]
    origin_conflict = bool(
        origin_linked
        and len(matching_origin) != len(origin_linked)
    )
    origin_unverified = bool(
        assignment_id
        and any(
            not (
                item.get("properties", {}) or {}
            ).get("originRoleAssignmentId")
            for item in active
        )
    )
    if origin_linked:
        active = matching_origin
    if origin_conflict and not active:
        evidence = [
            _obs(
                snapshot,
                "PIM assignment-schedule rows matched the principal, role, and scope but referenced a different or unverifiable origin role assignment.",
                "Microsoft.Authorization/roleAssignmentScheduleInstances",
                {
                    "assignment_id": assignment_id,
                    "origin_role_assignment_ids": [
                        (
                            item.get("properties", {}) or {}
                        ).get("originRoleAssignmentId")
                        for item in origin_linked
                    ],
                    "origin_attribution": "CONFLICTING",
                },
            )
        ]
        return {
            "state": "active-duration-unknown",
            "active_assignment_observed": True,
            "active_schedule_observed": False,
            "eligibility_observed": bool(eligibility),
            "duration_state": "ORIGIN_CONFLICT",
            "evidence_complete": False,
            "policy_indicators": _pim_policy_indicators(
                pim,
                role_definition_id,
                scope,
            ),
        }, evidence
    linked_eligibility_ids = {
        str(
            (item.get("properties", {}) or {}).get(
                "linkedRoleEligibilityScheduleInstanceId"
            )
            or ""
        ).lower()
        for item in active
        if (
            item.get("properties", {}) or {}
        ).get("linkedRoleEligibilityScheduleInstanceId")
    }
    if linked_eligibility_ids:
        eligibility = [
            item
            for item in eligibility
            if str(item.get("id") or "").lower()
            in linked_eligibility_ids
            or str(item.get("name") or "").lower()
            in linked_eligibility_ids
        ]
    evidence: list[Evidence] = []
    if active:
        end_values = [
            item.get("properties", {}).get("endDateTime")
            or item.get("properties", {}).get("scheduleInfo", {}).get("expiration", {}).get("endDateTime")
            for item in active
        ]
        parsed_end_values = [
            _parse_datetime(value) for value in end_values if value
        ]
        duration_kinds = {
            "KNOWN_END"
            if parsed is not None
            else "INVALID_END"
            if raw
            else "NO_END_REPORTED"
            for raw, parsed in zip(end_values, [
                _parse_datetime(value) if value else None
                for value in end_values
            ])
        }
        duration_values = {
            parsed.isoformat()
            for parsed in parsed_end_values
            if parsed is not None
        }
        conflicting_duration = (
            len(duration_kinds) > 1
            or len(duration_values) > 1
        )
        pim_partial = _pim_active_schedule_gap(
            snapshot,
            scope,
        )
        if (
            conflicting_duration
            or pim_partial
            or origin_conflict
            or origin_unverified
        ):
            state = "active-duration-unknown"
            duration_state = (
                "ORIGIN_CONFLICT"
                if origin_conflict
                else "ORIGIN_UNVERIFIED"
                if origin_unverified
                else "CONFLICTING"
                if conflicting_duration
                else "PARTIAL"
            )
        elif any(parsed_end_values):
            state = "active-time-bound"
            duration_state = "KNOWN_END"
        elif any(end_values):
            state = "active-duration-unknown"
            duration_state = "INVALID_END"
        else:
            state = "permanent-active"
            duration_state = "NO_END_REPORTED"
        evidence.append(
            _obs(
                snapshot,
                f"PIM assignment schedule evidence classified the access as {state}.",
                "Microsoft.Authorization/roleAssignmentScheduleInstances",
                {
                    "instance_ids": [
                        item.get("id")
                        for item in active
                    ],
                    "end_dates": end_values,
                    "origin_role_assignment_ids": [
                        (
                            item.get("properties", {}) or {}
                        ).get("originRoleAssignmentId")
                        for item in active
                    ],
                    "origin_attribution": (
                        "CONFLICTING"
                        if origin_conflict
                        else "UNVERIFIED"
                        if origin_unverified
                        else "VERIFIED"
                    ),
                },
            )
        )
        if eligibility:
            evidence.append(
                _obs(
                snapshot,
                "A separate PIM eligibility schedule instance was also observed; it does not replace the active assignment.",
                "Microsoft.Authorization/roleEligibilityScheduleInstances",
                {
                    "instance_ids": [
                        item.get("id") for item in eligibility
                    ]
                },
            )
            )
        return {
            "state": state,
            "active_assignment_observed": True,
            "active_schedule_observed": True,
            "eligibility_observed": bool(eligibility),
            "duration_state": duration_state,
            "evidence_complete": not (
                conflicting_duration
                or pim_partial
                or origin_conflict
                or origin_unverified
            ),
            "policy_indicators": _pim_policy_indicators(
                pim,
                role_definition_id,
                scope,
            ),
        }, evidence
    if _pim_active_schedule_gap(snapshot, scope):
        evidence.append(
            _obs(
                snapshot,
                "PIM active-schedule evidence was incomplete for this active assignment.",
                "AIxSec coverage gaps",
            )
        )
        if eligibility:
            evidence.append(
                _obs(
                snapshot,
                "A PIM eligibility schedule instance was observed separately.",
                "Microsoft.Authorization/roleEligibilityScheduleInstances",
                {
                    "instance_ids": [
                        item.get("id") for item in eligibility
                    ]
                },
            )
            )
        return {
            "state": "active-duration-unknown",
            "active_assignment_observed": True,
            "active_schedule_observed": False,
            "eligibility_observed": bool(eligibility),
            "duration_state": "UNREADABLE",
            "evidence_complete": False,
            "policy_indicators": _pim_policy_indicators(
                pim,
                role_definition_id,
                scope,
            ),
        }, evidence
    if unscoped_active:
        evidence.append(
            _obs(
                snapshot,
                (
                    "A PIM assignment-schedule row matched the active "
                    "principal and role but omitted scope, so it was not "
                    "attributed to this assignment."
                ),
                "Microsoft.Authorization/roleAssignmentScheduleInstances",
                {
                    "instance_ids": [
                        item.get("id")
                        for item in unscoped_active
                    ],
                    "scope_attribution": "UNVERIFIED",
                },
            )
        )
        return {
            "state": "active-duration-unknown",
            "active_assignment_observed": True,
            "active_schedule_observed": False,
            "eligibility_observed": bool(eligibility),
            "duration_state": "SCOPE_UNVERIFIED",
            "evidence_complete": False,
            "policy_indicators": _pim_policy_indicators(
                pim,
                role_definition_id,
                scope,
            ),
        }, evidence
    if eligibility:
        evidence.append(
            _obs(
                snapshot,
                "A PIM eligibility schedule instance was observed separately from the active assignment.",
                "Microsoft.Authorization/roleEligibilityScheduleInstances",
                {
                    "instance_ids": [
                        item.get("id") for item in eligibility
                    ]
                },
            )
        )
    evidence.append(
        _inf(
            snapshot,
            "The active RBAC assignment had no matching readable PIM schedule instance and is classified as standing access.",
            "AIxSec RBAC/PIM correlation",
        )
    )
    return {
        "state": "standing-active",
        "active_assignment_observed": True,
        "active_schedule_observed": False,
        "eligibility_observed": bool(eligibility),
        "duration_state": "NO_SCHEDULE_INSTANCE",
        "evidence_complete": True,
        "policy_indicators": _pim_policy_indicators(
            pim,
            role_definition_id,
            scope,
        ),
    }, evidence


def _pim_state(
    principal_id: str,
    role_definition_id: str,
    scope: str,
    pim: dict[str, Any],
    snapshot: dict[str, Any],
) -> tuple[str, list[Evidence]]:
    assessment, evidence = _pim_assessment(
        principal_id,
        role_definition_id,
        scope,
        pim,
        snapshot,
    )
    return str(assessment["state"]), evidence


def _matching_pim_items(
    items: Iterable[dict[str, Any]],
    principal_id: str,
    role_definition_id: str,
    scope: str,
    snapshot: dict[str, Any],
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
        and bool(
            (item.get("properties", {}) or {}).get("scope")
        )
        and str(
            (item.get("properties", {}) or {}).get("scope")
        ).lower() == scope.lower()
        and _pim_instance_is_current(item, snapshot)
    ]


def _matching_unscoped_pim_items(
    items: Iterable[dict[str, Any]],
    principal_id: str,
    role_definition_id: str,
    snapshot: dict[str, Any],
    *,
    assignment_id: str = "",
) -> list[dict[str, Any]]:
    normalized_assignment_id = (
        assignment_id.strip().rstrip("/").lower()
    )
    matches = []
    for item in items:
        properties = item.get("properties", {}) or {}
        if properties.get("scope"):
            continue
        if (
            str(properties.get("principalId") or "").lower()
            != principal_id.lower()
            or not _role_id_matches(
                str(properties.get("roleDefinitionId") or ""),
                role_definition_id,
            )
            or not _pim_instance_is_current(item, snapshot)
        ):
            continue
        origin_id = (
            str(
                properties.get("originRoleAssignmentId")
                or ""
            )
            .strip()
            .rstrip("/")
            .lower()
        )
        if (
            normalized_assignment_id
            and origin_id
            and not _role_assignment_origin_matches(
                origin_id,
                normalized_assignment_id,
            )
        ):
            continue
        matches.append(item)
    return matches


def _valid_iso8601_duration(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().upper()
    if not normalized or not any(
        character.isdigit() for character in normalized
    ):
        return None
    if not re.fullmatch(
        r"P(?=\d|T)(?:\d+Y)?(?:\d+M)?(?:\d+W)?"
        r"(?:\d+D)?(?:T(?=\d)(?:\d+H)?(?:\d+M)?"
        r"(?:\d+(?:\.\d+)?S)?)?",
        normalized,
    ):
        return None
    return normalized


def _pim_policy_indicators(
    pim: dict[str, Any],
    role_definition_id: str,
    scope: str,
) -> dict[str, Any]:
    matches = [
        item
        for item in pim.get("policy_assignments", []) or []
        if _role_id_matches(
            str(
                (item.get("properties", {}) or {}).get(
                    "roleDefinitionId"
                )
                or ""
            ),
            role_definition_id,
        )
        and bool(
            (item.get("properties", {}) or {}).get("scope")
        )
        and str(
            (item.get("properties", {}) or {}).get("scope")
        ).lower() == scope.lower()
    ]
    rules = []
    for item in matches:
        for rule in (
            (item.get("properties", {}) or {}).get(
                "effectiveRules"
            )
            or []
        ):
            if not isinstance(rule, dict):
                continue
            if pim_activation_rule_kind(rule) is None:
                continue
            rules.append(rule)
    indicators: dict[str, Any] = {
        "approval_required": None,
        "mfa_required": None,
        "justification_required": None,
        "maximum_duration": None,
    }
    for rule in rules:
        setting = (
            rule.get("setting")
            if isinstance(rule.get("setting"), dict)
            else {}
        )
        rule_id = str(rule.get("id") or "").lower()
        if rule_id == "approval_enduser_assignment":
            value = (
                rule.get("isApprovalRequired")
                if "isApprovalRequired" in rule
                else setting.get("isApprovalRequired")
            )
            if isinstance(value, bool):
                indicators["approval_required"] = value
        elif rule_id == "enablement_enduser_assignment":
            enabled = (
                rule.get("enabledRules")
                if "enabledRules" in rule
                else setting.get("enabledRules")
            )
            if isinstance(enabled, list) and all(
                isinstance(item, str) for item in enabled
            ):
                enabled_rules = {
                    item.strip().lower() for item in enabled
                }
                indicators["mfa_required"] = (
                    "multifactorauthentication"
                    in enabled_rules
                )
                indicators["justification_required"] = (
                    "justification" in enabled_rules
                )
        elif rule_id == "expiration_enduser_assignment":
            value = (
                rule.get("maximumDuration")
                if "maximumDuration" in rule
                else setting.get("maximumDuration")
            )
            if (
                normalized_duration :=
                _valid_iso8601_duration(value)
            ):
                indicators["maximum_duration"] = (
                    normalized_duration
                )
    verified_fields = sorted(
        field
        for field, value in indicators.items()
        if value is not None
    )
    unverified_fields = sorted(
        set(indicators) - set(verified_fields)
    )
    return {
        "verified": not unverified_fields,
        "policy_assignment_ids": [
            item.get("id") for item in matches
        ],
        "indicators": indicators,
        "verified_fields": verified_fields,
        "unverified_fields": unverified_fields,
    }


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
        recipients.extend(
            _valid_notification_values(notification.get(key))
        )
    return recipients


def _valid_notification_values(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [
        item.strip()
        for item in value
        if isinstance(item, str) and item.strip()
    ]


def _enabled_log_destinations(settings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    enabled: list[dict[str, Any]] = []
    for setting in settings if isinstance(settings, list) else []:
        if not isinstance(setting, dict):
            continue
        properties = setting.get("properties", {}) or {}
        if not isinstance(properties, dict):
            continue
        logs = properties.get("logs", []) or []
        if not isinstance(logs, list):
            continue
        logs_enabled = any(
            isinstance(log, dict) and log.get("enabled") is True
            for log in logs
        )
        if not logs_enabled:
            continue
        categories = [
            log.get("category") or log.get("categoryGroup")
            for log in logs
            if isinstance(log, dict) and log.get("enabled") is True
        ]
        for destination in _setting_destination_records(properties):
            enabled.append(
                {
                    "setting_id": setting.get("id"),
                    **destination,
                    "categories": categories,
                }
            )
    return enabled


def _setting_destination_records(
    properties: dict[str, Any],
) -> list[dict[str, Any]]:
    valid, _ = _setting_destination_validation(properties)
    return valid


def _setting_destination_validation(
    properties: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not isinstance(properties, dict):
        return [], []
    destinations = (
        (
            "Log Analytics workspace",
            "workspaceId",
            properties.get("workspaceId"),
            _is_workspace_resource_id,
        ),
        (
            "Storage account",
            "storageAccountId",
            properties.get("storageAccountId"),
            _is_storage_account_resource_id,
        ),
        (
            "Event Hub authorization rule",
            "eventHubAuthorizationRuleId",
            properties.get("eventHubAuthorizationRuleId"),
            _is_event_hub_authorization_rule_resource_id,
        ),
        (
            "Marketplace partner",
            "marketplacePartnerId",
            properties.get("marketplacePartnerId"),
            _is_marketplace_partner_resource_id,
        ),
    )
    valid: list[dict[str, Any]] = []
    malformed: list[dict[str, Any]] = []
    for destination_type, field, destination, validator in destinations:
        if destination is None or destination == "":
            continue
        if isinstance(destination, str) and validator(destination):
            valid.append(
                {
                    "destination": destination.strip(),
                    "destination_type": destination_type,
                }
            )
        else:
            malformed.append(
                {
                    "destination_type": destination_type,
                    "field": field,
                }
            )
    return valid, malformed


def _routed_category_destinations(
    settings: list[dict[str, Any]],
    category: str,
    categories: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    expected = normalize_diagnostic_category(category)
    valid_categories, _, _ = _validated_diagnostic_categories(
        categories
    )
    advertised_groups = {
        normalize_diagnostic_category(group)
        for item in valid_categories
        if normalize_diagnostic_category(item.get("name")) == expected
        for group in (
            (item.get("properties", {}) or {}).get(
                "categoryGroups",
                [],
            )
            or []
        )
    }
    routes: list[dict[str, Any]] = []
    for setting in settings if isinstance(settings, list) else []:
        if not isinstance(setting, dict):
            continue
        properties = setting.get("properties", {}) or {}
        if not isinstance(properties, dict):
            continue
        destinations = _setting_destination_records(properties)
        if not destinations:
            continue
        logs = properties.get("logs", []) or []
        if not isinstance(logs, list):
            continue
        covered = any(
            isinstance(log, dict)
            and log.get("enabled") is True
            and (
                normalize_diagnostic_category(
                    log.get("category")
                )
                == expected
                or normalize_diagnostic_category(
                    log.get("categoryGroup")
                )
                in advertised_groups
            )
            for log in logs
        )
        if not covered:
            continue
        for destination in destinations:
            routes.append(
                {
                    "setting_id": setting.get("id"),
                    **destination,
                }
            )
    return routes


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


def _private_endpoint_connections(properties: Any) -> list[dict[str, Any]]:
    """Both automatic and manual private-link connections of one private endpoint."""
    connections: list[dict[str, Any]] = []
    if not isinstance(properties, dict):
        return connections
    for key in ("privateLinkServiceConnections", "manualPrivateLinkServiceConnections"):
        value = properties.get(key)
        if isinstance(value, list):
            connections.extend(item for item in value if isinstance(item, dict))
    return connections


def _private_link_map(resources: list[dict[str, Any]]) -> dict[str, dict[str, str]]:
    """Only an endpoint's own service ID creates a link; reverse evidence can qualify it."""
    targets = {
        _normalized_resource_id(row["id"]): row
        for row in resources
        if row.get("id") and str(row.get("type", "")).lower() in AI_PRIMARY_TYPES | AI_GATEWAY_TYPES
    }
    reverse: dict[tuple[str, str], set[str]] = {}
    for target_id, row in targets.items():
        props = row.get("properties") or {}
        if not isinstance(props, dict):
            continue
        for connection in props.get("privateEndpointConnections") or []:
            detail = connection.get("properties") if isinstance(connection, dict) else None
            if not isinstance(detail, dict):
                continue
            endpoint = detail.get("privateEndpoint")
            endpoint_id = _normalized_resource_id(endpoint.get("id")) if isinstance(endpoint, dict) else ""
            if endpoint_id:
                reverse.setdefault((endpoint_id, target_id), set()).add(_connection_state(detail))

    states: dict[tuple[str, str], set[str]] = {}
    for resource in resources:
        endpoint_id = _normalized_resource_id(resource.get("id"))
        if not endpoint_id or str(resource.get("type", "")).lower() != "microsoft.network/privateendpoints":
            continue
        for connection in _private_endpoint_connections(resource.get("properties")):
            detail = connection.get("properties")
            if not isinstance(detail, dict):
                continue
            target_id = _normalized_resource_id(detail.get("privateLinkServiceId"))
            target = targets.get(target_id)
            if not target:
                continue
            state = (
                _apim_gateway_connection_state(connection) or "unverified"
                if str(target["type"]).lower() in AI_GATEWAY_TYPES
                else _connection_state(detail)
            )
            states.setdefault((endpoint_id, target_id), set()).add(state)
    result: dict[str, dict[str, str]] = {}
    for pair, observed in states.items():
        endpoint_id, target_id = pair
        result.setdefault(endpoint_id, {})[targets[target_id]["id"]] = _connection_consensus(
            observed | reverse.get(pair, set())
        )
    return result


def _linked_resources(
    resource: dict[str, Any], private_links: dict[str, str],
) -> list[dict[str, str]]:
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
    # A private endpoint's own connection target, read from its privateLinkServiceId only.
    for target, state in private_links.items():
        if isinstance(target, str) and target.startswith("/"):
            relationships.append(
                {
                    "relationship": "privateLinkServiceId",
                    "resource_id": target,
                    "connection_state": state,
                    "claim": EvidenceKind.OBSERVED.value,
                }
            )
    return relationships


def _risk_response_conditions(policy: dict[str, Any]) -> dict[str, Any]:
    """Record risk conditions alongside targeting, not as proof that a response occurred."""
    conditions = policy.get("conditions")
    if not isinstance(conditions, dict):
        return {}
    risks: dict[str, Any] = {
        key: levels for key in ("userRiskLevels", "signInRiskLevels")
        if isinstance(levels := conditions.get(key), list) and levels and all(isinstance(x, str) for x in levels)
    }
    if not risks:
        return {}
    grants = policy.get("grantControls")
    if isinstance(grants, dict):
        controls = grants.get("builtInControls")
        if isinstance(controls, list) and all(isinstance(x, str) for x in controls):
            risks["builtInControls"] = controls
        if grants.get("operator") in ("AND", "OR"):
            risks["operator"] = grants["operator"]
    return {"configured_risk_response": risks}


def _conditional_access_group_membership_state(
    snapshot: dict[str, Any],
    principal_id: str,
    group_id: str,
) -> str:
    principal = normalize_principal_id(principal_id)
    group = normalize_principal_id(group_id)
    states = set()
    graph = snapshot.get("graph", {}) or {}
    group_members = {
        normalize_principal_id(key): value
        for key, value in (
            graph.get("group_members", {}) or {}
        ).items()
        if normalize_principal_id(key)
    }
    if group in group_members:
        members = group_members[group]
        if isinstance(members, list):
            member_ids = {
                normalize_principal_id(member.get("id"))
                for member in members
                if isinstance(member, dict)
            }
            if principal in member_ids:
                states.add("MEMBER")
            elif not _has_gap(
                snapshot,
                "Graph Privileged Group Membership",
                group,
            ):
                states.add("NOT_MEMBER")
    policy_memberships = {
        normalize_principal_id(key): value
        for key, value in (
            graph.get(
                "conditional_access_group_memberships",
                {},
            )
            or {}
        ).items()
        if normalize_principal_id(key)
    }
    if principal in policy_memberships:
        memberships = policy_memberships[principal]
        if isinstance(memberships, list):
            membership_ids = {
                normalize_principal_id(value)
                for value in memberships
            }
            if group in membership_ids:
                states.add("MEMBER")
            elif not _has_gap(
                snapshot,
                "Graph Conditional Access Group Membership",
                principal,
            ):
                states.add("NOT_MEMBER")
    if states == {"MEMBER"}:
        return "MEMBER"
    if states == {"NOT_MEMBER"}:
        return "NOT_MEMBER"
    return "UNKNOWN"


def _policy_targeting(
    policy: dict[str, Any],
    principal_id: str,
    snapshot: dict[str, Any],
) -> dict[str, Any]:
    if str(policy.get("state", "")).lower() != "enabled":
        return {
            "matched": False,
            "excluded": False,
            "unresolved": False,
            "reasons": ["POLICY_NOT_ENABLED"],
        }
    conditions = policy.get("conditions")
    if not isinstance(conditions, dict):
        return {
            "matched": False,
            "excluded": False,
            "unresolved": True,
            "reasons": ["POLICY_CONDITIONS_MALFORMED"],
        }
    users = conditions.get("users")
    if not isinstance(users, dict):
        return {
            "matched": False,
            "excluded": False,
            "unresolved": True,
            "reasons": ["POLICY_USER_TARGETING_MALFORMED"],
        }
    includes = {str(item).lower() for item in users.get("includeUsers", []) or []}
    excludes = {str(item).lower() for item in users.get("excludeUsers", []) or []}
    include_groups = {
        str(item).lower()
        for item in users.get("includeGroups", []) or []
    }
    exclude_groups = {
        str(item).lower()
        for item in users.get("excludeGroups", []) or []
    }
    include_roles = {
        str(item).lower()
        for item in users.get("includeRoles", []) or []
    }
    exclude_roles = {
        str(item).lower()
        for item in users.get("excludeRoles", []) or []
    }
    principal = principal_id.lower()
    if "all" in excludes or principal in excludes:
        return {
            "matched": False,
            "excluded": True,
            "unresolved": False,
            "reasons": ["USER_EXCLUDED"],
        }
    referenced_groups = include_groups.union(exclude_groups)
    membership_states = {
        group_id: _conditional_access_group_membership_state(
            snapshot,
            principal,
            group_id,
        )
        for group_id in referenced_groups
    }
    included_groups = {
        group_id
        for group_id in include_groups
        if membership_states.get(group_id) == "MEMBER"
    }
    excluded_groups = {
        group_id
        for group_id in exclude_groups
        if membership_states.get(group_id) == "MEMBER"
    }
    if excluded_groups:
        return {
            "matched": False,
            "excluded": True,
            "unresolved": False,
            "reasons": ["GROUP_EXCLUDED"],
            "matched_group_ids": [],
            "excluded_group_ids": sorted(excluded_groups),
            "group_membership_states": membership_states,
        }
    direct_match = "all" in includes or principal in includes
    group_match = bool(included_groups)
    unresolved_include_groups = {
        group_id
        for group_id in include_groups
        if membership_states.get(group_id) == "UNKNOWN"
    }
    unresolved_exclude_groups = {
        group_id
        for group_id in exclude_groups
        if membership_states.get(group_id) == "UNKNOWN"
    }
    inclusion_known = direct_match or group_match
    inclusion_possible = bool(
        inclusion_known
        or unresolved_include_groups
        or include_roles
    )
    if not inclusion_possible:
        return {
            "matched": False,
            "excluded": False,
            "unresolved": False,
            "reasons": ["NO_INCLUDE_MATCH"],
            "matched_group_ids": [],
            "excluded_group_ids": [],
            "group_membership_states": membership_states,
        }
    unresolved = bool(
        unresolved_exclude_groups
        or exclude_roles
        or (
            not inclusion_known
            and (
                unresolved_include_groups
                or include_roles
            )
        )
    )
    reasons = []
    if direct_match:
        reasons.append("USER_INCLUDED")
    if group_match:
        reasons.append("GROUP_INCLUDED")
    if unresolved_include_groups:
        reasons.append(
            "INCLUDE_GROUP_MEMBERSHIP_UNRESOLVED"
        )
    if unresolved_exclude_groups:
        reasons.append(
            "EXCLUDE_GROUP_MEMBERSHIP_UNRESOLVED"
        )
    if include_roles:
        reasons.append(
            "INCLUDE_DIRECTORY_ROLE_TARGETING_UNRESOLVED"
        )
    if exclude_roles:
        reasons.append(
            "EXCLUDE_DIRECTORY_ROLE_TARGETING_UNRESOLVED"
        )
    return {
        "matched": inclusion_known,
        "excluded": False,
        "unresolved": unresolved,
        "reasons": reasons,
        "matched_group_ids": sorted(included_groups),
        "excluded_group_ids": [],
        "group_membership_states": membership_states,
    }


def _policy_mfa_requirement(
    policy: dict[str, Any],
) -> dict[str, Any]:
    grant = policy.get("grantControls", {}) or {}
    controls = {str(item).lower() for item in grant.get("builtInControls", []) or []}
    operator = str(grant.get("operator") or "").upper()
    has_mfa = "mfa" in controls
    authentication_strength = grant.get("authenticationStrength")
    custom_factors = grant.get("customAuthenticationFactors", []) or []
    terms_of_use = grant.get("termsOfUse", []) or []
    strength_satisfies_mfa = (
        isinstance(authentication_strength, dict)
        and str(
            authentication_strength.get("requirementsSatisfied")
            or ""
        ).lower()
        == "mfa"
    )
    mfa_branch_count = len(controls) + (
        1 if authentication_strength else 0
    ) + len(custom_factors) + len(terms_of_use)
    if (has_mfa or strength_satisfies_mfa) and (
        operator == "AND"
        or mfa_branch_count == 1
    ):
        state = "REQUIRED"
    elif (
        (has_mfa or strength_satisfies_mfa)
        and operator == "OR"
        and mfa_branch_count > 1
    ):
        state = "OPTIONAL"
    elif authentication_strength:
        state = "UNKNOWN"
    elif has_mfa:
        state = "UNKNOWN"
    else:
        state = "NOT_REQUIRED"
    return {
        "state": state,
        "operator": operator or None,
        "built_in_controls": sorted(controls),
        "authentication_strength": authentication_strength,
        "authentication_strength_satisfies_mfa": (
            strength_satisfies_mfa
        ),
        "custom_authentication_factors": list(custom_factors),
        "terms_of_use": list(terms_of_use),
    }


def _policy_targets_user(policy: dict[str, Any], principal_id: str) -> bool:
    return _policy_targeting(
        policy,
        principal_id,
        {"graph": {"group_members": {}}, "coverage_gaps": []},
    )["matched"]


def _policy_requires_mfa(policy: dict[str, Any]) -> bool:
    return _policy_mfa_requirement(policy)["state"] == "REQUIRED"


def _privileged_user_ids(snapshot: dict[str, Any]) -> set[str]:
    definitions = snapshot.get("role_definitions", {}) or {}
    users = set()
    for assignment in identity_access_records(snapshot):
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
            users.add(
                normalize_principal_id(
                    properties["principalId"]
                )
            )
    for members in (
        snapshot.get("graph", {}).get("group_members", {}) or {}
    ).values():
        for member in members or []:
            if member.get("id"):
                users.add(
                    normalize_principal_id(member["id"])
                )
    users.discard("")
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


def _has_exact_gap(
    snapshot: dict[str, Any],
    component: str,
    scope: str | None = None,
) -> bool:
    normalized_component = component.strip().lower()
    normalized_scope = (
        str(scope).strip().rstrip("/").lower()
        if scope is not None
        else None
    )
    return any(
        str(gap.get("component") or "").strip().lower()
        == normalized_component
        and (
            normalized_scope is None
            or str(gap.get("scope") or "")
            .strip()
            .rstrip("/")
            .lower()
            == normalized_scope
        )
        for gap in snapshot.get("coverage_gaps", []) or []
    )


def _coverage_gaps_for_scope(
    snapshot: dict[str, Any],
    components: Iterable[str],
    resource_id: str,
) -> list[dict[str, Any]]:
    component_names = tuple(
        str(component).lower() for component in components
    )
    normalized_resource = resource_id.strip().rstrip("/").lower()
    management_group_ancestors = _management_group_ancestor_ids(
        snapshot,
        resource_id,
    )
    matches = []
    for gap in snapshot.get("coverage_gaps", []) or []:
        component = str(gap.get("component", "")).lower()
        if not any(name in component for name in component_names):
            continue
        gap_scope = str(gap.get("scope", "")).strip().rstrip("/")
        normalized_gap_scope = gap_scope.lower()
        applies = (
            normalized_gap_scope == normalized_resource
            or (
                normalized_gap_scope
                and normalized_resource.startswith(
                    normalized_gap_scope + "/"
                )
            )
            or (
                normalized_gap_scope
                in management_group_ancestors
            )
        )
        if applies:
            matches.append(
                {
                    "component": gap.get("component"),
                    "scope": gap.get("scope"),
                    "error_code": gap.get("error_code"),
                }
            )
    return matches


def _management_group_ancestor_ids(
    snapshot: dict[str, Any],
    resource_id: str,
) -> set[str]:
    subscription_id = _subscription_id(resource_id)
    if not subscription_id:
        return set()
    candidates = [
        *(
            snapshot.get("subscriptions", []) or []
        ),
        *(
            snapshot.get("subscription_containers", []) or []
        ),
    ]
    ancestors: set[str] = set()
    for subscription in candidates:
        if str(
            subscription.get("subscriptionId")
            or subscription.get("name")
            or ""
        ).lower() != subscription_id.lower():
            continue
        chains = [
            subscription.get("managementGroupAncestorsChain"),
            (
                subscription.get("properties", {}) or {}
            ).get("managementGroupAncestorsChain"),
        ]
        for chain in chains:
            for item in chain or []:
                if not isinstance(item, dict):
                    continue
                raw_id = str(
                    item.get("id")
                    or item.get("name")
                    or ""
                ).strip()
                if not raw_id:
                    continue
                if raw_id.startswith("/"):
                    ancestors.add(
                        raw_id.rstrip("/").lower()
                    )
                else:
                    ancestors.add(
                        (
                            "/providers/Microsoft.Management/"
                            f"managementGroups/{raw_id}"
                        ).lower()
                    )
    return ancestors


def _unattempted_rbac_scope_gaps(
    snapshot: dict[str, Any],
    resource_id: str,
) -> list[dict[str, Any]]:
    if snapshot.get("metadata", {}).get("live_scan") is not True:
        return []
    normalized_resource = resource_id.strip().rstrip("/")
    subscription_id = _subscription_id(resource_id)
    expected_scopes = {normalized_resource.lower()}
    if subscription_id:
        expected_scopes.add(
            f"/subscriptions/{subscription_id}".lower()
        )
    match = re.match(
        r"(?P<scope>/subscriptions/[^/]+/resourcegroups/[^/]+)",
        normalized_resource,
        flags=re.IGNORECASE,
    )
    if match:
        expected_scopes.add(match.group("scope").lower())
    expected_scopes.update(
        _management_group_ancestor_ids(snapshot, resource_id)
    )
    source_states = {
        str(source.get("scope") or "").strip().rstrip("/").lower(): (
            source.get("complete") is True
        )
        for source in snapshot.get("sources", []) or []
        if str(source.get("component") or "").lower()
        == "rbac assignments"
    }
    return [
        {
            "component": "RBAC Assignments",
            "scope": scope,
            "error_code": (
                "RBAC_READ_INCOMPLETE"
                if scope in source_states
                else "RBAC_READ_NOT_ATTEMPTED"
            ),
        }
        for scope in sorted(expected_scopes)
        if source_states.get(scope) is not True
    ]


def _assessment_resource_id(item: dict[str, Any]) -> str:
    properties = item.get("properties")
    if not isinstance(properties, dict):
        return ""
    details = properties.get("resourceDetails")
    if not isinstance(details, dict):
        return ""
    ids = {_normalized_resource_id(details[key]) for key in ("id", "Id", "resourceId") if details.get(key)}
    return ids.pop() if len(ids) == 1 else ""


def _defender_assessment_status(item: dict[str, Any]) -> str:
    properties = item.get("properties")
    if not isinstance(properties, dict):
        return ""
    status = properties.get("status")
    if not isinstance(status, dict):
        return ""
    return str(status.get("code") or "").strip().lower()


def _defender_assessment_display_name(
    item: dict[str, Any],
) -> Any:
    properties = item.get("properties")
    return (
        properties.get("displayName")
        if isinstance(properties, dict)
        else None
    )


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


def _parse_workspace_id_for_evaluation(
    resource_id: Any,
) -> tuple[str, str] | None:
    match = re.fullmatch(
        (
            r"/subscriptions/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
            r"[0-9a-f]{4}-[0-9a-f]{12})/resourceGroups/([^/?#]+)/"
            r"providers/Microsoft\.OperationalInsights/workspaces/([^/?#]+)"
        ),
        str(resource_id or "").strip().rstrip("/"),
        flags=re.IGNORECASE,
    )
    if not match:
        return None
    subscription_id, resource_group, workspace_name = match.groups()
    return (
        f"/subscriptions/{subscription_id}/resourceGroups/{resource_group}/"
        f"providers/Microsoft.OperationalInsights/workspaces/{workspace_name}",
        subscription_id,
    )


def _account_scope_for_evaluation(resource_id: str) -> str | None:
    match = re.match(
        (
            r"(?P<account>/subscriptions/[^/]+/resourcegroups/[^/]+/"
            r"providers/microsoft\.cognitiveservices/accounts/[^/]+)"
        ),
        str(resource_id),
        flags=re.IGNORECASE,
    )
    return match.group("account") if match else None


def _parent_scope(resource_id: str) -> str:
    lowered = resource_id.lower()
    marker = "/providers/microsoft.authorization/"
    index = lowered.find(marker)
    return resource_id[:index] if index >= 0 else resource_id


def _budget_scope(budget_id: str) -> str:
    normalized = budget_id.strip().rstrip("/")
    marker = "/providers/microsoft.consumption/budgets/"
    index = normalized.lower().find(marker)
    return normalized[:index] if index >= 0 else ""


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
        page_count=int(item["page_count"]) if item.get("page_count") is not None else 1,
        error=str(item["error"]) if item.get("error") else None,
        http_status=_integer(item.get("http_status")),
        error_code=str(item["error_code"]) if item.get("error_code") else None,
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
        ControlStatus.INFO: 5,
    }
    return (
        severity_order[finding.severity],
        status_order[finding.status],
        finding.title.lower(),
    )
