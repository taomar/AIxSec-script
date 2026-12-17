from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timezone
from typing import Any, Iterable

from ..collection.azure import (
    APPLICATION_INSIGHTS_TABLES,
    AI_GATEWAY_TYPES,
    AI_PRIMARY_TYPES,
    MONITORED_SECURITY_TABLES,
)
from ..network import resource_network_posture
from ..permissions import (
    allowed_role_actions,
    permission_allows,
    pim_activation_rule_kind,
    role_definition_decision,
    role_permission_impacts,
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
    {
        "title": "Microsoft Foundry logging overview",
        "url": "https://cyphora.io/blog/microsoft-foundry/microsoft-foundry-logging-overview/",
    },
    {
        "title": "Foundry account supported logs",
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


def evaluate_snapshot(snapshot: dict[str, Any]) -> ScanReport:
    metadata = dict(snapshot.get("metadata", {}))
    metadata.setdefault("generated_at", utc_now())
    metadata.setdefault("scan_state", "PARTIAL" if snapshot.get("coverage_gaps") else "COMPLETE")
    inventory = _build_inventory(snapshot)
    access_events = build_access_events(snapshot)
    coverage_only = _coverage_only_scan(snapshot)
    if coverage_only:
        metadata["scan_state"] = "PARTIAL"
    budget_assessments = (
        [] if coverage_only else _build_budget_assessments(snapshot)
    )
    access_reviews = (
        [] if coverage_only else _build_access_reviews(snapshot)
    )
    policy_decisions = (
        [] if coverage_only else build_policy_decisions(snapshot)
    )

    findings: list[Finding] = []
    findings.extend(_evaluate_scan_coverage(snapshot))
    if not coverage_only:
        findings.extend(_evaluate_rbac_and_pim(snapshot))
        findings.extend(_evaluate_identity(snapshot))
        findings.extend(
            _evaluate_policy_decisions(snapshot, policy_decisions)
        )
        findings.extend(_evaluate_cost(snapshot, budget_assessments))
        findings.extend(_evaluate_network_auth_and_models(snapshot))
        findings.extend(_evaluate_apim_gateways(snapshot))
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
    _attach_finding_guidance(findings)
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
            "where": "Microsoft Entra admin center > Protection > Risky users and sign-ins",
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
                "Confirm intended CSPM/AI plans, subscription/resource overrides, and licensing.",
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
        "AI gateway relationship": {
            "owner": "API Management and AI backend owner",
            "where": "Named API Management service > APIs / Backends / Policies",
            "why": "Endpoint or identity correlation suggests a relationship but does not prove routing or policy effectiveness.",
            "steps": [
                "Confirm the exact API/backend relationship and owning application.",
                "Review authentication, authorization, token/rate limits, content safety, observability, and backend privacy.",
                "Document indirect routing or pools that management metadata cannot resolve.",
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
            "why": "Each resource, Foundry project, and subscription needs its own supported routed categories.",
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
    if status == ControlStatus.PASS:
        steps = [
            "Make no configuration change from this PASS; retain the cited evidence, owner, and review date.",
            "Recheck the same condition after material configuration, identity, policy, or service changes.",
        ]
        expected_outcome = (
            "The narrow passing evidence remains current and has an owner/"
            "review date; dependent controls are evaluated separately."
        )
    elif status == ControlStatus.UNKNOWN:
        steps = [
            "Open the named evidence/coverage source and confirm why it was unreadable, partial, invalid, or unreturned.",
            "Retry with the intended current tenant/session or use an independently authorized verification path; do not grant admin roles automatically.",
            "If evidence remains unavailable, document the gap, owner, and next review date without changing the assessed configuration.",
        ]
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
        steps = list(profile["steps"])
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
        pim_assessment, _ = _pim_assessment(
            principal_id,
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
    privileged_user_ids = _privileged_user_ids(snapshot)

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
            privileged = user_id in privileged_user_ids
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
    policies_partial = _has_gap(snapshot, "Graph Conditional Access")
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
    sign_ins_by_user = _group_by(sign_in_items or [], "userId")
    objects = graph.get("objects", {}) or {}
    for principal_id in sorted(privileged_user_ids):
        display = objects.get(principal_id, {}).get("displayName") or principal_id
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
                    "matching_mfa_policy_ids": required_mfa_ids,
                    "matching_required_mfa_policy_ids": (
                        required_mfa_ids
                    ),
                    "matching_optional_mfa_policy_ids": (
                        optional_mfa_ids
                    ),
                    "unresolved_policy_ids": unresolved_policy_ids,
                    "policy_targeting": [
                        {
                            "policy_id": item["policy"].get("id"),
                            **item["targeting"],
                            "mfa_requirement": item["mfa"],
                        }
                        for item in targeting_results
                    ],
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

        scheduled_actions = actions_by_subscription.get(subscription_id)
        if scheduled_actions is None:
            result.append(
                {
                    "assessment_id": _assessment_id(
                        "cost-anomaly",
                        scope,
                        condition="unreadable",
                    ),
                    "kind": "cost-anomaly",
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
            actions_partial = _has_gap(
                snapshot,
                "Cost Anomaly Scheduled Actions",
                scope,
            )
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
                    "action": (
                        "Resolve the incomplete scheduled-action read before creating or changing configuration."
                        if actions_partial
                        else "Configure a Cost Management anomaly notification if required by the operating model."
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
            anomaly_actions = []
            invalid_scope_actions = []
            for action in anomaly_candidates:
                action_scope = _scheduled_action_scope(action)
                reported_scope = _canonical_arm_scope(
                    (action.get("properties", {}) or {}).get(
                        "scope"
                    )
                )
                if (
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
                        "action_id": action.get("id"),
                        "subscription_id": subscription_id,
                        "scope": scope,
                        "name": action.get("name")
                        or "Cost anomaly InsightAlert",
                        "status": ControlStatus.UNKNOWN.value,
                        "severity": Severity.MEDIUM.value,
                        "reasons": [
                            "InsightAlert ID or reported scope did not match the exact subscription assessment scope."
                        ],
                        "expected_state": "Subscription-scoped InsightAlert with consistent ARM ID and scope.",
                        "action": "Resolve the inconsistent InsightAlert identity before changing configuration.",
                        "verify": "Rerun after the action ID and reported scope identify this exact subscription.",
                    }
                )
            if not anomaly_actions and not invalid_scope_actions:
                actions_partial = _has_gap(
                    snapshot,
                    "Cost Anomaly Scheduled Actions",
                    scope,
                )
                status = (
                    ControlStatus.UNKNOWN
                    if actions_partial
                    else ControlStatus.REVIEW
                )
                result.append(
                    {
                        "assessment_id": _assessment_id(
                            "cost-anomaly",
                            scope,
                            condition=(
                                "partial-no-insight-alert"
                                if actions_partial
                                else "complete-no-insight-alert"
                            ),
                        ),
                        "kind": "cost-anomaly",
                        "subscription_id": subscription_id,
                        "scope": scope,
                        "name": "No cost anomaly InsightAlert observed",
                        "status": status.value,
                        "severity": Severity.MEDIUM.value,
                        "excluded_non_anomaly_action_count": (
                            excluded_action_count
                        ),
                        "reasons": [
                            (
                                "Scheduled-action collection was incomplete; no retained InsightAlert cannot prove absence."
                                if actions_partial
                                else (
                                    "The complete scheduled-action collection contained no InsightAlert; "
                                    f"{excluded_action_count} unrelated scheduled action(s) were excluded."
                                )
                            )
                        ],
                        "expected_state": "Enabled daily subscription-scope InsightAlert with owned recipients.",
                        "action": (
                            "Resolve the incomplete scheduled-action read before creating or changing configuration."
                            if status == ControlStatus.UNKNOWN
                            else "Configure a Cost Management anomaly InsightAlert if required by the operating model."
                        ),
                        "verify": (
                            "Rerun until the complete scheduled-action list is readable for this exact subscription."
                            if status == ControlStatus.UNKNOWN
                            else "Rerun AIxSec and validate notification delivery separately."
                        ),
                    }
                )
            for action in anomaly_actions:
                properties = action.get("properties", {}) or {}
                raw_recipients = (
                    properties.get("notification", {}) or {}
                ).get("to")
                recipients_well_formed = (
                    isinstance(raw_recipients, list)
                    and all(
                        isinstance(item, str)
                        for item in raw_recipients
                    )
                )
                recipients = (
                    [
                        item.strip()
                        for item in raw_recipients
                        if item.strip()
                    ]
                    if recipients_well_formed
                    else []
                )
                enabled = str(properties.get("status", "")).lower() == "enabled"
                kind = str(action.get("kind", ""))
                schedule = properties.get("schedule", {}) or {}
                frequency = schedule.get("frequency")
                start_value = schedule.get("startDate")
                end_value = schedule.get("endDate")
                start = _parse_datetime(start_value)
                end = _parse_datetime(end_value)
                reasons: list[str] = []
                if not recipients_well_formed:
                    reasons.append(
                        "Scheduled action recipient evidence is malformed."
                    )
                if not enabled:
                    reasons.append("Scheduled action is disabled.")
                if str(frequency).lower() != "daily":
                    reasons.append("Anomaly InsightAlert frequency is not daily.")
                if not recipients:
                    reasons.append("Scheduled action has no configured recipient.")
                schedule_state = "active"
                if not start_value or not end_value:
                    schedule_state = "unknown"
                    reasons.append(
                        "Scheduled action UTC start/end bounds are missing."
                    )
                elif start is None or end is None:
                    schedule_state = "unknown"
                    reasons.append(
                        "Scheduled action UTC start/end bounds are invalid."
                    )
                elif now < start:
                    schedule_state = "future"
                    reasons.append("Scheduled action start time is in the future.")
                elif now > end:
                    schedule_state = "expired"
                    reasons.append("Scheduled action end time has expired.")
                if (
                    schedule_state == "unknown"
                    or not recipients_well_formed
                ):
                    status = ControlStatus.UNKNOWN
                elif any(
                    token in reason.lower()
                    for reason in reasons
                    for token in (
                        "disabled",
                        "no configured recipient",
                        "expired",
                    )
                ):
                    status = ControlStatus.FAIL
                elif reasons:
                    status = ControlStatus.REVIEW
                else:
                    status = ControlStatus.PASS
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
                        "start_date": start_value,
                        "end_date": end_value,
                        "schedule_state": schedule_state,
                        "recipients": recipients,
                        "excluded_non_anomaly_action_count": (
                            excluded_action_count
                        ),
                        "delivery_verified": False,
                        "reasons": reasons,
                        "expected_state": "Enabled daily InsightAlert with owned recipients.",
                        "action": (
                            "Make no configuration change from this PASS; retain the cited evidence and verify delivery separately."
                            if status == ControlStatus.PASS
                            else "Resolve the unreadable or invalid schedule evidence before changing configuration."
                            if status == ControlStatus.UNKNOWN
                            else "Correct status, frequency, UTC schedule bounds, and recipient ownership."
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
        network = resource_network_posture(resource)
        posture = str(network["posture"])
        has_private_endpoint = resource_id.lower() in private_targets
        if posture == "public-disabled":
            network_status = ControlStatus.PASS
            network_severity = Severity.INFO
        elif posture == "selected-networks":
            network_status = ControlStatus.REVIEW
            network_severity = Severity.MEDIUM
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
                        "Azure Resource Graph resource properties",
                        {
                            **network,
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
        ):
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
        else:
            status = ControlStatus.PASS
            severity = Severity.INFO
        is_foundry_diagnostic_scope = resource_type in {
            "microsoft.cognitiveservices/accounts",
            "microsoft.cognitiveservices/accounts/projects",
        }
        if resource_type == "microsoft.cognitiveservices/accounts":
            title_prefix = "Foundry account diagnostic logging"
        elif (
            resource_type
            == "microsoft.cognitiveservices/accounts/projects"
        ):
            title_prefix = "Foundry project diagnostic logging"
        else:
            title_prefix = "Diagnostic logging"
        recommendation = (
            "Configure each Foundry account and every project independently. Route Audit "
            "at both scopes to an approved destination; on accounts, route "
            "RequestResponse metadata when supported for SecOps visibility. Keep "
            "AzureOpenAIRequestUsage and AllMetrics as operational context and Trace "
            "optional. Confirm retention, access, source-specific ingestion, and alerts. "
            "AIxSec never collects prompt, response, document, or custom-dimension content."
            if is_foundry_diagnostic_scope
            else (
                "Route each supported security-relevant log category to an approved "
                "destination on the same diagnostic setting. Confirm retention, access "
                "controls, source-specific ingestion, and alert queries."
            )
        )
        references = [REFERENCES[9]["url"]]
        tags = ["monitoring", "diagnostics"]
        if is_foundry_diagnostic_scope:
            references.extend(
                [
                    (
                        "https://learn.microsoft.com/azure/azure-monitor/reference/"
                        "supported-logs/microsoft-cognitiveservices-accounts-projects-logs"
                        if resource_type.endswith("/projects")
                        else "https://learn.microsoft.com/azure/azure-monitor/reference/"
                        "supported-logs/microsoft-cognitiveservices-accounts-logs"
                    ),
                    "https://learn.microsoft.com/azure/foundry/how-to/diagnostic-logging",
                ]
            )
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
                            "setting_count": len(settings or []),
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
        subscription_categories = _mapping_value(
            diagnostic_categories,
            scope,
        )
        subscription_partial = _has_gap(
            snapshot,
            "Subscription Activity Log Diagnostic Settings",
            scope,
        )
        subscription_categories_partial = _has_gap(
            snapshot,
            "Subscription Diagnostic Settings Categories",
            scope,
        )
        subscription_comparison = _diagnostic_category_comparison(
            subscription_categories,
            subscription_settings,
            "microsoft.resources/subscriptions",
            categories_complete=(
                subscription_categories is not None
                and not subscription_categories_partial
            ),
            settings_complete=(
                subscription_settings is not None
                and not subscription_partial
            ),
        )
        administrative_exports = (
            _routed_category_destinations(
                subscription_settings or [],
                "Administrative",
                _mapping_value(diagnostic_categories, scope),
            )
        )
        status = (
            ControlStatus.UNKNOWN
            if subscription_settings is None
            or subscription_partial
            or subscription_categories_partial
            or not subscription_comparison[
                "category_inventory_well_formed"
            ]
            or not subscription_comparison[
                "settings_inventory_well_formed"
            ]
            else ControlStatus.PASS
            if administrative_exports
            else ControlStatus.REVIEW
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
                            "categories_partial": (
                                subscription_categories_partial
                            ),
                            "enabled_log_destinations": enabled,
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
                            "source_evidence_complete": subscription_comparison[
                                "source_evidence_complete"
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


def _evaluate_entra_logging(snapshot: dict[str, Any]) -> list[Finding]:
    monitor = snapshot.get("monitor", {}) or {}
    settings = monitor.get("entra_diagnostic_settings")
    categories = monitor.get("entra_diagnostic_categories")
    routes_value = monitor.get("entra_routes", [])
    routes = routes_value if isinstance(routes_value, list) else []
    tenant_id = str(snapshot.get("metadata", {}).get("tenant_id") or "")
    tenant_scope = f"/tenants/{tenant_id or 'unknown'}"
    required_categories = [
        "AuditLogs",
        "SignInLogs",
        "NonInteractiveUserSignInLogs",
        "ServicePrincipalSignInLogs",
        "ManagedIdentitySignInLogs",
    ]
    settings_partial = _has_gap(
        snapshot,
        "Microsoft Entra Diagnostic Settings",
        tenant_scope,
    )
    categories_partial = _has_gap(
        snapshot,
        "Microsoft Entra Diagnostic Categories",
        tenant_scope,
    )
    (
        valid_settings,
        settings_inventory_well_formed,
        malformed_setting_record_count,
    ) = _validated_diagnostic_settings(settings)
    (
        valid_categories,
        category_inventory_well_formed,
        malformed_category_record_count,
    ) = _validated_diagnostic_categories(categories)
    category_destinations = {
        category: _routed_category_destinations(
            valid_settings,
            category,
            valid_categories,
        )
        for category in required_categories
    }
    supported_category_names = {
        str(item.get("name") or "").lower()
        for item in valid_categories
        if str(
            (item.get("properties", {}) or {}).get(
                "categoryType",
                "",
            )
        ).lower()
        == "logs"
        and str(item.get("name") or "").strip()
    }
    category_inventory_valid = bool(
        isinstance(categories, list)
        and category_inventory_well_formed
        and supported_category_names
        and not categories_partial
    )
    settings_inventory_valid = bool(
        isinstance(settings, list)
        and settings_inventory_well_formed
        and not settings_partial
    )
    routing_evidence_complete = bool(
        category_inventory_valid and settings_inventory_valid
    )
    unsupported_categories = [
        category
        for category in required_categories
        if category_inventory_valid
        and category.lower() not in supported_category_names
    ]
    missing_categories = [
        category
        for category, destinations in category_destinations.items()
        if routing_evidence_complete
        and not destinations
        and category not in unsupported_categories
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
    foundry_alignment_unresolved_scopes: list[str] = []
    for resource in snapshot.get("resources", []) or []:
        if str(resource.get("type", "")).lower() not in {
            "microsoft.cognitiveservices/accounts",
            "microsoft.cognitiveservices/accounts/projects",
        }:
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
        or categories is None
        or not routing_evidence_complete
        or settings_partial
        or categories_partial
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
                        "categories_readable": categories is not None,
                        "category_inventory_valid": (
                            category_inventory_valid
                        ),
                        "settings_inventory_valid": (
                            settings_inventory_valid
                        ),
                        "routing_evidence_complete": (
                            routing_evidence_complete
                        ),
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
                        "settings_partial": settings_partial,
                        "categories_partial": categories_partial,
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
    expected_tables = {
        "AuditLogs": "AuditLogs",
        "SignInLogs": "SigninLogs",
        "NonInteractiveUserSignInLogs": (
            "AADNonInteractiveUserSignInLogs"
        ),
        "ServicePrincipalSignInLogs": (
            "AADServicePrincipalSignInLogs"
        ),
        "ManagedIdentitySignInLogs": (
            "AADManagedIdentitySignInLogs"
        ),
    }
    category_ingestion: dict[str, dict[str, Any]] = {}
    matched_rows: list[dict[str, Any]] = []
    any_configured_category = False
    any_unknown = (
        settings_partial
        or categories_partial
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

    def positive_event_count(value: Any) -> bool:
        return (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(float(value))
            and float(value) > 0
        )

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
            if not _aggregate_rows_well_formed(
                rows,
                source_id_field="SourceTenantId",
            ) or _has_gap(
                snapshot,
                "Microsoft Entra Aggregate Ingestion",
                workspace_id,
            ):
                destination_result["status"] = (
                    "QUERY_UNAVAILABLE_OR_PARTIAL"
                )
                destination_evidence.append(destination_result)
                any_unknown = True
                continue
            destination_rows = [
                row
                for row in rows
                if isinstance(row, dict)
                and tenant_id
                and str(row.get("SourceTenantId") or "").strip()
                and str(row.get("SourceTenantId") or "").lower()
                == tenant_id.lower()
                and str(row.get("SourceTable") or "").lower()
                == table_name.lower()
                and positive_event_count(row.get("EventCount"))
            ]
            destination_result["matching_rows"] = destination_rows
            if destination_rows:
                destination_result["status"] = "VERIFIED"
                category_rows.extend(destination_rows)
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
    if not any_configured_category:
        ingestion_status = ControlStatus.UNKNOWN
        ingestion_severity = Severity.MEDIUM
    elif any_unknown:
        ingestion_status = ControlStatus.UNKNOWN
        ingestion_severity = Severity.HIGH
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
                    "Aggregate Entra rows were restricted to the active tenant by AADTenantId.",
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
                            None if any_unknown else matched_rows
                        ),
                        "routing_partial": (
                            settings_partial
                            or categories_partial
                            or not routing_evidence_complete
                        ),
                        "tenant_id_available": bool(tenant_id),
                        "aad_tenant_id_filter_used": True,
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
        query_partial = bool(
            workspace_id
            and _has_gap(
                snapshot,
                "Application Insights Aggregate Ingestion",
                workspace_id,
            )
        )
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
        matching_rows = [
            row
            for row in workspace_rows
            if isinstance(row, dict)
            and _normalized_resource_id(
                row.get("SourceResourceId")
            )
            == _normalized_resource_id(component_id)
            and str(row.get("SourceTable") or "").lower()
            in eligible_app_tables
            and isinstance(row.get("EventCount"), (int, float))
            and not isinstance(row.get("EventCount"), bool)
            and math.isfinite(float(row.get("EventCount")))
            and float(row.get("EventCount")) > 0
        ] if workspace_rows_readable else []
        aggregate_query_state = (
            "TABLE_METADATA_UNREADABLE_OR_PARTIAL"
            if not table_metadata_readable
            else (
                "NOT_ATTEMPTED_NO_ELIGIBLE_ANALYTICS_TABLES"
                if not eligible_app_tables
                else (
                    "UNAVAILABLE_OR_PARTIAL"
                    if query_partial or not workspace_rows_readable
                    else (
                        "POSITIVE_EXACT_ROWS"
                        if matching_rows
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
        elif query_partial or not workspace_rows_readable:
            status = ControlStatus.UNKNOWN
            severity = Severity.MEDIUM
        elif split_workspace or not matching_rows:
            status = ControlStatus.REVIEW
            severity = Severity.MEDIUM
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
                                or query_partial
                                else matching_rows
                            ),
                            "eligible_analytics_tables": sorted(
                                eligible_app_tables
                            ),
                            "aggregate_query_state": (
                                aggregate_query_state
                            ),
                            "query_partial": query_partial,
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
    connector_health: list[dict[str, Any]] = []
    failure_count = 0
    if connectors is None:
        status = ControlStatus.UNKNOWN
        severity = Severity.HIGH
        kinds: list[str] = []
        health_rows: list[dict[str, Any]] = []
    else:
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
        failure_count = sum(
            max(
                _as_int(row.get("FailureCount")),
                1 if _sentinel_health_row_is_failure(row) else 0,
            )
            for row in health_rows
        )
        if failure_count:
            status = ControlStatus.FAIL
            severity = Severity.HIGH
        elif connector_partial or health_partial:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
        elif health is None:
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
                        "connector_count": len(connectors or []),
                        "connector_kinds": kinds,
                        "health_readable": health is not None,
                        "health_row_count": len(health_rows),
                        "health_failure_count": sum(
                            max(
                                _as_int(row.get("FailureCount")),
                                1
                                if _sentinel_health_row_is_failure(
                                    row
                                )
                                else 0,
                            )
                            for row in health_rows
                        ),
                        "health_success_count": sum(
                            _as_int(row.get("SuccessCount"))
                            for row in health_rows
                        ),
                        "connector_health_attribution": connector_health,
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
        enabled_value = properties.get("enabled")
        enabled = enabled_value is True
        matching_health = _matching_sentinel_health(rule, health or [])
        health_failures = sum(
            max(
                _as_int(row.get("FailureCount")),
                1 if _sentinel_health_row_is_failure(row) else 0,
            )
            for row in matching_health
        )
        health_successes = [
            row
            for row in matching_health
            if _sentinel_health_row_is_positive(row)
        ]
        input_attribution = _sentinel_rule_input_attribution(
            rule,
            ingestion,
        )
        reasons: list[str] = []
        status = ControlStatus.REVIEW
        severity = Severity.MEDIUM
        schedule_data: dict[str, Any] = {}

        if enabled_value is None:
            status = ControlStatus.UNKNOWN
            severity = Severity.HIGH
            reasons.append("Rule enabled state is unavailable.")
        elif not enabled:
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
            and enabled
            and input_attribution["state"] == "MATCHED"
            and not reasons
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
        if input_attribution["state"] != "MATCHED":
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
                            "matching_health_success_count": sum(
                                _as_int(row.get("SuccessCount"))
                                for row in matching_health
                            ),
                            "health_failure_count": health_failures,
                            "workspace_has_recent_relevant_ingestion": (
                                input_attribution["state"] == "MATCHED"
                            ),
                            "input_attribution_state": input_attribution[
                                "state"
                            ],
                            "required_data_types": input_attribution[
                                "required_data_types"
                            ],
                            "matching_input_rows": input_attribution[
                                "matching_rows"
                            ],
                            "missing_required_data_types": (
                                input_attribution.get(
                                    "missing_required_data_types",
                                    [],
                                )
                            ),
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
                            "key_access_allowed_by_resource_setting": disable_local is False,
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
            or public_network.lower() == "enabled"
            and default_action.lower() != "deny"
            or soft_delete is False
        )
        vault_status = (
            ControlStatus.FAIL
            if severe
            else ControlStatus.UNKNOWN
            if rbac not in {True, False}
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
        network = resource_network_posture(resource)
        signals: list[str] = []
        unscored_logging_context: list[str] = []
        if network["posture"] == "unrestricted-public":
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
            "Foundry Projects",
            "Foundry App Insights",
            "Application Insights",
            "Microsoft Entra",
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
            "gap_terms": ("RBAC", "PIM", "Graph", "Role"),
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
            },
            "gap_terms": ("Network", "Private", "Inventory"),
            "automated": "Public access, firewall defaults, private endpoints, and selected linked-resource metadata.",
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
            "gap_terms": ("Defender", "RAI", "AI Model", "Key Vault"),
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
            "gap_terms": ("Diagnostic", "Monitor", "Sentinel", "Log Analytics", "Activity"),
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
            "gap_terms": ("Policy", "Management Groups"),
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
        records_well_formed = True
        for record in [*logs, *metrics]:
            if not isinstance(record, dict):
                records_well_formed = False
                break
            if not isinstance(record.get("enabled"), bool):
                records_well_formed = False
                break
            if not (
                isinstance(record.get("category"), str)
                and str(record.get("category")).strip()
                or isinstance(record.get("categoryGroup"), str)
                and str(record.get("categoryGroup")).strip()
            ):
                records_well_formed = False
                break
        if not records_well_formed:
            malformed_count += 1
            continue
        valid.append(setting)
    return valid, malformed_count == 0, malformed_count


def _validated_log_table_index(
    tables: Any,
) -> tuple[dict[str, dict[str, Any]], bool, int]:
    if not isinstance(tables, list):
        return {}, False, 0
    index: dict[str, dict[str, Any]] = {}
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
            or normalized_name in index
        ):
            malformed_count += 1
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
        event_count = row.get("EventCount")
        if (
            not isinstance(source_id, str)
            or not source_id.strip()
            or not isinstance(source_table, str)
            or not source_table.strip()
            or not _is_finite_metric_number(event_count)
            or float(event_count) < 0
        ):
            return False
    return True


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
    supported_logs: list[str] = []
    supported_metrics: list[str] = []
    category_groups: dict[str, set[str]] = {}
    for category in valid_categories:
        properties = category.get("properties", {}) or {}
        name = str(category.get("name", ""))
        category_type = str(
            properties.get("categoryType", "")
        ).lower()
        if category_type == "metrics":
            supported_metrics.append(name)
            continue
        if category_type != "logs":
            continue
        supported_logs.append(name)
        for group in properties.get("categoryGroups", []) or []:
            category_groups.setdefault(str(group).lower(), set()).add(name)
    normalized_type = str(resource_type).lower()
    normalized_supported = {
        name.replace(" ", "").lower(): name for name in supported_logs
    }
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
    enabled_categories: set[str] = set()
    routed_categories: set[str] = set()
    unrouted_categories: set[str] = set()
    enabled_groups: set[str] = set()
    routed_groups: set[str] = set()
    enabled_metrics: set[str] = set()
    routed_metrics: set[str] = set()
    for setting in valid_settings:
        properties = setting.get("properties", {}) or {}
        has_destination = bool(_setting_destination_records(properties))
        for log in properties.get("logs", []) or []:
            if log.get("enabled") is not True:
                continue
            if log.get("category"):
                category_name = str(log["category"])
                enabled_categories.add(category_name)
                (
                    routed_categories
                    if has_destination
                    else unrouted_categories
                ).add(category_name)
            if log.get("categoryGroup"):
                group_name = str(log["categoryGroup"]).lower()
                enabled_groups.add(group_name)
                if has_destination:
                    routed_groups.add(group_name)
        for metric in properties.get("metrics", []) or []:
            if metric.get("enabled") is not True:
                continue
            category_name = str(metric.get("category") or "")
            if not category_name:
                continue
            enabled_metrics.add(category_name)
            if has_destination:
                routed_metrics.add(category_name)
    covered = set(routed_categories)
    for group in routed_groups:
        covered.update(category_groups.get(group, set()))
    if "alllogs" in routed_groups:
        covered.update(supported_logs)
    missing_candidates = sorted(set(advertised_required) - covered)
    missing = missing_candidates if source_evidence_complete else []
    unresolved_required = (
        sorted(set(required) - covered)
        if not source_evidence_complete
        else []
    )
    missing_recommended_candidates = sorted(
        set(recommended) - covered
    )
    missing_recommended = (
        missing_recommended_candidates
        if source_evidence_complete
        else []
    )
    configured_unsupported = sorted(
        category
        for category in enabled_categories
        if category not in set(supported_logs)
    )
    return {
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
        "supported_log_categories": sorted(supported_logs),
        "supported_metric_categories": sorted(supported_metrics),
        "enabled_categories": sorted(enabled_categories),
        "enabled_category_groups": sorted(enabled_groups),
        "routed_categories": sorted(routed_categories),
        "routed_category_groups": sorted(routed_groups),
        "enabled_unrouted_categories": sorted(unrouted_categories),
        "configured_unsupported_categories": configured_unsupported,
        "enabled_metrics": sorted(enabled_metrics),
        "routed_metrics": sorted(routed_metrics),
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
        row_type = str(row.get("ResourceType") or "").strip().lower()
        if row_type != expected_resource_type:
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


def _sentinel_workspace_id(value: Any) -> str | None:
    normalized = _normalized_resource_id(value)
    if not normalized:
        return None
    marker = "/providers/microsoft.securityinsights/"
    index = normalized.find(marker)
    return normalized[:index] if index >= 0 else None


def _sentinel_health_row_is_failure(row: dict[str, Any]) -> bool:
    return (
        _as_int(row.get("FailureCount")) > 0
        or str(row.get("Status") or "").lower() == "failure"
        or (
            str(
                row.get("Operation")
                or row.get("OperationName")
                or ""
            ).lower()
            == "data fetch failure summary"
            and _as_int(row.get("EventCount")) > 0
        )
    )


def _sentinel_health_row_is_positive(
    row: dict[str, Any],
) -> bool:
    operation = str(
        row.get("Operation")
        or row.get("OperationName")
        or ""
    ).lower()
    status = str(row.get("Status") or "").lower()
    return (
        not _sentinel_health_row_is_failure(row)
        and operation != "data fetch failure summary"
        and (
            _as_int(row.get("SuccessCount")) > 0
            or status == "success"
        )
        and _as_int(row.get("EventCount")) > 0
    )


def _sentinel_rule_input_attribution(
    rule: dict[str, Any],
    ingestion: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    required = (
        (rule.get("properties", {}) or {}).get(
            "requiredDataConnectors"
        )
        or []
    )
    required_data_types = sorted(
        {
            str(data_type).strip().lower()
            for connector in required
            if isinstance(connector, dict)
            for data_type in connector.get("dataTypes", []) or []
            if str(data_type).strip()
        }
    )
    if ingestion is None:
        return {
            "state": "UNAVAILABLE",
            "required_data_types": required_data_types,
            "matching_rows": None,
            "reason": "Workspace ingestion evidence is unavailable; relevant rule input is unverified.",
        }
    if not required_data_types:
        return {
            "state": "UNRESOLVED",
            "required_data_types": [],
            "matching_rows": [],
            "reason": "The rule exposes no safe required-data metadata, so arbitrary workspace activity is not credited as relevant input.",
        }
    matching_rows = [
        row
        for row in ingestion
        if str(row.get("SourceTable") or "").strip().lower()
        in required_data_types
        and _as_int(row.get("EventCount")) > 0
    ]
    matched_types = {
        str(row.get("SourceTable") or "").strip().lower()
        for row in matching_rows
    }
    missing_types = sorted(
        set(required_data_types) - matched_types
    )
    return {
        "state": "MATCHED" if not missing_types else "NOT_OBSERVED",
        "required_data_types": required_data_types,
        "matching_rows": matching_rows,
        "missing_required_data_types": missing_types,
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
    if origin_linked:
        normalized_assignment_id = (
            assignment_id.strip().rstrip("/").lower()
        )
        active = [
            item
            for item in origin_linked
            if str(
                (item.get("properties", {}) or {}).get(
                    "originRoleAssignmentId"
                )
                or ""
            ).strip().rstrip("/").lower()
            == normalized_assignment_id
        ]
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
        pim_partial = _has_gap(snapshot, "PIM", scope)
        if conflicting_duration or pim_partial:
            state = "active-duration-unknown"
            duration_state = (
                "CONFLICTING"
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
                {"instance_ids": [item.get("id") for item in active], "end_dates": end_values},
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
                conflicting_duration or pim_partial
            ),
            "policy_indicators": _pim_policy_indicators(
                pim,
                role_definition_id,
                scope,
            ),
        }, evidence
    if _has_gap(snapshot, "PIM", scope):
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
            and origin_id != normalized_assignment_id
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


def _pim_instance_is_current(
    item: dict[str, Any],
    snapshot: dict[str, Any],
) -> bool:
    properties = item.get("properties", {}) or {}
    status = str(properties.get("status") or "").lower()
    if status and status not in {
        "accepted",
        "granted",
        "provisioned",
        "schedulecreated",
    }:
        return False
    if status in {
        "canceled",
        "cancelled",
        "admindenied",
        "denied",
        "failed",
        "invalid",
        "revoked",
        "timedout",
    }:
        return False
    now = _parse_datetime(
        snapshot.get("metadata", {}).get("generated_at")
    ) or datetime.now(timezone.utc)
    start = _parse_datetime(properties.get("startDateTime"))
    end = _parse_datetime(
        properties.get("endDateTime")
        or (
            properties.get("scheduleInfo", {}) or {}
        ).get("expiration", {}).get("endDateTime")
    )
    return not (
        start is not None
        and start > now
        or end is not None
        and end < now
    )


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
    if not isinstance(properties, dict):
        return []
    destinations = (
        ("Log Analytics workspace", properties.get("workspaceId")),
        ("Storage account", properties.get("storageAccountId")),
        (
            "Event Hub authorization rule",
            properties.get("eventHubAuthorizationRuleId"),
        ),
        ("Marketplace partner", properties.get("marketplacePartnerId")),
    )
    return [
        {
            "destination": destination,
            "destination_type": destination_type,
        }
        for destination_type, destination in destinations
        if destination
    ]


def _routed_category_destinations(
    settings: list[dict[str, Any]],
    category: str,
    categories: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    expected = str(category).lower()
    valid_categories, _, _ = _validated_diagnostic_categories(
        categories
    )
    advertised_groups = {
        str(group).lower()
        for item in valid_categories
        if str(item.get("name") or "").lower() == expected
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
                str(log.get("category") or "").lower() == expected
                or str(log.get("categoryGroup") or "").lower()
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
    users = policy.get("conditions", {}).get("users", {}) or {}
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
    group_members = {
        str(key).lower(): value
        for key, value in (
            snapshot.get("graph", {}).get("group_members", {}) or {}
        ).items()
    }
    groups = {
        str(group_id).lower()
        for group_id, members in group_members.items()
        if any(
            str(member.get("id") or "").lower() == principal
            for member in members or []
            if isinstance(member, dict)
        )
    }
    if groups.intersection(exclude_groups):
        return {
            "matched": False,
            "excluded": True,
            "unresolved": False,
            "reasons": ["GROUP_EXCLUDED"],
        }
    referenced_groups = include_groups.union(exclude_groups)
    membership_unresolved = any(
        group_id not in group_members
        or group_members.get(group_id) is None
        or _has_gap(
            snapshot,
            "Graph Privileged Group Membership",
            group_id,
        )
        for group_id in referenced_groups
    )
    direct_match = "all" in includes or principal in includes
    group_match = bool(groups.intersection(include_groups))
    role_unresolved = bool(include_roles or exclude_roles)
    unresolved = role_unresolved or membership_unresolved
    reasons = []
    if direct_match:
        reasons.append("USER_INCLUDED")
    if group_match:
        reasons.append("GROUP_INCLUDED")
    if membership_unresolved:
        reasons.append("GROUP_MEMBERSHIP_UNRESOLVED")
    if role_unresolved:
        reasons.append("DIRECTORY_ROLE_TARGETING_UNRESOLVED")
    return {
        "matched": direct_match or group_match,
        "excluded": False,
        "unresolved": unresolved,
        "reasons": reasons,
        "matched_group_ids": sorted(
            groups.intersection(include_groups)
        ),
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
