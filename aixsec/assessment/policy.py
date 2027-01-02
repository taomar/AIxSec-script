from __future__ import annotations

import fnmatch
import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from ..inventory import AI_GATEWAY_TYPES, AI_PRIMARY_TYPES, incomplete_inventory, linked_dependency_ids
from ..network import resource_network_posture
from .defender import DEFENDER_PLAN_NAMES, DEFENDER_PLANS, _defender_plan_evidence, _defender_plan_tier


POLICY_IDS = {
    "network_restrict": "037eea7a-bd0a-46c5-9a66-03aea78705d3",
    "public_disable_modify": "47ba1dd7-28d9-4b07-a8d5-9813bed64e0c",
    "public_disable_legacy": "0725b4dd-7e76-479c-a735-68e7ee23d5ca",
    "local_auth": "71ef260a-8f18-47b7-abcb-62d0673d94dc",
    "model_eligibility": "8791d062-ba96-4c34-b604-8538f7e30ca0",
    "approved_models": "aafe3651-cb78-4f68-9f81-e7e41509110f",
    "managed_identity": "fe3fd216-4f83-4fc1-8984-2bbec80a3418",
    "private_endpoint": "db630ad5-52e9-4f4d-9c44-53912fe40053",
    "private_endpoint_audit": "d6759c02-b87f-42b7-892e-71b3f471d782",
    "diagnostics": "55d1f543-d1b0-4811-9663-d6d0dbc6326d",
    "diagnostics_audit": "1b4d1c4e-934c-4703-944c-27c82c06bebb",
    "search_public_disable": "ee980b6d-0eca-4501-8d54-f6290fd512c3",
    "search_public_modify": "9cee519f-d9c1-4fd9-9f79-24ec3449ed30",
    "search_local_auth": "6300012e-e9a4-4649-b41f-a85f5c43be91",
    "search_local_auth_modify": "4eb216f2-9dba-4979-86e6-5d7e63ce3b75",
    "search_private_link_sku": "a049bf77-880b-470f-ba6d-9f21c530cf83",
    "search_private_endpoint": "b698b005-b660-4837-b833-a7aaab26ddba",
    "search_diagnostics": "b4330a05-a843-4bc8-bf9a-cacce50c67f4",
    "ml_public_disable": "438c38d2-3772-465a-a9cc-7a6666a275ce",
    "ml_public_modify": "a10ee784-7409-4941-b091-663697637c0f",
}
ENABLEMENT_IDS = {
    "defender_ai_audit": "c2c0c6d8-007b-4a48-8d9b-3539bddd8e87",
    "defender_ai_deploy": "7e92882a-2f8a-4991-9bc4-d3147d40abb0",
    "defender_ai_full": "359a48a3-351a-4618-bb32-f1628645694b",
    "defender_cspm_audit": "1f90fc71-a595-4066-8974-d4d0802e8ef0",
    "defender_cspm_deploy": "689f7782-ef2c-4270-a6d0-7664869076bd",
    "defender_cspm_full": "72f8cee7-2937-403d-84a1-a4e3e57f3c21",
}

BUILTIN_CATALOG = {
    POLICY_IDS["network_restrict"]: ("network-restrict", {"3.0.0", "3.1.0", "3.2.0", "3.3.0"}),
    POLICY_IDS["public_disable_modify"]: ("public-disable-modify", {"3.0.0"}),
    POLICY_IDS["public_disable_legacy"]: ("public-disable-legacy", {"3.0.1", "3.1.0"}),
    POLICY_IDS["local_auth"]: ("local-auth", {"1.0.0", "1.1.0"}),
    POLICY_IDS["model_eligibility"]: ("model-eligibility", {"1.0.0-PREVIEW", "1.0.0", "1.0.1"}),
    POLICY_IDS["approved_models"]: ("approved-models", {"1.0.1", "1.0.2"}),
    POLICY_IDS["managed_identity"]: ("managed-identity", {"1.0.0"}),
    POLICY_IDS["private_endpoint"]: ("private-endpoint", {"3.0.0"}),
    POLICY_IDS["private_endpoint_audit"]: ("private-endpoint", {"1.0.0"}),
    POLICY_IDS["diagnostics"]: ("diagnostics", {"1.0.0", "1.1.0"}),
    POLICY_IDS["diagnostics_audit"]: ("diagnostics", {"1.0.0"}),
    POLICY_IDS["search_public_disable"]: ("public-disable-builtin", {"1.0.1"}),
    POLICY_IDS["search_public_modify"]: ("public-disable-modify", {"1.0.1"}),
    POLICY_IDS["search_local_auth"]: ("local-auth", {"1.0.1"}),
    POLICY_IDS["search_local_auth_modify"]: ("local-auth", {"2.0.0"}),
    POLICY_IDS["search_private_link_sku"]: ("private-link-sku", {"1.0.1"}),
    POLICY_IDS["search_private_endpoint"]: ("private-endpoint", {"1.0.1"}),
    POLICY_IDS["search_diagnostics"]: ("diagnostics", {"5.0.0"}),
    POLICY_IDS["ml_public_disable"]: ("public-disable-builtin", {"2.0.1"}),
    POLICY_IDS["ml_public_modify"]: ("public-disable-modify", {"1.0.3"}),
}

REFERENCES = {
    "policy_catalog": "https://learn.microsoft.com/azure/ai-services/policy-reference",
    "model_policy": "https://learn.microsoft.com/azure/foundry/how-to/model-deployment-policy",
    "assignment": "https://learn.microsoft.com/azure/governance/policy/concepts/assignment-structure",
    "exemption": "https://learn.microsoft.com/azure/governance/policy/concepts/exemption-structure",
    "policy_states": "https://learn.microsoft.com/azure/governance/policy/samples/resource-graph-samples",
    "search_policy": "https://learn.microsoft.com/azure/search/policy-reference",
    "ml_policy": "https://learn.microsoft.com/azure/machine-learning/policy-reference",
    "defender_policy": "https://learn.microsoft.com/azure/defender-for-cloud/policy-reference",
    "sentinel_onboarding": "https://learn.microsoft.com/azure/sentinel/quickstart-onboard",
}

AI_PROVIDER_NAMESPACES = (
    "microsoft.cognitiveservices",
    "microsoft.search",
    "microsoft.machinelearningservices",
)
POLICY_SERVICES = {
    "ai-services": "Azure AI Services and Foundry",
    "search": "Azure AI Search",
    "ml": "Azure Machine Learning",
    "multiple": "Several AI services",
    "defender": "Microsoft Defender for Cloud",
    "sentinel": "Microsoft Sentinel",
}
POLICY_GUARDRAILS = {
    "network": "Network access",
    "local-auth": "Key and local authentication",
    "cmk": "Customer-managed key encryption",
    "private-link": "Private Link",
    "managed-identity": "Managed identity",
    "diagnostics": "Diagnostic logs",
    "model": "Model deployments",
    "capacity": "Capacity and SKU",
    "defender-plan": "Defender for Cloud plan",
    "sentinel": "Microsoft Sentinel onboarding",
    "other": "Other AI rule",
}
SUBSCRIPTION_TYPE = "microsoft.resources/subscriptions"
WORKSPACE_TYPE = "microsoft.operationalinsights/workspaces"
# Enablement controls: a Defender for Cloud plan on each subscription that holds AI resources, and Microsoft Sentinel
# on each Log Analytics workspace configured for their logs. A policy counts as one only from its exact rule.
ENABLEMENT_CONTROLS = {
    "defender-ai": {
        "label": "Defender for AI Services", "plan": "AI", "level": "subscription",
        "guardrail": "defender-plan", "service": "defender",
    },
    "defender-cspm": {
        "label": "Defender CSPM", "plan": "CloudPosture", "level": "subscription",
        "guardrail": "defender-plan", "service": "defender",
    },
    "defender-plans": {
        "label": "Defender for AI Services and Defender CSPM", "plan": None, "level": "subscription",
        "guardrail": "defender-plan", "service": "defender",
    },
    "sentinel": {
        "label": "Microsoft Sentinel", "plan": None, "level": "workspace",
        "guardrail": "sentinel", "service": "sentinel",
    },
}
_DEFENDER_PLAN_CONTROL = {"ai": "defender-ai", "cloudposture": "defender-cspm"}
_BATCH_PRICING_ID = "/providers/microsoft.authorization/policydefinitions/27ac9ca0-9bc7-4f82-be36-a9023a132e01"
_BATCH_SWITCHES = {"enableAi": "defender-ai", "enableCloudPosture": "defender-cspm"}
_AI_NETWORK = tuple(
    f"{kind}-{posture}"
    for kind in ("aiservices", "openai")
    for posture in ("unrestricted-public", "any-public")
)
_SEARCH_NETWORK = ("search-unrestricted-public", "search-any-public")
_ML_NETWORK = ("machinelearning-unrestricted-public", "machinelearning-any-public")


def _check(
    guid: str,
    services: str,
    guardrail: str,
    name: str,
    effects: str,
    requirement: str,
    scenarios: tuple[str, ...] = (),
    legacy: bool = False,
    service_versions: dict[str, tuple[str, ...]] | None = None,
    types: tuple[str, ...] = (),
    enablement: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "guid": guid,
        "definition_id": f"/providers/microsoft.authorization/policydefinitions/{guid}",
        "services": services.split("+"),
        "guardrail": guardrail,
        "name": name,
        "effects": effects.split(","),
        "requirement": requirement,
        "scenarios": list(scenarios),
        "legacy": legacy,
        # Versions whose rule is known to select a service; used only when a report has no rule to read.
        "service_versions": {key: list(value) for key, value in (service_versions or {}).items()},
        # Exact resource types the rule selects, when they aren't the service's main type (deployments, computes).
        "types": list(types),
        # What an enablement built-in requires, as its rule states it; used only when a report has no rule to read.
        "enablement": enablement,
        "reference": {
            "ai-services": REFERENCES["policy_catalog"],
            "search": REFERENCES["search_policy"],
            "ml": REFERENCES["ml_policy"],
            "defender": REFERENCES["defender_policy"],
            "sentinel": REFERENCES["sentinel_onboarding"],
        }[services.split("+")[0]],
    }


def _plan_check(control: str, extra: tuple[str, ...] = ()) -> dict[str, Any]:
    spec = ENABLEMENT_CONTROLS[control]
    return {
        "control": control, "plan": spec["plan"], "level": spec["level"], "mechanism": "pricing", "extra": list(extra),
    }


# The AI built-in definitions every report checks for, named as in Microsoft Learn's policy references.
POLICY_CHECKS = (
    _check(POLICY_IDS["network_restrict"], "ai-services+search", "network", "Azure AI Services resources should restrict network access", "Audit,Deny,Disabled", "AI Services accounts must disable public network access or default their network rules to Deny. Search services must disable public network access or have at least one IP rule (version 3.3.0; version 3.2.0 flags any public Search access). Private endpoints stay allowed.", _AI_NETWORK, service_versions={"search": ("3.2.0", "3.3.0")}),
    _check(POLICY_IDS["public_disable_modify"], "ai-services", "network", "Configure Cognitive Services accounts to disable public network access", "Disabled,Modify", "Sets public network access to Disabled on accounts when they're created or updated.", _AI_NETWORK),
    _check(POLICY_IDS["public_disable_legacy"], "ai-services", "network", "Cognitive Services accounts should disable public network access (deprecated)", "Audit,Deny,Disabled", "Deprecated definition: accounts must disable public network access.", _AI_NETWORK, legacy=True),
    _check(POLICY_IDS["local_auth"], "ai-services+search", "local-auth", "Azure AI Services resources should have key access disabled (disable local authentication)", "Audit,Deny,Disabled", "AI Services accounts and Search services must have key (local) authentication disabled, so callers sign in with Microsoft Entra ID.", ("local-auth",), service_versions={"search": ("1.1.0",)}),
    _check("14de9e63-1b31-492e-a5a3-c3f7fd57f555", "ai-services", "local-auth", "Configure Cognitive Services accounts to disable local authentication methods", "Modify,Disabled", "Turns key access off on accounts when they're created or updated.", ("local-auth",)),
    _check("55eff01b-f2bd-4c32-9203-db285f709d30", "ai-services", "local-auth", "Configure Azure AI Services resources to disable local key access (disable local authentication)", "DeployIfNotExists,Disabled", "Deploys the setting that turns key access off on accounts that still allow it.", ("local-auth",)),
    _check("67121cc7-ff39-4ab8-b7e3-95b84dab487d", "ai-services", "cmk", "Azure AI Services resources should encrypt data at rest with a customer-managed key (CMK)", "Audit,Deny,Disabled", "Accounts must encrypt data at rest with a customer-managed key."),
    _check(POLICY_IDS["private_endpoint_audit"], "ai-services+search", "private-link", "Azure AI Services resources should use Azure Private Link", "Audit,Disabled", "AI Services accounts and Search services must have at least one approved private endpoint connection.", ("private-endpoint",), service_versions={"search": ("1.0.0",)}),
    _check(POLICY_IDS["private_endpoint"], "ai-services", "private-link", "Configure Cognitive Services accounts with private endpoints", "DeployIfNotExists,Disabled", "Deploys a private endpoint for accounts that don't have one.", ("private-endpoint",)),
    _check(POLICY_IDS["managed_identity"], "ai-services", "managed-identity", "Cognitive Services accounts should use a managed identity", "Audit,Deny,Disabled", "Accounts must use a managed identity.", ("managed-identity",)),
    _check(POLICY_IDS["diagnostics_audit"], "ai-services+search", "diagnostics", "Diagnostic logs in Azure AI services resources should be enabled", "AuditIfNotExists,Disabled", "AI Services accounts and Search services must have a diagnostic setting that sends logs.", ("diagnostics",), service_versions={"search": ("1.0.0",)}),
    _check(POLICY_IDS["diagnostics"], "ai-services", "diagnostics", "Enable logging by category group for Cognitive Services to Log Analytics", "DeployIfNotExists,AuditIfNotExists,Disabled", "Deploys a diagnostic setting that sends log category groups to Log Analytics.", ("diagnostics",)),
    _check(POLICY_IDS["model_eligibility"], "ai-services", "model", "Foundry model deployments should meet eligibility requirements", "Audit,Deny,Disabled", "Model deployments must meet the eligibility rules set in the assignment.", ("model-eligibility",), types=("microsoft.cognitiveservices/accounts/deployments",)),
    _check(POLICY_IDS["approved_models"], "ai-services", "model", "Foundry model deployments should only use approved models", "Audit,Deny,Disabled", "Model deployments may use only the models or publishers approved in the assignment.", ("approved-models",), types=("microsoft.cognitiveservices/accounts/deployments",)),
    _check(POLICY_IDS["search_public_disable"], "search", "network", "Azure AI Search services should disable public network access", "Audit,Deny,Disabled", "Search services must have public network access disabled.", _SEARCH_NETWORK),
    _check(POLICY_IDS["search_public_modify"], "search", "network", "Configure Azure AI Search services to disable public network access", "Modify,Disabled", "Sets public network access to Disabled on search services when they're created or updated.", _SEARCH_NETWORK),
    _check(POLICY_IDS["search_local_auth"], "search", "local-auth", "Azure AI Search services should have local authentication methods disabled", "Audit,Deny,Disabled", "Search services must have API key (local) authentication disabled.", ("local-auth",)),
    _check(POLICY_IDS["search_local_auth_modify"], "search", "local-auth", "Configure Azure AI Search services to disable local authentication", "Modify,Disabled", "Turns API key authentication off on search services when they're created or updated.", ("local-auth",)),
    _check("76a56461-9dc0-40f0-82f5-2453283afa2f", "search", "cmk", "Azure AI Search services should use customer-managed keys to encrypt data at rest", "AuditIfNotExists,Disabled", "Search services must encrypt data at rest with customer-managed keys."),
    _check("356da939-f20a-4bb9-86f8-5db445b0e354", "search", "cmk", "Configure Azure AI Search services to enforce customer-managed keys to encrypt data at rest", "Deny,Disabled", "Blocks search services that don't enforce customer-managed key encryption."),
    _check("d45520cb-31ca-44ba-8da2-fcf914608544", "search", "local-auth", "Configure Azure AI Services resources to disable local key access (disable local authentication)", "DeployIfNotExists,Disabled", "Deploys the setting that turns API key authentication off on search services that still allow it. Same name as 55eff01b, which targets AI Services accounts.", ("local-auth",)),
    _check(POLICY_IDS["search_private_link_sku"], "search", "private-link", "Azure AI Search service should use a SKU that supports private link", "Audit,Deny,Disabled", "Search services must use a SKU that supports Private Link.", ("private-link-sku",)),
    _check(POLICY_IDS["search_private_endpoint"], "search", "private-link", "Configure Azure AI Search services with private endpoints", "DeployIfNotExists,Disabled", "Deploys a private endpoint for search services that don't have one.", ("private-endpoint",)),
    _check(POLICY_IDS["search_diagnostics"], "search", "diagnostics", "Resource logs in Search services should be enabled", "AuditIfNotExists,Disabled", "Search services must have resource logs enabled.", ("diagnostics",)),
    _check(POLICY_IDS["ml_public_disable"], "ml", "network", "Azure Machine Learning Workspaces should disable public network access", "Audit,Deny,Disabled", "Workspaces must have public network access disabled.", _ML_NETWORK),
    _check(POLICY_IDS["ml_public_modify"], "ml", "network", "Configure Azure Machine Learning Workspaces to disable public network access", "Modify,Disabled", "Sets public network access to Disabled on workspaces when they're created or updated.", _ML_NETWORK),
    _check("45e05259-1eb5-4f70-9574-baf73e9d219b", "ml", "private-link", "Azure Machine Learning workspaces should use private link", "Audit,Disabled", "Workspaces must use Private Link."),
    _check("7804b5c7-01dc-4723-969b-ae300cc07ff1", "ml", "network", "Azure Machine Learning Computes should be in a virtual network", "Audit,Disabled", "Machine Learning computes must be in a virtual network.", types=("microsoft.machinelearningservices/workspaces/computes",)),
    _check("e96a9a5f-07ca-471b-9bc5-6a0f33cbd68f", "ml", "local-auth", "Azure Machine Learning Computes should have local authentication methods disabled", "Audit,Deny,Disabled", "Machine Learning computes must have local authentication methods disabled.", types=("microsoft.machinelearningservices/workspaces/computes",)),
    _check("a6f9a2d0-cff7-4855-83ad-4cd750666512", "ml", "local-auth", "Configure Azure Machine Learning Computes to disable local authentication methods", "Modify,Disabled", "Turns local authentication off on computes when they're created or updated.", types=("microsoft.machinelearningservices/workspaces/computes",)),
    _check("ba769a63-b8cc-4b2d-abf6-ac33c7204be8", "ml", "cmk", "Azure Machine Learning workspaces should be encrypted with a customer-managed key", "Audit,Deny,Disabled", "Workspaces must be encrypted with a customer-managed key."),
    _check("7f40cee6-e933-4d0f-a782-b96615e0f4a6", "ml", "cmk", "Azure Machine Learning workspaces should be encrypted with the use of a customer-managed key", "AuditIfNotExists,Disabled", "Workspaces must use a customer-managed key, checked after deployment."),
    _check("afe0c3be-ba3b-4544-ba52-0c99672a8ad6", "ml", "diagnostics", "Resource logs in Azure Machine Learning Workspaces should be enabled", "AuditIfNotExists,Disabled", "Workspaces must have resource logs enabled."),
    # Defender for Cloud plans, as Microsoft Learn's Defender for Cloud policy reference names them. Each evaluates the
    # subscription itself and checks its Microsoft.Security/pricings plan; the "full features" versions also check
    # extension settings, so a non-compliant result there doesn't show the plan is off.
    _check(ENABLEMENT_IDS["defender_ai_audit"], "defender", "defender-plan", "Microsoft Defender for AI Services should be enabled", "AuditIfNotExists,Disabled", "Each subscription must have the Defender for AI Services plan on (pricing tier Standard); subscriptions without it are reported.", types=(SUBSCRIPTION_TYPE,), enablement=_plan_check("defender-ai")),
    _check(ENABLEMENT_IDS["defender_ai_deploy"], "defender", "defender-plan", "Enable threat protection for AI workloads", "DeployIfNotExists,Disabled", "Turns the Defender for AI Services plan on (pricing tier Standard) on subscriptions that don't have it.", types=(SUBSCRIPTION_TYPE,), enablement=_plan_check("defender-ai")),
    _check(ENABLEMENT_IDS["defender_ai_full"], "defender", "defender-plan", "Configure Microsoft Defender threat protection for AI Services", "DeployIfNotExists,Disabled", "Turns the Defender for AI Services plan on (pricing tier Standard) with its AIPromptEvidence and AIPromptSharingWithPurview extensions set as the assignment's parameters say; a subscription with the plan on but other extension settings is still non-compliant.", types=(SUBSCRIPTION_TYPE,), enablement=_plan_check("defender-ai", ("extension settings for AIPromptEvidence, AIPromptSharingWithPurview",))),
    _check(ENABLEMENT_IDS["defender_cspm_audit"], "defender", "defender-plan", "Microsoft Defender CSPM should be enabled", "AuditIfNotExists,Disabled", "Each subscription must have the Defender CSPM plan on (pricing tier Standard); subscriptions without it are reported.", types=(SUBSCRIPTION_TYPE,), enablement=_plan_check("defender-cspm")),
    _check(ENABLEMENT_IDS["defender_cspm_deploy"], "defender", "defender-plan", "Configure Microsoft Defender CSPM to be enabled", "DeployIfNotExists,Disabled", "Turns the Defender CSPM plan on (pricing tier Standard) on subscriptions that don't have it.", types=(SUBSCRIPTION_TYPE,), enablement=_plan_check("defender-cspm")),
    _check(ENABLEMENT_IDS["defender_cspm_full"], "defender", "defender-plan", "Configure Microsoft Defender CSPM plan", "DeployIfNotExists,Disabled", "Turns the Defender CSPM plan on (pricing tier Standard) with its SensitiveDataDiscovery, ContainerRegistriesVulnerabilityAssessments, AgentlessDiscoveryForKubernetes, AgentlessVmScanning and EntraPermissionsManagement extensions set as the assignment's parameters say; a subscription with the plan on but other extension settings is still non-compliant.", types=(SUBSCRIPTION_TYPE,), enablement=_plan_check("defender-cspm", ("extension settings for SensitiveDataDiscovery, ContainerRegistriesVulnerabilityAssessments, AgentlessDiscoveryForKubernetes, AgentlessVmScanning, EntraPermissionsManagement",))),
)
POLICY_CHECK_BY_ID = {item["definition_id"]: item for item in POLICY_CHECKS}


def build_policy_decisions(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    traces = _policy_traces(snapshot)
    failed = incomplete_inventory(snapshot)
    decisions: list[dict[str, Any]] = []
    for subscription in snapshot.get("subscriptions", []) or []:
        subscription_id = str(subscription.get("subscriptionId"))
        first = len(decisions)
        name = subscription.get("displayName")
        scoped_traces = [
            trace
            for trace in traces
            if subscription_id.casefold()
            in {
                str(item).casefold()
                for item in trace["observed_subscription_ids"]
            }
        ]
        resources = [
            resource
            for resource in snapshot.get("resources", []) or []
            if str(resource.get("subscriptionId") or "").casefold()
            == subscription_id.casefold()
        ]
        states = [
            state
            for state in snapshot.get("policy", {}).get("states", []) or []
            if str(state.get("subscriptionId") or "").casefold()
            == subscription_id.casefold()
        ]
        for kind, label in (
            ("AIServices", "Microsoft Foundry / AIServices"),
            ("OpenAI", "Azure OpenAI"),
        ):
            decisions.append(
                _network_decision(
                    subscription_id,
                    name,
                    kind,
                    label,
                    "unrestricted-public",
                    scoped_traces,
                    resources,
                    states,
                    snapshot,
                )
            )
            decisions.append(
                _network_decision(
                    subscription_id,
                    name,
                    kind,
                    label,
                    "any-public",
                    scoped_traces,
                    resources,
                    states,
                    snapshot,
                )
            )
        decisions.extend(
            _network_decision(
                subscription_id,
                name,
                "MachineLearning",
                "Azure Machine Learning workspace",
                posture,
                scoped_traces,
                resources,
                states,
                snapshot,
            )
            for posture in ("unrestricted-public", "any-public")
        )
        decisions.extend(
            _network_decision(
                subscription_id,
                name,
                "Search",
                "Azure AI Search",
                posture,
                scoped_traces,
                resources,
                states,
                snapshot,
            )
            for posture in ("unrestricted-public", "any-public")
        )
        decisions.extend(
            _supporting_decisions(
                subscription_id,
                name,
                scoped_traces,
                resources,
                states,
                snapshot,
            )
        )
        if "AI Resource Inventory" in failed.get(subscription_id.lower(), []):
            limit = "AI Resource Inventory incomplete: resource-group assignments and exemptions could not be checked for undiscovered resources."
            for decision in decisions[first:]:
                decision["limits"].append(limit)
                posture = decision.get("current_posture")
                if posture:
                    decision["current_posture"] = {
                        "inventory_incomplete": True, "resource_count": None, "resources": posture["resources"],
                    }
                if decision.get("would_deny") is not None or decision["decision_state"] in {
                    "NO_DENY_EVIDENCE", "NO_EVIDENCE_OPTIONAL_CONTROL", "NO_RESTRICTIVE_DENY_EVIDENCE",
                }:
                    decision.update(
                        decision_state="UNKNOWN_PARTIAL_EVIDENCE", status="UNKNOWN", severity="HIGH",
                        would_deny=None, conclusion=limit,
                        action="Repeat inventory and check the missing policy scopes before relying on enforcement.",
                    )
    return decisions


def _policy_traces(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    policy = snapshot.get("policy", {}) or {}
    definitions = policy.get("definitions", {}) or {}
    exemptions = policy.get("exemptions", []) or []
    generated_at = _parse_datetime(snapshot.get("metadata", {}).get("generated_at"))
    traces: list[dict[str, Any]] = []
    for assignment in policy.get("assignments", []) or []:
        assignment_properties = assignment.get("properties", {}) or {}
        assignment_id = str(assignment.get("id", ""))
        definition_id = str(assignment_properties.get("policyDefinitionId", "")).lower()
        definition = definitions.get(definition_id)
        observed_subscription_ids = sorted(
            {
                subscription_id
                for scope in assignment.get("observedAtScopes", []) or []
                if (subscription_id := _subscription_id(str(scope)))
            }
        )
        if definition is None:
            traces.append(
                _base_trace(
                    assignment,
                    definition_id,
                    None,
                    None,
                    observed_subscription_ids,
                    "unreadable",
                    {},
                    [],
                    ["Assigned definition was not readable."],
                    "unreadable",
                )
            )
            continue
        if str(definition.get("type", "")).lower().endswith("/policysetdefinitions"):
            members = definition.get("properties", {}).get("policyDefinitions", []) or []
            for member in members:
                member_definition_id = str(member.get("policyDefinitionId", "")).lower()
                member_definition = definitions.get(member_definition_id)
                reference_id = member.get("policyDefinitionReferenceId")
                if member_definition is None:
                    traces.append(
                        _base_trace(
                            assignment,
                            member_definition_id,
                            definition_id,
                            reference_id,
                            observed_subscription_ids,
                            "unreadable",
                            {},
                            _matching_exemptions(
                                exemptions,
                                assignment_id,
                                reference_id,
                                generated_at,
                            ),
                            ["Initiative member definition was not readable."],
                            "unreadable",
                        )
                    )
                    continue
                parameters = _effective_parameters(
                    member_definition,
                    assignment_properties.get("parameters", {}) or {},
                    member.get("parameters", {}) or {},
                    definition,
                )
                effect, effect_metadata = _effective_effect(
                    member_definition,
                    parameters,
                    assignment_properties.get("overrides", []) or [],
                    reference_id,
                    version_definition=definition,
                )
                effect_metadata["initiative_effect_parameter_name"] = _member_parameter_source(
                    member,
                    effect_metadata.get("effect_parameter_name"),
                )
                traces.append(
                    _trace(
                        assignment,
                        member_definition,
                        definition_id,
                        reference_id,
                        observed_subscription_ids,
                        effect,
                        parameters,
                        _matching_exemptions(
                            exemptions,
                            assignment_id,
                            reference_id,
                            generated_at,
                        ),
                        initiative_definition=definition,
                        member_definition_version=member.get("definitionVersion"),
                        effect_metadata=effect_metadata,
                    )
                )
        else:
            parameters = _effective_parameters(
                definition,
                assignment_properties.get("parameters", {}) or {},
                {},
                None,
            )
            effect, effect_metadata = _effective_effect(
                definition,
                parameters,
                assignment_properties.get("overrides", []) or [],
                None,
            )
            traces.append(
                _trace(
                    assignment,
                    definition,
                    None,
                    None,
                    observed_subscription_ids,
                    effect,
                    parameters,
                    _matching_exemptions(
                        exemptions,
                        assignment_id,
                        None,
                        generated_at,
                    ),
                    effect_metadata=effect_metadata,
                )
            )
    # Policy Insights lowercases member reference IDs; a lowercase match is trusted only when it names one member.
    reference_groups: dict[tuple[str, str, str, str], set[str]] = {}
    for trace in traces:
        reference = trace.get("policy_definition_reference_id")
        if reference is None:
            continue
        reference_groups.setdefault(_reference_group(trace), set()).add(str(reference))
    for trace in traces:
        if trace.get("policy_definition_reference_id") is not None:
            trace["reference_id_casefold_unique"] = (
                len(reference_groups[_reference_group(trace)]) == 1
            )
    enrollments = [item for item in policy.get("enrollments", []) or [] if isinstance(item, dict)]
    instances = policy.get("assignment_instances") or {}
    for trace in traces:
        if str(trace.get("enforcement_mode") or "").lower() != "enroll":
            continue
        instance_id = instances.get(str(trace.get("assignment_id") or "").lower())
        trace["assignment_instance_id"] = instance_id
        trace["enrollments"] = _matching_enrollments(enrollments, trace, instance_id)
    return traces


def _matching_enrollments(
    enrollments: list[dict[str, Any]],
    trace: dict[str, Any],
    instance_id: Any,
) -> list[dict[str, Any]]:
    """Enrollments made for this assignment that include this initiative member, with whether they belong to its
    current instance: an enrollment created for an assignment that was later deleted and recreated doesn't count."""
    assignment_id = str(trace.get("assignment_id") or "").lower().rstrip("/")
    reference = str(trace.get("policy_definition_reference_id") or "").casefold()
    result = []
    for enrollment in enrollments:
        properties = enrollment.get("properties", {}) or {}
        if str(properties.get("policyAssignmentId") or "").lower().rstrip("/") != assignment_id:
            continue
        references = [str(item) for item in properties.get("policyDefinitionReferenceIds", []) or []]
        if trace.get("initiative_id") and references and reference not in {item.casefold() for item in references}:
            continue
        enrolled_instance = properties.get("policyAssignmentInstanceId")
        result.append(
            {
                "id": enrollment.get("id"),
                "name": properties.get("displayName") or enrollment.get("name"),
                "scope": _parent_scope(str(enrollment.get("id", ""))),
                "reference_ids": references,
                "resource_selectors": properties.get("resourceSelectors", []) or [],
                "instance_id": enrolled_instance,
                "instance_match": (
                    None
                    if not instance_id or not enrolled_instance
                    else str(enrolled_instance).lower() == str(instance_id).lower()
                ),
                "observed_at_scopes": enrollment.get("observedAtScopes", []) or [],
            }
        )
    return result


def _reference_group(trace: dict[str, Any]) -> tuple[str, str, str, str]:
    return (
        str(trace.get("assignment_id") or "").lower(),
        str(trace.get("definition_id") or "").lower(),
        str(trace.get("initiative_id") or "").lower(),
        str(trace.get("policy_definition_reference_id") or "").casefold(),
    )


def _trace(
    assignment: dict[str, Any],
    definition: dict[str, Any],
    initiative_id: str | None,
    reference_id: str | None,
    observed_subscription_ids: list[str],
    effect: str,
    parameters: dict[str, Any],
    exemptions: list[dict[str, Any]],
    *,
    initiative_definition: dict[str, Any] | None = None,
    member_definition_version: Any = None,
    effect_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    definition_id = str(definition.get("id", "")).lower()
    definition_guid = definition_id.rstrip("/").rsplit("/", 1)[-1]
    semantics, limitations, target_kinds = _definition_semantics(
        definition,
        definition_guid,
    )
    trace = _base_trace(
        assignment,
        definition_id,
        initiative_id,
        reference_id,
        observed_subscription_ids,
        effect,
        parameters,
        exemptions,
        limitations,
        semantics,
        definition,
    )
    trace["target_kinds"] = target_kinds
    trace.update(effect_metadata or {})
    predicates = _conjunctive_predicates(
        definition.get("properties", {}).get("policyRule", {}).get("if")
    )
    trace["condition_fields"] = (
        sorted({field for field, _, _ in predicates}) if predicates else []
    )
    trace["target_resource_types"] = _target_resource_types(predicates or [])
    rule_if = definition.get("properties", {}).get("policyRule", {}).get("if")
    trace["rule_resource_types"] = _rule_type_values(rule_if)
    trace["service_semantics"] = _service_network_semantics(
        rule_if,
        semantics,
    )
    version_consistent, version_limit = _assignment_version_consistency(
        assignment,
        initiative_definition or definition,
    )
    member_version_consistent, member_version_limit = (
        _member_version_consistency(
            member_definition_version,
            definition,
        )
    )
    version_consistent = version_consistent and member_version_consistent
    # Before overrides: a location-scoped definitionVersion override changes only the locations it selects.
    trace["base_definition_version_consistent"] = version_consistent
    version_consistent = (
        version_consistent
        and (effect_metadata or {}).get(
            "override_definition_version_consistent",
            True,
        )
    )
    trace["definition_version_consistent"] = version_consistent
    if version_limit:
        trace["limitations"].append(version_limit)
    if member_version_limit:
        trace["limitations"].append(member_version_limit)
    trace["limitations"].extend(
        (effect_metadata or {}).get(
            "override_limitations",
            [],
        )
    )
    trace["member_definition_version"] = member_definition_version
    trace["initiative_definition_version"] = (
        (initiative_definition or {}).get("properties", {}).get("version")
        or (initiative_definition or {})
        .get("properties", {})
        .get("metadata", {})
        .get("version")
    )
    unresolved = set(
        parameters.get("__unresolved_parameters", [])
        or []
    )
    if trace.get(
        "effect_parameter_overridden_globally"
    ):
        unresolved.discard(
            trace.get("effect_parameter_name")
        )
    if unresolved:
        trace["limitations"].append(
            "Unresolved initiative/member parameter expressions: "
            + ", ".join(
                str(item)
                for item in sorted(
                    unresolved,
                    key=str,
                )
            )
        )
    return trace


def _base_trace(
    assignment: dict[str, Any],
    definition_id: str,
    initiative_id: str | None,
    reference_id: str | None,
    observed_subscription_ids: list[str],
    effect: str,
    parameters: dict[str, Any],
    exemptions: list[dict[str, Any]],
    limitations: list[str],
    semantics: str = "unsupported",
    definition: dict[str, Any] | None = None,
) -> dict[str, Any]:
    properties = assignment.get("properties", {}) or {}
    return {
        "assignment_id": assignment.get("id"),
        "assignment_name": assignment.get("name"),
        "assignment_display_name": properties.get("displayName"),
        "assignment_scope": properties.get("scope") or _parent_scope(str(assignment.get("id", ""))),
        "observed_at_scopes": assignment.get("observedAtScopes", []) or [],
        "observed_subscription_ids": observed_subscription_ids,
        "definition_id": definition_id,
        "definition_display_name": (definition or {}).get("properties", {}).get("displayName"),
        "initiative_id": initiative_id,
        "policy_definition_reference_id": reference_id,
        "semantics": semantics,
        "effect": effect,
        "parameters": parameters,
        "enforcement_mode": properties.get("enforcementMode", "Default"),
        "not_scopes": properties.get("notScopes", []) or [],
        "resource_selectors": properties.get("resourceSelectors", []) or [],
        "overrides": properties.get("overrides", []) or [],
        "assignment_definition_version": properties.get("definitionVersion"),
        "assignment_effective_definition_version": properties.get(
            "effectiveDefinitionVersion"
        ),
        "definition_version": (definition or {}).get("properties", {}).get(
            "version"
        )
        or (definition or {}).get("properties", {}).get("metadata", {}).get(
            "version"
        ),
        "exemptions": exemptions,
        "limitations": limitations,
    }


def _definition_semantics(
    definition: dict[str, Any],
    definition_guid: str,
) -> tuple[str, list[str], list[str]]:
    canonical_id = (
        f"/providers/microsoft.authorization/policydefinitions/{definition_guid}"
    )
    properties = definition.get("properties", {}) or {}
    if (
        definition_guid in BUILTIN_CATALOG
        and str(definition.get("id", "")).lower() == canonical_id
        and str(properties.get("policyType", "")).lower() == "builtin"
    ):
        semantics, versions = BUILTIN_CATALOG[definition_guid]
        version = str(properties.get("version") or properties.get("metadata", {}).get("version") or "")
        if version not in versions:
            return (
                "unsupported",
                [f"Built-in policy version {version or 'unresolved'} isn't in the supported catalog."],
                [],
            )
        limitations = (
            ["Definition is deprecated; detect active use but prefer current controls."]
            if definition_guid == POLICY_IDS["public_disable_legacy"]
            else []
        )
        return semantics, limitations, []
    predicates = _conjunctive_predicates(
        properties.get("policyRule", {}).get("if")
    )
    if predicates is None:
        return (
            "unsupported",
            ["Custom condition uses unsupported or non-conjunctive expressions."],
            [],
        )
    target_resource_types = _target_resource_types(predicates)
    type_predicates = [
        item for item in predicates if item[0].lower() == "type"
    ]
    type_match = len(type_predicates) == 1 and len(target_resource_types) == 1
    ai_type_match = type_match and target_resource_types[0].lower() in {
        "microsoft.cognitiveservices/accounts",
        "microsoft.search/searchservices",
        "microsoft.machinelearningservices/workspaces",
    }
    public_not_disabled = _predicate_public_enabled(
        predicates,
    )
    default_not_deny = _predicate_not_equals_suffix(
        predicates,
        "networkAcls.defaultAction",
        "Deny",
    )
    target_kinds = _target_kinds(predicates)
    recognized_fields = {
        "type",
        "kind",
        "microsoft.cognitiveservices/accounts/publicnetworkaccess",
        "microsoft.cognitiveservices/accounts/networkacls.defaultaction",
        "microsoft.search/searchservices/publicnetworkaccess",
        "microsoft.machinelearningservices/workspaces/publicnetworkaccess",
    }
    extra_fields = [
        field for field, _, _ in predicates if field.lower() not in recognized_fields
    ]
    invalid_known_predicates = [
        (field, operator, value)
        for field, operator, value in predicates
        if not _supported_custom_predicate(field, operator, value)
    ]
    repeated_fields = {
        field.lower()
        for field, _, _ in predicates
        if sum(
            1
            for candidate, _, _ in predicates
            if candidate.lower() == field.lower()
        )
        > 1
    }
    if extra_fields or invalid_known_predicates or repeated_fields:
        return (
            "supporting-custom" if ai_type_match else "unsupported",
            [
                "Custom condition is retained as supporting evidence but not used as universal Deny proof: "
                + ", ".join(
                    part
                    for part in (
                        (
                            "additional fields "
                            + ", ".join(sorted(set(extra_fields)))
                            if extra_fields
                            else ""
                        ),
                        (
                            "unsupported operators/values"
                            if invalid_known_predicates
                            else ""
                        ),
                        (
                            "repeated fields "
                            + ", ".join(sorted(repeated_fields))
                            if repeated_fields
                            else ""
                        ),
                    )
                    if part
                )
            ],
            target_kinds,
        )
    cognitive_type = (
        ai_type_match
        and target_resource_types[0].lower()
        == "microsoft.cognitiveservices/accounts"
    )
    if cognitive_type and public_not_disabled and default_not_deny:
        return (
            "network-restrict",
            ["Custom exact conjunctive semantic match."],
            target_kinds,
        )
    if ai_type_match and public_not_disabled:
        return (
            "public-disable-custom",
            ["Custom exact conjunctive semantic match."],
            target_kinds,
        )
    return (
        "supporting-custom",
        ["Custom rule is reported as supporting evidence only."],
        target_kinds,
    )


_RULE_KEYWORDS = {
    name.lower(): name
    for name in (
        "allOf", "anyOf", "not", "field", "value", "count", "where", "name",
        "equals", "notEquals", "like", "notLike", "match", "notMatch", "matchInsensitively", "notMatchInsensitively",
        "contains", "notContains", "in", "notIn", "containsKey", "notContainsKey",
        "less", "lessOrEquals", "greater", "greaterOrEquals", "exists",
    )
}
_AMBIGUOUS = "__ambiguous__"


def _rule_node(node: Any) -> Any:
    """A policy rule condition with its keywords in one spelling; Azure Policy reads them without case.

    allOf, AllOf and allof are the same operator, as are notEquals and notequals. Only the keys are normalised; field
    names, values and parameter references stay as written. A condition naming the same keyword twice in different
    case is ambiguous and is returned as a node no reader interprets.
    """
    if not isinstance(node, dict):
        return node
    result: dict[Any, Any] = {}
    for key, value in node.items():
        canonical = _RULE_KEYWORDS.get(key.lower(), key) if isinstance(key, str) else key
        if canonical in result:
            return {_AMBIGUOUS: True}
        result[canonical] = value
    return result


def _conjunctive_predicates(node: Any) -> list[tuple[str, str, Any]] | None:
    node = _rule_node(node)
    if not isinstance(node, dict):
        return None
    if "allOf" in node:
        result: list[tuple[str, str, Any]] = []
        for child in node.get("allOf", []):
            child_result = _conjunctive_predicates(child)
            if child_result is None:
                return None
            result.extend(child_result)
        return result
    if "anyOf" in node or "count" in node or "value" in node:
        return None
    field = node.get("field")
    if not field:
        return None
    for operator in ("equals", "notEquals", "in", "notIn", "exists"):
        if operator in node:
            return [(str(field), operator, node[operator])]
    return None


def _predicate_equals(
    predicates: list[tuple[str, str, Any]],
    field: str,
    value: str,
) -> bool:
    return any(
        predicate_field.lower() == field.lower()
        and operator == "equals"
        and str(predicate_value).lower() == value.lower()
        for predicate_field, operator, predicate_value in predicates
    )


def _predicate_not_equals_suffix(
    predicates: list[tuple[str, str, Any]],
    suffix: str,
    value: str,
) -> bool:
    return any(
        predicate_field.lower().endswith(suffix.lower())
        and operator == "notEquals"
        and str(predicate_value).lower() == value.lower()
        for predicate_field, operator, predicate_value in predicates
    )


def _predicate_public_enabled(
    predicates: list[tuple[str, str, Any]],
) -> bool:
    return any(
        field.lower().endswith("publicnetworkaccess")
        and (
            (operator == "notEquals" and str(value).lower() == "disabled")
            or (operator == "equals" and str(value).lower() == "enabled")
        )
        for field, operator, value in predicates
    )


def _supported_custom_predicate(
    field: str,
    operator: str,
    value: Any,
) -> bool:
    lowered = field.lower()
    if lowered == "type":
        return operator == "equals" and str(value).lower() in {
            "microsoft.cognitiveservices/accounts",
            "microsoft.search/searchservices",
            "microsoft.machinelearningservices/workspaces",
        }
    if lowered == "kind":
        return operator == "equals" and bool(str(value).strip())
    if lowered.endswith("publicnetworkaccess"):
        return (
            operator == "equals" and str(value).lower() == "enabled"
        ) or (
            operator == "notEquals" and str(value).lower() == "disabled"
        )
    if lowered.endswith("networkacls.defaultaction"):
        return operator == "notEquals" and str(value).lower() == "deny"
    return False


def _target_resource_types(
    predicates: list[tuple[str, str, Any]],
) -> list[str]:
    return sorted(
        {
            str(value)
            for field, operator, value in predicates
            if field.lower() == "type" and operator == "equals"
        }
    )


def _target_kinds(
    predicates: list[tuple[str, str, Any]],
) -> list[str]:
    kinds: set[str] = set()
    for field, operator, value in predicates:
        if field.lower() != "kind":
            continue
        if operator == "equals":
            kinds.add(str(value))
    return sorted(kinds)


_KIND_TYPES = {
    "search": "microsoft.search/searchservices",
    "machinelearning": "microsoft.machinelearningservices/workspaces",
    "aiservices": "microsoft.cognitiveservices/accounts",
    "openai": "microsoft.cognitiveservices/accounts",
}
_NETWORK_SEMANTICS = {
    "network-restrict",
    "public-disable-custom",
    "public-disable-builtin",
    "public-disable-legacy",
    "public-disable-modify",
}


def _rule_type_values(node: Any) -> list[str]:
    """Every resource type a rule positively selects with type equals/in/like, anywhere in its condition tree."""
    values: set[str] = set()

    def walk(item: Any, negated: bool) -> None:
        if isinstance(item, list):
            for child in item:
                walk(child, negated)
            return
        item = _rule_node(item)
        if not isinstance(item, dict):
            return
        field = item.get("field")
        if isinstance(field, str) and field.lower() == "type" and not negated:
            for operator in ("equals", "in", "like"):
                value = item.get(operator)
                for entry in value if isinstance(value, list) else [value]:
                    if isinstance(entry, str) and entry.strip():
                        values.add(entry.strip().lower())
        for key in ("allOf", "anyOf"):
            walk(item.get(key), negated)
        if "not" in item:
            walk(item.get("not"), not negated)

    walk(node, False)
    return sorted(values)


def _rule_type_branches(node: Any) -> dict[str, list[tuple[str, str, Any]]] | None:
    """One conjunctive branch per selected type, for rules shaped as a type filter or an anyOf of them."""
    predicates = _conjunctive_predicates(node)
    if predicates is not None:
        types = [
            str(value).lower()
            for field, operator, value in predicates
            if field.lower() == "type" and operator == "equals"
        ]
        return {types[0]: predicates} if len(types) == 1 else None
    node = _rule_node(node)
    if not isinstance(node, dict) or not isinstance(node.get("anyOf"), list):
        return None
    branches: dict[str, list[tuple[str, str, Any]]] = {}
    for child in node["anyOf"]:
        child_branches = _rule_type_branches(child)
        if child_branches is None:
            return None
        for resource_type, child_predicates in child_branches.items():
            if resource_type in branches:
                return None
            branches[resource_type] = child_predicates
    return branches


def _service_network_semantics(node: Any, semantics: str) -> dict[str, str]:
    """The network meaning of a public-access rule for each service type it selects, read from that type's branch.

    A definition can test one service for unrestricted access and another for any public access, so the
    definition-level meaning alone is not applied to every type it names.
    """
    if semantics not in _NETWORK_SEMANTICS:
        return {}
    branches = _rule_type_branches(node)
    if not branches:
        return {}
    if len(branches) == 1 or semantics == "public-disable-modify":
        return {resource_type: semantics for resource_type in branches}
    result: dict[str, str] = {}
    for resource_type, predicates in branches.items():
        others = [
            (field, operator, value)
            for field, operator, value in predicates
            if field.lower() not in {"type", "kind"}
        ]
        public = [
            item for item in others if item[0].lower().endswith("publicnetworkaccess")
        ]
        restrictions = [item for item in others if item not in public]
        if len(public) != 1 or not _predicate_public_enabled(public):
            result[resource_type] = "unsupported"
        elif not restrictions:
            result[resource_type] = (
                semantics
                if semantics in {"public-disable-legacy", "public-disable-custom"}
                else "public-disable-builtin"
            )
        elif all(
            (
                field.lower().endswith("networkacls.defaultaction")
                and operator == "notEquals"
                and str(value).lower() == "deny"
            )
            or (
                field.lower().endswith(".iprules[*].value")
                and operator == "exists"
                and str(value).lower() == "false"
            )
            for field, operator, value in restrictions
        ):
            result[resource_type] = "network-restrict"
        else:
            result[resource_type] = "unsupported"
    return result


def _readable_rule_types(trace: dict[str, Any]) -> list[str]:
    """Resource types the definition's own rule selects; empty when the rule wasn't read or names no ARM type."""
    if trace.get("semantics") == "unreadable":
        return []
    return [
        str(item)
        for item in trace.get("rule_resource_types", []) or []
        if "/" in str(item).strip("/")
    ]


def _kind_semantics(trace: dict[str, Any], kind: str) -> str:
    service = trace.get("service_semantics")
    if isinstance(service, dict) and service and _readable_rule_types(trace):
        return service.get(_KIND_TYPES.get(kind.lower(), ""), "unsupported")
    return str(trace.get("semantics") or "")


def _type_selects(rule_type: str, resource_type: str) -> bool:
    rule_type = _plane_type(rule_type)
    if "*" in rule_type:
        return fnmatch.fnmatchcase(resource_type.lower(), rule_type)
    return rule_type == resource_type.lower()


def _plane_type(resource_type: str) -> str:
    namespace, _, rest = resource_type.strip().lower().partition("/")
    return namespace.removesuffix(".data") + ("/" + rest if rest else "")


def _resource_id_type(resource_id: str) -> str:
    """The exact resource type of an ARM ID: accounts and accounts/projects are different types.

    A subscription's own ID is the subscription-level resource Microsoft.Resources/subscriptions, which policies
    such as the Defender for Cloud plan checks evaluate.
    """
    lowered = resource_id.strip().lower().rstrip("/")
    if re.fullmatch(r"/subscriptions/[^/]+", lowered):
        return SUBSCRIPTION_TYPE
    index = lowered.rfind("/providers/")
    if index < 0:
        return ""
    parts = lowered[index + len("/providers/"):].split("/")
    if len(parts) < 3 or len(parts) % 2 == 0 or not all(parts):
        return ""
    return "/".join([parts[0], *parts[1::2]])


def _resource_id_has_type(resource_id: str, resource_type: str) -> bool:
    actual = _resource_id_type(resource_id)
    return bool(actual) and _type_selects(resource_type, actual)


def _assignment_version_consistency(
    assignment: dict[str, Any],
    definition: dict[str, Any],
) -> tuple[bool, str | None]:
    assignment_properties = assignment.get("properties", {}) or {}
    definition_properties = definition.get("properties", {}) or {}
    observed_version = str(
        definition_properties.get("version")
        or definition_properties.get("metadata", {}).get("version")
        or ""
    )
    pins = [
        str(value)
        for value in (
            assignment_properties.get("definitionVersion"),
            assignment_properties.get("effectiveDefinitionVersion"),
        )
        if value not in (None, "")
    ]
    if not pins:
        return True, None
    if not observed_version:
        return (
            False,
            "Assignment pins a policy definition version, but the readable definition version is unresolved.",
        )
    conflicting = [
        pin for pin in pins if not _version_pattern_matches(pin, observed_version)
    ]
    if conflicting:
        return (
            False,
            "Assignment definition version "
            + ", ".join(conflicting)
            + f" conflicts with readable definition version {observed_version}.",
        )
    return True, None


def _version_pattern_matches(pattern: str, version: str) -> bool:
    pattern_parts = pattern.lower().split(".")
    version_parts = version.lower().split(".")
    if len(pattern_parts) != len(version_parts):
        return pattern.lower() == version.lower()
    return all(
        expected in {"*", actual} for expected, actual in zip(pattern_parts, version_parts)
    )


def _member_version_consistency(
    member_version: Any,
    definition: dict[str, Any],
) -> tuple[bool, str | None]:
    if member_version in (None, ""):
        return True, None
    observed_version = str(
        definition.get("properties", {}).get("version")
        or definition.get("properties", {}).get("metadata", {}).get("version")
        or ""
    )
    if not observed_version:
        return (
            False,
            "Initiative member pins a definition version, but the readable member version is unresolved.",
        )
    if not _version_pattern_matches(str(member_version), observed_version):
        return (
            False,
            f"Initiative member definition version {member_version} conflicts with readable member version {observed_version}.",
        )
    return True, None


def _effective_parameters(
    definition: dict[str, Any],
    assignment_parameters: dict[str, Any],
    member_parameters: dict[str, Any],
    initiative: dict[str, Any] | None,
) -> dict[str, Any]:
    values = {
        name: parameter.get("defaultValue")
        for name, parameter in definition.get("properties", {}).get("parameters", {}).items()
        if "defaultValue" in parameter
    }
    initiative_parameters = (initiative or {}).get("properties", {}).get("parameters", {}) or {}
    unresolved: list[str] = []
    if initiative is not None:
        for name, value in member_parameters.items():
            raw = value.get("value") if isinstance(value, dict) else value
            parameter_name = _parameter_expression(raw)
            if parameter_name:
                assignment_value = assignment_parameters.get(parameter_name, {})
                if isinstance(assignment_value, dict) and "value" in assignment_value:
                    values[name] = assignment_value["value"]
                elif "defaultValue" in initiative_parameters.get(parameter_name, {}):
                    values[name] = initiative_parameters[parameter_name]["defaultValue"]
                else:
                    unresolved.append(name)
                    values.pop(name, None)
            else:
                values[name] = raw
    else:
        for name, value in assignment_parameters.items():
            values[name] = value.get("value") if isinstance(value, dict) else value
    if unresolved:
        values["__unresolved_parameters"] = unresolved
    return values


def _effective_effect(
    definition: dict[str, Any],
    parameters: dict[str, Any],
    overrides: list[dict[str, Any]],
    reference_id: str | None,
    *,
    version_definition: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    raw_effect = (
        definition.get("properties", {})
        .get("policyRule", {})
        .get("then", {})
        .get("effect")
    )
    parameter_name = _parameter_expression(raw_effect)
    if parameter_name:
        effect = (
            parameters.get(parameter_name)
            if parameter_name not in parameters.get("__unresolved_parameters", [])
            else "unresolved"
        )
    elif isinstance(raw_effect, str) and raw_effect.strip().startswith("["):
        effect = "unresolved"
    else:
        effect = raw_effect
    global_effect = str(effect or "unresolved")
    scoped_effects: list[str] = []
    scoped_version_overrides: list[str] = []
    effect_override_state = "NONE"
    effect_parameter_overridden_globally = False
    definition_version_override_state = "NONE"
    override_definition_version_consistent = True
    general_override_limitations: list[str] = []
    version_override_limitations: list[str] = []
    override_evidence: list[dict[str, Any]] = []
    version_target = version_definition or definition
    version_properties = (
        version_target.get("properties", {}) or {}
    )
    observed_version = str(
        version_properties.get("version")
        or version_properties
        .get("metadata", {})
        .get("version")
        or ""
    )
    version_target_is_builtin = (
        str(version_properties.get("policyType") or "")
        .lower()
        == "builtin"
    )
    hard_unresolved = False
    version_unresolved = False
    for index, override in enumerate(overrides):
        if not isinstance(override, dict):
            hard_unresolved = True
            general_override_limitations.append(
                f"Override {index} is malformed."
            )
            continue
        kind = str(override.get("kind") or "").lower()
        if kind not in {
            "policyeffect",
            "definitionversion",
        }:
            hard_unresolved = True
            general_override_limitations.append(
                f"Override {index} uses an unsupported kind."
            )
            continue
        selector_state, selector_kinds = (
            _override_selector_state(
                override,
                reference_id,
                kind,
            )
        )
        if selector_state == "UNRELATED":
            continue
        value = override.get("value")
        value_text = str(value or "")
        evidence = {
            "index": index,
            "kind": kind,
            "selector_state": selector_state,
            "selector_kinds": selector_kinds,
            "value": value,
        }
        override_evidence.append(evidence)
        if (
            selector_state == "UNRESOLVED"
            or not value_text
            or value_text.strip().startswith("[")
        ):
            hard_unresolved = True
            general_override_limitations.append(
                f"Override {index} could not be resolved safely."
            )
            continue
        if kind == "policyeffect":
            if selector_state == "GLOBAL":
                global_effect = value_text
                scoped_effects = []
                effect_override_state = "GLOBAL"
                effect_parameter_overridden_globally = bool(
                    parameter_name
                )
            else:
                if value_text.lower() != global_effect.lower():
                    effect_override_state = "SCOPED"
                    scoped_effects.append(value_text)
            continue

        if not version_target_is_builtin:
            hard_unresolved = True
            general_override_limitations.append(
                "definitionVersion overrides are supported only "
                "for built-in definitions or initiatives."
            )
            continue

        version_matches = bool(
            observed_version
            and _version_pattern_matches(
                value_text,
                observed_version,
            )
        )
        evidence["version_matches"] = version_matches
        if selector_state == "GLOBAL":
            definition_version_override_state = "GLOBAL"
            scoped_version_overrides = []
            version_override_limitations = []
            if not version_matches:
                version_unresolved = True
                override_definition_version_consistent = False
                version_override_limitations.append(
                    "A global definitionVersion override does not match "
                    "the readable definition version."
                )
            else:
                version_unresolved = False
                override_definition_version_consistent = True
        else:
            if not version_matches:
                definition_version_override_state = "SCOPED"
                scoped_version_overrides.append(
                    value_text
                )
                override_definition_version_consistent = False
                version_override_limitations.append(
                    "A resource-location definitionVersion override may "
                    "change policy semantics for only part of the scope."
                )
            else:
                definition_version_override_state = (
                    "SCOPED_MATCHED"
                )

    if (
        hard_unresolved
        or version_unresolved
        or global_effect.lower() == "unresolved"
    ):
        final_effect = "unresolved"
        resolved_state = "UNRESOLVED"
    elif scoped_effects or scoped_version_overrides:
        final_effect = "scoped"
        resolved_state = "SCOPED"
    else:
        final_effect = global_effect
        resolved_state = (
            effect_override_state
            if effect_override_state != "NONE"
            else definition_version_override_state
        )
    return final_effect, {
        "base_effect": str(effect or "unresolved"),
        "effect_resolution_state": resolved_state,
        "effect_override_state": effect_override_state,
        "effect_parameter_name": parameter_name,
        "effect_parameter_overridden_globally": (
            effect_parameter_overridden_globally
        ),
        "definition_version_override_state": (
            definition_version_override_state
        ),
        "effect_variants": sorted(
            {global_effect, *scoped_effects},
            key=str.lower,
        ),
        "scoped_definition_versions": sorted(
            set(scoped_version_overrides),
            key=str.lower,
        ),
        "override_evidence": override_evidence,
        "override_definition_version_consistent": (
            override_definition_version_consistent
        ),
        "override_limitations": [
            *general_override_limitations,
            *version_override_limitations,
        ],
    }


def _override_selector_state(
    override: dict[str, Any],
    reference_id: str | None,
    override_kind: str,
) -> tuple[str, list[str]]:
    selectors = override.get("selectors")
    if selectors in (None, []):
        return "GLOBAL", []
    if not isinstance(selectors, list):
        return "UNRESOLVED", []
    selector_kinds: list[str] = []
    location_scoped = False
    seen_kinds: set[str] = set()
    for selector in selectors:
        if not isinstance(selector, dict):
            return "UNRESOLVED", selector_kinds
        kind = str(selector.get("kind") or "").lower()
        selector_kinds.append(kind)
        if not kind or kind in seen_kinds:
            return "UNRESOLVED", selector_kinds
        seen_kinds.add(kind)
        allowed = selector.get("in")
        denied = selector.get("notIn")
        if (allowed is None) == (denied is None):
            return "UNRESOLVED", selector_kinds
        values = allowed if allowed is not None else denied
        if not isinstance(values, list) or not all(
            isinstance(item, str) and item
            for item in values
        ):
            return "UNRESOLVED", selector_kinds
        if kind == "policydefinitionreferenceid":
            if override_kind != "policyeffect":
                return "UNRESOLVED", selector_kinds
            if reference_id is None:
                return "UNRELATED", selector_kinds
            if allowed is not None and reference_id not in values:
                return "UNRELATED", selector_kinds
            if denied is not None and reference_id in values:
                return "UNRELATED", selector_kinds
        elif kind == "resourcelocation":
            if allowed is not None and not values:
                return "UNRELATED", selector_kinds
            if denied is not None and not values:
                continue
            location_scoped = True
        else:
            return "UNRESOLVED", selector_kinds
    return (
        "SCOPED" if location_scoped else "GLOBAL",
        selector_kinds,
    )


def _matching_exemptions(
    exemptions: list[dict[str, Any]],
    assignment_id: str,
    reference_id: str | None,
    generated_at: datetime | None,
) -> list[dict[str, Any]]:
    result = []
    now = generated_at or datetime.now(timezone.utc)
    for exemption in exemptions:
        properties = exemption.get("properties", {}) or {}
        if str(properties.get("policyAssignmentId", "")).lower() != assignment_id.lower():
            continue
        expires = _parse_datetime(properties.get("expiresOn"))
        reference_ids = {str(item) for item in properties.get("policyDefinitionReferenceIds", []) or []}
        # Compared without case: an exemption that might name this member is treated as applying to it.
        applies_to_member = not reference_ids or str(reference_id).casefold() in {
            item.casefold() for item in reference_ids
        }
        result.append(
            {
                "id": exemption.get("id"),
                "scope": _parent_scope(str(exemption.get("id", ""))),
                "category": properties.get("exemptionCategory"),
                "expires_on": properties.get("expiresOn"),
                "expired": bool(expires and expires < now),
                "reference_ids": sorted(reference_ids),
                "applies_to_member": applies_to_member,
                "resource_selectors": properties.get("resourceSelectors", []) or [],
                "observed_at_scopes": exemption.get("observedAtScopes", []) or [],
            }
        )
    return result


def _network_decision(
    subscription_id: str,
    subscription_name: str | None,
    kind: str,
    kind_label: str,
    posture: str,
    traces: list[dict[str, Any]],
    resources: list[dict[str, Any]],
    states: list[dict[str, Any]],
    snapshot: dict[str, Any],
) -> dict[str, Any]:
    relevant = [
        trace
        for trace in traces
        if _trace_may_have_semantics(
            {**trace, "semantics": _kind_semantics(trace, kind)}
            if trace.get("semantics") != "unreadable"
            else trace,
            _NETWORK_SEMANTICS,
        )
        and _trace_targets_kind(trace, kind)
    ]
    deny_traces = [
        trace
        for trace in relevant
        if trace["effect"].lower() == "deny"
        and str(trace["enforcement_mode"]).lower() != "donotenforce"
        and (
            posture == "unrestricted-public"
            or _kind_semantics(trace, kind)
            in {
                "public-disable-custom",
                "public-disable-builtin",
                "public-disable-legacy",
            }
        )
    ]
    universal = [trace for trace in deny_traces if _trace_is_universal(trace, subscription_id)]
    targeted = [trace for trace in deny_traces if trace not in universal]
    modify_traces = [
        trace
        for trace in relevant
        if _kind_semantics(trace, kind) == "public-disable-modify"
        and trace["effect"].lower() == "modify"
        and str(trace["enforcement_mode"]).lower() != "donotenforce"
    ]
    nonblocking = [
        trace
        for trace in relevant
        if trace["effect"].lower()
        in {
            "audit",
            "auditifnotexists",
            "modify",
            "deployifnotexists",
            "disabled",
        }
        or str(trace["enforcement_mode"]).lower() == "donotenforce"
    ]
    unresolved_effects = [
        trace
        for trace in relevant
        if trace["effect"].lower() == "unresolved"
        and str(trace["enforcement_mode"]).lower()
        != "donotenforce"
        and _trace_scope_is_universal(
            trace,
            subscription_id,
        )
    ]
    scoped_effects = [
        trace
        for trace in relevant
        if trace["effect"].lower() == "scoped"
        and str(trace["enforcement_mode"]).lower()
        != "donotenforce"
    ]
    configuration_incomplete = _policy_configuration_incomplete(
        snapshot,
        subscription_id,
    )
    trace_incomplete = any(
        (
            trace.get("effect") == "unreadable"
            or trace.get("semantics") == "unreadable"
        )
        and _trace_is_universal(
            trace,
            subscription_id,
        )
        for trace in relevant
    )
    exemptions_incomplete = _policy_exemptions_incomplete(
        snapshot,
        subscription_id,
    )
    states_incomplete = _policy_component_incomplete(
        snapshot,
        subscription_id,
        {"azure policy states"},
    )
    if universal and exemptions_incomplete:
        state = "CONFIGURED_DENY_EXEMPTIONS_UNREADABLE"
        would_deny = None
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = (
            "A readable Deny assignment is configured, but exemption evidence is incomplete. "
            "A hidden applicable exemption could change the effective outcome."
        )
    elif universal and modify_traces:
        state = "DENY_AND_MODIFY_CONFIGURED"
        would_deny = None
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "Deny and an overlapping Modify assignment target public network access. Azure Policy "
            "effect ordering can apply Modify before Deny, so configuration does not prove every "
            "request would be blocked rather than modified."
        )
    elif universal:
        state = "CONFIGURED_UNIVERSAL_DENY"
        would_deny: bool | None = True
        status = "PASS"
        severity = "INFO"
        conclusion = (
            f"Readable assignment configuration supports a universal Deny for new {kind_label} "
            f"resources with {posture.replace('-', ' ')}. This is not a live deployment test."
        )
    elif targeted:
        state = "CONFIGURED_TARGETED_DENY"
        would_deny = None
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "At least one Deny is configured, but exclusions, selectors, scoped exemptions, "
            "or other conditions prevent a universal conclusion."
        )
    elif trace_incomplete:
        state = "UNKNOWN_PARTIAL_EVIDENCE"
        would_deny = None
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = (
            "A relevant assignment was retained, but its definition "
            "or initiative member was unreadable."
        )
    elif unresolved_effects:
        state = "UNKNOWN_EFFECT_OVERRIDE"
        would_deny = None
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = (
            "A relevant assignment has an unresolved effect or "
            "definition-version override and cannot prove Deny or "
            "a known non-blocking outcome."
        )
    elif configuration_incomplete:
        state = "UNKNOWN_PARTIAL_EVIDENCE"
        would_deny = None
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = "Policy evidence is incomplete; absence of a retained Deny is not proof of allowance."
    elif scoped_effects:
        state = "CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT"
        would_deny = None
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "A location- or version-scoped override changes the "
            "effective result for only part of the assignment scope."
        )
    elif nonblocking:
        state = "NON_BLOCKING_CONTROL_ONLY"
        would_deny = None
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "Relevant policy configuration is readable, but the effective behavior is non-blocking "
            "for this create-time scenario."
        )
    else:
        state = "NO_DENY_EVIDENCE"
        would_deny = None
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "No readable assignment proves a create-time Deny for this scenario. This does not "
            "prove that creation is allowed or that no other Azure control exists."
        )
    current = _current_network_posture(resources, kind)
    existing_states = [
        state
        for state in _policy_states_for_traces(states, relevant)
        if _state_matches_kind(state, kind, resources)
    ]
    if universal and current["unrestricted_public"] > 0:
        conclusion += (
            " Existing unrestricted public resources are observed despite Deny configuration; "
            "review assignment timing/scope, exemptions, and PolicyResources state separately."
        )
    title_posture = (
        "unrestricted public access"
        if posture == "unrestricted-public"
        else "any public access, including selected networks"
    )
    return {
        "decision_id": _decision_id(subscription_id, kind, posture),
        "subscription_id": subscription_id,
        "subscription_name": subscription_name,
        "scenario": f"{kind.lower()}-{posture}",
        "title": f"Would policy deny new {kind_label} with {title_posture}?",
        "category": "network",
        "target_kind": kind,
        "target_posture": posture,
        "decision_state": state,
        "would_deny": would_deny,
        "status": status,
        "severity": severity,
        "conclusion": conclusion,
        "current_posture": current,
        "traces": relevant,
        "policy_state_evidence": existing_states,
        "policy_state_complete": not states_incomplete,
        "limits": [
            "Configured Deny is inferred from readable assignment semantics; no deployment was attempted.",
            "PolicyResources describes existing evaluation state, not create-time proof.",
            "Network-restrict policy 037eea7a allows publicNetworkAccess Enabled when defaultAction is Deny.",
            *(
                [
                    "PolicyResources state collection is incomplete; current compliance state remains unverified."
                ]
                if states_incomplete
                else []
            ),
        ],
        "action": (
            "Review each trace, exclusions, selectors, exemptions, and current resource posture. "
            "Use Azure Policy Compliance and Activity Log to verify observed behavior."
        ),
        "verify": (
            "Azure portal > Policy > Assignments/Compliance at the named scope; compare the exact "
            "assignment, initiative member reference, effective effect, parameters, and exemptions."
        ),
        "references": [
            (
                REFERENCES["search_policy"]
                if kind.lower() == "search"
                else REFERENCES["ml_policy"]
                if kind.lower() == "machinelearning"
                else REFERENCES["policy_catalog"]
            ),
            REFERENCES["assignment"],
            REFERENCES["exemption"],
        ],
    }


def _supporting_decisions(
    subscription_id: str,
    subscription_name: str | None,
    traces: list[dict[str, Any]],
    resources: list[dict[str, Any]],
    states: list[dict[str, Any]],
    snapshot: dict[str, Any],
) -> list[dict[str, Any]]:
    decisions = []
    for semantics, title, category in (
        ("local-auth", "Would policy deny AI/Search key authentication?", "authentication"),
        ("managed-identity", "Would policy deny Cognitive Services accounts without managed identity?", "identity"),
        ("private-endpoint", "Is a private-endpoint deployment policy configured?", "private-link"),
        ("private-link-sku", "Does Search policy require a private-link-capable SKU?", "private-link"),
        ("diagnostics", "Is a diagnostics deployment/audit policy configured?", "diagnostics"),
    ):
        relevant = [
            trace
            for trace in traces
            if _trace_may_have_semantics(
                trace,
                {semantics},
            )
        ]
        decisions.append(
            _supporting_decision(
                subscription_id,
                subscription_name,
                semantics,
                title,
                category,
                relevant,
                states,
                snapshot,
            )
        )
    decisions.append(
        _model_decision(
            subscription_id,
            subscription_name,
            "model-eligibility",
            "Would policy restrict preview or non-direct Foundry models?",
            [
                trace
                for trace in traces
                if _trace_may_have_semantics(
                    trace,
                    {"model-eligibility"},
                )
            ],
            states,
            snapshot,
        )
    )
    decisions.append(
        _model_decision(
            subscription_id,
            subscription_name,
            "approved-models",
            "Would policy restrict Foundry deployments to approved models or publishers?",
            [
                trace
                for trace in traces
                if _trace_may_have_semantics(
                    trace,
                    {"approved-models"},
                )
            ],
            states,
            snapshot,
        )
    )
    custom_supporting = [
        trace
        for trace in traces
        if trace["semantics"] == "supporting-custom"
        and _definition_targets_other_ai(trace)
    ]
    if custom_supporting:
        decisions.append(
            {
                "decision_id": _decision_id(subscription_id, "supporting", "other-ai"),
                "subscription_id": subscription_id,
                "subscription_name": subscription_name,
                "scenario": "other-ai-supporting-guardrails",
                "title": "Other readable Search, ML, region, or SKU guardrails",
                "category": "supporting",
                "decision_state": "SUPPORTING_EVIDENCE",
                "would_deny": None,
                "status": "REVIEW",
                "severity": "LOW",
                "conclusion": (
                    "Additional AI-related assignments are visible, but AIxSec does not infer a "
                    "customer allowlist or universal requirement from optional controls."
                ),
                "current_posture": {},
                "traces": custom_supporting,
                "policy_state_evidence": _policy_states_for_traces(states, custom_supporting),
                "limits": ["Custom rule semantics are not used as primary Deny proof."],
                "action": "Review the exact rule, baseline, and affected scopes.",
                "verify": "Azure portal > Policy > Definitions and Assignments.",
                "references": [REFERENCES["policy_catalog"]],
            }
        )
    return decisions


def _supporting_decision(
    subscription_id: str,
    subscription_name: str | None,
    semantics: str,
    title: str,
    category: str,
    traces: list[dict[str, Any]],
    states: list[dict[str, Any]],
    snapshot: dict[str, Any],
) -> dict[str, Any]:
    active = [
        trace
        for trace in traces
        if str(trace["enforcement_mode"]).lower() != "donotenforce"
        and trace["effect"].lower() != "disabled"
    ]
    inactive = [trace for trace in traces if trace not in active]
    unreadable = [
        trace
        for trace in traces
        if trace.get("effect") == "unreadable"
        or trace.get("semantics") == "unreadable"
    ]
    unreadable_universal = [
        trace
        for trace in unreadable
        if _trace_is_universal(
            trace,
            subscription_id,
        )
    ]
    effective = [
        trace for trace in active if _trace_is_universal(trace, subscription_id)
    ]
    targeted = [trace for trace in active if trace not in effective]
    denies = [trace for trace in effective if trace["effect"].lower() == "deny"]
    nonblocking = [
        trace
        for trace in effective
        if trace["effect"].lower()
        in {"audit", "auditifnotexists", "modify", "deployifnotexists"}
    ]
    unresolved_effects = [
        trace
        for trace in active
        if trace["effect"].lower() == "unresolved"
        and _trace_scope_is_universal(
            trace,
            subscription_id,
        )
    ]
    scoped_effects = [
        trace
        for trace in active
        if trace["effect"].lower() == "scoped"
    ]
    exemptions_incomplete = _policy_exemptions_incomplete(
        snapshot,
        subscription_id,
    )
    states_incomplete = _policy_component_incomplete(
        snapshot,
        subscription_id,
        {"azure policy states"},
    )
    if denies and exemptions_incomplete:
        state = "CONFIGURED_DENY_EXEMPTIONS_UNREADABLE"
        status = "UNKNOWN"
        severity = "MEDIUM"
        conclusion = (
            "A readable Deny assignment is configured, but exemption evidence is incomplete."
        )
    elif denies:
        state = "CONFIGURED_DENY"
        status = "PASS"
        severity = "INFO"
        conclusion = "Readable effective Deny assignment is configured."
    elif unresolved_effects:
        state = "UNKNOWN_EFFECT_OVERRIDE"
        status = "UNKNOWN"
        severity = "MEDIUM"
        conclusion = (
            "A relevant supporting assignment has an unresolved "
            "effect or definition-version override."
        )
    elif scoped_effects:
        state = "CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "A location- or version-scoped override changes the "
            "supporting effect for only part of the assignment scope."
        )
    elif nonblocking:
        state = "CONFIGURED_NON_BLOCKING"
        status = "REVIEW"
        severity = "LOW"
        conclusion = (
            "A supporting Audit/Modify/DeployIfNotExists control is configured; it is not "
            "create-time Deny evidence."
        )
    elif targeted:
        state = "CONFIGURED_TARGETED_OR_CONDITIONAL"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "A supporting assignment is configured, but scope, selectors, exclusions, exemptions, "
            "or unsupported conditions prevent a subscription-wide conclusion."
        )
    elif inactive:
        state = "CONFIGURED_NOT_ENFORCED"
        status = "REVIEW"
        severity = "LOW"
        conclusion = (
            "Relevant assignment configuration is visible, but it is Disabled or uses "
            "DoNotEnforce and therefore is not enforcement evidence."
        )
    elif unreadable_universal:
        state = "UNKNOWN_PARTIAL_EVIDENCE"
        status = "UNKNOWN"
        severity = "MEDIUM"
        conclusion = (
            "A relevant assignment was retained, but its definition "
            "or initiative member was unreadable."
        )
    elif unreadable:
        state = "CONFIGURED_TARGETED_OR_CONDITIONAL"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "An unreadable assignment exists only at a narrower scope "
            "and cannot establish a subscription-wide supporting control."
        )
    elif _policy_configuration_incomplete(snapshot, subscription_id):
        state = "UNKNOWN_PARTIAL_EVIDENCE"
        status = "UNKNOWN"
        severity = "MEDIUM"
        conclusion = "Policy evidence is incomplete."
    else:
        state = "NO_EVIDENCE_OPTIONAL_CONTROL"
        status = "REVIEW"
        severity = "LOW"
        conclusion = (
            "No readable assignment was found. AIxSec does not treat this optional supporting "
            "control as universal noncompliance."
        )
    return {
        "decision_id": _decision_id(subscription_id, semantics, "supporting"),
        "subscription_id": subscription_id,
        "subscription_name": subscription_name,
        "scenario": semantics,
        "title": title,
        "category": category,
        "decision_state": state,
        "would_deny": (
            True if denies and not exemptions_incomplete else None
        ),
        "status": status,
        "severity": severity,
        "conclusion": conclusion,
        "current_posture": {},
        "traces": traces,
        "policy_state_evidence": _policy_states_for_traces(states, traces),
        "policy_state_complete": not states_incomplete,
        "limits": [
            "Supporting controls are separate from public-access Deny scenarios.",
            *(
                [
                    "PolicyResources state collection is incomplete; current compliance state remains unverified."
                ]
                if states_incomplete
                else []
            ),
        ],
        "action": "Review organization requirements and exact assignment semantics.",
        "verify": "Azure portal > Policy > Assignments/Compliance at the named scope.",
        "references": [REFERENCES["policy_catalog"]],
    }


def model_restriction(trace: dict[str, Any], semantics: str) -> tuple[str, str | None]:
    """Whether a model policy's parameters restrict anything: restrictive, nonrestrictive or uncertain.

    A model-eligibility Deny with onlyAllowDirectFromAzure and denyPreviewModels both false allows every model.
    """
    parameters = trace.get("parameters") or {}
    if semantics == "model-eligibility":
        direct_only = _policy_bool(parameters.get("onlyAllowDirectFromAzure"))
        deny_preview = _policy_bool(parameters.get("denyPreviewModels"))
        if direct_only is None or deny_preview is None:
            return "uncertain", "onlyAllowDirectFromAzure or denyPreviewModels couldn't be resolved."
        if direct_only or deny_preview:
            return "restrictive", ", ".join(
                text
                for flag, text in (
                    (direct_only, "only models sold directly by Azure"),
                    (deny_preview, "no preview models"),
                )
                if flag
            ).capitalize() + "."
        return "nonrestrictive", "onlyAllowDirectFromAzure and denyPreviewModels are both false, so every model is allowed."
    publishers = parameters.get("allowedPublishers")
    assets = parameters.get("allowedAssetIds")
    if not isinstance(publishers, list) or not isinstance(assets, list):
        return "uncertain", "allowedPublishers or allowedAssetIds couldn't be resolved."
    return "restrictive", (
        "Deny all models because both allowlists are empty."
        if not publishers and not assets
        else f"{len(publishers)} publisher(s), {len(assets)} asset prefix(es)."
    )


def _model_decision(
    subscription_id: str,
    subscription_name: str | None,
    semantics: str,
    title: str,
    traces: list[dict[str, Any]],
    states: list[dict[str, Any]],
    snapshot: dict[str, Any],
) -> dict[str, Any]:
    active_denies = [
        trace
        for trace in traces
        if trace["effect"].lower() == "deny"
        and str(trace["enforcement_mode"]).lower() != "donotenforce"
    ]
    inactive = [
        trace
        for trace in traces
        if str(trace["enforcement_mode"]).lower() == "donotenforce"
        or trace["effect"].lower() == "disabled"
    ]
    unreadable = [
        trace
        for trace in traces
        if trace.get("effect") == "unreadable"
        or trace.get("semantics") == "unreadable"
    ]
    unreadable_universal = [
        trace
        for trace in unreadable
        if _trace_is_universal(
            trace,
            subscription_id,
        )
    ]
    unresolved_effects = [
        trace
        for trace in traces
        if trace["effect"].lower() == "unresolved"
        and str(trace["enforcement_mode"]).lower()
        != "donotenforce"
        and _trace_scope_is_universal(
            trace,
            subscription_id,
        )
    ]
    scoped_effects = [
        trace
        for trace in traces
        if trace["effect"].lower() == "scoped"
        and str(trace["enforcement_mode"]).lower()
        != "donotenforce"
    ]
    effective = [
        trace
        for trace in active_denies
        if _trace_is_universal(trace, subscription_id)
    ]
    targeted_denies = [trace for trace in active_denies if trace not in effective]
    restrictive = []
    nonrestrictive = []
    uncertain = []
    for trace in effective:
        restriction, summary = model_restriction(trace, semantics)
        if restriction == "restrictive":
            restrictive.append(trace)
            if summary and semantics != "model-eligibility":
                trace["restriction_summary"] = summary
        elif restriction == "nonrestrictive":
            nonrestrictive.append(trace)
        else:
            uncertain.append(trace)
    exemptions_incomplete = _policy_exemptions_incomplete(
        snapshot,
        subscription_id,
    )
    states_incomplete = _policy_component_incomplete(
        snapshot,
        subscription_id,
        {"azure policy states"},
    )
    if restrictive and exemptions_incomplete:
        state = "CONFIGURED_DENY_EXEMPTIONS_UNREADABLE"
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = (
            "A readable restrictive Deny is configured, but exemption evidence is incomplete."
        )
    elif restrictive:
        state = (
            "CONFIGURED_DENY_ALL_MODELS"
            if semantics == "approved-models"
            and all(
                not trace["parameters"].get("allowedPublishers")
                and not trace["parameters"].get("allowedAssetIds")
                for trace in restrictive
            )
            else "CONFIGURED_RESTRICTIVE_DENY"
        )
        status = "PASS" if state != "CONFIGURED_DENY_ALL_MODELS" else "REVIEW"
        severity = "INFO" if status == "PASS" else "HIGH"
        conclusion = (
            "Readable Deny assignment has meaningful restrictive parameters."
            if status == "PASS"
            else "Readable Deny assignment has empty allowlists and would deny every model deployment."
        )
    elif unresolved_effects:
        state = "UNKNOWN_EFFECT_OVERRIDE"
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = (
            "A model-governance assignment has an unresolved effect "
            "or definition-version override."
        )
    elif scoped_effects:
        state = "CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "A location- or version-scoped override changes model "
            "governance for only part of the assignment scope."
        )
    elif nonrestrictive:
        state = "DENY_EFFECT_WITH_NO_RESTRICTION"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "Effect is Deny, but both eligibility booleans are false, so the policy imposes no "
            "model eligibility restriction."
        )
    elif targeted_denies or uncertain:
        state = "CONFIGURED_TARGETED_OR_CONDITIONAL_DENY"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "A Deny assignment is visible, but scope, selectors, exclusions, exemptions, "
            "or unresolved parameters prevent a subscription-wide model restriction conclusion."
        )
    elif inactive:
        state = "CONFIGURED_NOT_ENFORCED"
        status = "REVIEW"
        severity = "LOW"
        conclusion = (
            "Model-governance assignment configuration is visible, but it is Disabled or "
            "uses DoNotEnforce."
        )
    elif unreadable_universal:
        state = "UNKNOWN_PARTIAL_EVIDENCE"
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = (
            "A relevant assignment was retained, but its definition "
            "or initiative member was unreadable."
        )
    elif unreadable:
        state = "CONFIGURED_TARGETED_OR_CONDITIONAL_DENY"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "An unreadable assignment exists only at a narrower scope "
            "and cannot establish a subscription-wide model restriction."
        )
    elif _policy_configuration_incomplete(snapshot, subscription_id):
        state = "UNKNOWN_PARTIAL_EVIDENCE"
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = "Policy evidence is incomplete."
    else:
        state = "NO_RESTRICTIVE_DENY_EVIDENCE"
        status = "REVIEW"
        severity = "LOW"
        conclusion = (
            "No readable restrictive Deny is proven. AIxSec does not assume a customer model allowlist."
        )
    return {
        "decision_id": _decision_id(subscription_id, semantics, "model"),
        "subscription_id": subscription_id,
        "subscription_name": subscription_name,
        "scenario": semantics,
        "title": title,
        "category": "model-governance",
        "decision_state": state,
        "would_deny": (
            True if restrictive and not exemptions_incomplete else None
        ),
        "status": status,
        "severity": severity,
        "conclusion": conclusion,
        "current_posture": {},
        "traces": traces,
        "policy_state_evidence": _policy_states_for_traces(states, traces),
        "policy_state_complete": not states_incomplete,
        "limits": [
            "No model deployment was attempted and no customer allowlist is invented.",
            *(
                [
                    "PolicyResources state collection is incomplete; current compliance state remains unverified."
                ]
                if states_incomplete
                else []
            ),
        ],
        "action": "Review exact publishers, asset prefixes, and eligibility toggles.",
        "verify": "Azure portal > Policy > Assignment parameters and Foundry model catalog IDs.",
        "references": [REFERENCES["model_policy"]],
    }


def _trace_targets_kind(trace: dict[str, Any], kind: str) -> bool:
    lowered_kind = kind.lower()
    expected_type = _KIND_TYPES.get(lowered_kind)
    rule_types = _readable_rule_types(trace)
    # A readable rule names the services it selects; a built-in can cover several (accounts and Search).
    if rule_types:
        if not expected_type or not any(
            _type_selects(item, expected_type) for item in rule_types
        ):
            return False
        return _trace_kind_filter(trace, kind)
    catalog_types = _catalog_types(trace)
    if catalog_types is not None:
        if not expected_type or expected_type not in catalog_types:
            return False
        return _trace_kind_filter(trace, kind)
    target_types = {
        str(item).lower()
        for item in trace.get("target_resource_types", []) or []
        if "/" in str(item)
    }
    if target_types and expected_type not in target_types:
        return False
    return _trace_kind_filter(trace, kind)


_SERVICE_TYPES = {
    "ai-services": "microsoft.cognitiveservices/accounts",
    "search": "microsoft.search/searchservices",
    "ml": "microsoft.machinelearningservices/workspaces",
}


def _catalog_types(trace: dict[str, Any]) -> set[str] | None:
    """The exact resource types a catalog built-in selects at the version read, when its rule isn't readable.

    A service the catalog lists for only some versions counts only at those versions; None when the definition
    isn't in the catalog.
    """
    check = POLICY_CHECK_BY_ID.get(str(trace.get("definition_id") or "").lower().rstrip("/"))
    if check is None:
        return None
    if check.get("types"):
        return {str(item).lower() for item in check["types"]}
    version = str(trace.get("definition_version") or "")
    result = set()
    for service in check["services"]:
        versions = (check.get("service_versions") or {}).get(service)
        if versions and version not in versions:
            continue
        result.add(_SERVICE_TYPES[service])
    return result


def _trace_kind_filter(trace: dict[str, Any], kind: str) -> bool:
    target_kinds = {
        str(item).lower() for item in trace.get("target_kinds", []) or []
    }
    if target_kinds:
        return kind.lower() in target_kinds
    parameters = trace.get("parameters", {})
    target_kinds = parameters.get("kinds") or parameters.get("allowedKinds")
    if isinstance(target_kinds, list):
        return kind.lower() in {str(item).lower() for item in target_kinds}
    return True


def _trace_may_have_semantics(
    trace: dict[str, Any],
    expected: set[str],
) -> bool:
    semantics = str(trace.get("semantics") or "")
    if semantics != "unreadable":
        return semantics in expected
    definition_id = str(
        trace.get("definition_id") or ""
    ).lower()
    definition_guid = (
        definition_id.rstrip("/").rsplit("/", 1)[-1]
    )
    catalog_entry = BUILTIN_CATALOG.get(definition_guid)
    if catalog_entry is None:
        return True
    return catalog_entry[0] in expected


def _trace_is_universal(trace: dict[str, Any], subscription_id: str) -> bool:
    if not _trace_scope_is_universal(
        trace,
        subscription_id,
    ):
        return False
    if trace.get("semantics") == "unsupported":
        return False
    if trace.get("definition_version_consistent") is False:
        return False
    unresolved_parameters = set(
        trace.get("parameters", {}).get(
            "__unresolved_parameters",
            [],
        )
        or []
    )
    if trace.get(
        "effect_parameter_overridden_globally"
    ):
        unresolved_parameters.discard(
            trace.get("effect_parameter_name")
        )
    if unresolved_parameters:
        return False
    return True


def _trace_scope_is_universal(
    trace: dict[str, Any],
    subscription_id: str,
) -> bool:
    # Only Default enforces everywhere it reaches; DoNotEnforce doesn't apply the effect, and Enroll applies it
    # only to enrolled resources, which AIxSec doesn't read.
    if str(trace.get("enforcement_mode") or "Default").lower() != "default":
        return False
    if trace.get("resource_selectors"):
        return False
    if any(
        _not_scope_intersects_subscription(str(scope), subscription_id)
        for scope in trace.get("not_scopes", []) or []
    ):
        return False
    assignment_scope = str(trace.get("assignment_scope", "")).lower().rstrip("/")
    subscription_scope = f"/subscriptions/{subscription_id}".lower()
    if (
        assignment_scope != subscription_scope
        and "/providers/microsoft.management/managementgroups/" not in assignment_scope
    ):
        return False
    active_exemptions = [
        exemption
        for exemption in trace.get("exemptions", [])
        if exemption.get("applies_to_member") and not exemption.get("expired")
    ]
    if any(
        _exemption_intersects_subscription(exemption, subscription_id)
        for exemption in active_exemptions
    ):
        return False
    return True


def _not_scope_intersects_subscription(
    scope: str,
    subscription_id: str,
) -> bool:
    normalized = scope.lower().rstrip("/")
    subscription_scope = f"/subscriptions/{subscription_id}".lower()
    return (
        not normalized
        or "/providers/microsoft.management/managementgroups/" in normalized
        or normalized == subscription_scope
        or normalized.startswith(subscription_scope + "/")
    )


def _exemption_intersects_subscription(
    exemption: dict[str, Any],
    subscription_id: str,
) -> bool:
    normalized = str(exemption.get("scope", "")).lower().rstrip("/")
    subscription_scope = f"/subscriptions/{subscription_id}".lower()
    if not normalized:
        return True
    if normalized == subscription_scope or normalized.startswith(
        subscription_scope + "/"
    ):
        return True
    if "/providers/microsoft.management/managementgroups/" not in normalized:
        return False
    observed_scopes = {
        str(scope).lower().rstrip("/")
        for scope in exemption.get("observed_at_scopes", []) or []
    }
    observed_subscription_scopes = {
        scope for scope in observed_scopes if "/subscriptions/" in scope
    }
    if not observed_subscription_scopes:
        return True
    return (
        subscription_scope in observed_subscription_scopes
        or any(
            scope.startswith(subscription_scope + "/")
            for scope in observed_subscription_scopes
        )
    )


def _current_network_posture(
    resources: list[dict[str, Any]],
    kind: str,
) -> dict[str, Any]:
    if kind.lower() == "search":
        relevant = [
            resource
            for resource in resources
            if str(resource.get("type", "")).lower()
            == "microsoft.search/searchservices"
        ]
    elif kind.lower() == "machinelearning":
        relevant = [
            resource
            for resource in resources
            if str(resource.get("type", "")).lower()
            == "microsoft.machinelearningservices/workspaces"
        ]
    else:
        relevant = [
            resource
            for resource in resources
            if str(resource.get("type", "")).lower()
            == "microsoft.cognitiveservices/accounts"
            and str(resource.get("kind", "")).lower() == kind.lower()
        ]
    result = {
        "resource_count": len(relevant),
        "unrestricted_public": 0,
        "selected_networks": 0,
        "public_enabled_firewall_unresolved": 0,
        "public_disabled": 0,
        "contradictory": 0,
        "malformed": 0,
        "unresolved": 0,
        "resources": [],
    }
    for resource in relevant:
        network = resource_network_posture(resource)
        posture = str(network["posture"])
        result[posture.replace("-", "_")] += 1
        result["resources"].append(
            {
                "id": resource.get("id"),
                "name": resource.get("name"),
                **network,
            }
        )
    return result


def _policy_states_for_traces(
    states: list[dict[str, Any]],
    traces: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    result = []
    for state in states:
        for trace in traces:
            if (
                str(state.get("policyAssignmentId", "")).lower()
                != str(trace.get("assignment_id", "")).lower()
            ):
                continue
            state_definition = str(state.get("policyDefinitionId", "")).lower()
            trace_definition = str(trace.get("definition_id", "")).lower()
            if not state_definition or state_definition != trace_definition:
                continue
            trace_reference = trace.get("policy_definition_reference_id")
            state_reference = state.get("policyDefinitionReferenceId")
            # Policy Insights returns reference IDs lowercased, so a lowercase record can come from any member whose
            # reference has the same letters. It's attributed to this member only when no other member of the same
            # assignment, initiative and definition shares those letters, or when the record kept its own casing.
            state_text, trace_text = str(state_reference or ""), str(trace_reference or "")
            if state_text.casefold() != trace_text.casefold():
                continue
            if trace.get("reference_id_casefold_unique") is False and (
                state_text != trace_text or state_text == state_text.lower()
            ):
                continue
            state_set = str(state.get("policySetDefinitionId") or "").casefold()
            trace_set = str(trace.get("initiative_id") or "").casefold()
            if state_set and state_set != trace_set:
                continue
            if not _state_relevant_to_trace(state, trace):
                continue
            result.append(state)
            break
    return result


def _state_matches_kind(
    state: dict[str, Any],
    kind: str,
    resources: list[dict[str, Any]],
) -> bool:
    """Whether a compliance record is about a resource of this scenario's kind, from same-scan inventory.

    A rule that covers accounts and Search returns records for both; each scenario keeps only its own. An account
    whose kind isn't in the inventory isn't attributed to AIServices or OpenAI.
    """
    resource_id = str(state.get("resourceId") or "").strip().rstrip("/").lower()
    expected = _KIND_TYPES.get(kind.lower())
    if not resource_id or not expected or _resource_id_type(resource_id) != expected:
        return False
    if kind.lower() not in {"aiservices", "openai"}:
        return True
    observed = {
        str(item.get("kind") or "").lower()
        for item in resources
        if str(item.get("id") or "").strip().rstrip("/").lower() == resource_id
    }
    return observed == {kind.lower()}


def _state_relevant_to_trace(
    state: dict[str, Any],
    trace: dict[str, Any],
) -> bool:
    resource_id = str(state.get("resourceId", "")).lower()
    if not resource_id:
        return False
    state_subscription = str(state.get("subscriptionId") or "").lower()
    resource_subscription = str(_subscription_id(resource_id) or "").lower()
    if state_subscription and resource_subscription and state_subscription != resource_subscription:
        return False
    rule_types = _readable_rule_types(trace)
    if rule_types:
        return any(_resource_id_has_type(resource_id, item) for item in rule_types)
    catalog_types = _catalog_types(trace)
    if catalog_types is not None:
        return any(_resource_id_has_type(resource_id, item) for item in catalog_types)
    target_types = {
        str(item).lower()
        for item in trace.get("target_resource_types", []) or []
        if "/" in str(item)
    }
    if target_types:
        return any(
            _resource_id_has_type(resource_id, resource_type)
            for resource_type in target_types
        )
    return "/providers/microsoft.cognitiveservices/" in resource_id


def _policy_configuration_incomplete(
    snapshot: dict[str, Any],
    subscription_id: str,
) -> bool:
    return _policy_component_incomplete(
        snapshot,
        subscription_id,
        {
            "azure policy assignments",
        },
    )


def _policy_component_incomplete(
    snapshot: dict[str, Any],
    subscription_id: str,
    components: set[str],
) -> bool:
    return any(
        str(gap.get("component", "")).lower() in components
        and _policy_gap_applies_to_subscription(
            snapshot,
            str(gap.get("scope", "")),
            subscription_id,
        )
        for gap in snapshot.get("coverage_gaps", []) or []
    )


def _policy_exemptions_incomplete(
    snapshot: dict[str, Any],
    subscription_id: str,
) -> bool:
    subscription_scope = (
        f"/subscriptions/{subscription_id}".lower()
    )
    # Exemptions count as read only where a read at the subscription completed; with no such read, nothing shows
    # whether an exemption removes an assignment's effect there.
    subscription_sources = [
        source
        for source in snapshot.get("sources", []) or []
        if str(source.get("component") or "").lower()
        == "azure policy exemptions"
        and str(source.get("scope") or "")
        .strip()
        .rstrip("/")
        .lower()
        == subscription_scope
        and source.get("complete") is True
    ]
    complete_subscription_source = any(
        "filter=atscope" not in str(
            source.get("url") or ""
        ).lower()
        for source in subscription_sources
    )
    if complete_subscription_source:
        return False
    if not subscription_sources:
        return True
    return _policy_component_incomplete(
        snapshot,
        subscription_id,
        {"azure policy exemptions"},
    )


def _policy_gap_applies_to_subscription(
    snapshot: dict[str, Any],
    gap_scope: str,
    subscription_id: str,
) -> bool:
    normalized = gap_scope.strip().rstrip("/").lower()
    if not normalized:
        return True
    bare_scopes = {
        item.strip().strip("/").lower()
        for item in normalized.split(",")
        if item.strip()
    }
    if subscription_id.lower() in bare_scopes:
        return True
    subscription_scope = f"/subscriptions/{subscription_id}".lower()
    if normalized == subscription_scope:
        return True
    if normalized.startswith(subscription_scope + "/"):
        return False
    if (
        "/providers/microsoft.management/managementgroups/"
        not in normalized
    ):
        return False
    ancestor_ids: set[str] = set()
    for subscription in snapshot.get("subscriptions", []) or []:
        if str(
            subscription.get("subscriptionId") or ""
        ).lower() != subscription_id.lower():
            continue
        for item in (
            subscription.get("managementGroupAncestorsChain") or []
        ):
            if not isinstance(item, dict):
                continue
            value = str(
                item.get("id") or item.get("name") or ""
            ).strip()
            if not value:
                continue
            ancestor_ids.add(
                value.rstrip("/").lower()
                if value.startswith("/")
                else (
                    "/providers/microsoft.management/"
                    f"managementgroups/{value}"
                ).lower()
            )
    return normalized in ancestor_ids


def _definition_targets_other_ai(trace: dict[str, Any]) -> bool:
    target_types = {
        str(item).lower()
        for item in trace.get("target_resource_types", []) or []
    }
    ai_types = {
        "microsoft.cognitiveservices/accounts",
        "microsoft.search/searchservices",
        "microsoft.machinelearningservices/workspaces",
    }
    if not target_types.intersection(ai_types):
        return False
    fields = {
        str(item).lower() for item in trace.get("condition_fields", []) or []
    }
    return any(
        field == "location"
        or field == "sku.name"
        or field.endswith("/locations")
        or field.endswith("/skus")
        for field in fields
    )


def _parameter_expression(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"\[parameters\('([^']+)'\)\]", value, flags=re.IGNORECASE)
    return match.group(1) if match else None


def _member_parameter_source(member: dict[str, Any], parameter_name: Any) -> str | None:
    """The initiative parameter that feeds a member's parameter, which is what an assignment sets. None when the
    member fixes the value itself or doesn't pass it on."""
    if not parameter_name:
        return None
    value = (member.get("parameters", {}) or {}).get(parameter_name)
    return _parameter_expression(value.get("value") if isinstance(value, dict) else value)


def _policy_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return None


def _subscription_id(scope: str) -> str | None:
    match = re.search(
        r"/subscriptions/([^/?]+)",
        scope,
        flags=re.IGNORECASE,
    )
    return match.group(1) if match else None


def _parent_scope(resource_id: str) -> str:
    lowered = resource_id.lower()
    marker = "/providers/microsoft.authorization/"
    index = lowered.find(marker)
    return resource_id[:index] if index >= 0 else resource_id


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


def _decision_id(*parts: str) -> str:
    return "policy-" + hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]


def policy_rule_profile(definition: dict[str, Any] | None) -> dict[str, Any]:
    """What a readable definition selects and governs, read from its rule rather than its name."""
    properties = (definition or {}).get("properties", {}) or {}
    rule = properties.get("policyRule", {}) or {}
    fields: set[str] = set()
    related: set[str] = set()

    def walk(item: Any) -> None:
        if isinstance(item, list):
            for child in item:
                walk(child)
        elif isinstance(item, dict):
            field = _rule_node(item).get("field")
            if isinstance(field, str):
                fields.add(field.lower())
            for key, child in item.items():
                if str(key).lower() == "type" and isinstance(child, str) and "/" in child:
                    related.add(child.lower())
                walk(child)

    walk(_key(rule, "if"))
    walk(_key(_key(rule, "then"), "details"))
    types = _rule_type_values(_key(rule, "if"))
    category = str((properties.get("metadata") or {}).get("category") or "")
    ai_types = [
        item
        for item in types
        if item.split("/", 1)[0].removesuffix(".data") in AI_PROVIDER_NAMESPACES
    ]
    ai_fields = sorted(
        item
        for item in fields
        if item.split("/", 1)[0].removesuffix(".data") in AI_PROVIDER_NAMESPACES
    )
    joined = " ".join(sorted(fields))
    if "microsoft.insights/diagnosticsettings" in related:
        guardrail = "diagnostics"
    elif any(token in joined for token in ("disablelocalauth", "localauth", "authoptions", "apikeyonly")):
        guardrail = "local-auth"
    elif any(token in joined for token in ("publicnetworkaccess", "networkacls", "iprules", "networkruleset", "virtualnetworkrules", "subnet")):
        guardrail = "network"
    elif any(token in joined for token in ("encryption", "keyvaultproperties", "customermanagedkey", "cmk")):
        guardrail = "cmk"
    elif "privateendpointconnections" in joined or "microsoft.network/privateendpoints" in related:
        guardrail = "private-link"
    elif "identity.type" in joined:
        guardrail = "managed-identity"
    elif any(token in joined for token in ("model.name", "model.format", "model.publisher", "model.version")):
        # Model restrictions are read from the model fields a rule tests, not from the deployment type it selects.
        guardrail = "model"
    elif any(token in joined for token in ("sku.name", "sku.capacity", "sku.tier", "capacity")):
        guardrail = "capacity"
    else:
        guardrail = "other"
    allowed, default, fixed = _rule_effects(properties)
    return {
        "resource_types": types,
        "ai_resource_types": ai_types,
        "ai_fields": ai_fields,
        "related_types": sorted(related),
        "category": category,
        "guardrail": guardrail,
        "ai": bool(ai_types or ai_fields),
        "effect_allowed": allowed,
        "effect_default": default,
        "effect_fixed": fixed,
    }


def _key(mapping: Any, name: str) -> Any:
    """A JSON property read without case, as Azure Resource Manager reads it."""
    if not isinstance(mapping, dict):
        return None
    if name in mapping:
        return mapping[name]
    return next((value for key, value in mapping.items() if isinstance(key, str) and key.lower() == name.lower()), None)


def _rule_effects(properties: dict[str, Any]) -> tuple[list[str], Any, str | None]:
    """The effects a definition can apply, from its rule's then.effect: a literal, or the parameter it names."""
    raw = _key(_key(properties.get("policyRule"), "then"), "effect")
    parameters = properties.get("parameters") or {}
    if isinstance(raw, str) and raw.strip() and not raw.strip().startswith("["):
        return [raw.strip()], raw.strip(), raw.strip()
    match = re.fullmatch(r"\[\s*parameters\('([^']+)'\)\s*\]", raw.strip(), re.IGNORECASE) if isinstance(raw, str) else None
    parameter = _key(parameters, match.group(1)) if match else (_key(parameters, "effect") if raw is None else None)
    parameter = parameter if isinstance(parameter, dict) else {}
    return list(parameter.get("allowedValues") or []), parameter.get("defaultValue"), None


def _definition_summary(definition: dict[str, Any], definition_id: str) -> dict[str, Any]:
    properties = definition.get("properties", {}) or {}
    profile = policy_rule_profile(definition)
    return {
        "id": definition_id,
        "display_name": properties.get("displayName"),
        "version": properties.get("version")
        or (properties.get("metadata") or {}).get("version"),
        "policy_type": properties.get("policyType"),
        "mode": properties.get("mode"),
        "category": profile["category"],
        "resource_types": profile["resource_types"],
        "ai_resource_types": profile["ai_resource_types"],
        "guardrail": profile["guardrail"],
        "effect_allowed": profile["effect_allowed"],
        "effect_fixed": profile["effect_fixed"],
        "effect_default": profile["effect_default"],
        "rule_if": (properties.get("policyRule") or {}).get("if"),
    }


def _text(value: Any) -> str:
    return str(value or "").lower()


def _existence_terms(condition: Any) -> list[dict[str, Any]] | None:
    """The conditions an existenceCondition requires together; None when it isn't a plain condition or allOf."""
    if condition is None:
        return []
    node = _rule_node(condition)
    if not isinstance(node, dict) or _AMBIGUOUS in node:
        return None
    if "allOf" in node and len(node) == 1:
        children = node["allOf"]
        if not isinstance(children, list):
            return None
        terms = [_rule_node(child) for child in children]
        return terms if all(isinstance(term, dict) and _AMBIGUOUS not in term for term in terms) else None
    return [node]


def _field_equals(term: dict[str, Any], fields: tuple[str, ...], value: str) -> bool:
    """A condition that is exactly field equals a literal (compared without case), for one of the fields named."""
    field = str(term.get("field") or "").lower()
    if set(term) != {"field", "equals"} or field not in fields:
        return False
    return isinstance(term["equals"], str) and _text(term["equals"]) == _text(value)


def _extension_names(terms: list[dict[str, Any]]) -> list[str]:
    names: list[str] = []

    def walk(item: Any) -> None:
        if isinstance(item, list):
            for child in item:
                walk(child)
        elif isinstance(item, dict):
            node = _rule_node(item)
            field = str(node.get("field") or "").lower() if isinstance(node, dict) else ""
            if field.endswith("extensions[*].name") and isinstance(node.get("equals"), str):
                names.append(node["equals"])
            for child in (node.values() if isinstance(node, dict) else []):
                walk(child)

    walk(terms)
    return list(dict.fromkeys(names))


def _requires_type(node: Any, resource_type: str) -> bool:
    """A type test in one optional branch doesn't constrain the whole rule."""
    node = _rule_node(node)
    if not isinstance(node, dict) or _AMBIGUOUS in node:
        return False
    for op, combine in (("allOf", any), ("anyOf", all)):
        children = node.get(op)
        if isinstance(children, list) and children:
            return combine(_requires_type(child, resource_type) for child in children)
    return _field_equals(node, ("type",), resource_type) or (
        set(node) == {"field", "in"} and _text(node["field"]) == "type"
        and isinstance(node["in"], list) and [_text(item) for item in node["in"]] == [resource_type]
    )


def _deploys_target(details: dict[str, Any], parameters: dict[str, Any], plan: str | None = None) -> bool:
    """Prove the deployment binds the checked target. ARM parameters aren't policy parameters.

    Only deployment.properties.parameters values run in the policy context. A nested deployment starts
    a new scope and binding context, so its resources cannot serve as evidence here.
    """
    scope = _text(_key(details, "deploymentScope") or "resourceGroup")
    if scope != ("subscription" if plan else "resourcegroup") or _key(details, "resourceGroupName") is not None:
        return False
    if plan and not _key(_key(details, "deployment"), "location"):
        return False
    deployment = _key(_key(details, "deployment"), "properties")
    resources = _key(_key(deployment, "template"), "resources")
    bindings = _key(deployment, "parameters") or {}
    if not isinstance(resources, list) or not isinstance(bindings, dict):
        return False
    workspace_id, workspace_name = object(), object()
    values = {}
    for key, binding in bindings.items():
        raw = _key(binding, "value")
        field = re.fullmatch(r"""\[\s*field\(\s*(['"])(id|name)\1\s*\)\s*\]""", str(raw), re.I)
        if field:
            values[key] = workspace_id if field[2].lower() == "id" else workspace_name
        else:
            values[key] = _rule_value(raw, parameters)[1]

    def resolve(raw: Any) -> Any:
        return _rule_value(raw, values)[1]

    def same_workspace(raw: Any, *, relative_scope: bool = False) -> bool:
        if resolve(raw) is workspace_id:
            return True
        # A relative scope is valid for an extension resource, not for a solution's workspaceResourceId.
        start = r"resourceId\(\s*'Microsoft\.OperationalInsights/workspaces'"
        if relative_scope:
            start = rf"(?:{start}|concat\(\s*'Microsoft\.OperationalInsights/workspaces/')"
        match = re.fullmatch(
            rf"\[\s*{start}\s*,\s*parameters\('([^']+)'\)\s*\)\s*\]",
            str(raw), re.I,
        )
        return bool(match and values.get(match[1]) is workspace_name)

    def solution_name(raw: Any) -> bool:
        match = re.fullmatch(
            r"\[\s*concat\(\s*'SecurityInsights\('\s*,\s*parameters\('([^']+)'\)\s*,\s*'\)'\s*\)\s*\]",
            str(raw), re.I,
        )
        return bool(match and values.get(match[1]) is workspace_name)

    related = _text(_key(details, "type"))
    for item in resources:
        if not isinstance(item, dict) or any(_key(item, key) is not None for key in ("copy", "subscriptionId", "resourceGroup")):
            continue
        if _key(item, "condition") is not None and resolve(_key(item, "condition")) is not True:
            continue
        kind, name = _text(_key(item, "type")), _key(item, "name")
        target = _key(item, "scope")
        properties = _key(item, "properties")
        if plan:
            if (kind == related and target is None and _text(resolve(name)) == _text(plan)
                    and _text(resolve(_key(properties, "pricingTier"))) == "standard"):
                return True
        elif related == "microsoft.operationsmanagement/solutions":
            if (kind == related and target is None and solution_name(name) and same_workspace(_key(properties, "workspaceResourceId"))
                    and resolve(_key(_key(item, "plan"), "product")) == "OMSGallery/SecurityInsights"):
                return True
        elif kind == related and _text(resolve(name)) == "default" and same_workspace(target, relative_scope=True):
            return True
        elif kind == WORKSPACE_TYPE + "/providers/onboardingstates" and target is None:
            match = re.fullmatch(
                r"\[\s*concat\(\s*parameters\('([^']+)'\)\s*,\s*'/Microsoft\.SecurityInsights/default'\s*\)\s*\]",
                str(name), re.I,
            )
            if match and values.get(match[1]) is workspace_name:
                return True
    return False


def _batch_pricing(definition: dict[str, Any], details: dict[str, Any], parameters: dict[str, Any], effects: set[str]) -> dict[str, Any] | None:
    """Microsoft's versioned batch policy evaluates one aggregate, not one state per switch or extension."""
    properties = definition["properties"]
    deployment = _key(details, "deployment")
    template = _key(_key(deployment, "properties"), "template")
    resources = _key(template, "resources")
    bindings = _key(_key(deployment, "properties"), "parameters")
    count = _key(_key(details, "existenceCondition"), "count")
    if (
        _text(definition.get("id")) != _BATCH_PRICING_ID
        or _text(properties.get("policyType")) != "builtin"
        or (properties.get("version") or (properties.get("metadata") or {}).get("version")) != "1.0.0"
        or effects != {"deployifnotexists", "disabled"}
        or _text(_key(details, "name")) != "global"
        or _text(_key(details, "deploymentScope")) != "subscription"
        or _text(_key(count, "field")) != "microsoft.security/batchpricings/plansconfigurations[*]"
        or not _key(deployment, "location") or _key(details, "resourceGroupName") is not None
        or not isinstance(resources, list) or len(resources) != 1
        or _text(_key(resources[0], "type")) != "microsoft.security/batchpricings"
        or _text(_key(resources[0], "name")) != "global"
        or any(_key(resources[0], name) is not None for name in ("scope", "condition", "copy", "subscriptionId", "resourceGroup"))
        or _key(_key(resources[0], "properties"), "plansConfigurations") != "[variables('plansConfigurations')]"
        or not _key(_key(template, "variables"), "plansConfigurations")
        or any(_parameter_expression(_key(_key(bindings, switch), "value")) != switch for switch in _BATCH_SWITCHES)
        or any(not isinstance(parameters.get(switch), bool) for switch in _BATCH_SWITCHES)
    ):
        return None
    controls = [control for switch, control in _BATCH_SWITCHES.items() if parameters.get(switch) is True]
    if not controls:
        return None
    control = controls[0] if len(controls) == 1 else "defender-plans"
    return {
        "control": control, "controls": controls, "level": "subscription", "mechanism": "batch-pricing", "parameterized": True,
        "plan": ENABLEMENT_CONTROLS[control]["plan"], "effects": sorted(effects),
        "extra": ["managed extensions and any other selected plans"],
    }


def enablement_semantics(definition: dict[str, Any] | None, parameters: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """Whether a definition's own rule requires a Defender for Cloud plan or Microsoft Sentinel, read exactly.

    Recognized only from what the rule evaluates, never from names, categories or keywords:
    - a Defender plan: if selects Microsoft.Resources/subscriptions (mode All), then.details is the
      Microsoft.Security/pricings plan resolved to AI or CloudPosture with existenceScope subscription, and its
      existenceCondition requires pricingTier Standard; the verified batch definition uses boolean switches;
    - Microsoft Sentinel: if selects Microsoft.OperationalInsights/workspaces, and then.details is either the
      workspace's Microsoft.SecurityInsights/onboardingStates (named default, or unnamed), or a
      Microsoft.OperationsManagement/solutions resource whose existenceCondition requires plan.product
      OMSGallery/SecurityInsights and workspaceResourceId equal to the evaluated workspace's own ID.
    The effect must be AuditIfNotExists or DeployIfNotExists (Disabled may also be allowed), and a DeployIfNotExists
    template must deploy that same plan or onboarding. Any other condition the rule adds is listed under extra, as a
    non-compliant result then doesn't show the plan or onboarding itself is missing.
    """
    if not isinstance(definition, dict):
        return None
    if parameters is None:
        parameters = _effective_parameters(definition, {}, {}, None)
    properties = definition.get("properties", {}) or {}
    rule = properties.get("policyRule") or {}
    rule_if, details = _key(rule, "if"), _key(_key(rule, "then"), "details")
    if not isinstance(details, dict):
        return None
    allowed, _, fixed = _rule_effects(properties)
    effects = {str(item).lower() for item in ([fixed] if fixed else allowed)}
    if not effects or not effects <= {"auditifnotexists", "deployifnotexists", "disabled"} or not effects & {"auditifnotexists", "deployifnotexists"}:
        return None
    deploys = "deployifnotexists" in effects
    types = _rule_type_values(rule_if)
    related = _text(_key(details, "type"))
    terms = _existence_terms(_key(details, "existenceCondition"))
    if len(types) != 1 or not _requires_type(rule_if, types[0]):
        return None
    if types[0] == SUBSCRIPTION_TYPE:
        if _text(properties.get("mode")) != "all" or _text(_key(details, "existenceScope")) != "subscription":
            return None
        if related == "microsoft.security/batchpricings":
            return _batch_pricing(definition, details, parameters, effects)
        name = _rule_value(_key(details, "name"), parameters)[1]
        control = _DEFENDER_PLAN_CONTROL.get(_text(name))
        if control is None or related != "microsoft.security/pricings" or terms is None:
            return None
        tier = [
            term for term in terms if "equals" in term and _field_equals(
                {**term, "equals": _rule_value(term["equals"], parameters)[1]},
                ("microsoft.security/pricings/pricingtier",), "Standard",
            )
        ]
        if not tier:
            return None
        if deploys and not _deploys_target(details, parameters, name):
            return None
        rest = [term for term in terms if term not in tier]
        names = _extension_names(rest)
        extra = (
            [f"extension settings for {', '.join(names)}"] if names and len(names) == len(rest)
            else ["other conditions on the plan"] if rest else []
        )
        return {
            "control": control, "plan": ENABLEMENT_CONTROLS[control]["plan"], "level": "subscription",
            **({"parameterized": True} if name != _key(details, "name") else {}),
            "mechanism": "pricing", "extra": extra, "effects": sorted(effects),
        }
    if types[0] != WORKSPACE_TYPE or terms is None or _key(details, "resourceGroupName") is not None:
        return None
    if deploys and not _deploys_target(details, parameters):
        return None
    if related == "microsoft.securityinsights/onboardingstates":
        name = _key(details, "name")
        if name is not None and _text(name) != "default":
            return None
        return {
            "control": "sentinel", "plan": None, "level": "workspace", "mechanism": "onboarding-state",
            "extra": ["other conditions on the onboarding state"] if terms else [], "effects": sorted(effects),
        }
    if related == "microsoft.operationsmanagement/solutions":
        product = [term for term in terms if _field_equals(term, (related + "/plan.product",), "OMSGallery/SecurityInsights")
                   and term["equals"] == "OMSGallery/SecurityInsights"]
        workspace = [
            term for term in terms
            if _field_equals(term, (related + "/workspaceresourceid",), "[field('id')]")
            or _field_equals(term, (related + "/workspaceresourceid",), '[field("id")]')
        ]
        if not product or not workspace or _key(details, "name") is not None:
            return None
        rest = [term for term in terms if term not in product and term not in workspace]
        extra = ["other conditions on the solution"] if rest else []
        return {
            "control": "sentinel", "plan": None, "level": "workspace", "mechanism": "sentinel-solution",
            "extra": extra, "effects": sorted(effects),
        }
    return None


def _unverified_enablement(definition: dict[str, Any], trace: dict[str, Any]) -> bool:
    """Preserve plausible but unsupported bindings as limitations, not assignments of an inferred control."""
    rule = (definition.get("properties") or {}).get("policyRule")
    details = _key(_key(rule, "then"), "details")
    related = _text(_key(details, "type"))
    params = trace["parameters"]
    if related == "microsoft.security/batchpricings":
        return trace["definition_id"].lower() == _BATCH_PRICING_ID and any(
            params.get(key) is not False for key in _BATCH_SWITCHES
        )
    if related == "microsoft.security/pricings":
        known, plan = _rule_value(_key(details, "name"), params)
        return not known or _text(plan) in _DEFENDER_PLAN_CONTROL or _text(plan).startswith("[")
    if related == "microsoft.operationsmanagement/solutions":
        return any(term.get("equals") == "OMSGallery/SecurityInsights"
                   for term in _existence_terms(_key(details, "existenceCondition")) or [])
    return related == "microsoft.securityinsights/onboardingstates"


_IF_NOT_EXISTS = {"auditifnotexists", "deployifnotexists"}
_SCOPING_FIELDS = {"type", "name", "kind"}


def _condition_categories(node: Any) -> set[str]:
    found: set[str] = set()
    node = _rule_node(node)
    if isinstance(node, list):
        for child in node:
            found |= _condition_categories(child)
    elif isinstance(node, dict):
        for key in ("allOf", "anyOf"):
            if key in node:
                found |= _condition_categories(node[key])
        if "not" in node:
            found |= _condition_categories(node["not"])
        if "field" in node or "value" in node or "count" in node:
            field = str(node.get("field") or "").lower()
            found.add(field if field in _SCOPING_FIELDS else "other")
    return found


def _rule_value(value: Any, parameters: dict[str, Any]) -> tuple[bool, Any]:
    """Resolve a literal or a parameters('x') / first(parameters('x')) expression; (False, None) otherwise."""
    if not isinstance(value, str) or not value.startswith("[") or value.startswith("[["):
        return True, value
    match = re.fullmatch(r"\[\s*(first\()?\s*parameters\('([^']+)'\)\s*(\))?\s*\]", value.strip(), re.IGNORECASE)
    if not match or bool(match.group(1)) != bool(match.group(3)) or match.group(2) not in parameters:
        return False, None
    resolved = parameters[match.group(2)]
    if match.group(1):
        if not isinstance(resolved, list):
            return False, None
        return True, resolved[0] if resolved else None
    return True, resolved


def _compare(actual: Any, node: dict[str, Any], parameters: dict[str, Any]) -> bool | None:
    identity = _text(node.get("field")) == "id"

    def text(item: Any) -> str:
        if identity:
            return _text(item)
        return str(item).strip().lower().replace(" ", "") if item is not None else ""

    for operator in ("equals", "notEquals", "in", "notIn", "like", "notLike", "contains", "notContains", "exists"):
        if operator not in node:
            continue
        known, expected = _rule_value(node[operator], parameters)
        if not known:
            return None
        if identity:
            if operator not in {"equals", "notEquals", "in", "notIn"}:
                return None
            values = expected if operator in {"in", "notIn"} else [expected]
            if not isinstance(values, list) or not all(isinstance(value, str) and value.startswith("/") for value in values):
                return None
        if operator == "exists":
            return (actual not in (None, "")) == (str(expected).lower() == "true")
        if operator in {"in", "notIn"}:
            if not isinstance(expected, list):
                return None
            hit = text(actual) in {text(item) for item in expected}
            return hit if operator == "in" else not hit
        if operator in {"like", "notLike"}:
            hit = fnmatch.fnmatchcase(text(actual), text(expected))
            return hit if operator == "like" else not hit
        if operator in {"contains", "notContains"}:
            hit = text(expected) in text(actual)
            return hit if operator == "contains" else not hit
        hit = text(actual) == text(expected)
        return hit if operator == "equals" else not hit
    return None


_MAYBE = "maybe"
POTENTIAL = "potential"


def _applies(node: Any, considered: set[str] | None, resource: dict[str, Any], parameters: dict[str, Any], negated: bool = False) -> bool | str | None:
    """Three-valued rule evaluation plus "maybe": a condition on the resource's own properties, decided at evaluation.

    When only some conditions are considered, Azure "treats other conditions as true (or false when negated)": they
    never take a resource out of scope, however many nots enclose them. A node that isn't a condition AIxSec can
    read leaves the result unknown.
    """
    node = _rule_node(node)
    if not isinstance(node, dict):
        return None
    if "allOf" in node or "anyOf" in node:
        children = node["allOf"] if "allOf" in node else node["anyOf"]
        if not isinstance(children, list):
            return None
        values = [_applies(child, considered, resource, parameters, negated) for child in children]
        if "allOf" in node:
            if False in values:
                return False
            return None if None in values else (_MAYBE if _MAYBE in values else True)
        if True in values:
            return True
        return _MAYBE if _MAYBE in values else (None if None in values else False)
    if "not" in node:
        value = _applies(node["not"], considered, resource, parameters, not negated)
        return value if value in (None, _MAYBE) else not value
    if not any(key in node for key in ("field", "value", "count")):
        return None
    field = str(node.get("field") or "").lower()
    category = field if field in _SCOPING_FIELDS else "other"
    if considered is not None and category not in considered:
        return not negated
    if "value" in node:
        known, actual = _rule_value(node["value"], parameters)
        return _compare(actual, node, parameters) if known else None
    if field == "type":
        actual = _plane_type(str(resource.get("type") or "")) if resource.get("type") else None
        if actual is None:
            return None
        known, expected = _rule_value(node.get("equals", node.get("notEquals")), parameters)
        if ("equals" in node or "notEquals" in node) and known and isinstance(expected, str):
            hit = _plane_type(expected) == actual
            return hit if "equals" in node else not hit
        return _compare(actual, node, parameters)
    if field in {"id", "name", "kind", "location"}:
        # Azure Policy's name field is a child resource's own name; policy_name carries it when name is for display.
        actual = resource.get("policy_name", resource.get("name")) if field == "name" else resource.get(field)
        return None if actual is None else _compare(actual, node, parameters)
    return _MAYBE


def effect_at_location(
    trace: dict[str, Any],
    location: Any,
) -> tuple[str | None, str | None]:
    """The effect an assignment applies at one known location when its overrides set effects by location.

    Every override that selects this member and location must agree: when two set different effects here, which one
    wins isn't assumed. A definitionVersion override selecting this location must name the version that was read.
    Returns the effect, or None with why it can't be settled.
    """
    if str(trace.get("effect") or "").lower() != "scoped":
        return trace.get("effect"), None
    place = str(location or "").strip().lower().replace(" ", "")
    if not place:
        return None, "its overrides set a different effect for some locations, and this resource's location isn't known"
    overrides = trace.get("overrides") or []
    base = str(trace.get("base_effect") or "")
    if not base or base.lower() == "unresolved" or not isinstance(overrides, list):
        return None, "its effect couldn't be resolved"
    values: list[str] = []
    for evidence in trace.get("override_evidence") or []:
        index = evidence.get("index")
        override = overrides[index] if isinstance(index, int) and 0 <= index < len(overrides) else None
        if not isinstance(override, dict):
            return None, "an override couldn't be matched to the assignment"
        if evidence.get("selector_state") == "SCOPED":
            selected = None
            for selector in override.get("selectors") or []:
                if str(selector.get("kind") or "").lower() != "resourcelocation":
                    continue
                listed = {str(item).strip().lower().replace(" ", "") for item in selector.get("in") or selector.get("notIn") or []}
                selected = place in listed if selector.get("in") is not None else place not in listed
            if selected is None:
                return None, f"override {index} couldn't be evaluated for location {location}"
            if not selected:
                continue
        elif evidence.get("selector_state") != "GLOBAL":
            return None, f"override {index} couldn't be resolved"
        if evidence.get("kind") == "definitionversion":
            if evidence.get("version_matches") is False:
                return None, f"override {index} uses definition version {evidence.get('value')} at {location}, which wasn't read"
            continue
        values.append(str(evidence.get("value") or ""))
    distinct = sorted({item.lower() for item in values})
    if len(distinct) > 1:
        return None, f"overrides set different effects at {location} ({', '.join(values)})"
    return (values[0] if values else base), None


_CONCRETE_EFFECTS = {
    "deny", "denyaction", "modify", "append", "audit", "manual", "disabled",
    "auditifnotexists", "deployifnotexists",
}


def rule_applicability(
    rule_if: Any,
    effect: str,
    resource: dict[str, Any],
    parameters: dict[str, Any],
) -> bool | str | None:
    """Whether Azure Policy treats a resource as applicable to a rule, following Microsoft's applicability logic.

    AuditIfNotExists and DeployIfNotExists use the whole if condition. Other effects use only type, name and kind
    conditions, treat the rest as true, and apply Microsoft's special cases: a rule of only kind or only name
    conditions applies to all resources; type with kind, or type with name, considers only type; type and kind
    (or type and name) with other conditions considers both. True and False are proven from the attributes known
    (type, id, name, kind, location) and the assignment's parameters; POTENTIAL means only an IfNotExists condition on
    the resource's own properties is left, which Azure decides at evaluation; None means a deciding condition
    couldn't be evaluated.
    """
    if not isinstance(rule_if, dict):
        return None
    effect = str(effect or "").lower()
    if effect not in _CONCRETE_EFFECTS:
        # The effect isn't settled, so both of Microsoft's applicability modes are checked; they must agree.
        whole = rule_applicability(rule_if, "auditifnotexists", resource, parameters)
        partial = rule_applicability(rule_if, "audit", resource, parameters)
        if whole == partial:
            return whole
        if None in (whole, partial) or False in (whole, partial):
            return None
        return POTENTIAL
    if effect in _IF_NOT_EXISTS:
        considered = None
    else:
        present = _condition_categories(rule_if)
        if present <= {"kind"} or present <= {"name"}:
            return True
        if present in ({"type", "kind"}, {"type", "name"}):
            considered = {"type"}
        elif present == {"type", "kind", "other"}:
            considered = {"type", "kind"}
        elif present == {"type", "name", "other"}:
            considered = {"type", "name"}
        else:
            considered = set(_SCOPING_FIELDS)
    result = _applies(rule_if, considered, resource, parameters or {})
    # A condition on the resource's own properties (an alias or a count) is decided when Azure evaluates it, so a
    # resource that passes every other condition is in the rule's potential scope, not proven applicable.
    return POTENTIAL if result == _MAYBE else result


def build_policy_evidence(snapshot: dict[str, Any]) -> dict[str, Any]:
    """The policy evidence a report keeps so its policy checks can be answered later without a new scan.

    Kept: every assignment trace whose definition is a check from the catalog, has engine semantics, selects an AI
    resource type or alias in its rule, requires a Defender for Cloud plan or Microsoft Sentinel in its exact rule, or
    produced an AI Policy States row; the catalog definitions that were read (assigned or not); every returned AI
    Policy States row; and, separately, the enablement evidence those plan and Sentinel checks are judged on. Assignment
    traces whose definition could not be read are listed separately because whether they govern AI resources is
    unknown.
    """
    policy = snapshot.get("policy", {}) or {}
    definitions = policy.get("definitions", {}) or {}
    states = [dict(item) for item in policy.get("states", []) or [] if isinstance(item, dict)]
    state_pairs = {
        (
            str(item.get("policyAssignmentId") or "").lower(),
            str(item.get("policyDefinitionId") or "").lower(),
        )
        for item in states
    }
    traces: list[dict[str, Any]] = []
    unreadable: list[dict[str, Any]] = []
    unverified_enablement = []
    kept_definitions: dict[str, dict[str, Any]] = {}
    for trace in _policy_traces(snapshot):
        definition_id = str(trace.get("definition_id") or "").lower()
        definition = definitions.get(definition_id)
        catalog = POLICY_CHECK_BY_ID.get(definition_id)
        profile = policy_rule_profile(definition) if isinstance(definition, dict) else None
        readable = profile is not None and trace.get("semantics") != "unreadable"
        enablement = enablement_semantics(definition, trace["parameters"]) if readable else None
        if readable and not enablement and _unverified_enablement(definition, trace):
            unverified_enablement.append({
                "definition_id": definition_id, "assignment_id": trace.get("assignment_id"),
                "reference_id": trace.get("policy_definition_reference_id"),
                "assignment_scope": trace.get("assignment_scope"),
                "observed_subscription_ids": trace.get("observed_subscription_ids"),
                "effect": trace.get("effect"),
                "reason": "Cannot establish the exact rule, selected plan, version or deployment binding.",
            })
        relevant = (
            catalog is not None
            or (readable and profile["ai"])
            or enablement is not None
            or trace.get("semantics") not in {"unsupported", "unreadable", None}
            or (str(trace.get("assignment_id") or "").lower(), definition_id) in state_pairs
        )
        if not readable and not relevant:
            unreadable.append(
                {
                    key: trace.get(key)
                    for key in (
                        "assignment_id",
                        "assignment_name",
                        "assignment_display_name",
                        "assignment_scope",
                        "observed_subscription_ids",
                        "definition_id",
                        "initiative_id",
                        "policy_definition_reference_id",
                        "limitations",
                    )
                }
            )
            continue
        if not relevant:
            continue
        kept = dict(trace)
        kept["catalog_check"] = bool(catalog)
        if enablement:
            kept["enablement"] = enablement
        if readable:
            kept["ai_resource_types"] = profile["ai_resource_types"]
            kept["guardrail"] = catalog["guardrail"] if catalog else profile["guardrail"]
            kept["guardrail_basis"] = "catalog" if catalog else "rule"
            kept_definitions.setdefault(definition_id, _definition_summary(definition, definition_id))
        else:
            kept["guardrail"] = catalog["guardrail"] if catalog else "other"
            kept["guardrail_basis"] = "catalog" if catalog else "unknown"
        traces.append(kept)
    for check in POLICY_CHECKS:
        definition = definitions.get(check["definition_id"])
        if isinstance(definition, dict):
            summary = kept_definitions.setdefault(check["definition_id"], _definition_summary(definition, check["definition_id"]))
            if check.get("enablement"):
                summary["enablement"] = enablement_semantics(definition)
    for initiative_id in {str(item.get("initiative_id") or "").lower() for item in traces}:
        initiative = definitions.get(initiative_id)
        if initiative_id and isinstance(initiative, dict):
            properties = initiative.get("properties", {}) or {}
            kept_definitions.setdefault(
                initiative_id,
                {
                    "id": initiative_id,
                    "display_name": properties.get("displayName"),
                    "version": properties.get("version")
                    or (properties.get("metadata") or {}).get("version"),
                    "policy_type": properties.get("policyType"),
                    "initiative": True,
                },
            )
    return {
        "version": 1,
        "assignment_count": len(policy.get("assignments", []) or []),
        "definitions": kept_definitions,
        "traces": traces,
        "unreadable_traces": unreadable,
        "states": states,
        "state_query": "Azure Policy States for Microsoft.CognitiveServices, Microsoft.Search and Microsoft.MachineLearningServices resources",
        "deployments": _deployment_targets(snapshot),
        "enablement": {**_enablement_evidence(snapshot), "unverified_bindings": unverified_enablement},
    }


def enablement_definition_ids(definitions: dict[str, Any], assignments: list[dict[str, Any]]) -> list[str]:
    """Use the same direct and initiative bindings for the collector and for saved evidence."""
    ids = set()
    for trace in _policy_traces({"policy": {"definitions": definitions, "assignments": assignments}}):
        definition_id = str(trace.get("definition_id") or "").lower()
        if (POLICY_CHECK_BY_ID.get(definition_id) or {}).get("enablement") or enablement_semantics(
            definitions.get(definition_id), trace["parameters"]
        ):
            ids.add(definition_id)
    return sorted(ids)


def _read_status(snapshot: dict[str, Any], component: str, scope: str) -> str:
    """complete, incomplete or unknown for one recorded read; only a completed source with no gap is complete."""
    component, scope = component.lower(), scope.lower().rstrip("/")
    sources = [
        item for item in snapshot.get("sources", []) or []
        if isinstance(item, dict) and str(item.get("component") or "").lower() == component
        and str(item.get("scope") or "").lower().rstrip("/") == scope
    ]
    gaps = [
        item for item in snapshot.get("coverage_gaps", []) or []
        if isinstance(item, dict) and str(item.get("component") or "").lower() == component
        and str(item.get("scope") or "").lower().rstrip("/") == scope
    ]
    if not sources and not gaps:
        return "unknown"
    return "complete" if sources and all(item.get("complete") is True for item in sources) and not gaps else "incomplete"


def _enablement_evidence(snapshot: dict[str, Any]) -> dict[str, Any]:
    """What the enablement checks are judged on, kept apart from the AI evidence.

    - per assessed subscription, each Defender plan's tier as read from Microsoft.Security/pricings;
    - the Log Analytics workspaces configured for the assessed AI resources' diagnostic logs or backing their Application
      Insights, with their Microsoft Sentinel onboarding as read; whether every AI resource's diagnostic settings were
      read, since an unread one may send logs to a workspace not listed;
    - the Azure Policy compliance rows of the enablement definitions for subscriptions and workspaces, from their own
      read (never from the AI-only states read).
    """
    pricings = {str(key).lower(): value for key, value in ((snapshot.get("defender") or {}).get("pricings") or {}).items()}
    subscriptions = {}
    for item in snapshot.get("subscriptions", []) or []:
        sid = str(item.get("subscriptionId") or "").lower()
        if not sid:
            continue
        listed = pricings.get(sid)
        scope = "/subscriptions/" + sid
        read = _read_status(snapshot, DEFENDER_PLANS, scope)
        reads = {plan: read for plan in DEFENDER_PLAN_NAMES}
        if read == "unknown":
            reads = {plan: _read_status(snapshot, f"{DEFENDER_PLANS} ({plan})", scope) for plan in DEFENDER_PLAN_NAMES}
            if any(status != "unknown" for status in reads.values()):
                read = "complete" if all(status == "complete" for status in reads.values()) else "incomplete"
        plans = {}
        for plan, status in reads.items():
            evidence = _defender_plan_evidence(listed, sid, plan, incomplete=read == "incomplete")
            plans[plan] = {
                "read": status,
                "state": evidence["state"],
                "tier": _defender_plan_tier(evidence) or None,
                "extensions": (evidence.get("summary") or {}).get("extensions"),
            }
        subscriptions[sid] = {"pricings_read": read, "plans": plans}

    sentinel = snapshot.get("sentinel") or {}
    assessed = {str(key).lower(): (key, value) for key, value in (sentinel.get("workspaces") or {}).items() if isinstance(value, dict)}
    onboarding = {str(key).lower(): value for key, value in (sentinel.get("onboarding") or {}).items()}
    diagnostics = {_text(key).rstrip("/"): value for key, value in ((snapshot.get("monitor") or {}).get("diagnostic_settings") or {}).items()}
    primary = {
        _text(item["id"]).rstrip("/") for item in snapshot.get("resources") or []
        if item.get("id") and _text(item.get("type")) in AI_PRIMARY_TYPES and _resource_id_type(item["id"]) == _text(item["type"])
    }
    linked = {_text(item).rstrip("/") for item in linked_dependency_ids(snapshot)}
    for gateway, relationship in ((snapshot.get("apim") or {}).get("relationships") or {}).items():
        if _resource_id_type(gateway) in AI_GATEWAY_TYPES and any(
            _text(match).rstrip("/") in primary for match in (relationship or {}).get("matched_resource_ids") or []
        ):
            linked.add(_text(gateway).rstrip("/"))
    destinations: dict[str, dict[str, int]] = {}
    outside: set[str] = set()
    unresolved_links: list[str] = []
    details = snapshot.get("ai_details") or {}
    incomplete = bool(details.get("app_insights_connection_issues")) or any(
        _text(item.get("component")) in {"ai resource inventory", "foundry app insights connections", "application insights components"}
        and item.get("complete") is not True
        for item in (snapshot.get("sources") or []) + (snapshot.get("coverage_gaps") or [])
    )

    def destination(workspace: Any, status: Any, key: str) -> None:
        nonlocal incomplete
        wid = _text(workspace).rstrip("/")
        if not re.fullmatch(r"/subscriptions/[^/]+/resourcegroups/[^/]+/providers/microsoft\.operationalinsights/workspaces/[^/]+", wid):
            incomplete = True
        elif _subscription_id(wid) not in subscriptions:
            outside.add(wid)
        elif status == "INCLUDED" and wid in assessed and _text(assessed[wid][1].get("id") or wid).rstrip("/") == wid:
            counts = destinations.setdefault(wid, {"log_sources": 0, "linked_sources": 0, "app_insights": 0})
            counts[key] += 1
        else:
            incomplete = True

    for route in sentinel.get("routes") or []:
        source = _text(route.get("source_id")).rstrip("/")
        if source in primary or source in linked:
            destination(route.get("workspace_id"), route.get("destination_status"), "log_sources" if source in primary else "linked_sources")
        elif _resource_id_type(source) in AI_GATEWAY_TYPES | AI_PRIMARY_TYPES:
            unresolved_links.append(_text(route.get("workspace_id")).rstrip("/"))
    for link in details.get("app_insights_links") or []:
        if any(_text(link.get(key)).rstrip("/") in primary for key in ("account_id", "project_id")):
            destination(link.get("workspace_id"), link.get("workspace_status"), "app_insights")
        else:
            unresolved_links.append(_text(link.get("workspace_id")).rstrip("/"))
    workspaces = []
    for workspace_id, counts in sorted(destinations.items()):
        original, workspace = assessed[workspace_id]
        items = onboarding.get(workspace_id)
        read = _read_status(snapshot, "Microsoft Sentinel Onboarding", workspace_id)
        onboarded = isinstance(items, list) and any(
            isinstance(item, dict) and _text(item.get("id")).rstrip("/") == workspace_id + "/providers/microsoft.securityinsights/onboardingstates/default"
            for item in items
        )
        workspaces.append({
            "id": original,
            "name": workspace.get("name") or original.rstrip("/").rsplit("/", 1)[-1],
            "subscription_id": _subscription_id(original),
            "resource_group": (re.search(r"/resourcegroups/([^/]+)", workspace_id) or [None, None])[1],
            "location": workspace.get("location"),
            **counts,
            # Onboarded only when the read returned an onboarding state; not onboarded only when a completed read
            # returned none.
            "onboarding_read": read,
            "onboarding": "on" if onboarded else ("off" if items == [] and read == "complete" else "unknown"),
        })
    unrouted = [
        key for key in primary | linked
        if not isinstance(diagnostics.get(key), list) or _read_status(snapshot, "AI Resource Diagnostic Settings", key) != "complete"
    ]
    policy = snapshot.get("policy") or {}
    states = policy.get("enablement_states")
    return {
        "version": 1,
        "subscriptions": subscriptions,
        "workspaces": workspaces,
        "workspaces_outside_scope": len(outside),
        # An unverified source doesn't create a new destination if another proven link already establishes it.
        "unverified_source_links": len(unresolved_links),
        "discovery_incomplete": incomplete or any(wid not in destinations for wid in unresolved_links),
        "diagnostic_settings_unread": len(unrouted),
        "states": [dict(item) for item in states if isinstance(item, dict)] if isinstance(states, list) else [],
        "state_query": "Azure Policy States of the Defender for Cloud plan and Microsoft Sentinel definitions for subscriptions and Log Analytics workspaces",
    }


def _deployment_targets(snapshot: dict[str, Any]) -> dict[str, list[dict[str, Any]] | None]:
    """Model deployments per AI account, kept as policy targets; None where no page of the account's list was read.

    A list can be partial when a later page failed; whether it is complete comes from the read's source record.
    """
    result: dict[str, list[dict[str, Any]] | None] = {}
    for account_id, items in ((snapshot.get("ai_details") or {}).get("deployments") or {}).items():
        if items is None:
            result[str(account_id).lower()] = None
            continue
        kept = []
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            model = ((item.get("properties") or {}).get("model") or {})
            kept.append(
                {
                    "id": item.get("id"),
                    "name": item.get("name"),
                    "model_format": model.get("format"),
                    "model_name": model.get("name"),
                    "model_version": model.get("version"),
                    "sku": (item.get("sku") or {}).get("name"),
                }
            )
        result[str(account_id).lower()] = kept
    return result
