from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import quote, urlencode, urlsplit

from ..assessment.models import ControlStatus, __version__, utc_now
from ..progress import ProgressReporter
from .safety import redact_url
from .transport import (
    AzCli,
    AzureHttpClient,
    AzureRequestError,
    PagedResult,
    TokenProvider,
)

RESOURCE_GRAPH_API = "2022-10-01"
AUTHORIZATION_API = "2022-04-01"
PIM_API = "2020-10-01"
POLICY_API = "2023-04-01"
POLICY_EXEMPTION_API = "2022-07-01-preview"
COGNITIVE_API = "2024-10-01"
SEARCH_API = "2025-05-01"
DIAGNOSTIC_API = "2021-05-01-preview"
SENTINEL_API = "2024-03-01"
WORKSPACE_API = "2023-09-01"
TABLES_API = "2025-02-01"
APIM_API = "2024-05-01"

AI_PRIMARY_TYPES = {
    "microsoft.cognitiveservices/accounts",
    "microsoft.cognitiveservices/accounts/projects",
    "microsoft.search/searchservices",
    "microsoft.machinelearningservices/workspaces",
    "microsoft.machinelearningservices/workspaces/computes",
    "microsoft.machinelearningservices/workspaces/onlineendpoints",
    "microsoft.machinelearningservices/workspaces/batchendpoints",
}

AI_GATEWAY_TYPES = {
    "microsoft.apimanagement/service",
}

INVENTORY_QUERY = r"""
Resources
| where type in~ (
    'microsoft.cognitiveservices/accounts',
    'microsoft.cognitiveservices/accounts/projects',
    'microsoft.search/searchservices',
    'microsoft.machinelearningservices/workspaces',
    'microsoft.machinelearningservices/workspaces/computes',
    'microsoft.machinelearningservices/workspaces/onlineendpoints',
    'microsoft.machinelearningservices/workspaces/batchendpoints',
    'microsoft.apimanagement/service',
    'microsoft.containerservice/managedclusters',
    'microsoft.network/privateendpoints'
  )
  or (
    type =~ 'microsoft.compute/virtualmachines'
    and (
      tolower(tostring(properties.hardwareProfile.vmSize)) startswith 'standard_nc'
      or tolower(tostring(properties.hardwareProfile.vmSize)) startswith 'standard_nd'
      or tolower(tostring(properties.hardwareProfile.vmSize)) startswith 'standard_nv'
      or tolower(tostring(properties.hardwareProfile.vmSize)) startswith 'standard_ng'
      or tolower(tostring(properties.hardwareProfile.vmSize)) startswith 'standard_np'
    )
  )
  or (
    type =~ 'microsoft.compute/virtualmachinescalesets'
    and (
      tolower(tostring(sku.name)) startswith 'standard_nc'
      or tolower(tostring(sku.name)) startswith 'standard_nd'
      or tolower(tostring(sku.name)) startswith 'standard_nv'
      or tolower(tostring(sku.name)) startswith 'standard_ng'
      or tolower(tostring(sku.name)) startswith 'standard_np'
    )
  )
| project id, name, type, kind, location, subscriptionId, resourceGroup,
          sku, properties, identity, tags
| order by id asc
""".strip()

RESOURCE_GROUP_QUERY = r"""
ResourceContainers
| where type =~ 'microsoft.resources/subscriptions/resourcegroups'
| project id, name, type, location, subscriptionId, properties, tags
| order by id asc
""".strip()

SUBSCRIPTION_QUERY = r"""
ResourceContainers
| where type =~ 'microsoft.resources/subscriptions'
| project id, name, type, subscriptionId, properties, tags
| order by subscriptionId asc
""".strip()

DEPENDENCY_QUERY = r"""
Resources
| where type in~ (
    'microsoft.operationalinsights/workspaces',
    'microsoft.keyvault/vaults',
    'microsoft.storage/storageaccounts',
    'microsoft.containerregistry/registries'
  )
| project id, name, type, kind, location, subscriptionId, resourceGroup,
          sku, properties, identity, tags
| order by id asc
""".strip()

POLICY_STATES_QUERY = r"""
PolicyResources
| where type =~ 'microsoft.policyinsights/policystates'
| extend resourceId=tostring(properties.resourceId)
| where resourceId contains '/providers/Microsoft.CognitiveServices/'
    or resourceId contains '/providers/Microsoft.Search/'
    or resourceId contains '/providers/Microsoft.MachineLearningServices/'
| project id,
          subscriptionId,
          resourceId,
          policyAssignmentId=tostring(properties.policyAssignmentId),
          policyDefinitionId=tostring(properties.policyDefinitionId),
          policySetDefinitionId=tostring(properties.policySetDefinitionId),
          policyDefinitionReferenceId=tostring(properties.policyDefinitionReferenceId),
          complianceState=tostring(properties.complianceState),
          timestamp=tostring(properties.timestamp)
| order by id asc
""".strip()


class CollectionFatalError(RuntimeError):
    pass


class LiveAzureCollector:
    def __init__(
        self,
        *,
        progress: ProgressReporter,
        request_timeout: int = 45,
        max_retries: int = 5,
        lookback_days: int = 30,
        include_graph: bool = True,
        cli: AzCli | None = None,
    ) -> None:
        if lookback_days <= 0:
            raise ValueError("lookback_days must be positive")
        self.progress = progress
        self.request_timeout = request_timeout
        self.max_retries = max_retries
        self.lookback_days = lookback_days
        self.include_graph = include_graph
        self.cli = cli or AzCli(default_timeout=request_timeout)
        self.snapshot: dict[str, Any] = {}
        self.client: AzureHttpClient
        self.tenant_id: str

    def collect(
        self,
        *,
        subscription_selectors: list[str] | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        self.progress.emit("Reading the active Azure CLI tenant and cloud without changing context")
        account = self.cli.run_json(["account", "show"])
        active_tenant = account.get("tenantId")
        if not active_tenant:
            raise CollectionFatalError(
                "Azure CLI has no active tenant. Run az login in Cloud Shell and retry."
            )
        if tenant_id and tenant_id.lower() != active_tenant.lower():
            raise CollectionFatalError(
                "The requested tenant is not the active Azure CLI tenant. "
                "AIxSec never switches tenants silently; sign in to that tenant explicitly first."
            )
        self.tenant_id = active_tenant

        profile = self.cli.active_cloud()
        token_provider = TokenProvider(self.cli)
        self.client = AzureHttpClient(
            profile,
            token_provider,
            request_timeout=self.request_timeout,
            max_retries=self.max_retries,
        )

        selectors = subscription_selectors or []
        self.explicit_subscription_scope = bool(selectors)
        cli_candidates = self.cli.run_json(["account", "list", "--all"])
        subscriptions, unresolved = self._select_subscriptions(
            cli_candidates,
            selectors,
        )
        collected_at = utc_now()
        self.snapshot = self._new_snapshot(
            active_tenant=active_tenant,
            cloud_name=profile.name,
            generated_at=collected_at,
            subscriptions=subscriptions,
            selectors=selectors,
            cli_candidates=cli_candidates,
        )
        for item in unresolved:
            self._gap(
                "Subscription Selection",
                str(item["selector"]),
                str(item["reason"]),
                str(item["error_code"]),
            )

        subscriptions = self._confirm_subscriptions(subscriptions)
        self.snapshot["subscriptions"] = subscriptions
        self.selected_subscription_ids = {
            str(item["subscriptionId"]).lower() for item in subscriptions
        }
        self.snapshot["metadata"]["scope"]["assessed_subscription_count"] = len(
            subscriptions
        )
        if not subscriptions:
            self._gap(
                "Subscription Discovery",
                f"/tenants/{self.tenant_id}",
                (
                    "The identity authenticated successfully, but no enabled requested or "
                    "discoverable subscription could be assessed. The report contains coverage "
                    "evidence only and does not imply an empty tenant."
                ),
                "NO_ASSESSABLE_SUBSCRIPTIONS",
            )
            self.snapshot["metadata"]["scan_state"] = "PARTIAL"
            return self.snapshot

        subscription_ids = [item["subscriptionId"] for item in subscriptions]
        self.progress.emit(
            f"Scanning {len(subscription_ids)} accessible enabled subscription(s)"
        )
        self._collect_management_groups()
        self._collect_inventory(subscription_ids)
        self._collect_rbac()
        self._collect_pim()
        self._collect_policy()
        self._collect_cost_monitor_defender()
        self._collect_sentinel()
        self._collect_ai_details()
        if self.include_graph:
            self._collect_graph()
        else:
            self.snapshot["graph"].update(
                {
                    "conditional_access": None,
                    "risky_users": None,
                    "objects": {},
                    "group_members": {},
                    "sign_ins": None,
                    "registrations": None,
                }
            )
            self._gap(
                "Microsoft Graph",
                f"/tenants/{self.tenant_id}",
                "Graph collection was explicitly skipped; identity controls are UNKNOWN.",
                "GRAPH_SKIPPED",
            )

        self.snapshot["metadata"]["scan_state"] = (
            "PARTIAL" if self.snapshot["coverage_gaps"] else "COMPLETE"
        )
        return self.snapshot

    def _select_subscriptions(
        self,
        candidates: list[dict[str, Any]],
        selectors: list[str],
    ) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
        same_tenant = [
            item
            for item in candidates
            if str(item.get("tenantId", "")).lower() == self.tenant_id.lower()
        ]
        normalized = [self._normalize_subscription(item) for item in same_tenant]
        enabled = [
            item for item in normalized if str(item.get("state", "")).lower() == "enabled"
        ]
        if not selectors:
            return (
                sorted(
                    enabled,
                    key=lambda item: (
                        str(item["displayName"]).lower(),
                        str(item["subscriptionId"]).lower(),
                    ),
                ),
                [],
            )

        wanted = {selector.strip().lower() for selector in selectors if selector.strip()}
        selected = [
            item
            for item in enabled
            if str(item["subscriptionId"]).lower() in wanted
            or str(item["displayName"]).lower() in wanted
        ]
        matched = {
            value
            for item in selected
            for value in (
                str(item["subscriptionId"]).lower(),
                str(item["displayName"]).lower(),
            )
        }
        missing = sorted(wanted - matched)
        unresolved = [
            {
                "selector": item,
                "reason": (
                    "The explicitly requested subscription was not visible as enabled in the "
                    "active tenant. Accessible selections continue; AIxSec does not fall back "
                    "to scanning every subscription."
                ),
                "error_code": "SUBSCRIPTION_UNREADABLE_OR_NOT_FOUND",
            }
            for item in missing
        ]
        return (
            sorted(
                selected,
                key=lambda item: (
                    str(item["displayName"]).lower(),
                    str(item["subscriptionId"]).lower(),
                ),
            ),
            unresolved,
        )

    def _new_snapshot(
        self,
        *,
        active_tenant: str,
        cloud_name: str,
        generated_at: str,
        subscriptions: list[dict[str, Any]],
        selectors: list[str],
        cli_candidates: list[dict[str, Any]],
    ) -> dict[str, Any]:
        same_tenant_candidates = [
            item
            for item in cli_candidates
            if str(item.get("tenantId", "")).lower() == active_tenant.lower()
        ]
        return {
            "metadata": {
                "scanner_version": __version__,
                "generated_at": generated_at,
                "tenant_id": active_tenant,
                "cloud": cloud_name,
                "synthetic": False,
                "live_scan": True,
                "lookback_days": self.lookback_days,
                "active_subscription_preserved": True,
                "scope": {
                    "mode": "explicit" if selectors else "all-accessible-enabled",
                    "requested_selectors": selectors,
                    "cli_visible_subscription_count": len(same_tenant_candidates),
                    "cli_enabled_subscription_count": sum(
                        str(item.get("state", "")).lower() == "enabled"
                        for item in same_tenant_candidates
                    ),
                    "arm_visible_subscription_count": None,
                    "assessed_subscription_count": len(subscriptions),
                    "excluded_disabled_subscription_count": sum(
                        str(item.get("state", "")).lower() != "enabled"
                        for item in same_tenant_candidates
                    ),
                },
            },
            "subscriptions": subscriptions,
            "subscription_containers": [],
            "management_groups": [],
            "resource_groups": [],
            "resources": [],
            "dependencies": [],
            "role_assignments": [],
            "role_definitions": {},
            "pim": {
                "eligibility_instances": [],
                "assignment_instances": [],
                "policy_assignments": [],
            },
            "policy": {
                "assignments": [],
                "exemptions": [],
                "definitions": {},
                "states": [],
            },
            "cost": {
                "budgets": {},
                "scheduled_actions": {},
                "alerts": {},
            },
            "monitor": {
                "diagnostic_settings": {},
                "diagnostic_categories": {},
                "activity_log_alerts": {},
                "scheduled_query_rules": {},
                "action_groups": {},
                "activity_events": {},
            },
            "defender": {
                "assessments": {},
                "pricings": {},
                "resource_pricings": {},
            },
            "ai_details": {"deployments": {}, "rai_policies": {}},
            "apim": {"relationships": {}},
            "sentinel": {
                "workspaces": {},
                "routes": [],
                "onboarding": {},
                "data_connectors": {},
                "alert_rules": {},
                "tables": {},
                "ingestion": {},
                "health": {},
            },
            "graph": {
                "conditional_access": [],
                "risky_users": [],
                "objects": {},
                "group_members": {},
                "sign_ins": [],
                "registrations": [],
            },
            "sources": [],
            "coverage_gaps": [],
        }

    @staticmethod
    def _normalize_subscription(item: dict[str, Any]) -> dict[str, Any]:
        subscription_id = item.get("subscriptionId") or item.get("id")
        if isinstance(subscription_id, str) and subscription_id.lower().startswith(
            "/subscriptions/"
        ):
            subscription_id = subscription_id.rstrip("/").rsplit("/", 1)[-1]
        display_name = item.get("displayName") or item.get("name") or subscription_id
        return {
            "subscriptionId": subscription_id,
            "displayName": display_name,
            "state": item.get("state"),
            "tenantId": item.get("tenantId"),
            "isDefault": bool(item.get("isDefault")),
            "displayLabel": f"{display_name} ({subscription_id})",
            "visibilitySource": item.get("visibilitySource") or "Azure CLI",
        }

    def _normalize_arm_subscription(
        self,
        item: dict[str, Any],
        *,
        is_default: bool | None = None,
    ) -> dict[str, Any] | None:
        normalized = self._normalize_subscription(
            {
                **item,
                **({"isDefault": is_default} if is_default is not None else {}),
                "visibilitySource": "Azure Resource Manager",
            }
        )
        subscription_id = str(normalized.get("subscriptionId") or "")
        reported_tenant = str(normalized.get("tenantId") or "").strip()
        if reported_tenant and reported_tenant.lower() != self.tenant_id.lower():
            self._gap(
                "Subscription Tenant Boundary",
                (
                    f"/subscriptions/{subscription_id}"
                    if subscription_id
                    else str(item.get("id") or "Unknown subscription")
                ),
                (
                    f"Azure Resource Manager reported tenant {reported_tenant} for this "
                    f"subscription, which differs from active tenant {self.tenant_id}. "
                    "The subscription was excluded and was not restored from Azure CLI "
                    "visibility."
                ),
                "SUBSCRIPTION_TENANT_MISMATCH",
            )
            scope_metadata = self.snapshot.get("metadata", {}).get("scope", {})
            scope_metadata["excluded_tenant_mismatch_subscription_count"] = (
                int(
                    scope_metadata.get(
                        "excluded_tenant_mismatch_subscription_count",
                        0,
                    )
                    or 0
                )
                + 1
            )
            return None
        if not reported_tenant:
            normalized["tenantId"] = self.tenant_id
            normalized["visibilitySource"] = (
                "Azure Resource Manager (tenantId omitted; active tenant context)"
            )
        return normalized

    def _confirm_subscriptions(
        self,
        subscriptions: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        if self.explicit_subscription_scope:
            confirmed: list[dict[str, Any]] = []
            arm_confirmed_count = 0
            for subscription in subscriptions:
                subscription_id = str(subscription["subscriptionId"])
                payload = self._get(
                    "ARM Subscription Visibility",
                    f"/subscriptions/{subscription_id}",
                    self._arm_url(
                        f"/subscriptions/{subscription_id}",
                        {"api-version": "2022-12-01"},
                    ),
                )
                if isinstance(payload, dict):
                    normalized = self._normalize_arm_subscription(
                        payload,
                        is_default=bool(subscription.get("isDefault")),
                    )
                    if normalized is None:
                        continue
                    if str(normalized.get("state", "")).lower() == "enabled":
                        confirmed.append(normalized)
                        arm_confirmed_count += 1
                    else:
                        self._gap(
                            "Subscription Selection",
                            f"/subscriptions/{subscription_id}",
                            "The requested subscription is visible but is not enabled.",
                            "SUBSCRIPTION_NOT_ENABLED",
                        )
                else:
                    retained = dict(subscription)
                    retained["visibilitySource"] = "Azure CLI (ARM confirmation unreadable)"
                    confirmed.append(retained)
            self.snapshot["metadata"]["scope"][
                "arm_visible_subscription_count"
            ] = arm_confirmed_count
            return confirmed

        result = self._paged(
            "ARM Subscription Visibility",
            f"/tenants/{self.tenant_id}",
            self._arm_url("/subscriptions", {"api-version": "2022-12-01"}),
        )
        if not result:
            return subscriptions
        visible: list[dict[str, Any]] = []
        observed_arm_ids: set[str] = set()
        for item in result.items:
            observed = self._normalize_subscription(item)
            observed_id = str(observed.get("subscriptionId") or "").lower()
            if observed_id:
                observed_arm_ids.add(observed_id)
            normalized = self._normalize_arm_subscription(item)
            if normalized is not None:
                visible.append(normalized)
        enabled = [
            item for item in visible if str(item.get("state", "")).lower() == "enabled"
        ]
        self.snapshot["metadata"]["scope"]["arm_visible_subscription_count"] = len(
            visible
        )
        self.snapshot["metadata"]["scope"]["arm_returned_subscription_count"] = len(
            result.items
        )
        self.snapshot["metadata"]["scope"][
            "excluded_disabled_subscription_count"
        ] = len(visible) - len(enabled)
        self.snapshot["metadata"]["scope"][
            "arm_subscription_enumeration_complete"
        ] = result.complete
        if not result.complete:
            reconciled = list(enabled)
            for subscription in subscriptions:
                candidate_tenant = str(subscription.get("tenantId", ""))
                if (
                    candidate_tenant
                    and candidate_tenant.lower() != self.tenant_id.lower()
                ):
                    continue
                subscription_id = str(
                    subscription.get("subscriptionId", "")
                ).lower()
                if not subscription_id or subscription_id in observed_arm_ids:
                    continue
                retained = dict(subscription)
                retained["visibilitySource"] = (
                    "Azure CLI (ARM subscription enumeration partial)"
                )
                reconciled.append(retained)
            enabled = reconciled
            self.snapshot["metadata"]["scope"][
                "subscription_reconciliation"
            ] = "partial-arm-plus-cli"
        else:
            self.snapshot["metadata"]["scope"][
                "subscription_reconciliation"
            ] = "complete-arm-authoritative"
        return sorted(
            enabled,
            key=lambda item: (
                str(item["displayName"]).lower(),
                str(item["subscriptionId"]).lower(),
            ),
        )

    def _collect_management_groups(self) -> None:
        if self.explicit_subscription_scope:
            reason = (
                "Tenant-wide management-group enumeration was intentionally skipped because "
                "explicit subscriptions were selected. Inherited assignments and policies remain "
                "visible through atScope() at the selected subscription and child scopes; ancestry "
                "is read from the selected subscription container when available."
            )
            self.progress.emit(
                "Skipping tenant-wide management-group enumeration for explicit subscription scope"
            )
            self._source(
                "Management Groups",
                ",".join(sorted(self.selected_subscription_ids)),
                "SKIP",
                "scope-restricted://management-groups",
                utc_now(),
                complete=False,
                error=reason,
            )
            self._gap(
                "Management Groups",
                ",".join(sorted(self.selected_subscription_ids)),
                reason,
                "SCOPE_RESTRICTED",
            )
            return
        self.progress.emit("Enumerating accessible management groups")
        url = self._arm_url(
            "/providers/Microsoft.Management/managementGroups",
            {"api-version": "2020-05-01"},
        )
        result = self._paged(
            "Management Groups",
            f"/tenants/{self.tenant_id}",
            url,
        )
        self.snapshot["management_groups"] = result.items if result else []

    def _collect_inventory(self, subscriptions: list[str]) -> None:
        self.progress.emit(
            "Querying Azure Resource Graph for selected subscription containers and management-group ancestry"
        )
        subscription_containers = self._resource_graph(
            "Subscription Container Inventory",
            subscriptions,
            SUBSCRIPTION_QUERY,
        )
        if subscription_containers:
            self.snapshot["subscription_containers"] = subscription_containers.items
            containers_by_id = {
                str(item.get("subscriptionId") or item.get("name", "")).lower(): item
                for item in subscription_containers.items
            }
            for subscription in self.snapshot["subscriptions"]:
                container = containers_by_id.get(
                    str(subscription["subscriptionId"]).lower()
                )
                if container:
                    subscription["managementGroupAncestorsChain"] = (
                        container.get("properties", {}).get(
                            "managementGroupAncestorsChain", []
                        )
                        or []
                    )

        self.progress.emit("Querying Azure Resource Graph for AI and adjacent resources")
        inventory = self._resource_graph(
            "AI Resource Inventory",
            subscriptions,
            INVENTORY_QUERY,
        )
        if inventory:
            self.snapshot["resources"] = inventory.items

        self.progress.emit("Querying Azure Resource Graph for every accessible resource group")
        resource_groups = self._resource_graph(
            "Resource Group Inventory",
            subscriptions,
            RESOURCE_GROUP_QUERY,
        )
        if resource_groups:
            self.snapshot["resource_groups"] = resource_groups.items

        self.progress.emit(
            "Querying Azure Resource Graph for monitoring and linked-service dependencies"
        )
        dependencies = self._resource_graph(
            "AI Dependency Inventory",
            subscriptions,
            DEPENDENCY_QUERY,
        )
        if dependencies:
            self.snapshot["dependencies"] = dependencies.items

    def _collect_rbac(self) -> None:
        scopes = self._rbac_scopes()
        self.progress.emit(
            f"Collecting effective RBAC assignments across {len(scopes)} scope(s)"
        )
        assignments: dict[str, dict[str, Any]] = {}
        for index, scope in enumerate(scopes, start=1):
            self.progress.emit(f"RBAC scope {index}/{len(scopes)}: {scope}")
            url = self._arm_url(
                f"{scope}/providers/Microsoft.Authorization/roleAssignments",
                {
                    "api-version": AUTHORIZATION_API,
                    "$filter": "atScope()",
                },
            )
            result = self._paged("RBAC Assignments", scope, url)
            if not result:
                continue
            for assignment in result.items:
                assignment_id = str(assignment.get("id", "")).lower()
                if not assignment_id:
                    continue
                existing = assignments.setdefault(
                    assignment_id,
                    {**assignment, "observedAtScopes": []},
                )
                if scope not in existing["observedAtScopes"]:
                    existing["observedAtScopes"].append(scope)
        self.snapshot["role_assignments"] = list(assignments.values())

        definition_ids = sorted(
            {
                str(item.get("properties", {}).get("roleDefinitionId"))
                for item in assignments.values()
                if item.get("properties", {}).get("roleDefinitionId")
            },
            key=str.lower,
        )
        self.progress.emit(f"Resolving {len(definition_ids)} referenced role definition(s)")
        definitions: dict[str, dict[str, Any]] = {}
        for definition_id in definition_ids:
            url = self._arm_url(
                definition_id,
                {"api-version": AUTHORIZATION_API},
            )
            payload = self._get("RBAC Role Definitions", definition_id, url)
            if isinstance(payload, dict):
                definitions[definition_id.lower()] = payload
        self.snapshot["role_definitions"] = definitions

    def _collect_pim(self) -> None:
        privileged_scopes = sorted(
            {
                str(item.get("properties", {}).get("scope"))
                for item in self.snapshot["role_assignments"]
                if item.get("properties", {}).get("scope")
                and self._is_privileged_assignment(item)
            },
            key=str.lower,
        )
        if not privileged_scopes:
            return
        self.progress.emit(
            f"Inspecting PIM schedule and policy data for {len(privileged_scopes)} privileged scope(s)"
        )
        operations = (
            ("eligibility_instances", "roleEligibilityScheduleInstances"),
            ("assignment_instances", "roleAssignmentScheduleInstances"),
            ("policy_assignments", "roleManagementPolicyAssignments"),
        )
        for scope in privileged_scopes:
            if (
                self.explicit_subscription_scope
                and "/providers/microsoft.management/managementgroups/"
                in scope.lower()
            ):
                reason = (
                    "Management-group PIM details were not queried during explicit-subscription "
                    "scope. The inherited role assignment remains observed at the selected "
                    "subscription, but eligibility/activation controls at the parent scope are UNKNOWN."
                )
                self._source(
                    "PIM Management Group Scope",
                    scope,
                    "SKIP",
                    "scope-restricted://management-group-pim",
                    utc_now(),
                    complete=False,
                    error=reason,
                )
                self._gap(
                    "PIM Management Group Scope",
                    scope,
                    reason,
                    "SCOPE_RESTRICTED",
                )
                continue
            for bucket, operation in operations:
                parameters = {"api-version": PIM_API}
                if operation != "roleManagementPolicyAssignments":
                    parameters["$filter"] = "atScope()"
                url = self._arm_url(
                    f"{scope}/providers/Microsoft.Authorization/{operation}",
                    parameters,
                )
                result = self._paged(f"PIM {operation}", scope, url)
                if result:
                    self.snapshot["pim"][bucket].extend(result.items)

    def _collect_policy(self) -> None:
        scopes = self._policy_scopes()
        self.progress.emit(
            f"Collecting effective Azure Policy assignments and exemptions for {len(scopes)} AI-relevant scope(s)"
        )
        assignments: dict[str, dict[str, Any]] = {}
        exemptions: dict[str, dict[str, Any]] = {}
        for scope in scopes:
            assignment_url = self._arm_url(
                f"{scope}/providers/Microsoft.Authorization/policyAssignments",
                {
                    "api-version": POLICY_API,
                    "$filter": "atScope()",
                    "$expand": "LatestDefinitionVersion,EffectiveDefinitionVersion",
                },
            )
            assignment_result = self._paged("Azure Policy Assignments", scope, assignment_url)
            if assignment_result:
                for item in assignment_result.items:
                    item_id = str(item.get("id", "")).lower()
                    if item_id:
                        existing = assignments.setdefault(
                            item_id,
                            {**item, "observedAtScopes": []},
                        )
                        if scope not in existing["observedAtScopes"]:
                            existing["observedAtScopes"].append(scope)

            exemption_url = self._arm_url(
                f"{scope}/providers/Microsoft.Authorization/policyExemptions",
                {"api-version": POLICY_EXEMPTION_API},
            )
            exemption_result = self._paged("Azure Policy Exemptions", scope, exemption_url)
            if exemption_result:
                for item in exemption_result.items:
                    item_id = str(item.get("id", "")).lower()
                    if item_id:
                        existing = exemptions.setdefault(
                            item_id,
                            {**item, "observedAtScopes": []},
                        )
                        if scope not in existing["observedAtScopes"]:
                            existing["observedAtScopes"].append(scope)

        self.snapshot["policy"]["assignments"] = list(assignments.values())
        self.snapshot["policy"]["exemptions"] = list(exemptions.values())

        definitions: dict[str, dict[str, Any]] = {}
        definition_ids = {
            str(item.get("properties", {}).get("policyDefinitionId"))
            for item in assignments.values()
            if item.get("properties", {}).get("policyDefinitionId")
        }
        for definition_id in sorted(definition_ids, key=str.lower):
            payload = self._get(
                "Azure Policy Definitions",
                definition_id,
                self._arm_url(definition_id, {"api-version": POLICY_API}),
            )
            if isinstance(payload, dict):
                definitions[definition_id.lower()] = payload
                for member_id in self._policy_set_members(payload):
                    if member_id.lower() in definitions:
                        continue
                    member = self._get(
                        "Azure Policy Definitions",
                        member_id,
                        self._arm_url(member_id, {"api-version": POLICY_API}),
                    )
                    if isinstance(member, dict):
                        definitions[member_id.lower()] = member
        self.snapshot["policy"]["definitions"] = definitions
        policy_states = self._resource_graph(
            "Azure Policy States",
            [item["subscriptionId"] for item in self.snapshot["subscriptions"]],
            POLICY_STATES_QUERY,
        )
        if policy_states:
            self.snapshot["policy"]["states"] = policy_states.items

    def _collect_cost_monitor_defender(self) -> None:
        now = datetime.now(timezone.utc)
        start = now - timedelta(days=self.lookback_days)
        activity_filter = (
            f"eventTimestamp ge '{start.isoformat().replace('+00:00', 'Z')}' "
            f"and eventTimestamp le '{now.isoformat().replace('+00:00', 'Z')}'"
        )
        ai_resource_ids = [
            item["id"]
            for item in self.snapshot["resources"]
            if self._is_primary_ai_resource(item) and item.get("id")
        ]
        dependency_ids = sorted(self._linked_dependency_ids())
        diagnostic_targets = sorted(set(ai_resource_ids).union(dependency_ids))

        for subscription in self.snapshot["subscriptions"]:
            subscription_id = subscription["subscriptionId"]
            scope = f"/subscriptions/{subscription_id}"
            self.progress.emit(
                f"Collecting cost, monitoring, activity, and Defender configuration for {subscription_id}"
            )
            endpoints = (
                (
                    "budgets",
                    "Cost Budgets",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Consumption/budgets",
                        {"api-version": "2024-08-01"},
                    ),
                    self.snapshot["cost"]["budgets"],
                ),
                (
                    "scheduled_actions",
                    "Cost Anomaly Scheduled Actions",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.CostManagement/scheduledActions",
                        {"api-version": "2024-08-01"},
                    ),
                    self.snapshot["cost"]["scheduled_actions"],
                ),
                (
                    "alerts",
                    "Cost Management Alerts",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.CostManagement/alerts",
                        {"api-version": "2025-03-01"},
                    ),
                    self.snapshot["cost"]["alerts"],
                ),
                (
                    "action_groups",
                    "Monitor Action Groups",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Insights/actionGroups",
                        {"api-version": "2021-09-01"},
                    ),
                    self.snapshot["monitor"]["action_groups"],
                ),
                (
                    "activity_log_alerts",
                    "Activity Log Alerts",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Insights/activityLogAlerts",
                        {"api-version": "2020-10-01"},
                    ),
                    self.snapshot["monitor"]["activity_log_alerts"],
                ),
                (
                    "scheduled_query_rules",
                    "Scheduled Query Rules",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Insights/scheduledQueryRules",
                        {"api-version": "2023-12-01"},
                    ),
                    self.snapshot["monitor"]["scheduled_query_rules"],
                ),
                (
                    "activity_events",
                    "Azure Activity Log",
                    self._arm_url(
                        (
                            f"{scope}/providers/Microsoft.Insights/"
                            "eventtypes/management/values"
                        ),
                        {
                            "api-version": "2015-04-01",
                            "$filter": activity_filter,
                            "$select": (
                                "eventName,operationName,status,eventTimestamp,"
                                "correlationId,level,resourceId,resourceGroupName,"
                                "resourceProviderName,authorization,subStatus,"
                                "eventDataId"
                            ),
                        },
                    ),
                    self.snapshot["monitor"]["activity_events"],
                ),
                (
                    "assessments",
                    "Defender for Cloud Assessments",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Security/assessments",
                        {"api-version": "2020-01-01"},
                    ),
                    self.snapshot["defender"]["assessments"],
                ),
                (
                    "pricings",
                    "Defender for Cloud Plans",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Security/pricings",
                        {"api-version": "2024-01-01"},
                    ),
                    self.snapshot["defender"]["pricings"],
                ),
            )
            for _, component, url, target in endpoints:
                result = self._paged(component, scope, url)
                target[subscription_id] = result.items if result else None

            subscription_diagnostics = self._arm_url(
                f"{scope}/providers/Microsoft.Insights/diagnosticSettings",
                {"api-version": DIAGNOSTIC_API},
            )
            result = self._paged(
                "Subscription Activity Log Diagnostic Settings",
                scope,
                subscription_diagnostics,
            )
            self.snapshot["monitor"]["diagnostic_settings"][scope] = (
                result.items if result else None
            )
            self.snapshot["monitor"]["diagnostic_categories"][scope] = []

        self.progress.emit(
            f"Inspecting diagnostic settings and supported categories on {len(diagnostic_targets)} AI/dependency resource(s)"
        )
        for resource_id in diagnostic_targets:
            url = self._arm_url(
                f"{resource_id}/providers/Microsoft.Insights/diagnosticSettings",
                {"api-version": DIAGNOSTIC_API},
            )
            result = self._paged("AI Resource Diagnostic Settings", resource_id, url)
            self.snapshot["monitor"]["diagnostic_settings"][resource_id] = (
                result.items if result else None
            )
            category_url = self._arm_url(
                f"{resource_id}/providers/Microsoft.Insights/diagnosticSettingsCategories",
                {"api-version": DIAGNOSTIC_API},
            )
            categories = self._paged(
                "Diagnostic Settings Categories",
                resource_id,
                category_url,
            )
            self.snapshot["monitor"]["diagnostic_categories"][resource_id] = (
                categories.items if categories else None
            )

        self.snapshot["defender"]["resource_pricings"] = {}

    def _collect_sentinel(self) -> None:
        self.progress.emit(
            "Discovering Log Analytics workspaces, Microsoft Sentinel onboarding, connectors, and analytics rules"
        )
        sentinel = self.snapshot["sentinel"]
        workspace_resources = {
            str(item.get("id", "")).lower(): item
            for item in self.snapshot.get("dependencies", [])
            if str(item.get("type", "")).lower()
            == "microsoft.operationalinsights/workspaces"
            and item.get("id")
        }
        routes = []
        for source_id, settings in (
            self.snapshot.get("monitor", {}).get("diagnostic_settings", {}) or {}
        ).items():
            for setting in settings or []:
                workspace_id = (
                    setting.get("properties", {}).get("workspaceId")
                    if isinstance(setting, dict)
                    else None
                )
                if workspace_id:
                    routes.append(
                        {
                            "source_id": source_id,
                            "workspace_id": str(workspace_id),
                            "setting_id": setting.get("id"),
                        }
                    )
                    if self._resource_id_is_selected(str(workspace_id)):
                        workspace_resources.setdefault(str(workspace_id).lower(), {})
                    else:
                        reason = (
                            "The diagnostic setting targets a workspace outside the assessed "
                            "subscription set. The route is reported, but the external workspace "
                            "is not queried or credited as working."
                        )
                        self._source(
                            "Cross-subscription Log Analytics Route",
                            str(source_id),
                            "SKIP",
                            str(workspace_id),
                            utc_now(),
                            complete=False,
                            error=reason,
                        )
                        self._gap(
                            "Cross-subscription Log Analytics Route",
                            str(source_id),
                            reason,
                            "SCOPE_RESTRICTED",
                        )
        sentinel["routes"] = routes

        for workspace_id_lower, discovered in sorted(workspace_resources.items()):
            workspace_id = str(discovered.get("id") or workspace_id_lower)
            workspace = discovered
            if not workspace.get("properties", {}).get("customerId"):
                payload = self._get(
                    "Log Analytics Workspaces",
                    workspace_id,
                    self._arm_url(
                        workspace_id,
                        {"api-version": WORKSPACE_API},
                    ),
                )
                if isinstance(payload, dict):
                    workspace = payload
            sentinel["workspaces"][workspace_id] = _sanitize_sensitive(workspace)

            onboarding = self._paged(
                "Microsoft Sentinel Onboarding",
                workspace_id,
                self._arm_url(
                    (
                        f"{workspace_id}/providers/Microsoft.SecurityInsights/"
                        "onboardingStates"
                    ),
                    {"api-version": SENTINEL_API},
                ),
                not_found_is_empty=True,
            )
            sentinel["onboarding"][workspace_id] = (
                onboarding.items if onboarding else None
            )

            tables = self._paged(
                "Log Analytics Tables",
                workspace_id,
                self._arm_url(
                    f"{workspace_id}/tables",
                    {"api-version": TABLES_API},
                ),
            )
            sentinel["tables"][workspace_id] = tables.items if tables else None

            if onboarding and onboarding.items:
                connectors = self._paged(
                    "Microsoft Sentinel Data Connectors",
                    workspace_id,
                    self._arm_url(
                        (
                            f"{workspace_id}/providers/Microsoft.SecurityInsights/"
                            "dataConnectors"
                        ),
                        {"api-version": SENTINEL_API},
                    ),
                )
                sentinel["data_connectors"][workspace_id] = (
                    [_sanitize_sensitive(item) for item in connectors.items]
                    if connectors
                    else None
                )
                rules = self._paged(
                    "Microsoft Sentinel Analytics Rules",
                    workspace_id,
                    self._arm_url(
                        (
                            f"{workspace_id}/providers/Microsoft.SecurityInsights/"
                            "alertRules"
                        ),
                        {"api-version": SENTINEL_API},
                    ),
                )
                sentinel["alert_rules"][workspace_id] = (
                    [_sanitize_sentinel_rule(item) for item in rules.items]
                    if rules
                    else None
                )
            else:
                sentinel["data_connectors"][workspace_id] = []
                sentinel["alert_rules"][workspace_id] = []

            customer_id = str(
                workspace.get("properties", {}).get("customerId", "")
            )
            if not customer_id:
                self._gap(
                    "Log Analytics Query",
                    workspace_id,
                    "Workspace customerId was unavailable; ingestion and Sentinel health cannot be queried.",
                    "WORKSPACE_CUSTOMER_ID_UNAVAILABLE",
                )
                sentinel["ingestion"][workspace_id] = None
                sentinel["health"][workspace_id] = None
                continue

            table_names = {
                str(item.get("name"))
                for item in sentinel["tables"].get(workspace_id) or []
                if item.get("name")
            }
            ingestion_tables = sorted(
                table_names.intersection(
                    {
                        "AzureDiagnostics",
                        "AzureActivity",
                        "SigninLogs",
                        "AADNonInteractiveUserSignInLogs",
                        "AADServicePrincipalSignInLogs",
                        "AuditLogs",
                        "SecurityAlert",
                        "SecurityIncident",
                    }
                )
            )
            if ingestion_tables:
                sentinel["ingestion"][workspace_id] = self._log_query(
                    "Log Analytics Aggregate Ingestion",
                    workspace_id,
                    customer_id,
                    _ingestion_query(ingestion_tables, self.lookback_days),
                )
            else:
                sentinel["ingestion"][workspace_id] = []

            if "SentinelHealth" in table_names:
                sentinel["health"][workspace_id] = self._log_query(
                    "Microsoft Sentinel Health",
                    workspace_id,
                    customer_id,
                    _sentinel_health_query(self.lookback_days),
                )
            else:
                sentinel["health"][workspace_id] = None
                if onboarding and onboarding.items:
                    self._gap(
                        "Microsoft Sentinel Health",
                        workspace_id,
                        "SentinelHealth table was not present; connector and analytics rule execution health is unverified.",
                        "SENTINEL_HEALTH_UNAVAILABLE",
                    )

    def _collect_ai_details(self) -> None:
        accounts = [
            item
            for item in self.snapshot["resources"]
            if str(item.get("type", "")).lower() == "microsoft.cognitiveservices/accounts"
            and str(item.get("kind", "")).lower() in {"openai", "aiservices"}
        ]
        self.progress.emit(
            f"Inspecting model deployments and RAI policies for {len(accounts)} AI Services account(s)"
        )
        for account in accounts:
            resource_id = account["id"]
            deployments_url = self._arm_url(
                f"{resource_id}/deployments",
                {"api-version": COGNITIVE_API},
            )
            deployments = self._paged("AI Model Deployments", resource_id, deployments_url)
            self.snapshot["ai_details"]["deployments"][resource_id] = (
                deployments.items if deployments else None
            )

            rai_url = self._arm_url(
                f"{resource_id}/raiPolicies",
                {"api-version": COGNITIVE_API},
            )
            rai_policies = self._paged("AI RAI Policies", resource_id, rai_url)
            self.snapshot["ai_details"]["rai_policies"][resource_id] = (
                rai_policies.items if rai_policies else None
            )
        self._collect_apim_relationships()

    def _collect_apim_relationships(self) -> None:
        services = [
            item
            for item in self.snapshot["resources"]
            if str(item.get("type", "")).lower()
            == "microsoft.apimanagement/service"
        ]
        if not services:
            return
        endpoint_resources = self._known_ai_endpoint_resources()
        self.progress.emit(
            f"Inspecting sanitized API backend host relationships for {len(services)} API Management service(s)"
        )
        for service in services:
            resource_id = str(service.get("id", ""))
            source_start = len(self.snapshot["sources"])
            gap_start = len(self.snapshot["coverage_gaps"])
            result = self._paged(
                "API Management API Relationships",
                resource_id,
                self._arm_url(
                    f"{resource_id}/apis",
                    {"api-version": APIM_API},
                ),
            )
            self._sanitize_apim_relationship_records(
                source_start,
                gap_start,
                resource_id,
            )
            if result is None:
                self.snapshot["apim"]["relationships"][
                    _normalized_resource_id(resource_id)
                ] = {
                    "relationship_state": "UNREADABLE",
                    "matched_resource_ids": [],
                    "api_count_examined": 0,
                    "service_url_host_count": 0,
                    "complete": False,
                    "evidence_source": "Microsoft.ApiManagement/service/apis",
                }
                continue
            matched_resource_ids: set[str] = set()
            host_count = 0
            for api in result.items:
                service_url = (api.get("properties", {}) or {}).get(
                    "serviceUrl"
                )
                host = _safe_https_host(service_url)
                if not host:
                    continue
                host_count += 1
                matched_resource_ids.update(endpoint_resources.get(host, []))
            if matched_resource_ids:
                state = (
                    "DIRECT_AI_BACKEND_OBSERVED"
                    if result.complete
                    else "DIRECT_AI_BACKEND_PARTIAL"
                )
            elif result.complete:
                state = "UNRESOLVED"
            else:
                state = "PARTIAL_UNRESOLVED"
            self.snapshot["apim"]["relationships"][
                _normalized_resource_id(resource_id)
            ] = {
                "relationship_state": state,
                "matched_resource_ids": sorted(
                    matched_resource_ids,
                    key=str.lower,
                ),
                "api_count_examined": len(result.items),
                "service_url_host_count": host_count,
                "complete": result.complete,
                "evidence_source": "Microsoft.ApiManagement/service/apis",
            }

    def _sanitize_apim_relationship_records(
        self,
        source_start: int,
        gap_start: int,
        resource_id: str,
    ) -> None:
        for source in self.snapshot["sources"][source_start:]:
            if source.get("component") != (
                "API Management API Relationships"
            ):
                continue
            source["url"] = f"{resource_id}/apis"
            if source.get("error"):
                source["error"] = (
                    "API Management API relationship read did not complete; "
                    "raw provider response was not retained."
                )
        for gap in self.snapshot["coverage_gaps"][gap_start:]:
            if gap.get("component") != "API Management API Relationships":
                continue
            gap["reason"] = (
                "API Management API relationship read did not complete; "
                "raw provider response was not retained."
            )

    def _known_ai_endpoint_resources(self) -> dict[str, set[str]]:
        candidates_by_host: dict[str, set[str]] = {}
        for resource in self.snapshot.get("resources", []):
            if not self._is_primary_ai_resource(resource):
                continue
            resource_type = str(resource.get("type", "")).lower()
            if resource_type not in {
                "microsoft.cognitiveservices/accounts",
                "microsoft.search/searchservices",
            }:
                continue
            resource_id = str(resource.get("id", ""))
            properties = resource.get("properties", {}) or {}
            candidates: list[Any] = [
                properties.get("endpoint"),
                properties.get("endpointUrl"),
            ]
            endpoints = properties.get("endpoints")
            if isinstance(endpoints, dict):
                candidates.extend(endpoints.values())
            for candidate in candidates:
                if isinstance(candidate, dict):
                    candidate = candidate.get("endpoint") or candidate.get(
                        "url"
                    )
                host = _safe_https_host(candidate)
                if host and _resource_specific_ai_endpoint_host(
                    resource_type,
                    host,
                ):
                    candidates_by_host.setdefault(host, set()).add(resource_id)
        return {
            host: resource_ids
            for host, resource_ids in candidates_by_host.items()
            if len(resource_ids) == 1
        }

    def _collect_graph(self) -> None:
        graph = self.client.profile.graph_endpoint
        tenant_scope = f"/tenants/{self.tenant_id}"
        self.progress.emit(
            "Inspecting Microsoft Entra Conditional Access, risk, and privileged sign-in metadata"
        )
        ca_result = self._paged(
            "Graph Conditional Access",
            tenant_scope,
            f"{graph}/v1.0/identity/conditionalAccess/policies",
        )
        self.snapshot["graph"]["conditional_access"] = ca_result.items if ca_result else None

        risky_result = self._paged(
            "Graph Risky Users",
            tenant_scope,
            f"{graph}/v1.0/identityProtection/riskyUsers",
        )
        self.snapshot["graph"]["risky_users"] = risky_result.items if risky_result else None

        privileged_users = sorted(
            {
                str(item.get("properties", {}).get("principalId"))
                for item in self.snapshot["role_assignments"]
                if str(item.get("properties", {}).get("principalType", "")).lower() == "user"
                and item.get("properties", {}).get("principalId")
                and self._is_privileged_assignment(item)
            }
        )
        privileged_groups = sorted(
            {
                str(item.get("properties", {}).get("principalId"))
                for item in self.snapshot["role_assignments"]
                if str(item.get("properties", {}).get("principalType", "")).lower()
                == "group"
                and item.get("properties", {}).get("principalId")
                and self._is_privileged_assignment(item)
            }
        )
        for group_id in privileged_groups:
            members_url = (
                f"{graph}/v1.0/groups/{quote(group_id, safe='')}/"
                "transitiveMembers/microsoft.graph.user?"
                + urlencode({"$select": "id,displayName,userPrincipalName"})
            )
            members = self._paged(
                "Graph Privileged Group Membership",
                group_id,
                members_url,
            )
            self.snapshot["graph"]["group_members"][group_id] = (
                members.items if members else None
            )
            if members:
                privileged_users.extend(
                    str(item.get("id"))
                    for item in members.items
                    if item.get("id")
                )
        privileged_users = sorted(set(privileged_users))
        if not privileged_users:
            return

        start = (
            datetime.now(timezone.utc) - timedelta(days=self.lookback_days)
        ).isoformat().replace("+00:00", "Z")
        for index, principal_id in enumerate(privileged_users, start=1):
            self.progress.emit(
                f"Graph privileged identity {index}/{len(privileged_users)}: {principal_id}"
            )
            object_url = (
                f"{graph}/v1.0/directoryObjects/{quote(principal_id, safe='')}"
                "?$select=id,displayName,userPrincipalName"
            )
            payload = self._get(
                "Graph Directory Objects",
                principal_id,
                object_url,
            )
            if isinstance(payload, dict):
                self.snapshot["graph"]["objects"][principal_id] = payload

            sign_in_url = (
                f"{graph}/v1.0/auditLogs/signIns?"
                + urlencode(
                    {
                        "$filter": (
                            f"userId eq '{principal_id}' and createdDateTime ge {start}"
                        ),
                        "$select": (
                            "id,createdDateTime,userId,userPrincipalName,appDisplayName,"
                            "ipAddress,clientAppUsed,conditionalAccessStatus,riskLevelDuringSignIn,"
                            "riskState,status,deviceDetail,appliedConditionalAccessPolicies"
                        ),
                    }
                )
            )
            sign_ins = self._paged("Graph Privileged Sign-ins", principal_id, sign_in_url)
            if sign_ins:
                self.snapshot["graph"]["sign_ins"].extend(sign_ins.items)

            registration_url = (
                f"{graph}/v1.0/reports/authenticationMethods/userRegistrationDetails?"
                + urlencode({"$filter": f"id eq '{principal_id}'"})
            )
            registration = self._paged(
                "Graph Authentication Registration",
                principal_id,
                registration_url,
            )
            if registration:
                self.snapshot["graph"]["registrations"].extend(registration.items)

    def _get(self, component: str, scope: str, url: str) -> Any | None:
        collected_at = utc_now()
        try:
            payload = self.client.request_json("GET", url, self.tenant_id)
        except AzureRequestError as exc:
            self._source(
                component,
                scope,
                "GET",
                url,
                collected_at,
                complete=False,
                error=str(exc),
            )
            self._gap(
                component,
                scope,
                str(exc),
                exc.code or _status_code(exc.status),
                http_status=exc.status,
            )
            return None
        self._source(
            component,
            scope,
            "GET",
            url,
            collected_at,
            complete=True,
            item_count=1,
        )
        return payload

    def _paged(
        self,
        component: str,
        scope: str,
        url: str,
        *,
        not_found_is_empty: bool = False,
    ) -> PagedResult | None:
        collected_at = utc_now()
        try:
            result = self.client.get_paginated(url, self.tenant_id)
        except AzureRequestError as exc:
            if not_found_is_empty and exc.status == 404:
                result = PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                    requests=[url],
                )
                self._source(
                    component,
                    scope,
                    "GET",
                    url,
                    collected_at,
                    complete=True,
                    item_count=0,
                    page_count=1,
                )
                return result
            self._source(
                component,
                scope,
                "GET",
                url,
                collected_at,
                complete=False,
                error=str(exc),
            )
            self._gap(
                component,
                scope,
                str(exc),
                exc.code or _status_code(exc.status),
                http_status=exc.status,
            )
            return None
        self._source(
            component,
            scope,
            "GET",
            url,
            collected_at,
            complete=result.complete,
            item_count=len(result.items),
            page_count=result.pages,
            error=result.error,
        )
        if not result.complete:
            self._gap(
                component,
                scope,
                result.error or "Pagination did not complete",
                result.error_code or "PARTIAL_PAGINATION",
                http_status=result.error_status,
            )
        return result

    def _resource_graph(
        self,
        component: str,
        subscriptions: list[str],
        query: str,
    ) -> PagedResult | None:
        collected_at = utc_now()
        scope = ",".join(subscriptions)
        url = (
            f"{self.client.profile.resource_manager}/providers/"
            f"Microsoft.ResourceGraph/resources?api-version={RESOURCE_GRAPH_API}"
        )
        try:
            result = self.client.query_resource_graph(
                self.tenant_id,
                subscriptions,
                query,
            )
        except AzureRequestError as exc:
            self._source(
                component,
                scope,
                "POST",
                url,
                collected_at,
                complete=False,
                error=str(exc),
            )
            self._gap(
                component,
                scope,
                str(exc),
                exc.code or _status_code(exc.status),
                http_status=exc.status,
            )
            return None
        self._source(
            component,
            scope,
            "POST",
            url,
            collected_at,
            complete=result.complete,
            item_count=len(result.items),
            page_count=result.pages,
            error=result.error,
        )
        if not result.complete:
            self._gap(
                component,
                scope,
                result.error or "Resource Graph pagination did not complete",
                result.error_code or "PARTIAL_PAGINATION",
                http_status=result.error_status,
            )
        return result

    def _rbac_scopes(self) -> list[str]:
        scopes = {
            str(item.get("id"))
            for item in self.snapshot["management_groups"]
            if item.get("id")
        }
        scopes.update(
            f"/subscriptions/{item['subscriptionId']}"
            for item in self.snapshot["subscriptions"]
        )
        scopes.update(
            str(item.get("id"))
            for item in self.snapshot["resource_groups"]
            if item.get("id")
        )
        scopes.update(
            str(item.get("id"))
            for item in self.snapshot.get("resources", [])
            if self._is_primary_ai_resource(item) and item.get("id")
        )
        scopes.update(self._linked_dependency_ids())
        return sorted(scopes, key=str.lower)

    def _policy_scopes(self) -> list[str]:
        scopes = {
            str(item.get("id"))
            for item in self.snapshot["management_groups"]
            if item.get("id")
        }
        scopes.update(
            f"/subscriptions/{item['subscriptionId']}"
            for item in self.snapshot["subscriptions"]
        )
        ai_resource_groups = {
            _resource_group_scope(item.get("id", ""))
            for item in self.snapshot["resources"]
            if self._is_primary_ai_resource(item)
        }
        scopes.update(scope for scope in ai_resource_groups if scope)
        return sorted(scopes, key=str.lower)

    def _is_primary_ai_resource(self, resource: dict[str, Any]) -> bool:
        return str(resource.get("type", "")).lower() in AI_PRIMARY_TYPES

    def _resource_id_is_selected(self, resource_id: str) -> bool:
        match = re.search(
            r"/subscriptions/([^/?]+)",
            resource_id,
            flags=re.IGNORECASE,
        )
        return (
            match is None
            or match.group(1).lower() in self.selected_subscription_ids
        )

    def _linked_dependency_ids(self) -> set[str]:
        dependency_ids = {
            str(item.get("id", "")).lower(): str(item.get("id"))
            for item in self.snapshot.get("dependencies", [])
            if item.get("id")
        }
        linked: set[str] = set()
        for resource in self.snapshot.get("resources", []):
            if not self._is_primary_ai_resource(resource):
                continue
            properties = resource.get("properties", {}) or {}
            for key in (
                "storageAccount",
                "keyVault",
                "containerRegistry",
                "applicationInsights",
            ):
                value = properties.get(key)
                if isinstance(value, str) and value.lower() in dependency_ids:
                    linked.add(dependency_ids[value.lower()])
        return linked

    def _is_privileged_assignment(self, assignment: dict[str, Any]) -> bool:
        role_id = str(
            assignment.get("properties", {}).get("roleDefinitionId", "")
        ).lower()
        definition = self.snapshot.get("role_definitions", {}).get(role_id, {})
        properties = definition.get("properties", {})
        role_name = str(properties.get("roleName", "")).lower()
        if role_name in {
            "owner",
            "contributor",
            "user access administrator",
            "role based access control administrator",
        }:
            return True
        for permission in properties.get("permissions", []) or []:
            actions = {str(item).lower() for item in permission.get("actions", []) or []}
            if "*" in actions:
                return True
            if any(
                action in actions
                for action in {
                    "microsoft.authorization/roleassignments/write",
                    "microsoft.authorization/roledefinitions/write",
                    "microsoft.authorization/policyassignments/write",
                }
            ):
                return True
        return False

    @staticmethod
    def _policy_set_members(payload: dict[str, Any]) -> Iterable[str]:
        resource_type = str(payload.get("type", "")).lower()
        if not resource_type.endswith("/policysetdefinitions"):
            return []
        return [
            str(item["policyDefinitionId"])
            for item in payload.get("properties", {}).get("policyDefinitions", []) or []
            if item.get("policyDefinitionId")
        ]

    def _arm_url(self, path: str, parameters: dict[str, str]) -> str:
        normalized_path = path if path.startswith("/") else f"/{path}"
        return (
            f"{self.client.profile.resource_manager}{normalized_path}?"
            + urlencode(parameters)
        )

    def _gap(
        self,
        component: str,
        scope: str,
        reason: str,
        error_code: str | None,
        *,
        http_status: int | None = None,
    ) -> None:
        self.snapshot["coverage_gaps"].append(
            {
                "component": component,
                "scope": scope,
                "reason": reason,
                "error_code": error_code,
                "http_status": http_status,
                "status": ControlStatus.UNKNOWN.value,
                "collected_at": utc_now(),
            }
        )

    def _source(
        self,
        component: str,
        scope: str,
        method: str,
        url: str,
        collected_at: str,
        *,
        complete: bool,
        item_count: int = 0,
        page_count: int = 1,
        error: str | None = None,
    ) -> None:
        self.snapshot["sources"].append(
            {
                "component": component,
                "scope": scope,
                "method": method,
                "url": redact_url(url),
                "collected_at": collected_at,
                "complete": complete,
                "item_count": item_count,
                "page_count": page_count,
                "error": error,
            }
        )

    def _log_query(
        self,
        component: str,
        workspace_id: str,
        customer_id: str,
        query: str,
    ) -> list[dict[str, Any]] | None:
        collected_at = utc_now()
        endpoint = self.client.profile.log_analytics_endpoint
        url = (
            f"{endpoint}/v1/workspaces/{customer_id}/query"
            if endpoint
            else "unsupported://log-analytics"
        )
        try:
            rows = self.client.query_log_analytics(
                customer_id,
                self.tenant_id,
                query,
            )
        except AzureRequestError as exc:
            self._source(
                component,
                workspace_id,
                "POST",
                url,
                collected_at,
                complete=False,
                error=str(exc),
            )
            self._gap(
                component,
                workspace_id,
                str(exc),
                exc.code or _status_code(exc.status),
                http_status=exc.status,
            )
            return None
        self._source(
            component,
            workspace_id,
            "POST",
            url,
            collected_at,
            complete=True,
            item_count=len(rows),
        )
        return rows


def _resource_group_scope(resource_id: str) -> str | None:
    parts = resource_id.strip("/").split("/")
    lowered = [part.lower() for part in parts]
    if "resourcegroups" not in lowered:
        return None
    index = lowered.index("resourcegroups")
    if index + 1 >= len(parts):
        return None
    return "/" + "/".join(parts[: index + 2])


def _normalized_resource_id(value: Any) -> str:
    return str(value or "").strip().rstrip("/").lower()


def _safe_https_host(value: Any) -> str | None:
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


def _resource_specific_ai_endpoint_host(
    resource_type: str,
    host: str,
) -> bool:
    lowered = host.lower().rstrip(".")
    suffixes = (
        (
            ".openai.azure.com",
            ".openai.azure.us",
            ".openai.azure.cn",
            ".cognitiveservices.azure.com",
            ".cognitiveservices.azure.us",
            ".cognitiveservices.azure.cn",
            ".services.ai.azure.com",
            ".services.ai.azure.us",
            ".services.ai.azure.cn",
        )
        if resource_type == "microsoft.cognitiveservices/accounts"
        else (
            ".search.windows.net",
            ".search.azure.us",
            ".search.azure.cn",
        )
        if resource_type == "microsoft.search/searchservices"
        else ()
    )
    return any(
        lowered.endswith(suffix)
        and len(lowered) > len(suffix)
        and lowered[: -len(suffix)].rstrip(".")
        for suffix in suffixes
    )


def _status_code(status: int | None) -> str | None:
    return f"HTTP_{status}" if status is not None else None


def _sanitize_sensitive(value: Any) -> Any:
    sensitive_terms = (
        "secret",
        "password",
        "token",
        "connectionstring",
        "authorizationkey",
        "accesskey",
        "apikey",
        "authcode",
    )
    if isinstance(value, dict):
        sanitized = {}
        for key, item in value.items():
            lowered = str(key).replace("_", "").lower()
            if any(term in lowered for term in sensitive_terms):
                sanitized[key] = "<redacted>"
            else:
                sanitized[key] = _sanitize_sensitive(item)
        return sanitized
    if isinstance(value, list):
        return [_sanitize_sensitive(item) for item in value]
    return value


def _sanitize_sentinel_rule(rule: dict[str, Any]) -> dict[str, Any]:
    sanitized = _sanitize_sensitive(rule)
    if isinstance(sanitized, dict):
        properties = sanitized.get("properties")
        if isinstance(properties, dict):
            properties.pop("query", None)
            properties.pop("customDetails", None)
            properties.pop("alertDetailsOverride", None)
    return sanitized


def _ingestion_query(tables: list[str], lookback_days: int) -> str:
    table_list = ", ".join(tables)
    return f"""
union isfuzzy=true withsource=SourceTable {table_list}
| where TimeGenerated >= ago({lookback_days}d)
| extend SourceResourceId = tostring(column_ifexists("_ResourceId", "")),
         EventCategory = tostring(column_ifexists("Category", column_ifexists("CategoryValue", "")))
| summarize EventCount=count(),
            LastEvent=max(TimeGenerated),
            LastArrival=max(ingestion_time())
  by SourceTable, SourceResourceId, EventCategory
| order by SourceTable asc, SourceResourceId asc
""".strip()


def _sentinel_health_query(lookback_days: int) -> str:
    return f"""
SentinelHealth
| where TimeGenerated >= ago({lookback_days}d)
| extend ResourceType=tostring(column_ifexists("SentinelResourceType", "")),
         ResourceKind=tostring(column_ifexists("SentinelResourceKind", "")),
         ResourceName=tostring(column_ifexists("SentinelResourceName", "")),
         ResourceId=tostring(column_ifexists("SentinelResourceId", "")),
         Operation=tostring(column_ifexists("OperationName", "")),
         HealthStatus=tostring(column_ifexists("Status", ""))
| summarize EventCount=count(),
            FailureCount=countif(HealthStatus !in~ ("Success", "Informational")),
            LastEvent=max(TimeGenerated),
            LastFailure=maxif(TimeGenerated, HealthStatus !in~ ("Success", "Informational"))
  by ResourceType, ResourceKind, ResourceName, ResourceId, Operation
| order by ResourceType asc, ResourceName asc
""".strip()
