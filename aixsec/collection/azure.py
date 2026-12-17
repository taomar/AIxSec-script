from __future__ import annotations

import math
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, TypeVar
from urllib.parse import quote, urlencode, urlsplit

from ..assessment.models import ControlStatus, __version__, utc_now
from ..permissions import (
    pim_activation_rule_kind,
    role_definition_decision,
)
from ..progress import ProgressReporter
from .safety import redact_url
from .transport import (
    AzCli,
    AzureCliError,
    AzureHttpClient,
    AzureRequestError,
    LogAnalyticsQueryResult,
    PagedResult,
    TokenProvider,
)

T = TypeVar("T")
R = TypeVar("R")

RESOURCE_GRAPH_API = "2022-10-01"
AUTHORIZATION_API = "2022-04-01"
PIM_API = "2020-10-01"
POLICY_API = "2023-04-01"
POLICY_EXEMPTION_API = "2022-07-01-preview"
COGNITIVE_API = "2024-10-01"
FOUNDRY_API = "2025-06-01"
SEARCH_API = "2025-05-01"
DIAGNOSTIC_API = "2021-05-01-preview"
ENTRA_DIAGNOSTIC_API = "2017-04-01"
SENTINEL_API = "2024-03-01"
WORKSPACE_API = "2023-09-01"
TABLES_API = "2025-02-01"
APIM_API = "2024-05-01"
DATA_EXPORT_API = "2025-07-01"
METRICS_API = "2023-10-01"
DEFAULT_WORKERS = 16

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

RESOURCE_DIAGNOSTIC_TABLES = {
    "AzureDiagnostics",
    "AzureActivity",
    "APIMDevPortalAuditDiagnosticLog",
    "ApiManagementGatewayLlmLog",
    "ApiManagementGatewayLogs",
    "ApiManagementGatewayMCPLog",
    "ApiManagementWebSocketConnectionLogs",
    "AmlOnlineEndpointConsoleLog",
    "AmlOnlineEndpointEventLog",
    "AmlOnlineEndpointTrafficLog",
}

ENTRA_LOG_TABLES = {
    "SigninLogs",
    "AADNonInteractiveUserSignInLogs",
    "AADServicePrincipalSignInLogs",
    "AADManagedIdentitySignInLogs",
    "AuditLogs",
}

APPLICATION_INSIGHTS_TABLES = {
    "AppDependencies",
    "AppRequests",
    "AppTraces",
    "AppExceptions",
    "AppEvents",
}

MONITORED_SECURITY_TABLES = {
    *RESOURCE_DIAGNOSTIC_TABLES,
    *ENTRA_LOG_TABLES,
    *APPLICATION_INSIGHTS_TABLES,
    "AppGenAIContent",
    "SentinelHealth",
    "SecurityAlert",
    "SecurityIncident",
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


def _casefold_unique(values: Iterable[str]) -> list[str]:
    retained: dict[str, str] = {}
    for value in sorted(
        (str(item) for item in values if str(item)),
        key=lambda item: (item.lower(), item),
    ):
        retained.setdefault(value.lower(), value)
    return list(retained.values())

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

FOUNDRY_CONNECTION_QUERY = r"""
CognitiveServicesResources
| where type in~ (
    'microsoft.cognitiveservices/accounts/connections',
    'microsoft.cognitiveservices/accounts/projects/connections'
  )
| where tostring(properties.category) =~ 'AppInsights'
| project id, name, type, subscriptionId, resourceGroup,
          category=tostring(properties.category),
          isSharedToAll=tobool(properties.isSharedToAll),
          appInsightsResourceId=tostring(properties.metadata.ResourceId)
| order by id asc
""".strip()

APP_INSIGHTS_COMPONENT_QUERY = r"""
Resources
| where type =~ 'microsoft.insights/components'
| project id, name, type, location, subscriptionId, resourceGroup,
          workspaceResourceId=tostring(properties.WorkspaceResourceId),
          publicNetworkAccessForIngestion=tostring(properties.publicNetworkAccessForIngestion),
          publicNetworkAccessForQuery=tostring(properties.publicNetworkAccessForQuery),
          ingestionMode=tostring(properties.IngestionMode)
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
        workers: int = DEFAULT_WORKERS,
        cli: AzCli | None = None,
    ) -> None:
        if lookback_days <= 0:
            raise ValueError("lookback_days must be positive")
        if workers <= 0:
            raise ValueError("workers must be positive")
        self.progress = progress
        self.request_timeout = request_timeout
        self.max_retries = max_retries
        self.lookback_days = lookback_days
        self.include_graph = include_graph
        self.workers = workers
        self.cli = cli or AzCli(default_timeout=request_timeout)
        self.snapshot: dict[str, Any] = {}
        self._telemetry_lock = threading.RLock()
        self.client: AzureHttpClient
        self.tenant_id: str

    def collect(
        self,
        *,
        subscription_selectors: list[str] | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        selectors = subscription_selectors or []
        with self.progress.phase(
            "Discovering active tenant and subscriptions",
            workers=1,
        ):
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
                activity=self.progress.activity,
            )
            self.explicit_subscription_scope = bool(selectors)
            cli_candidates = self.cli.run_json(
                ["account", "list", "--all"]
            )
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

        with self.progress.phase(
            "Confirming readable subscription scope",
            workers=1,
        ):
            subscriptions = self._confirm_subscriptions(subscriptions)
        for subscription in subscriptions:
            subscription["selectionReason"] = (
                "requested"
                if self.explicit_subscription_scope
                else "all-accessible-enabled"
            )
        self.snapshot["metadata"]["scope"][
            "requested_subscription_ids"
        ] = [
            str(item.get("subscriptionId"))
            for item in subscriptions
            if item.get("subscriptionId")
        ]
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
            self.snapshot["metadata"]["scope"]["coverage_only"] = True
            self._finalize_snapshot_order()
            return self.snapshot

        inventory_precollected = False
        if self.explicit_subscription_scope:
            subscriptions = self._expand_linked_subscriptions(subscriptions)
            self.snapshot["subscriptions"] = subscriptions
            self.selected_subscription_ids = {
                str(item["subscriptionId"]).lower()
                for item in subscriptions
            }
            self.snapshot["metadata"]["scope"][
                "assessed_subscription_count"
            ] = len(subscriptions)
            inventory_precollected = True

        subscription_ids = [item["subscriptionId"] for item in subscriptions]
        base_scope_count = sum(
            item.get("selectionReason")
            in {"requested", "all-accessible-enabled"}
            for item in subscriptions
        )
        self.progress.emit(
            f"Scanning {len(subscription_ids)} accessible enabled subscription(s) "
            f"({base_scope_count} {'requested' if self.explicit_subscription_scope else 'discovered'}, "
            f"{sum(item.get('selectionReason') == 'linked-diagnostic-destination' for item in subscriptions)} linked)"
        )
        self._collect_management_groups()
        if not inventory_precollected:
            self._collect_inventory(subscription_ids)
        self._collect_foundry_observability(subscription_ids)
        self._collect_entra_diagnostics()
        self._collect_rbac()
        self._collect_pim()
        self._collect_policy()
        self._collect_cost_monitor_defender()
        self._collect_sentinel()
        self._collect_ai_details()
        if self.include_graph:
            try:
                self._collect_graph()
            except AzureCliError:
                self._record_graph_cli_unavailable()
        else:
            self.snapshot["graph"].update(
                {
                    "conditional_access": None,
                    "risky_users": None,
                    "objects": {},
                    "group_members": {},
                    "sign_ins": None,
                    "registrations": None,
                    "registration_report": {
                        "attempted": False,
                        "state": "SKIPPED",
                        "complete": False,
                    },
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
        self._finalize_snapshot_order()
        return self.snapshot

    def _finalize_snapshot_order(self) -> None:
        self.snapshot["sources"] = sorted(
            self.snapshot.get("sources", []),
            key=lambda item: (
                str(item.get("component", "")).lower(),
                str(item.get("scope", "")).lower(),
                str(item.get("method", "")).lower(),
                str(item.get("url", "")).lower(),
            ),
        )
        self.snapshot["coverage_gaps"] = sorted(
            self.snapshot.get("coverage_gaps", []),
            key=lambda item: (
                str(item.get("component", "")).lower(),
                str(item.get("scope", "")).lower(),
                str(item.get("error_code", "")).lower(),
                str(item.get("reason", "")).lower(),
            ),
        )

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
                "collection_workers": self.workers,
                "active_subscription_preserved": True,
                "scope": {
                    "mode": "explicit" if selectors else "all-accessible-enabled",
                    "requested_selectors": selectors,
                    "requested_subscription_ids": [
                        str(item.get("subscriptionId"))
                        for item in subscriptions
                        if item.get("subscriptionId")
                    ],
                    "automatically_included_subscriptions": [],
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
                "entra_diagnostic_settings": None,
                "entra_diagnostic_categories": None,
                "entra_routes": [],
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
            "ai_details": {
                "deployments": {},
                "rai_policies": {},
                "account_connections": {},
                "project_connections": {},
                "app_insights_components": {},
                "app_insights_links": [],
                "app_insights_connection_issues": [],
            },
            "apim": {"relationships": {}},
            "sentinel": {
                "workspaces": {},
                "routes": [],
                "onboarding": {},
                "data_connectors": {},
                "alert_rules": {},
                "tables": {},
                "ingestion": {},
                "entra_ingestion": {},
                "app_insights_ingestion": {},
                "ingestion_skipped_tables": {},
                "health": {},
                "data_exports": {},
                "export_metrics": {},
            },
            "linked_workspace_decisions": {},
            "graph": {
                "conditional_access": [],
                "risky_users": [],
                "objects": {},
                "group_members": {},
                "sign_ins": [],
                "registrations": [],
                "registration_report": None,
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
        url = self._arm_url(
            "/providers/Microsoft.Management/managementGroups",
            {"api-version": "2020-05-01"},
        )
        with self.progress.phase(
            "Enumerating accessible management groups",
            workers=1,
        ):
            result = self._paged(
                "Management Groups",
                f"/tenants/{self.tenant_id}",
                url,
            )
        self.snapshot["management_groups"] = result.items if result else []

    def _collect_inventory(
        self,
        subscriptions: list[str],
        *,
        merge: bool = False,
    ) -> None:
        self.progress.emit(
            "Querying Azure Resource Graph for selected subscription containers and management-group ancestry"
        )
        subscription_containers = self._resource_graph(
            "Subscription Container Inventory",
            subscriptions,
            SUBSCRIPTION_QUERY,
        )
        if subscription_containers:
            self.snapshot["subscription_containers"] = (
                _merge_resource_records(
                    self.snapshot["subscription_containers"],
                    subscription_containers.items,
                )
                if merge
                else subscription_containers.items
            )
            containers_by_id = {
                str(item.get("subscriptionId") or item.get("name", "")).lower(): item
                for item in self.snapshot["subscription_containers"]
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
            self.snapshot["resources"] = (
                _merge_resource_records(
                    self.snapshot["resources"],
                    inventory.items,
                )
                if merge
                else inventory.items
            )
        self._collect_account_projects(subscriptions)

        self.progress.emit("Querying Azure Resource Graph for every accessible resource group")
        resource_groups = self._resource_graph(
            "Resource Group Inventory",
            subscriptions,
            RESOURCE_GROUP_QUERY,
        )
        if resource_groups:
            self.snapshot["resource_groups"] = (
                _merge_resource_records(
                    self.snapshot["resource_groups"],
                    resource_groups.items,
                )
                if merge
                else resource_groups.items
            )

        self.progress.emit(
            "Querying Azure Resource Graph for monitoring and linked-service dependencies"
        )
        dependencies = self._resource_graph(
            "AI Dependency Inventory",
            subscriptions,
            DEPENDENCY_QUERY,
        )
        if dependencies:
            self.snapshot["dependencies"] = (
                _merge_resource_records(
                    self.snapshot["dependencies"],
                    dependencies.items,
                )
                if merge
                else dependencies.items
            )

    def _collect_account_projects(
        self,
        subscription_ids: list[str],
    ) -> None:
        batch_ids = {str(item).lower() for item in subscription_ids}
        accounts = [
            item
            for item in self.snapshot.get("resources", [])
            if str(item.get("type", "")).lower()
            == "microsoft.cognitiveservices/accounts"
            and str(item.get("kind", "")).lower() == "aiservices"
            and str(item.get("subscriptionId", "")).lower() in batch_ids
            and item.get("id")
        ]
        if not accounts:
            return
        self.progress.emit(
            f"Enumerating Foundry projects for {len(accounts)} project-capable account(s)"
        )

        def collect_projects(
            account: dict[str, Any],
        ) -> tuple[dict[str, Any], PagedResult | None]:
            account_id = str(account["id"])
            return account, self._paged(
                "Foundry Projects",
                account_id,
                self._arm_url(
                    f"{account_id}/projects",
                    {"api-version": FOUNDRY_API},
                ),
            )

        discovered: list[dict[str, Any]] = []
        for account, result in self._parallel_map(
            "Foundry project reads",
            accounts,
            collect_projects,
            succeeded=lambda item: item[1] is not None and item[1].complete,
        ):
            if result is None:
                continue
            for project in result.items:
                project_id = str(project.get("id") or "")
                if not project_id:
                    continue
                discovered.append(
                    {
                        **project,
                        "type": (
                            project.get("type")
                            or "Microsoft.CognitiveServices/accounts/projects"
                        ),
                        "subscriptionId": (
                            project.get("subscriptionId")
                            or account.get("subscriptionId")
                        ),
                        "resourceGroup": (
                            project.get("resourceGroup")
                            or account.get("resourceGroup")
                        ),
                        "parentAccountId": account.get("id"),
                    }
                )
        if discovered:
            self.snapshot["resources"] = _merge_resource_records(
                self.snapshot["resources"],
                discovered,
            )

    def _collect_foundry_observability(
        self,
        subscription_ids: list[str],
    ) -> None:
        self.progress.emit(
            "Inspecting safe Foundry Application Insights connection metadata"
        )
        connections = self._resource_graph(
            "Foundry App Insights Connections",
            subscription_ids,
            FOUNDRY_CONNECTION_QUERY,
        )
        connection_items = connections.items if connections else []
        account_connections = self.snapshot["ai_details"][
            "account_connections"
        ]
        project_connections = self.snapshot["ai_details"][
            "project_connections"
        ]
        sanitized_connections: list[dict[str, Any]] = []
        connection_issues: list[dict[str, Any]] = []
        selected_ids = {
            str(subscription_id).lower()
            for subscription_id in subscription_ids
        }
        for item in connection_items:
            if not isinstance(item, dict):
                continue
            parsed_scope = _parse_foundry_connection_scope(
                str(item.get("id") or ""),
                str(item.get("type") or ""),
            )
            if (
                parsed_scope is None
                or parsed_scope[1].lower() not in selected_ids
            ):
                continue
            connection = _sanitize_foundry_app_insights_connection(item)
            if connection is None:
                issue = _foundry_app_insights_connection_issue(item)
                if issue is not None:
                    connection_issues.append(issue)
                continue
            connection_id = str(connection.get("id") or "")
            scope_id = _connection_parent_scope(connection_id)
            scope_subscription_id = _resource_subscription_id(
                scope_id or ""
            )
            if (
                not connection_id
                or not scope_id
                or not scope_subscription_id
                or scope_subscription_id.lower() not in selected_ids
            ):
                continue
            sanitized_connections.append(connection)
            target = (
                project_connections
                if "/projects/" in scope_id.lower()
                else account_connections
            )
            target.setdefault(scope_id, []).append(connection)
        self.snapshot["ai_details"][
            "app_insights_connection_issues"
        ] = connection_issues

        component_ids = {
            str(
                (item.get("properties", {}).get("metadata", {}) or {}).get(
                    "ResourceId"
                )
                or ""
            )
            for item in sanitized_connections
        }
        component_ids = {
            component_id
            for component_id in component_ids
            if _parse_app_insights_resource_id(component_id) is not None
        }
        normalized_component_ids = {
            _normalized_resource_id(value) for value in component_ids
        }
        component_index: dict[str, dict[str, Any]] = {}
        if component_ids:
            components = self._resource_graph(
                "Application Insights Components",
                subscription_ids,
                APP_INSIGHTS_COMPONENT_QUERY,
            )
            for item in components.items if components else []:
                component_id = str(item.get("id") or "")
                if (
                    str(item.get("subscriptionId") or "").lower()
                    not in selected_ids
                    or
                    _normalized_resource_id(component_id)
                    not in normalized_component_ids
                ):
                    continue
                component = _sanitize_app_insights_component(item)
                component_index[_normalized_resource_id(component_id)] = (
                    component
                )
                self.snapshot["ai_details"]["app_insights_components"][
                    component_id
                ] = component

        links: list[dict[str, Any]] = []
        for connection in sanitized_connections:
            properties = connection.get("properties", {}) or {}
            metadata = properties.get("metadata", {}) or {}
            component_id = str(metadata.get("ResourceId") or "")
            scope_id = _connection_parent_scope(
                str(connection.get("id") or "")
            )
            account_id = _account_scope_from_resource_id(scope_id or "")
            project_id = (
                scope_id
                if scope_id and "/projects/" in scope_id.lower()
                else None
            )
            component = component_index.get(
                _normalized_resource_id(component_id),
            )
            workspace_id = str(
                (component or {}).get("properties", {}).get(
                    "WorkspaceResourceId"
                )
                or ""
            )
            parsed_workspace = _parse_workspace_resource_id(workspace_id)
            if parsed_workspace:
                workspace_id = parsed_workspace[0]
            component_selected = bool(
                component_id
                and self._resource_id_is_selected(component_id)
            )
            workspace_selected = bool(
                workspace_id
                and self._resource_id_is_selected(workspace_id)
            )
            links.append(
                {
                    "connection_id": connection.get("id"),
                    "connection_name": connection.get("name"),
                    "connection_scope": (
                        "project" if project_id else "account"
                    ),
                    "account_id": account_id,
                    "project_id": project_id,
                    "is_shared_to_all": properties.get("isSharedToAll"),
                    "component_id": component_id or None,
                    "component_readable": component is not None,
                    "component_in_scope": component_selected,
                    "workspace_id": workspace_id or None,
                    "workspace_in_scope": workspace_selected,
                    "metadata_only": True,
                    "target_collected": False,
                    "credentials_collected": False,
                }
            )
        self.snapshot["ai_details"]["app_insights_links"] = links

    def _collect_entra_diagnostics(self) -> None:
        with self.progress.phase(
            "Collecting Microsoft Entra diagnostic metadata",
            workers=1,
        ):
            self._collect_entra_diagnostics_impl()

    def _collect_entra_diagnostics_impl(self) -> None:
        tenant_scope = f"/tenants/{self.tenant_id}"
        settings = self._paged(
            "Microsoft Entra Diagnostic Settings",
            tenant_scope,
            self._arm_url(
                "/providers/microsoft.aadiam/diagnosticSettings",
                {"api-version": ENTRA_DIAGNOSTIC_API},
            ),
        )
        categories = self._paged(
            "Microsoft Entra Diagnostic Categories",
            tenant_scope,
            self._arm_url(
                "/providers/microsoft.aadiam/diagnosticSettingsCategories",
                {"api-version": ENTRA_DIAGNOSTIC_API},
            ),
        )
        monitor = self.snapshot["monitor"]
        monitor["entra_diagnostic_settings"] = (
            settings.items if settings else None
        )
        monitor["entra_diagnostic_categories"] = (
            categories.items if categories else None
        )
        routes: list[dict[str, Any]] = []
        for setting in settings.items if settings else []:
            properties = setting.get("properties", {}) or {}
            enabled_categories = sorted(
                {
                    str(item.get("category"))
                    for item in properties.get("logs", []) or []
                    if item.get("enabled") is True
                    and item.get("category")
                }
            )
            workspace_id = str(properties.get("workspaceId") or "")
            if not enabled_categories or not workspace_id:
                continue
            parsed = _parse_workspace_resource_id(workspace_id)
            canonical_workspace_id = parsed[0] if parsed else workspace_id
            routes.append(
                {
                    "setting_id": setting.get("id"),
                    "setting_name": setting.get("name"),
                    "workspace_id": canonical_workspace_id,
                    "enabled_categories": enabled_categories,
                    "destination_status": (
                        "INCLUDED"
                        if parsed
                        and self._resource_id_is_selected(
                            canonical_workspace_id
                        )
                        else "OUT_OF_SCOPE"
                        if parsed
                        else "MALFORMED"
                    ),
                    "destination_reason": (
                        "Workspace subscription is already in the assessed scope."
                        if parsed
                        and self._resource_id_is_selected(
                            canonical_workspace_id
                        )
                        else "Tenant diagnostic destinations never broaden explicit subscription scope."
                        if parsed
                        else "Destination is not an exact Log Analytics workspace ARM ID."
                    ),
                }
            )
        monitor["entra_routes"] = routes

    def _expand_linked_subscriptions(
        self,
        subscriptions: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        requested_ids = {
            str(item.get("subscriptionId", "")).lower()
            for item in subscriptions
            if item.get("subscriptionId")
        }
        self.snapshot["metadata"]["scope"][
            "requested_subscription_ids"
        ] = sorted(requested_ids)
        included_by_id = {
            str(item["subscriptionId"]).lower(): item
            for item in subscriptions
        }
        attempted_destination_ids = set(included_by_id)
        destination_outcomes: dict[str, tuple[str, str]] = {}
        processed_ids: set[str] = set()
        while True:
            batch_ids = [
                str(item["subscriptionId"])
                for key, item in included_by_id.items()
                if key not in processed_ids
            ]
            if not batch_ids:
                break
            self.progress.emit(
                f"Discovering linked diagnostic destinations from {len(batch_ids)} newly included subscription(s)"
            )
            self.snapshot["subscriptions"] = sorted(
                included_by_id.values(),
                key=lambda item: (
                    str(item.get("displayName", "")).lower(),
                    str(item.get("subscriptionId", "")).lower(),
                ),
            )
            self.selected_subscription_ids = set(included_by_id)
            self._collect_inventory(
                batch_ids,
                merge=bool(processed_ids),
            )
            self._collect_linked_route_diagnostics(batch_ids)
            processed_ids.update(
                subscription_id.lower() for subscription_id in batch_ids
            )

            route_groups: dict[str, dict[str, Any]] = {}
            for route in self._enabled_diagnostic_routes():
                workspace_id = str(route.get("workspace_id", ""))
                parsed_workspace = _parse_workspace_resource_id(
                    workspace_id
                )
                if parsed_workspace is None:
                    self._record_linked_workspace_decision(
                        workspace_id,
                        route,
                        "MALFORMED",
                        "The diagnostic destination is not an exact Log Analytics workspace ARM ID.",
                    )
                    self._gap(
                        "Cross-subscription Log Analytics Route",
                        str(route.get("source_id", "")),
                        "The enabled diagnostic route has a malformed Log Analytics workspace ARM ID.",
                        "MALFORMED_WORKSPACE_ID",
                    )
                    continue
                canonical_workspace_id, destination_subscription_id = (
                    parsed_workspace
                )
                route["workspace_id"] = canonical_workspace_id
                route["destination_subscription_id"] = (
                    destination_subscription_id
                )
                route["external_destination"] = (
                    destination_subscription_id.lower()
                    not in requested_ids
                )
                if (
                    destination_subscription_id.lower()
                    in included_by_id
                ):
                    self._record_linked_workspace_decision(
                        canonical_workspace_id,
                        route,
                        "INCLUDED",
                        (
                            "Destination subscription was requested."
                            if destination_subscription_id.lower()
                            in requested_ids
                            else "Destination subscription was automatically included from an enabled diagnostic log route."
                        ),
                    )
                    continue
                group = route_groups.setdefault(
                    destination_subscription_id.lower(),
                    {
                        "subscription_id": destination_subscription_id,
                        "workspace_ids": set(),
                        "source_ids": set(),
                        "routes": [],
                    },
                )
                group["workspace_ids"].add(canonical_workspace_id)
                group["source_ids"].add(
                    str(route.get("source_id", ""))
                )
                group["routes"].append(route)

            additions: list[dict[str, Any]] = []
            with self.progress.phase(
                "Confirming linked destination subscriptions",
                workers=1,
            ):
                for destination_id, group in sorted(
                    route_groups.items()
                ):
                    if destination_id in attempted_destination_ids:
                        prior = destination_outcomes.get(destination_id)
                        if prior:
                            self._record_group_linked_workspace_decision(
                                group,
                                prior[0],
                                prior[1],
                            )
                        continue
                    attempted_destination_ids.add(destination_id)
                    subscription = self._confirm_linked_subscription(
                        group
                    )
                    first_workspace_id = next(
                        iter(group["workspace_ids"]),
                        "",
                    )
                    decision = self.snapshot[
                        "linked_workspace_decisions"
                    ].get(
                        _normalized_resource_id(first_workspace_id),
                        {},
                    )
                    destination_outcomes[destination_id] = (
                        str(
                            decision.get("status") or "UNRESOLVED"
                        ),
                        str(
                            decision.get("reason")
                            or "The linked destination decision was unavailable."
                        ),
                    )
                    if subscription is None:
                        continue
                    included_by_id[destination_id] = subscription
                    additions.append(subscription)
                    self.progress.emit(
                        "Automatically including linked diagnostic "
                        f"destination subscription from "
                        f"{len(group['workspace_ids'])} workspace route(s)"
                    )
            if not additions:
                break

        included = sorted(
            included_by_id.values(),
            key=lambda item: (
                str(item.get("displayName", "")).lower(),
                str(item.get("subscriptionId", "")).lower(),
            ),
        )
        self.snapshot["metadata"]["scope"][
            "automatically_included_subscriptions"
        ] = [
            {
                "subscription_id": item.get("subscriptionId"),
                "subscription_name": item.get("displayName"),
                "linked_workspace_ids": item.get(
                    "linkedWorkspaceIds",
                    [],
                ),
                "linked_source_ids": item.get("linkedSourceIds", []),
            }
            for item in included
            if item.get("selectionReason")
            == "linked-diagnostic-destination"
        ]
        self.snapshot["metadata"]["scope"][
            "automatically_included_subscription_ids"
        ] = [
            str(item.get("subscriptionId"))
            for item in included
            if item.get("selectionReason")
            == "linked-diagnostic-destination"
            and item.get("subscriptionId")
        ]
        self.snapshot["metadata"]["scope"]["assessed_subscription_count"] = len(
            included
        )
        return included

    def _collect_linked_route_diagnostics(
        self,
        subscription_ids: list[str],
    ) -> None:
        diagnostics = self.snapshot["monitor"]["diagnostic_settings"]
        subscription_jobs: list[tuple[str, str]] = []
        for subscription_id in subscription_ids:
            scope = f"/subscriptions/{subscription_id}"
            if scope in diagnostics:
                continue
            subscription_jobs.append(
                (
                    scope,
                    self._arm_url(
                    f"{scope}/providers/Microsoft.Insights/diagnosticSettings",
                    {"api-version": DIAGNOSTIC_API},
                ),
                )
            )

        def collect_subscription_route(
            job: tuple[str, str],
        ) -> tuple[str, PagedResult | None]:
            scope, url = job
            return scope, self._paged(
                "Subscription Activity Log Diagnostic Settings",
                scope,
                url,
            )

        for scope, result in self._parallel_map(
            "Linked subscription diagnostic discovery",
            subscription_jobs,
            collect_subscription_route,
            succeeded=lambda item: item[1] is not None and item[1].complete,
        ):
            diagnostics[scope] = result.items if result else None

        batch_ids = {
            subscription_id.lower()
            for subscription_id in subscription_ids
        }
        linked_dependencies = self._linked_dependency_ids()
        targets = {
            str(item.get("id"))
            for item in self.snapshot.get("resources", [])
            if item.get("id")
            and str(item.get("subscriptionId", "")).lower()
            in batch_ids
            and (
                self._is_primary_ai_resource(item)
                or str(item.get("type", "")).lower()
                in AI_GATEWAY_TYPES
            )
        }
        targets.update(
            resource_id
            for resource_id in linked_dependencies
            if (_resource_subscription_id(resource_id) or "").lower()
            in batch_ids
        )
        target_jobs = [
            (
                resource_id,
                self._arm_url(
                    f"{resource_id}/providers/Microsoft.Insights/diagnosticSettings",
                    {"api-version": DIAGNOSTIC_API},
                ),
            )
            for resource_id in sorted(targets, key=str.lower)
            if resource_id not in diagnostics
        ]

        def collect_resource_route(
            job: tuple[str, str],
        ) -> tuple[str, PagedResult | None]:
            resource_id, url = job
            return resource_id, self._paged(
                "AI Resource Diagnostic Settings",
                resource_id,
                url,
            )

        for resource_id, result in self._parallel_map(
            "Linked resource diagnostic discovery",
            target_jobs,
            collect_resource_route,
            succeeded=lambda item: item[1] is not None and item[1].complete,
        ):
            diagnostics[resource_id] = result.items if result else None

    def _enabled_diagnostic_routes(self) -> list[dict[str, Any]]:
        routes: dict[tuple[str, str, str], dict[str, Any]] = {}
        for source_id, settings in (
            self.snapshot.get("monitor", {}).get(
                "diagnostic_settings",
                {},
            )
            or {}
        ).items():
            for setting_index, setting in enumerate(settings or []):
                properties = (
                    setting.get("properties", {})
                    if isinstance(setting, dict)
                    else {}
                ) or {}
                enabled_logs = [
                    log
                    for log in properties.get("logs", []) or []
                    if log.get("enabled") is True
                    and (
                        log.get("category")
                        or log.get("categoryGroup")
                    )
                ]
                workspace_id = properties.get("workspaceId")
                if not enabled_logs or not workspace_id:
                    continue
                setting_id = (
                    setting.get("id")
                    or setting.get("name")
                    or f"unidentified-setting-{setting_index + 1}"
                )
                route = {
                    "source_id": str(source_id),
                    "workspace_id": str(workspace_id),
                    "setting_id": str(setting_id),
                    "enabled_categories": sorted(
                        {
                            str(log.get("category"))
                            for log in enabled_logs
                            if log.get("category")
                        }
                    ),
                    "enabled_category_groups": sorted(
                        {
                            str(log.get("categoryGroup"))
                            for log in enabled_logs
                            if log.get("categoryGroup")
                        }
                    ),
                }
                key = (
                    _normalized_resource_id(source_id),
                    _normalized_resource_id(workspace_id),
                    _normalized_resource_id(setting_id),
                )
                routes[key] = route
        return list(routes.values())

    def _confirm_linked_subscription(
        self,
        group: dict[str, Any],
    ) -> dict[str, Any] | None:
        subscription_id = str(group["subscription_id"])
        scope = f"/subscriptions/{subscription_id}"
        payload = self._get(
            "Linked Subscription Visibility",
            scope,
            self._arm_url(
                scope,
                {"api-version": "2022-12-01"},
            ),
        )
        if not isinstance(payload, dict):
            reason = (
                "The linked workspace subscription could not be read, so it was not "
                "added to the assessment scope."
            )
            self._record_group_linked_workspace_decision(
                group,
                "UNREADABLE",
                reason,
            )
            return None
        reported_tenant = str(payload.get("tenantId") or "").strip()
        if not reported_tenant:
            reason = (
                "The linked subscription response omitted tenantId; same-tenant "
                "ownership could not be verified."
            )
            self._record_group_linked_workspace_decision(
                group,
                "TENANT_UNVERIFIED",
                reason,
            )
            self._gap(
                "Cross-subscription Log Analytics Route",
                scope,
                reason,
                "LINKED_SUBSCRIPTION_TENANT_UNVERIFIED",
            )
            return None
        if reported_tenant.lower() != self.tenant_id.lower():
            reason = (
                f"The linked subscription belongs to tenant {reported_tenant}, "
                f"not the active tenant {self.tenant_id}."
            )
            self._record_group_linked_workspace_decision(
                group,
                "FOREIGN_TENANT",
                reason,
            )
            self._gap(
                "Cross-subscription Log Analytics Route",
                scope,
                reason,
                "LINKED_SUBSCRIPTION_FOREIGN_TENANT",
            )
            return None
        normalized = self._normalize_subscription(
            {
                **payload,
                "visibilitySource": (
                    "Azure Resource Manager (linked diagnostic destination)"
                ),
            }
        )
        if (
            str(normalized.get("subscriptionId", "")).lower()
            != subscription_id.lower()
        ):
            reason = (
                "The linked subscription response did not match the workspace "
                "subscription ID."
            )
            self._record_group_linked_workspace_decision(
                group,
                "ID_MISMATCH",
                reason,
            )
            self._gap(
                "Cross-subscription Log Analytics Route",
                scope,
                reason,
                "LINKED_SUBSCRIPTION_ID_MISMATCH",
            )
            return None
        if str(normalized.get("state", "")).lower() != "enabled":
            reason = (
                "The linked workspace subscription is visible but is not enabled."
            )
            self._record_group_linked_workspace_decision(
                group,
                "DISABLED",
                reason,
            )
            self._gap(
                "Cross-subscription Log Analytics Route",
                scope,
                reason,
                "LINKED_SUBSCRIPTION_NOT_ENABLED",
            )
            return None
        normalized["selectionReason"] = (
            "linked-diagnostic-destination"
        )
        normalized["linkedWorkspaceIds"] = sorted(
            group["workspace_ids"],
            key=str.lower,
        )
        normalized["linkedSourceIds"] = sorted(
            group["source_ids"],
            key=str.lower,
        )
        self._record_group_linked_workspace_decision(
            group,
            "INCLUDED",
            "The same-tenant enabled destination subscription was automatically included.",
        )
        return normalized

    def _record_group_linked_workspace_decision(
        self,
        group: dict[str, Any],
        status: str,
        reason: str,
    ) -> None:
        for route in group["routes"]:
            self._record_linked_workspace_decision(
                str(route.get("workspace_id", "")),
                route,
                status,
                reason,
            )

    def _record_linked_workspace_decision(
        self,
        workspace_id: str,
        route: dict[str, Any],
        status: str,
        reason: str,
    ) -> None:
        key = _normalized_resource_id(workspace_id)
        existing = self.snapshot["linked_workspace_decisions"].setdefault(
            key,
            {
                "workspace_id": workspace_id,
                "destination_subscription_id": route.get(
                    "destination_subscription_id"
                ),
                "status": status,
                "reason": reason,
                "source_ids": [],
                "setting_ids": [],
            },
        )
        existing["status"] = status
        existing["reason"] = reason
        existing["destination_subscription_id"] = route.get(
            "destination_subscription_id"
        )
        source_id = str(route.get("source_id", ""))
        setting_id = str(route.get("setting_id", ""))
        if source_id and source_id not in existing["source_ids"]:
            existing["source_ids"].append(source_id)
        if setting_id and setting_id not in existing["setting_ids"]:
            existing["setting_ids"].append(setting_id)

    def _collect_rbac(self) -> None:
        scopes = self._rbac_scopes()
        self.progress.emit(
            f"Collecting effective RBAC assignments across {len(scopes)} scope(s)"
        )
        assignments: dict[str, dict[str, Any]] = {}

        def collect_scope(scope: str) -> tuple[str, PagedResult | None]:
            url = self._arm_url(
                f"{scope}/providers/Microsoft.Authorization/roleAssignments",
                {
                    "api-version": AUTHORIZATION_API,
                    "$filter": "atScope()",
                },
            )
            return scope, self._paged("RBAC Assignments", scope, url)

        scope_results = self._parallel_map(
            "RBAC scope reads",
            scopes,
            collect_scope,
            succeeded=lambda item: item[1] is not None and item[1].complete,
        )
        for scope, result in scope_results:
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

        def collect_definition(
            definition_id: str,
        ) -> tuple[str, dict[str, Any] | None]:
            url = self._arm_url(
                definition_id,
                {"api-version": AUTHORIZATION_API},
            )
            payload = self._get("RBAC Role Definitions", definition_id, url)
            return definition_id, payload if isinstance(payload, dict) else None

        for definition_id, payload in self._parallel_map(
            "RBAC role definition reads",
            definition_ids,
            collect_definition,
            succeeded=lambda item: item[1] is not None,
        ):
            if isinstance(payload, dict):
                definitions[definition_id.lower()] = payload
        self.snapshot["role_definitions"] = definitions

    def _collect_pim(self) -> None:
        pim_scopes = {
            str(item.get("properties", {}).get("scope"))
            for item in self.snapshot["role_assignments"]
            if item.get("properties", {}).get("scope")
            and self._is_privileged_assignment(item)
        }
        pim_scopes.update(
            str(item.get("id"))
            for item in self.snapshot.get("management_groups", [])
            if item.get("id")
        )
        pim_scopes.update(
            f"/subscriptions/{item['subscriptionId']}"
            for item in self.snapshot.get("subscriptions", [])
            if item.get("subscriptionId")
        )
        pim_scopes.update(
            str(item.get("id"))
            for item in self.snapshot.get("resource_groups", [])
            if item.get("id")
        )
        ordered_scopes = sorted(pim_scopes, key=str.lower)
        if not ordered_scopes:
            return
        self.progress.emit(
            "Inspecting PIM schedule and policy data across "
            f"{len(ordered_scopes)} assessed scope(s)"
        )
        operations = (
            ("eligibility_instances", "roleEligibilityScheduleInstances"),
            ("assignment_instances", "roleAssignmentScheduleInstances"),
            ("policy_assignments", "roleManagementPolicyAssignments"),
        )
        collected: dict[str, dict[str, dict[str, Any]]] = {
            bucket: {
                str(item.get("id") or "").lower(): item
                for item in self.snapshot["pim"].get(bucket, []) or []
                if item.get("id")
            }
            for bucket, _ in operations
        }
        jobs: list[tuple[str, str, str, str]] = []
        for scope in ordered_scopes:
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
                jobs.append((scope, bucket, operation, url))

        def collect_pim_job(
            job: tuple[str, str, str, str],
        ) -> tuple[
            tuple[str, str, str, str],
            PagedResult | None,
        ]:
            scope, _, operation, url = job
            return job, self._paged(
                f"PIM {operation}",
                scope,
                url,
            )

        for job, result in self._parallel_map(
            "PIM schedule and policy reads",
            jobs,
            collect_pim_job,
            succeeded=lambda item: (
                item[1] is not None and item[1].complete
            ),
        ):
            scope, bucket, _, _ = job
            if not result:
                continue
            for item in result.items:
                retained = (
                    _sanitize_pim_policy_assignment(item)
                    if bucket == "policy_assignments"
                    else item
                )
                item_id = str(retained.get("id") or "").lower()
                if not item_id:
                    properties = retained.get("properties", {}) or {}
                    item_id = "|".join(
                        [
                            str(
                                properties.get("principalId") or ""
                            ).lower(),
                            str(
                                properties.get("roleDefinitionId")
                                or ""
                            ).lower(),
                            str(
                                properties.get("scope") or ""
                            ).lower(),
                            bucket,
                        ]
                    )
                collected[bucket][item_id] = retained
        for bucket, _ in operations:
            self.snapshot["pim"][bucket] = sorted(
                collected[bucket].values(),
                key=lambda item: str(
                    item.get("id") or ""
                ).lower(),
            )

        definition_ids = _casefold_unique(
            {
                str(
                    (item.get("properties", {}) or {}).get(
                        "roleDefinitionId"
                    )
                    or ""
                )
                for bucket in (
                    "eligibility_instances",
                    "assignment_instances",
                )
                for item in self.snapshot["pim"].get(bucket, []) or []
                if (
                    item.get("properties", {}) or {}
                ).get("roleDefinitionId")
            }
        )
        missing_definition_ids = [
            definition_id
            for definition_id in definition_ids
            if definition_id.lower()
            not in self.snapshot["role_definitions"]
        ]

        def collect_pim_definition(
            definition_id: str,
        ) -> tuple[str, dict[str, Any] | None]:
            payload = self._get(
                "RBAC Role Definitions",
                definition_id,
                self._arm_url(
                    definition_id,
                    {"api-version": AUTHORIZATION_API},
                ),
            )
            return (
                definition_id,
                payload if isinstance(payload, dict) else None,
            )

        for definition_id, payload in self._parallel_map(
            "PIM role definition reads",
            missing_definition_ids,
            collect_pim_definition,
            succeeded=lambda item: item[1] is not None,
        ):
            if isinstance(payload, dict):
                self.snapshot["role_definitions"][
                    definition_id.lower()
                ] = payload

    def _collect_policy(self) -> None:
        scopes = self._policy_scopes()
        self.progress.emit(
            f"Collecting effective Azure Policy assignments and exemptions for {len(scopes)} AI-relevant scope(s)"
        )
        assignments: dict[str, dict[str, Any]] = {}
        exemptions: dict[str, dict[str, Any]] = {}
        scope_jobs: list[tuple[str, str, str, str]] = []
        for scope in scopes:
            assignment_url = self._arm_url(
                f"{scope}/providers/Microsoft.Authorization/policyAssignments",
                {
                    "api-version": POLICY_API,
                    "$filter": "atScope()",
                    "$expand": "LatestDefinitionVersion,EffectiveDefinitionVersion",
                },
            )
            exemption_url = self._arm_url(
                f"{scope}/providers/Microsoft.Authorization/policyExemptions",
                {"api-version": POLICY_EXEMPTION_API},
            )
            scope_jobs.extend(
                [
                    (
                        scope,
                        "assignments",
                        "Azure Policy Assignments",
                        assignment_url,
                    ),
                    (
                        scope,
                        "exemptions",
                        "Azure Policy Exemptions",
                        exemption_url,
                    ),
                ]
            )

        def collect_policy_scope(
            job: tuple[str, str, str, str],
        ) -> tuple[
            tuple[str, str, str, str],
            PagedResult | None,
        ]:
            scope, _, component, url = job
            return job, self._paged(component, scope, url)

        for job, result in self._parallel_map(
            "Azure Policy assignment and exemption reads",
            scope_jobs,
            collect_policy_scope,
            succeeded=lambda item: (
                item[1] is not None and item[1].complete
            ),
        ):
            scope, target, _, _ = job
            if not result:
                continue
            destination = (
                assignments
                if target == "assignments"
                else exemptions
            )
            for item in result.items:
                item_id = str(item.get("id", "")).lower()
                if not item_id:
                    continue
                existing = destination.setdefault(
                    item_id,
                    {**item, "observedAtScopes": []},
                )
                if scope not in existing["observedAtScopes"]:
                    existing["observedAtScopes"].append(scope)

        self.snapshot["policy"]["assignments"] = list(assignments.values())
        self.snapshot["policy"]["exemptions"] = list(exemptions.values())

        definitions: dict[str, dict[str, Any]] = {}
        definition_ids = _casefold_unique({
            str(item.get("properties", {}).get("policyDefinitionId"))
            for item in assignments.values()
            if item.get("properties", {}).get("policyDefinitionId")
        })
        def collect_policy_definition(
            definition_id: str,
        ) -> tuple[str, dict[str, Any] | None]:
            payload = self._get(
                "Azure Policy Definitions",
                definition_id,
                self._arm_url(definition_id, {"api-version": POLICY_API}),
            )
            return (
                definition_id,
                payload if isinstance(payload, dict) else None,
            )

        for definition_id, payload in self._parallel_map(
            "Azure Policy definition reads",
            definition_ids,
            collect_policy_definition,
            succeeded=lambda item: item[1] is not None,
        ):
            if isinstance(payload, dict):
                definitions[definition_id.lower()] = payload
        member_ids = _casefold_unique(
            {
                member_id
                for payload in definitions.values()
                for member_id in self._policy_set_members(payload)
                if member_id.lower() not in definitions
            }
        )
        for member_id, member in self._parallel_map(
            "Azure Policy initiative member reads",
            member_ids,
            collect_policy_definition,
            succeeded=lambda item: item[1] is not None,
        ):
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
            if (
                self._is_primary_ai_resource(item)
                or str(item.get("type", "")).lower()
                in AI_GATEWAY_TYPES
            )
            and item.get("id")
        ]
        dependency_ids = sorted(self._linked_dependency_ids())
        diagnostic_targets = sorted(set(ai_resource_ids).union(dependency_ids))

        endpoint_jobs: list[tuple[str, str, str, str, str]] = []
        subscription_diagnostic_jobs: list[tuple[str, str, str]] = []
        subscription_category_jobs: list[tuple[str, str]] = []
        for subscription in self.snapshot["subscriptions"]:
            subscription_id = subscription["subscriptionId"]
            scope = f"/subscriptions/{subscription_id}"
            endpoints = (
                (
                    "cost.budgets",
                    "Cost Budgets",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Consumption/budgets",
                        {"api-version": "2024-08-01"},
                    ),
                ),
                (
                    "cost.scheduled_actions",
                    "Cost Anomaly Scheduled Actions",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.CostManagement/scheduledActions",
                        {"api-version": "2024-08-01"},
                    ),
                ),
                (
                    "cost.alerts",
                    "Cost Management Alerts",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.CostManagement/alerts",
                        {"api-version": "2025-03-01"},
                    ),
                ),
                (
                    "monitor.action_groups",
                    "Monitor Action Groups",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Insights/actionGroups",
                        {"api-version": "2021-09-01"},
                    ),
                ),
                (
                    "monitor.activity_log_alerts",
                    "Activity Log Alerts",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Insights/activityLogAlerts",
                        {"api-version": "2020-10-01"},
                    ),
                ),
                (
                    "monitor.scheduled_query_rules",
                    "Scheduled Query Rules",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Insights/scheduledQueryRules",
                        {"api-version": "2023-12-01"},
                    ),
                ),
                (
                    "monitor.activity_events",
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
                ),
                (
                    "defender.assessments",
                    "Defender for Cloud Assessments",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Security/assessments",
                        {"api-version": "2020-01-01"},
                    ),
                ),
                (
                    "defender.pricings",
                    "Defender for Cloud Plans",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Security/pricings",
                        {"api-version": "2024-01-01"},
                    ),
                ),
            )
            endpoint_jobs.extend(
                (target, subscription_id, component, scope, url)
                for target, component, url in endpoints
            )

            if scope not in self.snapshot["monitor"]["diagnostic_settings"]:
                subscription_diagnostics = self._arm_url(
                    f"{scope}/providers/Microsoft.Insights/diagnosticSettings",
                    {"api-version": DIAGNOSTIC_API},
                )
                subscription_diagnostic_jobs.append(
                    (subscription_id, scope, subscription_diagnostics)
                )
            if scope not in self.snapshot["monitor"]["diagnostic_categories"]:
                subscription_category_jobs.append(
                    (
                        scope,
                        self._arm_url(
                            (
                                f"{scope}/providers/Microsoft.Insights/"
                                "diagnosticSettingsCategories"
                            ),
                            {"api-version": DIAGNOSTIC_API},
                        ),
                    )
                )

        def collect_endpoint(
            job: tuple[str, str, str, str, str],
        ) -> tuple[str, str, PagedResult | None]:
            target, subscription_id, component, scope, url = job
            return target, subscription_id, self._paged(component, scope, url)

        for target, subscription_id, result in self._parallel_map(
            "Subscription monitoring and security reads",
            endpoint_jobs,
            collect_endpoint,
            succeeded=lambda item: item[2] is not None and item[2].complete,
        ):
            section, name = target.split(".", 1)
            self.snapshot[section][name][subscription_id] = (
                result.items if result else None
            )

        def collect_subscription_diagnostics(
            job: tuple[str, str, str],
        ) -> tuple[str, PagedResult | None]:
            _, scope, url = job
            return scope, self._paged(
                "Subscription Activity Log Diagnostic Settings",
                scope,
                url,
            )

        for scope, result in self._parallel_map(
            "Subscription diagnostic setting reads",
            subscription_diagnostic_jobs,
            collect_subscription_diagnostics,
            succeeded=lambda item: item[1] is not None and item[1].complete,
        ):
            self.snapshot["monitor"]["diagnostic_settings"][scope] = (
                result.items if result else None
            )

        def collect_subscription_categories(
            job: tuple[str, str],
        ) -> tuple[str, PagedResult | None]:
            scope, url = job
            return scope, self._paged(
                "Subscription Diagnostic Settings Categories",
                scope,
                url,
            )

        for scope, result in self._parallel_map(
            "Subscription diagnostic category reads",
            subscription_category_jobs,
            collect_subscription_categories,
            succeeded=lambda item: item[1] is not None and item[1].complete,
        ):
            self.snapshot["monitor"]["diagnostic_categories"][scope] = (
                result.items if result else None
            )

        self.progress.emit(
            f"Inspecting diagnostic settings and supported categories on {len(diagnostic_targets)} AI/dependency resource(s)"
        )
        resource_diagnostic_jobs: list[tuple[str, str, str, str]] = []
        for resource_id in diagnostic_targets:
            if not resource_id:
                continue
            if resource_id not in self.snapshot["monitor"]["diagnostic_settings"]:
                resource_diagnostic_jobs.append(
                    (
                        resource_id,
                        "settings",
                        "AI Resource Diagnostic Settings",
                        self._arm_url(
                            f"{resource_id}/providers/Microsoft.Insights/diagnosticSettings",
                            {"api-version": DIAGNOSTIC_API},
                        ),
                    )
                )
            if resource_id not in self.snapshot["monitor"]["diagnostic_categories"]:
                resource_diagnostic_jobs.append(
                    (
                        resource_id,
                        "categories",
                        "Diagnostic Settings Categories",
                        self._arm_url(
                            f"{resource_id}/providers/Microsoft.Insights/diagnosticSettingsCategories",
                            {"api-version": DIAGNOSTIC_API},
                        ),
                    )
                )

        def collect_resource_diagnostics(
            job: tuple[str, str, str, str],
        ) -> tuple[str, str, PagedResult | None]:
            resource_id, kind, component, url = job
            return resource_id, kind, self._paged(
                component,
                resource_id,
                url,
            )

        for resource_id, kind, result in self._parallel_map(
            "AI and dependency diagnostic reads",
            resource_diagnostic_jobs,
            collect_resource_diagnostics,
            succeeded=lambda item: item[2] is not None and item[2].complete,
        ):
            if kind == "settings":
                self.snapshot["monitor"]["diagnostic_settings"][
                    resource_id
                ] = result.items if result else None
            else:
                self.snapshot["monitor"]["diagnostic_categories"][
                    resource_id
                ] = result.items if result else None

        self.snapshot["defender"]["resource_pricings"] = {}

    def _collect_sentinel(self) -> None:
        with self.progress.phase(
            "Collecting workspaces and Microsoft Sentinel evidence",
            workers=1,
        ):
            self._collect_sentinel_impl()

    def _collect_sentinel_impl(self) -> None:
        self.progress.emit(
            "Discovering Log Analytics workspaces, Microsoft Sentinel onboarding, connectors, and analytics rules"
        )
        sentinel = self.snapshot["sentinel"]
        dependency_workspaces = {
            str(item.get("id", "")).lower(): item
            for item in self.snapshot.get("dependencies", [])
            if str(item.get("type", "")).lower()
            == "microsoft.operationalinsights/workspaces"
            and item.get("id")
        }
        workspace_resources: dict[str, dict[str, Any]] = {}
        decisions = self.snapshot.get("linked_workspace_decisions", {})
        requested_ids = {
            str(item).lower()
            for item in self.snapshot.get("metadata", {})
            .get("scope", {})
            .get("requested_subscription_ids", [])
        }
        routes = []
        for route in self._enabled_diagnostic_routes():
            parsed_workspace = _parse_workspace_resource_id(
                str(route.get("workspace_id", ""))
            )
            if parsed_workspace is None:
                route["destination_status"] = "MALFORMED"
                route["destination_reason"] = (
                    "Destination is not an exact Log Analytics workspace ARM ID."
                )
                routes.append(route)
                continue
            workspace_id, destination_subscription_id = parsed_workspace
            route["workspace_id"] = workspace_id
            route["destination_subscription_id"] = (
                destination_subscription_id
            )
            route["external_destination"] = (
                destination_subscription_id.lower() not in requested_ids
            )
            decision = decisions.get(
                _normalized_resource_id(workspace_id),
                {},
            )
            if self._resource_id_is_selected(workspace_id):
                route["destination_status"] = "INCLUDED"
                route["destination_reason"] = (
                    str(decision.get("reason"))
                    if decision
                    else "Destination subscription is in the assessed scope."
                )
                workspace_resources[
                    _normalized_resource_id(workspace_id)
                ] = dependency_workspaces.get(
                    _normalized_resource_id(workspace_id),
                    {},
                )
            else:
                reason = str(
                    decision.get("reason")
                    or (
                        "The diagnostic destination subscription was not readable, "
                        "enabled, and verified in the active tenant; the route is retained "
                        "without querying or crediting the workspace."
                    )
                )
                route["destination_status"] = str(
                    decision.get("status") or "SKIPPED"
                )
                route["destination_reason"] = reason
                if not any(
                    gap.get("component")
                    == "Cross-subscription Log Analytics Route"
                    and _normalized_resource_id(gap.get("scope"))
                    in {
                        _normalized_resource_id(route.get("source_id")),
                        _normalized_resource_id(workspace_id),
                        _normalized_resource_id(
                            f"/subscriptions/{destination_subscription_id}"
                        ),
                    }
                    for gap in self.snapshot["coverage_gaps"]
                ):
                    self._gap(
                        "Cross-subscription Log Analytics Route",
                        str(route.get("source_id", "")),
                        reason,
                        "LINKED_DESTINATION_NOT_INCLUDED",
                    )
            routes.append(route)
        sentinel["routes"] = routes

        for route in (
            self.snapshot.get("monitor", {}).get("entra_routes", []) or []
        ):
            workspace_id = str(route.get("workspace_id") or "")
            if (
                route.get("destination_status") == "INCLUDED"
                and workspace_id
            ):
                workspace_resources[
                    _normalized_resource_id(workspace_id)
                ] = dependency_workspaces.get(
                    _normalized_resource_id(workspace_id),
                    {},
                )

        for link in (
            self.snapshot.get("ai_details", {}).get(
                "app_insights_links",
                [],
            )
            or []
        ):
            workspace_id = str(link.get("workspace_id") or "")
            if (
                link.get("component_readable")
                and link.get("component_in_scope")
                and link.get("workspace_in_scope")
                and _parse_workspace_resource_id(workspace_id)
            ):
                link["workspace_status"] = "INCLUDED"
                link["workspace_reason"] = (
                    "The exact component and backing workspace are in the assessed scope."
                )
                workspace_resources[
                    _normalized_resource_id(workspace_id)
                ] = dependency_workspaces.get(
                    _normalized_resource_id(workspace_id),
                    {},
                )
            else:
                link["workspace_status"] = "UNRESOLVED"
                link["workspace_reason"] = (
                    "The exact component or backing workspace was unreadable, malformed, "
                    "or outside the assessed subscriptions; scope was not broadened."
                )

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

            exports = self._paged(
                "Log Analytics Data Exports",
                workspace_id,
                self._arm_url(
                    f"{workspace_id}/dataExports",
                    {"api-version": DATA_EXPORT_API},
                ),
            )
            sanitized_exports = (
                [_sanitize_data_export_rule(item) for item in exports.items]
                if exports
                else None
            )
            sentinel["data_exports"][workspace_id] = sanitized_exports
            sentinel["export_metrics"][workspace_id] = {}
            for export_rule in sanitized_exports or []:
                rule_id = str(export_rule.get("id") or "")
                rule_name = str(export_rule.get("name") or "")
                if not rule_id or not rule_name:
                    continue
                metrics_end = datetime.now(timezone.utc)
                metrics_filter = (
                    "LogAnalyticsDataExportRuleName eq "
                    f"'{rule_name.replace(chr(39), chr(39) * 2)}'"
                )
                metric_payload = self._get(
                    "Log Analytics Data Export Metrics",
                    rule_id,
                    self._arm_url(
                        f"{workspace_id}/providers/Microsoft.Insights/metrics",
                        {
                            "api-version": METRICS_API,
                            "metricnames": (
                                "RecordsExported,BytesExported,ExportFailed"
                            ),
                            "timespan": (
                                f"{(metrics_end - timedelta(days=self.lookback_days)).isoformat()}/"
                                f"{metrics_end.isoformat()}"
                            ),
                            "interval": "PT1H",
                            "aggregation": "Total",
                            "$filter": metrics_filter,
                        },
                    ),
                )
                sentinel["export_metrics"][workspace_id][rule_id] = (
                    _summarize_export_metrics(metric_payload)
                    if metric_payload is not None
                    else None
                )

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
                sentinel["entra_ingestion"][workspace_id] = None
                sentinel["app_insights_ingestion"][workspace_id] = None
                sentinel["health"][workspace_id] = None
                continue

            if tables is None or not tables.complete:
                sentinel["ingestion"][workspace_id] = None
                sentinel["entra_ingestion"][workspace_id] = None
                sentinel["app_insights_ingestion"][workspace_id] = None
                sentinel["ingestion_skipped_tables"][workspace_id] = []
                sentinel["health"][workspace_id] = None
                self._gap(
                    "Log Analytics Aggregate Ingestion",
                    workspace_id,
                    (
                        "Workspace table inventory was unavailable or partial; AIxSec did "
                        "not issue an aggregate query from an incomplete table set."
                    ),
                    "TABLE_INVENTORY_INCOMPLETE",
                )
                continue

            table_plan_by_name = {
                str(item.get("name")): str(
                    (item.get("properties", {}) or {}).get("plan")
                    or "Unreported"
                )
                for item in sentinel["tables"].get(workspace_id) or []
                if item.get("name")
            }
            table_names = set(table_plan_by_name)
            ingestion_tables = sorted(
                name
                for name in table_names.intersection(
                    RESOURCE_DIAGNOSTIC_TABLES
                )
                if table_plan_by_name.get(name, "").lower() == "analytics"
            )
            sentinel["ingestion_skipped_tables"][workspace_id] = [
                {
                    "name": name,
                    "plan": table_plan_by_name.get(name),
                    "reason": (
                        "AIxSec does not issue billed Log Analytics /search queries for "
                        "Basic or Auxiliary tables, and an unreported plan is not assumed "
                        "to support the normal query endpoint."
                    ),
                }
                for name in sorted(
                    name
                    for name in table_names.intersection(
                        MONITORED_SECURITY_TABLES
                    )
                    if table_plan_by_name.get(
                        name,
                        "",
                    ).lower()
                    != "analytics"
                )
            ]
            workspace_source_ids = [
                str(route.get("source_id"))
                for route in routes
                if _normalized_resource_id(
                    route.get("workspace_id")
                )
                == _normalized_resource_id(workspace_id)
                and route.get("destination_status") == "INCLUDED"
                and route.get("source_id")
            ]
            if workspace_source_ids and ingestion_tables:
                sentinel["ingestion"][workspace_id] = self._log_query(
                    "Log Analytics Aggregate Ingestion",
                    workspace_id,
                    customer_id,
                    _ingestion_query(
                        ingestion_tables,
                        self.lookback_days,
                        workspace_source_ids,
                    ),
                )
            elif workspace_source_ids:
                sentinel["ingestion"][workspace_id] = None
                self._gap(
                    "Log Analytics Aggregate Ingestion",
                    workspace_id,
                    (
                        "No relevant Analytics-plan table was eligible for the normal "
                        "aggregate query endpoint. AIxSec did not issue a billed Basic/"
                        "Auxiliary /search query."
                    ),
                    "NO_ELIGIBLE_ANALYTICS_TABLES",
                )
            else:
                sentinel["ingestion"][workspace_id] = None

            entra_routes = [
                route
                for route in (
                    self.snapshot.get("monitor", {}).get(
                        "entra_routes",
                        [],
                    )
                    or []
                )
                if route.get("destination_status") == "INCLUDED"
                and _normalized_resource_id(route.get("workspace_id"))
                == _normalized_resource_id(workspace_id)
            ]
            entra_tables = sorted(
                name
                for name in table_names.intersection(ENTRA_LOG_TABLES)
                if table_plan_by_name.get(name, "").lower() == "analytics"
            )
            if entra_routes and entra_tables:
                sentinel["entra_ingestion"][workspace_id] = self._log_query(
                    "Microsoft Entra Aggregate Ingestion",
                    workspace_id,
                    customer_id,
                    _entra_ingestion_query(
                        entra_tables,
                        self.lookback_days,
                        self.tenant_id,
                    ),
                )
            elif entra_routes:
                sentinel["entra_ingestion"][workspace_id] = None
                self._gap(
                    "Microsoft Entra Aggregate Ingestion",
                    workspace_id,
                    (
                        "No relevant Analytics-plan Entra table was eligible for "
                        "an exact AADTenantId aggregate query."
                    ),
                    "NO_ELIGIBLE_ENTRA_ANALYTICS_TABLES",
                )
            else:
                sentinel["entra_ingestion"][workspace_id] = None

            app_links = [
                link
                for link in (
                    self.snapshot.get("ai_details", {}).get(
                        "app_insights_links",
                        [],
                    )
                    or []
                )
                if link.get("workspace_status") == "INCLUDED"
                and _normalized_resource_id(link.get("workspace_id"))
                == _normalized_resource_id(workspace_id)
                and link.get("component_id")
            ]
            app_component_ids = sorted(
                {
                    str(link["component_id"])
                    for link in app_links
                },
                key=str.lower,
            )
            app_tables = sorted(
                name
                for name in table_names.intersection(
                    APPLICATION_INSIGHTS_TABLES
                )
                if table_plan_by_name.get(name, "").lower() == "analytics"
            )
            if app_component_ids and app_tables:
                sentinel["app_insights_ingestion"][
                    workspace_id
                ] = self._log_query(
                    "Application Insights Aggregate Ingestion",
                    workspace_id,
                    customer_id,
                    _app_insights_ingestion_query(
                        app_tables,
                        self.lookback_days,
                        app_component_ids,
                    ),
                )
            elif app_component_ids:
                sentinel["app_insights_ingestion"][workspace_id] = None
                self._gap(
                    "Application Insights Aggregate Ingestion",
                    workspace_id,
                    (
                        "No relevant Analytics-plan Application Insights table "
                        "was eligible for an exact component aggregate query."
                    ),
                    "NO_ELIGIBLE_APP_INSIGHTS_TABLES",
                )
            else:
                sentinel["app_insights_ingestion"][workspace_id] = None

            if (
                "SentinelHealth" in table_names
                and table_plan_by_name.get("SentinelHealth", "").lower()
                == "analytics"
            ):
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
                        (
                            "SentinelHealth was absent or not on the Analytics plan; "
                            "AIxSec did not issue a billed Basic/Auxiliary /search query, so "
                            "connector and analytics rule execution health is unverified."
                        ),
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

        def collect_account(
            account: dict[str, Any],
        ) -> tuple[str, PagedResult | None, PagedResult | None]:
            resource_id = str(account["id"])
            deployments_url = self._arm_url(
                f"{resource_id}/deployments",
                {"api-version": COGNITIVE_API},
            )
            deployments = self._paged("AI Model Deployments", resource_id, deployments_url)
            rai_url = self._arm_url(
                f"{resource_id}/raiPolicies",
                {"api-version": COGNITIVE_API},
            )
            rai_policies = self._paged("AI RAI Policies", resource_id, rai_url)
            return resource_id, deployments, rai_policies

        for resource_id, deployments, rai_policies in self._parallel_map(
            "AI account configuration reads",
            accounts,
            collect_account,
            succeeded=lambda item: (
                item[1] is not None
                and item[1].complete
                and item[2] is not None
                and item[2].complete
            ),
        ):
            self.snapshot["ai_details"]["deployments"][resource_id] = (
                deployments.items if deployments else None
            )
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
        with self.progress.phase(
            "Collecting sanitized API Management relationships",
            workers=1,
        ):
            self._collect_apim_relationships_impl(services)

    def _collect_apim_relationships_impl(
        self,
        services: list[dict[str, Any]],
    ) -> None:
        endpoint_resources = self._known_ai_endpoint_resources()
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
        with self.progress.phase(
            "Collecting Microsoft Graph identity evidence",
            workers=1,
        ):
            self._collect_graph_impl()

    def _collect_graph_impl(self) -> None:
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
                + urlencode(
                    {
                        "$select": "id,displayName,userPrincipalName",
                        "$count": "true",
                    }
                )
            )
            members = self._paged(
                "Graph Privileged Group Membership",
                group_id,
                members_url,
                request_headers={"ConsistencyLevel": "eventual"},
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

        if not self._collect_graph_registration_report(
            graph,
            tenant_scope,
            privileged_users,
        ):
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

    def _record_graph_cli_unavailable(self) -> None:
        tenant_scope = f"/tenants/{self.tenant_id}"
        graph = self.snapshot["graph"]
        component_fields = {
            "Graph Conditional Access": "conditional_access",
            "Graph Risky Users": "risky_users",
            "Graph Privileged Sign-ins": "sign_ins",
            "Graph Authentication Registration": "registrations",
        }
        source_components = {
            str(item.get("component") or "")
            for item in self.snapshot.get("sources", [])
        }
        for component, field in component_fields.items():
            if component not in source_components:
                graph[field] = None
        if "Graph Authentication Registration" not in source_components:
            graph["registration_report"] = {
                "attempted": True,
                "state": "FAILED",
                "complete": False,
                "target_user_ids": [],
                "returned_target_user_ids": [],
                "valid_target_user_ids": [],
                "invalid_target_user_ids": [],
                "unreturned_target_user_ids": [],
            }
        if not any(
            str(item.get("component") or "") == "Microsoft Graph Session"
            for item in self.snapshot.get("coverage_gaps", [])
        ):
            self._gap(
                "Microsoft Graph Session",
                tenant_scope,
                (
                    "The current Azure CLI session could not provide Microsoft Graph "
                    "access. Azure evidence already collected remains valid; optional "
                    "Graph identity evidence is UNKNOWN."
                ),
                "GRAPH_TOKEN_UNAVAILABLE",
            )

    def _collect_graph_registration_report(
        self,
        graph_endpoint: str,
        tenant_scope: str,
        privileged_users: list[str],
    ) -> bool:
        if not privileged_users:
            return True
        targets = {
            str(principal_id).strip().lower()
            for principal_id in privileged_users
            if str(principal_id).strip()
        }
        if not targets:
            return True
        self.progress.emit(
            "Graph authentication registration report: "
            f"{len(targets)} privileged identity target(s)"
        )
        component = "Graph Authentication Registration"
        url = (
            f"{graph_endpoint}/v1.0/reports/authenticationMethods/"
            "userRegistrationDetails"
        )
        collected_at = utc_now()
        safe_failed_reason = (
            "Microsoft Graph authentication registration report could not be "
            "read; registration evidence for targeted privileged identities "
            "is UNKNOWN."
        )
        safe_partial_reason = (
            "Microsoft Graph authentication registration report was only "
            "partially read; matched targeted records were retained and "
            "unmatched targets remain UNKNOWN."
        )
        try:
            result = self.client.get_paginated(
                url,
                self.tenant_id,
                item_filter=lambda item: (
                    str(item.get("id") or "").strip().lower()
                    in targets
                ),
                require_item_key=True,
                strict_items=True,
                strict_next_link=True,
            )
        except AzureCliError:
            self._source(
                component,
                tenant_scope,
                "GET",
                url,
                collected_at,
                complete=False,
                error=safe_failed_reason,
            )
            self._gap(
                component,
                tenant_scope,
                safe_failed_reason,
                "GRAPH_TOKEN_UNAVAILABLE",
            )
            self.snapshot["graph"]["registrations"] = None
            self.snapshot["graph"]["sign_ins"] = None
            self.snapshot["graph"]["registration_report"] = {
                "attempted": True,
                "state": "FAILED",
                "complete": False,
                "target_user_ids": sorted(targets),
                "returned_target_user_ids": [],
                "valid_target_user_ids": [],
                "invalid_target_user_ids": [],
                "unreturned_target_user_ids": sorted(targets),
            }
            return False
        except AzureRequestError as exc:
            self._source(
                component,
                tenant_scope,
                "GET",
                url,
                collected_at,
                complete=False,
                error=safe_failed_reason,
            )
            self._gap(
                component,
                tenant_scope,
                safe_failed_reason,
                exc.code or _status_code(exc.status),
                http_status=exc.status,
            )
            self.snapshot["graph"]["registrations"] = None
            self.snapshot["graph"]["registration_report"] = {
                "attempted": True,
                "state": "FAILED",
                "complete": False,
                "target_user_ids": sorted(targets),
                "returned_target_user_ids": [],
                "valid_target_user_ids": [],
                "invalid_target_user_ids": [],
                "unreturned_target_user_ids": sorted(targets),
            }
            return True

        sanitized = [
            _sanitize_graph_registration(item)
            for item in result.items
        ]
        sanitized = [item for item in sanitized if item is not None]
        returned_ids = {
            str(item["id"]).lower() for item in sanitized
        }
        valid_ids = {
            str(item["id"]).lower()
            for item in sanitized
            if item.get("evidenceValid") is True
        }
        invalid_ids = returned_ids - valid_ids
        unreturned_ids = targets - returned_ids
        safe_error = safe_partial_reason if not result.complete else None
        self._source(
            component,
            tenant_scope,
            "GET",
            url,
            collected_at,
            complete=result.complete,
            item_count=len(sanitized),
            page_count=result.pages,
            error=safe_error,
        )
        if not result.complete:
            self._gap(
                component,
                tenant_scope,
                safe_partial_reason,
                result.error_code or "PARTIAL_PAGINATION",
                http_status=result.error_status,
            )
        self.snapshot["graph"]["registrations"] = sanitized
        self.snapshot["graph"]["registration_report"] = {
            "attempted": True,
            "state": "COMPLETE" if result.complete else "PARTIAL",
            "complete": result.complete,
            "target_user_ids": sorted(targets),
            "returned_target_user_ids": sorted(returned_ids),
            "valid_target_user_ids": sorted(valid_ids),
            "invalid_target_user_ids": sorted(invalid_ids),
            "unreturned_target_user_ids": sorted(unreturned_ids),
        }
        return True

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
        request_headers: dict[str, str] | None = None,
    ) -> PagedResult | None:
        collected_at = utc_now()
        try:
            pagination_options = (
                {"headers": request_headers}
                if request_headers
                else {}
            )
            result = self.client.get_paginated(
                url,
                self.tenant_id,
                **pagination_options,
            )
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
            with self.progress.phase(
                f"{component} Resource Graph query",
                workers=1,
            ):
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
        decision = role_definition_decision(definition)
        return decision["privileged"] is not False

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

    def _parallel_map(
        self,
        label: str,
        items: Iterable[T],
        function: Callable[[T], R],
        *,
        succeeded: Callable[[R], bool] | None = None,
    ) -> list[R]:
        ordered_items = list(items)
        if not ordered_items:
            return []
        is_success = succeeded or (lambda result: result is not None)
        self.progress.start_batch(
            label,
            len(ordered_items),
            workers=min(self.workers, len(ordered_items)),
        )
        results: list[R | None] = [None] * len(ordered_items)
        aborted = False
        try:
            if self.workers == 1 or len(ordered_items) == 1:
                for index, item in enumerate(ordered_items):
                    result = function(item)
                    results[index] = result
                    self.progress.advance_batch(succeeded=is_success(result))
            else:
                with ThreadPoolExecutor(
                    max_workers=self.workers,
                    thread_name_prefix="aixsec-collect",
                ) as executor:
                    future_indexes = {
                        executor.submit(function, item): index
                        for index, item in enumerate(ordered_items)
                    }
                    for future in as_completed(future_indexes):
                        index = future_indexes[future]
                        result = future.result()
                        results[index] = result
                        self.progress.advance_batch(succeeded=is_success(result))
        except BaseException:
            aborted = True
            raise
        finally:
            self.progress.finish_batch(aborted=aborted)
        return [result for result in results]  # type: ignore[misc]

    def _gap(
        self,
        component: str,
        scope: str,
        reason: str,
        error_code: str | None,
        *,
        http_status: int | None = None,
    ) -> None:
        with self._telemetry_lock:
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
        with self._telemetry_lock:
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
            query_result = self.client.query_log_analytics(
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
        if isinstance(query_result, LogAnalyticsQueryResult):
            rows = query_result.rows
            partial = query_result.partial
            partial_error = query_result.error_message or query_result.error_code
        else:
            rows = query_result
            partial = False
            partial_error = None
        self._source(
            component,
            workspace_id,
            "POST",
            url,
            collected_at,
            complete=not partial,
            item_count=len(rows),
            error=partial_error,
        )
        if partial:
            self._gap(
                component,
                workspace_id,
                partial_error
                or "Log Analytics returned HTTP 200 with a PartialError result.",
                query_result.error_code or "LOG_ANALYTICS_PARTIAL_ERROR",
                http_status=200,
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


def _merge_resource_records(
    existing: list[dict[str, Any]],
    additions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for index, item in enumerate([*existing, *additions]):
        key = (
            _normalized_resource_id(item.get("id"))
            or str(item.get("subscriptionId") or "").lower()
            or f"record:{index}"
        )
        merged[key] = item
    return list(merged.values())


def _parse_workspace_resource_id(
    resource_id: str,
) -> tuple[str, str] | None:
    raw_resource_id = str(resource_id).strip()
    if "?" in raw_resource_id or "#" in raw_resource_id:
        return None
    try:
        parsed = urlsplit(raw_resource_id)
    except ValueError:
        return None
    if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
        return None
    match = re.fullmatch(
        r"/subscriptions/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/"
        r"resourceGroups/([^/?#]+)/"
        r"providers/Microsoft\.OperationalInsights/workspaces/([^/?#]+)",
        parsed.path.rstrip("/"),
        flags=re.IGNORECASE,
    )
    if match is None:
        return None
    subscription_id, resource_group, workspace_name = match.groups()
    return (
        f"/subscriptions/{subscription_id}/resourceGroups/{resource_group}/"
        f"providers/Microsoft.OperationalInsights/workspaces/{workspace_name}",
        subscription_id,
    )


def _resource_subscription_id(resource_id: str) -> str | None:
    match = re.search(
        r"/subscriptions/([^/?]+)",
        str(resource_id),
        flags=re.IGNORECASE,
    )
    return match.group(1) if match else None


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


def _sanitize_pim_policy_assignment(
    assignment: dict[str, Any],
) -> dict[str, Any]:
    properties = assignment.get("properties", {}) or {}
    safe_rule_keys = {
        "isApprovalRequired",
        "approvalMode",
        "isExpirationRequired",
        "maximumDuration",
        "expirationRule",
        "enabledRules",
    }
    effective_rules = []
    for rule in properties.get("effectiveRules", []) or []:
        if not isinstance(rule, dict):
            continue
        if pim_activation_rule_kind(rule) is None:
            continue
        retained = {
            "id": rule.get("id"),
            "ruleType": rule.get("ruleType"),
        }
        for key in safe_rule_keys:
            if key in rule:
                retained[key] = rule.get(key)
        setting = rule.get("setting")
        if isinstance(setting, dict):
            safe_setting = {
                key: setting.get(key)
                for key in safe_rule_keys
                if key in setting
            }
            if safe_setting:
                retained["setting"] = safe_setting
        if len(retained) > 2:
            effective_rules.append(retained)
    return {
        "id": assignment.get("id"),
        "name": assignment.get("name"),
        "type": assignment.get("type"),
        "properties": {
            "scope": properties.get("scope"),
            "roleDefinitionId": properties.get(
                "roleDefinitionId"
            ),
            "policyId": properties.get("policyId"),
            "effectiveRules": effective_rules,
        },
    }


def _sanitize_data_export_rule(rule: dict[str, Any]) -> dict[str, Any]:
    properties = rule.get("properties", {}) or {}
    destination = properties.get("destination", {}) or {}
    return {
        "id": rule.get("id"),
        "name": rule.get("name"),
        "type": rule.get("type"),
        "properties": {
            "createdDate": properties.get("createdDate"),
            "lastModifiedDate": properties.get("lastModifiedDate"),
            "enable": properties.get("enable"),
            "tableNames": [
                str(name)
                for name in properties.get("tableNames", []) or []
                if name
            ],
            "destination": {
                "type": destination.get("type"),
                "resourceId": destination.get("resourceId"),
                "eventHubName": (destination.get("metaData", {}) or {}).get(
                    "eventHubName"
                ),
            },
        },
    }


def _sanitize_foundry_app_insights_connection(
    connection: dict[str, Any],
) -> dict[str, Any] | None:
    if str(connection.get("category") or "").lower() != "appinsights":
        return None
    connection_id = str(connection.get("id") or "")
    connection_type = str(connection.get("type") or "").lower()
    if connection_type not in {
        "microsoft.cognitiveservices/accounts/connections",
        "microsoft.cognitiveservices/accounts/projects/connections",
    }:
        return None
    parsed_connection = _parse_foundry_connection_scope(
        connection_id,
        connection_type,
    )
    if parsed_connection is None:
        return None
    _, connection_subscription_id = parsed_connection
    reported_subscription_id = str(
        connection.get("subscriptionId") or ""
    )
    if (
        reported_subscription_id
        and reported_subscription_id.lower()
        != connection_subscription_id.lower()
    ):
        return None
    resource_id = _parse_app_insights_resource_id(
        str(connection.get("appInsightsResourceId") or "")
    )
    if resource_id is None:
        return None
    return {
        "id": connection_id,
        "name": connection.get("name"),
        "type": connection.get("type"),
        "subscriptionId": connection.get("subscriptionId"),
        "resourceGroup": connection.get("resourceGroup"),
        "properties": {
            "category": connection.get("category"),
            "isSharedToAll": connection.get("isSharedToAll"),
            "metadata": {
                "ResourceId": resource_id,
            },
        },
    }


def _foundry_app_insights_connection_issue(
    connection: dict[str, Any],
) -> dict[str, Any] | None:
    if str(connection.get("category") or "").lower() != "appinsights":
        return None
    connection_id = str(connection.get("id") or "")
    connection_type = str(connection.get("type") or "").lower()
    parsed_connection = _parse_foundry_connection_scope(
        connection_id,
        connection_type,
    )
    if parsed_connection is None:
        return None
    scope_id, connection_subscription_id = parsed_connection
    reported_subscription_id = str(
        connection.get("subscriptionId") or ""
    )
    if (
        reported_subscription_id
        and reported_subscription_id.lower()
        != connection_subscription_id.lower()
    ):
        reason = "CONNECTION_SUBSCRIPTION_MISMATCH"
    elif _parse_app_insights_resource_id(
        str(connection.get("appInsightsResourceId") or "")
    ) is None:
        reason = "INVALID_APP_INSIGHTS_COMPONENT_RESOURCE_ID"
    else:
        return None
    account_id = _account_scope_from_resource_id(scope_id)
    project_id = (
        scope_id if "/projects/" in scope_id.lower() else None
    )
    return {
        "connection_id": connection_id,
        "connection_scope": "project" if project_id else "account",
        "scope_id": scope_id,
        "account_id": account_id,
        "project_id": project_id,
        "reason": reason,
        "invalid_component_id_retained": False,
        "workspace_id_retained": False,
        "target_collected": False,
        "credentials_collected": False,
    }


def _sanitize_app_insights_component(
    component: dict[str, Any],
) -> dict[str, Any]:
    parsed_workspace = _parse_workspace_resource_id(
        str(component.get("workspaceResourceId") or "")
    )
    return {
        "id": component.get("id"),
        "name": component.get("name"),
        "type": component.get("type"),
        "location": component.get("location"),
        "subscriptionId": component.get("subscriptionId"),
        "resourceGroup": component.get("resourceGroup"),
        "properties": {
            "WorkspaceResourceId": (
                parsed_workspace[0] if parsed_workspace else None
            ),
            "publicNetworkAccessForIngestion": component.get(
                "publicNetworkAccessForIngestion"
            ),
            "publicNetworkAccessForQuery": component.get(
                "publicNetworkAccessForQuery"
            ),
            "IngestionMode": component.get("ingestionMode"),
        },
    }


def _sanitize_graph_registration(
    registration: dict[str, Any],
) -> dict[str, Any] | None:
    if not isinstance(registration, dict):
        return None
    principal_id = registration.get("id")
    if not isinstance(principal_id, str) or not principal_id.strip():
        return None
    is_mfa_registered = registration.get("isMfaRegistered")
    is_mfa_capable = registration.get("isMfaCapable")
    methods = registration.get("methodsRegistered")
    methods_valid = isinstance(methods, list) and all(
        isinstance(item, str) for item in methods
    )
    evidence_valid = (
        isinstance(is_mfa_registered, bool)
        and isinstance(is_mfa_capable, bool)
        and methods_valid
    )
    last_updated = registration.get("lastUpdatedDateTime")
    return {
        "id": principal_id.strip(),
        "isMfaRegistered": (
            is_mfa_registered
            if isinstance(is_mfa_registered, bool)
            else None
        ),
        "isMfaCapable": (
            is_mfa_capable
            if isinstance(is_mfa_capable, bool)
            else None
        ),
        "methodsRegistered": methods if methods_valid else None,
        "lastUpdatedDateTime": (
            last_updated if isinstance(last_updated, str) else None
        ),
        "evidenceValid": evidence_valid,
    }


def _connection_parent_scope(connection_id: str) -> str | None:
    lowered = str(connection_id).lower()
    marker = "/connections/"
    index = lowered.rfind(marker)
    if index <= 0:
        return None
    return str(connection_id)[:index].rstrip("/")


def _parse_foundry_connection_scope(
    connection_id: str,
    connection_type: str,
) -> tuple[str, str] | None:
    account_prefix = (
        r"/subscriptions/(?P<subscription>[0-9a-f]{8}-[0-9a-f]{4}-"
        r"[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/"
        r"resourceGroups/[^/?#]+/providers/"
        r"Microsoft\.CognitiveServices/accounts/[^/?#]+"
    )
    normalized_type = str(connection_type).lower()
    if normalized_type == (
        "microsoft.cognitiveservices/accounts/connections"
    ):
        pattern = account_prefix + r"/connections/[^/?#]+"
    elif normalized_type == (
        "microsoft.cognitiveservices/accounts/projects/connections"
    ):
        pattern = (
            account_prefix
            + r"/projects/[^/?#]+/connections/[^/?#]+"
        )
    else:
        return None
    match = re.fullmatch(
        pattern,
        str(connection_id).strip().rstrip("/"),
        flags=re.IGNORECASE,
    )
    if not match:
        return None
    normalized_id = str(connection_id).strip().rstrip("/")
    return (
        normalized_id[: normalized_id.lower().rfind("/connections/")],
        match.group("subscription"),
    )


def _account_scope_from_resource_id(resource_id: str) -> str | None:
    match = re.match(
        (
            r"(?P<account>/subscriptions/[^/]+/resourcegroups/[^/]+/"
            r"providers/microsoft\.cognitiveservices/accounts/[^/]+)"
        ),
        str(resource_id),
        flags=re.IGNORECASE,
    )
    return match.group("account") if match else None


def _parse_app_insights_resource_id(resource_id: str) -> str | None:
    raw_resource_id = str(resource_id).strip()
    if "?" in raw_resource_id or "#" in raw_resource_id:
        return None
    match = re.fullmatch(
        (
            r"/subscriptions/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
            r"[0-9a-f]{4}-[0-9a-f]{12}/resourceGroups/[^/?#]+/"
            r"providers/Microsoft\.Insights/components/[^/?#]+"
        ),
        raw_resource_id.rstrip("/"),
        flags=re.IGNORECASE,
    )
    return raw_resource_id.rstrip("/") if match else None


def _summarize_export_metrics(payload: Any) -> dict[str, Any]:
    expected_names = {
        "recordsexported": "RecordsExported",
        "bytesexported": "BytesExported",
        "exportfailed": "ExportFailed",
    }
    summaries: dict[str, dict[str, Any]] = {}
    metric_errors: list[dict[str, str]] = []
    malformed = False
    if not isinstance(payload, dict):
        return {
            "metrics": {},
            "metric_data_present": False,
            "complete": False,
            "error_code": "INVALID_METRIC_RESPONSE_SHAPE",
            "error_message": "Metric response was not a JSON object.",
            "metric_errors": [],
            "missing_metrics": sorted(expected_names.values()),
            "missing_sample_metrics": sorted(expected_names.values()),
            "malformed": True,
        }
    raw_metrics = payload.get("value")
    if not isinstance(raw_metrics, list):
        raw_metrics = []
        malformed = True
    for metric in raw_metrics:
        if not isinstance(metric, dict):
            malformed = True
            continue
        name_data = metric.get("name", {}) or {}
        if not isinstance(name_data, dict):
            malformed = True
            continue
        name = str(name_data.get("value") or "")
        normalized_name = name.lower()
        if normalized_name not in expected_names:
            continue
        canonical_name = expected_names[normalized_name]
        metric_error_code = str(metric.get("errorCode") or "")
        metric_error_message = str(metric.get("errorMessage") or "")
        metric_error = bool(
            (
                metric_error_code
                and metric_error_code.lower() != "success"
            )
            or (
                metric_error_message
                and not metric_error_code
            )
        )
        if metric_error:
            metric_errors.append(
                {
                    "metric": canonical_name,
                    "error_code": (
                        metric_error_code or "METRIC_ERROR_MESSAGE"
                    ),
                    "error_message": metric_error_message,
                }
            )
        values: list[float] = []
        latest_timestamp: str | None = None
        timeseries = metric.get("timeseries", [])
        if not isinstance(timeseries, list):
            timeseries = []
            malformed = True
        for series in timeseries:
            if not isinstance(series, dict):
                malformed = True
                continue
            data_points = series.get("data", [])
            if not isinstance(data_points, list):
                malformed = True
                continue
            for point in data_points:
                if not isinstance(point, dict):
                    malformed = True
                    continue
                total = point.get("total")
                if (
                    isinstance(total, (int, float))
                    and not isinstance(total, bool)
                    and math.isfinite(float(total))
                ):
                    values.append(float(total))
                    timestamp = point.get("timeStamp")
                    if timestamp and (
                        latest_timestamp is None
                        or str(timestamp) > latest_timestamp
                    ):
                        latest_timestamp = str(timestamp)
        total_value: int | float | None = None
        if values:
            total_value = sum(values)
            if total_value.is_integer():
                total_value = int(total_value)
        summaries[canonical_name] = {
            "data_present": bool(values),
            "total": total_value,
            "latest_timestamp": latest_timestamp,
            "complete": not metric_error,
            "error_code": (
                metric_error_code
                or "METRIC_ERROR_MESSAGE"
                if metric_error
                else None
            ),
            "error_message": metric_error_message or None,
        }
    error = payload.get("error", {}) or {}
    if error and not isinstance(error, dict):
        malformed = True
        error = {}
    error_code = str(error.get("code") or "") if error else ""
    error_message = str(error.get("message") or "") if error else ""
    top_level_error = bool(error_code or error_message)
    missing_metrics = sorted(
        canonical
        for normalized, canonical in expected_names.items()
        if canonical not in summaries
    )
    missing_sample_metrics = sorted(
        canonical
        for canonical in expected_names.values()
        if canonical not in summaries
        or not summaries[canonical].get("data_present")
        or not isinstance(summaries[canonical].get("total"), (int, float))
    )
    complete = not (
        top_level_error
        or metric_errors
        or malformed
        or missing_metrics
        or missing_sample_metrics
    )
    return {
        "metrics": summaries,
        "metric_data_present": any(
            item.get("data_present") for item in summaries.values()
        ),
        "complete": complete,
        "error_code": (
            error_code
            or ("METRIC_ERROR_MESSAGE" if error_message else "")
            or ("METRIC_RESULT_INCOMPLETE" if not complete else "")
            or None
        ),
        "error_message": error_message or None,
        "metric_errors": metric_errors,
        "missing_metrics": missing_metrics,
        "missing_sample_metrics": missing_sample_metrics,
        "malformed": malformed,
    }


def _ingestion_query(
    tables: list[str],
    lookback_days: int,
    source_ids: list[str],
) -> str:
    table_list = ", ".join(tables)
    resource_ids = []
    subscription_ids = []
    for source_id in source_ids:
        normalized = str(source_id).strip().rstrip("/")
        subscription_id = _resource_subscription_id(normalized)
        if (
            subscription_id
            and normalized.lower()
            == f"/subscriptions/{subscription_id}".lower()
        ):
            subscription_ids.append(subscription_id)
        elif normalized.startswith("/"):
            resource_ids.append(normalized)
    clauses = []
    if resource_ids:
        values = ", ".join(
            f"'{value.replace(chr(39), chr(39) * 2)}'"
            for value in sorted(set(resource_ids), key=str.lower)
        )
        clauses.append(
            f"(SourceTable !~ 'AzureActivity' and SourceResourceId in~ ({values}))"
        )
    if subscription_ids:
        values = ", ".join(
            f"'{value.replace(chr(39), chr(39) * 2)}'"
            for value in sorted(set(subscription_ids), key=str.lower)
        )
        clauses.append(
            "(SourceTable =~ 'AzureActivity' "
            f"and SourceSubscriptionId in~ ({values}))"
        )
    source_filter = " or ".join(clauses) if clauses else "false"
    return f"""
union isfuzzy=true withsource=SourceTable {table_list}
| where TimeGenerated >= ago({lookback_days}d)
| extend SourceResourceId = tostring(column_ifexists("_ResourceId", "")),
         SourceSubscriptionId = tostring(column_ifexists("SubscriptionId", "")),
         CategoryValueText = tostring(column_ifexists("CategoryValue", "")),
         CategoryText = tostring(column_ifexists("Category", "")),
         EventIngestionLagSeconds = datetime_diff('second', ingestion_time(), TimeGenerated)
| extend EventCategory = iff(isnotempty(CategoryValueText), CategoryValueText, CategoryText)
| where {source_filter}
| summarize EventCount=count(),
            LastEvent=max(TimeGenerated),
            LastArrival=max(ingestion_time()),
            MaximumEventIngestionLagSeconds=max(EventIngestionLagSeconds)
  by SourceTable, SourceResourceId, SourceSubscriptionId, EventCategory
| order by SourceTable asc, SourceResourceId asc
""".strip()


def _entra_ingestion_query(
    tables: list[str],
    lookback_days: int,
    tenant_id: str,
) -> str:
    table_list = ", ".join(tables)
    safe_tenant_id = str(tenant_id).replace("'", "''")
    return f"""
union isfuzzy=true withsource=SourceTable {table_list}
| where TimeGenerated >= ago({lookback_days}d)
| extend SourceTenantId = tostring(column_ifexists("AADTenantId", "")),
         EventIngestionLagSeconds = datetime_diff('second', ingestion_time(), TimeGenerated)
| where SourceTenantId =~ '{safe_tenant_id}'
| summarize EventCount=count(),
            LastEvent=max(TimeGenerated),
            LastArrival=max(ingestion_time()),
            MaximumEventIngestionLagSeconds=max(EventIngestionLagSeconds)
  by SourceTable, SourceTenantId
| order by SourceTable asc
""".strip()


def _app_insights_ingestion_query(
    tables: list[str],
    lookback_days: int,
    component_ids: list[str],
) -> str:
    table_list = ", ".join(tables)
    values = ", ".join(
        f"'{str(value).replace(chr(39), chr(39) * 2)}'"
        for value in sorted(set(component_ids), key=str.lower)
    )
    return f"""
union isfuzzy=true withsource=SourceTable {table_list}
| where TimeGenerated >= ago({lookback_days}d)
| extend SourceResourceId = tostring(column_ifexists("_ResourceId", "")),
         EventIngestionLagSeconds = datetime_diff('second', ingestion_time(), TimeGenerated)
| where SourceResourceId in~ ({values})
| summarize EventCount=count(),
            LastEvent=max(TimeGenerated),
            LastArrival=max(ingestion_time()),
            MaximumEventIngestionLagSeconds=max(EventIngestionLagSeconds)
  by SourceTable, SourceResourceId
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
            SuccessCount=countif(HealthStatus =~ "Success"),
            InformationalCount=countif(HealthStatus =~ "Informational"),
            FailureCount=countif(HealthStatus !in~ ("Success", "Informational")),
            LastEvent=max(TimeGenerated),
            LastFailure=maxif(TimeGenerated, HealthStatus !in~ ("Success", "Informational"))
  by ResourceType, ResourceKind, ResourceName, ResourceId, Operation
| order by ResourceType asc, ResourceName asc
""".strip()
