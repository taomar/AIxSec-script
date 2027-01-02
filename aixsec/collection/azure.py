from __future__ import annotations

import math
import re
import threading
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from copy import copy
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, TypeVar
from urllib.parse import quote, urlencode, urlsplit

from ..assessment.defender import (
    DEFENDER_ASSESSMENTS_ARG,
    DEFENDER_PLAN_NAMES,
    DEFENDER_PLANS,
    _defender_plan_evidence,
)
from ..assessment.models import ControlStatus, __version__, utc_now
from ..assessment.policy import POLICY_CHECKS, enablement_definition_ids
from ..inventory import AI_GATEWAY_TYPES, AI_PRIMARY_TYPES, is_model_account, linked_dependency_ids
from ..identity import (
    arm_resource_reference,
    canonical_principal_type,
    directory_id,
    graph_interaction_required,
    graph_principal_lookup,
    identity_binding,
    managed_identity_links,
    normalize_principal_id,
)
from ..network import (
    ai_service_endpoint_hosts,
    endpoint_property_values,
    resource_specific_ai_endpoint_host,
    safe_https_host,
)
from ..permissions import (
    identity_access_records,
    pim_activation_rule_kind,
    role_definition_decision,
)
from ..progress import ProgressReporter
from ..scope import display_name, is_microsoft_graph, safe_error_code, subscription_label
from .applications import (
    APP_PROJECTION, CONNECTOR_QUERY, ENVIRONMENT_PROJECTION, application_targets,
    environment_id, project_applications, resource_type as hosted_resource_type, scoped_queries,
)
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
# Enrollments exist only in this preview; the assignment instanceId that enrollments record is read with 2026-07-01.
POLICY_ENROLLMENT_API = "2026-01-01-preview"
POLICY_ASSIGNMENT_INSTANCE_API = "2026-07-01"
COGNITIVE_API = "2024-10-01"
FOUNDRY_API = "2025-06-01"
SEARCH_API = "2025-05-01"
MACHINE_LEARNING_API = "2025-07-01-preview"
KEY_VAULT_API = "2024-11-01"
DIAGNOSTIC_API = "2021-05-01-preview"
DEFENDER_PRICING_API = "2024-01-01"
ENTRA_DIAGNOSTIC_API = "2017-04-01"
SENTINEL_API = "2024-03-01"
WORKSPACE_API = "2023-09-01"
TABLES_API = "2025-02-01"
APIM_API = "2024-05-01"
DATA_EXPORT_API = "2025-07-01"
METRICS_API = "2023-10-01"
DEFAULT_WORKERS = 16
ACTIVITY_PROVIDERS = (
    "Microsoft.Authorization",
    "Microsoft.CognitiveServices",
    "Microsoft.MachineLearningServices",
    "Microsoft.Search",
)
ACTIVITY_SCOPE = (
    "Activity Log: " + ", ".join(ACTIVITY_PROVIDERS) +
    " and exact VMs attached to inventoried Azure ML computes only. "
    "Denials and grant use are observations, not a complete history or proof of non-use."
)
DEFENDER_SCOPE = (
    "Defender assessments: Resource Graph visibility for AI services in subscriptions "
    "with inventoried AI resources. Missing rows do not establish coverage."
)
DEFENDER_QUERY = """
SecurityResources
| where type =~ 'microsoft.security/assessments'
| extend target = coalesce(tostring(properties.resourceDetails.id),
                           tostring(properties.resourceDetails.Id),
                           tostring(properties.resourceDetails.resourceId))
| where target contains '/providers/Microsoft.CognitiveServices/accounts/'
     or target contains '/providers/Microsoft.MachineLearningServices/workspaces/'
     or target contains '/providers/Microsoft.Search/searchServices/'
| project id, name, type, properties
| order by id asc
""".strip()

APIM_SAFE_ROUTE_METADATA_QUERY = r"""
Resources
| where type =~ 'microsoft.apimanagement/service/backends'
| project
    id,
    backend_type=tostring(properties.type),
    backend_url=tostring(properties.url),
    backend_resource_id=tostring(properties.resourceId),
    pool_services=properties.pool.services
"""

def normalize_diagnostic_category(value: Any) -> str:
    return re.sub(r"\s+", "", str(value or "")).casefold()


def _validated_table_plan_index(
    tables: Any,
) -> tuple[dict[str, str], int, list[str]]:
    if not isinstance(tables, list):
        return {}, 0, []
    candidates: dict[str, list[tuple[str, str]]] = {}
    malformed_count = 0
    for table in tables:
        if not isinstance(table, dict):
            malformed_count += 1
            continue
        name = table.get("name")
        properties = table.get("properties")
        if (
            not isinstance(name, str)
            or not name.strip()
            or not isinstance(properties, dict)
        ):
            malformed_count += 1
            continue
        plan_value = properties.get("plan")
        if plan_value is None or plan_value == "":
            plan = "Unreported"
        elif isinstance(plan_value, str) and plan_value.strip():
            plan = plan_value.strip()
        else:
            malformed_count += 1
            continue
        normalized_name = name.strip().casefold()
        candidates.setdefault(normalized_name, []).append(
            (name.strip(), plan)
        )
    duplicate_names = sorted(
        values[0][0]
        for values in candidates.values()
        if len(values) > 1
    )
    index = {
        values[0][0]: values[0][1]
        for values in candidates.values()
        if len(values) == 1
    }
    return index, malformed_count, duplicate_names


AML_WORKSPACE_LOG_CATEGORY_TABLES = {
    "AmlComputeClusterEvent": "AmlComputeClusterEvent",
    "AmlComputeClusterNodeEvent": "AmlComputeClusterNodeEvent",
    "AmlComputeCpuGpuUtilization": "AmlComputeCpuGpuUtilization",
    "AmlComputeJobEvent": "AmlComputeJobEvent",
    "AmlRunStatusChangedEvent": "AmlRunStatusChangedEvent",
    "ComputeInstanceEvent": "AmlComputeInstanceEvent",
    "DataLabelChangeEvent": "AmlDataLabelEvent",
    "DataLabelReadEvent": "AmlDataLabelEvent",
    "DataSetChangeEvent": "AmlDataSetEvent",
    "DataSetReadEvent": "AmlDataSetEvent",
    "DataStoreChangeEvent": "AmlDataStoreEvent",
    "DataStoreReadEvent": "AmlDataStoreEvent",
    "DeploymentEventACI": "AmlDeploymentEvent",
    "DeploymentEventAKS": "AmlDeploymentEvent",
    "DeploymentReadEvent": "AmlDeploymentEvent",
    "EnvironmentChangeEvent": "AmlEnvironmentEvent",
    "EnvironmentReadEvent": "AmlEnvironmentEvent",
    "InferencingOperationACI": "AmlInferencingEvent",
    "InferencingOperationAKS": "AmlInferencingEvent",
    "ManagedNetworkEvent": "AMLManagedNetworkEvent",
    "ModelsActionEvent": "AmlModelsEvent",
    "ModelsChangeEvent": "AmlModelsEvent",
    "ModelsReadEvent": "AmlModelsEvent",
    "PipelineChangeEvent": "AmlPipelineEvent",
    "PipelineReadEvent": "AmlPipelineEvent",
    "RunEvent": "AmlRunEvent",
    "RunReadEvent": "AmlRunEvent",
}

_AML_WORKSPACE_CATEGORY_TABLES_BY_NORMALIZED_NAME = {
    normalize_diagnostic_category(category): table
    for category, table in AML_WORKSPACE_LOG_CATEGORY_TABLES.items()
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
    *{
        table
        for table in AML_WORKSPACE_LOG_CATEGORY_TABLES.values()
        if table
    },
}

APIM_DIAGNOSTIC_CATEGORY_DEDICATED_TABLES = {
    "developerportalauditlogs": "APIMDevPortalAuditDiagnosticLog",
    "gatewayllmlogs": "ApiManagementGatewayLlmLog",
    "gatewaylogs": "ApiManagementGatewayLogs",
    "gatewaymcplogs": "ApiManagementGatewayMCPLog",
    "websocketconnectionlogs": "ApiManagementWebSocketConnectionLogs",
}

AML_ONLINE_ENDPOINT_DIAGNOSTIC_CATEGORY_DEDICATED_TABLES = {
    "amlonlineendpointconsolelog": "AmlOnlineEndpointConsoleLog",
    "amlonlineendpointeventlog": "AmlOnlineEndpointEventLog",
    "amlonlineendpointtrafficlog": "AmlOnlineEndpointTrafficLog",
}

AML_WORKSPACE_DIAGNOSTIC_CATEGORY_DEDICATED_TABLES = {
    category: table
    for category, table in (
        _AML_WORKSPACE_CATEGORY_TABLES_BY_NORMALIZED_NAME.items()
    )
    if table
}

DIAGNOSTIC_SOURCE_CATEGORY_DEDICATED_TABLES = {
    "microsoft.apimanagement/service": (
        APIM_DIAGNOSTIC_CATEGORY_DEDICATED_TABLES
    ),
    "microsoft.machinelearningservices/workspaces": (
        AML_WORKSPACE_DIAGNOSTIC_CATEGORY_DEDICATED_TABLES
    ),
    "microsoft.machinelearningservices/workspaces/onlineendpoints": (
        AML_ONLINE_ENDPOINT_DIAGNOSTIC_CATEGORY_DEDICATED_TABLES
    ),
}

DIAGNOSTIC_CATEGORY_DEDICATED_TABLES = {
    category: table
    for category_tables in (
        DIAGNOSTIC_SOURCE_CATEGORY_DEDICATED_TABLES.values()
    )
    for category, table in category_tables.items()
}

_diagnostic_table_category_sets: dict[str, set[str]] = {}
for _category, _table in DIAGNOSTIC_CATEGORY_DEDICATED_TABLES.items():
    _diagnostic_table_category_sets.setdefault(
        _table.casefold(),
        set(),
    ).add(_category)
DIAGNOSTIC_TABLE_CATEGORIES = {
    table: frozenset(categories)
    for table, categories in _diagnostic_table_category_sets.items()
}

DIAGNOSTIC_TABLE_SOURCE_ID_STATES = {
    "amlcomputeclusternodeevent": "SOURCE_ID_NOT_DOCUMENTED",
}


def _diagnostic_category_tables_for_source_type(
    source_type: str,
) -> dict[str, str]:
    return DIAGNOSTIC_SOURCE_CATEGORY_DEDICATED_TABLES.get(
        str(source_type or "").casefold(),
        {},
    )


def _documented_group_categories(
    source_type: str,
    category_groups: list[str],
) -> list[str]:
    if str(source_type or "").casefold() != (
        "microsoft.machinelearningservices/workspaces"
    ):
        return []
    if not any(
        normalize_diagnostic_category(group) == "alllogs"
        for group in category_groups
    ):
        return []
    return list(AML_WORKSPACE_LOG_CATEGORY_TABLES)


def _diagnostic_category_unavailable_reason(
    source_type: str,
    category: str,
    _destination_mode: str,
) -> str:
    normalized_type = str(source_type or "").casefold()
    normalized_category = normalize_diagnostic_category(category)
    if normalized_type != (
        "microsoft.machinelearningservices/workspaces"
    ):
        return "UNMAPPED_CATEGORY"
    if normalized_category not in (
        _AML_WORKSPACE_CATEGORY_TABLES_BY_NORMALIZED_NAME
    ):
        return "UNSUPPORTED_OR_UNDOCUMENTED_CATEGORY"
    return "UNMAPPED_CATEGORY"


def _diagnostic_route_table_candidates(
    source_type: str,
    categories: list[str],
    category_groups: list[str],
    destination_mode: str,
    resolved_group_categories: list[str],
) -> dict[str, list[str]]:
    normalized_type = str(source_type or "").lower()
    normalized_mode = str(
        destination_mode or "UNREPORTED"
    ).upper()
    source_category_tables = (
        _diagnostic_category_tables_for_source_type(
            normalized_type
        )
    )
    if normalized_type == "microsoft.resources/subscriptions":
        return {
            category: ["AzureActivity"]
            for category in (
                categories
                or resolved_group_categories
                or category_groups
                or ["ActivityLog"]
            )
        }
    effective_categories = list(
        dict.fromkeys(
            [
                *categories,
                *resolved_group_categories,
            ]
        )
    )
    if not effective_categories and category_groups:
        if normalized_type == "microsoft.apimanagement/service":
            effective_categories = [
                value
                for value in source_category_tables
            ]
        elif documented_categories := _documented_group_categories(
            normalized_type,
            category_groups,
        ):
            effective_categories = documented_categories
        else:
            effective_categories = list(category_groups)
    result: dict[str, list[str]] = {}
    for category in effective_categories:
        normalized_category = normalize_diagnostic_category(
            category
        )
        dedicated = source_category_tables.get(
            normalized_category
        )
        if normalized_mode in {
            "DEDICATED",
            "DEFAULT_DEDICATED",
        }:
            candidates = [dedicated] if dedicated else []
        elif normalized_mode in {
            "AZUREDIAGNOSTICS",
            "DEFAULT_AZUREDIAGNOSTICS",
        }:
            candidates = ["AzureDiagnostics"]
        elif dedicated:
            candidates = [dedicated, "AzureDiagnostics"]
        elif (
            normalized_type
            == "microsoft.machinelearningservices/workspaces"
            and normalized_category
            in _AML_WORKSPACE_CATEGORY_TABLES_BY_NORMALIZED_NAME
        ):
            candidates = ["AzureDiagnostics"]
        elif normalized_type in {
            "microsoft.apimanagement/service",
            "microsoft.machinelearningservices/workspaces",
        }:
            candidates = []
        else:
            candidates = ["AzureDiagnostics"]
        result[str(category)] = list(
            dict.fromkeys(candidates)
        )
    return result


def _plan_diagnostic_route_tables(
    route: dict[str, Any],
    table_plan_by_name: dict[str, str],
) -> tuple[dict[str, dict[str, Any]], set[str], str]:
    table_name_by_lower = {
        name.lower(): name
        for name in table_plan_by_name
    }
    category_plans: dict[str, dict[str, Any]] = {}
    query_tables: set[str] = set()
    unavailable_reasons = (
        route.get("category_table_unavailable_reasons", {})
        or {}
    )
    for category, candidates in (
        route.get("category_table_candidates", {})
        or {}
    ).items():
        available = []
        skipped = []
        missing = []
        unattributable = []
        for candidate in candidates or []:
            actual_name = table_name_by_lower.get(
                str(candidate).lower()
            )
            if actual_name is None:
                missing.append(str(candidate))
            elif source_id_state := (
                DIAGNOSTIC_TABLE_SOURCE_ID_STATES.get(
                    actual_name.casefold()
                )
            ):
                unattributable.append(
                    {
                        "name": actual_name,
                        "state": source_id_state,
                    }
                )
            elif (
                table_plan_by_name.get(
                    actual_name,
                    "",
                ).lower()
                == "analytics"
            ):
                available.append(actual_name)
                query_tables.add(actual_name)
            else:
                skipped.append(
                    {
                        "name": actual_name,
                        "plan": table_plan_by_name.get(
                            actual_name
                        ),
                    }
                )
        category_plans[str(category)] = {
            "candidates": list(candidates or []),
            "queried_tables": available,
            "skipped_tables": skipped,
            "missing_tables": missing,
            "unattributable_tables": unattributable,
            "unavailable_reason": unavailable_reasons.get(
                str(category)
            ),
            "state": (
                "QUERY_PLANNED"
                if available
                else "TABLE_PLAN_UNSUPPORTED"
                if skipped
                else str(
                    unattributable[0]["state"]
                )
                if unattributable
                else "TABLE_NOT_FOUND"
                if candidates
                else str(
                    unavailable_reasons.get(str(category))
                    or "UNMAPPED_CATEGORY"
                )
            ),
        }
    state = (
        "QUERY_PLANNED"
        if category_plans
        and all(
            plan["queried_tables"]
            for plan in category_plans.values()
        )
        else "PARTIAL_QUERY_PLAN"
        if any(
            plan["queried_tables"]
            for plan in category_plans.values()
        )
        else "NO_SUPPORTED_TABLE"
    )
    return category_plans, query_tables, state


ENTRA_DIAGNOSTIC_CATEGORY_TABLES = {
    "AuditLogs": "AuditLogs",
    "SignInLogs": "SigninLogs",
    "NonInteractiveUserSignInLogs": "AADNonInteractiveUserSignInLogs",
    "ServicePrincipalSignInLogs": "AADServicePrincipalSignInLogs",
    "ManagedIdentitySignInLogs": "AADManagedIdentitySignInLogs",
}

ENTRA_LOG_TABLES = set(ENTRA_DIAGNOSTIC_CATEGORY_TABLES.values())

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


def _network_configuration_incomplete(
    resource: dict[str, Any],
) -> bool:
    resource_type = str(resource.get("type") or "").lower()
    if resource_type not in {
        "microsoft.cognitiveservices/accounts",
        "microsoft.search/searchservices",
        "microsoft.machinelearningservices/workspaces",
    }:
        return False
    properties = resource.get("properties")
    if not isinstance(properties, dict):
        return True
    public = properties.get("publicNetworkAccess")
    if public is None:
        return True
    if resource_type in {
        "microsoft.cognitiveservices/accounts",
        "microsoft.search/searchservices",
    } and "disableLocalAuth" not in properties:
        return True
    if str(public).lower() != "enabled":
        return False
    if (
        resource_type
        == "microsoft.machinelearningservices/workspaces"
    ):
        acls = properties.get("networkAcls")
        return (
            not isinstance(acls, dict)
            or "defaultAction" not in acls
            or "ipRules" not in acls
        )
    if resource_type == "microsoft.search/searchservices":
        rules = properties.get("networkRuleSet")
        return (
            not isinstance(rules, dict)
            or "ipRules" not in rules
        )
    acls = properties.get("networkAcls")
    return (
        not isinstance(acls, dict)
        or "defaultAction" not in acls
    )


def _vault_configuration_incomplete(
    resource: dict[str, Any],
) -> bool:
    properties = resource.get("properties")
    if not isinstance(properties, dict):
        return True
    return any(
        key not in properties
        for key in (
            "enableRbacAuthorization",
            "enablePurgeProtection",
            "enableSoftDelete",
            "publicNetworkAccess",
            "networkAcls",
        )
    )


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

MANAGED_IDENTITY_QUERY = r"""
Resources
| where type =~ 'microsoft.managedidentity/userassignedidentities'
    or isnotempty(identity.principalId) or isnotempty(identity.userAssignedIdentities)
| project id, tenantId, identityType=tostring(identity.type), systemPrincipal=tostring(identity.principalId),
          systemTenant=tostring(identity.tenantId), assigned=identity.userAssignedIdentities,
          managedPrincipal=tostring(properties.principalId), managedTenant=tostring(properties.tenantId)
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

# The Defender plan and Sentinel enablement definitions evaluate subscriptions and Log Analytics workspaces, which the
# AI states query above never returns; {definition_ids} is replaced with the assigned enablement definitions.
ENABLEMENT_STATES_QUERY = r"""
PolicyResources
| where type =~ 'microsoft.policyinsights/policystates'
| extend resourceId=tostring(properties.resourceId),
         definitionKey=tolower(tostring(properties.policyDefinitionId))
| where definitionKey in ({definition_ids})
| where resourceId matches regex @'(?i)^/subscriptions/[^/]+$'
    or resourceId matches regex @'(?i)^/subscriptions/[^/]+/resourcegroups/[^/]+/providers/microsoft\.operationalinsights/workspaces/[^/]+$'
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


def _kql_string(value: str) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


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
        include_apim_policy_routing: bool = False,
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
        self.include_apim_policy_routing = include_apim_policy_routing
        self.workers = workers
        self.cli = cli or AzCli(default_timeout=request_timeout)
        self.snapshot: dict[str, Any] = {}
        self._subscription_names: dict[str, str] = {}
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
                progress=self.progress,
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
        self._collect_tenant_name(account, cli_candidates)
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

        subscriptions = self._expand_linked_subscriptions(subscriptions)
        self.snapshot["subscriptions"] = subscriptions
        self._fill_subscription_names(cli_candidates)
        self._refresh_read_names()
        self.selected_subscription_ids = {
            str(item["subscriptionId"]).lower()
            for item in subscriptions
        }
        self.snapshot["metadata"]["scope"][
            "assessed_subscription_count"
        ] = len(subscriptions)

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
        self._collect_ai_network_configuration()
        self._collect_ai_service_endpoints()
        self._collect_foundry_observability(subscription_ids)
        self._collect_entra_diagnostics()
        self._collect_rbac()
        self._collect_pim()
        self._collect_identity_links(subscription_ids)
        self._collect_hosted_applications(subscription_ids)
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
                    "object_lookups": {},
                    "group_members": {},
                    "conditional_access_group_memberships": {},
                    "sign_ins": None,
                    "registrations": None,
                    "registration_report": {
                        "attempted": False,
                        "state": "SKIPPED",
                        "complete": False,
                    },
                }
            )
            for target in self._graph_principal_targets():
                principal_id = normalize_principal_id(
                    target.get("principal_id")
                )
                self.snapshot["graph"]["object_lookups"][
                    principal_id
                ] = {
                    "state": "SKIPPED",
                    "principal_type": target.get(
                        "principal_type"
                    ),
                    "reason": (
                        "Microsoft Graph collection was explicitly "
                        "skipped; the full ARM object ID remains "
                        "available."
                    ),
                }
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

    def _account_matches_cloud(self, row: dict, *, active: bool = False) -> bool:
        clouds = {row[key] for key in ("environmentName", "cloudName") if row.get(key)}
        return clouds == {self.client.profile.name} if clouds else active

    def _collect_tenant_name(self, account: dict, candidates: list[dict]) -> None:
        """Resolve the active directory once. Optional label reads never affect coverage."""
        tenant = self.tenant_id.lower()
        metadata = self.snapshot["metadata"]
        profile = self.client.profile

        def cli_name(row: dict, *, active: bool = False) -> str:
            if str(row.get("tenantId") or "").lower() != tenant:
                return ""
            if not self._account_matches_cloud(row, active=active):
                return ""
            return display_name(row.get("tenantDisplayName"), tenant)

        def keep(name: str, source: str) -> None:
            metadata.update(tenant_name=name, tenant_name_source=source)

        active = cli_name(account, active=True)
        names = {cli_name(row) for row in candidates if isinstance(row, dict)}
        names = (names | {active}) - {""}
        if len(names) == 1:
            keep(names.pop(), "Azure CLI active account" if active else "Azure CLI account list")
            return
        if names:
            metadata["tenant_name_state"] = "CONFLICT"
            return
        if not directory_id(tenant):
            metadata["tenant_name_state"] = "INVALID_RESPONSE"
            return

        self.progress.emit("Checking the active tenant display name")
        state = "NOT_RECORDED"
        # Prefer an exact object GET; use the existing paged ARM client if Graph is off or inconclusive.
        if self.include_graph:
            try:
                with self.progress.read("Graph tenant display name"):
                    org = self.client.request_json(
                        "GET", f"{profile.graph_endpoint}/v1.0/organization/{tenant}?$select=id,displayName", self.tenant_id,
                    )
            except AzureCliError:
                state = "UNREADABLE"
            except AzureRequestError as exc:
                state = "DENIED" if exc.status in (401, 403) else "UNREADABLE"
            else:
                if isinstance(org, dict) and "value" in org:
                    rows = org["value"]
                    org = rows[0] if isinstance(rows, list) and len(rows) == 1 and not org.get("@odata.nextLink") else None
                if isinstance(org, dict) and directory_id(org.get("id")) == tenant:
                    name = display_name(org.get("displayName"), tenant)
                    if name:
                        keep(name, "Microsoft Graph organization")
                        return
                else:
                    state = "INVALID_RESPONSE"
        try:
            with self.progress.read("ARM tenant display name"):
                result = self.client.get_paginated(
                    self._arm_url("/tenants", {"api-version": "2022-12-01"}), self.tenant_id,
                    item_filter=lambda row: directory_id(row.get("tenantId")) == tenant,
                )
        except AzureCliError:
            state = "UNREADABLE"
        except AzureRequestError as exc:
            state = "DENIED" if exc.status in (401, 403) else "UNREADABLE"
        else:
            if not result.complete:
                state = "DENIED" if not result.pages and result.error_status in (401, 403) else "PARTIAL"
            else:
                for row in result.items:
                    if directory_id(row.get("tenantId")) != tenant:
                        continue
                    if row.get("id") and str(row["id"]).lower().rstrip("/") != f"/tenants/{tenant}":
                        metadata["tenant_name_state"] = "INVALID_RESPONSE"
                        return
                    name = display_name(row.get("displayName"), tenant)
                    if name:
                        names.add(name)
                if len(names) == 1:
                    keep(names.pop(), "Azure Resource Manager tenants")
                    return
                if names:
                    state = "CONFLICT"
        metadata["tenant_name_state"] = state

    def _fill_subscription_names(self, candidates: list[dict]) -> None:
        """Fill labels from collected rows only after the subscription has passed scope checks."""
        missing = {
            str(sub["subscriptionId"]).lower(): sub for sub in self.snapshot["subscriptions"]
            if not display_name(sub.get("displayName"), sub["subscriptionId"])
            and str(sub.get("tenantId") or "").lower() == self.tenant_id.lower()
        }
        if not missing:
            return
        labels: dict[str, set[str]] = {}
        for row in self.snapshot.get("subscription_containers") or []:
            sid = directory_id(row.get("subscriptionId"))
            if (sid not in missing or str(row.get("id") or "").lower().rstrip("/") != f"/subscriptions/{sid}"
                    or str(row.get("type") or "").lower() != "microsoft.resources/subscriptions"
                    or str(row.get("tenantId") or self.tenant_id).lower() != self.tenant_id.lower()):
                continue
            name = display_name(row.get("name"), sid)
            if name:
                labels.setdefault(sid, set()).add(name)
        for row in candidates:
            sid = directory_id(row.get("id") or row.get("subscriptionId"))
            if (sid not in missing or (row.get("subscriptionId") and directory_id(row["subscriptionId"]) != sid)
                    or str(row.get("tenantId") or "").lower() != self.tenant_id.lower()
                    or not self._account_matches_cloud(row)):
                continue
            name = display_name(row.get("name") or row.get("displayName"), sid)
            if name:
                labels.setdefault(sid, set()).add(name)
        for sid, values in labels.items():
            sub = missing[sid]
            if len(values) == 1:
                sub["displayName"] = values.pop()
                sub["displayLabel"] = subscription_label(sub["subscriptionId"], sub["displayName"])
            else:
                sub["name_state"] = "CONFLICT"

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
                "apim_policy_routing_enabled": (
                    self.include_apim_policy_routing
                ),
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
                "enrollments": [],
                "assignment_instances": {},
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
                "entra_diagnostic_category_contract": list(
                    ENTRA_DIAGNOSTIC_CATEGORY_TABLES
                ),
                "entra_routes": [],
                "activity_log_alerts": {},
                "scheduled_query_rules": {},
                "metric_alerts": {},
                "action_groups": {},
                "activity_events": {},
            },
            "defender": {
                "assessments": {},
                "pricings": {},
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
            "apim": {
                "relationships": {},
                "policy_routing_opt_in": (
                    self.include_apim_policy_routing
                ),
            },
            "sentinel": {
                "workspaces": {},
                "routes": [],
                "onboarding": {},
                "data_connectors": {},
                "alert_rules": {},
                "tables": {},
                "ingestion": {},
                "ingestion_queried_tables": {},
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
                "object_lookups": {},
                "group_members": {},
                "conditional_access_group_memberships": {},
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
        name = display_name(item.get("displayName"), str(subscription_id)) or display_name(item.get("name"), str(subscription_id))
        return {
            "subscriptionId": subscription_id,
            "displayName": name,
            "state": item.get("state"),
            "tenantId": item.get("tenantId"),
            "isDefault": bool(item.get("isDefault")),
            "displayLabel": subscription_label(subscription_id, name),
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
        queries = (
            ("subscription_containers", "Subscription Container Inventory", SUBSCRIPTION_QUERY),
            ("resources", "AI Resource Inventory", INVENTORY_QUERY),
            ("resource_groups", "Resource Group Inventory", RESOURCE_GROUP_QUERY),
            ("dependencies", "AI Dependency Inventory", DEPENDENCY_QUERY),
        )
        # Defer recovery until the other independent discovery reads have run.
        reads = {
            key: self._read_resource_graph(component, subscriptions, query)
            for key, component, query in queries
        }
        for key, component, query in queries:
            collected_at, result = reads[key]
            if self.max_retries and not result.complete and result.error_code in {"NETWORK_ERROR", "TIMEOUT"}:
                items = self._recover_inventory(component, subscriptions, query, collected_at, result)
            else:
                self._record_resource_graph(component, ",".join(subscriptions), collected_at, result)
                items = result.items
            self.snapshot[key] = _merge_resource_records(self.snapshot[key], items) if merge else items

        if self.snapshot["subscription_containers"]:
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

        self._collect_account_projects(subscriptions)

    def _recover_inventory(
        self, component: str, subscriptions: list[str], query: str, collected_at: str, failed: PagedResult,
    ) -> list[dict[str, Any]]:
        # Split once, not once per subscription. Never grant the recovery pass
        # another transport retry budget or change the shared client's settings.
        middle = (len(subscriptions) + 1) // 2
        items = []
        for batch in (subscriptions[:middle], subscriptions[middle:]):
            if not batch:
                continue
            self.progress.emit(f"Recovering {component} for {len(batch)} subscription(s) before resource checks")
            retry_at, retry = self._read_resource_graph(component, batch, query, recovery=True)
            ids = {sid.lower() for sid in batch}
            earlier = [
                row for row in failed.items
                if len(subscriptions) == 1 or str(
                    _resource_subscription_id(row.get("id", "")) or row.get("subscriptionId")
                ).lower() in ids
            ]
            self.snapshot["metadata"].setdefault("inventory_recovery", []).append({
                "component": component,
                "subscription_ids": list(batch),
                "collected_at": collected_at,
                "error_code": failed.error_code,
                "error": failed.error,
                "initial_pages": failed.pages,
                "retained_before_retry": len(earlier),
                "retried_at": retry_at,
                "recovered": retry.complete,
                "retry_error_code": retry.error_code,
                "retry_error": retry.error,
            })
            # A complete new list supersedes earlier pages. Two partial lists
            # can establish presence, never absence, even if their sizes agree.
            if not retry.complete and earlier:
                retry.items = _merge_resource_records(earlier, retry.items)
                retry.pages += failed.pages
            self._record_resource_graph(component, ",".join(batch), retry_at, retry)
            items.extend(retry.items)
        return items

    def _account_children(
        self, component: str, account_id: str, collection: str, api_version: str,
    ) -> PagedResult | None:
        result = self._paged(
            component, account_id,
            self._arm_url(f"{account_id}/{collection}", {"api-version": api_version}),
        )
        if result is None:
            return None
        expected_type = f"Microsoft.CognitiveServices/accounts/{collection}"
        children = {}
        invalid = 0
        for item in result.items:
            child_id = _direct_child_id(item.get("id"), account_id, collection) if isinstance(item, dict) else None
            if not child_id or str(item.get("type") or expected_type).lower() != expected_type.lower():
                invalid += 1
                continue
            children[child_id.lower()] = {
                **item,
                "id": child_id,
                "name": item.get("name") or child_id.rsplit("/", 1)[1],
                "type": item.get("type") or expected_type,
            }
        if invalid:
            self._gap(
                component, account_id,
                f"{invalid} malformed or wrong-parent record(s) excluded; valid children retained.",
                "INVALID_ACCOUNT_CHILD",
            )
            result.complete = False
        result.items = list(children.values())
        return result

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
            return account, self._account_children(
                "Foundry Projects", account_id, "projects", FOUNDRY_API,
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
                discovered.append(
                    {
                        **project,
                        "subscriptionId": account["subscriptionId"],
                        "resourceGroup": account.get("resourceGroup") or project.get("resourceGroup"),
                        "parentAccountId": account.get("id"),
                    }
                )
        if discovered:
            self.snapshot["resources"] = _merge_resource_records(
                self.snapshot["resources"],
                discovered,
            )

    def _collect_ai_network_configuration(self) -> None:
        targets = [
            resource
            for resource in self.snapshot.get("resources", []) or []
            if _network_configuration_incomplete(resource)
        ]
        if not targets:
            return

        def collect_resource(
            resource: dict[str, Any],
        ) -> tuple[str, dict[str, Any] | None]:
            resource_id = str(resource.get("id") or "")
            resource_type = str(resource.get("type") or "").lower()
            api_version = (
                COGNITIVE_API
                if resource_type
                == "microsoft.cognitiveservices/accounts"
                else SEARCH_API
                if resource_type
                == "microsoft.search/searchservices"
                else MACHINE_LEARNING_API
            )
            payload = self._get(
                "AI Resource Network Configuration",
                resource_id,
                self._arm_url(
                    resource_id,
                    {"api-version": api_version},
                ),
            )
            return (
                resource_id,
                payload if isinstance(payload, dict) else None,
            )

        resources_by_id = {
            _normalized_resource_id(item.get("id")): item
            for item in targets
        }
        for resource_id, payload in self._parallel_map(
            "Exact AI resource configuration reads",
            targets,
            collect_resource,
            succeeded=lambda item: item[1] is not None,
        ):
            resource = resources_by_id[
                _normalized_resource_id(resource_id)
            ]
            if payload is None:
                resource["networkConfigurationEvidence"] = {
                    "state": "PARTIAL",
                    "source": "Exact-scope ARM configuration read",
                }
                continue
            exact_properties = payload.get("properties")
            if not isinstance(exact_properties, dict):
                resource["networkConfigurationEvidence"] = {
                    "state": "MALFORMED",
                    "source": "Exact-scope ARM configuration read",
                }
                self._gap(
                    "AI Resource Network Configuration",
                    resource_id,
                    "The exact-scope ARM response omitted a properties object.",
                    "INVALID_RESPONSE_SHAPE",
                )
                continue
            returned_id = payload.get("id")
            if (
                returned_id
                and _normalized_resource_id(returned_id)
                != _normalized_resource_id(resource_id)
            ):
                resource["networkConfigurationEvidence"] = {
                    "state": "MALFORMED",
                    "source": "Exact-scope ARM configuration read",
                }
                self._gap(
                    "AI Resource Network Configuration",
                    resource_id,
                    "The exact-scope ARM response identified a different resource.",
                    "MISMATCHED_RESOURCE_ID",
                )
                continue
            resource_type = str(resource.get("type") or "").lower()
            defaulted_fields: list[str] = []
            if (
                resource_type
                == "microsoft.search/searchservices"
                and "publicNetworkAccess"
                not in exact_properties
            ):
                exact_properties = {
                    **exact_properties,
                    "publicNetworkAccess": "Enabled",
                }
                defaulted_fields.append("publicNetworkAccess")
            keys = (
                ("publicNetworkAccess", "networkAcls", "disableLocalAuth")
                if resource_type
                == "microsoft.cognitiveservices/accounts"
                else (
                    "publicNetworkAccess",
                    "networkRuleSet",
                    "disableLocalAuth",
                )
                if resource_type
                == "microsoft.search/searchservices"
                else (
                    "publicNetworkAccess",
                    "networkAcls",
                    "allowPublicAccessWhenBehindVnet",
                )
            )
            projected_value = resource.get("properties")
            projected = (
                projected_value
                if isinstance(projected_value, dict)
                else {}
            )
            conflicts = [
                key
                for key in keys
                if key in projected
                and projected.get(key) is not None
                and key in exact_properties
                and exact_properties.get(key) is not None
                and projected.get(key) != exact_properties.get(key)
            ]
            authentication_conflicts = [
                key
                for key in conflicts
                if key == "disableLocalAuth"
            ]
            network_conflicts = [
                key
                for key in conflicts
                if key != "disableLocalAuth"
            ]
            authentication_evidence_state = (
                "NOT_APPLICABLE"
                if "disableLocalAuth" not in keys
                else "CONFLICTING"
                if authentication_conflicts
                else "COMPLETE"
                if "disableLocalAuth" in exact_properties
                else "PROJECTED"
                if "disableLocalAuth" in projected
                else "MISSING"
            )
            for key in keys:
                if key in exact_properties:
                    projected[key] = exact_properties.get(key)
            # Keep Azure's own service endpoint values from the same exact read.
            if not endpoint_property_values(projected):
                for key in ("endpoint", "endpointUrl", "endpoints"):
                    if key in exact_properties:
                        projected[key] = exact_properties.get(key)
                if endpoint_property_values(projected):
                    resource["serviceEndpointEvidence"] = {
                        "state": "COMPLETE",
                        "source": "Exact-scope ARM configuration read",
                    }
            resource["properties"] = projected
            resource["networkConfigurationEvidence"] = {
                "state": (
                    "CONFLICTING"
                    if network_conflicts
                    else "COMPLETE"
                ),
                "source": "Exact-scope ARM configuration read",
                "conflicting_fields": sorted(conflicts),
                "network_conflicting_fields": sorted(
                    network_conflicts
                ),
                "authentication_conflicting_fields": sorted(
                    authentication_conflicts
                ),
                "authentication_evidence_state": (
                    authentication_evidence_state
                ),
                "documented_default_fields": defaulted_fields,
            }

    def _collect_ai_service_endpoints(self) -> None:
        """Read Azure's service endpoint for AI accounts and search services whose row omitted it.

        Uses the same exact-scope ARM GET as the network configuration read and
        keeps only the documented endpoint properties. Nothing is constructed
        from resource names, probed or resolved.
        """
        targets = []
        for resource in self.snapshot.get("resources", []) or []:
            resource_type = str(resource.get("type") or "").lower()
            properties = resource.get("properties")
            if (
                resource_type not in {"microsoft.cognitiveservices/accounts", "microsoft.search/searchservices"}
                or not self._is_primary_ai_resource(resource)
                or not isinstance(properties, dict)
                or endpoint_property_values(properties)
                or resource.get("serviceEndpointEvidence")
            ):
                continue
            network_state = (resource.get("networkConfigurationEvidence") or {}).get("state")
            if network_state in {"PARTIAL", "MALFORMED"}:
                # The same exact read already failed; its gap carries the reason.
                resource["serviceEndpointEvidence"] = {
                    "state": "PARTIAL",
                    "source": "Exact-scope ARM configuration read",
                }
                continue
            targets.append(resource)
        if not targets:
            return

        def collect_resource(resource: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
            resource_id = str(resource.get("id") or "")
            api_version = (
                COGNITIVE_API
                if str(resource.get("type") or "").lower() == "microsoft.cognitiveservices/accounts"
                else SEARCH_API
            )
            payload = self._get(
                "AI Resource Service Endpoint",
                resource_id,
                self._arm_url(resource_id, {"api-version": api_version}),
            )
            return resource, payload if isinstance(payload, dict) else None

        for resource, payload in self._parallel_map(
            "Exact AI service endpoint reads",
            targets,
            collect_resource,
            succeeded=lambda item: item[1] is not None,
        ):
            source = "Exact-scope ARM resource read"
            exact = payload.get("properties") if payload else None
            if (
                not isinstance(exact, dict)
                or (
                    payload.get("id")
                    and _normalized_resource_id(payload.get("id"))
                    != _normalized_resource_id(resource.get("id"))
                )
            ):
                resource["serviceEndpointEvidence"] = {
                    "state": "UNAVAILABLE" if payload is None else "PARTIAL",
                    "source": source,
                }
                continue
            properties = resource["properties"]
            for key in ("endpoint", "endpointUrl", "endpoints"):
                if key in exact:
                    properties[key] = exact.get(key)
            resource["serviceEndpointEvidence"] = {
                "state": "COMPLETE",
                "source": source,
            }

    def _collect_linked_vault_configuration(self) -> None:
        linked_vault_ids = {
            vault.lower(): vault
            for resource in self.snapshot.get("resources", []) or []
            if self._is_primary_ai_resource(resource) and isinstance(resource.get("properties"), dict)
            and (vault := _linked_resource(resource["properties"].get("keyVault"), "microsoft.keyvault/vaults"))
        }
        known = {_normalized_resource_id(row.get("id")) for row in self.snapshot.get("dependencies", [])}
        targets = [
            resource
            for resource in self.snapshot.get("dependencies", []) or []
            if str(resource.get("type") or "").lower()
            == "microsoft.keyvault/vaults"
            and _normalized_resource_id(resource.get("id"))
            in linked_vault_ids
            and not resource.get("configurationEvidence")
            and _vault_configuration_incomplete(resource)
        ]
        # An exact same-scope reference remains usable when ARG missed the vault.
        # Do not treat the reference itself as a confirmed resource.
        attempted = {
            _normalized_resource_id(row.get("scope")) for row in self.snapshot.get("sources", [])
            if row.get("component") == "Linked Key Vault Configuration"
        }
        for key, vault in linked_vault_ids.items():
            if key not in known and key not in attempted and self._resource_id_is_selected(vault):
                targets.append({"id": vault, "type": "Microsoft.KeyVault/vaults"})
        if not targets:
            return

        def collect_vault(
            resource: dict[str, Any],
        ) -> tuple[str, dict[str, Any] | None]:
            resource_id = str(resource.get("id") or "")
            payload = self._get(
                "Linked Key Vault Configuration",
                resource_id,
                self._arm_url(
                    resource_id,
                    {"api-version": KEY_VAULT_API},
                ),
                require_scope_id=_normalized_resource_id(resource_id) not in known,
            )
            return (
                resource_id,
                payload if isinstance(payload, dict) else None,
            )

        by_id = {
            _normalized_resource_id(item.get("id")): item
            for item in targets
        }
        for resource_id, payload in self._parallel_map(
            "Exact linked Key Vault configuration reads",
            targets,
            collect_vault,
            succeeded=lambda item: item[1] is not None,
        ):
            resource = by_id[_normalized_resource_id(resource_id)]
            if payload is None:
                resource["configurationEvidence"] = {
                    "state": "PARTIAL",
                    "source": "Exact-scope ARM configuration read",
                }
                continue
            exact_properties = payload.get("properties")
            if not isinstance(exact_properties, dict):
                resource["configurationEvidence"] = {
                    "state": "MALFORMED",
                    "source": "Exact-scope ARM configuration read",
                }
                self._gap(
                    "Linked Key Vault Configuration",
                    resource_id,
                    "The exact-scope ARM response omitted a properties object.",
                    "INVALID_RESPONSE_SHAPE",
                )
                continue
            returned_id = payload.get("id")
            if (
                returned_id
                and _normalized_resource_id(returned_id)
                != _normalized_resource_id(resource_id)
            ):
                resource["configurationEvidence"] = {
                    "state": "MALFORMED",
                    "source": "Exact-scope ARM configuration read",
                }
                self._gap(
                    "Linked Key Vault Configuration",
                    resource_id,
                    "The exact-scope ARM response identified a different resource.",
                    "MISMATCHED_RESOURCE_ID",
                )
                continue
            keys = (
                "enableRbacAuthorization",
                "enablePurgeProtection",
                "enableSoftDelete",
                "publicNetworkAccess",
                "networkAcls",
                "accessPolicies",
            )
            defaulted_fields: list[str] = []
            defaults = {
                "enableRbacAuthorization": False,
                "enableSoftDelete": True,
                "publicNetworkAccess": "Enabled",
            }
            for key, value in defaults.items():
                if key not in exact_properties:
                    exact_properties = {
                        **exact_properties,
                        key: value,
                    }
                    defaulted_fields.append(key)
            projected_value = resource.get("properties")
            projected = (
                projected_value
                if isinstance(projected_value, dict)
                else {}
            )
            conflicts = [
                key
                for key in keys
                if key in projected
                and projected.get(key) is not None
                and key in exact_properties
                and exact_properties.get(key) is not None
                and projected.get(key) != exact_properties.get(key)
            ]
            for key in keys:
                if key in exact_properties:
                    projected[key] = exact_properties.get(key)
            resource["properties"] = projected
            resource["configurationEvidence"] = {
                "state": "CONFLICTING" if conflicts else "COMPLETE",
                "source": "Exact-scope ARM configuration read",
                "conflicting_fields": sorted(conflicts),
                "documented_default_fields": defaulted_fields,
            }
            if _normalized_resource_id(resource_id) not in known:
                resource.update(name=resource_id.split("/")[-1], subscriptionId=_resource_subscription_id(resource_id),
                                resourceGroup=resource_id.split("/")[4], location=payload.get("location"))
                self.snapshot["dependencies"].append(resource)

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
        monitor = self.snapshot["monitor"]
        monitor["entra_diagnostic_settings"] = (
            settings.items if settings else None
        )
        monitor["entra_diagnostic_category_contract"] = list(
            ENTRA_DIAGNOSTIC_CATEGORY_TABLES
        )
        routes: list[dict[str, Any]] = []
        malformed_record_count = 0
        for setting in settings.items if settings else []:
            if not isinstance(setting, dict):
                malformed_record_count += 1
                continue
            properties = setting.get("properties")
            if not isinstance(properties, dict):
                malformed_record_count += 1
                continue
            logs = properties.get("logs", [])
            if logs is None:
                logs = []
            if not isinstance(logs, list):
                malformed_record_count += 1
                continue
            valid_logs = [
                item
                for item in logs
                if isinstance(item, dict)
                and isinstance(item.get("enabled"), bool)
                and isinstance(item.get("category"), str)
                and str(item.get("category")).strip()
            ]
            malformed_record_count += len(logs) - len(valid_logs)
            enabled_categories = sorted(
                {
                    str(item.get("category")).strip()
                    for item in valid_logs
                    if item.get("enabled") is True
                    and isinstance(item.get("category"), str)
                    and str(item.get("category")).strip()
                }
            )
            workspace_value = properties.get("workspaceId")
            if (
                workspace_value is not None
                and workspace_value != ""
                and not isinstance(workspace_value, str)
            ):
                malformed_record_count += 1
                continue
            workspace_id = str(workspace_value or "").strip()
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
                        else "Tenant diagnostic destinations never broaden subscription scope."
                        if parsed
                        else "Destination is not an exact Log Analytics workspace ARM ID."
                    ),
                }
            )
        if malformed_record_count:
            self._gap(
                "Microsoft Entra Diagnostic Settings",
                tenant_scope,
                (
                    f"{malformed_record_count} malformed setting/log record(s) were excluded; "
                    "valid independent settings were retained."
                ),
                "MALFORMED_ENTRA_DIAGNOSTIC_SETTINGS",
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
            self._collect_linked_vault_configuration()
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
        linked_dependencies = linked_dependency_ids(self.snapshot)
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
            if self._resource_id_is_selected(resource_id) and resource_id not in diagnostics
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
        resource_types = {
            _normalized_resource_id(item.get("id")): str(
                item.get("type") or ""
            ).lower()
            for item in self.snapshot.get("resources", []) or []
            if item.get("id")
        }
        diagnostic_categories = (
            self.snapshot.get("monitor", {}).get(
                "diagnostic_categories",
                {},
            )
            or {}
        )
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
                if not isinstance(properties, dict):
                    continue
                logs = properties.get("logs", [])
                if not isinstance(logs, list):
                    continue
                enabled_logs = [
                    log
                    for log in logs
                    if isinstance(log, dict)
                    if log.get("enabled") is True
                    and (
                        (
                            isinstance(log.get("category"), str)
                            and str(log.get("category")).strip()
                        )
                        or (
                            isinstance(
                                log.get("categoryGroup"),
                                str,
                            )
                            and str(
                                log.get("categoryGroup")
                            ).strip()
                        )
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
                category_names = {
                    normalize_diagnostic_category(
                        log.get("category")
                    ): str(log.get("category")).strip()
                    for log in enabled_logs
                    if normalize_diagnostic_category(
                        log.get("category")
                    )
                }
                category_group_names = {
                    normalize_diagnostic_category(
                        log.get("categoryGroup")
                    ): str(log.get("categoryGroup")).strip()
                    for log in enabled_logs
                    if normalize_diagnostic_category(
                        log.get("categoryGroup")
                    )
                }
                source_type = resource_types.get(
                    _normalized_resource_id(source_id),
                    (
                        "microsoft.resources/subscriptions"
                        if _resource_subscription_id(
                            source_id
                        )
                        and _normalized_resource_id(source_id)
                        == _normalized_resource_id(
                            f"/subscriptions/{_resource_subscription_id(source_id)}"
                        )
                        else ""
                    ),
                )
                source_categories = next(
                    (
                        value
                        for key, value in diagnostic_categories.items()
                        if _normalized_resource_id(key)
                        == _normalized_resource_id(source_id)
                    ),
                    None,
                )
                advertised_log_categories = {
                    str(category.get("name") or "").strip()
                    for category in (source_categories or [])
                    if isinstance(category, dict)
                    and category.get("name")
                    and str(
                        (
                            category.get("properties", {})
                            or {}
                        ).get("categoryType")
                        or "Logs"
                    ).lower()
                    == "logs"
                }
                resolved_group_category_set = {
                    str(category.get("name") or "").strip()
                    for category in (source_categories or [])
                    if isinstance(category, dict)
                    and category.get("name")
                    and str(
                        (
                            category.get("properties", {})
                            or {}
                        ).get("categoryType")
                        or "Logs"
                    ).lower()
                    == "logs"
                    and {
                        normalize_diagnostic_category(value)
                        for value in (
                            (
                                category.get("properties", {})
                                or {}
                            ).get("categoryGroups", [])
                            or []
                        )
                        if normalize_diagnostic_category(value)
                    }.intersection(category_group_names)
                }
                group_category_resolution = (
                    "RESOURCE_CAPABILITIES"
                    if resolved_group_category_set
                    else "UNRESOLVED"
                    if category_group_names
                    else "NOT_APPLICABLE"
                )
                if "alllogs" in category_group_names:
                    if isinstance(source_categories, list):
                        resolved_group_category_set.update(
                            advertised_log_categories
                        )
                        if advertised_log_categories:
                            group_category_resolution = (
                                "RESOURCE_CAPABILITIES"
                            )
                    elif documented_group_categories := (
                        _documented_group_categories(
                            source_type,
                            list(category_group_names.values()),
                        )
                    ):
                        resolved_group_category_set.update(
                            documented_group_categories
                        )
                        group_category_resolution = (
                            "DOCUMENTED_RESOURCE_TYPE_FALLBACK"
                        )
                resolved_group_categories = sorted(
                    resolved_group_category_set,
                    key=str.casefold,
                )
                raw_destination_type = properties.get(
                    "logAnalyticsDestinationType"
                )
                if (
                    isinstance(raw_destination_type, str)
                    and raw_destination_type.strip().lower()
                    == "dedicated"
                ):
                    destination_mode = "DEDICATED"
                elif (
                    isinstance(raw_destination_type, str)
                    and raw_destination_type.strip().lower()
                    == "azurediagnostics"
                ):
                    destination_mode = "AZUREDIAGNOSTICS"
                elif raw_destination_type in {None, ""}:
                    destination_mode = (
                        "DEFAULT_DEDICATED"
                        if source_type
                        == "microsoft.machinelearningservices/workspaces"
                        else "DEFAULT_AZUREDIAGNOSTICS"
                    )
                else:
                    destination_mode = "UNRECOGNIZED"
                category_table_candidates = (
                    _diagnostic_route_table_candidates(
                        source_type,
                        list(category_names.values()),
                        list(category_group_names.values()),
                        destination_mode,
                        resolved_group_categories,
                    )
                )
                category_table_unavailable_reasons = {
                    category: _diagnostic_category_unavailable_reason(
                        source_type,
                        category,
                        destination_mode,
                    )
                    for category, candidates in (
                        category_table_candidates.items()
                    )
                    if not candidates
                }
                route = {
                    "source_id": str(source_id),
                    "source_type": source_type,
                    "workspace_id": str(workspace_id),
                    "setting_id": str(setting_id),
                    "setting_name": str(
                        setting.get("name")
                        or str(setting_id).rstrip("/").split("/")[-1]
                    ),
                    "log_analytics_destination_type": (
                        raw_destination_type
                    ),
                    "log_analytics_destination_mode": (
                        destination_mode
                    ),
                    "enabled_categories": sorted(
                        category_names.values(),
                        key=str.casefold,
                    ),
                    "normalized_enabled_categories": sorted(
                        category_names
                    ),
                    "enabled_category_groups": sorted(
                        category_group_names.values(),
                        key=str.casefold,
                    ),
                    "normalized_enabled_category_groups": sorted(
                        category_group_names
                    ),
                    "resolved_group_categories": (
                        resolved_group_categories
                    ),
                    "group_category_resolution": (
                        group_category_resolution
                    ),
                    "category_table_candidates": (
                        category_table_candidates
                    ),
                    "category_table_unavailable_reasons": (
                        category_table_unavailable_reasons
                    ),
                    "candidate_tables": sorted(
                        {
                            table
                            for values in (
                                category_table_candidates.values()
                            )
                            for table in values
                        },
                        key=str.casefold,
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
        # atScope() includes ancestors, not descendants. Eligibility can exist
        # on the resource even when no active assignment was returned there.
        pim_scopes.update(self._rbac_scopes())
        ordered_scopes = _casefold_unique(pim_scopes)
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
                    f"{scope.rstrip('/')}/providers/Microsoft.Authorization/{operation}",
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
            subscription_scope = re.fullmatch(
                r"/subscriptions/[^/]+",
                scope,
                flags=re.IGNORECASE,
            )
            # The unfiltered subscription list adds assignments made on its resource groups and resources, which
            # atScope() leaves out; each keeps its own scope, so a child-only assignment stays targeted.
            assignment_parameters = {
                "api-version": POLICY_API,
                "$expand": "LatestDefinitionVersion,EffectiveDefinitionVersion",
            }
            if not subscription_scope:
                assignment_parameters["$filter"] = "atScope()"
            assignment_url = self._arm_url(
                f"{scope}/providers/Microsoft.Authorization/policyAssignments",
                assignment_parameters,
            )
            exemption_parameters = {
                "api-version": POLICY_EXEMPTION_API,
            }
            if not subscription_scope:
                exemption_parameters["$filter"] = "atScope()"
            exemption_url = self._arm_url(
                f"{scope}/providers/Microsoft.Authorization/policyExemptions",
                exemption_parameters,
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
                if existing is not item and target == "assignments" and identity_binding(
                    existing.get("identity")
                ) != identity_binding(item.get("identity")):
                    # Display-only marker; the first read's raw assignment and its policy evaluation are kept.
                    existing["identityConflict"] = True
                if scope not in existing["observedAtScopes"]:
                    existing["observedAtScopes"].append(scope)

        self.snapshot["policy"]["assignments"] = list(assignments.values())
        self.snapshot["policy"]["exemptions"] = list(exemptions.values())
        self._collect_policy_enrollments(list(assignments.values()))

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
        catalog_ids = [
            check["definition_id"]
            for check in POLICY_CHECKS
            if check["definition_id"] not in definitions
        ]

        def read_catalog_definition(
            definition_id: str,
        ) -> tuple[str, dict[str, Any] | None]:
            # Existence only: a 404 is a complete read with no definition, not a missing permission.
            payload = self._get(
                "Azure Policy Definitions",
                definition_id,
                self._arm_url(definition_id, {"api-version": POLICY_API}),
                not_found_is_empty=True,
            )
            return (
                definition_id,
                payload if isinstance(payload, dict) else None,
            )

        for definition_id, payload in self._parallel_map(
            "AI policy catalog definition reads",
            catalog_ids,
            read_catalog_definition,
            succeeded=lambda item: item[1] is not None,
        ):
            if isinstance(payload, dict) and payload:
                definitions[definition_id.lower()] = payload
        self.snapshot["policy"]["definitions"] = definitions
        policy_states = self._resource_graph(
            "Azure Policy States",
            [item["subscriptionId"] for item in self.snapshot["subscriptions"]],
            POLICY_STATES_QUERY,
        )
        if policy_states:
            self.snapshot["policy"]["states"] = policy_states.items
        self._collect_enablement_states(list(assignments.values()), definitions)

    def _collect_enablement_states(
        self,
        assignments: list[dict[str, Any]],
        definitions: dict[str, dict[str, Any]],
    ) -> None:
        """Compliance of the assigned Defender plan and Sentinel definitions, for subscriptions and workspaces.

        Its own read under its own component, so the AI-only states read never stands in for it (or the reverse);
        nothing is read when no such definition is assigned.
        """
        definition_ids = enablement_definition_ids(definitions, assignments)
        if not definition_ids:
            return
        result = self._resource_graph(
            "Azure Policy Enablement States",
            [item["subscriptionId"] for item in self.snapshot["subscriptions"]],
            ENABLEMENT_STATES_QUERY.replace(
                "{definition_ids}",
                ", ".join(_kql_string(item) for item in definition_ids),
            ),
        )
        if result:
            self.snapshot["policy"]["enablement_states"] = result.items

    def _collect_policy_enrollments(
        self,
        assignments: list[dict[str, Any]],
    ) -> None:
        """Read where Enroll-mode assignments enforce; nothing is read when no assignment uses Enroll mode.

        An Enroll assignment enforces only on resources an enrollment adds, so for each assessed subscription it
        reaches, the unfiltered enrollment list (direct, inherited and child-scope enrollments) is read once, and
        each such assignment's current instance ID is read so an enrollment made for a deleted and recreated
        assignment isn't counted.
        """
        self.snapshot["policy"]["enrollments"] = []
        self.snapshot["policy"]["assignment_instances"] = {}
        enroll = [
            item
            for item in assignments
            if str(
                (item.get("properties") or {}).get("enforcementMode") or ""
            ).lower()
            == "enroll"
        ]
        if not enroll:
            return
        assessed = {
            str(item.get("subscriptionId") or "").lower()
            for item in self.snapshot["subscriptions"]
        }
        subscriptions: set[str] = set()
        for item in enroll:
            for scope in [
                *(item.get("observedAtScopes") or []),
                (item.get("properties") or {}).get("scope") or "",
            ]:
                match = re.match(
                    r"/subscriptions/([^/]+)",
                    str(scope),
                    flags=re.IGNORECASE,
                )
                if match and match.group(1).lower() in assessed:
                    subscriptions.add(match.group(1).lower())
        self.progress.emit(
            f"Reading policy enrollments for {len(enroll)} Enroll-mode assignment(s) "
            f"in {len(subscriptions)} subscription(s)"
        )
        enrollments: dict[str, dict[str, Any]] = {}

        def read_enrollments(
            subscription_id: str,
        ) -> tuple[str, PagedResult | None]:
            scope = f"/subscriptions/{subscription_id}"
            url = self._arm_url(
                f"{scope}/providers/Microsoft.Authorization/policyEnrollments",
                {"api-version": POLICY_ENROLLMENT_API},
            )
            return scope, self._paged("Azure Policy Enrollments", scope, url)

        for scope, result in self._parallel_map(
            "Azure Policy enrollment reads",
            sorted(subscriptions),
            read_enrollments,
            succeeded=lambda item: item[1] is not None and item[1].complete,
        ):
            for item in (result.items if result else []):
                item_id = str(item.get("id", "")).lower()
                if not item_id:
                    continue
                existing = enrollments.setdefault(
                    item_id,
                    {**item, "observedAtScopes": []},
                )
                if scope not in existing["observedAtScopes"]:
                    existing["observedAtScopes"].append(scope)

        def read_instance(
            assignment: dict[str, Any],
        ) -> tuple[str, Any]:
            assignment_id = str(assignment.get("id") or "")
            payload = self._get(
                "Azure Policy Assignment Instances",
                assignment_id,
                self._arm_url(
                    assignment_id,
                    {"api-version": POLICY_ASSIGNMENT_INSTANCE_API},
                ),
            )
            instance = (
                (payload.get("properties") or {}).get("instanceId")
                if isinstance(payload, dict)
                else None
            )
            return assignment_id.lower(), instance

        instances: dict[str, Any] = {}
        for assignment_id, instance in self._parallel_map(
            "Azure Policy assignment instance reads",
            enroll,
            read_instance,
            succeeded=lambda item: bool(item[1]),
        ):
            instances[assignment_id] = instance or None
        self.snapshot["policy"]["enrollments"] = list(enrollments.values())
        self.snapshot["policy"]["assignment_instances"] = instances

    def _recover_defender_pricings(
        self, scope: str, list_url: str, collected_at: str, failed: PagedResult,
    ) -> PagedResult | None:
        subscription_id = scope.rsplit("/", 1)[-1]
        rows = list(failed.items)
        recovered = []
        for plan in DEFENDER_PLAN_NAMES:
            component = f"{DEFENDER_PLANS} ({plan})"
            url = self._arm_url(
                f"{scope}/providers/Microsoft.Security/pricings/{plan}",
                {"api-version": DEFENDER_PRICING_API},
            )
            started = utc_now()
            error = None
            before = len(rows)
            try:
                with self.progress.read(self._read_label(component, scope)):
                    row = self.client.request_json("GET", url, self.tenant_id)
                # Validate in isolation: a response for the other plan must never supply its tier.
                if _defender_plan_evidence([row], subscription_id, plan)["state"] != "READABLE":
                    raise AzureRequestError(
                        f"The {plan} GET did not return a valid exact subscription pricing row.",
                        code="INVALID_PRICING_RESPONSE",
                    )
                rows.append(row)
                if failed.items and _defender_plan_evidence(rows, subscription_id, plan)["state"] != "READABLE":
                    raise AzureRequestError(
                        f"The {plan} GET conflicts with earlier subscription pricing evidence.",
                        code="CONFLICTING_PRICING_RESPONSE",
                    )
                recovered.append(plan)
            except AzureRequestError as exc:
                error = str(exc)
                self._gap(component, scope, error, exc.code or _status_code(exc.status), http_status=exc.status)
            self._source(
                component, scope, "GET", url, started, complete=error is None,
                item_count=len(rows) - before, error=error,
            )

        # The failed list is provenance, not a third outstanding read in coverage or operator access.
        with self._telemetry_lock:
            self.snapshot["metadata"].setdefault("defender_pricing_recovery", {})[subscription_id] = {
                "component": DEFENDER_PLANS, "scope": scope,
                "method": "GET", "url": redact_url(list_url), "collected_at": collected_at,
                "http_status": failed.error_status, "error_code": failed.error_code,
                "reason": failed.error, "page_count": failed.pages, "item_count": len(failed.items),
                "recovered_plans": recovered,
            }
        if not rows:
            return None
        return PagedResult(
            items=rows, pages=failed.pages + len(recovered),
            complete=len(recovered) == len(DEFENDER_PLAN_NAMES),
        )

    def _collect_cost_monitor_defender(self) -> None:
        now = datetime.now(timezone.utc)
        start = now - timedelta(days=self.lookback_days)
        self.snapshot["metadata"]["activity_window"] = {
            "start": start.isoformat(), "end": now.isoformat(), "scope": ACTIVITY_SCOPE,
        }
        self.snapshot["metadata"]["defender_assessment_scope"] = DEFENDER_SCOPE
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
        dependency_ids = sorted(linked_dependency_ids(self.snapshot))
        diagnostic_targets = sorted(set(ai_resource_ids).union(dependency_ids))
        ai_subscriptions = {
            (_resource_subscription_id(item["id"]) or "").lower()
            for item in self.snapshot["resources"]
            if self._is_primary_ai_resource(item) and item.get("id")
        }
        attached_vms = _attached_vm_ids(self.snapshot["resources"])

        endpoint_jobs: list[tuple[str, str, str, str, str]] = []
        subscription_diagnostic_jobs: list[tuple[str, str, str]] = []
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
                    "cost.alerts",
                    "Cost Management Alerts",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.CostManagement/alerts",
                        {"api-version": "2025-03-01"},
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
                    "monitor.activity_log_alerts",
                    "Activity Log Alerts",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Insights/activityLogAlerts",
                        {"api-version": "2020-10-01"},
                    ),
                ),
                (
                    "monitor.metric_alerts",
                    "Metric Alerts",
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Insights/metricAlerts",
                        {"api-version": "2024-03-01-preview"},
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
                    "defender.pricings",
                    DEFENDER_PLANS,
                    self._arm_url(
                        f"{scope}/providers/Microsoft.Security/pricings",
                        {"api-version": DEFENDER_PRICING_API, "$filter": f"name in ({','.join(DEFENDER_PLAN_NAMES)})"},
                    ),
                ),
            )
            endpoint_jobs.extend(
                (target, subscription_id, component, scope, url)
                for target, component, url in endpoints
            )
            if subscription_id.lower() in ai_subscriptions:
                endpoint_jobs.append((
                    "defender.assessments", subscription_id, DEFENDER_ASSESSMENTS_ARG, scope, DEFENDER_QUERY,
                ))
            # The Activity Logs API permits exactly one selector in addition to the interval.
            selectors = [("resourceProvider", provider) for provider in ACTIVITY_PROVIDERS]
            selectors.extend(("resourceUri", vm) for vm in attached_vms.get(subscription_id.lower(), []))
            for field, value in selectors:
                url = self._arm_url(
                    f"{scope}/providers/Microsoft.Insights/eventtypes/management/values",
                    {
                        "api-version": "2015-04-01",
                        "$filter": f"{activity_filter} and {field} eq '{value}'",
                        "$select": (
                            "eventName,operationName,status,eventTimestamp,"
                            "correlationId,level,resourceId,resourceGroupName,"
                            "resourceProviderName,authorization,subStatus,eventDataId"
                        ),
                    },
                )
                endpoint_jobs.append((
                    "monitor.activity_events", subscription_id, f"Azure Activity Log ({value})", scope, url,
                ))

            if scope not in self.snapshot["monitor"]["diagnostic_settings"]:
                subscription_diagnostics = self._arm_url(
                    f"{scope}/providers/Microsoft.Insights/diagnosticSettings",
                    {"api-version": DIAGNOSTIC_API},
                )
                subscription_diagnostic_jobs.append(
                    (subscription_id, scope, subscription_diagnostics)
                )

        def collect_endpoint(
            job: tuple[str, str, str, str, str],
        ) -> tuple[str, str, PagedResult | None]:
            target, subscription_id, component, scope, request = job
            if target == "defender.assessments":
                result = self._resource_graph(component, [subscription_id], request, scope=scope)
            else:
                result = self._paged(component, scope, request)
            return target, subscription_id, result

        seen_events: dict[str, set[str]] = {}
        events: dict[str, list[dict[str, Any]] | None] = {}
        for target, subscription_id, result in self._parallel_map(
            "Subscription monitoring and security reads",
            endpoint_jobs,
            collect_endpoint,
            succeeded=lambda item: item[2] is not None and item[2].complete,
        ):
            section, name = target.split(".", 1)
            items = result.items if result else None
            if name == "metric_alerts" and items is not None:
                items = self._consumption_rules(subscription_id, items)
            if name == "activity_events":
                events.setdefault(subscription_id, None)
                if items is not None:
                    retained = events[subscription_id]
                    if retained is None:
                        retained = events[subscription_id] = []
                    seen = seen_events.setdefault(subscription_id, set())
                    for item in items:
                        event_id = str(item.get("eventDataId") or "").strip().lower()
                        if event_id and event_id in seen:
                            continue
                        if event_id:
                            seen.add(event_id)
                        retained.append(_activity_projection(item))
                continue
            self.snapshot[section].setdefault(name, {})[subscription_id] = items

        self.snapshot["monitor"]["activity_events"] = events
        self._collect_budget_dependencies()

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

    def _consumption_rules(self, sid: str, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Keep AI consumption criteria, never descriptions, dimensions or webhook properties."""
        namespace = "microsoft.cognitiveservices/accounts"
        metrics = {
            "azureopenairequests", "generatedtokens", "processedprompttokens", "tokentransaction",
            "audiocompletiontokens", "audioprompttokens", "azureopenaiprovisionedmanagedutilizationv2",
            "totalcalls", "successfulcalls", "realtimeusagetime",
        }
        rules = []
        malformed = False
        scope = f"/subscriptions/{sid}"
        for row in rows:
            props = row.get("properties") if isinstance(row, dict) else None
            if not isinstance(props, dict) or not isinstance(props.get("scopes"), list):
                malformed = True
                continue
            criteria = props.get("criteria")
            clauses = criteria.get("allOf") if isinstance(criteria, dict) else None
            # Web-test and PromQL alert definitions do not use platform metric criteria.
            if not isinstance(clauses, list) or not clauses:
                kind = str(criteria.get("odata.type") or "").lower() if isinstance(criteria, dict) else ""
                if "webtest" not in kind and "promql" not in kind:
                    malformed = True
                continue
            targets = _casefold_unique(
                target for value in props["scopes"]
                if (target := _linked_resource(value, namespace))
                and target.lower().startswith(scope.lower() + "/")
            )
            matches = []
            for clause in clauses:
                if (not isinstance(clause, dict) or not isinstance(clause.get("metricName"), str)
                        or not clause["metricName"].strip()):
                    malformed = True
                    continue
                metric = clause["metricName"]
                kind = str(clause.get("metricNamespace") or props.get("targetResourceType") or "").lower()
                if metric.lower() in metrics and (kind == namespace or (not kind and targets)):
                    matches.append(metric)
            if not matches:
                continue
            rule_id = _linked_resource(row.get("id"), "microsoft.insights/metricalerts")
            if (not rule_id or not rule_id.lower().startswith(scope.lower() + "/")
                    or not isinstance(props.get("enabled"), bool) or not props["scopes"]):
                malformed = True
                continue
            rules.append({
                "id": rule_id, "enabled": props["enabled"], "metrics": _casefold_unique(matches),
                "account_scopes": targets, "other_scope_count": len(props["scopes"]) - len(targets),
            })
        if malformed:
            self._gap("Metric Alerts", scope, "Metric rule scope, criteria or state could not be verified.",
                      "INVALID_RESPONSE_SHAPE")
        return rules

    def _collect_budget_dependencies(self) -> None:
        jobs = []
        self.snapshot["monitor"]["action_groups"] = {}
        for sid, budgets in self.snapshot["cost"]["budgets"].items():
            if not budgets:
                continue
            scope = f"/subscriptions/{sid}"
            for group in _budget_action_groups(scope, budgets):
                jobs.append((sid, group, self._arm_url(quote(group, safe="/"), {"api-version": "2021-09-01"})))

        def collect(job: tuple[str, str, str]) -> tuple[str, dict | None]:
            sid, scope, url = job
            group = self._get("Monitor Action Groups", scope, url, not_found_is_empty=True, require_scope_id=True)
            return sid, group

        for sid, group in self._parallel_map(
            "Budget action group reads", jobs, collect, succeeded=lambda item: item[1] is not None,
        ):
            if group is not None:
                groups = self.snapshot["monitor"]["action_groups"].setdefault(sid, [])
                if group:
                    groups.append(group)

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
                    require_scope_id=True,
                )
                if isinstance(payload, dict):
                    workspace = payload
                    if not discovered:
                        workspace_id = str(payload["id"])
                        self.snapshot["dependencies"].append({
                            "id": workspace_id, "name": workspace_id.split("/")[-1],
                            "type": "Microsoft.OperationalInsights/workspaces",
                            "resourceGroup": workspace_id.split("/")[4],
                            "subscriptionId": _resource_subscription_id(workspace_id),
                            "location": payload.get("location"),
                        })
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

            if onboarding is None or not onboarding.complete or onboarding.items:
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
                sentinel["ingestion_queried_tables"][workspace_id] = []
                sentinel["entra_ingestion"][workspace_id] = None
                sentinel["app_insights_ingestion"][workspace_id] = None
                sentinel["health"][workspace_id] = None
                continue

            if tables is None or not tables.complete:
                sentinel["ingestion"][workspace_id] = None
                sentinel["ingestion_queried_tables"][workspace_id] = []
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

            (
                table_plan_by_name,
                malformed_table_record_count,
                duplicate_table_names,
            ) = _validated_table_plan_index(
                sentinel["tables"].get(workspace_id)
            )
            if malformed_table_record_count or duplicate_table_names:
                details = []
                if malformed_table_record_count:
                    details.append(
                        f"{malformed_table_record_count} malformed record(s)"
                    )
                if duplicate_table_names:
                    details.append(
                        f"{len(duplicate_table_names)} duplicate name(s)"
                    )
                self._gap(
                    "Log Analytics Tables",
                    workspace_id,
                    (
                        f"Table metadata contained {' and '.join(details)}; "
                        "ambiguous/invalid tables were excluded while valid unique tables were retained."
                    ),
                    "MALFORMED_OR_DUPLICATE_TABLE_METADATA",
                )
            table_names = set(table_plan_by_name)
            workspace_routes = [
                route
                for route in routes
                if _normalized_resource_id(
                    route.get("workspace_id")
                )
                == _normalized_resource_id(workspace_id)
                and route.get("destination_status")
                == "INCLUDED"
                and route.get("source_id")
            ]
            route_query_tables: set[str] = set()
            for route in workspace_routes:
                (
                    category_plans,
                    planned_tables,
                    table_query_state,
                ) = _plan_diagnostic_route_tables(
                    route,
                    table_plan_by_name,
                )
                route_query_tables.update(planned_tables)
                route["category_query_plans"] = category_plans
                route["queried_tables"] = sorted(
                    planned_tables,
                    key=str.casefold,
                )
                route["lookback_days"] = self.lookback_days
                route["table_query_state"] = table_query_state
            ingestion_tables = sorted(
                route_query_tables,
                key=str.casefold,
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
                for route in workspace_routes
            ]
            sentinel["ingestion_queried_tables"][workspace_id] = (
                list(ingestion_tables)
                if workspace_source_ids and ingestion_tables
                else []
            )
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
                category_plan_states = {
                    str(plan.get("state") or "")
                    for route in workspace_routes
                    for plan in (
                        route.get(
                            "category_query_plans",
                            {},
                        )
                        or {}
                    ).values()
                    if isinstance(plan, dict)
                }
                no_query_reasons = []
                if (
                    "SOURCE_ID_NOT_DOCUMENTED"
                    in category_plan_states
                ):
                    no_query_reasons.append(
                        "A configured resource-specific table has no "
                        "Microsoft-documented _ResourceId or equivalent "
                        "source key, so AIxSec did not issue an unscoped "
                        "query or guess from resource-specific fields."
                    )
                if (
                    "TABLE_PLAN_UNSUPPORTED"
                    in category_plan_states
                ):
                    no_query_reasons.append(
                        "A configured table is Basic, Auxiliary, or has "
                        "an unreported plan; AIxSec does not issue billed "
                        "/search queries."
                    )
                if "TABLE_NOT_FOUND" in category_plan_states:
                    no_query_reasons.append(
                        "A configured candidate table was absent from the "
                        "complete workspace table inventory."
                    )
                if not no_query_reasons:
                    no_query_reasons.append(
                        "No configured category had a supported, "
                        "source-attributable Analytics-plan table."
                    )
                self._gap(
                    "Log Analytics Aggregate Ingestion",
                    workspace_id,
                    " ".join(no_query_reasons),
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
                if ((onboarding and onboarding.items) or sentinel["alert_rules"][workspace_id]
                        or sentinel["data_connectors"][workspace_id]):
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
        accounts = [item for item in self.snapshot["resources"] if is_model_account(item)]
        self.progress.emit(
            f"Inspecting model deployments and RAI policies for {len(accounts)} AI Services account(s)"
        )

        def collect_account(
            account: dict[str, Any],
        ) -> tuple[str, PagedResult | None, PagedResult | None]:
            resource_id = str(account["id"])
            deployments = self._account_children(
                "AI Model Deployments", resource_id, "deployments", COGNITIVE_API,
            )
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

    def _collect_hosted_applications(self, subscription_ids: list[str]) -> None:
        self.snapshot["hosted_apps"] = []
        if not subscription_ids or not any(self._is_primary_ai_resource(r) for r in self.snapshot["resources"]):
            return
        subscriptions = {sid.lower() for sid in subscription_ids}
        tenant = self.tenant_id.lower()

        def read(component: str, scopes: list[str], query: str, expected: set[str] | None = None) -> dict:
            try:
                at, result = self._read_resource_graph(component, scopes, query)
            except AzureCliError:
                at, result = utc_now(), PagedResult([], 0, False, error_code="AZURE_CLI_UNAVAILABLE")
            rows = {}
            invalid = set()
            for item in result.items:
                if not isinstance(item, dict):
                    invalid.add("")
                    continue
                rid = _normalized_resource_id(item.get("id"))
                if (not rid or (item.get("tenantId") and directory_id(item["tenantId"]) != tenant)
                        or (expected is not None and (
                            rid not in expected or hosted_resource_type(rid) != str(item.get("type")).lower()
                        )) or (rid in rows and rows[rid] != item)):
                    invalid.add(rid)
                    continue
                rows[rid] = item
            for rid in invalid:
                rows.pop(rid, None)
            if result.complete and (invalid or (expected is not None and expected != rows.keys())):
                result.complete = False
                result.error_code = "INCOMPLETE_PROJECTION"
            if not result.complete:
                result.error = f"{component} did not return complete, unambiguous metadata; no absence inferred."
                result.error_code = safe_error_code(result.error_code) or "INCOMPLETE_PROJECTION"
            self._record_resource_graph(component, ",".join(scopes), at, result)
            return rows

        def metadata(component: str, ids: set[str], projection: str) -> dict:
            rows = {}
            for sid, expected, query in scoped_queries(ids, projection):
                rows.update(read(component, [sid], query, expected))
            return rows

        with self.progress.phase("Checking AI-related hosted applications", workers=1):
            connectors = read("Hosted application connectors", subscription_ids, CONNECTOR_QUERY)
            targets = application_targets(self.snapshot, list(connectors.values()), tenant, subscriptions)
            rows = metadata("Hosted application ingress", set(targets), APP_PROJECTION)
            environments = metadata("Hosted application environments", {
                env for row in rows.values() if (env := environment_id(row, subscriptions))
                and str(row.get("type")).lower() == "microsoft.app/containerapps"
            }, ENVIRONMENT_PROJECTION)
            self.snapshot["hosted_apps"] = project_applications(targets, rows, environments, subscriptions)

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
            workers=min(self.workers, len(services)),
        ):
            self._collect_apim_relationships_impl(services)

    def _collect_apim_relationships_impl(
        self,
        services: list[dict[str, Any]],
    ) -> None:
        endpoint_resources = self._known_ai_endpoint_resources()
        primary_ids = {
            _normalized_resource_id(item.get("id")): str(item.get("id"))
            for item in self.snapshot.get("resources", [])
            if self._is_primary_ai_resource(item) and item.get("id")
        }
        service_ids = {
            _normalized_resource_id(item.get("id")): str(item.get("id"))
            for item in services
            if item.get("id")
        }
        subscription_ids = sorted(
            {
                subscription_id
                for resource_id in service_ids
                if (
                    subscription_id := _resource_subscription_id(
                        resource_id
                    )
                )
            },
            key=str.lower,
        )
        backend_result = self._resource_graph(
            "API Management Safe Backend Metadata",
            subscription_ids,
            APIM_SAFE_ROUTE_METADATA_QUERY,
        )
        backend_records = _project_apim_backend_metadata(
            backend_result.items if backend_result else [],
            service_ids,
            primary_ids,
            endpoint_resources,
        )
        app_hosts: dict[str, set[str]] = {}
        for app in self.snapshot.get("hosted_apps", []):
            host = app["hosted_application"].get("default_host")
            if host and host not in endpoint_resources:
                app_hosts.setdefault(host, set()).add(app["id"])
        app_hosts = {host: ids for host, ids in app_hosts.items() if len(ids) == 1}
        app_backends = _project_apim_backend_metadata(
            backend_result.items if backend_result and app_hosts else [],
            service_ids,
            {**primary_ids, **{app["id"].lower(): app["id"] for app in self.snapshot.get("hosted_apps", [])}},
            app_hosts,
        )

        def collect_service(
            service: dict[str, Any],
        ) -> dict[str, Any]:
            resource_id = str(service.get("id", ""))
            api_result = self._paged(
                "API Management API Defaults",
                resource_id,
                self._arm_url(
                    f"{resource_id}/apis",
                    {"api-version": APIM_API},
                ),
            )
            product_result = self._paged(
                "API Management Product Scope Metadata",
                resource_id,
                self._arm_url(
                    f"{resource_id}/products",
                    {"api-version": APIM_API},
                ),
            )
            workspace_result = self._paged(
                "API Management Workspace Scope Metadata",
                resource_id,
                self._arm_url(
                    f"{resource_id}/workspaces",
                    {"api-version": APIM_API},
                ),
            )
            service_policy_result = None
            if self.include_apim_policy_routing:
                service_policy_result = self._paged(
                    "API Management Service Policy Routes",
                    resource_id,
                    self._arm_url(
                        f"{resource_id}/policies",
                        {"api-version": APIM_API},
                    ),
                )
            return {
                "resource_id": resource_id,
                "api_result": api_result,
                "product_result": product_result,
                "workspace_result": workspace_result,
                "service_policy_result": service_policy_result,
            }

        service_reads = self._parallel_map(
            "API Management service route metadata reads",
            services,
            collect_service,
            succeeded=lambda item: (
                item["api_result"] is not None
                or backend_result is not None
                or item["service_policy_result"] is not None
            ),
        )
        api_tasks: list[tuple[str, str]] = []
        valid_api_records: dict[
            str,
            list[tuple[str, dict[str, Any]]],
        ] = {}
        invalid_api_metadata_counts: dict[str, int] = {}
        for read in service_reads:
            service_id = _normalized_resource_id(read["resource_id"])
            result = read["api_result"]
            if result is None:
                continue
            for api in result.items:
                if not isinstance(api, dict):
                    invalid_api_metadata_counts[service_id] = (
                        invalid_api_metadata_counts.get(service_id, 0) + 1
                    )
                    continue
                api_id = _direct_child_id(
                    api.get("id"),
                    service_id,
                    "apis",
                )
                if api_id:
                    api_tasks.append((service_id, api_id))
                    valid_api_records.setdefault(service_id, []).append(
                        (api_id, api)
                    )
                else:
                    invalid_api_metadata_counts[service_id] = (
                        invalid_api_metadata_counts.get(service_id, 0) + 1
                    )

        def collect_api(
            task: tuple[str, str],
        ) -> dict[str, Any]:
            service_id, api_id = task
            policy_result = self._paged(
                "API Management API Policy Routes",
                service_ids[service_id],
                self._arm_url(
                    f"{api_id}/policies",
                    {"api-version": APIM_API},
                ),
            )
            operations = self._paged(
                "API Management API Operations",
                service_ids[service_id],
                self._arm_url(
                    f"{api_id}/operations",
                    {"api-version": APIM_API},
                ),
            )
            return {
                "service_id": service_id,
                "api_id": api_id,
                "policy_result": policy_result,
                "operations": operations,
            }

        api_reads = (
            self._parallel_map(
                "API Management API and operation policy discovery",
                api_tasks,
                collect_api,
                succeeded=lambda item: (
                    item["policy_result"] is not None
                    and item["operations"] is not None
                    and item["operations"].complete
                ),
            )
            if self.include_apim_policy_routing
            else []
        )
        operation_tasks: list[tuple[str, str, str]] = []
        invalid_operation_metadata_counts: dict[str, int] = {}
        for read in api_reads:
            operations = read["operations"]
            if operations is None:
                continue
            for operation in operations.items:
                if not isinstance(operation, dict):
                    invalid_operation_metadata_counts[
                        read["service_id"]
                    ] = (
                        invalid_operation_metadata_counts.get(
                            read["service_id"],
                            0,
                        )
                        + 1
                    )
                    continue
                operation_id = _direct_child_id(
                    operation.get("id"),
                    read["api_id"],
                    "operations",
                )
                if operation_id:
                    operation_tasks.append(
                        (
                            read["service_id"],
                            read["api_id"],
                            operation_id,
                        )
                    )
                else:
                    invalid_operation_metadata_counts[
                        read["service_id"]
                    ] = (
                        invalid_operation_metadata_counts.get(
                            read["service_id"],
                            0,
                        )
                        + 1
                    )

        def collect_operation(
            task: tuple[str, str, str],
        ) -> dict[str, Any]:
            service_id, api_id, operation_id = task
            policy_result = self._paged(
                "API Management Operation Policy Routes",
                service_ids[service_id],
                self._arm_url(
                    f"{operation_id}/policies",
                    {"api-version": APIM_API},
                ),
            )
            return {
                "service_id": service_id,
                "api_id": api_id,
                "operation_id": operation_id,
                "policy_result": policy_result,
            }

        operation_reads = (
            self._parallel_map(
                "API Management operation policy reads",
                operation_tasks,
                collect_operation,
                succeeded=lambda item: (
                    item["policy_result"] is not None
                    and item["policy_result"].complete
                ),
            )
            if self.include_apim_policy_routing
            else []
        )
        api_reads_by_id = {
            _normalized_resource_id(item["api_id"]): item
            for item in api_reads
        }
        operations_by_api: dict[str, list[dict[str, Any]]] = {}
        for item in operation_reads:
            operations_by_api.setdefault(
                _normalized_resource_id(item["api_id"]),
                [],
            ).append(item)

        for read in service_reads:
            resource_id = str(read["resource_id"])
            normalized_service_id = _normalized_resource_id(resource_id)
            api_result = read["api_result"]
            matched_resource_ids: set[str] = set()
            app_defaults: set[str] = set()
            policy_apps: set[str] = set()
            indicators = []
            hosted_backends = app_backends[normalized_service_id]

            def record_policy(parsed: dict, level: str, parent: str) -> None:
                declarations = [
                    entry for entry in parsed["indicators"]
                    if not (level == "operation" and entry["policy"] == "llm-content-safety")
                ]
                if declarations:
                    parts = parent.split("/")
                    indicators.append({
                        "scope": level,
                        **({"api": parts[-3] if level == "operation" else parts[-1]} if level != "service" else {}),
                        **({"operation": parts[-1]} if level == "operation" else {}),
                        "read_state": parsed["read_state"], "declarations": declarations,
                    })
                if app_hosts:
                    _merge_apim_policy_stats(
                        _new_apim_policy_stats(), parsed, level, hosted_backends, app_hosts, policy_apps,
                    )

            host_count = 0
            api_default_match_count = 0
            if api_result is not None:
                for _, api in valid_api_records.get(
                    normalized_service_id,
                    [],
                ):
                    raw_properties = api.get("properties")
                    if raw_properties is None:
                        properties: dict[str, Any] = {}
                    elif isinstance(raw_properties, dict):
                        properties = raw_properties
                    else:
                        invalid_api_metadata_counts[
                            normalized_service_id
                        ] = (
                            invalid_api_metadata_counts.get(
                                normalized_service_id,
                                0,
                            )
                            + 1
                        )
                        continue
                    service_url = properties.get("serviceUrl")
                    host = _safe_https_host(service_url)
                    if not host:
                        continue
                    host_count += 1
                    app_defaults.update(app_hosts.get(host, ()))
                    matches = endpoint_resources.get(host, set())
                    if matches:
                        api_default_match_count += 1
                        matched_resource_ids.update(matches)

            service_backends = backend_records.get(
                normalized_service_id,
                {},
            )
            backend_candidate_count = sum(
                bool(
                    _resolve_apim_backend_targets(
                        backend_id,
                        service_backends,
                    )[0]
                )
                for backend_id in service_backends
            )
            backend_pool_count = sum(
                str(record.get("backend_type") or "").lower() == "pool"
                for record in service_backends.values()
            )
            policy_stats = _new_apim_policy_stats()
            service_policy = (
                _parse_apim_policy_collection(
                    read["service_policy_result"],
                    resource_id,
                )
                if self.include_apim_policy_routing
                else _empty_apim_policy_parse()
            )
            _merge_apim_policy_stats(
                policy_stats,
                service_policy,
                "service",
                service_backends,
                endpoint_resources,
                matched_resource_ids,
            )
            service_effective = _policy_routes_by_section(service_policy)
            if self.include_apim_policy_routing:
                record_policy(service_policy, "service", resource_id)
            policy_reads_complete = (
                not self.include_apim_policy_routing
                or (
                    _apim_policy_read_complete(service_policy)
                    and api_result is not None
                    and api_result.complete
                    and not invalid_api_metadata_counts.get(
                        normalized_service_id,
                        0,
                    )
                    and not invalid_operation_metadata_counts.get(
                        normalized_service_id,
                        0,
                    )
                )
            )
            api_policy_map: dict[str, dict[str, Any]] = {}
            api_effective_map: dict[
                str,
                dict[str, list[dict[str, Any]]],
            ] = {}
            if self.include_apim_policy_routing and api_result is not None:
                for api_id, _ in valid_api_records.get(
                    normalized_service_id,
                    [],
                ):
                    api_read = api_reads_by_id.get(
                        _normalized_resource_id(api_id)
                    )
                    if api_read is None:
                        policy_reads_complete = False
                        api_policy = _empty_apim_policy_parse(
                            readable=False
                        )
                    else:
                        api_policy = _parse_apim_policy_collection(
                            api_read["policy_result"],
                            api_id,
                        )
                        if not _apim_policy_read_complete(api_policy):
                            policy_reads_complete = False
                        operations = api_read["operations"]
                        if operations is None or not operations.complete:
                            policy_reads_complete = False
                    api_policy_map[
                        _normalized_resource_id(api_id)
                    ] = api_policy
                    record_policy(api_policy, "api", api_id)
                    _merge_apim_policy_stats(
                        policy_stats,
                        api_policy,
                        "api",
                        service_backends,
                        endpoint_resources,
                        matched_resource_ids,
                    )
                    api_effective, inherited_count = (
                        _inherit_apim_policy_routes(
                            service_effective,
                            api_policy,
                        )
                    )
                    policy_stats[
                        "inherited_policy_route_count"
                    ] += inherited_count
                    api_effective_map[
                        _normalized_resource_id(api_id)
                    ] = api_effective

            if self.include_apim_policy_routing:
                for api_id, operation_items in operations_by_api.items():
                    if api_id not in api_policy_map:
                        continue
                    parent_routes = api_effective_map.get(
                        api_id,
                        service_effective,
                    )
                    for operation_item in operation_items:
                        operation_policy = _parse_apim_policy_collection(
                            operation_item["policy_result"],
                            operation_item["operation_id"],
                        )
                        if not _apim_policy_read_complete(
                            operation_policy
                        ):
                            policy_reads_complete = False
                        record_policy(operation_policy, "operation", operation_item["operation_id"])
                        _merge_apim_policy_stats(
                            policy_stats,
                            operation_policy,
                            "operation",
                            service_backends,
                            endpoint_resources,
                            matched_resource_ids,
                        )
                        _, inherited_count = _inherit_apim_policy_routes(
                            parent_routes,
                            operation_policy,
                        )
                        policy_stats[
                            "inherited_policy_route_count"
                        ] += inherited_count

            product_result = read["product_result"]
            workspace_result = read["workspace_result"]
            blind_spots = {
                "BACKEND_METADATA_INDEX_NOT_DOCUMENTED",
                "EFFECTIVE_POLICY_EXECUTION_NOT_EVALUATED",
                "RUNTIME_TRAFFIC_NOT_OBSERVED",
            }
            if not self.include_apim_policy_routing:
                blind_spots.add("POLICY_ROUTING_NOT_REQUESTED")
            invalid_api_metadata_count = (
                invalid_api_metadata_counts.get(
                    normalized_service_id,
                    0,
                )
            )
            invalid_operation_metadata_count = (
                invalid_operation_metadata_counts.get(
                    normalized_service_id,
                    0,
                )
            )
            if invalid_api_metadata_count:
                blind_spots.add("INVALID_API_METADATA")
            if invalid_operation_metadata_count:
                blind_spots.add("INVALID_OPERATION_METADATA")
            if product_result is None:
                blind_spots.add("PRODUCT_SCOPE_METADATA_UNREADABLE")
            elif product_result.items:
                blind_spots.add("PRODUCT_POLICY_SCOPE_UNASSESSED")
            if workspace_result is None:
                blind_spots.add("WORKSPACE_SCOPE_METADATA_UNREADABLE")
            elif workspace_result.items:
                blind_spots.add("WORKSPACE_POLICY_SCOPE_UNASSESSED")
            if policy_stats["policy_fragment_reference_count"]:
                blind_spots.add("POLICY_FRAGMENT_CONTENT_UNASSESSED")
            if policy_stats["policy_expression_route_count"]:
                blind_spots.add("DYNAMIC_POLICY_ROUTE_UNRESOLVED")
            if policy_stats["policy_parse_failure_count"]:
                blind_spots.add("POLICY_PARSE_INCOMPLETE")
                policy_reads_complete = False

            complete = all(
                (
                    api_result is not None and api_result.complete,
                    backend_result is not None and backend_result.complete,
                    product_result is not None and product_result.complete,
                    workspace_result is not None
                    and workspace_result.complete,
                    policy_reads_complete,
                    not invalid_api_metadata_count,
                    (
                        not self.include_apim_policy_routing
                        or not invalid_operation_metadata_count
                    ),
                )
            )
            if matched_resource_ids:
                state = (
                    "CONFIGURED_AI_ROUTE_OBSERVED"
                    if complete
                    else "CONFIGURED_AI_ROUTE_PARTIAL"
                )
            elif complete:
                state = "UNRESOLVED"
            elif (
                api_result is None
                and backend_result is None
                and (
                    not self.include_apim_policy_routing
                    or read["service_policy_result"] is None
                )
            ):
                state = "UNREADABLE"
            else:
                state = "PARTIAL_UNRESOLVED"
            self.snapshot["apim"]["relationships"][
                normalized_service_id
            ] = {
                "relationship_state": state,
                **({"policy_indicators": indicators} if self.include_apim_policy_routing else {}),
                **({"hosted_app_references": [
                    {"resource_id": rid, "relationship": source}
                    for source, ids in (
                        ("API default", app_defaults),
                        ("Static policy candidate", policy_apps),
                        ("Backend definition only", {
                            rid for record in hosted_backends.values() for rid in record["direct_matches"]
                        } - policy_apps),
                    ) for rid in sorted(ids)
                ]} if app_hosts else {}),
                "matched_resource_ids": sorted(
                    matched_resource_ids,
                    key=str.lower,
                ),
                "api_count_examined": (
                    len(api_result.items) if api_result else 0
                ),
                "invalid_api_metadata_count": (
                    invalid_api_metadata_count
                ),
                "invalid_operation_metadata_count": (
                    invalid_operation_metadata_count
                ),
                "service_url_host_count": host_count,
                "api_default_route_match_count": (
                    api_default_match_count
                ),
                "backend_metadata_count": len(service_backends),
                "backend_metadata_source_state": (
                    "BEST_EFFORT_PROJECTED"
                    if backend_result is not None
                    else "UNAVAILABLE"
                ),
                "backend_ai_candidate_count": backend_candidate_count,
                "backend_pool_count": backend_pool_count,
                "policy_routing_opt_in": (
                    self.include_apim_policy_routing
                ),
                "policy_route_read_state": (
                    "NOT_REQUESTED"
                    if not self.include_apim_policy_routing
                    else "COMPLETE"
                    if policy_reads_complete
                    else "PARTIAL"
                ),
                "policy_route_candidate_count": policy_stats[
                    "policy_route_candidate_count"
                ],
                "policy_route_match_count": policy_stats[
                    "policy_route_match_count"
                ],
                "conditional_policy_route_count": policy_stats[
                    "conditional_policy_route_count"
                ],
                "inherited_policy_route_count": policy_stats[
                    "inherited_policy_route_count"
                ],
                "referenced_backend_route_count": policy_stats[
                    "referenced_backend_route_count"
                ],
                "referenced_pool_route_count": policy_stats[
                    "referenced_pool_route_count"
                ],
                "unresolved_backend_reference_count": policy_stats[
                    "unresolved_backend_reference_count"
                ],
                "out_of_service_backend_reference_count": (
                    policy_stats[
                        "out_of_service_backend_reference_count"
                    ]
                ),
                "policy_expression_route_count": policy_stats[
                    "policy_expression_route_count"
                ],
                "policy_fragment_reference_count": policy_stats[
                    "policy_fragment_reference_count"
                ],
                "policy_parse_failure_count": policy_stats[
                    "policy_parse_failure_count"
                ],
                "policy_scope_route_counts": policy_stats[
                    "policy_scope_route_counts"
                ],
                "product_count_examined": (
                    len(product_result.items)
                    if product_result
                    else 0
                ),
                "workspace_count_examined": (
                    len(workspace_result.items)
                    if workspace_result
                    else 0
                ),
                "configured_route_candidate_count": (
                    host_count
                    + policy_stats["policy_route_candidate_count"]
                ),
                "matched_route_candidate_count": (
                    api_default_match_count
                    + policy_stats["policy_route_match_count"]
                ),
                "route_exclusion_complete": False,
                "effective_routing_observed": False,
                "runtime_traffic_observed": False,
                "blind_spots": sorted(blind_spots),
                "complete": complete,
                "evidence_source": (
                    "APIM API defaults and safe projected route metadata"
                ),
                "evidence_sources": [
                    "Microsoft.ApiManagement/service/apis",
                    (
                        "Best-effort Azure Resource Graph projected APIM "
                        "backend metadata"
                    ),
                    *(
                        [
                            "Opt-in APIM service/API/operation policy XML"
                        ]
                        if self.include_apim_policy_routing
                        else []
                    ),
                ],
            }
        self._sanitize_apim_relationship_records()

    def _sanitize_apim_relationship_records(
        self,
    ) -> None:
        safe_paths = {
            "API Management API Defaults": "/apis",
            "API Management Product Scope Metadata": "/products",
            "API Management Workspace Scope Metadata": "/workspaces",
            "API Management Service Policy Routes": (
                "/policies"
            ),
            "API Management API Policy Routes": (
                "/apis/*/policies"
            ),
            "API Management API Operations": (
                "/apis/*/operations"
            ),
            "API Management Operation Policy Routes": (
                "/apis/*/operations/*/policies"
            ),
        }
        for source in self.snapshot["sources"]:
            component = str(source.get("component") or "")
            if component == "API Management Safe Backend Metadata":
                if source.get("error"):
                    source["error"] = (
                        "API Management safe backend metadata projection "
                        "did not complete; raw provider response was not retained."
                    )
                continue
            suffix = safe_paths.get(component)
            if suffix is None:
                continue
            source["url"] = f"{source.get('scope')}{suffix}"
            if source.get("error"):
                source["error"] = (
                    "API Management route evidence read did not complete; "
                    "raw provider response and policy content were not retained."
                )
        for gap in self.snapshot["coverage_gaps"]:
            component = str(gap.get("component") or "")
            if not component.startswith("API Management "):
                continue
            if component == "API Management Safe Backend Metadata":
                gap["reason"] = (
                    "API Management safe backend metadata projection did not "
                    "complete; raw provider response was not retained."
                )
            elif "Policy Routes" in component:
                gap["reason"] = (
                    "The opt-in API Management policy route read did not "
                    "complete; policy content and raw provider response were "
                    "not retained."
                )
            else:
                gap["reason"] = (
                    "API Management route metadata read did not complete; "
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
            for host in ai_service_endpoint_hosts(resource):
                candidates_by_host.setdefault(host, set()).add(resource_id)
        return {
            host: resource_ids
            for host, resource_ids in candidates_by_host.items()
            if len(resource_ids) == 1
        }

    def _collect_identity_links(self, subscriptions: list[str]) -> None:
        targets = {
            directory_id(target["principal_id"])
            for target in self._graph_principal_targets()
            if target["principal_type"] in {"ServicePrincipal", "ManagedIdentity"}
        } - {""}
        if not targets or not subscriptions:
            return
        component = "Managed identity resource links"
        collected_at = utc_now()
        result = None
        with self.progress.phase(component, workers=1), self.progress.read(component):
            try:
                result = self.client.query_resource_graph(
                    self.tenant_id, subscriptions, MANAGED_IDENTITY_QUERY
                )
                state = "COMPLETE" if result.complete else "PARTIAL"
            except AzureRequestError as exc:
                state = "DENIED" if exc.status == 403 else "UNAVAILABLE"
            except AzureCliError:
                state = "UNAVAILABLE"

        projected = (
            {
                "id": item.get("id"),
                "tenantId": item.get("tenantId"),
                "identity": {
                    "type": item.get("identityType"),
                    "principalId": item.get("systemPrincipal"),
                    "tenantId": item.get("systemTenant"),
                    "userAssignedIdentities": item.get("assigned"),
                },
                "properties": {
                    "principalId": item.get("managedPrincipal"),
                    "tenantId": item.get("managedTenant"),
                },
            }
            for item in (result.items if result else [])
        )
        links = managed_identity_links(
            projected,
            self.tenant_id, {sid.lower() for sid in subscriptions}, targets,
        )
        self.snapshot["managed_identity_evidence"] = {
            "state": state, "tenant_id": self.tenant_id, "links": links,
        }
        self._source(
            component, ",".join(subscriptions), "POST",
            f"{self.client.profile.resource_manager}/providers/Microsoft.ResourceGraph/resources?api-version={RESOURCE_GRAPH_API}",
            collected_at, complete=state == "COMPLETE", item_count=len(links),
            page_count=result.pages if result else 0,
            error=None if state == "COMPLETE" else f"Optional resource link read: {state}.",
        )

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
            request_headers={"Prefer": "include-unknown-enum-members"},
        )
        self.snapshot["graph"]["conditional_access"] = ca_result.items if ca_result else None

        risky_result = self._paged(
            "Graph Risky Users",
            tenant_scope,
            f"{graph}/v1.0/identityProtection/riskyUsers",
        )
        self.snapshot["graph"]["risky_users"] = risky_result.items if risky_result else None

        self._collect_graph_principal_objects(
            graph,
            self._graph_principal_targets(),
        )
        self._collect_graph_owners(graph)
        privileged_users = []
        privileged_groups = set()
        for item in identity_access_records(self.snapshot):
            properties = item.get("properties") or {}
            pid = normalize_principal_id(properties.get("principalId"))
            kind = str(properties.get("principalType") or "").lower()
            if pid and kind in {"user", "group", "foreigngroup"} and self._is_privileged_assignment(item):
                if kind == "user":
                    privileged_users.append(pid)
                else:
                    privileged_groups.add(pid)
        member_targets: list[dict[str, str]] = []
        for group_id in sorted(privileged_groups):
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
                for item in members.items:
                    principal_id = normalize_principal_id(
                        item.get("id")
                    )
                    if not principal_id:
                        continue
                    privileged_users.append(principal_id)
                    member_targets.append(
                        {
                            "principal_id": principal_id,
                            "principal_type": "User",
                        }
                    )
        self._collect_graph_principal_objects(
            graph,
            member_targets,
        )
        privileged_users = sorted(set(privileged_users))
        if not privileged_users:
            return

        self._collect_graph_conditional_access_memberships(
            graph,
            privileged_users,
            self._conditional_access_policy_group_ids(
                ca_result.items if ca_result else []
            ),
        )
        if not self._collect_graph_registration_report(
            graph,
            tenant_scope,
            privileged_users,
        ):
            return

        start = (
            datetime.now(timezone.utc) - timedelta(days=self.lookback_days)
        ).isoformat().replace("+00:00", "Z")

        def collect_sign_ins(
            principal_id: str,
        ) -> tuple[str, PagedResult | None]:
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
            sign_ins = self._paged(
                "Graph Privileged Sign-ins",
                principal_id,
                sign_in_url,
            )
            return principal_id, sign_ins

        for _, sign_ins in self._parallel_map(
            "Graph privileged sign-in reads",
            privileged_users,
            collect_sign_ins,
            succeeded=lambda item: (
                item[1] is not None
                and item[1].complete
            ),
        ):
            if sign_ins:
                self.snapshot["graph"]["sign_ins"].extend(sign_ins.items)

    def _graph_principal_targets(self) -> list[dict[str, str]]:
        targets: dict[str, set[str]] = {}

        def add(value: Any) -> None:
            if not isinstance(value, dict):
                return
            properties = value.get("properties", {}) or {}
            principal_id = normalize_principal_id(
                properties.get("principalId")
            )
            if not principal_id:
                return
            principal_type = canonical_principal_type(
                properties.get("principalType")
            )
            if principal_type != "Unknown":
                targets.setdefault(principal_id, set()).add(
                    principal_type
                )
            else:
                targets.setdefault(principal_id, set())

        for assignment in self.snapshot.get(
            "role_assignments",
            [],
        ):
            add(assignment)
        pim = self.snapshot.get("pim", {}) or {}
        for key in (
            "eligibility_instances",
            "assignment_instances",
        ):
            for instance in pim.get(key, []) or []:
                add(instance)

        result = []
        for principal_id, principal_types in sorted(
            targets.items(),
        ):
            compatible = set(principal_types)
            if compatible <= {
                "ServicePrincipal",
                "ManagedIdentity",
            } and compatible:
                principal_type = (
                    "ServicePrincipal"
                    if "ServicePrincipal" in compatible
                    else "ManagedIdentity"
                )
            elif len(compatible) == 1:
                principal_type = next(iter(compatible))
            elif not compatible:
                principal_type = "Unknown"
            else:
                principal_type = "Multiple"
            result.append(
                {
                    "principal_id": principal_id,
                    "principal_type": principal_type,
                }
            )
        return result

    def _collect_graph_principal_objects(
        self,
        graph_endpoint: str,
        targets: Iterable[dict[str, str]],
        *,
        name_only: bool = False,
    ) -> None:
        lookups = self.snapshot["graph"].setdefault(
            "object_lookups",
            {},
        )
        target_types: dict[str, set[str]] = {}
        for target in targets:
            principal_id = normalize_principal_id(
                target.get("principal_id")
            )
            if not principal_id or principal_id in lookups:
                continue
            principal_type = canonical_principal_type(
                target.get("principal_type")
            )
            target_types.setdefault(principal_id, set()).add(
                principal_type
            )
        pending = []
        for principal_id, types in sorted(
            target_types.items(),
        ):
            compatible = {
                value
                for value in types
                if value != "Unknown"
            }
            if compatible <= {
                "ServicePrincipal",
                "ManagedIdentity",
            } and compatible:
                principal_type = (
                    "ServicePrincipal"
                    if "ServicePrincipal" in compatible
                    else "ManagedIdentity"
                )
            elif len(compatible) == 1:
                principal_type = next(iter(compatible))
            elif not compatible:
                principal_type = "Unknown"
            else:
                principal_type = "Multiple"
            pending.append(
                {
                    "principal_id": principal_id,
                    "principal_type": principal_type,
                }
            )
        if not pending:
            return

        results = self._parallel_map(
            "Graph typed principal lookups",
            pending,
            lambda target: self._graph_principal_lookup(
                graph_endpoint,
                target,
                name_only=name_only,
            ),
            succeeded=lambda item: item[2].get("state")
            in {"RESOLVED", "ID_ONLY"},
        )
        for principal_id, payload, lookup in results:
            lookups[principal_id] = lookup
            if payload is not None:
                self.snapshot["graph"]["objects"][
                    principal_id
                ] = payload

    def _graph_principal_lookup(
        self,
        graph_endpoint: str,
        target: dict[str, str],
        *,
        name_only: bool = False,
    ) -> tuple[str, dict[str, Any] | None, dict[str, Any]]:
        principal_id = normalize_principal_id(
            target.get("principal_id")
        )
        principal_type = canonical_principal_type(
            target.get("principal_type")
        )
        lookup = graph_principal_lookup(principal_type)
        if not lookup:
            return (
                principal_id,
                None,
                {
                    "state": (
                        "TYPE_CONFLICT"
                        if principal_type == "Multiple"
                        else "TYPE_UNAVAILABLE"
                    ),
                    "principal_type": principal_type,
                    "reason": (
                        "No single supported principal type was available "
                        "for a safe typed Microsoft Graph lookup."
                    ),
                },
            )

        collection, fields = lookup
        if name_only:
            fields = ("id", "displayName")
        component_types = {
            "users": "User",
            "groups": "Group",
            "servicePrincipals": "Service Principal",
            "devices": "Device",
        }
        component = (
            f"Graph {component_types[collection]} Resolution"
        )
        url = (
            f"{graph_endpoint}/v1.0/{collection}/"
            f"{quote(principal_id, safe='')}?"
            + urlencode({"$select": ",".join(fields)})
        )
        collected_at = utc_now()

        def failed(reason: str, status: int | None = None, code: str | None = None) -> None:
            # Owner-label failures belong to owner.name_state, not to incomplete assessment reads.
            if not name_only:
                self._source(component, principal_id, "GET", url, collected_at, complete=False, error=reason,
                             http_status=status, error_code=code)

        try:
            with self.progress.read(component):
                response = self.client.request_json(
                    "GET",
                    url,
                    self.tenant_id,
                )
        except AzureCliError:
            reason = (
                "The current Azure CLI session could not provide a "
                "Microsoft Graph token for this optional typed lookup. "
                "The ARM principal type and full object ID remain "
                "available."
            )
            failed(reason)
            return (
                principal_id,
                None,
                {
                    "state": "UNAVAILABLE",
                    "principal_type": principal_type,
                    "error_code": "GRAPH_TOKEN_UNAVAILABLE",
                    "reason": reason,
                },
            )
        except AzureRequestError as exc:
            state = (
                "NOT_FOUND"
                if exc.status == 404
                else "UNREADABLE"
            )
            reason = (
                (
                    "The exact typed object ID was not found in the "
                    "active tenant; AIxSec did not attempt a cross-tenant "
                    "lookup."
                )
                if exc.status == 404
                else (
                    "The typed Microsoft Graph lookup did not return a "
                    "readable display name."
                )
            ) + (
                " The ARM principal type and full object ID remain "
                "available."
            )
            reason = _graph_read_error(exc.status, str(exc), reason)
            failed(reason, exc.status, exc.code or _status_code(exc.status))
            return (
                principal_id,
                None,
                {
                    "state": state,
                    "principal_type": principal_type,
                    "error_code": (
                        exc.code
                        or _status_code(exc.status)
                    ),
                    "http_status": exc.status,
                    "reason": reason,
                },
            )

        returned_id = normalize_principal_id(
            response.get("id")
            if isinstance(response, dict)
            else None
        )
        if (
            not isinstance(response, dict)
            or returned_id != principal_id
        ):
            reason = (
                "The typed Microsoft Graph lookup returned an invalid "
                "or mismatched object. No display name was retained."
            )
            failed(reason)
            return (
                principal_id,
                None,
                {
                    "state": "INVALID_RESPONSE",
                    "principal_type": principal_type,
                    "reason": reason,
                },
            )

        sanitized = {
            "id": returned_id,
            "principalType": principal_type,
        }
        for field in fields:
            if field == "id":
                continue
            value = response.get(field)
            if field == "alternativeNames":
                # Only a managed identity's exact ARM resource IDs are kept; Graph also returns flags and aliases.
                if (
                    isinstance(value, list)
                    and str(response.get("servicePrincipalType") or "").casefold() == "managedidentity"
                ):
                    references: dict[str, str] = {}
                    for ref in map(arm_resource_reference, value):
                        if ref:
                            references.setdefault(ref.casefold(), ref)
                    if references:
                        sanitized["armResourceIds"] = sorted(references.values(), key=str.casefold)
            elif isinstance(value, str) and value.strip():
                sanitized[field] = value.strip()
            elif field == "groupTypes" and isinstance(value, list):
                sanitized[field] = [
                    str(item)
                    for item in value
                    if str(item).strip()
                ]
        resolved = bool(
            sanitized.get("displayName")
            or sanitized.get("userPrincipalName")
        )
        self._source(
            component,
            principal_id,
            "GET",
            url,
            collected_at,
            complete=True,
            item_count=1,
        )
        return (
            principal_id,
            sanitized,
            {
                "state": (
                    "RESOLVED"
                    if resolved
                    else "ID_ONLY"
                ),
                "principal_type": principal_type,
                "reason": (
                    "A display name was returned by the typed "
                    "Microsoft Graph lookup."
                    if resolved
                    else "Microsoft Graph returned the object ID but no "
                    "display name; the full ID remains the label."
                ),
            },
        )

    def _collect_graph_owners(self, endpoint: str) -> None:
        graph = self.snapshot["graph"]
        tenant = directory_id(self.tenant_id)
        if not self.include_graph or not tenant:
            return
        records = graph.setdefault("owner_lookups", {})
        # An app registration belongs to its home tenant. Its alternate key is
        # the client ID, never the enterprise application's object ID.
        pending: dict[tuple[str, str], list[str]] = {}
        for pid, obj in sorted(graph["objects"].items()):
            if not directory_id(pid) or directory_id(obj.get("id")) != pid:
                continue
            kind = obj.get("principalType")
            if kind not in {"Group", "ServicePrincipal", "ManagedIdentity"}:
                continue
            current = records.setdefault(pid, {})
            key = "group" if kind == "Group" else "service_principal"
            if key not in current:
                pending.setdefault((key, pid), []).append(pid)
            if kind != "ServicePrincipal" or "application" in current:
                continue
            subtype = str(obj.get("servicePrincipalType") or "").casefold()
            if subtype == "managedidentity":
                continue
            home = directory_id(obj.get("appOwnerOrganizationId"))
            app = directory_id(obj.get("appId"))
            if subtype == "application" and home == tenant and app:
                pending.setdefault(("application", app), []).append(pid)
            else:
                current["application"] = {
                    "state": "OTHER_TENANT" if home and home != tenant else "NOT_CHECKED",
                    "tenant_id": tenant, "subject_id": app, "owners": [],
                }

        def read(job: tuple[str, str]) -> tuple[tuple[str, str], dict[str, Any]]:
            kind, subject = job
            path = {
                "service_principal": f"servicePrincipals/{subject}",
                "application": f"applications(appId='{subject}')",
                "group": f"groups/{subject}",
            }[kind]
            params = {"$select": "id,displayName"}
            headers = None
            if kind in {"group", "service_principal"}:
                # Projected owner relationships require Graph advanced queries on every page.
                params["$count"] = "true"
                headers = {"ConsistencyLevel": "eventual"}
            url = f"{endpoint}/v1.0/{path}/owners?" + urlencode(params)
            collected_at = utc_now()
            owners: dict[str, dict[str, str]] = {}
            pages = 0
            http_status = None
            failure = ""
            try:
                with self.progress.read(f"Graph {kind.replace('_', ' ').title()} Owners"):
                    result = self.client.get_paginated(url, self.tenant_id, headers=headers)
            except AzureCliError:
                state = "UNAVAILABLE"
            except AzureRequestError as exc:
                http_status = exc.status
                failure = str(exc)
                state = {403: "DENIED", 404: "NOT_FOUND"}.get(exc.status, "UNAVAILABLE")
            else:
                pages = result.pages
                http_status = result.error_status
                failure = result.error or ""
                state = "COMPLETE" if result.complete else "PARTIAL"
                for item in result.items:
                    oid = directory_id(item.get("id")) if isinstance(item, dict) else ""
                    if not oid:
                        state = "PARTIAL"
                        continue
                    owner = {"id": oid}
                    name = item.get("displayName")
                    if isinstance(name, str) and name.strip() and name.strip().lower() != oid:
                        owner["display_name"] = name.strip()
                    owner_type = canonical_principal_type(
                        str(item.get("@odata.type") or "").rsplit(".", 1)[-1]
                    )
                    if owner_type in {"User", "ServicePrincipal", "Group"}:
                        owner["type"] = owner_type
                    if oid in owners and owners[oid] != owner:
                        owners[oid] = {"id": oid}
                        state = "PARTIAL"
                    else:
                        owners[oid] = owner
                if state == "COMPLETE" and not owners:
                    state = "EMPTY"
            complete = state in {"COMPLETE", "EMPTY"}
            self._source(
                f"Graph {kind.replace('_', ' ').title()} Owners", subject, "GET", url,
                collected_at, complete=complete, item_count=len(owners), page_count=pages,
                error=None if complete else _graph_read_error(http_status, failure, f"Optional owner read: {state}."),
                http_status=http_status,
            )
            return job, {
                "state": state, "subject_id": subject, "tenant_id": tenant,
                "owners": [owners[key] for key in sorted(owners)],
                **({"http_status": http_status} if http_status else {}),
            }

        if pending:
            for job, result in self._parallel_map(
                "Graph owner relationships", sorted(pending), read,
                succeeded=lambda item: item[1]["state"] in {"COMPLETE", "EMPTY"},
            ):
                for pid in pending[job]:
                    records[pid][job[0]] = result
        # A directoryObject relationship can return only id and @odata.type.
        # Resolve each such typed owner once, without recursively following ownership.
        unnamed = [
            owner for relationships in records.values()
            for relation in relationships.values() for owner in relation["owners"]
            if not owner.get("display_name") and owner.get("type") in {"User", "ServicePrincipal"}
        ]
        self._collect_graph_principal_objects(
            endpoint,
            ({"principal_id": owner["id"], "principal_type": owner["type"]} for owner in unnamed),
            name_only=True,
        )
        for owner in unnamed:
            obj = graph["objects"].get(owner["id"]) or {}
            if obj.get("principalType") == owner["type"] and obj.get("displayName"):
                owner["display_name"] = obj["displayName"]
            else:
                lookup = graph["object_lookups"].get(owner["id"]) or {}
                owner["name_state"] = (
                    "DENIED" if lookup.get("http_status") == 403 else lookup.get("state") or "ID_ONLY"
                )

    @staticmethod
    def _conditional_access_policy_group_ids(
        policies: Iterable[dict[str, Any]],
    ) -> list[str]:
        group_ids = set()
        for policy in policies:
            if (
                not isinstance(policy, dict)
                or str(policy.get("state") or "").lower()
                != "enabled"
            ):
                continue
            conditions = policy.get("conditions")
            if not isinstance(conditions, dict):
                continue
            users = conditions.get("users")
            if not isinstance(users, dict):
                continue
            for key in ("includeGroups", "excludeGroups"):
                for group_id in users.get(key, []) or []:
                    normalized = normalize_principal_id(group_id)
                    if normalized:
                        group_ids.add(normalized)
        return sorted(group_ids)

    def _collect_graph_conditional_access_memberships(
        self,
        graph_endpoint: str,
        privileged_users: Iterable[str],
        policy_group_ids: Iterable[str],
    ) -> None:
        targets = sorted(
            {
                normalize_principal_id(principal_id)
                for principal_id in privileged_users
                if normalize_principal_id(principal_id)
            }
        )
        policy_groups = {
            normalize_principal_id(group_id)
            for group_id in policy_group_ids
            if normalize_principal_id(group_id)
        }
        if not targets or not policy_groups:
            return
        component = (
            "Graph Conditional Access Group Membership"
        )

        def collect(
            principal_id: str,
        ) -> tuple[str, list[str] | None, bool]:
            url = (
                f"{graph_endpoint}/v1.0/users/"
                f"{quote(principal_id, safe='')}/"
                "transitiveMemberOf/microsoft.graph.group?"
                + urlencode(
                    {
                        "$select": "id",
                        "$count": "true",
                    }
                )
            )
            collected_at = utc_now()
            safe_failure = (
                "Conditional Access group membership for this targeted "
                "privileged user could not be read. Direct user targeting "
                "and independently resolved groups remain valid."
            )
            safe_partial = (
                "Conditional Access group membership was partially read. "
                "Returned policy-relevant groups were retained; absent "
                "groups remain unresolved."
            )
            try:
                with self.progress.read(component):
                    result = self.client.get_paginated(
                        url,
                        self.tenant_id,
                        headers={"ConsistencyLevel": "eventual"},
                        item_filter=lambda item: (
                            not normalize_principal_id(item.get("id"))
                            or normalize_principal_id(item.get("id")) in policy_groups
                        ),
                        require_item_key=True,
                        strict_items=True,
                        strict_next_link=True,
                    )
            except AzureCliError:
                self._source(
                    component,
                    principal_id,
                    "GET",
                    url,
                    collected_at,
                    complete=False,
                    error=safe_failure,
                )
                self._gap(
                    component,
                    principal_id,
                    safe_failure,
                    "GRAPH_TOKEN_UNAVAILABLE",
                )
                return principal_id, None, False
            except AzureRequestError as exc:
                safe_failure = _graph_read_error(exc.status, str(exc), safe_failure)
                self._source(
                    component,
                    principal_id,
                    "GET",
                    url,
                    collected_at,
                    complete=False,
                    error=safe_failure,
                )
                self._gap(
                    component,
                    principal_id,
                    safe_failure,
                    exc.code or _status_code(exc.status),
                    http_status=exc.status,
                )
                return principal_id, None, False

            malformed_count = sum(
                not normalize_principal_id(item.get("id"))
                for item in result.items
            )
            retained = sorted(
                {
                    normalize_principal_id(item.get("id"))
                    for item in result.items
                    if normalize_principal_id(item.get("id"))
                    in policy_groups
                }
            )
            complete = bool(
                result.complete
                and malformed_count == 0
            )
            if not complete:
                safe_partial = _graph_read_error(result.error_status, result.error or "", safe_partial)
            self._source(
                component,
                principal_id,
                "GET",
                url,
                collected_at,
                complete=complete,
                item_count=len(retained),
                page_count=result.pages,
                error=(
                    None if complete else safe_partial
                ),
            )
            if not complete:
                self._gap(
                    component,
                    principal_id,
                    safe_partial,
                    (
                        result.error_code
                        or (
                            "MALFORMED_GRAPH_OBJECT"
                            if malformed_count
                            else "PARTIAL_PAGINATION"
                        )
                    ),
                    http_status=result.error_status,
                )
            return principal_id, retained, complete

        for principal_id, groups, _ in self._parallel_map(
            "Graph Conditional Access group membership reads",
            targets,
            collect,
            succeeded=lambda item: item[2],
        ):
            self.snapshot["graph"][
                "conditional_access_group_memberships"
            ][principal_id] = groups

    def _record_graph_cli_unavailable(self) -> None:
        tenant_scope = f"/tenants/{self.tenant_id}"
        graph = self.snapshot["graph"]
        graph.setdefault("object_lookups", {})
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
        for target in self._graph_principal_targets():
            principal_id = normalize_principal_id(
                target.get("principal_id")
            )
            graph["object_lookups"].setdefault(
                principal_id,
                {
                    "state": "UNAVAILABLE",
                    "principal_type": target.get(
                        "principal_type"
                    ),
                    "reason": (
                        "The current Azure CLI session could not provide "
                        "Microsoft Graph access. The full ARM object ID "
                        "and principal type remain available."
                    ),
                },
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
            with self.progress.read(component):
                result = self.client.get_paginated(
                    url,
                    self.tenant_id,
                    item_filter=lambda item: str(item.get("id") or "").strip().lower() in targets,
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
            safe_failed_reason = _graph_read_error(exc.status, str(exc), safe_failed_reason)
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
        safe_error = (
            _graph_read_error(result.error_status, result.error or "", safe_partial_reason)
            if not result.complete else None
        )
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
                safe_error or safe_partial_reason,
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

    def _refresh_read_names(self) -> None:
        names: dict[str, set[str]] = {}
        for row in self.snapshot.get("subscriptions", []):
            sid = str(row.get("subscriptionId") or "").lower()
            if not sid or (row.get("tenantId") and str(row["tenantId"]).lower() != self.tenant_id.lower()):
                continue
            name = display_name(row.get("displayName"), sid)
            if name:
                names.setdefault(sid, set()).add(name)
        self._subscription_names = {sid: next(iter(labels)) for sid, labels in names.items() if len(labels) == 1}

    def _read_label(self, component: str, scope: str) -> str:
        sid = _resource_subscription_id(scope)
        if not sid:
            return component
        if component.startswith("Azure Activity Log (/"):
            vm = component[:-1].rsplit("/", 1)[-1]
            component = f"Azure Activity Log (VM {vm})"
        return f"{component} / {self._subscription_names.get(sid.lower()) or sid}"

    def _get(
        self,
        component: str,
        scope: str,
        url: str,
        *,
        not_found_is_empty: bool = False,
        require_scope_id: bool = False,
    ) -> Any | None:
        collected_at = utc_now()
        try:
            with self.progress.read(self._read_label(component, scope)):
                payload = self.client.request_json("GET", url, self.tenant_id)
            if require_scope_id and (
                not isinstance(payload, dict) or _normalized_resource_id(payload.get("id")) != scope.lower()
            ):
                raise AzureRequestError("Response ID did not match the requested resource.", code="MISMATCHED_RESOURCE_ID")
        except AzureRequestError as exc:
            if not_found_is_empty and exc.status == 404:
                self._source(
                    component,
                    scope,
                    "GET",
                    url,
                    collected_at,
                    complete=True,
                    item_count=0,
                )
                return {}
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
            with self.progress.read(self._read_label(component, scope)):
                result = self.client.get_paginated(
                    url,
                    self.tenant_id,
                    **pagination_options,
                )
        except AzureRequestError as exc:
            if component == DEFENDER_PLANS and 500 <= (exc.status or 0) < 600:
                failed = PagedResult(
                    items=[], pages=0, complete=False, error=str(exc),
                    error_code=exc.code or _status_code(exc.status), error_status=exc.status,
                )
                return self._recover_defender_pricings(scope, url, collected_at, failed)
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
            reason = str(exc)
            if is_microsoft_graph(component) and exc.status == 401:
                reason = _graph_read_error(exc.status, reason, "Microsoft Graph rejected this session (HTTP 401).")
            self._source(
                component,
                scope,
                "GET",
                url,
                collected_at,
                complete=False,
                page_count=0,
                error=reason,
            )
            self._gap(
                component,
                scope,
                reason,
                exc.code or _status_code(exc.status),
                http_status=exc.status,
            )
            return None
        if component == DEFENDER_PLANS and not result.complete and 500 <= (result.error_status or 0) < 600:
            return self._recover_defender_pricings(scope, url, collected_at, result)
        if is_microsoft_graph(component) and result.error_status == 401:
            result.error = _graph_read_error(401, result.error or "", "Graph pagination stopped (HTTP 401).")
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
        *,
        scope: str | None = None,
    ) -> PagedResult | None:
        collected_at, result = self._read_resource_graph(component, subscriptions, query, scope=scope)
        self._record_resource_graph(component, scope or ",".join(subscriptions), collected_at, result)
        return result if result.pages or result.complete else None

    def _read_resource_graph(
        self, component: str, subscriptions: list[str], query: str, *, scope: str | None = None,
        recovery: bool = False,
    ) -> tuple[str, PagedResult]:
        collected_at = utc_now()
        scope = scope or ",".join(subscriptions)
        client = self.client
        if recovery:
            client = copy(client)
            client.max_retries = 0
        try:
            label = component if component == DEFENDER_ASSESSMENTS_ARG else f"{component} Resource Graph query"
            read_scope = f"/subscriptions/{subscriptions[0]}" if len(subscriptions) == 1 else scope
            with self.progress.read(self._read_label(label, read_scope)):
                result = client.query_resource_graph(
                    self.tenant_id,
                    subscriptions,
                    query,
                )
        except AzureRequestError as exc:
            result = PagedResult(
                items=[], pages=0, complete=False, error=str(exc),
                error_code=exc.code or _status_code(exc.status), error_status=exc.status,
            )
        return collected_at, result

    def _record_resource_graph(
        self, component: str, scope: str, collected_at: str, result: PagedResult,
    ) -> None:
        url = (
            f"{self.client.profile.resource_manager}/providers/"
            f"Microsoft.ResourceGraph/resources?api-version={RESOURCE_GRAPH_API}"
        )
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

    def _rbac_scopes(self) -> list[str]:
        scopes = {
            str(item.get("id"))
            for item in self.snapshot.get("management_groups", [])
            if item.get("id")
        }
        scopes.update(
            f"/subscriptions/{item['subscriptionId']}"
            for item in self.snapshot.get("subscriptions", [])
            if item.get("subscriptionId")
        )
        scopes.update(
            str(item.get("id"))
            for item in self.snapshot.get("resource_groups", [])
            if item.get("id")
        )
        resources = {
            str(item["id"])
            for item in self.snapshot.get("resources", [])
            if item.get("id") and str(item.get("type") or "").lower() in AI_PRIMARY_TYPES | AI_GATEWAY_TYPES
        }
        resources.update(linked_dependency_ids(self.snapshot))
        # Only enabled routes to confirmed, included subscriptions qualify.
        for decision in self.snapshot.get("linked_workspace_decisions", {}).values():
            if decision.get("status") == "INCLUDED":
                workspace = _linked_resource(decision.get("workspace_id"), "microsoft.operationalinsights/workspaces")
                if workspace and self._resource_id_is_selected(workspace):
                    resources.add(workspace)
        scopes.update(resources)
        scopes.update(parent for resource in resources if (parent := _resource_group_scope(resource)))
        return _casefold_unique(scopes)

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
        self._refresh_read_names()

        def run(index: int, item: T) -> R:
            with self.progress.read(f"{label} #{index + 1}"):
                return function(item)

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
                    result = run(index, item)
                    results[index] = result
                    self.progress.advance_batch(succeeded=is_success(result))
            else:
                with ThreadPoolExecutor(
                    max_workers=self.workers,
                    thread_name_prefix="aixsec-collect",
                ) as executor:
                    future_indexes = {
                        executor.submit(run, index, item): index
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
        http_status: int | None = None,
        error_code: str | None = None,
    ) -> None:
        code = safe_error_code(error_code)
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
                    **({"http_status": http_status} if http_status is not None else {}),
                    **({"error_code": code} if code else {}),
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
            with self.progress.read(self._read_label(component, workspace_id)):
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
    return safe_https_host(value)


def _direct_child_id(
    value: Any,
    parent_id: str,
    collection: str,
) -> str | None:
    if not isinstance(value, str) or not value or "?" in value or "#" in value:
        return None
    raw = value.strip().rstrip("/")
    normalized = _normalized_resource_id(raw)
    prefix = (
        f"{_normalized_resource_id(parent_id)}/"
        f"{collection.strip('/').lower()}/"
    )
    if not normalized.startswith(prefix):
        return None
    child_name = normalized[len(prefix) :]
    if not child_name or "/" in child_name:
        return None
    return raw


def _project_apim_backend_metadata(
    items: list[dict[str, Any]],
    service_ids: dict[str, str],
    primary_ids: dict[str, str],
    endpoint_resources: dict[str, set[str]],
) -> dict[str, dict[str, dict[str, Any]]]:
    projected: dict[str, dict[str, dict[str, Any]]] = {
        service_id: {} for service_id in service_ids
    }
    for item in items:
        if not isinstance(item, dict):
            continue
        backend_id = _normalized_resource_id(item.get("id"))
        if not backend_id or "?" in backend_id or "#" in backend_id:
            continue
        marker = "/backends/"
        if backend_id.count(marker) != 1:
            continue
        service_id, backend_name = backend_id.rsplit(marker, 1)
        if (
            service_id not in service_ids
            or not backend_name
            or "/" in backend_name
        ):
            continue
        raw_properties = item.get("properties")
        properties_valid = (
            raw_properties is None
            or isinstance(raw_properties, dict)
        )
        properties = (
            raw_properties
            if isinstance(raw_properties, dict)
            else {}
        )
        backend_type = str(
            item.get("backend_type")
            or item.get("backendType")
            or properties.get("type")
            or ""
        ).lower()
        backend_url = (
            item.get("backend_url")
            or item.get("backendUrl")
            or properties.get("url")
        )
        backend_resource_id = (
            item.get("backend_resource_id")
            or item.get("backendResourceId")
            or properties.get("resourceId")
        )
        pool_services = (
            item.get("pool_services")
            or item.get("poolServices")
            or (
                properties.get("pool")
                if isinstance(properties.get("pool"), dict)
                else {}
            ).get("services")
            or []
        )
        pool_services_valid = isinstance(pool_services, list)
        if not pool_services_valid:
            pool_services = []
        resource_match = None
        resource_id_present = backend_resource_id not in (None, "")
        resource_id_valid = (
            isinstance(backend_resource_id, str)
            and "?" not in backend_resource_id
            and "#" not in backend_resource_id
        )
        if resource_id_valid:
            resource_match = primary_ids.get(
                _normalized_resource_id(backend_resource_id)
            )
        runtime_host = _safe_https_host(backend_url)
        host_matches = endpoint_resources.get(
            runtime_host or "",
            set(),
        )
        target_conflict = bool(
            backend_type == "single"
            and resource_match
            and host_matches
            and _normalized_resource_id(resource_match)
            not in {
                _normalized_resource_id(value)
                for value in host_matches
            }
        )
        single_metadata_conflict = bool(
            backend_type == "single"
            and (
                not pool_services_valid
                or bool(pool_services)
                or (resource_id_present and not resource_id_valid)
                or not properties_valid
            )
        )
        direct_matches = (
            set(host_matches)
            if (
                backend_type == "single"
                and not target_conflict
                and not single_metadata_conflict
            )
            else set()
        )
        metadata_unresolved_count = 0
        if backend_type == "pool":
            if backend_url or backend_resource_id:
                metadata_unresolved_count += 1
            if not pool_services_valid or not properties_valid:
                metadata_unresolved_count += 1
        elif backend_type == "single":
            if not runtime_host:
                metadata_unresolved_count += 1
            elif resource_match and not host_matches:
                metadata_unresolved_count += 1
            elif target_conflict:
                metadata_unresolved_count += 1
            if single_metadata_conflict:
                metadata_unresolved_count += 1
        else:
            metadata_unresolved_count += 1
        member_ids: list[str] = []
        invalid_pool_member_count = 0
        for entry in pool_services:
            if not isinstance(entry, dict):
                invalid_pool_member_count += 1
                continue
            member_id = entry.get("id")
            if (
                not isinstance(member_id, str)
                or not member_id
                or "?" in member_id
                or "#" in member_id
            ):
                invalid_pool_member_count += 1
                continue
            member_ids.append(_normalized_resource_id(member_id))
        metadata_unresolved_count += invalid_pool_member_count
        record = {
            "id": backend_id,
            "service_id": service_id,
            "backend_type": backend_type,
            "direct_matches": direct_matches,
            "target_conflict": target_conflict,
            "metadata_unresolved_count": metadata_unresolved_count,
            "pool_member_ids": member_ids,
            "ambiguous": False,
        }
        existing = projected[service_id].get(backend_name)
        if existing is not None:
            existing["ambiguous"] = True
            existing["direct_matches"] = set()
            continue
        projected[service_id][backend_name] = record
    return projected


def _resolve_apim_backend_targets(
    backend_name: str,
    records: dict[str, dict[str, Any]],
    visited: set[str] | None = None,
) -> tuple[set[str], int, bool, int]:
    key = str(backend_name or "").strip().lower()
    if not key or "/" in key:
        return set(), 1, False, 0
    record = records.get(key)
    if not isinstance(record, dict) or record.get("ambiguous"):
        return set(), 1, False, 0
    seen = set(visited or set())
    backend_type = str(record.get("backend_type") or "").lower()
    is_pool = backend_type == "pool"
    if key in seen:
        return set(), 1, is_pool, 0
    seen.add(key)
    matches = (
        set(record.get("direct_matches") or set())
        if backend_type == "single"
        else set()
    )
    raw_member_ids = record.get("pool_member_ids") or []
    member_ids = (
        list(raw_member_ids)
        if isinstance(raw_member_ids, list)
        else []
    )
    unresolved = int(record.get("metadata_unresolved_count") or 0)
    if not is_pool:
        return matches, unresolved, False, 0
    if not member_ids:
        return set(), unresolved or 1, True, 0
    out_of_service = 0
    for member_id in member_ids:
        marker = "/backends/"
        if member_id.count(marker) != 1:
            unresolved += 1
            continue
        service_id, member_name = member_id.rsplit(marker, 1)
        if service_id != record.get("service_id"):
            out_of_service += 1
            continue
        member_record = records.get(member_name)
        if (
            member_record is None
            or member_record.get("id") != member_id
        ):
            unresolved += 1
            continue
        (
            member_matches,
            member_unresolved,
            _,
            member_out_of_service,
        ) = _resolve_apim_backend_targets(
            member_name,
            records,
            seen,
        )
        matches.update(member_matches)
        unresolved += member_unresolved
        out_of_service += member_out_of_service
    return matches, unresolved, True, out_of_service


def _empty_apim_policy_parse(
    *,
    readable: bool = True,
    read_state: str | None = None,
) -> dict[str, Any]:
    return {
        "readable": readable,
        "present": False,
        "read_state": (
            read_state
            or ("ABSENT" if readable else "FAILED")
        ),
        "routes_by_section": {"inbound": [], "backend": []},
        "indicators": [],
        "base_sections": set(),
        "policy_expression_route_count": 0,
        "policy_fragment_reference_count": 0,
        "policy_parse_failure_count": 0,
    }


def _invalid_apim_policy_parse() -> dict[str, Any]:
    result = _empty_apim_policy_parse(
        readable=False,
        read_state="INVALID",
    )
    result["policy_parse_failure_count"] = 1
    return result


def _parse_apim_policy_collection(
    result: PagedResult | None,
    parent_id: str,
) -> dict[str, Any]:
    if result is None:
        return _empty_apim_policy_parse(readable=False)
    if not isinstance(result.items, list):
        return _invalid_apim_policy_parse()
    if not result.items:
        if result.complete:
            return _empty_apim_policy_parse()
        return _empty_apim_policy_parse(
            readable=False,
            read_state="PARTIAL",
        )
    if len(result.items) != 1:
        return _invalid_apim_policy_parse()
    payload = result.items[0]
    if not isinstance(payload, dict):
        return _invalid_apim_policy_parse()
    policy_id = _direct_child_id(
        payload.get("id"),
        parent_id,
        "policies",
    )
    if (
        policy_id is None
        or _normalized_resource_id(policy_id).rsplit("/", 1)[-1]
        != "policy"
    ):
        return _invalid_apim_policy_parse()
    parsed = _parse_apim_policy_payload(payload)
    if not result.complete:
        parsed["readable"] = False
        parsed["read_state"] = "PARTIAL"
    return parsed


def _apim_policy_read_complete(parsed: dict[str, Any]) -> bool:
    return bool(parsed.get("readable")) and str(
        parsed.get("read_state") or ""
    ) in {"ABSENT", "PRESENT"} and not int(
        parsed.get("policy_parse_failure_count") or 0
    )


_GATEWAY_INDICATORS = {
    "validate-azure-ad-token": "Caller token validation",
    "validate-jwt": "Caller token validation",
    "validate-client-certificate": "Client certificate validation",
    "authentication-managed-identity": "Outbound managed identity",
    "azure-openai-token-limit": "Token limit",
    "llm-token-limit": "Token limit",
    "llm-content-safety": "Content safety",
    "azure-openai-emit-token-metric": "Token metrics",
    "llm-emit-token-metric": "Token metrics",
}


def _parse_apim_policy_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict) or not payload:
        return _invalid_apim_policy_parse()
    result = _empty_apim_policy_parse(read_state="PRESENT")
    result["present"] = True
    properties = payload.get("properties", {}) or {}
    if not isinstance(properties, dict):
        return _invalid_apim_policy_parse()
    policy_format = str(properties.get("format") or "xml").lower()
    value = properties.get("value")
    if policy_format not in {"rawxml", "xml"} or not isinstance(value, str):
        return _invalid_apim_policy_parse()
    lowered = value.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        return _invalid_apim_policy_parse()
    try:
        root = ET.fromstring(value)
    except ET.ParseError:
        return _invalid_apim_policy_parse()
    if _xml_local_name(root.tag) != "policies":
        return _invalid_apim_policy_parse()

    def visit(
        element: ET.Element,
        section: str,
        conditional: bool,
    ) -> None:
        tag = _xml_local_name(element.tag)
        is_conditional = conditional or tag in {
            "choose",
            "when",
            "otherwise",
        } or "condition" in {
            str(name).lower() for name in element.attrib
        }
        if tag in _GATEWAY_INDICATORS and (
            section == "inbound" or (section == "outbound" and tag == "llm-content-safety")
        ):
            result["indicators"].append({
                "control": _GATEWAY_INDICATORS[tag], "policy": tag,
                "section": section, "conditional": is_conditional,
            })
        if tag in {"choose", "when", "otherwise", "retry", "limit-concurrency"}:
            for child in list(element):
                visit(child, section, is_conditional)
        if section == "outbound":
            return
        if tag == "base":
            result["base_sections"].add(section)
        elif tag == "include-fragment":
            result["policy_fragment_reference_count"] += 1
        elif tag == "set-backend-service":
            base_url = element.attrib.get("base-url")
            backend_id = element.attrib.get("backend-id")
            if bool(base_url) == bool(backend_id):
                result["policy_parse_failure_count"] += 1
            elif base_url:
                host = (
                    _safe_https_host(base_url)
                    if _static_apim_policy_value(base_url)
                    else None
                )
                if host:
                    result["routes_by_section"][section].append(
                        {
                            "kind": "base_url",
                            "host": host,
                            "conditional": is_conditional,
                        }
                    )
                else:
                    result["policy_expression_route_count"] += 1
            elif backend_id:
                normalized_backend = backend_id.strip().lower()
                if (
                    _static_apim_policy_value(backend_id)
                    and normalized_backend
                    and not any(
                        token in normalized_backend
                        for token in ("/", "?", "#", "<", ">")
                    )
                ):
                    result["routes_by_section"][section].append(
                        {
                            "kind": "backend_id",
                            "backend_id": normalized_backend,
                            "conditional": is_conditional,
                        }
                    )
                else:
                    result["policy_expression_route_count"] += 1

    for section_element in list(root):
        section = _xml_local_name(section_element.tag)
        if section not in {"inbound", "backend", "outbound"}:
            continue
        for child in list(section_element):
            visit(child, section, False)
    return result


def _xml_local_name(value: Any) -> str:
    return str(value or "").rsplit("}", 1)[-1].lower()


def _static_apim_policy_value(value: str) -> bool:
    lowered = value.lower()
    return not any(
        token in lowered
        for token in ("@(", "@{", "{{", "}}")
    )


def _new_apim_policy_stats() -> dict[str, Any]:
    return {
        "policy_route_candidate_count": 0,
        "policy_route_match_count": 0,
        "conditional_policy_route_count": 0,
        "inherited_policy_route_count": 0,
        "referenced_backend_route_count": 0,
        "referenced_pool_route_count": 0,
        "unresolved_backend_reference_count": 0,
        "out_of_service_backend_reference_count": 0,
        "policy_expression_route_count": 0,
        "policy_fragment_reference_count": 0,
        "policy_parse_failure_count": 0,
        "policy_scope_route_counts": {
            "service": 0,
            "api": 0,
            "operation": 0,
        },
    }


def _merge_apim_policy_stats(
    stats: dict[str, Any],
    parsed: dict[str, Any],
    scope_type: str,
    backends: dict[str, dict[str, Any]],
    endpoint_resources: dict[str, set[str]],
    matched_resource_ids: set[str],
) -> None:
    stats["policy_expression_route_count"] += int(
        parsed.get("policy_expression_route_count") or 0
    )
    stats["policy_fragment_reference_count"] += int(
        parsed.get("policy_fragment_reference_count") or 0
    )
    stats["policy_parse_failure_count"] += int(
        parsed.get("policy_parse_failure_count") or 0
    )
    for routes in (
        parsed.get("routes_by_section", {}) or {}
    ).values():
        for route in routes or []:
            stats["policy_route_candidate_count"] += 1
            stats["policy_scope_route_counts"][scope_type] += 1
            if route.get("conditional"):
                stats["conditional_policy_route_count"] += 1
            route_matches: set[str] = set()
            if route.get("kind") == "base_url":
                route_matches.update(
                    endpoint_resources.get(
                        str(route.get("host") or ""),
                        set(),
                    )
                )
            elif route.get("kind") == "backend_id":
                stats["referenced_backend_route_count"] += 1
                (
                    route_matches,
                    unresolved,
                    referenced_pool,
                    out_of_service,
                ) = _resolve_apim_backend_targets(
                    str(route.get("backend_id") or ""),
                    backends,
                )
                stats[
                    "unresolved_backend_reference_count"
                ] += unresolved
                stats[
                    "out_of_service_backend_reference_count"
                ] += out_of_service
                if referenced_pool:
                    stats["referenced_pool_route_count"] += 1
            if route_matches:
                stats["policy_route_match_count"] += 1
                matched_resource_ids.update(route_matches)


def _policy_routes_by_section(
    parsed: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    routes = parsed.get("routes_by_section", {}) or {}
    return {
        section: list(routes.get(section, []) or [])
        for section in ("inbound", "backend")
    }


def _inherit_apim_policy_routes(
    parent: dict[str, list[dict[str, Any]]],
    child: dict[str, Any],
) -> tuple[dict[str, list[dict[str, Any]]], int]:
    child_routes = _policy_routes_by_section(child)
    if not child.get("readable", True):
        return child_routes, 0
    present = bool(child.get("present"))
    base_sections = set(child.get("base_sections") or set())
    inherited_count = 0
    effective: dict[str, list[dict[str, Any]]] = {}
    for section in ("inbound", "backend"):
        inherited = (
            list(parent.get(section, []))
            if not present or section in base_sections
            else []
        )
        inherited_count += len(inherited)
        effective[section] = [
            *inherited,
            *child_routes.get(section, []),
        ]
    return effective, inherited_count


def _resource_specific_ai_endpoint_host(
    resource_type: str,
    host: str,
) -> bool:
    return resource_specific_ai_endpoint_host(resource_type, host)


def _graph_read_error(status: int | None, message: str, safe_reason: str) -> str:
    if graph_interaction_required(status, message):
        return f"{safe_reason} Microsoft Graph requires a fresh interactive sign-in (InteractionRequired)."
    return safe_reason


def _status_code(status: int | None) -> str | None:
    return f"HTTP_{status}" if status is not None else None


def _linked_resource(value: Any, resource_type: str) -> str | None:
    reference = arm_resource_reference(value)
    if not reference:
        return None
    parts = reference.split("/")
    if (len(parts) != 9 or parts[3].lower() != "resourcegroups" or
            "/".join(parts[6:8]).lower() != resource_type or
            any(segment in {".", ".."} for segment in parts)):
        return None
    return reference


def _attached_vm_ids(resources: list[dict[str, Any]]) -> dict[str, list[str]]:
    """An Azure ML compute attachment is a link; a GPU SKU alone is not."""
    targets: dict[str, list[str]] = {}
    for resource in resources:
        if str(resource.get("type")).lower() != "microsoft.machinelearningservices/workspaces/computes":
            continue
        properties = resource.get("properties")
        if not isinstance(properties, dict) or str(properties.get("computeType")).lower() != "virtualmachine":
            continue
        vm = _linked_resource(properties.get("resourceId"), "microsoft.compute/virtualmachines")
        if not vm or "'" in vm:
            continue
        targets.setdefault(vm.split("/")[2].lower(), []).append(vm)
    return {sid: _casefold_unique(ids) for sid, ids in targets.items()}


def _budget_action_groups(scope: str, budgets: list[dict[str, Any]]) -> list[str]:
    groups = []
    for budget in budgets:
        properties = budget.get("properties")
        notifications = properties.get("notifications") if isinstance(properties, dict) else None
        if not isinstance(notifications, dict):
            continue
        for notification in notifications.values():
            refs = notification.get("contactGroups") if isinstance(notification, dict) else None
            if not isinstance(refs, list):
                continue
            for ref in refs:
                group = _linked_resource(ref, "microsoft.insights/actiongroups")
                if group and group.lower().startswith(scope.lower() + "/"):
                    groups.append(group)
    return _casefold_unique(groups)


def _activity_projection(item: dict[str, Any]) -> dict[str, Any]:
    """Keep management-operation evidence, not claims, callers or request bodies."""
    projected = {
        k: item[k] for k in (
            "eventName", "operationName", "status", "eventTimestamp", "correlationId",
            "level", "resourceId", "resourceGroupName", "resourceProviderName",
            "subStatus", "eventDataId",
        ) if k in item
    }
    auth = item.get("authorization")
    if isinstance(auth, dict):
        safe = {k: auth[k] for k in ("action", "scope") if isinstance(auth.get(k), str)}
        evidence = auth.get("evidence")
        if isinstance(evidence, dict):
            safe["evidence"] = {
                k: evidence[k]
                for k in ("principalId", "roleAssignmentId", "roleAssignmentScope",
                          "roleDefinitionId", "principalType", "tenantId")
                if isinstance(evidence.get(k), str)
            }
        projected["authorization"] = safe
    return projected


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
            properties[
                "requiredDataConnectorsReportedByAlertRule"
            ] = isinstance(
                properties.get("requiredDataConnectors"),
                list,
            )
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
union withsource=SourceTable {table_list}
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
union withsource=SourceTable {table_list}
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
union withsource=SourceTable {table_list}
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
            FailureCount=countif(HealthStatus =~ "Failure"),
            UnclassifiedCount=countif(HealthStatus !in~ ("Success", "Failure", "Informational")),
            LastEvent=max(TimeGenerated),
            LastFailure=maxif(TimeGenerated, HealthStatus =~ "Failure")
  by ResourceType, ResourceKind, ResourceName, ResourceId, Operation
| order by ResourceType asc, ResourceName asc
""".strip()
