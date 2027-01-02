from __future__ import annotations

import copy
import io
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, unquote, urlsplit

from aixsec import __version__
from aixsec.collectors import LiveAzureCollector
from aixsec.evaluate import evaluate_snapshot
from aixsec.models import ControlStatus
from aixsec.collection.applications import application_targets, environment_id, project_applications
from aixsec.collection.azure import (
    AML_WORKSPACE_LOG_CATEGORY_TABLES,
    DIAGNOSTIC_TABLE_SOURCE_ID_STATES,
    FOUNDRY_CONNECTION_QUERY,
    DEPENDENCY_QUERY,
    INVENTORY_QUERY,
    RESOURCE_GROUP_QUERY,
    _activity_projection,
    _app_insights_ingestion_query,
    _diagnostic_route_table_candidates,
    _entra_ingestion_query,
    _ingestion_query,
    _inherit_apim_policy_routes,
    _parse_apim_policy_collection,
    _parse_apim_policy_payload,
    _parse_workspace_resource_id,
    _plan_diagnostic_route_tables,
    _project_apim_backend_metadata,
    _resolve_apim_backend_targets,
    _sanitize_app_insights_component,
    _sanitize_foundry_app_insights_connection,
    _sanitize_pim_policy_assignment,
    _sentinel_health_query,
    _summarize_export_metrics,
)
from aixsec.progress import ProgressReporter
from aixsec.reporting import write_bundle
from aixsec.transport import (
    AzureCliError,
    AzureHttpClient,
    AzureRequestError,
    CloudProfile,
)
from aixsec.collection.transport import PagedResult, TokenProvider


class _NotFoundClient:
    def get_paginated(self, url, tenant_id):
        raise AzureRequestError("not found", status=404, code="NotFound")


class _TokenCli:
    def __init__(self) -> None:
        self.calls = 0
        self.lock = threading.Lock()

    def run_json(self, arguments):
        with self.lock:
            self.calls += 1
        time.sleep(0.02)
        return {
            "accessToken": "synthetic-token",
            "expires_on": time.time() + 3600,
        }


class _TtyStream(io.StringIO):
    def isatty(self):
        return True


class _SignalStream(io.StringIO):
    def __init__(self) -> None:
        super().__init__()
        self.heartbeat = threading.Event()

    def write(self, value):
        result = super().write(value)
        if "still working" in value:
            self.heartbeat.set()
        return result


class DiagnosticRouteModeTests(unittest.TestCase):
    def test_aml_workspace_mapping_matches_documented_category_table_contract(
        self,
    ) -> None:
        expected = {
            "AmlComputeClusterEvent": "AmlComputeClusterEvent",
            "AmlComputeClusterNodeEvent": (
                "AmlComputeClusterNodeEvent"
            ),
            "AmlComputeCpuGpuUtilization": (
                "AmlComputeCpuGpuUtilization"
            ),
            "AmlComputeJobEvent": "AmlComputeJobEvent",
            "AmlRunStatusChangedEvent": (
                "AmlRunStatusChangedEvent"
            ),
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
        self.assertEqual(expected, AML_WORKSPACE_LOG_CATEGORY_TABLES)
        self.assertEqual(
            27,
            sum(
                table is not None
                for table in AML_WORKSPACE_LOG_CATEGORY_TABLES.values()
            ),
        )
        self.assertEqual(
            16,
            len(
                {
                    table
                    for table in (
                        AML_WORKSPACE_LOG_CATEGORY_TABLES.values()
                    )
                    if table
                }
            ),
        )

        categories = list(AML_WORKSPACE_LOG_CATEGORY_TABLES)
        dedicated = _diagnostic_route_table_candidates(
            "microsoft.machinelearningservices/workspaces",
            categories,
            [],
            "DEDICATED",
            [],
        )
        legacy = _diagnostic_route_table_candidates(
            "microsoft.machinelearningservices/workspaces",
            categories,
            [],
            "DEFAULT_AZUREDIAGNOSTICS",
            [],
        )
        for category, table in expected.items():
            with self.subTest(category=category):
                self.assertEqual(
                    [table] if table else [],
                    dedicated[category],
                )
                self.assertEqual(
                    ["AzureDiagnostics"],
                    legacy[category],
                )

        ambiguous_mode = _diagnostic_route_table_candidates(
            "microsoft.machinelearningservices/workspaces",
            ["ManagedNetworkEvent"],
            [],
            "UNRECOGNIZED",
            [],
        )
        self.assertEqual(
            [
                "AMLManagedNetworkEvent",
                "AzureDiagnostics",
            ],
            ambiguous_mode["ManagedNetworkEvent"],
        )
        explicit_only = _diagnostic_route_table_candidates(
            "microsoft.machinelearningservices/workspaces",
            ["ModelsReadEvent"],
            [],
            "DEDICATED",
            [],
        )
        self.assertEqual(
            {"ModelsReadEvent": ["AmlModelsEvent"]},
            explicit_only,
        )
        all_logs_fallback = _diagnostic_route_table_candidates(
            "microsoft.machinelearningservices/workspaces",
            [],
            ["allLogs"],
            "DEDICATED",
            [],
        )
        self.assertEqual(set(expected), set(all_logs_fallback))

        plans, query_tables, state = (
            _plan_diagnostic_route_tables(
                {
                    "category_table_candidates": dedicated,
                },
                {
                    table: "Analytics"
                    for table in set(expected.values())
                    if table
                },
            )
        )
        self.assertEqual("PARTIAL_QUERY_PLAN", state)
        self.assertEqual(
            {
                table
                for table in expected.values()
                if table
                and table.casefold()
                not in DIAGNOSTIC_TABLE_SOURCE_ID_STATES
            },
            query_tables,
        )
        self.assertEqual(
            "SOURCE_ID_NOT_DOCUMENTED",
            plans["AmlComputeClusterNodeEvent"]["state"],
        )
        self.assertEqual(
            "QUERY_PLANNED",
            plans["ManagedNetworkEvent"]["state"],
        )
        managed_basic_plans, managed_basic_tables, _ = (
            _plan_diagnostic_route_tables(
                {
                    "category_table_candidates": {
                        "ManagedNetworkEvent": [
                            "AMLManagedNetworkEvent"
                        ]
                    }
                },
                {"AMLManagedNetworkEvent": "Basic"},
            )
        )
        self.assertEqual(set(), managed_basic_tables)
        self.assertEqual(
            "TABLE_PLAN_UNSUPPORTED",
            managed_basic_plans["ManagedNetworkEvent"][
                "state"
            ],
        )
        for source_type, category in (
            (
                "microsoft.search/searchservices",
                "RunEvent",
            ),
            (
                "microsoft.machinelearningservices/workspaces",
                "AmlOnlineEndpointTrafficLog",
            ),
            (
                "microsoft.machinelearningservices/workspaces/"
                "onlineendpoints",
                "ModelsReadEvent",
            ),
        ):
            with self.subTest(
                source_type=source_type,
                category=category,
            ):
                collision = _diagnostic_route_table_candidates(
                    source_type,
                    [category],
                    [],
                    "DEDICATED",
                    [],
                )
                self.assertEqual({category: []}, collision)

        valid_online_endpoint = (
            _diagnostic_route_table_candidates(
                "microsoft.machinelearningservices/workspaces/"
                "onlineendpoints",
                ["AmlOnlineEndpointTrafficLog"],
                [],
                "DEDICATED",
                [],
            )
        )
        self.assertEqual(
            {
                "AmlOnlineEndpointTrafficLog": [
                    "AmlOnlineEndpointTrafficLog"
                ]
            },
            valid_online_endpoint,
        )
        legacy_collision = _diagnostic_route_table_candidates(
            "microsoft.search/searchservices",
            ["RunEvent"],
            [],
            "AZUREDIAGNOSTICS",
            [],
        )
        self.assertEqual(
            {"RunEvent": ["AzureDiagnostics"]},
            legacy_collision,
        )

    def test_table_candidates_follow_destination_mode_without_requiring_both(
        self,
    ) -> None:
        dedicated = _diagnostic_route_table_candidates(
            "microsoft.apimanagement/service",
            ["GatewayLogs"],
            [],
            "DEDICATED",
            [],
        )
        self.assertEqual(
            ["ApiManagementGatewayLogs"],
            dedicated["GatewayLogs"],
        )
        default = _diagnostic_route_table_candidates(
            "microsoft.apimanagement/service",
            ["GatewayLogs"],
            [],
            "DEFAULT_AZUREDIAGNOSTICS",
            [],
        )
        self.assertEqual(
            ["AzureDiagnostics"],
            default["GatewayLogs"],
        )
        ambiguous = _diagnostic_route_table_candidates(
            "microsoft.apimanagement/service",
            ["GatewayLogs"],
            [],
            "UNRECOGNIZED",
            [],
        )
        self.assertEqual(
            {
                "ApiManagementGatewayLogs",
                "AzureDiagnostics",
            },
            set(ambiguous["GatewayLogs"]),
        )
        subscription = _diagnostic_route_table_candidates(
            "microsoft.resources/subscriptions",
            ["Administrative"],
            [],
            "UNRECOGNIZED",
            [],
        )
        self.assertEqual(
            ["AzureActivity"],
            subscription["Administrative"],
        )

        plans, query_tables, state = (
            _plan_diagnostic_route_tables(
                {
                    "category_table_candidates": {
                        "GatewayLogs": [
                            "ApiManagementGatewayLogs",
                            "AzureDiagnostics",
                        ]
                    }
                },
                {
                    "AzureDiagnostics": "Analytics",
                },
            )
        )
        self.assertEqual(
            ["AzureDiagnostics"],
            plans["GatewayLogs"]["queried_tables"],
        )
        self.assertEqual(
            ["ApiManagementGatewayLogs"],
            plans["GatewayLogs"]["missing_tables"],
        )
        self.assertEqual(
            {"AzureDiagnostics"},
            query_tables,
        )
        self.assertEqual("QUERY_PLANNED", state)

        unmapped_plans, unmapped_tables, unmapped_state = (
            _plan_diagnostic_route_tables(
                {
                    "category_table_candidates": {
                        "UndocumentedCategory": [],
                    }
                },
                {},
            )
        )
        self.assertEqual(
            "UNMAPPED_CATEGORY",
            unmapped_plans["UndocumentedCategory"]["state"],
        )
        self.assertEqual(set(), unmapped_tables)
        self.assertEqual(
            "NO_SUPPORTED_TABLE",
            unmapped_state,
        )

        unsupported_plans, unsupported_tables, unsupported_state = (
            _plan_diagnostic_route_tables(
                {
                    "category_table_candidates": {
                        "GatewayLogs": [
                            "ApiManagementGatewayLogs",
                        ]
                    }
                },
                {
                    "ApiManagementGatewayLogs": "Basic",
                },
            )
        )
        self.assertEqual(
            "TABLE_PLAN_UNSUPPORTED",
            unsupported_plans["GatewayLogs"]["state"],
        )
        self.assertEqual(set(), unsupported_tables)
        self.assertEqual(
            "NO_SUPPORTED_TABLE",
            unsupported_state,
        )

        missing_plans, missing_tables, missing_state = (
            _plan_diagnostic_route_tables(
                {
                    "category_table_candidates": {
                        "GatewayLogs": [
                            "ApiManagementGatewayLogs",
                        ]
                    }
                },
                {},
            )
        )
        self.assertEqual(
            "TABLE_NOT_FOUND",
            missing_plans["GatewayLogs"]["state"],
        )
        self.assertEqual(set(), missing_tables)
        self.assertEqual(
            "NO_SUPPORTED_TABLE",
            missing_state,
        )

    def test_enabled_routes_capture_setting_mode_groups_and_candidates(
        self,
    ) -> None:
        collector = LiveAzureCollector(
            progress=ProgressReporter(
                stream=io.StringIO()
            ),
            include_graph=False,
        )
        source_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/Microsoft.ApiManagement/"
            "service/gateway"
        )
        workspace_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/Microsoft.OperationalInsights/"
            "workspaces/logs"
        )
        collector.snapshot = {
            "resources": [
                {
                    "id": source_id,
                    "type": "Microsoft.ApiManagement/service",
                }
            ],
            "monitor": {
                "diagnostic_categories": {},
                "diagnostic_settings": {},
            },
        }
        collector.snapshot["monitor"][
            "diagnostic_categories"
        ] = {
            source_id: [
                {
                    "name": "GatewayLogs",
                    "properties": {
                        "categoryType": "Logs",
                        "categoryGroups": ["allLogs"]
                    },
                },
                {
                    "name": "AllMetrics",
                    "properties": {
                        "categoryType": "Metrics",
                        "categoryGroups": ["allLogs"],
                    },
                },
            ]
        }
        collector.snapshot["monitor"][
            "diagnostic_settings"
        ] = {
            source_id: [
                {
                    "id": f"{source_id}/settings/dedicated",
                    "name": "dedicated",
                    "properties": {
                        "workspaceId": workspace_id,
                        "logAnalyticsDestinationType": (
                            "Dedicated"
                        ),
                        "logs": [
                            {
                                "categoryGroup": "allLogs",
                                "enabled": True,
                            }
                        ],
                    },
                }
            ]
        }

        route = collector._enabled_diagnostic_routes()[0]

        self.assertEqual(
            "DEDICATED",
            route["log_analytics_destination_mode"],
        )
        self.assertEqual(
            ["GatewayLogs"],
            route["resolved_group_categories"],
        )
        self.assertEqual(
            ["ApiManagementGatewayLogs"],
            route["category_table_candidates"][
                "GatewayLogs"
            ],
        )

    def test_aml_all_logs_expands_advertised_categories_and_tracks_no_table(
        self,
    ) -> None:
        collector = LiveAzureCollector(
            progress=ProgressReporter(
                stream=io.StringIO()
            ),
            include_graph=False,
        )
        source_id = (
            "/subscriptions/source-sub/resourceGroups/rg/providers/"
            "Microsoft.MachineLearningServices/workspaces/ml"
        )
        workspace_id = (
            "/subscriptions/destination-sub/resourceGroups/monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/logs"
        )
        collector.snapshot = {
            "resources": [
                {
                    "id": source_id,
                    "type": (
                        "Microsoft.MachineLearningServices/workspaces"
                    ),
                }
            ],
            "monitor": {
                "diagnostic_categories": {
                    source_id: [
                        {
                            "name": category,
                            "properties": {
                                "categoryType": "Logs",
                            },
                        }
                        for category in (
                            AML_WORKSPACE_LOG_CATEGORY_TABLES
                        )
                    ]
                },
                "diagnostic_settings": {
                    source_id: [
                        {
                            "id": f"{source_id}/settings/all-logs",
                            "name": "all-logs",
                            "properties": {
                                "workspaceId": workspace_id,
                                "logAnalyticsDestinationType": (
                                    "Dedicated"
                                ),
                                "logs": [
                                    {
                                        "categoryGroup": "allLogs",
                                        "enabled": True,
                                    },
                                    {
                                        "category": "ModelsReadEvent",
                                        "enabled": False,
                                    },
                                ],
                            },
                        }
                    ]
                },
            },
        }

        route = collector._enabled_diagnostic_routes()[0]

        self.assertEqual(
            sorted(
                AML_WORKSPACE_LOG_CATEGORY_TABLES,
                key=str.casefold,
            ),
            route["resolved_group_categories"],
        )
        self.assertEqual(
            "RESOURCE_CAPABILITIES",
            route["group_category_resolution"],
        )
        self.assertEqual(
            {},
            route["category_table_unavailable_reasons"],
        )
        self.assertEqual(
            16,
            len(route["candidate_tables"]),
        )

        collector.snapshot["monitor"]["diagnostic_categories"][
            source_id
        ] = None
        fallback_route = collector._enabled_diagnostic_routes()[0]
        self.assertEqual(
            "DOCUMENTED_RESOURCE_TYPE_FALLBACK",
            fallback_route["group_category_resolution"],
        )
        self.assertEqual(
            set(AML_WORKSPACE_LOG_CATEGORY_TABLES),
            set(fallback_route["resolved_group_categories"]),
        )

    def test_aml_direct_routes_exclude_disabled_and_flag_unsupported_categories(
        self,
    ) -> None:
        collector = LiveAzureCollector(
            progress=ProgressReporter(
                stream=io.StringIO()
            ),
            include_graph=False,
        )
        source_id = (
            "/subscriptions/sub/resourceGroups/rg/providers/"
            "Microsoft.MachineLearningServices/workspaces/ml"
        )
        workspace_id = (
            "/subscriptions/sub/resourceGroups/monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/logs"
        )
        collector.snapshot = {
            "resources": [
                {
                    "id": source_id,
                    "type": (
                        "Microsoft.MachineLearningServices/workspaces"
                    ),
                }
            ],
            "monitor": {
                "diagnostic_categories": {
                    source_id: [
                        {
                            "name": "ModelsReadEvent",
                            "properties": {
                                "categoryType": "Logs",
                            },
                        }
                    ]
                },
                "diagnostic_settings": {
                    source_id: [
                        {
                            "id": f"{source_id}/settings/direct",
                            "properties": {
                                "workspaceId": workspace_id,
                                "logAnalyticsDestinationType": (
                                    "Dedicated"
                                ),
                                "logs": [
                                    {
                                        "category": "ModelsReadEvent",
                                        "enabled": True,
                                    },
                                    {
                                        "category": "ModelsChangeEvent",
                                        "enabled": False,
                                    },
                                    {
                                        "category": (
                                            "FutureUndocumentedEvent"
                                        ),
                                        "enabled": True,
                                    },
                                ],
                            },
                        }
                    ]
                },
            },
        }

        route = collector._enabled_diagnostic_routes()[0]

        self.assertEqual(
            [
                "FutureUndocumentedEvent",
                "ModelsReadEvent",
            ],
            route["enabled_categories"],
        )
        self.assertNotIn(
            "ModelsChangeEvent",
            route["category_table_candidates"],
        )
        self.assertEqual(
            ["AmlModelsEvent"],
            route["category_table_candidates"][
                "ModelsReadEvent"
            ],
        )
        self.assertEqual(
            [],
            route["category_table_candidates"][
                "FutureUndocumentedEvent"
            ],
        )
        self.assertEqual(
            "UNSUPPORTED_OR_UNDOCUMENTED_CATEGORY",
            route["category_table_unavailable_reasons"][
                "FutureUndocumentedEvent"
            ],
        )

        query = _ingestion_query(
            sorted(
                {
                    table
                    for table in (
                        AML_WORKSPACE_LOG_CATEGORY_TABLES.values()
                    )
                    if table
                    and table.casefold()
                    not in DIAGNOSTIC_TABLE_SOURCE_ID_STATES
                },
                key=str.casefold,
            ),
            30,
            [source_id],
        )
        self.assertIn("AmlModelsEvent", query)
        self.assertIn("AmlDeploymentEvent", query)
        self.assertIn("AMLManagedNetworkEvent", query)
        self.assertIn(
            'column_ifexists("Category", "")',
            query,
        )
        self.assertIn(source_id, query)
        self.assertNotIn("AmlComputeClusterNodeEvent", query)

    def test_aml_omitted_mode_defaults_to_resource_specific_tables(
        self,
    ) -> None:
        source_id = (
            "/subscriptions/sub/resourceGroups/rg/providers/"
            "Microsoft.MachineLearningServices/workspaces/ml"
        )
        workspace_id = (
            "/subscriptions/sub/resourceGroups/monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/logs"
        )
        for raw_mode, expected_mode, expected_table in (
            (
                None,
                "DEFAULT_DEDICATED",
                "AMLManagedNetworkEvent",
            ),
            (
                "AzureDiagnostics",
                "AZUREDIAGNOSTICS",
                "AzureDiagnostics",
            ),
        ):
            with self.subTest(raw_mode=raw_mode):
                properties = {
                    "workspaceId": workspace_id,
                    "logs": [
                        {
                            "category": "ManagedNetworkEvent",
                            "enabled": True,
                        }
                    ],
                }
                if raw_mode is not None:
                    properties[
                        "logAnalyticsDestinationType"
                    ] = raw_mode
                collector = LiveAzureCollector(
                    progress=ProgressReporter(
                        stream=io.StringIO()
                    ),
                    include_graph=False,
                )
                collector.snapshot = {
                    "resources": [
                        {
                            "id": source_id,
                            "type": (
                                "Microsoft.MachineLearningServices/"
                                "workspaces"
                            ),
                        }
                    ],
                    "monitor": {
                        "diagnostic_categories": {},
                        "diagnostic_settings": {
                            source_id: [
                                {
                                    "id": (
                                        f"{source_id}/settings/logs"
                                    ),
                                    "properties": properties,
                                }
                            ]
                        },
                    },
                }

                route = collector._enabled_diagnostic_routes()[0]

                self.assertEqual(
                    expected_mode,
                    route[
                        "log_analytics_destination_mode"
                    ],
                )
                self.assertEqual(
                    [expected_table],
                    route["category_table_candidates"][
                        "ManagedNetworkEvent"
                    ],
                )


class _LinkedCollector(LiveAzureCollector):
    def __init__(self, routes, subscription_payloads):
        super().__init__(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
            workers=4,
        )
        self.tenant_id = "tenant"
        self.routes = routes
        self.subscription_payloads = subscription_payloads
        self.subscription_reads = []
        self.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com",
            )
        )

    def _collect_inventory(self, subscriptions, *, merge=False):
        resources = []
        dependencies = []
        for subscription_id in subscriptions:
            resources.append(
                {
                    "id": (
                        f"/subscriptions/{subscription_id}/resourceGroups/rg/"
                        "providers/Microsoft.CognitiveServices/accounts/ai"
                    ),
                    "name": "ai",
                    "type": "Microsoft.CognitiveServices/accounts",
                    "kind": "OpenAI",
                    "subscriptionId": subscription_id,
                    "resourceGroup": "rg",
                }
            )
            dependencies.append(
                {
                    "id": (
                        f"/subscriptions/{subscription_id}/resourceGroups/rg-monitor/"
                        "providers/Microsoft.OperationalInsights/workspaces/security"
                    ),
                    "name": "security",
                    "type": "Microsoft.OperationalInsights/workspaces",
                    "subscriptionId": subscription_id,
                    "resourceGroup": "rg-monitor",
                    "properties": {"customerId": f"customer-{subscription_id}"},
                }
            )
        if merge:
            self.snapshot["resources"].extend(resources)
            self.snapshot["dependencies"].extend(dependencies)
        else:
            self.snapshot["resources"] = resources
            self.snapshot["dependencies"] = dependencies

    def _collect_linked_route_diagnostics(self, subscription_ids):
        diagnostics = self.snapshot["monitor"]["diagnostic_settings"]
        for route in self.routes:
            if route["source_subscription"] not in subscription_ids:
                continue
            source_id = (
                f"/subscriptions/{route['source_subscription']}/resourceGroups/rg/"
                "providers/Microsoft.CognitiveServices/accounts/ai"
            )
            diagnostics.setdefault(source_id, []).append(
                {
                    "id": f"{source_id}/providers/Microsoft.Insights/diagnosticSettings/{route['name']}",
                    "properties": {
                        "workspaceId": route["workspace_id"],
                        "logs": route.get(
                            "logs",
                            [{"category": "Audit", "enabled": True}],
                        ),
                        "metrics": route.get("metrics", []),
                    },
                }
            )

    def _get(self, component, scope, url, **_kwargs):
        if component != "Linked Subscription Visibility":
            raise AssertionError(component)
        subscription_id = scope.rsplit("/", 1)[-1]
        self.subscription_reads.append(subscription_id)
        return self.subscription_payloads.get(subscription_id)


class _SentinelCollector(LiveAzureCollector):
    def __init__(
        self,
        *,
        tables_complete=True,
        onboarded=False,
        sentinel_health_plan=None,
        include_analytics=True,
        table_items=None,
    ):
        super().__init__(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        self.tenant_id = "tenant"
        self.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com",
            )
        )
        self.queries = []
        self.tables_complete = tables_complete
        self.onboarded = onboarded
        self.sentinel_health_plan = sentinel_health_plan
        self.include_analytics = include_analytics
        self.table_items = table_items

    def _paged(self, component, scope, url, **kwargs):
        if component == "Microsoft Sentinel Onboarding":
            return PagedResult(
                items=[{"name": "default"}] if self.onboarded else [],
                pages=1,
                complete=True,
            )
        if component == "Log Analytics Tables":
            if self.table_items is not None:
                return PagedResult(
                    items=copy.deepcopy(self.table_items),
                    pages=1,
                    complete=self.tables_complete,
                )
            items = [
                {
                    "name": "AuditLogs",
                    "properties": {
                        "plan": "Basic",
                        "retentionInDays": 30,
                        "totalRetentionInDays": 90,
                    },
                },
                {
                    "name": "AmlOnlineEndpointTrafficLog",
                    "properties": {
                        "plan": "Auxiliary",
                        "retentionInDays": 30,
                        "totalRetentionInDays": 90,
                    },
                },
            ]
            if self.include_analytics:
                items.insert(
                    0,
                    {
                        "name": "AzureDiagnostics",
                        "properties": {
                            "plan": "Analytics",
                            "retentionInDays": 30,
                            "totalRetentionInDays": 30,
                        },
                    },
                )
            if self.sentinel_health_plan:
                items.append(
                    {
                        "name": "SentinelHealth",
                        "properties": {
                            "plan": self.sentinel_health_plan,
                            "retentionInDays": 30,
                            "totalRetentionInDays": 30,
                        },
                    }
                )
            return PagedResult(
                items=items,
                pages=1,
                complete=self.tables_complete,
            )
        if component == "Log Analytics Data Exports":
            return PagedResult(
                items=[
                    {
                        "id": f"{scope}/dataExports/export-one",
                        "name": "export-one",
                        "type": "Microsoft.OperationalInsights/workspaces/dataExports",
                        "properties": {
                            "enable": True,
                            "tableNames": ["AzureDiagnostics", "AuditLogs"],
                            "destination": {
                                "type": "StorageAccount",
                                "resourceId": (
                                    "/subscriptions/11111111-1111-1111-1111-111111111111/"
                                    "resourceGroups/rg/providers/Microsoft.Storage/"
                                    "storageAccounts/archive"
                                ),
                            },
                        },
                    }
                ],
                pages=1,
                complete=True,
            )
        if component in {
            "Microsoft Sentinel Data Connectors",
            "Microsoft Sentinel Analytics Rules",
        }:
            return PagedResult(items=[], pages=1, complete=True)
        raise AssertionError(component)

    def _get(self, component, scope, url, **_kwargs):
        if component == "Log Analytics Data Export Metrics":
            return {
                "value": [
                    {
                        "name": {"value": "RecordsExported"},
                        "timeseries": [
                            {
                                "data": [
                                    {
                                        "timeStamp": "2026-12-17T00:00:00Z",
                                        "total": 12,
                                    }
                                ]
                            }
                        ],
                    },
                    {
                        "name": {"value": "ExportFailed"},
                        "timeseries": [
                            {
                                "data": [
                                    {
                                        "timeStamp": "2026-12-17T00:00:00Z",
                                        "total": 0,
                                    }
                                ]
                            }
                        ],
                    },
                ]
            }
        raise AssertionError(component)

    def _log_query(self, component, workspace_id, customer_id, query):
        self.queries.append((component, query))
        return []


class _CostCollector(LiveAzureCollector):
    def __init__(
        self,
        stream,
        *,
        deny_categories,
    ):
        super().__init__(
            progress=ProgressReporter(stream=stream),
            include_graph=False,
            workers=4,
        )
        self.tenant_id = "tenant"
        self.deny_categories = deny_categories
        self.paged_calls = []
        self.client = SimpleNamespace(
            query_resource_graph=lambda *_: PagedResult(items=[], pages=1, complete=True),
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com",
            )
        )

    def _paged(self, component, scope, url, **kwargs):
        self.paged_calls.append((component, scope, url))
        if (
            component == "Diagnostic Settings Categories"
            and self.deny_categories
        ):
            return None
        return PagedResult(items=[], pages=1, complete=True)


class _ConcurrentPathCollector(LiveAzureCollector):
    def __init__(self, workers):
        super().__init__(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
            workers=workers,
        )
        self.tenant_id = "tenant"
        self.client = SimpleNamespace(
            query_resource_graph=lambda *_: PagedResult(items=[], pages=1, complete=True),
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com",
            )
        )
        self._active_lock = threading.Lock()
        self.active = 0
        self.maximum_active = 0

    def _paged(self, component, scope, url, **kwargs):
        with self._active_lock:
            self.active += 1
            self.maximum_active = max(self.maximum_active, self.active)
        try:
            time.sleep(0.002 * (1 + sum(ord(char) for char in component) % 3))
            collected_at = "2026-12-17T00:00:00Z"
            source_url = (
                "https://management.azure.com/synthetic?"
                f"component={component.replace(' ', '+')}"
            )
            if (
                component == "Cost Management Alerts"
                and scope.endswith("33333333-3333-3333-3333-333333333333")
            ):
                self._source(
                    component,
                    scope,
                    "GET",
                    source_url,
                    collected_at,
                    complete=False,
                    error="Synthetic denial",
                )
                self._gap(
                    component,
                    scope,
                    "Synthetic denial",
                    "AuthorizationFailed",
                    http_status=403,
                )
                return None
            if (
                component == "Scheduled Query Rules"
                and scope.endswith("22222222-2222-2222-2222-222222222222")
            ):
                result = PagedResult(
                    items=[{"id": f"{scope}/partial-rule"}],
                    pages=2,
                    complete=False,
                    error="Synthetic page two denial",
                    error_code="AuthorizationFailed",
                    error_status=403,
                )
                self._source(
                    component,
                    scope,
                    "GET",
                    source_url,
                    collected_at,
                    complete=False,
                    item_count=1,
                    page_count=2,
                    error=result.error,
                )
                self._gap(
                    component,
                    scope,
                    result.error,
                    result.error_code,
                    http_status=403,
                )
                return result
            pages = 2 if component == "Cost Budgets" else 1
            items = [
                {"id": f"{scope}/{component.replace(' ', '-').lower()}-{index}"}
                for index in range(pages)
            ]
            result = PagedResult(
                items=items,
                pages=pages,
                complete=True,
            )
            self._source(
                component,
                scope,
                "GET",
                source_url,
                collected_at,
                complete=True,
                item_count=len(items),
                page_count=pages,
            )
            return result
        finally:
            with self._active_lock:
                self.active -= 1


class _DelayedGovernanceCollector(LiveAzureCollector):
    def __init__(
        self,
        workers: int,
        *,
        capacity: int | None = None,
        delay: float = 0.01,
    ) -> None:
        super().__init__(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
            workers=workers,
        )
        self.tenant_id = "tenant"
        self.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com",
            )
        )
        self.delay = delay
        self.limiter = (
            threading.Semaphore(capacity)
            if capacity is not None
            else None
        )
        self.lock = threading.Lock()
        self.active = 0
        self.maximum_active = 0
        self.definition_requests = []

    def _enter_read(self):
        limiter = self.limiter

        class Guard:
            def __enter__(inner_self):
                if limiter is not None:
                    limiter.acquire()
                with self.lock:
                    self.active += 1
                    self.maximum_active = max(
                        self.maximum_active,
                        self.active,
                    )

            def __exit__(inner_self, exc_type, exc, traceback):
                with self.lock:
                    self.active -= 1
                if limiter is not None:
                    limiter.release()
                return False

        return Guard()

    def _paged(self, component, scope, url, **kwargs):
        with self._enter_read():
            time.sleep(self.delay)
            if (
                component == "Azure Policy Exemptions"
                and scope.endswith("resourceGroups/rg-3")
            ):
                return PagedResult(
                    items=[
                        {
                            "id": f"{scope}/exemptions/partial",
                            "properties": {},
                        }
                    ],
                    pages=2,
                    complete=False,
                    error="synthetic partial",
                    error_code="AuthorizationFailed",
                )
            if component.startswith("PIM roleEligibility"):
                role_id = (
                    "/providers/Microsoft.Authorization/"
                    "roleDefinitions/ELIGIBLE"
                    if scope.endswith("resourceGroups/rg-1")
                    else
                    "/providers/Microsoft.Authorization/"
                    "roleDefinitions/eligible"
                )
                return PagedResult(
                    items=[
                        {
                            "id": f"{scope}/eligibility/one",
                            "properties": {
                                "principalId": "eligible-user",
                                "roleDefinitionId": role_id,
                                "scope": scope,
                            },
                        }
                    ],
                    pages=1,
                    complete=True,
                )
            if component.startswith("PIM "):
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )
            if component == "Azure Policy Assignments":
                suffix = scope.rsplit("/", 1)[-1]
                definition_suffix = (
                    "SHARED"
                    if suffix == "rg-0"
                    else "shared"
                    if suffix == "rg-1"
                    else suffix
                )
                return PagedResult(
                    items=[
                        {
                            "id": f"{scope}/assignments/{suffix}",
                            "properties": {
                                "policyDefinitionId": (
                                    "/providers/Microsoft.Authorization/"
                                    "policySetDefinitions/"
                                    f"{definition_suffix}"
                                )
                            },
                        }
                    ],
                    pages=1,
                    complete=True,
                )
            if component == "Azure Policy Exemptions":
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )
            raise AssertionError(component)

    def _get(self, component, scope, url, **_kwargs):
        with self._enter_read():
            time.sleep(self.delay)
            self.definition_requests.append((component, scope))
            if component == "RBAC Role Definitions":
                return {
                    "id": scope,
                    "properties": {
                        "roleName": "Eligible",
                        "permissions": [],
                    },
                }
            if component == "Azure Policy Definitions":
                if "/policySetDefinitions/" in scope:
                    member_id = (
                        "/providers/Microsoft.Authorization/"
                        "policyDefinitions/SHARED-MEMBER"
                        if scope.endswith("/SHARED")
                        else
                        "/providers/Microsoft.Authorization/"
                        "policyDefinitions/shared-member"
                    )
                    return {
                        "id": scope,
                        "type": (
                            "Microsoft.Authorization/"
                            "policySetDefinitions"
                        ),
                        "properties": {
                            "policyDefinitions": [
                                {
                                    "policyDefinitionId": (
                                        member_id
                                    )
                                }
                            ]
                        },
                    }
                return {
                    "id": scope,
                    "type": (
                        "Microsoft.Authorization/policyDefinitions"
                    ),
                    "properties": {},
                }
            raise AssertionError(component)

    def _resource_graph(self, component, subscriptions, query):
        return PagedResult(
            items=[],
            pages=1,
            complete=True,
        )


class _MonitoringFeed:
    """Offline ARM/Resource Graph responder, including unwanted pages on broad requests."""

    sid = "11111111-1111-1111-1111-111111111111"
    tenant = "22222222-2222-2222-2222-222222222222"
    scope = "/subscriptions/" + sid
    base = scope + "/resourceGroups/ml/providers/"
    account = base + "Microsoft.CognitiveServices/accounts/assistant"
    vm = base + "Microsoft.Compute/virtualMachines/training"
    group = base + "Microsoft.Insights/actionGroups/finance"
    grant = scope + "/providers/Microsoft.Authorization/roleAssignments/33333333-3333-3333-3333-333333333333"
    principal = "44444444-4444-4444-4444-444444444444"

    def __init__(self, workers=4, stream=None):
        self.urls = []
        self.queries = []
        self.budgets = []
        self.defender = [{"id": self.account + "/providers/Microsoft.Security/assessments/one",
                          "properties": {"resourceDetails": {"id": self.account},
                                         "status": {"code": "Unhealthy"}, "displayName": "Example"}}]
        self.events = []
        self.denied = set()
        self.partial = None
        self.group_response = {"id": self.group, "properties": {"enabled": True}}
        reporter = ProgressReporter(stream=stream or io.StringIO())
        self.collector = LiveAzureCollector(progress=reporter, workers=workers, include_graph=False)
        self.collector.tenant_id = self.tenant
        self.collector.client = AzureHttpClient(
            CloudProfile("AzureCloud", "https://management.azure.com", "https://graph.microsoft.com",
                         "https://graph.microsoft.com"),
            SimpleNamespace(get_token=lambda *_: "synthetic"), opener=self.respond, progress=reporter,
        )
        self.snapshot = self.collector.snapshot = self.collector._new_snapshot(
            active_tenant=self.tenant, cloud_name="AzureCloud", generated_at=datetime.now(timezone.utc).isoformat(),
            subscriptions=[{"subscriptionId": self.sid, "displayName": "Research", "tenantId": self.tenant}],
            selectors=[], cli_candidates=[],
        )
        self.snapshot["metadata"].update(synthetic=True, live_scan=False)
        self.snapshot["role_assignments"] = [{"id": self.grant, "properties": {
            "principalId": self.principal, "scope": self.scope, "principalType": "User",
        }}]
        self.snapshot["resources"] = [
            {"id": self.account, "type": "Microsoft.CognitiveServices/accounts", "properties": {}},
            {"id": self.base + "Microsoft.MachineLearningServices/workspaces/lab/computes/attached",
             "type": "Microsoft.MachineLearningServices/workspaces/computes",
             "properties": {"computeType": "VirtualMachine", "resourceId": self.vm}},
        ]
        for resource in self.snapshot["resources"]:
            resource.update(subscriptionId=self.sid, name=resource["id"].split("/")[-1])
        self.add_event(self.account, "Microsoft.CognitiveServices/accounts/write")
        self.add_event(self.account, "Microsoft.CognitiveServices/accounts/listKeys/action")
        self.add_event(self.grant, "Microsoft.Authorization/roleAssignments/write", status="Denied")
        self.add_event(self.vm, "Microsoft.Compute/virtualMachines/write")
        self.add_event(self.base + "Microsoft.Search/searchServices/index", "Microsoft.Search/searchServices/delete")
        self.add_event(self.base + "Microsoft.MachineLearningServices/workspaces/lab",
                       "Microsoft.MachineLearningServices/workspaces/write")

    def add_event(self, resource, operation, status="Succeeded"):
        self.events.append({
            "eventDataId": f"event-{len(self.events)}", "resourceId": resource,
            "operationName": {"value": operation}, "status": {"value": status},
            "resourceProviderName": {"value": operation.split("/")[0]},
            "eventTimestamp": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
            "authorization": {"evidence": {"roleAssignmentId": self.grant, "principalId": self.principal}},
        })

    def respond(self, request, timeout):
        url = request.full_url
        self.urls.append(url)
        path = urlsplit(url).path
        query = parse_qs(urlsplit(url).query)
        selector = query.get("$filter", [""])[0]
        page = int(query.get("page", ["0"])[0])
        payload = {"value": []}
        if path.endswith("/eventtypes/management/values"):
            rows = self.events
            if "resourceProvider eq " in selector:
                provider = selector.split("'")[-2]
                rows = [row for row in rows if row["resourceProviderName"]["value"] == provider]
            elif "resourceUri eq " in selector:
                rows = [row for row in rows if row["resourceId"] == selector.split("'")[-2]]
            if "*" in self.denied or selector.split("'")[-2] in self.denied or (
                page and self.partial and self.partial in selector
            ):
                raise AzureRequestError("Denied by test feed", status=403, code="AuthorizationFailed")
            payload["value"] = [
                {**row, "resourceId": row["resourceId"].replace(self.sid, path.split("/")[2])}
                for row in rows[page * 2:page * 2 + 2]
            ]
            if len(rows) > page * 2 + 2:
                payload["nextLink"] = url.split("&page=")[0] + f"&page={page + 1}"
        elif path.endswith("/Microsoft.ResourceGraph/resources"):
            self.queries.append(json.loads(request.data))
            if "assessments" in self.denied:
                raise AzureRequestError("Denied by test feed", status=403, code="AuthorizationFailed")
            payload = {"data": self.defender, "resultTruncated": self.partial == "assessments"}
        elif path.endswith("/Microsoft.Security/assessments"):
            payload["value"] = self.defender
        elif path.endswith("/budgets"):
            payload["value"] = self.budgets
        elif path.lower() == self.group.lower():
            payload = self.group_response
        return io.BytesIO(json.dumps(payload).encode())

    def collect(self):
        self.collector._collect_cost_monitor_defender()
        return evaluate_snapshot(self.snapshot).to_dict()


class _PricingFeed(_MonitoringFeed):
    def __init__(self):
        super().__init__()
        self.collector.client.max_retries = 1
        self.collector.client._sleep = lambda _: None
        self.path = self.scope + "/providers/Microsoft.Security/pricings"
        self.reads = []
        self.responses = {
            "pricings": 500,
            "CloudPosture": self.row("CloudPosture"),
            "AI": self.row("AI"),
        }

    def row(self, plan, tier="Standard"):
        return {
            "id": (self.path + "/" + plan).upper(), "name": plan, "type": "Microsoft.Security/pricings",
            "properties": {"pricingTier": tier, "resourcesCoverageStatus": "FullyCovered"},
        }

    def respond(self, request, timeout):
        url = urlsplit(request.full_url)
        if "/pricings" not in url.path:
            return super().respond(request, timeout)
        self.reads.append((request.get_method(), url.path, parse_qs(url.query)))
        key = "page2" if "page" in parse_qs(url.query) else url.path.rsplit("/", 1)[-1]
        response = self.responses[key]
        if isinstance(response, int):
            body = io.BytesIO(b'{"error":{"code":"SyntheticError","message":"Synthetic pricing error"}}')
            raise urllib.error.HTTPError(request.full_url, response, "Pricing error", {}, body)
        return io.BytesIO(json.dumps(response).encode())


class MonitoringReadTests(unittest.TestCase):
    def test_defender_complete_list_distinguishes_omitted_plan_from_unverified_identity(self):
        for name, state in (("CloudPosture", "MISSING"), ("AI-Legacy", "UNREADABLE")):
            with self.subTest(name=name):
                feed = _PricingFeed()
                feed.responses["pricings"] = {"value": [feed.row(name)]}
                report = feed.collect()
                finding = next(f for f in report["findings"] if f["finding_id"].startswith("defender-plans-"))
                self.assertEqual(state, finding["evidence"][0]["data"]["ai_threat_protection_plan"]["state"])
                self.assertEqual("REVIEW" if state == "MISSING" else "UNKNOWN", finding["status"])
                self.assertEqual(len(feed.reads), 1)

    def test_defender_pricing_recovery_replaces_failed_list_only_after_retries(self):
        feed = _PricingFeed()
        report = feed.collect()
        version = {"api-version": ["2024-01-01"]}
        listing = ("GET", feed.path, {**version, "$filter": ["name in (CloudPosture,AI)"]})
        self.assertEqual(feed.reads, [
            listing, listing, ("GET", feed.path + "/CloudPosture", version), ("GET", feed.path + "/AI", version),
        ])
        recovery = report["metadata"]["defender_pricing_recovery"][feed.sid]
        self.assertEqual((500, "SyntheticError", "Synthetic pricing error"),
                         (recovery["http_status"], recovery["error_code"], recovery["reason"]))
        self.assertEqual(["CloudPosture", "AI"], recovery["recovered_plans"])
        self.assertEqual(feed.path, urlsplit(recovery["url"]).path)
        self.assertEqual("PASS", next(f["status"] for f in report["findings"] if f["finding_id"].startswith("defender-plans-")))
        self.assertEqual("complete", report["policy_evidence"]["enablement"]["subscriptions"][feed.sid]["pricings_read"])
        coverage = next(c for c in report["coverage_matrix"] if c["control"] == "Defender for Cloud" and c["subscription_id"])
        self.assertEqual(("ASSESSED", 0, 0), (coverage["state"], coverage["coverage_gap_count"], coverage["incomplete_source_count"]))
        self.assertFalse(report["operator_access"]["items"])
        self.assertEqual(report["operator_access"]["read_count"], report["operator_access"]["complete_read_count"])

    def test_defender_pricing_partial_recovery_never_uses_unverified_rows(self):
        for case in ("not_found", "wrong_plan", "wrong_scope", "malformed", "free"):
            with self.subTest(case=case):
                feed = _PricingFeed()
                feed.responses["pricings"] = 503
                feed.responses["AI"] = {
                    "not_found": 404,
                    "wrong_plan": feed.row("CloudPosture", "Free"),
                    "wrong_scope": {**feed.row("AI", "Free"), "id": feed.path.replace(feed.sid, feed.tenant) + "/AI"},
                    "malformed": feed.row("AI", "Unknown"),
                    "free": 403,
                }[case]
                if case == "free":
                    feed.responses["CloudPosture"] = feed.row("CloudPosture", "Free")
                report = feed.collect()
                finding = next(f for f in report["findings"] if f["finding_id"].startswith("defender-plans-"))
                self.assertEqual("FAIL" if case == "free" else "UNKNOWN", finding["status"])
                data = finding["evidence"][0]["data"]
                self.assertTrue(data["pricing_collection_partial"])
                self.assertEqual("UNREADABLE", data["ai_threat_protection_plan"]["state"])
                self.assertNotIn("did not contain", finding["guidance"]["concrete_result"])
                policy = report["policy_evidence"]["enablement"]["subscriptions"][feed.sid]
                self.assertEqual("incomplete", policy["pricings_read"])
                self.assertEqual("complete", policy["plans"]["CloudPosture"]["read"])
                self.assertEqual("UNREADABLE", policy["plans"]["AI"]["state"])
                self.assertIsNone(policy["plans"]["AI"]["tier"])
                coverage = next(c for c in report["coverage_matrix"] if c["control"] == "Defender for Cloud" and c["subscription_id"])
                self.assertEqual(("PARTIAL", 1, 1), (coverage["state"], coverage["coverage_gap_count"], coverage["incomplete_source_count"]))
                self.assertEqual(["Defender for Cloud Plans (AI)"], [r["component"] for r in report["operator_access"]["items"]])

    def test_defender_pricing_no_valid_get_is_not_an_empty_inventory(self):
        feed = _PricingFeed()
        feed.responses.update(CloudPosture=404, AI={"name": "AI", "properties": {"pricingTier": "Free"}})
        report = feed.collect()
        self.assertIsNone(feed.snapshot["defender"]["pricings"][feed.sid])
        finding = next(f for f in report["findings"] if f["finding_id"].startswith("defender-plans-"))
        self.assertEqual("UNKNOWN", finding["status"])
        self.assertFalse(finding["evidence"][0]["data"]["pricing_api_readable"])
        self.assertEqual(2, len(report["operator_access"]["items"]))
        self.assertEqual(0, report["operator_access"]["missing_permission_count"])

    def test_defender_pricing_later_page_error_preserves_conflicting_evidence(self):
        feed = _PricingFeed()
        feed.responses["pricings"] = {
            "value": [feed.row("AI", "Free")],
            "nextLink": f"https://management.azure.com{feed.path}?api-version=2024-01-01&page=2",
        }
        feed.responses["page2"] = 502
        report = feed.collect()
        finding = next(f for f in report["findings"] if f["finding_id"].startswith("defender-plans-"))
        self.assertEqual("UNKNOWN", finding["status"])
        self.assertEqual("CONFLICTING", finding["evidence"][0]["data"]["ai_threat_protection_plan"]["state"])
        self.assertEqual(1, report["metadata"]["defender_pricing_recovery"][feed.sid]["page_count"])
        self.assertIsNone(report["policy_evidence"]["enablement"]["subscriptions"][feed.sid]["plans"]["AI"]["tier"])

    def test_defender_pricing_denial_throttle_or_invalid_list_never_fans_out(self):
        for response in (403, 429, {"value": "invalid"}):
            with self.subTest(response=response):
                feed = _PricingFeed()
                feed.responses["pricings"] = response
                report = feed.collect()
                self.assertEqual({feed.path}, {path for _, path, _ in feed.reads})
                self.assertNotIn("defender_pricing_recovery", report["metadata"])
                self.assertEqual(["Defender for Cloud Plans"], [r["component"] for r in report["operator_access"]["items"]])

    def test_consumption_rules_keep_only_relevant_metadata_and_flag_incomplete_criteria(self):
        feed = _MonitoringFeed()
        rule_id = feed.base + "Microsoft.Insights/metricAlerts/requests"
        props = {
            "enabled": False, "scopes": [feed.account],
            "criteria": {"allOf": [{"metricName": "AzureOpenAIRequests"}]},
            "actions": [{"webHookProperties": {"internal": "not evidence"}}],
        }
        rules = feed.collector._consumption_rules(feed.sid, [
            {"id": rule_id, "properties": props},
            {"id": rule_id + "-other", "properties": {**props, "scopes": [feed.vm]}},
            {"id": rule_id + "-bad", "properties": {**props, "criteria": {}}},
        ])
        self.assertEqual([{
            "id": rule_id, "enabled": False, "metrics": ["AzureOpenAIRequests"],
            "account_scopes": [feed.account], "other_scope_count": 0,
        }], rules)
        feed.snapshot["monitor"]["metric_alerts"] = {feed.sid: rules}
        finding = next(f for f in evaluate_snapshot(feed.snapshot).to_dict()["findings"]
                       if f["finding_id"].startswith("consumption-alerts-"))
        self.assertEqual("UNKNOWN", finding["status"])
        self.assertEqual(0, finding["evidence"][0]["data"]["enabled_rule_count"])

    def test_targeted_reads_skip_noise_and_keep_exact_grant_key_denial_and_changes(self):
        feed = _MonitoringFeed()
        for index in range(200):
            feed.add_event(feed.base + f"Microsoft.Compute/virtualMachineScaleSets/pool-{index}",
                           "Microsoft.Compute/virtualMachineScaleSets/write")
        feed.snapshot["resources"].append({
            "type": "Microsoft.Compute/virtualMachines", "id": feed.vm + "-gpu",
            "subscriptionId": feed.sid, "properties": {"hardwareProfile": {"vmSize": "Standard_NC6"}},
        })
        feed.events.append({**feed.events[0], "eventDataId": "EVENT-0"})
        feed.events.extend([{**feed.events[1], "eventDataId": None}] * 2)
        report = feed.collect()
        requests = [parse_qs(urlsplit(u).query) for u in feed.urls if "/eventtypes/" in u]
        expressions = [q["$filter"][0] for q in requests if "page" not in q]
        self.assertEqual({
            "resourceProvider eq 'Microsoft.Authorization'", "resourceProvider eq 'Microsoft.Search'",
            "resourceProvider eq 'Microsoft.CognitiveServices'",
            "resourceProvider eq 'Microsoft.MachineLearningServices'", f"resourceUri eq '{feed.vm}'",
        }, {expression.split(" and ")[-1] for expression in expressions})
        window = report["metadata"]["activity_window"]
        self.assertEqual(timedelta(days=30), datetime.fromisoformat(window["end"]) - datetime.fromisoformat(window["start"]))
        prefix = f"eventTimestamp ge '{window['start']}' and eventTimestamp le '{window['end']}' and ".replace("+00:00", "Z")
        self.assertTrue(all(exp.startswith(prefix) and exp.count(" and ") == 2 for exp in expressions))
        self.assertTrue(all("eventDataId" in q["$select"][0] for q in requests))
        self.assertEqual(7, len(requests))
        self.assertEqual(8, len(feed.snapshot["monitor"]["activity_events"][feed.sid]))
        self.assertEqual(1, sum("/Microsoft.CostManagement/alerts?" in u for u in feed.urls))
        self.assertFalse(any("/actionGroups" in u or "/Microsoft.Security/assessments" in u
                             for u in feed.urls))
        self.assertEqual(["name in (CloudPosture,AI)"], next(
            parse_qs(urlsplit(u).query)["$filter"] for u in feed.urls if "/pricings?" in u))
        self.assertEqual([feed.sid], feed.queries[0]["subscriptions"])
        self.assertIn("SecurityResources", feed.queries[0]["query"])
        self.assertIn("Microsoft.Search/searchServices/", feed.queries[0]["query"])
        changes = next(f for f in report["findings"] if f["finding_id"].startswith("activity-review-"))
        self.assertEqual(5, changes["evidence"][0]["data"]["event_count"])
        self.assertTrue(any(f["finding_id"].startswith("defender-ai-unhealthy-") for f in report["findings"]))
        self.assertIn(window["scope"], next(e["unassessed"] for e in report["access_events"]
                                            if e["origin"] == "HISTORICAL_ACTIVITY_LOG"))
        assignment = report["access_reviews"][0]["assignments"][0]
        self.assertEqual(window["scope"], assignment["authorization_scope"])
        self.assertEqual({"event-0", "event-1", "event-3", "event-4", "event-5", ""},
                         {e["event_id"] for e in assignment["authorization_events"]})
        self.assertTrue(any(f["evidence"][0]["data"].get("observed_key_operation_use") for f in report["findings"]
                            if f.get("evidence")))

    def test_partial_and_failed_reads_preserve_only_observed_evidence(self):
        feed = _MonitoringFeed()
        feed.denied.update({"Microsoft.Search", "assessments"})
        feed.partial = "Microsoft.CognitiveServices"
        feed.add_event(feed.account, "Microsoft.CognitiveServices/accounts/write")
        report = feed.collect()
        sources = {row["component"]: row for row in report["sources"]}
        partial = sources["Azure Activity Log (Microsoft.CognitiveServices)"]
        self.assertEqual((False, 1, 2), (partial["complete"], partial["page_count"], partial["item_count"]))
        self.assertEqual(0, sources["Azure Activity Log (Microsoft.Search)"]["page_count"])
        findings = report["findings"]
        self.assertIn("at least 4", next(f["title"] for f in findings if f["finding_id"].startswith("activity-review-")))
        self.assertEqual("UNKNOWN", next(f["status"] for f in findings if f["finding_id"].startswith("defender-unavailable-")))
        coverage = {row["control"]: row for row in report["coverage_matrix"] if row["subscription_id"] == feed.sid}
        self.assertEqual("PARTIAL", coverage["Monitoring"]["state"])
        self.assertIn(report["metadata"]["activity_window"]["scope"], coverage["Monitoring"]["reasons"])
        self.assertIn(report["metadata"]["defender_assessment_scope"], coverage["Defender for Cloud"]["reasons"])
        self.assertIn("Resource Graph", next(g["least_privilege_read"] for g in report["coverage_gaps"]
                                             if g["component"].startswith("Defender for Cloud Assessments")))
        failed = _MonitoringFeed()
        failed.denied.add("*")
        failed.defender[0]["properties"]["status"]["code"] = "Healthy"
        failed.partial = "assessments"
        report = failed.collect()
        self.assertIsNone(failed.snapshot["monitor"]["activity_events"][failed.sid])
        self.assertEqual("UNKNOWN", next(f["status"] for f in report["findings"]
                                         if f["finding_id"].startswith("defender-ai-readable-")))

    def test_exact_budget_references_and_no_defender_query_without_ai(self):
        feed = _MonitoringFeed()
        feed.snapshot["resources"] = []
        feed.budgets = [{"name": "monthly", "properties": {"notifications": {"spend": {
            "enabled": True, "contactGroups": [feed.group, feed.group.lower(), feed.group + "?other=1",
                                               feed.group.replace(feed.sid, feed.tenant), feed.group + "/child"],
        }}}}]
        feed.group_response = {"id": feed.group + "-other"}
        report = feed.collect()
        self.assertFalse(feed.queries)
        self.assertEqual(1, sum("/alerts?" in url for url in feed.urls))
        self.assertEqual([feed.group], [urlsplit(u).path for u in feed.urls if "/actiongroups" in u.lower()])
        self.assertFalse(next(s for s in report["sources"] if s["component"] == "Monitor Action Groups")["complete"])
        self.assertEqual(feed.group, next(g["scope"] for g in report["coverage_gaps"]
                                          if g["error_code"] == "MISMATCHED_RESOURCE_ID"))
        self.assertFalse(feed.snapshot["monitor"]["action_groups"])

    def test_subscription_scoped_dedup_and_only_explicit_vm_attachments(self):
        feed = _MonitoringFeed()
        other = "55555555-5555-5555-5555-555555555555"
        feed.snapshot["subscriptions"].append({"subscriptionId": other, "tenantId": feed.tenant})
        attachment = feed.snapshot["resources"][1]
        for vm in (feed.vm, feed.vm + "/child", feed.vm.replace("virtualMachines", "virtualMachineScaleSets"),
                   feed.vm.replace(feed.sid, feed.tenant), feed.vm.replace("/ml/", "/../"), feed.vm + "'"):
            feed.snapshot["resources"].append({**attachment, "properties": {
                "computeType": "VirtualMachine", "resourceId": vm,
            }})
        feed.collector._collect_cost_monitor_defender()
        events = feed.snapshot["monitor"]["activity_events"]
        self.assertEqual(1, sum("resourceUri" in u for u in feed.urls))
        self.assertCountEqual([row["eventDataId"] for row in feed.events],
                              [row["eventDataId"] for row in events[feed.sid]])
        self.assertEqual([row["eventDataId"] for row in events[feed.sid] if row["resourceId"] != feed.vm],
                         [row["eventDataId"] for row in events[other]])


class ConcurrencyTests(unittest.TestCase):
    def test_slow_page_chain_and_retry_are_visible_in_both_output_modes(self):
        for stream in (io.StringIO(), _TtyStream()):
            with self.subTest(stream=type(stream)):
                feed = _MonitoringFeed(stream=stream)
                collector = feed.collector
                reporter = collector.progress
                reporter._heartbeat_interval = 0.01
                url = "https://management.azure.com/items?api-version=1"
                second = url + "&skipToken=not-for-export"
                third = url + "&skipToken=third"
                calls = []

                def wait_for(text):
                    stop = time.monotonic() + 2
                    while text not in stream.getvalue() and time.monotonic() < stop:
                        time.sleep(0.005)
                    self.assertIn(text, stream.getvalue())

                def respond(request, timeout):
                    if request.full_url.endswith("quick"):
                        return io.BytesIO(b'{"value":[]}')
                    calls.append(request.full_url)
                    if len(calls) == 1:
                        return io.BytesIO(json.dumps({"value": [], "nextLink": second}).encode())
                    if len(calls) == 2:
                        wait_for("pages=1, records=0 (pages +1, records +0)")
                        return io.BytesIO(json.dumps({"value": [{"id": "one"}], "nextLink": third}).encode())
                    if len(calls) == 3:
                        wait_for("pages=2, records=1 (pages +1, records +1)")
                        raise urllib.error.HTTPError(third, 429, "retry", {"Retry-After": "3"}, io.BytesIO(b"{}"))
                    wait_for("request open (attempt 2/6)")
                    return io.BytesIO(b'{"value":[{"id":"two"}]}')

                collector.client._opener = respond
                collector.client._sleep = lambda _: wait_for("HTTP 429 retry 2/6; waiting 3s, elapsed=")
                results = collector._parallel_map(
                    "Monitoring", [url, url + "&quick"],
                    lambda endpoint: collector._paged("Activity", feed.scope, endpoint),
                )
                self.assertEqual([url, second, third, third], calls)
                self.assertEqual(3, results[0].pages)
                self.assertEqual(2, len(results[0].items))
                output = stream.getvalue()
                self.assertIn("Activity / Research: HTTP 429 retry 2/6", output)
                self.assertIn("last page", output)
                self.assertIn("Monitoring: finished at 2/2 (2 succeeded", output)
                self.assertNotIn("skipToken", output)
                self.assertNotIn("https:", output)
                self.assertFalse(reporter._reads)
                self.assertIsNone(reporter._heartbeat_thread)

    def test_active_read_summary_tracks_oldest_then_all_remaining_workers(self):
        stream = io.StringIO()
        reporter = ProgressReporter(stream=stream, heartbeat_interval=0.01)
        collector = LiveAzureCollector(progress=reporter, workers=4)
        collector.tenant_id = "tenant"
        collector.snapshot = {"subscriptions": [{"subscriptionId": "unlabelled", "tenantId": "elsewhere",
                                                  "displayName": "Wrong directory"}]}
        started = threading.Event()
        release = threading.Event()
        ready = threading.Barrier(4, timeout=3)

        def job(index):
            if index:
                self.assertTrue(started.wait(3))
            with reporter.read(collector._read_label(f"Check {index}", "/subscriptions/unlabelled")):
                started.set()
                ready.wait()
                if index == 3:
                    stop = time.monotonic() + 2
                    while "+3 more active" not in stream.getvalue() and time.monotonic() < stop:
                        time.sleep(0.005)
                    return True
                if not index:
                    stop = time.monotonic() + 2
                    while "Check 2 / unlabelled:" not in stream.getvalue().partition("+3 more active")[2] and time.monotonic() < stop:
                        time.sleep(0.005)
                    release.set()
                self.assertTrue(release.wait(3))
                return True

        collector._parallel_map("Four checks", range(4), job)
        output = stream.getvalue()
        self.assertRegex(output, r"Check 0 / unlabelled: [^\n]+\+3 more active")
        for index in range(3):
            self.assertIn(f"Check {index} / unlabelled:", output.split("+3 more active")[-1])
        self.assertNotIn("Wrong directory", output)

    def _collector(self, workers: int, stream=None) -> LiveAzureCollector:
        return LiveAzureCollector(
            progress=ProgressReporter(stream=stream or io.StringIO()),
            workers=workers,
        )

    def _cost_collector(
        self,
        *,
        cached_categories: bool,
        deny_categories: bool,
    ):
        stream = io.StringIO()
        collector = _CostCollector(
            stream,
            deny_categories=deny_categories,
        )
        subscription_id = "11111111-1111-1111-1111-111111111111"
        resource_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/ai"
        )
        subscription = {
            "subscriptionId": subscription_id,
            "displayName": "Synthetic",
            "state": "Enabled",
            "tenantId": "tenant",
        }
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[subscription],
            selectors=[subscription_id],
            cli_candidates=[subscription],
        )
        collector.snapshot["resources"] = [
            {
                "id": resource_id,
                "name": "ai",
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "OpenAI",
                "subscriptionId": subscription_id,
            }
        ]
        collector.snapshot["monitor"]["diagnostic_settings"][
            resource_id
        ] = []
        if cached_categories:
            collector.snapshot["monitor"]["diagnostic_categories"][
                resource_id
            ] = []
        return collector, stream, resource_id

    def _run_governance_paths(
        self,
        workers: int,
        *,
        capacity: int | None = None,
    ):
        subscriptions = [
            {
                "subscriptionId": (
                    f"00000000-0000-0000-0000-{index:012d}"
                ),
                "displayName": f"Synthetic {index}",
                "state": "Enabled",
                "tenantId": "tenant",
            }
            for index in range(4)
        ]
        collector = _DelayedGovernanceCollector(
            workers,
            capacity=capacity,
        )
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=subscriptions,
            selectors=[],
            cli_candidates=subscriptions,
        )
        collector.explicit_subscription_scope = False
        collector.snapshot["resource_groups"] = [
            {
                "id": (
                    f"/subscriptions/{item['subscriptionId']}/"
                    f"resourceGroups/rg-{index}"
                ),
                "subscriptionId": item["subscriptionId"],
            }
            for index, item in enumerate(subscriptions)
        ]
        collector.snapshot["resources"] = [
            {
                "id": (
                    f"/subscriptions/{item['subscriptionId']}/"
                    f"resourceGroups/rg-{index}/providers/"
                    "Microsoft.CognitiveServices/accounts/ai"
                ),
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "OpenAI",
                "subscriptionId": item["subscriptionId"],
            }
            for index, item in enumerate(subscriptions)
        ]
        started = time.perf_counter()
        collector._collect_pim()
        collector._collect_policy()
        elapsed = time.perf_counter() - started
        evidence = {
            "pim": collector.snapshot["pim"],
            "role_definitions": collector.snapshot[
                "role_definitions"
            ],
            "policy": collector.snapshot["policy"],
            "definition_requests": sorted(
                (
                    component,
                    scope.lower(),
                )
                for component, scope
                in collector.definition_requests
            ),
        }
        return evidence, collector.maximum_active, elapsed

    def _run_real_collector_paths(self, workers: int):
        subscriptions = [
            {
                "subscriptionId": f"{index}{index}{index}{index}{index}{index}{index}{index}-{index}{index}{index}{index}-{index}{index}{index}{index}-{index}{index}{index}{index}-{index}{index}{index}{index}{index}{index}{index}{index}{index}{index}{index}{index}",
                "displayName": f"Synthetic {index}",
                "state": "Enabled",
                "tenantId": "tenant",
            }
            for index in (1, 2, 3)
        ]
        collector = _ConcurrentPathCollector(workers)
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=subscriptions,
            selectors=[],
            cli_candidates=subscriptions,
        )
        collector.snapshot["resources"] = [
            {
                "id": (
                    f"/subscriptions/{subscription['subscriptionId']}/"
                    f"resourceGroups/rg/providers/Microsoft.CognitiveServices/"
                    f"accounts/ai-{index}"
                ),
                "name": f"ai-{index}",
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "OpenAI",
                "subscriptionId": subscription["subscriptionId"],
            }
            for index, subscription in enumerate(
                subscriptions * 2,
                start=1,
            )
        ]
        started = time.perf_counter()
        collector._collect_cost_monitor_defender()
        elapsed = time.perf_counter() - started
        collector._finalize_snapshot_order()
        evidence = {
            "cost": collector.snapshot["cost"],
            "monitor": collector.snapshot["monitor"],
            "defender": collector.snapshot["defender"],
            "sources": [
                {
                    key: value
                    for key, value in item.items()
                    if key != "collected_at"
                }
                for item in collector.snapshot["sources"]
            ],
            "coverage_gaps": [
                {
                    key: value
                    for key, value in item.items()
                    if key != "collected_at"
                }
                for item in collector.snapshot["coverage_gaps"]
            ],
        }
        return evidence, collector.maximum_active, elapsed

    def test_parallel_collection_overlaps_and_preserves_input_order(self) -> None:
        items = list(range(12))
        serial = self._collector(1)._parallel_map(
            "synthetic reads",
            items,
            lambda value: value * value,
        )
        collector = self._collector(4)
        lock = threading.Lock()
        all_started = threading.Event()
        release = threading.Event()
        result_holder = []
        maximum = 0
        active = 0

        def coordinated(value: int) -> int:
            nonlocal active, maximum
            with lock:
                active += 1
                maximum = max(maximum, active)
                if active >= 4:
                    all_started.set()
            try:
                if not release.wait(timeout=1):
                    raise TimeoutError("synthetic release timed out")
                return value * value
            finally:
                with lock:
                    active -= 1

        def run_parallel() -> None:
            result_holder.extend(
                collector._parallel_map(
                    "synthetic reads",
                    items,
                    coordinated,
                )
            )

        thread = threading.Thread(target=run_parallel)
        thread.start()
        self.assertTrue(all_started.wait(timeout=1))
        release.set()
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        parallel = result_holder
        self.assertEqual(serial, parallel)
        self.assertEqual([item * item for item in items], parallel)
        self.assertEqual(4, maximum)

    def test_rate_constrained_batch_remains_bounded_and_complete(self) -> None:
        collector = self._collector(16)
        limiter = threading.Semaphore(4)
        lock = threading.Lock()
        active = 0
        maximum = 0

        def constrained(value: int) -> tuple[int, str]:
            nonlocal active, maximum
            with limiter:
                with lock:
                    active += 1
                    maximum = max(maximum, active)
                try:
                    time.sleep(0.015)
                    state = (
                        "denied"
                        if value == 3
                        else "partial"
                        if value == 7
                        else "complete"
                    )
                    return value, state
                finally:
                    with lock:
                        active -= 1

        result = collector._parallel_map(
            "rate constrained reads",
            range(20),
            constrained,
            succeeded=lambda item: item[1] == "complete",
        )
        self.assertEqual(list(range(20)), [item[0] for item in result])
        self.assertEqual(4, maximum)
        self.assertEqual("denied", result[3][1])
        self.assertEqual("partial", result[7][1])

    def test_serial_and_concurrent_mixed_outcomes_are_equivalent(self) -> None:
        items = list(range(16))

        def collect(value: int) -> dict[str, object]:
            time.sleep(0.002 * (value % 3))
            state = {
                2: "denied",
                5: "partial",
                9: "throttled-then-complete",
            }.get(value, "complete")
            return {"id": value, "state": state, "items": [value, value + 1]}

        serial = self._collector(1)._parallel_map(
            "mixed",
            items,
            collect,
            succeeded=lambda item: item["state"]
            in {"complete", "throttled-then-complete"},
        )
        concurrent = self._collector(8)._parallel_map(
            "mixed",
            items,
            collect,
            succeeded=lambda item: item["state"]
            in {"complete", "throttled-then-complete"},
        )
        self.assertEqual(serial, concurrent)

    def test_real_collector_paths_are_equivalent_across_worker_counts(self):
        serial, serial_active, _ = self._run_real_collector_paths(1)
        self.assertEqual(1, serial_active)
        for workers in (4, 8, 16):
            with self.subTest(workers=workers):
                concurrent, maximum_active, _ = (
                    self._run_real_collector_paths(workers)
                )
                self.assertEqual(serial, concurrent)
                self.assertGreater(maximum_active, 1)
        error_codes = {
            gap["error_code"] for gap in serial["coverage_gaps"]
        }
        self.assertIn("AuthorizationFailed", error_codes)
        self.assertTrue(
            any(
                source["page_count"] == 2
                for source in serial["sources"]
            )
        )

    def test_pim_policy_paths_scale_without_nested_workers(self) -> None:
        serial, serial_peak, serial_elapsed = (
            self._run_governance_paths(1)
        )
        workers_8, peak_8, elapsed_8 = self._run_governance_paths(8)
        workers_16, peak_16, elapsed_16 = (
            self._run_governance_paths(16)
        )
        self.assertEqual(serial, workers_8)
        self.assertEqual(serial, workers_16)
        self.assertEqual(1, serial_peak)
        self.assertLessEqual(peak_8, 8)
        self.assertLessEqual(peak_16, 16)
        self.assertGreater(peak_8, 1)
        self.assertGreater(peak_16, peak_8)
        requests = serial["definition_requests"]
        self.assertEqual(
            1,
            sum(
                component == "RBAC Role Definitions"
                and scope.endswith("/roledefinitions/eligible")
                for component, scope in requests
            ),
        )
        self.assertEqual(
            1,
            sum(
                component == "Azure Policy Definitions"
                and scope.endswith("/policysetdefinitions/shared")
                for component, scope in requests
            ),
        )
        self.assertEqual(
            1,
            sum(
                component == "Azure Policy Definitions"
                and scope.endswith("/policydefinitions/shared-member")
                for component, scope in requests
            ),
        )
        self.assertTrue(
            any(
                item.get("id", "").endswith("/exemptions/partial")
                for item in serial["policy"]["exemptions"]
            )
        )

        constrained_8, constrained_peak_8, constrained_elapsed_8 = (
            self._run_governance_paths(8, capacity=8)
        )
        constrained_16, constrained_peak_16, constrained_elapsed_16 = (
            self._run_governance_paths(16, capacity=8)
        )
        self.assertEqual(serial, constrained_8)
        self.assertEqual(serial, constrained_16)
        self.assertLessEqual(constrained_peak_8, 8)
        self.assertLessEqual(constrained_peak_16, 8)
        self.assertGreater(serial_elapsed, 0)
        self.assertGreater(elapsed_8, 0)
        self.assertGreater(elapsed_16, 0)
        self.assertGreater(constrained_elapsed_8, 0)
        self.assertGreater(constrained_elapsed_16, 0)

    def test_concurrent_pim_reset_keeps_evidence_and_writes_partial_report(
        self,
    ) -> None:
        class Tokens:
            def get_token(self, resource, tenant_id):
                return "synthetic-token"

            def clear(self, resource, tenant_id):
                return None

        attempts = {
            "transient": 0,
            "persistent": 0,
        }
        activity_lock = threading.Lock()
        active_reads = 0
        maximum_active_reads = 0

        class Response:
            def __init__(self, payload, failure):
                self.payload = payload
                self.failure = failure

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, traceback):
                return False

            def read(self):
                nonlocal active_reads, maximum_active_reads
                with activity_lock:
                    active_reads += 1
                    maximum_active_reads = max(
                        maximum_active_reads,
                        active_reads,
                    )
                try:
                    time.sleep(0.01)
                    if self.failure:
                        raise ConnectionResetError(
                            10054,
                            "synthetic response-read reset",
                        )
                    return self.payload
                finally:
                    with activity_lock:
                        active_reads -= 1

        subscription_id = (
            "11111111-1111-1111-1111-111111111111"
        )
        subscription_scope = f"/subscriptions/{subscription_id}"
        resource_group_scope = (
            f"{subscription_scope}/resourceGroups/rg"
        )

        def opener(request, timeout):
            url = request.full_url.lower()
            transient = (
                "rolemanagementpolicyassignments" in url
                and "/resourcegroups/" not in url
            )
            persistent = (
                "roleeligibilityscheduleinstances" in url
                and "/resourcegroups/rg/" in url
            )
            if transient:
                with activity_lock:
                    attempts["transient"] += 1
                    attempt = attempts["transient"]
                if attempt == 1:
                    return Response(None, True)
                return Response(
                    json.dumps(
                        {
                            "value": [
                                {
                                    "id": (
                                        f"{subscription_scope}/"
                                        "policy/recovered"
                                    ),
                                    "properties": {
                                        "scope": (
                                            subscription_scope
                                        ),
                                    },
                                }
                            ]
                        }
                    ).encode("utf-8"),
                    False,
                )
            if persistent:
                with activity_lock:
                    attempts["persistent"] += 1
                return Response(None, True)
            return Response(b'{"value":[]}', False)

        progress_stream = io.StringIO()
        progress = ProgressReporter(stream=progress_stream)
        collector = LiveAzureCollector(
            progress=progress,
            include_graph=False,
            workers=4,
        )
        collector.tenant_id = "tenant"
        collector.client = AzureHttpClient(
            CloudProfile(
                name="AzureCloud",
                resource_manager="https://management.azure.com",
                graph_endpoint="https://graph.microsoft.com",
                graph_resource="https://graph.microsoft.com",
            ),
            Tokens(),
            max_retries=1,
            sleep=lambda _: None,
            opener=opener,
            activity=progress.activity,
        )
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-19T00:00:00Z",
            subscriptions=[
                {
                    "subscriptionId": subscription_id,
                    "displayName": "Synthetic",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ],
            selectors=[subscription_id],
            cli_candidates=[],
        )
        collector.snapshot["resource_groups"] = [
            {"id": resource_group_scope}
        ]
        collector.explicit_subscription_scope = True

        collector._collect_pim()
        progress.close()

        self.assertEqual(2, attempts["transient"])
        self.assertEqual(2, attempts["persistent"])
        self.assertGreater(maximum_active_reads, 1)
        self.assertEqual(
            [
                (
                    f"{subscription_scope}/policy/recovered"
                )
            ],
            [
                item["id"]
                for item in collector.snapshot["pim"][
                    "policy_assignments"
                ]
            ],
        )
        gaps = [
            item
            for item in collector.snapshot["coverage_gaps"]
            if item["component"]
            == "PIM roleEligibilityScheduleInstances"
            and item["scope"] == resource_group_scope
        ]
        self.assertEqual(1, len(gaps))
        self.assertEqual("NETWORK_ERROR", gaps[0]["error_code"])
        self.assertEqual("UNKNOWN", gaps[0]["status"])
        self.assertNotIn("10054", gaps[0]["reason"])
        self.assertNotIn("synthetic", gaps[0]["reason"])
        self.assertNotIn("remote", gaps[0]["reason"].lower())
        progress_text = progress_stream.getvalue()
        self.assertEqual(
            2,
            progress_text.count(
                "Network retry 2/2; waiting 1s"
            ),
        )
        self.assertIn(
            (
                "PIM schedule and policy reads: finished at "
                "6/6 (5 succeeded, 1 failed/partial"
            ),
            progress_text,
        )
        self.assertNotIn("aborted", progress_text)

        report = evaluate_snapshot(collector.snapshot)
        privilege_summary = next(
            item
            for item in report.findings
            if item.finding_id == "rbac-privileged-summary"
        )
        self.assertEqual(
            ControlStatus.UNKNOWN,
            privilege_summary.status,
        )
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_bundle(
                report,
                Path(temporary),
                create_zip=False,
            )
            payload = json.loads(
                paths["json"].read_text(encoding="utf-8")
            )
        output_gap = next(
            item
            for item in payload["coverage_gaps"]
            if item["component"]
            == "PIM roleEligibilityScheduleInstances"
            and item["scope"] == resource_group_scope
        )
        self.assertEqual("UNKNOWN", output_gap["status"])
        self.assertEqual(
            "NETWORK_ERROR",
            output_gap["error_code"],
        )
        output_summary = next(
            item
            for item in payload["findings"]
            if item["finding_id"] == "rbac-privileged-summary"
        )
        self.assertEqual("UNKNOWN", output_summary["status"])

    def test_token_refresh_is_shared_across_worker_threads(self) -> None:
        cli = _TokenCli()
        provider = TokenProvider(cli)
        tokens: list[str] = []
        lock = threading.Lock()

        def read_token() -> None:
            token = provider.get_token(
                "https://management.azure.com",
                "tenant",
            )
            with lock:
                tokens.append(token)

        threads = [threading.Thread(target=read_token) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(["synthetic-token"] * 8, tokens)
        self.assertEqual(1, cli.calls)

    def test_redirected_progress_counts_completions_and_failures(self) -> None:
        stream = io.StringIO()
        collector = self._collector(4, stream)
        collector._parallel_map(
            "batch",
            [True, False, True],
            lambda value: value,
            succeeded=bool,
        )
        output = stream.getvalue()
        self.assertIn("3/3 completed", output)
        self.assertIn("2 succeeded, 1 failed/partial", output)
        self.assertIn("finished at 3/3", output)

    def test_quiet_progress_emits_nothing(self) -> None:
        stream = io.StringIO()
        progress = ProgressReporter(stream=stream, enabled=False)
        progress.emit("hidden")
        progress.start_batch("hidden batch", 2)
        progress.advance_batch(succeeded=False)
        progress.finish_batch(aborted=True)
        self.assertEqual("", stream.getvalue())

    def test_redirected_progress_heartbeat_reports_liveness_and_stops(
        self,
    ) -> None:
        stream = _SignalStream()
        progress = ProgressReporter(
            stream=stream,
            heartbeat_interval=0.01,
        )
        progress.start_batch("slow reads", 3, workers=2)
        self.assertTrue(stream.heartbeat.wait(timeout=1))
        progress.advance_batch(succeeded=True)
        progress.finish_batch()
        output = stream.getvalue()
        self.assertIn("slow reads: still working", output)
        self.assertIn("workers=2", output)
        self.assertIn("elapsed=", output)
        stream.heartbeat.clear()
        self.assertFalse(stream.heartbeat.wait(timeout=0.05))

    def test_phase_heartbeat_cleans_up_after_exception(self) -> None:
        stream = _SignalStream()
        progress = ProgressReporter(
            stream=stream,
            heartbeat_interval=0.01,
        )
        with self.assertRaises(RuntimeError):
            with progress.phase("discovery", workers=1):
                self.assertTrue(stream.heartbeat.wait(timeout=1))
                raise RuntimeError("synthetic")
        output = stream.getvalue()
        self.assertIn("discovery: still working", output)
        self.assertIn("discovery: aborted", output)
        stream.heartbeat.clear()
        self.assertFalse(stream.heartbeat.wait(timeout=0.05))

    def test_nested_batch_resumes_one_parent_heartbeat(self) -> None:
        stream = _SignalStream()
        progress = ProgressReporter(
            stream=stream,
            heartbeat_interval=0.01,
        )
        progress.start_phase("outer collection", workers=1)
        self.assertTrue(stream.heartbeat.wait(timeout=1))
        stream.heartbeat.clear()
        progress.start_batch("inner reads", 1, workers=1)
        progress.advance_batch(succeeded=True)
        progress.finish_batch()
        self.assertTrue(stream.heartbeat.wait(timeout=1))
        output = stream.getvalue()
        self.assertIn("outer collection: still working", output)
        progress.finish_phase()
        stream.heartbeat.clear()
        self.assertFalse(stream.heartbeat.wait(timeout=0.05))

    def test_slow_non_batch_collection_paths_emit_heartbeats(self) -> None:
        stream = _SignalStream()
        progress = ProgressReporter(
            stream=stream,
            heartbeat_interval=0.01,
        )

        class Client:
            profile = SimpleNamespace(
                resource_manager="https://management.azure.com"
            )

            def query_resource_graph(
                inner_self,
                tenant_id,
                subscriptions,
                query,
            ):
                if not stream.heartbeat.wait(timeout=1):
                    raise TimeoutError("ARG heartbeat missing")
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )

        class Collector(LiveAzureCollector):
            def _paged(inner_self, component, scope, url, **kwargs):
                if not stream.heartbeat.wait(timeout=1):
                    raise TimeoutError("management heartbeat missing")
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )

            def _collect_sentinel_impl(inner_self):
                if not stream.heartbeat.wait(timeout=1):
                    raise TimeoutError("Sentinel heartbeat missing")

            def _collect_graph_impl(inner_self):
                if not stream.heartbeat.wait(timeout=1):
                    raise TimeoutError("Graph heartbeat missing")

            def _collect_entra_diagnostics_impl(inner_self):
                if not stream.heartbeat.wait(timeout=1):
                    raise TimeoutError("Entra heartbeat missing")

            def _collect_apim_relationships_impl(
                inner_self,
                services,
            ):
                if not stream.heartbeat.wait(timeout=1):
                    raise TimeoutError("APIM heartbeat missing")

        collector = Collector(
            progress=progress,
            include_graph=True,
        )
        collector.tenant_id = "tenant"
        collector.client = Client()
        collector.explicit_subscription_scope = False
        collector.selected_subscription_ids = set()
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        collector.snapshot["resources"] = [
            {
                "id": (
                    "/subscriptions/one/resourceGroups/rg/"
                    "providers/Microsoft.ApiManagement/service/apim"
                ),
                "type": "Microsoft.ApiManagement/service",
            }
        ]

        for operation in (
            collector._collect_management_groups,
            lambda: collector._resource_graph(
                "Inventory",
                [_MonitoringFeed.sid],
                "Resources",
            ),
            collector._collect_sentinel,
            collector._collect_graph,
            collector._collect_entra_diagnostics,
            collector._collect_apim_relationships,
        ):
            stream.heartbeat.clear()
            operation()
        output = stream.getvalue()
        for label in (
            "Enumerating accessible management groups",
            f"Inventory Resource Graph query / {_MonitoringFeed.sid}",
            "Collecting workspaces and Microsoft Sentinel evidence",
            "Collecting Microsoft Graph identity evidence",
            "Collecting Microsoft Entra diagnostic metadata",
            "Collecting sanitized API Management relationships",
        ):
            self.assertIn(f"{label}: still working", output)

    def test_tty_progress_preserves_counts_at_normal_and_narrow_widths(self):
        for width in (80, 30, 18):
            with self.subTest(width=width):
                stream = _TtyStream()
                progress = ProgressReporter(stream=stream)
                with patch(
                    "aixsec.progress.shutil.get_terminal_size",
                    return_value=os.terminal_size((width, 24)),
                ):
                    progress.start_batch("diagnostic reads", 12)
                    progress.advance_batch(succeeded=False)
                rendered = stream.getvalue().split("\r")[-1]
                self.assertEqual(width - 1, len(rendered))
                self.assertIn("1/12", rendered)
                self.assertTrue(
                    "fail=1" in rendered or "f=1" in rendered
                )
                progress.finish_batch()

    def test_tty_progress_clears_stale_digits_and_marks_abort(self):
        stream = _TtyStream()
        progress = ProgressReporter(stream=stream)
        with patch(
            "aixsec.progress.shutil.get_terminal_size",
            return_value=os.terminal_size((40, 24)),
        ):
            progress.start_batch("large", 100)
            for _ in range(10):
                progress.advance_batch(succeeded=True)
            progress.start_batch("small", 2)
            latest = stream.getvalue().split("\r")[-1]
            self.assertIn("0/2", latest)
            self.assertNotIn("10/100", latest)
            progress.advance_batch(succeeded=True)
            progress.finish_batch(aborted=True)
            progress.finish_batch(aborted=True)
        self.assertIn("aborted at 1/2", stream.getvalue())

        completed_stream = _TtyStream()
        completed = ProgressReporter(stream=completed_stream)
        with patch(
            "aixsec.progress.shutil.get_terminal_size",
            return_value=os.terminal_size((40, 24)),
        ):
            completed.start_batch("complete", 1)
            completed.advance_batch(succeeded=True)
            completed.finish_batch()
        self.assertNotIn("aborted", completed_stream.getvalue())
        self.assertIn("1/1", completed_stream.getvalue())

    def test_tty_phase_keeps_elapsed_visible_and_caps_wide_bar(self):
        for width in (30, 18):
            with self.subTest(width=width):
                stream = _TtyStream()
                progress = ProgressReporter(stream=stream)
                with patch(
                    "aixsec.progress.shutil.get_terminal_size",
                    return_value=os.terminal_size((width, 24)),
                ):
                    progress.start_phase(
                        "Collecting workspaces and Sentinel evidence",
                        workers=1,
                    )
                    rendered = stream.getvalue().split("\r")[-1]
                    self.assertIn("0s", rendered)
                    self.assertIn("w=1", rendered)
                    progress.finish_phase()

        wide = _TtyStream()
        progress = ProgressReporter(stream=wide)
        with patch(
            "aixsec.progress.shutil.get_terminal_size",
            return_value=os.terminal_size((140, 24)),
        ):
            progress.start_batch("reads", 100, workers=16)
            for _ in range(50):
                progress.advance_batch(succeeded=True)
            rendered = wide.getvalue().split("\r")[-1]
            self.assertLessEqual(rendered.count("#"), 24)
            progress.finish_batch()

    def test_diagnostic_progress_distinguishes_cached_and_failed_reads(self):
        denied, denied_stream, resource_id = self._cost_collector(
            cached_categories=False,
            deny_categories=True,
        )
        denied._collect_cost_monitor_defender()
        denied_output = denied_stream.getvalue()
        self.assertIn(
            "AI and dependency diagnostic reads: starting 1 item(s)",
            denied_output,
        )
        self.assertIn(
            "0 succeeded, 1 failed/partial",
            denied_output,
        )
        self.assertEqual(
            [],
            denied.snapshot["monitor"]["diagnostic_settings"][resource_id],
        )
        self.assertIsNone(
            denied.snapshot["monitor"]["diagnostic_categories"][resource_id]
        )
        subscription_scope = (
            "/subscriptions/11111111-1111-1111-1111-111111111111"
        )
        self.assertNotIn(
            "Subscription Diagnostic Settings Categories",
            [
                component
                for component, scope, _ in denied.paged_calls
                if scope == subscription_scope
            ],
        )
        self.assertNotIn(
            subscription_scope,
            denied.snapshot["monitor"]["diagnostic_categories"],
        )

        cached, cached_stream, _ = self._cost_collector(
            cached_categories=True,
            deny_categories=False,
        )
        cached._collect_cost_monitor_defender()
        self.assertNotIn(
            "AI and dependency diagnostic reads:",
            cached_stream.getvalue(),
        )


class CollectorScopeTests(unittest.TestCase):
    def _inventory_collector(self, query, retries=5):
        collector = LiveAzureCollector(progress=ProgressReporter(stream=io.StringIO()), max_retries=retries)
        collector.tenant_id = "tenant"
        collector.client = SimpleNamespace(
            profile=SimpleNamespace(resource_manager="https://management.azure.com"),
            query_resource_graph=query, get_paginated=Mock(return_value=PagedResult([], 1, True)),
        )
        return collector

    def test_recover_inventory_before_discovering_resource_routes(self):
        sid = "11111111-1111-1111-1111-111111111111"
        rg = f"/subscriptions/{sid}/resourceGroups/rg"
        account = f"{rg}/providers/Microsoft.CognitiveServices/accounts/ai"
        calls = []

        def query(tenant, subscriptions, text):
            self.assertEqual(("tenant", [sid]), (tenant, subscriptions))
            calls.append(text)
            if text in (INVENTORY_QUERY, RESOURCE_GROUP_QUERY) and calls.count(text) == 1:
                raise AzureRequestError("connection interrupted", code="NETWORK_ERROR")
            if text == INVENTORY_QUERY:
                return PagedResult([{
                    "subscriptionId": sid, "id": account, "kind": "AIServices",
                    "type": "Microsoft.CognitiveServices/accounts", "name": "ai",
                }], 1, True)
            if text == RESOURCE_GROUP_QUERY:
                return PagedResult([{"id": rg, "subscriptionId": sid}], 1, True)
            return PagedResult([], 1, True)

        collector = self._inventory_collector(query)
        self._linked_snapshot(collector, {"subscriptionId": sid, "displayName": "Synthetic"})
        self.assertEqual([INVENTORY_QUERY, RESOURCE_GROUP_QUERY, DEPENDENCY_QUERY,
                          INVENTORY_QUERY, RESOURCE_GROUP_QUERY], calls[1:])
        self.assertIn(account, collector.snapshot["monitor"]["diagnostic_settings"])
        self.assertTrue(any(f"{account}/projects?" in call.args[0]
                            for call in collector.client.get_paginated.call_args_list))
        self.assertIn(rg, collector._rbac_scopes())
        self.assertIn(account, collector._rbac_scopes())
        self.assertFalse(collector.snapshot["coverage_gaps"])
        self.assertEqual([True, True], [r["recovered"] for r in collector.snapshot["metadata"]["inventory_recovery"]])
        self.assertTrue(all(s["complete"] for s in collector.snapshot["sources"]))

    def test_completed_recovery_supersedes_partial_pages_even_when_empty(self):
        sid = "11111111-1111-1111-1111-111111111111"
        results = iter([
            PagedResult([{"id": "previous-page"}], 1, False, error="interrupted", error_code="TIMEOUT"),
            PagedResult([], 1, True),
        ])

        def query(tenant, subscriptions, text):
            return next(results) if text == INVENTORY_QUERY else PagedResult([], 1, True)

        collector = self._inventory_collector(query)
        self._linked_snapshot(collector, {"subscriptionId": sid, "displayName": "Synthetic"})
        self.assertFalse(collector.snapshot["resources"])
        self.assertFalse(collector.snapshot["coverage_gaps"])
        self.assertTrue(collector.snapshot["metadata"]["inventory_recovery"][0]["recovered"])

    def test_inventory_recovery_is_conditional_and_retains_partial_evidence(self):
        sid = "11111111-1111-1111-1111-111111111111"
        for retries, code, partial, expected in (
            (0, "NETWORK_ERROR", False, 1), (5, "AuthorizationFailed", False, 1),
            (5, "NETWORK_ERROR", False, 2), (5, "NETWORK_ERROR", True, 2),
        ):
            with self.subTest(retries=retries, code=code, partial=partial):
                calls = []
                def query(tenant, subscriptions, text):
                    if text != INVENTORY_QUERY:
                        return PagedResult([], 1, True)
                    calls.append(text)
                    if partial and len(calls) == 1:
                        return PagedResult([{"id": "retained"}], 1, False, error="page two interrupted", error_code=code)
                    raise AzureRequestError("read failed", code=code)

                collector = self._inventory_collector(query, retries)
                self._linked_snapshot(collector, {"subscriptionId": sid, "displayName": "Synthetic"})
                self.assertEqual(expected, len(calls))
                self.assertEqual([code], [gap["error_code"] for gap in collector.snapshot["coverage_gaps"]])
                self.assertEqual([{"id": "retained"}] if partial else [], collector.snapshot["resources"])
                failed = [row for row in collector.snapshot["sources"] if not row["complete"]]
                self.assertEqual([int(partial)], [row["item_count"] for row in failed])

    def _name_collector(self, *, graph=True):
        collector = LiveAzureCollector(progress=ProgressReporter(stream=io.StringIO()), include_graph=graph)
        collector.tenant_id = "aaaaaaaa-0000-4000-8000-000000000001"
        collector.snapshot = {"metadata": {}, "coverage_gaps": [], "sources": []}
        collector.client = Mock(profile=CloudProfile("Example", "https://arm.example", "https://graph.example", "graph"))
        return collector

    def test_tenant_names_use_only_the_active_cloud_and_directory(self):
        c = self._name_collector()
        match = {"tenantId": c.tenant_id.upper(), "environmentName": "Example", "tenantDisplayName": "Research"}
        c._collect_tenant_name({"tenantId": c.tenant_id, "tenantDisplayName": c.tenant_id}, [
            {**match, "environmentName": "Other", "tenantDisplayName": "Wrong cloud"},
            {**match, "tenantId": "other", "tenantDisplayName": "Other tenant"}, match, match,
        ])
        self.assertEqual(c.snapshot["metadata"], {"tenant_name": "Research", "tenant_name_source": "Azure CLI account list"})
        self.assertFalse(c.client.mock_calls)
        c = self._name_collector()
        c._collect_tenant_name(match, [{**match, "tenantDisplayName": "Conflicting label"}])
        self.assertEqual(c.snapshot["metadata"], {"tenant_name_state": "CONFLICT"})
        self.assertFalse(c.client.mock_calls)

    def test_exact_organization_then_paged_tenant_fallback_without_saving_other_tenants(self):
        c = self._name_collector()
        c.client.request_json.return_value = {"id": c.tenant_id.upper(), "displayName": "Research"}
        c._collect_tenant_name({}, [])
        c.client.request_json.assert_called_once_with(
            "GET", f"https://graph.example/v1.0/organization/{c.tenant_id}?$select=id,displayName", c.tenant_id)
        c.client.get_paginated.assert_not_called()
        self.assertEqual(c.snapshot["metadata"]["tenant_name"], "Research")
        for graph in (True, False):
            c = self._name_collector(graph=graph)
            other = {"tenantId": "bbbbbbbb-0000-4000-8000-000000000002", "displayName": "Other tenant"}
            match = {"tenantId": c.tenant_id.upper(), "id": "/tenants/" + c.tenant_id, "displayName": "Research"}
            c.client.request_json.return_value = {"id": other["tenantId"], "displayName": other["displayName"]}
            c.client.get_paginated.return_value = PagedResult([other, match], 2, True)
            c._collect_tenant_name({}, [])
            self.assertEqual(c.client.request_json.call_count, int(graph))
            args, kwargs = c.client.get_paginated.call_args
            self.assertEqual(args, ("https://arm.example/tenants?api-version=2022-12-01", c.tenant_id))
            self.assertFalse(kwargs["item_filter"](other))
            self.assertTrue(kwargs["item_filter"](match))
            self.assertEqual(c.snapshot["metadata"]["tenant_name_source"], "Azure Resource Manager tenants")
            self.assertEqual(c.snapshot["metadata"]["tenant_name"], "Research")
            self.assertNotIn("Other tenant", json.dumps(c.snapshot))

    def test_optional_name_failures_do_not_add_assessment_reads_or_permissions(self):
        for state in ("PARTIAL", "DENIED", "INVALID_RESPONSE", "CONFLICT"):
            c = self._name_collector()
            denied = AzureRequestError("sensitive provider text", status=403)
            c.client.request_json.side_effect = denied
            row = {"tenantId": c.tenant_id, "displayName": "Research"}
            if state == "DENIED":
                c.client.get_paginated.side_effect = denied
            elif state == "PARTIAL":
                c.client.get_paginated.return_value = PagedResult([row], 1, False)
            elif state == "INVALID_RESPONSE":
                c.client.get_paginated.return_value = PagedResult([{**row, "id": "/tenants/other"}], 1, True)
            else:
                c.client.get_paginated.return_value = PagedResult([row, {**row, "displayName": "Different"}], 2, True)
            c._collect_tenant_name({}, [])
            _, _, lookup = c._graph_principal_lookup("https://graph.example",
                {"principal_type": "User", "principal_id": "bbbbbbbb-0000-4000-8000-000000000002"}, name_only=True)
            self.assertEqual(lookup["http_status"], 403)
            self.assertEqual(c.snapshot, {"metadata": {"tenant_name_state": state}, "sources": [], "coverage_gaps": []})

    def test_confirmed_subscription_labels_reuse_only_exact_container_and_cli_rows(self):
        c = self._name_collector()
        sid = "bbbbbbbb-0000-4000-8000-000000000002"
        sub = {"subscriptionId": sid, "tenantId": c.tenant_id, "displayName": sid}
        row = {"subscriptionId": sid, "id": "/subscriptions/" + sid, "type": "Microsoft.Resources/subscriptions",
               "name": "Research"}
        cli = {"tenantId": c.tenant_id, "environmentName": "Example", "id": sid.upper(), "name": "CLI label"}
        c.snapshot.update(subscriptions=[sub], subscription_containers=[
            {**row, "id": "/subscriptions/other", "name": "Other"},
            {**row, "tenantId": "other", "name": "Foreign"}, row])
        c._fill_subscription_names([{**cli, "environmentName": "Other"}])
        self.assertEqual(sub["displayName"], "Research")
        self.assertEqual(sub["displayLabel"], f"Research ({sid})")
        c.snapshot["subscriptions"] = [{**sub, "displayName": sid}]
        c._fill_subscription_names([cli])
        self.assertEqual(c.snapshot["subscriptions"][0]["name_state"], "CONFLICT")
        c.snapshot.update(subscriptions=[{**sub, "displayName": sid}], subscription_containers=[])
        c._fill_subscription_names([cli, {**cli, "id": "unconfirmed"}])
        self.assertEqual([s["displayName"] for s in c.snapshot["subscriptions"]], ["CLI label"])

    def test_service_principal_lookup_keeps_only_managed_identity_arm_references(self):
        sid = "bbbbbbbb-0000-4000-8000-000000000002"
        site = f"/subscriptions/{sid}/resourceGroups/rg/providers/Microsoft.Web/sites/app"
        pid = "cccccccc-0000-4000-8000-000000000003"
        for subtype, names, kept in (
            ("ManagedIdentity", ["isExplicit=False", site, site.upper() + "/", "app-alias", "/subscriptions/x/y"], [site]),
            ("ManagedIdentity", site, None),
            ("Application", [site], None),
        ):
            c = self._name_collector()
            c.client.request_json.return_value = {
                "id": pid, "displayName": "0123456789abcdef01234567", "servicePrincipalType": subtype,
                "appDisplayName": "Example app", "alternativeNames": names,
            }
            _, obj, _ = c._graph_principal_lookup("https://graph.example", {"principal_type": "ServicePrincipal",
                                                                           "principal_id": pid})
            url = c.client.request_json.call_args[0][1]
            self.assertIn("appDisplayName", url)
            self.assertIn("alternativeNames", url)
            self.assertNotIn("alternativeNames", obj)
            self.assertEqual(obj.get("armResourceIds"), kept)
            self.assertEqual((obj["displayName"], obj["appDisplayName"]), ("0123456789abcdef01234567", "Example app"))

    def test_policy_reads_mark_contradictory_assignment_identities(self):
        sid = "11111111-1111-1111-1111-111111111111"
        group = "/providers/Microsoft.Management/managementGroups/root"
        aid = f"{group}/providers/Microsoft.Authorization/policyAssignments/inherited"

        def run(second):
            reads = {f"/subscriptions/{sid}": {"type": "SystemAssigned", "principalId": "P1", "tenantId": "t"},
                     group: second}

            class Collector(LiveAzureCollector):
                def _paged(self, component, scope, url, **kwargs):
                    items = [] if component != "Azure Policy Assignments" else [
                        {"id": aid, "properties": {"scope": group}, "identity": reads[scope]}]
                    return PagedResult(items=items, pages=1, complete=True)

                def _get(self, *args, **kwargs):
                    return None

                def _resource_graph(self, *args, **kwargs):
                    return PagedResult(items=[], pages=1, complete=True)

            collector = Collector(progress=ProgressReporter(stream=io.StringIO()), include_graph=False)
            collector.tenant_id = "t"
            collector.client = SimpleNamespace(profile=SimpleNamespace(resource_manager="https://management.azure.com"))
            collector.snapshot = collector._new_snapshot(
                active_tenant="t", cloud_name="AzureCloud", generated_at="2026-12-17T00:00:00Z",
                subscriptions=[{"subscriptionId": sid, "displayName": "Synthetic", "state": "Enabled", "tenantId": "t"}],
                selectors=[], cli_candidates=[],
            )
            collector.snapshot["management_groups"] = [{"id": group}]
            collector._collect_policy()
            [assignment] = collector.snapshot["policy"]["assignments"]
            return assignment

        same = run({"type": "systemassigned", "principalId": "p1", "tenantId": "T"})
        self.assertNotIn("identityConflict", same)
        self.assertEqual(len(same["observedAtScopes"]), 2)
        for second in ({"type": "SystemAssigned", "principalId": "P2", "tenantId": "t"}, None):
            conflict = run(second)
            self.assertTrue(conflict["identityConflict"])
            self.assertEqual(len(conflict["observedAtScopes"]), 2)

    def test_normalized_subscription_never_repeats_its_id_as_a_name(self):
        sid = "bbbbbbbb-0000-4000-8000-000000000002"
        for item, name, label in (
            ({"subscriptionId": sid, "displayName": sid}, "", f"Subscription {sid}"),
            ({"id": "/subscriptions/" + sid, "name": sid.upper()}, "", f"Subscription {sid}"),
            ({"subscriptionId": sid, "displayName": sid, "name": "Research"}, "Research", f"Research ({sid})"),
        ):
            normalized = LiveAzureCollector._normalize_subscription(item)
            self.assertEqual(normalized["subscriptionId"], sid)
            self.assertEqual(normalized["displayName"] or "", name)
            self.assertEqual(normalized["displayLabel"], label)

    def setUp(self) -> None:
        self.collector = LiveAzureCollector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        self.collector.tenant_id = "tenant"

    def _linked_snapshot(self, collector, initial_subscription):
        collector.explicit_subscription_scope = True
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[initial_subscription],
            selectors=[initial_subscription["subscriptionId"]],
            cli_candidates=[initial_subscription],
        )
        return collector._expand_linked_subscriptions([initial_subscription])

    def _prepared_sentinel_collector(self, **kwargs):
        subscription_id = "11111111-1111-1111-1111-111111111111"
        source_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/ai"
        )
        workspace_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/security"
        )
        collector = _SentinelCollector(**kwargs)
        subscription = {
            "subscriptionId": subscription_id,
            "displayName": "Synthetic",
            "state": "Enabled",
            "tenantId": "tenant",
        }
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[subscription],
            selectors=[subscription_id],
            cli_candidates=[subscription],
        )
        collector.snapshot["resources"] = [
            {
                "id": source_id,
                "name": "ai",
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "OpenAI",
                "subscriptionId": subscription_id,
            }
        ]
        collector.snapshot["dependencies"] = [
            {
                "id": workspace_id,
                "name": "security",
                "type": "Microsoft.OperationalInsights/workspaces",
                "subscriptionId": subscription_id,
                "properties": {"customerId": "customer"},
            }
        ]
        collector.snapshot["monitor"]["diagnostic_settings"][source_id] = [
            {
                "id": f"{source_id}/providers/Microsoft.Insights/diagnosticSettings/logs",
                "properties": {
                    "workspaceId": workspace_id,
                    "logs": [{"category": "Audit", "enabled": True}],
                },
            }
        ]
        collector.selected_subscription_ids = {subscription_id}
        return collector, workspace_id

    def test_malformed_diagnostic_logs_do_not_crash_route_collection(self):
        source_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/ai"
        )
        workspace_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/"
            "Microsoft.OperationalInsights/workspaces/security"
        )
        self.collector.snapshot = {
            "monitor": {
                "diagnostic_settings": {
                    source_id: [
                        {
                            "id": "mixed-setting",
                            "properties": {
                                "workspaceId": workspace_id,
                                "logs": [
                                    None,
                                    "malformed",
                                    {
                                        "category": {"bad": "shape"},
                                        "enabled": True,
                                    },
                                    {
                                        "category": "aUdIt",
                                        "enabled": True,
                                    },
                                ],
                            },
                        }
                    ]
                }
            }
        }

        routes = self.collector._enabled_diagnostic_routes()

        self.assertEqual(1, len(routes))
        self.assertEqual(["aUdIt"], routes[0]["enabled_categories"])
        self.assertEqual(
            ["audit"],
            routes[0]["normalized_enabled_categories"],
        )

        self.collector.snapshot["monitor"]["diagnostic_settings"][
            source_id
        ][0]["properties"]["logs"] = [
            None,
            "malformed",
            {
                "category": {"bad": "shape"},
                "enabled": True,
            },
        ]
        self.assertEqual([], self.collector._enabled_diagnostic_routes())

    def test_entra_collection_retains_valid_routes_and_marks_malformed(self):
        subscription_id = "11111111-1111-1111-1111-111111111111"
        workspace_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.OperationalInsights/workspaces/identity"
        )
        subscription = {
            "subscriptionId": subscription_id,
            "displayName": "Synthetic",
            "state": "Enabled",
            "tenantId": "tenant",
        }
        self.collector.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com",
            )
        )
        self.collector.snapshot = self.collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[subscription],
            selectors=[subscription_id],
            cli_candidates=[subscription],
        )
        self.collector.selected_subscription_ids = {subscription_id}

        def fake_paged(component, scope, url, **kwargs):
            self.assertEqual(
                "Microsoft Entra Diagnostic Settings",
                component,
            )
            return PagedResult(
                items=[
                    "malformed",
                    {"properties": []},
                    {
                        "id": "valid",
                        "properties": {
                            "workspaceId": workspace_id,
                            "logs": [
                                None,
                                {
                                    "category": "AuditLogs",
                                    "enabled": True,
                                },
                            ],
                        },
                    },
                ],
                pages=1,
                complete=True,
            )

        self.collector._paged = fake_paged

        self.collector._collect_entra_diagnostics()

        self.assertEqual(
            ["AuditLogs"],
            self.collector.snapshot["monitor"]["entra_routes"][0][
                "enabled_categories"
            ],
        )
        gaps = [
            gap
            for gap in self.collector.snapshot["coverage_gaps"]
            if gap["component"]
            == "Microsoft Entra Diagnostic Settings"
        ]
        self.assertEqual(1, len(gaps))
        self.assertEqual(
            "MALFORMED_ENTRA_DIAGNOSTIC_SETTINGS",
            gaps[0]["error_code"],
        )
        routing = next(
            finding
            for finding in evaluate_snapshot(
                self.collector.snapshot
            ).findings
            if finding.title
            == "Microsoft Entra audit and workload sign-in routing"
        )
        self.assertEqual(ControlStatus.UNKNOWN, routing.status)
        self.assertTrue(
            routing.evidence[0].data["category_destinations"][
                "AuditLogs"
            ]
        )

    def test_invalid_and_duplicate_tables_are_excluded_from_queries(self):
        collector, workspace_id = self._prepared_sentinel_collector(
            table_items=[
                {
                    "name": "AzureDiagnostics",
                    "properties": {
                        "plan": "Analytics",
                        "retentionInDays": 30,
                        "totalRetentionInDays": 30,
                    },
                },
                {
                    "name": "AuditLogs",
                    "properties": {"plan": "Analytics"},
                },
                {
                    "name": "auditlogs",
                    "properties": {"plan": "Basic"},
                },
                {"name": "Broken", "properties": []},
                "malformed",
            ]
        )

        collector._collect_sentinel()

        self.assertEqual(1, len(collector.queries))
        query = collector.queries[0][1]
        self.assertIn("AzureDiagnostics", query)
        self.assertNotIn("AuditLogs", query)
        self.assertEqual(
            ["AzureDiagnostics"],
            collector.snapshot["sentinel"][
                "ingestion_queried_tables"
            ][workspace_id],
        )
        gaps = [
            gap
            for gap in collector.snapshot["coverage_gaps"]
            if gap["component"] == "Log Analytics Tables"
        ]
        self.assertEqual(1, len(gaps))
        self.assertEqual(
            "MALFORMED_OR_DUPLICATE_TABLE_METADATA",
            gaps[0]["error_code"],
        )
        retention = next(
            finding
            for finding in evaluate_snapshot(
                collector.snapshot
            ).findings
            if finding.control == "Sentinel retention"
            and finding.resource_id == workspace_id
        )
        self.assertEqual(ControlStatus.UNKNOWN, retention.status)

    def test_sentinel_health_query_preserves_success_discriminator(
        self,
    ) -> None:
        query = _sentinel_health_query(30)
        self.assertIn(
            'SuccessCount=countif(HealthStatus =~ "Success")',
            query,
        )
        self.assertIn(
            'InformationalCount=countif(HealthStatus =~ "Informational")',
            query,
        )
        self.assertIn(
            'FailureCount=countif(HealthStatus =~ "Failure")',
            query,
        )
        self.assertIn(
            'UnclassifiedCount=countif(HealthStatus !in~ ("Success", "Failure", "Informational"))',
            query,
        )
        self.assertIn(
            'LastFailure=maxif(TimeGenerated, HealthStatus =~ "Failure")',
            query,
        )

    def test_privileged_role_wildcard_honors_not_actions(self) -> None:
        role_id = (
            "/providers/Microsoft.Authorization/roleDefinitions/"
            "custom-role-assignment-operator"
        )
        assignment = {
            "properties": {
                "roleDefinitionId": role_id,
                "principalId": "principal",
                "principalType": "User",
                "scope": "/subscriptions/one",
            }
        }
        self.collector.snapshot = {
            "role_definitions": {
                role_id.lower(): {
                    "properties": {
                        "roleName": "Custom role operator",
                        "permissions": [
                            {
                                "actions": [
                                    "Microsoft.Authorization/"
                                    "roleAssignments/*"
                                ],
                                "notActions": [],
                                "dataActions": [],
                                "notDataActions": [],
                            }
                        ],
                    }
                }
            }
        }
        self.assertTrue(
            self.collector._is_privileged_assignment(assignment)
        )
        self.collector.snapshot["role_definitions"][
            role_id.lower()
        ]["properties"]["permissions"][0]["notActions"] = [
            "Microsoft.Authorization/roleAssignments/write"
        ]
        self.assertFalse(
            self.collector._is_privileged_assignment(assignment)
        )

    def test_privileged_group_membership_uses_typed_counted_graph_contract(
        self,
    ) -> None:
        calls = []
        group_id = "group-one"
        role_id = (
            "/providers/Microsoft.Authorization/roleDefinitions/owner"
        )

        class Collector(LiveAzureCollector):
            def _paged(
                self,
                component,
                scope,
                url,
                *,
                not_found_is_empty=False,
                request_headers=None,
            ):
                calls.append(
                    (component, scope, url, request_headers)
                )
                if component == "Graph Privileged Group Membership":
                    return PagedResult(
                        items=[{"id": "user-one"}],
                        pages=1,
                        complete=True,
                    )
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )

            def _collect_graph_registration_report(
                self,
                graph_endpoint,
                tenant_scope,
                privileged_users,
            ):
                self.observed_privileged_users = privileged_users
                return False

        collector = Collector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=True,
        )
        collector.tenant_id = "tenant"
        class Client:
            profile = SimpleNamespace(
                graph_endpoint="https://graph.microsoft.com"
            )

            def request_json(self, method, url, tenant_id):
                principal_id = url.split("?", 1)[0].rsplit("/", 1)[-1]
                return {
                    "id": principal_id,
                    "displayName": f"Resolved {principal_id}",
                }

        collector.client = Client()
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        collector.snapshot["role_definitions"] = {
            role_id.lower(): {
                "properties": {
                    "roleName": "Owner",
                    "permissions": [
                        {
                            "actions": ["*"],
                            "notActions": [],
                            "dataActions": [],
                            "notDataActions": [],
                        }
                    ],
                }
            }
        }
        collector.snapshot["role_assignments"] = [
            {
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": group_id,
                    "principalType": "Group",
                    "scope": "/subscriptions/one",
                }
            }
        ]
        collector._collect_graph()
        membership_call = next(
            item
            for item in calls
            if item[0] == "Graph Privileged Group Membership"
        )
        self.assertIn(
            "transitiveMembers/microsoft.graph.user",
            membership_call[2],
        )
        self.assertIn("%24count=true", membership_call[2])
        self.assertEqual(
            {"ConsistencyLevel": "eventual"},
            membership_call[3],
        )
        self.assertEqual(
            ["user-one"],
            collector.observed_privileged_users,
        )

    def test_graph_principal_resolution_is_typed_deduplicated_and_optional(
        self,
    ) -> None:
        calls = []
        lock = threading.Lock()

        class Client:
            profile = SimpleNamespace(
                graph_endpoint="https://graph.microsoft.com"
            )

            def request_json(self, method, url, tenant_id):
                path = urlsplit(url).path
                collection, principal_id = path.rsplit("/", 2)[-2:]
                principal_id = unquote(principal_id)
                with lock:
                    calls.append((collection, principal_id, url))
                if principal_id == "foreign-one":
                    raise AzureRequestError(
                        "private Graph response",
                        status=404,
                        code="Request_ResourceNotFound",
                    )
                if principal_id == "token-one":
                    raise AzureCliError("private token failure")
                payload = {
                    "id": (
                        "different-object"
                        if principal_id == "mismatch-one"
                        else principal_id
                    )
                }
                if principal_id != "user-id-only":
                    payload["displayName"] = (
                        f"Resolved {principal_id}"
                    )
                if collection == "servicePrincipals":
                    payload["servicePrincipalType"] = (
                        "ManagedIdentity"
                    )
                return payload

        progress_stream = io.StringIO()
        collector = LiveAzureCollector(
            progress=ProgressReporter(
                stream=progress_stream,
            ),
            include_graph=True,
            workers=4,
        )
        collector.tenant_id = "tenant"
        collector.client = Client()
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        collector._collect_graph_principal_objects(
            "https://graph.microsoft.com",
            [
                {
                    "principal_id": "SP-ONE",
                    "principal_type": "ServicePrincipal",
                },
                {
                    "principal_id": "sp-one",
                    "principal_type": "ManagedIdentity",
                },
                {
                    "principal_id": "user-id-only",
                    "principal_type": "User",
                },
                {
                    "principal_id": "group-one",
                    "principal_type": "Group",
                },
                {
                    "principal_id": "foreign-one",
                    "principal_type": "ForeignGroup",
                },
                {
                    "principal_id": "device-one",
                    "principal_type": "Device",
                },
                {
                    "principal_id": "mismatch-one",
                    "principal_type": "User",
                },
                {
                    "principal_id": "token-one",
                    "principal_type": "User",
                },
                {
                    "principal_id": "unknown-one",
                    "principal_type": "Unknown",
                },
            ],
        )

        self.assertEqual(
            {
                ("servicePrincipals", "sp-one"),
                ("users", "user-id-only"),
                ("groups", "group-one"),
                ("groups", "foreign-one"),
                ("devices", "device-one"),
                ("users", "mismatch-one"),
                ("users", "token-one"),
            },
            {(collection, principal_id) for collection, principal_id, _ in calls},
        )
        for collection, _, url in calls:
            self.assertEqual(collection == "servicePrincipals", "appId" in url)
            self.assertEqual(collection == "servicePrincipals", "appOwnerOrganizationId" in url)
            self.assertNotIn("credentials", url.lower())
        graph = collector.snapshot["graph"]
        self.assertEqual(
            "ManagedIdentity",
            graph["objects"]["sp-one"][
                "servicePrincipalType"
            ],
        )
        self.assertEqual(
            "ID_ONLY",
            graph["object_lookups"]["user-id-only"][
                "state"
            ],
        )
        self.assertEqual(
            "NOT_FOUND",
            graph["object_lookups"]["foreign-one"][
                "state"
            ],
        )
        self.assertEqual(
            "TYPE_UNAVAILABLE",
            graph["object_lookups"]["unknown-one"][
                "state"
            ],
        )
        self.assertEqual(
            "INVALID_RESPONSE",
            graph["object_lookups"]["mismatch-one"][
                "state"
            ],
        )
        self.assertNotIn("mismatch-one", graph["objects"])
        self.assertEqual(
            "UNAVAILABLE",
            graph["object_lookups"]["token-one"]["state"],
        )
        self.assertIn("sp-one", graph["objects"])
        self.assertNotIn(
            "private token failure",
            json.dumps(collector.snapshot),
        )
        self.assertEqual([], collector.snapshot["coverage_gaps"])
        progress = progress_stream.getvalue().lower()
        for principal_id in (
            "sp-one",
            "user-id-only",
            "group-one",
            "foreign-one",
            "device-one",
            "mismatch-one",
            "token-one",
        ):
            self.assertNotIn(principal_id, progress)

    def test_owner_relationships_use_exact_tenant_and_keep_partial_rows(self):
        tenant, app, first, second, group, owner, foreign, external = [
            f"{i:08d}-0000-0000-0000-000000000001" for i in range(8)
        ]
        endpoint = "https://graph.microsoft.com"
        calls = []
        owner_requests = {}

        class Client:
            def get_paginated(self, url, tenant_id, *, headers):
                calls.append((url, tenant_id))
                parsed = urlsplit(url)
                owner_requests[parsed.path] = (parse_qs(parsed.query), headers)
                if group in url:
                    raise AzureRequestError("sensitive error", status=403)
                if foreign in url:
                    return PagedResult([], 1, True)
                return PagedResult([{
                    "@odata.type": "#microsoft.graph.user", "id": owner, "mail": "not retained",
                }], 2, app not in url, error_status=403 if app in url else None)

            def request_json(self, method, url, tenant_id):
                calls.append((url, tenant_id))
                return {"id": owner, "displayName": "Test operator", "mail": "not retained"}

        collector = LiveAzureCollector(progress=ProgressReporter(stream=io.StringIO()))
        collector.client = Client()
        collector.tenant_id = tenant
        collector.snapshot = collector._new_snapshot(
            active_tenant=tenant, cloud_name="AzureCloud", generated_at="2026-12-16T18:45:00Z",
            subscriptions=[], selectors=[], cli_candidates=[],
        )
        graph = collector.snapshot["graph"]
        for pid in (first, second, foreign):
            graph["objects"][pid] = {
                "id": pid, "principalType": "ServicePrincipal", "servicePrincipalType": "Application",
                "appId": app, "appOwnerOrganizationId": external if pid == foreign else tenant,
            }
        graph["objects"][group] = {"id": group, "principalType": "Group"}
        collector.include_graph = False
        collector._collect_graph_owners(endpoint)
        self.assertFalse(calls)
        collector.include_graph = True
        collector._collect_graph_owners(endpoint)
        collector._collect_graph_owners(endpoint)
        records = graph["owner_lookups"]
        self.assertEqual({"PARTIAL", "COMPLETE"}, {record["state"] for record in records[first].values()})
        self.assertEqual(403, records[first]["application"]["http_status"])
        self.assertEqual("Test operator", records[second]["application"]["owners"][0]["display_name"])
        self.assertEqual("DENIED", records[group]["group"]["state"])
        self.assertEqual("EMPTY", records[foreign]["service_principal"]["state"])
        self.assertEqual("OTHER_TENANT", records[foreign]["application"]["state"])
        self.assertEqual({tenant}, {tid for _, tid in calls})
        self.assertEqual(1, sum(f"applications(appId='{app}')" in url for url, _ in calls))
        self.assertEqual(1, sum(f"users/{owner}" in url for url, _ in calls))
        self.assertEqual(6, len(calls))
        projection = {"$select": ["id,displayName"]}
        advanced = ({**projection, "$count": ["true"]}, {"ConsistencyLevel": "eventual"})
        self.assertEqual(advanced, owner_requests[f"/v1.0/groups/{group}/owners"])
        for pid in (first, second, foreign):
            self.assertEqual(advanced, owner_requests[f"/v1.0/servicePrincipals/{pid}/owners"])
        self.assertEqual((projection, None), owner_requests[f"/v1.0/applications(appId='{app}')/owners"])
        self.assertNotIn("not retained", json.dumps(graph))
        self.assertNotIn("sensitive error", json.dumps(collector.snapshot))
        self.assertFalse(collector.snapshot["coverage_gaps"])

    def test_activity_keeps_only_allowlisted_authorization_evidence(self):
        projected = _activity_projection({
            "claims": "discard", "caller": "discard", "properties": "discard",
            "authorization": {"scope": "/subscriptions/test", "evidence": {
                "principalId": "principal", "roleAssignmentId": "assignment", "claims": "discard",
            }, "extra": "discard"},
        })
        self.assertNotIn("discard", json.dumps(projected))
        self.assertEqual("assignment", projected["authorization"]["evidence"]["roleAssignmentId"])

    def test_graph_resolves_non_privileged_service_principal_before_user_flows(
        self,
    ) -> None:
        service_principal_id = (
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        )

        class Client:
            profile = SimpleNamespace(
                graph_endpoint="https://graph.microsoft.com"
            )

            def request_json(self, method, url, tenant_id):
                return {
                    "id": service_principal_id,
                    "displayName": "Synthetic workload",
                    "servicePrincipalType": "Application",
                }

        class Collector(LiveAzureCollector):
            def _paged(self, component, scope, url, **kwargs):
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )

            def _collect_graph_registration_report(
                self,
                graph_endpoint,
                tenant_scope,
                privileged_users,
            ):
                raise AssertionError(
                    "No privileged user registration read is expected"
                )

        collector = Collector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=True,
        )
        collector.tenant_id = "tenant"
        collector.client = Client()
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        collector.snapshot["role_assignments"] = [
            {
                "id": "/subscriptions/one/assignments/workload",
                "properties": {
                    "principalId": service_principal_id.upper(),
                    "principalType": "ServicePrincipal",
                    "roleDefinitionId": "/roles/reader",
                    "scope": "/subscriptions/one",
                },
            }
        ]

        collector._collect_graph_impl()

        self.assertEqual(
            "Synthetic workload",
            collector.snapshot["graph"]["objects"][
                service_principal_id
            ]["displayName"],
        )
        self.assertEqual(
            "RESOLVED",
            collector.snapshot["graph"]["object_lookups"][
                service_principal_id
            ]["state"],
        )

    def test_graph_risk_denial_does_not_block_independent_policy_or_identity_reads(
        self,
    ) -> None:
        service_principal_id = (
            "dddddddd-dddd-dddd-dddd-dddddddddddd"
        )

        class Client:
            profile = SimpleNamespace(
                graph_endpoint="https://graph.microsoft.com"
            )

            def request_json(self, method, url, tenant_id):
                return {
                    "id": service_principal_id,
                    "displayName": "Independent workload",
                    "servicePrincipalType": "Application",
                }

        class Collector(LiveAzureCollector):
            def _paged(self, component, scope, url, **kwargs):
                if component == "Graph Risky Users":
                    self._gap(
                        component,
                        scope,
                        "Synthetic riskyUsers denial.",
                        "Authorization_RequestDenied",
                        http_status=403,
                    )
                    return None
                if component == "Graph Conditional Access":
                    return PagedResult(
                        items=[{"id": "policy-one"}],
                        pages=1,
                        complete=True,
                    )
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )

        collector = Collector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=True,
        )
        collector.tenant_id = "tenant"
        collector.client = Client()
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        collector.snapshot["role_assignments"] = [
            {
                "id": "/subscriptions/one/assignments/workload",
                "properties": {
                    "principalId": service_principal_id,
                    "principalType": "ServicePrincipal",
                    "roleDefinitionId": "/roles/reader",
                    "scope": "/subscriptions/one",
                },
            }
        ]

        collector._collect_graph_impl()

        self.assertIsNone(
            collector.snapshot["graph"]["risky_users"]
        )
        self.assertEqual(
            [{"id": "policy-one"}],
            collector.snapshot["graph"]["conditional_access"],
        )
        self.assertEqual(
            "Independent workload",
            collector.snapshot["graph"]["objects"][
                service_principal_id
            ]["displayName"],
        )

    def test_conditional_access_group_membership_is_targeted_minimal_and_partial_safe(
        self,
    ) -> None:
        calls = []

        class Client:
            profile = SimpleNamespace(
                graph_endpoint="https://graph.microsoft.com"
            )

            def get_paginated(self, url, tenant_id, **kwargs):
                calls.append((url, tenant_id, kwargs))
                items = [
                    {"id": "policy-group-one"},
                    {"id": "unrelated-group"},
                ]
                if "/users/user-three/" in url:
                    items.append({})
                retained = [
                    item
                    for item in items
                    if kwargs["item_filter"](item)
                ]
                partial = "/users/user-two/" in url
                return PagedResult(
                    items=retained,
                    pages=2 if partial else 1,
                    complete=not partial,
                    requests=[url],
                    error=(
                        "private later-page response"
                        if partial
                        else None
                    ),
                    error_code=(
                        "Authorization_RequestDenied"
                        if partial
                        else None
                    ),
                    error_status=403 if partial else None,
                )

        progress_stream = io.StringIO()
        collector = LiveAzureCollector(
            progress=ProgressReporter(
                stream=progress_stream,
            ),
            include_graph=True,
            workers=2,
        )
        collector.tenant_id = "tenant"
        collector.client = Client()
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        collector._collect_graph_conditional_access_memberships(
            "https://graph.microsoft.com",
            ["user-one", "user-two"],
            ["policy-group-one", "policy-group-two"],
        )
        collector._collect_graph_conditional_access_memberships(
            "https://graph.microsoft.com",
            ["user-three"],
            ["policy-group-one", "policy-group-two"],
        )

        memberships = collector.snapshot["graph"][
            "conditional_access_group_memberships"
        ]
        self.assertEqual(
            ["policy-group-one"],
            memberships["user-one"],
        )
        self.assertEqual(
            ["policy-group-one"],
            memberships["user-two"],
        )
        self.assertEqual(
            ["policy-group-one"],
            memberships["user-three"],
        )
        self.assertTrue(
            all(
                "transitiveMemberOf/microsoft.graph.group"
                in url
                and "%24count=true" in url
                and "%24select=id" in url
                for url, _, _ in calls
            )
        )
        self.assertTrue(
            all(
                kwargs["headers"]
                == {"ConsistencyLevel": "eventual"}
                and kwargs["strict_next_link"]
                for _, _, kwargs in calls
            )
        )
        self.assertNotIn(
            "unrelated-group",
            json.dumps(memberships),
        )
        gaps = [
            item
            for item in collector.snapshot["coverage_gaps"]
            if item["component"]
            == "Graph Conditional Access Group Membership"
        ]
        self.assertEqual(2, len(gaps))
        self.assertEqual(
            {
                ("user-two", "Authorization_RequestDenied"),
                ("user-three", "MALFORMED_GRAPH_OBJECT"),
            },
            {
                (item["scope"], item["error_code"])
                for item in gaps
            },
        )
        self.assertNotIn(
            "private later-page response",
            json.dumps(collector.snapshot),
        )
        progress = progress_stream.getvalue()
        self.assertNotIn("user-one", progress)
        self.assertNotIn("user-two", progress)
        self.assertNotIn("user-three", progress)

    def test_pim_root_paths_and_provider_errors_stay_distinct_from_management_group(self):
        collector = self._name_collector(graph=False)
        collector.explicit_subscription_scope = False
        group = f"/providers/Microsoft.Management/managementGroups/{collector.tenant_id}"
        collector.snapshot.update(
            role_assignments=[{"properties": {"scope": "/"}}],
            role_definitions={}, management_groups=[{"id": group}], pim={},
        )
        collector._is_privileged_assignment = Mock(return_value=True)

        def schedules(url, tenant):
            path = urlsplit(url).path
            if path.startswith(group + "/"):
                return PagedResult(items=[], pages=1, complete=True)
            code = "InvalidResource" if path.endswith("roleManagementPolicyAssignments") else "InsufficientPermissions"
            raise AzureRequestError("Request refused", status=400, code=code)

        collector.client.get_paginated.side_effect = schedules
        collector._collect_pim()
        self.assertCountEqual(
            [(scope, scope.rstrip("/") + "/providers/Microsoft.Authorization/" + operation)
             for scope in ("/", group) for operation in (
                 "roleEligibilityScheduleInstances", "roleAssignmentScheduleInstances", "roleManagementPolicyAssignments")],
            [(s["scope"], urlsplit(s["url"]).path) for s in collector.snapshot["sources"]],
        )
        self.assertCountEqual(
            [(g["scope"], g["http_status"], g["error_code"]) for g in collector.snapshot["coverage_gaps"]],
            [("/", 400, "InsufficientPermissions")] * 2 + [("/", 400, "InvalidResource")],
        )

    def test_pim_collects_eligible_only_scopes_and_deduplicates(self) -> None:
        subscription_id = "11111111-1111-1111-1111-111111111111"
        subscription_scope = f"/subscriptions/{subscription_id}"
        resource_group_scope = (
            f"{subscription_scope}/resourceGroups/rg"
        )
        role_id = (
            "/providers/Microsoft.Authorization/roleDefinitions/"
            "eligible-role"
        )
        eligibility = {
            "id": f"{subscription_scope}/eligibility/one",
            "properties": {
                "principalId": "eligible-user",
                "roleDefinitionId": role_id,
                "scope": subscription_scope,
            },
        }
        calls = []

        class Collector(LiveAzureCollector):
            def _paged(
                self,
                component,
                scope,
                url,
                **kwargs,
            ):
                calls.append((component, scope))
                if "roleEligibilityScheduleInstances" in component:
                    return PagedResult(
                        items=[eligibility],
                        pages=1,
                        complete=True,
                    )
                if "roleManagementPolicyAssignments" in component:
                    return PagedResult(
                        items=[
                            {
                                "id": f"{scope}/policy/one",
                                "properties": {
                                    "scope": scope,
                                    "roleDefinitionId": role_id,
                                    "effectiveRules": [
                                        {
                                            "id": (
                                                "Enablement_EndUser_"
                                                "Assignment"
                                            ),
                                            "ruleType": "RoleManagementPolicyEnablementRule",
                                            "enabledRules": [
                                                "MultiFactorAuthentication",
                                                "Justification",
                                            ],
                                            "unsafeBody": "discard",
                                        },
                                        {
                                            "id": (
                                                "Notification_Admin_"
                                                "EndUser_Assignment"
                                            ),
                                            "ruleType": "RoleManagementPolicyNotificationRule",
                                            "enabledRules": [
                                                "MultiFactorAuthentication"
                                            ],
                                        }
                                    ],
                                },
                            }
                        ],
                        pages=1,
                        complete=True,
                    )
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )

            def _get(self, component, scope, url, **_kwargs):
                return {
                    "id": role_id,
                    "properties": {
                        "roleName": "Eligible role",
                        "permissions": [
                            {
                                "actions": [
                                    "Microsoft.Authorization/"
                                    "roleAssignments/*"
                                ],
                                "notActions": [],
                                "dataActions": [],
                                "notDataActions": [],
                            }
                        ],
                    },
                }

        collector = Collector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        collector.tenant_id = "tenant"
        collector.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com"
            )
        )
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[
                {
                    "subscriptionId": subscription_id,
                    "displayName": "Synthetic",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ],
            selectors=[subscription_id],
            cli_candidates=[],
        )
        collector.snapshot["resource_groups"] = [
            {"id": resource_group_scope}
        ]
        collector.explicit_subscription_scope = True
        collector._collect_pim()
        self.assertIn(
            ("PIM roleEligibilityScheduleInstances", subscription_scope),
            calls,
        )
        self.assertIn(
            ("PIM roleEligibilityScheduleInstances", resource_group_scope),
            calls,
        )
        self.assertEqual(
            1,
            len(collector.snapshot["pim"]["eligibility_instances"]),
        )
        self.assertIn(
            role_id.lower(),
            collector.snapshot["role_definitions"],
        )
        policy = collector.snapshot["pim"]["policy_assignments"][0]
        self.assertEqual(
            1,
            len(policy["properties"]["effectiveRules"]),
        )
        rule = policy["properties"]["effectiveRules"][0]
        self.assertNotIn("unsafeBody", rule)
        self.assertEqual(
            ["MultiFactorAuthentication", "Justification"],
            rule["enabledRules"],
        )

    def test_pim_idless_missing_scope_preserves_legacy_dedup_key(
        self,
    ) -> None:
        subscription_id = "11111111-1111-1111-1111-111111111111"
        role_id = (
            "/providers/Microsoft.Authorization/roleDefinitions/"
            "eligible-role"
        )

        class Collector(LiveAzureCollector):
            def _paged(self, component, scope, url, **kwargs):
                if "roleEligibilityScheduleInstances" in component:
                    return PagedResult(
                        items=[
                            {
                                "properties": {
                                    "principalId": "eligible-user",
                                    "roleDefinitionId": role_id,
                                }
                            }
                        ],
                        pages=1,
                        complete=True,
                    )
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )

            def _get(self, component, scope, url, **_kwargs):
                return {
                    "id": role_id,
                    "properties": {
                        "roleName": "Eligible role",
                        "permissions": [],
                    },
                }

        collector = Collector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        collector.tenant_id = "tenant"
        collector.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com"
            )
        )
        collector.explicit_subscription_scope = True
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[
                {
                    "subscriptionId": subscription_id,
                    "displayName": "Synthetic",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ],
            selectors=[subscription_id],
            cli_candidates=[],
        )
        collector.snapshot["resource_groups"] = [
            {
                "id": (
                    f"/subscriptions/{subscription_id}/"
                    "resourceGroups/rg"
                )
            }
        ]
        collector._collect_pim()
        self.assertEqual(
            1,
            len(collector.snapshot["pim"]["eligibility_instances"]),
        )
    def test_pim_policy_sanitizer_does_not_infer_scope_or_keep_notifications(
        self,
    ) -> None:
        sanitized = _sanitize_pim_policy_assignment(
            {
                "id": "policy",
                "properties": {
                    "roleDefinitionId": "role",
                    "effectiveRules": [
                        {
                            "id": "Enablement_EndUser_Assignment",
                            "ruleType": "RoleManagementPolicyEnablementRule",
                            "enabledRules": [
                                "MultiFactorAuthentication"
                            ],
                        },
                        {
                            "id": (
                                "Notification_Admin_"
                                "EndUser_Assignment"
                            ),
                            "ruleType": "RoleManagementPolicyNotificationRule",
                            "enabledRules": [
                                "MultiFactorAuthentication"
                            ],
                        },
                    ],
                },
            }
        )
        self.assertIsNone(sanitized["properties"]["scope"])
        self.assertEqual(
            ["Enablement_EndUser_Assignment"],
            [
                item["id"]
                for item in sanitized["properties"]["effectiveRules"]
            ],
        )

    def test_policy_exemption_reads_use_supported_scope_filter(self) -> None:
        calls = []
        definition_reads = []

        class Collector(LiveAzureCollector):
            def _paged(self, component, scope, url, **kwargs):
                calls.append((component, scope, url))
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )

            def _get(self, component, scope, url, **kwargs):
                definition_reads.append((component, scope, kwargs))
                return {}

            def _resource_graph(self, component, subscriptions, query):
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )

        collector = Collector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        collector.tenant_id = "tenant"
        collector.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com"
            )
        )
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[
                {
                    "subscriptionId": (
                        "11111111-1111-1111-1111-111111111111"
                    ),
                    "displayName": "Synthetic",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ],
            selectors=[],
            cli_candidates=[],
        )
        collector.snapshot["management_groups"] = [
            {
                "id": (
                    "/providers/Microsoft.Management/"
                    "managementGroups/mg"
                )
            }
        ]
        collector.snapshot["resources"] = [
            {
                "id": (
                    "/subscriptions/"
                    "11111111-1111-1111-1111-111111111111/"
                    "resourceGroups/rg/providers/"
                    "Microsoft.CognitiveServices/accounts/ai"
                ),
                "type": (
                    "Microsoft.CognitiveServices/accounts"
                ),
            }
        ]
        collector._collect_policy()
        exemption_calls = [
            (scope, url)
            for component, scope, url in calls
            if component == "Azure Policy Exemptions"
        ]
        self.assertEqual(3, len(exemption_calls))
        subscription_url = next(
            url
            for scope, url in exemption_calls
            if scope.lower()
            == (
                "/subscriptions/"
                "11111111-1111-1111-1111-111111111111"
            )
        )
        self.assertNotIn("%24filter=", subscription_url)
        self.assertTrue(
            all(
                "%24filter=atScope%28%29" in url
                for scope, url in exemption_calls
                if scope.lower()
                != (
                    "/subscriptions/"
                    "11111111-1111-1111-1111-111111111111"
                )
            )
        )
        assignment_calls = [
            (scope.lower(), url)
            for component, scope, url in calls
            if component == "Azure Policy Assignments"
        ]
        self.assertEqual(3, len(assignment_calls))
        for scope, url in assignment_calls:
            if scope == (
                "/subscriptions/11111111-1111-1111-1111-111111111111"
            ):
                # Unfiltered, so assignments on resource groups and
                # resources below the subscription are listed too.
                self.assertNotIn("%24filter=", url)
            else:
                self.assertIn("%24filter=atScope%28%29", url)
            self.assertIn("EffectiveDefinitionVersion", url)
        self.assertTrue(definition_reads)
        self.assertTrue(
            all(
                component == "Azure Policy Definitions"
                and kwargs.get("not_found_is_empty") is True
                for component, scope, kwargs in definition_reads
            )
        )
        self.assertIn(
            "/providers/microsoft.authorization/policydefinitions/"
            "037eea7a-bd0a-46c5-9a66-03aea78705d3",
            {scope for component, scope, kwargs in definition_reads},
        )

    def test_enablement_states_are_read_apart_and_only_for_assigned_plan_or_sentinel_policies(
        self,
    ) -> None:
        subscription = "/subscriptions/11111111-1111-1111-1111-111111111111"
        ai_plan = "/providers/Microsoft.Authorization/policyDefinitions/c2c0c6d8-007b-4a48-8d9b-3539bddd8e87"
        initiative = "/providers/Microsoft.Authorization/policySetDefinitions/synthetic-security"
        custom = f"{subscription}/providers/Microsoft.Authorization/policyDefinitions/select-plan"

        def run(definition_id, selected=None):
            graphs = []

            class Collector(LiveAzureCollector):
                def _paged(self, component, scope, url, **kwargs):
                    items = []
                    if component == "Azure Policy Assignments" and scope.lower() == subscription:
                        items = [{
                            "id": f"{subscription}/providers/Microsoft.Authorization/policyAssignments/a1",
                            "properties": {"scope": subscription, "policyDefinitionId": definition_id, "enforcementMode": "Default",
                                           "parameters": {"selected": {"value": selected}} if selected else {}},
                        }]
                    return PagedResult(items=items, pages=1, complete=True)

                def _get(self, component, scope, url, **kwargs):
                    if scope.lower() == initiative.lower():
                        member = {"policyDefinitionId": custom, "policyDefinitionReferenceId": "one",
                                  "parameters": {"plan": {"value": "[parameters('selected')]"}}} if selected else {"policyDefinitionId": ai_plan}
                        return {"id": initiative, "type": "Microsoft.Authorization/policySetDefinitions", "properties": {"policyDefinitions": [member]}}
                    if scope.lower() == custom.lower():
                        return {"id": custom, "type": "Microsoft.Authorization/policyDefinitions", "properties": {
                            "mode": "All", "parameters": {"plan": {"type": "String", "defaultValue": "AI"}},
                            "policyRule": {"if": {"field": "type", "equals": "Microsoft.Resources/subscriptions"},
                                           "then": {"effect": "AuditIfNotExists", "details": {
                                               "type": "Microsoft.Security/pricings", "name": "[parameters('plan')]",
                                               "existenceScope": "subscription", "existenceCondition": {
                                                   "field": "Microsoft.Security/pricings/pricingTier", "equals": "Standard",
                                               },
                                           }}},
                        }}
                    return None

                def _resource_graph(self, component, subscriptions, query):
                    graphs.append((component, query))
                    return PagedResult(items=[{"resourceId": subscription}] if "Enablement" in component else [], pages=1, complete=True)

            collector = Collector(progress=ProgressReporter(stream=io.StringIO()), include_graph=False)
            collector.tenant_id = "tenant"
            collector.client = SimpleNamespace(profile=SimpleNamespace(resource_manager="https://management.azure.com"))
            collector.snapshot = collector._new_snapshot(
                active_tenant="tenant",
                cloud_name="AzureCloud",
                generated_at="2026-12-17T00:00:00Z",
                subscriptions=[{"subscriptionId": subscription.rsplit("/", 1)[-1], "displayName": "Synthetic", "state": "Enabled", "tenantId": "tenant"}],
                selectors=[],
                cli_candidates=[],
            )
            collector._collect_policy()
            return collector.snapshot["policy"], graphs

        policy, graphs = run("/providers/Microsoft.Authorization/policyDefinitions/unrelated")
        self.assertEqual(["Azure Policy States"], [component for component, _ in graphs])
        self.assertNotIn("enablement_states", policy)
        for assigned in (ai_plan, initiative):
            policy, graphs = run(assigned)
            self.assertEqual(["Azure Policy States", "Azure Policy Enablement States"], [component for component, _ in graphs])
            query = graphs[1][1]
            self.assertIn(f"'{ai_plan.lower()}'", query)
            self.assertNotIn("{definition_ids}", query)
            self.assertEqual([{"resourceId": subscription}], policy["enablement_states"])
            # The AI-only read keeps its own records.
            self.assertEqual([], policy.get("states", []))
        self.assertIn(f"'{custom.lower()}'", run(initiative, "CloudPosture")[1][1][1])
        self.assertEqual([component for component, _ in run(initiative, "StorageAccounts")[1]], ["Azure Policy States"])

    def test_policy_enrollments_are_read_only_for_enroll_mode_assignments(
        self,
    ) -> None:
        subscription = "/subscriptions/11111111-1111-1111-1111-111111111111"

        def run(modes):
            calls = []
            gets = []
            assignments = [
                {
                    "id": f"{subscription}/providers/Microsoft.Authorization/policyAssignments/a{index}",
                    "properties": {
                        "scope": subscription,
                        "policyDefinitionId": "/providers/Microsoft.Authorization/policyDefinitions/x",
                        "enforcementMode": mode,
                    },
                }
                for index, mode in enumerate(modes)
            ]
            enrollment = {
                "id": f"{subscription}/resourceGroups/rg/providers/Microsoft.Authorization/policyEnrollments/e1",
                "properties": {
                    "policyAssignmentId": assignments[-1]["id"],
                    "policyAssignmentInstanceId": "instance-1",
                },
            }

            class Collector(LiveAzureCollector):
                def _paged(self, component, scope, url, **kwargs):
                    calls.append((component, scope, url))
                    items = []
                    if component == "Azure Policy Assignments" and scope.lower() == subscription:
                        items = assignments
                    elif component == "Azure Policy Enrollments":
                        items = [enrollment]
                    return PagedResult(items=items, pages=1, complete=True)

                def _get(self, component, scope, url, **kwargs):
                    gets.append((component, scope, url))
                    if component == "Azure Policy Assignment Instances":
                        return {"properties": {"instanceId": "instance-1"}}
                    return None

                def _resource_graph(self, component, subscriptions, query):
                    return PagedResult(items=[], pages=1, complete=True)

            collector = Collector(
                progress=ProgressReporter(stream=io.StringIO()),
                include_graph=False,
            )
            collector.tenant_id = "tenant"
            collector.client = SimpleNamespace(
                profile=SimpleNamespace(resource_manager="https://management.azure.com")
            )
            collector.snapshot = collector._new_snapshot(
                active_tenant="tenant",
                cloud_name="AzureCloud",
                generated_at="2026-12-17T00:00:00Z",
                subscriptions=[
                    {
                        "subscriptionId": "11111111-1111-1111-1111-111111111111",
                        "displayName": "Synthetic",
                        "state": "Enabled",
                        "tenantId": "tenant",
                    }
                ],
                selectors=[],
                cli_candidates=[],
            )
            collector._collect_policy()
            return collector.snapshot["policy"], calls, gets

        policy, calls, gets = run(["Default", "DoNotEnforce"])
        self.assertFalse([call for call in calls if call[0] == "Azure Policy Enrollments"])
        self.assertFalse([call for call in gets if call[0] == "Azure Policy Assignment Instances"])
        self.assertEqual([], policy["enrollments"])

        policy, calls, gets = run(["Default", "Enroll"])
        enrollment_calls = [call for call in calls if call[0] == "Azure Policy Enrollments"]
        self.assertEqual(1, len(enrollment_calls))
        self.assertEqual(subscription, enrollment_calls[0][1])
        self.assertIn("api-version=2026-01-01-preview", enrollment_calls[0][2])
        self.assertNotIn("%24filter=", enrollment_calls[0][2])
        instance_calls = [call for call in gets if call[0] == "Azure Policy Assignment Instances"]
        self.assertEqual(1, len(instance_calls))
        self.assertTrue(instance_calls[0][1].endswith("/a1"))
        self.assertIn("api-version=2026-07-01", instance_calls[0][2])
        self.assertEqual([subscription], policy["enrollments"][0]["observedAtScopes"])
        self.assertEqual(
            {f"{subscription}/providers/microsoft.authorization/policyassignments/a1": "instance-1"},
            policy["assignment_instances"],
        )

    def test_exact_ai_network_configuration_fills_projected_fields(
        self,
    ) -> None:
        resource_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/ai"
        )
        calls = []

        class Collector(LiveAzureCollector):
            def _get(self, component, scope, url, **_kwargs):
                calls.append((component, scope, url))
                return {
                    "id": resource_id,
                    "properties": {
                        "publicNetworkAccess": "Enabled",
                        "networkAcls": {"defaultAction": "Deny"},
                        "disableLocalAuth": True,
                    },
                }

        collector = Collector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        collector.tenant_id = "tenant"
        collector.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com"
            )
        )
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        collector.snapshot["resources"] = [
            {
                "id": resource_id,
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "AIServices",
                "properties": {
                    "publicNetworkAccess": "Enabled"
                },
            }
        ]
        collector._collect_ai_network_configuration()
        resource = collector.snapshot["resources"][0]
        self.assertEqual(
            {"defaultAction": "Deny"},
            resource["properties"]["networkAcls"],
        )
        self.assertTrue(resource["properties"]["disableLocalAuth"])
        self.assertEqual(
            "COMPLETE",
            resource["networkConfigurationEvidence"]["state"],
        )
        self.assertEqual(1, len(calls))

        resource["properties"].pop("networkAcls")
        resource["properties"]["disableLocalAuth"] = False
        collector._collect_ai_network_configuration()
        self.assertEqual(
            "COMPLETE",
            resource["networkConfigurationEvidence"]["state"],
        )
        self.assertEqual(
            "CONFLICTING",
            resource["networkConfigurationEvidence"][
                "authentication_evidence_state"
            ],
        )
        self.assertTrue(
            resource["properties"]["disableLocalAuth"]
        )

        resource["properties"]["networkAcls"] = {
            "defaultAction": "Allow"
        }
        resource["properties"].pop("disableLocalAuth")
        collector._collect_ai_network_configuration()
        self.assertEqual(
            "CONFLICTING",
            resource["networkConfigurationEvidence"]["state"],
        )

    def test_ai_service_endpoint_reads_keep_only_documented_endpoint_values(self) -> None:
        base = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/"
        complete = base + "Microsoft.CognitiveServices/accounts/complete-firewall"
        incomplete = base + "Microsoft.CognitiveServices/accounts/needs-network"
        search = base + "Microsoft.Search/searchServices/denied-search"
        supplied = base + "Microsoft.CognitiveServices/accounts/already-supplied"
        calls = []

        class Collector(LiveAzureCollector):
            def _get(self, component, scope, url, **_kwargs):
                calls.append((component, scope))
                if scope == search:
                    return None
                return {
                    "id": scope,
                    "properties": {
                        "publicNetworkAccess": "Enabled",
                        "networkAcls": {"defaultAction": "Deny"},
                        "disableLocalAuth": True,
                        "endpoint": f"https://{scope.rsplit('/', 1)[-1]}.openai.azure.com/",
                        "apiProperties": {"secret": "never-kept"},
                    },
                }

        collector = Collector(progress=ProgressReporter(stream=io.StringIO()), include_graph=False)
        collector.tenant_id = "tenant"
        collector.client = SimpleNamespace(profile=SimpleNamespace(resource_manager="https://management.azure.com"))
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant", cloud_name="AzureCloud", generated_at="2026-12-17T00:00:00Z",
            subscriptions=[], selectors=[], cli_candidates=[],
        )
        firewall = {"publicNetworkAccess": "Enabled", "networkAcls": {"defaultAction": "Deny"}, "disableLocalAuth": True}
        collector.snapshot["resources"] = [
            {"id": complete, "type": "Microsoft.CognitiveServices/accounts", "properties": dict(firewall)},
            {"id": incomplete, "type": "Microsoft.CognitiveServices/accounts", "properties": {"publicNetworkAccess": "Enabled"}},
            {"id": search, "type": "Microsoft.Search/searchServices",
             "properties": {"publicNetworkAccess": "Disabled", "disableLocalAuth": True}},
            {"id": supplied, "type": "Microsoft.CognitiveServices/accounts",
             "properties": {**firewall, "endpoint": "https://already-supplied.openai.azure.com/"}},
        ]
        collector._collect_ai_network_configuration()
        collector._collect_ai_service_endpoints()
        rows = {row["id"]: row for row in collector.snapshot["resources"]}
        # The network read supplies its endpoint in the same call; complete firewall rows get one scoped read.
        self.assertEqual(
            [("AI Resource Network Configuration", incomplete), ("AI Resource Service Endpoint", complete),
             ("AI Resource Service Endpoint", search)],
            sorted(calls, key=lambda call: (call[0], call[1] != complete)),
        )
        self.assertEqual("https://needs-network.openai.azure.com/", rows[incomplete]["properties"]["endpoint"])
        self.assertEqual("Exact-scope ARM configuration read", rows[incomplete]["serviceEndpointEvidence"]["source"])
        self.assertEqual("https://complete-firewall.openai.azure.com/", rows[complete]["properties"]["endpoint"])
        self.assertEqual({"state": "COMPLETE", "source": "Exact-scope ARM resource read"},
                         rows[complete]["serviceEndpointEvidence"])
        self.assertNotIn("networkConfigurationEvidence", rows[complete])
        self.assertNotIn("apiProperties", rows[complete]["properties"])
        self.assertEqual("UNAVAILABLE", rows[search]["serviceEndpointEvidence"]["state"])
        self.assertNotIn("serviceEndpointEvidence", rows[supplied])

    def test_exact_ml_network_configuration_preserves_selected_ip_rules(
        self,
    ) -> None:
        resource_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/"
            "Microsoft.MachineLearningServices/workspaces/ml"
        )
        calls = []

        class Collector(LiveAzureCollector):
            def _get(self, component, scope, url, **_kwargs):
                calls.append((component, scope, url))
                return {
                    "id": resource_id,
                    "properties": {
                        "publicNetworkAccess": "Enabled",
                        "networkAcls": {
                            "defaultAction": "Deny",
                            "ipRules": [
                                {"value": "203.0.113.0/24"}
                            ],
                        },
                    },
                }

        collector = Collector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        collector.tenant_id = "tenant"
        collector.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com"
            )
        )
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        collector.snapshot["resources"] = [
            {
                "id": resource_id,
                "type": (
                    "Microsoft.MachineLearningServices/workspaces"
                ),
                "properties": {
                    "publicNetworkAccess": "Enabled"
                },
            }
        ]
        collector._collect_ai_network_configuration()
        resource = collector.snapshot["resources"][0]
        self.assertEqual(
            "Deny",
            resource["properties"]["networkAcls"][
                "defaultAction"
            ],
        )
        self.assertEqual(1, len(calls))
        self.assertIn(
            "api-version=2025-07-01-preview",
            calls[0][2],
        )

    def test_exact_configuration_rejects_mismatched_resource_id(
        self,
    ) -> None:
        resource_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/ai"
        )

        class Collector(LiveAzureCollector):
            def _get(self, component, scope, url, **_kwargs):
                return {
                    "id": resource_id + "-other",
                    "properties": {
                        "publicNetworkAccess": "Disabled",
                        "disableLocalAuth": True,
                    },
                }

        collector = Collector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        collector.tenant_id = "tenant"
        collector.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com"
            )
        )
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        collector.snapshot["resources"] = [
            {
                "id": resource_id,
                "type": (
                    "Microsoft.CognitiveServices/accounts"
                ),
                "properties": {},
            }
        ]
        collector._collect_ai_network_configuration()
        self.assertEqual(
            "MALFORMED",
            collector.snapshot["resources"][0][
                "networkConfigurationEvidence"
            ]["state"],
        )
        self.assertEqual(
            "MISMATCHED_RESOURCE_ID",
            collector.snapshot["coverage_gaps"][0][
                "error_code"
            ],
        )

    def test_exact_linked_vault_configuration_fills_projected_fields(
        self,
    ) -> None:
        vault_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/Microsoft.KeyVault/vaults/vault"
        )
        unrelated_vault_id = vault_id + "-unrelated"
        calls = []

        class Collector(LiveAzureCollector):
            def _get(self, component, scope, url, **_kwargs):
                calls.append((component, scope, url))
                return {
                    "id": vault_id,
                    "properties": {
                        "enableRbacAuthorization": True,
                        "enablePurgeProtection": True,
                        "enableSoftDelete": True,
                        "publicNetworkAccess": "Disabled",
                        "networkAcls": {"defaultAction": "Deny"},
                        "accessPolicies": [],
                    },
                }

        collector = Collector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        collector.tenant_id = "tenant"
        collector.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com"
            )
        )
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        collector.snapshot["resources"] = [
            {
                "id": (
                    "/subscriptions/11111111-1111-1111-1111-111111111111/"
                    "resourceGroups/rg/providers/"
                    "Microsoft.MachineLearningServices/workspaces/ml"
                ),
                "type": (
                    "Microsoft.MachineLearningServices/workspaces"
                ),
                "properties": {"keyVault": vault_id},
            }
        ]
        collector.snapshot["dependencies"] = [
            {
                "id": vault_id,
                "type": "Microsoft.KeyVault/vaults",
                "properties": {},
            },
            {
                "id": unrelated_vault_id,
                "type": "Microsoft.KeyVault/vaults",
                "properties": {},
            },
        ]
        collector._collect_linked_vault_configuration()
        vault = collector.snapshot["dependencies"][0]
        self.assertTrue(
            vault["properties"]["enableRbacAuthorization"]
        )
        self.assertEqual(
            "Disabled",
            vault["properties"]["publicNetworkAccess"],
        )
        self.assertEqual(
            "COMPLETE",
            vault["configurationEvidence"]["state"],
        )
        self.assertEqual(1, len(calls))
        self.assertEqual(
            {},
            collector.snapshot["dependencies"][1][
                "properties"
            ],
        )
        self.assertIn("api-version=2024-11-01", calls[0][2])

    def test_exact_linked_vault_configuration_applies_documented_defaults(
        self,
    ) -> None:
        vault_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/Microsoft.KeyVault/vaults/vault"
        )

        class Collector(LiveAzureCollector):
            def _get(self, component, scope, url, **_kwargs):
                return {
                    "id": vault_id,
                    "properties": {
                        "enablePurgeProtection": True,
                        "enableSoftDelete": True,
                    },
                }

        collector = Collector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        collector.tenant_id = "tenant"
        collector.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com"
            )
        )
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        collector.snapshot["resources"] = [
            {
                "id": (
                    "/subscriptions/11111111-1111-1111-1111-111111111111/"
                    "resourceGroups/rg/providers/"
                    "Microsoft.MachineLearningServices/workspaces/ml"
                ),
                "type": (
                    "Microsoft.MachineLearningServices/workspaces"
                ),
                "properties": {"keyVault": vault_id},
            }
        ]
        collector.snapshot["dependencies"] = [
            {
                "id": vault_id,
                "type": "Microsoft.KeyVault/vaults",
                "properties": {},
            }
        ]
        collector._collect_linked_vault_configuration()
        vault = collector.snapshot["dependencies"][0]
        self.assertFalse(
            vault["properties"]["enableRbacAuthorization"]
        )
        self.assertEqual(
            "Enabled",
            vault["properties"]["publicNetworkAccess"],
        )
        self.assertEqual(
            [
                "enableRbacAuthorization",
                "publicNetworkAccess",
            ],
            vault["configurationEvidence"][
                "documented_default_fields"
            ],
        )

    def test_workspace_resource_id_parser_rejects_non_uuid_and_url_suffixes(self):
        valid = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws"
        )
        self.assertIsNotNone(_parse_workspace_resource_id(valid))
        self.assertIsNone(
            _parse_workspace_resource_id(
                valid.replace(
                    "11111111-1111-1111-1111-111111111111",
                    "11111111-1111-1111-1111-not-a-valid-uuid",
                )
            )
        )
        self.assertIsNone(_parse_workspace_resource_id(valid + "?api-version=1"))
        self.assertIsNone(_parse_workspace_resource_id(valid + "#fragment"))
        self.assertIsNone(_parse_workspace_resource_id(valid + "?"))
        self.assertIsNone(_parse_workspace_resource_id(valid + "#"))
        self.assertIsNone(_parse_workspace_resource_id("//[invalid-authority"))
        self.assertIsNone(
            _parse_workspace_resource_id(
                "https://management.azure.com" + valid
            )
        )

    def test_foundry_project_list_merges_with_arg_without_duplicates(self):
        subscription_id = "11111111-1111-1111-1111-111111111111"
        account_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/foundry"
        )
        existing_project_id = f"{account_id}/projects/existing"
        new_project_id = f"{account_id}/projects/new"
        collector = LiveAzureCollector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
            workers=4,
        )
        collector.tenant_id = "tenant"
        collector.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com",
            )
        )
        subscription = {
            "subscriptionId": subscription_id,
            "displayName": "Synthetic",
            "state": "Enabled",
            "tenantId": "tenant",
        }
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[subscription],
            selectors=[subscription_id],
            cli_candidates=[subscription],
        )
        collector.snapshot["resources"] = [
            {
                "id": account_id,
                "name": "foundry",
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "AIServices",
                "subscriptionId": subscription_id,
                "resourceGroup": "rg",
            },
            {
                "id": existing_project_id,
                "name": "existing",
                "type": "Microsoft.CognitiveServices/accounts/projects",
                "subscriptionId": subscription_id,
                "resourceGroup": "rg",
            },
        ]

        def fake_paged(component, scope, url, **kwargs):
            self.assertEqual("Foundry Projects", component)
            self.assertEqual(account_id, scope)
            return PagedResult(
                items=[
                    {
                        "id": existing_project_id,
                        "name": "existing",
                        "type": "Microsoft.CognitiveServices/accounts/projects",
                    },
                    {
                        "id": new_project_id,
                        "type": "Microsoft.CognitiveServices/accounts/projects",
                    },
                    {"id": account_id + "-other/projects/unrelated"},
                    {"id": account_id + "/projects/new/children/unrelated"},
                    {"id": account_id + "/projects/not-project", "type": "Microsoft.Search/searchServices"},
                ],
                pages=2,
                complete=True,
            )

        collector._paged = fake_paged
        collector._collect_account_projects([subscription_id])
        project_ids = [
            item["id"]
            for item in collector.snapshot["resources"]
            if str(item.get("type", "")).lower().endswith(
                "/accounts/projects"
            )
        ]
        self.assertEqual(
            {existing_project_id, new_project_id},
            set(project_ids),
        )
        new_project = next(
            item
            for item in collector.snapshot["resources"]
            if item.get("id") == new_project_id
        )
        self.assertEqual(subscription_id, new_project["subscriptionId"])
        self.assertEqual(account_id, new_project["parentAccountId"])
        self.assertEqual("new", new_project["name"])
        gap = collector.snapshot["coverage_gaps"][-1]
        self.assertEqual(("Foundry Projects", account_id, "INVALID_ACCOUNT_CHILD"),
                         (gap["component"], gap["scope"], gap["error_code"]))

    def test_skipped_model_reads_are_not_missing_evidence(self):
        account_type = "Microsoft.CognitiveServices/accounts"
        root = f"/subscriptions/sub/resourceGroups/rg/providers/{account_type}"
        documents, models, services = (f"{root}/{name}" for name in ("docs", "models", "services"))
        self.collector.client = SimpleNamespace(profile=SimpleNamespace(resource_manager="https://management.azure.com"))
        self.collector.snapshot = {
            "resources": [
                {"id": documents, "type": account_type, "kind": "FormRecognizer"},
                {"id": models, "type": account_type, "kind": "OpenAI"},
                {"id": services, "type": account_type.lower(), "kind": "aiSERVICES"},
                {"id": services + "/projects/one", "type": account_type + "/projects", "kind": "AIServices"},
            ],
            "ai_details": {"deployments": {}, "rai_policies": {}},
        }

        def read(component, scope, url):
            if component == "AI Model Deployments" and scope == services:
                return PagedResult(items=[{"id": services + "/deployments/one"}], pages=1, complete=True)
            return None

        self.collector._paged = Mock(side_effect=read)
        self.collector._collect_ai_details()
        self.assertCountEqual(
            [(component, scope) for scope in (models, services)
             for component in ("AI Model Deployments", "AI RAI Policies")],
            [call.args[:2] for call in self.collector._paged.call_args_list],
        )
        findings = evaluate_snapshot(self.collector.snapshot).to_dict()["findings"]
        self.assertCountEqual(
            [
                (models, "AI model lifecycle", "UNKNOWN"),
                (models, "Responsible AI configuration", "UNKNOWN"),
                (services, "AI model lifecycle", "REVIEW"),
                (services, "Responsible AI configuration", "UNKNOWN"),
            ],
            [(row["scope"], row["control"], row["status"]) for row in findings
             if row["control"] in {"AI model lifecycle", "Responsible AI configuration"}],
        )

    def test_invalid_deployments_do_not_create_empty_or_cross_account_evidence(self):
        collector = LiveAzureCollector(progress=ProgressReporter(stream=io.StringIO()), include_graph=False)
        collector.client = SimpleNamespace(profile=SimpleNamespace(resource_manager="https://management.azure.com"))
        collector.snapshot = {"coverage_gaps": []}
        account = "/subscriptions/a/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/owner"
        rows = [{"id": account + "-other/deployments/outside"}, {"name": "no-id"}]
        collector._paged = lambda *args: PagedResult(items=rows.copy(), pages=1, complete=True)
        result = collector._account_children("AI Model Deployments", account, "deployments", "test")
        self.assertFalse(result.complete)
        self.assertEqual([], result.items)
        self.assertEqual(account, collector.snapshot["coverage_gaps"][0]["scope"])
        rows.append({"id": account.upper() + "/deployments/current"})
        result = collector._account_children("AI Model Deployments", account, "deployments", "test")
        self.assertFalse(result.complete)
        self.assertEqual(["current"], [row["name"] for row in result.items])

    def test_foundry_connection_projection_excludes_targets_and_credentials(self):
        self.assertNotIn("properties.target", FOUNDRY_CONNECTION_QUERY)
        self.assertNotIn("properties.credentials", FOUNDRY_CONNECTION_QUERY)
        sanitized = _sanitize_foundry_app_insights_connection(
            {
                "id": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a/connections/app",
                "name": "app",
                "type": "Microsoft.CognitiveServices/accounts/connections",
                "subscriptionId": "11111111-1111-1111-1111-111111111111",
                "category": "AppInsights",
                "isSharedToAll": True,
                "appInsightsResourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.Insights/components/app",
                "apiType": "Azure",
                "target": "https://sensitive.example",
                "credentials": {"key": "secret"},
                "connectionString": "secret",
            }
        )
        serialized = json.dumps(sanitized)
        self.assertIn("ResourceId", serialized)
        self.assertNotIn("sensitive.example", serialized)
        self.assertNotIn("secret", serialized)
        self.assertNotIn("target", serialized.lower())
        self.assertNotIn("credentials", serialized.lower())
        self.assertNotIn("ApiType", serialized)
        self.assertIsNone(
            _sanitize_foundry_app_insights_connection(
                {
                    "id": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a/connections/bad",
                    "type": "Microsoft.CognitiveServices/accounts/connections",
                    "category": "AppInsights",
                    "appInsightsResourceId": "https://example.invalid/component",
                }
            )
        )
        self.assertIsNone(
            _sanitize_foundry_app_insights_connection(
                {
                    "id": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a/connections/wrong-shape",
                    "type": "Microsoft.CognitiveServices/accounts/projects/connections",
                    "subscriptionId": "11111111-1111-1111-1111-111111111111",
                    "category": "AppInsights",
                    "appInsightsResourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.Insights/components/app",
                }
            )
        )
        self.assertIsNone(
            _sanitize_foundry_app_insights_connection(
                {
                    "id": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a/connections/wrong-subscription",
                    "type": "Microsoft.CognitiveServices/accounts/connections",
                    "subscriptionId": "22222222-2222-2222-2222-222222222222",
                    "category": "AppInsights",
                    "appInsightsResourceId": "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.Insights/components/app",
                }
            )
        )

    def test_foundry_connection_collection_uses_cognitive_resources_and_scope(self):
        subscription_id = "11111111-1111-1111-1111-111111111111"
        other_subscription_id = (
            "22222222-2222-2222-2222-222222222222"
        )
        account_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/foundry"
        )
        component_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/providers/"
            "Microsoft.Insights/components/app"
        )
        workspace_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/providers/"
            "Microsoft.OperationalInsights/workspaces/logs"
        )
        calls = []

        class FakeClient:
            profile = SimpleNamespace(
                resource_manager="https://management.azure.com",
            )

            def query_resource_graph(
                self,
                tenant_id,
                subscriptions,
                query,
            ):
                calls.append((list(subscriptions), query))
                if query.startswith("CognitiveServicesResources"):
                    return PagedResult(
                        items=[
                            {
                                "id": f"{account_id}/connections/app",
                                "name": "app",
                                "type": "Microsoft.CognitiveServices/accounts/connections",
                                "subscriptionId": subscription_id,
                                "resourceGroup": "rg",
                                "category": "AppInsights",
                                "isSharedToAll": True,
                                "appInsightsResourceId": component_id,
                            },
                            {
                                "id": f"{account_id}/connections/bad",
                                "name": "bad",
                                "type": "Microsoft.CognitiveServices/accounts/connections",
                                "subscriptionId": subscription_id,
                                "resourceGroup": "rg",
                                "category": "AppInsights",
                                "isSharedToAll": True,
                                "appInsightsResourceId": "not-an-arm-id",
                                "target": "https://sensitive.example",
                                "credentials": {"key": "secret"},
                            },
                            {
                                "id": (
                                    f"{account_id}/projects/project-one/"
                                    "connections/app"
                                ),
                                "name": "project-app",
                                "type": (
                                    "Microsoft.CognitiveServices/accounts/"
                                    "projects/connections"
                                ),
                                "subscriptionId": subscription_id,
                                "resourceGroup": "rg",
                                "category": "AppInsights",
                                "isSharedToAll": False,
                                "appInsightsResourceId": component_id,
                            },
                            {
                                "id": (
                                    f"{account_id}/projects/project-one/"
                                    "connections/bad"
                                ),
                                "name": "project-bad",
                                "type": (
                                    "Microsoft.CognitiveServices/accounts/"
                                    "projects/connections"
                                ),
                                "subscriptionId": subscription_id,
                                "resourceGroup": "rg",
                                "category": "AppInsights",
                                "isSharedToAll": False,
                                "appInsightsResourceId": (
                                    "not-a-project-component-id"
                                ),
                                "target": "https://project-sensitive.example",
                                "credentials": {"key": "project-secret"},
                            },
                            {
                                "id": (
                                    f"/subscriptions/{other_subscription_id}/"
                                    "resourceGroups/rg/providers/"
                                    "Microsoft.CognitiveServices/accounts/other/"
                                    "connections/app"
                                ),
                                "name": "other",
                                "type": "Microsoft.CognitiveServices/accounts/connections",
                                "subscriptionId": other_subscription_id,
                                "resourceGroup": "rg",
                                "category": "AppInsights",
                                "isSharedToAll": True,
                                "appInsightsResourceId": (
                                    f"/subscriptions/{other_subscription_id}/"
                                    "resourceGroups/rg/providers/"
                                    "Microsoft.Insights/components/other"
                                ),
                            },
                        ],
                        pages=2,
                        complete=True,
                    )
                assert query.startswith("Resources")
                return PagedResult(
                    items=[
                        {
                            "id": component_id,
                            "name": "app",
                            "type": "Microsoft.Insights/components",
                            "subscriptionId": subscription_id,
                            "resourceGroup": "rg",
                            "workspaceResourceId": workspace_id,
                        }
                    ],
                    pages=1,
                    complete=True,
                )

        collector = LiveAzureCollector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        collector.tenant_id = "tenant"
        collector.client = FakeClient()
        subscription = {
            "subscriptionId": subscription_id,
            "displayName": "Synthetic",
            "state": "Enabled",
            "tenantId": "tenant",
        }
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[subscription],
            selectors=[subscription_id],
            cli_candidates=[subscription],
        )
        collector.selected_subscription_ids = {subscription_id}
        collector._collect_foundry_observability([subscription_id])

        self.assertEqual(2, len(calls))
        self.assertEqual([subscription_id], calls[0][0])
        self.assertTrue(
            calls[0][1].startswith("CognitiveServicesResources")
        )
        self.assertTrue(calls[1][1].startswith("Resources"))
        links = collector.snapshot["ai_details"][
            "app_insights_links"
        ]
        self.assertEqual(2, len(links))
        self.assertEqual(
            {component_id},
            {link["component_id"] for link in links},
        )
        issues = collector.snapshot["ai_details"][
            "app_insights_connection_issues"
        ]
        self.assertEqual(2, len(issues))
        project_issue = next(
            item
            for item in issues
            if item["connection_scope"] == "project"
        )
        self.assertEqual(
            f"{account_id}/projects/project-one",
            project_issue["scope_id"],
        )
        self.assertEqual(
            "INVALID_APP_INSIGHTS_COMPONENT_RESOURCE_ID",
            project_issue["reason"],
        )
        self.assertFalse(project_issue["invalid_component_id_retained"])
        serialized = json.dumps(collector.snapshot["ai_details"])
        self.assertNotIn("sensitive.example", serialized)
        self.assertNotIn("secret", serialized)
        self.assertNotIn("not-an-arm-id", serialized)
        self.assertNotIn("not-a-project-component-id", serialized)
        self.assertNotIn("project-sensitive.example", serialized)
        self.assertNotIn("project-secret", serialized)

    def test_app_insights_component_drops_malformed_workspace_id(self):
        component = _sanitize_app_insights_component(
            {
                "id": (
                    "/subscriptions/11111111-1111-1111-1111-111111111111/"
                    "resourceGroups/rg/providers/Microsoft.Insights/"
                    "components/app"
                ),
                "workspaceResourceId": "not-a-workspace-resource-id",
                "connectionString": "secret",
            }
        )
        self.assertIsNone(
            component["properties"]["WorkspaceResourceId"]
        )
        serialized = json.dumps(component)
        self.assertNotIn("not-a-workspace-resource-id", serialized)
        self.assertNotIn("secret", serialized)

    def test_identity_and_application_queries_are_exact_and_content_free(self):
        tenant_id = "00000000-0000-0000-0000-000000000001"
        component_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/Microsoft.Insights/components/app"
        )
        entra_query = _entra_ingestion_query(
            ["AuditLogs", "SigninLogs"],
            30,
            tenant_id,
        )
        app_query = _app_insights_ingestion_query(
            ["AppDependencies", "AppTraces"],
            30,
            [component_id],
        )
        resource_query = _ingestion_query(
            ["AzureActivity", "AzureDiagnostics"],
            30,
            ["/subscriptions/11111111-1111-1111-1111-111111111111"],
        )
        self.assertIn('column_ifexists("AADTenantId"', entra_query)
        self.assertNotIn('column_ifexists("TenantId"', entra_query)
        self.assertIn(tenant_id, entra_query)
        self.assertIn(component_id, app_query)
        self.assertNotIn("AppGenAIContent", app_query)
        self.assertNotIn("customDimensions", app_query)
        self.assertNotIn("prompt", app_query.lower())
        for query in (resource_query, entra_query, app_query):
            self.assertIn("union withsource=SourceTable", query)
            self.assertNotIn("isfuzzy=true", query)

    def test_entra_diagnostic_routes_do_not_expand_subscription_scope(self):
        subscription_id = "11111111-1111-1111-1111-111111111111"
        external_id = "22222222-2222-2222-2222-222222222222"
        workspace_id = (
            f"/subscriptions/{external_id}/resourceGroups/rg/providers/"
            "Microsoft.OperationalInsights/workspaces/identity"
        )
        collector = LiveAzureCollector(
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        collector.tenant_id = "tenant"
        collector.client = SimpleNamespace(
            profile=SimpleNamespace(
                resource_manager="https://management.azure.com",
            )
        )
        subscription = {
            "subscriptionId": subscription_id,
            "displayName": "Synthetic",
            "state": "Enabled",
            "tenantId": "tenant",
        }
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[subscription],
            selectors=[subscription_id],
            cli_candidates=[subscription],
        )
        collector.selected_subscription_ids = {subscription_id}

        def fake_paged(component, scope, url, **kwargs):
            if component == "Microsoft Entra Diagnostic Settings":
                return PagedResult(
                    items=[
                        {
                            "id": "/providers/Microsoft.Aadiam/diagnosticSettings/identity",
                            "properties": {
                                "workspaceId": workspace_id,
                                "logs": [
                                    {
                                        "category": "AuditLogs",
                                        "enabled": True,
                                    }
                                ],
                            },
                        }
                    ],
                    pages=1,
                    complete=True,
                )
            raise AssertionError(component)

        collector._paged = fake_paged
        collector._collect_entra_diagnostics()
        self.assertEqual({subscription_id}, collector.selected_subscription_ids)
        self.assertEqual(
            "OUT_OF_SCOPE",
            collector.snapshot["monitor"]["entra_routes"][0][
                "destination_status"
            ],
        )
        self.assertEqual(
            [
                "AuditLogs",
                "SignInLogs",
                "NonInteractiveUserSignInLogs",
                "ServicePrincipalSignInLogs",
                "ManagedIdentitySignInLogs",
            ],
            collector.snapshot["monitor"][
                "entra_diagnostic_category_contract"
            ],
        )

    def test_export_metric_summary_keeps_missing_data_distinct_from_zero(self):
        summary = _summarize_export_metrics(
            {
                "value": [
                    {
                        "name": {"value": "RecordsExported"},
                        "timeseries": [{"data": []}],
                    },
                    {
                        "name": {"value": "ExportFailed"},
                        "timeseries": [
                            {
                                "data": [
                                    {
                                        "timeStamp": "2026-12-17T00:00:00Z",
                                        "total": 0,
                                    }
                                ]
                            }
                        ],
                    },
                ]
            }
        )
        self.assertIsNone(summary["metrics"]["RecordsExported"]["total"])
        self.assertFalse(summary["metrics"]["RecordsExported"]["data_present"])
        self.assertEqual(0, summary["metrics"]["ExportFailed"]["total"])
        self.assertTrue(summary["metrics"]["ExportFailed"]["data_present"])
        self.assertFalse(summary["complete"])
        self.assertEqual(["BytesExported"], summary["missing_metrics"])
        partial = _summarize_export_metrics(
            {
                "value": [],
                "error": {"code": "PartialError", "message": "partial"},
            }
        )
        self.assertFalse(partial["complete"])
        self.assertEqual("PartialError", partial["error_code"])
        metric_error = _summarize_export_metrics(
            {
                "value": [
                    {
                        "name": {"value": "RecordsExported"},
                        "errorCode": "Success",
                        "timeseries": [{"data": [{"total": 10}]}],
                    },
                    {
                        "name": {"value": "BytesExported"},
                        "errorCode": "SamplingTypeNotFound",
                        "errorMessage": "Synthetic metric error",
                        "timeseries": [],
                    },
                    {
                        "name": {"value": "ExportFailed"},
                        "errorCode": "Success",
                        "timeseries": [{"data": [{"total": 0}]}],
                    },
                ]
            }
        )
        self.assertFalse(metric_error["complete"])
        self.assertEqual(
            "SamplingTypeNotFound",
            metric_error["metric_errors"][0]["error_code"],
        )
        message_only_error = _summarize_export_metrics(
            {
                "value": [
                    {
                        "name": {"value": "RecordsExported"},
                        "timeseries": [{"data": [{"total": 10}]}],
                    },
                    {
                        "name": {"value": "BytesExported"},
                        "errorMessage": "Synthetic metric error",
                        "timeseries": [],
                    },
                    {
                        "name": {"value": "ExportFailed"},
                        "timeseries": [{"data": [{"total": 0}]}],
                    },
                ]
            }
        )
        self.assertFalse(message_only_error["complete"])
        self.assertEqual(
            "METRIC_ERROR_MESSAGE",
            message_only_error["metric_errors"][0]["error_code"],
        )
        invalid_shape = _summarize_export_metrics(["not-an-object"])
        self.assertFalse(invalid_shape["complete"])
        self.assertEqual(
            "INVALID_METRIC_RESPONSE_SHAPE",
            invalid_shape["error_code"],
        )
        complete = _summarize_export_metrics(
            {
                "value": [
                    {
                        "name": {"value": name},
                        "errorCode": "Success",
                        "timeseries": [{"data": [{"total": total}]}],
                    }
                    for name, total in (
                        ("RecordsExported", 10),
                        ("BytesExported", 100),
                        ("ExportFailed", 0),
                    )
                ]
            }
        )
        self.assertTrue(complete["complete"])
        invalid_totals = _summarize_export_metrics(
            {
                "value": [
                    {
                        "name": {"value": name},
                        "timeseries": [{"data": [{"total": total}]}],
                    }
                    for name, total in (
                        ("RecordsExported", True),
                        ("BytesExported", float("nan")),
                        ("ExportFailed", float("inf")),
                    )
                ]
            }
        )
        self.assertFalse(invalid_totals["complete"])
        self.assertEqual(
            [
                "BytesExported",
                "ExportFailed",
                "RecordsExported",
            ],
            invalid_totals["missing_sample_metrics"],
        )

    def test_sentinel_collection_uses_normal_queries_only_for_analytics_tables(self):
        subscription_id = "11111111-1111-1111-1111-111111111111"
        source_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/ai"
        )
        workspace_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/security"
        )
        collector = _SentinelCollector()
        subscription = {
            "subscriptionId": subscription_id,
            "displayName": "Synthetic",
            "state": "Enabled",
            "tenantId": "tenant",
        }
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[subscription],
            selectors=[subscription_id],
            cli_candidates=[subscription],
        )
        collector.snapshot["resources"] = [
            {
                "id": source_id,
                "name": "ai",
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "OpenAI",
                "subscriptionId": subscription_id,
            }
        ]
        collector.snapshot["dependencies"] = [
            {
                "id": workspace_id,
                "name": "security",
                "type": "Microsoft.OperationalInsights/workspaces",
                "subscriptionId": subscription_id,
                "properties": {"customerId": "customer"},
            }
        ]
        collector.snapshot["monitor"]["diagnostic_settings"][source_id] = [
            {
                "id": f"{source_id}/providers/Microsoft.Insights/diagnosticSettings/logs",
                "properties": {
                    "workspaceId": workspace_id,
                    "logs": [{"category": "Audit", "enabled": True}],
                },
            }
        ]
        collector.selected_subscription_ids = {subscription_id}
        collector._collect_sentinel()

        self.assertEqual(1, len(collector.queries))
        query = collector.queries[0][1]
        self.assertIn("AzureDiagnostics", query)
        self.assertNotIn("AuditLogs", query)
        self.assertNotIn("AmlOnlineEndpointTrafficLog", query)
        self.assertNotIn("/search", query)
        self.assertEqual(
            ["AzureDiagnostics"],
            collector.snapshot["sentinel"][
                "ingestion_queried_tables"
            ][workspace_id],
        )
        skipped = collector.snapshot["sentinel"]["ingestion_skipped_tables"][
            workspace_id
        ]
        self.assertEqual(
            {"AuditLogs", "AmlOnlineEndpointTrafficLog"},
            {item["name"] for item in skipped},
        )
        metrics = collector.snapshot["sentinel"]["export_metrics"][workspace_id]
        rule_metrics = next(iter(metrics.values()))
        self.assertEqual(
            12,
            rule_metrics["metrics"]["RecordsExported"]["total"],
        )

    def test_aml_cross_subscription_route_plans_documented_tables_automatically(
        self,
    ) -> None:
        source_subscription_id = (
            "11111111-1111-1111-1111-111111111111"
        )
        destination_subscription_id = (
            "22222222-2222-2222-2222-222222222222"
        )
        source_id = (
            f"/subscriptions/{source_subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.MachineLearningServices/workspaces/ml"
        )
        workspace_id = (
            f"/subscriptions/{destination_subscription_id}/"
            "resourceGroups/monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/security"
        )
        tables = [
            {
                "name": table,
                "properties": {
                    "plan": "Analytics",
                    "retentionInDays": 30,
                    "totalRetentionInDays": 30,
                },
            }
            for table in sorted(
                {
                    value
                    for value in (
                        AML_WORKSPACE_LOG_CATEGORY_TABLES.values()
                    )
                    if value
                },
                key=str.casefold,
            )
        ]
        collector = _SentinelCollector(table_items=tables)
        source_subscription = {
            "subscriptionId": source_subscription_id,
            "displayName": "Source",
            "state": "Enabled",
            "tenantId": "tenant",
        }
        destination_subscription = {
            "subscriptionId": destination_subscription_id,
            "displayName": "Destination",
            "state": "Enabled",
            "tenantId": "tenant",
        }
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-18T00:00:00Z",
            subscriptions=[
                source_subscription,
                destination_subscription,
            ],
            selectors=[source_subscription_id],
            cli_candidates=[
                source_subscription,
                destination_subscription,
            ],
        )
        collector.snapshot["metadata"]["scope"][
            "requested_subscription_ids"
        ] = [source_subscription_id]
        collector.snapshot["resources"] = [
            {
                "id": source_id,
                "name": "ml",
                "type": (
                    "Microsoft.MachineLearningServices/workspaces"
                ),
                "subscriptionId": source_subscription_id,
            }
        ]
        collector.snapshot["dependencies"] = [
            {
                "id": workspace_id,
                "name": "security",
                "type": (
                    "Microsoft.OperationalInsights/workspaces"
                ),
                "subscriptionId": destination_subscription_id,
                "properties": {"customerId": "customer"},
            }
        ]
        collector.snapshot["monitor"]["diagnostic_settings"][
            source_id
        ] = [
            {
                "id": f"{source_id}/settings/logs",
                "name": "logs",
                "properties": {
                    "workspaceId": workspace_id,
                    "logAnalyticsDestinationType": "Dedicated",
                    "logs": [
                        {
                            "category": "AmlComputeJobEvent",
                            "enabled": True,
                        },
                        {
                            "category": "ModelsReadEvent",
                            "enabled": True,
                        },
                    ],
                },
            }
        ]
        collector.selected_subscription_ids = {
            source_subscription_id,
            destination_subscription_id,
        }

        collector._collect_sentinel()

        route = collector.snapshot["sentinel"]["routes"][0]
        self.assertEqual("INCLUDED", route["destination_status"])
        self.assertTrue(route["external_destination"])
        self.assertEqual(
            [
                "AmlComputeJobEvent",
                "AmlModelsEvent",
            ],
            route["queried_tables"],
        )
        self.assertEqual(
            route["queried_tables"],
            collector.snapshot["sentinel"][
                "ingestion_queried_tables"
            ][workspace_id],
        )
        self.assertEqual(1, len(collector.queries))
        query = collector.queries[0][1]
        self.assertIn("AmlComputeJobEvent", query)
        self.assertIn("AmlModelsEvent", query)
        self.assertNotIn("AzureDiagnostics", query)

    def test_aml_table_without_source_id_records_plan_without_log_query(
        self,
    ) -> None:
        subscription_id = (
            "11111111-1111-1111-1111-111111111111"
        )
        source_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.MachineLearningServices/workspaces/ml"
        )
        workspace_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/monitor/"
            "providers/Microsoft.OperationalInsights/workspaces/security"
        )
        collector = _SentinelCollector(
            table_items=[
                {
                    "name": "AmlComputeClusterNodeEvent",
                    "properties": {
                        "plan": "Analytics",
                        "retentionInDays": 30,
                        "totalRetentionInDays": 30,
                    },
                }
            ]
        )
        subscription = {
            "subscriptionId": subscription_id,
            "displayName": "Synthetic",
            "state": "Enabled",
            "tenantId": "tenant",
        }
        collector.snapshot = collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-18T00:00:00Z",
            subscriptions=[subscription],
            selectors=[subscription_id],
            cli_candidates=[subscription],
        )
        collector.snapshot["resources"] = [
            {
                "id": source_id,
                "name": "ml",
                "type": (
                    "Microsoft.MachineLearningServices/workspaces"
                ),
                "subscriptionId": subscription_id,
            }
        ]
        collector.snapshot["dependencies"] = [
            {
                "id": workspace_id,
                "name": "security",
                "type": (
                    "Microsoft.OperationalInsights/workspaces"
                ),
                "subscriptionId": subscription_id,
                "properties": {"customerId": "customer"},
            }
        ]
        collector.snapshot["monitor"]["diagnostic_settings"][
            source_id
        ] = [
            {
                "id": f"{source_id}/settings/logs",
                "name": "logs",
                "properties": {
                    "workspaceId": workspace_id,
                    "logAnalyticsDestinationType": "Dedicated",
                    "logs": [
                        {
                            "category": (
                                "AmlComputeClusterNodeEvent"
                            ),
                            "enabled": True,
                        }
                    ],
                },
            }
        ]
        collector.selected_subscription_ids = {subscription_id}

        collector._collect_sentinel()

        self.assertEqual([], collector.queries)
        route = collector.snapshot["sentinel"]["routes"][0]
        self.assertEqual(
            "NO_SUPPORTED_TABLE",
            route["table_query_state"],
        )
        self.assertEqual(
            "SOURCE_ID_NOT_DOCUMENTED",
            route["category_query_plans"][
                "AmlComputeClusterNodeEvent"
            ]["state"],
        )
        self.assertIsNone(
            collector.snapshot["sentinel"]["ingestion"][
                workspace_id
            ]
        )
        gap = next(
            gap
            for gap in collector.snapshot["coverage_gaps"]
            if gap["component"]
            == "Log Analytics Aggregate Ingestion"
            and gap["scope"] == workspace_id
            and gap["error_code"]
            == "NO_ELIGIBLE_ANALYTICS_TABLES"
        )
        self.assertIn("_ResourceId", gap["reason"])
        self.assertIn("unscoped query", gap["reason"])

    def test_partial_table_inventory_suppresses_workspace_queries(self):
        collector, workspace_id = self._prepared_sentinel_collector(
            tables_complete=False,
        )
        collector._collect_sentinel()
        self.assertEqual([], collector.queries)
        self.assertIsNone(
            collector.snapshot["sentinel"]["ingestion"][workspace_id]
        )
        self.assertTrue(
            any(
                gap["error_code"] == "TABLE_INVENTORY_INCOMPLETE"
                for gap in collector.snapshot["coverage_gaps"]
            )
        )

    def test_auxiliary_sentinel_health_does_not_trigger_billed_search(self):
        collector, workspace_id = self._prepared_sentinel_collector(
            onboarded=True,
            sentinel_health_plan="Auxiliary",
        )
        collector._collect_sentinel()
        self.assertEqual(1, len(collector.queries))
        self.assertEqual(
            "Log Analytics Aggregate Ingestion",
            collector.queries[0][0],
        )
        self.assertIsNone(collector.snapshot["sentinel"]["health"][workspace_id])
        self.assertTrue(
            any(
                gap["component"] == "Microsoft Sentinel Health"
                and gap["error_code"] == "SENTINEL_HEALTH_UNAVAILABLE"
                for gap in collector.snapshot["coverage_gaps"]
            )
        )

    def test_no_eligible_analytics_table_is_not_a_measured_empty_query(self):
        collector, workspace_id = self._prepared_sentinel_collector(
            include_analytics=False,
        )
        collector._collect_sentinel()
        self.assertEqual([], collector.queries)
        self.assertIsNone(
            collector.snapshot["sentinel"]["ingestion"][workspace_id]
        )
        self.assertTrue(
            any(
                gap["error_code"] == "NO_ELIGIBLE_ANALYTICS_TABLES"
                for gap in collector.snapshot["coverage_gaps"]
            )
        )

    def test_explicit_scope_expands_linked_subscriptions_to_fixed_point(self):
        one = "11111111-1111-1111-1111-111111111111"
        two = "22222222-2222-2222-2222-222222222222"
        three = "33333333-3333-3333-3333-333333333333"
        workspace = lambda subscription_id: (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-monitor/"
            "providers/Microsoft.OperationalInsights/workspaces/security"
        )
        collector = _LinkedCollector(
            [
                {
                    "name": "one-to-two",
                    "source_subscription": one,
                    "workspace_id": workspace(two),
                },
                {
                    "name": "one-to-two-shared",
                    "source_subscription": one,
                    "workspace_id": (
                        f"/subscriptions/{two}/resourceGroups/rg-monitor/"
                        "providers/Microsoft.OperationalInsights/workspaces/shared"
                    ),
                },
                {
                    "name": "two-to-three",
                    "source_subscription": two,
                    "workspace_id": workspace(three),
                },
                {
                    "name": "three-to-one",
                    "source_subscription": three,
                    "workspace_id": workspace(one),
                },
            ],
            {
                two: {
                    "subscriptionId": two,
                    "displayName": "Linked Two",
                    "state": "Enabled",
                    "tenantId": "tenant",
                },
                three: {
                    "subscriptionId": three,
                    "displayName": "Linked Three",
                    "state": "Enabled",
                    "tenantId": "tenant",
                },
            },
        )
        initial = {
            "subscriptionId": one,
            "displayName": "Requested One",
            "state": "Enabled",
            "tenantId": "tenant",
        }
        included = self._linked_snapshot(collector, initial)
        self.assertEqual({one, two, three}, {item["subscriptionId"] for item in included})
        self.assertEqual([two, three], collector.subscription_reads)
        self.assertEqual(
            {two, three},
            set(
                collector.snapshot["metadata"]["scope"][
                    "automatically_included_subscription_ids"
                ]
            ),
        )
        self.assertTrue(
            all(
                decision["status"] == "INCLUDED"
                for decision in collector.snapshot[
                    "linked_workspace_decisions"
                ].values()
            )
        )

    def test_all_accessible_scope_confirms_missing_linked_subscription(self):
        one = "11111111-1111-1111-1111-111111111111"
        two = "22222222-2222-2222-2222-222222222222"
        workspace_id = (
            f"/subscriptions/{two}/resourceGroups/rg-monitor/"
            "providers/Microsoft.OperationalInsights/workspaces/security"
        )
        initial = {
            "subscriptionId": one,
            "displayName": "Discovered",
            "state": "Enabled",
            "tenantId": "tenant",
        }

        class Cli:
            def run_json(self, arguments):
                if arguments == ["account", "show"]:
                    return {"tenantId": "tenant", "id": one}
                if arguments == ["account", "list", "--all"]:
                    return [initial]
                raise AssertionError(arguments)

            def active_cloud(self):
                return SimpleNamespace(
                    name="AzureCloud",
                    resource_manager="https://management.azure.com",
                    graph_endpoint="https://graph.microsoft.com",
                    graph_resource="https://graph.microsoft.com",
                    log_analytics_endpoint="https://api.loganalytics.io",
                    log_analytics_resource="https://api.loganalytics.io",
                    allowed_hosts={
                        "management.azure.com",
                        "graph.microsoft.com",
                        "api.loganalytics.io",
                    },
                    audience_for_url=lambda url: "https://management.azure.com",
                )

        class Collector(_LinkedCollector):
            def _confirm_subscriptions(self, subscriptions):
                return subscriptions

            def _collect_hosted_applications(self, subscription_ids):
                return None

            def _collect_management_groups(self):
                return None

            def _collect_ai_network_configuration(self):
                return None

            def _collect_linked_vault_configuration(self):
                return None

            def _collect_foundry_observability(self, subscription_ids):
                return None

            def _collect_entra_diagnostics(self):
                return None

            def _collect_rbac(self):
                return None

            def _collect_pim(self):
                return None

            def _collect_policy(self):
                return None

            def _collect_cost_monitor_defender(self):
                return None

            def _collect_sentinel(self):
                return None

            def _collect_ai_details(self):
                return None

        collector = Collector(
            [
                {
                    "name": "external",
                    "source_subscription": one,
                    "workspace_id": workspace_id,
                }
            ],
            {
                two: {
                    "subscriptionId": two,
                    "displayName": "Linked",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            },
        )
        collector.cli = Cli()

        snapshot = collector.collect()

        self.assertEqual(
            {one, two},
            {
                item["subscriptionId"]
                for item in snapshot["subscriptions"]
            },
        )
        self.assertEqual([two], collector.subscription_reads)
        self.assertEqual(
            [two],
            snapshot["metadata"]["scope"][
                "automatically_included_subscription_ids"
            ],
        )

    def test_linked_confirmation_heartbeat_success_failure_and_quiet(
        self,
    ) -> None:
        one = "11111111-1111-1111-1111-111111111111"
        two = "22222222-2222-2222-2222-222222222222"
        workspace_id = (
            f"/subscriptions/{two}/resourceGroups/rg-monitor/"
            "providers/Microsoft.OperationalInsights/workspaces/security"
        )
        initial = {
            "subscriptionId": one,
            "displayName": "Requested",
            "state": "Enabled",
            "tenantId": "tenant",
        }

        def run(payload, *, enabled):
            stream = _SignalStream()

            class Collector(_LinkedCollector):
                def _get(inner_self, component, scope, url, **_kwargs):
                    if enabled and not stream.heartbeat.wait(timeout=1):
                        raise TimeoutError(
                            "linked confirmation heartbeat missing"
                        )
                    return super()._get(component, scope, url)

            collector = Collector(
                [
                    {
                        "name": "linked",
                        "source_subscription": one,
                        "workspace_id": workspace_id,
                    }
                ],
                {two: payload},
            )
            collector.progress = ProgressReporter(
                stream=stream,
                enabled=enabled,
                heartbeat_interval=0.01,
            )
            included = self._linked_snapshot(
                collector,
                initial,
            )
            collector.progress.close()
            return included, stream.getvalue()

        success, success_output = run(
            {
                "subscriptionId": two,
                "displayName": "Linked",
                "state": "Enabled",
                "tenantId": "tenant",
            },
            enabled=True,
        )
        self.assertEqual(
            [two, one],
            [item["subscriptionId"] for item in success],
        )
        self.assertIn(
            "Confirming linked destination subscriptions: still working",
            success_output,
        )

        failure, failure_output = run(None, enabled=True)
        self.assertEqual(
            [one],
            [item["subscriptionId"] for item in failure],
        )
        self.assertIn(
            "Confirming linked destination subscriptions: still working",
            failure_output,
        )

        quiet, quiet_output = run(
            {
                "subscriptionId": two,
                "displayName": "Linked",
                "state": "Enabled",
                "tenantId": "tenant",
            },
            enabled=False,
        )
        self.assertEqual(
            [two, one],
            [item["subscriptionId"] for item in quiet],
        )
        self.assertEqual("", quiet_output)

    def test_linked_scope_excludes_unreadable_foreign_disabled_and_unrelated(self):
        one = "11111111-1111-1111-1111-111111111111"
        destinations = {
            "unreadable": "22222222-2222-2222-2222-222222222222",
            "foreign": "33333333-3333-3333-3333-333333333333",
            "disabled": "44444444-4444-4444-4444-444444444444",
        }
        routes = [
            {
                "name": name,
                "source_subscription": one,
                "workspace_id": (
                    f"/subscriptions/{subscription_id}/resourceGroups/rg-monitor/"
                    "providers/Microsoft.OperationalInsights/workspaces/security"
                ),
            }
            for name, subscription_id in destinations.items()
        ]
        collector = _LinkedCollector(
            routes,
            {
                destinations["foreign"]: {
                    "subscriptionId": destinations["foreign"],
                    "displayName": "Foreign",
                    "state": "Enabled",
                    "tenantId": "other-tenant",
                },
                destinations["disabled"]: {
                    "subscriptionId": destinations["disabled"],
                    "displayName": "Disabled",
                    "state": "Disabled",
                    "tenantId": "tenant",
                },
                "55555555-5555-5555-5555-555555555555": {
                    "subscriptionId": "55555555-5555-5555-5555-555555555555",
                    "displayName": "Unrelated",
                    "state": "Enabled",
                    "tenantId": "tenant",
                },
            },
        )
        initial = {
            "subscriptionId": one,
            "displayName": "Requested",
            "state": "Enabled",
            "tenantId": "tenant",
        }
        included = self._linked_snapshot(collector, initial)
        self.assertEqual([one], [item["subscriptionId"] for item in included])
        statuses = {
            decision["status"]
            for decision in collector.snapshot["linked_workspace_decisions"].values()
        }
        self.assertEqual({"UNREADABLE", "FOREIGN_TENANT", "DISABLED"}, statuses)
        self.assertNotIn(
            "55555555-5555-5555-5555-555555555555",
            collector.subscription_reads,
        )

    def test_disabled_logs_and_metrics_only_do_not_expand_scope(self):
        one = "11111111-1111-1111-1111-111111111111"
        two = "22222222-2222-2222-2222-222222222222"
        workspace = (
            f"/subscriptions/{two}/resourceGroups/rg-monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/security"
        )
        collector = _LinkedCollector(
            [
                {
                    "name": "disabled",
                    "source_subscription": one,
                    "workspace_id": workspace,
                    "logs": [{"category": "Audit", "enabled": False}],
                },
                {
                    "name": "metrics-only",
                    "source_subscription": one,
                    "workspace_id": workspace,
                    "logs": [],
                    "metrics": [{"category": "AllMetrics", "enabled": True}],
                },
                {
                    "name": "string-false",
                    "source_subscription": one,
                    "workspace_id": workspace,
                    "logs": [{"category": "Audit", "enabled": "false"}],
                },
            ],
            {
                two: {
                    "subscriptionId": two,
                    "displayName": "Should Not Be Read",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            },
        )
        initial = {
            "subscriptionId": one,
            "displayName": "Requested",
            "state": "Enabled",
            "tenantId": "tenant",
        }
        included = self._linked_snapshot(collector, initial)
        self.assertEqual([one], [item["subscriptionId"] for item in included])
        self.assertEqual([], collector.subscription_reads)

    def test_explicit_selection_keeps_accessible_and_reports_missing(self) -> None:
        candidates = [
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "name": "Prod",
                "state": "Enabled",
                "tenantId": "tenant",
            },
            {
                "id": "22222222-2222-2222-2222-222222222222",
                "name": "Disabled",
                "state": "Disabled",
                "tenantId": "tenant",
            },
        ]
        selected, unresolved = self.collector._select_subscriptions(
            candidates,
            ["11111111-1111-1111-1111-111111111111", "missing"],
        )
        self.assertEqual(1, len(selected))
        self.assertEqual("Prod", selected[0]["displayName"])
        self.assertEqual("missing", unresolved[0]["selector"])

    def test_duplicate_display_names_select_every_matching_subscription(self) -> None:
        candidates = [
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "name": "Shared",
                "state": "Enabled",
                "tenantId": "tenant",
            },
            {
                "id": "22222222-2222-2222-2222-222222222222",
                "name": "Shared",
                "state": "Enabled",
                "tenantId": "tenant",
            },
        ]
        selected, unresolved = self.collector._select_subscriptions(
            candidates,
            ["Shared"],
        )
        self.assertEqual(2, len(selected))
        self.assertEqual([], unresolved)
        self.assertNotEqual(selected[0]["displayLabel"], selected[1]["displayLabel"])

    def test_default_discovery_returns_all_enabled_only(self) -> None:
        candidates = [
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "name": "Enabled",
                "state": "Enabled",
                "tenantId": "tenant",
            },
            {
                "id": "22222222-2222-2222-2222-222222222222",
                "name": "Disabled",
                "state": "Disabled",
                "tenantId": "tenant",
            },
        ]
        selected, unresolved = self.collector._select_subscriptions(candidates, [])
        self.assertEqual(["Enabled"], [item["displayName"] for item in selected])
        self.assertEqual([], unresolved)

    def test_arm_subscription_resource_id_is_normalized_to_guid(self) -> None:
        normalized = self.collector._normalize_subscription(
            {
                "id": "/subscriptions/11111111-1111-1111-1111-111111111111",
                "displayName": "ARM Name",
                "state": "Enabled",
            }
        )
        self.assertEqual(
            "11111111-1111-1111-1111-111111111111",
            normalized["subscriptionId"],
        )
        self.assertEqual("ARM Name", normalized["displayName"])

    def test_live_snapshot_uses_package_version(self) -> None:
        snapshot = self.collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        self.assertEqual(__version__, snapshot["metadata"]["scanner_version"])
        fixture = json.loads(
            (
                Path(__file__).resolve().parents[1]
                / "samples"
                / "synthetic-input.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(__version__, fixture["metadata"]["scanner_version"])

    def test_partial_arm_subscription_list_preserves_same_tenant_cli_candidates(self) -> None:
        self.collector.explicit_subscription_scope = False
        self.collector.snapshot = {
            "metadata": {"scope": {}},
            "sources": [],
            "coverage_gaps": [],
        }
        candidates = [
            self.collector._normalize_subscription(
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "name": "ARM retained",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ),
            self.collector._normalize_subscription(
                {
                    "id": "22222222-2222-2222-2222-222222222222",
                    "name": "ARM disabled",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ),
            self.collector._normalize_subscription(
                {
                    "id": "33333333-3333-3333-3333-333333333333",
                    "name": "CLI later page",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ),
            self.collector._normalize_subscription(
                {
                    "id": "44444444-4444-4444-4444-444444444444",
                    "name": "CLI tenant conflict",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ),
            self.collector._normalize_subscription(
                {
                    "id": "55555555-5555-5555-5555-555555555555",
                    "name": "Foreign tenant",
                    "state": "Enabled",
                    "tenantId": "other-tenant",
                }
            ),
        ]
        self.collector._arm_url = lambda *args, **kwargs: "https://management.azure.com/subscriptions"
        self.collector._paged = lambda *args, **kwargs: PagedResult(
            items=[
                {
                    "subscriptionId": "11111111-1111-1111-1111-111111111111",
                    "displayName": "ARM retained",
                    "state": "Enabled",
                    "tenantId": "tenant",
                },
                {
                    "subscriptionId": "22222222-2222-2222-2222-222222222222",
                    "displayName": "ARM disabled",
                    "state": "Disabled",
                    "tenantId": "tenant",
                },
                {
                    "subscriptionId": "44444444-4444-4444-4444-444444444444",
                    "displayName": "ARM conflicting tenant",
                    "state": "Enabled",
                    "tenantId": "other-tenant",
                },
                {
                    "subscriptionId": "66666666-6666-6666-6666-666666666666",
                    "displayName": "ARM omitted tenant",
                    "state": "Enabled",
                },
            ],
            pages=1,
            complete=False,
            error="page 2 denied",
            error_code="AuthorizationFailed",
            error_status=403,
        )

        confirmed = self.collector._confirm_subscriptions(candidates)

        self.assertEqual(
            {
                "11111111-1111-1111-1111-111111111111",
                "33333333-3333-3333-3333-333333333333",
                "66666666-6666-6666-6666-666666666666",
            },
            {item["subscriptionId"] for item in confirmed},
        )
        retained = next(
            item
            for item in confirmed
            if item["subscriptionId"]
            == "33333333-3333-3333-3333-333333333333"
        )
        self.assertIn("partial", retained["visibilitySource"].lower())
        self.assertFalse(
            self.collector.snapshot["metadata"]["scope"][
                "arm_subscription_enumeration_complete"
            ]
        )
        self.assertEqual(
            "tenant",
            next(
                item
                for item in confirmed
                if item["subscriptionId"]
                == "66666666-6666-6666-6666-666666666666"
            )["tenantId"],
        )
        self.assertEqual(
            "SUBSCRIPTION_TENANT_MISMATCH",
            next(
                gap
                for gap in self.collector.snapshot["coverage_gaps"]
                if gap["component"] == "Subscription Tenant Boundary"
            )["error_code"],
        )
        self.assertEqual(
            1,
            self.collector.snapshot["metadata"]["scope"][
                "excluded_tenant_mismatch_subscription_count"
            ],
        )
        self.assertEqual(
            4,
            self.collector.snapshot["metadata"]["scope"][
                "arm_returned_subscription_count"
            ],
        )
        self.assertEqual(
            3,
            self.collector.snapshot["metadata"]["scope"][
                "arm_visible_subscription_count"
            ],
        )

    def test_complete_arm_subscription_list_remains_authoritative(self) -> None:
        self.collector.explicit_subscription_scope = False
        self.collector.snapshot = {
            "metadata": {"scope": {}},
            "sources": [],
            "coverage_gaps": [],
        }
        candidates = [
            self.collector._normalize_subscription(
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "name": "ARM retained",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ),
            self.collector._normalize_subscription(
                {
                    "id": "33333333-3333-3333-3333-333333333333",
                    "name": "CLI only",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            ),
        ]
        self.collector._arm_url = lambda *args, **kwargs: "https://management.azure.com/subscriptions"
        self.collector._paged = lambda *args, **kwargs: PagedResult(
            items=[
                {
                    "subscriptionId": "11111111-1111-1111-1111-111111111111",
                    "displayName": "ARM retained",
                    "state": "Enabled",
                }
            ],
            pages=1,
            complete=True,
        )

        confirmed = self.collector._confirm_subscriptions(candidates)

        self.assertEqual(
            ["11111111-1111-1111-1111-111111111111"],
            [item["subscriptionId"] for item in confirmed],
        )
        self.assertEqual(
            "complete-arm-authoritative",
            self.collector.snapshot["metadata"]["scope"][
                "subscription_reconciliation"
            ],
        )

    def test_apim_relationships_retain_only_unique_sanitized_ai_matches(self) -> None:
        unique_ai_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/"
            "accounts/foundry-account"
        )
        shared_ai_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/"
            "accounts/shared-regional"
        )
        translator_ai_id = shared_ai_id.replace(
            "shared-regional",
            "translator-global",
        )
        project_id = f"{unique_ai_id}/projects/project-one"
        ml_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai/providers/Microsoft.MachineLearningServices/"
            "workspaces/ml-one"
        )
        direct_apim_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-gateway/providers/Microsoft.ApiManagement/"
            "service/direct-gateway"
        )
        shared_apim_id = direct_apim_id.replace(
            "direct-gateway",
            "shared-gateway",
        )
        self.collector.snapshot = {
            "resources": [
                {
                    "id": unique_ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": "https://foundry-account.services.ai.azure.com/"
                    },
                },
                {
                    "id": shared_ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": "https://eastus.api.cognitive.microsoft.com/"
                    },
                },
                {
                    "id": translator_ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": (
                            "https://api.cognitive.microsofttranslator.com/"
                        )
                    },
                },
                {
                    "id": project_id,
                    "type": "Microsoft.CognitiveServices/accounts/projects",
                    "properties": {
                        "endpoint": (
                            "https://foundry-account.services.ai.azure.com/"
                            "api/projects/project-one"
                        )
                    },
                },
                {
                    "id": ml_id,
                    "type": "Microsoft.MachineLearningServices/workspaces",
                    "properties": {
                        "discoveryUrl": "https://eastus.api.azureml.ms/discovery"
                    },
                },
                {
                    "id": direct_apim_id,
                    "type": "Microsoft.ApiManagement/service",
                },
                {
                    "id": shared_apim_id,
                    "type": "Microsoft.ApiManagement/service",
                },
            ],
            "apim": {"relationships": {}},
            "sources": [],
            "coverage_gaps": [],
        }
        calls = []

        def fake_paged(component, scope, url, **kwargs):
            calls.append((component, scope, url))
            if not url.endswith("/apis"):
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )
            service_url = (
                "https://foundry-account.services.ai.azure.com/openai"
                "?api-version=synthetic"
                if scope == direct_apim_id
                else "https://eastus.api.cognitive.microsoft.com/"
            )
            items = [
                {
                    "id": f"{scope}/apis/default",
                    "properties": {
                        "serviceUrl": service_url,
                        "displayName": "must-not-be-retained",
                    }
                }
            ]
            if scope == shared_apim_id:
                items.append(
                    {
                        "id": f"{scope}/apis/global",
                        "properties": {
                            "serviceUrl": (
                                "https://api.cognitive.microsofttranslator.com/"
                            )
                        }
                    }
                )
            return PagedResult(
                items=items,
                pages=1,
                complete=True,
            )

        self.collector._arm_url = (
            lambda path, parameters: f"https://management.azure.com{path}"
        )
        self.collector._paged = fake_paged
        self.collector._resource_graph = (
            lambda component, subscriptions, query: PagedResult(
                items=[],
                pages=1,
                complete=True,
            )
        )

        self.collector._collect_apim_relationships()

        relationships = self.collector.snapshot["apim"]["relationships"]
        direct = relationships[direct_apim_id.lower()]
        shared = relationships[shared_apim_id.lower()]
        self.assertEqual(
            "CONFIGURED_AI_ROUTE_OBSERVED",
            direct["relationship_state"],
        )
        self.assertEqual([unique_ai_id], direct["matched_resource_ids"])
        self.assertEqual("UNRESOLVED", shared["relationship_state"])
        self.assertFalse(shared["route_exclusion_complete"])
        serialized = json.dumps(relationships)
        self.assertNotIn("api-version=synthetic", serialized)
        self.assertNotIn("must-not-be-retained", serialized)
        self.assertNotIn(project_id, serialized)
        self.assertNotIn(ml_id, serialized)
        self.assertNotIn(translator_ai_id, serialized)
        self.assertEqual(2, sum(call[2].endswith("/apis") for call in calls))
        self.assertEqual(
            2,
            sum(call[2].endswith("/products") for call in calls),
        )
        self.assertEqual(
            2,
            sum(call[2].endswith("/workspaces") for call in calls),
        )
        self.assertTrue(all("/backends" not in call[2] for call in calls))

    def test_apim_relationship_failures_discard_raw_provider_details(self) -> None:
        apim_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-gateway/providers/Microsoft.ApiManagement/"
            "service/unreadable-gateway"
        )
        self.collector.snapshot = {
            "resources": [
                {
                    "id": apim_id,
                    "type": "Microsoft.ApiManagement/service",
                }
            ],
            "apim": {"relationships": {}},
            "sources": [],
            "coverage_gaps": [],
        }

        def fake_paged(component, scope, url, **kwargs):
            self.collector.snapshot["sources"].append(
                {
                    "component": component,
                    "scope": scope,
                    "url": (
                        "https://management.azure.com/provider/path"
                        "?api-version=raw&secret=must-not-remain"
                    ),
                    "error": (
                        "Forbidden at https://provider.example/"
                        "?token=must-not-remain"
                    ),
                    "complete": False,
                    "item_count": 0,
                    "page_count": 1,
                }
            )
            self.collector.snapshot["coverage_gaps"].append(
                {
                    "component": component,
                    "scope": scope,
                    "reason": (
                        "Raw provider URL https://provider.example/"
                        "?token=must-not-remain"
                    ),
                    "error_code": "AuthorizationFailed",
                    "http_status": 403,
                }
            )
            return None

        self.collector._arm_url = (
            lambda path, parameters: f"https://management.azure.com{path}"
        )
        self.collector._paged = fake_paged
        self.collector._resource_graph = (
            lambda component, subscriptions, query: None
        )

        self.collector._collect_apim_relationships()

        relationship = self.collector.snapshot["apim"]["relationships"][
            apim_id.lower()
        ]
        self.assertEqual("UNREADABLE", relationship["relationship_state"])
        serialized = json.dumps(
            {
                "sources": self.collector.snapshot["sources"],
                "gaps": self.collector.snapshot["coverage_gaps"],
                "relationship": relationship,
            }
        )
        self.assertNotIn("must-not-remain", serialized)
        self.assertNotIn("api-version=raw", serialized)
        self.assertEqual(
            "AuthorizationFailed",
            self.collector.snapshot["coverage_gaps"][0]["error_code"],
        )
        self.assertEqual(
            403,
            self.collector.snapshot["coverage_gaps"][0]["http_status"],
        )

    def test_app_roles_apply_exclusions_per_block_and_connectors_require_exact_scoped_ids(self):
        sid = "11111111-1111-1111-1111-111111111111"
        tenant = "00000000-0000-0000-0000-000000000001"
        pid = "00000000-0000-0000-0000-000000000002"
        base = f"/subscriptions/{sid}/resourceGroups/group/providers/"
        target = base + "Microsoft.Search/searchServices/lookup"
        app = base + "Microsoft.Web/sites/lookup"
        role = {"properties": {"permissions": [{"dataActions": ["*"], "notDataActions": ["Microsoft.Search/*"]}]}}
        snapshot = {
            "resources": [{"id": target, "type": "Microsoft.Search/searchServices"}],
            "managed_identity_evidence": {"tenant_id": tenant, "links": {pid: [
                {"kind": "SystemAssigned", "resource_id": app},
            ]}},
            "role_definitions": {"role": role},
            "role_assignments": [{"properties": {"principalId": pid, "roleDefinitionId": "role", "scope": target}}],
        }
        self.assertFalse(application_targets(snapshot, [], tenant, {sid}))
        role["properties"]["permissions"][0]["notDataActions"] = ["Microsoft.Search/searchServices/*"]
        self.assertFalse(application_targets(snapshot, [], tenant, {sid}))
        role["properties"]["permissions"].append({"dataActions": ["Microsoft.Search/searchServices/indexes/documents/read"]})
        self.assertEqual([app.lower()], list(application_targets(snapshot, [], tenant, {sid})))
        snapshot["role_assignments"].clear()
        linker = {"id": app + "/providers/Microsoft.ServiceLinker/linkers/sample", "targetId": target}
        self.assertFalse(application_targets(snapshot, [
            {**linker, "targetId": target + "-copy"}, {**linker, "tenantId": pid},
            {**linker, "id": linker["id"].replace(sid, pid)}, {**linker, "id": linker["id"] + "/nested"},
        ], tenant, {sid}))
        for kind in ("servicePrincipalSecret", "servicePrincipalCertificate", "accessKey",
                     "easyAuthMicrosoftEntraID", "userAccount", "systemAssignedIdentity",
                     "userAssignedIdentity", "secret", "untrusted"):
            apps = application_targets(snapshot, [{**linker, "authType": kind}], tenant, {sid})
            label = apps[app.lower()]["links"][0]["authentication"]
            self.assertEqual(label == "Not established", kind == "untrusted")
            self.assertNotIn("untrusted", label)

    def test_hosted_ingress_distinguishes_null_unknown_and_environment_boundaries(self):
        sid = "11111111-1111-1111-1111-111111111111"
        base = f"/subscriptions/{sid}/resourcegroups/group/providers/"
        site = base + "microsoft.web/sites/portal"
        app = base + "microsoft.app/containerapps/worker"
        env = base + "microsoft.app/managedenvironments/cluster"

        def project(rid, row, environment=None):
            return project_applications({rid: {"id": rid, "links": []}}, {rid: row},
                                        {env: environment or {}}, {sid})[0]["hosted_application"]

        default = {"accessPresent": True, "accessNull": True}
        self.assertIn("Enabled by default", project(site, {**default, "privateEndpoints": 0})["ingress"])
        self.assertFalse(project(site, {"privateEndpoints": 0, "accessNull": True})["ingress_established"])
        self.assertFalse(project(site, default)["ingress_established"])
        ase = project(site, {"access": "Enabled", "ase": True, "defaultHost": "https://secret@portal.azurewebsites.net/"})
        self.assertIn("can be internal", ase["ingress"])
        self.assertIsNone(ase["default_host"])
        self.assertIsNone(ase["https_enforced"])
        external = {"external": True, "managedEnvironmentId": env, "transport": "auto", "allowInsecure": True}
        self.assertEqual(env, environment_id(external, {sid}))
        self.assertFalse(environment_id({**external, "environmentId": env + "2"}, {sid}))
        self.assertFalse(environment_id(external, set()))
        self.assertFalse(project(app, external)["ingress_established"])
        self.assertFalse(project(app, external, {"access": "Enabled"})["ingress_established"])
        public = project(app, external, {"internal": False, "access": "Enabled"})
        self.assertIn("public access enabled", public["ingress"])
        self.assertIs(public["https_enforced"], False)
        self.assertIsNone(project(app, {**external, "transport": "tcp"})["https_enforced"])
        self.assertIn("HTTP routes", project(app, {"external": False})["ingress"])

    def test_apim_policy_routes_resolve_static_pool_and_inherited_candidates(self) -> None:
        subscription_id = "11111111-1111-1111-1111-111111111111"
        apim_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-gateway/"
            "providers/Microsoft.ApiManagement/service/gateway"
        )
        first_ai_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-ai/"
            "providers/Microsoft.CognitiveServices/accounts/first-ai"
        )
        unused_ai_id = first_ai_id.replace("first-ai", "unused-ai")
        conditional_ai_id = first_ai_id.replace(
            "first-ai",
            "conditional-ai",
        )
        first_backend_id = f"{apim_id}/backends/first-backend"
        unused_backend_id = f"{apim_id}/backends/unused-backend"
        pool_backend_id = f"{apim_id}/backends/ai-pool"
        api_id = f"{apim_id}/apis/chat"
        operation_id = f"{api_id}/operations/respond"
        self.collector.include_apim_policy_routing = True
        self.collector.snapshot = {
            "hosted_apps": [{
                "id": f"/subscriptions/{subscription_id}/resourceGroups/rg/providers/Microsoft.Web/sites/client",
                "hosted_application": {"default_host": "client.azurewebsites.net"},
            }],
            "resources": [
                {
                    "id": first_ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": "https://first-ai.openai.azure.com/"
                    },
                },
                {
                    "id": unused_ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": "https://unused-ai.openai.azure.com/"
                    },
                },
                {
                    "id": conditional_ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": (
                            "https://conditional-ai.openai.azure.com/"
                        )
                    },
                },
                {
                    "id": apim_id,
                    "type": "Microsoft.ApiManagement/service",
                },
            ],
            "apim": {
                "relationships": {},
                "policy_routing_opt_in": True,
            },
            "sources": [],
            "coverage_gaps": [],
        }

        def fake_resource_graph(component, subscriptions, query):
            self.assertIn("project", query)
            self.assertNotIn("credentials", query.lower())
            return PagedResult(
                items=[
                    {
                        "id": f"{apim_id}/backends/hosted",
                        "backend_type": "Single",
                        "backend_url": "https://client.azurewebsites.net/must-not-remain",
                    },
                    {
                        "id": first_backend_id,
                        "backend_type": "Single",
                        "backend_url": (
                            "https://first-ai.openai.azure.com/openai"
                        ),
                        "backend_resource_id": first_ai_id,
                        "pool_services": [],
                    },
                    {
                        "id": unused_backend_id,
                        "backend_type": "Single",
                        "backend_url": (
                            "https://unused-ai.openai.azure.com/openai"
                        ),
                        "backend_resource_id": unused_ai_id,
                        "pool_services": [],
                    },
                    {
                        "id": pool_backend_id,
                        "backend_type": "Pool",
                        "backend_url": "",
                        "backend_resource_id": "",
                        "pool_services": [
                            {"id": first_backend_id},
                            {"id": f"{apim_id}/backends/hosted"},
                            {
                                "id": (
                                    f"{apim_id.replace('gateway', 'other')}/"
                                    "backends/external"
                                )
                            },
                        ],
                    },
                ],
                pages=2,
                complete=True,
            )

        def fake_paged(component, scope, url, **kwargs):
            if url.endswith("/apis"):
                return PagedResult(
                    items=[{"id": api_id, "properties": {}}],
                    pages=2,
                    complete=True,
                )
            if url.endswith("/products"):
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )
            if url.endswith("/workspaces"):
                return PagedResult(
                    items=[{"id": f"{apim_id}/workspaces/hidden-name"}],
                    pages=1,
                    complete=True,
                )
            if url.endswith("/operations"):
                return PagedResult(
                    items=[{"id": operation_id}],
                    pages=3,
                    complete=True,
                )
            raise AssertionError(url)

        service_policy = """
        <policies>
          <inbound>
            <validate-azure-ad-token tenant-id="must-not-remain" />
            <set-body><validate-jwt/><set-backend-service backend-id="unused-backend" /></set-body>
            <set-backend-service backend-id="ai-pool" />
          </inbound>
          <backend />
        </policies>
        """
        api_policy = """
        <policies>
          <inbound>
            <base />
            <choose>
              <when condition="@(context.Request.Method == &quot;POST&quot;)">
                <llm-token-limit counter-key="must-not-remain" />
                <set-backend-service
                  base-url="https://conditional-ai.openai.azure.com/openai"
                />
              </when>
            </choose>
            <include-fragment fragment-id="must-not-remain" />
            <authentication-managed-identity resource="must-not-remain" />
            <llm-emit-token-metric />
          </inbound>
          <outbound><llm-content-safety backend-id="must-not-remain" /></outbound>
          <backend><base /></backend>
        </policies>
        """
        operation_policy = """
        <policies>
          <outbound>
            <base />
            <llm-content-safety backend-id="must-not-remain" />
            <set-backend-service backend-id="unused-backend" />
          </outbound>
          <inbound>
            <base />
            <validate-jwt />
            <set-backend-service backend-id="first-backend" />
            <set-backend-service backend-id="@(context.Variables[&quot;route&quot;])" />
          </inbound>
          <backend><base /></backend>
        </policies>
        """

        policy_bodies = {
            f"https://management.azure.com{apim_id}/policies": (
                f"{apim_id}/policies/policy",
                service_policy,
            ),
            f"https://management.azure.com{api_id}/policies": (
                f"{api_id}/policies/policy",
                api_policy,
            ),
            f"https://management.azure.com{operation_id}/policies": (
                f"{operation_id}/policies/policy",
                operation_policy,
            ),
        }
        original_fake_paged = fake_paged

        def fake_paged(component, scope, url, **kwargs):
            policy = policy_bodies.get(url)
            if policy is not None:
                policy_id, body = policy
                return PagedResult(
                    items=[
                        {
                            "id": policy_id,
                            "properties": {
                                "format": "rawxml",
                                "value": body,
                            },
                        }
                    ],
                    pages=1,
                    complete=True,
                )
            return original_fake_paged(
                component,
                scope,
                url,
                **kwargs,
            )

        self.collector._arm_url = (
            lambda path, parameters: f"https://management.azure.com{path}"
        )
        self.collector._resource_graph = fake_resource_graph
        self.collector._paged = fake_paged

        self.collector._collect_apim_relationships()

        relationship = self.collector.snapshot["apim"]["relationships"][
            apim_id.lower()
        ]
        self.assertEqual(
            "CONFIGURED_AI_ROUTE_OBSERVED",
            relationship["relationship_state"],
        )
        self.assertEqual(
            {first_ai_id, conditional_ai_id},
            set(relationship["matched_resource_ids"]),
        )
        self.assertNotIn(
            unused_ai_id,
            relationship["matched_resource_ids"],
        )
        self.assertEqual(3, relationship["policy_route_candidate_count"])
        self.assertEqual(relationship["hosted_app_references"], [{
            "resource_id": self.collector.snapshot["hosted_apps"][0]["id"], "relationship": "Static policy candidate",
        }])
        service, api, operation = relationship["policy_indicators"]
        self.assertEqual(["Caller token validation"], [d["control"] for d in service["declarations"]])
        self.assertEqual(api["api"], "chat")
        self.assertTrue(api["declarations"][0]["conditional"])
        self.assertEqual(["Token limit", "Outbound managed identity", "Token metrics", "Content safety"],
                         [d["control"] for d in api["declarations"]])
        self.assertEqual("outbound", api["declarations"][-1]["section"])
        self.assertEqual("respond", operation["operation"])
        self.assertEqual(["validate-jwt"], [d["policy"] for d in operation["declarations"]])
        self.assertEqual(3, relationship["policy_route_match_count"])
        self.assertEqual(1, relationship["conditional_policy_route_count"])
        self.assertEqual(3, relationship["inherited_policy_route_count"])
        self.assertEqual(
            {"service": 1, "api": 1, "operation": 1},
            relationship["policy_scope_route_counts"],
        )
        self.assertEqual(1, relationship["referenced_pool_route_count"])
        self.assertEqual(
            1,
            relationship["out_of_service_backend_reference_count"],
        )
        self.assertEqual(1, relationship["policy_expression_route_count"])
        self.assertEqual(
            1,
            relationship["policy_fragment_reference_count"],
        )
        self.assertIn(
            "WORKSPACE_POLICY_SCOPE_UNASSESSED",
            relationship["blind_spots"],
        )
        self.assertIn(
            "BACKEND_METADATA_INDEX_NOT_DOCUMENTED",
            relationship["blind_spots"],
        )
        self.assertEqual(
            "BEST_EFFORT_PROJECTED",
            relationship["backend_metadata_source_state"],
        )
        self.assertFalse(relationship["route_exclusion_complete"])
        serialized = json.dumps(relationship)
        for secret_value in (
            "must-not-remain",
            "ai-pool",
            "first-backend",
            "unused-backend",
            "context.Variables",
            "conditional-ai.openai.azure.com",
        ):
            self.assertNotIn(secret_value, serialized)

    def test_apim_partial_api_failure_preserves_safe_backend_inventory_without_match(self) -> None:
        subscription_id = "11111111-1111-1111-1111-111111111111"
        apim_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-gateway/"
            "providers/Microsoft.ApiManagement/service/gateway"
        )
        ai_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-ai/"
            "providers/Microsoft.CognitiveServices/accounts/ai"
        )
        self.collector.snapshot = {
            "resources": [
                {
                    "id": ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": "https://ai.openai.azure.com/"
                    },
                },
                {
                    "id": apim_id,
                    "type": "Microsoft.ApiManagement/service",
                },
            ],
            "apim": {"relationships": {}},
            "sources": [],
            "coverage_gaps": [],
        }

        def fake_paged(component, scope, url, **kwargs):
            if url.endswith("/apis"):
                self.collector._gap(
                    component,
                    scope,
                    "raw provider detail must not remain",
                    "ManagementApiRequestFailed",
                    http_status=422,
                )
                return None
            return PagedResult(
                items=[],
                pages=1,
                complete=True,
            )

        self.collector._arm_url = (
            lambda path, parameters: f"https://management.azure.com{path}"
        )
        self.collector._paged = fake_paged
        self.collector._resource_graph = (
            lambda component, subscriptions, query: PagedResult(
                items=[
                    {
                        "id": f"{apim_id}/backends/unreferenced",
                        "backend_type": "Single",
                        "backend_url": (
                            "https://ai.openai.azure.com/openai"
                        ),
                        "backend_resource_id": ai_id,
                        "pool_services": [],
                    }
                ],
                pages=4,
                complete=True,
            )
        )

        self.collector._collect_apim_relationships()

        relationship = self.collector.snapshot["apim"]["relationships"][
            apim_id.lower()
        ]
        self.assertEqual(
            "PARTIAL_UNRESOLVED",
            relationship["relationship_state"],
        )
        self.assertEqual([], relationship["matched_resource_ids"])
        self.assertEqual(1, relationship["backend_ai_candidate_count"])
        self.assertEqual(0, relationship["matched_route_candidate_count"])
        self.assertFalse(relationship["route_exclusion_complete"])
        gap = self.collector.snapshot["coverage_gaps"][0]
        self.assertEqual(422, gap["http_status"])
        self.assertEqual(
            "ManagementApiRequestFailed",
            gap["error_code"],
        )
        self.assertNotIn("raw provider detail", gap["reason"])

    def test_apim_partial_pages_keep_returned_direct_route_match(self) -> None:
        subscription_id = "11111111-1111-1111-1111-111111111111"
        apim_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-gateway/"
            "providers/Microsoft.ApiManagement/service/gateway"
        )
        ai_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-ai/"
            "providers/Microsoft.CognitiveServices/accounts/ai"
        )
        self.collector.snapshot = {
            "resources": [
                {
                    "id": ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": "https://ai.openai.azure.com/"
                    },
                },
                {
                    "id": apim_id,
                    "type": "Microsoft.ApiManagement/service",
                },
            ],
            "apim": {"relationships": {}},
            "sources": [],
            "coverage_gaps": [],
        }

        def fake_paged(component, scope, url, **kwargs):
            if url.endswith("/apis"):
                return PagedResult(
                    items=[
                        {
                            "id": f"{apim_id}/apis/chat",
                            "properties": {
                                "serviceUrl": (
                                    "https://ai.openai.azure.com/openai"
                                )
                            },
                        }
                    ],
                    pages=2,
                    complete=False,
                    error="page three failed",
                    error_code="SyntheticPartial",
                    error_status=503,
                )
            return PagedResult(
                items=[],
                pages=1,
                complete=True,
            )

        self.collector._arm_url = (
            lambda path, parameters: f"https://management.azure.com{path}"
        )
        self.collector._paged = fake_paged
        self.collector._resource_graph = (
            lambda component, subscriptions, query: PagedResult(
                items=[],
                pages=2,
                complete=False,
                error="later backend page failed",
                error_code="SyntheticBackendPartial",
                error_status=503,
            )
        )

        self.collector._collect_apim_relationships()

        relationship = self.collector.snapshot["apim"]["relationships"][
            apim_id.lower()
        ]
        self.assertEqual(
            "CONFIGURED_AI_ROUTE_PARTIAL",
            relationship["relationship_state"],
        )
        self.assertEqual([ai_id], relationship["matched_resource_ids"])
        self.assertEqual(1, relationship["api_default_route_match_count"])
        self.assertFalse(relationship["complete"])

    def test_apim_service_policy_remains_usable_when_api_list_fails(self) -> None:
        subscription_id = "11111111-1111-1111-1111-111111111111"
        apim_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-gateway/"
            "providers/Microsoft.ApiManagement/service/gateway"
        )
        ai_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-ai/"
            "providers/Microsoft.CognitiveServices/accounts/ai"
        )
        self.collector.include_apim_policy_routing = True
        self.collector.snapshot = {
            "resources": [
                {
                    "id": ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": "https://ai.openai.azure.com/"
                    },
                },
                {
                    "id": apim_id,
                    "type": "Microsoft.ApiManagement/service",
                },
            ],
            "apim": {
                "relationships": {},
                "policy_routing_opt_in": True,
            },
            "sources": [],
            "coverage_gaps": [],
        }

        def fake_paged(component, scope, url, **kwargs):
            if url.endswith("/apis"):
                return None
            if url.endswith("/policies"):
                return PagedResult(
                    items=[
                        {
                            "id": f"{apim_id}/policies/policy",
                            "properties": {
                                "format": "rawxml",
                                "value": (
                                    "<policies><inbound>"
                                    '<set-backend-service base-url="https://ai.openai.azure.com/openai" />'
                                    "</inbound></policies>"
                                ),
                            },
                        }
                    ],
                    pages=1,
                    complete=True,
                )
            return PagedResult(
                items=[],
                pages=1,
                complete=True,
            )

        self.collector._arm_url = (
            lambda path, parameters: f"https://management.azure.com{path}"
        )
        self.collector._paged = fake_paged
        self.collector._resource_graph = (
            lambda component, subscriptions, query: PagedResult(
                items=[],
                pages=1,
                complete=True,
            )
        )

        self.collector._collect_apim_relationships()

        relationship = self.collector.snapshot["apim"]["relationships"][
            apim_id.lower()
        ]
        self.assertEqual(
            "CONFIGURED_AI_ROUTE_PARTIAL",
            relationship["relationship_state"],
        )
        self.assertEqual([ai_id], relationship["matched_resource_ids"])
        self.assertEqual(1, relationship["policy_route_match_count"])
        self.assertEqual(0, relationship["api_count_examined"])
        self.assertEqual(
            "PARTIAL",
            relationship["policy_route_read_state"],
        )

    def test_apim_default_routes_require_exact_same_service_api_ids(self) -> None:
        subscription_id = "11111111-1111-1111-1111-111111111111"
        apim_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-gateway/"
            "providers/Microsoft.ApiManagement/service/gateway"
        )
        sibling_apim_id = apim_id.replace(
            "/service/gateway",
            "/service/sibling",
        )
        valid_ai_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-ai/"
            "providers/Microsoft.CognitiveServices/accounts/valid"
        )
        rejected_ai_id = valid_ai_id.replace(
            "/accounts/valid",
            "/accounts/rejected",
        )
        valid_api_id = f"{apim_id}/apis/valid"
        self.collector.include_apim_policy_routing = True
        self.collector.snapshot = {
            "resources": [
                {
                    "id": valid_ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": "https://valid.openai.azure.com/"
                    },
                },
                {
                    "id": rejected_ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": "https://rejected.openai.azure.com/"
                    },
                },
                {
                    "id": apim_id,
                    "type": "Microsoft.ApiManagement/service",
                },
            ],
            "apim": {
                "relationships": {},
                "policy_routing_opt_in": True,
            },
            "sources": [],
            "coverage_gaps": [],
        }

        def fake_paged(component, scope, url, **kwargs):
            if url.endswith("/apis"):
                return PagedResult(
                    items=[
                        {
                            "id": valid_api_id,
                            "properties": {
                                "serviceUrl": (
                                    "https://valid.openai.azure.com/openai"
                                )
                            },
                        },
                        {
                            "id": f"{sibling_apim_id}/apis/sibling",
                            "properties": {
                                "serviceUrl": (
                                    "https://rejected.openai.azure.com/openai"
                                )
                            },
                        },
                        {
                            "properties": {
                                "serviceUrl": (
                                    "https://rejected.openai.azure.com/openai"
                                )
                            }
                        },
                    ],
                    pages=1,
                    complete=True,
                )
            if url.endswith("/operations") or url.endswith(
                "/policies"
            ) or url.endswith("/products") or url.endswith("/workspaces"):
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )
            raise AssertionError(url)

        self.collector._arm_url = (
            lambda path, parameters: f"https://management.azure.com{path}"
        )
        self.collector._paged = fake_paged
        self.collector._resource_graph = (
            lambda component, subscriptions, query: PagedResult(
                items=[],
                pages=1,
                complete=True,
            )
        )

        self.collector._collect_apim_relationships()

        relationship = self.collector.snapshot["apim"]["relationships"][
            apim_id.lower()
        ]
        self.assertEqual([valid_ai_id], relationship["matched_resource_ids"])
        self.assertEqual(1, relationship["service_url_host_count"])
        self.assertEqual(2, relationship["invalid_api_metadata_count"])
        self.assertEqual(
            "PARTIAL",
            relationship["policy_route_read_state"],
        )
        self.assertEqual(
            "CONFIGURED_AI_ROUTE_PARTIAL",
            relationship["relationship_state"],
        )

    def test_apim_service_policy_survives_partial_invalid_operation_discovery(self) -> None:
        subscription_id = "11111111-1111-1111-1111-111111111111"
        apim_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-gateway/"
            "providers/Microsoft.ApiManagement/service/gateway"
        )
        api_id = f"{apim_id}/apis/chat"
        ai_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-ai/"
            "providers/Microsoft.CognitiveServices/accounts/ai"
        )
        self.collector.include_apim_policy_routing = True
        self.collector.snapshot = {
            "resources": [
                {
                    "id": ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": "https://ai.openai.azure.com/"
                    },
                },
                {
                    "id": apim_id,
                    "type": "Microsoft.ApiManagement/service",
                },
            ],
            "apim": {
                "relationships": {},
                "policy_routing_opt_in": True,
            },
            "sources": [],
            "coverage_gaps": [],
        }

        def fake_paged(component, scope, url, **kwargs):
            if url.endswith("/apis"):
                return PagedResult(
                    items=[{"id": api_id, "properties": {}}],
                    pages=1,
                    complete=True,
                )
            if url == f"https://management.azure.com{apim_id}/policies":
                return PagedResult(
                    items=[
                        {
                            "id": f"{apim_id}/policies/policy",
                            "properties": {
                                "format": "rawxml",
                                "value": (
                                    "<policies><inbound>"
                                    '<set-backend-service base-url="https://ai.openai.azure.com/openai" />'
                                    "</inbound></policies>"
                                ),
                            },
                        }
                    ],
                    pages=1,
                    complete=True,
                )
            if url == f"https://management.azure.com{api_id}/policies":
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )
            if url.endswith("/operations"):
                return PagedResult(
                    items=[
                        {
                            "id": (
                                f"{apim_id}/apis/other/"
                                "operations/not-this-api"
                            )
                        }
                    ],
                    pages=2,
                    complete=False,
                    error="later operation page failed",
                    error_code="SyntheticPartial",
                    error_status=503,
                )
            if url.endswith("/products") or url.endswith("/workspaces"):
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )
            raise AssertionError(url)

        self.collector._arm_url = (
            lambda path, parameters: f"https://management.azure.com{path}"
        )
        self.collector._paged = fake_paged
        self.collector._resource_graph = (
            lambda component, subscriptions, query: PagedResult(
                items=[],
                pages=1,
                complete=True,
            )
        )

        self.collector._collect_apim_relationships()

        relationship = self.collector.snapshot["apim"]["relationships"][
            apim_id.lower()
        ]
        self.assertEqual([ai_id], relationship["matched_resource_ids"])
        self.assertEqual(1, relationship["invalid_operation_metadata_count"])
        self.assertEqual(
            "PARTIAL",
            relationship["policy_route_read_state"],
        )
        self.assertEqual(
            "CONFIGURED_AI_ROUTE_PARTIAL",
            relationship["relationship_state"],
        )

    def test_apim_policy_parser_rejects_entities_links_and_dynamic_routes(self) -> None:
        entity = _parse_apim_policy_payload(
            {
                "properties": {
                    "format": "rawxml",
                    "value": (
                        '<!DOCTYPE policies [<!ENTITY xxe SYSTEM "file:///x">]>'
                        "<policies><inbound>&xxe;</inbound></policies>"
                    ),
                }
            }
        )
        linked = _parse_apim_policy_payload(
            {
                "properties": {
                    "format": "rawxml-link",
                    "value": "https://untrusted.example/policy.xml",
                }
            }
        )
        dynamic = _parse_apim_policy_payload(
            {
                "properties": {
                    "format": "rawxml",
                    "value": (
                        "<policies><inbound>"
                        '<set-backend-service base-url="@((string)context.Variables[&quot;target&quot;])" />'
                        "</inbound></policies>"
                    ),
                }
            }
        )
        self.assertEqual(1, entity["policy_parse_failure_count"])
        self.assertEqual(1, linked["policy_parse_failure_count"])
        self.assertEqual(1, dynamic["policy_expression_route_count"])
        self.assertEqual(
            {"inbound": [], "backend": []},
            dynamic["routes_by_section"],
        )

    def test_apim_policy_collection_distinguishes_absent_failed_and_invalid_reads(self) -> None:
        parent_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/Microsoft.ApiManagement/"
            "service/gateway"
        )
        policy = {
            "id": f"{parent_id}/policies/policy",
            "properties": {
                "format": "rawxml",
                "value": (
                    "<policies><inbound>"
                    '<set-backend-service base-url="https://ai.openai.azure.com/openai" />'
                    "</inbound></policies>"
                ),
            },
        }
        absent = _parse_apim_policy_collection(
            PagedResult(items=[], pages=1, complete=True),
            parent_id,
        )
        failed = _parse_apim_policy_collection(None, parent_id)
        invalid = _parse_apim_policy_collection(
            PagedResult(items=[{}], pages=1, complete=True),
            parent_id,
        )
        partial = _parse_apim_policy_collection(
            PagedResult(
                items=[policy],
                pages=2,
                complete=False,
                error="later page failed",
                error_code="SyntheticPartial",
                error_status=503,
            ),
            parent_id,
        )

        self.assertEqual("ABSENT", absent["read_state"])
        self.assertTrue(absent["readable"])
        self.assertEqual("FAILED", failed["read_state"])
        self.assertFalse(failed["readable"])
        self.assertEqual("INVALID", invalid["read_state"])
        self.assertEqual(1, invalid["policy_parse_failure_count"])
        self.assertEqual("PARTIAL", partial["read_state"])
        self.assertFalse(partial["readable"])
        self.assertEqual(
            1,
            len(partial["routes_by_section"]["inbound"]),
        )

    def test_apim_backend_names_are_resolved_only_within_the_same_service(self) -> None:
        subscription_id = "11111111-1111-1111-1111-111111111111"
        first_service = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.ApiManagement/service/first"
        )
        second_service = first_service.replace(
            "/service/first",
            "/service/second",
        )
        first_ai = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-ai/"
            "providers/Microsoft.CognitiveServices/accounts/first"
        )
        second_ai = first_ai.replace("/accounts/first", "/accounts/second")
        projected = _project_apim_backend_metadata(
            [
                {
                    "id": f"{first_service}/backends/shared-name",
                    "backend_type": "Single",
                    "backend_url": (
                        "https://first.openai.azure.com/openai"
                    ),
                    "backend_resource_id": first_ai,
                    "pool_services": [],
                },
                {
                    "id": f"{second_service}/backends/shared-name",
                    "backend_type": "Single",
                    "backend_url": (
                        "https://second.openai.azure.com/openai"
                    ),
                    "backend_resource_id": second_ai,
                    "pool_services": [],
                },
            ],
            {
                first_service.lower(): first_service,
                second_service.lower(): second_service,
            },
            {
                first_ai.lower(): first_ai,
                second_ai.lower(): second_ai,
            },
            {
                "first.openai.azure.com": {first_ai},
                "second.openai.azure.com": {second_ai},
            },
        )

        first_matches = _resolve_apim_backend_targets(
            "shared-name",
            projected[first_service.lower()],
        )[0]
        second_matches = _resolve_apim_backend_targets(
            "shared-name",
            projected[second_service.lower()],
        )[0]

        self.assertEqual({first_ai}, first_matches)
        self.assertEqual({second_ai}, second_matches)
        ambiguous = _project_apim_backend_metadata(
            [
                {
                    "id": f"{first_service}/backends/duplicate",
                    "backend_type": "Single",
                    "backend_url": (
                        "https://first.openai.azure.com/openai"
                    ),
                    "backend_resource_id": first_ai,
                    "pool_services": [],
                },
                {
                    "id": f"{first_service}/backends/duplicate",
                    "backend_type": "Single",
                    "backend_url": (
                        "https://second.openai.azure.com/openai"
                    ),
                    "backend_resource_id": second_ai,
                    "pool_services": [],
                },
            ],
            {first_service.lower(): first_service},
            {
                first_ai.lower(): first_ai,
                second_ai.lower(): second_ai,
            },
            {
                "first.openai.azure.com": {first_ai},
                "second.openai.azure.com": {second_ai},
            },
        )
        ambiguous_matches, unresolved, _, _ = (
            _resolve_apim_backend_targets(
                "duplicate",
                ambiguous[first_service.lower()],
            )
        )
        self.assertEqual(set(), ambiguous_matches)
        self.assertEqual(1, unresolved)

    def test_apim_pool_ignores_own_target_and_single_requires_runtime_url(self) -> None:
        subscription_id = "11111111-1111-1111-1111-111111111111"
        service_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.ApiManagement/service/gateway"
        )
        pool_ai = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-ai/"
            "providers/Microsoft.CognitiveServices/accounts/pool-own"
        )
        member_ai = pool_ai.replace(
            "/accounts/pool-own",
            "/accounts/member",
        )
        management_only_ai = pool_ai.replace(
            "/accounts/pool-own",
            "/accounts/management-only",
        )
        member_backend = f"{service_id}/backends/member"
        projected = _project_apim_backend_metadata(
            [
                {
                    "id": member_backend,
                    "backend_type": "Single",
                    "backend_url": (
                        "https://member.openai.azure.com/openai"
                    ),
                    "backend_resource_id": member_ai,
                    "pool_services": [],
                },
                {
                    "id": f"{service_id}/backends/pool",
                    "backend_type": "Pool",
                    "backend_url": (
                        "https://pool-own.openai.azure.com/openai"
                    ),
                    "backend_resource_id": pool_ai,
                    "pool_services": [{"id": member_backend}],
                },
                {
                    "id": f"{service_id}/backends/management-only",
                    "backend_type": "Single",
                    "backend_url": "",
                    "backend_resource_id": management_only_ai,
                    "pool_services": [],
                },
                {
                    "id": f"{service_id}/backends/contradictory",
                    "backend_type": "Single",
                    "backend_url": (
                        "https://member.openai.azure.com/openai"
                    ),
                    "backend_resource_id": pool_ai,
                    "pool_services": [],
                },
                {
                    "id": f"{service_id}/backends/malformed-single",
                    "backend_type": "Single",
                    "backend_url": (
                        "https://member.openai.azure.com/openai"
                    ),
                    "backend_resource_id": {"not": "a resource ID"},
                    "pool_services": "not-a-list",
                },
            ],
            {service_id.lower(): service_id},
            {
                pool_ai.lower(): pool_ai,
                member_ai.lower(): member_ai,
                management_only_ai.lower(): management_only_ai,
            },
            {
                "pool-own.openai.azure.com": {pool_ai},
                "member.openai.azure.com": {member_ai},
            },
        )

        pool_matches, pool_unresolved, is_pool, _ = (
            _resolve_apim_backend_targets(
                "pool",
                projected[service_id.lower()],
            )
        )
        management_matches, management_unresolved, _, _ = (
            _resolve_apim_backend_targets(
                "management-only",
                projected[service_id.lower()],
            )
        )
        contradictory_matches, contradictory_unresolved, _, _ = (
            _resolve_apim_backend_targets(
                "contradictory",
                projected[service_id.lower()],
            )
        )
        malformed_matches, malformed_unresolved, _, _ = (
            _resolve_apim_backend_targets(
                "malformed-single",
                projected[service_id.lower()],
            )
        )

        self.assertTrue(is_pool)
        self.assertEqual({member_ai}, pool_matches)
        self.assertNotIn(pool_ai, pool_matches)
        self.assertGreaterEqual(pool_unresolved, 1)
        self.assertEqual(set(), management_matches)
        self.assertGreaterEqual(management_unresolved, 1)
        self.assertEqual(set(), contradictory_matches)
        self.assertGreaterEqual(contradictory_unresolved, 1)
        self.assertEqual(set(), malformed_matches)
        self.assertGreaterEqual(malformed_unresolved, 1)

    def test_apim_malformed_provider_metadata_is_unresolved_without_match(self) -> None:
        subscription_id = "11111111-1111-1111-1111-111111111111"
        service_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.ApiManagement/service/gateway"
        )
        api_id = f"{service_id}/apis/chat"
        ai_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-ai/"
            "providers/Microsoft.CognitiveServices/accounts/ai"
        )
        self.collector.include_apim_policy_routing = True
        self.collector.snapshot = {
            "resources": [
                {
                    "id": ai_id,
                    "type": "Microsoft.CognitiveServices/accounts",
                    "properties": {
                        "endpoint": "https://ai.openai.azure.com/"
                    },
                },
                {
                    "id": service_id,
                    "type": "Microsoft.ApiManagement/service",
                },
            ],
            "apim": {
                "relationships": {},
                "policy_routing_opt_in": True,
            },
            "sources": [],
            "coverage_gaps": [],
        }

        def fake_paged(component, scope, url, **kwargs):
            if url.endswith("/apis"):
                return PagedResult(
                    items=[
                        {
                            "id": api_id,
                            "properties": "not-an-object",
                        }
                    ],
                    pages=1,
                    complete=True,
                )
            if url == f"https://management.azure.com{service_id}/policies":
                return PagedResult(
                    items=[
                        {
                            "id": f"{service_id}/policies/policy",
                            "properties": "not-an-object",
                        }
                    ],
                    pages=1,
                    complete=True,
                )
            if url.endswith("/policies") or url.endswith(
                "/operations"
            ) or url.endswith("/products") or url.endswith("/workspaces"):
                return PagedResult(
                    items=[],
                    pages=1,
                    complete=True,
                )
            raise AssertionError(url)

        self.collector._arm_url = (
            lambda path, parameters: f"https://management.azure.com{path}"
        )
        self.collector._paged = fake_paged
        self.collector._resource_graph = (
            lambda component, subscriptions, query: PagedResult(
                items=[
                    None,
                    {
                        "id": f"{service_id}/backends/malformed",
                        "backend_type": "Single",
                        "backend_url": {"not": "a URL"},
                        "backend_resource_id": ai_id,
                        "pool_services": "not-a-list",
                    },
                ],
                pages=1,
                complete=True,
            )
        )

        self.collector._collect_apim_relationships()

        relationship = self.collector.snapshot["apim"]["relationships"][
            service_id.lower()
        ]
        self.assertEqual([], relationship["matched_resource_ids"])
        self.assertEqual(1, relationship["invalid_api_metadata_count"])
        self.assertEqual(1, relationship["policy_parse_failure_count"])
        self.assertEqual(
            "PARTIAL",
            relationship["policy_route_read_state"],
        )
        self.assertEqual(
            "PARTIAL_UNRESOLVED",
            relationship["relationship_state"],
        )

    def test_apim_policy_without_base_does_not_inherit_overridden_routes(self) -> None:
        parent = {
            "inbound": [
                {
                    "kind": "base_url",
                    "host": "parent.openai.azure.com",
                    "conditional": False,
                }
            ],
            "backend": [],
        }
        child = _parse_apim_policy_payload(
            {
                "properties": {
                    "format": "rawxml",
                    "value": (
                        "<policies><inbound>"
                        '<set-backend-service base-url="https://child.openai.azure.com/openai" />'
                        "</inbound><backend /></policies>"
                    ),
                }
            }
        )

        effective, inherited_count = _inherit_apim_policy_routes(
            parent,
            child,
        )

        self.assertEqual(0, inherited_count)
        self.assertEqual(
            ["child.openai.azure.com"],
            [item["host"] for item in effective["inbound"]],
        )

    def test_explicit_arm_tenant_conflict_is_excluded_without_cli_fallback(self) -> None:
        self.collector.explicit_subscription_scope = True
        self.collector.snapshot = {
            "metadata": {"scope": {}},
            "sources": [],
            "coverage_gaps": [],
        }
        selected = [
            self.collector._normalize_subscription(
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "name": "CLI candidate",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            )
        ]
        self.collector._arm_url = lambda *args, **kwargs: "https://management.azure.com/subscriptions/111"
        self.collector._get = lambda *args, **kwargs: {
            "subscriptionId": "11111111-1111-1111-1111-111111111111",
            "displayName": "Conflicting ARM subscription",
            "state": "Enabled",
            "tenantId": "other-tenant",
        }

        confirmed = self.collector._confirm_subscriptions(selected)

        self.assertEqual([], confirmed)
        self.assertEqual(
            "SUBSCRIPTION_TENANT_MISMATCH",
            self.collector.snapshot["coverage_gaps"][0]["error_code"],
        )
        self.assertEqual(
            1,
            self.collector.snapshot["metadata"]["scope"][
                "excluded_tenant_mismatch_subscription_count"
            ],
        )
        self.assertEqual(
            0,
            self.collector.snapshot["metadata"]["scope"][
                "arm_visible_subscription_count"
            ],
        )

    def test_explicit_arm_payload_without_tenant_is_retained(self) -> None:
        self.collector.explicit_subscription_scope = True
        self.collector.snapshot = {
            "metadata": {"scope": {}},
            "sources": [],
            "coverage_gaps": [],
        }
        selected = [
            self.collector._normalize_subscription(
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "name": "CLI candidate",
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            )
        ]
        self.collector._arm_url = lambda *args, **kwargs: "https://management.azure.com/subscriptions/111"
        self.collector._get = lambda *args, **kwargs: {
            "subscriptionId": "11111111-1111-1111-1111-111111111111",
            "displayName": "ARM without tenant",
            "state": "Enabled",
        }

        confirmed = self.collector._confirm_subscriptions(selected)

        self.assertEqual(1, len(confirmed))
        self.assertEqual("tenant", confirmed[0]["tenantId"])
        self.assertIn("tenantId omitted", confirmed[0]["visibilitySource"])
        self.assertEqual(
            1,
            self.collector.snapshot["metadata"]["scope"][
                "arm_visible_subscription_count"
            ],
        )

    def test_explicit_arm_count_excludes_unreadable_cli_fallback(self) -> None:
        self.collector.explicit_subscription_scope = True
        self.collector.snapshot = {
            "metadata": {"scope": {}},
            "sources": [],
            "coverage_gaps": [],
        }
        selected = [
            self.collector._normalize_subscription(
                {
                    "id": subscription_id,
                    "name": name,
                    "state": "Enabled",
                    "tenantId": "tenant",
                }
            )
            for subscription_id, name in (
                ("11111111-1111-1111-1111-111111111111", "Confirmed"),
                ("22222222-2222-2222-2222-222222222222", "Fallback"),
            )
        ]
        responses = iter(
            [
                {
                    "subscriptionId": "11111111-1111-1111-1111-111111111111",
                    "displayName": "ARM without tenant",
                    "state": "Enabled",
                },
                None,
            ]
        )
        self.collector._arm_url = lambda *args, **kwargs: "https://management.azure.com/subscriptions"
        self.collector._get = lambda *args, **kwargs: next(responses)

        confirmed = self.collector._confirm_subscriptions(selected)

        self.assertEqual(2, len(confirmed))
        self.assertEqual(
            1,
            self.collector.snapshot["metadata"]["scope"][
                "arm_visible_subscription_count"
            ],
        )
        self.assertEqual(
            "Azure CLI (ARM confirmation unreadable)",
            confirmed[1]["visibilitySource"],
        )

    def test_explicit_scope_skips_management_group_enumeration(self) -> None:
        self.collector.explicit_subscription_scope = True
        self.collector.selected_subscription_ids = {
            "11111111-1111-1111-1111-111111111111"
        }
        self.collector.snapshot = {
            "management_groups": [],
            "sources": [],
            "coverage_gaps": [],
        }
        self.collector._collect_management_groups()
        self.assertEqual([], self.collector.snapshot["management_groups"])
        self.assertEqual(
            "SCOPE_RESTRICTED",
            self.collector.snapshot["coverage_gaps"][0]["error_code"],
        )

    def test_sentinel_not_found_can_mean_not_onboarded(self) -> None:
        self.collector.client = _NotFoundClient()
        self.collector.snapshot = {"sources": [], "coverage_gaps": []}
        result = self.collector._paged(
            "Microsoft Sentinel Onboarding",
            "/subscriptions/111/workspaces/ws",
            "https://management.azure.com/subscriptions/111/workspaces/ws",
            not_found_is_empty=True,
        )
        self.assertIsNotNone(result)
        self.assertEqual([], result.items)
        self.assertEqual([], self.collector.snapshot["coverage_gaps"])

    def test_explicit_scope_blocks_external_workspace_ids(self) -> None:
        self.collector.selected_subscription_ids = {
            "11111111-1111-1111-1111-111111111111"
        }
        self.assertTrue(
            self.collector._resource_id_is_selected(
                "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws"
            )
        )
        self.assertFalse(
            self.collector._resource_id_is_selected(
                "/subscriptions/22222222-2222-2222-2222-222222222222/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws"
            )
        )

    def test_graph_registration_report_retains_only_targeted_minimum_evidence(self) -> None:
        target_one = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        target_two = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        unrelated = "cccccccc-cccc-cccc-cccc-cccccccccccc"
        records = [
            {
                "id": target_one,
                "userPrincipalName": "target@example.invalid",
                "userDisplayName": "Target One",
                "isMfaRegistered": False,
                "isMfaCapable": True,
                "methodsRegistered": [],
                "lastUpdatedDateTime": "2026-12-17T00:00:00Z",
            },
            {
                "id": unrelated,
                "userPrincipalName": "unrelated@example.invalid",
                "userDisplayName": "Unrelated User",
                "isMfaRegistered": True,
                "isMfaCapable": True,
                "methodsRegistered": ["mobilePhone"],
            },
            {
                "id": target_two,
                "isMfaRegistered": "false",
                "isMfaCapable": True,
                "methodsRegistered": "mobilePhone",
            },
        ]
        calls = []

        class Client:
            profile = SimpleNamespace(
                graph_endpoint="https://graph.microsoft.com",
            )

            def get_paginated(self, url, tenant_id, **kwargs):
                calls.append((url, tenant_id, kwargs))
                retained = [
                    item
                    for item in records
                    if kwargs["item_filter"](item)
                ]
                return PagedResult(
                    items=retained,
                    pages=2,
                    complete=True,
                    requests=[url, f"{url}?page=2"],
                )

        self.collector.client = Client()
        self.collector.snapshot = self.collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        result = self.collector._collect_graph_registration_report(
            "https://graph.microsoft.com",
            "/tenants/tenant",
            [target_one, target_two],
        )

        self.assertTrue(result)
        self.assertEqual(1, len(calls))
        self.assertNotIn("$filter", calls[0][0])
        self.assertTrue(calls[0][2]["require_item_key"])
        self.assertTrue(calls[0][2]["strict_next_link"])
        registrations = self.collector.snapshot["graph"][
            "registrations"
        ]
        self.assertEqual(
            {target_one, target_two},
            {item["id"] for item in registrations},
        )
        serialized = json.dumps(registrations)
        self.assertNotIn("unrelated", serialized.lower())
        self.assertNotIn("userPrincipalName", serialized)
        self.assertNotIn("userDisplayName", serialized)
        report = self.collector.snapshot["graph"][
            "registration_report"
        ]
        self.assertEqual([target_one], report["valid_target_user_ids"])
        self.assertEqual(
            [target_two],
            report["invalid_target_user_ids"],
        )
        self.assertEqual([], report["unreturned_target_user_ids"])

    def test_graph_registration_partial_preserves_match_and_records_one_safe_gap(self) -> None:
        target_one = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        target_two = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

        class Client:
            profile = SimpleNamespace(
                graph_endpoint="https://graph.microsoft.com",
            )

            def get_paginated(self, url, tenant_id, **kwargs):
                return PagedResult(
                    items=[
                        {
                            "id": target_one,
                            "isMfaRegistered": True,
                            "isMfaCapable": True,
                            "methodsRegistered": ["mobilePhone"],
                        }
                    ],
                    pages=2,
                    complete=False,
                    requests=[url, f"{url}?page=2"],
                    error="sensitive raw Graph response",
                    error_code="UnknownError",
                    error_status=403,
                )

        self.collector.client = Client()
        self.collector.snapshot = self.collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        result = self.collector._collect_graph_registration_report(
            "https://graph.microsoft.com",
            "/tenants/tenant",
            [target_one, target_two],
        )

        self.assertTrue(result)
        self.assertEqual(
            [target_one],
            [
                item["id"]
                for item in self.collector.snapshot["graph"][
                    "registrations"
                ]
            ],
        )
        gaps = [
            gap
            for gap in self.collector.snapshot["coverage_gaps"]
            if gap["component"] == "Graph Authentication Registration"
        ]
        self.assertEqual(1, len(gaps))
        self.assertEqual("UnknownError", gaps[0]["error_code"])
        self.assertNotIn("sensitive raw", gaps[0]["reason"])
        report = self.collector.snapshot["graph"][
            "registration_report"
        ]
        self.assertEqual("PARTIAL", report["state"])
        self.assertEqual(
            [target_two],
            report["unreturned_target_user_ids"],
        )

    def test_graph_registration_failure_is_one_tenant_gap(self) -> None:
        target = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

        class Client:
            profile = SimpleNamespace(
                graph_endpoint="https://graph.microsoft.com",
            )

            def get_paginated(self, url, tenant_id, **kwargs):
                raise AzureRequestError(
                    "sensitive Graph response",
                    status=403,
                    code="UnknownError",
                )

        self.collector.client = Client()
        self.collector.snapshot = self.collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        result = self.collector._collect_graph_registration_report(
            "https://graph.microsoft.com",
            "/tenants/tenant",
            [target],
        )

        self.assertTrue(result)
        self.assertIsNone(
            self.collector.snapshot["graph"]["registrations"]
        )
        gaps = [
            gap
            for gap in self.collector.snapshot["coverage_gaps"]
            if gap["component"] == "Graph Authentication Registration"
        ]
        self.assertEqual(1, len(gaps))
        self.assertEqual("/tenants/tenant", gaps[0]["scope"])
        self.assertEqual("UnknownError", gaps[0]["error_code"])
        self.assertNotIn("sensitive Graph response", gaps[0]["reason"])

    def test_graph_registration_cli_failure_marks_signins_unavailable(self) -> None:
        target = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

        class Client:
            def get_paginated(self, url, tenant_id, **kwargs):
                raise AzureCliError("private CLI text")

        self.collector.client = Client()
        self.collector.snapshot = self.collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        result = self.collector._collect_graph_registration_report(
            "https://graph.microsoft.com",
            "/tenants/tenant",
            [target],
        )
        self.assertFalse(result)
        self.assertIsNone(self.collector.snapshot["graph"]["sign_ins"])
        gaps = self.collector.snapshot["coverage_gaps"]
        self.assertEqual(1, len(gaps))
        self.assertNotIn("private CLI text", gaps[0]["reason"])

    def test_graph_registration_skips_when_no_privileged_targets(self) -> None:
        class Client:
            def get_paginated(self, *args, **kwargs):
                raise AssertionError("registration report should not run")

        self.collector.client = Client()
        self.collector.snapshot = self.collector._new_snapshot(
            active_tenant="tenant",
            cloud_name="AzureCloud",
            generated_at="2026-12-17T00:00:00Z",
            subscriptions=[],
            selectors=[],
            cli_candidates=[],
        )
        result = self.collector._collect_graph_registration_report(
            "https://graph.microsoft.com",
            "/tenants/tenant",
            [],
        )
        self.assertTrue(result)
        self.assertEqual([], self.collector.snapshot["sources"])
        self.assertEqual([], self.collector.snapshot["coverage_gaps"])

    def test_graph_cli_token_failure_does_not_abort_azure_snapshot(self) -> None:
        subscription_id = "11111111-1111-1111-1111-111111111111"
        subscription = {
            "id": subscription_id,
            "name": "Synthetic",
            "state": "Enabled",
            "tenantId": "tenant",
        }

        class Cli:
            def run_json(self, args):
                if args == ["account", "show"]:
                    return {
                        "tenantId": "tenant", "id": subscription_id,
                        "tenantDisplayName": "Example directory", "environmentName": "AzureCloud",
                    }
                if args == ["account", "list", "--all"]:
                    return [subscription]
                raise AssertionError(args)

            def active_cloud(self):
                return SimpleNamespace(
                    name="AzureCloud",
                    resource_manager="https://management.azure.com",
                    graph_endpoint="https://graph.microsoft.com",
                    graph_resource="https://graph.microsoft.com",
                    log_analytics_endpoint="https://api.loganalytics.io",
                    log_analytics_resource="https://api.loganalytics.io",
                    allowed_hosts={
                        "management.azure.com",
                        "graph.microsoft.com",
                        "api.loganalytics.io",
                    },
                    audience_for_url=lambda url: "https://graph.microsoft.com",
                )

        class Collector(LiveAzureCollector):
            def _confirm_subscriptions(self, subscriptions):
                return subscriptions

            def _collect_management_groups(self):
                return None

            def _collect_inventory(self, subscription_ids, *, merge=False):
                return None

            def _collect_linked_route_diagnostics(self, subscription_ids):
                return None

            def _collect_foundry_observability(self, subscription_ids):
                return None

            def _collect_entra_diagnostics(self):
                return None

            def _collect_rbac(self):
                return None

            def _collect_pim(self):
                return None

            def _collect_policy(self):
                return None

            def _collect_cost_monitor_defender(self):
                return None

            def _collect_sentinel(self):
                return None

            def _collect_ai_details(self):
                return None

            def _collect_graph(self):
                raise AzureCliError("sensitive CLI detail")

        collector = Collector(
            progress=ProgressReporter(stream=io.StringIO()),
            cli=Cli(),
            include_graph=True,
        )
        snapshot = collector.collect()

        self.assertEqual("Example directory", snapshot["metadata"]["tenant_name"])
        self.assertEqual(1, len(snapshot["subscriptions"]))
        gaps = [
            gap
            for gap in snapshot["coverage_gaps"]
            if gap["component"] == "Microsoft Graph Session"
        ]
        self.assertEqual(1, len(gaps))
        self.assertEqual(
            "GRAPH_TOKEN_UNAVAILABLE",
            gaps[0]["error_code"],
        )
        self.assertNotIn("sensitive CLI detail", gaps[0]["reason"])
        self.assertEqual("PARTIAL", snapshot["metadata"]["scan_state"])


if __name__ == "__main__":
    unittest.main()
