from __future__ import annotations

import io
import json
import os
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from aixsec import __version__
from aixsec.collectors import LiveAzureCollector
from aixsec.collection.azure import (
    FOUNDRY_CONNECTION_QUERY,
    _app_insights_ingestion_query,
    _entra_ingestion_query,
    _parse_workspace_resource_id,
    _sanitize_app_insights_component,
    _sanitize_foundry_app_insights_connection,
    _sanitize_pim_policy_assignment,
    _sentinel_health_query,
    _summarize_export_metrics,
)
from aixsec.progress import ProgressReporter
from aixsec.transport import AzureCliError, AzureRequestError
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

    def _get(self, component, scope, url):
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

    def _paged(self, component, scope, url, **kwargs):
        if component == "Microsoft Sentinel Onboarding":
            return PagedResult(
                items=[{"name": "default"}] if self.onboarded else [],
                pages=1,
                complete=True,
            )
        if component == "Log Analytics Tables":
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

    def _get(self, component, scope, url):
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
        deny_subscription_categories=False,
    ):
        super().__init__(
            progress=ProgressReporter(stream=stream),
            include_graph=False,
            workers=4,
        )
        self.tenant_id = "tenant"
        self.deny_categories = deny_categories
        self.deny_subscription_categories = (
            deny_subscription_categories
        )
        self.paged_calls = []
        self.client = SimpleNamespace(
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
        if (
            component == "Subscription Diagnostic Settings Categories"
            and self.deny_subscription_categories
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

    def _get(self, component, scope, url):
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


class ConcurrencyTests(unittest.TestCase):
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
        deny_subscription_categories: bool = False,
    ):
        stream = io.StringIO()
        collector = _CostCollector(
            stream,
            deny_categories=deny_categories,
            deny_subscription_categories=(
                deny_subscription_categories
            ),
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
                ["subscription"],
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
            "Inventory Resource Graph query",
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
        self.assertIn(
            "Subscription Diagnostic Settings Categories",
            [
                component
                for component, scope, _ in denied.paged_calls
                if scope == subscription_scope
            ],
        )
        self.assertEqual(
            [],
            denied.snapshot["monitor"]["diagnostic_categories"][
                subscription_scope
            ],
        )

        subscription_denied, _, _ = self._cost_collector(
            cached_categories=True,
            deny_categories=False,
            deny_subscription_categories=True,
        )
        subscription_denied._collect_cost_monitor_defender()
        self.assertIsNone(
            subscription_denied.snapshot["monitor"][
                "diagnostic_categories"
            ][subscription_scope]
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
        collector.client = SimpleNamespace(
            profile=SimpleNamespace(
                graph_endpoint="https://graph.microsoft.com"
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

            def _get(self, component, scope, url):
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

            def _get(self, component, scope, url):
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
                        "name": "new",
                        "type": "Microsoft.CognitiveServices/accounts/projects",
                    },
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
        self.assertIn('column_ifexists("AADTenantId"', entra_query)
        self.assertNotIn('column_ifexists("TenantId"', entra_query)
        self.assertIn(tenant_id, entra_query)
        self.assertIn(component_id, app_query)
        self.assertNotIn("AppGenAIContent", app_query)
        self.assertNotIn("customDimensions", app_query)
        self.assertNotIn("prompt", app_query.lower())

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
            if component == "Microsoft Entra Diagnostic Categories":
                return PagedResult(
                    items=[
                        {
                            "name": "AuditLogs",
                            "properties": {"categoryType": "Logs"},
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
                def _get(inner_self, component, scope, url):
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
            service_url = (
                "https://foundry-account.services.ai.azure.com/openai"
                "?api-version=synthetic"
                if scope == direct_apim_id
                else "https://eastus.api.cognitive.microsoft.com/"
            )
            items = [
                {
                    "properties": {
                        "serviceUrl": service_url,
                        "displayName": "must-not-be-retained",
                    }
                }
            ]
            if scope == shared_apim_id:
                items.append(
                    {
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

        self.collector._collect_apim_relationships()

        relationships = self.collector.snapshot["apim"]["relationships"]
        direct = relationships[direct_apim_id.lower()]
        shared = relationships[shared_apim_id.lower()]
        self.assertEqual(
            "DIRECT_AI_BACKEND_OBSERVED",
            direct["relationship_state"],
        )
        self.assertEqual([unique_ai_id], direct["matched_resource_ids"])
        self.assertEqual("UNRESOLVED", shared["relationship_state"])
        serialized = json.dumps(relationships)
        self.assertNotIn("api-version=synthetic", serialized)
        self.assertNotIn("must-not-be-retained", serialized)
        self.assertNotIn(project_id, serialized)
        self.assertNotIn(ml_id, serialized)
        self.assertNotIn(translator_ai_id, serialized)
        self.assertTrue(all("/apis" in call[2] for call in calls))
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
                    return {"tenantId": "tenant", "id": subscription_id}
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

            def _collect_inventory(self, subscription_ids):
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
