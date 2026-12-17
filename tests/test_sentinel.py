import copy
import unittest
from pathlib import Path

from aixsec.collectors import _sanitize_sentinel_rule
from aixsec.evaluate import evaluate_snapshot
from aixsec.assessment.evaluate import (
    _enabled_log_destinations,
    _has_gap,
    _matching_ingestion_rows,
)
from aixsec.models import ControlStatus
from aixsec.scanner import load_fixture


FIXTURE = Path(__file__).resolve().parents[1] / "samples" / "synthetic-input.json"
WORKSPACE_ID = (
    "/subscriptions/11111111-1111-1111-1111-111111111111/"
    "resourceGroups/rg-monitor/providers/Microsoft.OperationalInsights/workspaces/security"
)


class SentinelTests(unittest.TestCase):
    def setUp(self) -> None:
        self.snapshot = load_fixture(FIXTURE)

    def _find(self, title_fragment: str):
        report = evaluate_snapshot(self.snapshot)
        matches = [
            item
            for item in report.findings
            if title_fragment.lower() in item.title.lower()
        ]
        self.assertTrue(matches, title_fragment)
        return matches[0]

    def test_healthy_scheduled_rule_passes_configuration_health_and_data(self) -> None:
        finding = self._find("SYNTHETIC Privileged role changes")
        self.assertEqual(ControlStatus.PASS, finding.status)

    def test_rule_lookback_gap_fails(self) -> None:
        finding = self._find("lookback gap")
        self.assertEqual(ControlStatus.FAIL, finding.status)
        evidence = finding.evidence[0].data
        self.assertIn(
            "Query period is shorter than query frequency and creates a schedule gap.",
            evidence["evaluation_reasons"],
        )

    def test_disabled_rule_fails(self) -> None:
        finding = self._find("SYNTHETIC Abnormal AI cost")
        self.assertEqual(ControlStatus.FAIL, finding.status)

    def test_failed_nrt_rule_is_separate_and_fails(self) -> None:
        finding = self._find("SYNTHETIC NRT risky identity")
        self.assertEqual(ControlStatus.FAIL, finding.status)
        self.assertIn("nrt", finding.tags)

    def test_shared_workspace_does_not_credit_wrong_source(self) -> None:
        finding = self._find("Diagnostic route ingestion: search-with-private-endpoint")
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertIn("no aggregate row matched this source ID", finding.evidence[0].summary)

    def test_multi_category_route_reports_unverified_categories(self) -> None:
        finding = self._find("Diagnostic route ingestion: foundry-private")
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        evidence = finding.evidence[0].data
        self.assertEqual(["Audit"], evidence["matched_enabled_categories"])
        self.assertEqual(
            ["AzureOpenAIRequestUsage"],
            evidence["unverified_enabled_categories"],
        )

    def test_skipped_generic_resource_log_table_keeps_route_unknown(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["ingestion_skipped_tables"][WORKSPACE_ID] = [
            {
                "name": "AzureDiagnostics",
                "plan": "Basic",
                "reason": "Billed search not issued.",
            }
        ]
        finding = self._find("Diagnostic route ingestion: foundry-private")
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertEqual(
            ["azurediagnostics"],
            finding.evidence[0].data["route_tables_not_queried"],
        )

    def test_enabled_route_with_no_workspace_data_is_review_not_fail(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = []
        finding = self._find("Diagnostic route ingestion: foundry-private")
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertIn("quiet workload", finding.evidence[0].summary)

    def test_unattempted_workspace_query_is_unknown_not_zero(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = None
        self.snapshot["coverage_gaps"].append(
            {
                "component": "Log Analytics Aggregate Ingestion",
                "scope": WORKSPACE_ID,
                "reason": "No eligible Analytics table.",
                "error_code": "NO_ELIGIBLE_ANALYTICS_TABLES",
                "status": "UNKNOWN",
            }
        )
        finding = self._find("Diagnostic route ingestion: foundry-private")
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertIsNone(finding.evidence[0].data["matching_rows"])

    def test_missing_sentinel_health_is_unknown_not_healthy_or_broken(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = None
        finding = self._find("SYNTHETIC Privileged role changes")
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)

    def test_partial_sentinel_health_cannot_pass_connector_or_rule(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["coverage_gaps"].append(
            {
                "component": "Microsoft Sentinel Health",
                "scope": WORKSPACE_ID,
                "reason": "HTTP 200 PartialError",
                "error_code": "PartialError",
                "status": "UNKNOWN",
            }
        )
        connector = self._find("Sentinel connector configuration and health")
        rule = self._find("SYNTHETIC Privileged role changes")
        self.assertEqual(ControlStatus.UNKNOWN, connector.status)
        self.assertEqual(ControlStatus.UNKNOWN, rule.status)

    def test_partial_log_query_never_yields_route_pass(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["coverage_gaps"].append(
            {
                "component": "Log Analytics Aggregate Ingestion",
                "scope": WORKSPACE_ID,
                "reason": "HTTP 200 PartialError",
                "error_code": "PartialError",
                "status": "UNKNOWN",
            }
        )
        finding = self._find("Diagnostic route ingestion: foundry-private")
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertTrue(finding.evidence[0].data["query_partial"])
        rule = self._find("SYNTHETIC Privileged role changes")
        self.assertEqual(ControlStatus.UNKNOWN, rule.status)
        self.assertTrue(rule.evidence[0].data["ingestion_query_partial"])

    def test_inaccessible_central_workspace_is_unknown(self) -> None:
        finding = self._find("Configured diagnostic workspace was not assessed")
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)

    def test_unavailable_settings_keep_distinct_stable_finding_ids(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        route = copy.deepcopy(self.snapshot["sentinel"]["routes"][-1])
        route["setting_id"] = route["setting_id"] + "-second"
        route["enabled_category_groups"] = ["allLogs"]
        self.snapshot["sentinel"]["routes"].append(route)
        report = evaluate_snapshot(self.snapshot)
        findings = [
            item
            for item in report.findings
            if item.title.startswith(
                "Configured diagnostic workspace was not assessed"
            )
        ]
        self.assertEqual(2, len(findings))
        self.assertEqual(2, len({item.finding_id for item in findings}))

    def test_gap_scope_comparison_rejects_prefix_collisions(self) -> None:
        workspace = WORKSPACE_ID
        snapshot = {
            "coverage_gaps": [
                {
                    "component": "Log Analytics Aggregate Ingestion",
                    "scope": workspace + "2",
                }
            ]
        }
        self.assertFalse(
            _has_gap(
                snapshot,
                "Log Analytics Aggregate Ingestion",
                workspace,
            )
        )
        snapshot["coverage_gaps"].append(
            {
                "component": "Log Analytics Aggregate Ingestion",
                "scope": workspace.upper() + "/",
            }
        )
        self.assertTrue(
            _has_gap(
                snapshot,
                "Log Analytics Aggregate Ingestion",
                workspace,
            )
        )

    def test_partial_diagnostics_for_exact_source_prevents_route_pass(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        source_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/"
            "accounts/foundry-private"
        )
        self.snapshot["coverage_gaps"].append(
            {
                "component": "AI Resource Diagnostic Settings",
                "scope": source_id,
                "reason": "page 2 denied",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )
        finding = self._find("Diagnostic route ingestion: foundry-private")
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertTrue(
            finding.evidence[0].data["diagnostic_settings_partial"]
        )

    def test_log_analytics_checks_continue_without_sentinel_onboarding(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["onboarding"][WORKSPACE_ID] = []
        report = evaluate_snapshot(self.snapshot)
        titles = {finding.title for finding in report.findings}
        self.assertTrue(
            any(title.startswith("Diagnostic route ingestion:") for title in titles)
        )
        self.assertIn(
            "Security table plan and retention: security",
            titles,
        )
        self.assertIn(
            "Downstream log export rule: synthetic-security-export",
            titles,
        )
        self.assertFalse(
            any(
                finding.control == "Sentinel analytics"
                for finding in report.findings
            )
        )

    def test_short_table_retention_is_review(self) -> None:
        finding = self._find("Security table plan and retention")
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertIn(
            "AuditLogs",
            finding.evidence[0].data["tables_below_advisory_total_retention"],
        )

    def test_synthetic_table_plans_use_supported_examples(self) -> None:
        plans = {
            table["name"]: table["properties"]["plan"]
            for table in self.snapshot["sentinel"]["tables"][WORKSPACE_ID]
        }
        self.assertEqual("Analytics", plans["AuditLogs"])
        self.assertEqual("Analytics", plans["AmlOnlineEndpointTrafficLog"])
        self.assertEqual("Basic", plans["ApiManagementGatewayLogs"])
        self.assertEqual("Auxiliary", plans["ApiManagementGatewayLlmLog"])

    def test_missing_table_retention_fields_are_unknown_not_inferred(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["tables"][WORKSPACE_ID][0]["properties"].pop(
            "totalRetentionInDays",
            None,
        )
        finding = self._find("Security table plan and retention")
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        table = next(
            item
            for item in finding.evidence[0].data["table_retention"]
            if item["name"] == "AzureDiagnostics"
        )
        self.assertEqual("not_reported", table["total_retention_setting_state"])
        self.assertIsNone(table["effective_total_retention_days"])

    def test_partial_table_pages_are_unknown(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["coverage_gaps"].append(
            {
                "component": "Log Analytics Tables",
                "scope": WORKSPACE_ID,
                "reason": "page 2 denied",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )
        finding = self._find("Security table plan and retention")
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertTrue(finding.evidence[0].data["table_collection_partial"])

    def test_retention_default_flags_are_preserved_with_effective_values(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        properties = self.snapshot["sentinel"]["tables"][WORKSPACE_ID][0][
            "properties"
        ]
        properties["retentionInDaysAsDefault"] = True
        properties["totalRetentionInDaysAsDefault"] = False
        finding = self._find("Security table plan and retention")
        table = next(
            item
            for item in finding.evidence[0].data["table_retention"]
            if item["name"] == "AzureDiagnostics"
        )
        self.assertTrue(table["retention_in_days_as_default"])
        self.assertEqual(
            "workspace_default_effective",
            table["analytics_retention_setting_state"],
        )

    def test_resource_route_rejects_activity_and_wrong_category_cross_credit(self) -> None:
        source_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/Microsoft.ApiManagement/service/gateway"
        )
        rows = [
            {
                "SourceTable": "AzureActivity",
                "SourceResourceId": source_id,
                "EventCategory": "Administrative",
            },
            {
                "SourceTable": "AzureDiagnostics",
                "SourceResourceId": source_id,
                "EventCategory": "Other",
            },
            {
                "SourceTable": "ApiManagementGatewayLlmLog",
                "SourceResourceId": source_id,
                "EventCategory": "",
            },
        ]
        matched = _matching_ingestion_rows(
            source_id,
            rows,
            route={"enabled_categories": ["GatewayLlmLogs"]},
        )
        self.assertEqual(["ApiManagementGatewayLlmLog"], [row["SourceTable"] for row in matched])

    def test_activity_route_requires_exact_subscription_evidence(self) -> None:
        source_id = "/subscriptions/11111111-1111-1111-1111-111111111111"
        rows = [
            {
                "SourceTable": "AzureActivity",
                "SourceSubscriptionId": "",
                "SubscriptionId": "",
            },
            {
                "SourceTable": "AzureActivity",
                "SourceSubscriptionId": "11111111-1111-1111-1111-111111111111-extra",
            },
            {
                "SourceTable": "AzureActivity",
                "SourceSubscriptionId": "11111111-1111-1111-1111-111111111111",
            },
        ]
        matched = _matching_ingestion_rows(source_id, rows)
        self.assertEqual(1, len(matched))

    def test_direct_diagnostic_route_reports_every_enabled_log_destination(self) -> None:
        destinations = _enabled_log_destinations(
            [
                {
                    "id": "setting",
                    "properties": {
                        "workspaceId": "/subscriptions/one/workspaces/logs",
                        "storageAccountId": "/subscriptions/one/storage/archive",
                        "eventHubAuthorizationRuleId": "/subscriptions/one/eventhubs/rule",
                        "logs": [{"category": "Audit", "enabled": True}],
                        "metrics": [{"category": "AllMetrics", "enabled": True}],
                    },
                }
            ]
        )
        self.assertEqual(3, len(destinations))
        self.assertEqual(
            {
                "Log Analytics workspace",
                "Storage account",
                "Event Hub authorization rule",
            },
            {item["destination_type"] for item in destinations},
        )

    def test_export_rule_metrics_distinguish_success_failure_and_unknown(self) -> None:
        success = self._find("Downstream log export rule: synthetic-security-export")
        self.assertEqual(ControlStatus.PASS, success.status)
        self.assertGreater(success.evidence[0].data["records_exported"], 0)

        self.snapshot = copy.deepcopy(self.snapshot)
        metrics = self.snapshot["sentinel"]["export_metrics"][WORKSPACE_ID]
        rule_id = next(iter(metrics))
        metrics[rule_id]["metrics"]["ExportFailed"]["total"] = 2
        failed = self._find("Downstream log export rule: synthetic-security-export")
        self.assertEqual(ControlStatus.FAIL, failed.status)

        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["export_metrics"][WORKSPACE_ID][rule_id] = None
        unknown = self._find("Downstream log export rule: synthetic-security-export")
        self.assertEqual(ControlStatus.UNKNOWN, unknown.status)

        self.snapshot = load_fixture(FIXTURE)
        metrics = self.snapshot["sentinel"]["export_metrics"][WORKSPACE_ID][rule_id]
        metrics["metrics"].pop("ExportFailed")
        missing_failures = self._find(
            "Downstream log export rule: synthetic-security-export"
        )
        self.assertEqual(ControlStatus.UNKNOWN, missing_failures.status)

        self.snapshot = load_fixture(FIXTURE)
        metrics = self.snapshot["sentinel"]["export_metrics"][WORKSPACE_ID][rule_id]
        metrics["complete"] = False
        metrics["error_code"] = "PartialError"
        partial_metrics = self._find(
            "Downstream log export rule: synthetic-security-export"
        )
        self.assertEqual(ControlStatus.UNKNOWN, partial_metrics.status)

        self.snapshot = load_fixture(FIXTURE)
        metrics = self.snapshot["sentinel"]["export_metrics"][WORKSPACE_ID][rule_id]
        metrics["complete"] = True
        metrics["metrics"]["BytesExported"]["data_present"] = False
        metrics["metrics"]["BytesExported"]["total"] = None
        missing_byte_samples = self._find(
            "Downstream log export rule: synthetic-security-export"
        )
        self.assertNotEqual(ControlStatus.PASS, missing_byte_samples.status)
        self.assertFalse(
            missing_byte_samples.evidence[0].data["metrics_complete"]
        )

        self.snapshot = load_fixture(FIXTURE)
        metrics = self.snapshot["sentinel"]["export_metrics"][WORKSPACE_ID][rule_id]
        metrics["complete"] = True
        metrics["metrics"]["BytesExported"]["data_present"] = False
        metrics["metrics"]["BytesExported"]["total"] = None
        metrics["metrics"]["ExportFailed"]["total"] = 2
        failed_with_partial_metrics = self._find(
            "Downstream log export rule: synthetic-security-export"
        )
        self.assertEqual(ControlStatus.FAIL, failed_with_partial_metrics.status)

    def test_defender_free_ai_plan_is_failure(self) -> None:
        finding = self._find("Defender CSPM and AI threat-protection plans")
        self.assertEqual(ControlStatus.FAIL, finding.status)

    def test_key_access_and_linked_vault_are_explicit_failures(self) -> None:
        key_finding = self._find("Key-access posture: aoai-public")
        vault_finding = self._find("Linked vault posture: synthetic-ml-vault")
        self.assertEqual(ControlStatus.FAIL, key_finding.status)
        self.assertEqual(ControlStatus.FAIL, vault_finding.status)
        self.assertFalse(key_finding.evidence[0].data["key_values_accessed_by_scanner"])

    def test_explicit_not_actions_remove_key_permission_inference(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        role_id = "/providers/Microsoft.Authorization/roleDefinitions/no-key-wildcard"
        self.snapshot["role_definitions"] = {
            role_id.lower(): {
                "id": role_id,
                "properties": {
                    "roleName": "SYNTHETIC wildcard without key operations",
                    "permissions": [
                        {
                            "actions": ["*"],
                            "notActions": [
                                "Microsoft.CognitiveServices/accounts/listKeys/action",
                                "Microsoft.CognitiveServices/accounts/regenerateKey/action"
                            ],
                            "dataActions": [],
                            "notDataActions": []
                        }
                    ]
                }
            }
        }
        self.snapshot["role_assignments"] = [
            {
                "id": "/subscriptions/11111111-1111-1111-1111-111111111111/providers/Microsoft.Authorization/roleAssignments/no-key",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "synthetic-principal",
                    "principalType": "ServicePrincipal",
                    "scope": "/subscriptions/11111111-1111-1111-1111-111111111111"
                },
                "observedAtScopes": [
                    "/subscriptions/11111111-1111-1111-1111-111111111111"
                ]
            }
        ]
        finding = self._find("Key-access posture: aoai-public")
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertFalse(
            finding.evidence[0].data["permission_may_permit_key_access"]
        )

    def test_sentinel_rule_query_and_connector_secrets_are_redacted(self) -> None:
        sanitized = _sanitize_sentinel_rule(
            {
                "name": "rule",
                "properties": {
                    "query": "SensitiveTable | take 10",
                    "apiToken": "secret-value",
                    "displayName": "Synthetic"
                }
            }
        )
        self.assertNotIn("query", sanitized["properties"])
        self.assertEqual("<redacted>", sanitized["properties"]["apiToken"])


if __name__ == "__main__":
    unittest.main()
