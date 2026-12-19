import copy
import json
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
        self._ensure_synthetic_query_provenance()

    def _ensure_synthetic_query_provenance(self) -> None:
        self.snapshot["sentinel"].setdefault(
            "ingestion_queried_tables",
            {},
        ).setdefault(
            WORKSPACE_ID,
            [
                "AzureActivity",
                "AzureDiagnostics",
                "AmlOnlineEndpointTrafficLog",
            ],
        )

    @staticmethod
    def _set_rule_required_data_types(
        rule,
        data_types,
    ) -> None:
        rule["properties"]["requiredDataConnectors"] = [
            {"dataTypes": list(data_types)}
        ]
        rule["properties"][
            "requiredDataConnectorsReportedByAlertRule"
        ] = True

    def _find(self, title_fragment: str):
        self._ensure_synthetic_query_provenance()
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
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertEqual(
            "UNRESOLVED",
            finding.evidence[0].data["input_attribution_state"],
        )

    def test_rule_pass_requires_exact_health_and_required_input(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        rule = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        self._set_rule_required_data_types(
            rule,
            ["AzureActivity"],
        )
        self.snapshot["sentinel"]["health"][WORKSPACE_ID][0][
            "Operation"
        ] = "Scheduled analytics rule run"
        self.snapshot["sentinel"]["health"][WORKSPACE_ID][0][
            "ResourceType"
        ] = "AlertRule"
        self.snapshot["sentinel"]["health"][WORKSPACE_ID][0][
            "EventCount"
        ] = 1
        self.snapshot["sentinel"]["health"][WORKSPACE_ID][0][
            "SuccessCount"
        ] = 1
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID].append(
            {
                "SourceTable": "AzureActivity",
                "EventCount": 1,
                "SourceSubscriptionId": (
                    "11111111-1111-1111-1111-111111111111"
                ),
            }
        )
        finding = self._find("SYNTHETIC Privileged role changes")
        self.assertEqual(ControlStatus.PASS, finding.status)
        self.assertEqual(
            "MATCHED",
            finding.evidence[0].data["input_attribution_state"],
        )

    def test_template_only_input_metadata_is_not_rule_evidence(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        rule = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        rule["properties"]["requiredDataConnectors"] = [
            {"dataTypes": ["AzureActivity"]}
        ]
        rule["properties"].pop(
            "requiredDataConnectorsReportedByAlertRule",
            None,
        )
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            {"SourceTable": "AzureActivity", "EventCount": 8}
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "AlertRule",
                "ResourceName": rule["name"],
                "ResourceId": rule["id"],
                "Operation": "Scheduled analytics rule run",
                "EventCount": 1,
                "SuccessCount": 1,
                "InformationalCount": 0,
                "FailureCount": 0,
                "UnclassifiedCount": 0,
            }
        ]

        finding = self._find("SYNTHETIC Privileged role changes")

        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertEqual(
            "UNRESOLVED",
            finding.evidence[0].data[
                "input_attribution_state"
            ],
        )
        self.assertEqual(
            ["azureactivity"],
            finding.evidence[0].data[
                "unverified_declared_data_types"
            ],
        )
        self.assertFalse(
            finding.evidence[0].data[
                "required_data_types_reported_by_alert_rule"
            ]
        )

    def test_rule_input_counts_use_strict_aggregate_contract(self) -> None:
        cases = [
            (1, ControlStatus.PASS, "MATCHED"),
            (10**30, ControlStatus.PASS, "MATCHED"),
            (0, ControlStatus.REVIEW, "NOT_OBSERVED"),
            (True, ControlStatus.UNKNOWN, "MALFORMED"),
            ("1", ControlStatus.UNKNOWN, "MALFORMED"),
            (float("inf"), ControlStatus.UNKNOWN, "MALFORMED"),
            (1.5, ControlStatus.UNKNOWN, "MALFORMED"),
            (None, ControlStatus.UNKNOWN, "MALFORMED"),
        ]
        for event_count, expected_status, expected_state in cases:
            with self.subTest(event_count=event_count):
                self.snapshot = load_fixture(FIXTURE)
                rule = self.snapshot["sentinel"]["alert_rules"][
                    WORKSPACE_ID
                ][0]
                self._set_rule_required_data_types(
                    rule,
                    ["AzureActivity"],
                )
                self.snapshot["sentinel"]["ingestion"][
                    WORKSPACE_ID
                ] = [
                    {
                        "SourceTable": "AzureActivity",
                        "EventCount": event_count,
                    }
                ]
                self.snapshot["sentinel"]["health"][
                    WORKSPACE_ID
                ] = [
                    {
                        "ResourceType": "Analytics Rule",
                        "ResourceName": rule["name"],
                        "ResourceId": rule["id"],
                        "Operation": "Scheduled analytics rule run",
                        "EventCount": 1,
                        "SuccessCount": 1,
                        "InformationalCount": 0,
                        "FailureCount": 0,
                    }
                ]

                finding = self._find(
                    "SYNTHETIC Privileged role changes"
                )

                self.assertEqual(expected_status, finding.status)
                self.assertEqual(
                    expected_state,
                    finding.evidence[0].data[
                        "input_attribution_state"
                    ],
                )

    def test_unqueried_rule_inputs_are_not_reported_missing_or_quiet(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        rule = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        self._set_rule_required_data_types(
            rule,
            ["AzureActivity"],
        )
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            {"SourceTable": "AzureActivity", "EventCount": 9}
        ]
        self.snapshot["sources"] = [
            source
            for source in self.snapshot["sources"]
            if not (
                source.get("component")
                == "Log Analytics Aggregate Ingestion"
                and source.get("scope") == WORKSPACE_ID
            )
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "Analytics Rule",
                "ResourceName": rule["name"],
                "ResourceId": rule["id"],
                "Operation": "Scheduled analytics rule run",
                "EventCount": 1,
                "SuccessCount": 1,
                "InformationalCount": 0,
                "FailureCount": 0,
            }
        ]

        finding = self._find("SYNTHETIC Privileged role changes")

        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertEqual(
            "QUERY_NOT_ATTEMPTED",
            finding.evidence[0].data[
                "input_attribution_state"
            ],
        )
        self.assertEqual(
            [],
            finding.evidence[0].data[
                "missing_required_data_types"
            ],
        )
        self.assertFalse(
            finding.evidence[0].data[
                "ingestion_query_attempted"
            ]
        )

    def test_completed_query_does_not_credit_unqueried_required_tables(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        rule = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        self._set_rule_required_data_types(
            rule,
            [
                "AzureActivity",
                "SigninLogs",
                "AmlOnlineEndpointTrafficLog",
            ],
        )
        aml_table = next(
            table
            for table in self.snapshot["sentinel"]["tables"][
                WORKSPACE_ID
            ]
            if table["name"] == "AmlOnlineEndpointTrafficLog"
        )
        aml_table["properties"]["plan"] = "Basic"
        self.snapshot["sentinel"]["ingestion_queried_tables"][
            WORKSPACE_ID
        ] = ["AzureActivity"]
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            {"SourceTable": "AzureActivity", "EventCount": 2},
            {"SourceTable": "SigninLogs", "EventCount": 3},
            {
                "SourceTable": "AmlOnlineEndpointTrafficLog",
                "EventCount": 4,
            },
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "AlertRule",
                "ResourceName": rule["name"],
                "ResourceId": rule["id"],
                "Operation": "Scheduled analytics rule run",
                "EventCount": 1,
                "SuccessCount": 1,
                "InformationalCount": 0,
                "FailureCount": 0,
                "UnclassifiedCount": 0,
            }
        ]

        finding = self._find("SYNTHETIC Privileged role changes")

        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertEqual(
            "UNQUERIED",
            finding.evidence[0].data[
                "input_attribution_state"
            ],
        )
        self.assertEqual(
            [
                "amlonlineendpointtrafficlog",
                "signinlogs",
            ],
            finding.evidence[0].data[
                "unqueried_required_data_types"
            ],
        )
        self.assertEqual(
            ["AzureActivity"],
            [
                row["SourceTable"]
                for row in finding.evidence[0].data[
                    "matching_input_rows"
                ]
            ],
        )
        self.assertEqual(
            [],
            finding.evidence[0].data[
                "missing_required_data_types"
            ],
        )

    def test_completed_query_without_table_provenance_does_not_infer_inventory(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        rule = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        self._set_rule_required_data_types(
            rule,
            ["AzureActivity"],
        )
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            {"SourceTable": "AzureActivity", "EventCount": 5}
        ]
        self.snapshot["sentinel"]["ingestion_queried_tables"][
            WORKSPACE_ID
        ] = None
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "AlertRule",
                "ResourceName": rule["name"],
                "ResourceId": rule["id"],
                "Operation": "Scheduled analytics rule run",
                "EventCount": 1,
                "SuccessCount": 1,
                "InformationalCount": 0,
                "FailureCount": 0,
                "UnclassifiedCount": 0,
            }
        ]

        finding = self._find("SYNTHETIC Privileged role changes")

        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertEqual(
            "UNQUERIED",
            finding.evidence[0].data[
                "input_attribution_state"
            ],
        )
        self.assertEqual(
            [],
            finding.evidence[0].data["queried_input_tables"],
        )
        self.assertEqual(
            ["azureactivity"],
            finding.evidence[0].data[
                "unqueried_required_data_types"
            ],
        )

    def test_similar_rule_name_and_unrelated_data_do_not_pass(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        rule = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        rule["id"] = f"{WORKSPACE_ID}/providers/Microsoft.SecurityInsights/alertRules/different"
        rule["name"] = "different"
        rule["properties"]["displayName"] = "SYNTHETIC Privileged role"
        self.snapshot["sentinel"]["alert_rules"][WORKSPACE_ID] = [
            rule
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "Analytics Rule",
                "ResourceName": "SYNTHETIC Privileged role changes",
                "ResourceId": (
                    f"{WORKSPACE_ID}/providers/"
                    "Microsoft.SecurityInsights/alertRules/original"
                ),
                "FailureCount": 0,
            }
        ]
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            {"SourceTable": "UnrelatedTable"}
        ]
        finding = self._find("SYNTHETIC Privileged role")
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertEqual(
            [],
            finding.evidence[0].data["matching_health_rows"],
        )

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
        self.assertEqual(ControlStatus.INFO, finding.status)
        self.assertIn("no matching records for OperationLogs", finding.evidence[0].summary)
        self.assertEqual("NO_EXACT_ROWS", finding.evidence[0].data["route_outcome"]["decision"])

    def test_multi_category_route_reports_unverified_categories(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            row
            for row in self.snapshot["sentinel"]["ingestion"][
                WORKSPACE_ID
            ]
            if row.get("EventCategory") != "AzureOpenAIRequestUsage"
        ]
        finding = self._find("Diagnostic route ingestion: foundry-private")
        self.assertEqual(ControlStatus.INFO, finding.status)
        evidence = finding.evidence[0].data
        self.assertEqual(
            ["Audit", "RequestResponse"],
            evidence["matched_enabled_categories"],
        )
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

    def test_route_expected_table_must_be_in_submitted_query_set(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["ingestion_queried_tables"][
            WORKSPACE_ID
        ] = ["AzureActivity"]
        finding = self._find(
            "Diagnostic route ingestion: foundry-private"
        )
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertEqual(
            ["azurediagnostics"],
            finding.evidence[0].data[
                "route_tables_not_queried"
            ],
        )
        self.assertEqual(
            ["azureactivity"],
            finding.evidence[0].data[
                "queried_route_tables"
            ],
        )

    def test_completed_route_with_no_workspace_data_is_informational(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = []
        finding = self._find("Diagnostic route ingestion: foundry-private")
        self.assertEqual(ControlStatus.INFO, finding.status)
        self.assertIn("may not have been used", finding.evidence[0].summary)
        self.assertIn("only if relevant activity was expected", finding.recommendation)

    def test_route_requires_positive_finite_event_count(self) -> None:
        source_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/"
            "Microsoft.CognitiveServices/accounts/foundry-private"
        )
        other_source_id = source_id.replace(
            "foundry-private",
            "other-source",
        )
        route = {
            "source_id": source_id,
            "workspace_id": WORKSPACE_ID,
            "setting_id": "count-check",
            "enabled_categories": ["aUdIt"],
            "enabled_category_groups": [],
            "destination_status": "INCLUDED",
        }
        cases = [
            (1, ControlStatus.PASS, 0, 0),
            (0, ControlStatus.REVIEW, 1, 0),
            (None, ControlStatus.UNKNOWN, 0, 1),
            (-1, ControlStatus.UNKNOWN, 0, 1),
            (True, ControlStatus.UNKNOWN, 0, 1),
            ("1", ControlStatus.UNKNOWN, 0, 1),
            (1.5, ControlStatus.UNKNOWN, 0, 1),
            (float("inf"), ControlStatus.UNKNOWN, 0, 1),
            (float("nan"), ControlStatus.UNKNOWN, 0, 1),
        ]
        for count, expected_status, zero_count, malformed_count in cases:
            with self.subTest(count=count):
                self.snapshot = load_fixture(FIXTURE)
                self.snapshot["sentinel"]["routes"] = [route]
                self.snapshot["sentinel"]["ingestion"][
                    WORKSPACE_ID
                ] = [
                    {
                        "SourceTable": "AzureDiagnostics",
                        "SourceResourceId": source_id,
                        "EventCategory": "AUDIT",
                        "EventCount": count,
                    },
                    {
                        "SourceTable": "AzureDiagnostics",
                        "SourceResourceId": other_source_id,
                        "EventCategory": "Audit",
                        "EventCount": 7,
                    },
                ]
                self.snapshot["sentinel"][
                    "ingestion_skipped_tables"
                ][WORKSPACE_ID] = []

                finding = self._find(
                    "Diagnostic route ingestion: foundry-private"
                )
                evidence = finding.evidence[0].data

                self.assertEqual(expected_status, finding.status)
                self.assertEqual(
                    zero_count,
                    len(evidence["zero_count_rows"]),
                )
                self.assertEqual(
                    malformed_count,
                    len(evidence["malformed_count_rows"]),
                )
                self.assertEqual(
                    1
                    + (
                        1
                        if count == 1 and count is not True
                        else 0
                    ),
                    evidence["workspace_valid_positive_row_count"],
                )

    def test_disjoint_routes_verify_independently_but_overlaps_do_not(self) -> None:
        source_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/"
            "Microsoft.CognitiveServices/accounts/foundry-private"
        )
        base_routes = [
            {
                "source_id": source_id,
                "workspace_id": WORKSPACE_ID,
                "setting_id": "audit-setting",
                "enabled_categories": ["Audit"],
                "enabled_category_groups": [],
                "destination_status": "INCLUDED",
            },
            {
                "source_id": source_id,
                "workspace_id": WORKSPACE_ID,
                "setting_id": "trace-setting",
                "enabled_categories": ["tRaCe"],
                "enabled_category_groups": [],
                "destination_status": "INCLUDED",
            },
        ]
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["routes"] = base_routes
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            {
                "SourceTable": "AzureDiagnostics",
                "SourceResourceId": source_id,
                "EventCategory": "AUDIT",
                "EventCount": 2,
            },
            {
                "SourceTable": "AzureDiagnostics",
                "SourceResourceId": source_id,
                "EventCategory": "trace",
                "EventCount": 3,
            },
        ]
        self.snapshot["sentinel"]["ingestion_skipped_tables"][
            WORKSPACE_ID
        ] = []

        report = evaluate_snapshot(self.snapshot)
        disjoint = [
            finding
            for finding in report.findings
            if finding.control == "Sentinel ingestion"
            and finding.resource_id == source_id
        ]
        self.assertEqual(2, len(disjoint))
        self.assertEqual(
            {ControlStatus.PASS},
            {finding.status for finding in disjoint},
        )
        self.assertEqual(
            {0},
            {
                finding.evidence[0].data[
                    "overlapping_route_count"
                ]
                for finding in disjoint
            },
        )

        self.snapshot["sentinel"]["routes"][1][
            "enabled_categories"
        ] = ["audit"]
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID][0]
        ]
        report = evaluate_snapshot(self.snapshot)
        overlapping = [
            finding
            for finding in report.findings
            if finding.control == "Sentinel ingestion"
            and finding.resource_id == source_id
        ]
        self.assertEqual(2, len(overlapping))
        self.assertEqual(
            {ControlStatus.REVIEW},
            {finding.status for finding in overlapping},
        )
        self.assertEqual(
            {1},
            {
                finding.evidence[0].data[
                    "overlapping_route_count"
                ]
                for finding in overlapping
            },
        )

    def test_category_group_route_never_claims_per_route_delivery(self) -> None:
        source_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/"
            "Microsoft.CognitiveServices/accounts/foundry-private"
        )
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["routes"] = [
            {
                "source_id": source_id,
                "workspace_id": WORKSPACE_ID,
                "setting_id": "all-logs",
                "enabled_categories": [],
                "enabled_category_groups": ["allLogs"],
                "destination_status": "INCLUDED",
            }
        ]
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            {
                "SourceTable": "AzureDiagnostics",
                "SourceResourceId": source_id,
                "EventCategory": "Audit",
                "EventCount": 4,
            }
        ]
        self.snapshot["sentinel"]["ingestion_skipped_tables"][
            WORKSPACE_ID
        ] = []

        finding = self._find(
            "Diagnostic route ingestion: foundry-private"
        )

        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertTrue(
            finding.evidence[0].data[
                "route_attribution_ambiguous"
            ]
        )
        self.assertFalse(
            finding.evidence[0].data["exact_category_evidence"]
        )

    def test_unattempted_workspace_query_is_unknown_not_zero(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = None
        self.snapshot["sources"] = [
            source
            for source in self.snapshot["sources"]
            if not (
                source.get("component")
                == "Log Analytics Aggregate Ingestion"
                and source.get("scope") == WORKSPACE_ID
            )
        ]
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
        self.assertEqual(
            "NOT_ATTEMPTED",
            finding.evidence[0].data["query_state"],
        )
        self.assertFalse(
            finding.evidence[0].data["query_attempted"]
        )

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

    def test_health_success_requires_completed_query_but_failure_survives(self) -> None:
        connector_id = (
            f"{WORKSPACE_ID}/providers/"
            "Microsoft.SecurityInsights/dataConnectors/exact"
        )
        query_states = [
            ("NOT_ATTEMPTED", None, None),
            ("FAILED", "AuthorizationFailed", 0),
            ("PARTIAL", "PartialError", 2),
        ]
        for expected_state, error_code, item_count in query_states:
            with self.subTest(expected_state=expected_state):
                self.snapshot = load_fixture(FIXTURE)
                rule = self.snapshot["sentinel"]["alert_rules"][
                    WORKSPACE_ID
                ][0]
                self._set_rule_required_data_types(
                    rule,
                    ["AzureActivity"],
                )
                self.snapshot["sentinel"]["ingestion"][
                    WORKSPACE_ID
                ] = [
                    {
                        "SourceTable": "AzureActivity",
                        "EventCount": 1,
                    }
                ]
                self.snapshot["sentinel"]["data_connectors"][
                    WORKSPACE_ID
                ] = [
                    {
                        "id": connector_id,
                        "name": "exact",
                        "kind": "AzureActivity",
                    }
                ]
                self.snapshot["sentinel"]["health"][
                    WORKSPACE_ID
                ] = [
                    {
                        "ResourceType": "DataConnector",
                        "ResourceName": "exact",
                        "ResourceId": connector_id,
                        "Operation": "Data fetch status change",
                        "EventCount": 1,
                        "SuccessCount": 1,
                        "InformationalCount": 0,
                        "FailureCount": 0,
                        "UnclassifiedCount": 0,
                    },
                    {
                        "ResourceType": "AlertRule",
                        "ResourceName": rule["name"],
                        "ResourceId": rule["id"],
                        "Operation": "Scheduled analytics rule run",
                        "EventCount": 1,
                        "SuccessCount": 1,
                        "InformationalCount": 0,
                        "FailureCount": 0,
                        "UnclassifiedCount": 0,
                    },
                ]
                health_sources = [
                    source
                    for source in self.snapshot["sources"]
                    if not (
                        source.get("component")
                        == "Microsoft Sentinel Health"
                        and source.get("scope") == WORKSPACE_ID
                    )
                ]
                if expected_state != "NOT_ATTEMPTED":
                    health_sources.append(
                        {
                            "component": "Microsoft Sentinel Health",
                            "scope": WORKSPACE_ID,
                            "method": "POST",
                            "url": "https://api.loganalytics.io/query",
                            "collected_at": "2026-12-17T00:00:00Z",
                            "complete": False,
                            "item_count": item_count,
                            "page_count": 1,
                            "error": error_code,
                        }
                    )
                    self.snapshot["coverage_gaps"].append(
                        {
                            "component": "Microsoft Sentinel Health",
                            "scope": WORKSPACE_ID,
                            "reason": error_code,
                            "error_code": error_code,
                            "status": "UNKNOWN",
                        }
                    )
                self.snapshot["sources"] = health_sources

                connector = self._find(
                    "Sentinel connector configuration and health"
                )
                rule_finding = self._find(
                    "SYNTHETIC Privileged role changes"
                )

                self.assertEqual(
                    ControlStatus.UNKNOWN,
                    connector.status,
                )
                self.assertEqual(
                    ControlStatus.UNKNOWN,
                    rule_finding.status,
                )
                self.assertEqual(
                    expected_state,
                    connector.evidence[0].data[
                        "health_query_state"
                    ],
                )
                self.assertEqual(
                    expected_state,
                    rule_finding.evidence[0].data[
                        "health_query_state"
                    ],
                )

        self.snapshot = load_fixture(FIXTURE)
        rule = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        self._set_rule_required_data_types(
            rule,
            ["AzureActivity"],
        )
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            {"SourceTable": "AzureActivity", "EventCount": 1}
        ]
        self.snapshot["sentinel"]["data_connectors"][
            WORKSPACE_ID
        ] = [
            {
                "id": connector_id,
                "name": "exact",
                "kind": "AzureActivity",
            }
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "DataConnector",
                "ResourceName": "exact",
                "ResourceId": connector_id,
                "Operation": "Data fetch status change",
                "Status": "Failure",
                "EventCount": 1,
                "SuccessCount": 0,
                "InformationalCount": 0,
                "FailureCount": 1,
                "UnclassifiedCount": 0,
            },
            {
                "ResourceType": "AlertRule",
                "ResourceName": rule["name"],
                "ResourceId": rule["id"],
                "Operation": "Scheduled analytics rule run",
                "Status": "Failure",
                "EventCount": 1,
                "SuccessCount": 0,
                "InformationalCount": 0,
                "FailureCount": 1,
                "UnclassifiedCount": 0,
            },
        ]
        self.snapshot["sources"] = [
            source
            for source in self.snapshot["sources"]
            if not (
                source.get("component")
                == "Microsoft Sentinel Health"
                and source.get("scope") == WORKSPACE_ID
            )
        ]

        connector = self._find(
            "Sentinel connector configuration and health"
        )
        rule_finding = self._find(
            "SYNTHETIC Privileged role changes"
        )

        self.assertEqual(ControlStatus.FAIL, connector.status)
        self.assertEqual(ControlStatus.FAIL, rule_finding.status)
        self.assertTrue(
            connector.evidence[0].data[
                "retained_failure_without_completed_query"
            ]
        )
        self.assertTrue(
            rule_finding.evidence[0].data[
                "retained_failure_without_completed_query"
            ]
        )

    def test_connector_health_requires_exact_connector_identity(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        connector_id = (
            f"{WORKSPACE_ID}/providers/"
            "Microsoft.SecurityInsights/dataConnectors/exact"
        )
        self.snapshot["sentinel"]["data_connectors"][
            WORKSPACE_ID
        ] = [
            {
                "id": connector_id,
                "name": "exact",
                "kind": "AzureActivity",
            }
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "Data Connector",
                "ResourceName": "other",
                "ResourceId": connector_id + "-other",
                "Operation": "Data fetch status change",
                "EventCount": 1,
                "SuccessCount": 1,
                "InformationalCount": 0,
                "FailureCount": 0,
            }
        ]
        finding = self._find(
            "Sentinel connector configuration and health"
        )
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.snapshot["sentinel"]["health"][WORKSPACE_ID][0][
            "ResourceName"
        ] = "exact"
        self.snapshot["sentinel"]["health"][WORKSPACE_ID][0][
            "ResourceId"
        ] = connector_id
        self.snapshot["sentinel"]["health"][WORKSPACE_ID][0][
            "ResourceType"
        ] = "DataConnector"
        finding = self._find(
            "Sentinel connector configuration and health"
        )
        self.assertEqual(ControlStatus.PASS, finding.status)

    def test_invalid_health_counts_are_unknown_but_failures_survive(self) -> None:
        connector_id = (
            f"{WORKSPACE_ID}/providers/"
            "Microsoft.SecurityInsights/dataConnectors/exact"
        )
        invalid_rows = [
            {
                "EventCount": 1,
                "SuccessCount": True,
                "InformationalCount": 0,
                "FailureCount": 0,
            },
            {
                "EventCount": 1,
                "SuccessCount": "1",
                "InformationalCount": 0,
                "FailureCount": 0,
            },
            {
                "EventCount": 1,
                "SuccessCount": float("inf"),
                "InformationalCount": 0,
                "FailureCount": 0,
            },
            {
                "EventCount": 1,
                "InformationalCount": 0,
                "FailureCount": 0,
            },
            {
                "EventCount": 1,
                "SuccessCount": 1,
                "InformationalCount": 1,
                "FailureCount": 0,
            },
        ]
        for counts in invalid_rows:
            with self.subTest(counts=counts):
                self.snapshot = load_fixture(FIXTURE)
                self.snapshot["sentinel"]["data_connectors"][
                    WORKSPACE_ID
                ] = [
                    {
                        "id": connector_id,
                        "name": "exact",
                        "kind": "AzureActivity",
                    }
                ]
                self.snapshot["sentinel"]["health"][
                    WORKSPACE_ID
                ] = [
                    {
                        "ResourceType": "Data Connector",
                        "ResourceName": "exact",
                        "ResourceId": connector_id,
                        "Operation": "Data fetch status change",
                        **counts,
                    }
                ]

                finding = self._find(
                    "Sentinel connector configuration and health"
                )

                self.assertEqual(
                    ControlStatus.UNKNOWN,
                    finding.status,
                )
                self.assertEqual(
                    1,
                    len(
                        finding.evidence[0].data[
                            "invalid_health_rows"
                        ]
                    ),
                )

        for failure_row in (
            {
                "EventCount": float("inf"),
                "SuccessCount": "invalid",
                "FailureCount": 1,
            },
            {
                "Status": "Failure",
                "EventCount": "invalid",
                "SuccessCount": True,
                "FailureCount": False,
            },
        ):
            with self.subTest(failure_row=failure_row):
                self.snapshot = load_fixture(FIXTURE)
                self.snapshot["sentinel"]["data_connectors"][
                    WORKSPACE_ID
                ] = [
                    {
                        "id": connector_id,
                        "name": "exact",
                        "kind": "AzureActivity",
                    }
                ]
                self.snapshot["sentinel"]["health"][
                    WORKSPACE_ID
                ] = [
                    {
                        "ResourceType": "Data Connector",
                        "ResourceName": "exact",
                        "ResourceId": connector_id,
                        "Operation": "Data fetch status change",
                        **failure_row,
                    }
                ]

                finding = self._find(
                    "Sentinel connector configuration and health"
                )

                self.assertEqual(ControlStatus.FAIL, finding.status)
                self.assertGreater(
                    finding.evidence[0].data[
                        "health_failure_count"
                    ],
                    0,
                )

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["sentinel"]["data_connectors"][
            WORKSPACE_ID
        ] = [
            {
                "id": connector_id,
                "name": "exact",
                "kind": "AzureActivity",
            }
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            "malformed",
            {
                "ResourceType": "Data connector",
                "ResourceName": "exact",
                "ResourceId": connector_id,
                "Operation": "Data fetch status change",
                "EventCount": 1,
                "SuccessCount": 1,
                "InformationalCount": 0,
                "FailureCount": 0,
                "UnclassifiedCount": 0,
            },
        ]
        malformed = self._find(
            "Sentinel connector configuration and health"
        )
        self.assertEqual(ControlStatus.UNKNOWN, malformed.status)
        self.assertEqual(
            1,
            malformed.evidence[0].data[
                "malformed_health_record_count"
            ],
        )

    def test_warning_partial_success_and_blank_health_are_inconclusive(self) -> None:
        connector_id = (
            f"{WORKSPACE_ID}/providers/"
            "Microsoft.SecurityInsights/dataConnectors/exact"
        )
        for status in ("Warning", "Partial Success", ""):
            with self.subTest(status=status):
                self.snapshot = load_fixture(FIXTURE)
                self.snapshot["sentinel"]["data_connectors"][
                    WORKSPACE_ID
                ] = [
                    {
                        "id": connector_id,
                        "name": "exact",
                        "kind": "AzureActivity",
                    }
                ]
                self.snapshot["sentinel"]["health"][
                    WORKSPACE_ID
                ] = [
                    {
                        "ResourceType": "Data connector",
                        "ResourceName": "exact",
                        "ResourceId": connector_id,
                        "Operation": "Data fetch status change",
                        "Status": status,
                        "EventCount": 1,
                        "SuccessCount": 0,
                        "InformationalCount": 0,
                        "FailureCount": 0,
                        "UnclassifiedCount": 1,
                    }
                ]

                finding = self._find(
                    "Sentinel connector configuration and health"
                )

                self.assertEqual(ControlStatus.REVIEW, finding.status)
                self.assertEqual(
                    0,
                    finding.evidence[0].data[
                        "health_failure_count"
                    ],
                )

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["sentinel"]["data_connectors"][
            WORKSPACE_ID
        ] = [
            {
                "id": connector_id,
                "name": "exact",
                "kind": "AzureActivity",
            }
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "Data connector",
                "ResourceName": "exact",
                "ResourceId": connector_id,
                "Operation": "Data fetch status change",
                "Status": "Warning",
                "EventCount": 1,
                "SuccessCount": 0,
                "InformationalCount": 0,
                "FailureCount": 1,
                "UnclassifiedCount": 0,
            }
        ]
        contradictory = self._find(
            "Sentinel connector configuration and health"
        )
        self.assertEqual(ControlStatus.UNKNOWN, contradictory.status)
        self.assertEqual(
            0,
            contradictory.evidence[0].data[
                "health_failure_count"
            ],
        )

    def test_conflicting_health_id_cannot_fallback_to_same_name(
        self,
    ) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        rule = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        self._set_rule_required_data_types(
            rule,
            ["AzureActivity"],
        )
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID].append(
            {"SourceTable": "AzureActivity", "EventCount": 1}
        )
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "Analytics Rule",
                "ResourceName": rule["name"],
                "ResourceId": (
                    f"{WORKSPACE_ID}/providers/"
                    "Microsoft.SecurityInsights/alertRules/other"
                ),
                "Operation": "Scheduled analytics rule run",
                "EventCount": 1,
                "SuccessCount": 1,
                "InformationalCount": 0,
                "FailureCount": 0,
            }
        ]
        finding = self._find("SYNTHETIC Privileged role changes")
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertEqual(
            [],
            finding.evidence[0].data["matching_health_rows"],
        )

    def test_name_only_health_does_not_match_duplicate_rule_names(
        self,
    ) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        base = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        rules = []
        for suffix in ("one", "two"):
            rule = copy.deepcopy(base)
            rule["id"] = (
                f"{WORKSPACE_ID}/providers/"
                "Microsoft.SecurityInsights/alertRules/"
                f"{suffix}"
            )
            rule["name"] = suffix
            rule["properties"]["displayName"] = "Duplicate display"
            self._set_rule_required_data_types(
                rule,
                ["AzureActivity"],
            )
            rules.append(rule)
        self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ] = rules
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            {"SourceTable": "AzureActivity", "EventCount": 1}
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "Analytics Rule",
                "ResourceName": "Duplicate display",
                "Operation": "Scheduled analytics rule run",
                "Status": "Success",
                "EventCount": 1,
                "SuccessCount": 1,
                "InformationalCount": 0,
                "FailureCount": 0,
            }
        ]
        findings = [
            item
            for item in evaluate_snapshot(self.snapshot).findings
            if item.control == "Sentinel analytics"
            and item.resource_id in {rule["id"] for rule in rules}
        ]
        self.assertEqual(2, len(findings))
        for finding in findings:
            self.assertEqual(ControlStatus.REVIEW, finding.status)
            self.assertEqual(
                [],
                finding.evidence[0].data[
                    "matching_health_rows"
                ],
            )

    def test_unsupported_health_operation_is_not_credited(
        self,
    ) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        rule = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        self._set_rule_required_data_types(
            rule,
            ["AzureActivity"],
        )
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            {"SourceTable": "AzureActivity", "EventCount": 1}
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "Analytics Rule",
                "ResourceName": rule["name"],
                "ResourceId": rule["id"],
                "Operation": "scheduled query execution",
                "Status": "Success",
                "EventCount": 1,
                "SuccessCount": 1,
                "InformationalCount": 0,
                "FailureCount": 0,
            }
        ]
        finding = self._find("SYNTHETIC Privileged role changes")
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertEqual(
            [],
            finding.evidence[0].data["matching_health_rows"],
        )

        connector_id = (
            f"{WORKSPACE_ID}/providers/"
            "Microsoft.SecurityInsights/dataConnectors/exact"
        )
        self.snapshot["sentinel"]["data_connectors"][
            WORKSPACE_ID
        ] = [
            {
                "id": connector_id,
                "name": "exact",
                "kind": "AzureActivity",
            }
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "Data Connector",
                "ResourceName": "exact",
                "ResourceId": connector_id,
                "Operation": "data fetch",
                "Status": "Success",
                "EventCount": 1,
                "SuccessCount": 1,
                "FailureCount": 0,
            }
        ]
        connector = self._find(
            "Sentinel connector configuration and health"
        )
        self.assertEqual(ControlStatus.REVIEW, connector.status)
        self.assertEqual(
            0,
            connector.evidence[0].data["health_row_count"],
        )

    def test_failure_summary_and_partial_inputs_do_not_pass(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        rule = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        self._set_rule_required_data_types(
            rule,
            ["AzureActivity", "SecurityEvent"],
        )
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            {"SourceTable": "AzureActivity", "EventCount": 1}
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "Analytics Rule",
                "ResourceName": rule["name"],
                "ResourceId": rule["id"],
                "Operation": "Scheduled analytics rule run",
                "Status": "Success",
                "EventCount": 1,
                "SuccessCount": 1,
                "InformationalCount": 0,
                "FailureCount": 0,
            }
        ]
        finding = self._find("SYNTHETIC Privileged role changes")
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertEqual(
            [],
            finding.evidence[0].data[
                "missing_required_data_types"
            ],
        )
        self.assertEqual(
            ["securityevent"],
            finding.evidence[0].data[
                "unqueried_required_data_types"
            ],
        )

        connector_id = (
            f"{WORKSPACE_ID}/providers/"
            "Microsoft.SecurityInsights/dataConnectors/exact"
        )
        self.snapshot["sentinel"]["data_connectors"][
            WORKSPACE_ID
        ] = [
            {
                "id": connector_id,
                "name": "exact",
                "kind": "AzureActivity",
            }
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "Data Connector",
                "ResourceName": "exact",
                "ResourceId": connector_id,
                "Operation": "Data fetch failure summary",
                "Status": "Informational",
                "EventCount": 1,
                "FailureCount": 0,
            }
        ]
        connector = self._find(
            "Sentinel connector configuration and health"
        )
        self.assertEqual(ControlStatus.FAIL, connector.status)
        self.assertEqual(
            1,
            connector.evidence[0].data["health_failure_count"],
        )

    def test_schedule_warning_prevents_rule_pass(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        rule = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        rule["properties"]["queryFrequency"] = "PT5M"
        rule["properties"]["queryPeriod"] = "PT7M"
        self._set_rule_required_data_types(
            rule,
            ["AzureActivity"],
        )
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID].append(
            {"SourceTable": "AzureActivity", "EventCount": 1}
        )
        self.snapshot["sentinel"]["health"][WORKSPACE_ID][0][
            "Operation"
        ] = "Scheduled analytics rule run"
        self.snapshot["sentinel"]["health"][WORKSPACE_ID][0][
            "SuccessCount"
        ] = 1
        self.snapshot["sentinel"]["health"][WORKSPACE_ID][0][
            "EventCount"
        ] = 1
        self.snapshot["sentinel"]["health"][WORKSPACE_ID][0][
            "InformationalCount"
        ] = 0
        self.snapshot["sentinel"]["health"][WORKSPACE_ID][0][
            "FailureCount"
        ] = 0
        finding = self._find("SYNTHETIC Privileged role changes")
        self.assertEqual(ControlStatus.REVIEW, finding.status)

    def test_missing_connectors_and_unsupported_rule_kind_are_unknown_or_review(
        self,
    ) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["data_connectors"][
            WORKSPACE_ID
        ] = None
        connector = self._find(
            "Sentinel connector configuration and health"
        )
        self.assertEqual(ControlStatus.UNKNOWN, connector.status)
        self.assertEqual(
            [],
            connector.evidence[0].data[
                "connector_health_attribution"
            ],
        )

        rule = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        rule["kind"] = "Fusion"
        rule["properties"].pop("enabled", None)
        self.snapshot["sentinel"]["alert_rules"][WORKSPACE_ID] = [
            rule
        ]
        finding = self._find("SYNTHETIC Privileged role changes")
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertEqual(
            [],
            finding.evidence[0].data["matching_health_rows"],
        )

    def test_informational_aggregate_and_zero_input_do_not_pass(
        self,
    ) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        rule = self.snapshot["sentinel"]["alert_rules"][
            WORKSPACE_ID
        ][0]
        self._set_rule_required_data_types(
            rule,
            ["AzureActivity"],
        )
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = [
            {"SourceTable": "AzureActivity", "EventCount": 0}
        ]
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = [
            {
                "ResourceType": "Analytics Rule",
                "ResourceName": rule["name"],
                "ResourceId": rule["id"],
                "Operation": "Scheduled analytics rule run",
                "EventCount": 5,
                "SuccessCount": 0,
                "InformationalCount": 5,
                "FailureCount": 0,
            }
        ]
        finding = self._find("SYNTHETIC Privileged role changes")
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertEqual(
            0,
            finding.evidence[0].data[
                "matching_health_success_count"
            ],
        )
        self.assertEqual(
            ["azureactivity"],
            finding.evidence[0].data[
                "missing_required_data_types"
            ],
        )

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
        self.assertTrue(
            finding.evidence[0].data["query_attempted"]
        )
        self.assertFalse(
            finding.evidence[0].data["query_completed"]
        )
        self.assertEqual(
            "PARTIAL",
            finding.evidence[0].data["query_state"],
        )
        self.assertTrue(
            finding.evidence[0].data["matching_rows"]
        )
        rule = self._find("SYNTHETIC Privileged role changes")
        self.assertEqual(ControlStatus.UNKNOWN, rule.status)
        self.assertTrue(rule.evidence[0].data["ingestion_query_partial"])

    def test_failed_log_query_is_attempted_but_not_completed(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = None
        for source in self.snapshot["sources"]:
            if (
                source.get("component")
                == "Log Analytics Aggregate Ingestion"
                and source.get("scope") == WORKSPACE_ID
            ):
                source["complete"] = False
                source["item_count"] = 0
                source["error"] = "AuthorizationFailed"
        self.snapshot["coverage_gaps"].append(
            {
                "component": "Log Analytics Aggregate Ingestion",
                "scope": WORKSPACE_ID,
                "reason": "The query request failed.",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )

        finding = self._find(
            "Diagnostic route ingestion: foundry-private"
        )

        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertEqual(
            "FAILED",
            finding.evidence[0].data["query_state"],
        )
        self.assertTrue(
            finding.evidence[0].data["query_attempted"]
        )
        self.assertFalse(
            finding.evidence[0].data["query_completed"]
        )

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

    def test_documented_90_day_defaults_do_not_create_false_conflicts(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        documented_defaults = {
            "AzureActivity",
            "AppDependencies",
            "AppRequests",
            "AppTraces",
            "AppExceptions",
            "AppEvents",
            "AppGenAIContent",
        }
        for table in self.snapshot["sentinel"]["tables"][WORKSPACE_ID]:
            if table["name"] not in documented_defaults:
                continue
            properties = table["properties"]
            properties.update(
                {
                    "plan": "Analytics",
                    "retentionInDays": 90,
                    "totalRetentionInDays": 90,
                    "retentionInDaysAsDefault": True,
                    "totalRetentionInDaysAsDefault": True,
                    "archiveRetentionInDays": 0,
                }
            )

        second_workspace = WORKSPACE_ID.replace(
            "/workspaces/security",
            "/workspaces/security-secondary",
        )
        second_metadata = copy.deepcopy(
            self.snapshot["sentinel"]["workspaces"][WORKSPACE_ID]
        )
        second_metadata["id"] = second_workspace
        second_metadata["name"] = "security-secondary"
        self.snapshot["sentinel"]["workspaces"][
            second_workspace
        ] = second_metadata
        self.snapshot["sentinel"]["tables"][second_workspace] = (
            copy.deepcopy(
                self.snapshot["sentinel"]["tables"][WORKSPACE_ID]
            )
        )
        for key, value in {
            "onboarding": [],
            "data_connectors": [],
            "alert_rules": [],
            "ingestion": [],
            "entra_ingestion": [],
            "app_insights_ingestion": [],
            "ingestion_skipped_tables": [],
            "health": [],
            "data_exports": [],
            "export_metrics": {},
        }.items():
            self.snapshot["sentinel"][key][second_workspace] = value

        report = evaluate_snapshot(self.snapshot)
        findings = {
            finding.resource_id: finding
            for finding in report.findings
            if finding.control == "Sentinel retention"
            and finding.resource_id
            in {WORKSPACE_ID, second_workspace}
        }
        self.assertEqual(
            {WORKSPACE_ID, second_workspace},
            set(findings),
        )
        for workspace_id, finding in findings.items():
            with self.subTest(workspace_id=workspace_id):
                self.assertEqual(ControlStatus.REVIEW, finding.status)
                by_name = {
                    item["name"]: item
                    for item in finding.evidence[0].data[
                        "table_retention"
                    ]
                }
                for table_name in documented_defaults.intersection(
                    by_name
                ):
                    self.assertEqual(
                        [],
                        by_name[table_name]["retention_conflicts"],
                    )
                    self.assertEqual(
                        90,
                        by_name[table_name][
                            "documented_service_default_floor_days"
                        ],
                    )
                self.assertIn(
                    "AuditLogs",
                    finding.evidence[0].data[
                        "tables_below_advisory_total_retention"
                    ],
                )

    def test_non_documented_default_retention_conflict_remains_unknown(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        audit_logs = next(
            item
            for item in self.snapshot["sentinel"]["tables"][
                WORKSPACE_ID
            ]
            if item["name"] == "AuditLogs"
        )
        audit_logs["properties"].update(
            {
                "plan": "Analytics",
                "retentionInDays": 90,
                "totalRetentionInDays": 90,
                "retentionInDaysAsDefault": True,
                "totalRetentionInDaysAsDefault": True,
                "archiveRetentionInDays": 0,
            }
        )

        finding = self._find("Security table plan and retention")
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        table = next(
            item
            for item in finding.evidence[0].data["table_retention"]
            if item["name"] == "AuditLogs"
        )
        self.assertIn(
            "retentionInDaysAsDefault conflicts with the documented inherited effective retention",
            table["retention_conflicts"],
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

    def test_foundry_account_and_project_logging_are_independent(self) -> None:
        account = self._find(
            "Foundry account diagnostic logging: foundry-private"
        )
        project = self._find(
            "Foundry project diagnostic logging: assistant-project"
        )
        self.assertEqual(ControlStatus.PASS, account.status)
        self.assertEqual(ControlStatus.PASS, project.status)
        self.assertIn(
            "RequestResponse",
            account.evidence[0].data["routed_categories"],
        )
        self.assertNotIn(
            "RequestResponse",
            project.evidence[0].data[
                "recommended_security_categories"
            ],
        )
        self.assertFalse(
            project.evidence[0].data[
                "diagnostic_settings_inherit_to_projects"
            ]
        )

    def test_resource_diagnostic_group_evidence_is_exported(self) -> None:
        finding = self._find("Diagnostic logging: ml-private")
        evidence = finding.evidence[0].data
        self.assertIn("audit", evidence["enabled_category_groups"])
        self.assertIn("audit", evidence["routed_category_groups"])
        self.assertIn(
            "AmlComputeClusterEvent",
            evidence["supported_log_categories"],
        )
        self.assertEqual([], evidence["missing_security_categories"])
        self.assertTrue(evidence["source_evidence_complete"])

    def test_malformed_resource_category_record_cannot_imply_complete_evidence(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        project_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/"
            "accounts/foundry-private/projects/assistant-project"
        )
        self.snapshot["monitor"]["diagnostic_categories"][
            project_id
        ].append({})
        finding = self._find(
            "Foundry project diagnostic logging: assistant-project"
        )
        evidence = finding.evidence[0].data
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertFalse(evidence["category_inventory_well_formed"])
        self.assertFalse(evidence["source_evidence_complete"])
        self.assertEqual([], evidence["missing_security_categories"])

    def test_activity_recording_is_distinct_from_administrative_export(self) -> None:
        automatic = self._find(
            "Automatic Activity Log recording: SYNTHETIC-AI-Production"
        )
        exported = self._find(
            "Activity Log export: SYNTHETIC-AI-Production"
        )
        research = self._find(
            "Activity Log export: SYNTHETIC-AI-Research"
        )
        self.assertEqual(ControlStatus.PASS, automatic.status)
        self.assertFalse(
            automatic.evidence[0].data[
                "diagnostic_export_required_for_recording"
            ]
        )
        self.assertEqual(ControlStatus.PASS, exported.status)
        self.assertTrue(
            exported.evidence[0].data[
                "administrative_export_destinations"
            ]
        )
        self.assertIn(
            "Administrative",
            exported.evidence[0].data[
                "supported_security_categories"
            ],
        )
        self.assertEqual(
            ["Administrative", "Policy"],
            exported.evidence[0].data["enabled_categories"],
        )
        self.assertEqual([], exported.evidence[0].data["enabled_category_groups"])
        self.assertEqual(ControlStatus.REVIEW, research.status)
        self.assertEqual(
            ["audit"],
            research.evidence[0].data[
                "unresolved_category_groups"
            ],
        )

    def test_foundry_audit_requires_destination_on_the_same_setting(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        project_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/"
            "accounts/foundry-private/projects/assistant-project"
        )
        self.snapshot["monitor"]["diagnostic_settings"][project_id] = [
            {
                "id": "audit-without-destination",
                "properties": {
                    "logs": [{"category": "Audit", "enabled": True}],
                },
            },
            {
                "id": "trace-destination",
                "properties": {
                    "workspaceId": WORKSPACE_ID,
                    "logs": [{"category": "Trace", "enabled": True}],
                },
            },
        ]
        finding = self._find(
            "Foundry project diagnostic logging: assistant-project"
        )
        self.assertEqual(ControlStatus.FAIL, finding.status)
        self.assertIn(
            "Audit",
            finding.evidence[0].data["enabled_unrouted_categories"],
        )

    def test_unsupported_foundry_category_is_review_not_pass(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        account_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/"
            "accounts/foundry-private"
        )
        self.snapshot["monitor"]["diagnostic_categories"][
            account_id
        ] = [
            item
            for item in self.snapshot["monitor"]["diagnostic_categories"][
                account_id
            ]
            if item["name"] != "RequestResponse"
        ]
        finding = self._find(
            "Foundry account diagnostic logging: foundry-private"
        )
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertIn(
            "RequestResponse",
            finding.evidence[0].data[
                "configured_unsupported_categories"
            ],
        )

    def test_trace_only_foundry_project_without_advertised_audit_is_unknown(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        project_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/"
            "accounts/foundry-private/projects/assistant-project"
        )
        self.snapshot["monitor"]["diagnostic_categories"][
            project_id
        ] = [
            {
                "name": "Trace",
                "properties": {"categoryType": "Logs"},
            }
        ]
        self.snapshot["monitor"]["diagnostic_settings"][
            project_id
        ] = [
            {
                "id": "trace-only",
                "properties": {
                    "workspaceId": WORKSPACE_ID,
                    "logs": [{"category": "Trace", "enabled": True}],
                },
            }
        ]
        finding = self._find(
            "Foundry project diagnostic logging: assistant-project"
        )
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertEqual(
            ["Audit"],
            finding.evidence[0].data[
                "required_categories_not_advertised"
            ],
        )
        self.assertEqual(
            [],
            finding.evidence[0].data[
                "advertised_required_categories"
            ],
        )
        self.assertEqual(
            [],
            finding.evidence[0].data[
                "missing_security_categories"
            ],
        )

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["monitor"]["diagnostic_settings"][
            project_id
        ] = [
            {
                "id": "trace-only",
                "properties": {
                    "workspaceId": WORKSPACE_ID,
                    "logs": [
                        {"category": "Trace", "enabled": True}
                    ],
                },
            }
        ]
        self.snapshot["coverage_gaps"].append(
            {
                "component": "Diagnostic Settings Categories",
                "scope": project_id,
                "reason": "page 2 denied",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )
        partial = self._find(
            "Foundry project diagnostic logging: assistant-project"
        )
        partial_evidence = partial.evidence[0].data
        self.assertEqual(ControlStatus.UNKNOWN, partial.status)
        self.assertIn(
            "Audit",
            partial_evidence["advertised_required_categories"],
        )
        self.assertEqual(
            [],
            partial_evidence["missing_security_categories"],
        )
        self.assertIn(
            "Audit",
            partial_evidence["unresolved_required_categories"],
        )

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["monitor"]["diagnostic_settings"][project_id] = None
        denied = self._find(
            "Foundry project diagnostic logging: assistant-project"
        )
        denied_evidence = denied.evidence[0].data
        self.assertEqual(ControlStatus.UNKNOWN, denied.status)
        self.assertEqual(
            [],
            denied_evidence["missing_security_categories"],
        )
        self.assertIn(
            "Audit",
            denied_evidence["unresolved_required_categories"],
        )

    def test_nonempty_partial_subscription_diagnostics_are_unknown(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["coverage_gaps"].append(
            {
                "component": "Subscription Activity Log Diagnostic Settings",
                "scope": "/subscriptions/11111111-1111-1111-1111-111111111111",
                "reason": "page 2 denied",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )
        finding = self._find(
            "Activity Log export: SYNTHETIC-AI-Production"
        )
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertTrue(finding.evidence[0].data["settings_partial"])

    def test_subscription_category_lookup_gap_does_not_mask_export(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        subscription_scope = (
            "/subscriptions/11111111-1111-1111-1111-111111111111"
        )
        self.snapshot["monitor"]["diagnostic_settings"][
            subscription_scope
        ][0]["properties"]["logs"] = [
            {"category": "aDmInIsTrAtIvE", "enabled": True},
            {"category": "SECURITY", "enabled": True},
        ]
        self.snapshot["coverage_gaps"].append(
            {
                "component": "Subscription Diagnostic Settings Categories",
                "scope": subscription_scope,
                "reason": "page 2 denied",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )
        finding = self._find(
            "Activity Log export: SYNTHETIC-AI-Production"
        )
        self.assertEqual(ControlStatus.PASS, finding.status)
        self.assertFalse(
            finding.evidence[0].data["runtime_category_inventory_required"]
        )
        self.assertFalse(finding.evidence[0].data["delivery_proven"])

    def test_malformed_subscription_diagnostic_records_are_unknown(self) -> None:
        subscription_scope = (
            "/subscriptions/11111111-1111-1111-1111-111111111111"
        )
        cases = [
            {
                "workspaceId": "not-an-arm-resource-id",
                "logs": [
                    {
                        "category": "Administrative",
                        "enabled": True,
                    }
                ],
            },
            {
                "workspaceId": WORKSPACE_ID,
                "logs": [
                    "malformed",
                    {
                        "category": "Administrative",
                        "enabled": True,
                    },
                ],
            },
        ]
        for properties in cases:
            with self.subTest(properties=properties):
                self.snapshot = load_fixture(FIXTURE)
                self.snapshot["monitor"]["diagnostic_settings"][
                    subscription_scope
                ] = [
                    {
                        "id": "malformed-setting",
                        "properties": properties,
                    }
                ]

                finding = self._find(
                    "Activity Log export: SYNTHETIC-AI-Production"
                )

                self.assertEqual(ControlStatus.UNKNOWN, finding.status)
                if (
                    properties["workspaceId"]
                    == "not-an-arm-resource-id"
                ):
                    self.assertEqual(
                        [],
                        _enabled_log_destinations(
                            self.snapshot["monitor"][
                                "diagnostic_settings"
                            ][subscription_scope]
                        ),
                    )
                else:
                    self.assertTrue(
                        finding.evidence[0].data[
                            "administrative_export_destinations"
                        ]
                    )

    def test_entra_routing_and_exact_tenant_ingestion_are_separate_from_graph(self) -> None:
        routing = self._find(
            "Microsoft Entra audit and workload sign-in routing"
        )
        ingestion = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )
        self.assertEqual(ControlStatus.PASS, routing.status)
        self.assertEqual(ControlStatus.PASS, ingestion.status)
        self.assertTrue(routing.evidence[0].data["graph_evidence_separate"])
        self.assertTrue(
            ingestion.evidence[0].data["aad_tenant_id_filter_used"]
        )
        self.assertFalse(
            ingestion.evidence[0].data[
                "workspace_tenant_id_filter_used"
            ]
        )

    def test_entra_complete_empty_settings_fail_routing_without_query_claim(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["monitor"]["entra_diagnostic_settings"] = []
        self.snapshot["monitor"]["entra_diagnostic_categories"] = None
        self.snapshot["monitor"]["entra_routes"] = []
        self.snapshot["coverage_gaps"].append(
            {
                "component": "Microsoft Entra Diagnostic Categories",
                "scope": "/tenants/00000000-0000-0000-0000-000000000001",
                "reason": "HTTP 400 ResourceTypeNotSupported",
                "error_code": "ResourceTypeNotSupported",
                "status": "UNKNOWN",
            }
        )

        routing = self._find(
            "Microsoft Entra audit and workload sign-in routing"
        )
        ingestion = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )

        self.assertEqual(ControlStatus.FAIL, routing.status)
        self.assertEqual(
            {
                "AuditLogs",
                "SignInLogs",
                "NonInteractiveUserSignInLogs",
                "ServicePrincipalSignInLogs",
                "ManagedIdentitySignInLogs",
            },
            set(routing.evidence[0].data["missing_categories"]),
        )
        self.assertEqual(
            ControlStatus.NOT_APPLICABLE,
            ingestion.status,
        )
        self.assertFalse(
            ingestion.evidence[0].data["aggregate_query_executed"]
        )
        self.assertFalse(
            ingestion.evidence[0].data[
                "aad_tenant_id_filter_planned"
            ]
        )
        self.assertFalse(
            ingestion.evidence[0].data["aad_tenant_id_filter_used"]
        )
        self.assertIsNone(
            ingestion.evidence[0].data["matching_rows"]
        )
        self.assertIn(
            "No applicable Entra aggregate query was attempted",
            ingestion.evidence[0].summary,
        )
        results = {
            f["finding_id"]: f["decision"]
            for f in evaluate_snapshot(self.snapshot).to_dict()["findings"]
        }
        configuration = results[routing.finding_id]
        self.assertEqual(
            set(routing.evidence[0].data["missing_categories"]),
            {item["id"] for item in configuration["missing"]},
        )
        self.assertIn("5 missing", configuration["action"][1]["text"])
        self.assertNotIn("ManagedIdentitySignInLogs", configuration["action"][1]["text"])
        delivery = results[ingestion.finding_id]
        self.assertIn("No delivery query ran", delivery["existing"][0]["text"])
        self.assertFalse(any(item.get("id") for item in delivery["missing"]))
        self.assertIn("after tenant routing", delivery["action"][0]["text"])

    def test_entra_failed_query_retains_attempted_filter_evidence(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["entra_ingestion"][
            WORKSPACE_ID
        ] = None
        for source in self.snapshot["sources"]:
            if (
                source.get("component")
                == "Microsoft Entra Aggregate Ingestion"
                and source.get("scope") == WORKSPACE_ID
            ):
                source["complete"] = False
                source["item_count"] = 0
                source["error"] = "AuthorizationFailed"
        self.snapshot["coverage_gaps"].append(
            {
                "component": "Microsoft Entra Aggregate Ingestion",
                "scope": WORKSPACE_ID,
                "reason": "The query request failed.",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )

        finding = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )

        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertTrue(
            finding.evidence[0].data[
                "aggregate_query_attempted"
            ]
        )
        self.assertFalse(
            finding.evidence[0].data[
                "aggregate_query_completed"
            ]
        )
        self.assertTrue(
            finding.evidence[0].data[
                "aad_tenant_id_filter_used"
            ]
        )
        self.assertIn(
            "attempted but did not complete",
            finding.evidence[0].summary,
        )

    def test_entra_disabled_partial_and_wrong_source_stay_explicit(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        settings = self.snapshot["monitor"]["entra_diagnostic_settings"]
        for log in settings[0]["properties"]["logs"]:
            if log["category"] == "ManagedIdentitySignInLogs":
                log["enabled"] = False
        missing = self._find(
            "Microsoft Entra audit and workload sign-in routing"
        )
        self.assertEqual(ControlStatus.FAIL, missing.status)
        self.assertIn(
            "ManagedIdentitySignInLogs",
            missing.evidence[0].data["missing_categories"],
        )

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["coverage_gaps"].append(
            {
                "component": "Microsoft Entra Diagnostic Settings",
                "scope": "/tenants/00000000-0000-0000-0000-000000000001",
                "reason": "page 2 denied",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )
        partial = self._find(
            "Microsoft Entra audit and workload sign-in routing"
        )
        self.assertEqual(ControlStatus.UNKNOWN, partial.status)

        self.snapshot = load_fixture(FIXTURE)
        for row in self.snapshot["sentinel"]["entra_ingestion"][
            WORKSPACE_ID
        ]:
            row["SourceTenantId"] = (
                "99999999-9999-9999-9999-999999999999"
            )
        wrong_source = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )
        self.assertEqual(ControlStatus.INFO, wrong_source.status)
        self.assertFalse(wrong_source.evidence[0].data["verified_categories"])

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["sentinel"]["entra_ingestion"][
            WORKSPACE_ID
        ] = [
            row
            for row in self.snapshot["sentinel"][
                "entra_ingestion"
            ][WORKSPACE_ID]
            if row["SourceTable"] != "AADManagedIdentitySignInLogs"
        ]
        unrelated_workspace = (
            "/subscriptions/22222222-2222-2222-2222-222222222222/"
            "resourceGroups/rg/providers/"
            "Microsoft.OperationalInsights/workspaces/unrelated"
        )
        self.snapshot["sentinel"]["entra_ingestion"][
            unrelated_workspace
        ] = [
            {
                "SourceTable": "AADManagedIdentitySignInLogs",
                "SourceTenantId": (
                    "00000000-0000-0000-0000-000000000001"
                ),
                "EventCount": 99,
            }
        ]
        wrong_workspace = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )
        self.assertEqual(ControlStatus.INFO, wrong_workspace.status)
        self.assertEqual(
            "NO_RECENT_EXACT_ROWS",
            wrong_workspace.evidence[0].data[
                "category_ingestion"
            ]["ManagedIdentitySignInLogs"]["status"],
        )

        self.snapshot = load_fixture(FIXTURE)
        for log in self.snapshot["monitor"][
            "entra_diagnostic_settings"
        ][0]["properties"]["logs"]:
            log["enabled"] = False
        no_routes = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )
        self.assertEqual(
            ControlStatus.NOT_APPLICABLE,
            no_routes.status,
        )
        self.assertFalse(
            no_routes.evidence[0].data["aggregate_query_executed"]
        )
        self.assertFalse(
            no_routes.evidence[0].data["aad_tenant_id_filter_used"]
        )
        self.assertIsNone(
            no_routes.evidence[0].data["matching_rows"]
        )

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["monitor"]["entra_diagnostic_settings"][0][
            "properties"
        ]["workspaceId"] = (
            "/subscriptions/22222222-2222-2222-2222-222222222222/"
            "resourceGroups/rg-monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/identity"
        )
        split = self._find(
            "Microsoft Entra audit and workload sign-in routing"
        )
        self.assertEqual(ControlStatus.REVIEW, split.status)
        self.assertFalse(split.evidence[0].data["aligned_workspace_ids"])

    def test_entra_ingestion_is_attributed_to_each_configured_destination(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        second_workspace = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/identity-secondary"
        )
        second_setting = copy.deepcopy(
            self.snapshot["monitor"]["entra_diagnostic_settings"][0]
        )
        second_setting["id"] = (
            "/providers/Microsoft.Aadiam/diagnosticSettings/"
            "synthetic-identity-secondary"
        )
        second_setting["name"] = "synthetic-identity-secondary"
        second_setting["properties"]["workspaceId"] = second_workspace
        self.snapshot["monitor"]["entra_diagnostic_settings"].append(
            second_setting
        )
        self.snapshot["monitor"]["entra_routes"].append(
            {
                "setting_id": second_setting["id"],
                "setting_name": second_setting["name"],
                "workspace_id": second_workspace,
                "enabled_categories": [
                    item["category"]
                    for item in second_setting["properties"]["logs"]
                    if item.get("enabled") is True
                ],
                "destination_status": "INCLUDED",
                "destination_reason": (
                    "Workspace subscription is already in scope."
                ),
            }
        )
        self.snapshot["sentinel"]["tables"][second_workspace] = (
            copy.deepcopy(
                self.snapshot["sentinel"]["tables"][WORKSPACE_ID]
            )
        )
        self.snapshot["sentinel"]["entra_ingestion"][second_workspace] = []
        self.snapshot["sources"].append(
            {
                "component": "Microsoft Entra Aggregate Ingestion",
                "scope": second_workspace,
                "method": "POST",
                "url": "https://api.loganalytics.io/query",
                "collected_at": "2026-12-17T00:00:00Z",
                "complete": True,
                "item_count": 0,
                "page_count": 1,
                "error": None,
            }
        )

        finding = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )
        self.assertEqual(ControlStatus.INFO, finding.status)
        audit = finding.evidence[0].data["category_ingestion"][
            "AuditLogs"
        ]
        self.assertEqual("PARTIALLY_VERIFIED", audit["status"])
        self.assertEqual(
            ["VERIFIED", "NO_RECENT_EXACT_ROWS"],
            [item["status"] for item in audit["destinations"]],
        )

        self.snapshot["monitor"]["entra_routes"][-1][
            "destination_status"
        ] = "OUT_OF_SCOPE"
        out_of_scope = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )
        self.assertEqual(ControlStatus.UNKNOWN, out_of_scope.status)
        audit = out_of_scope.evidence[0].data[
            "category_ingestion"
        ]["AuditLogs"]
        self.assertEqual("UNKNOWN", audit["status"])
        self.assertIn(
            "OUT_OF_SCOPE",
            [item["status"] for item in audit["destinations"]],
        )

    def test_entra_duplicate_settings_cannot_share_one_aggregate_proof(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        duplicate_setting = copy.deepcopy(
            self.snapshot["monitor"]["entra_diagnostic_settings"][0]
        )
        duplicate_setting["id"] = (
            "/providers/Microsoft.Aadiam/diagnosticSettings/"
            "synthetic-identity-duplicate"
        )
        duplicate_setting["name"] = "synthetic-identity-duplicate"
        self.snapshot["monitor"]["entra_diagnostic_settings"].append(
            duplicate_setting
        )
        duplicate_route = copy.deepcopy(
            self.snapshot["monitor"]["entra_routes"][0]
        )
        duplicate_route["setting_id"] = duplicate_setting["id"]
        duplicate_route["setting_name"] = duplicate_setting["name"]
        self.snapshot["monitor"]["entra_routes"].append(
            duplicate_route
        )

        finding = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        audit = finding.evidence[0].data["category_ingestion"][
            "AuditLogs"
        ]
        self.assertEqual(
            "AMBIGUOUS_ROUTE_ATTRIBUTION",
            audit["status"],
        )
        self.assertEqual(
            {
                "AMBIGUOUS_ROUTE_ATTRIBUTION",
            },
            {item["status"] for item in audit["destinations"]},
        )
        self.assertEqual([], audit["matching_rows"])

    def test_entra_runtime_category_inventory_is_not_required(self) -> None:
        for runtime_categories in ([], ["malformed"], [{}]):
            with self.subTest(runtime_categories=runtime_categories):
                self.snapshot = load_fixture(FIXTURE)
                self.snapshot["monitor"][
                    "entra_diagnostic_categories"
                ] = runtime_categories
                routing = self._find(
                    "Microsoft Entra audit and workload sign-in routing"
                )
                ingestion = self._find(
                    "Microsoft Entra source-specific aggregate ingestion"
                )
                self.assertEqual(ControlStatus.PASS, routing.status)
                self.assertEqual(ControlStatus.PASS, ingestion.status)
                self.assertFalse(
                    routing.evidence[0].data[
                        "runtime_category_inventory_required"
                    ]
                )

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["monitor"]["entra_diagnostic_settings"] = None
        denied_settings = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )
        self.assertEqual(ControlStatus.UNKNOWN, denied_settings.status)
        self.assertEqual(
            {
                "ROUTING_EVIDENCE_UNAVAILABLE_OR_PARTIAL",
            },
            {
                value["status"]
                for value in denied_settings.evidence[0].data[
                    "category_ingestion"
                ].values()
            },
        )

        self.snapshot = load_fixture(FIXTURE)
        audit_table = next(
            item
            for item in self.snapshot["sentinel"]["tables"][
                WORKSPACE_ID
            ]
            if item["name"] == "AuditLogs"
        )
        audit_table["properties"]["plan"] = "Basic"
        nonanalytics = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )
        self.assertEqual(ControlStatus.REVIEW, nonanalytics.status)
        audit = nonanalytics.evidence[0].data[
            "category_ingestion"
        ]["AuditLogs"]
        self.assertEqual(
            "QUERY_NOT_ATTEMPTED_FOR_TABLE_PLAN",
            audit["status"],
        )

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["sentinel"]["tables"][WORKSPACE_ID] = {
            "malformed": True
        }
        malformed_tables = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )
        self.assertEqual(ControlStatus.UNKNOWN, malformed_tables.status)
        audit = malformed_tables.evidence[0].data[
            "category_ingestion"
        ]["AuditLogs"]
        self.assertEqual("UNKNOWN", audit["status"])
        self.assertEqual(
            "TABLE_INVENTORY_UNREADABLE_OR_PARTIAL",
            audit["destinations"][0]["status"],
        )

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["sentinel"]["tables"][WORKSPACE_ID].append(
            {"malformed": True}
        )
        mixed_tables = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )
        self.assertEqual(ControlStatus.UNKNOWN, mixed_tables.status)
        audit = mixed_tables.evidence[0].data[
            "category_ingestion"
        ]["AuditLogs"]
        self.assertEqual(
            "TABLE_INVENTORY_UNREADABLE_OR_PARTIAL",
            audit["destinations"][0]["status"],
        )

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["metadata"]["tenant_id"] = ""
        for row in self.snapshot["sentinel"]["entra_ingestion"][
            WORKSPACE_ID
        ]:
            row["SourceTenantId"] = ""
        missing_tenant = self._find(
            "Microsoft Entra source-specific aggregate ingestion"
        )
        self.assertEqual(ControlStatus.UNKNOWN, missing_tenant.status)
        audit = missing_tenant.evidence[0].data[
            "category_ingestion"
        ]["AuditLogs"]
        self.assertEqual(
            "TENANT_ID_UNAVAILABLE",
            audit["destinations"][0]["status"],
        )

    def test_entra_and_app_aggregates_share_strict_count_contract(self) -> None:
        invalid_counts = [True, "1", 1.5, float("inf")]
        for invalid_count in invalid_counts:
            with self.subTest(
                family="entra",
                invalid_count=invalid_count,
            ):
                self.snapshot = load_fixture(FIXTURE)
                self.snapshot["sentinel"]["entra_ingestion"][
                    WORKSPACE_ID
                ][0]["EventCount"] = invalid_count
                finding = self._find(
                    "Microsoft Entra source-specific aggregate ingestion"
                )
                self.assertEqual(
                    ControlStatus.UNKNOWN,
                    finding.status,
                )

            with self.subTest(
                family="app-insights",
                invalid_count=invalid_count,
            ):
                self.snapshot = load_fixture(FIXTURE)
                self.snapshot["sentinel"][
                    "app_insights_ingestion"
                ][WORKSPACE_ID][0]["EventCount"] = invalid_count
                finding = self._find(
                    "Foundry project Application Insights: assistant-project"
                )
                self.assertEqual(
                    ControlStatus.UNKNOWN,
                    finding.status,
                )
                self.assertEqual(
                    "MALFORMED_COMPLETE_RESULT",
                    finding.evidence[0].data[
                        "aggregate_query_state"
                    ],
                )

    def test_foundry_app_insights_connection_and_privacy_boundaries(self) -> None:
        account = self._find(
            "Foundry account Application Insights connection"
        )
        project = self._find(
            "Foundry project Application Insights: assistant-project"
        )
        self.assertEqual(ControlStatus.PASS, account.status)
        self.assertEqual(ControlStatus.PASS, project.status)
        evidence = project.evidence[0].data
        self.assertTrue(evidence["app_gen_ai_content_table_present"])
        self.assertEqual(
            "Protected",
            evidence["app_gen_ai_content_protection_level"],
        )
        self.assertFalse(evidence["app_gen_ai_content_queried"])
        self.assertFalse(evidence["project_trace_use_proven"])
        self.assertFalse(evidence["prompt_or_response_collected"])
        self.assertFalse(evidence["custom_dimensions_collected"])
        serialized = json.dumps(evidence).lower()
        self.assertNotIn("connectionstring", serialized)
        self.assertNotIn("secret", serialized)
        for connection in evidence["direct_project_connections"]:
            self.assertNotIn("target", connection)
            self.assertNotIn("credentials", connection)

    def test_shared_app_insights_candidate_and_wrong_source_are_not_project_pass(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        project_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/"
            "accounts/foundry-private/projects/assistant-project"
        )
        self.snapshot["ai_details"]["app_insights_links"] = [
            link
            for link in self.snapshot["ai_details"][
                "app_insights_links"
            ]
            if link.get("project_id") != project_id
        ]
        shared = self._find(
            "Foundry project Application Insights: assistant-project"
        )
        self.assertEqual(ControlStatus.REVIEW, shared.status)
        self.assertTrue(
            shared.evidence[0].data["shared_account_candidates"]
        )

        self.snapshot = load_fixture(FIXTURE)
        for row in self.snapshot["sentinel"][
            "app_insights_ingestion"
        ][WORKSPACE_ID]:
            row["SourceResourceId"] = (
                "/subscriptions/11111111-1111-1111-1111-111111111111/"
                "resourceGroups/rg-monitor/providers/Microsoft.Insights/"
                "components/unrelated"
            )
        wrong_source = self._find(
            "Foundry project Application Insights: assistant-project"
        )
        self.assertEqual(ControlStatus.INFO, wrong_source.status)
        self.assertEqual([], wrong_source.evidence[0].data["matching_component_rows"])

    def test_split_app_insights_workspace_is_correlation_review(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        split_workspace = (
            "/subscriptions/22222222-2222-2222-2222-222222222222/"
            "resourceGroups/rg-monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/app-observability"
        )
        project_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/"
            "accounts/foundry-private/projects/assistant-project"
        )
        for link in self.snapshot["ai_details"]["app_insights_links"]:
            if link.get("project_id") == project_id:
                link["workspace_id"] = split_workspace
                link["workspace_status"] = "INCLUDED"
        self.snapshot["sentinel"]["app_insights_ingestion"][
            split_workspace
        ] = []
        self.snapshot["sentinel"]["tables"][split_workspace] = []
        finding = self._find(
            "Foundry project Application Insights: assistant-project"
        )
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertTrue(finding.evidence[0].data["split_workspace"])

    def test_conflicting_project_app_insights_links_do_not_pass(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        project_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/"
            "accounts/foundry-private/projects/assistant-project"
        )
        conflicting_component = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-monitor/providers/Microsoft.Insights/"
            "components/conflicting"
        )
        conflicting_workspace = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/conflicting"
        )
        self.snapshot["ai_details"]["app_insights_links"].append(
            {
                "connection_id": f"{project_id}/connections/conflicting",
                "connection_name": "conflicting",
                "connection_scope": "project",
                "account_id": project_id.split("/projects/")[0],
                "project_id": project_id,
                "is_shared_to_all": False,
                "component_id": conflicting_component,
                "component_readable": True,
                "component_in_scope": True,
                "workspace_id": conflicting_workspace,
                "workspace_in_scope": True,
                "workspace_status": "INCLUDED",
                "metadata_only": True,
                "target_collected": False,
                "credentials_collected": False,
            }
        )
        self.snapshot["ai_details"]["app_insights_components"][
            conflicting_component
        ] = {
            "id": conflicting_component,
            "properties": {
                "WorkspaceResourceId": conflicting_workspace,
            },
        }
        finding = self._find(
            "Foundry project Application Insights: assistant-project"
        )
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertTrue(
            finding.evidence[0].data[
                "ambiguous_or_conflicting_links"
            ]
        )
        self.assertIsNone(
            finding.evidence[0].data["selected_component_id"]
        )

    def test_duplicate_app_insights_links_and_unqueryable_tables_do_not_pass(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        project_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/"
            "accounts/foundry-private/projects/assistant-project"
        )
        direct = next(
            link
            for link in self.snapshot["ai_details"][
                "app_insights_links"
            ]
            if link.get("project_id") == project_id
        )
        duplicate = copy.deepcopy(direct)
        duplicate["connection_id"] = (
            f"{project_id}/connections/duplicate-appinsights"
        )
        duplicate["connection_name"] = "duplicate-appinsights"
        self.snapshot["ai_details"]["app_insights_links"].append(
            duplicate
        )
        duplicate_finding = self._find(
            "Foundry project Application Insights: assistant-project"
        )
        self.assertEqual(ControlStatus.REVIEW, duplicate_finding.status)
        self.assertTrue(
            duplicate_finding.evidence[0].data[
                "ambiguous_or_conflicting_links"
            ]
        )
        self.assertIsNone(
            duplicate_finding.evidence[0].data[
                "selected_component_id"
            ]
        )

        self.snapshot = load_fixture(FIXTURE)
        for table in self.snapshot["sentinel"]["tables"][WORKSPACE_ID]:
            if table["name"].lower().startswith("app"):
                table["properties"]["plan"] = "Basic"
        not_queried = self._find(
            "Foundry project Application Insights: assistant-project"
        )
        self.assertEqual(ControlStatus.REVIEW, not_queried.status)
        self.assertEqual(
            "NOT_ATTEMPTED_NO_ELIGIBLE_ANALYTICS_TABLES",
            not_queried.evidence[0].data[
                "aggregate_query_state"
            ],
        )
        self.assertEqual(
            [],
            not_queried.evidence[0].data[
                "matching_component_rows"
            ],
        )

        self.snapshot = load_fixture(FIXTURE)
        project_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/"
            "accounts/foundry-private/projects/assistant-project"
        )
        self.snapshot["ai_details"][
            "app_insights_connection_issues"
        ] = [
            {
                "connection_id": (
                    f"{project_id}/connections/invalid-appinsights"
                ),
                "connection_scope": "project",
                "scope_id": project_id,
                "account_id": project_id.split("/projects/")[0],
                "project_id": project_id,
                "reason": (
                    "INVALID_APP_INSIGHTS_COMPONENT_RESOURCE_ID"
                ),
                "invalid_component_id_retained": False,
                "workspace_id_retained": False,
                "target_collected": False,
                "credentials_collected": False,
            }
        ]
        unresolved = self._find(
            "Foundry project Application Insights: assistant-project"
        )
        self.assertEqual(ControlStatus.REVIEW, unresolved.status)
        self.assertTrue(
            unresolved.evidence[0].data[
                "ambiguous_or_conflicting_links"
            ]
        )
        self.assertIsNone(
            unresolved.evidence[0].data[
                "selected_component_id"
            ]
        )
        self.assertEqual(
            1,
            len(
                unresolved.evidence[0].data[
                    "unresolved_connection_records"
                ]
            ),
        )

        unrelated = self._find(
            "Foundry account Application Insights connection: foundry-private"
        )
        self.assertEqual(ControlStatus.PASS, unrelated.status)

    def test_app_insights_partial_table_metadata_is_unknown_without_absence_claim(self) -> None:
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
        finding = self._find(
            "Foundry project Application Insights: assistant-project"
        )
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)
        self.assertIsNone(
            finding.evidence[0].data[
                "app_gen_ai_content_table_present"
            ]
        )
        self.assertEqual(
            "TABLE_METADATA_UNREADABLE_OR_PARTIAL",
            finding.evidence[0].data["aggregate_query_state"],
        )

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["sentinel"]["tables"][WORKSPACE_ID] = {
            "malformed": True
        }
        malformed = self._find(
            "Foundry project Application Insights: assistant-project"
        )
        self.assertEqual(ControlStatus.UNKNOWN, malformed.status)
        self.assertIsNone(
            malformed.evidence[0].data[
                "app_gen_ai_content_table_present"
            ]
        )

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["sentinel"]["tables"][WORKSPACE_ID].append(
            {"malformed": True}
        )
        mixed = self._find(
            "Foundry project Application Insights: assistant-project"
        )
        self.assertEqual(ControlStatus.UNKNOWN, mixed.status)
        self.assertIsNone(
            mixed.evidence[0].data[
                "app_gen_ai_content_table_present"
            ]
        )

        self.snapshot = load_fixture(FIXTURE)
        self.snapshot["sentinel"]["app_insights_ingestion"][
            WORKSPACE_ID
        ].append({"SourceTable": "AppRequests"})
        malformed_rows = self._find(
            "Foundry project Application Insights: assistant-project"
        )
        self.assertEqual(ControlStatus.UNKNOWN, malformed_rows.status)
        self.assertEqual(
            "MALFORMED_COMPLETE_RESULT",
            malformed_rows.evidence[0].data[
                "aggregate_query_state"
            ],
        )

    def test_denied_foundry_connection_inventory_is_unknown(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["coverage_gaps"].append(
            {
                "component": "Foundry App Insights Connections",
                "scope": "11111111-1111-1111-1111-111111111111",
                "reason": "denied",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )
        finding = self._find(
            "Foundry project Application Insights: assistant-project"
        )
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)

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
                "EventCount": 1,
            },
            {
                "SourceTable": "AzureDiagnostics",
                "SourceResourceId": source_id,
                "EventCategory": "Other",
                "EventCount": 1,
            },
            {
                "SourceTable": "ApiManagementGatewayLlmLog",
                "SourceResourceId": source_id,
                "EventCategory": "Other",
                "EventCount": 1,
            },
            {
                "SourceTable": "ApiManagementGatewayLlmLog",
                "SourceResourceId": source_id,
                "EventCategory": "",
                "EventCount": 1,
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
                "EventCount": 1,
            },
            {
                "SourceTable": "AzureActivity",
                "SourceSubscriptionId": "11111111-1111-1111-1111-111111111111-extra",
                "EventCount": 1,
            },
            {
                "SourceTable": "AzureActivity",
                "SourceSubscriptionId": "11111111-1111-1111-1111-111111111111",
                "EventCount": 1,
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
                        "workspaceId": (
                            "/subscriptions/11111111-1111-1111-1111-111111111111/"
                            "resourceGroups/rg/providers/"
                            "Microsoft.OperationalInsights/workspaces/logs"
                        ),
                        "storageAccountId": (
                            "/subscriptions/11111111-1111-1111-1111-111111111111/"
                            "resourceGroups/rg/providers/"
                            "Microsoft.Storage/storageAccounts/archive"
                        ),
                        "eventHubAuthorizationRuleId": (
                            "/subscriptions/11111111-1111-1111-1111-111111111111/"
                            "resourceGroups/rg/providers/Microsoft.EventHub/"
                            "namespaces/events/authorizationRules/send"
                        ),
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

    def test_key_vault_data_plane_is_separate_from_management_roles(
        self,
    ) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        vault_id = (
            "/subscriptions/22222222-2222-2222-2222-222222222222/"
            "resourceGroups/rg-ai-research/providers/"
            "Microsoft.KeyVault/vaults/synthetic-ml-vault"
        )
        workspace = next(
            item
            for item in self.snapshot["resources"]
            if (item.get("properties", {}) or {}).get("keyVault")
            == vault_id
        )
        workspace["identity"] = {
            "type": "SystemAssigned",
            "principalId": "workload-principal",
        }
        vault = next(
            item
            for item in self.snapshot["dependencies"]
            if item.get("id") == vault_id
        )
        vault["properties"].update(
            {
                "enableRbacAuthorization": True,
                "enablePurgeProtection": True,
                "enableSoftDelete": True,
                "publicNetworkAccess": "Disabled",
                "networkAcls": {"defaultAction": "Deny"},
                "accessPolicies": [],
            }
        )
        owner_role = (
            "/providers/Microsoft.Authorization/roleDefinitions/owner"
        )
        self.snapshot["role_definitions"] = {
            owner_role.lower(): {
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
        self.snapshot["role_assignments"] = [
            {
                "id": f"{vault_id}/owner",
                "properties": {
                    "roleDefinitionId": owner_role,
                    "principalId": "management-owner",
                    "principalType": "User",
                    "scope": vault_id,
                },
                "observedAtScopes": [vault_id],
            }
        ]
        finding = self._find("Linked vault posture: synthetic-ml-vault")
        evidence = finding.evidence[0].data
        self.assertEqual(
            [],
            evidence[
                "rbac_permissions_may_allow_key_or_secret_access"
            ],
        )
        self.assertEqual(
            ["management-owner"],
            [
                item["principal_id"]
                for item in evidence["management_access_assignments"]
            ],
        )

        data_role = f"{vault_id}/roleDefinitions/secret-reader"
        self.snapshot["role_definitions"] = {
            data_role.lower(): {
                "properties": {
                    "roleName": "Secret reader",
                    "permissions": [
                        {
                            "actions": [],
                            "notActions": [],
                            "dataActions": [
                                "Microsoft.KeyVault/vaults/secrets/read"
                            ],
                            "notDataActions": [],
                        }
                    ],
                }
            }
        }
        self.snapshot["role_assignments"] = [
            {
                "id": f"{vault_id}/secret-reader",
                "properties": {
                    "roleDefinitionId": data_role,
                    "principalId": "workload-principal",
                    "principalType": "ServicePrincipal",
                    "scope": vault_id,
                },
                "observedAtScopes": [vault_id],
            }
        ]
        finding = self._find("Linked vault posture: synthetic-ml-vault")
        grants = finding.evidence[0].data[
            "rbac_permissions_may_allow_key_or_secret_access"
        ]
        self.assertEqual(1, len(grants))
        self.assertEqual("workload-principal", grants[0]["principal_id"])
        self.assertEqual("data", grants[0]["permission_plane"])

    def test_legacy_vault_policies_mark_linked_identity_only(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        vault_id = (
            "/subscriptions/22222222-2222-2222-2222-222222222222/"
            "resourceGroups/rg-ai-research/providers/"
            "Microsoft.KeyVault/vaults/synthetic-ml-vault"
        )
        workspace = next(
            item
            for item in self.snapshot["resources"]
            if (item.get("properties", {}) or {}).get("keyVault")
            == vault_id
        )
        workspace["identity"] = {
            "type": "SystemAssigned",
            "principalId": "workload-principal",
        }
        vault = next(
            item
            for item in self.snapshot["dependencies"]
            if item.get("id") == vault_id
        )
        vault["properties"].update(
            {
                "enableRbacAuthorization": False,
                "accessPolicies": [
                    {
                        "objectId": "unrelated",
                        "permissions": {
                            "keys": [],
                            "secrets": ["get"],
                            "certificates": [],
                        },
                    },
                    {
                        "objectId": "workload-principal",
                        "permissions": {
                            "keys": ["get"],
                            "secrets": [],
                            "certificates": [],
                        },
                    },
                ],
            }
        )
        self.snapshot["role_assignments"] = []
        self.snapshot["role_definitions"] = {}
        finding = self._find(
            "Linked vault posture: synthetic-ml-vault"
        )
        policies = finding.evidence[0].data[
            "access_policy_permission_summary"
        ]
        by_principal = {
            item["object_id"]: item for item in policies
        }
        self.assertFalse(
            by_principal["unrelated"][
                "matches_linked_workload_identity"
            ]
        )
        self.assertTrue(
            by_principal["workload-principal"][
                "matches_linked_workload_identity"
            ]
        )
        self.assertTrue(
            all(
                item["authorization_model_applicable"]
                for item in policies
            )
        )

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
                    "displayName": "Synthetic",
                    "requiredDataConnectors": [
                        {"dataTypes": ["AzureActivity"]}
                    ],
                }
            }
        )
        self.assertNotIn("query", sanitized["properties"])
        self.assertEqual("<redacted>", sanitized["properties"]["apiToken"])
        self.assertTrue(
            sanitized["properties"][
                "requiredDataConnectorsReportedByAlertRule"
            ]
        )


if __name__ == "__main__":
    unittest.main()
