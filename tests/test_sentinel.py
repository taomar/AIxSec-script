import copy
import unittest
from pathlib import Path

from aixsec.collectors import _sanitize_sentinel_rule
from aixsec.evaluate import evaluate_snapshot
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

    def test_enabled_route_with_no_workspace_data_is_review_not_fail(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["ingestion"][WORKSPACE_ID] = []
        finding = self._find("Diagnostic route ingestion: foundry-private")
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertIn("quiet workload", finding.evidence[0].summary)

    def test_missing_sentinel_health_is_unknown_not_healthy_or_broken(self) -> None:
        self.snapshot = copy.deepcopy(self.snapshot)
        self.snapshot["sentinel"]["health"][WORKSPACE_ID] = None
        finding = self._find("SYNTHETIC Privileged role changes")
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)

    def test_inaccessible_central_workspace_is_unknown(self) -> None:
        finding = self._find("Configured diagnostic workspace is inaccessible")
        self.assertEqual(ControlStatus.UNKNOWN, finding.status)

    def test_short_table_retention_is_review(self) -> None:
        finding = self._find("Security table plan and retention")
        self.assertEqual(ControlStatus.REVIEW, finding.status)
        self.assertEqual(
            "AuditLogs",
            finding.evidence[0].data["tables_shorter_than_scan_lookback"][0]["name"],
        )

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
