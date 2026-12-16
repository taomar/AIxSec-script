import unittest
from pathlib import Path

from aixsec.evaluate import evaluate_snapshot
from aixsec.models import ControlStatus, EvidenceKind
from aixsec.scanner import load_fixture


FIXTURE = Path(__file__).resolve().parents[1] / "samples" / "synthetic-input.json"


class EvaluateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = evaluate_snapshot(load_fixture(FIXTURE))

    def test_every_claim_is_labeled(self) -> None:
        valid = {kind.value for kind in EvidenceKind}
        for finding in self.report.findings:
            self.assertTrue(finding.evidence, finding.finding_id)
            for evidence in finding.evidence:
                self.assertIn(evidence.kind.value, valid)

    def test_risky_privileged_user_is_critical_failure(self) -> None:
        matches = [
            finding
            for finding in self.report.findings
            if finding.finding_id.startswith("risky-user-")
        ]
        self.assertEqual(1, len(matches))
        self.assertEqual(ControlStatus.FAIL, matches[0].status)
        self.assertEqual("CRITICAL", matches[0].severity.value)

    def test_private_endpoint_does_not_override_public_search_access(self) -> None:
        matches = [
            finding
            for finding in self.report.findings
            if finding.control == "AI network exposure"
            and finding.resource_id
            and finding.resource_id.endswith("search-with-private-endpoint")
        ]
        self.assertEqual(1, len(matches))
        self.assertEqual(ControlStatus.FAIL, matches[0].status)

    def test_missing_budget_is_failure_not_pass(self) -> None:
        matches = [
            finding
            for finding in self.report.findings
            if finding.finding_id.startswith("budget-")
            and finding.subscription_id
            == "22222222-2222-2222-2222-222222222222"
        ]
        self.assertEqual(ControlStatus.FAIL, matches[0].status)

    def test_coverage_gap_makes_scan_partial(self) -> None:
        self.assertEqual("PARTIAL", self.report.metadata["scan_state"])
        self.assertGreater(len(self.report.coverage_gaps), 0)

    def test_subscription_names_are_canonical_in_all_report_views(self) -> None:
        payload = self.report.to_dict()
        labels = {
            item["subscriptionId"]: item["displayLabel"]
            for item in payload["subscriptions"]
        }
        self.assertIn(
            "SYNTHETIC-AI-Production",
            labels["11111111-1111-1111-1111-111111111111"],
        )
        finding = next(
            item
            for item in payload["findings"]
            if item.get("subscription_id")
            == "11111111-1111-1111-1111-111111111111"
        )
        self.assertEqual("SYNTHETIC-AI-Production", finding["subscription_name"])
        self.assertEqual(2, len(payload["subscription_summary"]))

    def test_budget_values_and_alert_evidence_are_preserved(self) -> None:
        payload = self.report.to_dict()
        active = next(
            item
            for item in payload["budget_assessments"]
            if item.get("name") == "ai-monthly"
        )
        expired = next(
            item
            for item in payload["budget_assessments"]
            if item.get("name") == "expired-filtered"
        )
        self.assertEqual("PASS", active["status"])
        self.assertEqual(50000.0, active["amount"])
        self.assertEqual(42000.0, active["current_spend"])
        self.assertEqual(84.0, active["utilization_percent"])
        self.assertTrue(active["actual_threshold_present"])
        self.assertTrue(active["forecast_threshold_present"])
        self.assertEqual("observed", active["fired_evidence_state"])
        self.assertEqual("FAIL", expired["status"])
        self.assertEqual("expired", expired["time_state"])
        self.assertTrue(expired["filters"])

    def test_access_and_landing_zone_aggregations_are_explicit(self) -> None:
        payload = self.report.to_dict()
        self.assertGreater(len(payload["access_reviews"]), 0)
        owner = next(
            item
            for item in payload["access_reviews"]
            if item["principal_id"]
            == "50000000-0000-0000-0000-000000000001"
        )
        self.assertEqual("SYNTHETIC Emergency Owner", owner["principal_name"])
        self.assertFalse(owner["actual_permission_use_verified"])
        self.assertEqual(8, len(payload["landing_zone_alignment"]))
        self.assertTrue(
            all(
                item["certification"] is False
                for item in payload["landing_zone_alignment"]
            )
        )

    def test_mixed_budget_access_preserves_accessible_subscription(self) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot["cost"]["budgets"][
            "22222222-2222-2222-2222-222222222222"
        ] = None
        report = evaluate_snapshot(snapshot).to_dict()
        production = [
            item
            for item in report["budget_assessments"]
            if item.get("subscription_id")
            == "11111111-1111-1111-1111-111111111111"
        ]
        research = [
            item
            for item in report["budget_assessments"]
            if item.get("subscription_id")
            == "22222222-2222-2222-2222-222222222222"
        ]
        self.assertTrue(any(item.get("name") == "ai-monthly" for item in production))
        self.assertEqual("UNKNOWN", research[0]["status"])

    def test_graph_denial_does_not_discard_arm_budget_evidence(self) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot["graph"].update(
            {
                "conditional_access": None,
                "risky_users": None,
                "sign_ins": None,
                "registrations": None,
            }
        )
        snapshot["coverage_gaps"].append(
            {
                "component": "Microsoft Graph",
                "scope": "/tenants/00000000-0000-0000-0000-000000000001",
                "reason": "Synthetic Graph denial",
                "error_code": "Authorization_RequestDenied",
                "status": "UNKNOWN",
                "collected_at": "2026-12-16T18:45:00Z",
            }
        )
        payload = evaluate_snapshot(snapshot).to_dict()
        self.assertTrue(
            any(
                item.get("name") == "ai-monthly"
                for item in payload["budget_assessments"]
            )
        )
        identity = [
            item
            for item in payload["findings"]
            if item["control"] in {"MFA and Conditional Access", "Compromised identities"}
        ]
        self.assertTrue(any(item["status"] == "UNKNOWN" for item in identity))

    def test_coverage_matrix_distinguishes_partial_and_excluded(self) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot["sources"].append(
            {
                "component": "Graph Conditional Access",
                "scope": "/tenants/00000000-0000-0000-0000-000000000001",
                "method": "GET",
                "url": "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies",
                "collected_at": "2026-12-16T18:45:00Z",
                "complete": True,
                "item_count": 1,
                "page_count": 1,
                "error": None,
            }
        )
        payload = evaluate_snapshot(snapshot).to_dict()
        states = {item["state"] for item in payload["coverage_matrix"]}
        self.assertIn("PARTIAL", states)
        self.assertIn("ASSESSED", states)
        shared_graph = [
            item
            for item in payload["coverage_matrix"]
            if item["subscription_id"] is None
            and item["control"] == "Microsoft Graph"
        ]
        self.assertEqual(1, len(shared_graph))

    def test_partial_empty_budget_collection_is_unknown_not_absent(self) -> None:
        snapshot = load_fixture(FIXTURE)
        subscription_id = "22222222-2222-2222-2222-222222222222"
        snapshot["cost"]["budgets"][subscription_id] = []
        snapshot["coverage_gaps"].append(
            {
                "component": "Cost Budgets",
                "scope": f"/subscriptions/{subscription_id}",
                "reason": "Synthetic page two failure",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
                "collected_at": "2026-12-16T18:45:00Z",
            }
        )
        payload = evaluate_snapshot(snapshot).to_dict()
        item = next(
            budget
            for budget in payload["budget_assessments"]
            if budget.get("subscription_id") == subscription_id
            and budget.get("kind") == "budget-coverage"
        )
        self.assertEqual("UNKNOWN", item["status"])
        self.assertIn("incomplete", item["reasons"][0])

    def test_activity_event_index_matches_resource_ancestors(self) -> None:
        from aixsec.assessment.evaluate import _index_activity_events_by_resource

        resource_id = (
            "/subscriptions/111/resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/account"
        )
        event = {
            "resourceId": resource_id + "/deployments/model",
            "operationName": "listKeys",
        }
        index = _index_activity_events_by_resource(
            [event],
            {resource_id.lower()},
        )
        self.assertEqual([event], index[resource_id.lower()])

    def test_partial_empty_risky_user_result_is_unknown(self) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot["graph"]["risky_users"] = []
        snapshot["coverage_gaps"].append(
            {
                "component": "Graph Risky Users",
                "scope": "/tenants/00000000-0000-0000-0000-000000000001",
                "reason": "Synthetic later page denial",
                "error_code": "Authorization_RequestDenied",
                "status": "UNKNOWN",
                "collected_at": "2026-12-16T18:45:00Z",
            }
        )
        findings = evaluate_snapshot(snapshot).to_dict()["findings"]
        summary = next(
            item
            for item in findings
            if item["finding_id"] == "identity-risk-none-observed"
        )
        self.assertEqual("UNKNOWN", summary["status"])

    def test_partial_empty_model_result_is_unknown_not_not_applicable(self) -> None:
        snapshot = load_fixture(FIXTURE)
        resource_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/"
            "accounts/aoai-public"
        )
        snapshot["ai_details"]["deployments"][resource_id] = []
        snapshot["coverage_gaps"].append(
            {
                "component": "AI Model Deployments",
                "scope": resource_id,
                "reason": "Synthetic page two failure",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
                "collected_at": "2026-12-16T18:45:00Z",
            }
        )
        findings = evaluate_snapshot(snapshot).to_dict()["findings"]
        item = next(
            finding
            for finding in findings
            if finding["resource_id"] == resource_id
            and finding["control"] == "AI model lifecycle"
        )
        self.assertEqual("UNKNOWN", item["status"])

    def test_partial_healthy_defender_subset_is_unknown(self) -> None:
        snapshot = load_fixture(FIXTURE)
        subscription_id = "11111111-1111-1111-1111-111111111111"
        assessment = snapshot["defender"]["assessments"][subscription_id][0]
        assessment["properties"]["status"]["code"] = "Healthy"
        snapshot["coverage_gaps"].append(
            {
                "component": "Defender for Cloud Assessments",
                "scope": f"/subscriptions/{subscription_id}",
                "reason": "Synthetic later page failure",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
                "collected_at": "2026-12-16T18:45:00Z",
            }
        )
        findings = evaluate_snapshot(snapshot).to_dict()["findings"]
        item = next(
            finding
            for finding in findings
            if finding["finding_id"].startswith("defender-ai-readable")
        )
        self.assertEqual("UNKNOWN", item["status"])


if __name__ == "__main__":
    unittest.main()
