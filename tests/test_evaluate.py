import copy
import unittest
from pathlib import Path

from aixsec.assessment.evaluate import (
    _attach_inventory_findings,
    _build_inventory,
)
from aixsec.assessment.models import _report_summary
from aixsec.evaluate import evaluate_snapshot
from aixsec.models import (
    ControlStatus,
    Evidence,
    EvidenceKind,
    Finding,
    Severity,
)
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

    def test_every_finding_has_actionable_structured_guidance(self) -> None:
        payload = self.report.to_dict()
        required = {
            "disposition",
            "what_was_observed",
            "why_it_matters",
            "affected_scope",
            "responsible_role",
            "where_to_go",
            "next_steps",
            "expected_outcome",
            "if_unmet",
            "manual_checklist",
            "severity_note",
            "status_explanation",
        }
        for finding in payload["findings"]:
            guidance = finding["guidance"]
            self.assertTrue(
                required.issubset(guidance),
                finding["title"],
            )
            self.assertTrue(guidance["next_steps"], finding["title"])
            self.assertEqual(
                guidance["next_steps"][0],
                finding["recommendation"],
            )

        rag = next(
            item
            for item in payload["findings"]
            if item["finding_id"] == "manual-rag-data-leakage"
        )
        self.assertEqual(
            "Check who can see private documents in AI answers",
            rag["title"],
        )
        self.assertTrue(rag["guidance"]["manual_checklist"])
        self.assertFalse(rag["guidance"]["detected_incident"])
        steps = " ".join(rag["guidance"]["next_steps"])
        self.assertIn("document not applicable and stop", steps)
        self.assertIn("search/index permission mapping", steps)
        self.assertIn("answers and citations", steps)

    def test_denial_summary_separates_scanner_and_historical_origins(self) -> None:
        payload = self.report.to_dict()
        scanner = sum(
            item.get("explicit_denial") is True
            and item.get("origin") == "SCANNER_COVERAGE_GAP"
            for item in payload["access_events"]
        )
        historical = sum(
            item.get("explicit_denial") is True
            and item.get("origin") != "SCANNER_COVERAGE_GAP"
            for item in payload["access_events"]
        )
        self.assertEqual(
            scanner,
            payload["summary"]["scanner_explicit_denial_count"],
        )
        self.assertEqual(
            historical,
            payload["summary"]["historical_explicit_denial_count"],
        )
        self.assertEqual(
            scanner + historical,
            payload["summary"]["explicit_denial_count"],
        )

    def test_pass_unknown_and_not_applicable_guidance_are_state_safe(self) -> None:
        payload = self.report.to_dict()
        passing = next(
            item
            for item in payload["findings"]
            if item["status"] == "PASS"
        )
        unknown = next(
            item
            for item in payload["findings"]
            if item["status"] == "UNKNOWN"
        )
        not_applicable = next(
            item
            for item in payload["findings"]
            if item["status"] == "NOT_APPLICABLE"
        )
        self.assertIn(
            "Make no configuration change",
            passing["recommendation"],
        )
        self.assertNotIn(
            "disable",
            " ".join(passing["guidance"]["next_steps"]).lower(),
        )
        self.assertIn(
            "do not grant",
            " ".join(unknown["guidance"]["next_steps"]).lower(),
        )
        self.assertIn(
            "not applicable",
            not_applicable["recommendation"].lower(),
        )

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

    def test_unknown_or_alternate_logging_does_not_create_correlated_failure(self) -> None:
        resource_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/only-public"
        )

        def snapshot():
            value = load_fixture(FIXTURE)
            value = copy.deepcopy(value)
            value["resources"] = [
                {
                    "id": resource_id,
                    "name": "only-public",
                    "type": "Microsoft.CognitiveServices/accounts",
                    "kind": "OpenAI",
                    "subscriptionId": "11111111-1111-1111-1111-111111111111",
                    "resourceGroup": "rg",
                    "properties": {
                        "publicNetworkAccess": "Enabled",
                        "networkAcls": {"defaultAction": "Allow"},
                        "disableLocalAuth": True,
                    },
                }
            ]
            value["role_assignments"] = []
            value["role_definitions"] = {}
            value["defender"]["assessments"] = {}
            value["monitor"]["diagnostic_settings"] = {resource_id: None}
            value["sentinel"]["routes"] = []
            value["sentinel"]["ingestion"] = {}
            return value

        unreadable = evaluate_snapshot(snapshot())
        self.assertFalse(
            any(finding.control == "Correlated AI risk" for finding in unreadable.findings)
        )

        alternate = snapshot()
        alternate["monitor"]["diagnostic_settings"][resource_id] = [
            {
                "id": "storage-setting",
                "properties": {
                    "storageAccountId": (
                        "/subscriptions/11111111-1111-1111-1111-111111111111/"
                        "resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/archive"
                    ),
                    "logs": [{"category": "Audit", "enabled": True}],
                },
            }
        ]
        alternate_report = evaluate_snapshot(alternate)
        self.assertFalse(
            any(
                finding.control == "Correlated AI risk"
                for finding in alternate_report.findings
            )
        )

        quiet = snapshot()
        workspace_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/logs"
        )
        quiet["monitor"]["diagnostic_settings"][resource_id] = [
            {
                "id": "workspace-setting",
                "properties": {
                    "workspaceId": workspace_id,
                    "logs": [{"category": "Audit", "enabled": True}],
                },
            }
        ]
        quiet["sentinel"]["routes"] = [
            {
                "source_id": resource_id.upper(),
                "workspace_id": workspace_id.upper(),
                "setting_id": "workspace-setting",
                "enabled_categories": ["Audit"],
                "enabled_category_groups": [],
                "destination_status": "INCLUDED",
            }
        ]
        quiet["sentinel"]["ingestion"] = {workspace_id: []}
        quiet_report = evaluate_snapshot(quiet)
        self.assertFalse(
            any(finding.control == "Correlated AI risk" for finding in quiet_report.findings)
        )

    def test_apim_gateway_ingress_and_relationships_stay_separate(self) -> None:
        payload = self.report.to_dict()
        public_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-gateway/providers/Microsoft.ApiManagement/"
            "service/ai-public-gateway"
        )
        private_id = (
            "/subscriptions/22222222-2222-2222-2222-222222222222/"
            "resourceGroups/rg-gateway/providers/Microsoft.ApiManagement/"
            "service/private-gateway"
        )
        internal_id = (
            "/subscriptions/22222222-2222-2222-2222-222222222222/"
            "resourceGroups/rg-gateway/providers/Microsoft.ApiManagement/"
            "service/internal-gateway"
        )
        public_resource = next(
            item
            for item in payload["inventory"]
            if item["id"] == public_id
        )
        private_resource = next(
            item
            for item in payload["inventory"]
            if item["id"] == private_id
        )
        internal_resource = next(
            item
            for item in payload["inventory"]
            if item["id"] == internal_id
        )
        self.assertEqual("API Management", public_resource["resource_family"])
        self.assertEqual(
            "DIRECT_AI_BACKEND_OBSERVED",
            public_resource["ai_gateway_relationship"]["relationship_state"],
        )
        self.assertEqual(
            "PUBLIC_ENDPOINT_CONFIGURED",
            public_resource["apim_network"]["effective_gateway_posture"],
        )
        self.assertEqual(
            "PRIVATE_ENDPOINT_ONLY_INGRESS",
            private_resource["apim_network"]["effective_gateway_posture"],
        )
        self.assertEqual(
            1,
            private_resource["apim_network"][
                "nested_approved_gateway_connection_count"
            ],
        )
        self.assertEqual(
            1,
            private_resource["apim_network"][
                "effective_approved_private_endpoint_count"
            ],
        )
        self.assertEqual(
            1,
            private_resource["apim_network"][
                "approved_private_endpoint_resource_count"
            ],
        )
        self.assertEqual(
            "INTERNAL_VNET_PUBLIC_SETTING_UNRESOLVED",
            internal_resource["apim_network"]["effective_gateway_posture"],
        )
        public_ingress = next(
            item
            for item in payload["findings"]
            if item["finding_id"].startswith("apim-ingress-")
            and item["resource_id"] == public_id
        )
        private_ingress = next(
            item
            for item in payload["findings"]
            if item["finding_id"].startswith("apim-ingress-")
            and item["resource_id"] == private_id
        )
        internal_ingress = next(
            item
            for item in payload["findings"]
            if item["finding_id"].startswith("apim-ingress-")
            and item["resource_id"] == internal_id
        )
        relationship = next(
            item
            for item in payload["findings"]
            if item["finding_id"].startswith("apim-ai-relationship-")
            and item["resource_id"] == public_id
        )
        internal_relationship = next(
            item
            for item in payload["findings"]
            if item["finding_id"].startswith("apim-ai-relationship-")
            and item["resource_id"] == internal_id
        )
        self.assertEqual("REVIEW", public_ingress["status"])
        self.assertEqual("HIGH", public_ingress["severity"])
        self.assertEqual("PASS", private_ingress["status"])
        self.assertEqual("REVIEW", internal_ingress["status"])
        self.assertEqual("UNKNOWN", internal_relationship["status"])
        evidence = relationship["evidence"][0]["data"]
        self.assertEqual(
            "Disabled",
            evidence["matched_backend_network_posture"][0][
                "public_network_access"
            ],
        )
        self.assertNotIn("serviceUrl", str(evidence))
        inventory_coverage = next(
            item
            for item in payload["coverage_matrix"]
            if item["subscription_id"]
            == "22222222-2222-2222-2222-222222222222"
            and item["control"] == "Inventory"
        )
        self.assertEqual("PARTIAL", inventory_coverage["state"])

    def test_disabled_apim_with_pending_private_path_is_review(self) -> None:
        snapshot = load_fixture(FIXTURE)
        resource = next(
            item
            for item in snapshot["resources"]
            if item.get("name") == "private-gateway"
        )
        resource["properties"]["virtualNetworkType"] = "None"
        resource["properties"]["privateEndpointConnections"][0]["properties"][
            "privateLinkServiceConnectionState"
        ]["status"] = "Pending"
        private_endpoint = next(
            item
            for item in snapshot["resources"]
            if item.get("name") == "apim-gateway-pe"
        )
        private_endpoint["properties"]["privateLinkServiceConnections"][0][
            "properties"
        ]["privateLinkServiceConnectionState"]["status"] = "Pending"
        payload = evaluate_snapshot(snapshot).to_dict()
        inventory = next(
            item
            for item in payload["inventory"]
            if item.get("name") == "private-gateway"
        )
        finding = next(
            item
            for item in payload["findings"]
            if item["finding_id"].startswith("apim-ingress-")
            and item["resource_id"] == inventory["id"]
        )
        self.assertEqual(
            "PUBLIC_DISABLED_PRIVATE_PATH_UNVERIFIED",
            inventory["apim_network"]["effective_gateway_posture"],
        )
        self.assertEqual(
            2,
            inventory["apim_network"]["gateway_connection_state_counts"][
                "pending"
            ],
        )
        self.assertEqual(
            1,
            inventory["apim_network"][
                "nested_gateway_connection_state_counts"
            ]["pending"],
        )
        self.assertEqual(
            1,
            inventory["apim_network"][
                "private_endpoint_resource_state_counts"
            ]["pending"],
        )
        self.assertEqual(
            1,
            inventory["apim_network"][
                "effective_gateway_connection_state_counts"
            ]["pending"],
        )
        self.assertEqual("REVIEW", finding["status"])

        private_endpoint["properties"]["privateLinkServiceConnections"][0][
            "properties"
        ]["privateLinkServiceConnectionState"]["status"] = "Approved"
        contradictory_payload = evaluate_snapshot(snapshot).to_dict()
        contradictory_inventory = next(
            item
            for item in contradictory_payload["inventory"]
            if item.get("name") == "private-gateway"
        )
        self.assertEqual(
            1,
            contradictory_inventory["apim_network"][
                "gateway_connection_conflict_count"
            ],
        )
        self.assertEqual(
            0,
            contradictory_inventory["apim_network"][
                "effective_approved_private_endpoint_count"
            ],
        )
        self.assertEqual(
            "PUBLIC_DISABLED_PRIVATE_PATH_UNVERIFIED",
            contradictory_inventory["apim_network"][
                "effective_gateway_posture"
            ],
        )

        resource["properties"]["privateEndpointConnections"][0]["properties"][
            "privateLinkServiceConnectionState"
        ]["status"] = "Approved"
        resource["properties"]["virtualNetworkType"] = "Internal"
        conflicting_payload = evaluate_snapshot(snapshot).to_dict()
        conflicting_inventory = next(
            item
            for item in conflicting_payload["inventory"]
            if item.get("name") == "private-gateway"
        )
        conflicting_finding = next(
            item
            for item in conflicting_payload["findings"]
            if item["finding_id"].startswith("apim-ingress-")
            and item["resource_id"] == conflicting_inventory["id"]
        )
        self.assertEqual(
            "CONFLICTING_CLASSIC_VNET_AND_PRIVATE_ENDPOINT",
            conflicting_inventory["apim_network"][
                "effective_gateway_posture"
            ],
        )
        self.assertEqual("REVIEW", conflicting_finding["status"])

        resource["properties"]["virtualNetworkType"] = "None"
        resource["sku"] = {}
        unknown_tier_payload = evaluate_snapshot(snapshot).to_dict()
        unknown_tier_inventory = next(
            item
            for item in unknown_tier_payload["inventory"]
            if item.get("name") == "private-gateway"
        )
        unknown_tier_finding = next(
            item
            for item in unknown_tier_payload["findings"]
            if item["finding_id"].startswith("apim-ingress-")
            and item["resource_id"] == unknown_tier_inventory["id"]
        )
        self.assertEqual(
            "PRIVATE_ENDPOINT_TIER_UNVERIFIED",
            unknown_tier_inventory["apim_network"][
                "effective_gateway_posture"
            ],
        )
        self.assertEqual("UNKNOWN", unknown_tier_finding["status"])

        resource["sku"] = {"name": "Premium"}
        resource["properties"].pop("virtualNetworkType", None)
        missing_mode_payload = evaluate_snapshot(snapshot).to_dict()
        missing_mode_inventory = next(
            item
            for item in missing_mode_payload["inventory"]
            if item.get("name") == "private-gateway"
        )
        missing_mode_finding = next(
            item
            for item in missing_mode_payload["findings"]
            if item["finding_id"].startswith("apim-ingress-")
            and item["resource_id"] == missing_mode_inventory["id"]
        )
        self.assertEqual(
            "PRIVATE_ENDPOINT_MODE_UNVERIFIED",
            missing_mode_inventory["apim_network"][
                "effective_gateway_posture"
            ],
        )
        self.assertEqual("UNKNOWN", missing_mode_finding["status"])

        resource["sku"] = {"name": "Standard"}
        resource["properties"]["virtualNetworkType"] = "Internal"
        unsupported_mode_payload = evaluate_snapshot(snapshot).to_dict()
        unsupported_mode_inventory = next(
            item
            for item in unsupported_mode_payload["inventory"]
            if item.get("name") == "private-gateway"
        )
        unsupported_mode_finding = next(
            item
            for item in unsupported_mode_payload["findings"]
            if item["finding_id"].startswith("apim-ingress-")
            and item["resource_id"] == unsupported_mode_inventory["id"]
        )
        self.assertEqual(
            "PRIVATE_ENDPOINT_MODE_UNVERIFIED",
            unsupported_mode_inventory["apim_network"][
                "effective_gateway_posture"
            ],
        )
        self.assertEqual("UNKNOWN", unsupported_mode_finding["status"])

        resource["sku"] = {"name": "StandardV2"}
        resource["properties"]["virtualNetworkType"] = "External"
        v2_payload = evaluate_snapshot(snapshot).to_dict()
        v2_inventory = next(
            item
            for item in v2_payload["inventory"]
            if item.get("name") == "private-gateway"
        )
        v2_finding = next(
            item
            for item in v2_payload["findings"]
            if item["finding_id"].startswith("apim-ingress-")
            and item["resource_id"] == v2_inventory["id"]
        )
        self.assertEqual(
            "PRIVATE_ENDPOINT_WITH_V2_OUTBOUND_INTEGRATION",
            v2_inventory["apim_network"]["effective_gateway_posture"],
        )
        self.assertTrue(
            v2_inventory["apim_network"][
                "v2_outbound_integration_supported"
            ]
        )
        self.assertEqual("PASS", v2_finding["status"])

    def test_direct_apim_state_requires_retained_inventory_match(self) -> None:
        snapshot = load_fixture(FIXTURE)
        relationship = next(
            value
            for key, value in snapshot["apim"]["relationships"].items()
            if key.endswith("/ai-public-gateway")
        )
        relationship["matched_resource_ids"] = [
            "/subscriptions/111/resourceGroups/missing/providers/"
            "Microsoft.CognitiveServices/accounts/not-in-inventory"
        ]
        payload = evaluate_snapshot(snapshot).to_dict()
        inventory = next(
            item
            for item in payload["inventory"]
            if item.get("name") == "ai-public-gateway"
        )
        finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "AI gateway relationship"
            and item["resource_id"] == inventory["id"]
        )
        self.assertEqual(
            "UNRESOLVED_MATCHED_RESOURCE_MISSING",
            inventory["ai_gateway_relationship"]["relationship_state"],
        )
        self.assertEqual([], inventory["ai_gateway_relationship"]["matched_resource_ids"])
        self.assertEqual("REVIEW", finding["status"])

    def test_inventory_keys_and_related_findings_are_exact(self) -> None:
        first_id = (
            "/subscriptions/111/resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/shared-name"
        )
        second_id = (
            "/subscriptions/222/resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/shared-name"
        )
        snapshot = {
            "resources": [
                {
                    "id": first_id,
                    "name": "shared-name",
                    "type": "Microsoft.CognitiveServices/accounts",
                    "kind": "OpenAI",
                    "subscriptionId": "111",
                    "resourceGroup": "rg",
                },
                {
                    "id": first_id.upper(),
                    "name": "shared-name",
                    "type": "Microsoft.CognitiveServices/accounts",
                    "kind": "OpenAI",
                    "subscriptionId": "111",
                    "resourceGroup": "rg",
                },
                {
                    "id": second_id,
                    "name": "shared-name",
                    "type": "Microsoft.CognitiveServices/accounts",
                    "kind": "OpenAI",
                    "subscriptionId": "222",
                    "resourceGroup": "rg",
                },
            ],
            "dependencies": [],
            "sentinel": {},
            "apim": {},
            "role_assignments": [],
        }
        inventory = _build_inventory(snapshot)
        self.assertEqual(2, len(inventory))
        evidence = Evidence(
            kind=EvidenceKind.OBSERVED,
            summary="Synthetic",
            source="Test",
            collected_at="2026-12-17T00:00:00Z",
        )
        findings = [
            Finding(
                finding_id="scope-fallback",
                control="Synthetic",
                title="Nested resource finding",
                status=ControlStatus.REVIEW,
                severity=Severity.MEDIUM,
                scope=first_id,
                resource_id=f"{first_id}/deployments/model",
                recommendation="Review.",
                evidence=[evidence],
            ),
            Finding(
                finding_id="exact-second",
                control="Synthetic",
                title="Second resource finding",
                status=ControlStatus.FAIL,
                severity=Severity.HIGH,
                scope=second_id.upper(),
                recommendation="Review.",
                evidence=[copy.deepcopy(evidence)],
            ),
            Finding(
                finding_id="broad-subscription",
                control="Synthetic",
                title="Broad scope",
                status=ControlStatus.UNKNOWN,
                severity=Severity.HIGH,
                scope="/subscriptions/111",
                recommendation="Review.",
                evidence=[copy.deepcopy(evidence)],
            ),
        ]
        _attach_inventory_findings(inventory, findings)
        related = {
            item["subscription_id"]: item["related_finding_ids"]
            for item in inventory
        }
        self.assertEqual(["scope-fallback"], related["111"])
        self.assertEqual(["exact-second"], related["222"])

    def test_resource_group_summary_normalizes_arm_path_casing(self) -> None:
        summary = _report_summary(
            [],
            [
                {
                    "subscription_id": "ABC",
                    "resource_group": "Rg-AI",
                },
                {
                    "subscription_id": "abc",
                    "resource_group": "rg-ai",
                },
                {
                    "subscription_id": "DEF",
                    "resource_group": "RG-AI",
                },
            ],
            [],
            [],
            [],
            [],
            [],
        )
        self.assertEqual(2, summary["resource_group_count"])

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

    def test_registration_missing_is_unknown_but_ca_status_is_independent(self) -> None:
        snapshot = load_fixture(FIXTURE)
        principal_id = "50000000-0000-0000-0000-000000000001"
        snapshot["graph"]["registrations"] = []
        snapshot["graph"]["registration_report"] = {
            "attempted": True,
            "state": "COMPLETE",
            "complete": True,
            "target_user_ids": [principal_id],
            "returned_target_user_ids": [],
            "valid_target_user_ids": [],
            "invalid_target_user_ids": [],
            "unreturned_target_user_ids": [principal_id],
        }

        payload = evaluate_snapshot(snapshot).to_dict()
        registration = next(
            item
            for item in payload["findings"]
            if item["title"].startswith(
                "Authentication registration evidence is unknown"
            )
        )
        conditional_access = next(
            item
            for item in payload["findings"]
            if item["title"].startswith(
                "Review effective MFA, device, and risk coverage"
            )
        )
        self.assertEqual("UNKNOWN", registration["status"])
        self.assertIn(
            "current intended Azure CLI tenant/session",
            registration["recommendation"],
        )
        self.assertIn(
            "Authentication methods > Activity",
            registration["guidance"]["where_to_go"],
        )
        self.assertEqual(
            "NOT_RETURNED_BY_COMPLETE_REPORT",
            registration["evidence"][0]["data"][
                "registration_evidence_state"
            ],
        )
        self.assertEqual("FAIL", conditional_access["status"])

    def test_explicit_false_registration_is_valid_observed_evidence(self) -> None:
        snapshot = load_fixture(FIXTURE)
        principal_id = "50000000-0000-0000-0000-000000000001"
        snapshot["graph"]["registrations"] = [
            {
                "id": principal_id,
                "isMfaRegistered": False,
                "isMfaCapable": False,
                "methodsRegistered": [],
                "evidenceValid": True,
            }
        ]
        snapshot["graph"]["registration_report"] = {
            "attempted": True,
            "state": "COMPLETE",
            "complete": True,
            "target_user_ids": [principal_id],
            "returned_target_user_ids": [principal_id],
            "valid_target_user_ids": [principal_id],
            "invalid_target_user_ids": [],
            "unreturned_target_user_ids": [],
        }

        payload = evaluate_snapshot(snapshot).to_dict()
        unknown_registration = [
            item
            for item in payload["findings"]
            if item["title"].startswith(
                "Authentication registration evidence is unknown"
            )
        ]
        self.assertEqual([], unknown_registration)
        conditional_access = next(
            item
            for item in payload["findings"]
            if item["title"].startswith(
                "Review effective MFA, device, and risk coverage"
            )
        )
        registration_evidence = next(
            evidence
            for evidence in conditional_access["evidence"]
            if "registration" in evidence["source"].lower()
        )
        self.assertIs(
            False,
            registration_evidence["data"]["is_mfa_registered"],
        )
        self.assertIs(
            False,
            registration_evidence["data"]["is_mfa_capable"],
        )

    def test_invalid_registration_record_is_unknown(self) -> None:
        snapshot = load_fixture(FIXTURE)
        principal_id = "50000000-0000-0000-0000-000000000001"
        snapshot["graph"]["registrations"] = [
            {
                "id": principal_id,
                "isMfaRegistered": None,
                "isMfaCapable": True,
                "methodsRegistered": None,
                "evidenceValid": False,
            }
        ]
        snapshot["graph"]["registration_report"] = {
            "attempted": True,
            "state": "COMPLETE",
            "complete": True,
            "target_user_ids": [principal_id],
            "returned_target_user_ids": [principal_id],
            "valid_target_user_ids": [],
            "invalid_target_user_ids": [principal_id],
            "unreturned_target_user_ids": [],
        }
        payload = evaluate_snapshot(snapshot).to_dict()
        registration = next(
            item
            for item in payload["findings"]
            if item["title"].startswith(
                "Authentication registration evidence is unknown"
            )
        )
        self.assertEqual("UNKNOWN", registration["status"])
        self.assertEqual(
            "INVALID_TARGET_RECORD",
            registration["evidence"][0]["data"][
                "registration_evidence_state"
            ],
        )

    def test_unavailable_graph_signins_are_not_reported_as_zero(self) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot["graph"]["sign_ins"] = None
        snapshot["coverage_gaps"].append(
            {
                "component": "Microsoft Graph Session",
                "scope": (
                    "/tenants/"
                    "00000000-0000-0000-0000-000000000001"
                ),
                "reason": "safe Graph token failure",
                "error_code": "GRAPH_TOKEN_UNAVAILABLE",
                "status": "UNKNOWN",
            }
        )
        payload = evaluate_snapshot(snapshot).to_dict()
        conditional_access = next(
            item
            for item in payload["findings"]
            if item["title"].startswith(
                "Review effective MFA, device, and risk coverage"
            )
        )
        analysis = next(
            evidence
            for evidence in conditional_access["evidence"]
            if evidence["source"] == "AIxSec Conditional Access analysis"
        )
        self.assertIsNone(analysis["data"]["sign_in_count"])
        self.assertEqual(
            "UNAVAILABLE",
            analysis["data"]["sign_in_evidence_state"],
        )

    def test_per_user_signin_gap_is_not_reported_as_zero(self) -> None:
        snapshot = load_fixture(FIXTURE)
        principal_id = "50000000-0000-0000-0000-000000000001"
        snapshot["graph"]["sign_ins"] = [
            {
                "id": "other-user-signin",
                "userId": "99999999-9999-9999-9999-999999999999",
                "conditionalAccessStatus": "success",
            }
        ]
        snapshot["coverage_gaps"].append(
            {
                "component": "Graph Privileged Sign-ins",
                "scope": principal_id,
                "reason": "target user read failed",
                "error_code": "UnknownError",
                "status": "UNKNOWN",
            }
        )
        payload = evaluate_snapshot(snapshot).to_dict()
        conditional_access = next(
            item
            for item in payload["findings"]
            if item["title"].startswith(
                "Review effective MFA, device, and risk coverage"
            )
        )
        analysis = next(
            evidence
            for evidence in conditional_access["evidence"]
            if evidence["source"] == "AIxSec Conditional Access analysis"
        )
        self.assertIsNone(analysis["data"]["sign_in_count"])
        self.assertEqual(
            "PARTIAL",
            analysis["data"]["sign_in_evidence_state"],
        )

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
