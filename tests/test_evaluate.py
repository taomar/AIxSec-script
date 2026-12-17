import copy
import unittest
from pathlib import Path

from aixsec.assessment.evaluate import (
    _attach_inventory_findings,
    _build_inventory,
    _build_landing_zone_alignment,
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

    def _minimal_snapshot(self) -> dict:
        snapshot = load_fixture(FIXTURE)
        subscription = copy.deepcopy(snapshot["subscriptions"][0])
        subscription_id = subscription["subscriptionId"]
        snapshot["subscriptions"] = [subscription]
        snapshot["subscription_containers"] = []
        snapshot["management_groups"] = []
        snapshot["resource_groups"] = []
        snapshot["resources"] = []
        snapshot["dependencies"] = []
        snapshot["role_assignments"] = []
        snapshot["role_definitions"] = {}
        snapshot["pim"] = {
            "eligibility_instances": [],
            "assignment_instances": [],
            "policy_assignments": [],
        }
        snapshot["policy"] = {
            "assignments": [],
            "exemptions": [],
            "definitions": {},
            "states": [],
        }
        snapshot["cost"] = {
            "budgets": {subscription_id: []},
            "scheduled_actions": {subscription_id: []},
            "alerts": {subscription_id: []},
        }
        snapshot["monitor"] = {
            "diagnostic_settings": {},
            "diagnostic_categories": {},
            "entra_diagnostic_settings": [],
            "entra_diagnostic_categories": [],
            "entra_routes": [],
            "activity_log_alerts": {subscription_id: []},
            "scheduled_query_rules": {subscription_id: []},
            "action_groups": {subscription_id: []},
            "activity_events": {subscription_id: []},
        }
        snapshot["defender"] = {
            "assessments": {subscription_id: []},
            "pricings": {subscription_id: []},
            "resource_pricings": {},
        }
        snapshot["ai_details"] = {
            "deployments": {},
            "rai_policies": {},
            "account_connections": {},
            "project_connections": {},
            "app_insights_components": {},
            "app_insights_links": [],
            "app_insights_connection_issues": [],
        }
        snapshot["apim"] = {"relationships": {}}
        snapshot["sentinel"] = {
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
        }
        snapshot["graph"] = {
            "conditional_access": [],
            "risky_users": [],
            "objects": {},
            "group_members": {},
            "sign_ins": [],
            "registrations": [],
            "registration_report": {
                "attempted": True,
                "state": "COMPLETE",
                "complete": True,
            },
        }
        snapshot["coverage_gaps"] = []
        snapshot["sources"] = []
        return snapshot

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

    def test_zero_assessable_scope_emits_coverage_only(self) -> None:
        snapshot = self._minimal_snapshot()
        snapshot["subscriptions"] = []
        snapshot["metadata"]["scope"]["coverage_only"] = True
        snapshot["coverage_gaps"] = [
            {
                "component": "Subscription Discovery",
                "scope": "/tenants/tenant",
                "reason": "No assessable subscriptions.",
                "error_code": "NO_ASSESSABLE_SUBSCRIPTIONS",
                "status": "UNKNOWN",
            }
        ]
        payload = evaluate_snapshot(snapshot).to_dict()
        self.assertEqual(
            {"Coverage"},
            {item["control"] for item in payload["findings"]},
        )
        self.assertEqual([], payload["budget_assessments"])
        self.assertEqual([], payload["access_reviews"])
        self.assertEqual([], payload["policy_decisions"])

    def test_local_auth_pass_does_not_hide_rbac_gap(self) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        resource_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.CognitiveServices/accounts/ai"
        )
        snapshot["resources"] = [
            {
                "id": resource_id,
                "name": "ai",
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "OpenAI",
                "subscriptionId": subscription_id,
                "properties": {"disableLocalAuth": True},
            }
        ]
        snapshot["coverage_gaps"].append(
            {
                "component": "RBAC Assignments",
                "scope": resource_id,
                "reason": "Synthetic denial",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )
        finding = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "AI key access"
        )
        self.assertEqual("UNKNOWN", finding["status"])
        evidence = finding["evidence"][0]["data"]
        self.assertEqual("PASS", evidence["authentication_setting_status"])
        self.assertIsNone(
            evidence["permission_may_permit_key_access"]
        )
        self.assertFalse(evidence["permission_evidence_complete"])

    def test_budget_assessment_ids_are_unique_and_status_safe(self) -> None:
        snapshot = self._minimal_snapshot()
        first = snapshot["subscriptions"][0]
        second = copy.deepcopy(first)
        second["subscriptionId"] = (
            "22222222-2222-2222-2222-222222222222"
        )
        second["displayName"] = "Second"
        snapshot["subscriptions"].append(second)
        first_id = first["subscriptionId"]
        second_id = second["subscriptionId"]
        snapshot["cost"] = {
            "budgets": {first_id: [], second_id: []},
            "scheduled_actions": {first_id: [], second_id: []},
            "alerts": {first_id: [], second_id: []},
        }
        snapshot["monitor"]["action_groups"][second_id] = []
        snapshot["coverage_gaps"].append(
            {
                "component": "Cost Budgets",
                "scope": f"/subscriptions/{first_id}",
                "reason": "Synthetic partial page",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )
        assessments = evaluate_snapshot(snapshot).to_dict()[
            "budget_assessments"
        ]
        assessment_ids = [
            item["assessment_id"] for item in assessments
        ]
        self.assertTrue(all(assessment_ids))
        self.assertEqual(
            len(assessment_ids),
            len(set(assessment_ids)),
        )
        partial_budget = next(
            item
            for item in assessments
            if item["subscription_id"] == first_id
            and item["kind"] == "budget-coverage"
        )
        self.assertEqual("UNKNOWN", partial_budget["status"])
        self.assertIn("Resolve", partial_budget["action"])
        self.assertNotIn("Create", partial_budget["action"])

    def test_custom_privilege_wildcard_is_consistent(self) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        role_id = (
            "/providers/Microsoft.Authorization/roleDefinitions/"
            "custom-role-operator"
        )
        assignment_id = (
            f"/subscriptions/{subscription_id}/providers/"
            "Microsoft.Authorization/roleAssignments/custom"
        )
        snapshot["role_definitions"] = {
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
        snapshot["role_assignments"] = [
            {
                "id": assignment_id,
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "user-one",
                    "principalType": "User",
                    "scope": f"/subscriptions/{subscription_id}",
                },
                "observedAtScopes": [
                    f"/subscriptions/{subscription_id}"
                ],
            }
        ]
        payload = evaluate_snapshot(snapshot).to_dict()
        self.assertEqual(
            "FAIL",
            next(
                item
                for item in payload["findings"]
                if item.get("resource_id") == assignment_id
                and item["control"] == "RBAC and PIM"
            )["status"],
        )
        self.assertEqual("FAIL", payload["access_reviews"][0]["status"])
        snapshot["role_definitions"][role_id.lower()][
            "properties"
        ]["permissions"][0]["notActions"] = [
            "Microsoft.Authorization/roleAssignments/write"
        ]
        payload = evaluate_snapshot(snapshot).to_dict()
        summary = next(
            item
            for item in payload["findings"]
            if item["finding_id"] == "rbac-privileged-summary"
        )
        self.assertEqual("PASS", summary["status"])
        self.assertEqual("REVIEW", payload["access_reviews"][0]["status"])

    def test_pim_eligibility_does_not_replace_active_assignment(self) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        scope = f"/subscriptions/{subscription_id}"
        role_id = (
            "/providers/Microsoft.Authorization/roleDefinitions/owner"
        )
        snapshot["role_definitions"] = {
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
        snapshot["role_assignments"] = [
            {
                "id": f"{scope}/providers/Microsoft.Authorization/roleAssignments/owner",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "owner-user",
                    "principalType": "User",
                    "scope": scope,
                },
                "observedAtScopes": [scope],
            }
        ]
        snapshot["pim"]["eligibility_instances"] = [
            {
                "id": f"{scope}/eligibility/owner",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "owner-user",
                    "scope": scope,
                },
            }
        ]
        snapshot["coverage_gaps"].append(
            {
                "component": "PIM roleAssignmentScheduleInstances",
                "scope": scope,
                "reason": "Synthetic active schedule denial",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )
        payload = evaluate_snapshot(snapshot).to_dict()
        assignment = payload["access_reviews"][0]["assignments"][0]
        self.assertEqual(
            "active-duration-unknown",
            assignment["pim_state"],
        )
        self.assertTrue(assignment["active_assignment_observed"])
        self.assertTrue(assignment["pim_eligibility_observed"])
        self.assertEqual(
            1,
            payload["access_reviews"][0]["active_assignment_count"],
        )
        self.assertEqual(
            1,
            payload["access_reviews"][0]["eligible_assignment_count"],
        )

    def test_pim_schedule_without_scope_is_not_inferred_from_assignment(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        scope = f"/subscriptions/{subscription_id}"
        role_id = (
            "/providers/Microsoft.Authorization/roleDefinitions/owner"
        )
        snapshot["role_definitions"] = {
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
        snapshot["role_assignments"] = [
            {
                "id": f"{scope}/roleAssignments/owner",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "owner-user",
                    "principalType": "User",
                    "scope": scope,
                },
                "observedAtScopes": [scope],
            }
        ]
        snapshot["pim"]["assignment_instances"] = [
            {
                "id": f"{scope}/schedule/missing-scope",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "owner-user",
                    "endDateTime": "2026-12-20T00:00:00Z",
                },
            }
        ]
        assignment = evaluate_snapshot(snapshot).to_dict()[
            "access_reviews"
        ][0]["assignments"][0]
        self.assertFalse(assignment["pim_active_schedule_observed"])
        self.assertEqual(
            "SCOPE_UNVERIFIED",
            assignment["pim_duration_state"],
        )
        self.assertEqual(
            "active-duration-unknown",
            assignment["pim_state"],
        )
        self.assertFalse(assignment["pim_evidence_complete"])
        snapshot["pim"]["assignment_instances"] = []
        complete_empty = evaluate_snapshot(snapshot).to_dict()[
            "access_reviews"
        ][0]["assignments"][0]
        self.assertEqual(
            "NO_SCHEDULE_INSTANCE",
            complete_empty["pim_duration_state"],
        )
        self.assertEqual(
            "standing-active",
            complete_empty["pim_state"],
        )
        self.assertTrue(complete_empty["pim_evidence_complete"])

    def test_group_targeting_and_or_grant_are_distinct(self) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        scope = f"/subscriptions/{subscription_id}"
        role_id = (
            "/providers/Microsoft.Authorization/roleDefinitions/owner"
        )
        snapshot["role_definitions"] = {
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
        snapshot["role_assignments"] = [
            {
                "id": f"{scope}/assignments/group",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "group-one",
                    "principalType": "Group",
                    "scope": scope,
                },
                "observedAtScopes": [scope],
            }
        ]
        snapshot["graph"]["group_members"] = {
            "group-one": [{"id": "member-one"}]
        }
        snapshot["graph"]["objects"] = {
            "member-one": {"displayName": "Member One"}
        }
        snapshot["graph"]["conditional_access"] = [
            {
                "id": "group-mfa",
                "state": "enabled",
                "conditions": {
                    "users": {
                        "includeUsers": [],
                        "excludeUsers": [],
                        "includeGroups": ["group-one"],
                        "excludeGroups": [],
                    }
                },
                "grantControls": {
                    "operator": "AND",
                    "builtInControls": ["mfa"],
                },
            }
        ]
        finding = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"].startswith("ca-mfa-")
        )
        self.assertEqual("REVIEW", finding["status"])
        evidence = finding["evidence"][0]["data"]
        self.assertEqual(
            ["group-mfa"],
            evidence["matching_required_mfa_policy_ids"],
        )
        snapshot["graph"]["conditional_access"][0][
            "id"
        ] = "mfa-or-device"
        snapshot["graph"]["conditional_access"][0][
            "conditions"
        ]["users"] = {
            "includeUsers": ["member-one"],
            "excludeUsers": [],
        }
        snapshot["graph"]["conditional_access"][0][
            "grantControls"
        ] = {
            "operator": "OR",
            "builtInControls": ["mfa", "compliantDevice"],
        }
        finding = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"].startswith("ca-mfa-")
        )
        self.assertEqual("FAIL", finding["status"])
        evidence = finding["evidence"][0]["data"]
        self.assertEqual(
            ["mfa-or-device"],
            evidence["matching_optional_mfa_policy_ids"],
        )
        self.assertEqual(
            [],
            evidence["matching_required_mfa_policy_ids"],
        )

    def test_cost_alert_match_requires_exact_budget_identity(self) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        budget = {
            "id": (
                f"/subscriptions/{subscription_id}/providers/"
                "Microsoft.Consumption/budgets/alpha"
            ),
            "name": "alpha",
            "properties": {
                "scope": f"/subscriptions/{subscription_id}",
                "amount": 100,
                "currentSpend": {"amount": 50, "unit": "USD"},
                "timePeriod": {
                    "startDate": "2026-01-01T00:00:00Z",
                    "endDate": "2027-01-01T00:00:00Z",
                },
                "notifications": {
                    "actual": {
                        "enabled": True,
                        "thresholdType": "Actual",
                        "contactEmails": ["owner@example.invalid"],
                    },
                    "forecast": {
                        "enabled": True,
                        "thresholdType": "Forecasted",
                        "contactEmails": ["owner@example.invalid"],
                    },
                },
            },
        }
        snapshot["cost"]["budgets"][subscription_id] = [budget]
        snapshot["cost"]["alerts"][subscription_id] = [
            {
                "id": (
                    f"/subscriptions/{subscription_id}/providers/"
                    "Microsoft.CostManagement/alerts/alpha-production"
                ),
                "name": "alpha-production",
                "properties": {
                    "alertType": "Budget",
                    "scope": f"/subscriptions/{subscription_id}",
                    "costEntityId": "alpha-production",
                    "definition": {
                        "type": "Budget",
                        "budgetName": "alpha-production",
                    },
                },
            }
        ]
        assessment = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "budget_assessments"
            ]
            if item.get("name") == "alpha"
        )
        self.assertFalse(
            assessment["threshold_crossed_or_fired"]
        )
        self.assertEqual(
            "none-observed",
            assessment["fired_evidence_state"],
        )
        self.assertEqual([], assessment["ambiguous_alerts"])
        snapshot["cost"]["alerts"][subscription_id][0][
            "properties"
        ]["costEntityId"] = "alpha"
        assessment = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "budget_assessments"
            ]
            if item.get("name") == "alpha"
        )
        self.assertEqual("unknown", assessment["fired_evidence_state"])
        self.assertEqual(1, len(assessment["ambiguous_alerts"]))
        snapshot["cost"]["alerts"][subscription_id][0][
            "properties"
        ]["definition"]["budgetName"] = "alpha"
        assessment = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "budget_assessments"
            ]
            if item.get("name") == "alpha"
        )
        self.assertTrue(assessment["threshold_crossed_or_fired"])
        self.assertEqual("observed", assessment["fired_evidence_state"])

    def test_anomaly_actions_require_insight_kind_and_current_window(self) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        scope = f"/subscriptions/{subscription_id}"
        snapshot["cost"]["scheduled_actions"][subscription_id] = [
            {
                "id": f"{scope}/providers/Microsoft.CostManagement/scheduledActions/valid",
                "name": "valid",
                "kind": "InsightAlert",
                "properties": {
                    "status": "Enabled",
                    "schedule": {
                        "frequency": "Daily",
                        "startDate": "2026-01-01T00:00:00Z",
                        "endDate": "2027-01-01T00:00:00Z",
                    },
                    "notification": {
                        "to": ["owner@example.invalid"]
                    },
                },
            },
            {
                "id": f"{scope}/providers/Microsoft.CostManagement/scheduledActions/email",
                "name": "ordinary-email",
                "kind": "Email",
                "properties": {
                    "status": "Enabled",
                    "schedule": {
                        "frequency": "Daily",
                        "startDate": "2026-01-01T00:00:00Z",
                        "endDate": "2027-01-01T00:00:00Z",
                    },
                    "notification": {
                        "to": ["owner@example.invalid"]
                    },
                },
            },
        ]
        assessments = [
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "budget_assessments"
            ]
            if item["kind"] == "cost-anomaly"
        ]
        self.assertEqual(["valid"], [item["name"] for item in assessments])
        self.assertEqual("PASS", assessments[0]["status"])
        self.assertIn("no configuration change", assessments[0]["action"].lower())
        snapshot["cost"]["scheduled_actions"][subscription_id][0][
            "properties"
        ]["schedule"]["endDate"] = "2025-01-01T00:00:00Z"
        assessment = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "budget_assessments"
            ]
            if item.get("name") == "valid"
        )
        self.assertEqual("FAIL", assessment["status"])
        self.assertEqual("expired", assessment["schedule_state"])

    def test_governance_reconciles_policy_findings(self) -> None:
        payload = self.report.to_dict()
        governance = next(
            item
            for item in payload["landing_zone_alignment"]
            if item["area_id"] == "governance"
        )
        expected = [
            item
            for item in payload["findings"]
            if item["control"] in governance["included_controls"]
        ]
        self.assertEqual(len(expected), governance["finding_count"])
        self.assertEqual([], governance["unmapped_automated_controls"])

    def test_search_and_ml_network_posture_is_consistent(self) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        search_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/search/"
            "providers/Microsoft.Search/searchServices/allowlisted"
        )
        ml_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/ml/"
            "providers/Microsoft.MachineLearningServices/workspaces/"
            "deny-default"
        )
        snapshot["resources"] = [
            {
                "id": search_id,
                "name": "allowlisted",
                "type": "Microsoft.Search/searchServices",
                "subscriptionId": subscription_id,
                "properties": {
                    "publicNetworkAccess": "Enabled",
                    "networkRuleSet": {
                        "ipRules": [{"value": "203.0.113.0/24"}]
                    },
                },
            },
            {
                "id": ml_id,
                "name": "deny-default",
                "type": (
                    "Microsoft.MachineLearningServices/workspaces"
                ),
                "subscriptionId": subscription_id,
                "properties": {
                    "publicNetworkAccess": "Enabled",
                    "networkAcls": {"defaultAction": "Deny"},
                },
            },
        ]
        payload = evaluate_snapshot(snapshot).to_dict()
        network_findings = {
            item["resource_id"]: item
            for item in payload["findings"]
            if item["control"] == "AI network exposure"
        }
        self.assertEqual("REVIEW", network_findings[search_id]["status"])
        self.assertEqual("REVIEW", network_findings[ml_id]["status"])
        decisions = {
            item["scenario"]: item
            for item in payload["policy_decisions"]
        }
        self.assertEqual(
            1,
            decisions["search-any-public"]["current_posture"][
                "selected_networks"
            ],
        )
        self.assertEqual(
            1,
            decisions[
                "machinelearning-any-public"
            ]["current_posture"]["selected_networks"],
        )

    def test_sibling_and_unlinked_management_group_gaps_do_not_apply(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        snapshot["subscriptions"][0][
            "managementGroupAncestorsChain"
        ] = [{"name": "linked-mg"}]
        resource_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-a/"
            "providers/Microsoft.CognitiveServices/accounts/ai"
        )
        snapshot["resources"] = [
            {
                "id": resource_id,
                "name": "ai",
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "OpenAI",
                "subscriptionId": subscription_id,
                "properties": {"disableLocalAuth": True},
            }
        ]
        snapshot["coverage_gaps"] = [
            {
                "component": "RBAC Assignments",
                "scope": (
                    f"/subscriptions/{subscription_id}/"
                    "resourceGroups/rg-b"
                ),
                "reason": "Sibling denial",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            },
            {
                "component": "RBAC Assignments",
                "scope": (
                    "/providers/Microsoft.Management/"
                    "managementGroups/unlinked-mg"
                ),
                "reason": "Unlinked management group denial",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            },
        ]
        finding = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "AI key access"
        )
        self.assertEqual("PASS", finding["status"])
        snapshot["coverage_gaps"].append(
            {
                "component": "RBAC Assignments",
                "scope": (
                    "/providers/Microsoft.Management/"
                    "managementGroups/linked-mg"
                ),
                "reason": "Linked management group denial",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )
        finding = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "AI key access"
        )
        self.assertEqual("UNKNOWN", finding["status"])

    def test_malformed_and_excluded_role_permissions_are_not_clean_grants(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        scope = f"/subscriptions/{subscription_id}"
        role_id = f"{scope}/roleDefinitions/data-role"
        resource_id = (
            f"{scope}/resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/ai"
        )
        snapshot["resources"] = [
            {
                "id": resource_id,
                "name": "ai",
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "OpenAI",
                "subscriptionId": subscription_id,
                "properties": {"disableLocalAuth": True},
            }
        ]
        snapshot["role_assignments"] = [
            {
                "id": f"{scope}/assignments/data-role",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "principal",
                    "principalType": "User",
                    "scope": scope,
                },
                "observedAtScopes": [scope],
            }
        ]
        snapshot["role_definitions"] = {
            role_id.lower(): {
                "properties": {
                    "roleName": "Excluded data action",
                    "permissions": [
                        {
                            "actions": [
                                "Microsoft.CognitiveServices/"
                                "accounts/listKeys/action"
                            ],
                            "notActions": [
                                "Microsoft.CognitiveServices/"
                                "accounts/listKeys/action"
                            ],
                            "dataActions": [
                                "Microsoft.Search/searchServices/"
                                "indexes/documents/read"
                            ],
                            "notDataActions": [
                                "Microsoft.Search/searchServices/"
                                "indexes/documents/read"
                            ],
                        }
                    ],
                }
            }
        }
        payload = evaluate_snapshot(snapshot).to_dict()
        review = payload["access_reviews"][0]
        self.assertEqual([], review["high_impact_permissions"])
        self.assertEqual("REVIEW", review["status"])
        snapshot["role_definitions"][role_id.lower()][
            "properties"
        ]["permissions"] = [{"actions": "malformed"}]
        payload = evaluate_snapshot(snapshot).to_dict()
        review = payload["access_reviews"][0]
        self.assertEqual("UNKNOWN", review["status"])
        self.assertIn(
            "Role definition unreadable",
            review["high_impact_permissions"],
        )
        key_finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "AI key access"
        )
        self.assertEqual("UNKNOWN", key_finding["status"])
        snapshot["role_assignments"][0]["properties"].pop(
            "roleDefinitionId"
        )
        key_finding = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "AI key access"
        )
        self.assertEqual("UNKNOWN", key_finding["status"])

    def test_ca_unknown_group_exclusion_does_not_confirm_mfa(self) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        scope = f"/subscriptions/{subscription_id}"
        role_id = f"{scope}/roleDefinitions/owner"
        snapshot["role_definitions"] = {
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
        snapshot["role_assignments"] = [
            {
                "id": f"{scope}/assignments/owner",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "user-one",
                    "principalType": "User",
                    "scope": scope,
                },
                "observedAtScopes": [scope],
            }
        ]
        snapshot["graph"]["objects"] = {
            "user-one": {"displayName": "User One"}
        }
        snapshot["graph"]["conditional_access"] = [
            {
                "id": "all-except-unknown-group",
                "state": "enabled",
                "conditions": {
                    "users": {
                        "includeUsers": ["All"],
                        "excludeUsers": [],
                        "excludeGroups": ["ca-only-group"],
                    }
                },
                "grantControls": {
                    "operator": "OR",
                    "builtInControls": ["mfa"],
                    "termsOfUse": ["terms"],
                },
            }
        ]
        finding = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"].startswith("ca-mfa-")
        )
        self.assertEqual("UNKNOWN", finding["status"])
        evidence = finding["evidence"][0]["data"]
        self.assertEqual(
            [],
            evidence["matching_required_mfa_policy_ids"],
        )
        self.assertEqual(
            ["all-except-unknown-group"],
            evidence["unresolved_policy_ids"],
        )

    def test_cost_guidance_uses_same_status_safe_assessment_action(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        snapshot["cost"]["budgets"][subscription_id] = []
        snapshot["coverage_gaps"].append(
            {
                "component": "Cost Budgets",
                "scope": f"/subscriptions/{subscription_id}",
                "reason": "Partial read",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )
        payload = evaluate_snapshot(snapshot).to_dict()
        assessment = next(
            item
            for item in payload["budget_assessments"]
            if item["kind"] == "budget-coverage"
        )
        finding = next(
            item
            for item in payload["findings"]
            if item["evidence"][0]["data"].get("assessment_id")
            == assessment["assessment_id"]
        )
        self.assertEqual(
            assessment["action"],
            finding["recommendation"],
        )
        self.assertEqual(
            assessment["action"],
            finding["guidance"]["next_steps"][0],
        )
        self.assertEqual(
            assessment["verify"],
            finding["guidance"]["next_steps"][1],
        )
        self.assertNotIn(
            "grant",
            finding["recommendation"].lower(),
        )

        snapshot["coverage_gaps"] = []
        payload = evaluate_snapshot(snapshot).to_dict()
        confirmed = next(
            item
            for item in payload["budget_assessments"]
            if item["kind"] == "budget-coverage"
        )
        confirmed_finding = next(
            item
            for item in payload["findings"]
            if item["evidence"][0]["data"].get("assessment_id")
            == confirmed["assessment_id"]
        )
        self.assertEqual("FAIL", confirmed["status"])
        self.assertEqual(
            confirmed["action"],
            confirmed_finding["recommendation"],
        )

        scope = f"/subscriptions/{subscription_id}"
        snapshot["cost"]["scheduled_actions"][subscription_id] = [
            {
                "id": (
                    f"{scope}/providers/Microsoft.CostManagement/"
                    "scheduledActions/valid"
                ),
                "name": "valid",
                "kind": "InsightAlert",
                "properties": {
                    "scope": scope,
                    "status": "Enabled",
                    "schedule": {
                        "frequency": "Daily",
                        "startDate": "2026-01-01T00:00:00Z",
                        "endDate": "2027-01-01T00:00:00Z",
                    },
                    "notification": {
                        "to": ["owner@example.invalid"]
                    },
                },
            }
        ]
        payload = evaluate_snapshot(snapshot).to_dict()
        passing = next(
            item
            for item in payload["budget_assessments"]
            if item.get("name") == "valid"
        )
        passing_finding = next(
            item
            for item in payload["findings"]
            if item["evidence"][0]["data"].get("assessment_id")
            == passing["assessment_id"]
        )
        self.assertEqual("PASS", passing["status"])
        self.assertEqual(
            passing["action"],
            passing_finding["recommendation"],
        )
        self.assertIn(
            "no configuration change",
            passing_finding["recommendation"].lower(),
        )

    def test_live_empty_snapshot_without_gap_is_unknown_coverage_only(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        snapshot["subscriptions"] = []
        snapshot["metadata"]["live_scan"] = True
        snapshot["sources"] = []
        snapshot["coverage_gaps"] = []
        payload = evaluate_snapshot(snapshot).to_dict()
        self.assertEqual(1, len(payload["findings"]))
        self.assertEqual(
            "coverage-unassessed",
            payload["findings"][0]["finding_id"],
        )
        self.assertEqual("UNKNOWN", payload["findings"][0]["status"])
        self.assertEqual("PARTIAL", payload["metadata"]["scan_state"])
        for complete in (True, False):
            snapshot["metadata"]["scan_state"] = "COMPLETE"
            snapshot["sources"] = [
                {
                    "component": "Subscription Discovery",
                    "scope": "/tenants/tenant",
                    "method": "GET",
                    "url": "https://management.azure.com/subscriptions",
                    "collected_at": "2026-12-17T00:00:00Z",
                    "complete": complete,
                    "item_count": 0,
                    "page_count": 1,
                    "error": None if complete else "partial",
                }
            ]
            payload = evaluate_snapshot(snapshot).to_dict()
            self.assertEqual(
                ["coverage-unassessed"],
                [
                    item["finding_id"]
                    for item in payload["findings"]
                ],
            )
            self.assertEqual(
                "PARTIAL",
                payload["metadata"]["scan_state"],
            )
            self.assertEqual(
                1,
                payload["findings"][0]["evidence"][0]["data"][
                    "source_count"
                ],
            )

    def test_landing_zone_deduplicates_finding_ids(self) -> None:
        policy_finding = next(
            item
            for item in self.report.findings
            if item.control == "AI policy guardrails"
        )
        rows = _build_landing_zone_alignment(
            load_fixture(FIXTURE),
            [policy_finding, policy_finding],
        )
        governance = next(
            item for item in rows if item["area_id"] == "governance"
        )
        self.assertEqual(1, governance["finding_count"])
        self.assertEqual(
            [policy_finding.finding_id],
            governance["finding_ids"],
        )
        self.assertEqual(
            1,
            sum(governance["status_counts"].values()),
        )

    def test_budget_assessment_id_uses_canonical_budget_scope(self) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        scope = f"/subscriptions/{subscription_id}"
        budget = {
            "id": (
                f"{scope}/providers/"
                "Microsoft.Consumption/budgets/stable"
            ),
            "name": "stable",
            "properties": {
                "scope": scope,
                "amount": 100,
                "currentSpend": {"amount": 10, "unit": "USD"},
                "timePeriod": {
                    "startDate": "2026-01-01T00:00:00Z",
                    "endDate": "2027-01-01T00:00:00Z",
                },
                "notifications": {},
            },
        }
        snapshot["cost"]["budgets"][subscription_id] = [budget]
        with_scope = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "budget_assessments"
            ]
            if item.get("name") == "stable"
        )["assessment_id"]
        snapshot["cost"]["budgets"][subscription_id][0][
            "properties"
        ].pop("scope")
        without_scope = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "budget_assessments"
            ]
            if item.get("name") == "stable"
        )["assessment_id"]
        self.assertEqual(with_scope, without_scope)

    def test_failed_pim_read_prevents_clean_privilege_summary(self) -> None:
        snapshot = self._minimal_snapshot()
        snapshot["coverage_gaps"] = [
            {
                "component": "PIM roleEligibilityScheduleInstances",
                "scope": (
                    f"/subscriptions/"
                    f"{snapshot['subscriptions'][0]['subscriptionId']}"
                ),
                "reason": "Synthetic denial",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        ]
        summary = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"] == "rbac-privileged-summary"
        )
        self.assertEqual("UNKNOWN", summary["status"])

    def test_pim_policy_indicators_are_field_level_and_activation_only(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        scope = (
            f"/subscriptions/"
            f"{snapshot['subscriptions'][0]['subscriptionId']}"
        )
        role_id = f"{scope}/roleDefinitions/owner"
        snapshot["role_definitions"] = {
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
        snapshot["pim"]["eligibility_instances"] = [
            {
                "id": f"{scope}/eligibility/owner",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "eligible-user",
                    "scope": scope,
                },
            }
        ]
        snapshot["pim"]["policy_assignments"] = [
            {
                "id": f"{scope}/policy/owner",
                "properties": {
                    "scope": scope,
                    "roleDefinitionId": role_id,
                    "effectiveRules": [
                        {
                            "id": "Approval_EndUser_Assignment",
                            "ruleType": "RoleManagementPolicyApprovalRule",
                            "setting": {
                                "isApprovalRequired": True
                            },
                        },
                        {
                            "id": "Enablement_EndUser_Assignment",
                            "ruleType": "RoleManagementPolicyEnablementRule",
                            "enabledRules": [
                                "MultiFactorAuthentication",
                                "Justification",
                            ],
                            "unsafe": "discard",
                        },
                        {
                            "id": "Expiration_EndUser_Assignment",
                            "ruleType": "RoleManagementPolicyExpirationRule",
                            "maximumDuration": "PT8H",
                        },
                        {
                            "id": (
                                "Notification_Admin_"
                                "EndUser_Assignment"
                            ),
                            "ruleType": "RoleManagementPolicyNotificationRule",
                            "isApprovalRequired": True,
                        },
                    ],
                },
            }
        ]
        finding = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if "eligible-only" in item["finding_id"]
        )
        indicators = finding["evidence"][0]["data"][
            "pim_policy_indicators"
        ]
        self.assertTrue(indicators["verified"])
        self.assertEqual(
            [
                "approval_required",
                "justification_required",
                "maximum_duration",
                "mfa_required",
            ],
            indicators["verified_fields"],
        )
        self.assertEqual(
            {
                "approval_required": True,
                "mfa_required": True,
                "justification_required": True,
                "maximum_duration": "PT8H",
            },
            indicators["indicators"],
        )
        self.assertEqual([], indicators["unverified_fields"])
        self.assertNotIn("effective_rules", indicators)

    def test_pim_policy_missing_scope_and_invalid_enablement_are_unverified(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        scope = (
            f"/subscriptions/"
            f"{snapshot['subscriptions'][0]['subscriptionId']}"
        )
        role_id = f"{scope}/roleDefinitions/owner"
        snapshot["role_definitions"] = {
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
        snapshot["pim"]["eligibility_instances"] = [
            {
                "id": f"{scope}/eligibility/owner",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "eligible-user",
                    "scope": scope,
                },
            }
        ]
        snapshot["pim"]["policy_assignments"] = [
            {
                "id": f"{scope}/policy/missing-scope",
                "properties": {
                    "roleDefinitionId": role_id,
                    "effectiveRules": [
                        {
                            "id": "Enablement_EndUser_Assignment",
                            "ruleType": "RoleManagementPolicyEnablementRule",
                            "enabledRules": [
                                "MultiFactorAuthentication"
                            ],
                        }
                    ],
                },
            },
            {
                "id": f"{scope}/policy/invalid-enablement",
                "properties": {
                    "scope": scope,
                    "roleDefinitionId": role_id,
                    "effectiveRules": [
                        {
                            "id": "Enablement_EndUser_Assignment",
                            "ruleType": "RoleManagementPolicyEnablementRule",
                            "enabledRules": "MultiFactorAuthentication",
                        },
                        {
                            "id": "Expiration_EndUser_Assignment",
                            "ruleType": "RoleManagementPolicyExpirationRule",
                            "maximumDuration": "eight hours",
                        }
                    ],
                },
            }
        ]
        finding = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if "eligible-only" in item["finding_id"]
        )
        indicators = finding["evidence"][0]["data"][
            "pim_policy_indicators"
        ]
        self.assertFalse(indicators["verified"])
        self.assertEqual([], indicators["verified_fields"])
        self.assertIsNone(
            indicators["indicators"]["mfa_required"]
        )
        self.assertIsNone(
            indicators["indicators"]["maximum_duration"]
        )

    def test_pim_origin_link_and_conflicting_durations_are_explicit(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        scope = f"/subscriptions/{subscription_id}"
        role_id = f"{scope}/roleDefinitions/owner"
        assignment_id = f"{scope}/roleAssignments/owner"
        snapshot["role_definitions"] = {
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
        snapshot["role_assignments"] = [
            {
                "id": assignment_id,
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "owner-user",
                    "principalType": "User",
                    "scope": scope,
                },
                "observedAtScopes": [scope],
            }
        ]
        snapshot["pim"]["assignment_instances"] = [
            {
                "id": f"{scope}/schedule/correct",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "owner-user",
                    "scope": scope,
                    "originRoleAssignmentId": assignment_id,
                    "endDateTime": "2026-12-20T00:00:00Z",
                },
            },
            {
                "id": f"{scope}/schedule/other",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "owner-user",
                    "scope": scope,
                    "originRoleAssignmentId": (
                        f"{scope}/roleAssignments/other"
                    ),
                    "endDateTime": "2027-01-01T00:00:00Z",
                },
            },
        ]
        assignment = evaluate_snapshot(snapshot).to_dict()[
            "access_reviews"
        ][0]["assignments"][0]
        self.assertEqual("active-time-bound", assignment["pim_state"])
        snapshot["pim"]["assignment_instances"].append(
            {
                "id": f"{scope}/schedule/conflict",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "owner-user",
                    "scope": scope,
                    "originRoleAssignmentId": assignment_id,
                    "endDateTime": "2026-12-25T00:00:00Z",
                },
            }
        )
        assignment = evaluate_snapshot(snapshot).to_dict()[
            "access_reviews"
        ][0]["assignments"][0]
        self.assertEqual(
            "active-duration-unknown",
            assignment["pim_state"],
        )
        self.assertEqual(
            "CONFLICTING",
            assignment["pim_duration_state"],
        )

    def test_future_and_revoked_eligible_only_instances_are_ignored(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        scope = (
            f"/subscriptions/"
            f"{snapshot['subscriptions'][0]['subscriptionId']}"
        )
        role_id = f"{scope}/roleDefinitions/owner"
        snapshot["role_definitions"] = {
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
        snapshot["pim"]["eligibility_instances"] = [
            {
                "id": f"{scope}/eligibility/future",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "future-user",
                    "scope": scope,
                    "startDateTime": "2027-01-01T00:00:00Z",
                },
            },
            {
                "id": f"{scope}/eligibility/revoked",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "revoked-user",
                    "scope": scope,
                    "status": "Revoked",
                },
            },
        ]
        findings = evaluate_snapshot(snapshot).to_dict()["findings"]
        self.assertEqual(
            [],
            [
                item
                for item in findings
                if "eligible-only" in item["finding_id"]
            ],
        )

    def test_resource_group_budget_alert_is_clearly_unrelated(self) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        scope = f"/subscriptions/{subscription_id}"
        snapshot["cost"]["budgets"][subscription_id] = [
            {
                "id": (
                    f"{scope}/providers/"
                    "Microsoft.Consumption/budgets/alpha"
                ),
                "name": "alpha",
                "properties": {
                    "scope": scope,
                    "amount": 100,
                    "currentSpend": {"amount": 10, "unit": "USD"},
                    "timePeriod": {
                        "startDate": "2026-01-01T00:00:00Z",
                        "endDate": "2027-01-01T00:00:00Z",
                    },
                    "notifications": {
                        "actual": {
                            "enabled": True,
                            "thresholdType": "Actual",
                            "contactEmails": ["owner@example.invalid"],
                        },
                        "forecast": {
                            "enabled": True,
                            "thresholdType": "Forecasted",
                            "contactEmails": ["owner@example.invalid"],
                        },
                    },
                },
            }
        ]
        snapshot["cost"]["alerts"][subscription_id] = [
            {
                "id": (
                    f"{scope}/resourceGroups/rg/providers/"
                    "Microsoft.CostManagement/alerts/alpha"
                ),
                "properties": {
                    "costEntityId": "alpha",
                    "definition": {"type": "Budget"},
                },
            }
        ]
        assessment = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "budget_assessments"
            ]
            if item.get("name") == "alpha"
        )
        self.assertEqual(
            "none-observed",
            assessment["fired_evidence_state"],
        )
        self.assertEqual([], assessment["ambiguous_alerts"])

    def test_invalid_insightalert_scope_and_blank_recipient_do_not_pass(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        scope = f"/subscriptions/{subscription_id}"
        snapshot["cost"]["scheduled_actions"][subscription_id] = [
            {
                "id": (
                    f"{scope}/resourceGroups/rg/providers/"
                    "Microsoft.CostManagement/scheduledActions/foreign"
                ),
                "name": "foreign",
                "kind": "InsightAlert",
                "properties": {
                    "scope": scope,
                    "status": "Enabled",
                    "schedule": {
                        "frequency": "Daily",
                        "startDate": "2026-01-01T00:00:00Z",
                        "endDate": "2027-01-01T00:00:00Z",
                    },
                    "notification": {"to": ["owner@example.invalid"]},
                },
            },
            {
                "id": (
                    f"{scope}/providers/Microsoft.CostManagement/"
                    "scheduledActions/blank-recipient"
                ),
                "name": "blank-recipient",
                "kind": "InsightAlert",
                "properties": {
                    "scope": scope,
                    "status": "Enabled",
                    "schedule": {
                        "frequency": "Daily",
                        "startDate": "2026-01-01T00:00:00Z",
                        "endDate": "2027-01-01T00:00:00Z",
                    },
                    "notification": {"to": ["  "]},
                },
            },
            {
                "id": (
                    f"{scope}/providers/Microsoft.CostManagement/"
                    "scheduledActions/malformed-recipient"
                ),
                "name": "malformed-recipient",
                "kind": "InsightAlert",
                "properties": {
                    "scope": scope,
                    "status": "Enabled",
                    "schedule": {
                        "frequency": "Daily",
                        "startDate": "2026-01-01T00:00:00Z",
                        "endDate": "2027-01-01T00:00:00Z",
                    },
                    "notification": {"to": [None]},
                },
            },
        ]
        assessments = {
            item["name"]: item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "budget_assessments"
            ]
            if item["kind"] == "cost-anomaly"
        }
        self.assertEqual("UNKNOWN", assessments["foreign"]["status"])
        self.assertEqual(
            "FAIL",
            assessments["blank-recipient"]["status"],
        )
        self.assertEqual(
            "UNKNOWN",
            assessments["malformed-recipient"]["status"],
        )


if __name__ == "__main__":
    unittest.main()
