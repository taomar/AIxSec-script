import copy
import unittest
from pathlib import Path

from aixsec.assessment.evaluate import (
    _attach_inventory_findings,
    _build_coverage_matrix,
    _build_inventory,
    _build_landing_zone_alignment,
    _route_ingestion_row_evidence,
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
            "what_was_checked",
            "concrete_result",
            "what_was_not_checked",
            "consequence",
            "suggested_owner",
            "inspect_destination",
            "first_action",
            "closure_evidence",
            "evidence_state",
            "evidence_context",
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
            self.assertTrue(
                guidance["first_action"],
                finding["title"],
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

        logging = next(
            item
            for item in payload["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["guidance"]["evidence_context"]
        )
        self.assertTrue(
            logging["guidance"]["what_was_checked"]
        )
        self.assertTrue(
            logging["guidance"]["concrete_result"]
        )
        self.assertTrue(
            any(
                label
                in logging["guidance"]["evidence_context"]
                for label in (
                    "Destination workspace",
                    "Configured categories",
                    "Query state",
                    "Matching rows",
                )
            )
        )

    def test_presentation_leads_with_specific_decisions_and_short_actions(
        self,
    ) -> None:
        payload = self.report.to_dict()

        def find(control, predicate=lambda item: True):
            return next(
                item
                for item in payload["findings"]
                if item["control"] == control
                and predicate(item)
            )

        logging = find(
            "Security logging",
            lambda item: item["finding_id"].startswith(
                "diagnostics-"
            )
            and item["status"] == "FAIL",
        )
        self.assertIn(
            "Audit",
            logging["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "were inspected",
            logging["guidance"]["concrete_result"],
        )

        nrt = find(
            "Sentinel analytics",
            lambda item: "NRT risky identity" in item["title"],
        )
        self.assertIn(
            "2 failure",
            nrt["guidance"]["concrete_result"],
        )
        self.assertIn(
            "failed rule run",
            nrt["guidance"]["first_action"],
        )
        enabled_rule = find(
            "Sentinel analytics",
            lambda item: "Privileged role changes"
            in item["title"],
        )
        self.assertNotIn(
            "Enable the rule",
            enabled_rule["guidance"]["first_action"],
        )
        self.assertIn(
            "authorized rule owner",
            enabled_rule["guidance"]["first_action"],
        )

        keyless = find(
            "Keyless authentication",
            lambda item: item["status"] == "FAIL",
        )
        self.assertIn(
            "Local/key authentication is enabled",
            keyless["guidance"]["concrete_result"],
        )
        network = find(
            "AI network exposure",
            lambda item: item["status"] == "FAIL",
        )
        self.assertIn(
            "unrestricted-public",
            network["guidance"]["concrete_result"],
        )
        budget = find(
            "Cost Management",
            lambda item: item["status"] == "FAIL",
        )
        self.assertIn(
            "expired",
            budget["guidance"]["concrete_result"].lower(),
        )
        policy = find("AI policy guardrails")
        self.assertIn(
            "policy decision:",
            policy["guidance"]["concrete_result"].lower(),
        )
        policy_without_posture = find(
            "AI policy guardrails",
            lambda item: not (
                item["evidence"][0]["data"].get(
                    "current_posture"
                )
                or {}
            ),
        )
        self.assertNotIn(
            "0 unrestricted-public",
            policy_without_posture["guidance"][
                "concrete_result"
            ],
        )
        mfa = find(
            "MFA and Conditional Access",
            lambda item: item["finding_id"].startswith(
                "ca-mfa-"
            ),
        )
        self.assertIn(
            "policy match",
            mfa["guidance"]["concrete_result"],
        )
        apim = find("AI gateway relationship")
        self.assertIn(
            "inventoried AI resource match",
            apim["guidance"]["concrete_result"],
        )
        defender_unavailable = find(
            "Defender for Cloud",
            lambda item: item["finding_id"].startswith(
                "defender-unavailable-"
            ),
        )
        self.assertIn(
            "assessment read",
            defender_unavailable["guidance"][
                "first_action"
            ],
        )
        self.assertNotIn(
            "CloudPosture",
            defender_unavailable["guidance"][
                "first_action"
            ],
        )
        defender_unhealthy = find(
            "Defender for Cloud",
            lambda item: "unhealthy" in item["title"].lower(),
        )
        self.assertIn(
            "unhealthy Defender assessments",
            defender_unhealthy["guidance"]["first_action"],
        )
        self.assertLessEqual(
            len(logging["guidance"]["first_action"]),
            260,
        )
        entra = find(
            "Identity logging",
            lambda item: "aggregate ingestion"
            in item["title"].lower(),
        )
        entra_counts = entra["guidance"][
            "evidence_context"
        ]["Matched event counts"]
        self.assertEqual(5, len(entra_counts))
        self.assertEqual(
            len(entra_counts),
            len(set(entra_counts)),
        )
        self.assertNotIn(
            "Matching event count",
            entra["guidance"]["evidence_context"],
        )
        generic_phrases = (
            "were inspected",
            "was inspected",
            "were correlated",
            "was correlated",
        )
        self.assertFalse(
            [
                item["finding_id"]
                for item in payload["findings"]
                if any(
                    phrase
                    in item["guidance"][
                        "concrete_result"
                    ].lower()
                    for phrase in generic_phrases
                )
            ]
        )

    def test_sample_presentation_uses_actual_subcheck_outcomes(self) -> None:
        payload = self.report.to_dict()

        foundry_route = next(
            item
            for item in payload["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["title"].endswith("foundry-private")
        )
        foundry_result = foundry_route["guidance"][
            "concrete_result"
        ]
        self.assertIn("Audit: 120 event(s)", foundry_result)
        self.assertIn(
            "AzureOpenAIRequestUsage: 92 event(s)",
            foundry_result,
        )
        self.assertIn(
            "RequestResponse: 92 event(s)",
            foundry_result,
        )
        self.assertNotIn("no exact", foundry_result.lower())
        self.assertEqual(
            "POSITIVE_EXACT",
            foundry_route["evidence"][0]["data"][
                "route_outcome"
            ]["decision"],
        )

        activity_route = next(
            item
            for item in payload["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["title"].endswith(
                "11111111-1111-1111-1111-111111111111"
            )
        )
        self.assertIn(
            "Administrative: 85 event(s)",
            activity_route["guidance"]["concrete_result"],
        )
        self.assertIn(
            "Policy remains unverified",
            activity_route["guidance"]["concrete_result"],
        )

        unreadable_route = next(
            item
            for item in payload["findings"]
            if item["finding_id"].startswith(
                "sentinel-route-workspace-unavailable-"
            )
        )
        self.assertIn(
            "audit category group",
            unreadable_route["guidance"]["concrete_result"],
        )
        self.assertIn(
            "intentionally unreadable",
            unreadable_route["guidance"]["concrete_result"],
        )

        activity_review = next(
            item
            for item in payload["findings"]
            if item["finding_id"].startswith("activity-review-")
        )
        self.assertIn(
            "Retained 4",
            activity_review["guidance"]["concrete_result"],
        )
        self.assertIn(
            "not an alert or incident count",
            activity_review["guidance"]["concrete_result"],
        )

        public_apim = next(
            item
            for item in payload["findings"]
            if item["control"] == "AI gateway relationship"
            and item["title"].endswith("ai-public-gateway")
        )
        self.assertIn(
            "matched 1 exact inventoried AI resource",
            public_apim["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "candidate counter",
            public_apim["guidance"]["concrete_result"],
        )

        disabled_export = next(
            item
            for item in payload["findings"]
            if item["finding_id"].startswith(
                "workspace-data-export-"
            )
            and item["evidence"][0]["data"].get("enabled")
            is False
        )
        self.assertIn(
            "No usable RecordsExported and ExportFailed metric pair",
            disabled_export["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "None",
            disabled_export["guidance"]["concrete_result"],
        )

        project_observability = next(
            item
            for item in payload["findings"]
            if item["control"]
            == "Foundry application observability"
            and not item["evidence"][0]["data"].get(
                "configuration_check_only"
            )
        )
        self.assertNotIn(
            "POSITIVE_EXACT_ROWS",
            project_observability["guidance"][
                "concrete_result"
            ],
        )
        self.assertNotIn(
            "proven=False",
            project_observability["guidance"][
                "concrete_result"
            ],
        )

        owner = next(
            item
            for item in payload["findings"]
            if item["finding_id"] == "rbac-3095096762fb"
        )
        self.assertIn(
            "User SYNTHETIC Emergency Owner",
            owner["evidence"][0]["summary"],
        )

        search_correlation = next(
            item
            for item in payload["findings"]
            if item["control"] == "Correlated AI risk"
            and item["title"].endswith(
                "search-with-private-endpoint"
            )
        )
        self.assertNotIn(
            "diagnostic",
            search_correlation["recommendation"].lower(),
        )
        self.assertNotIn(
            "defender",
            search_correlation["recommendation"].lower(),
        )

        defender_pricing = next(
            item
            for item in payload["findings"]
            if item["finding_id"].startswith("defender-plans-")
            and item["status"] == "FAIL"
        )
        self.assertIn(
            "Both exact subscription pricing rows were readable",
            defender_pricing["guidance"][
                "what_was_not_checked"
            ],
        )
        self.assertNotIn(
            "missing or incomplete",
            defender_pricing["guidance"][
                "what_was_not_checked"
            ],
        )
        self.assertIn(
            "does not prove runtime protection",
            defender_pricing["guidance"][
                "what_was_not_checked"
            ],
        )

    def test_action_sequence_recommendation_and_closure_match_the_subcheck(
        self,
    ) -> None:
        payload = self.report.to_dict()
        for finding in payload["findings"]:
            guidance = finding["guidance"]
            self.assertEqual(
                guidance["first_action"],
                guidance["next_steps"][0],
                finding["finding_id"],
            )
            self.assertEqual(
                guidance["first_action"],
                finding["recommendation"],
                finding["finding_id"],
            )
            self.assertEqual(
                guidance["closure_evidence"],
                guidance["expected_outcome"],
                finding["finding_id"],
            )

        logging_pass = next(
            item
            for item in payload["findings"]
            if item["control"] == "Security logging"
            and item["status"] == "PASS"
            and item["title"].endswith("foundry-private")
        )
        logging_actions = " ".join(
            logging_pass["guidance"]["next_steps"]
        ).lower()
        self.assertIn("retain", logging_actions)
        self.assertNotIn("configure each foundry", logging_actions)
        self.assertNotIn("route audit", logging_actions)

        enabled_rule = next(
            item
            for item in payload["findings"]
            if item["control"] == "Sentinel analytics"
            and "Privileged role changes" in item["title"]
        )
        enabled_actions = " ".join(
            enabled_rule["guidance"]["next_steps"]
        )
        self.assertIn("authorized rule owner", enabled_actions)
        self.assertIn("required tables", enabled_actions)
        self.assertNotIn("Enable the rule", enabled_actions)
        self.assertNotIn("repair the schedule", enabled_actions)

        schedule_gap = next(
            item
            for item in payload["findings"]
            if item["control"] == "Sentinel analytics"
            and "lookback gap" in item["title"]
        )
        self.assertIn(
            "period/frequency gap",
            schedule_gap["guidance"]["first_action"],
        )
        self.assertIn(
            "query period covers the frequency",
            schedule_gap["guidance"]["closure_evidence"],
        )

        activity_review = next(
            item
            for item in payload["findings"]
            if item["finding_id"].startswith("activity-review-")
        )
        activity_actions = " ".join(
            activity_review["guidance"]["next_steps"]
        ).lower()
        self.assertIn("approved change", activity_actions)
        self.assertNotIn("open the actual rule", activity_actions)
        self.assertNotIn("detections are enabled", activity_actions)
        self.assertIn(
            "approved change record",
            activity_review["guidance"]["closure_evidence"],
        )

        route_pass = next(
            item
            for item in payload["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["status"] == "PASS"
        )
        self.assertEqual(
            route_pass["evidence"][0]["data"][
                "route_outcome"
            ]["first_action"],
            route_pass["recommendation"],
        )

    def test_sentinel_route_outcome_separates_zero_unqueried_malformed_and_ambiguous(
        self,
    ) -> None:
        base = load_fixture(FIXTURE)
        workspace_id = next(
            iter(base["sentinel"]["ingestion"])
        )
        search_route = next(
            item
            for item in base["sentinel"]["routes"]
            if str(item.get("source_id", "")).endswith(
                "/searchServices/search-with-private-endpoint"
            )
        )
        foundry_route = next(
            item
            for item in base["sentinel"]["routes"]
            if str(item.get("source_id", "")).endswith(
                "/accounts/foundry-private"
            )
        )

        zero_snapshot = copy.deepcopy(base)
        zero_snapshot["sentinel"]["ingestion"][
            workspace_id
        ].append(
            {
                "SourceTable": "AzureDiagnostics",
                "SourceResourceId": search_route["source_id"],
                "EventCategory": "OperationLogs",
                "EventCount": 0,
            }
        )
        zero_finding = next(
            item
            for item in evaluate_snapshot(
                zero_snapshot
            ).to_dict()["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["title"].endswith(
                "search-with-private-endpoint"
            )
        )
        self.assertEqual(
            "ZERO_EXACT",
            zero_finding["evidence"][0]["data"][
                "route_outcome"
            ]["decision"],
        )
        self.assertIn(
            "returned zero events",
            zero_finding["guidance"]["concrete_result"],
        )

        unqueried_snapshot = copy.deepcopy(base)
        unqueried_snapshot["sentinel"][
            "ingestion_queried_tables"
        ][workspace_id] = ["AzureActivity"]
        unqueried_finding = next(
            item
            for item in evaluate_snapshot(
                unqueried_snapshot
            ).to_dict()["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["title"].endswith("foundry-private")
        )
        self.assertEqual(
            "INVALID_TABLE_PROVENANCE",
            unqueried_finding["evidence"][0]["data"][
                "route_outcome"
            ]["decision"],
        )
        self.assertIn(
            "unsubmitted table provenance",
            unqueried_finding["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "zero",
            unqueried_finding["guidance"][
                "concrete_result"
            ].lower(),
        )

        unqueried_without_rows = copy.deepcopy(
            unqueried_snapshot
        )
        unqueried_without_rows["sentinel"]["ingestion"][
            workspace_id
        ] = [
            row
            for row in unqueried_without_rows["sentinel"][
                "ingestion"
            ][workspace_id]
            if row.get("SourceResourceId")
            != foundry_route["source_id"]
        ]
        unqueried_without_rows_finding = next(
            item
            for item in evaluate_snapshot(
                unqueried_without_rows
            ).to_dict()["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["title"].endswith("foundry-private")
        )
        self.assertEqual(
            "ROUTE_TABLES_NOT_QUERIED",
            unqueried_without_rows_finding["evidence"][0][
                "data"
            ]["route_outcome"]["decision"],
        )

        for invalid_count in (None, "1", True):
            with self.subTest(invalid_count=invalid_count):
                malformed_snapshot = copy.deepcopy(base)
                malformed_row = next(
                    row
                    for row in malformed_snapshot["sentinel"][
                        "ingestion"
                    ][workspace_id]
                    if row.get("SourceResourceId")
                    == foundry_route["source_id"]
                )
                malformed_row["EventCount"] = invalid_count
                malformed_finding = next(
                    item
                    for item in evaluate_snapshot(
                        malformed_snapshot
                    ).to_dict()["findings"]
                    if item["control"] == "Sentinel ingestion"
                    and item["title"].endswith(
                        "foundry-private"
                    )
                )
                self.assertEqual(
                    "MALFORMED_COUNTS",
                    malformed_finding["evidence"][0]["data"][
                        "route_outcome"
                    ]["decision"],
                )
                self.assertIn(
                    "invalid event count",
                    malformed_finding["guidance"][
                        "concrete_result"
                    ],
                )

        unavailable_rows = copy.deepcopy(base)
        unavailable_rows["sentinel"]["ingestion"][
            workspace_id
        ] = None
        unavailable_finding = next(
            item
            for item in evaluate_snapshot(
                unavailable_rows
            ).to_dict()["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["title"].endswith("foundry-private")
        )
        self.assertEqual(
            "ROWS_UNAVAILABLE",
            unavailable_finding["evidence"][0]["data"][
                "route_outcome"
            ]["decision"],
        )
        self.assertNotIn(
            "zero",
            unavailable_finding["guidance"][
                "concrete_result"
            ].lower(),
        )

        quiet_snapshot = copy.deepcopy(base)
        quiet_snapshot["sentinel"]["ingestion"][
            workspace_id
        ] = []
        for source in quiet_snapshot["sources"]:
            if (
                source.get("component")
                == "Log Analytics Aggregate Ingestion"
                and str(source.get("scope", "")).lower()
                == workspace_id.lower()
            ):
                source["item_count"] = 0
        quiet_finding = next(
            item
            for item in evaluate_snapshot(
                quiet_snapshot
            ).to_dict()["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["title"].endswith("foundry-private")
        )
        self.assertEqual(
            "QUIET_COMPLETE",
            quiet_finding["evidence"][0]["data"][
                "route_outcome"
            ]["decision"],
        )
        self.assertIn(
            "retained no aggregate rows",
            quiet_finding["guidance"]["concrete_result"],
        )

        failed_snapshot = copy.deepcopy(base)
        for source in failed_snapshot["sources"]:
            if (
                source.get("component")
                == "Log Analytics Aggregate Ingestion"
                and str(source.get("scope", "")).lower()
                == workspace_id.lower()
            ):
                source["complete"] = False
                source["item_count"] = 0
        failed_snapshot["coverage_gaps"].append(
            {
                "component": "Log Analytics Aggregate Ingestion",
                "scope": workspace_id,
                "reason": "Synthetic aggregate request failed.",
                "error_code": "HTTP_500",
                "status": "UNKNOWN",
                "collected_at": failed_snapshot["metadata"][
                    "generated_at"
                ],
            }
        )
        failed_finding = next(
            item
            for item in evaluate_snapshot(
                failed_snapshot
            ).to_dict()["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["title"].endswith("foundry-private")
        )
        self.assertEqual(
            "QUERY_INCOMPLETE",
            failed_finding["evidence"][0]["data"][
                "route_outcome"
            ]["decision"],
        )
        self.assertNotIn(
            "zero",
            failed_finding["guidance"][
                "concrete_result"
            ].lower(),
        )

        unattempted_snapshot = copy.deepcopy(base)
        unattempted_snapshot["sources"] = [
            source
            for source in unattempted_snapshot["sources"]
            if not (
                source.get("component")
                == "Log Analytics Aggregate Ingestion"
                and str(source.get("scope", "")).lower()
                == workspace_id.lower()
            )
        ]
        unattempted_finding = next(
            item
            for item in evaluate_snapshot(
                unattempted_snapshot
            ).to_dict()["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["title"].endswith("foundry-private")
        )
        self.assertEqual(
            "QUERY_NOT_ATTEMPTED",
            unattempted_finding["evidence"][0]["data"][
                "route_outcome"
            ]["decision"],
        )
        self.assertIn(
            "no aggregate query was recorded",
            unattempted_finding["guidance"][
                "concrete_result"
            ],
        )

        ambiguous_snapshot = copy.deepcopy(base)
        duplicate_route = copy.deepcopy(foundry_route)
        duplicate_route["setting_id"] += "-overlap"
        ambiguous_snapshot["sentinel"]["routes"].append(
            duplicate_route
        )
        ambiguous_finding = next(
            item
            for item in evaluate_snapshot(
                ambiguous_snapshot
            ).to_dict()["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["evidence"][0]["data"].get(
                "diagnostic_setting_id"
            )
            == foundry_route["setting_id"]
        )
        self.assertEqual(
            "POSITIVE_AMBIGUOUS",
            ambiguous_finding["evidence"][0]["data"][
                "route_outcome"
            ]["decision"],
        )
        self.assertIn(
            "prevent unique route attribution",
            ambiguous_finding["guidance"]["concrete_result"],
        )

    def test_monitoring_health_without_completed_query_never_invents_zero_or_success(
        self,
    ) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot["sources"] = [
            item
            for item in snapshot["sources"]
            if item.get("component") != "Microsoft Sentinel Health"
        ]
        payload = evaluate_snapshot(snapshot).to_dict()

        connector = next(
            item
            for item in payload["findings"]
            if item["control"] == "Microsoft Sentinel"
            and item["finding_id"].startswith(
                "sentinel-connectors-"
            )
        )
        self.assertIn(
            "query was not attempted",
            connector["guidance"]["concrete_result"],
        )
        self.assertIn(
            "No healthy or zero-failure result was inferred",
            connector["guidance"]["concrete_result"],
        )

        nrt = next(
            item
            for item in payload["findings"]
            if item["control"] == "Sentinel analytics"
            and "NRT risky identity" in item["title"]
        )
        self.assertIn(
            "2 failure(s)",
            nrt["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "18 successful",
            nrt["guidance"]["concrete_result"],
        )

    def test_sentinel_rule_and_connector_inventories_preserve_unknown_and_failures(
        self,
    ) -> None:
        base = load_fixture(FIXTURE)
        workspace_id = next(
            iter(base["sentinel"]["alert_rules"])
        )

        for enabled_value in (None, "false"):
            with self.subTest(enabled_value=enabled_value):
                snapshot = copy.deepcopy(base)
                rule = next(
                    item
                    for item in snapshot["sentinel"][
                        "alert_rules"
                    ][workspace_id]
                    if "Privileged role changes"
                    in str(
                        (item.get("properties") or {}).get(
                            "displayName"
                        )
                    )
                )
                if enabled_value is None:
                    rule["properties"].pop("enabled", None)
                else:
                    rule["properties"]["enabled"] = (
                        enabled_value
                    )
                finding = next(
                    item
                    for item in evaluate_snapshot(
                        snapshot
                    ).to_dict()["findings"]
                    if item["control"] == "Sentinel analytics"
                    and "Privileged role changes"
                    in item["title"]
                )
                self.assertEqual("UNKNOWN", finding["status"])
                self.assertIsNone(
                    finding["evidence"][0]["data"]["enabled"]
                )
                self.assertIn(
                    "not reported as enabled",
                    finding["guidance"]["concrete_result"],
                )
                self.assertIn(
                    "exact boolean enabled state",
                    finding["recommendation"],
                )
                self.assertNotIn(
                    "Rule is disabled",
                    finding["guidance"]["concrete_result"],
                )
                self.assertNotIn(
                    "enable it",
                    " ".join(
                        finding["guidance"]["next_steps"]
                    ).lower(),
                )

        advisory_snapshot = copy.deepcopy(base)
        advisory_rule = next(
            item
            for item in advisory_snapshot["sentinel"][
                "alert_rules"
            ][workspace_id]
            if "Privileged role changes"
            in str(
                (item.get("properties") or {}).get(
                    "displayName"
                )
            )
        )
        advisory_properties = advisory_rule["properties"]
        advisory_properties.pop("enabled", None)
        advisory_properties["queryFrequency"] = "PT5M"
        advisory_properties["queryPeriod"] = "PT5M"
        advisory_properties.setdefault(
            "incidentConfiguration",
            {},
        )["createIncident"] = False
        advisory = next(
            item
            for item in evaluate_snapshot(
                advisory_snapshot
            ).to_dict()["findings"]
            if item["control"] == "Sentinel analytics"
            and "Privileged role changes" in item["title"]
        )
        self.assertEqual("UNKNOWN", advisory["status"])
        self.assertIn(
            "five-minute ingestion-delay buffer",
            " ".join(
                advisory["evidence"][0]["data"][
                    "evaluation_reasons"
                ]
            ),
        )
        self.assertIn(
            "Incident creation is disabled",
            " ".join(
                advisory["evidence"][0]["data"][
                    "evaluation_reasons"
                ]
            ),
        )

        missing_health = copy.deepcopy(base)
        missing_health["sentinel"]["health"][
            workspace_id
        ] = None
        missing_health_rule = next(
            item
            for item in evaluate_snapshot(
                missing_health
            ).to_dict()["findings"]
            if item["control"] == "Sentinel analytics"
            and "Privileged role changes" in item["title"]
        )
        self.assertEqual("UNKNOWN", missing_health_rule["status"])
        self.assertIsNone(
            missing_health_rule["evidence"][0]["data"][
                "matching_health_success_count"
            ]
        )
        self.assertIn(
            "no successful or zero-run count was attributed",
            missing_health_rule["guidance"]["concrete_result"],
        )

        malformed_health = copy.deepcopy(base)
        malformed_health["sentinel"]["health"][
            workspace_id
        ] = ["malformed"]
        malformed_health_rule = next(
            item
            for item in evaluate_snapshot(
                malformed_health
            ).to_dict()["findings"]
            if item["control"] == "Sentinel analytics"
            and "Privileged role changes" in item["title"]
        )
        self.assertEqual("UNKNOWN", malformed_health_rule["status"])
        self.assertIsNone(
            malformed_health_rule["evidence"][0]["data"][
                "matching_health_success_count"
            ]
        )
        self.assertIn(
            "malformed or contradictory",
            malformed_health_rule["guidance"]["concrete_result"],
        )

        failure_snapshot = copy.deepcopy(base)
        failure_rule = next(
            item
            for item in failure_snapshot["sentinel"][
                "alert_rules"
            ][workspace_id]
            if "NRT risky identity"
            in str(
                (item.get("properties") or {}).get(
                    "displayName"
                )
            )
        )
        failure_rule["properties"].pop("enabled", None)
        failed = next(
            item
            for item in evaluate_snapshot(
                failure_snapshot
            ).to_dict()["findings"]
            if item["control"] == "Sentinel analytics"
            and "NRT risky identity" in item["title"]
        )
        self.assertEqual("FAIL", failed["status"])
        self.assertIsNone(
            failed["evidence"][0]["data"]["enabled"]
        )
        self.assertIn("failed rule run", failed["recommendation"])
        self.assertIn(
            "later healthy execution",
            failed["guidance"]["closure_evidence"],
        )

        complete_empty = copy.deepcopy(base)
        complete_empty["sentinel"]["alert_rules"][
            workspace_id
        ] = []
        empty_finding = next(
            item
            for item in evaluate_snapshot(
                complete_empty
            ).to_dict()["findings"]
            if item["finding_id"].startswith(
                "sentinel-rules-none-"
            )
        )
        self.assertEqual("REVIEW", empty_finding["status"])
        self.assertIn(
            "complete readable analytics-rule inventory",
            empty_finding["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "Enable the rule",
            " ".join(empty_finding["guidance"]["next_steps"]),
        )

        partial_empty = copy.deepcopy(complete_empty)
        partial_empty["coverage_gaps"].append(
            {
                "component": "Microsoft Sentinel Analytics Rules",
                "scope": workspace_id,
                "reason": "Synthetic later page failed.",
                "error_code": "PARTIAL_PAGE",
                "status": "UNKNOWN",
            }
        )
        partial_finding = next(
            item
            for item in evaluate_snapshot(
                partial_empty
            ).to_dict()["findings"]
            if item["finding_id"].startswith(
                "sentinel-rules-none-"
            )
        )
        self.assertEqual("UNKNOWN", partial_finding["status"])
        self.assertIn(
            "no zero-rule conclusion",
            partial_finding["guidance"]["concrete_result"],
        )

        unavailable = copy.deepcopy(base)
        unavailable["sentinel"]["alert_rules"][
            workspace_id
        ] = None
        unavailable_finding = next(
            item
            for item in evaluate_snapshot(
                unavailable
            ).to_dict()["findings"]
            if item["finding_id"].startswith(
                "sentinel-rules-unavailable-"
            )
        )
        self.assertEqual("UNKNOWN", unavailable_finding["status"])
        self.assertIn(
            "analytics-rule inventory was unavailable",
            unavailable_finding["guidance"]["concrete_result"],
        )

        missing_connectors = copy.deepcopy(base)
        missing_connectors["sentinel"]["data_connectors"][
            workspace_id
        ] = None
        connector_unknown = next(
            item
            for item in evaluate_snapshot(
                missing_connectors
            ).to_dict()["findings"]
            if item["finding_id"].startswith(
                "sentinel-connectors-"
            )
        )
        connector_data = connector_unknown["evidence"][0][
            "data"
        ]
        self.assertEqual("UNKNOWN", connector_unknown["status"])
        self.assertIsNone(connector_data["connector_count"])
        self.assertIsNone(connector_data["health_success_count"])
        self.assertIn(
            "no connector count or successful SentinelHealth result",
            connector_unknown["guidance"]["concrete_result"],
        )

        connector_failure = copy.deepcopy(base)
        connector = connector_failure["sentinel"][
            "data_connectors"
        ][workspace_id][0]
        connector_failure["sentinel"]["health"][
            workspace_id
        ].append(
            {
                "ResourceType": "Data Connector",
                "ResourceKind": connector.get("kind"),
                "ResourceName": connector.get("name"),
                "ResourceId": connector.get("id"),
                "Operation": "Data fetch failure summary",
                "Status": "Informational",
                "EventCount": 2,
                "FailureCount": 2,
                "SuccessCount": 0,
            }
        )
        failed_connector = next(
            item
            for item in evaluate_snapshot(
                connector_failure
            ).to_dict()["findings"]
            if item["finding_id"].startswith(
                "sentinel-connectors-"
            )
        )
        self.assertEqual("FAIL", failed_connector["status"])
        self.assertIn(
            "retained connector-health failure",
            failed_connector["recommendation"],
        )
        self.assertIn(
            "later healthy attributed execution",
            failed_connector["guidance"]["closure_evidence"],
        )

    def test_sentinel_route_requires_compatible_submitted_table_and_scopes_zero(
        self,
    ) -> None:
        source_id = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/Microsoft.ApiManagement/"
            "service/gateway"
        )
        route = {
            "enabled_categories": ["GatewayLlmLogs"],
            "enabled_category_groups": [],
        }
        dedicated_row = {
            "SourceTable": "ApiManagementGatewayLlmLog",
            "SourceResourceId": source_id,
            "EventCategory": "",
            "EventCount": 7,
        }
        dedicated = _route_ingestion_row_evidence(
            source_id,
            [dedicated_row],
            route=route,
            queried_tables={"apimanagementgatewayllmlog"},
        )
        self.assertEqual(
            [dedicated_row],
            dedicated["positive_rows"],
        )

        generic_row = {
            **dedicated_row,
            "SourceTable": "AzureDiagnostics",
            "EventCategory": "GatewayLlmLogs",
        }
        generic = _route_ingestion_row_evidence(
            source_id,
            [generic_row],
            route=route,
            queried_tables={"azurediagnostics"},
        )
        self.assertEqual(
            [generic_row],
            generic["positive_rows"],
        )

        for invalid_row, queried_tables in (
            (
                {
                    **generic_row,
                    "SourceTable": "",
                },
                {"azurediagnostics"},
            ),
            (
                {
                    **generic_row,
                    "SourceTable": "AmlOnlineEndpointTrafficLog",
                },
                {"amlonlineendpointtrafficlog"},
            ),
            (
                generic_row,
                {"azureactivity"},
            ),
        ):
            with self.subTest(
                source_table=invalid_row["SourceTable"],
                queried_tables=queried_tables,
            ):
                invalid = _route_ingestion_row_evidence(
                    source_id,
                    [invalid_row],
                    route=route,
                    queried_tables=queried_tables,
                )
                self.assertEqual(
                    [],
                    invalid["positive_rows"],
                )
                self.assertEqual(
                    [invalid_row],
                    invalid["invalid_provenance_rows"],
                )

        snapshot = load_fixture(FIXTURE)
        workspace_id = next(
            iter(snapshot["sentinel"]["ingestion"])
        )
        foundry_route = next(
            item
            for item in snapshot["sentinel"]["routes"]
            if str(item.get("source_id", "")).endswith(
                "/accounts/foundry-private"
            )
        )
        snapshot["sentinel"]["ingestion"][workspace_id] = [
            row
            for row in snapshot["sentinel"]["ingestion"][
                workspace_id
            ]
            if row.get("SourceResourceId")
            != foundry_route["source_id"]
        ]
        snapshot["sentinel"]["ingestion"][workspace_id].append(
            {
                "SourceTable": "AzureDiagnostics",
                "SourceResourceId": foundry_route["source_id"],
                "EventCategory": "Audit",
                "EventCount": 0,
            }
        )
        zero_partial = next(
            item
            for item in evaluate_snapshot(
                snapshot
            ).to_dict()["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["title"].endswith("foundry-private")
        )
        outcome = zero_partial["evidence"][0]["data"][
            "route_outcome"
        ]
        self.assertEqual("ZERO_PARTIAL", outcome["decision"])
        self.assertIn(
            "zero events for Audit in AzureDiagnostics",
            zero_partial["guidance"]["concrete_result"],
        )
        self.assertIn(
            "AzureOpenAIRequestUsage",
            zero_partial["guidance"]["concrete_result"],
        )
        self.assertIn(
            "RequestResponse",
            zero_partial["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "zero events for Audit, AzureOpenAIRequestUsage",
            zero_partial["guidance"]["concrete_result"],
        )

        overlapping_zero_snapshot = copy.deepcopy(snapshot)
        duplicate_route = copy.deepcopy(foundry_route)
        duplicate_route["setting_id"] += "-overlap"
        overlapping_zero_snapshot["sentinel"]["routes"].append(
            duplicate_route
        )
        zero_ambiguous = next(
            item
            for item in evaluate_snapshot(
                overlapping_zero_snapshot
            ).to_dict()["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["evidence"][0]["data"].get(
                "diagnostic_setting_id"
            )
            == foundry_route["setting_id"]
        )
        self.assertEqual(
            "ZERO_AMBIGUOUS",
            zero_ambiguous["evidence"][0]["data"][
                "route_outcome"
            ]["decision"],
        )
        self.assertIn(
            "prevent unique route attribution",
            zero_ambiguous["guidance"]["concrete_result"],
        )

    def test_security_logging_presentation_keeps_partial_and_configured_groups_distinct(
        self,
    ) -> None:
        payload = self.report.to_dict()
        activity_export = next(
            item
            for item in payload["findings"]
            if item["control"] == "Security logging"
            and item["status"] == "PASS"
            and item["title"].startswith("Activity Log export")
        )
        self.assertIn(
            "allLogs",
            activity_export["guidance"]["concrete_result"],
        )
        self.assertIn(
            "delivery is assessed separately",
            activity_export["guidance"]["concrete_result"],
        )
        ml_logging = next(
            item
            for item in payload["findings"]
            if item["control"] == "Security logging"
            and item["title"].endswith("ml-private")
        )
        self.assertIn(
            "audit category group",
            ml_logging["guidance"]["concrete_result"],
        )
        self.assertIn(
            "Storage account",
            ml_logging["guidance"]["concrete_result"],
        )
        self.assertIn(
            "no required-category baseline",
            ml_logging["guidance"]["concrete_result"],
        )

        snapshot = load_fixture(FIXTURE)
        resource_id = next(
            item["id"]
            for item in snapshot["resources"]
            if item.get("name") == "aoai-public"
        )
        snapshot["coverage_gaps"].append(
            {
                "component": "AI Resource Diagnostic Settings",
                "scope": resource_id,
                "reason": "Synthetic setting page was unreadable.",
                "error_code": "HTTP_403",
                "status": "UNKNOWN",
                "collected_at": snapshot["metadata"][
                    "generated_at"
                ],
            }
        )
        partial = next(
            item
            for item in evaluate_snapshot(
                snapshot
            ).to_dict()["findings"]
            if item["control"] == "Security logging"
            and item["resource_id"] == resource_id
        )
        self.assertIn(
            "collection was partial",
            partial["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "categories are missing",
            partial["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "complete readable result contained no",
            partial["guidance"]["concrete_result"],
        )

    def test_logging_inventory_metric_retention_and_entra_states_remain_distinct(
        self,
    ) -> None:
        base = load_fixture(FIXTURE)
        workspace_id = next(
            iter(base["sentinel"]["data_exports"])
        )

        unreadable_exports = copy.deepcopy(base)
        unreadable_exports["sentinel"]["data_exports"][
            workspace_id
        ] = None
        unreadable = next(
            item
            for item in evaluate_snapshot(
                unreadable_exports
            ).to_dict()["findings"]
            if item["finding_id"].startswith(
                "workspace-data-export-unreadable-"
            )
        )
        self.assertIn(
            "rule inventory was unreadable",
            unreadable["guidance"]["concrete_result"],
        )
        self.assertIn(
            "Restore the data-export rule inventory read",
            unreadable["recommendation"],
        )
        self.assertNotIn(
            "metric samples",
            unreadable["recommendation"],
        )

        empty_exports = copy.deepcopy(base)
        empty_exports["sentinel"]["data_exports"][
            workspace_id
        ] = []
        empty = next(
            item
            for item in evaluate_snapshot(
                empty_exports
            ).to_dict()["findings"]
            if item["finding_id"].startswith(
                "workspace-data-export-empty-"
            )
        )
        self.assertEqual("REVIEW", empty["status"])
        self.assertIn(
            "complete readable data-export inventory contained zero",
            empty["guidance"]["concrete_result"],
        )
        self.assertIn(
            "policy",
            empty["recommendation"].lower(),
        )
        self.assertNotIn(
            "Restore the missing export metric",
            " ".join(empty["guidance"]["next_steps"]),
        )

        partial_empty_exports = copy.deepcopy(empty_exports)
        partial_empty_exports["coverage_gaps"].append(
            {
                "component": "Log Analytics Data Exports",
                "scope": workspace_id,
                "reason": "Synthetic later page failed.",
                "error_code": "PARTIAL_PAGE",
                "status": "UNKNOWN",
            }
        )
        partial_empty = next(
            item
            for item in evaluate_snapshot(
                partial_empty_exports
            ).to_dict()["findings"]
            if item["finding_id"].startswith(
                "workspace-data-export-empty-"
            )
        )
        self.assertEqual("UNKNOWN", partial_empty["status"])
        self.assertIn(
            "not a complete empty-inventory conclusion",
            partial_empty["guidance"]["concrete_result"],
        )

        disabled = next(
            item
            for item in self.report.to_dict()["findings"]
            if item["finding_id"].startswith(
                "workspace-data-export-"
            )
            and item["evidence"][0]["data"].get("enabled")
            is False
        )
        disabled_steps = " ".join(
            disabled["guidance"]["next_steps"]
        ).lower()
        self.assertNotIn(
            "confirm the rule is enabled",
            disabled_steps,
        )
        self.assertIn("disabled", disabled_steps)

        failed_export = copy.deepcopy(base)
        export_rule = failed_export["sentinel"][
            "data_exports"
        ][workspace_id][0]
        export_metrics = failed_export["sentinel"][
            "export_metrics"
        ][workspace_id][export_rule["id"]]["metrics"]
        export_metrics["ExportFailed"]["total"] = 3
        failed_rule = next(
            item
            for item in evaluate_snapshot(
                failed_export
            ).to_dict()["findings"]
            if item["resource_id"] == export_rule["id"]
        )
        self.assertEqual("FAIL", failed_rule["status"])
        self.assertIn(
            "3 failed export attempt",
            failed_rule["guidance"]["concrete_result"],
        )
        self.assertIn(
            "not proof of data loss",
            failed_rule["recommendation"],
        )
        self.assertIn(
            "later healthy export metric",
            failed_rule["guidance"]["closure_evidence"],
        )

        invalid_export = copy.deepcopy(base)
        invalid_rule = invalid_export["sentinel"][
            "data_exports"
        ][workspace_id][0]
        invalid_metrics = invalid_export["sentinel"][
            "export_metrics"
        ][workspace_id][invalid_rule["id"]]["metrics"]
        invalid_metrics["RecordsExported"]["total"] = -1
        invalid = next(
            item
            for item in evaluate_snapshot(
                invalid_export
            ).to_dict()["findings"]
            if item["resource_id"] == invalid_rule["id"]
        )
        self.assertEqual("UNKNOWN", invalid["status"])

        nonboolean_enable = copy.deepcopy(base)
        nonboolean_rule = nonboolean_enable["sentinel"][
            "data_exports"
        ][workspace_id][0]
        nonboolean_rule["properties"]["enable"] = "false"
        nonboolean = next(
            item
            for item in evaluate_snapshot(
                nonboolean_enable
            ).to_dict()["findings"]
            if item["resource_id"] == nonboolean_rule["id"]
        )
        self.assertEqual("UNKNOWN", nonboolean["status"])
        self.assertIsNone(
            nonboolean["evidence"][0]["data"]["enabled"]
        )
        self.assertIn(
            "enabled state was not reported",
            nonboolean["guidance"]["concrete_result"],
        )
        self.assertIn(
            "exact boolean enabled state",
            nonboolean["recommendation"],
        )

        failure_without_samples = copy.deepcopy(base)
        no_sample_rule = failure_without_samples["sentinel"][
            "data_exports"
        ][workspace_id][0]
        no_sample_metrics = failure_without_samples["sentinel"][
            "export_metrics"
        ][workspace_id][no_sample_rule["id"]]["metrics"]
        no_sample_metrics["ExportFailed"] = {
            "data_present": False,
            "total": 3,
        }
        no_sample = next(
            item
            for item in evaluate_snapshot(
                failure_without_samples
            ).to_dict()["findings"]
            if item["resource_id"] == no_sample_rule["id"]
        )
        self.assertEqual("UNKNOWN", no_sample["status"])
        self.assertIsNone(
            no_sample["evidence"][0]["data"][
                "export_failed"
            ]
        )
        self.assertNotIn(
            "3 failed export attempt",
            no_sample["guidance"]["concrete_result"],
        )

        failure_with_other_metrics_missing = copy.deepcopy(
            base
        )
        sparse_rule = failure_with_other_metrics_missing[
            "sentinel"
        ]["data_exports"][workspace_id][0]
        failure_with_other_metrics_missing["sentinel"][
            "export_metrics"
        ][workspace_id][sparse_rule["id"]]["metrics"] = {
            "ExportFailed": {
                "data_present": True,
                "total": 4,
            }
        }
        sparse_failure = next(
            item
            for item in evaluate_snapshot(
                failure_with_other_metrics_missing
            ).to_dict()["findings"]
            if item["resource_id"] == sparse_rule["id"]
        )
        self.assertEqual("FAIL", sparse_failure["status"])
        self.assertIn(
            "4 retained failed export attempt",
            sparse_failure["recommendation"],
        )
        self.assertIn(
            "later healthy export metric",
            sparse_failure["guidance"]["closure_evidence"],
        )

        retention_unknown = copy.deepcopy(base)
        retention_unknown["sentinel"]["tables"][
            workspace_id
        ] = None
        retention = next(
            item
            for item in evaluate_snapshot(
                retention_unknown
            ).to_dict()["findings"]
            if item["control"] == "Sentinel retention"
        )
        self.assertEqual("UNKNOWN", retention["status"])
        self.assertIn(
            "no retention-gap count was inferred",
            retention["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "None day",
            retention["guidance"]["concrete_result"],
        )
        self.assertIn(
            "before changing retention",
            retention["recommendation"],
        )

        no_rule_lookback = copy.deepcopy(base)
        no_rule_lookback["sentinel"]["alert_rules"][
            workspace_id
        ] = []
        retention_without_rule = next(
            item
            for item in evaluate_snapshot(
                no_rule_lookback
            ).to_dict()["findings"]
            if item["control"] == "Sentinel retention"
        )
        self.assertIn(
            "No assessed rule lookback was available",
            retention_without_rule["guidance"][
                "concrete_result"
            ],
        )

        partial_settings = copy.deepcopy(base)
        partial_settings["coverage_gaps"].append(
            {
                "component": "Microsoft Entra Diagnostic Settings",
                "scope": (
                    f"/tenants/{base['metadata']['tenant_id']}"
                ),
                "reason": "Synthetic partial page.",
                "error_code": "PARTIAL_PAGE",
                "status": "UNKNOWN",
            }
        )
        routing = next(
            item
            for item in evaluate_snapshot(
                partial_settings
            ).to_dict()["findings"]
            if item["finding_id"].startswith(
                "entra-diagnostic-routing-"
            )
        )
        self.assertIn(
            "evidence was unavailable, partial, or malformed",
            routing["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "missing: none",
            routing["guidance"]["concrete_result"].lower(),
        )
        partial_settings_ingestion = next(
            item
            for item in evaluate_snapshot(
                partial_settings
            ).to_dict()["findings"]
            if item["finding_id"].startswith(
                "entra-ingestion-"
            )
        )
        self.assertIn(
            "routing/settings evidence is incomplete",
            partial_settings_ingestion["guidance"][
                "concrete_result"
            ],
        )
        self.assertNotIn(
            "intentionally avoid",
            partial_settings_ingestion["recommendation"],
        )

        no_destination = copy.deepcopy(base)
        no_destination["monitor"][
            "entra_diagnostic_settings"
        ] = []
        no_destination_payload = evaluate_snapshot(
            no_destination
        ).to_dict()
        no_destination_ingestion = next(
            item
            for item in no_destination_payload["findings"]
            if item["finding_id"].startswith(
                "entra-ingestion-"
            )
        )
        self.assertEqual(
            "NOT_APPLICABLE",
            no_destination_ingestion["status"],
        )
        self.assertIn(
            "no aggregate query result was inferred",
            no_destination_ingestion["guidance"][
                "concrete_result"
            ].lower(),
        )

        partial_split = copy.deepcopy(base)
        secondary_workspace = (
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg-monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/identity-secondary"
        )
        secondary_setting = (
            "/providers/Microsoft.Aadiam/diagnosticSettings/"
            "synthetic-identity-secondary"
        )
        partial_split["monitor"][
            "entra_diagnostic_settings"
        ].append(
            {
                "id": secondary_setting,
                "name": "synthetic-identity-secondary",
                "properties": {
                    "workspaceId": secondary_workspace,
                    "logs": [
                        {
                            "category": "AuditLogs",
                            "enabled": True,
                        }
                    ],
                },
            }
        )
        partial_split["monitor"]["entra_routes"].append(
            {
                "setting_id": secondary_setting,
                "workspace_id": secondary_workspace,
                "destination_status": "INCLUDED",
                "enabled_categories": ["AuditLogs"],
            }
        )
        partial_split["sentinel"]["tables"][
            secondary_workspace
        ] = [
            {
                "name": "AuditLogs",
                "properties": {"plan": "Analytics"},
            }
        ]
        partial_split["sentinel"]["entra_ingestion"][
            secondary_workspace
        ] = []
        partial_ingestion = next(
            item
            for item in evaluate_snapshot(
                partial_split
            ).to_dict()["findings"]
            if item["finding_id"].startswith(
                "entra-ingestion-"
            )
        )
        self.assertEqual("UNKNOWN", partial_ingestion["status"])
        self.assertEqual(
            "PARTIAL",
            partial_ingestion["evidence"][0]["data"][
                "aggregate_query_state"
            ],
        )
        self.assertIn(
            "split query remains partial",
            partial_ingestion["guidance"]["concrete_result"],
        )
        self.assertGreater(
            len(
                partial_ingestion["evidence"][0]["data"][
                    "verified_categories"
                ]
            ),
            0,
        )

        not_attempted = copy.deepcopy(base)
        not_attempted["sources"] = [
            source
            for source in not_attempted["sources"]
            if source.get("component")
            != "Microsoft Entra Aggregate Ingestion"
        ]
        not_attempted_ingestion = next(
            item
            for item in evaluate_snapshot(
                not_attempted
            ).to_dict()["findings"]
            if item["finding_id"].startswith(
                "entra-ingestion-"
            )
        )
        self.assertEqual(
            "NOT_ATTEMPTED",
            not_attempted_ingestion["evidence"][0][
                "data"
            ]["aggregate_query_state"],
        )
        self.assertIn(
            "no query was attempted",
            not_attempted_ingestion["evidence"][0][
                "summary"
            ],
        )
        self.assertIn(
            "no aggregate query was attempted",
            not_attempted_ingestion["guidance"][
                "concrete_result"
            ],
        )
        self.assertIn(
            "failed or unattempted",
            not_attempted_ingestion["guidance"][
                "what_was_not_checked"
            ],
        )

        partial_without_completion = copy.deepcopy(base)
        for source in partial_without_completion["sources"]:
            if (
                source.get("component")
                == "Microsoft Entra Aggregate Ingestion"
            ):
                source["complete"] = False
                source["item_count"] = 1
        partial_without_completion_ingestion = next(
            item
            for item in evaluate_snapshot(
                partial_without_completion
            ).to_dict()["findings"]
            if item["finding_id"].startswith(
                "entra-ingestion-"
            )
        )
        partial_data = partial_without_completion_ingestion[
            "evidence"
        ][0]["data"]
        self.assertEqual(
            "PARTIAL",
            partial_data["aggregate_query_state"],
        )
        self.assertEqual(
            0,
            partial_data["completed_query_destination_count"],
        )
        self.assertIn(
            "no applicable destination query completed",
            partial_without_completion_ingestion[
                "guidance"
            ]["concrete_result"].lower(),
        )
        self.assertIn(
            "No applicable destination query completed",
            partial_without_completion_ingestion[
                "guidance"
            ]["what_was_not_checked"],
        )

    def test_logging_presentation_deduplicates_rows_and_keeps_mixed_zero_distinct(
        self,
    ) -> None:
        snapshot = copy.deepcopy(load_fixture(FIXTURE))
        workspace_id = next(
            iter(snapshot["sentinel"]["ingestion"])
        )
        rows = snapshot["sentinel"]["ingestion"][workspace_id]
        activity = next(
            row
            for row in rows
            if row.get("SourceTable") == "AzureActivity"
            and row.get("EventCategory") == "Administrative"
        )
        rows.append(copy.deepcopy(activity))
        zero = copy.deepcopy(activity)
        zero["EventCount"] = 0
        zero["LastEvent"] = None
        zero["LastArrival"] = None
        rows.append(zero)
        report = evaluate_snapshot(snapshot).to_dict()
        finding = next(
            item
            for item in report["findings"]
            if item["finding_id"]
            == "sentinel-route-1bf5fb97b87b"
        )
        context = finding["guidance"]["evidence_context"]
        self.assertEqual(85, context["Matching event count"])
        self.assertEqual(
            1,
            context["Zero-count rows alongside positive data"],
        )
        self.assertNotIn(
            "Successful zero row count",
            context,
        )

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
        self.assertEqual(
            passing["guidance"]["next_steps"][0],
            passing["recommendation"],
        )
        self.assertIn(
            "do not change configuration",
            " ".join(
                passing["guidance"]["next_steps"]
            ).lower(),
        )
        self.assertNotIn(
            "disable",
            " ".join(passing["guidance"]["next_steps"]).lower(),
        )
        self.assertIn(
            "before",
            " ".join(unknown["guidance"]["next_steps"]).lower(),
        )
        self.assertIn(
            "not applicable",
            not_applicable["recommendation"].lower(),
        )
        unknown_recommendations = {
            item["recommendation"]
            for item in payload["findings"]
            if item["status"] == "UNKNOWN"
            and not item["finding_id"].startswith(
                "authentication-registration-"
            )
        }
        self.assertGreater(len(unknown_recommendations), 1)
        unsupported_prefixes = (
            "enable ",
            "disable ",
            "create ",
            "remove ",
        )
        self.assertTrue(
            all(
                not item.lower().startswith(
                    unsupported_prefixes
                )
                for item in unknown_recommendations
            )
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

        malformed = snapshot()
        malformed["monitor"]["diagnostic_settings"][
            resource_id
        ] = [
            {
                "id": "malformed-setting",
                "properties": {
                    "logs": "not-a-list",
                },
            }
        ]
        malformed["defender"]["assessments"] = {
            "subscription": [
                {
                    "id": "malformed-defender",
                    "properties": {
                        "resourceDetails": {
                            "id": resource_id
                        },
                        "status": None,
                    },
                }
            ]
        }
        malformed_report = evaluate_snapshot(malformed)
        self.assertFalse(
            any(
                finding.control == "Correlated AI risk"
                for finding in malformed_report.findings
            )
        )

        complete_empty = snapshot()
        complete_empty["monitor"]["diagnostic_settings"][
            resource_id
        ] = []
        complete_empty_report = evaluate_snapshot(
            complete_empty
        )
        correlated = next(
            finding
            for finding in complete_empty_report.findings
            if finding.control == "Correlated AI risk"
        )
        self.assertIn(
            "no enabled diagnostic log destination was observed",
            correlated.evidence[0].data["signals"],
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

    def test_unknown_local_auth_does_not_become_a_correlation_signal(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        scope = f"/subscriptions/{subscription_id}"
        resource_id = (
            f"{scope}/resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/ai"
        )
        role_id = f"{scope}/providers/Microsoft.Authorization/roleDefinitions/key-reader"
        snapshot["resources"] = [
            {
                "id": resource_id,
                "name": "ai",
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "AIServices",
                "subscriptionId": subscription_id,
                "properties": {
                    "publicNetworkAccess": "Disabled",
                },
            }
        ]
        snapshot["role_assignments"] = [
            {
                "id": f"{scope}/providers/Microsoft.Authorization/roleAssignments/one",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "principal",
                    "principalType": "User",
                    "scope": resource_id,
                },
                "observedAtScopes": [resource_id],
            }
        ]
        snapshot["role_definitions"] = {
            role_id.lower(): {
                "id": role_id,
                "properties": {
                    "roleName": "Key reader",
                    "permissions": [
                        {
                            "actions": [
                                "Microsoft.CognitiveServices/accounts/listKeys/action"
                            ],
                            "notActions": [],
                            "dataActions": [],
                            "notDataActions": [],
                        }
                    ],
                },
            }
        }
        snapshot["monitor"]["diagnostic_settings"] = {
            resource_id: [
                {
                    "id": "storage-setting",
                    "properties": {
                        "storageAccountId": (
                            f"{scope}/resourceGroups/rg/providers/"
                            "Microsoft.Storage/storageAccounts/logs"
                        ),
                        "logs": [
                            {
                                "category": "Audit",
                                "enabled": True,
                            }
                        ],
                    },
                }
            ]
        }

        unresolved = evaluate_snapshot(snapshot).to_dict()
        key_finding = next(
            item
            for item in unresolved["findings"]
            if item["control"] == "AI key access"
        )
        self.assertIsNone(
            key_finding["evidence"][0]["data"][
                "key_access_allowed_by_resource_setting"
            ]
        )
        self.assertFalse(
            any(
                item["control"] == "Correlated AI risk"
                for item in unresolved["findings"]
            )
        )

        snapshot["resources"][0]["properties"][
            "disableLocalAuth"
        ] = False
        enabled = evaluate_snapshot(snapshot).to_dict()
        self.assertTrue(
            any(
                item["control"] == "Correlated AI risk"
                for item in enabled["findings"]
            )
        )

        snapshot["resources"][0]["properties"][
            "disableLocalAuth"
        ] = True
        disabled = evaluate_snapshot(snapshot).to_dict()
        key_finding = next(
            item
            for item in disabled["findings"]
            if item["control"] == "AI key access"
        )
        self.assertFalse(
            key_finding["evidence"][0]["data"][
                "key_access_allowed_by_resource_setting"
            ]
        )
        self.assertFalse(
            any(
                item["control"] == "Correlated AI risk"
                for item in disabled["findings"]
            )
        )

        sibling_id = (
            f"{scope}/resourceGroups/rg/providers/"
            "Microsoft.CognitiveServices/accounts/sibling"
        )
        snapshot["resources"][0]["properties"][
            "disableLocalAuth"
        ] = False
        snapshot["role_assignments"][0]["properties"][
            "scope"
        ] = sibling_id
        snapshot["role_assignments"][0][
            "observedAtScopes"
        ] = [sibling_id]
        sibling = evaluate_snapshot(snapshot).to_dict()
        self.assertFalse(
            any(
                item["control"] == "Correlated AI risk"
                for item in sibling["findings"]
            )
        )

    def test_security_monitoring_inventory_distinguishes_missing_empty_and_unrecognized(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]

        def finding(value):
            return next(
                item
                for item in evaluate_snapshot(value).to_dict()[
                    "findings"
                ]
                if item["finding_id"].startswith(
                    "security-alerts-"
                )
            )

        empty = finding(copy.deepcopy(snapshot))
        self.assertEqual("FAIL", empty["status"])
        self.assertTrue(
            empty["evidence"][0]["data"][
                "known_empty_inventory"
            ]
        )

        missing_snapshot = copy.deepcopy(snapshot)
        missing_snapshot["monitor"]["activity_log_alerts"][
            subscription_id
        ] = None
        self.assertEqual(
            "UNKNOWN",
            finding(missing_snapshot)["status"],
        )

        malformed_snapshot = copy.deepcopy(snapshot)
        malformed_snapshot["monitor"]["scheduled_query_rules"][
            subscription_id
        ] = [
            {
                "id": "valid-rule",
                "name": "Role assignment alert",
                "properties": {
                    "enabled": True,
                    "query": "role assignment",
                },
            },
            "malformed",
        ]
        malformed = finding(malformed_snapshot)
        self.assertEqual("UNKNOWN", malformed["status"])
        self.assertEqual(
            1,
            malformed["evidence"][0]["data"][
                "scheduled_query_rule_count"
            ],
        )
        self.assertEqual(
            "MALFORMED_WITH_VALID_ROWS",
            malformed["evidence"][0]["data"][
                "scheduled_query_rule_inventory_state"
            ],
        )
        self.assertIn(
            "No complete-empty conclusion",
            malformed["guidance"]["concrete_result"],
        )

        unrecognized_snapshot = copy.deepcopy(snapshot)
        unrecognized_snapshot["monitor"]["activity_log_alerts"][
            subscription_id
        ] = [
            {
                "id": "unrecognized-alert",
                "name": "Synthetic platform alert",
                "properties": {"enabled": True},
            }
        ]
        unrecognized = finding(unrecognized_snapshot)
        self.assertEqual("REVIEW", unrecognized["status"])
        self.assertEqual(
            [],
            unrecognized["evidence"][0]["data"][
                "matched_categories"
            ],
        )
        self.assertEqual(
            1,
            unrecognized["evidence"][0]["data"][
                "unrecognized_configuration_count"
            ],
        )
        self.assertIn(
            "Inspect the retained",
            unrecognized["recommendation"],
        )
        self.assertNotIn(
            "Create enabled alerts",
            unrecognized["recommendation"],
        )

        multi_hint_snapshot = copy.deepcopy(snapshot)
        multi_hint_snapshot["monitor"]["activity_log_alerts"][
            subscription_id
        ] = [
            {
                "id": "multi-hint",
                "name": (
                    "role assignment and policy assignment changes"
                ),
                "properties": {"enabled": True},
            },
            {
                "id": "no-hint",
                "name": "Synthetic platform rule",
                "properties": {"enabled": True},
            },
        ]
        multi_hint = finding(multi_hint_snapshot)
        self.assertEqual("REVIEW", multi_hint["status"])
        self.assertEqual(
            1,
            multi_hint["evidence"][0]["data"][
                "unrecognized_configuration_count"
            ],
        )

        partial_empty_snapshot = copy.deepcopy(snapshot)
        partial_empty_snapshot["coverage_gaps"].append(
            {
                "component": "Activity Log Alerts",
                "scope": (
                    f"/subscriptions/{subscription_id}"
                ),
                "reason": "Synthetic partial page.",
                "error_code": "PARTIAL_PAGE",
                "status": "UNKNOWN",
            }
        )
        partial_empty = finding(partial_empty_snapshot)
        self.assertEqual("UNKNOWN", partial_empty["status"])
        self.assertFalse(
            partial_empty["evidence"][0]["data"][
                "known_empty_inventory"
            ]
        )
        self.assertEqual(
            "PARTIAL",
            partial_empty["evidence"][0]["data"][
                "activity_log_alert_inventory_state"
            ],
        )
        self.assertNotIn(
            "complete readable alert inventories were empty",
            partial_empty["guidance"][
                "concrete_result"
            ].lower(),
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
        self.assertNotIn(
            "configured_route_candidate_count",
            evidence,
        )
        self.assertNotIn(
            "matched_route_candidate_count",
            evidence,
        )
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

    def test_apim_identity_and_unreferenced_backend_do_not_create_route_match(self) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0]["subscriptionId"]
        ai_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-ai/"
            "providers/Microsoft.CognitiveServices/accounts/ai"
        )
        apim_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-gateway/"
            "providers/Microsoft.ApiManagement/service/gateway"
        )
        principal_id = "00000000-0000-0000-0000-000000000123"
        snapshot["resources"] = [
            {
                "id": ai_id,
                "name": "ai",
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "OpenAI",
                "subscriptionId": subscription_id,
                "resourceGroup": "rg-ai",
                "properties": {
                    "endpoint": "https://ai.openai.azure.com/"
                },
            },
            {
                "id": apim_id,
                "name": "gateway",
                "type": "Microsoft.ApiManagement/service",
                "subscriptionId": subscription_id,
                "resourceGroup": "rg-gateway",
                "identity": {"principalId": principal_id},
                "properties": {
                    "publicNetworkAccess": "Enabled",
                },
                "sku": {"name": "Developer"},
            },
        ]
        snapshot["role_assignments"] = [
            {
                "properties": {
                    "principalId": principal_id,
                    "scope": ai_id,
                }
            }
        ]
        snapshot["apim"] = {
            "relationships": {
                apim_id.lower(): {
                    "relationship_state": "PARTIAL_UNRESOLVED",
                    "matched_resource_ids": [],
                    "api_count_examined": 0,
                    "service_url_host_count": 0,
                    "backend_metadata_count": 1,
                    "backend_ai_candidate_count": 1,
                    "backend_pool_count": 0,
                    "policy_routing_opt_in": False,
                    "policy_route_read_state": "NOT_REQUESTED",
                    "policy_route_candidate_count": 0,
                    "policy_route_match_count": 0,
                    "configured_route_candidate_count": 0,
                    "matched_route_candidate_count": 0,
                    "effective_routing_observed": False,
                    "runtime_traffic_observed": False,
                    "blind_spots": ["POLICY_ROUTING_NOT_REQUESTED"],
                    "complete": False,
                    "evidence_source": "Synthetic APIM route evidence",
                }
            }
        }

        payload = evaluate_snapshot(snapshot).to_dict()

        finding = next(
            item
            for item in payload["findings"]
            if item["finding_id"].startswith("apim-ai-relationship-")
        )
        evidence = finding["evidence"][0]["data"]
        self.assertEqual("UNKNOWN", finding["status"])
        self.assertEqual([], evidence["matched_resource_ids"])
        self.assertEqual(1, evidence["backend_ai_candidate_count"])
        self.assertEqual(
            0,
            evidence["configured_route_candidate_count"],
        )
        self.assertEqual(
            0,
            evidence["matched_route_candidate_count"],
        )
        self.assertEqual([ai_id], evidence["identity_ai_resource_ids"])
        self.assertFalse(evidence["effective_routing_observed"])
        self.assertFalse(evidence["runtime_traffic_observed"])
        self.assertFalse(evidence["route_exclusion_complete"])
        self.assertIn(
            "cannot be established or excluded",
            finding["evidence"][1]["summary"],
        )
        self.assertNotIn(
            "supports a possible relationship",
            finding["evidence"][1]["summary"],
        )

    def test_apim_optional_route_evidence_remains_unreported_and_complete_no_match_is_not_a_gap(
        self,
    ) -> None:
        payload = self.report.to_dict()
        sample = next(
            item
            for item in payload["findings"]
            if item["control"] == "AI gateway relationship"
            and item["title"].endswith("ai-public-gateway")
        )
        sample_data = sample["evidence"][0]["data"]
        for absent_key in (
            "backend_metadata_count",
            "backend_metadata_source_state",
            "backend_ai_candidate_count",
            "backend_pool_count",
            "policy_routing_opt_in",
            "policy_route_read_state",
            "policy_route_candidate_count",
            "policy_route_match_count",
            "product_count_examined",
            "workspace_count_examined",
            "configured_route_candidate_count",
            "matched_route_candidate_count",
        ):
            self.assertNotIn(absent_key, sample_data)
        self.assertNotIn(
            "backend metadata source was unavailable",
            sample["guidance"]["concrete_result"],
        )
        self.assertIn(
            "--include-apim-policy-routing",
            " ".join(sample["guidance"]["next_steps"]),
        )

        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        ai_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-ai/"
            "providers/Microsoft.CognitiveServices/accounts/ai"
        )
        apim_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg-gateway/"
            "providers/Microsoft.ApiManagement/service/gateway"
        )
        snapshot["resources"] = [
            {
                "id": ai_id,
                "name": "ai",
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "OpenAI",
                "subscriptionId": subscription_id,
                "properties": {},
            },
            {
                "id": apim_id,
                "name": "gateway",
                "type": "Microsoft.ApiManagement/service",
                "subscriptionId": subscription_id,
                "properties": {
                    "publicNetworkAccess": "Enabled",
                },
                "sku": {"name": "Developer"},
            },
        ]
        snapshot["apim"] = {
            "relationships": {
                apim_id.lower(): {
                    "relationship_state": "UNRESOLVED",
                    "matched_resource_ids": [],
                    "api_count_examined": 1,
                    "service_url_host_count": 0,
                    "complete": True,
                    "evidence_source": (
                        "Microsoft.ApiManagement/service/apis"
                    ),
                }
            }
        }
        complete_no_match = next(
            item
            for item in evaluate_snapshot(
                snapshot
            ).to_dict()["findings"]
            if item["control"] == "AI gateway relationship"
        )
        self.assertEqual("REVIEW", complete_no_match["status"])
        self.assertNotIn(
            "Read gap",
            complete_no_match["guidance"]["concrete_result"],
        )
        self.assertIn(
            "explicitly reported APIM route sources contained no exact",
            complete_no_match["recommendation"],
        )
        self.assertNotIn(
            "Resolve the named",
            complete_no_match["recommendation"],
        )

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

    def test_blank_or_malformed_budget_recipients_do_not_pass(
        self,
    ) -> None:
        snapshot = load_fixture(FIXTURE)
        subscription_id = (
            "11111111-1111-1111-1111-111111111111"
        )
        budget = next(
            item
            for item in snapshot["cost"]["budgets"][
                subscription_id
            ]
            if item.get("name") == "ai-monthly"
        )
        notification = next(
            iter(
                budget["properties"]["notifications"].values()
            )
        )
        notification["contactEmails"] = [None, " "]
        notification["contactGroups"] = "not-a-list"
        notification["contactRoles"] = [""]
        assessment = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "budget_assessments"
            ]
            if item.get("name") == "ai-monthly"
        )
        self.assertEqual("FAIL", assessment["status"])
        self.assertTrue(
            any(
                "no recipient" in reason.lower()
                for reason in assessment["reasons"]
            )
        )
        self.assertEqual(
            [],
            assessment["notifications"][0][
                "contact_emails"
            ],
        )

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

    def test_access_identity_uses_typed_id_and_deterministic_uami_name(
        self,
    ) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot = copy.deepcopy(snapshot)
        scope = (
            "/subscriptions/"
            "11111111-1111-1111-1111-111111111111"
        )
        role_id = (
            "/providers/Microsoft.Authorization/"
            "roleDefinitions/synthetic-owner"
        )
        uami_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        user_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        foreign_group_id = (
            "cccccccc-cccc-cccc-cccc-cccccccccccc"
        )
        uami_resource_id = (
            f"{scope}/resourceGroups/rg-identity/providers/"
            "Microsoft.ManagedIdentity/userAssignedIdentities/"
            "shared-uami"
        )
        snapshot["resources"] = [
            {
                "id": f"{scope}/resourceGroups/rg-one/providers/Contoso/apps/consumer-one",
                "name": "consumer-one",
                "identity": {
                    "userAssignedIdentities": {
                        uami_resource_id: {
                            "principalId": uami_id.upper()
                        }
                    }
                },
            },
            {
                "id": f"{scope}/resourceGroups/rg-two/providers/Contoso/apps/consumer-two",
                "name": "consumer-two",
                "identity": {
                    "userAssignedIdentities": {
                        uami_resource_id: {
                            "principalId": uami_id
                        }
                    }
                },
            },
        ]
        snapshot["dependencies"] = []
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
                "id": f"{scope}/assignments/uami-one",
                "properties": {
                    "principalId": uami_id.upper(),
                    "principalType": "ServicePrincipal",
                    "roleDefinitionId": role_id,
                    "scope": scope,
                },
                "observedAtScopes": [scope],
            },
            {
                "id": f"{scope}/assignments/uami-two",
                "properties": {
                    "principalId": uami_id,
                    "principalType": "serviceprincipal",
                    "roleDefinitionId": role_id,
                    "scope": scope,
                },
                "observedAtScopes": [scope],
            },
            {
                "id": f"{scope}/assignments/user",
                "properties": {
                    "principalId": user_id,
                    "principalType": "User",
                    "roleDefinitionId": role_id,
                    "scope": scope,
                },
                "observedAtScopes": [scope],
            },
            {
                "id": f"{scope}/assignments/foreign-group",
                "properties": {
                    "principalId": foreign_group_id,
                    "principalType": "ForeignGroup",
                    "roleDefinitionId": role_id,
                    "scope": scope,
                },
                "observedAtScopes": [scope],
            },
        ]
        snapshot["pim"] = {
            "eligibility_instances": [],
            "assignment_instances": [],
            "policy_assignments": [],
        }
        snapshot["graph"]["objects"] = {
            uami_id: {
                "id": uami_id,
                "principalType": "ServicePrincipal",
                "servicePrincipalType": "ManagedIdentity",
            },
            user_id: {"id": user_id, "principalType": "User"},
        }
        snapshot["graph"]["object_lookups"] = {
            uami_id: {
                "state": "ID_ONLY",
                "principal_type": "ServicePrincipal",
                "reason": "Synthetic ID-only response.",
            },
            user_id: {
                "state": "ID_ONLY",
                "principal_type": "User",
                "reason": "Synthetic ID-only response.",
            },
        }

        payload = evaluate_snapshot(snapshot).to_dict()
        reviews = {
            item["principal_id"]: item
            for item in payload["access_reviews"]
        }
        workload = reviews[uami_id]
        self.assertEqual("shared-uami", workload["principal_name"])
        self.assertNotEqual(
            "consumer-one",
            workload["principal_name"],
        )
        self.assertEqual(2, workload["assignment_count"])
        self.assertEqual(
            "Service principal (managed identity)",
            workload["principal_type_label"],
        )
        self.assertEqual("workload", workload["principal_category"])
        self.assertEqual("resolved", workload["name_resolution"])

        user = reviews[user_id]
        self.assertIsNone(user["principal_name"])
        self.assertEqual(user_id, user["principal_label"])
        self.assertEqual("User", user["principal_type"])
        self.assertEqual("human", user["principal_category"])
        self.assertEqual(
            "object-id-fallback",
            user["name_resolution"],
        )
        self.assertEqual("FAIL", user["status"])

        foreign_group = reviews[foreign_group_id]
        self.assertEqual(
            "ForeignGroup",
            foreign_group["principal_type"],
        )
        self.assertEqual(
            "group",
            foreign_group["principal_category"],
        )

        snapshot["resources"].reverse()
        snapshot["role_assignments"].reverse()
        reordered = {
            item["principal_id"]: item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "access_reviews"
            ]
        }
        self.assertEqual(
            workload["principal_name"],
            reordered[uami_id]["principal_name"],
        )
        self.assertEqual(
            workload["assignment_count"],
            reordered[uami_id]["assignment_count"],
        )

    def test_risky_user_states_separate_active_safe_and_ambiguous(
        self,
    ) -> None:
        snapshot = copy.deepcopy(load_fixture(FIXTURE))
        snapshot["graph"]["risky_users"] = [
            {
                "id": "active-one",
                "riskState": "atRisk",
                "riskLevel": "low",
            },
            {
                "id": "active-two",
                "riskState": "confirmedCompromised",
                "riskLevel": "none",
            },
            {
                "id": "safe-one",
                "riskState": "confirmedSafe",
                "riskLevel": "none",
            },
            {
                "id": "safe-two",
                "riskState": "remediated",
                "riskLevel": "low",
            },
            {
                "id": "conflict-one",
                "riskState": "confirmedSafe",
                "riskLevel": "high",
            },
            {
                "id": "future-one",
                "riskState": "unknownFutureValue",
                "riskLevel": "low",
            },
            {
                "id": "missing-one",
                "riskLevel": "medium",
            },
            "malformed-row",
        ]
        snapshot["coverage_gaps"] = [
            gap
            for gap in snapshot["coverage_gaps"]
            if gap.get("component") != "Graph Risky Users"
        ]

        findings = [
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "Compromised identities"
        ]
        active = [
            item
            for item in findings
            if item["finding_id"].startswith("risky-user-")
        ]
        ambiguous = next(
            item
            for item in findings
            if item["finding_id"] == "identity-risk-ambiguous"
        )
        self.assertEqual(2, len(active))
        self.assertTrue(
            all(item["status"] == "FAIL" for item in active)
        )
        self.assertEqual("UNKNOWN", ambiguous["status"])
        rows = ambiguous["evidence"][0]["data"][
            "ambiguous_users"
        ]
        self.assertEqual(
            {
                "conflict-one",
                "future-one",
                "missing-one",
                "unknown",
            },
            {item["user_id"] for item in rows},
        )
        self.assertEqual(
            [7],
            [
                item["malformed_row_index"]
                for item in rows
                if item["malformed_row_index"] is not None
            ],
        )
        self.assertFalse(
            any(item["status"] == "PASS" for item in findings)
        )

    def test_risky_user_403_guidance_names_scope_role_and_license(
        self,
    ) -> None:
        snapshot = copy.deepcopy(load_fixture(FIXTURE))
        snapshot["graph"]["risky_users"] = None
        snapshot["coverage_gaps"] = [
            gap
            for gap in snapshot["coverage_gaps"]
            if gap.get("component") != "Graph Risky Users"
        ]
        snapshot["coverage_gaps"].append(
            {
                "component": "Graph Risky Users",
                "scope": "/tenants/synthetic",
                "reason": "Synthetic authorization failure",
                "error_code": "Authorization_RequestDenied",
                "http_status": 403,
                "status": "UNKNOWN",
                "collected_at": "2026-12-17T00:00:00Z",
            }
        )
        finding = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"]
            == "identity-risk-unavailable"
        )
        guidance = " ".join(
            finding["guidance"]["next_steps"]
        )
        self.assertIn("IdentityRiskyUser.Read.All", guidance)
        self.assertIn("Security Reader", guidance)
        self.assertIn("Microsoft Entra ID P2", guidance)
        self.assertIn(
            "does not add a missing token scope",
            guidance,
        )
        self.assertEqual(
            ["AUTHORIZATION_REQUESTDENIED"],
            finding["evidence"][0]["data"]["error_codes"],
        )

    def test_identity_labels_propagate_to_rbac_mfa_and_key_references(
        self,
    ) -> None:
        payload = self.report.to_dict()
        evidence_rows = []
        for finding in payload["findings"]:
            if finding["control"] not in {
                "RBAC and PIM",
                "MFA and Conditional Access",
                "AI key access",
            }:
                continue
            for evidence in finding["evidence"]:
                data = evidence.get("data", {})
                if data.get("principal_id"):
                    evidence_rows.append(data)
                evidence_rows.extend(
                    data.get("matching_assignments", [])
                )
        self.assertTrue(evidence_rows)
        for row in evidence_rows:
            if not row.get("principal_id"):
                continue
            self.assertTrue(row.get("principal_label"), row)
            self.assertTrue(
                row.get("principal_type_label"),
                row,
            )
        id_fallback = next(
            row
            for row in evidence_rows
            if row.get("principal_name") is None
            and row.get("principal_id")
        )
        self.assertEqual(
            id_fallback["principal_id"],
            id_fallback["principal_label"],
        )

    def test_optional_display_names_do_not_change_access_or_cross_rule_decisions(
        self,
    ) -> None:
        named_snapshot = copy.deepcopy(load_fixture(FIXTURE))
        id_only_snapshot = copy.deepcopy(named_snapshot)
        id_only_objects = {}
        for principal_id, value in (
            id_only_snapshot["graph"].get("objects", {}) or {}
        ).items():
            id_only_objects[principal_id] = {
                "id": value.get("id") or principal_id,
                "principalType": (
                    value.get("principalType")
                    or "User"
                ),
            }
        id_only_snapshot["graph"]["objects"] = id_only_objects
        id_only_snapshot["graph"]["object_lookups"] = {
            principal_id.lower(): {
                "state": "ID_ONLY",
                "principal_type": value.get(
                    "principalType",
                    "User",
                ),
                "reason": "Synthetic optional name omission.",
            }
            for principal_id, value in id_only_objects.items()
        }
        id_only_snapshot["sources"].append(
            {
                "component": "Graph User Resolution",
                "scope": next(iter(id_only_objects)),
                "method": "GET",
                "url": "https://graph.microsoft.com/v1.0/users/synthetic",
                "collected_at": "2026-12-17T00:00:00Z",
                "complete": False,
                "item_count": 0,
                "page_count": 1,
                "error": (
                    "Synthetic optional display-name lookup limitation."
                ),
            }
        )

        named = evaluate_snapshot(named_snapshot).to_dict()
        id_only = evaluate_snapshot(id_only_snapshot).to_dict()
        controls = {
            "RBAC and PIM",
            "MFA and Conditional Access",
            "AI key access",
        }
        named_decisions = {
            item["finding_id"]: (
                item["status"],
                item["severity"],
            )
            for item in named["findings"]
            if item["control"] in controls
        }
        id_only_decisions = {
            item["finding_id"]: (
                item["status"],
                item["severity"],
            )
            for item in id_only["findings"]
            if item["control"] in controls
        }
        self.assertEqual(named_decisions, id_only_decisions)
        named_graph_coverage = [
            item
            for item in named["coverage_matrix"]
            if item["control"] == "Microsoft Graph"
        ]
        id_only_graph_coverage = [
            item
            for item in id_only["coverage_matrix"]
            if item["control"] == "Microsoft Graph"
        ]
        self.assertEqual(
            named_graph_coverage,
            id_only_graph_coverage,
        )
        self.assertEqual(
            {
                item["principal_id"]: item["status"]
                for item in named["access_reviews"]
            },
            {
                item["principal_id"]: item["status"]
                for item in id_only["access_reviews"]
            },
        )
        fallback = next(
            item
            for item in id_only["access_reviews"]
            if item["name_resolution"]
            == "object-id-fallback"
        )
        self.assertEqual(
            fallback["principal_id"],
            fallback["principal_label"],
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
        self.assertIn(
            "No valid authentication-registration row",
            registration["guidance"]["concrete_result"],
        )
        self.assertIn(
            "Conditional Access targeting remains a separate decision",
            registration["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "policy match(es)",
            registration["guidance"]["concrete_result"],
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

    def test_different_user_signin_is_not_credited_to_privileged_user(
        self,
    ) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot["graph"]["sign_ins"] = [
            {
                "id": "other-user-signin",
                "userId": (
                    "99999999-9999-9999-9999-999999999999"
                ),
                "conditionalAccessStatus": "success",
            }
        ]
        snapshot["coverage_gaps"] = [
            gap
            for gap in snapshot["coverage_gaps"]
            if gap.get("component")
            != "Graph Privileged Sign-ins"
        ]
        conditional_access = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["title"].startswith(
                "Review effective MFA, device, and risk coverage"
            )
        )
        analysis = next(
            evidence
            for evidence in conditional_access["evidence"]
            if evidence["source"]
            == "AIxSec Conditional Access analysis"
        )
        self.assertEqual(
            0,
            analysis["data"]["sign_in_count"],
        )
        self.assertEqual(
            "READABLE",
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

    def test_coverage_matrix_uses_exact_subscription_ids_and_new_inventory_components(
        self,
    ) -> None:
        first = "11111111-1111-1111-1111-111111111111"
        second = "22222222-2222-2222-2222-222222222222"
        snapshot = {
            "subscriptions": [
                {
                    "subscriptionId": first,
                    "displayName": "First",
                },
                {
                    "subscriptionId": second,
                    "displayName": "Second",
                },
            ],
            "sources": [
                {
                    "component": (
                        "API Management Safe Backend Metadata"
                    ),
                    "scope": (
                        f"/subscriptions/{first}/resourceGroups/rg/"
                        "providers/Microsoft.ApiManagement/service/apim"
                    ),
                    "complete": True,
                },
                {
                    "component": (
                        "AI Resource Network Configuration"
                    ),
                    "scope": (
                        f"/subscriptions/{first}/resourceGroups/rg/"
                        "providers/Microsoft.CognitiveServices/"
                        "accounts/ai"
                    ),
                    "complete": True,
                },
                {
                    "component": "Linked Key Vault Configuration",
                    "scope": f"{first},{second}",
                    "complete": False,
                    "error": "Synthetic optional configuration gap.",
                },
                {
                    "component": "Linked Subscription Visibility",
                    "scope": second,
                    "complete": True,
                },
                {
                    "component": "Resource Inventory",
                    "scope": f"/tenants/prefix-{first}-suffix",
                    "complete": True,
                },
                {
                    "component": "Graph Privileged Sign-ins",
                    "scope": first,
                    "complete": True,
                },
            ],
            "coverage_gaps": [],
        }

        matrix = _build_coverage_matrix(snapshot)
        inventory = {
            item["subscription_id"]: item
            for item in matrix
            if item["control"] == "Inventory"
        }
        self.assertEqual(
            (2, 1),
            (
                inventory[first]["successful_source_count"],
                inventory[first]["incomplete_source_count"],
            ),
        )
        self.assertEqual(
            (1, 1),
            (
                inventory[second]["successful_source_count"],
                inventory[second]["incomplete_source_count"],
            ),
        )
        self.assertEqual(
            (1, 0),
            (
                inventory[None]["successful_source_count"],
                inventory[None]["incomplete_source_count"],
            ),
        )
        graph = {
            item["subscription_id"]: item
            for item in matrix
            if item["control"] == "Microsoft Graph"
        }
        self.assertEqual(
            0,
            graph[first]["successful_source_count"],
        )
        self.assertEqual(
            1,
            graph[None]["successful_source_count"],
        )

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
            if item["finding_id"] == "identity-risk-partial"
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

    def test_defender_empty_complete_is_review_and_no_ai_is_not_applicable(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        snapshot["sources"].append(
            {
                "component": "AI Resource Inventory",
                "scope": subscription_id,
                "method": "POST",
                "url": "https://management.azure.com/providers/Microsoft.ResourceGraph/resources",
                "collected_at": "2026-12-17T00:00:00Z",
                "complete": False,
                "item_count": 0,
                "page_count": 1,
                "error": "partial",
            }
        )
        no_ai = [
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "Defender for Cloud"
        ]
        self.assertEqual(1, len(no_ai))
        self.assertEqual("UNKNOWN", no_ai[0]["status"])
        self.assertIn(
            "AI Resource Inventory",
            no_ai[0]["recommendation"],
        )
        self.assertNotIn(
            "assessment",
            no_ai[0]["recommendation"].lower(),
        )
        self.assertNotIn(
            "pricing",
            no_ai[0]["recommendation"].lower(),
        )
        snapshot["sources"][0]["complete"] = True
        snapshot["sources"][0]["error"] = None
        no_ai = [
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "Defender for Cloud"
        ]
        self.assertEqual(1, len(no_ai))
        self.assertEqual("NOT_APPLICABLE", no_ai[0]["status"])

        snapshot["resources"] = [
            {
                "id": (
                    f"/subscriptions/{subscription_id}/resourceGroups/rg/"
                    "providers/Microsoft.CognitiveServices/accounts/ai"
                ),
                "name": "ai",
                "type": "Microsoft.CognitiveServices/accounts",
                "kind": "AIServices",
                "subscriptionId": subscription_id,
                "properties": {},
            }
        ]
        snapshot["defender"]["assessments"][subscription_id] = []
        findings = [
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"].startswith("defender-ai-none")
        ]
        self.assertEqual(1, len(findings))
        self.assertEqual("REVIEW", findings[0]["status"])

    def test_unrelated_defender_assessment_cannot_establish_pass(
        self,
    ) -> None:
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
                "kind": "AIServices",
                "subscriptionId": subscription_id,
                "properties": {},
            }
        ]
        snapshot["defender"]["assessments"][
            subscription_id
        ] = [
            {
                "id": "assessment",
                "properties": {
                    "displayName": (
                        "Healthy artificial intelligence baseline"
                    ),
                    "resourceDetails": {
                        "id": (
                            f"/subscriptions/{subscription_id}/"
                            "resourceGroups/other/providers/"
                            "Contoso/widgets/unrelated"
                        )
                    },
                    "status": {"code": "Healthy"},
                },
            }
        ]
        findings = [
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "Defender for Cloud"
        ]
        self.assertFalse(
            any(
                item["finding_id"].startswith(
                    "defender-ai-readable"
                )
                for item in findings
            )
        )
        none_linked = next(
            item
            for item in findings
            if item["finding_id"].startswith(
                "defender-ai-none"
            )
        )
        self.assertEqual("REVIEW", none_linked["status"])
        self.assertEqual(
            1,
            none_linked["evidence"][0]["data"][
                "unattributed_ai_assessment_count"
            ],
        )
        self.assertNotIn(
            "unhealthy",
            none_linked["recommendation"].lower(),
        )
        self.assertIn(
            "applicability",
            none_linked["recommendation"].lower(),
        )

    def test_defender_exact_assessment_requires_recognized_status(
        self,
    ) -> None:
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
                "kind": "AIServices",
                "subscriptionId": subscription_id,
                "properties": {},
            }
        ]
        assessment = {
            "id": "assessment",
            "properties": {
                "resourceDetails": {"id": resource_id},
                "status": {},
            },
        }
        snapshot["defender"]["assessments"][
            subscription_id
        ] = [assessment]
        unresolved = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"].startswith(
                "defender-ai-readable"
            )
        )
        self.assertEqual("UNKNOWN", unresolved["status"])
        self.assertIn(
            "assessment statuses",
            unresolved["recommendation"],
        )
        self.assertNotIn(
            "pricing",
            unresolved["recommendation"].lower(),
        )

        assessment["properties"]["status"] = {
            "code": "NotApplicable"
        }
        not_applicable = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"].startswith(
                "defender-ai-readable"
            )
        )
        self.assertEqual("REVIEW", not_applicable["status"])
        self.assertIn(
            "NotApplicable",
            not_applicable["recommendation"],
        )
        self.assertNotIn(
            "unhealthy",
            not_applicable["recommendation"].lower(),
        )

    def test_defender_free_subscription_plan_survives_partial_list(
        self,
    ) -> None:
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
                "kind": "AIServices",
                "subscriptionId": subscription_id,
                "properties": {},
            }
        ]
        snapshot["defender"]["pricings"][subscription_id] = [
            {
                "id": (
                    f"/subscriptions/{subscription_id}/providers/"
                    "Microsoft.Security/pricings/AI"
                ),
                "name": "AI",
                "type": "Microsoft.Security/pricings",
                "properties": {
                    "pricingTier": "Free",
                    "resourcesCoverageStatus": "NotCovered",
                },
            }
        ]
        snapshot["coverage_gaps"].append(
            {
                "component": "Defender for Cloud Plans",
                "scope": f"/subscriptions/{subscription_id}",
                "error_code": "PARTIAL_PAGINATION",
                "reason": "Synthetic later page failure",
            }
        )
        plan = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"].startswith(
                "defender-plans"
            )
        )
        self.assertEqual("FAIL", plan["status"])
        self.assertEqual(
            "free",
            plan["evidence"][0]["data"][
                "ai_threat_protection_plan"
            ]["summary"]["pricing_tier"],
        )

    def test_defender_pricing_unreadable_missing_and_free_are_distinct(
        self,
    ) -> None:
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
                "kind": "AIServices",
                "subscriptionId": subscription_id,
                "properties": {},
            }
        ]

        snapshot["defender"]["pricings"][
            subscription_id
        ] = None
        unreadable = next(
            item
            for item in evaluate_snapshot(
                snapshot
            ).to_dict()["findings"]
            if item["finding_id"].startswith("defender-plans-")
        )
        self.assertEqual("UNKNOWN", unreadable["status"])
        self.assertIn(
            "pricing API was unreadable",
            unreadable["guidance"]["concrete_result"],
        )
        self.assertIn(
            "make no plan change",
            unreadable["recommendation"],
        )
        self.assertNotIn(
            "missing plan",
            unreadable["recommendation"].lower(),
        )
        self.assertIn(
            "pricing read is readable and valid",
            unreadable["guidance"]["closure_evidence"],
        )

        snapshot["defender"]["pricings"][
            subscription_id
        ] = []
        missing = next(
            item
            for item in evaluate_snapshot(
                snapshot
            ).to_dict()["findings"]
            if item["finding_id"].startswith("defender-plans-")
        )
        self.assertEqual("REVIEW", missing["status"])
        self.assertIn(
            "readable pricing inventory did not contain",
            missing["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "unreadable",
            missing["guidance"]["concrete_result"],
        )

        snapshot["defender"]["pricings"][
            subscription_id
        ] = [
            {
                "id": (
                    f"/subscriptions/{subscription_id}/providers/"
                    "Microsoft.Security/pricings/AI"
                ),
                "name": "AI",
                "type": "Microsoft.Security/pricings",
                "properties": {
                    "pricingTier": "Free",
                    "resourcesCoverageStatus": "NotCovered",
                },
            }
        ]
        free = next(
            item
            for item in evaluate_snapshot(
                snapshot
            ).to_dict()["findings"]
            if item["finding_id"].startswith("defender-plans-")
        )
        self.assertEqual("FAIL", free["status"])
        self.assertIn(
            "AI tier is Free",
            free["guidance"]["concrete_result"],
        )
        self.assertIn(
            "confirmed Free plan row",
            free["recommendation"],
        )

    def test_defender_plan_identity_and_conflicts_are_order_independent(
        self,
    ) -> None:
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
                "kind": "AIServices",
                "subscriptionId": subscription_id,
                "properties": {},
            }
        ]
        cloud_posture = {
            "id": (
                f"/subscriptions/{subscription_id}/providers/"
                "Microsoft.Security/pricings/CloudPosture"
            ),
            "name": "CloudPosture",
            "type": "Microsoft.Security/pricings",
            "properties": {
                "pricingTier": "Standard",
                "resourcesCoverageStatus": "FullyCovered",
            },
        }
        ai_standard = {
            "id": (
                f"/subscriptions/{subscription_id}/providers/"
                "Microsoft.Security/pricings/AI"
            ).upper(),
            "name": "ai",
            "type": "microsoft.security/pricings",
            "properties": {
                "pricingTier": "Standard",
                "resourcesCoverageStatus": "FullyCovered",
            },
        }
        lookalike = {
            "id": (
                f"/subscriptions/{subscription_id}/providers/"
                "Microsoft.Security/pricings/AI-Legacy"
            ),
            "name": "AI Services",
            "type": "Microsoft.Security/pricings",
            "properties": {
                "displayName": "Defender for AI Services",
                "pricingTier": "Free",
            },
        }
        other_scope = {
            "id": (
                "/subscriptions/22222222-2222-2222-2222-222222222222/"
                "providers/Microsoft.Security/pricings/AI"
            ),
            "name": "AI",
            "type": "Microsoft.Security/pricings",
            "properties": {"pricingTier": "Free"},
        }
        snapshot["defender"]["pricings"][
            subscription_id
        ] = [
            lookalike,
            other_scope,
            ai_standard,
            cloud_posture,
        ]
        snapshot["defender"]["resource_pricings"] = {
            resource_id: [
                {
                    "name": "AI",
                    "properties": {"pricingTier": "Free"},
                }
            ]
        }
        passing = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"].startswith(
                "defender-plans"
            )
        )
        self.assertEqual("PASS", passing["status"])

        ai_free = copy.deepcopy(ai_standard)
        ai_free["properties"]["pricingTier"] = "Free"
        for rows in (
            [cloud_posture, ai_standard, ai_free],
            [ai_free, ai_standard, cloud_posture],
        ):
            snapshot["defender"]["pricings"][
                subscription_id
            ] = rows
            conflicting = next(
                item
                for item in evaluate_snapshot(snapshot).to_dict()[
                    "findings"
                ]
                if item["finding_id"].startswith(
                    "defender-plans"
                )
            )
            self.assertEqual("UNKNOWN", conflicting["status"])

        ai_partial = copy.deepcopy(ai_standard)
        ai_partial["properties"][
            "resourcesCoverageStatus"
        ] = "PartiallyCovered"
        snapshot["defender"]["pricings"][
            subscription_id
        ] = [cloud_posture, ai_partial]
        partial = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"].startswith(
                "defender-plans"
            )
        )
        self.assertEqual("REVIEW", partial["status"])

    def test_linked_vault_network_defaults_require_exact_evidence(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        vault_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.KeyVault/vaults/vault"
        )
        snapshot["resources"] = [
            {
                "id": (
                    f"/subscriptions/{subscription_id}/resourceGroups/rg/"
                    "providers/Microsoft.MachineLearningServices/"
                    "workspaces/ml"
                ),
                "name": "ml",
                "type": (
                    "Microsoft.MachineLearningServices/workspaces"
                ),
                "subscriptionId": subscription_id,
                "properties": {"keyVault": vault_id},
            }
        ]
        vault = {
            "id": vault_id,
            "name": "vault",
            "type": "Microsoft.KeyVault/vaults",
            "subscriptionId": subscription_id,
            "properties": {
                "enableRbacAuthorization": False,
                "enablePurgeProtection": True,
                "enableSoftDelete": True,
                "publicNetworkAccess": "Enabled",
            },
        }
        snapshot["dependencies"] = [vault]
        projected = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "Linked Key Vault"
        )
        self.assertEqual("UNKNOWN", projected["status"])
        self.assertEqual(
            "UNKNOWN",
            projected["evidence"][0]["data"][
                "network_posture"
            ],
        )

        vault["configurationEvidence"] = {
            "state": "COMPLETE",
            "source": "Exact-scope ARM configuration read",
        }
        exact = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "Linked Key Vault"
        )
        self.assertEqual("FAIL", exact["status"])
        self.assertEqual(
            "UNRESTRICTED",
            exact["evidence"][0]["data"][
                "network_posture"
            ],
        )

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

    def test_ai_services_enabled_with_missing_firewall_is_review(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        resource_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.CognitiveServices/accounts/ai"
        )
        resource = {
            "id": resource_id,
            "name": "ai",
            "type": "Microsoft.CognitiveServices/accounts",
            "kind": "AIServices",
            "subscriptionId": subscription_id,
            "properties": {
                "publicNetworkAccess": "Enabled",
                "disableLocalAuth": True,
            },
        }
        snapshot["resources"] = [resource]
        payload = evaluate_snapshot(snapshot).to_dict()
        finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "AI network exposure"
        )
        self.assertEqual("REVIEW", finding["status"])
        self.assertEqual(
            "public-enabled-firewall-unresolved",
            finding["evidence"][0]["data"]["posture"],
        )
        decision = next(
            item
            for item in payload["policy_decisions"]
            if item["scenario"] == "aiservices-any-public"
        )
        self.assertEqual(
            1,
            decision["current_posture"][
                "public_enabled_firewall_unresolved"
            ],
        )

        resource["networkConfigurationEvidence"] = {
            "state": "COMPLETE",
            "source": "Exact-scope ARM configuration read",
        }
        payload = evaluate_snapshot(snapshot).to_dict()
        finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "AI network exposure"
        )
        self.assertEqual("FAIL", finding["status"])
        self.assertEqual(
            "unrestricted-public",
            finding["evidence"][0]["data"]["posture"],
        )

        resource["properties"]["networkAcls"] = {
            "defaultAction": "Allow"
        }
        payload = evaluate_snapshot(snapshot).to_dict()
        finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "AI network exposure"
        )
        self.assertEqual("FAIL", finding["status"])

        resource["networkConfigurationEvidence"] = {
            "state": "CONFLICTING",
            "source": "Exact-scope ARM configuration read",
        }
        payload = evaluate_snapshot(snapshot).to_dict()
        finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "AI network exposure"
        )
        self.assertEqual("UNKNOWN", finding["status"])

    def test_ml_enabled_with_missing_acl_requires_exact_evidence(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        resource_id = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.MachineLearningServices/"
            "workspaces/ml"
        )
        resource = {
            "id": resource_id,
            "name": "ml",
            "type": (
                "Microsoft.MachineLearningServices/workspaces"
            ),
            "subscriptionId": subscription_id,
            "properties": {
                "publicNetworkAccess": "Enabled",
            },
        }
        snapshot["resources"] = [resource]
        projected = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "AI network exposure"
        )
        self.assertEqual("REVIEW", projected["status"])
        self.assertEqual(
            "public-enabled-firewall-unresolved",
            projected["evidence"][0]["data"]["posture"],
        )

        resource["networkConfigurationEvidence"] = {
            "state": "COMPLETE",
            "source": "Exact-scope ARM configuration read",
        }
        exact = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "AI network exposure"
        )
        self.assertEqual("FAIL", exact["status"])
        self.assertEqual(
            "unrestricted-public",
            exact["evidence"][0]["data"]["posture"],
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

        policy = snapshot["graph"]["conditional_access"][0]
        policy["id"] = "direct-user-plus-unknown-include"
        policy["conditions"]["users"] = {
            "includeUsers": ["user-one"],
            "excludeUsers": [],
            "includeGroups": ["ca-only-group"],
            "excludeGroups": [],
        }
        policy["grantControls"] = {
            "operator": "AND",
            "builtInControls": ["mfa"],
        }
        finding = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"].startswith("ca-mfa-")
        )
        self.assertEqual("REVIEW", finding["status"])
        self.assertEqual(
            ["direct-user-plus-unknown-include"],
            finding["evidence"][0]["data"][
                "matching_required_mfa_policy_ids"
            ],
        )

        policy["id"] = "impossible-include"
        policy["conditions"]["users"] = {
            "includeUsers": ["different-user"],
            "excludeUsers": [],
            "includeGroups": [],
            "excludeGroups": ["ca-only-group"],
        }
        finding = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"].startswith("ca-mfa-")
        )
        self.assertEqual("FAIL", finding["status"])
        self.assertEqual(
            [],
            finding["evidence"][0]["data"][
                "unresolved_policy_ids"
            ],
        )

        policy["id"] = "ca-only-group-resolved"
        policy["conditions"]["users"] = {
            "includeUsers": [],
            "excludeUsers": [],
            "includeGroups": ["ca-only-group"],
            "excludeGroups": [],
        }
        snapshot["graph"][
            "conditional_access_group_memberships"
        ] = {"user-one": ["ca-only-group"]}
        finding = next(
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["finding_id"].startswith("ca-mfa-")
        )
        self.assertEqual("REVIEW", finding["status"])
        self.assertEqual(
            ["ca-only-group-resolved"],
            finding["evidence"][0]["data"][
                "matching_required_mfa_policy_ids"
            ],
        )

    def test_ca_membership_gap_is_user_scoped_and_policy_paging_is_global(
        self,
    ) -> None:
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
                "id": f"{scope}/assignments/user-a",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "user-a",
                    "principalType": "User",
                    "scope": scope,
                },
                "observedAtScopes": [scope],
            },
            {
                "id": f"{scope}/assignments/user-b",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "user-b",
                    "principalType": "User",
                    "scope": scope,
                },
                "observedAtScopes": [scope],
            },
        ]
        snapshot["graph"]["objects"] = {
            "user-a": {"displayName": "User A"},
            "user-b": {"displayName": "User B"},
        }
        snapshot["graph"]["conditional_access"] = [
            {
                "id": "all-except-ca-group",
                "state": "enabled",
                "conditions": {
                    "users": {
                        "includeUsers": ["All"],
                        "excludeUsers": [],
                        "includeGroups": [],
                        "excludeGroups": ["ca-group"],
                    }
                },
                "grantControls": {
                    "operator": "AND",
                    "builtInControls": ["mfa"],
                },
            }
        ]
        snapshot["graph"][
            "conditional_access_group_memberships"
        ] = {
            "user-a": None,
            "user-b": [],
        }
        snapshot["coverage_gaps"].append(
            {
                "component": (
                    "Graph Conditional Access Group Membership"
                ),
                "scope": "user-a",
                "reason": "Synthetic targeted membership denial.",
                "error_code": "Authorization_RequestDenied",
                "status": "UNKNOWN",
            }
        )
        findings = [
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "MFA and Conditional Access"
            and item["finding_id"].startswith("ca-mfa-")
        ]
        by_principal = {
            item["evidence"][0]["data"]["principal_id"]: item
            for item in findings
        }
        self.assertEqual("UNKNOWN", by_principal["user-a"]["status"])
        self.assertEqual("REVIEW", by_principal["user-b"]["status"])

        snapshot["graph"]["conditional_access"] = [
            {
                "id": "different-user-only",
                "state": "enabled",
                "conditions": {
                    "users": {
                        "includeUsers": ["different-user"],
                        "excludeUsers": [],
                    }
                },
                "grantControls": {
                    "operator": "AND",
                    "builtInControls": ["mfa"],
                },
            }
        ]
        snapshot["coverage_gaps"].append(
            {
                "component": "Graph Conditional Access",
                "scope": "/tenants/synthetic",
                "reason": "Synthetic policy page failure.",
                "error_code": "PartialPagination",
                "status": "UNKNOWN",
            }
        )
        findings = [
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "MFA and Conditional Access"
            and item["finding_id"].startswith("ca-mfa-")
        ]
        self.assertEqual(
            {"UNKNOWN"},
            {item["status"] for item in findings},
        )

        snapshot["coverage_gaps"] = [
            gap
            for gap in snapshot["coverage_gaps"]
            if gap.get("component")
            != "Graph Conditional Access"
        ]
        snapshot["graph"]["conditional_access"] = [
            {
                "id": "malformed-targeting",
                "state": "enabled",
                "conditions": None,
                "grantControls": {
                    "operator": "AND",
                    "builtInControls": ["mfa"],
                },
            }
        ]
        findings = [
            item
            for item in evaluate_snapshot(snapshot).to_dict()[
                "findings"
            ]
            if item["control"] == "MFA and Conditional Access"
            and item["finding_id"].startswith("ca-mfa-")
        ]
        self.assertEqual(
            {"UNKNOWN"},
            {item["status"] for item in findings},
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
        assignment_guid = (
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        )
        assignment_id = (
            f"{scope}/roleAssignments/{assignment_guid}"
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
                    "originRoleAssignmentId": assignment_guid,
                    "endDateTime": "2026-12-20T00:00:00Z",
                },
            }
        ]
        assignment = evaluate_snapshot(snapshot).to_dict()[
            "access_reviews"
        ][0]["assignments"][0]
        self.assertEqual("active-time-bound", assignment["pim_state"])
        snapshot["pim"]["assignment_instances"].append(
            {
                "id": f"{scope}/schedule/other",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "owner-user",
                    "scope": scope,
                    "originRoleAssignmentId": (
                        "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
                    ),
                    "endDateTime": "2027-01-01T00:00:00Z",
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
            "ORIGIN_CONFLICT",
            assignment["pim_duration_state"],
        )
        snapshot["pim"]["assignment_instances"] = [
            snapshot["pim"]["assignment_instances"][0],
            {
                "id": f"{scope}/schedule/conflict",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "owner-user",
                    "scope": scope,
                    "originRoleAssignmentId": assignment_id,
                    "endDateTime": "2026-12-25T00:00:00Z",
                },
            },
        ]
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

    def test_pim_policy_gap_does_not_erase_known_active_end(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        scope = f"/subscriptions/{subscription_id}"
        role_id = f"{scope}/roleDefinitions/owner"
        assignment_guid = (
            "cccccccc-cccc-cccc-cccc-cccccccccccc"
        )
        assignment_id = (
            f"{scope}/roleAssignments/{assignment_guid}"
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
                "id": f"{scope}/schedule/active",
                "properties": {
                    "roleDefinitionId": role_id,
                    "principalId": "owner-user",
                    "scope": scope,
                    "originRoleAssignmentId": assignment_guid,
                    "endDateTime": "2026-12-20T00:00:00Z",
                },
            }
        ]
        snapshot["coverage_gaps"].append(
            {
                "component": (
                    "PIM roleManagementPolicyAssignments"
                ),
                "scope": scope,
                "reason": "Synthetic policy read failure.",
                "error_code": "AuthorizationFailed",
                "status": "UNKNOWN",
            }
        )
        assignment = evaluate_snapshot(snapshot).to_dict()[
            "access_reviews"
        ][0]["assignments"][0]
        self.assertEqual(
            "active-time-bound",
            assignment["pim_state"],
        )
        self.assertEqual(
            "KNOWN_END",
            assignment["pim_duration_state"],
        )

        snapshot["coverage_gaps"].append(
            {
                "component": (
                    "PIM roleAssignmentScheduleInstances"
                ),
                "scope": scope,
                "reason": "Synthetic active schedule page failure.",
                "error_code": "PartialPagination",
                "status": "UNKNOWN",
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
            "PARTIAL",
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
