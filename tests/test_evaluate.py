import copy
import json
import unittest
from pathlib import Path

from aixsec.assessment.evaluate import (
    _attach_inventory_findings,
    _build_coverage_matrix,
    _build_inventory,
    _build_landing_zone_alignment,
    _evaluate_sentinel_routes,
    _finding_specific_result,
    _route_ingestion_row_evidence,
    _route_table_requirements,
)
from aixsec.assessment.guidance import (
    _identity_quiet_steps,
    _quiet_route_report,
    _quiet_route_steps,
    _route_type_actions,
    _route_category_breakdown,
    _route_category_roles,
    _route_counts_text,
    _route_found_text,
    _route_key,
    _route_source_missing,
    _route_unconfirmed_text,
    _security_route_outcome_decision,
    enrich_customer_action_findings,
)
from aixsec.assessment.models import _report_summary
from aixsec.evaluate import evaluate_snapshot
from aixsec.identity import policy_identity_links
from aixsec.models import (
    ControlStatus,
    Evidence,
    EvidenceKind,
    Finding,
    Severity,
)
from aixsec.scanner import load_fixture


FIXTURE = Path(__file__).resolve().parents[1] / "samples" / "synthetic-input.json"


class CognitiveAccountTests(unittest.TestCase):
    def test_diagnostics_and_protections_are_not_limited_to_model_accounts(self):
        account_type = "Microsoft.CognitiveServices/accounts"
        root = f"/subscriptions/sub/resourceGroups/rg/providers/{account_type}"
        document = f"{root}/documents"
        speech = f"{root}/speech"
        account = f"{root}/models"
        project = f"{account}/projects/one"
        snapshot = {
            "resources": [
                {
                    "id": document, "name": "documents", "type": account_type, "kind": "FormRecognizer",
                    "properties": {"disableLocalAuth": False, "publicNetworkAccess": "Disabled"},
                },
                {"id": speech, "name": "speech", "type": account_type, "kind": "SpeechServices"},
                {"id": account, "name": "models", "type": account_type, "kind": "AIServices"},
                {"id": project, "name": "one", "type": account_type + "/projects"},
            ],
            "monitor": {
                "diagnostic_settings": {document: []},
                "diagnostic_categories": {document: [{"name": "Audit", "properties": {"categoryType": "Logs"}}]},
            },
        }
        findings = evaluate_snapshot(snapshot).to_dict()["findings"]
        controls = {row["control"]: row for row in findings if row["resource_id"] == document}
        self.assertEqual("FAIL", controls["Keyless authentication"]["status"])
        self.assertEqual("PASS", controls["AI network exposure"]["status"])
        self.assertIn("Encryption", controls)
        logging = controls["Security logging"]
        self.assertEqual("FAIL", logging["status"])
        self.assertEqual(["Audit"], logging["evidence"][0]["data"]["missing_security_categories"])
        self.assertIn("Azure AI Services account > Monitoring", logging["recommendation"])
        self.assertNotIn("foundry", json.dumps(logging).lower())
        self.assertNotIn("Foundry", controls["AI network exposure"]["guidance"]["where_to_go"])
        diagnostics = {row["resource_id"]: row for row in findings if row["control"] == "Security logging"}
        self.assertEqual("UNKNOWN", diagnostics[speech]["status"])
        self.assertNotIn("foundry", json.dumps(diagnostics[speech]).lower())
        for resource_id, label in ((account, "Foundry account"), (project, "Foundry project")):
            self.assertEqual("UNKNOWN", diagnostics[resource_id]["status"])
            self.assertIn(label, diagnostics[resource_id]["title"])
            self.assertIn(label, diagnostics[resource_id]["guidance"]["where_to_go"])
        routing = next(row for row in findings if row["finding_id"].startswith("entra-diagnostic-routing-"))
        self.assertCountEqual(
            [account, project], routing["evidence"][0]["data"]["foundry_alignment_unresolved_scopes"]
        )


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

    def test_interrupted_inventory_propagates_only_to_dependent_scopes(self):
        snapshot = self._minimal_snapshot()
        sid = snapshot["subscriptions"][0]["subscriptionId"]
        other = "eeeeeeee-ffff-4444-8888-999999999999"
        snapshot["subscriptions"].append({"subscriptionId": other, "displayName": "Empty"})
        snapshot["metadata"]["scan_state"] = "COMPLETE"
        snapshot["monitor"]["entra_diagnostic_settings"] = None
        parents = ["RBAC Assignments", "Azure Policy Assignments", "Activity Log Alerts",
                   "Defender Plans", "Cost Budgets"]
        for sub in (sid, other):
            for name in parents:
                snapshot["sources"].append({"component": name, "scope": f"/subscriptions/{sub}", "complete": True})
            for name in ("AI Resource Inventory", "Resource Group Inventory"):
                snapshot["sources"].append({"component": name, "scope": sub, "complete": sub == other})
                if sub == sid:
                    snapshot["coverage_gaps"].append({"component": name, "scope": sub,
                                                      "reason": "connection interrupted", "error_code": "NETWORK_ERROR"})
        payload = evaluate_snapshot(snapshot).to_dict()
        self.assertEqual("PARTIAL", payload["metadata"]["scan_state"])
        self.assertIsNone(payload["summary"]["inventory_count"])
        self.assertIsNone(payload["summary"]["resource_group_count"])
        self.assertEqual(2, payload["summary"]["coverage_gap_count"])
        self.assertEqual({sid: None, other: 0}, {
            sub["subscription_id"]: sub["inventory_count"] for sub in payload["subscription_summary"]
        })
        rows = {(r["subscription_id"], r["control"]): r for r in payload["coverage_matrix"]}
        for control in ("RBAC and PIM", "Azure Policy", "Monitoring", "Defender for Cloud"):
            self.assertEqual("PARTIAL", rows[sid, control]["state"])
            self.assertIn("AI Resource Inventory", " ".join(rows[sid, control]["reasons"]))
            self.assertEqual(0, rows[sid, control]["coverage_gap_count"])
            self.assertEqual("ASSESSED", rows[other, control]["state"])
        self.assertIn("Resource Group Inventory", rows[sid, "RBAC and PIM"]["inventory_limits"])
        self.assertEqual("UNASSESSED", rows[sid, "Microsoft Sentinel"]["state"])
        self.assertEqual("ASSESSED", rows[sid, "Cost Management"]["state"])
        findings = payload["findings"]
        self.assertEqual({sid: "UNKNOWN", other: "NOT_APPLICABLE"}, {
            f["subscription_id"]: f["status"] for f in findings if f["control"] == "Defender for Cloud"
        })
        self.assertFalse(any(f["status"] == "NOT_APPLICABLE" and f.get("subscription_id") != other for f in findings))
        self.assertEqual("UNKNOWN", next(f["status"] for f in findings if f["finding_id"] == "rbac-privileged-summary"))
        self.assertIn("Retry AI Resource Inventory", next(
            f["guidance"]["customer_short_action"] for f in findings if f["finding_id"] == "sentinel-workspaces-none"
        ))
        for row in payload["policy_decisions"]:
            if row["category"] == "network":
                self.assertEqual(None if row["subscription_id"] == sid else 0, row["current_posture"]["resource_count"])

    def test_hosted_coverage_depends_only_on_its_scoped_prerequisites(self):
        snapshot = load_fixture(FIXTURE)
        site = next(a for a in snapshot["hosted_apps"] if a["type"] == "microsoft.web/sites")
        target = site["linked_resources"][0]["resource_id"]
        sid = site["subscription_id"]
        other = next(a["subscription_id"] for a in snapshot["hosted_apps"] if a["subscription_id"] != sid)
        for component, scope in (
            ("AI Resource Inventory", sid),
            ("Managed identity resource links", sid),
            ("RBAC Assignments", target),
            ("RBAC Role Definitions", target),
        ):
            with self.subTest(component=component):
                snap = copy.deepcopy(snapshot)
                if component == "RBAC Role Definitions":
                    snap["role_assignments"].append({"properties": {
                        "scope": target, "principalType": "ServicePrincipal", "roleDefinitionId": "unreadable",
                    }})
                else:
                    snap["sources"].append({"component": component, "scope": scope, "complete": False})
                rows = {r["subscription_id"]: r for r in _build_coverage_matrix(snap)
                        if r["control"] == "Hosted AI applications"}
                self.assertEqual("PARTIAL", rows[sid]["state"])
                self.assertEqual("ASSESSED", rows[other]["state"])
                self.assertEqual(0, rows[sid]["coverage_gap_count"])

    def test_group_only_interruption_preserves_complete_empty_resource_read(self):
        snapshot = self._minimal_snapshot()
        sid = snapshot["subscriptions"][0]["subscriptionId"]
        snapshot["sources"] = [
            {"component": "AI Resource Inventory", "scope": sid, "complete": True},
            {"component": "Resource Group Inventory", "scope": sid, "complete": False},
            {"component": "Azure Policy Assignments", "scope": f"/subscriptions/{sid}", "complete": True},
        ]
        payload = evaluate_snapshot(snapshot).to_dict()
        self.assertEqual(0, payload["summary"]["inventory_count"])
        self.assertIsNone(payload["summary"]["resource_group_count"])
        rows = {r["control"]: r["state"] for r in payload["coverage_matrix"] if r["subscription_id"]}
        self.assertEqual("UNASSESSED", rows["RBAC and PIM"])
        self.assertEqual("ASSESSED", rows["Azure Policy"])
        self.assertEqual(["UNKNOWN"], [f["status"] for f in payload["findings"] if f["control"] == "Coverage"])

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
            "customer_action_band",
            "customer_action_family",
            "customer_status_label",
            "customer_status_reason",
            "customer_missing_label",
            "customer_missing_summary",
            "customer_short_action",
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
            self.assertIn(
                guidance["customer_action_band"],
                {
                    "FIX_NOW",
                    "GET_EVIDENCE",
                    "VERIFY_DECIDE",
                    "INFORMATION",
                    "CONFIGURED",
                    "NOT_APPLICABLE",
                    "COVERAGE_SUMMARY",
                },
            )
            self.assertTrue(
                guidance["customer_action_family"],
                finding["title"],
            )
            self.assertTrue(
                guidance["customer_missing_label"],
                finding["title"],
            )
            self.assertTrue(
                guidance["customer_missing_summary"],
                finding["title"],
            )
            self.assertTrue(
                guidance["customer_short_action"],
                finding["title"],
            )
            self.assertTrue(
                guidance["customer_status_label"],
                finding["title"],
            )
            self.assertTrue(
                guidance["customer_status_reason"],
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
        self.assertIn(
            "2 run(s) failed; 18 succeeded",
            nrt["guidance"]["customer_missing_summary"],
        )
        self.assertNotIn(
            "alert-rule payload",
            nrt["guidance"]["customer_missing_summary"],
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
        disabled_rule = find(
            "Sentinel analytics",
            lambda item: "Abnormal AI cost"
            in item["title"],
        )
        self.assertEqual(
            "SYNTHETIC Abnormal AI cost is disabled.",
            disabled_rule["guidance"][
                "customer_missing_summary"
            ],
        )

        keyless = find(
            "Keyless authentication",
            lambda item: item["status"] == "FAIL",
        )
        self.assertIn(
            "Local/key authentication is enabled",
            keyless["guidance"]["concrete_result"],
        )
        self.assertEqual(
            "Gap",
            keyless["guidance"]["customer_missing_label"],
        )
        network = find(
            "AI network exposure",
            lambda item: item["status"] == "FAIL",
        )
        self.assertIn(
            "public access to aoai-public.openai.azure.com with firewall default Allow",
            network["guidance"]["concrete_result"],
        )
        search_network = find(
            "AI network exposure",
            lambda item: item["evidence"][0]["data"].get(
                "search_ip_rule_count"
            )
            == 0,
        )
        self.assertIn(
            "add approved IP rules or disable public access",
            search_network["guidance"][
                "customer_short_action"
            ],
        )
        budget = find(
            "Cost Management",
            lambda item: item["status"] == "FAIL",
        )
        self.assertIn(
            "expired",
            budget["guidance"]["concrete_result"].lower(),
        )
        missing_budget = find(
            "Cost Management",
            lambda item: item["title"]
            == "No budget observed",
        )
        self.assertEqual(
            "No budget is configured for this subscription.",
            missing_budget["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertNotIn(
            "was assessed",
            missing_budget["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertNotIn(
            "was assessed",
            missing_budget["guidance"][
                "concrete_result"
            ],
        )
        policy = find("AI policy guardrails")
        self.assertIn(
            "azure denied the current-compliance read",
            policy["guidance"]["concrete_result"].lower(),
        )
        self.assertIn(
            "HTTP 403",
            policy["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "retry the scoped Policy States query",
            policy["guidance"][
                "customer_short_action"
            ],
        )
        self.assertNotIn(
            "assignment, definition, exemption",
            policy["guidance"][
                "customer_short_action"
            ],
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
        self.assertIn(
            "no required-MFA policy match",
            mfa["guidance"]["customer_missing_summary"],
        )
        self.assertTrue(
            mfa["guidance"]["customer_short_action"].startswith(
                "Verify Conditional Access targeting"
            )
        )
        alerts = find(
            "Security monitoring",
            lambda item: item["status"] == "FAIL",
        )
        self.assertIn(
            "Add the required role, policy, and AI creation alert rules",
            alerts["guidance"]["customer_short_action"],
        )
        data_role = find("AI data-plane access")
        self.assertLess(
            len(
                data_role["guidance"][
                    "customer_missing_summary"
                ]
            ),
            300,
        )
        self.assertIn(
            "Full data actions remain in Details",
            data_role["guidance"][
                "customer_missing_summary"
            ],
        )
        apim = find("AI gateway relationship")
        self.assertIn(
            "inventoried AI resource match",
            apim["guidance"]["concrete_result"],
        )
        complete_apim_no_match = find(
            "AI gateway relationship",
            lambda item: item["evidence"][0]["data"].get(
                "complete"
            )
            is True
            and not item["evidence"][0]["data"].get(
                "matched_resource_ids"
            ),
        )
        self.assertIn(
            "No exact AI backend match was found",
            complete_apim_no_match["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertNotEqual(
            "Document the no-match result.",
            complete_apim_no_match["guidance"][
                "customer_short_action"
            ],
        )
        incomplete_apim = find(
            "AI gateway relationship",
            lambda item: item["evidence"][0]["data"].get(
                "complete"
            )
            is False,
        )
        self.assertIn(
            "HTTP 403",
            incomplete_apim["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "Microsoft.ApiManagement/service/apis/read",
            incomplete_apim["guidance"][
                "customer_short_action"
            ],
        )
        self.assertNotIn(
            "Microsoft.ApiManagement/service/apis/read",
            complete_apim_no_match["guidance"][
                "customer_short_action"
            ],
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
        self.assertIn(
            "HTTP 403",
            defender_unavailable["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "Microsoft.Security/assessments/read",
            defender_unavailable["guidance"][
                "customer_short_action"
            ],
        )
        policy_blocked = find(
            "AI policy guardrails",
            lambda item: bool(
                item["guidance"].get(
                    "customer_exact_blocker_result"
                )
            ),
        )
        for finding in (
            incomplete_apim,
            defender_unavailable,
            policy_blocked,
        ):
            guidance = finding["guidance"]
            self.assertEqual(
                guidance["customer_exact_blocker_result"],
                guidance["customer_missing_summary"],
            )
            self.assertEqual(
                guidance["customer_exact_blocker_action"],
                guidance["customer_short_action"],
            )
            self.assertIn(
                guidance["customer_exact_blocker_operation"],
                guidance["customer_short_action"],
            )
            self.assertIn(
                guidance["customer_exact_blocker_scope"],
                guidance["customer_short_action"],
            )
            self.assertEqual(
                1,
                guidance["concrete_result"].count(
                    guidance["customer_exact_blocker_result"]
                ),
            )
        defender_pricing_unavailable = find(
            "Defender for Cloud",
            lambda item: item["finding_id"].startswith(
                "defender-plans-"
            )
            and item["status"] == "UNKNOWN",
        )
        self.assertNotIn(
            "Microsoft.Security/assessments/read",
            defender_pricing_unavailable["guidance"][
                "customer_short_action"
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
        self.assertIn(
            "SYNTHETIC Azure OpenAI account should disable public network access",
            defender_unhealthy["guidance"][
                "customer_missing_summary"
            ],
        )
        risky = find(
            "Compromised identities",
            lambda item: item["status"] == "FAIL",
        )
        self.assertIn(
            "SYNTHETIC Emergency Owner",
            risky["guidance"]["customer_missing_summary"],
        )
        self.assertIn(
            "high risk",
            risky["guidance"]["customer_missing_summary"],
        )
        self.assertIn(
            "state atRisk",
            risky["guidance"]["customer_missing_summary"],
        )
        self.assertIn(
            "not proof of confirmed compromise",
            risky["guidance"]["customer_missing_summary"],
        )
        activity_recording = find("Azure Activity Log")
        self.assertIn(
            "records this subscription's Activity Log automatically",
            activity_recording["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "Export to a destination and delivery verification are separate",
            activity_recording["guidance"][
                "customer_missing_summary"
            ],
        )
        retention = find("Sentinel retention")
        retention_summary = retention["guidance"][
            "customer_missing_summary"
        ]
        for table in (
            "SigninLogs",
            "AuditLogs",
            "AppGenAIContent",
        ):
            self.assertIn(table, retention_summary)
        self.assertIn(
            "optional 90-day advisory",
            retention_summary,
        )
        retention_action = retention["guidance"][
            "customer_short_action"
        ]
        self.assertIn(
            "listed advisory tables",
            retention_action,
        )
        for table in (
            "SigninLogs",
            "AuditLogs",
            "AppGenAIContent",
        ):
            self.assertNotIn(table, retention_action)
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

    def test_policy_state_denial_preserves_typed_assignment_outcomes(
        self,
    ) -> None:
        expected = {
            "NO_DENY_EVIDENCE": (
                6,
                "No matching Deny assignment was found.",
            ),
            "NO_RESTRICTIVE_DENY_EVIDENCE": (
                2,
                "No matching restrictive Deny assignment was found.",
            ),
            "NO_EVIDENCE_OPTIONAL_CONTROL": (
                5,
                "No matching optional policy assignment was found.",
            ),
            "CONFIGURED_TARGETED_DENY": (
                2,
                "A targeted Deny is configured for the retained target",
            ),
        }
        grouped = {
            state: []
            for state in expected
        }
        for finding in self.report.to_dict()["findings"]:
            if finding["control"] != "AI policy guardrails":
                continue
            guidance = finding["guidance"]
            if not guidance.get(
                "customer_exact_blocker_result"
            ):
                continue
            data = finding["evidence"][0]["data"]
            state = data.get("decision_state")
            if state in grouped:
                grouped[state].append(finding)

        for state, (
            expected_count,
            expected_outcome,
        ) in expected.items():
            self.assertEqual(
                expected_count,
                len(grouped[state]),
                state,
            )
            for finding in grouped[state]:
                guidance = finding["guidance"]
                condition = guidance[
                    "customer_missing_summary"
                ]
                action = guidance[
                    "customer_short_action"
                ]
                self.assertIn(
                    expected_outcome,
                    condition,
                )
                self.assertEqual(
                    1,
                    condition.count(
                        "Azure denied the current-compliance read"
                    ),
                )
                self.assertIn(
                    "(Policy States, HTTP 403)",
                    condition,
                )
                self.assertEqual(finding["subscription_id"], finding["subject"]["id"])
                self.assertIn(finding["subscription_name"], condition)
                self.assertNotIn(finding["subscription_id"], condition)
                self.assertNotIn(
                    "assignment decision was readable",
                    condition,
                )
                self.assertEqual(
                    1,
                    action.count(
                        "Policy States query"
                    ),
                )
                self.assertIn(
                    "scan identity's Policy States read access",
                    action,
                )
                self.assertIn(finding["subscription_name"], action)
                self.assertNotIn(finding["subscription_id"], action)
                self.assertIn(
                    "Exact Azure Policy States diagnostic",
                    guidance["concrete_result"],
                )

    def test_unavailable_rai_policy_guidance_is_scope_and_cause_specific(
        self,
    ) -> None:
        base = load_fixture(FIXTURE)
        resource = next(
            item
            for item in base["resources"]
            if item.get("name") == "aoai-public"
        )
        resource_id = resource["id"]
        other_resource_id = next(
            item["id"]
            for item in base["resources"]
            if item.get("name") == "foundry-private"
        )

        def evaluate_with(gaps: list[dict]) -> dict:
            snapshot = copy.deepcopy(base)
            snapshot["ai_details"]["rai_policies"][
                resource_id
            ] = None
            snapshot["coverage_gaps"] = [
                gap
                for gap in snapshot["coverage_gaps"]
                if gap.get("component")
                != "AI RAI Policies"
            ] + gaps
            return next(
                item
                for item in evaluate_snapshot(
                    snapshot
                ).to_dict()["findings"]
                if item["finding_id"].startswith(
                    "rai-unavailable-"
                )
                and item["resource_id"] == resource_id
            )

        denied = evaluate_with(
            [
                {
                    "component": "AI RAI Policies",
                    "scope": resource_id,
                    "reason": (
                        "Synthetic RAI policy authorization failure"
                    ),
                    "error_code": "AuthorizationFailed",
                    "http_status": 403,
                    "status": "UNKNOWN",
                }
            ]
        )
        self.assertEqual("UNKNOWN", denied["status"])
        self.assertEqual(
            (
                "The RAI policy collector did not return a readable "
                "result."
            ),
            denied["evidence"][0]["summary"],
        )
        denied_condition = denied["guidance"][
            "customer_missing_summary"
        ]
        denied_action = denied["guidance"][
            "customer_short_action"
        ]
        self.assertIn("account aoai-public", denied_condition)
        self.assertIn(
            "Content-filter and RAI policy configuration",
            denied_condition,
        )
        self.assertIn(
            "Synthetic RAI policy authorization failure",
            denied_condition,
        )
        self.assertNotIn(
            "Content filters are disabled.",
            denied_condition,
        )
        self.assertIn(
            "does not show that content filters are disabled",
            denied_condition,
        )
        self.assertIn(
            (
                "Microsoft.CognitiveServices/accounts/"
                "raiPolicies/read"
            ),
            denied_action,
        )
        self.assertIn("scan identity", denied_action)
        self.assertIn("account aoai-public", denied_action)
        self.assertNotIn(
            "UNKNOWN",
            " ".join(
                [
                    denied_condition,
                    denied_action,
                    denied["recommendation"],
                ]
            ),
        )

        partial = evaluate_with(
            [
                {
                    "component": "AI RAI Policies",
                    "scope": resource_id,
                    "reason": "Synthetic later page failed",
                    "error_code": "PARTIAL_PAGE",
                    "status": "UNKNOWN",
                }
            ]
        )
        self.assertIn(
            "Synthetic later page failed",
            partial["guidance"]["customer_missing_summary"],
        )
        partial_action = partial["guidance"][
            "customer_short_action"
        ]
        self.assertNotIn("raiPolicies/read", partial_action)
        self.assertNotIn("permission", partial_action.lower())
        self.assertNotIn("access", partial_action.lower())
        self.assertNotIn("UNKNOWN", partial_action)

        absent = evaluate_with([])
        absent_action = absent["guidance"][
            "customer_short_action"
        ]
        self.assertNotIn("raiPolicies/read", absent_action)
        self.assertNotIn("permission", absent_action.lower())
        self.assertNotIn("access", absent_action.lower())
        self.assertNotIn("UNKNOWN", absent_action)

        unrelated = evaluate_with(
            [
                {
                    "component": "AI RAI Policies",
                    "scope": other_resource_id,
                    "reason": "Unrelated RAI denial",
                    "error_code": "AuthorizationFailed",
                    "http_status": 403,
                    "status": "UNKNOWN",
                }
            ]
        )
        self.assertNotIn(
            "Unrelated RAI denial",
            unrelated["guidance"]["customer_missing_summary"],
        )
        self.assertNotIn(
            "raiPolicies/read",
            unrelated["guidance"]["customer_short_action"],
        )
        self.assertNotIn(
            "UNKNOWN",
            unrelated["guidance"]["customer_short_action"],
        )

        ambiguous = evaluate_with(
            [
                {
                    "component": "AI RAI Policies",
                    "scope": resource_id,
                    "reason": "First exact RAI failure",
                    "error_code": "AuthorizationFailed",
                    "http_status": 403,
                    "status": "UNKNOWN",
                },
                {
                    "component": "AI RAI Policies",
                    "scope": resource_id,
                    "reason": "Second exact RAI failure",
                    "error_code": "AuthorizationFailed",
                    "http_status": 403,
                    "status": "UNKNOWN",
                },
            ]
        )
        ambiguous_condition = ambiguous["guidance"][
            "customer_missing_summary"
        ]
        self.assertNotIn(
            "First exact RAI failure",
            ambiguous_condition,
        )
        self.assertNotIn(
            "Second exact RAI failure",
            ambiguous_condition,
        )
        self.assertNotIn(
            "raiPolicies/read",
            ambiguous["guidance"]["customer_short_action"],
        )
        self.assertNotIn(
            "UNKNOWN",
            " ".join(
                [
                    ambiguous_condition,
                    ambiguous["guidance"][
                        "customer_short_action"
                    ],
                    ambiguous["recommendation"],
                ]
            ),
        )

    def test_quiet_route_counts_name_every_remaining_type_with_its_own_step(self) -> None:
        period = "the last 30 days"
        seen = [
            {"category": "Audit", "state": "SEEN", "event_count": 4, "role": "required"},
            {"category": "RequestResponse", "state": "SEEN", "event_count": 9, "role": "recommended"},
        ]
        quiet = [
            {"category": "ManagedNetworkEvent", "state": "NONE_SEEN", "role": "operational"},
            {"category": "Trace", "state": "NONE_SEEN", "role": "optional"},
        ]
        report = _quiet_route_report("diag", "workspace logs", period, seen + quiet, "POSITIVE_PARTIAL")
        self.assertIn(
            "Of the 4 enabled log types, 2 had matching records during the last 30 days, "
            "including the required type: audit logs (Audit; required)", report,
        )
        self.assertIn(
            "The other 2 had no matching records: managed network events "
            "(ManagedNetworkEvent; operational) and diagnostic traces (Trace; optional).", report,
        )
        self.assertNotIn("Required logs reached", report)
        # One remaining type reads as singular; a remainder that also has unchecked types stays explicit.
        self.assertIn(
            "The remaining enabled log type had no matching records: diagnostic traces",
            _quiet_route_report("diag", "workspace logs", period, seen + quiet[1:], ""),
        )
        mixed = seen + quiet[:1] + [{"category": "Trace", "state": "NOT_CHECKED", "reason": "not queried"}]
        mixed_report = _quiet_route_report("diag", "workspace logs", period, mixed, "")
        self.assertIn("Of the 4 enabled log types, 2 had matching records", mixed_report)
        self.assertIn("No matching records were found for managed network events", mixed_report)
        self.assertNotIn("The other", mixed_report)
        # A required type without records is never folded into "including the required type".
        unconfirmed = _route_found_text(
            [seen[1], {"category": "Audit", "state": "NONE_SEEN", "role": "required"}], period,
        )
        self.assertIn("Required logs were not confirmed for audit logs (Audit).", unconfirmed)
        self.assertNotIn("including the required", unconfirmed)
        self.assertIn(
            "All 2 enabled log types had matching records during the last 30 days, including the required type",
            _route_found_text(seen, period),
        )
        self.assertIn(
            "including all 2 required types",
            _route_found_text([{**seen[0]}, {**seen[1], "role": "required"}], period),
        )

        summary, steps, lines = _quiet_route_steps(quiet, period, "workspace logs")
        self.assertEqual(
            "Managed network events (ManagedNetworkEvent) and diagnostic traces (Trace) are enabled "
            "but had no records during the last 30 days. This is not a configuration gap: the feature "
            "might not have been used. No setting change is needed; check each of them for this source "
            "in workspace logs only if you expected that activity.",
            summary,
        )
        self.assertEqual(summary, steps[0])
        self.assertEqual(
            ["Managed network events (ManagedNetworkEvent)", "Diagnostic traces (Trace)"],
            [step.split(":", 1)[0] for step in steps[1:]],
        )
        self.assertEqual(["ManagedNetworkEvent", "Trace"], [line["id"] for line in lines])
        self.assertEqual(["Managed network events", "Diagnostic traces"], [line["label"] for line in lines])
        for text in [summary, *steps, *(line["text"] for line in lines)]:
            self.assertNotIn("missing", text.lower())
            self.assertNotIn("enable ", text.lower())
        single_summary, single_steps, single_lines = _quiet_route_steps(quiet[1:], period)
        self.assertEqual([single_summary], single_steps)
        self.assertIn("is enabled but had no records", single_summary)
        self.assertIn("check that log type for this source only", single_summary)
        self.assertEqual(1, len(single_lines))

    def test_route_type_actions_keep_each_unconfirmed_types_own_step(self) -> None:
        period = "the last 30 days"
        mixed = [
            {"category": "Audit", "state": "SEEN", "event_count": 4, "role": "required"},
            {"category": "Trace", "state": "NOT_CHECKED", "reason": "eligible table AzureDiagnostics was not queried",
             "step": "Run the exact eligible table check for Diagnostic traces (Trace) once."},
            {"category": "ManagedNetworkEvent", "state": "NONE_SEEN", "role": "operational"},
            {"category": "AzureOpenAIRequestUsage", "state": "ZERO", "event_count": 0},
            {"category": "RequestResponse", "state": "SHARED_TABLE", "shared_result": "ROWS", "tables": ["AzureDiagnostics"]},
        ]
        lines = _route_type_actions(mixed, period, "workspace logs")
        by_id = {line["id"]: line["text"] for line in lines}
        # Quiet first, then each other state; the received type needs no action line.
        self.assertEqual(["ManagedNetworkEvent", "AzureOpenAIRequestUsage", "RequestResponse", "Trace"], [line["id"] for line in lines])
        self.assertIn("might not have been used", by_id["ManagedNetworkEvent"])
        self.assertTrue(by_id["Trace"].startswith("Not checked: eligible table AzureDiagnostics was not queried."))
        self.assertIn("Run the exact eligible table check", by_id["Trace"])
        self.assertIn("0 records measured", by_id["AzureOpenAIRequestUsage"])
        self.assertIn("shared table", by_id["RequestResponse"])
        for name in ("Trace", "AzureOpenAIRequestUsage", "RequestResponse"):
            self.assertNotIn("might not have been used", by_id[name])
        # Unattributable results get no per-type action rather than a guess.
        self.assertEqual([], _route_type_actions([{**mixed[3], "attribution": "AMBIGUOUS"}], period))

    def test_network_findings_name_each_resources_own_service_endpoint(self) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0]["subscriptionId"]
        base = f"/subscriptions/{subscription_id}/resourceGroups/rg/providers/"

        def account(name, properties, **extra):
            return {"id": base + f"Microsoft.CognitiveServices/accounts/{name}", "name": name,
                    "type": "Microsoft.CognitiveServices/accounts", "kind": "AIServices",
                    "subscriptionId": subscription_id, "resourceGroup": "rg",
                    "properties": {"publicNetworkAccess": "Enabled", "networkAcls": {"defaultAction": "Allow"},
                                   "disableLocalAuth": True, **properties}, **extra}

        snapshot["resources"] = [
            account("alpha", {"endpoints": {
                "OpenAI": "https://alpha.openai.azure.com/",
                "Foundry": "https://alpha.services.ai.azure.com/api?sig=never",
                "Shared": "https://shared.cognitiveservices.azure.com/",
                "Regional": "https://westus.api.cognitive.microsoft.com/",
            }}),
            account("beta", {"endpoint": "https://shared.cognitiveservices.azure.com/"}),
            account("regional", {"endpoint": "https://westus.api.cognitive.microsoft.com/"}),
            account("untrusted", {"endpoint": "http://untrusted.openai.azure.com/",
                                  "endpointUrl": "https://user:pass@untrusted.openai.azure.com/"}),
            account("unread", {}, serviceEndpointEvidence={"state": "UNAVAILABLE", "source": "Exact-scope ARM resource read"}),
            account("older", {}),
            {"id": base + "Microsoft.Search/searchServices/find", "name": "find", "type": "Microsoft.Search/searchServices",
             "subscriptionId": subscription_id, "resourceGroup": "rg",
             "properties": {"publicNetworkAccess": "Enabled", "networkRuleSet": {"ipRules": []}, "disableLocalAuth": True,
                            "endpoint": "https://find.search.windows.net/indexes?api-key=never"}},
            {"id": base + "Microsoft.Network/privateEndpoints/pe-both", "name": "pe-both",
             "type": "Microsoft.Network/privateEndpoints", "subscriptionId": subscription_id, "resourceGroup": "rg",
             "properties": {
                 "privateLinkServiceConnections": [{"properties": {"privateLinkServiceId": base + "Microsoft.CognitiveServices/accounts/alpha"}}],
                 "manualPrivateLinkServiceConnections": [{"properties": {"privateLinkServiceId": base + "Microsoft.Search/searchServices/find"}}],
             }},
        ]
        report = evaluate_snapshot(snapshot).to_dict()
        network = {item["resource_id"].rsplit("/", 1)[-1]: item for item in report["findings"]
                   if item["control"] == "AI network exposure"}

        def data(name):
            return network[name]["evidence"][0]["data"]

        self.assertEqual(["alpha.openai.azure.com", "alpha.services.ai.azure.com"], data("alpha")["service_endpoint_hosts"])
        self.assertIn("Another scanned resource reported the same hostname", data("alpha")["service_endpoint_reason"])
        self.assertEqual("SHARED", data("beta")["service_endpoint_state"])
        self.assertEqual("NOT_RESOURCE_SPECIFIC", data("regional")["service_endpoint_state"])
        self.assertEqual("UNTRUSTED", data("untrusted")["service_endpoint_state"])
        self.assertEqual("NOT_READ", data("unread")["service_endpoint_state"])
        self.assertEqual("NOT_RETAINED", data("older")["service_endpoint_state"])
        self.assertEqual(["find.search.windows.net"], data("find")["service_endpoint_hosts"])
        # Both automatic and manual private-link connections are kept, each on its own target only.
        self.assertEqual([base + "Microsoft.Network/privateEndpoints/pe-both"], data("alpha")["private_endpoint_ids"])
        self.assertEqual([base + "Microsoft.Network/privateEndpoints/pe-both"], data("find")["private_endpoint_ids"])
        self.assertEqual([], data("beta")["private_endpoint_ids"])
        serialized = str(report)
        for secret in ("never", "user:pass", "westus.api.cognitive"):
            self.assertNotIn(secret, str([data(name).get("service_endpoint_hosts") for name in network]))
        self.assertNotIn("sig=never", serialized)

        alpha = network["alpha"]
        self.assertIn("alpha.openai.azure.com and alpha.services.ai.azure.com", alpha["guidance"]["concrete_result"])
        self.assertIn(
            "Public endpoint alpha.openai.azure.com and alpha.services.ai.azure.com is not restricted",
            alpha["decision"]["missing"][0]["text"],
        )
        endpoint_lines = [line for line in alpha["decision"]["existing"] if line.get("label") == "Service endpoint"]
        self.assertEqual(["alpha.openai.azure.com", "alpha.services.ai.azure.com"], [line["text"] for line in endpoint_lines])
        private = [line for line in alpha["decision"]["existing"] if line.get("label") == "Private endpoint resource"]
        self.assertEqual(["pe-both"], [line["text"] for line in private])
        beta_text = str(network["beta"]["decision"]) + network["beta"]["guidance"]["concrete_result"]
        self.assertNotIn("alpha.", beta_text)
        self.assertNotIn("shared.cognitiveservices", beta_text)
        self.assertIn("Public Search endpoint find.search.windows.net is enabled", network["find"]["guidance"]["concrete_result"])
        self.assertIn("not evidence that it is reachable", alpha["guidance"]["what_was_not_checked"])
        pe_row = next(row for row in report["inventory"] if row["name"] == "pe-both")
        self.assertEqual(
            sorted([base + "Microsoft.CognitiveServices/accounts/alpha", base + "Microsoft.Search/searchServices/find"]),
            sorted(item["resource_id"] for item in pe_row["linked_resources"] if item["relationship"] == "privateLinkServiceId"),
        )

        # A report saved before these fields existed says so instead of inventing a hostname.
        older = copy.deepcopy(network["alpha"])
        for key in [key for key in older["evidence"][0]["data"] if key.startswith("service_endpoint") or key == "private_endpoint_ids"]:
            older["evidence"][0]["data"].pop(key)
        older.pop("decision", None)
        enrich_customer_action_findings([older])
        lines = [line["text"] for line in older["decision"]["existing"] if line.get("label") == "Service endpoint"]
        self.assertEqual(1, len(lines))
        self.assertIn("Not recorded in this saved report", lines[0])
        self.assertIn("The public endpoint is not restricted", older["decision"]["missing"][0]["text"])
    def test_identity_quiet_steps_name_only_completed_no_match_types(self) -> None:
        data = {"category_ingestion": {
            "SignInLogs": {"status": "VERIFIED", "destinations": [
                {"status": "VERIFIED", "destination_type": "Log Analytics workspace",
                 "workspace_id": "/subscriptions/s/resourceGroups/r/providers/Microsoft.OperationalInsights/workspaces/law"}]},
            "RiskyUsers": {"status": "NO_RECENT_EXACT_ROWS", "destinations": [
                {"status": "NO_RECENT_EXACT_ROWS", "destination_type": "Log Analytics workspace",
                 "workspace_id": "/subscriptions/s/resourceGroups/r/providers/Microsoft.OperationalInsights/workspaces/law"}]},
        }}
        summary, steps, lines = _identity_quiet_steps(data, "the last 30 days")
        self.assertEqual(["RiskyUsers"], [line["id"] for line in lines])
        self.assertIn("for the active tenant in Log Analytics workspace law", lines[0]["text"])
        self.assertIn("RiskyUsers", summary)
        self.assertNotIn("SignInLogs", summary)
        self.assertEqual([summary], steps)
        self.assertIsNone(_identity_quiet_steps({"category_ingestion": {
            "SignInLogs": data["category_ingestion"]["SignInLogs"]}}, "the last 30 days"))

    def test_route_category_breakdown_keeps_each_category_result(self) -> None:
        def plan(tables: list[str]) -> dict:
            return {
                "candidates": tables,
                "queried_tables": tables,
                "skipped_tables": [],
                "missing_tables": [],
                "unattributable_tables": [],
                "unavailable_reason": None,
                "state": "QUERY_PLANNED",
            }

        data = {
            "effective_attribution_categories": [
                "Audit",
                "AzureOpenAIRequestUsage",
                "ManagedNetworkEvent",
                "RequestResponse",
                "Trace",
            ],
            "category_query_plans": {
                "Audit": plan(["AzureDiagnostics"]),
                "AzureOpenAIRequestUsage": plan(["AzureDiagnostics"]),
                "RequestResponse": plan(["AzureDiagnostics"]),
            },
            "unqueried_category_plans": [
                {
                    "category": "ManagedNetworkEvent",
                    "state": "TABLE_PLAN_UNSUPPORTED",
                    "candidates": ["AmlManagedNetworkEvent"],
                    "skipped_tables": [
                        {"name": "AmlManagedNetworkEvent", "plan": "Basic"}
                    ],
                }
            ],
            "category_table_candidates": {"Trace": ["AppTraces"]},
            "queried_route_tables": ["azurediagnostics"],
            "query_state": "COMPLETED",
            "query_completed": True,
            "query_partial": False,
            "route_outcome": {
                "decision": "POSITIVE_PARTIAL",
                "category_counts": [
                    {"category": "Audit", "source_table": "AzureDiagnostics", "event_count": 4},
                    {"category": "RequestResponse", "source_table": "AzureDiagnostics", "event_count": 4104},
                    {
                        "category": "ApiManagementGatewayLlmLog",
                        "source_table": "ApiManagementGatewayLlmLog",
                        "event_count": 7,
                    },
                ],
            },
        }
        roles = {
            "audit": "required",
            "requestresponse": "recommended",
            "azureopenairequestusage": "operational",
            "managednetworkevent": "operational",
            "trace": "optional",
        }
        breakdown = _route_category_breakdown(data, roles)
        self.assertEqual(
            [
                ("Audit", "SEEN", 4, "required"),
                ("AzureOpenAIRequestUsage", "NONE_SEEN", None, "operational"),
                ("ManagedNetworkEvent", "NOT_CHECKED", None, "operational"),
                ("RequestResponse", "SEEN", 4104, "recommended"),
                ("Trace", "NOT_RECORDED", None, "optional"),
                (None, "TABLE_ROWS", 7, None),
            ],
            [
                (entry["category"], entry["state"], entry.get("event_count"), entry.get("role"))
                for entry in breakdown
            ],
        )
        found = _route_found_text(breakdown, "the last 30 days")
        self.assertEqual(
            "Of the 5 enabled log types, 2 had matching records during the last 30 days, "
            "including the required type: "
            "audit logs (Audit; required) and request/response metadata "
            "(RequestResponse; recommended). ApiManagementGatewayLlmLog also "
            "received rows without a category field during the last 30 days; "
            "they were not attributed to a log type.",
            found,
        )
        self.assertEqual(
            "Audit: 4; RequestResponse: 4,104; ApiManagementGatewayLlmLog rows "
            "without a category field: 7",
            _route_counts_text(breakdown, []),
        )
        facts, steps = _route_unconfirmed_text(breakdown)
        self.assertEqual(
            [
                "No matching records were found for Azure OpenAI request usage "
                "(AzureOpenAIRequestUsage; operational). The feature may not have been used, "
                "or no relevant activity occurred in this period. This is not evidence of failed delivery.",
                "No per-category check was recorded for diagnostic traces "
                "(Trace; optional).",
                "AIxSec did not check managed network events "
                "(ManagedNetworkEvent; operational): mapped table "
                "AmlManagedNetworkEvent (Basic plan) was not queried because "
                "of its plan.",
            ],
            facts,
        )
        self.assertEqual(3, len(steps))
        self.assertIn("No setting change", steps[0])
        self.assertIn("only if you expected that activity", steps[0])
        self.assertIn("Azure OpenAI request usage (AzureOpenAIRequestUsage)", steps[0])
        self.assertIn(
            "Audit logs (Audit) is enabled but had no records",
            _route_unconfirmed_text(
                [{"category": "Audit", "state": "NONE_SEEN", "role": "required"}]
            )[1][0],
        )
        self.assertEqual(
            "Records for audit logs (Audit) reached the workspace during the "
            "last 30 days, but were not attributed to this setting.",
            _route_found_text(
                [{"category": "Audit", "state": "SEEN", "event_count": 4, "attribution": "AMBIGUOUS"}],
                "the last 30 days",
            ),
        )

        attributed = _route_category_breakdown(
            {
                "effective_attribution_categories": ["GatewayLlmLogs"],
                "category_query_plans": {
                    "GatewayLlmLogs": plan(["ApiManagementGatewayLlmLog"])
                },
                "query_state": "COMPLETED",
                "query_completed": True,
                "route_outcome": {
                    "decision": "POSITIVE_EXACT",
                    "category_counts": [
                        {
                            "category": "ApiManagementGatewayLlmLog",
                            "source_table": "ApiManagementGatewayLlmLog",
                            "event_count": 12,
                        }
                    ],
                },
            }
        )
        self.assertEqual(
            [("GatewayLlmLogs", "SEEN", 12)],
            [
                (entry["category"], entry["state"], entry.get("event_count"))
                for entry in attributed
            ],
        )
        self.assertEqual(
            [],
            _route_category_breakdown(
                {"route_outcome": {"decision": "DESTINATION_UNREADABLE"}}
            ),
        )

    def test_confirmed_missing_required_export_fails_and_leads_route_advice(self) -> None:
        subscription = "/subscriptions/11111111-1111-1111-1111-111111111111"
        account = (
            subscription
            + "/resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/accounts/foundry-private"
        )

        def key(mapping: dict, resource_id: str) -> str:
            return next(k for k in mapping if k.lower() == resource_id.lower())

        def route(snapshot: dict, source: str) -> dict:
            return next(
                item
                for item in snapshot["sentinel"]["routes"]
                if item["setting_id"].lower().startswith(source.lower() + "/providers/")
            )

        def findings(mutate) -> list[dict]:
            snapshot = load_fixture(FIXTURE)
            mutate(snapshot)
            return evaluate_snapshot(snapshot).to_dict()["findings"]

        def export_of(items: list[dict]) -> dict:
            return next(
                item
                for item in items
                if item["title"] == "Activity Log export: SYNTHETIC-AI-Production"
            )

        def policy_only(snapshot: dict) -> None:
            # Policy is exported and has records; Administrative is not enabled on any setting.
            settings = snapshot["monitor"]["diagnostic_settings"]
            for setting in settings[key(settings, subscription)]:
                setting["properties"]["logs"] = [{"category": "Policy", "enabled": True}]
            route(snapshot, subscription).update(
                enabled_categories=["Policy"], enabled_category_groups=[]
            )
            for rows in snapshot["sentinel"]["ingestion"].values():
                for row in rows:
                    if row.get("SourceTable") == "AzureActivity":
                        row["EventCategory"] = "Policy"
            for setting in settings[key(settings, account)]:
                for log in setting["properties"].get("logs", []):
                    if log.get("category") == "Audit":
                        log["enabled"] = False
            route(snapshot, account).update(
                enabled_categories=["AzureOpenAIRequestUsage", "RequestResponse"],
                # A planned route (per-category plans) beside the legacy subscription route.
                category_query_plans={
                    category: {
                        "candidates": ["AzureDiagnostics"],
                        "queried_tables": ["AzureDiagnostics"],
                        "skipped_tables": [],
                        "missing_tables": [],
                        "state": "QUERY_PLANNED",
                    }
                    for category in ["AzureOpenAIRequestUsage", "RequestResponse"]
                },
            )

        items = findings(policy_only)
        export = export_of(items)
        self.assertEqual("FAIL", export["status"])
        self.assertEqual(
            ["Administrative"],
            export["evidence"][0]["data"]["missing_security_categories"],
        )
        self.assertTrue(
            export["guidance"]["customer_short_action"].startswith(
                "Add Administrative Activity Log events (Administrative)"
            )
        )
        self.assertEqual(
            [{"category": "Administrative", "label": "Administrative Activity Log events", "role": "required"}],
            export["guidance"]["customer_missing_categories"],
        )
        recording = next(
            item
            for item in items
            if "automatic-recording" in (item.get("tags") or [])
            and item.get("subscription_id") == subscription.rsplit("/", 1)[-1]
        )
        self.assertEqual("PASS", recording["status"])
        for source_route, gap in (
            (
                next(
                    item
                    for item in items
                    if item["control"] == "Sentinel ingestion"
                    and item["resource_id"] == subscription
                ),
                "Administrative Activity Log events (Administrative)",
            ),
            (
                next(
                    item
                    for item in items
                    if item["control"] == "Sentinel ingestion"
                    and item["title"].endswith("foundry-private")
                ),
                "audit logs (Audit)",
            ),
        ):
            guidance = source_route["guidance"]
            self.assertEqual("PASS", source_route["status"])
            # Every customer field of the route leads with the source's export gap and
            # points to the single Security logging finding instead of repeating its fix.
            for field_name in ("customer_missing_summary", "concrete_result"):
                self.assertTrue(
                    guidance[field_name].startswith(
                        f"No diagnostic setting on this source sends required {gap}; "
                        "this route's result covers only the log types it sends."
                    ),
                    field_name,
                )
            fix = f"Add required {gap} as the source's Security logging finding directs"
            for text in (
                guidance["customer_short_action"],
                guidance["first_action"],
                guidance["next_steps"][0],
                source_route["recommendation"],
            ):
                self.assertTrue(text.startswith(fix), text)
                self.assertNotIn("no logging change is indicated", text)
                self.assertNotIn("no table or logging change", text)
            self.assertIn(
                "keep the existing exports for the log types this route sends",
                guidance["customer_short_action"],
            )
            self.assertIn(
                "tracked once, in the source's Security logging finding",
                guidance["why_it_matters"],
            )
            # Nothing in the route can close or negate the export gap.
            closing = " ".join(
                [
                    guidance["first_action"],
                    *guidance["next_steps"],
                    guidance["closure_evidence"],
                    guidance["if_unmet"],
                    guidance["customer_short_action"],
                ]
            )
            for phrase in ("no table change", "no logging change", "table mode", "quiet-workload", "No immediate change"):
                self.assertNotIn(phrase, closing)
            self.assertIn(
                f"verify delivery of {gap} at the intended destination",
                guidance["first_action"],
            )
            self.assertTrue(
                guidance["closure_evidence"].startswith(
                    f"The source's diagnostic settings send required {gap}"
                )
            )
            self.assertEqual("Action required on this source", guidance["disposition"])
        legacy_route, planned_route = (
            next(
                item
                for item in items
                if item["control"] == "Sentinel ingestion" and item["resource_id"].endswith(suffix)
            )
            for suffix in (subscription.rsplit("/", 1)[-1], "foundry-private")
        )
        # The absent saved table mode stays a recorded limitation, not an action.
        self.assertIn(
            "did not record the route's table mode",
            legacy_route["guidance"]["what_was_not_checked"],
        )
        self.assertNotIn(
            "table mode",
            planned_route["guidance"].get("what_was_not_checked") or "",
        )
        account_logging = next(
            item
            for item in items
            if item["title"] == "Foundry account diagnostic logging: foundry-private"
        )
        self.assertEqual("FAIL", account_logging["status"])
        # The source-side route fields of each FAIL keep their exports without negating the fix.
        for source_logging, gap in ((export, "Administrative Activity Log events (Administrative)"), (account_logging, "audit logs (Audit)")):
            for field_name in ("customer_security_route_action", "customer_security_route_followup"):
                text = source_logging["guidance"][field_name]
                self.assertNotIn("no change to these exports", text.lower(), field_name)
                self.assertIn(f"verify delivery of {gap} at the intended destination", text, field_name)

        # Blocked route results fall back to the scoped full text: the gap and fix
        # appear exactly once and the route's own blocker advice stays after them.
        for blocker in ("unreadable", "incomplete"):
            def blocked(snapshot: dict, blocker: str = blocker) -> None:
                policy_only(snapshot)
                account_route = route(snapshot, account)
                if blocker == "unreadable":
                    account_route.update(
                        destination_status="UNREADABLE",
                        destination_reason="Synthetic destination unreadable.",
                    )
                else:
                    snapshot["coverage_gaps"].append(
                        {
                            "component": "Log Analytics Aggregate Ingestion",
                            "scope": account_route["workspace_id"],
                            "reason": "Synthetic partial query.",
                            "http_status": 500,
                        }
                    )

            blocked_route = next(
                item
                for item in findings(blocked)
                if item["control"] == "Sentinel ingestion"
                and item["title"].endswith("foundry-private")
            )
            self.assertIn(
                blocked_route["evidence"][0]["data"]["route_outcome"]["decision"],
                {"DESTINATION_UNREADABLE", "QUERY_INCOMPLETE"},
                blocker,
            )
            guidance = blocked_route["guidance"]
            for field_name in ("customer_missing_summary", "concrete_result"):
                self.assertEqual(
                    1,
                    guidance[field_name].count("No diagnostic setting on this source sends required"),
                    (blocker, field_name),
                )
            for field_name in ("customer_short_action", "first_action"):
                self.assertEqual(
                    1,
                    guidance[field_name].count("Add required audit logs (Audit)"),
                    (blocker, field_name),
                )
                self.assertIn("For the log types this route sends:", guidance[field_name])

        # Unresolved group membership, unreadable and partial settings never become confirmed missing.
        unresolved = next(
            item
            for item in self.report.to_dict()["findings"]
            if item["title"] == "Activity Log export: SYNTHETIC-AI-Research"
        )
        self.assertEqual("REVIEW", unresolved["status"])
        self.assertNotIn("customer_missing_categories", unresolved["guidance"])

        def unreadable(snapshot: dict) -> None:
            settings = snapshot["monitor"]["diagnostic_settings"]
            settings.pop(key(settings, subscription))

        def partial(snapshot: dict) -> None:
            policy_only(snapshot)
            snapshot["coverage_gaps"].append(
                {
                    "component": "Subscription Activity Log Diagnostic Settings",
                    "scope": subscription,
                    "reason": "Synthetic partial read.",
                }
            )

        for mutate in (unreadable, partial):
            export = export_of(findings(mutate))
            self.assertEqual("UNKNOWN", export["status"], mutate.__name__)
            self.assertEqual(
                [],
                export["evidence"][0]["data"]["missing_security_categories"],
                mutate.__name__,
            )

    def test_route_breakdown_matches_scanner_equivalence_and_keeps_zero_and_source_distinct(self) -> None:
        def plan(tables: list[str]) -> dict:
            return {"candidates": tables, "queried_tables": tables, "state": "QUERY_PLANNED"}

        completed = {"query_state": "COMPLETED", "query_completed": True, "query_partial": False}
        # Saved spellings differ only in case; the scanner treats them as one log type.
        mixed_case = _route_category_breakdown(
            dict(
                completed,
                enabled_categories=["aUdIt"],
                category_query_plans={"Audit": plan(["AzureDiagnostics"])},
                route_outcome={
                    "decision": "POSITIVE_EXACT",
                    "category_counts": [
                        {"category": "AUDIT", "source_table": "AzureDiagnostics", "event_count": 3}
                    ],
                },
            ),
            {"Audit": "required"},
        )
        self.assertEqual(
            [("aUdIt", "SEEN", 3, "required")],
            [(e["category"], e["state"], e.get("event_count"), e.get("role")) for e in mixed_case],
        )
        found = _route_found_text(mixed_case, "the last 30 days")
        self.assertIn("The enabled log type had matching records during the last 30 days, including the required type", found)
        self.assertNotIn("Required logs reached the workspace", found)
        self.assertNotIn("not confirmed", found)

        # A table-level 0 is not a 0 for each log type sharing that table.
        shared_zero = _route_category_breakdown(
            dict(
                completed,
                enabled_categories=["ModelsActionEvent", "ModelsReadEvent"],
                shared_table_unverified_categories=["ModelsActionEvent", "ModelsReadEvent"],
                shared_table_zero_rows=[{"SourceTable": "AmlModelsEvent", "EventCount": 0}],
                category_table_candidates={
                    "ModelsActionEvent": ["AmlModelsEvent"],
                    "ModelsReadEvent": ["AmlModelsEvent"],
                },
                route_outcome={"decision": "SHARED_TABLE_ZERO", "category_counts": [], "shared_table_counts": []},
            )
        )
        self.assertEqual(
            [("SHARED_TABLE", "ZERO")] * 2,
            [(e["state"], e.get("shared_result")) for e in shared_zero],
        )
        facts, _ = _route_unconfirmed_text(shared_zero)
        self.assertEqual(1, len(facts))
        self.assertTrue(facts[0].startswith("A table-level 0 was measured for AmlModelsEvent"))
        self.assertIn("no 0 is inferred for", facts[0])
        shared_rows = _route_category_breakdown(
            dict(
                completed,
                enabled_categories=["ModelsActionEvent"],
                shared_table_unverified_categories=["ModelsActionEvent"],
                category_table_candidates={"ModelsActionEvent": ["AmlModelsEvent"]},
                route_outcome={
                    "decision": "SHARED_TABLE_ONLY",
                    "category_counts": [],
                    "shared_table_counts": [{"source_table": "AmlModelsEvent", "event_count": 9}],
                },
            )
        )
        self.assertEqual("ROWS", shared_rows[0]["shared_result"])

        # An ambiguous zero is not attributed to this setting.
        ambiguous_zero = _route_category_breakdown(
            dict(
                completed,
                enabled_categories=["Audit"],
                zero_enabled_categories=["Audit"],
                route_attribution_ambiguous=True,
                category_query_plans={"Audit": plan(["AzureDiagnostics"])},
                route_outcome={"decision": "ZERO_AMBIGUOUS", "category_counts": []},
            ),
            {"audit": "required"},
        )
        self.assertEqual("AMBIGUOUS", ambiguous_zero[0].get("attribution"))
        self.assertEqual("", _route_found_text(ambiguous_zero, "the last 30 days"))
        self.assertIn(
            "overlapping settings prevent attributing this result to this setting",
            _route_unconfirmed_text(ambiguous_zero)[0][0],
        )

        # Two sources with the same short setting id at one workspace keep their own gaps and roles.
        def logging(source: str, missing: list[str]) -> dict:
            return {
                "control": "Security logging",
                "resource_id": source,
                "evidence": [
                    {
                        "kind": "OBSERVED",
                        "data": {
                            "enabled_log_destinations": [
                                {"setting_id": "security", "destination": "/workspaces/shared"}
                            ],
                            "required_security_categories": ["Audit"],
                            "missing_security_categories": missing,
                        }
                    }
                ],
            }

        findings = [logging("/sources/a", ["Audit"]), logging("/sources/b", [])]
        missing = _route_source_missing(findings)
        self.assertEqual(
            {_route_key("/sources/a", "security", "/workspaces/shared"): ["Audit"]},
            missing,
        )
        self.assertNotIn(_route_key("/sources/b", "security", "/workspaces/shared"), missing)
        self.assertEqual(2, len(_route_category_roles(findings)))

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
        self.assertIn(
            "Matching log records during the last 30 days: Audit: 120; "
            "AzureOpenAIRequestUsage: 92; RequestResponse: 92.",
            foundry_result,
        )
        self.assertNotIn(
            "120",
            foundry_route["guidance"]["customer_missing_summary"],
        )
        self.assertNotIn("no exact", foundry_result.lower())
        self.assertEqual(
            "POSITIVE_EXACT",
            foundry_route["evidence"][0]["data"][
                "route_outcome"
            ]["decision"],
        )
        self.assertIn(
            "no table change or change to these exports is indicated",
            foundry_route["recommendation"],
        )
        self.assertNotIn("older report", foundry_route["recommendation"])
        self.assertNotIn(
            "amlonlineendpoint",
            foundry_route["recommendation"].lower(),
        )

        project_route = next(
            item
            for item in payload["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["title"].endswith("assistant-project")
        )
        self.assertIn(
            "no table change or change to these exports is indicated",
            project_route["recommendation"],
        )
        self.assertIn(
            "Foundry project > Monitoring > Diagnostic settings",
            project_route["guidance"]["inspect_destination"],
        )
        self.assertNotIn(
            "amlonlineendpoint",
            project_route["recommendation"].lower(),
        )

        activity_route = next(
            item
            for item in payload["findings"]
            if item["control"] == "Sentinel ingestion"
            and item["resource_id"] == "/subscriptions/11111111-1111-1111-1111-111111111111"
        )
        self.assertIn("SYNTHETIC-AI-Production", activity_route["title"])
        self.assertIn(
            "Matching log records during the last 30 days: Administrative: 85.",
            activity_route["guidance"]["concrete_result"],
        )
        self.assertIn(
            "The remaining enabled log type had no matching records: Policy Activity Log events "
            "(Policy).",
            activity_route["guidance"]["concrete_result"],
        )
        self.assertIn(
            "Of the 2 enabled log types, 1 had matching records during the last 30 days, "
            "including the required type: Administrative Activity Log events (Administrative",
            activity_route["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertNotIn(
            "Required logs reached the workspace",
            activity_route["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertNotIn(
            "85",
            activity_route["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "The remaining enabled log type had no matching records: Policy Activity Log events "
            "(Policy).",
            activity_route["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "Policy Activity Log events (Policy) is enabled but had no records",
            activity_route["guidance"][
                "customer_short_action"
            ],
        )
        self.assertEqual(
            [
                ("Administrative", "SEEN", 85),
                ("Policy", "NONE_SEEN", None),
            ],
            [
                (item["category"], item["state"], item.get("event_count"))
                for item in activity_route["guidance"][
                    "customer_route_categories"
                ]
            ],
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
            "destination was not readable",
            unreadable_route["guidance"]["concrete_result"],
        )
        unreadable_compact = unreadable_route["guidance"][
            "customer_missing_summary"
        ]
        self.assertIn("setting central-siem", unreadable_compact.lower())
        self.assertIn("audit category group", unreadable_compact)
        self.assertIn("workspace inaccessible-central", unreadable_compact)
        self.assertNotIn(
            "Administrative coverage",
            unreadable_compact,
        )

        activity_review = next(
            item
            for item in payload["findings"]
            if item["finding_id"].startswith("activity-review-")
        )
        self.assertIn(
            "4 privileged, policy, or AI management operation(s)",
            activity_review["guidance"]["concrete_result"],
        )
        self.assertIn(
            "not an alert count or proof of an incident",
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
        raw_search_correlation = next(
            item
            for item in self.report.findings
            if item.control == "Correlated AI risk"
            and item.title.endswith(
                "search-with-private-endpoint"
            )
        )
        raw_signals = raw_search_correlation.evidence[0].data[
            "signals"
        ]
        self.assertIn(
            "public Search access is enabled with zero IP firewall rules",
            raw_signals,
        )
        self.assertNotIn(
            "public network access is enabled without a deny default",
            raw_signals,
        )
        self.assertIn(
            "underlying network, authentication, and access",
            search_correlation["recommendation"].lower(),
        )
        self.assertIn(
            "public Search access is enabled with zero IP firewall rules",
            search_correlation["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "without a deny default",
            search_correlation["guidance"]["concrete_result"],
        )
        self.assertIn(
            "do not create a second duplicate remediation task",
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
        self.assertRegex(
            logging_actions,
            r"keep (the existing )?setting",
        )
        self.assertIn(
            "All 3 enabled log types had matching records during the last 30 days",
            logging_pass["guidance"][
                "concrete_result"
            ],
        )
        self.assertIn("no change to these exports is indicated", logging_actions)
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
        self.assertIn(
            "Keep the existing route",
            route_pass["recommendation"],
        )
        self.assertNotIn(
            "add",
            route_pass["recommendation"].lower(),
        )

        expected_families = {
            "RBAC and PIM": "Identity and access",
            "AI network exposure": "Network and gateways",
            "Security logging": "Logging and telemetry",
            "Security monitoring": "Detection and response",
            "AI policy guardrails": "Governance and cost",
            "Cost Management": "Governance and cost",
            "Manual AI security assessment": (
                "Manual application review"
            ),
        }
        for control, family in expected_families.items():
            finding = next(
                item
                for item in payload["findings"]
                if item["control"] == control
            )
            self.assertEqual(
                family,
                finding["guidance"][
                    "customer_action_family"
                ],
            )

    def test_foundry_customer_results_distinguish_no_link_and_split_quiet(
        self,
    ) -> None:
        def result(data):
            finding = Finding(
                finding_id="foundry-customer-result",
                control="Foundry application observability",
                title="Foundry project observability",
                status=ControlStatus.REVIEW,
                severity=Severity.MEDIUM,
                scope="/subscriptions/example/projects/project",
                recommendation="Review.",
                evidence=[
                    Evidence(
                        kind=EvidenceKind.OBSERVED,
                        summary="Observed.",
                        source="Synthetic regression",
                        collected_at="2026-12-18T00:00:00Z",
                        data=data,
                    )
                ],
            )
            return _finding_specific_result(
                finding,
                {},
                "Fallback.",
            )

        no_link = result(
            {
                "direct_project_connections": [],
                "selected_link_in_scope": False,
                "workspace_id": None,
                "aggregate_query_state": (
                    "TABLE_METADATA_UNREADABLE_OR_PARTIAL"
                ),
                "project_trace_use_proven": False,
            }
        )
        self.assertIn(
            "No direct in-scope Foundry project observability connection",
            no_link,
        )
        self.assertNotIn("None", no_link)
        self.assertNotIn(" at ", no_link)

        split_quiet = result(
            {
                "direct_project_connections": [
                    {"connection": "retained"}
                ],
                "selected_link_in_scope": True,
                "workspace_id": "/subscriptions/example/workspaces/other",
                "aggregate_query_state": "NO_RECENT_EXACT_ROWS",
                "project_trace_use_proven": False,
                "split_workspace": True,
            }
        )
        self.assertIn(
            "separate observability workspace",
            split_quiet,
        )
        self.assertIn(
            "no recent exact project trace row matched",
            split_quiet,
        )
        self.assertNotIn("Connect", split_quiet)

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
            "returned no aggregate rows",
            quiet_finding["guidance"]["concrete_result"],
        )
        self.assertIn(
            "returned no aggregate rows",
            quiet_finding["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "not a measured zero",
            quiet_finding["guidance"][
                "customer_missing_summary"
            ],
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
        ambiguous_compact = ambiguous_finding["guidance"][
            "customer_missing_summary"
        ]
        self.assertIn(
            "were found during the last 30 days",
            ambiguous_compact,
        )
        self.assertNotIn("had matching records during", ambiguous_compact)
        self.assertIn(
            "Overlapping settings or category groups prevent identifying which setting",
            ambiguous_compact,
        )
        self.assertNotIn(
            "Setting security sends",
            ambiguous_compact,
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
        alternative_requirements = _route_table_requirements(
            "/subscriptions/11111111-1111-1111-1111-111111111111/"
            "resourceGroups/rg/providers/Microsoft.ApiManagement/"
            "service/gateway",
            {
                "category_table_candidates": {
                    "GatewayLogs": [
                        "ApiManagementGatewayLogs",
                        "AzureDiagnostics",
                    ]
                }
            },
        )
        self.assertEqual(
            [
                {
                    "apimanagementgatewaylogs",
                    "azurediagnostics",
                }
            ],
            alternative_requirements,
        )
        self.assertTrue(
            alternative_requirements[0].intersection(
                {"azurediagnostics"}
            )
        )
        self.assertEqual(
            [set()],
            _route_table_requirements(
                "/subscriptions/sub/resourceGroups/rg/providers/"
                "Microsoft.ApiManagement/service/gateway",
                {
                    "category_table_candidates": {
                        "UndocumentedCategory": [],
                    }
                },
            ),
        )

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

    def test_sentinel_route_uses_its_category_plan_not_workspace_union(
        self,
    ) -> None:
        workspace_id = (
            "/subscriptions/sub/resourceGroups/rg/providers/"
            "Microsoft.OperationalInsights/workspaces/logs"
        )
        source_id = (
            "/subscriptions/sub/resourceGroups/rg/providers/"
            "Microsoft.ApiManagement/service/gateway"
        )
        route = {
            "source_id": source_id,
            "source_type": "microsoft.apimanagement/service",
            "workspace_id": workspace_id,
            "setting_id": f"{source_id}/settings/all-logs",
            "setting_name": "all-logs",
            "destination_status": "INCLUDED",
            "enabled_categories": [],
            "enabled_category_groups": ["allLogs"],
            "resolved_group_categories": ["GatewayLogs"],
            "category_table_candidates": {
                "GatewayLogs": [
                    "ApiManagementGatewayLogs",
                    "AzureDiagnostics",
                ]
            },
            "category_query_plans": {
                "GatewayLogs": {
                    "candidates": [
                        "ApiManagementGatewayLogs",
                        "AzureDiagnostics",
                    ],
                    "queried_tables": ["AzureDiagnostics"],
                    "skipped_tables": [
                        {
                            "name": "ApiManagementGatewayLogs",
                            "plan": "Basic",
                        }
                    ],
                    "missing_tables": [],
                    "state": "QUERY_PLANNED",
                }
            },
            "queried_tables": ["AzureDiagnostics"],
            "table_query_state": "QUERY_PLANNED",
            "lookback_days": 30,
        }
        row = {
            "SourceTable": "AzureDiagnostics",
            "SourceResourceId": source_id,
            "EventCategory": "GatewayLogs",
            "EventCount": 3,
        }
        snapshot = {
            "metadata": {
                "generated_at": "2026-12-18T00:00:00Z",
                "lookback_days": 30,
            },
            "sources": [
                {
                    "component": (
                        "Log Analytics Aggregate Ingestion"
                    ),
                    "scope": workspace_id,
                    "method": "POST",
                    "complete": True,
                    "item_count": 1,
                }
            ],
            "coverage_gaps": [],
            "sentinel": {
                "ingestion_queried_tables": {
                    workspace_id: [
                        "ApiManagementGatewayLogs",
                        "AzureDiagnostics",
                    ]
                }
            },
        }

        finding = _evaluate_sentinel_routes(
            snapshot,
            workspace_id,
            [route],
            [row],
            skipped_tables=[
                {
                    "name": "ApiManagementGatewayLogs",
                    "plan": "Basic",
                }
            ],
        )[0]
        data = finding.evidence[0].data

        self.assertEqual(ControlStatus.PASS, finding.status)
        self.assertEqual(
            ["GatewayLogs"],
            data["matched_enabled_categories"],
        )
        self.assertEqual(
            ["azurediagnostics"],
            data["queried_route_tables"],
        )
        self.assertEqual([], data["route_tables_not_queried"])
        self.assertEqual([], data["unqueried_category_plans"])
        self.assertEqual(
            "POSITIVE_EXACT",
            data["route_outcome"]["decision"],
        )

        wrong_mode = copy.deepcopy(route)
        wrong_mode["category_table_candidates"] = {
            "GatewayLogs": ["ApiManagementGatewayLogs"]
        }
        wrong_mode["category_query_plans"] = {
            "GatewayLogs": {
                "candidates": ["ApiManagementGatewayLogs"],
                "queried_tables": ["ApiManagementGatewayLogs"],
                "skipped_tables": [],
                "missing_tables": [],
                "state": "QUERY_PLANNED",
            }
        }
        wrong_mode["queried_tables"] = [
            "ApiManagementGatewayLogs"
        ]
        wrong_mode_finding = _evaluate_sentinel_routes(
            snapshot,
            workspace_id,
            [wrong_mode],
            [row],
        )[0]
        wrong_mode_data = wrong_mode_finding.evidence[0].data
        self.assertEqual(
            [],
            wrong_mode_data["matching_rows"],
        )
        self.assertEqual(
            [row],
            wrong_mode_data["invalid_provenance_rows"],
        )
        self.assertEqual(
            "INVALID_TABLE_PROVENANCE",
            wrong_mode_data["route_outcome"]["decision"],
        )

        partial_route = copy.deepcopy(route)
        partial_route["enabled_categories"] = [
            "GatewayLogs",
            "GatewayLlmLogs",
        ]
        partial_route["enabled_category_groups"] = []
        partial_route["resolved_group_categories"] = []
        partial_route["category_table_candidates"] = {
            "GatewayLogs": ["AzureDiagnostics"],
            "GatewayLlmLogs": [],
        }
        partial_route["category_query_plans"] = {
            "GatewayLogs": {
                "candidates": ["AzureDiagnostics"],
                "queried_tables": ["AzureDiagnostics"],
                "skipped_tables": [],
                "missing_tables": [],
                "state": "QUERY_PLANNED",
            },
            "GatewayLlmLogs": {
                "candidates": [],
                "queried_tables": [],
                "skipped_tables": [],
                "missing_tables": [],
                "state": "UNMAPPED_CATEGORY",
            },
        }
        partial_route["queried_tables"] = ["AzureDiagnostics"]
        partial_finding = _evaluate_sentinel_routes(
            snapshot,
            workspace_id,
            [partial_route],
            [row],
        )[0]
        partial_data = partial_finding.evidence[0].data
        self.assertEqual(
            [row],
            partial_data["matching_rows"],
        )
        self.assertEqual(
            ["GatewayLogs"],
            partial_data["matched_enabled_categories"],
        )
        self.assertEqual(
            ["GatewayLlmLogs"],
            partial_data["unverified_enabled_categories"],
        )
        self.assertEqual(
            "UNMAPPED_CATEGORY",
            partial_data["unqueried_category_plans"][0][
                "state"
            ],
        )
        self.assertEqual(
            "POSITIVE_WITH_UNQUERIED_CATEGORIES",
            partial_data["route_outcome"]["decision"],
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
            "zero events for Audit logs (Audit) in AzureDiagnostics",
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
        zero_partial_compact = zero_partial["guidance"][
            "customer_missing_summary"
        ]
        self.assertIn(
            "0 matching log records were measured for Audit logs (Audit)",
            zero_partial_compact,
        )
        self.assertIn(
            "Azure OpenAI request usage (AzureOpenAIRequestUsage) and request/response metadata (RequestResponse) were not measured",
            zero_partial_compact,
        )
        self.assertNotIn(
            "0 matching log records were measured for Azure OpenAI request usage",
            zero_partial_compact,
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
            "prevent unique zero attribution",
            zero_ambiguous["guidance"]["concrete_result"],
        )
        self.assertIn(
            "prevent attributing the measured zero to one setting",
            zero_ambiguous["guidance"][
                "customer_missing_summary"
            ],
        )

    def test_aml_shared_tables_remain_separate_from_category_evidence(
        self,
    ) -> None:
        source_id = (
            "/subscriptions/source-sub/resourceGroups/rg/providers/"
            "Microsoft.MachineLearningServices/workspaces/ml"
        )
        workspace_id = (
            "/subscriptions/destination-sub/resourceGroups/monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/logs"
        )

        def route(
            categories: list[str],
            candidates: dict[str, list[str]],
        ) -> dict:
            queried_tables = sorted(
                {
                    table
                    for values in candidates.values()
                    for table in values
                },
                key=str.casefold,
            )
            return {
                "source_id": source_id,
                "source_type": (
                    "microsoft.machinelearningservices/workspaces"
                ),
                "workspace_id": workspace_id,
                "setting_id": f"{source_id}/settings/logs",
                "setting_name": "logs",
                "destination_status": "INCLUDED",
                "enabled_categories": categories,
                "enabled_category_groups": [],
                "resolved_group_categories": [],
                "category_table_candidates": candidates,
                "category_query_plans": {
                    category: {
                        "candidates": tables,
                        "queried_tables": tables,
                        "skipped_tables": [],
                        "missing_tables": [],
                        "state": "QUERY_PLANNED",
                    }
                    for category, tables in candidates.items()
                },
                "queried_tables": queried_tables,
                "table_query_state": "QUERY_PLANNED",
                "lookback_days": 30,
            }

        def snapshot(queried_tables: list[str]) -> dict:
            return {
                "metadata": {
                    "generated_at": "2026-12-18T00:00:00Z",
                    "lookback_days": 30,
                },
                "sources": [
                    {
                        "component": (
                            "Log Analytics Aggregate Ingestion"
                        ),
                        "scope": workspace_id,
                        "method": "POST",
                        "complete": True,
                        "item_count": 1,
                    }
                ],
                "coverage_gaps": [],
                "sentinel": {
                    "ingestion_queried_tables": {
                        workspace_id: queried_tables,
                    }
                },
            }

        def customer_row(
            finding: Finding,
        ) -> dict:
            row = finding.to_dict()
            enrich_customer_action_findings(
                [row],
                context={
                    "lookback_days": 30,
                    "coverage_gaps": [],
                },
            )
            return row

        unique_route = route(
            ["AmlComputeJobEvent"],
            {
                "AmlComputeJobEvent": [
                    "AmlComputeJobEvent",
                ]
            },
        )
        unique_row = {
            "SourceTable": "AmlComputeJobEvent",
            "SourceResourceId": source_id,
            "EventCategory": "",
            "EventCount": 4,
        }
        unique_evidence = _route_ingestion_row_evidence(
            source_id,
            [unique_row],
            route=unique_route,
            queried_tables={"amlcomputejobevent"},
        )
        self.assertEqual(
            [unique_row],
            unique_evidence["positive_rows"],
        )
        self.assertEqual(
            [],
            unique_evidence["shared_table_positive_rows"],
        )
        unique_finding = _evaluate_sentinel_routes(
            snapshot(["AmlComputeJobEvent"]),
            workspace_id,
            [unique_route],
            [unique_row],
        )[0]
        self.assertEqual(ControlStatus.PASS, unique_finding.status)

        model_categories = [
            "ModelsActionEvent",
            "ModelsChangeEvent",
            "ModelsReadEvent",
        ]
        shared_route = route(
            model_categories,
            {
                category: ["AmlModelsEvent"]
                for category in model_categories
            },
        )
        shared_row = {
            "SourceTable": "AmlModelsEvent",
            "SourceResourceId": source_id,
            "EventCategory": "",
            "EventCount": 9,
        }
        shared_evidence = _route_ingestion_row_evidence(
            source_id,
            [shared_row],
            route=shared_route,
            queried_tables={"amlmodelsevent"},
        )
        self.assertEqual([], shared_evidence["positive_rows"])
        self.assertEqual(
            [shared_row],
            shared_evidence["shared_table_positive_rows"],
        )
        self.assertEqual(
            [],
            shared_evidence["invalid_provenance_rows"],
        )
        shared_finding = _evaluate_sentinel_routes(
            snapshot(["AmlModelsEvent"]),
            workspace_id,
            [shared_route],
            [shared_row],
        )[0]
        shared_data = shared_finding.evidence[0].data
        self.assertEqual(
            ControlStatus.REVIEW,
            shared_finding.status,
        )
        self.assertEqual([], shared_data["matching_rows"])
        self.assertEqual(
            model_categories,
            shared_data["shared_table_unverified_categories"],
        )
        self.assertEqual(
            "SHARED_TABLE_ONLY",
            shared_data["route_outcome"]["decision"],
        )
        self.assertEqual(
            [
                {
                    "source_table": "AmlModelsEvent",
                    "event_count": 9,
                }
            ],
            shared_data["route_outcome"][
                "shared_table_counts"
            ],
        )
        shared_customer = customer_row(
            shared_finding
        )
        shared_guidance = shared_customer[
            "guidance"
        ]
        self.assertIn(
            "Configured: setting logs sends logs to workspace logs.",
            shared_guidance["concrete_result"],
        )
        self.assertIn(
            "9 AmlModelsEvent records",
            shared_guidance["concrete_result"],
        )
        self.assertEqual(
            1,
            shared_guidance[
                "concrete_result"
            ].count("9 AmlModelsEvent records"),
        )
        for category in model_categories:
            self.assertIn(
                category,
                shared_guidance[
                    "concrete_result"
                ],
            )
        self.assertIn(
            "does not separate",
            shared_guidance["concrete_result"],
        )
        self.assertIn(
            "do not change healthy logging or select another table",
            shared_guidance[
                "first_action"
            ],
        )
        self.assertNotIn(
            "No source/category match",
            shared_guidance["concrete_result"],
        )
        self.assertEqual(
            "Observed logs · category detail unavailable",
            shared_guidance[
                "customer_missing_label"
            ],
        )
        linked_result, linked_action, linked_limit = (
            _security_route_outcome_decision(
                shared_customer,
                setting_name="logs",
                destination_label="logs",
                category_text=(
                    "ModelsActionEvent, ModelsChangeEvent, "
                    "and ModelsReadEvent"
                ),
            )
        )
        # The configuration finding repeats the route's count-free decision; the
        # route's technical reading keeps the table-level record count.
        self.assertEqual(
            shared_guidance[
                "customer_route_compact_result"
            ],
            linked_result,
        )
        self.assertNotIn("9 AmlModelsEvent records", linked_result)
        self.assertIn(
            "9 AmlModelsEvent records reached logs.",
            shared_guidance["concrete_result"],
        )
        self.assertEqual(
            shared_guidance["first_action"],
            linked_action,
        )
        self.assertEqual(
            shared_guidance[
                "what_was_not_checked"
            ],
            linked_limit,
        )
        shared_zero_row = {
            **shared_row,
            "EventCount": 0,
        }
        shared_zero = _evaluate_sentinel_routes(
            snapshot(["AmlModelsEvent"]),
            workspace_id,
            [shared_route],
            [shared_zero_row],
        )[0]
        self.assertEqual(ControlStatus.REVIEW, shared_zero.status)
        self.assertEqual(
            "SHARED_TABLE_ZERO",
            shared_zero.evidence[0].data["route_outcome"][
                "decision"
            ],
        )
        shared_zero_customer = customer_row(
            shared_zero
        )
        self.assertIn(
            "0 AmlModelsEvent records",
            shared_zero_customer["guidance"][
                "concrete_result"
            ],
        )
        self.assertEqual(
            "Shared-table zero",
            shared_zero_customer["guidance"][
                "customer_missing_label"
            ],
        )
        self.assertIn(
            "do not infer a zero for each mapped category",
            shared_zero_customer["guidance"][
                "first_action"
            ],
        )

        discriminated_row = {
            **shared_row,
            "EventCategory": "ModelsReadEvent",
        }
        discriminated = _evaluate_sentinel_routes(
            snapshot(["AmlModelsEvent"]),
            workspace_id,
            [shared_route],
            [discriminated_row],
        )[0]
        discriminated_data = discriminated.evidence[0].data
        self.assertEqual(
            ["ModelsReadEvent"],
            discriminated_data["matched_enabled_categories"],
        )
        self.assertEqual(
            [
                "ModelsActionEvent",
                "ModelsChangeEvent",
            ],
            discriminated_data["unverified_enabled_categories"],
        )
        self.assertEqual(
            "POSITIVE_PARTIAL",
            discriminated_data["route_outcome"]["decision"],
        )

        legacy_route = route(
            ["ModelsChangeEvent"],
            {"ModelsChangeEvent": ["AzureDiagnostics"]},
        )
        legacy_route["log_analytics_destination_mode"] = (
            "AZUREDIAGNOSTICS"
        )
        legacy_row = {
            **shared_row,
            "SourceTable": "AzureDiagnostics",
            "EventCategory": "ModelsChangeEvent",
        }
        legacy_finding = _evaluate_sentinel_routes(
            snapshot(["AzureDiagnostics"]),
            workspace_id,
            [legacy_route],
            [legacy_row],
        )[0]
        self.assertEqual(ControlStatus.PASS, legacy_finding.status)

        wrong_table_row = {
            **shared_row,
            "SourceTable": "AmlDataLabelEvent",
            "EventCategory": "ModelsReadEvent",
        }
        wrong_table = _route_ingestion_row_evidence(
            source_id,
            [wrong_table_row],
            route=shared_route,
            queried_tables={"amldatalabelevent"},
        )
        self.assertEqual([], wrong_table["positive_rows"])
        self.assertEqual(
            [wrong_table_row],
            wrong_table["invalid_provenance_rows"],
        )

        mixed_categories = [
            *model_categories,
            "AmlComputeClusterNodeEvent",
        ]
        mixed_route = route(
            mixed_categories,
            {
                **{
                    category: [
                        "AmlModelsEvent"
                    ]
                    for category in model_categories
                },
                "AmlComputeClusterNodeEvent": [
                    "AmlComputeClusterNodeEvent"
                ],
            },
        )
        mixed_route["category_query_plans"][
            "AmlComputeClusterNodeEvent"
        ]["state"] = (
            "SOURCE_ID_NOT_DOCUMENTED"
        )
        mixed_route["category_query_plans"][
            "AmlComputeClusterNodeEvent"
        ]["unavailable_reason"] = (
            "SOURCE_ID_NOT_DOCUMENTED"
        )
        shared_unqueryable = (
            _evaluate_sentinel_routes(
                snapshot(
                    ["AmlModelsEvent"]
                ),
                workspace_id,
                [mixed_route],
                [shared_row],
            )[0]
        )
        self.assertEqual(
            "SHARED_TABLE_WITH_UNQUERIED_CATEGORIES",
            shared_unqueryable.evidence[0].data[
                "route_outcome"
            ]["decision"],
        )
        shared_unqueryable_customer = (
            customer_row(
                shared_unqueryable
            )
        )
        shared_unqueryable_result = (
            shared_unqueryable_customer[
                "guidance"
            ]["concrete_result"]
        )
        self.assertIn(
            "9 AmlModelsEvent records",
            shared_unqueryable_result,
        )
        self.assertIn(
            (
                "AmlComputeClusterNodeEvent: AmlComputeClusterNodeEvent "
                "does not expose a source ML workspace identifier"
            ),
            shared_unqueryable_result,
        )
        self.assertIn(
            "do not retry this aggregate or change logging",
            shared_unqueryable_customer[
                "guidance"
            ]["first_action"],
        )

        exact_shared_route = route(
            [
                "AmlComputeJobEvent",
                *mixed_categories,
            ],
            {
                "AmlComputeJobEvent": [
                    "AmlComputeJobEvent"
                ],
                **{
                    category: [
                        "AmlModelsEvent"
                    ]
                    for category in model_categories
                },
                "AmlComputeClusterNodeEvent": [
                    "AmlComputeClusterNodeEvent"
                ],
            },
        )
        exact_shared_route[
            "category_query_plans"
        ]["AmlComputeClusterNodeEvent"]["state"] = (
            "SOURCE_ID_NOT_DOCUMENTED"
        )
        exact_shared = _evaluate_sentinel_routes(
            snapshot(
                [
                    "AmlComputeJobEvent",
                    "AmlModelsEvent",
                ]
            ),
            workspace_id,
            [exact_shared_route],
            [unique_row, shared_row],
        )[0]
        self.assertEqual(
            "POSITIVE_WITH_UNQUERIED_CATEGORIES",
            exact_shared.evidence[0].data[
                "route_outcome"
            ]["decision"],
        )
        exact_shared_customer = customer_row(
            exact_shared
        )
        exact_shared_result = (
            exact_shared_customer["guidance"][
                "concrete_result"
            ]
        )
        self.assertEqual(
            1,
            exact_shared_result.count(
                "4 AmlComputeJobEvent records"
            ),
        )
        self.assertEqual(
            1,
            exact_shared_result.count(
                "9 AmlModelsEvent records"
            ),
        )
        self.assertIn(
            "AmlComputeClusterNodeEvent",
            exact_shared_result,
        )

        no_table_route = route(
            ["AmlComputeClusterNodeEvent"],
            {
                "AmlComputeClusterNodeEvent": [
                    "AmlComputeClusterNodeEvent"
                ]
            },
        )
        no_table_route["category_query_plans"][
            "AmlComputeClusterNodeEvent"
        ]["queried_tables"] = []
        no_table_route["category_query_plans"][
            "AmlComputeClusterNodeEvent"
        ]["state"] = "SOURCE_ID_NOT_DOCUMENTED"
        no_table_route["queried_tables"] = []
        no_table_route["table_query_state"] = "NO_SUPPORTED_TABLE"
        no_table_finding = _evaluate_sentinel_routes(
            snapshot([]),
            workspace_id,
            [no_table_route],
            [],
        )[0]
        no_table_outcome = no_table_finding.evidence[0].data[
            "route_outcome"
        ]
        self.assertEqual(ControlStatus.UNKNOWN, no_table_finding.status)
        self.assertEqual(
            "ROUTE_TABLES_NOT_QUERIED",
            no_table_outcome["decision"],
        )
        self.assertIn(
            "table has no documented source ID",
            no_table_outcome["summary"],
        )
        self.assertIn(
            "does not document _ResourceId",
            no_table_outcome["evidence_limit"],
        )
        no_table_customer = customer_row(
            no_table_finding
        )
        no_table_guidance = (
            no_table_customer["guidance"]
        )
        self.assertEqual(
            "Source identification unavailable",
            no_table_guidance[
                "customer_missing_label"
            ],
        )
        self.assertIn(
            (
                "AmlComputeClusterNodeEvent: AmlComputeClusterNodeEvent "
                "does not expose a source ML workspace identifier"
            ),
            no_table_guidance[
                "concrete_result"
            ],
        )
        self.assertIn(
            "do not retry this aggregate or change logging",
            no_table_guidance[
                "first_action"
            ],
        )
        self.assertNotIn(
            "permission",
            no_table_guidance[
                "first_action"
            ].lower(),
        )

    def test_route_attribution_is_source_scoped_and_unions_group_members(
        self,
    ) -> None:
        source_id = (
            "/subscriptions/source-sub/resourceGroups/rg/providers/"
            "Microsoft.MachineLearningServices/workspaces/ml"
        )
        search_source_id = (
            "/subscriptions/source-sub/resourceGroups/rg/providers/"
            "Microsoft.Search/searchServices/search"
        )
        workspace_id = (
            "/subscriptions/destination-sub/resourceGroups/monitor/providers/"
            "Microsoft.OperationalInsights/workspaces/logs"
        )

        def snapshot(
            queried_tables: list[str],
            *,
            sources: list[dict] | None = None,
            gaps: list[dict] | None = None,
        ) -> dict:
            return {
                "metadata": {
                    "generated_at": "2026-12-18T00:00:00Z",
                    "lookback_days": 30,
                },
                "sources": (
                    [
                        {
                            "component": (
                                "Log Analytics Aggregate Ingestion"
                            ),
                            "scope": workspace_id,
                            "method": "POST",
                            "complete": True,
                            "item_count": 1,
                        }
                    ]
                    if sources is None
                    else sources
                ),
                "coverage_gaps": gaps or [],
                "sentinel": {
                    "ingestion_queried_tables": {
                        workspace_id: queried_tables,
                    }
                },
            }

        def route(
            *,
            source_type: str,
            categories: list[str],
            groups: list[str] | None = None,
            resolved: list[str] | None = None,
            candidates: dict[str, list[str]],
            destination_mode: str = "DEDICATED",
            route_source_id: str = source_id,
        ) -> dict:
            queried_tables = sorted(
                {
                    table
                    for values in candidates.values()
                    for table in values
                },
                key=str.casefold,
            )
            return {
                "source_id": route_source_id,
                "source_type": source_type,
                "workspace_id": workspace_id,
                "setting_id": f"{route_source_id}/settings/logs",
                "setting_name": "logs",
                "destination_status": "INCLUDED",
                "log_analytics_destination_mode": destination_mode,
                "enabled_categories": categories,
                "enabled_category_groups": groups or [],
                "resolved_group_categories": resolved or [],
                "category_table_candidates": candidates,
                "category_query_plans": {
                    category: {
                        "candidates": tables,
                        "queried_tables": tables,
                        "skipped_tables": [],
                        "missing_tables": [],
                        "state": (
                            "QUERY_PLANNED"
                            if tables
                            else "UNSUPPORTED_OR_UNDOCUMENTED_CATEGORY"
                        ),
                    }
                    for category, tables in candidates.items()
                },
                "queried_tables": queried_tables,
                "table_query_state": (
                    "QUERY_PLANNED"
                    if queried_tables
                    else "NO_SUPPORTED_TABLE"
                ),
                "lookback_days": 30,
            }

        collision_route = route(
            source_type="microsoft.search/searchservices",
            categories=["RunEvent"],
            candidates={"RunEvent": ["AmlRunEvent"]},
            route_source_id=search_source_id,
        )
        collision_row = {
            "SourceTable": "AmlRunEvent",
            "SourceResourceId": search_source_id,
            "EventCategory": "",
            "EventCount": 5,
        }
        collision = _evaluate_sentinel_routes(
            snapshot(["AmlRunEvent"]),
            workspace_id,
            [collision_route],
            [collision_row],
        )[0]
        collision_data = collision.evidence[0].data
        self.assertEqual(ControlStatus.UNKNOWN, collision.status)
        self.assertEqual([], collision_data["matching_rows"])
        self.assertEqual(
            {"RunEvent": []},
            collision_data["category_table_candidates"],
        )
        self.assertEqual(
            {"RunEvent": ["AmlRunEvent"]},
            collision_data[
                "invalid_reported_category_table_candidates"
            ],
        )
        self.assertEqual(
            "SOURCE_TYPE_CATEGORY_MISMATCH",
            collision_data["unqueried_category_plans"][0][
                "state"
            ],
        )

        aml_endpoint_collision = route(
            source_type=(
                "microsoft.machinelearningservices/workspaces"
            ),
            categories=["AmlOnlineEndpointTrafficLog"],
            candidates={
                "AmlOnlineEndpointTrafficLog": [
                    "AmlOnlineEndpointTrafficLog"
                ]
            },
        )
        endpoint_row = {
            **collision_row,
            "SourceTable": "AmlOnlineEndpointTrafficLog",
        }
        endpoint_collision = _evaluate_sentinel_routes(
            snapshot(["AmlOnlineEndpointTrafficLog"]),
            workspace_id,
            [aml_endpoint_collision],
            [endpoint_row],
        )[0]
        self.assertEqual(
            ControlStatus.UNKNOWN,
            endpoint_collision.status,
        )

        omitted_mode_route = route(
            source_type=(
                "microsoft.machinelearningservices/workspaces"
            ),
            categories=["ManagedNetworkEvent"],
            candidates={"ManagedNetworkEvent": ["AzureDiagnostics"]},
        )
        omitted_mode_route[
            "log_analytics_destination_type"
        ] = None
        omitted_mode_route[
            "log_analytics_destination_mode"
        ] = "DEFAULT_AZUREDIAGNOSTICS"
        omitted_mode_row = {
            **collision_row,
            "SourceResourceId": source_id,
            "SourceTable": "AzureDiagnostics",
            "EventCategory": "ManagedNetworkEvent",
        }
        omitted_mode = _evaluate_sentinel_routes(
            snapshot(["AzureDiagnostics"]),
            workspace_id,
            [omitted_mode_route],
            [omitted_mode_row],
        )[0]
        omitted_mode_data = omitted_mode.evidence[0].data
        self.assertEqual(ControlStatus.UNKNOWN, omitted_mode.status)
        self.assertEqual([], omitted_mode_data["matching_rows"])
        self.assertEqual(
            "DEFAULT_DEDICATED",
            omitted_mode_data[
                "effective_log_analytics_destination_mode"
            ],
        )
        self.assertEqual(
            {
                "ManagedNetworkEvent": [
                    "AzureDiagnostics"
                ]
            },
            omitted_mode_data[
                "invalid_reported_category_table_candidates"
            ],
        )
        self.assertEqual(
            "REPORTED_TABLE_MODE_MISMATCH",
            omitted_mode_data["unqueried_category_plans"][0][
                "state"
            ],
        )

        managed_route = route(
            source_type=(
                "microsoft.machinelearningservices/workspaces"
            ),
            categories=["ManagedNetworkEvent"],
            candidates={
                "ManagedNetworkEvent": [
                    "AMLManagedNetworkEvent"
                ]
            },
        )
        managed_row = {
            **collision_row,
            "SourceResourceId": source_id,
            "SourceTable": "AMLManagedNetworkEvent",
            "EventCategory": "ManagedNetworkEvent",
        }
        managed = _evaluate_sentinel_routes(
            snapshot(["AMLManagedNetworkEvent"]),
            workspace_id,
            [managed_route],
            [managed_row],
        )[0]
        self.assertEqual(ControlStatus.PASS, managed.status)

        stale_shared_legacy_route = route(
            source_type=(
                "microsoft.machinelearningservices/workspaces"
            ),
            categories=["ModelsReadEvent"],
            candidates={"ModelsReadEvent": ["AmlModelsEvent"]},
            destination_mode="AZUREDIAGNOSTICS",
        )
        stale_shared_legacy_route[
            "log_analytics_destination_type"
        ] = "AzureDiagnostics"
        stale_shared_row = {
            "SourceTable": "AmlModelsEvent",
            "SourceResourceId": source_id,
            "EventCategory": "",
            "EventCount": 7,
        }
        stale_shared = _route_ingestion_row_evidence(
            source_id,
            [stale_shared_row],
            route=stale_shared_legacy_route,
            queried_tables={"amlmodelsevent"},
        )
        self.assertEqual(
            [],
            stale_shared["shared_table_positive_rows"],
        )
        self.assertEqual(
            [stale_shared_row],
            stale_shared["invalid_provenance_rows"],
        )

        legacy_route = route(
            source_type="microsoft.search/searchservices",
            categories=["RunEvent"],
            candidates={"RunEvent": ["AzureDiagnostics"]},
            destination_mode="AZUREDIAGNOSTICS",
            route_source_id=search_source_id,
        )
        legacy_route["log_analytics_destination_type"] = (
            "AzureDiagnostics"
        )
        legacy_row = {
            **collision_row,
            "SourceTable": "AzureDiagnostics",
            "EventCategory": "RunEvent",
        }
        legacy = _evaluate_sentinel_routes(
            snapshot(["AzureDiagnostics"]),
            workspace_id,
            [legacy_route],
            [legacy_row],
        )[0]
        self.assertEqual(ControlStatus.PASS, legacy.status)

        mixed_route = route(
            source_type=(
                "microsoft.machinelearningservices/workspaces"
            ),
            categories=["AmlComputeJobEvent"],
            groups=["allLogs"],
            resolved=["ModelsReadEvent"],
            candidates={
                "AmlComputeJobEvent": ["AmlComputeJobEvent"],
                "ModelsReadEvent": ["AmlModelsEvent"],
            },
        )
        job_row = {
            **collision_row,
            "SourceResourceId": source_id,
            "SourceTable": "AmlComputeJobEvent",
        }
        model_row = {
            **collision_row,
            "SourceResourceId": source_id,
            "SourceTable": "AmlModelsEvent",
            "EventCount": 7,
        }
        mixed = _evaluate_sentinel_routes(
            snapshot(
                [
                    "AmlComputeJobEvent",
                    "AmlModelsEvent",
                ]
            ),
            workspace_id,
            [mixed_route],
            [job_row, model_row],
        )[0]
        mixed_data = mixed.evidence[0].data
        self.assertEqual(ControlStatus.REVIEW, mixed.status)
        self.assertEqual(
            ["AmlComputeJobEvent"],
            mixed_data["matched_enabled_categories"],
        )
        self.assertEqual(
            ["ModelsReadEvent"],
            mixed_data["shared_table_unverified_categories"],
        )
        self.assertEqual(
            ["ModelsReadEvent"],
            mixed_data["resolved_group_categories"],
        )
        self.assertEqual(
            [
                "AmlComputeJobEvent",
                "ModelsReadEvent",
            ],
            mixed_data["effective_attribution_categories"],
        )

        explicit_shared_route = route(
            source_type=(
                "microsoft.machinelearningservices/workspaces"
            ),
            categories=["ModelsReadEvent"],
            groups=["allLogs"],
            resolved=["RunEvent"],
            candidates={
                "ModelsReadEvent": ["AmlModelsEvent"],
                "RunEvent": ["AmlRunEvent"],
            },
        )
        explicit_shared = _route_ingestion_row_evidence(
            source_id,
            [model_row],
            route=explicit_shared_route,
            queried_tables={"amlmodelsevent", "amlrunevent"},
        )
        self.assertEqual(
            [model_row],
            explicit_shared["shared_table_positive_rows"],
        )

        unresolved_group_route = route(
            source_type=(
                "microsoft.machinelearningservices/workspaces"
            ),
            categories=["AmlComputeJobEvent"],
            groups=["allLogs"],
            resolved=[],
            candidates={
                "AmlComputeJobEvent": ["AmlComputeJobEvent"],
            },
        )
        unresolved_group = _evaluate_sentinel_routes(
            snapshot(["AmlComputeJobEvent"]),
            workspace_id,
            [unresolved_group_route],
            [job_row],
        )[0]
        self.assertEqual(
            ControlStatus.REVIEW,
            unresolved_group.status,
        )
        self.assertTrue(
            unresolved_group.evidence[0].data[
                "route_attribution_ambiguous"
            ]
        )

        unmappable_explicit_route = route(
            source_type=(
                "microsoft.machinelearningservices/workspaces"
            ),
            categories=["FutureUndocumentedEvent"],
            groups=["allLogs"],
            resolved=["AmlComputeJobEvent"],
            candidates={
                "FutureUndocumentedEvent": [],
                "AmlComputeJobEvent": ["AmlComputeJobEvent"],
            },
        )
        unmappable_explicit = _evaluate_sentinel_routes(
            snapshot(["AmlComputeJobEvent"]),
            workspace_id,
            [unmappable_explicit_route],
            [job_row],
        )[0]
        self.assertEqual(
            ControlStatus.UNKNOWN,
            unmappable_explicit.status,
        )
        self.assertEqual(
            "POSITIVE_WITH_UNQUERIED_CATEGORIES",
            unmappable_explicit.evidence[0].data[
                "route_outcome"
            ]["decision"],
        )

        no_table_route = route(
            source_type=(
                "microsoft.machinelearningservices/workspaces"
            ),
            categories=["AmlComputeClusterNodeEvent"],
            candidates={
                "AmlComputeClusterNodeEvent": [
                    "AmlComputeClusterNodeEvent"
                ]
            },
        )
        no_table_route["category_query_plans"][
            "AmlComputeClusterNodeEvent"
        ]["queried_tables"] = []
        no_table_route["category_query_plans"][
            "AmlComputeClusterNodeEvent"
        ]["state"] = "SOURCE_ID_NOT_DOCUMENTED"
        no_table_route["queried_tables"] = []
        no_table_route["table_query_state"] = "NO_SUPPORTED_TABLE"
        no_query_snapshot = snapshot(
            [],
            sources=[],
            gaps=[
                {
                    "component": (
                        "Log Analytics Aggregate Ingestion"
                    ),
                    "scope": workspace_id,
                    "error_code": (
                        "NO_ELIGIBLE_ANALYTICS_TABLES"
                    ),
                    "reason": (
                        "No eligible Analytics table was planned."
                    ),
                }
            ],
        )
        no_query = _evaluate_sentinel_routes(
            no_query_snapshot,
            workspace_id,
            [no_table_route],
            None,
        )[0]
        no_query_data = no_query.evidence[0].data
        self.assertEqual(ControlStatus.UNKNOWN, no_query.status)
        self.assertTrue(
            no_query_data[
                "query_not_attempted_due_to_table_plan"
            ]
        )
        self.assertEqual(
            "ROUTE_TABLES_NOT_QUERIED",
            no_query_data["route_outcome"]["decision"],
        )
        self.assertNotIn(
            "Restore the exact destination/query read",
            no_query_data["route_outcome"]["first_action"],
        )
        no_query_customer = no_query.to_dict()
        enrich_customer_action_findings(
            [no_query_customer],
            context={
                "lookback_days": 30,
                "coverage_gaps": no_query_snapshot[
                    "coverage_gaps"
                ],
            },
        )
        self.assertEqual(
            "Source identification unavailable",
            no_query_customer["guidance"][
                "customer_missing_label"
            ],
        )
        self.assertIn(
            "does not expose a source ML workspace identifier",
            no_query_customer["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertNotIn(
            "does not separate",
            no_query_customer["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "do not retry this aggregate or change logging",
            no_query_customer["guidance"][
                "customer_short_action"
            ],
        )
        saved_no_query_route = copy.deepcopy(no_table_route)
        saved_no_query_route.pop("table_query_state")
        saved_no_query = _evaluate_sentinel_routes(
            no_query_snapshot,
            workspace_id,
            [saved_no_query_route],
            None,
        )[0]
        self.assertTrue(
            saved_no_query.evidence[0].data[
                "query_not_attempted_due_to_table_plan"
            ]
        )
        self.assertEqual(
            "ROUTE_TABLES_NOT_QUERIED",
            saved_no_query.evidence[0].data[
                "route_outcome"
            ]["decision"],
        )
        managed_basic_route = copy.deepcopy(managed_route)
        managed_basic_route["category_query_plans"][
            "ManagedNetworkEvent"
        ].update(
            {
                "queried_tables": [],
                "skipped_tables": [
                    {
                        "name": "AMLManagedNetworkEvent",
                        "plan": "Basic",
                    }
                ],
                "state": "TABLE_PLAN_UNSUPPORTED",
            }
        )
        managed_basic_route["queried_tables"] = []
        managed_basic_route["table_query_state"] = (
            "NO_SUPPORTED_TABLE"
        )
        managed_basic = _evaluate_sentinel_routes(
            no_query_snapshot,
            workspace_id,
            [managed_basic_route],
            None,
        )[0]
        managed_basic_outcome = managed_basic.evidence[0].data[
            "route_outcome"
        ]
        self.assertEqual(
            "ROUTE_TABLES_NOT_QUERIED",
            managed_basic_outcome["decision"],
        )
        self.assertIn(
            "did not issue a billed /search query",
            managed_basic_outcome["evidence_limit"],
        )
        self.assertNotIn(
            "Restore the exact destination/query read",
            managed_basic_outcome["first_action"],
        )

        denied_snapshot = snapshot(
            [],
            sources=[
                {
                    "component": (
                        "Log Analytics Aggregate Ingestion"
                    ),
                    "scope": workspace_id,
                    "method": "POST",
                    "complete": False,
                    "item_count": 0,
                }
            ],
            gaps=[
                {
                    "component": (
                        "Log Analytics Aggregate Ingestion"
                    ),
                    "scope": workspace_id,
                    "error_code": "AuthorizationFailed",
                    "reason": "Denied",
                }
            ],
        )
        denied = _evaluate_sentinel_routes(
            denied_snapshot,
            workspace_id,
            [no_table_route],
            None,
        )[0]
        self.assertEqual(
            "QUERY_INCOMPLETE",
            denied.evidence[0].data["route_outcome"][
                "decision"
            ],
        )

        tenant_route = copy.deepcopy(no_table_route)
        tenant_route["destination_status"] = "SKIPPED"
        tenant_route["destination_reason"] = (
            "Destination tenant was not verified."
        )
        tenant_blocked = _evaluate_sentinel_routes(
            no_query_snapshot,
            workspace_id,
            [tenant_route],
            None,
        )[0]
        self.assertEqual(
            "DESTINATION_UNREADABLE",
            tenant_blocked.evidence[0].data["route_outcome"][
                "decision"
            ],
        )

    def test_all_logs_separates_received_and_quiet_types_from_missing_exports(self):
        snapshot = load_fixture(FIXTURE)
        route = next(
            row for row in snapshot["sentinel"]["routes"]
            if row["source_id"].endswith("/foundry-private")
        )
        source = route["source_id"]
        monitor = snapshot["monitor"]
        monitor["diagnostic_settings"][source][0]["properties"]["logs"] = [
            {"categoryGroup": "allLogs", "enabled": True}
        ]
        route.update(
            enabled_categories=[],
            enabled_category_groups=["allLogs"],
            resolved_group_categories=[
                item["name"] for item in monitor["diagnostic_categories"][source]
                if item["properties"]["categoryType"] == "Logs"
            ],
        )
        report = evaluate_snapshot(snapshot).to_dict()
        checks = {
            f["control"]: f for f in report["findings"]
            if f["resource_id"] == source
        }
        self.assertEqual("PASS", checks["Security logging"]["status"])
        delivery = checks["Sentinel ingestion"]
        self.assertEqual(("INFO", "INFO"), (delivery["status"], delivery["severity"]))
        self.assertIsNone(delivery["priority_number"])
        for finding in (checks["Security logging"], delivery):
            decision = finding["decision"]
            facts = decision["existing"]
            self.assertIn({"label": "Category group", "text": "allLogs"}, facts)
            self.assertIn({"label": "Enabled log types", "text": "5"}, facts)
            self.assertEqual(
                ["Audit", "AzureOpenAIRequestUsage", "RequestResponse"],
                [row["id"] for row in facts if row.get("label", "").startswith("Received in 30 days")],
            )
            self.assertEqual(
                ["ManagedNetworkEvent", "Trace"],
                [row["id"] for row in facts if "not observed in 30 days" in row.get("label", "")],
            )
            self.assertEqual(
                [{"label": "Required configuration missing", "text": "None."}],
                decision["missing"],
            )
            self.assertIn("may not have been used", str(facts))
            actions = decision["action"]
            self.assertEqual(["ManagedNetworkEvent", "Trace"], [row.get("id") for row in actions])
            for row in actions:
                self.assertTrue(row["text"].startswith("Enabled, no records during the last 30 days: the feature might not have been used."))
                self.assertIn("during the last 30 days", row["text"])
                self.assertIn("in workspace security", row["text"])
                self.assertNotIn("missing", row["text"].lower())
        delivery_guidance = delivery["guidance"]
        self.assertIn(
            "Of the 5 enabled log types, 3 had matching records during the last 30 days",
            delivery_guidance["concrete_result"],
        )
        self.assertIn("The other 2 had no matching records", delivery_guidance["concrete_result"])
        for text in (
            delivery_guidance["first_action"], delivery_guidance["customer_short_action"],
            delivery_guidance["customer_route_compact_action"], delivery["recommendation"],
        ):
            self.assertIn("anaged network events (ManagedNetworkEvent)", text)
            self.assertIn("diagnostic traces (Trace)", text)
            self.assertIn("No setting change is needed", text)
        self.assertEqual(
            ["Managed network events (ManagedNetworkEvent)", "Diagnostic traces (Trace)"],
            [step.split(":", 1)[0] for step in delivery_guidance["next_steps"][1:]],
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
        self.assertNotIn("allLogs", activity_export["guidance"]["concrete_result"])
        self.assertIn(
            "Of the 2 enabled log types, 1 had matching records during the last 30 days",
            activity_export["guidance"]["concrete_result"],
        )
        self.assertIn(
            "The remaining enabled log type had no matching records: Policy Activity Log events "
            "(Policy).",
            activity_export["guidance"]["concrete_result"],
        )
        self.assertNotIn(
            "linked route outcome",
            activity_export["guidance"][
                "customer_short_action"
            ].lower(),
        )
        unresolved_activity = next(
            item
            for item in payload["findings"]
            if item["control"] == "Security logging"
            and item["status"] == "REVIEW"
            and item["title"].startswith("Activity Log export")
        )
        unresolved_summary = unresolved_activity[
            "guidance"
        ]["customer_missing_summary"]
        self.assertIn("setting central-siem", unresolved_summary.lower())
        self.assertIn("audit category group", unresolved_summary)
        self.assertIn("workspace inaccessible-central", unresolved_summary)
        self.assertIn(
            "Administrative Activity Log events (Administrative) is unresolved",
            unresolved_summary,
        )
        self.assertIn(
            "destination owner resolve the recorded destination issue",
            unresolved_activity["guidance"][
                "customer_short_action"
            ],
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
            "No required-category baseline",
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
        self.assertIn(
            "alert queryability was not evaluated",
            retention_without_rule["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertNotIn(
            "All assessed tables support",
            retention_without_rule["guidance"][
                "customer_missing_summary"
            ],
        )

        empty_retention = copy.deepcopy(base)
        empty_retention["sentinel"]["tables"][
            workspace_id
        ] = []
        empty_retention_finding = next(
            item
            for item in evaluate_snapshot(
                empty_retention
            ).to_dict()["findings"]
            if item["control"] == "Sentinel retention"
        )
        self.assertEqual(
            "UNKNOWN",
            empty_retention_finding["status"],
        )
        self.assertIn(
            "No assessed table-retention rows were returned",
            empty_retention_finding["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertNotIn(
            "Keep the current retention settings",
            empty_retention_finding["guidance"][
                "customer_short_action"
            ],
        )

        partial_retention = copy.deepcopy(base)
        partial_retention["coverage_gaps"].append(
            {
                "component": "Log Analytics Tables",
                "scope": workspace_id,
                "reason": "Synthetic later table page failed.",
                "error_code": "PARTIAL_PAGE",
                "status": "UNKNOWN",
            }
        )
        partial_retention_finding = next(
            item
            for item in evaluate_snapshot(
                partial_retention
            ).to_dict()["findings"]
            if item["control"] == "Sentinel retention"
        )
        self.assertEqual(
            "UNKNOWN",
            partial_retention_finding["status"],
        )
        partial_summary = partial_retention_finding[
            "guidance"
        ]["customer_missing_summary"]
        self.assertIn(
            "table-retention read was partial",
            partial_summary,
        )
        self.assertNotIn(
            "All assessed tables are queryable",
            partial_summary,
        )
        self.assertNotIn(
            "Keep the current retention settings",
            partial_retention_finding["guidance"][
                "customer_short_action"
            ],
        )

        unresolved_retention = copy.deepcopy(base)
        unresolved_table = unresolved_retention[
            "sentinel"
        ]["tables"][workspace_id][0]
        unresolved_name = unresolved_table["name"]
        unresolved_properties = unresolved_table[
            "properties"
        ]
        unresolved_properties.pop(
            "retentionInDays",
            None,
        )
        unresolved_properties.pop(
            "totalRetentionInDays",
            None,
        )
        unresolved_retention_finding = next(
            item
            for item in evaluate_snapshot(
                unresolved_retention
            ).to_dict()["findings"]
            if item["control"] == "Sentinel retention"
        )
        unresolved_summary = unresolved_retention_finding[
            "guidance"
        ]["customer_missing_summary"]
        self.assertEqual(
            "UNKNOWN",
            unresolved_retention_finding["status"],
        )
        self.assertIn(unresolved_name, unresolved_summary)
        self.assertIn(
            "unresolved or conflicting",
            unresolved_summary,
        )
        self.assertNotIn(
            "All assessed tables are queryable",
            unresolved_summary,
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
        # Retained aggregates cannot be credited without an eligible route.
        delivery = no_destination_ingestion["evidence"][0]["data"]
        self.assertFalse(delivery["aggregate_query_attempted"])
        self.assertIsNone(delivery["matching_rows"])
        self.assertIn(
            "No eligible tenant route",
            no_destination_ingestion["guidance"]["concrete_result"],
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
        self.assertRegex(
            " ".join(
                passing["guidance"]["next_steps"]
            ).lower(),
            r"keep (the existing )?(setting|route)",
        )
        self.assertNotIn(
            "disable",
            " ".join(passing["guidance"]["next_steps"]).lower(),
        )
        self.assertIn(
            "do not change logging",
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
            "Inspect the existing alert",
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
                    "backend_metadata_source_state": (
                        "BEST_EFFORT_PROJECTED"
                    ),
                    "policy_routing_opt_in": False,
                    "policy_route_read_state": (
                        "NOT_REQUESTED"
                    ),
                    "blind_spots": [
                        "BACKEND_METADATA_INDEX_NOT_DOCUMENTED",
                        "EFFECTIVE_POLICY_EXECUTION_NOT_EVALUATED",
                        "POLICY_ROUTING_NOT_REQUESTED",
                        "PRODUCT_POLICY_SCOPE_UNASSESSED",
                        "RUNTIME_TRAFFIC_NOT_OBSERVED",
                    ],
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
            "Inspection limits",
            complete_no_match["guidance"]["concrete_result"],
        )
        self.assertIn(
            "optional boundary, not a failed read",
            complete_no_match["guidance"]["concrete_result"],
        )
        self.assertIn(
            "Document the no-match result",
            complete_no_match["recommendation"],
        )
        self.assertNotIn(
            "Resolve the named",
            complete_no_match["recommendation"],
        )
        self.assertIn(
            "no access change is implied",
            complete_no_match["recommendation"],
        )

    def test_endpoint_inventory_reconciles_each_exact_service_independently(self):
        snapshot = load_fixture(FIXTURE)
        rows = {row["name"]: row for row in snapshot["resources"]}
        gateway = rows["private-gateway"]
        endpoint = rows["apim-gateway-pe"]
        search = rows["search-pe"]["properties"]["privateLinkServiceConnections"][0]
        search_id = search["properties"]["privateLinkServiceId"]
        props = endpoint["properties"]

        def links():
            row = next(r for r in _build_inventory(snapshot) if r["id"] == endpoint["id"])
            return {r["resource_id"]: r["connection_state"] for r in row["linked_resources"]}

        self.assertEqual({gateway["id"]: "approved"}, links())
        props["manualPrivateLinkServiceConnections"] = [
            {"properties": {"privateLinkServiceId": search_id.upper() + "/"}},
            {"properties": {"privateLinkServiceId": gateway["id"] + "-other"}},
        ]
        self.assertEqual({gateway["id"]: "approved", search_id: "unverified"}, links())
        nested = gateway["properties"]["privateEndpointConnections"][0]["properties"]
        nested["privateEndpoint"] = {"id": endpoint["id"].upper()}
        nested["privateLinkServiceConnectionState"]["status"] = "Pending"
        self.assertEqual("conflicting", links()[gateway["id"]])
        nested["privateEndpoint"]["id"] += "-other"
        self.assertEqual("approved", links()[gateway["id"]])
        props["privateLinkServiceConnections"][0]["properties"]["groupIds"] = []
        self.assertEqual("unverified", links()[gateway["id"]])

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

    def test_missing_application_configuration_cannot_supply_a_gateway_match(self):
        snapshot = load_fixture(FIXTURE)
        app = next(a for a in snapshot["hosted_apps"] if a["type"] == "microsoft.web/sites")
        app["hosted_application"]["configuration_returned"] = False
        relationship = next(value for value in snapshot["apim"]["relationships"].values()
                            if value.get("hosted_app_references"))
        relationship["policy_routing_opt_in"] = False
        payload = evaluate_snapshot(snapshot).to_dict()
        self.assertNotIn(app["id"], [item["id"] for item in payload["inventory"]])
        finding = next(item for item in payload["findings"] if item["resource_id"] == app["id"])
        self.assertEqual("UNKNOWN", finding["status"])
        self.assertNotIn(app["hosted_application"]["default_host"], json.dumps(payload))
        for item in payload["inventory"]:
            gateway = item.get("ai_gateway_relationship") or {}
            self.assertFalse(gateway.get("hosted_app_references"))
            self.assertNotIn("policy_indicators", gateway)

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
        self.assertEqual(
            "enabled",
            active["actual_notification_state"],
        )
        self.assertEqual(
            "enabled",
            active["forecast_notification_state"],
        )
        self.assertEqual("observed", active["fired_evidence_state"])
        self.assertEqual(
            "Budget",
            active["matching_alerts"][0][
                "definition_type"
            ],
        )
        self.assertEqual(
            "Active",
            active["matching_alerts"][0]["status"],
        )
        self.assertEqual(
            0.8,
            active["matching_alerts"][0][
                "threshold_fraction"
            ],
        )
        self.assertEqual(
            80.0,
            active["matching_alerts"][0][
                "threshold_percent"
            ]
        )
        self.assertEqual("FAIL", expired["status"])
        self.assertEqual("expired", expired["time_state"])
        self.assertTrue(expired["filters"])
        self.assertTrue(expired["actual_threshold_present"])
        self.assertEqual(
            "disabled",
            expired["actual_notification_state"],
        )
        self.assertFalse(expired["forecast_threshold_present"])
        self.assertEqual(
            "absent",
            expired["forecast_notification_state"],
        )
        self.assertIn(
            "Enable the configured actual-cost notification",
            expired["action"],
        )
        self.assertIn(
            "Add an enabled forecast notification",
            expired["action"],
        )
        self.assertNotIn(
            "referenced action group",
            expired["action"].lower(),
        )
        expired_finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "Cost Management"
            and item["evidence"][0]["data"].get(
                "name"
            )
            == "expired-filtered"
        )
        expired_condition = expired_finding[
            "guidance"
        ]["customer_missing_summary"]
        expired_action = expired_finding[
            "guidance"
        ]["customer_short_action"]
        self.assertIn(
            "Actual-cost notification: Actual_90_Percent at 90% is disabled "
            "with no recipient",
            expired_condition,
        )
        self.assertIn(
            "No forecast notification is configured",
            expired_condition,
        )
        self.assertIn(
            "Enable the configured actual-cost notification",
            expired_action,
        )
        self.assertNotIn(
            "referenced action group",
            expired_action.lower(),
        )
        active_finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "Cost Management"
            and item["evidence"][0]["data"].get(
                "name"
            )
            == "ai-monthly"
        )
        self.assertIn(
            "type Budget, status Active",
            active_finding["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "threshold 80%",
            active_finding["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "Review the matched budget alert status",
            active_finding["guidance"][
                "customer_short_action"
            ],
        )

    def test_budget_notification_states_distinguish_absent_disabled_and_anomaly(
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
        notifications = budget["properties"][
            "notifications"
        ]
        budget["properties"]["notifications"] = {
            name: value
            for name, value in notifications.items()
            if str(
                value.get("thresholdType") or ""
            ).lower()
            != "actual"
        }
        payload = evaluate_snapshot(snapshot).to_dict()
        assessment = next(
            item
            for item in payload["budget_assessments"]
            if item.get("name") == "ai-monthly"
        )
        self.assertFalse(
            assessment["actual_threshold_present"]
        )
        self.assertEqual(
            "absent",
            assessment["actual_notification_state"],
        )
        self.assertTrue(
            assessment["forecast_threshold_present"]
        )
        self.assertEqual(
            "enabled",
            assessment["forecast_notification_state"],
        )
        self.assertIn(
            "Add an enabled actual-cost notification",
            assessment["action"],
        )
        self.assertNotIn(
            "Add an enabled forecast notification",
            assessment["action"],
        )
        anomaly = next(
            item
            for item in payload["budget_assessments"]
            if "anomaly"
            in str(item.get("kind") or "").lower()
        )
        self.assertNotIn(
            "actual_notification_state",
            anomaly,
        )
        self.assertNotIn(
            "actual-cost notification",
            str(anomaly.get("action") or "").lower(),
        )

    def test_budget_alert_summary_uses_safe_type_status_and_fraction_threshold(
        self,
    ) -> None:
        snapshot = load_fixture(FIXTURE)
        subscription_id = (
            "11111111-1111-1111-1111-111111111111"
        )
        alert = snapshot["cost"]["alerts"][
            subscription_id
        ][0]
        alert["properties"]["details"] = {
            "threshold": 1.25
        }
        payload = evaluate_snapshot(snapshot).to_dict()
        assessment = next(
            item
            for item in payload["budget_assessments"]
            if item.get("name") == "ai-monthly"
        )
        summary = assessment["matching_alerts"][0]
        self.assertEqual("Budget", summary["definition_type"])
        self.assertEqual("Active", summary["status"])
        self.assertEqual(1.25, summary["threshold_fraction"])
        self.assertEqual(125.0, summary["threshold_percent"])
        self.assertNotIn("definition", summary)
        finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "Cost Management"
            and item["evidence"][0]["data"].get(
                "assessment_id"
            )
            == assessment["assessment_id"]
        )
        self.assertIn(
            "threshold 125%",
            finding["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "retained threshold",
            finding["guidance"][
                "customer_short_action"
            ],
        )
        del alert["properties"]["details"]
        missing_payload = evaluate_snapshot(
            snapshot
        ).to_dict()
        missing_assessment = next(
            item
            for item in missing_payload[
                "budget_assessments"
            ]
            if item.get("name") == "ai-monthly"
        )
        missing_summary = missing_assessment[
            "matching_alerts"
        ][0]
        self.assertIsNone(
            missing_summary["threshold_fraction"]
        )
        self.assertIsNone(
            missing_summary["threshold_percent"]
        )
        missing_finding = next(
            item
            for item in missing_payload["findings"]
            if item["control"] == "Cost Management"
            and item["evidence"][0]["data"].get(
                "assessment_id"
            )
            == missing_assessment["assessment_id"]
        )
        self.assertNotIn(
            "threshold ",
            missing_finding["guidance"][
                "customer_missing_summary"
            ],
        )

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

    def test_names_owners_and_activity_are_scoped_to_the_correct_grant(self):
        snapshot = load_fixture(FIXTURE)
        tenant = snapshot["metadata"]["tenant_id"]
        snapshot["metadata"]["tenant_name"] = "Example directory"
        sub = snapshot["subscriptions"][0]
        sid = sub["subscriptionId"]
        mg = f"/providers/Microsoft.Management/managementGroups/{tenant}"
        snapshot["management_groups"] = [{"id": mg, "properties": {"displayName": "Example root"}}]
        assignment = snapshot["role_assignments"][0]
        pid = assignment["properties"]["principalId"]
        sub_scope = f"/subscriptions/{sid}"
        second = copy.deepcopy(assignment)
        second["properties"]["scope"] = sub_scope
        second["id"] = f"{sub_scope}/providers/Microsoft.Authorization/roleAssignments/90000000-0000-0000-0000-000000000001"
        assignment["properties"]["scope"] = mg
        assignment["id"] = f"{mg}/providers/Microsoft.Authorization/roleAssignments/90000000-0000-0000-0000-000000000002"
        snapshot["role_assignments"] = [assignment, second]
        event = {
            "operationName": {"value": "Microsoft.Example/service/write"}, "eventTimestamp": "2026-12-14T15:00:00Z",
            "resourceId": sub_scope + "/resourceGroups/test/providers/Microsoft.Example/service/example",
            "status": {"value": "Succeeded"}, "authorization": {"evidence": {
                "roleAssignmentId": second["id"], "principalId": pid, "tenantId": tenant,
            }},
        }
        events = [event]
        for k, v in (("tenantId", sid), ("principalId", sid), ("roleAssignmentScope", mg)):
            invalid = copy.deepcopy(event)
            invalid["authorization"]["evidence"][k] = v
            invalid["eventDataId"] = "wrong-" + k
            events.append(invalid)
        events.extend([{**event, "status": {"value": "Failed"}}, {**event, "eventTimestamp": "2023-01-01T00:00:00Z"}])
        snapshot["monitor"]["activity_events"] = {sid: events}
        payload = evaluate_snapshot(snapshot).to_dict()
        self.assertEqual("Example directory", payload["metadata"]["scope_names"][f"/tenants/{tenant}"])
        reviews = payload["access_reviews"][0]["assignments"]
        self.assertEqual("Example root", reviews[0]["assignment_scope_display"]["name"])
        self.assertEqual(sub["displayName"], reviews[1]["assignment_scope_display"]["name"])
        self.assertEqual([0, 1], [len(grant["authorization_events"]) for grant in reviews])
        grants = {f["scope"]: f for f in payload["findings"] if f["control"] == "RBAC and PIM" and f["resource_id"] in {assignment["id"], second["id"]}}
        self.assertNotIn("Microsoft.Example/service/write", str(grants[mg]["decision"]))
        self.assertIn("Microsoft.Example/service/write", str(grants[sub_scope]["decision"]))
        self.assertNotIn(tenant, grants[mg]["recommendation"])
        self.assertEqual(len(grants), 2)
        self.assertNotEqual(grants[mg]["priority_number"], grants[sub_scope]["priority_number"])
        for scope, name in ((mg, "Example root"), (sub_scope, sub["displayName"])):
            finding = grants[scope]
            priority = payload["priorities"][finding["priority_number"] - 1]
            self.assertEqual(priority["finding_ids"], [finding["finding_id"]])
            self.assertEqual(finding["subject"]["name"], "SYNTHETIC Emergency Owner")
            self.assertEqual(finding["guidance"]["customer_subject_role"], "Owner")
            self.assertIn(name, finding["guidance"]["customer_subject_scope"])
            self.assertIn(name, str(finding["decision"]["existing"]))
            self.assertNotIn("Example directory", str(finding["decision"]))
        manual = next(f for f in payload["findings"] if f["control"] == "Manual AI security assessment")
        self.assertEqual(manual["subject"]["id"], tenant)
        self.assertEqual(manual["subject"]["name"], "Example directory")

    def test_child_deployment_subjects_name_their_own_type_and_parent_account(self):
        payload = evaluate_snapshot(load_fixture(FIXTURE)).to_dict()
        inventory = {row["id"].lower(): row for row in payload["inventory"]}
        children = [f["subject"] for f in payload["findings"] if "/deployments/" in str(f["subject"].get("id", "")).lower()]
        self.assertTrue(children)
        for subject in children:
            parent = subject["id"][: subject["id"].lower().index("/deployments/")]
            self.assertNotIn(subject["id"].lower(), inventory)
            self.assertEqual("Model deployment", subject["type"])
            self.assertEqual(parent, subject["parent_id"])
            self.assertEqual(inventory[parent.lower()]["name"], subject["parent_name"])
        for finding in payload["findings"]:
            if str(finding["subject"].get("id", "")).lower() in inventory:
                self.assertNotIn("parent_id", finding["subject"])

    def test_workload_owner_evidence_distinguishes_skip_foreign_and_missing_names(self):
        snapshot = load_fixture(FIXTURE)
        tenant = snapshot["metadata"]["tenant_id"]
        grant = snapshot["role_assignments"][2]
        pid = grant["properties"]["principalId"]
        graph = snapshot["graph"]
        graph["objects"].pop(pid, None)
        graph["object_lookups"] = {pid: {"state": "SKIPPED"}}
        graph["owner_lookups"] = {}

        def decision():
            payload = evaluate_snapshot(snapshot).to_dict()
            return next(f["decision"] for f in payload["findings"] if f.get("resource_id") == grant["id"])

        skipped = decision()
        self.assertIn("without --skip-graph", str(skipped["action"]))
        self.assertNotIn("denied", str(skipped))
        external = "aaaaaaaa-1111-2222-3333-444444444444"
        graph["object_lookups"][pid] = {"state": "RESOLVED"}
        graph["objects"][pid] = {"id": pid, "principalType": "ServicePrincipal",
            "displayName": "Example app", "servicePrincipalType": "Application",
            "appOwnerOrganizationId": external, "appId": external}
        graph["owner_lookups"][pid] = {
            "service_principal": {"tenant_id": tenant, "subject_id": pid, "state": "EMPTY", "owners": []},
            "application": {"tenant_id": external, "subject_id": external, "state": "COMPLETE",
                            "owners": [{"id": external, "display_name": "Wrong tenant"}]},
        }
        item = decision()
        self.assertIn("No owners returned", str(item["existing"]))
        self.assertIn("another tenant", str(item["missing"]))
        self.assertNotIn("Wrong tenant", str(item))

    def test_policy_identity_links_reject_incompatible_or_contradictory_bindings(self):
        tenant = "aaaaaaaa-0000-4000-8000-000000000001"
        sub, other_sub = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
        root = "/providers/Microsoft.Management/managementGroups/root"
        side = "/providers/Microsoft.Management/managementGroups/side"
        p1, p2 = "60000000-0000-4000-8000-000000000001", "60000000-0000-4000-8000-000000000002"

        def item(scope, name="a", pid=p1, observed=None, **extra):
            return {"id": f"{scope}/providers/Microsoft.Authorization/policyAssignments/{name}",
                    "properties": {"scope": scope, "displayName": "Deploy"},
                    "identity": {"type": "SystemAssigned", "principalId": pid.upper(), "tenantId": tenant},
                    "observedAtScopes": observed or [f"/subscriptions/{sub}"], **extra}

        def links(*items, chain=True):
            return policy_identity_links(items, tenant, {sub}, {root.lower(), side.lower()}, {p1, p2},
                                         {sub: {root.lower()}} if chain else {})

        self.assertEqual(links(item(root))[p1], {"assignment_id": item(root)["id"], "scope": root,
                                                 "display_name": "Deploy"})
        for kept in (
            links(item(root), item(root)),
            links(item(f"/subscriptions/{sub}/resourceGroups/rg")),
            links(item(root, observed=[root])),
            links(item(side), chain=False),
        ):
            self.assertEqual(list(kept), [p1])
        for case in (
            item(f"/subscriptions/{other_sub}"),
            item(side),
            item("/providers/Microsoft.Management/managementGroups/unread"),
            item(f"/subscriptions/{sub}", observed=[root]),
            item(root, observed=[f"/subscriptions/{other_sub}"]),
            item(root, identity={"type": "SystemAssigned, UserAssigned", "principalId": p1, "tenantId": tenant}),
            item(root, identity={"type": "SystemAssigned", "principalId": p1,
                                 "tenantId": "bbbbbbbb-0000-4000-8000-000000000002"}),
            item(root, identityConflict=True),
            item(root, properties={"scope": f"/subscriptions/{sub}", "displayName": "Deploy"}),
            item(root, pid="60000000-0000-4000-8000-000000000009"),
        ):
            self.assertEqual(links(case), {}, case)
        self.assertEqual(links(item(root), item(root, pid=p2)), {})
        self.assertEqual(links(item(root), item(root, name="b")), {})

    def _identity_context_snapshot(self):
        snapshot = load_fixture(FIXTURE)
        pid = "60000000-0000-4000-8000-00000000000a"
        grant = copy.deepcopy(next(r for r in snapshot["role_assignments"]
                                   if r["properties"]["principalType"] == "ServicePrincipal"))
        grant["id"] = grant["id"][:-1] + "9"
        grant["properties"]["principalId"] = pid
        snapshot["role_assignments"].append(grant)
        snapshot["graph"]["objects"][pid] = {"id": pid, "principalType": "ServicePrincipal",
                                             "servicePrincipalType": "ManagedIdentity",
                                             "displayName": "0123456789abcdef01234567"}
        return snapshot, pid

    @staticmethod
    def _verdicts(payload):
        return {f["finding_id"]: (f["status"], f["severity"], f["guidance"].get("customer_action_band"),
                                  f.get("priority_number")) for f in payload["findings"]}

    def test_policy_assignment_identity_context_is_exact_and_display_only(self):
        snapshot, pid = self._identity_context_snapshot()
        baseline = evaluate_snapshot(copy.deepcopy(snapshot)).to_dict()
        tenant = snapshot["metadata"]["tenant_id"]
        sid = snapshot["subscriptions"][0]["subscriptionId"]
        group = "/providers/Microsoft.Management/managementGroups/synthetic-ai"
        assignment = copy.deepcopy(snapshot["policy"]["assignments"][0])
        assignment.update(
            id=f"{group}/providers/Microsoft.Authorization/policyAssignments/0123456789abcdef01234567",
            identity={"type": "SystemAssigned", "principalId": pid, "tenantId": tenant},
            observedAtScopes=[f"/subscriptions/{sid}"],
        )
        assignment["properties"] = {**assignment["properties"], "scope": group,
                                    "displayName": "SYNTHETIC Deploy diagnostic settings"}
        lookalike = copy.deepcopy(assignment)
        lookalike["identity"]["principalId"] = "60000000-0000-4000-8000-00000000000b"
        lookalike["properties"]["displayName"] = "0123456789abcdef01234567"
        snapshot["policy"]["assignments"].append(lookalike)
        unmatched = evaluate_snapshot(copy.deepcopy(snapshot)).to_dict()
        review = next(r for r in unmatched["access_reviews"] if r["principal_id"] == pid)
        self.assertEqual(review["identity_context"], [])
        self.assertNotIn("principal_display", review)
        snapshot["policy"]["assignments"][-1] = assignment
        payload = evaluate_snapshot(snapshot).to_dict()
        review = next(r for r in payload["access_reviews"] if r["principal_id"] == pid)
        self.assertEqual(review["principal_name"], "0123456789abcdef01234567")
        context = review["principal_display"]["context"]
        self.assertEqual((context["id"], context["evidence"], context["id_label"]),
                         (assignment["id"], "ARM_CONFIRMED", "Policy assignment ID"))
        self.assertEqual(context["text"],
                         "Identity of policy assignment SYNTHETIC Deploy diagnostic settings (ARM-confirmed)")
        subjects = [f["subject"] for f in payload["findings"] if f["subject"].get("id") == pid]
        self.assertTrue(subjects)
        self.assertTrue(all(s["name"] == "0123456789abcdef01234567" and s["context"] == context for s in subjects))
        self.assertIn(assignment["id"], [line.get("id") for line in review["identity_evidence"]["existing"]])
        self.assertEqual(self._verdicts(payload), self._verdicts(baseline))
        self.assertEqual(self._verdicts(unmatched), self._verdicts(baseline))

    def test_graph_reported_references_stay_distinct_from_arm_links(self):
        snapshot, pid = self._identity_context_snapshot()
        tenant = snapshot["metadata"]["tenant_id"]
        sid = snapshot["subscriptions"][0]["subscriptionId"]
        site = f"/subscriptions/{sid}/resourceGroups/rg/providers/Microsoft.Web/sites/synthetic-app"
        held = f"/subscriptions/{sid}/resourceGroups/rg/providers/Microsoft.Web/sites/other-app"
        outside = "/subscriptions/99999999-9999-4999-8999-999999999999/resourceGroups/rg/providers/Microsoft.Web/sites/x"
        snapshot["graph"]["objects"][pid]["armResourceIds"] = [site, held, outside]
        snapshot["managed_identity_evidence"] = {"state": "COMPLETE", "tenant_id": tenant, "links": {
            "60000000-0000-4000-8000-00000000000b": [{"kind": "SystemAssigned", "resource_id": held,
                                                     "attachments": []}]}}
        app = "50000000-0000-0000-0000-000000000003"
        snapshot["graph"]["objects"][app]["appDisplayName"] = "SYNTHETIC Indexing API"
        payload = evaluate_snapshot(snapshot).to_dict()
        reviews = {r["principal_id"]: r for r in payload["access_reviews"]}
        self.assertEqual([(row["id"], row["evidence"]) for row in reviews[pid]["identity_context"]],
                         [(site, "GRAPH_REPORTED")])
        self.assertEqual(reviews[pid]["principal_display"]["context"]["text"],
                         "Identity of resource synthetic-app (Microsoft Graph-reported, not ARM-confirmed)")
        self.assertEqual(reviews[app]["principal_display"]["context"]["text"],
                         "Application SYNTHETIC Indexing API (Microsoft Graph)")
        self.assertEqual(reviews[app]["principal_name"], "SYNTHETIC Indexing service")
        snapshot["graph"]["objects"][app]["appDisplayName"] = "synthetic indexing SERVICE"
        snapshot["graph"]["objects"][pid]["armResourceIds"] = [held]
        payload = evaluate_snapshot(snapshot).to_dict()
        reviews = {r["principal_id"]: r for r in payload["access_reviews"]}
        self.assertEqual((reviews[pid]["identity_context"], reviews[app]["identity_context"]), ([], []))

    def test_user_assigned_identity_context_labels_the_identity_not_its_consumers(self):
        snapshot, pid = self._identity_context_snapshot()
        tenant = snapshot["metadata"]["tenant_id"]
        sid = snapshot["subscriptions"][0]["subscriptionId"]
        other, app = "60000000-0000-4000-8000-00000000000b", "50000000-0000-0000-0000-000000000003"
        rg = f"/subscriptions/{sid}/resourceGroups/rg"
        uami = f"{rg}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uami-search"
        spare = f"{rg}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uami-spare"
        site = f"{rg}/providers/Microsoft.Web/sites/consumer-app"
        worker = f"{rg}/providers/Microsoft.Web/sites/user-assigned-only"
        grant = copy.deepcopy(snapshot["role_assignments"][-1])
        grant["id"] = grant["id"][:-1] + "8"
        grant["properties"]["principalId"] = other
        snapshot["role_assignments"].append(grant)
        snapshot["graph"]["objects"][other] = {"id": other, "principalType": "ServicePrincipal",
                                               "servicePrincipalType": "ManagedIdentity", "displayName": "fedcba9876543210fedcba98"}
        # The consumer's identity type is not projected, so only its user-assigned attachment says what it is; the
        # worker's explicit type says ARM holds no system-assigned identity there.
        snapshot["resources"] = [
            {"id": uami, "name": "uami-search", "type": "Microsoft.ManagedIdentity/userAssignedIdentities",
             "properties": {"principalId": pid, "tenantId": tenant}},
            {"id": site, "name": "consumer-app", "type": "Microsoft.Web/sites",
             "identity": {"userAssignedIdentities": {uami: {"principalId": pid}}}},
            {"id": worker, "name": "user-assigned-only", "type": "Microsoft.Web/sites",
             "identity": {"type": "UserAssigned", "userAssignedIdentities": {}}},
        ]
        snapshot["graph"]["objects"][pid]["armResourceIds"] = [uami, site]
        snapshot["graph"]["objects"][other]["armResourceIds"] = [uami, worker]
        snapshot["graph"]["objects"][app].update(servicePrincipalType="Application", armResourceIds=[spare])
        plain = copy.deepcopy(snapshot)
        for key in (pid, other, app):
            plain["graph"]["objects"][key].pop("armResourceIds")
        payload = evaluate_snapshot(copy.deepcopy(snapshot)).to_dict()
        reviews = {r["principal_id"]: r for r in payload["access_reviews"]}
        self.assertEqual(
            [(row["kind"], row["evidence"], row["id"], row.get("graph_reported")) for row in reviews[pid]["identity_context"]],
            [("USER_ASSIGNED_IDENTITY", "ARM_CONFIRMED", uami, True)])
        self.assertEqual(reviews[pid]["principal_display"]["context"]["text"],
                         "User-assigned identity resource uami-search (ARM-confirmed)")
        self.assertEqual(reviews[pid]["principal_name"], "0123456789abcdef01234567")
        # The identity's own resource is held by another principal, and ARM holds no system identity on the worker.
        self.assertEqual(reviews[other]["identity_context"], [])
        self.assertFalse(reviews[app]["identity_context"])
        for key in ("50000000-0000-0000-0000-000000000001", "50000000-0000-0000-0000-000000000002"):
            self.assertFalse(reviews[key].get("identity_context"))
            self.assertNotIn("context", reviews[key].get("principal_display") or {})
        self.assertEqual(self._verdicts(payload), self._verdicts(evaluate_snapshot(plain).to_dict()))
        # ARM disagreeing on the principal behind one user-assigned identity is shown for neither principal.
        snapshot["resources"][1]["identity"]["userAssignedIdentities"][uami]["principalId"] = other
        for key in (pid, other):
            snapshot["graph"]["objects"][key]["armResourceIds"] = [uami]
        reviews = {r["principal_id"]: r for r in evaluate_snapshot(snapshot).to_dict()["access_reviews"]}
        self.assertEqual((reviews[pid]["identity_context"], reviews[other]["identity_context"]), ([], []))
        # So is one resource ARM records with two different system-assigned principals.
        dual = f"{rg}/providers/Microsoft.Web/sites/dual"
        for key in (pid, other):
            snapshot["graph"]["objects"][key].pop("armResourceIds")
        snapshot["resources"] = [{"id": dual, "name": "dual", "type": "Microsoft.Web/sites",
                                  "identity": {"type": "SystemAssigned", "principalId": key}} for key in (pid, other)]
        reviews = {r["principal_id"]: r for r in evaluate_snapshot(snapshot).to_dict()["access_reviews"]}
        for key in (pid, other):
            self.assertEqual((reviews[key]["managed_identities"], reviews[key]["identity_context"]), ([], []))
        snapshot["resources"].pop()
        reviews = {r["principal_id"]: r for r in evaluate_snapshot(snapshot).to_dict()["access_reviews"]}
        self.assertEqual([row["id"] for row in reviews[pid]["identity_context"]], [dual])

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
        self.assertEqual(
            [item["id"] for item in snapshot["resources"]],
            workload["managed_identities"][0]["attachments"],
        )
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
        active_by_user = {
            item["evidence"][0]["data"]["user_id"]: item
            for item in active
        }
        at_risk_summary = active_by_user[
            "active-one"
        ]["guidance"]["customer_missing_summary"]
        confirmed_summary = active_by_user[
            "active-two"
        ]["guidance"]["customer_missing_summary"]
        self.assertIn(
            "not proof of confirmed compromise",
            at_risk_summary,
        )
        self.assertIn(
            "state confirmedCompromised",
            confirmed_summary,
        )
        self.assertIn(
            "Microsoft Entra reports this state as confirmed compromised",
            confirmed_summary,
        )
        self.assertNotIn(
            "not proof of confirmed compromise",
            confirmed_summary,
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
        # A generic 403 doesn't establish which of them, if any, is missing, and never sends anyone to inspect tokens.
        self.assertIn("doesn't show which, if any, is missing", guidance)
        self.assertNotIn("token contains", guidance)
        self.assertIn("denied (HTTP 403)", finding["guidance"]["concrete_result"])
        self.assertEqual(
            ["AUTHORIZATION_REQUESTDENIED"],
            finding["evidence"][0]["data"]["error_codes"],
        )

    def test_risky_user_guidance_follows_the_read_outcome_without_token_inspection(
        self,
    ) -> None:
        def risky_finding(code, status, reason):
            snapshot = copy.deepcopy(load_fixture(FIXTURE))
            snapshot["graph"]["risky_users"] = None
            snapshot["coverage_gaps"] = [
                gap for gap in snapshot["coverage_gaps"]
                if gap.get("component") != "Graph Risky Users"
            ] + [{
                "component": "Graph Risky Users", "scope": "/tenants/synthetic", "reason": reason,
                "error_code": code, "http_status": status, "status": "UNKNOWN",
                "collected_at": "2026-12-17T00:00:00Z",
            }]
            return next(
                item for item in evaluate_snapshot(snapshot).to_dict()["findings"]
                if item["finding_id"] == "identity-risk-unavailable"
            )

        scoped = risky_finding(
            "Forbidden", 403,
            "You cannot perform the requested operation, required scopes are missing in the token.",
        )
        steps = " ".join(scoped["guidance"]["next_steps"])
        self.assertEqual("Risky users: token scope missing", scoped["guidance"]["customer_status_label"])
        self.assertIn("Send the Graph Risky Users request under Missing permissions", steps)
        self.assertIn("IdentityRiskyUser.Read.All (delegated)", steps)
        self.assertIn("Don't inspect or share tokens", steps)
        self.assertIn("this error doesn't show either missing", steps)
        throttled = risky_finding("TooManyRequests", 429, "Throttled.")
        steps = " ".join(throttled["guidance"]["next_steps"])
        self.assertEqual("Risky users: evidence unavailable", throttled["guidance"]["customer_status_label"])
        self.assertIn("Rerun AIxSec later", steps)
        self.assertIn("No permission change is indicated", steps)
        for finding in (scoped, throttled):
            text = json.dumps(finding["guidance"]) + finding["recommendation"]
            self.assertNotIn("token contains", text)
            self.assertNotIn("Global Administrator", text)

    def test_equally_authoritative_conflicting_principal_names_keep_only_the_id(
        self,
    ) -> None:
        from aixsec.assessment.evaluate import _principal_identity_index

        principal = "a3b2c3d4-0000-4000-8000-00000000000a"
        agreed = "a4b2c3d4-0000-4000-8000-00000000000a"

        def assignment(pid, name):
            return {"properties": {"principalId": pid, "principalName": name, "principalType": "User"}}

        index = _principal_identity_index({
            "metadata": {"tenant_id": "a5b2c3d4-0000-4000-8000-00000000000a"},
            "role_assignments": [
                assignment(principal, "Jordan Diaz"), assignment(principal, "Jordan Dias"),
                assignment(agreed, "Riley Chen"), assignment(agreed.upper(), "riley chen"),
            ],
        })
        self.assertEqual((index[principal]["name"], index[principal]["source"]), (None, None))
        self.assertEqual(index[principal]["types"], ["User"])
        self.assertEqual(index[agreed]["name"].casefold(), "riley chen")

    def test_identity_labels_propagate_to_rbac_mfa_and_key_references(
        self,
    ) -> None:
        snapshot = load_fixture(FIXTURE)
        group_id = next(
            pid for pid, obj in snapshot["graph"]["objects"].items()
            if obj["principalType"] == "Group"
        )
        snapshot["graph"]["objects"][group_id].pop("displayName")
        snapshot["graph"]["object_lookups"][group_id]["state"] = "ID_ONLY"
        payload = evaluate_snapshot(snapshot).to_dict()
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
        id_only = [row for row in evidence_rows if row.get("principal_id") == group_id]
        self.assertTrue(id_only)
        for row in id_only:
            self.assertIsNone(row.get("principal_name"))
            self.assertEqual(group_id, row["principal_label"])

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
        self.assertEqual(
            (
                "Budget configuration could not be determined because the "
                "budget inventory was incomplete."
            ),
            item["presentation_summary"],
        )
        self.assertEqual(
            (
                "Cost Management > Budgets "
                "(retry budget inventory)"
            ),
            item["presentation_destination"],
        )
        self.assertNotIn(
            "Anomaly",
            item["action"],
        )
        self.assertNotIn(
            "create",
            item["action"].lower(),
        )

    def test_unreadable_budget_collection_keeps_setup_indeterminate(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        snapshot["cost"]["budgets"].pop(
            subscription_id,
            None,
        )
        payload = evaluate_snapshot(snapshot).to_dict()
        item = next(
            budget
            for budget in payload["budget_assessments"]
            if budget.get("subscription_id") == subscription_id
            and budget.get("kind") == "budget-coverage"
        )
        self.assertEqual("UNKNOWN", item["status"])
        self.assertEqual(
            (
                "Budget configuration could not be determined because the "
                "budget inventory was unreadable."
            ),
            item["presentation_summary"],
        )
        self.assertIn(
            "Retry the exact budget inventory",
            item["action"],
        )
        self.assertNotIn(
            "permission",
            item["action"].lower(),
        )
        self.assertNotIn(
            "create",
            item["action"].lower(),
        )
        self.assertNotIn(
            "Anomaly",
            item["presentation_destination"],
        )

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
        self.assertIn("Retry", partial_budget["action"])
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
        payload = evaluate_snapshot(snapshot).to_dict()
        assessment = next(
            item
            for item in payload["budget_assessments"]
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
        finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "Cost Management"
            and item["evidence"][0]["data"].get(
                "assessment_id"
            )
            == assessment["assessment_id"]
        )
        self.assertIn(
            "No exact budget alert row matched",
            finding["guidance"][
                "customer_missing_summary"
            ],
        )
        snapshot["cost"]["alerts"][subscription_id][0][
            "properties"
        ]["costEntityId"] = "alpha"
        payload = evaluate_snapshot(snapshot).to_dict()
        assessment = next(
            item
            for item in payload["budget_assessments"]
            if item.get("name") == "alpha"
        )
        self.assertEqual("unknown", assessment["fired_evidence_state"])
        self.assertEqual(1, len(assessment["ambiguous_alerts"]))
        finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "Cost Management"
            and item["evidence"][0]["data"].get(
                "assessment_id"
            )
            == assessment["assessment_id"]
        )
        self.assertIn(
            "could not be attributed exactly",
            finding["guidance"][
                "customer_missing_summary"
            ],
        )
        snapshot["cost"]["alerts"][subscription_id][0][
            "properties"
        ]["definition"]["budgetName"] = "alpha"
        payload = evaluate_snapshot(snapshot).to_dict()
        assessment = next(
            item
            for item in payload["budget_assessments"]
            if item.get("name") == "alpha"
        )
        self.assertTrue(assessment["threshold_crossed_or_fired"])
        self.assertEqual("observed", assessment["fired_evidence_state"])
        finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "Cost Management"
            and item["evidence"][0]["data"].get(
                "assessment_id"
            )
            == assessment["assessment_id"]
        )
        self.assertIn(
            "Matched budget alert evidence",
            finding["guidance"][
                "customer_missing_summary"
            ],
        )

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
            {
                "id": f"{scope}/providers/Microsoft.CostManagement/scheduledActions/disabled",
                "name": "disabled",
                "kind": "InsightAlert",
                "properties": {
                    "status": "Disabled",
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
        self.assertEqual(
            {"disabled", "valid"},
            {item["name"] for item in assessments},
        )
        by_name = {
            item["name"]: item
            for item in assessments
        }
        self.assertEqual("PASS", by_name["valid"]["status"])
        self.assertTrue(
            by_name["valid"]["usable_daily_notification"]
        )
        self.assertIn(
            "proves rule configuration, not anomaly occurrence",
            by_name["valid"]["action"].lower(),
        )
        self.assertEqual(
            "REVIEW",
            by_name["disabled"]["status"],
        )
        self.assertTrue(
            by_name["disabled"][
                "other_usable_daily_notification"
            ]
        )
        self.assertEqual(
            "not-assessed-by-cost-management-alerts",
            by_name["valid"]["anomaly_event_state"],
        )
        valid_finding = next(
            item
            for item in evaluate_snapshot(
                snapshot
            ).to_dict()["findings"]
            if item["control"] == "Cost Management"
            and item["evidence"][0]["data"].get(
                "name"
            )
            == "valid"
        )
        self.assertIn(
            "Cost alerts > Alert rules",
            valid_finding["guidance"][
                "inspect_destination"
            ],
        )
        self.assertNotIn(
            "+ Add > Anomaly",
            valid_finding["guidance"][
                "inspect_destination"
            ],
        )
        self.assertFalse(
            any(
                item["kind"]
                == "cost-anomaly-event"
                for item in evaluate_snapshot(
                    snapshot
                ).to_dict()["budget_assessments"]
            )
        )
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
        self.assertEqual("UNKNOWN", assessment["status"])
        self.assertEqual("MEDIUM", assessment["severity"])
        self.assertIsNone(
            assessment["anomaly_event_count"]
        )
        self.assertEqual("unknown", assessment["schedule_state"])
        snapshot["cost"]["scheduled_actions"][
            subscription_id
        ][0]["properties"]["schedule"][
            "endDate"
        ] = "2027-01-01T00:00:00Z"
        snapshot["cost"]["scheduled_actions"][
            subscription_id
        ][0]["properties"]["status"] = "Disabled"
        snapshot["coverage_gaps"].append(
            {
                "component": (
                    "Cost Anomaly Scheduled Actions"
                ),
                "scope": scope,
                "reason": "Synthetic later page failed.",
                "error_code": "PARTIAL_PAGE",
                "status": "UNKNOWN",
            }
        )
        partial_payload = evaluate_snapshot(
            snapshot
        ).to_dict()
        partial_finding = next(
            item
            for item in partial_payload["findings"]
            if item["control"] == "Cost Management"
            and item["evidence"][0]["data"].get(
                "name"
            )
            == "valid"
        )
        self.assertIn(
            "inventory was incomplete",
            partial_finding["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "complete the scheduled-action inventory",
            partial_finding["guidance"][
                "customer_short_action"
            ],
        )

    def test_missing_daily_anomaly_rule_is_high_gap_only_in_public_azure(
        self,
    ) -> None:
        snapshot = self._minimal_snapshot()
        subscription_id = snapshot["subscriptions"][0][
            "subscriptionId"
        ]
        snapshot["cost"]["scheduled_actions"][
            subscription_id
        ] = []
        snapshot["cost"]["alerts"][subscription_id] = [
            {
                "id": (
                    f"/subscriptions/{subscription_id}/providers/"
                    "Microsoft.CostManagement/alerts/not-an-anomaly-feed"
                ),
                "name": "anomaly-looking-name",
                "properties": {
                    "alertType": "General",
                    "status": "Active",
                },
            }
        ]
        payload = evaluate_snapshot(snapshot).to_dict()
        assessment = next(
            item
            for item in payload["budget_assessments"]
            if item["kind"] == "cost-anomaly"
        )
        self.assertEqual("FAIL", assessment["status"])
        self.assertEqual("HIGH", assessment["severity"])
        self.assertIn(
            "Cost Management > Cost alerts > + Add > Anomaly",
            assessment["action"],
        )
        finding = next(
            item
            for item in payload["findings"]
            if item["control"] == "Cost Management"
            and item["evidence"][0]["data"].get(
                "assessment_id"
            )
            == assessment["assessment_id"]
        )
        self.assertEqual(
            "FIX_NOW",
            finding["guidance"][
                "customer_action_band"
            ],
        )
        self.assertIn(
            "No daily cost-anomaly notification is configured",
            finding["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertNotIn(
            "Cost Analysis > Smart views > Insights",
            finding["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertIn(
            "Actual cost anomalies were not assessed",
            finding["guidance"][
                "what_was_not_checked"
            ],
        )
        self.assertIn(
            "Cost Analysis > Smart views > Insights",
            finding["guidance"][
                "what_was_not_checked"
            ],
        )
        self.assertIn(
            "Cost Management > Cost alerts > + Add > Anomaly",
            finding["guidance"][
                "customer_short_action"
            ],
        )
        self.assertIn(
            "intended recipients",
            finding["guidance"][
                "customer_short_action"
            ],
        )
        self.assertFalse(
            any(
                item["kind"]
                == "cost-anomaly-event"
                for item in payload[
                    "budget_assessments"
                ]
            )
        )

        all_email = copy.deepcopy(snapshot)
        all_email["cost"]["scheduled_actions"][
            subscription_id
        ] = [
            {
                "id": (
                    f"/subscriptions/{subscription_id}/providers/"
                    "Microsoft.CostManagement/scheduledActions/ordinary-email"
                ),
                "name": "ordinary-email",
                "kind": "Email",
                "properties": {
                    "status": "Enabled",
                },
            }
        ]
        all_email["sources"].append(
            {
                "component": (
                    "Cost Anomaly Scheduled Actions"
                ),
                "scope": (
                    f"/subscriptions/{subscription_id}"
                ),
                "method": "GET",
                "url": (
                    "https://management.azure.com"
                    f"/subscriptions/{subscription_id}/providers/"
                    "Microsoft.CostManagement/scheduledActions"
                    "?api-version=2024-08-01"
                ),
                "complete": True,
                "item_count": 1,
                "page_count": 1,
                "error": None,
            }
        )
        all_email_payload = evaluate_snapshot(
            all_email
        ).to_dict()
        all_email_assessment = next(
            item
            for item in all_email_payload[
                "budget_assessments"
            ]
            if item["kind"] == "cost-anomaly"
        )
        self.assertEqual(
            "FAIL",
            all_email_assessment["status"],
        )
        self.assertEqual(
            1,
            all_email_assessment[
                "excluded_non_anomaly_action_count"
            ],
        )
        self.assertEqual(
            0,
            all_email_assessment[
                "unrecognized_action_count"
            ],
        )
        self.assertNotIn(
            "Complete the scheduled-action inventory",
            all_email_assessment["action"],
        )

        government = copy.deepcopy(snapshot)
        government["metadata"]["cloud"] = (
            "AzureUSGovernment"
        )
        government_payload = evaluate_snapshot(
            government
        ).to_dict()
        government_assessment = next(
            item
            for item in government_payload[
                "budget_assessments"
            ]
            if item["kind"] == "cost-anomaly"
        )
        self.assertEqual(
            "NOT_APPLICABLE",
            government_assessment["status"],
        )
        self.assertEqual(
            "INFO",
            government_assessment["severity"],
        )
        self.assertIn(
            "cloud-specific cost anomaly",
            government_assessment["action"].lower(),
        )
        self.assertNotIn(
            "insightalert",
            government_assessment["action"].lower(),
        )
        government_finding = next(
            item
            for item in government_payload["findings"]
            if item["control"] == "Cost Management"
            and item["evidence"][0]["data"].get(
                "assessment_id"
            )
            == government_assessment["assessment_id"]
        )
        self.assertIn(
            "cloud-specific cost anomaly",
            government_finding["guidance"][
                "customer_short_action"
            ].lower(),
        )
        self.assertNotIn(
            "insightalert",
            government_finding["guidance"][
                "customer_short_action"
            ].lower(),
        )
        self.assertIn(
            "cloud-specific cost monitoring",
            government_finding["guidance"][
                "inspect_destination"
            ].lower(),
        )
        self.assertNotIn(
            "+ add > anomaly",
            government_finding["guidance"][
                "inspect_destination"
            ].lower(),
        )
        self.assertNotIn(
            "insightalert",
            government_finding["guidance"][
                "closure_evidence"
            ].lower(),
        )

        unrecognized = copy.deepcopy(snapshot)
        unrecognized["cost"]["scheduled_actions"][
            subscription_id
        ] = [
            {
                "id": (
                    f"/subscriptions/{subscription_id}/providers/"
                    "Microsoft.CostManagement/scheduledActions/future-kind"
                ),
                "name": "future-kind",
                "kind": "FutureKind",
                "properties": {},
            }
        ]
        unrecognized_assessment = next(
            item
            for item in evaluate_snapshot(
                unrecognized
            ).to_dict()["budget_assessments"]
            if item["kind"] == "cost-anomaly"
        )
        self.assertEqual(
            "UNKNOWN",
            unrecognized_assessment["status"],
        )
        self.assertIn(
            "kind evidence was missing or unrecognized",
            unrecognized_assessment["reasons"][0],
        )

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
        self.assertEqual(
            assessment["presentation_summary"],
            finding["guidance"][
                "customer_missing_summary"
            ],
        )
        self.assertEqual(
            assessment["presentation_destination"],
            finding["guidance"][
                "inspect_destination"
            ],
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
        self.assertEqual(
            "No budget is configured for this subscription.",
            confirmed["presentation_summary"],
        )
        self.assertEqual(
            "Cost Management > Budgets",
            confirmed["presentation_destination"],
        )
        self.assertIn(
            "create an approved budget",
            confirmed["action"],
        )
        self.assertNotIn(
            "Anomaly",
            confirmed["action"],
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
            "proves rule configuration, not anomaly occurrence",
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
            {
                "id": (
                    f"{scope}/providers/Microsoft.CostManagement/"
                    "scheduledActions/missing-status"
                ),
                "name": "missing-status",
                "kind": "InsightAlert",
                "properties": {
                    "scope": scope,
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
                "id": (
                    f"{scope}/providers/Microsoft.CostManagement/"
                    "scheduledActions/expired-status"
                ),
                "name": "expired-status",
                "kind": "InsightAlert",
                "properties": {
                    "scope": scope,
                    "status": "Expired",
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
                "id": (
                    f"{scope}/providers/Microsoft.CostManagement/"
                    "scheduledActions/missing-frequency"
                ),
                "name": "missing-frequency",
                "kind": "InsightAlert",
                "properties": {
                    "scope": scope,
                    "status": "Enabled",
                    "schedule": {
                        "startDate": "2026-01-01T00:00:00Z",
                        "endDate": "2027-01-01T00:00:00Z",
                    },
                    "notification": {
                        "to": ["owner@example.invalid"]
                    },
                },
            },
            {
                "id": (
                    f"{scope}/providers/Microsoft.CostManagement/"
                    "scheduledActions/reversed-dates"
                ),
                "name": "reversed-dates",
                "kind": "InsightAlert",
                "properties": {
                    "scope": scope,
                    "status": "Enabled",
                    "schedule": {
                        "frequency": "Daily",
                        "startDate": "2027-01-01T00:00:00Z",
                        "endDate": "2026-01-01T00:00:00Z",
                    },
                    "notification": {
                        "to": ["owner@example.invalid"]
                    },
                },
            },
            {
                "id": (
                    f"{scope}/providers/Microsoft.CostManagement/"
                    "scheduledActions/malformed-properties"
                ),
                "name": "malformed-properties",
                "kind": "InsightAlert",
                "properties": ["malformed"],
            },
            {
                "id": (
                    f"{scope}/providers/Microsoft.CostManagement/"
                    "scheduledActions/malformed-notification"
                ),
                "name": "malformed-notification",
                "kind": "InsightAlert",
                "properties": {
                    "scope": scope,
                    "status": "Enabled",
                    "schedule": {
                        "frequency": "Daily",
                        "startDate": "2026-01-01T00:00:00Z",
                        "endDate": "2027-01-01T00:00:00Z",
                    },
                    "notification": ["malformed"],
                },
            },
            {
                "id": (
                    f"{scope}/providers/Microsoft.CostManagement/"
                    "scheduledActions/invalid-email"
                ),
                "name": "invalid-email",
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
                        "to": ["not-an-email"]
                    },
                },
            },
            {
                "id": (
                    f"{scope}/providers/Microsoft.CostManagement/"
                    "scheduledActions/unreported-recipients"
                ),
                "name": "unreported-recipients",
                "kind": "InsightAlert",
                "properties": {
                    "scope": scope,
                    "status": "Enabled",
                    "schedule": {
                        "frequency": "Daily",
                        "startDate": "2026-01-01T00:00:00Z",
                        "endDate": "2027-01-01T00:00:00Z",
                    },
                    "notification": {},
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
        self.assertEqual(
            "UNKNOWN",
            assessments["missing-status"]["status"],
        )
        self.assertEqual(
            "FAIL",
            assessments["expired-status"]["status"],
        )
        self.assertEqual(
            "expired",
            assessments["expired-status"][
                "status_state"
            ],
        )
        self.assertEqual(
            "UNKNOWN",
            assessments["missing-frequency"]["status"],
        )
        self.assertEqual(
            "UNKNOWN",
            assessments["reversed-dates"]["status"],
        )
        self.assertEqual(
            "UNKNOWN",
            assessments["malformed-properties"]["status"],
        )
        self.assertNotIn(
            "no configured recipient",
            " ".join(
                assessments["malformed-properties"][
                    "reasons"
                ]
            ).lower(),
        )
        self.assertEqual(
            "UNKNOWN",
            assessments["malformed-notification"][
                "status"
            ],
        )
        malformed_reasons = " ".join(
            assessments["malformed-notification"][
                "reasons"
            ]
        ).lower()
        self.assertIn(
            "notification evidence is malformed",
            malformed_reasons,
        )
        self.assertNotIn(
            "no configured recipient",
            malformed_reasons,
        )
        self.assertEqual(
            "UNKNOWN",
            assessments["invalid-email"]["status"],
        )
        self.assertEqual(
            "malformed",
            assessments["invalid-email"][
                "recipient_state"
            ],
        )
        self.assertEqual(
            "UNKNOWN",
            assessments["unreported-recipients"][
                "status"
            ],
        )
        self.assertEqual(
            "unreported",
            assessments["unreported-recipients"][
                "recipient_state"
            ],
        )


if __name__ == "__main__":
    unittest.main()
