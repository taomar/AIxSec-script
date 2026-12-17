import copy
import csv
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from aixsec.evaluate import evaluate_snapshot
from aixsec.assessment.models import _with_scope_subscription
from aixsec.progress import ProgressReporter
from aixsec.reporting import write_bundle
from aixsec.reporting.bundle import (
    _with_budget_assessment_ids,
    _with_landing_zone_findings,
)
from aixsec.scanner import load_fixture, run_fixture_scan


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "samples" / "synthetic-input.json"


class ReportingTests(unittest.TestCase):
    def test_scope_subscription_attribution_is_exact_and_component_aware(
        self,
    ) -> None:
        first = "11111111-1111-1111-1111-111111111111"
        second = "22222222-2222-2222-2222-222222222222"
        subscriptions = {
            first: {
                "displayName": "First",
                "displayLabel": f"First ({first})",
            },
            second: {
                "displayName": "Second",
                "displayLabel": f"Second ({second})",
            },
        }
        graph_principal = _with_scope_subscription(
            {
                "component": "Graph Privileged Sign-ins",
                "scope": first,
            },
            subscriptions,
        )
        self.assertEqual([], graph_principal["subscription_ids"])
        self.assertEqual(
            "Tenant or shared scope",
            graph_principal["subscription_label"],
        )

        inventory_batch = _with_scope_subscription(
            {
                "component": "Resource Inventory",
                "scope": f"{second.upper()},{first}",
            },
            subscriptions,
        )
        self.assertEqual(
            [first, second],
            inventory_batch["subscription_ids"],
        )
        self.assertIsNone(inventory_batch["subscription_id"])
        self.assertEqual(
            "2 subscriptions",
            inventory_batch["subscription_label"],
        )

        exact_arm = _with_scope_subscription(
            {
                "component": "RBAC Assignments",
                "scope": (
                    f"/subscriptions/{first.upper()}/"
                    "resourceGroups/rg"
                ),
            },
            subscriptions,
        )
        self.assertEqual(first, exact_arm["subscription_id"])

        external = _with_scope_subscription(
            {
                "component": "Linked Subscription Visibility",
                "scope": "33333333-3333-3333-3333-333333333333",
            },
            subscriptions,
        )
        self.assertEqual([], external["subscription_ids"])
        self.assertEqual(
            "Outside assessed subscription scope",
            external["subscription_label"],
        )

    def test_summary_counts_distinct_subscription_ids(self) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot = copy.deepcopy(snapshot)
        duplicate = copy.deepcopy(snapshot["subscriptions"][0])
        duplicate["subscriptionId"] = duplicate["subscriptionId"].upper()
        duplicate["displayName"] = "Duplicate spelling"
        snapshot["subscriptions"].append(duplicate)
        payload = evaluate_snapshot(snapshot).to_dict()
        self.assertEqual(2, payload["summary"]["subscription_count"])

    def test_renderer_has_one_lazy_implementation_per_view(self) -> None:
        application = (ROOT / "aixsec" / "reporting" / "app.js").read_text(
            encoding="utf-8"
        )
        for function_name in (
            "renderFindings",
            "renderMonitoring",
            "renderAccess",
            "renderBudgets",
            "renderInventory",
            "renderReview",
        ):
            self.assertEqual(
                1,
                application.count(f"function {function_name}("),
                function_name,
            )
        self.assertNotIn("subscriptions[0]", application)
        self.assertIn("const distinctSubscriptions", application)
        self.assertIn("aggregate query not run", application)
        self.assertIn("routeOutcome.display_label", application)
        self.assertIn("route table not queried", application)
        self.assertIn("route rows unavailable", application)
        self.assertIn("Rule inventory:", application)
        self.assertIn("Retained rule count:", application)
        self.assertIn("Enabled state:", application)
        self.assertIn("Not reported", application)
        self.assertNotIn(
            "successful query · no exact source/category row",
            application,
        )
        self.assertIn('"Azure Activity Log"', application)
        self.assertIn('"Identity logging"', application)
        self.assertIn('"Foundry application observability"', application)
        self.assertIn("Destination evidence:", application)
        self.assertIn("Aggregate query:", application)
        self.assertIn("AppGenAIContent metadata:", application)
        self.assertIn("Required / advertised", application)
        self.assertIn("Confirmed missing", application)
        self.assertIn("Unresolved / not advertised", application)
        self.assertIn(
            "account connection configuration only",
            application,
        )
        self.assertIn('id="blocked-origin"', application)
        self.assertIn("Scanner coverage gap", application)
        self.assertIn("Historical Activity Log", application)
        self.assertIn("Historical sign-in", application)
        self.assertIn("guidanceHtml", application)
        self.assertIn("technicalDetailsHtml", application)
        self.assertIn("Show populated technical fields", application)
        self.assertIn("standard checklist", application)
        self.assertIn("What does the policy do?", application)
        self.assertIn("Broad deny configured", application)
        self.assertIn("Only non-blocking controls found", application)
        self.assertIn("Policy evidence incomplete", application)
        self.assertIn("Deny and Modify overlap", application)
        self.assertNotIn("Deny outcome unresolved", application)
        for state in (
            "CONFIGURED_UNIVERSAL_DENY",
            "CONFIGURED_TARGETED_DENY",
            "CONFIGURED_DENY",
            "CONFIGURED_DENY_ALL_MODELS",
            "CONFIGURED_RESTRICTIVE_DENY",
            "CONFIGURED_TARGETED_OR_CONDITIONAL_DENY",
            "CONFIGURED_TARGETED_OR_CONDITIONAL",
            "CONFIGURED_DENY_EXEMPTIONS_UNREADABLE",
            "DENY_AND_MODIFY_CONFIGURED",
            "DENY_EFFECT_WITH_NO_RESTRICTION",
            "NON_BLOCKING_CONTROL_ONLY",
            "CONFIGURED_NON_BLOCKING",
            "CONFIGURED_NOT_ENFORCED",
            "NO_DENY_EVIDENCE",
            "NO_RESTRICTIVE_DENY_EVIDENCE",
            "NO_EVIDENCE_OPTIONAL_CONTROL",
            "UNKNOWN_PARTIAL_EVIDENCE",
            "UNKNOWN_EFFECT_OVERRIDE",
            "CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT",
            "SUPPORTING_EVIDENCE",
        ):
            self.assertIn(state, application)
        self.assertIn("data-overview-target", application)
        self.assertIn("Overview drill-down:", application)
        self.assertIn('"Historical denial"', application)
        self.assertIn('"recorded activity"', application)
        self.assertIn('"Scanner read denial"', application)
        self.assertIn('"missing visibility"', application)
        self.assertIn("formatUtcTimestamp", application)
        timestamp_body = application.split(
            "const formatUtcTimestamp",
            1,
        )[1].split("const subscriptionFromResourceId", 1)[0]
        self.assertIn('return "Time unavailable"', timestamp_body)
        prepare_print_body = application.split(
            "function preparePrint()",
            1,
        )[1].split("function cleanupPrint()", 1)[0]
        self.assertIn(
            "formatUtcTimestamp(\n      report.metadata.generated_at,",
            prepare_print_body,
        )
        self.assertIn("countedLabel", application)
        self.assertIn("priority-more-closed", application)
        self.assertIn("priority-more-open", application)
        self.assertIn(
            "`Investigate ${priority.control}: ${countedLabel(",
            application,
        )
        overview_body = application.split(
            "function renderOverview()",
            1,
        )[1].split("function filteredFindings", 1)[0]
        for marker in (
            'class="overview-context-bar"',
            'class="overview-section status-briefing"',
            'class="finding-distribution"',
            'class="distribution-legend"',
            'class="brief-facts"',
            'class="overview-section priority-briefing"',
            'class="overview-section resource-summary"',
            'class="overview-section privilege-section"',
            'class="overview-section coverage-section"',
            'class="priority-more"',
        ):
            self.assertIn(marker, overview_body)
        self.assertNotIn('class="metrics"', overview_body)
        self.assertNotIn('class="panel', overview_body)
        self.assertNotIn("warning restricted", overview_body)
        self.assertNotIn("decision-workspace", overview_body)
        self.assertIn("This is not a score", overview_body)
        self.assertIn("REVIEW</strong> needs owner confirmation", overview_body)
        self.assertIn('data-overview-target="findings-all"', overview_body)
        self.assertLess(
            overview_body.index("priority-briefing"),
            overview_body.index("resource-summary"),
        )
        self.assertIn("Monitoring & detections", application)
        self.assertIn("Detection decisions and retained activity", application)
        self.assertIn("Analytics rule inventory", application)
        self.assertIn("Missing values are unknown, not zero failures", application)
        self.assertIn("function openOverviewTarget", application)
        self.assertIn("function resetFindingFilterState", application)
        self.assertIn('target === "findings-all"', application)
        self.assertIn('target === "coverage-gaps"', application)
        self.assertIn('target === "blocked-explicit"', application)
        self.assertIn('target === "inventory-resource-groups"', application)
        self.assertIn('state.inventoryGroupBy = "resource-group"', application)
        self.assertIn("function openPriorityAssets", application)
        self.assertIn("drawerBody.scrollTop = 0;", application)
        self.assertIn("data-priority-assets-index", application)
        self.assertIn(
            "This is the exact asset/scope breakdown used by the Overview count.",
            application,
        )
        self.assertIn("data-overview-label", application)
        self.assertIn("const principalLabel =", application)
        self.assertIn("const principalTypeLabel =", application)
        self.assertIn("accessIdentityFilter", application)
        self.assertIn("Full object ID shown; display name unavailable", application)
        self.assertNotIn("Name unavailable", application)
        self.assertNotIn("unknown-or-unreadable", application)
        self.assertIn("What was checked", application)
        self.assertIn("Concrete result", application)
        self.assertIn("Not checked / why", application)
        self.assertIn("First useful action", application)
        self.assertIn("guidanceContextHtml", application)
        self.assertIn("aggregate query not run", application)
        self.assertIn(
            "completed exact query · 0 events",
            application,
        )
        self.assertIn(
            "data.external_destination === false",
            application,
        )
        self.assertIn(
            "Number.isInteger(row.EventCount)",
            application,
        )
        self.assertIn("legacyBudgetAssessmentId", application)
        self.assertIn("budget.assessment_id", application)
        self.assertIn("itemIndexes[kind]?.get", application)
        self.assertIn("matchesSearch", application)
        self.assertIn('id="finding-review-count"', application)
        self.assertIn("function updateReviewCounts", application)
        self.assertIn("data-review-count-metric", application)
        self.assertIn("function syncReviewControls", application)
        self.assertIn("function applyReviewControlState", application)
        self.assertIn('class="finding-check-target"', application)
        self.assertIn("bindViewButtons(navigation)", application)
        bind_common_body = application.split(
            "function bindCommon(root)",
            1,
        )[1].split("function flatten", 1)[0]
        self.assertNotIn("reviewItems", bind_common_body)
        self.assertNotIn(
            "syncReviewControls(",
            bind_common_body,
        )
        self.assertIn(
            "applyReviewControlState(",
            bind_common_body,
        )
        open_drawer_body = application.split(
            "function openDrawer",
            1,
        )[1].split("function closeDrawer", 1)[0]
        self.assertNotIn(
            "syncReviewControls(",
            open_drawer_body,
        )
        search_body = application.split(
            "const matchesSearch",
            1,
        )[1].split("const itemIndexes", 1)[0]
        self.assertNotIn("String(query", search_body)
        self.assertNotIn("normalizedQuery =", search_body)
        self.assertIn(
            "JSON.stringify(item).toLowerCase()",
            search_body,
        )
        navigation_body = application.split(
            "function renderNavigation()",
            1,
        )[1].split("function bindViewButtons", 1)[0]
        self.assertNotIn(
            'document.querySelectorAll("[data-view]")',
            navigation_body,
        )
        toggle_body = application.split(
            "function toggleReview",
            1,
        )[1].split("function reviewPayload", 1)[0]
        self.assertIn("updateReviewCounts();", toggle_body)
        self.assertNotIn("renderNavigation();", toggle_body)
        close_body = application.split(
            "function closeDrawer",
            1,
        )[1].split("function bindCommon", 1)[0]
        self.assertIn("drawer.inert = true", close_body)
        self.assertIn("drawerOpener.focus()", close_body)
        self.assertIn("focusViewHeading(state.view)", close_body)
        self.assertIn("panel?.focus({ preventScroll: true })", application)
        self.assertIn("row?.focus({ preventScroll: true })", application)
        self.assertIn('aria-labelledby", "drawer-title"', application)
        self.assertIn('aria-current", "page"', application)
        self.assertIn("focusViewHeading", application)
        self.assertIn("Download requested for", application)
        self.assertIn("showManualCopy", application)
        self.assertIn("copied = document.execCommand", application)
        self.assertIn("function preparePrint", application)
        self.assertIn("This printout includes only the visible view", application)
        self.assertIn('class="status-breakdown"', application)
        self.assertIn("Other monitoring findings and evidence gaps", application)
        self.assertIn("Finding records, not event counts", application)
        self.assertIn('return state.scopes.size', application)
        self.assertIn('"All scopes"', application)
        self.assertIn("Select all subscriptions", application)
        self.assertIn("Use all scopes", application)
        self.assertIn("findingFilterTokens", application)
        self.assertIn("updateFindingFilterUi", application)
        self.assertIn("bindScopePickerDismissal", application)
        self.assertIn('event.key !== "Escape"', application)
        self.assertIn("document.querySelector(focusSelector)?.focus()", application)
        self.assertIn(
            "including inherited findings; unlinked findings are excluded",
            application,
        )
        self.assertIn("data-remove-filter", application)
        self.assertIn("Required / advertised", application)
        chip_handler = application.split(
            'root.querySelectorAll("[data-chip-key]")',
            1,
        )[1].split('root.querySelectorAll("[data-export-filtered]")', 1)[0]
        self.assertIn("renderFindingResults();", chip_handler)
        self.assertNotIn("renderFindings();", chip_handler)
        self.assertNotIn(
            'finding.control === "Security logging" && finding.resource_id',
            application,
        )
        findings_body = application.split(
            "function renderFindings()",
            1,
        )[1].split("function updateFindingFilterUi", 1)[0]
        self.assertNotIn(
            'bindCommon(document.getElementById("view-findings"))',
            findings_body,
        )
        self.assertIn(
            '.querySelector(".overview-context")',
            findings_body,
        )
        self.assertIn(
            "`${subscription.displayName} ${subscription.subscriptionId}`",
            application,
        )
        init_body = application.split("function init()", 1)[1]
        self.assertNotIn("renderFindings();", init_body)
        self.assertIn(
            'setView("overview", { focusHeading: false, scroll: false })',
            init_body,
        )
        template = (ROOT / "aixsec" / "reporting" / "template.html").read_text(
            encoding="utf-8"
        )
        responsive_rule = template.split(
            "@media (max-width: 1100px)",
            1,
        )[1].split("@media (max-width: 760px)", 1)[0]
        self.assertIn(
            ".cards,\n  .route-grid { grid-template-columns: minmax(0, 1fr); }",
            responsive_rule,
        )
        self.assertNotIn("@media (max-width: 1200px)", template)
        self.assertNotIn(".priority-row > :nth-child", template)
        self.assertIn(
            ".priority-row > .priority-action,",
            template,
        )
        self.assertIn(
            ".subscription-option.selected code { color: var(--muted); }",
            template,
        )
        self.assertIn("(pointer: coarse)", template)
        self.assertIn("@media (prefers-reduced-motion: reduce)", template)
        self.assertIn(".view.active { display: block !important;", template)
        self.assertIn(".print-context { display: block;", template)
        self.assertEqual(1, template.count("@media print"))
        self.assertNotIn('[aria-selected="true"]', template)
        self.assertIn(".HIGH{color:var(--high)}", template)
        self.assertIn(
            ".subscription-option.selected{background:var(--selection-bg);",
            template,
        )
        self.assertIn(".metric span,", template)
        self.assertIn(".metric.fail strong,", template)
        self.assertIn(".finding-check-target {", template)
        self.assertIn(".subscription-option:hover code,", template)
        self.assertIn("--focus-ring: var(--accent);", template)
        self.assertIn(
            ".metric-link { border: 0; background: transparent;",
            template,
        )
        self.assertIn(".finding-distribution {", template)
        self.assertIn(".brief-facts {", template)
        self.assertIn(".overview-total-link {", template)
        self.assertIn(".overview-fact-main {", template)
        self.assertIn(".priority-row { display: grid;", template)
        self.assertIn(".overview-section {", template)
        self.assertIn(".directional-link:focus-visible,", template)
        self.assertNotIn("gap-inline", template)
        self.assertNotIn(".overview-lead {", template)
        self.assertNotIn(".decision-metrics {", template)
        self.assertNotIn(".overview-scope-summary {", template)
        self.assertNotIn(".priority{grid-template-columns:", template)
        self.assertIn(
            ".priority-more:not([open]) > :not(summary) { display: block !important; }",
            template,
        )
        self.assertIn(
            ".priority-more::details-content { content-visibility: visible !important;",
            template,
        )
        self.assertIn(
            ".distribution-segment { background: #555 !important;",
            template,
        )
        self.assertIn(".status-guidance strong,", template)
        self.assertIn(".overview-section .count-link,", template)
        self.assertIn(
            ".resource-summary .count-link,\n  .resource-summary .copy-id { color: #111 !important; }",
            template,
        )

    def test_budget_assessment_ids_are_scoped_and_collision_safe(self) -> None:
        rows = _with_budget_assessment_ids(
            [
                {
                    "kind": "budget-coverage",
                    "name": "No budget observed",
                    "subscription_id": "sub-a",
                    "scope": "/subscriptions/sub-a",
                },
                {
                    "kind": "budget-coverage",
                    "name": "No budget observed",
                    "subscription_id": "sub-b",
                    "scope": "/subscriptions/sub-b",
                },
                {
                    "kind": "cost-anomaly",
                    "name": "No anomaly observed",
                    "scope": "/subscriptions/sub-a",
                },
                {
                    "kind": "cost-anomaly",
                    "name": "No anomaly observed",
                    "scope": "/subscriptions/sub-a",
                },
                {
                    "assessment_id": "provided-stable-id",
                    "kind": "budget",
                    "name": "Named budget",
                    "scope": "/subscriptions/sub-a",
                },
                {
                    "assessment_id": (
                        "legacy-budget:budget-coverage:"
                        "/subscriptions/sub-c:no budget observed"
                    ),
                    "assessment_identity_source": (
                        "legacy-scoped-fallback"
                    ),
                    "kind": "budget-coverage",
                    "name": "No budget observed",
                    "scope": "/subscriptions/sub-c",
                },
            ]
        )
        self.assertNotEqual(rows[0]["assessment_id"], rows[1]["assessment_id"])
        self.assertIn("/subscriptions/sub-a", rows[0]["assessment_id"])
        self.assertIn("/subscriptions/sub-b", rows[1]["assessment_id"])
        self.assertNotEqual(rows[2]["assessment_id"], rows[3]["assessment_id"])
        self.assertTrue(rows[3]["assessment_identity_collision"])
        self.assertEqual("provided-stable-id", rows[4]["assessment_id"])
        self.assertNotIn("assessment_identity_source", rows[4])
        self.assertEqual(
            "legacy-scoped-fallback",
            rows[5]["assessment_identity_source"],
        )

    def test_landing_zone_export_preserves_authoritative_mapping(self) -> None:
        authoritative = {
            "area_id": "governance",
            "included_controls": ["AI policy guardrails"],
            "finding_ids": ["finding-a"],
            "finding_count": 1,
            "status_counts": {
                "PASS": 0,
                "FAIL": 0,
                "REVIEW": 1,
                "UNKNOWN": 0,
                "NOT_APPLICABLE": 0,
            },
        }
        finding = {
            "finding_id": "finding-b",
            "control": "AI policy guardrails",
            "status": "FAIL",
        }
        normalized = _with_landing_zone_findings(
            [authoritative],
            [finding],
        )
        self.assertEqual([authoritative], normalized)

        legacy = _with_landing_zone_findings(
            [
                {
                    "area_id": "governance",
                    "included_controls": [
                        "AI policy guardrails"
                    ],
                }
            ],
            [finding, finding],
        )[0]
        self.assertEqual(["finding-b"], legacy["finding_ids"])
        self.assertEqual(1, legacy["finding_count"])
        self.assertEqual({"FAIL": 1}, legacy["status_counts"])

    def test_offline_bundle_contains_all_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            paths = run_fixture_scan(
                FIXTURE,
                Path(temporary),
                create_zip=True,
                progress=ProgressReporter(),
            )
            for path in paths.values():
                self.assertTrue(path.exists(), path)
            with zipfile.ZipFile(paths["zip"]) as archive:
                self.assertEqual(
                    {
                        "index.html",
                        "report.json",
                        "findings.csv",
                        "inventory.csv",
                        "subscriptions.csv",
                        "budgets.csv",
                        "access-reviews.csv",
                        "blocked-access.csv",
                        "policy-decisions.csv",
                        "coverage.csv",
                        "landing-zone.csv",
                    },
                    set(archive.namelist()),
                )
            html = paths["html"].read_text(encoding="utf-8")
            blocked_header = paths["access_events_csv"].read_text(
                encoding="utf-8"
            ).splitlines()[0]
            self.assertIn("origin", blocked_header.split(","))
            findings_header = paths["findings_csv"].read_text(
                encoding="utf-8"
            ).splitlines()[0]
            self.assertIn(
                "guidance_disposition",
                findings_header.lstrip("\ufeff").split(","),
            )
            self.assertIn(
                "guidance_next_steps",
                findings_header.lstrip("\ufeff").split(","),
            )
            access_header = paths["access_csv"].read_text(
                encoding="utf-8"
            ).splitlines()[0].lstrip("\ufeff").split(",")
            for column in (
                "principal_label",
                "principal_type_label",
                "principal_subtype",
                "identity_source",
                "identity_lookup_state",
                "identity_lookup_note",
            ):
                self.assertIn(column, access_header)
            for column in (
                "guidance_what_was_checked",
                "guidance_concrete_result",
                "guidance_what_was_not_checked",
                "guidance_consequence",
                "guidance_first_action",
                "guidance_closure_evidence",
                "guidance_evidence_state",
                "guidance_evidence_context",
            ):
                self.assertIn(
                    column,
                    findings_header.lstrip("\ufeff").split(","),
                )
            payload = json.loads(
                paths["json"].read_text(encoding="utf-8")
            )
            with paths["findings_csv"].open(
                encoding="utf-8-sig",
                newline="",
            ) as findings_file:
                findings_rows = list(
                    csv.DictReader(findings_file)
                )
            foundry_route_json = next(
                item
                for item in payload["findings"]
                if item["control"] == "Sentinel ingestion"
                and item["title"].endswith("foundry-private")
            )
            foundry_route_csv = next(
                item
                for item in findings_rows
                if item["finding_id"]
                == foundry_route_json["finding_id"]
            )
            self.assertEqual(
                foundry_route_json["guidance"][
                    "concrete_result"
                ],
                foundry_route_csv[
                    "guidance_concrete_result"
                ],
            )
            self.assertIn(
                "Audit: 120 event(s)",
                foundry_route_csv[
                    "guidance_concrete_result"
                ],
            )
            for finding in payload["findings"]:
                row = next(
                    item
                    for item in findings_rows
                    if item["finding_id"]
                    == finding["finding_id"]
                )
                self.assertEqual(
                    finding["recommendation"],
                    row["recommendation"],
                )
                self.assertEqual(
                    finding["guidance"]["first_action"],
                    row["guidance_first_action"],
                )
                self.assertEqual(
                    finding["recommendation"],
                    row["guidance_first_action"],
                )
                self.assertEqual(
                    finding["guidance"]["next_steps"][0],
                    row["guidance_next_steps"].split(
                        " | ",
                        1,
                    )[0],
                )
                self.assertEqual(
                    finding["guidance"]["closure_evidence"],
                    row["guidance_closure_evidence"],
                )
            with paths["budgets_csv"].open(
                encoding="utf-8-sig",
                newline="",
            ) as budget_file:
                budget_rows = list(
                    csv.DictReader(
                        budget_file,
                    )
                )
            self.assertTrue(budget_rows)
            self.assertTrue(
                all(row["assessment_id"] for row in budget_rows)
            )
            for column in (
                "budget_id",
                "action_id",
                "schedule_state",
            ):
                self.assertIn(column, budget_rows[0])
            self.assertEqual(
                {
                    item["assessment_id"]
                    for item in payload["budget_assessments"]
                },
                {row["assessment_id"] for row in budget_rows},
            )
            self.assertNotIn("<script src=", html)
            self.assertIn("Synthetic demonstration", html)
            self.assertIn("SYNTHETIC-AI-Production", html)
            self.assertIn("Priority actions", html)
            self.assertIn("Budgets and anomaly alerts", html)
            self.assertIn("CAF Landing Zone", html)
            self.assertIn('id="reset-filters"', html)
            self.assertIn('class="filter-shell"', html)
            self.assertIn('id="finding-match-summary"', html)
            self.assertIn('id="finding-active-filters"', html)
            self.assertIn("All scopes", html)
            self.assertIn("Select all subscriptions", html)
            self.assertIn(
                "including inherited findings; unlinked findings are excluded",
                html,
            )
            self.assertIn("Select all matches", html)
            self.assertIn("Policies / guardrails", html)
            self.assertIn("Blocked / unreadable", html)
            self.assertIn("Resources in scope", html)
            self.assertIn('id="inventory-family"', html)
            self.assertIn('id="inventory-group-by"', html)
            self.assertIn('data-export-inventory="json"', html)
            self.assertIn("No direct findings — not a pass", html)
            self.assertIn(
                ".map((item) => inventoryResourceGroupKey(item))",
                html,
            )
            self.assertIn("policy-select-all", html)
            self.assertIn("blocked-select-all", html)
            self.assertIn('kind === "policy"', html)
            self.assertIn('kind === "access-event"', html)
            self.assertIn('state.blockedScope === "shared"', html)
            self.assertIn("function pageData", html)
            self.assertIn("@media(max-width:760px)", html)
            self.assertTrue(payload["resource_summary"])
            for item in payload["landing_zone_alignment"]:
                self.assertEqual(
                    item["finding_count"],
                    len(item["finding_ids"]),
                )
                self.assertEqual(
                    len(item["finding_ids"]),
                    len(set(item["finding_ids"])),
                )
                self.assertEqual(
                    item["finding_count"],
                    sum(item["status_counts"].values()),
                )
            governance = next(
                item
                for item in payload["landing_zone_alignment"]
                if item["area_id"] == "governance"
            )
            self.assertGreater(governance["finding_count"], 0)
            self.assertTrue(
                any(
                    item.get("resource_family") == "API Management"
                    for item in payload["inventory"]
                )
            )
            linked_finding_ids = {
                finding_id
                for item in payload["inventory"]
                for finding_id in item.get("related_finding_ids", [])
            }
            self.assertEqual(43, len(linked_finding_ids))
            self.assertEqual(
                61,
                len(payload["findings"]) - len(linked_finding_ids),
            )
            gateway_priority = next(
                item
                for item in payload["priorities"]
                if item["control"] == "AI gateway ingress"
            )
            self.assertEqual(1, len(gateway_priority["finding_ids"]))
            serialized = json.dumps(payload)
            self.assertNotIn('"serviceUrl"', serialized)
            self.assertNotIn('"backend-id"', serialized)
            self.assertNotIn("<set-backend-service", serialized)
            self.assertIn(
                "--include-apim-policy-routing",
                serialized,
            )
            self.assertNotIn(
                "foundry-private.services.ai.azure.com",
                serialized,
            )
            self.assertNotIn("InstrumentationKey", serialized)
            self.assertNotIn("ConnectionString", serialized)
            self.assertNotIn("sensitive.example", serialized)
            inventory_header = paths["inventory_csv"].read_text(
                encoding="utf-8"
            ).splitlines()[0]
            self.assertIn("resource_family", inventory_header)
            self.assertIn("related_finding_count", inventory_header)
            landing_header = paths["landing_zone_csv"].read_text(
                encoding="utf-8"
            ).splitlines()[0].lstrip("\ufeff").split(",")
            for column in (
                "area_id",
                "classification",
                "included_controls",
                "explicitly_excluded_controls",
                "unmapped_automated_controls",
                "finding_ids",
            ):
                self.assertIn(column, landing_header)
            access_header = paths["access_csv"].read_text(
                encoding="utf-8"
            ).splitlines()[0].lstrip("\ufeff").split(",")
            for column in (
                "active_assignment_count",
                "eligible_assignment_count",
                "active_assignment_observed",
                "pim_eligibility_observed",
                "pim_active_schedule_observed",
                "pim_duration_state",
                "pim_evidence_complete",
                "pim_policy_indicators",
            ):
                self.assertIn(column, access_header)

    def test_html_escapes_script_termination(self) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot["subscriptions"][0]["displayName"] = "</script><script>alert(1)</script>"
        report = evaluate_snapshot(snapshot)
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_bundle(report, Path(temporary), create_zip=False)
            html = paths["html"].read_text(encoding="utf-8")
            self.assertNotIn("</script><script>alert(1)</script>", html)
            self.assertIn("\\u003c/script\\u003e", html)

    def test_csv_prefixes_formula_like_resource_names(self) -> None:
        snapshot = load_fixture(FIXTURE)
        snapshot["resources"][0]["name"] = "=HYPERLINK(\"https://attacker.example\")"
        report = evaluate_snapshot(snapshot)
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_bundle(report, Path(temporary), create_zip=False)
            inventory_csv = paths["inventory_csv"].read_text(encoding="utf-8-sig")
            self.assertIn("'=HYPERLINK", inventory_csv)


if __name__ == "__main__":
    unittest.main()
