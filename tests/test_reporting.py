import copy
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from aixsec.evaluate import evaluate_snapshot
from aixsec.progress import ProgressReporter
from aixsec.reporting import write_bundle
from aixsec.scanner import load_fixture, run_fixture_scan


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "samples" / "synthetic-input.json"


class ReportingTests(unittest.TestCase):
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
        self.assertIn('\"not measured\"', application)
        self.assertIn(
            "`${subscription.displayName} ${subscription.subscriptionId}`",
            application,
        )
        init_body = application.split("function init()", 1)[1]
        self.assertNotIn("renderFindings();", init_body)
        self.assertIn('setView("overview")', init_body)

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
            self.assertNotIn("<script src=", html)
            self.assertIn("Synthetic demonstration", html)
            self.assertIn("SYNTHETIC-AI-Production", html)
            self.assertIn("Prioritized actions", html)
            self.assertIn("Budgets and anomaly alerts", html)
            self.assertIn("CAF Landing Zone", html)
            self.assertIn('id="reset-filters"', html)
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
            payload = json.loads(paths["json"].read_text(encoding="utf-8"))
            self.assertTrue(payload["resource_summary"])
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
            self.assertEqual(40, len(linked_finding_ids))
            self.assertEqual(
                57,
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
            self.assertNotIn(
                "foundry-private.services.ai.azure.com",
                serialized,
            )
            inventory_header = paths["inventory_csv"].read_text(
                encoding="utf-8"
            ).splitlines()[0]
            self.assertIn("resource_family", inventory_header)
            self.assertIn("related_finding_count", inventory_header)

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
