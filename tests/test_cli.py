import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aixsec.cli import main
from aixsec.collection.azure import LiveAzureCollector
from aixsec.collection.transport import CloudProfile, PagedResult
from aixsec.progress import ProgressReporter


TENANT_ID = "00000000-0000-0000-0000-000000000001"


class _FakeCli:
    def run_json(self, arguments):
        if arguments == ["account", "show"]:
            return {"tenantId": TENANT_ID}
        if arguments == ["account", "list", "--all"]:
            return [
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "name": "First",
                    "state": "Enabled",
                    "tenantId": TENANT_ID,
                },
                {
                    "id": "22222222-2222-2222-2222-222222222222",
                    "name": "Second",
                    "state": "Enabled",
                    "tenantId": TENANT_ID,
                },
                {
                    "id": "33333333-3333-3333-3333-333333333333",
                    "name": "Disabled",
                    "state": "Disabled",
                    "tenantId": TENANT_ID,
                },
            ]
        raise AssertionError(f"Unexpected Azure CLI call: {arguments}")

    def active_cloud(self):
        return CloudProfile(
            name="AzureCloud",
            resource_manager="https://management.azure.com",
            graph_endpoint="https://graph.microsoft.com",
            graph_resource="https://graph.microsoft.com",
            log_analytics_endpoint="https://api.loganalytics.io",
            log_analytics_resource="https://api.loganalytics.io",
        )


class _SubscriptionOnlyCollector(LiveAzureCollector):
    def _paged(self, component, scope, url, **kwargs):
        if component != "ARM Subscription Visibility":
            raise AssertionError(f"Unexpected paged Azure call: {component}")
        return PagedResult(
            items=[
                {
                    "subscriptionId": "11111111-1111-1111-1111-111111111111",
                    "displayName": "First",
                    "state": "Enabled",
                    "tenantId": TENANT_ID,
                },
                {
                    "subscriptionId": "22222222-2222-2222-2222-222222222222",
                    "displayName": "Second",
                    "state": "Enabled",
                    "tenantId": TENANT_ID,
                },
            ],
            pages=1,
            complete=True,
        )

    def _collect_management_groups(self):
        return None

    def _collect_inventory(self, subscription_ids):
        self.observed_subscription_ids = list(subscription_ids)

    def _collect_rbac(self):
        return None

    def _collect_pim(self):
        return None

    def _collect_policy(self):
        return None

    def _collect_cost_monitor_defender(self):
        return None

    def _collect_sentinel(self):
        return None

    def _collect_ai_details(self):
        return None


class CliScopeTests(unittest.TestCase):
    def test_no_selector_flows_to_collector_as_all_enabled_subscriptions(self):
        collector = _SubscriptionOnlyCollector(
            cli=_FakeCli(),
            progress=ProgressReporter(stream=io.StringIO()),
            include_graph=False,
        )
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "report"
            with patch(
                "aixsec.scanner.LiveAzureCollector",
                return_value=collector,
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    result = main(
                        [
                            "--output",
                            str(output),
                            "--no-zip",
                            "--skip-graph",
                        ]
                    )

            self.assertEqual(0, result)
            self.assertFalse(collector.explicit_subscription_scope)
            self.assertEqual(
                [
                    "11111111-1111-1111-1111-111111111111",
                    "22222222-2222-2222-2222-222222222222",
                ],
                collector.observed_subscription_ids,
            )
            report = json.loads(
                (output / "report.json").read_text(encoding="utf-8")
            )
            self.assertEqual(2, len(report["subscriptions"]))

    def test_blank_explicit_selector_aborts_before_live_scan(self):
        with patch("aixsec.cli.run_live_scan") as run_live_scan:
            with self.assertRaises(SystemExit) as raised:
                main(["--subscription", " , "])
        self.assertEqual(2, raised.exception.code)
        run_live_scan.assert_not_called()


if __name__ == "__main__":
    unittest.main()
