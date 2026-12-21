import contextlib
import inspect
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aixsec.cli import _open_report, _should_auto_open_report, build_parser, main
from aixsec.collection.azure import LiveAzureCollector
from aixsec.collection.transport import CloudProfile, PagedResult
from aixsec.progress import ProgressReporter
from aixsec.scanner import run_live_scan


TENANT_ID = "00000000-0000-0000-0000-000000000001"


class _FakeCli:
    def run_json(self, arguments):
        if arguments == ["account", "show"]:
            return {"tenantId": TENANT_ID, "tenantDisplayName": "Example directory"}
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

    def _collect_inventory(self, subscription_ids, *, merge=False):
        self.observed_subscription_ids = list(subscription_ids)

    def _collect_linked_route_diagnostics(self, subscription_ids):
        return None

    def _collect_rbac(self):
        return None

    def _collect_foundry_observability(self, subscription_ids):
        return None

    def _collect_entra_diagnostics(self):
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
    def test_worker_count_is_positive_and_documented(self):
        help_text = build_parser().format_help()
        self.assertIn("--workers WORKERS", help_text)
        self.assertIn("use 1 for serial", help_text)
        self.assertIn("default: 16", help_text)
        self.assertIn("Typical live baseline: Reader", help_text)
        self.assertIn("Log Analytics Data Reader", help_text)
        self.assertIn("Microsoft Graph identity evidence is separate", help_text)
        self.assertIn("--include-apim-policy-routing", help_text)
        with self.assertRaises(SystemExit) as raised:
            main(["--workers", "0"])
        self.assertEqual(2, raised.exception.code)
        self.assertEqual(
            16,
            inspect.signature(run_live_scan).parameters["workers"].default,
        )
        self.assertEqual(
            16,
            inspect.signature(LiveAzureCollector).parameters[
                "workers"
            ].default,
        )
        self.assertEqual(16, build_parser().parse_args([]).workers)
        self.assertFalse(
            build_parser().parse_args([]).include_apim_policy_routing
        )
        self.assertTrue(
            build_parser()
            .parse_args(["--include-apim-policy-routing"])
            .include_apim_policy_routing
        )
        self.assertFalse(
            inspect.signature(run_live_scan).parameters[
                "include_apim_policy_routing"
            ].default
        )
        self.assertFalse(
            inspect.signature(LiveAzureCollector).parameters[
                "include_apim_policy_routing"
            ].default
        )

    def test_no_selector_flows_to_collector_as_all_enabled_subscriptions(self):
        progress_stream = io.StringIO()
        collector = _SubscriptionOnlyCollector(
            cli=_FakeCli(),
            progress=ProgressReporter(stream=progress_stream),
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
            self.assertEqual(report["tenant_display"]["name"], "Example directory")
            self.assertIn(
                "Confirming readable subscription scope: started "
                "(workers=1)",
                progress_stream.getvalue(),
            )

    def test_blank_explicit_selector_aborts_before_live_scan(self):
        with patch("aixsec.cli.run_live_scan") as run_live_scan:
            with self.assertRaises(SystemExit) as raised:
                main(["--subscription", " , "])
        self.assertEqual(2, raised.exception.code)
        run_live_scan.assert_not_called()

    def test_windows_powershell_auto_open_requires_marker_and_tty(self):
        class _Tty:
            @staticmethod
            def isatty():
                return True

        class _NotTty:
            @staticmethod
            def isatty():
                return False

        self.assertTrue(
            _should_auto_open_report(
                False,
                platform="win32",
                environment={"AIXSEC_WINDOWS_POWERSHELL": "1"},
                stdin=_Tty(),
                stdout=_Tty(),
            )
        )
        self.assertFalse(
            _should_auto_open_report(
                True,
                platform="win32",
                environment={"AIXSEC_WINDOWS_POWERSHELL": "1"},
                stdin=_Tty(),
                stdout=_Tty(),
            )
        )
        self.assertFalse(
            _should_auto_open_report(
                False,
                platform="linux",
                environment={"AIXSEC_WINDOWS_POWERSHELL": "1"},
                stdin=_Tty(),
                stdout=_Tty(),
            )
        )
        self.assertFalse(
            _should_auto_open_report(
                False,
                platform="win32",
                environment={"AIXSEC_WINDOWS_POWERSHELL": "1"},
                stdin=_NotTty(),
                stdout=_Tty(),
            )
        )
        self.assertFalse(
            _should_auto_open_report(
                False,
                platform="win32",
                environment={},
                stdin=_Tty(),
                stdout=_Tty(),
            )
        )
        self.assertFalse(
            _should_auto_open_report(
                False,
                platform="win32",
                environment={
                    "AIXSEC_WINDOWS_POWERSHELL": "1",
                    "CI": "true",
                },
                stdin=_Tty(),
                stdout=_Tty(),
            )
        )

    def test_report_opener_uses_resolved_local_path_with_spaces(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "report output" / "index.html"
            report.parent.mkdir()
            report.write_text("synthetic", encoding="utf-8")
            with patch("aixsec.cli.os.startfile", create=True) as startfile:
                _open_report(report)
            startfile.assert_called_once_with(str(report.resolve()))

    def test_opener_failure_does_not_change_successful_scan_exit(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "index.html"
            report.write_text("synthetic", encoding="utf-8")
            output = io.StringIO()
            error = io.StringIO()
            with (
                patch(
                    "aixsec.cli.run_fixture_scan",
                    return_value={"html": report},
                ),
                patch(
                    "aixsec.cli._should_auto_open_report",
                    return_value=True,
                ),
                patch(
                    "aixsec.cli._open_report",
                    side_effect=OSError("synthetic opener failure"),
                ),
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(error),
            ):
                result = main(["--demo"])
        self.assertEqual(0, result)
        self.assertIn("report generated", output.getvalue().lower())
        self.assertIn("browser could not be opened", error.getvalue())

    def test_quiet_keeps_stdout_result_and_suppresses_stderr_progress(
        self,
    ):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "index.html"
            report.write_text("synthetic", encoding="utf-8")
            output = io.StringIO()
            error = io.StringIO()

            def fake_fixture_scan(
                fixture,
                output_directory,
                *,
                create_zip,
                progress,
            ):
                with progress.phase("synthetic phase", workers=1):
                    progress.start_batch(
                        "synthetic reads",
                        1,
                        workers=1,
                    )
                    progress.advance_batch(succeeded=False)
                    progress.finish_batch()
                return {"html": report}

            with (
                patch(
                    "aixsec.cli.run_fixture_scan",
                    side_effect=fake_fixture_scan,
                ),
                patch(
                    "aixsec.cli._should_auto_open_report",
                    return_value=False,
                ),
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(error),
            ):
                result = main(["--demo", "--quiet"])
        self.assertEqual(0, result)
        self.assertIn("AIxSec report generated:", output.getvalue())
        self.assertEqual("", error.getvalue())


if __name__ == "__main__":
    unittest.main()
