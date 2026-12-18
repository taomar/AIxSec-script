import subprocess
import sys
import tempfile
import unittest
import shutil
from pathlib import Path

import aixsec.collectors as legacy_collectors
import aixsec.models as legacy_models
import aixsec.reporting as reporting
from aixsec.assessment import models
from aixsec.collection import azure


ROOT = Path(__file__).resolve().parents[1]


class PackageLayoutTests(unittest.TestCase):
    def test_compatibility_imports_resolve_to_structured_packages(self) -> None:
        self.assertIs(legacy_collectors.LiveAzureCollector, azure.LiveAzureCollector)
        self.assertIs(legacy_models.ScanReport, models.ScanReport)
        self.assertTrue(callable(reporting.write_bundle))
        self.assertTrue(callable(reporting.render_html))
        self.assertTrue(callable(reporting.render_review_html))

    def test_review_workspace_template_ships_as_package_data(self) -> None:
        from importlib.resources import files

        self.assertTrue(files("aixsec.reporting").joinpath("review.html").is_file())
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('"review.html"', pyproject)

    def test_package_readme_is_linked_from_root(self) -> None:
        package_readme = ROOT / "aixsec" / "README.md"
        root_readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertTrue(package_readme.exists())
        self.assertIn("aixsec/README.md", root_readme)
        self.assertIn(
            "https://github.com/taomar/AIxSec-script/raw/refs/heads/",
            root_readme,
        )
        text = package_readme.read_text(encoding="utf-8")
        self.assertIn("python3 -m aixsec", text)
        self.assertIn("python3 __main__.py", text)
        self.assertIn("--subscription", text)
        self.assertIn("--skip-graph", text)
        self.assertIn("--workers", text)
        self.assertIn("starting scope", text)
        self.assertIn("run.sh", text)
        self.assertIn("run.ps1", text)
        self.assertIn("winget install --id Python.Python.3.13 --exact", text)
        self.assertIn("custom `--output` path is not automatically ignored", text)

    def test_default_report_paths_are_ignored_but_custom_paths_are_not(self) -> None:
        ignored = subprocess.run(
            [
                "git",
                "check-ignore",
                "--no-index",
                "aixsec-output-20261217/report.json",
                "reports/live/index.html",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(0, ignored.returncode, ignored.stderr)
        custom = subprocess.run(
            [
                "git",
                "check-ignore",
                "--no-index",
                "custom-output/report.json",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(1, custom.returncode, custom.stderr)

    def test_documented_help_launch_works_from_repository_root(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "aixsec", "--help"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("Read-only Azure AI security posture scanner", result.stdout)
        self.assertIn("Python 3.9 or newer", result.stdout)
        self.assertIn("winget install --id Microsoft.AzureCLI --exact", result.stdout)
        self.assertIn("--no-open", result.stdout)

    def test_documented_demo_launch_writes_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "demo"
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "aixsec",
                    "--demo",
                    "--output",
                    str(output),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertTrue((output / "index.html").exists())
            self.assertTrue((output / "aixsec-report-bundle.zip").exists())

    def test_documented_package_folder_launch_works(self) -> None:
        result = subprocess.run(
            [sys.executable, "__main__.py", "--help"],
            cwd=ROOT / "aixsec",
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("Read-only Azure AI security posture scanner", result.stdout)

    def test_explicit_empty_subscription_is_rejected_before_any_live_scan(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "must-not-exist"
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "aixsec",
                    "--demo",
                    "--subscription",
                    " , ",
                    "--output",
                    str(output),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(2, result.returncode)
            self.assertIn(
                "contained no subscription ID or display name",
                result.stderr,
            )
            self.assertFalse(output.exists())

    def test_native_launchers_preserve_caller_relative_output_and_spaces(self) -> None:
        bash = shutil.which("bash")
        powershell = shutil.which("pwsh") or shutil.which("powershell")
        self.assertTrue((ROOT / "run.sh").exists())
        self.assertTrue((ROOT / "run.ps1").exists())
        with tempfile.TemporaryDirectory() as temporary:
            caller = Path(temporary)
            if bash:
                result = subprocess.run(
                    [
                        bash,
                        (ROOT / "run.sh").as_posix(),
                        "--demo",
                        "--no-zip",
                        "--subscription",
                        "Synthetic scope one",
                        "--subscription",
                        "Synthetic scope two",
                        "--output",
                        "bash output",
                    ],
                    cwd=caller,
                    check=False,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=60,
                )
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertTrue((caller / "bash output" / "index.html").exists())
            if powershell:
                result = subprocess.run(
                    [
                        powershell,
                        "-NoProfile",
                        "-NonInteractive",
                        "-File",
                        str(ROOT / "run.ps1"),
                        "--demo",
                        "--no-zip",
                        "--subscription",
                        "Synthetic scope one",
                        "--subscription",
                        "Synthetic scope two",
                        "--output",
                        "powershell output",
                    ],
                    cwd=caller,
                    check=False,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=60,
                )
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertNotIn("Opened the offline HTML report", result.stdout)
                self.assertTrue(
                    (caller / "powershell output" / "index.html").exists()
                )

    def test_powershell_launcher_marks_only_interactive_windows_runs(self) -> None:
        script = (ROOT / "run.ps1").read_text(encoding="utf-8")
        self.assertIn("AIXSEC_WINDOWS_POWERSHELL", script)
        self.assertIn("-NonInteractive", script)
        self.assertIn("IsInputRedirected", script)
        self.assertIn("IsOutputRedirected", script)
        self.assertIn("AIXSEC_UNATTENDED", script)
        self.assertIn(
            "Remove-Item Env:AIXSEC_WINDOWS_POWERSHELL",
            script,
        )


if __name__ == "__main__":
    unittest.main()
