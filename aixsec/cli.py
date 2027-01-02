from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .collection.azure import CollectionFatalError, DEFAULT_WORKERS
from .progress import ProgressReporter
from .scanner import run_fixture_scan, run_live_scan
from .collection.transport import AzureCliError, AzureRequestError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aixsec",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Read-only Azure AI security posture scanner for Azure Cloud Shell, Bash, "
            "and Windows PowerShell. "
            "With no scope arguments it scans every accessible ENABLED subscription "
            "in the active Azure CLI tenant without changing the active subscription."
        ),
        epilog="""Prerequisites
  Offline help/demo: Python 3.9 or newer only; no pip packages or Azure login.
  Live scan: Python 3.9+ and Azure CLI signed in to the intended tenant.
          Typical live baseline: Reader (or narrower equivalent reads) on assessed
          starting and automatically linked subscriptions.
          Workspace evidence: Log Analytics Data Reader plus approved workspace/table/
          export/metrics metadata reads. Broader Log Analytics Reader is optional.
          Microsoft Graph identity evidence is separate and optional, reuses the current
          Azure CLI tenant/session, and never starts another login; use --skip-graph.
          Owner, Contributor, and Global Administrator are not prerequisites or proof
          that a specific Graph report returned evidence.
  Azure Cloud Shell normally already includes Python and Azure CLI.

Windows PowerShell setup with WinGet (then reopen the terminal)
  winget install --id Python.Python.3.13 --exact
  winget install --id Git.Git --exact
  winget install --id Microsoft.AzureCLI --exact
  python --version
  git --version
  az version
  az login
  az account show

Launch examples from the repository root
  Bash / Cloud Shell Bash: ./run.sh --demo --output "./demo output"
  Cloud Shell PowerShell:  ./run.ps1 --help
  Windows PowerShell:      .\\run.ps1 --demo --output ".\\demo output"
  Windows opt-out:         .\\run.ps1 --no-open
  Python directly:         python3 -m aixsec --help

The launchers validate a working Python before starting AIxSec. They never install
software, sign in, change execution policy, switch tenant/subscription, or broaden scope.
Interactive Windows PowerShell opens the completed local HTML in the default browser;
Cloud Shell, redirected/CI/noninteractive runs, failures, and --no-open never auto-open.""",
    )
    parser.add_argument(
        "--subscription",
        action="append",
        default=[],
        help=(
            "Subscription ID or display name to scan. Repeat or use comma-separated "
            "values. Omit to scan all accessible enabled subscriptions in the active tenant. "
            "Explicit scans automatically include accessible enabled same-tenant subscriptions "
            "reached by enabled diagnostic-log workspace routes."
        ),
    )
    parser.add_argument(
        "--tenant-id",
        help=(
            "Expected tenant ID. It must already be the active Azure CLI tenant; "
            "AIxSec never switches tenants silently."
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Output directory. Defaults to ./aixsec-output-<UTC timestamp>.",
    )
    parser.add_argument(
        "--lookback-days",
        type=int,
        default=30,
        help=(
            "Telemetry and export-metric lookback in days for Activity Log, aggregate "
            "workspace evidence, and privileged sign-ins (default: 30)."
        ),
    )
    parser.add_argument(
        "--request-timeout",
        type=int,
        default=45,
        help="Per-request timeout in seconds (default: 45).",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=5,
        help="Retries for HTTP 429/5xx/network failures; Retry-After is honored (default: 5).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=(
            "Concurrent live-collection workers for independent Azure reads "
            f"(default: {DEFAULT_WORKERS}; use 1 for serial collection)."
        ),
    )
    parser.add_argument(
        "--skip-graph",
        action="store_true",
        help=(
            "Skip Microsoft Graph identity checks. The report records identity controls "
            "as UNKNOWN rather than passing."
        ),
    )
    parser.add_argument(
        "--include-apim-policy-routing",
        action="store_true",
        help=(
            "Opt in to receiving APIM service/API/operation policy XML so AIxSec "
            "can extract static set-backend-service route candidates and scoped AI control indicators. Bodies are "
            "parsed in memory and discarded; expressions, product/workspace policies, "
            "and fragments remain unresolved."
        ),
    )
    parser.add_argument(
        "--fixture",
        type=Path,
        help="Run entirely offline from a JSON fixture instead of accessing Azure.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Generate the explicitly synthetic demonstration report without Azure access.",
    )
    parser.add_argument(
        "--no-zip",
        action="store_true",
        help="Do not create the ZIP bundle; HTML, JSON, and CSV files are still written.",
    )
    parser.add_argument(
        "--no-open",
        action="store_true",
        help=(
            "Do not automatically open index.html after a successful interactive "
            "Windows PowerShell run."
        ),
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress stderr progress checkpoints and interactive progress bars.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.fixture and args.demo:
        parser.error("--fixture and --demo cannot be used together")
    if args.lookback_days <= 0:
        parser.error("--lookback-days must be positive")
    if args.request_timeout <= 0:
        parser.error("--request-timeout must be positive")
    if args.max_retries < 0:
        parser.error("--max-retries cannot be negative")
    if args.workers <= 0:
        parser.error("--workers must be positive")

    output = args.output or Path(
        "aixsec-output-"
        + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%SZ")
    )
    progress = ProgressReporter(enabled=not args.quiet)
    subscriptions = _split_subscriptions(args.subscription)
    if args.subscription and not subscriptions:
        parser.error(
            "--subscription was supplied but contained no subscription ID or display name"
        )

    try:
        if args.demo:
            fixture = _repository_root() / "samples" / "synthetic-input.json"
            progress.emit("Demo mode selected; no Azure command or API call will run")
            paths = run_fixture_scan(
                fixture,
                output,
                create_zip=not args.no_zip,
                progress=progress,
            )
        elif args.fixture:
            progress.emit("Offline fixture mode selected; no Azure command or API call will run")
            paths = run_fixture_scan(
                args.fixture,
                output,
                create_zip=not args.no_zip,
                progress=progress,
            )
        else:
            progress.emit(
                "Live read-only mode selected; no Azure configuration change will be attempted"
            )
            paths = run_live_scan(
                output,
                subscriptions=subscriptions or None,
                tenant_id=args.tenant_id,
                lookback_days=args.lookback_days,
                request_timeout=args.request_timeout,
                max_retries=args.max_retries,
                workers=args.workers,
                include_graph=not args.skip_graph,
                include_apim_policy_routing=(
                    args.include_apim_policy_routing
                ),
                create_zip=not args.no_zip,
                progress=progress,
            )
    except (
        AzureCliError,
        AzureRequestError,
        CollectionFatalError,
        OSError,
        ValueError,
    ) as exc:
        print(f"AIxSec failed: {exc}", file=sys.stderr, flush=True)
        return 2
    finally:
        progress.close()

    print("AIxSec report generated:", flush=True)
    for label, path in paths.items():
        print(f"  {label}: {path.resolve()}", flush=True)
    if _should_auto_open_report(args.no_open):
        try:
            _open_report(paths["html"])
            print("Opened the offline HTML report in the default browser.", flush=True)
        except OSError as exc:
            print(
                f"AIxSec report was generated, but the browser could not be opened: {exc}",
                file=sys.stderr,
                flush=True,
            )
    return 0


def _split_subscriptions(values: list[str]) -> list[str]:
    result: list[str] = []
    for value in values:
        for item in value.split(","):
            stripped = item.strip()
            if stripped and stripped not in result:
                result.append(stripped)
    return result


def _repository_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _should_auto_open_report(
    no_open: bool,
    *,
    platform: str | None = None,
    environment: dict[str, str] | None = None,
    stdin: object | None = None,
    stdout: object | None = None,
) -> bool:
    if no_open:
        return False
    current_platform = platform if platform is not None else sys.platform
    current_environment = (
        environment if environment is not None else os.environ
    )
    current_stdin = stdin if stdin is not None else sys.stdin
    current_stdout = stdout if stdout is not None else sys.stdout
    unattended = any(
        str(current_environment.get(name, "")).lower()
        in {"1", "true", "yes"}
        for name in (
            "AIXSEC_UNATTENDED",
            "CI",
            "TF_BUILD",
            "GITHUB_ACTIONS",
        )
    )
    return (
        current_platform == "win32"
        and not unattended
        and current_environment.get("AIXSEC_WINDOWS_POWERSHELL") == "1"
        and bool(getattr(current_stdin, "isatty", lambda: False)())
        and bool(getattr(current_stdout, "isatty", lambda: False)())
    )


def _open_report(path: Path) -> None:
    opener = getattr(os, "startfile", None)
    if opener is None:
        raise OSError("the local Windows shell opener is unavailable")
    opener(str(path.resolve()))
