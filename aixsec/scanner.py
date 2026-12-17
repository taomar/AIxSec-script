from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .assessment.evaluate import evaluate_snapshot
from .collection.azure import LiveAzureCollector
from .progress import ProgressReporter
from .reporting import write_bundle


def load_fixture(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Fixture root must be a JSON object")
    for required in ("metadata", "subscriptions", "resources"):
        if required not in payload:
            raise ValueError(f"Fixture is missing required field {required!r}")
    payload.setdefault("coverage_gaps", [])
    payload.setdefault("sources", [])
    payload.setdefault("resource_groups", [])
    payload.setdefault("management_groups", [])
    payload.setdefault("subscription_containers", [])
    payload.setdefault("dependencies", [])
    payload.setdefault("role_assignments", [])
    payload.setdefault("role_definitions", {})
    payload.setdefault("pim", {})
    payload.setdefault("policy", {})
    payload.setdefault("cost", {})
    monitor = payload.setdefault("monitor", {})
    monitor.setdefault("entra_diagnostic_settings", None)
    monitor.setdefault("entra_diagnostic_categories", None)
    monitor.setdefault("entra_routes", [])
    payload.setdefault("defender", {})
    ai_details = payload.setdefault("ai_details", {})
    ai_details.setdefault("account_connections", {})
    ai_details.setdefault("project_connections", {})
    ai_details.setdefault("app_insights_components", {})
    ai_details.setdefault("app_insights_links", [])
    ai_details.setdefault("app_insights_connection_issues", [])
    payload.setdefault("apim", {})
    sentinel = payload.setdefault("sentinel", {})
    for key, default in (
        ("workspaces", {}),
        ("routes", []),
        ("onboarding", {}),
        ("data_connectors", {}),
        ("alert_rules", {}),
        ("tables", {}),
        ("ingestion", {}),
        ("entra_ingestion", {}),
        ("app_insights_ingestion", {}),
        ("ingestion_skipped_tables", {}),
        ("health", {}),
        ("data_exports", {}),
        ("export_metrics", {}),
    ):
        sentinel.setdefault(key, default)
    graph = payload.setdefault("graph", {})
    graph.setdefault("registration_report", None)
    return payload


def run_fixture_scan(
    fixture_path: Path,
    output_directory: Path,
    *,
    create_zip: bool,
    progress: ProgressReporter,
) -> dict[str, Path]:
    progress.emit(f"Loading offline fixture {fixture_path}")
    snapshot = load_fixture(fixture_path)
    progress.emit("Evaluating fixture evidence and documented manual boundaries")
    report = evaluate_snapshot(snapshot)
    progress.emit("Writing self-contained HTML, JSON, CSV, and optional ZIP outputs")
    return write_bundle(report, output_directory, create_zip=create_zip)


def run_live_scan(
    output_directory: Path,
    *,
    subscriptions: list[str] | None,
    tenant_id: str | None,
    lookback_days: int,
    request_timeout: int,
    max_retries: int,
    include_graph: bool,
    create_zip: bool,
    progress: ProgressReporter,
    workers: int = 8,
) -> dict[str, Path]:
    collector = LiveAzureCollector(
        progress=progress,
        request_timeout=request_timeout,
        max_retries=max_retries,
        lookback_days=lookback_days,
        workers=workers,
        include_graph=include_graph,
    )
    snapshot = collector.collect(
        subscription_selectors=subscriptions,
        tenant_id=tenant_id,
    )
    progress.emit("Evaluating observed evidence and explicit inference boundaries")
    report = evaluate_snapshot(snapshot)
    progress.emit("Writing self-contained HTML, JSON, CSV, and optional ZIP outputs")
    return write_bundle(report, output_directory, create_zip=create_zip)
