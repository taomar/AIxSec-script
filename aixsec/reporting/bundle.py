from __future__ import annotations

import csv
import json
import zipfile
from pathlib import Path
from typing import Any, Iterable

from ..assessment.models import ScanReport
from .html import render_html


def write_bundle(
    report: ScanReport,
    output_directory: Path,
    *,
    create_zip: bool = True,
) -> dict[str, Path]:
    output_directory.mkdir(parents=True, exist_ok=True)
    payload = report.to_dict()
    paths = {
        "html": output_directory / "index.html",
        "json": output_directory / "report.json",
        "findings_csv": output_directory / "findings.csv",
        "inventory_csv": output_directory / "inventory.csv",
        "subscriptions_csv": output_directory / "subscriptions.csv",
        "budgets_csv": output_directory / "budgets.csv",
        "access_csv": output_directory / "access-reviews.csv",
        "access_events_csv": output_directory / "blocked-access.csv",
        "policies_csv": output_directory / "policy-decisions.csv",
        "coverage_csv": output_directory / "coverage.csv",
        "landing_zone_csv": output_directory / "landing-zone.csv",
    }

    paths["json"].write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    _write_findings_csv(paths["findings_csv"], payload["findings"])
    _write_rows_csv(
        paths["inventory_csv"],
        payload["inventory"],
        [
            "id",
            "name",
            "type",
            "kind",
            "location",
            "subscription_name",
            "subscription_id",
            "resource_group",
            "resource_family",
            "classification",
            "classification_claim",
            "boundary",
            "sku",
            "identity",
            "linked_resources",
            "related_finding_count",
            "related_finding_ids",
            "related_status_counts",
            "apim_network",
            "ai_gateway_relationship",
            "identity_ai_resource_ids",
        ],
    )
    _write_rows_csv(
        paths["subscriptions_csv"],
        payload["subscriptions"],
        [
            "subscriptionId",
            "displayName",
            "displayLabel",
            "state",
            "tenantId",
            "visibilitySource",
            "isDefault",
            "managementGroupAncestorsChain",
        ],
    )
    _write_rows_csv(
        paths["budgets_csv"],
        payload["budget_assessments"],
        [
            "kind",
            "name",
            "status",
            "severity",
            "subscription_name",
            "subscription_id",
            "scope",
            "amount",
            "currency",
            "current_spend",
            "utilization_percent",
            "time_grain",
            "start_date",
            "end_date",
            "time_state",
            "actual_threshold_present",
            "forecast_threshold_present",
            "configured",
            "threshold_crossed_or_fired",
            "fired_evidence_state",
            "delivery_verified",
            "filters",
            "notifications",
            "reasons",
            "action",
            "verify",
        ],
    )
    _write_access_csv(paths["access_csv"], payload["access_reviews"])
    _write_rows_csv(
        paths["access_events_csv"],
        payload["access_events"],
        [
            "event_id",
            "origin",
            "category",
            "evidence_kind",
            "subscription_name",
            "subscription_id",
            "scope",
            "source",
            "operation",
            "observed_at",
            "actor",
            "correlation_id",
            "event_data_id",
            "error_code",
            "reason",
            "unassessed",
            "portal_path",
            "least_privilege_read",
            "safe_next_step",
            "explicit_denial",
            "historical_count_complete",
        ],
    )
    _write_rows_csv(
        paths["policies_csv"],
        payload["policy_decisions"],
        [
            "decision_id",
            "subscription_name",
            "subscription_id",
            "scenario",
            "title",
            "category",
            "target_kind",
            "target_posture",
            "decision_state",
            "would_deny",
            "status",
            "severity",
            "conclusion",
            "current_posture",
            "traces",
            "policy_state_evidence",
            "limits",
            "action",
            "verify",
            "references",
        ],
    )
    _write_rows_csv(
        paths["coverage_csv"],
        payload["coverage_matrix"],
        [
            "subscription_id",
            "subscription_name",
            "subscription_label",
            "scope_label",
            "control",
            "state",
            "successful_source_count",
            "incomplete_source_count",
            "coverage_gap_count",
            "reasons",
            "least_privilege_read",
        ],
    )
    _write_rows_csv(
        paths["landing_zone_csv"],
        payload["landing_zone_alignment"],
        [
            "area",
            "plane",
            "state",
            "automated_evidence",
            "not_verified",
            "finding_count",
            "status_counts",
            "interpretation",
            "reference",
        ],
    )
    paths["html"].write_text(render_html(payload), encoding="utf-8")

    if create_zip:
        zip_path = output_directory / "aixsec-report-bundle.zip"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in paths.values():
                archive.write(path, arcname=path.name)
        paths["zip"] = zip_path
    return paths


def _write_findings_csv(path: Path, findings: list[dict[str, Any]]) -> None:
    columns = [
        "finding_id",
        "control",
        "title",
        "status",
        "severity",
        "subscription_name",
        "subscription_id",
        "scope",
        "resource_id",
        "recommendation",
        "guidance_disposition",
        "guidance_responsible_role",
        "guidance_where_to_go",
        "guidance_next_steps",
        "guidance_expected_outcome",
        "guidance_if_unmet",
        "guidance_manual_checklist",
        "evidence_kinds",
        "evidence_summaries",
        "tags",
    ]
    rows = []
    for finding in findings:
        rows.append(
            {
                **{column: finding.get(column) for column in columns[:10]},
                "guidance_disposition": (
                    finding.get("guidance", {}).get("disposition")
                ),
                "guidance_responsible_role": (
                    finding.get("guidance", {}).get(
                        "responsible_role"
                    )
                ),
                "guidance_where_to_go": (
                    finding.get("guidance", {}).get("where_to_go")
                ),
                "guidance_next_steps": " | ".join(
                    finding.get("guidance", {}).get(
                        "next_steps",
                        [],
                    )
                ),
                "guidance_expected_outcome": (
                    finding.get("guidance", {}).get(
                        "expected_outcome"
                    )
                ),
                "guidance_if_unmet": (
                    finding.get("guidance", {}).get("if_unmet")
                ),
                "guidance_manual_checklist": (
                    finding.get("guidance", {}).get(
                        "manual_checklist"
                    )
                ),
                "evidence_kinds": "; ".join(
                    str(item.get("kind")) for item in finding.get("evidence", [])
                ),
                "evidence_summaries": " | ".join(
                    str(item.get("summary")) for item in finding.get("evidence", [])
                ),
                "tags": "; ".join(finding.get("tags", [])),
            }
        )
    _write_rows_csv(path, rows, columns)


def _write_access_csv(path: Path, reviews: list[dict[str, Any]]) -> None:
    columns = [
        "principal_id",
        "principal_name",
        "principal_type",
        "principal_category",
        "name_resolution",
        "status",
        "severity",
        "subscription_ids",
        "assignment_id",
        "role_name",
        "scope",
        "pim_state",
        "condition",
        "inherited_scope_count",
        "potentially_redundant",
        "high_impact_permissions",
        "actual_permission_use_verified",
        "narrowing_suggestion",
    ]
    rows = []
    for review in reviews:
        for assignment in review.get("assignments", []) or [{}]:
            rows.append(
                {
                    "principal_id": review.get("principal_id"),
                    "principal_name": review.get("principal_name"),
                    "principal_type": review.get("principal_type"),
                    "principal_category": review.get("principal_category"),
                    "name_resolution": review.get("name_resolution"),
                    "status": review.get("status"),
                    "severity": review.get("severity"),
                    "subscription_ids": review.get("subscription_ids"),
                    "assignment_id": assignment.get("assignment_id"),
                    "role_name": assignment.get("role_name"),
                    "scope": assignment.get("scope"),
                    "pim_state": assignment.get("pim_state"),
                    "condition": assignment.get("condition"),
                    "inherited_scope_count": assignment.get("inherited_scope_count"),
                    "potentially_redundant": assignment.get("potentially_redundant"),
                    "high_impact_permissions": assignment.get(
                        "high_impact_permissions"
                    ),
                    "actual_permission_use_verified": review.get(
                        "actual_permission_use_verified"
                    ),
                    "narrowing_suggestion": review.get("narrowing_suggestion"),
                }
            )
    _write_rows_csv(path, rows, columns)


def _write_rows_csv(
    path: Path,
    rows: Iterable[dict[str, Any]],
    columns: list[str],
) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        for item in rows:
            row = {column: _csv_value(item.get(column)) for column in columns}
            writer.writerow({key: _csv_safe(value) for key, value in row.items()})


def _csv_value(value: Any) -> Any:
    if isinstance(value, (dict, list, tuple, set)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return value


def _csv_safe(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    if value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value
