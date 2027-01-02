from __future__ import annotations

import copy
import csv
import json
import zipfile
from pathlib import Path
from typing import Any, Iterable

from ..assessment.guidance import (
    enrich_customer_action_payload,
)
from ..assessment.models import ScanReport
from ..assessment.policy_register import policy_register_rows_csv
from .html import render_html, render_review_html


def _normalize_identity_part(value: Any) -> str:
    return " ".join(str(value or "").strip().lower().split())


def _normalize_scope(value: Any) -> str:
    return str(value or "").strip().rstrip("/").lower()


def _budget_assessment_id(
    item: dict[str, Any],
) -> tuple[str, str | None]:
    provided_id = str(item.get("assessment_id") or "").strip()
    if provided_id:
        return (
            provided_id,
            str(item.get("assessment_identity_source") or "").strip()
            or None,
        )
    scope = _normalize_scope(
        item.get("scope")
        or (
            f"/subscriptions/{item.get('subscription_id')}"
            if item.get("subscription_id")
            else ""
        )
    ) or "tenant/shared"
    subject = _normalize_scope(
        item.get("budget_id") or item.get("action_id")
    ) or _normalize_identity_part(
        item.get("name") or "unnamed assessment"
    )
    kind = _normalize_identity_part(item.get("kind") or "budget")
    return (
        f"legacy-budget:{kind}:{scope}:{subject}",
        "legacy-scoped-fallback",
    )


def _with_budget_assessment_ids(
    assessments: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    seen: dict[str, int] = {}
    normalized = []
    for item in assessments:
        row = dict(item)
        base_id, source = _budget_assessment_id(row)
        occurrence = seen.get(base_id, 0) + 1
        seen[base_id] = occurrence
        row["assessment_id"] = (
            base_id
            if occurrence == 1
            else f"{base_id}::occurrence:{occurrence}"
        )
        if source:
            row["assessment_identity_source"] = source
        if occurrence > 1:
            row["assessment_identity_collision"] = True
        normalized.append(row)
    return normalized


def _with_landing_zone_findings(
    areas: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    normalized = []
    for item in areas:
        row = dict(item)
        if isinstance(row.get("finding_ids"), list):
            normalized.append(row)
            continue
        controls = {
            str(control)
            for control in row.get("included_controls", []) or []
        }
        related_by_id = {
            str(finding.get("finding_id")): finding
            for finding in findings
            if str(finding.get("control")) in controls
            and finding.get("finding_id")
        }
        related = list(related_by_id.values())
        finding_ids = list(related_by_id)
        status_counts: dict[str, int] = {}
        for finding in related:
            status = str(finding.get("status") or "UNKNOWN")
            status_counts[status] = status_counts.get(status, 0) + 1
        row["finding_ids"] = finding_ids
        row["finding_count"] = len(finding_ids)
        row["status_counts"] = status_counts
        normalized.append(row)
    return normalized


def write_bundle(
    report: ScanReport,
    output_directory: Path,
    *,
    create_zip: bool = True,
) -> dict[str, Path]:
    return write_payload_bundle(
        report.to_dict(),
        output_directory,
        create_zip=create_zip,
    )


def write_payload_bundle(
    payload: dict[str, Any],
    output_directory: Path,
    *,
    create_zip: bool = True,
) -> dict[str, Path]:
    output_directory.mkdir(parents=True, exist_ok=True)
    payload = copy.deepcopy(payload)
    enrich_customer_action_payload(payload)
    payload["budget_assessments"] = _with_budget_assessment_ids(
        payload.get("budget_assessments", [])
    )
    payload["landing_zone_alignment"] = _with_landing_zone_findings(
        payload.get("landing_zone_alignment", []),
        payload.get("findings", []),
    )
    paths = {
        "html": output_directory / "index.html",
        "classic_html": output_directory / "classic.html",
        "json": output_directory / "report.json",
        "findings_csv": output_directory / "findings.csv",
        "inventory_csv": output_directory / "inventory.csv",
        "subscriptions_csv": output_directory / "subscriptions.csv",
        "budgets_csv": output_directory / "budgets.csv",
        "access_csv": output_directory / "access-reviews.csv",
        "access_events_csv": output_directory / "blocked-access.csv",
        "policies_csv": output_directory / "policy-decisions.csv",
        "policy_checks_csv": output_directory / "policy-checks.csv",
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
            "hosted_application",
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
            "name_note",
        ],
    )
    _write_rows_csv(
        paths["budgets_csv"],
        payload["budget_assessments"],
        [
            "assessment_id",
            "assessment_identity_source",
            "assessment_identity_collision",
            "kind",
            "name",
            "budget_id",
            "action_id",
            "status",
            "severity",
            "presentation_status",
            "presentation_severity",
            "legacy_interpretation",
            "legacy_interpretation_note",
            "presentation_summary",
            "presentation_destination",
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
            "schedule_state",
            "time_state",
            "enabled",
            "frequency",
            "recipients",
            "usable_daily_notification",
            "other_usable_daily_notification",
            "scheduled_action_inventory_complete",
            "anomaly_event_state",
            "anomaly_event_count",
            "actual_threshold_present",
            "forecast_threshold_present",
            "actual_notification_state",
            "forecast_notification_state",
            "actual_notification_names",
            "forecast_notification_names",
            "configured",
            "threshold_crossed_or_fired",
            "fired_evidence_state",
            "matching_alerts",
            "ambiguous_alerts",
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
        [
            {
                **event,
                "scope_type": (event.get("scope_display") or {}).get("type"),
                "scope_name": (event.get("scope_display") or {}).get("name"),
                "scope_id": (event.get("scope_display") or {}).get("id"),
                "scope_name_note": (event.get("scope_display") or {}).get("name_note"),
            }
            for event in payload["access_events"]
        ],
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
            "scope_type",
            "scope_name",
            "scope_id",
            "scope_name_note",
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
    policy_checks = policy_register_rows_csv(payload.get("policy_register") or {})
    _write_rows_csv(
        paths["policy_checks_csv"],
        policy_checks,
        list(policy_checks[0]) if policy_checks else ["policy", "definition_id"],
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
            "external_subscription_scopes",
            "linked_finding_ids",
        ],
    )
    _write_rows_csv(
        paths["landing_zone_csv"],
        payload["landing_zone_alignment"],
        [
            "area_id",
            "area",
            "plane",
            "classification",
            "state",
            "included_controls",
            "explicitly_excluded_controls",
            "unmapped_automated_controls",
            "automated_evidence",
            "not_verified",
            "finding_ids",
            "finding_count",
            "status_counts",
            "interpretation",
            "reference",
        ],
    )
    paths["html"].write_text(render_review_html(payload), encoding="utf-8")
    paths["classic_html"].write_text(render_html(payload), encoding="utf-8")

    if create_zip:
        zip_path = output_directory / "aixsec-report-bundle.zip"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in paths.values():
                archive.write(path, arcname=path.name)
        paths["zip"] = zip_path
    return paths


def _decision_text(items: list[dict[str, Any]]) -> str:
    return "\n".join(
        (f"{item['label']}: " if item.get("label") else "") + item["text"]
        + (f" ({item.get('id_label') or 'ID'}: {item['id']})" if item.get("id") else "")
        for item in items
    )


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
        "finding_number",
        "priority_number",
        "subject_name",
        "subject_type",
        "subject_id",
        "subject_id_label",
        "existing",
        "missing",
        "next_action",
        "related_finding_ids",
        "guidance_disposition",
        "guidance_customer_action_band",
        "guidance_customer_action_family",
        "guidance_customer_status_label",
        "guidance_customer_status_reason",
        "guidance_customer_derived_status",
        "guidance_customer_derived_severity",
        "guidance_customer_legacy_interpretation_note",
        "guidance_customer_missing_label",
        "guidance_customer_missing_summary",
        "guidance_customer_short_action",
        "guidance_customer_subject_label",
        "guidance_customer_subject_type",
        "guidance_customer_subject_scope",
        "guidance_customer_subject_role",
        "guidance_what_was_checked",
        "guidance_concrete_result",
        "guidance_what_was_not_checked",
        "guidance_consequence",
        "guidance_responsible_role",
        "guidance_where_to_go",
        "guidance_first_action",
        "guidance_next_steps",
        "guidance_expected_outcome",
        "guidance_closure_evidence",
        "guidance_evidence_state",
        "guidance_evidence_context",
        "guidance_if_unmet",
        "guidance_manual_checklist",
        "evidence_kinds",
        "evidence_summaries",
        "tags",
        "subject_name_note",
        "subject_context",
        "subject_context_id",
    ]
    rows = []
    for finding in findings:
        subject = finding.get("subject") or {}
        decision = finding.get("decision") or {}
        rows.append(
            {
                **{column: finding.get(column) for column in columns[:10]},
                "finding_number": finding.get("finding_number"),
                "priority_number": finding.get("priority_number"),
                "subject_name": subject.get("name"),
                "subject_type": subject.get("type"),
                "subject_id": subject.get("id"),
                "subject_id_label": subject.get("id_label"),
                "subject_name_note": subject.get("name_note"),
                "subject_context": (subject.get("context") or {}).get("text"),
                "subject_context_id": (subject.get("context") or {}).get("id"),
                "existing": _decision_text(decision.get("existing") or []),
                "missing": _decision_text(decision.get("missing") or []),
                "next_action": _decision_text(decision.get("action") or []),
                "related_finding_ids": finding.get(
                    "related_finding_ids"
                ),
                "guidance_disposition": (
                    finding.get("guidance", {}).get("disposition")
                ),
                "guidance_customer_action_band": (
                    finding.get("guidance", {}).get(
                        "customer_action_band"
                    )
                ),
                "guidance_customer_action_family": (
                    finding.get("guidance", {}).get(
                        "customer_action_family"
                    )
                ),
                "guidance_customer_status_label": (
                    finding.get("guidance", {}).get(
                        "customer_status_label"
                    )
                ),
                "guidance_customer_status_reason": (
                    finding.get("guidance", {}).get(
                        "customer_status_reason"
                    )
                ),
                "guidance_customer_derived_status": (
                    finding.get("guidance", {}).get(
                        "customer_derived_status"
                    )
                ),
                "guidance_customer_derived_severity": (
                    finding.get("guidance", {}).get(
                        "customer_derived_severity"
                    )
                ),
                "guidance_customer_legacy_interpretation_note": (
                    finding.get("guidance", {}).get(
                        "customer_legacy_interpretation_note"
                    )
                ),
                "guidance_customer_missing_label": (
                    finding.get("guidance", {}).get(
                        "customer_missing_label"
                    )
                ),
                "guidance_customer_missing_summary": (
                    finding.get("guidance", {}).get(
                        "customer_missing_summary"
                    )
                ),
                "guidance_customer_short_action": (
                    finding.get("guidance", {}).get(
                        "customer_short_action"
                    )
                ),
                "guidance_customer_subject_label": (
                    finding.get("guidance", {}).get(
                        "customer_subject_label"
                    )
                ),
                "guidance_customer_subject_type": (
                    finding.get("guidance", {}).get(
                        "customer_subject_type"
                    )
                ),
                "guidance_customer_subject_scope": (
                    finding.get("guidance", {}).get(
                        "customer_subject_scope"
                    )
                ),
                "guidance_customer_subject_role": (
                    finding.get("guidance", {}).get(
                        "customer_subject_role"
                    )
                ),
                "guidance_what_was_checked": (
                    finding.get("guidance", {}).get(
                        "what_was_checked"
                    )
                ),
                "guidance_concrete_result": (
                    finding.get("guidance", {}).get(
                        "concrete_result"
                    )
                ),
                "guidance_what_was_not_checked": (
                    finding.get("guidance", {}).get(
                        "what_was_not_checked"
                    )
                ),
                "guidance_consequence": (
                    finding.get("guidance", {}).get(
                        "consequence"
                    )
                ),
                "guidance_responsible_role": (
                    finding.get("guidance", {}).get(
                        "responsible_role"
                    )
                ),
                "guidance_where_to_go": (
                    finding.get("guidance", {}).get("where_to_go")
                ),
                "guidance_first_action": (
                    finding.get("guidance", {}).get(
                        "first_action"
                    )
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
                "guidance_closure_evidence": (
                    finding.get("guidance", {}).get(
                        "closure_evidence"
                    )
                ),
                "guidance_evidence_state": (
                    finding.get("guidance", {}).get(
                        "evidence_state"
                    )
                ),
                "guidance_evidence_context": json.dumps(
                    finding.get("guidance", {}).get(
                        "evidence_context",
                        {},
                    ),
                    ensure_ascii=False,
                    sort_keys=True,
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
        "principal_label",
        "principal_type",
        "principal_type_label",
        "principal_subtype",
        "principal_type_values",
        "principal_category",
        "name_resolution",
        "identity_source",
        "identity_lookup_state",
        "identity_lookup_note",
        "identity_http_status",
        "owner_lookups",
        "application_client_id",
        "application_home_tenant_id",
        "managed_identities",
        "managed_identity_lookup_state",
        "status",
        "severity",
        "subscription_ids",
        "assignment_count",
        "broad_assignment_count",
        "active_assignment_count",
        "eligible_assignment_count",
        "assignment_id",
        "role_name",
        "role_definition_id",
        "role_definition_state",
        "scope",
        "scope_type",
        "scope_name",
        "authorization_events",
        "observed_at_scopes",
        "pim_state",
        "active_assignment_observed",
        "pim_eligibility_observed",
        "pim_active_schedule_observed",
        "pim_duration_state",
        "pim_evidence_complete",
        "pim_policy_indicators",
        "condition",
        "condition_version",
        "condition_evaluated",
        "inherited_scope_count",
        "potentially_redundant",
        "high_impact_permissions",
        "permission_potential_not_use",
        "actual_permission_use_verified",
        "narrowing_suggestion",
        "principal_name_note",
        "scope_name_note",
        "principal_context",
        "principal_context_id",
        "identity_context",
    ]
    rows = []
    for review in reviews:
        shown = review.get("principal_display") or {}
        name = "" if shown.get("name_note") else shown.get("name") or review.get("principal_name")
        for assignment in review.get("assignments", []) or [{}]:
            rows.append(
                {
                    "principal_id": review.get("principal_id"),
                    "principal_name": name,
                    "principal_name_note": shown.get("name_note"),
                    "principal_context": (shown.get("context") or {}).get("text"),
                    "principal_context_id": (shown.get("context") or {}).get("id"),
                    "identity_context": review.get("identity_context"),
                    "principal_label": (name or review.get("principal_id")) if shown else review.get("principal_label"),
                    "principal_type": review.get("principal_type"),
                    "principal_type_label": review.get(
                        "principal_type_label"
                    ),
                    "principal_subtype": review.get(
                        "principal_subtype"
                    ),
                    "principal_type_values": review.get(
                        "principal_type_values"
                    ),
                    "principal_category": review.get("principal_category"),
                    "name_resolution": review.get("name_resolution"),
                    "identity_source": review.get(
                        "identity_source"
                    ),
                    "identity_lookup_state": review.get(
                        "identity_lookup_state"
                    ),
                    "identity_lookup_note": review.get(
                        "identity_lookup_note"
                    ),
                    "identity_http_status": review.get("identity_http_status"),
                    "owner_lookups": review.get("owner_lookups"),
                    "application_client_id": review.get("application_client_id"),
                    "application_home_tenant_id": review.get("application_home_tenant_id"),
                    "managed_identities": review.get("managed_identities"),
                    "managed_identity_lookup_state": review.get("managed_identity_lookup_state"),
                    "status": review.get("status"),
                    "severity": review.get("severity"),
                    "subscription_ids": review.get("subscription_ids"),
                    "assignment_count": review.get("assignment_count"),
                    "broad_assignment_count": review.get(
                        "broad_assignment_count"
                    ),
                    "active_assignment_count": review.get(
                        "active_assignment_count"
                    ),
                    "eligible_assignment_count": review.get(
                        "eligible_assignment_count"
                    ),
                    "assignment_id": assignment.get("assignment_id"),
                    "role_name": assignment.get("role_name"),
                    "role_definition_id": assignment.get(
                        "role_definition_id"
                    ),
                    "role_definition_state": assignment.get(
                        "role_definition_state"
                    ),
                    "scope": assignment.get("scope"),
                    "scope_type": (assignment.get("assignment_scope_display") or {}).get("type"),
                    "scope_name": (assignment.get("assignment_scope_display") or {}).get("name"),
                    "scope_name_note": (assignment.get("assignment_scope_display") or {}).get("name_note"),
                    "authorization_events": assignment.get("authorization_events"),
                    "authorization_scope": assignment.get("authorization_scope"),
                    "observed_at_scopes": assignment.get(
                        "observed_at_scopes"
                    ),
                    "pim_state": assignment.get("pim_state"),
                    "active_assignment_observed": assignment.get(
                        "active_assignment_observed"
                    ),
                    "pim_eligibility_observed": assignment.get(
                        "pim_eligibility_observed"
                    ),
                    "pim_active_schedule_observed": assignment.get(
                        "pim_active_schedule_observed"
                    ),
                    "pim_duration_state": assignment.get(
                        "pim_duration_state"
                    ),
                    "pim_evidence_complete": assignment.get(
                        "pim_evidence_complete"
                    ),
                    "pim_policy_indicators": assignment.get(
                        "pim_policy_indicators"
                    ),
                    "condition": assignment.get("condition"),
                    "condition_version": assignment.get(
                        "condition_version"
                    ),
                    "condition_evaluated": assignment.get(
                        "condition_evaluated"
                    ),
                    "inherited_scope_count": assignment.get("inherited_scope_count"),
                    "potentially_redundant": assignment.get("potentially_redundant"),
                    "high_impact_permissions": assignment.get(
                        "high_impact_permissions"
                    ),
                    "permission_potential_not_use": assignment.get(
                        "permission_potential_not_use"
                    ),
                    "actual_permission_use_verified": review.get(
                        "actual_permission_use_verified"
                    ),
                    "narrowing_suggestion": review.get("narrowing_suggestion"),
                }
            )
    if any(row.get("authorization_scope") for row in rows):
        columns.append("authorization_scope")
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
