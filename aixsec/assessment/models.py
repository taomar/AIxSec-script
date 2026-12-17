from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from ..scope import evidence_subscription_scope

__version__ = "0.4.4"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class EvidenceKind(str, Enum):
    OBSERVED = "OBSERVED"
    INFERRED = "INFERRED"


class ControlStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    REVIEW = "REVIEW"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ScanState(str, Enum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


@dataclass(frozen=True)
class Evidence:
    kind: EvidenceKind
    summary: str
    source: str
    collected_at: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "summary": self.summary,
            "source": self.source,
            "collected_at": self.collected_at,
            "data": self.data,
        }


@dataclass
class Finding:
    finding_id: str
    control: str
    title: str
    status: ControlStatus
    severity: Severity
    scope: str
    recommendation: str
    evidence: list[Evidence]
    subscription_id: str | None = None
    resource_id: str | None = None
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    guidance: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.evidence:
            raise ValueError(f"Finding {self.finding_id!r} must include labeled evidence")

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "control": self.control,
            "title": self.title,
            "status": self.status.value,
            "severity": self.severity.value,
            "scope": self.scope,
            "subscription_id": self.subscription_id,
            "resource_id": self.resource_id,
            "recommendation": self.recommendation,
            "evidence": [item.to_dict() for item in self.evidence],
            "references": self.references,
            "tags": self.tags,
            "guidance": self.guidance,
        }


@dataclass
class CoverageGap:
    component: str
    scope: str
    reason: str
    collected_at: str
    error_code: str | None = None
    http_status: int | None = None
    status: ControlStatus = ControlStatus.UNKNOWN
    least_privilege_read: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "scope": self.scope,
            "reason": self.reason,
            "error_code": self.error_code,
            "http_status": self.http_status,
            "status": self.status.value,
            "collected_at": self.collected_at,
            "least_privilege_read": self.least_privilege_read,
        }


@dataclass
class SourceRecord:
    component: str
    scope: str
    method: str
    url: str
    collected_at: str
    complete: bool
    item_count: int = 0
    page_count: int = 1
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "scope": self.scope,
            "method": self.method,
            "url": self.url,
            "collected_at": self.collected_at,
            "complete": self.complete,
            "item_count": self.item_count,
            "page_count": self.page_count,
            "error": self.error,
        }


@dataclass
class ScanReport:
    metadata: dict[str, Any]
    subscriptions: list[dict[str, Any]]
    inventory: list[dict[str, Any]]
    findings: list[Finding]
    coverage_gaps: list[CoverageGap]
    sources: list[SourceRecord]
    budget_assessments: list[dict[str, Any]]
    access_reviews: list[dict[str, Any]]
    access_events: list[dict[str, Any]]
    policy_decisions: list[dict[str, Any]]
    landing_zone_alignment: list[dict[str, Any]]
    coverage_matrix: list[dict[str, Any]]
    references: list[dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        subscriptions = [
            {
                **item,
                "displayLabel": item.get("displayLabel")
                or f"{item.get('displayName') or item.get('subscriptionId')} ({item.get('subscriptionId')})",
            }
            for item in self.subscriptions
        ]
        subscription_map = {
            str(item.get("subscriptionId")): item for item in subscriptions
        }
        findings = [
            _with_subscription(item.to_dict(), subscription_map)
            for item in self.findings
        ]
        inventory = [
            _with_subscription(dict(item), subscription_map)
            for item in self.inventory
        ]
        coverage_gaps = [
            _with_scope_subscription(item.to_dict(), subscription_map)
            for item in self.coverage_gaps
        ]
        sources = [
            _with_scope_subscription(item.to_dict(), subscription_map)
            for item in self.sources
        ]
        budgets = [
            _with_subscription(dict(item), subscription_map)
            for item in self.budget_assessments
        ]
        access_reviews = [
            _with_subscription(dict(item), subscription_map)
            for item in self.access_reviews
        ]
        access_events = [
            _with_subscription(dict(item), subscription_map)
            for item in self.access_events
        ]
        policy_decisions = [
            _with_subscription(dict(item), subscription_map)
            for item in self.policy_decisions
        ]
        coverage_matrix = [
            _with_subscription(dict(item), subscription_map)
            for item in self.coverage_matrix
        ]
        summary = _report_summary(
            subscriptions,
            inventory,
            findings,
            coverage_gaps,
            access_reviews,
            access_events,
            policy_decisions,
        )
        resource_summary = _resource_summary(inventory, findings)
        return {
            "schema_version": "2.0",
            "metadata": self.metadata,
            "subscriptions": subscriptions,
            "summary": summary,
            "priorities": _priority_actions(findings),
            "subscription_summary": _subscription_summary(
                subscriptions,
                inventory,
                findings,
                coverage_gaps,
            ),
            "control_summary": _control_summary(findings),
            "resource_summary": resource_summary,
            "inventory": inventory,
            "findings": findings,
            "budget_assessments": budgets,
            "access_reviews": access_reviews,
            "access_events": access_events,
            "policy_decisions": policy_decisions,
            "landing_zone_alignment": self.landing_zone_alignment,
            "coverage_matrix": coverage_matrix,
            "coverage_gaps": coverage_gaps,
            "sources": sources,
            "references": self.references,
        }


def _with_subscription(
    item: dict[str, Any],
    subscription_map: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    subscription_id = item.get("subscription_id") or item.get("subscriptionId")
    subscription = subscription_map.get(str(subscription_id), {})
    return {
        **item,
        "subscription_id": subscription_id,
        "subscription_name": subscription.get("displayName"),
        "subscription_label": subscription.get("displayLabel")
        or (str(subscription_id) if subscription_id else "Tenant or shared scope"),
    }


def _with_scope_subscription(
    item: dict[str, Any],
    subscription_map: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    matched_ids, has_subscription_scope = (
        evidence_subscription_scope(
            item,
            subscription_map,
        )
    )
    subscription_id = (
        matched_ids[0]
        if len(matched_ids) == 1
        else None
    )
    result = _with_subscription(
        {
            **item,
            "subscription_id": subscription_id,
            "subscription_ids": matched_ids,
        },
        subscription_map,
    )
    if len(matched_ids) > 1:
        result["subscription_name"] = None
        result["subscription_label"] = (
            f"{len(matched_ids)} subscriptions"
        )
    elif has_subscription_scope and not matched_ids:
        result["subscription_name"] = None
        result["subscription_label"] = (
            "Outside assessed subscription scope"
        )
    return result


def _report_summary(
    subscriptions: list[dict[str, Any]],
    inventory: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    coverage_gaps: list[dict[str, Any]],
    access_reviews: list[dict[str, Any]],
    access_events: list[dict[str, Any]],
    policy_decisions: list[dict[str, Any]],
) -> dict[str, Any]:
    status_counts = {
        status.value: sum(item.get("status") == status.value for item in findings)
        for status in ControlStatus
    }
    severity_counts = {
        severity.value: sum(item.get("severity") == severity.value for item in findings)
        for severity in Severity
    }
    return {
        "subscription_count": len(
            {
                str(
                    item.get("subscriptionId")
                    or item.get("subscription_id")
                    or item.get("id")
                    or ""
                )
                .strip()
                .rstrip("/")
                .lower()
                for item in subscriptions
                if (
                    item.get("subscriptionId")
                    or item.get("subscription_id")
                    or item.get("id")
                )
            }
        ),
        "inventory_count": len(inventory),
        "resource_group_count": len(
            {
                (
                    str(item.get("subscription_id") or "")
                    .strip()
                    .lower(),
                    str(item.get("resource_group") or "")
                    .strip()
                    .lower(),
                )
                for item in inventory
                if item.get("resource_group")
            }
        ),
        "finding_count": len(findings),
        "coverage_gap_count": len(coverage_gaps),
        "affected_asset_count": len(
            {
                item.get("resource_id") or item.get("scope")
                for item in findings
                if item.get("resource_id") or item.get("scope")
            }
        ),
        "unique_principal_count": len(
            {item.get("principal_id") for item in access_reviews if item.get("principal_id")}
        ),
        "access_event_count": len(access_events),
        "explicit_denial_count": sum(
            item.get("explicit_denial") is True for item in access_events
        ),
        "scanner_explicit_denial_count": sum(
            item.get("explicit_denial") is True
            and item.get("origin") == "SCANNER_COVERAGE_GAP"
            for item in access_events
        ),
        "historical_explicit_denial_count": sum(
            item.get("explicit_denial") is True
            and item.get("origin") != "SCANNER_COVERAGE_GAP"
            for item in access_events
        ),
        "policy_decision_count": len(policy_decisions),
        "decision_counts": {
            "confirmed_failures": status_counts[ControlStatus.FAIL.value],
            "needs_review": status_counts[ControlStatus.REVIEW.value],
            "unknown_due_to_coverage": status_counts[ControlStatus.UNKNOWN.value],
            "passing_observations": status_counts[ControlStatus.PASS.value],
            "not_applicable": status_counts[ControlStatus.NOT_APPLICABLE.value],
        },
        "status_counts": status_counts,
        "severity_counts": severity_counts,
    }


def _resource_summary(
    inventory: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    finding_map = {
        str(item.get("finding_id")): item
        for item in findings
        if item.get("finding_id")
    }
    families: dict[str, dict[str, Any]] = {}
    for resource in inventory:
        family = str(
            resource.get("resource_family")
            or resource.get("classification")
            or "Other in-scope resources"
        )
        row = families.setdefault(
            family,
            {
                "resource_family": family,
                "resource_count": 0,
                "resources_with_findings": 0,
                "direct_finding_count": 0,
                "status_counts": {
                    status.value: 0 for status in ControlStatus
                },
            },
        )
        row["resource_count"] += 1
        related_ids = {
            str(item)
            for item in resource.get("related_finding_ids", []) or []
        }
        if related_ids:
            row["resources_with_findings"] += 1
        row["direct_finding_count"] += len(related_ids)
        for finding_id in related_ids:
            finding = finding_map.get(finding_id)
            status = str((finding or {}).get("status") or "")
            if status in row["status_counts"]:
                row["status_counts"][status] += 1
    return sorted(
        families.values(),
        key=lambda item: (
            -int(item["resource_count"]),
            str(item["resource_family"]).lower(),
        ),
    )


def _subscription_summary(
    subscriptions: list[dict[str, Any]],
    inventory: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    coverage_gaps: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    result = []
    for subscription in subscriptions:
        subscription_id = str(subscription.get("subscriptionId"))
        scoped_findings = [
            item for item in findings if str(item.get("subscription_id")) == subscription_id
        ]
        result.append(
            {
                "subscription_id": subscription_id,
                "subscription_name": subscription.get("displayName"),
                "subscription_label": subscription.get("displayLabel"),
                "inventory_count": sum(
                    str(item.get("subscription_id")) == subscription_id
                    for item in inventory
                ),
                "finding_count": len(scoped_findings),
                "coverage_gap_count": sum(
                    str(item.get("subscription_id")) == subscription_id
                    for item in coverage_gaps
                ),
                "status_counts": {
                    status.value: sum(
                        item.get("status") == status.value for item in scoped_findings
                    )
                    for status in ControlStatus
                },
            }
        )
    return result


def _control_summary(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    controls = sorted({str(item.get("control")) for item in findings})
    return [
        {
            "control": control,
            "finding_count": sum(item.get("control") == control for item in findings),
            "status_counts": {
                status.value: sum(
                    item.get("control") == control
                    and item.get("status") == status.value
                    for item in findings
                )
                for status in ControlStatus
            },
        }
        for control in controls
    ]


def _priority_actions(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for finding in findings:
        if finding.get("status") not in {"FAIL", "UNKNOWN", "REVIEW"}:
            continue
        if finding.get("severity") not in {"CRITICAL", "HIGH"}:
            continue
        key = (
            str(finding.get("status")),
            str(finding.get("severity")),
            str(finding.get("control")),
            str(finding.get("recommendation")),
        )
        entry = grouped.setdefault(
            key,
            {
                "status": finding.get("status"),
                "severity": finding.get("severity"),
                "control": finding.get("control"),
                "action": finding.get("recommendation"),
                "finding_ids": [],
                "affected_assets": [],
                "subscription_labels": [],
            },
        )
        entry["finding_ids"].append(finding.get("finding_id"))
        asset = finding.get("resource_id") or finding.get("scope")
        if asset and asset not in entry["affected_assets"]:
            entry["affected_assets"].append(asset)
        label = finding.get("subscription_label")
        if label and label not in entry["subscription_labels"]:
            entry["subscription_labels"].append(label)
    order = {"CRITICAL": 0, "HIGH": 1}
    status_order = {"FAIL": 0, "UNKNOWN": 1, "REVIEW": 2}
    return sorted(
        grouped.values(),
        key=lambda item: (
            order.get(str(item["severity"]), 9),
            status_order.get(str(item["status"]), 9),
            str(item["control"]).lower(),
        ),
    )
