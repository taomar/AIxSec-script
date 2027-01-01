"""Defender for Cloud plan evidence read from Microsoft.Security/pricings, shared by findings and policy checks.

One parser decides what a subscription's pricing rows prove about one plan, so an operational finding and a policy
check never read the same evidence two ways.
"""

from __future__ import annotations

import json
from typing import Any

DEFENDER_ASSESSMENTS_ARG = "Defender for Cloud Assessments (AI services via ARG)"
DEFENDER_PLANS = "Defender for Cloud Plans"
DEFENDER_PLAN_NAMES = ("CloudPosture", "AI")


def _normalized_resource_id(value: Any) -> str:
    return str(value or "").strip().rstrip("/").lower()


def _defender_plan_evidence(
    pricings: list[dict[str, Any]] | None,
    subscription_id: str,
    plan_name: str,
    *,
    incomplete: bool = False,
) -> dict[str, Any]:
    expected_id = _normalized_resource_id(
        f"/subscriptions/{subscription_id}/providers/"
        f"Microsoft.Security/pricings/{plan_name}"
    )
    sibling_ids = {
        expected_id.rsplit("/", 1)[0] + "/" + name.lower()
        for name in DEFENDER_PLAN_NAMES if name.lower() != plan_name.lower()
    }
    if pricings is not None and not isinstance(
        pricings,
        list,
    ):
        return {
            "state": "MALFORMED",
            "expected_id": expected_id,
            "expected_name": plan_name,
            "matching_row_count": 0,
            "duplicate_row_count": 0,
            "malformed_row_count": 1,
            "unattributed_malformed_row_count": 0,
            "ignored_row_count": 0,
            "other_scope_row_count": 0,
            "unverified_identity_row_count": 0,
            "summary": None,
        }
    matching: list[dict[str, Any]] = []
    candidate_malformed_count = 0
    unattributed_malformed_count = 0
    ignored_row_count = 0
    other_scope_count = 0
    unverified_identity_count = 0
    sibling_rows = 0
    for item in pricings or []:
        if not isinstance(item, dict):
            unattributed_malformed_count += 1
            continue
        row_id = _normalized_resource_id(item.get("id"))
        name = str(item.get("name") or "")
        row_type = str(item.get("type") or "")
        name_matches = name.lower() == plan_name.lower()
        id_matches = row_id == expected_id
        if not id_matches:
            if name_matches and row_id:
                other_scope_count += 1
            elif name_matches:
                unverified_identity_count += 1
            else:
                ignored_row_count += 1
                if row_id in sibling_ids and (not name or name.lower() == row_id.rsplit("/", 1)[-1]):
                    sibling_rows += 1
            continue
        if name and not name_matches:
            candidate_malformed_count += 1
            continue
        if (
            row_type
            and row_type.lower()
            != "microsoft.security/pricings"
        ):
            candidate_malformed_count += 1
            continue
        properties = item.get("properties")
        if not isinstance(properties, dict):
            candidate_malformed_count += 1
            continue
        tier = str(properties.get("pricingTier") or "")
        if tier.lower() not in {"standard", "free"}:
            candidate_malformed_count += 1
            continue
        matching.append(item)

    summaries = [
        _defender_plan_summary(item)
        for item in matching
    ]
    distinct = {
        json.dumps(
            summary,
            sort_keys=True,
            separators=(",", ":"),
        )
        for summary in summaries
    }
    if len(distinct) > 1 or (
        summaries and candidate_malformed_count
    ):
        state = "CONFLICTING"
        summary = None
    elif summaries:
        state = "READABLE"
        summary = summaries[0]
    elif candidate_malformed_count:
        state = "MALFORMED"
        summary = None
    elif not incomplete and pricings is not None and len(pricings) == sibling_rows:
        # An empty filtered list, or just the exact other plan, is a readable omission.
        state = "MISSING"
        summary = None
    else:
        # An incomplete read or rows that cannot establish this exact identity do not prove absence.
        state = "UNREADABLE"
        summary = None
    return {
        "state": state,
        "expected_id": expected_id,
        "expected_name": plan_name,
        "matching_row_count": len(matching),
        "duplicate_row_count": max(0, len(matching) - 1),
        "malformed_row_count": candidate_malformed_count,
        "unattributed_malformed_row_count": (
            unattributed_malformed_count
        ),
        "ignored_row_count": ignored_row_count,
        "other_scope_row_count": other_scope_count,
        "unverified_identity_row_count": (
            unverified_identity_count
        ),
        "summary": summary,
    }


def _defender_plan_summary(
    plan: dict[str, Any],
) -> dict[str, Any]:
    properties = plan["properties"]
    extensions = properties.get("extensions")
    valid_extensions = (
        extensions if isinstance(extensions, list) else []
    )
    extension_summaries = sorted(
        (
            {
                "name": item.get("name"),
                "is_enabled": str(
                    item.get("isEnabled") or ""
                ).lower()
                or None,
            }
            for item in valid_extensions
            if isinstance(item, dict)
        ),
        key=lambda item: (
            str(item.get("name") or "").lower(),
            str(item.get("is_enabled") or "").lower(),
        ),
    )
    return {
        "id": _normalized_resource_id(plan.get("id")),
        "name": str(plan.get("name") or "").lower(),
        "type": str(plan.get("type") or "").lower(),
        "pricing_tier": str(
            properties.get("pricingTier") or ""
        ).lower(),
        "sub_plan": properties.get("subPlan"),
        "resources_coverage_status": str(
            properties.get("resourcesCoverageStatus") or ""
        ).lower()
        or None,
        "inherited": str(
            properties.get("inherited") or ""
        ).lower()
        or None,
        "enforce": str(
            properties.get("enforce") or ""
        ).lower()
        or None,
        "extensions": extension_summaries,
    }


def _defender_plan_tier(
    evidence: dict[str, Any],
) -> str:
    if evidence.get("state") != "READABLE":
        return ""
    return str(
        evidence.get("summary", {}).get("pricing_tier")
        or ""
    ).lower()
