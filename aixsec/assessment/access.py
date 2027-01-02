from __future__ import annotations

import hashlib
import re
from typing import Any

from ..identity import directory_id, graph_interaction_required
from ..scope import is_microsoft_graph
from .guidance import access_guidance, least_privilege_read


def build_access_events(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    activity_scope = ((snapshot.get("metadata") or {}).get("activity_window") or {}).get("scope")
    for gap in snapshot.get("coverage_gaps", []) or []:
        events.append(_gap_event(gap))
    for subscription_id, items in (
        snapshot.get("monitor", {}).get("activity_events", {}) or {}
    ).items():
        for item in items or []:
            event = _activity_event(str(subscription_id), item)
            if event:
                if activity_scope:
                    event["unassessed"] = f"{activity_scope} {event['unassessed']}"
                events.append(event)
    log_tenant = directory_id((snapshot.get("metadata") or {}).get("tenant_id"))
    for item in snapshot.get("graph", {}).get("sign_ins", []) or []:
        event = _conditional_access_event(item, log_tenant)
        if event:
            events.append(event)
    return sorted(
        events,
        key=lambda item: (
            item.get("observed_at") or "",
            item.get("category") or "",
            item.get("event_id") or "",
        ),
        reverse=True,
    )


def _gap_event(gap: dict[str, Any]) -> dict[str, Any]:
    code = str(gap.get("error_code") or "UNKNOWN")
    http_status = gap.get("http_status")
    category = _gap_category(
        str(gap.get("component", "")),
        code,
        http_status,
        str(gap.get("reason", "")),
    )
    guidance = access_guidance(str(gap.get("component", "")), category)
    return {
        "event_id": _id("gap", gap.get("component"), gap.get("scope"), code),
        "origin": "SCANNER_COVERAGE_GAP",
        "category": category,
        "evidence_kind": "OBSERVED",
        "subscription_id": _subscription_id(str(gap.get("scope", ""))),
        "scope": gap.get("scope"),
        "source": gap.get("component"),
        "operation": "Read evidence",
        "observed_at": gap.get("collected_at"),
        "actor": None,
        "correlation_id": None,
        "event_data_id": None,
        "error_code": code,
        "reason": _safe_gap_reason(category, code),
        "unassessed": (
            "The named scope/control can contain additional positive or negative evidence that "
            "AIxSec could not read."
        ),
        "portal_path": guidance["portal_path"],
        "least_privilege_read": least_privilege_read(
            str(gap.get("component", ""))
        ),
        "safe_next_step": guidance["safe_next_step"],
        "explicit_denial": category in {"AUTHORIZATION_DENIED", "CONDITIONAL_ACCESS_DENIED"},
        "historical_count_complete": False,
    }


def _activity_event(
    subscription_id: str,
    item: dict[str, Any],
) -> dict[str, Any] | None:
    status = _invariant(item.get("status")).lower()
    sub_status = _invariant(item.get("subStatus"))
    operation = _invariant(item.get("operationName"))
    authorization_action = str(
        (item.get("authorization") or {}).get("action") or ""
    )
    if status not in {"failed", "denied", "forbidden"}:
        return None
    policy_evaluation = (
        operation.lower() == "microsoft.resources/checkpolicycompliance/read"
        or authorization_action.lower()
        == "microsoft.resources/checkpolicycompliance/read"
    )
    normalized_sub_status = sub_status.lower()
    compact_sub_status = re.sub(r"[^a-z0-9]", "", normalized_sub_status)
    if policy_evaluation:
        event_category = "POLICY_EVALUATION_FAILURE"
        explicit_denial = False
        reason = (
            "Policy evaluation operation reported failure; this is not treated as a blocked user request."
        )
    elif any(
        token in compact_sub_status
        for token in ("requestdisallowedbypolicy", "deniedbypolicy", "policyviolation")
    ):
        event_category = "POLICY_DENIAL_OBSERVED"
        explicit_denial = True
        reason = "Stable Activity Log substatus indicates a policy denial."
    elif status == "denied" or any(
        token in compact_sub_status
        for token in ("authorizationfailed", "accessdenied")
    ):
        event_category = "OBSERVED_AUTHORIZATION_DENIAL"
        explicit_denial = True
        reason = "Stable Activity Log status/substatus indicates an authorization denial."
    elif status == "forbidden" or compact_sub_status in {
        "forbidden",
        "unauthorized",
        "http403",
    } or compact_sub_status.endswith("403"):
        event_category = "FORBIDDEN_AMBIGUOUS"
        explicit_denial = False
        reason = (
            "Activity Log reports Forbidden/Unauthorized, but the safe projection doesn't establish the cause."
        )
    elif any(
        token in compact_sub_status
        for token in ("toomanyrequests", "timeout", "internalservererror", "serviceunavailable")
    ):
        event_category = "OPERATION_TRANSIENT"
        explicit_denial = False
        reason = "Activity Log reports a transient operational failure, not a confirmed access denial."
    else:
        event_category = "OPERATION_FAILURE_AMBIGUOUS"
        explicit_denial = False
        reason = "Activity Log reports failure without structured denial evidence."
    return {
        "event_id": str(item.get("eventDataId") or _id("activity", item.get("correlationId"), operation)),
        "origin": "HISTORICAL_ACTIVITY_LOG",
        "category": event_category,
        "evidence_kind": "OBSERVED",
        "subscription_id": subscription_id,
        "scope": item.get("resourceId") or f"/subscriptions/{subscription_id}",
        "source": "Azure Activity Log",
        "operation": operation,
        "observed_at": item.get("eventTimestamp"),
        "actor": None,
        "correlation_id": item.get("correlationId"),
        "event_data_id": item.get("eventDataId"),
        "error_code": sub_status or _invariant(item.get("status")),
        "reason": reason,
        "unassessed": (
            "The exported Activity Log projection does not include raw claims or messages, and "
            "the selected history may be partial."
        ),
        "portal_path": (
            "Azure portal > Policy > Compliance > matching assignment/definition; Azure Monitor > Activity log > matching event"
            if event_category in {"POLICY_EVALUATION_FAILURE", "POLICY_DENIAL_OBSERVED"}
            else "Azure portal > the named scope > Activity log > matching event"
        ),
        "least_privilege_read": "Microsoft.Insights/eventtypes/values/read at the named subscription.",
        "safe_next_step": (
            "Correlate the event ID/correlation ID with the exact policy state and operation; do not "
            "grant broader access automatically."
        ),
        "explicit_denial": explicit_denial,
        "historical_count_complete": False,
    }


def _conditional_access_event(item: dict[str, Any], log_tenant: str) -> dict[str, Any] | None:
    status_value = item.get("status")
    if not isinstance(status_value, dict):
        return None
    error_code = status_value.get("errorCode")
    conditional_access = str(item.get("conditionalAccessStatus", "")).lower()
    try:
        normalized_error_code = int(error_code or 0)
    except (TypeError, ValueError):
        return None
    if (
        normalized_error_code != 53003
        or conditional_access != "failure"
    ):
        return None
    return {
        "event_id": str(item.get("id") or _id("signin", item.get("createdDateTime"), item.get("userId"))),
        "origin": "HISTORICAL_SIGN_IN",
        "category": "CONDITIONAL_ACCESS_DENIED",
        "evidence_kind": "OBSERVED",
        "subscription_id": None,
        # The directory whose logs were queried, not the user's home tenant or the resource tenant.
        "scope": f"/tenants/{item.get('tenantId') or log_tenant or 'current'}",
        "source": "Microsoft Graph sign-ins",
        "operation": item.get("appDisplayName") or "Sign-in",
        "observed_at": item.get("createdDateTime"),
        "actor": item.get("userPrincipalName") or item.get("userId"),
        "correlation_id": None,
        "event_data_id": item.get("id"),
        "error_code": "53003",
        "reason": "Microsoft Entra sign-in result maps error 53003 to BlockedByConditionalAccess.",
        "risk_level_during_sign_in": item.get(
            "riskLevelDuringSignIn"
        ),
        "risk_state_at_sign_in": item.get("riskState"),
        "current_user_risk_verified": False,
        "unassessed": (
            "Report-only policy results and other sign-in failures are not "
            "counted as denials. Sign-in risk is historical event context "
            "and is not a current risky-user or compromise conclusion."
        ),
        "portal_path": "Microsoft Entra admin center > Monitoring & health > Sign-in logs > Conditional Access",
        "least_privilege_read": "AuditLog.Read.All plus a supported delegated Microsoft Entra role.",
        "safe_next_step": "Review the applied Conditional Access result and policy mode; do not weaken policy solely to clear the event.",
        "explicit_denial": True,
        "historical_count_complete": False,
    }


def _gap_category(
    component: str,
    code: str,
    http_status: Any,
    reason: str,
) -> str:
    lowered = f"{component} {code} {reason}".lower()
    try:
        status = int(http_status) if http_status is not None else None
    except (TypeError, ValueError):
        status = None
    if code.upper().replace("_", "") in {"INVALIDAUTHENTICATIONTOKENTENANT", "FOREIGNTENANT", "LINKEDSUBSCRIPTIONFOREIGNTENANT"}:
        return "TENANT_MISMATCH"
    if is_microsoft_graph(component) and graph_interaction_required(status, f"{code} {reason}"):
        return "GRAPH_INTERACTION_REQUIRED"
    if status == 401:
        return "AUTHENTICATION_REQUIRED"
    if any(
        token in lowered
        for token in (
            "partial",
            "page ",
            "pagination",
            "skip token",
            "unsafe_next_link",
        )
    ):
        return "PARTIAL_READ"
    if code.upper() in {"SCOPE_RESTRICTED", "GRAPH_SKIPPED"}:
        return "OUT_OF_SCOPE"
    if code.upper() == "LINKED_DESTINATION_NOT_INCLUDED":
        return (
            "EXCLUDED_DESTINATION"
            if any(
                token in reason.lower()
                for token in (
                    "intentionally excluded",
                    "explicitly excluded",
                    "operator excluded",
                    "outside the selected scan scope",
                )
            )
            else "LINKED_DESTINATION_UNVERIFIED"
        )
    if status == 400:
        if component.lower() in {"pim roleassignmentscheduleinstances", "pim roleeligibilityscheduleinstances"} and code.lower() == "insufficientpermissions":
            return "PIM_SCHEDULE_REFUSED"
        if component.lower() == "pim rolemanagementpolicyassignments" and code.lower() == "invalidresource":
            return "PIM_INVALID_RESOURCE"
    if (
        status == 400
        and "filternotfound" in lowered
    ):
        return "SCANNER_REQUEST_ERROR"
    if (
        status == 422
        and "managementapirequestfailed" in lowered
    ):
        return "PROVIDER_MANAGEMENT_ERROR"
    if code.upper() in {
        "APIVERSIONNOTSUPPORTED",
        "INVALIDRESOURCETYPE",
        "NOREGISTEREDPROVIDERFOUND",
        "OPERATIONNOTSUPPORTED",
        "RESOURCEPROVIDERNOTREGISTERED",
    }:
        return "UNSUPPORTED_OR_MISSING"
    if status == 400:
        return "BAD_REQUEST_UNCLASSIFIED"
    if any(
        token in lowered for token in ("authenticationrequired", "invalidauthenticationtoken")
    ):
        return "AUTHENTICATION_REQUIRED"
    if status == 429 or "toomanyrequests" in lowered:
        return "THROTTLED"
    if status is not None and status >= 500:
        return "TRANSIENT"
    if status == 403 and "graph" in component.lower():
        return "GRAPH_PERMISSION_OR_SCOPE"
    if any(
        token in lowered
        for token in ("authorizationfailed", "authorization_requestdenied")
    ):
        if "graph" in component.lower():
            return "GRAPH_PERMISSION_OR_SCOPE"
        return "AUTHORIZATION_DENIED"
    if status == 403 or code.lower() in {"http_403", "forbidden"}:
        return "FORBIDDEN_AMBIGUOUS"
    if any(token in lowered for token in ("timeout", "network_error")):
        return "TRANSIENT"
    if any(token in lowered for token in ("notfound", "invalidresourcetype", "not supported", "unsupported")):
        return "UNSUPPORTED_OR_MISSING"
    return "UNKNOWN_READ_FAILURE"


def _safe_gap_reason(category: str, code: str) -> str:
    return {
        "OUT_OF_SCOPE": "The source was intentionally skipped or outside the selected scan scope.",
        "AUTHORIZATION_DENIED": "The service reported a stable authorization-denial code for this read.",
        "FORBIDDEN_AMBIGUOUS": "The service reported Forbidden, but the safe metadata doesn't establish the cause.",
        "AUTHENTICATION_REQUIRED": "The request wasn't authenticated with a valid current session.",
        "GRAPH_INTERACTION_REQUIRED": "Microsoft Graph required a fresh interactive sign-in for this read.",
        "TENANT_MISMATCH": "The subscription belongs to another tenant and was not assessed.",
        "THROTTLED": "The service throttled the read.",
        "TRANSIENT": "The read was interrupted by a transient network, timeout, or service condition.",
        "PARTIAL_READ": "One or more pages were retained, but the complete result set was not read.",
        "REQUEST_REJECTED_AMBIGUOUS": "The management API rejected the read, but the safe metadata doesn't establish why or prove a missing grant.",
        "UNSUPPORTED_OR_MISSING": "The provider reported this operation/resource as unsupported or missing.",
        "EXCLUDED_DESTINATION": "The linked destination was deliberately excluded from the assessed scope; this is not a failed read.",
        "LINKED_DESTINATION_UNVERIFIED": "The linked destination was not included, but the retained evidence does not establish a deliberate scope exclusion or a completed destination read.",
        "SCANNER_REQUEST_ERROR": "The scanner request shape was rejected; no permission conclusion follows from this client-side request defect.",
        "PROVIDER_MANAGEMENT_ERROR": "The provider management API rejected the request; this does not establish an RBAC denial.",
        "PIM_SCHEDULE_REFUSED": "PIM reported insufficient permissions for the schedule read without identifying a missing grant.",
        "PIM_INVALID_RESOURCE": "PIM rejected the resource for the policy assignment read. This does not establish a permission issue.",
        "BAD_REQUEST_UNCLASSIFIED": "The provider returned a bad request, but the safe metadata does not establish whether the request, API version, resource shape, or service state was responsible.",
        "GRAPH_PERMISSION_OR_SCOPE": "Microsoft Graph rejected the read; verify the exact Graph token scope, delegated/application permission, role, license, and tenant context without treating this as Azure RBAC evidence.",
        "UNKNOWN_READ_FAILURE": "The read did not complete and the safe metadata is insufficient to classify why.",
    }[category] + f" Code: {code}."


def _invariant(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("value") or "")
    return str(value or "")


def _subscription_id(scope: str) -> str | None:
    match = re.search(r"/subscriptions/([^/?]+)", scope, flags=re.IGNORECASE)
    return match.group(1) if match else None


def _id(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(part) for part in parts).encode("utf-8")).hexdigest()[:16]
