"""Read problems for the person running AIxSec: what to request, from whom, and how to confirm it passed.

Built only from the report's own read results: coverage gaps, plus failed or incomplete source rows for older
reports that recorded the problem only there. Records for the same component and scope are one item, distinct
scopes stay separate. Only an explicit, recognized error establishes a missing grant or token scope:

- Azure's standard "does not have authorization to perform action" message, and only when the action is a read
  this check performs: a */read operation in the check's own provider namespace, never a key, secret or credential
  read (the transport's read-only allowlist permits no other Azure Resource Manager operation), at the record's own
  subscription, resource group, resource or management group. An Azure Resource Graph query, a read across a list
  of subscriptions, a tenant or a bare ID is not one place to grant.
- A Microsoft Graph error that says the token is missing a required scope, for a check with a documented,
  named permission.

Deny assignments, sign-in and tenant problems, denials on a later page, generic or unrecognized errors, retries,
lookups that found nothing and reads that were never attempted keep their own reason and are never counted as
permissions. Historical Activity Log or sign-in denials are customer activity, not this scan's reads.

Reasons are written from validated facts (operation, scope, code, status, route), never copied from a provider's
error text, which can name the signed-in client or carry other untrusted content. AIxSec's own fixed-code wording,
and its explanation for a read it skipped without sending, are kept. Steps are static text. No shell command is
built from report data, no token is requested or shown, and the active Azure CLI account and subscription are left
alone. A read counts as fixed only when the next scan in the same tenant records it as complete.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from ..identity import directory_id
from ..scope import (
    describe_reference, graph_object_family, is_microsoft_graph, outside_tenant, principal_family, report_principals, report_scope_names,
    reference_note, safe_error_code, subscription_list,
)
from .access import _gap_category
from .defender import DEFENDER_ASSESSMENTS_ARG
from .guidance import _merged_evidence_data, access_guidance, least_privilege_read

GROUPS = (
    ("MISSING_PERMISSION", "Permissions to request", "The service named the read grant or token scope this sign-in is missing."),
    ("SIGN_IN", "Sign-in and tenant", "The sign-in blocked the read, not a missing role."),
    ("DENIED", "Blocked by a deny assignment", "Azure says a role allows this read, but a deny assignment blocks it. A new role assignment won't change that."),
    ("UNCONFIRMED", "Blocked, cause not confirmed", "The read failed or stopped, but the record does not prove a missing permission. Don't request access from this alone."),
    ("RETRY", "Incomplete reads to retry", "Throttling, a timeout or paging stopped the read. No permission change is indicated."),
    ("NOT_FOUND", "Directory lookup misses", "Microsoft Graph did not return an object of the requested type at that ID in this tenant. This does not prove deletion or a missing permission."),
    ("NOT_ATTEMPTED", "Not attempted", "AIxSec did not run this read. No permission change is indicated."),
)
_SCOPE_MARKER = re.compile(
    r"required scopes? (?:are|is) missing (?:in|from) the token|token (?:is )?missing (?:the )?required scopes?|insufficient[_ ]scopes?",
    re.IGNORECASE,
)
# Azure Resource Manager's standard role-based access denial. The deny-assignment message says the client *has*
# permission, so it never matches this.
_RBAC_DENIAL = re.compile(r"does not have authorization to perform action '([^']+)'(?: over scope '([^']+)')?", re.IGNORECASE)
_DENY_ASSIGNMENT = re.compile(r"deny ?assignment", re.IGNORECASE)
_DENY_NAME = re.compile(r"deny assignment with name '([^']+)'", re.IGNORECASE)
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,127}$")
_DEST_TENANT = re.compile(r"must match the tenant '?https://sts\.windows\.net/([0-9a-f-]{36})", re.IGNORECASE)
_ISSUER_TENANT = re.compile(r"wrong issuer '?https://sts\.windows\.net/([0-9a-f-]{36})", re.IGNORECASE)
# The collector's own wording for a linked subscription that Azure reports in another tenant.
_OWNER_TENANT = re.compile(r"belongs to tenant ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", re.IGNORECASE)
_GRAPH_PERMISSION = re.compile(r"\b([A-Z][A-Za-z]+(?:\.[A-Za-z]+){1,3})\b")
# The collector's wording for a typed Microsoft Graph lookup that returned 404 in the signed-in tenant.
_NOT_FOUND = re.compile(r"not found in the active tenant", re.IGNORECASE)
# One subscription, resource group, resource or management group: a scope a role can be assigned at.
_ARM_SCOPE = re.compile(
    r"^/(?:subscriptions/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"(?:/resourcegroups/[^/]+(?:/providers/[^/]+/[^/]+/[^/]+(?:/[^/]+/[^/]+)*)?)?"
    r"|providers/microsoft\.management/managementgroups/[^/]+)$",
    re.IGNORECASE,
)
_ACTION = re.compile(r"^[A-Za-z][A-Za-z0-9]*\.[A-Za-z0-9.]+(?:/[A-Za-z0-9_.-]+)+$")
_SECRET_SEGMENT = re.compile(r"key|secret|password|credential|token|certificate|connectionstring", re.IGNORECASE)
# Provider namespaces each collector read uses. "resource" means the namespace of the resource the read targets.
# A denial naming any other namespace isn't this check's read, and an unlisted check is never requested from text.
# Azure Resource Graph reads (Azure Policy States among them) are never validated here.
_READ_NAMESPACES = (
    ("defender for cloud", ("microsoft.security",)),
    ("azure policy", ("microsoft.authorization",)),
    ("rbac", ("microsoft.authorization",)),
    ("pim", ("microsoft.authorization",)),
    ("cost budgets", ("microsoft.consumption",)),
    ("cost", ("microsoft.costmanagement",)),
    ("microsoft entra diagnostic", ("microsoft.aadiam",)),
    ("diagnostic", ("microsoft.insights",)),
    ("action groups", ("microsoft.insights",)),
    ("activity log", ("microsoft.insights",)),
    ("metric alerts", ("microsoft.insights",)),
    ("scheduled query rules", ("microsoft.insights",)),
    ("data export metrics", ("microsoft.insights",)),
    ("aggregate ingestion", ("microsoft.operationalinsights",)),
    ("sentinel health", ("microsoft.operationalinsights",)),
    ("sentinel", ("microsoft.securityinsights",)),
    ("log analytics", ("microsoft.operationalinsights",)),
    ("api management", ("microsoft.apimanagement",)),
    ("foundry projects", ("microsoft.cognitiveservices",)),
    ("subscription visibility", ("microsoft.resources",)),
    ("management groups", ("microsoft.management",)),
    ("linked key vault", ("microsoft.keyvault",)),
    ("ai resource network configuration", "resource"),
    ("ai resource service endpoint", "resource"),
    ("ai model deployments", "resource"),
    ("ai rai policies", "resource"),
)
# Reads that query Log Analytics table data: the query permission and the table data action are separate grants,
# and Reader has no data actions.
_LOG_DATA = ("aggregate ingestion", "log analytics query", "sentinel health")
_RESOURCE_GRAPH = frozenset({
    DEFENDER_ASSESSMENTS_ARG.lower(),
    "subscription container inventory", "ai resource inventory", "resource group inventory", "ai dependency inventory",
    "foundry app insights connections", "application insights components", "azure policy states",
    "azure policy enablement states",
    "api management safe backend metadata", "managed identity resource links",
    "hosted application connectors", "hosted application ingress", "hosted application environments",
})
# Fixed codes the collector writes with its own wording, which never quotes a provider error. Any other recorded
# text may, so it is never shown.
_OWN_WORDING = frozenset({
    "NO_ASSESSABLE_SUBSCRIPTIONS", "GRAPH_SKIPPED", "SUBSCRIPTION_TENANT_MISMATCH", "SCOPE_RESTRICTED",
    "MALFORMED_ENTRA_DIAGNOSTIC_SETTINGS", "LINKED_SUBSCRIPTION_TENANT_UNVERIFIED", "LINKED_SUBSCRIPTION_FOREIGN_TENANT",
    "LINKED_SUBSCRIPTION_ID_MISMATCH", "LINKED_SUBSCRIPTION_NOT_ENABLED", "GRAPH_TOKEN_UNAVAILABLE",
    "INVALID_RESPONSE_SHAPE", "MISMATCHED_RESOURCE_ID", "WORKSPACE_CUSTOMER_ID_UNAVAILABLE", "TABLE_INVENTORY_INCOMPLETE",
    "MALFORMED_OR_DUPLICATE_TABLE_METADATA", "MALFORMED_WORKSPACE_ID", "LINKED_DESTINATION_NOT_INCLUDED",
    "NO_ELIGIBLE_ANALYTICS_TABLES", "NO_ELIGIBLE_ENTRA_ANALYTICS_TABLES", "NO_ELIGIBLE_APP_INSIGHTS_TABLES",
    "SENTINEL_HEALTH_UNAVAILABLE", "SUBSCRIPTION_NOT_ENABLED",
})
_UNVERIFIED = (
    ("graph risky users", "Which users Microsoft Entra ID Protection currently flags as risky."),
    ("graph conditional access group membership", "Which groups the targeted users belong to, for Conditional Access targeting."),
    ("graph conditional access", "The tenant's Conditional Access policies."),
    ("graph privileged sign-ins", "Recent sign-ins by this privileged user, including the Conditional Access applied to them."),
    ("resolution", "The display name for this object ID. The report shows the principal type and object ID that Azure returned instead."),
    ("linked subscription visibility", "Whether this subscription is readable and in the scan's tenant, so log routes into its workspaces were not checked."),
    ("defender for cloud assessments", "Defender for Cloud recommendations for this scope."),
    ("azure policy states", "Azure Policy compliance results for this scope."),
    ("azure policy enablement states", "Azure Policy compliance results for Defender plan and Sentinel onboarding policies."),
    ("graph group membership", "Group memberships used to resolve who holds access."),
    ("api management api relationships", "Which APIs in this API Management instance front AI backends."),
)
# Microsoft Graph reads with a documented least-privileged delegated permission (Microsoft Learn: riskyUsers list,
# conditionalAccessRoot list policies, signIns list), and how an administrator can review the same data by hand.
_GRAPH_READS = {
    "graph risky users": {
        "what": "listing risky users",
        "roles": "Global Reader, Security Reader, Security Operator or Security Administrator",
        "license": "Microsoft Entra ID P2 licensing for the tenant.",
        "manual": "Microsoft Entra admin center > ID Protection > Risky users",
        "manual_needs": "at least Security Reader and Microsoft Entra ID P2",
        "manual_role": "at least Security Reader",
        "review": "review risky users",
        "extra": (),
    },
    "graph conditional access": {
        "what": "listing Conditional Access policies",
        "roles": "Global Reader, Security Reader, Security Administrator, Conditional Access Administrator or Global Secure Access Administrator",
        "license": "",
        "manual": "Microsoft Entra admin center > Entra ID > Conditional Access > Policies",
        "manual_needs": "at least Security Reader",
        "manual_role": "at least Security Reader",
        "review": "review the Conditional Access policies",
        "extra": (),
    },
    "graph privileged sign-ins": {
        "what": "listing sign-ins",
        "roles": "Global Reader, Reports Reader, Security Reader, Security Operator or Security Administrator",
        "license": "Microsoft Entra ID P1 or P2 licensing for the tenant: Microsoft Graph returns sign-in logs only with a premium license.",
        "manual": "Microsoft Entra admin center > Entra ID > Monitoring & health > Sign-in logs",
        "manual_needs": "at least Reports Reader",
        "manual_role": "at least Reports Reader",
        "review": "review this user's sign-ins",
        "extra": (
            "Separately, the applied Conditional Access details in each sign-in need Policy.Read.All or "
            "Policy.Read.ConditionalAccess and a role that can read Conditional Access data: Global Reader, Security Reader, "
            "Security Administrator or Conditional Access Administrator. Without them Microsoft Graph leaves those details "
            "out but still lists the sign-ins. This error doesn't show them missing.",
        ),
    },
}
_RELATED_CHECKS = (
    ("graph risky users", "Compromised identities"),
    ("defender for cloud", "Defender for Cloud"),
    ("azure policy", "AI policy guardrails"),
    ("cost", "Cost Management"),
    ("budget", "Cost Management"),
    ("scheduled action", "Cost Management"),
)
# Fallback wording that names no specific read; never offered as "the documented read".
_GENERIC_READS = frozenset({least_privilege_read("graph"), least_privilege_read("")})
_SIGN_IN_AGAIN = (
    "Sign in again so Azure CLI gets a new token: on your own computer, run az login with the same account; "
    "in Azure Cloud Shell, restart Cloud Shell from its toolbar. Stay in the same tenant."
)


def _distinct_texts(texts: list[str]) -> str:
    """One reason per distinct message: a source error repeated inside the gap reason is not shown twice."""
    unique = [t for t in dict.fromkeys(t.strip() for t in texts) if t]
    return " ".join(t for t in unique if not any(t != other and t in other for other in unique))


def _key(value: Any) -> str:
    text = str(value or "").strip()
    return "/" if text == "/" else text.rstrip("/").lower()


def _tail(value: Any) -> str:
    return str(value or "").strip().rstrip("/").rsplit("/", 1)[-1]


def _subscription_scope(value: Any) -> str:
    match = re.match(r"^(/subscriptions/[^/]+)", str(value or "").strip(), re.IGNORECASE)
    return match.group(1).lower() if match else ""


_is_graph = is_microsoft_graph


def _is_resource_graph(component: str, urls: list[str]) -> bool:
    return component.lower() in _RESOURCE_GRAPH or any("/providers/microsoft.resourcegraph/resources" in u.lower() for u in urls)


_subscription_list = subscription_list


def _scope_phrase(display: dict) -> str:
    name = display.get("name")
    kind = display.get("type", "").lower() or "scope"
    return f"{kind} {name} ({display['id']})" if name and name != display.get("id") else f"{kind} {display.get('id') or 'not reported'}"


def _first_permission(component: str) -> str:
    match = _GRAPH_PERMISSION.search(least_privilege_read(component))
    return match.group(1) if match else ""


def _safe_status(status: Any) -> int | None:
    try:
        value = int(status)
    except (TypeError, ValueError):
        return None
    return value if 100 <= value <= 599 else None


def _within(child: str, parent: str) -> bool:
    child, parent = _key(child), _key(parent)
    return bool(parent) and (child == parent or child.startswith(parent + "/"))


def _read_namespaces(component: str, scope: str) -> set[str]:
    lowered = component.lower()
    for key, spaces in _READ_NAMESPACES:
        if key in lowered:
            if spaces == "resource":
                match = re.search(r"/providers/([^/]+)/", scope, re.IGNORECASE)
                return {match.group(1).lower()} if match else set()
            return set(spaces)
    return set()


def _log_data(component: str, action: str = "") -> bool:
    lowered = action.lower()
    return any(k in component.lower() for k in _LOG_DATA) or "/data/" in lowered or lowered.startswith("microsoft.operationalinsights/workspaces/query")


def _validated_read(component: str, scope: str, text: str) -> tuple[str, str]:
    """The action from Azure's standard denial, only if it is this check's read at this record's own scope.

    Returns (action, "") when it is, or ("", why) when the text is a denial that doesn't establish one:
    "scope" (not one subscription, resource group, resource or management group), "operation" (anything but a
    */read, a key or secret read, or another provider's operation), "where" (no scope named) or "mismatch".
    """
    match = _RBAC_DENIAL.search(text)
    if not match:
        return "", ""
    action, over = match.group(1).strip(), (match.group(2) or "").strip()
    if not _ARM_SCOPE.match(str(scope or "").strip()):
        return "", "scope"
    segments = action.lower().split("/")
    if (
        not _ACTION.match(action)
        or segments[-1] != "read"
        or any(_SECRET_SEGMENT.search(s) for s in segments[1:])
        or segments[0] not in _read_namespaces(component, str(scope))
    ):
        return "", "operation"
    if not over:
        return "", "where"
    return (action, "") if _within(over, str(scope)) else ("", "mismatch")


def _classify(
    category: str, code: str, status: Any, text: str, component: str, scope: Any, skipped: bool, arg: bool
) -> tuple[str, str, str]:
    """(group, kind, detail): detail is the validated action for AZURE_ROLE, or why a denial wasn't requested."""
    if skipped:
        # Every recorded attempt was a skip, so there is no service response to classify, whatever the wording.
        return "NOT_ATTEMPTED", "", ""
    upper = code.upper().replace("_", "")
    graph = _is_graph(component)
    lowered = component.lower()
    partial = category == "PARTIAL_READ"
    if category == "TENANT_MISMATCH":
        return "SIGN_IN", "TENANT", ""
    if category == "GRAPH_INTERACTION_REQUIRED":
        return "SIGN_IN", "INTERACTION_REQUIRED", ""
    if category == "AUTHENTICATION_REQUIRED":
        return "SIGN_IN", "SESSION", ""
    if graph and not partial and _SCOPE_MARKER.search(text):
        # A named scope is requested only where Microsoft documents one for this read.
        return ("MISSING_PERMISSION", "TOKEN_SCOPE", "") if _first_permission(component) else ("UNCONFIRMED", "SCOPE_UNNAMED", "")
    if "DENYASSIGNMENT" in upper or _DENY_ASSIGNMENT.search(text):
        return "DENIED", "DENY_ASSIGNMENT", ""
    if partial:
        # Earlier pages were read with the same sign-in, so a refusal on a later page is not proof of a missing grant.
        denied = _safe_status(status) == 403 or "AUTHORIZ" in upper or "FORBIDDEN" in upper
        return ("UNCONFIRMED", "PARTIAL_DENIED", "") if denied else ("RETRY", "PARTIAL", "")
    if graph and ("resolution" in lowered or "lookup" in lowered) and (_NOT_FOUND.search(text) or _safe_status(status) == 404):
        # The lookup ran in the signed-in tenant and the object wasn't there; only a cross-tenant lookup wasn't tried.
        return "NOT_FOUND", "", ""
    if category in {"THROTTLED", "TRANSIENT"}:
        return "RETRY", "", ""
    if category in {"PIM_SCHEDULE_REFUSED", "PIM_INVALID_RESOURCE"}:
        return "UNCONFIRMED", category, ""
    if category in _NOT_SENT:
        return "NOT_ATTEMPTED", "", ""
    if not graph and not arg and upper in {"", "AUTHORIZATIONFAILED"} and _safe_status(status) in (None, 403):
        action, why = _validated_read(component, str(scope or ""), text)
        if action:
            return "MISSING_PERMISSION", "AZURE_ROLE", action
        if why:
            return "UNCONFIRMED", "DENIAL_NOT_ESTABLISHED", why
    return "UNCONFIRMED", "", ""


def _records(payload: dict) -> list[dict]:
    """One record per component and scope; source rows only fill in what no gap recorded."""
    merged: dict[tuple[str, str], dict] = {}

    def record(row: dict) -> dict:
        key = (str(row.get("component") or "").lower(), _key(row.get("scope")))
        return merged.setdefault(key, {
            "component": row.get("component") or "Not reported", "scope": row.get("scope"), "codes": [], "statuses": [],
            "texts": [], "own": [], "skip_texts": [], "methods": set(), "urls": [], "records": 0, "no_error": False,
            "kept": None,
        })

    for gap in payload.get("coverage_gaps") or []:
        if not isinstance(gap, dict):
            continue
        item = record(gap)
        item["records"] += 1
        code = str(gap.get("error_code") or "")
        item["codes"].append(code)
        item["statuses"].append(gap.get("http_status"))
        item["texts"].append(str(gap.get("reason") or ""))
        if code.upper() in _OWN_WORDING and gap.get("reason"):
            item["own"].append(str(gap["reason"]))
    sources = [s for s in payload.get("sources") or [] if isinstance(s, dict) and s.get("complete") is False]
    for source in sources:
        if source.get("error"):
            item = record(source)
            item["records"] += 1
            item["texts"].append(str(source.get("error")))
            if str(source.get("method") or "").upper() == "SKIP":
                # No request was made, so this is AIxSec's own explanation rather than a service response.
                item["skip_texts"].append(str(source["error"]))
    for source in sources:
        key = (str(source.get("component") or "").lower(), _key(source.get("scope")))
        if not source.get("error") and key not in merged:
            # Marked incomplete with no error and no gap: still not a completed read.
            item = record(source)
            item.update(records=1, no_error=True)
        if key in merged:
            merged[key]["methods"].add(str(source.get("method") or "").upper())
            merged[key]["urls"].append(str(source.get("url") or ""))
            if source.get("http_status") and not any(merged[key]["statuses"]):
                merged[key]["statuses"].append(source["http_status"])
            if source.get("error_code") and not any(merged[key]["codes"]):
                merged[key]["codes"].append(safe_error_code(source["error_code"]))
            count = source.get("item_count")
            if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
                # Rows the read retained before it stopped (0 is a recorded none); None means no count was recorded.
                merged[key]["kept"] = (merged[key]["kept"] or 0) + count
    # Older manifests dropped the HTTP status on optional name lookups.
    # It belongs to this typed object read only, never to a sign-in or owner read.
    tenant = (payload.get("metadata") or {}).get("tenant_id")
    lookups: dict[tuple[str, str], set[int]] = {}
    for review in payload.get("access_reviews") or []:
        if not isinstance(review, dict):
            continue
        pid = directory_id(review.get("principal_id"))
        family = principal_family(review.get("principal_type"))
        status = _safe_status(review.get("identity_http_status"))
        if pid and family and status and not outside_tenant(review, tenant):
            lookups.setdefault((pid, family), set()).add(status)
    for item in merged.values():
        if not item["component"].lower().endswith(" resolution") or not _is_graph(item["component"]):
            continue
        if any(item["statuses"]) or "GET" not in item["methods"]:
            continue
        family, conflict = graph_object_family(item["component"], item["scope"], item["urls"])
        statuses = lookups.get((directory_id(item["scope"]), family), set())
        if not conflict and len(statuses) == 1:
            item["statuses"].extend(statuses)
    return list(merged.values())


_CATEGORY_SUMMARY = {
    "AUTHORIZATION_DENIED": "Azure returned an authorization error, but the record doesn't show a missing read for this check at this scope.",
    "FORBIDDEN_AMBIGUOUS": "The service refused the read without saying which permission, if any, is missing.",
    "GRAPH_PERMISSION_OR_SCOPE": "Microsoft Graph refused the read without naming a missing scope.",
    "UNSUPPORTED_OR_MISSING": "The provider reported the operation or resource as unsupported or not found.",
    "SCANNER_REQUEST_ERROR": "The service rejected the scanner's request format. That isn't a permission problem.",
    "PROVIDER_MANAGEMENT_ERROR": "The provider's management API rejected the request. That doesn't show a missing role.",
    "PIM_SCHEDULE_REFUSED": "PIM reported insufficient permissions to read the schedule here. It did not identify a specific missing grant.",
    "PIM_INVALID_RESOURCE": "PIM rejected the resource for this policy assignment read. This is not evidence of a missing permission.",
    "BAD_REQUEST_UNCLASSIFIED": "The provider returned a bad request, and the record doesn't show why.",
    "REQUEST_REJECTED_AMBIGUOUS": "The management API rejected the read, and the record doesn't show why.",
    "THROTTLED": "The service throttled the read.",
    "TRANSIENT": "A timeout, network or service error interrupted the read.",
    "OUT_OF_SCOPE": "AIxSec skipped this read on purpose: it's outside the selected scan scope.",
    "EXCLUDED_DESTINATION": "The linked destination was deliberately left out of the scan scope, so this read wasn't run.",
    "LINKED_DESTINATION_UNVERIFIED": "The linked destination wasn't included in this scan, and the record doesn't say why.",
    "AUTHENTICATION_REQUIRED": "The read wasn't signed in with a valid current session.",
}
_NOT_REQUESTED = {
    "scope": "Azure returned an authorization error, but this read didn't run at one subscription, resource group, resource or management group, so the error doesn't show one place to grant access.",
    "operation": "Azure returned an authorization error, but the operation it names isn't one of the reads this check performs, so it isn't requested.",
    "where": "Azure returned an authorization error that doesn't say which scope it applies to, so it isn't requested.",
    "mismatch": "Azure returned an authorization error for a different scope than this read, so it isn't requested.",
}
# Collector decisions not to send a read: scope restrictions, --skip-graph and linked destinations left out.
_NOT_SENT = frozenset({"OUT_OF_SCOPE", "EXCLUDED_DESTINATION", "LINKED_DESTINATION_UNVERIFIED"})


def _summary(group: str, kind: str, detail: str, category: str, record: dict, arg: bool, text: str, tenant: str, skipped: bool) -> str:
    """What happened, from validated facts and AIxSec's own wording only; never the provider's error text."""
    if kind == "NO_ERROR":
        return "Recorded as incomplete, with no error or coverage gap."
    if kind == "AZURE_ROLE":
        return (
            f"Azure returned its standard authorization error for {detail} at this scope: no role the signed-in account "
            "holds here includes it, or the scope is invalid."
        )
    if kind == "TOKEN_SCOPE":
        return "Microsoft Graph refused the read and said the access token is missing a required scope."
    if kind == "SCOPE_UNNAMED":
        return "Microsoft Graph said the access token is missing a required scope, but this report documents no named permission for this read."
    if kind == "DENY_ASSIGNMENT":
        return "Azure says a role allows this read, but a deny assignment blocks it."
    if kind == "TENANT":
        dest = (_DEST_TENANT.search(text) or [None, ""])[1]
        signed = (_ISSUER_TENANT.search(text) or [None, ""])[1] or tenant
        if dest and signed:
            return f"Azure refused the token for this subscription: it was issued by tenant {signed}, and the subscription belongs to tenant {dest}."
        return _distinct_texts(record["own"]) or "This subscription belongs to a different tenant than the one AIxSec signed in to."
    if kind == "SESSION":
        return _CATEGORY_SUMMARY["AUTHENTICATION_REQUIRED"]
    if kind == "INTERACTION_REQUIRED":
        return "Microsoft Graph required a fresh interactive sign-in for this read."
    if kind == "PARTIAL_DENIED":
        return "Earlier pages were read and kept; a later page was refused."
    if kind == "PARTIAL":
        return "Earlier pages were read and kept, but paging stopped before the last page."
    if group == "NOT_FOUND":
        return (
            "AIxSec looked up this exact object ID in the signed-in tenant, and Microsoft Graph didn't find it under the requested type. "
            "AIxSec doesn't search other tenants."
        )
    if arg and group == "UNCONFIRMED" and kind in {"", "DENIAL_NOT_ESTABLISHED"}:
        count = len(_subscription_list(str(record["scope"] or "").strip()))
        across = f" across {count} subscriptions" if count > 1 else ""
        return (
            f"The Azure Resource Graph query{across} didn't complete. "
            + ("It covered the subscriptions together, so the record doesn't show which one refused it or which grant, if any, is missing."
               if count > 1 else "The record doesn't show which grant, if any, is missing.")
        )
    if kind == "DENIAL_NOT_ESTABLISHED":
        return _NOT_REQUESTED[detail]
    if skipped:
        fallback = _CATEGORY_SUMMARY[category] if category in _NOT_SENT else "AIxSec didn't send this request."
        return _distinct_texts(record["own"] + record["skip_texts"]) or fallback
    if record["own"]:
        return _distinct_texts(record["own"])
    return _CATEGORY_SUMMARY.get(category, "The read didn't complete, and the record doesn't say why.")


def _confirm(component: str, scope: Any, tenant_text: str) -> str:
    return (
        "In the new report, open Classic report > Governance & evidence > Source manifest > Show all source records. "
        f"The {component} row for scope {scope or '(not reported)'} must show Assessed, and the report must be for tenant {tenant_text}. "
        "A read missing from the manifest didn't run, which is not a pass."
    )


def classify_reads(payload: dict) -> list[dict]:
    """Each incomplete read, one per component and scope, with its group and kind.

    The single classification behind Missing permissions and the findings that explain those reads, so a
    finding never names a cause its Missing permissions item doesn't.
    """
    reads = []
    for record in _records(payload):
        component = record["component"]
        raw_code = next((c for c in record["codes"] if c), "")
        status = _safe_status(next((s for s in record["statuses"] if s not in (None, "")), None))
        text = _distinct_texts(record["texts"])
        category = _gap_category(component, raw_code or "UNKNOWN", status, text)
        # Skipped only when every recorded attempt for this read was a skip: a read also sent and refused is not.
        skipped = record["methods"] == {"SKIP"}
        graph = _is_graph(component)
        arg = not graph and _is_resource_graph(component, record["urls"])
        group, kind, detail = (
            ("UNCONFIRMED", "NO_ERROR", "") if record["no_error"] and not skipped and not status and not raw_code
            else _classify(category, raw_code, status, text, component, record["scope"], skipped, arg)
        )
        profile = _GRAPH_READS.get(component.lower()) or {}
        reads.append({
            "record": record, "component": component, "scope": record["scope"], "urls": record["urls"],
            "code": safe_error_code(raw_code), "status": status, "text": text, "category": category, "skipped": skipped,
            "graph": graph, "arg": arg, "group": group, "kind": kind, "detail": detail, "kept": record["kept"],
            "permission": _first_permission(component) if kind == "TOKEN_SCOPE" else "",
            "documented": _first_permission(component) if graph else "",
            "roles": profile.get("roles", ""), "license": profile.get("license", ""),
            "manual": profile.get("manual", ""), "manual_role": profile.get("manual_role", ""),
        })
    return reads


def build_operator_access(
    payload: dict, *, names: dict | None = None, principals: dict | None = None, scope_notes: dict | None = None,
    classified_reads: list[dict] | None = None,
) -> dict:
    metadata = payload.get("metadata") or {}
    if names is None:
        names = report_scope_names(payload)
    if principals is None:
        principals = report_principals(payload)
    tenant = str(metadata.get("tenant_id") or "")
    tenant_name = names.get(f"/tenants/{tenant}".lower(), "")
    tenant_text = f"{tenant_name} ({tenant})" if tenant_name else (tenant or "the scan's tenant")
    controls = {f.get("control") for f in payload.get("findings") or [] if isinstance(f, dict)}
    rerun = f"Run AIxSec again with the same options as this scan, signed in to tenant {tenant_text}."
    items: list[dict] = []
    if classified_reads is None:
        classified_reads = classify_reads(payload)
    for read in classified_reads:
        record, component, code, status, text = read["record"], read["component"], read["code"], read["status"], read["text"]
        category, skipped, arg = read["category"], read["skipped"], read["arg"]
        group, kind, detail = read["group"], read["kind"], read["detail"]
        scope = describe_reference(component, record["scope"], record["urls"], names, principals)
        guidance = access_guidance(component, category)
        lowered = component.lower()
        item = {
            "id": hashlib.sha256(f"{lowered}|{_key(record['scope'])}".encode()).hexdigest()[:12],
            "group": group, "kind": kind, "category": category, "component": component,
            "scope": record["scope"], "scope_type": scope["type"], "scope_id": scope["id"], "scope_name": scope["name"],
            "scope_id_label": scope["id_label"],
            "error_code": code, "http_status": status, "records": record["records"],
            "reason": _summary(group, kind, detail, category, record, arg, text, tenant, skipped and group == "NOT_ATTEMPTED"),
            "unverified": next(
                (v for k, v in _UNVERIFIED if k in lowered),
                f"The {component} results for these subscriptions." if arg else f"The {component} read for this scope.",
            ),
            "related_checks": sorted({c for k, c in _RELATED_CHECKS if k in lowered and c in controls}),
            "finding_ids": [], "consequences": [], "routes": [], "steps": [], "prerequisites": [], "notes": [],
            "permission": "", "role": "", "approver": "", "request": "", "confirm": "",
            "safe_next_step": guidance["safe_next_step"],
        }
        note = (scope_notes or {}).get(_key(record["scope"])) or reference_note(
            scope, metadata, code=code, status=status, principals=principals,
        )
        if note:
            item["scope_name_note"] = note
        where = _scope_phrase(scope)
        confirm = _confirm(component, record["scope"], tenant_text)
        returned = f"{code or 'an authorization error'}{f' (HTTP {status})' if status else ''}"
        if kind == "AZURE_ROLE":
            action = detail
            # Only */read actions are validated: Reader covers them unless they read Log Analytics table data.
            data = _log_data(component, action)
            documented = least_privilege_read(component)
            item.update(
                permission=action, role="" if data else "Reader",
                notes=[
                    (
                        "Querying a workspace takes two separate grants: Microsoft.OperationalInsights/workspaces/query/read to run "
                        "the query, and the data action Microsoft.OperationalInsights/workspaces/tables/data/read for each table it "
                        "reads. Reader has no data actions. Log Analytics Data Reader, or an equivalent custom role, includes both "
                        "for the tables it allows."
                    ) if data else
                    "The built-in Reader role includes it, because Reader grants every */read action. A custom role with only this action is narrower.",
                    *([f"Documented read for this check: {documented}"] if documented not in _GENERIC_READS and action.lower() not in documented.lower() else []),
                    "Azure returns the same error when the scope is invalid. The approver's Check access at this scope shows which applies.",
                ],
                approver="Someone who can assign roles at this scope or above: an Owner, User Access Administrator or Role Based Access Control Administrator.",
                request=(
                    f"AIxSec, which I run with my Azure CLI sign-in, couldn't read {component} on {where}. Azure returned "
                    f"{returned} for action {action}. "
                    + (
                        "Could you give my account read access to query this workspace's data, for example Log Analytics Data Reader "
                        "or an equivalent custom role that includes that action and the table data this check reads?"
                        if data else
                        "Could you give my account that action at this scope, for example with the Reader role or a custom role with only that action?"
                    )
                    + " An eligible assignment I activate in Privileged Identity Management is fine."
                ),
                steps=[
                    {"label": "Request", "text": "Send the request below to someone who can assign roles at this scope."},
                    {"label": "Approver", "text": f"Azure portal > {scope['name'] or scope['id']} > Access control (IAM). Check access shows the roles the account holds there. To grant: Add > Add role assignment, choose a role that includes {action}, then select the account that runs AIxSec. If the role is offered as eligible, activate it in Privileged Identity Management > My roles > Azure resources."},
                    {"label": "Wait, then rerun", "text": "Role changes can take up to 10 minutes to apply. " + rerun},
                    {"label": "If it's still denied", "text": _SIGN_IN_AGAIN + " Then rerun."},
                ],
                confirm=confirm,
            )
        elif kind == "TOKEN_SCOPE":
            permission = _first_permission(component)
            profile = _GRAPH_READS.get(lowered)
            graph_name = re.sub(r"^(?:Microsoft )?Graph ", "Microsoft Graph ", component)
            manual = profile["manual"] if profile else guidance.get("portal_path", "")
            item.update(
                permission=permission,
                notes=(
                    [f"Delegated Microsoft Graph permission. Microsoft documents it as the least-privileged permission for {profile['what']}.", *profile["extra"]]
                    if profile else [f"Documented read for this check: {least_privilege_read(component)}"]
                ),
                approver=(
                    f"A Microsoft Entra administrator in {tenant_text}. App consent is reviewed by a Cloud Application Administrator, "
                    "Application Administrator or Privileged Role Administrator. Azure CLI is a Microsoft app: consent in your tenant, "
                    "a new sign-in or a directory role can't add a Microsoft Graph scope Microsoft hasn't preauthorized for it. "
                    "Microsoft Entra roles are assigned, or made eligible in Privileged Identity Management, by a Privileged Role Administrator."
                ),
                prerequisites=(
                    [f"A supported Microsoft Entra role: {profile['roles']}.", *([profile["license"]] if profile["license"] else [])]
                    if profile else []
                ),
                request=(
                    f"AIxSec, which I run with my Azure CLI sign-in in {tenant_text}, couldn't read {graph_name}: Microsoft Graph returned "
                    f"{code or 'an error'}{f' (HTTP {status})' if status else ''} saying the token is missing a required scope. "
                    f"The documented permission is {permission} (delegated). Can Azure CLI sign-ins in this tenant be issued that scope?"
                    + (
                        f" If not, could you {profile['review']} in the Microsoft Entra admin center ({profile['manual'].split(' > ', 1)[1]}), "
                        f"or tell me who can? That needs {profile['manual_needs']}."
                        if profile else " If not, who can review this in the Microsoft Entra admin center?"
                    )
                ),
                steps=[
                    {"label": "Request", "text": f"Send the request below to a Microsoft Entra administrator in {tenant_text}."},
                    {"label": "If Azure CLI can't get the scope", "text": (
                        (f"Review it manually: {manual}" + (f", signed in as {profile['manual_role']}" if profile else "") + ". ")
                        if manual else "Review it manually in the Microsoft Entra admin center. "
                    ) + "AIxSec will keep listing this read until a scan completes it."},
                    {"label": "If the scope is made available", "text": _SIGN_IN_AGAIN + " Then " + rerun[0].lower() + rerun[1:]},
                ],
                confirm=confirm,
            )
        elif kind == "TENANT":
            dest = (_DEST_TENANT.search(text) or _OWNER_TENANT.search(" ".join(record["own"])) or [None, ""])[1]
            signed = (_ISSUER_TENANT.search(text) or [None, ""])[1] or tenant
            item.update(
                destination_tenant=dest, signed_in_tenant=signed,
                approver=f"No role change is indicated for the account that ran this scan, and AIxSec doesn't switch tenants. People in tenant {dest or 'that owns this subscription'} decide.",
            )
        elif kind in {"SESSION", "INTERACTION_REQUIRED"}:
            item.update(
                approver="No role change is indicated.",
                steps=[{"label": "Sign in again", "text": guidance["safe_next_step"] if kind == "INTERACTION_REQUIRED" else _SIGN_IN_AGAIN},
                       {"label": "Rerun", "text": rerun}],
                confirm=confirm,
            )
        elif kind == "DENY_ASSIGNMENT":
            name = (_DENY_NAME.search(text) or [None, ""])[1].strip()
            named = f"deny assignment {name}" if _SAFE_NAME.match(name) else "the deny assignment"
            item.update(
                approver=(
                    "No role assignment overrides a deny assignment. Azure creates and manages them, for example for a deployment "
                    "stack's deny settings. Whoever manages the stack or resource that created it decides whether your account is excluded."
                ),
                request=(
                    f"AIxSec, which I run with my Azure CLI sign-in, couldn't read {component} on {where}: Azure says a role allows the read, "
                    f"but {named} blocks it ({code or 'deny assignment'}). Is this read meant to be blocked for my account? If not, can my account be excluded?"
                ),
                steps=[
                    {"label": "Find it", "text": f"Azure portal > {scope['name'] or scope['id']} > Access control (IAM) > Deny assignments lists {named}, including inherited ones."},
                    {"label": "Ask its owner", "text": "Send the request below to whoever manages the resource that created it. Don't request a new role; it won't help."},
                    {"label": "Rerun", "text": rerun},
                ],
                confirm=confirm,
            )
        else:
            documented = least_privilege_read(component)
            item.update(
                permission=documented if group == "UNCONFIRMED" and documented not in _GENERIC_READS else "",
                confirm=confirm if group in {"UNCONFIRMED", "RETRY"} else "",
            )
            if kind in {"PIM_SCHEDULE_REFUSED", "PIM_INVALID_RESOURCE"}:
                item["permission"] = ""
                if item["scope"] == "/":
                    item["notes"].append("The Azure root scope (/) is not the tenant root management group. A read there cannot verify this scope.")
            elif group == "NOT_FOUND":
                item["safe_next_step"] = (
                    "Nothing to request, retry or sign in again for. AIxSec searched only the signed-in tenant, so this doesn't show "
                    "whether the object was deleted or belongs to another tenant. Its role assignments stay in the report under the "
                    "object ID and principal type that Azure returned."
                )
            elif group == "NOT_ATTEMPTED" and category not in _NOT_SENT:
                item["safe_next_step"] = "AIxSec didn't send this request, so there's no service response here to act on. Don't request access based on this item alone."
            elif arg and group == "UNCONFIRMED":
                # Before the partial-page advice: a Resource Graph scope is a list of subscriptions, never one place to check.
                item["safe_next_step"] = (
                    "Rerun with the same options. If it fails again, compare this scan's other reads for each listed subscription in "
                    "the Source manifest; they're recorded one subscription at a time. Azure Resource Graph returns results only from "
                    "subscriptions the account can read, so don't request access from this error alone."
                )
            elif kind == "PARTIAL_DENIED":
                item["safe_next_step"] = (
                    "Earlier pages were read and kept; a later page was refused. Rerun with the same options. If it's refused again, "
                    "ask an administrator to check your access at this scope before requesting a role."
                )
            elif kind == "NO_ERROR":
                item["safe_next_step"] = "Rerun with the same options. An incomplete read with no recorded error doesn't show a permission problem."
        items.append(item)
    _link_object_findings(items, payload)
    _join_tenant_routes(items, payload, names)
    for item in items:
        if item["kind"] == "TENANT":
            _finish_tenant(item, tenant, tenant_text)
    order = {g[0]: i for i, g in enumerate(GROUPS)}
    items.sort(key=lambda it: (order[it["group"]], it["component"].lower(), str(it["scope_id"]).lower()))
    events = payload.get("access_events") or []
    reads = [s for s in payload.get("sources") or [] if isinstance(s, dict)]
    return {
        "groups": [{"key": k, "label": label, "description": text, "count": sum(it["group"] == k for it in items)} for k, label, text in GROUPS],
        "items": items,
        "missing_permission_count": sum(it["group"] == "MISSING_PERMISSION" for it in items),
        "tenant_id": tenant,
        "read_count": len(reads),
        "complete_read_count": sum(s.get("complete") is True for s in reads),
        "historical_event_count": sum(isinstance(e, dict) and e.get("origin") != "SCANNER_COVERAGE_GAP" for e in events),
    }


def _route_data(finding: dict) -> dict:
    return next((
        e["data"] for e in finding.get("evidence") or []
        if isinstance(e, dict) and isinstance(e.get("data"), dict) and e["data"].get("workspace_id")
    ), {})


# Microsoft Graph reads of one directory object, and the checks whose findings about that same object depend on
# them. None means every finding whose subject is that object: its display name comes from that lookup.
def _sign_in_evidence_incomplete(data: dict) -> bool:
    return data.get("sign_in_evidence_state") in {"PARTIAL", "UNAVAILABLE"}


def _uses_policy_targeting(data: dict) -> bool:
    return "policy_targeting" in data


# A read of one directory object, the findings it can explain, and the evidence a finding must carry for that read
# to be one of its inputs. A separate registration-only MFA finding never used the sign-in or group membership read.
_OBJECT_CHECKS = (
    ("graph privileged sign-ins", frozenset({"MFA and Conditional Access"}), _sign_in_evidence_incomplete),
    ("graph conditional access group membership", frozenset({"MFA and Conditional Access"}), _uses_policy_targeting),
    ("graph user resolution", None, None),
    ("graph group resolution", None, None),
    ("graph service principal resolution", None, None),
    ("graph device resolution", None, None),
)


def _link_object_findings(items: list[dict], payload: dict) -> None:
    """Link a read of one directory object to the findings whose subject is that exact object in the scan's tenant.

    The read's own type must be established (not a contradiction) and match the finding's principal type family.
    """
    tenant = (payload.get("metadata") or {}).get("tenant_id")
    by_object: dict[str, list[tuple[dict, dict]]] = {}
    for finding in payload.get("findings") or []:
        subject = finding.get("subject") if isinstance(finding, dict) else None
        if not (isinstance(subject, dict) and subject.get("kind") == "identity" and directory_id(subject.get("id"))):
            continue
        data = _merged_evidence_data(finding)
        if outside_tenant(data, tenant) or (data.get("principal_id") and directory_id(data["principal_id"]) != directory_id(subject["id"])):
            continue
        by_object.setdefault(directory_id(subject["id"]), []).append((finding, data))
    for item in items:
        family = principal_family(item.get("scope_type"))
        if item.get("scope_id_label") != "Object ID" or not family:
            continue
        lowered = item["component"].lower()
        match = next(((controls, needs) for key, controls, needs in _OBJECT_CHECKS if lowered.startswith(key)), None)
        if match is None:
            continue
        controls, needs = match
        for finding, data in by_object.get(directory_id(item["scope_id"]), []):
            if principal_family(data.get("principal_type") or finding["subject"].get("type")) != family:
                continue
            if controls is not None and finding.get("control") not in controls:
                continue
            if needs is not None and not needs(data):
                continue
            if finding.get("finding_id") not in item["finding_ids"]:
                item["finding_ids"].append(finding.get("finding_id"))


def _route_source(finding: dict) -> str:
    sub = finding.get("subscription_id")
    return _key(finding.get("resource_id") or (f"/subscriptions/{sub}" if sub else ""))


def _route(finding: dict, data: dict, names: dict, metadata: dict) -> dict:
    sub = finding.get("subscription_id")
    source = finding.get("resource_id") or (f"/subscriptions/{sub}" if sub else "")
    shown = describe_reference("", source, (), names)
    is_subscription = shown["type"] == "Subscription"
    plans = data.get("category_query_plans") if isinstance(data.get("category_query_plans"), dict) else {}
    queried = {str(t) for plan in plans.values() if isinstance(plan, dict) for t in plan.get("queried_tables") or []}
    workspace = str(data.get("workspace_id") or "")
    return {
        "finding_id": finding.get("finding_id"),
        "source_type": shown["type"], "source_id": shown["id"],
        "source_name": shown["name"] or (finding.get("subscription_name") or "" if is_subscription else ""),
        "setting": _tail(data.get("diagnostic_setting_id") or data.get("setting_id")),
        "categories": [*(str(c) for c in data.get("enabled_categories") or []), *(f"{g} category group" for g in data.get("enabled_category_groups") or [])],
        "workspace_id": workspace, "workspace_name": _tail(workspace),
        # Activity Log exports land in AzureActivity; resource logs only name the tables AIxSec planned to query.
        "tables": ["AzureActivity"] if is_subscription else sorted(queried or {str(t) for t in data.get("queried_route_tables") or []}),
        "lookback_days": (finding.get("guidance") or {}).get("customer_route_lookback_days") or data.get("lookback_days") or metadata.get("lookback_days"),
        "window_end": str(metadata.get("generated_at") or "")[:10],
    }


def _route_text(route: dict) -> str:
    kind = route["source_type"].lower() or "source"
    source = f"{kind} {route['source_name']} ({route['source_id']})" if route["source_name"] else f"{kind} {route['source_id']}"
    days, end = route["lookback_days"], route["window_end"]
    period = f"the {days} days before {end}" if days and end else f"the last {days} days" if days else "the scan window"
    return (
        f"From {source}" + (f", diagnostic setting {route['setting']}" if route["setting"] else "")
        + f": {', '.join(route['categories']) or 'its enabled log types'} to workspace {route['workspace_name']} ({route['workspace_id']})"
        + (f", table {', '.join(route['tables'])}" if route["tables"] else "") + f", {period}."
    )


def _join_tenant_routes(items: list[dict], payload: dict, names: dict) -> None:
    """Routes into a subscription of another tenant follow from that tenant error, joined by the exact route.

    The scanner records one skipped-destination gap per route source, so it moves under the tenant item only when
    every route from that source whose destination was not included points into that same subscription.
    """
    tenants = {_subscription_scope(it["scope"]): it for it in items if it["kind"] == "TENANT" and _subscription_scope(it["scope"])}
    if not tenants:
        return
    findings = [f for f in payload.get("findings") or [] if isinstance(f, dict)]
    destinations: dict[str, set[str]] = {}
    for finding in findings:
        data = _route_data(finding)
        if data.get("destination_status") and data.get("destination_status") != "INCLUDED":
            destinations.setdefault(_route_source(finding), set()).add(_subscription_scope(data["workspace_id"]))
    skipped = {_key(it["scope"]): it for it in items if str(it["error_code"]).upper() == "LINKED_DESTINATION_NOT_INCLUDED"}
    metadata = payload.get("metadata") or {}
    for finding in findings:
        if not (finding.get("guidance") or {}).get("customer_route_tenant_mismatch"):
            continue
        data = _route_data(finding)
        destination = _subscription_scope(data.get("workspace_id"))
        tenant_item = tenants.get(destination)
        if not tenant_item:
            continue
        if finding.get("finding_id") not in tenant_item["finding_ids"]:
            tenant_item["finding_ids"].append(finding.get("finding_id"))
            tenant_item["routes"].append(_route(finding, data, names, metadata))
        source = _route_source(finding)
        skip = skipped.get(source)
        if skip and destinations.get(source) == {destination}:
            del skipped[source]
            items.remove(skip)
            tenant_item["consequences"].append({
                "component": skip["component"], "scope": skip["scope"], "scope_name": skip["scope_name"], "scope_id": skip["scope_id"],
                "scope_type": skip["scope_type"], "scope_id_label": skip["scope_id_label"],
                **({"scope_name_note": skip["scope_name_note"]} if skip.get("scope_name_note") else {}),
                "error_code": skip["error_code"],
                "reason": "Not checked: this source's log route sends to a workspace in the subscription above, which belongs to another tenant.",
            })


def _finish_tenant(item: dict, tenant: str, tenant_text: str) -> None:
    dest = item.get("destination_tenant") or ""
    signed = item.get("signed_in_tenant") or tenant
    signed_text = tenant_text if signed == tenant else signed
    where = _scope_phrase({"type": item["scope_type"], "id": item["scope_id"], "name": item["scope_name"]})
    detail = ", ".join(v for v in (item["error_code"], f"HTTP {item['http_status']}" if item["http_status"] else "") if v)
    other = f"tenant {dest}" if dest else "the tenant that owns it"
    if item["routes"]:
        item["safe_next_step"] = access_guidance(item["component"], "TENANT_ROUTE_UNVERIFIED")["safe_next_step"]
        item["request"] = "\n".join([
            f"My AIxSec scan, signed in to tenant {signed_text}, couldn't read {where}, which belongs to {other}"
            + (f" ({detail})" if detail else "") + ". These log routes send to a workspace in that subscription, so whether their records arrived wasn't checked:",
            *(f"- {_route_text(route)}" for route in item["routes"]),
            f"Could an authorized operator in {other} check whether those records arrived in that workspace for that period and share the result? "
            "A scan of that subscription on its own wouldn't show this, because it doesn't check records sent from these sources.",
        ])
        item["steps"] = [
            {"label": "Send the request", "text": f"Send the request below to the authorized operator of the destination workspace in {other}."},
            {"label": "Keep the routes", "text": "Don't change these diagnostic settings, grant a role or create a new route because of this result alone."},
            {"label": "If the subscription itself should be assessed", "text": f"It needs its own AIxSec scan by someone with read access in {other}. That scan doesn't show whether records from these routes arrived."},
        ]
        item["confirm"] = "The destination operator's answer for each route: whether its records arrived in that table during that period. Until then this report keeps them as not checked."
    else:
        item["request"] = (
            f"{where[0].upper() + where[1:]} belongs to {other}, but my AIxSec scan signed in to tenant {signed_text}"
            + (f" ({detail})" if detail else "") + f", so it wasn't assessed. If it should be, can someone with read access in {other} run AIxSec there?"
        )
        item["steps"] = [{"label": "Send the request", "text": f"Send the request below to an administrator in {other}."}]
        item["confirm"] = f"That tenant's AIxSec report includes {where} in its scope."
